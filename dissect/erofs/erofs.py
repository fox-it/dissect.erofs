from __future__ import annotations

import math
from dataclasses import dataclass
from functools import cached_property, lru_cache
from os import SEEK_CUR
from stat import S_IFDIR, S_IFLNK, S_IFMT, S_IFREG
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.compression import lz4
from dissect.util.stream import AlignedStream, MappingStream, RangeStream

from dissect.erofs.c_erofs import (
    COMPACT_INODE_SIZE,
    COMPRESSION_MAP_SIZE,
    DIR_ENTRY_SIZE,
    EXTENDED_INODE_SIZE,
    XATTR_NAME_MAP,
    c_erofs,
)
from dissect.erofs.exception import FileNotFoundError, NotADirectoryError, NotASymlinkError
from dissect.erofs.legacy_lz4 import legacy_lz4_decompress

if TYPE_CHECKING:
    from collections.abc import Iterator

EROFS_LOGICAL_CLUSTER_BITS = 12


class EROFS:
    """Enhanced Read-Only File System.

    Args:
        fh: A file-like object of the volume containing the filesystem.

    References:
        - https://www.kernel.org/doc/Documentation/filesystems/erofs.txt
        - https://www.usenix.org/system/files/atc19-gao.pdf
        - https://erofs.docs.kernel.org/en/latest/core_ondisk.html

    References specific to compacted clusters:
        - https://android.googlesource.com/kernel/common/+/ed9be64eefe2/fs/erofs/zmap.c
        - https://review.lineageos.org/c/LineageOS/android_kernel_xiaomi_surya/+/390644

    """

    def __init__(self, fh: BinaryIO):
        if not self.detect_erofs(fh):
            raise ValueError("Not a valid EROFS filesystem")
        self.fh = fh
        self.fh.seek(c_erofs.EROFS_SUPER_OFFSET)
        self.super_block = c_erofs.erofs_super_block(fh)

        self.block_size = 1 << self.super_block.blkszbits
        if self.super_block.blkszbits != EROFS_LOGICAL_CLUSTER_BITS:
            raise NotImplementedError("Only 4K block size is currently supported")

        self._decompress_block = lru_cache(1024)(self._decompress_block)
        self._shared_xattr = lru_cache(1024)(self._shared_xattr)
        self.root = INode(self, self.super_block.rootnid_2b)

    @staticmethod
    def detect_erofs(fh: BinaryIO) -> bool:
        """Return whether the given file-like object contains an EROFS filesystem."""
        fh.seek(c_erofs.EROFS_SUPER_OFFSET)
        return fh.read(4) == c_erofs.EROFS_SUPER_MAGIC_V1.to_bytes(4, "little")

    def get(self, path: str, node: INode | None = None) -> INode:
        """Returns an inode for a given path."""
        node = node if node else self.root
        parts = path.split("/")
        for part in parts:
            if not part:
                continue

            for entry in node.iterdir():
                if entry.name == part:
                    node = entry
                    break
            else:
                raise FileNotFoundError(f"File not found: {path}")

        return node

    def _shared_xattr(self, xattr_id: int) -> tuple[str, bytes]:
        """Return a shared xattr by its ID."""
        self.fh.seek(self.super_block.xattr_blkaddr * self.block_size + 4 * xattr_id)
        xattr_entry = c_erofs.erofs_xattr_entry(self.fh)
        prefix = XATTR_NAME_MAP.get(xattr_entry.e_name_index, "unknown")
        return f"{prefix}{xattr_entry.e_name.decode()}", xattr_entry.e_value

    def _decompress_block(
        self,
        block_address: int,
        num_blocks: int,
        algorithm: c_erofs.EROFS_COMPRESSION_ALGORITHM,
        legacy_lz4: bool = False,
    ) -> bytes:
        """Decompress a block given its address, number of blocks and compression algorithm."""
        self.fh.seek(block_address * self.block_size)
        compressed = self.fh.read(self.block_size * num_blocks)
        if algorithm == c_erofs.EROFS_COMPRESSION_ALGORITHM.Z_EROFS_COMPRESSION_LZ4:
            supports_lz4_0padding = self.super_block.feature_incompat & c_erofs.EROFS_FEATURE_INCOMPAT_LZ4_0PADDING
            if supports_lz4_0padding:
                compressed = compressed.lstrip(b"\0")

            # Older versions of erofs-utils seemed to use a lz4_decompress_partial functionality that was never
            # intended: https://github.com/lz4/lz4/issues/783 is mentioned in the readme. We chose to copy paste an
            # implementation of that function (thanks srlabs) here for legacy support. Possibly this legacy function
            # can be replaced by digging a little deeper into lz4
            return lz4.decompress(compressed) if not legacy_lz4 else legacy_lz4_decompress(compressed)
        raise NotImplementedError(f"No decompression support for algorithm type {algorithm.name}")


class INode:
    def __init__(self, erofs: EROFS, inode_number: int, name: str | None = None):
        self.erofs = erofs
        self.inode_number = inode_number
        self.name = name

        self._offset = (
            self.erofs.super_block.meta_blkaddr * self.erofs.block_size + COMPACT_INODE_SIZE * self.inode_number
        )

    def __repr__(self) -> str:
        return f"<INode {self.name!r} ({self.inode_number} @ {self._offset})>"

    @cached_property
    def _xattr_offset(self) -> int:
        """Return the offset of the xattr data for this inode."""
        self.erofs.fh.seek(self._offset)
        i_format = c_erofs.erofs_i_format(self.erofs.fh)
        if i_format.inode_version == c_erofs.EROFS_INODE_LAYOUT_V1:
            inode_size = COMPACT_INODE_SIZE
        elif i_format.inode_version == c_erofs.EROFS_INODE_LAYOUT_V2:
            inode_size = EXTENDED_INODE_SIZE
        return self._offset + inode_size

    @cached_property
    def inode(self) -> c_erofs.erofs_inode:
        """Return the raw inode structure."""
        self.erofs.fh.seek(self._offset)
        inode = c_erofs.erofs_inode(self.erofs.fh)
        if inode.i_advise.inode_version != c_erofs.EROFS_INODE_LAYOUT_V1:
            if inode.i_advise.inode_version == c_erofs.EROFS_INODE_LAYOUT_V2:
                self.erofs.fh.seek(self._offset)
                inode = c_erofs.erofs_inode_extended(self.erofs.fh)
            else:
                raise ValueError(f"Unsupported Inode layout {inode.i_advise.inode_version}")

        return inode

    @property
    def gid(self) -> int:
        """Return the Group-ID of this inode."""
        return self.inode.i_gid

    @property
    def uid(self) -> int:
        """Return the User-ID of this inode."""
        return self.inode.i_uid

    @property
    def mode(self) -> int:
        """Return the mode of this inode."""
        return self.inode.i_mode

    @property
    def size(self) -> int:
        """Return the size of this inode in bytes."""
        return self.inode.i_size

    @property
    def nlink(self) -> int:
        """Return the number of hard links to this inode."""
        return self.inode.i_nlink

    @cached_property
    def xattr(self) -> dict[str, bytes]:
        """Return the xattr key-value pairs for this inode."""
        xattr = {}
        self.erofs.fh.seek(self._xattr_offset)

        x_attr_header = c_erofs.erofs_xattr_ibody_header(self.erofs.fh)

        for xattr_id in x_attr_header.h_shared_xattrs:
            key, value = self.erofs._shared_xattr(xattr_id)
            xattr[key] = value
        bytes_read = len(x_attr_header)

        if bytes_read < self.xattr_size:
            # Due to the shared_xattr lookups we might have seeked away from our inodes' xattr_offset
            self.erofs.fh.seek(self._xattr_offset + len(x_attr_header))

            while bytes_read < self.xattr_size:
                xattr_entry = c_erofs.erofs_xattr_entry(self.erofs.fh)

                prefix = XATTR_NAME_MAP.get(xattr_entry.e_name_index, "unknown")
                key, value = f"{prefix}{xattr_entry.e_name.decode()}", xattr_entry.e_value
                xattr[key] = value

                bytes_read += len(xattr_entry)

                # Align on 4 byte boundary
                misalignment = (-self.erofs.fh.tell()) % 4
                self.erofs.fh.seek(misalignment, SEEK_CUR)
                bytes_read += misalignment
        return xattr

    @cached_property
    def xattr_size(self) -> int:
        """Return the size of the xattr data for this inode."""
        return 0 if self.inode.i_xattr_icount == 0 else 12 + (self.inode.i_xattr_icount - 1) * 4

    def is_dir(self) -> bool:
        """Return whether this inode is a directory."""
        return S_IFMT(self.inode.i_mode) == S_IFDIR

    def is_symlink(self) -> bool:
        """Return whether this inode is a symbolic link."""
        return S_IFMT(self.inode.i_mode) == S_IFLNK

    def is_file(self) -> bool:
        """Return whether this inode is a regular file."""
        return S_IFMT(self.inode.i_mode) == S_IFREG

    @cached_property
    def link(self) -> str:
        """Return the target of this symlink."""
        if not self.is_symlink():
            raise NotASymlinkError
        return self.open().read().decode("utf-8")

    def listdir(self) -> dict[str, INode]:
        """Return a directory listing."""
        return {inode.name: inode for inode in self.iterdir()}

    dirlist = listdir

    def iterdir(self) -> Iterator[INode]:
        """Iterate directory contents."""
        if self.is_symlink():
            yield from self.erofs.get(self.link).iterdir()

        if not self.is_dir():
            raise NotADirectoryError

        dir_data = self.open()
        block = 0
        while True:
            dir_data.seek(block * self.erofs.block_size)
            # READ IN BLOCKS of 4096
            first_dir_entry = c_erofs.erofs_dir_entry(dir_data)
            dir_entries = [first_dir_entry]
            # First we get all the entries, then we get their name offsets

            # We know that directory entries are sorted so we can derive the number of entries from the offset
            num_dir_entries = int(first_dir_entry.name_offset / DIR_ENTRY_SIZE)

            for _ in range(1, int(num_dir_entries)):
                dir_entry = c_erofs.erofs_dir_entry(dir_data)
                dir_entries.append(dir_entry)

            for i in range(num_dir_entries):
                if i + 1 == num_dir_entries:
                    read_length = -1  # Read until end of stream
                else:
                    # Read until offset of the next one
                    read_length = dir_entries[i + 1].name_offset - dir_entries[i].name_offset

                name = dir_data.read(read_length)

                # The last filename entry can contain trailing null bytes
                if i + 1 == num_dir_entries and b"\0" in name:
                    name = name[: name.find(b"\0")]

                yield INode(self.erofs, dir_entries[i].inode, name.decode("utf-8"))
            block += 1
            if block * self.erofs.block_size >= self.size:
                break

    def open(self) -> AlignedStream:
        """Return a file-like object for reading."""
        if self.inode.i_advise.inode_data_layout == c_erofs.EROFS_DATA_MAPPING.EROFS_INODE_FLAT_INLINE:
            offset = self._xattr_offset + self.xattr_size
            max_data_size_inode = self.erofs.block_size - (offset % self.erofs.block_size)
            if self.size <= max_data_size_inode:
                # All data fits within the inode
                return RangeStream(self.erofs.fh, offset, self.size)

            blocks_needed = math.ceil((self.size - max_data_size_inode) / self.erofs.block_size)
            head_data = RangeStream(
                self.erofs.fh, self.inode.i_u * self.erofs.block_size, blocks_needed * self.erofs.block_size
            )
            tail_data = RangeStream(self.erofs.fh, offset, self.size - head_data.size)
            out = MappingStream()
            out.add(0, head_data.size, head_data)
            out.add(head_data.size, tail_data.size, tail_data)
            return out
        if self.inode.i_advise.inode_data_layout == c_erofs.EROFS_DATA_MAPPING.EROFS_INODE_FLAT_PLAIN:
            return RangeStream(self.erofs.fh, self.inode.i_u * self.erofs.block_size, self.inode.i_size)
        if self.inode.i_advise.inode_data_layout == c_erofs.EROFS_DATA_MAPPING.EROFS_INODE_COMPRESSED_FULL:
            return DecompressionStream(self, compacted_clusters=False)
        if self.inode.i_advise.inode_data_layout == c_erofs.EROFS_DATA_MAPPING.EROFS_INODE_COMPRESSED_COMPACT:
            return DecompressionStream(self, compacted_clusters=True)
        # TODO Unsupported: Chunk Based
        raise NotImplementedError(f"Unsupported inode data layout {self.inode.i_advise.inode_data_layout}")


@dataclass
class LogicalCluster:
    """A logical cluster helps mapping a logical address to a physical one. For HEAD / PLAIN clusters, you combine a
    block address with a cluster offset, which determines how many bytes you still need from the previous physical
    block. In this dataclass we abstract away from differences between legacy and compacted clusters.
    """

    type: c_erofs.Z_EROFS_LCLUSTER_TYPE
    di_clusterofs: int
    di_u_blkaddr: int
    di_u_delta: list[int]


class DecompressionStream(AlignedStream):
    """A stream that decompresses from a compressed EROFS inode. Supports both legacy and compacted clusters."""

    def __init__(self, inode: INode, compacted_clusters: bool):
        self.inode = inode
        self.compacted_clusters = compacted_clusters
        self._load_lcluster = lru_cache(1024)(self._load_lcluster)
        self._decode_compacted_bits = lru_cache(1024)(self._decode_compacted_bits)
        super().__init__(inode.size, inode.erofs.block_size)

    @cached_property
    def compression_map(self) -> c_erofs.z_erofs_map_header:
        """The compression map records the compression algorithm used and other metadata about the compressed inode."""
        compression_map_offset = self.inode._xattr_offset + self.inode.xattr_size
        compression_map_offset = ((compression_map_offset + 7) // 8) * 8

        self.inode.erofs.fh.seek(compression_map_offset)
        return c_erofs.z_erofs_map_header(self.inode.erofs.fh)

    @cached_property
    def compression_algorithm(self) -> c_erofs.EROFS_COMPRESSION_ALGORITHM:
        return c_erofs.EROFS_COMPRESSION_ALGORITHM(self.compression_map.h_algorithmtype_head_1)

    def _load_legacy_lcluster(self, logical_cluster_index: int) -> LogicalCluster:
        """A legacy logical cluster is straightforward: it follows after the compression map and padding."""
        offset = self.inode._xattr_offset + self.inode.xattr_size
        offset = ((offset + 7) // 8) * 8
        offset += COMPRESSION_MAP_SIZE + c_erofs.Z_EROFS_VLE_LEGACY_HEADER_PADDING
        offset += len(c_erofs.z_erofs_vle_decompressed_index) * logical_cluster_index
        self.inode.erofs.fh.seek(offset)

        lcluster = c_erofs.z_erofs_vle_decompressed_index(self.inode.erofs.fh)

        type_int = (lcluster.di_advise >> c_erofs.Z_EROFS_VLE_DI_CLUSTER_TYPE_BIT) & (
            (1 << c_erofs.Z_EROFS_VLE_DI_CLUSTER_TYPE_BITS) - 1
        )
        lcluster_type = c_erofs.Z_EROFS_LCLUSTER_TYPE(type_int)

        return LogicalCluster(lcluster_type, lcluster.di_clusterofs, lcluster.di_u.blkaddr, lcluster.di_u.delta)

    def _decode_compacted_bits(self, offset: int, pos: int) -> tuple[int, c_erofs.Z_EROFS_LCLUSTER_TYPE]:
        """Several logical clusters are recorded at the same offset. This function decodes the bits for one."""
        self.inode.erofs.fh.seek(offset + pos // 8)
        v = int.from_bytes(self.inode.erofs.fh.read(4), "little") >> (pos & 7)
        lo = v & 4095  # Lomask is always 4095 for 4K clusters
        lcluster_type = c_erofs.Z_EROFS_LCLUSTER_TYPE((v >> EROFS_LOGICAL_CLUSTER_BITS) & 3)
        return lo, lcluster_type

    def _load_compacted_lcluster(self, logical_cluster_index: int) -> LogicalCluster:
        """Loads a compacted logical cluster, which requires some decoding of the bit-packed format. It's a very rough
        copy of the erofs-utils implementation and can probably be optimized further."""
        if self.compression_map.h_clusterbits_lclusterbits != 0:
            raise NotImplementedError("Only 4K clusters are supported for compacted clusters")

        offset = self.inode._xattr_offset + self.inode.xattr_size
        offset = ((offset + 7) // 8) * 8  # align to 8-byte boundary
        offset += COMPRESSION_MAP_SIZE

        compacted_4b_initial = (32 - offset % 32) // 4
        if compacted_4b_initial == 32 / 4:
            compacted_4b_initial = 0
        if self.compression_map.h_advise & c_erofs.Z_EROFS_ADVISE_COMPACTED_2B:
            total_blocks = math.ceil(self.inode.inode.i_size / self.align)
            compacted_2b = 16 * ((total_blocks - compacted_4b_initial) // 16)

        vcnt = 2
        amortized_shift = 2
        if logical_cluster_index >= compacted_4b_initial:
            offset += compacted_4b_initial * 4
            logical_cluster_index -= compacted_4b_initial

            if logical_cluster_index < compacted_2b:
                amortized_shift = 1
                vcnt = 16
            else:
                offset += compacted_2b * 2
                logical_cluster_index -= compacted_2b

        vcnt_shifted = vcnt << amortized_shift
        encodebits = (vcnt_shifted - 4) * 8 // vcnt

        offset += logical_cluster_index * (2 * amortized_shift)
        offset_in_block = offset % self.align
        cluster_base = (offset_in_block // vcnt_shifted) * vcnt_shifted
        cluster_pos = (offset // self.align) * self.align
        cluster_pos += cluster_base
        i = (offset_in_block - cluster_base) >> amortized_shift

        lo, cluster_type = self._decode_compacted_bits(cluster_pos, i * encodebits)

        if cluster_type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_NONHEAD:
            if lo & c_erofs.Z_EROFS_LI_D0_CBLKCNT:
                # First non-head cluster of a compressed extent
                compressed_blocks = lo & ~c_erofs.Z_EROFS_LI_D0_CBLKCNT
                return LogicalCluster(cluster_type, lo, 0, [compressed_blocks])

            if i + 1 == vcnt:
                lo, previous_lcluster_type = self._decode_compacted_bits(cluster_pos, (i - 1) * encodebits)
                if previous_lcluster_type != c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_NONHEAD:
                    lo = 0
                lo += 1

            # Non-head cluster, the only thing we care about is delta 0
            return LogicalCluster(cluster_type, 0, 0, [lo])

        big_pcluster = self.compression_map.h_advise & c_erofs.Z_EROFS_ADVISE_BIG_PCLUSTER_1
        if not big_pcluster:
            raise NotImplementedError

        nblk = 0
        while i > 0:
            i -= 1
            prev_cluster_lo, prev_cluster_type = self._decode_compacted_bits(cluster_pos, i * encodebits)
            if prev_cluster_type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_NONHEAD:
                if prev_cluster_lo & c_erofs.Z_EROFS_LI_D0_CBLKCNT:
                    i -= 1
                    nblk += prev_cluster_lo & ~c_erofs.Z_EROFS_LI_D0_CBLKCNT
                else:
                    i -= prev_cluster_lo - 2
                continue
            nblk += 1

        self.inode.erofs.fh.seek(cluster_pos + (vcnt_shifted - 4))
        physical_block = int.from_bytes(self.inode.erofs.fh.read(4), "little") + nblk
        return LogicalCluster(cluster_type, lo, physical_block, [])

    def _load_lcluster(self, logical_cluster_index: int) -> LogicalCluster:
        """Loads a logical cluster, selecting the right format."""
        return (
            self._load_compacted_lcluster(logical_cluster_index)
            if self.compacted_clusters
            else self._load_legacy_lcluster(logical_cluster_index)
        )

    def _previous_block_remaining_bytes(self, current_block_idx: int) -> bytes:
        """Given a block index, we want to start reading from the previous block's remaining bytes."""
        needle_idx = current_block_idx - 1
        nonhead_distance_covered = 0

        while needle_idx >= 0:
            previous_lcluster = self._load_lcluster(needle_idx)
            if previous_lcluster.type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_HEAD1:
                num_blocks = self._get_extent_compressed_length(needle_idx)
                physical_block = self.inode.erofs._decompress_block(
                    previous_lcluster.di_u_blkaddr,
                    num_blocks,
                    self.compression_algorithm,
                    legacy_lz4=not self.compacted_clusters,
                )
                reserved_for_this_logical_block = self.align - previous_lcluster.di_clusterofs
                return physical_block[reserved_for_this_logical_block + nonhead_distance_covered :]

            if previous_lcluster.type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_PLAIN:
                self.inode.erofs.fh.seek(self.align * previous_lcluster.di_u_blkaddr)
                physical_block = self.inode.erofs.fh.read(self.align)
                reserved_for_this_logical_block = self.align - previous_lcluster.di_clusterofs
                return physical_block[reserved_for_this_logical_block + nonhead_distance_covered :]

            nonhead_distance_covered += self.align
            needle_idx -= 1

        raise ValueError("No previous data block found")

    def _get_extent_compressed_length(self, logical_cluster_index: int) -> int:
        """Determine how many compressed blocks are used by checking the delta[0] of the next logical cluster, if the
        next cluster is a NONHEAD cluster."""
        if logical_cluster_index >= self.inode.size // self.align:
            # Last block
            return 1
        next_lcluster = self._load_lcluster(logical_cluster_index + 1)
        if next_lcluster.type != c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_NONHEAD:
            # The next block is not NONHEAD and will have its own block address, so this must be a single block extent
            return 1

        return next_lcluster.di_u_delta[0]

    def _read(self, offset: int, length: int) -> bytes:
        """Read and decompress data from the compressed inode for a given offset and length."""
        block_start = offset // self.align
        block_end = (offset + length) // self.align
        blocks_out = []
        for block_idx in range(block_start, block_end):
            lcluster = self._load_lcluster(block_idx)

            wanted_bytes = min(self.align, self.inode.size - (self.align * block_idx))
            block_out = b""
            if lcluster.type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_HEAD1:
                if lcluster.di_clusterofs == 0:
                    # This HEAD cluster is fully contained in one block
                    num_blocks = self._get_extent_compressed_length(block_idx)
                    block_out += self.inode.erofs._decompress_block(
                        lcluster.di_u_blkaddr,
                        num_blocks,
                        self.compression_algorithm,
                        legacy_lz4=not self.compacted_clusters,
                    )[: self.align]
                else:
                    # This HEAD cluster is split between two blocks
                    block_out += self._previous_block_remaining_bytes(block_idx)[:wanted_bytes]
                    if len(block_out) < wanted_bytes:
                        num_blocks = self._get_extent_compressed_length(block_idx)
                        new_block = self.inode.erofs._decompress_block(
                            lcluster.di_u_blkaddr,
                            num_blocks,
                            self.compression_algorithm,
                            legacy_lz4=not self.compacted_clusters,
                        )
                        block_out += new_block[: self.align - lcluster.di_clusterofs]

            elif lcluster.type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_NONHEAD:
                block_out += self._previous_block_remaining_bytes(block_idx)[:wanted_bytes]

            elif lcluster.type == c_erofs.Z_EROFS_LCLUSTER_TYPE.Z_EROFS_LCLUSTER_TYPE_PLAIN:
                if lcluster.di_clusterofs != 0:
                    # PLAIN cluster starts in the previous block
                    block_out += self._previous_block_remaining_bytes(block_idx)[:wanted_bytes]
                if len(block_out) < wanted_bytes:
                    self.inode.erofs.fh.seek(self.align * lcluster.di_u_blkaddr)
                    new_block = self.inode.erofs.fh.read(self.align)
                    block_out += new_block[: self.align - lcluster.di_clusterofs]
            else:
                raise NotImplementedError(f"Not supported cluster type {lcluster.type}")

            blocks_out.append(block_out)

        return b"".join(blocks_out)
