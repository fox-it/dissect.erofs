from __future__ import annotations

from hashlib import md5
from typing import BinaryIO

from dissect.erofs import EROFS


def test_erofs(image: BinaryIO) -> None:
    assert EROFS.detect_erofs(image) is True
    erofs = EROFS(image)
    assert sorted(erofs.get("/").listdir().keys()) == [
        ".",
        "..",
        "apex",
        "bin",
        "build.prop",
        "etc",
        "lib",
        "lib64",
        "odm",
        "odm_dlkm",
        "overlay",
        "usr",
        "vendor_dlkm",
    ]

    # EROFS_INODE_LAYOUT_INLINE
    notice = erofs.get("/etc/NOTICE.xml.gz")
    assert notice.inode.i_advise.inode_data_layout == 2
    assert notice.size == 138987
    assert md5(notice.open().read()).hexdigest() == "e4ac5d3d1fc34ea5cd9a57dda2c8a9b4"
    assert notice.nlink == 1
    assert notice.gid == 0
    assert notice.uid == 0
    assert notice.is_file()

    # Shared xattr
    assert erofs.get("/bin").xattr == {"security.selinux": b"u:object_r:vendor_file:s0"}

    # Symlink
    zcat = erofs.get("/bin/zcat")
    assert zcat.is_symlink()
    assert zcat.link == "toybox_vendor"

    # Compressed, and custom xattr
    toybox = erofs.get("/bin/toybox_vendor")
    assert toybox.inode.i_advise.inode_data_layout == 3
    assert md5(toybox.open().read()).hexdigest() == "a3628f1cd6765c5b0f3f07555bcf6283"
    assert toybox.xattr == {"security.selinux": b"u:object_r:vendor_toolbox_exec:s0"}

    # Largest file in the image
    neural_networks = erofs.get("/apex/com.android.hardware.neuralnetworks.apex")
    assert neural_networks.inode.i_advise.inode_data_layout == 3
    assert neural_networks.size == 13959168
    assert md5(neural_networks.open().read()).hexdigest() == "32821b8a8a677c49acd9d1a911bf4322"


def test_legacy_compression(legacy_image: BinaryIO) -> None:
    assert EROFS.detect_erofs(legacy_image) is True
    erofs = EROFS(legacy_image)
    entry = erofs.get("/Apollo_11.html")
    assert len(entry.inode) == 64
    assert entry.inode.i_advise.inode_data_layout == 1
    stream = entry.open()
    stream.seek(787895)
    assert stream.read(44) == b"It's different but it's very pretty out here"
    stream.seek(0)
    assert md5(stream.read()).hexdigest() == "be0107f993e925f1c3efb1048653d766"

    # Plain layout
    entry = erofs.get("/certinstaller.vdex")
    assert entry.inode.i_advise.inode_data_layout == 0
    stream = entry.open()
    assert md5(stream.read()).hexdigest() == "9b893617181edb745b4c9537b694078b"
