from dissect.cstruct import cstruct

erofs_def = """
// https://github.com/torvalds/linux/blob/master/fs/erofs/erofs_fs.h

#define EROFS_SUPER_OFFSET      1024
#define EROFS_SUPER_MAGIC_V1    0xE0F5E1E2

/* 32 bytes on-disk inode */
#define EROFS_INODE_LAYOUT_V1   0
/* 64 bytes on-disk inode */
#define EROFS_INODE_LAYOUT_V2   1

struct erofs_super_block {
    uint32 magic;                   /* file system magic number */
    uint32 checksum;                /* crc32c to avoid unexpected on-disk overlap */
    uint32 feature_compat;
    uint8 blkszbits;                /* filesystem block size in bit shift */
    uint8 sb_extslots;	            /* superblock size = 128 + sb_extslots * 16 */
    uint16 rootnid_2b;	            /* nid of root directory */
    uint64 inos;                    /* total valid ino # (== f_files - f_favail) */
    uint64 epoch;		            /* base seconds used for compact inodes */
    uint32 fixed_nsec;	            /* fixed nanoseconds for compact inodes */
    uint32 blocks_lo;	            /* blocks count LSB */
    uint32 meta_blkaddr;	        /* start block address of metadata area */
    uint32 xattr_blkaddr;	        /* start block address of shared xattr area */
    char uuid[16];                  /* 128-bit uuid for volume */
    char volume_name[16];           /* volume name */
    uint32 feature_incompat;
    uint16 available_compr_algs;
    uint16 extra_devices;	        /* # of devices besides the primary device */
    uint16 devt_slotoff;	        /* startoff = devt_slotoff * devt_slotsize */
    uint8 dirblkbits;	            /* directory block size in bit shift */
    uint8 xattr_prefix_count;	    /* # of long xattr name prefixes */
    uint32 xattr_prefix_start;	    /* start of long xattr prefixes */
    uint64 packed_nid;	            /* nid of the special packed inode */
    uint8 xattr_filter_reserved;    /* reserved for xattr name filter */
    uint8 reserved[3];
    uint32 build_time;	            /* seconds added to epoch for mkfs time */
    uint64 rootnid_8b;	            /* (48BIT on) nid of root directory */
    uint8 reserved2[8];
};

struct erofs_i_format {
    uint16  inode_version:1;
    uint16  inode_data_layout:3;
}

struct erofs_inode {
    erofs_i_format i_advise;
    uint16 i_xattr_icount;
    uint16 i_mode;
    uint16 i_nlink;
    uint32 i_size;
    uint32 reserved;
    uint32 i_u;
    uint32 i_ino;
    uint16 i_uid;
    uint16 i_gid;
    uint32 i_checksum;
};

struct erofs_inode_extended {
    erofs_i_format i_advise;
    uint16 i_xattr_icount;
    uint16 i_mode;
    uint16 i_reserved;
    uint64 i_size;
    uint32 i_u;
    uint32 i_ino;
    uint32 i_uid;
    uint32 i_gid;
    uint64 i_mtime;
    uint32 i_mtime_nsec;
    uint32 i_nlink;
    char i_reserved2[16];
}

struct erofs_dir_entry {
    uint64 inode;
    int16 name_offset;
    uint8 file_type;
    uint8 reserved;
};

enum EROFS_DATA_MAPPING {
    EROFS_INODE_FLAT_PLAIN,
    EROFS_INODE_COMPRESSED_FULL,
    EROFS_INODE_FLAT_INLINE,
    EROFS_INODE_COMPRESSED_COMPACT,
    EROFS_INODE_CHUNK_BASED,
    EROFS_INODE_DATALAYOUT_MAX
};

/* available compression algorithm types (for h_algorithmtype) */
enum EROFS_COMPRESSION_ALGORITHM {
    Z_EROFS_COMPRESSION_LZ4,
    Z_EROFS_COMPRESSION_LZMA,
    Z_EROFS_COMPRESSION_DEFLATE,
    Z_EROFS_COMPRESSION_ZSTD,
    Z_EROFS_COMPRESSION_MAX
};

enum Z_EROFS_LCLUSTER_TYPE {
    Z_EROFS_LCLUSTER_TYPE_PLAIN
    Z_EROFS_LCLUSTER_TYPE_HEAD1
    Z_EROFS_LCLUSTER_TYPE_NONHEAD
    Z_EROFS_LCLUSTER_TYPE_HEAD2
    Z_EROFS_LCLUSTER_TYPE_MAX
};

#define Z_EROFS_VLE_DI_CLUSTER_TYPE_BITS        2
#define Z_EROFS_VLE_DI_CLUSTER_TYPE_BIT         0

/* Name indexes */
#define EROFS_XATTR_INDEX_USER              1
#define EROFS_XATTR_INDEX_POSIX_ACL_ACCESS  2
#define EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT 3
#define EROFS_XATTR_INDEX_TRUSTED           4
#define EROFS_XATTR_INDEX_LUSTRE            5
#define EROFS_XATTR_INDEX_SECURITY          6

#define XATTR_HURD_PREFIX                   "gnu."
#define XATTR_SECURITY_PREFIX               "security."
#define XATTR_SYSTEM_PREFIX                 "system."
#define XATTR_TRUSTED_PREFIX                "trusted."
#define XATTR_USER_PREFIX                   "user."
#define XATTR_ENCRYPTION_PREFIX             "encryption."
#define XATTR_POSIX_ACL_ACCESS              "posix_acl_access"
#define XATTR_POSIX_ACL_DEFAULT             "posix_acl_default"

struct erofs_xattr_ibody_header {
    uint32  h_name_filter;
    uint8   h_shared_count;
    uint8   h_reserved2[7];
    uint32  h_shared_xattrs[h_shared_count];
};

/* xattr entry (for both inline & shared xattrs) */
struct erofs_xattr_entry {
    uint8   e_name_len;
    uint8   e_name_index;
    uint16  e_value_size;
    char    e_name[e_name_len];
    char    e_value[e_value_size];
};

struct z_erofs_map_header {
    uint32	h_reserved1;
    uint16	h_advise;
    /*
     * bit 0-3 : algorithm type of head 1 (logical cluster type 01);
     * bit 4-7 : algorithm type of head 2 (logical cluster type 11).
    */
    uint8	h_algorithmtype_head_1:4;
    uint8	h_algorithmtype_head_2:4;
    /*
     * bit 0-2 : logical cluster bits - 12, e.g. 0 for 4096;
     * bit 3-4 : (physical - logical) cluster bits of head 1:
     *       For example, if logical clustersize = 4096, 1 for 8192.
     * bit 5-7 : (physical - logical) cluster bits of head 2.
     */
     uint8 h_clusterbits_lclusterbits:3;
     uint8 h_pclusterbits_head1:2;
     uint8 h_pclusterbits_head2:3;
};

#define Z_EROFS_ADVISE_COMPACTED_2B_BIT     0x0000
#define Z_EROFS_ADVISE_COMPACTED_2B			0x0001
#define Z_EROFS_ADVISE_BIG_PCLUSTER_1		0x0002
#define Z_EROFS_ADVISE_BIG_PCLUSTER_2		0x0004
#define Z_EROFS_ADVISE_INLINE_PCLUSTER		0x0008
#define Z_EROFS_ADVISE_INTERLACED_PCLUSTER	0x0010
#define Z_EROFS_ADVISE_FRAGMENT_PCLUSTER	0x0020

/*
 * D0_CBLKCNT will be marked _only_ at the 1st non-head lcluster to store the
 * compressed block count of a compressed extent (in logical clusters, aka.
 * block count of a pcluster).
*/
#define Z_EROFS_LI_D0_CBLKCNT		(1 << 11)

struct z_erofs_vle_decompressed_index {
    uint16 di_advise;
    /* where to decompress in the head cluster */
    uint16 di_clusterofs;

    union {
        /* for the head cluster */
        uint32 blkaddr;
        /*
         * for the rest clusters
         * eg. for 4k page-sized cluster, maximum 4K*64k = 256M)
         * [0] - pointing to the head cluster
         * [1] - pointing to the tail cluster
         */
        uint16 delta[2];
    } di_u;
};

#define Z_EROFS_VLE_LEGACY_HEADER_PADDING       8
#define EROFS_FEATURE_INCOMPAT_LZ4_0PADDING	    0x00000001
"""

c_erofs = cstruct().load(erofs_def)

XATTR_NAME_MAP = {
    c_erofs.EROFS_XATTR_INDEX_USER: c_erofs.XATTR_USER_PREFIX,
    c_erofs.EROFS_XATTR_INDEX_POSIX_ACL_ACCESS: c_erofs.XATTR_POSIX_ACL_ACCESS,
    c_erofs.EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT: c_erofs.XATTR_POSIX_ACL_DEFAULT,
    c_erofs.EROFS_XATTR_INDEX_TRUSTED: c_erofs.XATTR_TRUSTED_PREFIX,
    c_erofs.EROFS_XATTR_INDEX_SECURITY: c_erofs.XATTR_SECURITY_PREFIX,
}

COMPACT_INODE_SIZE = len(c_erofs.erofs_inode)
EXTENDED_INODE_SIZE = len(c_erofs.erofs_inode_extended)
DIR_ENTRY_SIZE = len(c_erofs.erofs_dir_entry)
COMPRESSION_MAP_SIZE = len(c_erofs.z_erofs_map_header)
