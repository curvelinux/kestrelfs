/* SPDX-License-Identifier: 0BSD */
/*
 * KestrelFS (kestrel) v1.1 on-disk format and UAPI definitions.
 *
 * Shared verbatim between the Linux 6.12 LTS kernel module and C11 userspace
 * tools. All multi-byte on-disk integers are little-endian and every struct
 * is explicitly packed with compile-time size assertions.
 */
#ifndef _KFS_FORMAT_H
#define _KFS_FORMAT_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/build_bug.h>
#include <linux/ioctl.h>
#include <asm/byteorder.h>
#define KFS_STATIC_ASSERT(expr, msg)	static_assert(expr, msg)
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(__linux__)
#include <linux/types.h>
#include <linux/ioctl.h>
#else
typedef uint8_t		__u8;
typedef uint16_t	__u16;
typedef uint32_t	__u32;
typedef uint64_t	__u64;
typedef uint16_t	__le16;
typedef uint32_t	__le32;
typedef uint64_t	__le64;
#endif
#define KFS_STATIC_ASSERT(expr, msg)	_Static_assert(expr, msg)

#ifndef __packed
#define __packed			__attribute__((__packed__))
#endif
#endif /* __KERNEL__ */

/* Portable little-endian conversion helpers usable in kernel and userspace. */
#ifdef __KERNEL__
static inline __le16 kfs_cpu_to_le16(__u16 v) { return cpu_to_le16(v); }
static inline __le32 kfs_cpu_to_le32(__u32 v) { return cpu_to_le32(v); }
static inline __le64 kfs_cpu_to_le64(__u64 v) { return cpu_to_le64(v); }
static inline __u16 kfs_le16_to_cpu(__le16 v) { return le16_to_cpu(v); }
static inline __u32 kfs_le32_to_cpu(__le32 v) { return le32_to_cpu(v); }
static inline __u64 kfs_le64_to_cpu(__le64 v) { return le64_to_cpu(v); }
#else
static inline __u16 kfs_bswap16(__u16 v)
{
	return (__u16)((v >> 8) | (v << 8));
}

static inline __u32 kfs_bswap32(__u32 v)
{
	return ((v & 0x000000FFU) << 24) |
	       ((v & 0x0000FF00U) << 8)  |
	       ((v & 0x00FF0000U) >> 8)  |
	       ((v & 0xFF000000U) >> 24);
}

static inline __u64 kfs_bswap64(__u64 v)
{
	return ((v & 0x00000000000000FFULL) << 56) |
	       ((v & 0x000000000000FF00ULL) << 40) |
	       ((v & 0x0000000000FF0000ULL) << 24) |
	       ((v & 0x00000000FF000000ULL) << 8)  |
	       ((v & 0x000000FF00000000ULL) >> 8)  |
	       ((v & 0x0000FF0000000000ULL) >> 24) |
	       ((v & 0x00FF000000000000ULL) >> 40) |
	       ((v & 0xFF00000000000000ULL) >> 56);
}

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
static inline __le16 kfs_cpu_to_le16(__u16 v) { return kfs_bswap16(v); }
static inline __le32 kfs_cpu_to_le32(__u32 v) { return kfs_bswap32(v); }
static inline __le64 kfs_cpu_to_le64(__u64 v) { return kfs_bswap64(v); }
static inline __u16 kfs_le16_to_cpu(__le16 v) { return kfs_bswap16(v); }
static inline __u32 kfs_le32_to_cpu(__le32 v) { return kfs_bswap32(v); }
static inline __u64 kfs_le64_to_cpu(__le64 v) { return kfs_bswap64(v); }
#else
static inline __le16 kfs_cpu_to_le16(__u16 v) { return v; }
static inline __le32 kfs_cpu_to_le32(__u32 v) { return v; }
static inline __le64 kfs_cpu_to_le64(__u64 v) { return v; }
static inline __u16 kfs_le16_to_cpu(__le16 v) { return v; }
static inline __u32 kfs_le32_to_cpu(__le32 v) { return v; }
static inline __u64 kfs_le64_to_cpu(__le64 v) { return v; }
#endif
#endif /* __KERNEL__ */

/* Volume geometry and fixed addresses. */
#define KFS_FORMAT_MAJOR_VER		1U
#define KFS_FORMAT_MINOR_VER		1U

#define KFS_BLOCK_SHIFT			12U
#define KFS_BLOCK_SIZE			(1U << KFS_BLOCK_SHIFT)	/* 4096 */
#define KFS_BLOCKS_PER_SEG_SHIFT	9U
#define KFS_BLOCKS_PER_SEG		(1U << KFS_BLOCKS_PER_SEG_SHIFT) /* 512 */
#define KFS_SEG_SIZE			(KFS_BLOCK_SIZE * KFS_BLOCKS_PER_SEG) /* 2 MiB */

#define KFS_SB_SIZE			3072U
#define KFS_SB0_OFFSET			1024U
#define KFS_SB1_OFFSET			4096U
#define KFS_SB_CSUM_OFFSET		3064U

#define KFS_MIN_CP_SEGS			4U
#define KFS_MAX_CURSEGS			6U

/* Reserved system node/inode numbers; NID 0 is always invalid. */
#define KFS_INVALID_NID			0ULL
#define KFS_META_INO			1ULL
#define KFS_NODE_INO			2ULL
#define KFS_ROOT_INO			3ULL
#define KFS_FIRST_FREE_NID		4ULL

/*
 * Block 0 belongs to Region 0 (boot pad + SB0), so 0 is never a valid Main
 * Area address. KFS_NEW_BLKADDR marks a delalloc or unassigned logical block.
 */
#define KFS_NULL_BLKADDR		0ULL
#define KFS_NEW_BLKADDR			(~0ULL)

/* Magics and checksum algorithm identifiers. */
#define KFS_MAGIC_SB			0x4B465331U	/* "KFS1" */
#define KFS_MAGIC_META			0x4B4D4554U	/* "KMET" */
#define KFS_MAGIC_XATTR			0x4B584154U	/* "KXAT" */

#define KFS_CSUM_XXH64_CRC32C		1U	/* XXH64 metadata, CRC32C data */

/* Fold 64-bit volume csum_seed into 32-bit initial CRC32C state. */
static inline __u32 kfs_data_csum_seed(__u64 csum_seed)
{
	return (__u32)csum_seed ^ (__u32)(csum_seed >> 32);
}

/* Self-describing metadata block types (kfs_meta_hdr.blk_type). */
enum kfs_blk_type {
	KFS_BLK_CP_HDR		= 1,
	KFS_BLK_CP_FTR		= 2,
	KFS_BLK_CP_SSA		= 3,	/* Reserved type ID; CP SSA blocks are raw 4K arrays */
	KFS_BLK_CP_BITMAP	= 4,	/* Overflow/delta SIT & NIT version bitmaps */
	KFS_BLK_CP_ORPHAN	= 5,	/* Unlinked-but-open inode numbers */
	KFS_BLK_SIT		= 6,
	KFS_BLK_NIT		= 7,
	KFS_BLK_INODE		= 8,
	KFS_BLK_EXT_NODE	= 9,
	KFS_BLK_CSUM		= 10,	/* Per-4KiB-block data CRC32C array */
	KFS_BLK_DIR		= 11,
	KFS_BLK_XATTR		= 12,
	KFS_BLK_TX_DENTRY	= 13,	/* RFR atomic namespace micro-transaction */
};

/* Flags in kfs_meta_hdr.flags. */
#define KFS_META_TX_COMMIT		(1U << 0)	/* Closes RFR tx_id */
#define KFS_META_COLD_HINT		(1U << 1)	/* Relocated by GC */
#define KFS_META_SEALED_CP		(1U << 2)	/* Flushed by CP Phase 2 */

/*
 * Universal 64-byte header at offset 0 of every self-describing 4 KiB
 * metadata block. Checksum is seeded XXH64(sb.csum_seed, blk[0..39] || blk[48..4095]).
 */
struct kfs_meta_hdr {
	__le32 magic;		/* [0..3]   KFS_MAGIC_META */
	__le16 blk_type;	/* [4..5]   enum kfs_blk_type */
	__le16 flags;		/* [6..7]   KFS_META_* */
	__le64 cp_ver;		/* [8..15]  Active checkpoint generation */
	__le64 blk_addr;	/* [16..23] Self physical blk_t (misdirect guard) */
	__le64 next_blkaddr;	/* [24..31] Next physical blk_t in node log */
	__le64 owner_nid;	/* [32..39] Self NID (or parent ino for dir) */
	__le64 csum;		/* [40..47] Seeded hash over [0..39]+[48..4095] */
	__le64 tx_id;		/* [48..55] RFR transaction ID (0 if CP-only) */
	__le32 tx_seq;		/* [56..59] 0-based index within tx_id */
	__le32 tx_total;	/* [60..63] Total blocks in tx_id (on TX_COMMIT) */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_meta_hdr) == 64, "kfs_meta_hdr must be 64B");

#define KFS_META_CSUM_OFF		40U
#define KFS_META_CSUM_END		48U

/* Feature bitmasks in kfs_super_block. */
#define KFS_FEAT_COMPAT_QUOTA_RSVD	(1ULL << 0)	/* Reserved v1.1+ */

#define KFS_FEAT_RO_CSUM_DATA		(1ULL << 0)	/* Per-4KiB data CRC32C */

#define KFS_FEAT_INCOMPAT_ZONED		(1ULL << 0)	/* Hybrid zoned layout */
#define KFS_FEAT_INCOMPAT_COMPDEV	(1ULL << 1)	/* Companion meta device */
#define KFS_FEAT_INCOMPAT_CASEFOLD_RSVD	(1ULL << 2)	/* Reserved v1.1+ */
#define KFS_FEAT_INCOMPAT_FSCRYPT_RSVD	(1ULL << 3)	/* Reserved v1.1+ */
#define KFS_FEAT_INCOMPAT_COMPRESS_RSVD	(1ULL << 4)	/* Reserved v1.1+ */

#define KFS_FEAT_RO_COMPAT_SUPP		(KFS_FEAT_RO_CSUM_DATA)
#define KFS_FEAT_INCOMPAT_SUPP		(KFS_FEAT_INCOMPAT_ZONED | \
					 KFS_FEAT_INCOMPAT_COMPDEV)

/* Superblock error_behavior policies. */
#define KFS_ERR_REMOUNT_RO		1U
#define KFS_ERR_CONTINUE		2U
#define KFS_ERR_PANIC			3U

/*
 * Superblock stored at SB0 (byte 1024), SB1 (byte 4096), and SB2 (final 4 KiB
 * block of device on conventional volumes). csum_seed is xxh64(uuid, 16, 0).
 */
struct kfs_super_block {
	__le32 magic;			/* [0..3]     KFS_MAGIC_SB */
	__le16 major_ver;		/* [4..5]     1 */
	__le16 minor_ver;		/* [6..7]     1 */
	__le32 log_blocksize;		/* [8..11]    12 (4096 bytes) */
	__le32 log_blocks_per_seg;	/* [12..15]   9 (512 blocks = 2 MiB) */
	__le32 segs_per_sec;		/* [16..19]   >= 1 */
	__le32 secs_per_zone;		/* [20..23]   >= 1 */

	__le64 total_blocks;		/* [24..31]   Total blocks in volume */
	__le64 total_segments;		/* [32..39]   Total segments */
	__le64 cp_blkaddr;		/* [40..47]   Start of Checkpoint area */
	__le64 sit_blkaddr;		/* [48..55]   Start of SIT area */
	__le64 nit_blkaddr;		/* [56..63]   Start of NIT area */
	__le64 ssa_blkaddr;		/* [64..71]   Start of SSA area */
	__le64 main_blkaddr;		/* [72..79]   Start of Main Area */

	__le32 segment_count_cp;	/* [80..83]   CP0 + CP1 segments */
	__le32 segment_count_sit;	/* [84..87]   SIT segments (2 slots) */
	__le32 segment_count_nit;	/* [88..91]   NIT segments (2 slots) */
	__le32 segment_count_ssa;	/* [92..95]   SSA segments */
	__le64 segment_count_main;	/* [96..103]  Main Area segments */

	__le64 root_ino;		/* [104..111] Root inode (default: 3) */
	__le64 meta_ino;		/* [112..119] Reserved system inode (1) */
	__le64 max_nid;			/* [120..127] Addressable NID capacity */

	__le64 feature_compat;		/* [128..135] */
	__le64 feature_incompat;	/* [136..143] */
	__le64 feature_ro_compat;	/* [144..151] */

	__u8   uuid[16];		/* [152..167] RFC 4122 volume UUID */
	__u8   label[64];		/* [168..231] UTF-8 NUL-padded label */
	__le64 hash_seed[2];		/* [232..247] 128-bit SipHash dir key */
	__le64 csum_seed;		/* [248..255] xxh64(uuid, 16, 0) */
	__le64 mkfs_time;		/* [256..263] Creation UTC seconds */

	__le32 csum_type;		/* [264..267] KFS_CSUM_XXH64_CRC32C */
	__le32 active_heads;		/* [268..271] 2, 4, or 6 open heads */
	__le32 gc_min_free_pct;		/* [272..275] Foreground GC trigger (5) */
	__le32 ipu_threshold_pct;	/* [276..279] IPU free-% threshold (15) */
	__le32 error_behavior;		/* [280..283] KFS_ERR_* */
	__le32 reserved_segs_op;	/* [284..287] Hard OP reserve segments */
	__le64 companion_meta_uuid[2];	/* [288..303] ZNS companion binding */

	__u8   reserved[2760];		/* [304..3063] Zero-filled */
	__le64 csum;			/* [3064..3071] Hash over [0..3063] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_super_block) == 3072,
		  "kfs_super_block must be 3072B");

/* Open log head indices. */
enum kfs_curseg_type {
	CURSEG_HOT_DATA		= 0,
	CURSEG_WARM_DATA	= 1,
	CURSEG_COLD_DATA	= 2,
	CURSEG_HOT_NODE		= 3,
	CURSEG_WARM_NODE	= 4,
	CURSEG_COLD_NODE	= 5,
};

#define KFS_CURSEG_DATA_COUNT		3U
#define KFS_CURSEG_NODE_COUNT		3U

/* Flags in kfs_checkpoint.ckpt_flags. */
#define KFS_CP_UMOUNT_FLAG		(1U << 0)
#define KFS_CP_ORPHAN_FLAG		(1U << 1)
#define KFS_CP_FSCK_NEEDED_FLAG		(1U << 2)
#define KFS_CP_COMPACT_BITMAP		(1U << 3)
#define KFS_CP_ERROR_FLAG		(1U << 4)

struct kfs_curseg_disk {
	__le64 segno;		/* [0..7]   Active Main Area segment index */
	__le16 next_blkoff;	/* [8..9]   Next append offset [0..511] */
	__le16 flags;		/* [10..11] Active head flags */
	__le32 reserved;	/* [12..15] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_curseg_disk) == 16,
		  "kfs_curseg_disk must be 16B");

/*
 * ABI fix vs. draft spec text: fields [0..255] occupy 256 bytes, so
 * inline_bitmaps spans 3840 bytes (not 3760) to fill the exact 4096-byte
 * checkpoint header block without hidden padding.
 */
#define KFS_CP_INLINE_BITMAP_BYTES	3840U

struct kfs_checkpoint {
	struct kfs_meta_hdr hdr;			/* [0..63]   64B */
	__le64 user_block_count;			/* [64..71] */
	__le64 valid_block_count;			/* [72..79] */
	__le64 valid_node_count;			/* [80..87] */
	__le64 valid_inode_count;			/* [88..95] */
	__le64 free_segment_count;			/* [96..103] */
	__le64 prefree_segment_count;			/* [104..111] */
	__le64 next_free_nid_hint;			/* [112..119] */
	__le64 last_tx_id;				/* [120..127] */
	__le64 elapsed_time;				/* [128..135] */
	__le32 ckpt_flags;				/* [136..139] */
	__le32 pack_blocks;				/* [140..143] */
	__le32 active_ssa_blocks;			/* [144..147] */
	__le32 sit_ver_bitmap_bytes;			/* [148..151] */
	__le32 nit_ver_bitmap_bytes;			/* [152..155] */
	__le32 orphan_blocks;				/* [156..159] */
	struct kfs_curseg_disk curseg[KFS_MAX_CURSEGS];	/* [160..255] 96B */
	__u8   inline_bitmaps[KFS_CP_INLINE_BITMAP_BYTES]; /* [256..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_checkpoint) == 4096,
		  "kfs_checkpoint must be 4096B");

/*
 * Checkpoint footer written last with REQ_PREFLUSH | REQ_FUA.
 * pack_csum is the streaming XXH64(sb.csum_seed) across all preceding
 * (pack_blocks - 1) raw 4 KiB blocks in the pack, including active SSA blocks.
 */
struct kfs_cp_ftr {
	struct kfs_meta_hdr hdr;	/* [0..63]   blk_type = KFS_BLK_CP_FTR */
	__le64 cp_ver;			/* [64..71]  Mirrors cp.hdr.cp_ver */
	__le32 pack_blocks;		/* [72..75]  Mirrors cp.pack_blocks */
	__le32 ckpt_flags;		/* [76..79]  Mirrors cp.ckpt_flags */
	__le64 pack_csum;		/* [80..87]  Cumulative hash of pack */
	__le32 bitmap_blocks;		/* [88..91]  Count of CP_BITMAP blocks */
	__le32 orphan_blocks;		/* [92..95]  Mirrors cp.orphan_blocks */
	__u8   reserved[4000];		/* [96..4095] Zero-filled */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_cp_ftr) == 4096,
		  "kfs_cp_ftr must be 4096B");

#define KFS_ORPHANS_PER_BLOCK		502U

struct kfs_cp_orphan {
	struct kfs_meta_hdr hdr;		/* [0..63]   KFS_BLK_CP_ORPHAN */
	__le32 entry_count;			/* [64..67]  <= 502 */
	__le32 block_index;			/* [68..71]  0-based index */
	__le32 block_count;			/* [72..75]  Total orphan blks */
	__le32 reserved;			/* [76..79] */
	__le64 inos[KFS_ORPHANS_PER_BLOCK];	/* [80..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_cp_orphan) == 4096,
		  "kfs_cp_orphan must be 4096B");

#define KFS_CP_BITMAP_SIT		0U
#define KFS_CP_BITMAP_NIT		1U
#define KFS_CP_BITMAP_DATA_BYTES	4016U

struct kfs_cp_bitmap {
	struct kfs_meta_hdr hdr;		/* [0..63]   KFS_BLK_CP_BITMAP */
	__le32 bitmap_type;			/* [64..67]  SIT=0, NIT=1 */
	__le32 byte_offset;			/* [68..71]  Logical byte off */
	__le32 valid_bytes;			/* [72..75]  <= 4016 */
	__le32 reserved;			/* [76..79] */
	__u8   data[KFS_CP_BITMAP_DATA_BYTES];	/* [80..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_cp_bitmap) == 4096,
		  "kfs_cp_bitmap must be 4096B");

/* Segment lifecycle state machine (PREFREE -> FREE only after CP N+1). */
enum kfs_seg_state {
	KFS_SEG_FREE	= 0,
	KFS_SEG_ACTIVE	= 1,
	KFS_SEG_SEALED	= 2,
	KFS_SEG_PREFREE	= 3,
};

#define KFS_SEG_GC_LOCKED		(1U << 0)
#define KFS_SEG_ZNS_FULL		(1U << 1)

/*
 * Writer-side RFR node-log hop policy (kfs_alloc_from_curseg):
 *   - next_blkaddr is the immediately following block of the current segment, or
 *   - block 0 of a different Main Area segment after the current segment filled.
 * Recovery may enter a successor only when its checkpoint SIT state is FREE
 * (the allocator claims free_segmap only) or PREFREE (empty, CP N+1 barrier).
 * SEALED/ACTIVE destinations, non-block-0 jumps, and intra-segment skips fail.
 */
static inline bool kfs_rfr_seg_reset_ok(__u8 state)
{
	return state == KFS_SEG_FREE || state == KFS_SEG_PREFREE;
}

static inline bool kfs_rfr_node_hop_ok(__u64 main_blkaddr,
				       __u64 segment_count_main,
				       __u64 cur_blk,
				       __u64 next_blk,
				       __u8 next_seg_state)
{
	__u64 main_blks, cur_rel, next_rel, cur_seg, next_seg;
	__u16 cur_off, next_off;

	if (next_blk == KFS_NULL_BLKADDR || segment_count_main == 0)
		return false;
	if (cur_blk < main_blkaddr || next_blk < main_blkaddr)
		return false;

	main_blks = segment_count_main << KFS_BLOCKS_PER_SEG_SHIFT;
	cur_rel = cur_blk - main_blkaddr;
	next_rel = next_blk - main_blkaddr;
	if (cur_rel >= main_blks || next_rel >= main_blks)
		return false;

	cur_seg = cur_rel >> KFS_BLOCKS_PER_SEG_SHIFT;
	next_seg = next_rel >> KFS_BLOCKS_PER_SEG_SHIFT;
	cur_off = (__u16)(cur_rel & (KFS_BLOCKS_PER_SEG - 1U));
	next_off = (__u16)(next_rel & (KFS_BLOCKS_PER_SEG - 1U));

	if (next_seg == cur_seg)
		return next_blk == cur_blk + 1ULL;

	if (cur_off != (KFS_BLOCKS_PER_SEG - 1U) || next_off != 0)
		return false;
	return kfs_rfr_seg_reset_ok(next_seg_state);
}

#define KFS_SIT_ENTRIES_PER_BLOCK	42U
#define KFS_SIT_BITMAP_BYTES		64U	/* 512 blocks / 8 */

struct kfs_sit_entry {
	__le16 valid_blocks;			/* [0..1]   [0..512] live blks */
	__u8   seg_type;			/* [2]      enum kfs_curseg_type */
	__u8   state;				/* [3]      enum kfs_seg_state */
	__le32 flags;				/* [4..7]   KFS_SEG_* */
	__le64 mtime;				/* [8..15]  Weighted avg mtime */
	__le64 ssa_csum;			/* [16..23] Hash of 2 SSA blks */
	__le64 seal_cp_ver;			/* [24..31] CP gen when sealed */
	__u8   valid_bitmap[KFS_SIT_BITMAP_BYTES]; /* [32..95] 512 bits */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_sit_entry) == 96,
		  "kfs_sit_entry must be 96B");

struct kfs_sit_block {
	struct kfs_meta_hdr hdr;				/* [0..63] */
	struct kfs_sit_entry entries[KFS_SIT_ENTRIES_PER_BLOCK]; /* [64..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_sit_block) == 4096,
		  "kfs_sit_block must be 4096B");

/* Node Indirection Table (dual-slot shadow paged). */
#define KFS_NIT_ENTRIES_PER_BLOCK	168U
#define KFS_NIT_FLAG_PREFREE		(1U << 0)

struct kfs_nit_entry {
	__le64 ino;		/* [0..7]   Owning inode (0 = free/prefree) */
	__le64 blk_addr;	/* [8..15]  Physical blk_t in Main Area */
	__le32 gen;		/* [16..19] Incremented on post-CP recycle */
	__le32 flags;		/* [20..23] KFS_NIT_FLAG_* */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_nit_entry) == 24,
		  "kfs_nit_entry must be 24B");

struct kfs_nit_block {
	struct kfs_meta_hdr hdr;				/* [0..63] */
	struct kfs_nit_entry entries[KFS_NIT_ENTRIES_PER_BLOCK]; /* [64..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_nit_block) == 4096,
		  "kfs_nit_block must be 4096B");

/*
 * Segment Summary Area (SSA): 512 x 16B entries = 8192B = exactly 2 blocks
 * per segment. SSA blocks carry no per-block kfs_meta_hdr; integrity is
 * verified by sit_entry.ssa_csum (over both blocks) when SEALED in Region 4,
 * and by kfs_cp_ftr.pack_csum while ACTIVE inside the CP pack.
 */
#define KFS_SSA_ENTRIES_PER_BLOCK	256U
#define KFS_SSA_BLOCKS_PER_SEG		2U
#define KFS_SSA_ENTRIES_PER_SEG		512U

#define KFS_SSA_OFS_MASK		((1ULL << 56) - 1)
#define KFS_SSA_TYPE_SHIFT		56U
#define KFS_SSA_TYPE_DATA		0U
#define KFS_SSA_TYPE_NODE		1U
#define KFS_SSA_TYPE_DIR		2U

struct kfs_ssa_entry {
	__le64 nid;		/* [0..7]  Owning ino (data) or self NID (node) */
	__le64 ofs_and_flags;	/* [8..15] [0..55]: logical blk, [56..63]: type */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_ssa_entry) == 16,
		  "kfs_ssa_entry must be 16B");

struct kfs_ssa_block {
	struct kfs_ssa_entry entries[KFS_SSA_ENTRIES_PER_BLOCK]; /* [0..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_ssa_block) == 4096,
		  "kfs_ssa_block must be 4096B");

static inline __u64 kfs_ssa_pack(__u64 logical_blk, __u8 type)
{
	return (logical_blk & KFS_SSA_OFS_MASK) |
	       ((__u64)type << KFS_SSA_TYPE_SHIFT);
}

static inline __u64 kfs_ssa_ofs(__u64 ofs_and_flags)
{
	return ofs_and_flags & KFS_SSA_OFS_MASK;
}

static inline __u8 kfs_ssa_type(__u64 ofs_and_flags)
{
	return (__u8)(ofs_and_flags >> KFS_SSA_TYPE_SHIFT);
}

/* 48-bit logical NID + 16-bit reuse generation packed into one __le64. */
#define KFS_NID_MASK			((1ULL << 48) - 1)
#define KFS_NID_GEN_SHIFT		48U
#define KFS_NID_GEN_MASK		0xFFFFU

static inline __u64 kfs_nid_gen_pack(__u64 nid, __u16 gen)
{
	return (nid & KFS_NID_MASK) | ((__u64)gen << KFS_NID_GEN_SHIFT);
}

static inline __u64 kfs_nid_gen_nid(__u64 nid_gen)
{
	return nid_gen & KFS_NID_MASK;
}

static inline __u16 kfs_nid_gen_gen(__u64 nid_gen)
{
	return (__u16)(nid_gen >> KFS_NID_GEN_SHIFT);
}

/*
 * True when nid can be stored in an index_bits-wide unsigned index.
 * Kernel nit_xa keys, node_inode page-cache offsets, and VFS i_ino are
 * unsigned long / pgoff_t, which are 32-bit on 32-bit kernels. 48-bit
 * NIDs therefore require a 64-bit index; truncating would alias distinct
 * nodes onto the same cache slot.
 */
static inline bool kfs_nid_fits_index_bits(__u64 nid, unsigned int index_bits)
{
	if (index_bits < 1U || index_bits > 64U)
		return false;
	if (index_bits == 64U)
		return true;
	return nid < (1ULL << index_bits);
}

/*
 * Addressable NIDs are 0 .. max_nid-1. max_nid itself is an exclusive
 * bound and need not fit in the index type.
 */
static inline bool kfs_max_nid_fits_index_bits(__u64 max_nid,
					      unsigned int index_bits)
{
	if (max_nid <= KFS_FIRST_FREE_NID)
		return false;
	return kfs_nid_fits_index_bits(max_nid - 1ULL, index_bits);
}

/* Inode flags (kfs_inode.flags). */
#define KFS_INODE_INLINE_DATA		(1ULL << 0)
#define KFS_INODE_INLINE_DENTRY		(1ULL << 1)
#define KFS_INODE_INLINE_XATTR		(1ULL << 2)
#define KFS_INODE_DATA_CSUM		(1ULL << 3) /* Enforces CoW; disables IPU */
#define KFS_INODE_IMMUTABLE		(1ULL << 4)
#define KFS_INODE_APPEND		(1ULL << 5)
#define KFS_INODE_NOCOW_IPU		(1ULL << 6) /* Allowed only if !DATA_CSUM */

#define KFS_INODE_PAYLOAD_SIZE		3840U
#define KFS_INLINE_XATTR_DEFAULT	256U
#define KFS_INLINE_XATTR_MAX		1024U
#define KFS_INLINE_XATTR_ALIGN		32U

struct kfs_inode {
	struct kfs_meta_hdr hdr;	/* [0..63]   64 bytes */
	__le64 ino;			/* [64..71] */
	__le64 parent_ino;		/* [72..79] */
	__le64 size;			/* [80..87] */
	__le64 blocks;			/* [88..95]  Allocated 4 KiB blocks */
	__le64 atime_sec;		/* [96..103] */
	__le32 atime_nsec;		/* [104..107] */
	__le32 mode;			/* [108..111] */
	__le64 mtime_sec;		/* [112..119] */
	__le32 mtime_nsec;		/* [120..123] */
	__le32 uid;			/* [124..127] */
	__le64 ctime_sec;		/* [128..135] */
	__le32 ctime_nsec;		/* [136..139] */
	__le32 gid;			/* [140..143] */
	__le64 crtime_sec;		/* [144..151] */
	__le32 crtime_nsec;		/* [152..155] */
	__le32 nlink;			/* [156..159] */
	__le64 flags;			/* [160..167] KFS_INODE_* */
	__le32 generation;		/* [168..171] */
	__le32 projid;			/* [172..175] */
	__le32 rdev_major;		/* [176..179] */
	__le32 rdev_minor;		/* [180..183] */
	__le64 xattr_nid_gen;		/* [184..191] 48b NID + 16b gen */
	__le32 inline_xattr_len;	/* [192..195] Tail bytes (mult of 32) */
	__le16 ext_depth;		/* [196..197] 0 = inline, 1..3 = B+tree */
	__le16 ext_count;		/* [198..199] Valid inline entries */
	__le32 dir_depth;		/* [200..203] MLHT depth */
	__le32 dir_hash_seed;		/* [204..207] Per-dir SipHash salt */
	__le64 dir_entries;		/* [208..215] Live entry count */
	__le64 reserved[5];		/* [216..255] 40 bytes reserved */
	__u8   payload[KFS_INODE_PAYLOAD_SIZE]; /* [256..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_inode) == 4096,
		  "kfs_inode must be 4096B");

/* Extent B+tree and per-4KiB data checksum nodes. */
#define KFS_EXT_UNWRITTEN		(1U << 0)
#define KFS_EXT_CSUM_VALID		(1U << 1)
#define KFS_CSUM_PER_BLOCK		1008U
#define KFS_EXT_MAX_LEN_NOCSUM		(4U * 1024U * 1024U)
#define KFS_EXT_MAX_DEPTH		3U
#define KFS_EXT_LEAF_MAX		125U
#define KFS_EXT_IDX_MAX			250U

struct kfs_extent {
	__le64 logical_blk;	/* [0..7]   Starting logical 4 KiB block */
	__le64 physical_blk;	/* [8..15]  Starting physical 4 KiB block */
	__le32 len;		/* [16..19] <= 1008 if CSUM_VALID, else <= 4M */
	__le16 flags;		/* [20..21] KFS_EXT_* */
	__le16 csum_off;	/* [22..23] Slot [0..1007] in KFS_BLK_CSUM */
	__le64 csum_nid_gen;	/* [24..31] 48b NID + 16b gen (0 if no csum) */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_extent) == 32,
		  "kfs_extent must be 32B");

/*
 * True when an on-disk mapped extent is well-formed and its entire physical
 * range lies in the Main Area. Callers must not pass synthesized hole maps
 * (physical_blk == KFS_NULL_BLKADDR): holes are implicit and never stored as
 * on-disk extents. Unwritten extents still carry a real Main Area mapping.
 */
static inline bool kfs_extent_mapping_ok(__u64 logical_blk, __u64 physical_blk,
					 __u32 len, __u16 flags,
					 __u64 main_blkaddr,
					 __u64 segment_count_main)
{
	__u64 main_span, main_end, last_phys;
	__u32 max_len;

	if (len == 0)
		return false;

	max_len = (flags & KFS_EXT_CSUM_VALID) ? KFS_CSUM_PER_BLOCK :
						 KFS_EXT_MAX_LEN_NOCSUM;
	if (len > max_len)
		return false;

	if (logical_blk > (~(__u64)0) - (__u64)len)
		return false;
	if (physical_blk > (~(__u64)0) - (__u64)len)
		return false;

	main_span = segment_count_main << KFS_BLOCKS_PER_SEG_SHIFT;
	if (main_blkaddr > (~(__u64)0) - main_span)
		return false;
	main_end = main_blkaddr + main_span;
	last_phys = physical_blk + (__u64)len - 1ULL;

	if (physical_blk < main_blkaddr || physical_blk >= main_end)
		return false;
	if (last_phys < main_blkaddr || last_phys >= main_end)
		return false;

	return true;
}

struct kfs_ext_idx {
	__le64 logical_blk;	/* [0..7]   Min logical_blk in subtree */
	__le64 child_nid_gen;	/* [8..15]  48b child NID + 16b gen */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_ext_idx) == 16,
		  "kfs_ext_idx must be 16B");

struct kfs_ext_node_hdr {
	__le16 level;		/* [0..1]   0 = leaf, 1..2 = internal */
	__le16 entries;		/* [2..3]   Active count */
	__le16 max_entries;	/* [4..5]   125 (leaf) or 250 (internal) */
	__le16 flags;		/* [6..7] */
	__le64 owner_ino;	/* [8..15]  Verified against inode->ino */
	__le64 prev_nid;	/* [16..23] Sibling prev NID (0 if none) */
	__le64 next_nid;	/* [24..31] Sibling next NID (0 if none) */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_ext_node_hdr) == 32,
		  "kfs_ext_node_hdr must be 32B");

struct kfs_ext_node {
	struct kfs_meta_hdr hdr;	/* [0..63]   KFS_BLK_EXT_NODE */
	struct kfs_ext_node_hdr nhdr;	/* [64..95]  32 bytes */
	union {
		struct kfs_extent  leaf[KFS_EXT_LEAF_MAX]; /* 125 * 32 = 4000 */
		struct kfs_ext_idx idx[KFS_EXT_IDX_MAX];   /* 250 * 16 = 4000 */
	} body;				/* [96..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_ext_node) == 4096,
		  "kfs_ext_node must be 4096B");

/*
 * True when a leaf sibling hop along nhdr.next_nid is well-formed.
 *
 * Writer-side leaf splits and mkfs packing keep sibling leaves in strictly
 * increasing logical_blk order, unlink emptied leaves, and never point a
 * leaf at itself. End-of-chain (next_nid == 0) is valid. A hop that repeats
 * a NID, lands on an empty leaf, or fails to advance the key is a cycle or
 * non-monotonic chain and must fail closed.
 */
static inline bool kfs_ext_sibling_hop_ok(__u64 cur_nid, __u64 next_nid,
					  __u16 cur_entries, __u64 cur_last_lblk,
					  __u16 next_entries,
					  __u64 next_first_lblk)
{
	if (next_nid == KFS_INVALID_NID)
		return true;
	if (cur_nid == KFS_INVALID_NID || next_nid == cur_nid)
		return false;
	if (cur_entries == 0 || next_entries == 0)
		return false;
	if (cur_entries > KFS_EXT_LEAF_MAX || next_entries > KFS_EXT_LEAF_MAX)
		return false;
	return next_first_lblk > cur_last_lblk;
}

struct kfs_csum_block {
	struct kfs_meta_hdr hdr;	/* [0..63]   KFS_BLK_CSUM */
	__le32 csums[KFS_CSUM_PER_BLOCK]; /* [64..4095] Per-4KiB seeded CRC32C */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_csum_block) == 4096,
		  "kfs_csum_block must be 4096B");

/* Slotted MLHT directory blocks and inline directory header. */
#define KFS_NAME_LEN			255U
#define KFS_DIR_SLOT_LEN		8U
#define KFS_DIR_SLOTS_PER_BLOCK		166U
#define KFS_DIR_BITMAP_BYTES		24U	/* 192 bits >= 166 slots */
#define KFS_DIR_MAX_DEPTH		63U
/*
 * Kernel MLHT implementation limit. Directory lookup/readdir shift by
 * dir_depth, and kernel/dir.c already fails closed above this value.
 * On-disk ABI still documents KFS_DIR_MAX_DEPTH (63) for mkfs/fsck.
 */
#define KFS_DIR_MLHT_MAX_DEPTH		16U

/* POSIX st_mode type bits; numeric so this header stays independent of sys/stat.h. */
#define KFS_S_IFMT			0170000U
#define KFS_S_IFSOCK			0140000U
#define KFS_S_IFLNK			0120000U
#define KFS_S_IFREG			0100000U
#define KFS_S_IFBLK			0060000U
#define KFS_S_IFDIR			0040000U
#define KFS_S_IFCHR			0020000U
#define KFS_S_IFIFO			0010000U

#define KFS_NSEC_PER_SEC		1000000000U
#define KFS_INODE_NSEC_MAX		(KFS_NSEC_PER_SEC - 1U)

/*
 * Inode unpack helpers shared by the kernel driver and host-side tests.
 * Supported S_IFMT values match mkfs, fsck, and kernel create/mknod.
 */
static inline bool kfs_inode_mode_supported(__u32 mode)
{
	switch (mode & KFS_S_IFMT) {
	case KFS_S_IFREG:
	case KFS_S_IFDIR:
	case KFS_S_IFCHR:
	case KFS_S_IFBLK:
	case KFS_S_IFIFO:
	case KFS_S_IFSOCK:
	case KFS_S_IFLNK:
		return true;
	default:
		return false;
	}
}

static inline bool kfs_inode_mode_is_dir(__u32 mode)
{
	return (mode & KFS_S_IFMT) == KFS_S_IFDIR;
}

/*
 * Directories must stay within the kernel MLHT depth. Non-directories leave
 * dir_depth unused: mkfs zeros the field, fsck does not require zero, so a
 * non-zero value on a non-directory is not rejected here.
 */
static inline bool kfs_inode_dir_depth_valid(__u32 mode, __u32 dir_depth)
{
	if (!kfs_inode_mode_is_dir(mode))
		return true;
	return dir_depth <= KFS_DIR_MLHT_MAX_DEPTH;
}

/*
 * On-disk nsec is an unsigned 32-bit field. Clamp into the timespec range
 * [0, 999999999] rather than rejecting the inode: fsck does not treat
 * out-of-range nsec as corrupt, and Linux VFS timestamps require a valid
 * nanosecond component.
 */
static inline __u32 kfs_inode_clamp_nsec(__u32 nsec)
{
	return nsec > KFS_INODE_NSEC_MAX ? KFS_INODE_NSEC_MAX : nsec;
}

enum kfs_file_type {
	KFS_FT_UNKNOWN	= 0,
	KFS_FT_REG_FILE	= 1,
	KFS_FT_DIR	= 2,
	KFS_FT_CHRDEV	= 3,
	KFS_FT_BLKDEV	= 4,
	KFS_FT_FIFO	= 5,
	KFS_FT_SOCK	= 6,
	KFS_FT_SYMLINK	= 7,
	KFS_FT_MAX	= 8,
};

struct kfs_dir_slot {
	__le64 ino;		/* [0..7]   Target inode number */
	__le32 hash_code;	/* [8..11]  Truncated SipHash-2-4 of name */
	__le16 name_len;	/* [12..13] Byte length [1..255] */
	__u8   file_type;	/* [14]     enum kfs_file_type */
	__u8   reserved;	/* [15] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_dir_slot) == 16,
		  "kfs_dir_slot must be 16B");

/*
 * 4 KiB slotted directory block:
 * 64B hdr + 24B bitmap + 8B counters + 166*16B slots + 166*8B names + 16B pad
 * = 4096 bytes. A name of length L occupies ceil(L / 8) contiguous slots;
 * only the head slot's metadata is consulted, while all spanned bits in
 * valid_bitmap are set to 1.
 */
struct kfs_dir_block {
	struct kfs_meta_hdr hdr;				/* [0..63] */
	__u8   valid_bitmap[KFS_DIR_BITMAP_BYTES];		/* [64..87] */
	__le16 valid_slots;					/* [88..89] */
	__le16 free_slots;					/* [90..91] */
	__le16 max_contig_free;					/* [92..93] */
	__le16 reserved;					/* [94..95] */
	struct kfs_dir_slot slots[KFS_DIR_SLOTS_PER_BLOCK];	/* [96..2751] */
	__u8   names[KFS_DIR_SLOTS_PER_BLOCK][KFS_DIR_SLOT_LEN];/* [2752..4079] */
	__u8   pad[16];						/* [4080..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_dir_block) == 4096,
		  "kfs_dir_block must be 4096B");

/*
 * Inline directory header placed at offset 0 of kfs_inode.payload when
 * KFS_INODE_INLINE_DENTRY is set. Followed immediately by nr_slots entries of
 * struct kfs_dir_slot and nr_slots 8-byte name units within
 * (KFS_INODE_PAYLOAD_SIZE - inline_xattr_len).
 */
struct kfs_inline_dir_hdr {
	__le16 nr_slots;				/* [0..1]  <= 158 */
	__le16 valid_slots;				/* [2..3] */
	__le16 free_slots;				/* [4..5] */
	__le16 reserved;				/* [6..7] */
	__u8   valid_bitmap[KFS_DIR_BITMAP_BYTES];	/* [8..31] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_inline_dir_hdr) == 32,
		  "kfs_inline_dir_hdr must be 32B");

/* Extended attributes (inline tail of kfs_inode.payload and external block). */
enum kfs_xattr_index {
	KFS_XATTR_IDX_USER		= 1,
	KFS_XATTR_IDX_POSIX_ACL_ACCESS	= 2,
	KFS_XATTR_IDX_POSIX_ACL_DEFAULT	= 3,
	KFS_XATTR_IDX_TRUSTED		= 4,
	KFS_XATTR_IDX_SECURITY		= 6,
};

struct kfs_xattr_hdr {
	__le32 magic;		/* [0..3]   KFS_MAGIC_XATTR */
	__le16 entry_count;	/* [4..5]   Live attribute count */
	__le16 used_bytes;	/* [6..7]   Bytes consumed after this header */
	__le64 reserved;	/* [8..15] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_xattr_hdr) == 16,
		  "kfs_xattr_hdr must be 16B");

/*
 * Variable-length xattr record inside inline tail or kfs_xattr_block.body:
 * followed by name[name_len] (no NUL) and value[val_len], padded to 4B align.
 * A zeroed entry (name_index == 0) terminates iteration early.
 */
struct kfs_xattr_entry {
	__u8   name_index;	/* [0]     enum kfs_xattr_index */
	__u8   name_len;	/* [1]     Suffix byte length */
	__le16 val_len;		/* [2..3]  Value byte length */
	__le32 name_hash;	/* [4..7]  Optional name hash (0 if unused) */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_xattr_entry) == 8,
		  "kfs_xattr_entry must be 8B");

#define KFS_XATTR_BLOCK_BODY_SIZE	4016U

struct kfs_xattr_block {
	struct kfs_meta_hdr hdr;		/* [0..63]   KFS_BLK_XATTR */
	struct kfs_xattr_hdr xhdr;		/* [64..79]  16 bytes */
	__u8   body[KFS_XATTR_BLOCK_BODY_SIZE];	/* [80..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_xattr_block) == 4096,
		  "kfs_xattr_block must be 4096B");

/* RFR atomic namespace micro-transaction record. */
enum kfs_tx_dentry_op {
	KFS_TX_CREATE		= 1,
	KFS_TX_UNLINK		= 2,
	KFS_TX_LINK		= 3,
	KFS_TX_RENAME		= 4,
	KFS_TX_RENAME_EXCHANGE	= 5,
};

struct kfs_tx_dentry_rec {
	struct kfs_meta_hdr hdr;	/* [0..63]    KFS_BLK_TX_DENTRY */
	__le32 op;			/* [64..67]   enum kfs_tx_dentry_op */
	__le16 old_name_len;		/* [68..69] */
	__le16 new_name_len;		/* [70..71] */
	__le64 old_dir_ino;		/* [72..79] */
	__le64 new_dir_ino;		/* [80..87] */
	__le64 target_ino;		/* [88..95] */
	__le64 replaced_ino;		/* [96..103]  0 if none */
	__u8   file_type;		/* [104]      enum kfs_file_type */
	__u8   reserved[7];		/* [105..111] */
	__u8   names[512];		/* [112..623] old_name || new_name */
	__u8   pad[3472];		/* [624..4095] */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_tx_dentry_rec) == 4096,
		  "kfs_tx_dentry_rec must be 4096B");

/* UAPI ioctls (fixed-width 64-bit clean structs for 32/64-bit compat). */
#define KFS_IOCTL_MAGIC			0x9B

#define KFS_SCRUB_F_DATA		(1U << 0)	/* Verify KFS_BLK_CSUM */
#define KFS_SCRUB_F_META_ONLY		(1U << 1)

struct kfs_scrub_args {
	__u32 flags;			/* In: KFS_SCRUB_F_* */
	__u32 reserved;
	__u64 start_seg;		/* In: first Main Area segment */
	__u64 end_seg;			/* In: exclusive end (0 = all) */
	__u64 blocks_checked;		/* Out */
	__u64 errors_found;		/* Out */
	__u64 first_bad_blk;		/* Out: 0 if none */
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_scrub_args) == 48,
		  "kfs_scrub_args must be 48B");

#define KFS_GC_F_URGENT			(1U << 0)	/* Greedy mode */

struct kfs_gc_args {
	__u32 flags;			/* In: KFS_GC_F_* */
	__u32 nr_segments;		/* In: max segments to clean */
	__u64 migrated_blocks;		/* Out */
	__u64 reclaimed_segs;		/* Out */
	__u64 reserved;
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_gc_args) == 32,
		  "kfs_gc_args must be 32B");

struct kfs_fs_stats {
	__u64 total_blocks;
	__u64 valid_blocks;
	__u64 free_segments;
	__u64 prefree_segments;
	__u64 cp_ver;
	__u64 last_tx_id;
	__u64 device_bytes_written;
	__u64 vfs_bytes_written;
} __packed;
KFS_STATIC_ASSERT(sizeof(struct kfs_fs_stats) == 64,
		  "kfs_fs_stats must be 64B");

#define KFS_SHUTDOWN_DEFAULT		0U	/* Sync then go offline */
#define KFS_SHUTDOWN_NOFLUSH		1U	/* Drop immediately (crash sim) */

#if defined(__KERNEL__) || defined(__linux__)
#define KFS_IOC_CHECKPOINT	_IO(KFS_IOCTL_MAGIC, 1)
#define KFS_IOC_SCRUB_START	_IOWR(KFS_IOCTL_MAGIC, 2, struct kfs_scrub_args)
#define KFS_IOC_GC_RUN		_IOWR(KFS_IOCTL_MAGIC, 3, struct kfs_gc_args)
#define KFS_IOC_GET_STATS	_IOR(KFS_IOCTL_MAGIC, 4, struct kfs_fs_stats)
#define KFS_IOC_SHUTDOWN	_IOW(KFS_IOCTL_MAGIC, 5, __u32)
#endif

#endif /* _KFS_FORMAT_H */
