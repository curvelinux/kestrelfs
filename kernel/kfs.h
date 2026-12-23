/* SPDX-License-Identifier: GPL-2.0 OR 0BSD */
/*
 * KestrelFS kernel driver internal interface contract (Linux 6.12 LTS).
 *
 * Shared by log/checkpoint core (super.c, checkpoint.c, recovery.c, segment.c,
 * gc.c) and VFS/iomap/namespace layer (inode.c, extent.c, file.c, dir.c,
 * xattr.c) plus csum.c.
 */
#ifndef _KFS_KERNEL_H
#define _KFS_KERNEL_H

#include <linux/atomic.h>
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/completion.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/iomap.h>
#include <linux/kobject.h>
#include <linux/list.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/pagemap.h>
#include <linux/percpu_counter.h>
#include <linux/rwsem.h>
#include <linux/siphash.h>
#include <linux/spinlock.h>
#include <linux/statfs.h>
#include <linux/time64.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/writeback.h>
#include <linux/xarray.h>
#include <linux/xattr.h>
#include <linux/xxhash.h>

#include "kfs_compat.h"
#include "kfs_format.h"

#define KFS_MODULE_NAME		"kestrel"
#define KFS_DIR_BLOOM_BYTES	256U

/*
 * 48-bit NIDs are indexed by unsigned long (nit_xa), pgoff_t (node_inode
 * page cache), and inode->i_ino. Those types are 32-bit on 32-bit kernels.
 * Out-of-tree builds ignore Kconfig, so fail the compile rather than
 * silently truncating. 64-bit out-of-tree make -C kernel is unaffected.
 */
static_assert(BITS_PER_LONG >= 64,
	      "KestrelFS requires a 64-bit kernel (BITS_PER_LONG >= 64)");
static_assert(sizeof(unsigned long) >= 8,
	      "KestrelFS requires 64-bit unsigned long NID indices");
static_assert(sizeof(pgoff_t) >= 8,
	      "KestrelFS requires 64-bit pgoff_t node-cache indices");

/*
 * Strict 11-level Lockdep hierarchy (outer -> inner, never inverted):
 *
 *  1. sb_start_write() / freeze protection
 *  2. sb->s_vfs_rename_mutex                (VFS cross-dir rename)
 *  3. sbi->gc_mutex                         (serializes GC passes)
 *  4. inode_lock(dir) -> inode_lock(child)  (VFS I_MUTEX_* ordering)
 *  5. folio_lock(data_folio)                (strictly BEFORE cp_rwsem!)
 *  6. sbi->cp_rwsem                         (read: ops/RFR; write: CP Phase 2)
 *  7. ki->ext_rwsem                         (extent tree + ext_seq cookie)
 *  8. folio_lock(node_folio)                (meta/node_inode; distinct class)
 *  9. sbi->nit_rwsem -> sbi->sit_rwsem      (NIT/SIT table caches)
 * 10. curseg->alloc_mutex                   (ascending enum kfs_curseg_type)
 * 11. leaf spinlocks (free_seg_lock, orphan_lock, dirty_inode_lock,
 *     discard_lock)                         (never nested with any lock)
 */
enum kfs_lock_rank {
	KFS_LOCK_RANK_FREEZE		= 1,
	KFS_LOCK_RANK_VFS_RENAME	= 2,
	KFS_LOCK_RANK_GC		= 3,
	KFS_LOCK_RANK_INODE		= 4,
	KFS_LOCK_RANK_DATA_FOLIO	= 5,
	KFS_LOCK_RANK_CP_RWSEM		= 6,
	KFS_LOCK_RANK_EXT_RWSEM		= 7,
	KFS_LOCK_RANK_NODE_FOLIO	= 8,
	KFS_LOCK_RANK_NIT_SIT		= 9,
	KFS_LOCK_RANK_CURSEG		= 10,
	KFS_LOCK_RANK_LEAF_SPIN		= 11,
};

/* Runtime superblock state flags (sbi->sb_flags). */
enum kfs_sbi_flag {
	KFS_SBI_MOUNTING	= 0,
	KFS_SBI_SHUTDOWN	= 1,
	KFS_SBI_ERROR		= 2,
	KFS_SBI_NEED_FSCK	= 3,
	KFS_SBI_DATA_CSUM	= 4,
	KFS_SBI_ZONED		= 5,
	KFS_SBI_NO_DISCARD	= 6,
	KFS_SBI_BG_GC		= 7,
};

/* Per-inode transient state flags (ki->state_flags). */
enum kfs_inode_state_flag {
	KFS_FI_NEW_INODE	= 0,
	KFS_FI_DIRTY_META	= 1,
	KFS_FI_NEED_CP		= 2,
	KFS_FI_ORPHAN		= 3,
	KFS_FI_SYNC_INODE	= 4,
	KFS_FI_INLINE_DIRTY	= 5,
};

/* Mount options parsed via fs_context. */
struct kfs_mount_opts {
	u32	error_behavior;
	u32	active_heads;
	bool	data_csum;
	bool	nodiscard;
	bool	bg_gc;
	bool	has_error_behavior;
	bool	has_data_csum;
	bool	has_active_heads;
	char	*meta_dev_path;
};

/* In-memory SIT entry for one Main Area segment (dirty tracked in bitmap). */
struct kfs_seg_entry {
	u16	valid_blocks;
	u8	seg_type;
	u8	state;
	u32	flags;
	u64	mtime;
	u64	ssa_csum;
	u64	seal_cp_ver;
	u8	valid_bitmap[KFS_SIT_BITMAP_BYTES];
};

/* Cached NIT entry indexed in sbi->nit_xa by logical NID. */
struct kfs_nit_cache_entry {
	u64	nid;
	u64	ino;
	u64	blk_addr;
	u32	gen;
	u32	flags;
	u64	free_cp_ver;	/* Epoch when freed; recyclable after CP N+1 */
	bool	dirty;
	bool	prefree;
	struct list_head prefree_list;
};

/* In-memory open log head (rank 10 alloc_mutex). */
struct kfs_curseg {
	enum kfs_curseg_type	type;
	struct mutex		alloc_mutex;
	u64			segno;
	u16			next_blkoff;
	u16			flags;
	u64			last_blkaddr;
	struct kfs_ssa_entry	ssa[KFS_SSA_ENTRIES_PER_SEG];
};

/* Free and prefree segment tracking protected by sbi->free_seg_lock. */
struct kfs_free_seg_info {
	unsigned long	*free_segmap;
	unsigned long	*prefree_segmap;
	u64		*prefree_cp_ver;
	u64		free_segments;
	u64		prefree_segments;
	u64		next_scan_seg;
};

/* Queued FREE segment run awaiting async discard or ZNS zone reset. */
struct kfs_discard_cmd {
	struct list_head	list;
	u64			start_seg;
	u64			nr_segs;
};

/* Result of extent lookup in extent.c. */
struct kfs_ext_map {
	u64	logical_blk;
	u64	physical_blk;
	u32	len;
	u16	flags;		/* KFS_EXT_* */
	u16	csum_off;
	u64	csum_nid_gen;
};

/*
 * Filesystem-wide runtime state (sb->s_fs_info).
 * Must be allocated via kvzalloc()/kvfree(): embedded cursegs[6].ssa alone
 * consumes 48 KiB (total > 49 KiB, unsuitable for high-order kmalloc).
 */
struct kfs_sb_info {
	struct super_block	*sb;
	struct block_device	*meta_bdev;	/* NULL unless COMPDEV */
	struct file		*meta_bdev_file;

	struct kfs_super_block	*raw_sb;
	struct kfs_checkpoint	*ckpt;
	struct kfs_mount_opts	opts;

	/* Unpacked volume geometry (CPU endian). */
	u64	total_blocks;
	u64	total_segments;
	u64	cp_blkaddr;
	u64	sit_blkaddr;
	u64	nit_blkaddr;
	u64	ssa_blkaddr;
	u64	main_blkaddr;
	u64	segment_count_main;
	u32	segment_count_cp;
	u32	segment_count_sit;
	u32	segment_count_nit;
	u32	segment_count_ssa;
	u32	segs_per_sec;
	u32	secs_per_zone;
	u32	active_heads;
	u32	reserved_segs_op;
	u32	gc_min_free_pct;
	u32	ipu_threshold_pct;
	u32	error_behavior;
	u32	csum_type;

	u64		csum_seed;
	siphash_key_t	dir_hash_key;
	u64		root_ino;
	u64		max_nid;
	u64		feature_compat;
	u64		feature_incompat;
	u64		feature_ro_compat;

	/*
	 * Internal metadata caches (rank 8 folio locks, distinct Lockdep
	 * classes). Because these keys live in heap-allocated sbi, super.c
	 * MUST call lockdep_register_key() before lockdep_set_class() on mount
	 * and lockdep_unregister_key() only after iput() on unmount/error.
	 */
	struct inode		*meta_inode;
	struct inode		*node_inode;
	struct lock_class_key	meta_i_lock_key;
	struct lock_class_key	node_i_lock_key;

	/* Checkpoint & RFR serialization. */
	struct rw_semaphore	cp_rwsem;	/* Rank 6 */
	spinlock_t		cow_io_lock;	/* Rank 11 leaf lock */
	wait_queue_head_t	cow_io_wait;
	u32			inflight_cow_ios;
	u32			cp_draining;
	u64			cp_ver;
	u64			cp_epoch;
	atomic64_t		next_tx_id;
	u64			last_cp_tx_id;
	u32			ckpt_flags;
	unsigned long		sb_flags;	/* enum kfs_sbi_flag */

	/* Dual-slot shadow bitmaps (0 = slot 0 active, 1 = slot 1 active). */
	unsigned long	*sit_ver_bitmap;
	unsigned long	*nit_ver_bitmap;
	u32		sit_ver_bitmap_bytes;
	u32		nit_ver_bitmap_bytes;
	u32		sit_blocks_per_slot;
	u32		nit_blocks_per_slot;

	/* NIT and SIT in-memory tables (rank 9: nit_rwsem -> sit_rwsem). */
	struct rw_semaphore	nit_rwsem;
	struct rw_semaphore	sit_rwsem;
	struct xarray		nit_xa;
	struct list_head	prefree_nids;
	u64			next_free_nid;

	struct kfs_seg_entry	*sit_entries;
	unsigned long		*dirty_sit_segmap;

	/* Multi-head append allocators (rank 10). */
	struct kfs_curseg	cursegs[KFS_MAX_CURSEGS];

	/* Leaf free/prefree segment bitmaps (rank 11). */
	spinlock_t			free_seg_lock;
	struct kfs_free_seg_info	free_info;

	/* ENOSPC and block accounting. */
	struct percpu_counter	avail_blocks;
	atomic64_t		valid_block_count;
	atomic64_t		valid_node_count;
	atomic64_t		valid_inode_count;
	atomic64_t		delalloc_blocks;
	u64			user_block_count;

	/* GC (rank 3) and async discard worker. */
	struct mutex		gc_mutex;
	struct task_struct	*gc_thread;
	wait_queue_head_t	gc_wait;

	struct workqueue_struct	*discard_wq;
	struct delayed_work	discard_work;
	spinlock_t		discard_lock;	/* Rank 11 */
	struct list_head	discard_list;

	/* Orphan & dirty metadata inode lists (rank 11 leaf locks). */
	spinlock_t		orphan_lock;
	struct list_head	orphan_list;
	u32			orphan_count;

	spinlock_t		dirty_inode_lock;
	struct list_head	dirty_inodes;

	/* Flash telemetry exposed via sysfs / ioctl. */
	atomic64_t		device_bytes_written;
	atomic64_t		vfs_bytes_written;

	struct kobject		s_kobj;
	struct completion	s_kobj_unregister;
};

/* Per-inode private state embedding VFS struct inode. */
struct kfs_inode_info {
	struct inode		vfs_inode;

	u64			i_parent_ino;
	u64			i_flags;	/* On-disk KFS_INODE_* */
	u64			i_xattr_nid_gen;
	u32			i_inline_xattr_len;
	u32			i_projid;
	u16			i_ext_depth;
	u16			i_ext_count;
	u32			i_dir_depth;
	u32			i_dir_hash_seed;
	u64			i_dir_entries;
	struct timespec64	i_crtime;

	/* Rank 7 lock protecting extent tree & ext_seq iomap validity cookie. */
	struct rw_semaphore	ext_rwsem;
	atomic64_t		ext_seq;

	unsigned long		state_flags;	/* enum kfs_inode_state_flag */
	u64			cp_epoch;
	u64			cp_need_ver;
	u64			last_tx_id;

	/* Write-temperature telemetry for HOT/WARM/COLD head routing. */
	unsigned long		last_write_jiffies;
	u32			overwrite_ewma;
	u32			write_count;

	/* Lazy 256B negative-lookup bloom filter for dirs with dir_depth >= 2. */
	u8			*dir_bloom;
	bool			dir_bloom_valid;

	struct list_head	dirty_list;
	struct list_head	orphan_list;
};

static inline struct kfs_sb_info *KFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

static inline struct kfs_inode_info *KFS_I(struct inode *inode)
{
	return container_of(inode, struct kfs_inode_info, vfs_inode);
}

static inline struct block_device *kfs_meta_bdev(struct kfs_sb_info *sbi)
{
	return sbi->meta_bdev ? sbi->meta_bdev : sbi->sb->s_bdev;
}

static inline struct block_device *kfs_data_bdev(struct kfs_sb_info *sbi)
{
	return sbi->sb->s_bdev;
}

static inline u64 kfs_seg_to_blkaddr(const struct kfs_sb_info *sbi, u64 segno)
{
	return sbi->main_blkaddr + (segno << KFS_BLOCKS_PER_SEG_SHIFT);
}

static inline u64 kfs_blkaddr_to_seg(const struct kfs_sb_info *sbi, u64 blkaddr)
{
	return (blkaddr - sbi->main_blkaddr) >> KFS_BLOCKS_PER_SEG_SHIFT;
}

static inline u16 kfs_blkaddr_to_off(const struct kfs_sb_info *sbi, u64 blkaddr)
{
	return (u16)((blkaddr - sbi->main_blkaddr) & (KFS_BLOCKS_PER_SEG - 1));
}

static inline bool kfs_is_valid_main_blk(const struct kfs_sb_info *sbi,
					 u64 blkaddr)
{
	u64 end = sbi->main_blkaddr +
		  (sbi->segment_count_main << KFS_BLOCKS_PER_SEG_SHIFT);
	return blkaddr >= sbi->main_blkaddr && blkaddr < end;
}

/*
 * Validate a lookup result before any consumer submits a data bio.
 * Synthesized holes (physical_blk == KFS_NULL_BLKADDR) are left unchanged so
 * sparse files, trailing holes, and inline promotion keep working. Mapped and
 * unwritten extents must have a legal length and a Main Area physical range.
 */
static inline int kfs_validate_ext_map(const struct kfs_sb_info *sbi,
				       const struct kfs_ext_map *map)
{
	if (!map)
		return -EINVAL;
	if (map->physical_blk == KFS_NULL_BLKADDR)
		return 0;
	if (!kfs_extent_mapping_ok(map->logical_blk, map->physical_blk,
				   map->len, map->flags, sbi->main_blkaddr,
				   sbi->segment_count_main))
		return -EUCLEAN;
	return 0;
}

/* Resolve one logical block inside a mapped extent to a Main Area address. */
static inline int kfs_ext_map_pblk(const struct kfs_sb_info *sbi,
				   const struct kfs_ext_map *map, u64 lblk,
				   u64 *pblk_out)
{
	u64 pblk;
	int ret;

	ret = kfs_validate_ext_map(sbi, map);
	if (ret)
		return ret;
	if (map->physical_blk == KFS_NULL_BLKADDR)
		return -ENOENT;
	if (lblk < map->logical_blk ||
	    lblk - map->logical_blk >= map->len)
		return -EUCLEAN;

	pblk = map->physical_blk + (lblk - map->logical_blk);
	if (!kfs_is_valid_main_blk(sbi, pblk))
		return -EUCLEAN;
	if (pblk_out)
		*pblk_out = pblk;
	return 0;
}

static inline void kfs_bump_ext_seq(struct kfs_inode_info *ki)
{
	atomic64_inc(&ki->ext_seq);
}

static inline bool kfs_is_shutdown(const struct kfs_sb_info *sbi)
{
	return test_bit(KFS_SBI_SHUTDOWN, &sbi->sb_flags);
}

static inline bool kfs_inode_has_data_csum(const struct kfs_inode_info *ki)
{
	return (ki->i_flags & KFS_INODE_DATA_CSUM) != 0;
}

/*
 * Convert a NID into the unsigned long / pgoff_t index used by nit_xa,
 * node_inode folios, and VFS i_ino. Fail closed instead of truncating.
 */
static inline int kfs_nid_to_index(u64 nid, unsigned long *index_out)
{
	if (!kfs_nid_fits_index_bits(nid, BITS_PER_LONG) ||
	    !kfs_nid_fits_index_bits(nid, (unsigned int)(sizeof(pgoff_t) * 8)))
		return -EOVERFLOW;
	*index_out = (unsigned long)nid;
	return 0;
}

static inline void kfs_cow_io_enter(struct kfs_sb_info *sbi)
{
	for (;;) {
		spin_lock(&sbi->cow_io_lock);
		if (sbi->cp_draining == 0 || kfs_is_shutdown(sbi)) {
			sbi->inflight_cow_ios++;
			spin_unlock(&sbi->cow_io_lock);
			return;
		}
		spin_unlock(&sbi->cow_io_lock);
		wait_event(sbi->cow_io_wait,
			   READ_ONCE(sbi->cp_draining) == 0 ||
			   kfs_is_shutdown(sbi));
	}
}

static inline void kfs_cow_io_get(struct kfs_sb_info *sbi)
{
	spin_lock(&sbi->cow_io_lock);
	sbi->inflight_cow_ios++;
	spin_unlock(&sbi->cow_io_lock);
}

static inline void kfs_cow_io_put(struct kfs_sb_info *sbi)
{
	bool wake;

	spin_lock(&sbi->cow_io_lock);
	if (sbi->inflight_cow_ios > 0)
		sbi->inflight_cow_ios--;
	wake = (sbi->inflight_cow_ios == 0);
	spin_unlock(&sbi->cow_io_lock);
	if (wake)
		wake_up_all(&sbi->cow_io_wait);
}

static inline void kfs_mark_inode_need_cp(struct kfs_sb_info *sbi,
					  struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);

	WRITE_ONCE(ki->cp_need_ver, READ_ONCE(sbi->cp_ver));
	set_bit(KFS_FI_NEED_CP, &ki->state_flags);
}

static inline bool kfs_inode_needs_cp(const struct kfs_sb_info *sbi,
				      struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	u64 cur_cp = READ_ONCE(sbi->cp_ver);

	if (test_bit(KFS_FI_NEW_INODE, &ki->state_flags)) {
		if (READ_ONCE(ki->cp_need_ver) < cur_cp)
			clear_bit(KFS_FI_NEW_INODE, &ki->state_flags);
		else
			return true;
	}
	if (test_bit(KFS_FI_NEED_CP, &ki->state_flags)) {
		if (READ_ONCE(ki->cp_need_ver) < cur_cp)
			clear_bit(KFS_FI_NEED_CP, &ki->state_flags);
		else
			return true;
	}
	return false;
}

/*
 * csum.c — Seeded XXH64 metadata hashes, CRC32C data hashes, SipHash dir hash.
 */
u64 kfs_derive_csum_seed(const u8 uuid[16]);
u64 kfs_sb_csum(const struct kfs_super_block *sb);
bool kfs_sb_verify_csum(const struct kfs_super_block *sb);
u64 kfs_meta_csum(u64 csum_seed, const void *blk);
void kfs_meta_set_csum(u64 csum_seed, void *blk);
bool kfs_meta_verify(u64 csum_seed, const void *blk,
		     u16 expected_type, u64 expected_blkaddr);
u64 kfs_ssa_pair_csum(u64 csum_seed, const struct kfs_ssa_entry *entries);
void kfs_pack_csum_init(struct xxh64_state *st, u64 csum_seed);
void kfs_pack_csum_update(struct xxh64_state *st, const void *blk);
u64 kfs_pack_csum_final(const struct xxh64_state *st);
u32 kfs_data_csum(u64 csum_seed, const void *blk);
u32 kfs_dir_hash(const siphash_key_t *sb_key, u32 dir_seed,
		 const char *name, size_t len);

/*
 * super.c — Mount, SB validation, low-level block I/O, errors, sysfs.
 *
 * Device routing: kfs_{read,write}_meta_blk target kfs_meta_bdev() (Regions
 * 0-4: SB, CP, SIT, NIT, sealed SSA), while kfs_{read,write}_data_blk target
 * kfs_data_bdev() (Region 5 Main Area, including Main Area node blocks when
 * KFS_FEAT_INCOMPAT_COMPDEV splits metadata onto a companion device).
 */
__printf(2, 3)
void kfs_handle_error(struct kfs_sb_info *sbi, const char *fmt, ...);
int kfs_read_meta_blk(struct kfs_sb_info *sbi, u64 blkaddr, void *buf);
int kfs_write_meta_blk(struct kfs_sb_info *sbi, u64 blkaddr, const void *buf,
		       blk_opf_t opf);
int kfs_read_data_blk(struct kfs_sb_info *sbi, u64 blkaddr, void *buf);
int kfs_write_data_blk(struct kfs_sb_info *sbi, u64 blkaddr, const void *buf,
		       blk_opf_t opf);
int kfs_flush_bdev(struct kfs_sb_info *sbi, bool meta_dev);
int kfs_sysfs_register(struct kfs_sb_info *sbi);
void kfs_sysfs_unregister(struct kfs_sb_info *sbi);

/*
 * checkpoint.c — Dual-pack CP load/commit, shadow SIT/NIT, orphan registry.
 */
int kfs_load_checkpoint(struct kfs_sb_info *sbi);
int kfs_write_checkpoint(struct kfs_sb_info *sbi, bool is_umount);
int kfs_add_orphan(struct kfs_sb_info *sbi, struct inode *inode);
void kfs_remove_orphan(struct kfs_sb_info *sbi, struct inode *inode);
u64 kfs_sit_blkaddr(const struct kfs_sb_info *sbi, u32 sit_blk_idx, int slot);
u64 kfs_nit_blkaddr(const struct kfs_sb_info *sbi, u32 nit_blk_idx, int slot);

/*
 * recovery.c — tx_id isolated Roll-Forward Recovery and orphan replay.
 */
int kfs_recover_rfr(struct kfs_sb_info *sbi);
int kfs_recover_orphans(struct kfs_sb_info *sbi);
int kfs_rfr_commit_inode(struct kfs_sb_info *sbi, struct inode *inode,
			 bool datasync);
int kfs_rfr_commit_dentry(struct kfs_sb_info *sbi,
			  const struct kfs_tx_dentry_rec *rec,
			  struct inode *dir1, struct inode *dir2,
			  struct inode *target);

/*
 * segment.c — Multi-head allocator, NIT/SIT/SSA managers, discard, ENOSPC.
 */
int kfs_seg_mgr_init(struct kfs_sb_info *sbi);
void kfs_seg_mgr_destroy(struct kfs_sb_info *sbi);
int kfs_nit_lookup(struct kfs_sb_info *sbi, u64 nid,
		   struct kfs_nit_cache_entry *out);
int kfs_nit_update(struct kfs_sb_info *sbi, u64 nid, u64 ino, u64 blk_addr,
		   u32 gen, u32 flags);
int kfs_nid_alloc(struct kfs_sb_info *sbi, u64 ino, u64 *nid_out, u16 *gen_out);
int kfs_nid_free(struct kfs_sb_info *sbi, u64 nid);
void kfs_recycle_prefree_nids(struct kfs_sb_info *sbi, u64 committed_cp_ver);
int kfs_alloc_data_block(struct kfs_sb_info *sbi, struct inode *inode,
			 u64 logical_blk, enum kfs_curseg_type hint,
			 u64 *blkaddr_out);
int kfs_alloc_node_block(struct kfs_sb_info *sbi, u64 nid, u64 ino,
			 enum kfs_curseg_type hint, u64 *blkaddr_out,
			 u64 *next_blkaddr_out);
void kfs_invalidate_block(struct kfs_sb_info *sbi, u64 blkaddr);
bool kfs_can_ipu(struct kfs_sb_info *sbi, struct inode *inode, u64 blkaddr);
enum kfs_curseg_type kfs_select_data_head(struct kfs_sb_info *sbi,
					  struct inode *inode, bool is_gc);
enum kfs_curseg_type kfs_select_node_head(struct kfs_sb_info *sbi,
					  enum kfs_blk_type type, bool is_gc);
int kfs_seal_active_segment(struct kfs_sb_info *sbi, struct kfs_curseg *curseg);
int kfs_read_sealed_ssa(struct kfs_sb_info *sbi, u64 segno,
			struct kfs_ssa_entry *entries);
void kfs_promote_prefree_segments(struct kfs_sb_info *sbi,
				  u64 committed_cp_ver);
/*
 * Must not invoke kfs_gc_foreground() when caller holds any Rank >= 4 lock
 * (inode_lock, folio_lock, cp_rwsem); GC requires Rank 3 sbi->gc_mutex.
 */
int kfs_reserve_blocks(struct kfs_sb_info *sbi, u64 blocks);
void kfs_release_blocks(struct kfs_sb_info *sbi, u64 blocks);
u64 kfs_available_user_blocks(struct kfs_sb_info *sbi);

/*
 * gc.c — Foreground greedy GC, background cost-benefit GC, online scrub.
 * kfs_gc_foreground() acquires Rank 3 sbi->gc_mutex and must never be called
 * under Rank >= 4 locks (inode_lock, folio_lock, cp_rwsem).
 */
int kfs_gc_start(struct kfs_sb_info *sbi);
void kfs_gc_stop(struct kfs_sb_info *sbi);
int kfs_gc_foreground(struct kfs_sb_info *sbi, u32 target_segs);
int kfs_gc_run_ioctl(struct kfs_sb_info *sbi, struct kfs_gc_args *args);
int kfs_scrub_volume(struct kfs_sb_info *sbi, struct kfs_scrub_args *args);

/*
 * inode.c — Inode cache, lifecycle, node_inode folio helpers, VFS attrs.
 */
extern struct kmem_cache *kfs_inode_cachep;

int kfs_inode_cache_init(void);
void kfs_inode_cache_destroy(void);
struct inode *kfs_alloc_inode(struct super_block *sb);
void kfs_free_inode(struct inode *inode);
struct inode *kfs_iget(struct super_block *sb, u64 ino);
struct inode *kfs_new_inode(struct mnt_idmap *idmap, struct inode *dir,
			    umode_t mode);
int kfs_write_inode(struct inode *inode, struct writeback_control *wbc);
void kfs_evict_inode(struct inode *inode);
void kfs_mark_inode_dirty_meta(struct inode *inode);
int kfs_sync_inode_meta(struct inode *inode, u64 tx_id, u32 tx_seq,
			u32 tx_total, bool tx_commit, blk_opf_t opf);
int kfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		struct kstat *stat, u32 request_mask, unsigned int query_flags);
int kfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		struct iattr *attr);
struct folio *kfs_node_folio_get(struct kfs_sb_info *sbi, u64 nid,
				 enum kfs_blk_type expected_type);
void kfs_node_folio_put(struct folio *folio, bool dirty);

/*
 * extent.c — Inline & 3-level extent B+tree, KFS_BLK_CSUM management.
 */
int kfs_ext_lookup(struct inode *inode, u64 logical_blk,
		   struct kfs_ext_map *map);
int kfs_ext_insert(struct inode *inode, const struct kfs_ext_map *map);
int kfs_ext_insert_csum(struct inode *inode, struct kfs_ext_map *map,
			bool has_csum, u32 csum);
int kfs_ext_truncate(struct inode *inode, u64 from_blk);
int kfs_ext_convert_unwritten(struct inode *inode, u64 logical_blk, u32 len);
int kfs_ext_relocate_block(struct inode *inode, u64 logical_blk,
			   u64 old_phys, u64 new_phys);
int kfs_csum_lookup_block(struct inode *inode, const struct kfs_ext_map *map,
			  u64 logical_blk, u32 *csum_out);
int kfs_csum_store_block(struct inode *inode, u64 logical_blk, u32 csum,
			 u64 *csum_nid_gen_out, u16 *csum_off_out);

/*
 * file.c — Regular file VFS ops, iomap + iomap_valid, fsync, fallocate, ioctl.
 */
extern const struct file_operations kfs_file_operations;
extern const struct inode_operations kfs_file_inode_operations;
extern const struct address_space_operations kfs_file_aops;
extern const struct iomap_ops kfs_iomap_ops;
extern const KFS_IOMAP_WRITE_OPS kfs_iomap_folio_ops;
extern const struct iomap_writeback_ops kfs_writeback_ops;
extern const struct iomap_dio_ops kfs_dio_ops;

int kfs_file_fsync(struct file *file, loff_t start, loff_t end, int datasync);
long kfs_ioctl(struct file *filp, unsigned int cmd, unsigned long arg);

/*
 * dir.c — SipHash MLHT & inline directories, namei, symlink, RFR replay.
 */
extern const struct file_operations kfs_dir_operations;
extern const struct inode_operations kfs_dir_inode_operations;
extern const struct inode_operations kfs_symlink_inode_operations;
extern const struct inode_operations kfs_special_inode_operations;

int kfs_dir_init_empty(struct inode *dir, struct inode *parent);
int kfs_dir_lookup_ino(struct inode *dir, const struct qstr *name,
		       u64 *ino_out, u8 *ftype_out);
int kfs_dir_add_entry(struct inode *dir, const struct qstr *name,
		      u64 ino, u8 ftype);
int kfs_dir_delete_entry(struct inode *dir, const struct qstr *name);
int kfs_replay_dentry_rec(struct kfs_sb_info *sbi,
			  const struct kfs_tx_dentry_rec *rec);
void kfs_dir_bloom_invalidate(struct kfs_inode_info *ki);

/*
 * xattr.c — Inline tail and external KFS_BLK_XATTR extended attributes.
 */
extern const struct xattr_handler * const kfs_xattr_handlers[];

ssize_t kfs_listxattr(struct dentry *dentry, char *buffer, size_t size);
int kfs_xattr_get(struct inode *inode, int name_index, const char *name,
		  void *buffer, size_t size);
int kfs_xattr_set(struct inode *inode, int name_index, const char *name,
		  const void *value, size_t size, int flags);
int kfs_xattr_free_block(struct inode *inode);

#endif /* _KFS_KERNEL_H */
