// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS regular file operations, Linux 6.12 iomap integration,
 * ordered CoW / adaptive IPU writeback, KFS_BLK_CSUM verification,
 * fallocate, O_DIRECT, fsync, and ioctl handlers.
 *
 * Crash-consistency ordering on writes:
 *   1. Data bio completes durably on disk.
 *   2. Per-4KiB CRC32C is recorded in KFS_BLK_CSUM (when DATA_CSUM is set).
 *   3. Extent tree is updated in memory (and old physical block invalidated).
 *   4. folio_end_writeback() wakes fsync() / Checkpoint Phase 1 so metadata
 *      commits never reference unwritten blocks or mismatched checksums.
 */

#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/iomap.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/workqueue.h>

#include "kfs.h"

/* Cross-unit helpers shared internally with inode.c and extent.c. */
int kfs_ext_punch_hole(struct inode *inode, u64 start_blk, u64 end_blk);
int kfs_promote_inline_data(struct inode *inode);
int kfs_file_wq_init(void);
void kfs_file_wq_destroy(void);

/*
 * Dedicated memory-reclaim-safe workqueue for post-writeback CoW extent
 * insertion, CRC32C persistence, and unwritten-extent conversion.
 */
static struct workqueue_struct *kfs_ioend_wq;

struct kfs_ioend_work {
	struct work_struct	work;
	struct iomap_ioend	*ioend;
	u64			start_lblk;
	u64			start_pblk;
	u32			nr_blks;
	bool			has_csum;
	u32			csums[];
};

int kfs_file_wq_init(void)
{
	kfs_ioend_wq = alloc_workqueue("kfs-ioend",
				       WQ_MEM_RECLAIM | WQ_UNBOUND, 0);
	if (!kfs_ioend_wq)
		return -ENOMEM;
	return 0;
}

void kfs_file_wq_destroy(void)
{
	if (kfs_ioend_wq) {
		destroy_workqueue(kfs_ioend_wq);
		kfs_ioend_wq = NULL;
	}
}

static inline u32 kfs_inline_data_cap(const struct kfs_inode_info *ki)
{
	return KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
}

static void kfs_record_write_telemetry(struct inode *inode, size_t bytes,
				       bool is_overwrite)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	u32 sample = is_overwrite ? 256U : 0U;

	ki->last_write_jiffies = jiffies;
	ki->write_count++;
	/* EWMA (alpha = 1/4) scaled to [0..256] for HOT/WARM/COLD selection. */
	ki->overwrite_ewma = ((ki->overwrite_ewma * 3U) + sample) >> 2;
	atomic64_add(bytes, &sbi->vfs_bytes_written);
}

/*
 * Promote an inline-data regular file (KFS_INODE_INLINE_DATA) to a standard
 * extent-backed file while preserving tail inline xattrs in payload[].
 * Caller holds inode_lock(inode) (Rank 4) and does NOT hold cp_rwsem.
 */
int kfs_promote_inline_data(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 front_cap = kfs_inline_data_cap(ki);
	loff_t isize = i_size_read(inode);
	struct folio *data_folio = NULL;
	struct folio *node_folio;
	struct kfs_inode *raw;
	char *buf = NULL;
	u64 phys = KFS_NULL_BLKADDR;
	struct kfs_ext_map map;
	int ret;

	if (!(ki->i_flags & KFS_INODE_INLINE_DATA))
		return 0;

	if (isize <= 0) {
		node_folio = kfs_node_folio_get(sbi, inode->i_ino,
						KFS_BLK_INODE);
		if (IS_ERR(node_folio))
			return PTR_ERR(node_folio);
		raw = kmap_local_folio(node_folio, 0);
		memset(raw->payload, 0, front_cap);
		kunmap_local(raw);
		kfs_node_folio_put(node_folio, true);

		ki->i_flags &= ~KFS_INODE_INLINE_DATA;
		ki->i_ext_depth = 0;
		ki->i_ext_count = 0;
		kfs_bump_ext_seq(ki);
		kfs_mark_inode_dirty_meta(inode);
		return 0;
	}

	buf = kzalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!buf)
		return -ENOMEM;

	/*
	 * Snapshot inline bytes before taking cp_rwsem. If folio 0 is already
	 * uptodate in page cache, prefer it so any in-flight inline write is
	 * preserved cleanly.
	 */
	data_folio = filemap_lock_folio(inode->i_mapping, 0);
	if (!IS_ERR(data_folio)) {
		if (folio_test_uptodate(data_folio)) {
			memcpy_from_folio(buf, data_folio, 0,
					  min_t(size_t, isize, front_cap));
		} else {
			folio_unlock(data_folio);
			folio_put(data_folio);
			data_folio = NULL;
		}
	} else {
		data_folio = NULL;
	}

	if (!data_folio) {
		node_folio = kfs_node_folio_get(sbi, inode->i_ino,
						KFS_BLK_INODE);
		if (IS_ERR(node_folio)) {
			kfree(buf);
			return PTR_ERR(node_folio);
		}
		raw = kmap_local_folio(node_folio, 0);
		memcpy(buf, raw->payload, min_t(size_t, isize, front_cap));
		kunmap_local(raw);
		kfs_node_folio_put(node_folio, false);
	}

	down_read(&sbi->cp_rwsem);

	ret = kfs_alloc_data_block(sbi, inode, 0,
				   kfs_select_data_head(sbi, inode, false),
				   &phys);
	if (ret)
		goto out_cp_unlock;

	/* Step 1: persist block data before exposing extent. */
	ret = kfs_write_data_blk(sbi, phys, buf, 0);
	if (ret) {
		kfs_invalidate_block(sbi, phys);
		goto out_cp_unlock;
	}

	memset(&map, 0, sizeof(map));
	map.logical_blk = 0;
	map.physical_blk = phys;
	map.len = 1;

	/*
	 * Step 2: clear inline front payload (keeping tail inline xattrs
	 * untouched) and atomically store CRC32C + insert the new extent.
	 */
	node_folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(node_folio)) {
		kfs_invalidate_block(sbi, phys);
		ret = PTR_ERR(node_folio);
		goto out_cp_unlock;
	}
	raw = kmap_local_folio(node_folio, 0);
	memset(raw->payload, 0, front_cap);
	kunmap_local(raw);
	kfs_node_folio_put(node_folio, true);

	ki->i_flags &= ~KFS_INODE_INLINE_DATA;
	ki->i_ext_depth = 0;
	ki->i_ext_count = 0;

	ret = kfs_ext_insert_csum(inode, &map, kfs_inode_has_data_csum(ki),
				  kfs_inode_has_data_csum(ki) ?
				  kfs_data_csum(sbi->csum_seed, buf) : 0);
	if (ret) {
		/* Restore inline payload cleanly so no user bytes are lost on error. */
		node_folio = kfs_node_folio_get(sbi, inode->i_ino,
						KFS_BLK_INODE);
		if (!IS_ERR(node_folio)) {
			raw = kmap_local_folio(node_folio, 0);
			memcpy(raw->payload, buf,
			       min_t(size_t, isize, front_cap));
			kunmap_local(raw);
			kfs_node_folio_put(node_folio, true);
		}
		ki->i_flags |= KFS_INODE_INLINE_DATA;
		ki->i_ext_depth = 0;
		ki->i_ext_count = 0;
		kfs_invalidate_block(sbi, phys);
		goto out_cp_unlock;
	}

	if (data_folio)
		folio_clear_dirty_for_io(data_folio);

out_cp_unlock:
	up_read(&sbi->cp_rwsem);
	if (data_folio) {
		folio_unlock(data_folio);
		folio_put(data_folio);
	}
	kfree(buf);
	return ret;
}

/*
 * Verify and read every 4 KiB block of @folio through kfs_read_data_blk() and
 * KFS_BLK_CSUM. Returns 0 on success (marking @folio uptodate), or -EIO on
 * CRC32C mismatch (invoking kfs_handle_error()). Caller holds folio_lock().
 */
static int kfs_read_folio_csum_verified(struct inode *inode,
					struct folio *folio)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	size_t fsize = folio_size(folio);
	u64 base_lblk = folio_pos(folio) >> KFS_BLOCK_SHIFT;
	size_t off;
	char *buf;
	int ret = 0;

	buf = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!buf)
		return -ENOMEM;

	for (off = 0; off < fsize; off += KFS_BLOCK_SIZE) {
		u64 lblk = base_lblk + (off >> KFS_BLOCK_SHIFT);
		struct kfs_ext_map map;

		ret = kfs_ext_lookup(inode, lblk, &map);
		if (ret)
			break;

		if (map.physical_blk == KFS_NULL_BLKADDR ||
		    (map.flags & KFS_EXT_UNWRITTEN)) {
			folio_zero_range(folio, off, KFS_BLOCK_SIZE);
			continue;
		}

		{
			u64 pblk;

			ret = kfs_ext_map_pblk(sbi, &map, lblk, &pblk);
			if (ret)
				break;

			ret = kfs_read_data_blk(sbi, pblk, buf);
			if (ret)
				break;

			if (map.flags & KFS_EXT_CSUM_VALID) {
				u32 expected = 0, actual;

				ret = kfs_csum_lookup_block(inode, &map, lblk,
							    &expected);
				if (ret)
					break;
				actual = kfs_data_csum(sbi->csum_seed, buf);
				if (actual != expected) {
					kfs_handle_error(sbi,
						"data CRC32C mismatch ino=%llu lblk=%llu pblk=%llu expected=0x%08x actual=0x%08x",
						(u64)inode->i_ino, lblk, pblk,
						expected, actual);
					ret = -EIO;
					break;
				}
			}

			memcpy_to_folio(folio, off, buf, KFS_BLOCK_SIZE);
		}
	}

	kfree(buf);
	if (!ret)
		folio_mark_uptodate(folio);
	return ret;
}

static bool kfs_iomap_valid(struct inode *inode, const struct iomap *iomap)
{
	return iomap->validity_cookie == atomic64_read(&KFS_I(inode)->ext_seq);
}

static struct folio *kfs_iomap_get_folio(struct iomap_iter *iter, loff_t pos,
					 unsigned len)
{
	struct inode *inode = iter->inode;
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;

	folio = iomap_get_folio(iter, pos, len);
	if (IS_ERR(folio))
		return folio;

	if (kfs_inode_has_data_csum(ki)) {
		/*
		 * Keep folio contents immutable while an in-flight CoW bio
		 * uses precomputed CRC32C digests.
		 */
		folio_wait_writeback(folio);

		/*
		 * On partial-block overwrites of a non-uptodate mapped folio,
		 * verify existing disk data via KFS_BLK_CSUM before merging.
		 */
		if (!folio_test_uptodate(folio) &&
		    iter->iomap.type == IOMAP_MAPPED &&
		    (pos > folio_pos(folio) ||
		     pos + len < folio_pos(folio) + folio_size(folio))) {
			int ret = kfs_read_folio_csum_verified(inode, folio);

			if (ret) {
				folio_unlock(folio);
				folio_put(folio);
				return ERR_PTR(ret);
			}
		}
	}

	return folio;
}

const KFS_IOMAP_WRITE_OPS kfs_iomap_folio_ops = {
	.get_folio	= kfs_iomap_get_folio,
	.iomap_valid	= kfs_iomap_valid,
};

static int kfs_iomap_begin_inline(struct inode *inode, loff_t pos,
				  loff_t length, unsigned flags,
				  struct iomap *iomap)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 front_cap = kfs_inline_data_cap(ki);
	struct folio *node_folio;
	const struct kfs_inode *raw;
	void *staging;

	if (pos >= front_cap) {
		iomap->type = IOMAP_HOLE;
		iomap->addr = IOMAP_NULL_ADDR;
		iomap->offset = pos;
		iomap->length = length;
		iomap->bdev = kfs_data_bdev(sbi);
		return 0;
	}

	/*
	 * Allocate a full zeroed page so offset_in_page(inline_data) == 0
	 * (required by iomap_inline_data_valid()) and so we never hold a
	 * Rank 8 node_folio lock across Rank 5 data folio acquisition.
	 */
	staging = (void *)get_zeroed_page(GFP_NOFS);
	if (!staging)
		return -ENOMEM;

	node_folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(node_folio)) {
		free_page((unsigned long)staging);
		return PTR_ERR(node_folio);
	}
	raw = kmap_local_folio(node_folio, 0);
	memcpy(staging, raw->payload, front_cap);
	kunmap_local(raw);
	kfs_node_folio_put(node_folio, false);

	iomap->type = IOMAP_INLINE;
	iomap->addr = IOMAP_NULL_ADDR;
	iomap->offset = 0;
	iomap->length = front_cap;
	iomap->inline_data = staging;
	iomap->private = staging;
	iomap->bdev = kfs_data_bdev(sbi);
	kfs_iomap_set_folio_ops(iomap, &kfs_iomap_folio_ops);
	iomap->validity_cookie = atomic64_read(&ki->ext_seq);
	if (flags & IOMAP_WRITE)
		iomap->flags |= IOMAP_F_DIRTY;
	return 0;
}

static int kfs_iomap_begin_dio_write(struct inode *inode, loff_t pos,
				     loff_t length, struct iomap *iomap)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u64 lblk = pos >> KFS_BLOCK_SHIFT;
	u32 nr_blks = max_t(u32, 1U, (u32)(length >> KFS_BLOCK_SHIFT));
	struct kfs_ext_map map;
	u64 first_phys = KFS_NULL_BLKADDR;
	u32 run = 0;
	int ret;

	/* Bound each DIO CoW mapping to KFS_CSUM_PER_BLOCK for clean csum packing. */
	if (nr_blks > KFS_CSUM_PER_BLOCK)
		nr_blks = KFS_CSUM_PER_BLOCK;

	down_read(&sbi->cp_rwsem);

	ret = kfs_ext_lookup(inode, lblk, &map);
	if (ret) {
		up_read(&sbi->cp_rwsem);
		return ret;
	}

	ret = kfs_validate_ext_map(sbi, &map);
	if (ret) {
		up_read(&sbi->cp_rwsem);
		return ret;
	}

	/* Adaptive IPU path for unchecksummed conventional overwrites. */
	if (map.physical_blk != KFS_NULL_BLKADDR &&
	    !(map.flags & KFS_EXT_UNWRITTEN) &&
	    kfs_can_ipu(sbi, inode, map.physical_blk + (lblk - map.logical_blk))) {
		u64 pblk;
		u32 avail;

		ret = kfs_ext_map_pblk(sbi, &map, lblk, &pblk);
		if (ret) {
			up_read(&sbi->cp_rwsem);
			return ret;
		}
		avail = (u32)(map.logical_blk + map.len - lblk);

		run = min(nr_blks, avail);
		if (run == 0 || !kfs_is_valid_main_blk(sbi, pblk + run - 1)) {
			up_read(&sbi->cp_rwsem);
			return -EUCLEAN;
		}
		iomap->type = IOMAP_MAPPED;
		iomap->addr = pblk << KFS_BLOCK_SHIFT;
		iomap->offset = lblk << KFS_BLOCK_SHIFT;
		iomap->length = (u64)run << KFS_BLOCK_SHIFT;
		iomap->flags = 0;
		iomap->bdev = kfs_data_bdev(sbi);
		up_read(&sbi->cp_rwsem);
		return 0;
	}

	/* Preallocated unwritten extent without DATA_CSUM can write in place. */
	if (map.physical_blk != KFS_NULL_BLKADDR &&
	    (map.flags & KFS_EXT_UNWRITTEN) &&
	    !kfs_inode_has_data_csum(ki)) {
		u64 pblk;
		u32 avail;

		ret = kfs_ext_map_pblk(sbi, &map, lblk, &pblk);
		if (ret) {
			up_read(&sbi->cp_rwsem);
			return ret;
		}
		avail = (u32)(map.logical_blk + map.len - lblk);

		run = min(nr_blks, avail);
		if (run == 0 || !kfs_is_valid_main_blk(sbi, pblk + run - 1)) {
			up_read(&sbi->cp_rwsem);
			return -EUCLEAN;
		}
		iomap->type = IOMAP_UNWRITTEN;
		iomap->addr = pblk << KFS_BLOCK_SHIFT;
		iomap->offset = lblk << KFS_BLOCK_SHIFT;
		iomap->length = (u64)run << KFS_BLOCK_SHIFT;
		iomap->flags = IOMAP_F_DIRTY;
		iomap->bdev = kfs_data_bdev(sbi);
		up_read(&sbi->cp_rwsem);
		return 0;
	}

	/*
	 * CoW path: hold an inflight CoW I/O reference across allocation ->
	 * bio submission -> extent insertion -> kfs_iomap_end() so a
	 * checkpoint never snapshots allocated SIT bits before their extent
	 * is inserted.
	 */
	up_read(&sbi->cp_rwsem);
	kfs_cow_io_enter(sbi);
	down_read(&sbi->cp_rwsem);

	while (run < nr_blks) {
		u64 pblk = KFS_NULL_BLKADDR;
		enum kfs_curseg_type hint =
			kfs_select_data_head(sbi, inode, false);

		ret = kfs_alloc_data_block(sbi, inode, lblk + run, hint, &pblk);
		if (ret) {
			if (run > 0) {
				ret = 0;
				break;
			}
			up_read(&sbi->cp_rwsem);
			kfs_cow_io_put(sbi);
			return ret;
		}
		if (run == 0) {
			first_phys = pblk;
			run = 1;
		} else if (pblk == first_phys + run) {
			run++;
		} else {
			/* Segment rolled; return excess block and cap this bio. */
			kfs_invalidate_block(sbi, pblk);
			break;
		}
	}

	up_read(&sbi->cp_rwsem);

	iomap->type = IOMAP_MAPPED;
	iomap->addr = first_phys << KFS_BLOCK_SHIFT;
	iomap->offset = lblk << KFS_BLOCK_SHIFT;
	iomap->length = (u64)run << KFS_BLOCK_SHIFT;
	iomap->flags = IOMAP_F_NEW | IOMAP_F_DIRTY | IOMAP_F_PRIVATE;
	iomap->bdev = kfs_data_bdev(sbi);
	return 0;
}

static int kfs_iomap_begin(struct inode *inode, loff_t pos, loff_t length,
			   unsigned flags, struct iomap *iomap,
			   struct iomap *srcmap)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_ext_map map;
	u64 lblk, cookie;
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	if (ki->i_flags & KFS_INODE_INLINE_DATA)
		return kfs_iomap_begin_inline(inode, pos, length, flags, iomap);

	if ((flags & IOMAP_DIRECT) && (flags & IOMAP_WRITE))
		return kfs_iomap_begin_dio_write(inode, pos, length, iomap);

	lblk = pos >> KFS_BLOCK_SHIFT;
	cookie = atomic64_read(&ki->ext_seq);

	ret = kfs_ext_lookup(inode, lblk, &map);
	if (ret)
		return ret;

	iomap->bdev = kfs_data_bdev(sbi);
	kfs_iomap_set_folio_ops(iomap, &kfs_iomap_folio_ops);
	iomap->validity_cookie = cookie;

	ret = kfs_validate_ext_map(sbi, &map);
	if (ret)
		return ret;

	if (map.physical_blk == KFS_NULL_BLKADDR) {
		bool want_delalloc = (flags & IOMAP_WRITE) &&
				     !(flags & IOMAP_ZERO);

		if (flags & (IOMAP_WRITE | IOMAP_ZERO)) {
			loff_t start = round_down(pos, KFS_BLOCK_SIZE);
			u64 want = round_up(pos + length, KFS_BLOCK_SIZE) - start;
			u64 max_len = (map.len == U32_MAX) ?
				want : ((u64)map.len << KFS_BLOCK_SHIFT);
			u64 span = min(want, max_len);

			/*
			 * Delalloc lives strictly in pagecache until writeback.
			 * Linux 7.0+ iomap_zero_range() skips IOMAP_HOLE without
			 * flushing pagecache, so report IOMAP_DELALLOC whenever
			 * dirty/writeback folios exist over an unallocated span.
			 */
			if (!want_delalloc && (flags & IOMAP_ZERO) && span > 0 &&
			    filemap_range_needs_writeback(inode->i_mapping,
							  start,
							  start + span - 1))
				want_delalloc = true;

			if (want_delalloc) {
				iomap->type = IOMAP_DELALLOC;
				iomap->addr = IOMAP_NULL_ADDR;
				iomap->offset = start;
				iomap->length = span;
				iomap->flags = IOMAP_F_NEW | IOMAP_F_DIRTY;
				return 0;
			}
		}

		iomap->type = IOMAP_HOLE;
		iomap->addr = IOMAP_NULL_ADDR;
		iomap->offset = map.logical_blk << KFS_BLOCK_SHIFT;
		if (map.len == U32_MAX) {
			/*
			 * Trailing hole with no subsequent extent: span the
			 * full remaining request in one step so FIEMAP /
			 * SEEK_HOLE / SEEK_DATA never loop across s_maxbytes.
			 */
			u64 rem = (u64)(pos - iomap->offset) + (u64)length;

			if (rem < (u64)length ||
			    iomap->offset + rem < iomap->offset)
				rem = U64_MAX - iomap->offset;
			iomap->length = rem;
		} else {
			iomap->length = (u64)map.len << KFS_BLOCK_SHIFT;
		}
		iomap->flags = 0;
		return 0;
	}

	iomap->offset = map.logical_blk << KFS_BLOCK_SHIFT;
	iomap->length = (u64)map.len << KFS_BLOCK_SHIFT;
	iomap->addr = map.physical_blk << KFS_BLOCK_SHIFT;

	if (map.flags & KFS_EXT_UNWRITTEN) {
		iomap->type = IOMAP_UNWRITTEN;
		iomap->flags = (flags & IOMAP_WRITE) ? IOMAP_F_DIRTY : 0;
	} else {
		iomap->type = IOMAP_MAPPED;
		iomap->flags = (flags & IOMAP_WRITE) ? IOMAP_F_DIRTY : 0;
	}

	return 0;
}

/*
 * Release up to @nr_blks of buffered-write delalloc reservation back to
 * sbi->avail_blocks (clamped to phys_free inside kfs_release_blocks()).
 */
static void kfs_release_delalloc(struct kfs_sb_info *sbi, u64 nr_blks)
{
	s64 cur, sub;

	if (!nr_blks)
		return;

	do {
		cur = atomic64_read(&sbi->delalloc_blocks);
		if (cur <= 0)
			return;
		sub = min_t(s64, cur, (s64)nr_blks);
	} while (atomic64_cmpxchg(&sbi->delalloc_blocks, cur, cur - sub) != cur);

	kfs_release_blocks(sbi, (u64)sub);
}

static int kfs_iomap_end(struct inode *inode, loff_t pos, loff_t length,
			 ssize_t written, unsigned flags, struct iomap *iomap)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret = 0;

	if (iomap->type == IOMAP_INLINE && iomap->private) {
		if ((flags & (IOMAP_WRITE | IOMAP_ZERO)) && written > 0) {
			u32 front_cap = kfs_inline_data_cap(ki);
			size_t copy_len = min_t(size_t, written,
						front_cap - (u32)pos);
			struct folio *node_folio;

			node_folio = kfs_node_folio_get(sbi, inode->i_ino,
							KFS_BLK_INODE);
			if (IS_ERR(node_folio)) {
				ret = PTR_ERR(node_folio);
			} else {
				struct kfs_inode *raw =
					kmap_local_folio(node_folio, 0);
				memcpy(raw->payload + pos,
				       (u8 *)iomap->private + pos, copy_len);
				kunmap_local(raw);
				kfs_node_folio_put(node_folio, true);
				set_bit(KFS_FI_INLINE_DIRTY, &ki->state_flags);
				kfs_mark_inode_dirty_meta(inode);
			}
		}
		free_page((unsigned long)iomap->private);
		iomap->private = NULL;
		iomap->inline_data = NULL;
		if (ret)
			return ret;
	}

	/*
	 * Release any unsubmitted CoW physical blocks from a short or failed
	 * DIO write mapping so SIT never leaks allocated blocks.
	 */
	if ((flags & IOMAP_DIRECT) && (flags & IOMAP_WRITE) &&
	    (iomap->flags & IOMAP_F_PRIVATE)) {
		if (!kfs_is_shutdown(sbi)) {
			u64 submitted = (written > 0) ?
					round_up((u64)written, KFS_BLOCK_SIZE) : 0;

			if (submitted < iomap->length) {
				u64 pblk = (iomap->addr + submitted) >> KFS_BLOCK_SHIFT;
				u32 leftover = (u32)((iomap->length - submitted) >>
						     KFS_BLOCK_SHIFT);
				u32 i;

				down_read(&sbi->cp_rwsem);
				for (i = 0; i < leftover; i++)
					kfs_invalidate_block(sbi, pblk + i);
				up_read(&sbi->cp_rwsem);
			}
		}
		kfs_cow_io_put(sbi);
	}

	return 0;
}

const struct iomap_ops kfs_iomap_ops = {
	.iomap_begin	= kfs_iomap_begin,
	.iomap_end	= kfs_iomap_end,
};

/*
 * Writeback block mapper (called with Rank 5 data folio_lock held).
 * Acquires Rank 6 cp_rwsem read -> Rank 7 ext_rwsem -> Rank 9/10 alloc.
 */
static int kfs_writeback_map_blocks(struct iomap_writepage_ctx *wpc,
				    struct inode *inode, loff_t offset,
				    unsigned len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_ext_map map;
	u64 lblk = offset >> KFS_BLOCK_SHIFT;
	u64 new_phys = KFS_NULL_BLKADDR;
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	/* Inline data already lives in KFS_BLK_INODE; nothing to map to data bdev. */
	if (ki->i_flags & KFS_INODE_INLINE_DATA) {
		wpc->iomap.type = IOMAP_HOLE;
		wpc->iomap.addr = IOMAP_NULL_ADDR;
		wpc->iomap.offset = offset;
		wpc->iomap.length = len;
		wpc->iomap.flags = 0;
		wpc->iomap.bdev = kfs_data_bdev(sbi);
		return 0;
	}

	down_read(&sbi->cp_rwsem);

	ret = kfs_ext_lookup(inode, lblk, &map);
	if (ret) {
		up_read(&sbi->cp_rwsem);
		return ret;
	}

	ret = kfs_validate_ext_map(sbi, &map);
	if (ret) {
		up_read(&sbi->cp_rwsem);
		return ret;
	}

	/* Adaptive IPU for unchecksummed conventional overwrites. */
	if (map.physical_blk != KFS_NULL_BLKADDR &&
	    !(map.flags & KFS_EXT_UNWRITTEN) &&
	    kfs_can_ipu(sbi, inode, map.physical_blk + (lblk - map.logical_blk))) {
		u64 pblk;

		ret = kfs_ext_map_pblk(sbi, &map, lblk, &pblk);
		if (ret) {
			up_read(&sbi->cp_rwsem);
			return ret;
		}

		wpc->iomap.type = IOMAP_MAPPED;
		wpc->iomap.addr = pblk << KFS_BLOCK_SHIFT;
		wpc->iomap.offset = lblk << KFS_BLOCK_SHIFT;
		wpc->iomap.length = KFS_BLOCK_SIZE;
		wpc->iomap.flags = 0;
		wpc->iomap.bdev = kfs_data_bdev(sbi);
		up_read(&sbi->cp_rwsem);
		return 0;
	}

	/* Unwritten extent without DATA_CSUM: write in place, convert on end_io. */
	if (map.physical_blk != KFS_NULL_BLKADDR &&
	    (map.flags & KFS_EXT_UNWRITTEN) &&
	    !kfs_inode_has_data_csum(ki)) {
		u64 pblk;

		ret = kfs_ext_map_pblk(sbi, &map, lblk, &pblk);
		if (ret) {
			up_read(&sbi->cp_rwsem);
			return ret;
		}

		wpc->iomap.type = IOMAP_UNWRITTEN;
		wpc->iomap.addr = pblk << KFS_BLOCK_SHIFT;
		wpc->iomap.offset = lblk << KFS_BLOCK_SHIFT;
		wpc->iomap.length = KFS_BLOCK_SIZE;
		wpc->iomap.flags = 0;
		wpc->iomap.bdev = kfs_data_bdev(sbi);
		up_read(&sbi->cp_rwsem);
		return 0;
	}

	/*
	 * Ordered CoW allocation: allocate a fresh Main Area block now, but
	 * defer CRC32C storage and extent insertion until kfs_ioend_worker()
	 * runs after bio completion. Adjacent curseg blocks automatically
	 * merge into one multi-page ioend bio inside iomap.
	 */
	ret = kfs_alloc_data_block(sbi, inode, lblk,
				   kfs_select_data_head(sbi, inode, false),
				   &new_phys);
	up_read(&sbi->cp_rwsem);
	if (ret)
		return ret;

	wpc->iomap.type = IOMAP_MAPPED;
	wpc->iomap.addr = new_phys << KFS_BLOCK_SHIFT;
	wpc->iomap.offset = lblk << KFS_BLOCK_SHIFT;
	wpc->iomap.length = KFS_BLOCK_SIZE;
	wpc->iomap.flags = IOMAP_F_NEW | KFS_IOMAP_WB_COW_FLAG;
	wpc->iomap.bdev = kfs_data_bdev(sbi);
	return 0;
}

static void kfs_ioend_worker(struct work_struct *work)
{
	struct kfs_ioend_work *w =
		container_of(work, struct kfs_ioend_work, work);
	struct iomap_ioend *ioend = w->ioend;
	struct inode *inode = ioend->io_inode;
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	int err = blk_status_to_errno(ioend->io_bio.bi_status);
	u32 i;

	if (err) {
		if (kfs_ioend_is_cow(ioend) && !kfs_is_shutdown(sbi)) {
			down_read(&sbi->cp_rwsem);
			for (i = 0; i < w->nr_blks; i++)
				kfs_invalidate_block(sbi, w->start_pblk + i);
			up_read(&sbi->cp_rwsem);
		}
		kfs_release_delalloc(sbi, w->nr_blks);
		iomap_finish_ioends(ioend, err);
		kfs_cow_io_put(sbi);
		kfree(w);
		return;
	}

	down_read(&sbi->cp_rwsem);

	if (kfs_ioend_is_cow(ioend)) {
		for (i = 0; i < w->nr_blks; i++) {
			struct kfs_ext_map map;

			memset(&map, 0, sizeof(map));
			map.logical_blk = w->start_lblk + i;
			map.physical_blk = w->start_pblk + i;
			map.len = 1;

			err = kfs_ext_insert_csum(inode, &map, w->has_csum,
						  w->has_csum ? w->csums[i] : 0);
			if (err)
				break;
		}
		/* Reclaim any blocks that failed before extent insertion. */
		if (err && !kfs_is_shutdown(sbi)) {
			for (; i < w->nr_blks; i++)
				kfs_invalidate_block(sbi, w->start_pblk + i);
		}
	} else if (kfs_ioend_is_unwritten(ioend)) {
		err = kfs_ext_convert_unwritten(inode, w->start_lblk,
						w->nr_blks);
	}

	up_read(&sbi->cp_rwsem);

	kfs_release_delalloc(sbi, w->nr_blks);
	iomap_finish_ioends(ioend, err);
	kfs_cow_io_put(sbi);
	kfree(w);
}

static void kfs_writepage_end_bio(struct bio *bio)
{
	struct kfs_ioend_work *w = bio->bi_private;

	queue_work(kfs_ioend_wq, &w->work);
}

/*
 * Compute per-4KiB seeded CRC32C digests across @bio. Handles both
 * page-aligned buffered writeback bvecs and arbitrarily split 512B-aligned
 * O_DIRECT user buffers cleanly.
 */
static int kfs_compute_bio_csums(struct kfs_sb_info *sbi, struct bio *bio,
				 u32 *csums, u32 nr_blks)
{
	struct bio_vec *bvec;
	struct bvec_iter_all iter_all;
	u8 *accum = NULL;
	u32 accum_len = 0;
	u32 idx = 0;

	bio_for_each_segment_all(bvec, bio, iter_all) {
		unsigned int off = 0;

		while (off < bvec->bv_len && idx < nr_blks) {
			unsigned int pg_off = bvec->bv_offset + off;
			unsigned int in_page = pg_off & ~PAGE_MASK;
			unsigned int chunk = min_t(unsigned int,
						   bvec->bv_len - off,
						   PAGE_SIZE - in_page);
			struct page *pg = bvec->bv_page + (pg_off >> PAGE_SHIFT);
			void *kaddr;

			if (accum_len == 0 && chunk >= KFS_BLOCK_SIZE) {
				kaddr = kmap_local_page(pg);
				csums[idx++] = kfs_data_csum(sbi->csum_seed,
							(u8 *)kaddr + in_page);
				kunmap_local(kaddr);
				off += KFS_BLOCK_SIZE;
				continue;
			}

			if (!accum) {
				accum = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
				if (!accum)
					return -ENOMEM;
			}

			chunk = min_t(unsigned int, chunk,
				      KFS_BLOCK_SIZE - accum_len);
			kaddr = kmap_local_page(pg);
			memcpy(accum + accum_len, (u8 *)kaddr + in_page, chunk);
			kunmap_local(kaddr);
			accum_len += chunk;
			off += chunk;

			if (accum_len == KFS_BLOCK_SIZE) {
				csums[idx++] = kfs_data_csum(sbi->csum_seed,
							     accum);
				accum_len = 0;
			}
		}
	}

	kfree(accum);
	return 0;
}

static int kfs_prepare_ioend(struct iomap_ioend *ioend, int status)
{
	struct inode *inode = ioend->io_inode;
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 bio_bytes = ioend->io_bio.bi_iter.bi_size;
	u32 nr_blks = bio_bytes >> KFS_BLOCK_SHIFT;
	bool need_work;
	bool has_csum;
	struct kfs_ioend_work *w;

	need_work = kfs_ioend_is_cow(ioend) || kfs_ioend_is_unwritten(ioend);
	if (!need_work) {
		if (!status)
			atomic64_add(bio_bytes, &sbi->device_bytes_written);
		kfs_release_delalloc(sbi, nr_blks);
		return status;
	}

	if (status) {
		if (kfs_ioend_is_cow(ioend) && !kfs_is_shutdown(sbi)) {
			u64 pblk = ioend->io_sector >>
				   (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
			u32 i;

			down_read(&sbi->cp_rwsem);
			for (i = 0; i < nr_blks; i++)
				kfs_invalidate_block(sbi, pblk + i);
			up_read(&sbi->cp_rwsem);
		}
		kfs_release_delalloc(sbi, nr_blks);
		return status;
	}

	has_csum = kfs_ioend_is_cow(ioend) &&
		   kfs_inode_has_data_csum(ki);

	w = kzalloc(struct_size(w, csums, has_csum ? nr_blks : 0), GFP_NOFS);
	if (!w) {
		/*
		 * On OOM, invalidate unused CoW blocks directly and let iomap
		 * finish the ioend with -ENOMEM.
		 */
		if (kfs_ioend_is_cow(ioend) && !kfs_is_shutdown(sbi)) {
			u64 pblk = ioend->io_sector >>
				   (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
			u32 i;

			down_read(&sbi->cp_rwsem);
			for (i = 0; i < nr_blks; i++)
				kfs_invalidate_block(sbi, pblk + i);
			up_read(&sbi->cp_rwsem);
		}
		kfs_release_delalloc(sbi, nr_blks);
		return status ? status : -ENOMEM;
	}

	INIT_WORK(&w->work, kfs_ioend_worker);
	w->ioend = ioend;
	w->start_lblk = ioend->io_offset >> KFS_BLOCK_SHIFT;
	w->start_pblk = ioend->io_sector >> (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
	w->nr_blks = nr_blks;
	w->has_csum = has_csum;

	if (has_csum) {
		int csum_err = kfs_compute_bio_csums(sbi, &ioend->io_bio,
						     w->csums, nr_blks);
		if (csum_err) {
			kfree(w);
			if (!kfs_is_shutdown(sbi)) {
				u64 pblk = ioend->io_sector >>
					   (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
				u32 i;

				down_read(&sbi->cp_rwsem);
				for (i = 0; i < nr_blks; i++)
					kfs_invalidate_block(sbi, pblk + i);
				up_read(&sbi->cp_rwsem);
			}
			kfs_release_delalloc(sbi, nr_blks);
			return csum_err;
		}
	}
	atomic64_add(bio_bytes, &sbi->device_bytes_written);

	kfs_cow_io_get(sbi);
	ioend->io_bio.bi_private = w;
	ioend->io_bio.bi_end_io = kfs_writepage_end_bio;
	return 0;
}

#if KFS_IOMAP_NEW_WRITEBACK
static ssize_t kfs_writeback_range(struct iomap_writepage_ctx *wpc,
				   struct folio *folio, u64 pos,
				   unsigned int len, u64 end_pos)
{
	int ret;

	ret = kfs_writeback_map_blocks(wpc, wpc->inode, pos, len);
	if (ret)
		return ret;

	return iomap_add_to_ioend(wpc, folio, pos, end_pos, len);
}

static int kfs_writeback_submit(struct iomap_writepage_ctx *wpc, int error)
{
	if (!wpc->wb_ctx)
		return error;

	error = kfs_prepare_ioend(wpc->wb_ctx, error);
	return iomap_ioend_writeback_submit(wpc, error);
}

const struct iomap_writeback_ops kfs_writeback_ops = {
	.writeback_range	= kfs_writeback_range,
	.writeback_submit	= kfs_writeback_submit,
};
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static int kfs_submit_ioend(struct iomap_writepage_ctx *wpc, int status)
{
	status = kfs_prepare_ioend(wpc->ioend, status);
	if (!status)
		submit_bio(&wpc->ioend->io_bio);
	return status;
}

const struct iomap_writeback_ops kfs_writeback_ops = {
	.map_blocks	= kfs_writeback_map_blocks,
	.submit_ioend	= kfs_submit_ioend,
};
#else
const struct iomap_writeback_ops kfs_writeback_ops = {
	.map_blocks	= kfs_writeback_map_blocks,
	.prepare_ioend	= kfs_prepare_ioend,
};
#endif

static int kfs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct kfs_inode_info *ki = KFS_I(inode);

	if (kfs_inode_has_data_csum(ki) &&
	    !(ki->i_flags & KFS_INODE_INLINE_DATA)) {
		int ret = kfs_read_folio_csum_verified(inode, folio);

		folio_unlock(folio);
		return ret;
	}

	return kfs_iomap_read_folio(folio, &kfs_iomap_ops);
}

static void kfs_readahead(struct readahead_control *rac)
{
	struct inode *inode = rac->mapping->host;
	struct kfs_inode_info *ki = KFS_I(inode);

	if (kfs_inode_has_data_csum(ki) &&
	    !(ki->i_flags & KFS_INODE_INLINE_DATA)) {
		struct folio *folio;

		while ((folio = readahead_folio(rac)) != NULL) {
			kfs_read_folio_csum_verified(inode, folio);
			folio_unlock(folio);
		}
		return;
	}

	kfs_iomap_readahead(rac, &kfs_iomap_ops);
}

static int kfs_writepages(struct address_space *mapping,
			  struct writeback_control *wbc)
{
	struct kfs_sb_info *sbi = KFS_SB(mapping->host->i_sb);
	int ret;

	kfs_cow_io_enter(sbi);
#if KFS_IOMAP_NEW_WRITEBACK
	{
		struct iomap_writepage_ctx wpc = {
			.inode	= mapping->host,
			.wbc	= wbc,
			.ops	= &kfs_writeback_ops,
		};

		ret = iomap_writepages(&wpc);
	}
#else
	{
		struct iomap_writepage_ctx wpc = { };

		ret = iomap_writepages(mapping, wbc, &wpc, &kfs_writeback_ops);
	}
#endif
	kfs_cow_io_put(sbi);
	return ret;
}

/*
 * Charge delalloc_blocks and avail_blocks strictly once per clean->dirty folio
 * transition so repeated sub-block writes into an already-dirty folio never
 * leak reservation blocks.
 */
static bool kfs_dirty_folio(struct address_space *mapping, struct folio *folio)
{
	bool dirtied = iomap_dirty_folio(mapping, folio);

	if (dirtied && mapping->host) {
		struct kfs_sb_info *sbi = KFS_SB(mapping->host->i_sb);
		u64 blks = folio_size(folio) >> KFS_BLOCK_SHIFT;

		percpu_counter_sub(&sbi->avail_blocks, (s64)blks);
		atomic64_add(blks, &sbi->delalloc_blocks);
	}
	return dirtied;
}

static void kfs_invalidate_folio(struct folio *folio, size_t offset,
				 size_t len)
{
	if (offset == 0 && len == folio_size(folio) &&
	    folio_test_dirty(folio) && folio->mapping && folio->mapping->host) {
		struct kfs_sb_info *sbi = KFS_SB(folio->mapping->host->i_sb);

		kfs_release_delalloc(sbi, folio_size(folio) >> KFS_BLOCK_SHIFT);
	}
	iomap_invalidate_folio(folio, offset, len);
}

const struct address_space_operations kfs_file_aops = {
	.read_folio		= kfs_read_folio,
	.readahead		= kfs_readahead,
	.writepages		= kfs_writepages,
	.dirty_folio		= kfs_dirty_folio,
	.release_folio		= iomap_release_folio,
	.invalidate_folio	= kfs_invalidate_folio,
	.direct_IO		= noop_direct_IO,
	.is_partially_uptodate	= iomap_is_partially_uptodate,
	.migrate_folio		= filemap_migrate_folio,
	.error_remove_folio	= generic_error_remove_folio,
};

/*
 * Direct I/O bio submission hook:
 *   - For CoW writes (IOMAP_F_PRIVATE): waits synchronously for data bio
 *     completion, then stores CRC32C and inserts extents so crashes never
 *     expose uninitialized blocks.
 *   - For DATA_CSUM reads: waits synchronously and verifies every 4 KiB
 *     block against KFS_BLK_CSUM, returning -EIO on bitrot.
 */
static void kfs_dio_submit_io(const struct iomap_iter *iter, struct bio *bio,
			      loff_t file_offset)
{
	struct inode *inode = iter->inode;
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	bool is_write = op_is_write(bio_op(bio));
	bool is_cow = is_write && (iter->iomap.flags & IOMAP_F_PRIVATE);
	bool need_read_csum = !is_write && kfs_inode_has_data_csum(ki) &&
			      iter->iomap.type == IOMAP_MAPPED;
	u32 bio_bytes = bio->bi_iter.bi_size;
	u32 nr_blks = bio_bytes >> KFS_BLOCK_SHIFT;
	u64 start_lblk = file_offset >> KFS_BLOCK_SHIFT;
	u64 start_pblk = bio->bi_iter.bi_sector >>
			 (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
	bio_end_io_t *orig_end_io;
	void *orig_private;
	u32 *csums = NULL;
	int err = 0;

	if (!is_cow && !need_read_csum) {
		if (is_write)
			atomic64_add(bio_bytes, &sbi->device_bytes_written);
		submit_bio(bio);
		return;
	}

	if (is_cow && kfs_inode_has_data_csum(ki) && nr_blks > 0) {
		csums = kmalloc_array(nr_blks, sizeof(*csums), GFP_NOFS);
		if (csums)
			err = kfs_compute_bio_csums(sbi, bio, csums, nr_blks);
		else
			err = -ENOMEM;
		if (err) {
			kfree(csums);
			down_read(&sbi->cp_rwsem);
			for (u32 i = 0; i < nr_blks; i++)
				kfs_invalidate_block(sbi, start_pblk + i);
			up_read(&sbi->cp_rwsem);
			bio->bi_status = errno_to_blk_status(err);
			iomap_dio_bio_end_io(bio);
			return;
		}
	}

	orig_end_io = bio->bi_end_io;
	orig_private = bio->bi_private;
	err = submit_bio_wait(bio);
	bio->bi_end_io = orig_end_io;
	bio->bi_private = orig_private;

	if (is_cow) {
		u32 i = 0;

		if (!err)
			atomic64_add(bio_bytes, &sbi->device_bytes_written);

		down_read(&sbi->cp_rwsem);
		if (!err) {
			for (i = 0; i < nr_blks; i++) {
				struct kfs_ext_map map;

				memset(&map, 0, sizeof(map));
				map.logical_blk = start_lblk + i;
				map.physical_blk = start_pblk + i;
				map.len = 1;

				err = kfs_ext_insert_csum(inode, &map,
							  csums != NULL,
							  csums ? csums[i] : 0);
				if (err)
					break;
			}
		}
		if (err && !kfs_is_shutdown(sbi)) {
			for (; i < nr_blks; i++)
				kfs_invalidate_block(sbi, start_pblk + i);
		}
		up_read(&sbi->cp_rwsem);
		kfree(csums);
	} else if (need_read_csum && !err && nr_blks > 0) {
		u32 *actual_csums;
		u32 idx;

		actual_csums = kmalloc_array(nr_blks, sizeof(*actual_csums),
					     GFP_NOFS);
		if (!actual_csums) {
			err = -ENOMEM;
		} else {
			err = kfs_compute_bio_csums(sbi, bio, actual_csums,
						    nr_blks);
			for (idx = 0; !err && idx < nr_blks; idx++) {
				u64 lblk = start_lblk + idx;
				struct kfs_ext_map map;
				u32 expected = 0;

				err = kfs_ext_lookup(inode, lblk, &map);
				if (err)
					break;
				if (!(map.flags & KFS_EXT_CSUM_VALID))
					continue;
				err = kfs_csum_lookup_block(inode, &map, lblk,
							    &expected);
				if (err)
					break;
				if (actual_csums[idx] != expected) {
					kfs_handle_error(sbi,
						"DIO data CRC32C mismatch ino=%llu lblk=%llu expected=0x%08x actual=0x%08x",
						(u64)inode->i_ino, lblk,
						expected, actual_csums[idx]);
					err = -EIO;
					break;
				}
			}
			kfree(actual_csums);
		}
	}

	bio->bi_status = errno_to_blk_status(err);
	iomap_dio_bio_end_io(bio);
}

static int kfs_dio_end_io(struct kiocb *iocb, ssize_t size, int error,
			  unsigned flags)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	loff_t end = iocb->ki_pos + size;

	if (error || size <= 0)
		return error;

	if (flags & IOMAP_DIO_UNWRITTEN) {
		u64 lblk = iocb->ki_pos >> KFS_BLOCK_SHIFT;
		u32 nr_blks = DIV_ROUND_UP_ULL(size, KFS_BLOCK_SIZE);

		down_read(&sbi->cp_rwsem);
		error = kfs_ext_convert_unwritten(inode, lblk, nr_blks);
		up_read(&sbi->cp_rwsem);
		if (error)
			return error;
	}

	if (end > i_size_read(inode)) {
		i_size_write(inode, end);
		kfs_mark_inode_dirty_meta(inode);
	}

	return 0;
}

/*
 * Read-only DIO ops omit end_io so an O_DIRECT read past EOF never updates
 * i_size; write DIO uses kfs_dio_ops with end_io for unwritten conversion
 * and i_size extension.
 */
static const struct iomap_dio_ops kfs_dio_read_ops = {
	.submit_io	= kfs_dio_submit_io,
};

const struct iomap_dio_ops kfs_dio_ops = {
	.submit_io	= kfs_dio_submit_io,
	.end_io		= kfs_dio_end_io,
};

static ssize_t kfs_file_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	ssize_t ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!iov_iter_count(to))
		return 0;

	if (iocb->ki_flags & IOCB_DIRECT) {
		bool aligned = !((iocb->ki_pos | iov_iter_count(to)) &
				 (KFS_BLOCK_SIZE - 1));

		if (aligned && !(ki->i_flags & KFS_INODE_INLINE_DATA)) {
			inode_lock_shared(inode);
			ret = iomap_dio_rw(iocb, to, &kfs_iomap_ops,
					   &kfs_dio_read_ops,
					   IOMAP_DIO_FORCE_WAIT, NULL, 0);
			inode_unlock_shared(inode);
			return ret;
		}
	}

	return generic_file_read_iter(iocb, to);
}

static ssize_t kfs_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	bool is_direct = (iocb->ki_flags & IOCB_DIRECT) != 0;
	size_t count = iov_iter_count(from);
	u64 data_blks = DIV_ROUND_UP_ULL(count, KFS_BLOCK_SIZE);
	u64 rsv_blks = data_blks + 3 +
		       DIV_ROUND_UP_ULL(data_blks, KFS_CSUM_PER_BLOCK);
	bool reserved = false;
	loff_t old_size;
	ssize_t ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!count)
		return 0;

	/*
	 * Reserve space against reserved_segs_op BEFORE taking Rank 4
	 * inode_lock so kfs_reserve_blocks() can drive Rank 3 FG GC cleanly
	 * and fail synchronously with -ENOSPC when OP reserve is exhausted.
	 */
	ret = kfs_reserve_blocks(sbi, rsv_blks);
	if (ret)
		return ret;
	reserved = true;

	inode_lock(inode);

	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		goto out_unlock;

	ret = file_modified(file);
	if (ret)
		goto out_unlock;

	old_size = i_size_read(inode);

	/* Promote inline data if direct I/O or growing beyond front capacity. */
	if ((ki->i_flags & KFS_INODE_INLINE_DATA) &&
	    (is_direct ||
	     iocb->ki_pos + iov_iter_count(from) > kfs_inline_data_cap(ki))) {
		ret = kfs_promote_inline_data(inode);
		if (ret)
			goto out_unlock;
	}

	if (is_direct) {
		bool aligned = !((iocb->ki_pos | iov_iter_count(from)) &
				 (KFS_BLOCK_SIZE - 1));

		if (aligned) {
			ret = iomap_dio_rw(iocb, from, &kfs_iomap_ops,
					   &kfs_dio_ops, IOMAP_DIO_FORCE_WAIT,
					   NULL, 0);
			if (ret > 0)
				kfs_record_write_telemetry(inode, ret,
					iocb->ki_pos - ret < old_size);
			kfs_release_blocks(sbi, rsv_blks);
			reserved = false;
			goto out_sync;
		}
		/*
		 * Unaligned O_DIRECT falls back cleanly to buffered I/O plus
		 * synchronous flush/invalidation for 4 KiB CoW/CRC coherence.
		 */
	}

	ret = kfs_iomap_file_buffered_write(iocb, from, &kfs_iomap_ops,
					    &kfs_iomap_folio_ops, NULL);
	if (ret > 0) {
		kfs_record_write_telemetry(inode, ret,
					   iocb->ki_pos - ret < old_size);
		/*
		 * Release the temporary syscall reservation now: any newly
		 * dirtied folios have already been charged 1:1 in
		 * kfs_dirty_folio() against avail_blocks / delalloc_blocks,
		 * while repeated sub-block writes into already-dirty folios
		 * and inline writes incur zero duplicate charge.
		 */
		kfs_release_blocks(sbi, rsv_blks);
		reserved = false;

		if (is_direct) {
			loff_t start = iocb->ki_pos - ret;
			loff_t end = iocb->ki_pos - 1;
			int err;

			err = filemap_write_and_wait_range(inode->i_mapping,
							   start, end);
			if (!err)
				invalidate_inode_pages2_range(inode->i_mapping,
					start >> PAGE_SHIFT, end >> PAGE_SHIFT);
			else
				ret = err;
		}
	}

out_sync:
	inode_unlock(inode);
	if (reserved)
		kfs_release_blocks(sbi, rsv_blks);
	if (ret > 0)
		ret = generic_write_sync(iocb, ret);
	return ret;

out_unlock:
	inode_unlock(inode);
	if (reserved)
		kfs_release_blocks(sbi, rsv_blks);
	return ret;
}

static vm_fault_t kfs_page_mkwrite(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	vm_fault_t ret;

	if (kfs_is_shutdown(sbi))
		return VM_FAULT_SIGBUS;

	sb_start_pagefault(inode->i_sb);
	file_update_time(vmf->vma->vm_file);

	if (ki->i_flags & KFS_INODE_INLINE_DATA) {
		int err;

		inode_lock(inode);
		err = kfs_promote_inline_data(inode);
		inode_unlock(inode);
		if (err) {
			sb_end_pagefault(inode->i_sb);
			return vmf_error(err);
		}
	}

	ret = kfs_iomap_page_mkwrite(vmf, &kfs_iomap_ops, NULL);
	sb_end_pagefault(inode->i_sb);
	return ret;
}

static const struct vm_operations_struct kfs_file_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= kfs_page_mkwrite,
};

static int kfs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	if (kfs_is_shutdown(KFS_SB(file_inode(file)->i_sb)))
		return -EIO;

	file_accessed(file);
	vma->vm_ops = &kfs_file_vm_ops;
	return 0;
}

static loff_t kfs_file_llseek(struct file *file, loff_t offset, int whence)
{
	struct inode *inode = file_inode(file);

	switch (whence) {
	case SEEK_DATA:
		return iomap_seek_data(inode, offset, &kfs_iomap_ops);
	case SEEK_HOLE:
		return iomap_seek_hole(inode, offset, &kfs_iomap_ops);
	default:
		return generic_file_llseek(file, offset, whence);
	}
}

static int kfs_fiemap(struct inode *inode, struct fiemap_extent_info *fieinfo,
		      u64 start, u64 len)
{
	return iomap_fiemap(inode, fieinfo, start, len, &kfs_iomap_ops);
}

static long kfs_punch_hole(struct inode *inode, loff_t offset, loff_t len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	loff_t isize = i_size_read(inode);
	loff_t end = offset + len;
	loff_t aligned_start, aligned_end;
	int ret;

	if (offset >= isize)
		return 0;
	if (end > isize)
		end = isize;

	inode_dio_wait(inode);

	aligned_start = round_up(offset, KFS_BLOCK_SIZE);
	aligned_end = round_down(end, KFS_BLOCK_SIZE);

	if (aligned_start >= aligned_end) {
		/* Entire punch lies inside one (or two partial) blocks. */
		ret = kfs_iomap_zero_range(inode, offset, end - offset, NULL,
					   &kfs_iomap_ops,
					   &kfs_iomap_folio_ops, NULL);
		return ret;
	}

	if (offset < aligned_start) {
		ret = kfs_iomap_zero_range(inode, offset,
					   aligned_start - offset, NULL,
					   &kfs_iomap_ops,
					   &kfs_iomap_folio_ops, NULL);
		if (ret)
			return ret;
	}
	if (end > aligned_end) {
		ret = kfs_iomap_zero_range(inode, aligned_end,
					   end - aligned_end, NULL,
					   &kfs_iomap_ops,
					   &kfs_iomap_folio_ops, NULL);
		if (ret)
			return ret;
	}

	ret = filemap_write_and_wait_range(inode->i_mapping, aligned_start,
					   aligned_end - 1);
	if (ret)
		return ret;

	truncate_pagecache_range(inode, aligned_start, aligned_end - 1);

	down_read(&sbi->cp_rwsem);
	ret = kfs_ext_punch_hole(inode, aligned_start >> KFS_BLOCK_SHIFT,
				 aligned_end >> KFS_BLOCK_SHIFT);
	up_read(&sbi->cp_rwsem);
	return ret;
}

static long kfs_preallocate_range(struct inode *inode, loff_t offset,
				  loff_t len)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	u64 cur = offset >> KFS_BLOCK_SHIFT;
	u64 end_blk = DIV_ROUND_UP_ULL(offset + len, KFS_BLOCK_SIZE);
	int ret = 0;

	down_read(&sbi->cp_rwsem);

	while (cur < end_blk) {
		struct kfs_ext_map map;
		u64 hole_end;
		u64 run_start_lblk = cur;
		u64 first_phys = KFS_NULL_BLKADDR;
		u32 run = 0;

		ret = kfs_ext_lookup(inode, cur, &map);
		if (ret)
			break;

		ret = kfs_validate_ext_map(sbi, &map);
		if (ret)
			break;

		if (map.physical_blk != KFS_NULL_BLKADDR) {
			if (map.len == 0 ||
			    map.logical_blk + map.len < map.logical_blk) {
				ret = -EUCLEAN;
				break;
			}
			cur = min(end_blk, map.logical_blk + map.len);
			continue;
		}

		if (map.len == 0) {
			ret = -EUCLEAN;
			break;
		}
		hole_end = min(end_blk, cur + map.len);
		while (cur < hole_end && run < KFS_BLOCKS_PER_SEG) {
			u64 pblk = KFS_NULL_BLKADDR;

			ret = kfs_alloc_data_block(sbi, inode, cur,
					kfs_select_data_head(sbi, inode, false),
					&pblk);
			if (ret)
				break;

			if (run == 0) {
				first_phys = pblk;
				run = 1;
				cur++;
			} else if (pblk == first_phys + run) {
				run++;
				cur++;
			} else {
				/* Flush contiguous run and start new run with pblk. */
				struct kfs_ext_map ins = {
					.logical_blk	= run_start_lblk,
					.physical_blk	= first_phys,
					.len		= run,
					.flags		= KFS_EXT_UNWRITTEN,
				};
				ret = kfs_ext_insert(inode, &ins);
				if (ret) {
					kfs_invalidate_block(sbi, pblk);
					for (u32 j = 0; j < run; j++)
						kfs_invalidate_block(sbi,
							first_phys + j);
					break;
				}
				run_start_lblk = cur;
				first_phys = pblk;
				run = 1;
				cur++;
			}
		}

		if (run > 0) {
			struct kfs_ext_map ins = {
				.logical_blk	= run_start_lblk,
				.physical_blk	= first_phys,
				.len		= run,
				.flags		= KFS_EXT_UNWRITTEN,
			};
			int ins_ret = kfs_ext_insert(inode, &ins);

			if (ins_ret) {
				for (u32 j = 0; j < run; j++)
					kfs_invalidate_block(sbi,
							     first_phys + j);
				if (!ret)
					ret = ins_ret;
				break;
			}
		}
		if (ret)
			break;
	}

	up_read(&sbi->cp_rwsem);
	return ret;
}

static long kfs_fallocate(struct file *file, int mode, loff_t offset,
			  loff_t len)
{
	struct inode *inode = file_inode(file);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u64 rsv_blks = 0;
	long ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!S_ISREG(inode->i_mode))
		return -EINVAL;
	if (offset < 0 || len <= 0)
		return -EINVAL;

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE))
		return -EOPNOTSUPP;
	if ((mode & FALLOC_FL_PUNCH_HOLE) && !(mode & FALLOC_FL_KEEP_SIZE))
		return -EOPNOTSUPP;

	if (!(mode & FALLOC_FL_PUNCH_HOLE)) {
		rsv_blks = DIV_ROUND_UP_ULL(offset + len, KFS_BLOCK_SIZE) -
			   (offset >> KFS_BLOCK_SHIFT) + 3;
		ret = kfs_reserve_blocks(sbi, rsv_blks);
		if (ret)
			return ret;
	}

	inode_lock(inode);

	ret = file_modified(file);
	if (ret)
		goto out_unlock;

	if (ki->i_flags & KFS_INODE_INLINE_DATA) {
		ret = kfs_promote_inline_data(inode);
		if (ret)
			goto out_unlock;
	}

	if (mode & FALLOC_FL_PUNCH_HOLE) {
		ret = kfs_punch_hole(inode, offset, len);
	} else {
		ret = kfs_preallocate_range(inode, offset, len);
		if (!ret && !(mode & FALLOC_FL_KEEP_SIZE) &&
		    offset + len > i_size_read(inode))
			i_size_write(inode, offset + len);
	}

	if (!ret) {
		inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode));
		kfs_mark_inode_dirty_meta(inode);
	}

out_unlock:
	inode_unlock(inode);
	if (rsv_blks)
		kfs_release_blocks(sbi, rsv_blks);
	return ret;
}

/*
 * Fast fsync/fdatasync via tx_id-isolated Roll-Forward Recovery.
 * Flushes dirty data folios BEFORE acquiring cp_rwsem (Rank 5 -> Rank 6).
 */
int kfs_file_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct inode *inode = file_inode(file);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	ret = file_write_and_wait_range(file, start, end);
	if (ret)
		return ret;

	if (sb_rdonly(inode->i_sb))
		return 0;

	return kfs_rfr_commit_inode(sbi, inode, datasync != 0);
}

static long kfs_ioc_getflags(struct inode *inode, unsigned int __user *argp)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	unsigned int flags = 0;

	if (ki->i_flags & KFS_INODE_IMMUTABLE)
		flags |= FS_IMMUTABLE_FL;
	if (ki->i_flags & KFS_INODE_APPEND)
		flags |= FS_APPEND_FL;
	if (ki->i_flags & KFS_INODE_NOCOW_IPU)
		flags |= FS_NOCOW_FL;

	return put_user(flags, argp);
}

static long kfs_ioc_setflags(struct file *filp, unsigned int __user *argp)
{
	struct inode *inode = file_inode(filp);
	struct kfs_inode_info *ki = KFS_I(inode);
	unsigned int flags, old_flags = 0;
	u64 new_kfs_flags;
	unsigned int vfs_flags = 0;
	int ret;

	if (get_user(flags, argp))
		return -EFAULT;

	if (flags & ~(FS_IMMUTABLE_FL | FS_APPEND_FL | FS_NOCOW_FL))
		return -EOPNOTSUPP;

	ret = mnt_want_write_file(filp);
	if (ret)
		return ret;

	inode_lock(inode);

	if (!inode_owner_or_capable(file_mnt_idmap(filp), inode)) {
		ret = -EACCES;
		goto out_unlock;
	}

	if (ki->i_flags & KFS_INODE_IMMUTABLE)
		old_flags |= FS_IMMUTABLE_FL;
	if (ki->i_flags & KFS_INODE_APPEND)
		old_flags |= FS_APPEND_FL;
	if (ki->i_flags & KFS_INODE_NOCOW_IPU)
		old_flags |= FS_NOCOW_FL;

	if (((flags ^ old_flags) & (FS_IMMUTABLE_FL | FS_APPEND_FL)) &&
	    !capable(CAP_LINUX_IMMUTABLE)) {
		ret = -EPERM;
		goto out_unlock;
	}

	/* IPU/NOCOW is strictly prohibited when DATA_CSUM is enabled. */
	if ((flags & FS_NOCOW_FL) && kfs_inode_has_data_csum(ki)) {
		ret = -EINVAL;
		goto out_unlock;
	}

	new_kfs_flags = ki->i_flags & ~(KFS_INODE_IMMUTABLE |
					KFS_INODE_APPEND |
					KFS_INODE_NOCOW_IPU);
	if (flags & FS_IMMUTABLE_FL) {
		new_kfs_flags |= KFS_INODE_IMMUTABLE;
		vfs_flags |= S_IMMUTABLE;
	}
	if (flags & FS_APPEND_FL) {
		new_kfs_flags |= KFS_INODE_APPEND;
		vfs_flags |= S_APPEND;
	}
	if (flags & FS_NOCOW_FL)
		new_kfs_flags |= KFS_INODE_NOCOW_IPU;

	ki->i_flags = new_kfs_flags;
	inode_set_flags(inode, vfs_flags, S_IMMUTABLE | S_APPEND);
	inode_set_ctime_current(inode);
	kfs_mark_inode_dirty_meta(inode);
	ret = 0;

out_unlock:
	inode_unlock(inode);
	mnt_drop_write_file(filp);
	return ret;
}

static long kfs_ioc_fitrim(struct kfs_sb_info *sbi, void __user *argp)
{
	struct block_device *bdev = kfs_data_bdev(sbi);
	struct fstrim_range range;
	u64 start_seg, end_seg, seg, trimmed = 0;
	int ret = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (sb_rdonly(sbi->sb))
		return -EROFS;
	/* Sequential zones are reset via REQ_OP_ZONE_RESET, never BLKDISCARD. */
	if (test_bit(KFS_SBI_ZONED, &sbi->sb_flags))
		return -EOPNOTSUPP;
	if (!bdev_max_discard_sectors(bdev))
		return -EOPNOTSUPP;
	if (copy_from_user(&range, argp, sizeof(range)))
		return -EFAULT;
	if (range.len == 0)
		return -EINVAL;

	/* Drain any pending async discard worker before scanning free_segmap. */
	if (sbi->discard_wq)
		flush_delayed_work(&sbi->discard_work);

	start_seg = range.start >> (KFS_BLOCK_SHIFT + KFS_BLOCKS_PER_SEG_SHIFT);
	if (range.len == U64_MAX ||
	    range.start + range.len < range.start)
		end_seg = sbi->segment_count_main;
	else
		end_seg = DIV_ROUND_UP_ULL(range.start + range.len,
					   KFS_SEG_SIZE);
	if (end_seg > sbi->segment_count_main)
		end_seg = sbi->segment_count_main;

	/*
	 * Discard ONLY segments already in KFS_SEG_FREE (never PREFREE, which
	 * must remain intact until CP N+1 commits). Temporarily clear claimed
	 * bits in free_segmap while issuing discard so neither cursegs nor
	 * async discard can race the trimmed range.
	 */
	for (seg = start_seg; seg < end_seg; ) {
		u64 batch_end = min(end_seg, seg + 16ULL);
		u64 s;

		for (s = seg; s < batch_end; ) {
			u64 run_start, run_len = 0, i;

			spin_lock(&sbi->free_seg_lock);
			while (s < batch_end &&
			       !test_bit(s, sbi->free_info.free_segmap))
				s++;
			run_start = s;
			while (s < batch_end &&
			       test_bit(s, sbi->free_info.free_segmap)) {
				clear_bit(s, sbi->free_info.free_segmap);
				sbi->free_info.free_segments--;
				run_len++;
				s++;
			}
			spin_unlock(&sbi->free_seg_lock);

			if (run_len > 0) {
				if (run_len * KFS_SEG_SIZE >= range.minlen) {
					sector_t sect =
						kfs_seg_to_blkaddr(sbi, run_start) <<
						(KFS_BLOCK_SHIFT - SECTOR_SHIFT);
					sector_t nr_sects =
						(run_len << KFS_BLOCKS_PER_SEG_SHIFT) <<
						(KFS_BLOCK_SHIFT - SECTOR_SHIFT);

					ret = blkdev_issue_discard(bdev, sect,
								   nr_sects,
								   GFP_NOFS);
					if (!ret)
						trimmed += run_len * KFS_SEG_SIZE;
				}

				spin_lock(&sbi->free_seg_lock);
				for (i = 0; i < run_len; i++) {
					set_bit(run_start + i,
						sbi->free_info.free_segmap);
					sbi->free_info.free_segments++;
				}
				spin_unlock(&sbi->free_seg_lock);

				if (ret)
					return ret;
			}
		}

		seg = batch_end;
		cond_resched();
	}

	range.len = trimmed;
	if (copy_to_user(argp, &range, sizeof(range)))
		return -EFAULT;
	return 0;
}

long kfs_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct inode *inode = file_inode(filp);
	struct super_block *sb = inode->i_sb;
	struct kfs_sb_info *sbi = KFS_SB(sb);
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case KFS_IOC_CHECKPOINT:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (sb_rdonly(sb))
			return -EROFS;
		if (kfs_is_shutdown(sbi))
			return -EIO;
		return kfs_write_checkpoint(sbi, false);

	case KFS_IOC_SCRUB_START: {
		struct kfs_scrub_args args;
		int ret;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (kfs_is_shutdown(sbi))
			return -EIO;
		if (copy_from_user(&args, argp, sizeof(args)))
			return -EFAULT;
		ret = kfs_scrub_volume(sbi, &args);
		if (ret)
			return ret;
		if (copy_to_user(argp, &args, sizeof(args)))
			return -EFAULT;
		return 0;
	}

	case KFS_IOC_GC_RUN: {
		struct kfs_gc_args args;
		int ret;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (sb_rdonly(sb))
			return -EROFS;
		if (kfs_is_shutdown(sbi))
			return -EIO;
		if (copy_from_user(&args, argp, sizeof(args)))
			return -EFAULT;
		ret = kfs_gc_run_ioctl(sbi, &args);
		if (ret)
			return ret;
		if (copy_to_user(argp, &args, sizeof(args)))
			return -EFAULT;
		return 0;
	}

	case KFS_IOC_GET_STATS: {
		struct kfs_fs_stats st;

		memset(&st, 0, sizeof(st));
		st.total_blocks = sbi->total_blocks;
		st.valid_blocks = atomic64_read(&sbi->valid_block_count);
		spin_lock(&sbi->free_seg_lock);
		st.free_segments = sbi->free_info.free_segments;
		st.prefree_segments = sbi->free_info.prefree_segments;
		spin_unlock(&sbi->free_seg_lock);
		st.cp_ver = sbi->cp_ver;
		st.last_tx_id = atomic64_read(&sbi->next_tx_id);
		st.device_bytes_written =
			atomic64_read(&sbi->device_bytes_written);
		st.vfs_bytes_written = atomic64_read(&sbi->vfs_bytes_written);

		if (copy_to_user(argp, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}

	case KFS_IOC_SHUTDOWN: {
		__u32 flags;

		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		if (get_user(flags, (__u32 __user *)argp))
			return -EFAULT;

		if (flags == KFS_SHUTDOWN_DEFAULT) {
			if (!sb_rdonly(sb) && !kfs_is_shutdown(sbi))
				kfs_write_checkpoint(sbi, true);
			set_bit(KFS_SBI_SHUTDOWN, &sbi->sb_flags);
			wake_up_all(&sbi->cow_io_wait);
			return 0;
		}
		if (flags == KFS_SHUTDOWN_NOFLUSH) {
			set_bit(KFS_SBI_SHUTDOWN, &sbi->sb_flags);
			wake_up_all(&sbi->cow_io_wait);
			return 0;
		}
		return -EINVAL;
	}

	case FS_IOC_GETFLAGS:
		return kfs_ioc_getflags(inode, argp);

	case FS_IOC_SETFLAGS:
		if (kfs_is_shutdown(sbi))
			return -EIO;
		return kfs_ioc_setflags(filp, argp);

	case FITRIM:
		if (kfs_is_shutdown(sbi))
			return -EIO;
		return kfs_ioc_fitrim(sbi, argp);

	default:
		return -ENOTTY;
	}
}

const struct file_operations kfs_file_operations = {
	.llseek		= kfs_file_llseek,
	.read_iter	= kfs_file_read_iter,
	.write_iter	= kfs_file_write_iter,
	.mmap		= kfs_file_mmap,
	.open		= generic_file_open,
	.fsync		= kfs_file_fsync,
	.fallocate	= kfs_fallocate,
	.unlocked_ioctl	= kfs_ioctl,
	.splice_read	= filemap_splice_read,
	.splice_write	= iter_file_splice_write,
};

const struct inode_operations kfs_file_inode_operations = {
	.getattr	= kfs_getattr,
	.setattr	= kfs_setattr,
	.listxattr	= kfs_listxattr,
	.fiemap		= kfs_fiemap,
};
