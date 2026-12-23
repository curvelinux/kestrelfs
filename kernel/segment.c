// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS segment lifecycle, multi-head log allocator, NIT/SIT/SSA tables,
 * async discard / ZNS zone-reset worker, and ENOSPC reserve accounting.
 *
 * Crash-safety golden invariant:
 *   A SEALED segment whose valid_blocks reaches 0 during epoch N transitions
 *   to KFS_SEG_PREFREE with prefree_cp_ver = N. It is never discarded,
 *   zone-reset, or reallocated until Checkpoint N+1 is durable on media and
 *   calls kfs_promote_prefree_segments(sbi, committed_cp_ver) with
 *   prefree_cp_ver < committed_cp_ver. Freed NIDs obey the identical barrier
 *   via sbi->prefree_nids and kfs_recycle_prefree_nids(), bumping 16-bit gen.
 *
 * Lockdep ordering enforced across this file (outer -> inner):
 *   Rank 3:  sbi->gc_mutex
 *   Rank 6:  sbi->cp_rwsem
 *   Rank 9:  sbi->nit_rwsem -> sbi->sit_rwsem
 *   Rank 10: curseg->alloc_mutex (ascending enum kfs_curseg_type if nested)
 *   Rank 11: sbi->free_seg_lock, sbi->discard_lock (leaf spinlocks)
 */

#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/blkdev.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/rw_hint.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include "kfs.h"

#define KFS_DISCARD_MAX_SEGS		8U	/* 16 MiB max discard run */
#define KFS_DISCARD_DELAY_MS		50U
#define KFS_DISCARD_BATCH_CMDS		16U
#define KFS_ENOSPC_GC_RETRIES		12U
#define KFS_ENOSPC_GC_WAIT_MS		25U
#define KFS_HOT_FILE_MAX_BYTES		(64ULL << 10)
#define KFS_COLD_FILE_MIN_BYTES		(16ULL << 20)
#define KFS_HOT_OVERWRITE_EWMA		8U

static inline bool kfs_sit_bit_test(const struct kfs_seg_entry *se, u16 off)
{
	return (se->valid_bitmap[off >> 3] & (1U << (off & 7))) != 0;
}

static inline void kfs_sit_bit_set(struct kfs_seg_entry *se, u16 off)
{
	se->valid_bitmap[off >> 3] |= (u8)(1U << (off & 7));
}

static inline bool kfs_sit_bit_test_and_clear(struct kfs_seg_entry *se, u16 off)
{
	u8 mask = (u8)(1U << (off & 7));
	u8 *byte = &se->valid_bitmap[off >> 3];

	if (!(*byte & mask))
		return false;
	*byte &= (u8)~mask;
	return true;
}

static u16 kfs_sit_bitmap_weight(const u8 bitmap[KFS_SIT_BITMAP_BYTES])
{
	u16 w = 0;
	u32 i;

	for (i = 0; i < KFS_SIT_BITMAP_BYTES; i++)
		w += hweight8(bitmap[i]);
	return w;
}

static inline bool kfs_curseg_is_open(const struct kfs_sb_info *sbi,
				      enum kfs_curseg_type type)
{
	return (unsigned int)type < KFS_MAX_CURSEGS &&
	       sbi->cursegs[type].segno < sbi->segment_count_main;
}

/*
 * Map a requested head temperature onto an actually open head when the volume
 * runs with 4 or 2 active heads (e.g. ZNS devices with tight max_open_zones).
 */
static enum kfs_curseg_type kfs_normalize_head(const struct kfs_sb_info *sbi,
					       enum kfs_curseg_type hint)
{
	bool is_node = (hint >= CURSEG_HOT_NODE);

	if (kfs_curseg_is_open(sbi, hint))
		return hint;

	if (is_node) {
		if (hint == CURSEG_COLD_NODE &&
		    kfs_curseg_is_open(sbi, CURSEG_WARM_NODE))
			return CURSEG_WARM_NODE;
		if (hint == CURSEG_WARM_NODE &&
		    kfs_curseg_is_open(sbi, CURSEG_COLD_NODE))
			return CURSEG_COLD_NODE;
		return CURSEG_HOT_NODE;
	}

	if (hint == CURSEG_COLD_DATA &&
	    kfs_curseg_is_open(sbi, CURSEG_WARM_DATA))
		return CURSEG_WARM_DATA;
	if (hint == CURSEG_WARM_DATA &&
	    kfs_curseg_is_open(sbi, CURSEG_COLD_DATA))
		return CURSEG_COLD_DATA;
	return CURSEG_HOT_DATA;
}

static inline u64 kfs_cp_pack_start(const struct kfs_sb_info *sbi, u64 cp_ver)
{
	u64 half_segs = sbi->segment_count_cp >> 1;

	return sbi->cp_blkaddr +
	       ((cp_ver & 1ULL) ? (half_segs << KFS_BLOCKS_PER_SEG_SHIFT) : 0);
}

static inline bool kfs_ver_bitmap_slot(const unsigned long *bmap, u32 bytes,
				       u32 blk_idx)
{
	if (!bmap || (u64)blk_idx >= (u64)bytes * 8ULL)
		return false;
	return test_bit(blk_idx, bmap) != 0;
}

static inline u64 kfs_physical_free_blocks(const struct kfs_sb_info *sbi)
{
	u64 total = sbi->segment_count_main << KFS_BLOCKS_PER_SEG_SHIFT;
	s64 valid = atomic64_read(&sbi->valid_block_count);

	if (valid <= 0)
		return total;
	return (u64)valid < total ? total - (u64)valid : 0;
}

static inline u64 kfs_op_reserve_blocks(const struct kfs_sb_info *sbi)
{
	return (u64)sbi->reserved_segs_op << KFS_BLOCKS_PER_SEG_SHIFT;
}

/*
 * Claim the next FREE segment under free_seg_lock (Rank 11).
 * On zoned volumes with segs_per_sec > 1, continue sequentially inside the
 * current section first, and otherwise allocate a section-aligned FREE run so
 * sequential write pointers never skip across zone boundaries.
 */
static int kfs_claim_free_segment_locked(struct kfs_sb_info *sbi,
					 u64 prev_segno, u64 *segno_out)
{
	struct kfs_free_seg_info *fi = &sbi->free_info;
	u64 nsegs = sbi->segment_count_main;
	u32 sps = max_t(u32, sbi->segs_per_sec, 1);
	bool zoned = test_bit(KFS_SBI_ZONED, &sbi->sb_flags);
	u64 segno;

	lockdep_assert_held(&sbi->free_seg_lock);

	if (!fi->free_segments)
		return -ENOSPC;

	if (zoned && sps > 1) {
		if (prev_segno < nsegs) {
			u64 next = prev_segno + 1;

			if ((next % sps) != 0 && next < nsegs &&
			    test_bit(next, fi->free_segmap)) {
				__clear_bit(next, fi->free_segmap);
				fi->free_segments--;
				*segno_out = next;
				return 0;
			}
		}

		/* Pick a section-aligned FREE segment whose whole section is FREE. */
		for (segno = round_down(fi->next_scan_seg, sps);
		     segno + sps <= nsegs; segno += sps) {
			u32 j;
			bool all_free = true;

			for (j = 0; j < sps; j++) {
				if (!test_bit(segno + j, fi->free_segmap)) {
					all_free = false;
					break;
				}
			}
			if (all_free) {
				__clear_bit(segno, fi->free_segmap);
				fi->free_segments--;
				fi->next_scan_seg = (segno + sps < nsegs) ?
						    segno + sps : 0;
				*segno_out = segno;
				return 0;
			}
		}

		for (segno = 0; segno < round_down(fi->next_scan_seg, sps) &&
				segno + sps <= nsegs; segno += sps) {
			u32 j;
			bool all_free = true;

			for (j = 0; j < sps; j++) {
				if (!test_bit(segno + j, fi->free_segmap)) {
					all_free = false;
					break;
				}
			}
			if (all_free) {
				__clear_bit(segno, fi->free_segmap);
				fi->free_segments--;
				fi->next_scan_seg = (segno + sps < nsegs) ?
						    segno + sps : 0;
				*segno_out = segno;
				return 0;
			}
		}
		return -ENOSPC;
	}

	segno = find_next_bit(fi->free_segmap, nsegs, fi->next_scan_seg);
	if (segno >= nsegs)
		segno = find_first_bit(fi->free_segmap, nsegs);
	if (segno >= nsegs)
		return -ENOSPC;

	__clear_bit(segno, fi->free_segmap);
	fi->free_segments--;
	fi->next_scan_seg = (segno + 1 < nsegs) ? segno + 1 : 0;
	*segno_out = segno;
	return 0;
}

/*
 * Transition a sealed/zero-valid segment into KFS_SEG_PREFREE.
 * Caller holds sit_rwsem (write, Rank 9).
 */
static void kfs_mark_seg_prefree_locked(struct kfs_sb_info *sbi, u64 segno)
{
	struct kfs_seg_entry *se = &sbi->sit_entries[segno];
	u64 cp_ver = READ_ONCE(sbi->cp_ver);

	lockdep_assert_held_write(&sbi->sit_rwsem);

	se->state = KFS_SEG_PREFREE;
	set_bit(segno, sbi->dirty_sit_segmap);

	spin_lock(&sbi->free_seg_lock);
	if (!test_and_set_bit(segno, sbi->free_info.prefree_segmap))
		sbi->free_info.prefree_segments++;
	sbi->free_info.prefree_cp_ver[segno] = cp_ver;
	spin_unlock(&sbi->free_seg_lock);
}

/*
 * Open a fresh FREE segment for curseg.
 * Caller holds sit_rwsem (write, Rank 9) and curseg->alloc_mutex (Rank 10).
 */
static int kfs_open_fresh_curseg_locked(struct kfs_sb_info *sbi,
					struct kfs_curseg *curseg,
					u64 prev_segno)
{
	struct kfs_seg_entry *se;
	u64 new_segno;
	int ret;

	lockdep_assert_held_write(&sbi->sit_rwsem);
	lockdep_assert_held(&curseg->alloc_mutex);

	spin_lock(&sbi->free_seg_lock);
	ret = kfs_claim_free_segment_locked(sbi, prev_segno, &new_segno);
	spin_unlock(&sbi->free_seg_lock);
	if (ret)
		return ret;

	curseg->segno = new_segno;
	curseg->next_blkoff = 0;
	curseg->flags = 0;
	curseg->last_blkaddr = KFS_NULL_BLKADDR;
	memset(curseg->ssa, 0, sizeof(curseg->ssa));

	se = &sbi->sit_entries[new_segno];
	se->valid_blocks = 0;
	se->seg_type = (u8)curseg->type;
	se->state = KFS_SEG_ACTIVE;
	se->flags = 0;
	se->mtime = (u64)ktime_get_real_seconds();
	se->ssa_csum = 0;
	se->seal_cp_ver = 0;
	memset(se->valid_bitmap, 0, KFS_SIT_BITMAP_BYTES);
	set_bit(new_segno, sbi->dirty_sit_segmap);

	return 0;
}

/*
 * Seal curseg's active segment by persisting its 2 raw SSA blocks once to
 * Region 4, stamping sit.ssa_csum, transitioning ACTIVE -> SEALED (or PREFREE
 * if all written blocks were already invalidated), and rolling curseg onto a
 * fresh FREE segment.
 *
 * Caller holds sit_rwsem (write, Rank 9) -> curseg->alloc_mutex (Rank 10).
 */
static int __kfs_seal_active_segment(struct kfs_sb_info *sbi,
				     struct kfs_curseg *curseg)
{
	u64 segno = curseg->segno;
	struct kfs_seg_entry *se;
	u64 ssa_blk0, ssa_csum;
	int ret;

	lockdep_assert_held_write(&sbi->sit_rwsem);
	lockdep_assert_held(&curseg->alloc_mutex);

	if (segno >= sbi->segment_count_main)
		return 0;
	if (curseg->next_blkoff == 0)
		return 0;

	ssa_blk0 = sbi->ssa_blkaddr + segno * KFS_SSA_BLOCKS_PER_SEG;
	if (sbi->segment_count_ssa &&
	    ssa_blk0 + KFS_SSA_BLOCKS_PER_SEG >
	    sbi->ssa_blkaddr + ((u64)sbi->segment_count_ssa << KFS_BLOCKS_PER_SEG_SHIFT))
		return -EUCLEAN;
	ssa_csum = kfs_ssa_pair_csum(sbi->csum_seed, curseg->ssa);

	ret = kfs_write_meta_blk(sbi, ssa_blk0, &curseg->ssa[0], REQ_OP_WRITE);
	if (ret)
		return ret;

	ret = kfs_write_meta_blk(sbi, ssa_blk0 + 1,
				 &curseg->ssa[KFS_SSA_ENTRIES_PER_BLOCK],
				 REQ_OP_WRITE);
	if (ret)
		return ret;

	se = &sbi->sit_entries[segno];
	se->ssa_csum = ssa_csum;
	se->seal_cp_ver = READ_ONCE(sbi->cp_ver);
	if (test_bit(KFS_SBI_ZONED, &sbi->sb_flags) &&
	    curseg->next_blkoff >= KFS_BLOCKS_PER_SEG)
		se->flags |= KFS_SEG_ZNS_FULL;

	if (se->valid_blocks == 0) {
		/*
		 * All blocks written into this segment were already invalidated
		 * before seal; route through PREFREE rather than leaking an
		 * empty SEALED segment, still enforcing the CP N+1 barrier.
		 */
		kfs_mark_seg_prefree_locked(sbi, segno);
	} else {
		se->state = KFS_SEG_SEALED;
		set_bit(segno, sbi->dirty_sit_segmap);
	}

	ret = kfs_open_fresh_curseg_locked(sbi, curseg, segno);
	if (ret == -ENOSPC) {
		/*
		 * Old segment is safely sealed on disk; leave curseg detached
		 * until GC + checkpoint replenishes FREE segments.
		 */
		curseg->segno = U64_MAX;
		curseg->next_blkoff = 0;
		curseg->last_blkaddr = KFS_NULL_BLKADDR;
		memset(curseg->ssa, 0, sizeof(curseg->ssa));
	}
	return ret;
}

int kfs_seal_active_segment(struct kfs_sb_info *sbi, struct kfs_curseg *curseg)
{
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	/* Strictly Rank 9 (sit_rwsem) -> Rank 10 (curseg->alloc_mutex). */
	down_write(&sbi->sit_rwsem);
	mutex_lock(&curseg->alloc_mutex);
	ret = __kfs_seal_active_segment(sbi, curseg);
	mutex_unlock(&curseg->alloc_mutex);
	up_write(&sbi->sit_rwsem);

	return ret;
}

int kfs_read_sealed_ssa(struct kfs_sb_info *sbi, u64 segno,
			struct kfs_ssa_entry *entries)
{
	u64 expected_csum, got_csum, ssa_blk0;
	u8 state;
	int ret;

	if (segno >= sbi->segment_count_main)
		return -EINVAL;

	down_read(&sbi->sit_rwsem);
	state = sbi->sit_entries[segno].state;
	expected_csum = sbi->sit_entries[segno].ssa_csum;
	up_read(&sbi->sit_rwsem);

	if (state != KFS_SEG_SEALED)
		return -EINVAL;

	ssa_blk0 = sbi->ssa_blkaddr + segno * KFS_SSA_BLOCKS_PER_SEG;
	if (sbi->segment_count_ssa &&
	    ssa_blk0 + KFS_SSA_BLOCKS_PER_SEG >
	    sbi->ssa_blkaddr + ((u64)sbi->segment_count_ssa << KFS_BLOCKS_PER_SEG_SHIFT))
		return -EUCLEAN;

	ret = kfs_read_meta_blk(sbi, ssa_blk0, &entries[0]);
	if (ret)
		return ret;

	ret = kfs_read_meta_blk(sbi, ssa_blk0 + 1,
				&entries[KFS_SSA_ENTRIES_PER_BLOCK]);
	if (ret)
		return ret;

	got_csum = kfs_ssa_pair_csum(sbi->csum_seed, entries);
	if (got_csum != expected_csum) {
		kfs_handle_error(sbi,
				 "sealed SSA checksum mismatch on seg %llu (got %#llx expected %#llx)",
				 segno, got_csum, expected_csum);
		return -EUCLEAN;
	}

	return 0;
}

/*
 * Async discard / ZNS zone-reset worker.
 *
 * Conventional mode: claims only segments that are STILL FREE in free_segmap
 * right before issuing blkdev_issue_discard(), temporarily clearing their
 * free_segmap bits across the discard I/O so an allocator can never race a
 * live write against an in-flight TRIM.
 *
 * Zoned mode: promoted sections stay out of free_segmap until REQ_OP_ZONE_RESET
 * completes here, guaranteeing sequential zones are reset before reuse.
 */
static void kfs_issue_discard_cmd(struct kfs_sb_info *sbi,
				  const struct kfs_discard_cmd *cmd)
{
	struct block_device *bdev = kfs_data_bdev(sbi);
	bool zoned = test_bit(KFS_SBI_ZONED, &sbi->sb_flags);
	u64 end_seg = min(cmd->start_seg + cmd->nr_segs,
			  sbi->segment_count_main);
	u64 seg;

	if (kfs_is_shutdown(sbi) || sb_rdonly(sbi->sb))
		return;

	if (zoned) {
		struct kfs_free_seg_info *fi = &sbi->free_info;
#ifdef CONFIG_BLK_DEV_ZONED
		sector_t sector = (sector_t)(kfs_seg_to_blkaddr(sbi,
								cmd->start_seg) <<
					     (KFS_BLOCK_SHIFT - SECTOR_SHIFT));
		sector_t nr_sects = (sector_t)((end_seg - cmd->start_seg) <<
					       (KFS_BLOCKS_PER_SEG_SHIFT +
						KFS_BLOCK_SHIFT - SECTOR_SHIFT));
#endif
		bool still_prefree = true;
		int ret;

		/*
		 * Idempotency guard: skip if an earlier reset command already
		 * promoted this section from PREFREE to FREE.
		 */
		down_read(&sbi->sit_rwsem);
		spin_lock(&sbi->free_seg_lock);
		for (seg = cmd->start_seg; seg < end_seg; seg++) {
			if (sbi->sit_entries[seg].state != KFS_SEG_PREFREE ||
			    !test_bit(seg, fi->prefree_segmap)) {
				still_prefree = false;
				break;
			}
		}
		spin_unlock(&sbi->free_seg_lock);
		up_read(&sbi->sit_rwsem);

		if (!still_prefree)
			return;

#ifdef CONFIG_BLK_DEV_ZONED
		ret = blkdev_zone_mgmt(bdev, REQ_OP_ZONE_RESET,
				       sector, nr_sects);
#else
		ret = -EOPNOTSUPP;
#endif
		if (ret) {
			/*
			 * Leave section in KFS_SEG_PREFREE so a subsequent CP
			 * can retry the reset without ever exposing an
			 * un-reset zone as FREE.
			 */
			kfs_handle_error(sbi,
					 "zone reset failed for seg %llu+%llu: %d",
					 cmd->start_seg,
					 end_seg - cmd->start_seg, ret);
			return;
		}

		/*
		 * Only now that REQ_OP_ZONE_RESET succeeded on media may we
		 * transition SIT & bitmaps from PREFREE -> FREE (Rank 9 -> 11).
		 */
		down_write(&sbi->sit_rwsem);
		spin_lock(&sbi->free_seg_lock);
		for (seg = cmd->start_seg; seg < end_seg; seg++) {
			struct kfs_seg_entry *se = &sbi->sit_entries[seg];

			if (se->state != KFS_SEG_PREFREE ||
			    !test_bit(seg, fi->prefree_segmap))
				continue;

			__clear_bit(seg, fi->prefree_segmap);
			if (fi->prefree_segments > 0)
				fi->prefree_segments--;
			fi->prefree_cp_ver[seg] = 0;

			se->state = KFS_SEG_FREE;
			se->valid_blocks = 0;
			se->flags &= ~(KFS_SEG_GC_LOCKED | KFS_SEG_ZNS_FULL);
			se->ssa_csum = 0;
			se->seal_cp_ver = 0;
			memset(se->valid_bitmap, 0, KFS_SIT_BITMAP_BYTES);
			set_bit(seg, sbi->dirty_sit_segmap);

			if (!test_and_set_bit(seg, fi->free_segmap))
				fi->free_segments++;
		}
		spin_unlock(&sbi->free_seg_lock);
		up_write(&sbi->sit_rwsem);
		return;
	}

	if (test_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags) ||
	    !bdev_max_discard_sectors(bdev))
		return;

	seg = cmd->start_seg;
	while (seg < end_seg && !kfs_is_shutdown(sbi)) {
		u64 run_start, run_len = 0, s;
		sector_t sector, nr_sects;

		spin_lock(&sbi->free_seg_lock);
		/* Skip discard while free space is near OP reserve. */
		if (sbi->free_info.free_segments <= sbi->reserved_segs_op + 2) {
			spin_unlock(&sbi->free_seg_lock);
			return;
		}

		while (seg < end_seg &&
		       !test_bit(seg, sbi->free_info.free_segmap))
			seg++;
		run_start = seg;
		while (seg < end_seg && run_len < KFS_DISCARD_MAX_SEGS &&
		       test_bit(seg, sbi->free_info.free_segmap)) {
			__clear_bit(seg, sbi->free_info.free_segmap);
			sbi->free_info.free_segments--;
			seg++;
			run_len++;
		}
		spin_unlock(&sbi->free_seg_lock);

		if (!run_len)
			break;

		sector = (sector_t)(kfs_seg_to_blkaddr(sbi, run_start) <<
				    (KFS_BLOCK_SHIFT - SECTOR_SHIFT));
		nr_sects = (sector_t)(run_len << (KFS_BLOCKS_PER_SEG_SHIFT +
						  KFS_BLOCK_SHIFT -
						  SECTOR_SHIFT));
		blkdev_issue_discard(bdev, sector, nr_sects, GFP_NOFS);

		spin_lock(&sbi->free_seg_lock);
		for (s = run_start; s < run_start + run_len; s++) {
			if (!test_and_set_bit(s, sbi->free_info.free_segmap))
				sbi->free_info.free_segments++;
		}
		spin_unlock(&sbi->free_seg_lock);
	}
}

static void kfs_discard_work_fn(struct work_struct *work)
{
	struct kfs_sb_info *sbi =
		container_of(work, struct kfs_sb_info, discard_work.work);
	unsigned int processed = 0;
	bool more = false;

	while (processed < KFS_DISCARD_BATCH_CMDS && !kfs_is_shutdown(sbi)) {
		struct kfs_discard_cmd *cmd;

		spin_lock(&sbi->discard_lock);
		cmd = list_first_entry_or_null(&sbi->discard_list,
					       struct kfs_discard_cmd, list);
		if (cmd)
			list_del_init(&cmd->list);
		spin_unlock(&sbi->discard_lock);

		if (!cmd)
			break;

		kfs_issue_discard_cmd(sbi, cmd);
		kfree(cmd);
		processed++;
	}

	spin_lock(&sbi->discard_lock);
	more = !list_empty(&sbi->discard_list);
	spin_unlock(&sbi->discard_lock);

	if (more && !kfs_is_shutdown(sbi) && sbi->discard_wq)
		queue_delayed_work(sbi->discard_wq, &sbi->discard_work,
				   msecs_to_jiffies(KFS_DISCARD_DELAY_MS));
}

static void kfs_queue_discard_run(struct kfs_sb_info *sbi, u64 start_seg,
				  u64 nr_segs)
{
	struct kfs_discard_cmd *cmd;

	if (!nr_segs || !sbi->discard_wq)
		return;

	cmd = kmalloc(sizeof(*cmd), GFP_NOFS);
	if (!cmd)
		return;

	INIT_LIST_HEAD(&cmd->list);
	cmd->start_seg = start_seg;
	cmd->nr_segs = nr_segs;

	spin_lock(&sbi->discard_lock);
	list_add_tail(&cmd->list, &sbi->discard_list);
	spin_unlock(&sbi->discard_lock);

	queue_delayed_work(sbi->discard_wq, &sbi->discard_work,
			   test_bit(KFS_SBI_ZONED, &sbi->sb_flags) ?
			   0 : msecs_to_jiffies(KFS_DISCARD_DELAY_MS));
}

/*
 * Promote PREFREE segments whose prefree_cp_ver < committed_cp_ver to FREE
 * after Checkpoint N+1 commits durably on media, queueing contiguous runs
 * (up to 8 segments = 16 MiB) for async discard or ZNS zone reset.
 */
void kfs_promote_prefree_segments(struct kfs_sb_info *sbi,
				  u64 committed_cp_ver)
{
	struct kfs_free_seg_info *fi = &sbi->free_info;
	u64 nsegs = sbi->segment_count_main;
	u32 sps = max_t(u32, sbi->segs_per_sec, 1);
	bool zoned = test_bit(KFS_SBI_ZONED, &sbi->sb_flags);
	bool do_discard = zoned || (!test_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags) &&
				    bdev_max_discard_sectors(kfs_data_bdev(sbi)));
	unsigned long *promoted = NULL;
	u64 segno;

	if (!nsegs)
		return;

	if (do_discard)
		promoted = bitmap_zalloc(nsegs, GFP_NOFS);

	/*
	 * On zoned volumes, REQ_OP_ZONE_RESET must complete before a section
	 * is marked KFS_SEG_FREE in SIT or added to free_segmap. If bitmap
	 * allocation fails, leave sections PREFREE so the next CP retries.
	 */
	if (zoned && !promoted)
		return;

	down_write(&sbi->sit_rwsem);
	spin_lock(&sbi->free_seg_lock);

	if (zoned) {
		for (segno = 0; segno + sps <= nsegs; segno += sps) {
			u32 j;
			bool ready = true;

			for (j = 0; j < sps; j++) {
				u64 s = segno + j;

				if (!test_bit(s, fi->prefree_segmap) ||
				    fi->prefree_cp_ver[s] >= committed_cp_ver) {
					ready = false;
					break;
				}
			}
			if (!ready)
				continue;

			/*
			 * Keep SIT state == KFS_SEG_PREFREE and prefree_segmap
			 * intact until kfs_issue_discard_cmd() completes
			 * REQ_OP_ZONE_RESET durably.
			 */
			for (j = 0; j < sps; j++)
				__set_bit(segno + j, promoted);
		}
	} else {
		for_each_set_bit(segno, fi->prefree_segmap, nsegs) {
			struct kfs_seg_entry *se = &sbi->sit_entries[segno];

			/* Strict CP N+1 barrier. */
			if (fi->prefree_cp_ver[segno] >= committed_cp_ver)
				continue;

			__clear_bit(segno, fi->prefree_segmap);
			if (fi->prefree_segments > 0)
				fi->prefree_segments--;
			fi->prefree_cp_ver[segno] = 0;

			se->state = KFS_SEG_FREE;
			se->valid_blocks = 0;
			se->flags &= ~(KFS_SEG_GC_LOCKED | KFS_SEG_ZNS_FULL);
			se->ssa_csum = 0;
			se->seal_cp_ver = 0;
			memset(se->valid_bitmap, 0, KFS_SIT_BITMAP_BYTES);
			set_bit(segno, sbi->dirty_sit_segmap);

			if (!test_and_set_bit(segno, fi->free_segmap))
				fi->free_segments++;
			if (promoted)
				__set_bit(segno, promoted);
		}
	}

	spin_unlock(&sbi->free_seg_lock);
	up_write(&sbi->sit_rwsem);

	if (!promoted)
		return;

	segno = 0;
	while (segno < nsegs) {
		u64 run_start, run_len = 0;
		u64 max_run = zoned ? sps : KFS_DISCARD_MAX_SEGS;

		segno = find_next_bit(promoted, nsegs, segno);
		if (segno >= nsegs)
			break;
		run_start = segno;
		while (segno < nsegs && run_len < max_run &&
		       test_bit(segno, promoted)) {
			segno++;
			run_len++;
		}
		kfs_queue_discard_run(sbi, run_start, run_len);
	}

	bitmap_free(promoted);
}

/*
 * NIT lookup, update, allocation, and CP N+1 prefree NID recycling.
 */
int kfs_nit_lookup(struct kfs_sb_info *sbi, u64 nid,
		   struct kfs_nit_cache_entry *out)
{
	struct kfs_nit_cache_entry *nce;
	unsigned long xa_idx;
	int ret;

	if (nid == KFS_INVALID_NID || nid >= sbi->max_nid)
		return -EINVAL;
	ret = kfs_nid_to_index(nid, &xa_idx);
	if (ret)
		return ret;

	down_read(&sbi->nit_rwsem);
	nce = xa_load(&sbi->nit_xa, xa_idx);
	if (nce) {
		*out = *nce;
	} else {
		memset(out, 0, sizeof(*out));
		out->nid = nid;
		out->blk_addr = KFS_NULL_BLKADDR;
	}
	INIT_LIST_HEAD(&out->prefree_list);
	up_read(&sbi->nit_rwsem);

	return 0;
}

int kfs_nit_update(struct kfs_sb_info *sbi, u64 nid, u64 ino, u64 blk_addr,
		   u32 gen, u32 flags)
{
	struct kfs_nit_cache_entry *nce;
	unsigned long xa_idx;
	u64 old_blk = KFS_NULL_BLKADDR;
	int ret = 0;

	if (nid == KFS_INVALID_NID || nid >= sbi->max_nid)
		return -EINVAL;
	if (blk_addr != KFS_NULL_BLKADDR && !kfs_is_valid_main_blk(sbi, blk_addr))
		return -EINVAL;
	ret = kfs_nid_to_index(nid, &xa_idx);
	if (ret)
		return ret;

	down_write(&sbi->nit_rwsem);
	nce = xa_load(&sbi->nit_xa, xa_idx);
	if (!nce) {
		nce = kzalloc(sizeof(*nce), GFP_NOFS);
		if (!nce) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		nce->nid = nid;
		INIT_LIST_HEAD(&nce->prefree_list);
		ret = xa_err(xa_store(&sbi->nit_xa, xa_idx, nce, GFP_NOFS));
		if (ret) {
			kfree(nce);
			goto out_unlock;
		}
	}

	old_blk = nce->blk_addr;
	if (old_blk == KFS_NULL_BLKADDR && blk_addr != KFS_NULL_BLKADDR)
		atomic64_inc(&sbi->valid_node_count);
	else if (old_blk != KFS_NULL_BLKADDR && blk_addr == KFS_NULL_BLKADDR)
		atomic64_dec_if_positive(&sbi->valid_node_count);

	if (nce->prefree && !(flags & KFS_NIT_FLAG_PREFREE)) {
		list_del_init(&nce->prefree_list);
		nce->prefree = false;
		nce->free_cp_ver = 0;
	}

	nce->ino = ino;
	nce->blk_addr = blk_addr;
	nce->gen = gen;
	nce->flags = flags;
	nce->dirty = true;

out_unlock:
	up_write(&sbi->nit_rwsem);

	/*
	 * Retiring the superseded node block here keeps SIT accounting exact
	 * for every CoW node update; kfs_invalidate_block() is idempotent if
	 * the caller also invalidates old_blk explicitly.
	 */
	if (!ret && old_blk != KFS_NULL_BLKADDR && old_blk != blk_addr)
		kfs_invalidate_block(sbi, old_blk);

	return ret;
}

int kfs_nid_alloc(struct kfs_sb_info *sbi, u64 ino, u64 *nid_out, u16 *gen_out)
{
	u64 max_nid = sbi->max_nid;
	u64 span, start, i;
	int ret = -ENOSPC;

	if (max_nid <= KFS_FIRST_FREE_NID)
		return -ENOSPC;

	span = max_nid - KFS_FIRST_FREE_NID;

	down_write(&sbi->nit_rwsem);
	start = clamp_t(u64, sbi->next_free_nid,
			KFS_FIRST_FREE_NID, max_nid - 1);

	for (i = 0; i < span; i++) {
		u64 cand = start + i;
		struct kfs_nit_cache_entry *nce;
		unsigned long xa_idx;

		if (cand >= max_nid)
			cand -= span;

		ret = kfs_nid_to_index(cand, &xa_idx);
		if (ret)
			goto out_unlock;

		nce = xa_load(&sbi->nit_xa, xa_idx);
		if (nce) {
			if (nce->prefree || (nce->flags & KFS_NIT_FLAG_PREFREE))
				continue;
			if (nce->ino != 0 || nce->blk_addr != KFS_NULL_BLKADDR)
				continue;
		} else {
			nce = kzalloc(sizeof(*nce), GFP_NOFS);
			if (!nce) {
				ret = -ENOMEM;
				goto out_unlock;
			}
			nce->nid = cand;
			INIT_LIST_HEAD(&nce->prefree_list);
			ret = xa_err(xa_store(&sbi->nit_xa, xa_idx, nce,
					      GFP_NOFS));
			if (ret) {
				kfree(nce);
				goto out_unlock;
			}
		}

		/* Claim non-zero ino immediately so concurrent allocators skip it. */
		nce->ino = ino ? ino : cand;
		nce->blk_addr = KFS_NULL_BLKADDR;
		nce->flags = 0;
		nce->prefree = false;
		nce->free_cp_ver = 0;
		nce->dirty = true;

		sbi->next_free_nid = (cand + 1 < max_nid) ?
				     cand + 1 : KFS_FIRST_FREE_NID;
		*nid_out = cand;
		if (gen_out)
			*gen_out = (u16)(nce->gen & KFS_NID_GEN_MASK);
		ret = 0;
		break;
	}

out_unlock:
	up_write(&sbi->nit_rwsem);
	return ret;
}

int kfs_nid_free(struct kfs_sb_info *sbi, u64 nid)
{
	struct kfs_nit_cache_entry *nce;
	unsigned long xa_idx;
	u64 old_blk = KFS_NULL_BLKADDR;
	int ret;

	if (nid < KFS_FIRST_FREE_NID || nid >= sbi->max_nid)
		return -EINVAL;
	ret = kfs_nid_to_index(nid, &xa_idx);
	if (ret)
		return ret;

	down_write(&sbi->nit_rwsem);
	nce = xa_load(&sbi->nit_xa, xa_idx);
	if (!nce) {
		up_write(&sbi->nit_rwsem);
		return 0;
	}

	old_blk = nce->blk_addr;
	if (old_blk != KFS_NULL_BLKADDR)
		atomic64_dec_if_positive(&sbi->valid_node_count);

	/*
	 * Golden Crash-Safety Invariant: park freed NID on prefree_nids with
	 * current cp_ver so it cannot be reallocated until CP N+1 commits.
	 */
	nce->ino = 0;
	nce->blk_addr = KFS_NULL_BLKADDR;
	nce->flags |= KFS_NIT_FLAG_PREFREE;
	nce->free_cp_ver = READ_ONCE(sbi->cp_ver);
	nce->dirty = true;

	if (!nce->prefree) {
		nce->prefree = true;
		list_add_tail(&nce->prefree_list, &sbi->prefree_nids);
	}
	up_write(&sbi->nit_rwsem);

	if (old_blk != KFS_NULL_BLKADDR)
		kfs_invalidate_block(sbi, old_blk);

	return 0;
}

void kfs_recycle_prefree_nids(struct kfs_sb_info *sbi, u64 committed_cp_ver)
{
	struct kfs_nit_cache_entry *nce, *tmp;

	down_write(&sbi->nit_rwsem);
	list_for_each_entry_safe(nce, tmp, &sbi->prefree_nids, prefree_list) {
		/* Strict CP N+1 barrier. */
		if (nce->free_cp_ver >= committed_cp_ver)
			continue;

		list_del_init(&nce->prefree_list);
		nce->prefree = false;
		nce->free_cp_ver = 0;
		nce->flags &= ~KFS_NIT_FLAG_PREFREE;
		nce->gen = (nce->gen + 1U) & KFS_NID_GEN_MASK;
		nce->dirty = true;
	}
	up_write(&sbi->nit_rwsem);
}

/*
 * Multi-head temperature selection and block allocation.
 */
enum kfs_curseg_type kfs_select_data_head(struct kfs_sb_info *sbi,
					  struct inode *inode, bool is_gc)
{
	enum kfs_curseg_type head;
	struct kfs_inode_info *ki;
	loff_t isize;

	if (is_gc)
		return kfs_normalize_head(sbi, CURSEG_COLD_DATA);
	if (!inode)
		return kfs_normalize_head(sbi, CURSEG_WARM_DATA);

	switch (inode->i_write_hint) {
	case WRITE_LIFE_SHORT:
		return kfs_normalize_head(sbi, CURSEG_HOT_DATA);
	case WRITE_LIFE_MEDIUM:
		return kfs_normalize_head(sbi, CURSEG_WARM_DATA);
	case WRITE_LIFE_LONG:
	case WRITE_LIFE_EXTREME:
		return kfs_normalize_head(sbi, CURSEG_COLD_DATA);
	default:
		break;
	}

	ki = KFS_I(inode);
	isize = i_size_read(inode);

	if (S_ISDIR(inode->i_mode) ||
	    ki->overwrite_ewma >= KFS_HOT_OVERWRITE_EWMA ||
	    isize <= (loff_t)KFS_HOT_FILE_MAX_BYTES)
		head = CURSEG_HOT_DATA;
	else if (isize >= (loff_t)KFS_COLD_FILE_MIN_BYTES &&
		 ki->overwrite_ewma == 0)
		head = CURSEG_COLD_DATA;
	else
		head = CURSEG_WARM_DATA;

	return kfs_normalize_head(sbi, head);
}

enum kfs_curseg_type kfs_select_node_head(struct kfs_sb_info *sbi,
					  enum kfs_blk_type type, bool is_gc)
{
	enum kfs_curseg_type head;

	if (is_gc)
		return kfs_normalize_head(sbi, CURSEG_COLD_NODE);

	switch (type) {
	case KFS_BLK_INODE:
	case KFS_BLK_TX_DENTRY:
		head = CURSEG_HOT_NODE;
		break;
	case KFS_BLK_XATTR:
		head = CURSEG_COLD_NODE;
		break;
	case KFS_BLK_EXT_NODE:
	case KFS_BLK_CSUM:
	default:
		head = CURSEG_WARM_NODE;
		break;
	}

	return kfs_normalize_head(sbi, head);
}

static void kfs_update_seg_mtime(struct kfs_seg_entry *se, u64 now)
{
	if (se->valid_blocks <= 1) {
		se->mtime = now;
		return;
	}
	/* Weighted incremental average mtime for cost-benefit GC scoring. */
	se->mtime = div64_u64(se->mtime * (u64)(se->valid_blocks - 1) + now,
			      (u64)se->valid_blocks);
}

static int kfs_alloc_from_curseg(struct kfs_sb_info *sbi,
				 enum kfs_curseg_type head,
				 u64 ssa_nid, u64 ssa_ofs, u8 ssa_type,
				 u64 *blkaddr_out, u64 *next_blkaddr_out)
{
	struct kfs_curseg *curseg;
	struct kfs_seg_entry *se;
	u64 segno, blkaddr, next_blk = KFS_NULL_BLKADDR;
	u16 off;
	int ret = 0;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	head = kfs_normalize_head(sbi, head);
	curseg = &sbi->cursegs[head];

	/* Strictly Rank 9 (sit_rwsem) -> Rank 10 (curseg->alloc_mutex). */
	down_write(&sbi->sit_rwsem);
	mutex_lock(&curseg->alloc_mutex);

	if (curseg->segno >= sbi->segment_count_main) {
		ret = kfs_open_fresh_curseg_locked(sbi, curseg, U64_MAX);
		if (ret)
			goto out_unlock;
	}

	if (curseg->next_blkoff >= KFS_BLOCKS_PER_SEG) {
		ret = __kfs_seal_active_segment(sbi, curseg);
		if (ret)
			goto out_unlock;
	}

	segno = curseg->segno;
	off = curseg->next_blkoff;
	blkaddr = kfs_seg_to_blkaddr(sbi, segno) + off;

	curseg->ssa[off].nid = cpu_to_le64(ssa_nid);
	curseg->ssa[off].ofs_and_flags =
		cpu_to_le64(kfs_ssa_pack(ssa_ofs, ssa_type));

	se = &sbi->sit_entries[segno];
	if (!kfs_sit_bit_test(se, off)) {
		kfs_sit_bit_set(se, off);
		se->valid_blocks++;
		atomic64_inc(&sbi->valid_block_count);
	}
	kfs_update_seg_mtime(se, (u64)ktime_get_real_seconds());
	set_bit(segno, sbi->dirty_sit_segmap);

	curseg->next_blkoff = off + 1;
	curseg->last_blkaddr = blkaddr;

	if (curseg->next_blkoff >= KFS_BLOCKS_PER_SEG) {
		/*
		 * Block 511 just filled this segment: seal it immediately so
		 * Region 4 SSA is persisted, sit.ssa_csum is stamped, and
		 * next_blkaddr_out seamlessly chains to block 0 of the next
		 * FREE segment for RFR walk continuity.
		 */
		int seal_ret = __kfs_seal_active_segment(sbi, curseg);

		if (seal_ret && seal_ret != -ENOSPC) {
			/* Roll back block 511 on Region 4 SSA I/O failure. */
			if (kfs_sit_bit_test_and_clear(se, off)) {
				if (se->valid_blocks > 0)
					se->valid_blocks--;
				atomic64_dec_if_positive(&sbi->valid_block_count);
			}
			memset(&curseg->ssa[off], 0, sizeof(curseg->ssa[off]));
			curseg->next_blkoff = off;
			curseg->last_blkaddr = off ?
					       kfs_seg_to_blkaddr(sbi, segno) + off - 1 :
					       KFS_NULL_BLKADDR;
			ret = seal_ret;
			goto out_unlock;
		}
		if (curseg->segno < sbi->segment_count_main)
			next_blk = kfs_seg_to_blkaddr(sbi, curseg->segno);
		else
			next_blk = KFS_NULL_BLKADDR;
	} else {
		next_blk = kfs_seg_to_blkaddr(sbi, segno) + curseg->next_blkoff;
	}

	*blkaddr_out = blkaddr;
	if (next_blkaddr_out)
		*next_blkaddr_out = next_blk;

out_unlock:
	mutex_unlock(&curseg->alloc_mutex);
	up_write(&sbi->sit_rwsem);
	return ret;
}

int kfs_alloc_data_block(struct kfs_sb_info *sbi, struct inode *inode,
			 u64 logical_blk, enum kfs_curseg_type hint,
			 u64 *blkaddr_out)
{
	u8 ssa_type = (inode && S_ISDIR(inode->i_mode)) ?
		      KFS_SSA_TYPE_DIR : KFS_SSA_TYPE_DATA;
	u64 owner_ino = inode ? inode->i_ino : 0;
	enum kfs_curseg_type head;

	if (hint >= CURSEG_HOT_NODE)
		head = kfs_select_data_head(sbi, inode, false);
	else
		head = hint;

	if (inode) {
		struct kfs_inode_info *ki = KFS_I(inode);

		ki->write_count++;
		ki->last_write_jiffies = jiffies;
	}

	return kfs_alloc_from_curseg(sbi, head, owner_ino, logical_blk,
				     ssa_type, blkaddr_out, NULL);
}

int kfs_alloc_node_block(struct kfs_sb_info *sbi, u64 nid, u64 ino,
			 enum kfs_curseg_type hint, u64 *blkaddr_out,
			 u64 *next_blkaddr_out)
{
	enum kfs_curseg_type head;

	(void)ino;

	if (hint < CURSEG_HOT_NODE || hint >= KFS_MAX_CURSEGS)
		head = CURSEG_WARM_NODE;
	else
		head = hint;

	/* Node SSA entries always pack logical offset 0; NIT maps nid -> ino. */
	return kfs_alloc_from_curseg(sbi, head, nid, 0, KFS_SSA_TYPE_NODE,
				     blkaddr_out, next_blkaddr_out);
}

void kfs_invalidate_block(struct kfs_sb_info *sbi, u64 blkaddr)
{
	struct kfs_seg_entry *se;
	u64 segno, phys_free;
	u16 off;
	bool cleared;

	if (!kfs_is_valid_main_blk(sbi, blkaddr))
		return;

	segno = kfs_blkaddr_to_seg(sbi, blkaddr);
	off = kfs_blkaddr_to_off(sbi, blkaddr);

	down_write(&sbi->sit_rwsem);
	se = &sbi->sit_entries[segno];
	cleared = kfs_sit_bit_test_and_clear(se, off);
	if (cleared) {
		if (se->valid_blocks > 0)
			se->valid_blocks--;
		set_bit(segno, sbi->dirty_sit_segmap);

		/*
		 * Golden Crash-Safety Invariant: sealed segment hitting 0 live
		 * blocks MUST transition to PREFREE (never directly to FREE).
		 */
		if (se->valid_blocks == 0 && se->state == KFS_SEG_SEALED)
			kfs_mark_seg_prefree_locked(sbi, segno);
	}
	up_write(&sbi->sit_rwsem);

	if (!cleared)
		return;

	atomic64_dec_if_positive(&sbi->valid_block_count);

	phys_free = kfs_physical_free_blocks(sbi);
	if (percpu_counter_read_positive(&sbi->avail_blocks) + 64 < (s64)phys_free ||
	    percpu_counter_sum_positive(&sbi->avail_blocks) < (s64)phys_free)
		percpu_counter_inc(&sbi->avail_blocks);
}

bool kfs_can_ipu(struct kfs_sb_info *sbi, struct inode *inode, u64 blkaddr)
{
	struct kfs_inode_info *ki;
	u64 segno, free_segs;
	u16 off;
	bool valid_sealed;

	/* Strictly prohibited on metadata, directories, zoned, or checksummed files. */
	if (!inode || !S_ISREG(inode->i_mode))
		return false;
	if (test_bit(KFS_SBI_ZONED, &sbi->sb_flags))
		return false;

	ki = KFS_I(inode);
	if (kfs_inode_has_data_csum(ki))
		return false;
	if (!kfs_is_valid_main_blk(sbi, blkaddr))
		return false;

	segno = kfs_blkaddr_to_seg(sbi, blkaddr);
	off = kfs_blkaddr_to_off(sbi, blkaddr);

	down_read(&sbi->sit_rwsem);
	valid_sealed = (sbi->sit_entries[segno].state == KFS_SEG_SEALED) &&
		       !(sbi->sit_entries[segno].flags & KFS_SEG_GC_LOCKED) &&
		       kfs_sit_bit_test(&sbi->sit_entries[segno], off);
	up_read(&sbi->sit_rwsem);

	if (!valid_sealed)
		return false;

	if (ki->i_flags & KFS_INODE_NOCOW_IPU)
		return true;

	spin_lock(&sbi->free_seg_lock);
	free_segs = sbi->free_info.free_segments;
	spin_unlock(&sbi->free_seg_lock);

	return free_segs * 100ULL <
	       sbi->segment_count_main * (u64)sbi->ipu_threshold_pct;
}

/*
 * ENOSPC & Over-Provisioning reserve accounting.
 */
static bool kfs_can_run_fg_gc(struct kfs_sb_info *sbi)
{
	if (current == sbi->gc_thread)
		return false;
	if (kfs_is_shutdown(sbi) || sb_rdonly(sbi->sb))
		return false;
#ifdef CONFIG_LOCKDEP
	/*
	 * kfs_gc_foreground() takes gc_mutex (Rank 3). Never invoke it when
	 * the caller holds locks at Rank >= 4 (inode_lock, folio_lock,
	 * cp_rwsem, nit/sit_rwsem); wake the background kfs_gc thread instead.
	 */
	if (lockdep_is_held(&sbi->gc_mutex) ||
	    lockdep_is_held(&sbi->cp_rwsem) ||
	    lockdep_is_held(&sbi->nit_rwsem) ||
	    lockdep_is_held(&sbi->sit_rwsem))
		return false;
	if (lockdep_depth(current) > 1)
		return false;
#else
	/*
	 * Without Lockdep we cannot inspect current's lock stack; delegate to
	 * the lock-clean background kfs_gc kthread when active and never
	 * invoke foreground GC while gc_mutex or cp_rwsem is locked.
	 */
	if (sbi->gc_thread ||
	    mutex_is_locked(&sbi->gc_mutex) ||
	    rwsem_is_locked(&sbi->cp_rwsem))
		return false;
#endif
	return true;
}

static bool kfs_space_tight(struct kfs_sb_info *sbi, u64 blocks, bool exact)
{
	u64 op_rsv = kfs_op_reserve_blocks(sbi);
	u64 phys_free = kfs_physical_free_blocks(sbi);
	u64 counter_avail, avail, free_segs;

	if (exact)
		counter_avail = (u64)percpu_counter_sum_positive(&sbi->avail_blocks);
	else
		counter_avail = (u64)percpu_counter_read_positive(&sbi->avail_blocks);

	avail = min(phys_free, counter_avail);
	if (avail < op_rsv + blocks)
		return true;

	spin_lock(&sbi->free_seg_lock);
	free_segs = sbi->free_info.free_segments;
	spin_unlock(&sbi->free_seg_lock);

	return free_segs <= sbi->reserved_segs_op;
}

int kfs_reserve_blocks(struct kfs_sb_info *sbi, u64 blocks)
{
	u64 op_rsv = kfs_op_reserve_blocks(sbi);
	unsigned int retries = 0;

	if (!blocks)
		return 0;
	if (kfs_is_shutdown(sbi))
		return -EIO;

	for (;;) {
		u64 phys_free = kfs_physical_free_blocks(sbi);
		u64 counter_avail =
			(u64)percpu_counter_read_positive(&sbi->avail_blocks);
		u64 avail = min(phys_free, counter_avail);
		u64 slack = (u64)num_online_cpus() * 64ULL;

		if (avail >= op_rsv + blocks + slack &&
		    !kfs_space_tight(sbi, blocks, false)) {
			percpu_counter_sub(&sbi->avail_blocks, (s64)blocks);
			return 0;
		}

		/* Exact check before triggering GC or failing with ENOSPC. */
		counter_avail = (u64)percpu_counter_sum_positive(&sbi->avail_blocks);
		avail = min(phys_free, counter_avail);
		if (avail >= op_rsv + blocks &&
		    !kfs_space_tight(sbi, blocks, true)) {
			percpu_counter_sub(&sbi->avail_blocks, (s64)blocks);
			return 0;
		}

		if (retries >= KFS_ENOSPC_GC_RETRIES)
			return -ENOSPC;
		retries++;

		if (kfs_can_run_fg_gc(sbi)) {
			int gc_ret = kfs_gc_foreground(sbi, 2);

			if (gc_ret && gc_ret != -EAGAIN)
				return -ENOSPC;
		} else if (sbi->gc_thread) {
			/*
			 * Caller holds a lock at Rank >= 4 (e.g. VFS inode_lock);
			 * nudge the lock-clean kfs_gc kthread and wait briefly
			 * unless cp_rwsem is held (which would block CP).
			 */
			wake_up(&sbi->gc_wait);
#ifdef CONFIG_LOCKDEP
			if (lockdep_is_held(&sbi->cp_rwsem))
				return -ENOSPC;
#else
			if (rwsem_is_locked(&sbi->cp_rwsem))
				return -ENOSPC;
#endif
			if (msleep_interruptible(KFS_ENOSPC_GC_WAIT_MS))
				return -EINTR;
		} else {
			return -ENOSPC;
		}
	}
}

void kfs_release_blocks(struct kfs_sb_info *sbi, u64 blocks)
{
	u64 phys_free, cur;

	if (!blocks)
		return;

	phys_free = kfs_physical_free_blocks(sbi);
	cur = (u64)percpu_counter_sum_positive(&sbi->avail_blocks);
	if (cur >= phys_free)
		return;

	percpu_counter_add(&sbi->avail_blocks,
			   (s64)min(blocks, phys_free - cur));
}

u64 kfs_available_user_blocks(struct kfs_sb_info *sbi)
{
	u64 phys_free = kfs_physical_free_blocks(sbi);
	u64 counter_avail = (u64)percpu_counter_sum_positive(&sbi->avail_blocks);
	u64 avail = min(phys_free, counter_avail);
	u64 op_rsv = kfs_op_reserve_blocks(sbi);

	return avail > op_rsv ? avail - op_rsv : 0;
}

/*
 * Segment manager mount-time initialization & unmount teardown.
 */
static int kfs_load_sit_table(struct kfs_sb_info *sbi, void *buf,
			      u64 *valid_blocks_out)
{
	u64 nsegs = sbi->segment_count_main;
	u64 nr_sit_blks = DIV_ROUND_UP_ULL(nsegs, KFS_SIT_ENTRIES_PER_BLOCK);
	u64 total_valid = 0;
	u32 idx;

	if (sbi->sit_blocks_per_slot && nr_sit_blks > sbi->sit_blocks_per_slot) {
		kfs_handle_error(sbi, "SIT blocks %llu exceed slot capacity %u",
				 nr_sit_blks, sbi->sit_blocks_per_slot);
		return -EUCLEAN;
	}

	for (idx = 0; idx < nr_sit_blks; idx++) {
		int slot = kfs_ver_bitmap_slot(sbi->sit_ver_bitmap,
					       sbi->sit_ver_bitmap_bytes, idx);
		u64 blkaddr = kfs_sit_blkaddr(sbi, idx, slot);
		const struct kfs_sit_block *sb_blk = buf;
		u32 j;
		int ret;

		ret = kfs_read_meta_blk(sbi, blkaddr, buf);
		if (ret)
			return ret;

		if (!kfs_meta_verify(sbi->csum_seed, buf, KFS_BLK_SIT, blkaddr)) {
			kfs_handle_error(sbi,
					 "corrupt SIT block %u at blk %llu (slot %d)",
					 idx, blkaddr, slot);
			return -EUCLEAN;
		}

		for (j = 0; j < KFS_SIT_ENTRIES_PER_BLOCK; j++) {
			u64 segno = (u64)idx * KFS_SIT_ENTRIES_PER_BLOCK + j;
			const struct kfs_sit_entry *raw = &sb_blk->entries[j];
			struct kfs_seg_entry *se;
			u16 vblks, weight;

			if (segno >= nsegs)
				break;

			vblks = le16_to_cpu(raw->valid_blocks);
			if (vblks > KFS_BLOCKS_PER_SEG ||
			    raw->state > KFS_SEG_PREFREE) {
				kfs_handle_error(sbi,
						 "invalid SIT entry seg %llu (valid=%u state=%u)",
						 segno, vblks, raw->state);
				return -EUCLEAN;
			}

			weight = kfs_sit_bitmap_weight(raw->valid_bitmap);
			if (weight != vblks) {
				kfs_handle_error(sbi,
						 "SIT bitmap weight mismatch seg %llu (%u != %u)",
						 segno, weight, vblks);
				return -EUCLEAN;
			}

			se = &sbi->sit_entries[segno];
			se->valid_blocks = vblks;
			se->seg_type = raw->seg_type;
			se->state = raw->state;
			se->flags = le32_to_cpu(raw->flags) & ~KFS_SEG_GC_LOCKED;
			se->mtime = le64_to_cpu(raw->mtime);
			se->ssa_csum = le64_to_cpu(raw->ssa_csum);
			se->seal_cp_ver = le64_to_cpu(raw->seal_cp_ver);
			memcpy(se->valid_bitmap, raw->valid_bitmap,
			       KFS_SIT_BITMAP_BYTES);

			if (se->state == KFS_SEG_FREE) {
				__set_bit(segno, sbi->free_info.free_segmap);
				sbi->free_info.free_segments++;
			} else if (se->state == KFS_SEG_PREFREE) {
				__set_bit(segno, sbi->free_info.prefree_segmap);
				sbi->free_info.prefree_cp_ver[segno] = sbi->cp_ver;
				sbi->free_info.prefree_segments++;
			}

			total_valid += vblks;
		}
	}

	*valid_blocks_out = total_valid;
	return 0;
}

static int kfs_load_nit_table(struct kfs_sb_info *sbi, void *buf,
			      u64 *valid_nodes_out)
{
	u64 max_nid = sbi->max_nid;
	u64 nr_nit_blks = DIV_ROUND_UP_ULL(max_nid, KFS_NIT_ENTRIES_PER_BLOCK);
	u64 live_nodes = 0;
	u32 idx;

	if (sbi->nit_blocks_per_slot && nr_nit_blks > sbi->nit_blocks_per_slot) {
		kfs_handle_error(sbi, "NIT blocks %llu exceed slot capacity %u",
				 nr_nit_blks, sbi->nit_blocks_per_slot);
		return -EUCLEAN;
	}

	for (idx = 0; idx < nr_nit_blks; idx++) {
		int slot = kfs_ver_bitmap_slot(sbi->nit_ver_bitmap,
					       sbi->nit_ver_bitmap_bytes, idx);
		u64 blkaddr = kfs_nit_blkaddr(sbi, idx, slot);
		const struct kfs_nit_block *nb = buf;
		u32 j;
		int ret;

		ret = kfs_read_meta_blk(sbi, blkaddr, buf);
		if (ret)
			return ret;

		if (!kfs_meta_verify(sbi->csum_seed, buf, KFS_BLK_NIT, blkaddr)) {
			kfs_handle_error(sbi,
					 "corrupt NIT block %u at blk %llu (slot %d)",
					 idx, blkaddr, slot);
			return -EUCLEAN;
		}

		for (j = 0; j < KFS_NIT_ENTRIES_PER_BLOCK; j++) {
			u64 nid = (u64)idx * KFS_NIT_ENTRIES_PER_BLOCK + j;
			const struct kfs_nit_entry *raw = &nb->entries[j];
			u64 ino, baddr;
			u32 gen, flags;
			struct kfs_nit_cache_entry *nce;
			unsigned long xa_idx;

			if (nid >= max_nid)
				break;

			ino = le64_to_cpu(raw->ino);
			baddr = le64_to_cpu(raw->blk_addr);
			gen = le32_to_cpu(raw->gen);
			flags = le32_to_cpu(raw->flags);

			/* Skip virgin free slots to avoid bloating nit_xa on large vols. */
			if (ino == 0 && baddr == KFS_NULL_BLKADDR &&
			    gen == 0 && flags == 0)
				continue;

			if (baddr != KFS_NULL_BLKADDR &&
			    !kfs_is_valid_main_blk(sbi, baddr)) {
				kfs_handle_error(sbi,
						 "NIT entry nid %llu points outside Main Area (%llu)",
						 nid, baddr);
				return -EUCLEAN;
			}

			nce = kzalloc(sizeof(*nce), GFP_KERNEL);
			if (!nce)
				return -ENOMEM;

			nce->nid = nid;
			nce->ino = ino;
			nce->blk_addr = baddr;
			nce->gen = gen;
			nce->flags = flags;
			INIT_LIST_HEAD(&nce->prefree_list);

			if (flags & KFS_NIT_FLAG_PREFREE) {
				nce->prefree = true;
				nce->free_cp_ver = sbi->cp_ver;
				list_add_tail(&nce->prefree_list,
					      &sbi->prefree_nids);
			} else if (baddr != KFS_NULL_BLKADDR) {
				live_nodes++;
			}

			ret = kfs_nid_to_index(nid, &xa_idx);
			if (ret) {
				list_del_init(&nce->prefree_list);
				kfree(nce);
				return ret;
			}
			ret = xa_err(xa_store(&sbi->nit_xa, xa_idx, nce,
					      GFP_KERNEL));
			if (ret) {
				list_del_init(&nce->prefree_list);
				kfree(nce);
				return ret;
			}
		}
	}

	*valid_nodes_out = live_nodes;
	return 0;
}

static bool kfs_head_expected_active(const struct kfs_sb_info *sbi,
				     unsigned int h)
{
	if (sbi->active_heads >= 6)
		return true;
	if (sbi->active_heads == 4)
		return h == CURSEG_HOT_DATA || h == CURSEG_WARM_DATA ||
		       h == CURSEG_HOT_NODE || h == CURSEG_WARM_NODE;
	return h == CURSEG_HOT_DATA || h == CURSEG_HOT_NODE;
}

static int kfs_load_active_cursegs(struct kfs_sb_info *sbi)
{
	const struct kfs_checkpoint *cp = sbi->ckpt;
	u64 pack_start = kfs_cp_pack_start(sbi, sbi->cp_ver);
	u32 active_ssa_blks = le32_to_cpu(cp->active_ssa_blocks);
	u32 ssa_cursor = 0;
	unsigned int h;

	for (h = 0; h < KFS_MAX_CURSEGS; h++) {
		const struct kfs_curseg_disk *d = &cp->curseg[h];
		struct kfs_curseg *cs = &sbi->cursegs[h];
		u64 segno = le64_to_cpu(d->segno);
		u16 off = le16_to_cpu(d->next_blkoff);
		bool is_active;

		if (sbi->active_heads >= KFS_MAX_CURSEGS) {
			is_active = true;
		} else if (segno < sbi->segment_count_main &&
			   sbi->sit_entries[segno].state == KFS_SEG_ACTIVE &&
			   sbi->sit_entries[segno].seg_type == h) {
			is_active = true;
		} else {
			is_active = kfs_head_expected_active(sbi, h);
		}

		if (!is_active) {
			cs->segno = U64_MAX;
			cs->next_blkoff = 0;
			cs->last_blkaddr = KFS_NULL_BLKADDR;
			continue;
		}

		if (segno >= sbi->segment_count_main ||
		    off > KFS_BLOCKS_PER_SEG) {
			kfs_handle_error(sbi,
					 "invalid curseg[%u] in CP (segno=%llu off=%u)",
					 h, segno, off);
			return -EUCLEAN;
		}

		cs->segno = segno;
		cs->next_blkoff = off;
		cs->flags = le16_to_cpu(d->flags);
		cs->last_blkaddr = off ?
				   kfs_seg_to_blkaddr(sbi, segno) + off - 1 :
				   KFS_NULL_BLKADDR;

		if (ssa_cursor + KFS_SSA_BLOCKS_PER_SEG <= active_ssa_blks) {
			u64 ssa0 = pack_start + 1 + ssa_cursor;
			int ret;

			ret = kfs_read_meta_blk(sbi, ssa0, &cs->ssa[0]);
			if (ret)
				return ret;
			ret = kfs_read_meta_blk(sbi, ssa0 + 1,
						&cs->ssa[KFS_SSA_ENTRIES_PER_BLOCK]);
			if (ret)
				return ret;
			ssa_cursor += KFS_SSA_BLOCKS_PER_SEG;
		} else {
			memset(cs->ssa, 0, sizeof(cs->ssa));
		}
	}

	return 0;
}

int kfs_seg_mgr_init(struct kfs_sb_info *sbi)
{
	u64 nsegs = sbi->segment_count_main;
	u64 total_main_blks, valid_blks = 0, valid_nodes = 0, init_avail;
	void *buf = NULL;
	unsigned int i;
	int ret;

	init_rwsem(&sbi->nit_rwsem);
	init_rwsem(&sbi->sit_rwsem);
	xa_init(&sbi->nit_xa);
	INIT_LIST_HEAD(&sbi->prefree_nids);

	spin_lock_init(&sbi->free_seg_lock);
	spin_lock_init(&sbi->discard_lock);
	INIT_LIST_HEAD(&sbi->discard_list);
	INIT_DELAYED_WORK(&sbi->discard_work, kfs_discard_work_fn);

	mutex_init(&sbi->gc_mutex);
	init_waitqueue_head(&sbi->gc_wait);

	for (i = 0; i < KFS_MAX_CURSEGS; i++) {
		mutex_init(&sbi->cursegs[i].alloc_mutex);
		sbi->cursegs[i].type = i;
		sbi->cursegs[i].segno = U64_MAX;
		sbi->cursegs[i].next_blkoff = 0;
		sbi->cursegs[i].last_blkaddr = KFS_NULL_BLKADDR;
	}

	if (!nsegs || !sbi->ckpt)
		return -EUCLEAN;

	sbi->sit_entries = kvcalloc(nsegs, sizeof(*sbi->sit_entries),
				    GFP_KERNEL);
	if (!sbi->sit_entries)
		return -ENOMEM;

	sbi->dirty_sit_segmap = bitmap_zalloc(nsegs, GFP_KERNEL);
	sbi->free_info.free_segmap = bitmap_zalloc(nsegs, GFP_KERNEL);
	sbi->free_info.prefree_segmap = bitmap_zalloc(nsegs, GFP_KERNEL);
	sbi->free_info.prefree_cp_ver = kvcalloc(nsegs, sizeof(u64), GFP_KERNEL);
	if (!sbi->dirty_sit_segmap || !sbi->free_info.free_segmap ||
	    !sbi->free_info.prefree_segmap || !sbi->free_info.prefree_cp_ver) {
		ret = -ENOMEM;
		goto err_destroy;
	}

	buf = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!buf) {
		ret = -ENOMEM;
		goto err_destroy;
	}

	sbi->free_info.free_segments = 0;
	sbi->free_info.prefree_segments = 0;
	sbi->free_info.next_scan_seg = 0;

	ret = kfs_load_sit_table(sbi, buf, &valid_blks);
	if (ret)
		goto err_free_buf;

	ret = kfs_load_nit_table(sbi, buf, &valid_nodes);
	if (ret)
		goto err_free_buf;

	kfree(buf);
	buf = NULL;

	atomic64_set(&sbi->valid_node_count, (s64)valid_nodes);

	sbi->next_free_nid = max_t(u64,
				   le64_to_cpu(sbi->ckpt->next_free_nid_hint),
				   KFS_FIRST_FREE_NID);
	if (sbi->next_free_nid >= sbi->max_nid)
		sbi->next_free_nid = KFS_FIRST_FREE_NID;

	ret = kfs_load_active_cursegs(sbi);
	if (ret)
		goto err_destroy;

	atomic64_set(&sbi->valid_block_count, (s64)valid_blks);
	total_main_blks = nsegs << KFS_BLOCKS_PER_SEG_SHIFT;
	init_avail = total_main_blks > valid_blks ?
		     total_main_blks - valid_blks : 0;

	ret = percpu_counter_init(&sbi->avail_blocks, (s64)init_avail,
				  GFP_KERNEL);
	if (ret)
		goto err_destroy;

	sbi->discard_wq = alloc_workqueue("kfs_discard",
					  WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	if (!sbi->discard_wq) {
		ret = -ENOMEM;
		goto err_destroy;
	}

	return 0;

err_free_buf:
	kfree(buf);
err_destroy:
	kfs_seg_mgr_destroy(sbi);
	return ret;
}

void kfs_seg_mgr_destroy(struct kfs_sb_info *sbi)
{
	struct kfs_discard_cmd *cmd, *ctmp;
	struct kfs_nit_cache_entry *nce;
	unsigned long idx;

	if (sbi->discard_wq) {
		cancel_delayed_work_sync(&sbi->discard_work);
		destroy_workqueue(sbi->discard_wq);
		sbi->discard_wq = NULL;
	}

	spin_lock(&sbi->discard_lock);
	list_for_each_entry_safe(cmd, ctmp, &sbi->discard_list, list) {
		list_del_init(&cmd->list);
		kfree(cmd);
	}
	spin_unlock(&sbi->discard_lock);

	INIT_LIST_HEAD(&sbi->prefree_nids);
	xa_for_each(&sbi->nit_xa, idx, nce)
		kfree(nce);
	xa_destroy(&sbi->nit_xa);

	percpu_counter_destroy(&sbi->avail_blocks);

	kvfree(sbi->free_info.prefree_cp_ver);
	sbi->free_info.prefree_cp_ver = NULL;
	bitmap_free(sbi->free_info.prefree_segmap);
	sbi->free_info.prefree_segmap = NULL;
	bitmap_free(sbi->free_info.free_segmap);
	sbi->free_info.free_segmap = NULL;
	bitmap_free(sbi->dirty_sit_segmap);
	sbi->dirty_sit_segmap = NULL;
	kvfree(sbi->sit_entries);
	sbi->sit_entries = NULL;
}
