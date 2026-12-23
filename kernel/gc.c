// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS garbage collection (greedy foreground, cost-benefit background)
 * and online volume scrub (KFS_IOC_SCRUB_START).
 *
 * All GC passes serialize under sbi->gc_mutex (Rank 3) and never acquire VFS
 * inode_lock (Rank 4), preventing any Rank 4 -> Rank 3 inversion when writers
 * trigger space reclamation. Relocated blocks land in CURSEG_COLD_DATA /
 * CURSEG_COLD_NODE; emptied victims enter KFS_SEG_PREFREE and only become FREE
 * after a subsequent Checkpoint N+1 commits durably.
 */

#include <linux/errno.h>
#include <linux/freezer.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "kfs.h"

#define KFS_GC_IDLE_SLEEP_MS		5000U
#define KFS_GC_URGENT_SLEEP_MS		200U
#define KFS_GC_BG_TRIGGER_PCT		30U
#define KFS_GC_URGENT_BATCH_SEGS	4U
#define KFS_GC_PREFREE_CP_BATCH		4U
#define KFS_GC_MAX_AGE_SECS		1000000000ULL

static inline bool kfs_sit_bit_is_set(const u8 bitmap[KFS_SIT_BITMAP_BYTES],
				      u16 off)
{
	return (bitmap[off >> 3] & (1U << (off & 7))) != 0;
}

static u64 kfs_get_free_segments(struct kfs_sb_info *sbi)
{
	u64 free_segs;

	spin_lock(&sbi->free_seg_lock);
	free_segs = sbi->free_info.free_segments;
	spin_unlock(&sbi->free_seg_lock);
	return free_segs;
}

static u64 kfs_get_prefree_segments(struct kfs_sb_info *sbi)
{
	u64 prefree_segs;

	spin_lock(&sbi->free_seg_lock);
	prefree_segs = sbi->free_info.prefree_segments;
	spin_unlock(&sbi->free_seg_lock);
	return prefree_segs;
}

/*
 * Fixed-point cost-benefit score for a sealed section:
 *   score = ((1 - u) * age) / (2 * u + 1)
 * scaled by 1024 with u = valid_blks / total_blks.
 */
static u64 kfs_cost_benefit_score(u64 valid_blks, u64 total_blks,
				  u64 avg_mtime, u64 now)
{
	u64 free_blks, age, num, denom;

	if (!total_blks || valid_blks >= total_blks)
		return 0;

	free_blks = total_blks - valid_blks;
	age = (now > avg_mtime) ? (now - avg_mtime) : 1ULL;
	if (age > KFS_GC_MAX_AGE_SECS)
		age = KFS_GC_MAX_AGE_SECS;

	num = free_blks * age * 1024ULL;
	denom = 2ULL * valid_blks + total_blks;
	return div64_u64(num, denom);
}

/*
 * Select the best sealed victim section (1 segment on conventional volumes,
 * segs_per_sec contiguous segments on Hybrid ZNS volumes).
 */
static int kfs_select_gc_victim(struct kfs_sb_info *sbi, bool urgent,
				u64 *sec_start_out)
{
	u64 nsegs = sbi->segment_count_main;
	u32 sps = max_t(u32, sbi->segs_per_sec, 1);
	u64 total_sec_blks = (u64)sps * KFS_BLOCKS_PER_SEG;
	u64 now = (u64)ktime_get_real_seconds();
	u64 best_sec = U64_MAX;
	u64 best_valid = U64_MAX;
	u64 best_score = 0;
	u64 sec;

	down_read(&sbi->sit_rwsem);

	for (sec = 0; sec + sps <= nsegs; sec += sps) {
		u64 valid_sum = 0;
		u64 mtime_sum = 0;
		bool eligible = true;
		u32 j;

		for (j = 0; j < sps; j++) {
			const struct kfs_seg_entry *se = &sbi->sit_entries[sec + j];

			if (se->state != KFS_SEG_SEALED ||
			    (se->flags & KFS_SEG_GC_LOCKED)) {
				eligible = false;
				break;
			}
			valid_sum += se->valid_blocks;
			mtime_sum += se->mtime;
		}

		if (!eligible || valid_sum >= total_sec_blks)
			continue;

		if (urgent) {
			if (valid_sum < best_valid) {
				best_valid = valid_sum;
				best_sec = sec;
				if (best_valid == 0)
					break;
			}
		} else {
			u64 avg_mtime = div64_u64(mtime_sum, sps);
			u64 score = kfs_cost_benefit_score(valid_sum,
							   total_sec_blks,
							   avg_mtime, now);
			if (score > best_score) {
				best_score = score;
				best_sec = sec;
			}
		}
	}

	up_read(&sbi->sit_rwsem);

	if (best_sec == U64_MAX)
		return -ENOENT;

	*sec_start_out = best_sec;
	return 0;
}

/*
 * Relocate a live metadata node block from old_blk to CURSEG_COLD_NODE.
 * Lock order: gc_mutex (3) -> cp_rwsem read (6) -> node_folio (8) ->
 *             nit/sit_rwsem (9) -> curseg->alloc_mutex (10) -> free_seg_lock (11).
 */
static int kfs_gc_move_node_block(struct kfs_sb_info *sbi, u64 nid,
				  u64 old_blk, void *buf, bool *migrated)
{
	struct kfs_nit_cache_entry nce;
	struct folio *folio = NULL;
	struct kfs_meta_hdr *hdr;
	unsigned long node_index;
	u64 new_blk = KFS_NULL_BLKADDR;
	u64 next_blk = KFS_NULL_BLKADDR;
	int ret;

	*migrated = false;

	if (nid == KFS_INVALID_NID || nid >= sbi->max_nid) {
		kfs_invalidate_block(sbi, old_blk);
		return 0;
	}

	down_read(&sbi->cp_rwsem);

	/*
	 * Lock the node_inode folio at index nid (Rank 8, inner to Rank 6
	 * cp_rwsem) using FGP_NOWAIT so GC serializes against concurrent
	 * kfs_sync_inode_meta()/kfs_node_folio_put() CoW updates and cannot
	 * regress NIT to an older node version.
	 */
	if (sbi->node_inode) {
		ret = kfs_nid_to_index(nid, &node_index);
		if (ret)
			goto out_cp;
		folio = __filemap_get_folio(sbi->node_inode->i_mapping,
					    node_index,
					    FGP_LOCK | FGP_CREAT | FGP_NOWAIT |
					    FGP_NOFS, GFP_NOFS);
		if (IS_ERR(folio)) {
			ret = PTR_ERR(folio);
			folio = NULL;
			if (ret == -EAGAIN || ret == -ENOMEM)
				ret = -EAGAIN;
			goto out_cp;
		}
		if (folio_test_dirty(folio)) {
			/*
			 * Dirty node folios (including inodes with unpacked
			 * header fields) are about to be CoW-flushed to a new
			 * block anyway; skip rather than writing partial state.
			 */
			ret = -EAGAIN;
			goto out_folio;
		}
	}

	ret = kfs_nit_lookup(sbi, nid, &nce);
	if (ret)
		goto out_folio;

	if (nce.blk_addr != old_blk || nce.prefree ||
	    (nce.flags & KFS_NIT_FLAG_PREFREE)) {
		/* Stale node block; ensure its SIT validity bit is cleared. */
		if (folio) {
			folio_unlock(folio);
			folio_put(folio);
		}
		up_read(&sbi->cp_rwsem);
		kfs_invalidate_block(sbi, old_blk);
		return 0;
	}

	/* Main Area node blocks live on kfs_data_bdev (Region 5). */
	ret = kfs_read_data_blk(sbi, old_blk, buf);
	if (ret)
		goto out_folio;

	if (!kfs_meta_verify(sbi->csum_seed, buf, 0, old_blk)) {
		kfs_handle_error(sbi,
				 "GC detected corrupt node nid %llu at blk %llu",
				 nid, old_blk);
		ret = -EUCLEAN;
		goto out_folio;
	}

	ret = kfs_alloc_node_block(sbi, nid, nce.ino, CURSEG_COLD_NODE,
				   &new_blk, &next_blk);
	if (ret)
		goto out_folio;

	/*
	 * Update self physical address, log chain link, and cold hint. Clear
	 * any stale RFR transaction fields so a GC-relocated node cannot look
	 * like an active RFR commit during crash recovery.
	 */
	hdr = buf;
	hdr->blk_addr = cpu_to_le64(new_blk);
	hdr->next_blkaddr = cpu_to_le64(next_blk);
	hdr->cp_ver = cpu_to_le64(READ_ONCE(sbi->cp_ver));
	hdr->flags = cpu_to_le16((le16_to_cpu(hdr->flags) | KFS_META_COLD_HINT) &
				 ~KFS_META_TX_COMMIT);
	hdr->tx_id = 0;
	hdr->tx_seq = 0;
	hdr->tx_total = 0;
	kfs_meta_set_csum(sbi->csum_seed, buf);

	ret = kfs_write_data_blk(sbi, new_blk, buf, REQ_OP_WRITE);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		goto out_folio;
	}

	ret = kfs_nit_update(sbi, nid, nce.ino, new_blk, nce.gen, nce.flags);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		goto out_folio;
	}

	/*
	 * Update the cached node folio strictly AFTER NIT points to new_blk so
	 * a failed kfs_nit_update() can never poison the folio with a rolled-back
	 * hdr.blk_addr.
	 */
	if (folio) {
		memcpy_to_folio(folio, 0, buf, KFS_BLOCK_SIZE);
		folio_mark_uptodate(folio);
	}

	kfs_invalidate_block(sbi, old_blk);
	*migrated = true;

out_folio:
	if (folio) {
		folio_unlock(folio);
		folio_put(folio);
	}
out_cp:
	up_read(&sbi->cp_rwsem);
	return ret;
}

/*
 * Relocate a live file data or MLHT directory block to CURSEG_COLD_DATA.
 * Lock order: gc_mutex (3) -> data_folio (5) -> cp_rwsem read (6) ->
 *             ext_rwsem (7) -> sit_rwsem (9) -> curseg->alloc_mutex (10).
 */
static int kfs_gc_move_data_block(struct kfs_sb_info *sbi, u64 ino,
				  u64 logical_blk, u64 old_blk, bool is_dir,
				  void *buf, bool *migrated)
{
	struct inode *inode;
	struct folio *folio = NULL;
	struct kfs_ext_map map;
	u64 new_blk = KFS_NULL_BLKADDR;
	int ret;

	*migrated = false;

	if (ino < KFS_ROOT_INO || ino >= sbi->max_nid) {
		kfs_invalidate_block(sbi, old_blk);
		return 0;
	}

	inode = kfs_iget(sbi->sb, ino);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		if (ret == -ENOENT || ret == -ESTALE) {
			kfs_invalidate_block(sbi, old_blk);
			return 0;
		}
		return ret;
	}

	/*
	 * Acquire any cached regular-file data folio strictly BEFORE cp_rwsem
	 * (Rank 5 -> Rank 6). Non-blocking trylock avoids contending with
	 * active writers holding Rank 4/5 locks.
	 */
	if (!is_dir && S_ISREG(inode->i_mode)) {
		folio = filemap_get_folio(inode->i_mapping, logical_blk);
		if (IS_ERR(folio)) {
			folio = NULL;
		} else if (!folio_trylock(folio)) {
			folio_put(folio);
			iput(inode);
			return -EAGAIN;
		} else {
			folio_wait_writeback(folio);
		}
	}

	down_read(&sbi->cp_rwsem);

	ret = kfs_ext_lookup(inode, logical_blk, &map);
	if (ret)
		goto out_cp;

	if (map.physical_blk == KFS_NULL_BLKADDR ||
	    logical_blk < map.logical_blk ||
	    logical_blk >= map.logical_blk + map.len ||
	    map.physical_blk + (logical_blk - map.logical_blk) != old_blk) {
		/* Extent already moved, overwritten, or truncated. */
		up_read(&sbi->cp_rwsem);
		if (folio) {
			folio_unlock(folio);
			folio_put(folio);
		}
		iput(inode);
		kfs_invalidate_block(sbi, old_blk);
		return 0;
	}

	if (map.flags & KFS_EXT_UNWRITTEN) {
		memset(buf, 0, KFS_BLOCK_SIZE);
	} else if (!is_dir && folio && folio_test_uptodate(folio) &&
		   !folio_test_dirty(folio)) {
		/*
		 * Only copy from a CLEAN uptodate folio; if the folio is dirty,
		 * its page-cache bytes are newer than KFS_BLK_CSUM on disk, so
		 * relocate the committed on-disk bytes from old_blk and let
		 * writeback CoW-commit the dirty folio + new CRC32C normally.
		 */
		size_t foff = (size_t)(logical_blk - kfs_folio_index(folio)) <<
			      KFS_BLOCK_SHIFT;

		if (foff + KFS_BLOCK_SIZE <= folio_size(folio)) {
			memcpy_from_folio(buf, folio, foff, KFS_BLOCK_SIZE);
		} else {
			ret = kfs_read_data_blk(sbi, old_blk, buf);
			if (ret)
				goto out_cp;
		}
	} else {
		ret = kfs_read_data_blk(sbi, old_blk, buf);
		if (ret)
			goto out_cp;

		if (is_dir &&
		    !kfs_meta_verify(sbi->csum_seed, buf, KFS_BLK_DIR, old_blk)) {
			kfs_handle_error(sbi,
					 "GC detected corrupt dir blk ino %llu lbn %llu pbn %llu",
					 ino, logical_blk, old_blk);
			ret = -EUCLEAN;
			goto out_cp;
		}
	}

	ret = kfs_alloc_data_block(sbi, inode, logical_blk,
				   CURSEG_COLD_DATA, &new_blk);
	if (ret)
		goto out_cp;

	if (is_dir) {
		/* Directory blocks embed self blk_addr in kfs_meta_hdr. */
		struct kfs_meta_hdr *hdr = buf;

		hdr->blk_addr = cpu_to_le64(new_blk);
		hdr->cp_ver = cpu_to_le64(READ_ONCE(sbi->cp_ver));
		hdr->flags |= cpu_to_le16(KFS_META_COLD_HINT);
		kfs_meta_set_csum(sbi->csum_seed, buf);
	}

	ret = kfs_write_data_blk(sbi, new_blk, buf, REQ_OP_WRITE);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		goto out_cp;
	}

	/*
	 * Atomically swap old_blk -> new_blk under ki->ext_rwsem (Rank 7) and
	 * bump ki->ext_seq so any concurrent iomap holder revalidates.
	 */
	ret = kfs_ext_relocate_block(inode, logical_blk, old_blk, new_blk);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		if (ret == -ENOENT || ret == -ESTALE)
			ret = 0;
		goto out_cp;
	}

	kfs_mark_inode_dirty_meta(inode);
	kfs_invalidate_block(sbi, old_blk);
	*migrated = true;

out_cp:
	up_read(&sbi->cp_rwsem);
	if (folio) {
		folio_unlock(folio);
		folio_put(folio);
	}
	iput(inode);
	return ret;
}

/*
 * Clean one sealed segment under sbi->gc_mutex (Rank 3).
 * Sets KFS_SEG_GC_LOCKED to keep IPU out while reading verified Region 4 SSA
 * and migrating every live block; an emptied segment transitions to PREFREE.
 */
static int kfs_gc_clean_segment(struct kfs_sb_info *sbi, u64 segno,
				struct kfs_ssa_entry *ssa, void *buf,
				u64 *migrated_out, bool *reclaimed_out)
{
	u8 valid_bmap[KFS_SIT_BITMAP_BYTES];
	struct kfs_seg_entry *se;
	u16 off;
	int ret = 0;

	lockdep_assert_held(&sbi->gc_mutex);

	*reclaimed_out = false;

	down_write(&sbi->sit_rwsem);
	se = &sbi->sit_entries[segno];
	if (se->state != KFS_SEG_SEALED || (se->flags & KFS_SEG_GC_LOCKED)) {
		up_write(&sbi->sit_rwsem);
		return 0;
	}

	if (se->valid_blocks == 0) {
		se->state = KFS_SEG_PREFREE;
		set_bit(segno, sbi->dirty_sit_segmap);
		spin_lock(&sbi->free_seg_lock);
		if (!test_and_set_bit(segno, sbi->free_info.prefree_segmap))
			sbi->free_info.prefree_segments++;
		sbi->free_info.prefree_cp_ver[segno] = READ_ONCE(sbi->cp_ver);
		spin_unlock(&sbi->free_seg_lock);
		up_write(&sbi->sit_rwsem);
		*reclaimed_out = true;
		return 0;
	}

	se->flags |= KFS_SEG_GC_LOCKED;
	memcpy(valid_bmap, se->valid_bitmap, KFS_SIT_BITMAP_BYTES);
	up_write(&sbi->sit_rwsem);

	ret = kfs_read_sealed_ssa(sbi, segno, ssa);
	if (ret)
		goto out_unlock_seg;

	for (off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
		u64 old_blk, nid, ofs_flags, logical_blk;
		bool migrated = false;
		u8 ssa_type;
		int mret;

		if (kfs_is_shutdown(sbi)) {
			ret = -EIO;
			break;
		}
		if (!kfs_sit_bit_is_set(valid_bmap, off))
			continue;

		cond_resched();

		old_blk = kfs_seg_to_blkaddr(sbi, segno) + off;
		nid = le64_to_cpu(ssa[off].nid);
		ofs_flags = le64_to_cpu(ssa[off].ofs_and_flags);
		logical_blk = kfs_ssa_ofs(ofs_flags);
		ssa_type = kfs_ssa_type(ofs_flags);

		if (ssa_type == KFS_SSA_TYPE_NODE) {
			mret = kfs_gc_move_node_block(sbi, nid, old_blk,
						      buf, &migrated);
		} else if (ssa_type == KFS_SSA_TYPE_DATA ||
			   ssa_type == KFS_SSA_TYPE_DIR) {
			mret = kfs_gc_move_data_block(sbi, nid, logical_blk,
						      old_blk,
						      ssa_type == KFS_SSA_TYPE_DIR,
						      buf, &migrated);
		} else {
			kfs_handle_error(sbi,
					 "invalid SSA type %u at seg %llu off %u",
					 ssa_type, segno, off);
			ret = -EUCLEAN;
			break;
		}

		if (migrated)
			(*migrated_out)++;

		if (mret == -EAGAIN)
			continue;
		if (mret) {
			ret = mret;
			break;
		}
	}

out_unlock_seg:
	down_write(&sbi->sit_rwsem);
	se = &sbi->sit_entries[segno];
	se->flags &= ~KFS_SEG_GC_LOCKED;
	if (se->valid_blocks == 0 && se->state == KFS_SEG_SEALED) {
		se->state = KFS_SEG_PREFREE;
		set_bit(segno, sbi->dirty_sit_segmap);
		spin_lock(&sbi->free_seg_lock);
		if (!test_and_set_bit(segno, sbi->free_info.prefree_segmap))
			sbi->free_info.prefree_segments++;
		sbi->free_info.prefree_cp_ver[segno] = READ_ONCE(sbi->cp_ver);
		spin_unlock(&sbi->free_seg_lock);
	}
	if (se->state == KFS_SEG_PREFREE)
		*reclaimed_out = true;
	up_write(&sbi->sit_rwsem);

	return ret;
}

static int kfs_gc_run_pass(struct kfs_sb_info *sbi, bool urgent,
			   u32 max_segs, u64 *migrated_out, u64 *reclaimed_out)
{
	struct kfs_ssa_entry *ssa;
	void *buf;
	u32 sps = max_t(u32, sbi->segs_per_sec, 1);
	u32 cleaned = 0;
	int ret = 0;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (sb_rdonly(sbi->sb))
		return -EROFS;

	ssa = kvmalloc_array(KFS_SSA_ENTRIES_PER_SEG, sizeof(*ssa), GFP_NOFS);
	buf = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!ssa || !buf) {
		kvfree(ssa);
		kfree(buf);
		return -ENOMEM;
	}

	mutex_lock(&sbi->gc_mutex);

	while (cleaned < max_segs && !kfs_is_shutdown(sbi)) {
		u64 sec_start;
		u32 j;

		ret = kfs_select_gc_victim(sbi, urgent, &sec_start);
		if (ret == -ENOENT) {
			ret = 0;
			break;
		}
		if (ret)
			break;

		for (j = 0; j < sps && cleaned < max_segs; j++) {
			bool reclaimed = false;

			ret = kfs_gc_clean_segment(sbi, sec_start + j, ssa, buf,
						   migrated_out, &reclaimed);
			if (reclaimed)
				(*reclaimed_out)++;
			cleaned++;
			if (ret)
				break;
		}
		if (ret)
			break;
	}

	mutex_unlock(&sbi->gc_mutex);

	kvfree(ssa);
	kfree(buf);
	return ret;
}

static int kfs_gc_commit_prefree(struct kfs_sb_info *sbi)
{
	int ret;

	if (!kfs_get_prefree_segments(sbi))
		return 0;

	/*
	 * Commit Checkpoint N+1 so newly PREFREE segments cross the crash
	 * barrier and promote to FREE. Called outside gc_mutex to avoid
	 * holding Rank 3 across full data drain and disk flushes.
	 */
	ret = kfs_write_checkpoint(sbi, false);
	if (!ret && test_bit(KFS_SBI_ZONED, &sbi->sb_flags) && sbi->discard_wq)
		flush_delayed_work(&sbi->discard_work);

	return ret;
}

int kfs_gc_foreground(struct kfs_sb_info *sbi, u32 target_segs)
{
	u64 migrated = 0, reclaimed = 0;
	int ret;

	if (!target_segs)
		target_segs = 1;

	/*
	 * If PREFREE segments are already waiting for CP N+1, committing a
	 * checkpoint promotes them immediately without moving extra blocks.
	 */
	if (kfs_get_prefree_segments(sbi) >= target_segs) {
		ret = kfs_gc_commit_prefree(sbi);
		if (!ret && kfs_get_free_segments(sbi) > sbi->reserved_segs_op)
			return 0;
	}

	ret = kfs_gc_run_pass(sbi, true, target_segs, &migrated, &reclaimed);
	if (ret)
		return ret;

	if (reclaimed > 0 || kfs_get_prefree_segments(sbi) > 0)
		ret = kfs_gc_commit_prefree(sbi);

	return ret;
}

int kfs_gc_run_ioctl(struct kfs_sb_info *sbi, struct kfs_gc_args *args)
{
	bool urgent;
	u32 nr_segs;
	int ret;

	if (args->flags & ~KFS_GC_F_URGENT)
		return -EINVAL;
	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (sb_rdonly(sbi->sb))
		return -EROFS;

	urgent = (args->flags & KFS_GC_F_URGENT) != 0;
	nr_segs = args->nr_segments ?
		  min_t(u32, args->nr_segments, (u32)sbi->segment_count_main) : 1;

	args->migrated_blocks = 0;
	args->reclaimed_segs = 0;

	ret = kfs_gc_run_pass(sbi, urgent, nr_segs,
			      &args->migrated_blocks, &args->reclaimed_segs);
	if (ret)
		return ret;

	if (args->reclaimed_segs > 0 ||
	    (urgent && kfs_get_prefree_segments(sbi) > 0))
		ret = kfs_gc_commit_prefree(sbi);

	return ret;
}

static bool kfs_gc_urgent_needed(struct kfs_sb_info *sbi)
{
	u64 min_free = max_t(u64, (u64)sbi->reserved_segs_op + 2ULL,
			     div64_u64(sbi->segment_count_main *
				       (u64)sbi->gc_min_free_pct, 100ULL));

	return kfs_get_free_segments(sbi) <= min_free;
}

static int kfs_gc_thread_fn(void *data)
{
	struct kfs_sb_info *sbi = data;

	set_freezable();

	while (!kthread_should_stop()) {
		unsigned long timeout;
		u64 migrated = 0, reclaimed = 0;
		bool urgent;

		urgent = kfs_gc_urgent_needed(sbi);
		timeout = msecs_to_jiffies(urgent ? KFS_GC_URGENT_SLEEP_MS :
						    KFS_GC_IDLE_SLEEP_MS);

		wait_event_interruptible_timeout(sbi->gc_wait,
						 kthread_should_stop() ||
						 kfs_gc_urgent_needed(sbi),
						 timeout);
		try_to_freeze();

		if (kthread_should_stop())
			break;
		if (kfs_is_shutdown(sbi) || sb_rdonly(sbi->sb))
			continue;

		urgent = kfs_gc_urgent_needed(sbi);
		if (urgent) {
			kfs_gc_run_pass(sbi, true, KFS_GC_URGENT_BATCH_SEGS,
					&migrated, &reclaimed);
			if (reclaimed > 0 || kfs_get_prefree_segments(sbi) > 0)
				kfs_gc_commit_prefree(sbi);
		} else if (kfs_get_free_segments(sbi) * 100ULL <
			   sbi->segment_count_main * KFS_GC_BG_TRIGGER_PCT) {
			kfs_gc_run_pass(sbi, false, 1, &migrated, &reclaimed);
			if (kfs_get_prefree_segments(sbi) >= KFS_GC_PREFREE_CP_BATCH)
				kfs_gc_commit_prefree(sbi);
		}
	}

	return 0;
}

int kfs_gc_start(struct kfs_sb_info *sbi)
{
	struct task_struct *t;

	if (sbi->gc_thread)
		return 0;
	if (!test_bit(KFS_SBI_BG_GC, &sbi->sb_flags) || sb_rdonly(sbi->sb))
		return 0;

	t = kthread_run(kfs_gc_thread_fn, sbi, "kfs_gc-%s", sbi->sb->s_id);
	if (IS_ERR(t))
		return PTR_ERR(t);

	sbi->gc_thread = t;
	return 0;
}

void kfs_gc_stop(struct kfs_sb_info *sbi)
{
	struct task_struct *t = sbi->gc_thread;

	if (!t)
		return;

	sbi->gc_thread = NULL;
	wake_up_all(&sbi->gc_wait);
	kthread_stop(t);
}

/*
 * Online scrub (KFS_IOC_SCRUB_START):
 * Walks active-slot SIT and NIT blocks, Region 4 sealed SSA (plus active
 * curseg SSA), live Main Area metadata blocks, and KFS_BLK_CSUM-protected
 * file data blocks, counting blocks_checked / errors_found / first_bad_blk.
 */
static inline void kfs_scrub_note_err(struct kfs_scrub_args *args, u64 bad_blk)
{
	args->errors_found++;
	if (!args->first_bad_blk)
		args->first_bad_blk = bad_blk;
}

static bool kfs_scrub_snapshot_active_ssa(struct kfs_sb_info *sbi, u64 segno,
					  struct kfs_ssa_entry *ssa_out)
{
	unsigned int h;

	for (h = 0; h < KFS_MAX_CURSEGS; h++) {
		struct kfs_curseg *cs = &sbi->cursegs[h];
		bool matched = false;

		mutex_lock(&cs->alloc_mutex);
		if (cs->segno == segno) {
			memcpy(ssa_out, cs->ssa, sizeof(cs->ssa));
			matched = true;
		}
		mutex_unlock(&cs->alloc_mutex);

		if (matched)
			return true;
	}
	return false;
}

static int kfs_scrub_sit_and_nit(struct kfs_sb_info *sbi,
				 struct kfs_scrub_args *args,
				 u64 start_seg, u64 end_seg, void *buf)
{
	u32 first_sit, last_sit, idx;

	if (start_seg < end_seg) {
		first_sit = (u32)div64_u64(start_seg, KFS_SIT_ENTRIES_PER_BLOCK);
		last_sit = (u32)div64_u64(end_seg - 1, KFS_SIT_ENTRIES_PER_BLOCK);

		for (idx = first_sit; idx <= last_sit; idx++) {
			int slot;
			u64 blkaddr;
			int ret;

			if (fatal_signal_pending(current))
				return -EINTR;
			cond_resched();

			down_read(&sbi->cp_rwsem);
			slot = (sbi->sit_ver_bitmap &&
				(u64)idx < (u64)sbi->sit_ver_bitmap_bytes * 8ULL) ?
			       test_bit(idx, sbi->sit_ver_bitmap) : 0;
			blkaddr = kfs_sit_blkaddr(sbi, idx, slot);
			ret = kfs_read_meta_blk(sbi, blkaddr, buf);
			up_read(&sbi->cp_rwsem);

			args->blocks_checked++;
			if (ret || !kfs_meta_verify(sbi->csum_seed, buf,
						    KFS_BLK_SIT, blkaddr))
				kfs_scrub_note_err(args, blkaddr);
		}
	}

	/* Scrub full NIT when scanning from segment 0. */
	if (start_seg == 0) {
		u64 nr_nit = DIV_ROUND_UP_ULL(sbi->max_nid,
					      KFS_NIT_ENTRIES_PER_BLOCK);

		for (idx = 0; idx < nr_nit; idx++) {
			int slot;
			u64 blkaddr;
			int ret;

			if (fatal_signal_pending(current))
				return -EINTR;
			cond_resched();

			down_read(&sbi->cp_rwsem);
			slot = (sbi->nit_ver_bitmap &&
				(u64)idx < (u64)sbi->nit_ver_bitmap_bytes * 8ULL) ?
			       test_bit(idx, sbi->nit_ver_bitmap) : 0;
			blkaddr = kfs_nit_blkaddr(sbi, idx, slot);
			ret = kfs_read_meta_blk(sbi, blkaddr, buf);
			up_read(&sbi->cp_rwsem);

			args->blocks_checked++;
			if (ret || !kfs_meta_verify(sbi->csum_seed, buf,
						    KFS_BLK_NIT, blkaddr))
				kfs_scrub_note_err(args, blkaddr);
		}
	}

	return 0;
}

static void kfs_scrub_dir_block(struct kfs_sb_info *sbi,
				struct kfs_scrub_args *args,
				u64 dir_ino, u64 logical_blk, u64 phys_blk,
				void *buf)
{
	struct inode *inode;
	struct kfs_ext_map map;
	int ret;

	if (dir_ino < KFS_ROOT_INO || dir_ino >= sbi->max_nid)
		return;

	inode = kfs_iget(sbi->sb, dir_ino);
	if (IS_ERR(inode))
		return;

	if (!S_ISDIR(inode->i_mode)) {
		iput(inode);
		return;
	}

	down_read(&sbi->cp_rwsem);

	/*
	 * Cross-check against the directory's live extent tree before reading
	 * so an active-segment block allocated but not yet written/linked by
	 * dir.c never triggers a false-positive checksum error.
	 */
	ret = kfs_ext_lookup(inode, logical_blk, &map);
	if (ret || map.physical_blk == KFS_NULL_BLKADDR ||
	    logical_blk < map.logical_blk ||
	    logical_blk >= map.logical_blk + map.len ||
	    map.physical_blk + (logical_blk - map.logical_blk) != phys_blk)
		goto out_unlock;

	ret = kfs_read_data_blk(sbi, phys_blk, buf);
	args->blocks_checked++;
	if (ret || !kfs_meta_verify(sbi->csum_seed, buf, KFS_BLK_DIR, phys_blk))
		kfs_scrub_note_err(args, phys_blk);

out_unlock:
	up_read(&sbi->cp_rwsem);
	iput(inode);
}

static void kfs_scrub_data_block(struct kfs_sb_info *sbi,
				 struct kfs_scrub_args *args,
				 u64 ino, u64 logical_blk, u64 phys_blk,
				 void *buf)
{
	struct inode *inode;
	struct kfs_ext_map map;
	u32 expected_crc, got_crc;
	int ret;

	if (ino < KFS_ROOT_INO || ino >= sbi->max_nid)
		return;

	inode = kfs_iget(sbi->sb, ino);
	if (IS_ERR(inode))
		return;

	if (!S_ISREG(inode->i_mode) || !kfs_inode_has_data_csum(KFS_I(inode))) {
		iput(inode);
		return;
	}

	down_read(&sbi->cp_rwsem);

	ret = kfs_ext_lookup(inode, logical_blk, &map);
	if (ret || map.physical_blk == KFS_NULL_BLKADDR ||
	    (map.flags & KFS_EXT_UNWRITTEN) ||
	    !(map.flags & KFS_EXT_CSUM_VALID) ||
	    logical_blk < map.logical_blk ||
	    logical_blk >= map.logical_blk + map.len ||
	    map.physical_blk + (logical_blk - map.logical_blk) != phys_blk)
		goto out_unlock;

	ret = kfs_csum_lookup_block(inode, &map, logical_blk, &expected_crc);
	if (ret) {
		args->blocks_checked++;
		kfs_scrub_note_err(args, phys_blk);
		goto out_unlock;
	}

	ret = kfs_read_data_blk(sbi, phys_blk, buf);
	args->blocks_checked++;
	if (ret) {
		kfs_scrub_note_err(args, phys_blk);
		goto out_unlock;
	}

	got_crc = kfs_data_csum(sbi->csum_seed, buf);
	if (got_crc != expected_crc)
		kfs_scrub_note_err(args, phys_blk);

out_unlock:
	up_read(&sbi->cp_rwsem);
	iput(inode);
}

int kfs_scrub_volume(struct kfs_sb_info *sbi, struct kfs_scrub_args *args)
{
	struct kfs_ssa_entry *ssa;
	void *buf;
	u64 start_seg, end_seg, segno;
	bool check_data;
	int ret;

	if (args->flags & ~(KFS_SCRUB_F_DATA | KFS_SCRUB_F_META_ONLY))
		return -EINVAL;
	if (kfs_is_shutdown(sbi))
		return -EIO;

	start_seg = args->start_seg;
	end_seg = args->end_seg ? min(args->end_seg, sbi->segment_count_main) :
				  sbi->segment_count_main;
	if (start_seg > end_seg)
		return -EINVAL;

	check_data = !(args->flags & KFS_SCRUB_F_META_ONLY) &&
		     ((args->flags & KFS_SCRUB_F_DATA) ||
		      test_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags));

	args->blocks_checked = 0;
	args->errors_found = 0;
	args->first_bad_blk = 0;

	ssa = kvmalloc_array(KFS_SSA_ENTRIES_PER_SEG, sizeof(*ssa), GFP_KERNEL);
	buf = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!ssa || !buf) {
		kvfree(ssa);
		kfree(buf);
		return -ENOMEM;
	}

	ret = kfs_scrub_sit_and_nit(sbi, args, start_seg, end_seg, buf);
	if (ret)
		goto out;

	for (segno = start_seg; segno < end_seg; segno++) {
		u8 valid_bmap[KFS_SIT_BITMAP_BYTES];
		u8 state;
		u16 off;

		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		if (kfs_is_shutdown(sbi)) {
			ret = -EIO;
			break;
		}
		cond_resched();

		down_read(&sbi->sit_rwsem);
		state = sbi->sit_entries[segno].state;
		memcpy(valid_bmap, sbi->sit_entries[segno].valid_bitmap,
		       KFS_SIT_BITMAP_BYTES);
		up_read(&sbi->sit_rwsem);

		if (state == KFS_SEG_FREE || state == KFS_SEG_PREFREE)
			continue;

		if (state == KFS_SEG_SEALED) {
			ret = kfs_read_sealed_ssa(sbi, segno, ssa);
			args->blocks_checked += KFS_SSA_BLOCKS_PER_SEG;
			if (ret) {
				kfs_scrub_note_err(args,
						   sbi->ssa_blkaddr +
						   segno * KFS_SSA_BLOCKS_PER_SEG);
				ret = 0;
				continue;
			}
		} else if (state == KFS_SEG_ACTIVE) {
			if (!kfs_scrub_snapshot_active_ssa(sbi, segno, ssa))
				continue;
		} else {
			continue;
		}

		for (off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
			u64 phys_blk, nid, ofs_flags, logical_blk;
			u8 ssa_type;

			if (!kfs_sit_bit_is_set(valid_bmap, off))
				continue;
			if (fatal_signal_pending(current)) {
				ret = -EINTR;
				goto out;
			}

			phys_blk = kfs_seg_to_blkaddr(sbi, segno) + off;
			nid = le64_to_cpu(ssa[off].nid);
			ofs_flags = le64_to_cpu(ssa[off].ofs_and_flags);
			logical_blk = kfs_ssa_ofs(ofs_flags);
			ssa_type = kfs_ssa_type(ofs_flags);

			if (ssa_type == KFS_SSA_TYPE_NODE) {
				struct kfs_nit_cache_entry nce;
				int nret;

				down_read(&sbi->cp_rwsem);
				nret = kfs_nit_lookup(sbi, nid, &nce);
				if (!nret && !nce.prefree &&
				    nce.blk_addr == phys_blk) {
					int rret = kfs_read_data_blk(sbi,
								     phys_blk,
								     buf);

					args->blocks_checked++;
					if (rret ||
					    !kfs_meta_verify(sbi->csum_seed,
							     buf, 0, phys_blk))
						kfs_scrub_note_err(args,
								   phys_blk);
				}
				up_read(&sbi->cp_rwsem);
			} else if (ssa_type == KFS_SSA_TYPE_DIR) {
				kfs_scrub_dir_block(sbi, args, nid,
						    logical_blk, phys_blk, buf);
			} else if (ssa_type == KFS_SSA_TYPE_DATA && check_data) {
				kfs_scrub_data_block(sbi, args, nid,
						     logical_blk, phys_blk, buf);
			}
		}
	}

out:
	kvfree(ssa);
	kfree(buf);
	return ret;
}
