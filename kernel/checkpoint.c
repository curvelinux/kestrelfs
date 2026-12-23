// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS dual-pack Checkpoint engine, dual-slot shadow NIT/SIT persistence,
 * active-curseg SSA snapshotting, and orphan inode registry.
 */

#include <linux/bitmap.h>
#include <linux/highmem.h>
#include <linux/math64.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>

#include "kfs.h"

static bool kfs_curseg_is_active(const struct kfs_sb_info *sbi,
				 enum kfs_curseg_type type)
{
	switch (sbi->active_heads) {
	case 6:
		return type < KFS_MAX_CURSEGS;
	case 4:
		return type == CURSEG_HOT_DATA || type == CURSEG_WARM_DATA ||
		       type == CURSEG_HOT_NODE || type == CURSEG_WARM_NODE;
	case 2:
		return type == CURSEG_HOT_DATA || type == CURSEG_HOT_NODE;
	default:
		return false;
	}
}

static u64 kfs_cp_pack_blkaddr(const struct kfs_sb_info *sbi, int pack_idx)
{
	u64 half_blks = (u64)(sbi->segment_count_cp / 2) <<
			KFS_BLOCKS_PER_SEG_SHIFT;

	return sbi->cp_blkaddr + ((pack_idx & 1) ? half_blks : 0ULL);
}

static u32 kfs_cp_max_pack_blocks(const struct kfs_sb_info *sbi)
{
	return (sbi->segment_count_cp / 2) * KFS_BLOCKS_PER_SEG;
}

u64 kfs_sit_blkaddr(const struct kfs_sb_info *sbi, u32 sit_blk_idx, int slot)
{
	return sbi->sit_blkaddr +
	       (slot ? (u64)sbi->sit_blocks_per_slot : 0ULL) + sit_blk_idx;
}

u64 kfs_nit_blkaddr(const struct kfs_sb_info *sbi, u32 nit_blk_idx, int slot)
{
	return sbi->nit_blkaddr +
	       (slot ? (u64)sbi->nit_blocks_per_slot : 0ULL) + nit_blk_idx;
}

/*
 * Explicit byte-order conversion between on-disk little-endian bitmaps and
 * kernel unsigned-long bitmaps so test_bit()/set_bit() are endian-safe.
 */
static void kfs_bitmap_from_disk(unsigned long *dst, const u8 *src,
				 u32 byte_offset, u32 nbytes)
{
	u32 i;

	for (i = 0; i < nbytes; i++) {
		u8 b = src[i];
		u32 bit_base = (byte_offset + i) * 8U;
		u32 j;

		for (j = 0; j < 8U; j++) {
			if (b & (1U << j))
				__set_bit(bit_base + j, dst);
			else
				__clear_bit(bit_base + j, dst);
		}
	}
}

static void kfs_bitmap_to_disk(u8 *dst, const unsigned long *src,
			       u32 byte_offset, u32 nbytes)
{
	u32 i;

	for (i = 0; i < nbytes; i++) {
		u8 b = 0;
		u32 bit_base = (byte_offset + i) * 8U;
		u32 j;

		for (j = 0; j < 8U; j++) {
			if (test_bit(bit_base + j, src))
				b |= (1U << j);
		}
		dst[i] = b;
	}
}

/* Validate a single CP pack (0 or 1) including cumulative pack_csum. */
static bool kfs_validate_cp_pack(struct kfs_sb_info *sbi, int pack_idx,
				 struct kfs_checkpoint *hdr_out,
				 struct kfs_cp_ftr *ftr_out)
{
	u64 base = kfs_cp_pack_blkaddr(sbi, pack_idx);
	u32 max_blks = kfs_cp_max_pack_blocks(sbi);
	struct kfs_checkpoint *hdr;
	struct kfs_cp_ftr *ftr;
	void *blk = NULL;
	struct xxh64_state pack_st;
	u64 cp_ver;
	u32 pack_blks, ssa_blks, bmap_blks, orphan_blks, i;
	bool valid = false;

	hdr = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	ftr = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	blk = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!hdr || !ftr || !blk)
		goto out;

	if (kfs_read_meta_blk(sbi, base, hdr))
		goto out;
	if (!kfs_meta_verify(sbi->csum_seed, hdr, KFS_BLK_CP_HDR, base))
		goto out;

	cp_ver = le64_to_cpu(hdr->hdr.cp_ver);
	pack_blks = le32_to_cpu(hdr->pack_blocks);
	ssa_blks = le32_to_cpu(hdr->active_ssa_blocks);
	orphan_blks = le32_to_cpu(hdr->orphan_blocks);

	if (pack_blks < 2 || pack_blks > max_blks)
		goto out;
	if (ssa_blks > KFS_MAX_CURSEGS * KFS_SSA_BLOCKS_PER_SEG ||
	    (ssa_blks & 1))
		goto out;
	if (1U + ssa_blks + orphan_blks >= pack_blks)
		goto out;

	if (kfs_read_meta_blk(sbi, base + pack_blks - 1, ftr))
		goto out;
	if (!kfs_meta_verify(sbi->csum_seed, ftr, KFS_BLK_CP_FTR,
			     base + pack_blks - 1))
		goto out;

	if (le64_to_cpu(ftr->hdr.cp_ver) != cp_ver ||
	    le64_to_cpu(ftr->cp_ver) != cp_ver ||
	    le32_to_cpu(ftr->pack_blocks) != pack_blks ||
	    le32_to_cpu(ftr->ckpt_flags) != le32_to_cpu(hdr->ckpt_flags) ||
	    le32_to_cpu(ftr->orphan_blocks) != orphan_blks)
		goto out;

	bmap_blks = le32_to_cpu(ftr->bitmap_blocks);
	if (1U + ssa_blks + bmap_blks + orphan_blks + 1U != pack_blks)
		goto out;

	kfs_pack_csum_init(&pack_st, sbi->csum_seed);
	kfs_pack_csum_update(&pack_st, hdr);

	for (i = 1; i < pack_blks - 1; i++) {
		u64 addr = base + i;

		if (kfs_read_meta_blk(sbi, addr, blk))
			goto out;

		if (i >= 1U + ssa_blks && i < 1U + ssa_blks + bmap_blks) {
			const struct kfs_meta_hdr *mh = blk;

			if (!kfs_meta_verify(sbi->csum_seed, blk,
					     KFS_BLK_CP_BITMAP, addr) ||
			    le64_to_cpu(mh->cp_ver) != cp_ver)
				goto out;
		} else if (i >= 1U + ssa_blks + bmap_blks) {
			const struct kfs_meta_hdr *mh = blk;

			if (!kfs_meta_verify(sbi->csum_seed, blk,
					     KFS_BLK_CP_ORPHAN, addr) ||
			    le64_to_cpu(mh->cp_ver) != cp_ver)
				goto out;
		}

		kfs_pack_csum_update(&pack_st, blk);
	}

	if (kfs_pack_csum_final(&pack_st) != le64_to_cpu(ftr->pack_csum))
		goto out;

	memcpy(hdr_out, hdr, sizeof(*hdr_out));
	memcpy(ftr_out, ftr, sizeof(*ftr_out));
	valid = true;

out:
	kfree(blk);
	kfree(ftr);
	kfree(hdr);
	return valid;
}

int kfs_load_checkpoint(struct kfs_sb_info *sbi)
{
	struct kfs_checkpoint *cp0, *cp1, *chosen;
	struct kfs_cp_ftr *ftr0, *ftr1, *chosen_ftr;
	bool valid0, valid1;
	int win_pack;
	u64 base;
	u32 sit_bytes, nit_bytes, min_sit_bytes, min_nit_bytes;
	u32 max_sit_bytes, max_nit_bytes, ssa_blks, bmap_blks;
	u32 sit_need_blks, nit_need_blks;
	u32 i, head_idx;
	void *blk = NULL;
	int err = -EINVAL;

	cp0 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	cp1 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	ftr0 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	ftr1 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	blk = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!cp0 || !cp1 || !ftr0 || !ftr1 || !blk) {
		err = -ENOMEM;
		goto out_free;
	}

	valid0 = kfs_validate_cp_pack(sbi, 0, cp0, ftr0);
	valid1 = kfs_validate_cp_pack(sbi, 1, cp1, ftr1);

	if (!valid0 && !valid1) {
		pr_err("kestrel (%s): neither CP0 nor CP1 pack is valid\n",
		       sbi->sb->s_id);
		err = -EINVAL;
		goto out_free;
	}

	if (valid0 && valid1) {
		if (le64_to_cpu(cp1->hdr.cp_ver) >
		    le64_to_cpu(cp0->hdr.cp_ver))
			win_pack = 1;
		else
			win_pack = 0;
	} else {
		win_pack = valid0 ? 0 : 1;
	}

	chosen = win_pack ? cp1 : cp0;
	chosen_ftr = win_pack ? ftr1 : ftr0;
	base = kfs_cp_pack_blkaddr(sbi, win_pack);

	sit_need_blks = (u32)DIV_ROUND_UP_ULL(sbi->segment_count_main,
					      KFS_SIT_ENTRIES_PER_BLOCK);
	nit_need_blks = (u32)DIV_ROUND_UP_ULL(sbi->max_nid,
					      KFS_NIT_ENTRIES_PER_BLOCK);
	min_sit_bytes = DIV_ROUND_UP(sit_need_blks, 8U);
	min_nit_bytes = DIV_ROUND_UP(nit_need_blks, 8U);
	max_sit_bytes = DIV_ROUND_UP(sbi->sit_blocks_per_slot, 8U);
	max_nit_bytes = DIV_ROUND_UP(sbi->nit_blocks_per_slot, 8U);

	sit_bytes = le32_to_cpu(chosen->sit_ver_bitmap_bytes);
	nit_bytes = le32_to_cpu(chosen->nit_ver_bitmap_bytes);
	if (sit_bytes < min_sit_bytes || sit_bytes > max_sit_bytes ||
	    nit_bytes < min_nit_bytes || nit_bytes > max_nit_bytes) {
		pr_err("kestrel (%s): invalid CP version bitmap sizes (sit=%u nit=%u)\n",
		       sbi->sb->s_id, sit_bytes, nit_bytes);
		err = -EINVAL;
		goto out_free;
	}

	bmap_blks = le32_to_cpu(chosen_ftr->bitmap_blocks);
	if (bmap_blks == 0 &&
	    (u64)sit_bytes + nit_bytes > KFS_CP_INLINE_BITMAP_BYTES) {
		err = -EINVAL;
		goto out_free;
	}

	sbi->sit_ver_bitmap = kcalloc(BITS_TO_LONGS(sit_bytes * 8U),
				      sizeof(unsigned long), GFP_KERNEL);
	sbi->nit_ver_bitmap = kcalloc(BITS_TO_LONGS(nit_bytes * 8U),
				      sizeof(unsigned long), GFP_KERNEL);
	if (!sbi->sit_ver_bitmap || !sbi->nit_ver_bitmap) {
		err = -ENOMEM;
		goto out_free;
	}

	sbi->sit_ver_bitmap_bytes = sit_bytes;
	sbi->nit_ver_bitmap_bytes = nit_bytes;

	ssa_blks = le32_to_cpu(chosen->active_ssa_blocks);

	if (bmap_blks == 0) {
		kfs_bitmap_from_disk(sbi->sit_ver_bitmap,
				     chosen->inline_bitmaps, 0, sit_bytes);
		kfs_bitmap_from_disk(sbi->nit_ver_bitmap,
				     chosen->inline_bitmaps + sit_bytes,
				     0, nit_bytes);
	} else {
		for (i = 0; i < bmap_blks; i++) {
			struct kfs_cp_bitmap *cb = blk;
			u32 btype, boff, vbytes;

			err = kfs_read_meta_blk(sbi, base + 1U + ssa_blks + i,
						cb);
			if (err)
				goto out_free;

			btype = le32_to_cpu(cb->bitmap_type);
			boff = le32_to_cpu(cb->byte_offset);
			vbytes = le32_to_cpu(cb->valid_bytes);
			if (vbytes > KFS_CP_BITMAP_DATA_BYTES) {
				err = -EINVAL;
				goto out_free;
			}

			if (btype == KFS_CP_BITMAP_SIT) {
				if ((u64)boff + vbytes > sit_bytes) {
					err = -EINVAL;
					goto out_free;
				}
				kfs_bitmap_from_disk(sbi->sit_ver_bitmap,
						     cb->data, boff, vbytes);
			} else if (btype == KFS_CP_BITMAP_NIT) {
				if ((u64)boff + vbytes > nit_bytes) {
					err = -EINVAL;
					goto out_free;
				}
				kfs_bitmap_from_disk(sbi->nit_ver_bitmap,
						     cb->data, boff, vbytes);
			} else {
				err = -EINVAL;
				goto out_free;
			}
		}
	}

	/*
	 * Restore active curseg metadata and raw SSA snapshots directly into
	 * sbi->cursegs[] so segment.c and recovery.c start from the exact
	 * committed active-head state.
	 */
	head_idx = 0;
	for (i = 0; i < KFS_MAX_CURSEGS; i++) {
		struct kfs_curseg *cs = &sbi->cursegs[i];
		const struct kfs_curseg_disk *d = &chosen->curseg[i];

		cs->segno = le64_to_cpu(d->segno);
		cs->next_blkoff = le16_to_cpu(d->next_blkoff);
		cs->flags = le16_to_cpu(d->flags);
		memset(cs->ssa, 0, sizeof(cs->ssa));

		if (!kfs_curseg_is_active(sbi, i))
			continue;

		if ((head_idx + 1U) * KFS_SSA_BLOCKS_PER_SEG <= ssa_blks) {
			u64 ssa_base = base + 1U +
				       head_idx * KFS_SSA_BLOCKS_PER_SEG;

			err = kfs_read_meta_blk(sbi, ssa_base, &cs->ssa[0]);
			if (err)
				goto out_free;
			err = kfs_read_meta_blk(sbi, ssa_base + 1,
						&cs->ssa[KFS_SSA_ENTRIES_PER_BLOCK]);
			if (err)
				goto out_free;
		}
		head_idx++;
	}

	memcpy(sbi->ckpt, chosen, sizeof(*sbi->ckpt));
	sbi->cp_ver = le64_to_cpu(chosen->hdr.cp_ver);
	sbi->cp_epoch = sbi->cp_ver;
	sbi->ckpt_flags = le32_to_cpu(chosen->ckpt_flags);
	sbi->last_cp_tx_id = le64_to_cpu(chosen->last_tx_id);
	atomic64_set(&sbi->next_tx_id, sbi->last_cp_tx_id);

	if (le64_to_cpu(chosen->user_block_count) > 0)
		sbi->user_block_count = le64_to_cpu(chosen->user_block_count);
	atomic64_set(&sbi->valid_block_count,
		     le64_to_cpu(chosen->valid_block_count));
	atomic64_set(&sbi->valid_node_count,
		     le64_to_cpu(chosen->valid_node_count));
	atomic64_set(&sbi->valid_inode_count,
		     le64_to_cpu(chosen->valid_inode_count));

	sbi->next_free_nid = max_t(u64, le64_to_cpu(chosen->next_free_nid_hint),
				   KFS_FIRST_FREE_NID);

	err = 0;

out_free:
	kfree(blk);
	kfree(ftr1);
	kfree(ftr0);
	kfree(cp1);
	kfree(cp0);
	return err;
}

/* Orphan inode tracking (Rank 11 leaf spinlock). */

int kfs_add_orphan(struct kfs_sb_info *sbi, struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 max_pack_blks = kfs_cp_max_pack_blocks(sbi);
	u32 overhead_blks;
	u32 bmap_blks = 0;
	u32 max_orphans;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	if ((u64)sbi->sit_ver_bitmap_bytes + sbi->nit_ver_bitmap_bytes >
	    KFS_CP_INLINE_BITMAP_BYTES) {
		bmap_blks = DIV_ROUND_UP(sbi->sit_ver_bitmap_bytes,
					 KFS_CP_BITMAP_DATA_BYTES) +
			    DIV_ROUND_UP(sbi->nit_ver_bitmap_bytes,
					 KFS_CP_BITMAP_DATA_BYTES);
	}

	overhead_blks = 2U + sbi->active_heads * KFS_SSA_BLOCKS_PER_SEG +
			bmap_blks;
	if (overhead_blks >= max_pack_blks)
		return -ENOSPC;
	max_orphans = (max_pack_blks - overhead_blks) * KFS_ORPHANS_PER_BLOCK;

	spin_lock(&sbi->orphan_lock);
	if (test_and_set_bit(KFS_FI_ORPHAN, &ki->state_flags)) {
		spin_unlock(&sbi->orphan_lock);
		return 0;
	}
	if (sbi->orphan_count >= max_orphans) {
		clear_bit(KFS_FI_ORPHAN, &ki->state_flags);
		spin_unlock(&sbi->orphan_lock);
		return -ENOSPC;
	}

	list_add_tail(&ki->orphan_list, &sbi->orphan_list);
	sbi->orphan_count++;
	spin_unlock(&sbi->orphan_lock);
	return 0;
}

void kfs_remove_orphan(struct kfs_sb_info *sbi, struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);

	spin_lock(&sbi->orphan_lock);
	if (test_and_clear_bit(KFS_FI_ORPHAN, &ki->state_flags)) {
		list_del_init(&ki->orphan_list);
		if (sbi->orphan_count > 0)
			sbi->orphan_count--;
	}
	spin_unlock(&sbi->orphan_lock);
}

/*
 * Phase 1 (unlocked): flush dirty file data folios (Rank 5) before acquiring
 * cp_rwsem (Rank 6), eliminating the folio_lock <-> cp_rwsem AB-BA deadlock.
 */
static int kfs_cp_phase1_flush_data(struct kfs_sb_info *sbi)
{
	u64 tag_epoch = READ_ONCE(sbi->cp_epoch) + 1;
	struct inode *batch[64];
	int ret = 0;

	for (;;) {
		struct kfs_inode_info *ki, *tmp;
		unsigned int n = 0, i;

		spin_lock(&sbi->dirty_inode_lock);
		list_for_each_entry_safe(ki, tmp, &sbi->dirty_inodes,
					 dirty_list) {
			struct inode *inode;

			if (ki->cp_epoch == tag_epoch)
				continue;

			inode = igrab(&ki->vfs_inode);
			if (!inode) {
				list_del_init(&ki->dirty_list);
				continue;
			}

			ki->cp_epoch = tag_epoch;
			batch[n++] = inode;
			if (n == ARRAY_SIZE(batch))
				break;
		}
		spin_unlock(&sbi->dirty_inode_lock);

		if (n == 0)
			break;

		for (i = 0; i < n; i++) {
			if (S_ISREG(batch[i]->i_mode)) {
				int err = filemap_write_and_wait(
						batch[i]->i_mapping);
				if (err && !ret)
					ret = err;
			}
			iput(batch[i]);
		}
	}

	return ret;
}

/*
 * Phase 2 helper: flush dirty non-inode metadata folios (KFS_BLK_EXT_NODE,
 * KFS_BLK_CSUM, KFS_BLK_XATTR) cached in sbi->node_inode->i_mapping.
 * Caller holds down_write(&sbi->cp_rwsem) (Rank 6 > Rank 8 node_folio).
 */
static int kfs_cp_flush_node_folios(struct kfs_sb_info *sbi, u64 new_cp_ver)
{
	struct address_space *mapping = sbi->node_inode->i_mapping;
	struct folio_batch fbatch;
	pgoff_t index = 0;
	int ret = 0;

	folio_batch_init(&fbatch);

	while (filemap_get_folios_tag(mapping, &index, (pgoff_t)-1,
				      PAGECACHE_TAG_DIRTY, &fbatch)) {
		unsigned int i;

		for (i = 0; i < folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];
			struct kfs_nit_cache_entry ne;
			struct kfs_meta_hdr *hdr;
			enum kfs_curseg_type head;
			u64 nid, ino, old_blk, new_blk, next_blk;
			u16 blk_type;
			int err;

			folio_lock(folio);
			if (!folio_test_dirty(folio)) {
				folio_unlock(folio);
				continue;
			}

			nid = folio->index;
			hdr = kmap_local_folio(folio, 0);
			if (le32_to_cpu(hdr->magic) != KFS_MAGIC_META) {
				kunmap_local(hdr);
				folio_clear_dirty_for_io(folio);
				folio_unlock(folio);
				continue;
			}

			blk_type = le16_to_cpu(hdr->blk_type);
			/*
			 * KFS_BLK_INODE folios are packed and written by
			 * kfs_sync_inode_meta(); skip them here so VFS inode
			 * header updates are never clobbered.
			 */
			if (blk_type == KFS_BLK_INODE) {
				kunmap_local(hdr);
				folio_unlock(folio);
				continue;
			}

			err = kfs_nit_lookup(sbi, nid, &ne);
			if (err) {
				kunmap_local(hdr);
				folio_unlock(folio);
				ret = err;
				goto out_release;
			}

			/*
			 * Skip stale folios for freed or prefree NIDs so a
			 * checkpoint never resurrects a released metadata node.
			 */
			if (ne.prefree || (ne.flags & KFS_NIT_FLAG_PREFREE) ||
			    ne.ino == 0) {
				kunmap_local(hdr);
				folio_clear_dirty_for_io(folio);
				folio_unlock(folio);
				continue;
			}

			ino = ne.ino;
			old_blk = ne.blk_addr;
			head = kfs_select_node_head(sbi, blk_type, false);

			err = kfs_alloc_node_block(sbi, nid, ino, head,
						   &new_blk, &next_blk);
			if (err) {
				kunmap_local(hdr);
				folio_unlock(folio);
				ret = err;
				goto out_release;
			}

			hdr->cp_ver = cpu_to_le64(new_cp_ver);
			hdr->blk_addr = cpu_to_le64(new_blk);
			hdr->next_blkaddr = cpu_to_le64(next_blk);
			hdr->flags = cpu_to_le16(KFS_META_SEALED_CP);
			hdr->tx_id = 0;
			hdr->tx_seq = 0;
			hdr->tx_total = 0;
			kfs_meta_set_csum(sbi->csum_seed, hdr);

			err = kfs_write_data_blk(sbi, new_blk, hdr,
						 REQ_OP_WRITE | REQ_SYNC);
			kunmap_local(hdr);
			if (err) {
				kfs_invalidate_block(sbi, new_blk);
				folio_unlock(folio);
				ret = err;
				goto out_release;
			}

			err = kfs_nit_update(sbi, nid, ino, new_blk, ne.gen,
					     ne.flags & ~KFS_NIT_FLAG_PREFREE);
			if (err) {
				kfs_invalidate_block(sbi, new_blk);
				folio_unlock(folio);
				ret = err;
				goto out_release;
			}

			if (old_blk != KFS_NULL_BLKADDR && old_blk != new_blk)
				kfs_invalidate_block(sbi, old_blk);

			folio_clear_dirty_for_io(folio);
			folio_unlock(folio);
		}

		folio_batch_release(&fbatch);
	}

	return 0;

out_release:
	folio_batch_release(&fbatch);
	return ret;
}

/*
 * Flush dirty NIT blocks to inactive shadow slots under nit_rwsem.
 * Writes are staged into new_nit_bmap; sbi->nit_ver_bitmap and entry->dirty
 * are updated only after CP_FTR commits durably.
 */
static int kfs_cp_flush_nit(struct kfs_sb_info *sbi, u64 new_cp_ver,
			    unsigned long *dirty_nit_blkmap,
			    unsigned long *new_nit_bmap, u32 nr_nit_blks)
{
	struct kfs_nit_block *blk;
	struct kfs_nit_cache_entry *ne;
	unsigned long index;
	u32 blk_idx;
	int err = 0;

	blk = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!blk)
		return -ENOMEM;

	down_read(&sbi->nit_rwsem);

	xa_for_each(&sbi->nit_xa, index, ne) {
		if (!ne->dirty)
			continue;
		blk_idx = (u32)div_u64(ne->nid, KFS_NIT_ENTRIES_PER_BLOCK);
		if (blk_idx < nr_nit_blks)
			__set_bit(blk_idx, dirty_nit_blkmap);
	}

	for_each_set_bit(blk_idx, dirty_nit_blkmap, nr_nit_blks) {
		int cur_slot = test_bit(blk_idx, sbi->nit_ver_bitmap) ? 1 : 0;
		int new_slot = cur_slot ^ 1;
		u64 src_blk = kfs_nit_blkaddr(sbi, blk_idx, cur_slot);
		u64 dst_blk = kfs_nit_blkaddr(sbi, blk_idx, new_slot);
		u64 first_nid = (u64)blk_idx * KFS_NIT_ENTRIES_PER_BLOCK;
		u64 last_nid = min_t(u64, first_nid + KFS_NIT_ENTRIES_PER_BLOCK,
				     sbi->max_nid);
		u64 nid;

		/* Read active slot first to preserve uncached NIT entries. */
		err = kfs_read_meta_blk(sbi, src_blk, blk);
		if (err)
			break;
		if (!kfs_meta_verify(sbi->csum_seed, blk, KFS_BLK_NIT,
				     src_blk)) {
			kfs_handle_error(sbi,
					 "corrupt active NIT block %u at %llu",
					 blk_idx, src_blk);
			err = -EIO;
			break;
		}

		for (nid = first_nid; nid < last_nid; nid++) {
			struct kfs_nit_entry *de;
			unsigned long xa_idx;

			err = kfs_nid_to_index(nid, &xa_idx);
			if (err)
				break;
			ne = xa_load(&sbi->nit_xa, xa_idx);
			if (!ne)
				continue;

			de = &blk->entries[nid - first_nid];
			de->ino = cpu_to_le64(ne->ino);
			de->blk_addr = cpu_to_le64(ne->blk_addr);
			de->gen = cpu_to_le32(ne->gen);
			de->flags = cpu_to_le32(ne->flags);
		}
		if (err)
			break;

		memset(&blk->hdr, 0, sizeof(blk->hdr));
		blk->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
		blk->hdr.blk_type = cpu_to_le16(KFS_BLK_NIT);
		blk->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
		blk->hdr.cp_ver = cpu_to_le64(new_cp_ver);
		blk->hdr.blk_addr = cpu_to_le64(dst_blk);
		blk->hdr.owner_nid = cpu_to_le64(blk_idx);
		kfs_meta_set_csum(sbi->csum_seed, blk);

		err = kfs_write_meta_blk(sbi, dst_blk, blk,
					 REQ_OP_WRITE | REQ_SYNC);
		if (err)
			break;

		if (new_slot)
			__set_bit(blk_idx, new_nit_bmap);
		else
			__clear_bit(blk_idx, new_nit_bmap);
	}

	up_read(&sbi->nit_rwsem);
	kfree(blk);
	return err;
}

/*
 * Flush dirty SIT blocks to inactive shadow slots under sit_rwsem.
 * All Main Area segments are resident in sbi->sit_entries, so each dirty SIT
 * block is rebuilt directly without a read-modify-write.
 */
static int kfs_cp_flush_sit(struct kfs_sb_info *sbi, u64 new_cp_ver,
			    unsigned long *dirty_sit_blkmap,
			    unsigned long *new_sit_bmap, u32 nr_sit_blks)
{
	struct kfs_sit_block *blk;
	u64 segno;
	u32 blk_idx;
	int err = 0;

	blk = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!blk)
		return -ENOMEM;

	down_read(&sbi->sit_rwsem);

	for_each_set_bit(segno, sbi->dirty_sit_segmap,
			 sbi->segment_count_main) {
		blk_idx = (u32)div_u64(segno, KFS_SIT_ENTRIES_PER_BLOCK);
		if (blk_idx < nr_sit_blks)
			__set_bit(blk_idx, dirty_sit_blkmap);
	}

	for_each_set_bit(blk_idx, dirty_sit_blkmap, nr_sit_blks) {
		int cur_slot = test_bit(blk_idx, sbi->sit_ver_bitmap) ? 1 : 0;
		int new_slot = cur_slot ^ 1;
		u64 dst_blk = kfs_sit_blkaddr(sbi, blk_idx, new_slot);
		u64 first_seg = (u64)blk_idx * KFS_SIT_ENTRIES_PER_BLOCK;
		u64 last_seg = min_t(u64, first_seg + KFS_SIT_ENTRIES_PER_BLOCK,
				     sbi->segment_count_main);
		u64 s;

		memset(blk, 0, KFS_BLOCK_SIZE);

		for (s = first_seg; s < last_seg; s++) {
			const struct kfs_seg_entry *se = &sbi->sit_entries[s];
			struct kfs_sit_entry *de = &blk->entries[s - first_seg];

			de->valid_blocks = cpu_to_le16(se->valid_blocks);
			de->seg_type = se->seg_type;
			de->state = se->state;
			de->flags = cpu_to_le32(se->flags);
			de->mtime = cpu_to_le64(se->mtime);
			de->ssa_csum = cpu_to_le64(se->ssa_csum);
			de->seal_cp_ver = cpu_to_le64(se->seal_cp_ver);
			memcpy(de->valid_bitmap, se->valid_bitmap,
			       KFS_SIT_BITMAP_BYTES);
		}

		blk->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
		blk->hdr.blk_type = cpu_to_le16(KFS_BLK_SIT);
		blk->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
		blk->hdr.cp_ver = cpu_to_le64(new_cp_ver);
		blk->hdr.blk_addr = cpu_to_le64(dst_blk);
		blk->hdr.owner_nid = cpu_to_le64(blk_idx);
		kfs_meta_set_csum(sbi->csum_seed, blk);

		err = kfs_write_meta_blk(sbi, dst_blk, blk,
					 REQ_OP_WRITE | REQ_SYNC);
		if (err)
			break;

		if (new_slot)
			__set_bit(blk_idx, new_sit_bmap);
		else
			__clear_bit(blk_idx, new_sit_bmap);
	}

	up_read(&sbi->sit_rwsem);
	kfree(blk);
	return err;
}

static int kfs_cp_append_deferred_iput(struct inode ***arr, u32 *cnt, u32 *cap,
				       struct inode *inode)
{
	if (*cnt == *cap) {
		u32 new_cap = *cap ? (*cap * 2U) : 64U;
		struct inode **new_arr = kvrealloc(*arr,
						   new_cap * sizeof(*new_arr),
						   GFP_NOFS);
		if (!new_arr)
			return -ENOMEM;
		*arr = new_arr;
		*cap = new_cap;
	}

	(*arr)[(*cnt)++] = inode;
	return 0;
}

int kfs_write_checkpoint(struct kfs_sb_info *sbi, bool is_umount)
{
	struct kfs_checkpoint *cp_hdr = NULL;
	struct kfs_cp_ftr *cp_ftr = NULL;
	struct kfs_ssa_block *ssa_snap = NULL;
	void *aux_blk = NULL;
	unsigned long *new_sit_bmap = NULL;
	unsigned long *new_nit_bmap = NULL;
	unsigned long *dirty_sit_blkmap = NULL;
	unsigned long *dirty_nit_blkmap = NULL;
	u64 *orphan_inos = NULL;
	struct inode **deferred_puts = NULL;
	u32 put_cnt = 0, put_cap = 0;
	u32 nr_sit_blks, nr_nit_blks;
	u32 sit_longs, nit_longs;
	u32 ssa_blks, bmap_blks, orphan_blks, pack_blks, nr_orphans = 0;
	u32 ckpt_flags;
	u64 new_cp_ver, pack_base, cur_blk;
	u64 free_segs, prefree_segs;
	struct xxh64_state pack_st;
	u32 i, head_idx;
	int err;

	if (sb_rdonly(sbi->sb))
		return 0;
	if (kfs_is_shutdown(sbi))
		return -EIO;

	/*
	 * Phase 1 (cp_rwsem NOT held): flush dirty user data folios so ordered
	 * data writeback completes without inverting Rank 5 <-> Rank 6 locks.
	 */
	err = kfs_cp_phase1_flush_data(sbi);
	if (err)
		return err;

	nr_sit_blks = (u32)DIV_ROUND_UP_ULL(sbi->segment_count_main,
					    KFS_SIT_ENTRIES_PER_BLOCK);
	nr_nit_blks = (u32)DIV_ROUND_UP_ULL(sbi->max_nid,
					    KFS_NIT_ENTRIES_PER_BLOCK);
	sit_longs = BITS_TO_LONGS(sbi->sit_ver_bitmap_bytes * 8U);
	nit_longs = BITS_TO_LONGS(sbi->nit_ver_bitmap_bytes * 8U);
	ssa_blks = sbi->active_heads * KFS_SSA_BLOCKS_PER_SEG;

	cp_hdr = kzalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	cp_ftr = kzalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	aux_blk = kzalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	ssa_snap = kcalloc(ssa_blks, KFS_BLOCK_SIZE, GFP_KERNEL);
	new_sit_bmap = kcalloc(sit_longs, sizeof(unsigned long), GFP_KERNEL);
	new_nit_bmap = kcalloc(nit_longs, sizeof(unsigned long), GFP_KERNEL);
	dirty_sit_blkmap = kcalloc(BITS_TO_LONGS(max(nr_sit_blks, 1U)),
				   sizeof(unsigned long), GFP_KERNEL);
	dirty_nit_blkmap = kcalloc(BITS_TO_LONGS(max(nr_nit_blks, 1U)),
				   sizeof(unsigned long), GFP_KERNEL);
	if (!cp_hdr || !cp_ftr || !aux_blk || !ssa_snap ||
	    !new_sit_bmap || !new_nit_bmap ||
	    !dirty_sit_blkmap || !dirty_nit_blkmap) {
		err = -ENOMEM;
		goto out_free;
	}

	/*
	 * Phase 1b: pause new CoW data writeback allocations and drain all
	 * in-flight CoW bios + ioend workers BEFORE acquiring cp_rwsem write
	 * so no allocated SIT data block is ever snapshotted into a checkpoint
	 * prior to its extent insertion.
	 */
	spin_lock(&sbi->cow_io_lock);
	sbi->cp_draining++;
	spin_unlock(&sbi->cow_io_lock);

	wait_event(sbi->cow_io_wait,
		   READ_ONCE(sbi->inflight_cow_ios) == 0 ||
		   kfs_is_shutdown(sbi));

	/* Phase 2: freeze metadata mutations and commit an atomic CP pack. */
	down_write(&sbi->cp_rwsem);

	if (kfs_is_shutdown(sbi)) {
		err = -EIO;
		goto out_unlock;
	}

	new_cp_ver = sbi->cp_ver + 1;

	/* Step 2a: sync all dirty inode blocks; defer iput() until unlocked. */
	for (;;) {
		struct kfs_inode_info *ki;
		struct inode *inode = NULL;

		spin_lock(&sbi->dirty_inode_lock);
		while (!list_empty(&sbi->dirty_inodes)) {
			ki = list_first_entry(&sbi->dirty_inodes,
					      struct kfs_inode_info,
					      dirty_list);
			list_del_init(&ki->dirty_list);
			inode = igrab(&ki->vfs_inode);
			if (inode)
				break;
		}
		spin_unlock(&sbi->dirty_inode_lock);

		if (!inode)
			break;

		err = kfs_cp_append_deferred_iput(&deferred_puts, &put_cnt,
						  &put_cap, inode);
		if (err) {
			/* Re-queue inode; defer dropping ref is impossible,
			 * so pin it back onto dirty_inodes and hold until
			 * caller can retry after OOM.
			 */
			spin_lock(&sbi->dirty_inode_lock);
			list_add(&KFS_I(inode)->dirty_list, &sbi->dirty_inodes);
			spin_unlock(&sbi->dirty_inode_lock);
			/*
			 * Drop our temporary ref only after up_write via a
			 * single fallback slot below.
			 */
			up_write(&sbi->cp_rwsem);
			spin_lock(&sbi->cow_io_lock);
			if (sbi->cp_draining > 0)
				sbi->cp_draining--;
			spin_unlock(&sbi->cow_io_lock);
			wake_up_all(&sbi->cow_io_wait);
			iput(inode);
			goto out_put_deferred;
		}

		err = kfs_sync_inode_meta(inode, 0, 0, 0, false,
					  REQ_OP_WRITE | REQ_SYNC);
		if (err) {
			spin_lock(&sbi->dirty_inode_lock);
			if (list_empty(&KFS_I(inode)->dirty_list))
				list_add(&KFS_I(inode)->dirty_list,
					 &sbi->dirty_inodes);
			spin_unlock(&sbi->dirty_inode_lock);
			goto out_unlock;
		}
	}

	/* Step 2b: flush dirty EXT_NODE / CSUM / XATTR folios in node_inode. */
	err = kfs_cp_flush_node_folios(sbi, new_cp_ver);
	if (err)
		goto out_unlock;

	/*
	 * Step 2c: seal any full active cursegs into Region 4 SSA.
	 * kfs_seal_active_segment() acquires sit_rwsem (Rank 9) -> alloc_mutex
	 * (Rank 10) internally, so invoke it without holding either lock.
	 */
	for (i = 0; i < KFS_MAX_CURSEGS; i++) {
		struct kfs_curseg *cs = &sbi->cursegs[i];
		bool need_seal;

		if (!kfs_curseg_is_active(sbi, i))
			continue;

		mutex_lock(&cs->alloc_mutex);
		need_seal = (cs->next_blkoff >= KFS_BLOCKS_PER_SEG);
		mutex_unlock(&cs->alloc_mutex);

		if (need_seal) {
			err = kfs_seal_active_segment(sbi, cs);
			if (err)
				goto out_unlock;
		}
	}

	/* Step 2d: snapshot open curseg cursors and active SSA arrays. */
	head_idx = 0;
	for (i = 0; i < KFS_MAX_CURSEGS; i++) {
		struct kfs_curseg *cs = &sbi->cursegs[i];
		struct kfs_curseg_disk *d = &cp_hdr->curseg[i];

		mutex_lock(&cs->alloc_mutex);
		d->segno = cpu_to_le64(cs->segno);
		d->next_blkoff = cpu_to_le16(cs->next_blkoff);
		d->flags = cpu_to_le16(cs->flags);
		d->reserved = 0;

		if (kfs_curseg_is_active(sbi, i)) {
			memcpy(&ssa_snap[head_idx * KFS_SSA_BLOCKS_PER_SEG],
			       cs->ssa, sizeof(cs->ssa));
			head_idx++;
		}
		mutex_unlock(&cs->alloc_mutex);
	}

	/* Stage shadow bitmaps so I/O failures leave live state intact. */
	memcpy(new_sit_bmap, sbi->sit_ver_bitmap,
	       sit_longs * sizeof(unsigned long));
	memcpy(new_nit_bmap, sbi->nit_ver_bitmap,
	       nit_longs * sizeof(unsigned long));

	/* Step 2e & 2f: write dirty NIT & SIT blocks to inactive slots. */
	err = kfs_cp_flush_nit(sbi, new_cp_ver, dirty_nit_blkmap,
			       new_nit_bmap, nr_nit_blks);
	if (err)
		goto out_unlock;

	err = kfs_cp_flush_sit(sbi, new_cp_ver, dirty_sit_blkmap,
			       new_sit_bmap, nr_sit_blks);
	if (err)
		goto out_unlock;

	/*
	 * Barrier 1: force all Main Area data/nodes, sealed Region 4 SSA, and
	 * inactive-slot SIT/NIT blocks to media before writing the CP pack.
	 */
	err = kfs_flush_bdev(sbi, false);
	if (err)
		goto out_unlock;
	if (sbi->meta_bdev) {
		err = kfs_flush_bdev(sbi, true);
		if (err)
			goto out_unlock;
	}

	/* Snapshot orphan list under Rank 11 leaf lock. */
	spin_lock(&sbi->orphan_lock);
	nr_orphans = sbi->orphan_count;
	spin_unlock(&sbi->orphan_lock);

	if (nr_orphans > 0) {
		struct kfs_inode_info *ki;
		u32 idx = 0;

		orphan_inos = kvmalloc_array(nr_orphans, sizeof(*orphan_inos),
					     GFP_NOFS);
		if (!orphan_inos) {
			err = -ENOMEM;
			goto out_unlock;
		}

		spin_lock(&sbi->orphan_lock);
		list_for_each_entry(ki, &sbi->orphan_list, orphan_list) {
			if (idx < nr_orphans)
				orphan_inos[idx++] = ki->vfs_inode.i_ino;
		}
		nr_orphans = idx;
		spin_unlock(&sbi->orphan_lock);
	}

	if ((u64)sbi->sit_ver_bitmap_bytes + sbi->nit_ver_bitmap_bytes <=
	    KFS_CP_INLINE_BITMAP_BYTES) {
		bmap_blks = 0;
	} else {
		bmap_blks = DIV_ROUND_UP(sbi->sit_ver_bitmap_bytes,
					 KFS_CP_BITMAP_DATA_BYTES) +
			    DIV_ROUND_UP(sbi->nit_ver_bitmap_bytes,
					 KFS_CP_BITMAP_DATA_BYTES);
	}

	orphan_blks = nr_orphans ?
		      DIV_ROUND_UP(nr_orphans, KFS_ORPHANS_PER_BLOCK) : 0;
	pack_blks = 1U + ssa_blks + bmap_blks + orphan_blks + 1U;
	if (pack_blks > kfs_cp_max_pack_blocks(sbi)) {
		err = -ENOSPC;
		goto out_unlock;
	}

	spin_lock(&sbi->free_seg_lock);
	free_segs = sbi->free_info.free_segments;
	prefree_segs = sbi->free_info.prefree_segments;
	spin_unlock(&sbi->free_seg_lock);

	ckpt_flags = sbi->ckpt_flags &
		     ~(KFS_CP_UMOUNT_FLAG | KFS_CP_ORPHAN_FLAG |
		       KFS_CP_COMPACT_BITMAP);
	if (is_umount)
		ckpt_flags |= KFS_CP_UMOUNT_FLAG;
	if (nr_orphans > 0)
		ckpt_flags |= KFS_CP_ORPHAN_FLAG;

	pack_base = kfs_cp_pack_blkaddr(sbi, new_cp_ver & 1);
	cur_blk = pack_base;

	/* Assemble and write block 0: KFS_BLK_CP_HDR. */
	cp_hdr->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	cp_hdr->hdr.blk_type = cpu_to_le16(KFS_BLK_CP_HDR);
	cp_hdr->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
	cp_hdr->hdr.cp_ver = cpu_to_le64(new_cp_ver);
	cp_hdr->hdr.blk_addr = cpu_to_le64(cur_blk);
	cp_hdr->user_block_count = cpu_to_le64(sbi->user_block_count);
	cp_hdr->valid_block_count =
		cpu_to_le64(max_t(s64, 0,
				  atomic64_read(&sbi->valid_block_count)));
	cp_hdr->valid_node_count =
		cpu_to_le64(max_t(s64, 0,
				  atomic64_read(&sbi->valid_node_count)));
	cp_hdr->valid_inode_count =
		cpu_to_le64(max_t(s64, 0,
				  atomic64_read(&sbi->valid_inode_count)));
	cp_hdr->free_segment_count = cpu_to_le64(free_segs);
	cp_hdr->prefree_segment_count = cpu_to_le64(prefree_segs);
	cp_hdr->next_free_nid_hint = cpu_to_le64(sbi->next_free_nid);
	cp_hdr->last_tx_id = cpu_to_le64(atomic64_read(&sbi->next_tx_id));
	cp_hdr->elapsed_time = cpu_to_le64(ktime_get_real_seconds());
	cp_hdr->ckpt_flags = cpu_to_le32(ckpt_flags);
	cp_hdr->pack_blocks = cpu_to_le32(pack_blks);
	cp_hdr->active_ssa_blocks = cpu_to_le32(ssa_blks);
	cp_hdr->sit_ver_bitmap_bytes = cpu_to_le32(sbi->sit_ver_bitmap_bytes);
	cp_hdr->nit_ver_bitmap_bytes = cpu_to_le32(sbi->nit_ver_bitmap_bytes);
	cp_hdr->orphan_blocks = cpu_to_le32(orphan_blks);

	if (bmap_blks == 0) {
		kfs_bitmap_to_disk(cp_hdr->inline_bitmaps, new_sit_bmap, 0,
				   sbi->sit_ver_bitmap_bytes);
		kfs_bitmap_to_disk(cp_hdr->inline_bitmaps +
				   sbi->sit_ver_bitmap_bytes,
				   new_nit_bmap, 0, sbi->nit_ver_bitmap_bytes);
	}
	kfs_meta_set_csum(sbi->csum_seed, cp_hdr);

	kfs_pack_csum_init(&pack_st, sbi->csum_seed);

	err = kfs_write_meta_blk(sbi, cur_blk, cp_hdr, REQ_OP_WRITE | REQ_SYNC);
	if (err)
		goto out_unlock;
	kfs_pack_csum_update(&pack_st, cp_hdr);
	cur_blk++;

	/* Write raw active SSA blocks [1 .. ssa_blks]. */
	for (i = 0; i < ssa_blks; i++) {
		err = kfs_write_meta_blk(sbi, cur_blk, &ssa_snap[i],
					 REQ_OP_WRITE | REQ_SYNC);
		if (err)
			goto out_unlock;
		kfs_pack_csum_update(&pack_st, &ssa_snap[i]);
		cur_blk++;
	}

	/* Write overflow KFS_BLK_CP_BITMAP blocks if volume > 2 TiB. */
	if (bmap_blks > 0) {
		u32 off;

		for (off = 0; off < sbi->sit_ver_bitmap_bytes;
		     off += KFS_CP_BITMAP_DATA_BYTES) {
			struct kfs_cp_bitmap *cb = aux_blk;
			u32 len = min_t(u32, KFS_CP_BITMAP_DATA_BYTES,
					sbi->sit_ver_bitmap_bytes - off);

			memset(cb, 0, KFS_BLOCK_SIZE);
			cb->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
			cb->hdr.blk_type = cpu_to_le16(KFS_BLK_CP_BITMAP);
			cb->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
			cb->hdr.cp_ver = cpu_to_le64(new_cp_ver);
			cb->hdr.blk_addr = cpu_to_le64(cur_blk);
			cb->bitmap_type = cpu_to_le32(KFS_CP_BITMAP_SIT);
			cb->byte_offset = cpu_to_le32(off);
			cb->valid_bytes = cpu_to_le32(len);
			kfs_bitmap_to_disk(cb->data, new_sit_bmap, off, len);
			kfs_meta_set_csum(sbi->csum_seed, cb);

			err = kfs_write_meta_blk(sbi, cur_blk, cb,
						 REQ_OP_WRITE | REQ_SYNC);
			if (err)
				goto out_unlock;
			kfs_pack_csum_update(&pack_st, cb);
			cur_blk++;
		}

		for (off = 0; off < sbi->nit_ver_bitmap_bytes;
		     off += KFS_CP_BITMAP_DATA_BYTES) {
			struct kfs_cp_bitmap *cb = aux_blk;
			u32 len = min_t(u32, KFS_CP_BITMAP_DATA_BYTES,
					sbi->nit_ver_bitmap_bytes - off);

			memset(cb, 0, KFS_BLOCK_SIZE);
			cb->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
			cb->hdr.blk_type = cpu_to_le16(KFS_BLK_CP_BITMAP);
			cb->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
			cb->hdr.cp_ver = cpu_to_le64(new_cp_ver);
			cb->hdr.blk_addr = cpu_to_le64(cur_blk);
			cb->bitmap_type = cpu_to_le32(KFS_CP_BITMAP_NIT);
			cb->byte_offset = cpu_to_le32(off);
			cb->valid_bytes = cpu_to_le32(len);
			kfs_bitmap_to_disk(cb->data, new_nit_bmap, off, len);
			kfs_meta_set_csum(sbi->csum_seed, cb);

			err = kfs_write_meta_blk(sbi, cur_blk, cb,
						 REQ_OP_WRITE | REQ_SYNC);
			if (err)
				goto out_unlock;
			kfs_pack_csum_update(&pack_st, cb);
			cur_blk++;
		}
	}

	/* Write KFS_BLK_CP_ORPHAN blocks. */
	for (i = 0; i < orphan_blks; i++) {
		struct kfs_cp_orphan *co = aux_blk;
		u32 start = i * KFS_ORPHANS_PER_BLOCK;
		u32 cnt = min_t(u32, KFS_ORPHANS_PER_BLOCK,
				nr_orphans - start);
		u32 j;

		memset(co, 0, KFS_BLOCK_SIZE);
		co->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
		co->hdr.blk_type = cpu_to_le16(KFS_BLK_CP_ORPHAN);
		co->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
		co->hdr.cp_ver = cpu_to_le64(new_cp_ver);
		co->hdr.blk_addr = cpu_to_le64(cur_blk);
		co->entry_count = cpu_to_le32(cnt);
		co->block_index = cpu_to_le32(i);
		co->block_count = cpu_to_le32(orphan_blks);
		for (j = 0; j < cnt; j++)
			co->inos[j] = cpu_to_le64(orphan_inos[start + j]);
		kfs_meta_set_csum(sbi->csum_seed, co);

		err = kfs_write_meta_blk(sbi, cur_blk, co,
					 REQ_OP_WRITE | REQ_SYNC);
		if (err)
			goto out_unlock;
		kfs_pack_csum_update(&pack_st, co);
		cur_blk++;
	}

	/*
	 * Barrier 2 (Commit Point): write KFS_BLK_CP_FTR with PREFLUSH | FUA.
	 * Until this block is durable, the previous CP pack stays authoritative.
	 */
	cp_ftr->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	cp_ftr->hdr.blk_type = cpu_to_le16(KFS_BLK_CP_FTR);
	cp_ftr->hdr.flags = cpu_to_le16(KFS_META_SEALED_CP);
	cp_ftr->hdr.cp_ver = cpu_to_le64(new_cp_ver);
	cp_ftr->hdr.blk_addr = cpu_to_le64(cur_blk);
	cp_ftr->cp_ver = cpu_to_le64(new_cp_ver);
	cp_ftr->pack_blocks = cpu_to_le32(pack_blks);
	cp_ftr->ckpt_flags = cpu_to_le32(ckpt_flags);
	cp_ftr->pack_csum = cpu_to_le64(kfs_pack_csum_final(&pack_st));
	cp_ftr->bitmap_blocks = cpu_to_le32(bmap_blks);
	cp_ftr->orphan_blocks = cpu_to_le32(orphan_blks);
	kfs_meta_set_csum(sbi->csum_seed, cp_ftr);

	err = kfs_write_meta_blk(sbi, cur_blk, cp_ftr,
				 REQ_OP_WRITE | REQ_PREFLUSH | REQ_FUA);
	if (err)
		goto out_unlock;

	/* Commit point passed: update live CP state and clear flushed bits. */
	memcpy(sbi->ckpt, cp_hdr, sizeof(*cp_hdr));
	sbi->cp_ver = new_cp_ver;
	sbi->cp_epoch = new_cp_ver;
	sbi->ckpt_flags = ckpt_flags;
	sbi->last_cp_tx_id = le64_to_cpu(cp_hdr->last_tx_id);

	memcpy(sbi->sit_ver_bitmap, new_sit_bmap,
	       sit_longs * sizeof(unsigned long));
	memcpy(sbi->nit_ver_bitmap, new_nit_bmap,
	       nit_longs * sizeof(unsigned long));

	down_write(&sbi->nit_rwsem);
	{
		struct kfs_nit_cache_entry *ne;
		unsigned long idx;

		xa_for_each(&sbi->nit_xa, idx, ne) {
			u32 bidx;

			if (!ne->dirty)
				continue;
			bidx = (u32)div_u64(ne->nid, KFS_NIT_ENTRIES_PER_BLOCK);
			if (bidx < nr_nit_blks &&
			    test_bit(bidx, dirty_nit_blkmap))
				ne->dirty = false;
		}
	}
	up_write(&sbi->nit_rwsem);

	down_write(&sbi->sit_rwsem);
	{
		u32 bidx;

		for_each_set_bit(bidx, dirty_sit_blkmap, nr_sit_blks) {
			u64 s = (u64)bidx * KFS_SIT_ENTRIES_PER_BLOCK;
			u64 end = min_t(u64, s + KFS_SIT_ENTRIES_PER_BLOCK,
					sbi->segment_count_main);

			for (; s < end; s++)
				__clear_bit(s, sbi->dirty_sit_segmap);
		}
	}
	up_write(&sbi->sit_rwsem);

	/* Clear new-inode / need-cp bits now that all synced inodes are durable. */
	for (i = 0; i < put_cnt; i++) {
		clear_bit(KFS_FI_NEW_INODE,
			  &KFS_I(deferred_puts[i])->state_flags);
		clear_bit(KFS_FI_NEED_CP,
			  &KFS_I(deferred_puts[i])->state_flags);
	}

	/*
	 * Golden CP N+1 invariant: only now that CP new_cp_ver is durable may
	 * prior-epoch PREFREE segments and prefree NIDs be promoted/recycled.
	 */
	kfs_promote_prefree_segments(sbi, new_cp_ver);
	kfs_recycle_prefree_nids(sbi, new_cp_ver);

	err = 0;

out_unlock:
	up_write(&sbi->cp_rwsem);

	spin_lock(&sbi->cow_io_lock);
	if (sbi->cp_draining > 0)
		sbi->cp_draining--;
	spin_unlock(&sbi->cow_io_lock);
	wake_up_all(&sbi->cow_io_wait);

out_put_deferred:
	for (i = 0; i < put_cnt; i++)
		iput(deferred_puts[i]);
	kvfree(deferred_puts);

out_free:
	kvfree(orphan_inos);
	kfree(dirty_nit_blkmap);
	kfree(dirty_sit_blkmap);
	kfree(new_nit_bmap);
	kfree(new_sit_bmap);
	kfree(ssa_snap);
	kfree(aux_blk);
	kfree(cp_ftr);
	kfree(cp_hdr);
	return err;
}
