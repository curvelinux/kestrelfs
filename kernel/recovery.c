// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS tx_id-isolated Roll-Forward Recovery (RFR) write path, mount-time
 * idempotent replay engine, and orphan inode reclamation.
 */

#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/vmalloc.h>
#include <linux/xarray.h>

#include "kfs.h"

static bool kfs_rfr_valid_node_type(u16 blk_type)
{
	switch (blk_type) {
	case KFS_BLK_INODE:
	case KFS_BLK_EXT_NODE:
	case KFS_BLK_CSUM:
	case KFS_BLK_DIR:
	case KFS_BLK_XATTR:
	case KFS_BLK_TX_DENTRY:
		return true;
	default:
		return false;
	}
}

static bool kfs_ino_in_set(u64 ino, const u64 *inos, unsigned int nr_inos)
{
	unsigned int i;

	for (i = 0; i < nr_inos; i++) {
		if (inos[i] == ino)
			return true;
	}
	return false;
}

static int kfs_rfr_aux_prio(u16 blk_type)
{
	switch (blk_type) {
	case KFS_BLK_CSUM:
		return 0;
	case KFS_BLK_EXT_NODE:
		return 1;
	case KFS_BLK_XATTR:
		return 2;
	default:
		return 3;
	}
}

struct kfs_rfr_aux_item {
	struct folio	*folio;
	u64		nid;
	u64		ino;
	u16		blk_type;
	int		prio;
};

static int kfs_rfr_aux_cmp(const void *a, const void *b)
{
	const struct kfs_rfr_aux_item *ia = a;
	const struct kfs_rfr_aux_item *ib = b;

	if (ia->prio != ib->prio)
		return ia->prio - ib->prio;
	if (ia->nid < ib->nid)
		return -1;
	if (ia->nid > ib->nid)
		return 1;
	return 0;
}

/*
 * Collect dirty non-inode metadata folios (KFS_BLK_CSUM, KFS_BLK_EXT_NODE,
 * KFS_BLK_XATTR) in sbi->node_inode owned by any inode in inos[]. Caller holds
 * cp_rwsem read (Rank 6); folio_lock(node_folio) is Rank 8.
 */
static int kfs_rfr_collect_aux(struct kfs_sb_info *sbi, const u64 *inos,
			       unsigned int nr_inos,
			       struct kfs_rfr_aux_item **items_out,
			       u32 *cnt_out)
{
	struct address_space *mapping = sbi->node_inode->i_mapping;
	struct folio_batch fbatch;
	struct kfs_rfr_aux_item *items = NULL;
	u32 cnt = 0, cap = 0;
	pgoff_t index = 0;
	int err = 0;

	folio_batch_init(&fbatch);

	while (filemap_get_folios_tag(mapping, &index, (pgoff_t)-1,
				      PAGECACHE_TAG_DIRTY, &fbatch)) {
		unsigned int i;

		for (i = 0; i < folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];
			struct kfs_nit_cache_entry ne;
			struct kfs_meta_hdr *hdr;
			u64 nid = folio->index;
			u16 blk_type;

			if (kfs_ino_in_set(nid, inos, nr_inos))
				continue;

			if (kfs_nit_lookup(sbi, nid, &ne) != 0)
				continue;
			if (ne.prefree || (ne.flags & KFS_NIT_FLAG_PREFREE))
				continue;
			if (!kfs_ino_in_set(ne.ino, inos, nr_inos))
				continue;

			folio_lock(folio);
			if (!folio_test_dirty(folio)) {
				folio_unlock(folio);
				continue;
			}

			hdr = kmap_local_folio(folio, 0);
			if (le32_to_cpu(hdr->magic) != KFS_MAGIC_META) {
				kunmap_local(hdr);
				folio_unlock(folio);
				continue;
			}
			blk_type = le16_to_cpu(hdr->blk_type);
			kunmap_local(hdr);
			folio_unlock(folio);

			if (blk_type == KFS_BLK_INODE ||
			    !kfs_rfr_valid_node_type(blk_type))
				continue;

			if (cnt == cap) {
				u32 ncap = cap ? cap * 2U : 16U;
				struct kfs_rfr_aux_item *nitems;

				nitems = kvrealloc(items,
						   ncap * sizeof(*nitems),
						   GFP_NOFS);
				if (!nitems) {
					err = -ENOMEM;
					goto out_err;
				}
				items = nitems;
				cap = ncap;
			}

			folio_get(folio);
			items[cnt].folio = folio;
			items[cnt].nid = nid;
			items[cnt].ino = ne.ino;
			items[cnt].blk_type = blk_type;
			items[cnt].prio = kfs_rfr_aux_prio(blk_type);
			cnt++;
		}

		folio_batch_release(&fbatch);
	}

	if (cnt > 1)
		sort(items, cnt, sizeof(*items), kfs_rfr_aux_cmp, NULL);

	*items_out = items;
	*cnt_out = cnt;
	return 0;

out_err:
	folio_batch_release(&fbatch);
	while (cnt > 0)
		folio_put(items[--cnt].folio);
	kvfree(items);
	return err;
}

static void kfs_rfr_free_aux(struct kfs_rfr_aux_item *items, u32 cnt)
{
	u32 i;

	for (i = 0; i < cnt; i++)
		folio_put(items[i].folio);
	kvfree(items);
}

/*
 * Write one auxiliary metadata node block tagged with (tx_id, tx_seq, tx_total)
 * onto an RFR-walked node curseg (WARM_NODE when >= 4 heads, else HOT_NODE).
 */
static int kfs_rfr_write_aux(struct kfs_sb_info *sbi,
			     const struct kfs_rfr_aux_item *item,
			     u64 tx_id, u32 tx_seq, u32 tx_total)
{
	struct folio *folio = item->folio;
	struct kfs_nit_cache_entry ne;
	struct kfs_meta_hdr *hdr;
	enum kfs_curseg_type head;
	u64 new_blk, next_blk, old_blk;
	int err;

	/* RFR recovery walks only HOT_NODE and WARM_NODE chains. */
	head = (sbi->active_heads >= 4) ? CURSEG_WARM_NODE : CURSEG_HOT_NODE;

	folio_lock(folio);

	err = kfs_nit_lookup(sbi, item->nid, &ne);
	if (err)
		goto out_unlock;

	old_blk = ne.blk_addr;
	err = kfs_alloc_node_block(sbi, item->nid, item->ino, head,
				   &new_blk, &next_blk);
	if (err)
		goto out_unlock;

	hdr = kmap_local_folio(folio, 0);
	hdr->cp_ver = cpu_to_le64(sbi->cp_ver);
	hdr->blk_addr = cpu_to_le64(new_blk);
	hdr->next_blkaddr = cpu_to_le64(next_blk);
	hdr->flags &= cpu_to_le16(~(KFS_META_TX_COMMIT | KFS_META_SEALED_CP));
	hdr->tx_id = cpu_to_le64(tx_id);
	hdr->tx_seq = cpu_to_le32(tx_seq);
	hdr->tx_total = cpu_to_le32(tx_total);
	kfs_meta_set_csum(sbi->csum_seed, hdr);

	err = kfs_write_data_blk(sbi, new_blk, hdr, REQ_OP_WRITE | REQ_SYNC);
	kunmap_local(hdr);
	if (err) {
		kfs_invalidate_block(sbi, new_blk);
		goto out_unlock;
	}

	err = kfs_nit_update(sbi, item->nid, item->ino, new_blk, ne.gen,
			     ne.flags & ~KFS_NIT_FLAG_PREFREE);
	if (err) {
		kfs_invalidate_block(sbi, new_blk);
		goto out_unlock;
	}

	if (old_blk != KFS_NULL_BLKADDR && old_blk != new_blk)
		kfs_invalidate_block(sbi, old_blk);

	folio_clear_dirty_for_io(folio);

out_unlock:
	folio_unlock(folio);
	return err;
}

static void kfs_rfr_redirty_aux(struct kfs_rfr_aux_item *items, u32 cnt)
{
	u32 i;

	for (i = 0; i < cnt; i++) {
		folio_lock(items[i].folio);
		folio_mark_dirty(items[i].folio);
		folio_unlock(items[i].folio);
	}
}

/*
 * Commit an inode's dirty metadata via a tx_id-isolated RFR chain ending in a
 * PREFLUSH | FUA TX_COMMIT inode block. Caller has already flushed file data
 * folios outside cp_rwsem.
 */
int kfs_rfr_commit_inode(struct kfs_sb_info *sbi, struct inode *inode,
			 bool datasync)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_rfr_aux_item *aux = NULL;
	u64 inos[1] = { inode->i_ino };
	u32 nr_aux = 0, written_aux = 0, tx_total, i;
	u64 tx_id;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (sb_rdonly(sbi->sb))
		return 0;

	/*
	 * Newly created inodes or inodes with cross-object dependencies need
	 * a full checkpoint so parent directory entries become durable with
	 * the inode, preventing unreachable live inodes after power loss.
	 */
	if (kfs_inode_needs_cp(sbi, inode)) {
		err = kfs_write_checkpoint(sbi, false);
		if (!err) {
			clear_bit(KFS_FI_NEED_CP, &ki->state_flags);
			clear_bit(KFS_FI_NEW_INODE, &ki->state_flags);
		}
		return err;
	}

	down_read(&sbi->cp_rwsem);

	if (kfs_is_shutdown(sbi)) {
		err = -EIO;
		goto out_cp_unlock;
	}

	/*
	 * Hold ki->ext_rwsem (Rank 7, strictly inner to Rank 6 cp_rwsem) across
	 * aux collection, aux writeout, and TX_COMMIT so concurrent writeback
	 * ioends or concurrent RFR commits cannot insert new KFS_BLK_CSUM /
	 * KFS_BLK_EXT_NODE references between collect and inode serialization.
	 */
	down_write(&ki->ext_rwsem);

	if (kfs_inode_needs_cp(sbi, inode)) {
		up_write(&ki->ext_rwsem);
		up_read(&sbi->cp_rwsem);
		err = kfs_write_checkpoint(sbi, false);
		if (!err) {
			clear_bit(KFS_FI_NEED_CP, &ki->state_flags);
			clear_bit(KFS_FI_NEW_INODE, &ki->state_flags);
		}
		return err;
	}

	err = kfs_rfr_collect_aux(sbi, inos, 1, &aux, &nr_aux);
	if (err)
		goto out_ext_unlock;

	/* Pure fdatasync with clean metadata needs only a data cache flush. */
	if (datasync && nr_aux == 0 &&
	    !test_bit(KFS_FI_DIRTY_META, &ki->state_flags) &&
	    !test_bit(KFS_FI_NEW_INODE, &ki->state_flags) &&
	    !(kfs_inode_state_read_once(inode) & I_DIRTY_DATASYNC)) {
		err = kfs_flush_bdev(sbi, false);
		goto out_free;
	}

	tx_id = (u64)atomic64_inc_return(&sbi->next_tx_id);
	tx_total = nr_aux + 1U;

	for (i = 0; i < nr_aux; i++) {
		err = kfs_rfr_write_aux(sbi, &aux[i], tx_id, i, tx_total);
		if (err) {
			kfs_rfr_redirty_aux(aux, written_aux);
			goto out_free;
		}
		written_aux++;
	}

	err = kfs_sync_inode_meta(inode, tx_id, nr_aux, tx_total, true,
				  REQ_OP_WRITE | REQ_PREFLUSH | REQ_FUA);
	if (err)
		kfs_rfr_redirty_aux(aux, written_aux);
	else
		ki->last_tx_id = tx_id;

out_free:
	kfs_rfr_free_aux(aux, nr_aux);
out_ext_unlock:
	up_write(&ki->ext_rwsem);
out_cp_unlock:
	up_read(&sbi->cp_rwsem);
	return err;
}

/*
 * Commit an atomic namespace micro-transaction (CREATE/UNLINK/LINK/RENAME/
 * RENAME_EXCHANGE) as a single tx_id chain terminating in a PREFLUSH | FUA
 * KFS_BLK_TX_DENTRY commit block.
 */
int kfs_rfr_commit_dentry(struct kfs_sb_info *sbi,
			  const struct kfs_tx_dentry_rec *rec,
			  struct inode *dir1, struct inode *dir2,
			  struct inode *target)
{
	struct kfs_rfr_aux_item *aux = NULL;
	struct kfs_tx_dentry_rec *tx_blk = NULL;
	struct inode *inodes[3];
	u64 inos[3];
	unsigned int nr_inodes = 0, i, j;
	u32 nr_aux = 0, written_aux = 0, tx_seq = 0, tx_total;
	u64 tx_id, blkaddr, next_blkaddr, owner_ino;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (sb_rdonly(sbi->sb))
		return 0;

	if (dir1)
		inodes[nr_inodes++] = dir1;
	if (dir2 && dir2 != dir1)
		inodes[nr_inodes++] = dir2;
	if (target && target != dir1 && target != dir2)
		inodes[nr_inodes++] = target;

	/*
	 * Any newly created inode or directory with uncheckpointed namespace
	 * mutations (e.g. mkdir + rename before checkpoint) must fall back to
	 * a full checkpoint so parent-child reachability stays exact after
	 * sudden power loss.
	 */
	for (i = 0; i < nr_inodes; i++) {
		if (kfs_inode_needs_cp(sbi, inodes[i])) {
			err = kfs_write_checkpoint(sbi, false);
			if (!err) {
				for (j = 0; j < nr_inodes; j++) {
					clear_bit(KFS_FI_NEED_CP,
						  &KFS_I(inodes[j])->state_flags);
					clear_bit(KFS_FI_NEW_INODE,
						  &KFS_I(inodes[j])->state_flags);
				}
			}
			return err;
		}
	}

	/* Sort participating inodes by ascending i_ino for ext_rwsem order. */
	for (i = 1; i < nr_inodes; i++) {
		struct inode *key = inodes[i];
		unsigned int k = i;

		while (k > 0 && inodes[k - 1]->i_ino > key->i_ino) {
			inodes[k] = inodes[k - 1];
			k--;
		}
		inodes[k] = key;
	}
	for (i = 0; i < nr_inodes; i++)
		inos[i] = inodes[i]->i_ino;

	tx_blk = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!tx_blk)
		return -ENOMEM;

	down_read(&sbi->cp_rwsem);

	if (kfs_is_shutdown(sbi)) {
		err = -EIO;
		goto out_cp_unlock;
	}

	for (i = 0; i < nr_inodes; i++)
		down_write_nested(&KFS_I(inodes[i])->ext_rwsem, i);

	for (i = 0; i < nr_inodes; i++) {
		if (kfs_inode_needs_cp(sbi, inodes[i])) {
			for (j = nr_inodes; j > 0; j--)
				up_write(&KFS_I(inodes[j - 1])->ext_rwsem);
			up_read(&sbi->cp_rwsem);
			kfree(tx_blk);
			err = kfs_write_checkpoint(sbi, false);
			if (!err) {
				for (j = 0; j < nr_inodes; j++) {
					clear_bit(KFS_FI_NEED_CP,
						  &KFS_I(inodes[j])->state_flags);
					clear_bit(KFS_FI_NEW_INODE,
						  &KFS_I(inodes[j])->state_flags);
				}
			}
			return err;
		}
	}

	if (nr_inodes > 0) {
		err = kfs_rfr_collect_aux(sbi, inos, nr_inodes, &aux, &nr_aux);
		if (err)
			goto out_ext_unlock;
	}

	tx_id = (u64)atomic64_inc_return(&sbi->next_tx_id);
	tx_total = nr_aux + nr_inodes + 1U;

	for (i = 0; i < nr_aux; i++) {
		err = kfs_rfr_write_aux(sbi, &aux[i], tx_id, tx_seq++,
					tx_total);
		if (err) {
			kfs_rfr_redirty_aux(aux, written_aux);
			goto out_free;
		}
		written_aux++;
	}

	for (i = 0; i < nr_inodes; i++) {
		err = kfs_sync_inode_meta(inodes[i], tx_id, tx_seq++, tx_total,
					  false, REQ_OP_WRITE | REQ_SYNC);
		if (err) {
			kfs_rfr_redirty_aux(aux, written_aux);
			goto out_free;
		}
	}

	owner_ino = dir1 ? dir1->i_ino : le64_to_cpu(rec->old_dir_ino);
	err = kfs_alloc_node_block(sbi, KFS_INVALID_NID, owner_ino,
				   CURSEG_HOT_NODE, &blkaddr, &next_blkaddr);
	if (err) {
		kfs_rfr_redirty_aux(aux, written_aux);
		goto out_free;
	}

	memcpy(tx_blk, rec, sizeof(*tx_blk));
	memset(&tx_blk->hdr, 0, sizeof(tx_blk->hdr));
	tx_blk->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	tx_blk->hdr.blk_type = cpu_to_le16(KFS_BLK_TX_DENTRY);
	tx_blk->hdr.flags = cpu_to_le16(KFS_META_TX_COMMIT);
	tx_blk->hdr.cp_ver = cpu_to_le64(sbi->cp_ver);
	tx_blk->hdr.blk_addr = cpu_to_le64(blkaddr);
	tx_blk->hdr.next_blkaddr = cpu_to_le64(next_blkaddr);
	tx_blk->hdr.owner_nid = cpu_to_le64(owner_ino);
	tx_blk->hdr.tx_id = cpu_to_le64(tx_id);
	tx_blk->hdr.tx_seq = cpu_to_le32(tx_seq);
	tx_blk->hdr.tx_total = cpu_to_le32(tx_total);
	kfs_meta_set_csum(sbi->csum_seed, tx_blk);

	err = kfs_write_data_blk(sbi, blkaddr, tx_blk,
				 REQ_OP_WRITE | REQ_PREFLUSH | REQ_FUA);

	/*
	 * KFS_BLK_TX_DENTRY has no NIT entry; invalidate its SIT bit now so
	 * valid_block_count stays leak-free after the next checkpoint while
	 * the physical block remains untouched on media until CP N+1.
	 */
	kfs_invalidate_block(sbi, blkaddr);

	if (err) {
		kfs_rfr_redirty_aux(aux, written_aux);
	} else {
		for (i = 0; i < nr_inodes; i++)
			KFS_I(inodes[i])->last_tx_id = tx_id;
	}

out_free:
	kfs_rfr_free_aux(aux, nr_aux);
out_ext_unlock:
	for (i = nr_inodes; i > 0; i--)
		up_write(&KFS_I(inodes[i - 1])->ext_rwsem);
out_cp_unlock:
	up_read(&sbi->cp_rwsem);
	kfree(tx_blk);
	return err;
}

/* Mount-time idempotent RFR replay engine */

struct kfs_rfr_blk {
	struct list_head	list;
	u64			blkaddr;
	u64			owner_nid;
	u32			tx_seq;
	u16			blk_type;
	u16			flags;
	enum kfs_curseg_type	head;
	void			*data;
};

struct kfs_rfr_tx {
	struct list_head	list;
	u64			tx_id;
	u32			tx_total;
	u32			nr_blks;
	bool			has_commit;
	bool			malformed;
	struct list_head	blks;
	struct kfs_rfr_blk	**ordered;
};

struct kfs_rfr_orphan_node {
	struct list_head	list;
	u64			ino;
};

struct kfs_rfr_head_end {
	bool	valid;
	u64	last_blkaddr;
};

static int kfs_rfr_tx_cmp(const void *a, const void *b)
{
	const struct kfs_rfr_tx *ta = *(const struct kfs_rfr_tx * const *)a;
	const struct kfs_rfr_tx *tb = *(const struct kfs_rfr_tx * const *)b;

	if (ta->tx_id < tb->tx_id)
		return -1;
	if (ta->tx_id > tb->tx_id)
		return 1;
	return 0;
}

/*
 * Patch one SSA entry inside a SEALED segment's Region 4 SSA pair and update
 * sit.ssa_csum. Used only during mount-time RFR replay when a committed
 * transaction crosses a segment boundary or claims a newly filled segment.
 */
static int kfs_rfr_patch_sealed_ssa(struct kfs_sb_info *sbi, u64 segno,
				    u16 off, u64 nid, u64 logical_blk,
				    u8 ssa_type, bool fresh_seg)
{
	struct kfs_ssa_entry *ssa;
	u64 ssa_blk = sbi->ssa_blkaddr + segno * KFS_SSA_BLOCKS_PER_SEG;
	u64 csum;
	int err = 0;

	ssa = kvzalloc(sizeof(struct kfs_ssa_entry) * KFS_SSA_ENTRIES_PER_SEG,
		       GFP_KERNEL);
	if (!ssa)
		return -ENOMEM;

	if (!fresh_seg) {
		err = kfs_read_meta_blk(sbi, ssa_blk, &ssa[0]);
		if (!err)
			err = kfs_read_meta_blk(sbi, ssa_blk + 1,
						&ssa[KFS_SSA_ENTRIES_PER_BLOCK]);
		if (err)
			goto out_free;
	}

	ssa[off].nid = cpu_to_le64(nid);
	ssa[off].ofs_and_flags =
		cpu_to_le64(kfs_ssa_pack(logical_blk, ssa_type));
	csum = kfs_ssa_pair_csum(sbi->csum_seed, ssa);

	err = kfs_write_meta_blk(sbi, ssa_blk, &ssa[0],
				 REQ_OP_WRITE | REQ_SYNC);
	if (!err)
		err = kfs_write_meta_blk(sbi, ssa_blk + 1,
					 &ssa[KFS_SSA_ENTRIES_PER_BLOCK],
					 REQ_OP_WRITE | REQ_SYNC);
	if (!err) {
		down_write(&sbi->sit_rwsem);
		sbi->sit_entries[segno].ssa_csum = csum;
		sbi->sit_entries[segno].seal_cp_ver = sbi->cp_ver;
		__set_bit(segno, sbi->dirty_sit_segmap);
		up_write(&sbi->sit_rwsem);
	}

out_free:
	kvfree(ssa);
	return err;
}

/*
 * Claim a Main Area physical block in SIT (and update matching active curseg
 * SSA/cursor or Region 4 sealed SSA) without nesting sit_rwsem (Rank 9) with
 * alloc_mutex (Rank 10).
 */
static int kfs_rfr_claim_block(struct kfs_sb_info *sbi, u64 blkaddr,
			       u64 nid, u64 logical_blk, u8 ssa_type,
			       enum kfs_curseg_type seg_type_hint)
{
	u64 segno;
	u16 off;
	struct kfs_seg_entry *se;
	u32 byte;
	u8 bit;
	bool fresh_sealed = false;
	bool owned_by_curseg = false;
	bool is_sealed = false;
	int t;

	if (!kfs_is_valid_main_blk(sbi, blkaddr))
		return 0;

	segno = kfs_blkaddr_to_seg(sbi, blkaddr);
	off = kfs_blkaddr_to_off(sbi, blkaddr);
	byte = off >> 3;
	bit = 1U << (off & 7);

	down_write(&sbi->sit_rwsem);
	se = &sbi->sit_entries[segno];
	if (se->state == KFS_SEG_FREE || se->state == KFS_SEG_PREFREE) {
		spin_lock(&sbi->free_seg_lock);
		if (test_and_clear_bit(segno, sbi->free_info.free_segmap))
			sbi->free_info.free_segments--;
		if (test_and_clear_bit(segno, sbi->free_info.prefree_segmap)) {
			if (sbi->free_info.prefree_segments > 0)
				sbi->free_info.prefree_segments--;
			sbi->free_info.prefree_cp_ver[segno] = 0;
		}
		spin_unlock(&sbi->free_seg_lock);
		se->state = KFS_SEG_SEALED;
		se->seg_type = seg_type_hint;
		se->valid_blocks = 0;
		se->ssa_csum = 0;
		se->seal_cp_ver = 0;
		memset(se->valid_bitmap, 0, KFS_SIT_BITMAP_BYTES);
		fresh_sealed = true;
		__set_bit(segno, sbi->dirty_sit_segmap);
	}
	if (!(se->valid_bitmap[byte] & bit)) {
		se->valid_bitmap[byte] |= bit;
		se->valid_blocks++;
		atomic64_inc(&sbi->valid_block_count);
		__set_bit(segno, sbi->dirty_sit_segmap);
	}
	is_sealed = (se->state == KFS_SEG_SEALED);
	up_write(&sbi->sit_rwsem);

	for (t = 0; t < KFS_MAX_CURSEGS; t++) {
		struct kfs_curseg *cs = &sbi->cursegs[t];

		mutex_lock(&cs->alloc_mutex);
		if (cs->segno == segno) {
			cs->ssa[off].nid = cpu_to_le64(nid);
			cs->ssa[off].ofs_and_flags =
				cpu_to_le64(kfs_ssa_pack(logical_blk, ssa_type));
			if (off + 1 > cs->next_blkoff)
				cs->next_blkoff = off + 1;
			owned_by_curseg = true;
		}
		mutex_unlock(&cs->alloc_mutex);
	}

	if (!owned_by_curseg && is_sealed)
		return kfs_rfr_patch_sealed_ssa(sbi, segno, off, nid,
						logical_blk, ssa_type,
						fresh_sealed);

	return 0;
}

/*
 * Advance a node curseg cursor to blkaddr, sealing the outgoing segment (after
 * its SSA entries have been populated) before switching into a new segment.
 * When @sealed_seg_out is non-NULL, the outgoing segment is kept KFS_SEG_SEALED
 * until all committed transactions finish replaying so out-of-order tx_ids
 * can still patch its Region 4 SSA cleanly.
 */
static int kfs_rfr_advance_node_head(struct kfs_sb_info *sbi,
				     enum kfs_curseg_type head, u64 blkaddr,
				     u64 *sealed_seg_out)
{
	struct kfs_curseg *cs = &sbi->cursegs[head];
	u64 segno = kfs_blkaddr_to_seg(sbi, blkaddr);
	u16 off = kfs_blkaddr_to_off(sbi, blkaddr);
	u64 old_segno;
	int err = 0;

	if (sealed_seg_out)
		*sealed_seg_out = U64_MAX;

	mutex_lock(&cs->alloc_mutex);
	old_segno = cs->segno;

	if (segno != old_segno) {
		u64 ssa_csum = 0;
		u8 dest_state;

		/*
		 * Drop alloc_mutex before sit_rwsem (Rank 9 before Rank 10).
		 * Refuse to activate or wipe a destination that the writer
		 * could not have opened for this node head. Checkpoint SIT
		 * still shows post-CP successors as FREE/PREFREE.
		 */
		mutex_unlock(&cs->alloc_mutex);
		if (segno >= sbi->segment_count_main)
			return -EUCLEAN;
		down_read(&sbi->sit_rwsem);
		dest_state = sbi->sit_entries[segno].state;
		up_read(&sbi->sit_rwsem);
		if (!kfs_rfr_seg_reset_ok(dest_state))
			return -EUCLEAN;

		mutex_lock(&cs->alloc_mutex);
		if (cs->segno != old_segno) {
			mutex_unlock(&cs->alloc_mutex);
			return -EUCLEAN;
		}

		if (old_segno < sbi->segment_count_main) {
			u64 ssa_blk = sbi->ssa_blkaddr +
				      old_segno * KFS_SSA_BLOCKS_PER_SEG;

			ssa_csum = kfs_ssa_pair_csum(sbi->csum_seed, cs->ssa);
			err = kfs_write_meta_blk(sbi, ssa_blk, &cs->ssa[0],
						 REQ_OP_WRITE | REQ_SYNC);
			if (!err)
				err = kfs_write_meta_blk(sbi, ssa_blk + 1,
					&cs->ssa[KFS_SSA_ENTRIES_PER_BLOCK],
					REQ_OP_WRITE | REQ_SYNC);
			if (err) {
				mutex_unlock(&cs->alloc_mutex);
				return err;
			}
		}

		cs->segno = segno;
		cs->next_blkoff = off + 1;
		memset(cs->ssa, 0, sizeof(cs->ssa));
		mutex_unlock(&cs->alloc_mutex);

		down_write(&sbi->sit_rwsem);
		if (!kfs_rfr_seg_reset_ok(sbi->sit_entries[segno].state)) {
			up_write(&sbi->sit_rwsem);
			return -EUCLEAN;
		}
		if (old_segno < sbi->segment_count_main) {
			struct kfs_seg_entry *old_se =
				&sbi->sit_entries[old_segno];

			old_se->ssa_csum = ssa_csum;
			old_se->seal_cp_ver = sbi->cp_ver;
			if (!sealed_seg_out && old_se->valid_blocks == 0) {
				old_se->state = KFS_SEG_PREFREE;
				spin_lock(&sbi->free_seg_lock);
				if (!test_and_set_bit(old_segno,
						sbi->free_info.prefree_segmap))
					sbi->free_info.prefree_segments++;
				sbi->free_info.prefree_cp_ver[old_segno] =
					sbi->cp_ver;
				spin_unlock(&sbi->free_seg_lock);
			} else {
				old_se->state = KFS_SEG_SEALED;
				if (sealed_seg_out)
					*sealed_seg_out = old_segno;
			}
			__set_bit(old_segno, sbi->dirty_sit_segmap);
		}

		spin_lock(&sbi->free_seg_lock);
		if (test_and_clear_bit(segno, sbi->free_info.free_segmap))
			sbi->free_info.free_segments--;
		if (test_and_clear_bit(segno, sbi->free_info.prefree_segmap)) {
			if (sbi->free_info.prefree_segments > 0)
				sbi->free_info.prefree_segments--;
			sbi->free_info.prefree_cp_ver[segno] = 0;
		}
		spin_unlock(&sbi->free_seg_lock);

		sbi->sit_entries[segno].state = KFS_SEG_ACTIVE;
		sbi->sit_entries[segno].seg_type = head;
		sbi->sit_entries[segno].valid_blocks = 0;
		sbi->sit_entries[segno].ssa_csum = 0;
		sbi->sit_entries[segno].seal_cp_ver = 0;
		memset(sbi->sit_entries[segno].valid_bitmap, 0,
		       KFS_SIT_BITMAP_BYTES);
		__set_bit(segno, sbi->dirty_sit_segmap);
		up_write(&sbi->sit_rwsem);
		return 0;
	}

	if (off + 1 > cs->next_blkoff)
		cs->next_blkoff = off + 1;
	mutex_unlock(&cs->alloc_mutex);
	return 0;
}

static void kfs_rfr_finalize_sealed_seg(struct kfs_sb_info *sbi, u64 segno)
{
	struct kfs_seg_entry *se;

	if (segno >= sbi->segment_count_main)
		return;

	down_write(&sbi->sit_rwsem);
	se = &sbi->sit_entries[segno];
	if (se->state == KFS_SEG_SEALED && se->valid_blocks == 0) {
		se->state = KFS_SEG_PREFREE;
		spin_lock(&sbi->free_seg_lock);
		if (!test_and_set_bit(segno, sbi->free_info.prefree_segmap))
			sbi->free_info.prefree_segments++;
		sbi->free_info.prefree_cp_ver[segno] = sbi->cp_ver;
		spin_unlock(&sbi->free_seg_lock);
		__set_bit(segno, sbi->dirty_sit_segmap);
	}
	up_write(&sbi->sit_rwsem);
}

static int kfs_rfr_claim_extent_array(struct kfs_sb_info *sbi, u64 ino,
				      const struct kfs_extent *exts,
				      u16 count, u8 ssa_type)
{
	u16 i;

	for (i = 0; i < count; i++) {
		u64 lblk = le64_to_cpu(exts[i].logical_blk);
		u64 pblk = le64_to_cpu(exts[i].physical_blk);
		u32 len = le32_to_cpu(exts[i].len);
		u32 j;

		if (pblk == KFS_NULL_BLKADDR || pblk == KFS_NEW_BLKADDR ||
		    len == 0)
			continue;

		if (!kfs_is_valid_main_blk(sbi, pblk))
			continue;

		for (j = 0; j < len; j++) {
			int err;

			if (!kfs_is_valid_main_blk(sbi, pblk + j))
				break;
			err = kfs_rfr_claim_block(sbi, pblk + j, ino, lblk + j,
						  ssa_type, CURSEG_WARM_DATA);
			if (err)
				return err;
		}
	}

	return 0;
}

static struct kfs_rfr_tx *kfs_rfr_find_or_add_tx(struct list_head *tx_list,
						 u64 tx_id)
{
	struct kfs_rfr_tx *tx;

	list_for_each_entry(tx, tx_list, list) {
		if (tx->tx_id == tx_id)
			return tx;
	}

	tx = kzalloc(sizeof(*tx), GFP_KERNEL);
	if (!tx)
		return NULL;

	tx->tx_id = tx_id;
	INIT_LIST_HEAD(&tx->blks);
	list_add_tail(&tx->list, tx_list);
	return tx;
}

static int kfs_rfr_walk_head(struct kfs_sb_info *sbi, enum kfs_curseg_type head,
			     struct xarray *visited, struct list_head *tx_list,
			     struct kfs_rfr_head_end *head_end)
{
	u64 segno = le64_to_cpu(sbi->ckpt->curseg[head].segno);
	u16 off = le16_to_cpu(sbi->ckpt->curseg[head].next_blkoff);
	u64 max_steps = min_t(u64,
			      sbi->segment_count_main <<
			      KFS_BLOCKS_PER_SEG_SHIFT,
			      1ULL << 20);
	u64 blkaddr, steps = 0;
	void *buf;
	int err = 0;

	if (segno >= sbi->segment_count_main || off >= KFS_BLOCKS_PER_SEG)
		return 0;

	buf = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	blkaddr = kfs_seg_to_blkaddr(sbi, segno) + off;

	while (kfs_is_valid_main_blk(sbi, blkaddr) && steps < max_steps) {
		const struct kfs_meta_hdr *hdr = buf;
		u16 blk_type, flags;
		u64 next_blkaddr, tx_id;
		u32 tx_seq, tx_total;

		/* Cycle guard against corrupt self-referencing next_blkaddr. */
		if (xa_load(visited, blkaddr))
			break;
		err = xa_err(xa_store(visited, blkaddr, xa_mk_value(1),
				      GFP_KERNEL));
		if (err)
			break;

		if (kfs_read_data_blk(sbi, blkaddr, buf))
			break;

		if (!kfs_meta_verify(sbi->csum_seed, buf, 0, blkaddr))
			break;

		blk_type = le16_to_cpu(hdr->blk_type);
		if (blk_type == KFS_BLK_CP_SSA ||
		    !kfs_rfr_valid_node_type(blk_type))
			break;

		if (le64_to_cpu(hdr->cp_ver) != sbi->cp_ver)
			break;

		head_end->valid = true;
		head_end->last_blkaddr = blkaddr;

		next_blkaddr = le64_to_cpu(hdr->next_blkaddr);
		tx_id = le64_to_cpu(hdr->tx_id);
		flags = le16_to_cpu(hdr->flags);
		tx_seq = le32_to_cpu(hdr->tx_seq);
		tx_total = le32_to_cpu(hdr->tx_total);

		/*
		 * Do NOT terminate the chain walk on non-RFR (tx_id == 0) or
		 * already-checkpointed blocks; committed fsync transactions
		 * can sit behind them on the same active node curseg.
		 */
		if (tx_id > sbi->last_cp_tx_id) {
			struct kfs_rfr_tx *tx;
			struct kfs_rfr_blk *rb;

			tx = kfs_rfr_find_or_add_tx(tx_list, tx_id);
			if (!tx) {
				err = -ENOMEM;
				break;
			}

			rb = kzalloc(sizeof(*rb), GFP_KERNEL);
			if (!rb) {
				err = -ENOMEM;
				break;
			}
			rb->data = kmemdup(buf, KFS_BLOCK_SIZE, GFP_KERNEL);
			if (!rb->data) {
				kfree(rb);
				err = -ENOMEM;
				break;
			}

			rb->blkaddr = blkaddr;
			rb->owner_nid = le64_to_cpu(hdr->owner_nid);
			rb->tx_seq = tx_seq;
			rb->blk_type = blk_type;
			rb->flags = flags;
			rb->head = head;
			list_add_tail(&rb->list, &tx->blks);
			tx->nr_blks++;

			if (flags & KFS_META_TX_COMMIT) {
				if (tx->has_commit || tx_total == 0) {
					tx->malformed = true;
				} else {
					tx->has_commit = true;
					tx->tx_total = tx_total;
				}
			}
		}

		/*
		 * Follow next_blkaddr only on a writer-legal node-head hop.
		 * An illegal jump (sealed data segment, foreign ACTIVE head,
		 * skipped offset, non-block-0 wrap) stops the chain here so
		 * last_blkaddr stays inside a segment this head already owns
		 * or legitimately opened.
		 */
		if (kfs_is_valid_main_blk(sbi, next_blkaddr)) {
			u64 next_segno = kfs_blkaddr_to_seg(sbi, next_blkaddr);
			u8 next_state;

			down_read(&sbi->sit_rwsem);
			next_state = sbi->sit_entries[next_segno].state;
			up_read(&sbi->sit_rwsem);
			if (!kfs_rfr_node_hop_ok(sbi->main_blkaddr,
						 sbi->segment_count_main,
						 blkaddr, next_blkaddr,
						 next_state))
				break;
		}

		blkaddr = next_blkaddr;
		steps++;
	}

	kfree(buf);
	return err;
}

static bool kfs_ext_array_has_pblk(const struct kfs_extent *exts, u16 count,
				   u64 pblk)
{
	u16 i;

	for (i = 0; i < count; i++) {
		u64 start = le64_to_cpu(exts[i].physical_blk);
		u32 len = le32_to_cpu(exts[i].len);

		if (start == KFS_NULL_BLKADDR || start == KFS_NEW_BLKADDR ||
		    len == 0)
			continue;
		if (pblk >= start && pblk < start + len)
			return true;
	}
	return false;
}

static bool kfs_ext_array_has_csum_nid(const struct kfs_extent *exts, u16 count,
				       u64 csum_nid)
{
	u16 i;

	for (i = 0; i < count; i++) {
		if (!(le16_to_cpu(exts[i].flags) & KFS_EXT_CSUM_VALID))
			continue;
		if (kfs_nid_gen_nid(le64_to_cpu(exts[i].csum_nid_gen)) ==
		    csum_nid)
			return true;
	}
	return false;
}

/*
 * When RFR replays an updated inode or leaf extent node that overwrote or
 * truncated earlier blocks from the prior checkpoint, invalidate displaced
 * physical data blocks (and unreferenced KFS_BLK_CSUM nodes when the full
 * inline extent array is visible) so SIT and NIT stay exact.
 */
static void kfs_rfr_release_replaced_extents(struct kfs_sb_info *sbi, u64 ino,
					     const struct kfs_extent *old_exts,
					     u16 old_cnt,
					     const struct kfs_extent *new_exts,
					     u16 new_cnt, bool free_csums)
{
	u16 i;

	for (i = 0; i < old_cnt; i++) {
		u64 pblk = le64_to_cpu(old_exts[i].physical_blk);
		u32 len = le32_to_cpu(old_exts[i].len);
		u32 j;

		if (pblk != KFS_NULL_BLKADDR && pblk != KFS_NEW_BLKADDR &&
		    len > 0 && kfs_is_valid_main_blk(sbi, pblk)) {
			for (j = 0; j < len; j++) {
				if (!kfs_is_valid_main_blk(sbi, pblk + j))
					break;
				if (!kfs_ext_array_has_pblk(new_exts, new_cnt,
							    pblk + j))
					kfs_invalidate_block(sbi, pblk + j);
			}
		}

		if (free_csums &&
		    (le16_to_cpu(old_exts[i].flags) & KFS_EXT_CSUM_VALID)) {
			u64 cnid = kfs_nid_gen_nid(
					le64_to_cpu(old_exts[i].csum_nid_gen));
			struct kfs_nit_cache_entry cne;

			if (cnid >= KFS_FIRST_FREE_NID &&
			    !kfs_ext_array_has_csum_nid(new_exts, new_cnt,
							cnid) &&
			    kfs_nit_lookup(sbi, cnid, &cne) == 0 &&
			    cne.ino == ino &&
			    cne.blk_addr != KFS_NULL_BLKADDR) {
				kfs_invalidate_block(sbi, cne.blk_addr);
				kfs_nid_free(sbi, cnid);
			}
		}
	}
}

static bool kfs_inode_inline_exts(const struct kfs_inode *raw,
				  const struct kfs_extent **exts_out,
				  u16 *cnt_out)
{
	u64 iflags = le64_to_cpu(raw->flags);
	u16 ext_depth = le16_to_cpu(raw->ext_depth);
	u16 ext_count = le16_to_cpu(raw->ext_count);
	u32 xattr_len = le32_to_cpu(raw->inline_xattr_len);
	u32 max_exts;

	if (ext_depth != 0 || xattr_len > KFS_INODE_PAYLOAD_SIZE)
		return false;
	if (iflags & (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY))
		return false;

	max_exts = (KFS_INODE_PAYLOAD_SIZE - xattr_len) /
		   sizeof(struct kfs_extent);
	if (ext_count > max_exts)
		return false;

	*exts_out = (const struct kfs_extent *)raw->payload;
	*cnt_out = ext_count;
	return true;
}

/*
 * Resolve the true owning inode number for auxiliary node blocks that do not
 * embed owner_ino on disk (KFS_BLK_CSUM and KFS_BLK_XATTR) by inspecting the
 * KFS_BLK_INODE and leaf KFS_BLK_EXT_NODE blocks in the same committed tx.
 */
static u64 kfs_rfr_resolve_aux_owner(const struct kfs_rfr_tx *tx, u64 nid,
				     u16 blk_type)
{
	u64 single_ino = 0;
	u32 inode_cnt = 0;
	u32 seq;

	if (!tx || !tx->ordered || nid == KFS_INVALID_NID)
		return 0;

	for (seq = 0; seq < tx->tx_total; seq++) {
		const struct kfs_rfr_blk *b = tx->ordered[seq];

		if (b->blk_type == KFS_BLK_INODE) {
			const struct kfs_inode *raw = b->data;
			u64 ino = le64_to_cpu(raw->ino);

			if (blk_type == KFS_BLK_XATTR &&
			    kfs_nid_gen_nid(le64_to_cpu(raw->xattr_nid_gen)) ==
			    nid)
				return ino;

			if (blk_type == KFS_BLK_CSUM) {
				const struct kfs_extent *exts = NULL;
				u16 cnt = 0;

				if (kfs_inode_inline_exts(raw, &exts, &cnt) &&
				    kfs_ext_array_has_csum_nid(exts, cnt, nid))
					return ino;
			}

			if (inode_cnt == 0)
				single_ino = ino;
			else if (single_ino != ino)
				single_ino = 0;
			inode_cnt++;
		} else if (blk_type == KFS_BLK_CSUM &&
			   b->blk_type == KFS_BLK_EXT_NODE) {
			const struct kfs_ext_node *en = b->data;

			if (le16_to_cpu(en->nhdr.level) == 0) {
				u16 entries = min_t(u16,
					le16_to_cpu(en->nhdr.entries),
					KFS_EXT_LEAF_MAX);

				if (kfs_ext_array_has_csum_nid(en->body.leaf,
							       entries, nid))
					return le64_to_cpu(en->nhdr.owner_ino);
			}
		}
	}

	return single_ino;
}

static int kfs_rfr_replay_node_blk(struct kfs_sb_info *sbi,
				   const struct kfs_rfr_tx *tx,
				   const struct kfs_rfr_blk *rb,
				   struct list_head *rfr_orphans)
{
	struct kfs_nit_cache_entry old_ne;
	void *old_buf = NULL;
	u64 nid = rb->owner_nid;
	u64 ino = 0, old_blk = KFS_NULL_BLKADDR;
	u32 gen = 0;
	bool is_new = false;
	int err;

	if (rb->blk_type == KFS_BLK_INODE) {
		const struct kfs_inode *raw = rb->data;

		ino = le64_to_cpu(raw->ino);
		if (nid == 0)
			nid = ino;
	} else if (rb->blk_type == KFS_BLK_EXT_NODE) {
		const struct kfs_ext_node *en = rb->data;

		ino = le64_to_cpu(en->nhdr.owner_ino);
	} else if (rb->blk_type == KFS_BLK_CSUM ||
		   rb->blk_type == KFS_BLK_XATTR) {
		ino = kfs_rfr_resolve_aux_owner(tx, nid, rb->blk_type);
	}

	if (nid < KFS_ROOT_INO || nid >= sbi->max_nid)
		return 0;

	if (kfs_nit_lookup(sbi, nid, &old_ne) == 0) {
		bool was_prefree = old_ne.prefree ||
				   (old_ne.flags & KFS_NIT_FLAG_PREFREE) != 0;

		old_blk = old_ne.blk_addr;
		/*
		 * A NID recorded as PREFREE in the loaded CP was recycled in
		 * memory after that CP committed, bumping its 16-bit gen by 1.
		 */
		gen = was_prefree ? ((old_ne.gen + 1U) & KFS_NID_GEN_MASK) :
				    old_ne.gen;
		if (ino == 0)
			ino = (!was_prefree && old_ne.ino) ? old_ne.ino : nid;
		is_new = (old_blk == KFS_NULL_BLKADDR) || was_prefree;
	} else {
		is_new = true;
		if (ino == 0)
			ino = nid;
	}

	/* Snapshot superseded inode/leaf node to invalidate overwritten blocks. */
	if (old_blk != KFS_NULL_BLKADDR && old_blk != rb->blkaddr &&
	    (rb->blk_type == KFS_BLK_INODE ||
	     rb->blk_type == KFS_BLK_EXT_NODE)) {
		old_buf = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
		if (old_buf) {
			if (kfs_read_data_blk(sbi, old_blk, old_buf) ||
			    !kfs_meta_verify(sbi->csum_seed, old_buf,
					     rb->blk_type, old_blk)) {
				kfree(old_buf);
				old_buf = NULL;
			}
		}
	}

	if (old_blk != KFS_NULL_BLKADDR && old_blk != rb->blkaddr)
		kfs_invalidate_block(sbi, old_blk);

	err = kfs_rfr_claim_block(sbi, rb->blkaddr, nid, 0, KFS_SSA_TYPE_NODE,
				  rb->head);
	if (err)
		goto out_free_old;

	err = kfs_nit_update(sbi, nid, ino, rb->blkaddr, gen, 0);
	if (err)
		goto out_free_old;

	/* kfs_nit_update() already incremented valid_node_count for new NIDs. */
	if (is_new) {
		if (rb->blk_type == KFS_BLK_INODE)
			atomic64_inc(&sbi->valid_inode_count);
		if (nid >= sbi->next_free_nid)
			sbi->next_free_nid = (nid + 1 < sbi->max_nid) ?
					     (nid + 1) : KFS_FIRST_FREE_NID;
	}

	/* Drop any cached folio for nid so subsequent reads fetch replayed data. */
	truncate_inode_pages_range(sbi->node_inode->i_mapping,
				   (loff_t)nid << PAGE_SHIFT,
				   (((loff_t)nid + 1) << PAGE_SHIFT) - 1);

	/* Claim data/dir extents referenced by replayed inode or leaf node. */
	if (rb->blk_type == KFS_BLK_INODE) {
		const struct kfs_inode *raw = rb->data;
		const struct kfs_extent *new_exts = NULL, *old_exts = NULL;
		u16 new_cnt = 0, old_cnt = 0;
		bool new_inline_ext = kfs_inode_inline_exts(raw, &new_exts,
							    &new_cnt);

		if (old_buf && new_inline_ext &&
		    kfs_inode_inline_exts(old_buf, &old_exts, &old_cnt) &&
		    old_cnt > 0) {
			kfs_rfr_release_replaced_extents(sbi, ino, old_exts,
							 old_cnt, new_exts,
							 new_cnt, true);
		}

		if (new_inline_ext && new_cnt > 0) {
			u8 ssa_type = S_ISDIR(le32_to_cpu(raw->mode)) ?
				      KFS_SSA_TYPE_DIR : KFS_SSA_TYPE_DATA;

			err = kfs_rfr_claim_extent_array(sbi, ino, new_exts,
							 new_cnt, ssa_type);
			if (err)
				goto out_free_old;
		}

		if (le32_to_cpu(raw->nlink) == 0 && ino >= KFS_FIRST_FREE_NID) {
			struct kfs_rfr_orphan_node *on;

			on = kmalloc(sizeof(*on), GFP_KERNEL);
			if (on) {
				on->ino = ino;
				list_add_tail(&on->list, rfr_orphans);
			}
		}
	} else if (rb->blk_type == KFS_BLK_EXT_NODE) {
		const struct kfs_ext_node *en = rb->data;

		if (le16_to_cpu(en->nhdr.level) == 0) {
			u16 entries = min_t(u16,
					    le16_to_cpu(en->nhdr.entries),
					    KFS_EXT_LEAF_MAX);

			if (old_buf) {
				const struct kfs_ext_node *oen = old_buf;

				if (le16_to_cpu(oen->nhdr.level) == 0) {
					u16 ocnt = min_t(u16,
						le16_to_cpu(oen->nhdr.entries),
						KFS_EXT_LEAF_MAX);
					kfs_rfr_release_replaced_extents(sbi,
						ino, oen->body.leaf, ocnt,
						en->body.leaf, entries, false);
				}
			}

			err = kfs_rfr_claim_extent_array(sbi, ino,
							 en->body.leaf,
							 entries,
							 KFS_SSA_TYPE_DATA);
			if (err)
				goto out_free_old;
		}
	}

	err = 0;

out_free_old:
	kfree(old_buf);
	return err;
}

static int kfs_reclaim_orphan_ino(struct kfs_sb_info *sbi, u64 ino)
{
	struct kfs_nit_cache_entry ne;
	struct inode *inode;

	if (ino < KFS_FIRST_FREE_NID || ino >= sbi->max_nid)
		return 0;

	if (kfs_nit_lookup(sbi, ino, &ne) != 0 ||
	    ne.blk_addr == KFS_NULL_BLKADDR)
		return 0;

	inode = kfs_iget(sbi->sb, ino);
	if (IS_ERR(inode)) {
		int err = PTR_ERR(inode);

		if (err == -ENOMEM || err == -EIO)
			return err;
		pr_warn("kestrel (%s): skipping unreadable orphan ino %llu (%d)\n",
			sbi->sb->s_id, ino, err);
		return 0;
	}

	/*
	 * Dropping the sole VFS reference with i_nlink == 0 invokes
	 * kfs_evict_inode(), truncating all extents and freeing the NID.
	 */
	clear_nlink(inode);
	kfs_remove_orphan(sbi, inode);
	iput(inode);
	return 0;
}

int kfs_recover_rfr(struct kfs_sb_info *sbi)
{
	struct xarray visited;
	LIST_HEAD(tx_list);
	LIST_HEAD(rfr_orphans);
	struct kfs_rfr_tx *tx, *tx_tmp;
	struct kfs_rfr_tx **valid_txs = NULL;
	struct kfs_rfr_orphan_node *on, *on_tmp;
	struct kfs_rfr_head_end hot_end = {}, warm_end = {};
	u64 sealed_hot_seg = U64_MAX, sealed_warm_seg = U64_MAX;
	u32 valid_cnt = 0, i;
	int err;

	/* Stack xarray must use xa_init() so Lockdep uses a static key. */
	xa_init(&visited);

	err = kfs_rfr_walk_head(sbi, CURSEG_HOT_NODE, &visited, &tx_list,
				&hot_end);
	if (err)
		goto out_cleanup;

	if (sbi->active_heads >= 4) {
		err = kfs_rfr_walk_head(sbi, CURSEG_WARM_NODE, &visited,
					&tx_list, &warm_end);
		if (err)
			goto out_cleanup;
	}

	/* Keep only complete transactions containing [0 .. tx_total - 1]. */
	list_for_each_entry(tx, &tx_list, list) {
		struct kfs_rfr_blk *rb;
		bool complete = true;

		if (tx->malformed || !tx->has_commit || tx->tx_total == 0 ||
		    tx->nr_blks != tx->tx_total)
			continue;

		tx->ordered = kcalloc(tx->tx_total, sizeof(*tx->ordered),
				      GFP_KERNEL);
		if (!tx->ordered) {
			err = -ENOMEM;
			goto out_cleanup;
		}

		list_for_each_entry(rb, &tx->blks, list) {
			if (rb->tx_seq >= tx->tx_total ||
			    tx->ordered[rb->tx_seq] != NULL) {
				complete = false;
				break;
			}
			tx->ordered[rb->tx_seq] = rb;
		}

		if (complete) {
			for (i = 0; i < tx->tx_total; i++) {
				if (!tx->ordered[i]) {
					complete = false;
					break;
				}
			}
		}

		if (complete) {
			valid_cnt++;
		} else {
			kfree(tx->ordered);
			tx->ordered = NULL;
		}
	}

	/*
	 * Advance node curseg cursors to the physical log tail ONCE before
	 * replaying transactions so out-of-order tx_ids across a segment roll
	 * never bounce a curseg cursor backwards; blocks in the outgoing
	 * segment patch its sealed Region 4 SSA via kfs_rfr_claim_block().
	 */
	if (hot_end.valid) {
		err = kfs_rfr_advance_node_head(sbi, CURSEG_HOT_NODE,
						hot_end.last_blkaddr,
						&sealed_hot_seg);
		if (err)
			goto out_cleanup;
	}
	if (warm_end.valid) {
		err = kfs_rfr_advance_node_head(sbi, CURSEG_WARM_NODE,
						warm_end.last_blkaddr,
						&sealed_warm_seg);
		if (err)
			goto out_cleanup;
	}

	if (valid_cnt == 0)
		goto out_finalize_segs;

	valid_txs = kmalloc_array(valid_cnt, sizeof(*valid_txs), GFP_KERNEL);
	if (!valid_txs) {
		err = -ENOMEM;
		goto out_cleanup;
	}

	i = 0;
	list_for_each_entry(tx, &tx_list, list) {
		if (tx->ordered)
			valid_txs[i++] = tx;
	}

	sort(valid_txs, valid_cnt, sizeof(*valid_txs), kfs_rfr_tx_cmp, NULL);

	for (i = 0; i < valid_cnt; i++) {
		u32 seq;

		tx = valid_txs[i];
		if ((s64)tx->tx_id > atomic64_read(&sbi->next_tx_id))
			atomic64_set(&sbi->next_tx_id, tx->tx_id);

		for (seq = 0; seq < tx->tx_total; seq++) {
			struct kfs_rfr_blk *rb = tx->ordered[seq];

			if (rb->blk_type == KFS_BLK_TX_DENTRY) {
				const struct kfs_tx_dentry_rec *rec = rb->data;

				err = kfs_replay_dentry_rec(sbi, rec);
				if (err)
					goto out_cleanup;
			} else if (rb->blk_type == KFS_BLK_DIR) {
				err = kfs_rfr_claim_block(sbi, rb->blkaddr,
							  rb->owner_nid, 0,
							  KFS_SSA_TYPE_DIR,
							  rb->head);
				if (err)
					goto out_cleanup;
			} else {
				err = kfs_rfr_replay_node_blk(sbi, tx, rb,
							      &rfr_orphans);
				if (err)
					goto out_cleanup;
			}
		}
	}

	/* Reclaim any unlinked (nlink == 0) inodes surfaced by RFR replay. */
	list_for_each_entry(on, &rfr_orphans, list) {
		struct kfs_nit_cache_entry ne;
		struct inode *inode;

		if (kfs_nit_lookup(sbi, on->ino, &ne) != 0 ||
		    ne.blk_addr == KFS_NULL_BLKADDR)
			continue;

		inode = kfs_iget(sbi->sb, on->ino);
		if (IS_ERR(inode))
			continue;
		if (inode->i_nlink == 0) {
			kfs_remove_orphan(sbi, inode);
			iput(inode);
		} else {
			iput(inode);
		}
	}

	pr_info("kestrel (%s): RFR replayed %u committed transactions (last tx_id=%lld)\n",
		sbi->sb->s_id, valid_cnt, atomic64_read(&sbi->next_tx_id));

out_finalize_segs:
	kfs_rfr_finalize_sealed_seg(sbi, sealed_hot_seg);
	kfs_rfr_finalize_sealed_seg(sbi, sealed_warm_seg);

	err = 0;

out_cleanup:
	kfree(valid_txs);
	list_for_each_entry_safe(on, on_tmp, &rfr_orphans, list) {
		list_del(&on->list);
		kfree(on);
	}
	list_for_each_entry_safe(tx, tx_tmp, &tx_list, list) {
		struct kfs_rfr_blk *rb, *rb_tmp;

		list_for_each_entry_safe(rb, rb_tmp, &tx->blks, list) {
			list_del(&rb->list);
			kfree(rb->data);
			kfree(rb);
		}
		kfree(tx->ordered);
		list_del(&tx->list);
		kfree(tx);
	}
	xa_destroy(&visited);
	return err;
}

int kfs_recover_orphans(struct kfs_sb_info *sbi)
{
	u32 orphan_blks = le32_to_cpu(sbi->ckpt->orphan_blocks);
	u32 pack_blks = le32_to_cpu(sbi->ckpt->pack_blocks);
	u64 half_blks = (u64)(sbi->segment_count_cp / 2) <<
			KFS_BLOCKS_PER_SEG_SHIFT;
	u64 pack_base = sbi->cp_blkaddr + ((sbi->cp_ver & 1) ? half_blks : 0ULL);
	u64 orphan_start;
	struct kfs_cp_orphan *obuf;
	u32 i, reclaimed = 0;
	int err = 0;

	if (orphan_blks == 0)
		return 0;
	if (pack_blks < orphan_blks + 2U)
		return -EINVAL;

	obuf = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!obuf)
		return -ENOMEM;

	/* CP_ORPHAN blocks sit directly before the CP_FTR block. */
	orphan_start = pack_base + pack_blks - 1U - orphan_blks;

	for (i = 0; i < orphan_blks; i++) {
		u64 addr = orphan_start + i;
		u32 cnt, j;

		err = kfs_read_meta_blk(sbi, addr, obuf);
		if (err)
			goto out_free;

		if (!kfs_meta_verify(sbi->csum_seed, obuf, KFS_BLK_CP_ORPHAN,
				     addr)) {
			kfs_handle_error(sbi,
					 "corrupt CP_ORPHAN block at %llu",
					 addr);
			err = -EIO;
			goto out_free;
		}

		cnt = min_t(u32, le32_to_cpu(obuf->entry_count),
			    KFS_ORPHANS_PER_BLOCK);
		for (j = 0; j < cnt; j++) {
			u64 ino = le64_to_cpu(obuf->inos[j]);

			err = kfs_reclaim_orphan_ino(sbi, ino);
			if (err)
				goto out_free;
			reclaimed++;
		}
	}

	if (reclaimed > 0)
		pr_info("kestrel (%s): reclaimed %u orphan inodes\n",
			sbi->sb->s_id, reclaimed);

out_free:
	kfree(obuf);
	return err;
}
