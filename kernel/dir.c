// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS directories (inline + SipHash MLHT), VFS namei, symlinks, and
 * idempotent RFR dentry transaction replay.
 *
 * On-disk invariants:
 * - "." and ".." are NEVER stored in directory slots; iterate_shared()
 *   synthesizes them at ctx->pos 0 and 1 via dir_emit_dots(), and child
 *   entries start at ctx->pos >= 2. Cross-directory rename updates ".."
 *   atomically by updating child_dir->i_parent_ino.
 * - Inline directories live in kfs_inode.payload[0 .. 3840 - i_inline_xattr_len
 *   - 1], preserving tail inline xattrs on every update and on promotion to
 *   dir_depth == 1 MLHT.
 * - MLHT directories map 4 KiB KFS_BLK_DIR blocks through the directory
 *   inode's extent tree: level d (0 <= d < dir_depth) owns 2^d buckets at
 *   logical block ((1ULL << d) - 1) + ((hash + probe) & ((1U << d) - 1))
 *   for probe in {0, 1}.
 */

#include <linux/fs.h>
#include <linux/math64.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "kfs.h"

#define KFS_DIR_INLINE_MAX_SLOTS	158U
#define KFS_DIR_MLHT_MAX_DEPTH		16U
#define KFS_DIR_BLOOM_BITS		(KFS_DIR_BLOOM_BYTES * 8U)
#define KFS_DIR_BLOOM_MASK		(KFS_DIR_BLOOM_BITS - 1U)
#define KFS_LINK_MAX			65000U

static inline u8 kfs_mode_to_ftype(umode_t mode)
{
	return fs_umode_to_ftype(mode);
}

static inline unsigned char kfs_ftype_to_dtype(u8 ftype)
{
	if (ftype >= KFS_FT_MAX)
		return DT_UNKNOWN;
	return fs_ftype_to_dtype(ftype);
}

static inline u16 kfs_dir_name_slots(size_t name_len)
{
	return (u16)DIV_ROUND_UP(name_len, KFS_DIR_SLOT_LEN);
}

static inline bool kfs_dir_bit_test(const u8 *bm, u16 bit)
{
	return (bm[bit >> 3] & (1U << (bit & 7))) != 0;
}

static inline void kfs_dir_bit_set(u8 *bm, u16 bit)
{
	bm[bit >> 3] |= (u8)(1U << (bit & 7));
}

static inline void kfs_dir_bit_clear(u8 *bm, u16 bit)
{
	bm[bit >> 3] &= (u8)~(1U << (bit & 7));
}

static inline u64 kfs_dir_bucket_lblock(u32 level, u32 hash, u32 probe)
{
	u64 buckets = 1ULL << level;

	return (buckets - 1) + (((u64)hash + probe) & (buckets - 1));
}

/*
 * 256-byte (2048-bit) per-directory negative-lookup bloom filter.
 * Three independent bit positions derived from the 32-bit SipHash code.
 */
static inline void kfs_bloom_positions(u32 hash, u16 pos[3])
{
	pos[0] = (u16)(hash & KFS_DIR_BLOOM_MASK);
	pos[1] = (u16)((hash >> 11) & KFS_DIR_BLOOM_MASK);
	pos[2] = (u16)(((hash >> 22) ^ ((hash * 0x9e3779b1U) >> 21)) &
		       KFS_DIR_BLOOM_MASK);
}

static inline void kfs_bloom_set(u8 *bloom, u32 hash)
{
	u16 pos[3];
	int i;

	kfs_bloom_positions(hash, pos);
	for (i = 0; i < 3; i++)
		bloom[pos[i] >> 3] |= (u8)(1U << (pos[i] & 7));
}

static inline bool kfs_bloom_may_contain(const u8 *bloom, u32 hash)
{
	u16 pos[3];
	int i;

	kfs_bloom_positions(hash, pos);
	for (i = 0; i < 3; i++) {
		if (!(bloom[pos[i] >> 3] & (1U << (pos[i] & 7))))
			return false;
	}
	return true;
}

void kfs_dir_bloom_invalidate(struct kfs_inode_info *ki)
{
	/*
	 * Never kfree(ki->dir_bloom) here because concurrent readers under
	 * inode_lock_shared may observe the pointer; kfs_free_inode() owns
	 * freeing it on inode teardown.
	 */
	WRITE_ONCE(ki->dir_bloom_valid, false);
}

/* Slot-array helpers shared by inline directories and 4 KiB KFS_BLK_DIR. */
static int kfs_dir_find_free_run(const u8 *bm, u16 nr_slots, u16 need)
{
	u16 run = 0, start = 0, i;

	for (i = 0; i < nr_slots; i++) {
		if (!kfs_dir_bit_test(bm, i)) {
			if (run == 0)
				start = i;
			run++;
			if (run >= need)
				return start;
		} else {
			run = 0;
		}
	}
	return -1;
}

static u16 kfs_dir_max_contig_free(const u8 *bm, u16 nr_slots)
{
	u16 best = 0, run = 0, i;

	for (i = 0; i < nr_slots; i++) {
		if (!kfs_dir_bit_test(bm, i)) {
			run++;
			if (run > best)
				best = run;
		} else {
			run = 0;
		}
	}
	return best;
}

static int kfs_dir_scan_slots(const u8 *bm, const struct kfs_dir_slot *slots,
			      const u8 (*names)[KFS_DIR_SLOT_LEN], u16 nr_slots,
			      u32 hash, const struct qstr *name)
{
	u16 idx = 0;

	while (idx < nr_slots) {
		u16 nlen, nslots;

		if (!kfs_dir_bit_test(bm, idx)) {
			idx++;
			continue;
		}

		nlen = le16_to_cpu(slots[idx].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN) {
			idx++;
			continue;
		}

		nslots = kfs_dir_name_slots(nlen);
		if (idx + nslots > nr_slots)
			break;

		if (le32_to_cpu(slots[idx].hash_code) == hash &&
		    nlen == name->len &&
		    memcmp(&names[idx][0], name->name, nlen) == 0)
			return idx;

		idx += nslots;
	}

	return -1;
}

static void kfs_dir_write_slot(u8 *bm, struct kfs_dir_slot *slots,
			       u8 (*names)[KFS_DIR_SLOT_LEN], u16 idx,
			       u64 ino, u32 hash, const struct qstr *name,
			       u8 ftype)
{
	u16 nslots = kfs_dir_name_slots(name->len);
	u16 i;

	memset(&slots[idx], 0, (size_t)nslots * sizeof(struct kfs_dir_slot));
	memset(&names[idx][0], 0, (size_t)nslots * KFS_DIR_SLOT_LEN);

	slots[idx].ino = cpu_to_le64(ino);
	slots[idx].hash_code = cpu_to_le32(hash);
	slots[idx].name_len = cpu_to_le16(name->len);
	slots[idx].file_type = ftype;
	slots[idx].reserved = 0;
	memcpy(&names[idx][0], name->name, name->len);

	for (i = 0; i < nslots; i++)
		kfs_dir_bit_set(bm, idx + i);
}

static void kfs_dir_clear_slot(u8 *bm, struct kfs_dir_slot *slots,
			       u8 (*names)[KFS_DIR_SLOT_LEN],
			       u16 idx, u16 nslots)
{
	u16 i;

	for (i = 0; i < nslots; i++)
		kfs_dir_bit_clear(bm, idx + i);

	memset(&slots[idx], 0, (size_t)nslots * sizeof(struct kfs_dir_slot));
	memset(&names[idx][0], 0, (size_t)nslots * KFS_DIR_SLOT_LEN);
}

static int kfs_inline_dir_layout(struct kfs_sb_info *sbi, struct inode *dir,
				 u8 *payload,
				 struct kfs_inline_dir_hdr **hdr_out,
				 struct kfs_dir_slot **slots_out,
				 u8 (**names_out)[KFS_DIR_SLOT_LEN],
				 u16 *nr_slots_out)
{
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_inline_dir_hdr *hdr;
	size_t front_cap, need;
	u16 nr_slots;

	if (ki->i_inline_xattr_len > KFS_INLINE_XATTR_MAX ||
	    ki->i_inline_xattr_len > KFS_INODE_PAYLOAD_SIZE)
		goto corrupt;

	front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
	if (front_cap < sizeof(*hdr))
		goto corrupt;

	hdr = (struct kfs_inline_dir_hdr *)payload;
	nr_slots = le16_to_cpu(hdr->nr_slots);
	need = sizeof(*hdr) + (size_t)nr_slots *
	       (sizeof(struct kfs_dir_slot) + KFS_DIR_SLOT_LEN);
	if (nr_slots == 0 || nr_slots > KFS_DIR_INLINE_MAX_SLOTS ||
	    need > front_cap)
		goto corrupt;

	*hdr_out = hdr;
	*slots_out = (struct kfs_dir_slot *)(payload + sizeof(*hdr));
	*names_out = (u8 (*)[KFS_DIR_SLOT_LEN])(payload + sizeof(*hdr) +
			(size_t)nr_slots * sizeof(struct kfs_dir_slot));
	*nr_slots_out = nr_slots;
	return 0;

corrupt:
	kfs_handle_error(sbi,
			 "corrupt inline dir layout on ino %llu (xattr_len=%u)",
			 (u64)dir->i_ino, ki->i_inline_xattr_len);
	return -EUCLEAN;
}

static void kfs_dir_block_init_empty(struct kfs_dir_block *blk)
{
	memset(blk, 0, sizeof(*blk));
	blk->valid_slots = 0;
	blk->free_slots = cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK);
	blk->max_contig_free = cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK);
}

/*
 * Read and verify one 4 KiB KFS_BLK_DIR bucket mapped at logical block lblock.
 * Returns -ENOENT if the bucket has not been allocated yet (extent hole).
 */
static int kfs_dir_read_blk(struct inode *dir, u64 lblock,
			    struct kfs_dir_block *blk)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_ext_map map;
	u64 phys_blk;
	int err;

	err = kfs_ext_lookup(dir, lblock, &map);
	if (err)
		return err;

	if (map.physical_blk == KFS_NULL_BLKADDR)
		return -ENOENT;

	err = kfs_ext_map_pblk(sbi, &map, lblock, &phys_blk);
	if (err) {
		kfs_handle_error(sbi,
				 "extent map mismatch on dir ino %llu lblock %llu (map %llu+%u pblk %llu)",
				 (u64)dir->i_ino, lblock, map.logical_blk, map.len,
				 map.physical_blk);
		return err == -ENOENT ? -EUCLEAN : err;
	}

	err = kfs_read_data_blk(sbi, phys_blk, blk);
	if (err)
		return err;

	if (!kfs_meta_verify(sbi->csum_seed, blk, KFS_BLK_DIR, phys_blk) ||
	    le64_to_cpu(blk->hdr.owner_nid) != dir->i_ino) {
		kfs_handle_error(sbi,
				 "corrupt dir block on ino %llu lblock %llu phys %llu",
				 (u64)dir->i_ino, lblock, phys_blk);
		return -EUCLEAN;
	}

	return 0;
}

/*
 * CoW-write a modified KFS_BLK_DIR block to a fresh Main Area block and swap
 * its extent mapping. kfs_ext_insert() invalidates the superseded physical
 * block and updates dir->i_blocks internally.
 */
static int kfs_dir_cow_write_blk(struct inode *dir, u64 lblock,
				 struct kfs_dir_block *blk)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_ext_map map;
	enum kfs_curseg_type head;
	u64 new_phys;
	int err;

	head = kfs_select_data_head(sbi, dir, false);
	err = kfs_alloc_data_block(sbi, dir, lblock, head, &new_phys);
	if (err)
		return err;

	blk->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	blk->hdr.blk_type = cpu_to_le16(KFS_BLK_DIR);
	blk->hdr.flags = 0;
	blk->hdr.cp_ver = cpu_to_le64(sbi->cp_ver);
	blk->hdr.blk_addr = cpu_to_le64(new_phys);
	blk->hdr.next_blkaddr = 0;
	blk->hdr.owner_nid = cpu_to_le64(dir->i_ino);
	blk->hdr.tx_id = 0;
	blk->hdr.tx_seq = 0;
	blk->hdr.tx_total = 0;
	kfs_meta_set_csum(sbi->csum_seed, blk);

	err = kfs_write_data_blk(sbi, new_phys, blk, REQ_OP_WRITE);
	if (err) {
		kfs_invalidate_block(sbi, new_phys);
		return err;
	}

	memset(&map, 0, sizeof(map));
	map.logical_blk = lblock;
	map.physical_blk = new_phys;
	map.len = 1;

	err = kfs_ext_insert(dir, &map);
	if (err) {
		kfs_invalidate_block(sbi, new_phys);
		return err;
	}

	if (i_size_read(dir) < (loff_t)((lblock + 1) << KFS_BLOCK_SHIFT))
		i_size_write(dir, (loff_t)((lblock + 1) << KFS_BLOCK_SHIFT));

	return 0;
}

/*
 * Lazily scan all allocated MLHT buckets into a local 256-byte bitmap and
 * install it under ki->ext_rwsem write so concurrent lookup_shared() callers
 * never race on partial bloom state.
 */
static int kfs_dir_bloom_build(struct inode *dir)
{
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk;
	u8 local_bloom[KFS_DIR_BLOOM_BYTES];
	u64 total_blks, lblock;
	int err = 0;

	if (ki->i_dir_depth < 2 || ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH)
		return 0;

	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	memset(local_bloom, 0, sizeof(local_bloom));
	total_blks = (1ULL << ki->i_dir_depth) - 1;

	for (lblock = 0; lblock < total_blks; lblock++) {
		u16 idx = 0;

		err = kfs_dir_read_blk(dir, lblock, blk);
		if (err == -ENOENT) {
			err = 0;
			continue;
		}
		if (err)
			goto out_free;

		while (idx < KFS_DIR_SLOTS_PER_BLOCK) {
			u16 nlen, nslots;

			if (!kfs_dir_bit_test(blk->valid_bitmap, idx)) {
				idx++;
				continue;
			}
			nlen = le16_to_cpu(blk->slots[idx].name_len);
			if (nlen == 0 || nlen > KFS_NAME_LEN) {
				idx++;
				continue;
			}
			nslots = kfs_dir_name_slots(nlen);
			if (idx + nslots > KFS_DIR_SLOTS_PER_BLOCK)
				break;

			kfs_bloom_set(local_bloom,
				      le32_to_cpu(blk->slots[idx].hash_code));
			idx += nslots;
		}
	}

	down_write(&ki->ext_rwsem);
	if (!ki->dir_bloom_valid) {
		if (!ki->dir_bloom)
			ki->dir_bloom = kmalloc(KFS_DIR_BLOOM_BYTES, GFP_NOFS);
		if (ki->dir_bloom) {
			memcpy(ki->dir_bloom, local_bloom, KFS_DIR_BLOOM_BYTES);
			smp_store_release(&ki->dir_bloom_valid, true);
		}
	}
	up_write(&ki->ext_rwsem);

out_free:
	kfree(blk);
	return err;
}

int kfs_dir_init_empty(struct inode *dir, struct inode *parent)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_inline_dir_hdr *dhdr;
	size_t front_cap;
	u16 nr_slots;

	folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	raw = folio_address(folio);

	/*
	 * Reserve the default 256-byte inline xattr tail on fresh directories
	 * so security/user xattrs land inline without forcing an external node.
	 */
	if (ki->i_inline_xattr_len == 0) {
		struct kfs_xattr_hdr *xhdr;

		ki->i_inline_xattr_len = KFS_INLINE_XATTR_DEFAULT;
		ki->i_flags |= KFS_INODE_INLINE_XATTR;
		xhdr = (struct kfs_xattr_hdr *)(raw->payload +
			KFS_INODE_PAYLOAD_SIZE - KFS_INLINE_XATTR_DEFAULT);
		memset(xhdr, 0, KFS_INLINE_XATTR_DEFAULT);
		xhdr->magic = cpu_to_le32(KFS_MAGIC_XATTR);
	}

	front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
	nr_slots = (u16)((front_cap - sizeof(*dhdr)) /
			 (sizeof(struct kfs_dir_slot) + KFS_DIR_SLOT_LEN));
	if (nr_slots > KFS_DIR_INLINE_MAX_SLOTS)
		nr_slots = KFS_DIR_INLINE_MAX_SLOTS;

	memset(raw->payload, 0, front_cap);
	dhdr = (struct kfs_inline_dir_hdr *)raw->payload;
	dhdr->nr_slots = cpu_to_le16(nr_slots);
	dhdr->valid_slots = 0;
	dhdr->free_slots = cpu_to_le16(nr_slots);
	dhdr->reserved = 0;

	ki->i_parent_ino = parent ? parent->i_ino : dir->i_ino;
	ki->i_flags |= KFS_INODE_INLINE_DENTRY;
	ki->i_ext_depth = 0;
	ki->i_ext_count = 0;
	ki->i_dir_depth = 0;
	ki->i_dir_entries = 0;

	kfs_node_folio_put(folio, true);

	i_size_write(dir, front_cap);
	kfs_mark_inode_dirty_meta(dir);
	return 0;
}

/*
 * Promote a full inline directory to dir_depth == 1 MLHT.
 * Because max inline slots (158) < KFS_DIR_SLOTS_PER_BLOCK (166), every live
 * inline entry fits contiguously into level 0 (logical block 0) while keeping
 * the tail inline xattrs in kfs_inode.payload completely untouched.
 */
static int kfs_dir_promote_to_mlht(struct inode *dir)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk0;
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_inline_dir_hdr *dhdr;
	struct kfs_dir_slot *slots;
	u8 (*names)[KFS_DIR_SLOT_LEN];
	u8 *saved_front;
	size_t front_cap;
	u16 nr_slots, idx = 0, dst = 0;
	enum kfs_curseg_type head;
	struct kfs_ext_map map;
	u64 phys0;
	int err;

	if (ki->i_inline_xattr_len > KFS_INLINE_XATTR_MAX ||
	    ki->i_inline_xattr_len > KFS_INODE_PAYLOAD_SIZE)
		return -EUCLEAN;

	blk0 = kmalloc(sizeof(*blk0), GFP_NOFS);
	if (!blk0)
		return -ENOMEM;
	kfs_dir_block_init_empty(blk0);

	front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
	saved_front = kmalloc(front_cap, GFP_NOFS);
	if (!saved_front) {
		kfree(blk0);
		return -ENOMEM;
	}

	/* Phase 1: copy live inline entries into blk0, then drop node folio. */
	folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio)) {
		kfree(saved_front);
		kfree(blk0);
		return PTR_ERR(folio);
	}

	raw = folio_address(folio);
	err = kfs_inline_dir_layout(sbi, dir, raw->payload, &dhdr, &slots,
				    &names, &nr_slots);
	if (err) {
		kfs_node_folio_put(folio, false);
		kfree(saved_front);
		kfree(blk0);
		return err;
	}

	memcpy(saved_front, raw->payload, front_cap);

	while (idx < nr_slots) {
		struct qstr q;
		u16 nlen, nslots;

		if (!kfs_dir_bit_test(dhdr->valid_bitmap, idx)) {
			idx++;
			continue;
		}
		nlen = le16_to_cpu(slots[idx].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN) {
			idx++;
			continue;
		}
		nslots = kfs_dir_name_slots(nlen);
		if (idx + nslots > nr_slots ||
		    dst + nslots > KFS_DIR_SLOTS_PER_BLOCK) {
			kfs_node_folio_put(folio, false);
			kfree(saved_front);
			kfree(blk0);
			return -EUCLEAN;
		}

		q.name = &names[idx][0];
		q.len = nlen;
		kfs_dir_write_slot(blk0->valid_bitmap, blk0->slots, blk0->names,
				   dst, le64_to_cpu(slots[idx].ino),
				   le32_to_cpu(slots[idx].hash_code),
				   &q, slots[idx].file_type);
		dst += nslots;
		idx += nslots;
	}
	kfs_node_folio_put(folio, false);

	blk0->valid_slots = cpu_to_le16(dst);
	blk0->free_slots = cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK - dst);
	blk0->max_contig_free = cpu_to_le16(KFS_DIR_SLOTS_PER_BLOCK - dst);

	/* Phase 2: write blk0 to disk BEFORE mutating the inline inode. */
	head = kfs_select_data_head(sbi, dir, false);
	err = kfs_alloc_data_block(sbi, dir, 0, head, &phys0);
	if (err) {
		kfree(saved_front);
		kfree(blk0);
		return err;
	}

	blk0->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	blk0->hdr.blk_type = cpu_to_le16(KFS_BLK_DIR);
	blk0->hdr.flags = 0;
	blk0->hdr.cp_ver = cpu_to_le64(sbi->cp_ver);
	blk0->hdr.blk_addr = cpu_to_le64(phys0);
	blk0->hdr.next_blkaddr = 0;
	blk0->hdr.owner_nid = cpu_to_le64(dir->i_ino);
	blk0->hdr.tx_id = 0;
	blk0->hdr.tx_seq = 0;
	blk0->hdr.tx_total = 0;
	kfs_meta_set_csum(sbi->csum_seed, blk0);

	err = kfs_write_data_blk(sbi, phys0, blk0, REQ_OP_WRITE);
	kfree(blk0);
	if (err) {
		kfs_invalidate_block(sbi, phys0);
		kfree(saved_front);
		return err;
	}

	/* Phase 3: clear front payload (preserving tail xattrs) and flip mode. */
	down_write(&ki->ext_rwsem);
	folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio)) {
		up_write(&ki->ext_rwsem);
		kfs_invalidate_block(sbi, phys0);
		kfree(saved_front);
		return PTR_ERR(folio);
	}

	raw = folio_address(folio);
	memset(raw->payload, 0, front_cap);
	ki->i_flags &= ~KFS_INODE_INLINE_DENTRY;
	ki->i_ext_depth = 0;
	ki->i_ext_count = 0;
	ki->i_dir_depth = 1;
	kfs_node_folio_put(folio, true);
	up_write(&ki->ext_rwsem);

	memset(&map, 0, sizeof(map));
	map.logical_blk = 0;
	map.physical_blk = phys0;
	map.len = 1;

	err = kfs_ext_insert(dir, &map);
	if (err) {
		/* Roll back to the saved inline directory so no entries are lost. */
		down_write(&ki->ext_rwsem);
		folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
		if (!IS_ERR(folio)) {
			raw = folio_address(folio);
			memcpy(raw->payload, saved_front, front_cap);
			ki->i_flags |= KFS_INODE_INLINE_DENTRY;
			ki->i_ext_depth = 0;
			ki->i_ext_count = 0;
			ki->i_dir_depth = 0;
			kfs_node_folio_put(folio, true);
		}
		up_write(&ki->ext_rwsem);
		kfs_invalidate_block(sbi, phys0);
		kfree(saved_front);
		return err;
	}

	kfree(saved_front);
	i_size_write(dir, KFS_BLOCK_SIZE);
	kfs_mark_inode_dirty_meta(dir);
	return 0;
}

int kfs_dir_lookup_ino(struct inode *dir, const struct qstr *name,
		       u64 *ino_out, u8 *ftype_out)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk;
	u32 hash, d, probe;
	int err;

	if (!name || name->len == 0 || name->len > KFS_NAME_LEN)
		return -ENOENT;

	if (name->len == 1 && name->name[0] == '.') {
		if (ino_out)
			*ino_out = dir->i_ino;
		if (ftype_out)
			*ftype_out = KFS_FT_DIR;
		return 0;
	}
	if (name->len == 2 && name->name[0] == '.' && name->name[1] == '.') {
		if (ino_out)
			*ino_out = ki->i_parent_ino;
		if (ftype_out)
			*ftype_out = KFS_FT_DIR;
		return 0;
	}

	hash = kfs_dir_hash(&sbi->dir_hash_key, ki->i_dir_hash_seed,
			    name->name, name->len);

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY) {
		struct folio *folio;
		struct kfs_inode *raw;
		struct kfs_inline_dir_hdr *dhdr;
		struct kfs_dir_slot *slots;
		u8 (*names)[KFS_DIR_SLOT_LEN];
		u16 nr_slots;
		int idx;

		folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		raw = folio_address(folio);
		err = kfs_inline_dir_layout(sbi, dir, raw->payload, &dhdr,
					    &slots, &names, &nr_slots);
		if (!err) {
			idx = kfs_dir_scan_slots(dhdr->valid_bitmap, slots,
						 names, nr_slots, hash, name);
			if (idx >= 0) {
				if (ino_out)
					*ino_out = le64_to_cpu(slots[idx].ino);
				if (ftype_out)
					*ftype_out = slots[idx].file_type;
			} else {
				err = -ENOENT;
			}
		}

		kfs_node_folio_put(folio, false);
		return err;
	}

	if (ki->i_dir_depth == 0)
		return -ENOENT;
	if (ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH) {
		kfs_handle_error(sbi, "invalid dir_depth %u on ino %llu",
				 ki->i_dir_depth, (u64)dir->i_ino);
		return -EUCLEAN;
	}

	/* O(1) negative-lookup bloom filter for multi-level directories. */
	if (ki->i_dir_depth >= 2) {
		if (!smp_load_acquire(&ki->dir_bloom_valid)) {
			err = kfs_dir_bloom_build(dir);
			if (err)
				return err;
		}
		if (smp_load_acquire(&ki->dir_bloom_valid) && ki->dir_bloom &&
		    !kfs_bloom_may_contain(ki->dir_bloom, hash))
			return -ENOENT;
	}

	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	for (d = 0; d < ki->i_dir_depth; d++) {
		u32 max_probe = (d == 0) ? 1U : 2U;

		for (probe = 0; probe < max_probe; probe++) {
			u64 lblock = kfs_dir_bucket_lblock(d, hash, probe);
			int idx;

			err = kfs_dir_read_blk(dir, lblock, blk);
			if (err == -ENOENT)
				continue;
			if (err) {
				kfree(blk);
				return err;
			}

			idx = kfs_dir_scan_slots(blk->valid_bitmap, blk->slots,
						 blk->names,
						 KFS_DIR_SLOTS_PER_BLOCK,
						 hash, name);
			if (idx >= 0) {
				if (ino_out)
					*ino_out = le64_to_cpu(blk->slots[idx].ino);
				if (ftype_out)
					*ftype_out = blk->slots[idx].file_type;
				kfree(blk);
				return 0;
			}
		}
	}

	kfree(blk);
	return -ENOENT;
}

static int kfs_dir_add_inline(struct inode *dir, const struct qstr *name,
			      u32 hash, u64 ino, u8 ftype)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_inline_dir_hdr *dhdr;
	struct kfs_dir_slot *slots;
	u8 (*names)[KFS_DIR_SLOT_LEN];
	u16 nr_slots, nslots = kfs_dir_name_slots(name->len);
	int idx, err;

	folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	raw = folio_address(folio);
	err = kfs_inline_dir_layout(sbi, dir, raw->payload, &dhdr, &slots,
				    &names, &nr_slots);
	if (err) {
		kfs_node_folio_put(folio, false);
		return err;
	}

	if (kfs_dir_scan_slots(dhdr->valid_bitmap, slots, names, nr_slots,
			       hash, name) >= 0) {
		kfs_node_folio_put(folio, false);
		return -EEXIST;
	}

	idx = kfs_dir_find_free_run(dhdr->valid_bitmap, nr_slots, nslots);
	if (idx < 0) {
		kfs_node_folio_put(folio, false);
		return -ENOSPC;
	}

	kfs_dir_write_slot(dhdr->valid_bitmap, slots, names, (u16)idx,
			   ino, hash, name, ftype);
	dhdr->valid_slots = cpu_to_le16(le16_to_cpu(dhdr->valid_slots) + nslots);
	dhdr->free_slots = cpu_to_le16(le16_to_cpu(dhdr->free_slots) - nslots);
	ki->i_dir_entries++;

	kfs_node_folio_put(folio, true);
	kfs_mark_inode_dirty_meta(dir);
	return 0;
}

int kfs_dir_add_entry(struct inode *dir, const struct qstr *name,
		      u64 ino, u8 ftype)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk, *cand_blk = NULL;
	u32 hash, d, probe;
	u16 nslots;
	bool have_cand = false, cand_exists = false;
	u64 cand_lblock = 0;
	int idx, err;

	if (!name || name->len == 0 || name->len > KFS_NAME_LEN)
		return -EINVAL;
	if ((name->len == 1 && name->name[0] == '.') ||
	    (name->len == 2 && name->name[0] == '.' && name->name[1] == '.'))
		return -EINVAL;

	hash = kfs_dir_hash(&sbi->dir_hash_key, ki->i_dir_hash_seed,
			    name->name, name->len);

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY) {
		err = kfs_dir_add_inline(dir, name, hash, ino, ftype);
		if (err != -ENOSPC)
			return err;

		err = kfs_dir_promote_to_mlht(dir);
		if (err)
			return err;
	}

	if (ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH)
		return -EUCLEAN;

	nslots = kfs_dir_name_slots(name->len);
	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	/*
	 * Probe all active levels to reject duplicates while remembering the
	 * shallowest bucket (or unallocated hole) with enough contiguous slots.
	 */
	for (d = 0; d < ki->i_dir_depth; d++) {
		u32 max_probe = (d == 0) ? 1U : 2U;

		for (probe = 0; probe < max_probe; probe++) {
			u64 lblock = kfs_dir_bucket_lblock(d, hash, probe);

			err = kfs_dir_read_blk(dir, lblock, blk);
			if (err == -ENOENT) {
				if (!have_cand) {
					have_cand = true;
					cand_exists = false;
					cand_lblock = lblock;
				}
				continue;
			}
			if (err)
				goto out_free;

			if (kfs_dir_scan_slots(blk->valid_bitmap, blk->slots,
					       blk->names,
					       KFS_DIR_SLOTS_PER_BLOCK,
					       hash, name) >= 0) {
				err = -EEXIST;
				goto out_free;
			}

			if (!have_cand &&
			    le16_to_cpu(blk->max_contig_free) >= nslots) {
				cand_blk = kmemdup(blk, sizeof(*blk), GFP_NOFS);
				if (!cand_blk) {
					err = -ENOMEM;
					goto out_free;
				}
				have_cand = true;
				cand_exists = true;
				cand_lblock = lblock;
			}
		}
	}

	if (!have_cand) {
		if (ki->i_dir_depth >= KFS_DIR_MLHT_MAX_DEPTH) {
			err = -ENOSPC;
			goto out_free;
		}
		cand_lblock = kfs_dir_bucket_lblock(ki->i_dir_depth, hash, 0);
		kfs_dir_block_init_empty(blk);
		idx = 0;
	} else if (cand_exists) {
		memcpy(blk, cand_blk, sizeof(*blk));
		idx = kfs_dir_find_free_run(blk->valid_bitmap,
					    KFS_DIR_SLOTS_PER_BLOCK, nslots);
		if (idx < 0) {
			err = -EUCLEAN;
			goto out_free;
		}
	} else {
		kfs_dir_block_init_empty(blk);
		idx = 0;
	}

	kfs_dir_write_slot(blk->valid_bitmap, blk->slots, blk->names,
			   (u16)idx, ino, hash, name, ftype);
	blk->valid_slots = cpu_to_le16(le16_to_cpu(blk->valid_slots) + nslots);
	blk->free_slots = cpu_to_le16(le16_to_cpu(blk->free_slots) - nslots);
	blk->max_contig_free = cpu_to_le16(
		kfs_dir_max_contig_free(blk->valid_bitmap,
					KFS_DIR_SLOTS_PER_BLOCK));

	err = kfs_dir_cow_write_blk(dir, cand_lblock, blk);
	if (err)
		goto out_free;

	if (!have_cand)
		ki->i_dir_depth++;
	ki->i_dir_entries++;

	/* Keep an active bloom filter warm in O(1); build lazily once depth >= 2. */
	if (smp_load_acquire(&ki->dir_bloom_valid) && ki->dir_bloom)
		kfs_bloom_set(ki->dir_bloom, hash);
	else
		kfs_dir_bloom_invalidate(ki);

	kfs_mark_inode_dirty_meta(dir);

out_free:
	kfree(cand_blk);
	kfree(blk);
	return err;
}

/*
 * Replace an existing directory entry's target inode and file type in place
 * (CoW for MLHT blocks). Used by overwrite rename() and RENAME_EXCHANGE so
 * replacing an existing entry can never fail with -ENOSPC on slot allocation.
 */
static int kfs_dir_set_entry(struct inode *dir, const struct qstr *name,
			     u64 new_ino, u8 new_ftype)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk;
	u32 hash, d, probe;
	int err;

	if (!name || name->len == 0 || name->len > KFS_NAME_LEN)
		return -EINVAL;

	hash = kfs_dir_hash(&sbi->dir_hash_key, ki->i_dir_hash_seed,
			    name->name, name->len);

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY) {
		struct folio *folio;
		struct kfs_inode *raw;
		struct kfs_inline_dir_hdr *dhdr;
		struct kfs_dir_slot *slots;
		u8 (*names)[KFS_DIR_SLOT_LEN];
		u16 nr_slots;
		int idx;

		folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		raw = folio_address(folio);
		err = kfs_inline_dir_layout(sbi, dir, raw->payload, &dhdr,
					    &slots, &names, &nr_slots);
		if (!err) {
			idx = kfs_dir_scan_slots(dhdr->valid_bitmap, slots,
						 names, nr_slots, hash, name);
			if (idx >= 0) {
				slots[idx].ino = cpu_to_le64(new_ino);
				slots[idx].file_type = new_ftype;
			} else {
				err = -ENOENT;
			}
		}

		kfs_node_folio_put(folio, err == 0);
		if (!err)
			kfs_mark_inode_dirty_meta(dir);
		return err;
	}

	if (ki->i_dir_depth == 0)
		return -ENOENT;
	if (ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH)
		return -EUCLEAN;

	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	for (d = 0; d < ki->i_dir_depth; d++) {
		u32 max_probe = (d == 0) ? 1U : 2U;

		for (probe = 0; probe < max_probe; probe++) {
			u64 lblock = kfs_dir_bucket_lblock(d, hash, probe);
			int idx;

			err = kfs_dir_read_blk(dir, lblock, blk);
			if (err == -ENOENT)
				continue;
			if (err) {
				kfree(blk);
				return err;
			}

			idx = kfs_dir_scan_slots(blk->valid_bitmap, blk->slots,
						 blk->names,
						 KFS_DIR_SLOTS_PER_BLOCK,
						 hash, name);
			if (idx >= 0) {
				blk->slots[idx].ino = cpu_to_le64(new_ino);
				blk->slots[idx].file_type = new_ftype;
				err = kfs_dir_cow_write_blk(dir, lblock, blk);
				kfree(blk);
				if (!err)
					kfs_mark_inode_dirty_meta(dir);
				return err;
			}
		}
	}

	kfree(blk);
	return -ENOENT;
}

int kfs_dir_delete_entry(struct inode *dir, const struct qstr *name)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk;
	u32 hash, d, probe;
	int err;

	if (!name || name->len == 0 || name->len > KFS_NAME_LEN)
		return -ENOENT;

	hash = kfs_dir_hash(&sbi->dir_hash_key, ki->i_dir_hash_seed,
			    name->name, name->len);

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY) {
		struct folio *folio;
		struct kfs_inode *raw;
		struct kfs_inline_dir_hdr *dhdr;
		struct kfs_dir_slot *slots;
		u8 (*names)[KFS_DIR_SLOT_LEN];
		u16 nr_slots;
		int idx;

		folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		raw = folio_address(folio);
		err = kfs_inline_dir_layout(sbi, dir, raw->payload, &dhdr,
					    &slots, &names, &nr_slots);
		if (!err) {
			idx = kfs_dir_scan_slots(dhdr->valid_bitmap, slots,
						 names, nr_slots, hash, name);
			if (idx >= 0) {
				u16 nslots = kfs_dir_name_slots(name->len);

				kfs_dir_clear_slot(dhdr->valid_bitmap, slots,
						   names, (u16)idx, nslots);
				dhdr->valid_slots = cpu_to_le16(
					le16_to_cpu(dhdr->valid_slots) - nslots);
				dhdr->free_slots = cpu_to_le16(
					le16_to_cpu(dhdr->free_slots) + nslots);
				if (ki->i_dir_entries > 0)
					ki->i_dir_entries--;
			} else {
				err = -ENOENT;
			}
		}

		kfs_node_folio_put(folio, err == 0);
		if (!err)
			kfs_mark_inode_dirty_meta(dir);
		return err;
	}

	if (ki->i_dir_depth == 0)
		return -ENOENT;
	if (ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH)
		return -EUCLEAN;

	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	for (d = 0; d < ki->i_dir_depth; d++) {
		u32 max_probe = (d == 0) ? 1U : 2U;

		for (probe = 0; probe < max_probe; probe++) {
			u64 lblock = kfs_dir_bucket_lblock(d, hash, probe);
			int idx;

			err = kfs_dir_read_blk(dir, lblock, blk);
			if (err == -ENOENT)
				continue;
			if (err) {
				kfree(blk);
				return err;
			}

			idx = kfs_dir_scan_slots(blk->valid_bitmap, blk->slots,
						 blk->names,
						 KFS_DIR_SLOTS_PER_BLOCK,
						 hash, name);
			if (idx >= 0) {
				u16 nslots = kfs_dir_name_slots(name->len);

				kfs_dir_clear_slot(blk->valid_bitmap, blk->slots,
						   blk->names, (u16)idx, nslots);
				blk->valid_slots = cpu_to_le16(
					le16_to_cpu(blk->valid_slots) - nslots);
				blk->free_slots = cpu_to_le16(
					le16_to_cpu(blk->free_slots) + nslots);
				blk->max_contig_free = cpu_to_le16(
					kfs_dir_max_contig_free(blk->valid_bitmap,
								KFS_DIR_SLOTS_PER_BLOCK));

				err = kfs_dir_cow_write_blk(dir, lblock, blk);
				kfree(blk);
				if (!err) {
					if (ki->i_dir_entries > 0)
						ki->i_dir_entries--;
					kfs_dir_bloom_invalidate(ki);
					kfs_mark_inode_dirty_meta(dir);
				}
				return err;
			}
		}
	}

	kfree(blk);
	return -ENOENT;
}

static bool kfs_dir_is_empty(struct inode *dir)
{
	return KFS_I(dir)->i_dir_entries == 0;
}

/*
 * readdir / iterate_shared:
 * - pos 0/1: synthesized "." and ".." via dir_emit_dots().
 * - pos >= 2: inline slot index (2 + slot), or MLHT linear slot
 *   (2 + lblock * KFS_DIR_SLOTS_PER_BLOCK + slot).
 *
 * Inline payload is snapshotted out of the node folio before calling dir_emit()
 * so copy_to_user() page faults never run while holding Rank 8 folio_lock.
 */
static int kfs_readdir_inline(struct inode *dir, struct dir_context *ctx)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct folio *folio;
	struct kfs_inode *raw;
	struct kfs_inline_dir_hdr *dhdr;
	struct kfs_dir_slot *slots;
	u8 (*names)[KFS_DIR_SLOT_LEN];
	u8 *copy;
	u16 nr_slots, idx = 0;
	loff_t start_slot = ctx->pos - 2;
	int err;

	copy = kmalloc(KFS_INODE_PAYLOAD_SIZE, GFP_NOFS);
	if (!copy)
		return -ENOMEM;

	folio = kfs_node_folio_get(sbi, dir->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio)) {
		kfree(copy);
		return PTR_ERR(folio);
	}
	raw = folio_address(folio);
	memcpy(copy, raw->payload, KFS_INODE_PAYLOAD_SIZE);
	kfs_node_folio_put(folio, false);

	err = kfs_inline_dir_layout(sbi, dir, copy, &dhdr, &slots, &names,
				    &nr_slots);
	if (err) {
		kfree(copy);
		return err;
	}

	while (idx < nr_slots) {
		u16 nlen, nslots;

		if (!kfs_dir_bit_test(dhdr->valid_bitmap, idx)) {
			idx++;
			continue;
		}
		nlen = le16_to_cpu(slots[idx].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN) {
			idx++;
			continue;
		}
		nslots = kfs_dir_name_slots(nlen);
		if (idx + nslots > nr_slots)
			break;

		if ((loff_t)idx >= start_slot) {
			ctx->pos = 2 + (loff_t)idx;
			if (!dir_emit(ctx, &names[idx][0], nlen,
				      le64_to_cpu(slots[idx].ino),
				      kfs_ftype_to_dtype(slots[idx].file_type))) {
				kfree(copy);
				return 0;
			}
		}
		idx += nslots;
	}

	ctx->pos = 2 + (loff_t)nr_slots;
	kfree(copy);
	return 0;
}

static int kfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *dir = file_inode(file);
	struct kfs_inode_info *ki = KFS_I(dir);
	struct kfs_dir_block *blk;
	u64 total_blks, start_blk, lblock;
	u32 start_slot = 0;
	int err = 0;

	if (!dir_emit_dots(file, ctx))
		return 0;

	if (ki->i_flags & KFS_INODE_INLINE_DENTRY)
		return kfs_readdir_inline(dir, ctx);

	if (ki->i_dir_depth == 0)
		return 0;
	if (ki->i_dir_depth > KFS_DIR_MLHT_MAX_DEPTH)
		return -EUCLEAN;

	total_blks = (1ULL << ki->i_dir_depth) - 1;
	start_blk = div_u64_rem((u64)(ctx->pos - 2), KFS_DIR_SLOTS_PER_BLOCK,
				&start_slot);
	if (start_blk >= total_blks)
		return 0;

	blk = kmalloc(sizeof(*blk), GFP_NOFS);
	if (!blk)
		return -ENOMEM;

	for (lblock = start_blk; lblock < total_blks; lblock++) {
		u16 idx = 0;

		err = kfs_dir_read_blk(dir, lblock, blk);
		if (err == -ENOENT) {
			err = 0;
			start_slot = 0;
			continue;
		}
		if (err)
			goto out_free;

		while (idx < KFS_DIR_SLOTS_PER_BLOCK) {
			u16 nlen, nslots;

			if (!kfs_dir_bit_test(blk->valid_bitmap, idx)) {
				idx++;
				continue;
			}
			nlen = le16_to_cpu(blk->slots[idx].name_len);
			if (nlen == 0 || nlen > KFS_NAME_LEN) {
				idx++;
				continue;
			}
			nslots = kfs_dir_name_slots(nlen);
			if (idx + nslots > KFS_DIR_SLOTS_PER_BLOCK)
				break;

			if (idx >= start_slot) {
				ctx->pos = 2 + (loff_t)(lblock *
						KFS_DIR_SLOTS_PER_BLOCK + idx);
				if (!dir_emit(ctx, &blk->names[idx][0], nlen,
					      le64_to_cpu(blk->slots[idx].ino),
					      kfs_ftype_to_dtype(
						      blk->slots[idx].file_type)))
					goto out_free;
			}
			idx += nslots;
		}
		start_slot = 0;
	}

	ctx->pos = 2 + (loff_t)(total_blks * KFS_DIR_SLOTS_PER_BLOCK);

out_free:
	kfree(blk);
	return err;
}

static int kfs_dir_fsync(struct file *file, loff_t start, loff_t end,
			 int datasync)
{
	struct inode *inode = file_inode(file);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	/*
	 * Namespace mutations (create/mkdir/symlink/unlink/rmdir) may reference
	 * newly allocated child inodes or orphan removals not yet in a CP, so
	 * commit a full checkpoint when KFS_FI_NEED_CP is set.
	 */
	if (kfs_inode_needs_cp(sbi, inode)) {
		err = kfs_write_checkpoint(sbi, false);
		if (!err) {
			clear_bit(KFS_FI_NEED_CP, &ki->state_flags);
			clear_bit(KFS_FI_NEW_INODE, &ki->state_flags);
		}
		return err;
	}

	return kfs_rfr_commit_inode(sbi, inode, datasync != 0);
}

static struct dentry *kfs_lookup(struct inode *dir, struct dentry *dentry,
				 unsigned int flags)
{
	struct inode *inode = NULL;
	u64 ino = 0;
	u8 ftype = KFS_FT_UNKNOWN;
	int err;

	if (dentry->d_name.len > KFS_NAME_LEN)
		return ERR_PTR(-ENAMETOOLONG);

	err = kfs_dir_lookup_ino(dir, &dentry->d_name, &ino, &ftype);
	if (err == -ENOENT)
		return d_splice_alias(NULL, dentry);
	if (err)
		return ERR_PTR(err);

	inode = kfs_iget(dir->i_sb, ino);
	return d_splice_alias(inode, dentry);
}

#if KFS_CREATE_HAS_EXCL
static int kfs_create(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode, bool excl)
#else
static int kfs_create(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode)
#endif
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct inode *inode;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	down_read(&sbi->cp_rwsem);
	inode = kfs_new_inode(idmap, dir, mode);
	if (IS_ERR(inode)) {
		up_read(&sbi->cp_rwsem);
		return PTR_ERR(inode);
	}

	KFS_I(inode)->i_parent_ino = dir->i_ino;

	err = kfs_dir_add_entry(dir, &dentry->d_name, inode->i_ino,
				KFS_FT_REG_FILE);
	if (!err) {
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(dir);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_read(&sbi->cp_rwsem);

	if (err) {
		clear_nlink(inode);
		discard_new_inode(inode);
		return err;
	}

	d_instantiate_new(dentry, inode);
	return 0;
}

static int kfs_link(struct dentry *old_dentry, struct inode *dir,
		    struct dentry *dentry)
{
	struct inode *inode = d_inode(old_dentry);
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (inode->i_nlink >= KFS_LINK_MAX)
		return -EMLINK;

	ihold(inode);

	down_read(&sbi->cp_rwsem);
	err = kfs_dir_add_entry(dir, &dentry->d_name, inode->i_ino,
				kfs_mode_to_ftype(inode->i_mode));
	if (!err) {
		inc_nlink(inode);
		inode_set_ctime_current(inode);
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(inode);
		kfs_mark_inode_dirty_meta(dir);
	}
	up_read(&sbi->cp_rwsem);

	if (err) {
		iput(inode);
		return err;
	}

	d_instantiate(dentry, inode);
	return 0;
}

static int kfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	down_read(&sbi->cp_rwsem);
	err = kfs_dir_delete_entry(dir, &dentry->d_name);
	if (!err) {
		drop_nlink(inode);
		inode_set_ctime_current(inode);
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		/*
		 * Register in CP_ORPHAN whenever nlink hits 0 so an open file
		 * unlinked right before a crash is reclaimed on mount.
		 */
		if (inode->i_nlink == 0)
			kfs_add_orphan(sbi, inode);
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(inode);
		kfs_mark_inode_dirty_meta(dir);
	}
	up_read(&sbi->cp_rwsem);

	return err;
}

static int kfs_symlink(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *dentry, const char *symname)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct inode *inode;
	struct kfs_inode_info *ki;
	size_t len = strlen(symname);
	size_t front_cap;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (len == 0 || len >= KFS_BLOCK_SIZE)
		return -ENAMETOOLONG;

	down_read(&sbi->cp_rwsem);
	inode = kfs_new_inode(idmap, dir, S_IFLNK | 0777);
	if (IS_ERR(inode)) {
		up_read(&sbi->cp_rwsem);
		return PTR_ERR(inode);
	}

	ki = KFS_I(inode);
	ki->i_parent_ino = dir->i_ino;
	front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;

	if (len < front_cap) {
		struct folio *folio;
		struct kfs_inode *raw;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio)) {
			err = PTR_ERR(folio);
			goto out_unlock;
		}
		raw = folio_address(folio);
		memcpy(raw->payload, symname, len);
		raw->payload[len] = '\0';
		ki->i_flags |= KFS_INODE_INLINE_DATA;
		i_size_write(inode, len);
		kfs_node_folio_put(folio, true);
	} else {
		struct kfs_ext_map map;
		char *buf;
		u64 phys;

		buf = kzalloc(KFS_BLOCK_SIZE, GFP_NOFS);
		if (!buf) {
			err = -ENOMEM;
			goto out_unlock;
		}
		memcpy(buf, symname, len);

		err = kfs_alloc_data_block(sbi, inode, 0,
					   kfs_select_data_head(sbi, inode, false),
					   &phys);
		if (err) {
			kfree(buf);
			goto out_unlock;
		}

		err = kfs_write_data_blk(sbi, phys, buf, REQ_OP_WRITE);
		if (err) {
			kfs_invalidate_block(sbi, phys);
			kfree(buf);
			goto out_unlock;
		}

		memset(&map, 0, sizeof(map));
		map.logical_blk = 0;
		map.physical_blk = phys;
		map.len = 1;

		err = kfs_ext_insert_csum(inode, &map,
					  kfs_inode_has_data_csum(ki),
					  kfs_inode_has_data_csum(ki) ?
					  kfs_data_csum(sbi->csum_seed, buf) :
					  0);
		kfree(buf);
		if (err) {
			kfs_invalidate_block(sbi, phys);
			goto out_unlock;
		}
		i_size_write(inode, len);
	}

	err = kfs_dir_add_entry(dir, &dentry->d_name, inode->i_ino,
				KFS_FT_SYMLINK);
	if (!err) {
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(dir);
		kfs_mark_inode_dirty_meta(inode);
	}

out_unlock:
	up_read(&sbi->cp_rwsem);

	if (err) {
		clear_nlink(inode);
		discard_new_inode(inode);
		return err;
	}

	d_instantiate_new(dentry, inode);
	return 0;
}

static const char *kfs_get_link(struct dentry *dentry, struct inode *inode,
				struct delayed_call *done)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	loff_t isize;
	char *target;

	if (!dentry)
		return ERR_PTR(-ECHILD);

	isize = i_size_read(inode);
	if (isize <= 0 || isize >= KFS_BLOCK_SIZE)
		return ERR_PTR(-EUCLEAN);

	target = kmalloc((size_t)isize + 1, GFP_NOFS);
	if (!target)
		return ERR_PTR(-ENOMEM);

	if (ki->i_flags & KFS_INODE_INLINE_DATA) {
		struct folio *folio;
		const struct kfs_inode *raw;
		size_t front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;

		if ((size_t)isize > front_cap) {
			kfree(target);
			return ERR_PTR(-EUCLEAN);
		}

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio)) {
			kfree(target);
			return ERR_CAST(folio);
		}
		raw = folio_address(folio);
		memcpy(target, raw->payload, (size_t)isize);
		kfs_node_folio_put(folio, false);
	} else {
		struct kfs_ext_map map;
		char *blk;
		int err;

		err = kfs_ext_lookup(inode, 0, &map);
		if (err || map.physical_blk == KFS_NULL_BLKADDR ||
		    map.logical_blk != 0 || map.len == 0) {
			kfree(target);
			return ERR_PTR(err ? err : -EUCLEAN);
		}
		err = kfs_validate_ext_map(sbi, &map);
		if (err || !kfs_is_valid_main_blk(sbi, map.physical_blk)) {
			kfree(target);
			return ERR_PTR(err ? err : -EUCLEAN);
		}

		blk = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
		if (!blk) {
			kfree(target);
			return ERR_PTR(-ENOMEM);
		}

		err = kfs_read_data_blk(sbi, map.physical_blk, blk);
		if (!err && (map.flags & KFS_EXT_CSUM_VALID)) {
			u32 expected = 0;

			err = kfs_csum_lookup_block(inode, &map, 0, &expected);
			if (!err &&
			    kfs_data_csum(sbi->csum_seed, blk) != expected) {
				kfs_handle_error(sbi,
						 "symlink data csum mismatch on ino %llu",
						 (u64)inode->i_ino);
				err = -EIO;
			}
		}
		if (err) {
			kfree(blk);
			kfree(target);
			return ERR_PTR(err);
		}

		memcpy(target, blk, (size_t)isize);
		kfree(blk);
	}

	target[isize] = '\0';
	set_delayed_call(done, kfree_link, target);
	return target;
}

static int kfs_mkdir_common(struct mnt_idmap *idmap, struct inode *dir,
			    struct dentry *dentry, umode_t mode)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct inode *inode;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (dir->i_nlink >= KFS_LINK_MAX)
		return -EMLINK;

	down_read(&sbi->cp_rwsem);
	inode = kfs_new_inode(idmap, dir, S_IFDIR | mode);
	if (IS_ERR(inode)) {
		up_read(&sbi->cp_rwsem);
		return PTR_ERR(inode);
	}

	set_nlink(inode, 2);

	err = kfs_dir_init_empty(inode, dir);
	if (!err)
		err = kfs_dir_add_entry(dir, &dentry->d_name, inode->i_ino,
					KFS_FT_DIR);
	if (!err) {
		inc_nlink(dir);
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(dir);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_read(&sbi->cp_rwsem);

	if (err) {
		clear_nlink(inode);
		discard_new_inode(inode);
		return err;
	}

	d_instantiate_new(dentry, inode);
	return 0;
}

static KFS_MKDIR_RET kfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			       struct dentry *dentry, umode_t mode)
{
	int err = kfs_mkdir_common(idmap, dir, dentry, mode);

	return KFS_MKDIR_RETURN(err);
}

static int kfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!kfs_dir_is_empty(inode))
		return -ENOTEMPTY;

	down_read(&sbi->cp_rwsem);
	err = kfs_dir_delete_entry(dir, &dentry->d_name);
	if (!err) {
		clear_nlink(inode);
		drop_nlink(dir);
		inode_set_ctime_current(inode);
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_add_orphan(sbi, inode);
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(inode);
		kfs_mark_inode_dirty_meta(dir);
	}
	up_read(&sbi->cp_rwsem);

	return err;
}

static int kfs_mknod(struct mnt_idmap *idmap, struct inode *dir,
		     struct dentry *dentry, umode_t mode, dev_t rdev)
{
	struct kfs_sb_info *sbi = KFS_SB(dir->i_sb);
	struct inode *inode;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	down_read(&sbi->cp_rwsem);
	inode = kfs_new_inode(idmap, dir, mode);
	if (IS_ERR(inode)) {
		up_read(&sbi->cp_rwsem);
		return PTR_ERR(inode);
	}

	init_special_inode(inode, mode, rdev);
	KFS_I(inode)->i_parent_ino = dir->i_ino;

	err = kfs_dir_add_entry(dir, &dentry->d_name, inode->i_ino,
				kfs_mode_to_ftype(mode));
	if (!err) {
		inode_set_mtime_to_ts(dir, inode_set_ctime_current(dir));
		kfs_mark_inode_need_cp(sbi, dir);
		kfs_mark_inode_dirty_meta(dir);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_read(&sbi->cp_rwsem);

	if (err) {
		clear_nlink(inode);
		discard_new_inode(inode);
		return err;
	}

	d_instantiate_new(dentry, inode);
	return 0;
}

static void kfs_fill_tx_dentry_rec(struct kfs_tx_dentry_rec *rec, u32 op,
				   struct inode *old_dir,
				   const struct qstr *old_name,
				   struct inode *new_dir,
				   const struct qstr *new_name,
				   u64 target_ino, u64 replaced_ino, u8 ftype)
{
	memset(rec, 0, sizeof(*rec));
	rec->op = cpu_to_le32(op);
	rec->old_name_len = cpu_to_le16(old_name->len);
	rec->new_name_len = cpu_to_le16(new_name->len);
	rec->old_dir_ino = cpu_to_le64(old_dir->i_ino);
	rec->new_dir_ino = cpu_to_le64(new_dir->i_ino);
	rec->target_ino = cpu_to_le64(target_ino);
	rec->replaced_ino = cpu_to_le64(replaced_ino);
	rec->file_type = ftype;

	memcpy(rec->names, old_name->name, old_name->len);
	memcpy(rec->names + old_name->len, new_name->name, new_name->len);
}

static int kfs_rename_exchange(struct inode *old_dir, struct dentry *old_dentry,
			       struct inode *new_dir, struct dentry *new_dentry)
{
	struct kfs_sb_info *sbi = KFS_SB(old_dir->i_sb);
	struct inode *old_inode = d_inode(old_dentry);
	struct inode *new_inode = d_inode(new_dentry);
	struct kfs_tx_dentry_rec *rec;
	u8 old_ftype = kfs_mode_to_ftype(old_inode->i_mode);
	u8 new_ftype = kfs_mode_to_ftype(new_inode->i_mode);
	int err;

	rec = kmalloc(sizeof(*rec), GFP_NOFS);
	if (!rec)
		return -ENOMEM;

	down_read(&sbi->cp_rwsem);

	err = kfs_dir_set_entry(old_dir, &old_dentry->d_name,
				new_inode->i_ino, new_ftype);
	if (err)
		goto out_unlock;

	err = kfs_dir_set_entry(new_dir, &new_dentry->d_name,
				old_inode->i_ino, old_ftype);
	if (err) {
		kfs_dir_set_entry(old_dir, &old_dentry->d_name,
				  old_inode->i_ino, old_ftype);
		goto out_unlock;
	}

	if (old_dir != new_dir) {
		KFS_I(old_inode)->i_parent_ino = new_dir->i_ino;
		KFS_I(new_inode)->i_parent_ino = old_dir->i_ino;

		if (S_ISDIR(old_inode->i_mode) && !S_ISDIR(new_inode->i_mode)) {
			drop_nlink(old_dir);
			inc_nlink(new_dir);
		} else if (!S_ISDIR(old_inode->i_mode) &&
			   S_ISDIR(new_inode->i_mode)) {
			drop_nlink(new_dir);
			inc_nlink(old_dir);
		}
	}

	inode_set_ctime_current(old_inode);
	inode_set_ctime_current(new_inode);
	inode_set_mtime_to_ts(old_dir, inode_set_ctime_current(old_dir));
	if (old_dir != new_dir)
		inode_set_mtime_to_ts(new_dir, inode_set_ctime_current(new_dir));

	kfs_mark_inode_dirty_meta(old_dir);
	if (old_dir != new_dir)
		kfs_mark_inode_dirty_meta(new_dir);
	kfs_mark_inode_dirty_meta(old_inode);
	kfs_mark_inode_dirty_meta(new_inode);

out_unlock:
	up_read(&sbi->cp_rwsem);

	if (!err) {
		if (S_ISREG(old_inode->i_mode))
			err = filemap_write_and_wait(old_inode->i_mapping);
		if (!err && S_ISREG(new_inode->i_mode))
			err = filemap_write_and_wait(new_inode->i_mapping);
	}

	if (!err) {
		if (kfs_inode_needs_cp(sbi, old_dir) ||
		    (old_dir != new_dir && kfs_inode_needs_cp(sbi, new_dir)) ||
		    kfs_inode_needs_cp(sbi, old_inode) ||
		    kfs_inode_needs_cp(sbi, new_inode)) {
			err = kfs_write_checkpoint(sbi, false);
		} else {
			/*
			 * Persist new_inode first so old_dir and
			 * KFS_TX_RENAME_EXCHANGE never reference an
			 * unpersisted NID if power fails before CP.
			 */
			err = kfs_rfr_commit_inode(sbi, new_inode, false);
			if (!err) {
				kfs_fill_tx_dentry_rec(rec,
						       KFS_TX_RENAME_EXCHANGE,
						       old_dir,
						       &old_dentry->d_name,
						       new_dir,
						       &new_dentry->d_name,
						       old_inode->i_ino,
						       new_inode->i_ino,
						       old_ftype);
				err = kfs_rfr_commit_dentry(sbi, rec, old_dir,
					old_dir != new_dir ? new_dir : NULL,
					old_inode);
			}
		}
	}

	kfree(rec);
	return err;
}

static int kfs_rename(struct mnt_idmap *idmap,
		      struct inode *old_dir, struct dentry *old_dentry,
		      struct inode *new_dir, struct dentry *new_dentry,
		      unsigned int flags)
{
	struct kfs_sb_info *sbi = KFS_SB(old_dir->i_sb);
	struct inode *old_inode = d_inode(old_dentry);
	struct inode *new_inode = d_inode(new_dentry);
	struct kfs_tx_dentry_rec *rec;
	u8 old_ftype = kfs_mode_to_ftype(old_inode->i_mode);
	bool is_dir = S_ISDIR(old_inode->i_mode);
	bool victim_has_links = false;
	int err;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE))
		return -EINVAL;
	if (kfs_is_shutdown(sbi))
		return -EIO;

	if (flags & RENAME_EXCHANGE)
		return kfs_rename_exchange(old_dir, old_dentry,
					   new_dir, new_dentry);

	if (new_inode) {
		if (flags & RENAME_NOREPLACE)
			return -EEXIST;
		if (is_dir) {
			if (!S_ISDIR(new_inode->i_mode))
				return -ENOTDIR;
			if (!kfs_dir_is_empty(new_inode))
				return -ENOTEMPTY;
		} else if (S_ISDIR(new_inode->i_mode)) {
			return -EISDIR;
		}
	} else if (is_dir && old_dir != new_dir &&
		   new_dir->i_nlink >= KFS_LINK_MAX) {
		return -EMLINK;
	}

	rec = kmalloc(sizeof(*rec), GFP_NOFS);
	if (!rec)
		return -ENOMEM;

	down_read(&sbi->cp_rwsem);

	/*
	 * Install the destination entry before removing the source entry so a
	 * failure on destination allocation leaves the source untouched.
	 */
	if (new_inode)
		err = kfs_dir_set_entry(new_dir, &new_dentry->d_name,
					old_inode->i_ino, old_ftype);
	else
		err = kfs_dir_add_entry(new_dir, &new_dentry->d_name,
					old_inode->i_ino, old_ftype);
	if (err)
		goto out_unlock;

	err = kfs_dir_delete_entry(old_dir, &old_dentry->d_name);
	if (err) {
		if (new_inode)
			kfs_dir_set_entry(new_dir, &new_dentry->d_name,
					  new_inode->i_ino,
					  kfs_mode_to_ftype(new_inode->i_mode));
		else
			kfs_dir_delete_entry(new_dir, &new_dentry->d_name);
		goto out_unlock;
	}

	if (new_inode) {
		if (S_ISDIR(new_inode->i_mode)) {
			clear_nlink(new_inode);
			drop_nlink(new_dir);
		} else {
			drop_nlink(new_inode);
		}
		if (new_inode->i_nlink == 0)
			kfs_add_orphan(sbi, new_inode);
		else
			victim_has_links = true;
		inode_set_ctime_current(new_inode);
		kfs_mark_inode_dirty_meta(new_inode);
	}

	if (old_dir != new_dir) {
		/* Updating i_parent_ino atomically updates synthesized "..". */
		KFS_I(old_inode)->i_parent_ino = new_dir->i_ino;
		if (is_dir) {
			drop_nlink(old_dir);
			inc_nlink(new_dir);
		}
	}

	inode_set_ctime_current(old_inode);
	inode_set_mtime_to_ts(old_dir, inode_set_ctime_current(old_dir));
	if (old_dir != new_dir)
		inode_set_mtime_to_ts(new_dir, inode_set_ctime_current(new_dir));

	kfs_mark_inode_dirty_meta(old_dir);
	if (old_dir != new_dir)
		kfs_mark_inode_dirty_meta(new_dir);
	kfs_mark_inode_dirty_meta(old_inode);

out_unlock:
	up_read(&sbi->cp_rwsem);

	if (!err && S_ISREG(old_inode->i_mode))
		err = filemap_write_and_wait(old_inode->i_mapping);

	if (!err) {
		/*
		 * Overwriting a multi-hardlink victim (or an uncheckpointed
		 * victim) requires a full checkpoint so link counts and
		 * directory entries stay consistent across power loss.
		 */
		if (victim_has_links ||
		    (new_inode && kfs_inode_needs_cp(sbi, new_inode))) {
			err = kfs_write_checkpoint(sbi, false);
		} else {
			kfs_fill_tx_dentry_rec(rec, KFS_TX_RENAME,
					       old_dir, &old_dentry->d_name,
					       new_dir, &new_dentry->d_name,
					       old_inode->i_ino,
					       new_inode ? new_inode->i_ino : 0,
					       old_ftype);
			err = kfs_rfr_commit_dentry(sbi, rec, old_dir,
						    old_dir != new_dir ? new_dir : NULL,
						    old_inode);
		}
	}

	kfree(rec);
	return err;
}

static int kfs_replay_ensure_entry(struct inode *dir, const struct qstr *name,
				   u64 ino, u8 ftype)
{
	u64 cur_ino = 0;
	int err;

	err = kfs_dir_lookup_ino(dir, name, &cur_ino, NULL);
	if (err == 0) {
		if (cur_ino == ino)
			return 0;
		return kfs_dir_set_entry(dir, name, ino, ftype);
	}
	if (err != -ENOENT)
		return err;

	return kfs_dir_add_entry(dir, name, ino, ftype);
}

/*
 * Mount-time idempotent RFR replay for committed KFS_BLK_TX_DENTRY records.
 * Re-applying an already-persisted record converges cleanly to the same state
 * without duplicating entries or double-adjusting link counts.
 */
int kfs_replay_dentry_rec(struct kfs_sb_info *sbi,
			  const struct kfs_tx_dentry_rec *rec)
{
	u32 op = le32_to_cpu(rec->op);
	u16 old_len = le16_to_cpu(rec->old_name_len);
	u16 new_len = le16_to_cpu(rec->new_name_len);
	u64 old_dir_ino = le64_to_cpu(rec->old_dir_ino);
	u64 new_dir_ino = le64_to_cpu(rec->new_dir_ino);
	u64 target_ino = le64_to_cpu(rec->target_ino);
	u64 replaced_ino = le64_to_cpu(rec->replaced_ino);
	struct qstr old_name, new_name;
	struct inode *old_dir = NULL, *new_dir = NULL;
	struct inode *target = NULL, *replaced = NULL;
	u64 cur_ino = 0;
	int err = 0;

	if (old_len > KFS_NAME_LEN || new_len > KFS_NAME_LEN ||
	    (u32)old_len + new_len > sizeof(rec->names))
		return -EUCLEAN;

	old_name.name = rec->names;
	old_name.len = old_len;
	new_name.name = rec->names + old_len;
	new_name.len = new_len;

	if (old_dir_ino != KFS_INVALID_NID) {
		old_dir = kfs_iget(sbi->sb, old_dir_ino);
		if (IS_ERR(old_dir))
			return PTR_ERR(old_dir);
	}

	if (new_dir_ino != KFS_INVALID_NID) {
		if (new_dir_ino == old_dir_ino && old_dir) {
			ihold(old_dir);
			new_dir = old_dir;
		} else {
			new_dir = kfs_iget(sbi->sb, new_dir_ino);
			if (IS_ERR(new_dir)) {
				err = PTR_ERR(new_dir);
				new_dir = NULL;
				goto out_put;
			}
		}
	}

	if (target_ino != KFS_INVALID_NID) {
		target = kfs_iget(sbi->sb, target_ino);
		if (IS_ERR(target)) {
			err = PTR_ERR(target);
			target = NULL;
			goto out_put;
		}
	}

	if (replaced_ino != KFS_INVALID_NID) {
		replaced = kfs_iget(sbi->sb, replaced_ino);
		if (IS_ERR(replaced)) {
			err = PTR_ERR(replaced);
			replaced = NULL;
			/*
			 * On KFS_TX_RENAME an overwritten victim created after
			 * the last CP may never have reached NIT; ignore -ENOENT.
			 */
			if (op == KFS_TX_RENAME && err == -ENOENT)
				err = 0;
			else
				goto out_put;
		}
	}

	switch (op) {
	case KFS_TX_CREATE:
	case KFS_TX_LINK: {
		struct inode *dst_dir = new_dir ? new_dir : old_dir;
		const struct qstr *dst_name = new_len ? &new_name : &old_name;

		if (!dst_dir || dst_name->len == 0 || target_ino == KFS_INVALID_NID) {
			err = -EUCLEAN;
			break;
		}
		err = kfs_replay_ensure_entry(dst_dir, dst_name, target_ino,
					      rec->file_type);
		break;
	}

	case KFS_TX_UNLINK:
		if (!old_dir || old_len == 0) {
			err = -EUCLEAN;
			break;
		}
		err = kfs_dir_lookup_ino(old_dir, &old_name, &cur_ino, NULL);
		if (err == 0 && (target_ino == KFS_INVALID_NID ||
				 cur_ino == target_ino))
			err = kfs_dir_delete_entry(old_dir, &old_name);
		else if (err == -ENOENT)
			err = 0;

		if (!err && target && target->i_nlink == 0)
			kfs_add_orphan(sbi, target);
		break;

	case KFS_TX_RENAME:
		if (!old_dir || !new_dir || old_len == 0 || new_len == 0 ||
		    target_ino == KFS_INVALID_NID) {
			err = -EUCLEAN;
			break;
		}

		err = kfs_replay_ensure_entry(new_dir, &new_name, target_ino,
					      rec->file_type);
		if (err)
			break;

		/*
		 * Only remove old_name if it still points to target_ino so a
		 * later tx reusing old_name is never clobbered.
		 */
		err = kfs_dir_lookup_ino(old_dir, &old_name, &cur_ino, NULL);
		if (err == 0 && cur_ino == target_ino)
			err = kfs_dir_delete_entry(old_dir, &old_name);
		else if (err == -ENOENT)
			err = 0;
		if (err)
			break;

		if (target && old_dir != new_dir &&
		    KFS_I(target)->i_parent_ino != new_dir->i_ino) {
			KFS_I(target)->i_parent_ino = new_dir->i_ino;
			kfs_mark_inode_dirty_meta(target);
		}
		/*
		 * Multi-hardlink overwrite renames commit via full checkpoint,
		 * so any victim replayed via KFS_TX_RENAME lost its final link.
		 * Guarding nlink <= 1 keeps replay 100% idempotent.
		 */
		if (replaced &&
		    (S_ISDIR(replaced->i_mode) || replaced->i_nlink <= 1)) {
			clear_nlink(replaced);
			kfs_add_orphan(sbi, replaced);
			kfs_mark_inode_dirty_meta(replaced);
		}
		break;

	case KFS_TX_RENAME_EXCHANGE: {
		u8 repl_ftype;

		if (!old_dir || !new_dir || old_len == 0 || new_len == 0 ||
		    target_ino == KFS_INVALID_NID || !replaced) {
			err = -EUCLEAN;
			break;
		}
		repl_ftype = kfs_mode_to_ftype(replaced->i_mode);

		err = kfs_replay_ensure_entry(old_dir, &old_name, replaced_ino,
					      repl_ftype);
		if (err)
			break;
		err = kfs_replay_ensure_entry(new_dir, &new_name, target_ino,
					      rec->file_type);
		if (err)
			break;

		if (old_dir != new_dir) {
			if (target &&
			    KFS_I(target)->i_parent_ino != new_dir->i_ino) {
				KFS_I(target)->i_parent_ino = new_dir->i_ino;
				kfs_mark_inode_dirty_meta(target);
			}
			if (KFS_I(replaced)->i_parent_ino != old_dir->i_ino) {
				KFS_I(replaced)->i_parent_ino = old_dir->i_ino;
				kfs_mark_inode_dirty_meta(replaced);
			}
		}
		break;
	}

	default:
		err = -EUCLEAN;
		break;
	}

out_put:
	iput(replaced);
	iput(target);
	iput(new_dir);
	iput(old_dir);
	return err;
}

const struct file_operations kfs_dir_operations = {
	.llseek		= generic_file_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= kfs_readdir,
	.fsync		= kfs_dir_fsync,
	.unlocked_ioctl	= kfs_ioctl,
};

const struct inode_operations kfs_dir_inode_operations = {
	.create		= kfs_create,
	.lookup		= kfs_lookup,
	.link		= kfs_link,
	.unlink		= kfs_unlink,
	.symlink	= kfs_symlink,
	.mkdir		= kfs_mkdir,
	.rmdir		= kfs_rmdir,
	.mknod		= kfs_mknod,
	.rename		= kfs_rename,
	.getattr	= kfs_getattr,
	.setattr	= kfs_setattr,
	.listxattr	= kfs_listxattr,
};

const struct inode_operations kfs_symlink_inode_operations = {
	.get_link	= kfs_get_link,
	.getattr	= kfs_getattr,
	.setattr	= kfs_setattr,
	.listxattr	= kfs_listxattr,
};

const struct inode_operations kfs_special_inode_operations = {
	.getattr	= kfs_getattr,
	.setattr	= kfs_setattr,
	.listxattr	= kfs_listxattr,
};
