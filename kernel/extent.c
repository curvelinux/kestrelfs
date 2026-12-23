// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS generation-tagged CoW extent B+tree (depth 0..3) and KFS_BLK_CSUM.
 *
 * Locking discipline:
 *   - All public mutators acquire ki->ext_rwsem (Rank 7) internally; callers
 *     must NOT hold ext_rwsem.
 *   - Never hold two node_inode folio locks (Rank 8) simultaneously: each
 *     tree hop grabs one folio, reads/edits it, and releases it before
 *     touching a parent, child, or sibling.
 *   - Every mutation updates inode->i_blocks, bumps ki->ext_seq (for iomap
 *     revalidation), and marks the inode metadata dirty.
 */

#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "kfs.h"

#define KFS_SECTORS_PER_BLK	(KFS_BLOCK_SIZE >> SECTOR_SHIFT)

/*
 * B+tree traversal path recorded top-down:
 *   path[0] is always the inode root (nid == inode->i_ino, level == depth).
 *   path[depth] is the leaf (level == 0).
 */
struct kfs_ext_path_elem {
	u64	nid;
	u16	idx;
};

struct kfs_ext_path {
	u16				depth;
	struct kfs_ext_path_elem	elem[KFS_EXT_MAX_DEPTH + 1];
};

static inline u32 kfs_inode_front_cap(const struct kfs_inode_info *ki)
{
	return KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
}

static inline u16 kfs_root_ext_max(const struct kfs_inode_info *ki)
{
	return kfs_inode_front_cap(ki) / sizeof(struct kfs_extent);
}

static inline u16 kfs_root_idx_max(const struct kfs_inode_info *ki)
{
	return kfs_inode_front_cap(ki) / sizeof(struct kfs_ext_idx);
}

static inline void kfs_ext_to_map(const struct kfs_extent *ext,
				  struct kfs_ext_map *map)
{
	map->logical_blk = le64_to_cpu(ext->logical_blk);
	map->physical_blk = le64_to_cpu(ext->physical_blk);
	map->len = le32_to_cpu(ext->len);
	map->flags = le16_to_cpu(ext->flags);
	map->csum_off = le16_to_cpu(ext->csum_off);
	map->csum_nid_gen = le64_to_cpu(ext->csum_nid_gen);
}

static inline void kfs_map_to_ext(const struct kfs_ext_map *map,
				  struct kfs_extent *ext)
{
	ext->logical_blk = cpu_to_le64(map->logical_blk);
	ext->physical_blk = cpu_to_le64(map->physical_blk);
	ext->len = cpu_to_le32(map->len);
	ext->flags = cpu_to_le16(map->flags);
	ext->csum_off = cpu_to_le16(map->csum_off);
	ext->csum_nid_gen = cpu_to_le64(map->csum_nid_gen);
}

static void kfs_invalidate_phys_range(struct kfs_sb_info *sbi,
				      u64 phys_start, u32 len)
{
	u32 i;

	if (phys_start == KFS_NULL_BLKADDR)
		return;

	for (i = 0; i < len; i++)
		kfs_invalidate_block(sbi, phys_start + i);
}

static void kfs_sub_inode_blocks(struct inode *inode, u64 nr_blks)
{
	u64 sectors = nr_blks * KFS_SECTORS_PER_BLK;

	if (inode->i_blocks >= sectors)
		inode->i_blocks -= sectors;
	else
		inode->i_blocks = 0;
}

static void kfs_add_inode_blocks(struct inode *inode, u64 nr_blks)
{
	inode->i_blocks += nr_blks * KFS_SECTORS_PER_BLK;
}

/*
 * Allocate and initialize a fresh KFS_BLK_EXT_NODE owned by @inode.
 */
static int kfs_ext_alloc_node(struct inode *inode, u16 level,
			      u64 *nid_out, u16 *gen_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct folio *folio;
	struct kfs_ext_node *node;
	u64 nid = 0;
	u16 gen = 0;
	int ret;

	ret = kfs_nid_alloc(sbi, inode->i_ino, &nid, &gen);
	if (ret)
		return ret;

	ret = kfs_nit_update(sbi, nid, inode->i_ino, KFS_NULL_BLKADDR, gen, 0);
	if (ret) {
		kfs_nid_free(sbi, nid);
		return ret;
	}

	folio = kfs_node_folio_get(sbi, nid, KFS_BLK_EXT_NODE);
	if (IS_ERR(folio)) {
		kfs_nid_free(sbi, nid);
		return PTR_ERR(folio);
	}

	node = kmap_local_folio(folio, 0);
	node->nhdr.level = cpu_to_le16(level);
	node->nhdr.entries = 0;
	node->nhdr.max_entries = cpu_to_le16(level == 0 ?
					     KFS_EXT_LEAF_MAX :
					     KFS_EXT_IDX_MAX);
	node->nhdr.flags = 0;
	node->nhdr.owner_ino = cpu_to_le64(inode->i_ino);
	node->nhdr.prev_nid = 0;
	node->nhdr.next_nid = 0;
	kunmap_local(node);

	kfs_node_folio_put(folio, true);

	*nid_out = nid;
	*gen_out = gen;
	return 0;
}

/*
 * Release an external metadata node (KFS_BLK_EXT_NODE or KFS_BLK_CSUM) owned by
 * @inode, invalidating its physical block and parking the NID in prefree_nids.
 */
static void kfs_free_owned_node(struct inode *inode, u64 nid)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_nit_cache_entry nit;

	if (nid < KFS_ROOT_INO || nid >= sbi->max_nid)
		return;

	if (kfs_nit_lookup(sbi, nid, &nit) != 0)
		return;
	if (nit.ino != inode->i_ino || (nit.flags & KFS_NIT_FLAG_PREFREE))
		return;

	if (nit.blk_addr != KFS_NULL_BLKADDR)
		kfs_invalidate_block(sbi, nit.blk_addr);

	truncate_inode_pages_range(sbi->node_inode->i_mapping,
				   (loff_t)nid << KFS_BLOCK_SHIFT,
				   ((loff_t)(nid + 1) << KFS_BLOCK_SHIFT) - 1);
	kfs_nid_free(sbi, nid);
	if (KFS_I(inode)->i_ext_depth > 0)
		kfs_mark_inode_need_cp(sbi, inode);
}

/*
 * Load and validate a child KFS_BLK_EXT_NODE through its packed (nid, gen).
 * Enforces 16-bit NIT generation match, NIT owner_ino, nhdr.owner_ino, level,
 * and entry-count bounds before returning the locked folio.
 */
static struct folio *kfs_ext_get_child(struct inode *inode, u64 nid_gen,
				       u16 expected_level)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	u64 nid = kfs_nid_gen_nid(nid_gen);
	u16 expected_gen = kfs_nid_gen_gen(nid_gen);
	struct kfs_nit_cache_entry nit;
	struct kfs_ext_node *node;
	struct folio *folio;
	u16 level, entries, max_entries, expected_max;
	int ret;

	ret = kfs_nit_lookup(sbi, nid, &nit);
	if (ret)
		return ERR_PTR(ret);

	if ((nit.gen & KFS_NID_GEN_MASK) != expected_gen ||
	    nit.ino != inode->i_ino) {
		kfs_handle_error(sbi,
			"ext child gen/owner mismatch ino=%llu nid=%llu exp_gen=%u got_gen=%u nit_ino=%llu",
			(u64)inode->i_ino, nid, expected_gen,
			nit.gen & KFS_NID_GEN_MASK, nit.ino);
		return ERR_PTR(-EUCLEAN);
	}

	folio = kfs_node_folio_get(sbi, nid, KFS_BLK_EXT_NODE);
	if (IS_ERR(folio))
		return folio;

	node = kmap_local_folio(folio, 0);
	level = le16_to_cpu(node->nhdr.level);
	entries = le16_to_cpu(node->nhdr.entries);
	max_entries = le16_to_cpu(node->nhdr.max_entries);
	expected_max = (expected_level == 0) ? KFS_EXT_LEAF_MAX :
					       KFS_EXT_IDX_MAX;

	if (le64_to_cpu(node->nhdr.owner_ino) != inode->i_ino ||
	    level != expected_level ||
	    max_entries != expected_max ||
	    entries > max_entries) {
		kunmap_local(node);
		kfs_node_folio_put(folio, false);
		kfs_handle_error(sbi,
			"corrupt ext_node nid=%llu ino=%llu level=%u/%u entries=%u/%u",
			nid, (u64)inode->i_ino, level, expected_level,
			entries, max_entries);
		return ERR_PTR(-EUCLEAN);
	}
	kunmap_local(node);

	return folio;
}

/*
 * Binary search sorted index array for the rightmost entry with
 * logical_blk <= target. Returns 0 if target precedes all keys.
 */
static u16 kfs_idx_search(const struct kfs_ext_idx *idx, u16 count, u64 target)
{
	u16 lo = 0, hi = count;

	while (lo < hi) {
		u16 mid = lo + ((hi - lo) >> 1);

		if (le64_to_cpu(idx[mid].logical_blk) <= target)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo > 0 ? lo - 1 : 0;
}

/*
 * Binary search sorted extent array for the first extent with
 * logical_blk + len > target (either covering target or the first extent
 * strictly after target). Returns @count if all extents lie before @target.
 */
static u16 kfs_leaf_search(const struct kfs_extent *exts, u16 count, u64 target)
{
	u16 lo = 0, hi = count;

	while (lo < hi) {
		u16 mid = lo + ((hi - lo) >> 1);
		u64 end = le64_to_cpu(exts[mid].logical_blk) +
			  le32_to_cpu(exts[mid].len);

		if (end <= target)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/*
 * Descend from inode root down to the leaf that covers (or immediately follows)
 * @logical_blk. Releases each folio before descending so only one Rank 8 lock
 * is held at a time.
 */
static int kfs_ext_find_path(struct inode *inode, u64 logical_blk,
			     struct kfs_ext_path *path)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	u16 depth = ki->i_ext_depth;
	u16 lvl;
	u64 child_nid_gen = 0;

	path->depth = depth;
	path->elem[0].nid = inode->i_ino;
	path->elem[0].idx = 0;

	if (depth == 0)
		return 0;

	if (ki->i_ext_count == 0)
		return 0;

	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	{
		const struct kfs_inode *raw = kmap_local_folio(folio, 0);
		const struct kfs_ext_idx *root_idx =
			(const struct kfs_ext_idx *)raw->payload;
		u16 pos = kfs_idx_search(root_idx, ki->i_ext_count, logical_blk);

		path->elem[0].idx = pos;
		child_nid_gen = le64_to_cpu(root_idx[pos].child_nid_gen);
		kunmap_local(raw);
	}
	kfs_node_folio_put(folio, false);

	for (lvl = 1; lvl <= depth; lvl++) {
		u16 expected_node_lvl = depth - lvl;
		struct kfs_ext_node *node;
		u16 entries;

		folio = kfs_ext_get_child(inode, child_nid_gen,
					  expected_node_lvl);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		path->elem[lvl].nid = kfs_nid_gen_nid(child_nid_gen);

		if (expected_node_lvl == 0) {
			path->elem[lvl].idx = 0;
			kfs_node_folio_put(folio, false);
			break;
		}

		node = kmap_local_folio(folio, 0);
		entries = le16_to_cpu(node->nhdr.entries);
		if (entries == 0) {
			kunmap_local(node);
			kfs_node_folio_put(folio, false);
			kfs_handle_error(sbi,
				"empty internal ext_node nid=%llu ino=%llu",
				path->elem[lvl].nid, (u64)inode->i_ino);
			return -EUCLEAN;
		}
		path->elem[lvl].idx = kfs_idx_search(node->body.idx, entries,
						     logical_blk);
		child_nid_gen = le64_to_cpu(
			node->body.idx[path->elem[lvl].idx].child_nid_gen);
		kunmap_local(node);
		kfs_node_folio_put(folio, false);
	}

	return 0;
}

/*
 * Locate the next extent's starting logical_blk beyond the current leaf
 * (used to size holes accurately across leaf boundaries).
 */
static int kfs_ext_next_leaf_start(struct inode *inode, u64 next_nid,
				   u64 *start_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct folio *folio;
	const struct kfs_ext_node *node;
	u16 entries;

	if (next_nid == KFS_INVALID_NID) {
		*start_out = U64_MAX;
		return 0;
	}

	folio = kfs_node_folio_get(sbi, next_nid, KFS_BLK_EXT_NODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	node = kmap_local_folio(folio, 0);
	entries = le16_to_cpu(node->nhdr.entries);
	if (le64_to_cpu(node->nhdr.owner_ino) != inode->i_ino ||
	    le16_to_cpu(node->nhdr.level) != 0) {
		kunmap_local(node);
		kfs_node_folio_put(folio, false);
		return -EUCLEAN;
	}
	*start_out = (entries > 0) ?
		le64_to_cpu(node->body.leaf[0].logical_blk) : U64_MAX;
	kunmap_local(node);
	kfs_node_folio_put(folio, false);
	return 0;
}

/*
 * Fail closed if any on-disk extent in the current leaf is malformed.
 * Checking the whole leaf (not only the covering slot) keeps wraparound
 * lengths from hiding behind kfs_leaf_search()'s end-key comparison.
 */
static int kfs_validate_leaf_extents(struct kfs_sb_info *sbi,
				     const struct kfs_extent *exts, u16 count)
{
	u16 i;

	for (i = 0; i < count; i++) {
		struct kfs_ext_map map;

		kfs_ext_to_map(&exts[i], &map);
		if (kfs_validate_ext_map(sbi, &map)) {
			kfs_handle_error(sbi,
				"corrupt extent lblk=%llu pblk=%llu len=%u flags=0x%x",
				map.logical_blk, map.physical_blk, map.len,
				map.flags);
			return -EUCLEAN;
		}
	}
	return 0;
}

static int kfs_ext_lookup_locked(struct inode *inode, u64 logical_blk,
				 struct kfs_ext_map *map)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_ext_path path;
	struct folio *folio;
	u64 next_start = U64_MAX;
	u64 next_leaf_nid = KFS_INVALID_NID;
	int ret;

	memset(map, 0, sizeof(*map));
	map->logical_blk = logical_blk;
	map->physical_blk = KFS_NULL_BLKADDR;
	/* U32_MAX signals an unbounded trailing hole (no subsequent extent). */
	map->len = U32_MAX;

	if (ki->i_ext_count == 0)
		return 0;

	ret = kfs_ext_find_path(inode, logical_blk, &path);
	if (ret)
		return ret;

	if (path.depth == 0) {
		const struct kfs_inode *raw;
		const struct kfs_extent *exts;
		u16 pos;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		raw = kmap_local_folio(folio, 0);
		exts = (const struct kfs_extent *)raw->payload;
		ret = kfs_validate_leaf_extents(sbi, exts, ki->i_ext_count);
		if (ret) {
			kunmap_local(raw);
			kfs_node_folio_put(folio, false);
			return ret;
		}
		pos = kfs_leaf_search(exts, ki->i_ext_count, logical_blk);
		if (pos < ki->i_ext_count) {
			u64 e_start = le64_to_cpu(exts[pos].logical_blk);

			if (e_start <= logical_blk) {
				kfs_ext_to_map(&exts[pos], map);
				kunmap_local(raw);
				kfs_node_folio_put(folio, false);
				return 0;
			}
			next_start = e_start;
		}
		kunmap_local(raw);
		kfs_node_folio_put(folio, false);
	} else {
		const struct kfs_ext_node *node;
		u16 entries, pos;

		folio = kfs_node_folio_get(sbi, path.elem[path.depth].nid,
					   KFS_BLK_EXT_NODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		node = kmap_local_folio(folio, 0);
		entries = le16_to_cpu(node->nhdr.entries);
		ret = kfs_validate_leaf_extents(sbi, node->body.leaf, entries);
		if (ret) {
			kunmap_local(node);
			kfs_node_folio_put(folio, false);
			return ret;
		}
		pos = kfs_leaf_search(node->body.leaf, entries, logical_blk);
		if (pos < entries) {
			u64 e_start = le64_to_cpu(node->body.leaf[pos].logical_blk);

			if (e_start <= logical_blk) {
				kfs_ext_to_map(&node->body.leaf[pos], map);
				kunmap_local(node);
				kfs_node_folio_put(folio, false);
				return 0;
			}
			next_start = e_start;
		} else {
			next_leaf_nid = le64_to_cpu(node->nhdr.next_nid);
		}
		kunmap_local(node);
		kfs_node_folio_put(folio, false);

		if (next_start == U64_MAX && next_leaf_nid != KFS_INVALID_NID) {
			ret = kfs_ext_next_leaf_start(inode, next_leaf_nid,
						      &next_start);
			if (ret)
				return ret;
		}
	}

	if (next_start != U64_MAX && next_start > logical_blk) {
		u64 hole_len = next_start - logical_blk;

		map->len = min_t(u64, hole_len, U32_MAX - 1);
	}
	return 0;
}

int kfs_ext_lookup(struct inode *inode, u64 logical_blk,
		   struct kfs_ext_map *map)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret;

	down_read(&ki->ext_rwsem);
	ret = kfs_ext_lookup_locked(inode, logical_blk, map);
	up_read(&ki->ext_rwsem);

	return ret;
}

/*
 * Load sibling leaf @nid and return its entry count plus first logical_blk.
 * Releases the folio before returning so Rank 8 is never nested.
 */
static int kfs_ext_leaf_first_key(struct inode *inode, u64 nid,
				  u16 *entries_out, u64 *first_key_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct folio *folio;
	const struct kfs_ext_node *node;
	u16 entries;

	folio = kfs_node_folio_get(sbi, nid, KFS_BLK_EXT_NODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	node = kmap_local_folio(folio, 0);
	entries = le16_to_cpu(node->nhdr.entries);
	if (le64_to_cpu(node->nhdr.owner_ino) != inode->i_ino ||
	    le16_to_cpu(node->nhdr.level) != 0 ||
	    entries > KFS_EXT_LEAF_MAX) {
		kunmap_local(node);
		kfs_node_folio_put(folio, false);
		kfs_handle_error(sbi,
			"corrupt sibling ext_node nid=%llu ino=%llu",
			nid, (u64)inode->i_ino);
		return -EUCLEAN;
	}

	*entries_out = entries;
	*first_key_out = (entries > 0) ?
		le64_to_cpu(node->body.leaf[0].logical_blk) : 0;
	kunmap_local(node);
	kfs_node_folio_put(folio, false);
	return 0;
}

/*
 * Follow @next_nid from leaf @cur_nid, requiring strictly increasing keys.
 * On success *@next_start_out is the next leaf's first logical_blk.
 */
static int kfs_ext_advance_sibling_leaf(struct inode *inode, u64 cur_nid,
					u16 cur_entries, u64 cur_last_lblk,
					u64 next_nid, u64 *next_start_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	u16 next_entries = 0;
	u64 next_first = 0;
	int ret;

	if (next_nid == KFS_INVALID_NID) {
		*next_start_out = U64_MAX;
		return 0;
	}

	ret = kfs_ext_leaf_first_key(inode, next_nid, &next_entries,
				     &next_first);
	if (ret)
		return ret;

	if (!kfs_ext_sibling_hop_ok(cur_nid, next_nid, cur_entries,
				    cur_last_lblk, next_entries, next_first)) {
		kfs_handle_error(sbi,
			"corrupt extent sibling hop ino=%llu cur_nid=%llu next_nid=%llu cur_last=%llu next_first=%llu entries=%u/%u",
			(u64)inode->i_ino, cur_nid, next_nid, cur_last_lblk,
			next_first, cur_entries, next_entries);
		return -EUCLEAN;
	}

	*next_start_out = next_first;
	return 0;
}

/*
 * Check whether two adjacent extents (left immediately preceding right) can be
 * coalesced while honoring the KFS_CSUM_PER_BLOCK == 1008 cap on checksummed
 * extents.
 */
static bool kfs_ext_can_merge(const struct kfs_extent *left,
			      const struct kfs_extent *right)
{
	u64 l_lblk = le64_to_cpu(left->logical_blk);
	u64 l_pblk = le64_to_cpu(left->physical_blk);
	u32 l_len = le32_to_cpu(left->len);
	u16 l_flags = le16_to_cpu(left->flags);

	u64 r_lblk = le64_to_cpu(right->logical_blk);
	u64 r_pblk = le64_to_cpu(right->physical_blk);
	u32 r_len = le32_to_cpu(right->len);
	u16 r_flags = le16_to_cpu(right->flags);

	if (l_flags != r_flags)
		return false;
	if (l_lblk + l_len != r_lblk)
		return false;
	if (l_pblk + l_len != r_pblk)
		return false;

	if (l_flags & KFS_EXT_CSUM_VALID) {
		if (left->csum_nid_gen != right->csum_nid_gen)
			return false;
		if ((u32)le16_to_cpu(left->csum_off) + l_len !=
		    le16_to_cpu(right->csum_off))
			return false;
		if ((u64)l_len + r_len > KFS_CSUM_PER_BLOCK)
			return false;
	} else {
		if ((u64)l_len + r_len > KFS_EXT_MAX_LEN_NOCSUM)
			return false;
	}
	return true;
}

/*
 * Update parent index keys upward when slot 0 of a child node changes its
 * minimum logical_blk.
 */
static int kfs_ext_fixup_keys(struct inode *inode,
			      const struct kfs_ext_path *path,
			      u16 start_lvl, u64 new_key)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct folio *folio;
	int lvl;

	for (lvl = (int)start_lvl - 1; lvl >= 0; lvl--) {
		u16 idx = path->elem[lvl].idx;

		if (lvl == 0) {
			struct kfs_inode *raw;
			struct kfs_ext_idx *root_idx;

			folio = kfs_node_folio_get(sbi, inode->i_ino,
						   KFS_BLK_INODE);
			if (IS_ERR(folio))
				return PTR_ERR(folio);
			raw = kmap_local_folio(folio, 0);
			root_idx = (struct kfs_ext_idx *)raw->payload;
			root_idx[idx].logical_blk = cpu_to_le64(new_key);
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			break;
		}

		folio = kfs_node_folio_get(sbi, path->elem[lvl].nid,
					   KFS_BLK_EXT_NODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);
		{
			struct kfs_ext_node *node = kmap_local_folio(folio, 0);

			node->body.idx[idx].logical_blk = cpu_to_le64(new_key);
			kunmap_local(node);
		}
		kfs_node_folio_put(folio, true);

		if (idx != 0)
			break;
	}

	return 0;
}

/*
 * Escalate tree depth by 1 by moving the inode's inline root (extents at
 * depth 0 or root indices at depth 1..2) into a freshly allocated node.
 * Strictly preserves tail inline xattrs in payload[front_cap .. 3839].
 */
static int kfs_ext_grow_depth(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 front_cap = kfs_inode_front_cap(ki);
	u16 old_depth = ki->i_ext_depth;
	u16 old_count = ki->i_ext_count;
	struct folio *in_folio, *child_folio;
	struct kfs_inode *raw;
	struct kfs_ext_node *child;
	struct kfs_ext_idx *root_idx;
	u64 child_nid = 0;
	u16 child_gen = 0;
	u64 first_key = 0;
	void *tmp;
	size_t copy_bytes;
	int ret;

	if (old_depth >= KFS_EXT_MAX_DEPTH)
		return -EFBIG;

	copy_bytes = (old_depth == 0) ?
		old_count * sizeof(struct kfs_extent) :
		old_count * sizeof(struct kfs_ext_idx);

	tmp = kmalloc(copy_bytes ? copy_bytes : 1, GFP_NOFS);
	if (!tmp)
		return -ENOMEM;

	ret = kfs_ext_alloc_node(inode, old_depth, &child_nid, &child_gen);
	if (ret) {
		kfree(tmp);
		return ret;
	}

	/* Snapshot inline root entries and release inode folio before grabbing child. */
	in_folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(in_folio)) {
		kfree(tmp);
		kfs_free_owned_node(inode, child_nid);
		return PTR_ERR(in_folio);
	}
	raw = kmap_local_folio(in_folio, 0);
	if (copy_bytes)
		memcpy(tmp, raw->payload, copy_bytes);
	if (old_count > 0) {
		if (old_depth == 0)
			first_key = le64_to_cpu(
				((struct kfs_extent *)tmp)[0].logical_blk);
		else
			first_key = le64_to_cpu(
				((struct kfs_ext_idx *)tmp)[0].logical_blk);
	}
	kunmap_local(raw);
	kfs_node_folio_put(in_folio, false);

	/* Populate the new child node. */
	child_folio = kfs_node_folio_get(sbi, child_nid, KFS_BLK_EXT_NODE);
	if (IS_ERR(child_folio)) {
		kfree(tmp);
		kfs_free_owned_node(inode, child_nid);
		return PTR_ERR(child_folio);
	}
	child = kmap_local_folio(child_folio, 0);
	if (copy_bytes)
		memcpy(&child->body, tmp, copy_bytes);
	child->nhdr.entries = cpu_to_le16(old_count);
	kunmap_local(child);
	kfs_node_folio_put(child_folio, true);
	kfree(tmp);

	/* Rewrite inode front payload as a single-entry root index. */
	in_folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(in_folio)) {
		kfs_free_owned_node(inode, child_nid);
		return PTR_ERR(in_folio);
	}

	raw = kmap_local_folio(in_folio, 0);
	memset(raw->payload, 0, front_cap);
	root_idx = (struct kfs_ext_idx *)raw->payload;
	root_idx[0].logical_blk = cpu_to_le64(first_key);
	root_idx[0].child_nid_gen =
		cpu_to_le64(kfs_nid_gen_pack(child_nid, child_gen));
	kunmap_local(raw);
	kfs_node_folio_put(in_folio, true);

	ki->i_ext_depth = old_depth + 1;
	ki->i_ext_count = 1;
	return 0;
}

/*
 * Insert a promoted (key, child_nid_gen) pair into parent level @lvl along
 * @path, splitting internal nodes upward if needed and growing depth at root.
 */
static int kfs_ext_insert_idx_up(struct inode *inode,
				 struct kfs_ext_path *path,
				 int lvl, u64 key, u64 child_nid_gen)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);

	while (lvl >= 0) {
		struct folio *folio;

		if (lvl == 0) {
			u16 max_root = kfs_root_idx_max(ki);
			struct kfs_inode *raw;
			struct kfs_ext_idx *arr;
			u16 pos;

			if (ki->i_ext_count >= max_root) {
				int ret = kfs_ext_grow_depth(inode);

				if (ret)
					return ret;
				/*
				 * Old root moved into the single child at
				 * depth-1; re-walk to insert the promoted key
				 * into the new internal level.
				 */
				ret = kfs_ext_find_path(inode, key, path);
				if (ret)
					return ret;
				lvl = 1;
				continue;
			}

			folio = kfs_node_folio_get(sbi, inode->i_ino,
						   KFS_BLK_INODE);
			if (IS_ERR(folio))
				return PTR_ERR(folio);
			raw = kmap_local_folio(folio, 0);
			arr = (struct kfs_ext_idx *)raw->payload;
			pos = path->elem[0].idx + 1;
			if (pos > ki->i_ext_count)
				pos = ki->i_ext_count;
			if (pos < ki->i_ext_count)
				memmove(&arr[pos + 1], &arr[pos],
					(ki->i_ext_count - pos) *
					sizeof(struct kfs_ext_idx));
			arr[pos].logical_blk = cpu_to_le64(key);
			arr[pos].child_nid_gen = cpu_to_le64(child_nid_gen);
			ki->i_ext_count++;
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		/* Internal node at path->elem[lvl].nid. */
		folio = kfs_node_folio_get(sbi, path->elem[lvl].nid,
					   KFS_BLK_EXT_NODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);

		{
			struct kfs_ext_node *node = kmap_local_folio(folio, 0);
			u16 entries = le16_to_cpu(node->nhdr.entries);
			u16 node_lvl = le16_to_cpu(node->nhdr.level);
			u16 pos = path->elem[lvl].idx + 1;

			if (pos > entries)
				pos = entries;

			if (entries < KFS_EXT_IDX_MAX) {
				if (pos < entries)
					memmove(&node->body.idx[pos + 1],
						&node->body.idx[pos],
						(entries - pos) *
						sizeof(struct kfs_ext_idx));
				node->body.idx[pos].logical_blk =
					cpu_to_le64(key);
				node->body.idx[pos].child_nid_gen =
					cpu_to_le64(child_nid_gen);
				node->nhdr.entries = cpu_to_le16(entries + 1);
				kunmap_local(node);
				kfs_node_folio_put(folio, true);
				return 0;
			}

			/* Full internal node: split into left + new right sibling. */
			{
				struct kfs_ext_idx *all;
				struct folio *rfolio;
				struct kfs_ext_node *rnode;
				u64 rnid = 0, old_next;
				u16 rgen = 0;
				u16 total = entries + 1;
				u16 left_cnt = total / 2;
				u16 right_cnt = total - left_cnt;
				u64 promote_key;
				int ret;

				all = kmalloc_array(total, sizeof(*all),
						    GFP_NOFS);
				if (!all) {
					kunmap_local(node);
					kfs_node_folio_put(folio, false);
					return -ENOMEM;
				}
				memcpy(all, node->body.idx,
				       pos * sizeof(*all));
				all[pos].logical_blk = cpu_to_le64(key);
				all[pos].child_nid_gen =
					cpu_to_le64(child_nid_gen);
				if (pos < entries)
					memcpy(&all[pos + 1],
					       &node->body.idx[pos],
					       (entries - pos) * sizeof(*all));

				old_next = le64_to_cpu(node->nhdr.next_nid);
				kunmap_local(node);
				kfs_node_folio_put(folio, false);

				ret = kfs_ext_alloc_node(inode, node_lvl,
							 &rnid, &rgen);
				if (ret) {
					kfree(all);
					return ret;
				}

				/* Write left half back to current node. */
				folio = kfs_node_folio_get(sbi,
							   path->elem[lvl].nid,
							   KFS_BLK_EXT_NODE);
				if (IS_ERR(folio)) {
					kfree(all);
					kfs_free_owned_node(inode, rnid);
					return PTR_ERR(folio);
				}
				node = kmap_local_folio(folio, 0);
				memcpy(node->body.idx, all,
				       left_cnt * sizeof(*all));
				node->nhdr.entries = cpu_to_le16(left_cnt);
				node->nhdr.next_nid = cpu_to_le64(rnid);
				kunmap_local(node);
				kfs_node_folio_put(folio, true);

				/* Populate right sibling. */
				rfolio = kfs_node_folio_get(sbi, rnid,
							    KFS_BLK_EXT_NODE);
				if (IS_ERR(rfolio)) {
					kfree(all);
					return PTR_ERR(rfolio);
				}
				rnode = kmap_local_folio(rfolio, 0);
				memcpy(rnode->body.idx, &all[left_cnt],
				       right_cnt * sizeof(*all));
				rnode->nhdr.entries = cpu_to_le16(right_cnt);
				rnode->nhdr.prev_nid =
					cpu_to_le64(path->elem[lvl].nid);
				rnode->nhdr.next_nid = cpu_to_le64(old_next);
				promote_key = le64_to_cpu(all[left_cnt].logical_blk);
				kunmap_local(rnode);
				kfs_node_folio_put(rfolio, true);
				kfree(all);

				/* Patch old_next->prev_nid if present. */
				if (old_next != KFS_INVALID_NID) {
					struct folio *nfolio =
						kfs_node_folio_get(sbi, old_next,
							KFS_BLK_EXT_NODE);
					if (!IS_ERR(nfolio)) {
						struct kfs_ext_node *nn =
							kmap_local_folio(nfolio, 0);
						nn->nhdr.prev_nid =
							cpu_to_le64(rnid);
						kunmap_local(nn);
						kfs_node_folio_put(nfolio, true);
					}
				}

				key = promote_key;
				child_nid_gen = kfs_nid_gen_pack(rnid, rgen);
				lvl--;
			}
		}
	}

	return 0;
}

/*
 * Insert a single non-overlapping extent @new_ext into the tree, coalescing
 * with left/right neighbors when contiguous and splitting leaves/growing depth
 * as needed. Caller holds ki->ext_rwsem for write.
 */
static int kfs_ext_insert_nonoverlap(struct inode *inode,
				     const struct kfs_extent *new_ext)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_ext_path path;
	u64 logical_blk = le64_to_cpu(new_ext->logical_blk);
	int ret;

retry:
	ret = kfs_ext_find_path(inode, logical_blk, &path);
	if (ret)
		return ret;

	if (path.depth == 0) {
		struct folio *folio;
		struct kfs_inode *raw;
		struct kfs_extent *exts;
		u16 count = ki->i_ext_count;
		u16 max_ext = kfs_root_ext_max(ki);
		u16 pos;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);
		raw = kmap_local_folio(folio, 0);
		exts = (struct kfs_extent *)raw->payload;
		pos = kfs_leaf_search(exts, count, logical_blk);

		/* Try left merge (and subsequent right merge). */
		if (pos > 0 && kfs_ext_can_merge(&exts[pos - 1], new_ext)) {
			exts[pos - 1].len = cpu_to_le32(
				le32_to_cpu(exts[pos - 1].len) +
				le32_to_cpu(new_ext->len));
			if (pos < count &&
			    kfs_ext_can_merge(&exts[pos - 1], &exts[pos])) {
				exts[pos - 1].len = cpu_to_le32(
					le32_to_cpu(exts[pos - 1].len) +
					le32_to_cpu(exts[pos].len));
				if (pos + 1 < count)
					memmove(&exts[pos], &exts[pos + 1],
						(count - pos - 1) *
						sizeof(struct kfs_extent));
				ki->i_ext_count--;
			}
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		/* Try right merge. */
		if (pos < count && kfs_ext_can_merge(new_ext, &exts[pos])) {
			u32 merged_len = le32_to_cpu(new_ext->len) +
					 le32_to_cpu(exts[pos].len);
			exts[pos] = *new_ext;
			exts[pos].len = cpu_to_le32(merged_len);
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		if (count < max_ext) {
			if (pos < count)
				memmove(&exts[pos + 1], &exts[pos],
					(count - pos) *
					sizeof(struct kfs_extent));
			exts[pos] = *new_ext;
			ki->i_ext_count++;
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		kunmap_local(raw);
		kfs_node_folio_put(folio, false);

		ret = kfs_ext_grow_depth(inode);
		if (ret)
			return ret;
		goto retry;
	}

	/* External leaf node at path.elem[path.depth].nid. */
	{
		u64 leaf_nid = path.elem[path.depth].nid;
		struct folio *folio;
		struct kfs_ext_node *node;
		struct kfs_extent *exts;
		u16 count, pos;
		bool update_min_key = false;

		folio = kfs_node_folio_get(sbi, leaf_nid, KFS_BLK_EXT_NODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);
		node = kmap_local_folio(folio, 0);
		exts = node->body.leaf;
		count = le16_to_cpu(node->nhdr.entries);
		pos = kfs_leaf_search(exts, count, logical_blk);

		/* Try left merge (and subsequent right merge). */
		if (pos > 0 && kfs_ext_can_merge(&exts[pos - 1], new_ext)) {
			exts[pos - 1].len = cpu_to_le32(
				le32_to_cpu(exts[pos - 1].len) +
				le32_to_cpu(new_ext->len));
			if (pos < count &&
			    kfs_ext_can_merge(&exts[pos - 1], &exts[pos])) {
				exts[pos - 1].len = cpu_to_le32(
					le32_to_cpu(exts[pos - 1].len) +
					le32_to_cpu(exts[pos].len));
				if (pos + 1 < count)
					memmove(&exts[pos], &exts[pos + 1],
						(count - pos - 1) *
						sizeof(struct kfs_extent));
				node->nhdr.entries = cpu_to_le16(count - 1);
			}
			kunmap_local(node);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		/* Try right merge. */
		if (pos < count && kfs_ext_can_merge(new_ext, &exts[pos])) {
			u32 merged_len = le32_to_cpu(new_ext->len) +
					 le32_to_cpu(exts[pos].len);
			exts[pos] = *new_ext;
			exts[pos].len = cpu_to_le32(merged_len);
			update_min_key = (pos == 0);
			kunmap_local(node);
			kfs_node_folio_put(folio, true);
			if (update_min_key)
				return kfs_ext_fixup_keys(inode, &path,
							  path.depth,
							  logical_blk);
			return 0;
		}

		if (count < KFS_EXT_LEAF_MAX) {
			if (pos < count)
				memmove(&exts[pos + 1], &exts[pos],
					(count - pos) *
					sizeof(struct kfs_extent));
			exts[pos] = *new_ext;
			node->nhdr.entries = cpu_to_le16(count + 1);
			update_min_key = (pos == 0);
			kunmap_local(node);
			kfs_node_folio_put(folio, true);
			if (update_min_key)
				return kfs_ext_fixup_keys(inode, &path,
							  path.depth,
							  logical_blk);
			return 0;
		}

		/* Leaf full: split into left + right sibling leaf. */
		{
			struct kfs_extent *all;
			struct folio *rfolio;
			struct kfs_ext_node *rnode;
			u64 rnid = 0, old_next, promote_key, left_min_key;
			u16 rgen = 0;
			u16 total = count + 1;
			u16 left_cnt = total / 2;
			u16 right_cnt = total - left_cnt;

			all = kmalloc_array(total, sizeof(*all), GFP_NOFS);
			if (!all) {
				kunmap_local(node);
				kfs_node_folio_put(folio, false);
				return -ENOMEM;
			}
			memcpy(all, exts, pos * sizeof(*all));
			all[pos] = *new_ext;
			if (pos < count)
				memcpy(&all[pos + 1], &exts[pos],
				       (count - pos) * sizeof(*all));

			old_next = le64_to_cpu(node->nhdr.next_nid);
			left_min_key = le64_to_cpu(all[0].logical_blk);
			promote_key = le64_to_cpu(all[left_cnt].logical_blk);
			kunmap_local(node);
			kfs_node_folio_put(folio, false);

			ret = kfs_ext_alloc_node(inode, 0, &rnid, &rgen);
			if (ret) {
				kfree(all);
				return ret;
			}

			/* Write left half. */
			folio = kfs_node_folio_get(sbi, leaf_nid,
						   KFS_BLK_EXT_NODE);
			if (IS_ERR(folio)) {
				kfree(all);
				kfs_free_owned_node(inode, rnid);
				return PTR_ERR(folio);
			}
			node = kmap_local_folio(folio, 0);
			memcpy(node->body.leaf, all, left_cnt * sizeof(*all));
			node->nhdr.entries = cpu_to_le16(left_cnt);
			node->nhdr.next_nid = cpu_to_le64(rnid);
			kunmap_local(node);
			kfs_node_folio_put(folio, true);

			/* Write right sibling. */
			rfolio = kfs_node_folio_get(sbi, rnid,
						    KFS_BLK_EXT_NODE);
			if (IS_ERR(rfolio)) {
				kfree(all);
				return PTR_ERR(rfolio);
			}
			rnode = kmap_local_folio(rfolio, 0);
			memcpy(rnode->body.leaf, &all[left_cnt],
			       right_cnt * sizeof(*all));
			rnode->nhdr.entries = cpu_to_le16(right_cnt);
			rnode->nhdr.prev_nid = cpu_to_le64(leaf_nid);
			rnode->nhdr.next_nid = cpu_to_le64(old_next);
			kunmap_local(rnode);
			kfs_node_folio_put(rfolio, true);
			kfree(all);

			if (old_next != KFS_INVALID_NID) {
				struct folio *nfolio =
					kfs_node_folio_get(sbi, old_next,
							   KFS_BLK_EXT_NODE);
				if (!IS_ERR(nfolio)) {
					struct kfs_ext_node *nn =
						kmap_local_folio(nfolio, 0);
					nn->nhdr.prev_nid = cpu_to_le64(rnid);
					kunmap_local(nn);
					kfs_node_folio_put(nfolio, true);
				}
			}

			if (pos == 0) {
				ret = kfs_ext_fixup_keys(inode, &path,
							 path.depth,
							 left_min_key);
				if (ret)
					return ret;
			}

			return kfs_ext_insert_idx_up(inode, &path,
						     (int)path.depth - 1,
						     promote_key,
						     kfs_nid_gen_pack(rnid, rgen));
		}
	}
}

/*
 * Remove an emptied node at path->elem[lvl] from its parent (and unlink it
 * from sibling pointers). Cascades upward if the parent also empties.
 */
static int kfs_ext_remove_empty_node(struct inode *inode,
				     const struct kfs_ext_path *path,
				     u16 lvl)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);

	while (lvl > 0) {
		u64 nid = path->elem[lvl].nid;
		u64 prev_nid = KFS_INVALID_NID, next_nid = KFS_INVALID_NID;
		struct folio *folio;
		struct kfs_ext_node *node;
		u16 p_idx = path->elem[lvl - 1].idx;

		/* Read sibling links before freeing the empty node. */
		folio = kfs_node_folio_get(sbi, nid, KFS_BLK_EXT_NODE);
		if (!IS_ERR(folio)) {
			node = kmap_local_folio(folio, 0);
			prev_nid = le64_to_cpu(node->nhdr.prev_nid);
			next_nid = le64_to_cpu(node->nhdr.next_nid);
			kunmap_local(node);
			kfs_node_folio_put(folio, false);
		}

		if (prev_nid != KFS_INVALID_NID) {
			folio = kfs_node_folio_get(sbi, prev_nid,
						   KFS_BLK_EXT_NODE);
			if (!IS_ERR(folio)) {
				node = kmap_local_folio(folio, 0);
				node->nhdr.next_nid = cpu_to_le64(next_nid);
				kunmap_local(node);
				kfs_node_folio_put(folio, true);
			}
		}
		if (next_nid != KFS_INVALID_NID) {
			folio = kfs_node_folio_get(sbi, next_nid,
						   KFS_BLK_EXT_NODE);
			if (!IS_ERR(folio)) {
				node = kmap_local_folio(folio, 0);
				node->nhdr.prev_nid = cpu_to_le64(prev_nid);
				kunmap_local(node);
				kfs_node_folio_put(folio, true);
			}
		}

		kfs_free_owned_node(inode, nid);

		/* Delete parent index entry at lvl - 1. */
		if (lvl == 1) {
			struct kfs_inode *raw;
			struct kfs_ext_idx *arr;

			folio = kfs_node_folio_get(sbi, inode->i_ino,
						   KFS_BLK_INODE);
			if (IS_ERR(folio))
				return PTR_ERR(folio);
			raw = kmap_local_folio(folio, 0);
			arr = (struct kfs_ext_idx *)raw->payload;
			if (p_idx + 1 < ki->i_ext_count)
				memmove(&arr[p_idx], &arr[p_idx + 1],
					(ki->i_ext_count - p_idx - 1) *
					sizeof(struct kfs_ext_idx));
			ki->i_ext_count--;
			if (ki->i_ext_count == 0)
				ki->i_ext_depth = 0;
			kunmap_local(raw);
			kfs_node_folio_put(folio, true);
			return 0;
		}

		folio = kfs_node_folio_get(sbi, path->elem[lvl - 1].nid,
					   KFS_BLK_EXT_NODE);
		if (IS_ERR(folio))
			return PTR_ERR(folio);
		{
			u16 entries;
			u64 new_min = 0;

			node = kmap_local_folio(folio, 0);
			entries = le16_to_cpu(node->nhdr.entries);
			if (p_idx + 1 < entries)
				memmove(&node->body.idx[p_idx],
					&node->body.idx[p_idx + 1],
					(entries - p_idx - 1) *
					sizeof(struct kfs_ext_idx));
			entries--;
			node->nhdr.entries = cpu_to_le16(entries);
			if (entries > 0 && p_idx == 0)
				new_min = le64_to_cpu(
					node->body.idx[0].logical_blk);
			kunmap_local(node);
			kfs_node_folio_put(folio, true);

			if (entries > 0) {
				if (p_idx == 0)
					return kfs_ext_fixup_keys(inode, path,
								  lvl - 1,
								  new_min);
				return 0;
			}
		}
		lvl--;
	}
	return 0;
}

/*
 * Check whether any remaining extent in @inode still references @csum_nid.
 * Caller holds ki->ext_rwsem. Never holds more than one Rank 8 folio at once.
 */
static bool kfs_ext_csum_nid_in_use(struct inode *inode, u64 csum_nid)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct folio *folio;
	u16 i, depth = ki->i_ext_depth;

	if (ki->i_ext_count == 0)
		return false;

	if (depth == 0) {
		const struct kfs_inode *raw;
		const struct kfs_extent *exts;
		bool found = false;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return true;	/* Conservative on I/O error: keep node. */

		raw = kmap_local_folio(folio, 0);
		exts = (const struct kfs_extent *)raw->payload;
		for (i = 0; i < ki->i_ext_count; i++) {
			if ((le16_to_cpu(exts[i].flags) & KFS_EXT_CSUM_VALID) &&
			    kfs_nid_gen_nid(le64_to_cpu(exts[i].csum_nid_gen)) ==
			    csum_nid) {
				found = true;
				break;
			}
		}
		kunmap_local(raw);
		kfs_node_folio_put(folio, false);
		return found;
	}

	/* Descend leftmost spine to leaf 0, then scan sibling leaf chain. */
	{
		u64 child_nid_gen = 0;
		u64 leaf_nid;
		u16 lvl;
		u32 steps = 0;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio))
			return true;
		{
			const struct kfs_inode *raw = kmap_local_folio(folio, 0);
			const struct kfs_ext_idx *root_idx =
				(const struct kfs_ext_idx *)raw->payload;
			child_nid_gen = le64_to_cpu(root_idx[0].child_nid_gen);
			kunmap_local(raw);
		}
		kfs_node_folio_put(folio, false);

		for (lvl = 1; lvl < depth; lvl++) {
			const struct kfs_ext_node *node;

			folio = kfs_ext_get_child(inode, child_nid_gen,
						  depth - lvl);
			if (IS_ERR(folio))
				return true;
			node = kmap_local_folio(folio, 0);
			if (le16_to_cpu(node->nhdr.entries) == 0) {
				kunmap_local(node);
				kfs_node_folio_put(folio, false);
				return true;
			}
			child_nid_gen = le64_to_cpu(
				node->body.idx[0].child_nid_gen);
			kunmap_local(node);
			kfs_node_folio_put(folio, false);
		}

		leaf_nid = kfs_nid_gen_nid(child_nid_gen);
		{
			u64 prev_nid = KFS_INVALID_NID;
			u64 prev_last_lblk = 0;
			bool have_prev = false;

			while (leaf_nid != KFS_INVALID_NID) {
				const struct kfs_ext_node *node;
				u16 entries;
				u64 next_nid;
				u64 first_lblk;
				u64 last_lblk;
				bool found = false;

				if (steps >= sbi->max_nid) {
					kfs_handle_error(sbi,
						"extent sibling chain exceeds max_nid ino=%llu nid=%llu",
						(u64)inode->i_ino, leaf_nid);
					return true;
				}
				steps++;
				folio = kfs_node_folio_get(sbi, leaf_nid,
							   KFS_BLK_EXT_NODE);
				if (IS_ERR(folio))
					return true;
				node = kmap_local_folio(folio, 0);
				if (le64_to_cpu(node->nhdr.owner_ino) !=
					    inode->i_ino ||
				    le16_to_cpu(node->nhdr.level) != 0) {
					kunmap_local(node);
					kfs_node_folio_put(folio, false);
					return true;
				}
				entries = le16_to_cpu(node->nhdr.entries);
				if (entries == 0 ||
				    entries > KFS_EXT_LEAF_MAX) {
					kunmap_local(node);
					kfs_node_folio_put(folio, false);
					kfs_handle_error(sbi,
						"corrupt extent leaf nid=%llu ino=%llu entries=%u",
						leaf_nid, (u64)inode->i_ino,
						entries);
					return true;
				}
				first_lblk = le64_to_cpu(
					node->body.leaf[0].logical_blk);
				last_lblk = le64_to_cpu(
					node->body.leaf[entries - 1].logical_blk);
				if (have_prev &&
				    !kfs_ext_sibling_hop_ok(prev_nid, leaf_nid,
							    1, prev_last_lblk,
							    entries,
							    first_lblk)) {
					kunmap_local(node);
					kfs_node_folio_put(folio, false);
					kfs_handle_error(sbi,
						"non-monotonic extent sibling chain ino=%llu nid=%llu first=%llu prev_last=%llu",
						(u64)inode->i_ino, leaf_nid,
						first_lblk, prev_last_lblk);
					return true;
				}
				for (i = 0; i < entries; i++) {
					const struct kfs_extent *e =
						&node->body.leaf[i];

					if ((le16_to_cpu(e->flags) &
					     KFS_EXT_CSUM_VALID) &&
					    kfs_nid_gen_nid(le64_to_cpu(
						    e->csum_nid_gen)) ==
					    csum_nid) {
						found = true;
						break;
					}
				}
				next_nid = le64_to_cpu(node->nhdr.next_nid);
				kunmap_local(node);
				kfs_node_folio_put(folio, false);

				if (found)
					return true;
				if (next_nid != KFS_INVALID_NID &&
				    next_nid == leaf_nid) {
					kfs_handle_error(sbi,
						"extent sibling self-cycle ino=%llu nid=%llu",
						(u64)inode->i_ino, leaf_nid);
					return true;
				}
				prev_nid = leaf_nid;
				prev_last_lblk = last_lblk;
				have_prev = true;
				leaf_nid = next_nid;
			}
		}
	}

	return false;
}

/*
 * Punch logical range [start_blk, end_blk) from the extent tree.
 * Invalidates all removed/overwritten physical blocks, updates inode->i_blocks,
 * adjusts csum_off cleanly on surviving right halves, and reclaims displaced
 * KFS_BLK_CSUM nodes once no remaining extent in @inode references them.
 */
static int kfs_ext_punch_range_locked(struct inode *inode, u64 start_blk,
				      u64 end_blk, bool free_csums,
				      u64 keep_csum_nid)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u64 cursor = start_blk;
	u64 sibling_from_nid = KFS_INVALID_NID;

	while (cursor < end_blk && ki->i_ext_count > 0) {
		struct kfs_ext_path path;
		struct folio *folio;
		void *kaddr;
		struct kfs_extent *exts;
		struct kfs_extent right_half;
		bool has_right = false;
		bool emptied_leaf = false;
		bool update_key = false;
		u64 new_leaf_min = 0;
		u64 free_csum_nid = KFS_INVALID_NID;
		u16 count, pos;
		int ret;

		ret = kfs_ext_find_path(inode, cursor, &path);
		if (ret)
			return ret;

		if (path.depth == 0) {
			struct kfs_inode *raw;

			folio = kfs_node_folio_get(sbi, inode->i_ino,
						   KFS_BLK_INODE);
			if (IS_ERR(folio))
				return PTR_ERR(folio);
			kaddr = kmap_local_folio(folio, 0);
			raw = kaddr;
			exts = (struct kfs_extent *)raw->payload;
			count = ki->i_ext_count;
		} else {
			struct kfs_ext_node *node;

			folio = kfs_node_folio_get(sbi,
						   path.elem[path.depth].nid,
						   KFS_BLK_EXT_NODE);
			if (IS_ERR(folio))
				return PTR_ERR(folio);
			kaddr = kmap_local_folio(folio, 0);
			node = kaddr;
			exts = node->body.leaf;
			count = le16_to_cpu(node->nhdr.entries);
		}

		pos = kfs_leaf_search(exts, count, cursor);
		if (pos >= count) {
			u64 next_nid = KFS_INVALID_NID;
			u64 cur_nid = KFS_INVALID_NID;
			u64 cur_last_lblk = 0;

			if (path.depth > 0) {
				struct kfs_ext_node *node = kaddr;

				cur_nid = path.elem[path.depth].nid;
				next_nid = le64_to_cpu(node->nhdr.next_nid);
				if (count > KFS_EXT_LEAF_MAX) {
					kunmap_local(kaddr);
					kfs_node_folio_put(folio, false);
					kfs_handle_error(sbi,
						"corrupt extent leaf nid=%llu ino=%llu entries=%u",
						cur_nid, (u64)inode->i_ino,
						count);
					return -EUCLEAN;
				}
				if (count > 0)
					cur_last_lblk = le64_to_cpu(
						exts[count - 1].logical_blk);
			}
			kunmap_local(kaddr);
			kfs_node_folio_put(folio, false);

			if (path.depth > 0 &&
			    sibling_from_nid == cur_nid) {
				kfs_handle_error(sbi,
					"extent sibling hop made no progress ino=%llu nid=%llu cursor=%llu",
					(u64)inode->i_ino, cur_nid, cursor);
				return -EUCLEAN;
			}
			if (next_nid == KFS_INVALID_NID)
				break;
			ret = kfs_ext_advance_sibling_leaf(inode, cur_nid,
							   count, cur_last_lblk,
							   next_nid, &cursor);
			if (ret)
				return ret;
			if (cursor >= end_blk)
				break;
			sibling_from_nid = cur_nid;
			continue;
		}
		sibling_from_nid = KFS_INVALID_NID;

		{
			struct kfs_extent *e = &exts[pos];
			u64 e_start = le64_to_cpu(e->logical_blk);
			u64 e_phys = le64_to_cpu(e->physical_blk);
			u32 e_len = le32_to_cpu(e->len);
			u16 e_flags = le16_to_cpu(e->flags);
			u16 e_coff = le16_to_cpu(e->csum_off);
			u64 e_cnid = le64_to_cpu(e->csum_nid_gen);
			u64 e_end = e_start + e_len;

			if (e_start >= end_blk) {
				kunmap_local(kaddr);
				kfs_node_folio_put(folio, false);
				break;
			}

			if (e_start >= start_blk && e_end <= end_blk) {
				/* Case 1: entire extent covered. */
				kfs_invalidate_phys_range(sbi, e_phys, e_len);
				kfs_sub_inode_blocks(inode, e_len);
				if (e_flags & KFS_EXT_CSUM_VALID)
					free_csum_nid = kfs_nid_gen_nid(e_cnid);

				if (pos + 1 < count)
					memmove(&exts[pos], &exts[pos + 1],
						(count - pos - 1) *
						sizeof(struct kfs_extent));
				count--;
				if (path.depth == 0) {
					ki->i_ext_count = count;
				} else {
					struct kfs_ext_node *node = kaddr;

					node->nhdr.entries = cpu_to_le16(count);
					if (count == 0)
						emptied_leaf = true;
					else if (pos == 0) {
						update_key = true;
						new_leaf_min = le64_to_cpu(
							exts[0].logical_blk);
					}
				}
				cursor = e_end;
			} else if (e_start < start_blk && e_end <= end_blk) {
				/* Case 2: trim tail [start_blk, e_end). */
				u32 keep_len = (u32)(start_blk - e_start);
				u32 drop_len = (u32)(e_end - start_blk);

				kfs_invalidate_phys_range(sbi,
							  e_phys + keep_len,
							  drop_len);
				kfs_sub_inode_blocks(inode, drop_len);
				e->len = cpu_to_le32(keep_len);
				cursor = e_end;
			} else if (e_start >= start_blk && e_end > end_blk) {
				/* Case 3: trim head [e_start, end_blk). */
				u32 drop_len = (u32)(end_blk - e_start);
				u32 keep_len = (u32)(e_end - end_blk);

				kfs_invalidate_phys_range(sbi, e_phys, drop_len);
				kfs_sub_inode_blocks(inode, drop_len);
				e->logical_blk = cpu_to_le64(end_blk);
				e->physical_blk = cpu_to_le64(e_phys + drop_len);
				e->len = cpu_to_le32(keep_len);
				if (e_flags & KFS_EXT_CSUM_VALID)
					e->csum_off = cpu_to_le16(e_coff +
								  drop_len);
				if (path.depth > 0 && pos == 0) {
					update_key = true;
					new_leaf_min = end_blk;
				}
				cursor = end_blk;
			} else {
				/* Case 4: middle split [start_blk, end_blk). */
				u32 left_len = (u32)(start_blk - e_start);
				u32 drop_len = (u32)(end_blk - start_blk);
				u32 right_off = (u32)(end_blk - e_start);
				u32 right_len = (u32)(e_end - end_blk);

				kfs_invalidate_phys_range(sbi,
							  e_phys + left_len,
							  drop_len);
				kfs_sub_inode_blocks(inode, drop_len);
				e->len = cpu_to_le32(left_len);

				right_half.logical_blk = cpu_to_le64(end_blk);
				right_half.physical_blk =
					cpu_to_le64(e_phys + right_off);
				right_half.len = cpu_to_le32(right_len);
				right_half.flags = cpu_to_le16(e_flags);
				right_half.csum_off = cpu_to_le16(
					(e_flags & KFS_EXT_CSUM_VALID) ?
					(e_coff + right_off) : 0);
				right_half.csum_nid_gen = cpu_to_le64(e_cnid);
				has_right = true;
				cursor = end_blk;
			}
		}

		kunmap_local(kaddr);
		kfs_node_folio_put(folio, true);

		if (emptied_leaf) {
			ret = kfs_ext_remove_empty_node(inode, &path,
							path.depth);
			if (ret)
				return ret;
		} else if (update_key) {
			ret = kfs_ext_fixup_keys(inode, &path, path.depth,
						 new_leaf_min);
			if (ret)
				return ret;
		}

		/*
		 * Reclaim displaced KFS_BLK_CSUM node once no surviving extent
		 * in this inode still points to it (avoids orphaned type=10
		 * NIDs after CoW overwrites, hole punches, or partial truncates).
		 */
		if (free_csum_nid != KFS_INVALID_NID &&
		    free_csum_nid != keep_csum_nid &&
		    (free_csums ||
		     !kfs_ext_csum_nid_in_use(inode, free_csum_nid)))
			kfs_free_owned_node(inode, free_csum_nid);

		if (has_right) {
			ret = kfs_ext_insert_nonoverlap(inode, &right_half);
			if (ret)
				return ret;
			break;
		}
	}

	return 0;
}

int kfs_ext_insert(struct inode *inode, const struct kfs_ext_map *map)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_extent ext;
	int ret;

	if (!map || map->len == 0)
		return -EINVAL;
	if ((map->flags & KFS_EXT_CSUM_VALID) &&
	    ((u32)map->csum_off + map->len > KFS_CSUM_PER_BLOCK))
		return -EINVAL;

	down_write(&ki->ext_rwsem);

	ret = kfs_ext_punch_range_locked(inode, map->logical_blk,
					 map->logical_blk + map->len, false,
					 (map->flags & KFS_EXT_CSUM_VALID) ?
					 kfs_nid_gen_nid(map->csum_nid_gen) :
					 KFS_INVALID_NID);
	if (ret)
		goto out_unlock;

	if (map->physical_blk != KFS_NULL_BLKADDR) {
		kfs_map_to_ext(map, &ext);
		ret = kfs_ext_insert_nonoverlap(inode, &ext);
		if (ret)
			goto out_unlock;
		kfs_add_inode_blocks(inode, map->len);
	}

	kfs_bump_ext_seq(ki);
	kfs_mark_inode_dirty_meta(inode);

out_unlock:
	up_write(&ki->ext_rwsem);
	return ret;
}

/*
 * Helper used by fallocate(FALLOC_FL_PUNCH_HOLE) in file.c.
 */
int kfs_ext_punch_hole(struct inode *inode, u64 start_blk, u64 end_blk);
int kfs_ext_punch_hole(struct inode *inode, u64 start_blk, u64 end_blk)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret;

	if (start_blk >= end_blk)
		return 0;

	down_write(&ki->ext_rwsem);
	if (ki->i_ext_depth > 0)
		kfs_mark_inode_need_cp(KFS_SB(inode->i_sb), inode);
	ret = kfs_ext_punch_range_locked(inode, start_blk, end_blk, false,
					 KFS_INVALID_NID);
	if (!ret) {
		kfs_bump_ext_seq(ki);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_write(&ki->ext_rwsem);
	return ret;
}

int kfs_ext_truncate(struct inode *inode, u64 from_blk)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret;

	down_write(&ki->ext_rwsem);
	if (ki->i_ext_depth > 0)
		kfs_mark_inode_need_cp(KFS_SB(inode->i_sb), inode);
	ret = kfs_ext_punch_range_locked(inode, from_blk, U64_MAX,
					 from_blk == 0, KFS_INVALID_NID);
	if (!ret) {
		kfs_bump_ext_seq(ki);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_write(&ki->ext_rwsem);
	return ret;
}

int kfs_ext_convert_unwritten(struct inode *inode, u64 logical_blk, u32 len)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	u64 cursor = logical_blk;
	u64 end_blk = logical_blk + len;
	u64 sibling_from_nid = KFS_INVALID_NID;
	int ret = 0;

	if (len == 0)
		return 0;

	down_write(&ki->ext_rwsem);

	while (cursor < end_blk && ki->i_ext_count > 0) {
		struct kfs_ext_path path;
		struct folio *folio;
		void *kaddr;
		struct kfs_extent *exts;
		struct kfs_extent mid_ext, right_ext;
		bool insert_mid = false, insert_right = false;
		u16 count, pos;

		ret = kfs_ext_find_path(inode, cursor, &path);
		if (ret)
			break;

		if (path.depth == 0) {
			struct kfs_inode *raw;

			folio = kfs_node_folio_get(sbi, inode->i_ino,
						   KFS_BLK_INODE);
			if (IS_ERR(folio)) {
				ret = PTR_ERR(folio);
				break;
			}
			kaddr = kmap_local_folio(folio, 0);
			raw = kaddr;
			exts = (struct kfs_extent *)raw->payload;
			count = ki->i_ext_count;
		} else {
			struct kfs_ext_node *node;

			folio = kfs_node_folio_get(sbi,
						   path.elem[path.depth].nid,
						   KFS_BLK_EXT_NODE);
			if (IS_ERR(folio)) {
				ret = PTR_ERR(folio);
				break;
			}
			kaddr = kmap_local_folio(folio, 0);
			node = kaddr;
			exts = node->body.leaf;
			count = le16_to_cpu(node->nhdr.entries);
		}

		pos = kfs_leaf_search(exts, count, cursor);
		if (pos >= count) {
			u64 next_nid = KFS_INVALID_NID;
			u64 cur_nid = KFS_INVALID_NID;
			u64 cur_last_lblk = 0;

			if (path.depth > 0) {
				struct kfs_ext_node *node = kaddr;

				cur_nid = path.elem[path.depth].nid;
				next_nid = le64_to_cpu(node->nhdr.next_nid);
				if (count > KFS_EXT_LEAF_MAX) {
					kunmap_local(kaddr);
					kfs_node_folio_put(folio, false);
					kfs_handle_error(sbi,
						"corrupt extent leaf nid=%llu ino=%llu entries=%u",
						cur_nid, (u64)inode->i_ino,
						count);
					ret = -EUCLEAN;
					break;
				}
				if (count > 0)
					cur_last_lblk = le64_to_cpu(
						exts[count - 1].logical_blk);
			}
			kunmap_local(kaddr);
			kfs_node_folio_put(folio, false);
			if (path.depth > 0 &&
			    sibling_from_nid == cur_nid) {
				kfs_handle_error(sbi,
					"extent sibling hop made no progress ino=%llu nid=%llu cursor=%llu",
					(u64)inode->i_ino, cur_nid, cursor);
				ret = -EUCLEAN;
				break;
			}
			if (next_nid == KFS_INVALID_NID)
				break;
			ret = kfs_ext_advance_sibling_leaf(inode, cur_nid,
							   count, cur_last_lblk,
							   next_nid, &cursor);
			if (ret)
				break;
			sibling_from_nid = cur_nid;
			continue;
		}
		sibling_from_nid = KFS_INVALID_NID;

		{
			struct kfs_extent *e = &exts[pos];
			u64 e_start = le64_to_cpu(e->logical_blk);
			u64 e_phys = le64_to_cpu(e->physical_blk);
			u32 e_len = le32_to_cpu(e->len);
			u16 e_flags = le16_to_cpu(e->flags);
			u64 e_end = e_start + e_len;
			u64 ov_start, ov_end;

			if (e_start >= end_blk) {
				kunmap_local(kaddr);
				kfs_node_folio_put(folio, false);
				break;
			}

			if (!(e_flags & KFS_EXT_UNWRITTEN)) {
				kunmap_local(kaddr);
				kfs_node_folio_put(folio, false);
				cursor = e_end;
				continue;
			}

			ov_start = max(cursor, e_start);
			ov_end = min(end_blk, e_end);

			if (ov_start == e_start && ov_end == e_end) {
				/* Whole extent converts in place. */
				e->flags = cpu_to_le16(e_flags &
						       ~KFS_EXT_UNWRITTEN);
			} else if (ov_start == e_start) {
				/* Head converts; tail stays unwritten. */
				u32 conv_len = (u32)(ov_end - e_start);

				e->len = cpu_to_le32(conv_len);
				e->flags = cpu_to_le16(e_flags &
						       ~KFS_EXT_UNWRITTEN);

				right_ext.logical_blk = cpu_to_le64(ov_end);
				right_ext.physical_blk =
					cpu_to_le64(e_phys + conv_len);
				right_ext.len =
					cpu_to_le32((u32)(e_end - ov_end));
				right_ext.flags = cpu_to_le16(e_flags);
				right_ext.csum_off = 0;
				right_ext.csum_nid_gen = 0;
				insert_right = true;
			} else if (ov_end == e_end) {
				/* Tail converts; head stays unwritten. */
				u32 head_len = (u32)(ov_start - e_start);

				e->len = cpu_to_le32(head_len);

				mid_ext.logical_blk = cpu_to_le64(ov_start);
				mid_ext.physical_blk =
					cpu_to_le64(e_phys + head_len);
				mid_ext.len =
					cpu_to_le32((u32)(ov_end - ov_start));
				mid_ext.flags = cpu_to_le16(e_flags &
							    ~KFS_EXT_UNWRITTEN);
				mid_ext.csum_off = 0;
				mid_ext.csum_nid_gen = 0;
				insert_mid = true;
			} else {
				/* Middle converts; head and tail stay unwritten. */
				u32 head_len = (u32)(ov_start - e_start);
				u32 conv_len = (u32)(ov_end - ov_start);
				u32 tail_off = (u32)(ov_end - e_start);

				e->len = cpu_to_le32(head_len);

				mid_ext.logical_blk = cpu_to_le64(ov_start);
				mid_ext.physical_blk =
					cpu_to_le64(e_phys + head_len);
				mid_ext.len = cpu_to_le32(conv_len);
				mid_ext.flags = cpu_to_le16(e_flags &
							    ~KFS_EXT_UNWRITTEN);
				mid_ext.csum_off = 0;
				mid_ext.csum_nid_gen = 0;
				insert_mid = true;

				right_ext.logical_blk = cpu_to_le64(ov_end);
				right_ext.physical_blk =
					cpu_to_le64(e_phys + tail_off);
				right_ext.len =
					cpu_to_le32((u32)(e_end - ov_end));
				right_ext.flags = cpu_to_le16(e_flags);
				right_ext.csum_off = 0;
				right_ext.csum_nid_gen = 0;
				insert_right = true;
			}

			cursor = ov_end;
		}

		kunmap_local(kaddr);
		kfs_node_folio_put(folio, true);

		if (insert_mid) {
			ret = kfs_ext_insert_nonoverlap(inode, &mid_ext);
			if (ret)
				break;
		}
		if (insert_right) {
			ret = kfs_ext_insert_nonoverlap(inode, &right_ext);
			if (ret)
				break;
		}
	}

	if (!ret) {
		kfs_bump_ext_seq(ki);
		kfs_mark_inode_dirty_meta(inode);
	}
	up_write(&ki->ext_rwsem);
	return ret;
}

/*
 * Atomically relocate a single live logical block from @old_phys to @new_phys
 * for GC, verifying @old_phys still matches under ki->ext_rwsem before mutating
 * the extent tree. Preserves flags and KFS_BLK_CSUM offsets cleanly.
 */
int kfs_ext_relocate_block(struct inode *inode, u64 logical_blk,
			   u64 old_phys, u64 new_phys)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_ext_path path;
	struct folio *folio;
	void *kaddr;
	struct kfs_extent *exts;
	struct kfs_extent moved_ext, right_ext;
	bool insert_moved = false, insert_right = false;
	u16 count, pos;
	int ret;

	down_write(&ki->ext_rwsem);

	if (ki->i_ext_count == 0) {
		ret = -ENOENT;
		goto out_unlock;
	}

	ret = kfs_ext_find_path(inode, logical_blk, &path);
	if (ret)
		goto out_unlock;

	if (path.depth == 0) {
		struct kfs_inode *raw;

		folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
		if (IS_ERR(folio)) {
			ret = PTR_ERR(folio);
			goto out_unlock;
		}
		kaddr = kmap_local_folio(folio, 0);
		raw = kaddr;
		exts = (struct kfs_extent *)raw->payload;
		count = ki->i_ext_count;
	} else {
		struct kfs_ext_node *node;

		folio = kfs_node_folio_get(sbi, path.elem[path.depth].nid,
					   KFS_BLK_EXT_NODE);
		if (IS_ERR(folio)) {
			ret = PTR_ERR(folio);
			goto out_unlock;
		}
		kaddr = kmap_local_folio(folio, 0);
		node = kaddr;
		exts = node->body.leaf;
		count = le16_to_cpu(node->nhdr.entries);
	}

	pos = kfs_leaf_search(exts, count, logical_blk);
	if (pos >= count) {
		kunmap_local(kaddr);
		kfs_node_folio_put(folio, false);
		ret = -ENOENT;
		goto out_unlock;
	}

	{
		struct kfs_extent *e = &exts[pos];
		u64 e_start = le64_to_cpu(e->logical_blk);
		u64 e_phys = le64_to_cpu(e->physical_blk);
		u32 e_len = le32_to_cpu(e->len);
		u16 e_flags = le16_to_cpu(e->flags);
		u16 e_coff = le16_to_cpu(e->csum_off);
		u64 e_cnid = le64_to_cpu(e->csum_nid_gen);
		u32 rel_off;

		if (logical_blk < e_start || logical_blk >= e_start + e_len) {
			kunmap_local(kaddr);
			kfs_node_folio_put(folio, false);
			ret = -ENOENT;
			goto out_unlock;
		}

		rel_off = (u32)(logical_blk - e_start);
		if (e_phys + rel_off != old_phys) {
			kunmap_local(kaddr);
			kfs_node_folio_put(folio, false);
			ret = -ESTALE;
			goto out_unlock;
		}

		if (e_len == 1) {
			e->physical_blk = cpu_to_le64(new_phys);
		} else if (rel_off == 0) {
			/* Split off block 0 in place; remainder becomes right_ext. */
			e->physical_blk = cpu_to_le64(new_phys);
			e->len = cpu_to_le32(1);

			right_ext.logical_blk = cpu_to_le64(e_start + 1);
			right_ext.physical_blk = cpu_to_le64(e_phys + 1);
			right_ext.len = cpu_to_le32(e_len - 1);
			right_ext.flags = cpu_to_le16(e_flags);
			right_ext.csum_off = cpu_to_le16(
				(e_flags & KFS_EXT_CSUM_VALID) ?
				(e_coff + 1) : 0);
			right_ext.csum_nid_gen = cpu_to_le64(e_cnid);
			insert_right = true;
		} else if (rel_off == e_len - 1) {
			/* Shrink left; tail single block becomes moved_ext. */
			e->len = cpu_to_le32(e_len - 1);

			moved_ext.logical_blk = cpu_to_le64(logical_blk);
			moved_ext.physical_blk = cpu_to_le64(new_phys);
			moved_ext.len = cpu_to_le32(1);
			moved_ext.flags = cpu_to_le16(e_flags);
			moved_ext.csum_off = cpu_to_le16(
				(e_flags & KFS_EXT_CSUM_VALID) ?
				(e_coff + rel_off) : 0);
			moved_ext.csum_nid_gen = cpu_to_le64(e_cnid);
			insert_moved = true;
		} else {
			/* 3-way split: left stays, middle moved, right split off. */
			e->len = cpu_to_le32(rel_off);

			moved_ext.logical_blk = cpu_to_le64(logical_blk);
			moved_ext.physical_blk = cpu_to_le64(new_phys);
			moved_ext.len = cpu_to_le32(1);
			moved_ext.flags = cpu_to_le16(e_flags);
			moved_ext.csum_off = cpu_to_le16(
				(e_flags & KFS_EXT_CSUM_VALID) ?
				(e_coff + rel_off) : 0);
			moved_ext.csum_nid_gen = cpu_to_le64(e_cnid);
			insert_moved = true;

			right_ext.logical_blk = cpu_to_le64(logical_blk + 1);
			right_ext.physical_blk =
				cpu_to_le64(e_phys + rel_off + 1);
			right_ext.len = cpu_to_le32(e_len - rel_off - 1);
			right_ext.flags = cpu_to_le16(e_flags);
			right_ext.csum_off = cpu_to_le16(
				(e_flags & KFS_EXT_CSUM_VALID) ?
				(e_coff + rel_off + 1) : 0);
			right_ext.csum_nid_gen = cpu_to_le64(e_cnid);
			insert_right = true;
		}
	}

	kunmap_local(kaddr);
	kfs_node_folio_put(folio, true);

	if (insert_moved) {
		ret = kfs_ext_insert_nonoverlap(inode, &moved_ext);
		if (ret)
			goto out_unlock;
	}
	if (insert_right) {
		ret = kfs_ext_insert_nonoverlap(inode, &right_ext);
		if (ret)
			goto out_unlock;
	}

	kfs_bump_ext_seq(ki);
	kfs_mark_inode_dirty_meta(inode);
	ret = 0;

out_unlock:
	up_write(&ki->ext_rwsem);
	return ret;
}

int kfs_csum_lookup_block(struct inode *inode, const struct kfs_ext_map *map,
			  u64 logical_blk, u32 *csum_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_nit_cache_entry nit;
	struct kfs_csum_block *cb;
	struct folio *folio;
	u64 csum_nid;
	u16 expected_gen;
	u32 slot;
	int ret;

	if (!(map->flags & KFS_EXT_CSUM_VALID))
		return -ENOENT;
	if (logical_blk < map->logical_blk ||
	    logical_blk >= map->logical_blk + map->len)
		return -EINVAL;

	slot = map->csum_off + (u32)(logical_blk - map->logical_blk);
	if (slot >= KFS_CSUM_PER_BLOCK)
		return -EUCLEAN;

	csum_nid = kfs_nid_gen_nid(map->csum_nid_gen);
	expected_gen = kfs_nid_gen_gen(map->csum_nid_gen);

	ret = kfs_nit_lookup(sbi, csum_nid, &nit);
	if (ret)
		return ret;

	if ((nit.gen & KFS_NID_GEN_MASK) != expected_gen ||
	    nit.ino != inode->i_ino) {
		kfs_handle_error(sbi,
			"csum node gen/owner mismatch ino=%llu nid=%llu exp_gen=%u got_gen=%u",
			(u64)inode->i_ino, csum_nid, expected_gen,
			nit.gen & KFS_NID_GEN_MASK);
		return -EUCLEAN;
	}

	folio = kfs_node_folio_get(sbi, csum_nid, KFS_BLK_CSUM);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	cb = kmap_local_folio(folio, 0);
	*csum_out = le32_to_cpu(cb->csums[slot]);
	kunmap_local(cb);
	kfs_node_folio_put(folio, false);

	return 0;
}

/*
 * Pack per-4KiB CRC32C into a KFS_BLK_CSUM node owned by @inode.
 *
 * When appending right after an existing checksummed extent that has free
 * trailing slots (< KFS_CSUM_PER_BLOCK) and the target logical_blk is not
 * currently occupied by a checksummed extent, reuse the same KFS_BLK_CSUM node
 * at the next sequential slot so kfs_ext_insert() coalesces up to 1008 blocks
 * into one extent.
 */
static int kfs_csum_store_block_locked(struct inode *inode, u64 logical_blk,
				       u32 csum, u64 *csum_nid_gen_out,
				       u16 *csum_off_out, bool *alloc_new_out)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_ext_map prev_map, cur_map;
	struct kfs_nit_cache_entry nit;
	struct kfs_csum_block *cb;
	struct folio *folio;
	u64 csum_nid = KFS_INVALID_NID;
	u16 csum_gen = 0;
	u16 slot = 0;
	bool reuse = false;
	int ret;

	lockdep_assert_held_write(&KFS_I(inode)->ext_rwsem);

	if (logical_blk > 0) {
		if (kfs_ext_lookup_locked(inode, logical_blk - 1, &prev_map) == 0 &&
		    kfs_ext_lookup_locked(inode, logical_blk, &cur_map) == 0 &&
		    prev_map.physical_blk != KFS_NULL_BLKADDR &&
		    (prev_map.flags & KFS_EXT_CSUM_VALID) &&
		    prev_map.logical_blk + prev_map.len == logical_blk &&
		    (u32)prev_map.csum_off + prev_map.len < KFS_CSUM_PER_BLOCK &&
		    (cur_map.physical_blk == KFS_NULL_BLKADDR ||
		     !(cur_map.flags & KFS_EXT_CSUM_VALID))) {
			u64 cand_nid = kfs_nid_gen_nid(prev_map.csum_nid_gen);
			u16 cand_gen = kfs_nid_gen_gen(prev_map.csum_nid_gen);
			u16 cand_slot = prev_map.csum_off + prev_map.len;
			struct kfs_ext_map next_map;
			bool conflict = false;

			/*
			 * Ensure no later extent still owns cand_slot inside
			 * the same KFS_BLK_CSUM node (can happen after a
			 * middle-split overwrite).
			 */
			if (cur_map.physical_blk == KFS_NULL_BLKADDR &&
			    cur_map.len < U32_MAX &&
			    kfs_ext_lookup_locked(inode,
						  logical_blk + cur_map.len,
						  &next_map) == 0 &&
			    next_map.physical_blk != KFS_NULL_BLKADDR &&
			    (next_map.flags & KFS_EXT_CSUM_VALID) &&
			    next_map.csum_nid_gen == prev_map.csum_nid_gen &&
			    next_map.csum_off <= cand_slot)
				conflict = true;

			if (!conflict &&
			    kfs_nit_lookup(sbi, cand_nid, &nit) == 0 &&
			    !nit.prefree && !(nit.flags & KFS_NIT_FLAG_PREFREE) &&
			    nit.ino == inode->i_ino &&
			    (nit.gen & KFS_NID_GEN_MASK) == cand_gen) {
				csum_nid = cand_nid;
				csum_gen = cand_gen;
				slot = cand_slot;
				reuse = true;
			}
		}
	}

	if (!reuse) {
		ret = kfs_nid_alloc(sbi, inode->i_ino, &csum_nid, &csum_gen);
		if (ret)
			return ret;

		ret = kfs_nit_update(sbi, csum_nid, inode->i_ino,
				     KFS_NULL_BLKADDR, csum_gen, 0);
		if (ret) {
			kfs_nid_free(sbi, csum_nid);
			return ret;
		}
		slot = 0;
	}

	folio = kfs_node_folio_get(sbi, csum_nid, KFS_BLK_CSUM);
	if (IS_ERR(folio)) {
		if (!reuse)
			kfs_nid_free(sbi, csum_nid);
		return PTR_ERR(folio);
	}

	cb = kmap_local_folio(folio, 0);
	cb->csums[slot] = cpu_to_le32(csum);
	kunmap_local(cb);
	kfs_node_folio_put(folio, true);

	*csum_nid_gen_out = kfs_nid_gen_pack(csum_nid, csum_gen);
	*csum_off_out = slot;
	if (alloc_new_out)
		*alloc_new_out = !reuse;
	return 0;
}

int kfs_csum_store_block(struct inode *inode, u64 logical_blk, u32 csum,
			 u64 *csum_nid_gen_out, u16 *csum_off_out)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret;

	down_write(&ki->ext_rwsem);
	ret = kfs_csum_store_block_locked(inode, logical_blk, csum,
					  csum_nid_gen_out, csum_off_out, NULL);
	up_write(&ki->ext_rwsem);
	return ret;
}

/*
 * Atomically store a single block's CRC32C into KFS_BLK_CSUM (when @has_csum)
 * and insert its 1-block extent under a single ki->ext_rwsem write lock,
 * eliminating the reuse-vs-free race between concurrent writeback workers and
 * truncates/overwrites.
 */
int kfs_ext_insert_csum(struct inode *inode, struct kfs_ext_map *map,
			bool has_csum, u32 csum)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_extent ext;
	u64 keep_csum_nid = KFS_INVALID_NID;
	bool alloc_new = false;
	int ret;

	if (!map || map->len == 0)
		return -EINVAL;
	if (has_csum && map->len != 1)
		return -EINVAL;

	down_write(&ki->ext_rwsem);

	if (has_csum) {
		ret = kfs_csum_store_block_locked(inode, map->logical_blk, csum,
						  &map->csum_nid_gen,
						  &map->csum_off, &alloc_new);
		if (ret)
			goto out_unlock;
		map->flags |= KFS_EXT_CSUM_VALID;
		keep_csum_nid = kfs_nid_gen_nid(map->csum_nid_gen);
	} else if (map->flags & KFS_EXT_CSUM_VALID) {
		if ((u32)map->csum_off + map->len > KFS_CSUM_PER_BLOCK) {
			ret = -EINVAL;
			goto out_unlock;
		}
		keep_csum_nid = kfs_nid_gen_nid(map->csum_nid_gen);
	}

	ret = kfs_ext_punch_range_locked(inode, map->logical_blk,
					 map->logical_blk + map->len, false,
					 keep_csum_nid);
	if (ret) {
		if (alloc_new)
			kfs_free_owned_node(inode, keep_csum_nid);
		goto out_unlock;
	}

	if (map->physical_blk != KFS_NULL_BLKADDR) {
		kfs_map_to_ext(map, &ext);
		ret = kfs_ext_insert_nonoverlap(inode, &ext);
		if (ret) {
			if (alloc_new)
				kfs_free_owned_node(inode, keep_csum_nid);
			goto out_unlock;
		}
		kfs_add_inode_blocks(inode, map->len);
	}

	kfs_bump_ext_seq(ki);
	kfs_mark_inode_dirty_meta(inode);

out_unlock:
	up_write(&ki->ext_rwsem);
	return ret;
}
