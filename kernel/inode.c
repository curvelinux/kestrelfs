// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS inode lifecycle, node_inode folio cache, and VFS attr operations.
 *
 * Every on-disk struct kfs_inode (4 KiB, including payload[3840]) is cached
 * in sbi->node_inode->i_mapping indexed by logical NID (inode->i_ino), along
 * with non-inode metadata nodes (KFS_BLK_EXT_NODE, KFS_BLK_CSUM, KFS_BLK_XATTR).
 * Node folio locks sit at Lockdep Rank 8 (inner to Rank 6 cp_rwsem and Rank 7
 * ext_rwsem, outer to Rank 9 nit_rwsem/sit_rwsem).
 */

#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/iomap.h>
#include <linux/pagemap.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/uio.h>

#include "kfs.h"

struct kmem_cache *kfs_inode_cachep;

/* Defined in file.c for inline->extent promotion and ioend workqueue. */
int kfs_promote_inline_data(struct inode *inode);
int kfs_file_wq_init(void);
void kfs_file_wq_destroy(void);

static void kfs_inode_init_once(void *obj)
{
	struct kfs_inode_info *ki = obj;

	inode_init_once(&ki->vfs_inode);
}

int kfs_inode_cache_init(void)
{
	int ret;

	kfs_inode_cachep = kmem_cache_create("kfs_inode_cache",
					     sizeof(struct kfs_inode_info),
					     0,
					     SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					     kfs_inode_init_once);
	if (!kfs_inode_cachep)
		return -ENOMEM;

	ret = kfs_file_wq_init();
	if (ret) {
		kmem_cache_destroy(kfs_inode_cachep);
		kfs_inode_cachep = NULL;
		return ret;
	}

	return 0;
}

void kfs_inode_cache_destroy(void)
{
	kfs_file_wq_destroy();
	/* Wait for RCU-deferred free_inode callbacks before slab teardown. */
	rcu_barrier();
	kmem_cache_destroy(kfs_inode_cachep);
	kfs_inode_cachep = NULL;
}

struct inode *kfs_alloc_inode(struct super_block *sb)
{
	struct kfs_inode_info *ki;

	ki = alloc_inode_sb(sb, kfs_inode_cachep, GFP_NOFS);
	if (!ki)
		return NULL;

	ki->i_parent_ino = 0;
	ki->i_flags = 0;
	ki->i_xattr_nid_gen = 0;
	ki->i_inline_xattr_len = 0;
	ki->i_projid = 0;
	ki->i_ext_depth = 0;
	ki->i_ext_count = 0;
	ki->i_dir_depth = 0;
	ki->i_dir_hash_seed = 0;
	ki->i_dir_entries = 0;
	ki->i_crtime.tv_sec = 0;
	ki->i_crtime.tv_nsec = 0;

	init_rwsem(&ki->ext_rwsem);
	atomic64_set(&ki->ext_seq, 1);

	ki->state_flags = 0;
	ki->cp_epoch = 0;
	ki->cp_need_ver = 0;
	ki->last_tx_id = 0;

	ki->last_write_jiffies = 0;
	ki->overwrite_ewma = 0;
	ki->write_count = 0;

	ki->dir_bloom = NULL;
	ki->dir_bloom_valid = false;

	INIT_LIST_HEAD(&ki->dirty_list);
	INIT_LIST_HEAD(&ki->orphan_list);

	return &ki->vfs_inode;
}

void kfs_free_inode(struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);

	WARN_ON_ONCE(!list_empty(&ki->dirty_list));
	WARN_ON_ONCE(!list_empty(&ki->orphan_list));
	kfree(ki->dir_bloom);
	ki->dir_bloom = NULL;
	kmem_cache_free(kfs_inode_cachep, ki);
}

static void kfs_sync_vfs_flags(struct inode *inode)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	unsigned int vfs_flags = 0;

	if (ki->i_flags & KFS_INODE_IMMUTABLE)
		vfs_flags |= S_IMMUTABLE;
	if (ki->i_flags & KFS_INODE_APPEND)
		vfs_flags |= S_APPEND;

	inode_set_flags(inode, vfs_flags, S_IMMUTABLE | S_APPEND);
}

static void kfs_wire_inode_ops(struct inode *inode, dev_t rdev)
{
	if (S_ISREG(inode->i_mode)) {
		inode->i_op = &kfs_file_inode_operations;
		inode->i_fop = &kfs_file_operations;
		inode->i_mapping->a_ops = &kfs_file_aops;
	} else if (S_ISDIR(inode->i_mode)) {
		inode->i_op = &kfs_dir_inode_operations;
		inode->i_fop = &kfs_dir_operations;
	} else if (S_ISLNK(inode->i_mode)) {
		inode->i_op = &kfs_symlink_inode_operations;
		inode->i_mapping->a_ops = &kfs_file_aops;
	} else {
		inode->i_op = &kfs_special_inode_operations;
		init_special_inode(inode, inode->i_mode, rdev);
	}
	kfs_sync_vfs_flags(inode);
}

/*
 * Pack fixed inode fields [64..255] into raw without disturbing payload[3840].
 * Inline data, inline extents/roots, inline dirs, and tail inline xattrs live
 * in payload[] and are maintained directly in the cached node_inode folio.
 */
static void kfs_pack_inode_fields(struct inode *inode, struct kfs_inode *raw)
{
	struct kfs_inode_info *ki = KFS_I(inode);
	struct timespec64 atime = inode_get_atime(inode);
	struct timespec64 mtime = inode_get_mtime(inode);
	struct timespec64 ctime = inode_get_ctime(inode);

	raw->ino = cpu_to_le64(inode->i_ino);
	raw->parent_ino = cpu_to_le64(ki->i_parent_ino);
	raw->size = cpu_to_le64(i_size_read(inode));
	raw->blocks = cpu_to_le64(inode->i_blocks >>
				  (KFS_BLOCK_SHIFT - SECTOR_SHIFT));

	raw->atime_sec = cpu_to_le64(atime.tv_sec);
	raw->atime_nsec = cpu_to_le32(atime.tv_nsec);
	raw->mode = cpu_to_le32(inode->i_mode);

	raw->mtime_sec = cpu_to_le64(mtime.tv_sec);
	raw->mtime_nsec = cpu_to_le32(mtime.tv_nsec);
	raw->uid = cpu_to_le32(i_uid_read(inode));

	raw->ctime_sec = cpu_to_le64(ctime.tv_sec);
	raw->ctime_nsec = cpu_to_le32(ctime.tv_nsec);
	raw->gid = cpu_to_le32(i_gid_read(inode));

	raw->crtime_sec = cpu_to_le64(ki->i_crtime.tv_sec);
	raw->crtime_nsec = cpu_to_le32(ki->i_crtime.tv_nsec);
	raw->nlink = cpu_to_le32(inode->i_nlink);

	raw->flags = cpu_to_le64(ki->i_flags);
	raw->generation = cpu_to_le32(inode->i_generation);
	raw->projid = cpu_to_le32(ki->i_projid);
	raw->rdev_major = cpu_to_le32(MAJOR(inode->i_rdev));
	raw->rdev_minor = cpu_to_le32(MINOR(inode->i_rdev));

	raw->xattr_nid_gen = cpu_to_le64(ki->i_xattr_nid_gen);
	raw->inline_xattr_len = cpu_to_le32(ki->i_inline_xattr_len);
	raw->ext_depth = cpu_to_le16(ki->i_ext_depth);
	raw->ext_count = cpu_to_le16(ki->i_ext_count);
	raw->dir_depth = cpu_to_le32(ki->i_dir_depth);
	raw->dir_hash_seed = cpu_to_le32(ki->i_dir_hash_seed);
	raw->dir_entries = cpu_to_le64(ki->i_dir_entries);
}

/*
 * Fetch and lock a metadata node folio (INODE, EXT_NODE, CSUM, or XATTR) in
 * sbi->node_inode->i_mapping indexed by logical NID (Lockdep Rank 8).
 *
 * For newly allocated NIDs whose NIT entry still has blk_addr == 0, returns a
 * zeroed uptodate folio pre-stamped with kfs_meta_hdr.{magic,blk_type,owner_nid}.
 */
struct folio *kfs_node_folio_get(struct kfs_sb_info *sbi, u64 nid,
				 enum kfs_blk_type expected_type)
{
	struct kfs_nit_cache_entry nit;
	struct kfs_meta_hdr *hdr;
	struct folio *folio;
	unsigned long index;
	void *buf;
	int ret;

	if (nid < KFS_ROOT_INO || nid >= sbi->max_nid)
		return ERR_PTR(-EINVAL);

	ret = kfs_nid_to_index(nid, &index);
	if (ret)
		return ERR_PTR(ret);

	folio = filemap_grab_folio(sbi->node_inode->i_mapping, (pgoff_t)index);
	if (IS_ERR(folio))
		return folio;

	if (folio_test_uptodate(folio)) {
		if (expected_type != 0) {
			u16 got;

			hdr = kmap_local_folio(folio, 0);
			got = le16_to_cpu(hdr->blk_type);
			kunmap_local(hdr);
			if (got != expected_type) {
				kfs_handle_error(sbi,
					"cached node type mismatch nid=%llu expected=%u got=%u",
					nid, expected_type, got);
				ret = -EUCLEAN;
				goto err_unlock;
			}
		}
		return folio;
	}

	ret = kfs_nit_lookup(sbi, nid, &nit);
	if (ret)
		goto err_unlock;

	if (nit.blk_addr == KFS_NULL_BLKADDR) {
		folio_zero_range(folio, 0, KFS_BLOCK_SIZE);
		hdr = kmap_local_folio(folio, 0);
		hdr->magic = cpu_to_le32(KFS_MAGIC_META);
		hdr->blk_type = cpu_to_le16(expected_type);
		hdr->owner_nid = cpu_to_le64(nid);
		kunmap_local(hdr);
		folio_mark_uptodate(folio);
		return folio;
	}

	if (!kfs_is_valid_main_blk(sbi, nit.blk_addr)) {
		kfs_handle_error(sbi,
			"invalid main blkaddr=%llu in NIT for nid=%llu",
			nit.blk_addr, nid);
		ret = -EUCLEAN;
		goto err_unlock;
	}

	/*
	 * Bounce through a slab buffer so kfs_read_data_blk never depends on
	 * kmap across sleeping I/O or page-cache highmem assumptions.
	 */
	buf = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!buf) {
		ret = -ENOMEM;
		goto err_unlock;
	}

	/* All node blocks reside in Region 5 Main Area (data_bdev on COMPDEV). */
	ret = kfs_read_data_blk(sbi, nit.blk_addr, buf);
	if (ret) {
		kfree(buf);
		goto err_unlock;
	}

	hdr = buf;
	if (!kfs_meta_verify(sbi->csum_seed, buf, expected_type, nit.blk_addr) ||
	    le64_to_cpu(hdr->owner_nid) != nid) {
		kfs_handle_error(sbi,
			"corrupt node block nid=%llu blk=%llu expected_type=%u",
			nid, nit.blk_addr, expected_type);
		kfree(buf);
		ret = -EIO;
		goto err_unlock;
	}

	memcpy_to_folio(folio, 0, buf, KFS_BLOCK_SIZE);
	kfree(buf);
	folio_mark_uptodate(folio);
	return folio;

err_unlock:
	folio_unlock(folio);
	folio_put(folio);
	return ERR_PTR(ret);
}

void kfs_node_folio_put(struct folio *folio, bool dirty)
{
	if (dirty)
		folio_mark_dirty(folio);
	folio_unlock(folio);
	folio_put(folio);
}

void kfs_mark_inode_dirty_meta(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	bool freeing;

	if (inode->i_ino < KFS_ROOT_INO)
		return;

	/*
	 * Never re-add an evicting inode (e.g. from kfs_ext_truncate(inode, 0)
	 * inside kfs_evict_inode()) back onto sbi->dirty_inodes.
	 */
	spin_lock(&inode->i_lock);
	freeing = (kfs_inode_state_read_once(inode) &
		   (I_FREEING | I_WILL_FREE | I_CLEAR)) != 0;
	spin_unlock(&inode->i_lock);
	if (freeing)
		return;

	set_bit(KFS_FI_DIRTY_META, &ki->state_flags);

	spin_lock(&sbi->dirty_inode_lock);
	if (list_empty(&ki->dirty_list))
		list_add_tail(&ki->dirty_list, &sbi->dirty_inodes);
	spin_unlock(&sbi->dirty_inode_lock);

	mark_inode_dirty(inode);
}

static int kfs_unpack_inode(struct inode *inode, const struct kfs_inode *raw)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 xattr_len = le32_to_cpu(raw->inline_xattr_len);
	u16 ext_depth = le16_to_cpu(raw->ext_depth);
	u16 ext_count = le16_to_cpu(raw->ext_count);
	u32 mode = le32_to_cpu(raw->mode);
	u32 dir_depth = le32_to_cpu(raw->dir_depth);
	u32 front_cap;
	dev_t rdev;

	if (le64_to_cpu(raw->ino) != inode->i_ino) {
		kfs_handle_error(sbi,
			"inode number mismatch expected=%llu raw=%llu",
			(u64)inode->i_ino, le64_to_cpu(raw->ino));
		return -EUCLEAN;
	}

	if (xattr_len > KFS_INLINE_XATTR_MAX ||
	    (xattr_len & (KFS_INLINE_XATTR_ALIGN - 1))) {
		kfs_handle_error(sbi,
			"invalid inline_xattr_len=%u on ino=%llu",
			xattr_len, (u64)inode->i_ino);
		return -EUCLEAN;
	}

	if (ext_depth > KFS_EXT_MAX_DEPTH) {
		kfs_handle_error(sbi,
			"invalid ext_depth=%u on ino=%llu",
			ext_depth, (u64)inode->i_ino);
		return -EUCLEAN;
	}

	front_cap = KFS_INODE_PAYLOAD_SIZE - xattr_len;
	if (ext_depth == 0 && ext_count > front_cap / sizeof(struct kfs_extent)) {
		kfs_handle_error(sbi,
			"invalid inline ext_count=%u on ino=%llu",
			ext_count, (u64)inode->i_ino);
		return -EUCLEAN;
	}
	if (ext_depth > 0 && ext_count > front_cap / sizeof(struct kfs_ext_idx)) {
		kfs_handle_error(sbi,
			"invalid root idx ext_count=%u on ino=%llu",
			ext_count, (u64)inode->i_ino);
		return -EUCLEAN;
	}

	/*
	 * Validate type and directory depth before mutating the VFS inode so a
	 * corrupt record cannot be wired to ops or left half-initialized.
	 * kfs_iget() drops the new inode with iget_failed() on -EUCLEAN.
	 */
	if (!kfs_inode_mode_supported(mode)) {
		kfs_handle_error(sbi,
			"invalid inode mode=0%o on ino=%llu",
			(unsigned int)mode, (u64)inode->i_ino);
		return -EUCLEAN;
	}
	if (!kfs_inode_dir_depth_valid(mode, dir_depth)) {
		kfs_handle_error(sbi,
			"invalid dir_depth=%u on ino=%llu",
			dir_depth, (u64)inode->i_ino);
		return -EUCLEAN;
	}

	inode->i_mode = mode;
	i_uid_write(inode, le32_to_cpu(raw->uid));
	i_gid_write(inode, le32_to_cpu(raw->gid));
	set_nlink(inode, le32_to_cpu(raw->nlink));
	i_size_write(inode, le64_to_cpu(raw->size));
	inode->i_blocks = le64_to_cpu(raw->blocks) <<
			  (KFS_BLOCK_SHIFT - SECTOR_SHIFT);

	inode_set_atime(inode, le64_to_cpu(raw->atime_sec),
			kfs_inode_clamp_nsec(le32_to_cpu(raw->atime_nsec)));
	inode_set_mtime(inode, le64_to_cpu(raw->mtime_sec),
			kfs_inode_clamp_nsec(le32_to_cpu(raw->mtime_nsec)));
	inode_set_ctime(inode, le64_to_cpu(raw->ctime_sec),
			kfs_inode_clamp_nsec(le32_to_cpu(raw->ctime_nsec)));

	ki->i_crtime.tv_sec = le64_to_cpu(raw->crtime_sec);
	ki->i_crtime.tv_nsec = kfs_inode_clamp_nsec(le32_to_cpu(raw->crtime_nsec));

	inode->i_generation = le32_to_cpu(raw->generation);
	rdev = MKDEV(le32_to_cpu(raw->rdev_major),
		     le32_to_cpu(raw->rdev_minor));

	ki->i_parent_ino = le64_to_cpu(raw->parent_ino);
	ki->i_flags = le64_to_cpu(raw->flags);
	ki->i_projid = le32_to_cpu(raw->projid);
	ki->i_xattr_nid_gen = le64_to_cpu(raw->xattr_nid_gen);
	ki->i_inline_xattr_len = xattr_len;
	ki->i_ext_depth = ext_depth;
	ki->i_ext_count = ext_count;
	ki->i_dir_depth = dir_depth;
	ki->i_dir_hash_seed = le32_to_cpu(raw->dir_hash_seed);
	ki->i_dir_entries = le64_to_cpu(raw->dir_entries);

	kfs_wire_inode_ops(inode, rdev);
	return 0;
}

struct inode *kfs_iget(struct super_block *sb, u64 ino)
{
	struct kfs_sb_info *sbi = KFS_SB(sb);
	struct kfs_nit_cache_entry nit;
	struct inode *inode;
	struct folio *folio;
	const struct kfs_inode *raw;
	unsigned long ino_idx;
	int ret;

	if (ino < KFS_ROOT_INO || ino >= sbi->max_nid)
		return ERR_PTR(-ESTALE);
	ret = kfs_nid_to_index(ino, &ino_idx);
	if (ret)
		return ERR_PTR(ret);

	inode = iget_locked(sb, ino_idx);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(kfs_inode_state_read_once(inode) & I_NEW))
		return inode;

	/*
	 * Verify NIT liveness before touching node_inode so non-existent,
	 * prefree, or never-persisted inodes return -ENOENT cleanly without
	 * creating a zeroed folio or tripping kfs_handle_error().
	 */
	ret = kfs_nit_lookup(sbi, ino, &nit);
	if (ret || nit.blk_addr == KFS_NULL_BLKADDR || nit.prefree ||
	    (nit.flags & KFS_NIT_FLAG_PREFREE) || nit.ino != ino) {
		iget_failed(inode);
		return ERR_PTR(ret ? ret : -ENOENT);
	}

	folio = kfs_node_folio_get(sbi, ino, KFS_BLK_INODE);
	if (IS_ERR(folio)) {
		iget_failed(inode);
		return ERR_CAST(folio);
	}

	raw = kmap_local_folio(folio, 0);
	ret = kfs_unpack_inode(inode, raw);
	kunmap_local(raw);
	kfs_node_folio_put(folio, false);

	if (ret) {
		iget_failed(inode);
		return ERR_PTR(ret);
	}

	unlock_new_inode(inode);
	return inode;
}

struct inode *kfs_new_inode(struct mnt_idmap *idmap, struct inode *dir,
			    umode_t mode)
{
	struct super_block *sb = dir->i_sb;
	struct kfs_sb_info *sbi = KFS_SB(sb);
	struct inode *inode;
	struct kfs_inode_info *ki;
	struct folio *folio;
	struct kfs_inode *raw;
	struct timespec64 now;
	unsigned long ino_idx;
	u64 nid = 0;
	u16 gen = 0;
	int ret;

	if (kfs_is_shutdown(sbi))
		return ERR_PTR(-EIO);

	inode = new_inode(sb);
	if (!inode)
		return ERR_PTR(-ENOMEM);

	ret = kfs_nid_alloc(sbi, 0, &nid, &gen);
	if (ret) {
		iput(inode);
		return ERR_PTR(ret);
	}

	/* Bind NIT ownership immediately so RFR and CP recognize the new inode. */
	ret = kfs_nit_update(sbi, nid, nid, KFS_NULL_BLKADDR, gen, 0);
	if (ret) {
		kfs_nid_free(sbi, nid);
		iput(inode);
		return ERR_PTR(ret);
	}

	ki = KFS_I(inode);
	ret = kfs_nid_to_index(nid, &ino_idx);
	if (ret) {
		kfs_nid_free(sbi, nid);
		iput(inode);
		return ERR_PTR(ret);
	}
	inode->i_ino = ino_idx;
	inode_init_owner(idmap, inode, dir, mode);
	inode->i_blocks = 0;
	i_size_write(inode, 0);
	inode->i_generation = get_random_u32();

	now = simple_inode_init_ts(inode);
	ki->i_crtime = now;
	ki->i_parent_ino = dir->i_ino;
	ki->i_flags = 0;
	ki->i_xattr_nid_gen = 0;
	ki->i_inline_xattr_len = 0;
	ki->i_ext_depth = 0;
	ki->i_ext_count = 0;
	ki->i_dir_depth = 0;
	ki->i_dir_entries = 0;

	if (S_ISREG(mode)) {
		ki->i_flags |= KFS_INODE_INLINE_DATA;
		if (test_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags))
			ki->i_flags |= KFS_INODE_DATA_CSUM;
	} else if (S_ISDIR(mode)) {
		ki->i_dir_hash_seed = get_random_u32();
	}

	kfs_wire_inode_ops(inode, 0);

	/*
	 * Pre-populate the node_inode folio at nid so inline dirs, inline
	 * data, inline xattrs, and inline extents can immediately edit it.
	 */
	folio = kfs_node_folio_get(sbi, nid, KFS_BLK_INODE);
	if (IS_ERR(folio)) {
		ret = PTR_ERR(folio);
		goto err_free_nid;
	}

	raw = kmap_local_folio(folio, 0);
	kfs_pack_inode_fields(inode, raw);
	kunmap_local(raw);
	kfs_node_folio_put(folio, true);

	ret = insert_inode_locked(inode);
	if (ret) {
		truncate_inode_pages_range(sbi->node_inode->i_mapping,
					   (loff_t)nid << KFS_BLOCK_SHIFT,
					   ((loff_t)(nid + 1) << KFS_BLOCK_SHIFT) - 1);
		goto err_free_nid;
	}

	WRITE_ONCE(ki->cp_need_ver, READ_ONCE(sbi->cp_ver));
	set_bit(KFS_FI_NEW_INODE, &ki->state_flags);
	atomic64_inc(&sbi->valid_inode_count);
	kfs_mark_inode_dirty_meta(inode);

	return inode;

err_free_nid:
	kfs_nid_free(sbi, nid);
	clear_nlink(inode);
	make_bad_inode(inode);
	iput(inode);
	return ERR_PTR(ret);
}

/*
 * CoW-write struct kfs_inode to the node log, preserving payload[3840].
 * Caller must hold sbi->cp_rwsem (read for writeback/RFR, write for CP Phase 2).
 */
int kfs_sync_inode_meta(struct inode *inode, u64 tx_id, u32 tx_seq,
			u32 tx_total, bool tx_commit, blk_opf_t opf)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_nit_cache_entry old_nit;
	struct kfs_inode *raw;
	struct folio *folio;
	enum kfs_curseg_type hint;
	u64 new_blk = KFS_NULL_BLKADDR;
	u64 next_blk = KFS_NULL_BLKADDR;
	u16 hdr_flags = 0;
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (inode->i_ino < KFS_ROOT_INO)
		return 0;

	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	ret = kfs_nit_lookup(sbi, inode->i_ino, &old_nit);
	if (ret) {
		kfs_node_folio_put(folio, false);
		return ret;
	}

	raw = kmalloc(KFS_BLOCK_SIZE, GFP_NOFS);
	if (!raw) {
		kfs_node_folio_put(folio, false);
		return -ENOMEM;
	}

	hint = kfs_select_node_head(sbi, KFS_BLK_INODE, false);
	ret = kfs_alloc_node_block(sbi, inode->i_ino, inode->i_ino, hint,
				   &new_blk, &next_blk);
	if (ret) {
		kfree(raw);
		kfs_node_folio_put(folio, false);
		return ret;
	}

	memcpy_from_folio((char *)raw, folio, 0, KFS_BLOCK_SIZE);
	kfs_pack_inode_fields(inode, raw);

	if (tx_commit)
		hdr_flags |= KFS_META_TX_COMMIT;
	if (tx_id == 0)
		hdr_flags |= KFS_META_SEALED_CP;

	raw->hdr.magic = cpu_to_le32(KFS_MAGIC_META);
	raw->hdr.blk_type = cpu_to_le16(KFS_BLK_INODE);
	raw->hdr.flags = cpu_to_le16(hdr_flags);
	raw->hdr.cp_ver = cpu_to_le64(sbi->cp_ver);
	raw->hdr.blk_addr = cpu_to_le64(new_blk);
	raw->hdr.next_blkaddr = cpu_to_le64(next_blk);
	raw->hdr.owner_nid = cpu_to_le64(inode->i_ino);
	raw->hdr.tx_id = cpu_to_le64(tx_id);
	raw->hdr.tx_seq = cpu_to_le32(tx_seq);
	raw->hdr.tx_total = cpu_to_le32(tx_total);
	kfs_meta_set_csum(sbi->csum_seed, raw);

	/* Persist CoW inode block to Region 5 Main Area before publishing NIT. */
	ret = kfs_write_data_blk(sbi, new_blk, raw, opf);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		kfree(raw);
		kfs_node_folio_put(folio, true);
		return ret;
	}

	ret = kfs_nit_update(sbi, inode->i_ino, inode->i_ino, new_blk,
			     old_nit.gen, old_nit.flags);
	if (ret) {
		kfs_invalidate_block(sbi, new_blk);
		kfree(raw);
		kfs_node_folio_put(folio, true);
		return ret;
	}

	/* Update cached node folio only after NIT publishes new_blk. */
	memcpy_to_folio(folio, 0, (const char *)raw, KFS_BLOCK_SIZE);
	kfree(raw);

	if (old_nit.blk_addr != KFS_NULL_BLKADDR &&
	    old_nit.blk_addr != new_blk)
		kfs_invalidate_block(sbi, old_nit.blk_addr);

	folio_clear_dirty_for_io(folio);
	folio_unlock(folio);
	folio_put(folio);

	clear_bit(KFS_FI_DIRTY_META, &ki->state_flags);
	clear_bit(KFS_FI_INLINE_DIRTY, &ki->state_flags);
	if (tx_id != 0)
		ki->last_tx_id = tx_id;

	spin_lock(&sbi->dirty_inode_lock);
	if (!test_bit(KFS_FI_DIRTY_META, &ki->state_flags) &&
	    !list_empty(&ki->dirty_list))
		list_del_init(&ki->dirty_list);
	spin_unlock(&sbi->dirty_inode_lock);

	return 0;
}

int kfs_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	blk_opf_t opf = 0;
	int ret;

	if (inode->i_ino < KFS_ROOT_INO)
		return 0;
	if (kfs_is_shutdown(sbi) || sb_rdonly(inode->i_sb))
		return 0;

	if (wbc && wbc->sync_mode == WB_SYNC_ALL)
		opf = REQ_SYNC;

	down_read(&sbi->cp_rwsem);
	down_read(&KFS_I(inode)->ext_rwsem);
	ret = kfs_sync_inode_meta(inode, 0, 0, 0, false, opf);
	up_read(&KFS_I(inode)->ext_rwsem);
	up_read(&sbi->cp_rwsem);

	return ret;
}

void kfs_evict_inode(struct inode *inode)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	struct kfs_nit_cache_entry nit;

	truncate_inode_pages_final(&inode->i_data);

	if (inode->i_ino < KFS_ROOT_INO) {
		clear_inode(inode);
		return;
	}

	spin_lock(&sbi->dirty_inode_lock);
	if (!list_empty(&ki->dirty_list))
		list_del_init(&ki->dirty_list);
	spin_unlock(&sbi->dirty_inode_lock);

	if (!inode->i_nlink && !is_bad_inode(inode) &&
	    !kfs_is_shutdown(sbi) && !sb_rdonly(inode->i_sb)) {
		sb_start_intwrite(inode->i_sb);
		down_read(&sbi->cp_rwsem);

		ki->i_flags &= ~KFS_INODE_INLINE_DATA;
		kfs_ext_truncate(inode, 0);
		kfs_xattr_free_block(inode);

		if (kfs_nit_lookup(sbi, inode->i_ino, &nit) == 0 &&
		    nit.blk_addr != KFS_NULL_BLKADDR)
			kfs_invalidate_block(sbi, nit.blk_addr);

		/* Drop cached on-disk inode folio before recycling NID. */
		truncate_inode_pages_range(sbi->node_inode->i_mapping,
			(loff_t)inode->i_ino << KFS_BLOCK_SHIFT,
			((loff_t)(inode->i_ino + 1) << KFS_BLOCK_SHIFT) - 1);

		kfs_nid_free(sbi, inode->i_ino);
		atomic64_dec_if_positive(&sbi->valid_inode_count);

		up_read(&sbi->cp_rwsem);
		sb_end_intwrite(inode->i_sb);
	}

	/*
	 * Always detach in-memory lists before slab teardown, including on
	 * forced shutdown (KFS_SHUTDOWN_NOFLUSH) or read-only remount.
	 */
	kfs_remove_orphan(sbi, inode);

	spin_lock(&sbi->dirty_inode_lock);
	if (!list_empty(&ki->dirty_list))
		list_del_init(&ki->dirty_list);
	spin_unlock(&sbi->dirty_inode_lock);

	clear_inode(inode);
}

int kfs_getattr(struct mnt_idmap *idmap, const struct path *path,
		struct kstat *stat, u32 request_mask, unsigned int query_flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct kfs_inode_info *ki = KFS_I(inode);

	generic_fillattr(idmap, request_mask, inode, stat);

	if (request_mask & STATX_BTIME) {
		stat->btime = ki->i_crtime;
		stat->result_mask |= STATX_BTIME;
	}

	if (ki->i_flags & KFS_INODE_IMMUTABLE)
		stat->attributes |= STATX_ATTR_IMMUTABLE;
	if (ki->i_flags & KFS_INODE_APPEND)
		stat->attributes |= STATX_ATTR_APPEND;
	stat->attributes_mask |= STATX_ATTR_IMMUTABLE | STATX_ATTR_APPEND;

	if (S_ISREG(inode->i_mode) && (request_mask & STATX_DIOALIGN)) {
		stat->result_mask |= STATX_DIOALIGN;
		stat->dio_mem_align = bdev_dma_alignment(inode->i_sb->s_bdev) + 1;
		stat->dio_offset_align = KFS_BLOCK_SIZE;
	}

	return 0;
}

static int kfs_truncate_inline(struct inode *inode, loff_t oldsize,
			       loff_t newsize)
{
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	u32 front_cap = KFS_INODE_PAYLOAD_SIZE - ki->i_inline_xattr_len;
	struct folio *folio;
	struct kfs_inode *raw;
	int ret;

	if (newsize > front_cap) {
		ret = kfs_promote_inline_data(inode);
		if (ret)
			return ret;
		truncate_setsize(inode, newsize);
		return 0;
	}

	folio = kfs_node_folio_get(sbi, inode->i_ino, KFS_BLK_INODE);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	raw = kmap_local_folio(folio, 0);
	if (newsize < oldsize)
		memset(raw->payload + newsize, 0,
		       min_t(loff_t, oldsize, front_cap) - newsize);
	else if (newsize > oldsize)
		memset(raw->payload + oldsize, 0, newsize - oldsize);
	kunmap_local(raw);
	kfs_node_folio_put(folio, true);

	truncate_setsize(inode, newsize);
	kfs_bump_ext_seq(ki);
	return 0;
}

int kfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct kfs_sb_info *sbi = KFS_SB(inode->i_sb);
	struct kfs_inode_info *ki = KFS_I(inode);
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	ret = setattr_prepare(idmap, dentry, attr);
	if (ret)
		return ret;

	if ((attr->ia_valid & ATTR_SIZE) && S_ISREG(inode->i_mode)) {
		loff_t oldsize = inode->i_size;
		loff_t newsize = attr->ia_size;

		if (newsize != oldsize) {
			inode_dio_wait(inode);

			if (ki->i_flags & KFS_INODE_INLINE_DATA) {
				ret = kfs_truncate_inline(inode, oldsize,
							  newsize);
				if (ret)
					return ret;
			} else if (newsize < oldsize) {
				if (newsize & (KFS_BLOCK_SIZE - 1)) {
					ret = kfs_iomap_truncate_page(inode,
							newsize, NULL,
							&kfs_iomap_ops,
							&kfs_iomap_folio_ops,
							NULL);
					if (ret)
						return ret;
				}
				truncate_setsize(inode, newsize);

				down_read(&sbi->cp_rwsem);
				ret = kfs_ext_truncate(inode,
					DIV_ROUND_UP_ULL(newsize, KFS_BLOCK_SIZE));
				up_read(&sbi->cp_rwsem);
				if (ret)
					return ret;
			} else {
				/*
				 * Sparse extend: zero any unaligned tail inside
				 * the last block before advancing i_size.
				 */
				if (oldsize & (KFS_BLOCK_SIZE - 1)) {
					loff_t zlen = min_t(loff_t,
						newsize - oldsize,
						KFS_BLOCK_SIZE -
						(oldsize & (KFS_BLOCK_SIZE - 1)));
					ret = kfs_iomap_zero_range(inode,
							oldsize, zlen, NULL,
							&kfs_iomap_ops,
							&kfs_iomap_folio_ops,
							NULL);
					if (ret)
						return ret;
				}
				truncate_setsize(inode, newsize);
			}

			inode_set_mtime_to_ts(inode,
					      inode_set_ctime_current(inode));
		}
	}

	setattr_copy(idmap, inode, attr);
	kfs_mark_inode_dirty_meta(inode);
	return 0;
}
