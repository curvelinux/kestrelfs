// SPDX-License-Identifier: GPL-2.0 OR 0BSD
/*
 * KestrelFS superblock, fs_context mount API, low-level synchronous 4 KiB
 * block I/O, error handling, internal metadata inodes, and sysfs telemetry.
 */

#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/highmem.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/vmalloc.h>

#include "kfs.h"

static struct kset *kfs_kset;

/*
 * Static Lockdep keys for internal metadata inode rwsem/xarray locks; the
 * per-mount invalidate_lock keys live in sbi and are registered/unregistered
 * explicitly around the mount lifetime so Lockdep never rejects heap keys.
 */
static struct lock_class_key kfs_meta_rwsem_key;
static struct lock_class_key kfs_node_rwsem_key;
static struct lock_class_key kfs_meta_xa_key;
static struct lock_class_key kfs_node_xa_key;

enum kfs_param {
	Opt_errors,
	Opt_data_csum,
	Opt_discard,
	Opt_bg_gc,
	Opt_active_heads,
	Opt_meta_dev,
};

static const struct constant_table kfs_error_modes[] = {
	{ "remount-ro",	KFS_ERR_REMOUNT_RO },
	{ "continue",	KFS_ERR_CONTINUE },
	{ "panic",	KFS_ERR_PANIC },
	{}
};

static const struct fs_parameter_spec kfs_fs_parameters[] = {
	fsparam_enum("errors",		Opt_errors, kfs_error_modes),
	fsparam_flag_no("data_csum",	Opt_data_csum),
	fsparam_flag_no("discard",	Opt_discard),
	fsparam_flag_no("bg_gc",	Opt_bg_gc),
	fsparam_u32("active_heads",	Opt_active_heads),
	fsparam_string("meta_dev",	Opt_meta_dev),
	{}
};

__printf(2, 3)
void kfs_handle_error(struct kfs_sb_info *sbi, const char *fmt, ...)
{
	struct super_block *sb = sbi->sb;
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	pr_err("kestrel (%s): error: %pV\n", sb->s_id, &vaf);
	va_end(args);

	set_bit(KFS_SBI_ERROR, &sbi->sb_flags);
	set_bit(KFS_SBI_NEED_FSCK, &sbi->sb_flags);
	sbi->ckpt_flags |= KFS_CP_ERROR_FLAG | KFS_CP_FSCK_NEEDED_FLAG;

	switch (sbi->error_behavior) {
	case KFS_ERR_PANIC:
		panic("kestrel (%s): panic forced after filesystem error\n",
		      sb->s_id);
	case KFS_ERR_REMOUNT_RO:
		if (!sb_rdonly(sb)) {
			pr_err("kestrel (%s): remounting filesystem read-only\n",
			       sb->s_id);
			sb->s_flags |= SB_RDONLY;
		}
		break;
	case KFS_ERR_CONTINUE:
	default:
		break;
	}
}

/*
 * Synchronous single-block (4 KiB) bio transport. Handles page-aligned
 * direct-map and vmalloc buffers zero-copy, falling back to a GFP_NOIO bounce
 * page for sub-page allocations or stack buffers.
 */
static int kfs_rw_blk(struct kfs_sb_info *sbi, struct block_device *bdev,
		      u64 blkaddr, void *buf, blk_opf_t opf, bool is_write)
{
	sector_t sector;
	sector_t nr_sectors;
	struct page *page;
	struct page *bounce = NULL;
	struct bio *bio;
	blk_opf_t bio_opf;
	int ret;

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (!bdev)
		return -ENODEV;

	sector = (sector_t)blkaddr << (KFS_BLOCK_SHIFT - SECTOR_SHIFT);
	nr_sectors = bdev_nr_sectors(bdev);
	if (sector + (KFS_BLOCK_SIZE >> SECTOR_SHIFT) > nr_sectors)
		return -EIO;

	if (offset_in_page(buf) == 0 && is_vmalloc_addr(buf)) {
		page = vmalloc_to_page(buf);
	} else if (offset_in_page(buf) == 0 && virt_addr_valid(buf)) {
		page = virt_to_page(buf);
	} else {
		bounce = alloc_page(GFP_NOIO);
		if (!bounce)
			return -ENOMEM;
		if (is_write)
			memcpy(page_address(bounce), buf, KFS_BLOCK_SIZE);
		page = bounce;
	}

	if (is_write)
		bio_opf = REQ_OP_WRITE | (opf & ~REQ_OP_MASK);
	else
		bio_opf = REQ_OP_READ | REQ_SYNC;

	bio = bio_alloc(bdev, 1, bio_opf, GFP_NOIO);
	bio->bi_iter.bi_sector = sector;

	if (bio_add_page(bio, page, KFS_BLOCK_SIZE, 0) != KFS_BLOCK_SIZE) {
		bio_put(bio);
		ret = -EIO;
		goto out_bounce;
	}

	ret = submit_bio_wait(bio);
	bio_put(bio);

	if (!ret) {
		if (is_write)
			atomic64_add(KFS_BLOCK_SIZE,
				     &sbi->device_bytes_written);
		else if (bounce)
			memcpy(buf, page_address(bounce), KFS_BLOCK_SIZE);
	}

out_bounce:
	if (bounce)
		__free_page(bounce);
	return ret;
}

int kfs_read_meta_blk(struct kfs_sb_info *sbi, u64 blkaddr, void *buf)
{
	return kfs_rw_blk(sbi, kfs_meta_bdev(sbi), blkaddr, buf,
			  REQ_OP_READ | REQ_SYNC, false);
}

int kfs_write_meta_blk(struct kfs_sb_info *sbi, u64 blkaddr, const void *buf,
		       blk_opf_t opf)
{
	return kfs_rw_blk(sbi, kfs_meta_bdev(sbi), blkaddr, (void *)buf,
			  opf, true);
}

int kfs_read_data_blk(struct kfs_sb_info *sbi, u64 blkaddr, void *buf)
{
	if (!kfs_is_valid_main_blk(sbi, blkaddr))
		return -EUCLEAN;
	return kfs_rw_blk(sbi, kfs_data_bdev(sbi), blkaddr, buf,
			  REQ_OP_READ | REQ_SYNC, false);
}

int kfs_write_data_blk(struct kfs_sb_info *sbi, u64 blkaddr, const void *buf,
		       blk_opf_t opf)
{
	if (!kfs_is_valid_main_blk(sbi, blkaddr))
		return -EUCLEAN;
	return kfs_rw_blk(sbi, kfs_data_bdev(sbi), blkaddr, (void *)buf,
			  opf, true);
}

int kfs_flush_bdev(struct kfs_sb_info *sbi, bool meta_dev)
{
	struct block_device *bdev;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	bdev = meta_dev ? kfs_meta_bdev(sbi) : kfs_data_bdev(sbi);
	if (!bdev)
		return -ENODEV;

	return blkdev_issue_flush(bdev);
}

/*
 * Internal node/meta address_space operations. Writeback of cached metadata
 * nodes is driven explicitly by Checkpoint Phase 2 and RFR commits under
 * cp_rwsem, never by asynchronous background page reclaim.
 */
static int kfs_internal_writepages(struct address_space *mapping,
				   struct writeback_control *wbc)
{
	return 0;
}

static const struct address_space_operations kfs_internal_aops = {
	.dirty_folio	= filemap_dirty_folio,
	.writepages	= kfs_internal_writepages,
};

static struct inode *kfs_alloc_internal_inode(struct kfs_sb_info *sbi,
					      u64 ino,
					      struct lock_class_key *inv_key,
					      struct lock_class_key *rwsem_key,
					      struct lock_class_key *xa_key)
{
	struct inode *inode;

	inode = new_inode(sbi->sb);
	if (!inode)
		return ERR_PTR(-ENOMEM);

	inode->i_ino = ino;
	inode->i_mode = S_IFREG | 0600;
	inode->i_flags |= S_NOATIME | S_PRIVATE;
	inode->i_mapping->a_ops = &kfs_internal_aops;

	/* Prevent metadata folio allocation from recursing into FS reclaim. */
	mapping_set_gfp_mask(inode->i_mapping, GFP_NOFS);

	/*
	 * Separate Lockdep classes ensure internal node/meta mapping locks
	 * (Rank 8) never collide with user data inode/folio locks (Rank 4/5).
	 */
	lockdep_set_class(&inode->i_rwsem, rwsem_key);
	lockdep_set_class(&inode->i_mapping->invalidate_lock, inv_key);
	lockdep_set_class(&inode->i_mapping->i_pages.xa_lock, xa_key);

	return inode;
}

/* Sysfs telemetry under /sys/fs/kestrel/<sb->s_id>/ */

struct kfs_sysfs_attr {
	struct attribute attr;
	ssize_t (*show)(struct kfs_sb_info *sbi, char *buf);
};

#define KFS_SYSFS_RO_ATTR(_name)					\
static ssize_t kfs_sysfs_##_name##_show(struct kfs_sb_info *sbi,	\
					char *buf);			\
static struct kfs_sysfs_attr kfs_attr_##_name = {			\
	.attr = { .name = __stringify(_name), .mode = 0444 },		\
	.show = kfs_sysfs_##_name##_show,				\
}

KFS_SYSFS_RO_ATTR(cp_ver);
KFS_SYSFS_RO_ATTR(free_segments);
KFS_SYSFS_RO_ATTR(prefree_segments);
KFS_SYSFS_RO_ATTR(valid_blocks);
KFS_SYSFS_RO_ATTR(device_bytes_written);
KFS_SYSFS_RO_ATTR(vfs_bytes_written);
KFS_SYSFS_RO_ATTR(fs_waf_x100);

static ssize_t kfs_sysfs_cp_ver_show(struct kfs_sb_info *sbi, char *buf)
{
	return sysfs_emit(buf, "%llu\n", READ_ONCE(sbi->cp_ver));
}

static ssize_t kfs_sysfs_free_segments_show(struct kfs_sb_info *sbi, char *buf)
{
	u64 val;

	spin_lock(&sbi->free_seg_lock);
	val = sbi->free_info.free_segments;
	spin_unlock(&sbi->free_seg_lock);

	return sysfs_emit(buf, "%llu\n", val);
}

static ssize_t kfs_sysfs_prefree_segments_show(struct kfs_sb_info *sbi,
					       char *buf)
{
	u64 val;

	spin_lock(&sbi->free_seg_lock);
	val = sbi->free_info.prefree_segments;
	spin_unlock(&sbi->free_seg_lock);

	return sysfs_emit(buf, "%llu\n", val);
}

static ssize_t kfs_sysfs_valid_blocks_show(struct kfs_sb_info *sbi, char *buf)
{
	return sysfs_emit(buf, "%lld\n",
			  atomic64_read(&sbi->valid_block_count));
}

static ssize_t kfs_sysfs_device_bytes_written_show(struct kfs_sb_info *sbi,
						   char *buf)
{
	return sysfs_emit(buf, "%lld\n",
			  atomic64_read(&sbi->device_bytes_written));
}

static ssize_t kfs_sysfs_vfs_bytes_written_show(struct kfs_sb_info *sbi,
						char *buf)
{
	return sysfs_emit(buf, "%lld\n",
			  atomic64_read(&sbi->vfs_bytes_written));
}

static ssize_t kfs_sysfs_fs_waf_x100_show(struct kfs_sb_info *sbi, char *buf)
{
	u64 dev = (u64)max_t(s64, 0, atomic64_read(&sbi->device_bytes_written));
	u64 vfs = (u64)max_t(s64, 0, atomic64_read(&sbi->vfs_bytes_written));
	u64 waf_x100 = 0;

	if (vfs > 0)
		waf_x100 = div64_u64(dev * 100ULL, vfs);

	return sysfs_emit(buf, "%llu\n", waf_x100);
}

static struct attribute *kfs_sysfs_attrs[] = {
	&kfs_attr_cp_ver.attr,
	&kfs_attr_free_segments.attr,
	&kfs_attr_prefree_segments.attr,
	&kfs_attr_valid_blocks.attr,
	&kfs_attr_device_bytes_written.attr,
	&kfs_attr_vfs_bytes_written.attr,
	&kfs_attr_fs_waf_x100.attr,
	NULL,
};
ATTRIBUTE_GROUPS(kfs_sysfs);

static ssize_t kfs_sysfs_show(struct kobject *kobj, struct attribute *attr,
			      char *buf)
{
	struct kfs_sb_info *sbi = container_of(kobj, struct kfs_sb_info, s_kobj);
	struct kfs_sysfs_attr *ka = container_of(attr, struct kfs_sysfs_attr,
						 attr);

	if (!ka->show)
		return -EIO;
	return ka->show(sbi, buf);
}

static const struct sysfs_ops kfs_sysfs_ops = {
	.show = kfs_sysfs_show,
};

static void kfs_sysfs_release(struct kobject *kobj)
{
	struct kfs_sb_info *sbi = container_of(kobj, struct kfs_sb_info, s_kobj);

	complete(&sbi->s_kobj_unregister);
}

static const struct kobj_type kfs_sb_ktype = {
	.default_groups	= kfs_sysfs_groups,
	.sysfs_ops	= &kfs_sysfs_ops,
	.release	= kfs_sysfs_release,
};

int kfs_sysfs_register(struct kfs_sb_info *sbi)
{
	int err;

	init_completion(&sbi->s_kobj_unregister);
	sbi->s_kobj.kset = kfs_kset;
	err = kobject_init_and_add(&sbi->s_kobj, &kfs_sb_ktype, NULL,
				   "%s", sbi->sb->s_id);
	if (err) {
		kobject_put(&sbi->s_kobj);
		wait_for_completion(&sbi->s_kobj_unregister);
		return err;
	}

	return 0;
}

void kfs_sysfs_unregister(struct kfs_sb_info *sbi)
{
	if (!sbi->s_kobj.state_in_sysfs)
		return;

	kobject_del(&sbi->s_kobj);
	kobject_put(&sbi->s_kobj);
	wait_for_completion(&sbi->s_kobj_unregister);
}

/* Superblock validation, mirror selection, and R/W healing */

static bool kfs_validate_sb(const struct kfs_super_block *raw,
			    u64 meta_dev_blocks, u64 data_dev_blocks,
			    bool rdonly, bool has_meta_dev)
{
	u64 total_blocks, cp_blk, sit_blk, nit_blk, ssa_blk, main_blk;
	u64 seg_main, max_nid, root_ino, incompat, ro_compat;
	u32 seg_cp, seg_sit, seg_nit, seg_ssa, heads;
	u64 sit_need_blks, nit_need_blks;

	if (le32_to_cpu(raw->magic) != KFS_MAGIC_SB)
		return false;
	if (le16_to_cpu(raw->major_ver) != KFS_FORMAT_MAJOR_VER)
		return false;
	if (le32_to_cpu(raw->log_blocksize) != KFS_BLOCK_SHIFT)
		return false;
	if (le32_to_cpu(raw->log_blocks_per_seg) != KFS_BLOCKS_PER_SEG_SHIFT)
		return false;
	if (le32_to_cpu(raw->csum_type) != KFS_CSUM_XXH64_CRC32C)
		return false;
	if (!kfs_sb_verify_csum(raw))
		return false;

	if (le32_to_cpu(raw->segs_per_sec) == 0 ||
	    le32_to_cpu(raw->secs_per_zone) == 0)
		return false;

	heads = le32_to_cpu(raw->active_heads);
	if (heads != 2 && heads != 4 && heads != 6)
		return false;

	incompat = le64_to_cpu(raw->feature_incompat);
	ro_compat = le64_to_cpu(raw->feature_ro_compat);
	if (incompat & ~KFS_FEAT_INCOMPAT_SUPP)
		return false;
	if (!rdonly && (ro_compat & ~KFS_FEAT_RO_COMPAT_SUPP))
		return false;
	if ((incompat & KFS_FEAT_INCOMPAT_COMPDEV) && !has_meta_dev)
		return false;

	seg_cp = le32_to_cpu(raw->segment_count_cp);
	seg_sit = le32_to_cpu(raw->segment_count_sit);
	seg_nit = le32_to_cpu(raw->segment_count_nit);
	seg_ssa = le32_to_cpu(raw->segment_count_ssa);
	seg_main = le64_to_cpu(raw->segment_count_main);

	if (seg_cp < KFS_MIN_CP_SEGS || (seg_cp & 1))
		return false;
	if (seg_sit < 2 || (seg_sit & 1))
		return false;
	if (seg_nit < 2 || (seg_nit & 1))
		return false;
	if (seg_main == 0)
		return false;
	if (le32_to_cpu(raw->reserved_segs_op) >= seg_main)
		return false;

	total_blocks = le64_to_cpu(raw->total_blocks);
	cp_blk = le64_to_cpu(raw->cp_blkaddr);
	sit_blk = le64_to_cpu(raw->sit_blkaddr);
	nit_blk = le64_to_cpu(raw->nit_blkaddr);
	ssa_blk = le64_to_cpu(raw->ssa_blkaddr);
	main_blk = le64_to_cpu(raw->main_blkaddr);

	if (cp_blk < KFS_BLOCKS_PER_SEG)
		return false;
	if (sit_blk < cp_blk + ((u64)seg_cp << KFS_BLOCKS_PER_SEG_SHIFT))
		return false;
	if (nit_blk < sit_blk + ((u64)seg_sit << KFS_BLOCKS_PER_SEG_SHIFT))
		return false;
	if (ssa_blk < nit_blk + ((u64)seg_nit << KFS_BLOCKS_PER_SEG_SHIFT))
		return false;
	if ((u64)seg_ssa * KFS_BLOCKS_PER_SEG <
	    seg_main * KFS_SSA_BLOCKS_PER_SEG)
		return false;

	if (incompat & KFS_FEAT_INCOMPAT_COMPDEV) {
		if (ssa_blk + ((u64)seg_ssa << KFS_BLOCKS_PER_SEG_SHIFT) >
		    meta_dev_blocks)
			return false;
		if (main_blk + (seg_main << KFS_BLOCKS_PER_SEG_SHIFT) >
		    data_dev_blocks)
			return false;
	} else {
		if (main_blk < ssa_blk +
		    ((u64)seg_ssa << KFS_BLOCKS_PER_SEG_SHIFT))
			return false;
		if (total_blocks > data_dev_blocks)
			return false;
		if (main_blk + (seg_main << KFS_BLOCKS_PER_SEG_SHIFT) >
		    total_blocks)
			return false;
	}

	root_ino = le64_to_cpu(raw->root_ino);
	max_nid = le64_to_cpu(raw->max_nid);
	if (le64_to_cpu(raw->meta_ino) != KFS_META_INO)
		return false;
	if (max_nid <= KFS_FIRST_FREE_NID)
		return false;
	if (root_ino < KFS_ROOT_INO || root_ino >= max_nid)
		return false;

	sit_need_blks = DIV_ROUND_UP_ULL(seg_main, KFS_SIT_ENTRIES_PER_BLOCK);
	nit_need_blks = DIV_ROUND_UP_ULL(max_nid, KFS_NIT_ENTRIES_PER_BLOCK);
	if (sit_need_blks > ((u64)(seg_sit / 2) << KFS_BLOCKS_PER_SEG_SHIFT))
		return false;
	if (nit_need_blks > ((u64)(seg_nit / 2) << KFS_BLOCKS_PER_SEG_SHIFT))
		return false;

	return true;
}

static int kfs_read_and_heal_sb(struct kfs_sb_info *sbi)
{
	struct super_block *sb = sbi->sb;
	struct block_device *meta_bdev = kfs_meta_bdev(sbi);
	struct block_device *data_bdev = kfs_data_bdev(sbi);
	u64 meta_blocks = (u64)bdev_nr_bytes(meta_bdev) >> KFS_BLOCK_SHIFT;
	u64 data_blocks = (u64)bdev_nr_bytes(data_bdev) >> KFS_BLOCK_SHIFT;
	u64 sb2_blk = 0;
	u8 *blk0 = NULL, *blk1 = NULL, *blk2 = NULL;
	struct kfs_super_block *sb0, *sb1, *sb2 = NULL;
	struct kfs_super_block *chosen = NULL;
	bool valid0 = false, valid1 = false, valid2 = false;
	bool has_sb2 = false;
	bool healed = false;
	bool rdonly = sb_rdonly(sb);
	int err = -EINVAL;

	if (meta_blocks < 2 || data_blocks < 2)
		return -EINVAL;

	blk0 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	blk1 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	blk2 = kmalloc(KFS_BLOCK_SIZE, GFP_KERNEL);
	if (!blk0 || !blk1 || !blk2) {
		err = -ENOMEM;
		goto out_free;
	}

	if (!kfs_read_meta_blk(sbi, 0, blk0)) {
		sb0 = (struct kfs_super_block *)(blk0 + KFS_SB0_OFFSET);
		valid0 = kfs_validate_sb(sb0, meta_blocks, data_blocks,
					 rdonly, sbi->meta_bdev != NULL);
	} else {
		memset(blk0, 0, KFS_BLOCK_SIZE);
		sb0 = (struct kfs_super_block *)(blk0 + KFS_SB0_OFFSET);
	}

	if (!kfs_read_meta_blk(sbi, 1, blk1)) {
		sb1 = (struct kfs_super_block *)blk1;
		valid1 = kfs_validate_sb(sb1, meta_blocks, data_blocks,
					 rdonly, sbi->meta_bdev != NULL);
	} else {
		memset(blk1, 0, KFS_BLOCK_SIZE);
		sb1 = (struct kfs_super_block *)blk1;
	}

	if (!sbi->meta_bdev && !bdev_is_zoned(data_bdev) && meta_blocks >= 3) {
		has_sb2 = true;
		sb2_blk = meta_blocks - 1;
		if (!kfs_read_meta_blk(sbi, sb2_blk, blk2)) {
			sb2 = (struct kfs_super_block *)blk2;
			valid2 = kfs_validate_sb(sb2, meta_blocks, data_blocks,
						 rdonly, false);
		} else {
			memset(blk2, 0, KFS_BLOCK_SIZE);
			sb2 = (struct kfs_super_block *)blk2;
		}
	}

	if (valid0)
		chosen = sb0;
	else if (valid1)
		chosen = sb1;
	else if (valid2)
		chosen = sb2;

	if (!chosen) {
		pr_err("kestrel (%s): no valid superblock found (SB0=%d SB1=%d SB2=%d)\n",
		       sb->s_id, valid0, valid1, valid2);
		err = -EINVAL;
		goto out_free;
	}

	memcpy(sbi->raw_sb, chosen, sizeof(*sbi->raw_sb));

	/* Conventional profile keeps tail SB2; zoned/compdev do not. */
	if (le64_to_cpu(sbi->raw_sb->feature_incompat) &
	    (KFS_FEAT_INCOMPAT_ZONED | KFS_FEAT_INCOMPAT_COMPDEV))
		has_sb2 = false;

	/* Heal any damaged or diverged mirror on R/W mount. */
	if (!rdonly) {
		if (!valid0 || memcmp(sb0, sbi->raw_sb, KFS_SB_SIZE) != 0) {
			/* Preserve [0..1023] boot pad when rewriting block 0. */
			memcpy(blk0 + KFS_SB0_OFFSET, sbi->raw_sb, KFS_SB_SIZE);
			err = kfs_write_meta_blk(sbi, 0, blk0,
						 REQ_OP_WRITE | REQ_SYNC);
			if (err)
				goto out_free;
			pr_warn("kestrel (%s): healed damaged superblock mirror SB0\n",
				sb->s_id);
			healed = true;
		}

		if (!valid1 || memcmp(sb1, sbi->raw_sb, KFS_SB_SIZE) != 0) {
			memset(blk1, 0, KFS_BLOCK_SIZE);
			memcpy(blk1, sbi->raw_sb, KFS_SB_SIZE);
			err = kfs_write_meta_blk(sbi, 1, blk1,
						 REQ_OP_WRITE | REQ_SYNC);
			if (err)
				goto out_free;
			pr_warn("kestrel (%s): healed damaged superblock mirror SB1\n",
				sb->s_id);
			healed = true;
		}

		if (has_sb2 &&
		    (!valid2 || memcmp(sb2, sbi->raw_sb, KFS_SB_SIZE) != 0)) {
			memset(blk2, 0, KFS_BLOCK_SIZE);
			memcpy(blk2, sbi->raw_sb, KFS_SB_SIZE);
			err = kfs_write_meta_blk(sbi, sb2_blk, blk2,
						 REQ_OP_WRITE | REQ_SYNC);
			if (err)
				goto out_free;
			pr_warn("kestrel (%s): healed damaged superblock mirror SB2\n",
				sb->s_id);
			healed = true;
		}

		if (healed) {
			err = kfs_flush_bdev(sbi, true);
			if (err)
				goto out_free;
		}
	}

	err = 0;

out_free:
	kfree(blk2);
	kfree(blk1);
	kfree(blk0);
	return err;
}

static void kfs_unpack_sb(struct kfs_sb_info *sbi)
{
	const struct kfs_super_block *raw = sbi->raw_sb;

	sbi->total_blocks = le64_to_cpu(raw->total_blocks);
	sbi->total_segments = le64_to_cpu(raw->total_segments);
	sbi->cp_blkaddr = le64_to_cpu(raw->cp_blkaddr);
	sbi->sit_blkaddr = le64_to_cpu(raw->sit_blkaddr);
	sbi->nit_blkaddr = le64_to_cpu(raw->nit_blkaddr);
	sbi->ssa_blkaddr = le64_to_cpu(raw->ssa_blkaddr);
	sbi->main_blkaddr = le64_to_cpu(raw->main_blkaddr);

	sbi->segment_count_cp = le32_to_cpu(raw->segment_count_cp);
	sbi->segment_count_sit = le32_to_cpu(raw->segment_count_sit);
	sbi->segment_count_nit = le32_to_cpu(raw->segment_count_nit);
	sbi->segment_count_ssa = le32_to_cpu(raw->segment_count_ssa);
	sbi->segment_count_main = le64_to_cpu(raw->segment_count_main);

	sbi->segs_per_sec = le32_to_cpu(raw->segs_per_sec);
	sbi->secs_per_zone = le32_to_cpu(raw->secs_per_zone);
	sbi->active_heads = le32_to_cpu(raw->active_heads);
	sbi->reserved_segs_op = le32_to_cpu(raw->reserved_segs_op);
	sbi->gc_min_free_pct = le32_to_cpu(raw->gc_min_free_pct);
	sbi->ipu_threshold_pct = le32_to_cpu(raw->ipu_threshold_pct);
	sbi->error_behavior = le32_to_cpu(raw->error_behavior);
	sbi->csum_type = le32_to_cpu(raw->csum_type);

	if (sbi->error_behavior < KFS_ERR_REMOUNT_RO ||
	    sbi->error_behavior > KFS_ERR_PANIC)
		sbi->error_behavior = KFS_ERR_REMOUNT_RO;

	sbi->csum_seed = le64_to_cpu(raw->csum_seed);
	sbi->dir_hash_key.key[0] = le64_to_cpu(raw->hash_seed[0]);
	sbi->dir_hash_key.key[1] = le64_to_cpu(raw->hash_seed[1]);
	sbi->root_ino = le64_to_cpu(raw->root_ino);
	sbi->max_nid = le64_to_cpu(raw->max_nid);

	sbi->feature_compat = le64_to_cpu(raw->feature_compat);
	sbi->feature_incompat = le64_to_cpu(raw->feature_incompat);
	sbi->feature_ro_compat = le64_to_cpu(raw->feature_ro_compat);

	sbi->sit_blocks_per_slot =
		(sbi->segment_count_sit / 2) * KFS_BLOCKS_PER_SEG;
	sbi->nit_blocks_per_slot =
		(sbi->segment_count_nit / 2) * KFS_BLOCKS_PER_SEG;
	sbi->user_block_count =
		sbi->segment_count_main << KFS_BLOCKS_PER_SEG_SHIFT;

	super_set_uuid(sbi->sb, raw->uuid, sizeof(raw->uuid));

	/* Apply feature defaults, then explicit mount option overrides. */
	if (sbi->feature_incompat & KFS_FEAT_INCOMPAT_ZONED)
		set_bit(KFS_SBI_ZONED, &sbi->sb_flags);
	if (sbi->feature_ro_compat & KFS_FEAT_RO_CSUM_DATA)
		set_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags);

	if (sbi->opts.has_data_csum) {
		if (sbi->opts.data_csum)
			set_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags);
		else
			clear_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags);
	}
	if (sbi->opts.has_error_behavior)
		sbi->error_behavior = sbi->opts.error_behavior;
	if (sbi->opts.has_active_heads &&
	    sbi->opts.active_heads <= sbi->active_heads)
		sbi->active_heads = sbi->opts.active_heads;
	if (sbi->opts.nodiscard)
		set_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags);
	if (sbi->opts.bg_gc)
		set_bit(KFS_SBI_BG_GC, &sbi->sb_flags);
}

/* Superblock operations */

static int kfs_sync_fs(struct super_block *sb, int wait)
{
	struct kfs_sb_info *sbi = KFS_SB(sb);

	if (kfs_is_shutdown(sbi))
		return -EIO;
	if (sb_rdonly(sb))
		return 0;
	if (!wait)
		return 0;

	return kfs_write_checkpoint(sbi, false);
}

static int kfs_freeze_fs(struct super_block *sb)
{
	struct kfs_sb_info *sbi = KFS_SB(sb);

	if (sb_rdonly(sb) || kfs_is_shutdown(sbi))
		return 0;

	return kfs_write_checkpoint(sbi, false);
}

static int kfs_unfreeze_fs(struct super_block *sb)
{
	return 0;
}

static void kfs_shutdown_sb(struct super_block *sb)
{
	struct kfs_sb_info *sbi = KFS_SB(sb);

	if (sbi) {
		set_bit(KFS_SBI_SHUTDOWN, &sbi->sb_flags);
		wake_up_all(&sbi->cow_io_wait);
	}
}

static int kfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct kfs_sb_info *sbi = KFS_SB(sb);
	u64 total = sbi->user_block_count;
	u64 valid = (u64)max_t(s64, 0, atomic64_read(&sbi->valid_block_count));
	u64 delalloc = (u64)max_t(s64, 0, atomic64_read(&sbi->delalloc_blocks));
	u64 used = valid + delalloc;
	u64 free_blks = (total > used) ? (total - used) : 0;
	u64 op_blks = (u64)sbi->reserved_segs_op << KFS_BLOCKS_PER_SEG_SHIFT;
	u64 used_inodes = (u64)max_t(s64, 0,
				     atomic64_read(&sbi->valid_inode_count));

	buf->f_type = KFS_MAGIC_SB;
	buf->f_bsize = KFS_BLOCK_SIZE;
	buf->f_frsize = KFS_BLOCK_SIZE;
	buf->f_blocks = total;
	buf->f_bfree = free_blks;
	buf->f_bavail = (free_blks > op_blks) ? (free_blks - op_blks) : 0;
	buf->f_files = sbi->max_nid;
	buf->f_ffree = (sbi->max_nid > used_inodes) ?
		       (sbi->max_nid - used_inodes) : 0;
	buf->f_namelen = KFS_NAME_LEN;
	buf->f_fsid = uuid_to_fsid(sbi->raw_sb->uuid);

	return 0;
}

static int kfs_show_options(struct seq_file *seq, struct dentry *root)
{
	struct kfs_sb_info *sbi = KFS_SB(root->d_sb);

	switch (sbi->error_behavior) {
	case KFS_ERR_CONTINUE:
		seq_puts(seq, ",errors=continue");
		break;
	case KFS_ERR_PANIC:
		seq_puts(seq, ",errors=panic");
		break;
	case KFS_ERR_REMOUNT_RO:
	default:
		seq_puts(seq, ",errors=remount-ro");
		break;
	}

	if (test_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags))
		seq_puts(seq, ",data_csum");
	else
		seq_puts(seq, ",nodata_csum");

	if (test_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags))
		seq_puts(seq, ",nodiscard");

	if (test_bit(KFS_SBI_BG_GC, &sbi->sb_flags))
		seq_puts(seq, ",bg_gc");
	else
		seq_puts(seq, ",nobg_gc");

	seq_printf(seq, ",active_heads=%u", sbi->active_heads);

	if (sbi->opts.meta_dev_path)
		seq_printf(seq, ",meta_dev=%s", sbi->opts.meta_dev_path);

	return 0;
}

static void kfs_free_sbi(struct kfs_sb_info *sbi)
{
	kfree(sbi->sit_ver_bitmap);
	kfree(sbi->nit_ver_bitmap);
	kfree(sbi->ckpt);
	kfree(sbi->raw_sb);
	kfree(sbi->opts.meta_dev_path);
	kvfree(sbi);
}

static void kfs_put_super(struct super_block *sb)
{
	struct kfs_sb_info *sbi = KFS_SB(sb);

	if (!sbi)
		return;

	kfs_gc_stop(sbi);
	kfs_sysfs_unregister(sbi);

	if (!sb_rdonly(sb) && !kfs_is_shutdown(sbi))
		kfs_write_checkpoint(sbi, true);

	kfs_seg_mgr_destroy(sbi);

	/*
	 * Evict internal inodes strictly before unregistering their heap-owned
	 * Lockdep keys so Lockdep never inspects freed keys during teardown.
	 */
	iput(sbi->node_inode);
	sbi->node_inode = NULL;
	iput(sbi->meta_inode);
	sbi->meta_inode = NULL;

	lockdep_unregister_key(&sbi->node_i_lock_key);
	lockdep_unregister_key(&sbi->meta_i_lock_key);

	if (sbi->meta_bdev_file) {
		kfs_bdev_file_release(sbi->meta_bdev_file, sb);
		sbi->meta_bdev_file = NULL;
		sbi->meta_bdev = NULL;
	}

	sb->s_fs_info = NULL;
	kfs_free_sbi(sbi);
}

static const struct super_operations kfs_sops = {
	.alloc_inode	= kfs_alloc_inode,
	.free_inode	= kfs_free_inode,
	.write_inode	= kfs_write_inode,
	.evict_inode	= kfs_evict_inode,
	.put_super	= kfs_put_super,
	.sync_fs	= kfs_sync_fs,
	.freeze_fs	= kfs_freeze_fs,
	.unfreeze_fs	= kfs_unfreeze_fs,
	.statfs		= kfs_statfs,
	.show_options	= kfs_show_options,
	.shutdown	= kfs_shutdown_sb,
};

/* Mount & fs_context lifecycle */

static int kfs_run_mount_recovery(struct kfs_sb_info *sbi)
{
	u64 prev_tx = (u64)atomic64_read(&sbi->next_tx_id);
	u64 hot_seg = sbi->cursegs[CURSEG_HOT_NODE].segno;
	u16 hot_off = sbi->cursegs[CURSEG_HOT_NODE].next_blkoff;
	u64 warm_seg = sbi->cursegs[CURSEG_WARM_NODE].segno;
	u16 warm_off = sbi->cursegs[CURSEG_WARM_NODE].next_blkoff;
	bool rfr_changed;
	int err;

	/*
	 * Always walk active node log chains on RW mount: fast fsync() and
	 * rename() append RFR transactions without clearing KFS_CP_UMOUNT_FLAG
	 * from the preceding checkpoint.
	 */
	err = kfs_recover_rfr(sbi);
	if (err)
		return err;

	rfr_changed = ((u64)atomic64_read(&sbi->next_tx_id) != prev_tx) ||
		      sbi->cursegs[CURSEG_HOT_NODE].segno != hot_seg ||
		      sbi->cursegs[CURSEG_HOT_NODE].next_blkoff != hot_off ||
		      sbi->cursegs[CURSEG_WARM_NODE].segno != warm_seg ||
		      sbi->cursegs[CURSEG_WARM_NODE].next_blkoff != warm_off;

	if (!(sbi->ckpt_flags & KFS_CP_UMOUNT_FLAG) ||
	    (sbi->ckpt_flags & KFS_CP_ORPHAN_FLAG) || rfr_changed) {
		err = kfs_recover_orphans(sbi);
		if (err)
			return err;

		err = kfs_write_checkpoint(sbi, false);
		if (err)
			return err;
	}

	return 0;
}

static int kfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct kfs_mount_opts *opts = fc->fs_private;
	struct kfs_sb_info *sbi;
	struct inode *root_inode;
	bool lockdep_keys_reg = false;
	bool seg_mgr_inited = false;
	int i, err;

	/* sbi embeds cursegs[6].ssa (> 49 KiB); always use kvzalloc. */
	sbi = kvzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;

	sbi->sb = sb;
	sb->s_fs_info = sbi;

	/* Transfer mount options ownership into sbi. */
	sbi->opts = *opts;
	opts->meta_dev_path = NULL;

	init_rwsem(&sbi->cp_rwsem);
	spin_lock_init(&sbi->cow_io_lock);
	init_waitqueue_head(&sbi->cow_io_wait);
	init_rwsem(&sbi->nit_rwsem);
	init_rwsem(&sbi->sit_rwsem);
	xa_init(&sbi->nit_xa);
	INIT_LIST_HEAD(&sbi->prefree_nids);
	mutex_init(&sbi->gc_mutex);
	init_waitqueue_head(&sbi->gc_wait);
	spin_lock_init(&sbi->free_seg_lock);
	spin_lock_init(&sbi->discard_lock);
	INIT_LIST_HEAD(&sbi->discard_list);
	spin_lock_init(&sbi->orphan_lock);
	INIT_LIST_HEAD(&sbi->orphan_list);
	spin_lock_init(&sbi->dirty_inode_lock);
	INIT_LIST_HEAD(&sbi->dirty_inodes);

	for (i = 0; i < KFS_MAX_CURSEGS; i++) {
		sbi->cursegs[i].type = i;
		mutex_init(&sbi->cursegs[i].alloc_mutex);
	}

	set_bit(KFS_SBI_MOUNTING, &sbi->sb_flags);

	sbi->raw_sb = kzalloc(sizeof(*sbi->raw_sb), GFP_KERNEL);
	sbi->ckpt = kzalloc(sizeof(*sbi->ckpt), GFP_KERNEL);
	if (!sbi->raw_sb || !sbi->ckpt) {
		err = -ENOMEM;
		goto out_free_sbi;
	}

	if (!sb_set_blocksize(sb, KFS_BLOCK_SIZE)) {
		errorfc(fc, "unsupported block size %u", KFS_BLOCK_SIZE);
		err = -EINVAL;
		goto out_free_sbi;
	}

	sb->s_magic = KFS_MAGIC_SB;
	sb->s_op = &kfs_sops;
	sb->s_xattr = kfs_xattr_handlers;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_time_gran = 1;
	sb->s_time_min = S64_MIN;
	sb->s_time_max = S64_MAX;

	if (sbi->opts.meta_dev_path) {
		sbi->meta_bdev_file = kfs_bdev_file_open(
				sbi->opts.meta_dev_path,
				sb_open_mode(sb->s_flags), sb);
		if (IS_ERR(sbi->meta_bdev_file)) {
			err = PTR_ERR(sbi->meta_bdev_file);
			sbi->meta_bdev_file = NULL;
			errorfc(fc, "failed to open companion meta_dev %s (%d)",
				sbi->opts.meta_dev_path, err);
			goto out_free_sbi;
		}
		sbi->meta_bdev = file_bdev(sbi->meta_bdev_file);
	}

	err = kfs_read_and_heal_sb(sbi);
	if (err) {
		errorfc(fc, "failed to validate KestrelFS superblock (%d)", err);
		goto out_meta_bdev;
	}

	kfs_unpack_sb(sbi);

	if (!kfs_max_nid_fits_index_bits(sbi->max_nid, BITS_PER_LONG) ||
	    !kfs_max_nid_fits_index_bits(sbi->max_nid,
					 (unsigned int)(sizeof(pgoff_t) * 8))) {
		errorfc(fc, "max_nid %llu exceeds %u-bit NID index width",
			sbi->max_nid, BITS_PER_LONG);
		err = -EOVERFLOW;
		goto out_meta_bdev;
	}

	lockdep_register_key(&sbi->meta_i_lock_key);
	lockdep_register_key(&sbi->node_i_lock_key);
	lockdep_keys_reg = true;

	sbi->meta_inode = kfs_alloc_internal_inode(sbi, KFS_META_INO,
						   &sbi->meta_i_lock_key,
						   &kfs_meta_rwsem_key,
						   &kfs_meta_xa_key);
	if (IS_ERR(sbi->meta_inode)) {
		err = PTR_ERR(sbi->meta_inode);
		sbi->meta_inode = NULL;
		goto out_lockdep;
	}

	sbi->node_inode = kfs_alloc_internal_inode(sbi, KFS_NODE_INO,
						   &sbi->node_i_lock_key,
						   &kfs_node_rwsem_key,
						   &kfs_node_xa_key);
	if (IS_ERR(sbi->node_inode)) {
		err = PTR_ERR(sbi->node_inode);
		sbi->node_inode = NULL;
		goto out_meta_inode;
	}

	err = kfs_load_checkpoint(sbi);
	if (err) {
		errorfc(fc, "failed to load KestrelFS checkpoint (%d)", err);
		goto out_node_inode;
	}

	err = kfs_seg_mgr_init(sbi);
	if (err) {
		errorfc(fc, "failed to initialize segment manager (%d)", err);
		goto out_node_inode;
	}
	seg_mgr_inited = true;

	if (!sb_rdonly(sb)) {
		err = kfs_run_mount_recovery(sbi);
		if (err) {
			errorfc(fc, "mount recovery failed (%d)", err);
			goto out_seg_mgr;
		}
	}

	clear_bit(KFS_SBI_MOUNTING, &sbi->sb_flags);

	root_inode = kfs_iget(sb, sbi->root_ino);
	if (IS_ERR(root_inode)) {
		err = PTR_ERR(root_inode);
		errorfc(fc, "failed to read root inode %llu (%d)",
			sbi->root_ino, err);
		goto out_seg_mgr;
	}

	if (!S_ISDIR(root_inode->i_mode)) {
		iput(root_inode);
		errorfc(fc, "root inode %llu is not a directory", sbi->root_ino);
		err = -EINVAL;
		goto out_seg_mgr;
	}

	sb->s_root = d_make_root(root_inode);
	if (!sb->s_root) {
		err = -ENOMEM;
		goto out_seg_mgr;
	}

	err = kfs_sysfs_register(sbi);
	if (err) {
		errorfc(fc, "failed to register sysfs entries (%d)", err);
		goto out_root;
	}

	if (!sb_rdonly(sb)) {
		err = kfs_gc_start(sbi);
		if (err) {
			errorfc(fc, "failed to start GC worker (%d)", err);
			goto out_sysfs;
		}
	}

	pr_info("kestrel (%s): mounted %s (cp_ver=%llu, heads=%u, data_csum=%d)\n",
		sb->s_id, sb_rdonly(sb) ? "ro" : "rw", sbi->cp_ver,
		sbi->active_heads,
		test_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags) ? 1 : 0);
	return 0;

out_sysfs:
	kfs_sysfs_unregister(sbi);
out_root:
	dput(sb->s_root);
	sb->s_root = NULL;
out_seg_mgr:
	if (seg_mgr_inited)
		kfs_seg_mgr_destroy(sbi);
out_node_inode:
	iput(sbi->node_inode);
	sbi->node_inode = NULL;
out_meta_inode:
	iput(sbi->meta_inode);
	sbi->meta_inode = NULL;
out_lockdep:
	if (lockdep_keys_reg) {
		lockdep_unregister_key(&sbi->node_i_lock_key);
		lockdep_unregister_key(&sbi->meta_i_lock_key);
	}
out_meta_bdev:
	if (sbi->meta_bdev_file) {
		kfs_bdev_file_release(sbi->meta_bdev_file, sb);
		sbi->meta_bdev_file = NULL;
		sbi->meta_bdev = NULL;
	}
out_free_sbi:
	sb->s_fs_info = NULL;
	kfs_free_sbi(sbi);
	return err;
}

static int kfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct kfs_mount_opts *opts = fc->fs_private;
	struct fs_parse_result result;
	int opt;

	opt = fs_parse(fc, kfs_fs_parameters, param, &result);
	if (opt < 0)
		return opt;

	switch (opt) {
	case Opt_errors:
		opts->error_behavior = result.uint_32;
		opts->has_error_behavior = true;
		break;
	case Opt_data_csum:
		opts->data_csum = !result.negated;
		opts->has_data_csum = true;
		break;
	case Opt_discard:
		opts->nodiscard = result.negated;
		break;
	case Opt_bg_gc:
		opts->bg_gc = !result.negated;
		break;
	case Opt_active_heads:
		if (result.uint_32 != 2 && result.uint_32 != 4 &&
		    result.uint_32 != 6)
			return invalfc(fc, "active_heads must be 2, 4, or 6");
		opts->active_heads = result.uint_32;
		opts->has_active_heads = true;
		break;
	case Opt_meta_dev:
		kfree(opts->meta_dev_path);
		opts->meta_dev_path = kstrdup(param->string, GFP_KERNEL);
		if (!opts->meta_dev_path)
			return -ENOMEM;
		break;
	default:
		return -EINVAL;
	}

	return 0;
}

static int kfs_get_tree(struct fs_context *fc)
{
	return get_tree_bdev(fc, kfs_fill_super);
}

static int kfs_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;
	struct kfs_sb_info *sbi = KFS_SB(sb);
	struct kfs_mount_opts *opts = fc->fs_private;
	bool was_ro = sb_rdonly(sb);
	bool want_ro = (fc->sb_flags & SB_RDONLY) != 0;
	int err;

	if (kfs_is_shutdown(sbi))
		return -EIO;

	if (opts->has_active_heads && opts->active_heads != sbi->active_heads)
		return invalfc(fc, "cannot change active_heads on remount");
	if (opts->meta_dev_path &&
	    (!sbi->opts.meta_dev_path ||
	     strcmp(opts->meta_dev_path, sbi->opts.meta_dev_path) != 0))
		return invalfc(fc, "cannot change meta_dev on remount");

	sync_filesystem(sb);

	if (!was_ro && want_ro) {
		kfs_gc_stop(sbi);
		err = kfs_write_checkpoint(sbi, true);
		if (err)
			return err;
	} else if (was_ro && !want_ro) {
		if (sbi->feature_ro_compat & ~KFS_FEAT_RO_COMPAT_SUPP)
			return -EROFS;
		if (test_bit(KFS_SBI_ERROR, &sbi->sb_flags))
			return -EROFS;

		/*
		 * Clear SB_RDONLY before recovery and kfs_gc_start() so they
		 * see a writable superblock; restore SB_RDONLY on any error.
		 */
		sb->s_flags &= ~SB_RDONLY;
		err = kfs_run_mount_recovery(sbi);
		if (err) {
			sb->s_flags |= SB_RDONLY;
			return err;
		}
	}

	if (opts->has_error_behavior)
		sbi->error_behavior = opts->error_behavior;
	if (opts->has_data_csum) {
		if (opts->data_csum)
			set_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags);
		else
			clear_bit(KFS_SBI_DATA_CSUM, &sbi->sb_flags);
	}
	if (opts->nodiscard)
		set_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags);
	else
		clear_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags);

	if (opts->bg_gc)
		set_bit(KFS_SBI_BG_GC, &sbi->sb_flags);
	else
		clear_bit(KFS_SBI_BG_GC, &sbi->sb_flags);

	if (!want_ro) {
		if (opts->bg_gc && !sbi->gc_thread) {
			err = kfs_gc_start(sbi);
			if (err) {
				if (was_ro)
					sb->s_flags |= SB_RDONLY;
				return err;
			}
		} else if (!opts->bg_gc && sbi->gc_thread) {
			kfs_gc_stop(sbi);
		}
	}

	return 0;
}

static void kfs_free_fc(struct fs_context *fc)
{
	struct kfs_mount_opts *opts = fc->fs_private;

	if (opts) {
		kfree(opts->meta_dev_path);
		kfree(opts);
	}
}

static const struct fs_context_operations kfs_context_ops = {
	.parse_param	= kfs_parse_param,
	.get_tree	= kfs_get_tree,
	.reconfigure	= kfs_reconfigure,
	.free		= kfs_free_fc,
};

static int kfs_init_fs_context(struct fs_context *fc)
{
	struct kfs_mount_opts *opts;

	opts = kzalloc(sizeof(*opts), GFP_KERNEL);
	if (!opts)
		return -ENOMEM;

	if (fc->purpose == FS_CONTEXT_FOR_RECONFIGURE && fc->root) {
		struct kfs_sb_info *sbi = KFS_SB(fc->root->d_sb);

		opts->nodiscard = test_bit(KFS_SBI_NO_DISCARD, &sbi->sb_flags);
		opts->bg_gc = test_bit(KFS_SBI_BG_GC, &sbi->sb_flags);
	} else {
		opts->bg_gc = true;
	}
	fc->fs_private = opts;
	fc->ops = &kfs_context_ops;
	return 0;
}

static struct file_system_type kfs_fs_type = {
	.owner			= THIS_MODULE,
	.name			= KFS_MODULE_NAME,
	.init_fs_context	= kfs_init_fs_context,
	.parameters		= kfs_fs_parameters,
	.kill_sb		= kill_block_super,
	.fs_flags		= FS_REQUIRES_DEV,
};
MODULE_ALIAS_FS(KFS_MODULE_NAME);

static int __init kfs_init(void)
{
	int err;

	err = kfs_inode_cache_init();
	if (err)
		return err;

	kfs_kset = kset_create_and_add(KFS_MODULE_NAME, NULL, fs_kobj);
	if (!kfs_kset) {
		err = -ENOMEM;
		goto out_cache;
	}

	err = register_filesystem(&kfs_fs_type);
	if (err)
		goto out_kset;

	return 0;

out_kset:
	kset_unregister(kfs_kset);
	kfs_kset = NULL;
out_cache:
	kfs_inode_cache_destroy();
	return err;
}

static void __exit kfs_exit(void)
{
	unregister_filesystem(&kfs_fs_type);
	kset_unregister(kfs_kset);
	kfs_kset = NULL;
	kfs_inode_cache_destroy();
}

module_init(kfs_init);
module_exit(kfs_exit);

MODULE_LICENSE("Dual BSD/GPL");
MODULE_AUTHOR("buhflipexplode <buhflipexplode@proton.me>");
MODULE_DESCRIPTION("KestrelFS flash-friendly log-structured filesystem");
MODULE_VERSION("1.0.2");
