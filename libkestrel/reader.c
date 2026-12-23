/* SPDX-License-Identifier: 0BSD */
/*
 * Portable read-only KestrelFS volume, extent B+tree, MLHT directory,
 * data-CRC32C, and extended-attribute reader.
 */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "kestrel.h"

static size_t align4(size_t n)
{
	return (n + 3U) & ~(size_t)3U;
}

const char *kfs_blk_type_name(uint16_t blk_type)
{
	switch (blk_type) {
	case KFS_BLK_CP_HDR:    return "CP_HDR";
	case KFS_BLK_CP_FTR:    return "CP_FTR";
	case KFS_BLK_CP_SSA:    return "CP_SSA";
	case KFS_BLK_CP_BITMAP: return "CP_BITMAP";
	case KFS_BLK_CP_ORPHAN: return "CP_ORPHAN";
	case KFS_BLK_SIT:       return "SIT";
	case KFS_BLK_NIT:       return "NIT";
	case KFS_BLK_INODE:     return "INODE";
	case KFS_BLK_EXT_NODE:  return "EXT_NODE";
	case KFS_BLK_CSUM:      return "CSUM";
	case KFS_BLK_DIR:       return "DIR";
	case KFS_BLK_XATTR:     return "XATTR";
	case KFS_BLK_TX_DENTRY: return "TX_DENTRY";
	default:                return "UNKNOWN";
	}
}

const char *kfs_seg_state_name(uint8_t state)
{
	switch (state) {
	case KFS_SEG_FREE:    return "FREE";
	case KFS_SEG_ACTIVE:  return "ACTIVE";
	case KFS_SEG_SEALED:  return "SEALED";
	case KFS_SEG_PREFREE: return "PREFREE";
	default:              return "INVALID";
	}
}

const char *kfs_curseg_name(uint8_t type)
{
	switch (type) {
	case CURSEG_HOT_DATA:  return "HOT_DATA";
	case CURSEG_WARM_DATA: return "WARM_DATA";
	case CURSEG_COLD_DATA: return "COLD_DATA";
	case CURSEG_HOT_NODE:  return "HOT_NODE";
	case CURSEG_WARM_NODE: return "WARM_NODE";
	case CURSEG_COLD_NODE: return "COLD_NODE";
	default:               return "UNKNOWN";
	}
}

const char *kfs_file_type_name(uint8_t ftype)
{
	switch (ftype) {
	case KFS_FT_REG_FILE: return "REG";
	case KFS_FT_DIR:      return "DIR";
	case KFS_FT_CHRDEV:   return "CHR";
	case KFS_FT_BLKDEV:   return "BLK";
	case KFS_FT_FIFO:     return "FIFO";
	case KFS_FT_SOCK:     return "SOCK";
	case KFS_FT_SYMLINK:  return "LNK";
	default:              return "UNK";
	}
}

const char *kfs_xattr_prefix(uint8_t name_index)
{
	switch (name_index) {
	case KFS_XATTR_IDX_USER:              return "user.";
	case KFS_XATTR_IDX_POSIX_ACL_ACCESS:  return "system.posix_acl_access";
	case KFS_XATTR_IDX_POSIX_ACL_DEFAULT: return "system.posix_acl_default";
	case KFS_XATTR_IDX_TRUSTED:           return "trusted.";
	case KFS_XATTR_IDX_SECURITY:          return "security.";
	default:                              return NULL;
	}
}

int kfs_vol_read_cp_pack(const struct kfs_dev *dev,
			 const struct kfs_super_block *sb,
			 int pack_idx,
			 struct kfs_checkpoint *cp_out,
			 struct kfs_cp_ftr *ftr_out,
			 struct kfs_ssa_entry *ssa_out,
			 uint8_t **sit_bm_out,
			 uint8_t **nit_bm_out,
			 uint64_t **orphans_out,
			 uint32_t *orphan_cnt_out)
{
	uint64_t csum_seed = kfs_le64_to_cpu(sb->csum_seed);
	uint64_t pack_base = kfs_cp_pack_blkaddr(sb, pack_idx);
	uint64_t max_pack_blks =
		(uint64_t)(kfs_le32_to_cpu(sb->segment_count_cp) / 2U) *
		KFS_BLOCKS_PER_SEG;
	uint32_t active_heads = kfs_le32_to_cpu(sb->active_heads);
	struct kfs_checkpoint cp;
	struct kfs_cp_ftr ftr;
	struct kfs_xxh64_state pack_st;
	uint64_t cp_ver;
	uint32_t pack_blocks, active_ssa_blocks, sit_bytes, nit_bytes;
	uint32_t orphan_blocks, bitmap_blocks;
	uint8_t *sit_bm = NULL;
	uint8_t *nit_bm = NULL;
	uint64_t *orphans = NULL;
	uint32_t orphan_total = 0;
	uint64_t cur_blk;
	int ret;

	if (active_heads == 0 || active_heads > KFS_MAX_CURSEGS)
		return -EUCLEAN;

	ret = kfs_dev_read_blk(dev, true, pack_base, &cp);
	if (ret < 0)
		return ret;
	if (!kfs_meta_verify(csum_seed, &cp, KFS_BLK_CP_HDR, pack_base))
		return -EUCLEAN;

	cp_ver = kfs_le64_to_cpu(cp.hdr.cp_ver);
	pack_blocks = kfs_le32_to_cpu(cp.pack_blocks);
	active_ssa_blocks = kfs_le32_to_cpu(cp.active_ssa_blocks);
	sit_bytes = kfs_le32_to_cpu(cp.sit_ver_bitmap_bytes);
	nit_bytes = kfs_le32_to_cpu(cp.nit_ver_bitmap_bytes);
	orphan_blocks = kfs_le32_to_cpu(cp.orphan_blocks);

	if (active_ssa_blocks != active_heads * KFS_SSA_BLOCKS_PER_SEG)
		return -EUCLEAN;
	if (pack_blocks < 2U + active_ssa_blocks + orphan_blocks ||
	    pack_blocks > max_pack_blks)
		return -EUCLEAN;

	bitmap_blocks = pack_blocks - 2U - active_ssa_blocks - orphan_blocks;

	{
		uint64_t seg_main = kfs_le64_to_cpu(sb->segment_count_main);
		uint64_t max_nid = kfs_le64_to_cpu(sb->max_nid);
		uint64_t sit_need_blks, nit_need_blks;
		uint32_t min_sit_bytes, min_nit_bytes;
		uint32_t max_sit_bytes, max_nit_bytes;

		if (seg_main > UINT64_MAX - (KFS_SIT_ENTRIES_PER_BLOCK - 1ULL) ||
		    max_nid > UINT64_MAX - (KFS_NIT_ENTRIES_PER_BLOCK - 1ULL))
			return -EUCLEAN;

		sit_need_blks = kfs_div_round_up(seg_main, KFS_SIT_ENTRIES_PER_BLOCK);
		nit_need_blks = kfs_div_round_up(max_nid, KFS_NIT_ENTRIES_PER_BLOCK);
		if (sit_need_blks > UINT32_MAX || nit_need_blks > UINT32_MAX)
			return -EUCLEAN;

		min_sit_bytes = (uint32_t)kfs_div_round_up(sit_need_blks, 8U);
		min_nit_bytes = (uint32_t)kfs_div_round_up(nit_need_blks, 8U);
		max_sit_bytes = (uint32_t)kfs_div_round_up(
			kfs_sit_blocks_per_slot(sb), 8U);
		max_nit_bytes = (uint32_t)kfs_div_round_up(
			kfs_nit_blocks_per_slot(sb), 8U);

		if (sit_bytes < min_sit_bytes || sit_bytes > max_sit_bytes ||
		    nit_bytes < min_nit_bytes || nit_bytes > max_nit_bytes)
			return -EUCLEAN;
		if (bitmap_blocks == 0 &&
		    (uint64_t)sit_bytes + (uint64_t)nit_bytes >
		    KFS_CP_INLINE_BITMAP_BYTES)
			return -EUCLEAN;
	}

	sit_bm = calloc(1, sit_bytes ? sit_bytes : 1U);
	nit_bm = calloc(1, nit_bytes ? nit_bytes : 1U);
	if (!sit_bm || !nit_bm) {
		ret = -ENOMEM;
		goto err;
	}

	kfs_pack_csum_init(&pack_st, csum_seed);
	kfs_pack_csum_update(&pack_st, &cp);
	cur_blk = pack_base + 1ULL;

	/* 1. Active curseg SSA blocks (raw 4 KiB arrays covered by pack_csum). */
	for (uint32_t i = 0; i < active_ssa_blocks; i++, cur_blk++) {
		struct kfs_ssa_block sblk;

		ret = kfs_dev_read_blk(dev, true, cur_blk, &sblk);
		if (ret < 0)
			goto err;
		kfs_pack_csum_update(&pack_st, &sblk);
		if (ssa_out) {
			memcpy(ssa_out + (size_t)i * KFS_SSA_ENTRIES_PER_BLOCK,
			       sblk.entries, sizeof(sblk.entries));
		}
	}

	/* 2. Version bitmaps: inline for <= 2 TiB volumes, overflow blocks beyond. */
	if (bitmap_blocks == 0) {
		if ((uint64_t)sit_bytes + (uint64_t)nit_bytes >
		    KFS_CP_INLINE_BITMAP_BYTES) {
			ret = -EUCLEAN;
			goto err;
		}
		if (sit_bytes > 0)
			memcpy(sit_bm, cp.inline_bitmaps, sit_bytes);
		if (nit_bytes > 0)
			memcpy(nit_bm, cp.inline_bitmaps + sit_bytes, nit_bytes);
	} else {
		for (uint32_t i = 0; i < bitmap_blocks; i++, cur_blk++) {
			struct kfs_cp_bitmap bblk;
			uint32_t btype, boff, vbytes;

			ret = kfs_dev_read_blk(dev, true, cur_blk, &bblk);
			if (ret < 0)
				goto err;
			if (!kfs_meta_verify(csum_seed, &bblk,
					     KFS_BLK_CP_BITMAP, cur_blk) ||
			    kfs_le64_to_cpu(bblk.hdr.cp_ver) != cp_ver) {
				ret = -EUCLEAN;
				goto err;
			}
			kfs_pack_csum_update(&pack_st, &bblk);

			btype = kfs_le32_to_cpu(bblk.bitmap_type);
			boff = kfs_le32_to_cpu(bblk.byte_offset);
			vbytes = kfs_le32_to_cpu(bblk.valid_bytes);
			if (vbytes > KFS_CP_BITMAP_DATA_BYTES) {
				ret = -EUCLEAN;
				goto err;
			}
			if (btype == KFS_CP_BITMAP_SIT) {
				if ((uint64_t)boff + vbytes > sit_bytes) {
					ret = -EUCLEAN;
					goto err;
				}
				memcpy(sit_bm + boff, bblk.data, vbytes);
			} else if (btype == KFS_CP_BITMAP_NIT) {
				if ((uint64_t)boff + vbytes > nit_bytes) {
					ret = -EUCLEAN;
					goto err;
				}
				memcpy(nit_bm + boff, bblk.data, vbytes);
			} else {
				ret = -EUCLEAN;
				goto err;
			}
		}
	}

	/* 3. Orphan inode blocks. */
	if (orphan_blocks > 0) {
		size_t cap = (size_t)orphan_blocks * KFS_ORPHANS_PER_BLOCK;
		orphans = calloc(cap, sizeof(uint64_t));
		if (!orphans) {
			ret = -ENOMEM;
			goto err;
		}
		for (uint32_t i = 0; i < orphan_blocks; i++, cur_blk++) {
			struct kfs_cp_orphan oblk;
			uint32_t ecnt;

			ret = kfs_dev_read_blk(dev, true, cur_blk, &oblk);
			if (ret < 0)
				goto err;
			if (!kfs_meta_verify(csum_seed, &oblk,
					     KFS_BLK_CP_ORPHAN, cur_blk) ||
			    kfs_le64_to_cpu(oblk.hdr.cp_ver) != cp_ver) {
				ret = -EUCLEAN;
				goto err;
			}
			kfs_pack_csum_update(&pack_st, &oblk);

			ecnt = kfs_le32_to_cpu(oblk.entry_count);
			if (ecnt > KFS_ORPHANS_PER_BLOCK) {
				ret = -EUCLEAN;
				goto err;
			}
			for (uint32_t j = 0; j < ecnt; j++)
				orphans[orphan_total++] =
					kfs_le64_to_cpu(oblk.inos[j]);
		}
	}

	/* 4. Checkpoint footer and cumulative pack_csum verification. */
	ret = kfs_dev_read_blk(dev, true, cur_blk, &ftr);
	if (ret < 0)
		goto err;
	if (!kfs_meta_verify(csum_seed, &ftr, KFS_BLK_CP_FTR, cur_blk)) {
		ret = -EUCLEAN;
		goto err;
	}
	if (kfs_le64_to_cpu(ftr.cp_ver) != cp_ver ||
	    kfs_le64_to_cpu(ftr.hdr.cp_ver) != cp_ver ||
	    kfs_le32_to_cpu(ftr.pack_blocks) != pack_blocks ||
	    kfs_le32_to_cpu(ftr.ckpt_flags) != kfs_le32_to_cpu(cp.ckpt_flags) ||
	    kfs_le32_to_cpu(ftr.bitmap_blocks) != bitmap_blocks ||
	    kfs_le32_to_cpu(ftr.orphan_blocks) != orphan_blocks ||
	    kfs_le64_to_cpu(ftr.pack_csum) != kfs_pack_csum_final(&pack_st)) {
		ret = -EUCLEAN;
		goto err;
	}

	if (cp_out)
		*cp_out = cp;
	if (ftr_out)
		*ftr_out = ftr;
	if (sit_bm_out)
		*sit_bm_out = sit_bm;
	else
		free(sit_bm);
	if (nit_bm_out)
		*nit_bm_out = nit_bm;
	else
		free(nit_bm);
	if (orphans_out)
		*orphans_out = orphans;
	else
		free(orphans);
	if (orphan_cnt_out)
		*orphan_cnt_out = orphan_total;
	return 0;

err:
	free(sit_bm);
	free(nit_bm);
	free(orphans);
	return ret;
}

int kfs_vol_open_dev(struct kfs_vol *vol, const struct kfs_dev *dev)
{
	struct kfs_checkpoint cp[2];
	struct kfs_cp_ftr ftr[2];
	struct kfs_ssa_entry *ssa[2] = { NULL, NULL };
	uint8_t *sit_bm[2] = { NULL, NULL };
	uint8_t *nit_bm[2] = { NULL, NULL };
	uint64_t *orph[2] = { NULL, NULL };
	uint32_t orph_cnt[2] = { 0, 0 };
	bool valid[2] = { false, false };
	uint32_t active_heads;
	int chosen = -1;
	int ret;

	memset(vol, 0, sizeof(*vol));
	vol->dev = *dev;
	vol->owns_dev = false;

	ret = kfs_sb_read_best(&vol->dev, &vol->sb, &vol->sb_slot);
	if (ret < 0)
		return ret;

	vol->csum_seed = kfs_le64_to_cpu(vol->sb.csum_seed);
	vol->hash_seed[0] = kfs_le64_to_cpu(vol->sb.hash_seed[0]);
	vol->hash_seed[1] = kfs_le64_to_cpu(vol->sb.hash_seed[1]);

	active_heads = kfs_le32_to_cpu(vol->sb.active_heads);
	if (active_heads == 0 || active_heads > KFS_MAX_CURSEGS)
		return -EUCLEAN;

	for (int p = 0; p < 2; p++) {
		ssa[p] = calloc((size_t)active_heads * KFS_SSA_ENTRIES_PER_SEG,
				sizeof(struct kfs_ssa_entry));
		if (!ssa[p]) {
			ret = -ENOMEM;
			goto err;
		}
		if (kfs_vol_read_cp_pack(&vol->dev, &vol->sb, p,
					 &cp[p], &ftr[p], ssa[p],
					 &sit_bm[p], &nit_bm[p],
					 &orph[p], &orph_cnt[p]) == 0) {
			valid[p] = true;
		}
	}

	if (valid[0] && valid[1]) {
		chosen = (kfs_le64_to_cpu(cp[1].hdr.cp_ver) >
			  kfs_le64_to_cpu(cp[0].hdr.cp_ver)) ? 1 : 0;
	} else if (valid[0]) {
		chosen = 0;
	} else if (valid[1]) {
		chosen = 1;
	} else {
		ret = -EUCLEAN;
		goto err;
	}

	int other = chosen ^ 1;
	free(ssa[other]);
	free(sit_bm[other]);
	free(nit_bm[other]);
	free(orph[other]);

	vol->active_cp_pack = chosen;
	vol->cp = cp[chosen];
	vol->cp_ftr = ftr[chosen];
	vol->sit_ver_bitmap = sit_bm[chosen];
	vol->nit_ver_bitmap = nit_bm[chosen];
	vol->sit_ver_bitmap_bytes = kfs_le32_to_cpu(vol->cp.sit_ver_bitmap_bytes);
	vol->nit_ver_bitmap_bytes = kfs_le32_to_cpu(vol->cp.nit_ver_bitmap_bytes);
	vol->orphans = orph[chosen];
	vol->orphan_count = orph_cnt[chosen];

	size_t ssa_idx = 0;
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(active_heads, h))
			continue;
		vol->active_ssa[h] = malloc(KFS_SSA_ENTRIES_PER_SEG *
					    sizeof(struct kfs_ssa_entry));
		if (!vol->active_ssa[h]) {
			free(ssa[chosen]);
			kfs_vol_close(vol);
			return -ENOMEM;
		}
		memcpy(vol->active_ssa[h],
		       ssa[chosen] + ssa_idx * KFS_SSA_ENTRIES_PER_SEG,
		       KFS_SSA_ENTRIES_PER_SEG * sizeof(struct kfs_ssa_entry));
		ssa_idx++;
	}
	free(ssa[chosen]);
	return 0;

err:
	for (int p = 0; p < 2; p++) {
		free(ssa[p]);
		free(sit_bm[p]);
		free(nit_bm[p]);
		free(orph[p]);
	}
	return ret;
}

int kfs_vol_open(struct kfs_vol *vol, const char *data_path,
		 const char *meta_path)
{
	struct kfs_dev dev;
	int ret;

	ret = kfs_dev_open(&dev, data_path, meta_path, true);
	if (ret < 0)
		return ret;
	ret = kfs_vol_open_dev(vol, &dev);
	if (ret < 0) {
		kfs_dev_close(&dev);
		return ret;
	}
	vol->owns_dev = true;
	return 0;
}

void kfs_vol_close(struct kfs_vol *vol)
{
	if (!vol)
		return;
	free(vol->sit_ver_bitmap);
	free(vol->nit_ver_bitmap);
	free(vol->orphans);
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++)
		free(vol->active_ssa[h]);
	if (vol->owns_dev)
		kfs_dev_close(&vol->dev);
	memset(vol, 0, sizeof(*vol));
}

int kfs_vol_read_nit(const struct kfs_vol *vol, uint64_t nid,
		     struct kfs_nit_entry *out)
{
	struct kfs_nit_block nblk;
	uint64_t max_nid = kfs_le64_to_cpu(vol->sb.max_nid);
	uint32_t blk_idx, ent_idx;
	int slot = 0;
	uint64_t blkaddr;
	int ret;

	if (nid >= max_nid)
		return -EINVAL;

	blk_idx = (uint32_t)(nid / KFS_NIT_ENTRIES_PER_BLOCK);
	ent_idx = (uint32_t)(nid % KFS_NIT_ENTRIES_PER_BLOCK);
	if (blk_idx >= kfs_nit_blocks_per_slot(&vol->sb))
		return -EINVAL;

	if (vol->nit_ver_bitmap &&
	    blk_idx < vol->nit_ver_bitmap_bytes * 8U &&
	    kfs_bit_test(vol->nit_ver_bitmap, blk_idx))
		slot = 1;

	blkaddr = kfs_nit_blkaddr(&vol->sb, blk_idx, slot);
	ret = kfs_dev_read_blk(&vol->dev, true, blkaddr, &nblk);
	if (ret < 0)
		return ret;
	if (!kfs_meta_verify(vol->csum_seed, &nblk, KFS_BLK_NIT, blkaddr))
		return -EUCLEAN;

	*out = nblk.entries[ent_idx];
	return 0;
}

int kfs_vol_read_sit(const struct kfs_vol *vol, uint64_t segno,
		     struct kfs_sit_entry *out)
{
	struct kfs_sit_block sblk;
	uint64_t main_segs = kfs_le64_to_cpu(vol->sb.segment_count_main);
	uint32_t blk_idx, ent_idx;
	int slot = 0;
	uint64_t blkaddr;
	int ret;

	if (segno >= main_segs)
		return -EINVAL;

	blk_idx = (uint32_t)(segno / KFS_SIT_ENTRIES_PER_BLOCK);
	ent_idx = (uint32_t)(segno % KFS_SIT_ENTRIES_PER_BLOCK);
	if (blk_idx >= kfs_sit_blocks_per_slot(&vol->sb))
		return -EINVAL;

	if (vol->sit_ver_bitmap &&
	    blk_idx < vol->sit_ver_bitmap_bytes * 8U &&
	    kfs_bit_test(vol->sit_ver_bitmap, blk_idx))
		slot = 1;

	blkaddr = kfs_sit_blkaddr(&vol->sb, blk_idx, slot);
	ret = kfs_dev_read_blk(&vol->dev, true, blkaddr, &sblk);
	if (ret < 0)
		return ret;
	if (!kfs_meta_verify(vol->csum_seed, &sblk, KFS_BLK_SIT, blkaddr))
		return -EUCLEAN;

	*out = sblk.entries[ent_idx];
	return 0;
}

int kfs_vol_read_ssa(const struct kfs_vol *vol, uint64_t segno,
		     struct kfs_ssa_entry entries[KFS_SSA_ENTRIES_PER_SEG],
		     bool *from_cp_out)
{
	struct kfs_sit_entry sit;
	uint32_t active_heads = kfs_le32_to_cpu(vol->sb.active_heads);
	uint64_t ssa_blk;
	int ret;

	ret = kfs_vol_read_sit(vol, segno, &sit);
	if (ret < 0)
		return ret;

	if (sit.state == KFS_SEG_ACTIVE) {
		for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
			if (!kfs_curseg_is_active(active_heads, h))
				continue;
			if (kfs_le64_to_cpu(vol->cp.curseg[h].segno) == segno &&
			    vol->active_ssa[h]) {
				memcpy(entries, vol->active_ssa[h],
				       KFS_SSA_ENTRIES_PER_SEG * sizeof(*entries));
				if (from_cp_out)
					*from_cp_out = true;
				return 0;
			}
		}
		return -ENOENT;
	}

	if (from_cp_out)
		*from_cp_out = false;

	ssa_blk = kfs_le64_to_cpu(vol->sb.ssa_blkaddr) +
		  segno * KFS_SSA_BLOCKS_PER_SEG;
	for (uint32_t i = 0; i < KFS_SSA_BLOCKS_PER_SEG; i++) {
		ret = kfs_dev_read_blk(&vol->dev, true, ssa_blk + i,
				       entries + (size_t)i * KFS_SSA_ENTRIES_PER_BLOCK);
		if (ret < 0)
			return ret;
	}

	if (sit.state == KFS_SEG_SEALED) {
		uint64_t expect = kfs_le64_to_cpu(sit.ssa_csum);
		uint64_t actual = kfs_ssa_pair_csum(vol->csum_seed, entries);
		if (expect != actual)
			return -EUCLEAN;
	}
	return 0;
}

static int read_node_by_nid_gen(const struct kfs_vol *vol, uint64_t nid_gen,
				uint16_t expected_type, uint64_t expected_ino,
				void *blk_out)
{
	uint64_t nid = kfs_nid_gen_nid(nid_gen);
	uint16_t gen = kfs_nid_gen_gen(nid_gen);
	struct kfs_nit_entry nit;
	uint64_t blkaddr;
	int ret;

	if (nid == KFS_INVALID_NID)
		return -ENOENT;

	ret = kfs_vol_read_nit(vol, nid, &nit);
	if (ret < 0)
		return ret;

	blkaddr = kfs_le64_to_cpu(nit.blk_addr);
	if (blkaddr == KFS_NULL_BLKADDR ||
	    !kfs_is_valid_main_blk(&vol->sb, blkaddr))
		return -EUCLEAN;
	if ((kfs_le32_to_cpu(nit.gen) & KFS_NID_GEN_MASK) != gen)
		return -EUCLEAN;
	if (expected_ino != 0 && kfs_le64_to_cpu(nit.ino) != expected_ino)
		return -EUCLEAN;

	ret = kfs_dev_read_blk(&vol->dev, false, blkaddr, blk_out);
	if (ret < 0)
		return ret;
	if (!kfs_meta_verify(vol->csum_seed, blk_out, expected_type, blkaddr))
		return -EUCLEAN;
	return 0;
}

int kfs_vol_read_inode(const struct kfs_vol *vol, uint64_t ino,
		       struct kfs_inode *out)
{
	struct kfs_nit_entry nit;
	uint64_t blkaddr;
	int ret;

	if (ino < KFS_ROOT_INO)
		return -EINVAL;

	ret = kfs_vol_read_nit(vol, ino, &nit);
	if (ret < 0)
		return ret;

	blkaddr = kfs_le64_to_cpu(nit.blk_addr);
	if (kfs_le64_to_cpu(nit.ino) != ino || blkaddr == KFS_NULL_BLKADDR)
		return -ENOENT;
	if (!kfs_is_valid_main_blk(&vol->sb, blkaddr))
		return -EUCLEAN;

	ret = kfs_dev_read_blk(&vol->dev, false, blkaddr, out);
	if (ret < 0)
		return ret;
	if (!kfs_meta_verify(vol->csum_seed, out, KFS_BLK_INODE, blkaddr))
		return -EUCLEAN;
	if (kfs_le64_to_cpu(out->ino) != ino)
		return -EUCLEAN;
	return 0;
}

static bool search_extent_array(const struct kfs_extent *exts, uint16_t count,
				uint64_t logical_blk, struct kfs_extent *out)
{
	uint16_t lo = 0, hi = count;

	while (lo < hi) {
		uint16_t mid = (uint16_t)(lo + (hi - lo) / 2U);
		uint64_t start = kfs_le64_to_cpu(exts[mid].logical_blk);
		uint64_t len = kfs_le32_to_cpu(exts[mid].len);

		if (logical_blk < start) {
			hi = mid;
		} else if (logical_blk >= start + len) {
			lo = (uint16_t)(mid + 1U);
		} else {
			*out = exts[mid];
			return true;
		}
	}
	return false;
}

static int find_idx_child(const struct kfs_ext_idx *idxs, uint16_t count,
			  uint64_t logical_blk)
{
	if (count == 0 || logical_blk < kfs_le64_to_cpu(idxs[0].logical_blk))
		return -1;

	uint16_t lo = 0, hi = count;
	while (lo + 1U < hi) {
		uint16_t mid = (uint16_t)(lo + (hi - lo) / 2U);
		if (kfs_le64_to_cpu(idxs[mid].logical_blk) <= logical_blk)
			lo = mid;
		else
			hi = mid;
	}
	return (int)lo;
}

int kfs_vol_ext_lookup(const struct kfs_vol *vol,
		       const struct kfs_inode *inode,
		       uint64_t logical_blk,
		       struct kfs_extent *out,
		       bool *found)
{
	uint16_t depth = kfs_le16_to_cpu(inode->ext_depth);
	uint16_t count = kfs_le16_to_cpu(inode->ext_count);
	uint32_t front_cap = kfs_inline_front_cap(inode);
	uint64_t ino = kfs_le64_to_cpu(inode->ino);
	struct kfs_ext_node node;
	uint64_t child_ng;
	int idx, ret;

	*found = false;
	if (count == 0)
		return 0;

	if (depth == 0) {
		if ((size_t)count * sizeof(struct kfs_extent) > front_cap)
			return -EUCLEAN;
		*found = search_extent_array(
			(const struct kfs_extent *)inode->payload,
			count, logical_blk, out);
		return 0;
	}

	if (depth > KFS_EXT_MAX_DEPTH)
		return -EUCLEAN;
	if ((size_t)count * sizeof(struct kfs_ext_idx) > front_cap)
		return -EUCLEAN;

	idx = find_idx_child((const struct kfs_ext_idx *)inode->payload,
			     count, logical_blk);
	if (idx < 0)
		return 0;
	child_ng = kfs_le64_to_cpu(
		((const struct kfs_ext_idx *)inode->payload)[idx].child_nid_gen);

	for (uint16_t cur_level = (uint16_t)(depth - 1U); ; cur_level--) {
		uint16_t nlevel, nentries;

		ret = read_node_by_nid_gen(vol, child_ng, KFS_BLK_EXT_NODE,
					   ino, &node);
		if (ret < 0)
			return ret;

		nlevel = kfs_le16_to_cpu(node.nhdr.level);
		nentries = kfs_le16_to_cpu(node.nhdr.entries);
		if (nlevel != cur_level ||
		    kfs_le64_to_cpu(node.nhdr.owner_ino) != ino)
			return -EUCLEAN;

		if (cur_level == 0) {
			if (nentries > KFS_EXT_LEAF_MAX)
				return -EUCLEAN;
			*found = search_extent_array(node.body.leaf, nentries,
						     logical_blk, out);
			return 0;
		}

		if (nentries > KFS_EXT_IDX_MAX)
			return -EUCLEAN;
		idx = find_idx_child(node.body.idx, nentries, logical_blk);
		if (idx < 0)
			return 0;
		child_ng = kfs_le64_to_cpu(node.body.idx[idx].child_nid_gen);
	}
}

typedef int (*ext_walk_cb)(const struct kfs_extent *ext, void *ctx);

static int walk_ext_node(const struct kfs_vol *vol, uint64_t owner_ino,
			 uint64_t nid_gen, uint16_t expected_level,
			 ext_walk_cb cb, void *ctx)
{
	struct kfs_ext_node node;
	uint16_t nlevel, nentries;
	int ret;

	ret = read_node_by_nid_gen(vol, nid_gen, KFS_BLK_EXT_NODE,
				   owner_ino, &node);
	if (ret < 0)
		return ret;

	nlevel = kfs_le16_to_cpu(node.nhdr.level);
	nentries = kfs_le16_to_cpu(node.nhdr.entries);
	if (nlevel != expected_level ||
	    kfs_le64_to_cpu(node.nhdr.owner_ino) != owner_ino)
		return -EUCLEAN;

	if (expected_level == 0) {
		if (nentries > KFS_EXT_LEAF_MAX)
			return -EUCLEAN;
		for (uint16_t i = 0; i < nentries; i++) {
			ret = cb(&node.body.leaf[i], ctx);
			if (ret != 0)
				return ret;
		}
		return 0;
	}

	if (nentries > KFS_EXT_IDX_MAX)
		return -EUCLEAN;
	for (uint16_t i = 0; i < nentries; i++) {
		uint64_t cng = kfs_le64_to_cpu(node.body.idx[i].child_nid_gen);
		ret = walk_ext_node(vol, owner_ino, cng,
				    (uint16_t)(expected_level - 1U), cb, ctx);
		if (ret != 0)
			return ret;
	}
	return 0;
}

static int walk_inode_extents(const struct kfs_vol *vol,
			      const struct kfs_inode *inode,
			      ext_walk_cb cb, void *ctx)
{
	uint16_t depth = kfs_le16_to_cpu(inode->ext_depth);
	uint16_t count = kfs_le16_to_cpu(inode->ext_count);
	uint32_t front_cap = kfs_inline_front_cap(inode);
	uint64_t ino = kfs_le64_to_cpu(inode->ino);

	if (count == 0)
		return 0;

	if (depth == 0) {
		const struct kfs_extent *exts =
			(const struct kfs_extent *)inode->payload;
		if ((size_t)count * sizeof(*exts) > front_cap)
			return -EUCLEAN;
		for (uint16_t i = 0; i < count; i++) {
			int ret = cb(&exts[i], ctx);
			if (ret != 0)
				return ret;
		}
		return 0;
	}

	if (depth > KFS_EXT_MAX_DEPTH)
		return -EUCLEAN;
	if ((size_t)count * sizeof(struct kfs_ext_idx) > front_cap)
		return -EUCLEAN;

	const struct kfs_ext_idx *idxs =
		(const struct kfs_ext_idx *)inode->payload;
	for (uint16_t i = 0; i < count; i++) {
		int ret = walk_ext_node(vol, ino,
					kfs_le64_to_cpu(idxs[i].child_nid_gen),
					(uint16_t)(depth - 1U), cb, ctx);
		if (ret != 0)
			return ret;
	}
	return 0;
}

int kfs_vol_read_data_block(const struct kfs_vol *vol,
			    const struct kfs_inode *inode,
			    uint64_t logical_blk,
			    void *buf,
			    bool verify_csum)
{
	uint64_t flags = kfs_le64_to_cpu(inode->flags);
	struct kfs_extent ext;
	bool found = false;
	uint64_t phys_blk, blk_off;
	uint16_t eflags;
	int ret;

	if (flags & KFS_INODE_INLINE_DATA) {
		memset(buf, 0, KFS_BLOCK_SIZE);
		if (logical_blk == 0) {
			uint64_t sz = kfs_le64_to_cpu(inode->size);
			uint32_t cap = kfs_inline_front_cap(inode);
			if (sz > cap)
				return -EUCLEAN;
			if (sz > 0)
				memcpy(buf, inode->payload, (size_t)sz);
		}
		return 0;
	}

	ret = kfs_vol_ext_lookup(vol, inode, logical_blk, &ext, &found);
	if (ret < 0)
		return ret;

	if (!found || (kfs_le16_to_cpu(ext.flags) & KFS_EXT_UNWRITTEN)) {
		memset(buf, 0, KFS_BLOCK_SIZE);
		return 0;
	}

	blk_off = logical_blk - kfs_le64_to_cpu(ext.logical_blk);
	phys_blk = kfs_le64_to_cpu(ext.physical_blk) + blk_off;
	if (!kfs_is_valid_main_blk(&vol->sb, phys_blk))
		return -EUCLEAN;

	ret = kfs_dev_read_blk(&vol->dev, false, phys_blk, buf);
	if (ret < 0)
		return ret;

	eflags = kfs_le16_to_cpu(ext.flags);
	if (verify_csum && (eflags & KFS_EXT_CSUM_VALID)) {
		struct kfs_csum_block cblk;
		uint64_t cng = kfs_le64_to_cpu(ext.csum_nid_gen);
		uint64_t cidx = (uint64_t)kfs_le16_to_cpu(ext.csum_off) + blk_off;
		uint32_t expect, actual;

		if (cidx >= KFS_CSUM_PER_BLOCK)
			return -EUCLEAN;
		ret = read_node_by_nid_gen(vol, cng, KFS_BLK_CSUM,
					   kfs_le64_to_cpu(inode->ino), &cblk);
		if (ret < 0)
			return ret;

		expect = kfs_le32_to_cpu(cblk.csums[cidx]);
		actual = kfs_data_csum(vol->csum_seed, buf);
		if (expect != actual)
			return -EUCLEAN;
	}

	return 0;
}

ssize_t kfs_vol_read_file(const struct kfs_vol *vol,
			  const struct kfs_inode *inode,
			  void *buf, size_t len, uint64_t offset,
			  bool verify_csum)
{
	uint64_t file_size = kfs_le64_to_cpu(inode->size);
	uint8_t blk[KFS_BLOCK_SIZE];
	uint8_t *dst = (uint8_t *)buf;
	size_t total = 0;

	if (offset >= file_size || len == 0)
		return 0;
	if (len > file_size - offset)
		len = (size_t)(file_size - offset);

	while (total < len) {
		uint64_t pos = offset + total;
		uint64_t lblk = pos >> KFS_BLOCK_SHIFT;
		size_t boff = (size_t)(pos & (KFS_BLOCK_SIZE - 1U));
		size_t chunk = KFS_BLOCK_SIZE - boff;
		int ret;

		if (chunk > len - total)
			chunk = len - total;

		ret = kfs_vol_read_data_block(vol, inode, lblk, blk, verify_csum);
		if (ret < 0)
			return ret;

		memcpy(dst + total, blk + boff, chunk);
		total += chunk;
	}
	return (ssize_t)total;
}

int kfs_vol_read_symlink(const struct kfs_vol *vol,
			 const struct kfs_inode *inode,
			 char *buf, size_t bufsz, size_t *out_len)
{
	uint64_t sz = kfs_le64_to_cpu(inode->size);
	ssize_t n;

	if (bufsz == 0)
		return -EINVAL;
	if (sz >= bufsz)
		return -ENAMETOOLONG;

	n = kfs_vol_read_file(vol, inode, buf, (size_t)sz, 0, true);
	if (n < 0)
		return (int)n;
	buf[n] = '\0';
	if (out_len)
		*out_len = (size_t)n;
	return 0;
}

static int scan_dir_slots(const uint8_t *bitmap, uint16_t nr_slots,
			  const struct kfs_dir_slot *slots,
			  const uint8_t (*names)[KFS_DIR_SLOT_LEN],
			  kfs_dirent_cb cb, void *ctx)
{
	for (uint16_t s = 0; s < nr_slots; ) {
		uint16_t nlen, nslots;
		char namebuf[KFS_NAME_LEN + 1];
		int ret;

		if (!kfs_bit_test(bitmap, s)) {
			s++;
			continue;
		}
		nlen = kfs_le16_to_cpu(slots[s].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN)
			return -EUCLEAN;
		nslots = kfs_name_slots(nlen);
		if (s + nslots > nr_slots)
			return -EUCLEAN;

		memcpy(namebuf, names[s], nlen);
		namebuf[nlen] = '\0';

		ret = cb(namebuf, nlen, kfs_le64_to_cpu(slots[s].ino),
			 slots[s].file_type, ctx);
		if (ret != 0)
			return ret;
		s = (uint16_t)(s + nslots);
	}
	return 0;
}

struct dir_walk_ctx {
	const struct kfs_vol *vol;
	uint64_t dir_ino;
	kfs_dirent_cb cb;
	void *user_ctx;
};

static int dir_extent_cb(const struct kfs_extent *ext, void *vctx)
{
	struct dir_walk_ctx *ctx = (struct dir_walk_ctx *)vctx;
	uint32_t len = kfs_le32_to_cpu(ext->len);
	uint64_t pblk = kfs_le64_to_cpu(ext->physical_blk);

	if (kfs_le16_to_cpu(ext->flags) & KFS_EXT_UNWRITTEN)
		return 0;

	for (uint32_t i = 0; i < len; i++) {
		struct kfs_dir_block dblk;
		uint64_t addr = pblk + i;
		int ret;

		if (!kfs_is_valid_main_blk(&ctx->vol->sb, addr))
			return -EUCLEAN;
		ret = kfs_dev_read_blk(&ctx->vol->dev, false, addr, &dblk);
		if (ret < 0)
			return ret;
		if (!kfs_meta_verify(ctx->vol->csum_seed, &dblk,
				     KFS_BLK_DIR, addr) ||
		    kfs_le64_to_cpu(dblk.hdr.owner_nid) != ctx->dir_ino)
			return -EUCLEAN;

		ret = scan_dir_slots(dblk.valid_bitmap, KFS_DIR_SLOTS_PER_BLOCK,
				     dblk.slots, dblk.names,
				     ctx->cb, ctx->user_ctx);
		if (ret != 0)
			return ret;
	}
	return 0;
}

int kfs_vol_readdir(const struct kfs_vol *vol, const struct kfs_inode *dir,
		    kfs_dirent_cb cb, void *ctx)
{
	uint64_t flags = kfs_le64_to_cpu(dir->flags);

	if (!S_ISDIR(kfs_le32_to_cpu(dir->mode)))
		return -ENOTDIR;

	if (flags & KFS_INODE_INLINE_DENTRY) {
		const struct kfs_inline_dir_hdr *ihdr =
			(const struct kfs_inline_dir_hdr *)dir->payload;
		uint16_t nr_slots = kfs_le16_to_cpu(ihdr->nr_slots);
		uint32_t front_cap = kfs_inline_front_cap(dir);
		size_t need = sizeof(*ihdr) +
			      (size_t)nr_slots * sizeof(struct kfs_dir_slot) +
			      (size_t)nr_slots * KFS_DIR_SLOT_LEN;
		const struct kfs_dir_slot *slots;
		const uint8_t (*names)[KFS_DIR_SLOT_LEN];

		if (nr_slots > 158U || need > front_cap)
			return -EUCLEAN;

		slots = (const struct kfs_dir_slot *)(dir->payload + sizeof(*ihdr));
		names = (const uint8_t (*)[KFS_DIR_SLOT_LEN])
			(dir->payload + sizeof(*ihdr) +
			 (size_t)nr_slots * sizeof(struct kfs_dir_slot));

		return scan_dir_slots(ihdr->valid_bitmap, nr_slots,
				      slots, names, cb, ctx);
	}

	struct dir_walk_ctx wctx = {
		.vol = vol,
		.dir_ino = kfs_le64_to_cpu(dir->ino),
		.cb = cb,
		.user_ctx = ctx,
	};
	return walk_inode_extents(vol, dir, dir_extent_cb, &wctx);
}

static int lookup_in_slots(const uint8_t *bitmap, uint16_t nr_slots,
			   const struct kfs_dir_slot *slots,
			   const uint8_t (*names)[KFS_DIR_SLOT_LEN],
			   uint32_t hash, const char *name, size_t name_len,
			   uint64_t *ino_out, uint8_t *ftype_out)
{
	for (uint16_t s = 0; s < nr_slots; ) {
		uint16_t nlen, nslots;

		if (!kfs_bit_test(bitmap, s)) {
			s++;
			continue;
		}
		nlen = kfs_le16_to_cpu(slots[s].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN)
			return -EUCLEAN;
		nslots = kfs_name_slots(nlen);
		if (s + nslots > nr_slots)
			return -EUCLEAN;

		if (nlen == name_len &&
		    kfs_le32_to_cpu(slots[s].hash_code) == hash &&
		    memcmp(names[s], name, name_len) == 0) {
			if (ino_out)
				*ino_out = kfs_le64_to_cpu(slots[s].ino);
			if (ftype_out)
				*ftype_out = slots[s].file_type;
			return 0;
		}
		s = (uint16_t)(s + nslots);
	}
	return -ENOENT;
}

int kfs_vol_lookup(const struct kfs_vol *vol, const struct kfs_inode *dir,
		   const char *name, size_t name_len,
		   uint64_t *ino_out, uint8_t *ftype_out)
{
	uint64_t flags = kfs_le64_to_cpu(dir->flags);
	uint32_t hash;

	if (!S_ISDIR(kfs_le32_to_cpu(dir->mode)))
		return -ENOTDIR;
	if (name_len == 0 || name_len > KFS_NAME_LEN)
		return -EINVAL;

	/* '.' and '..' are synthesized from ino and parent_ino, never on disk. */
	if (name_len == 1 && name[0] == '.') {
		if (ino_out)
			*ino_out = kfs_le64_to_cpu(dir->ino);
		if (ftype_out)
			*ftype_out = KFS_FT_DIR;
		return 0;
	}
	if (name_len == 2 && name[0] == '.' && name[1] == '.') {
		if (ino_out)
			*ino_out = kfs_le64_to_cpu(dir->parent_ino);
		if (ftype_out)
			*ftype_out = KFS_FT_DIR;
		return 0;
	}

	hash = kfs_dir_hash(vol->hash_seed, kfs_le32_to_cpu(dir->dir_hash_seed),
			    name, name_len);

	if (flags & KFS_INODE_INLINE_DENTRY) {
		const struct kfs_inline_dir_hdr *ihdr =
			(const struct kfs_inline_dir_hdr *)dir->payload;
		uint16_t nr_slots = kfs_le16_to_cpu(ihdr->nr_slots);
		uint32_t front_cap = kfs_inline_front_cap(dir);
		size_t need = sizeof(*ihdr) +
			      (size_t)nr_slots * sizeof(struct kfs_dir_slot) +
			      (size_t)nr_slots * KFS_DIR_SLOT_LEN;
		const struct kfs_dir_slot *slots;
		const uint8_t (*names)[KFS_DIR_SLOT_LEN];

		if (nr_slots > 158U || need > front_cap)
			return -EUCLEAN;

		slots = (const struct kfs_dir_slot *)(dir->payload + sizeof(*ihdr));
		names = (const uint8_t (*)[KFS_DIR_SLOT_LEN])
			(dir->payload + sizeof(*ihdr) +
			 (size_t)nr_slots * sizeof(struct kfs_dir_slot));

		return lookup_in_slots(ihdr->valid_bitmap, nr_slots,
				       slots, names, hash, name, name_len,
				       ino_out, ftype_out);
	}

	uint32_t depth = kfs_le32_to_cpu(dir->dir_depth);
	if (depth > KFS_DIR_MAX_DEPTH)
		return -EUCLEAN;

	for (uint32_t d = 0; d < depth; d++) {
		uint32_t max_probe = (d == 0) ? 1U : 2U;
		for (uint32_t probe = 0; probe < max_probe; probe++) {
			uint64_t lblk = kfs_dir_level_blk(d, hash, probe);
			struct kfs_extent ext;
			struct kfs_dir_block dblk;
			bool found = false;
			uint64_t pblk;
			int ret;

			ret = kfs_vol_ext_lookup(vol, dir, lblk, &ext, &found);
			if (ret < 0)
				return ret;
			if (!found || (kfs_le16_to_cpu(ext.flags) & KFS_EXT_UNWRITTEN))
				continue;

			pblk = kfs_le64_to_cpu(ext.physical_blk) +
			       (lblk - kfs_le64_to_cpu(ext.logical_blk));
			if (!kfs_is_valid_main_blk(&vol->sb, pblk))
				return -EUCLEAN;

			ret = kfs_dev_read_blk(&vol->dev, false, pblk, &dblk);
			if (ret < 0)
				return ret;
			if (!kfs_meta_verify(vol->csum_seed, &dblk,
					     KFS_BLK_DIR, pblk) ||
			    kfs_le64_to_cpu(dblk.hdr.owner_nid) !=
			    kfs_le64_to_cpu(dir->ino))
				return -EUCLEAN;

			ret = lookup_in_slots(dblk.valid_bitmap,
					      KFS_DIR_SLOTS_PER_BLOCK,
					      dblk.slots, dblk.names,
					      hash, name, name_len,
					      ino_out, ftype_out);
			if (ret == 0 || ret != -ENOENT)
				return ret;
		}
	}
	return -ENOENT;
}

int kfs_vol_resolve_path(const struct kfs_vol *vol, const char *path,
			 uint64_t *ino_out)
{
	uint64_t cur_ino = kfs_le64_to_cpu(vol->sb.root_ino);
	const char *p = path;

	if (!path || !ino_out)
		return -EINVAL;

	while (*p == '/')
		p++;

	while (*p != '\0') {
		struct kfs_inode dir;
		const char *slash = strchr(p, '/');
		size_t clen = slash ? (size_t)(slash - p) : strlen(p);
		uint64_t next_ino = 0;
		int ret;

		ret = kfs_vol_read_inode(vol, cur_ino, &dir);
		if (ret < 0)
			return ret;

		ret = kfs_vol_lookup(vol, &dir, p, clen, &next_ino, NULL);
		if (ret < 0)
			return ret;

		cur_ino = next_ino;
		p += clen;
		while (*p == '/')
			p++;
	}

	*ino_out = cur_ino;
	return 0;
}

static int iter_xattr_region(const struct kfs_xattr_hdr *xhdr,
			     const uint8_t *body, size_t body_cap,
			     kfs_xattr_cb cb, void *ctx)
{
	uint16_t count, used;
	size_t off = 0;

	if (kfs_le32_to_cpu(xhdr->magic) != KFS_MAGIC_XATTR)
		return -EUCLEAN;

	count = kfs_le16_to_cpu(xhdr->entry_count);
	used = kfs_le16_to_cpu(xhdr->used_bytes);
	if (used > body_cap)
		return -EUCLEAN;

	for (uint16_t i = 0; i < count && off < used; i++) {
		struct kfs_xattr_entry ent;
		size_t rec_len;
		const char *name;
		const void *val;
		uint16_t vlen;
		int ret;

		if (off + sizeof(ent) > used)
			return -EUCLEAN;
		memcpy(&ent, body + off, sizeof(ent));
		if (ent.name_index == 0)
			break;

		vlen = kfs_le16_to_cpu(ent.val_len);
		rec_len = align4(sizeof(ent) + (size_t)ent.name_len + vlen);
		if (off + rec_len > used)
			return -EUCLEAN;

		name = (const char *)(body + off + sizeof(ent));
		val = body + off + sizeof(ent) + ent.name_len;

		ret = cb(ent.name_index, name, ent.name_len, val, vlen, ctx);
		if (ret != 0)
			return ret;
		off += rec_len;
	}
	return 0;
}

int kfs_vol_iter_xattrs(const struct kfs_vol *vol,
			const struct kfs_inode *inode,
			kfs_xattr_cb cb, void *ctx)
{
	uint64_t flags = kfs_le64_to_cpu(inode->flags);
	uint32_t xlen = kfs_le32_to_cpu(inode->inline_xattr_len);
	uint64_t xng = kfs_le64_to_cpu(inode->xattr_nid_gen);
	int ret;

	if ((flags & KFS_INODE_INLINE_XATTR) && xlen > 0) {
		if (xlen < sizeof(struct kfs_xattr_hdr) ||
		    xlen > KFS_INODE_PAYLOAD_SIZE)
			return -EUCLEAN;

		const uint8_t *tail = inode->payload +
				      (KFS_INODE_PAYLOAD_SIZE - xlen);
		struct kfs_xattr_hdr xhdr;
		memcpy(&xhdr, tail, sizeof(xhdr));

		ret = iter_xattr_region(&xhdr, tail + sizeof(xhdr),
					xlen - sizeof(xhdr), cb, ctx);
		if (ret != 0)
			return ret;
	}

	if (xng != 0) {
		struct kfs_xattr_block xblk;

		ret = read_node_by_nid_gen(vol, xng, KFS_BLK_XATTR,
					   kfs_le64_to_cpu(inode->ino), &xblk);
		if (ret < 0)
			return ret;

		ret = iter_xattr_region(&xblk.xhdr, xblk.body,
					KFS_XATTR_BLOCK_BODY_SIZE, cb, ctx);
		if (ret != 0)
			return ret;
	}
	return 0;
}

struct xattr_find_ctx {
	uint8_t     want_idx;
	const char *want_name;
	size_t      want_len;
	void       *buf;
	size_t      bufsz;
	size_t      found_len;
	bool        found;
	int         err;
};

static int xattr_find_cb(uint8_t name_index, const char *name,
			 uint8_t name_len, const void *val,
			 uint16_t val_len, void *vctx)
{
	struct xattr_find_ctx *ctx = (struct xattr_find_ctx *)vctx;

	if (name_index == ctx->want_idx &&
	    name_len == ctx->want_len &&
	    memcmp(name, ctx->want_name, name_len) == 0) {
		ctx->found = true;
		ctx->found_len = val_len;
		if (ctx->buf) {
			if (val_len > ctx->bufsz) {
				ctx->err = -ERANGE;
			} else if (val_len > 0) {
				memcpy(ctx->buf, val, val_len);
			}
		}
		return 1; /* stop iteration */
	}
	return 0;
}

int kfs_vol_get_xattr(const struct kfs_vol *vol,
		      const struct kfs_inode *inode,
		      uint8_t name_index, const char *name,
		      void *buf, size_t bufsz, size_t *val_len_out)
{
	struct xattr_find_ctx ctx = {
		.want_idx = name_index,
		.want_name = name,
		.want_len = strlen(name),
		.buf = buf,
		.bufsz = bufsz,
	};
	int ret = kfs_vol_iter_xattrs(vol, inode, xattr_find_cb, &ctx);

	if (ret < 0)
		return ret;
	if (!ctx.found)
		return -ENODATA;
	if (val_len_out)
		*val_len_out = ctx.found_len;
	return ctx.err;
}
