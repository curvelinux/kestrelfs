/* SPDX-License-Identifier: 0BSD */
/*
 * tune.kestrel — Inspect and safely tune KestrelFS volume parameters.
 *
 * Supports viewing superblock geometry/features (-l), updating UTF-8 volume
 * label (-L), changing error policy (-e remount-ro|continue|panic), toggling
 * safe feature flags (-O [^]data_csum), adjusting GC/IPU thresholds, and
 * regenerating volume UUID (-U random|<uuid>) with full csum_seed re-keying
 * across CP, SIT, NIT, Region 4 SSA, nodes, directories, and KFS_BLK_CSUM
 * data checksum blocks (--rekey).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kestrel.h"

struct tune_opts {
	bool		list_only;
	bool		has_label;
	const char	*label;
	bool		has_uuid;
	const char	*uuid_arg;
	bool		rekey;
	bool		has_err_beh;
	uint32_t	err_beh;
	bool		has_gc_pct;
	uint32_t	gc_pct;
	bool		has_ipu_pct;
	uint32_t	ipu_pct;
	bool		has_feat;
	uint64_t	ro_compat_set;
	uint64_t	ro_compat_clr;
	const char	*meta_dev;
	const char	*dev_path;
};

static const char *err_beh_name(uint32_t v)
{
	switch (v) {
	case KFS_ERR_REMOUNT_RO: return "remount-ro";
	case KFS_ERR_CONTINUE:   return "continue";
	case KFS_ERR_PANIC:      return "panic";
	default:                 return "unknown";
	}
}

static void print_sb_info(const struct kfs_super_block *sb)
{
	char uuid_str[37];
	char label[65];
	uint64_t incompat = kfs_le64_to_cpu(sb->feature_incompat);
	uint64_t ro_compat = kfs_le64_to_cpu(sb->feature_ro_compat);

	kfs_uuid_format(sb->uuid, uuid_str);
	memcpy(label, sb->label, 64);
	label[64] = '\0';

	printf("KestrelFS Volume Parameters:\n");
	printf("  Format version:      %u.%u\n",
	       kfs_le16_to_cpu(sb->major_ver), kfs_le16_to_cpu(sb->minor_ver));
	printf("  Volume UUID:         %s\n", uuid_str);
	printf("  Volume label:        %s\n", label[0] ? label : "<none>");
	printf("  Checksum seed:       0x%016" PRIx64 "\n",
	       (uint64_t)kfs_le64_to_cpu(sb->csum_seed));
	printf("  Block / Segment:     %u B / %u blocks (2 MiB)\n",
	       1U << kfs_le32_to_cpu(sb->log_blocksize),
	       1U << kfs_le32_to_cpu(sb->log_blocks_per_seg));
	printf("  Total blocks:        %" PRIu64 " (%" PRIu64 " segments)\n",
	       (uint64_t)kfs_le64_to_cpu(sb->total_blocks),
	       (uint64_t)kfs_le64_to_cpu(sb->total_segments));
	printf("  Main Area:           blk %" PRIu64 ", %" PRIu64 " segments\n",
	       (uint64_t)kfs_le64_to_cpu(sb->main_blkaddr),
	       (uint64_t)kfs_le64_to_cpu(sb->segment_count_main));
	printf("  Active log heads:    %u\n", kfs_le32_to_cpu(sb->active_heads));
	printf("  Reserved OP segs:    %u\n", kfs_le32_to_cpu(sb->reserved_segs_op));
	printf("  GC min free %%:       %u%%\n", kfs_le32_to_cpu(sb->gc_min_free_pct));
	printf("  IPU threshold %%:     %u%%\n", kfs_le32_to_cpu(sb->ipu_threshold_pct));
	printf("  Error behavior:      %s (%u)\n",
	       err_beh_name(kfs_le32_to_cpu(sb->error_behavior)),
	       kfs_le32_to_cpu(sb->error_behavior));
	printf("  RO-compat features:  0x%" PRIx64 "%s\n", ro_compat,
	       (ro_compat & KFS_FEAT_RO_CSUM_DATA) ? " [data_csum]" : "");
	printf("  Incompat features:   0x%" PRIx64 "%s%s\n", incompat,
	       (incompat & KFS_FEAT_INCOMPAT_ZONED) ? " [zoned]" : "",
	       (incompat & KFS_FEAT_INCOMPAT_COMPDEV) ? " [compdev]" : "");
}

static bool load_valid_cp_pack(int meta_fd, const struct kfs_super_block *sb,
			       uint64_t seed, int pack,
			       struct kfs_checkpoint *cp_out,
			       struct kfs_cp_ftr *ftr_out)
{
	uint64_t base = kfs_cp_pack_blkaddr(sb, pack);
	uint32_t max_blks = (kfs_le32_to_cpu(sb->segment_count_cp) / 2U) *
			    KFS_BLOCKS_PER_SEG;
	struct kfs_checkpoint hdr;
	struct kfs_cp_ftr ftr;
	struct kfs_xxh64_state st;
	uint8_t blk[KFS_BLOCK_SIZE];
	uint32_t pack_blks;

	if (kfs_read_blk(meta_fd, base, &hdr) < 0)
		return false;
	if (!kfs_meta_verify(seed, &hdr, KFS_BLK_CP_HDR, base))
		return false;
	pack_blks = kfs_le32_to_cpu(hdr.pack_blocks);
	if (pack_blks < 2 || pack_blks > max_blks)
		return false;
	if (kfs_read_blk(meta_fd, base + pack_blks - 1U, &ftr) < 0)
		return false;
	if (!kfs_meta_verify(seed, &ftr, KFS_BLK_CP_FTR, base + pack_blks - 1U))
		return false;
	if (kfs_le64_to_cpu(ftr.cp_ver) != kfs_le64_to_cpu(hdr.hdr.cp_ver) ||
	    kfs_le32_to_cpu(ftr.pack_blocks) != pack_blks)
		return false;

	kfs_pack_csum_init(&st, seed);
	kfs_pack_csum_update(&st, &hdr);
	for (uint32_t i = 1; i < pack_blks - 1U; i++) {
		if (kfs_read_blk(meta_fd, base + i, blk) < 0)
			return false;
		kfs_pack_csum_update(&st, blk);
	}
	if (kfs_pack_csum_final(&st) != kfs_le64_to_cpu(ftr.pack_csum))
		return false;

	*cp_out = hdr;
	*ftr_out = ftr;
	return true;
}

static int rekey_extent_tree(int fd, uint64_t old_seed, uint64_t new_seed,
			     const struct kfs_nit_entry *nit_all,
			     uint64_t max_nid, bool is_dir,
			     const struct kfs_extent *exts, uint16_t cnt)
{
	uint8_t buf[KFS_BLOCK_SIZE];

	for (uint16_t i = 0; i < cnt; i++) {
		uint64_t pblk = kfs_le64_to_cpu(exts[i].physical_blk);
		uint32_t len = kfs_le32_to_cpu(exts[i].len);
		uint16_t eflags = kfs_le16_to_cpu(exts[i].flags);
		uint16_t coff = kfs_le16_to_cpu(exts[i].csum_off);
		uint64_t cng = kfs_le64_to_cpu(exts[i].csum_nid_gen);

		if (is_dir) {
			for (uint32_t j = 0; j < len; j++) {
				if (kfs_read_blk(fd, pblk + j, buf) < 0)
					return -EIO;
				if (!kfs_meta_verify(old_seed, buf, KFS_BLK_DIR,
						     pblk + j))
					return -EIO;
				kfs_meta_set_csum(new_seed, buf);
				if (kfs_write_blk(fd, pblk + j, buf) < 0)
					return -EIO;
			}
		}

		if ((eflags & KFS_EXT_CSUM_VALID) && !(eflags & KFS_EXT_UNWRITTEN)) {
			uint64_t cnid = kfs_nid_gen_nid(cng);
			uint64_t cblk_addr;
			struct kfs_csum_block cblk;

			if (len == 0 || len > KFS_CSUM_PER_BLOCK ||
			    (uint32_t)coff + len > KFS_CSUM_PER_BLOCK)
				return -EINVAL;
			if (cnid >= max_nid)
				return -EINVAL;
			cblk_addr = kfs_le64_to_cpu(nit_all[cnid].blk_addr);
			if (cblk_addr == KFS_NULL_BLKADDR)
				return -EINVAL;
			if (kfs_read_blk(fd, cblk_addr, &cblk) < 0)
				return -EIO;
			/*
			 * Recompute every data block's CRC32C under new_seed;
			 * the KFS_BLK_CSUM header itself is re-signed in the
			 * main NIT pass after all extents finish updating it.
			 */
			for (uint32_t j = 0; j < len; j++) {
				uint32_t new_crc;

				if (kfs_read_blk(fd, pblk + j, buf) < 0)
					return -EIO;
				new_crc = kfs_data_csum(new_seed, buf);
				cblk.csums[coff + j] = kfs_cpu_to_le32(new_crc);
			}
			/* Keep old_seed on header for now; NIT pass signs with new_seed. */
			kfs_meta_set_csum(old_seed, &cblk);
			if (kfs_write_blk(fd, cblk_addr, &cblk) < 0)
				return -EIO;
		}
	}
	return 0;
}

static int rekey_ext_node(int fd, uint64_t old_seed, uint64_t new_seed,
			  const struct kfs_nit_entry *nit_all, uint64_t max_nid,
			  bool is_dir, uint64_t child_nid_gen,
			  uint16_t expected_level)
{
	uint64_t nid = kfs_nid_gen_nid(child_nid_gen);
	uint64_t blk;
	struct kfs_ext_node node;
	uint16_t level, entries;

	if (nid >= max_nid || expected_level >= KFS_EXT_MAX_DEPTH)
		return -EINVAL;
	blk = kfs_le64_to_cpu(nit_all[nid].blk_addr);
	if (blk == KFS_NULL_BLKADDR)
		return -EINVAL;
	if (kfs_read_blk(fd, blk, &node) < 0)
		return -EIO;
	if (!kfs_meta_verify(old_seed, &node, KFS_BLK_EXT_NODE, blk))
		return -EIO;

	level = kfs_le16_to_cpu(node.nhdr.level);
	entries = kfs_le16_to_cpu(node.nhdr.entries);
	if (level != expected_level)
		return -EINVAL;
	if (level == 0) {
		if (entries > KFS_EXT_LEAF_MAX)
			return -EINVAL;
		return rekey_extent_tree(fd, old_seed, new_seed, nit_all,
					 max_nid, is_dir, node.body.leaf,
					 entries);
	}
	if (entries > KFS_EXT_IDX_MAX)
		return -EINVAL;
	for (uint16_t i = 0; i < entries; i++) {
		int rc = rekey_ext_node(fd, old_seed, new_seed, nit_all,
					max_nid, is_dir,
					kfs_le64_to_cpu(node.body.idx[i].child_nid_gen),
					(uint16_t)(level - 1U));
		if (rc < 0)
			return rc;
	}
	return 0;
}

/*
 * Re-key every checksummed metadata and data-csum block in a cleanly unmounted
 * volume from old_seed to new_seed when changing volume UUID.
 */
static int rekey_volume(int fd, int meta_fd, const struct kfs_super_block *sb,
			uint64_t old_seed, uint64_t new_seed)
{
	struct kfs_checkpoint cps[2];
	struct kfs_cp_ftr ftrs[2];
	bool ok[2];
	int pack;
	uint64_t seg_main = kfs_le64_to_cpu(sb->segment_count_main);
	uint32_t sit_blks = (uint32_t)kfs_div_round_up(seg_main,
						       KFS_SIT_ENTRIES_PER_BLOCK);
	uint64_t nit_cap_nids = (uint64_t)kfs_nit_blocks_per_slot(sb) *
				KFS_NIT_ENTRIES_PER_BLOCK;
	uint64_t max_nid = kfs_le64_to_cpu(sb->max_nid);
	uint32_t nit_blks;
	uint32_t sit_bm_bytes, nit_bm_bytes;
	uint8_t *sit_bm = NULL, *nit_bm = NULL;
	struct kfs_nit_entry *nit_all = NULL;
	uint8_t blk[KFS_BLOCK_SIZE];
	int rc = 0;

	if (max_nid > nit_cap_nids)
		max_nid = nit_cap_nids;
	nit_blks = (uint32_t)kfs_div_round_up(max_nid, KFS_NIT_ENTRIES_PER_BLOCK);

	ok[0] = load_valid_cp_pack(meta_fd, sb, old_seed, 0, &cps[0], &ftrs[0]);
	ok[1] = load_valid_cp_pack(meta_fd, sb, old_seed, 1, &cps[1], &ftrs[1]);
	if (!ok[0] && !ok[1]) {
		fprintf(stderr, "tune: cannot re-key: no valid checkpoint\n");
		return -EINVAL;
	}
	if (ok[0] && ok[1]) {
		pack = (kfs_le64_to_cpu(cps[1].hdr.cp_ver) >
			kfs_le64_to_cpu(cps[0].hdr.cp_ver)) ? 1 : 0;
	} else {
		pack = ok[0] ? 0 : 1;
	}

	{
		uint32_t flg = kfs_le32_to_cpu(cps[pack].ckpt_flags);

		if (!(flg & KFS_CP_UMOUNT_FLAG) ||
		    (flg & (KFS_CP_FSCK_NEEDED_FLAG | KFS_CP_ERROR_FLAG |
			    KFS_CP_ORPHAN_FLAG))) {
			fprintf(stderr,
				"tune: volume is not cleanly unmounted (ckpt_flags=0x%x); "
				"run fsck.kestrel -y before UUID re-key\n", flg);
			return -EBUSY;
		}
	}

	sit_bm_bytes = kfs_le32_to_cpu(cps[pack].sit_ver_bitmap_bytes);
	nit_bm_bytes = kfs_le32_to_cpu(cps[pack].nit_ver_bitmap_bytes);
	if (sit_bm_bytes < (sit_blks + 7U) / 8U)
		sit_bm_bytes = (sit_blks + 7U) / 8U;
	if (nit_bm_bytes < (nit_blks + 7U) / 8U)
		nit_bm_bytes = (nit_blks + 7U) / 8U;

	sit_bm = calloc(1, sit_bm_bytes ? sit_bm_bytes : 1);
	nit_bm = calloc(1, nit_bm_bytes ? nit_bm_bytes : 1);
	nit_all = calloc(max_nid, sizeof(*nit_all));
	if (!sit_bm || !nit_bm || !nit_all) {
		rc = -ENOMEM;
		goto out;
	}

	/* Extract active SIT/NIT version bitmaps from chosen CP pack. */
	{
		uint32_t sb_in = kfs_le32_to_cpu(cps[pack].sit_ver_bitmap_bytes);
		uint32_t nb_in = kfs_le32_to_cpu(cps[pack].nit_ver_bitmap_bytes);
		uint64_t base = kfs_cp_pack_blkaddr(sb, pack);
		uint32_t ssa_blks = kfs_le32_to_cpu(cps[pack].active_ssa_blocks);
		uint32_t bm_blks = kfs_le32_to_cpu(ftrs[pack].bitmap_blocks);

		if ((uint64_t)sb_in + nb_in <= KFS_CP_INLINE_BITMAP_BYTES) {
			memcpy(sit_bm, cps[pack].inline_bitmaps, sb_in);
			memcpy(nit_bm, cps[pack].inline_bitmaps + sb_in, nb_in);
		}
		for (uint32_t i = 0; i < bm_blks; i++) {
			struct kfs_cp_bitmap bm;
			uint32_t boff, vlen, btype;

			if (kfs_read_blk(meta_fd, base + 1U + ssa_blks + i, &bm) < 0) {
				rc = -EIO;
				goto out;
			}
			btype = kfs_le32_to_cpu(bm.bitmap_type);
			boff = kfs_le32_to_cpu(bm.byte_offset);
			vlen = kfs_le32_to_cpu(bm.valid_bytes);
			if (vlen > KFS_CP_BITMAP_DATA_BYTES)
				vlen = KFS_CP_BITMAP_DATA_BYTES;
			if (btype == KFS_CP_BITMAP_SIT &&
			    (uint64_t)boff + vlen <= sit_bm_bytes)
				memcpy(sit_bm + boff, bm.data, vlen);
			else if (btype == KFS_CP_BITMAP_NIT &&
				 (uint64_t)boff + vlen <= nit_bm_bytes)
				memcpy(nit_bm + boff, bm.data, vlen);
		}
	}

	/* 1. Read all active NIT entries first so we can walk inodes. */
	for (uint32_t i = 0; i < nit_blks; i++) {
		int slot = kfs_bit_test(nit_bm, i) ? 1 : 0;
		uint64_t baddr = kfs_nit_blkaddr(sb, i, slot);
		struct kfs_nit_block nblk;

		if (kfs_read_blk(meta_fd, baddr, &nblk) < 0 ||
		    !kfs_meta_verify(old_seed, &nblk, KFS_BLK_NIT, baddr)) {
			rc = -EIO;
			goto out;
		}
		for (uint32_t j = 0; j < KFS_NIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t nid = (uint64_t)i * KFS_NIT_ENTRIES_PER_BLOCK + j;

			if (nid >= max_nid)
				break;
			nit_all[nid] = nblk.entries[j];
		}
	}

	/* 2. Walk live inodes to re-key MLHT KFS_BLK_DIR blocks and KFS_BLK_CSUM data CRCs. */
	for (uint64_t nid = KFS_ROOT_INO; nid < max_nid; nid++) {
		uint64_t ino = kfs_le64_to_cpu(nit_all[nid].ino);
		uint64_t baddr = kfs_le64_to_cpu(nit_all[nid].blk_addr);
		struct kfs_inode in;
		uint64_t flags;
		uint16_t depth, cnt;
		bool is_dir;

		if (ino != nid || baddr == KFS_NULL_BLKADDR ||
		    (kfs_le32_to_cpu(nit_all[nid].flags) & KFS_NIT_FLAG_PREFREE))
			continue;
		if (kfs_read_blk(fd, baddr, &in) < 0 ||
		    !kfs_meta_verify(old_seed, &in, KFS_BLK_INODE, baddr)) {
			rc = -EIO;
			goto out;
		}
		flags = kfs_le64_to_cpu(in.flags);
		if (flags & (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY))
			continue;
		uint32_t xlen = kfs_le32_to_cpu(in.inline_xattr_len);
		uint32_t front;

		if (xlen > KFS_INLINE_XATTR_MAX || xlen > KFS_INODE_PAYLOAD_SIZE) {
			rc = -EINVAL;
			goto out;
		}
		front = KFS_INODE_PAYLOAD_SIZE - xlen;
		is_dir = S_ISDIR(kfs_le32_to_cpu(in.mode));
		depth = kfs_le16_to_cpu(in.ext_depth);
		cnt = kfs_le16_to_cpu(in.ext_count);
		if (depth > KFS_EXT_MAX_DEPTH) {
			rc = -EINVAL;
			goto out;
		}
		if (depth == 0) {
			struct kfs_extent exts[KFS_INODE_PAYLOAD_SIZE /
					       sizeof(struct kfs_extent)];

			if ((size_t)cnt > front / sizeof(struct kfs_extent)) {
				rc = -EINVAL;
				goto out;
			}
			memcpy(exts, in.payload, cnt * sizeof(struct kfs_extent));
			rc = rekey_extent_tree(fd, old_seed, new_seed, nit_all,
					       max_nid, is_dir, exts, cnt);
			if (rc < 0)
				goto out;
		} else {
			struct kfs_ext_idx idxs[KFS_INODE_PAYLOAD_SIZE /
						sizeof(struct kfs_ext_idx)];

			if ((size_t)cnt > front / sizeof(struct kfs_ext_idx)) {
				rc = -EINVAL;
				goto out;
			}
			memcpy(idxs, in.payload, cnt * sizeof(struct kfs_ext_idx));
			for (uint16_t j = 0; j < cnt; j++) {
				rc = rekey_ext_node(fd, old_seed, new_seed,
						    nit_all, max_nid, is_dir,
						    kfs_le64_to_cpu(idxs[j].child_nid_gen),
						    (uint16_t)(depth - 1U));
				if (rc < 0)
					goto out;
			}
		}
	}

	/* 3. Re-sign every live node block referenced by NIT. */
	for (uint64_t nid = KFS_ROOT_INO; nid < max_nid; nid++) {
		uint64_t ino = kfs_le64_to_cpu(nit_all[nid].ino);
		uint64_t baddr = kfs_le64_to_cpu(nit_all[nid].blk_addr);

		if (ino == 0 || baddr == KFS_NULL_BLKADDR ||
		    (kfs_le32_to_cpu(nit_all[nid].flags) & KFS_NIT_FLAG_PREFREE))
			continue;
		if (kfs_read_blk(fd, baddr, blk) < 0 ||
		    !kfs_meta_verify(old_seed, blk, 0, baddr)) {
			rc = -EIO;
			goto out;
		}
		kfs_meta_set_csum(new_seed, blk);
		if (kfs_write_blk(fd, baddr, blk) < 0) {
			rc = -EIO;
			goto out;
		}
	}

	/* 4. Re-sign every active NIT block. */
	for (uint32_t i = 0; i < nit_blks; i++) {
		int slot = kfs_bit_test(nit_bm, i) ? 1 : 0;
		uint64_t baddr = kfs_nit_blkaddr(sb, i, slot);

		if (kfs_read_blk(meta_fd, baddr, blk) < 0 ||
		    !kfs_meta_verify(old_seed, blk, KFS_BLK_NIT, baddr)) {
			rc = -EIO;
			goto out;
		}
		kfs_meta_set_csum(new_seed, blk);
		if (kfs_write_blk(meta_fd, baddr, blk) < 0) {
			rc = -EIO;
			goto out;
		}
	}

	/* 5. Re-sign every active SIT block and recompute sealed Region 4 SSA csums. */
	for (uint32_t i = 0; i < sit_blks; i++) {
		int slot = kfs_bit_test(sit_bm, i) ? 1 : 0;
		uint64_t baddr = kfs_sit_blkaddr(sb, i, slot);
		struct kfs_sit_block sblk;

		if (kfs_read_blk(meta_fd, baddr, &sblk) < 0 ||
		    !kfs_meta_verify(old_seed, &sblk, KFS_BLK_SIT, baddr)) {
			rc = -EIO;
			goto out;
		}
		for (uint32_t j = 0; j < KFS_SIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t seg = (uint64_t)i * KFS_SIT_ENTRIES_PER_BLOCK + j;

			if (seg >= seg_main)
				break;
			if (sblk.entries[j].state == KFS_SEG_SEALED) {
				struct kfs_ssa_entry ssa[KFS_SSA_ENTRIES_PER_SEG];
				uint64_t ssa_blk = kfs_le64_to_cpu(sb->ssa_blkaddr) +
						   seg * KFS_SSA_BLOCKS_PER_SEG;

				if (kfs_read_blk(meta_fd, ssa_blk, &ssa[0]) < 0 ||
				    kfs_read_blk(meta_fd, ssa_blk + 1,
						 &ssa[KFS_SSA_ENTRIES_PER_BLOCK]) < 0) {
					rc = -EIO;
					goto out;
				}
				sblk.entries[j].ssa_csum = kfs_cpu_to_le64(
					kfs_ssa_pair_csum(new_seed, ssa));
			}
		}
		kfs_meta_set_csum(new_seed, &sblk);
		if (kfs_write_blk(meta_fd, baddr, &sblk) < 0) {
			rc = -EIO;
			goto out;
		}
	}

	/* 6. Re-sign the authoritative CP pack under new_seed. */
	{
		uint64_t base = kfs_cp_pack_blkaddr(sb, pack);
		uint32_t pack_blks = kfs_le32_to_cpu(cps[pack].pack_blocks);
		uint32_t ssa_blks = kfs_le32_to_cpu(cps[pack].active_ssa_blocks);
		struct kfs_xxh64_state st;

		kfs_pack_csum_init(&st, new_seed);
		kfs_meta_set_csum(new_seed, &cps[pack]);
		if (kfs_write_blk(meta_fd, base, &cps[pack]) < 0) {
			rc = -EIO;
			goto out;
		}
		kfs_pack_csum_update(&st, &cps[pack]);

		for (uint32_t i = 1; i < pack_blks - 1U; i++) {
			if (kfs_read_blk(meta_fd, base + i, blk) < 0) {
				rc = -EIO;
				goto out;
			}
			if (i > ssa_blks) {
				kfs_meta_set_csum(new_seed, blk);
				if (kfs_write_blk(meta_fd, base + i, blk) < 0) {
					rc = -EIO;
					goto out;
				}
			}
			kfs_pack_csum_update(&st, blk);
		}

		ftrs[pack].pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&st));
		kfs_meta_set_csum(new_seed, &ftrs[pack]);
		if (kfs_write_blk(meta_fd, base + pack_blks - 1U, &ftrs[pack]) < 0) {
			rc = -EIO;
			goto out;
		}
	}

	fsync(fd);
	if (meta_fd != fd)
		fsync(meta_fd);

out:
	free(sit_bm);
	free(nit_bm);
	free(nit_all);
	return rc;
}

static int parse_features(const char *arg, uint64_t *set_mask,
			  uint64_t *clr_mask)
{
	char *copy = strdup(arg);
	char *tok, *save = NULL;

	if (!copy)
		return -ENOMEM;

	for (tok = strtok_r(copy, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		bool clear = false;

		if (tok[0] == '^') {
			clear = true;
			tok++;
		}
		if (strcmp(tok, "data_csum") == 0) {
			if (clear)
				*clr_mask |= KFS_FEAT_RO_CSUM_DATA;
			else
				*set_mask |= KFS_FEAT_RO_CSUM_DATA;
		} else {
			fprintf(stderr, "tune: unsupported or immutable feature '%s'\n",
				tok);
			free(copy);
			return -EINVAL;
		}
	}
	free(copy);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] <device_or_image>\n"
		"  -l                      List current superblock parameters\n"
		"  -L <label>              Set volume label (UTF-8, max 63 bytes)\n"
		"  -e <remount-ro|continue|panic>  Set error handling policy\n"
		"  -U <random|UUID>        Change volume UUID (requires --rekey)\n"
		"  --rekey                 Re-sign all metadata & data csums for new UUID\n"
		"  -O [^]data_csum         Enable/disable safe ro_compat feature flags\n"
		"  --gc-min-free <1..50>   Set foreground GC free-segment trigger %%\n"
		"  --ipu-threshold <0..100> Set adaptive IPU free-segment threshold %%\n"
		"  --meta-dev <path>       Companion metadata device\n"
		"  --version               Show version information\n"
		"  -h, --help              Show this help\n",
		prog);
}

int main(int argc, char **argv)
{
	enum { OPT_VERSION = 1000 };
	static const struct option long_opts[] = {
		{ "rekey",         no_argument,       NULL, 'R' },
		{ "gc-min-free",   required_argument, NULL, 'G' },
		{ "ipu-threshold", required_argument, NULL, 'I' },
		{ "meta-dev",      required_argument, NULL, 'M' },
		{ "version",       no_argument,       NULL, OPT_VERSION },
		{ "help",          no_argument,       NULL, 'h' },
		{ NULL,            0,                 NULL,  0  },
	};
	struct tune_opts opts;
	struct kfs_super_block sb;
	uint64_t dev_bytes = 0;
	int fd = -1, meta_fd = -1, opt, rc = 0;
	bool mutate = false;
	char err[128] = "";

	memset(&opts, 0, sizeof(opts));

	while ((opt = getopt_long(argc, argv, "lL:e:U:O:h", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'l':
			opts.list_only = true;
			break;
		case 'L':
			opts.has_label = true;
			opts.label = optarg;
			mutate = true;
			break;
		case 'e':
			opts.has_err_beh = true;
			if (strcmp(optarg, "remount-ro") == 0)
				opts.err_beh = KFS_ERR_REMOUNT_RO;
			else if (strcmp(optarg, "continue") == 0)
				opts.err_beh = KFS_ERR_CONTINUE;
			else if (strcmp(optarg, "panic") == 0)
				opts.err_beh = KFS_ERR_PANIC;
			else {
				fprintf(stderr, "tune: invalid error behavior '%s'\n", optarg);
				return 1;
			}
			mutate = true;
			break;
		case 'U':
			opts.has_uuid = true;
			opts.uuid_arg = optarg;
			mutate = true;
			break;
		case 'R':
			opts.rekey = true;
			break;
		case 'O':
			if (parse_features(optarg, &opts.ro_compat_set,
					   &opts.ro_compat_clr) < 0)
				return 1;
			opts.has_feat = true;
			mutate = true;
			break;
		case 'G': {
			unsigned long v = strtoul(optarg, NULL, 10);

			if (v < 1 || v > 50) {
				fprintf(stderr, "tune: --gc-min-free must be 1..50\n");
				return 1;
			}
			opts.has_gc_pct = true;
			opts.gc_pct = (uint32_t)v;
			mutate = true;
			break;
		}
		case 'I': {
			unsigned long v = strtoul(optarg, NULL, 10);

			if (v > 100) {
				fprintf(stderr, "tune: --ipu-threshold must be 0..100\n");
				return 1;
			}
			opts.has_ipu_pct = true;
			opts.ipu_pct = (uint32_t)v;
			mutate = true;
			break;
		}
		case 'M':
			opts.meta_dev = optarg;
			break;
		case OPT_VERSION:
			printf("tune.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return 0;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			usage(argv[0]);
			return 1;
		}
	}

	if (optind >= argc) {
		usage(argv[0]);
		return 1;
	}
	opts.dev_path = argv[optind];
	if (!mutate)
		opts.list_only = true;

	if (opts.has_uuid && !opts.rekey) {
		fprintf(stderr,
			"tune: changing UUID changes csum_seed across the entire volume; "
			"pass --rekey to re-sign all metadata and checksum blocks safely\n");
		return 1;
	}

	fd = open(opts.dev_path, mutate ? O_RDWR : O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "tune: cannot open '%s': %s\n",
			opts.dev_path, strerror(errno));
		return 1;
	}
	if (kfs_dev_size(fd, &dev_bytes) < 0) {
		fprintf(stderr, "tune: cannot stat '%s'\n", opts.dev_path);
		close(fd);
		return 1;
	}
	if (opts.meta_dev) {
		meta_fd = open(opts.meta_dev, mutate ? O_RDWR : O_RDONLY);
		if (meta_fd < 0) {
			fprintf(stderr, "tune: cannot open meta-dev '%s': %s\n",
				opts.meta_dev, strerror(errno));
			close(fd);
			return 1;
		}
	} else {
		meta_fd = fd;
	}

	if (kfs_pread_all(meta_fd, &sb, KFS_SB_SIZE, KFS_SB0_OFFSET) < 0 ||
	    !kfs_sb_verify_csum(&sb) ||
	    !kfs_sb_validate_geometry(&sb, dev_bytes, err, sizeof(err))) {
		fprintf(stderr, "tune: invalid KestrelFS superblock (%s)\n",
			err[0] ? err : "checksum mismatch");
		rc = 1;
		goto out;
	}

	if (!mutate) {
		print_sb_info(&sb);
		goto out;
	}

	if (opts.has_label) {
		size_t llen = strlen(opts.label);

		if (llen > 63) {
			fprintf(stderr, "tune: label too long (max 63 bytes)\n");
			rc = 1;
			goto out;
		}
		memset(sb.label, 0, sizeof(sb.label));
		memcpy(sb.label, opts.label, llen);
	}

	if (opts.has_err_beh)
		sb.error_behavior = kfs_cpu_to_le32(opts.err_beh);
	if (opts.has_gc_pct)
		sb.gc_min_free_pct = kfs_cpu_to_le32(opts.gc_pct);
	if (opts.has_ipu_pct)
		sb.ipu_threshold_pct = kfs_cpu_to_le32(opts.ipu_pct);
	if (opts.has_feat) {
		uint64_t f = kfs_le64_to_cpu(sb.feature_ro_compat);

		f |= opts.ro_compat_set;
		f &= ~opts.ro_compat_clr;
		sb.feature_ro_compat = kfs_cpu_to_le64(f);
	}

	if (opts.has_uuid) {
		uint8_t new_uuid[16];
		uint64_t old_seed = kfs_le64_to_cpu(sb.csum_seed);
		uint64_t new_seed;

		if (strcmp(opts.uuid_arg, "random") == 0) {
			if (kfs_uuid_generate(new_uuid) < 0) {
				fprintf(stderr, "tune: failed to generate random UUID\n");
				rc = 1;
				goto out;
			}
		} else if (kfs_uuid_parse(opts.uuid_arg, new_uuid) < 0) {
			fprintf(stderr, "tune: invalid UUID '%s'\n", opts.uuid_arg);
			rc = 1;
			goto out;
		}
		new_seed = kfs_derive_csum_seed(new_uuid);
		if (new_seed != old_seed) {
			if (rekey_volume(fd, meta_fd, &sb, old_seed, new_seed) < 0) {
				fprintf(stderr, "tune: failed to re-key volume\n");
				rc = 1;
				goto out;
			}
		}
		memcpy(sb.uuid, new_uuid, 16);
		sb.csum_seed = kfs_cpu_to_le64(new_seed);
	}

	sb.csum = kfs_cpu_to_le64(kfs_sb_csum(&sb));

	/* Update all mirrors atomically (SB0, SB1, and conventional tail SB2). */
	if (kfs_sb_write_mirror(meta_fd, &sb, 0) < 0 ||
	    kfs_sb_write_mirror(meta_fd, &sb, 1) < 0 ||
	    (kfs_sb_has_tail_mirror(&sb) &&
	     kfs_sb_write_mirror(fd, &sb, 2) < 0)) {
		fprintf(stderr, "tune: failed to write updated superblock mirrors\n");
		rc = 1;
		goto out;
	}
	fsync(meta_fd);
	if (fd != meta_fd)
		fsync(fd);

	print_sb_info(&sb);

out:
	if (meta_fd >= 0 && meta_fd != fd)
		close(meta_fd);
	if (fd >= 0)
		close(fd);
	return rc;
}
