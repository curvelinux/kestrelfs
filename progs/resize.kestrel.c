/* SPDX-License-Identifier: 0BSD */
/*
 * resize.kestrel — Offline grow for conventional KestrelFS volumes.
 *
 * Expands Region 5 (Main Area) into newly available capacity up to the slack
 * pre-allocated in Region 2 (SIT) and Region 4 (SSA), initializes newly
 * activated SIT blocks, updates the Checkpoint free-segment & user-block
 * accounting, relocates tail mirror SB2 to the new final 4 KiB block, and
 * clears the old SB2 block so stale superblock signatures never linger inside
 * Main Area.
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

static int parse_size_bytes(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long val;
	uint64_t mult = 1;

	if (!s || !*s)
		return -EINVAL;
	errno = 0;
	val = strtoull(s, &end, 10);
	if (errno != 0 || end == s)
		return -EINVAL;

	if (*end != '\0') {
		if (strcmp(end, "K") == 0 || strcmp(end, "KiB") == 0)
			mult = 1024ULL;
		else if (strcmp(end, "M") == 0 || strcmp(end, "MiB") == 0)
			mult = 1024ULL * 1024ULL;
		else if (strcmp(end, "G") == 0 || strcmp(end, "GiB") == 0)
			mult = 1024ULL * 1024ULL * 1024ULL;
		else if (strcmp(end, "T") == 0 || strcmp(end, "TiB") == 0)
			mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
		else
			return -EINVAL;
	}
	if (val > UINT64_MAX / mult)
		return -ERANGE;
	*out = (uint64_t)val * mult;
	return 0;
}

static bool load_cp_pack(int fd, const struct kfs_super_block *sb,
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

	if (kfs_read_blk(fd, base, &hdr) < 0)
		return false;
	if (!kfs_meta_verify(seed, &hdr, KFS_BLK_CP_HDR, base))
		return false;
	pack_blks = kfs_le32_to_cpu(hdr.pack_blocks);
	if (pack_blks < 2 || pack_blks > max_blks)
		return false;
	if (kfs_read_blk(fd, base + pack_blks - 1U, &ftr) < 0)
		return false;
	if (!kfs_meta_verify(seed, &ftr, KFS_BLK_CP_FTR, base + pack_blks - 1U))
		return false;
	if (kfs_le64_to_cpu(ftr.cp_ver) != kfs_le64_to_cpu(hdr.hdr.cp_ver) ||
	    kfs_le32_to_cpu(ftr.pack_blocks) != pack_blks)
		return false;

	kfs_pack_csum_init(&st, seed);
	kfs_pack_csum_update(&st, &hdr);
	for (uint32_t i = 1; i < pack_blks - 1U; i++) {
		if (kfs_read_blk(fd, base + i, blk) < 0)
			return false;
		kfs_pack_csum_update(&st, blk);
	}
	if (kfs_pack_csum_final(&st) != kfs_le64_to_cpu(ftr.pack_csum))
		return false;

	*cp_out = hdr;
	*ftr_out = ftr;
	return true;
}

static uint32_t compute_op_reserve(uint32_t active_heads, uint64_t seg_main)
{
	uint64_t gc_scratch = kfs_div_round_up(seg_main * 3ULL, 100ULL);
	uint64_t res;

	if (gc_scratch < 4ULL)
		gc_scratch = 4ULL;
	res = (uint64_t)(2U * active_heads) + gc_scratch + 2ULL;
	if (res >= seg_main)
		res = (seg_main > 1ULL) ? (seg_main / 4ULL) : 0ULL;
	return (uint32_t)res;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] <device_or_image>\n"
		"  -s, --size <N[K|M|G|T]>  Target volume size (default: full device size)\n"
		"  -n, --dry-run            Validate geometry and print plan without writing\n"
		"  --version                Show version information\n"
		"  -h, --help               Show this help\n",
		prog);
}

int main(int argc, char **argv)
{
	enum { OPT_VERSION = 1000 };
	static const struct option long_opts[] = {
		{ "size",    required_argument, NULL, 's' },
		{ "dry-run", no_argument,       NULL, 'n' },
		{ "version", no_argument,       NULL, OPT_VERSION },
		{ "help",    no_argument,       NULL, 'h' },
		{ NULL,      0,                 NULL,  0  },
	};
	const char *dev_path;
	bool dry_run = false, has_target_size = false;
	uint64_t target_bytes = 0, dev_bytes = 0;
	struct stat st_buf;
	struct kfs_super_block sb;
	struct kfs_checkpoint cps[2], new_cp;
	struct kfs_cp_ftr ftrs[2], new_ftr;
	bool cp_ok[2];
	int fd = -1, opt, active_pack, new_pack;
	uint64_t seed, old_total_blks, new_total_blks;
	uint64_t old_seg_main, new_seg_main, max_sit_segs, max_ssa_segs;
	uint64_t zone_align, main_blk, old_sb2_blk, new_sb2_blk;
	uint32_t old_sit_blks, new_sit_blks, new_sit_bm_bytes, nit_bm_bytes;
	uint32_t old_op_res, new_op_res, active_heads;
	uint64_t added_segs, new_cp_ver;
	uint8_t *sit_bm = NULL, *nit_bm = NULL;
	uint8_t zero_blk[KFS_BLOCK_SIZE];
	char err[128] = "";
	int rc = 0;

	memset(zero_blk, 0, sizeof(zero_blk));

	while ((opt = getopt_long(argc, argv, "s:nh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 's':
			if (parse_size_bytes(optarg, &target_bytes) < 0) {
				fprintf(stderr, "resize: invalid size '%s'\n", optarg);
				return 1;
			}
			has_target_size = true;
			break;
		case 'n':
			dry_run = true;
			break;
		case OPT_VERSION:
			printf("resize.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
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
	dev_path = argv[optind];

	fd = open(dev_path, dry_run ? O_RDONLY : O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "resize: cannot open '%s': %s\n",
			dev_path, strerror(errno));
		return 1;
	}
	if (fstat(fd, &st_buf) < 0 || kfs_dev_size(fd, &dev_bytes) < 0) {
		fprintf(stderr, "resize: cannot stat '%s'\n", dev_path);
		rc = 1;
		goto out;
	}

	if (kfs_pread_all(fd, &sb, KFS_SB_SIZE, KFS_SB0_OFFSET) < 0 ||
	    !kfs_sb_verify_csum(&sb) ||
	    !kfs_sb_validate_geometry(&sb, dev_bytes, err, sizeof(err))) {
		fprintf(stderr, "resize: invalid superblock (%s)\n",
			err[0] ? err : "checksum mismatch");
		rc = 1;
		goto out;
	}

	if (kfs_le64_to_cpu(sb.feature_incompat) &
	    (KFS_FEAT_INCOMPAT_ZONED | KFS_FEAT_INCOMPAT_COMPDEV)) {
		fprintf(stderr,
			"resize: offline resize supports conventional volumes only\n");
		rc = 1;
		goto out;
	}

	if (!has_target_size)
		target_bytes = dev_bytes;

	old_total_blks = kfs_le64_to_cpu(sb.total_blocks);
	new_total_blks = target_bytes >> KFS_BLOCK_SHIFT;
	if (new_total_blks < old_total_blks) {
		fprintf(stderr,
			"resize: shrinking is not supported (current=%" PRIu64
			" blks, target=%" PRIu64 " blks)\n",
			old_total_blks, new_total_blks);
		rc = 1;
		goto out;
	}
	if (has_target_size && target_bytes > dev_bytes && !S_ISREG(st_buf.st_mode)) {
		fprintf(stderr,
			"resize: target size %" PRIu64 " exceeds block device size %" PRIu64 "\n",
			target_bytes, dev_bytes);
		rc = 1;
		goto out;
	}

	seed = kfs_le64_to_cpu(sb.csum_seed);
	cp_ok[0] = load_cp_pack(fd, &sb, seed, 0, &cps[0], &ftrs[0]);
	cp_ok[1] = load_cp_pack(fd, &sb, seed, 1, &cps[1], &ftrs[1]);
	if (!cp_ok[0] && !cp_ok[1]) {
		fprintf(stderr, "resize: no valid checkpoint found\n");
		rc = 1;
		goto out;
	}
	if (cp_ok[0] && cp_ok[1]) {
		active_pack = (kfs_le64_to_cpu(cps[1].hdr.cp_ver) >
			       kfs_le64_to_cpu(cps[0].hdr.cp_ver)) ? 1 : 0;
	} else {
		active_pack = cp_ok[0] ? 0 : 1;
	}

	{
		uint32_t flg = kfs_le32_to_cpu(cps[active_pack].ckpt_flags);

		if (!(flg & KFS_CP_UMOUNT_FLAG) ||
		    (flg & (KFS_CP_FSCK_NEEDED_FLAG | KFS_CP_ERROR_FLAG |
			    KFS_CP_ORPHAN_FLAG))) {
			fprintf(stderr,
				"resize: filesystem is not cleanly unmounted (flags=0x%x); "
				"run fsck.kestrel -y first\n", flg);
			rc = 1;
			goto out;
		}
	}

	main_blk = kfs_le64_to_cpu(sb.main_blkaddr);
	old_seg_main = kfs_le64_to_cpu(sb.segment_count_main);
	zone_align = (uint64_t)kfs_le32_to_cpu(sb.segs_per_sec) *
		     (uint64_t)kfs_le32_to_cpu(sb.secs_per_zone);
	if (zone_align == 0)
		zone_align = 1;

	/* Reserve final 4 KiB block for tail SB2. */
	if (new_total_blks <= main_blk + 1ULL) {
		fprintf(stderr, "resize: target size too small\n");
		rc = 1;
		goto out;
	}
	new_seg_main = ((new_total_blks - 1ULL) - main_blk) / KFS_BLOCKS_PER_SEG;
	new_seg_main = (new_seg_main / zone_align) * zone_align;

	/* Enforce pre-provisioned Region 2 (SIT) and Region 4 (SSA) slack bounds. */
	max_sit_segs = (uint64_t)kfs_sit_blocks_per_slot(&sb) *
		       KFS_SIT_ENTRIES_PER_BLOCK;
	max_ssa_segs = ((uint64_t)kfs_le32_to_cpu(sb.segment_count_ssa) *
			KFS_BLOCKS_PER_SEG) / KFS_SSA_BLOCKS_PER_SEG;

	if (new_seg_main > max_sit_segs) {
		fprintf(stderr,
			"resize: target %" PRIu64 " Main segments exceeds SIT slack "
			"(max %" PRIu64 " segments); clamping to SIT capacity\n",
			new_seg_main, max_sit_segs);
		new_seg_main = (max_sit_segs / zone_align) * zone_align;
	}
	if (new_seg_main > max_ssa_segs) {
		fprintf(stderr,
			"resize: target %" PRIu64 " Main segments exceeds SSA slack "
			"(max %" PRIu64 " segments); clamping to SSA capacity\n",
			new_seg_main, max_ssa_segs);
		new_seg_main = (max_ssa_segs / zone_align) * zone_align;
	}

	if (new_seg_main <= old_seg_main) {
		printf("resize: volume already at maximum usable size "
		       "(%" PRIu64 " Main segments)\n", old_seg_main);
		goto out;
	}

	added_segs = new_seg_main - old_seg_main;
	old_sit_blks = (uint32_t)kfs_div_round_up(old_seg_main,
						  KFS_SIT_ENTRIES_PER_BLOCK);
	new_sit_blks = (uint32_t)kfs_div_round_up(new_seg_main,
						  KFS_SIT_ENTRIES_PER_BLOCK);
	new_sit_bm_bytes = (new_sit_blks + 7U) / 8U;
	nit_bm_bytes = kfs_le32_to_cpu(cps[active_pack].nit_ver_bitmap_bytes);

	if ((uint64_t)new_sit_bm_bytes + (uint64_t)nit_bm_bytes >
	    KFS_CP_INLINE_BITMAP_BYTES) {
		fprintf(stderr,
			"resize: grown SIT/NIT bitmaps exceed inline CP space\n");
		rc = 1;
		goto out;
	}

	active_heads = kfs_le32_to_cpu(sb.active_heads);
	old_op_res = kfs_le32_to_cpu(sb.reserved_segs_op);
	new_op_res = compute_op_reserve(active_heads, new_seg_main);
	if (new_op_res < old_op_res)
		new_op_res = old_op_res;

	old_sb2_blk = kfs_sb2_blkaddr(&sb);
	new_sb2_blk = new_total_blks - 1ULL;

	printf("resize: growing %s from %" PRIu64 " -> %" PRIu64 " blocks "
	       "(Main segments %" PRIu64 " -> %" PRIu64 ", +%" PRIu64 " segs / +%" PRIu64 " MiB)\n",
	       dev_path, old_total_blks, new_total_blks,
	       old_seg_main, new_seg_main, added_segs,
	       (uint64_t)(added_segs * 2ULL));
	printf("resize: SIT blocks %u -> %u, SB2 block %" PRIu64 " -> %" PRIu64 "\n",
	       old_sit_blks, new_sit_blks, old_sb2_blk, new_sb2_blk);

	if (dry_run)
		goto out;

	/* Extend regular image file if requested via -s. */
	if (S_ISREG(st_buf.st_mode) && target_bytes > dev_bytes) {
		if (ftruncate(fd, (off_t)target_bytes) < 0) {
			fprintf(stderr, "resize: ftruncate failed: %s\n",
				strerror(errno));
			rc = 1;
			goto out;
		}
	}

	new_pack = 1 - active_pack;
	new_cp_ver = kfs_le64_to_cpu(cps[active_pack].hdr.cp_ver) + 1ULL;
	if ((int)(new_cp_ver & 1ULL) != new_pack)
		new_cp_ver++;

	sit_bm = calloc(1, new_sit_bm_bytes ? new_sit_bm_bytes : 1);
	nit_bm = calloc(1, nit_bm_bytes ? nit_bm_bytes : 1);
	if (!sit_bm || !nit_bm) {
		rc = 1;
		goto out;
	}
	{
		uint32_t old_sb_bytes = kfs_le32_to_cpu(cps[active_pack].sit_ver_bitmap_bytes);

		memcpy(sit_bm, cps[active_pack].inline_bitmaps,
		       old_sb_bytes < new_sit_bm_bytes ? old_sb_bytes : new_sit_bm_bytes);
		memcpy(nit_bm, cps[active_pack].inline_bitmaps + old_sb_bytes,
		       nit_bm_bytes);
	}

	/*
	 * 1. Clean trailing entries in the boundary SIT block (if old_seg_main
	 *    was not a multiple of 42) via inactive shadow slot.
	 */
	if ((old_seg_main % KFS_SIT_ENTRIES_PER_BLOCK) != 0) {
		uint32_t bidx = old_sit_blks - 1U;
		int old_slot = kfs_bit_test(sit_bm, bidx) ? 1 : 0;
		int new_slot = 1 - old_slot;
		uint64_t raddr = kfs_sit_blkaddr(&sb, bidx, old_slot);
		uint64_t waddr = kfs_sit_blkaddr(&sb, bidx, new_slot);
		struct kfs_sit_block sblk;

		if (kfs_read_blk(fd, raddr, &sblk) < 0 ||
		    !kfs_meta_verify(seed, &sblk, KFS_BLK_SIT, raddr)) {
			fprintf(stderr, "resize: corrupt boundary SIT block %u\n", bidx);
			rc = 1;
			goto out;
		}
		for (uint32_t j = (uint32_t)(old_seg_main % KFS_SIT_ENTRIES_PER_BLOCK);
		     j < KFS_SIT_ENTRIES_PER_BLOCK; j++) {
			memset(&sblk.entries[j], 0, sizeof(sblk.entries[j]));
			sblk.entries[j].state = KFS_SEG_FREE;
		}
		sblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		sblk.hdr.blk_addr = kfs_cpu_to_le64(waddr);
		sblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		kfs_meta_set_csum(seed, &sblk);
		if (kfs_write_blk(fd, waddr, &sblk) < 0) {
			rc = 1;
			goto out;
		}
		if (new_slot)
			kfs_bit_set(sit_bm, bidx);
		else
			kfs_bit_clear(sit_bm, bidx);
	}

	/* 2. Initialize all newly activated SIT blocks in slot 0 as KFS_SEG_FREE. */
	for (uint32_t bidx = old_sit_blks; bidx < new_sit_blks; bidx++) {
		struct kfs_sit_block sblk;
		uint64_t waddr = kfs_sit_blkaddr(&sb, bidx, 0);

		memset(&sblk, 0, sizeof(sblk));
		sblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		sblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_SIT);
		sblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		sblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		sblk.hdr.blk_addr = kfs_cpu_to_le64(waddr);
		kfs_meta_set_csum(seed, &sblk);
		if (kfs_write_blk(fd, waddr, &sblk) < 0) {
			rc = 1;
			goto out;
		}
		kfs_bit_clear(sit_bm, bidx);
	}

	/* Barrier 1: SIT blocks durable before new CP pack. */
	fsync(fd);

	/* 3. Write updated CP pack to inactive CP slot preserving active SSA blocks. */
	{
		uint64_t old_base = kfs_cp_pack_blkaddr(&sb, active_pack);
		uint64_t new_base = kfs_cp_pack_blkaddr(&sb, new_pack);
		uint32_t ssa_blks = kfs_le32_to_cpu(cps[active_pack].active_ssa_blocks);
		uint32_t pack_blks = 1U + ssa_blks + 1U;
		struct kfs_xxh64_state st;
		/*
		 * Match kernel/super.c and mkfs.kestrel: user_block_count is the
		 * full Main Area capacity; kfs_statfs() subtracts reserved_segs_op
		 * separately for f_bavail.
		 */
		uint64_t user_blks = new_seg_main * KFS_BLOCKS_PER_SEG;

		new_cp = cps[active_pack];
		new_cp.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		new_cp.hdr.blk_addr = kfs_cpu_to_le64(new_base);
		new_cp.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		new_cp.user_block_count = kfs_cpu_to_le64(user_blks);
		new_cp.free_segment_count = kfs_cpu_to_le64(
			kfs_le64_to_cpu(cps[active_pack].free_segment_count) + added_segs);
		new_cp.pack_blocks = kfs_cpu_to_le32(pack_blks);
		new_cp.sit_ver_bitmap_bytes = kfs_cpu_to_le32(new_sit_bm_bytes);
		new_cp.nit_ver_bitmap_bytes = kfs_cpu_to_le32(nit_bm_bytes);
		new_cp.orphan_blocks = 0;
		memset(new_cp.inline_bitmaps, 0, sizeof(new_cp.inline_bitmaps));
		memcpy(new_cp.inline_bitmaps, sit_bm, new_sit_bm_bytes);
		memcpy(new_cp.inline_bitmaps + new_sit_bm_bytes, nit_bm, nit_bm_bytes);
		kfs_meta_set_csum(seed, &new_cp);

		kfs_pack_csum_init(&st, seed);
		if (kfs_write_blk(fd, new_base, &new_cp) < 0) {
			rc = 1;
			goto out;
		}
		kfs_pack_csum_update(&st, &new_cp);

		for (uint32_t i = 0; i < ssa_blks; i++) {
			uint8_t sblk[KFS_BLOCK_SIZE];

			if (kfs_read_blk(fd, old_base + 1U + i, sblk) < 0 ||
			    kfs_write_blk(fd, new_base + 1U + i, sblk) < 0) {
				rc = 1;
				goto out;
			}
			kfs_pack_csum_update(&st, sblk);
		}

		fsync(fd);

		memset(&new_ftr, 0, sizeof(new_ftr));
		new_ftr.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		new_ftr.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_FTR);
		new_ftr.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		new_ftr.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		new_ftr.hdr.blk_addr = kfs_cpu_to_le64(new_base + pack_blks - 1U);
		new_ftr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		new_ftr.pack_blocks = kfs_cpu_to_le32(pack_blks);
		new_ftr.ckpt_flags = new_cp.ckpt_flags;
		new_ftr.pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&st));
		new_ftr.bitmap_blocks = 0;
		new_ftr.orphan_blocks = 0;
		kfs_meta_set_csum(seed, &new_ftr);

		if (kfs_write_blk(fd, new_base + pack_blks - 1U, &new_ftr) < 0) {
			rc = 1;
			goto out;
		}
		fsync(fd);
	}

	/* 4. Update superblock geometry and write tail SB2, then SB0 & SB1. */
	sb.total_blocks = kfs_cpu_to_le64(new_total_blks);
	sb.total_segments = kfs_cpu_to_le64(new_total_blks / KFS_BLOCKS_PER_SEG);
	sb.segment_count_main = kfs_cpu_to_le64(new_seg_main);
	sb.reserved_segs_op = kfs_cpu_to_le32(new_op_res);
	sb.csum = kfs_cpu_to_le64(kfs_sb_csum(&sb));

	if (kfs_sb_write_mirror(fd, &sb, 2) < 0) {
		fprintf(stderr, "resize: failed to write new tail SB2\n");
		rc = 1;
		goto out;
	}
	fsync(fd);

	if (kfs_sb_write_mirror(fd, &sb, 0) < 0 ||
	    kfs_sb_write_mirror(fd, &sb, 1) < 0) {
		fprintf(stderr, "resize: failed to write SB0/SB1\n");
		rc = 1;
		goto out;
	}
	fsync(fd);

	/* 5. Wipe old SB2 signature if it now falls inside the expanded Main Area. */
	if (old_sb2_blk != new_sb2_blk) {
		if (kfs_write_blk(fd, old_sb2_blk, zero_blk) < 0)
			fprintf(stderr, "resize: warning: failed to wipe old SB2\n");
		fsync(fd);
	}

	printf("resize: done (cp_ver=%" PRIu64 ", new Main Area=%" PRIu64 " segments)\n",
	       new_cp_ver, new_seg_main);

out:
	free(sit_bm);
	free(nit_bm);
	if (fd >= 0)
		close(fd);
	return rc;
}
