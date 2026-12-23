/* SPDX-License-Identifier: 0BSD */
/*
 * ext_validate_test.c - Host-side regression coverage for on-disk extent
 * mapping validation (len, wraparound, and Main Area bounds).
 *
 * Exercises include/kfs_format.h:kfs_extent_mapping_ok() without loading the
 * kernel module. Hole sentinels are intentionally out of scope: lookup
 * synthesizes KFS_NULL_BLKADDR holes and never stores them as extents.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "kfs_format.h"

static int failures;

static void expect(bool cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		failures++;
	}
}

int main(void)
{
	const uint64_t main_blkaddr = 1024;
	const uint64_t main_segs = 8;
	const uint64_t main_blocks = main_segs << KFS_BLOCKS_PER_SEG_SHIFT;
	const uint64_t main_end = main_blkaddr + main_blocks;
	const uint64_t first_main = main_blkaddr;
	const uint64_t last_main = main_end - 1;

	/* Valid mapped and unwritten extents inside the Main Area. */
	expect(kfs_extent_mapping_ok(0, first_main, 1, 0,
				     main_blkaddr, main_segs),
	       "single-block mapped extent at Main Area start");
	expect(kfs_extent_mapping_ok(10, last_main, 1, KFS_EXT_UNWRITTEN,
				     main_blkaddr, main_segs),
	       "single-block unwritten extent at Main Area end");
	expect(kfs_extent_mapping_ok(0, first_main, 16, 0,
				     main_blkaddr, main_segs),
	       "multi-block mapped extent inside Main Area");
	expect(kfs_extent_mapping_ok(0, first_main, KFS_CSUM_PER_BLOCK,
				     KFS_EXT_CSUM_VALID,
				     main_blkaddr, main_segs),
	       "checksummed extent at format maximum 1008");
	expect(KFS_EXT_MAX_LEN_NOCSUM > KFS_CSUM_PER_BLOCK,
	       "nocsum maximum is larger than the csum cap");
	expect(kfs_extent_mapping_ok(0, first_main, KFS_EXT_MAX_LEN_NOCSUM, 0,
				     main_blkaddr,
				     ((first_main + KFS_EXT_MAX_LEN_NOCSUM -
				       main_blkaddr) +
				      KFS_BLOCKS_PER_SEG - 1) /
				     KFS_BLOCKS_PER_SEG),
	       "unchecksummed extent at KFS_EXT_MAX_LEN_NOCSUM");

	/* Length bounds: zero and over-maximum fail closed. */
	expect(!kfs_extent_mapping_ok(0, first_main, 0, 0,
				      main_blkaddr, main_segs),
	       "zero-length extent rejected");
	expect(!kfs_extent_mapping_ok(0, first_main, KFS_CSUM_PER_BLOCK + 1,
				      KFS_EXT_CSUM_VALID,
				      main_blkaddr, main_segs),
	       "checksummed length 1009 rejected");
	expect(!kfs_extent_mapping_ok(0, first_main,
				      KFS_EXT_MAX_LEN_NOCSUM + 1, 0,
				      main_blkaddr, main_segs),
	       "nocsum length above KFS_EXT_MAX_LEN_NOCSUM rejected");

	/* 64-bit wraparound of logical_blk + len and physical_blk + len. */
	expect(!kfs_extent_mapping_ok(~(uint64_t)0 - 2, first_main, 8, 0,
				      main_blkaddr, main_segs),
	       "logical_blk + len wraparound rejected");
	expect(!kfs_extent_mapping_ok(0, ~(uint64_t)0 - 2, 8, 0,
				      main_blkaddr, main_segs),
	       "physical_blk + len wraparound rejected");

	/* Physical ranges that leave the Main Area, including metadata. */
	expect(!kfs_extent_mapping_ok(0, 0, 1, 0, main_blkaddr, main_segs),
	       "physical_blk 0 (Regions 0-4 / NULL sentinel) rejected");
	expect(!kfs_extent_mapping_ok(0, main_blkaddr - 1, 1, 0,
				      main_blkaddr, main_segs),
	       "physical_blk immediately before Main Area rejected");
	expect(!kfs_extent_mapping_ok(0, last_main, 2, 0,
				      main_blkaddr, main_segs),
	       "extent whose last block walks past Main Area rejected");
	expect(!kfs_extent_mapping_ok(0, main_end, 1, 0,
				      main_blkaddr, main_segs),
	       "physical_blk at Main Area end rejected");
	expect(kfs_extent_mapping_ok(0, first_main, 4, KFS_EXT_UNWRITTEN,
				     main_blkaddr, main_segs),
	       "valid unwritten extent inside Main Area accepted");
	expect(!kfs_extent_mapping_ok(0, main_blkaddr - 4, 4,
				      KFS_EXT_UNWRITTEN,
				      main_blkaddr, main_segs),
	       "unwritten extent pointing at metadata rejected");

	if (failures) {
		fprintf(stderr, "%d extent validation check(s) failed\n",
			failures);
		return 1;
	}

	printf("ext_validate_test: all checks passed\n");
	return 0;
}
