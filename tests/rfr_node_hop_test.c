/* SPDX-License-Identifier: 0BSD */
/*
 * rfr_node_hop_test.c - Host-side unit test of the RFR node-head hop policy.
 *
 * Encodes the writer invariants from kfs_alloc_from_curseg(): sequential
 * next_blkaddr inside the current node segment, or block 0 of a FREE/PREFREE
 * successor after the current segment fills. Illegal hops into SEALED/ACTIVE
 * segments must be rejected so recovery cannot wipe foreign SIT state.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "kfs_format.h"

static int g_fails;

static void expect_hop(const char *name, bool got, bool want)
{
	if (got != want) {
		fprintf(stderr, "FAIL: %s (got %d want %d)\n", name, got, want);
		g_fails++;
	}
}

int main(void)
{
	const uint64_t main_blk = 1024;
	const uint64_t nsegs = 8;
	const uint64_t seg0 = main_blk;
	const uint64_t seg1 = main_blk + KFS_BLOCKS_PER_SEG;
	const uint64_t seg2 = main_blk + (2ULL * KFS_BLOCKS_PER_SEG);
	const uint64_t last0 = seg0 + KFS_BLOCKS_PER_SEG - 1U;

	expect_hop("seq next in current node segment",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 3, seg0 + 4,
				       KFS_SEG_ACTIVE),
		   true);
	expect_hop("seq last-but-one to last block",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0 - 1U, last0,
				       KFS_SEG_ACTIVE),
		   true);
	expect_hop("intra-segment skip rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 3, seg0 + 5,
				       KFS_SEG_ACTIVE),
		   false);
	expect_hop("intra-segment backward rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 4, seg0 + 3,
				       KFS_SEG_ACTIVE),
		   false);
	expect_hop("self hop rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 4, seg0 + 4,
				       KFS_SEG_ACTIVE),
		   false);

	expect_hop("wrap last block to FREE successor block 0",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, seg1,
				       KFS_SEG_FREE),
		   true);
	expect_hop("wrap last block to PREFREE successor block 0",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, seg2,
				       KFS_SEG_PREFREE),
		   true);
	expect_hop("wrap into SEALED data segment rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, seg1,
				       KFS_SEG_SEALED),
		   false);
	expect_hop("wrap into foreign ACTIVE segment rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, seg1,
				       KFS_SEG_ACTIVE),
		   false);
	expect_hop("non-block-0 jump into FREE segment rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, seg1 + 1,
				       KFS_SEG_FREE),
		   false);
	expect_hop("wrap from non-last block rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0 - 1U, seg1,
				       KFS_SEG_FREE),
		   false);
	expect_hop("physical neighbor wrap still requires FREE/PREFREE",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, last0, last0 + 1U,
				       KFS_SEG_SEALED),
		   false);

	expect_hop("NULL next is end-of-chain, not a hop",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 3,
				       KFS_NULL_BLKADDR, KFS_SEG_FREE),
		   false);
	expect_hop("next outside Main Area rejected",
		   kfs_rfr_node_hop_ok(main_blk, nsegs, seg0 + 3,
				       main_blk - 1U, KFS_SEG_FREE),
		   false);

	expect_hop("SIT reset allowed for FREE",
		   kfs_rfr_seg_reset_ok(KFS_SEG_FREE), true);
	expect_hop("SIT reset allowed for PREFREE",
		   kfs_rfr_seg_reset_ok(KFS_SEG_PREFREE), true);
	expect_hop("SIT reset refused for SEALED",
		   kfs_rfr_seg_reset_ok(KFS_SEG_SEALED), false);
	expect_hop("SIT reset refused for ACTIVE",
		   kfs_rfr_seg_reset_ok(KFS_SEG_ACTIVE), false);

	if (g_fails) {
		fprintf(stderr, "%d RFR node-hop checks failed\n", g_fails);
		return 1;
	}
	printf("RFR node-head hop policy checks passed\n");
	return 0;
}
