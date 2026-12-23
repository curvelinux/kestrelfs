/* SPDX-License-Identifier: 0BSD */
/*
 * ext_sibling_walk_test.c - Host-side coverage for extent leaf sibling-hop
 * validation (cycle, non-monotonic key, empty leaf, and end-of-chain cases).
 *
 * Exercises include/kfs_format.h:kfs_ext_sibling_hop_ok() without loading the
 * kernel module. Inputs are synthetic NID/key tuples, not crafted images.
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
	/* End of chain is always accepted, even if the current leaf is empty. */
	expect(kfs_ext_sibling_hop_ok(10, KFS_INVALID_NID, 3, 40, 0, 0),
	       "end-of-chain hop accepted");
	expect(kfs_ext_sibling_hop_ok(10, KFS_INVALID_NID, 0, 0, 0, 0),
	       "end-of-chain hop from empty leaf accepted");

	/* Valid writer-side hops: distinct NIDs and strictly increasing keys. */
	expect(kfs_ext_sibling_hop_ok(10, 11, 125, 200, 4, 201),
	       "full left leaf to next sibling accepted");
	expect(kfs_ext_sibling_hop_ok(4, 99, 1, 0, 1, 1),
	       "single-extent siblings with adjacent keys accepted");
	expect(kfs_ext_sibling_hop_ok(7, 8, 2, 50, 2, 80),
	       "gapped sibling keys accepted");

	/* Cycles and identity hops fail closed. */
	expect(!kfs_ext_sibling_hop_ok(10, 10, 3, 40, 3, 41),
	       "self-cycle rejected");
	expect(!kfs_ext_sibling_hop_ok(KFS_INVALID_NID, 11, 3, 40, 3, 50),
	       "hop from invalid current NID rejected");

	/* Non-monotonic or equal keys catch A->B->A and unsorted siblings. */
	expect(!kfs_ext_sibling_hop_ok(10, 11, 3, 40, 3, 40),
	       "equal sibling keys rejected");
	expect(!kfs_ext_sibling_hop_ok(11, 10, 3, 80, 3, 10),
	       "backward sibling keys rejected");
	expect(!kfs_ext_sibling_hop_ok(10, 11, 3, 40, 3, 39),
	       "next first key before current last key rejected");

	/* Empty or oversize leaves are not valid hop endpoints. */
	expect(!kfs_ext_sibling_hop_ok(10, 11, 0, 0, 3, 50),
	       "hop from empty current leaf rejected");
	expect(!kfs_ext_sibling_hop_ok(10, 11, 3, 40, 0, 0),
	       "hop onto empty next leaf rejected");
	expect(!kfs_ext_sibling_hop_ok(10, 11, KFS_EXT_LEAF_MAX + 1, 40, 3, 50),
	       "oversize current leaf rejected");
	expect(!kfs_ext_sibling_hop_ok(10, 11, 3, 40, KFS_EXT_LEAF_MAX + 1, 50),
	       "oversize next leaf rejected");

	if (failures) {
		fprintf(stderr, "%d extent sibling-walk check(s) failed\n",
			failures);
		return 1;
	}

	printf("ext_sibling_walk_test: all checks passed\n");
	return 0;
}
