/* SPDX-License-Identifier: 0BSD */
/*
 * nid_index_bounds.c - Host-side checks that 48-bit NIDs fit only in
 * 64-bit unsigned long / pgoff_t indices, and that 32-bit truncation
 * would alias distinct Node IDs.
 *
 * These tests exercise include/kfs_format.h helpers used by the kernel
 * mount, nit_xa, and node-cache guards. No crafted filesystem images.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "kfs_format.h"

static int failures;

static void expect_true(const char *name, bool cond)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", name);
		failures++;
	}
}

static void expect_false(const char *name, bool cond)
{
	expect_true(name, !cond);
}

int main(void)
{
	const unsigned int host_bits = (unsigned int)(sizeof(unsigned long) * 8U);
	const uint64_t max_48 = KFS_NID_MASK;
	const uint64_t first_32_overflow = 1ULL << 32;
	const uint64_t last_32 = 0xFFFFFFFFULL;

	printf("host sizeof(unsigned long)=%zu BITS=%u\n",
	       sizeof(unsigned long), host_bits);
	printf("KFS_NID_MASK=0x%llx (48-bit)\n",
	       (unsigned long long)max_48);

	expect_true("48-bit NID width exceeds 32-bit index",
		    max_48 > last_32);
	expect_true("48-bit NID fits in 64-bit index",
		    kfs_nid_fits_index_bits(max_48, 64U));
	expect_false("48-bit NID does not fit in 32-bit index",
		     kfs_nid_fits_index_bits(max_48, 32U));
	expect_true("NID 2^32-1 fits in 32-bit index",
		    kfs_nid_fits_index_bits(last_32, 32U));
	expect_false("NID 2^32 does not fit in 32-bit index",
		     kfs_nid_fits_index_bits(first_32_overflow, 32U));
	expect_true("NID 2^32 fits in 64-bit index",
		    kfs_nid_fits_index_bits(first_32_overflow, 64U));

	expect_true("root ino fits 32-bit and 64-bit indices",
		    kfs_nid_fits_index_bits(KFS_ROOT_INO, 32U) &&
		    kfs_nid_fits_index_bits(KFS_ROOT_INO, 64U));

	expect_false("invalid index width 0 rejected",
		     kfs_nid_fits_index_bits(KFS_ROOT_INO, 0U));
	expect_false("invalid index width 65 rejected",
		     kfs_nid_fits_index_bits(KFS_ROOT_INO, 65U));

	/* max_nid is exclusive: highest NID is max_nid-1. */
	expect_true("max_nid 2^32 keeps highest NID inside 32-bit index",
		    kfs_max_nid_fits_index_bits(first_32_overflow, 32U));
	expect_false("max_nid 2^32+1 overflows 32-bit index",
		     kfs_max_nid_fits_index_bits(first_32_overflow + 1ULL, 32U));
	expect_true("max_nid covering 48-bit NIDs fits 64-bit index",
		    kfs_max_nid_fits_index_bits(max_48, 64U));
	expect_false("max_nid covering 48-bit NIDs overflows 32-bit index",
		     kfs_max_nid_fits_index_bits(max_48, 32U));
	expect_false("max_nid at FIRST_FREE_NID rejected",
		     kfs_max_nid_fits_index_bits(KFS_FIRST_FREE_NID, 64U));

	expect_true("host unsigned long width is 32 or 64",
		    host_bits == 32U || host_bits == 64U);
	expect_true("48-bit NID fits host index iff host long is 64-bit",
		    kfs_nid_fits_index_bits(max_48, host_bits) ==
		    (host_bits >= 64U));
	expect_true("this host can represent kernel 64-bit NID indices",
		    host_bits >= 64U && sizeof(unsigned long) >= 8U);

	if (failures) {
		fprintf(stderr, "%d NID index bound check(s) failed\n",
			failures);
		return EXIT_FAILURE;
	}

	printf("nid_index_bounds: all checks passed\n");
	return EXIT_SUCCESS;
}
