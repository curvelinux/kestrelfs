/* SPDX-License-Identifier: 0BSD */
/*
 * inode_unpack_validate.c - Host-side checks for shared inode unpack helpers.
 *
 * Covers S_IFMT acceptance, directory dir_depth bounds, and timestamp nsec
 * clamping used by kernel/inode.c kfs_unpack_inode().
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "kfs_format.h"

static int failures;

static void expect_true(int cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		failures++;
	}
}

static void test_mode_supported(void)
{
	static const uint32_t supported[] = {
		KFS_S_IFREG | 0644,
		KFS_S_IFDIR | 0755,
		KFS_S_IFCHR | 0600,
		KFS_S_IFBLK | 0600,
		KFS_S_IFIFO | 0644,
		KFS_S_IFSOCK | 0755,
		KFS_S_IFLNK | 0777,
		KFS_S_IFREG, /* type bits only */
		KFS_S_IFDIR | 07777, /* permission/setuid bits ignored */
	};
	static const uint32_t rejected[] = {
		0,
		0000001,
		0644, /* permission bits without a file type */
		0010000U - 1U,
		KFS_S_IFMT, /* 0170000 is not a POSIX file type */
		0030000U,
		0050000U,
		0070000U,
		0110000U,
		0130000U,
		0150000U,
		0160000U,
	};
	size_t i;

	for (i = 0; i < sizeof(supported) / sizeof(supported[0]); i++) {
		if (!kfs_inode_mode_supported(supported[i])) {
			fprintf(stderr, "FAIL: supported mode 0%o rejected\n",
				supported[i]);
			failures++;
		}
	}
	for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
		if (kfs_inode_mode_supported(rejected[i])) {
			fprintf(stderr, "FAIL: invalid mode 0%o accepted\n",
				rejected[i]);
			failures++;
		}
	}
}

static void test_dir_depth(void)
{
	uint32_t dir = KFS_S_IFDIR | 0755;
	uint32_t reg = KFS_S_IFREG | 0644;
	uint32_t lnk = KFS_S_IFLNK | 0777;

	expect_true(kfs_inode_dir_depth_valid(dir, 0),
		    "inline directory dir_depth=0 must be accepted");
	expect_true(kfs_inode_dir_depth_valid(dir, 1),
		    "MLHT directory dir_depth=1 must be accepted");
	expect_true(kfs_inode_dir_depth_valid(dir, KFS_DIR_MLHT_MAX_DEPTH),
		    "directory dir_depth at MLHT max must be accepted");
	expect_true(!kfs_inode_dir_depth_valid(dir, KFS_DIR_MLHT_MAX_DEPTH + 1U),
		    "directory dir_depth above MLHT max must be rejected");
	expect_true(!kfs_inode_dir_depth_valid(dir, KFS_DIR_MAX_DEPTH),
		    "directory dir_depth=63 exceeds kernel MLHT max");
	expect_true(!kfs_inode_dir_depth_valid(dir, 100),
		    "directory dir_depth=100 (fuzzer shift trap) must be rejected");
	expect_true(!kfs_inode_dir_depth_valid(dir, UINT32_MAX),
		    "directory dir_depth=UINT32_MAX must be rejected");

	/* Non-directories: mkfs zeros dir_depth, fsck does not require zero. */
	expect_true(kfs_inode_dir_depth_valid(reg, 0),
		    "regular file dir_depth=0 must be accepted");
	expect_true(kfs_inode_dir_depth_valid(reg, 100),
		    "non-directory dir_depth is unused and must not be rejected");
	expect_true(kfs_inode_dir_depth_valid(lnk, 7),
		    "symlink dir_depth is unused and must not be rejected");
}

static void test_nsec_clamp(void)
{
	expect_true(kfs_inode_clamp_nsec(0) == 0,
		    "nsec=0 must stay 0");
	expect_true(kfs_inode_clamp_nsec(1) == 1,
		    "nsec=1 must stay 1");
	expect_true(kfs_inode_clamp_nsec(KFS_INODE_NSEC_MAX) == KFS_INODE_NSEC_MAX,
		    "nsec=999999999 must stay in range");
	expect_true(kfs_inode_clamp_nsec(KFS_NSEC_PER_SEC) == KFS_INODE_NSEC_MAX,
		    "nsec=1000000000 must clamp to 999999999");
	expect_true(kfs_inode_clamp_nsec(KFS_NSEC_PER_SEC + 1U) == KFS_INODE_NSEC_MAX,
		    "nsec just above one second must clamp");
	expect_true(kfs_inode_clamp_nsec(UINT32_MAX) == KFS_INODE_NSEC_MAX,
		    "nsec=UINT32_MAX must clamp to 999999999");
}

int main(void)
{
	test_mode_supported();
	test_dir_depth();
	test_nsec_clamp();

	if (failures) {
		fprintf(stderr, "inode_unpack_validate: %d failure(s)\n", failures);
		return EXIT_FAILURE;
	}

	printf("inode_unpack_validate: all S_IFMT, dir_depth, and nsec checks passed\n");
	return EXIT_SUCCESS;
}
