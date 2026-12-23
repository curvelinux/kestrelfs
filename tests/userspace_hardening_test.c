/* SPDX-License-Identifier: 0BSD */
/*
 * userspace_hardening_test.c - Focused regressions for dump tree-walk
 * cycle/depth guards, checkpoint bitmap size caps, NIT-capacity geometry
 * checks, and initialized tune/resize diagnostics.
 *
 * Usage:
 *   userspace_hardening_test <golden.img> <dump> <fsck> <tune> <resize> <mkfs>
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <dirent.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef WIFEXITED
#define WIFEXITED(s) (((s) & 0x7f) == 0)
#endif

#include "kfs_format.h"
#include "kestrel.h"

static int g_fails;

static void fail(const char *msg)
{
	fprintf(stderr, "FAIL: %s\n", msg);
	g_fails++;
}

static void rm_rf(const char *path)
{
	struct stat st;
	DIR *dp;
	struct dirent *de;

	if (lstat(path, &st) < 0)
		return;
	if (!S_ISDIR(st.st_mode)) {
		unlink(path);
		return;
	}
	dp = opendir(path);
	if (!dp) {
		rmdir(path);
		return;
	}
	while ((de = readdir(dp)) != NULL) {
		char child[PATH_MAX];

		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >=
		    (int)sizeof(child))
			continue;
		rm_rf(child);
	}
	closedir(dp);
	rmdir(path);
}

static int copy_file(const char *src, const char *dst)
{
	int in = -1, out = -1;
	uint8_t buf[65536];
	ssize_t n;
	int rc = -1;

	in = open(src, O_RDONLY);
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out < 0)
		goto out;
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		if (write(out, buf, (size_t)n) != n)
			goto out;
	}
	if (n < 0)
		goto out;
	rc = 0;
out:
	if (in >= 0)
		close(in);
	if (out >= 0)
		close(out);
	return rc;
}

static int pread_all(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = pread(fd, p + done, len - done, off + (off_t)done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = pwrite(fd, p + done, len - done, off + (off_t)done);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int run_capture(char *const argv[], int timeout_sec,
		       char *out, size_t out_sz, int *status_out)
{
	int pipefd[2];
	pid_t pid;
	int status = 0;
	size_t got = 0;
	int timed_out = 0;

	if (pipe(pipefd) < 0)
		return -1;
	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	if (pid == 0) {
		close(pipefd[0]);
		dup2(pipefd[1], STDOUT_FILENO);
		dup2(pipefd[1], STDERR_FILENO);
		close(pipefd[1]);
		execv(argv[0], argv);
		_exit(127);
	}
	close(pipefd[1]);
	if (out && out_sz)
		out[0] = '\0';

	for (;;) {
		fd_set rfds;
		struct timeval tv;
		int rc;

		FD_ZERO(&rfds);
		FD_SET(pipefd[0], &rfds);
		tv.tv_sec = timeout_sec;
		tv.tv_usec = 0;
		rc = select(pipefd[0] + 1, &rfds, NULL, NULL, &tv);
		if (rc == 0) {
			kill(pid, SIGKILL);
			timed_out = 1;
			break;
		}
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (FD_ISSET(pipefd[0], &rfds)) {
			char tmp[512];
			ssize_t n = read(pipefd[0], tmp, sizeof(tmp));

			if (n <= 0)
				break;
			if (out && out_sz > 1 && got < out_sz - 1) {
				size_t cp = (size_t)n;

				if (cp > out_sz - 1 - got)
					cp = out_sz - 1 - got;
				memcpy(out + got, tmp, cp);
				got += cp;
				out[got] = '\0';
			}
		}
	}
	close(pipefd[0]);
	waitpid(pid, &status, 0);
	if (status_out)
		*status_out = timed_out ? 124 : status;
	return timed_out ? -1 : 0;
}

static int run_to_file(char *const argv[], int timeout_sec, const char *out_path,
		       int *status_out)
{
	int fd;
	pid_t pid;
	int status = 0;
	int elapsed_ms = 0;

	fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		return -1;
	pid = fork();
	if (pid < 0) {
		close(fd);
		return -1;
	}
	if (pid == 0) {
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		close(fd);
		execv(argv[0], argv);
		_exit(127);
	}
	close(fd);
	for (;;) {
		pid_t w = waitpid(pid, &status, WNOHANG);

		if (w == pid)
			break;
		if (w < 0 && errno != EINTR)
			return -1;
		if (elapsed_ms >= timeout_sec * 1000) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
			if (status_out)
				*status_out = 124;
			return -1;
		}
		{
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };

			nanosleep(&ts, NULL);
		}
		elapsed_ms += 50;
	}
	if (status_out)
		*status_out = status;
	return 0;
}

static bool file_contains(const char *path, const char *needle)
{
	FILE *fp = fopen(path, "r");
	char line[8192];

	if (!fp)
		return false;
	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, needle)) {
			fclose(fp);
			return true;
		}
	}
	fclose(fp);
	return false;
}

static int load_sb(const char *path, struct kfs_super_block *sb)
{
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return -1;
	if (pread_all(fd, sb, KFS_SB_SIZE, KFS_SB0_OFFSET) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

static void resign_cp_pack_fd(int fd, uint64_t csum_seed, uint64_t pack_base)
{
	struct kfs_checkpoint hdr;
	struct kfs_cp_ftr ftr;
	struct kfs_xxh64_state st;
	uint32_t pack_blks;
	uint8_t blk[KFS_BLOCK_SIZE];

	if (pread_all(fd, &hdr, sizeof(hdr),
		      (off_t)(pack_base * KFS_BLOCK_SIZE)) < 0)
		return;
	pack_blks = kfs_le32_to_cpu(hdr.pack_blocks);
	if (pack_blks < 2)
		return;
	kfs_meta_set_csum(csum_seed, &hdr);
	if (pwrite_all(fd, &hdr, sizeof(hdr),
		       (off_t)(pack_base * KFS_BLOCK_SIZE)) < 0)
		return;

	kfs_pack_csum_init(&st, csum_seed);
	for (uint32_t i = 0; i < pack_blks - 1U; i++) {
		if (pread_all(fd, blk, sizeof(blk),
			      (off_t)((pack_base + i) * KFS_BLOCK_SIZE)) < 0)
			return;
		kfs_pack_csum_update(&st, blk);
	}
	if (pread_all(fd, &ftr, sizeof(ftr),
		      (off_t)((pack_base + pack_blks - 1U) * KFS_BLOCK_SIZE)) < 0)
		return;
	ftr.cp_ver = hdr.hdr.cp_ver;
	ftr.hdr.cp_ver = hdr.hdr.cp_ver;
	ftr.pack_blocks = hdr.pack_blocks;
	ftr.ckpt_flags = hdr.ckpt_flags;
	ftr.orphan_blocks = hdr.orphan_blocks;
	ftr.pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&st));
	kfs_meta_set_csum(csum_seed, &ftr);
	(void)pwrite_all(fd, &ftr, sizeof(ftr),
			 (off_t)((pack_base + pack_blks - 1U) * KFS_BLOCK_SIZE));
}

static int mutate_bitmap_bytes(const char *path, uint32_t sit_bytes,
			       uint32_t nit_bytes, bool force_overflow_block)
{
	struct kfs_super_block sb;
	struct kfs_checkpoint hdr;
	struct kfs_cp_ftr ftr;
	uint64_t seed, pack_base;
	uint32_t pack_blks, max_pack;
	int fd;

	if (load_sb(path, &sb) < 0)
		return -1;
	seed = kfs_le64_to_cpu(sb.csum_seed);
	fd = open(path, O_RDWR);
	if (fd < 0)
		return -1;

	for (int pack = 0; pack < 2; pack++) {
		pack_base = kfs_cp_pack_blkaddr(&sb, pack);
		if (pread_all(fd, &hdr, sizeof(hdr),
			      (off_t)(pack_base * KFS_BLOCK_SIZE)) < 0) {
			close(fd);
			return -1;
		}
		pack_blks = kfs_le32_to_cpu(hdr.pack_blocks);
		max_pack = (kfs_le32_to_cpu(sb.segment_count_cp) / 2U) *
			   KFS_BLOCKS_PER_SEG;
		if (force_overflow_block) {
			if (pack_blks + 1U > max_pack ||
			    pread_all(fd, &ftr, sizeof(ftr),
				      (off_t)((pack_base + pack_blks - 1U) *
					      KFS_BLOCK_SIZE)) < 0) {
				close(fd);
				return -1;
			}
			{
				struct kfs_cp_bitmap bm;

				memset(&bm, 0, sizeof(bm));
				bm.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
				bm.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_BITMAP);
				bm.hdr.cp_ver = hdr.hdr.cp_ver;
				bm.hdr.blk_addr = kfs_cpu_to_le64(pack_base +
								  pack_blks - 1U);
				bm.bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_SIT);
				bm.byte_offset = 0;
				bm.valid_bytes = 0;
				kfs_meta_set_csum(seed, &bm);
				if (pwrite_all(fd, &ftr, sizeof(ftr),
					       (off_t)((pack_base + pack_blks) *
						       KFS_BLOCK_SIZE)) < 0 ||
				    pwrite_all(fd, &bm, sizeof(bm),
					       (off_t)((pack_base + pack_blks - 1U) *
						       KFS_BLOCK_SIZE)) < 0) {
					close(fd);
					return -1;
				}
			}
			hdr.pack_blocks = kfs_cpu_to_le32(pack_blks + 1U);
			pack_blks++;
			if (pread_all(fd, &ftr, sizeof(ftr),
				      (off_t)((pack_base + pack_blks - 1U) *
					      KFS_BLOCK_SIZE)) < 0) {
				close(fd);
				return -1;
			}
			ftr.bitmap_blocks = kfs_cpu_to_le32(
				kfs_le32_to_cpu(ftr.bitmap_blocks) + 1U);
			ftr.pack_blocks = hdr.pack_blocks;
			if (pwrite_all(fd, &ftr, sizeof(ftr),
				       (off_t)((pack_base + pack_blks - 1U) *
					       KFS_BLOCK_SIZE)) < 0) {
				close(fd);
				return -1;
			}
		}
		hdr.sit_ver_bitmap_bytes = kfs_cpu_to_le32(sit_bytes);
		hdr.nit_ver_bitmap_bytes = kfs_cpu_to_le32(nit_bytes);
		if (pwrite_all(fd, &hdr, sizeof(hdr),
			       (off_t)(pack_base * KFS_BLOCK_SIZE)) < 0) {
			close(fd);
			return -1;
		}
		resign_cp_pack_fd(fd, seed, pack_base);
	}
	close(fd);
	return 0;
}

static bool rewrite_dir_slot_to_root(uint8_t *bitmap, uint16_t nr_slots,
				    struct kfs_dir_slot *slots, uint64_t root)
{
	for (uint16_t s = 0; s < nr_slots; ) {
		uint16_t nlen, span;

		if (!kfs_bit_test(bitmap, s)) {
			s++;
			continue;
		}
		nlen = kfs_le16_to_cpu(slots[s].name_len);
		if (nlen == 0 || nlen > KFS_NAME_LEN)
			return false;
		span = kfs_name_slots(nlen);
		if (s + span > nr_slots)
			return false;
		if (slots[s].file_type == KFS_FT_DIR) {
			slots[s].ino = kfs_cpu_to_le64(root);
			return true;
		}
		s = (uint16_t)(s + span);
	}
	return false;
}

static int mutate_root_dir_cycle(const char *path)
{
	struct kfs_vol vol;
	struct kfs_nit_entry ne;
	struct kfs_inode inode;
	uint64_t root = KFS_ROOT_INO;
	uint64_t seed;
	int fd = -1;
	int ret;

	ret = kfs_vol_open(&vol, path, NULL);
	if (ret < 0)
		return ret;
	seed = vol.csum_seed;
	ret = kfs_vol_read_nit(&vol, root, &ne);
	if (ret < 0)
		goto out_close;
	ret = kfs_vol_read_inode(&vol, root, &inode);
	if (ret < 0)
		goto out_close;

	fd = open(path, O_RDWR);
	if (fd < 0) {
		ret = -1;
		goto out_close;
	}

	if (kfs_le64_to_cpu(inode.flags) & KFS_INODE_INLINE_DENTRY) {
		struct kfs_inline_dir_hdr *ih =
			(struct kfs_inline_dir_hdr *)inode.payload;
		uint16_t nr = kfs_le16_to_cpu(ih->nr_slots);
		struct kfs_dir_slot *slots =
			(struct kfs_dir_slot *)(inode.payload + sizeof(*ih));
		uint64_t blk = kfs_le64_to_cpu(ne.blk_addr);

		if (nr == 0 || nr > 158 ||
		    !rewrite_dir_slot_to_root(ih->valid_bitmap, nr, slots, root)) {
			ret = -ENOENT;
			goto out_close;
		}
		kfs_meta_set_csum(seed, &inode);
		if (pwrite_all(fd, &inode, sizeof(inode),
			       (off_t)(blk * KFS_BLOCK_SIZE)) < 0) {
			ret = -1;
			goto out_close;
		}
	} else {
		struct kfs_extent ext;
		struct kfs_dir_block dblk;
		bool found = false;
		uint64_t pblk;

		ret = kfs_vol_ext_lookup(&vol, &inode, 0, &ext, &found);
		if (ret < 0 || !found) {
			ret = ret < 0 ? ret : -ENOENT;
			goto out_close;
		}
		pblk = kfs_le64_to_cpu(ext.physical_blk);
		if (pread_all(fd, &dblk, sizeof(dblk),
			      (off_t)(pblk * KFS_BLOCK_SIZE)) < 0) {
			ret = -1;
			goto out_close;
		}
		if (!rewrite_dir_slot_to_root(dblk.valid_bitmap,
					      KFS_DIR_SLOTS_PER_BLOCK,
					      dblk.slots, root)) {
			ret = -ENOENT;
			goto out_close;
		}
		kfs_meta_set_csum(seed, &dblk);
		if (pwrite_all(fd, &dblk, sizeof(dblk),
			       (off_t)(pblk * KFS_BLOCK_SIZE)) < 0) {
			ret = -1;
			goto out_close;
		}
	}
	ret = 0;

out_close:
	if (fd >= 0)
		close(fd);
	kfs_vol_close(&vol);
	return ret;
}

static void test_geometry(const char *golden)
{
	struct kfs_super_block sb;
	char err[128];
	uint64_t slot_nids;

	if (load_sb(golden, &sb) < 0) {
		fail("cannot read golden superblock");
		return;
	}
	if (!kfs_sb_validate_geometry(&sb, 0, err, sizeof(err))) {
		fail("mkfs superblock failed geometry validation");
		return;
	}

	slot_nids = (uint64_t)kfs_nit_blocks_per_slot(&sb) *
		    KFS_NIT_ENTRIES_PER_BLOCK;
	sb.max_nid = kfs_cpu_to_le64(slot_nids);
	if (!kfs_sb_validate_geometry(&sb, 0, err, sizeof(err))) {
		fail("max_nid equal to NIT slot capacity was rejected");
		return;
	}

	sb.max_nid = kfs_cpu_to_le64(slot_nids + 1ULL);
	if (kfs_sb_validate_geometry(&sb, 0, err, sizeof(err))) {
		fail("NIT-capacity mismatch was accepted");
		return;
	}
	if (strcmp(err, "NIT slot too small for max_nid") != 0) {
		fail("NIT-capacity mismatch used unexpected diagnostic");
		return;
	}

	sb.max_nid = kfs_cpu_to_le64(UINT64_MAX);
	if (kfs_sb_validate_geometry(&sb, 0, err, sizeof(err))) {
		fail("overflowing max_nid was accepted");
		return;
	}
	printf("  [PASS] NIT-capacity geometry checks\n");
}

static void test_valid_open(const char *golden)
{
	struct kfs_vol vol;
	int ret = kfs_vol_open(&vol, golden, NULL);

	if (ret < 0) {
		fail("golden image failed kfs_vol_open");
		return;
	}
	kfs_vol_close(&vol);
	printf("  [PASS] golden image opens after bitmap caps\n");
}

static void test_bitmap_reject(const char *golden, const char *work,
			       const char *dump, const char *fsck,
			       bool overflow)
{
	char img[512];
	char out[2048];
	struct kfs_vol vol;
	int st = 0;
	uint32_t huge = 999999U;

	snprintf(img, sizeof(img), "%s/%s.img", work,
		 overflow ? "bm_overflow" : "bm_inline");
	if (copy_file(golden, img) < 0) {
		fail("copy for bitmap mutation failed");
		return;
	}
	if (mutate_bitmap_bytes(img, huge, huge, overflow) < 0) {
		fail("bitmap mutation failed");
		return;
	}
	if (kfs_vol_open(&vol, img, NULL) == 0) {
		kfs_vol_close(&vol);
		fail(overflow ? "overflow oversized bitmap pack was opened" :
				"inline oversized bitmap pack was opened");
		return;
	}

	{
		char *dargv[] = { (char *)dump, "-c", img, NULL };

		if (run_capture(dargv, 10, out, sizeof(out), &st) < 0) {
			fail("dump hung on oversized checkpoint bitmaps");
			return;
		}
	}
	{
		char *fargv[] = { (char *)fsck, "-n", "-f", img, NULL };

		if (run_capture(fargv, 10, out, sizeof(out), &st) < 0) {
			fail("fsck hung on oversized checkpoint bitmaps");
			return;
		}
	}
	printf("  [PASS] oversized %s checkpoint bitmaps rejected\n",
	       overflow ? "overflow" : "inline");
}

static void test_dump_cycle(const char *golden, const char *work,
			    const char *dump)
{
	char img[512], log[512];
	char *argv[] = { (char *)dump, "-t", img, NULL };
	int st = 0;

	snprintf(img, sizeof(img), "%s/cycle.img", work);
	snprintf(log, sizeof(log), "%s/cycle.log", work);
	if (copy_file(golden, img) < 0 || mutate_root_dir_cycle(img) < 0) {
		fail("directory cycle mutation failed");
		return;
	}
	if (run_to_file(argv, 10, log, &st) < 0) {
		fail("dump -t hung on directory cycle");
		return;
	}
	if (!file_contains(log, "CYCLE DETECTED")) {
		fail("dump -t did not report directory cycle");
		return;
	}
	printf("  [PASS] dump -t stops on directory cycle\n");
}

static int mkdir_deep(const char *root, unsigned depth)
{
	char path[PATH_MAX];
	size_t n = strlen(root);

	if (n + 3U * depth + 1U >= sizeof(path))
		return -1;
	memcpy(path, root, n);
	path[n] = '\0';
	for (unsigned i = 0; i < depth; i++) {
		path[n++] = '/';
		path[n++] = 'd';
		path[n] = '\0';
		if (mkdir(path, 0755) < 0 && errno != EEXIST)
			return -1;
	}
	return 0;
}

static void test_dump_depth(const char *work, const char *dump, const char *mkfs)
{
	char src[512], img[512], log[512], mklog[512];
	char *mkargv[] = { (char *)mkfs, "-f", "-q", "-d", src, img, NULL };
	char *dargv[] = { (char *)dump, "-t", img, NULL };
	int st = 0;
	int fd;

	snprintf(src, sizeof(src), "%s/deep_src", work);
	snprintf(img, sizeof(img), "%s/deep.img", work);
	snprintf(log, sizeof(log), "%s/deep.log", work);
	snprintf(mklog, sizeof(mklog), "%s/deep_mkfs.log", work);
	if (mkdir(src, 0755) < 0 || mkdir_deep(src, 260) < 0) {
		fail("cannot create deep directory tree");
		return;
	}
	fd = open(img, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fail("cannot create deep image");
		return;
	}
	if (ftruncate(fd, 64 * 1024 * 1024) < 0) {
		close(fd);
		fail("cannot size deep image");
		return;
	}
	close(fd);
	if (run_to_file(mkargv, 30, mklog, &st) < 0 ||
	    !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fail("mkfs of deep tree failed");
		return;
	}
	if (run_to_file(dargv, 10, log, &st) < 0) {
		fail("dump -t hung on deep directory tree");
		return;
	}
	if (!file_contains(log, "MAX DEPTH")) {
		fail("dump -t did not enforce directory depth cap");
		return;
	}
	printf("  [PASS] dump -t enforces directory depth cap\n");
}

static void test_err_init(const char *work, const char *tune, const char *resize)
{
	char junk[512];
	char out[1024];
	int fd, st = 0;
	char *targv[] = { (char *)tune, "-l", junk, NULL };
	char *rargv[] = { (char *)resize, "-n", junk, NULL };

	snprintf(junk, sizeof(junk), "%s/not_kestrel.bin", work);
	fd = open(junk, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fail("cannot create non-kestrel file");
		return;
	}
	if (ftruncate(fd, 1024 * 1024) < 0) {
		close(fd);
		fail("cannot size non-kestrel file");
		return;
	}
	close(fd);

	if (run_capture(targv, 5, out, sizeof(out), &st) < 0) {
		fail("tune hung on invalid superblock");
		return;
	}
	if (!strstr(out, "checksum mismatch")) {
		fail("tune printed uninitialized geometry error");
		fprintf(stderr, "%s\n", out);
		return;
	}
	if (run_capture(rargv, 5, out, sizeof(out), &st) < 0) {
		fail("resize hung on invalid superblock");
		return;
	}
	if (!strstr(out, "checksum mismatch")) {
		fail("resize printed uninitialized geometry error");
		fprintf(stderr, "%s\n", out);
		return;
	}
	printf("  [PASS] tune/resize initialize err[] on short-circuit checks\n");
}

int main(int argc, char **argv)
{
	const char *golden, *dump, *fsck, *tune, *resize, *mkfs;
	char work[] = "/tmp/kfs_harden.XXXXXX";

	if (argc != 7) {
		fprintf(stderr,
			"usage: %s <golden.img> <dump> <fsck> <tune> <resize> <mkfs>\n",
			argv[0]);
		return 2;
	}
	golden = argv[1];
	dump = argv[2];
	fsck = argv[3];
	tune = argv[4];
	resize = argv[5];
	mkfs = argv[6];

	if (!mkdtemp(work)) {
		perror("mkdtemp");
		return 2;
	}

	printf("=== userspace hardening regressions ===\n");
	test_geometry(golden);
	test_valid_open(golden);
	test_bitmap_reject(golden, work, dump, fsck, false);
	test_bitmap_reject(golden, work, dump, fsck, true);
	test_dump_cycle(golden, work, dump);
	test_dump_depth(work, dump, mkfs);
	test_err_init(work, tune, resize);

	rm_rf(work);

	if (g_fails) {
		fprintf(stderr, "%d hardening check(s) failed\n", g_fails);
		return 1;
	}
	printf("=== ALL USERSPACE HARDENING CHECKS PASSED ===\n");
	return 0;
}
