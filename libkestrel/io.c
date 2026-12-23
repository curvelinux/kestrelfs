/* SPDX-License-Identifier: 0BSD */
/*
 * Block device and image file I/O, zoned geometry probe, and superblock I/O.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/blkzoned.h>
#include <linux/fs.h>
#include <sys/random.h>
#endif

#include "kestrel.h"

static int dev_fd_for(const struct kfs_dev *dev, bool is_meta)
{
	if (is_meta && dev->meta_fd >= 0)
		return dev->meta_fd;
	return dev->data_fd;
}

static int probe_fd(int fd, uint64_t *bytes_out, bool *is_blk_out,
		    bool *is_zoned_out, uint64_t *zone_sz_out,
		    uint32_t *nr_zones_out, uint32_t *nr_conv_out)
{
	struct stat st;

	if (fstat(fd, &st) < 0)
		return -errno;

	*is_blk_out = S_ISBLK(st.st_mode);
	*is_zoned_out = false;
	*zone_sz_out = 0;
	*nr_zones_out = 0;
	*nr_conv_out = 0;

	if (S_ISREG(st.st_mode)) {
		*bytes_out = (uint64_t)st.st_size;
		return 0;
	}

#if defined(__linux__)
	if (S_ISBLK(st.st_mode)) {
		uint64_t sz = 0;
		uint32_t zsectors = 0;
		uint32_t nzones = 0;

		if (ioctl(fd, BLKGETSIZE64, &sz) < 0)
			return -errno;
		*bytes_out = sz;

		if (ioctl(fd, BLKGETZONESZ, &zsectors) == 0 && zsectors > 0 &&
		    ioctl(fd, BLKGETNRZONES, &nzones) == 0 && nzones > 0) {
			uint64_t zbytes = (uint64_t)zsectors * 512ULL;
			uint32_t conv = 0;
			uint64_t sector = 0;
			size_t alloc_sz = sizeof(struct blk_zone_report) +
					  64U * sizeof(struct blk_zone);
			struct blk_zone_report *rep = calloc(1, alloc_sz);

			*is_zoned_out = true;
			*zone_sz_out = zbytes;
			*nr_zones_out = nzones;

			/*
			 * Walk leading conventional zones so Topology A mkfs
			 * knows the exact conventional span available for
			 * Regions 0-4 before the first sequential zone.
			 */
			if (rep) {
				while (conv < nzones) {
					rep->sector = sector;
					rep->nr_zones = 64U;
					if (ioctl(fd, BLKREPORTZONE, rep) < 0 ||
					    rep->nr_zones == 0)
						break;
					bool hit_seq = false;
					for (uint32_t i = 0; i < rep->nr_zones; i++) {
						if (rep->zones[i].type == BLK_ZONE_TYPE_CONVENTIONAL) {
							conv++;
							sector = rep->zones[i].start +
								 rep->zones[i].len;
						} else {
							hit_seq = true;
							break;
						}
					}
					if (hit_seq)
						break;
				}
				free(rep);
			}
			*nr_conv_out = conv;
		}
		return 0;
	}
#endif
	return -EINVAL;
}

int kfs_dev_open(struct kfs_dev *dev, const char *data_path,
		 const char *meta_path, bool read_only)
{
	int flags = read_only ? O_RDONLY : O_RDWR;
	bool dummy_zoned = false;
	uint64_t dummy_zsz = 0;
	uint32_t dummy_nz = 0, dummy_nc = 0;
	int ret;

	memset(dev, 0, sizeof(*dev));
	dev->data_fd = -1;
	dev->meta_fd = -1;
	dev->read_only = read_only;

	dev->data_fd = open(data_path, flags);
	if (dev->data_fd < 0)
		return -errno;

	ret = probe_fd(dev->data_fd, &dev->data_bytes, &dev->is_blkdev,
		       &dev->is_zoned, &dev->zone_size_bytes,
		       &dev->nr_zones, &dev->nr_conv_zones);
	if (ret < 0)
		goto err;

	if (meta_path && meta_path[0] != '\0') {
		dev->meta_fd = open(meta_path, flags);
		if (dev->meta_fd < 0) {
			ret = -errno;
			goto err;
		}
		ret = probe_fd(dev->meta_fd, &dev->meta_bytes,
			       &dev->meta_is_blkdev, &dummy_zoned,
			       &dummy_zsz, &dummy_nz, &dummy_nc);
		if (ret < 0)
			goto err;
	} else {
		dev->meta_bytes = dev->data_bytes;
	}

	return 0;

err:
	kfs_dev_close(dev);
	return ret;
}

int kfs_dev_open_create(struct kfs_dev *dev, const char *data_path,
			const char *meta_path, uint64_t create_bytes)
{
	struct stat st;
	int fd;
	int ret;

	if (create_bytes > 0) {
		if (stat(data_path, &st) == 0 && S_ISBLK(st.st_mode))
			return kfs_dev_open(dev, data_path, meta_path, false);

		fd = open(data_path, O_RDWR | O_CREAT, 0644);
		if (fd < 0)
			return -errno;
		if (ftruncate(fd, (off_t)create_bytes) < 0) {
			ret = -errno;
			close(fd);
			return ret;
		}
		close(fd);
	}

	return kfs_dev_open(dev, data_path, meta_path, false);
}

void kfs_dev_close(struct kfs_dev *dev)
{
	if (!dev)
		return;
	if (dev->meta_fd >= 0) {
		close(dev->meta_fd);
		dev->meta_fd = -1;
	}
	if (dev->data_fd >= 0) {
		close(dev->data_fd);
		dev->data_fd = -1;
	}
}

int kfs_pread_all(int fd, void *buf, size_t len, uint64_t off)
{
	uint8_t *p = (uint8_t *)buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = pread(fd, p + done, len - done,
				  (off_t)(off + done));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		done += (size_t)n;
	}
	return 0;
}

int kfs_pwrite_all(int fd, const void *buf, size_t len, uint64_t off)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t done = 0;

	while (done < len) {
		ssize_t n = pwrite(fd, p + done, len - done,
				   (off_t)(off + done));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (n == 0)
			return -EIO;
		done += (size_t)n;
	}
	return 0;
}

int kfs_read_blk(int fd, uint64_t blkaddr, void *buf)
{
	return kfs_pread_all(fd, buf, KFS_BLOCK_SIZE,
			     blkaddr << KFS_BLOCK_SHIFT);
}

int kfs_write_blk(int fd, uint64_t blkaddr, const void *buf)
{
	return kfs_pwrite_all(fd, buf, KFS_BLOCK_SIZE,
			      blkaddr << KFS_BLOCK_SHIFT);
}

int kfs_dev_size(int fd, uint64_t *bytes_out)
{
	struct stat st;

	if (fstat(fd, &st) < 0)
		return -errno;

	if (S_ISREG(st.st_mode)) {
		*bytes_out = (uint64_t)st.st_size;
		return 0;
	}
#if defined(__linux__) && defined(BLKGETSIZE64)
	if (S_ISBLK(st.st_mode)) {
		uint64_t sz = 0;

		if (ioctl(fd, BLKGETSIZE64, &sz) < 0)
			return -errno;
		*bytes_out = sz;
		return 0;
	}
#endif
	return -EINVAL;
}

int kfs_dev_pread(const struct kfs_dev *dev, bool is_meta,
		  void *buf, size_t len, uint64_t off)
{
	return kfs_pread_all(dev_fd_for(dev, is_meta), buf, len, off);
}

int kfs_dev_pwrite(const struct kfs_dev *dev, bool is_meta,
		   const void *buf, size_t len, uint64_t off)
{
	if (dev->read_only)
		return -EROFS;
	return kfs_pwrite_all(dev_fd_for(dev, is_meta), buf, len, off);
}

int kfs_dev_read_blk(const struct kfs_dev *dev, bool is_meta,
		     uint64_t blkaddr, void *buf)
{
	return kfs_dev_pread(dev, is_meta, buf, KFS_BLOCK_SIZE,
			     blkaddr << KFS_BLOCK_SHIFT);
}

int kfs_dev_write_blk(const struct kfs_dev *dev, bool is_meta,
		      uint64_t blkaddr, const void *buf)
{
	return kfs_dev_pwrite(dev, is_meta, buf, KFS_BLOCK_SIZE,
			      blkaddr << KFS_BLOCK_SHIFT);
}

int kfs_dev_sync(const struct kfs_dev *dev)
{
	if (dev->read_only)
		return 0;
	if (dev->meta_fd >= 0 && fsync(dev->meta_fd) < 0)
		return -errno;
	if (dev->data_fd >= 0 && fsync(dev->data_fd) < 0)
		return -errno;
	return 0;
}

int kfs_dev_discard(const struct kfs_dev *dev, bool is_meta,
		    uint64_t start_bytes, uint64_t len_bytes)
{
#if defined(__linux__) && defined(BLKDISCARD)
	bool blk = is_meta && dev->meta_fd >= 0 ?
		   dev->meta_is_blkdev : dev->is_blkdev;
	uint64_t range[2] = { start_bytes, len_bytes };

	if (!blk || len_bytes == 0 || dev->read_only)
		return 0;
	if (ioctl(dev_fd_for(dev, is_meta), BLKDISCARD, range) < 0)
		return -errno;
	return 0;
#else
	(void)dev;
	(void)is_meta;
	(void)start_bytes;
	(void)len_bytes;
	return 0;
#endif
}

static bool sb_basic_sanity(const struct kfs_super_block *sb)
{
	if (kfs_le32_to_cpu(sb->magic) != KFS_MAGIC_SB)
		return false;
	if (kfs_le16_to_cpu(sb->major_ver) != KFS_FORMAT_MAJOR_VER)
		return false;
	if (kfs_le32_to_cpu(sb->log_blocksize) != KFS_BLOCK_SHIFT)
		return false;
	if (kfs_le32_to_cpu(sb->log_blocks_per_seg) != KFS_BLOCKS_PER_SEG_SHIFT)
		return false;
	if (kfs_le32_to_cpu(sb->csum_type) != KFS_CSUM_XXH64_CRC32C)
		return false;
	return kfs_sb_verify_csum(sb);
}

int kfs_sb_read_slot(const struct kfs_dev *dev, int slot,
		     struct kfs_super_block *sb_out)
{
	uint64_t off;
	bool is_meta = true;
	int ret;

	switch (slot) {
	case 0:
		off = KFS_SB0_OFFSET;
		break;
	case 1:
		off = KFS_SB1_OFFSET;
		break;
	case 2:
		/* Tail mirror lives in the final 4 KiB block of data_fd. */
		is_meta = false;
		if (dev->data_bytes < KFS_BLOCK_SIZE * 2ULL)
			return -EINVAL;
		off = ((dev->data_bytes / KFS_BLOCK_SIZE) - 1ULL) *
		      KFS_BLOCK_SIZE;
		break;
	default:
		return -EINVAL;
	}

	ret = kfs_dev_pread(dev, is_meta, sb_out, KFS_SB_SIZE, off);
	if (ret < 0)
		return ret;
	if (!sb_basic_sanity(sb_out))
		return -EUCLEAN;
	return 0;
}

int kfs_sb_read_best(const struct kfs_dev *dev, struct kfs_super_block *sb_out,
		     int *slot_used)
{
	int last_err = -EUCLEAN;

	for (int slot = 0; slot < 3; slot++) {
		int ret = kfs_sb_read_slot(dev, slot, sb_out);
		if (ret == 0) {
			if (slot_used)
				*slot_used = slot;
			return 0;
		}
		last_err = ret;
	}
	return last_err;
}

int kfs_sb_write_all(const struct kfs_dev *dev,
		     const struct kfs_super_block *sb)
{
	uint8_t blk0[KFS_BLOCK_SIZE];
	uint8_t blk1[KFS_BLOCK_SIZE];
	uint64_t incompat = kfs_le64_to_cpu(sb->feature_incompat);
	int ret;

	memset(blk0, 0, sizeof(blk0));
	memset(blk1, 0, sizeof(blk1));
	memcpy(blk0 + KFS_SB0_OFFSET, sb, KFS_SB_SIZE);
	memcpy(blk1, sb, KFS_SB_SIZE);

	ret = kfs_dev_write_blk(dev, true, 0, blk0);
	if (ret < 0)
		return ret;
	ret = kfs_dev_write_blk(dev, true, 1, blk1);
	if (ret < 0)
		return ret;

	/* Conventional volumes mirror SB2 into the final 4 KiB block. */
	if (!(incompat & KFS_FEAT_INCOMPAT_ZONED)) {
		uint64_t total_blks = kfs_le64_to_cpu(sb->total_blocks);
		if (total_blks >= 2) {
			ret = kfs_dev_write_blk(dev, false, total_blks - 1ULL,
						blk1);
			if (ret < 0)
				return ret;
		}
	}
	return 0;
}

int kfs_random_bytes(void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	size_t done = 0;

#if defined(__linux__)
	while (done < len) {
		ssize_t n = getrandom(p + done, len - done, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		done += (size_t)n;
	}
	if (done == len)
		return 0;
#endif
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return -errno;
	while (done < len) {
		ssize_t n = read(fd, p + done, len - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			int err = -errno;
			close(fd);
			return err;
		}
		if (n == 0) {
			close(fd);
			return -EIO;
		}
		done += (size_t)n;
	}
	close(fd);
	return 0;
}

int kfs_uuid_generate(uint8_t uuid[16])
{
	int ret = kfs_random_bytes(uuid, 16);
	if (ret < 0)
		return ret;
	/* RFC 4122 version 4, variant 1. */
	uuid[6] = (uint8_t)((uuid[6] & 0x0FU) | 0x40U);
	uuid[8] = (uint8_t)((uuid[8] & 0x3FU) | 0x80U);
	return 0;
}

void kfs_uuid_format(const uint8_t uuid[16], char out[37])
{
	snprintf(out, 37,
		 "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
		 "%02x%02x%02x%02x%02x%02x",
		 uuid[0], uuid[1], uuid[2], uuid[3],
		 uuid[4], uuid[5], uuid[6], uuid[7],
		 uuid[8], uuid[9], uuid[10], uuid[11],
		 uuid[12], uuid[13], uuid[14], uuid[15]);
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

int kfs_uuid_parse(const char *str, uint8_t uuid[16])
{
	size_t idx = 0;

	const char *p;

	if (!str)
		return -EINVAL;

	for (p = str; *p && idx < 16; ) {
		if (*p == '-') {
			p++;
			continue;
		}
		int hi = hex_nibble(p[0]);
		int lo = p[1] ? hex_nibble(p[1]) : -1;
		if (hi < 0 || lo < 0)
			return -EINVAL;
		uuid[idx++] = (uint8_t)((hi << 4) | lo);
		p += 2;
	}
	return (idx == 16 && *p == '\0') ? 0 : -EINVAL;
}

bool kfs_sb_has_tail_mirror(const struct kfs_super_block *sb)
{
	uint64_t incompat = kfs_le64_to_cpu(sb->feature_incompat);
	uint64_t total_blks = kfs_le64_to_cpu(sb->total_blocks);
	uint64_t main_end = kfs_le64_to_cpu(sb->main_blkaddr) +
			    kfs_le64_to_cpu(sb->segment_count_main) *
			    KFS_BLOCKS_PER_SEG;

	if (incompat & (KFS_FEAT_INCOMPAT_ZONED | KFS_FEAT_INCOMPAT_COMPDEV))
		return false;
	return total_blks > main_end;
}

uint64_t kfs_sb2_blkaddr(const struct kfs_super_block *sb)
{
	return kfs_le64_to_cpu(sb->total_blocks) - 1ULL;
}

int kfs_sb_write_mirror(int fd, const struct kfs_super_block *sb, int mirror)
{
	if (mirror == 0)
		return kfs_pwrite_all(fd, sb, KFS_SB_SIZE, KFS_SB0_OFFSET);
	if (mirror == 1)
		return kfs_pwrite_all(fd, sb, KFS_SB_SIZE, KFS_SB1_OFFSET);
	if (mirror == 2) {
		uint8_t blk[KFS_BLOCK_SIZE];

		memset(blk, 0, sizeof(blk));
		memcpy(blk, sb, KFS_SB_SIZE);
		return kfs_write_blk(fd, kfs_sb2_blkaddr(sb), blk);
	}
	return -EINVAL;
}

static void set_sb_err(char *buf, size_t len, const char *msg)
{
	if (buf && len > 0)
		snprintf(buf, len, "%s", msg);
}

bool kfs_sb_validate_geometry(const struct kfs_super_block *sb,
			      uint64_t dev_bytes, char *errbuf, size_t errlen)
{
	uint64_t total_blks, cp_blk, sit_blk, nit_blk, ssa_blk, main_blk;
	uint64_t seg_main, req_sit_blks, req_ssa_blks;
	uint32_t seg_cp, seg_sit, seg_nit, seg_ssa, heads, csum_type;
	uint64_t incompat, ro_compat;

	if (kfs_le32_to_cpu(sb->magic) != KFS_MAGIC_SB) {
		set_sb_err(errbuf, errlen, "bad superblock magic");
		return false;
	}
	if (kfs_le16_to_cpu(sb->major_ver) != KFS_FORMAT_MAJOR_VER) {
		set_sb_err(errbuf, errlen, "unsupported major format version");
		return false;
	}
	if (kfs_le32_to_cpu(sb->log_blocksize) != KFS_BLOCK_SHIFT ||
	    kfs_le32_to_cpu(sb->log_blocks_per_seg) != KFS_BLOCKS_PER_SEG_SHIFT) {
		set_sb_err(errbuf, errlen, "unsupported block/segment shift");
		return false;
	}
	if (kfs_le32_to_cpu(sb->segs_per_sec) == 0 ||
	    kfs_le32_to_cpu(sb->secs_per_zone) == 0) {
		set_sb_err(errbuf, errlen, "zero segs_per_sec or secs_per_zone");
		return false;
	}

	incompat = kfs_le64_to_cpu(sb->feature_incompat);
	if (incompat & ~KFS_FEAT_INCOMPAT_SUPP) {
		set_sb_err(errbuf, errlen, "unsupported incompatible feature bits");
		return false;
	}
	ro_compat = kfs_le64_to_cpu(sb->feature_ro_compat);
	if (ro_compat & ~KFS_FEAT_RO_COMPAT_SUPP) {
		set_sb_err(errbuf, errlen, "unsupported ro_compat feature bits");
		return false;
	}

	csum_type = kfs_le32_to_cpu(sb->csum_type);
	if (csum_type != KFS_CSUM_XXH64_CRC32C) {
		set_sb_err(errbuf, errlen, "unsupported checksum algorithm");
		return false;
	}

	heads = kfs_le32_to_cpu(sb->active_heads);
	if (heads != 2 && heads != 4 && heads != 6) {
		set_sb_err(errbuf, errlen, "active_heads must be 2, 4, or 6");
		return false;
	}

	total_blks = kfs_le64_to_cpu(sb->total_blocks);
	cp_blk = kfs_le64_to_cpu(sb->cp_blkaddr);
	sit_blk = kfs_le64_to_cpu(sb->sit_blkaddr);
	nit_blk = kfs_le64_to_cpu(sb->nit_blkaddr);
	ssa_blk = kfs_le64_to_cpu(sb->ssa_blkaddr);
	main_blk = kfs_le64_to_cpu(sb->main_blkaddr);

	seg_cp = kfs_le32_to_cpu(sb->segment_count_cp);
	seg_sit = kfs_le32_to_cpu(sb->segment_count_sit);
	seg_nit = kfs_le32_to_cpu(sb->segment_count_nit);
	seg_ssa = kfs_le32_to_cpu(sb->segment_count_ssa);
	seg_main = kfs_le64_to_cpu(sb->segment_count_main);

	if (seg_cp < KFS_MIN_CP_SEGS || (seg_cp & 1U)) {
		set_sb_err(errbuf, errlen, "segment_count_cp must be even and >= 4");
		return false;
	}
	if (seg_sit < 2 || (seg_sit & 1U)) {
		set_sb_err(errbuf, errlen, "segment_count_sit must be even and >= 2");
		return false;
	}
	if (seg_nit < 2 || (seg_nit & 1U)) {
		set_sb_err(errbuf, errlen, "segment_count_nit must be even and >= 2");
		return false;
	}
	if (seg_ssa == 0 || seg_main == 0) {
		set_sb_err(errbuf, errlen, "zero SSA or Main segment count");
		return false;
	}

	if (!(incompat & KFS_FEAT_INCOMPAT_COMPDEV)) {
		if (cp_blk < KFS_BLOCKS_PER_SEG ||
		    sit_blk < cp_blk + (uint64_t)seg_cp * KFS_BLOCKS_PER_SEG ||
		    nit_blk < sit_blk + (uint64_t)seg_sit * KFS_BLOCKS_PER_SEG ||
		    ssa_blk < nit_blk + (uint64_t)seg_nit * KFS_BLOCKS_PER_SEG ||
		    main_blk < ssa_blk + (uint64_t)seg_ssa * KFS_BLOCKS_PER_SEG) {
			set_sb_err(errbuf, errlen, "overlapping metadata regions");
			return false;
		}
		if (main_blk + seg_main * KFS_BLOCKS_PER_SEG > total_blks) {
			set_sb_err(errbuf, errlen, "Main Area exceeds total_blocks");
			return false;
		}
	}

	if (dev_bytes > 0 && total_blks > (dev_bytes >> KFS_BLOCK_SHIFT)) {
		set_sb_err(errbuf, errlen, "total_blocks exceeds device size");
		return false;
	}

	req_sit_blks = kfs_div_round_up(seg_main, KFS_SIT_ENTRIES_PER_BLOCK);
	if (req_sit_blks > (uint64_t)(seg_sit / 2U) * KFS_BLOCKS_PER_SEG) {
		set_sb_err(errbuf, errlen, "SIT slot too small for segment_count_main");
		return false;
	}
	req_ssa_blks = seg_main * KFS_SSA_BLOCKS_PER_SEG;
	if (req_ssa_blks > (uint64_t)seg_ssa * KFS_BLOCKS_PER_SEG) {
		set_sb_err(errbuf, errlen, "SSA region too small for segment_count_main");
		return false;
	}

	if (kfs_le64_to_cpu(sb->root_ino) != KFS_ROOT_INO ||
	    kfs_le64_to_cpu(sb->meta_ino) != KFS_META_INO) {
		set_sb_err(errbuf, errlen, "unexpected root_ino or meta_ino");
		return false;
	}
	if (kfs_le64_to_cpu(sb->max_nid) < KFS_FIRST_FREE_NID) {
		set_sb_err(errbuf, errlen, "max_nid below KFS_FIRST_FREE_NID");
		return false;
	}
	{
		uint64_t max_nid = kfs_le64_to_cpu(sb->max_nid);
		uint64_t nit_slot_blks =
			(uint64_t)(seg_nit / 2U) * KFS_BLOCKS_PER_SEG;
		uint64_t req_nit_blks;

		/* Overflow-safe DIV_ROUND_UP(max_nid, 168) vs one NIT slot. */
		if (max_nid > UINT64_MAX - (KFS_NIT_ENTRIES_PER_BLOCK - 1ULL)) {
			set_sb_err(errbuf, errlen, "max_nid overflow computing NIT blocks");
			return false;
		}
		req_nit_blks = kfs_div_round_up(max_nid, KFS_NIT_ENTRIES_PER_BLOCK);
		if (req_nit_blks > nit_slot_blks) {
			set_sb_err(errbuf, errlen, "NIT slot too small for max_nid");
			return false;
		}
	}

	return true;
}

bool kfs_valid_utf8_name(const uint8_t *s, size_t len)
{
	size_t i = 0;

	if (len == 0 || len > KFS_NAME_LEN)
		return false;

	while (i < len) {
		uint8_t c = s[i];

		if (c == 0 || c == '/')
			return false;
		if (c < 0x80U) {
			i++;
			continue;
		}
		if ((c & 0xE0U) == 0xC0U) {
			uint32_t cp;

			if (i + 1 >= len || (s[i + 1] & 0xC0U) != 0x80U)
				return false;
			cp = ((uint32_t)(c & 0x1FU) << 6) | (s[i + 1] & 0x3FU);
			if (cp < 0x80U)
				return false;
			i += 2;
		} else if ((c & 0xF0U) == 0xE0U) {
			uint32_t cp;

			if (i + 2 >= len ||
			    (s[i + 1] & 0xC0U) != 0x80U ||
			    (s[i + 2] & 0xC0U) != 0x80U)
				return false;
			cp = ((uint32_t)(c & 0x0FU) << 12) |
			     ((uint32_t)(s[i + 1] & 0x3FU) << 6) |
			     (s[i + 2] & 0x3FU);
			if (cp < 0x800U || (cp >= 0xD800U && cp <= 0xDFFFU))
				return false;
			i += 3;
		} else if ((c & 0xF8U) == 0xF0U) {
			uint32_t cp;

			if (i + 3 >= len ||
			    (s[i + 1] & 0xC0U) != 0x80U ||
			    (s[i + 2] & 0xC0U) != 0x80U ||
			    (s[i + 3] & 0xC0U) != 0x80U)
				return false;
			cp = ((uint32_t)(c & 0x07U) << 18) |
			     ((uint32_t)(s[i + 1] & 0x3FU) << 12) |
			     ((uint32_t)(s[i + 2] & 0x3FU) << 6) |
			     (s[i + 3] & 0x3FU);
			if (cp < 0x10000U || cp > 0x10FFFFU)
				return false;
			i += 4;
		} else {
			return false;
		}
	}
	return true;
}

uint8_t kfs_mode_to_ftype(uint32_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return KFS_FT_REG_FILE;
	case S_IFDIR:  return KFS_FT_DIR;
	case S_IFCHR:  return KFS_FT_CHRDEV;
	case S_IFBLK:  return KFS_FT_BLKDEV;
	case S_IFIFO:  return KFS_FT_FIFO;
	case S_IFSOCK: return KFS_FT_SOCK;
	case S_IFLNK:  return KFS_FT_SYMLINK;
	default:       return KFS_FT_UNKNOWN;
	}
}
