/* SPDX-License-Identifier: 0BSD */
/*
 * fsck.kestrel — Deterministic 5-pass KestrelFS checker and repairer.
 *
 * Pass 0: Validate & heal SB0/SB1/SB2 mirrors; select highest valid CP pack;
 *         verify shadow SIT/NIT blocks; walk HOT_NODE/WARM_NODE RFR chains,
 *         replaying complete committed tx_id transactions and discarding torn
 *         ones.
 * Pass 1: Audit every live NIT entry, generation tag, and KFS_BLK_INODE
 *         header/bounds; reclaim CP_ORPHAN inodes; replay RFR dentry records.
 * Pass 2: Walk inline & 3-level extent B+trees, KFS_BLK_CSUM, and
 *         KFS_BLK_XATTR; maintain a 2-bit per-block Main Area claim bitmap
 *         (free / claimed-once / duplicate / bad); verify data CRC32C under
 *         --verify-data; prune orphaned metadata nodes.
 * Pass 3: Walk inline & SipHash MLHT directory graph from root_ino (3),
 *         detect cycles, validate UTF-8/hashes/file_type, recompute exact
 *         nlink, and reconnect unreachable live inodes to /lost+found.
 * Pass 4: Compare reconstructed SIT validity bitmaps, Region 4 sealed SSA,
 *         and CP counters against media; in repair mode rewrite shadow
 *         NIT/SIT, sealed SSA, and commit a fresh clean Checkpoint clearing
 *         FSCK_NEEDED / ERROR flags.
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
#include <time.h>
#include <unistd.h>

#include "kestrel.h"

/* Standard fsck exit status bitmask. */
#define FSCK_EXIT_OK		0
#define FSCK_EXIT_FIXED		1
#define FSCK_EXIT_UNCORRECTED	4
#define FSCK_EXIT_OPERR		8

/* 2-bit Main Area physical block claim states. */
#define CLAIM_FREE		0U
#define CLAIM_ONCE		1U
#define CLAIM_DUP		2U
#define CLAIM_BAD		3U

struct fsck_opts {
	bool	readonly;	/* -n */
	bool	repair;		/* -y or -p */
	bool	preen;		/* -p */
	bool	force;		/* -f */
	bool	verify_data;	/* --verify-data / -D */
	bool	verbose;	/* -v */
	const char *meta_dev;	/* --meta-dev */
	const char *dev_path;
};

struct nit_rec {
	uint64_t	nid;
	uint64_t	ino;
	uint64_t	blk_addr;
	uint32_t	gen;
	uint32_t	flags;
	uint16_t	blk_type;
	uint8_t		occupied;
	uint8_t		referenced;	/* Seen by owner inode in Pass 2 */
	uint8_t		dirty;
};

struct ext_span {
	uint64_t	lblk;
	uint64_t	pblk;
	uint32_t	len;
};

struct inode_rec {
	uint64_t	ino;
	uint64_t	blk_addr;
	struct kfs_inode raw;
	uint64_t	actual_blocks;
	uint64_t	discovered_parent;
	uint32_t	calc_nlink;
	uint8_t		visit_state;	/* 0=unvisited, 1=visiting, 2=done */
	uint8_t		orphan_listed;
	uint8_t		dirty;
	uint8_t		dead;		/* Dropped/reclaimed */
	uint8_t		occupied;
	/* Directory MLHT logical->physical extents captured during Pass 2. */
	struct ext_span	*dir_exts;
	size_t		dir_ext_cnt;
	size_t		dir_ext_cap;
};

struct rfr_blk {
	uint64_t	blkaddr;
	uint64_t	tx_id;
	uint32_t	tx_seq;
	uint32_t	tx_total;
	uint16_t	blk_type;
	uint16_t	flags;
	uint8_t		data[KFS_BLOCK_SIZE];
};

struct rfr_tx {
	uint64_t	tx_id;
	uint32_t	tx_total;
	bool		has_commit;
	bool		malformed;
	struct rfr_blk	**blks;
	size_t		cnt;
	size_t		cap;
};

struct fsck_ctx {
	int			fd;		/* Main Area (and Regions 0..4 unless COMPDEV) */
	int			meta_fd;	/* Regions 0..4 */
	uint64_t		dev_bytes;
	uint64_t		meta_bytes;
	struct fsck_opts	opts;

	struct kfs_super_block	sb;
	struct kfs_checkpoint	cp;
	int			active_cp_pack;
	uint64_t		cp_ver;
	uint64_t		last_tx_id;

	/* Cached geometry in CPU endian. */
	uint64_t		main_blkaddr;
	uint64_t		seg_main;
	uint64_t		main_blocks;
	uint64_t		max_nid;
	uint64_t		csum_seed;
	uint64_t		hash_seed[2];
	uint32_t		active_heads;
	uint32_t		sit_blocks_per_slot;
	uint32_t		nit_blocks_per_slot;
	uint32_t		req_sit_blks;
	uint32_t		req_nit_blks;

	/* Shadow version bitmaps (bit = active slot 0/1). */
	uint8_t			*sit_ver_bm;
	uint8_t			*nit_ver_bm;
	uint32_t		sit_ver_bm_bytes;
	uint32_t		nit_ver_bm_bytes;

	/* On-disk SIT and active CP SSA snapshots. */
	struct kfs_sit_entry	*disk_sit;
	struct kfs_ssa_entry	active_ssa[KFS_MAX_CURSEGS][KFS_SSA_ENTRIES_PER_SEG];

	/* 2-bit Main Area claim bitmap + lazy reconstructed per-segment SSA. */
	uint8_t			*claim_bm;
	struct kfs_ssa_entry	**recon_ssa;

	/* Open-addressed hash tables for NIT and live inodes. */
	struct nit_rec		*nit_tab;
	size_t			nit_cap;
	size_t			nit_cnt;

	struct inode_rec	*ino_tab;
	size_t			ino_cap;
	size_t			ino_cnt;

	/* Dirty SIT/NIT block bitmaps for Pass 4 shadow writes. */
	uint8_t			*dirty_sit_blks;
	uint8_t			*dirty_nit_blks;

	/* Orphan inodes loaded from CP_ORPHAN. */
	uint64_t		*orphans;
	size_t			orphan_cnt;

	/* Deferred committed RFR dentry records replayed after Pass 1. */
	struct kfs_tx_dentry_rec *rfr_dentries;
	size_t			rfr_dentry_cnt;
	size_t			rfr_dentry_cap;
	uint64_t		rfr_tx_replayed;

	/* Counters and repair tracking. */
	uint64_t		errors_found;
	uint64_t		errors_fixed;
	uint64_t		errors_uncorrected;
	bool			need_cp_commit;
	bool			rfr_seen;
	bool			sb_fixed;
	uint64_t		next_free_nid_cursor;
	uint64_t		alloc_blk_cursor;
};

static void fsck_err(struct fsck_ctx *ctx, bool fixable)
{
	ctx->errors_found++;
	if (ctx->opts.repair && fixable) {
		ctx->errors_fixed++;
		ctx->need_cp_commit = true;
	} else {
		ctx->errors_uncorrected++;
	}
}

static inline bool is_main_blk(const struct fsck_ctx *ctx, uint64_t blk)
{
	return blk >= ctx->main_blkaddr &&
	       blk < ctx->main_blkaddr + ctx->main_blocks;
}

static inline uint64_t blk_to_seg(const struct fsck_ctx *ctx, uint64_t blk)
{
	return (blk - ctx->main_blkaddr) >> KFS_BLOCKS_PER_SEG_SHIFT;
}

static inline uint16_t blk_to_off(const struct fsck_ctx *ctx, uint64_t blk)
{
	return (uint16_t)((blk - ctx->main_blkaddr) & (KFS_BLOCKS_PER_SEG - 1U));
}

static inline uint64_t seg_to_blk(const struct fsck_ctx *ctx, uint64_t seg)
{
	return ctx->main_blkaddr + (seg << KFS_BLOCKS_PER_SEG_SHIFT);
}

/* 2-bit Main Area claim bitmap & lazy per-segment SSA reconstruction. */

static uint8_t claim_get(const struct fsck_ctx *ctx, uint64_t blk)
{
	uint64_t rel = blk - ctx->main_blkaddr;
	uint8_t byte = ctx->claim_bm[rel >> 2];

	return (uint8_t)((byte >> ((rel & 3U) * 2U)) & 3U);
}

static void claim_set(struct fsck_ctx *ctx, uint64_t blk, uint8_t state)
{
	uint64_t rel = blk - ctx->main_blkaddr;
	unsigned int shift = (unsigned int)((rel & 3U) * 2U);

	ctx->claim_bm[rel >> 2] =
		(uint8_t)((ctx->claim_bm[rel >> 2] & ~(3U << shift)) |
			  ((state & 3U) << shift));
}

static struct kfs_ssa_entry *ssa_seg_ensure(struct fsck_ctx *ctx, uint64_t seg)
{
	if (!ctx->recon_ssa[seg]) {
		ctx->recon_ssa[seg] = calloc(KFS_SSA_ENTRIES_PER_SEG,
					     sizeof(struct kfs_ssa_entry));
	}
	return ctx->recon_ssa[seg];
}

/*
 * Claim a physical Main Area block in the 2-bit claim bitmap and record its
 * authoritative SSA reverse-map owner. Returns true if the block was free
 * and is now claimed once; returns false on duplicate/cross-linked claim.
 */
static bool claim_block(struct fsck_ctx *ctx, uint64_t blk, uint64_t owner_nid,
			uint64_t lblk, uint8_t ssa_type, const char *what)
{
	uint8_t cur;
	uint64_t seg;
	uint16_t off;
	struct kfs_ssa_entry *ssa;

	if (!is_main_blk(ctx, blk))
		return false;

	cur = claim_get(ctx, blk);
	seg = blk_to_seg(ctx, blk);
	off = blk_to_off(ctx, blk);

	if (cur == CLAIM_FREE) {
		claim_set(ctx, blk, CLAIM_ONCE);
		ssa = ssa_seg_ensure(ctx, seg);
		if (ssa) {
			ssa[off].nid = kfs_cpu_to_le64(owner_nid);
			ssa[off].ofs_and_flags =
				kfs_cpu_to_le64(kfs_ssa_pack(lblk, ssa_type));
		}
		return true;
	}

	claim_set(ctx, blk, CLAIM_DUP);
	fprintf(stderr,
		"fsck: DUPLICATE block %" PRIu64 " (seg %" PRIu64 " off %u) "
		"claimed by %s nid=%" PRIu64 " lblk=%" PRIu64 "\n",
		blk, seg, off, what, owner_nid, lblk);
	return false;
}

static void unclaim_block(struct fsck_ctx *ctx, uint64_t blk)
{
	uint64_t seg;
	uint16_t off;

	if (!is_main_blk(ctx, blk))
		return;
	claim_set(ctx, blk, CLAIM_FREE);
	seg = blk_to_seg(ctx, blk);
	off = blk_to_off(ctx, blk);
	if (ctx->recon_ssa[seg]) {
		ctx->recon_ssa[seg][off].nid = 0;
		ctx->recon_ssa[seg][off].ofs_and_flags = 0;
	}
}

/* Open-addressed hash tables for NIT entries and live inodes. */

static inline size_t hash_u64(uint64_t x)
{
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	x *= 0xc4ceb9fe1a85ec53ULL;
	x ^= x >> 33;
	return (size_t)x;
}

static int nit_grow(struct fsck_ctx *ctx)
{
	size_t new_cap = ctx->nit_cap ? ctx->nit_cap * 2 : 1024;
	struct nit_rec *nt = calloc(new_cap, sizeof(*nt));

	if (!nt)
		return -ENOMEM;

	for (size_t i = 0; i < ctx->nit_cap; i++) {
		if (!ctx->nit_tab[i].occupied)
			continue;
		size_t idx = hash_u64(ctx->nit_tab[i].nid) & (new_cap - 1);

		while (nt[idx].occupied)
			idx = (idx + 1) & (new_cap - 1);
		nt[idx] = ctx->nit_tab[i];
	}
	free(ctx->nit_tab);
	ctx->nit_tab = nt;
	ctx->nit_cap = new_cap;
	return 0;
}

static struct nit_rec *nit_find(struct fsck_ctx *ctx, uint64_t nid)
{
	size_t idx;

	if (ctx->nit_cap == 0)
		return NULL;
	idx = hash_u64(nid) & (ctx->nit_cap - 1);
	while (ctx->nit_tab[idx].occupied) {
		if (ctx->nit_tab[idx].nid == nid)
			return &ctx->nit_tab[idx];
		idx = (idx + 1) & (ctx->nit_cap - 1);
	}
	return NULL;
}

static struct nit_rec *nit_upsert(struct fsck_ctx *ctx, uint64_t nid)
{
	struct nit_rec *r = nit_find(ctx, nid);
	size_t idx;

	if (r)
		return r;
	if ((ctx->nit_cnt + 1) * 10 >= ctx->nit_cap * 7) {
		if (nit_grow(ctx) != 0)
			return NULL;
	}
	idx = hash_u64(nid) & (ctx->nit_cap - 1);
	while (ctx->nit_tab[idx].occupied)
		idx = (idx + 1) & (ctx->nit_cap - 1);
	memset(&ctx->nit_tab[idx], 0, sizeof(ctx->nit_tab[idx]));
	ctx->nit_tab[idx].nid = nid;
	ctx->nit_tab[idx].occupied = 1;
	ctx->nit_cnt++;
	return &ctx->nit_tab[idx];
}

static void mark_nit_blk_dirty(struct fsck_ctx *ctx, uint64_t nid)
{
	uint64_t blk_idx = nid / KFS_NIT_ENTRIES_PER_BLOCK;

	if (blk_idx < ctx->req_nit_blks)
		kfs_bit_set(ctx->dirty_nit_blks, blk_idx);
}

static void nit_free_entry(struct fsck_ctx *ctx, struct nit_rec *nr)
{
	if (!nr)
		return;
	nr->ino = 0;
	nr->blk_addr = KFS_NULL_BLKADDR;
	nr->flags = 0;
	nr->gen++;
	nr->dirty = 1;
	mark_nit_blk_dirty(ctx, nr->nid);
}

static int ino_grow(struct fsck_ctx *ctx)
{
	size_t new_cap = ctx->ino_cap ? ctx->ino_cap * 2 : 512;
	struct inode_rec *nt = calloc(new_cap, sizeof(*nt));

	if (!nt)
		return -ENOMEM;

	for (size_t i = 0; i < ctx->ino_cap; i++) {
		if (!ctx->ino_tab[i].occupied)
			continue;
		size_t idx = hash_u64(ctx->ino_tab[i].ino) & (new_cap - 1);

		while (nt[idx].occupied)
			idx = (idx + 1) & (new_cap - 1);
		nt[idx] = ctx->ino_tab[i];
	}
	free(ctx->ino_tab);
	ctx->ino_tab = nt;
	ctx->ino_cap = new_cap;
	return 0;
}

static struct inode_rec *ino_find(struct fsck_ctx *ctx, uint64_t ino)
{
	size_t idx;

	if (ctx->ino_cap == 0)
		return NULL;
	idx = hash_u64(ino) & (ctx->ino_cap - 1);
	while (ctx->ino_tab[idx].occupied) {
		if (ctx->ino_tab[idx].ino == ino)
			return &ctx->ino_tab[idx];
		idx = (idx + 1) & (ctx->ino_cap - 1);
	}
	return NULL;
}

static struct inode_rec *ino_upsert(struct fsck_ctx *ctx, uint64_t ino)
{
	struct inode_rec *r = ino_find(ctx, ino);
	size_t idx;

	if (r)
		return r;
	if ((ctx->ino_cnt + 1) * 10 >= ctx->ino_cap * 7) {
		if (ino_grow(ctx) != 0)
			return NULL;
	}
	idx = hash_u64(ino) & (ctx->ino_cap - 1);
	while (ctx->ino_tab[idx].occupied)
		idx = (idx + 1) & (ctx->ino_cap - 1);
	memset(&ctx->ino_tab[idx], 0, sizeof(ctx->ino_tab[idx]));
	ctx->ino_tab[idx].ino = ino;
	ctx->ino_tab[idx].occupied = 1;
	ctx->ino_cnt++;
	return &ctx->ino_tab[idx];
}

static int ino_add_dir_ext(struct inode_rec *ir, uint64_t lblk, uint64_t pblk,
			   uint32_t len)
{
	if (ir->dir_ext_cnt == ir->dir_ext_cap) {
		size_t ncap = ir->dir_ext_cap ? ir->dir_ext_cap * 2 : 8;
		struct ext_span *n = realloc(ir->dir_exts, ncap * sizeof(*n));

		if (!n)
			return -ENOMEM;
		ir->dir_exts = n;
		ir->dir_ext_cap = ncap;
	}
	ir->dir_exts[ir->dir_ext_cnt].lblk = lblk;
	ir->dir_exts[ir->dir_ext_cnt].pblk = pblk;
	ir->dir_exts[ir->dir_ext_cnt].len = len;
	ir->dir_ext_cnt++;
	return 0;
}

/* Offline block & NID allocation (used during repair for /lost+found, etc.). */

static int fsck_alloc_nid(struct fsck_ctx *ctx, uint64_t ino,
			  uint64_t *nid_out, uint16_t *gen_out)
{
	uint64_t start = ctx->next_free_nid_cursor;

	if (start < KFS_FIRST_FREE_NID || start >= ctx->max_nid)
		start = KFS_FIRST_FREE_NID;

	for (uint64_t i = 0; i < ctx->max_nid - KFS_FIRST_FREE_NID; i++) {
		uint64_t cand = KFS_FIRST_FREE_NID +
			((start - KFS_FIRST_FREE_NID + i) %
			 (ctx->max_nid - KFS_FIRST_FREE_NID));
		struct nit_rec *nr = nit_find(ctx, cand);

		if (nr && nr->ino != 0)
			continue;
		nr = nit_upsert(ctx, cand);
		if (!nr)
			return -ENOMEM;
		nr->ino = (ino != 0) ? ino : cand;
		nr->blk_addr = KFS_NULL_BLKADDR;
		nr->flags = 0;
		nr->dirty = 1;
		mark_nit_blk_dirty(ctx, cand);
		ctx->next_free_nid_cursor = cand + 1;
		*nid_out = cand;
		if (gen_out)
			*gen_out = (uint16_t)(nr->gen & KFS_NID_GEN_MASK);
		return 0;
	}
	return -ENOSPC;
}

/*
 * Allocate a genuinely unclaimed Main Area physical block (verified free in
 * the 2-bit claim bitmap) and mark it claimed immediately with its SSA owner.
 */
static int fsck_alloc_main_blk(struct fsck_ctx *ctx, uint64_t owner_nid,
			       uint64_t lblk, uint8_t ssa_type,
			       uint64_t *blk_out)
{
	uint64_t total = ctx->main_blocks;

	for (uint64_t i = 0; i < total; i++) {
		uint64_t rel = (ctx->alloc_blk_cursor + i) % total;
		uint64_t blk = ctx->main_blkaddr + rel;

		if (claim_get(ctx, blk) == CLAIM_FREE) {
			ctx->alloc_blk_cursor = (rel + 1) % total;
			claim_block(ctx, blk, owner_nid, lblk, ssa_type,
				    "repair-alloc");
			*blk_out = blk;
			return 0;
		}
	}
	return -ENOSPC;
}

/* Inline / MLHT directory helpers (shared by RFR replay and Pass 3 repair). */

static bool is_valid_xattr_area(const uint8_t *buf, size_t cap,
				uint16_t *entries_out)
{
	struct kfs_xattr_hdr xhdr;
	size_t off = 0;
	uint16_t count = 0;
	uint16_t used;

	if (cap < sizeof(xhdr))
		return false;
	memcpy(&xhdr, buf, sizeof(xhdr));
	if (kfs_le32_to_cpu(xhdr.magic) != KFS_MAGIC_XATTR)
		return false;
	used = kfs_le16_to_cpu(xhdr.used_bytes);
	if ((size_t)used > cap - sizeof(xhdr))
		return false;

	while (off + sizeof(struct kfs_xattr_entry) <= used) {
		struct kfs_xattr_entry ent;
		size_t rec_sz;

		memcpy(&ent, buf + sizeof(xhdr) + off, sizeof(ent));
		if (ent.name_index == 0)
			break;
		if (ent.name_len == 0)
			return false;
		rec_sz = sizeof(ent) + (size_t)ent.name_len +
			 (size_t)kfs_le16_to_cpu(ent.val_len);
		rec_sz = (rec_sz + 3U) & ~(size_t)3U;
		if (off + rec_sz > used)
			return false;
		off += rec_sz;
		count++;
	}
	if (count != kfs_le16_to_cpu(xhdr.entry_count))
		return false;
	if (entries_out)
		*entries_out = count;
	return true;
}

static uint16_t dir_block_recompute_counters(struct kfs_dir_block *dblk)
{
	uint16_t valid = 0, free_s = 0, cur_run = 0, max_run = 0;

	for (uint16_t i = 0; i < KFS_DIR_SLOTS_PER_BLOCK; i++) {
		if (kfs_bit_test(dblk->valid_bitmap, i)) {
			valid++;
			cur_run = 0;
		} else {
			free_s++;
			cur_run++;
			if (cur_run > max_run)
				max_run = cur_run;
		}
	}
	dblk->valid_slots = kfs_cpu_to_le16(valid);
	dblk->free_slots = kfs_cpu_to_le16(free_s);
	dblk->max_contig_free = kfs_cpu_to_le16(max_run);
	return max_run;
}

static int find_contig_free_slots(const uint8_t *bm, uint16_t nr_slots,
				  uint16_t span)
{
	uint16_t run = 0;

	for (uint16_t i = 0; i < nr_slots; i++) {
		if (!kfs_bit_test(bm, i)) {
			run++;
			if (run == span)
				return (int)(i + 1 - span);
		} else {
			run = 0;
		}
	}
	return -1;
}

static uint32_t inode_front_cap(const struct kfs_inode *raw)
{
	uint32_t xlen = kfs_le32_to_cpu(raw->inline_xattr_len);

	if (xlen > KFS_INLINE_XATTR_MAX || xlen > KFS_INODE_PAYLOAD_SIZE)
		return 0;
	return KFS_INODE_PAYLOAD_SIZE - xlen;
}

static uint64_t mlht_bucket_lblk(uint32_t level, uint32_t hash, uint32_t probe)
{
	uint64_t width = 1ULL << level;

	return (width - 1ULL) + (((uint64_t)hash + probe) & (width - 1ULL));
}

static bool dir_ext_lookup(const struct inode_rec *dir, uint64_t lblk,
			   uint64_t *pblk_out)
{
	for (size_t i = 0; i < dir->dir_ext_cnt; i++) {
		uint64_t s = dir->dir_exts[i].lblk;
		uint32_t len = dir->dir_exts[i].len;

		if (lblk >= s && lblk < s + len) {
			*pblk_out = dir->dir_exts[i].pblk + (lblk - s);
			return true;
		}
	}
	return false;
}

/*
 * Insert a single-block extent into a directory inode (inline ext_depth==0
 * sorted array; used when repair creates or promotes MLHT directory blocks).
 */
static int dir_ext_insert_blk(struct fsck_ctx *ctx, struct inode_rec *dir,
			      uint64_t lblk, uint64_t pblk)
{
	uint16_t depth = kfs_le16_to_cpu(dir->raw.ext_depth);
	uint16_t cnt = kfs_le16_to_cpu(dir->raw.ext_count);
	uint32_t front = inode_front_cap(&dir->raw);
	uint32_t max_exts = front / (uint32_t)sizeof(struct kfs_extent);
	struct kfs_extent exts[KFS_INODE_PAYLOAD_SIZE / sizeof(struct kfs_extent)];
	uint16_t pos = 0;

	if (depth != 0) {
		/*
		 * For an existing B+tree directory, append into the rightmost
		 * leaf or fail cleanly with -ENOSPC if full.
		 */
		return -ENOTSUP;
	}
	if (cnt >= max_exts)
		return -ENOSPC;

	memcpy(exts, dir->raw.payload, cnt * sizeof(struct kfs_extent));
	while (pos < cnt && kfs_le64_to_cpu(exts[pos].logical_blk) < lblk)
		pos++;
	if (pos < cnt && kfs_le64_to_cpu(exts[pos].logical_blk) == lblk) {
		exts[pos].physical_blk = kfs_cpu_to_le64(pblk);
		exts[pos].len = kfs_cpu_to_le32(1);
		exts[pos].flags = 0;
		exts[pos].csum_off = 0;
		exts[pos].csum_nid_gen = 0;
	} else {
		memmove(&exts[pos + 1], &exts[pos],
			(cnt - pos) * sizeof(struct kfs_extent));
		exts[pos].logical_blk = kfs_cpu_to_le64(lblk);
		exts[pos].physical_blk = kfs_cpu_to_le64(pblk);
		exts[pos].len = kfs_cpu_to_le32(1);
		exts[pos].flags = 0;
		exts[pos].csum_off = 0;
		exts[pos].csum_nid_gen = 0;
		cnt++;
	}
	memcpy(dir->raw.payload, exts, cnt * sizeof(struct kfs_extent));
	dir->raw.ext_count = kfs_cpu_to_le16(cnt);
	dir->actual_blocks++;
	dir->raw.blocks = kfs_cpu_to_le64(dir->actual_blocks);
	dir->dirty = 1;
	(void)ctx;
	return ino_add_dir_ext(dir, lblk, pblk, 1);
}

static int dir_promote_inline_to_mlht(struct fsck_ctx *ctx,
				      struct inode_rec *dir)
{
	uint32_t front = inode_front_cap(&dir->raw);
	struct kfs_inline_dir_hdr ihdr;
	uint16_t nr_slots;
	struct kfs_dir_slot *islots;
	uint8_t (*inames)[KFS_DIR_SLOT_LEN];
	struct kfs_dir_block dblk;
	uint64_t pblk;
	int rc;

	if (front < sizeof(ihdr))
		return -EINVAL;
	memcpy(&ihdr, dir->raw.payload, sizeof(ihdr));
	nr_slots = kfs_le16_to_cpu(ihdr.nr_slots);
	if (nr_slots > 158 ||
	    sizeof(ihdr) + (size_t)nr_slots * 24U > front)
		return -EINVAL;

	rc = fsck_alloc_main_blk(ctx, dir->ino, 0, KFS_SSA_TYPE_DIR, &pblk);
	if (rc < 0)
		return rc;

	memset(&dblk, 0, sizeof(dblk));
	dblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	dblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_DIR);
	dblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
	dblk.hdr.cp_ver = kfs_cpu_to_le64(ctx->cp_ver + 1);
	dblk.hdr.blk_addr = kfs_cpu_to_le64(pblk);
	dblk.hdr.owner_nid = kfs_cpu_to_le64(dir->ino);

	islots = (struct kfs_dir_slot *)(dir->raw.payload + sizeof(ihdr));
	inames = (uint8_t (*)[KFS_DIR_SLOT_LEN])(dir->raw.payload +
		 sizeof(ihdr) + (size_t)nr_slots * sizeof(struct kfs_dir_slot));

	for (uint16_t i = 0; i < nr_slots; ) {
		uint16_t nlen, span;

		if (!kfs_bit_test(ihdr.valid_bitmap, i)) {
			i++;
			continue;
		}
		nlen = kfs_le16_to_cpu(islots[i].name_len);
		span = (uint16_t)((nlen + KFS_DIR_SLOT_LEN - 1U) / KFS_DIR_SLOT_LEN);
		if (nlen == 0 || i + span > nr_slots) {
			i++;
			continue;
		}
		dblk.slots[i] = islots[i];
		for (uint16_t s = 0; s < span; s++) {
			memcpy(dblk.names[i + s], inames[i + s], KFS_DIR_SLOT_LEN);
			kfs_bit_set(dblk.valid_bitmap, i + s);
		}
		i += span;
	}
	dir_block_recompute_counters(&dblk);
	kfs_meta_set_csum(ctx->csum_seed, &dblk);

	rc = kfs_write_blk(ctx->fd, pblk, &dblk);
	if (rc < 0)
		return rc;

	/* Clear only front payload; preserve inline tail xattrs verbatim! */
	memset(dir->raw.payload, 0, front);
	dir->raw.flags = kfs_cpu_to_le64(kfs_le64_to_cpu(dir->raw.flags) &
					 ~KFS_INODE_INLINE_DENTRY);
	dir->raw.ext_depth = 0;
	dir->raw.ext_count = 0;
	dir->raw.dir_depth = kfs_cpu_to_le32(1);
	dir->raw.size = kfs_cpu_to_le64(KFS_BLOCK_SIZE);
	return dir_ext_insert_blk(ctx, dir, 0, pblk);
}

static bool dir_find_entry(struct fsck_ctx *ctx, struct inode_rec *dir,
			   const char *name, size_t name_len,
			   uint64_t *ino_out, uint8_t *ftype_out)
{
	uint64_t flags = kfs_le64_to_cpu(dir->raw.flags);
	uint32_t dseed = kfs_le32_to_cpu(dir->raw.dir_hash_seed);
	uint32_t h = kfs_dir_hash(ctx->hash_seed,
				  dseed, name, name_len);

	if (flags & KFS_INODE_INLINE_DENTRY) {
		uint32_t front = inode_front_cap(&dir->raw);
		struct kfs_inline_dir_hdr ihdr;
		uint16_t nr_slots;
		struct kfs_dir_slot *islots;
		uint8_t (*inames)[KFS_DIR_SLOT_LEN];

		if (front < sizeof(ihdr))
			return false;
		memcpy(&ihdr, dir->raw.payload, sizeof(ihdr));
		nr_slots = kfs_le16_to_cpu(ihdr.nr_slots);
		if (nr_slots > 158 || sizeof(ihdr) + (size_t)nr_slots * 24U > front)
			return false;
		islots = (struct kfs_dir_slot *)(dir->raw.payload + sizeof(ihdr));
		inames = (uint8_t (*)[KFS_DIR_SLOT_LEN])(dir->raw.payload +
			 sizeof(ihdr) + (size_t)nr_slots * sizeof(struct kfs_dir_slot));

		for (uint16_t i = 0; i < nr_slots; ) {
			uint16_t nlen, span;

			if (!kfs_bit_test(ihdr.valid_bitmap, i)) {
				i++;
				continue;
			}
			nlen = kfs_le16_to_cpu(islots[i].name_len);
			span = (uint16_t)((nlen + 7U) / 8U);
			if (nlen == 0 || i + span > nr_slots) {
				i++;
				continue;
			}
			if (nlen == name_len &&
			    kfs_le32_to_cpu(islots[i].hash_code) == h &&
			    memcmp(inames[i], name, name_len) == 0) {
				if (ino_out)
					*ino_out = kfs_le64_to_cpu(islots[i].ino);
				if (ftype_out)
					*ftype_out = islots[i].file_type;
				return true;
			}
			i += span;
		}
		return false;
	}

	uint32_t depth = kfs_le32_to_cpu(dir->raw.dir_depth);
	for (uint32_t d = 0; d < depth && d < KFS_DIR_MAX_DEPTH; d++) {
		uint32_t max_probe = (d == 0) ? 1U : 2U;

		for (uint32_t probe = 0; probe < max_probe; probe++) {
			uint64_t lblk = mlht_bucket_lblk(d, h, probe);
			uint64_t pblk;
			struct kfs_dir_block dblk;

			if (!dir_ext_lookup(dir, lblk, &pblk))
				continue;
			if (kfs_read_blk(ctx->fd, pblk, &dblk) < 0)
				continue;
			if (!kfs_meta_verify(ctx->csum_seed, &dblk, KFS_BLK_DIR, pblk))
				continue;
			for (uint16_t i = 0; i < KFS_DIR_SLOTS_PER_BLOCK; ) {
				uint16_t nlen, span;

				if (!kfs_bit_test(dblk.valid_bitmap, i)) {
					i++;
					continue;
				}
				nlen = kfs_le16_to_cpu(dblk.slots[i].name_len);
				span = (uint16_t)((nlen + 7U) / 8U);
				if (nlen == 0 || i + span > KFS_DIR_SLOTS_PER_BLOCK) {
					i++;
					continue;
				}
				if (nlen == name_len &&
				    kfs_le32_to_cpu(dblk.slots[i].hash_code) == h &&
				    memcmp(dblk.names[i], name, name_len) == 0) {
					if (ino_out)
						*ino_out = kfs_le64_to_cpu(dblk.slots[i].ino);
					if (ftype_out)
						*ftype_out = dblk.slots[i].file_type;
					return true;
				}
				i += span;
			}
		}
	}
	return false;
}

static int dir_add_entry(struct fsck_ctx *ctx, struct inode_rec *dir,
			 const char *name, size_t name_len,
			 uint64_t target_ino, uint8_t ftype)
{
	uint64_t flags = kfs_le64_to_cpu(dir->raw.flags);
	uint32_t dseed = kfs_le32_to_cpu(dir->raw.dir_hash_seed);
	uint32_t h = kfs_dir_hash(ctx->hash_seed,
				  dseed, name, name_len);
	uint16_t span = (uint16_t)((name_len + KFS_DIR_SLOT_LEN - 1U) /
				   KFS_DIR_SLOT_LEN);
	int rc;

	if (name_len == 0 || name_len > KFS_NAME_LEN)
		return -EINVAL;

	if (flags & KFS_INODE_INLINE_DENTRY) {
		uint32_t front = inode_front_cap(&dir->raw);
		struct kfs_inline_dir_hdr *ihdr = (void *)dir->raw.payload;
		uint16_t nr_slots = kfs_le16_to_cpu(ihdr->nr_slots);
		int pos;

		if (nr_slots == 0 && front >= sizeof(*ihdr) + 24U) {
			nr_slots = (uint16_t)((front - sizeof(*ihdr)) / 24U);
			if (nr_slots > 158)
				nr_slots = 158;
			ihdr->nr_slots = kfs_cpu_to_le16(nr_slots);
			ihdr->valid_slots = 0;
			ihdr->free_slots = kfs_cpu_to_le16(nr_slots);
		}
		pos = find_contig_free_slots(ihdr->valid_bitmap, nr_slots, span);
		if (pos >= 0) {
			struct kfs_dir_slot *islots =
				(struct kfs_dir_slot *)(dir->raw.payload +
							sizeof(*ihdr));
			uint8_t (*inames)[KFS_DIR_SLOT_LEN] =
				(uint8_t (*)[KFS_DIR_SLOT_LEN])(dir->raw.payload +
				sizeof(*ihdr) +
				(size_t)nr_slots * sizeof(struct kfs_dir_slot));

			memset(&islots[pos], 0, sizeof(islots[pos]));
			islots[pos].ino = kfs_cpu_to_le64(target_ino);
			islots[pos].hash_code = kfs_cpu_to_le32(h);
			islots[pos].name_len = kfs_cpu_to_le16((uint16_t)name_len);
			islots[pos].file_type = ftype;
			memset(inames[pos], 0, (size_t)span * KFS_DIR_SLOT_LEN);
			memcpy(inames[pos], name, name_len);
			for (uint16_t s = 0; s < span; s++)
				kfs_bit_set(ihdr->valid_bitmap, (uint64_t)(pos + s));
			ihdr->valid_slots = kfs_cpu_to_le16(
				(uint16_t)(kfs_le16_to_cpu(ihdr->valid_slots) + span));
			ihdr->free_slots = kfs_cpu_to_le16(
				(uint16_t)(nr_slots - kfs_le16_to_cpu(ihdr->valid_slots)));
			dir->raw.dir_entries = kfs_cpu_to_le64(
				kfs_le64_to_cpu(dir->raw.dir_entries) + 1);
			dir->dirty = 1;
			return 0;
		}
		rc = dir_promote_inline_to_mlht(ctx, dir);
		if (rc < 0)
			return rc;
	}

	uint32_t depth = kfs_le32_to_cpu(dir->raw.dir_depth);
	if (depth == 0) {
		depth = 1;
		dir->raw.dir_depth = kfs_cpu_to_le32(1);
		dir->dirty = 1;
	}

	for (uint32_t d = 0; d <= depth && d < KFS_DIR_MAX_DEPTH; d++) {
		uint32_t max_probe = (d == 0) ? 1U : 2U;

		if (d == depth) {
			depth++;
			dir->raw.dir_depth = kfs_cpu_to_le32(depth);
			dir->dirty = 1;
		}
		for (uint32_t probe = 0; probe < max_probe; probe++) {
			uint64_t lblk = mlht_bucket_lblk(d, h, probe);
			uint64_t pblk;
			struct kfs_dir_block dblk;
			int pos;

			if (dir_ext_lookup(dir, lblk, &pblk)) {
				rc = kfs_read_blk(ctx->fd, pblk, &dblk);
				if (rc < 0)
					return rc;
				pos = find_contig_free_slots(dblk.valid_bitmap,
							     KFS_DIR_SLOTS_PER_BLOCK,
							     span);
				if (pos < 0)
					continue;
			} else {
				rc = fsck_alloc_main_blk(ctx, dir->ino, lblk,
							 KFS_SSA_TYPE_DIR, &pblk);
				if (rc < 0)
					return rc;
				rc = dir_ext_insert_blk(ctx, dir, lblk, pblk);
				if (rc < 0)
					return rc;
				memset(&dblk, 0, sizeof(dblk));
				dblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
				dblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_DIR);
				dblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
				dblk.hdr.cp_ver = kfs_cpu_to_le64(ctx->cp_ver + 1);
				dblk.hdr.blk_addr = kfs_cpu_to_le64(pblk);
				dblk.hdr.owner_nid = kfs_cpu_to_le64(dir->ino);
				pos = 0;
			}

			memset(&dblk.slots[pos], 0, sizeof(dblk.slots[pos]));
			dblk.slots[pos].ino = kfs_cpu_to_le64(target_ino);
			dblk.slots[pos].hash_code = kfs_cpu_to_le32(h);
			dblk.slots[pos].name_len = kfs_cpu_to_le16((uint16_t)name_len);
			dblk.slots[pos].file_type = ftype;
			memset(dblk.names[pos], 0, (size_t)span * KFS_DIR_SLOT_LEN);
			memcpy(dblk.names[pos], name, name_len);
			for (uint16_t s = 0; s < span; s++)
				kfs_bit_set(dblk.valid_bitmap, (uint64_t)(pos + s));
			dir_block_recompute_counters(&dblk);
			kfs_meta_set_csum(ctx->csum_seed, &dblk);
			rc = kfs_write_blk(ctx->fd, pblk, &dblk);
			if (rc < 0)
				return rc;
			dir->raw.dir_entries = kfs_cpu_to_le64(
				kfs_le64_to_cpu(dir->raw.dir_entries) + 1);
			if ((lblk + 1ULL) * KFS_BLOCK_SIZE >
			    kfs_le64_to_cpu(dir->raw.size)) {
				dir->raw.size = kfs_cpu_to_le64(
					(lblk + 1ULL) * KFS_BLOCK_SIZE);
			}
			dir->dirty = 1;
			return 0;
		}
	}
	return -ENOSPC;
}

static bool dir_remove_entry(struct fsck_ctx *ctx, struct inode_rec *dir,
			     const char *name, size_t name_len)
{
	uint64_t flags = kfs_le64_to_cpu(dir->raw.flags);
	uint32_t dseed = kfs_le32_to_cpu(dir->raw.dir_hash_seed);
	uint32_t h = kfs_dir_hash(ctx->hash_seed,
				  dseed, name, name_len);

	if (flags & KFS_INODE_INLINE_DENTRY) {
		uint32_t front = inode_front_cap(&dir->raw);
		struct kfs_inline_dir_hdr *ihdr = (void *)dir->raw.payload;
		uint16_t nr_slots;
		struct kfs_dir_slot *islots;
		uint8_t (*inames)[KFS_DIR_SLOT_LEN];

		if (front < sizeof(*ihdr))
			return false;
		nr_slots = kfs_le16_to_cpu(ihdr->nr_slots);
		if (nr_slots > 158 || sizeof(*ihdr) + (size_t)nr_slots * 24U > front)
			return false;
		islots = (struct kfs_dir_slot *)(dir->raw.payload + sizeof(*ihdr));
		inames = (uint8_t (*)[KFS_DIR_SLOT_LEN])(dir->raw.payload +
			 sizeof(*ihdr) + (size_t)nr_slots * sizeof(struct kfs_dir_slot));

		for (uint16_t i = 0; i < nr_slots; ) {
			uint16_t nlen, span;

			if (!kfs_bit_test(ihdr->valid_bitmap, i)) {
				i++;
				continue;
			}
			nlen = kfs_le16_to_cpu(islots[i].name_len);
			span = (uint16_t)((nlen + 7U) / 8U);
			if (nlen == 0 || i + span > nr_slots) {
				i++;
				continue;
			}
			if (nlen == name_len &&
			    kfs_le32_to_cpu(islots[i].hash_code) == h &&
			    memcmp(inames[i], name, name_len) == 0) {
				for (uint16_t s = 0; s < span; s++)
					kfs_bit_clear(ihdr->valid_bitmap, i + s);
				ihdr->valid_slots = kfs_cpu_to_le16(
					(uint16_t)(kfs_le16_to_cpu(ihdr->valid_slots) - span));
				ihdr->free_slots = kfs_cpu_to_le16(
					(uint16_t)(nr_slots - kfs_le16_to_cpu(ihdr->valid_slots)));
				if (kfs_le64_to_cpu(dir->raw.dir_entries) > 0) {
					dir->raw.dir_entries = kfs_cpu_to_le64(
						kfs_le64_to_cpu(dir->raw.dir_entries) - 1);
				}
				dir->dirty = 1;
				return true;
			}
			i += span;
		}
		return false;
	}

	uint32_t depth = kfs_le32_to_cpu(dir->raw.dir_depth);
	for (uint32_t d = 0; d < depth && d < KFS_DIR_MAX_DEPTH; d++) {
		uint32_t max_probe = (d == 0) ? 1U : 2U;

		for (uint32_t probe = 0; probe < max_probe; probe++) {
			uint64_t lblk = mlht_bucket_lblk(d, h, probe);
			uint64_t pblk;
			struct kfs_dir_block dblk;

			if (!dir_ext_lookup(dir, lblk, &pblk))
				continue;
			if (kfs_read_blk(ctx->fd, pblk, &dblk) < 0)
				continue;
			if (!kfs_meta_verify(ctx->csum_seed, &dblk, KFS_BLK_DIR, pblk))
				continue;
			for (uint16_t i = 0; i < KFS_DIR_SLOTS_PER_BLOCK; ) {
				uint16_t nlen, span;

				if (!kfs_bit_test(dblk.valid_bitmap, i)) {
					i++;
					continue;
				}
				nlen = kfs_le16_to_cpu(dblk.slots[i].name_len);
				span = (uint16_t)((nlen + 7U) / 8U);
				if (nlen == 0 || i + span > KFS_DIR_SLOTS_PER_BLOCK) {
					i++;
					continue;
				}
				if (nlen == name_len &&
				    kfs_le32_to_cpu(dblk.slots[i].hash_code) == h &&
				    memcmp(dblk.names[i], name, name_len) == 0) {
					for (uint16_t s = 0; s < span; s++)
						kfs_bit_clear(dblk.valid_bitmap, i + s);
					dir_block_recompute_counters(&dblk);
					kfs_meta_set_csum(ctx->csum_seed, &dblk);
					if (ctx->opts.repair)
						kfs_write_blk(ctx->fd, pblk, &dblk);
					if (kfs_le64_to_cpu(dir->raw.dir_entries) > 0) {
						dir->raw.dir_entries = kfs_cpu_to_le64(
							kfs_le64_to_cpu(dir->raw.dir_entries) - 1);
					}
					dir->dirty = 1;
					return true;
				}
				i += span;
			}
		}
	}
	return false;
}

/* Pass 0: Superblock mirrors, CP pack selection, SIT/NIT load, RFR replay. */

static int pass0_superblock(struct fsck_ctx *ctx)
{
	struct kfs_super_block sbs[3];
	bool valid[3] = { false, false, false };
	bool has_sb2 = false;
	char err[128] = "";
	int best = -1;
	uint64_t tail_blk = 0;

	memset(sbs, 0, sizeof(sbs));

	if (kfs_pread_all(ctx->meta_fd, &sbs[0], KFS_SB_SIZE, KFS_SB0_OFFSET) == 0 &&
	    kfs_sb_verify_csum(&sbs[0]) &&
	    kfs_sb_validate_geometry(&sbs[0], ctx->dev_bytes, err, sizeof(err))) {
		valid[0] = true;
	}
	if (kfs_pread_all(ctx->meta_fd, &sbs[1], KFS_SB_SIZE, KFS_SB1_OFFSET) == 0 &&
	    kfs_sb_verify_csum(&sbs[1]) &&
	    kfs_sb_validate_geometry(&sbs[1], ctx->dev_bytes, err, sizeof(err))) {
		valid[1] = true;
	}

	/* Probe tail SB2: prefer declared total_blocks-1 if SB0/SB1 valid. */
	if (valid[0] && kfs_sb_has_tail_mirror(&sbs[0])) {
		has_sb2 = true;
		tail_blk = kfs_sb2_blkaddr(&sbs[0]);
	} else if (valid[1] && kfs_sb_has_tail_mirror(&sbs[1])) {
		has_sb2 = true;
		tail_blk = kfs_sb2_blkaddr(&sbs[1]);
	} else if (!valid[0] && !valid[1] && ctx->dev_bytes >= KFS_BLOCK_SIZE) {
		has_sb2 = true;
		tail_blk = (ctx->dev_bytes >> KFS_BLOCK_SHIFT) - 1ULL;
	}

	if (has_sb2) {
		uint8_t blk[KFS_BLOCK_SIZE];

		if (kfs_read_blk(ctx->fd, tail_blk, blk) == 0) {
			memcpy(&sbs[2], blk, KFS_SB_SIZE);
			if (kfs_sb_verify_csum(&sbs[2]) &&
			    kfs_sb_validate_geometry(&sbs[2], ctx->dev_bytes,
						     err, sizeof(err))) {
				valid[2] = true;
			}
		}
	}

	/* Majority vote among valid mirrors; fall back to SB0 > SB1 > SB2. */
	if (valid[0] && valid[1] && memcmp(&sbs[0], &sbs[1], KFS_SB_SIZE) == 0)
		best = 0;
	else if (valid[0] && valid[2] && memcmp(&sbs[0], &sbs[2], KFS_SB_SIZE) == 0)
		best = 0;
	else if (valid[1] && valid[2] && memcmp(&sbs[1], &sbs[2], KFS_SB_SIZE) == 0)
		best = 1;
	else if (valid[0])
		best = 0;
	else if (valid[1])
		best = 1;
	else if (valid[2])
		best = 2;

	if (best < 0) {
		fprintf(stderr, "fsck: fatal: no valid KestrelFS superblock mirror found\n");
		return -EINVAL;
	}

	ctx->sb = sbs[best];
	has_sb2 = kfs_sb_has_tail_mirror(&ctx->sb);

	/* Audit and heal any damaged or divergent mirror. */
	for (int m = 0; m < (has_sb2 ? 3 : 2); m++) {
		if (!valid[m] || memcmp(&sbs[m], &ctx->sb, KFS_SB_SIZE) != 0) {
			fprintf(stderr,
				"fsck: Pass 0: superblock mirror SB%d is %s\n",
				m, valid[m] ? "divergent" : "corrupt");
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				int wfd = (m == 2) ? ctx->fd : ctx->meta_fd;
				int rc = kfs_sb_write_mirror(wfd, &ctx->sb, m);

				if (rc < 0) {
					fprintf(stderr,
						"fsck: failed to heal SB%d: %s\n",
						m, strerror(-rc));
					return rc;
				}
				ctx->sb_fixed = true;
				fprintf(stderr, "fsck: Pass 0: healed SB%d from SB%d\n",
					m, best);
			}
		}
	}
	if (ctx->sb_fixed) {
		fsync(ctx->meta_fd);
		if (ctx->fd != ctx->meta_fd)
			fsync(ctx->fd);
	}

	/* Cache unpacked geometry. */
	ctx->main_blkaddr = kfs_le64_to_cpu(ctx->sb.main_blkaddr);
	ctx->seg_main = kfs_le64_to_cpu(ctx->sb.segment_count_main);
	ctx->main_blocks = ctx->seg_main * KFS_BLOCKS_PER_SEG;
	ctx->csum_seed = kfs_le64_to_cpu(ctx->sb.csum_seed);
	ctx->hash_seed[0] = kfs_le64_to_cpu(ctx->sb.hash_seed[0]);
	ctx->hash_seed[1] = kfs_le64_to_cpu(ctx->sb.hash_seed[1]);
	ctx->active_heads = kfs_le32_to_cpu(ctx->sb.active_heads);
	ctx->sit_blocks_per_slot = kfs_sit_blocks_per_slot(&ctx->sb);
	ctx->nit_blocks_per_slot = kfs_nit_blocks_per_slot(&ctx->sb);
	ctx->req_sit_blks = (uint32_t)kfs_div_round_up(ctx->seg_main,
						       KFS_SIT_ENTRIES_PER_BLOCK);
	{
		uint64_t nit_cap_nids = (uint64_t)ctx->nit_blocks_per_slot *
					KFS_NIT_ENTRIES_PER_BLOCK;
		uint64_t sb_max_nid = kfs_le64_to_cpu(ctx->sb.max_nid);

		ctx->max_nid = (sb_max_nid < nit_cap_nids) ? sb_max_nid : nit_cap_nids;
	}
	ctx->req_nit_blks = (uint32_t)kfs_div_round_up(ctx->max_nid,
						       KFS_NIT_ENTRIES_PER_BLOCK);
	return 0;
}

static bool validate_cp_pack(struct fsck_ctx *ctx, int pack,
			     struct kfs_checkpoint *cp_out,
			     struct kfs_cp_ftr *ftr_out)
{
	uint64_t base = kfs_cp_pack_blkaddr(&ctx->sb, pack);
	uint32_t max_blks = (kfs_le32_to_cpu(ctx->sb.segment_count_cp) / 2U) *
			    KFS_BLOCKS_PER_SEG;
	uint8_t blk[KFS_BLOCK_SIZE];
	struct kfs_checkpoint hdr;
	struct kfs_cp_ftr ftr;
	struct kfs_xxh64_state st;
	uint32_t pack_blks, ssa_blks, orphan_blks, bm_blks;
	uint64_t cp_ver;

	if (kfs_read_blk(ctx->meta_fd, base, &hdr) < 0)
		return false;
	if (!kfs_meta_verify(ctx->csum_seed, &hdr, KFS_BLK_CP_HDR, base))
		return false;

	cp_ver = kfs_le64_to_cpu(hdr.hdr.cp_ver);
	pack_blks = kfs_le32_to_cpu(hdr.pack_blocks);
	ssa_blks = kfs_le32_to_cpu(hdr.active_ssa_blocks);
	orphan_blks = kfs_le32_to_cpu(hdr.orphan_blocks);

	if (pack_blks < 2 || pack_blks > max_blks)
		return false;
	if (ssa_blks > 2U * KFS_MAX_CURSEGS)
		return false;
	if (1ULL + ssa_blks + orphan_blks + 1ULL > pack_blks)
		return false;

	if (kfs_read_blk(ctx->meta_fd, base + pack_blks - 1U, &ftr) < 0)
		return false;
	if (!kfs_meta_verify(ctx->csum_seed, &ftr, KFS_BLK_CP_FTR,
			     base + pack_blks - 1U))
		return false;

	bm_blks = kfs_le32_to_cpu(ftr.bitmap_blocks);
	if (kfs_le64_to_cpu(ftr.cp_ver) != cp_ver ||
	    kfs_le32_to_cpu(ftr.pack_blocks) != pack_blks ||
	    kfs_le32_to_cpu(ftr.ckpt_flags) != kfs_le32_to_cpu(hdr.ckpt_flags) ||
	    kfs_le32_to_cpu(ftr.orphan_blocks) != orphan_blks ||
	    1ULL + ssa_blks + bm_blks + orphan_blks + 1ULL != pack_blks)
		return false;

	kfs_pack_csum_init(&st, ctx->csum_seed);
	kfs_pack_csum_update(&st, &hdr);

	for (uint32_t i = 1; i < pack_blks - 1U; i++) {
		uint64_t baddr = base + i;

		if (kfs_read_blk(ctx->meta_fd, baddr, blk) < 0)
			return false;
		if (i <= ssa_blks) {
			/* Raw headerless kfs_ssa_block; authenticated by pack_csum. */
		} else if (i <= ssa_blks + bm_blks) {
			struct kfs_meta_hdr *mh = (void *)blk;

			if (!kfs_meta_verify(ctx->csum_seed, blk,
					     KFS_BLK_CP_BITMAP, baddr) ||
			    kfs_le64_to_cpu(mh->cp_ver) != cp_ver)
				return false;
		} else {
			struct kfs_meta_hdr *mh = (void *)blk;

			if (!kfs_meta_verify(ctx->csum_seed, blk,
					     KFS_BLK_CP_ORPHAN, baddr) ||
			    kfs_le64_to_cpu(mh->cp_ver) != cp_ver)
				return false;
		}
		kfs_pack_csum_update(&st, blk);
	}

	if (kfs_pack_csum_final(&st) != kfs_le64_to_cpu(ftr.pack_csum))
		return false;

	*cp_out = hdr;
	*ftr_out = ftr;
	return true;
}

static int pass0_checkpoint(struct fsck_ctx *ctx)
{
	struct kfs_checkpoint cps[2];
	struct kfs_cp_ftr ftrs[2];
	bool ok[2];
	uint64_t base;
	uint32_t ssa_blks, bm_blks, orphan_blks;
	uint32_t min_sit_bm, min_nit_bm;

	ok[0] = validate_cp_pack(ctx, 0, &cps[0], &ftrs[0]);
	ok[1] = validate_cp_pack(ctx, 1, &cps[1], &ftrs[1]);

	if (!ok[0] && !ok[1]) {
		fprintf(stderr, "fsck: fatal: neither CP pack 0 nor CP pack 1 is valid\n");
		return -EINVAL;
	}
	if (ok[0] && ok[1]) {
		uint64_t v0 = kfs_le64_to_cpu(cps[0].hdr.cp_ver);
		uint64_t v1 = kfs_le64_to_cpu(cps[1].hdr.cp_ver);

		ctx->active_cp_pack = (v1 > v0) ? 1 : 0;
	} else {
		ctx->active_cp_pack = ok[0] ? 0 : 1;
	}

	ctx->cp = cps[ctx->active_cp_pack];
	ctx->cp_ver = kfs_le64_to_cpu(ctx->cp.hdr.cp_ver);
	ctx->last_tx_id = kfs_le64_to_cpu(ctx->cp.last_tx_id);
	ctx->next_free_nid_cursor = kfs_le64_to_cpu(ctx->cp.next_free_nid_hint);
	if (ctx->next_free_nid_cursor < KFS_FIRST_FREE_NID)
		ctx->next_free_nid_cursor = KFS_FIRST_FREE_NID;

	if (ctx->opts.verbose) {
		printf("Pass 0: selected CP pack %d (cp_ver=%" PRIu64
		       ", flags=0x%x, last_tx_id=%" PRIu64 ")\n",
		       ctx->active_cp_pack, ctx->cp_ver,
		       kfs_le32_to_cpu(ctx->cp.ckpt_flags), ctx->last_tx_id);
	}

	min_sit_bm = (ctx->req_sit_blks + 7U) / 8U;
	min_nit_bm = (ctx->req_nit_blks + 7U) / 8U;
	ctx->sit_ver_bm_bytes = kfs_le32_to_cpu(ctx->cp.sit_ver_bitmap_bytes);
	ctx->nit_ver_bm_bytes = kfs_le32_to_cpu(ctx->cp.nit_ver_bitmap_bytes);
	{
		uint32_t max_sit_bm = (ctx->sit_blocks_per_slot + 7U) / 8U;
		uint32_t max_nit_bm = (ctx->nit_blocks_per_slot + 7U) / 8U;
		uint32_t bm_blks_chk =
			kfs_le32_to_cpu(ftrs[ctx->active_cp_pack].bitmap_blocks);

		if (ctx->sit_ver_bm_bytes < min_sit_bm ||
		    ctx->sit_ver_bm_bytes > max_sit_bm ||
		    ctx->nit_ver_bm_bytes < min_nit_bm ||
		    ctx->nit_ver_bm_bytes > max_nit_bm) {
			fprintf(stderr,
				"fsck: fatal: invalid CP version bitmap sizes (sit=%u nit=%u)\n",
				ctx->sit_ver_bm_bytes, ctx->nit_ver_bm_bytes);
			return -EINVAL;
		}
		if (bm_blks_chk == 0 &&
		    (uint64_t)ctx->sit_ver_bm_bytes +
		    (uint64_t)ctx->nit_ver_bm_bytes >
		    KFS_CP_INLINE_BITMAP_BYTES) {
			fprintf(stderr,
				"fsck: fatal: inline CP bitmaps exceed header capacity\n");
			return -EINVAL;
		}
	}

	ctx->sit_ver_bm = calloc(1, ctx->sit_ver_bm_bytes ? ctx->sit_ver_bm_bytes : 1);
	ctx->nit_ver_bm = calloc(1, ctx->nit_ver_bm_bytes ? ctx->nit_ver_bm_bytes : 1);
	ctx->disk_sit = calloc(ctx->seg_main, sizeof(*ctx->disk_sit));
	ctx->claim_bm = calloc(1, (ctx->main_blocks + 3ULL) / 4ULL);
	ctx->recon_ssa = calloc(ctx->seg_main, sizeof(*ctx->recon_ssa));
	ctx->dirty_sit_blks = calloc(1, (ctx->req_sit_blks + 7U) / 8U + 1U);
	ctx->dirty_nit_blks = calloc(1, (ctx->req_nit_blks + 7U) / 8U + 1U);
	if (!ctx->sit_ver_bm || !ctx->nit_ver_bm || !ctx->disk_sit ||
	    !ctx->claim_bm || !ctx->recon_ssa ||
	    !ctx->dirty_sit_blks || !ctx->dirty_nit_blks)
		return -ENOMEM;

	/* Copy inline SIT/NIT shadow slot bitmaps if present inline. */
	{
		uint32_t s_bytes = kfs_le32_to_cpu(ctx->cp.sit_ver_bitmap_bytes);
		uint32_t n_bytes = kfs_le32_to_cpu(ctx->cp.nit_ver_bitmap_bytes);

		if ((uint64_t)s_bytes + (uint64_t)n_bytes <=
		    KFS_CP_INLINE_BITMAP_BYTES) {
			memcpy(ctx->sit_ver_bm, ctx->cp.inline_bitmaps, s_bytes);
			memcpy(ctx->nit_ver_bm,
			       ctx->cp.inline_bitmaps + s_bytes, n_bytes);
		}
	}

	/* Read active SSA, overflow bitmaps, and orphan blocks from pack. */
	base = kfs_cp_pack_blkaddr(&ctx->sb, ctx->active_cp_pack);
	ssa_blks = kfs_le32_to_cpu(ctx->cp.active_ssa_blocks);
	bm_blks = kfs_le32_to_cpu(ftrs[ctx->active_cp_pack].bitmap_blocks);
	orphan_blks = kfs_le32_to_cpu(ctx->cp.orphan_blocks);

	/*
	 * Load CP_SSA snapshots mapped in ascending active enum order
	 * (2 heads -> {0,3}; 4 heads -> {0,1,3,4}; 6 heads -> {0..5}).
	 */
	{
		uint32_t ssa_pos = 0;

		for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
			struct kfs_ssa_block sb0, sb1;

			if (!kfs_curseg_is_active(ctx->active_heads, h))
				continue;
			if (ssa_pos + 2U > ssa_blks)
				break;
			if (kfs_read_blk(ctx->meta_fd, base + 1U + ssa_pos, &sb0) < 0 ||
			    kfs_read_blk(ctx->meta_fd, base + 2U + ssa_pos, &sb1) < 0)
				return -EIO;
			memcpy(&ctx->active_ssa[h][0], sb0.entries,
			       sizeof(sb0.entries));
			memcpy(&ctx->active_ssa[h][KFS_SSA_ENTRIES_PER_BLOCK],
			       sb1.entries, sizeof(sb1.entries));
			ssa_pos += 2U;
		}
	}

	for (uint32_t i = 0; i < bm_blks; i++) {
		struct kfs_cp_bitmap bm;
		uint32_t btype, boff, vlen;

		if (kfs_read_blk(ctx->meta_fd, base + 1U + ssa_blks + i, &bm) < 0)
			return -EIO;
		btype = kfs_le32_to_cpu(bm.bitmap_type);
		boff = kfs_le32_to_cpu(bm.byte_offset);
		vlen = kfs_le32_to_cpu(bm.valid_bytes);
		if (vlen > KFS_CP_BITMAP_DATA_BYTES)
			vlen = KFS_CP_BITMAP_DATA_BYTES;
		if (btype == KFS_CP_BITMAP_SIT &&
		    (uint64_t)boff + vlen <= ctx->sit_ver_bm_bytes) {
			memcpy(ctx->sit_ver_bm + boff, bm.data, vlen);
		} else if (btype == KFS_CP_BITMAP_NIT &&
			   (uint64_t)boff + vlen <= ctx->nit_ver_bm_bytes) {
			memcpy(ctx->nit_ver_bm + boff, bm.data, vlen);
		}
	}

	if (orphan_blks > 0) {
		ctx->orphans = calloc((size_t)orphan_blks * KFS_ORPHANS_PER_BLOCK,
				      sizeof(uint64_t));
		if (!ctx->orphans)
			return -ENOMEM;
		for (uint32_t i = 0; i < orphan_blks; i++) {
			struct kfs_cp_orphan ob;
			uint32_t cnt;

			if (kfs_read_blk(ctx->meta_fd,
					 base + 1U + ssa_blks + bm_blks + i,
					 &ob) < 0)
				return -EIO;
			cnt = kfs_le32_to_cpu(ob.entry_count);
			if (cnt > KFS_ORPHANS_PER_BLOCK)
				cnt = KFS_ORPHANS_PER_BLOCK;
			for (uint32_t j = 0; j < cnt; j++)
				ctx->orphans[ctx->orphan_cnt++] =
					kfs_le64_to_cpu(ob.inos[j]);
		}
	}

	return 0;
}

static int pass0_load_sit_nit(struct fsck_ctx *ctx)
{
	/* Load and verify every active shadow SIT block. */
	for (uint32_t i = 0; i < ctx->req_sit_blks; i++) {
		int slot = kfs_bit_test(ctx->sit_ver_bm, i) ? 1 : 0;
		uint64_t baddr = kfs_sit_blkaddr(&ctx->sb, i, slot);
		struct kfs_sit_block sblk;

		if (kfs_read_blk(ctx->meta_fd, baddr, &sblk) < 0 ||
		    !kfs_meta_verify(ctx->csum_seed, &sblk, KFS_BLK_SIT, baddr)) {
			fprintf(stderr,
				"fsck: Pass 0: corrupt SIT block %u (slot %d, blk %" PRIu64 ")\n",
				i, slot, baddr);
			fsck_err(ctx, true);
			kfs_bit_set(ctx->dirty_sit_blks, i);
			continue;
		}
		for (uint32_t j = 0; j < KFS_SIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t seg = (uint64_t)i * KFS_SIT_ENTRIES_PER_BLOCK + j;

			if (seg >= ctx->seg_main)
				break;
			ctx->disk_sit[seg] = sblk.entries[j];
		}
	}

	/* Load and verify every active shadow NIT block. */
	for (uint32_t i = 0; i < ctx->req_nit_blks; i++) {
		int slot = kfs_bit_test(ctx->nit_ver_bm, i) ? 1 : 0;
		uint64_t baddr = kfs_nit_blkaddr(&ctx->sb, i, slot);
		struct kfs_nit_block nblk;

		if (kfs_read_blk(ctx->meta_fd, baddr, &nblk) < 0 ||
		    !kfs_meta_verify(ctx->csum_seed, &nblk, KFS_BLK_NIT, baddr)) {
			fprintf(stderr,
				"fsck: Pass 0: corrupt NIT block %u (slot %d, blk %" PRIu64 ")\n",
				i, slot, baddr);
			fsck_err(ctx, true);
			kfs_bit_set(ctx->dirty_nit_blks, i);
			continue;
		}
		for (uint32_t j = 0; j < KFS_NIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t nid = (uint64_t)i * KFS_NIT_ENTRIES_PER_BLOCK + j;
			uint64_t ino, blk;
			uint32_t gen, flg;

			if (nid >= ctx->max_nid)
				break;
			ino = kfs_le64_to_cpu(nblk.entries[j].ino);
			blk = kfs_le64_to_cpu(nblk.entries[j].blk_addr);
			gen = kfs_le32_to_cpu(nblk.entries[j].gen);
			flg = kfs_le32_to_cpu(nblk.entries[j].flags);
			if (ino != 0 || blk != 0 || gen != 0 || flg != 0) {
				struct nit_rec *nr = nit_upsert(ctx, nid);

				if (!nr)
					return -ENOMEM;
				nr->ino = ino;
				nr->blk_addr = blk;
				nr->gen = gen;
				nr->flags = flg;
			}
		}
	}
	return 0;
}

static int cmp_rfr_tx(const void *a, const void *b)
{
	const struct rfr_tx *ta = a;
	const struct rfr_tx *tb = b;

	if (ta->tx_id < tb->tx_id)
		return -1;
	if (ta->tx_id > tb->tx_id)
		return 1;
	return 0;
}

static int cmp_rfr_blk_seq(const void *a, const void *b)
{
	const struct rfr_blk *ba = *(const struct rfr_blk *const *)a;
	const struct rfr_blk *bb = *(const struct rfr_blk *const *)b;

	if (ba->tx_seq < bb->tx_seq)
		return -1;
	if (ba->tx_seq > bb->tx_seq)
		return 1;
	return 0;
}

static struct rfr_tx *find_or_add_tx(struct rfr_tx **txs, size_t *cnt,
				     size_t *cap, uint64_t tx_id)
{
	for (size_t i = 0; i < *cnt; i++) {
		if ((*txs)[i].tx_id == tx_id)
			return &(*txs)[i];
	}
	if (*cnt == *cap) {
		size_t ncap = *cap ? (*cap * 2) : 16;
		struct rfr_tx *n = realloc(*txs, ncap * sizeof(*n));

		if (!n)
			return NULL;
		*txs = n;
		*cap = ncap;
	}
	struct rfr_tx *t = &(*txs)[(*cnt)++];
	memset(t, 0, sizeof(*t));
	t->tx_id = tx_id;
	return t;
}

/*
 * Resolve the true owning inode number for a KFS_BLK_CSUM or KFS_BLK_XATTR
 * block replayed from a committed RFR transaction. Prefer an exact reference
 * match from any KFS_BLK_INODE / leaf KFS_BLK_EXT_NODE in the same tx so
 * multi-inode namespace transactions never mis-attribute a new auxiliary NID.
 */
static uint64_t rfr_resolve_aux_owner_ino(const struct rfr_tx *t,
					  uint16_t blk_type, uint64_t nid)
{
	uint64_t single_ino = 0;
	uint32_t inode_cnt = 0;

	for (uint32_t k = 0; k < t->tx_total; k++) {
		const struct rfr_blk *b = t->blks[k];

		if (b->blk_type == KFS_BLK_INODE) {
			const struct kfs_inode *in = (const void *)b->data;
			uint64_t ino = kfs_le64_to_cpu(in->ino);

			if (blk_type == KFS_BLK_XATTR &&
			    kfs_nid_gen_nid(kfs_le64_to_cpu(in->xattr_nid_gen)) == nid)
				return ino;
			if (blk_type == KFS_BLK_CSUM &&
			    !(kfs_le64_to_cpu(in->flags) &
			      (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY)) &&
			    kfs_le16_to_cpu(in->ext_depth) == 0) {
				uint32_t front = inode_front_cap(in);
				uint16_t cnt = kfs_le16_to_cpu(in->ext_count);
				uint32_t max_e = front / (uint32_t)sizeof(struct kfs_extent);
				uint16_t lim = (cnt < max_e) ? cnt : (uint16_t)max_e;

				for (uint16_t j = 0; j < lim; j++) {
					struct kfs_extent ext;

					memcpy(&ext, in->payload +
					       (size_t)j * sizeof(ext), sizeof(ext));
					if ((kfs_le16_to_cpu(ext.flags) & KFS_EXT_CSUM_VALID) &&
					    kfs_nid_gen_nid(kfs_le64_to_cpu(ext.csum_nid_gen)) == nid)
						return ino;
				}
			}

			if (inode_cnt == 0)
				single_ino = ino;
			else if (single_ino != ino)
				single_ino = 0;
			inode_cnt++;
		} else if (b->blk_type == KFS_BLK_EXT_NODE) {
			const struct kfs_ext_node *en = (const void *)b->data;
			uint64_t ino = kfs_le64_to_cpu(en->nhdr.owner_ino);

			if (blk_type == KFS_BLK_CSUM &&
			    kfs_le16_to_cpu(en->nhdr.level) == 0) {
				uint16_t cnt = kfs_le16_to_cpu(en->nhdr.entries);

				if (cnt > KFS_EXT_LEAF_MAX)
					cnt = KFS_EXT_LEAF_MAX;
				for (uint16_t j = 0; j < cnt; j++) {
					const struct kfs_extent *ext = &en->body.leaf[j];

					if ((kfs_le16_to_cpu(ext->flags) & KFS_EXT_CSUM_VALID) &&
					    kfs_nid_gen_nid(kfs_le64_to_cpu(ext->csum_nid_gen)) == nid)
						return ino;
				}
			}
		}
	}
	return single_ino;
}

/*
 * Walk HOT_NODE and WARM_NODE curseg next_blkaddr chains per
 * docs/recovery-protocol.md §3.2:
 *   - Stop at the first block failing kfs_meta_verify(), cp_ver mismatch,
 *     out-of-range address, or visited cycle.
 *   - Skip tx_id == 0 or tx_id <= cp.last_tx_id WITHOUT aborting the chain!
 *   - Replay only complete committed tx_id groups (KFS_META_TX_COMMIT +
 *     contiguous 0..tx_total-1) in ascending tx_id order.
 */
static int pass0_rfr_replay(struct fsck_ctx *ctx)
{
	static const enum kfs_curseg_type node_heads[2] = {
		CURSEG_HOT_NODE,
		CURSEG_WARM_NODE,
	};
	uint8_t *visited = calloc(1, (ctx->main_blocks + 7ULL) / 8ULL + 1ULL);
	struct rfr_tx *txs = NULL;
	size_t tx_cnt = 0, tx_cap = 0;
	int rc = 0;

	if (!visited)
		return -ENOMEM;

	for (size_t hi = 0; hi < 2; hi++) {
		enum kfs_curseg_type h = node_heads[hi];
		uint64_t seg, blk;
		uint16_t off;

		if (!kfs_curseg_is_active(ctx->active_heads, (uint32_t)h))
			continue;
		seg = kfs_le64_to_cpu(ctx->cp.curseg[h].segno);
		off = kfs_le16_to_cpu(ctx->cp.curseg[h].next_blkoff);
		if (seg >= ctx->seg_main || off >= KFS_BLOCKS_PER_SEG)
			continue;

		blk = seg_to_blk(ctx, seg) + off;
		while (is_main_blk(ctx, blk)) {
			uint64_t rel = blk - ctx->main_blkaddr;
			uint8_t buf[KFS_BLOCK_SIZE];
			struct kfs_meta_hdr *mh = (void *)buf;
			uint64_t next_blk, tx_id;
			uint16_t btype, mflags;

			if (kfs_bit_test(visited, rel))
				break;
			kfs_bit_set(visited, rel);

			if (kfs_read_blk(ctx->fd, blk, buf) < 0)
				break;
			if (!kfs_meta_verify(ctx->csum_seed, buf, 0, blk))
				break;
			if (kfs_le64_to_cpu(mh->cp_ver) != ctx->cp_ver)
				break;

			next_blk = kfs_le64_to_cpu(mh->next_blkaddr);
			tx_id = kfs_le64_to_cpu(mh->tx_id);
			btype = kfs_le16_to_cpu(mh->blk_type);
			mflags = kfs_le16_to_cpu(mh->flags);

			if (tx_id != 0 && tx_id > ctx->last_tx_id) {
				struct rfr_tx *t;
				struct rfr_blk *rb;

				ctx->rfr_seen = true;
				t = find_or_add_tx(&txs, &tx_cnt, &tx_cap, tx_id);
				rb = malloc(sizeof(*rb));
				if (!t || !rb) {
					free(rb);
					rc = -ENOMEM;
					goto out;
				}
				rb->blkaddr = blk;
				rb->tx_id = tx_id;
				rb->tx_seq = kfs_le32_to_cpu(mh->tx_seq);
				rb->tx_total = kfs_le32_to_cpu(mh->tx_total);
				rb->blk_type = btype;
				rb->flags = mflags;
				memcpy(rb->data, buf, KFS_BLOCK_SIZE);

				if (t->cnt == t->cap) {
					size_t ncap = t->cap ? t->cap * 2 : 8;
					struct rfr_blk **nb = realloc(
						t->blks, ncap * sizeof(*nb));

					if (!nb) {
						free(rb);
						rc = -ENOMEM;
						goto out;
					}
					t->blks = nb;
					t->cap = ncap;
				}
				t->blks[t->cnt++] = rb;
				if (mflags & KFS_META_TX_COMMIT) {
					if (t->has_commit || rb->tx_total == 0)
						t->malformed = true;
					t->has_commit = true;
					t->tx_total = rb->tx_total;
				}
			}

			if (next_blk == KFS_NULL_BLKADDR || next_blk == blk)
				break;
			blk = next_blk;
		}
	}

	if (tx_cnt == 0)
		goto out;

	qsort(txs, tx_cnt, sizeof(*txs), cmp_rfr_tx);

	for (size_t i = 0; i < tx_cnt; i++) {
		struct rfr_tx *t = &txs[i];
		bool complete = t->has_commit && !t->malformed &&
				t->tx_total > 0 && t->cnt == t->tx_total;

		if (complete) {
			qsort(t->blks, t->cnt, sizeof(*t->blks), cmp_rfr_blk_seq);
			for (uint32_t s = 0; s < t->tx_total; s++) {
				if (t->blks[s]->tx_seq != s) {
					complete = false;
					break;
				}
			}
		}

		if (!complete) {
			fprintf(stderr,
				"fsck: Pass 0: discarding incomplete RFR tx_id=%" PRIu64
				" (blks=%zu, commit=%d, total=%u)\n",
				t->tx_id, t->cnt, t->has_commit ? 1 : 0, t->tx_total);
			/* Torn uncommitted tx needs a clean CP to supersede it. */
			fsck_err(ctx, true);
			continue;
		}

		if (ctx->opts.verbose) {
			printf("Pass 0: replaying committed RFR tx_id=%" PRIu64
			       " (%u blocks)\n", t->tx_id, t->tx_total);
		}
		ctx->rfr_tx_replayed++;
		ctx->last_tx_id = t->tx_id;
		/* Uncheckpointed committed RFR requires CP commit in repair mode. */
		fsck_err(ctx, true);

		for (uint32_t s = 0; s < t->tx_total; s++) {
			struct rfr_blk *rb = t->blks[s];
			struct kfs_meta_hdr *mh = (void *)rb->data;
			uint64_t owner_nid = kfs_le64_to_cpu(mh->owner_nid);

			if (rb->blk_type == KFS_BLK_INODE ||
			    rb->blk_type == KFS_BLK_EXT_NODE ||
			    rb->blk_type == KFS_BLK_CSUM ||
			    rb->blk_type == KFS_BLK_XATTR) {
				struct nit_rec *nr;

				if (owner_nid == KFS_INVALID_NID ||
				    owner_nid >= ctx->max_nid)
					continue;
				nr = nit_upsert(ctx, owner_nid);
				if (!nr) {
					rc = -ENOMEM;
					goto out;
				}
				bool was_prefree = (nr->flags & KFS_NIT_FLAG_PREFREE) != 0;

				nr->blk_addr = rb->blkaddr;
				nr->flags &= ~KFS_NIT_FLAG_PREFREE;
				if (was_prefree)
					nr->gen = (nr->gen + 1U) & KFS_NID_GEN_MASK;
				if (rb->blk_type == KFS_BLK_INODE) {
					const struct kfs_inode *in = (const void *)rb->data;
					nr->ino = kfs_le64_to_cpu(in->ino);
				} else if (rb->blk_type == KFS_BLK_EXT_NODE) {
					const struct kfs_ext_node *en = (const void *)rb->data;
					nr->ino = kfs_le64_to_cpu(en->nhdr.owner_ino);
				} else {
					uint64_t resolved = rfr_resolve_aux_owner_ino(
						t, rb->blk_type, owner_nid);

					if (resolved != 0)
						nr->ino = resolved;
					else if (was_prefree)
						nr->ino = 0;
				}
				nr->dirty = 1;
				mark_nit_blk_dirty(ctx, owner_nid);
			} else if (rb->blk_type == KFS_BLK_TX_DENTRY) {
				if (ctx->rfr_dentry_cnt == ctx->rfr_dentry_cap) {
					size_t ncap = ctx->rfr_dentry_cap ?
						      ctx->rfr_dentry_cap * 2 : 8;
					struct kfs_tx_dentry_rec *nd = realloc(
						ctx->rfr_dentries, ncap * sizeof(*nd));

					if (!nd) {
						rc = -ENOMEM;
						goto out;
					}
					ctx->rfr_dentries = nd;
					ctx->rfr_dentry_cap = ncap;
				}
				memcpy(&ctx->rfr_dentries[ctx->rfr_dentry_cnt++],
				       rb->data, sizeof(struct kfs_tx_dentry_rec));
			}
		}
	}

out:
	for (size_t i = 0; i < tx_cnt; i++) {
		for (size_t j = 0; j < txs[i].cnt; j++)
			free(txs[i].blks[j]);
		free(txs[i].blks);
	}
	free(txs);
	free(visited);
	return rc;
}

/* Pass 1: Audit all live NIT entries, generation tags, and inode headers. */

static bool is_valid_mode(uint32_t mode)
{
	return kfs_mode_to_ftype(mode) != KFS_FT_UNKNOWN;
}

static void audit_inode_fields(struct fsck_ctx *ctx, struct inode_rec *ir)
{
	struct kfs_inode *in = &ir->raw;
	uint32_t mode = kfs_le32_to_cpu(in->mode);
	uint64_t flags = kfs_le64_to_cpu(in->flags);
	uint32_t xlen = kfs_le32_to_cpu(in->inline_xattr_len);
	uint16_t ext_depth = kfs_le16_to_cpu(in->ext_depth);
	uint16_t ext_count = kfs_le16_to_cpu(in->ext_count);
	uint32_t dir_depth = kfs_le32_to_cpu(in->dir_depth);
	uint64_t size = kfs_le64_to_cpu(in->size);
	uint32_t front;

	if (kfs_le64_to_cpu(in->ino) != ir->ino) {
		fprintf(stderr,
			"fsck: Pass 1: inode %" PRIu64 " header ino=%" PRIu64 " mismatch\n",
			ir->ino, (uint64_t)kfs_le64_to_cpu(in->ino));
		fsck_err(ctx, true);
		if (ctx->opts.repair) {
			in->ino = kfs_cpu_to_le64(ir->ino);
			ir->dirty = 1;
		}
	}

	if (!is_valid_mode(mode)) {
		fprintf(stderr, "fsck: Pass 1: inode %" PRIu64 " invalid mode 0%o\n",
			ir->ino, mode);
		fsck_err(ctx, false);
	}

	if ((flags & KFS_INODE_DATA_CSUM) && (flags & KFS_INODE_NOCOW_IPU)) {
		fprintf(stderr,
			"fsck: Pass 1: inode %" PRIu64 " has both DATA_CSUM and NOCOW_IPU\n",
			ir->ino);
		fsck_err(ctx, true);
		if (ctx->opts.repair) {
			flags &= ~KFS_INODE_NOCOW_IPU;
			in->flags = kfs_cpu_to_le64(flags);
			ir->dirty = 1;
		}
	}

	if (xlen > KFS_INLINE_XATTR_MAX || (xlen % KFS_INLINE_XATTR_ALIGN) != 0) {
		fprintf(stderr,
			"fsck: Pass 1: inode %" PRIu64 " invalid inline_xattr_len=%u\n",
			ir->ino, xlen);
		fsck_err(ctx, true);
		if (ctx->opts.repair) {
			xlen = 0;
			in->inline_xattr_len = 0;
			flags &= ~KFS_INODE_INLINE_XATTR;
			in->flags = kfs_cpu_to_le64(flags);
			ir->dirty = 1;
		}
	}

	front = (xlen <= KFS_INODE_PAYLOAD_SIZE) ?
		(KFS_INODE_PAYLOAD_SIZE - xlen) : 0;

	if ((flags & KFS_INODE_INLINE_XATTR) && xlen >= sizeof(struct kfs_xattr_hdr)) {
		if (!is_valid_xattr_area(in->payload + front, xlen, NULL)) {
			fprintf(stderr,
				"fsck: Pass 1: inode %" PRIu64 " corrupt inline xattr tail\n",
				ir->ino);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				memset(in->payload + front, 0, xlen);
				in->inline_xattr_len = 0;
				flags &= ~KFS_INODE_INLINE_XATTR;
				in->flags = kfs_cpu_to_le64(flags);
				ir->dirty = 1;
			}
		}
	}

	if (flags & KFS_INODE_INLINE_DATA) {
		if ((!S_ISREG(mode) && !S_ISLNK(mode)) ||
		    size > front || ext_depth != 0 || ext_count != 0) {
			fprintf(stderr,
				"fsck: Pass 1: inode %" PRIu64 " invalid INLINE_DATA state "
				"(size=%" PRIu64 ", front=%u, ext=%u/%u)\n",
				ir->ino, size, front, ext_depth, ext_count);
			fsck_err(ctx, false);
		}
	}

	if (flags & KFS_INODE_INLINE_DENTRY) {
		if (!S_ISDIR(mode) || dir_depth != 0 ||
		    ext_depth != 0 || ext_count != 0) {
			fprintf(stderr,
				"fsck: Pass 1: inode %" PRIu64 " invalid INLINE_DENTRY state\n",
				ir->ino);
			fsck_err(ctx, false);
		}
	}

	if (ext_depth > KFS_EXT_MAX_DEPTH) {
		fprintf(stderr,
			"fsck: Pass 1: inode %" PRIu64 " ext_depth=%u exceeds max %u\n",
			ir->ino, ext_depth, KFS_EXT_MAX_DEPTH);
		fsck_err(ctx, false);
	} else if (!(flags & (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY))) {
		uint32_t esz = (ext_depth == 0) ? (uint32_t)sizeof(struct kfs_extent) :
						  (uint32_t)sizeof(struct kfs_ext_idx);
		if ((uint32_t)ext_count > front / esz) {
			fprintf(stderr,
				"fsck: Pass 1: inode %" PRIu64 " ext_count=%u exceeds payload\n",
				ir->ino, ext_count);
			fsck_err(ctx, false);
		}
	}

	if (S_ISDIR(mode) && dir_depth > KFS_DIR_MAX_DEPTH) {
		fprintf(stderr,
			"fsck: Pass 1: dir inode %" PRIu64 " dir_depth=%u exceeds max\n",
			ir->ino, dir_depth);
		fsck_err(ctx, false);
	}
}

static int pass1_audit_nit_and_inodes(struct fsck_ctx *ctx)
{
	/* First pass over NIT: verify blocks, populate live inodes. */
	for (size_t i = 0; i < ctx->nit_cap; i++) {
		struct nit_rec *nr = &ctx->nit_tab[i];
		uint8_t buf[KFS_BLOCK_SIZE];
		struct kfs_meta_hdr *mh = (void *)buf;
		uint16_t btype;

		if (!nr->occupied || nr->ino == 0)
			continue;

		if (nr->flags & KFS_NIT_FLAG_PREFREE) {
			/* Prefree NID awaiting CP recycle: clear cleanly in repair mode. */
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
			continue;
		}

		if (nr->nid < KFS_ROOT_INO || nr->nid >= ctx->max_nid) {
			fprintf(stderr,
				"fsck: Pass 1: invalid live NID %" PRIu64 " (ino=%" PRIu64 ")\n",
				nr->nid, nr->ino);
			fsck_err(ctx, true);
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
			continue;
		}

		if (!is_main_blk(ctx, nr->blk_addr)) {
			fprintf(stderr,
				"fsck: Pass 1: NID %" PRIu64 " blk_addr=%" PRIu64 " out of Main Area\n",
				nr->nid, nr->blk_addr);
			fsck_err(ctx, true);
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
			continue;
		}

		if (kfs_read_blk(ctx->fd, nr->blk_addr, buf) < 0 ||
		    !kfs_meta_verify(ctx->csum_seed, buf, 0, nr->blk_addr)) {
			fprintf(stderr,
				"fsck: Pass 1: corrupt node block for NID %" PRIu64
				" at blk %" PRIu64 "\n", nr->nid, nr->blk_addr);
			fsck_err(ctx, true);
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
			continue;
		}

		btype = kfs_le16_to_cpu(mh->blk_type);
		nr->blk_type = btype;

		if (kfs_le64_to_cpu(mh->owner_nid) != nr->nid) {
			fprintf(stderr,
				"fsck: Pass 1: NID %" PRIu64 " header owner_nid=%" PRIu64 " mismatch\n",
				nr->nid, (uint64_t)kfs_le64_to_cpu(mh->owner_nid));
			fsck_err(ctx, true);
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
			continue;
		}

		if (nr->nid == nr->ino) {
			struct inode_rec *ir;

			if (btype != KFS_BLK_INODE) {
				fprintf(stderr,
					"fsck: Pass 1: inode NID %" PRIu64 " has blk_type=%u\n",
					nr->nid, btype);
				fsck_err(ctx, true);
				if (ctx->opts.repair)
					nit_free_entry(ctx, nr);
				continue;
			}
			if (!claim_block(ctx, nr->blk_addr, nr->nid, 0,
					 KFS_SSA_TYPE_NODE, "inode")) {
				fsck_err(ctx, true);
				if (ctx->opts.repair)
					nit_free_entry(ctx, nr);
				continue;
			}
			nr->referenced = 1;
			ir = ino_upsert(ctx, nr->nid);
			if (!ir)
				return -ENOMEM;
			ir->blk_addr = nr->blk_addr;
			memcpy(&ir->raw, buf, KFS_BLOCK_SIZE);
			audit_inode_fields(ctx, ir);
		} else {
			if (btype != KFS_BLK_EXT_NODE &&
			    btype != KFS_BLK_CSUM &&
			    btype != KFS_BLK_XATTR) {
				fprintf(stderr,
					"fsck: Pass 1: non-inode NID %" PRIu64
					" has unexpected blk_type=%u\n",
					nr->nid, btype);
				fsck_err(ctx, true);
				if (ctx->opts.repair)
					nit_free_entry(ctx, nr);
				continue;
			}
			/* Claimed and verified by owning inode in Pass 2. */
		}
	}

	/* Mark CP_ORPHAN inodes; reclaim nlink==0 orphans in repair mode. */
	for (size_t i = 0; i < ctx->orphan_cnt; i++) {
		struct inode_rec *ir = ino_find(ctx, ctx->orphans[i]);

		if (!ir || ir->dead)
			continue;
		ir->orphan_listed = 1;
		if (kfs_le32_to_cpu(ir->raw.nlink) == 0) {
			fprintf(stderr,
				"fsck: Pass 1: reclaiming CP_ORPHAN inode %" PRIu64 "\n",
				ir->ino);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				struct nit_rec *nr = nit_find(ctx, ir->ino);

				ir->dead = 1;
				unclaim_block(ctx, ir->blk_addr);
				nit_free_entry(ctx, nr);
			}
		}
	}

	return 0;
}

/* Pass 2: Extent B+trees, KFS_BLK_CSUM, KFS_BLK_XATTR, 2-bit claim bitmap. */

struct ext_walk_state {
	struct fsck_ctx	*ctx;
	struct inode_rec *ir;
	bool		is_dir;
	bool		has_prev;
	uint64_t	prev_end_lblk;
};

static bool verify_and_claim_csum_node(struct fsck_ctx *ctx,
				       struct inode_rec *ir,
				       uint64_t csum_nid_gen,
				       struct kfs_csum_block *cblk_out)
{
	uint64_t cnid = kfs_nid_gen_nid(csum_nid_gen);
	uint16_t cgen = kfs_nid_gen_gen(csum_nid_gen);
	struct nit_rec *nr = nit_find(ctx, cnid);

	if (!nr || nr->ino != ir->ino || nr->blk_type != KFS_BLK_CSUM ||
	    (nr->gen & KFS_NID_GEN_MASK) != cgen) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " bad csum_nid_gen "
			"(nid=%" PRIu64 " gen=%u)\n", ir->ino, cnid, cgen);
		return false;
	}
	if (!nr->referenced) {
		if (!claim_block(ctx, nr->blk_addr, cnid, 0,
				 KFS_SSA_TYPE_NODE, "csum-node"))
			return false;
		nr->referenced = 1;
	}
	if (cblk_out) {
		if (kfs_read_blk(ctx->fd, nr->blk_addr, cblk_out) < 0 ||
		    !kfs_meta_verify(ctx->csum_seed, cblk_out,
				     KFS_BLK_CSUM, nr->blk_addr))
			return false;
	}
	return true;
}

/* Returns true if extent is valid; false if extent should be dropped on repair. */
static bool audit_one_extent(struct ext_walk_state *ws,
			     const struct kfs_extent *ext)
{
	struct fsck_ctx *ctx = ws->ctx;
	struct inode_rec *ir = ws->ir;
	uint64_t lblk = kfs_le64_to_cpu(ext->logical_blk);
	uint64_t pblk = kfs_le64_to_cpu(ext->physical_blk);
	uint32_t len = kfs_le32_to_cpu(ext->len);
	uint16_t eflags = kfs_le16_to_cpu(ext->flags);
	uint16_t coff = kfs_le16_to_cpu(ext->csum_off);
	uint64_t cnid_gen = kfs_le64_to_cpu(ext->csum_nid_gen);
	uint8_t ssa_type = ws->is_dir ? KFS_SSA_TYPE_DIR : KFS_SSA_TYPE_DATA;
	struct kfs_csum_block cblk;
	bool have_csum = false;

	if (len == 0 || lblk + len < lblk || pblk + len < pblk) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " malformed extent "
			"(lblk=%" PRIu64 " len=%u)\n", ir->ino, lblk, len);
		fsck_err(ctx, true);
		return false;
	}
	if (ws->has_prev && lblk < ws->prev_end_lblk) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " overlapping/unsorted extent "
			"(lblk=%" PRIu64 " < prev_end=%" PRIu64 ")\n",
			ir->ino, lblk, ws->prev_end_lblk);
		fsck_err(ctx, true);
		return false;
	}
	if (!is_main_blk(ctx, pblk) || !is_main_blk(ctx, pblk + len - 1ULL)) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " extent pblk=%" PRIu64 "+%u "
			"outside Main Area\n", ir->ino, pblk, len);
		fsck_err(ctx, true);
		return false;
	}

	if (eflags & KFS_EXT_CSUM_VALID) {
		if (len > KFS_CSUM_PER_BLOCK ||
		    (uint32_t)coff + len > KFS_CSUM_PER_BLOCK) {
			fprintf(stderr,
				"fsck: Pass 2: inode %" PRIu64 " CSUM_VALID extent "
				"exceeds csum block bounds (off=%u len=%u)\n",
				ir->ino, coff, len);
			fsck_err(ctx, true);
			return false;
		}
	} else if (len > KFS_EXT_MAX_LEN_NOCSUM) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " extent len=%u exceeds max\n",
			ir->ino, len);
		fsck_err(ctx, true);
		return false;
	}

	/*
	 * Claim physical data/dir blocks BEFORE claiming any KFS_BLK_CSUM node
	 * so that dropping a cross-linked extent does not falsely keep an
	 * otherwise unreferenced KFS_BLK_CSUM node alive.
	 */
	for (uint32_t j = 0; j < len; j++) {
		if (!claim_block(ctx, pblk + j, ir->ino, lblk + j, ssa_type,
				 ws->is_dir ? "dir-blk" : "data-blk")) {
			if (ctx->opts.repair) {
				for (uint32_t u = 0; u < j; u++)
					unclaim_block(ctx, pblk + u);
			}
			fsck_err(ctx, true);
			return false;
		}
	}

	if (eflags & KFS_EXT_CSUM_VALID) {
		if (!verify_and_claim_csum_node(ctx, ir, cnid_gen,
						ctx->opts.verify_data ? &cblk : NULL)) {
			fsck_err(ctx, false);
		} else {
			have_csum = ctx->opts.verify_data;
		}
	}

	/* Optional end-to-end data CRC32C verification (--verify-data). */
	if (have_csum && !(eflags & KFS_EXT_UNWRITTEN)) {
		uint8_t dbuf[KFS_BLOCK_SIZE];

		for (uint32_t j = 0; j < len; j++) {
			uint32_t expected = kfs_le32_to_cpu(cblk.csums[coff + j]);
			uint32_t actual;

			if (kfs_read_blk(ctx->fd, pblk + j, dbuf) < 0) {
				fprintf(stderr,
					"fsck: Pass 2: I/O error reading data blk %" PRIu64 "\n",
					pblk + j);
				fsck_err(ctx, false);
				continue;
			}
			actual = kfs_data_csum(ctx->csum_seed, dbuf);
			if (actual != expected) {
				fprintf(stderr,
					"fsck: Pass 2: DATA CRC32C MISMATCH ino=%" PRIu64
					" lblk=%" PRIu64 " pblk=%" PRIu64
					" (expected 0x%08x, got 0x%08x)\n",
					ir->ino, lblk + j, pblk + j, expected, actual);
				/* Data bitrot cannot be invented without redundancy. */
				fsck_err(ctx, false);
			}
		}
	}

	if (ws->is_dir)
		ino_add_dir_ext(ir, lblk, pblk, len);

	ir->actual_blocks += len;
	ws->has_prev = true;
	ws->prev_end_lblk = lblk + len;
	return true;
}

static bool walk_ext_node(struct ext_walk_state *ws, uint64_t child_nid_gen,
			  uint16_t expected_level, uint64_t min_lblk)
{
	struct fsck_ctx *ctx = ws->ctx;
	struct inode_rec *ir = ws->ir;
	uint64_t nid = kfs_nid_gen_nid(child_nid_gen);
	uint16_t gen = kfs_nid_gen_gen(child_nid_gen);
	struct nit_rec *nr = nit_find(ctx, nid);
	struct kfs_ext_node node;
	uint16_t level, entries, max_entries;
	bool node_dirty = false;

	if (!nr || nr->ino != ir->ino || nr->blk_type != KFS_BLK_EXT_NODE ||
	    (nr->gen & KFS_NID_GEN_MASK) != gen) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " invalid ext_node ref "
			"(nid=%" PRIu64 " gen=%u)\n", ir->ino, nid, gen);
		fsck_err(ctx, true);
		return false;
	}
	if (nr->referenced) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " ext_node cycle/shared nid=%" PRIu64 "\n",
			ir->ino, nid);
		fsck_err(ctx, true);
		return false;
	}
	if (!claim_block(ctx, nr->blk_addr, nid, 0, KFS_SSA_TYPE_NODE, "ext-node")) {
		fsck_err(ctx, true);
		return false;
	}
	nr->referenced = 1;

	if (kfs_read_blk(ctx->fd, nr->blk_addr, &node) < 0 ||
	    !kfs_meta_verify(ctx->csum_seed, &node, KFS_BLK_EXT_NODE, nr->blk_addr)) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " corrupt ext_node nid=%" PRIu64 "\n",
			ir->ino, nid);
		fsck_err(ctx, true);
		return false;
	}

	level = kfs_le16_to_cpu(node.nhdr.level);
	entries = kfs_le16_to_cpu(node.nhdr.entries);
	max_entries = kfs_le16_to_cpu(node.nhdr.max_entries);

	if (kfs_le64_to_cpu(node.nhdr.owner_ino) != ir->ino ||
	    level != expected_level ||
	    (level == 0 && (max_entries != KFS_EXT_LEAF_MAX || entries > KFS_EXT_LEAF_MAX)) ||
	    (level > 0 && (max_entries != KFS_EXT_IDX_MAX || entries > KFS_EXT_IDX_MAX))) {
		fprintf(stderr,
			"fsck: Pass 2: inode %" PRIu64 " bad ext_node header "
			"(nid=%" PRIu64 " lvl=%u/%u entries=%u/%u owner=%" PRIu64 ")\n",
			ir->ino, nid, level, expected_level, entries, max_entries,
			(uint64_t)kfs_le64_to_cpu(node.nhdr.owner_ino));
		fsck_err(ctx, true);
		return false;
	}

	if (level == 0) {
		uint16_t keep = 0;

		for (uint16_t i = 0; i < entries; i++) {
			uint64_t lblk = kfs_le64_to_cpu(node.body.leaf[i].logical_blk);

			if (i == 0 && lblk < min_lblk) {
				fprintf(stderr,
					"fsck: Pass 2: inode %" PRIu64
					" leaf min_lblk violation\n", ir->ino);
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					node_dirty = true;
					continue;
				}
			}
			if (audit_one_extent(ws, &node.body.leaf[i])) {
				if (keep != i)
					node.body.leaf[keep] = node.body.leaf[i];
				keep++;
			} else if (ctx->opts.repair) {
				node_dirty = true;
			}
		}
		if (node_dirty && ctx->opts.repair) {
			node.nhdr.entries = kfs_cpu_to_le16(keep);
			kfs_meta_set_csum(ctx->csum_seed, &node);
			kfs_write_blk(ctx->fd, nr->blk_addr, &node);
		}
	} else {
		uint16_t keep = 0;
		uint64_t prev_key = 0;

		for (uint16_t i = 0; i < entries; i++) {
			uint64_t key = kfs_le64_to_cpu(node.body.idx[i].logical_blk);
			uint64_t cng = kfs_le64_to_cpu(node.body.idx[i].child_nid_gen);

			if ((i == 0 && key < min_lblk) || (i > 0 && key <= prev_key)) {
				fprintf(stderr,
					"fsck: Pass 2: inode %" PRIu64
					" ext index key out of order\n", ir->ino);
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					node_dirty = true;
					continue;
				}
			}
			prev_key = key;
			if (walk_ext_node(ws, cng, (uint16_t)(level - 1U), key)) {
				if (keep != i)
					node.body.idx[keep] = node.body.idx[i];
				keep++;
			} else if (ctx->opts.repair) {
				node_dirty = true;
			}
		}
		if (node_dirty && ctx->opts.repair) {
			node.nhdr.entries = kfs_cpu_to_le16(keep);
			kfs_meta_set_csum(ctx->csum_seed, &node);
			kfs_write_blk(ctx->fd, nr->blk_addr, &node);
		}
	}
	return true;
}

static int pass2_audit_extents(struct fsck_ctx *ctx)
{
	for (size_t i = 0; i < ctx->ino_cap; i++) {
		struct inode_rec *ir = &ctx->ino_tab[i];
		uint64_t flags, xng;
		uint16_t depth, cnt;
		uint32_t front;

		if (!ir->occupied || ir->dead)
			continue;

		flags = kfs_le64_to_cpu(ir->raw.flags);
		xng = kfs_le64_to_cpu(ir->raw.xattr_nid_gen);
		depth = kfs_le16_to_cpu(ir->raw.ext_depth);
		cnt = kfs_le16_to_cpu(ir->raw.ext_count);
		front = inode_front_cap(&ir->raw);

		/* Audit external KFS_BLK_XATTR node if present. */
		if (xng != 0) {
			uint64_t xnid = kfs_nid_gen_nid(xng);
			uint16_t xgen = kfs_nid_gen_gen(xng);
			struct nit_rec *nr = nit_find(ctx, xnid);
			struct kfs_xattr_block xblk;
			bool xok = false;

			if (nr && nr->ino == ir->ino &&
			    nr->blk_type == KFS_BLK_XATTR &&
			    (nr->gen & KFS_NID_GEN_MASK) == xgen &&
			    !nr->referenced &&
			    kfs_read_blk(ctx->fd, nr->blk_addr, &xblk) == 0 &&
			    kfs_meta_verify(ctx->csum_seed, &xblk,
					    KFS_BLK_XATTR, nr->blk_addr) &&
			    is_valid_xattr_area((const uint8_t *)&xblk.xhdr,
						sizeof(xblk.xhdr) +
						KFS_XATTR_BLOCK_BODY_SIZE,
						NULL)) {
				if (claim_block(ctx, nr->blk_addr, xnid, 0,
						KFS_SSA_TYPE_NODE, "xattr")) {
					nr->referenced = 1;
					xok = true;
				}
			}
			if (!xok) {
				fprintf(stderr,
					"fsck: Pass 2: inode %" PRIu64
					" invalid external xattr ref nid=%" PRIu64 "\n",
					ir->ino, xnid);
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					ir->raw.xattr_nid_gen = 0;
					ir->dirty = 1;
				}
			}
		}

		if (flags & (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY)) {
			if (kfs_le64_to_cpu(ir->raw.blocks) != 0) {
				fprintf(stderr,
					"fsck: Pass 2: inline inode %" PRIu64
					" has blocks=%" PRIu64 " (expected 0)\n",
					ir->ino, (uint64_t)kfs_le64_to_cpu(ir->raw.blocks));
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					ir->raw.blocks = 0;
					ir->dirty = 1;
				}
			}
			continue;
		}

		struct ext_walk_state ws = {
			.ctx = ctx,
			.ir = ir,
			.is_dir = S_ISDIR(kfs_le32_to_cpu(ir->raw.mode)),
			.has_prev = false,
			.prev_end_lblk = 0,
		};

		if (depth == 0) {
			uint32_t max_e = front / (uint32_t)sizeof(struct kfs_extent);
			struct kfs_extent exts[KFS_INODE_PAYLOAD_SIZE /
					       sizeof(struct kfs_extent)];
			uint16_t lim = (cnt < max_e) ? cnt : (uint16_t)max_e;
			uint16_t keep = 0;
			bool changed = false;

			memcpy(exts, ir->raw.payload, lim * sizeof(struct kfs_extent));
			for (uint16_t j = 0; j < lim; j++) {
				if (audit_one_extent(&ws, &exts[j])) {
					if (keep != j)
						exts[keep] = exts[j];
					keep++;
				} else if (ctx->opts.repair) {
					changed = true;
				}
			}
			if (changed && ctx->opts.repair) {
				memset(ir->raw.payload, 0, front);
				memcpy(ir->raw.payload, exts,
				       keep * sizeof(struct kfs_extent));
				ir->raw.ext_count = kfs_cpu_to_le16(keep);
				ir->dirty = 1;
			}
		} else if (depth <= KFS_EXT_MAX_DEPTH) {
			uint32_t max_i = front / (uint32_t)sizeof(struct kfs_ext_idx);
			struct kfs_ext_idx idxs[KFS_INODE_PAYLOAD_SIZE /
						sizeof(struct kfs_ext_idx)];
			uint16_t lim = (cnt < max_i) ? cnt : (uint16_t)max_i;
			uint16_t keep = 0;
			uint64_t prev_key = 0;
			bool changed = false;

			memcpy(idxs, ir->raw.payload, lim * sizeof(struct kfs_ext_idx));
			for (uint16_t j = 0; j < lim; j++) {
				uint64_t key = kfs_le64_to_cpu(idxs[j].logical_blk);
				uint64_t cng = kfs_le64_to_cpu(idxs[j].child_nid_gen);

				if (j > 0 && key <= prev_key) {
					fprintf(stderr,
						"fsck: Pass 2: inode %" PRIu64
						" root ext_idx out of order\n", ir->ino);
					fsck_err(ctx, true);
					if (ctx->opts.repair) {
						changed = true;
						continue;
					}
				}
				prev_key = key;
				if (walk_ext_node(&ws, cng, (uint16_t)(depth - 1U), key)) {
					if (keep != j)
						idxs[keep] = idxs[j];
					keep++;
				} else if (ctx->opts.repair) {
					changed = true;
				}
			}
			if (changed && ctx->opts.repair) {
				memset(ir->raw.payload, 0, front);
				memcpy(ir->raw.payload, idxs,
				       keep * sizeof(struct kfs_ext_idx));
				ir->raw.ext_count = kfs_cpu_to_le16(keep);
				ir->dirty = 1;
			}
		}

		if (kfs_le64_to_cpu(ir->raw.blocks) != ir->actual_blocks) {
			fprintf(stderr,
				"fsck: Pass 2: inode %" PRIu64 " blocks=%" PRIu64
				" mismatch (actual=%" PRIu64 ")\n",
				ir->ino, (uint64_t)kfs_le64_to_cpu(ir->raw.blocks),
				ir->actual_blocks);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				ir->raw.blocks = kfs_cpu_to_le64(ir->actual_blocks);
				ir->dirty = 1;
			}
		}
	}

	/* Detect and prune unreferenced orphaned metadata nodes in NIT. */
	for (size_t i = 0; i < ctx->nit_cap; i++) {
		struct nit_rec *nr = &ctx->nit_tab[i];

		if (!nr->occupied || nr->ino == 0 || (nr->flags & KFS_NIT_FLAG_PREFREE))
			continue;
		if (!nr->referenced) {
			fprintf(stderr,
				"fsck: Pass 2: orphaned metadata NID %" PRIu64
				" (ino=%" PRIu64 " type=%u blk=%" PRIu64 ")\n",
				nr->nid, nr->ino, nr->blk_type, nr->blk_addr);
			fsck_err(ctx, true);
			if (ctx->opts.repair)
				nit_free_entry(ctx, nr);
		}
	}

	return 0;
}

/*
 * Idempotent replay of committed RFR KFS_BLK_TX_DENTRY records
 * (runs after Pass 2 so MLHT directory extents are already loaded).
 */

static void apply_rfr_dentries(struct fsck_ctx *ctx)
{
	for (size_t i = 0; i < ctx->rfr_dentry_cnt; i++) {
		const struct kfs_tx_dentry_rec *rec = &ctx->rfr_dentries[i];
		uint32_t op = kfs_le32_to_cpu(rec->op);
		uint16_t olen = kfs_le16_to_cpu(rec->old_name_len);
		uint16_t nlen = kfs_le16_to_cpu(rec->new_name_len);
		uint64_t old_dir_ino = kfs_le64_to_cpu(rec->old_dir_ino);
		uint64_t new_dir_ino = kfs_le64_to_cpu(rec->new_dir_ino);
		uint64_t target_ino = kfs_le64_to_cpu(rec->target_ino);
		uint64_t repl_ino = kfs_le64_to_cpu(rec->replaced_ino);
		const char *oname = (const char *)rec->names;
		const char *nname = (const char *)(rec->names + olen);
		struct inode_rec *odir, *ndir, *targ;
		uint64_t cur_ino = 0;

		if (olen > KFS_NAME_LEN || nlen > KFS_NAME_LEN ||
		    (uint32_t)olen + (uint32_t)nlen > sizeof(rec->names))
			continue;

		odir = old_dir_ino ? ino_find(ctx, old_dir_ino) : NULL;
		ndir = new_dir_ino ? ino_find(ctx, new_dir_ino) : NULL;
		targ = target_ino ? ino_find(ctx, target_ino) : NULL;

		switch (op) {
		case KFS_TX_CREATE:
		case KFS_TX_LINK:
			if (ndir && targ && nlen > 0 &&
			    !dir_find_entry(ctx, ndir, nname, nlen, &cur_ino, NULL)) {
				if (ctx->opts.repair)
					dir_add_entry(ctx, ndir, nname, nlen,
						      target_ino, rec->file_type);
			}
			break;
		case KFS_TX_UNLINK:
			if (odir && olen > 0 &&
			    dir_find_entry(ctx, odir, oname, olen, &cur_ino, NULL) &&
			    cur_ino == target_ino) {
				if (ctx->opts.repair)
					dir_remove_entry(ctx, odir, oname, olen);
			}
			break;
		case KFS_TX_RENAME:
			if (!odir || !ndir || !targ || olen == 0 || nlen == 0)
				break;
			if (dir_find_entry(ctx, odir, oname, olen, &cur_ino, NULL) &&
			    cur_ino == target_ino && ctx->opts.repair)
				dir_remove_entry(ctx, odir, oname, olen);
			if (dir_find_entry(ctx, ndir, nname, nlen, &cur_ino, NULL)) {
				if (cur_ino != target_ino && ctx->opts.repair) {
					dir_remove_entry(ctx, ndir, nname, nlen);
					dir_add_entry(ctx, ndir, nname, nlen,
						      target_ino, rec->file_type);
				}
			} else if (ctx->opts.repair) {
				dir_add_entry(ctx, ndir, nname, nlen,
					      target_ino, rec->file_type);
			}
			if (S_ISDIR(kfs_le32_to_cpu(targ->raw.mode)) &&
			    kfs_le64_to_cpu(targ->raw.parent_ino) != new_dir_ino &&
			    ctx->opts.repair) {
				targ->raw.parent_ino = kfs_cpu_to_le64(new_dir_ino);
				targ->dirty = 1;
			}
			break;
		case KFS_TX_RENAME_EXCHANGE:
			if (!odir || !ndir || olen == 0 || nlen == 0 || !repl_ino)
				break;
			if (dir_find_entry(ctx, odir, oname, olen, &cur_ino, NULL) &&
			    cur_ino == target_ino && ctx->opts.repair) {
				struct inode_rec *r = ino_find(ctx, repl_ino);
				uint8_t rft = r ? kfs_mode_to_ftype(
						kfs_le32_to_cpu(r->raw.mode)) :
						KFS_FT_UNKNOWN;

				dir_remove_entry(ctx, odir, oname, olen);
				dir_remove_entry(ctx, ndir, nname, nlen);
				dir_add_entry(ctx, odir, oname, olen, repl_ino, rft);
				dir_add_entry(ctx, ndir, nname, nlen, target_ino,
					      rec->file_type);
				if (old_dir_ino != new_dir_ino) {
					if (targ &&
					    S_ISDIR(kfs_le32_to_cpu(targ->raw.mode))) {
						targ->raw.parent_ino =
							kfs_cpu_to_le64(new_dir_ino);
						targ->dirty = 1;
					}
					if (r && S_ISDIR(kfs_le32_to_cpu(r->raw.mode))) {
						r->raw.parent_ino =
							kfs_cpu_to_le64(old_dir_ino);
						r->dirty = 1;
					}
				}
			}
			break;
		default:
			break;
		}
	}
}

/* Pass 3: Directory graph walk, UTF-8, SipHash MLHT, cycles, nlink, lost+found. */

struct name_set_ent {
	uint32_t	hash;
	uint16_t	len;
	char		name[KFS_NAME_LEN + 1];
	uint8_t		occupied;
};

struct name_set {
	struct name_set_ent *tab;
	size_t		cap;
	size_t		cnt;
};

static void name_set_free(struct name_set *ns)
{
	free(ns->tab);
	ns->tab = NULL;
	ns->cap = 0;
	ns->cnt = 0;
}

static bool name_set_insert(struct name_set *ns, uint32_t hash,
			    const char *name, uint16_t len)
{
	if ((ns->cnt + 1) * 10 >= ns->cap * 7) {
		size_t ncap = ns->cap ? ns->cap * 2 : 64;
		struct name_set_ent *nt = calloc(ncap, sizeof(*nt));

		if (!nt)
			return true;
		for (size_t i = 0; i < ns->cap; i++) {
			if (!ns->tab[i].occupied)
				continue;
			size_t idx = ns->tab[i].hash & (ncap - 1);
			while (nt[idx].occupied)
				idx = (idx + 1) & (ncap - 1);
			nt[idx] = ns->tab[i];
		}
		free(ns->tab);
		ns->tab = nt;
		ns->cap = ncap;
	}
	size_t idx = hash & (ns->cap - 1);
	while (ns->tab[idx].occupied) {
		if (ns->tab[idx].hash == hash && ns->tab[idx].len == len &&
		    memcmp(ns->tab[idx].name, name, len) == 0)
			return false; /* Duplicate! */
		idx = (idx + 1) & (ns->cap - 1);
	}
	ns->tab[idx].hash = hash;
	ns->tab[idx].len = len;
	memcpy(ns->tab[idx].name, name, len);
	ns->tab[idx].name[len] = '\0';
	ns->tab[idx].occupied = 1;
	ns->cnt++;
	return true;
}

static int fsck_create_empty_dir_inode(struct fsck_ctx *ctx, uint64_t ino,
				       uint64_t parent_ino, uint32_t mode,
				       struct inode_rec **out)
{
	struct nit_rec *nr = nit_upsert(ctx, ino);
	struct inode_rec *ir;
	struct kfs_inline_dir_hdr *ihdr;
	uint64_t pblk;
	uint16_t nr_slots;
	time_t now = time(NULL);
	int rc;

	if (!nr)
		return -ENOMEM;
	rc = fsck_alloc_main_blk(ctx, ino, 0, KFS_SSA_TYPE_NODE, &pblk);
	if (rc < 0)
		return rc;

	nr->ino = ino;
	nr->blk_addr = pblk;
	nr->blk_type = KFS_BLK_INODE;
	nr->flags = 0;
	nr->referenced = 1;
	nr->dirty = 1;
	mark_nit_blk_dirty(ctx, ino);

	ir = ino_upsert(ctx, ino);
	if (!ir)
		return -ENOMEM;
	memset(&ir->raw, 0, sizeof(ir->raw));
	ir->blk_addr = pblk;
	ir->dead = 0;
	ir->dirty = 1;
	ir->raw.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
	ir->raw.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_INODE);
	ir->raw.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
	ir->raw.hdr.cp_ver = kfs_cpu_to_le64(ctx->cp_ver + 1);
	ir->raw.hdr.blk_addr = kfs_cpu_to_le64(pblk);
	ir->raw.hdr.owner_nid = kfs_cpu_to_le64(ino);
	ir->raw.ino = kfs_cpu_to_le64(ino);
	ir->raw.parent_ino = kfs_cpu_to_le64(parent_ino);
	ir->raw.mode = kfs_cpu_to_le32(S_IFDIR | (mode & 07777U));
	ir->raw.nlink = kfs_cpu_to_le32(2);
	ir->raw.flags = kfs_cpu_to_le64(KFS_INODE_INLINE_DENTRY);
	ir->raw.atime_sec = kfs_cpu_to_le64((uint64_t)now);
	ir->raw.mtime_sec = kfs_cpu_to_le64((uint64_t)now);
	ir->raw.ctime_sec = kfs_cpu_to_le64((uint64_t)now);
	ir->raw.crtime_sec = kfs_cpu_to_le64((uint64_t)now);
	ir->raw.dir_hash_seed = kfs_cpu_to_le32((uint32_t)(ino * 2654435761U));

	ihdr = (void *)ir->raw.payload;
	nr_slots = (uint16_t)((KFS_INODE_PAYLOAD_SIZE - sizeof(*ihdr)) / 24U);
	if (nr_slots > 158)
		nr_slots = 158;
	ihdr->nr_slots = kfs_cpu_to_le16(nr_slots);
	ihdr->valid_slots = 0;
	ihdr->free_slots = kfs_cpu_to_le16(nr_slots);
	*out = ir;
	return 0;
}

static void walk_dir_dfs(struct fsck_ctx *ctx, struct inode_rec *dir);

/*
 * Validate one directory slot array (either inline payload or 4 KiB
 * KFS_BLK_DIR). Appends discovered child subdirectories to child_dirs[] for
 * DFS recursion after the slot array is finished.
 */
static bool audit_dir_slots(struct fsck_ctx *ctx, struct inode_rec *dir,
			    uint8_t *valid_bitmap, struct kfs_dir_slot *slots,
			    uint8_t (*names)[KFS_DIR_SLOT_LEN],
			    uint16_t nr_slots, bool is_mlht, uint32_t mlht_lvl,
			    uint64_t mlht_bucket, struct name_set *seen_names,
			    uint64_t *live_entries_out,
			    struct inode_rec ***child_dirs,
			    size_t *child_cnt, size_t *child_cap)
{
	uint32_t dseed = kfs_le32_to_cpu(dir->raw.dir_hash_seed);
	bool modified = false;

	for (uint16_t i = 0; i < nr_slots; ) {
		uint16_t nlen, span;
		uint64_t target_ino;
		uint32_t stored_hash, calc_hash;
		uint8_t stored_ft, actual_ft;
		char namebuf[KFS_NAME_LEN + 1];
		struct inode_rec *target;
		bool bad_entry = false;

		if (!kfs_bit_test(valid_bitmap, i)) {
			i++;
			continue;
		}
		nlen = kfs_le16_to_cpu(slots[i].name_len);
		span = (uint16_t)((nlen + KFS_DIR_SLOT_LEN - 1U) / KFS_DIR_SLOT_LEN);
		if (nlen == 0 || nlen > KFS_NAME_LEN || i + span > nr_slots) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " slot %u bad name_len=%u\n",
				dir->ino, i, nlen);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				kfs_bit_clear(valid_bitmap, i);
				modified = true;
			}
			i++;
			continue;
		}

		/* Ensure all spanned continuation bits are set. */
		for (uint16_t s = 1; s < span; s++) {
			if (!kfs_bit_test(valid_bitmap, i + s)) {
				fprintf(stderr,
					"fsck: Pass 3: dir %" PRIu64 " slot %u broken bitmap span\n",
					dir->ino, i);
				bad_entry = true;
				break;
			}
		}

		memcpy(namebuf, names[i], nlen);
		namebuf[nlen] = '\0';

		/* KestrelFS never stores '.' or '..' on disk. */
		if (!bad_entry &&
		    ((nlen == 1 && namebuf[0] == '.') ||
		     (nlen == 2 && namebuf[0] == '.' && namebuf[1] == '.'))) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " illegal on-disk '%s' entry\n",
				dir->ino, namebuf);
			bad_entry = true;
		}

		if (!bad_entry && !kfs_valid_utf8_name((const uint8_t *)namebuf, nlen)) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " slot %u invalid UTF-8 name\n",
				dir->ino, i);
			bad_entry = true;
		}

		stored_hash = kfs_le32_to_cpu(slots[i].hash_code);
		calc_hash = kfs_dir_hash(ctx->hash_seed,
					 dseed, namebuf, nlen);
		if (!bad_entry && stored_hash != calc_hash) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " entry '%s' hash mismatch "
				"(0x%08x vs 0x%08x)\n",
				dir->ino, namebuf, stored_hash, calc_hash);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				slots[i].hash_code = kfs_cpu_to_le32(calc_hash);
				modified = true;
			}
		}

		if (!bad_entry && is_mlht) {
			uint64_t width = 1ULL << mlht_lvl;
			uint64_t b0 = calc_hash & (width - 1ULL);
			uint64_t b1 = ((uint64_t)calc_hash + 1ULL) & (width - 1ULL);

			if (mlht_bucket != b0 && mlht_bucket != b1) {
				fprintf(stderr,
					"fsck: Pass 3: dir %" PRIu64 " entry '%s' in wrong "
					"MLHT bucket %" PRIu64 " (expected %" PRIu64 " or %" PRIu64 ")\n",
					dir->ino, namebuf, mlht_bucket, b0, b1);
				fsck_err(ctx, false);
			}
		}

		if (!bad_entry && !name_set_insert(seen_names, calc_hash, namebuf, nlen)) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " duplicate entry '%s'\n",
				dir->ino, namebuf);
			bad_entry = true;
		}

		target_ino = kfs_le64_to_cpu(slots[i].ino);
		target = bad_entry ? NULL : ino_find(ctx, target_ino);
		if (!bad_entry && (!target || target->dead)) {
			fprintf(stderr,
				"fsck: Pass 3: dir %" PRIu64 " entry '%s' points to "
				"missing inode %" PRIu64 "\n",
				dir->ino, namebuf, target_ino);
			bad_entry = true;
		}

		if (!bad_entry) {
			actual_ft = kfs_mode_to_ftype(kfs_le32_to_cpu(target->raw.mode));
			stored_ft = slots[i].file_type;
			if (stored_ft != actual_ft) {
				fprintf(stderr,
					"fsck: Pass 3: dir %" PRIu64 " entry '%s' file_type=%u "
					"mismatch (inode mode gives %u)\n",
					dir->ino, namebuf, stored_ft, actual_ft);
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					slots[i].file_type = actual_ft;
					modified = true;
				}
			}

			if (S_ISDIR(kfs_le32_to_cpu(target->raw.mode))) {
				if (target->visit_state == 1) {
					fprintf(stderr,
						"fsck: Pass 3: DIRECTORY CYCLE detected: "
						"dir %" PRIu64 " -> '%s' (%" PRIu64 ")\n",
						dir->ino, namebuf, target->ino);
					bad_entry = true;
				} else if (target->visit_state == 2) {
					fprintf(stderr,
						"fsck: Pass 3: DIRECTORY HARDLINK detected: "
						"dir %" PRIu64 " -> '%s' (%" PRIu64 ")\n",
						dir->ino, namebuf, target->ino);
					bad_entry = true;
				}
			}
		}

		if (bad_entry) {
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				for (uint16_t s = 0; s < span; s++)
					kfs_bit_clear(valid_bitmap, i + s);
				modified = true;
			}
			i += span;
			continue;
		}

		(*live_entries_out)++;

		if (S_ISDIR(kfs_le32_to_cpu(target->raw.mode))) {
			dir->calc_nlink++;
			if (kfs_le64_to_cpu(target->raw.parent_ino) != dir->ino) {
				fprintf(stderr,
					"fsck: Pass 3: dir %" PRIu64 " parent_ino=%" PRIu64
					" mismatch (expected %" PRIu64 ")\n",
					target->ino,
					(uint64_t)kfs_le64_to_cpu(target->raw.parent_ino),
					dir->ino);
				fsck_err(ctx, true);
				if (ctx->opts.repair) {
					target->raw.parent_ino = kfs_cpu_to_le64(dir->ino);
					target->dirty = 1;
				}
			}
			target->discovered_parent = dir->ino;
			if (*child_cnt == *child_cap) {
				size_t ncap = *child_cap ? *child_cap * 2 : 16;
				struct inode_rec **nc = realloc(
					*child_dirs, ncap * sizeof(*nc));

				if (nc) {
					*child_dirs = nc;
					*child_cap = ncap;
				}
			}
			if (*child_cnt < *child_cap)
				(*child_dirs)[(*child_cnt)++] = target;
		} else {
			target->visit_state = 2;
			target->calc_nlink++;
		}

		i += span;
	}
	return modified;
}

static void walk_dir_dfs(struct fsck_ctx *ctx, struct inode_rec *dir)
{
	uint64_t flags = kfs_le64_to_cpu(dir->raw.flags);
	uint64_t live_entries = 0;
	struct name_set seen = { 0 };
	struct inode_rec **children = NULL;
	size_t child_cnt = 0, child_cap = 0;

	dir->visit_state = 1;
	dir->calc_nlink = 2; /* Synthesized '.' and '..' (or parent entry + '.') */

	if (flags & KFS_INODE_INLINE_DENTRY) {
		uint32_t front = inode_front_cap(&dir->raw);
		struct kfs_inline_dir_hdr *ihdr = (void *)dir->raw.payload;
		uint16_t nr_slots = kfs_le16_to_cpu(ihdr->nr_slots);
		uint16_t max_slots = (front >= sizeof(*ihdr)) ?
			(uint16_t)((front - sizeof(*ihdr)) / 24U) : 0;

		if (max_slots > 158)
			max_slots = 158;
		if (nr_slots > max_slots) {
			fprintf(stderr,
				"fsck: Pass 3: inline dir %" PRIu64 " nr_slots=%u > max %u\n",
				dir->ino, nr_slots, max_slots);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				nr_slots = max_slots;
				ihdr->nr_slots = kfs_cpu_to_le16(nr_slots);
				dir->dirty = 1;
			} else {
				nr_slots = max_slots;
			}
		}

		struct kfs_dir_slot *islots =
			(struct kfs_dir_slot *)(dir->raw.payload + sizeof(*ihdr));
		uint8_t (*inames)[KFS_DIR_SLOT_LEN] =
			(uint8_t (*)[KFS_DIR_SLOT_LEN])(dir->raw.payload +
			sizeof(*ihdr) +
			(size_t)nr_slots * sizeof(struct kfs_dir_slot));

		if (audit_dir_slots(ctx, dir, ihdr->valid_bitmap, islots, inames,
				    nr_slots, false, 0, 0, &seen, &live_entries,
				    &children, &child_cnt, &child_cap)) {
			dir->dirty = 1;
		}

		/* Reconcile valid_slots / free_slots counters. */
		uint16_t vs = 0;
		for (uint16_t s = 0; s < nr_slots; s++) {
			if (kfs_bit_test(ihdr->valid_bitmap, s))
				vs++;
		}
		if (kfs_le16_to_cpu(ihdr->valid_slots) != vs ||
		    kfs_le16_to_cpu(ihdr->free_slots) != (uint16_t)(nr_slots - vs)) {
			fprintf(stderr,
				"fsck: Pass 3: inline dir %" PRIu64 " slot counter mismatch\n",
				dir->ino);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				ihdr->valid_slots = kfs_cpu_to_le16(vs);
				ihdr->free_slots = kfs_cpu_to_le16((uint16_t)(nr_slots - vs));
				dir->dirty = 1;
			}
		}
	} else {
		uint32_t ddepth = kfs_le32_to_cpu(dir->raw.dir_depth);

		for (size_t e = 0; e < dir->dir_ext_cnt; e++) {
			uint64_t base_l = dir->dir_exts[e].lblk;
			uint64_t base_p = dir->dir_exts[e].pblk;
			uint32_t len = dir->dir_exts[e].len;

			for (uint32_t j = 0; j < len; j++) {
				uint64_t lblk = base_l + j;
				uint64_t pblk = base_p + j;
				struct kfs_dir_block dblk;
				uint32_t lvl = 0;
				uint64_t bucket;
				bool mod;

				while (lvl + 1U < KFS_DIR_MAX_DEPTH &&
				       lblk >= ((1ULL << (lvl + 1U)) - 1ULL))
					lvl++;
				bucket = lblk - ((1ULL << lvl) - 1ULL);

				if (lvl >= ddepth) {
					fprintf(stderr,
						"fsck: Pass 3: dir %" PRIu64 " blk lblk=%" PRIu64
						" lvl=%u >= dir_depth=%u\n",
						dir->ino, lblk, lvl, ddepth);
					fsck_err(ctx, true);
					if (ctx->opts.repair) {
						ddepth = lvl + 1U;
						dir->raw.dir_depth = kfs_cpu_to_le32(ddepth);
						dir->dirty = 1;
					}
				}

				if (kfs_read_blk(ctx->fd, pblk, &dblk) < 0 ||
				    !kfs_meta_verify(ctx->csum_seed, &dblk,
						     KFS_BLK_DIR, pblk) ||
				    kfs_le64_to_cpu(dblk.hdr.owner_nid) != dir->ino) {
					fprintf(stderr,
						"fsck: Pass 3: corrupt KFS_BLK_DIR blk %" PRIu64
						" in dir %" PRIu64 "\n", pblk, dir->ino);
					fsck_err(ctx, false);
					continue;
				}

				mod = audit_dir_slots(ctx, dir, dblk.valid_bitmap,
						      dblk.slots, dblk.names,
						      KFS_DIR_SLOTS_PER_BLOCK,
						      true, lvl, bucket, &seen,
						      &live_entries, &children,
						      &child_cnt, &child_cap);
				{
					uint16_t old_v = kfs_le16_to_cpu(dblk.valid_slots);
					uint16_t old_f = kfs_le16_to_cpu(dblk.free_slots);
					uint16_t old_m = kfs_le16_to_cpu(dblk.max_contig_free);

					dir_block_recompute_counters(&dblk);
					if (old_v != kfs_le16_to_cpu(dblk.valid_slots) ||
					    old_f != kfs_le16_to_cpu(dblk.free_slots) ||
					    old_m != kfs_le16_to_cpu(dblk.max_contig_free)) {
						if (!mod) {
							fprintf(stderr,
								"fsck: Pass 3: dir %" PRIu64
								" blk %" PRIu64 " slot counter mismatch\n",
								dir->ino, pblk);
							fsck_err(ctx, true);
						}
						mod = true;
					}
				}
				if (mod && ctx->opts.repair) {
					kfs_meta_set_csum(ctx->csum_seed, &dblk);
					kfs_write_blk(ctx->fd, pblk, &dblk);
				}
			}
		}
	}

	if (kfs_le64_to_cpu(dir->raw.dir_entries) != live_entries) {
		fprintf(stderr,
			"fsck: Pass 3: dir %" PRIu64 " dir_entries=%" PRIu64
			" mismatch (actual=%" PRIu64 ")\n",
			dir->ino, (uint64_t)kfs_le64_to_cpu(dir->raw.dir_entries),
			live_entries);
		fsck_err(ctx, true);
		if (ctx->opts.repair) {
			dir->raw.dir_entries = kfs_cpu_to_le64(live_entries);
			dir->dirty = 1;
		}
	}

	name_set_free(&seen);

	/* Recurse into child subdirectories while dir->visit_state == 1 for cycle detection. */
	for (size_t i = 0; i < child_cnt; i++) {
		if (children[i]->visit_state == 0)
			walk_dir_dfs(ctx, children[i]);
	}
	free(children);
	dir->visit_state = 2;
}

static struct inode_rec *ensure_lost_and_found(struct fsck_ctx *ctx,
					       struct inode_rec *root)
{
	uint64_t lf_ino = 0;
	struct inode_rec *lf;
	uint16_t gen;
	int rc;

	if (dir_find_entry(ctx, root, "lost+found", 10, &lf_ino, NULL)) {
		lf = ino_find(ctx, lf_ino);
		if (lf && !lf->dead && S_ISDIR(kfs_le32_to_cpu(lf->raw.mode)))
			return lf;
	}

	rc = fsck_alloc_nid(ctx, 0, &lf_ino, &gen);
	if (rc < 0)
		return NULL;
	rc = fsck_create_empty_dir_inode(ctx, lf_ino, root->ino, 0700, &lf);
	if (rc < 0)
		return NULL;
	rc = dir_add_entry(ctx, root, "lost+found", 10, lf_ino, KFS_FT_DIR);
	if (rc < 0)
		return NULL;

	lf->visit_state = 2;
	lf->calc_nlink = 2;
	root->calc_nlink++;
	root->raw.nlink = kfs_cpu_to_le32(kfs_le32_to_cpu(root->raw.nlink) + 1);
	root->dirty = 1;
	fprintf(stderr, "fsck: Pass 3: created /lost+found (ino=%" PRIu64 ")\n",
		lf_ino);
	return lf;
}

static void attach_to_lost_and_found(struct fsck_ctx *ctx,
				     struct inode_rec *root,
				     struct inode_rec **lf_ptr,
				     struct inode_rec *orphan)
{
	char name[64];
	uint8_t ftype = kfs_mode_to_ftype(kfs_le32_to_cpu(orphan->raw.mode));

	fprintf(stderr,
		"fsck: Pass 3: unreachable live inode %" PRIu64 " (mode=0%o, nlink=%u)\n",
		orphan->ino, kfs_le32_to_cpu(orphan->raw.mode),
		kfs_le32_to_cpu(orphan->raw.nlink));
	fsck_err(ctx, true);

	if (!ctx->opts.repair)
		return;

	if (!*lf_ptr)
		*lf_ptr = ensure_lost_and_found(ctx, root);
	if (!*lf_ptr)
		return;

	snprintf(name, sizeof(name), "#%" PRIu64, orphan->ino);
	for (unsigned int seq = 1;
	     dir_find_entry(ctx, *lf_ptr, name, strlen(name), NULL, NULL);
	     seq++) {
		snprintf(name, sizeof(name), "#%" PRIu64 "_%u", orphan->ino, seq);
	}

	if (dir_add_entry(ctx, *lf_ptr, name, strlen(name), orphan->ino, ftype) == 0) {
		fprintf(stderr,
			"fsck: Pass 3: reconnected inode %" PRIu64 " -> /lost+found/%s\n",
			orphan->ino, name);
		if (S_ISDIR(kfs_le32_to_cpu(orphan->raw.mode))) {
			orphan->raw.parent_ino = kfs_cpu_to_le64((*lf_ptr)->ino);
			orphan->dirty = 1;
			(*lf_ptr)->calc_nlink++;
			walk_dir_dfs(ctx, orphan);
		} else {
			orphan->visit_state = 2;
			orphan->calc_nlink++;
		}
	}
}

static int pass3_audit_dirs(struct fsck_ctx *ctx)
{
	struct inode_rec *root = ino_find(ctx, KFS_ROOT_INO);
	struct inode_rec *lf = NULL;

	if (!root || root->dead || !S_ISDIR(kfs_le32_to_cpu(root->raw.mode))) {
		fprintf(stderr, "fsck: Pass 3: root inode (%" PRIu64 ") missing or not a directory\n",
			(uint64_t)KFS_ROOT_INO);
		fsck_err(ctx, true);
		if (!ctx->opts.repair)
			return 0;
		if (fsck_create_empty_dir_inode(ctx, KFS_ROOT_INO, KFS_ROOT_INO,
						0755, &root) < 0)
			return -ENOSPC;
	}

	if (kfs_le64_to_cpu(root->raw.parent_ino) != KFS_ROOT_INO) {
		fprintf(stderr, "fsck: Pass 3: root parent_ino=%" PRIu64 " (expected %" PRIu64 ")\n",
			(uint64_t)kfs_le64_to_cpu(root->raw.parent_ino), (uint64_t)KFS_ROOT_INO);
		fsck_err(ctx, true);
		if (ctx->opts.repair) {
			root->raw.parent_ino = kfs_cpu_to_le64(KFS_ROOT_INO);
			root->dirty = 1;
		}
	}

	walk_dir_dfs(ctx, root);

	/*
	 * Reconnect unreachable live inodes in three waves so disconnected
	 * directory subtrees stay intact and pure disconnected cycles are
	 * broken cleanly:
	 *   1. Unvisited directories whose parent is not an unvisited directory.
	 *   2. Any remaining unvisited directories (disconnected cycles).
	 *   3. Any remaining unvisited non-directories.
	 */
	for (int wave = 0; wave < 3; wave++) {
		for (size_t i = 0; i < ctx->ino_cap; i++) {
			struct inode_rec *ir = &ctx->ino_tab[i];
			bool is_dir;

			if (!ir->occupied || ir->dead || ir->visit_state != 0)
				continue;
			if (ir->ino < KFS_FIRST_FREE_NID)
				continue;
			is_dir = S_ISDIR(kfs_le32_to_cpu(ir->raw.mode));
			if (wave == 0) {
				struct inode_rec *p;

				if (!is_dir)
					continue;
				p = ino_find(ctx, kfs_le64_to_cpu(ir->raw.parent_ino));
				if (p && !p->dead && p->visit_state == 0 &&
				    S_ISDIR(kfs_le32_to_cpu(p->raw.mode)) && p != ir)
					continue;
			} else if (wave == 1) {
				if (!is_dir)
					continue;
			} else {
				if (is_dir)
					continue;
			}
			attach_to_lost_and_found(ctx, root, &lf, ir);
		}
	}

	/* Reconcile exact nlink for every reachable live inode. */
	for (size_t i = 0; i < ctx->ino_cap; i++) {
		struct inode_rec *ir = &ctx->ino_tab[i];
		uint32_t disk_nlink;

		if (!ir->occupied || ir->dead || ir->visit_state == 0)
			continue;
		disk_nlink = kfs_le32_to_cpu(ir->raw.nlink);
		if (disk_nlink != ir->calc_nlink) {
			fprintf(stderr,
				"fsck: Pass 3: inode %" PRIu64 " nlink=%u mismatch "
				"(computed=%u)\n",
				ir->ino, disk_nlink, ir->calc_nlink);
			fsck_err(ctx, true);
			if (ctx->opts.repair) {
				ir->raw.nlink = kfs_cpu_to_le32(ir->calc_nlink);
				ir->dirty = 1;
			}
		}
	}

	return 0;
}

/* Pass 4: Reconstruct SIT & Region 4 SSA, audit CP counters, commit clean CP. */

static int find_curseg_for_seg(const struct fsck_ctx *ctx, uint64_t seg)
{
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		if (!kfs_curseg_is_active(ctx->active_heads, h))
			continue;
		if (kfs_le64_to_cpu(ctx->cp.curseg[h].segno) == seg)
			return (int)h;
	}
	return -1;
}

static int pass4_audit_and_commit(struct fsck_ctx *ctx)
{
	uint64_t recon_valid_blks = 0;
	uint64_t recon_valid_nodes = 0;
	uint64_t recon_valid_inodes = 0;
	uint64_t recon_free_segs = 0;
	uint64_t recon_prefree_segs = 0;
	uint64_t new_cp_ver;
	int new_pack;
	uint32_t ckpt_flags;
	struct kfs_ssa_entry zero_ssa[KFS_SSA_ENTRIES_PER_SEG];

	memset(zero_ssa, 0, sizeof(zero_ssa));

	/* Compare reconstructed per-segment validity & SSA against on-disk SIT/SSA. */
	for (uint64_t s = 0; s < ctx->seg_main; s++) {
		uint8_t recon_bm[KFS_SIT_BITMAP_BYTES];
		uint16_t vcnt = 0;
		int curseg_idx = find_curseg_for_seg(ctx, s);
		struct kfs_sit_entry *dse = &ctx->disk_sit[s];
		const struct kfs_ssa_entry *rssa =
			ctx->recon_ssa[s] ? ctx->recon_ssa[s] : zero_ssa;
		uint32_t sit_blk_idx = (uint32_t)(s / KFS_SIT_ENTRIES_PER_BLOCK);
		bool seg_dirty = false;

		memset(recon_bm, 0, sizeof(recon_bm));
		for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
			uint8_t st = claim_get(ctx, seg_to_blk(ctx, s) + off);

			if (st == CLAIM_ONCE || st == CLAIM_DUP) {
				kfs_bit_set(recon_bm, off);
				vcnt++;
			}
		}
		recon_valid_blks += vcnt;

		if (memcmp(dse->valid_bitmap, recon_bm, KFS_SIT_BITMAP_BYTES) != 0 ||
		    kfs_le16_to_cpu(dse->valid_blocks) != vcnt) {
			fprintf(stderr,
				"fsck: Pass 4: seg %" PRIu64 " SIT validity mismatch "
				"(disk=%u, recon=%u)\n",
				s, kfs_le16_to_cpu(dse->valid_blocks), vcnt);
			fsck_err(ctx, true);
			seg_dirty = true;
		}

		if (curseg_idx >= 0) {
			if (dse->state != KFS_SEG_ACTIVE) {
				fprintf(stderr,
					"fsck: Pass 4: active seg %" PRIu64 " SIT state=%u\n",
					s, dse->state);
				fsck_err(ctx, true);
				seg_dirty = true;
			}
			/* Compare CP active SSA for live blocks. */
			for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
				if (!kfs_bit_test(recon_bm, off))
					continue;
				if (memcmp(&ctx->active_ssa[curseg_idx][off],
					   &rssa[off], sizeof(rssa[off])) != 0) {
					fprintf(stderr,
						"fsck: Pass 4: active seg %" PRIu64
						" off %u SSA mismatch\n", s, off);
					fsck_err(ctx, true);
					ctx->need_cp_commit = true;
					break;
				}
			}
		} else if (vcnt > 0) {
			/* Sealed segment: verify Region 4 SSA checksum and entries. */
			struct kfs_ssa_entry disk_ssa[KFS_SSA_ENTRIES_PER_SEG];
			uint64_t ssa_blk = kfs_le64_to_cpu(ctx->sb.ssa_blkaddr) +
					   s * KFS_SSA_BLOCKS_PER_SEG;
			bool ssa_bad = false;

			if (dse->state != KFS_SEG_SEALED) {
				fprintf(stderr,
					"fsck: Pass 4: non-empty seg %" PRIu64
					" SIT state=%u (expected SEALED)\n", s, dse->state);
				fsck_err(ctx, true);
				seg_dirty = true;
			}
			if (kfs_read_blk(ctx->meta_fd, ssa_blk, &disk_ssa[0]) < 0 ||
			    kfs_read_blk(ctx->meta_fd, ssa_blk + 1,
					 &disk_ssa[KFS_SSA_ENTRIES_PER_BLOCK]) < 0) {
				ssa_bad = true;
			} else if (kfs_ssa_pair_csum(ctx->csum_seed, disk_ssa) !=
				   kfs_le64_to_cpu(dse->ssa_csum)) {
				fprintf(stderr,
					"fsck: Pass 4: sealed seg %" PRIu64 " SSA csum mismatch\n",
					s);
				ssa_bad = true;
			} else {
				for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
					if (!kfs_bit_test(recon_bm, off))
						continue;
					if (memcmp(&disk_ssa[off], &rssa[off],
						   sizeof(rssa[off])) != 0) {
						fprintf(stderr,
							"fsck: Pass 4: sealed seg %" PRIu64
							" off %u SSA entry mismatch\n", s, off);
						ssa_bad = true;
						break;
					}
				}
			}
			if (ssa_bad) {
				fsck_err(ctx, true);
				seg_dirty = true;
			}
		} else {
			/* Empty non-active segment: must be FREE or PREFREE. */
			if (dse->state != KFS_SEG_FREE && dse->state != KFS_SEG_PREFREE) {
				fprintf(stderr,
					"fsck: Pass 4: empty seg %" PRIu64 " SIT state=%u\n",
					s, dse->state);
				fsck_err(ctx, true);
				seg_dirty = true;
			}
			if (dse->state == KFS_SEG_PREFREE)
				recon_prefree_segs++;
			else
				recon_free_segs++;
		}

		if (seg_dirty && ctx->opts.repair)
			kfs_bit_set(ctx->dirty_sit_blks, sit_blk_idx);
	}

	/* Count authoritative live nodes and inodes. */
	for (size_t i = 0; i < ctx->nit_cap; i++) {
		const struct nit_rec *nr = &ctx->nit_tab[i];

		if (!nr->occupied || nr->ino == 0 || (nr->flags & KFS_NIT_FLAG_PREFREE))
			continue;
		recon_valid_nodes++;
		if (nr->nid == nr->ino)
			recon_valid_inodes++;
	}

	/* Compare CP summary counters & dirty flags. */
	if (kfs_le64_to_cpu(ctx->cp.valid_block_count) != recon_valid_blks ||
	    kfs_le64_to_cpu(ctx->cp.valid_node_count) != recon_valid_nodes ||
	    kfs_le64_to_cpu(ctx->cp.valid_inode_count) != recon_valid_inodes ||
	    kfs_le64_to_cpu(ctx->cp.free_segment_count) != recon_free_segs ||
	    kfs_le64_to_cpu(ctx->cp.prefree_segment_count) != recon_prefree_segs) {
		fprintf(stderr,
			"fsck: Pass 4: CP summary counter mismatch "
			"(blks=%" PRIu64 "/%" PRIu64 " nodes=%" PRIu64 "/%" PRIu64
			" inodes=%" PRIu64 "/%" PRIu64 " free=%" PRIu64 "/%" PRIu64 ")\n",
			(uint64_t)kfs_le64_to_cpu(ctx->cp.valid_block_count), recon_valid_blks,
			(uint64_t)kfs_le64_to_cpu(ctx->cp.valid_node_count), recon_valid_nodes,
			(uint64_t)kfs_le64_to_cpu(ctx->cp.valid_inode_count), recon_valid_inodes,
			(uint64_t)kfs_le64_to_cpu(ctx->cp.free_segment_count), recon_free_segs);
		fsck_err(ctx, true);
	}

	ckpt_flags = kfs_le32_to_cpu(ctx->cp.ckpt_flags);
	if (ckpt_flags & (KFS_CP_FSCK_NEEDED_FLAG | KFS_CP_ERROR_FLAG | KFS_CP_ORPHAN_FLAG)) {
		fprintf(stderr,
			"fsck: Pass 4: CP has flags 0x%x needing cleanup\n",
			ckpt_flags);
		fsck_err(ctx, true);
	}

	if (!ctx->opts.repair || !ctx->need_cp_commit)
		return 0;

	/*
	 * Repair commit: flush dirty inodes, rebuild SSA/SIT/NIT shadow slots,
	 * and write a fresh clean Checkpoint pack to the inactive pack slot.
	 */
	new_pack = 1 - ctx->active_cp_pack;
	new_cp_ver = ctx->cp_ver + 1ULL;
	if ((int)(new_cp_ver & 1ULL) != new_pack)
		new_cp_ver++;

	/* 1. Flush dirty inodes with updated cp_ver & checksums. */
	for (size_t i = 0; i < ctx->ino_cap; i++) {
		struct inode_rec *ir = &ctx->ino_tab[i];

		if (!ir->occupied || ir->dead || !ir->dirty)
			continue;
		ir->raw.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		ir->raw.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		ir->raw.hdr.blk_addr = kfs_cpu_to_le64(ir->blk_addr);
		ir->raw.hdr.owner_nid = kfs_cpu_to_le64(ir->ino);
		ir->raw.hdr.tx_id = 0;
		ir->raw.hdr.tx_seq = 0;
		ir->raw.hdr.tx_total = 0;
		kfs_meta_set_csum(ctx->csum_seed, &ir->raw);
		if (kfs_write_blk(ctx->fd, ir->blk_addr, &ir->raw) < 0)
			return -EIO;
		ir->dirty = 0;
	}

	/* 2. Rebuild exact SIT entries, Region 4 sealed SSA, and active SSA. */
	recon_free_segs = 0;
	recon_prefree_segs = 0;
	recon_valid_blks = 0;

	/*
	 * Ensure each active curseg next_blkoff sits past its highest live block.
	 * On zoned volumes, never rewind next_blkoff below its prior write pointer
	 * without a zone reset.
	 */
	bool is_zoned = (kfs_le64_to_cpu(ctx->sb.feature_incompat) &
			 KFS_FEAT_INCOMPAT_ZONED) != 0;
	for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
		uint64_t seg;
		uint16_t old_next_off;
		uint16_t next_off = 0;

		if (!kfs_curseg_is_active(ctx->active_heads, h))
			continue;
		seg = kfs_le64_to_cpu(ctx->cp.curseg[h].segno);
		old_next_off = kfs_le16_to_cpu(ctx->cp.curseg[h].next_blkoff);

		if (seg >= ctx->seg_main)
			continue;
		for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
			uint8_t st = claim_get(ctx, seg_to_blk(ctx, seg) + off);

			if (st == CLAIM_ONCE || st == CLAIM_DUP)
				next_off = (uint16_t)(off + 1U);
		}
		if (is_zoned && next_off < old_next_off)
			next_off = old_next_off;
		if (next_off >= KFS_BLOCKS_PER_SEG) {
			/* Active segment is full: seal it and pick a FREE replacement. */
			uint64_t new_seg = UINT64_MAX;

			for (uint64_t s = 0; s < ctx->seg_main; s++) {
				bool empty = true;

				if (find_curseg_for_seg(ctx, s) >= 0)
					continue;
				for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
					if (claim_get(ctx, seg_to_blk(ctx, s) + off) != CLAIM_FREE) {
						empty = false;
						break;
					}
				}
				if (empty) {
					new_seg = s;
					break;
				}
			}
			if (new_seg != UINT64_MAX) {
				ctx->cp.curseg[h].segno = kfs_cpu_to_le64(new_seg);
				ctx->cp.curseg[h].next_blkoff = 0;
				kfs_bit_set(ctx->dirty_sit_blks,
					    seg / KFS_SIT_ENTRIES_PER_BLOCK);
				kfs_bit_set(ctx->dirty_sit_blks,
					    new_seg / KFS_SIT_ENTRIES_PER_BLOCK);
			} else {
				ctx->cp.curseg[h].next_blkoff =
					kfs_cpu_to_le16(KFS_BLOCKS_PER_SEG);
			}
		} else {
			ctx->cp.curseg[h].next_blkoff = kfs_cpu_to_le16(next_off);
		}
	}

	for (uint64_t s = 0; s < ctx->seg_main; s++) {
		struct kfs_sit_entry *se = &ctx->disk_sit[s];
		const struct kfs_ssa_entry *rssa =
			ctx->recon_ssa[s] ? ctx->recon_ssa[s] : zero_ssa;
		int curseg_idx = find_curseg_for_seg(ctx, s);
		uint16_t vcnt = 0;
		uint32_t sit_blk_idx = (uint32_t)(s / KFS_SIT_ENTRIES_PER_BLOCK);

		memset(se->valid_bitmap, 0, KFS_SIT_BITMAP_BYTES);
		for (uint16_t off = 0; off < KFS_BLOCKS_PER_SEG; off++) {
			uint8_t st = claim_get(ctx, seg_to_blk(ctx, s) + off);

			if (st == CLAIM_ONCE || st == CLAIM_DUP) {
				kfs_bit_set(se->valid_bitmap, off);
				vcnt++;
			}
		}
		se->valid_blocks = kfs_cpu_to_le16(vcnt);
		recon_valid_blks += vcnt;

		if (curseg_idx >= 0) {
			se->state = KFS_SEG_ACTIVE;
			se->seg_type = (uint8_t)curseg_idx;
			se->ssa_csum = 0;
			memcpy(ctx->active_ssa[curseg_idx], rssa,
			       KFS_SSA_ENTRIES_PER_SEG * sizeof(*rssa));
			kfs_bit_set(ctx->dirty_sit_blks, sit_blk_idx);
		} else if (vcnt > 0) {
			uint64_t ssa_blk = kfs_le64_to_cpu(ctx->sb.ssa_blkaddr) +
					   s * KFS_SSA_BLOCKS_PER_SEG;

			se->state = KFS_SEG_SEALED;
			se->ssa_csum = kfs_cpu_to_le64(
				kfs_ssa_pair_csum(ctx->csum_seed, rssa));
			if (se->seal_cp_ver == 0)
				se->seal_cp_ver = kfs_cpu_to_le64(new_cp_ver);
			if (kfs_write_blk(ctx->meta_fd, ssa_blk, &rssa[0]) < 0 ||
			    kfs_write_blk(ctx->meta_fd, ssa_blk + 1,
					  &rssa[KFS_SSA_ENTRIES_PER_BLOCK]) < 0)
				return -EIO;
			kfs_bit_set(ctx->dirty_sit_blks, sit_blk_idx);
		} else {
			/* Safe to mark FREE in offline clean CP (old CP still intact). */
			if (se->state != KFS_SEG_FREE)
				kfs_bit_set(ctx->dirty_sit_blks, sit_blk_idx);
			se->state = KFS_SEG_FREE;
			se->flags = 0;
			se->ssa_csum = 0;
			se->seal_cp_ver = 0;
			recon_free_segs++;
		}
	}

	/* 3. Shadow-write all dirty NIT blocks to inactive slots. */
	for (uint32_t i = 0; i < ctx->req_nit_blks; i++) {
		int old_slot, new_slot;
		uint64_t baddr;
		struct kfs_nit_block nblk;

		if (!kfs_bit_test(ctx->dirty_nit_blks, i))
			continue;
		old_slot = kfs_bit_test(ctx->nit_ver_bm, i) ? 1 : 0;
		new_slot = 1 - old_slot;
		baddr = kfs_nit_blkaddr(&ctx->sb, i, new_slot);

		memset(&nblk, 0, sizeof(nblk));
		nblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		nblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_NIT);
		nblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		nblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		nblk.hdr.blk_addr = kfs_cpu_to_le64(baddr);

		for (uint32_t j = 0; j < KFS_NIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t nid = (uint64_t)i * KFS_NIT_ENTRIES_PER_BLOCK + j;
			struct nit_rec *nr;

			if (nid >= ctx->max_nid)
				break;
			nr = nit_find(ctx, nid);
			if (nr) {
				nblk.entries[j].ino = kfs_cpu_to_le64(nr->ino);
				nblk.entries[j].blk_addr = kfs_cpu_to_le64(nr->blk_addr);
				nblk.entries[j].gen = kfs_cpu_to_le32(nr->gen);
				nblk.entries[j].flags = kfs_cpu_to_le32(nr->flags);
			}
		}
		kfs_meta_set_csum(ctx->csum_seed, &nblk);
		if (kfs_write_blk(ctx->meta_fd, baddr, &nblk) < 0)
			return -EIO;

		if (new_slot)
			kfs_bit_set(ctx->nit_ver_bm, i);
		else
			kfs_bit_clear(ctx->nit_ver_bm, i);
	}

	/* 4. Shadow-write all dirty SIT blocks to inactive slots. */
	for (uint32_t i = 0; i < ctx->req_sit_blks; i++) {
		int old_slot, new_slot;
		uint64_t baddr;
		struct kfs_sit_block sblk;

		if (!kfs_bit_test(ctx->dirty_sit_blks, i))
			continue;
		old_slot = kfs_bit_test(ctx->sit_ver_bm, i) ? 1 : 0;
		new_slot = 1 - old_slot;
		baddr = kfs_sit_blkaddr(&ctx->sb, i, new_slot);

		memset(&sblk, 0, sizeof(sblk));
		sblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		sblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_SIT);
		sblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		sblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		sblk.hdr.blk_addr = kfs_cpu_to_le64(baddr);

		for (uint32_t j = 0; j < KFS_SIT_ENTRIES_PER_BLOCK; j++) {
			uint64_t seg = (uint64_t)i * KFS_SIT_ENTRIES_PER_BLOCK + j;

			if (seg >= ctx->seg_main)
				break;
			sblk.entries[j] = ctx->disk_sit[seg];
		}
		kfs_meta_set_csum(ctx->csum_seed, &sblk);
		if (kfs_write_blk(ctx->meta_fd, baddr, &sblk) < 0)
			return -EIO;

		if (new_slot)
			kfs_bit_set(ctx->sit_ver_bm, i);
		else
			kfs_bit_clear(ctx->sit_ver_bm, i);
	}

	/* Barrier 1: flush all data, node, SSA, and inactive shadow SIT/NIT blocks. */
	fsync(ctx->fd);
	if (ctx->meta_fd != ctx->fd)
		fsync(ctx->meta_fd);

	/* 5. Assemble and write the fresh clean Checkpoint Pack. */
	{
		uint64_t pack_base = kfs_cp_pack_blkaddr(&ctx->sb, new_pack);
		uint32_t ssa_blks = 2U * ctx->active_heads;
		uint32_t bm_blks = 0;
		bool inline_bm = ((uint64_t)ctx->sit_ver_bm_bytes +
				  (uint64_t)ctx->nit_ver_bm_bytes) <=
				 KFS_CP_INLINE_BITMAP_BYTES;
		struct kfs_checkpoint new_cp = ctx->cp;
		struct kfs_cp_ftr ftr;
		struct kfs_xxh64_state st;
		uint32_t pack_blks;
		uint64_t blk_pos = pack_base;

		if (!inline_bm) {
			bm_blks = (uint32_t)(
				kfs_div_round_up(ctx->sit_ver_bm_bytes,
						 KFS_CP_BITMAP_DATA_BYTES) +
				kfs_div_round_up(ctx->nit_ver_bm_bytes,
						 KFS_CP_BITMAP_DATA_BYTES));
		}
		pack_blks = 1U + ssa_blks + bm_blks + 1U;

		memset(&new_cp.hdr, 0, sizeof(new_cp.hdr));
		new_cp.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		new_cp.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_HDR);
		new_cp.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		new_cp.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		new_cp.hdr.blk_addr = kfs_cpu_to_le64(pack_base);

		new_cp.valid_block_count = kfs_cpu_to_le64(recon_valid_blks);
		new_cp.valid_node_count = kfs_cpu_to_le64(recon_valid_nodes);
		new_cp.valid_inode_count = kfs_cpu_to_le64(recon_valid_inodes);
		new_cp.free_segment_count = kfs_cpu_to_le64(recon_free_segs);
		new_cp.prefree_segment_count = kfs_cpu_to_le64(recon_prefree_segs);
		new_cp.next_free_nid_hint = kfs_cpu_to_le64(ctx->next_free_nid_cursor);
		new_cp.last_tx_id = kfs_cpu_to_le64(ctx->last_tx_id);
		new_cp.ckpt_flags = kfs_cpu_to_le32(KFS_CP_UMOUNT_FLAG);
		new_cp.pack_blocks = kfs_cpu_to_le32(pack_blks);
		new_cp.active_ssa_blocks = kfs_cpu_to_le32(ssa_blks);
		new_cp.sit_ver_bitmap_bytes = kfs_cpu_to_le32(ctx->sit_ver_bm_bytes);
		new_cp.nit_ver_bitmap_bytes = kfs_cpu_to_le32(ctx->nit_ver_bm_bytes);
		new_cp.orphan_blocks = 0;

		memset(new_cp.inline_bitmaps, 0, sizeof(new_cp.inline_bitmaps));
		if (inline_bm) {
			memcpy(new_cp.inline_bitmaps, ctx->sit_ver_bm,
			       ctx->sit_ver_bm_bytes);
			memcpy(new_cp.inline_bitmaps + ctx->sit_ver_bm_bytes,
			       ctx->nit_ver_bm, ctx->nit_ver_bm_bytes);
		}
		kfs_meta_set_csum(ctx->csum_seed, &new_cp);

		kfs_pack_csum_init(&st, ctx->csum_seed);
		if (kfs_write_blk(ctx->meta_fd, blk_pos++, &new_cp) < 0)
			return -EIO;
		kfs_pack_csum_update(&st, &new_cp);

		/* Active segment SSA blocks (2 per active head, ascending enum order). */
		for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
			struct kfs_ssa_block sb0, sb1;

			if (!kfs_curseg_is_active(ctx->active_heads, h))
				continue;
			memcpy(sb0.entries, &ctx->active_ssa[h][0],
			       sizeof(sb0.entries));
			memcpy(sb1.entries,
			       &ctx->active_ssa[h][KFS_SSA_ENTRIES_PER_BLOCK],
			       sizeof(sb1.entries));
			if (kfs_write_blk(ctx->meta_fd, blk_pos++, &sb0) < 0 ||
			    kfs_write_blk(ctx->meta_fd, blk_pos++, &sb1) < 0)
				return -EIO;
			kfs_pack_csum_update(&st, &sb0);
			kfs_pack_csum_update(&st, &sb1);
		}

		/* Overflow bitmap blocks for volumes > 2 TiB. */
		if (!inline_bm) {
			for (uint32_t off = 0; off < ctx->sit_ver_bm_bytes;
			     off += KFS_CP_BITMAP_DATA_BYTES) {
				struct kfs_cp_bitmap bblk;
				uint32_t chunk = ctx->sit_ver_bm_bytes - off;

				if (chunk > KFS_CP_BITMAP_DATA_BYTES)
					chunk = KFS_CP_BITMAP_DATA_BYTES;
				memset(&bblk, 0, sizeof(bblk));
				bblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
				bblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_BITMAP);
				bblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
				bblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
				bblk.hdr.blk_addr = kfs_cpu_to_le64(blk_pos);
				bblk.bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_SIT);
				bblk.byte_offset = kfs_cpu_to_le32(off);
				bblk.valid_bytes = kfs_cpu_to_le32(chunk);
				memcpy(bblk.data, ctx->sit_ver_bm + off, chunk);
				kfs_meta_set_csum(ctx->csum_seed, &bblk);
				if (kfs_write_blk(ctx->meta_fd, blk_pos++, &bblk) < 0)
					return -EIO;
				kfs_pack_csum_update(&st, &bblk);
			}
			for (uint32_t off = 0; off < ctx->nit_ver_bm_bytes;
			     off += KFS_CP_BITMAP_DATA_BYTES) {
				struct kfs_cp_bitmap bblk;
				uint32_t chunk = ctx->nit_ver_bm_bytes - off;

				if (chunk > KFS_CP_BITMAP_DATA_BYTES)
					chunk = KFS_CP_BITMAP_DATA_BYTES;
				memset(&bblk, 0, sizeof(bblk));
				bblk.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
				bblk.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_BITMAP);
				bblk.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
				bblk.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
				bblk.hdr.blk_addr = kfs_cpu_to_le64(blk_pos);
				bblk.bitmap_type = kfs_cpu_to_le32(KFS_CP_BITMAP_NIT);
				bblk.byte_offset = kfs_cpu_to_le32(off);
				bblk.valid_bytes = kfs_cpu_to_le32(chunk);
				memcpy(bblk.data, ctx->nit_ver_bm + off, chunk);
				kfs_meta_set_csum(ctx->csum_seed, &bblk);
				if (kfs_write_blk(ctx->meta_fd, blk_pos++, &bblk) < 0)
					return -EIO;
				kfs_pack_csum_update(&st, &bblk);
			}
		}

		/* Barrier before CP_FTR commit block. */
		fsync(ctx->meta_fd);

		memset(&ftr, 0, sizeof(ftr));
		ftr.hdr.magic = kfs_cpu_to_le32(KFS_MAGIC_META);
		ftr.hdr.blk_type = kfs_cpu_to_le16(KFS_BLK_CP_FTR);
		ftr.hdr.flags = kfs_cpu_to_le16(KFS_META_SEALED_CP);
		ftr.hdr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		ftr.hdr.blk_addr = kfs_cpu_to_le64(blk_pos);
		ftr.cp_ver = kfs_cpu_to_le64(new_cp_ver);
		ftr.pack_blocks = kfs_cpu_to_le32(pack_blks);
		ftr.ckpt_flags = kfs_cpu_to_le32(KFS_CP_UMOUNT_FLAG);
		ftr.pack_csum = kfs_cpu_to_le64(kfs_pack_csum_final(&st));
		ftr.bitmap_blocks = kfs_cpu_to_le32(bm_blks);
		ftr.orphan_blocks = 0;
		kfs_meta_set_csum(ctx->csum_seed, &ftr);

		if (kfs_write_blk(ctx->meta_fd, blk_pos, &ftr) < 0)
			return -EIO;
		fsync(ctx->meta_fd);

		printf("fsck: Pass 4: committed clean Checkpoint cp_ver=%" PRIu64
		       " (pack %d, valid_blks=%" PRIu64 ", inodes=%" PRIu64
		       ", free_segs=%" PRIu64 ")\n",
		       new_cp_ver, new_pack, recon_valid_blks,
		       recon_valid_inodes, recon_free_segs);
	}

	return 0;
}

static void fsck_ctx_free(struct fsck_ctx *ctx)
{
	if (ctx->recon_ssa) {
		for (uint64_t s = 0; s < ctx->seg_main; s++)
			free(ctx->recon_ssa[s]);
		free(ctx->recon_ssa);
	}
	if (ctx->ino_tab) {
		for (size_t i = 0; i < ctx->ino_cap; i++)
			free(ctx->ino_tab[i].dir_exts);
		free(ctx->ino_tab);
	}
	free(ctx->nit_tab);
	free(ctx->sit_ver_bm);
	free(ctx->nit_ver_bm);
	free(ctx->disk_sit);
	free(ctx->claim_bm);
	free(ctx->dirty_sit_blks);
	free(ctx->dirty_nit_blks);
	free(ctx->orphans);
	free(ctx->rfr_dentries);
	if (ctx->meta_fd >= 0 && ctx->meta_fd != ctx->fd)
		close(ctx->meta_fd);
	if (ctx->fd >= 0)
		close(ctx->fd);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options] <device_or_image>\n"
		"  -n              Read-only check; make no changes\n"
		"  -y              Repair all fixable errors without prompting\n"
		"  -p, -a          Automatic safe repair (skip clean volumes unless -f)\n"
		"  -f              Force full 5-pass check even if cleanly unmounted\n"
		"  -D, --verify-data  Verify CRC32C checksums of all checksummed data blocks\n"
		"  --meta-dev PATH Companion metadata device (for COMPDEV volumes)\n"
		"  -v              Verbose output\n"
		"  --version       Show version information\n"
		"  -h, --help      Show this help\n",
		prog);
}

int main(int argc, char **argv)
{
	enum { OPT_VERSION = 1000 };
	static const struct option long_opts[] = {
		{ "verify-data", no_argument,       NULL, 'D' },
		{ "meta-dev",    required_argument, NULL, 'M' },
		{ "version",     no_argument,       NULL, OPT_VERSION },
		{ "help",        no_argument,       NULL, 'h' },
		{ NULL,          0,                 NULL,  0  },
	};
	struct fsck_ctx ctx;
	int opt, rc, exit_code = FSCK_EXIT_OK;
	int open_flags;

	memset(&ctx, 0, sizeof(ctx));
	ctx.fd = -1;
	ctx.meta_fd = -1;

	while ((opt = getopt_long(argc, argv, "nypafDvh", long_opts, NULL)) != -1) {
		switch (opt) {
		case 'n':
			ctx.opts.readonly = true;
			break;
		case 'y':
			ctx.opts.repair = true;
			break;
		case 'p':
		case 'a':
			ctx.opts.repair = true;
			ctx.opts.preen = true;
			break;
		case 'f':
			ctx.opts.force = true;
			break;
		case 'D':
			ctx.opts.verify_data = true;
			break;
		case 'M':
			ctx.opts.meta_dev = optarg;
			break;
		case 'v':
			ctx.opts.verbose = true;
			break;
		case OPT_VERSION:
			printf("fsck.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return FSCK_EXIT_OK;
		case 'h':
			usage(argv[0]);
			return FSCK_EXIT_OK;
		default:
			usage(argv[0]);
			return FSCK_EXIT_OPERR;
		}
	}

	if (ctx.opts.readonly && ctx.opts.repair) {
		fprintf(stderr, "fsck: -n cannot be combined with -y/-p\n");
		return FSCK_EXIT_OPERR;
	}
	if (optind >= argc) {
		usage(argv[0]);
		return FSCK_EXIT_OPERR;
	}
	ctx.opts.dev_path = argv[optind];
	if (!ctx.opts.repair)
		ctx.opts.readonly = true;

	open_flags = ctx.opts.repair ? O_RDWR : O_RDONLY;
	ctx.fd = open(ctx.opts.dev_path, open_flags);
	if (ctx.fd < 0) {
		fprintf(stderr, "fsck: cannot open '%s': %s\n",
			ctx.opts.dev_path, strerror(errno));
		return FSCK_EXIT_OPERR;
	}
	if (kfs_dev_size(ctx.fd, &ctx.dev_bytes) < 0) {
		fprintf(stderr, "fsck: cannot determine size of '%s'\n",
			ctx.opts.dev_path);
		fsck_ctx_free(&ctx);
		return FSCK_EXIT_OPERR;
	}

	if (ctx.opts.meta_dev) {
		ctx.meta_fd = open(ctx.opts.meta_dev, open_flags);
		if (ctx.meta_fd < 0) {
			fprintf(stderr, "fsck: cannot open meta-dev '%s': %s\n",
				ctx.opts.meta_dev, strerror(errno));
			fsck_ctx_free(&ctx);
			return FSCK_EXIT_OPERR;
		}
		kfs_dev_size(ctx.meta_fd, &ctx.meta_bytes);
	} else {
		ctx.meta_fd = ctx.fd;
		ctx.meta_bytes = ctx.dev_bytes;
	}

	/* Pass 0: SB mirrors, CP pack, shadow SIT/NIT, RFR replay. */
	rc = pass0_superblock(&ctx);
	if (rc < 0)
		goto operr;
	rc = pass0_checkpoint(&ctx);
	if (rc < 0)
		goto operr;
	rc = pass0_load_sit_nit(&ctx);
	if (rc < 0)
		goto operr;
	rc = pass0_rfr_replay(&ctx);
	if (rc < 0)
		goto operr;

	/* Fast skip in -p preen mode when volume is clean and -f/--verify-data unset. */
	if (ctx.opts.preen && !ctx.opts.force && !ctx.opts.verify_data &&
	    ctx.errors_found == 0 && !ctx.rfr_seen &&
	    (kfs_le32_to_cpu(ctx.cp.ckpt_flags) & KFS_CP_UMOUNT_FLAG) &&
	    !(kfs_le32_to_cpu(ctx.cp.ckpt_flags) &
	      (KFS_CP_FSCK_NEEDED_FLAG | KFS_CP_ERROR_FLAG | KFS_CP_ORPHAN_FLAG))) {
		printf("%s: clean (cp_ver=%" PRIu64 ", pass -f to force full check)\n",
		       ctx.opts.dev_path, ctx.cp_ver);
		fsck_ctx_free(&ctx);
		return FSCK_EXIT_OK;
	}

	/* Pass 1: Live NIT audit, generation tags, inode headers. */
	rc = pass1_audit_nit_and_inodes(&ctx);
	if (rc < 0)
		goto operr;

	/* Pass 2: Extent B+trees, KFS_BLK_CSUM, KFS_BLK_XATTR, 2-bit claim bitmap. */
	rc = pass2_audit_extents(&ctx);
	if (rc < 0)
		goto operr;

	/* Apply deferred RFR KFS_BLK_TX_DENTRY ops before directory graph audit. */
	if (ctx.rfr_dentry_cnt > 0)
		apply_rfr_dentries(&ctx);

	/* Pass 3: Directory graph, SipHash MLHT, cycles, nlink, /lost+found. */
	rc = pass3_audit_dirs(&ctx);
	if (rc < 0)
		goto operr;

	/* Pass 4: SIT/SSA verification & clean Checkpoint commit on repair. */
	rc = pass4_audit_and_commit(&ctx);
	if (rc < 0)
		goto operr;

	if (ctx.errors_fixed > 0)
		exit_code |= FSCK_EXIT_FIXED;
	if (ctx.errors_uncorrected > 0)
		exit_code |= FSCK_EXIT_UNCORRECTED;

	printf("%s: %s (errors=%" PRIu64 ", fixed=%" PRIu64 ", uncorrected=%" PRIu64 ")\n",
	       ctx.opts.dev_path,
	       (exit_code == FSCK_EXIT_OK) ? "clean" :
	       (exit_code == FSCK_EXIT_FIXED) ? "repaired" : "errors remain",
	       ctx.errors_found, ctx.errors_fixed, ctx.errors_uncorrected);

	fsck_ctx_free(&ctx);
	return exit_code;

operr:
	fprintf(stderr, "fsck: operational failure (%s)\n", strerror(-rc));
	fsck_ctx_free(&ctx);
	return FSCK_EXIT_OPERR;
}
