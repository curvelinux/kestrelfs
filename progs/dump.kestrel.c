/* SPDX-License-Identifier: 0BSD */
/*
 * dump.kestrel — Forensic on-disk inspector for KestrelFS v1.1 volumes.
 *
 * Inspects SB0/SB1/SB2 mirrors, dual CP packs, shadow SIT/NIT tables,
 * active/sealed SSA, inodes (extents, KFS_BLK_CSUM, inline/MLHT dirs,
 * inline/external xattrs), directory trees, and tx_id RFR chains.
 *
 * Exit codes: 0 = clean, 1 = operational/CLI error, 2 = corruption detected.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "kestrel.h"

static void usage(FILE *fp)
{
	fprintf(fp,
		"Usage: dump.kestrel [options] <device|image>\n"
		"\n"
		"Options:\n"
		"  --meta-dev <dev>   Companion metadata device (Hybrid ZNS Topology B)\n"
		"  -s, --sb           Dump superblock mirrors (SB0, SB1, SB2)\n"
		"  -c, --cp           Dump both checkpoint packs (CP0, CP1)\n"
		"  -S, --sit          Dump SIT summary and non-free segments\n"
		"  -N, --nit          Dump all live NIT entries\n"
		"  -A, --ssa <seg>    Dump SSA reverse map for Main Area segment <seg>\n"
		"  -i, --inode <ino>  Dump inode metadata, extents, dir entries, xattrs\n"
		"  -p, --path <path>  Resolve path and dump its inode\n"
		"  -r, --rfr          Walk HOT_NODE / WARM_NODE RFR chains after CP\n"
		"  -t, --tree         List full directory tree from root\n"
		"  -V, --verify-data  Verify KFS_BLK_CSUM data CRC32Cs on files/tree\n"
		"  -x, --cat <path>   Write raw file bytes of <path> to stdout\n"
		"  -a, --all          Dump SB, CP, SIT, NIT, RFR, and root inode\n"
		"  --version          Show version information\n"
		"  -h, --help         Show this help\n");
}

static const char *err_policy_name(uint32_t pol)
{
	switch (pol) {
	case KFS_ERR_REMOUNT_RO: return "remount-ro";
	case KFS_ERR_CONTINUE:   return "continue";
	case KFS_ERR_PANIC:      return "panic";
	default:                 return "unknown";
	}
}

static const char *tx_op_name(uint32_t op)
{
	switch (op) {
	case KFS_TX_CREATE:          return "CREATE";
	case KFS_TX_UNLINK:          return "UNLINK";
	case KFS_TX_LINK:            return "LINK";
	case KFS_TX_RENAME:          return "RENAME";
	case KFS_TX_RENAME_EXCHANGE: return "RENAME_EXCHANGE";
	default:                     return "UNKNOWN";
	}
}

static void format_utc(uint64_t sec, char out[32])
{
	time_t t = (time_t)sec;
	struct tm tm;
	if (gmtime_r(&t, &tm))
		strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm);
	else
		snprintf(out, 32, "%llu", (unsigned long long)sec);
}

static void print_cp_flags(uint32_t f)
{
	bool first = true;
	const struct { uint32_t bit; const char *name; } map[] = {
		{ KFS_CP_UMOUNT_FLAG,      "UMOUNT" },
		{ KFS_CP_ORPHAN_FLAG,      "ORPHAN" },
		{ KFS_CP_FSCK_NEEDED_FLAG, "FSCK_NEEDED" },
		{ KFS_CP_COMPACT_BITMAP,   "COMPACT_BITMAP" },
		{ KFS_CP_ERROR_FLAG,       "ERROR" },
	};
	for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		if (f & map[i].bit) {
			printf("%s%s", first ? "" : "|", map[i].name);
			first = false;
		}
	}
	if (first)
		printf("NONE");
}

static void print_inode_flags(uint64_t f)
{
	bool first = true;
	const struct { uint64_t bit; const char *name; } map[] = {
		{ KFS_INODE_INLINE_DATA,   "INLINE_DATA" },
		{ KFS_INODE_INLINE_DENTRY, "INLINE_DENTRY" },
		{ KFS_INODE_INLINE_XATTR,  "INLINE_XATTR" },
		{ KFS_INODE_DATA_CSUM,     "DATA_CSUM" },
		{ KFS_INODE_IMMUTABLE,     "IMMUTABLE" },
		{ KFS_INODE_APPEND,        "APPEND" },
		{ KFS_INODE_NOCOW_IPU,     "NOCOW_IPU" },
	};
	for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
		if (f & map[i].bit) {
			printf("%s%s", first ? "" : "|", map[i].name);
			first = false;
		}
	}
	if (first)
		printf("NONE");
}

/* ---- Superblock mirror dump ---- */

static int dump_superblocks(const struct kfs_dev *dev,
			    const struct kfs_super_block *sb)
{
	char uuid_str[37];
	char ts[32];
	uint64_t incompat = kfs_le64_to_cpu(sb->feature_incompat);
	uint64_t ro_compat = kfs_le64_to_cpu(sb->feature_ro_compat);
	int bad = 0;

	printf("=== Superblock Mirrors ===\n");
	for (int slot = 0; slot < 3; slot++) {
		struct kfs_super_block probe;
		if (slot == 2 && (incompat & KFS_FEAT_INCOMPAT_ZONED)) {
			printf("  SB2 (tail): N/A (zoned profile)\n");
			continue;
		}
		int ret = kfs_sb_read_slot(dev, slot, &probe);
		if (ret == 0) {
			printf("  SB%d: OK (csum=0x%016llx)\n",
			       slot, (unsigned long long)kfs_le64_to_cpu(probe.csum));
		} else {
			printf("  SB%d: INVALID (%s)\n", slot, strerror(-ret));
			bad++;
		}
	}

	kfs_uuid_format(sb->uuid, uuid_str);
	format_utc(kfs_le64_to_cpu(sb->mkfs_time), ts);

	printf("=== Active Superblock ===\n");
	printf("  magic:              0x%08x (\"KFS1\")  version: %u.%u\n",
	       (unsigned)kfs_le32_to_cpu(sb->magic),
	       (unsigned)kfs_le16_to_cpu(sb->major_ver),
	       (unsigned)kfs_le16_to_cpu(sb->minor_ver));
	printf("  uuid:               %s\n", uuid_str);
	printf("  label:              \"%.64s\"\n", (const char *)sb->label);
	printf("  mkfs_time:          %s (%llu)\n", ts,
	       (unsigned long long)kfs_le64_to_cpu(sb->mkfs_time));
	printf("  csum_seed:          0x%016llx  data_seed: 0x%08x\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->csum_seed),
	       (unsigned)kfs_data_csum_seed(kfs_le64_to_cpu(sb->csum_seed)));
	printf("  hash_seed:          0x%016llx 0x%016llx\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->hash_seed[0]),
	       (unsigned long long)kfs_le64_to_cpu(sb->hash_seed[1]));
	printf("  geometry:           block=%uB seg=%u blks segs/sec=%u secs/zone=%u\n",
	       1U << kfs_le32_to_cpu(sb->log_blocksize),
	       1U << kfs_le32_to_cpu(sb->log_blocks_per_seg),
	       (unsigned)kfs_le32_to_cpu(sb->segs_per_sec),
	       (unsigned)kfs_le32_to_cpu(sb->secs_per_zone));
	printf("  total_blocks:       %llu  total_segments: %llu\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->total_blocks),
	       (unsigned long long)kfs_le64_to_cpu(sb->total_segments));
	printf("  cp_blkaddr:         %-10llu (%u segs)\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->cp_blkaddr),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_cp));
	printf("  sit_blkaddr:        %-10llu (%u segs, %u blks/slot)\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->sit_blkaddr),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_sit),
	       (unsigned)kfs_sit_blocks_per_slot(sb));
	printf("  nit_blkaddr:        %-10llu (%u segs, %u blks/slot)\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->nit_blkaddr),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_nit),
	       (unsigned)kfs_nit_blocks_per_slot(sb));
	printf("  ssa_blkaddr:        %-10llu (%u segs)\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->ssa_blkaddr),
	       (unsigned)kfs_le32_to_cpu(sb->segment_count_ssa));
	printf("  main_blkaddr:       %-10llu (%llu segs)\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->main_blkaddr),
	       (unsigned long long)kfs_le64_to_cpu(sb->segment_count_main));
	printf("  root_ino:           %llu  meta_ino: %llu  max_nid: %llu\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->root_ino),
	       (unsigned long long)kfs_le64_to_cpu(sb->meta_ino),
	       (unsigned long long)kfs_le64_to_cpu(sb->max_nid));
	printf("  active_heads:       %u  reserved_segs_op: %u  gc_min_free: %u%%  ipu: %u%%\n",
	       (unsigned)kfs_le32_to_cpu(sb->active_heads),
	       (unsigned)kfs_le32_to_cpu(sb->reserved_segs_op),
	       (unsigned)kfs_le32_to_cpu(sb->gc_min_free_pct),
	       (unsigned)kfs_le32_to_cpu(sb->ipu_threshold_pct));
	printf("  error_behavior:     %s (%u)\n",
	       err_policy_name(kfs_le32_to_cpu(sb->error_behavior)),
	       (unsigned)kfs_le32_to_cpu(sb->error_behavior));
	printf("  features:           compat=0x%llx incompat=0x%llx ro_compat=0x%llx [%s%s%s]\n",
	       (unsigned long long)kfs_le64_to_cpu(sb->feature_compat),
	       (unsigned long long)incompat,
	       (unsigned long long)ro_compat,
	       (ro_compat & KFS_FEAT_RO_CSUM_DATA) ? "DATA_CSUM " : "",
	       (incompat & KFS_FEAT_INCOMPAT_ZONED) ? "ZONED " : "",
	       (incompat & KFS_FEAT_INCOMPAT_COMPDEV) ? "COMPDEV " : "");
	return bad ? 2 : 0;
}

/* ---- Checkpoint packs dump ---- */

static void dump_checkpoints(const struct kfs_vol *vol)
{
	uint32_t heads = kfs_le32_to_cpu(vol->sb.active_heads);

	printf("=== Checkpoint Packs ===\n");
	for (int p = 0; p < 2; p++) {
		struct kfs_checkpoint cp;
		struct kfs_cp_ftr ftr;
		uint64_t *orphans = NULL;
		uint32_t orph_cnt = 0;
		int ret = kfs_vol_read_cp_pack(&vol->dev, &vol->sb, p,
					       &cp, &ftr, NULL,
					       NULL, NULL, &orphans, &orph_cnt);
		uint64_t base = kfs_cp_pack_blkaddr(&vol->sb, p);
		if (ret < 0) {
			printf("  CP Pack %d (blk %llu): empty/invalid (%s)\n",
			       p, (unsigned long long)base, strerror(-ret));
			continue;
		}
		printf("  CP Pack %d (blk %llu)%s: VALID\n",
		       p, (unsigned long long)base,
		       (p == vol->active_cp_pack) ? " [ACTIVE]" : "");
		printf("    cp_ver=%llu  pack_blocks=%u  active_ssa=%u  bitmap_blks=%u  orphan_blks=%u\n",
		       (unsigned long long)kfs_le64_to_cpu(cp.hdr.cp_ver),
		       (unsigned)kfs_le32_to_cpu(cp.pack_blocks),
		       (unsigned)kfs_le32_to_cpu(cp.active_ssa_blocks),
		       (unsigned)kfs_le32_to_cpu(ftr.bitmap_blocks),
		       (unsigned)kfs_le32_to_cpu(cp.orphan_blocks));
		printf("    ckpt_flags=0x%x (", (unsigned)kfs_le32_to_cpu(cp.ckpt_flags));
		print_cp_flags(kfs_le32_to_cpu(cp.ckpt_flags));
		printf(")  pack_csum=0x%016llx\n",
		       (unsigned long long)kfs_le64_to_cpu(ftr.pack_csum));
		printf("    blocks: user=%llu valid=%llu  nodes=%llu  inodes=%llu\n",
		       (unsigned long long)kfs_le64_to_cpu(cp.user_block_count),
		       (unsigned long long)kfs_le64_to_cpu(cp.valid_block_count),
		       (unsigned long long)kfs_le64_to_cpu(cp.valid_node_count),
		       (unsigned long long)kfs_le64_to_cpu(cp.valid_inode_count));
		printf("    segments: free=%llu prefree=%llu  next_nid_hint=%llu  last_tx_id=%llu\n",
		       (unsigned long long)kfs_le64_to_cpu(cp.free_segment_count),
		       (unsigned long long)kfs_le64_to_cpu(cp.prefree_segment_count),
		       (unsigned long long)kfs_le64_to_cpu(cp.next_free_nid_hint),
		       (unsigned long long)kfs_le64_to_cpu(cp.last_tx_id));
		printf("    bitmaps: sit=%uB nit=%uB\n",
		       (unsigned)kfs_le32_to_cpu(cp.sit_ver_bitmap_bytes),
		       (unsigned)kfs_le32_to_cpu(cp.nit_ver_bitmap_bytes));
		printf("    cursegs:\n");
		for (uint32_t h = 0; h < KFS_MAX_CURSEGS; h++) {
			if (!kfs_curseg_is_active(heads, h))
				continue;
			uint64_t seg = kfs_le64_to_cpu(cp.curseg[h].segno);
			uint16_t off = kfs_le16_to_cpu(cp.curseg[h].next_blkoff);
			printf("      [%u] %-9s seg=%-6llu next_off=%-3u (blk %llu)\n",
			       h, kfs_curseg_name((uint8_t)h),
			       (unsigned long long)seg, (unsigned)off,
			       (unsigned long long)(kfs_seg_to_blkaddr(&vol->sb, seg) + off));
		}
		if (orph_cnt > 0) {
			printf("    orphans (%u):", orph_cnt);
			for (uint32_t i = 0; i < orph_cnt; i++)
				printf(" %llu", (unsigned long long)orphans[i]);
			printf("\n");
		}
		free(orphans);
	}
}

/* ---- SIT dump ---- */

static int dump_sit(const struct kfs_vol *vol)
{
	uint64_t main_segs = kfs_le64_to_cpu(vol->sb.segment_count_main);
	uint64_t counts[4] = { 0, 0, 0, 0 };
	uint64_t total_valid = 0;
	int errs = 0;

	printf("=== Segment Information Table (SIT, %llu segments) ===\n",
	       (unsigned long long)main_segs);

	for (uint64_t s = 0; s < main_segs; s++) {
		struct kfs_sit_entry se;
		int ret = kfs_vol_read_sit(vol, s, &se);
		if (ret < 0) {
			printf("  seg %llu: READ/CSUM ERROR (%s)\n",
			       (unsigned long long)s, strerror(-ret));
			errs++;
			continue;
		}
		if (se.state <= KFS_SEG_PREFREE)
			counts[se.state]++;
		total_valid += kfs_le16_to_cpu(se.valid_blocks);

		if (se.state != KFS_SEG_FREE || kfs_le16_to_cpu(se.valid_blocks) > 0) {
			printf("  seg %-6llu state=%-7s type=%-9s valid=%3u/512 "
			       "seal_cp=%-4llu ssa_csum=0x%016llx\n",
			       (unsigned long long)s,
			       kfs_seg_state_name(se.state),
			       kfs_curseg_name(se.seg_type),
			       (unsigned)kfs_le16_to_cpu(se.valid_blocks),
			       (unsigned long long)kfs_le64_to_cpu(se.seal_cp_ver),
			       (unsigned long long)kfs_le64_to_cpu(se.ssa_csum));
		}
	}

	printf("  Summary: FREE=%llu ACTIVE=%llu SEALED=%llu PREFREE=%llu "
	       "sum_valid_blocks=%llu (cp=%llu)\n",
	       (unsigned long long)counts[KFS_SEG_FREE],
	       (unsigned long long)counts[KFS_SEG_ACTIVE],
	       (unsigned long long)counts[KFS_SEG_SEALED],
	       (unsigned long long)counts[KFS_SEG_PREFREE],
	       (unsigned long long)total_valid,
	       (unsigned long long)kfs_le64_to_cpu(vol->cp.valid_block_count));

	if (total_valid != kfs_le64_to_cpu(vol->cp.valid_block_count)) {
		printf("  WARNING: SIT valid_blocks sum (%llu) != CP valid_block_count (%llu)\n",
		       (unsigned long long)total_valid,
		       (unsigned long long)kfs_le64_to_cpu(vol->cp.valid_block_count));
		errs++;
	}
	return errs ? 2 : 0;
}

/* ---- NIT dump ---- */

static int dump_nit(const struct kfs_vol *vol)
{
	uint32_t nit_blks = kfs_nit_blocks_per_slot(&vol->sb);
	uint64_t live = 0;
	int errs = 0;

	printf("=== Node Indirection Table (NIT, %u blocks/slot, max_nid=%llu) ===\n",
	       (unsigned)nit_blks,
	       (unsigned long long)kfs_le64_to_cpu(vol->sb.max_nid));

	for (uint32_t b = 0; b < nit_blks; b++) {
		struct kfs_nit_block nblk;
		int slot = (vol->nit_ver_bitmap &&
			    b < vol->nit_ver_bitmap_bytes * 8U &&
			    kfs_bit_test(vol->nit_ver_bitmap, b)) ? 1 : 0;
		uint64_t addr = kfs_nit_blkaddr(&vol->sb, b, slot);
		int ret = kfs_dev_read_blk(&vol->dev, true, addr, &nblk);
		if (ret < 0 || !kfs_meta_verify(vol->csum_seed, &nblk, KFS_BLK_NIT, addr)) {
			printf("  NIT block %u (slot %d, blk %llu): CORRUPT\n",
			       b, slot, (unsigned long long)addr);
			errs++;
			continue;
		}
		for (uint32_t e = 0; e < KFS_NIT_ENTRIES_PER_BLOCK; e++) {
			uint64_t nid = (uint64_t)b * KFS_NIT_ENTRIES_PER_BLOCK + e;
			uint64_t ino = kfs_le64_to_cpu(nblk.entries[e].ino);
			uint64_t pblk = kfs_le64_to_cpu(nblk.entries[e].blk_addr);
			uint32_t gen = kfs_le32_to_cpu(nblk.entries[e].gen);
			uint32_t flg = kfs_le32_to_cpu(nblk.entries[e].flags);

			if (ino == 0 && pblk == 0 && flg == 0)
				continue;

			const char *btype = "-";
			if (pblk != 0 && kfs_is_valid_main_blk(&vol->sb, pblk)) {
				uint8_t raw[KFS_BLOCK_SIZE];
				if (kfs_dev_read_blk(&vol->dev, false, pblk, raw) == 0 &&
				    kfs_meta_verify(vol->csum_seed, raw, 0, pblk)) {
					const struct kfs_meta_hdr *h =
						(const struct kfs_meta_hdr *)raw;
					btype = kfs_blk_type_name(kfs_le16_to_cpu(h->blk_type));
				} else {
					btype = "CORRUPT";
					errs++;
				}
			}
			printf("  nid=%-6llu ino=%-6llu blk=%-10llu gen=%-4u flags=0x%x type=%s\n",
			       (unsigned long long)nid, (unsigned long long)ino,
			       (unsigned long long)pblk, (unsigned)gen,
			       (unsigned)flg, btype);
			if (pblk != 0)
				live++;
		}
	}
	printf("  Live NIT entries: %llu (cp valid_node_count=%llu)\n",
	       (unsigned long long)live,
	       (unsigned long long)kfs_le64_to_cpu(vol->cp.valid_node_count));
	if (live != kfs_le64_to_cpu(vol->cp.valid_node_count)) {
		printf("  WARNING: NIT live count (%llu) != CP valid_node_count (%llu)\n",
		       (unsigned long long)live,
		       (unsigned long long)kfs_le64_to_cpu(vol->cp.valid_node_count));
		errs++;
	}
	return errs ? 2 : 0;
}

/* ---- SSA dump ---- */

static int dump_ssa(const struct kfs_vol *vol, uint64_t segno)
{
	struct kfs_sit_entry se;
	struct kfs_ssa_entry entries[KFS_SSA_ENTRIES_PER_SEG];
	bool from_cp = false;
	int ret;

	ret = kfs_vol_read_sit(vol, segno, &se);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: cannot read SIT[%llu]: %s\n",
			(unsigned long long)segno, strerror(-ret));
		return 2;
	}

	ret = kfs_vol_read_ssa(vol, segno, entries, &from_cp);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: SSA[%llu] verification failed: %s\n",
			(unsigned long long)segno, strerror(-ret));
		return 2;
	}

	printf("=== SSA for Segment %llu (state=%s, source=%s, valid=%u/512) ===\n",
	       (unsigned long long)segno, kfs_seg_state_name(se.state),
	       from_cp ? "CP_PACK" : "REGION4",
	       (unsigned)kfs_le16_to_cpu(se.valid_blocks));

	for (uint32_t i = 0; i < KFS_SSA_ENTRIES_PER_SEG; i++) {
		uint64_t nid = kfs_le64_to_cpu(entries[i].nid);
		uint64_t of = kfs_le64_to_cpu(entries[i].ofs_and_flags);
		bool live = kfs_bit_test(se.valid_bitmap, i);
		if (!live && nid == 0 && of == 0)
			continue;

		uint8_t typ = kfs_ssa_type(of);
		const char *tname = (typ == KFS_SSA_TYPE_DATA) ? "DATA" :
				    (typ == KFS_SSA_TYPE_NODE) ? "NODE" :
				    (typ == KFS_SSA_TYPE_DIR)  ? "DIR"  : "UNK";
		printf("  [%3u] blk=%-10llu %s nid=%-6llu ofs=%-8llu type=%s\n",
		       i,
		       (unsigned long long)(kfs_seg_to_blkaddr(&vol->sb, segno) + i),
		       live ? "LIVE" : "DEAD",
		       (unsigned long long)nid,
		       (unsigned long long)kfs_ssa_ofs(of),
		       tname);
	}
	return 0;
}

/* ---- Inode dump (with extents, xattrs, dir entries, optional data csum check) ---- */

static int print_xattr_cb(uint8_t name_index, const char *name,
			  uint8_t name_len, const void *val,
			  uint16_t val_len, void *ctx)
{
	(void)ctx;
	const char *pfx = kfs_xattr_prefix(name_index);
	printf("    xattr %s%.*s = (%u bytes) \"",
	       pfx ? pfx : "unknown.", (int)name_len, name, (unsigned)val_len);
	const uint8_t *p = (const uint8_t *)val;
	uint16_t show = val_len > 48 ? 48 : val_len;
	for (uint16_t i = 0; i < show; i++)
		putchar(isprint(p[i]) ? p[i] : '.');
	if (val_len > show)
		printf("...");
	printf("\"\n");
	return 0;
}

static int print_dirent_cb(const char *name, uint16_t name_len,
			   uint64_t ino, uint8_t file_type, void *ctx)
{
	(void)ctx;
	printf("    %-4s ino=%-6llu name=\"%.*s\"\n",
	       kfs_file_type_name(file_type),
	       (unsigned long long)ino,
	       (int)name_len, name);
	return 0;
}

static void dump_extent_node(const struct kfs_vol *vol, uint64_t owner_ino,
			     uint64_t nid_gen, uint16_t depth_left, int indent)
{
	uint64_t nid = kfs_nid_gen_nid(nid_gen);
	uint16_t gen = kfs_nid_gen_gen(nid_gen);
	struct kfs_nit_entry nit;
	struct kfs_ext_node node;

	if (kfs_vol_read_nit(vol, nid, &nit) < 0) {
		printf("%*sEXT_NODE nid=%llu: NIT read failed\n",
		       indent, "", (unsigned long long)nid);
		return;
	}
	uint64_t pblk = kfs_le64_to_cpu(nit.blk_addr);
	if (kfs_dev_read_blk(&vol->dev, false, pblk, &node) < 0 ||
	    !kfs_meta_verify(vol->csum_seed, &node, KFS_BLK_EXT_NODE, pblk)) {
		printf("%*sEXT_NODE nid=%llu blk=%llu: CORRUPT\n",
		       indent, "", (unsigned long long)nid, (unsigned long long)pblk);
		return;
	}

	uint16_t nlevel = kfs_le16_to_cpu(node.nhdr.level);
	uint16_t nent = kfs_le16_to_cpu(node.nhdr.entries);
	printf("%*sEXT_NODE nid=%llu gen=%u blk=%llu level=%u entries=%u/%u owner=%llu\n",
	       indent, "", (unsigned long long)nid, (unsigned)gen,
	       (unsigned long long)pblk, (unsigned)nlevel, (unsigned)nent,
	       (unsigned)kfs_le16_to_cpu(node.nhdr.max_entries),
	       (unsigned long long)kfs_le64_to_cpu(node.nhdr.owner_ino));

	if (nlevel == 0) {
		for (uint16_t i = 0; i < nent && i < KFS_EXT_LEAF_MAX; i++) {
			const struct kfs_extent *e = &node.body.leaf[i];
			printf("%*s  ext[%u]: lblk=%llu pblk=%llu len=%u flags=0x%x "
			       "csum_nid=%llu off=%u\n",
			       indent, "", i,
			       (unsigned long long)kfs_le64_to_cpu(e->logical_blk),
			       (unsigned long long)kfs_le64_to_cpu(e->physical_blk),
			       (unsigned)kfs_le32_to_cpu(e->len),
			       (unsigned)kfs_le16_to_cpu(e->flags),
			       (unsigned long long)kfs_nid_gen_nid(
				       kfs_le64_to_cpu(e->csum_nid_gen)),
			       (unsigned)kfs_le16_to_cpu(e->csum_off));
		}
	} else if (depth_left > 0) {
		for (uint16_t i = 0; i < nent && i < KFS_EXT_IDX_MAX; i++) {
			uint64_t cng = kfs_le64_to_cpu(node.body.idx[i].child_nid_gen);
			dump_extent_node(vol, owner_ino, cng,
					 (uint16_t)(depth_left - 1U), indent + 2);
		}
	}
}

static int verify_file_data(const struct kfs_vol *vol,
			    const struct kfs_inode *inode)
{
	uint64_t sz = kfs_le64_to_cpu(inode->size);
	uint64_t blks = (sz + KFS_BLOCK_SIZE - 1ULL) / KFS_BLOCK_SIZE;
	uint8_t buf[KFS_BLOCK_SIZE];

	for (uint64_t b = 0; b < blks; b++) {
		int ret = kfs_vol_read_data_block(vol, inode, b, buf, true);
		if (ret < 0)
			return ret;
	}
	return 0;
}

static int dump_inode(const struct kfs_vol *vol, uint64_t ino, bool verify_data)
{
	struct kfs_inode inode;
	char mt[32];
	int ret;

	ret = kfs_vol_read_inode(vol, ino, &inode);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: cannot read inode %llu: %s\n",
			(unsigned long long)ino, strerror(-ret));
		return 2;
	}

	uint32_t mode = kfs_le32_to_cpu(inode.mode);
	uint64_t flags = kfs_le64_to_cpu(inode.flags);
	format_utc(kfs_le64_to_cpu(inode.mtime_sec), mt);

	printf("=== Inode %llu (blk %llu, cp_ver %llu) ===\n",
	       (unsigned long long)ino,
	       (unsigned long long)kfs_le64_to_cpu(inode.hdr.blk_addr),
	       (unsigned long long)kfs_le64_to_cpu(inode.hdr.cp_ver));
	printf("  mode:       0%06o  nlink: %u  uid: %u  gid: %u  gen: %u\n",
	       (unsigned)mode,
	       (unsigned)kfs_le32_to_cpu(inode.nlink),
	       (unsigned)kfs_le32_to_cpu(inode.uid),
	       (unsigned)kfs_le32_to_cpu(inode.gid),
	       (unsigned)kfs_le32_to_cpu(inode.generation));
	printf("  parent_ino: %llu  size: %llu  blocks: %llu  mtime: %s\n",
	       (unsigned long long)kfs_le64_to_cpu(inode.parent_ino),
	       (unsigned long long)kfs_le64_to_cpu(inode.size),
	       (unsigned long long)kfs_le64_to_cpu(inode.blocks),
	       mt);
	printf("  flags:      0x%llx (", (unsigned long long)flags);
	print_inode_flags(flags);
	printf(")\n");
	printf("  xattr:      inline_len=%u  ext_nid=%llu(gen=%u)\n",
	       (unsigned)kfs_le32_to_cpu(inode.inline_xattr_len),
	       (unsigned long long)kfs_nid_gen_nid(kfs_le64_to_cpu(inode.xattr_nid_gen)),
	       (unsigned)kfs_nid_gen_gen(kfs_le64_to_cpu(inode.xattr_nid_gen)));

	if (S_ISDIR(mode)) {
		printf("  dir:        depth=%u  entries=%llu  hash_seed=0x%08x\n",
		       (unsigned)kfs_le32_to_cpu(inode.dir_depth),
		       (unsigned long long)kfs_le64_to_cpu(inode.dir_entries),
		       (unsigned)kfs_le32_to_cpu(inode.dir_hash_seed));
	}

	if (!(flags & (KFS_INODE_INLINE_DATA | KFS_INODE_INLINE_DENTRY))) {
		uint16_t depth = kfs_le16_to_cpu(inode.ext_depth);
		uint16_t cnt = kfs_le16_to_cpu(inode.ext_count);
		printf("  extents:    depth=%u  root_count=%u\n",
		       (unsigned)depth, (unsigned)cnt);
		if (depth == 0) {
			const struct kfs_extent *exts =
				(const struct kfs_extent *)inode.payload;
			for (uint16_t i = 0; i < cnt; i++) {
				printf("    ext[%u]: lblk=%llu pblk=%llu len=%u flags=0x%x "
				       "csum_nid=%llu off=%u\n",
				       i,
				       (unsigned long long)kfs_le64_to_cpu(exts[i].logical_blk),
				       (unsigned long long)kfs_le64_to_cpu(exts[i].physical_blk),
				       (unsigned)kfs_le32_to_cpu(exts[i].len),
				       (unsigned)kfs_le16_to_cpu(exts[i].flags),
				       (unsigned long long)kfs_nid_gen_nid(
					       kfs_le64_to_cpu(exts[i].csum_nid_gen)),
				       (unsigned)kfs_le16_to_cpu(exts[i].csum_off));
			}
		} else {
			const struct kfs_ext_idx *idxs =
				(const struct kfs_ext_idx *)inode.payload;
			for (uint16_t i = 0; i < cnt; i++) {
				dump_extent_node(vol, ino,
						 kfs_le64_to_cpu(idxs[i].child_nid_gen),
						 (uint16_t)(depth - 1U), 4);
			}
		}
	}

	ret = kfs_vol_iter_xattrs(vol, &inode, print_xattr_cb, NULL);
	if (ret < 0) {
		printf("  xattr ERROR: %s\n", strerror(-ret));
		return 2;
	}

	if (S_ISDIR(mode)) {
		printf("  entries:\n");
		ret = kfs_vol_readdir(vol, &inode, print_dirent_cb, NULL);
		if (ret < 0) {
			printf("  readdir ERROR: %s\n", strerror(-ret));
			return 2;
		}
	} else if (S_ISLNK(mode)) {
		char target[4096];
		if (kfs_vol_read_symlink(vol, &inode, target, sizeof(target), NULL) == 0)
			printf("  symlink ->  \"%s\"\n", target);
		else
			return 2;
	} else if (S_ISREG(mode) && verify_data) {
		ret = verify_file_data(vol, &inode);
		printf("  data_csum:  %s\n", ret == 0 ? "OK" : "CORRUPT");
		if (ret < 0)
			return 2;
	}

	return 0;
}

/* ---- RFR chain inspector ---- */

static int dump_rfr_chain(const struct kfs_vol *vol, uint32_t head_idx)
{
	uint64_t cp_ver = kfs_le64_to_cpu(vol->cp.hdr.cp_ver);
	uint64_t seg = kfs_le64_to_cpu(vol->cp.curseg[head_idx].segno);
	uint16_t off = kfs_le16_to_cpu(vol->cp.curseg[head_idx].next_blkoff);
	uint64_t cur_blk = kfs_seg_to_blkaddr(&vol->sb, seg) + off;
	uint8_t blk[KFS_BLOCK_SIZE];
	uint64_t *visited = NULL;
	size_t nr_visited = 0, cap_visited = 0, printed = 0;
	const size_t max_steps = 65536U;
	int status = 0;

	printf("  Head [%u] %s starting at seg=%llu off=%u (blk=%llu):\n",
	       head_idx, kfs_curseg_name((uint8_t)head_idx),
	       (unsigned long long)seg, (unsigned)off,
	       (unsigned long long)cur_blk);

	while (cur_blk != 0 && kfs_is_valid_main_blk(&vol->sb, cur_blk) &&
	       nr_visited < max_steps) {
		bool seen = false;
		for (size_t i = 0; i < nr_visited; i++) {
			if (visited[i] == cur_blk) {
				seen = true;
				break;
			}
		}
		if (seen) {
			printf("    blk=%-10llu [CYCLE DETECTED — stopping walk]\n",
			       (unsigned long long)cur_blk);
			status = 2;
			break;
		}
		if (nr_visited == cap_visited) {
			size_t ncap = cap_visited ? cap_visited * 2U : 64U;
			uint64_t *tmp = realloc(visited, ncap * sizeof(*tmp));
			if (!tmp) {
				status = 1;
				break;
			}
			visited = tmp;
			cap_visited = ncap;
		}
		visited[nr_visited++] = cur_blk;

		if (kfs_dev_read_blk(&vol->dev, false, cur_blk, blk) < 0)
			break;
		if (!kfs_meta_verify(vol->csum_seed, blk, 0, cur_blk))
			break;

		const struct kfs_meta_hdr *hdr = (const struct kfs_meta_hdr *)blk;
		if (kfs_le64_to_cpu(hdr->cp_ver) != cp_ver)
			break;

		uint16_t btype = kfs_le16_to_cpu(hdr->blk_type);
		uint16_t flg = kfs_le16_to_cpu(hdr->flags);
		uint64_t next_blk = kfs_le64_to_cpu(hdr->next_blkaddr);

		printf("    blk=%-10llu type=%-9s owner=%-6llu tx_id=%-6llu seq=%u/%u%s next=%llu\n",
		       (unsigned long long)cur_blk,
		       kfs_blk_type_name(btype),
		       (unsigned long long)kfs_le64_to_cpu(hdr->owner_nid),
		       (unsigned long long)kfs_le64_to_cpu(hdr->tx_id),
		       (unsigned)kfs_le32_to_cpu(hdr->tx_seq),
		       (unsigned)kfs_le32_to_cpu(hdr->tx_total),
		       (flg & KFS_META_TX_COMMIT) ? " [COMMIT]" : "",
		       (unsigned long long)next_blk);
		printed++;

		if (btype == KFS_BLK_TX_DENTRY) {
			const struct kfs_tx_dentry_rec *rec =
				(const struct kfs_tx_dentry_rec *)blk;
			uint16_t olen = kfs_le16_to_cpu(rec->old_name_len);
			uint16_t nlen = kfs_le16_to_cpu(rec->new_name_len);
			if ((size_t)olen + nlen <= sizeof(rec->names)) {
				printf("      tx_dentry op=%s old_dir=%llu new_dir=%llu "
				       "target=%llu replaced=%llu old=\"%.*s\" new=\"%.*s\"\n",
				       tx_op_name(kfs_le32_to_cpu(rec->op)),
				       (unsigned long long)kfs_le64_to_cpu(rec->old_dir_ino),
				       (unsigned long long)kfs_le64_to_cpu(rec->new_dir_ino),
				       (unsigned long long)kfs_le64_to_cpu(rec->target_ino),
				       (unsigned long long)kfs_le64_to_cpu(rec->replaced_ino),
				       (int)olen, (const char *)rec->names,
				       (int)nlen, (const char *)rec->names + olen);
			}
		}

		if (next_blk == 0)
			break;
		cur_blk = next_blk;
	}

	if (printed == 0 && status == 0)
		printf("    (no post-CP RFR records)\n");
	free(visited);
	return status;
}

static int dump_rfr(const struct kfs_vol *vol)
{
	uint32_t heads = kfs_le32_to_cpu(vol->sb.active_heads);
	int rc = 0;

	printf("=== Roll-Forward Recovery (RFR) Chains (cp_ver=%llu) ===\n",
	       (unsigned long long)kfs_le64_to_cpu(vol->cp.hdr.cp_ver));
	if (kfs_curseg_is_active(heads, CURSEG_HOT_NODE) &&
	    dump_rfr_chain(vol, CURSEG_HOT_NODE) != 0)
		rc = 2;
	if (kfs_curseg_is_active(heads, CURSEG_WARM_NODE) &&
	    dump_rfr_chain(vol, CURSEG_WARM_NODE) != 0)
		rc = 2;
	return rc;
}

/* ---- Recursive tree dump ---- */

#define TREE_MAX_DEPTH		256U
#define TREE_MAX_VISITED	65536U

struct tree_walk {
	const struct kfs_vol *vol;
	bool                  verify_data;
	int                   errors;
	uint64_t             *visited;
	size_t                nr_visited;
	size_t                cap_visited;
};

struct tree_ctx {
	struct tree_walk *walk;
	const char       *prefix;
	unsigned          depth;
};

static int tree_walk_dir(struct tree_walk *walk, uint64_t dir_ino,
			 const char *prefix, unsigned depth);

static int tree_mark_visited(struct tree_walk *walk, uint64_t ino)
{
	for (size_t i = 0; i < walk->nr_visited; i++) {
		if (walk->visited[i] == ino)
			return -ELOOP;
	}
	if (walk->nr_visited >= TREE_MAX_VISITED)
		return -E2BIG;
	if (walk->nr_visited == walk->cap_visited) {
		size_t ncap = walk->cap_visited ? walk->cap_visited * 2U : 64U;
		uint64_t *tmp;

		if (ncap > TREE_MAX_VISITED)
			ncap = TREE_MAX_VISITED;
		tmp = realloc(walk->visited, ncap * sizeof(*tmp));
		if (!tmp)
			return -ENOMEM;
		walk->visited = tmp;
		walk->cap_visited = ncap;
	}
	walk->visited[walk->nr_visited++] = ino;
	return 0;
}

static int tree_entry_cb(const char *name, uint16_t name_len,
			 uint64_t ino, uint8_t file_type, void *vctx)
{
	struct tree_ctx *ctx = (struct tree_ctx *)vctx;
	struct tree_walk *walk = ctx->walk;
	struct kfs_inode inode;
	char full[4096];

	snprintf(full, sizeof(full), "%s/%.*s", ctx->prefix, (int)name_len, name);
	int ret = kfs_vol_read_inode(walk->vol, ino, &inode);
	if (ret < 0) {
		printf("  ERR  ino=%-6llu %s (%s)\n",
		       (unsigned long long)ino, full, strerror(-ret));
		walk->errors++;
		return 0;
	}

	const char *status = "";
	if (file_type == KFS_FT_REG_FILE && walk->verify_data) {
		if (verify_file_data(walk->vol, &inode) < 0) {
			status = " [CSUM-ERR]";
			walk->errors++;
		} else {
			status = " [OK]";
		}
	}

	printf("  %-4s ino=%-6llu size=%-10llu nlink=%-2u %s%s\n",
	       kfs_file_type_name(file_type),
	       (unsigned long long)ino,
	       (unsigned long long)kfs_le64_to_cpu(inode.size),
	       (unsigned)kfs_le32_to_cpu(inode.nlink),
	       full, status);

	if (file_type == KFS_FT_DIR)
		tree_walk_dir(walk, ino, full, ctx->depth + 1U);
	return 0;
}

static int tree_walk_dir(struct tree_walk *walk, uint64_t dir_ino,
			 const char *prefix, unsigned depth)
{
	struct kfs_inode dir;
	int ret;

	if (depth > TREE_MAX_DEPTH) {
		printf("  ERR  ino=%-6llu %s [MAX DEPTH %u EXCEEDED — stopping walk]\n",
		       (unsigned long long)dir_ino, prefix, TREE_MAX_DEPTH);
		walk->errors++;
		return -ELOOP;
	}

	ret = tree_mark_visited(walk, dir_ino);
	if (ret == -ELOOP) {
		printf("  ERR  ino=%-6llu %s [CYCLE DETECTED — stopping walk]\n",
		       (unsigned long long)dir_ino, prefix);
		walk->errors++;
		return ret;
	}
	if (ret < 0) {
		printf("  ERR  ino=%-6llu %s (%s)\n",
		       (unsigned long long)dir_ino, prefix, strerror(-ret));
		walk->errors++;
		return ret;
	}

	ret = kfs_vol_read_inode(walk->vol, dir_ino, &dir);
	if (ret < 0) {
		walk->errors++;
		return ret;
	}
	struct tree_ctx ctx = {
		.walk = walk,
		.prefix = prefix,
		.depth = depth,
	};
	ret = kfs_vol_readdir(walk->vol, &dir, tree_entry_cb, &ctx);
	if (ret < 0)
		walk->errors++;
	return ret;
}

static int cat_file_path(const struct kfs_vol *vol, const char *path,
			 bool verify_data)
{
	uint64_t ino = 0;
	struct kfs_inode inode;
	int ret;

	ret = kfs_vol_resolve_path(vol, path, &ino);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: path '%s': %s\n",
			path, strerror(-ret));
		return 1;
	}
	ret = kfs_vol_read_inode(vol, ino, &inode);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: inode %llu: %s\n",
			(unsigned long long)ino, strerror(-ret));
		return 2;
	}
	if (!S_ISREG(kfs_le32_to_cpu(inode.mode))) {
		fprintf(stderr, "dump.kestrel: '%s' is not a regular file\n", path);
		return 1;
	}

	uint64_t sz = kfs_le64_to_cpu(inode.size);
	uint8_t buf[65536];
	uint64_t off = 0;

	while (off < sz) {
		size_t want = sizeof(buf);
		if (sz - off < want)
			want = (size_t)(sz - off);
		ssize_t n = kfs_vol_read_file(vol, &inode, buf, want, off, verify_data);
		if (n < 0) {
			fprintf(stderr, "dump.kestrel: read error at offset %llu: %s\n",
				(unsigned long long)off, strerror(-(int)n));
			return 2;
		}
		if (n == 0)
			break;
		if (fwrite(buf, 1, (size_t)n, stdout) != (size_t)n)
			return 1;
		off += (uint64_t)n;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *meta_path = NULL;
	const char *dump_path = NULL;
	const char *cat_path = NULL;
	bool do_sb = false, do_cp = false, do_sit = false, do_nit = false;
	bool do_rfr = false, do_tree = false, do_ssa = false, do_inode = false;
	bool verify_data = false;
	uint64_t ssa_seg = 0, target_ino = 0;

	static const struct option long_opts[] = {
		{ "meta-dev",    required_argument, NULL, 1001 },
		{ "sb",          no_argument,       NULL, 's'  },
		{ "cp",          no_argument,       NULL, 'c'  },
		{ "sit",         no_argument,       NULL, 'S'  },
		{ "nit",         no_argument,       NULL, 'N'  },
		{ "ssa",         required_argument, NULL, 'A'  },
		{ "inode",       required_argument, NULL, 'i'  },
		{ "path",        required_argument, NULL, 'p'  },
		{ "rfr",         no_argument,       NULL, 'r'  },
		{ "tree",        no_argument,       NULL, 't'  },
		{ "verify-data", no_argument,       NULL, 'V'  },
		{ "cat",         required_argument, NULL, 'x'  },
		{ "all",         no_argument,       NULL, 'a'  },
		{ "version",     no_argument,       NULL, 1002 },
		{ "help",        no_argument,       NULL, 'h'  },
		{ NULL, 0, NULL, 0 }
	};

	int opt;
	while ((opt = getopt_long(argc, argv, "scSNA:i:p:rtVx:ah",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 1001: meta_path = optarg; break;
		case 's':  do_sb = true; break;
		case 'c':  do_cp = true; break;
		case 'S':  do_sit = true; break;
		case 'N':  do_nit = true; break;
		case 'A':
			do_ssa = true;
			ssa_seg = strtoull(optarg, NULL, 0);
			break;
		case 'i':
			do_inode = true;
			target_ino = strtoull(optarg, NULL, 0);
			break;
		case 'p':
			dump_path = optarg;
			break;
		case 'r':  do_rfr = true; break;
		case 't':  do_tree = true; break;
		case 'V':  verify_data = true; break;
		case 'x':  cat_path = optarg; break;
		case 'a':
			do_sb = do_cp = do_sit = do_nit = do_rfr = true;
			do_inode = true;
			target_ino = KFS_ROOT_INO;
			break;
		case 1002:
			printf("dump.kestrel (kestrel-progs) %s\n", KFS_PROGS_VERSION);
			return 0;
		case 'h':
			usage(stdout);
			return 0;
		default:
			usage(stderr);
			return 1;
		}
	}

	if (optind >= argc) {
		fprintf(stderr, "dump.kestrel: missing device or image path\n");
		usage(stderr);
		return 1;
	}
	const char *dev_path = argv[optind];

	if (!do_sb && !do_cp && !do_sit && !do_nit && !do_ssa &&
	    !do_inode && !dump_path && !do_rfr && !do_tree && !cat_path) {
		do_sb = true;
		do_cp = true;
	}

	struct kfs_vol vol;
	int ret = kfs_vol_open(&vol, dev_path, meta_path);
	if (ret < 0) {
		fprintf(stderr, "dump.kestrel: failed to open volume '%s': %s\n",
			dev_path, strerror(-ret));
		return (ret == -EUCLEAN) ? 2 : 1;
	}

	int exit_code = 0;

	if (cat_path) {
		exit_code = cat_file_path(&vol, cat_path, verify_data);
		kfs_vol_close(&vol);
		return exit_code;
	}

	if (do_sb && dump_superblocks(&vol.dev, &vol.sb) != 0)
		exit_code = 2;
	if (do_cp)
		dump_checkpoints(&vol);
	if (do_sit && dump_sit(&vol) != 0)
		exit_code = 2;
	if (do_nit && dump_nit(&vol) != 0)
		exit_code = 2;
	if (do_ssa && dump_ssa(&vol, ssa_seg) != 0)
		exit_code = 2;
	if (do_inode && dump_inode(&vol, target_ino, verify_data) != 0)
		exit_code = 2;
	if (dump_path) {
		uint64_t pino = 0;
		ret = kfs_vol_resolve_path(&vol, dump_path, &pino);
		if (ret < 0) {
			fprintf(stderr, "dump.kestrel: resolve '%s': %s\n",
				dump_path, strerror(-ret));
			exit_code = (ret == -EUCLEAN) ? 2 : 1;
		} else if (dump_inode(&vol, pino, verify_data) != 0) {
			exit_code = 2;
		}
	}
	if (do_rfr && dump_rfr(&vol) != 0)
		exit_code = 2;
	if (do_tree) {
		struct tree_walk walk = {
			.vol = &vol,
			.verify_data = verify_data,
		};

		printf("=== Directory Tree (root ino=%llu) ===\n",
		       (unsigned long long)kfs_le64_to_cpu(vol.sb.root_ino));
		tree_walk_dir(&walk, kfs_le64_to_cpu(vol.sb.root_ino), "", 0);
		free(walk.visited);
		if (walk.errors > 0) {
			printf("  Tree walk errors: %d\n", walk.errors);
			exit_code = 2;
		}
	}

	kfs_vol_close(&vol);
	return exit_code;
}
