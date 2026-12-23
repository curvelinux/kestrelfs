#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Non-root automated userspace verification suite for KestrelFS.
# Exercises ABI layout, crash-protocol model checking, mkfs/dump/fsck/tune/resize
# cross-tool parity, 1-bit data CRC32C bitrot detection, and the 133-image
# adversarial corrupt-image fuzzer using only relative paths and TMPDIR.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PROGS_DIR="$REPO_ROOT/progs"

MKFS="$PROGS_DIR/mkfs.kestrel"
DUMP="$PROGS_DIR/dump.kestrel"
FSCK="$PROGS_DIR/fsck.kestrel"
TUNE="$PROGS_DIR/tune.kestrel"
RESIZE="$PROGS_DIR/resize.kestrel"

ABI_AUDIT="$SCRIPT_DIR/abi_audit"
NID_INDEX_BOUNDS="$SCRIPT_DIR/nid_index_bounds"
MODEL_CHK="$SCRIPT_DIR/protocol_model_check"
FUZZER="$SCRIPT_DIR/corrupt_fuzzer"
RFR_GEN_TEST="$SCRIPT_DIR/rfr_nid_gen_test"
INODE_UNPACK_TEST="$SCRIPT_DIR/inode_unpack_validate"
EXT_VALIDATE_TEST="$SCRIPT_DIR/ext_validate_test"
RFR_HOP_TEST="$SCRIPT_DIR/rfr_node_hop_test"
USERSPACE_HARDENING_TEST="$SCRIPT_DIR/userspace_hardening_test"

# Build missing userspace tools or test binaries if needed.
if [ ! -x "$MKFS" ] || [ ! -x "$DUMP" ] || [ ! -x "$FSCK" ] || [ ! -x "$TUNE" ] || [ ! -x "$RESIZE" ]; then
    make -C "$REPO_ROOT" CC="${CC:-cc}" lib progs
fi
if [ ! -x "$ABI_AUDIT" ] || [ ! -x "$NID_INDEX_BOUNDS" ] || [ ! -x "$MODEL_CHK" ] || [ ! -x "$FUZZER" ] || [ ! -x "$RFR_GEN_TEST" ] || [ ! -x "$INODE_UNPACK_TEST" ] || [ ! -x "$EXT_VALIDATE_TEST" ] || [ ! -x "$RFR_HOP_TEST" ] || [ ! -x "$USERSPACE_HARDENING_TEST" ]; then
    make -C "$SCRIPT_DIR" CC="${CC:-cc}" all
fi

BASE_TMP="${TMPDIR:-/tmp}"
mkdir -p "$BASE_TMP"
WORK_DIR="$(mktemp -d "$BASE_TMP/kestrel_userspace_suite.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "=== [1/12] ABI layout & constant audit ==="
"$ABI_AUDIT"
"$INODE_UNPACK_TEST"

echo "=== [2/12] Extent mapping validation helper ==="
"$EXT_VALIDATE_TEST"

echo "=== [3/12] 48-bit NID vs unsigned long / pgoff_t index bounds ==="
"$NID_INDEX_BOUNDS"

echo "=== [4/12] Crash-protocol model checker ==="
"$MODEL_CHK"

echo "=== [5/12] Golden mkfs -d / fsck / dump parity (-H 6, -H 4, -H 2, ^data_csum) ==="
SRC="$WORK_DIR/tree"
mkdir -p "$SRC/sub/deep" "$SRC/mlht_dir"
printf 'inline-kestrel-payload\n' > "$SRC/inline.txt"
dd if=/dev/urandom of="$SRC/medium.bin" bs=4096 count=16 status=none
dd if=/dev/urandom of="$SRC/sub/deep/big_csum.bin" bs=4096 count=1050 status=none
ln -s "inline.txt" "$SRC/sym_inline"
ln "$SRC/inline.txt" "$SRC/hard_inline.txt"
for i in $(seq 1 220); do
    printf 'entry-%04d\n' "$i" > "$SRC/mlht_dir/file_$(printf '%04d' "$i").dat"
done

# Attach inline & external xattrs if host scratch filesystem supports user xattrs.
if command -v setfattr >/dev/null 2>&1; then
    setfattr -n user.kfs.small -v "inline_tag" "$SRC/inline.txt" 2>/dev/null || true
    BIGX="$(printf 'X%.0s' $(seq 1 2048))"
    setfattr -n user.kfs.large -v "$BIGX" "$SRC/medium.bin" 2>/dev/null || true
fi

for prof in "H6:-H 6 -O data_csum" "H4:-H 4 -O data_csum" "H2:-H 2 -O data_csum" "NOCSUM:-H 6 -O ^data_csum"; do
    name="${prof%%:*}"
    flags="${prof#*:}"
    img="$WORK_DIR/vol_${name}.img"
    truncate -s 64M "$img"
    # shellcheck disable=SC2086
    "$MKFS" -f -q $flags -d "$SRC" "$img"
    "$FSCK" -n -f --verify-data "$img" >/dev/null
    "$DUMP" -a -t -V "$img" >/dev/null
    "$DUMP" -V -x /sub/deep/big_csum.bin "$img" > "$WORK_DIR/extracted_${name}.bin"
    cmp -s "$SRC/sub/deep/big_csum.bin" "$WORK_DIR/extracted_${name}.bin"
    rm -f "$WORK_DIR/extracted_${name}.bin"
    echo "  [PASS] profile $name"
done

echo "=== [6/12] Superblock SB0 wipe & mirror heal ==="
IMG="$WORK_DIR/vol_H6.img"
dd if=/dev/zero of="$IMG" bs=1 count=3072 seek=1024 conv=notrunc status=none
set +e
"$FSCK" -y -f --verify-data "$IMG" >/dev/null 2>&1
RC=$?
set -e
if [ "$RC" -ne 1 ]; then
    echo "FAIL: expected fsck -y rc=1 on SB0 heal, got $RC" >&2
    exit 1
fi
"$FSCK" -n -f --verify-data "$IMG" >/dev/null
"$DUMP" -s -c -V "$IMG" >/dev/null
echo "  [PASS] SB0 mirror heal verified"

echo "=== [7/12] tune.kestrel (-L, -U random --rekey) & offline resize.kestrel (64M -> 128M) ==="
"$TUNE" -L KESTREL_QA -U random --rekey "$IMG" >/dev/null
"$FSCK" -n -f --verify-data "$IMG" >/dev/null
"$DUMP" -a -t -V "$IMG" >/dev/null

truncate -s 128M "$IMG"
"$RESIZE" "$IMG" >/dev/null
"$FSCK" -n -f --verify-data "$IMG" >/dev/null
"$DUMP" -V -x /sub/deep/big_csum.bin "$IMG" > "$WORK_DIR/extracted_resized.bin"
cmp -s "$SRC/sub/deep/big_csum.bin" "$WORK_DIR/extracted_resized.bin"
echo "  [PASS] tune --rekey & resize 64M->128M verified"

echo "=== [8/12] 1-bit data CRC32C bitrot detection ==="
BITROT_SRC="$WORK_DIR/bitrot_src"
mkdir -p "$BITROT_SRC"
CANARY="KESTREL_USERSPACE_BITROT_CANARY_0x7E4A19C3"
{
    printf '%s' "$CANARY"
    dd if=/dev/zero bs=1 count=$((16384 - ${#CANARY})) status=none
} > "$BITROT_SRC/victim.bin"
BIMG="$WORK_DIR/bitrot.img"
truncate -s 32M "$BIMG"
"$MKFS" -f -q -O data_csum -d "$BITROT_SRC" "$BIMG"
"$FSCK" -n -f --verify-data "$BIMG" >/dev/null

# Locate canary byte offset in the raw image and flip 1 bit in place.
OFF="$(grep -abo "$CANARY" "$BIMG" 2>/dev/null | head -n1 | cut -d: -f1 || true)"
if [ -z "$OFF" ] && command -v strings >/dev/null 2>&1; then
    OFF="$(strings -t d "$BIMG" | grep -F "$CANARY" | head -n1 | awk '{print $1}' || true)"
fi
if [ -z "$OFF" ] && command -v llvm-strings >/dev/null 2>&1; then
    OFF="$(llvm-strings -t d "$BIMG" | grep -F "$CANARY" | head -n1 | awk '{print $1}' || true)"
fi
if [ -z "$OFF" ] && command -v python3 >/dev/null 2>&1; then
    OFF="$(python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); i=d.find(sys.argv[2].encode()); print("" if i<0 else i)' "$BIMG" "$CANARY")"
fi
if [ -z "$OFF" ]; then
    echo "FAIL: could not locate canary in bitrot image" >&2
    exit 1
fi
ORIG_OCT="$(od -An -tu1 -N1 -j "$OFF" "$BIMG" | tr -d ' \t\n')"
FLIP_DEC=$(( ORIG_OCT ^ 1 ))
printf "\\$(printf '%03o' "$FLIP_DEC")" | dd of="$BIMG" bs=1 count=1 seek="$OFF" conv=notrunc status=none

set +e
"$FSCK" -n -f --verify-data "$BIMG" >/dev/null 2>&1
RC=$?
set -e
if [ $(( RC & 4 )) -eq 0 ]; then
    echo "FAIL: fsck --verify-data missed 1-bit data corruption (rc=$RC)" >&2
    exit 1
fi
echo "  [PASS] 1-bit data bitrot caught by fsck --verify-data (rc=$RC)"

echo "=== [9/12] 133-image adversarial corrupt_fuzzer against fsck (-n and -y) ==="
FUZZ_BASE="$WORK_DIR/fuzz_base.img"
FUZZ_OUT="$WORK_DIR/fuzz_out"
mkdir -p "$FUZZ_OUT"
truncate -s 32M "$FUZZ_BASE"
"$MKFS" -f -q -O data_csum -d "$SRC" "$FUZZ_BASE"
"$FUZZER" "$FUZZ_BASE" "$FUZZ_OUT" >/dev/null

TOTAL=0
for fimg in "$FUZZ_OUT"/*.img; do
    TOTAL=$((TOTAL + 1))
    set +e
    timeout 15s "$FSCK" -n -f --verify-data "$fimg" >/dev/null 2>&1
    RC_N=$?
    set -e
    if [ "$RC_N" -ge 124 ]; then
        echo "FAIL: fsck -n crashed or hung on $(basename "$fimg") (rc=$RC_N)" >&2
        exit 1
    fi
    cp "$fimg" "$WORK_DIR/repair_copy.img"
    set +e
    timeout 15s "$FSCK" -y -f "$WORK_DIR/repair_copy.img" >/dev/null 2>&1
    RC_Y=$?
    set -e
    if [ "$RC_Y" -ge 124 ]; then
        echo "FAIL: fsck -y crashed or hung on $(basename "$fimg") (rc=$RC_Y)" >&2
        exit 1
    fi
    rm -f "$WORK_DIR/repair_copy.img"
done

if [ "$TOTAL" -lt 100 ]; then
    echo "FAIL: expected >=100 fuzz images, got $TOTAL" >&2
    exit 1
fi
echo "  [PASS] $TOTAL/$TOTAL corrupt images survived fsck -n and fsck -y (0 crashes, 0 hangs)"

echo "=== [10/12] RFR replay of recycled PREFREE KFS_BLK_CSUM NID generation ==="
RFR_IMG="$WORK_DIR/rfr_nid_gen.img"
truncate -s 64M "$RFR_IMG"
"$MKFS" -f -q -H 6 -O data_csum -d "$SRC" "$RFR_IMG"
"$RFR_GEN_TEST" "$RFR_IMG" >/dev/null
set +e
"$FSCK" -y -f --verify-data "$RFR_IMG" >"$WORK_DIR/rfr_fsck_y.log" 2>&1
RC_RFR=$?
set -e
if [ "$RC_RFR" -ne 1 ]; then
    echo "FAIL: expected fsck -y rc=1 on RFR recycled-NID replay, got $RC_RFR" >&2
    cat "$WORK_DIR/rfr_fsck_y.log" >&2
    exit 1
fi
if grep -q "bad csum_nid_gen" "$WORK_DIR/rfr_fsck_y.log"; then
    echo "FAIL: fsck reported bad csum_nid_gen after RFR prefree-NID recycle" >&2
    cat "$WORK_DIR/rfr_fsck_y.log" >&2
    exit 1
fi
"$FSCK" -n -f --verify-data "$RFR_IMG" >/dev/null
echo "  [PASS] RFR prefree-NID gen bump replayed & verified cleanly"

echo "=== [11/12] RFR node-head next_blkaddr hop policy ==="
"$RFR_HOP_TEST"
echo "  [PASS] writer-legal sequential and FREE/PREFREE wrap hops accepted; illegal hops rejected"

echo "=== [12/12] Userspace hardening: dump walk guards, CP bitmap caps, NIT capacity ==="
HARDEN_IMG="$WORK_DIR/harden.img"
truncate -s 64M "$HARDEN_IMG"
"$MKFS" -f -q -H 6 -O data_csum -d "$SRC" "$HARDEN_IMG"
"$USERSPACE_HARDENING_TEST" "$HARDEN_IMG" "$DUMP" "$FSCK" "$TUNE" "$RESIZE" "$MKFS"
echo "=== ALL 12 KESTRELFS USERSPACE VERIFICATION SUITES PASSED ==="
