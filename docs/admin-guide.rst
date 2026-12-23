.. SPDX-License-Identifier: 0BSD

=============================
KestrelFS Administration Guide
=============================

This guide covers building, installing, formatting, mounting, inspecting,
repairing, tuning, resizing, scrubbing, defragmenting, and monitoring KestrelFS
volumes on Linux 6.12 LTS through Linux 7.3+. The kernel module requires a
64-bit kernel because 48-bit Node IDs are indexed as unsigned long / pgoff_t
values; userspace tools run on 32-bit and 64-bit hosts.


Installation, DKMS & In-Tree Kernel Build
=========================================

Build and install userspace utilities, libkestrel, shared ABI header, and
manual pages (kestrel(5) and *.kestrel(8))::

  make
  sudo make install PREFIX=/usr/local
  sudo make install-kernel

Staged packaging builds honor DESTDIR, PREFIX, SBINDIR, LIBDIR, INCLUDEDIR,
MANDIR, and INSTALL_MOD_PATH::

  make DESTDIR=/path/to/pkgroot PREFIX=/usr install

For automated kernel-upgrade rebuilds using DKMS (via root dkms.conf)::

  sudo cp -a . /usr/src/kestrel-1.0.0
  sudo dkms add -m kestrel -v 1.0.0
  sudo dkms build -m kestrel -v 1.0.0
  sudo dkms install -m kestrel -v 1.0.0

For in-tree Linux kernel builds, place the kernel/ sources under fs/kestrel/
alongside include/kfs_format.h, source fs/kestrel/Kconfig from fs/Kconfig,
and enable CONFIG_KESTREL_FS (selecting FS_IOMAP, XXHASH, and CRC32).


Formatting Volumes (mkfs.kestrel)
=================================

Create a conventional KestrelFS volume with default per-4 KiB data CRC32C
enabled and six open log heads::

  mkfs.kestrel -L data /dev/nvme0n1p1

Common mkfs.kestrel options:

- -L <label>: Set UTF-8 volume label (up to 63 bytes).
- -U <uuid>: Set explicit RFC 4122 volume UUID (otherwise generated randomly).
- -H 2|4|6: Configure active open log head count (default 6).
- -O data_csum / -O ^data_csum: Enable (default) or disable per-4 KiB data
  checksumming (KFS_FEAT_RO_CSUM_DATA).
- -K: Skip pre-format BLKDISCARD.
- -d <dir>: Populate the volume offline from an existing directory tree
  (regular files, inline/extent data with KFS_BLK_CSUM, directories, hard
  links, symlinks, and extended attributes).
- --max-size <bytes>: Reserve extra SIT/NIT metadata slack for future offline
  expansion with resize.kestrel.
- --zoned / --meta-dev <dev>: Format a Hybrid Zoned volume (Topology A using
  conventional zones on one zoned device, or Topology B placing Regions 0-4
  on a companion conventional device bound by companion_meta_uuid).


Mounting & Runtime Options
==========================

Load the kernel module and mount a formatted device::

  modprobe kestrel
  mount -t kestrel /dev/nvme0n1p1 /mnt/kfs

Supported mount options (parsed via Linux fs_context; configurable at
mount and remount time):

.. list-table:: KestrelFS Mount Options
   :header-rows: 1
   :widths: 30 70

   * - Option
     - Behavior
   * - errors=remount-ro
     - Transition filesystem read-only on metadata or data corruption (default).
   * - errors=continue
     - Log error, mark KFS_CP_FSCK_NEEDED_FLAG, and continue running.
   * - errors=panic
     - Trigger kernel panic immediately on corruption.
   * - data_csum / nodata_csum
     - Enable or disable KFS_INODE_DATA_CSUM inheritance on newly created files.
   * - discard / nodiscard
     - Enable (default) or disable async discard of promoted FREE segments.
   * - bg_gc / nobg_gc
     - Enable (default) or disable background cost-benefit garbage collection.
   * - active_heads=2|4|6
     - Set active open log heads (clamped to zoned device max_open_zones).
   * - meta_dev=<path>
     - Companion conventional block device for Hybrid Zoned Topology B.


Offline Checking & Repair (fsck.kestrel)
========================================

fsck.kestrel executes a deterministic 5-pass audit:

- Pass 0: Validate and heal SB0/SB1/SB2 mirrors, pick the latest valid CP
  pack, replay complete committed tx_id RFR chains (discarding torn/partial
  transactions), and verify shadow SIT/NIT blocks.
- Pass 1: Audit all live NIT entries, generation tags, and inode headers.
- Pass 2: Walk inline and 3-level extent B+trees, KFS_BLK_CSUM nodes, and
  external KFS_BLK_XATTR blocks using a 2-bit-per-block claim bitmap to detect
  overlapping or cross-linked blocks; optionally verify every data block's
  CRC32C (--verify-data).
- Pass 3: Validate the SipHash MLHT and inline directory graph from root_ino,
  detect directory cycles, verify UTF-8 names and file types, recompute exact
  nlink counts, and attach orphaned live inodes to /lost+found.
- Pass 4: Reconstruct exact SIT validity bitmaps and Region 4 sealed SSA; in
  repair mode rewrite clean shadow SIT/NIT, sealed SSA, and commit a fresh
  clean Checkpoint clearing KFS_CP_FSCK_NEEDED_FLAG.

Usage examples::

  fsck.kestrel -n -f /dev/nvme0n1p1
  fsck.kestrel -n -f --verify-data /dev/nvme0n1p1
  fsck.kestrel -y /dev/nvme0n1p1

Exit code bitmask follows standard UNIX fsck conventions: 0 (clean),
1 (errors corrected), 4 (errors left uncorrected), 8 (operational error).


Inspection, Tuning & Offline Resize
===================================

Forensic inspection (dump.kestrel)::

  dump.kestrel /dev/nvme0n1p1
  dump.kestrel --verify-data /dev/nvme0n1p1
  dump.kestrel --cat /path/inside/image /dev/nvme0n1p1

Parameter tuning (tune.kestrel, offline)::

  tune.kestrel -l /dev/nvme0n1p1
  tune.kestrel -L archive -e remount-ro /dev/nvme0n1p1

Offline expansion (resize.kestrel, unmounted conventional volumes)::

  resize.kestrel /dev/nvme0n1p1

resize.kestrel expands Main Area segments up to the target device capacity
within the existing SIT slack, initializes new FREE SIT entries, relocates
the backup superblock SB2 to the new final 4 KiB block, and updates SB0/SB1.


Online Scrub & Extent Defragmentation
=====================================

Online integrity scrub (scrub.kestrel) drives KFS_IOC_SCRUB_START and
KFS_IOC_GET_STATS on a mounted volume::

  scrub.kestrel --data --batch-segs 64 --stats /mnt/kfs
  scrub.kestrel --meta-only /mnt/kfs
  scrub.kestrel --stats-only /mnt/kfs

Exit codes: 0 (zero errors), 1 (corruption detected, prints first corrupt
physical block address), 2 (usage or ioctl failure).

Online extent defragmentation (defrag.kestrel) uses FS_IOC_FIEMAP to locate
fragmented regular files, coalesces adjacent written extents into 1 MiB CoW
rewrites followed by fsync() (preserving sparse holes, hard links, xattrs,
and timestamps), and optionally triggers KFS_IOC_GC_RUN and KFS_IOC_CHECKPOINT::

  defrag.kestrel -r -v -m 4 /mnt/kfs/data
  defrag.kestrel -r -g 16 -c /mnt/kfs
  defrag.kestrel -r -n /mnt/kfs


Sysfs Flash Telemetry (/sys/fs/kestrel/)
========================================

Each mounted KestrelFS volume exposes live accounting under
/sys/fs/kestrel/<bdev>/::

  cp_ver                Current committed checkpoint generation
  free_segments         Segments in KFS_SEG_FREE state
  prefree_segments      Segments awaiting CP N+1 promotion
  valid_blocks          Total live 4 KiB blocks in Main Area
  device_bytes_written  Total host bytes submitted to underlying block devices
  vfs_bytes_written     Total user bytes written via VFS write paths
  fs_waf_x100           Filesystem write amplification factor * 100

FS-WAF measures host-level filesystem amplification
(device_bytes_written / vfs_bytes_written). Hardware device-level WAF inside
an SSD FTL is device-specific and should be measured separately via NVMe
Endurance Group or vendor SMART telemetry where available.
