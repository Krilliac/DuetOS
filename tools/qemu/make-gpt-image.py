#!/usr/bin/env python3
#
# Build a 16 MiB GPT-formatted raw disk image for the NVMe scratch
# drive that `tools/qemu/run.sh` attaches to QEMU. Layout:
#
#   LBA 0        : Protective MBR (one 0xEE partition spanning the disk)
#   LBA 1        : Primary GPT header
#   LBA 2..33    : Partition entry array (128 x 128 = 16 KiB)
#   LBA 2048..end: Data partition (Linux-filesystem type GUID).
#                  First 8 bytes = "DUETOS" marker so the kernel's
#                  post-GPT probe has a well-known string to assert.
#   last-33..    : (not written) backup GPT header + entries.
#
# DUETOS_IMAGE_CRASHDUMP=1 shortens the data partition by 4 MiB and adds the
# crash-dump partition there that an installed disk has. Without one the
# kernel writes no crash dump to a disk.
#
# CRCs are IEEE 802.3 (the Python `zlib.crc32` default), which matches
# what the kernel's `fs/gpt::Crc32` computes.
#
# Invocation:
#   tools/qemu/make-gpt-image.py <output-path>

import os
import struct
import sys
import uuid
import zlib

SECTOR = 512
# Image size in MiB. 16 is the default and the only value the FAT32
# self-test fixtures need. Override with DUETOS_IMAGE_MB when staging a
# real application's files -- a modern engine DLL alone is larger than
# the whole default image (UnityPlayer.dll is ~26 MiB), and staging
# silently overflows the data region otherwise.
#
# For IMAGE_MB <= 32, FAT_FATSZ stays pinned at 64 sectors (8192 FAT
# entries at 4 KiB per cluster) so default 16 MiB and <= 32 MiB images
# remain byte-identical to the existing FAT32 self-test fixtures. For
# IMAGE_MB > 32, FAT_FATSZ scales dynamically from the partition sector
# count so every 4 KiB cluster in the data region has a valid 32-bit
# FAT entry (supporting 512 MiB+ images cleanly).
IMAGE_MB = int(os.environ.get("DUETOS_IMAGE_MB", "16"))
TOTAL_SECTORS = (IMAGE_MB * 1024 * 1024) // SECTOR
FIRST_LBA = 2048       # 1 MiB alignment, the conventional start
LAST_USABLE_LBA = TOTAL_SECTORS - 34  # leave room for backup GPT (33 sectors)
# kCrashDumpSectors (kernel/fs/installer.h) and kDuetCrashDumpTypeGuid
# (kernel/fs/gpt.h).
CRASHDUMP_SECTORS = 8192 if os.environ.get("DUETOS_IMAGE_CRASHDUMP") == "1" else 0
CRASHDUMP_TYPE = uuid.UUID("44554554-4F53-4352-4153-485F44554D50")
CRASHDUMP_GUID = uuid.UUID("12345678-1234-5678-9ABC-DEF012345679")
LAST_LBA = LAST_USABLE_LBA - CRASHDUMP_SECTORS

# Stable GUIDs so diffs stay deterministic across rebuilds.
DISK_GUID = uuid.UUID("AABBCCDD-EEFF-1122-3344-556677889900")
PART_GUID = uuid.UUID("12345678-1234-5678-9ABC-DEF012345678")
# Linux filesystem data type GUID (not ESP — we want a plain data part).
PART_TYPE = uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4")

MARKER = b"DUETOS"

# ----- FAT32 layout written into the data partition -----------------------
# All values are sectors-within-the-partition. Partition starts at
# absolute LBA FIRST_LBA, so partition-LBA 0 == absolute LBA FIRST_LBA.
#
# Microsoft FAT32 spec minimum useful layout (15 MiB partition):
#   reserved sectors       : 32
#   FAT count              : 2
#   FAT size (each)        : 64 sectors = 8192 entries
#   sectors per cluster    : 8 (= 4 KiB clusters)
#   root dir cluster       : 2
#
# Data region (cluster N) absolute sector =
#     FIRST_LBA + reserved + num_fats*fat_size + (N-2)*sectors_per_cluster
#
# Seeds the root directory with one file, HELLO.TXT, containing a short
# ASCII string. The kernel's FAT32 self-test reads LBA 0 of the partition,
# parses the BPB, walks the root, and logs each entry — the test succeeds
# iff "HELLO   TXT" appears in that listing.

FAT_RESERVED = 32
FAT_NUM_FATS = 2
FAT_FATSZ_MIN = 64  # legacy sectors per FAT for IMAGE_MB <= 32
FAT_SPC = 8     # sectors per cluster (4 KiB)


def compute_fat_size(part_sectors: int) -> int:
    """Compute FAT32 fat_size_32 (sectors per FAT) for `part_sectors`.

    Keeps FAT_FATSZ = 64 for <= 32 MiB images so default 16 MiB and
    <= 32 MiB images stay byte-identical to existing fixtures. For larger
    partitions, sizes each FAT so every 4 KiB data cluster (clusters 2..N+1)
    has a valid 32-bit FAT entry.
    """
    entries_per_sector = SECTOR // 4
    denom = FAT_SPC * entries_per_sector + FAT_NUM_FATS
    numer = max(0, part_sectors - FAT_RESERVED) + 2 * FAT_SPC
    needed = (numer + denom - 1) // denom
    return max(FAT_FATSZ_MIN, needed)


FAT_FATSZ = (
    FAT_FATSZ_MIN
    if IMAGE_MB <= 32
    else compute_fat_size(LAST_LBA - FIRST_LBA + 1)
)
FAT_ROOT_CLUSTER = 2
FAT_FILE_CLUSTER = 3
FAT_FILE_NAME = b"HELLO   TXT"  # 8.3, space-padded, no dot
FAT_FILE_BODY = b"hello from fat32\n"

# Subdirectory seed so the kernel's multi-level path walk has
# something to resolve. Layout:
#   /SUB/          (directory, cluster 4)
#   /SUB/INNER.TXT (file, cluster 5)
FAT_SUBDIR_CLUSTER = 4
FAT_SUBDIR_NAME = b"SUB        "
FAT_INNER_CLUSTER = 5
FAT_INNER_NAME = b"INNER   TXT"
FAT_INNER_BODY = b"inner file\n"

# Long-name seed so the kernel's LFN accumulator has a real entry
# to decode. SFN fallback is LONGFI~1.TXT; long name is
# LongFile.txt (12 chars, one LFN fragment).
FAT_LONG_CLUSTER = 6
FAT_LONG_SFN = b"LONGFI~1TXT"
FAT_LONG_LONGNAME = "LongFile.txt"
FAT_LONG_BODY = b"long filename file\n"

# Multi-cluster file so the kernel's streamed-read exercises the
# cluster-chain follow path. 6000 bytes spans clusters 7+8 at
# 4 KiB per cluster. Content is deterministic printable-ASCII:
# byte i = 0x20 + (i % 95). Self-test samples byte 0, byte 4095
# (end of first cluster) and byte 5999 (final byte).
FAT_BIG_CLUSTER = 7
FAT_BIG_SFN = b"BIG     TXT"
FAT_BIG_SIZE = 6000
FAT_BIG_BODY = bytes((0x20 + (i % 95)) for i in range(FAT_BIG_SIZE))

# Linux-ABI ELF binary. Exercises the "real binary off disk"
# path: kernel reads this file from FAT32, passes the bytes to
# SpawnElfLinux, which parses the ELF and creates a ring-3
# Linux-ABI task. Same payload as subsystems/linux/ring3_smoke.cpp
# — mmap 4 KiB, write "MOK\n" into it, write a static message,
# exit_group(0x42). Kept in the image at cluster 9 (first free
# cluster after the other seeded files).
FAT_ELF_CLUSTER = 9
FAT_ELF_SFN = b"LINUX   ELF"

# Inline machine code — byte-identical to kPayload in
# kernel/subsystems/linux/ring3_smoke.cpp. Any edit there must
# be mirrored here (the kernel and the on-disk binary are
# independent copies of the same bytes).
LINUX_ELF_PAYLOAD = bytes([
    # mmap(NULL, 4096, 3, 0x22, -1, 0)
    0xB8, 0x09, 0x00, 0x00, 0x00,            # mov eax, 9
    0x31, 0xFF,                              # xor edi, edi
    0xBE, 0x00, 0x10, 0x00, 0x00,            # mov esi, 0x1000
    0xBA, 0x03, 0x00, 0x00, 0x00,            # mov edx, 3
    0x41, 0xBA, 0x22, 0x00, 0x00, 0x00,      # mov r10d, 0x22
    0x41, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF,      # mov r8d, -1
    0x45, 0x31, 0xC9,                        # xor r9d, r9d
    0x0F, 0x05,                              # syscall
    0x49, 0x89, 0xC4,                        # mov r12, rax
    0x41, 0xC6, 0x04, 0x24, 0x4D,            # mov [r12],   'M'
    0x41, 0xC6, 0x44, 0x24, 0x01, 0x4F,      # mov [r12+1], 'O'
    0x41, 0xC6, 0x44, 0x24, 0x02, 0x4B,      # mov [r12+2], 'K'
    0x41, 0xC6, 0x44, 0x24, 0x03, 0x0A,      # mov [r12+3], '\n'
    # write(1, r12, 4)
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xBF, 0x01, 0x00, 0x00, 0x00,
    0x4C, 0x89, 0xE6,
    0xBA, 0x04, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    # write(1, msg, 13)
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0xBF, 0x01, 0x00, 0x00, 0x00,
    0x48, 0x8D, 0x35, 0x15, 0x00, 0x00, 0x00,  # lea rsi, [rip+0x15]
    0xBA, 0x0D, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    # exit_group(0x42)
    0xB8, 0xE7, 0x00, 0x00, 0x00,
    0xBF, 0x42, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    0x0F, 0x0B,                              # ud2
]) + b"hello fat32!\n"                       # msg (13 bytes, distinct from in-memory smoke)


def build_linux_elf():
    """Wrap LINUX_ELF_PAYLOAD in a minimal ELF64 image.

    Mirrors kernel/subsystems/linux/ring3_smoke.cpp::BuildLinuxElf:
      ehdr (64 B) + one PT_LOAD phdr (56 B) + payload.
    p_vaddr = 0x400078, p_offset = 120 — both mod 0x1000 == 120,
    so the kernel ElfLoader's alignment check passes without
    padding the file to a real 4 KiB boundary.
    """
    ehdr_size = 64
    phdr_size = 56
    p_offset = ehdr_size + phdr_size     # 120
    p_vaddr = 0x0000000000400078
    payload = LINUX_ELF_PAYLOAD
    buf = bytearray(ehdr_size + phdr_size + len(payload))

    # ehdr
    buf[0:4] = b"\x7FELF"
    buf[4] = 2                           # ELFCLASS64
    buf[5] = 1                           # ELFDATA2LSB
    buf[6] = 1                           # EV_CURRENT
    buf[7] = 0                           # ELFOSABI_SYSV
    struct.pack_into("<H", buf, 16, 2)   # e_type = ET_EXEC
    struct.pack_into("<H", buf, 18, 0x3E)# e_machine = EM_X86_64
    struct.pack_into("<I", buf, 20, 1)   # e_version
    struct.pack_into("<Q", buf, 24, p_vaddr)       # e_entry
    struct.pack_into("<Q", buf, 32, ehdr_size)     # e_phoff
    struct.pack_into("<Q", buf, 40, 0)             # e_shoff
    struct.pack_into("<I", buf, 48, 0)             # e_flags
    struct.pack_into("<H", buf, 52, ehdr_size)     # e_ehsize
    struct.pack_into("<H", buf, 54, phdr_size)     # e_phentsize
    struct.pack_into("<H", buf, 56, 1)             # e_phnum

    # phdr at offset ehdr_size
    base = ehdr_size
    struct.pack_into("<I", buf, base + 0,  1)      # p_type = PT_LOAD
    struct.pack_into("<I", buf, base + 4,  0x05)   # p_flags = PF_R | PF_X
    struct.pack_into("<Q", buf, base + 8,  p_offset)
    struct.pack_into("<Q", buf, base + 16, p_vaddr)
    struct.pack_into("<Q", buf, base + 24, p_vaddr)
    struct.pack_into("<Q", buf, base + 32, len(payload))  # p_filesz
    struct.pack_into("<Q", buf, base + 40, len(payload))  # p_memsz
    struct.pack_into("<Q", buf, base + 48, 0x1000)        # p_align

    # payload
    buf[p_offset:p_offset + len(payload)] = payload
    return bytes(buf)


FAT_ELF_BODY = build_linux_elf()
FAT_ELF_SIZE = len(FAT_ELF_BODY)


def sfn_checksum(sfn11: bytes) -> int:
    """FAT LFN 11-byte-SFN checksum (spec 7.2, Appendix A)."""
    chk = 0
    for b in sfn11:
        chk = ((chk & 1) << 7) | (chk >> 1)
        chk = (chk + b) & 0xFF
    return chk


def lfn_entry(ordinal: int, name_chunk: str, is_last: bool, chksum: int) -> bytes:
    """One 32-byte LFN entry. name_chunk is up to 13 chars; shorter
    chunks get a 0x0000 terminator + 0xFFFF padding per spec."""
    e = bytearray(32)
    e[0] = (ordinal | 0x40) if is_last else ordinal
    e[11] = 0x0F                        # LFN attr
    e[12] = 0                           # type
    e[13] = chksum
    e[26] = 0                           # cluster must be 0 in LFN
    e[27] = 0
    # Fill 13 UTF-16 code units at offsets (1..10), (14..25), (28..31).
    if isinstance(name_chunk, str):
        raw_u16 = name_chunk.encode("utf-16-le")
        units = [struct.unpack_from("<H", raw_u16, k)[0] for k in range(0, len(raw_u16), 2)]
    else:
        units = list(name_chunk)
    offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
    padded = False
    for i, off in enumerate(offsets):
        if i < len(units):
            wc = units[i]
            e[off] = wc & 0xFF
            e[off + 1] = (wc >> 8) & 0xFF
        elif not padded and i == len(units):
            e[off] = 0x00
            e[off + 1] = 0x00
            padded = True
        else:
            e[off] = 0xFF
            e[off + 1] = 0xFF
    return bytes(e)


# ----- Arbitrary host-file / directory staging -----------------------------
# First cluster + root-dir slot available AFTER the fixed seeds.
# Seeds occupy clusters 2..9 and root offsets 0,32,64,96,128,160.
FAT_FIRST_FREE_CLUSTER = 10
FAT_FIRST_FREE_ROOT_OFFSET = 192  # 6 * 32
# A single 4 KiB directory cluster holds 128 32-byte slots. Both the root
# directory (starting at cluster 2, 6 seed slots used) and any subdirectory
# grow dynamically by allocating and chaining additional 4 KiB clusters in
# both FAT copies whenever staged entries (including VFAT LFN entries)
# exceed the current cluster.
FAT_ROOT_DIR_SLOTS = (FAT_SPC * SECTOR) // 32
STAGE_DATE = (46 << 9) | (6 << 5) | 8   # 2026-06-08
STAGE_TIME = (12 << 11) | 0 | 0          # 12:00:00

_SFN_EXTRA_CHARS = set("$%'-_@~`!(){}^#&")


def _is_sfn_char(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("0" <= ch <= "9") or (ch in _SFN_EXTRA_CHARS)


def needs_lfn(name: str) -> bool:
    """Return True if `name` cannot be represented losslessly by an 8.3 SFN."""
    name = name.strip()
    if not name or name != name.upper() or " " in name:
        return True
    if name.count(".") > 1:
        return True
    if "." in name:
        base, _, ext = name.partition(".")
        if not ext or len(ext) > 3:
            return True
    else:
        base, ext = name, ""
    if not (1 <= len(base) <= 8):
        return True
    return any((not _is_sfn_char(c)) for c in base + ext)


def make_unique_sfn11(name: str, used: set[bytes]) -> bytes:
    """Produce a unique 11-byte uppercase FAT SFN, synthesizing BASE~N.EXT when needed."""
    clean = name.strip()
    if not needs_lfn(clean):
        cand = encode_sfn(clean)
        if cand not in used:
            used.add(cand)
            return cand

    upper = clean.upper()
    if "." in upper:
        raw_base, _, raw_ext = upper.rpartition(".")
    else:
        raw_base, raw_ext = upper, ""
    stem = "".join(c for c in raw_base if _is_sfn_char(c)) or "FILE"
    ext = "".join(c for c in raw_ext if _is_sfn_char(c))[:3].ljust(3)
    for n in range(1, 100000):
        suffix = f"~{n}"
        base = (stem[: max(1, 8 - len(suffix))] + suffix)[:8].ljust(8)
        cand = (base + ext).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand
    raise ValueError(f"exhausted 8.3 aliases for {name!r}")


def encode_sfn(name: str) -> bytes:
    """Convert a DOS 8.3 name like "HELLO.EXE" to the 11-byte
    space-padded FAT directory form (b"HELLO   EXE"). The base is
    left-justified in 8 bytes, the extension (if any) in 3.
    Names are upper-cased; base truncates to 8, ext to 3."""
    name = name.strip().upper()
    if "." in name:
        base, _, ext = name.partition(".")
    else:
        base, ext = name, ""
    base = base[:8].ljust(8)
    ext = ext[:3].ljust(3)
    encoded = (base + ext).encode("ascii")
    if len(encoded) != 11:
        raise ValueError(f"bad SFN encoding for {name!r}: {encoded!r}")
    return encoded


def normalize_guest_path(raw: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    """Split a guest FAT32 path into clean path components.

    Normalizes '\\' to '/', strips leading slashes, rejects '..' traversal
    and NUL bytes. For file paths (`allow_empty=False`), rejects empty paths,
    trailing slashes, and '.' leaf names. For directory prefixes
    (`allow_empty=True`), '', '.', '/', and './' resolve to () (volume root).
    """
    norm = raw.replace("\\", "/")
    if not allow_empty and norm.endswith("/"):
        raise ValueError(f"guest file path must not end with '/': {raw!r}")
    norm = norm.lstrip("/")
    if allow_empty:
        norm = norm.rstrip("/")
    if norm in ("", "."):
        if allow_empty:
            return ()
        raise ValueError(f"guest file path is empty: {raw!r}")

    raw_parts = norm.split("/")
    if not allow_empty and raw_parts[-1] in ("", ".", ".."):
        raise ValueError(f"invalid guest filename component in {raw!r}")

    parts: list[str] = []
    for part in raw_parts:
        if "\x00" in part:
            raise ValueError(f"guest path contains NUL byte: {raw!r}")
        if part == "..":
            raise ValueError(f"guest path must not contain '..': {raw!r}")
        if part in ("", "."):
            continue
        parts.append(part)

    if not parts:
        if allow_empty:
            return ()
        raise ValueError(f"guest file path is empty: {raw!r}")
    return tuple(parts)


def parse_stage_spec(spec: str):
    """Parse DUETOS_STAGE_FILES = ';'-separated 'guest_path=/host/path' entries.

    `guest_path` may be a root filename (e.g. 'HELLO.EXE') or a relative
    subpath with '/' (e.g. 'MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll').
    Returns a list of (guest_path, host_path) tuples in order. Blank segments
    (trailing ';' etc.) are skipped."""
    staged = []
    for segment in spec.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        if "=" not in segment:
            raise ValueError(
                f"DUETOS_STAGE_FILES entry missing '=': {segment!r}"
            )
        sfn, _, path = segment.partition("=")
        sfn = sfn.strip()
        path = path.strip()
        if not sfn or not path:
            raise ValueError(
                f"DUETOS_STAGE_FILES entry has empty SFN or path: {segment!r}"
            )
        staged.append((sfn, path))
    return staged


def parse_stage_dirs_spec(spec: str) -> list[tuple[tuple[str, ...], str]]:
    """Parse DUETOS_STAGE_DIRS = ';'-separated 'guest_prefix=/host/dir' entries.

    An empty `guest_prefix`, '.', './', or '/' stages the host directory's
    contents directly into the volume root. Returns a list of
    (prefix_components, host_dir) tuples in order. Blank segments are skipped."""
    staged_dirs: list[tuple[tuple[str, ...], str]] = []
    for segment in spec.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        if "=" not in segment:
            raise ValueError(
                f"DUETOS_STAGE_DIRS entry missing '=': {segment!r}"
            )
        prefix, _, host_dir = segment.partition("=")
        prefix = prefix.strip()
        host_dir = host_dir.strip()
        if not host_dir:
            raise ValueError(
                f"DUETOS_STAGE_DIRS entry has empty host directory: {segment!r}"
            )
        prefix_parts = normalize_guest_path(prefix, allow_empty=True)
        staged_dirs.append((prefix_parts, host_dir))
    return staged_dirs


class _DirState:
    """Mutable allocation state for one FAT32 directory during staging."""

    __slots__ = (
        "first_cluster",
        "clusters",
        "slot_index",
        "used_sfn11",
        "used_visible_names",
        "subdirs",
        "display_path",
    )

    def __init__(
        self,
        first_cluster: int,
        slot_index: int,
        used_sfn11: set[bytes],
        used_visible_names: set[str],
        display_path: str,
    ) -> None:
        self.first_cluster = first_cluster
        self.clusters = [first_cluster]
        self.slot_index = slot_index
        self.used_sfn11 = used_sfn11
        self.used_visible_names = used_visible_names
        self.subdirs: dict[str, _DirState] = {}
        self.display_path = display_path


class Fat32Stager:
    """Inject host files and directory trees into a seeded FAT32 partition.

    Supports dynamic FAT sizing, multi-cluster directory growth for both root
    and subdirectories, automatic intermediate directory creation with '.' and
    '..' entries + deterministic timestamps, and VFAT LFN generation."""

    def __init__(self, buf: bytearray, part_sector_count: int) -> None:
        self.buf = buf
        self.part_sector_count = part_sector_count
        bpb_fatsz = struct.unpack_from("<I", buf, 36)[0]
        self.fat_fatsz = bpb_fatsz if bpb_fatsz > 0 else compute_fat_size(part_sector_count)
        self.data_start_sector = FAT_RESERVED + FAT_NUM_FATS * self.fat_fatsz
        self.cluster_size = FAT_SPC * SECTOR
        self.slots_per_cluster = self.cluster_size // 32
        self.fat_entry_count = (self.fat_fatsz * SECTOR) // 4
        self.total_clusters = (part_sector_count - self.data_start_sector) // FAT_SPC
        self.fat1_off = FAT_RESERVED * SECTOR
        self.fat2_off = self.fat1_off + self.fat_fatsz * SECTOR
        self.next_cluster = FAT_FIRST_FREE_CLUSTER

        self.root = _DirState(
            first_cluster=FAT_ROOT_CLUSTER,
            slot_index=FAT_FIRST_FREE_ROOT_OFFSET // 32,
            used_sfn11={
                FAT_FILE_NAME,
                FAT_SUBDIR_NAME,
                FAT_LONG_SFN,
                FAT_BIG_SFN,
                FAT_ELF_SFN,
            },
            used_visible_names={
                "hello.txt",
                "sub",
                FAT_LONG_LONGNAME.casefold(),
                "longfi~1.txt",
                "big.txt",
                "linux.elf",
            },
            display_path="/",
        )
        # Register the seeded /SUB directory so staging into SUB/... extends it
        # cleanly without colliding with or overwriting INNER.TXT.
        self.root.subdirs["sub"] = _DirState(
            first_cluster=FAT_SUBDIR_CLUSTER,
            slot_index=3,  # ".", "..", "INNER.TXT"
            used_sfn11={FAT_INNER_NAME},
            used_visible_names={"inner.txt"},
            display_path="/SUB",
        )

    def _set_fat(self, cluster: int, value: int) -> None:
        masked = value & 0x0FFFFFFF
        struct.pack_into("<I", self.buf, self.fat1_off + cluster * 4, masked)
        struct.pack_into("<I", self.buf, self.fat2_off + cluster * 4, masked)

    def _cluster_offset(self, cluster: int) -> int:
        return (self.data_start_sector + (cluster - 2) * FAT_SPC) * SECTOR

    def _extra_dir_clusters(self, dir_state: _DirState, slots_needed: int) -> int:
        total_slots = dir_state.slot_index + slots_needed
        clusters_needed = (total_slots + self.slots_per_cluster - 1) // self.slots_per_cluster
        return max(0, clusters_needed - len(dir_state.clusters))

    def _check_cluster_budget(self, clusters_needed: int, label: str, detail: str = "") -> None:
        if clusters_needed <= 0:
            return
        last_cluster = self.next_cluster + clusters_needed - 1
        if last_cluster >= self.fat_entry_count:
            raise SystemExit(
                f"error: staged entry {label} needs clusters up to {last_cluster}, "
                f"exceeds FAT entry count {self.fat_entry_count}"
            )
        if (last_cluster - 2) >= self.total_clusters:
            suffix = f" ({detail})" if detail else ""
            raise SystemExit(
                f"error: staged entry {label}{suffix} overflows the "
                f"{self.total_clusters}-cluster partition (raise DUETOS_IMAGE_MB)"
            )

    def _alloc_chain(self, count: int) -> int:
        first = self.next_cluster
        last = first + count - 1
        for c in range(first, last):
            self._set_fat(c, c + 1)
        self._set_fat(last, 0x0FFFFFFF)  # EOC
        self.next_cluster = last + 1
        return first

    def _append_dir_record(self, dir_state: _DirState, record32: bytes) -> None:
        chain_idx = dir_state.slot_index // self.slots_per_cluster
        slot_in_cluster = dir_state.slot_index % self.slots_per_cluster
        if chain_idx >= len(dir_state.clusters):
            new_cluster = self._alloc_chain(1)
            prev_cluster = dir_state.clusters[-1]
            self._set_fat(prev_cluster, new_cluster)
            dir_state.clusters.append(new_cluster)
        cluster = dir_state.clusters[chain_idx]
        off = self._cluster_offset(cluster) + slot_in_cluster * 32
        self.buf[off:off + 32] = record32
        dir_state.slot_index += 1

    def _prepare_name_entries(self, dir_state: _DirState, clean_name: str):
        u16_bytes = clean_name.encode("utf-16-le")
        if len(u16_bytes) // 2 > 255:
            raise SystemExit(
                f"error: staged name exceeds FAT32 255-char LFN limit: {clean_name!r}"
            )
        emit_lfn = needs_lfn(clean_name)
        sfn11 = make_unique_sfn11(clean_name, dir_state.used_sfn11)
        if not emit_lfn and sfn11 != encode_sfn(clean_name):
            emit_lfn = True
        if emit_lfn:
            u16_units = [
                struct.unpack_from("<H", u16_bytes, k)[0]
                for k in range(0, len(u16_bytes), 2)
            ]
            lfn_chunks = [u16_units[i:i + 13] for i in range(0, len(u16_units), 13)]
        else:
            lfn_chunks = []
        return sfn11, lfn_chunks

    def _write_dir_entry(
        self,
        dir_state: _DirState,
        sfn11: bytes,
        lfn_chunks: list,
        attr: int,
        first_cluster: int,
        size: int,
    ) -> None:
        if lfn_chunks:
            chk = sfn_checksum(sfn11)
            for idx in range(len(lfn_chunks) - 1, -1, -1):
                rec = lfn_entry(idx + 1, lfn_chunks[idx], idx == len(lfn_chunks) - 1, chk)
                self._append_dir_record(dir_state, rec)

        entry = bytearray(32)
        entry[0:11] = sfn11
        entry[11] = attr
        struct.pack_into("<H", entry, 14, STAGE_TIME)  # creation time
        struct.pack_into("<H", entry, 16, STAGE_DATE)  # creation date
        struct.pack_into("<H", entry, 18, STAGE_DATE)  # last access date
        struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", entry, 22, STAGE_TIME)  # write time
        struct.pack_into("<H", entry, 24, STAGE_DATE)  # write date
        struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
        struct.pack_into("<I", entry, 28, size)
        self._append_dir_record(dir_state, bytes(entry))

    def ensure_subdir(self, parent: _DirState, name: str) -> _DirState:
        vis_key = name.casefold()
        if vis_key in parent.subdirs:
            return parent.subdirs[vis_key]
        if vis_key in parent.used_visible_names:
            raise SystemExit(
                f"error: duplicate staged filename (case-insensitive): "
                f"{name} in {parent.display_path} conflicts with existing file"
            )

        sfn11, lfn_chunks = self._prepare_name_entries(parent, name)
        slots_needed = len(lfn_chunks) + 1
        extra_parent = self._extra_dir_clusters(parent, slots_needed)
        child_display = f"{parent.display_path.rstrip('/')}/{name}"
        self._check_cluster_budget(1 + extra_parent, child_display, "directory")

        new_cluster = self._alloc_chain(1)
        dir_off = self._cluster_offset(new_cluster)

        dot = bytearray(32)
        dot[0:11] = b".          "
        dot[11] = 0x10
        struct.pack_into("<H", dot, 14, STAGE_TIME)
        struct.pack_into("<H", dot, 16, STAGE_DATE)
        struct.pack_into("<H", dot, 18, STAGE_DATE)
        struct.pack_into("<H", dot, 20, (new_cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", dot, 22, STAGE_TIME)
        struct.pack_into("<H", dot, 24, STAGE_DATE)
        struct.pack_into("<H", dot, 26, new_cluster & 0xFFFF)
        struct.pack_into("<I", dot, 28, 0)
        self.buf[dir_off:dir_off + 32] = dot

        # Per FAT32 spec, ".." points to 0 when parent is the root directory.
        parent_dotdot = 0 if parent.first_cluster == FAT_ROOT_CLUSTER else parent.first_cluster
        dotdot = bytearray(32)
        dotdot[0:11] = b"..         "
        dotdot[11] = 0x10
        struct.pack_into("<H", dotdot, 14, STAGE_TIME)
        struct.pack_into("<H", dotdot, 16, STAGE_DATE)
        struct.pack_into("<H", dotdot, 18, STAGE_DATE)
        struct.pack_into("<H", dotdot, 20, (parent_dotdot >> 16) & 0xFFFF)
        struct.pack_into("<H", dotdot, 22, STAGE_TIME)
        struct.pack_into("<H", dotdot, 24, STAGE_DATE)
        struct.pack_into("<H", dotdot, 26, parent_dotdot & 0xFFFF)
        struct.pack_into("<I", dotdot, 28, 0)
        self.buf[dir_off + 32:dir_off + 64] = dotdot

        self._write_dir_entry(parent, sfn11, lfn_chunks, 0x10, new_cluster, 0)

        child = _DirState(
            first_cluster=new_cluster,
            slot_index=2,  # "." and ".."
            used_sfn11=set(),
            used_visible_names=set(),
            display_path=child_display,
        )
        parent.used_visible_names.add(vis_key)
        parent.subdirs[vis_key] = child
        return child

    def ensure_path_dirs(self, dir_parts: tuple[str, ...]) -> _DirState:
        cur = self.root
        for part in dir_parts:
            cur = self.ensure_subdir(cur, part)
        return cur

    def stage_file_into(self, dir_state: _DirState, filename: str, host_path: str) -> None:
        vis_key = filename.casefold()
        if vis_key in dir_state.used_visible_names:
            raise SystemExit(
                f"error: duplicate staged filename (case-insensitive): "
                f"{filename} in {dir_state.display_path}"
            )
        sfn11, lfn_chunks = self._prepare_name_entries(dir_state, filename)
        slots_needed = len(lfn_chunks) + 1

        with open(host_path, "rb") as f:
            body = f.read()
        size = len(body)
        if size > 0xFFFFFFFF:
            raise SystemExit(
                f"error: staged file {filename} exceeds FAT32 4 GiB-1 file size limit"
            )

        # Clusters needed (a 0-byte file still gets one cluster so the
        # entry has a valid first-cluster; matches how the seeds work).
        file_clusters = max(1, (size + self.cluster_size - 1) // self.cluster_size)
        extra_dir = self._extra_dir_clusters(dir_state, slots_needed)
        label = f"{dir_state.display_path.rstrip('/')}/{filename}"
        self._check_cluster_budget(
            file_clusters + extra_dir,
            label,
            f"{size} bytes, {file_clusters} clusters",
        )

        first_cluster = self._alloc_chain(file_clusters)
        run_off = self._cluster_offset(first_cluster)
        self.buf[run_off:run_off + size] = body

        self._write_dir_entry(dir_state, sfn11, lfn_chunks, 0x20, first_cluster, size)
        dir_state.used_visible_names.add(vis_key)

    def stage_file(self, guest_path: str, host_path: str) -> None:
        parts = normalize_guest_path(guest_path, allow_empty=False)
        parent = self.ensure_path_dirs(parts[:-1])
        self.stage_file_into(parent, parts[-1], host_path)

    def _walk_host_dir(
        self,
        dir_state: _DirState,
        host_dir: str,
        ancestor_reals: set[str],
    ) -> None:
        with os.scandir(host_dir) as it:
            entries = sorted(it, key=lambda e: e.name)

        seen_in_host_dir: dict[str, str] = {}
        for entry in entries:
            full_path = entry.path
            # Skip broken or looping symlinks cleanly.
            if entry.is_symlink() and not os.path.exists(full_path):
                continue

            name = entry.name
            vis_key = name.casefold()
            if vis_key in seen_in_host_dir:
                raise SystemExit(
                    f"error: duplicate staged filename (case-insensitive) in "
                    f"{dir_state.display_path}: {name!r} collides with "
                    f"{seen_in_host_dir[vis_key]!r}"
                )
            seen_in_host_dir[vis_key] = name

            try:
                is_dir = entry.is_dir(follow_symlinks=True)
                is_file = (not is_dir) and entry.is_file(follow_symlinks=True)
            except OSError:
                continue

            if is_dir:
                target_real = os.path.realpath(full_path)
                if target_real in ancestor_reals:
                    continue
                child_dir = self.ensure_subdir(dir_state, name)
                self._walk_host_dir(child_dir, full_path, ancestor_reals | {target_real})
            elif is_file:
                self.stage_file_into(dir_state, name, full_path)

    def stage_dir(self, prefix_parts: tuple[str, ...], host_dir: str) -> None:
        if not os.path.isdir(host_dir):
            raise SystemExit(
                f"error: DUETOS_STAGE_DIRS host path is not a directory: {host_dir}"
            )
        target_dir = self.ensure_path_dirs(prefix_parts)
        self._walk_host_dir(target_dir, host_dir, {os.path.realpath(host_dir)})


def stage_files(buf: bytearray, part_sector_count: int, staged, staged_dirs=None) -> None:
    """Inject staged host files and directory trees into the FAT32 partition.

    Allocates contiguous 4 KiB clusters for files, chains multi-cluster
    directories in both FAT copies as needed, creates intermediate directories
    with '.'/'..' entries and deterministic timestamps, and raises cleanly on
    case-insensitive collisions or partition overflow."""
    if not staged and not staged_dirs:
        return

    stager = Fat32Stager(buf, part_sector_count)
    for guest_path, host_path in staged or ():
        stager.stage_file(guest_path, host_path)
    for prefix, host_dir in staged_dirs or ():
        prefix_parts = (
            normalize_guest_path(prefix, allow_empty=True)
            if isinstance(prefix, str)
            else prefix
        )
        stager.stage_dir(prefix_parts, host_dir)


def build_pmbr() -> bytearray:
    sec = bytearray(SECTOR)
    # Single partition entry at offset 446, type 0xEE, spanning LBA 1..end.
    sec[446 + 0] = 0x00                             # boot indicator
    sec[446 + 1:446 + 4] = b"\x00\x02\x00"          # CHS start
    sec[446 + 4] = 0xEE                             # GPT protective
    sec[446 + 5:446 + 8] = b"\xff\xff\xff"          # CHS end
    struct.pack_into("<I", sec, 446 + 8, 1)         # LBA start
    struct.pack_into(
        "<I", sec, 446 + 12, min(TOTAL_SECTORS - 1, 0xFFFFFFFF)
    )
    sec[510] = 0x55
    sec[511] = 0xAA
    return sec


def build_entry(type_guid: uuid.UUID, guid: uuid.UUID, first: int, last: int, name: str) -> bytearray:
    entry = bytearray(128)
    entry[0:16] = type_guid.bytes_le
    entry[16:32] = guid.bytes_le
    struct.pack_into("<Q", entry, 32, first)
    struct.pack_into("<Q", entry, 40, last)
    struct.pack_into("<Q", entry, 48, 0)            # attrs
    name_utf16 = name.encode("utf-16-le")
    entry[56:56 + len(name_utf16)] = name_utf16
    return entry


def build_entries() -> bytearray:
    entries = bytearray(128 * 128)
    entries[0:128] = build_entry(PART_TYPE, PART_GUID, FIRST_LBA, LAST_LBA, "DUETOS-TEST")
    if CRASHDUMP_SECTORS:
        entries[128:256] = build_entry(
            CRASHDUMP_TYPE, CRASHDUMP_GUID, LAST_LBA + 1, LAST_USABLE_LBA, "DuetOS CrashDump"
        )
    return entries


def build_header(entries_crc: int) -> bytearray:
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)       # revision 1.0
    struct.pack_into("<I", hdr, 12, 92)              # header size
    struct.pack_into("<I", hdr, 16, 0)               # CRC (patched)
    struct.pack_into("<I", hdr, 20, 0)               # reserved
    struct.pack_into("<Q", hdr, 24, 1)               # my_lba
    struct.pack_into("<Q", hdr, 32, TOTAL_SECTORS - 1)   # alternate_lba
    struct.pack_into("<Q", hdr, 40, 34)              # first_usable
    struct.pack_into("<Q", hdr, 48, TOTAL_SECTORS - 34)  # last_usable
    hdr[56:72] = DISK_GUID.bytes_le
    struct.pack_into("<Q", hdr, 72, 2)               # entry_array LBA
    struct.pack_into("<I", hdr, 80, 128)             # num entries
    struct.pack_into("<I", hdr, 84, 128)             # entry size
    struct.pack_into("<I", hdr, 88, entries_crc)
    crc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, crc)
    return hdr


def build_fat32(part_sector_count: int) -> bytearray:
    """Build a FAT32 region `part_sector_count` sectors long.

    Returns a bytearray exactly `part_sector_count * SECTOR` bytes. Writes:
      - Boot sector (BPB) at sector 0 (+ backup at sector 6)
      - FSInfo at sector 1
      - FAT1 + FAT2 starting at sector 32 (sized dynamically via compute_fat_size)
      - Root directory in cluster 2 with ONE file entry (HELLO.TXT)
      - File data at cluster 3
    """
    fat_fatsz = compute_fat_size(part_sector_count)
    buf = bytearray(part_sector_count * SECTOR)

    # BPB.
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xEB\x58\x90"          # JMP short + NOP
    bs[3:11] = b"DUETOS  "             # OEM name (8 bytes, space-padded)
    struct.pack_into("<H", bs, 11, SECTOR)          # bytes_per_sector
    bs[13] = FAT_SPC                                # sectors_per_cluster
    struct.pack_into("<H", bs, 14, FAT_RESERVED)    # reserved_sectors
    bs[16] = FAT_NUM_FATS                           # num_fats
    struct.pack_into("<H", bs, 17, 0)               # root_entries (0 for FAT32)
    struct.pack_into("<H", bs, 19, 0)               # total_sectors_16 (0 for FAT32)
    bs[21] = 0xF8                                   # media
    struct.pack_into("<H", bs, 22, 0)               # fat_size_16 (0 for FAT32)
    struct.pack_into("<H", bs, 24, 32)              # sectors_per_track (legacy)
    struct.pack_into("<H", bs, 26, 64)              # num_heads (legacy)
    struct.pack_into("<I", bs, 28, 0)               # hidden_sectors
    struct.pack_into("<I", bs, 32, part_sector_count)   # total_sectors_32
    struct.pack_into("<I", bs, 36, fat_fatsz)       # fat_size_32
    struct.pack_into("<H", bs, 40, 0)               # ext_flags
    struct.pack_into("<H", bs, 42, 0)               # fs_version
    struct.pack_into("<I", bs, 44, FAT_ROOT_CLUSTER)    # root_cluster
    struct.pack_into("<H", bs, 48, 1)               # fs_info sector
    struct.pack_into("<H", bs, 50, 6)               # backup_boot sector
    # (reserved 52..63)
    bs[64] = 0x80                                   # drive_number
    bs[65] = 0                                      # reserved
    bs[66] = 0x29                                   # boot_sig
    # volume_id + label are the DuetOS-ownership markers the kernel's
    # Fat32Probe checks (Fat32VolumeIsDuetOsOwned, kernel/fs/fat32.h:
    # kDuetOsVolumeId / kDuetOsVolumeLabel). Keep these three stamps in
    # sync — kernel/fs/fat32_format.cpp stamps the same values. Without
    # them the kernel treats this scratch image as a foreign volume and
    # refuses to adopt it (every FAT-backed self-test would then SKIP).
    struct.pack_into("<I", bs, 67, 0xCAFEBABE)      # volume_id  (== kDuetOsVolumeId)
    bs[71:82] = b"DUETOS     "                    # volume_label (== kDuetOsVolumeLabel, space-padded)
    bs[82:90] = b"FAT32   "                         # fs_type (8 bytes)
    bs[510] = 0x55
    bs[511] = 0xAA
    buf[0:SECTOR] = bs
    buf[6 * SECTOR:7 * SECTOR] = bs   # backup

    # FSInfo: lead sig 0x41615252 @ 0, struct sig 0x61417272 @ 484,
    # trail sig 0xAA550000 @ 508. Free count / next free = 0xFFFFFFFF (unknown).
    fsinfo = bytearray(SECTOR)
    struct.pack_into("<I", fsinfo, 0,   0x41615252)
    struct.pack_into("<I", fsinfo, 484, 0x61417272)
    struct.pack_into("<I", fsinfo, 488, 0xFFFFFFFF)
    struct.pack_into("<I", fsinfo, 492, 0xFFFFFFFF)
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)
    buf[1 * SECTOR:2 * SECTOR] = fsinfo

    # FAT table: 4 bytes per entry, little-endian, top 4 bits reserved (0).
    # Entry 0 = media | 0x0FFFFF00, entry 1 = 0x0FFFFFFF (dirty/clean trailer),
    # entry 2 = 0x0FFFFFFF (EOC for the one-cluster root directory),
    # entry 3 = 0x0FFFFFFF (EOC for the one-cluster test file).
    fat = bytearray(fat_fatsz * SECTOR)
    struct.pack_into("<I", fat, 0 * 4, 0x0FFFFFF8)
    struct.pack_into("<I", fat, 1 * 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat, 2 * 4, 0x0FFFFFFF)  # root dir EOC
    struct.pack_into("<I", fat, 3 * 4, 0x0FFFFFFF)  # HELLO.TXT EOC
    struct.pack_into("<I", fat, 4 * 4, 0x0FFFFFFF)  # /SUB directory EOC
    struct.pack_into("<I", fat, 5 * 4, 0x0FFFFFFF)  # /SUB/INNER.TXT EOC
    struct.pack_into("<I", fat, 6 * 4, 0x0FFFFFFF)  # /LongFile.txt EOC
    struct.pack_into("<I", fat, 7 * 4, 8)           # /BIG.TXT cluster 7 -> 8
    struct.pack_into("<I", fat, 8 * 4, 0x0FFFFFFF)  # /BIG.TXT EOC
    struct.pack_into("<I", fat, 9 * 4, 0x0FFFFFFF)  # /LINUX.ELF EOC
    fat1_off = FAT_RESERVED * SECTOR
    fat2_off = fat1_off + fat_fatsz * SECTOR
    buf[fat1_off:fat1_off + len(fat)] = fat
    buf[fat2_off:fat2_off + len(fat)] = fat

    # Deterministic FAT timestamp for all seeded entries: 2026-06-08 12:00:00.
    # FAT date = ((year-1980)<<9) | (month<<5) | day = (46<<9)|(6<<5)|8 = 0x5CC8
    # FAT time = (hour<<11) | (min<<5) | (sec/2) = (12<<11)|(0<<5)|0 = 0x6000
    SEED_DATE = (46 << 9) | (6 << 5) | 8   # 2026-06-08 → 0x5CC8
    SEED_TIME = (12 << 11) | 0 | 0          # 12:00:00  → 0x6000

    # Root directory (cluster 2). One 32-byte SFN entry.
    data_start_sector = FAT_RESERVED + FAT_NUM_FATS * fat_fatsz
    root_off = data_start_sector * SECTOR
    entry = bytearray(32)
    entry[0:11] = FAT_FILE_NAME            # 8.3 short name
    entry[11] = 0x20                       # ATTR_ARCHIVE
    entry[12] = 0                          # NTRes
    entry[13] = 0                          # CrtTimeTenth
    struct.pack_into("<H", entry, 14, SEED_TIME)    # creation time
    struct.pack_into("<H", entry, 16, SEED_DATE)    # creation date
    struct.pack_into("<H", entry, 18, SEED_DATE)    # last access date
    struct.pack_into("<H", entry, 20, 0)   # first_cluster_high (= 0; cluster 3 fits in low)
    struct.pack_into("<H", entry, 22, SEED_TIME)    # write time
    struct.pack_into("<H", entry, 24, SEED_DATE)    # write date
    struct.pack_into("<H", entry, 26, FAT_FILE_CLUSTER)  # first_cluster_low
    struct.pack_into("<I", entry, 28, len(FAT_FILE_BODY))
    buf[root_off:root_off + 32] = entry

    # File data at cluster 3.
    file_cluster_sector = data_start_sector + (FAT_FILE_CLUSTER - 2) * FAT_SPC
    file_off = file_cluster_sector * SECTOR
    buf[file_off:file_off + len(FAT_FILE_BODY)] = FAT_FILE_BODY

    # /SUB directory entry in the root.
    sub_entry = bytearray(32)
    sub_entry[0:11] = FAT_SUBDIR_NAME
    sub_entry[11] = 0x10   # ATTR_DIRECTORY
    struct.pack_into("<H", sub_entry, 22, SEED_TIME)               # write time
    struct.pack_into("<H", sub_entry, 24, SEED_DATE)               # write date
    struct.pack_into("<H", sub_entry, 20, 0)                       # cluster high
    struct.pack_into("<H", sub_entry, 26, FAT_SUBDIR_CLUSTER)      # cluster low
    struct.pack_into("<I", sub_entry, 28, 0)                       # size (dirs=0)
    buf[root_off + 32:root_off + 64] = sub_entry

    # /SUB cluster: has two synthetic entries ("." and "..") and
    # the real INNER.TXT. Real FAT32 requires "." + ".." in every
    # non-root directory — without them, Windows treats the dir
    # as corrupt. Our walker skips attr & kAttrDirectory cluster 0
    # sentinels naturally, so they don't fight the enumerator.
    sub_cluster_sector = data_start_sector + (FAT_SUBDIR_CLUSTER - 2) * FAT_SPC
    sub_off = sub_cluster_sector * SECTOR

    dot = bytearray(32)
    dot[0:11] = b".          "
    dot[11] = 0x10
    struct.pack_into("<H", dot, 26, FAT_SUBDIR_CLUSTER)            # "." = self
    buf[sub_off:sub_off + 32] = dot

    dotdot = bytearray(32)
    dotdot[0:11] = b"..         "
    dotdot[11] = 0x10
    struct.pack_into("<H", dotdot, 26, 0)                          # ".." at root = 0
    buf[sub_off + 32:sub_off + 64] = dotdot

    inner = bytearray(32)
    inner[0:11] = FAT_INNER_NAME
    inner[11] = 0x20
    struct.pack_into("<H", inner, 20, 0)
    struct.pack_into("<H", inner, 22, SEED_TIME)    # write time
    struct.pack_into("<H", inner, 24, SEED_DATE)    # write date
    struct.pack_into("<H", inner, 26, FAT_INNER_CLUSTER)
    struct.pack_into("<I", inner, 28, len(FAT_INNER_BODY))
    buf[sub_off + 64:sub_off + 96] = inner

    # /SUB/INNER.TXT data at cluster 5.
    inner_cluster_sector = data_start_sector + (FAT_INNER_CLUSTER - 2) * FAT_SPC
    inner_off = inner_cluster_sector * SECTOR
    buf[inner_off:inner_off + len(FAT_INNER_BODY)] = FAT_INNER_BODY

    # LFN + SFN pair for LongFile.txt. LFN fragment comes FIRST in
    # physical order (highest ordinal), then the SFN. Name is 12
    # chars, fits in a single LFN entry at ordinal 1 | 0x40.
    chk = sfn_checksum(FAT_LONG_SFN)
    lfn = lfn_entry(1, FAT_LONG_LONGNAME, True, chk)
    buf[root_off + 64:root_off + 96] = lfn

    sfn = bytearray(32)
    sfn[0:11] = FAT_LONG_SFN
    sfn[11] = 0x20
    struct.pack_into("<H", sfn, 20, 0)
    struct.pack_into("<H", sfn, 22, SEED_TIME)    # write time
    struct.pack_into("<H", sfn, 24, SEED_DATE)    # write date
    struct.pack_into("<H", sfn, 26, FAT_LONG_CLUSTER)
    struct.pack_into("<I", sfn, 28, len(FAT_LONG_BODY))
    buf[root_off + 96:root_off + 128] = sfn

    # /LongFile.txt data at cluster 6.
    long_cluster_sector = data_start_sector + (FAT_LONG_CLUSTER - 2) * FAT_SPC
    long_off = long_cluster_sector * SECTOR
    buf[long_off:long_off + len(FAT_LONG_BODY)] = FAT_LONG_BODY

    # BIG.TXT SFN entry in the root (4th non-dot entry).
    big_sfn = bytearray(32)
    big_sfn[0:11] = FAT_BIG_SFN
    big_sfn[11] = 0x20
    struct.pack_into("<H", big_sfn, 20, 0)
    struct.pack_into("<H", big_sfn, 22, SEED_TIME)    # write time
    struct.pack_into("<H", big_sfn, 24, SEED_DATE)    # write date
    struct.pack_into("<H", big_sfn, 26, FAT_BIG_CLUSTER)
    struct.pack_into("<I", big_sfn, 28, FAT_BIG_SIZE)
    buf[root_off + 128:root_off + 160] = big_sfn

    # BIG.TXT data spans clusters 7 and 8.
    big_cluster_sector = data_start_sector + (FAT_BIG_CLUSTER - 2) * FAT_SPC
    big_off = big_cluster_sector * SECTOR
    buf[big_off:big_off + len(FAT_BIG_BODY)] = FAT_BIG_BODY

    # LINUX.ELF SFN entry in the root (5th non-dot entry).
    elf_sfn = bytearray(32)
    elf_sfn[0:11] = FAT_ELF_SFN
    elf_sfn[11] = 0x20
    struct.pack_into("<H", elf_sfn, 20, 0)
    struct.pack_into("<H", elf_sfn, 22, SEED_TIME)    # write time
    struct.pack_into("<H", elf_sfn, 24, SEED_DATE)    # write date
    struct.pack_into("<H", elf_sfn, 26, FAT_ELF_CLUSTER)
    struct.pack_into("<I", elf_sfn, 28, FAT_ELF_SIZE)
    buf[root_off + 160:root_off + 192] = elf_sfn

    # LINUX.ELF data at cluster 9.
    elf_cluster_sector = data_start_sector + (FAT_ELF_CLUSTER - 2) * FAT_SPC
    elf_off = elf_cluster_sector * SECTOR
    buf[elf_off:elf_off + FAT_ELF_SIZE] = FAT_ELF_BODY

    return buf


def main(out_path: str) -> None:
    header_area = bytearray(FIRST_LBA * SECTOR)
    header_area[0:SECTOR] = build_pmbr()

    entries = build_entries()
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    hdr = build_header(entries_crc)
    header_area[1 * SECTOR:1 * SECTOR + len(hdr)] = hdr
    header_area[2 * SECTOR:2 * SECTOR + len(entries)] = entries

    # Format the data partition as FAT32. Blanks the DUETOS marker that
    # used to live at byte 0 of the partition — the BPB lives there now;
    # the kernel no longer needs the raw marker since it can parse the FS.
    part_sectors = LAST_LBA - FIRST_LBA + 1
    fat_region = build_fat32(part_sectors)

    # Inject any host files named by DUETOS_STAGE_FILES (';'-separated
    # 'guest_path=/host/path') and/or directory trees named by
    # DUETOS_STAGE_DIRS (';'-separated 'guest_prefix=/host/dir').
    # Both unset => no staging => byte-identical image to the no-stage
    # baseline for IMAGE_MB <= 32 (determinism for the FAT32 self-test).
    stage_spec = os.environ.get("DUETOS_STAGE_FILES", "")
    stage_dirs_spec = os.environ.get("DUETOS_STAGE_DIRS", "")
    staged_files = parse_stage_spec(stage_spec) if stage_spec.strip() else []
    staged_dirs = parse_stage_dirs_spec(stage_dirs_spec) if stage_dirs_spec.strip() else []
    if staged_files or staged_dirs:
        stage_files(fat_region, part_sectors, staged_files, staged_dirs)

    tail_sectors = TOTAL_SECTORS - (FIRST_LBA + part_sectors)
    with open(out_path, "wb") as f:
        f.write(header_area)
        f.write(fat_region)
        if tail_sectors > 0:
            f.write(bytes(tail_sectors * SECTOR))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: make-gpt-image.py <output-path>", file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
