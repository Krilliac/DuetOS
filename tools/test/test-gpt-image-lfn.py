#!/usr/bin/env python3
"""Run FAT name and on-disk directory checks with python3 tools/test/test-gpt-image-lfn.py."""

import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "tools/qemu/make-gpt-image.py"


def load_builder(image_mb="16"):
    path = Path(__file__).resolve().parents[1] / "qemu" / "make-gpt-image.py"
    spec = importlib.util.spec_from_file_location(f"gpt_image_{image_mb}", path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"DUETOS_IMAGE_MB": str(image_mb)}), patch.object(sys, "dont_write_bytecode", True):
        # Load the standalone script without depositing bytecode in tools/qemu.
        spec.loader.exec_module(module)
    return module


image = load_builder()


def name_bytes(entry):
    return entry[1:11] + entry[14:26] + entry[28:32]


class CrashDumpPartition(unittest.TestCase):
    """DUETOS_NVME_CRASHDUMP=1 (run.sh) gives the disk the partition that the panic path writes to."""

    HEADER = (ROOT / "kernel/fs/gpt.h").read_text(encoding="utf-8")

    def build(self, image_mb, crash_dump):
        env = {"DUETOS_IMAGE_MB": str(image_mb), "DUETOS_IMAGE_CRASHDUMP": "1" if crash_dump else ""}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "disk.img"
            subprocess.run([sys.executable, "-B", str(BUILDER), str(out)], check=True, env={**os.environ, **env})
            return out.read_bytes()

    @staticmethod
    def partitions(disk):
        table = disk[1024 : 1024 + 128 * 128]
        found = []
        for i in range(128):
            entry = table[i * 128 : (i + 1) * 128]
            if any(entry[:16]):
                found.append((entry[:16], *struct.unpack_from("<QQ", entry, 32)))
        return found

    def test_layout(self):
        body = self.HEADER.split("kDuetCrashDumpTypeGuid[kGuidBytes] = {")[1].split("};")[0]
        code = "".join(line.split("//")[0] for line in body.splitlines())
        kind = bytes(int(b, 16) for b in code.replace(",", " ").split())
        self.assertEqual(len(kind), 16)
        for image_mb in (16, 64):
            with self.subTest(image_mb=image_mb):
                disk = self.build(image_mb, crash_dump=True)
                sectors = len(disk) // 512
                self.assertEqual(sectors, image_mb * 2048)
                data, dump = self.partitions(disk)
                self.assertEqual(data[1], 2048)
                self.assertEqual(dump[0], kind)
                # GptCrashDumpRegionSane: 4 MiB, in front of the backup GPT.
                self.assertEqual(dump[2] - dump[1] + 1, 8192)
                self.assertEqual(data[2] + 1, dump[1])
                self.assertLessEqual(dump[2], sectors - 34)
                # The file system ends where its partition does.
                self.assertEqual(struct.unpack_from("<I", disk, 2048 * 512 + 32)[0], data[2] - data[1] + 1)
                self.assertFalse(any(disk[dump[1] * 512 :]))

    def test_off_by_default(self):
        self.assertEqual(len(self.partitions(self.build(16, crash_dump=False))), 1)


class FatNames(unittest.TestCase):
    def temp_file(self, data):
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            path = Path(tmp.name)
            self.addCleanup(path.unlink, missing_ok=True)
            tmp.write(data)
        return path

    def test_short_name_representation(self):
        for name in ("A", "FOO.TXT", "12345678.123"):
            with self.subTest(name=name):
                self.assertFalse(image.needs_lfn(name))
        for name in ("BUILD.NINJA", "WINVER.EXE.MUI", "foo.txt", "café.exe", "cafÃ©.exe", "🚀.EXE"):
            with self.subTest(name=name):
                self.assertTrue(image.needs_lfn(name))
        self.assertEqual(image.encode_sfn("foo.txt"), b"FOO     TXT")
        self.assertEqual(image.encode_sfn("NOEXT"), b"NOEXT      ")
        self.assertEqual(image.encode_sfn("BUILD.NINJA"), b"BUILD   NIN")
        self.assertEqual(image.sfn_checksum(b"FOO     TXT"), 0x65)

    def test_unique_aliases(self):
        used = set()
        for name, expected in (
            ("FOO.TXT", b"FOO     TXT"),
            ("BUILD.NINJA", b"BUILD~1 NIN"),
            ("BUILD.NINJITSU", b"BUILD~2 NIN"),
            ("WINVER.EXE.MUI", b"WINVER~1MUI"),
            ("café.exe", b"CAF~1   EXE"),
        ):
            with self.subTest(name=name):
                self.assertEqual(image.make_unique_sfn11(name, used), expected)
                self.assertIn(expected, used)

    def test_lfn_wire_entry(self):
        for name in ("BUILD.NINJA", "café.exe", "cafÃ©.exe", "🚀.EXE", "1234567890123"):
            with self.subTest(name=name):
                entry = image.lfn_entry(2, name, True, 0x65)
                raw = name.encode("utf-16-le")
                expected = (raw + b"\0\0")[:26].ljust(26, b"\xff")
                self.assertEqual(len(entry), 32)
                self.assertEqual(entry[0], 0x42)
                self.assertEqual(entry[11:14], b"\x0f\x00\x65")
                self.assertEqual(entry[26:28], b"\0\0")
                self.assertEqual(name_bytes(entry), expected)
        self.assertEqual(image.lfn_entry(1, "A", False, 0x65)[0], 1)

    def test_surrogate_pair_split_between_on_disk_entries(self):
        name = "ABCDEFGHIJKL🚀.EXE"  # high surrogate is the 13th code unit
        body, output = self.temp_file(b"x"), self.temp_file(b"")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": f"{name}={body}"}):
            image.main(str(output))
        root_sector = image.FIRST_LBA + image.FAT_RESERVED + image.FAT_NUM_FATS * image.FAT_FATSZ
        with output.open("rb") as disk:
            disk.seek(root_sector * image.SECTOR + image.FAT_FIRST_FREE_ROOT_OFFSET)
            last, first, short = (disk.read(32) for _ in range(3))
        self.assertEqual((last[0], first[0]), (0x42, 1))
        self.assertEqual(short[:11], b"ABCDEF~1EXE")
        checksum = image.sfn_checksum(short[:11])
        self.assertEqual((first[13], last[13]), (checksum, checksum))
        raw = name.encode("utf-16-le")
        self.assertEqual(name_bytes(first), raw[:26])
        self.assertEqual(name_bytes(last), (raw[26:] + b"\0\0").ljust(26, b"\xff"))

    def test_duplicate_visible_names(self):
        body, output = self.temp_file(b"x"), self.temp_file(b"original image")
        for names in (("BUILD.NINJA", "build.ninja"), ("CAFÉ.EXE", "café.exe"), ("longfile.TXT",)):
            with self.subTest(names=names):
                spec = ";".join(f"{name}={body}" for name in names)
                with patch.dict(os.environ, {"DUETOS_STAGE_FILES": spec}):
                    with self.assertRaisesRegex(SystemExit, "duplicate staged filename"):
                        image.main(str(output))
                self.assertEqual(output.read_bytes(), b"original image")


def _decode_sfn11(sfn11: bytes) -> str:
    base = sfn11[0:8].decode("ascii").rstrip(" ")
    ext = sfn11[8:11].decode("ascii").rstrip(" ")
    return f"{base}.{ext}" if ext else base


class ParsedFat32Image:
    """Minimal on-disk GPT + FAT32 + VFAT LFN reader for verifying built images."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        # GPT partition entry 0 lives at LBA 2.
        part_entry = data[2 * 512:2 * 512 + 128]
        self.first_lba, self.last_lba = struct.unpack_from("<QQ", part_entry, 32)
        self.part_sectors = self.last_lba - self.first_lba + 1
        self.part_off = self.first_lba * 512

        bs = data[self.part_off:self.part_off + 512]
        backup_bs = data[self.part_off + 6 * 512:self.part_off + 7 * 512]
        if bs != backup_bs:
            raise AssertionError("backup boot sector does not match primary BPB")

        self.bps = struct.unpack_from("<H", bs, 11)[0]
        self.spc = bs[13]
        self.reserved = struct.unpack_from("<H", bs, 14)[0]
        self.num_fats = bs[16]
        self.total_sectors = struct.unpack_from("<I", bs, 32)[0]
        self.fat_size_32 = struct.unpack_from("<I", bs, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bs, 44)[0]
        self.cluster_size = self.bps * self.spc
        self.data_start_sector = self.reserved + self.num_fats * self.fat_size_32

        fat1_off = self.part_off + self.reserved * self.bps
        fat_len = self.fat_size_32 * self.bps
        fat2_off = fat1_off + fat_len
        self.fat1 = data[fat1_off:fat1_off + fat_len]
        self.fat2 = data[fat2_off:fat2_off + fat_len]
        if self.fat1 != self.fat2:
            raise AssertionError("FAT1 and FAT2 copies diverged")

    def fat_entry(self, cluster: int) -> int:
        return struct.unpack_from("<I", self.fat1, cluster * 4)[0] & 0x0FFFFFFF

    def cluster_chain(self, first_cluster: int) -> list[int]:
        chain: list[int] = []
        seen: set[int] = set()
        cur = first_cluster
        while 2 <= cur < 0x0FFFFFF8:
            if cur in seen:
                raise AssertionError(f"cycle in FAT chain at cluster {cur}")
            seen.add(cur)
            chain.append(cur)
            cur = self.fat_entry(cur)
        return chain

    def read_cluster(self, cluster: int) -> bytes:
        off = self.part_off + (self.data_start_sector + (cluster - 2) * self.spc) * self.bps
        return self.data[off:off + self.cluster_size]

    def read_dir(self, first_cluster: int):
        """Walk a directory's full cluster chain, decoding LFN + SFN records."""
        dots: dict[str, dict] = {}
        entries: dict[str, dict] = {}
        pending_frags: dict[int, bytes] = {}
        pending_chksum = None
        expected_last = None

        for cluster in self.cluster_chain(first_cluster):
            raw_cluster = self.read_cluster(cluster)
            for off in range(0, self.cluster_size, 32):
                rec = raw_cluster[off:off + 32]
                if rec[0] == 0x00:
                    return dots, entries
                if rec[0] == 0xE5:
                    pending_frags.clear()
                    pending_chksum = None
                    expected_last = None
                    continue
                attr = rec[11]
                if (attr & 0x0F) == 0x0F:
                    ord_byte = rec[0]
                    ordinal = ord_byte & 0x3F
                    if ord_byte & 0x40:
                        pending_frags = {}
                        pending_chksum = rec[13]
                        expected_last = ordinal
                    elif pending_chksum != rec[13]:
                        raise AssertionError("inconsistent LFN checksum across fragments")
                    pending_frags[ordinal] = name_bytes(rec)
                    continue
                if attr & 0x08:
                    pending_frags.clear()
                    pending_chksum = None
                    expected_last = None
                    continue

                sfn11 = rec[0:11]
                cl_hi = struct.unpack_from("<H", rec, 20)[0]
                cl_lo = struct.unpack_from("<H", rec, 26)[0]
                first_cl = (cl_hi << 16) | cl_lo
                size = struct.unpack_from("<I", rec, 28)[0]
                crt_time, crt_date, acc_date = struct.unpack_from("<HHH", rec, 14)
                wrt_time, wrt_date = struct.unpack_from("<HH", rec, 22)

                sfn_str = _decode_sfn11(sfn11)
                has_lfn = False
                if pending_frags:
                    chk = image.sfn_checksum(sfn11)
                    if pending_chksum != chk:
                        raise AssertionError(
                            f"LFN checksum mismatch for {sfn11!r}: {pending_chksum:#x} != {chk:#x}"
                        )
                    if expected_last is None or set(pending_frags.keys()) != set(range(1, expected_last + 1)):
                        raise AssertionError(f"incomplete LFN ordinals for {sfn11!r}: {pending_frags.keys()}")
                    raw_u16 = b"".join(pending_frags[i] for i in range(1, expected_last + 1))
                    units = [struct.unpack_from("<H", raw_u16, k)[0] for k in range(0, len(raw_u16), 2)]
                    if 0 in units:
                        units = units[:units.index(0)]
                    name = b"".join(struct.pack("<H", u) for u in units).decode("utf-16-le")
                    has_lfn = True
                else:
                    name = sfn_str
                pending_frags.clear()
                pending_chksum = None
                expected_last = None

                info = {
                    "name": name,
                    "sfn11": sfn11,
                    "attr": attr,
                    "first_cluster": first_cl,
                    "size": size,
                    "crt_time": crt_time,
                    "crt_date": crt_date,
                    "acc_date": acc_date,
                    "wrt_time": wrt_time,
                    "wrt_date": wrt_date,
                    "has_lfn": has_lfn,
                }
                if sfn_str in (".", ".."):
                    dots[sfn_str] = info
                else:
                    entries[name] = info
        return dots, entries

    def lookup(self, path: str) -> dict:
        parts = [p for p in path.strip("/").split("/") if p]
        cur_cluster = self.root_cluster
        cur_entry = None
        for part in parts:
            _, entries = self.read_dir(cur_cluster)
            match = None
            for name, info in entries.items():
                if name.casefold() == part.casefold():
                    match = info
                    break
            if match is None:
                raise KeyError(f"path component {part!r} not found in {path!r}")
            cur_entry = match
            cur_cluster = match["first_cluster"]
        if cur_entry is None:
            raise KeyError(f"empty path {path!r}")
        return cur_entry

    def read_file(self, entry: dict) -> bytes:
        chunks = [self.read_cluster(c) for c in self.cluster_chain(entry["first_cluster"])]
        return b"".join(chunks)[:entry["size"]]


class FatImageScalingAndStaging(unittest.TestCase):
    EXPECTED_DATE = (46 << 9) | (6 << 5) | 8   # 2026-06-08
    EXPECTED_TIME = (12 << 11) | 0 | 0          # 12:00:00

    def temp_dir(self) -> Path:
        td = Path(tempfile.mkdtemp(prefix="duetos-stage-test-"))
        self.addCleanup(shutil.rmtree, td, True)
        return td

    def temp_file(self, data: bytes) -> Path:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            path = Path(tmp.name)
            self.addCleanup(path.unlink, missing_ok=True)
            tmp.write(data)
        return path

    def test_dynamic_fat_size_for_large_images(self):
        # Default 16 MiB and 32 MiB must preserve FAT_FATSZ == 64.
        mod16 = load_builder("16")
        self.assertEqual(mod16.FAT_FATSZ, 64)
        out16 = self.temp_file(b"")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": "", "DUETOS_STAGE_DIRS": ""}):
            mod16.main(str(out16))
        vol16 = ParsedFat32Image(out16.read_bytes())
        self.assertEqual(vol16.fat_size_32, 64)
        self.assertEqual(vol16.data_start_sector, 32 + 2 * 64)

        mod32 = load_builder("32")
        self.assertEqual(mod32.FAT_FATSZ, 64)

        # 64 MiB must scale FAT_FATSZ dynamically above 64 so every 4 KiB
        # cluster in the data region has a valid 32-bit FAT entry.
        mod64 = load_builder("64")
        self.assertGreater(mod64.FAT_FATSZ, 64)
        payload = self.temp_file(b"hello-64mb-payload" * 512)
        out64 = self.temp_file(b"")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": f"LargeImg.bin={payload}", "DUETOS_STAGE_DIRS": ""}):
            mod64.main(str(out64))
        raw64 = out64.read_bytes()
        self.assertEqual(len(raw64), 64 * 1024 * 1024)
        vol64 = ParsedFat32Image(raw64)
        self.assertEqual(vol64.fat_size_32, mod64.FAT_FATSZ)
        self.assertEqual(vol64.data_start_sector, mod64.FAT_RESERVED + mod64.FAT_NUM_FATS * mod64.FAT_FATSZ)
        fat_entry_count = (vol64.fat_size_32 * vol64.bps) // 4
        total_clusters = (vol64.part_sectors - vol64.data_start_sector) // vol64.spc
        self.assertLessEqual(total_clusters + 2, fat_entry_count)
        self.assertEqual(vol64.read_file(vol64.lookup("HELLO.TXT")), mod64.FAT_FILE_BODY)
        self.assertEqual(vol64.read_file(vol64.lookup("SUB/INNER.TXT")), mod64.FAT_INNER_BODY)
        self.assertEqual(vol64.read_file(vol64.lookup("LargeImg.bin")), payload.read_bytes())

        # Verify compute_fat_size covers every cluster up through 512 MiB.
        for mb in (64, 128, 256, 512):
            with self.subTest(image_mb=mb):
                total_sec = (mb * 1024 * 1024) // mod16.SECTOR
                part_sec = (total_sec - 34) - mod16.FIRST_LBA + 1
                fatsz = mod16.compute_fat_size(part_sec)
                self.assertGreater(fatsz, 64)
                data_start = mod16.FAT_RESERVED + mod16.FAT_NUM_FATS * fatsz
                clusters = (part_sec - data_start) // mod16.FAT_SPC
                self.assertLessEqual(clusters + 2, (fatsz * mod16.SECTOR) // 4)

    def test_multi_cluster_root_directory(self):
        # Stage 140 files (>128 single-cluster slot limit) including mixed-case
        # LFN entries so root directory chains multiple 4 KiB clusters cleanly.
        src_dir = self.temp_dir()
        expected = {}
        stage_parts = []
        for idx in range(140):
            # Mix 8.3 and LFN names so we also cross cluster boundaries mid-LFN.
            name = f"FILE{idx:03d}.TXT" if (idx % 2 == 0) else f"LongStageEntry_{idx:03d}.bin"
            body = f"payload-{idx}".encode("ascii")
            fp = src_dir / name
            fp.write_bytes(body)
            expected[name] = body
            stage_parts.append(f"{name}={fp}")

        out = self.temp_file(b"")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": ";".join(stage_parts), "DUETOS_STAGE_DIRS": ""}):
            image.main(str(out))

        vol = ParsedFat32Image(out.read_bytes())
        root_chain = vol.cluster_chain(vol.root_cluster)
        self.assertGreaterEqual(len(root_chain), 2)
        self.assertEqual(root_chain[0], image.FAT_ROOT_CLUSTER)

        _, root_entries = vol.read_dir(vol.root_cluster)
        # Existing seeds must remain intact alongside all 140 staged entries.
        self.assertEqual(vol.read_file(root_entries["HELLO.TXT"]), image.FAT_FILE_BODY)
        self.assertEqual(vol.read_file(root_entries["LongFile.txt"]), image.FAT_LONG_BODY)
        for name, body in expected.items():
            self.assertIn(name, root_entries)
            self.assertEqual(vol.read_file(root_entries[name]), body)

    def test_multi_cluster_subdirectory(self):
        src_dir = self.temp_dir()
        expected = {}
        stage_parts = []
        for idx in range(135):
            name = f"SubItem_{idx:03d}.dat"
            body = f"sub-{idx}".encode("ascii")
            fp = src_dir / name
            fp.write_bytes(body)
            expected[name] = body
            stage_parts.append(f"ManyFiles/{name}={fp}")

        out = self.temp_file(b"")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": ";".join(stage_parts), "DUETOS_STAGE_DIRS": ""}):
            image.main(str(out))

        vol = ParsedFat32Image(out.read_bytes())
        subdir_entry = vol.lookup("ManyFiles")
        self.assertEqual(subdir_entry["attr"] & 0x10, 0x10)
        sub_chain = vol.cluster_chain(subdir_entry["first_cluster"])
        self.assertGreaterEqual(len(sub_chain), 2)

        dots, sub_entries = vol.read_dir(subdir_entry["first_cluster"])
        self.assertEqual(dots["."]["first_cluster"], subdir_entry["first_cluster"])
        self.assertEqual(dots[".."]["first_cluster"], 0)
        for name, body in expected.items():
            self.assertIn(name, sub_entries)
            self.assertEqual(vol.read_file(sub_entries[name]), body)

    def test_nested_subpath_staging(self):
        mono_dll = self.temp_file(b"MZ-mono-runtime-bytes")
        helper_dll = self.temp_file(b"MZ-posix-helper-bytes")
        extra_txt = self.temp_file(b"inside-seeded-sub")
        out = self.temp_file(b"")

        spec = ";".join([
            f"MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll={mono_dll}",
            f"MonoBleedingEdge/EmbedRuntime/MonoPosixHelper.dll={helper_dll}",
            f"SUB/ExtraDir/Extra.txt={extra_txt}",
        ])
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": spec, "DUETOS_STAGE_DIRS": ""}):
            image.main(str(out))

        vol = ParsedFat32Image(out.read_bytes())

        mono_dir = vol.lookup("MonoBleedingEdge")
        self.assertEqual(mono_dir["name"], "MonoBleedingEdge")
        self.assertTrue(mono_dir["has_lfn"])
        self.assertEqual(mono_dir["attr"], 0x10)
        self.assertEqual(mono_dir["wrt_date"], self.EXPECTED_DATE)
        self.assertEqual(mono_dir["wrt_time"], self.EXPECTED_TIME)

        mono_dots, mono_entries = vol.read_dir(mono_dir["first_cluster"])
        self.assertEqual(mono_dots["."]["first_cluster"], mono_dir["first_cluster"])
        self.assertEqual(mono_dots[".."]["first_cluster"], 0)  # parent is root
        self.assertEqual(mono_dots["."]["wrt_date"], self.EXPECTED_DATE)
        self.assertEqual(mono_dots["."]["wrt_time"], self.EXPECTED_TIME)

        embed_dir = mono_entries["EmbedRuntime"]
        self.assertTrue(embed_dir["has_lfn"])
        self.assertEqual(embed_dir["attr"], 0x10)
        self.assertEqual(embed_dir["wrt_date"], self.EXPECTED_DATE)
        self.assertEqual(embed_dir["wrt_time"], self.EXPECTED_TIME)

        embed_dots, embed_entries = vol.read_dir(embed_dir["first_cluster"])
        self.assertEqual(embed_dots["."]["first_cluster"], embed_dir["first_cluster"])
        self.assertEqual(embed_dots[".."]["first_cluster"], mono_dir["first_cluster"])
        self.assertIn("mono-2.0-bdwgc.dll", embed_entries)
        self.assertIn("MonoPosixHelper.dll", embed_entries)
        self.assertEqual(vol.read_file(embed_entries["mono-2.0-bdwgc.dll"]), b"MZ-mono-runtime-bytes")
        self.assertEqual(vol.read_file(embed_entries["MonoPosixHelper.dll"]), b"MZ-posix-helper-bytes")

        # Seeded /SUB/INNER.TXT must remain intact when staging into SUB/...
        self.assertEqual(vol.read_file(vol.lookup("SUB/INNER.TXT")), image.FAT_INNER_BODY)
        self.assertEqual(vol.read_file(vol.lookup("SUB/ExtraDir/Extra.txt")), b"inside-seeded-sub")

    def test_stage_dirs_recursive_tree_with_lfns_and_symlinks(self):
        tree_root = self.temp_dir()
        (tree_root / "Managed").mkdir()
        (tree_root / "Managed" / "Assembly-CSharp.dll").write_bytes(b"managed-assembly")
        (tree_root / "EmptySubdir").mkdir()
        (tree_root / "boot.config").write_bytes(b"gfx-enable-gfx-jobs=1\n")

        symlink_target = self.temp_file(b"symlinked-content")
        symlinks_supported = True
        try:
            os.symlink(symlink_target, tree_root / "Managed" / "LinkedFile.py")
            os.symlink(tree_root / "does-not-exist.bin", tree_root / "broken-link.bin")
        except OSError:
            symlinks_supported = False

        # Test explicit guest prefix with space + LFN.
        out_prefixed = self.temp_file(b"")
        with patch.dict(
            os.environ,
            {
                "DUETOS_STAGE_FILES": "",
                "DUETOS_STAGE_DIRS": f"Black Ice_Data={tree_root}",
            },
        ):
            image.main(str(out_prefixed))

        vol = ParsedFat32Image(out_prefixed.read_bytes())
        data_dir = vol.lookup("Black Ice_Data")
        self.assertEqual(data_dir["name"], "Black Ice_Data")
        self.assertTrue(data_dir["has_lfn"])
        data_dots, data_entries = vol.read_dir(data_dir["first_cluster"])
        self.assertEqual(data_dots["."]["first_cluster"], data_dir["first_cluster"])
        self.assertEqual(data_dots[".."]["first_cluster"], 0)
        self.assertIn("EmptySubdir", data_entries)
        self.assertEqual(data_entries["EmptySubdir"]["attr"], 0x10)
        empty_dots, empty_entries = vol.read_dir(data_entries["EmptySubdir"]["first_cluster"])
        self.assertEqual(empty_dots["."]["first_cluster"], data_entries["EmptySubdir"]["first_cluster"])
        self.assertEqual(empty_dots[".."]["first_cluster"], data_dir["first_cluster"])
        self.assertEqual(empty_entries, {})
        self.assertEqual(vol.read_file(vol.lookup("Black Ice_Data/boot.config")), b"gfx-enable-gfx-jobs=1\n")
        self.assertEqual(
            vol.read_file(vol.lookup("Black Ice_Data/Managed/Assembly-CSharp.dll")),
            b"managed-assembly",
        )
        if symlinks_supported:
            self.assertEqual(
                vol.read_file(vol.lookup("Black Ice_Data/Managed/LinkedFile.py")),
                b"symlinked-content",
            )
            self.assertNotIn("broken-link.bin", data_entries)

        # Test volume-root prefixes: "", ".", and "/".
        for root_prefix in ("", ".", "/"):
            with self.subTest(prefix=root_prefix):
                out_root = self.temp_file(b"")
                with patch.dict(
                    os.environ,
                    {
                        "DUETOS_STAGE_FILES": "",
                        "DUETOS_STAGE_DIRS": f"{root_prefix}={tree_root}",
                    },
                ):
                    image.main(str(out_root))
                vol_r = ParsedFat32Image(out_root.read_bytes())
                self.assertEqual(vol_r.read_file(vol_r.lookup("boot.config")), b"gfx-enable-gfx-jobs=1\n")
                self.assertEqual(
                    vol_r.read_file(vol_r.lookup("Managed/Assembly-CSharp.dll")),
                    b"managed-assembly",
                )
                managed_dir = vol_r.lookup("Managed")
                m_dots, _ = vol_r.read_dir(managed_dir["first_cluster"])
                self.assertEqual(m_dots["."]["first_cluster"], managed_dir["first_cluster"])
                self.assertEqual(m_dots[".."]["first_cluster"], 0)

    def test_stage_dirs_collisions_and_path_validation(self):
        # Collision with seeded root file must raise clearly and preserve output.
        seed_collide_dir = self.temp_dir()
        (seed_collide_dir / "hello.txt").write_bytes(b"clash")
        out = self.temp_file(b"untouched")
        with patch.dict(os.environ, {"DUETOS_STAGE_FILES": "", "DUETOS_STAGE_DIRS": f"={seed_collide_dir}"}):
            with self.assertRaisesRegex(SystemExit, "duplicate staged filename"):
                image.main(str(out))
        self.assertEqual(out.read_bytes(), b"untouched")

        # File vs directory collision between DUETOS_STAGE_FILES and DUETOS_STAGE_DIRS.
        dir_clash = self.temp_dir()
        (dir_clash / "Data").mkdir()
        clash_file = self.temp_file(b"x")
        with patch.dict(
            os.environ,
            {"DUETOS_STAGE_FILES": f"data={clash_file}", "DUETOS_STAGE_DIRS": f"={dir_clash}"},
        ):
            with self.assertRaisesRegex(SystemExit, "duplicate staged filename"):
                image.main(str(out))
        self.assertEqual(out.read_bytes(), b"untouched")

        # Same-host-directory case-insensitive collisions (on case-sensitive filesystems).
        probe = self.temp_dir()
        (probe / "CaseProbe").write_bytes(b"1")
        is_case_sensitive = not (probe / "caseprobe").exists()
        if is_case_sensitive:
            file_dup = self.temp_dir()
            (file_dup / "Readme.txt").write_bytes(b"a")
            (file_dup / "README.TXT").write_bytes(b"b")
            with patch.dict(os.environ, {"DUETOS_STAGE_FILES": "", "DUETOS_STAGE_DIRS": f"Docs={file_dup}"}):
                with self.assertRaisesRegex(SystemExit, "duplicate staged filename"):
                    image.main(str(out))
            self.assertEqual(out.read_bytes(), b"untouched")

            dir_dup = self.temp_dir()
            (dir_dup / "Assets").mkdir()
            (dir_dup / "assets").mkdir()
            with patch.dict(os.environ, {"DUETOS_STAGE_FILES": "", "DUETOS_STAGE_DIRS": f"Game={dir_dup}"}):
                with self.assertRaisesRegex(SystemExit, "duplicate staged filename"):
                    image.main(str(out))
            self.assertEqual(out.read_bytes(), b"untouched")

        # Path traversal and invalid guest paths must be rejected.
        for bad in ("../escape.exe", "a/../b.exe", "dir/", "."):
            with self.subTest(bad_file_path=bad):
                with self.assertRaises(ValueError):
                    image.normalize_guest_path(bad, allow_empty=False)
        with self.assertRaises(ValueError):
            image.normalize_guest_path("a/../b", allow_empty=True)

    def test_run_exe_dry_run_subdir_and_stage_dirs(self):
        bash = shutil.which("bash")
        if not bash or os.name == "nt":
            self.skipTest("POSIX bash environment required for run-exe.sh dry-run test")

        repo_root = Path(__file__).resolve().parents[2]
        run_exe = repo_root / "tools" / "test" / "run-exe.sh"
        work = self.temp_dir()
        bin_dir = work / "bin" / "Release_x64"
        content_dir = work / "content"
        bin_dir.mkdir(parents=True)
        content_dir.mkdir(parents=True)
        exe = bin_dir / "ShaderTool.exe"
        exe.write_bytes(b"MZ")

        # Case 1: Subdir peexec path with separate DUETOS_STAGE_DIRS.
        env = os.environ.copy()
        env["DUETOS_STAGE_DIRS"] = f"content={content_dir}"
        env["DUETOS_STAGE_EXTRA"] = f"bin/Release_x64/SDL2.dll={exe}"
        env["DUETOS_LOGDIR"] = str(work / "logs")
        proc = subprocess.run(
            [bash, str(run_exe), "--dry-run", str(exe), "bin/Release_x64/ShaderTool.exe"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("[run-exe] cmdline  : peexec=bin/Release_x64/ShaderTool.exe", proc.stdout)
        self.assertIn(f"[run-exe] dry-run dirs : content={content_dir}", proc.stdout)
        self.assertIn(f"bin/Release_x64/ShaderTool.exe={exe}", proc.stdout)
        self.assertIn("run-exe-bin_Release_x64_ShaderTool.exe.log", proc.stdout)

        # Case 2: When DUETOS_STAGE_DIRS already covers the exe at the same guest path,
        # run-exe.sh omits the duplicate entry from DUETOS_STAGE_FILES.
        env2 = os.environ.copy()
        env2["DUETOS_STAGE_DIRS"] = f"bin/Release_x64={bin_dir};content={content_dir}"
        env2.pop("DUETOS_STAGE_EXTRA", None)
        env2["DUETOS_LOGDIR"] = str(work / "logs")
        proc2 = subprocess.run(
            [bash, str(run_exe), "--dry-run", str(exe), "bin/Release_x64/ShaderTool.exe"],
            env=env2,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("[run-exe] cmdline  : peexec=bin/Release_x64/ShaderTool.exe", proc2.stdout)
        self.assertIn("[run-exe] dry-run stage: \n", proc2.stdout)


if __name__ == "__main__":
    unittest.main()
