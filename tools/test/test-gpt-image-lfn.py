#!/usr/bin/env python3
"""Run FAT name and on-disk directory checks with python3 tools/test/test-gpt-image-lfn.py."""

import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


def load_builder():
    path = Path(__file__).resolve().parents[1] / "qemu" / "make-gpt-image.py"
    spec = importlib.util.spec_from_file_location("gpt_image", path)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"DUETOS_IMAGE_MB": "16"}), patch.object(sys, "dont_write_bytecode", True):
        # Load the standalone script without depositing bytecode in tools/qemu.
        spec.loader.exec_module(module)
    return module


image = load_builder()


def name_bytes(entry):
    return entry[1:11] + entry[14:26] + entry[28:32]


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


if __name__ == "__main__":
    unittest.main()
