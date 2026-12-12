#!/usr/bin/env python3
"""virtio-blk flush contract (w2l).

VIRTIO_BLK_T_FLUSH is only valid once VIRTIO_BLK_F_FLUSH (bit 9) was
negotiated; without it the device is write-through (virtio 1.x section 5.2.5)
and BlockDeviceFlush succeeds without a request. Under no-disk-write the flush
returns 0 like AHCI / NVMe. FAT32 durability relies on this being real.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "kernel/drivers/virtio/virtio_blk.cpp").read_text(encoding="utf-8")
CODE = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", SOURCE, flags=re.S))


def function_body(signature: str) -> str:
    start = CODE.index("\n" + signature + "(")
    return CODE[start : CODE.index("\n}", start)]


class VirtioBlkFlushContract(unittest.TestCase):
    def test_flush_feature_is_offered(self) -> None:
        self.assertRegex(CODE, r"kBlkFeatureFlush\s*=\s*1ULL\s*<<\s*9\s*;")
        want = CODE[CODE.index("u64 want = kFeatureVersion1;") :]
        want = want[: want.index(";", want.index("want |="))]
        self.assertIn("kBlkFeatureFlush", want)
        self.assertRegex(CODE, r"g_blk\.flush\s*=\s*\(\(want & kBlkFeatureFlush\) != 0\)")

    def test_flush_obeys_negotiation_and_no_disk_write(self) -> None:
        body = function_body("i32 VirtioBlkBlockFlush")
        self.assertIn("VirtioBlkDecideFlush(", body)
        self.assertIn("dev->flush", body)
        decide = function_body("constexpr VirtioBlkFlushAction VirtioBlkDecideFlush")
        self.assertIn("boot_no_disk_write || !flush_negotiated", decide)
        self.assertIn("return VirtioBlkFlushAction::NoOpSuccess", decide)


if __name__ == "__main__":
    unittest.main()
