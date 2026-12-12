#!/usr/bin/env python3
"""virtio-blk flush contract (w2l).

VIRTIO_BLK_T_FLUSH is only valid once VIRTIO_BLK_F_FLUSH (bit 9) was
negotiated. A device that did not offer F_FLUSH may complete a write before
committing it (virtio 1.2 section 5.2.6.2), so the flush must report
kBlockFlushUnsupported (no barrier, not an I/O error) instead of a 0 that
would claim durability. Under no-disk-write every write was suppressed, so 0
is honest (matches AHCI / NVMe). Partition / RAID forwarding passes the status
through; drivers/storage/block.h documents the three-way result.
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
        self.assertRegex(
            body,
            r"VirtioBlkFlushAction::Unsupported\)\s*return\s+duetos::drivers::storage::kBlockFlushUnsupported;",
        )
        decide = function_body("constexpr VirtioBlkFlushAction VirtioBlkDecideFlush")
        # no-disk-write -> 0 is checked before negotiation; no F_FLUSH never
        # reports durable success.
        self.assertRegex(decide, r"if \(boot_no_disk_write\)\s*return VirtioBlkFlushAction::NoOpSuccess;")
        self.assertRegex(decide, r"if \(!flush_negotiated\)\s*return VirtioBlkFlushAction::Unsupported;")
        self.assertNotIn("|| !flush_negotiated", decide)

    def test_block_layer_status_is_positive_and_distinct(self) -> None:
        header = (ROOT / "kernel/drivers/storage/block.h").read_text(encoding="utf-8")
        match = re.search(r"inline constexpr i32 kBlockFlushUnsupported\s*=\s*(\d+)\s*;", header)
        self.assertIsNotNone(match)
        self.assertGreater(int(match.group(1)), 0)

if __name__ == "__main__":
    unittest.main()
