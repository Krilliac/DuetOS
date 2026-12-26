#!/usr/bin/env python3
"""Write a small ACPI SSDT that gives a QEMU guest laptop power devices.

WHAT  \\_SB.BAT0 (PNP0C0A), ADP1 (ACPI0003), LID0 (PNP0C0D) and PWR0 (PNP0C0C,
      a control-method power button). Load it with `-acpitable file=OUT`.
WHY   QEMU models no battery, charger, lid or control-method button, so the
      kernel's laptop power paths never run in a VM without this table.
HOW   The kernel evaluates BAT0._BST once per power sample (about every 2 s).
      The method counts its own evaluations in \\_SB.CNT_ and, when the count
      reaches a requested number, changes the lid or charger state and issues
      the Notify() a real laptop's firmware would issue. No external trigger
      is needed. The AML is assembled here, so no iasl is required.

USAGE
    python3 tools/test/gen-power-ssdt.py OUT.aml [--percent 5] [--ac 0|1]
        [--unplug-at N] [--plug-at N] [--lid-close-at N] [--lid-open-at N]
        [--button-at N]
    (N counts battery samples; 0 = never.)
"""

import argparse
import struct
import sys


def pkg(body: bytes) -> bytes:
    """PkgLength + body (ACPI 6.5 section 20.2.4)."""
    n = len(body) + 1
    if n <= 0x3F:
        return bytes([n]) + body
    n = len(body) + 2
    if n <= 0xFFF:
        return bytes([0x40 | (n & 0xF), n >> 4]) + body
    n = len(body) + 3
    return bytes([0x80 | (n & 0xF), (n >> 4) & 0xFF, n >> 12]) + body


def integer(v: int) -> bytes:
    if v in (0, 1):
        return bytes([v])
    if v < 0x100:
        return bytes([0x0A, v])
    if v < 0x10000:
        return b"\x0b" + struct.pack("<H", v)
    return b"\x0c" + struct.pack("<I", v)


def name(seg: str, value: bytes) -> bytes:
    return b"\x08" + seg.encode() + value


def method(seg: str, body: bytes) -> bytes:
    return b"\x14" + pkg(seg.encode() + b"\x00" + body)


def device(seg: str, body: bytes) -> bytes:
    return b"\x5b\x82" + pkg(seg.encode() + body)


def package(values: list) -> bytes:
    return b"\x12" + pkg(bytes([len(values)]) + b"".join(values))


def ret(value: bytes) -> bytes:
    return b"\xa4" + value


def eisa(hid: str) -> bytes:
    """EISAID("PNP0C0A") as a DWord constant."""
    letters = [ord(c) - 0x40 for c in hid[:3]]
    word = letters[0] << 10 | letters[1] << 5 | letters[2]
    return b"\x0c" + struct.pack(">H", word) + bytes.fromhex(hid[3:])


def at(count: int, body: bytes) -> bytes:
    """If (CNT_ == count) { body }, or nothing when count is 0."""
    return b"\xa0" + pkg(b"\x93CNT_" + integer(count) + body) if count else b""


def store(value: int, seg: str) -> bytes:
    return b"\x70" + integer(value) + seg.encode()


def notify(seg: str, value: int) -> bytes:
    return b"\x86" + seg.encode() + integer(value)


def build(a: argparse.Namespace) -> bytes:
    full = 50000
    left = full * a.percent // 100
    text = [b"\x0d" + t + b"\x00" for t in (b"DUET", b"1", b"LION", b"QEMU")]
    bif = [integer(v) for v in (0, full, full, 1, 12000, full // 10, full // 20, 1, 1)] + text
    discharging = package([integer(v) for v in (1, 9000, left, 11800)])
    charging = package([integer(v) for v in (2, 9000, left, 12200)])
    events = (
        b"\x75CNT_"
        + at(a.unplug_at, store(0, "ACON") + notify("ADP1", 0x80) + notify("BAT0", 0x80))
        + at(a.plug_at, store(1, "ACON") + notify("ADP1", 0x80) + notify("BAT0", 0x80))
        + at(a.lid_close_at, store(0, "LIDS") + notify("LID0", 0x80))
        + at(a.lid_open_at, store(1, "LIDS") + notify("LID0", 0x80))
        + at(a.button_at, notify("PWR0", 0x80))
    )
    body = (
        name("CNT_", integer(0))
        + name("ACON", integer(a.ac))
        + name("LIDS", integer(1))
        + device("ADP1", name("_HID", b"\x0dACPI0003\x00") + method("_PSR", ret(b"ACON")))
        + device("LID0", name("_HID", eisa("PNP0C0D")) + method("_LID", ret(b"LIDS")))
        + device("PWR0", name("_HID", eisa("PNP0C0C")))
        + device(
            "BAT0",
            name("_HID", eisa("PNP0C0A"))
            + method("_STA", ret(integer(0x1F)))
            + method("_BIF", ret(package(bif)))
            + method("_BST", events + b"\xa0" + pkg(b"ACON" + ret(charging)) + ret(discharging)),
        )
    )
    aml = b"\x10" + pkg(b"\\_SB_" + body)
    header = struct.pack("<4sIBB6s8sI4sI", b"SSDT", 36 + len(aml), 2, 0, b"DUETOS", b"LAPTOP  ", 1, b"DUET", 1)
    table = bytearray(header + aml)
    table[9] = -sum(table) & 0xFF
    return bytes(table)


def main() -> int:
    p = argparse.ArgumentParser(description="SSDT with laptop power devices for QEMU -acpitable")
    p.add_argument("out")
    p.add_argument("--percent", type=int, default=5)
    p.add_argument("--ac", type=int, choices=(0, 1), default=0)
    for event in ("unplug", "plug", "lid-close", "lid-open", "button"):
        p.add_argument(f"--{event}-at", type=int, default=0)
    args = p.parse_args()
    with open(args.out, "wb") as f:
        f.write(build(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
