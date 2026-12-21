#!/usr/bin/env python3
"""Contract test for FIX-dp-xhci-usb (gm:s18:00..02 + FL-dp-kshell-followups).

Verifies structural invariants in:
  - kernel/drivers/usb/xhci_internal.h & xhci_init.cpp (gm:s18:00):
    XhciShutdownLocked bounds-checks mmio_size, caplen, USBCMD == kXhciMmioGone,
    and RTSOFF against mapped_bytes before writing intr0, and latches halted[i]
    only after intr0 reset completes.
  - kernel/drivers/usb/xhci_xfer.cpp (gm:s18:01 & gm:s18:02):
    All endpoint-configure paths use AllocZeroPageForAc64; BulkPollForDevice,
    InterruptInPollForDevice, and InterruptOutPollPinned hold their endpoint
    spinlocks, validate device_gen, and use ComputeTransferBytesLocked without
    silent trb_idx=0 fallback.
  - kernel/env/policy_shield.{h,cpp} & kernel/env/autonomic.cpp
    (FL-dp-kshell-followups / db:s37:00 secondary / gm:s21:15 / db:s21:06):
    Single-word atomic PolicyConfigSnapshot publication, ShieldConfigGet
    returns by value (no raw global reference), and env-monitor consumes
    PolicyConfigSnapshotGet() in PolicyDecide and AutonomicTick.
"""

from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def extract_function(src: str, signature_substring: str) -> str:
    idx = src.find(signature_substring)
    if idx < 0:
        raise AssertionError(f"signature not found: {signature_substring!r}")
    brace = src.find("{", idx)
    if brace < 0:
        raise AssertionError(f"opening brace not found for: {signature_substring!r}")
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[idx : pos + 1]
    raise AssertionError(f"unbalanced braces for: {signature_substring!r}")


def check_gm_s18_00() -> list[str]:
    errs: list[str] = []
    hdr = read("kernel/drivers/usb/xhci_internal.h")
    init = read("kernel/drivers/usb/xhci_init.cpp")
    for sym in ("XhciMappedMmioBytes", "XhciCapLenValid", "XhciRtsOffValid"):
        if sym not in hdr:
            errs.append(f"xhci_internal.h missing {sym}")
    shut = extract_function(init, "::duetos::core::Result<void> XhciShutdownLocked()")
    for needle in (
        "h.mmio_size",
        "XhciMappedMmioBytes",
        "XhciCapLenValid",
        "XhciRtsOffValid",
        "cmd == kXhciMmioGone",
    ):
        if needle not in shut:
            errs.append(f"XhciShutdownLocked missing {needle}")
    intr_pos = shut.find("WriteMmio64(intr0")
    halted_pos = shut.find("halted[i] = true;")
    rtsoff_pos = shut.find("XhciRtsOffValid")
    if intr_pos < 0 or halted_pos < 0 or rtsoff_pos < 0:
        errs.append("XhciShutdownLocked missing intr0/halted/XhciRtsOffValid ordering anchors")
    else:
        if not (rtsoff_pos < intr_pos < halted_pos):
            errs.append(
                f"XhciShutdownLocked ordering violation: XhciRtsOffValid({rtsoff_pos}) "
                f"< WriteMmio64(intr0)({intr_pos}) < halted[i]=true({halted_pos}) required"
            )
    return errs


def check_gm_s18_01_02() -> list[str]:
    errs: list[str] = []
    xfer = read("kernel/drivers/usb/xhci_xfer.cpp")

    # gm:s18:01 pin: no unchecked AllocZeroPage( calls in xhci_xfer.cpp.
    if re.search(r"\bAllocZeroPage\s*\(", xfer):
        errs.append("xhci_xfer.cpp still calls unchecked AllocZeroPage(")

    if "ComputeTransferBytesLocked" not in xfer:
        errs.append("xhci_xfer.cpp missing ComputeTransferBytesLocked helper")

    checks = [
        (
            "bool BulkPollForDevice(",
            ("bulk_in_lock", "bulk_out_lock", "expected_gen", "ComputeTransferBytesLocked"),
        ),
        (
            "bool InterruptInPollForDevice(",
            ("evt_in_lock", "expected_gen", "ComputeTransferBytesLocked"),
        ),
        (
            "bool InterruptOutPollPinned(",
            ("int_out_lock", "expected_gen", "ComputeTransferBytesLocked"),
        ),
    ]
    for sig, needles in checks:
        body = extract_function(xfer, sig)
        for n in needles:
            if n not in body:
                errs.append(f"{sig} missing {n}")
        if "u32 trb_idx = 0;" in body:
            errs.append(f"{sig} still has silent trb_idx = 0 fallback")
    return errs


def check_policy_shield_snapshot() -> list[str]:
    errs: list[str] = []
    hdr = read("kernel/env/policy_shield.h")
    cpp = read("kernel/env/policy_shield.cpp")
    auto = read("kernel/env/autonomic.cpp")

    if "const ShieldConfig& ShieldConfigGet()" in hdr or "const ShieldConfig& ShieldConfigGet()" in cpp:
        errs.append("ShieldConfigGet still returns raw const ShieldConfig& reference")
    for sym in (
        "struct PolicyConfigSnapshot",
        "PolicyConfigPack(",
        "PolicyConfigUnpack(",
        "ShieldConfig ShieldConfigGet()",
        "PolicyConfigSnapshot PolicyConfigSnapshotGet()",
        "void PolicyConfigSet(",
    ):
        if sym not in hdr:
            errs.append(f"policy_shield.h missing {sym}")
    for sym in ("g_policy_packed", "PolicyConfigSnapshotGet()", "PolicyConfigSet("):
        if sym not in cpp:
            errs.append(f"policy_shield.cpp missing {sym}")
    if "constinit ShieldConfig g_shield_cfg" in cpp or "constinit PolicyMode g_policy_mode" in cpp:
        errs.append("policy_shield.cpp still defines unsynchronized g_shield_cfg/g_policy_mode globals")

    decide = extract_function(auto, "AutoActionSet PolicyDecide(")
    tick = extract_function(auto, "void AutonomicTick()")
    if "PolicyConfigSnapshotGet()" not in decide:
        errs.append("autonomic.cpp PolicyDecide does not consume PolicyConfigSnapshotGet()")
    if "PolicyConfigSnapshotGet()" not in tick:
        errs.append("autonomic.cpp AutonomicTick does not consume PolicyConfigSnapshotGet()")
    return errs


def main() -> int:
    groups = [
        ("gm:s18:00", check_gm_s18_00()),
        ("gm:s18:01+02", check_gm_s18_01_02()),
        ("policy_shield_snapshot", check_policy_shield_snapshot()),
    ]
    failed = 0
    for name, errs in groups:
        if errs:
            failed += 1
            for e in errs:
                print(f"FAIL [{name}]: {e}", file=sys.stderr)
        else:
            print(f"PASS [{name}]")
    if failed:
        print(f"test-xhci-dp-s18-contract: FAIL ({failed}/{len(groups)} groups failed)", file=sys.stderr)
        return 1
    print(f"test-xhci-dp-s18-contract: PASS ({len(groups)}/{len(groups)} groups)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
