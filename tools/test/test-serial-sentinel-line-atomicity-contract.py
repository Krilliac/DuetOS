#!/usr/bin/env python3
"""Contract: CI-grepped serial lines are emitted atomically.

CI run 49286388108 (PR #495, ring3 4 vCPU) failed with
"missing_completion" although the kernel reached the end of the smoke
profile. The BSP timer IRQ wrote "[tick-irq] g_ticks=" with one lock
acquisition, a peer CPU then printed the whole boot report, and the
BSP's hex tail landed in front of the completion sentinel:
"0x0000000000000dac[smoke] profile=ring3 complete". The strict verifier
matches the sentinel anchored, so the boot was rejected.

This test pins the three halves of the fix:
  * the [tick-irq] heartbeat is one SerialLineGuard scope;
  * the smoke progress lines are guarded too;
  * the completion sentinel starts with "\\n" inside its guard, so a
    partial line from any other unguarded writer cannot prefix it.

It also pins the [net/tcp-selftest] verdict lines (three writes each) as
guarded: CI job 156111096176 logged
"[net/tcp-selftest] PASS ([env/sci] PWRBTN_STS latched", the SCI handler's
power-button sentinel written into the middle of an unguarded verdict line,
and env-powerbtn-smoke.sh (then anchored at line start) missed it.

Each pinned line must also keep its guard open through the line's first
newline-terminated write, so a scope closed mid-line fails here too. The
aarch64 table pins the multi-write lines qemu-aarch64-smoke.sh greps across
write boundaries (e.g. "[smp] ${SMP} CPUs online"). Lines printed after
SerialEnterPanicMode (hw/panic.cpp) are not pinned: the console lock is
bypassed in panic mode, so a guard there is a no-op.
"""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GUARD = "SerialLineGuard "
# A guard further above than this is some other block, not this line's.
MAX_GUARD_DISTANCE = 400


def assert_scope_open(case: unittest.TestCase, text: str, guard: int, end: int, what: str) -> None:
    """No net closing brace between the guard declaration at `guard` and `end`."""
    depth = 0
    for ch in text[guard:end]:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            case.assertGreaterEqual(depth, 0, f"guard scope closes before {what}")


def assert_site_guarded(case: unittest.TestCase, text: str, pos: int, needle: str) -> None:
    """The write at `pos` and the line's first "\\n" write after it share one open guard scope."""
    guard = text.rfind(GUARD, 0, pos)
    case.assertNotEqual(-1, guard, f"no SerialLineGuard before {needle!r}")
    case.assertLessEqual(pos - guard, MAX_GUARD_DISTANCE, f"nearest guard is too far above {needle!r}")
    assert_scope_open(case, text, guard, pos, repr(needle))
    # The line ends at the first newline escape in a literal after the
    # first write; the guard must still be open there.
    newline = text.find("\\n", pos)
    case.assertNotEqual(-1, newline, f"no newline-terminated write after {needle!r}")
    assert_scope_open(case, text, guard, newline, f"the newline that ends {needle!r}")


def assert_guarded(case: unittest.TestCase, text: str, needle: str) -> None:
    """`needle` must sit inside a SerialLineGuard scope opened just before it."""
    pos = text.find(needle)
    case.assertNotEqual(-1, pos, f"{needle!r} not found")
    case.assertEqual(-1, text.find(needle, pos + 1), f"{needle!r} must appear once")
    assert_site_guarded(case, text, pos, needle)


def assert_every_occurrence_guarded(case: unittest.TestCase, text: str, needle: str, expected: int) -> None:
    """Every emit site of `needle` (exactly `expected` of them) is in an open guard scope."""
    positions = []
    pos = text.find(needle)
    while pos != -1:
        positions.append(pos)
        pos = text.find(needle, pos + 1)
    case.assertEqual(expected, len(positions), f"{needle!r}: expected {expected} emit site(s)")
    for pos in positions:
        assert_site_guarded(case, text, pos, needle)


# (file, first write of the line, number of emit sites). Each line is built
# from several Serial* writes and a CI check (iommu-smoke.sh,
# iommu-bridge-alias-smoke.sh, ctest-boot-smoke.sh,
# installer-uefi-boot-smoke.sh, duet-term-live-smoke.sh, diff-boot-smoke.sh)
# matches it whole, so a task interleaving between the writes breaks the match.
MULTI_WRITE_SENTINELS = (
    ("kernel/drivers/gpu/gpu.cpp", 'arch::SerialWrite("[gpu-probe] vid=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] DuetOS build flavor: ");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] safety-policy safe=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] karl=seed=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] cmdline: \\"");', 1),
    # LogDmaRefusal's body: every "domain create FAILED" / "domain REFUSED" /
    # "alias domain create FAILED" line is emitted here (pinned by
    # test_iommu_refusal_lines_go_through_the_guarded_helper).
    ("kernel/drivers/iommu/iommu.cpp", "arch::SerialWrite(what);", 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] domain bdf=");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] alias bdf=");', 1),
    (
        "kernel/drivers/iommu/iommu.cpp",
        'arch::SerialWrite("[iommu] legacy-identity alias REFUSED (untrusted bridge topology) bdf=");',
        1,
    ),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite(ar.has_value() ? "[iommu] legacy-identity alias="', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] legacy-identity devices=");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite(r.has_value() ? "[iommu] legacy-identity bdf="', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] DMA fault vendor=");', 1),
    ("kernel/drivers/storage/ahci.cpp", "arch::SerialWrite(verdict);", 1),
    ("kernel/drivers/iommu/vtd.cpp", 'arch::SerialWrite("[vtd] iommu[");\n        SerialWriteDec(idx);', 1),
    ("kernel/drivers/iommu/vtd.cpp", 'arch::SerialWrite("[vtd] intremap ioapic id=");', 2),
    ("kernel/drivers/iommu/ivrs.cpp", 'arch::SerialWrite("[ivrs] ivhd[");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] intremap ioapic id=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq armed vector=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq delivered vector=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq drained fault records=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] registered name=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] unregistered name=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] reattached name=");', 1),
    ("kernel/security/auth.cpp", 'duetos::arch::SerialWrite("[auth] first-boot admin one-time password: ");', 1),
    ("kernel/diag/introspect.cpp", '::duetos::arch::SerialWrite("[smoke] introspect=ok prior_present=");', 1),
    ("kernel/diag/kpath_selftest.cpp", '::duetos::arch::SerialWrite("[smoke] kpath=ok sites=");', 1),
    ("kernel/test/smoke_profile.cpp", 'arch::SerialWrite("[smoke] entered SleepAndExit profile=");', 1),
    ("kernel/test/smoke_profile.cpp", 'arch::SerialWrite("[smoke] sched stats at entry: live=");', 1),
    ("kernel/diag/runtime_checker.cpp", 'arch::SerialWrite("[health] baseline cr0=");', 1),
    ("kernel/fs/vfs.cpp", 'arch::SerialWrite("[fs/vfs] cross-mount self-test using mount=\\"");', 1),
)

# aarch64: qemu-aarch64-smoke.sh NEEDLES that span more than one ConsoleWrite*
# call (hw/console.cpp SerialLineGuard holds the console lock across them).
AARCH64_MULTI_WRITE_SENTINELS = (
    ("kernel/arch/aarch64/hw/smp.cpp", 'ConsoleWrite("[smp] ");', 1),
    ("kernel/arch/aarch64/hw/smp.cpp", 'ConsoleWrite(ok ? "[smp] spinlock contention PASS: "', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite(ok ? "[heap] per-class locks PASS: "', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite("[heap] selftest PASS: ");', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite(ok ? "[spinlock] selftest PASS: "', 1),
    ("kernel/arch/aarch64/hw/fpsimd.cpp", 'ConsoleWrite(ok ? "[fpsimd] lazy FP PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[sched] balance PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[kstack] selftest PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[sched] " : "[sched] FAIL: ");', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(set && back == target ? "[gic] SPI "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(ok0 ? "[virtio-blk] sector 0 read OK: \\""', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(ok ? "[virtio-blk] IRQ-driven multi-sector PASS: "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(qd_ok ? "[virtio-blk] queue depth 8 PASS: "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(negotiated && has_mac ? "[virtio-net] MAC "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(got ? "[virtio-net] ARP reply: 10.0.2.2 is-at "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite("[virtio-net] DHCP ACK: leased ");', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(echo_ok ? "[virtio-net] ICMP echo reply from 10.0.2.2: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(good_ok ? "[el0] user program printed \\""', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(bad_ok ? "[el0] pid "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] ELF /init ran: \\""', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] ASID rollover PASS: generation "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(mt_ok ? "[el0] multithreaded PASS: /bin/proctest pid "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(fx_ok ? "[el0] fork/exec/wait PASS: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(clean ? "[el0] process teardown PASS: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] exec vs exiting sibling PASS: "', 1),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite(ok ? "[virtio-pci] rng virtqueue PASS: "', 1),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite(" virtio-pci ");', 1),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite(" class ");', 1),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite("[pci] bus ");', 1),
    ("kernel/arch/aarch64/hw/its.cpp", 'ConsoleWrite("[its] GICv3 ITS up: device table ");', 1),
    ("kernel/arch/aarch64/hw/nmi.cpp", 'ConsoleWrite(ok ? "[nmi] pseudo-NMI PASS: SGI "', 1),
    ("kernel/arch/aarch64/hw/main.cpp", 'ConsoleWrite("[panic-test] duetos.panic_test: panicking on CPU ");', 1),
)


class GuardScopeCheckSelfTest(unittest.TestCase):
    """The checker itself: a guard closed mid-line must be rejected."""

    def test_guard_closed_before_newline_is_rejected(self) -> None:
        text = (
            '{\n    arch::SerialLineGuard line;\n    SerialWrite("[x] a=");\n    SerialWriteHex(1);\n}\n'
            'SerialWrite("\\n");\n'
        )
        with self.assertRaises(AssertionError):
            assert_guarded(self, text, 'SerialWrite("[x] a=");')

    def test_guard_held_through_newline_is_accepted(self) -> None:
        text = (
            '{\n    arch::SerialLineGuard line;\n    SerialWrite("[x] a=");\n    SerialWriteHex(1);\n'
            '    SerialWrite("\\n");\n}\n'
        )
        assert_guarded(self, text, 'SerialWrite("[x] a=");')


class SerialSentinelLineAtomicityContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.timer = (ROOT / "kernel/arch/x86_64/timer.cpp").read_text(encoding="utf-8")
        cls.smoke = (ROOT / "kernel/test/smoke_profile.cpp").read_text(encoding="utf-8")
        cls.tcp_selftest = (ROOT / "kernel/net/tcp_selftest.cpp").read_text(encoding="utf-8")

    def test_tick_irq_heartbeat_is_one_guarded_line(self) -> None:
        assert_guarded(self, self.timer, 'SerialWrite("[tick-irq] g_ticks=");')

    def test_smoke_progress_lines_are_guarded(self) -> None:
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] sleeping ticks=");')
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] tick=");')

    def test_tcp_selftest_verdict_lines_are_guarded(self) -> None:
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] PASS (");')
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] FAIL (");')

    def test_completion_sentinel_starts_a_fresh_line_under_its_guard(self) -> None:
        needle = 'arch::SerialWrite("\\n[smoke] profile=");'
        assert_guarded(self, self.smoke, needle)
        tail = self.smoke[self.smoke.find(needle) :]
        exit_pos = tail.find("arch::TestExit(0x10);")
        self.assertNotEqual(-1, exit_pos, "TestExit must follow the sentinel")
        # TestExit stays inside the same guard (no scope close before it).
        self.assertEqual(-1, tail[:exit_pos].find("}"), "guard must be held through TestExit")

    def test_iommu_refusal_lines_go_through_the_guarded_helper(self) -> None:
        """iommu-smoke.sh greps these whole; LogDmaRefusal writes them under one guard."""
        text = (ROOT / "kernel/drivers/iommu/iommu.cpp").read_text(encoding="utf-8")
        helper = text.find("void LogDmaRefusal(const char* what,")
        self.assertNotEqual(-1, helper, "LogDmaRefusal not found")
        for literal in (
            '"[iommu] domain create FAILED bdf="',
            '"[iommu] alias domain create FAILED bdf="',
            '"[iommu] domain REFUSED (PCI rescan in flight) bdf="',
            '"[iommu] domain REFUSED (untrusted bridge topology) bdf="',
            '"[iommu] domain REFUSED (requester id shared with another function) bdf="',
        ):
            with self.subTest(literal=literal):
                pos = text.find(literal)
                self.assertNotEqual(-1, pos, f"{literal} not found")
                self.assertEqual(-1, text.find(literal, pos + 1), f"{literal} must appear once")
                call = text.rfind("LogDmaRefusal(", 0, pos)
                self.assertGreater(call, helper, f"{literal} is not an argument of a LogDmaRefusal call")
                self.assertEqual(-1, text.find(";", call, pos), f"{literal} is not an argument of LogDmaRefusal")

    def test_multi_write_ci_sentinels_are_guarded(self) -> None:
        for rel, needle, count in MULTI_WRITE_SENTINELS + AARCH64_MULTI_WRITE_SENTINELS:
            with self.subTest(file=rel, needle=needle):
                text = (ROOT / rel).read_text(encoding="utf-8")
                assert_every_occurrence_guarded(self, text, needle, count)


if __name__ == "__main__":
    unittest.main()
