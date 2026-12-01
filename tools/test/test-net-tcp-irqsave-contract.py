#!/usr/bin/env python3
"""Structural contract for IRQ-save spinlock hardening across kernel/net/.

Verifies that:
  1. Zero raw arch::Cli() / arch::Sti() calls remain anywhere in kernel/net/
     (TCP, TCP selftest, sockets, ARP, IPv4/IPv6, firewall, wireless, drsh).
  2. Core network spinlocks (g_sock_lock, g_tcb_lock, g_interface_lock,
     g_arp_lock) carry distinct canonical lockdep classes registered as
     LockKind::Spin in kernel/sync/lockdep.{h,cpp}.
  3. g_tcb_lock never spans sleeping/blocking calls, ARP resolution waits,
     buffer allocation, or serial/klog logging.
  4. tcp::Connect preserves local_port and revalidates LookupExact across its
     AllocTcbBuffers unlock window; ResetTcbStorage resets syn_backlog_count;
     tcp::Init re-checks g_initialised under g_tcb_lock.
  5. SocketConnect never nests g_tcb_lock inside g_sock_lock, and SocketAccept
     / SocketRecvDgram invoke WaitQueueBlockTimeout without raw Cli/Sti.
  6. The dangling-pointer 2-arg ArpLookup overload is retired from stack.{h,cpp}.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def mask_non_code(source: str) -> str:
    """Blank comments and string/char literals while preserving line structure."""
    masked = list(source)
    index = 0
    state = "code"
    quote = ""
    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if state == "code":
            if current == "/" and following == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "line"
                continue
            if current == "/" and following == "*":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "block"
                continue
            if current in ('"', "'"):
                quote = current
                masked[index] = " "
                index += 1
                state = "literal"
                continue
        elif state == "line":
            if current == "\n":
                state = "code"
            else:
                masked[index] = " "
            index += 1
            continue
        elif state == "block":
            if current == "*" and following == "/":
                masked[index] = masked[index + 1] = " "
                index += 2
                state = "code"
                continue
            if current != "\n":
                masked[index] = " "
            index += 1
            continue
        else:
            if current == "\\" and following:
                masked[index] = masked[index + 1] = " "
                index += 2
                continue
            masked[index] = " "
            index += 1
            if current == quote:
                state = "code"
            continue
        index += 1
    return "".join(masked)


def function_body(source: str, name: str) -> str:
    clean = mask_non_code(source)
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", clean):
        opening = clean.find("{", match.end())
        semicolon = clean.find(";", match.end())
        if opening < 0 or (semicolon >= 0 and semicolon < opening):
            continue
        depth = 0
        for position in range(opening, len(clean)):
            if clean[position] == "{":
                depth += 1
            elif clean[position] == "}":
                depth -= 1
                if depth == 0:
                    return clean[opening : position + 1]
    raise AssertionError(f"definition not found: {name}")


def lock_regions(source: str, lock: str) -> list[str]:
    clean = mask_non_code(source)
    acquire = re.compile(rf"SpinLockAcquire\(\s*(?:internal::)?{re.escape(lock)}\s*\)")
    release = re.compile(rf"SpinLockRelease\(\s*(?:internal::)?{re.escape(lock)}\s*,")
    regions: list[str] = []
    for match in acquire.finditer(clean):
        end = release.search(clean, match.end())
        if end is None:
            raise AssertionError(f"{lock} acquisition has no matching release")
        regions.append(clean[match.end() : end.start()])
    return regions


def ordered(body: str, *needles: str) -> None:
    position = -1
    for needle in needles:
        position = body.find(needle, position + 1)
        if position < 0:
            raise AssertionError(f"missing ordered token: {needle}")


class NetTcpIrqsaveContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lockdep_h = read("kernel/sync/lockdep.h")
        cls.lockdep_cpp = read("kernel/sync/lockdep.cpp")
        cls.tcp_cpp = read("kernel/net/tcp.cpp")
        cls.tcp_timer_cpp = read("kernel/net/tcp_timer.cpp")
        cls.tcp_segment_cpp = read("kernel/net/tcp_segment.cpp")
        cls.tcp_selftest_cpp = read("kernel/net/tcp_selftest.cpp")
        cls.socket_cpp = read("kernel/net/socket.cpp")
        cls.stack_h = read("kernel/net/stack.h")
        cls.stack_cpp = read("kernel/net/stack.cpp")

    def test_zero_raw_cli_sti_across_kernel_net(self) -> None:
        net_root = ROOT / "kernel/net"
        raw_irq = re.compile(r"\b(?:arch::)?(?:Cli|Sti)\s*\(")
        offenders: list[str] = []
        for path in sorted(net_root.rglob("*")):
            if path.suffix not in (".h", ".hpp", ".c", ".cpp"):
                continue
            clean = mask_non_code(path.read_text(encoding="utf-8"))
            for match in raw_irq.finditer(clean):
                lineno = clean.count("\n", 0, match.start()) + 1
                offenders.append(f"{path.relative_to(ROOT).as_posix()}:{lineno}: {match.group(0)}")
        self.assertEqual(offenders, [], "raw Cli/Sti found in kernel/net:\n" + "\n".join(offenders))

    def test_network_lockdep_classes_are_distinct_and_registered_as_spin(self) -> None:
        class_values: dict[str, int] = {}
        for name in (
            "kLockClassNetSocket",
            "kLockClassNetTcb",
            "kLockClassNetInterface",
            "kLockClassNetArp",
        ):
            match = re.search(rf"inline\s+constexpr\s+LockClass\s+{name}\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", self.lockdep_h)
            self.assertIsNotNone(match, f"missing {name} in lockdep.h")
            val = int(match.group(1), 0)
            self.assertGreater(val, 0, f"{name} must not be unclassified")
            class_values[name] = val
            self.assertRegex(
                self.lockdep_cpp,
                rf"LockdepRegisterClass\(\s*{name}\s*,\s*\"[^\"]+\"\s*,\s*LockKind::Spin\s*\)",
            )
        self.assertEqual(len(set(class_values.values())), len(class_values), "duplicate net lock class IDs")

        self.assertRegex(self.socket_cpp, r"SpinLock\s+g_sock_lock\s*=\s*\{[^}]*kLockClassNetSocket\s*\}")
        self.assertRegex(self.tcp_cpp, r"SpinLock\s+g_tcb_lock\s*=\s*\{[^}]*kLockClassNetTcb\s*\}")
        self.assertRegex(self.stack_cpp, r"SpinLock\s+g_interface_lock\s*=\s*\{[^}]*kLockClassNetInterface\s*\}")
        self.assertRegex(self.stack_cpp, r"SpinLock\s+g_arp_lock\s*=\s*\{[^}]*kLockClassNetArp\s*\}")

    def test_tcb_lock_never_covers_waits_allocs_or_logging(self) -> None:
        forbidden = (
            "SchedSleepTicks",
            "WaitQueueBlock",
            "WaitQueueBlockTimeout",
            "NetResolveIpv4Destination",
            "ArpResolveWithWait",
            "AllocTcbBuffers",
            "KLOG_",
            "SerialWrite",
            "EmitPass",
            "EmitFail",
            "KBP_PROBE",
        )
        for label, source in (
            ("tcp.cpp", self.tcp_cpp),
            ("tcp_timer.cpp", self.tcp_timer_cpp),
            ("tcp_selftest.cpp", self.tcp_selftest_cpp),
        ):
            regions = lock_regions(source, "g_tcb_lock")
            self.assertTrue(regions, f"expected g_tcb_lock regions in {label}")
            for region in regions:
                for token in forbidden:
                    self.assertNotIn(token, region, f"{token} held under g_tcb_lock in {label}")

    def test_tcp_connect_init_and_reset_smp_invariants(self) -> None:
        reset_body = function_body(self.tcp_cpp, "ResetTcbStorage")
        self.assertIn("t.syn_backlog_count = 0;", reset_body)

        connect_body = function_body(self.tcp_cpp, "Connect")
        ordered(
            connect_body,
            "t.initializing = true",
            "t.local_port = local_port",
            "SpinLockRelease(g_tcb_lock, flags)",
            "AllocTcbBuffers(t)",
            "flags = sync::SpinLockAcquire(g_tcb_lock)",
            "LookupExact(interface.binding, local_ip, local_port, dst_ip, dst_port)",
            "FreeTcbBuffers(t)",
        )

        init_body = function_body(self.tcp_timer_cpp, "Init")
        ordered(
            init_body,
            "RandomU64()",
            "SpinLockAcquire(internal::g_tcb_lock)",
            "if (internal::g_initialised)",
            "internal::g_initialised = true",
            "SpinLockRelease(internal::g_tcb_lock, flags)",
            "StartTimerTask()",
        )

    def test_tcp_selftest_uses_tcb_lock_and_dynamic_slots(self) -> None:
        for fn in ("TestIdEncodeDecode", "TestBucketRoundTrip", "TestSynBacklogAccounting", "TestReassembly"):
            body = function_body(self.tcp_selftest_cpp, fn)
            self.assertIn("g_tcb_lock", body, f"{fn} must serialize on g_tcb_lock")
            self.assertIn("AllocSlot()", body, f"{fn} must allocate free slots dynamically")
            self.assertNotRegex(body, r"g_tcbs\[\s*\d+\s*\]", f"{fn} must not clobber hardcoded g_tcbs slots")

        selftest_body = function_body(self.tcp_selftest_cpp, "SelfTest")
        self.assertNotIn("SpinLockAcquire", selftest_body)
        self.assertNotIn("SpinLockGuard", selftest_body)

    def test_socket_connect_does_not_nest_tcb_lock_inside_sock_lock(self) -> None:
        connect_body = function_body(self.socket_cpp, "SocketConnect")
        ordered(
            connect_body,
            "tcp::WaitConnected",
            "tcp::GetLocalEndpoint",
            "flags = sync::SpinLockAcquire(g_sock_lock)",
        )
        for region in lock_regions(self.socket_cpp, "g_sock_lock"):
            self.assertNotRegex(region, r"\btcp::\w+\s*\(", "g_sock_lock must not nest above g_tcb_lock")

    def test_legacy_pointer_arp_lookup_removed(self) -> None:
        self.assertIn("bool ArpLookup(u32 iface_index, Ipv4Address ip, ArpEntry* out_entry)", self.stack_h)
        self.assertNotIn("const ArpEntry* ArpLookup(", self.stack_h)
        self.assertNotIn("const ArpEntry* ArpLookup(", self.stack_cpp)
        self.assertNotRegex(self.stack_cpp, r"const\s+ArpEntry\s*\*\s*ArpLookupLocked\s*\(")


if __name__ == "__main__":
    unittest.main(verbosity=2)
