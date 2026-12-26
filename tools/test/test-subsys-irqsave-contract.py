#!/usr/bin/env python3
"""Structural contract for IRQ-save spinlock migration across kernel/subsystems/.

Verifies that:
  1. Zero raw arch::Cli() / arch::Sti() calls (or bare Cli()/Sti() aliases)
     remain in the 8 migrated subsystem TUs:
       - kernel/subsystems/win32/custom.cpp
       - kernel/subsystems/win32/waitaddr_syscall.cpp
       - kernel/subsystems/linux/extra_syscalls.cpp
       - kernel/subsystems/linux/signal_deliver.cpp
       - kernel/subsystems/linux/fanotify.cpp
       - kernel/subsystems/linux/inotify.cpp
       - kernel/subsystems/linux/pidfd_splice.cpp
       - kernel/subsystems/linux/syscall_async_io.cpp
  2. Newly migrated table/state locks (g_custom_lock, g_memfd_lock,
     g_signal_deliver_lock) are constinit IRQ-save sync::SpinLock instances.
  3. No spinlock region (SpinLockGuard or SpinLockAcquire..SpinLockRelease) in
     custom.cpp, extra_syscalls.cpp, or signal_deliver.cpp spans user copies,
     blocking waits, heap/frame allocations, serial/klog logging, or
     ProcessLinuxSignalRestorePending.
  4. The 5 WaitQueueWakeAll wake helpers rely on WaitQueueWakeAll's internal
     IRQ-save g_sched_lock instead of wrapping it in raw ReadRflags/Cli/Sti.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]

MIGRATED_SOURCES = (
    "kernel/subsystems/win32/custom.cpp",
    "kernel/subsystems/win32/waitaddr_syscall.cpp",
    "kernel/subsystems/linux/extra_syscalls.cpp",
    "kernel/subsystems/linux/signal_deliver.cpp",
    "kernel/subsystems/linux/fanotify.cpp",
    "kernel/subsystems/linux/inotify.cpp",
    "kernel/subsystems/linux/pidfd_splice.cpp",
    "kernel/subsystems/linux/syscall_async_io.cpp",
)


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    """Blank C/C++ comments and literals while preserving offsets and newlines."""
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for offset in range(begin, end):
            if masked[offset] not in "\r\n":
                masked[offset] = " "

    index = 0
    while index < len(source):
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            end = len(source) if end < 0 else end
            blank(index, end)
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            blank(index, end + 2)
            index = end + 2
            continue

        raw_prefix = next(
            (prefix for prefix in ('u8R"', 'uR"', 'UR"', 'LR"', 'R"') if source.startswith(prefix, index)),
            None,
        )
        if raw_prefix is not None:
            delimiter_begin = index + len(raw_prefix)
            opening = source.find("(", delimiter_begin, delimiter_begin + 17)
            if opening >= 0:
                delimiter = source[delimiter_begin:opening]
                if not re.search(r"[\s\\()]", delimiter):
                    terminator = ")" + delimiter + '"'
                    end = source.find(terminator, opening + 1)
                    if end < 0:
                        raise AssertionError("unterminated raw string literal")
                    blank(index, end + len(terminator))
                    index = end + len(terminator)
                    continue

        if (
            source[index] == "'"
            and index > 0
            and index + 1 < len(source)
            and source[index - 1].isalnum()
            and source[index + 1].isalnum()
        ):
            index += 1
            continue

        if source[index] in "\"'":
            quote = source[index]
            end = index + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == quote:
                    end += 1
                    break
                end += 1
            else:
                raise AssertionError("unterminated quoted literal")
            blank(index, end)
            index = end
            continue

        index += 1
    return "".join(masked)


def matching_delimiter(source: str, opening: int, left: str = "{", right: str = "}") -> int:
    if opening < 0 or source[opening] != left:
        raise AssertionError(f"missing opening delimiter {left!r}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == left:
            depth += 1
        elif source[index] == right:
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError(f"unterminated {left}{right} region")


def function_body(source: str, signature: str) -> str:
    clean = code_only(source)
    for match in re.finditer(signature + r"\s*\(", clean):
        opening_paren = clean.find("(", match.start())
        closing_paren = matching_delimiter(clean, opening_paren, "(", ")")
        opening_brace = clean.find("{", closing_paren + 1)
        declaration_end = clean.find(";", closing_paren + 1)
        if declaration_end >= 0 and (opening_brace < 0 or declaration_end < opening_brace):
            continue
        if opening_brace >= 0:
            closing_brace = matching_delimiter(clean, opening_brace)
            return clean[opening_brace + 1 : closing_brace]
    raise AssertionError(f"definition not found: {signature}")


def lock_regions(source: str, lock: str) -> list[str]:
    """Extract every critical section for `lock` (both Acquire/Release and SpinLockGuard)."""
    clean = code_only(source)
    regions: list[str] = []

    acquire = re.compile(rf"SpinLockAcquire\(\s*{re.escape(lock)}\s*\)")
    release = re.compile(rf"SpinLockRelease\(\s*{re.escape(lock)}\s*,")
    for match in acquire.finditer(clean):
        end = release.search(clean, match.end())
        if end is None:
            raise AssertionError(f"{lock} acquisition has no matching release")
        regions.append(clean[match.end() : end.start()])

    guard = re.compile(rf"SpinLockGuard\s+\w+\s*\(\s*{re.escape(lock)}\s*\)\s*;")
    for match in guard.finditer(clean):
        depth = 0
        closing = -1
        for pos in range(match.end(), len(clean)):
            if clean[pos] == "{":
                depth += 1
            elif clean[pos] == "}":
                if depth == 0:
                    closing = pos
                    break
                depth -= 1
        if closing < 0:
            raise AssertionError(f"{lock} SpinLockGuard has no enclosing block end")
        regions.append(clean[match.end() : closing])

    return regions


def ordered(body: str, *needles: str) -> None:
    cursor = -1
    for needle in needles:
        found = body.find(needle, cursor + 1)
        if found < 0:
            raise AssertionError(f"missing or out-of-order token: {needle}")
        cursor = found


class ParserHostileTests(unittest.TestCase):
    def test_comments_strings_raw_literals_and_digit_separators_are_masked(self) -> None:
        hostile = r'''
// arch::Cli();
/* arch::Sti(); */
const char* a = "Cli(); Sti();";
const char* b = R"tag(arch::Cli(); // } {)tag";
u64 ticks = 1'000'000ULL;
int live = 1;
'''
        visible = code_only(hostile)
        self.assertNotIn("Cli", visible)
        self.assertNotIn("Sti", visible)
        self.assertIn("1'000'000ULL", visible)
        self.assertIn("int live = 1", visible)

    def test_lock_regions_tracks_both_explicit_and_guard_scopes(self) -> None:
        sample = r"""
void F()
{
    {
        sync::SpinLockGuard g(g_test_lock);
        alpha();
    }
    SerialWrite("outside");
    auto flags = sync::SpinLockAcquire(g_test_lock);
    beta();
    sync::SpinLockRelease(g_test_lock, flags);
    SerialWrite("also outside");
}
"""
        regions = lock_regions(sample, "g_test_lock")
        self.assertEqual(len(regions), 2)
        self.assertIn("beta()", regions[0])
        self.assertNotIn("SerialWrite", regions[0])
        self.assertIn("alpha()", regions[1])
        self.assertNotIn("SerialWrite", regions[1])


class SubsystemIrqsaveContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = {rel: read(rel) for rel in MIGRATED_SOURCES}
        cls.custom_cpp = cls.sources["kernel/subsystems/win32/custom.cpp"]
        cls.waitaddr_cpp = cls.sources["kernel/subsystems/win32/waitaddr_syscall.cpp"]
        cls.extra_cpp = cls.sources["kernel/subsystems/linux/extra_syscalls.cpp"]
        cls.signal_cpp = cls.sources["kernel/subsystems/linux/signal_deliver.cpp"]
        cls.fanotify_cpp = cls.sources["kernel/subsystems/linux/fanotify.cpp"]
        cls.inotify_cpp = cls.sources["kernel/subsystems/linux/inotify.cpp"]
        cls.pidfd_cpp = cls.sources["kernel/subsystems/linux/pidfd_splice.cpp"]
        cls.async_cpp = cls.sources["kernel/subsystems/linux/syscall_async_io.cpp"]

    def test_zero_raw_cli_sti_across_migrated_subsystem_tus(self) -> None:
        raw_irq = re.compile(r"\b(?:(?:arch::)?(?:Cli|Sti)\s*\(|using\s+(?:::duetos::)?arch::(?:Cli|Sti)\b)")
        offenders: list[str] = []
        for rel, text in self.sources.items():
            clean = code_only(text)
            for match in raw_irq.finditer(clean):
                lineno = clean.count("\n", 0, match.start()) + 1
                offenders.append(f"{rel}:{lineno}: {match.group(0)}")
        self.assertEqual(offenders, [], "raw Cli/Sti found in migrated subsystem TUs:\n" + "\n".join(offenders))

    def test_migrated_locks_are_constinit_irqsave_spinlocks(self) -> None:
        for rel, lock_name in (
            ("kernel/subsystems/win32/custom.cpp", "g_custom_lock"),
            ("kernel/subsystems/linux/extra_syscalls.cpp", "g_memfd_lock"),
            ("kernel/subsystems/linux/signal_deliver.cpp", "g_signal_deliver_lock"),
        ):
            clean = code_only(self.sources[rel])
            with self.subTest(source=rel, lock=lock_name):
                self.assertRegex(
                    clean,
                    rf"constinit\s+(?:::duetos::)?sync::SpinLock\s+{re.escape(lock_name)}\s*=",
                )
                self.assertTrue(lock_regions(self.sources[rel], lock_name), f"no lock scopes found for {lock_name}")

    def test_migrated_spinlocks_never_span_user_copy_sleep_alloc_or_logging(self) -> None:
        forbidden = (
            "CopyFromUser",
            "CopyToUser",
            "CopyUserCString",
            "CopyStringFromUser",
            "WaitQueueBlock",
            "SchedSleepTicks",
            "KLOG_",
            "SerialWrite",
            "SerialWriteHex",
            "LogCycleSnapshot",
            "KBP_PROBE",
            "KMalloc",
            "KFree",
            "AllocateFrame",
            "AllocateUserFrame",
            "FreeFrame",
            "ProcessLinuxSignalRestorePending",
        )
        for rel, lock_name in (
            ("kernel/subsystems/win32/custom.cpp", "g_custom_lock"),
            ("kernel/subsystems/linux/extra_syscalls.cpp", "g_memfd_lock"),
            ("kernel/subsystems/linux/signal_deliver.cpp", "g_signal_deliver_lock"),
        ):
            regions = lock_regions(self.sources[rel], lock_name)
            self.assertTrue(regions, f"expected {lock_name} regions in {rel}")
            for idx, region in enumerate(regions):
                for token in forbidden:
                    with self.subTest(source=rel, lock=lock_name, region=idx, token=token):
                        self.assertNotIn(token, region, f"{token} held under {lock_name} in {rel}")

    def test_wake_helpers_delegate_irqsave_to_waitqueue_wake_all(self) -> None:
        checks = (
            ("kernel/subsystems/win32/waitaddr_syscall.cpp", r"void\s+DoWakeByAddress"),
            ("kernel/subsystems/linux/fanotify.cpp", r"void\s+WakeReadWaiters"),
            ("kernel/subsystems/linux/inotify.cpp", r"void\s+WakeReadWaiters"),
            ("kernel/subsystems/linux/pidfd_splice.cpp", r"void\s+LinuxPollEventWake"),
            ("kernel/subsystems/linux/syscall_async_io.cpp", r"void\s+WakeQueuePreservingInterrupts"),
        )
        for rel, sig in checks:
            body = function_body(self.sources[rel], sig)
            with self.subTest(source=rel, signature=sig):
                self.assertIn("WaitQueueWakeAll(", body)
                self.assertNotIn("ReadRflags", body)
                self.assertNotIn("Cli(", body)
                self.assertNotIn("Sti(", body)

    def test_custom_smp_invariants(self) -> None:
        syscall_entry = function_body(self.custom_cpp, r"void\s+OnSyscallEntry")
        self.assertIn("SpinLockGuard", syscall_entry)
        self.assertIn("g_custom_lock", syscall_entry)

        wait_start = function_body(self.custom_cpp, r"bool\s+OnMutexWaitStart")
        ordered(
            wait_start,
            "CurrentTaskId()",
            "SpinLockAcquire(g_custom_lock)",
            "DetectCycle(me_tid)",
            "SnapshotCycleLocked",
            "SpinLockRelease(g_custom_lock",
            "LogCycleSnapshot",
        )

        cleanup = function_body(self.custom_cpp, r"void\s+CleanupProcess")
        ordered(cleanup, "SpinLockGuard", "g_custom_lock", "g_wait_graph", "KFree(s)")

        do_custom = function_body(self.custom_cpp, r"void\s+DoCustom")
        ordered(
            do_custom,
            "kOpGetErrorProvenance",
            "SpinLockAcquire(g_custom_lock)",
            "copy = s->error",
            "SpinLockRelease(g_custom_lock",
            "CopyToUser",
        )

    def test_memfd_and_signal_deliver_unlock_before_alloc_copy_and_wake(self) -> None:
        memfd_alloc = function_body(self.extra_cpp, r"i32\s+MemfdAlloc")
        ordered(memfd_alloc, "SpinLockGuard", "g_memfd_lock", "KMalloc", "AllocateUserFrame", "g_memfd_lock")

        memfd_release = function_body(self.extra_cpp, r"void\s+MemfdRelease")
        ordered(memfd_release, "SpinLockGuard", "g_memfd_lock", "FreeFrame", "KFree")

        # Since the waves 3-25 Linux deferred lane (per-signal siginfo queue),
        # a claimed instance is re-published by UnclaimSignal on a failed
        # delivery and a still-queued sibling's bit by RestorePending. Both
        # wake signalfd readers, so both must run with g_signal_deliver_lock
        # dropped: RestorePending right after the select section, and every
        # rollback's UnclaimSignal after its rollback section is released.
        deliver = function_body(self.signal_cpp, r"bool\s+LinuxSignalCheckAndDeliver")
        ordered(
            deliver,
            "SpinLockAcquire(g_signal_deliver_lock)",
            "PickEligible",
            "SpinLockRelease(g_signal_deliver_lock",
            "ProcessLinuxSignalRestorePending",
            "CopyToUser",
            "SpinLockAcquire(g_signal_deliver_lock)",
            "SpinLockRelease(g_signal_deliver_lock",
            "UnclaimSignal(p, claimed)",
        )
        self.assertEqual(1, deliver.count("ProcessLinuxSignalRestorePending"))
        unclaims = [m.start() for m in re.finditer(r"UnclaimSignal\(p, claimed\)", deliver)]
        self.assertTrue(unclaims)
        for pos in unclaims:
            before = deliver[:pos]
            self.assertGreater(
                before.rfind("SpinLockRelease(g_signal_deliver_lock"),
                before.rfind("SpinLockAcquire(g_signal_deliver_lock)"),
                "UnclaimSignal must run with g_signal_deliver_lock released",
            )
        unclaim = function_body(self.signal_cpp, r"void\s+LinuxUnclaimSignal")
        self.assertIn("ProcessLinuxSignalUnclaim", unclaim)
        self.assertNotIn("g_signal_deliver_lock", unclaim)

        restore = function_body(self.signal_cpp, r"bool\s+LinuxSignalRestoreFrame")
        # The frame is found from the user rsp, so nothing needs the lock before
        # the user copies; every copy is done when the lock is taken.
        self.assertNotIn("CopyFromUser", restore[restore.index("SpinLockAcquire(g_signal_deliver_lock)") :])
        ordered(
            restore,
            "CopyFromUser",
            "SpinLockAcquire(g_signal_deliver_lock)",
            "SchedLinuxSigBlockedStore(",
            "SpinLockRelease(g_signal_deliver_lock",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
