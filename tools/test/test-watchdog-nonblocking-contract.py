#!/usr/bin/env python3
"""Contract: storage can neither block the heartbeat nor silence the hung-task detector.

WHY
    HungTaskTick() runs on its own task, `khungtask` (HungTaskWatchMain in
    kernel/diag/heartbeat.cpp), which only sleeps and ticks. The heartbeat
    reads block devices (boot-slot record, boot-sector health scan), and a
    read that never returns must not stop the detector that reports it.

    The heartbeat itself must still not wait on the volume lock: it also
    confirms the boot slot and runs the health scans.

    On 2026-08-03 the detector still ran from the heartbeat beat, and that happened. A FAT32 write wedged while holding the
    volume lock; the heartbeat then blocked acquiring it inside
    PersistBootSlotState and emitted its last beat at t=18231ms. The boot ran
    to t=473480ms — 455 seconds with no heartbeat — so the hung-task detector
    never ran again, a task hung for 459 s produced ZERO hung-task warnings,
    and the failure reached CI as an opaque `qemu_timeout` on a rotating set
    of smoke profiles.

    A watchdog the watched subsystem can block is not a watchdog. Bounded
    acquires cover the lock; only a separate task covers a device read that
    never completes.

    The same applies to KPathPersistFlush, which runs between the smoke
    profile's sleep and the "[smoke] profile=<name> complete" sentinel that
    authorises QEMU exit: a diagnostic TSV must never gate that sentinel.

    Pins the invariant, not the wording: the detector has its own task with no
    filesystem or block call in it, and both diagnostic writers acquire the
    volume lock with a bound and SKIP on failure rather than falling through
    into blocking Fat32 calls.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEARTBEAT = (ROOT / "kernel/diag/heartbeat.cpp").read_text(encoding="utf-8")
KPATH = (ROOT / "kernel/diag/kpath_persist.cpp").read_text(encoding="utf-8")
FAT32_H = (ROOT / "kernel/fs/fat32.h").read_text(encoding="utf-8")
FAT32_C = (ROOT / "kernel/fs/fat32.cpp").read_text(encoding="utf-8")
INSTALLER_C = (ROOT / "kernel/fs/installer.cpp").read_text(encoding="utf-8")
HUNG_TASK_C = (ROOT / "kernel/diag/hung_task.cpp").read_text(encoding="utf-8")
BSOD_C = (ROOT / "kernel/diag/bsod.cpp").read_text(encoding="utf-8")

COMMENT_RE = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)


def strip_comments(src: str) -> str:
    """Remove C/C++ line and block comments while preserving line structure."""
    return COMMENT_RE.sub("", src)


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


def clean_body(src: str, signature: str) -> str:
    return strip_comments(body(src, signature))


def validate_try_acquire_esp(fn_code: str) -> None:
    """Verify Fat32TryAcquireEspVolume bounds the actual ESP slot and pairs every error return with unlock."""
    code = strip_comments(fn_code)
    if re.search(r"\bMutexLock\s*\(", code) or re.search(r"\.lock\s*\(", code):
        raise AssertionError("Fat32TryAcquireEspVolume must not fall back to a blocking lock")
    m_null = re.search(r"if\s*\(\s*out_vol\s*==\s*nullptr\s*\)\s*return\s+Fat32TryStatus::None\s*;", code)
    m_begin = re.search(r"BeginBestEffortSlot\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,", code)
    if not m_begin:
        raise AssertionError("Fat32TryAcquireEspVolume must call BeginBestEffortSlot(<slot_var>, ...), not a literal")
    slot_arg = m_begin.group(1)
    if slot_arg in ("0", "0u", "0U"):
        raise AssertionError("Fat32TryAcquireEspVolume must acquire snap.esp.slot, never hardcoded slot 0")
    if not m_null or m_null.start() >= m_begin.start():
        raise AssertionError("Fat32TryAcquireEspVolume must reject out_vol == nullptr before BeginBestEffortSlot")
    if slot_arg != "snap.esp.slot":
        assign_pat = rf"\b{re.escape(slot_arg)}\s*=\s*snap\.esp\.slot\s*;"
        m_assign = re.search(assign_pat, code)
        if not m_assign or m_assign.start() >= m_begin.start():
            raise AssertionError(f"slot argument '{slot_arg}' must be loaded from snap.esp.slot before acquire")

    # Every non-Ok return AFTER BeginBestEffortSlot succeeds (excluding the
    # immediate Busy return for a failed acquire) must directly follow its own
    # EndBestEffortSlot(slot_arg) inside the same block so no error branch can
    # leak the acquired slot mutex.
    m_busy_ret = re.search(r"return\s+Fat32TryStatus::Busy\s*;", code[m_begin.end() :])
    if not m_busy_ret:
        raise AssertionError("Fat32TryAcquireEspVolume must return Fat32TryStatus::Busy when acquire fails")
    post_acquire = code[m_begin.end() + m_busy_ret.end() :]
    err_returns = list(re.finditer(r"return\s+Fat32TryStatus::(None|ReadOnly)\s*;", post_acquire))
    if len(err_returns) < 3:
        raise AssertionError("Fat32TryAcquireEspVolume must keep post-acquire occupancy/identity/RO checks")
    unlock_pat = re.compile(rf"EndBestEffortSlot\s*\(\s*{re.escape(slot_arg)}\s*\)\s*;\s*$")
    for m_ret in err_returns:
        # Look back to the enclosing `{` (or previous `;` outside EndBestEffortSlot)
        prefix = post_acquire[: m_ret.start()]
        last_brace = prefix.rfind("{")
        stmt_window = prefix[last_brace + 1 :] if last_brace >= 0 else prefix
        if not unlock_pat.search(stmt_window):
            raise AssertionError(
                f"post-acquire error return '{m_ret.group(0)}' is missing an immediately preceding EndBestEffortSlot({slot_arg})"
            )


def _assert_busy_returns_false(code: str, fn_name: str) -> None:
    busy_branch = re.search(
        r"if\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*==\s*(?:::duetos::fs::fat32::)?Fat32TryStatus::Busy\s*\)\s*"
        r"(?:\{[^{}]*?\breturn\s+false\s*;\s*\}|\breturn\s+false\s*;)",
        code,
        re.DOTALL,
    )
    if not busy_branch:
        raise AssertionError(f"{fn_name} must bind Fat32TryStatus::Busy directly to `return false;`")


def validate_boot_slot_step(fn_code: str) -> None:
    """Verify BootSlotStep uses bounded ESP acquire + paired release and no unbounded helpers."""
    code = strip_comments(fn_code)
    for forbidden in ("FindBootSlotVolume", "Fat32EspVolume", "Fat32VolumeIsReadOnly", "Fat32BeginBestEffort"):
        if re.search(rf"\b{forbidden}\s*\(", code):
            raise AssertionError(f"BootSlotStep must not call {forbidden}()")
    m_try = re.search(r"\bFat32TryAcquireEspVolume\s*\(", code)
    if not m_try:
        raise AssertionError("BootSlotStep must acquire ESP via Fat32TryAcquireEspVolume")
    if not re.search(r"\bFat32EndBestEffortForVolume\s*\(", code):
        raise AssertionError("BootSlotStep must release ESP via Fat32EndBestEffortForVolume")
    m_trans = re.search(r"\bBootSlotTransition\s*\(", code)
    if not m_trans or m_try.start() >= m_trans.start():
        raise AssertionError("BootSlotStep must acquire ESP before BootSlotTransition")
    between = code[m_try.start() : m_trans.start()]
    _assert_busy_returns_false(between, "BootSlotStep")


def validate_no_volume_handled(fn_code: str) -> None:
    """Verify BootSlotNoVolumeHandled is bounded and releases an Ok ESP acquisition."""
    code = strip_comments(fn_code)
    for forbidden in ("BootSlotLayoutPresent", "Fat32EspVolume", "Fat32VolumeIsReadOnly", "FindBootSlotVolume"):
        if re.search(rf"\b{forbidden}\s*\(", code):
            raise AssertionError(f"BootSlotNoVolumeHandled must not call {forbidden}()")
    m_try = re.search(r"\bFat32TryAcquireEspVolume\s*\(", code)
    m_scan = re.search(r"\bBootSlotLayoutPresentBestEffort\s*\(", code)
    if not m_try or not m_scan or m_try.start() >= m_scan.start():
        raise AssertionError("BootSlotNoVolumeHandled must call Fat32TryAcquireEspVolume then BootSlotLayoutPresentBestEffort")
    between = code[m_try.start() : m_scan.start()]
    _assert_busy_returns_false(between, "BootSlotNoVolumeHandled")
    ok_branch = re.search(
        r"if\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*==\s*(?:::duetos::fs::fat32::)?Fat32TryStatus::Ok\s*\)\s*"
        r"\{[^{}]*?\bFat32EndBestEffortForVolume\s*\([^)]*\)\s*;[^{}]*?\}",
        between,
        re.DOTALL,
    )
    if not ok_branch:
        raise AssertionError("BootSlotNoVolumeHandled must bind Fat32TryStatus::Ok directly to Fat32EndBestEffortForVolume")


def validate_hung_task_watch(heartbeat_src: str, hung_task_src: str) -> None:
    """Verify HungTaskTick runs on khungtask only, and nothing on that path can wait on storage."""
    beat = clean_body(heartbeat_src, "[[noreturn]] void HeartbeatMain(")
    if re.search(r"\bHungTaskTick\b", beat):
        raise AssertionError("HeartbeatMain must not call HungTaskTick: a stuck block read would silence it")

    if re.search(r"\bWatchdogPet\b", beat):
        raise AssertionError("HeartbeatMain must not reload the watchdog: a stuck block read would reset the machine")

    watch = clean_body(heartbeat_src, "[[noreturn]] void HungTaskWatchMain(")
    watch = watch[watch.index("{") :]
    calls = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", watch)) - {"for", "while", "if"}
    # An allow-list: any other call could reach a filesystem or block device.
    # WatchdogPet writes one register of the chipset watchdog.
    if calls != {"SchedSleepTicks", "HungTaskTick", "WatchdogPet"}:
        raise AssertionError(
            f"HungTaskWatchMain must only sleep, call HungTaskTick and reload the watchdog, found {sorted(calls)}"
        )

    start = clean_body(heartbeat_src, "void StartHeartbeatThread()")
    if not re.search(r'\bSchedCreate\s*\(\s*&HungTaskWatchMain\s*,[^;]*"khungtask"', start):
        raise AssertionError("StartHeartbeatThread must spawn khungtask running HungTaskWatchMain")

    detector = strip_comments(hung_task_src)
    fs_calls = set(re.findall(r"\b(Fat32\w*|BlockDevice\w*)\s*\(", detector))
    # Fat32DriverLockOwner is a seqlock read used to name the lock holder.
    if fs_calls - {"Fat32DriverLockOwner"}:
        raise AssertionError(f"the detector must not call into storage, found {sorted(fs_calls)}")


class HungTaskWatchIsIndependent(unittest.TestCase):
    def test_detector_has_its_own_task_off_the_heartbeat(self) -> None:
        validate_hung_task_watch(HEARTBEAT, HUNG_TASK_C)


class PanicScreenReturns(unittest.TestCase):
    """BsodRender once ended in the wait for a key. Everything the panic path
    does after it (exit code of a smoke run, panic_wait=gdb, the chipset
    watchdog's countdown) was dead code on every machine with a screen:
    `watchdog-smoke.sh panic` stayed at '[bsod] rendered' for good."""

    def test_painting_the_screen_does_not_wait(self) -> None:
        paint = clean_body(BSOD_C, "void BsodRender(")
        self.assertIn("FramebufferPresent", paint)
        self.assertNotRegex(paint, r"\bWaitForKey\w*\s*\(|\bfor\s*\(\s*;\s*;\s*\)|\bwhile\s*\(\s*(?:true|1)\s*\)")

    def test_the_wait_for_a_key_is_a_step_of_its_own(self) -> None:
        self.assertRegex(clean_body(BSOD_C, "void BsodWaitForKey()"), r"\bWaitForKeyAndReset\s*\(")


class BestEffortApiExists(unittest.TestCase):
    def test_bounded_acquire_is_declared(self) -> None:
        hdr = strip_comments(FAT32_H)
        for sym in (
            "Fat32BeginBestEffort",
            "Fat32EndBestEffort",
            "Fat32BeginBestEffortForVolume",
            "Fat32EndBestEffortForVolume",
            "Fat32TryAcquireEspVolume",
        ):
            self.assertRegex(hdr, rf"\b{sym}\s*\(")

    def test_acquire_is_actually_bounded(self) -> None:
        for sig in ("bool Fat32BeginBestEffort(", "bool Fat32BeginBestEffortForVolume("):
            with self.subTest(signature=sig):
                wrapper = clean_body(FAT32_C, sig)
                self.assertRegex(wrapper, r"\bBeginBestEffortSlot\s*\(")
                self.assertNotRegex(wrapper, r"\bMutexLock\s*\(",
                                    "must not fall back to a blocking acquire")
                self.assertNotRegex(wrapper, r"\.lock\s*\(",
                                    "host-test path must not fall back to a blocking lock")

        validate_try_acquire_esp(body(FAT32_C, "Fat32TryStatus Fat32TryAcquireEspVolume("))

        helper = clean_body(FAT32_C, "bool BeginBestEffortSlot(")
        self.assertRegex(helper, r"\bMutexLockTimed\s*\(",
                         "an unbounded MutexLock here would defeat the whole point")
        self.assertRegex(helper, r"\.try_lock\s*\(",
                         "host-test path must also use a non-blocking try_lock")
        self.assertNotRegex(helper, r"\bMutexLock\s*\(",
                            "must not fall back to a blocking acquire")
        self.assertNotRegex(helper, r"\.lock\s*\(",
                            "host-test path must not fall back to a blocking lock")

        probe = clean_body(INSTALLER_C, "bool BootSlotLayoutPresentBestEffort(")
        self.assertRegex(probe, r"\bFat32BeginBestEffortForVolume\s*\(")
        self.assertRegex(probe, r"\bFat32EndBestEffortForVolume\s*\(")
        self.assertRegex(probe, r"\breturn\s+false\s*;",
                         "contended volume scan must bail out, never block")
        self.assertNotRegex(probe, r"\bMutexLock\s*\(",
                            "must not fall back to a blocking acquire")

    def test_result_cannot_be_silently_ignored(self) -> None:
        hdr = strip_comments(FAT32_H)
        for decl in (
            r"\[\[\s*nodiscard\s*\]\]\s+bool\s+Fat32BeginBestEffort\s*\(",
            r"\[\[\s*nodiscard\s*\]\]\s+bool\s+Fat32BeginBestEffortForVolume\s*\(",
            r"\[\[\s*nodiscard\s*\]\]\s+Fat32TryStatus\s+Fat32TryAcquireEspVolume\s*\(",
        ):
            self.assertRegex(hdr, decl,
                             "ignoring a best-effort acquire result would fall through into blocking calls")

    def test_reentrant_call_is_refused(self) -> None:
        # Re-entering would make the paired End release a lock an outer
        # scope still owns.
        for sig in (
            "bool Fat32BeginBestEffort(",
            "bool Fat32BeginBestEffortForVolume(",
            "Fat32TryStatus Fat32TryAcquireEspVolume(",
        ):
            with self.subTest(signature=sig):
                self.assertRegex(clean_body(FAT32_C, sig), r"\bBeginBestEffortSlot\s*\(")

        helper = clean_body(FAT32_C, "bool BeginBestEffortSlot(")
        self.assertIn("AtomicLoadAcquire(&state.mutex.owner) == me", helper)
        self.assertLess(
            helper.index("AtomicLoadAcquire(&state.mutex.owner) == me"),
            helper.index("MutexLockTimed"),
            "kernel reentrancy refusal must run before attempting acquisition",
        )
        self.assertIn("state.owner_host_tid.load(std::memory_order_acquire) == me", helper)
        self.assertLess(
            helper.index("state.owner_host_tid.load(std::memory_order_acquire) == me"),
            helper.index("try_lock()"),
            "host-test reentrancy refusal must run before attempting acquisition",
        )


class HeartbeatNeverBlocks(unittest.TestCase):
    # The boot-slot writer (formerly PersistBootSlotState) is BootSlotStep:
    # it loads and persists /boot/duetos-slot.cfg through the updater.
    def test_persist_takes_the_bounded_path(self) -> None:
        validate_boot_slot_step(body(HEARTBEAT, "bool BootSlotStep("))
        transition = clean_body(HEARTBEAT, "BootSlotTransition(")
        for call in ("UpdaterBeginBootAttempt", "UpdaterConfirmBootHealthy", "UpdaterPersistBootSlotState"):
            self.assertRegex(transition, rf"\b{call}\s*\(")

    def test_no_volume_handler_is_also_bounded(self) -> None:
        validate_no_volume_handled(body(HEARTBEAT, "bool BootSlotNoVolumeHandled("))


class KpathFlushNeverBlocks(unittest.TestCase):
    def test_flush_takes_the_bounded_path(self) -> None:
        fn = clean_body(KPATH, "void KPathPersistFlush()")
        self.assertRegex(fn, r"\bFat32BeginBestEffort\s*\(")
        self.assertRegex(fn, r"\bFat32EndBestEffort\s*\(")

    def test_flush_skips_rather_than_falling_through(self) -> None:
        fn = clean_body(KPATH, "void KPathPersistFlush()")
        m_try = re.search(r"\bFat32BeginBestEffort\s*\(", fn)
        m_write = re.search(r"\bWriteScratchToVolume\s*\(", fn)
        self.assertIsNotNone(m_try)
        self.assertIsNotNone(m_write)
        assert m_try is not None and m_write is not None
        self.assertLess(m_try.start(), m_write.start())
        self.assertRegex(fn[m_try.start() : m_write.start()], r"\breturn\b",
                         "a contended volume must skip the TSV, never block the sentinel")


class NegativeControlSelfTests(unittest.TestCase):
    """Prove the contract validators catch real mutations and ignore comments."""

    def test_rejects_slot_zero_regression(self) -> None:
        mutated = body(FAT32_C, "Fat32TryStatus Fat32TryAcquireEspVolume(").replace(
            "BeginBestEffortSlot(slot,", "BeginBestEffortSlot(0u,"
        )
        with self.assertRaises(AssertionError):
            validate_try_acquire_esp(mutated)

    def test_rejects_missing_unlock_on_single_error_branch(self) -> None:
        mutated = body(FAT32_C, "Fat32TryStatus Fat32TryAcquireEspVolume(").replace(
            "EndBestEffortSlot(slot);\n        return Fat32TryStatus::ReadOnly;",
            "return Fat32TryStatus::ReadOnly;",
        )
        with self.assertRaises(AssertionError):
            validate_try_acquire_esp(mutated)

    def test_rejects_missing_return_false_in_busy_branch(self) -> None:
        mutated = body(HEARTBEAT, "bool BootSlotStep(").replace(
            'LogWithValue(LogLevel::Warn, "kheartbeat", "boot-slot step: volume busy, retry next beat", confirm_healthy);\n        return false;',
            'LogWithValue(LogLevel::Warn, "kheartbeat", "boot-slot step: volume busy, retry next beat", confirm_healthy);',
        )
        with self.assertRaises(AssertionError):
            validate_boot_slot_step(mutated)

    def test_rejects_whitespace_obfuscated_unbounded_call(self) -> None:
        mutated = body(HEARTBEAT, "bool BootSlotStep(").replace(
            "return false;", "Fat32EspVolume (); return false;", 1
        )
        with self.assertRaises(AssertionError):
            validate_boot_slot_step(mutated)

    def test_rejects_missing_paired_release_in_no_volume_handler(self) -> None:
        mutated = body(HEARTBEAT, "bool BootSlotNoVolumeHandled(").replace(
            "Fat32EndBestEffortForVolume(esp);", "// leaked lock"
        )
        with self.assertRaises(AssertionError):
            validate_no_volume_handled(mutated)

    def test_rejects_detector_back_on_the_beat(self) -> None:
        mutated = HEARTBEAT.replace("RuntimeCheckerTick();", "::duetos::diag::HungTaskTick();", 1)
        self.assertNotEqual(mutated, HEARTBEAT)
        with self.assertRaises(AssertionError):
            validate_hung_task_watch(mutated, HUNG_TASK_C)

    def test_rejects_storage_call_in_watch_task(self) -> None:
        mutated = HEARTBEAT.replace(
            "::duetos::diag::HungTaskTick();", "::duetos::diag::HungTaskTick();\n        AhciHealthPoll();", 1
        )
        self.assertNotEqual(mutated, HEARTBEAT)
        with self.assertRaises(AssertionError):
            validate_hung_task_watch(mutated, HUNG_TASK_C)

    def test_rejects_unspawned_watch_task(self) -> None:
        mutated = HEARTBEAT.replace("sched::SchedCreate(&HungTaskWatchMain", "// sched::SchedCreate(&HungTaskWatchMain", 1)
        self.assertNotEqual(mutated, HEARTBEAT)
        with self.assertRaises(AssertionError):
            validate_hung_task_watch(mutated, HUNG_TASK_C)

    def test_ignores_harmless_comment_mentioning_unbounded_helper(self) -> None:
        commented = body(HEARTBEAT, "bool BootSlotStep(").replace(
            "const bs::Slot cmdline_slot", "// Note: never call Fat32EspVolume() here.\n    const bs::Slot cmdline_slot", 1
        )
        validate_boot_slot_step(commented)


if __name__ == "__main__":
    unittest.main(verbosity=2)
