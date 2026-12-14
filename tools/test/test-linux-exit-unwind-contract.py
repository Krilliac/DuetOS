#!/usr/bin/env python3
"""Hostile structural guards for translated cooperative exit unwinding."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LINUX_SYSCALL_CPP = ROOT / "kernel" / "subsystems" / "linux" / "syscall.cpp"
LINUX_SYSCALL_H = ROOT / "kernel" / "subsystems" / "linux" / "syscall.h"
LINUX_PROC_CPP = ROOT / "kernel" / "subsystems" / "linux" / "syscall_proc.cpp"
TRANSLATE_CPP = ROOT / "kernel" / "subsystems" / "translation" / "translate.cpp"
NATIVE_SYSCALL_CPP = ROOT / "kernel" / "syscall" / "syscall.cpp"
PROCESS_CPP = ROOT / "kernel" / "proc" / "process.cpp"


def braced_body(source: str, opening: int) -> str:
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[opening + 1 : index]
    raise AssertionError("unterminated braced region")


def function_body(source: str, signature: str) -> str:
    match = re.search(signature + r"\s*\([^;{}]*\)\s*(?:const\s*)?\{", source)
    if match is None:
        raise AssertionError(f"missing function: {signature}")
    return braced_body(source, source.find("{", match.start()))


def require_pattern(source: str, pattern: str, message: str) -> re.Match[str]:
    match = re.search(pattern, source, re.DOTALL)
    if match is None:
        raise AssertionError(message)
    return match


def reject_pattern(source: str, pattern: str, message: str) -> None:
    if re.search(pattern, source, re.DOTALL) is not None:
        raise AssertionError(message)


class LinuxExitUnwindContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.linux_cpp = LINUX_SYSCALL_CPP.read_text(encoding="utf-8")
        cls.linux_h = LINUX_SYSCALL_H.read_text(encoding="utf-8")
        cls.proc_cpp = LINUX_PROC_CPP.read_text(encoding="utf-8")
        cls.translate_cpp = TRANSLATE_CPP.read_text(encoding="utf-8")
        cls.native_cpp = NATIVE_SYSCALL_CPP.read_text(encoding="utf-8")
        cls.process_cpp = PROCESS_CPP.read_text(encoding="utf-8")

    def test_linux_exit_wrapper_is_returning_and_result_bearing(self) -> None:
        require_pattern(
            self.linux_h,
            r"\bi64\s+LinuxExit\s*\(\s*u64\s+status\s*\)\s*;",
            "LinuxExit declaration is not result-bearing",
        )
        reject_pattern(
            self.linux_h,
            r"\[\[noreturn\]\][^;]*\bLinuxExit\b",
            "LinuxExit still promises not to return after cooperative cancellation",
        )
        body = function_body(self.linux_cpp, r"i64\s+LinuxExit")
        # LinuxExit is the current-task exit the NT translator's
        # NtTerminateThread uses: it must not end the whole thread group.
        require_pattern(body, r"\breturn\s+DoExit\s*\(\s*status\s*\)\s*;", "LinuxExit drops the exit result")
        reject_pattern(body, r"\b(?:SchedExit|DEBUG_UNREACHABLE)\b", "LinuxExit abandons or panics on a live frame")

    def test_linux_dispatch_propagates_both_exit_results(self) -> None:
        body = function_body(self.linux_cpp, r'extern\s+"C"\s+void\s+LinuxSyscallDispatch')
        require_pattern(
            body,
            r"case\s+kSysExit\s*:\s*rv\s*=\s*DoExit\s*\(\s*frame->rdi\s*\)\s*;\s*break\s*;",
            "SYS_exit still relies on a false non-returning handler contract",
        )
        require_pattern(
            body,
            r"case\s+kSysExitGroup\s*:\s*rv\s*=\s*DoExitGroup\s*\(\s*frame->rdi\s*\)\s*;\s*break\s*;",
            "SYS_exit_group still relies on a false non-returning handler contract",
        )

    def test_exit_group_only_publishes_intent_then_returns(self) -> None:
        body = function_body(self.proc_cpp, r"i64\s+DoExitGroup")
        request = require_pattern(
            body,
            r"\bSchedRequestCurrentExit\s*\(\s*sched::KillReason::ExplicitExit\s*,\s*"
            r"static_cast<u32>\s*\(\s*status\s*&\s*0xFF\s*\)\s*\)",
            "exit_group does not atomically bind the exact Linux status to cooperative exit intent",
        )
        returned = require_pattern(body, r"\breturn\s+0\s*;", "exit_group does not return through its dispatcher")
        self.assertLess(request.start(), returned.start(), "exit_group returns before publishing exit intent")
        reject_pattern(body, r"\bSchedExit\s*\(", "exit_group still abandons the current kernel frame")

    def test_exit_group_terminates_every_thread_and_exit_only_the_caller(self) -> None:
        # B-B18: exit_group must end every CLONE_THREAD sibling through the
        # kernel's process-wide kill (no runqueue mutation from the Linux
        # TU), after the caller's own request so its status wins.
        group = function_body(self.proc_cpp, r"i64\s+DoExitGroup")
        request = require_pattern(group, r"\bSchedRequestCurrentExit\s*\(", "exit_group lost its own exit request")
        kill = require_pattern(
            group,
            r"\bsched::SchedKillByProcess\s*\(\s*p\s*,\s*static_cast<u32>\s*\(\s*status\s*&\s*0xFF\s*\)\s*\)",
            "exit_group does not terminate the rest of the thread group",
        )
        self.assertLess(request.start(), kill.start(), "sibling kill would claim the caller's exit reason")
        single = function_body(self.proc_cpp, r"i64\s+DoExit")
        require_pattern(
            single,
            r"\bSchedRequestCurrentExit\s*\(\s*sched::KillReason::ExplicitExit\s*,",
            "exit does not publish the calling thread's exit",
        )
        reject_pattern(single, r"\b(?:DoExitGroup|SchedKillByProcess)\b", "exit (one thread) ends the whole group")
        dispatch = function_body(self.linux_cpp, r'extern\s+"C"\s+void\s+LinuxSyscallDispatch')
        reject_pattern(
            dispatch,
            r"nr\s*==\s*kSysExitGroup\s*\|\|\s*sched::SchedProcessReadyForExec\s*\(\s*proc\s*\)\s*\)\s*\)\s*\{\s*fs::IoUringDetachProcess",
            "exit_group tears down io_uring while flagged siblings may still run",
        )

    def test_sigchld_is_raised_by_the_final_reap_only(self) -> None:
        # SIGCHLD must come from the kernel's last-task reap, after the
        # parent's wait row is Exited, never from the exiting syscall (where
        # CLONE_THREAD siblings may still run and the kCapDebug signal gate
        # refused it for every sandboxed child).
        dispatch = function_body(self.linux_cpp, r'extern\s+"C"\s+void\s+LinuxSyscallDispatch')
        reject_pattern(dispatch, r"\bkSigChld\b|kLinuxCldExitedCode", "the exit syscall still raises SIGCHLD")
        reap = function_body(self.process_cpp, r"void\s+ProcessCompleteExitFromReaper")
        queued = require_pattern(reap, r"\bQueueLinuxParentExit\s*\(\s*process\s*\)", "reap lost the wait-row publish")
        raised = require_pattern(
            reap, r"\bRaiseLinuxSigchld\s*\(\s*parent_to_wake\s*,\s*process\s*\)", "final reap does not raise SIGCHLD"
        )
        self.assertLess(queued.start(), raised.start(), "SIGCHLD before the wait row is Exited")
        helper = function_body(self.process_cpp, r"void\s+RaiseLinuxSigchld")
        require_pattern(helper, r"\bProcessLinuxSignalSend\s*\(", "SIGCHLD is not kernel-originated")

    def test_nt_termination_helpers_return_through_the_translator(self) -> None:
        for name in ("NtDoTerminateThread", "NtDoTerminateProcess"):
            with self.subTest(helper=name):
                reject_pattern(
                    self.translate_cpp,
                    rf"\[\[noreturn\]\][^{{;]*\b{name}\b",
                    f"{name} still has a false non-returning contract",
                )
                body = function_body(self.translate_cpp, rf"i64\s+{name}")
                reject_pattern(body, r"\b(?:SchedExit|DEBUG_UNREACHABLE)\b", f"{name} abandons or panics on a live frame")
        # NtTerminateThread: the calling thread only.
        thread = function_body(self.translate_cpp, r"i64\s+NtDoTerminateThread")
        require_pattern(
            thread,
            r"\breturn\s+::duetos::subsystems::linux::LinuxExit\s*\(\s*exit_status\s*\)\s*;",
            "NtDoTerminateThread does not propagate the cooperative exit result",
        )
        # NtTerminateProcess(self): the whole process, same kernel path as
        # native SYS_PROCESS_TERMINATE (own request first, then every sibling).
        process = function_body(self.translate_cpp, r"i64\s+NtDoTerminateProcess")
        request = require_pattern(
            process,
            r"\bsched::SchedRequestCurrentExit\s*\(\s*sched::KillReason::ExplicitExit\s*,\s*exit_status\s*\)",
            "NtDoTerminateProcess does not publish the caller's exit",
        )
        kill = require_pattern(
            process,
            r"\bsched::SchedKillByProcess\s*\(\s*self\s*,\s*exit_status\s*\)",
            "NtDoTerminateProcess leaves the other threads running",
        )
        self.assertLess(request.start(), kill.start(), "sibling kill would claim the caller's exit reason")
        reject_pattern(process, r"\bLinuxExit\b", "NtDoTerminateProcess still ends only the calling thread")

        translator = function_body(self.translate_cpp, r"Result\s+NtTranslateToLinux")
        for case_name, helper in (
            ("kNtTerminateThread", "NtDoTerminateThread"),
            ("kNtTerminateProcess", "NtDoTerminateProcess"),
        ):
            with self.subTest(case=case_name):
                require_pattern(
                    translator,
                    rf"case\s+{case_name}\s*:.*?r\s*=\s*\{{\s*true\s*,\s*{helper}\s*\(\s*frame\s*\)\s*\}}\s*;\s*break\s*;",
                    f"{case_name} does not return normally through NtTranslateToLinux",
                )

    def test_native_dispatcher_owns_the_outer_cancellation_boundary(self) -> None:
        body = function_body(self.native_cpp, r"void\s+SyscallDispatch")
        guard = require_pattern(
            body,
            r"\bScopedTaskCancellationDeferral\s+cancellation_guard\s*;",
            "native syscall dispatcher lacks a cooperative cancellation guard",
        )
        trail = require_pattern(body, r"\bSyscallTrailGuard\s+trail_guard\b", "native dispatcher lost its trail guard")
        translated = require_pattern(body, r"\bNtTranslateToLinux\s*\(\s*frame\s*\)", "native dispatcher no longer calls NT translator")
        self.assertLess(guard.start(), trail.start(), "cancellation guard would destruct before syscall-local telemetry")
        self.assertLess(trail.start(), translated.start(), "NT termination bypasses syscall-local telemetry ownership")


if __name__ == "__main__":
    unittest.main()
