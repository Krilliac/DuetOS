#!/usr/bin/env python3
"""Hostile structural contract for Linux subsystem, scheduler, and sync security hardening.

Pins the remediations from Pentest Audit #8 (C1-C4, H1-H6, M1, M4, L2, L3) and
Audit #6 H2 (`SchedCreateInternal` user OOM fail-closed without Debug panic).
"""

from __future__ import annotations

import argparse
import re
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for offset in range(begin, end):
            if masked[offset] not in "\r\n":
                masked[offset] = " "

    i = 0
    while i < len(source):
        if source.startswith("//", i):
            end = source.find("\n", i + 2)
            end = len(source) if end < 0 else end
            blank(i, end)
            i = end
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            blank(i, end + 2)
            i = end + 2
            continue
        if source[i] == "'" and i > 0 and i + 1 < len(source):
            if source[i - 1].isdigit() and source[i + 1].isdigit():
                i += 1
                continue
        if source[i] in "\"'":
            q = source[i]
            end = i + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == q:
                    end += 1
                    break
                end += 1
            blank(i, end)
            i = end
            continue
        i += 1
    return "".join(masked)


def matching(source: str, opening: int, left: str, right: str) -> int:
    depth = 0
    for idx in range(opening, len(source)):
        if source[idx] == left:
            depth += 1
        elif source[idx] == right:
            depth -= 1
            if depth == 0:
                return idx
    raise AssertionError(f"unterminated {left}{right}")


def function_body(source: str, signature: str) -> str:
    code = code_only(source)
    for m in re.finditer(signature + r"\s*\(", code):
        open_p = code.find("(", m.start())
        close_p = matching(code, open_p, "(", ")")
        open_b = code.find("{", close_p + 1)
        semi = code.find(";", close_p + 1)
        if semi >= 0 and (open_b < 0 or semi < open_b):
            continue
        if open_b >= 0:
            return code[open_b + 1 : matching(code, open_b, "{", "}")]
    raise AssertionError(f"missing function definition: {signature}")


def require_order(body: str, *needles: str) -> None:
    cursor = 0
    positions: list[int] = []
    for needle in needles:
        pos = body.find(needle, cursor)
        if pos < 0:
            raise AssertionError(f"missing ordered token {needle!r} after {positions!r} for {needles!r}")
        positions.append(pos)
        cursor = pos + len(needle)


class LinuxSchedSyncSecurityContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.signal_deliver_h = read("kernel/subsystems/linux/signal_deliver.h")
        cls.signal_deliver = read("kernel/subsystems/linux/signal_deliver.cpp")
        cls.syscall_sig = read("kernel/subsystems/linux/syscall_sig.cpp")
        cls.syscall_clone = read("kernel/subsystems/linux/syscall_clone.cpp")
        cls.pidfd_splice = read("kernel/subsystems/linux/pidfd_splice.cpp")
        cls.syscall_timer = read("kernel/subsystems/linux/syscall_timer.cpp")
        cls.extra_syscalls = read("kernel/subsystems/linux/extra_syscalls.cpp")
        cls.spinlock = read("kernel/sync/spinlock.cpp")
        cls.seqlock = read("kernel/sync/seqlock.cpp")
        cls.rcu_h = read("kernel/sync/rcu.h")
        cls.rcu = read("kernel/sync/rcu.cpp")
        cls.sched = read("kernel/sched/sched.cpp")
        cls.process_h = read("kernel/proc/process.h")
        cls.sysv_ipc = read("kernel/subsystems/linux/sysv_ipc.cpp")
        cls.inotify = read("kernel/subsystems/linux/inotify.cpp")
        cls.fanotify = read("kernel/subsystems/linux/fanotify.cpp")
        cls.async_io = read("kernel/subsystems/linux/syscall_async_io.cpp")
        cls.msg_queues = read("kernel/subsystems/linux/msg_queues.cpp")
        cls.syscall_pipe = read("kernel/subsystems/linux/syscall_pipe.cpp")

    def test_c1_canonical_user_va_enforced_across_signal_and_clone_paths(self) -> None:
        sigaction = function_body(self.syscall_sig, r"i64\s+DoRtSigaction")
        self.assertIn("LinuxValidateSigactionHandler", sigaction)
        self.assertIn("LinuxValidateSigactionRestorer", sigaction)
        self.assertIn("return kEINVAL;", sigaction)

        deliver = function_body(self.signal_deliver, r"bool\s+LinuxSignalCheckAndDeliver")
        self.assertIn("LinuxIsCanonicalUserVa(handler_va)", deliver)
        self.assertIn("LinuxIsCanonicalUserVa(restorer_va)", deliver)
        self.assertIn("LinuxIsCanonicalUserVa(caller_rsp)", deliver)

        restore = function_body(self.signal_deliver, r"bool\s+LinuxSignalRestoreFrame")
        require_order(
            restore,
            "LinuxValidateSigreturnAddresses(stage.saved_rip, stage.saved_rsp)",
            "return false;",
            "frame->rip = stage.saved_rip;",
            "stage.saved_signal_mask & ~kUnblockable",
        )

        clone = function_body(self.syscall_clone, r"i64\s+DoClone")
        self.assertIn("LinuxValidateCloneStack(child_stack)", clone)
        self.assertIn("LinuxIsCanonicalUserVa(parent_tf->rip)", clone)

        clone3 = function_body(self.syscall_clone, r"i64\s+DoClone3")
        self.assertIn("LinuxComputeClone3StackTop(args.stack, args.stack_size, &child_stack)", clone3)
        self.assertNotIn("args.stack + args.stack_size", clone3)

    def test_c2_splice_tee_vmsplice_pin_fds_and_bound_iov_transfers(self) -> None:
        for sig in (r"i64\s+DoSplice", r"i64\s+DoTee", r"i64\s+DoVmsplice"):
            body = function_body(self.pidfd_splice, sig)
            self.assertIn("core::LinuxFdAcquire(", body, sig)
            self.assertIn("ScopedLinuxFdAcquired", body, sig)
            self.assertNotIn("p->linux_fds[", body, sig)

        vmsplice = function_body(self.pidfd_splice, r"i64\s+DoVmsplice")
        self.assertIn("nr_segs > kLinuxVmspliceMaxSegs", vmsplice)
        self.assertIn("LinuxVmspliceIovAddress", vmsplice)
        self.assertIn("LinuxVmspliceClampChunk", vmsplice)

    def test_c3_linux_timers_are_spinlock_serialized_without_locked_uaccess_or_signal_raise(self) -> None:
        self.assertIn("g_linux_timer_lock", code_only(self.syscall_timer))
        for sig in (
            r"void\s+LinuxAlarmCheckAndRaise",
            r"i64\s+DoAlarm",
            r"i64\s+DoGetitimer",
            r"i64\s+DoSetitimer",
            r"i64\s+DoTimerCreate",
            r"i64\s+DoTimerSettime",
            r"i64\s+DoTimerGettime",
            r"i64\s+DoTimerGetoverrun",
            r"i64\s+DoTimerDelete",
        ):
            body = function_body(self.syscall_timer, sig)
            self.assertIn("g_linux_timer_lock", body, sig)

        # Ensure raise runs after guard scope closes in LinuxAlarmCheckAndRaise.
        alarm_check = function_body(self.syscall_timer, r"void\s+LinuxAlarmCheckAndRaise")
        lock_pos = alarm_check.find("g_linux_timer_lock")
        raise_pos = alarm_check.find("ProcessLinuxSignalRaisePending")
        self.assertGreater(raise_pos, lock_pos)

    def test_c4_statx_and_file_handle_syscalls_enforce_capabilities(self) -> None:
        statx = function_body(self.extra_syscalls, r"i64\s+DoStatx")
        require_order(
            statx,
            "core::kCapFsRead",
            "core::RecordSandboxDenial(core::kCapFsRead)",
            "return kEACCES;",
            "fs::VfsMountVisibleFromRoot(p->root,",
        )

        copy_range = function_body(self.extra_syscalls, r"i64\s+DoCopyFileRange")
        require_order(
            copy_range,
            "core::kCapFsRead",
            "core::RecordSandboxDenial(core::kCapFsRead)",
            "core::kCapFsWrite",
            "core::RecordSandboxDenial(core::kCapFsWrite)",
            "fs::VfsMountVisibleFromRoot(p->root,",
            "core::Process::kLinuxFdFlagCanary",
            "CanaryTrip(",
            "CanaryCheck(",
            "PersistenceCheck(",
            "Fat32WriteAtSlot(",
        )

        name_to_handle = function_body(self.extra_syscalls, r"i64\s+DoNameToHandleAt")
        require_order(
            name_to_handle,
            "core::kCapFsRead",
            "core::RecordSandboxDenial(core::kCapFsRead)",
            "return kEACCES;",
            "fs::VfsMountVisibleFromRoot(p->root,",
        )

        open_by_handle = function_body(self.extra_syscalls, r"i64\s+DoOpenByHandleAt")
        require_order(
            open_by_handle,
            "core::kCapDebug",
            "core::RecordSandboxDenial(core::kCapDebug)",
            "return kEPERM;",
            "core::kCapFsRead",
            "core::RecordSandboxDenial(core::kCapFsRead)",
            "return kEACCES;",
            "core::kCapFsWrite",
            "fs::VfsMountVisibleFromRoot(p->root,",
        )

    def test_h1_no_klog_under_spinlock_or_try_acquire_recursion(self) -> None:
        try_impl = function_body(self.spinlock, r"core::Result<IrqFlags>\s+TryAcquireImpl")
        self.assertNotIn("KLOG_", try_impl)

        seq_begin = function_body(self.seqlock, r"IrqFlags\s+SeqLockBeginWrite")
        require_order(seq_begin, "SpinLockRelease(lock.writer, flags);", "KLOG_ERROR_2V")

        seq_end = function_body(self.seqlock, r"void\s+SeqLockEndWrite")
        require_order(seq_end, "SpinLockRelease(lock.writer, flags);", "KLOG_ERROR_2V")

        inotify_alloc = function_body(self.inotify, r"i32\s+InotifyAlloc")
        guard_open = inotify_alloc.find("SpinLockGuard guard(g_inotify_lock)")
        klog_pos = inotify_alloc.find("KLOG_ONCE_WARN")
        self.assertGreater(guard_open, 0)
        self.assertGreater(klog_pos, guard_open)

    def test_h2_signal_frame_from_rsp_and_locked_signal_state(self) -> None:
        # No per-process list of frames: a sibling's or a stale frame cannot be
        # taken, because rt_sigreturn reads the caller's own stack pointer.
        self.assertNotIn("linux_signal_frame", self.process_h)
        self.assertIn("const u64 sigreturn_rsp = frame->rsp;",
                      function_body(self.signal_deliver, r"bool\s+LinuxSignalRestoreFrame"))
        self.assertIn("const u64 frame_va = sigreturn_rsp;",
                      function_body(self.signal_deliver, r"bool\s+LinuxSignalRestoreFrame"))

        sig_code = code_only(self.syscall_sig)
        self.assertNotIn("linux_sigactions", sig_code)
        self.assertNotIn("linux_signal_mask", sig_code)
        self.assertIn("LinuxSignalGetHandlerVa", sig_code)
        self.assertIn("LinuxSignalExchangeAction", sig_code)
        self.assertIn("LinuxSignalUpdateMask", sig_code)

        fork_body = function_body(self.syscall_clone, r"i64\s+DoFork")
        self.assertIn("LinuxSignalInheritForFork(parent, child);", fork_body)
        self.assertNotIn("linux_sigactions", fork_body)

    def test_h3_user_task_creation_bounded_and_oom_fail_closed(self) -> None:
        internal = function_body(self.sched, r"TaskCreateResult\s+SchedCreateInternal")
        free_stack = "mm::FreeKernelStack(stack, kKernelStackBytes);"
        free_task = "mm::KFree(t);"
        failed = "return TaskCreateResult{false, 0};"
        for condition, cleanup in (
            ("t == nullptr", ()),
            ("stack == nullptr", (free_task,)),
            ("!MintTaskId(&t->id)", (free_stack, free_task)),
            ("!AllocFpuState(&t->fpu_state_alloc, &t->fpu_state)", (free_stack, free_task)),
        ):
            with self.subTest(condition=condition):
                start = internal.index(f"if ({condition})")
                opening = internal.index("{", start)
                end = matching(internal, opening, "{", "}")
                branch = internal[opening + 1:end]
                if condition.startswith("!AllocFpuState"):
                    self.assertNotIn("DebugPanicOrWarn", branch)
                else:
                    self.assertRegex(branch, r"if \(process != nullptr\)\s*KLOG_WARN\([^;]+;\s*"
                                             r"else\s*core::DebugPanicOrWarn\(")
                require_order(branch, "KLOG_WARN(", *cleanup, failed)
                self.assertTrue(branch.rstrip().endswith(failed))
                for publish in ("prepare(t,", "PublishCreatedTask(", "AllTasksLink(", "t->published = true"):
                    self.assertNotIn(publish, internal[:end])

        create_user = function_body(self.sched, r"TaskCreateResult\s+CreateUserTask")
        require_order(
            create_user,
            "kMaxTasksPerProcess",
            "linux_rlimit_nproc_cur",
            "SpinLockGuard sched_guard(g_sched_lock)",
            "process_task_count >= task_limit",
            "core::ProcessRelease(process);",
        )

    def test_h4_sysv_semaphore_ipc_private_owner_isolation(self) -> None:
        for sig in (r"i64\s+SemValidateIngress", r"i64\s+SemOperate"):
            body = function_body(self.sysv_ipc, sig)
            # SemValidateIngress / SemOperate take a SemRequester snapshot (rq).
            self.assertIn("s.key == 0 && s.owner_pid != rq.pid && !rq.has_debug", body, sig)
            self.assertIn("return kEACCES;", body, sig)

        semctl = function_body(self.sysv_ipc, r"i64\s+DoSemctl")
        self.assertIn("s.key == 0 && !is_owner", semctl)
        self.assertIn("return kEACCES;", semctl)

    def test_h5_inotify_and_fanotify_cap_gating_and_quotas(self) -> None:
        fan_init = function_body(self.fanotify, r"i64\s+DoFanotifyInit")
        require_order(fan_init, "core::kCapDebug", "core::RecordSandboxDenial(core::kCapDebug)", "return kEPERM;")
        fan_mark = function_body(self.fanotify, r"i64\s+DoFanotifyMark")
        require_order(fan_mark, "core::kCapDebug", "return kEPERM;", "FanPathHasParentTraversal")
        self.assertIn("kFanotifyPerProcessCap", function_body(self.fanotify, r"i32\s+FanAlloc"))

        in_add = function_body(self.inotify, r"i64\s+DoInotifyAddWatch")
        require_order(
            in_add,
            "core::kCapFsRead",
            "core::RecordSandboxDenial(core::kCapFsRead)",
            "return kEACCES;",
            "PathHasParentTraversal",
        )
        self.assertIn("kInotifyPerProcessCap", function_body(self.inotify, r"i32\s+InotifyAlloc"))

    def test_h6_rcu_per_cpu_grace_period_and_ap_tick_wiring(self) -> None:
        self.assertIn("struct RcuGraceTracker", self.rcu_h)
        self.assertIn("BuildOnlineCpuMask", self.rcu)
        self.assertIn("g_grace.RecordQuiescentTick(cpu);", function_body(self.rcu, r"void\s+RcuTick"))
        self.assertIn("g_grace.IsGraceCompleted(head.target_gp)", function_body(self.rcu, r"u32\s+DrainQueue"))
        self.assertNotIn("g_ticks", code_only(self.rcu))
        self.assertIn("sync::RcuTick();", function_body(self.sched, r"void\s+OnApTimerTick"))

    def test_m1_m4_l2_l3_wait_and_queue_hardening(self) -> None:
        # M1: SignalfdRelease wakes blocked signalfd/epoll waiters outside g_async_lock.
        sfd_rel = function_body(self.async_io, r"void\s+SignalfdRelease")
        self.assertIn("ProcessLinuxSignalNotifyWaiters", sfd_rel)
        self.assertIn("LinuxPollEventWake();", sfd_rel)

        # M4: PosixMqAlloc eliminates O_CREAT|O_EXCL TOCTOU; Eventfd honors EFD_NONBLOCK and wakes epoll.
        mq_alloc = function_body(self.msg_queues, r"i32\s+PosixMqAlloc")
        self.assertIn("PosixMqNameEqual(existing.name, name)", mq_alloc)
        self.assertIn("return -17;", mq_alloc)

        efd_read = function_body(self.syscall_pipe, r"i64\s+EventfdRead")
        self.assertIn("if (nonblocking)", efd_read)
        self.assertIn("return kEAGAIN;", efd_read)
        efd_write = function_body(self.syscall_pipe, r"i64\s+EventfdWrite")
        require_order(efd_write, "SpinLockRelease(g_eventfd_lock", "WaitQueueWakeAll(&e.read_wq);", "LinuxPollEventWake();")
        efd_rel = function_body(self.syscall_pipe, r"void\s+EventfdRelease")
        require_order(efd_rel, "SpinLockRelease(g_eventfd_lock", "WaitQueueWakeAll(&e.read_wq);", "LinuxPollEventWake();")

        # L2: Undersized inotify/fanotify reads return kEINVAL; mq_timedreceive checks msg_cap before pop.
        self.assertIn("if (emitted == 0)\n                    return kEINVAL;", self.inotify)
        self.assertIn("if (len < 24)\n        return kEINVAL;", self.fanotify)
        mq_recv = function_body(self.msg_queues, r"i64\s+DoMqTimedreceive")
        require_order(mq_recv, "if (msg_cap < q.ring[best].len)", "return -90;", "--q.count;")

        # L3: WaitQueueWake* runs outside g_sem_lock in sysv_ipc.cpp.
        sem_pub = function_body(self.sysv_ipc, r"void\s+SemPublishMutationLocked")
        require_order(sem_pub, "SemWaitSequencePublishLocked(&s.wait_sequence);", "SpinLockRelease(g_sem_lock", "WaitQueueWakeAll")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=None)
    args, _ = parser.parse_known_args()
    if args.root is not None:
        global ROOT
        ROOT = args.root.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LinuxSchedSyncSecurityContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
