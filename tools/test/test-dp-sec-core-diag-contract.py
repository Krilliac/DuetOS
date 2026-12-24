#!/usr/bin/env python3
"""Contract guard for Deep Pass lane FIX-dp-sec-core-diag (all 19 findings + BitBlt follow-up)."""

import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def function_body(source: str, sig_regex: str) -> str:
    m = re.search(sig_regex, source)
    if not m:
        raise AssertionError(f"Function matching {sig_regex!r} not found")
    brace = source.find("{", m.end())
    if brace < 0:
        raise AssertionError(f"No opening brace for {sig_regex!r}")
    depth = 0
    i = brace
    while i < len(source):
        ch = source[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[brace : i + 1]
        i += 1
    raise AssertionError(f"Unclosed brace for {sig_regex!r}")


class DpSecCoreDiagContractTest(unittest.TestCase):
    def test_db_s36_00_and_01_audit_and_scope(self) -> None:
        audit = read_text("kernel/security/privilege/audit.cpp")
        append_fn = function_body(audit, r"void\s+AuditLogFileAppend\s*\(")
        self.assertIn("SystemFileWriteScope", append_fn)
        self.assertIn("Fat32ReplaceAtPathPreservingOld", append_fn)
        self.assertNotIn("Fat32DeleteAtPath(v, kAuditLogPath)", append_fn)

        scope = read_text("kernel/security/privilege/scope.cpp")
        refused = function_body(scope, r"bool\s+IsRefused\s*\(")
        audit_helper = function_body(scope, r"bool\s+IsRefusedAuditBasename\s*\(")
        self.assertIn("IsRefusedAuditBasename", refused)
        self.assertIn("audit.log", audit_helper)
        self.assertIn("'.'", audit_helper)
        self.assertIn("'~'", audit_helper)

    def test_db_s10_02_fix_journal_preserving_replace(self) -> None:
        src = read_text("kernel/diag/fix_journal_persist.cpp")
        write_fn = function_body(src, r"bool\s+WriteRingSnapshot\s*\(")
        self.assertIn("Fat32ReplaceAtPathPreservingOld", write_fn)
        self.assertNotIn("Fat32DeleteAtPath(v, kFixJournalPath)", write_fn)

    def test_gm_s07_00_and_01_login_sak_key_gating(self) -> None:
        boot = read_text("kernel/core/boot_tasks.cpp")
        self.assertRegex(
            boot,
            r"LoginIsActive\(\)\s*\|\|\s*duetos::security::SecureAttentionScreenActive\(\)",
        )
        ws = read_text("kernel/subsystems/win32/window_syscall.cpp")
        gks = function_body(ws, r"void\s+DoWinGetKeyState\s*\(")
        # The sample comes first: a gate that closes in between must hide it.
        self.assertLess(gks.index("WindowKeyIsDown("), gks.index("CallerMayUseInputLocked("))
        gate = function_body(ws, r"bool\s+CallerMayUseInputLocked\s*\(")
        self.assertIn("LoginIsActive()", gate)
        self.assertIn("SecureAttentionScreenActive()", gate)

    def test_gm_s07_02_panic_lock_free_fix_journal(self) -> None:
        panic = read_text("kernel/core/panic.cpp")
        p1 = function_body(panic, r"void\s+Panic\s*\(")
        p2 = function_body(panic, r"void\s+PanicWithValue\s*\(")
        self.assertNotIn("FixJournalRecord(", p1)
        self.assertNotIn("FixJournalRecord(", p2)
        self.assertIn("FixJournalRecordFromTrap2", p1)
        self.assertIn("FixJournalRecordFromTrap2", p2)

    def test_gm_s10_00_hung_task_no_stack_fixture(self) -> None:
        ht = read_text("kernel/diag/hung_task.cpp")
        st = function_body(ht, r"void\s+HungTaskSelfTest\s*\(")
        self.assertNotIn("SelfTestFixture fx = {};", st)
        self.assertIn("KMalloc(sizeof(SelfTestFixture))", st)

    def test_gm_s10_01_introspect_no_spinlock_across_fat32(self) -> None:
        intro = read_text("kernel/diag/introspect.cpp")
        load_fn = function_body(intro, r"void\s+LoadPriorDigest\s*\(")
        # Fat32LookupPath and ReadFileFully must run outside g_lock SpinLockGuard.
        lookup_pos = load_fn.index("Fat32LookupPath")
        read_pos = load_fn.index("ReadFileFully")
        commit_lock = load_fn.rfind("SpinLockGuard")
        self.assertGreater(commit_lock, lookup_pos)
        self.assertGreater(commit_lock, read_pos)

    def test_gm_s35_00_fork_quiesce_separate_from_suspend_count(self) -> None:
        sched = read_text("kernel/sched/sched.cpp")
        self.assertIn("fork_quiesce_count", sched)
        sig = function_body(sched, r"KillResult\s+SignalTaskLocked\s*\(")
        self.assertIn("fork_quiesce_count", sig)
        self.assertNotRegex(sig, r"fork_quiesce_count\s*=\s*0")
        q = function_body(sched, r"ForkQuiesceStatus\s+SchedQuiesceForkSiblings\s*\(")
        self.assertIn("fork_quiesce_count", q)

    def test_gm_s09_00_hw_bp_owner_validation_and_dr_sync(self) -> None:
        bp = read_text("kernel/debug/breakpoints.cpp")
        self.assertIn("BpSyncCurrentCpuDrs", bp)
        self.assertIn("kMaxRing3HwSlotsTotal", bp)
        dbg = function_body(bp, r"bool\s+BpHandleDebug\s*\(")
        self.assertIn("owner_pid", dbg)
        self.assertIn("ReadDrNumber", dbg)
        sched = read_text("kernel/sched/sched.cpp")
        self.assertIn("BpSyncCurrentCpuDrs", sched)

    def test_gm_s26_00_and_01_pe_export_bounds_and_stream_hash(self) -> None:
        pe_exp = read_text("kernel/loader/pe_exports.cpp")
        pop = function_body(pe_exp, r"static\s+bool\s+PopulateFromIndex\s*\(")
        self.assertIn("size_of_image", pop)

        dll = read_text("kernel/loader/dll_loader.cpp")
        self.assertIn("dll.size", function_body(dll, r"u64\s+DllResolveExport\s*\("))
        self.assertIn("dll.size", function_body(dll, r"u64\s+DllResolveOrdinal\s*\("))

        pe = read_text("kernel/loader/pe_loader.cpp")
        self.assertIn("img.size", function_body(pe, r"bool\s+TryResolveViaPreloadedDllsImpl\s*\("))
        self.assertIn("img.size", function_body(pe, r"bool\s+TryResolveViaPreloadedDllsByOrdinalImpl\s*\("))
        self.assertNotIn("GAP: a streamed image is hashed by a separate read", pe)
        stream_fn = function_body(pe, r"bool\s+MapSectionsStream\s*\(")
        self.assertIn("Sha256Update", stream_fn)

    def test_gm_s40_01_03_04_05_and_s41_00_linux(self) -> None:
        fan = read_text("kernel/subsystems/linux/fanotify.cpp")
        mark = function_body(fan, r"i64\s+DoFanotifyMark\s*\(")
        self.assertIn("kCapFsRead", mark)
        self.assertIn("CopyAndCanonicalizeLinuxPathAt", mark)
        self.assertIn("VfsMapPathForProcess", mark)
        ino = read_text("kernel/subsystems/linux/inotify.cpp")
        self.assertIn("FanotifyPublishFromInotify(volume, path, mask)", ino)

        aux = read_text("kernel/subsystems/linux/syscall_aux.cpp")
        cs = function_body(aux, r"i64\s+DoCachestat\s*\(")
        self.assertIn("zeros[40]", cs)
        self.assertNotIn("zeros[48]", cs)

        kr = read_text("kernel/subsystems/linux/keyrings.cpp")
        kc = function_body(kr, r"i64\s+DoKeyctl\s*\(")
        self.assertRegex(kc, r'TypeEqual\([^,]+,\s*"logon"\)')

        lfm = read_text("kernel/subsystems/linux/linux_file_mmap.cpp")
        fcw = function_body(lfm, r"i64\s+FileCtxWrite\s*\(")
        self.assertIn("DuetFsWriteInPlaceTracked", fcw)
        self.assertNotIn("GAP: DuetFsNodeGeneration checks g_node_gens_lock before", lfm)

        sio = read_text("kernel/subsystems/linux/syscall_io.cpp")
        fal = function_body(sio, r"i64\s+DoFallocate\s*\(")
        self.assertIn("kLinuxFdBackingDuetFs", fal)
        self.assertIn("kLinuxFdBackingFat32", fal)
        self.assertIn("Fat32VolumeIsReadOnly", fal)
        self.assertIn("PersistenceCheck", fal)

    def test_gm_s44_01_02_and_bitblt_overflow(self) -> None:
        sc = read_text("kernel/syscall/syscall.cpp")
        apc = read_text("kernel/subsystems/win32/apc_syscall.cpp")
        self.assertNotIn("ThreadStartCfgDenied(caller, ctx.Rip)", sc)
        self.assertNotIn("ThreadStartCfgDenied(CurrentProcess(), frame->rsi)", sc)
        self.assertIn("ThreadStartCfgDenied(target, pfn)", apc)
        self.assertIn("ThreadStartCfgDenied(caller, pfn)", apc)

        ws = read_text("kernel/subsystems/win32/window_syscall.cpp")
        blt = function_body(ws, r"void\s+DoGdiBitBlt\s*\(")
        self.assertIn("kWinMaxPresentBytes / 4", blt)


if __name__ == "__main__":
    unittest.main()
