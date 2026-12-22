#!/usr/bin/env python3
"""Static contract test for FIX-w8-followup-hardening.

Pins invariants across all 6 lane items:
  1. FL-ci-pci-rescan-gate-flake: deterministic reader start barrier & progress.
  2. gm:s25:00: named_kobjects orphan reclamation, unregister/purge, selftest cleanup.
  3. gm:s25:01: zero runtime callers of raw-pointer VfsMountResolveVisible outside
     mount.cpp VfsMountSelfTest; VfsMountResolveVisibleCopy checks entry.in_use.
  4a. FL-w7-pr4-merge-followups: lockdep classes kLockClassVfsQuota/FileLocks/LinuxVfork.
  4b. FL-w7-pr4-merge-followups: copy_file_range FAT32 writes guarded by VfsQuotaWriteGuard.
  4c. FL-w7-pr4-merge-followups: DoClose fd >= 3 uses LinuxFdUnbindAcquired (zero bare LinuxFdUnbind).
  5a. FL-w6-pr3-merge-followups #4: MAP_FIXED pre-validates stale DuetFS fd before PrepareFixedTargetRange.
  5b. FL-w6-pr3-merge-followups #5: TouchFd state == 11 propagates -EIO when VfsMapPathForProcess fails.
  6. FL-x86-rflags-nt-exceptions: runtime_checker monitors and heals IA32_SFMASK with NT bit (1 << 14).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code = re.sub(r"//[^\n]*", "", code)
    return code


def extract_function(src: str, signature_substr: str) -> str:
    idx = src.find(signature_substr)
    if idx < 0:
        raise AssertionError(f"missing function {signature_substr!r}")
    brace = src.find("{", idx)
    if brace < 0:
        raise AssertionError(f"missing body for {signature_substr!r}")
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return strip_comments(src[idx : pos + 1])
    raise AssertionError(f"unterminated body for {signature_substr!r}")


def check_pci_rescan_gate_flake() -> None:
    fn = extract_function(read_text("tests/host/test_pci_rescan_gate.cpp"), "void TestSeqcountNeverTorn()")
    ready_pos = fn.find("readers_ready.load(")
    go_pos = fn.find("go.store(true")
    stop_pos = fn.find("g_stop.store(true")
    acc0_pos = fn.find("reader_accepted[0].load(")
    assert 0 <= ready_pos < go_pos < acc0_pos < stop_pos, (
        "TestSeqcountNeverTorn must barrier on readers_ready/go and wait for per-reader progress before g_stop"
    )


def check_named_kobjects() -> None:
    hdr = strip_comments(read_text("kernel/ipc/named_kobjects.h"))
    assert "NamedKObjectUnregister(" in hdr, "named_kobjects.h missing NamedKObjectUnregister"
    assert "NamedKObjectPurgeScope(" in hdr, "named_kobjects.h missing NamedKObjectPurgeScope"

    src = read_text("kernel/ipc/named_kobjects.cpp")
    reg_fn = extract_function(src, "bool NamedKObjectRegister(")
    assert "PickOrphanedNonGlobalLruLocked()" in reg_fn, "NamedKObjectRegister must reclaim orphaned non-global slots"
    orphan_fn = extract_function(src, "u32 PickOrphanedNonGlobalLruLocked()")
    assert "!e.valid || e.scope.is_global" in orphan_fn, "orphan reclamation must skip Global\\ entries"
    assert "KObjectRefcount(e.obj) != 1u" in orphan_fn, "orphan reclamation must require refcount == 1"

    st_fn = extract_function(src, "void NamedKObjectSelfTest()")
    assert "NamedKObjectUnregister(" in st_fn, "NamedKObjectSelfTest must unregister its boot selftest slot"


def check_vfs_mount_snapshot() -> None:
    vfs_src = read_text("kernel/fs/vfs.cpp")
    consider_fn = extract_function(vfs_src, "bool ConsiderVisibleMount(")
    assert "!entry.in_use" in consider_fn, "ConsiderVisibleMount must ignore inactive MountEntry"

    # Zero runtime callers of raw-pointer VfsMountResolveVisible( outside
    # vfs.{h,cpp} and mount.cpp's VfsMountSelfTest().
    for p in (ROOT / "kernel").rglob("*"):
        if p.suffix not in (".cpp", ".h") or not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        if rel in ("kernel/fs/vfs.h", "kernel/fs/vfs.cpp"):
            continue
        code = strip_comments(p.read_text(encoding="utf-8", errors="replace"))
        if "VfsMountResolveVisible(" not in code:
            continue
        if rel == "kernel/fs/mount.cpp":
            st_idx = code.find("void VfsMountSelfTest()")
            assert st_idx >= 0, "mount.cpp missing VfsMountSelfTest()"
            assert "VfsMountResolveVisible(" not in code[:st_idx], (
                "mount.cpp calls VfsMountResolveVisible outside VfsMountSelfTest()"
            )
            continue
        raise AssertionError(f"{rel} calls raw-pointer VfsMountResolveVisible(")


def check_lockdep_classes() -> None:
    hdr = strip_comments(read_text("kernel/sync/lockdep.h"))
    cpp = strip_comments(read_text("kernel/sync/lockdep.cpp"))
    for cls, owner in (
        ("kLockClassVfsQuota", "kernel/fs/vfs.cpp"),
        ("kLockClassFileLocks", "kernel/fs/locks.cpp"),
        ("kLockClassLinuxVfork", "kernel/subsystems/linux/syscall_clone.cpp"),
    ):
        assert f"LockClass {cls} = 0x" in hdr, f"lockdep.h missing {cls}"
        assert f"LockdepRegisterClass({cls}," in cpp, f"lockdep.cpp missing registration for {cls}"
        owner_src = strip_comments(read_text(owner))
        assert cls in owner_src, f"{owner} does not use {cls}"
        assert not re.search(r"class_id\s*=\s*(::duetos::)?(sync::)?kLockClassUnclassified\b", owner_src), (
            f"{owner} still leaves a lock Unclassified"
        )


def check_linux_followups() -> None:
    # 4b: copy_file_range FAT32 writes guarded by VfsQuotaWriteGuard.
    cfr = extract_function(read_text("kernel/subsystems/linux/extra_syscalls.cpp"), "i64 DoCopyFileRange(")
    lock_pos = cfr.find("q_guard.Lock(fs::VfsBackend::Fat32, volume_index)")
    res_pos = cfr.find("q_guard.Reserve(")
    create_pos = cfr.find("Fat32CreateAtPath(")
    write_pos = cfr.find("Fat32WriteAtPath(")
    commit_pos = cfr.find("q_guard.Commit(")
    abort_pos = cfr.find("q_guard.Abort()")
    assert 0 <= lock_pos < res_pos < write_pos < commit_pos, "DoCopyFileRange must lock+reserve quota before writes"
    assert res_pos < create_pos < commit_pos and abort_pos > write_pos, (
        "DoCopyFileRange must guard Fat32CreateAtPath and commit/abort quota"
    )

    # 4c: DoClose uses LinuxFdUnbindAcquired on both fd < 3 and fd >= 3.
    close_fn = extract_function(read_text("kernel/subsystems/linux/syscall_file.cpp"), "i64 DoClose(")
    assert close_fn.count("LinuxFdUnbindAcquired(") >= 2, "DoClose must use LinuxFdUnbindAcquired on fd < 3 and fd >= 3"
    assert "LinuxFdUnbind(" not in close_fn, "DoClose must not call bare LinuxFdUnbind("

    # 5a: MAP_FIXED pre-validates stale DuetFS fd before PrepareFixedTargetRange.
    mmap_fn = extract_function(read_text("kernel/subsystems/linux/syscall_mm.cpp"), "i64 DoMmap(")
    pc_idx = mmap_fn.find("if (will_page_cache)")
    assert pc_idx >= 0, "DoMmap missing if (will_page_cache)"
    pc_tail = mmap_fn[pc_idx:]
    duet_pos = pc_tail.find("DeviceForMountHandleForGeneration(snapshot.vfs_volume, snapshot.vfs_block_gen)")
    prep_pos = pc_tail.find("PrepareFixedTargetRange(")
    assert 0 <= duet_pos < prep_pos, "DoMmap must pre-validate DuetFS fd before PrepareFixedTargetRange"

    # 5b: TouchFd state == 11 propagates -EIO on VfsMapPathForProcess failure.
    touch_fn = extract_function(read_text("kernel/subsystems/linux/syscall_fs_mut.cpp"), "i64 TouchFd(")
    s11_idx = touch_fn.find("snap.state == 11")
    assert s11_idx >= 0, "TouchFd missing state == 11 branch"
    s11_tail = touch_fn[s11_idx:]
    assert "!fs::VfsMapPathForProcess(" in s11_tail and "rc = kEIO;" in s11_tail, (
        "TouchFd state == 11 must set rc = kEIO when VfsMapPathForProcess returns false"
    )


def check_runtime_checker_sfmask() -> None:
    hdr = strip_comments(read_text("kernel/diag/runtime_checker.h"))
    assert "kRuntimeCheckerMsrIa32Sfmask = 0xC0000084u" in hdr
    assert "kRuntimeCheckerRflagsNtBit = 1ULL << 14" in hdr
    assert "RuntimeCheckerSfmaskIntact(" in hdr
    assert "RuntimeCheckerSfmaskHealValue(" in hdr

    src = read_text("kernel/diag/runtime_checker.cpp")
    init_fn = extract_function(src, "void RuntimeCheckerInit()")
    assert "g_baseline_sfmask = ReadMsr(kMsrIa32Sfmask);" in init_fn
    chk_fn = extract_function(src, "bool CheckSyscallMsrs()")
    assert "RuntimeCheckerSfmaskIntact(g_baseline_sfmask" in chk_fn
    heal_fn = extract_function(src, "bool HealSyscallMsrs()")
    assert "RuntimeCheckerSfmaskHealValue(g_baseline_sfmask)" in heal_fn
    assert "WriteMsr(kMsrIa32Sfmask, sfmask_target);" in heal_fn
    assert "ReadMsr(kMsrIa32Sfmask) == sfmask_target" in heal_fn
    assert "ReadMsr(kMsrIa32Star) == g_baseline_star" in heal_fn
    assert "ReadMsr(kMsrIa32SysenterEip) == g_baseline_sysenter_eip" in heal_fn
    assert "ReadMsr(kMsrIa32SysenterCs) == g_baseline_sysenter_cs" in heal_fn


def main() -> int:
    check_pci_rescan_gate_flake()
    check_named_kobjects()
    check_vfs_mount_snapshot()
    check_lockdep_classes()
    check_linux_followups()
    check_runtime_checker_sfmask()
    print("[w8-followup-hardening-contract] PASS (all 6 items pinned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
