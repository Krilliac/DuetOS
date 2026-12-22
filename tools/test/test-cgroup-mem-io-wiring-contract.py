#!/usr/bin/env python3
"""Contract (L11 Commit 3, Owner #9): cgroup memory.max/memory.high and io.max
are enforced on Linux mm and regular-file I/O paths with observed owned-page
reconciliation (preventing munmap-over-hole charge draining) and lock-safe
per-device I/O window throttling.

Usage: tools/test/test-cgroup-mem-io-wiring-contract.py [repo_root]
"""
import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def body_of(src: str, signature: str):
    start = src.find(signature)
    if start < 0:
        return None
    brace = src.find("{", start)
    if brace < 0:
        return None
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[brace : i + 1]
    return None


fails = []
mm = read("kernel/subsystems/linux/syscall_mm.cpp")
io = read("kernel/subsystems/linux/syscall_io.cpp")
sysc = read("kernel/subsystems/linux/syscall.cpp")
cg_lx = read("kernel/subsystems/linux/cgroup_linux.cpp")
cg = read("kernel/proc/cgroup.cpp")

# B8: DoBrk/TryMmapMemfd/DoMmap/DoMremap/DoMunmap must use exact per-operation
# charged-page reconciliation (never racy global AddressSpaceUserPageCount deltas).
for fn_sig in ("i64 DoBrk(", "i64 TryMmapMemfd(", "i64 DoMmap(", "i64 DoMremap("):
    body = body_of(mm, fn_sig)
    if body is None:
        fails.append(f"syscall_mm.cpp: {fn_sig} missing")
        continue
    if "AddressSpaceUserPageCount(" in body:
        fails.append(f"syscall_mm.cpp {fn_sig} must not reconcile against racy global AddressSpaceUserPageCount")
    for tok in ("LinuxCgroupChargePidMemoryChecked", "LinuxCgroupReconcilePidMemory"):
        if tok not in body:
            fails.append(f"syscall_mm.cpp {fn_sig} lacks {tok}")

# I4 + I1(r3): MAP_FIXED / MREMAP_FIXED must check memory.max net admission BEFORE clearing destination.
for fn_sig in ("i64 TryMmapMemfd(", "i64 DoMmap(", "i64 DoMremap("):
    body = body_of(mm, fn_sig)
    if body is not None:
        pos_cnt = body.find("AddressSpaceCountOwnedNonFilePages(")
        pos_chg = body.find("LinuxCgroupChargePidMemoryChecked(", pos_cnt) if pos_cnt >= 0 else -1
        pos_prep = body.find("PrepareFixedTargetRange(", pos_cnt) if pos_cnt >= 0 else -1
        if pos_cnt < 0 or pos_chg < 0 or pos_prep < 0 or not (pos_cnt < pos_chg < pos_prep):
            fails.append(
                f"syscall_mm.cpp {fn_sig} must run AddressSpaceCountOwnedNonFilePages -> "
                f"LinuxCgroupChargePidMemoryChecked -> PrepareFixedTargetRange in order"
            )

# B5(r3): PrepareFixedTargetRange and DoMunmap must fail closed when AddressSpaceUnmapFileRange < 0.
# Both release owned pages through UnmapOwnedPages, whose result is the exact
# number of pages this call took out of the page tables.
owned_fn = body_of(mm, "u64 UnmapOwnedPages(")
if owned_fn is None:
    fails.append("syscall_mm.cpp: UnmapOwnedPages missing")
else:
    if "unmapped = mm::AddressSpaceUnmapOwnedRange(p->as, begin, end," not in owned_fn or "return unmapped;" not in owned_fn:
        fails.append("syscall_mm.cpp UnmapOwnedPages must return the page count of AddressSpaceUnmapOwnedRange")
# That count goes up only after a page was detached; a leased page is skipped before.
aspace = read("kernel/mm/address_space.cpp")
range_fn = body_of(aspace, "u64 UnmapOwnedPagesInRangeMutationLocked(")
if range_fn is None:
    fails.append("address_space.cpp: UnmapOwnedPagesInRangeMutationLocked missing")
else:
    pos_lease = range_fn.find("if (RangeOverlapsWriteLease(as, retired.virt,")
    pos_detach = range_fn.rfind("DetachUserPageByIndexLocked(as, scan)")
    pos_count = range_fn.find("++retired_count;")
    if pos_lease < 0 or "continue;" not in range_fn[pos_lease : pos_lease + 160] or not pos_lease < pos_detach < pos_count:
        fails.append("address_space.cpp UnmapOwnedPagesInRangeMutationLocked must count only detached pages")
    if range_fn.count("++retired_count;") != 1:
        fails.append("address_space.cpp UnmapOwnedPagesInRangeMutationLocked must count each page once")

prep_fn = body_of(mm, "bool PrepareFixedTargetRange(")
if prep_fn is None:
    fails.append("syscall_mm.cpp: PrepareFixedTargetRange missing")
else:
    pos_file = prep_fn.find("AddressSpaceUnmapFileRange(")
    pos_unmap = prep_fn.find("UnmapOwnedPages(")
    if "(void)mm::AddressSpaceUnmapFileRange(" in prep_fn or pos_file < 0 or pos_unmap < pos_file or "file_rc < 0" not in prep_fn:
        fails.append("syscall_mm.cpp PrepareFixedTargetRange must fail closed when AddressSpaceUnmapFileRange < 0")

munmap = body_of(mm, "i64 DoMunmap(")
if munmap is None:
    fails.append("syscall_mm.cpp: DoMunmap missing")
else:
    if "AddressSpaceUserPageCount(" in munmap:
        fails.append("syscall_mm.cpp DoMunmap must not uncharge via global AddressSpaceUserPageCount")
    if "LinuxCgroupUnchargePidMemoryClamped(" not in munmap or "owned_unmapped = UnmapOwnedPages(" not in munmap:
        fails.append("syscall_mm.cpp DoMunmap must uncharge strictly owned_unmapped pages")
    pos_file_err = munmap.find("if (file_freed < 0)")
    pos_unmap_loop = munmap.find("UnmapOwnedPages(")
    if pos_file_err < 0 or pos_unmap_loop < 0 or pos_file_err >= pos_unmap_loop or "return kENOMEM;" not in munmap[pos_file_err : pos_file_err + 80]:
        fails.append("syscall_mm.cpp DoMunmap must return kENOMEM when AddressSpaceUnmapFileRange < 0 before UnmapOwnedPages")

if "LinuxCgroupUnchargePidMemoryClamped(" not in sysc or "LinuxCgroupChargePidMemoryChecked(" not in sysc:
    fails.append("syscall.cpp: execve must uncharge old image and charge replacement image pages")

# B7 + I3 + B4(r3): EnforceCgroupIoThrottle must be result-bearing (returns i64, -EINTR on kill
# BEFORE charging/retrying), pass a window-generation receipt, and run outside LinuxFdIoGuard / LinuxAppendSection.
io_fn = body_of(io, "i64 EnforceCgroupIoThrottle(")
if io_fn is None:
    fails.append("syscall_io.cpp: EnforceCgroupIoThrottle must return i64 (result-bearing)")
else:
    pos_kill = io_fn.find("SchedCurrentTaskKillPending()")
    pos_io_chg = io_fn.find("LinuxCgroupChargePidIo(")
    if "return kEINTR;" not in io_fn or pos_kill < 0 or pos_io_chg < 0 or pos_kill >= pos_io_chg:
        fails.append("syscall_io.cpp: EnforceCgroupIoThrottle must check SchedCurrentTaskKillPending() before charging/retrying")

read_body = body_of(io, "i64 ReadRegularAcquired(")
write_body = body_of(io, "i64 WriteRegularAcquired(")
if read_body is None or "EnforceCgroupIoThrottle(" not in read_body or "io_rc < 0" not in read_body:
    fails.append("syscall_io.cpp: ReadRegularAcquired must check EnforceCgroupIoThrottle result")
else:
    pos_exit = read_body.find("LinuxFdIoGuardExit(&guard);")
    pos_thr = read_body.find("EnforceCgroupIoThrottle(")
    if pos_exit < 0 or pos_thr < 0 or pos_exit >= pos_thr:
        fails.append("syscall_io.cpp: ReadRegularAcquired must drop LinuxFdIoGuard before EnforceCgroupIoThrottle")

if write_body is None or "EnforceCgroupIoThrottle(" not in write_body or "io_rc < 0" not in write_body:
    fails.append("syscall_io.cpp: WriteRegularAcquired must check EnforceCgroupIoThrottle result")
else:
    pos_exit = write_body.find("LinuxFdIoGuardExit(&guard);")
    pos_thr = write_body.find("EnforceCgroupIoThrottle(")
    pos_app = write_body.find("LinuxAppendSection append_section")
    if pos_exit < 0 or pos_thr < 0 or pos_exit >= pos_thr:
        fails.append("syscall_io.cpp: WriteRegularAcquired must drop LinuxFdIoGuard before EnforceCgroupIoThrottle")
    if pos_app < 0 or pos_thr >= pos_app:
        fails.append("syscall_io.cpp: EnforceCgroupIoThrottle must run BEFORE LinuxAppendSection")

if "CgroupTableUnchargePidMemoryClamped(" not in cg:
    fails.append("cgroup.cpp: CgroupTableUnchargePidMemoryClamped missing")
# Verify memory.max enforcement & exit fast-path in cgroup_linux.cpp actually reject / fast-skip.
charge_pid_mem = body_of(cg_lx, "i64 LinuxCgroupChargePidMemoryChecked(")
if charge_pid_mem is None or "CgroupStatus::MemoryLimitExceeded" not in charge_pid_mem:
    fails.append("cgroup_linux.cpp: LinuxCgroupChargePidMemoryChecked must enforce MemoryLimitExceeded")
exit_fn = body_of(cg_lx, "void LinuxCgroupOnTaskExit(")
if exit_fn is None or "BoundThreadChargesLoad() == 0u" not in exit_fn:
    fails.append("cgroup_linux.cpp: LinuxCgroupOnTaskExit lacks lock-free BoundThreadChargesLoad() == 0u fast path")
io_apply = body_of(cg_lx, "i64 ApplyIoMaxWrite(")
if io_apply is None or "if (parsed == 0ULL)" not in io_apply:
    fails.append("cgroup_linux.cpp: ApplyIoMaxWrite must reject 0 limits with kErrInval")
io_charge = body_of(cg_lx, "u64 LinuxCgroupChargePidIo(")
if io_charge is None or "ActiveIoRulesLoad() == 0u" not in io_charge or "eff_now" not in io_charge or "window_gen" not in io_charge:
    fails.append("cgroup_linux.cpp: LinuxCgroupChargePidIo lacks fast-skip, monotonic eff_now clamp, or window_gen stamp")
io_refund = body_of(cg_lx, "void LinuxCgroupRefundPidIoBytes(const LinuxCgroupIoChargeReceipt&")
if io_refund is None or "win.window_gen != e.window_gen" not in io_refund:
    fails.append("cgroup_linux.cpp: LinuxCgroupRefundPidIoBytes must verify receipt window_gen under g_ext_lock")
if "now_us < win.window_start_us ||" in cg_lx:
    fails.append("cgroup_linux.cpp: out-of-order now_us must not reset IoRuleWindow")

for f in fails:
    print("FAIL:", f)
if not fails:
    print("PASS: cgroup memory.max + io.max wiring contract")
sys.exit(1 if fails else 0)
