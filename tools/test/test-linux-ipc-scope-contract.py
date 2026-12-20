#!/usr/bin/env python3
"""Contract: Linux SysV/POSIX IPC is scoped to the caller's ResourceDomain.

WHY
    SysV shm/sem/msg and POSIX mq were one machine-wide namespace keyed only by
    the i32 key or the mq name, so a sandboxed ELF in another ResourceDomain
    could resolve, attach, send to or semop on any object another domain
    created. Keys and names are now per-scope, ids from another scope look like
    a missing id (Hidden) unless the caller holds kCapDebug and the object's
    other-class mode bits allow it. The check lives where the family lock is
    held during the id match, so this contract looks at those functions.

Usage: tools/test/test-linux-ipc-scope-contract.py [repo_root]
"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
sysv = (root / "kernel/subsystems/linux/sysv_ipc.cpp").read_text(encoding="utf-8")
mq = (root / "kernel/subsystems/linux/msg_queues.cpp").read_text(encoding="utf-8")
failures = []


def body(src, name):
    m = re.search(r"\n[^\n]*\b" + re.escape(name) + r"\((?:[^)]|\n)*\)\s*\n\{", src)
    if not m:
        return None
    i, depth = m.end() - 1, 0
    for j in range(i, len(src)):
        depth += {"{": 1, "}": -1}.get(src[j], 0)
        if depth == 0:
            return src[i:j + 1]
    return None


def code(text):
    return None if text is None else re.sub(r"//[^\n]*", "", text)


def need(cond, msg):
    if not cond:
        failures.append(msg)


for struct, src in (("ShmSegment", sysv), ("SemSet", sysv), ("SysvMq", mq), ("PosixMq", mq)):
    m = re.search(r"struct " + struct + r"\s*\{(.*?)\n\};", src, re.S)
    need(m and "ipc::NamedKObjectScope scope;" in m.group(1), f"{struct} lacks a scope field")

need(re.search(r"ShmFindByKeyLocked\(i32 key, const ipc::NamedKObjectScope& scope\)", sysv),
     "ShmFindByKeyLocked is not scope-keyed")
need("stay shareable by design" not in sysv, "stale 'shareable by design' comment remains")

for name, src, token in (
    ("ShmFindByKeyLocked", sysv, "LinuxIpcKeyVisible"),
    ("ShmAlloc", sysv, "LinuxIpcKeyVisible"),
    ("ShmValidateAttachIngress", sysv, "LinuxIpcCheckAccess"),
    ("DoShmat", sysv, "LinuxIpcCheckAccess"),
    ("DoShmctl", sysv, "LinuxIpcCheckAccess"),
    ("SemFindByKeyLocked", sysv, "LinuxIpcKeyVisible"),
    ("SemAllocLocked", sysv, "LinuxIpcScopeHasRoom"),
    ("SemValidateIngress", sysv, "LinuxIpcCheckAccess"),
    ("SemOperate", sysv, "LinuxIpcCheckAccess"),
    ("DoSemctl", sysv, "LinuxIpcCheckAccess"),
    ("SysvMqFindByKey", mq, "LinuxIpcKeyVisible"),
    ("SysvMqAlloc", mq, "LinuxIpcScopeHasRoom"),
    ("DoMsgsnd", mq, "LinuxIpcCheckAccess"),
    ("DoMsgrcv", mq, "LinuxIpcCheckAccess"),
    ("DoMsgctl", mq, "LinuxIpcCheckAccess"),
    ("PosixMqFindByName", mq, "LinuxIpcKeyVisible"),
    ("PosixMqAlloc", mq, "LinuxIpcScopeHasRoom"),
):
    b = body(src, name)
    need(b is not None and token in b, f"{name} does not apply {token}")

for name, src in (("DoShmget", sysv), ("DoSemget", sysv), ("DoMsgget", mq), ("DoMqOpen", mq), ("DoMqUnlink", mq)):
    b = body(src, name)
    need(b is not None and "LinuxIpcRequesterScope" in b, f"{name} does not derive the requester scope")

for name, src in (("DoShmctl", sysv), ("DoSemctl", sysv), ("DoMsgctl", mq)):
    b = body(src, name)
    need(b is not None and "kLinuxIpcWantSet" in b, f"{name} must refuse cross-scope IPC_SET (kLinuxIpcWantSet)")

for name, src in (("DoShmctl", sysv), ("DoSemctl", sysv), ("DoMsgctl", mq)):
    b = body(src, name)
    need(b is not None and "kCapServiceControl" in b, f"{name}: cross-scope IPC_RMID must need kCapServiceControl, not bare kCapDebug")

b = code(body(mq, "DoMqUnlink"))
need(b is not None and "kCapServiceControl" in b and "kCapDebug" not in b,
     "DoMqUnlink: unlinking a queue the caller did not create must need kCapServiceControl, not kCapDebug")

cg = (root / "kernel/subsystems/linux/cgroup_linux.cpp").read_text(encoding="utf-8", errors="replace")
need("ProcessMayDebug(caller" in cg, "cgroup.procs writer must gate a non-ServiceControl caller on ProcessMayDebug")
wv = code(body(cg, "WriteCgroupRelPathValidated"))
need(wv is not None and wv.count("CallerMayLimitCgroup(") >= 2,
     "WriteCgroupRelPathValidated must narrow io.max and core limit writes with CallerMayLimitCgroup")
need(wv is not None and "RecordSandboxDenial" not in wv,
     "cgroup ProcessMayDebug refusals must not be RecordSandboxDenial'd (debug-access policy)")
need("WriteCgroupRelPathValidated(nullptr" not in cg,
     "no cgroup write may reach WriteCgroupRelPathValidated without the writing process")
lim = code(body(cg, "CallerMayLimitCgroup"))
need(lim is not None and "ProcessMayDebug(" in lim and "CgroupWithDefaultTableLocked(" in lim,
     "CallerMayLimitCgroup must check ProcessMayDebug against the snapshotted subtree members")

for fn in ("LinuxIpcScopeSelfTest",):
    need(fn in sysv and fn in mq, f"{fn} is missing from sysv_ipc.cpp or msg_queues.cpp")

if failures:
    for f in failures:
        print("FAIL:", f)
    sys.exit(1)
print("linux_ipc_scope_contract: PASS")
