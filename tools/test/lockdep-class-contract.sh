#!/usr/bin/env bash
# tools/test/lockdep-class-contract.sh
#
# Static contract: ipc/proc/ingress/workpool locks stay inside lockdep
# coverage.
#   1. canonical LockClass ids in kernel/sync/lockdep.h are unique and stay
#      below the self-test scratch base (property checks);
#   2. every class below is registered in lockdep.cpp and referenced by the
#      file that owns the lock;
#   3. covered init sites never fall back to kLockClassUnclassified.
# Usage: tools/test/lockdep-class-contract.sh [repo-root]
set -uo pipefail
ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
H="${ROOT}/kernel/sync/lockdep.h"
C="${ROOT}/kernel/sync/lockdep.cpp"
SCRATCH_BASE=$((0x40)) # keep in sync with lockdep.h scratch-range comment
fail=0

defs=$(grep -oE 'inline constexpr LockClass kLockClass[A-Za-z0-9_]+ = 0x[0-9A-Fa-f]+' "$H" | awk '{print $4, $NF}')
dups=$(printf '%s\n' "$defs" | awk '{print $2}' | while read -r v; do printf '%d\n' "$((v))"; done | sort -n | uniq -d)
if [ -n "$dups" ]; then
    echo "FAIL: duplicate LockClass ids: $dups"
    fail=1
fi
while read -r name v; do
    [ -z "$name" ] && continue
    if [ "$((v))" -ge "$SCRATCH_BASE" ]; then
        echo "FAIL: ${name}=${v} collides with the lockdep self-test scratch range"
        fail=1
    fi
done <<< "$defs"

while read -r cls file; do
    [ -z "$cls" ] && continue
    grep -qE "inline constexpr LockClass ${cls} = 0x" "$H" || { echo "FAIL: ${cls} not defined"; fail=1; }
    grep -qE "LockdepRegisterClass\(${cls}," "$C" || { echo "FAIL: ${cls} not registered"; fail=1; }
    grep -q "${cls}" "${ROOT}/${file}" || { echo "FAIL: ${file} does not use ${cls}"; fail=1; }
done <<'EOF'
kLockClassHandleTable kernel/proc/process.cpp
kLockClassHandleTable kernel/ipc/handle_table_selftest.cpp
kLockClassObjectTransfer kernel/ipc/object_transfer.cpp
kLockClassChannelCore kernel/ipc/channel_core.cpp
kLockClassChannelEpoch kernel/ipc/channel_core.cpp
kLockClassMessageRing kernel/ipc/message_ring.cpp
kLockClassServiceDirectory kernel/core/service_directory.cpp
kLockClassServiceEndpointOwner kernel/core/service_endpoint.cpp
kLockClassServiceEndpointIngress kernel/syscall/service_endpoint_ingress.cpp
kLockClassServiceControlIngress kernel/syscall/service_control_ingress.cpp
kLockClassJob kernel/proc/job.cpp
kLockClassCgroup kernel/proc/cgroup.cpp
kLockClassThreadGroup kernel/proc/thread_group.cpp
kLockClassResourceDomain kernel/proc/resource_domain.cpp
kLockClassNamedKObjects kernel/ipc/named_kobjects.cpp
kLockClassProcDllLoad kernel/proc/process.cpp
kLockClassProcWin32Heap kernel/proc/process.cpp
kLockClassProcLinuxSigqueue kernel/proc/process.cpp
kLockClassProcLinuxCwd kernel/proc/process.cpp
kLockClassProcSecurityState kernel/proc/process.cpp
kLockClassWorkPoolLane kernel/sched/workpool.cpp
kLockClassWorkPoolInner kernel/sched/workpool.cpp
kLockClassVfsQuota kernel/fs/vfs.cpp
kLockClassFileLocks kernel/fs/locks.cpp
kLockClassLinuxVfork kernel/subsystems/linux/syscall_clone.cpp
EOF

# Check every file covered by the table above (excluding pure self-test files)
# plus explicit core lock owners, stripping // comments so prose mentions do
# not false-positive while any live `.class_id = kLockClassUnclassified` fails.
for f in kernel/ipc/object_transfer.cpp kernel/ipc/channel_core.cpp kernel/ipc/message_ring.cpp \
         kernel/ipc/named_kobjects.cpp kernel/core/service_directory.cpp kernel/core/service_endpoint.cpp \
         kernel/syscall/service_endpoint_ingress.cpp kernel/syscall/service_control_ingress.cpp \
         kernel/proc/job.cpp kernel/proc/cgroup.cpp kernel/proc/thread_group.cpp \
         kernel/proc/resource_domain.cpp kernel/proc/process.cpp kernel/sched/workpool.cpp \
         kernel/fs/vfs.cpp kernel/fs/locks.cpp kernel/subsystems/linux/syscall_clone.cpp; do
    if sed -E 's://.*$::' "${ROOT}/${f}" | grep -nE 'class_id[[:space:]]*=[[:space:]]*(::duetos::)?(sync::)?kLockClassUnclassified\b'; then
        echo "FAIL: ${f} still initialises a lock as Unclassified"
        fail=1
    fi
done

[ "$fail" -eq 0 ] && echo "lockdep-class-contract: PASS"
exit "$fail"
