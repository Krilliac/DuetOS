// Hosted ASan + UBSan test, lane LG-win32-kernel-syscalls, triage-B S22:
// SysJobAssign accepted any live process handle. SYS_PROCESS_TERMINATE
// re-checks kCapDebug on every foreign termination, but assigning a foreign
// process to a job (and so giving job-terminate reach over it) only needed a
// handle that had been opened while the cap was held. Assigning a foreign
// handle must now re-check kCapDebug live; assigning the caller itself
// (handle -1, or a handle that resolves to the caller) needs no cap.
//
// SysJobAssign is extracted verbatim from job_syscall.cpp
// (host_kernel_function) and runs against recording fakes.

#include "host_test_helper.h"

#include "log/klog.h"
#include "proc/job.h"
#include "proc/process.h"
#include "sched/sched.h"

namespace
{
using duetos::i64;
using duetos::u64;
namespace core = duetos::core;

alignas(16) unsigned char g_caller_storage[16];
alignas(16) unsigned char g_other_storage[16];

core::Process* Caller()
{
    return reinterpret_cast<core::Process*>(g_caller_storage);
}
core::Process* Other()
{
    return reinterpret_cast<core::Process*>(g_other_storage);
}

bool g_have_debug = true;
bool g_may_debug = true; // LSEC ProcessMayDebug subset-rule verdict
u64 g_denials = 0;
u64 g_assign_calls = 0;
i64 g_retains = 0; // retains minus releases
core::Process* g_lookup_result = nullptr;
core::JobAssignResult g_assign_result = core::JobAssignResult::Assigned;

void Reset()
{
    g_have_debug = true;
    g_may_debug = true;
    g_denials = 0;
    g_assign_calls = 0;
    g_retains = 0;
    g_lookup_result = Other();
    g_assign_result = core::JobAssignResult::Assigned;
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return Caller();
}
void ProcessRetain(Process*)
{
    ++g_retains;
}
void ProcessRelease(Process*)
{
    --g_retains;
}
Process* ProcessLookupWin32ProcessHandleRetained(Process*, u64, bool*)
{
    if (g_lookup_result != nullptr)
        ++g_retains;
    return g_lookup_result;
}
ProcessKey ProcessKeySnapshot(const Process*)
{
    return ProcessKey{1, 1};
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return cap == kCapDebug ? g_have_debug : true;
}
// LSEC-sec-boundary: SysJobAssign first applies the ProcessMayDebug subset
// rule (self always passes in production).
bool ProcessMayDebug(const Process* caller, const Process* target)
{
    return caller == target || g_may_debug;
}
u64 RecordSandboxDenial(Cap)
{
    return ++g_denials;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
core::JobAssignResult SchedAssignProcessToJob(core::JobKey, core::ProcessKey, core::Process*)
{
    ++g_assign_calls;
    return g_assign_result;
}
} // namespace duetos::sched

namespace duetos::subsystems::win32
{
namespace
{
bool DecodeJobHandle(u64 handle, core::JobKey* out_key)
{
    out_key->slot = 1;
    out_key->generation = handle;
    return true;
}
} // namespace

#include "lg_job_assign.inc"
} // namespace duetos::subsystems::win32

int main()
{
    using duetos::subsystems::win32::SysJobAssign;
    constexpr u64 kJob = 0x1234;
    constexpr u64 kForeignHandle = 0x700;
    constexpr u64 kSelfHandle = static_cast<u64>(-1);

    // Foreign handle, Debug held: assigned.
    Reset();
    EXPECT_EQ(SysJobAssign(kJob, kForeignHandle), 0);
    EXPECT_EQ(g_assign_calls, 1u);
    EXPECT_EQ(g_denials, 0u);
    EXPECT_EQ(g_retains, 0);

    // Foreign handle, Debug revoked after the handle was opened: refused
    // before the scheduler is touched, denial recorded, lookup ref dropped.
    Reset();
    g_have_debug = false;
    EXPECT_EQ(SysJobAssign(kJob, kForeignHandle), -1);
    EXPECT_EQ(g_assign_calls, 0u);
    EXPECT_EQ(g_denials, 1u);
    EXPECT_EQ(g_retains, 0);

    // Self via NtCurrentProcess(): never needs Debug.
    Reset();
    g_have_debug = false;
    EXPECT_EQ(SysJobAssign(kJob, kSelfHandle), 0);
    EXPECT_EQ(g_assign_calls, 1u);
    EXPECT_EQ(g_denials, 0u);
    EXPECT_EQ(g_retains, 0);

    // A real handle that resolves to the caller is still "self".
    Reset();
    g_have_debug = false;
    g_lookup_result = Caller();
    EXPECT_EQ(SysJobAssign(kJob, kForeignHandle), 0);
    EXPECT_EQ(g_assign_calls, 1u);
    EXPECT_EQ(g_denials, 0u);
    EXPECT_EQ(g_retains, 0);

    // Foreign handle, Debug held, but the ProcessMayDebug subset rule refuses
    // the target: -1 before the scheduler is touched, lookup ref dropped.
    Reset();
    g_may_debug = false;
    EXPECT_EQ(SysJobAssign(kJob, kForeignHandle), -1);
    EXPECT_EQ(g_assign_calls, 0u);
    EXPECT_EQ(g_retains, 0);

    // Unresolvable handle: -1 with no denial and no leaked reference.
    Reset();
    g_lookup_result = nullptr;
    EXPECT_EQ(SysJobAssign(kJob, kForeignHandle), -1);
    EXPECT_EQ(g_assign_calls, 0u);
    EXPECT_EQ(g_denials, 0u);
    EXPECT_EQ(g_retains, 0);

    return ::duetos_host_test::finish_main("lg_job_assign_debug_recheck");
}
