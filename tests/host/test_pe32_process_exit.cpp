// Hosted ASan + UBSan test, lane n-rv-pe32, finding loader-2-1: a 32-bit
// program can end its whole process.
//
// `int $0x80` from 32-bit code zero-extends its registers, so the
// GetCurrentProcess() handle reaches the kernel as 0x00000000FFFFFFFF. The
// SYS_PROCESS_TERMINATE case only knew the 64-bit -1, and the page a PE32
// import without a provider is bound to used SYS_EXIT, which ends one thread.
//
// The case body and the stub bytes are extracted verbatim from syscall.cpp and
// thunks.cpp; the stub's few instructions are decoded into the registers the
// kernel would see and handed to the case.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"

#include <cstring>
#include <initializer_list>

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;

duetos::core::Process g_proc{};
duetos::core::Process g_other{};

u32 g_self_exits = 0;
u32 g_self_code = 0;
u32 g_kills = 0;
const duetos::core::Process* g_kill_target = nullptr;
u32 g_kill_code = 0;
u32 g_lookups = 0;
u64 g_lookup_handle = 0;
bool g_lookup_hits = false;
u32 g_denials = 0;
u64 g_copy_from = 0;

void Reset(bool pe32)
{
    g_self_exits = g_self_code = g_kills = g_kill_code = g_lookups = g_denials = 0;
    g_kill_target = nullptr;
    g_lookup_handle = 0;
    g_lookup_hits = false;
    g_copy_from = 0;
    g_proc.user_is_pe32 = pe32;
}
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
void ProcessRelease(Process*) {}
Process* ProcessLookupWin32ProcessHandleRetained(Process*, u64 handle, bool* creator)
{
    ++g_lookups;
    g_lookup_handle = handle;
    if (creator != nullptr)
        *creator = g_lookup_hits;
    return g_lookup_hits ? &g_other : nullptr;
}
bool ProcessHasCap(const Process*, Cap)
{
    return false;
}
u64 RecordSandboxDenial(Cap)
{
    return ++g_denials;
}
bool ProcessMayControlChild(const Process*, const Process*)
{
    return true;
}
bool ProcessMayDebug(const Process*, const Process*)
{
    return false;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    g_copy_from = reinterpret_cast<u64>(src);
    std::memset(dst, 0, len);
    return true;
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedRequestCurrentExit(KillReason, u32 exit_code)
{
    ++g_self_exits;
    g_self_code = exit_code;
}
u64 SchedKillByProcess(core::Process* target, u32 exit_code)
{
    ++g_kills;
    g_kill_target = target;
    g_kill_code = exit_code;
    return 1;
}
} // namespace duetos::sched

namespace duetos::core
{
namespace
{
#include "pe32_exit_status_constants.inc"

void ProcessTerminateCase(arch::TrapFrame* frame)
{
#include "pe32_exit_case_process_terminate.inc"
}
} // namespace
} // namespace duetos::core

namespace duetos::subsystems::win32
{
#include "pe32_exit_thunks32.inc"
} // namespace duetos::subsystems::win32

namespace
{
void Terminate(u64 handle, u64 code)
{
    duetos::arch::TrapFrame f{};
    f.rax = 145;
    f.rdi = handle;
    f.rsi = code;
    f.rsp = 0x1234;
    duetos::core::ProcessTerminateCase(&f);
}

void ExpectWholeProcess(u32 code)
{
    EXPECT_EQ(g_self_exits, 1u);
    EXPECT_EQ(g_self_code, code);
    EXPECT_EQ(g_kills, 1u);
    EXPECT_TRUE(g_kill_target == &g_proc);
    EXPECT_EQ(g_kill_code, code);
    EXPECT_EQ(g_lookups, 0u);
    EXPECT_EQ(g_denials, 0u);
}

// The registers at the stub's `int $0x80`. Only what the stub may contain is
// decoded: mov eax/ecx/ebx, imm32.
struct Regs32
{
    u32 eax, ebx, ecx;
    bool reached_int80;
};
Regs32 DecodeStub(const u8* p, u64 len)
{
    Regs32 r{};
    for (u64 i = 0; i < len;)
    {
        if (p[i] == 0xCD && i + 1 < len && p[i + 1] == 0x80)
        {
            r.reached_int80 = true;
            return r;
        }
        if (i + 5 > len || (p[i] != 0xB8 && p[i] != 0xB9 && p[i] != 0xBB))
            return r;
        u32 imm = 0;
        std::memcpy(&imm, p + i + 1, sizeof(imm));
        (p[i] == 0xB8 ? r.eax : p[i] == 0xB9 ? r.ecx : r.ebx) = imm;
        i += 5;
    }
    return r;
}
} // namespace

int main()
{
    // The 64-bit handle ends the whole process, from either kind of program.
    for (const bool pe32 : {false, true})
    {
        Reset(pe32);
        Terminate(~0ULL, 7);
        ExpectWholeProcess(7);
    }

    // The same handle as a 32-bit register carries it. Exit codes are DWORDs.
    for (const u32 code : {0u, 1u, 0x7FFFFFFFu, 0xC0000409u, 0xFFFFFFFFu})
    {
        Reset(true);
        Terminate(0xFFFFFFFFULL, code);
        ExpectWholeProcess(code);
    }

    // From 64-bit code that value is no pseudo-handle.
    Reset(false);
    Terminate(0xFFFFFFFFULL, 7);
    EXPECT_EQ(g_self_exits + g_kills, 0u);
    EXPECT_EQ(g_lookups, 1u);

    // GetCurrentThread(), NULL and a stale handle never end a PE32 caller.
    for (const u64 handle : {0xFFFFFFFEULL, 0ULL, 0x700ULL, 0x1FFFFFFFFULL})
    {
        Reset(true);
        Terminate(handle, 7);
        EXPECT_EQ(g_self_exits + g_kills, 0u);
        EXPECT_EQ(g_lookup_handle, handle);
    }

    // A handle to a child still ends the child, not the caller.
    Reset(true);
    g_lookup_hits = true;
    Terminate(0x700, 42);
    EXPECT_EQ(g_self_exits, 0u);
    EXPECT_EQ(g_kills, 1u);
    EXPECT_TRUE(g_kill_target == &g_other);
    EXPECT_EQ(g_kill_code, 42u);

    // An import no DLL provides ends the program, not the thread that called it.
    const Regs32 stub =
        DecodeStub(duetos::subsystems::win32::kThunks32Bytes, sizeof(duetos::subsystems::win32::kThunks32Bytes));
    EXPECT_TRUE(stub.reached_int80);
    EXPECT_EQ(stub.eax, 145u);
    Reset(true);
    if (stub.eax == 145u)
        Terminate(stub.ebx, stub.ecx);
    ExpectWholeProcess(0xDEAD0042u);
    // The log names the call site: the return address on the 32-bit stack.
    EXPECT_EQ(g_copy_from, 0x1234u);

    return duetos_host_test::finish_main("pe32_process_exit");
}
