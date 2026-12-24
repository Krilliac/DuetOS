// The endings of a panic that lie outside core::Panic: a CPU fault inside the
// dump, a double fault, a wild kernel RIP and an NMI. Each one halts its CPU.
//
// The chipset watchdog is held from the start of a panic. An ending that does
// not let it run again leaves the machine halted for good, without the reset
// that `watchdog=1` promises. But only the CPU that owns the panic may end the
// hold: another CPU that faults meanwhile would start the countdown under the
// owner's dump.
//
// Compiled verbatim from kernel/arch/x86_64/traps.cpp, watchdog.cpp and
// panic_wait.cpp. The host refuses `cli` and `hlt` (SIGSEGV): `cli` is stepped
// over, `hlt` is the end of that CPU.

#include "host_test_helper.h"

#include "util/types.h"

#include <csetjmp>
#include <csignal>
#include <initializer_list>
#include <ucontext.h>

#include <atomic>
#include <thread>
#include <vector>

using namespace duetos;

namespace
{
thread_local u32 t_cpu = 0; // the CPU this thread plays
sigjmp_buf g_halted;
u32 g_releases = 0;        // countdowns started
u32 g_debugger_breaks = 0; // int3 taken
bool g_panic_wait = false; // panic_wait=gdb

void OnPrivileged(int, siginfo_t*, void* context)
{
    auto* uc = static_cast<ucontext_t*>(context);
    const auto* rip = reinterpret_cast<const unsigned char*>(uc->uc_mcontext.gregs[REG_RIP]);
    if (*rip == 0xFA) // cli
    {
        ++uc->uc_mcontext.gregs[REG_RIP];
        return;
    }
    if (*rip == 0xF4) // hlt
        siglongjmp(g_halted, 1);
    std::signal(SIGSEGV, SIG_DFL); // a real crash: fault again
}

void OnBreakpoint(int)
{
    ++g_debugger_breaks;
}
} // namespace

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return t_cpu;
}
struct PerCpu
{
    u64 panic_snapshot_rip, panic_snapshot_rsp, panic_snapshot_cr2, panic_snapshot_rflags;
    void* panic_snapshot_task;
    void* current_task;
    u32 panic_snapshot_irq_depth, panic_snapshot_held_lock_count, held_locks_count, panic_snapshot_valid;
    u64 held_lock_rips[4];
    void* held_locks[4];
    u64 panic_snapshot_topmost_lock_acq_rip;
    void* panic_snapshot_topmost_lock_addr;
};
PerCpu g_percpu = {};
bool BspInstalled()
{
    return true;
}
PerCpu* CurrentCpu()
{
    return &g_percpu;
}
} // namespace duetos::cpu

namespace duetos::mm
{
bool IsBootStackGuardFault(u64)
{
    return false;
}
bool IsKernelStackGuardFault(u64)
{
    return false;
}
bool SafeReadKernel(void*, const void*, u64)
{
    return false;
}
} // namespace duetos::mm

namespace duetos::diag
{
bool PanicWaitArmed()
{
    return g_panic_wait;
}
} // namespace duetos::diag

namespace duetos::arch
{
struct TrapFrame
{
    u64 vector, error_code, rip, cs, rflags, rsp, ss, rbp;
    u64 rax, rbx, rcx, rdx, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15;
};
[[noreturn]] void Halt()
{
    siglongjmp(g_halted, 1);
}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void SerialEnterPanicMode() {}
void SerialWriteNRecursiveFault(const char*, u64) {}
u64 ReadCr2()
{
    return 0;
}
u64 ReadCr3()
{
    return 0;
}
u64 ReadMsr(u32)
{
    return 0;
}
u32 IrqNestDepthRaw()
{
    return 0;
}

u32 g_panic_in_progress = 0;
#include "pe_in_progress.inc"
#include "pe_mark.inc"

#include "pe_owned.inc"
} // namespace duetos::arch

namespace duetos::drivers::watchdog
{
#include "pe_state_enum.inc"
u32 g_state = kOff;
struct
{
    int kind;
} g_hw;
constexpr int kIo = 0;
void WatchdogRelease(int, int)
{
    ++g_releases;
}
#include "pe_panic_done.inc"
} // namespace duetos::drivers::watchdog

namespace duetos::arch
{
#include "pe_recursive_fault.inc"

extern u8 _text_start[1];
extern u8 _text_end[1];
u8 _text_start[1];
u8 _text_end[1];

// The spans end with the brace that closes their block, here the function.
void DoubleFault(TrapFrame* frame)
{
#include "pe_double_fault.inc"
}

void WildRip(TrapFrame* frame)
{
#include "pe_wild_rip.inc"

    // NMI that is neither the NMI watchdog's nor a debugger's.
    void HaltingNmi(TrapFrame * frame)
    {
#include "pe_nmi_halt.inc"
    } // namespace duetos::arch

    namespace duetos::diag
    {
#include "pe_wait.inc"
    } // namespace duetos::diag

    namespace
    {
    namespace wd = drivers::watchdog;

    // Did the CPU halt? False: it came back.
    template <typename Fn> bool Halts(u32 cpu, Fn fn)
    {
        t_cpu = cpu;
        if (sigsetjmp(g_halted, 1) != 0)
            return true;
        fn();
        return false;
    }

    // CPU `owner` panicked and is writing its dump.
    void Panicking(u32 owner)
    {
        __atomic_store_n(&arch::g_panic_in_progress, 0u, __ATOMIC_RELAXED);
        t_cpu = owner;
        EXPECT_TRUE(arch::PanicInProgressMark());
        wd::g_state = wd::kPaused;
        g_releases = 0;
    }

    arch::TrapFrame Frame(u64 vector, u64 rip)
    {
        arch::TrapFrame frame{};
        frame.vector = vector;
        frame.cs = 0x08;
        frame.rip = rip;
        return frame;
    }

    void TestFaultInsideTheDump()
    {
        const auto fault = [] { arch::HaltOnRecursiveFault(14, 0x1000); };
        for (const u32 owner : {0u, 1u, 63u})
        {
            Panicking(owner);
            // Another CPU faults first: the owner still writes.
            EXPECT_TRUE(Halts(owner + 1, fault));
            EXPECT_EQ(g_releases, 0u);
            EXPECT_TRUE(Halts(owner, fault));
            EXPECT_EQ(g_releases, 1u);
            // A fault while it halts does not start the countdown over.
            EXPECT_TRUE(Halts(owner, fault));
            EXPECT_EQ(g_releases, 1u);
        }
        // panic_wait=gdb keeps the hold here too.
        Panicking(0);
        g_panic_wait = true;
        EXPECT_TRUE(Halts(0, fault));
        EXPECT_EQ(g_releases, 0u);
        g_panic_wait = false;
    }

    void TestDoubleFaultInsideTheDump()
    {
        static arch::TrapFrame frame = Frame(8, 0xFFFFFFFF80100000ULL);
        const auto fault = [] { arch::DoubleFault(&frame); };
        Panicking(1);
        EXPECT_TRUE(Halts(0, fault));
        EXPECT_EQ(g_releases, 0u);
        EXPECT_TRUE(Halts(1, fault));
        EXPECT_EQ(g_releases, 1u);
        // The first thing that went wrong: nobody holds the timer, and with no
        // CPU left to reload it, it runs out by itself.
        __atomic_store_n(&arch::g_panic_in_progress, 0u, __ATOMIC_RELAXED);
        wd::g_state = wd::kArmed;
        g_releases = 0;
        EXPECT_TRUE(Halts(0, fault));
        EXPECT_EQ(g_releases, 0u);
        EXPECT_TRUE(arch::PanicInProgress());
    }

    void TestWildRipInsideTheDump()
    {
        static arch::TrapFrame frame = Frame(6, 0); // call through a null pointer
        const auto fault = [] { arch::WildRip(&frame); };
        // Only the first one ever writes its record. Both kinds of ending count.
        for (int round = 0; round < 2; ++round)
        {
            Panicking(1);
            EXPECT_TRUE(Halts(1, fault));
            EXPECT_EQ(g_releases, 1u);
            Panicking(1);
            EXPECT_TRUE(Halts(0, fault));
            EXPECT_EQ(g_releases, 0u);
        }
        // Any other RIP is none of its business.
        static arch::TrapFrame sane = Frame(6, 0xFFFFFFFF80100000ULL);
        EXPECT_FALSE(Halts(1, [] { arch::WildRip(&sane); }));
        static arch::TrapFrame user = Frame(6, 0);
        user.cs = 0x2B;
        EXPECT_FALSE(Halts(1, [] { arch::WildRip(&user); }));
    }

    void TestNmiInsideTheDump()
    {
        static arch::TrapFrame frame = Frame(2, 0xFFFFFFFF80100000ULL);
        const auto nmi = [] { arch::HaltingNmi(&frame); };
        Panicking(2);
        // The broadcast that stops the other CPUs.
        EXPECT_TRUE(Halts(0, nmi));
        EXPECT_TRUE(Halts(1, nmi));
        EXPECT_EQ(g_releases, 0u);
        // A hardware NMI cuts the owner's dump short.
        EXPECT_TRUE(Halts(2, nmi));
        EXPECT_EQ(g_releases, 1u);
    }

    // Two CPUs that panic at once: one dumps, the other halts. If both went on,
    // each would stop the other with its NMI and no dump would come out.
    void TestOneCpuOwnsThePanic()
    {
        constexpr u32 kCpus = 4;
        u32 wrong = 0;
        for (u32 round = 0; round < 500; ++round)
        {
            __atomic_store_n(&arch::g_panic_in_progress, 0u, __ATOMIC_RELAXED);
            std::atomic<u32> ready{0};
            std::atomic<u32> owners{0};
            std::vector<std::thread> cpus;
            for (u32 cpu = 0; cpu < kCpus; ++cpu)
            {
                cpus.emplace_back(
                    [&, cpu]
                    {
                        t_cpu = cpu;
                        ready.fetch_add(1);
                        while (ready.load() != kCpus)
                            std::this_thread::yield();
                        if (arch::PanicInProgressMark())
                            owners.fetch_add(1);
                    });
            }
            for (std::thread& cpu : cpus)
                cpu.join();
            wrong += owners.load() == 1u ? 0u : 1u;
        }
        EXPECT_EQ(wrong, 0u);
    }

    // panic_wait=gdb: with no debugger there, or after its `continue`, the panic
    // goes on to the wait for the key that the screen promises.
    void TestDebuggerWaitComesBack()
    {
        g_debugger_breaks = 0;
        EXPECT_FALSE(Halts(0, [] { diag::PanicWaitForDebugger(); }));
        EXPECT_EQ(g_debugger_breaks, 1u);
    }
    } // namespace

    int main()
    {
        struct sigaction action = {};
        action.sa_sigaction = &OnPrivileged;
        action.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction(SIGSEGV, &action, nullptr);
        std::signal(SIGTRAP, &OnBreakpoint);

        TestFaultInsideTheDump();
        TestDoubleFaultInsideTheDump();
        TestWildRipInsideTheDump();
        TestNmiInsideTheDump();
        TestOneCpuOwnsThePanic();
        TestDebuggerWaitComesBack();
        return duetos_host_test::finish_main("panic_endings");
    }
