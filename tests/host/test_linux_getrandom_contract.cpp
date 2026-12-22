// linux-getrandom-contract: getrandom(2) as Linux v6.12 drivers/char/random.c
// defines it. DoGetRandom is compiled verbatim from syscall_misc.cpp.
//
// Before the fix the flags were ignored (0x80 returned data, GRND_NONBLOCK on
// an unseeded pool returned data) and a request stopped at 4096 bytes. Callers
// that treat a short read as an error, which getrandom(2) allows for requests
// up to 256 bytes only when a signal arrives, got short key files.
//
// Both system call gates enter with interrupts off, so a long request also has
// to open interrupt windows. The SYS_RANDOM_BYTES case of syscall.cpp, the
// source of the Win32 generators, is compiled here for the same check.

#include "host_test_helper.h"

#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/syscall_internal.h"
#include "syscall/random_user.h"
#include "util/random.h"

#include <cstring>
#include <vector>

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

bool g_seeded = true;
u32 g_warns = 0;
u64 g_copied = 0;
u64 g_copies = 0;
u64 g_fail_copy = 0;       // 1-based CopyToUser call that faults; 0 = none
u64 g_interrupt_after = 0; // a signal is pending once this many bytes were copied; 0 = never
bool g_kill = false;
bool g_if = false;         // RFLAGS.IF of the modelled CPU
u64 g_masked = 0;          // bytes handled since IF was last 1
u64 g_masked_longest = 0;

void Work(u64 len)
{
    g_masked = g_if ? 0 : g_masked + len;
    if (g_masked > g_masked_longest)
        g_masked_longest = g_masked;
}
std::vector<u8> g_out;
} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warns;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool RandomIsSeeded()
{
    return g_seeded;
}
void RandomFillBytes(void* buf, u64 len)
{
    Work(len);
    std::memset(buf, 0xA5, len);
}
Process* CurrentProcess()
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::sched
{
bool SchedCurrentTaskKillPending()
{
    return g_kill;
}
// Model of sched/task_irq_window.h, whose real body executes sti and cli.
class ScopedTaskIrqEnable
{
  public:
    ScopedTaskIrqEnable() : m_was(g_if) { g_if = true; }
    ~ScopedTaskIrqEnable() { g_if = m_was; }

  private:
    bool m_was;
};
} // namespace duetos::sched

namespace duetos::mm
{
bool IsUserAddressRange(u64 user_va, u64 len)
{
    constexpr u64 kTop = u64{1} << 47;
    return user_va != 0 && user_va < kTop && len <= kTop - user_va;
}
bool CopyToUser(void*, const void* src, u64 len)
{
    Work(len);
    if (++g_copies == g_fail_copy)
        return false;
    const auto* p = static_cast<const u8*>(src);
    g_out.insert(g_out.end(), p, p + len);
    g_copied += len;
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
#include "lgr_random_fill_user.inc"
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
bool LinuxWaitInterrupted(::duetos::core::Process*)
{
    return g_interrupt_after != 0 && g_copied >= g_interrupt_after;
}
#include "lgr_do_getrandom.inc"
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
struct RandomFrame
{
    u64 rax, rdi, rsi;
};
void SysRandomBytes(RandomFrame* frame)
{
#include "lgr_sys_random_bytes.inc"
}
} // namespace duetos::core

namespace
{
constexpr u64 kNonblock = 1;
constexpr u64 kRandom = 2;
constexpr u64 kInsecure = 4;

i64 Get(u64 count, u64 flags)
{
    g_out.clear();
    g_copied = 0;
    g_copies = 0;
    return duetos::subsystems::linux::internal::DoGetRandom(0x10000, count, flags);
}

void TestFlags()
{
    g_seeded = true;
    EXPECT_EQ(Get(16, 0x80), static_cast<i64>(-22));
    EXPECT_EQ(Get(16, 8), static_cast<i64>(-22));
    EXPECT_EQ(Get(16, kRandom | kInsecure), static_cast<i64>(-22));
    EXPECT_EQ(Get(0, 0x80), static_cast<i64>(-22)); // the flags are looked at first
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kNonblock), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kNonblock | kRandom), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kInsecure), static_cast<i64>(16));
    EXPECT_EQ(Get(0, 0), static_cast<i64>(0));
    // The kernel argument is `unsigned int`: a caller's upper register half is not a flag.
    EXPECT_EQ(Get(16, 0xFFFFFFFF00000000ull), static_cast<i64>(16));
}

void TestUnseeded()
{
    g_seeded = false;
    EXPECT_EQ(Get(16, kNonblock), static_cast<i64>(-11));
    EXPECT_EQ(Get(16, kNonblock | kRandom), static_cast<i64>(-11));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(0));
    EXPECT_EQ(Get(16, kInsecure), static_cast<i64>(16));
    EXPECT_EQ(Get(16, kInsecure | kNonblock), static_cast<i64>(16));
    // Blocking here could hang for ever, so it goes on and says so once.
    g_warns = 0;
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(Get(16, 0), static_cast<i64>(16));
    EXPECT_EQ(g_warns, static_cast<u32>(1));
    g_seeded = true;
}

void TestLength()
{
    EXPECT_EQ(Get(8192, 0), static_cast<i64>(8192));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(8192));
    EXPECT_EQ(Get(5001, 0), static_cast<i64>(5001));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(5001));
    EXPECT_EQ(Get(u64{40} << 20, 0), static_cast<i64>((u64{32} << 20) - 1)); // getrandom(2) limit
}

void TestFaultAndSignal()
{
    g_fail_copy = 1;
    EXPECT_EQ(Get(8192, 0), static_cast<i64>(-14));
    g_fail_copy = 3;
    const i64 partial = Get(8192, 0);
    EXPECT_TRUE(partial > 0 && partial < 8192);
    EXPECT_EQ(static_cast<u64>(partial), g_copied);
    EXPECT_EQ(g_copies, static_cast<u64>(3));
    g_fail_copy = 0;

    // Up to 256 bytes always arrive whole; a longer request stops early.
    g_interrupt_after = 1;
    EXPECT_EQ(Get(256, 0), static_cast<i64>(256));
    const i64 cut = Get(1u << 20, 0);
    EXPECT_TRUE(cut >= 256 && cut <= 4096);
    g_interrupt_after = 0;
    g_kill = true;
    const i64 killed = Get(1u << 20, 0);
    EXPECT_TRUE(killed >= 256 && killed <= 4096);
    g_kill = false;
}

u64 SysRandom(u64 user_buf, u64 len)
{
    g_out.clear();
    g_copied = 0;
    g_copies = 0;
    duetos::core::RandomFrame frame{~u64{0}, user_buf, len};
    duetos::core::SysRandomBytes(&frame);
    return frame.rax;
}

void TestSysRandomBytes()
{
    EXPECT_EQ(SysRandom(0, 16), static_cast<u64>(0));
    EXPECT_EQ(SysRandom(0x10000, 0), static_cast<u64>(0));
    EXPECT_EQ(SysRandom(~u64{0} - 8, 16), static_cast<u64>(0));
    EXPECT_EQ(g_copies, static_cast<u64>(0));
    EXPECT_EQ(SysRandom(0x10000, 5001), static_cast<u64>(5001));
    EXPECT_EQ(g_out.size(), static_cast<size_t>(5001));
    EXPECT_EQ(SysRandom(0x10000, u64{2} << 20), u64{1} << 20); // the per-call cap the DLLs chunk to
    g_fail_copy = 3;
    EXPECT_EQ(SysRandom(0x10000, 8192), g_copied);
    EXPECT_TRUE(g_copied < 8192);
    g_fail_copy = 0;

    // An unseeded pool still answers, but leaves a trace in the log.
    g_seeded = false;
    g_warns = 0;
    EXPECT_EQ(SysRandom(0x10000, 16), static_cast<u64>(16));
    EXPECT_EQ(SysRandom(0x10000, 16), static_cast<u64>(16));
    EXPECT_EQ(g_warns, static_cast<u32>(1));
    g_seeded = true;
}

// The caller chooses the length, so it must not choose how long the CPU runs
// without interrupts.
void TestInterruptsAreNotMaskedForTheWholeRequest()
{
    constexpr u64 kLongestMaskedRun = 4096;
    g_if = false;
    g_masked = g_masked_longest = 0;
    EXPECT_EQ(Get(u64{8} << 20, 0), static_cast<i64>(u64{8} << 20));
    EXPECT_TRUE(g_masked_longest <= kLongestMaskedRun);
    EXPECT_FALSE(g_if); // the return path expects IF as it was

    g_masked = g_masked_longest = 0;
    EXPECT_EQ(SysRandom(0x10000, u64{1} << 20), u64{1} << 20);
    EXPECT_TRUE(g_masked_longest <= kLongestMaskedRun);
    EXPECT_FALSE(g_if);

    g_if = true;
    EXPECT_EQ(Get(8192, 0), static_cast<i64>(8192));
    EXPECT_TRUE(g_if);
    g_if = false;
}
} // namespace

int main()
{
    TestFlags();
    TestUnseeded();
    TestLength();
    TestFaultAndSignal();
    TestSysRandomBytes();
    TestInterruptsAreNotMaskedForTheWholeRequest();
    return duetos_host_test::finish_main("linux_getrandom_contract");
}
