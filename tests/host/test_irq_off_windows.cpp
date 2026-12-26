/*
 * Hosted test for deep-pass DP-10: work done while interrupts are off must
 * stay short whatever a program asks for.
 *
 *   A. arch::SerialWriteN (verbatim from serial.cpp): one console write holds
 *      the serial lock, interrupts off, for at most 256 bytes at a time; a
 *      line of up to 256 bytes is never split.
 *      Its slices are counted on the wire, where a newline is CR+LF.
 *   B. RamVol growth (tmpfs.cpp verbatim): no page is allocated or cleared
 *      while the RamVol lock is held, and quota, contents and failure
 *      rollback stay exact.
 *   C. The interrupt flag itself. A syscall handler starts with IF=0 (both
 *      entry paths mask it), so dropping a lock is not enough: releasing it
 *      restores IF=0. g_if models the flag; the real SYS_WRITE handler and the
 *      RamVol calls are entered with IF=0, and IF must be on between console
 *      slices and while frames are allocated, zeroed and freed, and off again
 *      on return.
 */

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sched/task_irq_window.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

using namespace duetos;

namespace
{
int g_lock_depth = 0;        // spinlock holds of this single-threaded test
int g_allocs_under_lock = 0; // frames taken with the lock held
int g_frees_under_lock = 0;  // frames given back with the lock held
i64 g_frames_until_oom = -1; // -1 = never fail
bool g_if = true;            // RFLAGS.IF of the one CPU
int g_frame_work_if_off = 0; // unlocked frame work (allocate, zero, free) with IF off
int g_frame_work = 0;        // the same, whatever IF was
std::map<u64, std::unique_ptr<u8[]>> g_frames;
u64 g_next_frame = 0x100000;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_lock_depth;
    const IrqFlags was{g_if ? 1ULL << 9 : 0};
    g_if = false;
    return was;
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (g_lock_depth != 0)
        return core::Err{core::ErrorCode::Deadlock};
    return SpinLockAcquire(lock);
}
void SpinLockRelease(SpinLock&, IrqFlags flags)
{
    --g_lock_depth;
    g_if = (flags.rflags & (1ULL << 9)) != 0;
}
} // namespace duetos::sync

namespace duetos::core
{
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{
void NoteFrameWork()
{
    if (g_lock_depth != 0)
        return;
    ++g_frame_work;
    if (!g_if)
        ++g_frame_work_if_off;
}
} // namespace

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* user_src, u64 len)
{
    std::memcpy(dst, user_src, static_cast<std::size_t>(len));
    return true;
}
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes));
}
void KFree(void* p)
{
    std::free(p);
}
core::Result<PhysAddr> AllocateFrame()
{
    if (g_lock_depth != 0)
        ++g_allocs_under_lock;
    NoteFrameWork();
    if (g_frames_until_oom == 0)
        return core::Err{core::ErrorCode::OutOfMemory};
    if (g_frames_until_oom > 0)
        --g_frames_until_oom;
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    std::memset(g_frames[pa].get(), 0xA5, kPageSize); // a recycled frame is never clean
    return PhysAddr{pa};
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}
void FreeFrame(PhysAddr frame)
{
    if (g_lock_depth != 0)
        ++g_frees_under_lock;
    NoteFrameWork();
    EXPECT_EQ(g_frames.erase(frame), 1u);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    NoteFrameWork();
    auto it = g_frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
} // namespace duetos::mm

// ---- serial.cpp SerialWriteN over a fake lock and wire ----------------------
namespace
{
// The state TaskIrqWindow asks about.
cpu::PerCpu g_cpu{};
bool g_bsp_installed = true;
bool g_have_task = true;
u32 g_critical = 0;
u64 g_hard_irq = 0;
u64 g_nmi = 0;
} // namespace

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
bool BspInstalled()
{
    return g_bsp_installed;
}
PerCpu* CurrentCpu()
{
    return &g_cpu;
}
u32 CriticalNesting()
{
    return g_critical;
}
} // namespace duetos::cpu

namespace duetos::arch
{
u64 HardIrqNestDepth()
{
    return g_hard_irq;
}
u64 NmiIstNestDepth()
{
    return g_nmi;
}
u64 ReadRflags()
{
    return g_if ? 1ULL << 9 : 0;
}
void Sti()
{
    g_if = true;
}
void Cli()
{
    g_if = false;
}
} // namespace duetos::arch

namespace duetos::sched
{
Task* CurrentTask()
{
    return g_have_task ? reinterpret_cast<Task*>(&g_cpu) : nullptr;
}
namespace
{
#include "iow_may_enable.inc"
} // namespace
#include "iow_window_open.inc"

#include "iow_window_close.inc"
} // namespace duetos::sched

namespace duetos::arch
{
namespace
{
struct SerialLockScope
{
    bool bypass;
    bool was_if;
};
bool g_bypass = false;
int g_gaps_if_off = 0;            // slice ends at which IF stayed off
std::vector<std::string> g_holds; // bytes written per lock hold (or bypass write)
SerialLockScope EnterSerialCritical()
{
    g_holds.emplace_back();
    const bool was = g_if;
    if (!g_bypass)
        g_if = false;
    return {g_bypass, was};
}
void LeaveSerialCritical(const SerialLockScope& s)
{
    g_if = s.was_if;
    if (!g_if)
        ++g_gaps_if_off;
}
enum PanicClaimResult
{
    kClaimAcquired,
};
PanicClaimResult PanicEmitTryClaim(u32)
{
    return kClaimAcquired;
}
void PanicEmitRelease(u32) {}
void WriteBytesRaw(const char* data, u64 len)
{
    g_holds.back().append(data, static_cast<std::size_t>(len));
}

#include "iow_slice_length.inc"
} // namespace

#include "iow_serial_write_n.inc"
#include "iow_serial_write_from_task.inc"

// One hold for the whole string, like the real one.
void SerialWrite(const char* text)
{
    const SerialLockScope s = EnterSerialCritical();
    g_holds.back().append(text);
    LeaveSerialCritical(s);
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

// ---- syscall.cpp SYS_WRITE handler ------------------------------------------
namespace duetos::core
{
namespace
{
Process g_writer{};
constexpr i64 kSysErrnoEBADF = -9;
constexpr i64 kSysErrnoEACCES = -13;
constexpr i64 kSysErrnoEFAULT = -14;
constexpr u64 kSyscallWriteMax = 4096;
void PeCompatSmokeObserve(const char*, u64) {}
} // namespace
Process* CurrentProcess()
{
    return &g_writer;
}
bool ProcessHasCap(const Process*, Cap)
{
    return true;
}
u64 RecordSandboxDenial(Cap)
{
    return 0;
}
bool ShouldLogDenial(u64)
{
    return false;
}
const char* CapName(Cap)
{
    return "";
}
namespace
{
#include "iow_sys_write.inc"

// The output part of SYS_DEBUG_PRINT and SYS_DEBUG_PRINTW, after the copy-in.
constexpr u64 kSyscallDebugPrintMax = 256;
struct DebugPrintFrame
{
    u64 rax;
};
void DebugPrintOutput(DebugPrintFrame* frame, const char* kbuf)
{
#include "iow_debug_print.inc"
}
void DebugPrintWOutput(DebugPrintFrame* frame, const char* abuf, u64 n)
{
#include "iow_debug_printw.inc"
}
} // namespace
} // namespace duetos::core

#include "../../kernel/fs/tmpfs.cpp"

namespace
{
constexpr std::size_t kMaxHold = 256;

// Bytes a hold puts on the wire: the UART gets CR+LF for a newline.
std::size_t WireBytes(const std::string& s)
{
    std::size_t n = s.size();
    for (const char c : s)
        n += (c == '\n') ? 1u : 0u;
    return n;
}

std::string WriteSerial(const std::string& text)
{
    arch::g_holds.clear();
    arch::SerialWriteN(text.data(), text.size());
    std::string all;
    for (const std::string& h : arch::g_holds)
        all += h;
    return all;
}

void TestSerialHoldsAreBounded()
{
    const std::string solid(4096, 'x');
    EXPECT_TRUE(WriteSerial(solid) == solid);
    for (const std::string& h : arch::g_holds)
        EXPECT_TRUE(WireBytes(h) <= kMaxHold);

    const std::string newlines(4096, '\n');
    EXPECT_TRUE(WriteSerial(newlines) == newlines);
    for (const std::string& h : arch::g_holds)
        EXPECT_TRUE(WireBytes(h) <= kMaxHold);

    // Lines of every length up to the slice size stay whole.
    std::string text;
    for (std::size_t n = 1; n < kMaxHold; n += 17)
        text += std::string(n - 1, static_cast<char>('a' + n % 26)) + "\n";
    EXPECT_TRUE(WriteSerial(text) == text);
    for (const std::string& h : arch::g_holds)
    {
        EXPECT_TRUE(WireBytes(h) <= kMaxHold);
        EXPECT_TRUE(!h.empty() && h.back() == '\n');
    }

    // Short writes are still one hold; a panic-mode write is one burst.
    EXPECT_TRUE(WriteSerial("one line\nand a bit") == "one line\nand a bit");
    EXPECT_EQ(arch::g_holds.size(), 1u);
    arch::g_bypass = true;
    EXPECT_TRUE(WriteSerial(solid) == solid);
    EXPECT_EQ(arch::g_holds.size(), 1u);
    arch::g_bypass = false;
}

// What a program does: enter the SYS_WRITE handler with IF=0.
void TestSysWriteOpensInterruptWindows()
{
    const std::string text(4096, 'x');
    arch::g_holds.clear();
    arch::g_gaps_if_off = 0;
    g_if = false;
    EXPECT_EQ(core::DoWrite(1, text.data(), text.size()), 4096);
    EXPECT_FALSE(g_if); // the return path needs it off again
    g_if = true;
    EXPECT_EQ(arch::g_holds.size(), 16u);
    EXPECT_EQ(arch::g_gaps_if_off, 0);
}

// OutputDebugString text is program bytes too: 256 newlines are 512 on the wire.
void TestDebugPrintIsSliced()
{
    const std::string newlines(core::kSyscallDebugPrintMax, '\n');
    for (const bool wide : {false, true})
    {
        arch::g_holds.clear();
        g_if = false;
        core::DebugPrintFrame frame{1};
        if (wide)
            core::DebugPrintWOutput(&frame, newlines.c_str(), newlines.size());
        else
            core::DebugPrintOutput(&frame, newlines.c_str());
        EXPECT_FALSE(g_if);
        g_if = true;
        EXPECT_EQ(frame.rax, 0u);
        std::string all;
        for (const std::string& h : arch::g_holds)
        {
            EXPECT_TRUE(WireBytes(h) <= kMaxHold);
            all += h;
        }
        EXPECT_TRUE(all == (wide ? "[odbgw] " : "[odbg] ") + newlines);
    }
}

// The window must stay shut wherever an interrupt could do harm.
void TestWindowStaysShutWhenUnsafe()
{
    const auto opens = []
    {
        g_if = false;
        bool on = false;
        {
            const sched::TaskIrqWindow window;
            on = g_if;
            {
                const sched::TaskIrqWindow nested;
                EXPECT_EQ(g_if, on);
            }
            EXPECT_EQ(g_if, on);
        }
        EXPECT_FALSE(g_if);
        return on;
    };
    EXPECT_TRUE(opens());
    g_cpu.held_locks_count = 1;
    EXPECT_FALSE(opens());
    g_cpu.held_locks_count = 0;
    g_critical = 1;
    EXPECT_FALSE(opens());
    g_critical = 0;
    g_hard_irq = 1;
    EXPECT_FALSE(opens());
    g_hard_irq = 0;
    g_nmi = 1;
    EXPECT_FALSE(opens());
    g_nmi = 0;
    g_have_task = false;
    EXPECT_FALSE(opens());
    g_have_task = true;
    g_bsp_installed = false;
    EXPECT_FALSE(opens());
    g_bsp_installed = true;
    EXPECT_TRUE(opens());

    // A caller that already has interrupts on keeps them on.
    g_if = true;
    {
        const sched::TaskIrqWindow window;
        EXPECT_TRUE(g_if);
    }
    EXPECT_TRUE(g_if);
}

// The same for /tmp: grow, fail half-way, shrink and delete with IF=0 at entry.
void TestRamVolOpensInterruptWindows()
{
    constexpr u64 kMiB = 1024 * 1024;
    fs::g_ram_quota_bytes = fs::g_ram_used_bytes + 8 * kMiB;
    g_frame_work = 0;
    g_frame_work_if_off = 0;
    g_if = false;
    const auto worked = [](const char* what)
    {
        if (g_frame_work == 0 || g_frame_work_if_off != 0 || g_if)
        {
            std::fprintf(stderr, "%s: frame work %d, with IF off %d, IF after %d\n", what, g_frame_work,
                         g_frame_work_if_off, int(g_if));
            EXPECT_TRUE(false);
        }
        g_frame_work = 0;
        g_frame_work_if_off = 0;
        g_if = false;
    };
    const char byte = 'x';
    EXPECT_EQ(fs::RamVolWrite("/tmp/w", kMiB, &byte, 1), 1);
    worked("write past the end");
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/w", 2 * kMiB));
    worked("grow");
    g_frames_until_oom = 40;
    EXPECT_FALSE(fs::RamVolTruncate("/tmp/w", 3 * kMiB));
    g_frames_until_oom = -1;
    worked("failed grow");
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/w", kMiB));
    worked("shrink");
    EXPECT_TRUE(fs::RamVolUnlink("/tmp/w"));
    worked("delete");
    g_if = true;
}

bool AllZero(const char* path, u64 offset, u64 len)
{
    std::vector<u8> b(len, 0xFF);
    if (fs::RamVolRead(path, offset, b.data(), len) != static_cast<i64>(len))
        return false;
    for (u8 x : b)
        if (x != 0)
            return false;
    return true;
}

void TestRamVolGrowsOutsideTheLock()
{
    fs::RamVolInit(0);
    constexpr u64 kMiB = 1024 * 1024;
    u64 node = 0;
    EXPECT_TRUE(fs::RamVolCreate("/tmp/a", &node));

    // Grow by truncate, by write past the end, by append, by node write.
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", 2 * kMiB));
    EXPECT_TRUE(AllZero("/tmp/a", 0, 2 * kMiB));
    const std::string mark = "0123456789";
    EXPECT_EQ(fs::RamVolWrite("/tmp/a", 3 * kMiB - 5, mark.data(), mark.size()), 10);
    EXPECT_TRUE(AllZero("/tmp/a", 2 * kMiB, kMiB - 5));
    std::vector<u8> big(3 * mm::kPageSize + 7, 0x5C);
    EXPECT_EQ(fs::RamVolAppend("/tmp/a", big.data(), big.size()), static_cast<i64>(big.size()));
    u64 end = 0;
    EXPECT_EQ(fs::RamVolWriteFileNode(node, 0, big.data(), big.size(), true, &end, nullptr),
              static_cast<i64>(big.size()));
    EXPECT_EQ(end, 3 * kMiB + 5 + 2 * big.size());
    std::vector<u8> back(10 + 2 * big.size());
    EXPECT_EQ(fs::RamVolRead("/tmp/a", 3 * kMiB - 5, back.data(), back.size()), static_cast<i64>(back.size()));
    EXPECT_TRUE(std::memcmp(back.data(), mark.data(), 10) == 0);
    for (std::size_t i = 10; i < back.size(); ++i)
        if (back[i] != 0x5C)
        {
            EXPECT_EQ(back[i], 0x5C);
            break;
        }
    EXPECT_EQ(g_allocs_under_lock, 0);

    // Shrink, then grow again: the reused tail reads as zeros.
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", 100));
    EXPECT_EQ(g_frames.size(), 1u);
    EXPECT_EQ(g_frees_under_lock, 0);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", kMiB));
    EXPECT_TRUE(AllZero("/tmp/a", 100, kMiB - 100));

    // A growth that runs out of frames changes nothing and leaks nothing.
    const std::size_t frames = g_frames.size();
    g_frames_until_oom = 40;
    EXPECT_FALSE(fs::RamVolTruncate("/tmp/a", 2 * kMiB));
    EXPECT_EQ(g_frames.size(), frames);
    g_frames_until_oom = 3;
    EXPECT_EQ(fs::RamVolWrite("/tmp/new", kMiB, mark.data(), mark.size()), -1);
    EXPECT_EQ(g_frames.size(), frames);
    u8 b = 0;
    EXPECT_EQ(fs::RamVolRead("/tmp/new", 0, &b, 1), -1); // not left behind empty
    g_frames_until_oom = -1;

    // The quota is exact after all that: fill it to the last page, no further.
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", 0));
    EXPECT_EQ(g_frames.size(), 0u);
    const u64 base = fs::g_ram_used_bytes;
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", kMiB));
    EXPECT_EQ(fs::g_ram_used_bytes, base + kMiB);
    fs::g_ram_quota_bytes = base + 2 * kMiB;
    EXPECT_FALSE(fs::RamVolTruncate("/tmp/a", 2 * kMiB + 1));
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", 2 * kMiB));
    EXPECT_EQ(fs::g_ram_used_bytes, base + 2 * kMiB);
    EXPECT_TRUE(fs::RamVolTruncate("/tmp/a", 0));
    EXPECT_EQ(fs::g_ram_used_bytes, base);
    EXPECT_EQ(g_frees_under_lock, 0);
    EXPECT_EQ(g_allocs_under_lock, 0);
    EXPECT_EQ(g_lock_depth, 0);
}
} // namespace

int main()
{
    TestSerialHoldsAreBounded();
    TestWindowStaysShutWhenUnsafe();
    TestSysWriteOpensInterruptWindows();
    TestDebugPrintIsSliced();
    TestRamVolGrowsOutsideTheLock();
    TestRamVolOpensInterruptWindows();
    return ::duetos_host_test::finish_main("irq_off_windows");
}
