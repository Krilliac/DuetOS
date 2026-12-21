/*
 * Hosted test for deep-pass DP-10: work done while interrupts are off must
 * stay short whatever a program asks for.
 *
 *   A. arch::SerialWriteN (verbatim from serial.cpp): one console write holds
 *      the serial lock, interrupts off, for at most 256 bytes at a time; a
 *      line of up to 256 bytes is never split.
 *   B. RamVol growth (tmpfs.cpp verbatim): no page is allocated or cleared
 *      while the RamVol lock is held, and quota, contents and failure
 *      rollback stay exact.
 */

#include "host_test_helper.h"

#include "fs/tmpfs.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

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
std::map<u64, std::unique_ptr<u8[]>> g_frames;
u64 g_next_frame = 0x100000;
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_lock_depth;
    return IrqFlags{0};
}
core::Result<IrqFlags> SpinLockTryAcquire(SpinLock& lock)
{
    if (g_lock_depth != 0)
        return core::Err{core::ErrorCode::Deadlock};
    return SpinLockAcquire(lock);
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_lock_depth;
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

namespace duetos::mm
{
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
void FreeFrame(PhysAddr frame)
{
    if (g_lock_depth != 0)
        ++g_frees_under_lock;
    EXPECT_EQ(g_frames.erase(frame), 1u);
}
u64 FreeFramesCount()
{
    return 1u << 20;
}
void* PhysToVirt(PhysAddr phys)
{
    auto it = g_frames.find(phys & ~(kPageSize - 1));
    return it == g_frames.end() ? nullptr : it->second.get() + (phys & (kPageSize - 1));
}
} // namespace duetos::mm

// ---- serial.cpp SerialWriteN over a fake lock and wire ----------------------
namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::arch
{
void SerialWrite(const char*) {}

namespace
{
struct SerialLockScope
{
    bool bypass;
};
bool g_bypass = false;
std::vector<std::string> g_holds; // bytes written per lock hold (or bypass write)
SerialLockScope EnterSerialCritical()
{
    g_holds.emplace_back();
    return {g_bypass};
}
void LeaveSerialCritical(const SerialLockScope&) {}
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
} // namespace duetos::arch

#include "../../kernel/fs/tmpfs.cpp"

namespace
{
constexpr std::size_t kMaxHold = 256;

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
        EXPECT_TRUE(h.size() <= kMaxHold);

    // Lines of every length up to the slice size stay whole.
    std::string text;
    for (std::size_t n = 1; n <= kMaxHold; n += 17)
        text += std::string(n - 1, static_cast<char>('a' + n % 26)) + "\n";
    EXPECT_TRUE(WriteSerial(text) == text);
    for (const std::string& h : arch::g_holds)
    {
        EXPECT_TRUE(h.size() <= kMaxHold);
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
    TestRamVolGrowsOutsideTheLock();
    return ::duetos_host_test::finish_main("irq_off_windows");
}
