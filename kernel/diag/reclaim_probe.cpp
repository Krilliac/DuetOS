/*
 * DuetOS - memory-reclaim boot probe: implementation. See reclaim_probe.h.
 *
 * Runs in its own kernel task. Every frame it takes to create the shortage is
 * freed before it ends. Prints one `[reclaim-probe]` line per step and exactly
 * one verdict line, PASS or FAIL.
 */

#include "diag/reclaim_probe.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "generated_customdll2.h"
#include "generated_customdll_test.h"
#include "generated_hello_winapi.h"
#include "loader/sxs_dll.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/page_cache.h"
#include "mm/page_ref.h"
#include "mm/reclaim.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "util/string.h"

namespace duetos::diag
{

namespace
{

using arch::SerialWrite;
using arch::SerialWriteHex;

constexpr u64 kFilePages = 6144; // 24 MiB, inside the page cache's 8192 slots
constexpr u64 kLeftFrames = 8;   // 32 KiB: less than any program needs, its DLLs being shared
constexpr u64 kBatchFrames = 64; // taken between two looks at the page cache
constexpr u32 kQuietRounds = 5;  // this often in a row nothing was left to take
constexpr u32 kMaxRounds = 20000;
constexpr u64 kSettleTicks = 300;                   // let the program run and exit
constexpr u64 kPollTicks = 10;                      // 100 ms
constexpr u32 kMaxExitPolls = 100;                  // 10 s
constexpr u64 kDllFileBytes = 2 * 1024 * 1024;      // a small DLL, padded: more than one reclaim batch
constexpr u32 kDllVolume = 0;                       // every program loads the DLLs in /LIB here
constexpr const char* kDllPath = "/LIB/RPROBE.DLL"; // no built-in DLL has this name

void Line(const char* name, u64 value)
{
    arch::SerialLineGuard guard;
    SerialWrite("[reclaim-probe] ");
    SerialWrite(name);
    SerialWrite("=");
    SerialWriteHex(value);
    SerialWrite("\n");
}

// The cached file exists only here: page n holds the number n.
i64 ReadPage(void*, u64 offset, void* dst, u64 len, u64)
{
    memset(dst, 0, len);
    if (len >= sizeof(u64))
    {
        *static_cast<u64*>(dst) = offset / mm::kPageSize;
    }
    return static_cast<i64>(len);
}

void Destroy(void*) {}

constexpr mm::PageCacheFileOps kOps = {&ReadPage, nullptr, &Destroy};

// Cache every page of `file`, unmapped. Returns how many are cached.
u64 FillPageCache(mm::PageCacheFile* file)
{
    u64 cached_pages = 0;
    for (u64 i = 0; i < kFilePages; ++i)
    {
        mm::PhysAddr frame = mm::kNullFrame;
        bool cached = false;
        if (mm::PageCacheGetPage(file, i, /*require_cached=*/true, &frame, &cached) != mm::PageCacheGetStatus::Ok)
        {
            break;
        }
        mm::PageRefRelease(frame);
        ++cached_pages;
    }
    return cached_pages;
}

u64 StartProgram(const char* name, const u8* bytes, u64 len)
{
    return core::SpawnPeFile(name, bytes, len, core::CapSetTrusted(), fs::RamfsTrustedRoot(), mm::kFrameBudgetTrusted,
                             core::kTickBudgetTrusted);
}

// Run a program that loads a DLL from disk and let it exit. Its file copy must
// then count as unused. Returns the unused bytes in the DLL cache. The file is
// removed again, so the second program does not load it.
u64 LeaveUnusedDllCopy()
{
    const fs::fat32::Volume* volume = fs::fat32::Fat32Volume(kDllVolume);
    auto* bytes = static_cast<u8*>(mm::KMalloc(kDllFileBytes));
    if (volume == nullptr || bytes == nullptr)
    {
        mm::KFree(bytes);
        return 0;
    }
    memset(bytes, 0, kDllFileBytes);
    memcpy(bytes, fs::generated::kBinCustomDll2Bytes, fs::generated::kBinCustomDll2Bytes_len);
    const bool made_dir = fs::fat32::Fat32MkdirAtPath(volume, "/LIB");
    const i64 written = fs::fat32::Fat32CreateAtPath(volume, kDllPath, bytes, kDllFileBytes);
    mm::KFree(bytes);
    u64 unused = 0;
    // This program has one thread, so its process ends when it exits.
    if (written == static_cast<i64>(kDllFileBytes) &&
        StartProgram("reclaim-probe-dll", fs::generated::kBinCustomDllTestBytes,
                     fs::generated::kBinCustomDllTestBytes_len) != 0)
    {
        for (u32 poll = 0; poll < kMaxExitPolls && unused < kDllFileBytes; ++poll)
        {
            sched::SchedSleepTicks(kPollTicks);
            unused = loader::SxsCacheUnusedBytes();
        }
    }
    (void)fs::fat32::Fat32DeleteAtPath(volume, kDllPath);
    if (made_dir)
    {
        (void)fs::fat32::Fat32RmdirAtPath(volume, "/LIB");
    }
    return unused;
}

// Take free frames until kLeftFrames are left and stay left while other programs
// end or make reclaim free some more. Each frame holds the address of the one
// taken before it, so no table is needed. Returns the last one.
mm::PhysAddr TakeFrames(u64* taken)
{
    mm::PhysAddr last = mm::kNullFrame;
    u32 quiet = 0;
    for (u32 round = 0; round < kMaxRounds && quiet < kQuietRounds; ++round)
    {
        const u64 free = mm::FreeFramesCount();
        if (free <= kLeftFrames)
        {
            ++quiet;
            sched::SchedSleepTicks(1);
            mm::FrameAllocatorDrainPools();
            continue;
        }
        quiet = 0;
        const u64 spare = free - kLeftFrames;
        for (u64 n = (spare < kBatchFrames) ? spare : kBatchFrames; n != 0; --n)
        {
            const mm::PhysAddr frame = mm::AllocateFrame().value_or(mm::kNullFrame);
            if (frame == mm::kNullFrame)
            {
                break;
            }
            *static_cast<mm::PhysAddr*>(mm::PhysToVirt(frame)) = last;
            last = frame;
            ++*taken;
        }
    }
    return last;
}

void ReturnFrames(mm::PhysAddr last)
{
    while (last != mm::kNullFrame)
    {
        const mm::PhysAddr next = *static_cast<mm::PhysAddr*>(mm::PhysToVirt(last));
        mm::FreeFrame(last);
        last = next;
    }
}

void ProbeTask(void*)
{
    mm::PageCacheFileIdentity id{};
    id.dev = 0x7265636C61696DULL; // no real device uses this number
    id.ino = 1;
    mm::PageCacheFile* file = mm::PageCacheFileOpen(id, kFilePages * mm::kPageSize, &kOps, nullptr);
    const u64 cached = (file != nullptr) ? FillPageCache(file) : 0;
    Line("cached-pages", cached);
    const u64 unused_dll = LeaveUnusedDllCopy();
    Line("unused-dll-bytes", unused_dll);

    // Without the background thread only the program's own allocations can
    // reclaim, and only they are under test here.
    mm::ReclaimSetBackgroundPaused(true);
    u64 taken = 0;
    const mm::PhysAddr ballast = TakeFrames(&taken);
    Line("ballast-frames", taken);
    const u64 cache_left = loader::SxsCacheUnusedBytes() + mm::PageCacheReclaimableBytes();
    Line("cache-bytes-before-launch", cache_left);
    const u64 freed_before = mm::ReclaimFreedBytes();
    const u64 free_before = mm::FreeFramesCount();

    const u64 pid =
        StartProgram("reclaim-probe-app", fs::generated::kBinHelloWinapiBytes, fs::generated::kBinHelloWinapiBytes_len);
    const u64 freed = mm::ReclaimFreedBytes() - freed_before;
    Line("free-before-launch", free_before);
    Line("app-pid", pid);
    Line("freed-by-launch", freed);
    sched::SchedSleepTicks(kSettleTicks);
    ReturnFrames(ballast);
    mm::ReclaimSetBackgroundPaused(false);
    if (file != nullptr)
    {
        mm::PageCacheFileRelease(file);
    }

    arch::SerialLineGuard guard;
    if (cached != kFilePages)
    {
        SerialWrite("[reclaim-probe] FAIL could not fill the page cache\n");
    }
    else if (unused_dll < kDllFileBytes)
    {
        SerialWrite("[reclaim-probe] FAIL the DLL copy of a program that ended still counts as used\n");
    }
    else if (free_before > kLeftFrames || cache_left == 0)
    {
        SerialWrite("[reclaim-probe] FAIL no shortage: the launch proves nothing\n");
    }
    else if (pid == 0)
    {
        SerialWrite("[reclaim-probe] FAIL the program did not start\n");
    }
    else if (freed == 0)
    {
        SerialWrite("[reclaim-probe] FAIL the launch freed nothing\n");
    }
    else
    {
        SerialWrite("[reclaim-probe] PASS\n");
    }
}

} // namespace

void ReclaimProbeStartIfRequested()
{
    char value[4] = {};
    if (!core::CmdlineValue(core::FindBootCmdline(0), "reclaim-probe", value, sizeof(value)) || value[0] != '1')
    {
        return;
    }
    if (!sched::SchedCreate(ProbeTask, nullptr, "reclaim-probe").created)
    {
        SerialWrite("[reclaim-probe] FAIL could not start the probe task\n");
    }
}

} // namespace duetos::diag
