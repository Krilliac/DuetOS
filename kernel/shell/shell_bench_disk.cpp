/*
 * DuetOS - kernel shell: `bench disk`.
 *
 * Read-only throughput and latency probe for one block device, or for every
 * registered non-RAM whole disk. Sibling of shell_bench.cpp, which owns the
 * command and its other modes.
 *
 *   bench disk                 every hardware disk
 *   bench disk HANDLE [MIB]    one disk (`lsblk` handle), MIB read in the
 *                              sequential pass (default 64)
 *
 * Two passes, both through BlockDeviceRead with a physically contiguous
 * direct-map buffer (the page cache's shape), so nothing is bounced unless
 * the driver or an isolating IOMMU needs it:
 *   sequential  1 MiB requests, halved while the driver refuses the size;
 *               the size that worked is reported, because a driver that
 *               cannot take 1 MiB is itself a result
 *   4 KiB       single reads at pseudo-random LBAs: p50 / p99 / max, plus how
 *               many took 5 ms or longer. A wait that missed its interrupt
 *               costs a 10 ms timer tick, so those show up in that count.
 *
 * Each pass ends after 10 s with what it has measured by then: MIB is the
 * user's, and a slow stick would take hours for it. Ctrl+C ends the command
 * after the request that is running. `$?` is 1 when a read failed or there was
 * no memory, 2 for a wrong argument.
 *
 * Results also go to the kernel log at Info level ("shell/bench"; `loglevel i`
 * on a release build), so a headless run can be read from the serial log. Timed
 * with MonotonicNs: a VM without an invariant TSC has no TSC-to-ns scale. Never
 * writes to the device.
 *
 * Context: shell task, admin only. Allocates one 1 MiB contiguous run and one
 * sample array for the duration of the command.
 */

#include "shell/shell_internal.h"

#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "time/timekeeper.h"
#include "util/result.h"

namespace duetos::core::shell::internal
{

namespace
{

namespace storage = ::duetos::drivers::storage;
using ::duetos::drivers::video::ConsoleWrite;
using ::duetos::drivers::video::ConsoleWriteln;

constexpr u64 kBufBytes = 1024u * 1024u;
constexpr u64 kBufFrames = kBufBytes / mm::kPageSize;
constexpr u64 kDefaultSeqMib = 64;
constexpr u32 kLatencySamples = 2000;
constexpr u64 kLatencyReadBytes = 4096;
constexpr u64 kSlowReadNs = 5'000'000; // half a scheduler tick
constexpr u64 kPassLimitNs = 10'000'000'000;

struct DiskBuffers
{
    u8* data;     // kBufBytes, physically contiguous
    u64* samples; // kLatencySamples
};

u64 NextRandom(u64* state)
{
    // xorshift64: only has to scatter LBAs.
    u64 x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

// Shell sort: 2000 samples, no recursion, no allocation.
void SortSamples(u64* v, u32 n)
{
    for (u32 gap = n / 2; gap > 0; gap /= 2)
    {
        for (u32 i = gap; i < n; ++i)
        {
            const u64 x = v[i];
            u32 j = i;
            for (; j >= gap && v[j - gap] > x; j -= gap)
                v[j] = v[j - gap];
            v[j] = x;
        }
    }
}

void WriteField(const char* label, u64 value, const char* unit)
{
    ConsoleWrite(label);
    WriteU64Dec(value);
    ConsoleWrite(unit);
}

void ReadFailed(const char* what)
{
    ConsoleWrite(what);
    ConsoleWriteln("read failed");
    ShellSetExit(1);
}

// Largest request (bytes) the driver accepts, starting at kBufBytes. 0 if even
// a single sector fails.
u64 ProbeRequestBytes(u32 handle, u32 sector_size, u64 sectors, void* buf)
{
    for (u64 bytes = kBufBytes; bytes >= sector_size; bytes /= 2)
    {
        const u64 count = bytes / sector_size;
        if (count <= sectors && storage::BlockDeviceRead(handle, 0, static_cast<u32>(count), buf) == 0)
            return bytes;
    }
    return 0;
}

// False when Ctrl+C ended the command.
bool BenchSequential(u32 handle, u32 sector_size, u64 sectors, u64 mib, const DiskBuffers& bufs)
{
    const u64 request = ProbeRequestBytes(handle, sector_size, sectors, bufs.data);
    if (request == 0)
    {
        ReadFailed("  sequential: ");
        return true;
    }
    const u64 per = request / sector_size;
    const u64 total = mib * 1024u * 1024u;
    u64 lba = 0;
    u64 done = 0;
    const u64 t0 = ::duetos::time::MonotonicNs();
    while (done < total && ::duetos::time::MonotonicNs() - t0 < kPassLimitNs)
    {
        if (ShellStopRequested())
            return false;
        if (lba + per > sectors)
            lba = 0; // small disk: go round again
        if (storage::BlockDeviceRead(handle, lba, static_cast<u32>(per), bufs.data) != 0)
        {
            ReadFailed("  sequential: ");
            return true;
        }
        lba += per;
        done += request;
    }
    const u64 ns = ::duetos::time::MonotonicNs() - t0;
    const u64 kib_per_s = (ns > 0) ? (done / 1024u) * 1'000'000u / (ns / 1000u + 1u) : 0;
    WriteField("  sequential: ", kib_per_s / 1024u, " MiB/s");
    WriteField(" (", request / 1024u, " KiB requests)\n");
    core::LogWith2Values(core::LogLevel::Info, "shell/bench", "disk sequential read", "handle", handle, "KiB_per_s",
                         kib_per_s);
    core::LogWith2Values(core::LogLevel::Info, "shell/bench", "disk sequential shape", "request_KiB", request / 1024u,
                         "total_KiB", done / 1024u);
    return true;
}

// False when Ctrl+C ended the command.
bool BenchLatency(u32 handle, u32 sector_size, u64 sectors, const DiskBuffers& bufs)
{
    const u32 per = (sector_size >= kLatencyReadBytes) ? 1u : static_cast<u32>(kLatencyReadBytes / sector_size);
    if (sectors < per)
        return true;
    u64 rng = 0x9E3779B97F4A7C15ull;
    u32 slow = 0;
    u32 taken = 0;
    const u64 start = ::duetos::time::MonotonicNs();
    // At least one sample, however slow the disk is.
    while (taken < kLatencySamples && (taken == 0 || ::duetos::time::MonotonicNs() - start < kPassLimitNs))
    {
        if (ShellStopRequested())
            return false;
        const u64 lba = (NextRandom(&rng) % (sectors / per)) * per;
        const u64 t0 = ::duetos::time::MonotonicNs();
        if (storage::BlockDeviceRead(handle, lba, per, bufs.data) != 0)
        {
            ReadFailed("  4 KiB reads: ");
            return true;
        }
        const u64 ns = ::duetos::time::MonotonicNs() - t0;
        bufs.samples[taken++] = ns;
        slow += (ns >= kSlowReadNs) ? 1u : 0u;
    }
    SortSamples(bufs.samples, taken);
    const u64 p50 = bufs.samples[taken / 2];
    const u64 p99 = bufs.samples[(taken * 99u) / 100u];
    const u64 max = bufs.samples[taken - 1];
    WriteField("  4 KiB reads: p50 ", p50 / 1000u, " us");
    WriteField(", p99 ", p99 / 1000u, " us");
    WriteField(", max ", max / 1000u, " us");
    WriteField(", over 5 ms: ", slow, "\n");
    core::LogWith2Values(core::LogLevel::Info, "shell/bench", "disk 4k read ns", "p50", p50, "p99", p99);
    core::LogWith2Values(core::LogLevel::Info, "shell/bench", "disk 4k read ns", "max", max, "over_5ms", slow);
    return true;
}

// False when Ctrl+C ended the command.
bool BenchOneDisk(u32 handle, u64 mib, const DiskBuffers& bufs)
{
    const u32 sector_size = storage::BlockDeviceSectorSize(handle);
    const u64 sectors = storage::BlockDeviceSectorCount(handle);
    if (sector_size == 0 || sectors == 0)
        return true;
    ConsoleWriteln(storage::BlockDeviceName(handle));
    core::LogWithString(core::LogLevel::Info, "shell/bench", "disk", "dev", storage::BlockDeviceName(handle));
    return BenchSequential(handle, sector_size, sectors, mib, bufs) && BenchLatency(handle, sector_size, sectors, bufs);
}

} // namespace

void BenchDisk(u32 argc, char** argv)
{
    u64 handle = storage::kBlockHandleInvalid;
    u64 mib = kDefaultSeqMib;
    if ((argc > 2 && (!ParseU64Str(argv[2], &handle) || handle >= storage::BlockDeviceCount() ||
                      !storage::BlockDeviceIsAlive(static_cast<u32>(handle)))) ||
        (argc > 3 && (!ParseU64Str(argv[3], &mib) || mib == 0 || mib > 65536u)))
    {
        ConsoleWriteln("BENCH: usage: bench disk [HANDLE [MIB]]");
        ShellSetExit(2);
        return;
    }

    auto frames = mm::AllocateContiguousFrames(kBufFrames);
    if (!frames.has_value())
    {
        ConsoleWriteln("BENCH: no contiguous 1 MiB buffer");
        ShellSetExit(1);
        return;
    }
    DiskBuffers bufs{};
    bufs.data = static_cast<u8*>(mm::PhysToVirt(frames.value()));
    bufs.samples = static_cast<u64*>(mm::KMalloc(kLatencySamples * sizeof(u64)));
    if (bufs.samples == nullptr)
    {
        ConsoleWriteln("BENCH: heap exhausted");
        ShellSetExit(1);
    }
    else if (handle != storage::kBlockHandleInvalid)
    {
        BenchOneDisk(static_cast<u32>(handle), mib, bufs);
    }
    else
    {
        for (u32 h = 0; h < storage::BlockDeviceCount(); ++h)
        {
            if (storage::BlockDeviceIsAlive(h) && !storage::BlockDeviceIsRamBacked(h) &&
                !storage::BlockDeviceIsPartition(h) && !BenchOneDisk(h, mib, bufs))
                break;
        }
    }
    mm::KFree(bufs.samples);
    mm::FreeContiguousFrames(frames.value(), kBufFrames);
}

} // namespace duetos::core::shell::internal
