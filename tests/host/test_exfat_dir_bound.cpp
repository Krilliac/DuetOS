// An exFAT directory is at most 256 MiB (Microsoft exFAT specification), and
// a cluster may be 32 MiB, so a walk that counts clusters only can cover far
// more than any real directory (kernel/fs/exfat.cpp, CursorInit). The disk
// here is generated: every sector of its long root directory holds unused
// slots, and the test counts the reads.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <cstring>

extern "C" void rust_eh_personality() {}

namespace
{

using namespace duetos;
using namespace duetos::fs::exfat;

constexpr u32 kFatLba = 24;
constexpr u32 kFatSectors = 16;
constexpr u32 kHeapLba = kFatLba + kFatSectors;
constexpr u64 kSpecDirBytes = 256ull << 20;

u32 g_spc_shift = 0;
u32 g_clusters = 0; // all of them form the root directory's chain, from cluster 2
u64 g_reads = 0;
u64 g_read_limit = 0; // reads fail past it, which ends a walk that is too long
u32 g_boot_sum = 0;

u64 SectorCount()
{
    return kHeapLba + (static_cast<u64>(g_clusters) << g_spc_shift);
}

void Put32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4u; ++i)
        p[i] = static_cast<u8>(v >> (i * 8u));
}

void MakeSector(u64 lba, u8* out)
{
    std::memset(out, 0, 512);
    if (lba == 0)
    {
        std::memcpy(out + 3, "EXFAT   ", 8);
        const u64 total = SectorCount();
        Put32(out + 0x48, static_cast<u32>(total));
        Put32(out + 0x4C, static_cast<u32>(total >> 32));
        Put32(out + 0x50, kFatLba);
        Put32(out + 0x54, kFatSectors);
        Put32(out + 0x58, kHeapLba);
        Put32(out + 0x5C, g_clusters);
        Put32(out + 0x60, 2u);
        Put32(out + 0x64, kDuetOsVolumeSerial);
        out[0x6C] = 9;
        out[0x6D] = static_cast<u8>(g_spc_shift);
        out[0x6E] = 1;
        out[510] = 0x55;
        out[511] = 0xAA;
    }
    else if (lba == 11)
    {
        for (u32 off = 0; off < 512u; off += 4u)
            Put32(out + off, g_boot_sum);
    }
    else if (lba >= kFatLba && lba < kHeapLba)
    {
        const u32 first = static_cast<u32>(lba - kFatLba) * 128u;
        for (u32 i = 0; i < 128u; ++i)
        {
            const u32 c = first + i;
            const bool linked = c >= 2u && c + 1u < g_clusters + 2u;
            Put32(out + i * 4u, linked ? c + 1u : 0xFFFFFFFFu);
        }
    }
    else if (lba >= kHeapLba)
    {
        for (u32 off = 0; off < 512u; off += 32u)
            out[off] = 0x05; // unused slot, not the end of the directory
    }
}

void SetDisk(u32 spc_shift, u32 clusters)
{
    ExfatResetRegistry();
    g_spc_shift = spc_shift;
    g_clusters = clusters;
    g_boot_sum = 0;
    for (u32 s = 0; s < 11u; ++s)
    {
        u8 sec[512];
        MakeSector(s, sec);
        for (u32 i = 0; i < 512u; ++i)
        {
            if (s != 0u || (i != 106u && i != 107u && i != 112u))
                g_boot_sum = ((g_boot_sum << 31) | (g_boot_sum >> 1)) + sec[i];
        }
    }
    g_reads = 0;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return 1;
}
const char* BlockDeviceName(u32)
{
    return "generated";
}
u32 BlockDeviceSectorSize(u32)
{
    return 512;
}
u64 BlockDeviceSectorCount(u32)
{
    return SectorCount();
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0;
}
u32 BlockDeviceGeneration(u32)
{
    return 1;
}
bool BlockDeviceIsWritable(u32)
{
    return false;
}
i32 BlockDeviceRead(u32, u64 lba, u32 count, void* buf)
{
    if (++g_reads > g_read_limit || lba >= SectorCount() || count > SectorCount() - lba)
        return -1;
    for (u32 i = 0; i < count; ++i)
        MakeSector(lba + i, static_cast<u8*>(buf) + static_cast<size_t>(i) * 512u);
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32, u64 lba, u32 count, void* buf)
{
    return BlockDeviceRead(handle, lba, count, buf);
}
i32 BlockDeviceWrite(u32, u64, u32, const void*)
{
    return -1;
}
i32 BlockDeviceWriteForGeneration(u32, u32, u64, u32, const void*)
{
    return -1;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
i32 BlockDeviceFlushForGeneration(u32, u32)
{
    return 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
bool BlockOwnedRegionAddForGeneration(u32, u32, u64, u64, const char*)
{
    return true;
}

} // namespace duetos::drivers::storage

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::util
{
char Utf16CpToSafeAscii(u32 cp)
{
    return (cp >= 0x20u && cp <= 0x7Eu) ? static_cast<char>(cp) : '?';
}
} // namespace duetos::util

namespace
{

// Reads ExfatProbe makes; it walks the root directory twice (up-case table,
// root entries). `extra` covers the boot region and the FAT.
u64 ProbeReads(u32 spc_shift, u32 clusters, u64 limit)
{
    SetDisk(spc_shift, clusters);
    g_read_limit = limit + 1u;
    const auto r = ExfatProbe(0);
    EXPECT_TRUE(r.has_value());
    return g_reads;
}

} // namespace

int main()
{
    constexpr u64 kWalk = kSpecDirBytes / 512u;
    constexpr u64 kExtra = 4096;

    // 32 MiB clusters: eight of them are the format's maximum.
    EXPECT_TRUE(ProbeReads(16, 1024, 2u * kWalk + kExtra) <= 2u * kWalk + kExtra);
    // A directory of exactly the maximum is still walked to its end.
    EXPECT_TRUE(ProbeReads(16, 8, 2u * kWalk + kExtra) >= 2u * kWalk);
    // Small clusters keep the cluster-count limit: 1024 clusters of 4 KiB.
    const u64 small = ProbeReads(3, 1500, 2u * 8192u + kExtra);
    EXPECT_TRUE(small >= 2u * 8192u && small <= 2u * 8192u + kExtra);
    return ::duetos_host_test::finish_main("exfat_dir_bound");
}
