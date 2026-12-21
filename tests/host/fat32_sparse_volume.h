#pragma once

// What the FAT32 run tests share on top of fat32_sparse_disk.h: the kernel
// stubs fat32*.cpp and system_volume.cpp need, a formatted and mounted volume,
// and raw edits of the FAT. Include it from one translation unit per target.

#include "fat32_sparse_disk.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"

namespace duetos::fs::gpt
{
struct Disk;
u32 GptDiskCount()
{
    return 0u;
}
bool GptProbe(u32, u32*)
{
    return false;
}
void GptProbeAllBlockDevices() {}
const Disk* GptDisk(u32)
{
    return nullptr;
}
} // namespace duetos::fs::gpt

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0x5A, static_cast<std::size_t>(len));
}
} // namespace duetos::core

// Stop the current test on a failed precondition (counted as a failure).
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace fat32_sparse
{

inline std::vector<u8> Pattern(std::size_t n, u32 seed)
{
    std::vector<u8> v(n);
    u32 x = seed * 2654435761u + 12345u;
    for (std::size_t i = 0; i < n; ++i)
    {
        x = x * 1664525u + 1013904223u;
        v[i] = static_cast<u8>(x >> 24);
    }
    return v;
}

inline const duetos::fs::fat32::Volume* Mount()
{
    (void)duetos::fs::fat32::Fat32ForgetVolume(0);
    u32 idx = 99u;
    return duetos::fs::fat32::Fat32Probe(0, &idx) ? duetos::fs::fat32::Fat32Volume(idx) : nullptr;
}

// A blank volume with `spc` sectors per cluster. The formatter picks the size
// itself, so the BPB byte is rewritten while the volume is still empty.
inline const duetos::fs::fat32::Volume* FreshVolume(u64 sectors, u32 spc)
{
    ResetDisk(sectors);
    if (!duetos::fs::fat32::Fat32Format(0, sectors))
        return nullptr;
    for (u64 lba : {u64{0}, u64{6}})
    {
        u8 b[kSectorBytes];
        LoadSector(g_disk.media, lba, b);
        b[13] = static_cast<u8>(spc);
        StoreSector(g_disk.media, lba, b);
    }
    return Mount();
}

// Set one FAT entry in both copies behind the driver's back.
inline void PokeFat(u32 cluster, u32 value)
{
    const RawVolume raw(g_disk.media);
    for (u32 copy = 0; copy < raw.num_fats; ++copy)
    {
        u8 b[kSectorBytes];
        const u64 lba = raw.reserved + u64(copy) * raw.fat_size + (u64(cluster) * 4u) / kSectorBytes;
        LoadSector(g_disk.media, lba, b);
        PutLe(b + (cluster * 4u) % kSectorBytes, value, 4);
        StoreSector(g_disk.media, lba, b);
    }
}

} // namespace fat32_sparse
