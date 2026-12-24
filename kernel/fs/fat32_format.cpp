#include "fs/fat32.h"

#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "log/klog.h"
#include "mm/kheap.h"

namespace duetos::fs::fat32
{

namespace
{

constexpr u32 kSectorSize = 512;
constexpr u32 kReservedSectors = 32; // standard for mkfs.fat
constexpr u32 kNumFats = 2;
constexpr u32 kRootCluster = 2;
constexpr u32 kFsInfoLba = 1;
constexpr u32 kBackupBootLba = 6;

// Pick a sectors-per-cluster that keeps the cluster count in the
// FAT32-valid window (>= 65525 per Microsoft's FAT spec). For
// partitions ≤ 260 MiB we use 1 sector/cluster; the floor scales
// with partition size the way mkfs.fat does.
u8 PickSectorsPerCluster(u64 partition_sector_count)
{
    const u64 mib = (partition_sector_count * kSectorSize) / (1024ull * 1024ull);
    if (mib <= 260)
        return 1;
    if (mib <= 8192)
        return 8;
    if (mib <= 16384)
        return 16;
    if (mib <= 32768)
        return 32;
    return 64;
}

// FAT size in sectors: Microsoft fatgen103's FAT32 derivation, including the
// "TmpVal2 / 2" step (fat32_geometry.h). Returns 0 on invalid input.
u32 ComputeFatSizeSectors(u64 partition_sector_count, u8 sectors_per_cluster)
{
    return ComputeFat32SizeSectors(partition_sector_count, kReservedSectors, sectors_per_cluster, kNumFats);
}

inline void StoreU16(u8* p, u16 v)
{
    p[0] = u8(v);
    p[1] = u8(v >> 8);
}

inline void StoreU32(u8* p, u32 v)
{
    p[0] = u8(v);
    p[1] = u8(v >> 8);
    p[2] = u8(v >> 16);
    p[3] = u8(v >> 24);
}

// total_sectors_32 is 32 bits wide: a volume on a partition past 2 TiB covers
// its first 2 TiB.
u32 TotalSectors32(u64 partition_sector_count)
{
    return (partition_sector_count > 0xFFFFFFFFull) ? 0xFFFFFFFFu : u32(partition_sector_count);
}

void BuildBootSector(u8 sec[kSectorSize], u32 sectors_per_cluster, u32 fat_size_sectors, u64 partition_sector_count)
{
    for (u32 i = 0; i < kSectorSize; ++i)
        sec[i] = 0;
    // Jump instruction (BS_jmpBoot) — eb 58 90: short jump + nop.
    sec[0] = 0xEB;
    sec[1] = 0x58;
    sec[2] = 0x90;
    // BS_OEMName = "MSWIN4.1" — what every interop reader expects.
    sec[3] = 'M';
    sec[4] = 'S';
    sec[5] = 'W';
    sec[6] = 'I';
    sec[7] = 'N';
    sec[8] = '4';
    sec[9] = '.';
    sec[10] = '1';
    // BPB.
    StoreU16(sec + 11, kSectorSize);      // bytes_per_sector
    sec[13] = u8(sectors_per_cluster);    // sectors_per_cluster
    StoreU16(sec + 14, kReservedSectors); // reserved_sector_count
    sec[16] = kNumFats;                   // num_fats
    StoreU16(sec + 17, 0);                // root_entry_count = 0 for FAT32
    StoreU16(sec + 19, 0);                // total_sectors_16 = 0 (use 32-bit)
    sec[21] = 0xF8;                       // media descriptor (fixed disk)
    StoreU16(sec + 22, 0);                // fat_size_16 = 0 (use 32-bit)
    StoreU16(sec + 24, 63);               // sectors_per_track (legacy)
    StoreU16(sec + 26, 255);              // num_heads (legacy)
    StoreU32(sec + 28, 0);                // hidden_sectors
    const u32 total32 = TotalSectors32(partition_sector_count);
    StoreU32(sec + 32, total32); // total_sectors_32
    // FAT32 extended BPB.
    StoreU32(sec + 36, fat_size_sectors); // fat_size_32
    StoreU16(sec + 40, 0);                // ext_flags (mirroring on)
    StoreU16(sec + 42, 0);                // fs_version
    StoreU32(sec + 44, kRootCluster);     // root_cluster
    StoreU16(sec + 48, kFsInfoLba);       // fs_info_sector
    StoreU16(sec + 50, kBackupBootLba);   // backup_boot_sector
    // Reserved (12 bytes at 52..63) stays zero.
    sec[64] = 0x80; // drive_number
    sec[65] = 0;    // reserved
    sec[66] = 0x29; // boot_sig (extended)
    // volume_id + label are the DuetOS-ownership markers Fat32Probe
    // checks (see Fat32VolumeIsDuetOsOwned). Stamped from the shared
    // fat32.h constants so the formatter and the adoption gate can't
    // drift; tools/qemu/make-gpt-image.py stamps the same values.
    StoreU32(sec + 67, kDuetOsVolumeId); // volume_id (DuetOS-owned marker)
    // Volume label (11 bytes) = "DUETOS     " (space-padded).
    u32 lbl = 0;
    for (; kDuetOsVolumeLabel[lbl] != '\0' && lbl < 11; ++lbl)
        sec[71 + lbl] = static_cast<u8>(kDuetOsVolumeLabel[lbl]);
    for (; lbl < 11; ++lbl)
        sec[71 + lbl] = ' ';
    // Filesystem-type string "FAT32   " (8 bytes).
    sec[82] = 'F';
    sec[83] = 'A';
    sec[84] = 'T';
    sec[85] = '3';
    sec[86] = '2';
    sec[87] = ' ';
    sec[88] = ' ';
    sec[89] = ' ';
    // Boot signature.
    sec[510] = 0x55;
    sec[511] = 0xAA;
}

void BuildFsInfo(u8 sec[kSectorSize], u32 free_count)
{
    for (u32 i = 0; i < kSectorSize; ++i)
        sec[i] = 0;
    // Lead signature "RRaA" at byte 0.
    StoreU32(sec + 0, 0x41615252u);
    // Struct signature "rrAa" at byte 484.
    StoreU32(sec + 484, 0x61417272u);
    StoreU32(sec + 488, free_count);       // free_count
    StoreU32(sec + 492, kRootCluster + 1); // next_free hint
    // Trail signature 0x000055AA at byte 508.
    sec[508] = 0x00;
    sec[509] = 0x00;
    sec[510] = 0x55;
    sec[511] = 0xAA;
}

i32 FormatWrite(u32 block_handle, bool check_gen, u32 expected_generation, u64 lba, u32 count, const void* buf)
{
#ifdef DUETOS_HOST_TEST
    if (check_gen && (!drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
        return -1;
    return drivers::storage::BlockDeviceWrite(block_handle, lba, count, buf);
#else
    if (check_gen)
        return drivers::storage::BlockDeviceWriteForGeneration(block_handle, expected_generation, lba, count, buf);
    return drivers::storage::BlockDeviceWrite(block_handle, lba, count, buf);
#endif
}

// False on an I/O error. A device without a flush command offers no barrier, and
// the format goes on without one.
bool FormatFlush(u32 block_handle, bool check_gen, u32 expected_generation)
{
#ifdef DUETOS_HOST_TEST
    if (check_gen && (!drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
        return false;
    return drivers::storage::BlockDeviceFlush(block_handle) >= 0;
#else
    return (check_gen ? drivers::storage::BlockDeviceFlushForGeneration(block_handle, expected_generation)
                      : drivers::storage::BlockDeviceFlush(block_handle)) >= 0;
#endif
}

i32 FormatWriteSector(u32 block_handle, bool check_gen, u32 expected_generation, u64 lba, const void* buf)
{
    return FormatWrite(block_handle, check_gen, expected_generation, lba, 1, buf);
}

// Zero `count` sectors from `lba` on, in writes of up to 64 KiB: the FATs of a
// 500 GB volume are 238,000 sectors. Reports after every write.
// Caller holds Fat32MountGuard; `scratch` (kScratchBytes) stands in when the
// heap has no 64 KiB block. Contents of `scratch` are lost.
bool FormatZeroSectors(u32 block_handle, bool check_gen, u32 expected_generation, u64 lba, u64 count, u8* scratch,
                       Fat32FormatProgressFn progress, void* progress_ctx)
{
    constexpr u32 kBatchBytes = 64 * 1024;
    u8* const heap = static_cast<u8*>(mm::KMalloc(kBatchBytes));
    u8* const zeros = (heap != nullptr) ? heap : scratch;
    const u32 bytes = (heap != nullptr) ? kBatchBytes : internal::kScratchBytes;
    internal::VZero(zeros, bytes);
    u32 batch = bytes / kSectorSize;
    bool ok = true;
    for (u64 done = 0; ok && done < count;)
    {
        const u32 n = (count - done < batch) ? static_cast<u32>(count - done) : batch;
        if (FormatWrite(block_handle, check_gen, expected_generation, lba + done, n, zeros) >= 0)
        {
            done += n;
            if (progress != nullptr)
                progress(progress_ctx, done * kSectorSize, count * kSectorSize);
        }
        else
        {
            // The device may take less per command (an NVMe MDTS below 64 KiB
            // is refused, not split). A bad sector still fails at one.
            ok = n > 1;
            batch = n / 2;
        }
    }
    if (heap != nullptr)
        mm::KFree(heap);
    return ok;
}

bool Fat32FormatImpl(u32 block_handle, bool check_gen, u32 expected_generation, u64 partition_sector_count,
                     Fat32FormatProgressFn progress, void* progress_ctx)
{
    if (check_gen && (expected_generation == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: block handle generation changed");
        return false;
    }
    if (!drivers::storage::BlockDeviceIsWritable(block_handle))
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: handle not writable");
        return false;
    }
    if (partition_sector_count < 65600ull)
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: partition < 32 MiB (FAT32 floor)");
        return false;
    }

    if (drivers::storage::BlockDeviceSectorSize(block_handle) != kSectorSize)
    {
        // GAP: lays out 512-byte logical sectors only - revisit when a 4Kn
        // disk has to be formatted. The mount path refuses a BPB whose sector
        // size differs from the device's, so writing one would only destroy
        // the old contents.
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: device sector size is not 512 bytes");
        return false;
    }

    const u8 spc = PickSectorsPerCluster(partition_sector_count);
    const u32 fat_size = ComputeFatSizeSectors(partition_sector_count, spc);
    const u32 fats_total_sectors = fat_size * kNumFats;
    const u64 data_sectors_total = partition_sector_count - kReservedSectors - fats_total_sectors;
    if (data_sectors_total < spc)
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: no room for data clusters");
        return false;
    }
    const u32 cluster_count = u32(data_sectors_total / spc);
    if (cluster_count < 65525)
    {
        core::Log(core::LogLevel::Warn, "fs/fat32", "Fat32Format: < 65525 clusters (Microsoft FAT32 floor)");
        return false;
    }

    // Formatting destroys the old contents, so first prove that the driver will
    // mount the result: the same check Fat32Probe applies to the BPB.
    Geometry geom{};
    geom.bytes_per_sector = kSectorSize;
    geom.sectors_per_cluster = spc;
    geom.reserved_sectors = kReservedSectors;
    geom.num_fats = kNumFats;
    geom.fat_size_sectors = fat_size;
    geom.total_sectors = TotalSectors32(partition_sector_count);
    geom.root_cluster = kRootCluster;
    const GeometryStatus geom_status =
        ComputeDataStartSector(kReservedSectors, kNumFats, fat_size, &geom.data_start_sector)
            ? CheckGeometry(geom)
            : GeometryStatus::DataStartOverflow;
    if (geom_status != GeometryStatus::Ok)
    {
        core::LogWithString(core::LogLevel::Error, "fs/fat32", "Fat32Format: layout would not mount, disk not touched",
                            "reason", GeometryStatusName(geom_status));
        return false;
    }

    const char* err_msg = nullptr;
    {
        internal::Fat32MountGuard guard;
        internal::Fat32RetireForFormatLocked(block_handle);
        internal::Fat32InvalidatePathCache(nullptr); // every prior path resolution is now void
        internal::Fat32InvalidateFatCache(nullptr);

        // Stage all sector writes through direct-mapped `MountScratch()` (never
        // a kernel-stack buffer on `k.stack-arena`, and disjoint from every
        // mounted volume's per-volume `io_scratch`).
        u8* const sec = internal::MountScratch();

        // ---- Boot sector (LBA 0).
        BuildBootSector(sec, spc, fat_size, partition_sector_count);
        if (FormatWriteSector(block_handle, check_gen, expected_generation, 0, sec) < 0)
        {
            err_msg = "Fat32Format: boot sector write failed";
        }
        // ---- Backup boot sector (LBA 6) — same bytes.
        else if (FormatWriteSector(block_handle, check_gen, expected_generation, kBackupBootLba, sec) < 0)
        {
            err_msg = "Fat32Format: backup boot write failed";
        }
        else
        {
            // ---- FSInfo (LBA 1).
            BuildFsInfo(sec, cluster_count - 1); // root cluster consumes one
            if (FormatWriteSector(block_handle, check_gen, expected_generation, kFsInfoLba, sec) < 0)
                err_msg = "Fat32Format: FSInfo write failed";
        }

        // ---- The root cluster (cluster 2) before the FATs: a format that dies
        // half way over an older volume then leaves an empty root, not names whose
        // clusters are gone. The flush keeps that order through a power cut on a disk
        // with a volatile write cache. Next both FATs, zeroed, and last the leading
        // three entries in the first sector of each copy.
        if (err_msg == nullptr &&
            (!FormatZeroSectors(block_handle, check_gen, expected_generation,
                                kReservedSectors + u64(fats_total_sectors), spc, sec, nullptr, nullptr) ||
             !FormatFlush(block_handle, check_gen, expected_generation) ||
             !FormatZeroSectors(block_handle, check_gen, expected_generation, kReservedSectors, fats_total_sectors, sec,
                                progress, progress_ctx)))
            err_msg = "Fat32Format: zeroing the root cluster or the FATs failed";
        if (err_msg == nullptr)
        {
            for (u32 i = 0; i < kSectorSize; ++i)
                sec[i] = 0;
            StoreU32(sec + 0, 0x0FFFFFF8u);
            StoreU32(sec + 4, 0x0FFFFFFFu);
            StoreU32(sec + 8, 0x0FFFFFFFu);
            for (u32 fat_idx = 0; fat_idx < kNumFats; ++fat_idx)
            {
                const u32 fat_start = kReservedSectors + fat_idx * fat_size;
                if (FormatWriteSector(block_handle, check_gen, expected_generation, fat_start, sec) < 0)
                {
                    err_msg = "Fat32Format: FAT entry write failed";
                    break;
                }
            }
        }
    }

    if (err_msg != nullptr)
    {
        core::Log(core::LogLevel::Error, "fs/fat32", err_msg);
        return false;
    }

    // Register the freshly formatted volume handle in the out-of-band ownership
    // registry (gm:s23:05) so Fat32Probe adopts it under enforcement.
    if (!check_gen || drivers::storage::BlockDeviceGeneration(block_handle) == expected_generation)
        (void)Fat32OwnedRegistryAdd(block_handle);

    core::Log(core::LogLevel::Info, "fs/fat32", "Fat32Format: FAT32 layout written");
    return true;
}

} // namespace

bool Fat32Format(u32 block_handle, u64 partition_sector_count)
{
    return Fat32FormatImpl(block_handle, /*check_gen=*/false, 0u, partition_sector_count, nullptr, nullptr);
}

bool Fat32FormatForGeneration(u32 block_handle, u32 expected_generation, u64 partition_sector_count,
                              Fat32FormatProgressFn progress, void* progress_ctx)
{
    return Fat32FormatImpl(block_handle, /*check_gen=*/true, expected_generation, partition_sector_count, progress,
                           progress_ctx);
}

} // namespace duetos::fs::fat32
