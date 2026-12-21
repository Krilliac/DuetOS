// exfat_selftest.cpp — ExfatSelfTest: wires the exFAT write path
// (ExfatCreateInRoot / ExfatFindInRoot / ExfatWriteInPlace /
// ExfatAppendInRoot / ExfatTruncateInRoot) into the boot self-test
// list so it is exercised on every boot instead of sitting dead.
//
// Unlike Fat32SelfTest (which probes a pre-built GPT image on the
// QEMU disks), this builds a *synthetic* exFAT volume in a fresh RAM
// block device: a valid VBR the Rust parser accepts, a zeroed FAT, an
// allocation-bitmap special file + its root dirent, and an otherwise-
// empty root cluster. ExfatProbe parses it; the CRUD ops then plant /
// patch their own dirent sets, so the test genuinely drives the write
// code rather than just reading a fixture.
//
// The write ops take a non-const Volume* (they refresh the cached root
// snapshot), but the public registry only hands out a const Volume*.
// We copy the probed Volume (a POD) onto the stack and drive CRUD on
// that mutable copy — the ops key off block_handle + geometry, not the
// g_volumes slot, so this is faithful and keeps the registry clean.

#include "fs/exfat.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/dir_snapshot.h"
#include "fs/mount.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "log/klog.h"

namespace duetos::fs::exfat
{

namespace
{

// Synthetic geometry: 512-byte sectors (shift 9), 1 sector/cluster
// (shift 0) so cluster_bytes == 512 and one cluster holds 16 dirent
// slots — plenty for the bitmap dirent + a small file set, and small
// enough that the FAT / heap fit in a tiny RAM disk.
constexpr u32 kBpsShift = 9;
constexpr u32 kSpcShift = 0;
constexpr u32 kBytesPerSector = 1u << kBpsShift; // 512
constexpr u32 kSectorsPerCluster = 1u << kSpcShift;

// Layout (all LBAs partition-relative; partition_offset == 0):
//   LBA 0          VBR (boot sector)
//   LBA 1          FAT (4 bytes/cluster). 1 sector covers 128 entries.
//   LBA 2 = heap   cluster 2 = allocation bitmap file
//   LBA 3          cluster 3 = root directory
//   LBA 4..        free data clusters for CRUD
constexpr u32 kFatLba = 24;
constexpr u32 kFatLength = 1;                            // sectors
constexpr u32 kClusterHeapOffset = kFatLba + kFatLength; // LBA 25
constexpr u32 kBitmapCluster = 2;
constexpr u32 kRootCluster = 3;
constexpr u32 kClusterCount = 64; // total data clusters
constexpr u64 kSectorCount = kClusterHeapOffset + kClusterCount;

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
    p[2] = u8((v >> 16) & 0xFF);
    p[3] = u8((v >> 24) & 0xFF);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = u8((v >> (i * 8)) & 0xFF);
}

inline void Zero(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

// Write `sector` (512 bytes) at `lba`. Returns true on success.
bool PutSector(u32 handle, u64 lba, const u8* sector)
{
    return drivers::storage::BlockDeviceWrite(handle, lba, 1, sector) == 0;
}

// Lay out a minimal-but-valid exFAT volume on the RAM disk at `handle`.
// Returns true on success. After this the device passes ExfatProbe (when
// `volume_serial == kDuetOsVolumeSerial`) and carries an allocation
// bitmap that marks clusters 2 (bitmap) and 3 (root) used, everything
// else free — exactly what the write path's AllocateCluster scan
// expects. `volume_serial` lets a caller stamp a FOREIGN serial to
// exercise the adoption gate's rejection path.
bool BuildSyntheticVolume(u32 handle, u32 volume_serial = kDuetOsVolumeSerial)
{
    u8 sec[kBytesPerSector];

    // ---- VBR (LBA 0). Only the fields the Rust parser reads matter;
    // everything else stays zero. OEM ID "EXFAT   " at 0x03, boot
    // signature 0x55AA at 0x1FE.
    Zero(sec, sizeof(sec));
    const char* oem = "EXFAT   ";
    for (u32 i = 0; i < 8; ++i)
        sec[3 + i] = u8(oem[i]);
    StoreLe64(sec + 0x40, 0);                  // PartitionOffset
    StoreLe64(sec + 0x48, kSectorCount);       // VolumeLength
    StoreLe32(sec + 0x50, kFatLba);            // FatOffset
    StoreLe32(sec + 0x54, kFatLength);         // FatLength
    StoreLe32(sec + 0x58, kClusterHeapOffset); // ClusterHeapOffset
    StoreLe32(sec + 0x5C, kClusterCount);      // ClusterCount
    StoreLe32(sec + 0x60, kRootCluster);       // FirstClusterOfRootDirectory
    StoreLe32(sec + 0x64, volume_serial);      // VolumeSerialNumber (DuetOS-owned marker, or foreign for the gate test)
    sec[0x6C] = u8(kBpsShift);                 // BytesPerSectorShift
    sec[0x6D] = u8(kSpcShift);                 // SectorsPerClusterShift
    sec[0x6E] = 1;                             // NumberOfFats
    sec[0x1FE] = 0x55;
    sec[0x1FF] = 0xAA;
    if (!PutSector(handle, 0, sec))
        return false;

    // Sectors 1..10: zeroed extended boot / OEM / reserved sectors, then
    // sector 11: Main Boot Region checksum (spec sec. 3.4).
    u32 boot_sum = 0;
    for (u32 i = 0; i < kBytesPerSector; ++i)
    {
        if (i == 106u || i == 107u || i == 112u)
            continue;
        boot_sum = ((boot_sum & 1u) ? 0x80000000u : 0u) | (boot_sum >> 1);
        boot_sum += u32(sec[i]);
    }
    Zero(sec, sizeof(sec));
    for (u32 s = 1; s < 11u; ++s)
    {
        if (!PutSector(handle, s, sec))
            return false;
        for (u32 i = 0; i < kBytesPerSector; ++i)
            boot_sum = ((boot_sum & 1u) ? 0x80000000u : 0u) | (boot_sum >> 1);
    }
    for (u32 off = 0; off < kBytesPerSector; off += 4u)
        StoreLe32(sec + off, boot_sum);
    if (!PutSector(handle, 11u, sec))
        return false;

    // ---- FAT (LBA 1). Entry 0 = media descriptor (0xFFFFFFF8), entry
    // 1 = EOC marker; clusters 2 and 3 are single-cluster chains, so
    // both are end-of-chain. The rest stay 0 (free).
    Zero(sec, sizeof(sec));
    StoreLe32(sec + 0 * 4, 0xFFFFFFF8u);
    StoreLe32(sec + 1 * 4, 0xFFFFFFFFu);
    StoreLe32(sec + kBitmapCluster * 4, 0xFFFFFFFFu); // bitmap: EOC
    StoreLe32(sec + kRootCluster * 4, 0xFFFFFFFFu);   // root: EOC
    if (!PutSector(handle, kFatLba, sec))
        return false;

    // ---- Allocation bitmap (cluster 2 → LBA kClusterHeapOffset).
    // Bit N (LSB-first) covers cluster N+2. Mark cluster 2 (bit 0) and
    // cluster 3 (bit 1) used; all higher clusters free.
    Zero(sec, sizeof(sec));
    sec[0] = u8((1u << 0) | (1u << 1)); // clusters 2 and 3 used
    if (!PutSector(handle, kClusterHeapOffset + (kBitmapCluster - 2), sec))
        return false;

    // ---- Root directory (cluster 3). One Allocation-Bitmap dirent
    // (type 0x81) pointing at cluster 2, length = ceil(cluster_count/8)
    // bytes. The remaining slots are zero (end-of-dir), which the write
    // path treats as free.
    Zero(sec, sizeof(sec));
    u8* bm = sec; // first slot
    bm[0] = 0x81;
    StoreLe32(bm + 0x14, kBitmapCluster);           // FirstCluster
    const u64 bitmap_len = (kClusterCount + 7) / 8; // 8 bytes for 64 clusters
    StoreLe64(bm + 0x18, bitmap_len);               // DataLength
    if (!PutSector(handle, kClusterHeapOffset + (kRootCluster - 2), sec))
        return false;

    return true;
}

// Compute the 32-bit exFAT Up-case Table checksum over `buf[0..len)` per spec §7.2.2.
u32 ComputeUpcaseChecksum(const u8* buf, u32 len)
{
    u32 sum = 0;
    for (u32 i = 0; i < len; ++i)
        sum = (((sum & 1u) ? 0x80000000u : 0u) | (sum >> 1)) + u32(buf[i]);
    return sum;
}

// Seed a foreign synthetic exFAT volume with:
//   - cluster 4: compressed Up-case Table (spec §7.2) mapping ASCII a..z -> A..Z,
//     Latin 'é' (U+00E9) -> 'É' (U+00C9), and Cyrillic 'я' (U+044F) -> 'Я' (U+042F).
//   - cluster 5: "caf\u00e9.txt" ("latte-ro!\n", 10 bytes)
//   - cluster 6: "\u044f.txt" ("cyr-ok", 6 bytes)
bool SeedForeignUpcaseAndUnicodeFiles(u32 handle)
{
    constexpr u32 kUpcaseCluster = 4;
    constexpr u32 kCafeCluster = 5;
    constexpr u32 kCyrCluster = 6;

    // Update FAT entries for clusters 4, 5, 6 (each single-cluster EOC).
    u8 sec[kBytesPerSector];
    if (drivers::storage::BlockDeviceRead(handle, kFatLba, 1, sec) != 0)
        return false;
    StoreLe32(sec + kUpcaseCluster * 4, 0xFFFFFFFFu);
    StoreLe32(sec + kCafeCluster * 4, 0xFFFFFFFFu);
    StoreLe32(sec + kCyrCluster * 4, 0xFFFFFFFFu);
    if (!PutSector(handle, kFatLba, sec))
        return false;

    // Mark clusters 4, 5, 6 used in allocation bitmap (bits 2, 3, 4).
    if (drivers::storage::BlockDeviceRead(handle, kClusterHeapOffset + (kBitmapCluster - 2), 1, sec) != 0)
        return false;
    sec[0] |= u8((1u << 2) | (1u << 3) | (1u << 4));
    if (!PutSector(handle, kClusterHeapOffset + (kBitmapCluster - 2), sec))
        return false;

    // Build a run-length compressed Up-case Table covering 0x0000..0x0450:
    //   [0x0000..0x0060]: 0xFFFF, 0x0061 (97 identity code points)
    //   [0x0061..0x007A]: 'A'..'Z' (26 entries)
    //   [0x007B..0x00E8]: 0xFFFF, 0x006E (110 identity code points)
    //   [0x00E9]:         0x00C9 ('é' -> 'É')
    //   [0x00EA..0x044E]: 0xFFFF, 0x0365 (869 identity code points)
    //   [0x044F]:         0x042F (Cyrillic 'я' -> 'Я')
    Zero(sec, sizeof(sec));
    u32 w = 0;
    auto push16 = [&](u16 v)
    {
        StoreLe16(sec + w, v);
        w += 2u;
    };
    push16(0xFFFFu);
    push16(0x0061u);
    for (u16 c = 0x0061u; c <= 0x007Au; ++c)
        push16(u16(c - 32u));
    push16(0xFFFFu);
    push16(0x006Eu);
    push16(0x00C9u);
    push16(0xFFFFu);
    push16(0x0365u);
    push16(0x042Fu);
    const u32 upcase_len = w;
    const u32 upcase_sum = ComputeUpcaseChecksum(sec, upcase_len);
    if (!PutSector(handle, kClusterHeapOffset + (kUpcaseCluster - 2), sec))
        return false;

    // Write file payloads into clusters 5 and 6.
    Zero(sec, sizeof(sec));
    const char cafe_body[] = "latte-ro!\n";
    for (u32 i = 0; i < 10u; ++i)
        sec[i] = u8(cafe_body[i]);
    if (!PutSector(handle, kClusterHeapOffset + (kCafeCluster - 2), sec))
        return false;

    Zero(sec, sizeof(sec));
    const char cyr_body[] = "cyr-ok";
    for (u32 i = 0; i < 6u; ++i)
        sec[i] = u8(cyr_body[i]);
    if (!PutSector(handle, kClusterHeapOffset + (kCyrCluster - 2), sec))
        return false;

    // Plant Up-case Table dirent (slot 1) + two Unicode File dirent sets in root.
    if (drivers::storage::BlockDeviceRead(handle, kClusterHeapOffset + (kRootCluster - 2), 1, sec) != 0)
        return false;

    u8* up = sec + 32u; // slot 1
    up[0] = kDirEntryUpcaseTable;
    StoreLe32(up + 0x04, upcase_sum);
    StoreLe32(up + 0x14, kUpcaseCluster);
    StoreLe64(up + 0x18, upcase_len);

    auto plant_utf16 = [&](u32 slot_idx, const u16* units, u32 n_units, u32 cluster, u64 size)
    {
        u8* base = sec + slot_idx * 32u;
        Zero(base, 96u);
        base[0] = kDirEntryFile;
        base[1] = 2u; // StreamExt + 1 FileName
        base[4] = 0x20u;
        u8* stream = base + 32u;
        stream[0] = kDirEntryStreamExt;
        stream[1] = 0x01u; // AllocPossible
        stream[3] = u8(n_units);
        StoreLe64(stream + 0x08, size);
        StoreLe32(stream + 0x14, cluster);
        StoreLe64(stream + 0x18, size);
        u8* fn = base + 64u;
        fn[0] = kDirEntryFileName;
        for (u32 i = 0; i < n_units && i < 15u; ++i)
            StoreLe16(fn + 2u + i * 2u, units[i]);
        StoreLe16(base + 0x02, ExfatComputeSetChecksum(base, 3u));
    };

    const u16 cafe_u16[] = {'c', 'a', 'f', 0x00E9u, '.', 't', 'x', 't'};
    plant_utf16(2u, cafe_u16, 8u, kCafeCluster, 10u);
    const u16 cyr_u16[] = {0x044Fu, '.', 't', 'x', 't'};
    plant_utf16(5u, cyr_u16, 5u, kCyrCluster, 6u);

    return PutSector(handle, kClusterHeapOffset + (kRootCluster - 2), sec);
}

// Read the first cluster of `e`'s data into `out` (>= kBytesPerSector).
// Single-cluster reads cover every case the test exercises (all bodies
// are < one cluster). Returns true on success.
bool ReadFirstCluster(const Volume& v, const DirEntry* e, u8* out)
{
    if (e == nullptr || e->first_cluster < 2)
        return false;
    const u64 lba = u64(kClusterHeapOffset) + u64(e->first_cluster - 2) * kSectorsPerCluster;
    return drivers::storage::BlockDeviceRead(v.block_handle, lba, 1, out) == 0;
}

// Read the raw 32-bit FAT entry for `cluster` on the synthetic volume.
bool ReadFatRaw(u32 handle, u32 cluster, u32* out)
{
    const u64 byte_off = u64(cluster) * 4u;
    const u64 fat_lba = u64(kFatLba) + byte_off / kBytesPerSector;
    const u32 in_sec = u32(byte_off % kBytesPerSector);
    u8 fatbuf[kBytesPerSector];
    if (drivers::storage::BlockDeviceRead(handle, fat_lba, 1, fatbuf) != 0)
        return false;
    *out = u32(fatbuf[in_sec]) | (u32(fatbuf[in_sec + 1]) << 8) | (u32(fatbuf[in_sec + 2]) << 16) |
           (u32(fatbuf[in_sec + 3]) << 24);
    return true;
}

// Verify an on-disk 3-slot dirent set straddling `c_file` (slot 15, byte 480)
// and `c_stream` (slots 0..1, bytes 0..63): checks entry types 0x85/0xC0/0xC1
// and asserts that File[2..3] matches ExfatComputeSetChecksum over all 96 bytes.
bool VerifyStraddling3SlotChecksum(u32 handle, u32 c_file, u32 c_stream)
{
    u8 sec_a[kBytesPerSector];
    u8 sec_b[kBytesPerSector];
    const u64 lba_a = u64(kClusterHeapOffset) + u64(c_file - 2u) * kSectorsPerCluster;
    const u64 lba_b = u64(kClusterHeapOffset) + u64(c_stream - 2u) * kSectorsPerCluster;
    if (drivers::storage::BlockDeviceRead(handle, lba_a, 1, sec_a) != 0)
        return false;
    if (drivers::storage::BlockDeviceRead(handle, lba_b, 1, sec_b) != 0)
        return false;
    u8 raw[96];
    for (u32 i = 0; i < 32u; ++i)
        raw[i] = sec_a[480u + i];
    for (u32 i = 0; i < 64u; ++i)
        raw[32u + i] = sec_b[i];
    if (raw[0] != kDirEntryFile || raw[32] != kDirEntryStreamExt || raw[64] != kDirEntryFileName)
        return false;
    const u16 stored = u16(u16(raw[2]) | (u16(raw[3]) << 8));
    const u16 computed = ExfatComputeSetChecksum(raw, 3u);
    return stored == computed;
}

bool BytesMatch(const u8* a, const char* b, u64 len)
{
    for (u64 i = 0; i < len; ++i)
    {
        if (a[i] != u8(b[i]))
            return false;
    }
    return true;
}

void Fail(const char* phase)
{
    using arch::SerialWrite;
    SerialWrite("[exfat-selftest] FAIL (");
    SerialWrite(phase);
    SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xEFA7u);
}

} // namespace

// Boot self-test: build a synthetic exFAT volume in RAM and drive the
// write path end to end. Registered after Fat32SelfTest in
// boot_bringup.cpp. Emits a single [exfat-selftest] PASS line on
// success so CI can grep it; a FAIL line + kBootSelftestFail probe on
// any failed assertion.
void ExfatSelfTest()
{
    KLOG_TRACE_SCOPE("fs/exfat", "ExfatSelfTest");
    using arch::SerialWrite;

    const u32 handle = drivers::storage::RamBlockDeviceCreate("ramexfat", kBytesPerSector, kSectorCount);
    if (handle == drivers::storage::kBlockHandleInvalid)
    {
        Fail("ramdisk-create");
        return;
    }
    if (!BuildSyntheticVolume(handle))
    {
        Fail("build-volume");
        return;
    }

    auto probed = ExfatProbe(handle);
    if (!probed)
    {
        Fail("probe");
        return;
    }
    const Volume* reg = ExfatVolumeByIndex(probed.value());
    if (reg == nullptr)
    {
        Fail("volume-lookup");
        return;
    }

    // ---- Adoption-gate regression (commit 7bb94062, FAT32 -> exFAT):
    // a parseable exFAT volume whose VolumeSerialNumber is NOT the
    // DuetOS marker must be REFUSED registration. Build one on a second
    // RAM disk with a foreign serial and assert ExfatProbe returns
    // NotFound and the registry count did not grow.
    {
        const u32 foreign = drivers::storage::RamBlockDeviceCreate("ramexfatx", kBytesPerSector, kSectorCount);
        if (foreign == drivers::storage::kBlockHandleInvalid)
        {
            Fail("foreign-ramdisk-create");
            return;
        }
        if (!BuildSyntheticVolume(foreign, 0x12345678u) || !SeedForeignUpcaseAndUnicodeFiles(foreign))
        {
            Fail("foreign-build");
            return;
        }
        const u32 before = ExfatVolumeCount();
        auto foreign_probe = ExfatProbe(foreign);
        if (foreign_probe || foreign_probe.error() != ::duetos::core::ErrorCode::NotFound)
        {
            Fail("foreign-not-rejected");
            return;
        }
        if (ExfatVolumeCount() != before)
        {
            Fail("foreign-registered");
            return;
        }

        // ---- Foreign RO interop mount + on-disk Up-case Table collation:
        // Explicitly opt in via VfsMountForeignExfatReadOnly (lands at slot >= 1,
        // read_only == true, loads type 0x82 Up-case Table, NEVER calls
        // BlockOwnedRegionAdd). Verify full read/list + non-ASCII Unicode case
        // folding (Latin 'é'/'É' and Cyrillic 'я'/'Я') + fail-closed write refusal.
        u32 foreign_idx = 0;
        const MountId fmid = VfsMountForeignExfatReadOnly("/mnt/exfat-foreign-ro", foreign, &foreign_idx);
        if (fmid == kInvalidMountId || foreign_idx == 0)
        {
            Fail("foreign-ro-vfs-mount");
            return;
        }
        const MountEntry* fme = VfsMountFind("/mnt/exfat-foreign-ro");
        const Volume* fvol = ExfatVolumeByIndex(foreign_idx);
        if (fme == nullptr || !fme->read_only || fvol == nullptr || !ExfatVolumeIsReadOnly(fvol) ||
            fvol->upcase_table == nullptr || !fvol->upcase_table->valid)
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-metadata");
            return;
        }
        // Up-case table NameHash consistency for non-ASCII Latin + Cyrillic.
        const u16 cafe_lo[] = {'c', 'a', 'f', 0x00E9u, '.', 't', 'x', 't'};
        const u16 cafe_hi[] = {'C', 'A', 'F', 0x00C9u, '.', 'T', 'X', 'T'};
        if (ExfatComputeNameHash(cafe_lo, 8u, fvol->upcase_table) !=
            ExfatComputeNameHash(cafe_hi, 8u, fvol->upcase_table))
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("upcase-namehash");
            return;
        }
        // Lookup & read via uppercase UTF-8 paths ("CAFÉ.TXT" and "Я.TXT").
        static DirEntry fent{};
        const char kCafeUpperUtf8[] = {'/', 'C', 'A', 'F', char(0xC3), char(0x89), '.', 'T', 'X', 'T', '\0'};
        const char kCyrUpperUtf8[] = {'/', char(0xD0), char(0xAF), '.', 'T', 'X', 'T', '\0'};
        u8 fbuf[16] = {};
        if (!ExfatFindByPath(fvol, kCafeUpperUtf8, &fent) || fent.size_bytes != 10u ||
            ExfatReadAt(fvol, &fent, 0, fbuf, 10u) != 10 || !BytesMatch(fbuf, "latte-ro!\n", 10u))
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-upcase-latin");
            return;
        }
        if (!ExfatFindByPath(fvol, kCyrUpperUtf8, &fent) || fent.size_bytes != 6u ||
            ExfatReadAt(fvol, &fent, 0, fbuf, 6u) != 6 || !BytesMatch(fbuf, "cyr-ok", 6u))
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-upcase-cyrillic");
            return;
        }
        static DirEntry flist[8]{};
        if (ExfatListDir(fvol, "/", flist, 8u) != 2)
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-listdir");
            return;
        }
        // VFS resolve + read through the foreign RO mount.
        const char kVfsCafe[] = {'/', 'm', 'n', 't',        '/',        'e', 'x', 'f', 'a', 't', '-',
                                 'f', 'o', 'r', 'e',        'i',        'g', 'n', '-', 'r', 'o', '/',
                                 'C', 'A', 'F', char(0xC3), char(0x89), '.', 'T', 'X', 'T', '\0'};
        const VfsNode fnode = VfsResolve(RamfsTrustedRoot(), kVfsCafe, 64);
        if (fnode.backend != VfsBackend::Exfat || !VfsNodeIsFile(fnode) || VfsNodeSize(fnode) != 10u ||
            ExfatReadAt(fvol, &fnode.exfat_entry, 0, fbuf, 10u) != 10 || !BytesMatch(fbuf, "latte-ro!\n", 10u))
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-vfs-read");
            return;
        }
        // Every mutating API must fail closed on a read-only foreign volume.
        static Volume fmut{};
        fmut = *fvol;
        const u8 zbyte = 'Z';
        if (ExfatWriteInPlace(&fmut, &fent, 0, &zbyte, 1) != -1 ||
            ExfatCreateInRoot(&fmut, "NOPE.TXT", &zbyte, 1) != -1 ||
            ExfatAppendInRoot(&fmut, "NOPE.TXT", &zbyte, 1) != -1 || ExfatTruncateInRoot(&fmut, "NOPE.TXT", 0) != -1 ||
            ExfatMkdir(&fmut, "/NOPE") || ExfatCreateAtPath(&fmut, "/NOPE.TXT", &zbyte, 1) != -1 ||
            ExfatAppendAtPath(&fmut, "/NOPE.TXT", &zbyte, 1) != -1 || ExfatTruncateAtPath(&fmut, "/NOPE.TXT", 0) != -1)
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-write-not-refused");
            return;
        }
        // Also verify read_only=true refuses writes even if volume_serial matches DuetOS.
        fmut.volume_serial = kDuetOsVolumeSerial;
        if (ExfatCreateInRoot(&fmut, "NOPE2.TXT", &zbyte, 1) != -1 || ExfatMkdir(&fmut, "/NOPE2"))
        {
            (void)VfsUmount(fmid);
            (void)ExfatForgetVolume(foreign);
            Fail("foreign-ro-flag-bypassed");
            return;
        }
        if (!VfsUmount(fmid) || !ExfatForgetVolume(foreign))
        {
            Fail("foreign-ro-cleanup");
            return;
        }
    }
    // Mutable working copy — the append/create/truncate ops take a
    // non-const Volume* (they refresh the cached root snapshot). The
    // ops key off block_handle + geometry, so a static copy keeps the
    // boot stack frame small while staying faithful.
    static Volume vol{};
    vol = *reg;
    Volume* v = &vol;

    // ---- Phase 1: create "HELLO.TXT" with a 17-byte body.
    const u8 body[] = "hello from exfat\n"; // 17 bytes + NUL
    const u64 body_len = 17;
    if (ExfatCreateInRoot(v, "HELLO.TXT", body, body_len) != i64(body_len))
    {
        Fail("create");
        return;
    }

    // ---- Phase 2: find it back in the refreshed snapshot.
    const DirEntry* hello = ExfatFindInRoot(v, "HELLO.TXT");
    if (hello == nullptr || hello->size_bytes != body_len)
    {
        Fail("find-after-create");
        return;
    }
    {
        u8 buf[kBytesPerSector];
        if (!ReadFirstCluster(*v, hello, buf))
        {
            Fail("read-after-create");
            return;
        }
        for (u32 i = 0; i < body_len; ++i)
        {
            if (buf[i] != body[i])
            {
                Fail("content-after-create");
                return;
            }
        }
    }

    // ---- Phase 3: in-place overwrite of bytes [0..5) "hello"->"HELLO".
    const u8 upper[] = {'H', 'E', 'L', 'L', 'O'};
    if (ExfatWriteInPlace(v, hello, 0, upper, 5) != 5)
    {
        Fail("write-in-place");
        return;
    }
    {
        u8 buf[kBytesPerSector];
        if (!ReadFirstCluster(*v, hello, buf))
        {
            Fail("read-after-write");
            return;
        }
        if (buf[0] != 'H' || buf[1] != 'E' || buf[2] != 'L' || buf[3] != 'L' || buf[4] != 'O' || buf[5] != ' ')
        {
            Fail("content-after-write");
            return;
        }
    }

    // ---- Phase 4: append 600 bytes — forces a second cluster, FAT
    // chaining, and a Stream-Extension size patch. 17 + 600 = 617 > 512.
    static u8 tail[600];
    for (u32 i = 0; i < sizeof(tail); ++i)
        tail[i] = u8(0x41 + (i % 26)); // A..Z repeating
    if (ExfatAppendInRoot(v, "HELLO.TXT", tail, sizeof(tail)) != i64(sizeof(tail)))
    {
        Fail("append");
        return;
    }
    const DirEntry* grown = ExfatFindInRoot(v, "HELLO.TXT");
    if (grown == nullptr || grown->size_bytes != body_len + sizeof(tail))
    {
        Fail("size-after-append");
        return;
    }
    // Verify the second cluster holds the tail's first sector's worth of
    // pattern. Byte at absolute offset `body_len + k` lives at offset
    // (body_len + k) within the chain; the first 512-body_len tail bytes
    // are in cluster 1, the rest in cluster 2. Spot-check the spill into
    // cluster 2: absolute offset 512 == tail index (512 - body_len).
    {
        u32 next = 0;
        // Walk the chain one hop to the second cluster.
        const u64 fat_lba = u64(kFatLba) + (u64(grown->first_cluster) * 4) / kBytesPerSector;
        u8 fatbuf[kBytesPerSector];
        if (drivers::storage::BlockDeviceRead(v->block_handle, fat_lba, 1, fatbuf) != 0)
        {
            Fail("append-fat-read");
            return;
        }
        const u32 in = u32((u64(grown->first_cluster) * 4) % kBytesPerSector);
        next = u32(fatbuf[in]) | (u32(fatbuf[in + 1]) << 8) | (u32(fatbuf[in + 2]) << 16) | (u32(fatbuf[in + 3]) << 24);
        if (next < 2 || next >= 0xFFFFFFF8u)
        {
            Fail("append-no-second-cluster");
            return;
        }
        u8 c2[kBytesPerSector];
        const u64 c2_lba = u64(kClusterHeapOffset) + u64(next - 2) * kSectorsPerCluster;
        if (drivers::storage::BlockDeviceRead(v->block_handle, c2_lba, 1, c2) != 0)
        {
            Fail("append-c2-read");
            return;
        }
        // Absolute offset 512 is tail index (512 - body_len).
        const u32 tail_idx_at_512 = u32(kBytesPerSector - body_len);
        if (c2[0] != tail[tail_idx_at_512])
        {
            Fail("append-content");
            return;
        }
    }

    // ---- Phase 5: truncate back to 7 bytes ("HELLO f"), freeing the
    // second cluster. Verify the snapshot size and that the freed
    // cluster's bitmap bit is now clear (re-allocatable).
    if (ExfatTruncateInRoot(v, "HELLO.TXT", 7) != 7)
    {
        Fail("truncate");
        return;
    }
    const DirEntry* trunc = ExfatFindInRoot(v, "HELLO.TXT");
    if (trunc == nullptr || trunc->size_bytes != 7)
    {
        Fail("size-after-truncate");
        return;
    }
    {
        u8 buf[kBytesPerSector];
        if (!ReadFirstCluster(*v, trunc, buf))
        {
            Fail("read-after-truncate");
            return;
        }
        if (buf[0] != 'H' || buf[6] != 'f')
        {
            Fail("content-after-truncate");
            return;
        }
    }

    // Phases 1-5 drove CRUD on `vol`, a stack copy of the probed
    // volume (the mutation API needs a non-const `Volume*`, and
    // `ExfatVolumeByIndex` only ever hands out `const Volume*` — see
    // the file-header comment). That means the REGISTRY's own cached
    // root-dir snapshot (`g_volumes[probed.value()]`, what
    // `ExfatVolumeByIndex` actually returns) never saw HELLO.TXT get
    // created/written/appended/truncated — only `vol`'s cache did.
    // Phase 6 below resolves through the real VFS path, which reads
    // the registry, not `vol` — without this resync it would
    // legitimately miss HELLO.TXT even though every CRUD phase above
    // passed. Sync the registry's cache from the same on-disk state
    // the CRUD phases just wrote before exercising that path.
    ExfatRefreshVolume(probed.value());

    // ---- Phase 6: VFS integration. Mount the synthetic volume and
    // prove VfsResolve surfaces an exFAT-tagged node the predicates +
    // read-dispatch path agree on — the wire-in that makes a path
    // under an exFAT mount (`cat /disk/exfat<N>/HELLO.TXT`) reach this
    // backend read-only. Mirrors the NTFS self-test's Phase 7
    // (ntfs_selftest.cpp). `probed.value()` is the volume REGISTRY
    // INDEX (not the raw block handle) — ExfatLookup indexes via
    // ExfatVolumeByIndex, the same convention FAT32 uses.
    //
    // This self-test is the first exFAT probe of the boot sequence
    // (ExfatScanAll's real-disk scan runs later, in boot_bringup.cpp),
    // so `probed.value()` MUST be registry index 0 — deliberately
    // asserted rather than assumed, because index 0 is exactly the
    // value `VfsMount` rejects for every non-Ram backend
    // (`block_handle == 0`). `ExfatLookup` (fs/mount.cpp) decodes the
    // mount handle back to the true index via `index + 1`; the +1
    // here must match, and this assertion is what guarantees the test
    // actually exercises that first-volume edge instead of silently
    // drifting to a later index that would mask the bug.
    if (probed.value() != 0)
    {
        Fail("vfs-mount-not-first-volume");
        return;
    }
    const MountId mid = VfsMount("/mnt/exfat-selftest", FsType::Exfat, probed.value() + 1);
    if (mid == kInvalidMountId)
    {
        Fail("vfs-mount");
        return;
    }
    // Mount point itself resolves to the synthetic root directory.
    const VfsNode rootnode = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest", 64);
    if (rootnode.backend != VfsBackend::Exfat || !VfsNodeIsDir(rootnode) || VfsNodeIsFile(rootnode))
    {
        Fail("vfs-resolve-root");
        return;
    }
    const char kVfsPath[] = "/mnt/exfat-selftest/HELLO.TXT";
    const VfsNode node = VfsResolve(RamfsTrustedRoot(), kVfsPath, 64);
    if (node.backend != VfsBackend::Exfat || !VfsNodeIsFile(node) || VfsNodeIsDir(node))
    {
        Fail("vfs-resolve");
        return;
    }
    if (VfsNodeSize(node) != 7 || node.exfat_volume_idx != probed.value())
    {
        Fail("vfs-node-fields");
        return;
    }
    // Read through the node exactly as the shell read path does
    // (ExfatVolumeByIndex -> ExfatReadAt) and compare.
    const Volume* vvol = ExfatVolumeByIndex(node.exfat_volume_idx);
    u8 vbuf[7];
    const i64 vread = (vvol != nullptr) ? ExfatReadAt(vvol, &node.exfat_entry, 0, vbuf, sizeof(vbuf)) : -1;
    if (vread != i64(sizeof(vbuf)) || vbuf[0] != 'H' || vbuf[5] != ' ' || vbuf[6] != 'f')
    {
        Fail("vfs-read");
        return;
    }
    // A partial read (offset > 0) must clamp to the remaining bytes.
    u8 pbuf[4] = {};
    const i64 pread = (vvol != nullptr) ? ExfatReadAt(vvol, &node.exfat_entry, 5, pbuf, sizeof(pbuf)) : -1;
    if (pread != 2 || pbuf[0] != ' ' || pbuf[1] != 'f')
    {
        Fail("vfs-partial-read");
        return;
    }
    // A path that obviously doesn't exist under the mount must miss.
    const VfsNode miss = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/_NOPE_.X", 64);
    if (VfsNodeIsValid(miss) || miss.backend != VfsBackend::Invalid)
    {
        Fail("vfs-miss");
        return;
    }
    // A nonexistent subdirectory path must miss rather than mis-resolve.
    const VfsNode deep = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/SUB/FILE.TXT", 64);
    if (VfsNodeIsValid(deep) || deep.backend != VfsBackend::Invalid)
    {
        Fail("vfs-subdir-miss");
        return;
    }
    if (!VfsUmount(mid))
    {
        Fail("vfs-umount");
        return;
    }

    // ---- Phase 7: fail-closed regression for corrupt/adversarial
    // metadata. `ExfatReadAt` must never let a nonempty file with no
    // valid data cluster, or a FAT chain that ends before the dirent's
    // claimed size is satisfied, look like a legitimate EOF / short
    // read — both must return -1. These DirEntry values are hand-built
    // (not produced by the write path), so they exercise the read
    // path's own defenses independent of whether the write path could
    // ever produce them.
    {
        // (a) Nonzero size, but first_cluster < 2 — no data to walk.
        DirEntry bad_cluster{};
        bad_cluster.first_cluster = 0;
        bad_cluster.size_bytes = 8;
        bad_cluster.valid_data_len = 8;
        u8 buf[8];
        if (ExfatReadAt(vvol, &bad_cluster, 0, buf, sizeof(buf)) != -1)
        {
            Fail("readat-bad-cluster-not-closed");
            return;
        }

        // (b) first_cluster is valid, but its FAT chain is a single
        // cluster (kRootCluster's chain is EOC-terminated by
        // BuildSyntheticVolume) while size_bytes claims two clusters'
        // worth. A read spanning the cluster boundary must fail closed
        // when the chain walk hits EOC instead of a next cluster,
        // rather than silently truncating to a "successful" short read.
        DirEntry truncated_chain{};
        truncated_chain.first_cluster = kRootCluster;
        truncated_chain.size_bytes = u64(kBytesPerSector) * 2;
        truncated_chain.valid_data_len = truncated_chain.size_bytes;
        u8 buf2[64];
        const u64 near_boundary = u64(kBytesPerSector) - 32;
        if (ExfatReadAt(vvol, &truncated_chain, near_boundary, buf2, sizeof(buf2)) != -1)
        {
            Fail("readat-broken-chain-not-closed");
            return;
        }
    }

    // ---- Phase 8: multi-cluster root directory growth + sector/cluster-
    // boundary straddling dirent set (File 0x85 at slot 15 of cluster 1,
    // StreamExt 0xC0 + FileName 0xC1 at slots 0..1 of cluster 2).
    // Cluster 0 already holds slot 0 (bitmap) + slots 1..3 (HELLO.TXT).
    // Adding 3+3+4 = 10 slots fills slots 4..13; STRADDLE.TXT (3 slots)
    // takes slots 14..15 + cluster 1 slot 0 (growing the root chain).
    {
        const u8 d1[] = "fill-1";
        if (ExfatCreateInRoot(v, "F1.TXT", d1, 6) != 6 || ExfatCreateInRoot(v, "F2.TXT", d1, 6) != 6 ||
            ExfatCreateInRoot(v, "SIXTEEN_CHAR.TXT", d1, 6) != 6)
        {
            Fail("multicluster-fill-c0");
            return;
        }
        const u8 sdata[] = "across-c0-c1";
        if (ExfatCreateInRoot(v, "STRADDLE.TXT", sdata, 12) != 12)
        {
            Fail("multicluster-straddle-create");
            return;
        }
        u32 root_c1 = 0;
        if (!ReadFatRaw(v->block_handle, kRootCluster, &root_c1) || root_c1 < 2u || root_c1 >= 0xFFFFFFF7u)
        {
            Fail("multicluster-no-c1");
            return;
        }

        // Fill cluster 1 slots 1..14 (4+4+3+3 = 14 slots) so slot 15 (byte
        // offset 480) is the sole free slot remaining in cluster 1.
        if (ExfatCreateInRoot(v, "PAD_16_CHARS_A.X", d1, 6) != 6 ||
            ExfatCreateInRoot(v, "PAD_16_CHARS_B.X", d1, 6) != 6 || ExfatCreateInRoot(v, "PAD_A.TXT", d1, 6) != 6 ||
            ExfatCreateInRoot(v, "PAD_B.TXT", d1, 6) != 6)
        {
            Fail("multicluster-fill-c1");
            return;
        }

        // SPLIT_FS.TXT places File (0x85) at cluster 1 slot 15 and StreamExt
        // (0xC0) + FileName (0xC1) at cluster 2 slots 0..1.
        const u8 split_init[] = "split-init";
        if (ExfatCreateInRoot(v, "SPLIT_FS.TXT", split_init, 10) != 10)
        {
            Fail("straddle-fs-create");
            return;
        }
        u32 root_c2 = 0;
        if (!ReadFatRaw(v->block_handle, root_c1, &root_c2) || root_c2 < 2u || root_c2 >= 0xFFFFFFF7u)
        {
            Fail("multicluster-no-c2");
            return;
        }
        if (!VerifyStraddling3SlotChecksum(v->block_handle, root_c1, root_c2))
        {
            Fail("straddle-fs-checksum-create");
            return;
        }

        const DirEntry* sf = ExfatFindInRoot(v, "SPLIT_FS.TXT");
        u8 rbuf[32] = {};
        if (sf == nullptr || sf->size_bytes != 10 || ExfatReadAt(v, sf, 0, rbuf, 10) != 10 ||
            !BytesMatch(rbuf, "split-init", 10))
        {
            Fail("straddle-fs-read-init");
            return;
        }

        // Append to SPLIT_FS.TXT — patches StreamExt in cluster 2 AND updates
        // SetChecksum in File (cluster 1, offset 480).
        const u8 split_add[] = "+appended!";
        if (ExfatAppendInRoot(v, "SPLIT_FS.TXT", split_add, 10) != 10)
        {
            Fail("straddle-fs-append");
            return;
        }
        if (!VerifyStraddling3SlotChecksum(v->block_handle, root_c1, root_c2))
        {
            Fail("straddle-fs-checksum-append");
            return;
        }
        sf = ExfatFindInRoot(v, "SPLIT_FS.TXT");
        if (sf == nullptr || sf->size_bytes != 20 || ExfatReadAt(v, sf, 0, rbuf, 20) != 20 ||
            !BytesMatch(rbuf, "split-init+appended!", 20))
        {
            Fail("straddle-fs-read-append");
            return;
        }

        // Truncate SPLIT_FS.TXT — patches StreamExt + SetChecksum across boundary again.
        if (ExfatTruncateInRoot(v, "SPLIT_FS.TXT", 5) != 5)
        {
            Fail("straddle-fs-truncate");
            return;
        }
        if (!VerifyStraddling3SlotChecksum(v->block_handle, root_c1, root_c2))
        {
            Fail("straddle-fs-checksum-truncate");
            return;
        }
        sf = ExfatFindInRoot(v, "SPLIT_FS.TXT");
        if (sf == nullptr || sf->size_bytes != 5 || ExfatReadAt(v, sf, 0, rbuf, 5) != 5 ||
            !BytesMatch(rbuf, "split", 5))
        {
            Fail("straddle-fs-read-truncate");
            return;
        }

        // Verify cross-cluster enumeration + append on earlier cluster-0/1 entry.
        const DirEntry* h0 = ExfatFindInRoot(v, "HELLO.TXT");
        if (h0 == nullptr || h0->size_bytes != 7)
        {
            Fail("multicluster-find-c0");
            return;
        }
        const u8 sextra[] = "-ok";
        if (ExfatAppendInRoot(v, "STRADDLE.TXT", sextra, 3) != 3)
        {
            Fail("multicluster-append-straddle");
            return;
        }
        const DirEntry* st = ExfatFindInRoot(v, "STRADDLE.TXT");
        if (st == nullptr || st->size_bytes != 15 || ExfatReadAt(v, st, 0, rbuf, 15) != 15 ||
            !BytesMatch(rbuf, "across-c0-c1-ok", 15))
        {
            Fail("multicluster-read-straddle");
            return;
        }
    }

    // ---- Phase 9: long filename (>210 ASCII chars -> 17 slots = 544 bytes >
    // 1 full 512-byte sector!) — create, find, read, append, truncate.
    {
        char long_name[221];
        const char* prefix = "LONGFILE_";
        for (u32 i = 0; i < 9u; ++i)
            long_name[i] = prefix[i];
        for (u32 i = 9u; i < 216u; ++i)
            long_name[i] = char('a' + ((i - 9u) % 26u));
        long_name[216] = '.';
        long_name[217] = 'T';
        long_name[218] = 'X';
        long_name[219] = 'T';
        long_name[220] = '\0';

        const u8 lbody[] = "long-body-0123456789";
        if (ExfatCreateInRoot(v, long_name, lbody, 20) != 20)
        {
            Fail("longname-create");
            return;
        }
        const DirEntry* le = ExfatFindInRoot(v, long_name);
        if (le == nullptr || le->size_bytes != 20)
        {
            Fail("longname-find");
            return;
        }
        for (u32 i = 0; i < 220u; ++i)
        {
            if (le->name[i] != long_name[i])
            {
                Fail("longname-decode");
                return;
            }
        }
        if (le->name[220] != '\0')
        {
            Fail("longname-nul");
            return;
        }
        u8 lbuf[32] = {};
        if (ExfatReadAt(v, le, 0, lbuf, 20) != 20 || !BytesMatch(lbuf, "long-body-0123456789", 20))
        {
            Fail("longname-read");
            return;
        }
        const u8 ltail[] = "-TAIL!";
        if (ExfatAppendInRoot(v, long_name, ltail, 6) != 6)
        {
            Fail("longname-append");
            return;
        }
        le = ExfatFindInRoot(v, long_name);
        if (le == nullptr || le->size_bytes != 26 || ExfatReadAt(v, le, 0, lbuf, 26) != 26 ||
            !BytesMatch(lbuf, "long-body-0123456789-TAIL!", 26))
        {
            Fail("longname-read-append");
            return;
        }
        if (ExfatTruncateInRoot(v, long_name, 9) != 9)
        {
            Fail("longname-truncate");
            return;
        }
        le = ExfatFindInRoot(v, long_name);
        if (le == nullptr || le->size_bytes != 9 || ExfatReadAt(v, le, 0, lbuf, 9) != 9 ||
            !BytesMatch(lbuf, "long-body", 9))
        {
            Fail("longname-read-truncate");
            return;
        }
        if (v->root_entry_count != 11u)
        {
            Fail("multicluster-entry-count");
            return;
        }
    }

    // ---- Phase 10: subdirectory recursion, path-based CRUD, directory
    // listing, multi-component VFS lookup/read, and negative checks.
    {
        if (!ExfatMkdir(v, "/SUB1") || ExfatMkdir(v, "/SUB1"))
        {
            Fail("subdir-mkdir-sub1");
            return;
        }
        if (!ExfatMkdir(v, "/SUB1/SUB2") || ExfatMkdir(v, "/SUB1/SUB2"))
        {
            Fail("subdir-mkdir-sub2");
            return;
        }
        const u8 deep_init[] = "deep-in-exfat!";
        if (ExfatCreateAtPath(v, "/SUB1/SUB2/DEEP.TXT", deep_init, 14) != 14)
        {
            Fail("subdir-create");
            return;
        }
        const u8 deep_add[] = "+more";
        if (ExfatAppendAtPath(v, "/SUB1/SUB2/DEEP.TXT", deep_add, 5) != 5)
        {
            Fail("subdir-append");
            return;
        }
        if (ExfatTruncateAtPath(v, "/SUB1/SUB2/DEEP.TXT", 16) != 16)
        {
            Fail("subdir-truncate");
            return;
        }

        static DirEntry deep_ent{};
        if (!ExfatFindByPath(v, "/SUB1/SUB2/DEEP.TXT", &deep_ent) || (deep_ent.attributes & kAttrDirectory) != 0 ||
            deep_ent.size_bytes != 16u)
        {
            Fail("subdir-find-by-path");
            return;
        }
        u8 dbuf[32] = {};
        if (ExfatReadAt(v, &deep_ent, 0, dbuf, 16) != 16 || !BytesMatch(dbuf, "deep-in-exfat!+m", 16))
        {
            Fail("subdir-read");
            return;
        }

        static DirEntry list[16]{};
        const i32 n_sub1 = ExfatListDir(v, "/SUB1", list, 16);
        if (n_sub1 != 1 || (list[0].attributes & kAttrDirectory) == 0)
        {
            Fail("subdir-list-sub1");
            return;
        }
        const i32 n_sub2 = ExfatListDir(v, "/SUB1/SUB2", list, 16);
        if (n_sub2 != 1 || (list[0].attributes & kAttrDirectory) != 0 || list[0].size_bytes != 16u)
        {
            Fail("subdir-list-sub2");
            return;
        }
        const i32 n_root = ExfatListDir(v, "/", list, 16);
        if (n_root != 12)
        {
            Fail("subdir-list-root");
            return;
        }

        // Sync registry volume and verify multi-component VFS resolution + read.
        ExfatRefreshVolume(probed.value());
        const MountId mid10 = VfsMount("/mnt/exfat-selftest", FsType::Exfat, probed.value() + 1);
        if (mid10 == kInvalidMountId)
        {
            Fail("subdir-vfs-mount");
            return;
        }
        const VfsNode deep_node = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/SUB1/SUB2/DEEP.TXT", 128);
        if (deep_node.backend != VfsBackend::Exfat || !VfsNodeIsFile(deep_node) || VfsNodeIsDir(deep_node) ||
            VfsNodeSize(deep_node) != 16u || deep_node.exfat_volume_idx != probed.value())
        {
            (void)VfsUmount(mid10);
            Fail("subdir-vfs-resolve-deep");
            return;
        }
        const Volume* vvol10 = ExfatVolumeByIndex(deep_node.exfat_volume_idx);
        u8 vdbuf[16] = {};
        if (vvol10 == nullptr || ExfatReadAt(vvol10, &deep_node.exfat_entry, 0, vdbuf, 16) != 16 ||
            !BytesMatch(vdbuf, "deep-in-exfat!+m", 16))
        {
            (void)VfsUmount(mid10);
            Fail("subdir-vfs-read-deep");
            return;
        }
        const VfsNode dir_node = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/SUB1/SUB2", 128);
        if (dir_node.backend != VfsBackend::Exfat || !VfsNodeIsDir(dir_node) || VfsNodeIsFile(dir_node) ||
            ExfatReadAt(vvol10, &dir_node.exfat_entry, 0, vdbuf, 1) != -1)
        {
            (void)VfsUmount(mid10);
            Fail("subdir-vfs-dir-node");
            return;
        }
        // Directory snapshot (opendir / FindFirstFile) over exFAT: SUB2 lists
        // DEEP.TXT (16 bytes, not a dir) and the mount root lists all 12
        // root entries through the synthetic root node.
        {
            fat32::DirEntry* snap = nullptr;
            u32 snap_count = 0;
            bool snap_ok = DirSnapshotCollectNode(dir_node, snap, snap_count) == kDirSnapshotOk && snap_count == 1 &&
                           BytesMatch(reinterpret_cast<const u8*>(snap[0].name), "DEEP.TXT", 9) &&
                           (snap[0].attributes & 0x10u) == 0 && snap[0].size_bytes == 16u;
            DirSnapshotFreeEntries(snap);
            snap = nullptr;
            const VfsNode mount_root = VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest", 128);
            snap_ok =
                snap_ok && DirSnapshotCollectNode(mount_root, snap, snap_count) == kDirSnapshotOk && snap_count == 12;
            DirSnapshotFreeEntries(snap);
            if (!snap_ok)
            {
                (void)VfsUmount(mid10);
                Fail("subdir-vfs-dir-snapshot");
                return;
            }
        }
        if (VfsNodeIsValid(VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/HELLO.TXT/DEEP.TXT", 128)) ||
            VfsNodeIsValid(VfsResolve(RamfsTrustedRoot(), "/mnt/exfat-selftest/SUB1/../HELLO.TXT", 128)))
        {
            (void)VfsUmount(mid10);
            Fail("subdir-vfs-neg");
            return;
        }
        if (!VfsUmount(mid10))
        {
            Fail("subdir-vfs-umount");
            return;
        }

        // Direct API negative checks: `..`, file-as-parent, non-dir list,
        // and foreign-volume ExfatMkdir refusal.
        if (ExfatMkdir(v, "/SUB1/../BAD") || ExfatFindByPath(v, "/SUB1/../HELLO.TXT", &deep_ent))
        {
            Fail("subdir-neg-dotdot");
            return;
        }
        if (ExfatMkdir(v, "/HELLO.TXT/CHILD") || ExfatCreateAtPath(v, "/HELLO.TXT/CHILD.TXT", "x", 1) != -1 ||
            ExfatListDir(v, "/HELLO.TXT", list, 16) != -1)
        {
            Fail("subdir-neg-file-parent");
            return;
        }
        static Volume foreign_vol{};
        foreign_vol = *v;
        foreign_vol.volume_serial = 0x12345678u;
        if (ExfatMkdir(&foreign_vol, "/FOREIGN_DIR") ||
            ExfatCreateAtPath(&foreign_vol, "/SUB1/FOREIGN.TXT", "x", 1) != -1)
        {
            Fail("subdir-neg-foreign");
            return;
        }
        // Safe-ASCII path validation: reject non-ASCII (>= 0x80) and illegal
        // FAT/exFAT filename chars `"*/:<>?\\|"`.
        const char non_ascii[] = {'/', 'S', 'U', 'B', '1', '/', static_cast<char>(0xC3), static_cast<char>(0xA9), '\0'};
        if (ExfatMkdir(v, "/SUB1/BAD:DIR") || ExfatCreateAtPath(v, "/SUB1/BAD*NAME.TXT", "x", 1) != -1 ||
            ExfatCreateAtPath(v, "/SUB1/BAD?NAME.TXT", "x", 1) != -1 || ExfatCreateAtPath(v, non_ascii, "x", 1) != -1)
        {
            Fail("subdir-neg-charset");
            return;
        }
    }

    SerialWrite("[exfat-selftest] PASS (synthetic volume: "
                "foreign-reject+create+find+write+append+truncate+vfs+fail-closed+"
                "multisector+longname+multicluster+subdirs verified)\n");
}

} // namespace duetos::fs::exfat
