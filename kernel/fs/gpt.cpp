#include "fs/gpt.h"
#include "fs/mbr_parse.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "drivers/storage/scratch_disk.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "util/crc32.h"

namespace duetos::fs::gpt
{

namespace
{

using duetos::util::Crc32;

// --- GPT on-disk structures -------------------------------------------------

constexpr u64 kGptSignature = 0x5452415020494645ULL; // "EFI PART" LE
constexpr u32 kGptRevision1 = 0x00010000;
constexpr u32 kGptHeaderSize = 92;
constexpr u32 kGptEntryCountStd = 128;
constexpr u32 kGptEntrySizeStd = 128;

struct __attribute__((packed)) GptHeader
{
    u64 signature;
    u32 revision;
    u32 header_size;
    u32 header_crc32;
    u32 reserved;
    u64 my_lba;
    u64 alternate_lba;
    u64 first_usable_lba;
    u64 last_usable_lba;
    u8 disk_guid[16];
    u64 partition_entry_lba;
    u32 num_partition_entries;
    u32 partition_entry_size;
    u32 partition_entries_crc32;
};
static_assert(sizeof(GptHeader) == kGptHeaderSize, "GPT header must be 92 bytes");

struct __attribute__((packed)) GptEntry
{
    u8 type_guid[16];
    u8 unique_guid[16];
    u64 first_lba;
    u64 last_lba;
    u64 attributes;
    u8 name_utf16le[72];
};
static_assert(sizeof(GptEntry) == 128, "GPT entry must be 128 bytes");

// --- Registry ---------------------------------------------------------------

constinit Disk g_disks[kMaxDisks] = {};
constinit u32 g_disk_count = 0;

// Static storage for generated partition-device names — one name
// per (disk, partition) slot, kept alive for the kernel's lifetime
// so the block-layer registry can hold the pointer. Linux-style
// 1-based naming: "<parent>pN", e.g. "sata0p1", "nvme0n1p2".
constinit char g_part_names[kMaxDisks][kMaxPartitionsPerDisk][20] = {};

// A record is live while its handle still carries the generation it was
// probed at (C-U11). Generation 0 never names a live handle.
bool DiskRecordLive(const Disk& d)
{
    return d.block_generation != 0u && drivers::storage::BlockDeviceGeneration(d.block_handle) == d.block_generation;
}

// Slot for a new record of `block_handle`: reuse an existing record for the
// same handle first (so reprobing never grows the registry or leaves duplicate
// live records behind), else append while there is room, else reuse the highest
// stale slot. Returns kMaxDisks only when all kMaxDisks slots hold live records
// for other handles.
u32 PickDiskSlot(u32 block_handle)
{
    for (u32 idx = g_disk_count; idx > 0u; --idx)
    {
        const u32 i = idx - 1u;
        if (g_disks[i].block_handle == block_handle && g_disks[i].block_generation != 0u)
            return i;
    }
    if (g_disk_count < kMaxDisks)
        return g_disk_count;
    for (u32 idx = kMaxDisks; idx > 0u; --idx)
    {
        const u32 i = idx - 1u;
        if (!DiskRecordLive(g_disks[i]))
            return i;
    }
    return kMaxDisks;
}

// Retire all prior Disk records for `block_handle` and unregister their live
// partition views so reprobing a live handle never leaves duplicate views
// addressing the same LBAs or stale crash-dump records behind. Called only
// after the replacement GPT has passed full validation (steps 1-3).
void RetirePriorDiskRecords(u32 block_handle)
{
    for (u32 di = 0u; di < g_disk_count; ++di)
    {
        Disk& old = g_disks[di];
        if (old.block_handle != block_handle || old.block_generation == 0u)
            continue;
        for (u32 pi = 0u; pi < old.partition_count && pi < kMaxPartitionsPerDisk; ++pi)
        {
            const u32 ph = old.partition_block_handles[pi];
            const u32 pgen = old.partition_block_generations[pi];
            if (ph != drivers::storage::kBlockHandleInvalid && pgen != 0u)
                (void)drivers::storage::BlockDeviceUnregisterForGeneration(ph, pgen);
            old.partition_block_handles[pi] = drivers::storage::kBlockHandleInvalid;
            old.partition_block_generations[pi] = 0u;
        }
        old.block_generation = 0u;
        old.partition_count = 0u;
    }
}

// --- MBR disks ------------------------------------------------------------
//
// A disk without a GPT but with an MBR partition table gets partition views
// too, read-only. They are kept apart from g_disks: its users (installer,
// crash dump, system volume, lsgpt) must see GPT disks only. Same caller
// serialisation as GptProbe.

struct MbrDiskViews
{
    u32 block_handle;
    u32 block_generation; // 0 = slot free
    u32 view_count;
    u32 view_handles[mbr::kMbrMaxPartitions];
    u32 view_generations[mbr::kMbrMaxPartitions];
};

constinit MbrDiskViews g_mbr_disks[kMaxDisks] = {};
// "<parent>pN" for each view; the block layer keeps the pointer.
constinit char g_mbr_part_names[kMaxDisks][mbr::kMbrMaxPartitions][20] = {};

// Unregister the views of `block_handle`'s MBR table (the disk got a GPT).
void RetireMbrViews(u32 block_handle)
{
    for (MbrDiskViews& d : g_mbr_disks)
    {
        if (d.block_generation == 0u || d.block_handle != block_handle)
            continue;
        for (u32 i = 0; i < d.view_count; ++i)
        {
            if (d.view_generations[i] != 0u)
                (void)drivers::storage::BlockDeviceUnregisterForGeneration(d.view_handles[i], d.view_generations[i]);
        }
        d = MbrDiskViews{};
    }
}

// Write "<parent>p<number>" (number 1..99) into `out`.
void FormatPartitionName(const char* parent, u32 number, char (&out)[20])
{
    u32 w = 0;
    for (u32 c = 0; parent[c] != 0 && w < sizeof(out) - 4; ++c)
        out[w++] = parent[c];
    out[w++] = 'p';
    if (number >= 10)
        out[w++] = static_cast<char>('0' + number / 10);
    out[w++] = static_cast<char>('0' + number % 10);
    out[w] = 0;
}

bool IsZeroGuid(const u8* guid)
{
    for (u32 i = 0; i < kGuidBytes; ++i)
        if (guid[i] != 0)
            return false;
    return true;
}

void CopyBytes(u8* dst, const u8* src, u64 n)
{
    for (u64 i = 0; i < n; ++i)
        dst[i] = src[i];
}

void ZeroBytes(u8* dst, u64 n)
{
    for (u64 i = 0; i < n; ++i)
        dst[i] = 0;
}

// Read `count` sectors starting at `lba` into `buf` for a specific block
// generation, looping through the block layer's per-call cap if needed.
bool ReadSectorsForGeneration(u32 handle, u32 expected_generation, u32 sector_size, u64 lba, u32 count, u8* buf)
{
    const u32 per_call_max = 4096 / sector_size; // NVMe PRP1-only = 4 KiB cap
    u32 remaining = count;
    u64 cur_lba = lba;
    u8* cur_buf = buf;
    while (remaining > 0)
    {
        const u32 n = remaining < per_call_max ? remaining : per_call_max;
        if (drivers::storage::BlockDeviceReadForGeneration(handle, expected_generation, cur_lba, n, cur_buf) != 0)
        {
            return false;
        }
        remaining -= n;
        cur_lba += n;
        cur_buf += u64(n) * sector_size;
    }
    return true;
}

// True when an entry of the table at LBA 0 is a protective-GPT one (0xEE).
bool HasProtectiveEntry(const u8* sector)
{
    for (u32 i = 0; i < 4; ++i)
    {
        if (mbr::MbrEntryAt(sector, i).type == 0xEE)
            return true;
    }
    return false;
}

// `sector` holds LBA 0 of a disk that is not a GPT disk and is reused as the
// read buffer. Registers one read-only view per partition of its MBR table, once
// per block generation. Does nothing for a disk without a usable table.
void RegisterMbrViews(u32 block_handle, u32 generation, u32 sector_size, u64 sector_count, u8* sector)
{
    // A partition's own boot sector is not a table, whatever it looks like.
    if (HasProtectiveEntry(sector) || drivers::storage::BlockDeviceIsPartition(block_handle))
        return;
    MbrDiskViews* slot = nullptr;
    for (MbrDiskViews& d : g_mbr_disks)
    {
        const bool live =
            d.block_generation != 0u && drivers::storage::BlockDeviceGeneration(d.block_handle) == d.block_generation;
        if (live && d.block_handle == block_handle)
            return; // registered by an earlier pass
        if (!live && slot == nullptr)
            slot = &d;
    }
    mbr::MbrPartition parts[mbr::kMbrMaxPartitions]{};
    u32 count = 0;
    auto read_sector = [&](u64 lba) -> const u8*
    { return ReadSectorsForGeneration(block_handle, generation, sector_size, lba, 1, sector) ? sector : nullptr; };
    if (!mbr::MbrParse(sector, sector_count, read_sector, parts, &count))
        return;
    if (slot == nullptr)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "MBR disk registry full");
        return;
    }
    // A stale slot's views went away with their disk, so its names are free.
    *slot = MbrDiskViews{};
    slot->block_handle = block_handle;
    slot->block_generation = generation;
    slot->view_count = count;
    const char* parent_name = drivers::storage::BlockDeviceName(block_handle);
    for (u32 i = 0; i < count; ++i)
    {
        char(&name)[20] = g_mbr_part_names[slot - g_mbr_disks][i];
        FormatPartitionName(parent_name, parts[i].number, name);
        slot->view_handles[i] = drivers::storage::PartitionBlockDeviceCreateForGeneration(
            name, block_handle, generation, parts[i].first_lba, parts[i].first_lba + parts[i].sector_count - 1,
            &slot->view_generations[i], /*read_only=*/true);
        if (slot->view_handles[i] == drivers::storage::kBlockHandleInvalid)
            core::LogWithValue(core::LogLevel::Error, "fs/gpt", "MBR partition register failed; number",
                               parts[i].number);
    }
    core::LogWithValue(core::LogLevel::Info, "fs/gpt", "MBR partition table: read-only partitions", count);
}

bool ValidateProtectiveMbr(const u8* sector, u32 sector_size)
{
    if (sector_size < 512)
    {
        return false;
    }
    // 0xAA55 signature at 510..511.
    if (sector[510] != 0x55 || sector[511] != 0xAA)
    {
        // An all-zero sector is a blank disk and a marked one is for
        // self-tests; anything else without the signature is worth a warning.
        bool blank = true;
        for (u32 i = 0; i < 512 && blank; ++i)
            blank = sector[i] == 0;
        const bool expected = blank || drivers::storage::HasScratchDiskMarker(sector);
        core::Log(expected ? core::LogLevel::Info : core::LogLevel::Warn, "fs/gpt",
                  "LBA 0: missing 0x55AA boot signature");
        return false;
    }
    // At least one partition entry with type 0xEE (protective GPT).
    for (u32 i = 0; i < 4; ++i)
    {
        const u32 off = 446 + i * 16;
        if (sector[off + 4] == 0xEE)
        {
            return true;
        }
    }
    core::Log(core::LogLevel::Warn, "fs/gpt", "LBA 0: no 0xEE protective-GPT entry");
    return false;
}

bool ValidateGptHeader(const GptHeader& h, u64 sector_count)
{
    if (h.signature != kGptSignature)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "LBA 1: header signature != 'EFI PART'");
        return false;
    }
    if (h.revision != kGptRevision1)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "LBA 1: unsupported revision", h.revision);
        return false;
    }
    // header_size must be EXACTLY the canonical 92. The struct is
    // fixed at sizeof(GptHeader)==92 and only 92 bytes are copied
    // out of the sector into `hdr`; the header CRC below runs over
    // `header_size` bytes of that 92-byte buffer. The old bound
    // (>= 92 && <= sector_size) let an attacker-supplied
    // header_size up to the 512-byte sector drive Crc32 ~420 bytes
    // off the end of the stack struct (the GPT fuzzer caught this
    // as a stack-buffer-overflow). UEFI permits a larger header
    // with zeroed reserved tail, but every real mkfs/parted emits
    // exactly 92 and this v0 already rejects all other
    // non-canonical layouts (entry count/size), so pin it here.
    if (h.header_size != kGptHeaderSize)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "LBA 1: non-canonical header_size", h.header_size);
        return false;
    }
    if (h.num_partition_entries != kGptEntryCountStd || h.partition_entry_size != kGptEntrySizeStd)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "non-standard entry layout (v0 supports 128 x 128 only)");
        return false;
    }
    if (h.my_lba != 1)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "primary my_lba != 1", h.my_lba);
        return false;
    }
    if (h.first_usable_lba > h.last_usable_lba || h.first_usable_lba >= sector_count ||
        h.last_usable_lba >= sector_count)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "usable LBA range past end of disk");
        return false;
    }
    // Header CRC: compute over the raw bytes with the crc32 field
    // temporarily zeroed. Save + restore so we don't mutate the caller's
    // copy. A naive `GptHeader copy = h` would pull in memcpy which the
    // freestanding kernel doesn't link against.
    auto* bytes = reinterpret_cast<u8*>(const_cast<GptHeader*>(&h));
    const u32 saved = h.header_crc32;
    for (u32 i = 0; i < 4; ++i)
        bytes[16 + i] = 0;
    const u32 computed = Crc32(bytes, h.header_size);
    for (u32 i = 0; i < 4; ++i)
        bytes[16 + i] = static_cast<u8>((saved >> (8 * i)) & 0xFFu);
    if (computed != saved)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "header CRC mismatch; expected", saved);
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "header CRC mismatch; computed", computed);
        return false;
    }
    return true;
}

// One hex digit → its ASCII character.
constexpr char kHexDigits[] = "0123456789abcdef";

void WriteByteHex(u8 b)
{
    const char out[3] = {kHexDigits[b >> 4], kHexDigits[b & 0xF], 0};
    arch::SerialWrite(out);
}

// Render a GPT GUID in the canonical mixed-endian form —
// AABBCCDD-EEFF-GGHH-IIJJ-KKLLMMNNOOPP — so the log line matches
// what `blkid` / `gdisk` would print for the same partition.
// Bytes 0..3 little-endian, 4..5 little-endian, 6..7 little-endian,
// 8..9 big-endian, 10..15 big-endian.
void WriteGuid(const u8* g)
{
    const int order[] = {3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15};
    for (int i : order)
    {
        if (i < 0)
            arch::SerialWrite("-");
        else
            WriteByteHex(g[i]);
    }
}

// Map a GPT type-GUID to a short name. Returns "" when the GUID
// isn't one we've catalogued — caller falls back to the canonical
// hex rendering. Names follow the conventional `gdisk` short form.
const char* GuidLabel(const u8* g)
{
    struct Known
    {
        u8 bytes[16];
        const char* name;
    };
    static constexpr Known kTable[] = {
        // EFI System Partition: C12A7328-F81F-11D2-BA4B-00A0C93EC93B
        {{0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B},
         "EFI System"},
        // BIOS Boot: 21686148-6449-6E6F-744E-656564454649
        {{0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E, 0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49}, "BIOS Boot"},
        // Microsoft Reserved: E3C9E316-0B5C-4DB8-817D-F92DF00215AE
        {{0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE},
         "Microsoft Reserved"},
        // Microsoft Basic Data: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
        {{0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7},
         "Microsoft Basic Data"},
        // Linux Filesystem: 0FC63DAF-8483-4772-8E79-3D69D8477DE4
        {{0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4},
         "Linux Filesystem"},
        // Linux Swap: 0657FD6D-A4AB-43C4-84E5-0933C84B4F4F
        {{0x6D, 0xFD, 0x57, 0x06, 0xAB, 0xA4, 0xC4, 0x43, 0x84, 0xE5, 0x09, 0x33, 0xC8, 0x4B, 0x4F, 0x4F},
         "Linux Swap"},
        // Linux LVM: E6D6D379-F507-44C2-A23C-238F2A3DF928
        {{0x79, 0xD3, 0xD6, 0xE6, 0x07, 0xF5, 0xC2, 0x44, 0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28}, "Linux LVM"},
        // Windows Recovery: DE94BBA4-06D1-4D40-A16A-BFD50179D6AC
        {{0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC},
         "Windows Recovery"},
    };
    for (const auto& e : kTable)
    {
        bool match = true;
        for (int i = 0; i < 16; ++i)
        {
            if (e.bytes[i] != g[i])
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            return e.name;
        }
    }
    return "";
}

void LogPartitionLine(const Partition& p, u32 index)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    SerialWrite("[fs/gpt]   part[");
    SerialWriteHex(index);
    SerialWrite("] first=");
    SerialWriteHex(p.first_lba);
    SerialWrite(" last=");
    SerialWriteHex(p.last_lba);
    SerialWrite(" type=");
    WriteGuid(p.type_guid);
    const char* label = GuidLabel(p.type_guid);
    if (label[0] != 0)
    {
        SerialWrite(" (");
        SerialWrite(label);
        SerialWrite(")");
    }
    SerialWrite("\n");
}

} // namespace

bool GptProbeImpl(u32 block_handle, bool check_gen, u32 expected_generation, u32* out_index)
{
    KLOG_TRACE_SCOPE("fs/gpt", "GptProbe");
    if (check_gen && expected_generation == 0u)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "invalid expected block generation", block_handle);
        return false;
    }
    const u32 slot = PickDiskSlot(block_handle);
    if (slot >= kMaxDisks)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "disk registry full");
        return false;
    }
    if (block_handle >= drivers::storage::BlockDeviceCount())
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "invalid block handle", block_handle);
        return false;
    }
    const u32 generation = check_gen ? expected_generation : drivers::storage::BlockDeviceGeneration(block_handle);
    const u32 sector_size = drivers::storage::BlockDeviceSectorSize(block_handle);
    const u64 sector_count = drivers::storage::BlockDeviceSectorCount(block_handle);
    if (generation == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
        drivers::storage::BlockDeviceGeneration(block_handle) != generation)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "block handle not live", block_handle);
        return false;
    }
    if (sector_size < 512 || (sector_size & (sector_size - 1u)) != 0u || sector_count < 34)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "disk too small or non-power-of-two sector_size < 512");
        return false;
    }

    // Scratch buffers live in .bss (static) rather than on the stack.
    // The partition entry array alone is 16 KiB, and the per-task
    // kernel stack is 16 KiB total — a stack allocation would corrupt
    // the stack and triple-fault. Probing is single-threaded (boot-
    // time only), so static buffers are safe.
    static u8 sector[4096];
    if (sector_size > sizeof(sector))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "sector_size exceeds scratch");
        return false;
    }

    // 1) Protective MBR at LBA 0 (pinned to `generation`).
    if (!ReadSectorsForGeneration(block_handle, generation, sector_size, 0, 1, sector))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "LBA 0 read failed");
        return false;
    }
    if (!ValidateProtectiveMbr(sector, sector_size))
    {
        RegisterMbrViews(block_handle, generation, sector_size, sector_count, sector);
        return false;
    }

    // 2) Primary GPT header at LBA 1.
    if (!ReadSectorsForGeneration(block_handle, generation, sector_size, 1, 1, sector))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "LBA 1 read failed");
        return false;
    }
    GptHeader hdr{};
    CopyBytes(reinterpret_cast<u8*>(&hdr), sector, sizeof(hdr));
    if (!ValidateGptHeader(hdr, sector_count))
    {
        return false;
    }

    // 3) Partition entry array. 128 * 128 = 16 KiB = 32 × 512-byte sectors
    // or 4 × 4096-byte sectors. Also in .bss — see rationale on `sector`.
    constexpr u64 kEntriesBytes = u64(kGptEntryCountStd) * kGptEntrySizeStd;
    static u8 entries[kEntriesBytes];
    if ((kEntriesBytes % sector_size) != 0u)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "sector_size does not divide GPT entry array");
        return false;
    }
    const u64 array_sectors = kEntriesBytes / sector_size;
    if (array_sectors == 0u || array_sectors > sizeof(entries) / sector_size)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GPT entry array exceeds scratch buffer");
        return false;
    }
    // Overflow-safe extent check (subtractive form): a crafted
    // partition_entry_lba near U64_MAX would wrap `lba + array_sectors`
    // below sector_count and pass a naive `>` test. The downstream
    // BlockDeviceRead clamps anyway, but the bound here must actually
    // guard, not rely on the backstop.
    if (hdr.partition_entry_lba >= sector_count || array_sectors > sector_count - hdr.partition_entry_lba)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "partition entry array past end of disk");
        return false;
    }
    // The usable window comes from the (attacker-controlled) header, so it is
    // itself checked against the structures it must exclude: the protective
    // MBR + primary header (first_usable above my_lba), the primary entry
    // array (partition_entry_lba >= 2, first_usable past its end) and the
    // backup entry array + alternate header at the disk tail (triage-B S18).
    // Overflow-safe: array_sectors <= sector_count - partition_entry_lba here.
    if (hdr.partition_entry_lba < 2 || hdr.first_usable_lba <= hdr.my_lba ||
        hdr.first_usable_lba < hdr.partition_entry_lba + array_sectors || sector_count < array_sectors + 1 ||
        hdr.last_usable_lba >= sector_count - 1 - array_sectors)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "usable LBA window overlaps GPT metadata");
        return false;
    }
    if (!ReadSectorsForGeneration(block_handle, generation, sector_size, hdr.partition_entry_lba,
                                  static_cast<u32>(array_sectors), entries))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "partition entry array read failed");
        return false;
    }
    const u32 entries_crc = Crc32(entries, kEntriesBytes);
    if (entries_crc != hdr.partition_entries_crc32)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "entry array CRC mismatch; expected",
                           hdr.partition_entries_crc32);
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "entry array CRC mismatch; computed", entries_crc);
        return false;
    }

    // Abort cleanly before publishing disk metadata or partition views if the
    // block handle vanished or was replaced mid-probe.
    if (!drivers::storage::BlockDeviceIsAlive(block_handle) ||
        drivers::storage::BlockDeviceGeneration(block_handle) != generation)
    {
        core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "block handle changed mid-probe", block_handle);
        return false;
    }

    // 4) Retire any previous records and live partition views for this handle
    // now that the new table is validated, then publish the replacement disk.
    RetirePriorDiskRecords(block_handle);
    RetireMbrViews(block_handle);
    Disk& disk = g_disks[slot];
    ZeroBytes(reinterpret_cast<u8*>(&disk), sizeof(disk));
    disk.block_handle = block_handle;
    disk.block_generation = generation;
    disk.disk_sector_count = sector_count;
    disk.sector_size = sector_size;
    CopyBytes(disk.disk_guid, hdr.disk_guid, kGuidBytes);

    // Entry-level trust checks (triage-B S18). An entry must lie inside the
    // header's usable-LBA window (so it can never cover LBA 0/1, the entry
    // array or the backup header) and must not overlap any other in-use
    // entry. Both sides of an overlap are dropped: a conflicting table gives
    // no reason to trust either claim. Computed over all 128 entries before
    // any partition view is registered.
    static bool entry_bad[kGptEntryCountStd];
    for (u32 i = 0; i < kGptEntryCountStd; ++i)
        entry_bad[i] = false;
    for (u32 i = 0; i < kGptEntryCountStd; ++i)
    {
        const auto* e = reinterpret_cast<const GptEntry*>(entries + i * kGptEntrySizeStd);
        if (IsZeroGuid(e->type_guid))
            continue;
        if (e->first_lba > e->last_lba || e->last_lba >= sector_count)
            continue; // reported by the range check below
        if (e->first_lba < hdr.first_usable_lba || e->last_lba > hdr.last_usable_lba)
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "partition entry outside usable range; idx", i);
            entry_bad[i] = true;
        }
        for (u32 j = i + 1; j < kGptEntryCountStd; ++j)
        {
            const auto* o = reinterpret_cast<const GptEntry*>(entries + j * kGptEntrySizeStd);
            if (IsZeroGuid(o->type_guid) || o->first_lba > o->last_lba || o->last_lba >= sector_count)
                continue;
            if (e->first_lba <= o->last_lba && o->first_lba <= e->last_lba)
            {
                // Log once per entry i (not per pair): hostile media with
                // 128 mutually overlapping entries must not flood the UART.
                if (!entry_bad[i])
                    core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "partition entries overlap; idx", i);
                entry_bad[i] = true;
                entry_bad[j] = true;
            }
        }
    }

    u32 found = 0;
    for (u32 i = 0; i < kGptEntryCountStd && found < kMaxPartitionsPerDisk; ++i)
    {
        const auto* e = reinterpret_cast<const GptEntry*>(entries + i * kGptEntrySizeStd);
        if (IsZeroGuid(e->type_guid))
            continue;
        if (e->first_lba > e->last_lba || e->last_lba >= sector_count)
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/gpt", "partition entry out of range; idx", i);
            continue;
        }
        if (entry_bad[i])
            continue; // outside the usable window or overlapping (logged above)
        Partition& p = disk.partitions[found];
        p.first_lba = e->first_lba;
        p.last_lba = e->last_lba;
        p.attributes = e->attributes;
        CopyBytes(p.type_guid, e->type_guid, kGuidBytes);
        CopyBytes(p.unique_guid, e->unique_guid, kGuidBytes);
        CopyBytes(p.name_utf16le, e->name_utf16le, sizeof(p.name_utf16le));
        ++found;
    }
    disk.partition_count = found;
    const u32 index = slot;
    if (slot == g_disk_count)
        ++g_disk_count;

    arch::SerialWrite("[fs/gpt] disk handle=");
    arch::SerialWriteHex(block_handle);
    arch::SerialWrite(" partitions=");
    arch::SerialWriteHex(found);
    arch::SerialWrite("\n");
    for (u32 i = 0; i < found; ++i)
    {
        LogPartitionLine(disk.partitions[i], i);
    }

    // Build and register a partition-block view per entry so
    // higher layers (FAT32 mount, `lsblk`, the GPT self-test) can
    // address a partition as a standalone block device. Name is
    // "<parent>p<N>" (1-based) — matches Linux disk partition
    // conventions and keeps log lines grep-friendly.
    const char* parent_name = drivers::storage::BlockDeviceName(block_handle);
    for (u32 i = 0; i < found; ++i)
    {
        // Partition numbers are 1-based and max 16 per disk.
        char(&out)[20] = g_part_names[index][i];
        FormatPartitionName(parent_name, i + 1, out);

        u32 ph_gen = 0u;
        const u32 ph = drivers::storage::PartitionBlockDeviceCreateForGeneration(
            out, block_handle, generation, disk.partitions[i].first_lba, disk.partitions[i].last_lba, &ph_gen);
        disk.partition_block_handles[i] = ph;
        disk.partition_block_generations[i] = (ph == drivers::storage::kBlockHandleInvalid) ? 0u : ph_gen;
        if (ph == drivers::storage::kBlockHandleInvalid)
        {
            core::LogWithValue(core::LogLevel::Error, "fs/gpt", "partition-block register failed idx", i);
        }

        // Register DuetOS-owned crash-dump partitions with the block-layer
        // owned-write chokepoint upon sane discovery, pinned to the exact
        // atomically returned child generation (or parent `generation` if view
        // creation failed) so a replacement disk reusing the handle never
        // inherits a grant.
        bool is_crash_dump = true;
        for (u32 g = 0; g < kGuidBytes; ++g)
        {
            if (disk.partitions[i].type_guid[g] != kDuetCrashDumpTypeGuid[g])
            {
                is_crash_dump = false;
                break;
            }
        }
        if (is_crash_dump)
        {
            const u64 part_sectors = (disk.partitions[i].last_lba - disk.partitions[i].first_lba) + 1;
            if (GptCrashDumpRegionSane(disk.partitions[i].first_lba, part_sectors, disk.disk_sector_count, 1))
            {
                if (ph != drivers::storage::kBlockHandleInvalid)
                {
                    (void)drivers::storage::BlockOwnedRegionAddForGeneration(ph, ph_gen, 0, part_sectors,
                                                                             "gpt-crashdump");
                }
                else
                {
                    (void)drivers::storage::BlockOwnedRegionAddForGeneration(
                        block_handle, generation, disk.partitions[i].first_lba, part_sectors, "gpt-crashdump");
                }
            }
        }
    }

    if (out_index != nullptr)
        *out_index = index;
    return true;
}

bool GptProbe(u32 block_handle, u32* out_index)
{
    return GptProbeImpl(block_handle, /*check_gen=*/false, 0u, out_index);
}

bool GptProbeForGeneration(u32 block_handle, u32 expected_generation, u32* out_index)
{
    return GptProbeImpl(block_handle, /*check_gen=*/true, expected_generation, out_index);
}

u32 GptDiskCount()
{
    return g_disk_count;
}

const Disk* GptDisk(u32 index)
{
    if (index >= g_disk_count || !DiskRecordLive(g_disks[index]))
        return nullptr;
    return &g_disks[index];
}

bool GptPartitionBlockHandle(u32 disk_index, u32 part_index, u32* out_handle, u32* out_generation)
{
    if (out_handle == nullptr)
        return false;
    const Disk* d = GptDisk(disk_index);
    if (d == nullptr || part_index >= d->partition_count)
        return false;
    const u32 h = d->partition_block_handles[part_index];
    const u32 gen = d->partition_block_generations[part_index];
    if (h == drivers::storage::kBlockHandleInvalid || gen == 0u)
        return false;
    // Unregister bumps the slot generation, so equality also means the view
    // was never detached and its slot never handed to another device.
    if (!drivers::storage::BlockDeviceIsAlive(h) || drivers::storage::BlockDeviceGeneration(h) != gen)
        return false;
    *out_handle = h;
    if (out_generation != nullptr)
        *out_generation = gen;
    return true;
}

bool GptFindCrashDumpRegionForGeneration(u32 block_handle, u32 expected_generation, u64* first_lba_out,
                                         u64* sector_count_out)
{
    if (first_lba_out == nullptr || sector_count_out == nullptr || expected_generation == 0u)
    {
        return false;
    }
    // Inspect ONLY the newest live/active record for `block_handle`. If it
    // does not match `expected_generation` or carries no crash-dump partition,
    // fail closed immediately -- never fall through to an older disk's record.
    for (u32 remaining = g_disk_count; remaining > 0; --remaining)
    {
        const u32 di = remaining - 1;
        const Disk& d = g_disks[di];
        if (d.block_handle != block_handle || d.block_generation == 0u)
        {
            continue;
        }
        if (d.block_generation != expected_generation)
        {
            return false;
        }
        for (u32 pi = 0; pi < d.partition_count && pi < kMaxPartitionsPerDisk; ++pi)
        {
            const Partition& p = d.partitions[pi];
            bool match = true;
            for (u32 i = 0; i < kGuidBytes; ++i)
            {
                if (p.type_guid[i] != kDuetCrashDumpTypeGuid[i])
                {
                    match = false;
                    break;
                }
            }
            if (!match)
            {
                continue;
            }
            if (p.last_lba < p.first_lba)
            {
                continue; // malformed entry — skip
            }
            *first_lba_out = p.first_lba;
            *sector_count_out = (p.last_lba - p.first_lba) + 1;
            return true;
        }
        return false;
    }
    return false;
}

bool GptFindCrashDumpRegion(u32 block_handle, u64* first_lba_out, u64* sector_count_out)
{
    const u32 live_gen = drivers::storage::BlockDeviceLiveGenerationPanic(block_handle);
    if (live_gen == 0u)
    {
        return false;
    }
    return GptFindCrashDumpRegionForGeneration(block_handle, live_gen, first_lba_out, sector_count_out);
}

bool GptCrashDumpRegionSane(u64 first_lba, u64 sector_count, u64 device_sectors, u64 min_sectors)
{
    // LBA 0..33 = protective MBR + primary GPT header + 128-entry array.
    constexpr u64 kPrimaryReservedSectors = 34;
    // Last 33 LBAs = backup partition-entry array (32) + backup header (1).
    constexpr u64 kBackupReservedSectors = 33;

    if (sector_count < min_sectors)
    {
        return false;
    }
    if (first_lba < kPrimaryReservedSectors)
    {
        return false;
    }
    if (device_sectors <= kBackupReservedSectors)
    {
        return false;
    }
    // Exclusive upper bound = first LBA of the backup-GPT region.
    const u64 last_usable_exclusive = device_sectors - kBackupReservedSectors;
    // Overflow-safe first + count.
    if (first_lba > 0xFFFFFFFFFFFFFFFFULL - sector_count)
    {
        return false;
    }
    if (first_lba + sector_count > last_usable_exclusive)
    {
        return false;
    }
    return true;
}

namespace
{

// Compute header CRC per UEFI 2.10 §5.3.1 — header_crc32 field is
// zeroed for the duration of the calculation.
u32 ComputeHeaderCrc(GptHeader& hdr)
{
    const u32 saved = hdr.header_crc32;
    hdr.header_crc32 = 0;
    const u32 crc = Crc32(reinterpret_cast<const u8*>(&hdr), kGptHeaderSize);
    hdr.header_crc32 = saved;
    return crc;
}

// Minimal Protective MBR (UEFI 2.10 §5.2.3): one MBR partition entry
// of type 0xEE spanning LBA 1..(disk_size_sectors - 1) (clamped to
// 0xFFFFFFFF), boot signature 0x55AA at byte 510. Everything else
// zeroed.
void BuildPmbr(u8 sector[512], u64 disk_sector_count)
{
    for (u32 i = 0; i < 512; ++i)
        sector[i] = 0;
    // Partition entry 0 at byte 446.
    sector[446 + 0] = 0;    // boot indicator (non-bootable)
    sector[446 + 1] = 0x00; // start CHS (head)
    sector[446 + 2] = 0x02; // start CHS (sector|cylinder)
    sector[446 + 3] = 0x00; // start CHS (cylinder)
    sector[446 + 4] = 0xEE; // type = GPT protective
    sector[446 + 5] = 0xFF; // end CHS (head)
    sector[446 + 6] = 0xFF; // end CHS (sector|cylinder)
    sector[446 + 7] = 0xFF; // end CHS (cylinder)
    // First LBA = 1 (LE u32).
    sector[446 + 8] = 1;
    // Sector count = min(disk_size - 1, 0xFFFFFFFF) (LE u32).
    const u64 span = disk_sector_count - 1;
    const u32 span32 = (span > 0xFFFFFFFFull) ? 0xFFFFFFFFu : u32(span);
    sector[446 + 12] = u8(span32);
    sector[446 + 13] = u8(span32 >> 8);
    sector[446 + 14] = u8(span32 >> 16);
    sector[446 + 15] = u8(span32 >> 24);
    // MBR signature.
    sector[510] = 0x55;
    sector[511] = 0xAA;
}

} // namespace

bool GptInitDiskImpl(u32 block_handle, bool check_gen, u32 expected_generation, u64 disk_sector_count,
                     const u8 disk_guid[kGuidBytes], const PartitionSpec* parts, u32 part_count)
{
    if (check_gen && (expected_generation == 0u || !drivers::storage::BlockDeviceIsAlive(block_handle) ||
                      drivers::storage::BlockDeviceGeneration(block_handle) != expected_generation))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: block handle generation changed");
        return false;
    }
    if (!drivers::storage::BlockDeviceIsWritable(block_handle))
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: handle not writable");
        return false;
    }
    if (disk_sector_count < 67)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: disk too small (<67 sectors)");
        return false;
    }
    if (part_count > kCanonicalPartitionCount)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: part_count > 128");
        return false;
    }

    constexpr u32 kSectorSize = 512;
    // The PMBR / header sectors below are 512-byte buffers and the entries
    // array is laid out in 512-byte LBAs. On a 4Kn device a one-sector write
    // would read 4096 bytes out of the 512-byte stack sector, so refuse.
    // GAP: no 4Kn GPT layout (4096-byte LBAs) -- revisit when an installer targets 4Kn media.
    if (drivers::storage::BlockDeviceSectorSize(block_handle) != kSectorSize)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: only 512-byte-sector devices are supported");
        return false;
    }
    constexpr u32 kEntriesArrayBytes = kCanonicalPartitionCount * kCanonicalEntryBytes; // 16384
    constexpr u32 kEntriesArraySectors = kEntriesArrayBytes / kSectorSize;              // 32
    const u64 backup_entries_lba = disk_sector_count - 1 - kEntriesArraySectors;
    const u64 backup_header_lba = disk_sector_count - 1;
    const u64 first_usable_lba = 2 + kEntriesArraySectors; // 34
    const u64 last_usable_lba = backup_entries_lba - 1;    // disk_size - 34

    // Validate per-partition LBA ranges before touching the disk.
    for (u32 i = 0; i < part_count; ++i)
    {
        const PartitionSpec& p = parts[i];
        if (p.first_lba < first_usable_lba || p.last_lba > last_usable_lba || p.first_lba > p.last_lba)
        {
            core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: partition LBA range out of bounds");
            return false;
        }
    }

    // Build entries array on the heap (16 KiB; the kernel kheap satisfies
    // this comfortably, and stack would be too tight).
    u8* entries_buf = static_cast<u8*>(mm::KMalloc(kEntriesArrayBytes));
    if (entries_buf == nullptr)
    {
        core::Log(core::LogLevel::Warn, "fs/gpt", "GptInitDisk: entries-buffer alloc failed");
        return false;
    }
    for (u32 i = 0; i < kEntriesArrayBytes; ++i)
        entries_buf[i] = 0;
    for (u32 i = 0; i < part_count; ++i)
    {
        const PartitionSpec& p = parts[i];
        GptEntry* e = reinterpret_cast<GptEntry*>(entries_buf + u64(i) * kCanonicalEntryBytes);
        for (u32 b = 0; b < kGuidBytes; ++b)
            e->type_guid[b] = p.type_guid[b];
        for (u32 b = 0; b < kGuidBytes; ++b)
            e->unique_guid[b] = p.unique_guid[b];
        e->first_lba = p.first_lba;
        e->last_lba = p.last_lba;
        e->attributes = p.attributes;
        for (u32 b = 0; b < sizeof(e->name_utf16le); ++b)
            e->name_utf16le[b] = (p.name_utf16le != nullptr) ? p.name_utf16le[b] : 0;
    }
    const u32 entries_crc = Crc32(entries_buf, kEntriesArrayBytes);

    // Build primary header.
    GptHeader primary{};
    primary.signature = kGptSignature;
    primary.revision = kGptRevision1;
    primary.header_size = kGptHeaderSize;
    primary.header_crc32 = 0;
    primary.reserved = 0;
    primary.my_lba = 1;
    primary.alternate_lba = backup_header_lba;
    primary.first_usable_lba = first_usable_lba;
    primary.last_usable_lba = last_usable_lba;
    for (u32 b = 0; b < kGuidBytes; ++b)
        primary.disk_guid[b] = disk_guid[b];
    primary.partition_entry_lba = 2;
    primary.num_partition_entries = kCanonicalPartitionCount;
    primary.partition_entry_size = kCanonicalEntryBytes;
    primary.partition_entries_crc32 = entries_crc;
    primary.header_crc32 = ComputeHeaderCrc(primary);

    // Build backup header — same fields swapped for my_lba / alternate_lba
    // / partition_entry_lba.
    GptHeader backup = primary;
    backup.my_lba = backup_header_lba;
    backup.alternate_lba = 1;
    backup.partition_entry_lba = backup_entries_lba;
    backup.header_crc32 = 0;
    backup.header_crc32 = ComputeHeaderCrc(backup);

    // Lay down the four regions. PMBR + headers each fit in one 512-byte
    // sector; entries arrays are 32 sectors.
    auto write_sectors = [&](u64 lba, u32 count, const void* buf) -> i32
    {
        if (check_gen)
            return drivers::storage::BlockDeviceWriteForGeneration(block_handle, expected_generation, lba, count, buf);
        return drivers::storage::BlockDeviceWrite(block_handle, lba, count, buf);
    };
    u8 sector[kSectorSize];
    BuildPmbr(sector, disk_sector_count);
    if (write_sectors(0, 1, sector) < 0)
    {
        mm::KFree(entries_buf);
        core::Log(core::LogLevel::Error, "fs/gpt", "GptInitDisk: PMBR write failed");
        return false;
    }
    for (u32 i = 0; i < kSectorSize; ++i)
        sector[i] = 0;
    auto write_header = [&](u64 lba, const GptHeader& hdr) -> bool
    {
        for (u32 i = 0; i < kSectorSize; ++i)
            sector[i] = 0;
        for (u32 i = 0; i < kGptHeaderSize; ++i)
            sector[i] = reinterpret_cast<const u8*>(&hdr)[i];
        return write_sectors(lba, 1, sector) >= 0;
    };
    if (!write_header(1, primary))
    {
        mm::KFree(entries_buf);
        core::Log(core::LogLevel::Error, "fs/gpt", "GptInitDisk: primary header write failed");
        return false;
    }
    if (write_sectors(2, kEntriesArraySectors, entries_buf) < 0)
    {
        mm::KFree(entries_buf);
        core::Log(core::LogLevel::Error, "fs/gpt", "GptInitDisk: primary entries write failed");
        return false;
    }
    if (write_sectors(backup_entries_lba, kEntriesArraySectors, entries_buf) < 0)
    {
        mm::KFree(entries_buf);
        core::Log(core::LogLevel::Error, "fs/gpt", "GptInitDisk: backup entries write failed");
        return false;
    }
    if (!write_header(backup_header_lba, backup))
    {
        mm::KFree(entries_buf);
        core::Log(core::LogLevel::Error, "fs/gpt", "GptInitDisk: backup header write failed");
        return false;
    }
    mm::KFree(entries_buf);
    core::Log(core::LogLevel::Info, "fs/gpt", "GptInitDisk: GPT layout written");
    return true;
}

bool GptInitDisk(u32 block_handle, u64 disk_sector_count, const u8 disk_guid[kGuidBytes], const PartitionSpec* parts,
                 u32 part_count)
{
    return GptInitDiskImpl(block_handle, /*check_gen=*/false, 0u, disk_sector_count, disk_guid, parts, part_count);
}

bool GptInitDiskForGeneration(u32 block_handle, u32 expected_generation, u64 disk_sector_count,
                              const u8 disk_guid[kGuidBytes], const PartitionSpec* parts, u32 part_count)
{
    return GptInitDiskImpl(block_handle, /*check_gen=*/true, expected_generation, disk_sector_count, disk_guid, parts,
                           part_count);
}

void GptProbeAllBlockDevices()
{
    KLOG_TRACE_SCOPE("fs/gpt", "GptProbeAllBlockDevices");
    u32 block_count = drivers::storage::BlockDeviceCount();
    if (block_count > drivers::storage::kBlockMaxDevices)
        block_count = drivers::storage::kBlockMaxDevices;
    // Per handle, the block generation last attempted (0 = never). Keyed by
    // generation, not a sticky bit, so a disk that detached and re-attached
    // on the same handle is probed again (C-U11) -- at boot, by the settle
    // task's late passes, and after the settle window by the hotplug watcher
    // (fs/system_volume.h). Serialised by the caller like GptProbe.
    static u32 s_attempted_gen[drivers::storage::kBlockMaxDevices] = {};
    auto needs_probe = [&](u32 h, u32* out_gen) -> bool
    {
        const u32 gen = drivers::storage::BlockDeviceGeneration(h);
        *out_gen = gen;
        // A dead handle (e.g. a destroyed RAID array) keeps a non-zero generation.
        if (gen == 0u || s_attempted_gen[h] == gen || !drivers::storage::BlockDeviceIsAlive(h))
            return false;
        for (u32 d = 0; d < g_disk_count; ++d)
        {
            if (g_disks[d].block_handle == h && g_disks[d].block_generation == gen)
                return false; // already recorded at this generation (GptProbe by another caller)
        }
        return true;
    };
    bool any_new = false;
    for (u32 h = 0; h < block_count && !any_new; ++h)
    {
        u32 gen = 0;
        any_new = needs_probe(h, &gen);
    }
    if (!any_new)
        return;

    arch::SerialWrite("[fs/gpt] probing ");
    arch::SerialWriteHex(block_count);
    arch::SerialWrite(" block devices\n");
    for (u32 h = 0; h < block_count; ++h)
    {
        u32 gen = 0;
        if (!needs_probe(h, &gen))
            continue;
        s_attempted_gen[h] = gen;
        arch::SerialWrite("[fs/gpt]  handle=");
        arch::SerialWriteHex(h);
        arch::SerialWrite(" name=");
        arch::SerialWrite(drivers::storage::BlockDeviceName(h));
        arch::SerialWrite("\n");
        u32 disk_idx = 0;
        if (GptProbe(h, &disk_idx))
        {
            arch::SerialWrite("[fs/gpt]   -> GPT OK, disk_idx=");
            arch::SerialWriteHex(disk_idx);
            arch::SerialWrite("\n");
        }
        else
        {
            arch::SerialWrite("[fs/gpt]   -> not a GPT disk (or parse failed)\n");
        }
    }
}

void GptSelfTest()
{
    KLOG_TRACE_SCOPE("fs/gpt", "GptSelfTest");
    GptProbeAllBlockDevices();

    // ---- Round-trip GptInitDisk → GptProbe on a fresh RAM disk.
    // The RAM-disk fixture is large enough to host a real GPT (67-
    // sector minimum + a small data area). 256 sectors at 512 b/sec
    // = 128 KiB, comfortably within kheap.
    constexpr u64 kTestSectorCount = 256;
    const u32 ram_h = drivers::storage::RamBlockDeviceCreate("ramgpt", 512, kTestSectorCount);
    if (ram_h == drivers::storage::kBlockHandleInvalid)
    {
        arch::SerialWrite("[fs/gpt]   -> ramdisk create failed; SKIP write self-test\n");
        return;
    }

    // ESP type GUID from UEFI 2.10: C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
    // Stored in the GPT entry "mixed-endian" form (LE u32, LE u16,
    // LE u16, BE u8[2], BE u8[6]).
    const u8 esp_type_guid[16] = {
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
    };
    const u8 unique_guid[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    };
    const u8 disk_guid[16] = {
        0xA1, 0xA2, 0xA3, 0xA4, 0xB1, 0xB2, 0xC1, 0xC2, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8,
    };
    u8 part_name[72] = {};
    // "ESP\0" in UTF-16LE.
    part_name[0] = 'E';
    part_name[2] = 'S';
    part_name[4] = 'P';

    PartitionSpec specs[1];
    specs[0].type_guid = esp_type_guid;
    specs[0].unique_guid = unique_guid;
    specs[0].first_lba = 64;
    specs[0].last_lba = 200;
    specs[0].attributes = 0;
    specs[0].name_utf16le = part_name;

    const bool wrote = GptInitDisk(ram_h, kTestSectorCount, disk_guid, specs, 1);
    if (!wrote)
    {
        arch::SerialWrite("[fs/gpt]   -> GptInitDisk FAILED\n");
        return;
    }
    u32 disk_idx = 0;
    const bool reread = GptProbe(ram_h, &disk_idx);
    if (!reread)
    {
        arch::SerialWrite("[fs/gpt]   -> round-trip GptProbe FAILED\n");
        return;
    }
    const Disk* d = GptDisk(disk_idx);
    if (d == nullptr || d->partition_count != 1 || d->partitions[0].first_lba != 64 || d->partitions[0].last_lba != 200)
    {
        arch::SerialWrite("[fs/gpt]   -> round-trip partition fields wrong\n");
        return;
    }
    arch::SerialWrite("[fs/gpt]   -> GptInitDisk + reparse PASS (1 partition, LBA 64..200)\n");

    // ---- Crash-dump reservation bounds math (Vector A regression guard).
    // This is the safety check that decides whether a panic-time dump is
    // allowed to write a given LBA range. The bug it pins: the removed
    // "tail of namespace" fallback handed crash dumps an LBA range that
    // overlapped the user's data + the backup GPT. Any future regression
    // that loosens these bounds halts the boot here rather than silently
    // corrupting a disk. Pure arithmetic — no I/O.
    {
        constexpr u64 kDev = 1'000'000; // device sectors
        constexpr u64 kMin = 8192;      // minimum reservation
        // last-usable-exclusive = kDev - 33 = 999'967.
        // Each case pins a distinct id so a failure says which invariant broke.
        auto check = [](bool got, bool want, u32 id)
        {
            if (got != want)
            {
                ::duetos::core::PanicWithValue("fs/gpt", "GptCrashDumpRegionSane regression", id);
            }
        };
        // 1: valid mid-disk region.
        check(GptCrashDumpRegionSane(100, kMin, kDev, kMin), true, 1);
        // 2: too small (count < min).
        check(GptCrashDumpRegionSane(100, kMin - 1, kDev, kMin), false, 2);
        // 3: starts inside the primary GPT (first < 34).
        check(GptCrashDumpRegionSane(10, kMin, kDev, kMin), false, 3);
        // 4: runs into the backup GPT (first+count > kDev-33).
        check(GptCrashDumpRegionSane(kDev - 33 - kMin + 1, kMin, kDev, kMin), false, 4);
        // 5: exactly flush against the last usable LBA — allowed.
        check(GptCrashDumpRegionSane(kDev - 33 - kMin, kMin, kDev, kMin), true, 5);
        // 6: first+count overflows u64.
        check(GptCrashDumpRegionSane(0xFFFFFFFFFFFFF000ULL, 0x2000, kDev, kMin), false, 6);
        // 7: device too small to even hold a backup GPT.
        check(GptCrashDumpRegionSane(34, kMin, 10, kMin), false, 7);
        arch::SerialWrite("[fs/gpt] crash-dump-bounds self-test OK (7 cases)\n");
    }
}

void FormatGuid(const u8 guid[kGuidBytes], char* out_buf, u32 buf_cap)
{
    if (out_buf == nullptr || buf_cap == 0)
        return;
    if (guid == nullptr || buf_cap <= kGuidStringLen)
    {
        out_buf[0] = '\0';
        return;
    }
    // Mixed-endian: bytes 0..3 reversed, 4..5 reversed, 6..7
    // reversed, 8..9 as-is, 10..15 as-is, with hyphens at the
    // 8/4/4/4/12 boundaries.
    static constexpr int kOrder[20] = {3, 2, 1, 0, -1, 5, 4, -1, 7, 6, -1, 8, 9, -1, 10, 11, 12, 13, 14, 15};
    auto hex_nibble = [](u8 n) -> char { return n < 10 ? char('0' + n) : char('A' + n - 10); };
    u32 w = 0;
    for (int k = 0; k < 20 && w + 2 < buf_cap; ++k)
    {
        const int idx = kOrder[k];
        if (idx < 0)
        {
            out_buf[w++] = '-';
        }
        else
        {
            const u8 b = guid[idx];
            out_buf[w++] = hex_nibble(b >> 4);
            out_buf[w++] = hex_nibble(b & 0xF);
        }
    }
    out_buf[w] = '\0';
}

} // namespace duetos::fs::gpt
