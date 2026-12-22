#pragma once

#include "util/types.h"

/*
 * DuetOS -- MBR partition table parser (UEFI specification 5.2.1, Legacy MBR).
 *
 * Pure: no I/O, no logging, no state, so the host tests and fuzzers can drive
 * it alone. Every byte is attacker-controlled (a USB stick). The rule is all or
 * nothing: one entry that cannot be true refuses the whole table, because a
 * wrong table gives no reason to trust its other entries. DuetOS only reads
 * MBR disks, so nothing here writes one.
 */

namespace duetos::fs::mbr
{

/// Partitions reported per disk; further logical partitions are left out.
inline constexpr u32 kMbrMaxPartitions = 16;
/// Extended boot records followed per disk. Empty ones count too, so a chain
/// that only climbs cannot keep the reader busy.
inline constexpr u32 kMbrMaxExtendedRecords = 64;

struct MbrPartition
{
    u64 first_lba;
    u64 sector_count;
    u32 number; // 1..4 primary (table slot), 5.. logical (chain order)
    u8 type;
};

struct MbrEntry
{
    u8 boot;
    u8 type;
    u32 start;
    u32 count;
};

constexpr bool MbrHasSignature(const u8* sector)
{
    return sector[510] == 0x55 && sector[511] == 0xAA;
}

constexpr bool MbrTypeIsExtended(u8 type)
{
    return type == 0x05 || type == 0x0F || type == 0x85;
}

constexpr u32 MbrLoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

constexpr MbrEntry MbrEntryAt(const u8* sector, u32 index)
{
    const u8* e = sector + 446 + index * 16;
    return MbrEntry{e[0], e[4], MbrLoadLe32(e + 8), MbrLoadLe32(e + 12)};
}

constexpr bool MbrBytesMatch(const u8* p, const char* text, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (p[i] != static_cast<u8>(text[i]))
            return false;
    }
    return true;
}

/// True when LBA 0 is the boot sector of a filesystem that covers the whole
/// device, whose boot code can look like partition entries. The jump byte says
/// nothing: GRUB's MBR starts with one too, but leaves the BPB area empty.
constexpr bool MbrSectorIsFilesystem(const u8* s)
{
    if (MbrBytesMatch(s + 3, "EXFAT   ", 8) || MbrBytesMatch(s + 3, "NTFS    ", 8))
        return true;
    const u32 bytes_per_sector = static_cast<u32>(s[11]) | (static_cast<u32>(s[12]) << 8);
    const u32 reserved = static_cast<u32>(s[14]) | (static_cast<u32>(s[15]) << 8);
    const bool sector_ok =
        bytes_per_sector == 512 || bytes_per_sector == 1024 || bytes_per_sector == 2048 || bytes_per_sector == 4096;
    const bool cluster_ok = s[13] != 0 && (s[13] & (s[13] - 1)) == 0;
    const bool media_ok = s[21] == 0xF0 || s[21] >= 0xF8;
    return sector_ok && cluster_ok && reserved != 0 && (s[16] == 1 || s[16] == 2) && media_ok;
}

constexpr bool MbrEntryIsSane(const MbrEntry& e)
{
    return (e.boot == 0x00 || e.boot == 0x80) && e.start != 0 && e.count != 0;
}

/// Parse the table in `sector0` (LBA 0, at least 512 bytes) of a disk with
/// `disk_sectors` sectors. `read_sector(lba)` returns that sector (at least 512
/// bytes) or null on a read error; it may reuse one buffer, `sector0`'s
/// included, because each sector is decoded before the next is read.
/// Fills `out[0 .. *out_count)` in table order and returns true. False: this is
/// no usable MBR table, *out_count is 0. The caller has already ruled out a
/// protective (0xEE) MBR.
template <typename ReadSector>
bool MbrParse(const u8* sector0, u64 disk_sectors, ReadSector read_sector, MbrPartition (&out)[kMbrMaxPartitions],
              u32* out_count)
{
    *out_count = 0;
    if (!MbrHasSignature(sector0) || MbrSectorIsFilesystem(sector0))
        return false;

    u32 count = 0;
    MbrEntry extended{};
    MbrEntry primary[4]{};
    for (u32 i = 0; i < 4; ++i)
    {
        const MbrEntry e = MbrEntryAt(sector0, i);
        primary[i] = e;
        if (e.type == 0)
            continue;
        const u64 end = static_cast<u64>(e.start) + e.count;
        if (!MbrEntryIsSane(e) || end > disk_sectors)
            return false;
        for (u32 j = 0; j < i; ++j)
        {
            const MbrEntry& o = primary[j];
            if (o.type != 0 && e.start < static_cast<u64>(o.start) + o.count && o.start < end)
                return false;
        }
        if (!MbrTypeIsExtended(e.type))
        {
            out[count++] = MbrPartition{e.start, e.count, i + 1, e.type};
        }
        else if (extended.type != 0)
        {
            return false; // at most one extended partition
        }
        else
        {
            extended = e;
        }
    }

    if (extended.type != 0)
    {
        const u64 base = extended.start;
        const u64 limit = base + extended.count;
        u64 record = base;
        u32 number = 5;
        for (u32 hop = 0;; ++hop)
        {
            if (hop == kMbrMaxExtendedRecords)
                return false;
            const u8* s = read_sector(record);
            if (s == nullptr)
                return false;
            // Some tools leave the first record of an empty extended partition
            // unwritten; the chain ends there.
            if (!MbrHasSignature(s))
                break;
            const MbrEntry logical = MbrEntryAt(s, 0);
            const MbrEntry link = MbrEntryAt(s, 1);
            // The link counts from the start of the extended partition and must
            // climb, so the chain ends. The logical partition counts from its
            // own record and must end before the next one.
            u64 next = limit;
            if (link.type != 0)
            {
                next = base + link.start;
                if (!MbrTypeIsExtended(link.type) || !MbrEntryIsSane(link) || next <= record || next >= limit)
                    return false;
            }
            if (logical.type != 0)
            {
                const u64 first = record + logical.start;
                if (MbrTypeIsExtended(logical.type) || !MbrEntryIsSane(logical) || first + logical.count > next)
                    return false;
                if (count == kMbrMaxPartitions)
                    break;
                out[count++] = MbrPartition{first, logical.count, number++, logical.type};
            }
            if (link.type == 0)
                break;
            record = next;
        }
    }
    *out_count = count;
    return count != 0;
}

} // namespace duetos::fs::mbr
