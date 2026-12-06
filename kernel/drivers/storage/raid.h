#pragma once

#include "util/types.h"

/*
 * DuetOS — Software RAID-0 / RAID-1 / Linear Block Device Mapper.
 *
 * Architecture:
 *   - Pure freestanding geometry, superblock metadata (`DuetRaidSuperblock`),
 *     and I/O segment mapping helpers live inline in this header with zero
 *     kernel-runtime dependencies so host unit tests exercise the exact same
 *     mapping + CRC32 + failover math under ASan/UBSan and MSVC /W4 /WX.
 *   - The runtime block mapper (`raid.cpp`) exposes up to 4 virtual block
 *     devices (`md0`..`md3`) over arbitrary `block.h` child handles (NVMe
 *     namespaces, AHCI disks, RAM test disks, etc.), supporting:
 *       * Linear concatenation (`RaidLevel::Linear`)
 *       * Striped RAID-0 with arbitrary chunk size (`RaidLevel::Raid0`)
 *       * Mirrored RAID-1 with broadcast writes/flushes/discards across
 *         Online/Rebuilding legs, read failover across healthy Online legs
 *         marking failing members Faulted, and online rebuild
 *         (`RaidRebuildMember`).
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kRaidMaxArrays = 4u;
inline constexpr u32 kRaidMaxMembers = 8u;
inline constexpr u32 kRaidMaxIoSegments = 64u;
inline constexpr u32 kRaidSuperblockBytes = 512u;
inline constexpr u32 kRaidSuperblockVersion = 1u;
inline constexpr u32 kRaidSuperblockCrcOffset = 72u;
inline constexpr u32 kRaidInvalidArray = 0xFFFFFFFFu;
inline constexpr u32 kRaidInvalidBlockHandle = 0xFFFFFFFFu;
inline constexpr u8 kRaidSuperblockMagic[8] = {'D', 'U', 'E', 'T', 'R', 'A', 'I', 'D'};

enum class RaidLevel : u8
{
    Linear = 0,
    Raid0 = 1,
    Raid1 = 2,
};

enum class RaidMemberHealth : u8
{
    Online = 0,
    Degraded = 1,
    Faulted = 2,
    Rebuilding = 3,
};

enum class RaidIoOp : u8
{
    Read = 0,
    Write = 1,
    Flush = 2,
    Discard = 3,
};

struct DuetRaidSuperblock
{
    u8 magic[8];
    u32 version;
    RaidLevel level;
    u32 chunk_sectors;
    u32 member_count;
    u32 member_index;
    u32 sector_size;
    u64 array_sectors;
    u64 member_sectors;
    u64 generation;
    u8 array_uuid[16];
    u32 crc32;
};

struct RaidIoSegment
{
    u32 member_idx;
    u64 member_lba;
    u32 sector_count;
    u32 buf_sector_off;
};

namespace detail
{

inline constexpr u32 RaidReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

inline constexpr u64 RaidReadLe64(const u8* p)
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8u) | (static_cast<u64>(p[2]) << 16u) |
           (static_cast<u64>(p[3]) << 24u) | (static_cast<u64>(p[4]) << 32u) | (static_cast<u64>(p[5]) << 40u) |
           (static_cast<u64>(p[6]) << 48u) | (static_cast<u64>(p[7]) << 56u);
}

inline constexpr void RaidWriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

inline constexpr void RaidWriteLe64(u8* p, u64 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32u) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40u) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48u) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56u) & 0xFFu);
}

} // namespace detail

/// Reflected IEEE 802.3 CRC-32 (polynomial 0xEDB88320, init ~0, final XOR ~0).
/// Matches zlib / GPT / `util::Crc32`. Returns 0 for zero-length or null input.
inline constexpr u32 RaidCrc32Ieee(const u8* data, u64 len)
{
    if (data == nullptr || len == 0u)
    {
        return 0u;
    }
    u32 crc = 0xFFFFFFFFu;
    for (u64 i = 0u; i < len; ++i)
    {
        crc ^= static_cast<u32>(data[i]);
        for (u32 bit = 0u; bit < 8u; ++bit)
        {
            const u32 mask = 0u - (crc & 1u);
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

inline constexpr bool RaidValidSectorSize(u32 sector_size)
{
    return sector_size == 512u || sector_size == 1024u || sector_size == 2048u || sector_size == 4096u;
}

inline constexpr bool RaidValidLevelRaw(u8 raw)
{
    return raw <= static_cast<u8>(RaidLevel::Raid1);
}

inline constexpr bool RaidSuperblockValidate(const DuetRaidSuperblock& sb)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        if (sb.magic[i] != kRaidSuperblockMagic[i])
        {
            return false;
        }
    }
    if (sb.version != kRaidSuperblockVersion)
    {
        return false;
    }
    if (!RaidValidLevelRaw(static_cast<u8>(sb.level)))
    {
        return false;
    }
    if (sb.member_count == 0u || sb.member_count > kRaidMaxMembers)
    {
        return false;
    }
    if ((sb.level == RaidLevel::Raid0 || sb.level == RaidLevel::Raid1) && sb.member_count < 2u)
    {
        return false;
    }
    if (sb.member_index >= sb.member_count)
    {
        return false;
    }
    if (!RaidValidSectorSize(sb.sector_size))
    {
        return false;
    }
    if (sb.level == RaidLevel::Raid0 && sb.chunk_sectors == 0u)
    {
        return false;
    }
    if (sb.array_sectors == 0u || sb.member_sectors == 0u)
    {
        return false;
    }
    return true;
}

/// Populate a `DuetRaidSuperblock` with canonical magic + version.
inline void RaidSuperblockInit(DuetRaidSuperblock* sb, RaidLevel level, u32 chunk_sectors, u32 member_count,
                               u32 member_index, u32 sector_size, u64 array_sectors, u64 member_sectors, u64 generation,
                               const u8 array_uuid[16])
{
    if (sb == nullptr)
    {
        return;
    }
    *sb = DuetRaidSuperblock{};
    for (u32 i = 0u; i < 8u; ++i)
    {
        sb->magic[i] = kRaidSuperblockMagic[i];
    }
    sb->version = kRaidSuperblockVersion;
    sb->level = level;
    sb->chunk_sectors = chunk_sectors;
    sb->member_count = member_count;
    sb->member_index = member_index;
    sb->sector_size = sector_size;
    sb->array_sectors = array_sectors;
    sb->member_sectors = member_sectors;
    sb->generation = generation;
    if (array_uuid != nullptr)
    {
        for (u32 i = 0u; i < 16u; ++i)
        {
            sb->array_uuid[i] = array_uuid[i];
        }
    }
}

/// Encode a `DuetRaidSuperblock` into a 512-byte little-endian on-disk buffer
/// with an IEEE 802.3 CRC-32 covering all 512 bytes (with the CRC field zeroed).
inline bool RaidSuperblockEncode(const DuetRaidSuperblock& in, u8 out_buf[kRaidSuperblockBytes], u32* out_crc = nullptr)
{
    if (out_buf == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < kRaidSuperblockBytes; ++i)
    {
        out_buf[i] = 0u;
    }
    if (!RaidSuperblockValidate(in))
    {
        return false;
    }

    for (u32 i = 0u; i < 8u; ++i)
    {
        out_buf[i] = in.magic[i];
    }
    detail::RaidWriteLe32(out_buf + 8u, in.version);
    out_buf[12u] = static_cast<u8>(in.level);
    detail::RaidWriteLe32(out_buf + 16u, in.chunk_sectors);
    detail::RaidWriteLe32(out_buf + 20u, in.member_count);
    detail::RaidWriteLe32(out_buf + 24u, in.member_index);
    detail::RaidWriteLe32(out_buf + 28u, in.sector_size);
    detail::RaidWriteLe64(out_buf + 32u, in.array_sectors);
    detail::RaidWriteLe64(out_buf + 40u, in.member_sectors);
    detail::RaidWriteLe64(out_buf + 48u, in.generation);
    for (u32 i = 0u; i < 16u; ++i)
    {
        out_buf[56u + i] = in.array_uuid[i];
    }

    // Bytes [72..75] are zero during CRC computation.
    const u32 crc = RaidCrc32Ieee(out_buf, kRaidSuperblockBytes);
    detail::RaidWriteLe32(out_buf + kRaidSuperblockCrcOffset, crc);
    if (out_crc != nullptr)
    {
        *out_crc = crc;
    }
    return true;
}

/// Decode and CRC-verify a 512-byte on-disk `DuetRaidSuperblock`.
/// Rejects corrupt magic, unsupported version/level, CRC mismatch, or
/// out-of-range geometry.
inline bool RaidSuperblockDecode(const u8 buf[kRaidSuperblockBytes], DuetRaidSuperblock* out)
{
    if (out != nullptr)
    {
        *out = DuetRaidSuperblock{};
    }
    if (buf == nullptr || out == nullptr)
    {
        return false;
    }

    for (u32 i = 0u; i < 8u; ++i)
    {
        if (buf[i] != kRaidSuperblockMagic[i])
        {
            return false;
        }
    }

    const u32 stored_crc = detail::RaidReadLe32(buf + kRaidSuperblockCrcOffset);
    u8 verify_copy[kRaidSuperblockBytes];
    for (u32 i = 0u; i < kRaidSuperblockBytes; ++i)
    {
        verify_copy[i] = buf[i];
    }
    verify_copy[kRaidSuperblockCrcOffset + 0u] = 0u;
    verify_copy[kRaidSuperblockCrcOffset + 1u] = 0u;
    verify_copy[kRaidSuperblockCrcOffset + 2u] = 0u;
    verify_copy[kRaidSuperblockCrcOffset + 3u] = 0u;

    const u32 computed_crc = RaidCrc32Ieee(verify_copy, kRaidSuperblockBytes);
    if (computed_crc != stored_crc)
    {
        return false;
    }

    const u8 raw_level = buf[12u];
    if (!RaidValidLevelRaw(raw_level))
    {
        return false;
    }

    DuetRaidSuperblock sb{};
    for (u32 i = 0u; i < 8u; ++i)
    {
        sb.magic[i] = buf[i];
    }
    sb.version = detail::RaidReadLe32(buf + 8u);
    sb.level = static_cast<RaidLevel>(raw_level);
    sb.chunk_sectors = detail::RaidReadLe32(buf + 16u);
    sb.member_count = detail::RaidReadLe32(buf + 20u);
    sb.member_index = detail::RaidReadLe32(buf + 24u);
    sb.sector_size = detail::RaidReadLe32(buf + 28u);
    sb.array_sectors = detail::RaidReadLe64(buf + 32u);
    sb.member_sectors = detail::RaidReadLe64(buf + 40u);
    sb.generation = detail::RaidReadLe64(buf + 48u);
    for (u32 i = 0u; i < 16u; ++i)
    {
        sb.array_uuid[i] = buf[56u + i];
    }
    sb.crc32 = stored_crc;

    if (!RaidSuperblockValidate(sb))
    {
        return false;
    }
    *out = sb;
    return true;
}

inline bool RaidSuperblockVerify(const u8 buf[kRaidSuperblockBytes])
{
    DuetRaidSuperblock tmp{};
    return RaidSuperblockDecode(buf, &tmp);
}

/// Compute total addressable array sectors for `level` over `member_sectors[0..member_count-1]`.
/// Overflow-safe: rejects zero-size members, invalid counts, or 64-bit wraparound.
inline bool RaidComputeArraySectors(RaidLevel level, const u64* member_sectors, u32 member_count, u32 chunk_sectors,
                                    u64* out_array_sectors)
{
    if (out_array_sectors != nullptr)
    {
        *out_array_sectors = 0u;
    }
    if (member_sectors == nullptr || out_array_sectors == nullptr || member_count == 0u ||
        member_count > kRaidMaxMembers)
    {
        return false;
    }
    u64 min_member = ~0ULL;
    for (u32 i = 0u; i < member_count; ++i)
    {
        if (member_sectors[i] == 0u)
        {
            return false;
        }
        if (member_sectors[i] < min_member)
        {
            min_member = member_sectors[i];
        }
    }

    switch (level)
    {
    case RaidLevel::Linear:
    {
        u64 total = 0u;
        for (u32 i = 0u; i < member_count; ++i)
        {
            if (member_sectors[i] > (~0ULL - total))
            {
                return false;
            }
            total += member_sectors[i];
        }
        *out_array_sectors = total;
        return true;
    }
    case RaidLevel::Raid0:
    {
        if (member_count < 2u || chunk_sectors == 0u)
        {
            return false;
        }
        const u64 stripes_per_member = min_member / static_cast<u64>(chunk_sectors);
        if (stripes_per_member == 0u)
        {
            return false;
        }
        const u64 usable_per_member = stripes_per_member * static_cast<u64>(chunk_sectors);
        if (usable_per_member > (~0ULL / static_cast<u64>(member_count)))
        {
            return false;
        }
        *out_array_sectors = usable_per_member * static_cast<u64>(member_count);
        return true;
    }
    case RaidLevel::Raid1:
    {
        if (member_count < 2u)
        {
            return false;
        }
        *out_array_sectors = min_member;
        return true;
    }
    }
    return false;
}

/// Pure Linear concatenation mapper: splits `[lba, lba + count)` across member
/// boundaries cleanly with overflow checks.
inline bool RaidMapLinear(const u64* member_sectors, u32 member_count, u64 lba, u32 count, RaidIoSegment* out_segs,
                          u32 max_segs, u32* out_seg_count)
{
    if (out_seg_count != nullptr)
    {
        *out_seg_count = 0u;
    }
    if (member_sectors == nullptr || out_segs == nullptr || out_seg_count == nullptr || count == 0u || max_segs == 0u)
    {
        return false;
    }
    u64 total_sectors = 0u;
    if (!RaidComputeArraySectors(RaidLevel::Linear, member_sectors, member_count, 0u, &total_sectors))
    {
        return false;
    }
    if (lba >= total_sectors || static_cast<u64>(count) > (total_sectors - lba))
    {
        return false;
    }

    u64 cur_lba = lba;
    u32 remaining = count;
    u32 buf_off = 0u;
    u64 member_base = 0u;
    u32 seg_count = 0u;

    for (u32 m = 0u; m < member_count && remaining > 0u; ++m)
    {
        const u64 mlen = member_sectors[m];
        if (cur_lba - member_base >= mlen)
        {
            member_base += mlen;
            continue;
        }
        const u64 local_lba = cur_lba - member_base;
        const u64 avail = mlen - local_lba;
        const u32 take = (static_cast<u64>(remaining) < avail) ? remaining : static_cast<u32>(avail);
        if (seg_count >= max_segs)
        {
            return false;
        }
        out_segs[seg_count] = RaidIoSegment{m, local_lba, take, buf_off};
        ++seg_count;
        cur_lba += take;
        buf_off += take;
        remaining -= take;
        member_base += mlen;
    }

    if (remaining != 0u)
    {
        return false;
    }
    *out_seg_count = seg_count;
    return true;
}

/// Pure RAID-0 stripe mapper: splits `[lba, lba + count)` across chunk and
/// member boundaries with overflow checks.
inline bool RaidMapRaid0(const u64* member_sectors, u32 member_count, u32 chunk_sectors, u64 lba, u32 count,
                         RaidIoSegment* out_segs, u32 max_segs, u32* out_seg_count)
{
    if (out_seg_count != nullptr)
    {
        *out_seg_count = 0u;
    }
    if (member_sectors == nullptr || out_segs == nullptr || out_seg_count == nullptr || count == 0u || max_segs == 0u)
    {
        return false;
    }
    u64 total_sectors = 0u;
    if (!RaidComputeArraySectors(RaidLevel::Raid0, member_sectors, member_count, chunk_sectors, &total_sectors))
    {
        return false;
    }
    if (lba >= total_sectors || static_cast<u64>(count) > (total_sectors - lba))
    {
        return false;
    }

    u64 cur_lba = lba;
    u32 remaining = count;
    u32 buf_off = 0u;
    u32 seg_count = 0u;
    const u64 chunk64 = static_cast<u64>(chunk_sectors);
    const u64 members64 = static_cast<u64>(member_count);

    while (remaining > 0u)
    {
        const u64 chunk_idx = cur_lba / chunk64;
        const u32 off_in_chunk = static_cast<u32>(cur_lba % chunk64);
        const u64 stripe_row = chunk_idx / members64;
        const u32 member_idx = static_cast<u32>(chunk_idx % members64);
        const u64 member_lba = stripe_row * chunk64 + static_cast<u64>(off_in_chunk);
        const u32 chunk_rem = chunk_sectors - off_in_chunk;
        const u32 take = (remaining < chunk_rem) ? remaining : chunk_rem;
        if (seg_count >= max_segs)
        {
            return false;
        }
        out_segs[seg_count] = RaidIoSegment{member_idx, member_lba, take, buf_off};
        ++seg_count;
        cur_lba += take;
        buf_off += take;
        remaining -= take;
    }

    *out_seg_count = seg_count;
    return true;
}

/// Pure RAID-1 mirror mapper:
///   - `Read`: returns all healthy `Online` legs in failover priority order
///     starting at `preferred_read_member % member_count`. Caller tries each
///     leg in sequence, marking any failing leg `Faulted` until one succeeds.
///   - `Write` / `Flush` / `Discard`: broadcasts to every leg whose health is
///     `Online` or `Rebuilding`, skipping `Faulted` (and `Degraded`) legs.
/// Returns false if out of bounds, invalid parameters, or zero eligible legs.
inline bool RaidMapRaid1(const RaidMemberHealth* health, u32 member_count, u64 array_sectors, RaidIoOp op, u64 lba,
                         u32 count, u32 preferred_read_member, RaidIoSegment* out_segs, u32 max_segs,
                         u32* out_seg_count)
{
    if (out_seg_count != nullptr)
    {
        *out_seg_count = 0u;
    }
    if (health == nullptr || out_segs == nullptr || out_seg_count == nullptr || member_count < 2u ||
        member_count > kRaidMaxMembers || array_sectors == 0u || max_segs == 0u)
    {
        return false;
    }

    if (op != RaidIoOp::Flush)
    {
        if (count == 0u)
        {
            return false;
        }
        if (lba >= array_sectors || static_cast<u64>(count) > (array_sectors - lba))
        {
            return false;
        }
    }

    u32 seg_count = 0u;
    if (op == RaidIoOp::Read)
    {
        const u32 start = preferred_read_member % member_count;
        for (u32 i = 0u; i < member_count; ++i)
        {
            const u32 m = (start + i) % member_count;
            if (health[m] == RaidMemberHealth::Online)
            {
                if (seg_count >= max_segs)
                {
                    return false;
                }
                out_segs[seg_count] = RaidIoSegment{m, lba, count, 0u};
                ++seg_count;
            }
        }
    }
    else
    {
        const u64 seg_lba = (op == RaidIoOp::Flush) ? 0u : lba;
        const u32 seg_cnt = (op == RaidIoOp::Flush) ? 0u : count;
        for (u32 m = 0u; m < member_count; ++m)
        {
            if (health[m] == RaidMemberHealth::Online || health[m] == RaidMemberHealth::Rebuilding)
            {
                if (seg_count >= max_segs)
                {
                    return false;
                }
                out_segs[seg_count] = RaidIoSegment{m, seg_lba, seg_cnt, 0u};
                ++seg_count;
            }
        }
    }

    if (seg_count == 0u)
    {
        return false;
    }
    *out_seg_count = seg_count;
    return true;
}

/// Select the first healthy `Online` RAID-1 source member distinct from
/// `target_member` to drive an online rebuild.
inline bool RaidSelectHealthySource(const RaidMemberHealth* health, u32 member_count, u32 target_member,
                                    u32* out_source_idx)
{
    if (out_source_idx != nullptr)
    {
        *out_source_idx = 0u;
    }
    if (health == nullptr || out_source_idx == nullptr || member_count < 2u || member_count > kRaidMaxMembers ||
        target_member >= member_count)
    {
        return false;
    }
    for (u32 m = 0u; m < member_count; ++m)
    {
        if (m != target_member && health[m] == RaidMemberHealth::Online)
        {
            *out_source_idx = m;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Kernel Runtime Block Device Mapper (`raid.cpp`)
// ---------------------------------------------------------------------------

struct RaidArrayConfig
{
    RaidLevel level;
    u32 chunk_sectors;
    u32 member_count;
    u32 member_handles[kRaidMaxMembers];
    u8 array_uuid[16];
};

struct RaidArrayInfoDesc
{
    u32 array_id;
    bool active;
    const char* name;
    u32 block_handle;
    RaidLevel level;
    u32 sector_size;
    u32 chunk_sectors;
    u64 array_sectors;
    u64 generation;
    u32 member_count;
    u32 member_handles[kRaidMaxMembers];
    u64 member_data_sectors[kRaidMaxMembers];
    u64 member_superblock_lba[kRaidMaxMembers];
    RaidMemberHealth member_health[kRaidMaxMembers];
    u8 array_uuid[16];
    u64 failover_count;
    u64 rebuild_count;
};

/// Create a software RAID array (`md0`..`md3`) over `cfg.member_handles`,
/// write initial `DuetRaidSuperblock`s to each member's trailing metadata
/// sector, and register the composite block device with `block.h`.
/// Returns array_id in [0..kRaidMaxArrays-1] on success, or kRaidInvalidArray.
u32 RaidCreateArray(const RaidArrayConfig& cfg);

/// Deactivate an existing RAID array, invalidating any further I/O through its
/// block handle and freeing the `mdX` slot for reuse.
bool RaidDestroyArray(u32 array_id);

/// Snapshot metadata and member health of an active RAID array.
bool RaidArrayInfo(u32 array_id, RaidArrayInfoDesc* out);

/// Return the registered `block.h` handle for an active RAID array, or
/// `kRaidInvalidBlockHandle`.
u32 RaidArrayBlockHandle(u32 array_id);

/// Administratively update a member's health state (e.g. fault injection or
/// operator offline).
bool RaidSetMemberHealth(u32 array_id, u32 member_idx, RaidMemberHealth health);

/// Perform a bounds-checked online rebuild of RAID-1 member `member_idx` from
/// a healthy `Online` mirror peer, then transition `member_idx` back to
/// `Online`, bump metadata `generation`, and persist updated superblocks.
bool RaidRebuildMember(u32 array_id, u32 member_idx);

/// Boot self-test: provisions 2 RAM-backed block children, verifies RAID-0
/// cross-stripe read/write, RAID-1 dual-write + faulted-leg failover + online
/// rebuild + superblock CRC/generation verification, and destroys the test
/// arrays cleanly.
void RaidSelfTest();

} // namespace duetos::drivers::storage
