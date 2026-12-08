/*
 * DuetOS — Software RAID-0 / RAID-1 / Linear Block Device Mapper.
 *
 * Exposes up to kRaidMaxArrays (4) virtual block devices (`md0`..`md3`)
 * registered with `drivers/storage/block.h`. Pure geometry, mapping, and
 * `DuetRaidSuperblock` CRC-32 helpers live in `raid.h`.
 */

#include "drivers/storage/raid.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"

namespace duetos::drivers::storage
{

static_assert(kRaidInvalidBlockHandle == kBlockHandleInvalid, "kRaidInvalidBlockHandle must match kBlockHandleInvalid");

namespace
{

constexpr const char* kRaidNames[kRaidMaxArrays] = {
    "md0",
    "md1",
    "md2",
    "md3",
};

constexpr u32 kRaidMaxBlockCookies = 32u;
constexpr u32 kRaidRebuildBatchSectors = 8u;

struct RaidBlockCookie
{
    u32 array_id;
    u32 epoch;
};

struct RaidArray
{
    bool active;
    u32 array_id;
    u32 epoch;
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
    u32 next_read_rr;
    u64 failover_count;
    u64 rebuild_count;
    sched::Mutex lock;
};

constinit RaidArray g_arrays[kRaidMaxArrays] = {};
constinit RaidBlockCookie g_cookies[kRaidMaxBlockCookies] = {};
constinit u32 g_cookie_count = 0u;
constinit u32 g_uuid_seq = 1u;
constinit sched::Mutex g_table_lock = {};

struct RaidLockScope
{
    sched::Mutex* m;
    explicit RaidLockScope(sched::Mutex& mu) : m(&mu) { sched::MutexLock(m); }
    ~RaidLockScope() { sched::MutexUnlock(m); }
    RaidLockScope(const RaidLockScope&) = delete;
    RaidLockScope& operator=(const RaidLockScope&) = delete;
};

bool IsZeroUuid(const u8 uuid[16])
{
    for (u32 i = 0u; i < 16u; ++i)
    {
        if (uuid[i] != 0u)
        {
            return false;
        }
    }
    return true;
}

void SynthesiseUuid(u8 out[16], u32 array_id, u32 seq)
{
    static constexpr u8 kPrefix[8] = {'D', 'U', 'E', 'T', 'R', 'A', 'I', 'D'};
    for (u32 i = 0u; i < 8u; ++i)
    {
        out[i] = kPrefix[i];
    }
    detail::RaidWriteLe32(out + 8u, array_id);
    detail::RaidWriteLe32(out + 12u, seq);
    // Mark RFC 4122 version 4 / variant bits cleanly.
    out[6u] = static_cast<u8>((out[6u] & 0x0Fu) | 0x40u);
    out[8u] = static_cast<u8>((out[8u] & 0x3Fu) | 0x80u);
}

bool WriteMemberSuperblock(const RaidArray& arr, u32 member_idx)
{
    if (member_idx >= arr.member_count || arr.sector_size < kRaidSuperblockBytes)
    {
        return false;
    }
    const u32 h = arr.member_handles[member_idx];
    if (!BlockDeviceIsWritable(h))
    {
        return false;
    }
    auto* sector_buf = static_cast<u8*>(mm::KMalloc(arr.sector_size));
    if (sector_buf == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < arr.sector_size; ++i)
    {
        sector_buf[i] = 0u;
    }

    DuetRaidSuperblock sb{};
    RaidSuperblockInit(&sb, arr.level, arr.chunk_sectors, arr.member_count, member_idx, arr.sector_size,
                       arr.array_sectors, arr.member_data_sectors[member_idx], arr.generation, arr.array_uuid);
    const bool encoded = RaidSuperblockEncode(sb, sector_buf);
    bool ok = false;
    if (encoded)
    {
        ok = (BlockDeviceWrite(h, arr.member_superblock_lba[member_idx], 1u, sector_buf) == 0);
    }
    mm::KFree(sector_buf);
    return ok;
}

u32 Raid0MaxSliceSectors(u32 chunk_sectors)
{
    // Any slice spanning at most (kRaidMaxIoSegments - 2) whole chunks can
    // produce at most (kRaidMaxIoSegments - 1) segments even when unaligned.
    const u64 max_step = static_cast<u64>(chunk_sectors) * static_cast<u64>(kRaidMaxIoSegments - 2u);
    if (max_step == 0u)
    {
        return 1u;
    }
    if (max_step > 0xFFFFFFFFULL)
    {
        return 0xFFFFFFFFu;
    }
    return static_cast<u32>(max_step);
}

i32 RaidExecuteStripedOrLinear(RaidArray& arr, RaidIoOp op, u64 lba, u32 count, void* buf)
{
    auto* bytes = static_cast<u8*>(buf);
    const u64 ss = static_cast<u64>(arr.sector_size);

    if (arr.level == RaidLevel::Linear)
    {
        RaidIoSegment segs[kRaidMaxMembers] = {};
        u32 seg_count = 0u;
        if (!RaidMapLinear(arr.member_data_sectors, arr.member_count, lba, count, segs, kRaidMaxMembers, &seg_count))
        {
            return -1;
        }
        for (u32 i = 0u; i < seg_count; ++i)
        {
            const RaidIoSegment& s = segs[i];
            const u32 h = arr.member_handles[s.member_idx];
            const u64 byte_off = static_cast<u64>(s.buf_sector_off) * ss;
            i32 rc = -1;
            if (op == RaidIoOp::Read)
            {
                rc = BlockDeviceRead(h, s.member_lba, s.sector_count, bytes + byte_off);
            }
            else if (op == RaidIoOp::Write)
            {
                rc = BlockDeviceWrite(h, s.member_lba, s.sector_count, bytes + byte_off);
            }
            else if (op == RaidIoOp::Discard)
            {
                rc = BlockDeviceDiscard(h, s.member_lba, s.sector_count);
            }
            if (rc != 0)
            {
                return -1;
            }
        }
        return 0;
    }

    // RaidLevel::Raid0 — slice arbitrarily large I/Os so each RaidMapRaid0
    // invocation fits strictly inside kRaidMaxIoSegments.
    const u32 max_slice = Raid0MaxSliceSectors(arr.chunk_sectors);
    u64 cur_lba = lba;
    u32 remaining = count;
    u64 cur_byte_off = 0u;

    while (remaining > 0u)
    {
        const u32 slice = (remaining < max_slice) ? remaining : max_slice;
        RaidIoSegment segs[kRaidMaxIoSegments] = {};
        u32 seg_count = 0u;
        if (!RaidMapRaid0(arr.member_data_sectors, arr.member_count, arr.chunk_sectors, cur_lba, slice, segs,
                          kRaidMaxIoSegments, &seg_count))
        {
            return -1;
        }
        for (u32 i = 0u; i < seg_count; ++i)
        {
            const RaidIoSegment& s = segs[i];
            const u32 h = arr.member_handles[s.member_idx];
            const u64 byte_off = cur_byte_off + static_cast<u64>(s.buf_sector_off) * ss;
            i32 rc = -1;
            if (op == RaidIoOp::Read)
            {
                rc = BlockDeviceRead(h, s.member_lba, s.sector_count, bytes + byte_off);
            }
            else if (op == RaidIoOp::Write)
            {
                rc = BlockDeviceWrite(h, s.member_lba, s.sector_count, bytes + byte_off);
            }
            else if (op == RaidIoOp::Discard)
            {
                rc = BlockDeviceDiscard(h, s.member_lba, s.sector_count);
            }
            if (rc != 0)
            {
                return -1;
            }
        }
        cur_lba += slice;
        cur_byte_off += static_cast<u64>(slice) * ss;
        remaining -= slice;
    }
    return 0;
}

i32 RaidExecuteRaid5Read(RaidArray& arr, u64 lba, u32 count, void* buf)
{
    auto* dst = static_cast<u8*>(buf);
    const u32 ss = arr.sector_size;
    auto* stripe_buf = static_cast<u8*>(mm::KMalloc(static_cast<u64>(arr.member_count) * static_cast<u64>(ss)));
    if (stripe_buf == nullptr)
    {
        return -1;
    }

    i32 rc = 0;
    for (u32 s = 0u; s < count; ++s)
    {
        Raid5StripeLocation loc{};
        if (!Raid5LocateSector(arr.member_count, arr.chunk_sectors, lba + s, &loc))
        {
            rc = -1;
            break;
        }
        u8* out_sec = dst + static_cast<u64>(s) * static_cast<u64>(ss);
        if (arr.member_health[loc.data_member] == RaidMemberHealth::Online &&
            BlockDeviceRead(arr.member_handles[loc.data_member], loc.member_lba, 1u, out_sec) == 0)
        {
            continue;
        }
        if (arr.member_health[loc.data_member] == RaidMemberHealth::Online)
        {
            arr.member_health[loc.data_member] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
            KLOG_WARN_V("drivers/raid", "RAID-5 degraded read failover; marked member faulted", loc.data_member);
        }

        const u8* ptrs[kRaidMaxMembers] = {};
        bool peers_ok = true;
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (m == loc.data_member)
            {
                continue;
            }
            if (arr.member_health[m] != RaidMemberHealth::Online)
            {
                peers_ok = false;
                break;
            }
            u8* slot = stripe_buf + static_cast<u64>(m) * static_cast<u64>(ss);
            if (BlockDeviceRead(arr.member_handles[m], loc.member_lba, 1u, slot) != 0)
            {
                arr.member_health[m] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
                peers_ok = false;
                break;
            }
            ptrs[m] = slot;
        }
        if (!peers_ok ||
            !Raid5ReconstructDegradedBlock(ptrs, arr.member_health, arr.member_count, loc.data_member, ss, out_sec))
        {
            rc = -1;
            break;
        }
    }

    mm::KFree(stripe_buf);
    return rc;
}

i32 RaidExecuteRaid5Write(RaidArray& arr, u64 lba, u32 count, const void* buf)
{
    const auto* src = static_cast<const u8*>(buf);
    const u32 ss = arr.sector_size;
    auto* stripe_buf = static_cast<u8*>(mm::KMalloc(static_cast<u64>(arr.member_count + 1u) * static_cast<u64>(ss)));
    if (stripe_buf == nullptr)
    {
        return -1;
    }
    u8* parity_buf = stripe_buf + static_cast<u64>(arr.member_count) * static_cast<u64>(ss);

    i32 rc = 0;
    for (u32 s = 0u; s < count; ++s)
    {
        Raid5StripeLocation loc{};
        if (!Raid5LocateSector(arr.member_count, arr.chunk_sectors, lba + s, &loc))
        {
            rc = -1;
            break;
        }
        const u8* new_data = src + static_cast<u64>(s) * static_cast<u64>(ss);

        // Read all other data members in the stripe (requires healthy peer data).
        const u8* data_ptrs[kRaidMaxMembers] = {};
        u32 data_idx = 0u;
        bool peers_ok = true;
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (m == loc.parity_member)
            {
                continue;
            }
            if (m == loc.data_member)
            {
                data_ptrs[data_idx++] = new_data;
                continue;
            }
            if (arr.member_health[m] != RaidMemberHealth::Online)
            {
                peers_ok = false;
                break;
            }
            u8* slot = stripe_buf + static_cast<u64>(m) * static_cast<u64>(ss);
            if (BlockDeviceRead(arr.member_handles[m], loc.member_lba, 1u, slot) != 0)
            {
                arr.member_health[m] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
                peers_ok = false;
                break;
            }
            data_ptrs[data_idx++] = slot;
        }
        if (!peers_ok || !Raid5ComputeParity(data_ptrs, data_idx, ss, parity_buf))
        {
            rc = -1;
            break;
        }

        u32 wrote_ok = 0u;
        if (arr.member_health[loc.data_member] == RaidMemberHealth::Online)
        {
            if (BlockDeviceWrite(arr.member_handles[loc.data_member], loc.member_lba, 1u, new_data) == 0)
            {
                ++wrote_ok;
            }
            else
            {
                arr.member_health[loc.data_member] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
            }
        }
        if (arr.member_health[loc.parity_member] == RaidMemberHealth::Online)
        {
            if (BlockDeviceWrite(arr.member_handles[loc.parity_member], loc.member_lba, 1u, parity_buf) == 0)
            {
                ++wrote_ok;
            }
            else
            {
                arr.member_health[loc.parity_member] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
            }
        }
        if (wrote_ok == 0u)
        {
            rc = -1;
            break;
        }
    }

    mm::KFree(stripe_buf);
    return rc;
}

i32 RaidBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    if (cookie == nullptr || buf == nullptr || count == 0u)
    {
        return -1;
    }
    const auto* c = static_cast<const RaidBlockCookie*>(cookie);
    if (c->array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c->array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c->epoch)
    {
        return -1;
    }
    if (lba >= arr.array_sectors || static_cast<u64>(count) > (arr.array_sectors - lba))
    {
        return -1;
    }

    if (arr.level == RaidLevel::Raid5)
    {
        return RaidExecuteRaid5Read(arr, lba, count, buf);
    }
    if (arr.level != RaidLevel::Raid1)
    {
        return RaidExecuteStripedOrLinear(arr, RaidIoOp::Read, lba, count, buf);
    }

    RaidIoSegment segs[kRaidMaxMembers] = {};
    u32 seg_count = 0u;
    if (!RaidMapRaid1(arr.member_health, arr.member_count, arr.array_sectors, RaidIoOp::Read, lba, count,
                      arr.next_read_rr, segs, kRaidMaxMembers, &seg_count))
    {
        return -1;
    }

    for (u32 i = 0u; i < seg_count; ++i)
    {
        const u32 m = segs[i].member_idx;
        if (BlockDeviceRead(arr.member_handles[m], lba, count, buf) == 0)
        {
            arr.next_read_rr = (m + 1u) % arr.member_count;
            return 0;
        }
        arr.member_health[m] = RaidMemberHealth::Faulted;
        ++arr.failover_count;
        KLOG_WARN_V("drivers/raid", "RAID-1 read failover; marked member faulted", m);
    }
    return -1;
}

i32 RaidBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    if (cookie == nullptr || buf == nullptr || count == 0u)
    {
        return -1;
    }
    const auto* c = static_cast<const RaidBlockCookie*>(cookie);
    if (c->array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c->array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c->epoch)
    {
        return -1;
    }
    if (lba >= arr.array_sectors || static_cast<u64>(count) > (arr.array_sectors - lba))
    {
        return -1;
    }

    if (arr.level == RaidLevel::Raid5)
    {
        return RaidExecuteRaid5Write(arr, lba, count, buf);
    }
    if (arr.level != RaidLevel::Raid1)
    {
        return RaidExecuteStripedOrLinear(arr, RaidIoOp::Write, lba, count, const_cast<void*>(buf));
    }

    RaidIoSegment segs[kRaidMaxMembers] = {};
    u32 seg_count = 0u;
    if (!RaidMapRaid1(arr.member_health, arr.member_count, arr.array_sectors, RaidIoOp::Write, lba, count, 0u, segs,
                      kRaidMaxMembers, &seg_count))
    {
        return -1;
    }

    u32 succeeded = 0u;
    for (u32 i = 0u; i < seg_count; ++i)
    {
        const u32 m = segs[i].member_idx;
        if (BlockDeviceWrite(arr.member_handles[m], lba, count, buf) == 0)
        {
            ++succeeded;
        }
        else
        {
            arr.member_health[m] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
            KLOG_WARN_V("drivers/raid", "RAID-1 write failure; marked member faulted", m);
        }
    }
    return (succeeded > 0u) ? 0 : -1;
}

i32 RaidBlockFlush(void* cookie)
{
    if (cookie == nullptr)
    {
        return -1;
    }
    const auto* c = static_cast<const RaidBlockCookie*>(cookie);
    if (c->array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c->array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c->epoch)
    {
        return -1;
    }

    if (arr.level == RaidLevel::Raid5)
    {
        u32 flushed = 0u;
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (arr.member_health[m] != RaidMemberHealth::Online &&
                arr.member_health[m] != RaidMemberHealth::Rebuilding)
            {
                continue;
            }
            if (BlockDeviceFlush(arr.member_handles[m]) == 0)
            {
                ++flushed;
            }
            else
            {
                arr.member_health[m] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
            }
        }
        return (flushed >= arr.member_count - 1u) ? 0 : -1;
    }
    if (arr.level != RaidLevel::Raid1)
    {
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (BlockDeviceFlush(arr.member_handles[m]) != 0)
            {
                return -1;
            }
        }
        return 0;
    }

    RaidIoSegment segs[kRaidMaxMembers] = {};
    u32 seg_count = 0u;
    if (!RaidMapRaid1(arr.member_health, arr.member_count, arr.array_sectors, RaidIoOp::Flush, 0u, 0u, 0u, segs,
                      kRaidMaxMembers, &seg_count))
    {
        return -1;
    }
    u32 succeeded = 0u;
    for (u32 i = 0u; i < seg_count; ++i)
    {
        const u32 m = segs[i].member_idx;
        if (BlockDeviceFlush(arr.member_handles[m]) == 0)
        {
            ++succeeded;
        }
        else
        {
            arr.member_health[m] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
        }
    }
    return (succeeded > 0u) ? 0 : -1;
}

i32 RaidBlockDiscard(void* cookie, u64 lba, u32 count)
{
    if (cookie == nullptr || count == 0u)
    {
        return -1;
    }
    const auto* c = static_cast<const RaidBlockCookie*>(cookie);
    if (c->array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c->array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c->epoch)
    {
        return -1;
    }
    if (lba >= arr.array_sectors || static_cast<u64>(count) > (arr.array_sectors - lba))
    {
        return -1;
    }

    if (arr.level == RaidLevel::Raid5)
    {
        // Refuse blind per-member discard on RAID-5 because unmapping data
        // sectors without recomputing parity corrupts stripe XOR consistency.
        return -1;
    }
    if (arr.level != RaidLevel::Raid1)
    {
        return RaidExecuteStripedOrLinear(arr, RaidIoOp::Discard, lba, count, nullptr);
    }

    RaidIoSegment segs[kRaidMaxMembers] = {};
    u32 seg_count = 0u;
    if (!RaidMapRaid1(arr.member_health, arr.member_count, arr.array_sectors, RaidIoOp::Discard, lba, count, 0u, segs,
                      kRaidMaxMembers, &seg_count))
    {
        return -1;
    }
    u32 succeeded = 0u;
    for (u32 i = 0u; i < seg_count; ++i)
    {
        const u32 m = segs[i].member_idx;
        if (BlockDeviceDiscard(arr.member_handles[m], lba, count) == 0)
        {
            ++succeeded;
        }
        else
        {
            arr.member_health[m] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
        }
    }
    return (succeeded > 0u) ? 0 : -1;
}

constinit const BlockOps kRaidBlockOps = {
    /*.read = */ &RaidBlockRead,
    /*.write = */ &RaidBlockWrite,
    /*.flush = */ &RaidBlockFlush,
    /*.discard = */ &RaidBlockDiscard,
};

constinit const BlockOps kRaidBlockOpsRO = {
    /*.read = */ &RaidBlockRead,
    /*.write = */ nullptr,
    /*.flush = */ nullptr,
    /*.discard = */ nullptr,
};

} // namespace

u32 RaidCreateArray(const RaidArrayConfig& cfg)
{
    if (!RaidValidLevelRaw(static_cast<u8>(cfg.level)) || cfg.member_count == 0u || cfg.member_count > kRaidMaxMembers)
    {
        return kRaidInvalidArray;
    }
    if ((cfg.level == RaidLevel::Raid0 || cfg.level == RaidLevel::Raid1) && cfg.member_count < 2u)
    {
        return kRaidInvalidArray;
    }
    if (cfg.level == RaidLevel::Raid5 && cfg.member_count < 3u)
    {
        return kRaidInvalidArray;
    }
    if ((cfg.level == RaidLevel::Raid0 || cfg.level == RaidLevel::Raid5) && cfg.chunk_sectors == 0u)
    {
        return kRaidInvalidArray;
    }

    u32 common_ss = 0u;
    bool all_writable = true;
    bool all_ram_backed = true;
    bool all_owned = true;
    u64 data_sectors[kRaidMaxMembers] = {};
    u64 sb_lbas[kRaidMaxMembers] = {};

    for (u32 i = 0u; i < cfg.member_count; ++i)
    {
        const u32 h = cfg.member_handles[i];
        const u32 ss = BlockDeviceSectorSize(h);
        const u64 sc = BlockDeviceSectorCount(h);
        if (!RaidValidSectorSize(ss) || sc < 2u)
        {
            return kRaidInvalidArray;
        }
        if (common_ss == 0u)
        {
            common_ss = ss;
        }
        else if (ss != common_ss)
        {
            return kRaidInvalidArray;
        }
        // Reject duplicate child handles.
        for (u32 j = 0u; j < i; ++j)
        {
            if (cfg.member_handles[j] == h)
            {
                return kRaidInvalidArray;
            }
        }
        if (!BlockDeviceIsWritable(h))
        {
            all_writable = false;
        }
        if (!BlockDeviceIsRamBacked(h))
        {
            all_ram_backed = false;
        }
        if (sc > 0xFFFFFFFFULL || !DiskRegionIsOwned(h, 0u, static_cast<u32>(sc)))
        {
            all_owned = false;
        }
        data_sectors[i] = sc - 1u;
        sb_lbas[i] = sc - 1u;
    }

    u64 array_sectors = 0u;
    if (!RaidComputeArraySectors(cfg.level, data_sectors, cfg.member_count, cfg.chunk_sectors, &array_sectors))
    {
        return kRaidInvalidArray;
    }

    // Reserve an inactive array slot + cookie under g_table_lock.
    u32 slot = kRaidInvalidArray;
    u32 cookie_idx = kRaidMaxBlockCookies;
    u32 uuid_seq = 0u;
    {
        RaidLockScope table_guard(g_table_lock);
        if (g_cookie_count >= kRaidMaxBlockCookies)
        {
            return kRaidInvalidArray;
        }
        for (u32 i = 0u; i < kRaidMaxArrays; ++i)
        {
            if (!g_arrays[i].active)
            {
                slot = i;
                break;
            }
        }
        if (slot == kRaidInvalidArray)
        {
            return kRaidInvalidArray;
        }
        cookie_idx = g_cookie_count;
        ++g_cookie_count;
        uuid_seq = g_uuid_seq;
        ++g_uuid_seq;

        // Claim the slot immediately so concurrent RaidCreateArray callers cannot race on it.
        RaidArray& arr = g_arrays[slot];
        RaidLockScope arr_guard(arr.lock);
        arr.active = true;
        arr.array_id = slot;
        ++arr.epoch;
        arr.block_handle = kRaidInvalidBlockHandle;
        arr.level = cfg.level;
        arr.sector_size = common_ss;
        arr.chunk_sectors = (cfg.level == RaidLevel::Raid0 || cfg.level == RaidLevel::Raid5) ? cfg.chunk_sectors : 0u;
        arr.array_sectors = array_sectors;
        arr.generation = 1u;
        arr.member_count = cfg.member_count;
        arr.next_read_rr = 0u;
        arr.failover_count = 0u;
        arr.rebuild_count = 0u;
        for (u32 i = 0u; i < kRaidMaxMembers; ++i)
        {
            if (i < cfg.member_count)
            {
                arr.member_handles[i] = cfg.member_handles[i];
                arr.member_data_sectors[i] = data_sectors[i];
                arr.member_superblock_lba[i] = sb_lbas[i];
                arr.member_health[i] = RaidMemberHealth::Online;
            }
            else
            {
                arr.member_handles[i] = kRaidInvalidBlockHandle;
                arr.member_data_sectors[i] = 0u;
                arr.member_superblock_lba[i] = 0u;
                arr.member_health[i] = RaidMemberHealth::Faulted;
            }
        }
        if (IsZeroUuid(cfg.array_uuid))
        {
            SynthesiseUuid(arr.array_uuid, slot, uuid_seq);
        }
        else
        {
            for (u32 i = 0u; i < 16u; ++i)
            {
                arr.array_uuid[i] = cfg.array_uuid[i];
            }
        }
        g_cookies[cookie_idx] = RaidBlockCookie{slot, arr.epoch};
    }

    RaidArray& arr = g_arrays[slot];
    {
        RaidLockScope arr_guard(arr.lock);
        if (!arr.active || arr.epoch != g_cookies[cookie_idx].epoch)
        {
            return kRaidInvalidArray;
        }
        if (all_writable)
        {
            for (u32 i = 0u; i < arr.member_count; ++i)
            {
                if (!WriteMemberSuperblock(arr, i))
                {
                    arr.active = false;
                    return kRaidInvalidArray;
                }
            }
        }

        BlockDesc desc{};
        desc.name = kRaidNames[slot];
        desc.ops = all_writable ? &kRaidBlockOps : &kRaidBlockOpsRO;
        desc.cookie = &g_cookies[cookie_idx];
        desc.sector_size = arr.sector_size;
        desc.sector_count = arr.array_sectors;
        desc.is_ram_backed = all_ram_backed;

        const u32 h = BlockDeviceRegister(desc);
        if (h == kBlockHandleInvalid)
        {
            arr.active = false;
            return kRaidInvalidArray;
        }
        arr.block_handle = h;
        if (all_owned)
        {
            BlockOwnedRegionAdd(h, 0u, arr.array_sectors, "raid-array");
        }
    }

    core::LogWith2Values(core::LogLevel::Info, "drivers/raid", "created RAID array", "array_id", slot, "sectors",
                         array_sectors);
    return slot;
}

bool RaidDestroyArray(u32 array_id)
{
    if (array_id >= kRaidMaxArrays)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active)
    {
        return false;
    }
    arr.active = false;
    ++arr.epoch;
    arr.block_handle = kRaidInvalidBlockHandle;
    arr.member_count = 0u;
    arr.array_sectors = 0u;
    for (u32 i = 0u; i < kRaidMaxMembers; ++i)
    {
        arr.member_handles[i] = kRaidInvalidBlockHandle;
        arr.member_data_sectors[i] = 0u;
        arr.member_superblock_lba[i] = 0u;
        arr.member_health[i] = RaidMemberHealth::Faulted;
    }
    return true;
}

bool RaidArrayInfo(u32 array_id, RaidArrayInfoDesc* out)
{
    if (out != nullptr)
    {
        *out = RaidArrayInfoDesc{};
    }
    if (array_id >= kRaidMaxArrays || out == nullptr)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active)
    {
        return false;
    }
    out->array_id = arr.array_id;
    out->active = arr.active;
    out->name = kRaidNames[arr.array_id];
    out->block_handle = arr.block_handle;
    out->level = arr.level;
    out->sector_size = arr.sector_size;
    out->chunk_sectors = arr.chunk_sectors;
    out->array_sectors = arr.array_sectors;
    out->generation = arr.generation;
    out->member_count = arr.member_count;
    out->failover_count = arr.failover_count;
    out->rebuild_count = arr.rebuild_count;
    for (u32 i = 0u; i < kRaidMaxMembers; ++i)
    {
        out->member_handles[i] = arr.member_handles[i];
        out->member_data_sectors[i] = arr.member_data_sectors[i];
        out->member_superblock_lba[i] = arr.member_superblock_lba[i];
        out->member_health[i] = arr.member_health[i];
    }
    for (u32 i = 0u; i < 16u; ++i)
    {
        out->array_uuid[i] = arr.array_uuid[i];
    }
    return true;
}

u32 RaidArrayBlockHandle(u32 array_id)
{
    if (array_id >= kRaidMaxArrays)
    {
        return kRaidInvalidBlockHandle;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    return arr.active ? arr.block_handle : kRaidInvalidBlockHandle;
}

bool RaidSetMemberHealth(u32 array_id, u32 member_idx, RaidMemberHealth health)
{
    if (array_id >= kRaidMaxArrays)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || member_idx >= arr.member_count)
    {
        return false;
    }
    arr.member_health[member_idx] = health;
    return true;
}

bool RaidRebuildMember(u32 array_id, u32 member_idx)
{
    if (array_id >= kRaidMaxArrays)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.level != RaidLevel::Raid1 || member_idx >= arr.member_count)
    {
        return false;
    }

    u32 src_idx = 0u;
    if (!RaidSelectHealthySource(arr.member_health, arr.member_count, member_idx, &src_idx))
    {
        return false;
    }
    const u32 src_handle = arr.member_handles[src_idx];
    const u32 dst_handle = arr.member_handles[member_idx];
    if (!BlockDeviceIsWritable(dst_handle))
    {
        return false;
    }

    arr.member_health[member_idx] = RaidMemberHealth::Rebuilding;

    const u32 batch_sectors =
        (arr.array_sectors < kRaidRebuildBatchSectors) ? static_cast<u32>(arr.array_sectors) : kRaidRebuildBatchSectors;
    const u64 copy_bytes = static_cast<u64>(batch_sectors) * static_cast<u64>(arr.sector_size);
    auto* copy_buf = static_cast<u8*>(mm::KMalloc(copy_bytes));
    if (copy_buf == nullptr)
    {
        arr.member_health[member_idx] = RaidMemberHealth::Faulted;
        return false;
    }

    u64 cur_lba = 0u;
    while (cur_lba < arr.array_sectors)
    {
        const u64 rem = arr.array_sectors - cur_lba;
        const u32 take = (rem < static_cast<u64>(batch_sectors)) ? static_cast<u32>(rem) : batch_sectors;
        if (BlockDeviceRead(src_handle, cur_lba, take, copy_buf) != 0)
        {
            arr.member_health[src_idx] = RaidMemberHealth::Faulted;
            arr.member_health[member_idx] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
            mm::KFree(copy_buf);
            return false;
        }
        if (BlockDeviceWrite(dst_handle, cur_lba, take, copy_buf) != 0)
        {
            arr.member_health[member_idx] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
            mm::KFree(copy_buf);
            return false;
        }
        cur_lba += take;
    }
    mm::KFree(copy_buf);

    if (BlockDeviceFlush(dst_handle) != 0)
    {
        arr.member_health[member_idx] = RaidMemberHealth::Faulted;
        return false;
    }

    arr.member_health[member_idx] = RaidMemberHealth::Online;
    ++arr.generation;

    // Persist updated generation superblock to all Online legs.
    for (u32 m = 0u; m < arr.member_count; ++m)
    {
        if (arr.member_health[m] == RaidMemberHealth::Online)
        {
            if (!WriteMemberSuperblock(arr, m))
            {
                arr.member_health[m] = RaidMemberHealth::Faulted;
                if (m == member_idx)
                {
                    return false;
                }
            }
        }
    }

    ++arr.rebuild_count;
    core::LogWith2Values(core::LogLevel::Info, "drivers/raid", "RAID-1 online rebuild complete", "member", member_idx,
                         "generation", arr.generation);
    return true;
}

bool RaidVerifyArrayParity(u32 array_id, u64 lba, u32 count)
{
    if (array_id >= kRaidMaxArrays || count == 0u)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || (arr.level != RaidLevel::Raid1 && arr.level != RaidLevel::Raid5))
    {
        return false;
    }
    if (lba >= arr.array_sectors || static_cast<u64>(count) > (arr.array_sectors - lba))
    {
        return false;
    }

    const u32 ss = arr.sector_size;
    auto* stripe_buf = static_cast<u8*>(mm::KMalloc(static_cast<u64>(arr.member_count) * static_cast<u64>(ss)));
    if (stripe_buf == nullptr)
    {
        return false;
    }

    bool ok = true;
    for (u32 s = 0u; s < count && ok; ++s)
    {
        const u8* ptrs[kRaidMaxMembers] = {};
        if (arr.level == RaidLevel::Raid1)
        {
            for (u32 m = 0u; m < arr.member_count; ++m)
            {
                if (arr.member_health[m] != RaidMemberHealth::Online)
                {
                    continue;
                }
                u8* slot = stripe_buf + static_cast<u64>(m) * static_cast<u64>(ss);
                if (BlockDeviceRead(arr.member_handles[m], lba + s, 1u, slot) != 0)
                {
                    ok = false;
                    break;
                }
                ptrs[m] = slot;
            }
            if (ok && !Raid1VerifyMirrorConsistency(ptrs, arr.member_health, arr.member_count, ss))
            {
                ok = false;
            }
        }
        else
        {
            Raid5StripeLocation loc{};
            if (!Raid5LocateSector(arr.member_count, arr.chunk_sectors, lba + s, &loc))
            {
                ok = false;
                break;
            }
            for (u32 m = 0u; m < arr.member_count; ++m)
            {
                if (arr.member_health[m] != RaidMemberHealth::Online)
                {
                    ok = false;
                    break;
                }
                u8* slot = stripe_buf + static_cast<u64>(m) * static_cast<u64>(ss);
                if (BlockDeviceRead(arr.member_handles[m], loc.member_lba, 1u, slot) != 0)
                {
                    ok = false;
                    break;
                }
                ptrs[m] = slot;
            }
            if (ok && !Raid5VerifyStripeParity(ptrs, arr.member_count, ss))
            {
                ok = false;
            }
        }
    }

    mm::KFree(stripe_buf);
    return ok;
}

void RaidSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/raid", "RaidSelfTest");
    using arch::SerialWrite;

    constexpr u32 kSectorSize = 512u;
    constexpr u64 kMemberSectors = 32u; // 31 usable data sectors + 1 trailing superblock sector
    constexpr u32 kChunkSectors = 4u;

    // Provision 2 small RAM-backed children reused across both RAID-0 and RAID-1 tests.
    // Note: block.h v0 has no deregistration; handles stay valid for kernel lifetime
    // (same convention as BlockLayerSelfTest / GptSelfTest / Fat32SelfTest). We zero
    // both RAM disks on exit and destroy both RAID array slots cleanly.
    const u32 ram0 = RamBlockDeviceCreate("raid_st0", kSectorSize, kMemberSectors);
    const u32 ram1 = RamBlockDeviceCreate("raid_st1", kSectorSize, kMemberSectors);
    if (ram0 == kBlockHandleInvalid || ram1 == kBlockHandleInvalid)
    {
        SerialWrite("[raid-selftest] FAIL: RamBlockDeviceCreate failed\n");
        return;
    }

    // Heap scratch buffers (freed on every exit path).
    constexpr u32 kStripeIoSectors = 10u;
    auto* tx_buf = static_cast<u8*>(mm::KMalloc(kStripeIoSectors * kSectorSize));
    auto* rx_buf = static_cast<u8*>(mm::KMalloc(kStripeIoSectors * kSectorSize));
    auto* sec_buf = static_cast<u8*>(mm::KMalloc(kSectorSize));
    if (tx_buf == nullptr || rx_buf == nullptr || sec_buf == nullptr)
    {
        mm::KFree(tx_buf);
        mm::KFree(rx_buf);
        mm::KFree(sec_buf);
        SerialWrite("[raid-selftest] FAIL: scratch KMalloc failed\n");
        return;
    }

    auto cleanup = [&](u32 r0_id, u32 r1_id)
    {
        if (r0_id != kRaidInvalidArray)
        {
            RaidDestroyArray(r0_id);
        }
        if (r1_id != kRaidInvalidArray)
        {
            RaidDestroyArray(r1_id);
        }
        (void)BlockDeviceDiscard(ram0, 0u, static_cast<u32>(kMemberSectors));
        (void)BlockDeviceDiscard(ram1, 0u, static_cast<u32>(kMemberSectors));
        mm::KFree(tx_buf);
        mm::KFree(rx_buf);
        mm::KFree(sec_buf);
    };

    // ---- Part 1: RAID-0 cross-stripe read/write + superblock verification ----
    RaidArrayConfig r0_cfg{};
    r0_cfg.level = RaidLevel::Raid0;
    r0_cfg.chunk_sectors = kChunkSectors;
    r0_cfg.member_count = 2u;
    r0_cfg.member_handles[0] = ram0;
    r0_cfg.member_handles[1] = ram1;

    const u32 r0_id = RaidCreateArray(r0_cfg);
    if (r0_id == kRaidInvalidArray)
    {
        cleanup(kRaidInvalidArray, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 create failed\n");
        return;
    }

    RaidArrayInfoDesc info{};
    // 31 usable sectors / 4 = 7 chunks/member -> 28 * 2 = 56 sectors.
    if (!RaidArrayInfo(r0_id, &info) || info.array_sectors != 56u || info.sector_size != kSectorSize)
    {
        cleanup(r0_id, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 geometry mismatch\n");
        return;
    }

    const u32 r0_handle = info.block_handle;
    for (u32 s = 0u; s < kStripeIoSectors; ++s)
    {
        for (u32 b = 0u; b < kSectorSize; ++b)
        {
            tx_buf[s * kSectorSize + b] = static_cast<u8>((s * 37u + b) & 0xFFu);
            rx_buf[s * kSectorSize + b] = 0u;
        }
    }

    // Write 10 sectors at LBA 2: spans ram0[2..3], ram1[0..3], ram0[4..7].
    if (BlockDeviceWrite(r0_handle, 2u, kStripeIoSectors, tx_buf) != 0 ||
        BlockDeviceRead(r0_handle, 2u, kStripeIoSectors, rx_buf) != 0)
    {
        cleanup(r0_id, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 cross-stripe I/O error\n");
        return;
    }
    for (u32 i = 0u; i < kStripeIoSectors * kSectorSize; ++i)
    {
        if (rx_buf[i] != tx_buf[i])
        {
            cleanup(r0_id, kRaidInvalidArray);
            SerialWrite("[raid-selftest] FAIL: RAID-0 data mismatch\n");
            return;
        }
    }

    // Verify logical LBA 4 (index 2 in tx_buf) physically landed on ram1 LBA 0.
    if (BlockDeviceRead(ram1, 0u, 1u, sec_buf) != 0)
    {
        cleanup(r0_id, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 child readback failed\n");
        return;
    }
    for (u32 b = 0u; b < kSectorSize; ++b)
    {
        if (sec_buf[b] != tx_buf[2u * kSectorSize + b])
        {
            cleanup(r0_id, kRaidInvalidArray);
            SerialWrite("[raid-selftest] FAIL: RAID-0 physical stripe placement mismatch\n");
            return;
        }
    }

    // Verify RAID-0 superblock on ram0 LBA 31.
    DuetRaidSuperblock sb{};
    if (BlockDeviceRead(ram0, kMemberSectors - 1u, 1u, sec_buf) != 0 || !RaidSuperblockDecode(sec_buf, &sb) ||
        sb.level != RaidLevel::Raid0 || sb.member_index != 0u || sb.generation != 1u)
    {
        cleanup(r0_id, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 superblock decode/verify failed\n");
        return;
    }

    if (!RaidDestroyArray(r0_id))
    {
        cleanup(r0_id, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-0 destroy failed\n");
        return;
    }
    // Stale handle must reject subsequent I/O cleanly.
    if (BlockDeviceRead(r0_handle, 0u, 1u, sec_buf) == 0)
    {
        cleanup(kRaidInvalidArray, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: destroyed RAID-0 handle still accepted I/O\n");
        return;
    }

    // ---- Part 2: RAID-1 dual-write + faulted-leg failover + online rebuild ----
    (void)BlockDeviceDiscard(ram0, 0u, static_cast<u32>(kMemberSectors));
    (void)BlockDeviceDiscard(ram1, 0u, static_cast<u32>(kMemberSectors));

    RaidArrayConfig r1_cfg{};
    r1_cfg.level = RaidLevel::Raid1;
    r1_cfg.chunk_sectors = 0u;
    r1_cfg.member_count = 2u;
    r1_cfg.member_handles[0] = ram0;
    r1_cfg.member_handles[1] = ram1;

    const u32 r1_id = RaidCreateArray(r1_cfg);
    if (r1_id == kRaidInvalidArray)
    {
        cleanup(kRaidInvalidArray, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-1 create failed\n");
        return;
    }
    if (!RaidArrayInfo(r1_id, &info) || info.array_sectors != (kMemberSectors - 1u) || info.generation != 1u)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 geometry mismatch\n");
        return;
    }
    const u32 r1_handle = info.block_handle;

    // Dual-write 4 sectors at LBA 0 and verify both mirror legs received identical bytes.
    for (u32 s = 0u; s < 4u; ++s)
    {
        for (u32 b = 0u; b < kSectorSize; ++b)
        {
            tx_buf[s * kSectorSize + b] = static_cast<u8>(0xA0u ^ ((s * 19u + b) & 0xFFu));
        }
    }
    if (BlockDeviceWrite(r1_handle, 0u, 4u, tx_buf) != 0 || BlockDeviceFlush(r1_handle) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 initial write/flush failed\n");
        return;
    }
    if (BlockDeviceRead(ram0, 0u, 4u, rx_buf) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 ram0 readback failed\n");
        return;
    }
    for (u32 i = 0u; i < 4u * kSectorSize; ++i)
    {
        if (rx_buf[i] != tx_buf[i])
        {
            cleanup(kRaidInvalidArray, r1_id);
            SerialWrite("[raid-selftest] FAIL: RAID-1 ram0 dual-write mismatch\n");
            return;
        }
    }
    if (BlockDeviceRead(ram1, 0u, 4u, rx_buf) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 ram1 readback failed\n");
        return;
    }
    for (u32 i = 0u; i < 4u * kSectorSize; ++i)
    {
        if (rx_buf[i] != tx_buf[i])
        {
            cleanup(kRaidInvalidArray, r1_id);
            SerialWrite("[raid-selftest] FAIL: RAID-1 ram1 dual-write mismatch\n");
            return;
        }
    }

    // Fault leg 0; write a new pattern to LBA 1 via RAID-1; verify degraded failover.
    if (!RaidSetMemberHealth(r1_id, 0u, RaidMemberHealth::Faulted))
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 fault injection failed\n");
        return;
    }
    for (u32 b = 0u; b < kSectorSize; ++b)
    {
        sec_buf[b] = static_cast<u8>(0x5Au ^ (b & 0xFFu));
    }
    if (BlockDeviceWrite(r1_handle, 1u, 1u, sec_buf) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 degraded write failed\n");
        return;
    }
    // Read via RAID-1 must fail over to healthy leg 1 and return the new pattern.
    if (BlockDeviceRead(r1_handle, 1u, 1u, rx_buf) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 degraded read failed\n");
        return;
    }
    for (u32 b = 0u; b < kSectorSize; ++b)
    {
        if (rx_buf[b] != sec_buf[b])
        {
            cleanup(kRaidInvalidArray, r1_id);
            SerialWrite("[raid-selftest] FAIL: RAID-1 degraded read data mismatch\n");
            return;
        }
    }
    // Confirm leg 0 did NOT receive the write while faulted.
    if (BlockDeviceRead(ram0, 1u, 1u, rx_buf) != 0 || rx_buf[0] == sec_buf[0])
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: faulted leg 0 was unexpectedly written\n");
        return;
    }

    // Online rebuild leg 0 from healthy leg 1.
    if (!RaidRebuildMember(r1_id, 0u))
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 online rebuild failed\n");
        return;
    }
    if (!RaidArrayInfo(r1_id, &info) || info.member_health[0] != RaidMemberHealth::Online ||
        info.member_health[1] != RaidMemberHealth::Online || info.generation != 2u || info.rebuild_count != 1u)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: RAID-1 post-rebuild state mismatch\n");
        return;
    }

    // Verify leg 0 LBA 1 now matches the updated mirror data.
    if (BlockDeviceRead(ram0, 1u, 1u, rx_buf) != 0)
    {
        cleanup(kRaidInvalidArray, r1_id);
        SerialWrite("[raid-selftest] FAIL: post-rebuild leg 0 readback failed\n");
        return;
    }
    for (u32 b = 0u; b < kSectorSize; ++b)
    {
        if (rx_buf[b] != sec_buf[b])
        {
            cleanup(kRaidInvalidArray, r1_id);
            SerialWrite("[raid-selftest] FAIL: post-rebuild leg 0 data mismatch\n");
            return;
        }
    }

    // Verify bumped generation=2 superblocks on both mirror legs.
    for (u32 leg = 0u; leg < 2u; ++leg)
    {
        const u32 h = (leg == 0u) ? ram0 : ram1;
        if (BlockDeviceRead(h, kMemberSectors - 1u, 1u, rx_buf) != 0 || !RaidSuperblockDecode(rx_buf, &sb) ||
            sb.level != RaidLevel::Raid1 || sb.member_index != leg || sb.generation != 2u)
        {
            cleanup(kRaidInvalidArray, r1_id);
            SerialWrite("[raid-selftest] FAIL: post-rebuild superblock verify failed\n");
            return;
        }
    }

    cleanup(kRaidInvalidArray, r1_id);
    SerialWrite("[raid-selftest] PASS (RAID-0 cross-stripe + RAID-1 failover + online rebuild + superblock CRC)\n");
}

} // namespace duetos::drivers::storage
