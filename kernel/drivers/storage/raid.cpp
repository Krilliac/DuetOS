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

constexpr u32 kRaidRebuildBatchSectors = 8u;

// The block-layer cookie of an array IS its (array_id, epoch) pair, encoded in
// the pointer value: never dereferenced, so it needs no storage and is never
// reclaimed or reused (C-B41: the old per-create cookie table was never freed
// and ran out after 32 creates). BlockDeviceUnregister does not drain ops
// already in flight, so an op on a destroyed array's handle must still find
// its epoch stale: an immutable value guarantees that even when the slot is
// re-created, where a recycled cookie slot would be rewritten under the op.
// Bit 0 is always set so the cookie is never null.
struct RaidBlockCookie
{
    u32 array_id;
    u32 epoch;
};
static_assert(sizeof(uptr) == 8u, "RAID cookie encoding needs a 64-bit pointer");

void* RaidEncodeCookie(u32 array_id, u32 epoch)
{
    const uptr token = (static_cast<uptr>(epoch) << 32u) | (static_cast<uptr>(array_id) << 1u) | 1u;
    return reinterpret_cast<void*>(token);
}

RaidBlockCookie RaidDecodeCookie(const void* cookie)
{
    const uptr token = reinterpret_cast<uptr>(cookie);
    return RaidBlockCookie{static_cast<u32>((token >> 1u) & 0x7FFFFFFFu), static_cast<u32>(token >> 32u)};
}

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
    // Rebuilt but never flushed durable (member reported kBlockFlushUnsupported):
    // the mirror / parity copy is complete but not known to be on media.
    // Cleared by the member's first successful flush.
    bool member_not_durable[kRaidMaxMembers];
    u8 array_uuid[16];
    u32 next_read_rr;
    u64 failover_count;
    u64 rebuild_count;
    sched::Mutex lock;
};

constinit RaidArray g_arrays[kRaidMaxArrays] = {};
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

u32 Raid5MissingCount(const RaidArray& arr)
{
    u32 missing = 0u;
    for (u32 m = 0u; m < arr.member_count; ++m)
    {
        if (arr.member_health[m] != RaidMemberHealth::Online)
        {
            ++missing;
        }
    }
    return missing;
}

void Raid5FaultMember(RaidArray& arr, u32 m)
{
    if (arr.member_health[m] == RaidMemberHealth::Online)
    {
        arr.member_health[m] = RaidMemberHealth::Faulted;
        ++arr.failover_count;
        KLOG_WARN_V("drivers/raid", "RAID-5 member I/O error; marked member faulted", m);
    }
}

void Raid5XorInto(u8* acc, const u8* src, u32 bytes)
{
    for (u32 i = 0u; i < bytes; ++i)
    {
        acc[i] = static_cast<u8>(acc[i] ^ src[i]);
    }
}

// parity = new_data ^ XOR(every data member of this row except D). Reads
// N-2 members; a read error faults that member and returns false.
bool Raid5ParityFromPeers(RaidArray& arr, const Raid5StripeLocation& loc, const u8* new_data, u8* parity, u8* peer)
{
    const u32 ss = arr.sector_size;
    for (u32 i = 0u; i < ss; ++i)
    {
        parity[i] = new_data[i];
    }
    for (u32 m = 0u; m < arr.member_count; ++m)
    {
        if (m == loc.data_member || m == loc.parity_member)
        {
            continue;
        }
        if (BlockDeviceRead(arr.member_handles[m], loc.member_lba, 1u, peer) != 0)
        {
            Raid5FaultMember(arr, m);
            return false;
        }
        Raid5XorInto(parity, peer, ss);
    }
    return true;
}

// Write one array sector of RAID-5 under arr.lock. A RAID-5 array tolerates
// one non-Online member; with D = target data member and P = the stripe
// row's parity member:
//   - every member Online: reconstruct-write, P' = XOR(other data) ^ D_new,
//     write D and P. Self-correcting even if the row's parity was never
//     initialised (RaidCreateArray performs no initial resync).
//   - D and P Online, some OTHER member missing: read-modify-write,
//     P' = P ^ D_old ^ D_new. Needs only D and P, and keeps the missing
//     member reconstructible from the updated parity.
//   - P missing: write D only (no parity to maintain).
//   - D missing: reconstruct-write of P alone, so a later degraded read of D
//     returns D_new.
// A read error marks that member Faulted and re-plans; two missing members
// fail the sector. `scratch_a` / `scratch_b` are caller-owned, ss bytes each.
// Returns 0 iff D_new is durable: written to D, or recoverable from P with
// every other member Online.
i32 Raid5WriteSector(RaidArray& arr, const Raid5StripeLocation& loc, const u8* new_data, u8* scratch_a, u8* scratch_b)
{
    const u32 ss = arr.sector_size;
    const u32 d = loc.data_member;
    const u32 p = loc.parity_member;
    // Each re-plan faults one more member, so this terminates within
    // member_count iterations (two missing -> return).
    for (;;)
    {
        const u32 missing = Raid5MissingCount(arr);
        if (missing > 1u)
        {
            return -1;
        }
        const bool d_on = (arr.member_health[d] == RaidMemberHealth::Online);
        const bool p_on = (arr.member_health[p] == RaidMemberHealth::Online);

        if (d_on && p_on)
        {
            u8* parity = scratch_b;
            if (missing == 0u)
            {
                if (!Raid5ParityFromPeers(arr, loc, new_data, parity, scratch_a))
                {
                    continue;
                }
            }
            else
            {
                u8* old_data = scratch_a;
                if (BlockDeviceRead(arr.member_handles[d], loc.member_lba, 1u, old_data) != 0)
                {
                    Raid5FaultMember(arr, d);
                    continue;
                }
                if (BlockDeviceRead(arr.member_handles[p], loc.member_lba, 1u, parity) != 0)
                {
                    Raid5FaultMember(arr, p);
                    continue;
                }
                Raid5XorInto(parity, old_data, ss);
                Raid5XorInto(parity, new_data, ss);
            }
            const bool wrote_d = (BlockDeviceWrite(arr.member_handles[d], loc.member_lba, 1u, new_data) == 0);
            if (!wrote_d)
            {
                Raid5FaultMember(arr, d);
            }
            const bool wrote_p = (BlockDeviceWrite(arr.member_handles[p], loc.member_lba, 1u, parity) == 0);
            if (!wrote_p)
            {
                Raid5FaultMember(arr, p);
            }
            if (!wrote_d && !wrote_p)
            {
                return -1;
            }
            return (Raid5MissingCount(arr) <= 1u) ? 0 : -1;
        }

        if (d_on)
        {
            // Parity member missing: the data block alone carries the write.
            if (BlockDeviceWrite(arr.member_handles[d], loc.member_lba, 1u, new_data) != 0)
            {
                Raid5FaultMember(arr, d);
                return -1;
            }
            return 0;
        }

        if (p_on)
        {
            // Target data member missing: fold the new data into parity
            // computed from every surviving data member of this row.
            u8* parity = scratch_b;
            if (!Raid5ParityFromPeers(arr, loc, new_data, parity, scratch_a))
            {
                return -1;
            }
            if (BlockDeviceWrite(arr.member_handles[p], loc.member_lba, 1u, parity) != 0)
            {
                Raid5FaultMember(arr, p);
                return -1;
            }
            return 0;
        }

        return -1;
    }
}

i32 RaidExecuteRaid5Write(RaidArray& arr, u64 lba, u32 count, const void* buf)
{
    const auto* src = static_cast<const u8*>(buf);
    const u32 ss = arr.sector_size;
    auto* scratch = static_cast<u8*>(mm::KMalloc(2u * static_cast<u64>(ss)));
    if (scratch == nullptr)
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
        const u8* new_data = src + static_cast<u64>(s) * static_cast<u64>(ss);
        if (Raid5WriteSector(arr, loc, new_data, scratch, scratch + ss) != 0)
        {
            rc = -1;
            break;
        }
    }

    mm::KFree(scratch);
    return rc;
}

i32 RaidBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    if (cookie == nullptr || buf == nullptr || count == 0u)
    {
        return -1;
    }
    const RaidBlockCookie c = RaidDecodeCookie(cookie);
    if (c.array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c.array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c.epoch)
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
    const RaidBlockCookie c = RaidDecodeCookie(cookie);
    if (c.array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c.array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c.epoch)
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
    const RaidBlockCookie c = RaidDecodeCookie(cookie);
    if (c.array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c.array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c.epoch)
    {
        return -1;
    }

    // A member answering kBlockFlushUnsupported flushed nothing but failed
    // nothing either: it stays Online and the array reports Unsupported
    // (no barrier for the whole array). Any array-level error wins over it.
    bool any_unsupported = false;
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
            const i32 rc = BlockDeviceFlush(arr.member_handles[m]);
            if (rc == 0)
                arr.member_not_durable[m] = false;
            if (rc >= 0)
            {
                ++flushed;
                any_unsupported = any_unsupported || rc == kBlockFlushUnsupported;
            }
            else
            {
                arr.member_health[m] = RaidMemberHealth::Faulted;
                ++arr.failover_count;
            }
        }
        if (flushed < arr.member_count - 1u)
            return -1;
        return any_unsupported ? kBlockFlushUnsupported : 0;
    }
    if (arr.level != RaidLevel::Raid1)
    {
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            const i32 rc = BlockDeviceFlush(arr.member_handles[m]);
            if (rc < 0)
            {
                return -1;
            }
            if (rc == 0)
                arr.member_not_durable[m] = false;
            any_unsupported = any_unsupported || rc == kBlockFlushUnsupported;
        }
        return any_unsupported ? kBlockFlushUnsupported : 0;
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
        const i32 rc = BlockDeviceFlush(arr.member_handles[m]);
        if (rc == 0)
            arr.member_not_durable[m] = false;
        if (rc >= 0)
        {
            ++succeeded;
            any_unsupported = any_unsupported || rc == kBlockFlushUnsupported;
        }
        else
        {
            arr.member_health[m] = RaidMemberHealth::Faulted;
            ++arr.failover_count;
        }
    }
    if (succeeded == 0u)
        return -1;
    return any_unsupported ? kBlockFlushUnsupported : 0;
}

i32 RaidBlockDiscard(void* cookie, u64 lba, u32 count)
{
    if (cookie == nullptr || count == 0u)
    {
        return -1;
    }
    const RaidBlockCookie c = RaidDecodeCookie(cookie);
    if (c.array_id >= kRaidMaxArrays)
    {
        return -1;
    }
    RaidArray& arr = g_arrays[c.array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || arr.epoch != c.epoch)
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

    // Reserve an inactive array slot under g_table_lock.
    u32 slot = kRaidInvalidArray;
    u32 epoch = 0u;
    u32 uuid_seq = 0u;
    {
        RaidLockScope table_guard(g_table_lock);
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
                arr.member_not_durable[i] = false;
            }
            else
            {
                arr.member_handles[i] = kRaidInvalidBlockHandle;
                arr.member_data_sectors[i] = 0u;
                arr.member_superblock_lba[i] = 0u;
                arr.member_health[i] = RaidMemberHealth::Faulted;
                arr.member_not_durable[i] = false;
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
        epoch = arr.epoch;
    }

    RaidArray& arr = g_arrays[slot];
    {
        RaidLockScope arr_guard(arr.lock);
        if (!arr.active || arr.epoch != epoch)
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
        desc.cookie = RaidEncodeCookie(slot, epoch);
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
    // Retire the block handle (and any partition views on it) so no new I/O
    // reaches this array and a later create gets a fresh handle. An op that
    // snapshotted the handle earlier still carries the old epoch and fails.
    const u32 handle = arr.block_handle;
    arr.active = false;
    ++arr.epoch;
    if (handle != kRaidInvalidBlockHandle)
    {
        (void)BlockDeviceUnregister(handle);
    }
    arr.block_handle = kRaidInvalidBlockHandle;
    arr.member_count = 0u;
    arr.array_sectors = 0u;
    for (u32 i = 0u; i < kRaidMaxMembers; ++i)
    {
        arr.member_handles[i] = kRaidInvalidBlockHandle;
        arr.member_data_sectors[i] = 0u;
        arr.member_superblock_lba[i] = 0u;
        arr.member_health[i] = RaidMemberHealth::Faulted;
        arr.member_not_durable[i] = false;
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
        out->member_not_durable[i] = arr.member_not_durable[i];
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
    const RaidMemberHealth cur = arr.member_health[member_idx];
    if (health == RaidMemberHealth::Online && cur != RaidMemberHealth::Online)
    {
        // A Faulted / Degraded / Rebuilding member holds stale blocks for every
        // write it missed; only RaidRebuildMember may return it to Online.
        KLOG_WARN_V("drivers/raid", "refused administrative Online for stale member; rebuild required", member_idx);
        return false;
    }
    if (health == RaidMemberHealth::Rebuilding)
    {
        // Rebuilding is owned by RaidRebuildMember for the rebuild's duration.
        return false;
    }
    arr.member_health[member_idx] = health;
    return true;
}

namespace
{

// RAID-1: copy every array sector from a healthy Online mirror onto
// `member_idx`. Caller holds arr.lock and has set member_idx Rebuilding.
bool RaidRebuildCopyRaid1(RaidArray& arr, u32 member_idx)
{
    u32 src_idx = 0u;
    if (!RaidSelectHealthySource(arr.member_health, arr.member_count, member_idx, &src_idx))
    {
        return false;
    }
    const u32 src_handle = arr.member_handles[src_idx];
    const u32 dst_handle = arr.member_handles[member_idx];

    const u32 batch_sectors =
        (arr.array_sectors < kRaidRebuildBatchSectors) ? static_cast<u32>(arr.array_sectors) : kRaidRebuildBatchSectors;
    const u64 copy_bytes = static_cast<u64>(batch_sectors) * static_cast<u64>(arr.sector_size);
    auto* copy_buf = static_cast<u8*>(mm::KMalloc(copy_bytes));
    if (copy_buf == nullptr)
    {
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
            ++arr.failover_count;
            mm::KFree(copy_buf);
            return false;
        }
        if (BlockDeviceWrite(dst_handle, cur_lba, take, copy_buf) != 0)
        {
            ++arr.failover_count;
            mm::KFree(copy_buf);
            return false;
        }
        cur_lba += take;
    }
    mm::KFree(copy_buf);
    return true;
}

// RAID-5: regenerate every used member LBA of `member_idx` as the XOR of the
// same LBA on all other members. XOR of the N-1 survivors yields the missing
// block whether that row holds data or parity there, so one loop rebuilds
// both. Requires every other member Online. Caller holds arr.lock and has set
// member_idx Rebuilding. Scratch: 2 * batch * sector_size bytes of heap.
bool RaidRebuildXorRaid5(RaidArray& arr, u32 member_idx)
{
    for (u32 m = 0u; m < arr.member_count; ++m)
    {
        if (m != member_idx && arr.member_health[m] != RaidMemberHealth::Online)
        {
            return false;
        }
    }
    // Used per-member span: array_sectors = usable_per_member * (N - 1).
    const u64 per_member = arr.array_sectors / static_cast<u64>(arr.member_count - 1u);
    if (per_member == 0u)
    {
        return false;
    }
    const u32 batch_sectors =
        (per_member < kRaidRebuildBatchSectors) ? static_cast<u32>(per_member) : kRaidRebuildBatchSectors;
    const u32 batch_bytes = batch_sectors * arr.sector_size;
    auto* buf = static_cast<u8*>(mm::KMalloc(2u * static_cast<u64>(batch_bytes)));
    if (buf == nullptr)
    {
        return false;
    }
    u8* acc = buf;
    u8* tmp = buf + batch_bytes;
    const u32 dst_handle = arr.member_handles[member_idx];

    u64 cur_lba = 0u;
    while (cur_lba < per_member)
    {
        const u64 rem = per_member - cur_lba;
        const u32 take = (rem < static_cast<u64>(batch_sectors)) ? static_cast<u32>(rem) : batch_sectors;
        const u32 take_bytes = take * arr.sector_size;
        for (u32 i = 0u; i < take_bytes; ++i)
        {
            acc[i] = 0u;
        }
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (m == member_idx)
            {
                continue;
            }
            if (BlockDeviceRead(arr.member_handles[m], cur_lba, take, tmp) != 0)
            {
                Raid5FaultMember(arr, m);
                mm::KFree(buf);
                return false;
            }
            Raid5XorInto(acc, tmp, take_bytes);
        }
        if (BlockDeviceWrite(dst_handle, cur_lba, take, acc) != 0)
        {
            ++arr.failover_count;
            mm::KFree(buf);
            return false;
        }
        cur_lba += take;
    }
    mm::KFree(buf);
    return true;
}

} // namespace

bool RaidRebuildMember(u32 array_id, u32 member_idx)
{
    if (array_id >= kRaidMaxArrays)
    {
        return false;
    }
    RaidArray& arr = g_arrays[array_id];
    RaidLockScope guard(arr.lock);
    if (!arr.active || (arr.level != RaidLevel::Raid1 && arr.level != RaidLevel::Raid5) ||
        member_idx >= arr.member_count)
    {
        return false;
    }
    const u32 dst_handle = arr.member_handles[member_idx];
    if (!BlockDeviceIsWritable(dst_handle))
    {
        return false;
    }
    // Preflight before touching member_idx's state: a rebuild that cannot
    // have a complete source must leave the array exactly as it was.
    if (arr.level == RaidLevel::Raid1)
    {
        u32 src_idx = 0u;
        if (!RaidSelectHealthySource(arr.member_health, arr.member_count, member_idx, &src_idx))
        {
            return false;
        }
    }
    else
    {
        for (u32 m = 0u; m < arr.member_count; ++m)
        {
            if (m != member_idx && arr.member_health[m] != RaidMemberHealth::Online)
            {
                return false;
            }
        }
    }

    // Rebuilding for the whole pass: I/O is excluded by arr.lock meanwhile,
    // and a failed pass leaves the member Faulted (never silently Online).
    arr.member_health[member_idx] = RaidMemberHealth::Rebuilding;
    const bool copied =
        (arr.level == RaidLevel::Raid1) ? RaidRebuildCopyRaid1(arr, member_idx) : RaidRebuildXorRaid5(arr, member_idx);
    if (!copied)
    {
        arr.member_health[member_idx] = RaidMemberHealth::Faulted;
        return false;
    }

    const i32 flush_rc = BlockDeviceFlush(dst_handle);
    if (flush_rc < 0)
    {
        arr.member_health[member_idx] = RaidMemberHealth::Faulted;
        return false;
    }
    // Unsupported is no barrier, not a fault: the copy is complete and the
    // member serves I/O again, but nothing proves it reached media, so the
    // member is recorded as not durable until a flush of it succeeds.
    arr.member_not_durable[member_idx] = (flush_rc == kBlockFlushUnsupported);
    if (flush_rc == kBlockFlushUnsupported)
        KLOG_WARN_V("drivers/raid", "rebuild complete, not durable: member has no flush support", member_idx);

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
    core::LogWith2Values(core::LogLevel::Info, "drivers/raid",
                         (arr.level == RaidLevel::Raid1) ? "RAID-1 online rebuild complete"
                                                         : "RAID-5 XOR reconstruction rebuild complete",
                         "member", member_idx, "generation", arr.generation);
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

namespace
{

bool RaidSelfTestBytesEqual(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

// RAID-5 leg of RaidSelfTest over three zeroed RAM children (32 x 512 B,
// chunk 4 -> 56 array sectors). `tx_buf` / `rx_buf` hold `io_sectors`
// sectors each. Exercises healthy write + parity scrub, degraded read,
// degraded write through all three degraded paths (RMW with a missing peer,
// reconstruct-write for a missing target, data-only for missing parity),
// refusal of an administrative Online for a stale member, and XOR rebuild.
// Returns nullptr on success, else a static failure message. Always destroys
// the array it creates.
const char* RaidSelfTestRaid5(u32 ram0, u32 ram1, u32 ram2, u8* tx_buf, u8* rx_buf, u32 io_sectors)
{
    constexpr u32 kSectorSize = 512u;
    RaidArrayConfig cfg{};
    cfg.level = RaidLevel::Raid5;
    cfg.chunk_sectors = 4u;
    cfg.member_count = 3u;
    cfg.member_handles[0] = ram0;
    cfg.member_handles[1] = ram1;
    cfg.member_handles[2] = ram2;
    const u32 id = RaidCreateArray(cfg);
    if (id == kRaidInvalidArray)
    {
        return "RAID-5 create failed";
    }
    const char* fail = nullptr;
    RaidArrayInfoDesc info{};
    const u32 bytes = io_sectors * kSectorSize;
    u32 h = kRaidInvalidBlockHandle;
    if (!RaidArrayInfo(id, &info) || info.array_sectors != 56u)
    {
        fail = "RAID-5 geometry mismatch";
    }
    else
    {
        h = info.block_handle;
    }

    // Healthy write over rows 0 and 1, read back, full-array parity scrub.
    for (u32 i = 0u; fail == nullptr && i < bytes; ++i)
    {
        tx_buf[i] = static_cast<u8>((i * 13u + 7u) & 0xFFu);
    }
    if (fail == nullptr &&
        (BlockDeviceWrite(h, 0u, io_sectors, tx_buf) != 0 || BlockDeviceRead(h, 0u, io_sectors, rx_buf) != 0 ||
         !RaidSelfTestBytesEqual(tx_buf, rx_buf, bytes)))
    {
        fail = "RAID-5 healthy write/read mismatch";
    }
    if (fail == nullptr && !RaidVerifyArrayParity(id, 0u, 56u))
    {
        fail = "RAID-5 parity scrub failed after healthy write";
    }

    // Fault member 1: data for LBA 4..7 (row 0), parity for row 1.
    if (fail == nullptr && !RaidSetMemberHealth(id, 1u, RaidMemberHealth::Faulted))
    {
        fail = "RAID-5 fault injection failed";
    }
    if (fail == nullptr &&
        (BlockDeviceRead(h, 0u, io_sectors, rx_buf) != 0 || !RaidSelfTestBytesEqual(tx_buf, rx_buf, bytes)))
    {
        fail = "RAID-5 degraded read mismatch";
    }
    for (u32 i = 0u; fail == nullptr && i < bytes; ++i)
    {
        tx_buf[i] = static_cast<u8>(0xC3u ^ ((i * 29u) & 0xFFu));
    }
    if (fail == nullptr &&
        (BlockDeviceWrite(h, 0u, io_sectors, tx_buf) != 0 || BlockDeviceRead(h, 0u, io_sectors, rx_buf) != 0 ||
         !RaidSelfTestBytesEqual(tx_buf, rx_buf, bytes)))
    {
        fail = "RAID-5 degraded write/read mismatch";
    }
    if (fail == nullptr && RaidSetMemberHealth(id, 1u, RaidMemberHealth::Online))
    {
        fail = "RAID-5 stale member accepted administrative Online";
    }

    // XOR rebuild, then everything must be Online and parity-consistent.
    if (fail == nullptr && !RaidRebuildMember(id, 1u))
    {
        fail = "RAID-5 rebuild failed";
    }
    if (fail == nullptr &&
        (!RaidArrayInfo(id, &info) || info.member_health[1] != RaidMemberHealth::Online || info.generation != 2u))
    {
        fail = "RAID-5 post-rebuild state mismatch";
    }
    if (fail == nullptr && !RaidVerifyArrayParity(id, 0u, 56u))
    {
        fail = "RAID-5 parity scrub failed after rebuild";
    }
    if (fail == nullptr &&
        (BlockDeviceRead(h, 0u, io_sectors, rx_buf) != 0 || !RaidSelfTestBytesEqual(tx_buf, rx_buf, bytes)))
    {
        fail = "RAID-5 post-rebuild read mismatch";
    }

    (void)RaidDestroyArray(id);
    return fail;
}

} // namespace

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
    const u32 ram2 = RamBlockDeviceCreate("raid_st2", kSectorSize, kMemberSectors);
    if (ram0 == kBlockHandleInvalid || ram1 == kBlockHandleInvalid || ram2 == kBlockHandleInvalid)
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
        (void)BlockDeviceDiscard(ram2, 0u, static_cast<u32>(kMemberSectors));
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
    if (BlockDeviceWrite(r1_handle, 0u, 4u, tx_buf) != 0 || BlockDeviceFlush(r1_handle) < 0)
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

    // ---- Part 3: RAID-5 parity scrub + degraded read/write + XOR rebuild ----
    if (!RaidDestroyArray(r1_id))
    {
        cleanup(kRaidInvalidArray, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: RAID-1 destroy failed\n");
        return;
    }
    (void)BlockDeviceDiscard(ram0, 0u, static_cast<u32>(kMemberSectors));
    (void)BlockDeviceDiscard(ram1, 0u, static_cast<u32>(kMemberSectors));
    (void)BlockDeviceDiscard(ram2, 0u, static_cast<u32>(kMemberSectors));
    const char* r5_fail = RaidSelfTestRaid5(ram0, ram1, ram2, tx_buf, rx_buf, kStripeIoSectors);
    if (r5_fail != nullptr)
    {
        cleanup(kRaidInvalidArray, kRaidInvalidArray);
        SerialWrite("[raid-selftest] FAIL: ");
        SerialWrite(r5_fail);
        SerialWrite("\n");
        return;
    }

    cleanup(kRaidInvalidArray, kRaidInvalidArray);
    SerialWrite("[raid-selftest] PASS (RAID-0 cross-stripe + RAID-1 failover + online rebuild + superblock CRC + "
                "RAID-5 degraded read/write + XOR rebuild + parity scrub)\n");
}

} // namespace duetos::drivers::storage
