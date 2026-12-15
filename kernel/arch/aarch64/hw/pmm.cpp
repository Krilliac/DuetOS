#include "arch/aarch64/hw/pmm.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/spinlock.h"
#include "core/panic.h"
#include "mm/frame_allocator.h"

/*
 * DuetOS - AArch64 physical frame allocator (see pmm.h).
 *
 * Bitmap convention: bit set = frame unavailable (allocated or reserved);
 * bits past the end of a region inside its last word are set too, so a
 * word equal to ~0 is "nothing here" for every scan.
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kBitsPerWord = 64;
constexpr u64 kFrameMask = kPageSize - 1;

struct Region
{
    u64 base;   // page aligned
    u64 frames; // > 0
    u64* bits;  // ceil(frames / 64) words
};

struct Range
{
    u64 base; // page aligned (rounded outward for reservations)
    u64 end;  // exclusive, page aligned
};

u64 SatAdd(u64 a, u64 b)
{
    const u64 s = a + b;
    return (s < a) ? ~0ULL : s;
}

/// The allocator core. Plain data; callers serialise (the live instance
/// through g_lock, the self-test instance by being single-threaded).
class FrameMap
{
  public:
    void Reset() { *this = FrameMap{}; }

    /// Add RAM [base, base+size), rounded inward to whole frames. Keeps
    /// the region list sorted and merges touching/overlapping ranges.
    bool AddRam(u64 base, u64 size)
    {
        const u64 b = SatAdd(base, kFrameMask) & ~kFrameMask;
        const u64 e = SatAdd(base, size) & ~kFrameMask;
        if (e <= b)
        {
            return true; // less than one whole frame: nothing to track
        }
        if (m_region_count >= kPmmMaxRegions)
        {
            return false;
        }
        u32 at = m_region_count;
        while (at > 0 && m_regions[at - 1].base > b)
        {
            m_regions[at] = m_regions[at - 1];
            --at;
        }
        m_regions[at] = Region{b, (e - b) / kPageSize, nullptr};
        ++m_region_count;
        // Merge pass: regions are sorted by base.
        u32 out = 0;
        for (u32 i = 1; i < m_region_count; ++i)
        {
            Region& cur = m_regions[out];
            const u64 cur_end = cur.base + cur.frames * kPageSize;
            const Region& nx = m_regions[i];
            if (nx.base <= cur_end)
            {
                const u64 nx_end = nx.base + nx.frames * kPageSize;
                if (nx_end > cur_end)
                {
                    cur.frames = (nx_end - cur.base) / kPageSize;
                }
            }
            else
            {
                m_regions[++out] = nx;
            }
        }
        m_region_count = out + 1;
        return true;
    }

    /// Reserve [base, base+size), rounded outward to whole frames.
    bool AddReserved(u64 base, u64 size)
    {
        if (size == 0)
        {
            return true;
        }
        if (m_rsv_count >= kPmmMaxReserved)
        {
            return false;
        }
        m_rsv[m_rsv_count++] = Range{base & ~kFrameMask, SatAdd(SatAdd(base, size), kFrameMask) & ~kFrameMask};
        return true;
    }

    u64 BitmapWordsNeeded() const
    {
        u64 words = 0;
        for (u32 i = 0; i < m_region_count; ++i)
        {
            words += (m_regions[i].frames + kBitsPerWord - 1) / kBitsPerWord;
        }
        return words;
    }

    /// First page-aligned PA range of `bytes` inside some region that
    /// overlaps no reserved range. 0 when none fits.
    u64 FindStorage(u64 bytes) const
    {
        for (u32 r = 0; r < m_region_count; ++r)
        {
            const u64 rend = m_regions[r].base + m_regions[r].frames * kPageSize;
            u64 cand = m_regions[r].base;
            bool moved = true;
            while (moved && SatAdd(cand, bytes) <= rend)
            {
                moved = false;
                for (u32 k = 0; k < m_rsv_count; ++k)
                {
                    if (cand < m_rsv[k].end && SatAdd(cand, bytes) > m_rsv[k].base)
                    {
                        cand = m_rsv[k].end;
                        moved = true;
                    }
                }
            }
            if (!moved && SatAdd(cand, bytes) <= rend)
            {
                return cand;
            }
        }
        return 0;
    }

    /// Hand out `storage` (BitmapWordsNeeded() words) to the regions, mark
    /// all RAM free, then every reserved frame used.
    void Build(u64* storage)
    {
        u64* p = storage;
        m_ram_frames = 0;
        for (u32 i = 0; i < m_region_count; ++i)
        {
            Region& r = m_regions[i];
            r.bits = p;
            const u64 words = (r.frames + kBitsPerWord - 1) / kBitsPerWord;
            for (u64 w = 0; w < words; ++w)
            {
                p[w] = 0;
            }
            const u64 tail = r.frames % kBitsPerWord;
            if (tail != 0)
            {
                p[words - 1] = ~0ULL << tail;
            }
            p += words;
            m_ram_frames += r.frames;
        }
        m_free_frames = m_ram_frames;
        m_reserved_frames = 0;
        for (u32 k = 0; k < m_rsv_count; ++k)
        {
            for (u32 i = 0; i < m_region_count; ++i)
            {
                u64 f = 0;
                u64 l = 0;
                if (!Clip(i, m_rsv[k].base, m_rsv[k].end, &f, &l))
                {
                    continue;
                }
                for (u64 j = f; j < l; ++j)
                {
                    if (!Test(i, j))
                    {
                        Set(i, j);
                        --m_free_frames;
                        ++m_reserved_frames;
                    }
                }
            }
        }
        m_peak_used = m_ram_frames - m_free_frames;
        m_hint_region = 0;
        m_hint_frame = 0;
    }

    PmmFreeCheck CheckFree(u64 pa, u64 count) const
    {
        if ((pa & kFrameMask) != 0 || count == 0 || count > (~0ULL - pa) / kPageSize)
        {
            return PmmFreeCheck::kMisaligned;
        }
        const u64 end = pa + count * kPageSize;
        u32 ri = 0;
        if (!FindRegion(pa, end, &ri))
        {
            return PmmFreeCheck::kNotRam;
        }
        for (u32 k = 0; k < m_rsv_count; ++k)
        {
            if (pa < m_rsv[k].end && end > m_rsv[k].base)
            {
                return PmmFreeCheck::kReserved;
            }
        }
        const u64 first = (pa - m_regions[ri].base) / kPageSize;
        for (u64 j = first; j < first + count; ++j)
        {
            if (!Test(ri, j))
            {
                return PmmFreeCheck::kNotAllocated;
            }
        }
        return PmmFreeCheck::kOk;
    }

    /// Caller ran CheckFree == kOk.
    void Free(u64 pa, u64 count)
    {
        u32 ri = 0;
        (void)FindRegion(pa, pa + count * kPageSize, &ri);
        const u64 first = (pa - m_regions[ri].base) / kPageSize;
        for (u64 j = first; j < first + count; ++j)
        {
            Clear(ri, j);
        }
        m_free_frames += count;
        if (ri < m_hint_region || (ri == m_hint_region && first < m_hint_frame))
        {
            m_hint_region = ri;
            m_hint_frame = first;
        }
    }

    /// Next-fit single frame whose whole frame lies below max_phys (0 = no
    /// limit). Returns false when none.
    bool AllocOne(u64 max_phys, u64* out_pa)
    {
        for (u32 pass = 0; pass < 2; ++pass)
        {
            for (u32 i = (pass == 0) ? m_hint_region : 0; i < m_region_count; ++i)
            {
                const u64 limit = Limit(i, max_phys);
                u64 j = (pass == 0 && i == m_hint_region) ? m_hint_frame : 0;
                while (j < limit)
                {
                    const u64 word = m_regions[i].bits[j / kBitsPerWord];
                    const u64 avail = ~word & (~0ULL << (j % kBitsPerWord));
                    if (avail == 0)
                    {
                        j = (j / kBitsPerWord + 1) * kBitsPerWord;
                        continue;
                    }
                    const u64 hit = (j / kBitsPerWord) * kBitsPerWord + static_cast<u64>(__builtin_ctzll(avail));
                    if (hit >= limit)
                    {
                        break;
                    }
                    Set(i, hit);
                    NoteUsed(1);
                    m_hint_region = i;
                    m_hint_frame = hit + 1;
                    *out_pa = m_regions[i].base + hit * kPageSize;
                    return true;
                }
            }
        }
        return false;
    }

    /// First-fit run of `count` frames inside one region, below max_phys.
    bool AllocRun(u64 count, u64 max_phys, u64* out_pa)
    {
        for (u32 i = 0; i < m_region_count; ++i)
        {
            const u64 limit = Limit(i, max_phys);
            u64 run = 0;
            u64 j = 0;
            while (j < limit)
            {
                if ((j % kBitsPerWord) == 0 && m_regions[i].bits[j / kBitsPerWord] == ~0ULL)
                {
                    run = 0;
                    j += kBitsPerWord;
                    continue;
                }
                if (Test(i, j))
                {
                    run = 0;
                }
                else if (++run == count)
                {
                    const u64 first = j + 1 - count;
                    for (u64 k = first; k <= j; ++k)
                    {
                        Set(i, k);
                    }
                    NoteUsed(count);
                    *out_pa = m_regions[i].base + first * kPageSize;
                    return true;
                }
                ++j;
            }
        }
        return false;
    }

    u32 RegionCount() const { return m_region_count; }
    u32 ReservedCount() const { return m_rsv_count; }
    u64 LowestPa() const { return (m_region_count != 0) ? m_regions[0].base : 0; }
    u64 HighestEnd() const
    {
        if (m_region_count == 0)
        {
            return 0;
        }
        const Region& r = m_regions[m_region_count - 1];
        return r.base + r.frames * kPageSize;
    }
    u64 RamFrames() const { return m_ram_frames; }
    u64 FreeFrames() const { return m_free_frames; }
    u64 FreeFramesInRange(u64 max_phys) const
    {
        if (max_phys == 0)
        {
            return m_free_frames;
        }
        u64 free_cnt = 0;
        for (u32 r = 0; r < m_region_count; ++r)
        {
            const u64 lim = Limit(r, max_phys);
            if (lim == 0 || m_regions[r].bits == nullptr)
            {
                continue;
            }
            const u64 full_words = lim / kBitsPerWord;
            for (u64 w = 0; w < full_words; ++w)
            {
                free_cnt += static_cast<u64>(__builtin_popcountll(~m_regions[r].bits[w]));
            }
            const u64 tail_bits = lim % kBitsPerWord;
            if (tail_bits != 0)
            {
                const u64 mask = (1ULL << tail_bits) - 1ULL;
                free_cnt += static_cast<u64>(__builtin_popcountll((~m_regions[r].bits[full_words]) & mask));
            }
        }
        return free_cnt;
    }
    u64 ReservedFrames() const { return m_reserved_frames; }
    u64 PeakUsed() const { return m_peak_used; }

  private:
    bool Test(u32 r, u64 j) const { return (m_regions[r].bits[j / kBitsPerWord] >> (j % kBitsPerWord)) & 1ULL; }
    void Set(u32 r, u64 j) { m_regions[r].bits[j / kBitsPerWord] |= 1ULL << (j % kBitsPerWord); }
    void Clear(u32 r, u64 j) { m_regions[r].bits[j / kBitsPerWord] &= ~(1ULL << (j % kBitsPerWord)); }

    void NoteUsed(u64 frames)
    {
        m_free_frames -= frames;
        const u64 used = m_ram_frames - m_free_frames;
        if (used > m_peak_used)
        {
            m_peak_used = used;
        }
    }

    // Frame index range of region r overlapping [base, end).
    bool Clip(u32 r, u64 base, u64 end, u64* first, u64* last) const
    {
        const u64 rb = m_regions[r].base;
        const u64 re = rb + m_regions[r].frames * kPageSize;
        const u64 b = (base > rb) ? base : rb;
        const u64 e = (end < re) ? end : re;
        if (e <= b)
        {
            return false;
        }
        *first = (b - rb) / kPageSize;
        *last = (e - rb) / kPageSize;
        return true;
    }

    bool FindRegion(u64 base, u64 end, u32* out) const
    {
        for (u32 i = 0; i < m_region_count; ++i)
        {
            const u64 rb = m_regions[i].base;
            const u64 re = rb + m_regions[i].frames * kPageSize;
            if (base >= rb && end <= re)
            {
                *out = i;
                return true;
            }
        }
        return false;
    }

    // Frames of region r whose whole frame sits below max_phys.
    u64 Limit(u32 r, u64 max_phys) const
    {
        const Region& reg = m_regions[r];
        if (max_phys == 0)
        {
            return reg.frames;
        }
        if (max_phys <= reg.base)
        {
            return 0;
        }
        const u64 lim = (max_phys - reg.base) / kPageSize;
        return (lim < reg.frames) ? lim : reg.frames;
    }

    Region m_regions[kPmmMaxRegions]{};
    u32 m_region_count = 0;
    Range m_rsv[kPmmMaxReserved]{};
    u32 m_rsv_count = 0;
    u64 m_ram_frames = 0;
    u64 m_free_frames = 0;
    u64 m_reserved_frames = 0;
    u64 m_peak_used = 0;
    u32 m_hint_region = 0;
    u64 m_hint_frame = 0;
};

FrameMap g_map;
IrqSpinLock g_lock;
u64 g_bitmap_pa = 0;
u64 g_bitmap_bytes = 0;
bool g_ready = false;

// Self-test instance and its private storage (kernel BSS).
FrameMap g_test_map;
u64 g_test_bits[64];

[[noreturn]] void InitFailed(const char* why, u64 value)
{
    core::PanicWithValue("mm/pmm-a64", why, value);
}

} // namespace

const char* PmmFreeCheckName(PmmFreeCheck c)
{
    switch (c)
    {
    case PmmFreeCheck::kOk:
        return "ok";
    case PmmFreeCheck::kMisaligned:
        return "misaligned";
    case PmmFreeCheck::kNotRam:
        return "not RAM";
    case PmmFreeCheck::kReserved:
        return "reserved";
    case PmmFreeCheck::kNotAllocated:
        return "not allocated";
    }
    return "?";
}

void PmmInit(const PlatformInfo& info, u64 kernel_pa, u64 kernel_bytes)
{
    if (g_ready)
    {
        core::Panic("mm/pmm-a64", "PmmInit called twice");
    }
    g_map.Reset();
    for (u32 i = 0; i < info.mem_count; ++i)
    {
        if (!g_map.AddRam(info.mem[i].base, info.mem[i].size))
        {
            InitFailed("too many disjoint /memory ranges", info.mem[i].base);
        }
    }
    if (g_map.RegionCount() == 0)
    {
        core::Panic("mm/pmm-a64", "no usable /memory range in the DTB");
    }
    bool ok = g_map.AddReserved(kernel_pa, kernel_bytes) && g_map.AddReserved(info.dtb_pa, info.dtb_size);
    for (u32 i = 0; ok && i < info.reserved_count; ++i)
    {
        ok = g_map.AddReserved(info.reserved[i].base, info.reserved[i].size);
    }
    if (!ok)
    {
        InitFailed("reserved-range table full", info.reserved_count);
    }
    g_bitmap_bytes = ((g_map.BitmapWordsNeeded() * sizeof(u64)) + kFrameMask) & ~kFrameMask;
    g_bitmap_pa = g_map.FindStorage(g_bitmap_bytes);
    if (g_bitmap_pa == 0 || !g_map.AddReserved(g_bitmap_pa, g_bitmap_bytes))
    {
        InitFailed("no RAM gap for the frame bitmaps (bytes)", g_bitmap_bytes);
    }
    g_map.Build(static_cast<u64*>(PhysToVirt(g_bitmap_pa)));
    g_ready = true;
}

PmmStats PmmGetStats()
{
    IrqSpinGuard guard(g_lock);
    return PmmStats{g_map.RegionCount(),    g_map.ReservedCount(), g_map.LowestPa(),
                    g_map.HighestEnd(),     g_map.RamFrames(),     g_map.FreeFrames(),
                    g_map.ReservedFrames(), g_bitmap_pa,           g_bitmap_bytes};
}

PmmFreeCheck PmmCheckFree(u64 pa, u64 count)
{
    IrqSpinGuard guard(g_lock);
    if (!g_ready)
    {
        return PmmFreeCheck::kNotRam;
    }
    return g_map.CheckFree(pa, count);
}

bool PmmSelfTest(u64 kernel_pa, u64 dtb_pa)
{
    // ---- Synthetic sparse layout on a private bitmap. -------------------
    // Unsorted input; R2 touches R0 (merged); R1 is 32 GiB above R0 with a
    // hole between; one reservation inside R0, one straddling the hole
    // below R1.
    constexpr u64 kR0 = 0x40000000ULL;   // 8 MiB  (2048 frames)
    constexpr u64 kR2 = 0x40800000ULL;   // 2 MiB  (512 frames), touches R0
    constexpr u64 kR1 = 0x900000000ULL;  // 4 MiB  (1024 frames), 36 GiB
    constexpr u64 kRsvA = 0x40100000ULL; // 64 KiB inside R0 (16 frames)
    constexpr u64 kRsvB = 0x8FFFFF000ULL;
    FrameMap& m = g_test_map;
    m.Reset();
    bool ok = m.AddRam(kR1, 4ULL << 20) && m.AddRam(kR0, 8ULL << 20) && m.AddRam(kR2, 2ULL << 20) &&
              m.AddReserved(kRsvA, 64ULL << 10) && m.AddReserved(kRsvB, 8ULL << 10); // 1 frame in R1
    ok = ok && m.RegionCount() == 2 && m.BitmapWordsNeeded() <= (sizeof(g_test_bits) / sizeof(u64));
    if (!ok)
    {
        ConsoleWrite("[pmm] selftest FAIL: synthetic layout rejected\n");
        return false;
    }
    m.Build(g_test_bits);
    const u64 want_ram = 2048 + 512 + 1024;
    const u64 want_free = want_ram - 16 - 1;
    ok = m.RamFrames() == want_ram && m.FreeFrames() == want_free && m.ReservedFrames() == 17;
    // Verdicts before any allocation.
    ok = ok && m.CheckFree(0x60000000ULL, 1) == PmmFreeCheck::kNotRam;                   // hole
    ok = ok && m.CheckFree(kR0 + (10ULL << 20) - kPageSize, 2) == PmmFreeCheck::kNotRam; // crosses into hole
    ok = ok && m.CheckFree(kRsvA + kPageSize, 1) == PmmFreeCheck::kReserved;
    ok = ok && m.CheckFree(kR1, 1) == PmmFreeCheck::kReserved;                 // straddling reservation
    ok = ok && m.CheckFree(kR1 + kPageSize, 1) == PmmFreeCheck::kNotAllocated; // free frame
    ok = ok && m.CheckFree(kR0 + 1, 1) == PmmFreeCheck::kMisaligned;
    // A contiguous run across the merged R0/R2 boundary, first fit after
    // the reservation inside R0.
    u64 run = 0;
    ok = ok && m.AllocRun(2000, 0, &run) && run == kRsvA + (64ULL << 10) && run + 2000 * kPageSize > kR2;
    if (ok)
    {
        m.Free(run, 2000);
    }
    // Drain every frame: the count must match, nothing may land in a hole
    // or a reservation, and the top frame must be the last frame of R1.
    u64 got = 0;
    u64 top = 0;
    u64 pa = 0;
    while (ok && m.AllocOne(0, &pa))
    {
        const bool in_r0r2 = pa >= kR0 && pa < kR2 + (2ULL << 20);
        const bool in_r1 = pa >= kR1 && pa < kR1 + (4ULL << 20);
        const bool in_rsv = (pa >= kRsvA && pa < kRsvA + (64ULL << 10)) || pa == kR1;
        ok = (in_r0r2 || in_r1) && !in_rsv;
        top = (pa > top) ? pa : top;
        ++got;
    }
    ok = ok && got == want_free && m.FreeFrames() == 0 && top == kR1 + (4ULL << 20) - kPageSize;
    // Max-phys limit: nothing at or above 4 GiB once everything below is used.
    ok = ok && !m.AllocOne(0x100000000ULL, &pa);
    // Free all back, then a double free must be refused.
    for (u64 f = kR0; ok && f < kR2 + (2ULL << 20); f += kPageSize)
    {
        if (m.CheckFree(f, 1) == PmmFreeCheck::kOk)
        {
            m.Free(f, 1);
        }
    }
    for (u64 f = kR1; ok && f < kR1 + (4ULL << 20); f += kPageSize)
    {
        if (m.CheckFree(f, 1) == PmmFreeCheck::kOk)
        {
            m.Free(f, 1);
        }
    }
    ok = ok && m.FreeFrames() == want_free && m.CheckFree(kR1 + kPageSize, 1) == PmmFreeCheck::kNotAllocated;
    if (!ok)
    {
        ConsoleWrite("[pmm] selftest FAIL: synthetic sparse layout (got=");
        ConsoleWriteDec(got);
        ConsoleWrite(" top=");
        ConsoleWriteHex(top);
        ConsoleWrite(")\n");
        return false;
    }
    ConsoleWrite("[pmm] selftest: sparse layout 3 ranges -> 2 regions spanning ");
    ConsoleWriteHex(m.LowestPa());
    ConsoleWrite("..");
    ConsoleWriteHex(m.HighestEnd());
    ConsoleWrite(" (no 4 GiB window): ");
    ConsoleWriteDec(got);
    ConsoleWrite("/");
    ConsoleWriteDec(want_free);
    ConsoleWrite(" frames allocatable, top frame ");
    ConsoleWriteHex(top);
    ConsoleWrite("; hole, reserved and double frees rejected\n");

    // ---- Live allocator verdicts. --------------------------------------
    const PmmStats st = PmmGetStats();
    const PmmFreeCheck k = PmmCheckFree(kernel_pa, 1);
    const PmmFreeCheck d = PmmCheckFree(dtb_pa & ~kFrameMask, 1);
    const PmmFreeCheck b = PmmCheckFree(st.bitmap_pa, 1);
    const PmmFreeCheck h = PmmCheckFree(st.highest_pa_end, 1);
    const PmmFreeCheck lo = PmmCheckFree(st.lowest_pa - kPageSize, 1);
    if (k != PmmFreeCheck::kReserved || d != PmmFreeCheck::kReserved || b != PmmFreeCheck::kReserved ||
        h != PmmFreeCheck::kNotRam || lo != PmmFreeCheck::kNotRam)
    {
        ConsoleWrite("[pmm] selftest FAIL: live verdicts kernel=");
        ConsoleWrite(PmmFreeCheckName(k));
        ConsoleWrite(" dtb=");
        ConsoleWrite(PmmFreeCheckName(d));
        ConsoleWrite(" bitmap=");
        ConsoleWrite(PmmFreeCheckName(b));
        ConsoleWrite(" above-ram=");
        ConsoleWrite(PmmFreeCheckName(h));
        ConsoleWrite("\n");
        return false;
    }
    ConsoleWrite(
        "[pmm] selftest PASS: live frees of kernel/DTB/bitmap frames -> reserved, below/above RAM -> not RAM\n");
    return true;
}

} // namespace duetos::arch::aarch64::hw

// ---------------------------------------------------------------------------
// Arch-neutral frame allocator API (mm/frame_allocator.h).
// ---------------------------------------------------------------------------
namespace duetos::mm
{

namespace hw = ::duetos::arch::aarch64::hw;

core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys)
{
    hw::IrqSpinGuard guard(hw::g_lock);
    u64 pa = 0;
    if (!hw::g_ready || !hw::g_map.AllocOne(max_phys, &pa))
    {
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    return pa;
}

core::Result<PhysAddr> AllocateFrame()
{
    return AllocateFrameInRange(0);
}

core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr max_phys)
{
    if (count == 0)
    {
        return core::Err{core::ErrorCode::InvalidArgument};
    }
    hw::IrqSpinGuard guard(hw::g_lock);
    u64 pa = 0;
    if (!hw::g_ready || !hw::g_map.AllocRun(count, max_phys, &pa))
    {
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    return pa;
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    return AllocateContiguousFramesInRange(count, 0);
}

void FreeContiguousFrames(PhysAddr base, u64 count)
{
    if (count == 0)
    {
        return;
    }
    const u64 daif = hw::g_lock.LockIrqSave();
    const hw::PmmFreeCheck c = hw::g_ready ? hw::g_map.CheckFree(base, count) : hw::PmmFreeCheck::kNotRam;
    if (c != hw::PmmFreeCheck::kOk)
    {
        hw::g_lock.UnlockIrqRestore(daif);
        hw::ConsoleWrite("[pmm] refused free: ");
        hw::ConsoleWrite(hw::PmmFreeCheckName(c));
        hw::ConsoleWrite("\n");
        core::PanicWithValue("mm/pmm-a64", "FreeFrame: frame is not an allocated RAM frame", base);
    }
    hw::g_map.Free(base, count);
    hw::g_lock.UnlockIrqRestore(daif);
}

void FreeFrame(PhysAddr frame)
{
    FreeContiguousFrames(frame, 1);
}

u64 TotalFrames()
{
    return hw::g_map.RamFrames();
}

u64 FreeFramesCount()
{
    hw::IrqSpinGuard guard(hw::g_lock);
    return hw::g_map.FreeFrames();
}

u64 FreeFramesInRange(PhysAddr max_phys)
{
    hw::IrqSpinGuard guard(hw::g_lock);
    if (!hw::g_ready)
    {
        return 0;
    }
    return hw::g_map.FreeFramesInRange(max_phys);
}

u64 PeakUsedFrames()
{
    hw::IrqSpinGuard guard(hw::g_lock);
    return hw::g_map.PeakUsed();
}

} // namespace duetos::mm
