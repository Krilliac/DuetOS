/*
 * Hosted unit tests for the Win32 per-process heap allocator.
 *
 * Covers: kernel/subsystems/win32/heap.h, kernel/subsystems/win32/heap.cpp
 *
 * Exercises the 80 MiB default-heap cap ([0x50000000, 0x55000000)), strictly
 * ascending free-list insertion, prev/next/3-way coalescing, quarantine
 * coalescing boundaries, fail-closed double-free / interior / overlap /
 * cycle / hostile-header rejection, trailing free-block merge and rollback
 * ordering on default-heap growth, zero-copy in-place realloc growth and
 * fallbacks, and extra-heap binding isolation.
 */

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/heap.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <unordered_map>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u64 kHeaderSize = 16;
constexpr u64 kPageSize = duetos::mm::kPageSize;

struct FakePage
{
    duetos::mm::PhysAddr frame = 0;
    u64 flags = 0;
    std::array<u8, kPageSize> bytes{};
};

struct FakeVm
{
    std::unordered_map<u64, FakePage> pages;
    duetos::mm::PhysAddr next_frame = 0x100000ULL;
    u64 allocated_frames = 0;
    u64 freed_frames = 0;

    // Fault injection counters (0 = disabled, >0 = fail on that 1-based op).
    u64 fail_alloc_frame_on_call = 0;
    u64 alloc_frame_calls = 0;
    u64 fail_map_on_call = 0;
    u64 map_calls = 0;
    u64 fail_read_on_call = 0;
    u64 read_calls = 0;
    u64 fail_write_on_call = 0;
    u64 write_calls = 0;

    // Quarantine overrides + recording.
    std::vector<std::pair<u64, u64>> quarantined_ranges;
    struct FreeNoticeRecord
    {
        u64 user_va;
        u64 size;
    };
    std::vector<FreeNoticeRecord> free_notices;

    void Reset()
    {
        pages.clear();
        next_frame = 0x100000ULL;
        allocated_frames = 0;
        freed_frames = 0;
        fail_alloc_frame_on_call = 0;
        alloc_frame_calls = 0;
        fail_map_on_call = 0;
        map_calls = 0;
        fail_read_on_call = 0;
        read_calls = 0;
        fail_write_on_call = 0;
        write_calls = 0;
        quarantined_ranges.clear();
        free_notices.clear();
    }

    bool IsMapped(u64 page_va) const { return pages.find(page_va) != pages.end(); }

    u64 ReadU64(u64 va) const
    {
        u64 out = 0;
        const u64 page_va = va & ~(kPageSize - 1);
        const u64 off = va & (kPageSize - 1);
        auto it = pages.find(page_va);
        if (it == pages.end() || off + sizeof(u64) > kPageSize)
            return 0;
        std::memcpy(&out, it->second.bytes.data() + off, sizeof(out));
        return out;
    }

    void WriteU64(u64 va, u64 val)
    {
        const u64 page_va = va & ~(kPageSize - 1);
        const u64 off = va & (kPageSize - 1);
        auto it = pages.find(page_va);
        if (it == pages.end() || off + sizeof(u64) > kPageSize)
            return;
        std::memcpy(it->second.bytes.data() + off, &val, sizeof(val));
    }

    void AddQuarantine(u64 user_va, u64 payload_size) { quarantined_ranges.emplace_back(user_va, payload_size); }

    void ClearQuarantine() { quarantined_ranges.clear(); }
};

FakeVm g_vm;

struct TestProcess
{
    std::unique_ptr<duetos::mm::AddressSpace> as;
    std::unique_ptr<duetos::core::Process> proc;

    TestProcess()
    {
        g_vm.Reset();
        as = std::make_unique<duetos::mm::AddressSpace>();
        proc = std::make_unique<duetos::core::Process>();
        std::memset(static_cast<void*>(as.get()), 0, sizeof(duetos::mm::AddressSpace));
        std::memset(static_cast<void*>(proc.get()), 0, sizeof(duetos::core::Process));
        proc->pid = 42;
        proc->as = as.get();
    }
};

std::vector<std::pair<u64, u64>> CollectFreeList(duetos::core::Process* proc)
{
    std::vector<std::pair<u64, u64>> nodes;
    u64 cur = proc->heap_free_head;
    for (u64 guard = 0; cur != 0 && guard < 4096; ++guard)
    {
        const u64 sz = g_vm.ReadU64(cur);
        const u64 nxt = g_vm.ReadU64(cur + sizeof(u64));
        nodes.emplace_back(cur, sz);
        cur = nxt;
    }
    return nodes;
}

std::vector<std::pair<u64, u64>> CollectFreeListFrom(u64 head)
{
    std::vector<std::pair<u64, u64>> nodes;
    u64 cur = head;
    for (u64 guard = 0; cur != 0 && guard < 4096; ++guard)
    {
        const u64 sz = g_vm.ReadU64(cur);
        const u64 nxt = g_vm.ReadU64(cur + sizeof(u64));
        nodes.emplace_back(cur, sz);
        cur = nxt;
    }
    return nodes;
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel seam definitions required by kernel/subsystems/win32/heap.cpp
// ---------------------------------------------------------------------------
namespace duetos::arch
{

SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(true) {}
SerialLineGuard::~SerialLineGuard() = default;
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}

} // namespace duetos::arch

namespace duetos::core
{

void Log(LogLevel, const char*, const char*, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() = default;

} // namespace duetos::core

namespace duetos::sched
{

void MutexLock(Mutex* m)
{
    if (m != nullptr)
        m->owner = reinterpret_cast<Task*>(1);
}

void MutexUnlock(Mutex* m)
{
    if (m != nullptr)
        m->owner = nullptr;
}

} // namespace duetos::sched

namespace duetos::mm
{

core::Result<PhysAddr> AllocateFrame()
{
    ++g_vm.alloc_frame_calls;
    if (g_vm.fail_alloc_frame_on_call != 0 && g_vm.alloc_frame_calls == g_vm.fail_alloc_frame_on_call)
        return core::Err<core::ErrorCode>(core::ErrorCode::OutOfMemory);
    const PhysAddr f = g_vm.next_frame;
    g_vm.next_frame += kPageSize;
    ++g_vm.allocated_frames;
    return f;
}

void FreeFrame(PhysAddr)
{
    ++g_vm.freed_frames;
}

bool AddressSpaceMapUserPage(AddressSpace* as, u64 virt, PhysAddr frame, u64 flags)
{
    ++g_vm.map_calls;
    if (as == nullptr || (virt & (kPageSize - 1)) != 0)
        return false;
    if (g_vm.fail_map_on_call != 0 && g_vm.map_calls == g_vm.fail_map_on_call)
        return false;
    if (g_vm.pages.find(virt) != g_vm.pages.end())
        return false;
    FakePage page{};
    page.frame = frame;
    page.flags = flags;
    g_vm.pages.emplace(virt, page);
    return true;
}

bool AddressSpaceUnmapUserPage(AddressSpace* as, u64 virt)
{
    if (as == nullptr || (virt & (kPageSize - 1)) != 0)
        return false;
    auto it = g_vm.pages.find(virt);
    if (it == g_vm.pages.end())
        return false;
    g_vm.pages.erase(it);
    ++g_vm.freed_frames;
    return true;
}

bool AddressSpaceReadUserMemory(AddressSpace* as, u64 user_va, void* kernel_dst, u64 len)
{
    ++g_vm.read_calls;
    if (as == nullptr || kernel_dst == nullptr)
        return false;
    if (g_vm.fail_read_on_call != 0 && g_vm.read_calls == g_vm.fail_read_on_call)
        return false;
    auto* dst = static_cast<u8*>(kernel_dst);
    u64 remaining = len;
    u64 va = user_va;
    while (remaining > 0)
    {
        const u64 page_va = va & ~(kPageSize - 1);
        const u64 off = va & (kPageSize - 1);
        const u64 room = kPageSize - off;
        const u64 chunk = remaining < room ? remaining : room;
        auto it = g_vm.pages.find(page_va);
        if (it == g_vm.pages.end() || (it->second.flags & kPagePresent) == 0 || (it->second.flags & kPageUser) == 0)
            return false;
        std::memcpy(dst, it->second.bytes.data() + off, chunk);
        dst += chunk;
        va += chunk;
        remaining -= chunk;
    }
    return true;
}

bool AddressSpaceWriteUserMemory(AddressSpace* as, u64 user_va, const void* kernel_src, u64 len)
{
    ++g_vm.write_calls;
    if (as == nullptr || kernel_src == nullptr)
        return false;
    if (g_vm.fail_write_on_call != 0 && g_vm.write_calls == g_vm.fail_write_on_call)
        return false;
    const auto* src = static_cast<const u8*>(kernel_src);
    u64 remaining = len;
    u64 va = user_va;
    while (remaining > 0)
    {
        const u64 page_va = va & ~(kPageSize - 1);
        const u64 off = va & (kPageSize - 1);
        const u64 room = kPageSize - off;
        const u64 chunk = remaining < room ? remaining : room;
        auto it = g_vm.pages.find(page_va);
        if (it == g_vm.pages.end() || (it->second.flags & kPagePresent) == 0 || (it->second.flags & kPageUser) == 0 ||
            (it->second.flags & kPageWritable) == 0)
        {
            return false;
        }
        std::memcpy(it->second.bytes.data() + off, src, chunk);
        src += chunk;
        va += chunk;
        remaining -= chunk;
    }
    return true;
}

} // namespace duetos::mm

namespace duetos::subsystems::win32::custom
{

void ApplySystemDefaultPolicy(core::Process*) {}

void OnHeapFree(core::Process*, u64 user_va, u64 size)
{
    g_vm.free_notices.push_back({user_va, size});
}

bool IsQuarantined(core::Process*, u64 user_va)
{
    for (const auto& entry : g_vm.quarantined_ranges)
    {
        if (user_va >= entry.first && user_va < entry.first + entry.second)
            return true;
    }
    return false;
}

} // namespace duetos::subsystems::win32::custom

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
namespace
{

using namespace duetos::win32;

void TestInitAnd80MibArenaCap()
{
    EXPECT_EQ(kWin32MaxDefaultHeapPages, 20480ULL);
    EXPECT_EQ(kWin32HeapVa + kWin32MaxDefaultHeapPages * kPageSize, duetos::core::Process::kWin32ExtraHeapArenaBase);

    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
    EXPECT_EQ(tp.proc->heap_base, kWin32HeapVa);
    EXPECT_EQ(tp.proc->heap_pages, kWin32HeapPages);
    EXPECT_EQ(tp.proc->heap_free_head, kWin32HeapVa);
    EXPECT_EQ(tp.proc->win32_heap_lock.owner, nullptr);

    // Double-init fails cleanly without disturbing existing metadata.
    EXPECT_FALSE(Win32HeapInit(tp.proc.get()));

    // Grow across multiple multi-megabyte allocations up to the full 80 MiB cap.
    std::vector<u64> ptrs;
    for (int i = 0; i < 10; ++i)
    {
        const u64 p = Win32HeapAlloc(tp.proc.get(), 7ULL * 1024ULL * 1024ULL);
        EXPECT_NE(p, 0ULL);
        EXPECT_TRUE(p >= kWin32HeapVa && p < duetos::core::Process::kWin32ExtraHeapArenaBase);
        ptrs.push_back(p);
    }

    // Consume remaining headroom right up to 20480 pages without crossing 0x55000000.
    while (tp.proc->heap_pages < kWin32MaxDefaultHeapPages)
    {
        const u64 p = Win32HeapAlloc(tp.proc.get(), 200ULL * 1024ULL);
        if (p == 0)
            break;
        EXPECT_TRUE(p < duetos::core::Process::kWin32ExtraHeapArenaBase);
        ptrs.push_back(p);
    }
    EXPECT_EQ(tp.proc->heap_pages, kWin32MaxDefaultHeapPages);
    EXPECT_FALSE(g_vm.IsMapped(duetos::core::Process::kWin32ExtraHeapArenaBase));

    // Once at 80 MiB, an allocation larger than any remaining free block fails cleanly.
    const u64 over_cap = Win32HeapAlloc(tp.proc.get(), 16ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(over_cap, 0ULL);
    EXPECT_EQ(tp.proc->heap_pages, kWin32MaxDefaultHeapPages);

    // Extra heap arena at 0x55000000 remains completely separate and functional.
    const u64 extra_h = Win32HeapExCreate(tp.proc.get(), 16);
    EXPECT_EQ(extra_h, duetos::core::Process::kWin32ExtraHeapArenaBase);

    // Freeing all default-heap blocks coalesces the entire 80 MiB back into one free block.
    for (u64 p : ptrs)
        Win32HeapFree(tp.proc.get(), p);
    const auto nodes = CollectFreeList(tp.proc.get());
    EXPECT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].first, kWin32HeapVa);
    EXPECT_EQ(nodes[0].second, kWin32MaxDefaultHeapPages * kPageSize);
    EXPECT_TRUE(Win32HeapExDestroy(tp.proc.get(), extra_h));
}

void TestAscendingOrderAndPrevNextCoalesce()
{
    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));

    const u64 a = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 c = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 d = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 e = Win32HeapAlloc(tp.proc.get(), 64); // barrier before trailing free block
    EXPECT_TRUE(a < b && b < c && c < d && d < e);

    // Free D then B (non-adjacent): free list must stay strictly ascending (B -> D -> tail).
    Win32HeapFree(tp.proc.get(), d);
    Win32HeapFree(tp.proc.get(), b);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 3u);
        EXPECT_EQ(nodes[0].first, b - kHeaderSize);
        EXPECT_EQ(nodes[1].first, d - kHeaderSize);
        EXPECT_TRUE(nodes[1].first < nodes[2].first);
    }

    // Re-acquire B and D; test prev-only coalescing (free A, then free B).
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 64), b);
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 64), d);
    Win32HeapFree(tp.proc.get(), a);
    Win32HeapFree(tp.proc.get(), b);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 2u);
        EXPECT_EQ(nodes[0].first, a - kHeaderSize);
        EXPECT_EQ(nodes[0].second, (64 + kHeaderSize) * 2);
    }
    const u64 ab = Win32HeapAlloc(tp.proc.get(), 144);
    EXPECT_EQ(ab, a);

    // Re-split into A and B, then test next-only coalescing (free C, then free B).
    Win32HeapFree(tp.proc.get(), ab);
    const u64 a2 = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b2 = Win32HeapAlloc(tp.proc.get(), 64);
    EXPECT_EQ(a2, a);
    EXPECT_EQ(b2, b);
    Win32HeapFree(tp.proc.get(), c);
    Win32HeapFree(tp.proc.get(), b2);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 2u);
        EXPECT_EQ(nodes[0].first, b2 - kHeaderSize);
        EXPECT_EQ(nodes[0].second, (64 + kHeaderSize) * 2);
    }

    // Re-acquire B and C, then test 3-way coalescing (free A, free C, then free B).
    const u64 b3 = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 c3 = Win32HeapAlloc(tp.proc.get(), 64);
    EXPECT_EQ(b3, b2);
    EXPECT_EQ(c3, c);
    Win32HeapFree(tp.proc.get(), a2);
    Win32HeapFree(tp.proc.get(), c3);
    Win32HeapFree(tp.proc.get(), b3);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 2u);
        EXPECT_EQ(nodes[0].first, a2 - kHeaderSize);
        EXPECT_EQ(nodes[0].second, (64 + kHeaderSize) * 3);
    }

    // Free remaining barrier E and D -> collapses entire heap to 1 block.
    Win32HeapFree(tp.proc.get(), d);
    Win32HeapFree(tp.proc.get(), e);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 1u);
        EXPECT_EQ(nodes[0].first, kWin32HeapVa);
        EXPECT_EQ(nodes[0].second, kWin32HeapPages * kPageSize);
    }
}

void TestQuarantinePreventsCoalesce()
{
    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));

    const u64 a = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 c = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 d = Win32HeapAlloc(tp.proc.get(), 64);
    (void)d;

    // Quarantine A, leave C unquarantined -> freeing B coalesces B+C but NOT A.
    Win32HeapFree(tp.proc.get(), a);
    g_vm.AddQuarantine(a, 64);
    Win32HeapFree(tp.proc.get(), c);
    Win32HeapFree(tp.proc.get(), b);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 3u);
        EXPECT_EQ(nodes[0].first, a - kHeaderSize);
        EXPECT_EQ(nodes[0].second, 64 + kHeaderSize);
        EXPECT_EQ(nodes[1].first, b - kHeaderSize);
        EXPECT_EQ(nodes[1].second, (64 + kHeaderSize) * 2);
    }

    // Clear quarantine and re-split; now quarantine C and leave A unquarantined.
    g_vm.ClearQuarantine();
    const u64 a_re = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b_re = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 c_re = Win32HeapAlloc(tp.proc.get(), 64);
    EXPECT_EQ(a_re, a);
    EXPECT_EQ(b_re, b);
    EXPECT_EQ(c_re, c);
    Win32HeapFree(tp.proc.get(), a_re);
    Win32HeapFree(tp.proc.get(), c_re);
    g_vm.AddQuarantine(c_re, 64);
    Win32HeapFree(tp.proc.get(), b_re);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 3u);
        EXPECT_EQ(nodes[0].first, a_re - kHeaderSize);
        EXPECT_EQ(nodes[0].second, (64 + kHeaderSize) * 2);
        EXPECT_EQ(nodes[1].first, c_re - kHeaderSize);
        EXPECT_EQ(nodes[1].second, 64 + kHeaderSize);
    }
}

void TestDoubleFreeOverlapAndHostileListsFailClosed()
{
    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));

    const u64 a = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 c = Win32HeapAlloc(tp.proc.get(), 64);
    EXPECT_TRUE(a != 0 && b != 0 && c != 0);

    // Free A and B (coalesces into [A_hdr, 160)).
    Win32HeapFree(tp.proc.get(), a);
    Win32HeapFree(tp.proc.get(), b);
    g_vm.free_notices.clear();

    // Win32HeapSize fails closed (0) on freed standalone/coalesced pointers and interior pointers.
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), a), 0ULL);
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), b), 0ULL);
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), a + 16), 0ULL);

    // Double-free of A, double-free of absorbed B, interior ptr, misaligned ptr, null, OOB.
    Win32HeapFree(tp.proc.get(), a);
    Win32HeapFree(tp.proc.get(), b);
    Win32HeapFree(tp.proc.get(), a + 16);
    Win32HeapFree(tp.proc.get(), a + 8);
    Win32HeapFree(tp.proc.get(), 0);
    Win32HeapFree(tp.proc.get(), kWin32HeapVa - 16);
    Win32HeapFree(tp.proc.get(), kWin32HeapVa + kWin32HeapPages * kPageSize);
    EXPECT_EQ(g_vm.free_notices.size(), 0u);

    // Free list remains intact: [A_hdr, 160) -> trailing free block.
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 2u);
        EXPECT_EQ(nodes[0].first, a - kHeaderSize);
        EXPECT_EQ(nodes[0].second, (64 + kHeaderSize) * 2);
    }

    // Corrupted allocated block size overlapping next free node fails closed on free.
    const u64 c_hdr = c - kHeaderSize;
    const u64 orig_c_size = g_vm.ReadU64(c_hdr);
    g_vm.WriteU64(c_hdr, orig_c_size + 16);
    Win32HeapFree(tp.proc.get(), c);
    EXPECT_EQ(g_vm.free_notices.size(), 0u);
    g_vm.WriteU64(c_hdr, orig_c_size);

    // Hostile out-of-order link (tail -> A_hdr) fails closed for alloc (>160B so
    // traversal reaches tail_hdr), free, and realloc.
    const u64 tail_hdr = g_vm.ReadU64(a - kHeaderSize + sizeof(u64));
    g_vm.WriteU64(tail_hdr + sizeof(u64), a - kHeaderSize);
    const u64 pages_before = tp.proc->heap_pages;
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 256), 0ULL);
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 512ULL * 1024ULL), 0ULL); // must NOT grow on fault!
    EXPECT_EQ(tp.proc->heap_pages, pages_before);
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), c, 256), 0ULL);
    Win32HeapFree(tp.proc.get(), c);
    EXPECT_EQ(g_vm.free_notices.size(), 0u);

    // Hostile self-loop and overlapping next pointer both fail closed.
    g_vm.WriteU64(tail_hdr + sizeof(u64), tail_hdr);
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 256), 0ULL);
    g_vm.WriteU64(tail_hdr + sizeof(u64), 0);
    g_vm.WriteU64(a - kHeaderSize + sizeof(u64), a - kHeaderSize + 32); // overlaps [a_hdr, a_hdr + 160)
    EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 32), 0ULL);
}

void TestGrowMergesTrailingFreeAndRollbackOrdering()
{
    // Case 1: trailing unquarantined free block at old_end merges with grow_bytes.
    {
        TestProcess tp;
        EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
        const u64 total_initial = kWin32HeapPages * kPageSize;
        const u64 filler_req = total_initial - 1024;
        const u64 filler = Win32HeapAlloc(tp.proc.get(), filler_req);
        EXPECT_NE(filler, 0ULL);

        const auto before_nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(before_nodes.size(), 1u);
        const u64 last_free_hdr = before_nodes[0].first;
        const u64 last_free_sz = before_nodes[0].second;
        EXPECT_EQ(last_free_hdr + last_free_sz, kWin32HeapVa + total_initial);

        // Request 8 KiB -> exhausts initial 256 KiB, grows by 64 pages, merges into last_free_hdr!
        const u64 grown = Win32HeapAlloc(tp.proc.get(), 8192);
        EXPECT_EQ(grown, last_free_hdr + kHeaderSize);
        EXPECT_EQ(tp.proc->heap_pages, kWin32HeapPages + kWin32DefaultHeapGrowStepPages);

        const auto after_nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(after_nodes.size(), 1u);
        EXPECT_EQ(after_nodes[0].first, last_free_hdr + (8192 + kHeaderSize));
        EXPECT_EQ(after_nodes[0].first + after_nodes[0].second, kWin32HeapVa + tp.proc->heap_pages * kPageSize);
    }

    // Case 2: trailing QUARANTINED free block at old_end must NOT merge; tail appends after it.
    {
        TestProcess tp;
        EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
        const u64 old_end = kWin32HeapVa + kWin32HeapPages * kPageSize;
        const u64 filler = Win32HeapAlloc(tp.proc.get(), kWin32HeapPages * kPageSize - 1024);
        EXPECT_NE(filler, 0ULL);

        const auto before_nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(before_nodes.size(), 1u);
        const u64 last_free_hdr = before_nodes[0].first;
        g_vm.AddQuarantine(last_free_hdr + kHeaderSize, before_nodes[0].second - kHeaderSize);

        const u64 grown = Win32HeapAlloc(tp.proc.get(), 8192);
        EXPECT_EQ(grown, old_end + kHeaderSize);

        const auto after_nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(after_nodes.size(), 2u);
        EXPECT_EQ(after_nodes[0].first, last_free_hdr);
        EXPECT_EQ(after_nodes[1].first, old_end + 8192 + kHeaderSize);
    }

    // Case 3: exact-fit consumption of entire initial arena (*free_head == 0) then grow.
    {
        TestProcess tp;
        EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
        const u64 old_end = kWin32HeapVa + kWin32HeapPages * kPageSize;
        const u64 full = Win32HeapAlloc(tp.proc.get(), kWin32HeapPages * kPageSize - kHeaderSize);
        EXPECT_EQ(full, kWin32HeapVa + kHeaderSize);
        EXPECT_EQ(tp.proc->heap_free_head, 0ULL);

        const u64 next = Win32HeapAlloc(tp.proc.get(), 4096);
        EXPECT_EQ(next, old_end + kHeaderSize);
        EXPECT_EQ(tp.proc->heap_free_head, old_end + 4096 + kHeaderSize);
    }

    // Case 4: MapHeapPages OOM mid-way and WriteHeapU64 failure rollback leave zero leaked pages.
    {
        TestProcess tp;
        EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
        const u64 old_end = kWin32HeapVa + kWin32HeapPages * kPageSize;
        const u64 a = Win32HeapAlloc(tp.proc.get(), 1024);
        const u64 b = Win32HeapAlloc(tp.proc.get(), kWin32HeapPages * kPageSize - 2048);
        EXPECT_TRUE(a != 0 && b != 0);
        Win32HeapFree(tp.proc.get(), a);

        // Fail AllocateFrame on the 5th page of growth -> first 4 pages must be unmapped.
        g_vm.fail_alloc_frame_on_call = g_vm.alloc_frame_calls + 5;
        const u64 head_before = tp.proc->heap_free_head;
        const auto nodes_before = CollectFreeList(tp.proc.get());
        EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 8192), 0ULL);
        g_vm.fail_alloc_frame_on_call = 0;
        EXPECT_EQ(tp.proc->heap_pages, kWin32HeapPages);
        EXPECT_EQ(tp.proc->heap_free_head, head_before);
        EXPECT_FALSE(g_vm.IsMapped(old_end));
        EXPECT_EQ(CollectFreeList(tp.proc.get()).size(), nodes_before.size());

        // Fail WriteHeapU64 during the last_prev->next commit write -> must restore last_free size and unmap!
        const u64 last_hdr = nodes_before.back().first;
        const u64 last_sz_before = nodes_before.back().second;
        // Inject failure on the 4th WriteHeapU64 inside TryGrowDefaultHeapLocked:
        // (1) tail size, (2) tail next, (3) last_free size, (4) last_prev->next.
        // First, HeapAllocLocked does 0 writes on Exhausted; TryGrowDefaultHeapLocked writes 4 times.
        g_vm.fail_write_on_call = g_vm.write_calls + 4;
        EXPECT_EQ(Win32HeapAlloc(tp.proc.get(), 8192), 0ULL);
        g_vm.fail_write_on_call = 0;
        EXPECT_EQ(tp.proc->heap_pages, kWin32HeapPages);
        EXPECT_EQ(tp.proc->heap_free_head, head_before);
        EXPECT_FALSE(g_vm.IsMapped(old_end));
        EXPECT_EQ(g_vm.ReadU64(last_hdr), last_sz_before);
        EXPECT_EQ(g_vm.ReadU64(nodes_before[0].first + sizeof(u64)), last_hdr);
    }

    // Case 5: Near 80 MiB cap, trailing free block at old_end merges with remaining pages
    // to satisfy an allocation larger than the remaining unmapped pages alone.
    {
        TestProcess tp;
        EXPECT_TRUE(Win32HeapInit(tp.proc.get()));
        // big1 consumes exactly 20352 pages (free_head == 0). big2 grows by 64 pages to 20416
        // and leaves an exact 32 KiB (8-page) trailing free block at old_end.
        const u64 big1 = Win32HeapAlloc(tp.proc.get(), (20352ULL * kPageSize) - kHeaderSize);
        const u64 big2 = Win32HeapAlloc(tp.proc.get(), (56ULL * kPageSize) - kHeaderSize);
        EXPECT_NE(big1, 0ULL);
        EXPECT_NE(big2, 0ULL);
        EXPECT_EQ(tp.proc->heap_pages, 20416ULL);
        // Remaining cap is 64 pages (256 KiB), plus 32 KiB trailing free block = 288 KiB.
        // Request 270 KiB: impossible without merging trailing free block + remaining 64 pages!
        const u64 bridged = Win32HeapAlloc(tp.proc.get(), 270ULL * 1024ULL);
        EXPECT_NE(bridged, 0ULL);
        EXPECT_EQ(tp.proc->heap_pages, kWin32MaxDefaultHeapPages);
    }
}

void TestReallocInPlaceAndFallback()
{
    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));

    // Allocate A (64), B (256), C (64) with trailing free space kept behind C.
    const u64 a = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 b = Win32HeapAlloc(tp.proc.get(), 256);
    const u64 c = Win32HeapAlloc(tp.proc.get(), 64);
    EXPECT_TRUE(a != 0 && b != 0 && c != 0);

    // Stamp recognizable payload into A.
    for (u64 i = 0; i < 64; i += 8)
        g_vm.WriteU64(a + i, 0xCAFE0000ULL + i);

    // Shrink / equal returns same pointer.
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), a, 32), a);
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), a, 64), a);

    // Free B so an unquarantined free block sits immediately after A.
    Win32HeapFree(tp.proc.get(), b);
    g_vm.free_notices.clear();

    // Grow A 64 -> 128 in place with split (zero copy, no free notice!).
    const u64 a_grown = Win32HeapRealloc(tp.proc.get(), a, 128);
    EXPECT_EQ(a_grown, a);
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), a_grown), 128ULL);
    EXPECT_EQ(g_vm.free_notices.size(), 0u);
    for (u64 i = 0; i < 64; i += 8)
        EXPECT_EQ(g_vm.ReadU64(a_grown + i), 0xCAFE0000ULL + i);

    // Remaining part of B should be at (a - 16) + 144 with size (272 - 64) = 208.
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 2u);
        EXPECT_EQ(nodes[0].first, (a - kHeaderSize) + (128 + kHeaderSize));
        EXPECT_EQ(nodes[0].second, 208ULL);
    }

    // Grow A again to consume the entire remaining 208-byte adjacent free block (leftover < 32 -> whole block).
    // Current block is 144 bytes + 208 bytes = 352 bytes (payload 336). Grow to 320 -> leftover = 16 < 32.
    const u64 a_full = Win32HeapRealloc(tp.proc.get(), a_grown, 320);
    EXPECT_EQ(a_full, a);
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), a_full), 336ULL);
    for (u64 i = 0; i < 64; i += 8)
        EXPECT_EQ(g_vm.ReadU64(a_full + i), 0xCAFE0000ULL + i);
    {
        const auto nodes = CollectFreeList(tp.proc.get());
        EXPECT_EQ(nodes.size(), 1u);
        EXPECT_TRUE(nodes[0].first > c);
    }

    // Next block is allocated C, so growing past 336 must relocate + copy + free A.
    const u64 a_moved = Win32HeapRealloc(tp.proc.get(), a_full, 512);
    EXPECT_NE(a_moved, 0ULL);
    EXPECT_NE(a_moved, a_full);
    EXPECT_EQ(Win32HeapSize(tp.proc.get(), a_moved), 512ULL);
    for (u64 i = 0; i < 64; i += 8)
        EXPECT_EQ(g_vm.ReadU64(a_moved + i), 0xCAFE0000ULL + i);

    // Quarantine on adjacent free block blocks in-place growth and triggers copy+free fallback.
    const u64 d = Win32HeapAlloc(tp.proc.get(), 64);
    const u64 e = Win32HeapAlloc(tp.proc.get(), 256);
    const u64 f = Win32HeapAlloc(tp.proc.get(), 64);
    (void)f;
    g_vm.WriteU64(d, 0x1122334455667788ULL);
    Win32HeapFree(tp.proc.get(), e);
    g_vm.AddQuarantine(e, 256);
    const u64 d_moved = Win32HeapRealloc(tp.proc.get(), d, 128);
    EXPECT_NE(d_moved, 0ULL);
    EXPECT_NE(d_moved, d);
    EXPECT_EQ(g_vm.ReadU64(d_moved), 0x1122334455667788ULL);
    g_vm.ClearQuarantine();

    // Realloc on an already-freed pointer must fail closed (0).
    Win32HeapFree(tp.proc.get(), d_moved);
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), d_moved, 256), 0ULL);

    // realloc(0, size) allocates; realloc(ptr, 0) frees and returns 0.
    const u64 g = Win32HeapRealloc(tp.proc.get(), 0, 48);
    EXPECT_NE(g, 0ULL);
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), g, 0), 0ULL);
    EXPECT_EQ(Win32HeapRealloc(tp.proc.get(), g, 96), 0ULL); // already freed -> fails closed
}

void TestExtraHeapBindingCoalesceAndInPlaceRealloc()
{
    TestProcess tp;
    EXPECT_TRUE(Win32HeapInit(tp.proc.get()));

    const u64 ex = Win32HeapExCreate(tp.proc.get(), 2); // 8 KiB fixed extra heap
    EXPECT_EQ(ex, duetos::core::Process::kWin32ExtraHeapArenaBase);
    Win32HeapBinding b{};
    EXPECT_TRUE(Win32HeapResolveHandle(tp.proc.get(), ex, &b));

    const u64 p1 = Win32HeapAllocOnBinding(tp.proc.get(), b, 256);
    const u64 p2 = Win32HeapAllocOnBinding(tp.proc.get(), b, 512);
    const u64 p3 = Win32HeapAllocOnBinding(tp.proc.get(), b, 256);
    EXPECT_TRUE(p1 >= ex && p2 > p1 && p3 > p2);

    // Extra heap cannot grow past 2 pages.
    EXPECT_EQ(Win32HeapAllocOnBinding(tp.proc.get(), b, 16384), 0ULL);

    // In-place realloc on extra heap works.
    g_vm.WriteU64(p1, 0xDEADBEEFCAFEBABEULL);
    Win32HeapFreeOnBinding(tp.proc.get(), b, p2);
    const u64 p1_grown = Win32HeapReallocOnBinding(tp.proc.get(), b, p1, 512);
    EXPECT_EQ(p1_grown, p1);
    EXPECT_EQ(g_vm.ReadU64(p1_grown), 0xDEADBEEFCAFEBABEULL);
    EXPECT_EQ(Win32HeapSizeOnBinding(tp.proc.get(), b, p1_grown), 512ULL);

    // Freeing all blocks on extra heap coalesces back to 8 KiB.
    Win32HeapFreeOnBinding(tp.proc.get(), b, p1_grown);
    Win32HeapFreeOnBinding(tp.proc.get(), b, p3);
    const auto ex_nodes = CollectFreeListFrom(tp.proc->extra_heaps[0].free_head);
    EXPECT_EQ(ex_nodes.size(), 1u);
    EXPECT_EQ(ex_nodes[0].first, ex);
    EXPECT_EQ(ex_nodes[0].second, 2 * kPageSize);

    // Destroy + recreate invalidates old binding via generation check.
    EXPECT_TRUE(Win32HeapExDestroy(tp.proc.get(), ex));
    const u64 ex2 = Win32HeapExCreate(tp.proc.get(), 2);
    EXPECT_EQ(ex2, ex);
    EXPECT_EQ(Win32HeapAllocOnBinding(tp.proc.get(), b, 64), 0ULL);
    EXPECT_TRUE(Win32HeapExDestroy(tp.proc.get(), ex2));
}

} // namespace

int main()
{
    TestInitAnd80MibArenaCap();
    TestAscendingOrderAndPrevNextCoalesce();
    TestQuarantinePreventsCoalesce();
    TestDoubleFreeOverlapAndHostileListsFailClosed();
    TestGrowMergesTrailingFreeAndRollbackOrdering();
    TestReallocInPlaceAndFallback();
    TestExtraHeapBindingCoalesceAndInPlaceRealloc();
    return duetos_host_test::finish_main("win32_heap_coalesce");
}
