// SPDX-License-Identifier: MIT
//
// LG-boot-memmap-aarch64 host tests:
//   U21  UEFI memory-map synthesis: usable_bytes only counts what was emitted,
//        truncation is reported (boot/uefi/mmap_synth.h)
//   B12  mmap partial failure moves the cursor past the pages that mapped
//   B13  mmap length round-up cannot wrap to 0
//   B34  nanosleep seconds*1e9 overflow saturates instead of wrapping
//   B11  sleeper-list unlink used by Wake() on a kSleeping thread; the
//        nanosleep deadline loop survives a stale wake_pending
//   U5   a dropped FDT reservation is a hard PMM init fault
//
// All headers are the exact ones the loader / aarch64 kernel compile.

#include "host_test_helper.h"

#include "../../boot/uefi/mmap_synth.h"
#include "arch/aarch64/hw/hw_pure.h"

#include <cstdint>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos::boot::uefi;
namespace hw = duetos::arch::aarch64::hw;

constexpr UINT32 kAvail = 1u;
constexpr UINT32 kRes = 2u;

// EfiConventionalMemory (7) -> available, everything else -> reserved.
UINT32 TestTypeMap(UINT32 efi_type)
{
    return efi_type == 7u ? kAvail : kRes;
}

struct Desc
{
    UINT32 type;
    UINT64 base;
    UINT64 pages;
};

std::vector<UINT8> BuildMap(const std::vector<Desc>& ds, UINTN desc_size)
{
    std::vector<UINT8> m(ds.size() * desc_size, 0);
    for (size_t i = 0; i < ds.size(); ++i)
    {
        EFI_MEMORY_DESCRIPTOR d{};
        d.Type = ds[i].type;
        d.PhysicalStart = ds[i].base;
        d.NumberOfPages = ds[i].pages;
        std::memcpy(m.data() + i * desc_size, &d, sizeof(d));
    }
    return m;
}

void TestU21_UsableCountMatchesEmitted()
{
    // Alternating types never coalesce: one entry each. 40 descriptors of
    // 10 pages each; avail ones at even index.
    std::vector<Desc> ds;
    for (UINT64 i = 0; i < 40; ++i)
    {
        ds.push_back({(i % 2 == 0) ? 7u : 0u, i * 0x100000ULL, 10});
    }
    const UINTN desc_size = 48;
    const auto map = BuildMap(ds, desc_size);

    // Roomy buffer: everything emitted, nothing truncated.
    {
        std::vector<UINT8> buf(4096, 0);
        const auto r = EmitMultibootMmapEntries(buf.data(), buf.size(), 16u, 128u, map.data(), map.size(), desc_size,
                                                TestTypeMap, kAvail);
        EXPECT_FALSE(r.truncated);
        EXPECT_TRUE(r.entry_count == 40u);
        EXPECT_TRUE(r.usable_bytes == 20ULL * 10ULL * 4096ULL);
    }

    // Tight buffer: room for exactly 6 entries (the 7th descriptor, an available one, is cut) after the tail reserve.
    {
        std::vector<UINT8> buf(16u + 6u * 24u + 128u, 0);
        const auto r = EmitMultibootMmapEntries(buf.data(), buf.size(), 16u, 128u, map.data(), map.size(), desc_size,
                                                TestTypeMap, kAvail);
        EXPECT_TRUE(r.truncated);
        EXPECT_TRUE(r.entry_count == 6u);
        // Entries 0..5 are emitted; avail ones are index 0, 2, 4.
        EXPECT_TRUE(r.usable_bytes == 3ULL * 10ULL * 4096ULL);
        EXPECT_TRUE(r.cursor == 16u + 6u * 24u);
    }
}

void TestU21_CoalescingStillCounts()
{
    std::vector<Desc> ds = {{7u, 0x100000ULL, 16}, {7u, 0x110000ULL, 16}, {0u, 0x120000ULL, 1}};
    const UINTN desc_size = 40;
    const auto map = BuildMap(ds, desc_size);
    std::vector<UINT8> buf(1024, 0);
    const auto r = EmitMultibootMmapEntries(buf.data(), buf.size(), 16u, 128u, map.data(), map.size(), desc_size,
                                            TestTypeMap, kAvail);
    EXPECT_FALSE(r.truncated);
    EXPECT_TRUE(r.entry_count == 2u);
    EXPECT_TRUE(r.usable_bytes == 32ULL * 4096ULL);
    UINT64 len0 = 0;
    std::memcpy(&len0, buf.data() + 16u + 8u, 8);
    EXPECT_TRUE(len0 == 32ULL * 4096ULL);
}

void TestB13_PageCountNeverWraps()
{
    EXPECT_TRUE(hw::MmapPageCount(0, 64) == 0);
    EXPECT_TRUE(hw::MmapPageCount(1, 64) == 1);
    EXPECT_TRUE(hw::MmapPageCount(4096, 64) == 1);
    EXPECT_TRUE(hw::MmapPageCount(4097, 64) == 2);
    EXPECT_TRUE(hw::MmapPageCount(64ULL * 4096ULL, 64) == 64);
    EXPECT_TRUE(hw::MmapPageCount(64ULL * 4096ULL + 1, 64) == 0);
    // Guard cases only: a wrapping round-up also yields 0 here, so these do
    // not tell the fixed helper from the broken one (the 64*4096+1 case and
    // the `pages == 0` contract pin in SysMmap do).
    EXPECT_TRUE(hw::MmapPageCount(~0ULL, 64) == 0);
    EXPECT_TRUE(hw::MmapPageCount(~0ULL - 4094ULL, 64) == 0);
}

void TestB12_CursorStepsPastPartialMap()
{
    EXPECT_TRUE(hw::MmapCursorAfterFailure(0x10000000ULL, 0) == 0x10000000ULL);
    EXPECT_TRUE(hw::MmapCursorAfterFailure(0x10000000ULL, 3) == 0x10003000ULL);
}

void TestB34_NanosleepSaturates()
{
    constexpr std::uint64_t kHz = 100;
    EXPECT_TRUE(hw::NanosleepTicks(0, 0, kHz) == 0);
    EXPECT_TRUE(hw::NanosleepTicks(0, 1, kHz) == 1);
    EXPECT_TRUE(hw::NanosleepTicks(0, 10000000ULL, kHz) == 1);
    EXPECT_TRUE(hw::NanosleepTicks(0, 10000001ULL, kHz) == 2);
    EXPECT_TRUE(hw::NanosleepTicks(2, 500000000ULL, kHz) == 250);
    // 20e9 s * 1e9 wraps u64; the old math produced a short sleep.
    const std::uint64_t huge = hw::NanosleepTicks(20000000000ULL, 0, kHz);
    EXPECT_TRUE(huge == 20000000000ULL * kHz);
    EXPECT_TRUE(hw::NanosleepTicks(0x7FFFFFFFFFFFFFFFULL, 999999999ULL, kHz) >= (1ULL << 62));
    // Monotonic across the saturation edge.
    EXPECT_TRUE(hw::NanosleepTicks(1000000ULL, 0, kHz) < hw::NanosleepTicks(20000000000ULL, 0, kHz));
}

struct FakeThread
{
    FakeThread* next = nullptr;
    int id = 0;
};

void TestB11_SleeperUnlink()
{
    FakeThread a{nullptr, 1}, b{nullptr, 2}, c{nullptr, 3};
    FakeThread* head = &a;
    a.next = &b;
    b.next = &c;
    EXPECT_TRUE(hw::SleeperUnlink(&head, &b));
    EXPECT_TRUE(head == &a && a.next == &c && b.next == nullptr);
    EXPECT_FALSE(hw::SleeperUnlink(&head, &b)); // already gone
    EXPECT_TRUE(hw::SleeperUnlink(&head, &a));
    EXPECT_TRUE(head == &c);
    EXPECT_TRUE(hw::SleeperUnlink(&head, &c));
    EXPECT_TRUE(head == nullptr);
    EXPECT_FALSE(hw::SleeperUnlink(&head, &c));
}

// Fake clock for SleepUntilDeadline: the first sleep returns at once (a
// consumed stale wake_pending), later ones sleep the full request.
struct FakeSleepClock
{
    std::uint64_t now = 1000;
    unsigned sleeps = 0;
    unsigned early_returns = 1;
    void Sleep(std::uint64_t n)
    {
        ++sleeps;
        if (early_returns > 0)
        {
            --early_returns;
            return;
        }
        now += n;
    }
};

void TestB11_NanosleepLoopsToDeadline()
{
    // Stale wake: one SleepTicks returns at once; the loop still reaches the deadline.
    {
        FakeSleepClock c;
        const std::uint64_t deadline = c.now + 50;
        const bool reached = hw::SleepUntilDeadline(
            deadline, [&] { return c.now; }, [&](std::uint64_t n) { c.Sleep(n); }, [] { return false; });
        EXPECT_TRUE(reached);
        EXPECT_TRUE(c.now >= deadline);
        EXPECT_TRUE(c.sleeps == 2u);
    }
    // Group exit already set: no sleep at all.
    {
        FakeSleepClock c;
        const std::uint64_t start = c.now;
        const bool reached = hw::SleepUntilDeadline(
            start + 50, [&] { return c.now; }, [&](std::uint64_t n) { c.Sleep(n); }, [] { return true; });
        EXPECT_FALSE(reached);
        EXPECT_TRUE(c.sleeps == 0u);
        EXPECT_TRUE(c.now == start);
    }
    // Group exit set by the wake that ended the first sleep: re-checked
    // before the next sleep is committed.
    {
        FakeSleepClock c;
        bool group_exit = false;
        const std::uint64_t start = c.now;
        const bool reached = hw::SleepUntilDeadline(
            start + 50, [&] { return c.now; },
            [&](std::uint64_t n)
            {
                c.Sleep(n);
                group_exit = true;
            },
            [&] { return group_exit; });
        EXPECT_FALSE(reached);
        EXPECT_TRUE(c.sleeps == 1u);
        EXPECT_TRUE(c.now < start + 50);
    }
    // Deadline already passed: returns without sleeping.
    {
        FakeSleepClock c;
        const bool reached = hw::SleepUntilDeadline(
            c.now, [&] { return c.now; }, [&](std::uint64_t n) { c.Sleep(n); }, [] { return false; });
        EXPECT_TRUE(reached);
        EXPECT_TRUE(c.sleeps == 0u);
    }
}

void TestU5_ReservationOverflowIsFault()
{
    EXPECT_TRUE(hw::ReservationTableFault(false) == nullptr);
    EXPECT_TRUE(hw::ReservationTableFault(true) != nullptr);
}

} // namespace

int main()
{
    TestU21_UsableCountMatchesEmitted();
    TestU21_CoalescingStillCounts();
    TestB13_PageCountNeverWraps();
    TestB12_CursorStepsPastPartialMap();
    TestB34_NanosleepSaturates();
    TestB11_SleeperUnlink();
    TestB11_NanosleepLoopsToDeadline();
    TestU5_ReservationOverflowIsFault();
    return duetos_host_test::finish_main("boot_memmap_aarch64_lg");
}
