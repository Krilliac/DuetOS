// Hosted tests for drivers-misc:pci-rescan-unlocked (lane L18), against
// kernel/drivers/pci/{pci_cycle.h, pci.cpp}:
//   1. The device-table seqcount (pci_cycle.h): a reader racing a writer
//      that rewrites the table never accepts a torn record, and a reader
//      that overlaps a writer in flight gives up after its retry budget.
//   2. PciDevice (extracted verbatim from pci.cpp) returns an absent record
//      (vendor 0xFFFF) for an index at or past the live count instead of
//      asserting: a Device Manager rescan racing a "pci" fault-domain
//      restart could zero the count between a reader's bound check and its
//      access, and that used to panic the kernel.
//   3. PciDeviceSnapshot (extracted verbatim) copies a coherent record,
//      reports an absent index, and fails closed while a cycle is in flight.
// Writer serialisation (the cycle mutex around PciEnumerate / PciTeardown /
// PciRescan / PciTryRescan) is pinned by tools/test/test-pci-cycle-lock-contract.py.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"
#include "drivers/pci/pci_cycle.h"

#include <atomic>
#include <thread>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
int g_assert_fired = 0;
u32 g_pause_calls = 0;
} // namespace

// The extracted bodies use the kernel KASSERT; record instead of aborting.
#undef KASSERT_WITH_VALUE
#define KASSERT_WITH_VALUE(cond, subsys, msg, value)                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            ++g_assert_fired;                                                                                          \
        }                                                                                                              \
    } while (0)

namespace duetos::arch
{
inline void CpuRelaxHint()
{
    ++g_pause_calls;
    std::this_thread::yield();
}
} // namespace duetos::arch

namespace duetos::drivers::pci
{
// File-local state of pci.cpp the extracted functions read.
Device g_devices[kMaxDevices] = {};
u64 g_device_count = 0;
detail::PciTableSeq g_pci_table_seq{};
constexpr u32 kPciSnapshotTries = 64u;
constexpr Device MakeAbsentDevice()
{
    Device d{};
    d.vendor_id = 0xFFFFu;
    d.device_id = 0xFFFFu;
    return d;
}
constinit const Device kAbsentDevice = MakeAbsentDevice();

#include "pcirg_pci_device.inc"
#include "pcirg_snapshot.inc"
} // namespace duetos::drivers::pci

namespace pci = duetos::drivers::pci;

namespace
{

// ---- 1. Pure seqcount: writer rewrites, readers never accept a torn copy ----
constexpr u32 kSlots = 16u;
struct Rec
{
    u64 a;
    u64 b; // always ~a in a coherent record
};
Rec g_table[kSlots] = {};
u64 g_live = 0;
pci::detail::PciTableSeq g_seq{};
std::atomic<bool> g_stop{false};

void WriterCycle(u64 tag)
{
    pci::detail::PciTableWriteBegin(g_seq);
    // Teardown: unpublish the count first, then zero the slots.
    __atomic_store_n(&g_live, 0ull, __ATOMIC_RELAXED);
    for (u32 i = 0; i < kSlots; ++i)
    {
        __atomic_store_n(&g_table[i].a, 0ull, __ATOMIC_RELAXED);
        __atomic_store_n(&g_table[i].b, 0ull, __ATOMIC_RELAXED);
    }
    // Enumerate: fill each slot, a then b, so a reader mid-write sees a != ~b.
    for (u32 i = 0; i < kSlots; ++i)
    {
        const u64 v = tag * 64u + i + 1u;
        __atomic_store_n(&g_table[i].a, v, __ATOMIC_RELAXED);
        __atomic_store_n(&g_table[i].b, ~v, __ATOMIC_RELAXED);
        __atomic_store_n(&g_live, static_cast<u64>(i + 1u), __ATOMIC_RELAXED);
    }
    pci::detail::PciTableWriteEnd(g_seq);
}

void TestSeqcountNeverTorn()
{
    WriterCycle(1);
    std::atomic<u64> accepted{0};
    std::atomic<u64> torn{0};
    std::atomic<u64> absent_after_stable{0};
    auto reader = [&](u32 seed)
    {
        u32 idx = seed;
        while (!g_stop.load(std::memory_order_relaxed))
        {
            idx = (idx * 1103515245u + 12345u) % kSlots;
            Rec copy{};
            u64 live = 0;
            const bool ok = pci::detail::PciTableSnapshot(
                g_seq, 8u,
                [&]
                {
                    live = __atomic_load_n(&g_live, __ATOMIC_RELAXED);
                    copy.a = __atomic_load_n(&g_table[idx].a, __ATOMIC_RELAXED);
                    copy.b = __atomic_load_n(&g_table[idx].b, __ATOMIC_RELAXED);
                },
                [] { std::this_thread::yield(); });
            if (!ok)
            {
                continue;
            }
            accepted.fetch_add(1);
            if (copy.b != ~copy.a || copy.a == 0u)
            {
                torn.fetch_add(1);
            }
            if (live != kSlots)
            {
                absent_after_stable.fetch_add(1);
            }
        }
    };
    std::thread r1(reader, 7u);
    std::thread r2(reader, 11u);
    for (u64 tag = 2; tag < 20000u; ++tag)
    {
        WriterCycle(tag);
    }
    g_stop.store(true);
    r1.join();
    r2.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_EQ(absent_after_stable.load(), 0u);
    EXPECT_TRUE(accepted.load() > 0u);
}

void TestSeqcountWriterInFlightFailsClosed()
{
    pci::detail::PciTableSeq s{};
    u32 copies = 0;
    u32 pauses = 0;
    pci::detail::PciTableWriteBegin(s); // writer holds the table
    const bool ok = pci::detail::PciTableSnapshot(s, 5u, [&] { ++copies; }, [&] { ++pauses; });
    EXPECT_FALSE(ok);
    EXPECT_EQ(copies, 0u); // an odd count is never even copied
    EXPECT_EQ(pauses, 5u);
    pci::detail::PciTableWriteEnd(s);
    EXPECT_TRUE(pci::detail::PciTableSnapshot(s, 5u, [&] { ++copies; }, [&] { ++pauses; }));
    EXPECT_EQ(copies, 1u);

    EXPECT_TRUE(pci::detail::PciIndexLive(3u, 4u));
    EXPECT_FALSE(pci::detail::PciIndexLive(4u, 4u));
    EXPECT_FALSE(pci::detail::PciIndexLive(0u, 0u));
}

// ---- 2/3. The real PciDevice / PciDeviceSnapshot ---------------------------
void ResetTable(u64 live)
{
    for (u64 i = 0; i < pci::kMaxDevices; ++i)
    {
        pci::g_devices[i] = pci::Device{};
    }
    for (u64 i = 0; i < live; ++i)
    {
        pci::g_devices[i].vendor_id = static_cast<u16>(0x8000u + i);
        pci::g_devices[i].device_id = static_cast<u16>(~(0x8000u + i));
        pci::g_devices[i].addr.bus = static_cast<u8>(i);
    }
    pci::g_device_count = live;
    pci::g_pci_table_seq = pci::detail::PciTableSeq{};
    g_assert_fired = 0;
    g_pause_calls = 0;
}

void TestPciDeviceStaleIndexIsAbsent()
{
    ResetTable(2);
    const pci::Device& live = pci::PciDevice(1);
    EXPECT_EQ(u32{live.vendor_id}, 0x8001u);
    EXPECT_EQ(g_assert_fired, 0);

    // A reader that sampled count=2 before a rescan zeroed it.
    pci::g_device_count = 0;
    const pci::Device& stale = pci::PciDevice(1);
    EXPECT_EQ(g_assert_fired, 0);
    EXPECT_EQ(u32{stale.vendor_id}, 0xFFFFu);
    EXPECT_EQ(u32{stale.class_code}, 0u);

    // Past the table itself is still a caller bug.
    (void)pci::PciDevice(pci::kMaxDevices);
    EXPECT_EQ(g_assert_fired, 1);
}

void TestSnapshotCopiesAndRefuses()
{
    ResetTable(3);
    pci::Device out{};
    EXPECT_TRUE(pci::PciDeviceSnapshot(2, &out));
    EXPECT_EQ(u32{out.vendor_id}, 0x8002u);
    EXPECT_EQ(u32{out.addr.bus}, 2u);

    pci::Device untouched{};
    untouched.vendor_id = 0x1234u;
    EXPECT_FALSE(pci::PciDeviceSnapshot(3, &untouched)); // past the live count
    EXPECT_EQ(u32{untouched.vendor_id}, 0x1234u);
    EXPECT_FALSE(pci::PciDeviceSnapshot(pci::kMaxDevices, &untouched));
    EXPECT_FALSE(pci::PciDeviceSnapshot(0, nullptr));

    // A cycle in flight: the snapshot spends its budget and fails closed.
    pci::detail::PciTableWriteBegin(pci::g_pci_table_seq);
    g_pause_calls = 0;
    EXPECT_FALSE(pci::PciDeviceSnapshot(0, &untouched));
    EXPECT_EQ(g_pause_calls, pci::kPciSnapshotTries);
    EXPECT_EQ(u32{untouched.vendor_id}, 0x1234u);
    pci::detail::PciTableWriteEnd(pci::g_pci_table_seq);
    EXPECT_TRUE(pci::PciDeviceSnapshot(0, &untouched));
    EXPECT_EQ(u32{untouched.vendor_id}, 0x8000u);
}

} // namespace

int main()
{
    TestSeqcountNeverTorn();
    TestSeqcountWriterInFlightFailsClosed();
    TestPciDeviceStaleIndexIsAbsent();
    TestSnapshotCopiesAndRefuses();
    return ::duetos_host_test::finish_main("test_pci_rescan_gate");
}
