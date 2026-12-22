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
//   4. PciDmaAlias (extracted verbatim) builds its bridge table from ONE
//      table generation: a full rescan completing mid-walk returns Busy
//      instead of a table mixed from two enumerations (which can drop a
//      second claimant of a bus and turn a refused topology into an alias),
//      and a full device table is logged once.
//   5. LoadRootBuses (extracted verbatim) reads the ACPI root buses at the
//      first cycle that finds the AML namespace built, and only then: boot
//      runs one PCI cycle before the ACPI tables are parsed.
// Writer serialisation (the cycle mutex around PciEnumerate / PciTeardown /
// PciRescan / PciTryRescan) is pinned by tools/test/test-pci-cycle-lock-contract.py.

#include "host_test_helper.h"

#include "acpi/aml.h"
#include "acpi/pci_roots.h"
#include "arch/x86_64/serial.h"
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

// ---- PciDmaAlias seams (section 4) ----
u64 PciDeviceCount()
{
    return __atomic_load_n(&g_device_count, __ATOMIC_ACQUIRE);
}
bool g_dma_alias_full_table_logged = false;
// Root buses read from ACPI at the first enumeration.
u8 g_root_buses[256] = {};
u32 g_root_bus_count = 0;
bool g_root_buses_complete = true;
bool g_root_buses_loaded = false;
} // namespace duetos::drivers::pci

namespace
{
int g_klog_warns = 0;
// Bridge descriptions by bdf (config space in the kernel).
duetos::drivers::pci::DmaAliasBridge g_bridge_desc[4] = {};
duetos::u32 g_bridge_desc_count = 0;
// Describe call after which the fake completes a full rescan (0 = never).
duetos::u32 g_rescan_after_describe = 0;
duetos::u32 g_describe_calls = 0;
void (*g_rescan_fn)() = nullptr;
} // namespace

#undef KLOG_WARN
#define KLOG_WARN(subsys, msg) (++g_klog_warns)

namespace duetos::drivers::pci
{
DmaAliasBridge PciDescribeDmaAliasBridge(DeviceAddress bridge)
{
    const u16 bdf = DmaAliasEncodeBdf(bridge.bus, bridge.device, bridge.function);
    DmaAliasBridge out{};
    for (u32 i = 0; i < g_bridge_desc_count; ++i)
    {
        if (g_bridge_desc[i].bdf == bdf)
        {
            out = g_bridge_desc[i];
        }
    }
    if (++g_describe_calls == g_rescan_after_describe && g_rescan_fn != nullptr)
    {
        g_rescan_fn();
    }
    return out;
}

#include "pcirg_dma_alias.inc"
} // namespace duetos::drivers::pci

// ---- LoadRootBuses seams (section 5) ----
namespace
{
bool g_namespace_ready = false;
bool g_scan_complete = true;
duetos::u32 g_root_scans = 0;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() = default;
} // namespace duetos::arch

namespace duetos::acpi
{
bool AmlNamespaceReady()
{
    return g_namespace_ready;
}
bool AcpiPciRootBuses(u8* buses, u32 cap, u32* count)
{
    ++g_root_scans;
    EXPECT_EQ(cap, 256u);
    buses[0] = 0x00u;
    buses[1] = 0x20u;
    *count = 2u;
    return g_scan_complete;
}
} // namespace duetos::acpi

namespace duetos::drivers::pci
{
#include "pcirg_load_root_buses.inc"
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
    g_stop.store(false, std::memory_order_relaxed);
    WriterCycle(1);
    std::atomic<u64> accepted{0};
    std::atomic<u64> reader_accepted[2]{0, 0};
    std::atomic<u64> torn{0};
    std::atomic<u64> absent_after_stable{0};
    std::atomic<u32> readers_ready{0};
    std::atomic<bool> go{false};
    auto reader = [&](u32 seed, u32 slot)
    {
        readers_ready.fetch_add(1u, std::memory_order_release);
        while (!go.load(std::memory_order_acquire))
        {
            std::this_thread::yield();
        }
        u32 idx = seed;
        while (!g_stop.load(std::memory_order_acquire))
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
            accepted.fetch_add(1u, std::memory_order_release);
            reader_accepted[slot].fetch_add(1u, std::memory_order_release);
            if (copy.b != ~copy.a || copy.a == 0u)
            {
                torn.fetch_add(1u, std::memory_order_relaxed);
            }
            if (live != kSlots)
            {
                absent_after_stable.fetch_add(1u, std::memory_order_relaxed);
            }
        }
    };
    std::thread r1(reader, 7u, 0u);
    std::thread r2(reader, 11u, 1u);
    while (readers_ready.load(std::memory_order_acquire) < 2u)
    {
        std::this_thread::yield();
    }
    go.store(true, std::memory_order_release);
    for (u64 tag = 2; tag < 20000u; ++tag)
    {
        WriterCycle(tag);
        if ((tag & 0x3FFu) == 0u)
        {
            std::this_thread::yield();
        }
    }
    while (reader_accepted[0].load(std::memory_order_acquire) == 0u ||
           reader_accepted[1].load(std::memory_order_acquire) == 0u)
    {
        std::this_thread::yield();
    }
    g_stop.store(true, std::memory_order_release);
    r1.join();
    r2.join();
    EXPECT_EQ(torn.load(), 0u);
    EXPECT_EQ(absent_after_stable.load(), 0u);
    EXPECT_TRUE(accepted.load() > 0u);
    EXPECT_TRUE(reader_accepted[0].load() > 0u);
    EXPECT_TRUE(reader_accepted[1].load() > 0u);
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

// ---- 4. PciDmaAlias reads one table generation -----------------------------
constexpr u16 kP1 = 0x00F0u; // 00:1e.0, PCIe-to-PCI bridge, claims bus 5
constexpr u16 kP2 = 0x00E8u; // 00:1d.0, a second function claiming bus 5
constexpr u16 kD = 0x0508u;  // 05:01.0, the device being attached
constexpr u16 kE = 0x0010u;  // 00:02.0, an endpoint a hot-add brings in

pci::Device DeviceAt(u16 bdf, u8 header_type)
{
    pci::Device d{};
    d.vendor_id = 0x8086u;
    d.device_id = 0x1234u;
    d.addr.bus = static_cast<u8>(bdf >> 8u);
    d.addr.device = static_cast<u8>((bdf >> 3u) & 0x1Fu);
    d.addr.function = static_cast<u8>(bdf & 0x7u);
    d.header_type = header_type;
    return d;
}

pci::DmaAliasBridge BridgeDesc(u16 bdf)
{
    pci::DmaAliasBridge b{};
    b.bdf = bdf;
    b.secondary_bus = 0x05u;
    b.subordinate_bus = 0x05u;
    b.class_code = pci::kDmaAliasClassBridge;
    b.subclass = pci::kDmaAliasSubclassPciToPci;
    b.kind = pci::DmaAliasBridgeKind::PcieToPci;
    return b;
}

void LoadTable(const u16* bdfs, const u8* types, u64 n)
{
    for (u64 i = 0; i < pci::kMaxDevices; ++i)
    {
        pci::g_devices[i] = pci::Device{};
    }
    for (u64 i = 0; i < n; ++i)
    {
        pci::g_devices[i] = DeviceAt(bdfs[i], types[i]);
    }
    __atomic_store_n(&pci::g_device_count, n, __ATOMIC_RELEASE);
}

// Enumeration A: P1, D, P2 (two claimants of bus 5: the resolver refuses).
void LoadEnumerationA()
{
    const u16 bdfs[] = {kP1, kD, kP2};
    const u8 types[] = {1u, 0u, 1u};
    LoadTable(bdfs, types, 3u);
}

// Enumeration B, after a hot-add: P1, E, D, P2. P2 moved to index 3, past
// the count a walker read from A.
void RescanToEnumerationB()
{
    pci::detail::PciTableWriteBegin(pci::g_pci_table_seq);
    const u16 bdfs[] = {kP1, kE, kD, kP2};
    const u8 types[] = {1u, 0u, 0u, 1u};
    LoadTable(bdfs, types, 4u);
    pci::detail::PciTableWriteEnd(pci::g_pci_table_seq);
}

void ResetAliasFakes()
{
    pci::g_pci_table_seq = pci::detail::PciTableSeq{};
    g_bridge_desc[0] = BridgeDesc(kP1);
    g_bridge_desc[1] = BridgeDesc(kP2);
    g_bridge_desc_count = 2u;
    g_rescan_after_describe = 0u;
    g_describe_calls = 0u;
    g_rescan_fn = nullptr;
    g_klog_warns = 0;
    pci::g_dma_alias_full_table_logged = false;
    pci::g_root_bus_count = 0u;
    pci::g_root_buses_complete = true;
}

pci::DeviceAddress AddrOf(u16 bdf)
{
    return pci::DeviceAddress{.bus = static_cast<u8>(bdf >> 8u),
                              .device = static_cast<u8>((bdf >> 3u) & 0x1Fu),
                              .function = static_cast<u8>(bdf & 0x7u),
                              ._pad = 0u};
}

void TestDmaAliasOneGeneration()
{
    // A stable enumeration A: P1 and P2 both claim bus 5, so D is refused.
    ResetAliasFakes();
    LoadEnumerationA();
    pci::DeviceAddress alias{};
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Untrusted);

    // The same walk with a full rescan to B completing right after P1 was
    // described: indexes 1..2 come from B (E, D) and P2 at B's index 3 is
    // never read. Mixed, the table has one claimant and D would get P1's
    // alias; one generation means Busy.
    ResetAliasFakes();
    LoadEnumerationA();
    g_rescan_after_describe = 1u;
    g_rescan_fn = &RescanToEnumerationB;
    alias = pci::DeviceAddress{};
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Busy);
    EXPECT_EQ(u32{alias.bus}, 0u); // alias_out untouched

    // B on its own is still refused (P2 is still a claimant).
    g_rescan_fn = nullptr;
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Untrusted);

    // Only P1 claims bus 5: D resolves to the alias 05:00.0.
    ResetAliasFakes();
    {
        const u16 bdfs[] = {kP1, kD};
        const u8 types[] = {1u, 0u};
        LoadTable(bdfs, types, 2u);
    }
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Alias);
    EXPECT_EQ(u32{alias.bus}, 5u);
    EXPECT_EQ(u32{alias.device}, 0u);
    EXPECT_EQ(u32{alias.function}, 0u);

    // A cycle in flight when the walk starts: Busy.
    pci::detail::PciTableWriteBegin(pci::g_pci_table_seq);
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Busy);
    pci::detail::PciTableWriteEnd(pci::g_pci_table_seq);
}

void TestDmaAliasFullTableLoggedOnce()
{
    ResetAliasFakes();
    ResetTable(pci::kMaxDevices);
    pci::DeviceAddress alias{};
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Untrusted);
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Untrusted);
    EXPECT_EQ(g_klog_warns, 1);
}

// LG-14: the root buses recorded from ACPI reach the resolver. P1 on root
// bus 0 is the only claimant of bus 5, where D sits.
void TestDmaAliasUsesRecordedRootBuses()
{
    ResetAliasFakes();
    const u16 bdfs[] = {kP1, kD};
    const u8 types[] = {1u, 0u};
    LoadTable(bdfs, types, 2u);
    pci::DeviceAddress alias{};

    // One root bus: P1 is a real bridge and D gets its alias.
    pci::g_root_buses[0] = 0x00u;
    pci::g_root_bus_count = 1u;
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Alias);

    // Bus 5 is a second root bus: P1's claim is forged.
    pci::g_root_buses[1] = 0x05u;
    pci::g_root_bus_count = 2u;
    EXPECT_TRUE(pci::PciDmaAlias(AddrOf(kD), &alias) == pci::PciDmaAliasResult::Untrusted);
}

// ---- 5. LoadRootBuses waits for the namespace, then reads it once ---------
void TestRootBusesReadOnceNamespaceExists()
{
    ResetAliasFakes();
    pci::g_root_buses_complete = false; // as pci.cpp starts
    pci::LoadRootBuses();
    EXPECT_EQ(g_root_scans, 0u);
    EXPECT_EQ(pci::g_root_bus_count, 0u);
    EXPECT_FALSE(pci::g_root_buses_complete);

    g_namespace_ready = true;
    pci::LoadRootBuses();
    EXPECT_EQ(g_root_scans, 1u);
    EXPECT_EQ(pci::g_root_bus_count, 2u);
    EXPECT_EQ(u32{pci::g_root_buses[1]}, 0x20u);
    EXPECT_TRUE(pci::g_root_buses_complete);
    EXPECT_EQ(g_klog_warns, 0);

    // A rescan, also one while the namespace is down, keeps the list.
    pci::LoadRootBuses();
    g_namespace_ready = false;
    pci::LoadRootBuses();
    EXPECT_EQ(g_root_scans, 1u);
    EXPECT_EQ(pci::g_root_bus_count, 2u);

    // An incomplete list is logged.
    pci::g_root_buses_loaded = false;
    g_namespace_ready = true;
    g_scan_complete = false;
    pci::LoadRootBuses();
    EXPECT_FALSE(pci::g_root_buses_complete);
    EXPECT_EQ(g_klog_warns, 1);
}

} // namespace

int main()
{
    TestSeqcountNeverTorn();
    TestSeqcountWriterInFlightFailsClosed();
    TestPciDeviceStaleIndexIsAbsent();
    TestSnapshotCopiesAndRefuses();
    TestDmaAliasOneGeneration();
    TestDmaAliasFullTableLoggedOnce();
    TestDmaAliasUsesRecordedRootBuses();
    TestRootBusesReadOnceNamespaceExists();
    return ::duetos_host_test::finish_main("test_pci_rescan_gate");
}
