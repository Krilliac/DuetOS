// Hosted tests for DP-20 per-device DMA domains in the network drivers:
// e1000 (net.cpp), Intel igb/igc/i219 scaffold (intel_wired.cpp), Realtek
// RTL8125 (rtl8125.cpp), AMD PCnet (pcnet.cpp) and virtio-net packet buffers
// (virtio_net.cpp over virtio_queue.cpp's VirtioDmaAllocPage).
//
// Each driver's real DMA staging + release functions are extracted verbatim
// (host_kernel_function, see dma_strict_network.cmake) and run against the
// real kernel/mm/dma.cpp registry with a recording fake IOMMU behind the
// mm::DmaIommuOps seam and a fake frame pool, so every map, unmap, detach and
// frame free is observable. Per driver it checks:
//   - isolated bind: every address the driver hands the device (descriptor
//     buffer pointers, ring bases, init block) is inside a range registered
//     for that device AND mapped in its fake-IOMMU domain; an unregistered
//     page is not (negative control); release leaves zero mapped pages, zero
//     used frames and a destroyed domain;
//   - no IOMMU: bookkeeping only, release frees the registry slot;
//   - attach failure refuses the bind with nothing allocated or mapped;
//   - a map failure at every position rolls back to a balanced state;
//   - a detach failure quarantines the BDF so the next bind is refused.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/net/intel_wired.h"
#include "drivers/net/pcnet.h"
#include "drivers/net/rtl8125_contract.h"
#include "drivers/virtio/virtio_net.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <utility>

using namespace duetos;
using duetos::core::ErrorCode;

// ---- Kernel stand-ins: fake frame pool, log/panic sinks -------------------

namespace
{
constexpr u32 kPoolPages = 4096;                     // RTL8125 needs 2 x 4 MiB of packet buffers
constexpr u64 kPoolBasePhys = 0x0000000040000000ULL; // below 4 GiB (Dma32 + 32-bit descriptors)
alignas(4096) u8 g_pool[kPoolPages][4096];
bool g_page_used[kPoolPages];
} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr)
{
    for (u32 i = 0; i + count <= kPoolPages; ++i)
    {
        bool free_run = true;
        for (u64 k = 0; k < count && free_run; ++k)
            free_run = !g_page_used[i + k];
        if (!free_run)
            continue;
        for (u64 k = 0; k < count; ++k)
            g_page_used[i + k] = true;
        return kPoolBasePhys + u64(i) * 4096ULL;
    }
    return core::Err{ErrorCode::OutOfMemory};
}
void FreeContiguousFrames(PhysAddr base, u64 count)
{
    const u64 first = (base - kPoolBasePhys) / 4096ULL;
    for (u64 k = 0; k < count; ++k)
    {
        if (!g_page_used[first + k])
            std::abort(); // double free
        g_page_used[first + k] = false;
    }
}
core::Result<PhysAddr> AllocateFrame()
{
    return AllocateContiguousFramesInRange(1, 0);
}
void FreeFrame(PhysAddr frame)
{
    FreeContiguousFrames(frame, 1);
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBasePhys || phys >= kPoolBasePhys + u64(kPoolPages) * 4096ULL)
        std::abort();
    const u64 off = phys - kPoolBasePhys;
    return &g_pool[off / 4096ULL][off % 4096ULL];
}
const char* ZoneName(Zone)
{
    return "zone";
}
u64 FreeFramesInRange(PhysAddr)
{
    return 0;
}
} // namespace duetos::mm

// ---- Recording fake IOMMU ----------------------------------------------------

namespace
{
struct FakeIommu
{
    u32 attaches = 0;
    u32 detaches = 0;
    u32 maps = 0;   // successful map calls
    u32 unmaps = 0; // successful unmap calls
    // Unmaps of a range none of whose pages was mapped: DmaMapRange's rollback
    // after a refused map (the map may have written PTEs before failing).
    u32 rollbacks = 0;
    u32 map_calls = 0;
    u16 next_domain = 3;
    u16 last_bdf = 0;
    const char* last_tag = nullptr;
    std::set<std::pair<u16, u64>> mapped_pages; // (domain, page)
    bool fail_attach = false;
    u32 fail_map_call = 0; // 1-based map call that fails; 0 = never
    bool fail_detach = false;
};
FakeIommu g_iommu;

core::Result<u16> FakeAttach(u16, u8 bus, u8 dev, u8 func, const char* tag)
{
    if (g_iommu.fail_attach)
        return core::Err{ErrorCode::OutOfMemory};
    ++g_iommu.attaches;
    g_iommu.last_bdf = static_cast<u16>((bus << 8) | (dev << 3) | func);
    g_iommu.last_tag = tag;
    return g_iommu.next_domain++;
}
core::Result<void> FakeMap(u16 domain, mm::PhysAddr phys, u64 bytes, bool)
{
    ++g_iommu.map_calls;
    if (g_iommu.map_calls == g_iommu.fail_map_call)
        return core::Err{ErrorCode::OutOfMemory};
    if ((phys & 0xFFFu) != 0 || (bytes & 0xFFFu) != 0)
        std::abort(); // the seam promises page-aligned spans
    for (u64 p = phys; p < phys + bytes; p += 4096)
        g_iommu.mapped_pages.insert({domain, p});
    ++g_iommu.maps;
    return {};
}
core::Result<void> FakeUnmap(u16 domain, mm::PhysAddr phys, u64 bytes)
{
    bool any_mapped = false;
    for (u64 p = phys; p < phys + bytes; p += 4096)
        any_mapped = (g_iommu.mapped_pages.erase({domain, p}) != 0) || any_mapped;
    if (any_mapped)
        ++g_iommu.unmaps;
    else
        ++g_iommu.rollbacks;
    return {};
}
core::Result<void> FakeDetach(u16)
{
    if (g_iommu.fail_detach)
        return core::Err{ErrorCode::IoError};
    ++g_iommu.detaches;
    return {};
}
constinit const mm::DmaIommuOps kFakeOps = {&FakeAttach, &FakeMap, &FakeUnmap, &FakeDetach};

void ResetAll(bool with_ops)
{
    mm::DmaResetForHostTest();
    g_iommu = FakeIommu{};
    std::memset(g_page_used, 0, sizeof(g_page_used));
    mm::DmaSetIommuOps(with_ops ? &kFakeOps : nullptr);
}

u32 PoolPagesUsed()
{
    u32 n = 0;
    for (u32 i = 0; i < kPoolPages; ++i)
        n += g_page_used[i] ? 1u : 0u;
    return n;
}

// The device can reach [phys, phys+bytes): registered in the mm registry AND,
// for an isolated device, every page mapped in its fake-IOMMU domain.
bool Reachable(const mm::DmaDevice& dev, u64 phys, u64 bytes)
{
    if (!mm::DmaRangeIsMapped(dev, phys, bytes))
        return false;
    if (!mm::DmaDeviceIsolated(dev))
        return true;
    for (u64 p = phys & ~0xFFFULL; p < phys + bytes; p += 4096)
    {
        if (g_iommu.mapped_pages.count({dev.domain_id, p}) == 0)
            return false;
    }
    return true;
}

u16 Bdf(u8 bus, u8 dev, u8 func)
{
    return static_cast<u16>((bus << 8) | (dev << 3) | func);
}
} // namespace

// ---- Driver contexts + the verbatim driver functions -------------------------
// Each context declares only the fields the extracted functions touch, with the
// driver's own names and types (layouts pinned by dma_strict_network.cmake).

namespace duetos::drivers::net::pcnet_t
{
namespace contract = ::duetos::drivers::net::pcnet_contract;
constexpr u32 kRingLog2 = 3;
struct NicInfo
{
    u8 mac[6];
};
struct PcnetCtx
{
    pci::DeviceAddress pci_address;
    bool dma_armed;
    bool dma_published;
    mm::DmaDevice* dma_device;
    mm::DmaBuffer init_dma;
    mm::DmaBuffer rx_ring_dma;
    mm::DmaBuffer tx_ring_dma;
    mm::DmaBuffer rx_buf_dma;
    mm::DmaBuffer tx_buf_dma;
    contract::PcnetInitBlock* init_block;
    contract::PcnetDescriptor* rx_ring;
    contract::PcnetDescriptor* tx_ring;
    u8* rx_buffers;
    u8* tx_buffers;
};
#include "dsn_pcnet_dma_fits32.inc"
#include "dsn_pcnet_alloc.inc"
#include "dsn_pcnet_free.inc"
} // namespace duetos::drivers::net::pcnet_t

namespace duetos::drivers::net::e1000_t
{
constexpr u32 kE1000RxRingSlots = 256;
constexpr u32 kE1000TxRingSlots = 256;
constexpr u32 kE1000RxBufBytes = 2048;
struct alignas(16) E1000RxDesc
{
    u64 addr;
    u16 length;
    u16 checksum;
    u8 status;
    u8 errors;
    u16 special;
};
struct alignas(16) E1000TxDesc
{
    u64 addr;
    u16 length;
    u8 cso;
    u8 cmd;
    u8 sta;
    u8 css;
    u16 special;
};
struct E1000Ctx
{
    pci::DeviceAddress pci_address;
    bool dma_armed;
    mm::DmaDevice* dma_device;
    mm::DmaBuffer rx_ring_dma;
    E1000RxDesc* rx_ring;
    mm::DmaBuffer rx_buf_dma;
    u8* rx_buf_base_virt;
    mm::DmaBuffer tx_ring_dma;
    E1000TxDesc* tx_ring;
    mm::DmaBuffer tx_buf_dma;
    u8* tx_buf_base_virt;
};
#include "dsn_e1000_alloc.inc"
#include "dsn_e1000_free.inc"
} // namespace duetos::drivers::net::e1000_t

namespace duetos::drivers::net::intel_t
{
using namespace intel_wired_contract;
struct IntelWiredCtx
{
    pci::DeviceAddress address{};
    mm::DmaDevice* dma_device = nullptr;
    mm::DmaBuffer rx_ring_dma{};
    mm::DmaBuffer tx_ring_dma{};
    mm::DmaBuffer rx_buf_dma{};
    mm::DmaBuffer tx_buf_dma{};
    AdvRxDesc* rx_ring = nullptr;
    AdvTxDesc* tx_ring = nullptr;
};
#include "dsn_intel_alloc.inc"
#include "dsn_intel_release.inc"
} // namespace duetos::drivers::net::intel_t

namespace duetos::drivers::net::rtl_t
{
using namespace rtl8125::contract;
struct Descriptor
{
    u32 options1;
    u32 options2;
    u64 address;
};
struct Context
{
    pci::DeviceAddress address{};
    mm::DmaDevice* dma_device = nullptr;
    mm::DmaBuffer rx_ring_dma{};
    mm::DmaBuffer tx_ring_dma{};
    mm::DmaBuffer rx_buf_dma{};
    mm::DmaBuffer tx_buf_dma{};
    Descriptor* rx_ring = nullptr;
    Descriptor* tx_ring = nullptr;
    u8* rx_buffers = nullptr;
    u8* tx_buffers = nullptr;
};
#include "dsn_rtl_alloc.inc"
#include "dsn_rtl_release.inc"
} // namespace duetos::drivers::net::rtl_t

// virtio_queue.cpp's page helpers (verbatim) back VirtioDmaAllocPage /
// VirtioDmaFreePage / VirtioQueueTeardown exactly as in the kernel.
namespace duetos::drivers::virtio
{
namespace
{
#include "dsn_vq_alloc_zero.inc"
#include "dsn_vq_free_zero.inc"
} // namespace
#include "dsn_vq_alloc_page.inc"
#include "dsn_vq_free_page.inc"
#include "dsn_vq_teardown.inc"

namespace vnet_t
{
namespace contract = virtio_net_contract;
constexpr u32 kRxBuffersPerFrame = static_cast<u32>(mm::kPageSize / contract::kRxBufferBytes);
constexpr u32 kRxFrames = contract::kRxSlots / kRxBuffersPerFrame;
struct NetState
{
    VirtioPciLayout layout;
    VirtioQueue txq;
    VirtioQueue rxq;
    bool dma_armed;
    bool dma_published;
    mm::DmaBuffer tx_dma;
    mm::DmaBuffer rx_dma;
    mm::PhysAddr rx_buffer_phys[contract::kRxSlots];
    u8* rx_buffer_virt[contract::kRxSlots];
};
#include "dsn_vnet_alloc.inc"
#include "dsn_vnet_free.inc"
} // namespace vnet_t
} // namespace duetos::drivers::virtio

// ---- Scenario runner ---------------------------------------------------------

namespace
{

// One driver under test. `make` builds a fresh context (for virtio-net it also
// attaches, as VirtioPciProbe does); `alloc` is the driver's staging function;
// `release` its teardown; `dev` the context's DmaDevice; `check` asserts every
// device-visible address of a staged context is Reachable.
template <typename Ctx> struct DriverUnderTest
{
    const char* tag;
    u16 bdf;
    u32 ranges;           // buffers mapped by a successful `alloc`
    bool attach_in_alloc; // false: the transport attached before `alloc`
    Ctx (*make)();
    bool (*alloc)(Ctx&);
    void (*release)(Ctx&);
    mm::DmaDevice* (*dev)(Ctx&);
    void (*check)(Ctx&, const mm::DmaDevice&);
};

void ExpectBalanced(const char* what, u32 expected_detaches)
{
    if (!g_iommu.mapped_pages.empty() || PoolPagesUsed() != 0 || g_iommu.unmaps != g_iommu.maps ||
        g_iommu.detaches != expected_detaches)
        std::printf("  [%s] mapped=%zu used=%u maps=%u unmaps=%u detaches=%u\n", what, g_iommu.mapped_pages.size(),
                    PoolPagesUsed(), g_iommu.maps, g_iommu.unmaps, g_iommu.detaches);
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(PoolPagesUsed(), 0u);
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_EQ(g_iommu.detaches, expected_detaches);
}

template <typename Ctx> void RunIsolatedBind(const DriverUnderTest<Ctx>& d)
{
    ResetAll(/*with_ops=*/true);
    Ctx ctx = d.make();
    EXPECT_TRUE(d.alloc(ctx));
    mm::DmaDevice* dev = d.dev(ctx);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    EXPECT_TRUE(mm::DmaDeviceIsolated(*dev));
    EXPECT_EQ(g_iommu.attaches, 1u);
    EXPECT_EQ(g_iommu.last_bdf, d.bdf);
    EXPECT_STREQ(g_iommu.last_tag, d.tag);
    EXPECT_EQ(g_iommu.maps, d.ranges);
    d.check(ctx, *dev);

    // Negative control: a page the driver did not register is unreachable,
    // so the Reachable checks above can fail.
    auto stray = mm::AllocDmaCoherent(mm::kPageSize, mm::Zone::Normal);
    EXPECT_TRUE(stray.has_value());
    if (stray.has_value())
    {
        EXPECT_FALSE(Reachable(*dev, stray.value().phys, mm::kPageSize));
        mm::FreeDmaCoherent(stray.value());
    }

    d.release(ctx);
    EXPECT_TRUE(d.dev(ctx) == nullptr);
    ExpectBalanced(d.tag, 1u);
}

template <typename Ctx> void RunNoIommu(const DriverUnderTest<Ctx>& d)
{
    ResetAll(/*with_ops=*/false);
    for (u32 cycle = 0; cycle < 2; ++cycle) // the second bind proves the slot was released
    {
        Ctx ctx = d.make();
        EXPECT_TRUE(d.alloc(ctx));
        mm::DmaDevice* dev = d.dev(ctx);
        EXPECT_TRUE(dev != nullptr && !mm::DmaDeviceIsolated(*dev));
        if (dev != nullptr)
            d.check(ctx, *dev);
        d.release(ctx);
        EXPECT_EQ(PoolPagesUsed(), 0u);
    }
    EXPECT_EQ(g_iommu.attaches, 0u);
}

template <typename Ctx> void RunAttachFailureRefusesBind(const DriverUnderTest<Ctx>& d)
{
    if (!d.attach_in_alloc)
        return; // the transport refused the bind before the driver ran
    ResetAll(true);
    g_iommu.fail_attach = true;
    Ctx ctx = d.make();
    EXPECT_FALSE(d.alloc(ctx));
    EXPECT_TRUE(d.dev(ctx) == nullptr);
    EXPECT_EQ(PoolPagesUsed(), 0u);
    EXPECT_EQ(g_iommu.map_calls, 0u);
    d.release(ctx); // the bring-up rollback runs the release path unconditionally
    ExpectBalanced(d.tag, 0u);
}

template <typename Ctx> void RunMapFailureRollsBack(const DriverUnderTest<Ctx>& d)
{
    for (u32 failing = 1; failing <= d.ranges; ++failing)
    {
        ResetAll(true);
        Ctx ctx = d.make();
        g_iommu.fail_map_call = failing;
        EXPECT_FALSE(d.alloc(ctx));
        EXPECT_EQ(g_iommu.maps, failing - 1u);
        EXPECT_EQ(g_iommu.rollbacks, 1u); // the refused range was unmapped again before its frames went back
        d.release(ctx);
        ExpectBalanced(d.tag, 1u);
    }
}

template <typename Ctx> void RunDetachFailureQuarantines(const DriverUnderTest<Ctx>& d)
{
    if (!d.attach_in_alloc)
        return;
    ResetAll(true);
    Ctx first = d.make();
    EXPECT_TRUE(d.alloc(first));
    g_iommu.fail_detach = true;
    d.release(first); // buffers unmapped + freed; the domain teardown fails
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(PoolPagesUsed(), 0u);
    g_iommu.fail_detach = false;
    Ctx second = d.make();
    EXPECT_FALSE(d.alloc(second)); // quarantined BDF: the bind is refused
    EXPECT_EQ(g_iommu.attaches, 1u);
    EXPECT_EQ(PoolPagesUsed(), 0u);
    d.release(second);
}

template <typename Ctx> void RunAll(const DriverUnderTest<Ctx>& d)
{
    RunIsolatedBind(d);
    RunNoIommu(d);
    RunAttachFailureRefusesBind(d);
    RunMapFailureRollsBack(d);
    RunDetachFailureQuarantines(d);
}

} // namespace

// ---- Per-driver bindings -----------------------------------------------------

namespace
{

namespace pn = ::duetos::drivers::net::pcnet_t;
namespace e1k = ::duetos::drivers::net::e1000_t;
namespace iw = ::duetos::drivers::net::intel_t;
namespace rt = ::duetos::drivers::net::rtl_t;
namespace vn = ::duetos::drivers::virtio::vnet_t;

drivers::pci::DeviceAddress Addr(u8 bus, u8 dev, u8 func)
{
    drivers::pci::DeviceAddress a{};
    a.bus = bus;
    a.device = dev;
    a.function = func;
    return a;
}

// AMD PCnet: init block + both rings + both buffer runs.
const pn::NicInfo kPcnetNic{{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}};
void CheckPcnet(pn::PcnetCtx& c, const mm::DmaDevice& dev)
{
    namespace contract = ::duetos::drivers::net::pcnet_contract;
    EXPECT_TRUE(Reachable(dev, c.init_dma.phys, sizeof(contract::PcnetInitBlock))); // CSR1/CSR2 address
    // An all-zero hash filter makes the chip drop every multicast frame:
    // Router Advertisements, Neighbor Solicitations, mDNS.
    EXPECT_EQ(c.init_block->logical_filter_low, 0xFFFFFFFFu);
    EXPECT_EQ(c.init_block->logical_filter_high, 0xFFFFFFFFu);
    EXPECT_TRUE(
        Reachable(dev, c.init_block->rx_ring_address, contract::kRxRingSlots * sizeof(contract::PcnetDescriptor)));
    EXPECT_TRUE(
        Reachable(dev, c.init_block->tx_ring_address, contract::kTxRingSlots * sizeof(contract::PcnetDescriptor)));
    u32 bad = 0;
    for (u32 i = 0; i < contract::kRxRingSlots; ++i)
        bad += Reachable(dev, c.rx_ring[i].address, contract::kBufferBytes) ? 0u : 1u;
    for (u32 i = 0; i < contract::kTxRingSlots; ++i)
        bad += Reachable(dev, c.tx_ring[i].address, contract::kBufferBytes) ? 0u : 1u;
    EXPECT_EQ(bad, 0u);
}
const DriverUnderTest<pn::PcnetCtx> kPcnet = {
    "pcnet",
    Bdf(0, 4, 0),
    5,
    true,
    []()
    {
        pn::PcnetCtx c{};
        c.pci_address = Addr(0, 4, 0);
        return c;
    },
    [](pn::PcnetCtx& c) { return pn::AllocateDmaStorage(c, kPcnetNic); },
    [](pn::PcnetCtx& c) { pn::FreeDmaStorage(c); },
    [](pn::PcnetCtx& c) { return c.dma_device; },
    &CheckPcnet,
};

// e1000: both rings, every RX descriptor, the TX staging run (TX descriptors
// are written per send from tx_buf_dma.phys + slot * 2 KiB).
void CheckE1000(e1k::E1000Ctx& c, const mm::DmaDevice& dev)
{
    EXPECT_TRUE(Reachable(dev, c.rx_ring_dma.phys, e1k::kE1000RxRingSlots * sizeof(e1k::E1000RxDesc)));
    EXPECT_TRUE(Reachable(dev, c.tx_ring_dma.phys, e1k::kE1000TxRingSlots * sizeof(e1k::E1000TxDesc)));
    EXPECT_TRUE(Reachable(dev, c.tx_buf_dma.phys, u64(e1k::kE1000TxRingSlots) * e1k::kE1000RxBufBytes));
    u32 bad = 0;
    for (u32 i = 0; i < e1k::kE1000RxRingSlots; ++i)
        bad += Reachable(dev, c.rx_ring[i].addr, e1k::kE1000RxBufBytes) ? 0u : 1u;
    EXPECT_EQ(bad, 0u);
}
const DriverUnderTest<e1k::E1000Ctx> kE1000 = {
    "e1000",
    Bdf(0, 3, 0),
    4,
    true,
    []()
    {
        e1k::E1000Ctx c{};
        c.pci_address = Addr(0, 3, 0);
        return c;
    },
    [](e1k::E1000Ctx& c) { return e1k::E1000AllocDmaStorage(c); },
    [](e1k::E1000Ctx& c) { e1k::E1000FreeDmaStorage(c); },
    [](e1k::E1000Ctx& c) { return c.dma_device; },
    &CheckE1000,
};

// Intel igb/igc/i219 scaffold: both rings, every RX descriptor, the TX run.
void CheckIntel(iw::IntelWiredCtx& c, const mm::DmaDevice& dev)
{
    using namespace ::duetos::drivers::net::intel_wired_contract;
    EXPECT_TRUE(Reachable(dev, c.rx_ring_dma.phys, u64(kRingSlots) * sizeof(AdvRxDesc)));
    EXPECT_TRUE(Reachable(dev, c.tx_ring_dma.phys, u64(kRingSlots) * sizeof(AdvTxDesc)));
    EXPECT_TRUE(Reachable(dev, c.tx_buf_dma.phys, u64(kRingSlots) * kBufferBytes));
    u32 bad = 0;
    for (u32 i = 0; i < kRingSlots; ++i)
        bad += Reachable(dev, c.rx_ring[i].pkt_addr, kBufferBytes) ? 0u : 1u;
    EXPECT_EQ(bad, 0u);
}
const DriverUnderTest<iw::IntelWiredCtx> kIntel = {
    "intel-wired",
    Bdf(1, 0, 0),
    4,
    true,
    []()
    {
        iw::IntelWiredCtx c{};
        c.address = Addr(1, 0, 0);
        return c;
    },
    [](iw::IntelWiredCtx& c) { return iw::AllocateDmaStorage(c); },
    [](iw::IntelWiredCtx& c) { iw::ReleaseDmaStorage(c); },
    [](iw::IntelWiredCtx& c) { return c.dma_device; },
    &CheckIntel,
};

// RTL8125: both rings, every RX descriptor, the TX run.
void CheckRtl(rt::Context& c, const mm::DmaDevice& dev)
{
    using namespace ::duetos::drivers::net::rtl8125::contract;
    EXPECT_TRUE(Reachable(dev, c.rx_ring_dma.phys, kRingSlots * sizeof(rt::Descriptor)));
    EXPECT_TRUE(Reachable(dev, c.tx_ring_dma.phys, kRingSlots * sizeof(rt::Descriptor)));
    EXPECT_TRUE(Reachable(dev, c.tx_buf_dma.phys, u64(kRingSlots) * kBufferStrideBytes));
    u32 bad = 0;
    for (u32 i = 0; i < kRingSlots; ++i)
        bad += Reachable(dev, c.rx_ring[i].address, kBufferBytes) ? 0u : 1u;
    EXPECT_EQ(bad, 0u);
}
const DriverUnderTest<rt::Context> kRtl8125 = {
    "rtl8125",
    Bdf(2, 0, 0),
    4,
    true,
    []()
    {
        rt::Context c{};
        c.address = Addr(2, 0, 0);
        return c;
    },
    [](rt::Context& c) { return rt::AllocateDmaStorage(c); },
    [](rt::Context& c) { rt::ReleaseDmaStorage(c); },
    [](rt::Context& c) { return c.dma_device; },
    &CheckRtl,
};

// virtio-net: VirtioPciProbe attaches the function before the class driver
// runs, and the transport drop detaches it after FreeDmaStorage; `make` and
// `release` stand in for those two transport steps.
void CheckVirtioNet(vn::NetState& c, const mm::DmaDevice& dev)
{
    namespace contract = ::duetos::drivers::virtio::virtio_net_contract;
    EXPECT_TRUE(Reachable(dev, c.tx_dma.phys, u64(contract::kTxSlots) * contract::kTxBufferBytes));
    u32 bad = 0;
    for (u32 i = 0; i < contract::kRxSlots; ++i)
        bad += Reachable(dev, c.rx_buffer_phys[i], contract::kRxBufferBytes) ? 0u : 1u;
    EXPECT_EQ(bad, 0u);
}
const DriverUnderTest<vn::NetState> kVirtioNet = {
    "virtio-net",
    Bdf(0, 5, 0),
    2, // one contiguous TX run and one RX run (not one range per frame)
    false,
    []()
    {
        vn::NetState c{};
        c.layout.addr = Addr(0, 5, 0);
        auto attached = mm::DmaDeviceAttach(0, 0, 5, 0, "virtio-net");
        c.layout.dma_device = attached.has_value() ? attached.value() : nullptr;
        c.dma_armed = true; // VirtioNetRestart arms before queue/buffer setup
        return c;
    },
    [](vn::NetState& c) { return vn::AllocatePacketBuffers(c); },
    [](vn::NetState& c)
    {
        vn::FreeDmaStorage(c);
        mm::DmaDeviceDetach(c.layout.dma_device);
        c.layout.dma_device = nullptr;
    },
    [](vn::NetState& c) { return c.layout.dma_device; },
    &CheckVirtioNet,
};

// A virtio function without a DmaDevice (never attached) keeps working on
// plain frames, and FreeDmaStorage still returns every one of them.
void TestVirtioNetWithoutDmaDevice()
{
    ResetAll(true);
    vn::NetState c{};
    c.dma_armed = true;
    EXPECT_TRUE(vn::AllocatePacketBuffers(c));
    EXPECT_EQ(g_iommu.map_calls, 0u);
    namespace contract = ::duetos::drivers::virtio::virtio_net_contract;
    EXPECT_EQ(PoolPagesUsed(), contract::kTxSlots * contract::kTxBufferBytes / mm::kPageSize + vn::kRxFrames);
    vn::FreeDmaStorage(c);
    EXPECT_EQ(PoolPagesUsed(), 0u);
    EXPECT_FALSE(c.dma_armed);
}

} // namespace

int main()
{
    RunAll(kPcnet);
    RunAll(kE1000);
    RunAll(kIntel);
    RunAll(kRtl8125);
    RunAll(kVirtioNet);
    TestVirtioNetWithoutDmaDevice();
    return duetos_host_test::finish_main("dma_strict_network");
}
