// Hosted tests for DP-20 per-device DMA domains in the storage drivers:
// NVMe (nvme.cpp), AHCI (ahci.cpp) and the virtio-blk quiesce park
// (virtio_blk.cpp). virtio-blk / virtio-scsi pages come from the transport's
// VirtioDmaAllocPage, which test_dma_strict_network already runs verbatim;
// their "no raw frame" source contract is pinned by dma_strict_storage.cmake.
//
// The drivers' real DMA functions are extracted verbatim (host_kernel_function,
// see dma_strict_storage.cmake) and run against the real kernel/mm/dma.cpp
// registry, a recording fake IOMMU behind mm::DmaIommuOps and a fake frame pool,
// so every map, unmap, detach and frame free is observable. It checks:
//   - NVMe bind: every address the bring-up programs (ASQ/ACQ, Create CQ/SQ
//     PRP, IDENTIFY PRP, the staging buffer and PRP list handed to the block
//     layer) is registered for the controller AND mapped in its fake domain;
//   - a failed DmaDeviceAttach refuses the bind before bus mastering, with
//     nothing allocated or mapped;
//   - every init-failure path (each bring-up step, each map call) ends with
//     maps == unmaps, zero mapped pages, zero used frames and a destroyed
//     domain;
//   - a command page whose quiesce failed is leaked, never recycled, and is
//     still unmapped by the detach;
//   - AHCI: the panic bounce page is mapped read-only, AhciDmaReachable accepts
//     only registered ranges (an unregistered frame is the negative control),
//     and detach balances;
//   - virtio-blk: the quiesce park hands the transport a layout without the
//     DMA identity, so the domain survives for re-init.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "drivers/virtio/virtio_pci.h"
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

// ---- Kernel stand-ins: fake frame pool, log/panic sinks ---------------------

namespace
{
constexpr u32 kPoolPages = 256;
constexpr u64 kPoolBasePhys = 0x0000000040000000ULL; // below 4 GiB (AHCI Dma32)
alignas(4096) u8 g_pool[kPoolPages][4096];
bool g_page_used[kPoolPages];
// Kernel-image stand-in for the AHCI static panic bounce page.
constexpr u64 kImageBouncePhys = 0x0000000000200000ULL;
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

namespace duetos::drivers::storage::ahci_t
{
alignas(4096) u8 g_panic_bounce[4096];
} // namespace duetos::drivers::storage::ahci_t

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
core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    return AllocateContiguousFramesInRange(count, 0);
}
void FreeContiguousFrames(PhysAddr base, u64 count)
{
    const u64 first = (base - kPoolBasePhys) / 4096ULL;
    for (u64 k = 0; k < count; ++k)
    {
        if (first + k >= kPoolPages || !g_page_used[first + k])
            std::abort(); // double free / foreign frame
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
PhysAddr VirtToPhys(const void* virt)
{
    const auto* p = static_cast<const u8*>(virt);
    if (p == &::duetos::drivers::storage::ahci_t::g_panic_bounce[0])
        return kImageBouncePhys;
    const auto* base = &g_pool[0][0];
    if (p < base || p >= base + sizeof(g_pool))
        std::abort();
    return kPoolBasePhys + static_cast<u64>(p - base);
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
    u32 ro_maps = 0; // successful read-only maps
    u16 next_domain = 3;
    u16 last_bdf = 0;
    const char* last_tag = nullptr;
    std::set<std::pair<u16, u64>> mapped_pages; // (domain, page)
    bool fail_attach = false;
    u32 fail_map_call = 0; // 1-based map call that fails; 0 = never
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
core::Result<void> FakeMap(u16 domain, mm::PhysAddr phys, u64 bytes, bool write)
{
    ++g_iommu.map_calls;
    if (g_iommu.map_calls == g_iommu.fail_map_call)
        return core::Err{ErrorCode::OutOfMemory};
    if ((phys & 0xFFFu) != 0 || (bytes & 0xFFFu) != 0)
        std::abort(); // the seam promises page-aligned spans
    for (u64 p = phys; p < phys + bytes; p += 4096)
        g_iommu.mapped_pages.insert({domain, p});
    ++g_iommu.maps;
    if (!write)
        ++g_iommu.ro_maps;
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
bool Reachable(const mm::DmaDevice* dev, u64 phys, u64 bytes)
{
    if (dev == nullptr || !mm::DmaRangeIsMapped(*dev, phys, bytes))
        return false;
    if (!mm::DmaDeviceIsolated(*dev))
        return true;
    for (u64 p = phys & ~0xFFFULL; p < phys + bytes; p += 4096)
    {
        if (g_iommu.mapped_pages.count({dev->domain_id, p}) == 0)
            return false;
    }
    return true;
}

// Addresses the bring-up programs into a register / command / descriptor that
// the device could not reach at that moment.
u32 g_violations = 0;
u32 g_programmed = 0;
void Programmed(const mm::DmaDevice* dev, u64 phys, u64 bytes)
{
    ++g_programmed;
    if (!Reachable(dev, phys, bytes))
        ++g_violations;
}
} // namespace

// ---- NVMe context + the verbatim driver functions ----------------------------
// Only the fields the extracted functions touch, with the driver's own names
// and types (constants pinned by dma_strict_storage.cmake).

namespace duetos::drivers::storage::nvme_t
{
constexpr u32 kSqEntryBytes = 64;
constexpr u32 kCqEntryBytes = 16;
constexpr u32 kIoBufPages = 16;
struct SqEntry
{
    u8 bytes[kSqEntryBytes];
};
struct CqEntry
{
    u8 bytes[kCqEntryBytes];
};
struct Queue
{
    volatile SqEntry* sq;
    volatile CqEntry* cq;
    mm::PhysAddr sq_phys;
    mm::PhysAddr cq_phys;
    u32 entries;
    u32 sq_tail;
    u32 cq_head;
    u32 expected_phase;
    u32 id;
    // Mirror of the production DP-11 orphan fields (written by QueueInit and
    // FreeControllerDmaResources, whose bodies this test compiles verbatim).
    bool orphan;
    u16 orphan_cid;
};
struct NvmeNsCookie
{
    u32 ctrl_idx;
    u32 slot_idx;
    u32 nsid;
};
struct Controller
{
    u32 index;
    Queue admin;
    Queue io;
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    NvmeNsCookie ns_cookies[kNvmeMaxNamespaces];
    u32 ns_block_handles[kNvmeMaxNamespaces];
    u32 ns_count;
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    mm::DmaDevice* dma;
    u32 block_handle;
    bool dma_quiesce_failed;
};
Controller g_ctrls[kMaxNvmeControllers];
constexpr const char* kNvmeNsNames[kMaxNvmeControllers][kNvmeMaxNamespaces] = {
    {"nvme0n1", "nvme0n2", "nvme0n3", "nvme0n4", "nvme0n5", "nvme0n6", "nvme0n7", "nvme0n8"},
    {"nvme1n1", "nvme1n2", "nvme1n3", "nvme1n4", "nvme1n5", "nvme1n6", "nvme1n7", "nvme1n8"},
    {"nvme2n1", "nvme2n2", "nvme2n3", "nvme2n4", "nvme2n5", "nvme2n6", "nvme2n7", "nvme2n8"},
    {"nvme3n1", "nvme3n2", "nvme3n3", "nvme3n4", "nvme3n5", "nvme3n6", "nvme3n7", "nvme3n8"},
};
constinit const BlockOps kNvmeBlockOps = {};

#include "dss_nvme_zero_frame.inc"
#include "dss_nvme_alloc_zeroed_page.inc"
#include "dss_nvme_dma_alloc.inc"
#include "dss_nvme_dma_free.inc"
#include "dss_nvme_release_cmd_page.inc"
#include "dss_nvme_queue_init.inc"
#include "dss_nvme_dma_attach.inc"
#include "dss_nvme_dma_detach.inc"
#include "dss_nvme_free_resources.inc"
#include "dss_nvme_register_block.inc"

// Scripted stand-in for the bring-up body: the same order as the real
// BringUpControllerBound (bus mastering, admin queue + ASQ/ACQ, IDENTIFY,
// I/O queues + Create CQ/SQ, block registration), every programmed address
// checked, and failure injectable after any step. Failure paths call the real
// FreeControllerDmaResources exactly where the driver does.
u32 g_bound_calls = 0;
bool g_bme_enabled = false;
bool g_bme_had_dma = false;
u32 g_fail_after_step = 0; // 0 = never fail
bool g_block_register_fails = false;

bool StepFails(u32 step)
{
    return g_fail_after_step == step;
}

bool BringUpControllerBound(const pci::Device&, u32 ctrl_idx)
{
    ++g_bound_calls;
    Controller& ctrl = g_ctrls[ctrl_idx];
    g_bme_enabled = true;
    g_bme_had_dma = ctrl.dma != nullptr;
    if (!QueueInit(ctrl, ctrl.admin, 64u, 0u) || StepFails(1))
    {
        FreeControllerDmaResources(ctrl);
        return false;
    }
    Programmed(ctrl.dma, ctrl.admin.sq_phys, mm::kPageSize); // ASQ
    Programmed(ctrl.dma, ctrl.admin.cq_phys, mm::kPageSize); // ACQ
    const mm::PhysAddr ident = NvmeDmaAlloc(ctrl, 1u);
    if (ident == 0 || StepFails(2))
    {
        NvmeDmaReleaseCmdPage(ctrl, ident, true);
        FreeControllerDmaResources(ctrl);
        return false;
    }
    Programmed(ctrl.dma, ident, mm::kPageSize); // IDENTIFY PRP1
    NvmeDmaReleaseCmdPage(ctrl, ident, true);
    if (!QueueInit(ctrl, ctrl.io, 64u, 1u) || StepFails(3))
    {
        FreeControllerDmaResources(ctrl);
        return false;
    }
    Programmed(ctrl.dma, ctrl.io.cq_phys, mm::kPageSize); // Create I/O CQ PRP1
    Programmed(ctrl.dma, ctrl.io.sq_phys, mm::kPageSize); // Create I/O SQ PRP1
    ctrl.ns_count = 1u;
    ctrl.namespaces[0].sector_size = 512u;
    ctrl.namespaces[0].sector_count = 1024u;
    if (!RegisterAsBlockDevice(ctrl) || StepFails(4))
    {
        FreeControllerDmaResources(ctrl);
        return false;
    }
    return true;
}

#include "dss_nvme_bringup.inc"
} // namespace duetos::drivers::storage::nvme_t

namespace duetos::drivers::storage
{
// Block registry fake: the staging buffer and PRP list must be reachable by
// the time the namespace becomes visible (every I/O PRP points into them).
u32 BlockDeviceRegister(const BlockDesc& desc)
{
    if (nvme_t::g_block_register_fails)
        return kBlockHandleInvalid;
    const auto* cookie = static_cast<const nvme_t::NvmeNsCookie*>(desc.cookie);
    const nvme_t::Controller& ctrl = nvme_t::g_ctrls[cookie->ctrl_idx];
    Programmed(ctrl.dma, ctrl.io_buf_phys, u64(nvme_t::kIoBufPages) * mm::kPageSize);
    Programmed(ctrl.dma, ctrl.prp_list_phys, mm::kPageSize);
    return 7u;
}
} // namespace duetos::drivers::storage

// ---- AHCI context + the verbatim driver functions ----------------------------

namespace duetos::drivers::storage::ahci_t
{
constexpr u64 kMaxControllers = 4;
constexpr u32 kPanicBounceBytes = 4096u;
struct CachedCtrl
{
    pci::DeviceAddress addr;
    mm::DmaDevice* dma;
    bool panic_bounce_mapped;
};
struct Port
{
    u32 ctrl_idx;
};
CachedCtrl g_ctrls[kMaxControllers];
#include "dss_ahci_dma_reachable.inc"
#include "dss_ahci_dma_attach.inc"
#include "dss_ahci_dma_detach.inc"
} // namespace duetos::drivers::storage::ahci_t

// ---- virtio-blk quiesce park -------------------------------------------------

namespace duetos::drivers::virtio
{
u32 g_parks = 0;
mm::DmaDevice* g_park_saw_dma = reinterpret_cast<mm::DmaDevice*>(1);
bool VirtioPciParkUnclaimed(VirtioPciLayout* L)
{
    ++g_parks;
    g_park_saw_dma = L->dma_device;
    return true;
}
namespace
{
#include "dss_vblk_park_keeping.inc"
} // namespace
} // namespace duetos::drivers::virtio

// ---- Tests -------------------------------------------------------------------

namespace
{
namespace nv = ::duetos::drivers::storage::nvme_t;
namespace ah = ::duetos::drivers::storage::ahci_t;

drivers::pci::Device NvmeDev()
{
    drivers::pci::Device d{};
    d.addr.bus = 3;
    d.addr.device = 0;
    d.addr.function = 0;
    return d;
}

void ResetNvme(bool with_ops)
{
    ResetAll(with_ops);
    for (auto& c : nv::g_ctrls)
        c = nv::Controller{};
    nv::g_bound_calls = 0;
    nv::g_bme_enabled = false;
    nv::g_bme_had_dma = false;
    nv::g_fail_after_step = 0;
    nv::g_block_register_fails = false;
    g_violations = 0;
    g_programmed = 0;
}

// Every failure leaves nothing mapped, nothing allocated, a destroyed domain
// and a free registry slot (the next bind of the same BDF attaches afresh).
void ExpectBalancedFailure(const char* what)
{
    std::fprintf(stderr, "  nvme failure path: %s\n", what);
    EXPECT_EQ(g_violations, 0u);
    EXPECT_EQ(PoolPagesUsed(), 0u);
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(g_iommu.detaches, g_iommu.attaches);
    EXPECT_TRUE(nv::g_ctrls[0].dma == nullptr);
    auto again = mm::DmaDeviceAttach(0, 3, 0, 0, "nvme");
    EXPECT_TRUE(again.has_value());
}

void TestNvmeIsolatedBind()
{
    ResetNvme(true);
    EXPECT_TRUE(nv::BringUpController(NvmeDev(), 0));
    nv::Controller& c = nv::g_ctrls[0];
    EXPECT_TRUE(nv::g_bme_had_dma); // attach ran before bus mastering
    EXPECT_EQ(g_iommu.attaches, 1u);
    EXPECT_EQ(g_iommu.last_bdf, static_cast<u16>(3u << 8));
    EXPECT_STREQ(g_iommu.last_tag, "nvme");
    EXPECT_TRUE(c.dma != nullptr && mm::DmaDeviceIsolated(*c.dma));
    EXPECT_EQ(g_programmed, 7u);
    EXPECT_EQ(g_violations, 0u);
    // Negative control: a frame the driver never registered is not reachable.
    auto stray = mm::AllocateFrame();
    EXPECT_TRUE(stray.has_value());
    EXPECT_FALSE(Reachable(c.dma, stray.value(), mm::kPageSize));
    mm::FreeFrame(stray.value());
    // 6 live ranges (admin SQ/CQ, I/O SQ/CQ, staging, PRP list) + the IDENTIFY
    // page that was mapped and unmapped again.
    EXPECT_EQ(g_iommu.maps, 7u);
    EXPECT_EQ(g_iommu.unmaps, 1u);
    // Teardown order of TeardownController: free (unmap) everything, detach.
    nv::FreeControllerDmaResources(c);
    nv::NvmeDmaDetach(c);
    EXPECT_EQ(PoolPagesUsed(), 0u);
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(g_iommu.detaches, 1u);
}

void TestNvmeAttachFailureRefusesBind()
{
    ResetNvme(true);
    g_iommu.fail_attach = true;
    EXPECT_FALSE(nv::BringUpController(NvmeDev(), 0));
    EXPECT_EQ(nv::g_bound_calls, 0u); // never reached bus mastering
    EXPECT_FALSE(nv::g_bme_enabled);
    EXPECT_TRUE(nv::g_ctrls[0].dma == nullptr);
    EXPECT_EQ(g_iommu.map_calls, 0u);
    EXPECT_EQ(PoolPagesUsed(), 0u);
}
} // namespace

namespace
{
void TestNvmeEveryStepFailureBalances()
{
    for (u32 step = 1; step <= 4; ++step)
    {
        ResetNvme(true);
        nv::g_fail_after_step = step;
        EXPECT_FALSE(nv::BringUpController(NvmeDev(), 0));
        ExpectBalancedFailure("bring-up step");
    }
    ResetNvme(true);
    nv::g_block_register_fails = true;
    EXPECT_FALSE(nv::BringUpController(NvmeDev(), 0));
    ExpectBalancedFailure("block registry full");
}

void TestNvmeEveryMapFailureBalances()
{
    // 7 map calls on the happy path: fail each one in turn.
    for (u32 n = 1; n <= 7; ++n)
    {
        ResetNvme(true);
        g_iommu.fail_map_call = n;
        EXPECT_FALSE(nv::BringUpController(NvmeDev(), 0));
        EXPECT_EQ(g_iommu.map_calls, n);  // the bring-up stopped at the refused map
        EXPECT_EQ(g_iommu.rollbacks, 1u); // the refused range was unmapped again before its frames went back
        ExpectBalancedFailure("map refused");
    }
}

void TestNvmeQuiesceFailedPageLeaked()
{
    ResetNvme(true);
    nv::Controller& c = nv::g_ctrls[0];
    EXPECT_TRUE(nv::NvmeDmaAttach(c, NvmeDev().addr));
    const mm::PhysAddr page = nv::NvmeDmaAlloc(c, 1u);
    EXPECT_NE(page, 0u);
    c.dma_quiesce_failed = true;
    nv::NvmeDmaReleaseCmdPage(c, page, /*cmd_ok=*/false);
    EXPECT_EQ(PoolPagesUsed(), 1u); // leaked, never recycled
    EXPECT_TRUE(Reachable(c.dma, page, mm::kPageSize));
    nv::NvmeDmaDetach(c); // the domain teardown still unmaps it
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_EQ(PoolPagesUsed(), 1u);
}

void TestNvmeWithoutIommu()
{
    ResetNvme(false);
    EXPECT_TRUE(nv::BringUpController(NvmeDev(), 0));
    nv::Controller& c = nv::g_ctrls[0];
    EXPECT_TRUE(c.dma != nullptr);
    EXPECT_FALSE(mm::DmaDeviceIsolated(*c.dma));
    EXPECT_EQ(g_violations, 0u);
    EXPECT_EQ(g_iommu.map_calls, 0u);
    nv::FreeControllerDmaResources(c);
    nv::NvmeDmaDetach(c);
    EXPECT_EQ(PoolPagesUsed(), 0u);
}

void ResetAhci(bool with_ops)
{
    ResetAll(with_ops);
    for (auto& cc : ah::g_ctrls)
        cc = ah::CachedCtrl{};
}

drivers::pci::DeviceAddress AhciAddr()
{
    drivers::pci::DeviceAddress a{};
    a.bus = 0;
    a.device = 0x1F;
    a.function = 2;
    return a;
}

void TestAhciIsolated()
{
    ResetAhci(true);
    ah::CachedCtrl& cc = ah::g_ctrls[1];
    const ah::Port port{1u};
    EXPECT_TRUE(ah::AhciDmaAttach(cc, AhciAddr()));
    EXPECT_STREQ(g_iommu.last_tag, "ahci");
    EXPECT_TRUE(cc.panic_bounce_mapped);
    EXPECT_EQ(g_iommu.ro_maps, 1u); // the bounce page is device-read-only
    EXPECT_TRUE(ah::AhciDmaReachable(port, kImageBouncePhys, ah::kPanicBounceBytes));
    EXPECT_TRUE(Reachable(cc.dma, kImageBouncePhys, ah::kPanicBounceBytes));
    // The port scratch page (PxCLB, PxFB, command table, IDENTIFY payload).
    auto scratch = mm::AllocDmaCoherent(*cc.dma, mm::kPageSize, mm::Zone::Dma32);
    EXPECT_TRUE(scratch.has_value());
    EXPECT_TRUE(ah::AhciDmaReachable(port, scratch.value().phys + 1024u, 256u)); // PxFB
    EXPECT_TRUE(Reachable(cc.dma, scratch.value().phys, mm::kPageSize));
    // Negative controls: an unregistered data buffer, another HBA's port, and
    // a span running off the end of the scratch page.
    auto stray = mm::AllocateFrame();
    EXPECT_TRUE(stray.has_value());
    EXPECT_FALSE(ah::AhciDmaReachable(port, stray.value(), 512u));
    EXPECT_FALSE(ah::AhciDmaReachable(ah::Port{0u}, scratch.value().phys, 512u));
    EXPECT_FALSE(ah::AhciDmaReachable(ah::Port{9u}, scratch.value().phys, 512u));
    EXPECT_FALSE(ah::AhciDmaReachable(port, scratch.value().phys + 3584u, 1024u));
    mm::FreeFrame(stray.value());
    mm::FreeDmaCoherent(scratch.value());
    ah::AhciDmaDetach(cc);
    EXPECT_TRUE(cc.dma == nullptr);
    EXPECT_FALSE(cc.panic_bounce_mapped);
    EXPECT_FALSE(ah::AhciDmaReachable(port, kImageBouncePhys, ah::kPanicBounceBytes));
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_TRUE(g_iommu.mapped_pages.empty());
    EXPECT_EQ(g_iommu.detaches, 1u);
    EXPECT_EQ(PoolPagesUsed(), 0u);
}

void TestAhciAttachFailureAndBounceRefused()
{
    ResetAhci(true);
    g_iommu.fail_attach = true;
    EXPECT_FALSE(ah::AhciDmaAttach(ah::g_ctrls[0], AhciAddr()));
    EXPECT_TRUE(ah::g_ctrls[0].dma == nullptr);
    EXPECT_EQ(g_iommu.map_calls, 0u);
    EXPECT_FALSE(ah::AhciDmaReachable(ah::Port{0u}, kImageBouncePhys, ah::kPanicBounceBytes));

    // The bounce map is refused: the HBA binds, but the panic writer's
    // reachability check refuses the bounce page.
    ResetAhci(true);
    g_iommu.fail_map_call = 1;
    EXPECT_TRUE(ah::AhciDmaAttach(ah::g_ctrls[0], AhciAddr()));
    EXPECT_FALSE(ah::g_ctrls[0].panic_bounce_mapped);
    EXPECT_FALSE(ah::AhciDmaReachable(ah::Port{0u}, kImageBouncePhys, ah::kPanicBounceBytes));
    ah::AhciDmaDetach(ah::g_ctrls[0]);
    EXPECT_EQ(g_iommu.unmaps, g_iommu.maps);
    EXPECT_EQ(g_iommu.detaches, 1u);
}

void TestVirtioBlkParkKeepsDomain()
{
    ResetAll(true);
    auto dev = mm::DmaDeviceAttach(0, 0, 4, 0, "virtio-blk");
    EXPECT_TRUE(dev.has_value());
    drivers::virtio::VirtioPciLayout layout{};
    layout.dma_device = dev.value();
    EXPECT_TRUE(drivers::virtio::ParkKeepingDmaDomain(layout));
    EXPECT_EQ(drivers::virtio::g_parks, 1u);
    EXPECT_TRUE(drivers::virtio::g_park_saw_dma == nullptr); // transport never detaches
    EXPECT_TRUE(layout.dma_device == dev.value());
    EXPECT_EQ(g_iommu.detaches, 0u);
    // The re-probe's attach of the same BDF returns the same slot.
    auto again = mm::DmaDeviceAttach(0, 0, 4, 0, "virtio-blk");
    EXPECT_TRUE(again.has_value() && again.value() == dev.value());
}
} // namespace

int main()
{
    TestNvmeIsolatedBind();
    TestNvmeAttachFailureRefusesBind();
    TestNvmeEveryStepFailureBalances();
    TestNvmeEveryMapFailureBalances();
    TestNvmeQuiesceFailedPageLeaked();
    TestNvmeWithoutIommu();
    TestAhciIsolated();
    TestAhciAttachFailureAndBounceRefused();
    TestVirtioBlkParkKeepsDomain();
    return duetos_host_test::finish_main("dma_strict_storage");
}
