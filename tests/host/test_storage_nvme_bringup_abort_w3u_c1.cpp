// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding C-U2 (lane w3u-c1): an NVMe
// probe that fails after the controller was enabled (CC.EN=1, bus mastering
// on) must stop the controller's DMA before any of its pages go back to the
// allocator, and must return its MSI-X vector to the pool. Before the fix,
// BringUpControllerBound called FreeControllerDmaResources directly on the
// EnumerateNamespaces / CreateIoQueues / RegisterAsBlockDevice failure paths
// with the controller still live, and the vector stayed allocated.
//
// Compiled verbatim from kernel/drivers/storage/nvme.cpp via
// host_kernel_function: BringUpControllerBound, FreeControllerDmaResources,
// WaitControllerNotReady, StopControllerDma and AbortBringUp (the last two
// optional, so the same test builds against the pre-fix source and fails).
// Mirrored: the file-local Controller / Queue / CachedNvmeCtrl layouts and
// constants. The bring-up steps the test does not exercise (ResetAndEnable,
// IdentifyController, EnumerateNamespaces, CreateIoQueues,
// RegisterAsBlockDevice) are scripted fakes; NvmeDmaFree records the
// controller state at the moment of each free.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstring>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
[[maybe_unused]] constexpr u64 kPageSize = 4096;
struct DmaDevice;
void* MapMmio(PhysAddr, u64);
void* MapMmioShared(PhysAddr, u64);
PhysAddr VirtToPhys(const void* virt)
{
    return reinterpret_cast<PhysAddr>(virt);
}
} // namespace duetos::mm

namespace
{
// ---- fake hardware state ----------------------------------------------------
alignas(4096) duetos::u8 g_mmio[0x2000];
duetos::u32 g_pci_cmd = 0x0000u;
bool g_rdy_stuck = false;   // CSTS.RDY never drops when CC.EN is cleared
bool g_bme_ignored = false; // PCI config space reads all-ones (function gone)
std::vector<duetos::u8> g_freed_vectors;
duetos::u8 g_bound_vector = 0x61;

enum class FailAt
{
    None,
    Enumerate,
    CreateIoQueues,
    Register,
};
FailAt g_fail_at = FailAt::None;

struct FreeRecord
{
    duetos::u64 phys;
    bool cc_enabled;
    bool rdy;
    bool bus_master;
    bool vector_freed;
};
std::vector<FreeRecord> g_frees;

duetos::u32& Mmio32(duetos::u64 off)
{
    return *reinterpret_cast<duetos::u32*>(g_mmio + off);
}

// The controller model: CSTS.RDY follows CC.EN unless the test pins it.
void ModelTick()
{
    const bool en = (Mmio32(0x14) & 1u) != 0u;
    if (en)
        Mmio32(0x1C) |= 1u;
    else if (!g_rdy_stuck)
        Mmio32(0x1C) &= ~1u;
}
} // namespace

namespace duetos::mm
{
void* MapMmio(PhysAddr, u64)
{
    return g_mmio;
}
void* MapMmioShared(PhysAddr, u64)
{
    return g_mmio;
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void DebugPanicOrWarn(const char*, const char*) {}
} // namespace duetos::core

namespace duetos::arch
{
bool IsEmulator()
{
    return false;
}
void IrqFreeVector(u8 vector)
{
    g_freed_vectors.push_back(vector);
}
} // namespace duetos::arch

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    if (g_bme_ignored)
        return 0xFFFFFFFFu;
    return offset == 0x04 ? g_pci_cmd : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04 && !g_bme_ignored)
        g_pci_cmd = value & 0xFFFFu;
}
void PciMsixFunctionMask(DeviceAddress) {}
Bar PciReadBar(DeviceAddress, u8)
{
    Bar b{};
    b.address = 0xFE000000u;
    b.size = sizeof(g_mmio);
    b.is_64bit = true;
    return b;
}
::duetos::core::Result<u8> PciMsixBindSimple(DeviceAddress, u16, ::duetos::arch::IrqHandler, MsixRoute*)
{
    return g_bound_vector;
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
u32 g_unregistered = 0;
bool BlockDeviceUnregister(u32)
{
    ++g_unregistered;
    return true;
}

namespace
{
// ---- mirrored constants / types from nvme.cpp -------------------------------
constexpr u64 kRegCap = 0x00;
constexpr u64 kRegVs = 0x08;
constexpr u64 kRegCc = 0x14;
constexpr u64 kRegCsts = 0x1C;
constexpr u64 kRegCmbloc = 0x38;
constexpr u64 kRegCmbsz = 0x3C;
constexpr u32 kCcEnable = 1U << 0;
constexpr u32 kCstsReady = 1U << 0;
constexpr u32 kHostMpsEncoding = 0;
constexpr u16 kPciCmdMmio = 1U << 1;
constexpr u16 kPciCmdBusMaster = 1U << 2;
constexpr u32 kAdminQueueEntriesCap = 8;
constexpr u32 kIoQueueEntriesCap = 64;
constexpr u32 kIoBufPages = 16;
constexpr u64 kFallbackPauseBudget = 64u;
constexpr u32 kMmioGone = 0xFFFFFFFFu;

struct Queue
{
    void* sq;
    void* cq;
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
    volatile u8* mmio;
    u64 cap;
    u32 version;
    u32 doorbell_stride_bytes;
    u32 max_queue_entries;
    u64 cap_to_ms;
    u32 admin_queue_entries;
    u32 io_queue_entries;
    u32 mps_min;
    u32 mps_max;
    u32 mdts_max_bytes;
    Queue admin;
    Queue io;
    u64 ns_sector_count;
    u32 ns_sector_size;
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    NvmeNsCookie ns_cookies[kNvmeMaxNamespaces];
    u32 ns_block_handles[kNvmeMaxNamespaces];
    u32 prev_ns_block_handles[kNvmeMaxNamespaces];
    u32 ns_count;
    u32 next_cid;
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    mm::DmaDevice* dma;
    u32 block_handle;
    bool online;
    bool has_pci_addr;
    pci::DeviceAddress pci_addr;
    u16 pci_vendor_id;
    u16 pci_device_id;
    bool bar0_is_64bit;
    u64 cq_irq_seq;
    bool io_cq_ready_hint;
    u8 irq_vector;
    pci::MsixRoute msix_route;
    bool suspended;
    bool suspended_online;
    bool detached;
    bool pending_detach;
    bool faulted;
    bool dma_quiesce_failed;
    NvmeControllerCaps id_caps;
    NvmeCmbInfo cmb;
    NvmeQuirkMatch quirks;
    NvmeSmartLog last_smart;
    bool id_caps_valid;
};

struct CachedNvmeCtrl
{
    pci::DeviceAddress pci_addr;
    u64 bar0_phys;
    u64 bar0_size;
    bool bar0_is_64bit;
    volatile u8* mmio;
};

Controller g_ctrls[kMaxNvmeControllers];
CachedNvmeCtrl g_cached_ctrls[kMaxNvmeControllers];

void FakeIrq() {}
constexpr arch::IrqHandler kNvmeIrqHandlers[kMaxNvmeControllers] = {&FakeIrq, &FakeIrq, &FakeIrq, &FakeIrq};

inline volatile u32& Reg32(Controller& ctrl, u64 offset)
{
    return *reinterpret_cast<volatile u32*>(ctrl.mmio + offset);
}
inline volatile u64& Reg64(Controller& ctrl, u64 offset)
{
    return *reinterpret_cast<volatile u64*>(ctrl.mmio + offset);
}
void CpuPause()
{
    ModelTick();
}
bool HpetOnline()
{
    return false; // WaitControllerNotReady falls back to kFallbackPauseBudget pauses
}
u64 HpetDeadlineMs(u64)
{
    return 0;
}
bool HpetDeadlinePassed(u64)
{
    return true;
}

void EnablePciDecode(pci::DeviceAddress addr)
{
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    pci::PciConfigWrite32(addr, 0x04, (cmd_status & 0xFFFFu) | kPciCmdMmio);
}

// The controller owns these fake "pages" once programmed; NvmeDmaFree checks
// it can no longer reach them.
constexpr mm::PhysAddr kAdminSq = 0x10000, kAdminCq = 0x11000, kIoSq = 0x12000, kIoCq = 0x13000, kPrp = 0x14000;
alignas(4096) u8 g_io_buf[kIoBufPages * 4096];

bool ResetAndEnable(Controller& ctrl)
{
    pci::PciConfigWrite32(ctrl.pci_addr, 0x04, kPciCmdMmio | kPciCmdBusMaster); // as production, once RDY=0
    ctrl.admin.sq_phys = kAdminSq;
    ctrl.admin.cq_phys = kAdminCq;
    Reg32(ctrl, kRegCc) = kCcEnable;
    ModelTick();
    ctrl.io_buf_virt = g_io_buf;
    ctrl.io_buf_phys = mm::VirtToPhys(g_io_buf);
    ctrl.prp_list_phys = kPrp;
    return true;
}
bool IdentifyController(Controller&)
{
    return true;
}
void ConfigurePowerAndQueues(Controller&) {}
bool ReadSmartLogInternal(Controller&, NvmeSmartLog*)
{
    return false;
}
bool EnumerateNamespaces(Controller& ctrl)
{
    if (g_fail_at == FailAt::Enumerate)
        return false;
    ctrl.ns_sector_count = 1u << 20;
    ctrl.ns_sector_size = 512u;
    return true;
}
bool CreateIoQueues(Controller& ctrl)
{
    ctrl.io.sq_phys = kIoSq;
    ctrl.io.cq_phys = kIoCq;
    return g_fail_at != FailAt::CreateIoQueues;
}
bool RegisterAsBlockDevice(Controller& ctrl)
{
    if (g_fail_at == FailAt::Register)
        return false;
    ctrl.ns_block_handles[0] = 3u;
    ctrl.block_handle = 3u;
    return true;
}

void NvmeDmaFree(Controller& ctrl, mm::PhysAddr phys, u64 pages)
{
    if (phys == 0 || pages == 0u)
        return;
    FreeRecord r{};
    r.phys = phys;
    r.cc_enabled = (Reg32(ctrl, kRegCc) & kCcEnable) != 0u;
    r.rdy = (Reg32(ctrl, kRegCsts) & kCstsReady) != 0u;
    r.bus_master = (g_pci_cmd & kPciCmdBusMaster) != 0u;
    r.vector_freed = !g_freed_vectors.empty();
    g_frees.push_back(r);
}

// clang-format off
#include "w3uc1_wait_not_ready.inc"
#include "w3uc1_free_dma.inc"
#include "w3uc1_stop_dma.inc"
#include "w3uc1_abort_bringup.inc"
#include "w3uc1_bringup_bound.inc"
// clang-format on
// The pre-fix source never calls WaitControllerNotReady from these functions.
[[maybe_unused]] bool (*const g_keep_wait_not_ready)(Controller&) = &WaitControllerNotReady;

} // namespace
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos::drivers::storage;

void Reset(FailAt fail)
{
    std::memset(g_mmio, 0, sizeof(g_mmio));
    Mmio32(0x00) = 0x00FF0000u | 63u; // CAP: MQES=63, TO=0xFF, MPSMIN=MPSMAX=0
    Mmio32(0x08) = 0x00010400u;       // VS 1.4
    g_pci_cmd = 0x0000u;
    g_rdy_stuck = false;
    g_bme_ignored = false;
    g_freed_vectors.clear();
    g_frees.clear();
    g_fail_at = fail;
    g_unregistered = 0;
    g_ctrls[0] = Controller{};
    g_cached_ctrls[0] = CachedNvmeCtrl{};
}

duetos::drivers::pci::Device Dev()
{
    duetos::drivers::pci::Device d{};
    d.vendor_id = 0x1B36;
    d.device_id = 0x0010;
    return d;
}

// Every page freed after a failed probe must be unreachable: the controller is
// disabled (CC.EN=0, RDY=0) or cannot master memory (BME=0), and a bound
// vector (MSI-X is bound after namespace enumeration) is back in the pool
// before the first free.
void ExpectStoppedBeforeEveryFree(const char* label, bool vector_bound)
{
    EXPECT_TRUE(!g_frees.empty());
    for (const FreeRecord& r : g_frees)
    {
        const bool disabled = !r.cc_enabled && !r.rdy;
        if (!(disabled || !r.bus_master))
            std::printf("  [%s] page 0x%llx freed with the controller live\n", label,
                        static_cast<unsigned long long>(r.phys));
        EXPECT_TRUE(disabled || !r.bus_master);
        EXPECT_EQ(r.vector_freed, vector_bound);
    }
    EXPECT_EQ(g_freed_vectors.size(), vector_bound ? 1u : 0u);
    if (!g_freed_vectors.empty())
        EXPECT_EQ(g_freed_vectors[0], g_bound_vector);
    EXPECT_EQ(g_ctrls[0].irq_vector, 0u);
    EXPECT_EQ(g_pci_cmd & 0x4u, 0u);
    EXPECT_FALSE(g_ctrls[0].online);
}

void TestFailAfterEnable(FailAt fail, const char* label)
{
    Reset(fail);
    EXPECT_FALSE(BringUpControllerBound(Dev(), 0));
    ExpectStoppedBeforeEveryFree(label, fail != FailAt::Enumerate);
    EXPECT_FALSE(g_ctrls[0].dma_quiesce_failed);
}

void TestSuccessKeepsControllerLive()
{
    Reset(FailAt::None);
    EXPECT_TRUE(BringUpControllerBound(Dev(), 0));
    EXPECT_TRUE(g_frees.empty());
    EXPECT_TRUE(g_freed_vectors.empty());
    EXPECT_EQ(g_ctrls[0].irq_vector, g_bound_vector);
    EXPECT_NE(Mmio32(0x14) & 1u, 0u);
    EXPECT_TRUE(g_ctrls[0].online);
}

// RDY stuck at 1: the BME clear alone makes the pages unreachable, so they are
// still freed (not leaked).
void TestRdyStuckFallsBackToBusMaster()
{
    Reset(FailAt::Enumerate);
    g_rdy_stuck = true;
    EXPECT_FALSE(BringUpControllerBound(Dev(), 0));
    ExpectStoppedBeforeEveryFree("rdy-stuck", false);
    EXPECT_FALSE(g_ctrls[0].dma_quiesce_failed);
}

// Neither RDY=0 nor a BME write can be confirmed (RDY stuck, config space
// reads all-ones): the pages are leaked, never freed.
void TestUnstoppableControllerLeaksPages()
{
    Reset(FailAt::CreateIoQueues);
    g_rdy_stuck = true;
    g_bme_ignored = true;
    EXPECT_FALSE(BringUpControllerBound(Dev(), 0));
    EXPECT_TRUE(g_ctrls[0].dma_quiesce_failed);
    EXPECT_TRUE(g_frees.empty());
    EXPECT_EQ(g_ctrls[0].admin.sq_phys, 0u); // fields still reset, pages forgotten
    EXPECT_EQ(g_freed_vectors.size(), 1u);
}
} // namespace

int main()
{
    TestSuccessKeepsControllerLive();
    TestFailAfterEnable(FailAt::Enumerate, "enumerate");
    TestFailAfterEnable(FailAt::CreateIoQueues, "create-io-queues");
    TestFailAfterEnable(FailAt::Register, "register");
    TestRdyStuckFallsBackToBusMaster();
    TestUnstoppableControllerLeaksPages();
    return ::duetos_host_test::finish_main("storage_nvme_bringup_abort_w3u_c1");
}
