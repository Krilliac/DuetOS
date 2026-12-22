// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio NVMe findings:
//   - db:s16:03: QuiesceController and StopControllerDma must read back PCI
//     Command.BME after clearing it; if CSTS.RDY stays 1 AND Command.BME reads
//     back as still set (sticky BME), dma_quiesce_failed must be latched true
//     and FreeControllerDmaResources must retain (never free) DMA pages.
//   - gm:s16:05: BringUpControllerBound must reject undersized BAR0 (< 0x1008),
//     all-ones CAP/VS decode, and BAR0 windows too small for CAP.DSTRD QID 1
//     doorbells before any out-of-bounds MMIO access or queue bring-up.
//
// Production functions compiled verbatim via host_kernel_function:
//   WaitControllerNotReady, QuiesceController, FreeControllerDmaResources,
//   StopControllerDma, AbortBringUp, BringUpControllerBound.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "diag/fma/ereport.h"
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
// Dynamically sized BAR0 window so ASan catches any out-of-bounds MMIO read/write.
std::vector<duetos::u8> g_mmio;
duetos::u64 g_bar0_size = 0x2000u;
duetos::u32 g_pci_cmd = 0x0000u;
bool g_rdy_stuck = false;
bool g_bme_sticky = false; // PCI Command writes succeed syntactically, BME stays 1 on readback
bool g_pci_gone = false;
bool g_fail_create_io = false;
duetos::u32 g_reset_enable_calls = 0u;
duetos::u32 g_dma_frees = 0u;
duetos::u32 g_freed_vectors = 0u;

duetos::u32& Mmio32(duetos::u64 off)
{
    return *reinterpret_cast<duetos::u32*>(g_mmio.data() + off);
}

void ModelTick()
{
    if (g_mmio.size() < 0x20u)
        return;
    const bool en = (Mmio32(0x14u) & 1u) != 0u;
    if (en)
        Mmio32(0x1Cu) |= 1u;
    else if (!g_rdy_stuck)
        Mmio32(0x1Cu) &= ~1u;
}
} // namespace

namespace duetos::mm
{
void* MapMmio(PhysAddr, u64)
{
    return g_mmio.data();
}
void* MapMmioShared(PhysAddr, u64)
{
    return g_mmio.data();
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
void IrqFreeVector(u8)
{
    ++g_freed_vectors;
}
} // namespace duetos::arch

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    if (g_pci_gone)
        return 0xFFFFFFFFu;
    return offset == 0x04u ? g_pci_cmd : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset != 0x04u || g_pci_gone)
        return;
    if (g_bme_sticky)
        g_pci_cmd = (value & 0xFFFFu) | 0x0004u; // BME bit refuses to clear
    else
        g_pci_cmd = value & 0xFFFFu;
}
void PciMsixFunctionMask(DeviceAddress) {}
Bar PciReadBar(DeviceAddress, u8)
{
    Bar b{};
    b.address = 0xFE000000u;
    b.size = g_bar0_size;
    b.is_64bit = true;
    return b;
}
::duetos::core::Result<u8> PciMsixBindSimple(DeviceAddress, u16, ::duetos::arch::IrqHandler, MsixRoute*)
{
    return u8{0x62u};
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
bool BlockDeviceUnregister(u32)
{
    return true;
}

namespace
{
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
constexpr u64 kFallbackPauseBudget = 32u;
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
    return false;
}
u64 HpetDeadlineMs(u64)
{
    return 0;
}
bool HpetDeadlinePassed(u64)
{
    return true;
}
bool NvmePanicBypassLocks()
{
    return false;
}

void EnablePciDecode(pci::DeviceAddress addr)
{
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    pci::PciConfigWrite32(addr, 0x04, (cmd_status & 0xFFFFu) | kPciCmdMmio);
}

alignas(4096) u8 g_io_buf[kIoBufPages * 4096];

bool ResetAndEnable(Controller& ctrl)
{
    ++g_reset_enable_calls;
    pci::PciConfigWrite32(ctrl.pci_addr, 0x04, kPciCmdMmio | kPciCmdBusMaster); // as production, once RDY=0
    ctrl.admin.sq_phys = 0x10000u;
    ctrl.admin.cq_phys = 0x11000u;
    Reg32(ctrl, kRegCc) = kCcEnable;
    ModelTick();
    ctrl.io_buf_virt = g_io_buf;
    ctrl.io_buf_phys = mm::VirtToPhys(g_io_buf);
    ctrl.prp_list_phys = 0x14000u;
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
    ctrl.ns_sector_count = 1u << 20;
    ctrl.ns_sector_size = 512u;
    return true;
}
bool CreateIoQueues(Controller& ctrl)
{
    ctrl.io.sq_phys = 0x12000u;
    ctrl.io.cq_phys = 0x13000u;
    return !g_fail_create_io;
}
bool RegisterAsBlockDevice(Controller& ctrl)
{
    ctrl.ns_block_handles[0] = 3u;
    ctrl.block_handle = 3u;
    return true;
}
void NvmeDmaFree(Controller&, mm::PhysAddr phys, u64 pages)
{
    if (phys != 0u && pages != 0u)
        ++g_dma_frees;
}

// clang-format off
#include "dpn_wait_not_ready.inc"
#include "dpn_quiesce.inc"
#include "dpn_free_dma.inc"
#include "dpn_stop_dma.inc"
#include "dpn_abort_bringup.inc"
#include "dpn_bringup_bound.inc"
// clang-format on

} // namespace
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

void ResetHarness(u64 bar0_size, u64 cap_val = 0x0000000000FF003FULL, u32 vs_val = 0x00010400u)
{
    g_bar0_size = bar0_size;
    g_mmio.assign(static_cast<std::size_t>(bar0_size), 0u);
    if (bar0_size >= 0x08u)
        std::memcpy(g_mmio.data() + 0x00u, &cap_val, sizeof(cap_val));
    if (bar0_size >= 0x0Cu)
        std::memcpy(g_mmio.data() + 0x08u, &vs_val, sizeof(vs_val));
    g_pci_cmd = 0x0006u;
    g_rdy_stuck = false;
    g_bme_sticky = false;
    g_pci_gone = false;
    g_fail_create_io = false;
    g_reset_enable_calls = 0u;
    g_dma_frees = 0u;
    g_freed_vectors = 0u;
    g_ctrls[0] = Controller{};
    g_cached_ctrls[0] = CachedNvmeCtrl{};
}

duetos::drivers::pci::Device MakeDev()
{
    duetos::drivers::pci::Device d{};
    d.vendor_id = 0x1B36u;
    d.device_id = 0x0010u;
    return d;
}

// db:s16:03 (QuiesceController): RDY stuck=1 and sticky BME=1 must latch
// dma_quiesce_failed = true rather than claiming quiescence after the write.
void TestQuiesceStickyBmeLatchesFailed()
{
    ResetHarness(0x2000u);
    Controller& ctrl = g_ctrls[0];
    ctrl.index = 0u;
    ctrl.mmio = g_mmio.data();
    ctrl.has_pci_addr = true;
    ctrl.online = true;
    Mmio32(0x14u) = 1u; // CC.EN = 1
    Mmio32(0x1Cu) = 1u; // CSTS.RDY = 1
    g_rdy_stuck = true;
    g_bme_sticky = true;

    QuiesceController(ctrl, "sticky-bme-timeout");
    EXPECT_TRUE(ctrl.dma_quiesce_failed);
    EXPECT_FALSE(ctrl.online);
}

// db:s16:03 (StopControllerDma + AbortBringUp): bring-up failure when RDY is
// stuck=1 and PCI Command.BME refuses to clear must latch dma_quiesce_failed
// and retain (zero frees) all DMA pages.
void TestStopDmaStickyBmeRetainsPages()
{
    ResetHarness(0x2000u);
    g_fail_create_io = true;
    g_rdy_stuck = true;
    g_bme_sticky = true;

    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_TRUE(g_ctrls[0].dma_quiesce_failed);
    EXPECT_EQ(g_dma_frees, 0u);
}

// gm:s16:05: undersized BAR0 (< 0x1008) must be rejected before MMIO mapping or
// queue setup.
void TestUndersizedBar0Rejected()
{
    ResetHarness(0x100u);
    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_EQ(g_reset_enable_calls, 0u);

    ResetHarness(0x1004u);
    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_EQ(g_reset_enable_calls, 0u);
}

// gm:s16:05: CAP.DSTRD=15 gives 128 KiB doorbell stride (QID 1 CQ doorbell at
// 0x61000) which overflows an 8 KiB BAR0; must be rejected before ResetAndEnable.
void TestLargeDstrdExceedingBar0Rejected()
{
    const u64 cap_dstrd15 = (15ULL << 32u) | 0x00FF003FULL;
    ResetHarness(0x2000u, cap_dstrd15, 0x00010400u);
    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_EQ(g_reset_enable_calls, 0u);
}

// gm:s16:05: all-ones CAP or VS decode must fail closed before ResetAndEnable.
void TestAllOnesCapOrVsRejected()
{
    ResetHarness(0x2000u, ~0ULL, 0x00010400u);
    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_EQ(g_reset_enable_calls, 0u);

    ResetHarness(0x2000u, 0x0000000000FF003FULL, 0xFFFFFFFFu);
    EXPECT_FALSE(BringUpControllerBound(MakeDev(), 0u));
    EXPECT_EQ(g_reset_enable_calls, 0u);
}

} // namespace

int main()
{
    TestQuiesceStickyBmeLatchesFailed();
    TestStopDmaStickyBmeRetainsPages();
    TestUndersizedBar0Rejected();
    TestLargeDstrdExceedingBar0Rejected();
    TestAllOnesCapOrVsRejected();
    return ::duetos_host_test::finish_main("dp_nvme_hardening");
}
