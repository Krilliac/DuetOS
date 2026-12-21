// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio virtio-net findings:
//   - gm:s21:00: VirtioNetDetach racing an in-progress VirtioNetRestart
//     (LifecyclePhase::Starting) must NOT steal Stopping, free DMA, or drop
//     the staged transport concurrently with bring-up; MarkDeviceFaulted must
//     keep Starting intact; CompleteStart failure must atomically claim
//     Stopping under lifecycle_lock before VirtioNetRestart invokes
//     QuiesceStartedContext.
//   - gm:s21:01: StopHardwareAndDisarm must NOT synthesize
//     bus_master_disabled=true / device_reset=true when VirtioPciDeviceGone
//     fires on a transient 0xFF device_status read; DMA pages and the MSI-X
//     vector must be retained (MayReleaseDma == false).
//
// Production functions compiled verbatim from kernel/drivers/virtio/virtio_net.cpp
// via host_kernel_function.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "drivers/virtio/virtio_net.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

namespace
{
std::mutex g_spin_mutex;
duetos::u16 g_pci_cmd = 0x0006u;
bool g_bme_sticky = false;
duetos::u32 g_irq_frees = 0u;
duetos::u32 g_dma_frees = 0u;
duetos::u32 g_dma_detach_calls = 0u;
duetos::u32 g_queue_teardowns = 0u;
duetos::u32 g_stack_unbinds = 0u;
alignas(64) duetos::u8 g_common_cfg[0x40] = {};
duetos::mm::DmaDevice* g_fake_dma_dev = reinterpret_cast<duetos::mm::DmaDevice*>(0x12340000ULL);
} // namespace

namespace duetos::mm
{
void DmaDeviceDetach(DmaDevice*)
{
    ++g_dma_detach_calls;
}
void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.virt != nullptr || buf.phys != 0u)
        ++g_dma_frees;
}
} // namespace duetos::mm

namespace duetos::arch
{
u64 ReadRflags()
{
    return 1ULL << 9; // IF=1 (task context)
}
void SerialWrite(const char*) {}
void IrqFreeVector(u8)
{
    ++g_irq_frees;
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mutex.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mutex.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0u;
}
} // namespace duetos::sched

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::pci
{
u16 PciConfigRead16(DeviceAddress, u8 offset)
{
    return offset == 0x04u ? g_pci_cmd : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset != 0x04u)
        return;
    if (g_bme_sticky)
        g_pci_cmd = static_cast<u16>((value & 0xFFFFu) | (1u << 2));
    else
        g_pci_cmd = static_cast<u16>(value & 0xFFFFu);
}
} // namespace duetos::drivers::pci

namespace duetos::net
{
NetInterfaceUnbindResult NetStackUnbindInterface(NetInterfaceBinding, u32)
{
    ++g_stack_unbinds;
    return NetInterfaceUnbindResult::Unbound;
}
} // namespace duetos::net

namespace duetos::drivers::virtio
{
// Mirrors real kernel/drivers/virtio/virtio_pci.cpp:442-452: returns true on a
// single 0xFF read of common_cfg + device_status.
bool VirtioPciDeviceGone(const VirtioPciLayout* layout)
{
    if (layout == nullptr || !layout->present || layout->common_cfg == nullptr)
        return true;
    const u8 status = *reinterpret_cast<volatile u8*>(layout->common_cfg + 0x14u);
    return status == 0xFFu;
}
void VirtioQueueTeardown(VirtioQueue*)
{
    ++g_queue_teardowns;
}
void VirtioDmaFreePage(const VirtioPciLayout*, mm::PhysAddr phys)
{
    if (phys != mm::kNullFrame)
        ++g_dma_frees;
}

namespace
{
namespace driver_lifetime = ::duetos::drivers::net;
namespace stack = ::duetos::net;
namespace contract = ::duetos::drivers::virtio::virtio_net_contract;

constexpr u64 kDeviceStatusOffset = 0x14;
constexpr u8 kPciCommandOffset = 0x04;
constexpr u16 kPciCommandBusMaster = 1u << 2;
constexpr u32 kInvalidInterface = ~u32(0);
constexpr u64 kInterruptEnable = 1ULL << 9;

enum class LifecyclePhase : u8
{
    Idle,
    Starting,
    Running,
    Stopping,
    Quarantined,
};

enum class StartDisposition : u8
{
    Begin,
    AlreadyRunning,
    Reject,
};

struct NetState
{
    driver_lifetime::DriverOperationGate operations;
    driver_lifetime::DriverWorkerLease rx_worker;
    sync::SpinLock lifecycle_lock;
    sync::SpinLock tx_lock;

    LifecyclePhase phase;
    VirtioPciLayout layout;
    contract::TransportFingerprint transport_fingerprint;
    u16 pci_command_safe;
    bool transport_staged;
    VirtioQueue txq;
    VirtioQueue rxq;
    stack::NetInterfaceBinding stack_binding;
    bool stack_bound;
    bool dma_armed;
    bool dma_published;
    bool device_faulted;
    bool detach_requested;
    bool s3_suspended;
    u64 negotiated_features;
    u32 iface_index;
    VirtioNetActivation activation;
    u8 mac[6];
    mm::PhysAddr header_phys;
    u8* header_virt;
    mm::PhysAddr tx_buffer_phys;
    u8* tx_buffer_virt;
    mm::DmaBuffer rx_dma;
    mm::PhysAddr rx_buffer_phys[contract::kRxSlots];
    u8* rx_buffer_virt[contract::kRxSlots];
    u32 rx_posted_mask;
    irq_poll::Gate rx_gate;
    u8 irq_vector;
    u64 irq_notifications;
};

NetState g_net{};

bool WritePciCommand(pci::DeviceAddress address, u16 base_command, bool bus_master_enabled)
{
    const u16 desired = static_cast<u16>(bus_master_enabled ? (base_command | kPciCommandBusMaster)
                                                            : (base_command & ~kPciCommandBusMaster));
    pci::PciConfigWrite32(address, kPciCommandOffset, static_cast<u32>(desired));
    return pci::PciConfigRead16(address, kPciCommandOffset) == desired;
}

// clang-format off
#include "dpvn_try_begin_start.inc"
#include "dpvn_try_begin_stop.inc"
#include "dpvn_set_phase.inc"
#include "dpvn_complete_start.inc"
#include "dpvn_clear_runtime.inc"
#include "dpvn_set_bme.inc"
#include "dpvn_read_status.inc"
#include "dpvn_write_status.inc"
#include "dpvn_reset_device.inc"
#include "dpvn_free_dma.inc"
#include "dpvn_mark_faulted.inc"
#include "dpvn_wait_joins.inc"
#include "dpvn_unbind_stack.inc"
#include "dpvn_retire_unstarted.inc"
#include "dpvn_release_irq.inc"
#include "dpvn_drop_staged.inc"
#include "dpvn_stop_hw.inc"
#include "dpvn_abort_bringup.inc"
#include "dpvn_quiesce_started.inc"
// clang-format on

} // namespace

// clang-format off
#include "dpvn_is_staged.inc"
#include "dpvn_quiesce.inc"
#include "dpvn_detach.inc"
// clang-format on

} // namespace duetos::drivers::virtio

namespace
{
using namespace duetos;
using namespace duetos::drivers::virtio;

duetos::drivers::pci::DeviceAddress TestAddr()
{
    duetos::drivers::pci::DeviceAddress a{};
    a.bus = 0u;
    a.device = 3u;
    a.function = 0u;
    return a;
}

void ResetNet(LifecyclePhase phase)
{
    std::memset(&g_net, 0, sizeof(g_net));
    std::memset(g_common_cfg, 0, sizeof(g_common_cfg));
    g_pci_cmd = 0x0006u;
    g_bme_sticky = false;
    g_irq_frees = 0u;
    g_dma_frees = 0u;
    g_dma_detach_calls = 0u;
    g_queue_teardowns = 0u;
    g_stack_unbinds = 0u;

    g_net.phase = phase;
    g_net.transport_staged = true;
    g_net.transport_fingerprint.address = TestAddr();
    g_net.layout.present = true;
    g_net.layout.cls = VirtioClass::kNetwork;
    g_net.layout.addr = TestAddr();
    g_net.layout.common_cfg = g_common_cfg;
    g_net.layout.dma_device = g_fake_dma_dev;
    g_net.pci_command_safe = 0x0002u; // MEM on, BME off
    g_net.stack_binding = ::duetos::net::kInvalidNetInterfaceBinding;
    g_net.iface_index = 0u;
    g_net.dma_armed = true;
    g_net.dma_published = true;
    g_net.header_phys = 0x100000u;
    g_net.tx_buffer_phys = 0x101000u;
    g_net.rx_dma.phys = 0x102000u;
    g_net.rx_dma.virt = reinterpret_cast<void*>(0x102000u);
    g_net.irq_vector = 0x55u;
}

// gm:s21:00 case 1: VirtioNetDetach arriving while VirtioNetRestart owns
// LifecyclePhase::Starting must NOT race into Stopping / FreeDmaStorage /
// DropStagedTransport; it must leave Starting intact, latch device_faulted,
// and let CompleteStart atomically claim Stopping for exclusive rollback.
void TestDetachDuringStartingDoesNotStealTeardown()
{
    ResetNet(LifecyclePhase::Idle);
    VirtioNetActivation act{};
    EXPECT_EQ(TryBeginStart(g_net, TestAddr(), 0u, &act), StartDisposition::Begin);
    EXPECT_EQ(g_net.phase, LifecyclePhase::Starting);
    EXPECT_TRUE(::duetos::drivers::net::DriverOperationGateOpen(&g_net.operations));
    g_net.stack_bound = true;

    // Concurrent detach arrives mid-bring-up while Starting is in flight.
    EXPECT_FALSE(VirtioNetDetach(TestAddr()));
    EXPECT_EQ(g_net.phase, LifecyclePhase::Starting);
    EXPECT_TRUE(g_net.device_faulted);
    EXPECT_TRUE(g_net.transport_staged);
    EXPECT_EQ(g_dma_frees, 0u);
    EXPECT_EQ(g_dma_detach_calls, 0u);
    EXPECT_EQ(g_queue_teardowns, 0u);

    // VirtioNetRestart reaches CompleteStart: must fail and atomically claim
    // LifecyclePhase::Stopping so its QuiesceStartedContext has exclusive
    // ownership.
    EXPECT_FALSE(CompleteStart(g_net));
    EXPECT_EQ(g_net.phase, LifecyclePhase::Stopping);

    // Another concurrent VirtioNetDetach during Stopping must also be refused.
    EXPECT_FALSE(VirtioNetDetach(TestAddr()));
    EXPECT_EQ(g_net.phase, LifecyclePhase::Stopping);
    EXPECT_EQ(g_dma_frees, 0u);
    EXPECT_EQ(g_dma_detach_calls, 0u);
}

// gm:s21:00 case 2: MarkDeviceFaulted during Starting must NOT move phase to
// Quarantined (which would let TryBeginStop race bring-up); CompleteStart must
// fail and claim Stopping.
void TestMarkDeviceFaultedDuringStartingKeepsExclusiveOwnership()
{
    ResetNet(LifecyclePhase::Idle);
    VirtioNetActivation act{};
    EXPECT_EQ(TryBeginStart(g_net, TestAddr(), 0u, &act), StartDisposition::Begin);
    EXPECT_TRUE(::duetos::drivers::net::DriverOperationGateOpen(&g_net.operations));
    g_net.stack_bound = true;

    MarkDeviceFaulted(g_net);
    EXPECT_EQ(g_net.phase, LifecyclePhase::Starting);
    EXPECT_TRUE(g_net.device_faulted);

    bool already_idle = false;
    EXPECT_FALSE(TryBeginStop(g_net, &already_idle));
    EXPECT_FALSE(already_idle);

    EXPECT_FALSE(CompleteStart(g_net));
    EXPECT_EQ(g_net.phase, LifecyclePhase::Stopping);
}

// gm:s21:01: transient 0xFF device_status (VirtioPciDeviceGone == true) must
// NOT fake bus_master_disabled=true or device_reset=true; MayReleaseDma must
// return false, dma_published must stay true, and neither DMA pages nor the
// MSI-X vector may be freed.
void TestTransientAllOnesStatusRetainsDmaAndIrqVector()
{
    // Subcase A: status reads 0xFF and BME refuses to clear.
    ResetNet(LifecyclePhase::Stopping);
    g_common_cfg[0x14u] = 0xFFu;
    g_bme_sticky = true;

    const auto proof_a = StopHardwareAndDisarm(g_net, true, true);
    EXPECT_FALSE(proof_a.bus_master_disabled);
    EXPECT_FALSE(proof_a.device_reset);
    EXPECT_FALSE(virtio_net_contract::MayReleaseDma(proof_a));
    EXPECT_TRUE(g_net.dma_published);
    EXPECT_EQ(g_irq_frees, 0u);

    // Subcase B: status reads 0xFF even when PCI Command write clears BME.
    // device_reset is still unconfirmed, so MayReleaseDma MUST be false and
    // DMA pages (and IRQ vector) must NOT be released.
    ResetNet(LifecyclePhase::Stopping);
    g_common_cfg[0x14u] = 0xFFu;
    g_bme_sticky = false;

    const auto proof_b = StopHardwareAndDisarm(g_net, true, true);
    EXPECT_FALSE(proof_b.device_reset);
    EXPECT_FALSE(virtio_net_contract::MayReleaseDma(proof_b));
    EXPECT_TRUE(g_net.dma_published);
    EXPECT_EQ(g_irq_frees, 0u);
    EXPECT_EQ(g_dma_frees, 0u);

    // Subcase C: AbortBringUp with transient 0xFF status must also quarantine
    // and retain DMA pages and IRQ vector instead of freeing them.
    ResetNet(LifecyclePhase::Starting);
    g_common_cfg[0x14u] = 0xFFu;
    g_bme_sticky = false;
    EXPECT_FALSE(AbortBringUp(g_net, 0u));
    EXPECT_EQ(g_net.phase, LifecyclePhase::Quarantined);
    EXPECT_EQ(g_dma_frees, 0u);
    EXPECT_EQ(g_irq_frees, 0u);
}

} // namespace

int main()
{
    TestDetachDuringStartingDoesNotStealTeardown();
    TestMarkDeviceFaultedDuringStartingKeepsExclusiveOwnership();
    TestTransientAllOnesStatusRetainsDmaAndIrqVector();
    return ::duetos_host_test::finish_main("dp_virtio_net_hardening");
}
