// What the wired NIC drivers accept as proof that a card can no longer write
// to memory: bus mastering read back as off, or no function in the slot at
// all. Runs the real stop functions of the e1000, PCnet and Intel igb/igc
// drivers over a fake config space. The RTL8125 has its own test
// (test_nic_rtl8125_path.cpp).

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/net/net.h"
#include "drivers/net/pcnet.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "nic_path_stubs.h"

#if __has_include("drivers/net/nic_absent.h")
#include "drivers/net/nic_absent.h"
#endif
#if __has_include("drivers/irq_poll_gate.h")
#include "drivers/irq_poll_gate.h"
#endif

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;

enum class Slot
{
    Answers,         // the function is there and obeys
    BusMasterStuck,  // it is there and does not let go of bus mastering
    Absent,          // no function: every read returns ones
};
Slot g_slot = Slot::Answers;
u16 g_command = 0;

void InsertCard(Slot slot)
{
    nic_path::ResetServices();
    g_slot = slot;
    g_command = 0x0007;
}
} // namespace

namespace duetos::sched
{
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    SchedSleepTicks(1);
    return WaitQueueBlockResult::TimedOut;
}
} // namespace duetos::sched

namespace duetos::drivers::pci
{
u16 PciConfigRead16(DeviceAddress, u8 offset)
{
    if (g_slot == Slot::Absent)
        return 0xFFFF;
    return offset == 0x04 ? g_command : u16{0};
}
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    if (g_slot == Slot::Absent)
        return 0xFFFFFFFFu;
    return offset == 0x00 ? 0x100E8086u : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04)
        g_command = static_cast<u16>(value | (g_slot == Slot::BusMasterStuck ? 0x0004u : 0u));
}
void PciMsixFunctionMask(DeviceAddress) {}
} // namespace duetos::drivers::pci

namespace duetos::drivers::net
{
namespace e1000_t
{
constexpr u16 kPciCommandMemorySpace = 1u << 1;
constexpr u16 kPciCommandBusMaster = 1u << 2;
constexpr u64 kE1000RegStatus = 0x00008;
constexpr u64 kE1000RegIcr = 0x000C0;
constexpr u64 kE1000RegImc = 0x000D8;
constexpr u64 kE1000RegRctl = 0x00100;
constexpr u64 kE1000RegTctl = 0x00400;

// clang-format off
#include "ngt_e1000_rx_desc.inc"
#include "ngt_e1000_tx_desc.inc"
#include "ngt_e1000_context.inc"
// clang-format on

void E1000Write(E1000Ctx&, u64, u32) {}
u32 E1000Read(E1000Ctx&, u64)
{
    return g_slot == Slot::Absent ? 0xFFFFFFFFu : 0u;
}
void E1000Delay() {}
bool E1000Reset(E1000Ctx&)
{
    return true;
}
void E1000MarkGone(E1000Ctx& ctx, u32, const char*)
{
    ctx.gone = true;
}
u32 E1000DrainRx(E1000Ctx&, u32)
{
    return 0;
}
[[maybe_unused]] void E1000ArmRxInterrupt(E1000Ctx&) {}

// clang-format off
#include "ngt_e1000_is_gone.inc"
#include "ngt_e1000_update_command.inc"
#include "ngt_e1000_disable_bme.inc"
#include "ngt_e1000_restore_command.inc"
#include "ngt_e1000_disarm_gone.inc"
#include "ngt_e1000_disable_hardware.inc"
#include "ngt_e1000_poll_entry.inc"
// clang-format on
} // namespace e1000_t

namespace pcnet_t
{
namespace contract = ::duetos::drivers::net::pcnet_contract;
namespace stack = ::duetos::net;
constexpr u16 kPciCommandIoSpace = 1u << 0;
constexpr u16 kPciCommandBusMaster = 1u << 2;

// clang-format off
#include "npp_context.inc"
// clang-format on

void WriteCsr(PcnetCtx&, u16, u16) {}
u32 ReadCsrRaw32(PcnetCtx&, u16)
{
    return g_slot == Slot::Absent ? 0xFFFFFFFFu : contract::kCsr0Stop;
}
void DelayController() {}
void PcnetMarkGone(PcnetCtx& ctx, u32, const char*)
{
    ctx.gone = true;
}

// clang-format off
#include "ngt_pcnet_update_command.inc"
#include "ngt_pcnet_disable_bme.inc"
#include "ngt_pcnet_restore_command.inc"
#include "ngt_pcnet_stop.inc"
// clang-format on
} // namespace pcnet_t

namespace intel_t
{
constexpr u16 kPciCommandMemorySpace = 1u << 1;
constexpr u16 kPciCommandBusMaster = 1u << 2;
#include "ngt_intel_restore_command.inc"
} // namespace intel_t

namespace
{

u8 g_mmio[16];

e1000_t::E1000Ctx g_e1000;
void RunningE1000(bool marked_gone)
{
    g_e1000 = {};
    g_e1000.pci_command_saved = true;
    g_e1000.pci_command_original = 0x0007;
    g_e1000.dma_armed = true;
    g_e1000.mmio = g_mmio;
    g_e1000.gone = marked_gone;
}

void TestE1000()
{
    for (const bool marked_gone : {true, false})
    {
        InsertCard(Slot::Absent);
        RunningE1000(marked_gone);
        EXPECT_TRUE(e1000_t::E1000DisableHardware(g_e1000));
        EXPECT_FALSE(g_e1000.dma_armed); // E1000FreeDmaStorage asserts this

        InsertCard(Slot::BusMasterStuck);
        RunningE1000(marked_gone);
        EXPECT_FALSE(e1000_t::E1000DisableHardware(g_e1000));
        EXPECT_TRUE(g_e1000.dma_armed);

        InsertCard(Slot::Answers);
        RunningE1000(marked_gone);
        EXPECT_TRUE(e1000_t::E1000DisableHardware(g_e1000));
        EXPECT_EQ(g_command & 0x0004u, 0u);
    }
    // Bring-up failed before bus mastering was on, then the card vanished.
    InsertCard(Slot::Absent);
    RunningE1000(false);
    g_e1000.dma_armed = false;
    EXPECT_TRUE(e1000_t::E1000DisableHardware(g_e1000));
}

void RetireE1000Worker()
{
    DriverWorkerLease& lease = g_e1000.rx_worker;
    (void)DriverWorkerLeaseRequestRetire(&lease, DriverWorkerLeaseActiveGeneration(&lease));
}

void TestE1000WorkerCanStillBeJoined()
{
    InsertCard(Slot::Absent);
    RunningE1000(true);
    DriverWorkerLease& lease = g_e1000.rx_worker;
    const u64 generation = DriverWorkerLeasePrepare(&lease);
    nic_path::g_on_sleep = &RetireE1000Worker; // shutdown asks only now
    e1000_t::E1000RxPollEntry(&g_e1000);
    EXPECT_TRUE(DriverWorkerLeaseIsAcknowledged(&lease, generation));
    EXPECT_TRUE(DriverWorkerLeaseRelease(&lease, generation));
}

void TestPcnet()
{
    const auto running = [](bool marked_gone)
    {
        pcnet_t::PcnetCtx ctx{};
        ctx.pci_command_saved = true;
        ctx.pci_command_original = 0x0005;
        ctx.dma_armed = true;
        ctx.dma_published = true;
        ctx.gone = marked_gone;
        return ctx;
    };
    for (const bool marked_gone : {true, false})
    {
        InsertCard(Slot::Absent);
        pcnet_t::PcnetCtx ctx = running(marked_gone);
        EXPECT_TRUE(pcnet_t::StopHardwareAndDisarm(ctx));
        EXPECT_FALSE(ctx.dma_armed);
        EXPECT_FALSE(ctx.dma_published);

        InsertCard(Slot::BusMasterStuck);
        ctx = running(marked_gone);
        EXPECT_FALSE(pcnet_t::StopHardwareAndDisarm(ctx));
        EXPECT_TRUE(ctx.dma_published);
    }
    InsertCard(Slot::Answers);
    pcnet_t::PcnetCtx ctx = running(false);
    EXPECT_TRUE(pcnet_t::StopHardwareAndDisarm(ctx));
}

void TestIntelWired()
{
    InsertCard(Slot::Absent);
    EXPECT_TRUE(intel_t::RestorePciCommandSafe({}, 0x0007));
    InsertCard(Slot::BusMasterStuck);
    EXPECT_FALSE(intel_t::RestorePciCommandSafe({}, 0x0007));
    InsertCard(Slot::Answers);
    EXPECT_TRUE(intel_t::RestorePciCommandSafe({}, 0x0007));
}

} // namespace
} // namespace duetos::drivers::net

int main()
{
    using namespace duetos::drivers::net;
    TestE1000();
    TestE1000WorkerCanStillBeJoined();
    TestPcnet();
    TestIntelWired();
    return ::duetos_host_test::finish_main("nic_gone_teardown");
}
