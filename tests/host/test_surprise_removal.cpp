// Hosted unit & contract test for xHCI + wired NIC surprise-removal detection.
// Covers kernel/drivers/usb/xhci.{h,cpp} + xhci_{ring,event,xfer}.cpp and
// kernel/drivers/net/{net,pcnet}.h + rtl8125_contract.h.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/net/net.h"
#include "drivers/net/pcnet.h"
#include "drivers/net/rtl8125_contract.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"

#include <array>
#include <cstdint>

namespace
{

struct SurpriseTestCounters
{
    duetos::u32 ereport_posts = 0;
    duetos::u32 warn_logs = 0;
    duetos::u32 gamepad_disconnects = 0;
    duetos::u32 sleep_ticks = 0;
    duetos::u32 probe_fires = 0;
    duetos::u64 last_ereport_target = 0;
    duetos::u64 last_ereport_aux0 = 0;
} g_counters;

std::array<duetos::u8, 4096> g_alloc_page{};
} // namespace

namespace duetos::drivers::usb::xhci::internal
{
constinit ControllerInfo g_controllers[kMaxControllers] = {};
constinit u32 g_controller_count = 0;
constinit bool g_init_done = false;
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
constinit u32 g_device_count = 0;
constinit PollTaskArg g_poll_args[kMaxControllers] = {};
constinit Runtime g_poll_rt[kMaxControllers] = {};

void BuildConfigureEndpointInputContext(void*, u32, u8, u8, u8, u32, u32, u32, u64, u8) {}
const char* CompletionCodeName(u32)
{
    return "stub";
}
bool DoControlInActual(Runtime&, DeviceState*, u8, u8, u16, u16, u16, const char*, u16*)
{
    return false;
}
bool ControlOutWithData(Runtime&, DeviceState*, u8, u8, u16, u16, const void*, u16, const char*)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    return reinterpret_cast<PhysAddr>(g_alloc_page.data());
}
void* PhysToVirt(PhysAddr phys)
{
    return reinterpret_cast<void*>(phys);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void GamepadDisconnect(u32)
{
    ++g_counters.gamepad_disconnects;
}
} // namespace duetos::drivers::input

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    ++g_counters.sleep_ticks;
}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    ++g_counters.probe_fires;
}
} // namespace duetos::debug

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64 target_id, u64 aux0, u64, const char*)
{
    ++g_counters.ereport_posts;
    g_counters.last_ereport_target = target_id;
    g_counters.last_ereport_aux0 = aux0;
}
} // namespace duetos::diag::fma

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogWithValue(LogLevel level, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogWithString(LogLevel level, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogWith2Values(LogLevel level, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogA(LogLevel level, LogArea, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogAWithValue(LogLevel level, LogArea, const char*, const char*, u64, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
void LogAWith2Values(LogLevel level, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*,
                     u32)
{
    if (level == LogLevel::Warn)
        ++g_counters.warn_logs;
}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

int main()
{
    using namespace duetos;
    using namespace duetos::drivers::net;
    using namespace duetos::drivers::usb::xhci;
    using namespace duetos::drivers::usb::xhci::internal;

    // 1. xHCI surprise-removal predicates
    EXPECT_FALSE(XhciStatusGone(0u));
    EXPECT_FALSE(XhciStatusGone(kStsHcHalted));
    EXPECT_TRUE(XhciStatusGone(kXhciMmioGone));
    EXPECT_TRUE(XhciStatusGone(kXhciUsbStsHse));
    EXPECT_TRUE(XhciStatusGone(kXhciUsbStsHce));

    EXPECT_FALSE(XhciPortDeviceGone(kPortScCcs | kPortScPed));
    EXPECT_TRUE(XhciPortDeviceGone(0u));
    EXPECT_TRUE(XhciPortDeviceGone(kXhciMmioGone));

    // 2. Wired NIC surprise-removal and link predicates
    EXPECT_FALSE(E1000StatusGone(0x00000083u));
    EXPECT_TRUE(E1000StatusGone(kNicMmioGone));
    EXPECT_TRUE(E1000StatusLinkUp(0x00000082u));
    EXPECT_FALSE(E1000StatusLinkUp(0x00000080u));
    EXPECT_FALSE(E1000StatusLinkUp(kNicMmioGone));

    EXPECT_FALSE(pcnet_contract::Csr0IoGone(0x00000133u));
    EXPECT_TRUE(pcnet_contract::Csr0IoGone(pcnet_contract::kIoGone));
    EXPECT_TRUE(pcnet_contract::Csr0IoGone(0x0000FFFFu));
    EXPECT_TRUE(pcnet_contract::Csr0IoGone(pcnet_contract::kCsr0Start | pcnet_contract::kCsr0Stop));

    EXPECT_FALSE(rtl8125::contract::MmioWordGone(0x0000000Eu));
    EXPECT_TRUE(rtl8125::contract::MmioWordGone(rtl8125::contract::kMmioGone));
    EXPECT_TRUE(rtl8125::contract::PhyStatusLinkUp(0x02u));
    EXPECT_FALSE(rtl8125::contract::PhyStatusLinkUp(0x00u));
    EXPECT_FALSE(rtl8125::contract::PhyStatusLinkUp(0xFFu));

    // 3. xHCI PollUntil bails immediately on kXhciMmioGone without spinning 1M iterations
    std::array<volatile u32, 16> fake_op{};
    fake_op[kOpUsbSts / 4] = kXhciMmioGone;
    EXPECT_FALSE(PollUntil(reinterpret_cast<volatile u8*>(fake_op.data()), kOpUsbSts, kStsCnr, 0, 1'000'000));

    fake_op[kOpUsbSts / 4] = 0;
    EXPECT_TRUE(PollUntil(reinterpret_cast<volatile u8*>(fake_op.data()), kOpUsbSts, kStsCnr, 0, 10));

    // 4. xHCI WaitEvent & offline latch: empty event ring + USBSTS == kXhciMmioGone
    //    must bail on the first check, latch controller + devices gone, disconnect
    //    gamepad slots, emit WARN + ereport exactly once (idempotent latch), and
    //    cause subsequent XhciBulkPoll / XhciInterruptInPoll / SubmitCmd to fail fast
    //    without sleeping ticks.
    g_counters = {};
    std::array<Trb, 16> fake_evt{};
    std::array<Trb, 16> fake_cmd{};
    std::array<u32, 16> fake_db{};
    std::array<u8, 64> fake_scratch{};

    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controller_count = 1;

    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.op = reinterpret_cast<volatile u8*>(fake_op.data());
    rt.evt_ring = fake_evt.data();
    rt.evt_slots = 16;
    rt.evt_cycle = 1;
    rt.cmd_ring = fake_cmd.data();
    rt.cmd_slots = 16;
    rt.cmd_cycle = 1;
    rt.db_base = fake_db.data();
    rt.info = &g_controllers[0];

    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.slot_id = 1;
    dev.port_num = 1;
    dev.ctrlr_idx = 0;
    dev.scratch_virt = fake_scratch.data();
    dev.hid_ep_count = 1;
    dev.hid_eps[0].is_gamepad = true;
    dev.hid_eps[0].gamepad_slot = 2;
    dev.bulk_in_ready = true;
    dev.bulk_in_ep_addr = 0x81;
    dev.bulk_in_ring = fake_cmd.data();
    dev.bulk_in_ring_slots = 16;
    dev.evt_in_ready = true;
    dev.evt_in_ep_addr = 0x82;
    dev.evt_in_ring = fake_cmd.data();
    dev.evt_in_ring_slots = 16;
    g_device_count = 1;

    fake_op[kOpUsbSts / 4] = kXhciMmioGone;
    Trb ev_out{};
    EXPECT_FALSE(WaitEvent(rt, 0x1000, kTrbTypeCmdCompletion, &ev_out, 4'000'000));
    EXPECT_TRUE(rt.gone);
    EXPECT_TRUE(dev.gone);
    EXPECT_EQ(g_counters.gamepad_disconnects, 1u);
    EXPECT_EQ(g_counters.ereport_posts, 2u); // 1 for drv.xhci.dev + 1 for drv.xhci
    EXPECT_EQ(g_counters.probe_fires, 2u);
    EXPECT_EQ(g_counters.warn_logs, 2u);

    // Latch is idempotent: re-checking / subsequent ops log nothing more and never sleep.
    EXPECT_TRUE(XhciCheckControllerGone(rt, "recheck"));
    EXPECT_EQ(SubmitCmd(rt, kTrbTypeNoOp, 0, 0, 0, 0), 0ULL);
    EXPECT_FALSE(XhciControlIn(1, 0x80, 0x06, 0x0100, 0, fake_scratch.data(), 8));
    EXPECT_EQ(XhciBulkSubmit(1, 0x81, 0x2000, 64), 0ULL);
    EXPECT_FALSE(XhciBulkPoll(1, 0x81, 0x2000, nullptr, 500'000));
    EXPECT_EQ(XhciInterruptInSubmit(1, 0x82, 0x2000, 16), 0ULL);
    EXPECT_FALSE(XhciInterruptInPoll(1, 0x82, 0x2000, nullptr, 500'000));
    EXPECT_EQ(g_counters.sleep_ticks, 0u);
    EXPECT_EQ(g_counters.ereport_posts, 2u);
    EXPECT_EQ(g_counters.probe_fires, 2u);
    const u32 warns_before_recheck = g_counters.warn_logs;
    EXPECT_TRUE(XhciCheckControllerGone(rt, "recheck-2"));
    EXPECT_EQ(g_counters.warn_logs, warns_before_recheck);

    return duetos_host_test::finish_main("surprise_removal");
}
