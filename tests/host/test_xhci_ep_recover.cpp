// Hosted regression test for drivers-net-usb:bulk-out-timeout-no-reclaim
// part (a), lane L15: the xHCI endpoint reclaim primitive.
//   - the pure sequencer (xhci_ep_recover.cpp): Stop Endpoint first, Reset
//     Endpoint only on Context State Error, Set TR Dequeue last, failures
//     stop the sequence;
//   - XhciEndpointRecover (xhci_xfer.cpp) over a fake command / event ring:
//     the command TRBs it writes (type, slot, DCI, dequeue pointer + DCS),
//     the orphan Stopped event purged from the side cache, the next bulk
//     submit accepted, CLEAR_FEATURE(ENDPOINT_HALT) after a Halted reset,
//     and a failed command leaving the TRB with the caller.
// Real code: kernel/drivers/usb/xhci_{ring,event,xfer,control,ep_recover}.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_ep_recover.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"

#include <array>
#include <cstdint>
#include <vector>

namespace
{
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
void GamepadDisconnect(u32) {}
} // namespace duetos::drivers::input

namespace duetos::sched
{
void SchedSleepTicks(u64) {}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;
namespace epr = duetos::drivers::usb::xhci::eprecover;

// ---------------------------------------------------------------- sequencer

struct Mock
{
    u32 replies[4];
    u32 reply_count;
    epr::Cmd seen[4];
    u32 seen_count;
};

u32 MockIssue(void* raw, epr::Cmd cmd)
{
    auto* m = static_cast<Mock*>(raw);
    if (m->seen_count >= 4)
        return epr::kCmdNoCompletion;
    m->seen[m->seen_count] = cmd;
    const u32 r = m->seen_count < m->reply_count ? m->replies[m->seen_count] : epr::kCmdNoCompletion;
    ++m->seen_count;
    return r;
}

void TestSequencer()
{
    Mock running{{epr::kCcSuccess, epr::kCcSuccess, 0, 0}, 2, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &running) == epr::Outcome::Reclaimed);
    EXPECT_EQ(running.seen_count, 2u);
    EXPECT_TRUE(running.seen[0] == epr::Cmd::StopEndpoint);
    EXPECT_TRUE(running.seen[1] == epr::Cmd::SetTrDequeue);

    Mock halted{{epr::kCcContextStateError, epr::kCcSuccess, epr::kCcSuccess, 0}, 3, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &halted) == epr::Outcome::ReclaimedWasHalted);
    EXPECT_EQ(halted.seen_count, 3u);
    EXPECT_TRUE(halted.seen[0] == epr::Cmd::StopEndpoint);
    EXPECT_TRUE(halted.seen[1] == epr::Cmd::ResetEndpoint);
    EXPECT_TRUE(halted.seen[2] == epr::Cmd::SetTrDequeue);

    Mock stopped{{epr::kCcContextStateError, epr::kCcContextStateError, epr::kCcSuccess, 0}, 3, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &stopped) == epr::Outcome::Reclaimed);
    EXPECT_EQ(stopped.seen_count, 3u);

    Mock stop_timeout{{epr::kCmdNoCompletion, 0, 0, 0}, 1, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &stop_timeout) == epr::Outcome::StopFailed);
    EXPECT_EQ(stop_timeout.seen_count, 1u);
    Mock reset_bad{{epr::kCcContextStateError, 5u, 0, 0}, 2, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &reset_bad) == epr::Outcome::ResetFailed);
    EXPECT_EQ(reset_bad.seen_count, 2u);
    Mock deq_bad{{epr::kCcSuccess, epr::kCcContextStateError, 0, 0}, 2, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &deq_bad) == epr::Outcome::SetDequeueFailed);
    EXPECT_FALSE(epr::Succeeded(epr::Outcome::SetDequeueFailed));
    Mock halted_deq_bad{{epr::kCcContextStateError, epr::kCcSuccess, 5u, 0}, 3, {}, 0};
    EXPECT_TRUE(epr::Run(MockIssue, &halted_deq_bad) == epr::Outcome::SetDequeueFailedWasHalted);
    EXPECT_FALSE(epr::Succeeded(epr::Outcome::SetDequeueFailedWasHalted));
    EXPECT_TRUE(epr::Succeeded(epr::Outcome::ReclaimedWasHalted));
    EXPECT_TRUE(epr::Run(nullptr, nullptr) == epr::Outcome::StopFailed);

    EXPECT_EQ(epr::kTrbTypeResetEndpoint, 14u);
    EXPECT_EQ(epr::kTrbTypeStopEndpoint, 15u);
    EXPECT_EQ(epr::kTrbTypeSetTrDequeue, 16u);
    EXPECT_EQ(epr::kCcContextStateError, 19u);
    EXPECT_EQ(epr::EpCmdControl(3, 4), 0x03040000u);
    EXPECT_EQ(epr::EpCmdControl(0xFF, 31), 0xFF1F0000u);
    EXPECT_EQ(epr::SetTrDequeueParam(0x12345000ull, 2, 1), 0x12345021ull);
    EXPECT_EQ(epr::SetTrDequeueParam(0x12345000ull, 255, 0), 0x12345FF0ull);
}

// -------------------------------------------------- XhciEndpointRecover

constexpr u32 kEvtSlots = 32;
std::array<Trb, kEvtSlots> g_evt{};
std::array<Trb, 16> g_cmd{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
u32 g_evt_produce = 0;
std::array<Trb, 16> g_ep0{};
std::array<Trb, 16> g_bulk_out{};
std::array<u8, 4096> g_scratch{};

u64 PhysOf(const void* p)
{
    return reinterpret_cast<u64>(p);
}

Runtime& ResetRuntime()
{
    g_evt = {};
    g_cmd = {};
    g_db = {};
    g_evt_produce = 0;
    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controller_count = 1;
    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.evt_ring = g_evt.data();
    rt.evt_phys = PhysOf(g_evt.data());
    rt.evt_slots = kEvtSlots;
    rt.evt_cycle = 1;
    rt.cmd_ring = g_cmd.data();
    rt.cmd_phys = PhysOf(g_cmd.data());
    rt.cmd_slots = static_cast<u32>(g_cmd.size());
    rt.cmd_cycle = 1;
    rt.db_base = g_db.data();
    rt.dcbaa = g_dcbaa.data();
    rt.max_slots = 32;
    rt.info = &g_controllers[0];
    return rt;
}

void PostEvent(u32 type, u64 ptr, u32 status, u8 slot_id = 0)
{
    Trb& t = g_evt[g_evt_produce++];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32);
    t.status = status;
    t.control = (type << 10) | (u32(slot_id) << 24) | 1u;
}

constexpr u8 kSlot = 1;
constexpr u8 kOutEp = 0x02;
constexpr u8 kOutDci = 4;

DeviceState& ResetDevice()
{
    g_ep0 = {};
    g_bulk_out = {};
    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.enumerated = true;
    dev.slot_id = kSlot;
    dev.ctrlr_idx = 0;
    dev.ep0_ring = g_ep0.data();
    dev.ep0_ring_phys = PhysOf(g_ep0.data());
    dev.ep0_slots = static_cast<u32>(g_ep0.size());
    dev.ep0_cycle = 1;
    dev.scratch_virt = g_scratch.data();
    dev.scratch_phys = PhysOf(g_scratch.data());
    dev.bulk_out_ready = true;
    dev.bulk_out_ep_addr = kOutEp;
    dev.bulk_out_dci = kOutDci;
    dev.bulk_out_ring = g_bulk_out.data();
    dev.bulk_out_ring_phys = PhysOf(g_bulk_out.data());
    dev.bulk_out_ring_slots = static_cast<u32>(g_bulk_out.size());
    dev.bulk_out_ring_cycle = 1;
    g_device_count = 1;
    return dev;
}

u32 CmdType(const Trb& t)
{
    return (t.control >> 10) & 0x3Fu;
}

// A bulk-OUT TD the device never completes (NAK forever): Stop Endpoint
// posts a Stopped transfer event for it before its own completion. The
// reclaim must leave the ring Stopped at the enqueue position, drop the
// orphan event, and the next submit must go out.
void TestRunningEndpointReclaimed()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 stuck = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);
    EXPECT_EQ(stuck, PhysOf(&g_bulk_out[0]));
    u32 bytes = 0xFFFFFFFFu;
    EXPECT_FALSE(XhciBulkPoll(kSlot, kOutEp, stuck, &bytes, /*timeout_us=*/0));
    EXPECT_EQ(bytes, 0xFFFFFFFFu); // timed out: no completion

    constexpr u32 kCcStopped = 26;
    PostEvent(kTrbTypeTransferEvent, stuck, kCcStopped << 24);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24, kSlot);
    XhciEndpointRecoverResult r{true, true, 0};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, stuck, &r));
    EXPECT_FALSE(r.was_halted);
    EXPECT_FALSE(r.device_halt_cleared);

    EXPECT_EQ(CmdType(g_cmd[0]), epr::kTrbTypeStopEndpoint);
    EXPECT_EQ(g_cmd[0].control & 0xFFFF0000u, epr::EpCmdControl(kSlot, kOutDci));
    EXPECT_EQ(CmdType(g_cmd[1]), epr::kTrbTypeSetTrDequeue);
    EXPECT_EQ(g_cmd[1].control & 0xFFFF0000u, epr::EpCmdControl(kSlot, kOutDci));
    const u64 deq = (u64(g_cmd[1].param_hi) << 32) | g_cmd[1].param_lo;
    EXPECT_EQ(deq, PhysOf(&g_bulk_out[1]) | 1u);                       // the enqueue position, DCS = producer cycle
    EXPECT_EQ(CmdType(g_cmd[2]), 0u);                                  // no Reset Endpoint for a Running endpoint
    EXPECT_FALSE(TrbEventCacheTake(stuck, nullptr, nullptr, nullptr)); // orphan purged

    const u64 next = XhciBulkSubmit(kSlot, kOutEp, 0x6000, 64);
    EXPECT_EQ(next, PhysOf(&g_bulk_out[1]));
    PostEvent(kTrbTypeTransferEvent, next, kCompletionCodeSuccess << 24);
    // The poll task routes the completion into the side cache.
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(g_poll_rt[0], nullptr, nullptr, nullptr)),
              static_cast<u32>(EventRouteResult::Cached));
    EXPECT_TRUE(XhciBulkPoll(kSlot, kOutEp, next, &bytes, 0));
    EXPECT_EQ(bytes, 64u);
    g_devices[0] = {};
}

// A stalled endpoint (Halted): Stop is refused with Context State Error,
// Reset Endpoint then Set TR Dequeue run, and CLEAR_FEATURE(ENDPOINT_HALT)
// goes to the device on EP0.
void TestHaltedEndpointReset()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 failed = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), kCompletionCodeSuccess << 24, kSlot);
    // CLEAR_FEATURE is a no-data control OUT: Setup = ep0[0], Status = ep0[1].
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_ep0[1]), kCompletionCodeSuccess << 24);
    XhciEndpointRecoverResult r{};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, failed, &r));
    EXPECT_TRUE(r.was_halted);
    EXPECT_TRUE(r.device_halt_cleared);
    EXPECT_EQ(CmdType(g_cmd[0]), epr::kTrbTypeStopEndpoint);
    EXPECT_EQ(CmdType(g_cmd[1]), epr::kTrbTypeResetEndpoint);
    EXPECT_EQ(g_cmd[1].control & 0xFFFF0000u, epr::EpCmdControl(kSlot, kOutDci));
    EXPECT_EQ(CmdType(g_cmd[2]), epr::kTrbTypeSetTrDequeue);
    // Setup packet: bmRequestType 0x02, CLEAR_FEATURE (1), ENDPOINT_HALT (0), wIndex = ep.
    EXPECT_EQ(g_ep0[0].param_lo, 0x00000102u);
    EXPECT_EQ(g_ep0[0].param_hi, static_cast<u32>(kOutEp));
    g_devices[0] = {};
}

// A command that never completes: false, and no Set TR Dequeue was sent,
// so the caller keeps the TRB (and its buffer).
void TestFailedCommandKeepsOwnership()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 stuck = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);
    XhciEndpointRecoverResult r{};
    EXPECT_FALSE(XhciEndpointRecover(kSlot, kOutEp, stuck, &r));
    EXPECT_EQ(r.failed_stage, 1u);
    EXPECT_EQ(CmdType(g_cmd[0]), epr::kTrbTypeStopEndpoint);
    EXPECT_EQ(CmdType(g_cmd[1]), 0u);
    // Unknown endpoint / slot: refused without touching the command ring.
    (void)ResetRuntime();
    EXPECT_FALSE(XhciEndpointRecover(kSlot, 0x03, stuck, nullptr));
    EXPECT_FALSE(XhciEndpointRecover(9, kOutEp, stuck, nullptr));
    EXPECT_EQ(CmdType(g_cmd[0]), 0u);
    g_devices[0] = {};
}

// L15 (#33 IMPORTANT #3): Stop Endpoint succeeds (endpoint is now Stopped)
// then Set TR Dequeue fails -> failed_stage == 3; a subsequent retry runs
// Stop(CSE) -> Reset(CSE) -> SetDequeue(Success) and recovers cleanly.
void TestSetDequeueFailedThenRetryRecovers()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 stuck = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), 5u << 24, kSlot); // SetDequeue TRB Error
    XhciEndpointRecoverResult r{};
    EXPECT_FALSE(XhciEndpointRecover(kSlot, kOutEp, stuck, &r));
    EXPECT_EQ(r.failed_stage, 3u);
    EXPECT_FALSE(r.was_halted);

    // Retry while endpoint is now Stopped: Stop=CSE, Reset=CSE, SetDequeue=Success.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[3]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[4]), kCompletionCodeSuccess << 24, kSlot);
    r = {};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, stuck, &r));
    EXPECT_EQ(r.failed_stage, 0u);
    EXPECT_FALSE(r.was_halted);
    EXPECT_EQ(CmdType(g_cmd[2]), epr::kTrbTypeStopEndpoint);
    EXPECT_EQ(CmdType(g_cmd[3]), epr::kTrbTypeResetEndpoint);
    EXPECT_EQ(CmdType(g_cmd[4]), epr::kTrbTypeSetTrDequeue);
    g_devices[0] = {};
}

// L15 (#33 IMPORTANT #3): Halted endpoint whose host reset succeeds but
// CLEAR_FEATURE(ENDPOINT_HALT) fails must report was_halted=true and
// device_halt_cleared=false so class drivers hold off TX/RX until cleared.
void TestHaltedEndpointClearFeatureFails()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 failed = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), kCompletionCodeSuccess << 24, kSlot);
    // EP0 CLEAR_FEATURE returns Stall Error (cc=6).
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_ep0[1]), 6u << 24);
    // The refused CLEAR_FEATURE halts EP0, which is then recovered as well.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[3]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[4]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[5]), kCompletionCodeSuccess << 24, kSlot);
    XhciEndpointRecoverResult r{};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, failed, &r));
    EXPECT_TRUE(r.was_halted);
    EXPECT_FALSE(r.device_halt_cleared);
    EXPECT_EQ(r.failed_stage, 0u);
    EXPECT_EQ(CmdType(g_cmd[4]), epr::kTrbTypeResetEndpoint);
    EXPECT_EQ(CmdType(g_cmd[5]), epr::kTrbTypeSetTrDequeue);
    EXPECT_EQ((g_cmd[5].control >> 16) & 0x1Fu, 1u);
    EXPECT_FALSE(g_devices[0].ep0_recover_pending);
    g_devices[0] = {};
}

// L15 r3 (#93 I1): Halted endpoint whose Reset Endpoint succeeds but Set TR
// Dequeue fails must persist the device-side CLEAR_FEATURE(ENDPOINT_HALT)
// obligation across retry, even though the retry observes the endpoint Stopped
// (Stop=CSE, Reset=CSE) rather than Halted.
void TestHaltedSetDequeueFailPersistsHaltObligationOnRetry()
{
    (void)ResetRuntime();
    (void)ResetDevice();
    const u64 failed = XhciBulkSubmit(kSlot, kOutEp, 0x5000, 64);

    // Attempt 1: Stop=CSE, Reset=Success (was Halted), SetDequeue=Error (5).
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), 5u << 24, kSlot);
    XhciEndpointRecoverResult r{};
    EXPECT_FALSE(XhciEndpointRecover(kSlot, kOutEp, failed, &r));
    EXPECT_EQ(r.failed_stage, 3u);
    EXPECT_TRUE(r.was_halted);
    EXPECT_FALSE(r.device_halt_cleared);

    // Attempt 2: endpoint is now Stopped (Stop=CSE, Reset=CSE, SetDequeue=Success).
    // Persisted halt obligation must still trigger CLEAR_FEATURE(ENDPOINT_HALT).
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[3]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[4]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[5]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_ep0[1]), kCompletionCodeSuccess << 24);
    r = {};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, failed, &r));
    EXPECT_EQ(r.failed_stage, 0u);
    EXPECT_TRUE(r.was_halted);
    EXPECT_TRUE(r.device_halt_cleared);
    EXPECT_EQ(g_ep0[0].param_lo, 0x00000102u);
    EXPECT_EQ(g_ep0[0].param_hi, static_cast<u32>(kOutEp));

    // Attempt 3: once CLEAR_FEATURE succeeded, the obligation is cleared so a
    // clean Stopped reclaim no longer reports was_halted.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[6]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[7]), epr::kCcContextStateError << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[8]), kCompletionCodeSuccess << 24, kSlot);
    r = {};
    EXPECT_TRUE(XhciEndpointRecover(kSlot, kOutEp, 0, &r));
    EXPECT_FALSE(r.was_halted);
    g_devices[0] = {};
}

// ------------------------------------------------- chained bulk transfers

constexpr u8 kInEp = 0x81;
constexpr u8 kInDci = 3;
constexpr u32 kCcShortPacket = 13;
constexpr u32 kCcStall = 6;
constexpr u32 kPage = 4096;
std::array<Trb, 16> g_bulk_in{};

u64 ResetChainDevice()
{
    (void)ResetRuntime();
    DeviceState& dev = ResetDevice();
    dev.device_gen = 1;
    dev.bulk_out_mps = 1024;
    g_bulk_in = {};
    dev.bulk_in_ready = true;
    dev.bulk_in_ep_addr = kInEp;
    dev.bulk_in_dci = kInDci;
    dev.bulk_in_mps = 1024;
    dev.bulk_in_ring = g_bulk_in.data();
    dev.bulk_in_ring_phys = PhysOf(g_bulk_in.data());
    dev.bulk_in_ring_slots = static_cast<u32>(g_bulk_in.size());
    dev.bulk_in_ring_cycle = 1;
    return XhciMakeDeviceToken(0, 1);
}

std::array<XhciBulkSegment, 16> Pages(u32 last_len = kPage)
{
    std::array<XhciBulkSegment, 16> segs{};
    for (u32 i = 0; i < segs.size(); ++i)
        segs[i] = {0x100000ull + u64(i) * 0x3000u, kPage}; // scattered on purpose
    segs.back().len = last_len;
    return segs;
}

void DrainEvents()
{
    while (EventRingPopRouted(g_poll_rt[0], nullptr, nullptr, nullptr) != EventRouteResult::Empty)
    {
    }
}

// One doorbell, chain bits on all but the last TRB, IOC on the last only,
// ISP on every IN piece, TD Size counting down to 0, and the whole length
// reported by the single completion.
void TestChainIsOneTransfer()
{
    const u64 tok = ResetChainDevice();
    const auto segs = Pages();
    u32 queued = 0;
    const u64 trb = XhciBulkSubmitChainByToken(tok, kInEp, segs.data(), 4, &queued);
    EXPECT_EQ(trb, PhysOf(&g_bulk_in[3]));
    EXPECT_EQ(queued, 4u * kPage);
    EXPECT_EQ(g_db[kSlot], static_cast<u32>(kInDci));
    const u32 td_size[4] = {12, 8, 4, 0};
    for (u32 i = 0; i < 4; ++i)
    {
        const Trb& t = g_bulk_in[i];
        EXPECT_EQ((u64(t.param_hi) << 32) | t.param_lo, segs[i].phys);
        EXPECT_EQ(t.status & 0x1FFFFu, kPage);
        EXPECT_EQ((t.status >> 17) & 0x1Fu, td_size[i]);
        EXPECT_EQ(CmdType(t), kTrbTypeNormal);
        EXPECT_EQ(t.control & 1u, 1u);
        EXPECT_EQ(t.control & kTrbCtlIsp, kTrbCtlIsp);
        EXPECT_EQ(t.control & kTrbCtlChain, i < 3 ? kTrbCtlChain : 0u);
        EXPECT_EQ(t.control & kTrbCtlIoc, i < 3 ? 0u : kTrbCtlIoc);
    }
    PostEvent(kTrbTypeTransferEvent, trb, kCompletionCodeSuccess << 24);
    DrainEvents();
    u32 bytes = 0;
    EXPECT_TRUE(XhciBulkPollByToken(tok, kInEp, trb, &bytes, 0));
    EXPECT_EQ(bytes, 4u * kPage);

    // The next transfer does not absorb the finished one.
    const u64 next = XhciBulkSubmitChainByToken(tok, kInEp, segs.data(), 2, &queued);
    EXPECT_EQ(next, PhysOf(&g_bulk_in[5]));
    PostEvent(kTrbTypeTransferEvent, next, kCompletionCodeSuccess << 24);
    DrainEvents();
    EXPECT_TRUE(XhciBulkPollByToken(tok, kInEp, next, &bytes, 0));
    EXPECT_EQ(bytes, 2u * kPage);
    g_devices[0] = {};
}

// Short packet in the third piece. Controllers may also post the last TRB's
// event; the byte count comes from the piece that was short either way.
void TestChainShortPacket()
{
    for (const bool also_last : {false, true})
    {
        const u64 tok = ResetChainDevice();
        const auto segs = Pages();
        u32 queued = 0;
        const u64 trb = XhciBulkSubmitChainByToken(tok, kInEp, segs.data(), 6, &queued);
        PostEvent(kTrbTypeTransferEvent, PhysOf(&g_bulk_in[2]), (kCcShortPacket << 24) | (kPage - 100u));
        if (also_last)
            PostEvent(kTrbTypeTransferEvent, trb, (kCcShortPacket << 24) | kPage);
        DrainEvents();
        u32 bytes = 0;
        EXPECT_TRUE(XhciBulkPollByToken(tok, kInEp, trb, &bytes, 0));
        EXPECT_EQ(bytes, 2u * kPage + 100u);
        EXPECT_FALSE(TrbEventCacheTake(trb, nullptr, nullptr, nullptr)); // no orphan left behind
    }
    g_devices[0] = {};
}

// A stall in the middle names its own TRB: the poll must see it at once, not
// time out waiting for the last one, and say how far the transfer got.
void TestChainStallsInTheMiddle()
{
    const u64 tok = ResetChainDevice();
    const auto segs = Pages();
    u32 queued = 0;
    const u64 trb = XhciBulkSubmitChainByToken(tok, kOutEp, segs.data(), 6, &queued);
    EXPECT_EQ(g_bulk_out[0].control & kTrbCtlIsp, 0u); // OUT cannot be short
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_bulk_out[1]), (kCcStall << 24) | kPage);
    DrainEvents();
    u32 bytes = 0xFFFFFFFFu;
    EXPECT_FALSE(XhciBulkPollByToken(tok, kOutEp, trb, &bytes, 0));
    EXPECT_EQ(bytes, kPage);
    g_devices[0] = {};
}

// Ring end: the transfer stops before the Link TRB, says how much it queued,
// and the rest starts the next lap with the cycle bit flipped.
void TestChainAtTheRingEnd()
{
    const u64 tok = ResetChainDevice();
    const auto segs = Pages();
    g_devices[0].bulk_in_ring_idx = 12; // TRBs 12, 13, 14, then the Link TRB
    u32 queued = 0;
    const u64 trb = XhciBulkSubmitChainByToken(tok, kInEp, segs.data(), 8, &queued);
    EXPECT_EQ(trb, PhysOf(&g_bulk_in[14]));
    EXPECT_EQ(queued, 3u * kPage);
    EXPECT_EQ(g_bulk_in[14].control & kTrbCtlChain, 0u);
    EXPECT_EQ((g_bulk_in[14].status >> 17) & 0x1Fu, 0u);
    PostEvent(kTrbTypeTransferEvent, trb, kCompletionCodeSuccess << 24);
    DrainEvents();
    u32 bytes = 0;
    EXPECT_TRUE(XhciBulkPollByToken(tok, kInEp, trb, &bytes, 0));
    EXPECT_EQ(bytes, 3u * kPage);

    const u64 rest = XhciBulkSubmitChainByToken(tok, kInEp, segs.data() + 3, 5, &queued);
    EXPECT_EQ(rest, PhysOf(&g_bulk_in[4]));
    EXPECT_EQ(queued, 5u * kPage);
    EXPECT_EQ(g_bulk_in[15].control & 1u, 1u); // the Link TRB belongs to the lap that ended
    for (u32 i = 0; i < 5; ++i)
        EXPECT_EQ(g_bulk_in[i].control & 1u, 0u);
    g_devices[0] = {};
}

// Reclaiming a chain drops a Stopped event on any of its TRBs, and the next
// transfer starts behind it.
void TestChainReclaimDropsEveryOrphan()
{
    const u64 tok = ResetChainDevice();
    const auto segs = Pages();
    u32 queued = 0;
    const u64 stuck = XhciBulkSubmitChainByToken(tok, kInEp, segs.data(), 6, &queued);
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_bulk_in[2]), 26u << 24); // Stopped
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24, kSlot);
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24, kSlot);
    EXPECT_TRUE(XhciEndpointRecoverByToken(tok, kInEp, stuck, nullptr));
    EXPECT_EQ((u64(g_cmd[1].param_hi) << 32) | g_cmd[1].param_lo, PhysOf(&g_bulk_in[6]) | 1u);
    for (u32 i = 0; i < 6; ++i)
        EXPECT_FALSE(TrbEventCacheTake(PhysOf(&g_bulk_in[i]), nullptr, nullptr, nullptr));
    g_devices[0] = {};
}

void TestChainRefusesBadSegments()
{
    const u64 tok = ResetChainDevice();
    u32 queued = 7;
    const XhciBulkSegment crosses[] = {{0x1F000, 2 * kPage}}; // over a 64 KiB boundary
    EXPECT_EQ(XhciBulkSubmitChainByToken(tok, kInEp, crosses, 1, &queued), 0ull);
    EXPECT_EQ(queued, 0u);
    const XhciBulkSegment torn[] = {{0x20000, 100}, {0x30000, kPage}}; // short packet in the middle
    EXPECT_EQ(XhciBulkSubmitChainByToken(tok, kInEp, torn, 2, &queued), 0ull);
    const XhciBulkSegment empty[] = {{0x20000, 0}};
    EXPECT_EQ(XhciBulkSubmitChainByToken(tok, kInEp, empty, 1, &queued), 0ull);
    const XhciBulkSegment high[] = {{0x100000000ull, kPage}}; // rt.ac64 is false here
    EXPECT_EQ(XhciBulkSubmitChainByToken(tok, kInEp, high, 1, &queued), 0ull);
    EXPECT_EQ(XhciBulkSubmitChainByToken(XhciMakeDeviceToken(0, 2), kInEp, Pages().data(), 1, &queued), 0ull);
    EXPECT_EQ(g_db[kSlot], 0u);
    EXPECT_EQ(g_bulk_in[0].control, 0u);
    g_devices[0] = {};
}

} // namespace

int main()
{
    TestSequencer();
    TestRunningEndpointReclaimed();
    TestHaltedEndpointReset();
    TestFailedCommandKeepsOwnership();
    TestSetDequeueFailedThenRetryRecovers();
    TestHaltedEndpointClearFeatureFails();
    TestHaltedSetDequeueFailPersistsHaltObligationOnRetry();
    TestChainIsOneTransfer();
    TestChainShortPacket();
    TestChainStallsInTheMiddle();
    TestChainAtTheRingEnd();
    TestChainReclaimDropsEveryOrphan();
    TestChainRefusesBadSegments();
    return duetos_host_test::finish_main("xhci_ep_recover");
}
