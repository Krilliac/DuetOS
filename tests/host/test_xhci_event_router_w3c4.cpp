// Hosted regression test for the xHCI event-ring router and its users
// (deep-pass wave 3, lane w3c-4). Real code under test:
//   kernel/drivers/usb/xhci_{ring,event,xfer,control}.cpp, rndis_rx.h
//
//   B12  a Command Completion popped by a consumer that doesn't own it
//        (poll task / another waiter) must reach WaitCmdCompletion
//   B33  a full side cache evicts its OLDEST entry, not slot 0
//   B32  a short control-IN copies only the bytes the device sent
//   U24  Disable Slot zeroes DCBAA[slot] only on a Success completion
//   B17  the RNDIS record walker rejects a msg_len that wraps u32
//   reuse  a late completion parked in the side cache for a timed-out
//          command / transfer must not satisfy the next command /
//          transfer that reuses the same TRB slot after a ring wrap

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/rndis_rx.h"
#include "drivers/usb/xhci.h"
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

constexpr u32 kEvtSlots = 32;
std::array<Trb, kEvtSlots> g_evt{};
std::array<Trb, 16> g_cmd{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
u32 g_evt_produce = 0; // producer index of the fake controller

u64 PhysOf(const void* p)
{
    return reinterpret_cast<u64>(p);
}

// Reset controller 0's runtime over fresh fake rings.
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

// Fake controller: post one event TRB with cycle bit 1.
void PostEvent(u32 type, u64 ptr, u32 status, u8 slot_id = 0)
{
    Trb& t = g_evt[g_evt_produce++];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32);
    t.status = status;
    t.control = (type << 10) | (u32(slot_id) << 24) | 1u;
}

void TestCmdCompletionSurvivesForeignConsumer()
{
    Runtime& rt = ResetRuntime();
    const u64 cmd_phys = 0x7000;
    const u64 xfer_phys = 0x8000;
    // A runtime Configure Endpoint's completion lands ahead of a
    // control transfer's Status Stage event; the control waiter pops it.
    PostEvent(kTrbTypeCmdCompletion, cmd_phys, kCompletionCodeSuccess << 24, /*slot_id=*/5);
    PostEvent(kTrbTypeTransferEvent, xfer_phys, kCompletionCodeSuccess << 24);
    Trb ev{};
    EXPECT_TRUE(WaitEvent(rt, xfer_phys, kTrbTypeTransferEvent, &ev, 100));
    u32 status = 0;
    u8 slot = 0;
    EXPECT_TRUE(WaitCmdCompletion(rt, cmd_phys, &status, &slot));
    EXPECT_EQ((status >> 24) & 0xFFu, kCompletionCodeSuccess);
    EXPECT_EQ(slot, 5u);
}

bool ClaimOnly(const Trb& e, void* ctx)
{
    const u64 want = *static_cast<const u64*>(ctx);
    return ((u64(e.param_hi) << 32) | e.param_lo) == want && ((e.control >> 10) & 0x3F) == kTrbTypeTransferEvent;
}

void TestPollerRoutesCmdAndBulkToCache()
{
    Runtime& rt = ResetRuntime();
    const u64 cmd_phys = 0x7100;
    u64 hid_phys = 0x9000;
    const u64 bulk_phys = 0xA000;
    PostEvent(kTrbTypeCmdCompletion, cmd_phys, (4u << 24) | 0x12u, /*slot_id=*/7);
    PostEvent(kTrbTypeTransferEvent, hid_phys, kCompletionCodeSuccess << 24);
    PostEvent(kTrbTypeTransferEvent, bulk_phys, (kCompletionCodeShortPacket << 24) | 3u);
    PostEvent(34 /* Port Status Change */, 0x01000000ull, 0);
    Trb out{};
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &hid_phys, &out)),
              static_cast<u32>(EventRouteResult::Cached));
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &hid_phys, &out)),
              static_cast<u32>(EventRouteResult::Claimed));
    EXPECT_EQ(out.param_lo, static_cast<u32>(hid_phys));
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &hid_phys, &out)),
              static_cast<u32>(EventRouteResult::Cached));
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &hid_phys, &out)),
              static_cast<u32>(EventRouteResult::Dropped));
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &hid_phys, &out)),
              static_cast<u32>(EventRouteResult::Empty));
    u32 status = 0;
    u8 slot = 0;
    EXPECT_TRUE(WaitCmdCompletion(rt, cmd_phys, &status, &slot));
    EXPECT_EQ(status, (4u << 24) | 0x12u); // full DWORD2 preserved
    EXPECT_EQ(slot, 7u);
    u32 code = 0;
    u32 residual = 0;
    EXPECT_TRUE(TrbEventCacheTake(bulk_phys, &code, &residual, nullptr));
    EXPECT_EQ(code, kCompletionCodeShortPacket);
    EXPECT_EQ(residual, 3u);
    // A Transfer Event and a Command Completion for the same address
    // never satisfy each other.
    TrbEventCacheStash(0xB000, kCompletionCodeSuccess, 0, 0);
    EXPECT_FALSE(WaitCmdCompletion(rt, 0xB000, &status, &slot));
    EXPECT_TRUE(TrbEventCacheTake(0xB000, nullptr, nullptr, nullptr));
}

// Not order-dependent: entries left by earlier tests are older than the
// 32 stashed here, so they are evicted first and the cache ends up
// holding exactly these 32.
void TestCacheEvictsOldest()
{
    constexpr u64 kBase = 0x100000;
    for (u32 i = 0; i < kTrbEventCacheSlots; ++i)
        TrbEventCacheStash(kBase + i * 0x10, kCompletionCodeSuccess, i, 0);
    // The first entry is claimed; its slot is refilled by a newer one.
    EXPECT_TRUE(TrbEventCacheTake(kBase, nullptr, nullptr, nullptr));
    const u64 newer = kBase + kTrbEventCacheSlots * 0x10;
    const u64 newest = newer + 0x10;
    TrbEventCacheStash(newer, kCompletionCodeSuccess, 0, 0);
    TrbEventCacheStash(newest, kCompletionCodeSuccess, 0, 0); // full: something goes
    // The victim must be the oldest live entry (kBase + 0x10), never the
    // entry that merely happens to sit in array slot 0.
    EXPECT_TRUE(TrbEventCacheTake(newer, nullptr, nullptr, nullptr));
    EXPECT_TRUE(TrbEventCacheTake(newest, nullptr, nullptr, nullptr));
    EXPECT_FALSE(TrbEventCacheTake(kBase + 0x10, nullptr, nullptr, nullptr));
    for (u32 i = 2; i < kTrbEventCacheSlots; ++i)
        EXPECT_TRUE(TrbEventCacheTake(kBase + i * 0x10, nullptr, nullptr, nullptr));
}

void TestShortControlInCopiesOnlyReceivedBytes()
{
    (void)ResetRuntime();
    static std::array<Trb, 16> ep0{};
    static std::array<u8, 4096> scratch{};
    ep0 = {};
    scratch.fill(0xAA); // stale bytes from an earlier, longer transfer
    for (u8 i = 0; i < 6; ++i)
        scratch[i] = static_cast<u8>(i + 1);

    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.enumerated = true;
    dev.slot_id = 1;
    dev.ctrlr_idx = 0;
    dev.ep0_ring = ep0.data();
    dev.ep0_ring_phys = PhysOf(ep0.data());
    dev.ep0_slots = static_cast<u32>(ep0.size());
    dev.ep0_cycle = 1;
    dev.scratch_virt = scratch.data();
    dev.scratch_phys = PhysOf(scratch.data());
    g_device_count = 1;

    // Setup = ep0[0], Data = ep0[1], Status = ep0[2]. The device sends
    // 6 of 64 bytes: Short Packet on the Data TRB, then the Status TRB.
    const u64 data_phys = PhysOf(&ep0[1]);
    const u64 status_phys = PhysOf(&ep0[2]);
    PostEvent(kTrbTypeTransferEvent, data_phys, (kCompletionCodeShortPacket << 24) | 58u);
    PostEvent(kTrbTypeTransferEvent, status_phys, kCompletionCodeSuccess << 24);
    std::array<u8, 64> buf{};
    buf.fill(0x55);
    EXPECT_TRUE(XhciControlIn(1, 0x80, 0x06, 0x0300, 0, buf.data(), 64));
    for (u32 i = 0; i < 6; ++i)
        EXPECT_EQ(buf[i], static_cast<u8>(i + 1));
    u32 stale = 0;
    for (u32 i = 6; i < 64; ++i)
        stale += (buf[i] != 0) ? 1u : 0u;
    EXPECT_EQ(stale, 0u);
    EXPECT_TRUE((ep0[1].control & kTrbCtlIsp) != 0);                       // Data Stage asks for the short-packet event
    EXPECT_FALSE(TrbEventCacheTake(data_phys, nullptr, nullptr, nullptr)); // consumed, not left behind

    // While enumeration owns EP0 a class driver's transfer is refused before
    // it writes a TRB.
    const u32 ring_index = dev.ep0_idx;
    dev.enumerated = false;
    EXPECT_FALSE(XhciControlIn(1, 0x80, 0x06, 0x0300, 0, buf.data(), 64));
    EXPECT_FALSE(XhciControlOut(1, 0x21, 0x09, 0x0200, 0, buf.data(), 1));
    EXPECT_EQ(dev.ep0_idx, ring_index);
    dev.enumerated = true;

    // Full-length reply: no Data Stage event, actual == requested.
    const u64 status2 = PhysOf(&ep0[5]);
    PostEvent(kTrbTypeTransferEvent, status2, kCompletionCodeSuccess << 24);
    u16 actual = 0;
    EXPECT_TRUE(XhciControlInActual(1, 0x80, 0x06, 0x0100, 0, buf.data(), 18, &actual));
    EXPECT_EQ(actual, 18u);
    EXPECT_EQ(buf[0], 1u);
    dev = {};
}

// Interrupter 0's registers as the driver sees them (ERDP at +0x18).
void TestRearmClearsHandlerBusy()
{
    Runtime& rt = ResetRuntime();
    alignas(8) static std::array<u32, 8> intr{};
    intr = {};
    rt.intr0 = reinterpret_cast<volatile u8*>(intr.data());
    // Empty ring: Event Handler Busy (bit 3) is written back to clear it, the
    // dequeue pointer stays put, and nothing is waiting.
    EXPECT_FALSE(XhciRearmEventInterrupt(rt));
    u64 erdp = u64(intr[6]) | (u64(intr[7]) << 32);
    EXPECT_EQ(erdp, rt.evt_phys | (1ull << 3));
    EXPECT_EQ(rt.evt_idx, 0u);
    // An event that landed before the clear raised no interrupt of its own:
    // the caller is told to look again, and the event is not consumed.
    PostEvent(kTrbTypeTransferEvent, 0x9000, kCompletionCodeSuccess << 24);
    EXPECT_TRUE(XhciRearmEventInterrupt(rt));
    EXPECT_EQ(rt.evt_idx, 0u);
    u64 want = 0x9000;
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, ClaimOnly, &want, nullptr)),
              static_cast<u32>(EventRouteResult::Claimed));
    EXPECT_FALSE(XhciRearmEventInterrupt(rt));
    erdp = u64(intr[6]) | (u64(intr[7]) << 32);
    EXPECT_EQ(erdp, (rt.evt_phys + sizeof(Trb)) | (1ull << 3));
    // A controller that is gone is never touched.
    intr = {};
    rt.gone = true;
    EXPECT_FALSE(XhciRearmEventInterrupt(rt));
    EXPECT_EQ(intr[6], 0u);
}

void TestDisableSlotChecksCompletion()
{
    Runtime& rt = ResetRuntime();
    // Failed completion (code 5 = TRB Error): DCBAA entry stays.
    g_dcbaa[3] = 0xABC000;
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), 5u << 24, 3);
    EXPECT_FALSE(XhciDisableSlot(rt, 3));
    EXPECT_EQ(g_dcbaa[3], 0xABC000ull);
    // No completion at all (timeout): DCBAA entry stays.
    EXPECT_FALSE(XhciDisableSlot(rt, 3));
    EXPECT_EQ(g_dcbaa[3], 0xABC000ull);
    // Success: DCBAA entry cleared.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), kCompletionCodeSuccess << 24, 3);
    EXPECT_TRUE(XhciDisableSlot(rt, 3));
    EXPECT_EQ(g_dcbaa[3], 0ull);
    EXPECT_EQ((g_cmd[2].control >> 10) & 0x3Fu, kTrbTypeDisableSlot);
}

void TestReusedCommandSlotIgnoresStaleCompletion()
{
    Runtime& rt = ResetRuntime();
    // A Disable Slot lands at g_cmd[0]; its waiter gives up (timeout).
    const u64 first = SubmitCmd(rt, kTrbTypeDisableSlot, 0u, 0u, 0u, 4u << 24);
    EXPECT_EQ(first, PhysOf(&g_cmd[0]));
    // Its Success completion arrives late; the poll task parks it.
    PostEvent(kTrbTypeCmdCompletion, first, kCompletionCodeSuccess << 24, /*slot_id=*/4);
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, nullptr, nullptr, nullptr)),
              static_cast<u32>(EventRouteResult::Cached));
    // The command ring wraps and the next command reuses g_cmd[0].
    rt.cmd_idx = rt.cmd_slots - 1;
    const u64 reused = SubmitCmd(rt, kTrbTypeDisableSlot, 0u, 0u, 0u, 4u << 24);
    EXPECT_EQ(reused, first);
    // The controller has not run the new command: nothing may complete it.
    Trb ev{};
    EXPECT_FALSE(WaitEvent(rt, reused, kTrbTypeCmdCompletion, &ev, 100));
    // Its own completion (TRB Error) is the one the waiter sees.
    PostEvent(kTrbTypeCmdCompletion, reused, 5u << 24, /*slot_id=*/4);
    u32 status = 0;
    u8 slot = 0;
    EXPECT_TRUE(WaitCmdCompletion(rt, reused, &status, &slot));
    EXPECT_EQ((status >> 24) & 0xFFu, 5u);
}

void TestReusedTransferSlotIgnoresStaleCompletion()
{
    (void)ResetRuntime();
    static std::array<Trb, 16> ep0{};
    static std::array<Trb, 16> bulk_out{};
    static std::array<u8, 4096> scratch{};
    ep0 = {};
    bulk_out = {};
    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.enumerated = true;
    dev.slot_id = 1;
    dev.ctrlr_idx = 0;
    dev.ep0_ring = ep0.data();
    dev.ep0_ring_phys = PhysOf(ep0.data());
    dev.ep0_slots = static_cast<u32>(ep0.size());
    dev.ep0_cycle = 1;
    dev.scratch_virt = scratch.data();
    dev.scratch_phys = PhysOf(scratch.data());
    dev.bulk_out_ready = true;
    dev.bulk_out_ep_addr = 0x02;
    dev.bulk_out_dci = 4;
    dev.bulk_out_ring = bulk_out.data();
    dev.bulk_out_ring_phys = PhysOf(bulk_out.data());
    dev.bulk_out_ring_slots = static_cast<u32>(bulk_out.size());
    dev.bulk_out_ring_cycle = 1;
    g_device_count = 1;

    // No-data control OUT: Setup = ep0[0], Status = ep0[1]. A timed-out
    // earlier transfer at the Status slot left a Success event parked;
    // the device never answers this one, so it must time out.
    TrbEventCacheStash(PhysOf(&ep0[1]), kCompletionCodeSuccess, 0, 0);
    EXPECT_FALSE(XhciControlOut(1, 0x00, 0x09, 1, 0, nullptr, 0));

    // Bulk OUT reusing ring slot 0 with an orphan Success parked there.
    TrbEventCacheStash(PhysOf(&bulk_out[0]), kCompletionCodeSuccess, 0, 0);
    const u64 trb = XhciBulkSubmit(1, 0x02, 0x5000, 64);
    EXPECT_EQ(trb, PhysOf(&bulk_out[0]));
    u32 bytes = 0xFFFFFFFFu;
    EXPECT_FALSE(XhciBulkPoll(1, 0x02, trb, &bytes, /*timeout_us=*/0));
    EXPECT_EQ(bytes, 0xFFFFFFFFu);
    dev = {};
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

void TestRndisWalkerRejectsWrappingMsgLen()
{
    using namespace duetos::drivers::usb;
    std::vector<u8> buf(256, 0);
    // Record 1: valid 58-byte packet with a 14-byte frame.
    StoreLe32(&buf[0], kRndisMsgTypePacket);
    StoreLe32(&buf[4], 58);
    StoreLe32(&buf[8], 36); // data at 8 + 36 = 44
    StoreLe32(&buf[12], 14);
    // Record 2 at 58: msg_len near 2^32 — `58 + msg_len` wraps to 26.
    StoreLe32(&buf[58], kRndisMsgTypePacket);
    StoreLe32(&buf[62], 0xFFFFFFE0u);
    StoreLe32(&buf[66], 36);
    StoreLe32(&buf[70], 0x10000);
    const u32 got = 120;
    u32 in_bounds = 0;
    u32 out_of_bounds = 0;
    const RndisRxWalkResult r =
        RndisWalkRxRecords(buf.data(), got,
                           [&](const u8* frame, u32 len)
                           {
                               const bool inside = frame >= buf.data() && len <= got && frame + len <= buf.data() + got;
                               (inside ? in_bounds : out_of_bounds) += 1;
                           });
    EXPECT_EQ(r.delivered, 1u);
    EXPECT_EQ(r.dropped, 1u);
    EXPECT_EQ(in_bounds, 1u);
    EXPECT_EQ(out_of_bounds, 0u);
}

} // namespace

int main()
{
    TestCmdCompletionSurvivesForeignConsumer();
    TestPollerRoutesCmdAndBulkToCache();
    TestCacheEvictsOldest();
    TestShortControlInCopiesOnlyReceivedBytes();
    TestRearmClearsHandlerBusy();
    TestDisableSlotChecksCompletion();
    TestReusedCommandSlotIgnoresStaleCompletion();
    TestReusedTransferSlotIgnoresStaleCompletion();
    TestRndisWalkerRejectsWrappingMsgLen();
    return duetos_host_test::finish_main("xhci_event_router_w3c4");
}
