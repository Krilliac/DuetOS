// Hosted regression test for xHCI isochronous endpoints (L16).
// Real code under test:
//   kernel/drivers/usb/xhci_isoch_encode.h
//   kernel/drivers/usb/xhci_isoch.cpp
//   kernel/drivers/usb/xhci_context.cpp
//   kernel/drivers/usb/xhci_event.cpp
//   kernel/drivers/usb/xhci_ring.cpp
//   kernel/drivers/usb/xhci_xfer.cpp
//   kernel/drivers/usb/xhci_control.cpp
//   kernel/drivers/usb/xhci_ep_recover.cpp

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_isoch_encode.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <thread>

namespace
{
constexpr duetos::u32 kPagePoolCount = 16u;
alignas(4096) std::array<std::array<duetos::u8, 4096>, kPagePoolCount> g_page_pool{};
duetos::u32 g_page_next = 0u;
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

const char* CompletionCodeName(u32)
{
    return "stub";
}
} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    if (g_page_next >= kPagePoolCount)
        return core::Err{core::ErrorCode::OutOfMemory};
    return reinterpret_cast<PhysAddr>(g_page_pool[g_page_next++].data());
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

constexpr u32 kEvtSlots = 128u;
std::array<Trb, kEvtSlots> g_evt{};
std::array<Trb, 32> g_cmd{};
std::array<Trb, 32> g_ep0{};
alignas(4096) std::array<u8, 4096> g_input_ctx{};
alignas(4096) std::array<u8, 4096> g_scratch{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
u32 g_evt_produce = 0u;
u32 g_evt_produce_cycle = 1u;

u64 PhysOf(const void* p)
{
    return reinterpret_cast<u64>(p);
}

void ResetAll(u32 ctx_bytes = 32u, u8 speed = 1u)
{
    g_page_next = 0u;
    g_evt = {};
    g_cmd = {};
    g_ep0 = {};
    g_input_ctx = {};
    g_scratch = {};
    g_db = {};
    g_dcbaa = {};
    g_evt_produce = 0u;
    g_evt_produce_cycle = 1u;

    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controller_count = 1u;

    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.evt_ring = g_evt.data();
    rt.evt_phys = PhysOf(g_evt.data());
    rt.evt_slots = kEvtSlots;
    rt.evt_cycle = 1u;
    rt.cmd_ring = g_cmd.data();
    rt.cmd_phys = PhysOf(g_cmd.data());
    rt.cmd_slots = static_cast<u32>(g_cmd.size());
    rt.cmd_cycle = 1u;
    rt.db_base = g_db.data();
    rt.dcbaa = g_dcbaa.data();
    rt.ctx_bytes = ctx_bytes;
    rt.max_slots = 32u;
    rt.ac64 = true;
    rt.info = &g_controllers[0];

    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
        g_devices[i] = {};
    DeviceState& dev = g_devices[0];
    dev.in_use = true;
    dev.enumerated = true;
    dev.slot_id = 3u;
    dev.port_num = 2u;
    dev.speed = speed;
    dev.ctrlr_idx = 0u;
    dev.device_gen = 7u;
    dev.ctx_entries_high_water = 1u;
    dev.input_ctx_virt = g_input_ctx.data();
    dev.input_ctx_phys = PhysOf(g_input_ctx.data());
    dev.ep0_ring = g_ep0.data();
    dev.ep0_ring_phys = PhysOf(g_ep0.data());
    dev.ep0_slots = static_cast<u32>(g_ep0.size());
    dev.ep0_cycle = 1u;
    dev.scratch_virt = g_scratch.data();
    dev.scratch_phys = PhysOf(g_scratch.data());
    g_device_count = 1u;
}

void PostEvent(u32 type, u64 ptr, u32 status, u8 slot_id = 0u, u8 ep_id = 0u)
{
    Trb& t = g_evt[g_evt_produce];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32u);
    t.status = status;
    t.control = (type << 10u) | (static_cast<u32>(ep_id & 0x1Fu) << 16u) | (static_cast<u32>(slot_id) << 24u) |
                (g_evt_produce_cycle & 1u);
    ++g_evt_produce;
    if (g_evt_produce >= kEvtSlots)
    {
        g_evt_produce = 0u;
        g_evt_produce_cycle ^= 1u;
    }
}

void TestEncoders()
{
    // bInterval -> xHCI Interval (period = 2^Interval * 125 us).
    EXPECT_EQ(XhciIsochInterval(/*FS=*/1u, 1u), 3u);
    EXPECT_EQ(XhciIsochInterval(/*FS=*/1u, 0u), 3u);
    EXPECT_EQ(XhciIsochInterval(/*FS=*/1u, 4u), 6u);
    EXPECT_EQ(XhciIsochInterval(/*FS=*/1u, 16u), 15u);
    EXPECT_EQ(XhciIsochInterval(/*HS=*/3u, 1u), 0u);
    EXPECT_EQ(XhciIsochInterval(/*HS=*/3u, 4u), 3u);
    EXPECT_EQ(XhciIsochInterval(/*SS=*/4u, 4u), 3u);
    EXPECT_EQ(XhciIsochInterval(/*HS=*/3u, 20u), 15u);

    // Max burst + Max ESIT payload.
    EXPECT_EQ(XhciIsochMaxBurst(/*FS=*/1u, 0x13FFu), 0u);
    EXPECT_EQ(XhciIsochMaxBurst(/*HS=*/3u, 192u), 0u);
    EXPECT_EQ(XhciIsochMaxBurst(/*HS=*/3u, static_cast<u16>(512u | (1u << 11u))), 1u);
    EXPECT_EQ(XhciIsochMaxBurst(/*HS=*/3u, static_cast<u16>(1024u | (2u << 11u))), 2u);
    EXPECT_EQ(XhciIsochMaxBurst(/*HS=*/3u, static_cast<u16>(1024u | (3u << 11u))), 2u);
    EXPECT_EQ(XhciIsochMaxBurst(/*SS=*/4u, static_cast<u16>(1024u | (2u << 11u))), 0u);
    EXPECT_EQ(XhciIsochMaxEsitPayload(/*FS=*/1u, 192u), 192u);
    EXPECT_EQ(XhciIsochMaxEsitPayload(/*HS=*/3u, static_cast<u16>(512u | (1u << 11u))), 1024u);
    EXPECT_EQ(XhciIsochMaxEsitPayload(/*HS=*/3u, static_cast<u16>(1024u | (2u << 11u))), 3072u);

    // TRB control words.
    const u32 out_no_ioc = XhciIsochTrbExtraControl(192u, 192u, 0u, /*is_in=*/false, /*ioc=*/false);
    EXPECT_EQ(out_no_ioc, kIsochTrbCtlSia);
    const u32 out_ioc = XhciIsochTrbExtraControl(192u, 192u, 0u, /*is_in=*/false, /*ioc=*/true);
    EXPECT_EQ(out_ioc, kIsochTrbCtlSia | kIsochTrbCtlIoc);
    const u32 in_ioc = XhciIsochTrbExtraControl(48u, 48u, 0u, /*is_in=*/true, /*ioc=*/true);
    EXPECT_EQ(in_ioc, kIsochTrbCtlSia | kIsochTrbCtlIoc | kIsochTrbCtlIsp);
    EXPECT_EQ(XhciIsochTrbExtraControl(/*is_in=*/true), in_ioc);
    // Multi-packet HS burst (3 packets -> TLBPC = 2 in bits 19:16).
    const u32 burst3 = XhciIsochTrbExtraControl(2500u, 1024u, 2u, /*is_in=*/false, /*ioc=*/true);
    EXPECT_EQ((burst3 >> 16u) & 0xFu, 2u);
    // Clamped to max_burst + 1.
    const u32 burst_clamp = XhciIsochTrbExtraControl(9000u, 1024u, 1u, /*is_in=*/false, /*ioc=*/false);
    EXPECT_EQ((burst_clamp >> 16u) & 0xFu, 1u);
}

void TestPatchIsochEpContextAndDropContext()
{
    for (u32 ctx_bytes : {32u, 64u})
    {
        alignas(64) std::array<u8, 4096> buf{};
        const u8 dci = 4u; // EP2 OUT
        const u64 ring_phys = 0x0000'0001'2345'6000ull;
        BuildConfigureEndpointInputContext(buf.data(), ctx_bytes, /*port=*/2u, /*speed=*/3u, dci, kEpTypeIsochOut, 512u,
                                           /*interval=*/3u, ring_phys, /*hw=*/4u);
        const auto* cfg_icc = reinterpret_cast<const u32*>(buf.data());
        EXPECT_EQ(cfg_icc[1], (1u << 0u) | (1u << dci)); // A0 + A_dci only, A1 stays clear
        // Seed EP0 (context index 2) with a sentinel to verify XhciPatchIsochEpContext leaves it untouched.
        auto* ep0 = reinterpret_cast<u32*>(buf.data() + 2u * ctx_bytes);
        ep0[0] = 0xDEADBEEFu;
        const u32 esit = 0x0002'1234u; // exercises both ESIT Lo and ESIT Hi (bits 31:24)
        XhciPatchIsochEpContext(buf.data(), ctx_bytes, dci, kEpTypeIsochOut, 512u, /*interval=*/3u, /*burst=*/1u, esit);

        const auto* ep = reinterpret_cast<const u32*>(buf.data() + (static_cast<u32>(dci) + 1u) * ctx_bytes);
        // DW0: Interval in bits 23:16 (NOT 31:24!), Max ESIT Payload Hi in bits 31:24.
        EXPECT_EQ((ep[0] >> 16u) & 0xFFu, 3u);
        EXPECT_EQ((ep[0] >> 24u) & 0xFFu, 2u);
        // DW1: CErr == 0 (bits 2:1), EP Type (bits 5:3), Max Burst (bits 15:8), MPS (bits 31:16).
        EXPECT_EQ((ep[1] >> 1u) & 0x3u, 0u);
        EXPECT_EQ((ep[1] >> 3u) & 0x7u, kEpTypeIsochOut);
        EXPECT_EQ((ep[1] >> 8u) & 0xFFu, 1u);
        EXPECT_EQ((ep[1] >> 16u) & 0xFFFFu, 512u);
        // DW2/DW3 preserved from BuildConfigureEndpointInputContext (TR Dequeue + DCS=1).
        EXPECT_EQ(ep[2], static_cast<u32>(ring_phys) | 1u);
        EXPECT_EQ(ep[3], static_cast<u32>(ring_phys >> 32u));
        // DW4: Max ESIT Payload Lo (bits 31:16) and Average TRB Length (bits 15:0).
        EXPECT_EQ(ep[4] & 0xFFFFu, 0x1234u);
        EXPECT_EQ((ep[4] >> 16u) & 0xFFFFu, 0x1234u);
        // EP0 context untouched.
        EXPECT_EQ(ep0[0], 0xDEADBEEFu);

        // Drop endpoint Input Context sets D[dci] and A0, then ClearDropEndpointFlags clears D.
        BuildDropEndpointInputContext(buf.data(), ctx_bytes, /*port=*/2u, /*speed=*/3u, dci, /*hw=*/6u);
        const auto* icc = reinterpret_cast<const u32*>(buf.data());
        const auto* slot = reinterpret_cast<const u32*>(buf.data() + ctx_bytes);
        EXPECT_EQ(icc[0], 1u << dci);
        EXPECT_EQ(icc[1], 1u);
        EXPECT_EQ((slot[0] >> 27u) & 0x1Fu, 6u);
        EXPECT_EQ((slot[0] >> 20u) & 0xFu, 3u);
        EXPECT_EQ((slot[1] >> 16u) & 0xFFu, 2u);
        ClearDropEndpointFlags(buf.data());
        EXPECT_EQ(icc[0], 0u);
    }
}

void TestRetireCount()
{
    EXPECT_EQ(XhciIsochRetireCount(nullptr, nullptr, 4u, 8u), 0u);

    // Skipped head TDs retired when a newer TD completes.
    const bool done1[4] = {false, false, true, false};
    const u32 age1[4] = {2u, 1u, 0u, 0u};
    EXPECT_EQ(XhciIsochRetireCount(done1, age1, 4u, 8u), 3u);

    // Lost head TDs aged out past max_age.
    const bool done2[3] = {false, false, false};
    const u32 age2[3] = {12u, 9u, 8u};
    EXPECT_EQ(XhciIsochRetireCount(done2, age2, 3u, 8u), 2u);

    // Young undone TDs stay queued.
    const bool done3[2] = {false, false};
    const u32 age3[2] = {3u, 1u};
    EXPECT_EQ(XhciIsochRetireCount(done3, age3, 2u, 8u), 0u);

    // Completed head followed by aged-out middle followed by young tail.
    const bool done4[3] = {true, false, false};
    const u32 age4[3] = {1u, 10u, 2u};
    EXPECT_EQ(XhciIsochRetireCount(done4, age4, 3u, 8u), 2u);
}

void TestConfigureSubmitPollWrapAndDrop()
{
    ResetAll(/*ctx_bytes=*/32u, /*speed=*/1u);
    Runtime& rt = g_poll_rt[0];
    DeviceState& dev = g_devices[0];
    const u64 token = XhciMakeDeviceToken(0u, dev.device_gen);

    // Low-speed rejected.
    dev.speed = 2u;
    EXPECT_FALSE(XhciConfigureIsochEndpointByToken(token, 0x01u, 192u, 1u, nullptr));
    dev.speed = 1u;

    // Bad MPS / EP0 rejected.
    EXPECT_FALSE(XhciConfigureIsochEndpointByToken(token, 0x00u, 192u, 1u, nullptr));
    EXPECT_FALSE(XhciConfigureIsochEndpointByToken(token, 0x01u, 0u, 1u, nullptr));
    EXPECT_FALSE(XhciConfigureIsochEndpointByToken(token, 0x01u, 1025u, 1u, nullptr));

    // Configure OUT EP 0x01 (DCI 2): pre-post Command Completion for g_cmd[0].
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24u, dev.slot_id);
    u8 interval_out = 0xFFu;
    EXPECT_TRUE(XhciConfigureIsochEndpointByToken(token, 0x01u, 192u, 1u, &interval_out));
    EXPECT_EQ(interval_out, 3u);
    EXPECT_EQ(dev.ctx_entries_high_water, 2u);
    EXPECT_TRUE(dev.isoch_out.ready);
    EXPECT_EQ(dev.isoch_out.dci, 2u);

    // Configure IN EP 0x83 (DCI 7) concurrently on the same device.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24u, dev.slot_id);
    u8 interval_in = 0xFFu;
    EXPECT_TRUE(XhciConfigureIsochEndpointByToken(token, 0x83u, 48u, 1u, &interval_in));
    EXPECT_EQ(interval_in, 3u);
    EXPECT_EQ(dev.ctx_entries_high_water, 7u);
    EXPECT_TRUE(dev.isoch_in.ready);
    EXPECT_EQ(dev.isoch_in.dci, 7u);

    // Oversize submit (> mps * (burst+1)) rejected.
    EXPECT_EQ(XhciIsochSubmitByToken(token, 0x01u, 0x10000u, 193u, true, true), 0ull);
    // AC64=false rejects >= 4 GiB buffer.
    rt.ac64 = false;
    EXPECT_EQ(XhciIsochSubmitByToken(token, 0x01u, 0x1'0000'0000ull, 192u, true, true), 0ull);
    rt.ac64 = true;

    // Batched submit: non-IOC without doorbell, then IOC with doorbell.
    g_db[dev.slot_id] = 0u;
    const u64 trb0 = XhciIsochSubmitByToken(token, 0x01u, 0x20000u, 192u, /*ioc=*/false, /*ring_doorbell=*/false);
    EXPECT_NE(trb0, 0ull);
    EXPECT_EQ(g_db[dev.slot_id], 0u);
    const u64 trb1 = XhciIsochSubmitByToken(token, 0x01u, 0x21000u, 192u, /*ioc=*/true, /*ring_doorbell=*/true);
    EXPECT_NE(trb1, 0ull);
    EXPECT_EQ(g_db[dev.slot_id], 2u);

    // Orphan filter: non-IOC TRB Missed Service event MUST be dropped; IOC TRB event MUST be cached.
    const u64 drops_before = XhciIsochOrphanDropCount();
    const u64 live_sentinel = 0x99880000ull;
    TrbEventCacheStash(live_sentinel, kCompletionCodeSuccess, 0u, 0u);

    // Post non-IOC TRB Missed Service + 70 pointer-less Ring Underrun events + out-of-ring isoch ptr.
    PostEvent(kTrbTypeTransferEvent, trb0, (kXhciCcMissedService << 24u) | 192u, dev.slot_id, /*ep_id=*/2u);
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, nullptr, nullptr, nullptr)),
              static_cast<u32>(EventRouteResult::Dropped));
    PostEvent(kTrbTypeTransferEvent, 0xDEAD0000ull, kXhciCcRingUnderrun << 24u, dev.slot_id, /*ep_id=*/2u);
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, nullptr, nullptr, nullptr)),
              static_cast<u32>(EventRouteResult::Dropped));
    for (u32 i = 0u; i < 70u; ++i)
    {
        PostEvent(kTrbTypeTransferEvent, 0ull, kXhciCcRingUnderrun << 24u, dev.slot_id, /*ep_id=*/2u);
        EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, nullptr, nullptr, nullptr)),
                  static_cast<u32>(EventRouteResult::Dropped));
    }
    // Direct TrbEventCacheStash with trb_phys=0 is also ignored.
    TrbEventCacheStash(0ull, kXhciCcRingOverrun, 0u, 0u);
    EXPECT_EQ(XhciIsochOrphanDropCount(), drops_before + 72u);
    // Live entry survived all 72 drops!
    EXPECT_TRUE(TrbEventCacheTake(live_sentinel, nullptr, nullptr, nullptr));

    // IOC TRB completion is NOT orphan -> cached and taken by XhciIsochPollByToken.
    PostEvent(kTrbTypeTransferEvent, trb1, (kXhciCcShortPacket << 24u) | 12u, dev.slot_id, /*ep_id=*/2u);
    EXPECT_EQ(static_cast<u32>(EventRingPopRouted(rt, nullptr, nullptr, nullptr)),
              static_cast<u32>(EventRouteResult::Cached));
    // Wrong ep_addr is refused (does not consume the completion).
    u32 bytes = 0u;
    u32 code = 0u;
    EXPECT_FALSE(XhciIsochPollByToken(token, 0x02u, trb1, &bytes, &code, 0u));
    // Right ep_addr succeeds with exact transferred bytes (192 - 12 = 180).
    EXPECT_TRUE(XhciIsochPollByToken(token, 0x01u, trb1, &bytes, &code, 0u));
    EXPECT_EQ(code, kXhciCcShortPacket);
    EXPECT_EQ(bytes, 180u);

    // Wrap across the full 255-TRB ring + Link TRB (260 submits) and verify slot 0 reuse purges stale cache.
    TrbEventCacheStash(trb0, kCompletionCodeSuccess, 0u, 0u);
    u64 wrapped_first = 0u;
    for (u32 i = 0u; i < 260u; ++i)
    {
        const u64 p = XhciIsochSubmitByToken(token, 0x01u, 0x30000u, 192u, /*ioc=*/true, /*ring_doorbell=*/false);
        EXPECT_NE(p, 0ull);
        if (p == trb0)
            wrapped_first = p;
    }
    EXPECT_EQ(wrapped_first, trb0);
    // Stale completion parked at trb0 before reuse must have been purged by Submit.
    EXPECT_FALSE(XhciIsochPollByToken(token, 0x01u, trb0, &bytes, &code, 0u));

    // SET_INTERFACE via EP0 control OUT: Setup = g_ep0[0], Status = g_ep0[1].
    PostEvent(kTrbTypeTransferEvent, PhysOf(&g_ep0[1]), kCompletionCodeSuccess << 24u, dev.slot_id, /*ep_id=*/1u);
    EXPECT_TRUE(XhciSetInterfaceByToken(token, /*iface=*/1u, /*alt=*/2u));
    // Verify Setup packet in g_ep0[0]: bmRequestType=0x01, bRequest=0x0B, wValue=2, wIndex=1, wLength=0.
    EXPECT_EQ(g_ep0[0].param_lo, 0x00020B01u);
    EXPECT_EQ(g_ep0[0].param_hi, 0x00000001u);

    // Failed Drop on OUT EP: HW rejects -> Drop returns false, icc[0] cleared, ring_phys kept,
    // and subsequent Configure refuses rather than overwriting HW-owned ring.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[2]), 5u << 24u /* TRB Error */, dev.slot_id);
    EXPECT_FALSE(XhciDropIsochEndpointByToken(token, 0x01u));
    EXPECT_EQ(reinterpret_cast<const u32*>(g_input_ctx.data())[0], 0u);
    EXPECT_FALSE(dev.isoch_out.ready);
    EXPECT_NE(dev.isoch_out.ring_phys, 0ull);
    EXPECT_FALSE(XhciConfigureIsochEndpointByToken(token, 0x01u, 192u, 1u, nullptr));

    // Successful Drop on IN EP: clears ring_phys and allows re-configure with a new alt MPS.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[3]), kCompletionCodeSuccess << 24u, dev.slot_id);
    EXPECT_TRUE(XhciDropIsochEndpointByToken(token, 0x83u));
    EXPECT_EQ(reinterpret_cast<const u32*>(g_input_ctx.data())[0], 0u);
    EXPECT_FALSE(dev.isoch_in.ready);
    EXPECT_EQ(dev.isoch_in.ring_phys, 0ull);

    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[4]), kCompletionCodeSuccess << 24u, dev.slot_id);
    EXPECT_TRUE(XhciConfigureIsochEndpointByToken(token, 0x83u, 64u, 1u, &interval_in));
    EXPECT_TRUE(dev.isoch_in.ready);
    EXPECT_EQ(dev.isoch_in.mps, 64u);
}

// ---- one input-context page per device, several tasks ----

// PostEvent for a consumer that is already spinning on the ring: the cycle bit
// becomes visible last.
void PostEventLive(u32 type, u64 ptr, u32 status, u8 slot_id)
{
    Trb& t = g_evt[g_evt_produce++];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32u);
    t.status = status;
    std::atomic_ref<u32>(t.control).store((type << 10u) | (static_cast<u32>(slot_id) << 24u) | 1u,
                                          std::memory_order_release);
}

bool CommandQueued(u32 idx)
{
    return (std::atomic_ref<u32>(g_cmd[idx].control).load(std::memory_order_acquire) & 1u) != 0u;
}

bool WaitCommandQueued(u32 idx, u32 ms)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (!CommandQueued(idx))
    {
        if (std::chrono::steady_clock::now() >= end)
            return false;
        std::this_thread::yield();
    }
    return true;
}

struct ContextOp
{
    const char* name;
    std::function<bool()> run;
    u32 drop_flags; // Input Control Context DW0 while its command is in flight
    u32 add_flags;  // DW1
};

// Input Control Context flags, read as the controller would fetch them.
u32 InputContextFlags(u32 dword)
{
    return std::atomic_ref<u32>(reinterpret_cast<u32*>(g_input_ctx.data())[dword]).load(std::memory_order_acquire);
}

// `first` has queued its Configure Endpoint and the controller has not fetched
// the page yet. `second`, on another task, must leave the page and the command
// ring alone until that command has completed; then it runs normally.
void CheckContextOwnedUntilCompletion(const ContextOp& first, const ContextOp& second)
{
    const u32 failures_before = static_cast<u32>(duetos_host_test::failure_count());
    ResetAll(/*ctx_bytes=*/32u, /*speed=*/3u);
    DeviceState& dev = g_devices[0];
    const u64 token = XhciMakeDeviceToken(0u, dev.device_gen);
    u32 cmd = 0u;
    if (first.drop_flags != 0u)
    {
        PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24u, dev.slot_id);
        EXPECT_TRUE(XhciConfigureIsochEndpointByToken(token, 0x03u, 192u, 4u, nullptr));
        cmd = 1u;
    }

    std::atomic<int> first_ok{-1};
    std::atomic<int> second_ok{-1};
    std::thread a([&] { first_ok.store(first.run() ? 1 : 0); });
    EXPECT_TRUE(WaitCommandQueued(cmd, 5000u));
    EXPECT_EQ(InputContextFlags(0u), first.drop_flags);
    EXPECT_EQ(InputContextFlags(1u), first.add_flags);

    std::thread b([&] { second_ok.store(second.run() ? 1 : 0); });
    EXPECT_FALSE(WaitCommandQueued(cmd + 1u, 50u));
    EXPECT_EQ(InputContextFlags(0u), first.drop_flags);
    EXPECT_EQ(InputContextFlags(1u), first.add_flags);
    EXPECT_EQ(second_ok.load(), -1);

    PostEventLive(kTrbTypeCmdCompletion, PhysOf(&g_cmd[cmd]), kCompletionCodeSuccess << 24u, dev.slot_id);
    a.join();
    EXPECT_EQ(first_ok.load(), 1);
    EXPECT_TRUE(WaitCommandQueued(cmd + 1u, 5000u));
    EXPECT_EQ(InputContextFlags(0u), second.drop_flags);
    EXPECT_EQ(InputContextFlags(1u), second.add_flags);
    PostEventLive(kTrbTypeCmdCompletion, PhysOf(&g_cmd[cmd + 1u]), kCompletionCodeSuccess << 24u, dev.slot_id);
    b.join();
    EXPECT_EQ(second_ok.load(), 1);
    if (static_cast<u32>(duetos_host_test::failure_count()) != failures_before)
        std::fprintf(stderr, "  ^ %s, then %s\n", first.name, second.name);
}

void TestInputContextHasOneOwner()
{
    auto token = [] { return XhciMakeDeviceToken(0u, g_devices[0].device_gen); };
    const ContextOp drop{"isoch drop", [=] { return XhciDropIsochEndpointByToken(token(), 0x03u); }, 1u << 6, 1u};
    const ContextOp isoch{"isoch configure",
                          [=] { return XhciConfigureIsochEndpointByToken(token(), 0x04u, 192u, 4u, nullptr); }, 0u,
                          1u | (1u << 8)};
    const ContextOp bulk_in{"bulk-IN configure", [=] { return XhciConfigureBulkEndpointByToken(token(), 0x81u, 512u); },
                            0u, 1u | (1u << 3)};
    const ContextOp bulk_out{"bulk-OUT configure", [=]
                             { return XhciConfigureBulkEndpointByToken(token(), 0x02u, 512u); }, 0u, 1u | (1u << 4)};
    const ContextOp int_in{"interrupt-IN configure",
                           [=] { return XhciConfigureInterruptInEndpointByToken(token(), 0x85u, 16u, 6u); }, 0u,
                           1u | (1u << 11)};
    const ContextOp int_out{"interrupt-OUT configure",
                            [=] { return XhciConfigureInterruptOutEndpointByToken(token(), 0x06u, 16u, 6u); }, 0u,
                            1u | (1u << 12)};
    CheckContextOwnedUntilCompletion(drop, bulk_in);
    CheckContextOwnedUntilCompletion(bulk_in, int_in);
    CheckContextOwnedUntilCompletion(int_in, int_out);
    CheckContextOwnedUntilCompletion(int_out, isoch);
    CheckContextOwnedUntilCompletion(isoch, bulk_out);
    // The later command never publishes fewer contexts than the earlier one
    // configured: the high-water mark is read after the wait, not before it.
    EXPECT_EQ(g_devices[0].ctx_entries_high_water, 8u);

    // Two tasks asking for the same endpoint: one command, one ring.
    ResetAll(/*ctx_bytes=*/32u, /*speed=*/3u);
    std::atomic<u32> granted{0u};
    std::thread a([&] { granted += bulk_in.run() ? 1u : 0u; });
    std::thread b([&] { granted += bulk_in.run() ? 1u : 0u; });
    EXPECT_TRUE(WaitCommandQueued(0u, 5000u));
    EXPECT_FALSE(WaitCommandQueued(1u, 50u));
    PostEventLive(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24u, 3u);
    if (WaitCommandQueued(1u, 50u))
        PostEventLive(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), kCompletionCodeSuccess << 24u, 3u);
    a.join();
    b.join();
    EXPECT_EQ(granted.load(), 2u);
    EXPECT_EQ(g_page_next, 1u);
    EXPECT_FALSE(CommandQueued(1u));
}

// A task that waits for the page must not keep a removed device busy.
void TestInputContextWaiterLeavesWithTheDevice()
{
    ResetAll(/*ctx_bytes=*/32u, /*speed=*/3u);
    DeviceState& dev = g_devices[0];
    const u64 token = XhciMakeDeviceToken(0u, dev.device_gen);
    std::thread a([&] { (void)XhciConfigureBulkEndpointByToken(token, 0x81u, 512u); });
    EXPECT_TRUE(WaitCommandQueued(0u, 5000u));
    std::atomic<int> waiter{-1};
    std::thread b([&] { waiter.store(XhciConfigureBulkEndpointByToken(token, 0x02u, 512u) ? 1 : 0); });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::atomic_ref<bool>(dev.gone).store(true, std::memory_order_release);
    b.join();
    EXPECT_EQ(waiter.load(), 0);
    EXPECT_FALSE(CommandQueued(1u));
    PostEventLive(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24u, dev.slot_id);
    a.join();
    EXPECT_EQ(dev.op_inflight, 0u);
}

} // namespace

int main()
{
    TestEncoders();
    TestPatchIsochEpContextAndDropContext();
    TestRetireCount();
    TestConfigureSubmitPollWrapAndDrop();
    TestInputContextHasOneOwner();
    TestInputContextWaiterLeavesWithTheDevice();
    return duetos_host_test::finish_main("xhci_isoch");
}
