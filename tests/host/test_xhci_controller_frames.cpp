// Hosted regression test for drivers-net-usb:xhci-disable-slot-and-shutdown-
// leaks (lane L15).
//   - XhciControllerFramesForEach (xhci_frames.h) visits every controller-
//     wide DMA frame InitOne records exactly once (scratchpad buffers, the
//     array page, ERST, event ring, command ring, DCBAA), skips zeros and
//     clamps to one array page: XhciShutdown frees exactly these.
//   - XhciAutoResetDecide: Run / Defer (spacing) / Exhausted (budget).
//   - A failed Disable Slot posts exactly one controller-reset request
//     (taken once); a vanished controller posts none.
// Real code: kernel/drivers/usb/xhci_{ring,event,xfer,control,ep_recover}.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_frames.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"

#include <array>
#include <string_view>
#include <cstdint>
#include <vector>

namespace
{
std::array<duetos::u8, 4096> g_alloc_page{};
duetos::mm::PhysAddr g_override_alloc_phys = 0;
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
    if (g_override_alloc_phys != 0)
        return g_override_alloc_phys;
    return reinterpret_cast<PhysAddr>(g_alloc_page.data());
}
void* PhysToVirt(PhysAddr phys)
{
    if (g_override_alloc_phys != 0 && phys == g_override_alloc_phys)
        return g_alloc_page.data();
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

void TestFramesVisitor()
{
    std::array<u64, kXhciScratchEntriesPerPage + 4> scratch{};
    scratch[0] = 0x10000;
    scratch[1] = 0x11000 | 0x5; // reserved low bits are masked
    scratch[2] = 0;             // skipped
    scratch[3] = 0x13000;
    ControllerFrames f{0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 4};
    std::vector<u64> seen;
    const u32 n = XhciControllerFramesForEach(f, scratch.data(), [&](u64 p) { seen.push_back(p); });
    EXPECT_EQ(n, 8u);
    EXPECT_EQ(seen.size(), 8u);
    const std::vector<u64> want = {0x10000, 0x11000, 0x13000, 0x4000, 0x3000, 0x2000, 0x1000, 0x5000};
    EXPECT_TRUE(seen == want);

    // L15 r3 (#93 B1): callback poisons released scratchpad-array memory (just
    // like kernel mm::FreeFrame). Because scratch_array_phys is visited LAST,
    // deduplication against scratch_array[j] completes before poisoning and
    // duplicate singles matching a scratchpad buffer are still skipped.
    std::array<u64, kXhciScratchEntriesPerPage> poison_scratch{};
    poison_scratch[0] = 0x21000;
    poison_scratch[1] = 0x22000;
    const u64 array_phys = 0x25000;
    ControllerFrames pf{0x21000 /*dup of scratch[0]*/, 0x26000, 0x22000 /*dup of scratch[1]*/, 0x27000, array_phys, 2};
    seen.clear();
    bool array_poisoned = false;
    const u32 pvisited = XhciControllerFramesForEach(pf, poison_scratch.data(),
                                                     [&](u64 p)
                                                     {
                                                         EXPECT_FALSE(array_poisoned);
                                                         seen.push_back(p);
                                                         if (p == array_phys)
                                                         {
                                                             poison_scratch.fill(0xDEADBEEFDEADBEEFULL);
                                                             array_poisoned = true;
                                                         }
                                                     });
    EXPECT_EQ(pvisited, 5u);
    EXPECT_TRUE(array_poisoned);
    const std::vector<u64> want_poison = {0x21000, 0x22000, 0x27000, 0x26000, 0x25000};
    EXPECT_TRUE(seen == want_poison);

    // No scratchpad (QEMU default): the four singles only.
    seen.clear();
    ControllerFrames g{0x1000, 0x2000, 0x3000, 0x4000, 0, 0};
    EXPECT_EQ(XhciControllerFramesForEach(g, nullptr, [&](u64 p) { seen.push_back(p); }), 4u);
    // A partly-built record (allocation failed after the command ring).
    ControllerFrames h{0x1000, 0x2000, 0, 0, 0, 0};
    EXPECT_EQ(XhciControllerFramesForEach(h, nullptr, [](u64) {}), 2u);
    // Clamp: a corrupt count never walks past one array page.
    for (u32 i = 0; i < scratch.size(); ++i)
        scratch[i] = 0x20000ULL + u64(i) * 0x1000ULL;
    ControllerFrames big{0, 0, 0, 0, 0x5000, 100000};
    EXPECT_EQ(XhciControllerFramesForEach(big, scratch.data(), [](u64) {}), kXhciScratchEntriesPerPage + 1u);
    // Deduplication: duplicate scratchpad / fixed addresses are visited once.
    scratch[0] = 0x30000;
    scratch[1] = 0x30000;
    ControllerFrames dup{0x1000, 0x1000, 0x30000, 0x4000, 0x5000, 2};
    seen.clear();
    EXPECT_EQ(XhciControllerFramesForEach(dup, scratch.data(), [&](u64 p) { seen.push_back(p); }), 4u);
    // Malformed self-aliasing scratchpad entry equal to scratch_array_phys must
    // not be freed early (must still visit scratch_array_phys once and LAST).
    std::array<u64, kXhciScratchEntriesPerPage> self_alias{};
    self_alias[0] = 0x45000; // aliases scratch_array_phys
    self_alias[1] = 0x41000;
    ControllerFrames saf{0x42000, 0x43000, 0, 0, 0x45000, 2};
    seen.clear();
    EXPECT_EQ(XhciControllerFramesForEach(saf, self_alias.data(), [&](u64 p) { seen.push_back(p); }), 4u);
    const std::vector<u64> want_self_alias = {0x41000, 0x43000, 0x42000, 0x45000};
    EXPECT_TRUE(seen == want_self_alias);

    // Nothing recorded: nothing visited.
    EXPECT_EQ(XhciControllerFramesForEach(ControllerFrames{}, scratch.data(), [](u64) {}), 0u);
}

void TestAutoResetDecide()
{
    EXPECT_TRUE(XhciAutoResetDecide(0, 0) == XhciAutoResetDecision::Run);
    EXPECT_TRUE(XhciAutoResetDecide(1, kXhciAutoResetSpacingTicks - 1) == XhciAutoResetDecision::Defer);
    EXPECT_TRUE(XhciAutoResetDecide(1, kXhciAutoResetSpacingTicks) == XhciAutoResetDecision::Run);
    EXPECT_TRUE(XhciAutoResetDecide(2, kXhciAutoResetSpacingTicks) == XhciAutoResetDecision::Run);
    EXPECT_TRUE(XhciAutoResetDecide(kXhciMaxAutoResets, ~0ull) == XhciAutoResetDecision::Exhausted);
    // A deferred request is still served once the spacing elapses (the
    // reset task keeps it pending and re-asks every poll).
    u64 since = 0;
    u32 polls = 0;
    while (XhciAutoResetDecide(1, since) == XhciAutoResetDecision::Defer && polls < 1000)
    {
        since += kXhciResetPollTicks;
        ++polls;
    }
    EXPECT_TRUE(XhciAutoResetDecide(1, since) == XhciAutoResetDecision::Run);
    EXPECT_EQ(polls, static_cast<u32>(kXhciAutoResetSpacingTicks / kXhciResetPollTicks));
}

std::array<Trb, 32> g_evt{};
std::array<Trb, 16> g_cmd{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
u32 g_evt_produce = 0;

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
    rt.evt_slots = static_cast<u32>(g_evt.size());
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

void PostEvent(u32 type, u64 ptr, u32 status, u8 slot_id)
{
    Trb& t = g_evt[g_evt_produce++];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32);
    t.status = status;
    t.control = (type << 10) | (u32(slot_id) << 24) | 1u;
}

void TestFailedDisableSlotRequestsReset()
{
    while (XhciTakeControllerResetRequest(nullptr))
    {
    }
    Runtime& rt = ResetRuntime();
    // Success: no request.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[0]), kCompletionCodeSuccess << 24, 3);
    EXPECT_TRUE(XhciDisableSlot(rt, 3));
    EXPECT_FALSE(XhciTakeControllerResetRequest(nullptr));
    // Failure (TRB Error): exactly one request, with its reason.
    PostEvent(kTrbTypeCmdCompletion, PhysOf(&g_cmd[1]), 5u << 24, 3);
    EXPECT_FALSE(XhciDisableSlot(rt, 3));
    const char* why = nullptr;
    EXPECT_TRUE(XhciTakeControllerResetRequest(&why));
    EXPECT_TRUE(why != nullptr && std::string_view(why) == "disable-slot-failed");
    EXPECT_FALSE(XhciTakeControllerResetRequest(nullptr));
    // Two failures before the task runs collapse into one request.
    EXPECT_FALSE(XhciDisableSlot(rt, 4)); // timeout: no completion posted
    EXPECT_FALSE(XhciDisableSlot(rt, 5));
    EXPECT_TRUE(XhciTakeControllerResetRequest(nullptr));
    EXPECT_FALSE(XhciTakeControllerResetRequest(nullptr));
    // The controller vanished: surprise removal retires it, no restart.
    __atomic_store_n(&rt.gone, true, __ATOMIC_RELEASE);
    EXPECT_FALSE(XhciDisableSlot(rt, 3));
    EXPECT_FALSE(XhciTakeControllerResetRequest(nullptr));
}

void TestDeviceDetachPending()
{
    Runtime& rt = ResetRuntime();
    g_devices[0] = {};
    g_devices[0].in_use = true;
    g_devices[0].ctrlr_idx = 0;
    g_devices[0].slot_id = 3;
    g_devices[0].device_gen = 7;
    const u64 tok = XhciMakeDeviceToken(0, 7);

    // Zero token and live (not gone) devices are not pending detach.
    EXPECT_FALSE(XhciDeviceDetachPending(0));
    EXPECT_EQ(XhciDeviceToken(3), tok);
    EXPECT_FALSE(XhciDeviceDetachPending(tok));

    // XhciHealthPoll marks the device gone while its controller stays alive:
    // XhciDeviceToken drops to 0 and detach is pending until XhciPortDetach.
    XhciMarkDeviceGone(g_devices[0], 0x202a0u, "test");
    EXPECT_EQ(XhciDeviceToken(3), 0u);
    EXPECT_TRUE(XhciDeviceDetachPending(tok));
    EXPECT_FALSE(XhciDeviceDetachPending(XhciMakeDeviceToken(0, 8)));

    // If the controller itself vanishes, XhciHotplugPoll skips it so detach
    // is no longer pending (class workers must retire on their own).
    __atomic_store_n(&rt.gone, true, __ATOMIC_RELEASE);
    EXPECT_FALSE(XhciDeviceDetachPending(tok));

    // Once TeardownDeviceState clears in_use, detach is finished.
    __atomic_store_n(&rt.gone, false, __ATOMIC_RELEASE);
    EXPECT_TRUE(XhciDeviceDetachPending(tok));
    g_devices[0].in_use = false;
    EXPECT_FALSE(XhciDeviceDetachPending(tok));
    g_devices[0] = {};
}

// L15 (#33 BLOCKING #8): non-AC64 controller must reject >4 GiB DMA buffers
// and >4 GiB transfer rings in XhciBulkSubmit and XhciConfigureBulkEndpoint.
void TestAc64LimitsBulkConfigureAndSubmit()
{
    std::array<Trb, 16> bulk_ring{};
    Runtime& rt = ResetRuntime();
    rt.ac64 = false;
    g_devices[0] = {};
    g_devices[0].in_use = true;
    g_devices[0].ctrlr_idx = 0;
    g_devices[0].slot_id = 2;
    g_devices[0].device_gen = 1;
    g_devices[0].bulk_out_ready = true;
    g_devices[0].bulk_out_ep_addr = 0x02;
    g_devices[0].bulk_out_dci = 4;
    g_devices[0].bulk_out_ring = bulk_ring.data();
    g_devices[0].bulk_out_ring_phys = PhysOf(bulk_ring.data());
    g_devices[0].bulk_out_ring_slots = static_cast<u32>(bulk_ring.size());
    g_devices[0].bulk_out_ring_cycle = 1;
    const u64 tok = XhciMakeDeviceToken(0, 1);

    EXPECT_FALSE(XhciDeviceAllows64BitDma(tok));
    // >4 GiB buffer rejected on non-AC64, including a range straddling 4 GiB.
    EXPECT_EQ(XhciBulkSubmitByToken(tok, 0x02, 0x100000000ULL, 512), 0ULL);
    EXPECT_EQ(XhciBulkSubmitByToken(tok, 0x02, 0xFFFFFE00ULL, 1024), 0ULL);
    // <=4 GiB buffer accepted.
    EXPECT_NE(XhciBulkSubmitByToken(tok, 0x02, 0x200000ULL, 512), 0ULL);
    // ConfigureBulkEndpoint rejects a >4 GiB ring frame when AC64=0.
    g_override_alloc_phys = 0x100001000ULL;
    EXPECT_FALSE(XhciConfigureBulkEndpointByToken(tok, 0x81, 512));
    g_override_alloc_phys = 0;

    // With AC64=1, >4 GiB bulk DMA is allowed.
    rt.ac64 = true;
    EXPECT_TRUE(XhciDeviceAllows64BitDma(tok));
    EXPECT_NE(XhciBulkSubmitByToken(tok, 0x02, 0x100000000ULL, 512), 0ULL);
    g_devices[0] = {};
}

// L15 (#33 IMPORTANT #2): two controllers with identical slot_id=1 are
// disambiguated by device token across XhciDeviceHasMassStorage and
// XhciBulkSubmitByToken.
void TestMultiControllerTokenRouting()
{
    std::array<Trb, 16> ring0{};
    std::array<Trb, 16> ring1{};
    std::array<u32, 64> db1{};
    Runtime& rt0 = ResetRuntime();
    rt0.ac64 = true;
    g_controllers[1] = {};
    g_controllers[1].init_ok = true;
    g_controller_count = 2;
    Runtime& rt1 = g_poll_rt[1];
    rt1 = {};
    rt1.db_base = db1.data();
    rt1.max_slots = 32;
    rt1.info = &g_controllers[1];
    rt1.ac64 = false;

    g_devices[0] = {};
    g_devices[0].in_use = true;
    g_devices[0].ctrlr_idx = 0;
    g_devices[0].slot_id = 1;
    g_devices[0].device_gen = 3;
    g_devices[0].msc_ready = false;
    g_devices[0].bulk_out_ready = true;
    g_devices[0].bulk_out_ep_addr = 0x02;
    g_devices[0].bulk_out_dci = 4;
    g_devices[0].bulk_out_ring = ring0.data();
    g_devices[0].bulk_out_ring_phys = PhysOf(ring0.data());
    g_devices[0].bulk_out_ring_slots = static_cast<u32>(ring0.size());
    g_devices[0].bulk_out_ring_cycle = 1;

    g_devices[1] = {};
    g_devices[1].in_use = true;
    g_devices[1].ctrlr_idx = 1;
    g_devices[1].slot_id = 1; // same controller-local slot ID!
    g_devices[1].device_gen = 5;
    g_devices[1].msc_ready = true;
    g_devices[1].config_set = true;
    g_devices[1].bulk_out_ready = true;
    g_devices[1].bulk_out_ep_addr = 0x02;
    g_devices[1].bulk_out_dci = 4;
    g_devices[1].bulk_out_ring = ring1.data();
    g_devices[1].bulk_out_ring_phys = PhysOf(ring1.data());
    g_devices[1].bulk_out_ring_slots = static_cast<u32>(ring1.size());
    g_devices[1].bulk_out_ring_cycle = 1;

    const u64 tok0 = XhciMakeDeviceToken(0, 3);
    const u64 tok1 = XhciMakeDeviceToken(1, 5);
    bool cfg = false;
    u8 slot_out = 0;
    EXPECT_FALSE(XhciDeviceHasMassStorage(tok0, &cfg, &slot_out));
    EXPECT_FALSE(XhciDeviceHasMassStorage(tok1, &cfg, &slot_out)); // enumeration still owns it
    g_devices[1].enumerated = true;
    EXPECT_TRUE(XhciDeviceHasMassStorage(tok1, &cfg, &slot_out));
    EXPECT_TRUE(cfg);
    EXPECT_EQ(slot_out, 1u);
    EXPECT_TRUE(XhciDeviceAllows64BitDma(tok0));
    EXPECT_FALSE(XhciDeviceAllows64BitDma(tok1));

    // BulkSubmitByToken(tok1) rings controller 1's doorbell and ring1, not controller 0's.
    const u64 trb1 = XhciBulkSubmitByToken(tok1, 0x02, 0x400000ULL, 64);
    EXPECT_EQ(trb1, PhysOf(&ring1[0]));
    EXPECT_EQ(db1[1], 4u);
    EXPECT_EQ(g_db[1], 0u);
    // Stale token generation fails closed.
    EXPECT_EQ(XhciBulkSubmitByToken(XhciMakeDeviceToken(1, 6), 0x02, 0x400000ULL, 64), 0ULL);

    // L15 r3 (#93 B3): DeviceForControllerSlot disambiguates overlapping slot_id=1.
    EXPECT_TRUE(DeviceForControllerSlot(0, 1) == &g_devices[0]);
    EXPECT_TRUE(DeviceForControllerSlot(1, 1) == &g_devices[1]);
    EXPECT_TRUE(DeviceForControllerSlot(2, 1) == nullptr);

    // L15 r3 (#93 B4): DeviceOpAcquireByToken pins op_inflight and fails closed
    // once kDeviceOpClosing is set by teardown.
    DeviceState* pinned = DeviceOpAcquireByToken(tok1);
    EXPECT_TRUE(pinned == &g_devices[1]);
    EXPECT_EQ(g_devices[1].op_inflight, 1u);
    __atomic_fetch_or(&g_devices[1].op_inflight, kDeviceOpClosing, __ATOMIC_ACQ_REL);
    EXPECT_TRUE(DeviceOpAcquireByToken(tok1) == nullptr);
    EXPECT_EQ(XhciBulkSubmitByToken(tok1, 0x02, 0x400000ULL, 64), 0ULL);
    if (pinned != nullptr)
        DeviceOpRelease(*pinned);
    EXPECT_EQ(g_devices[1].op_inflight, kDeviceOpClosing);
    g_devices[0] = {};
    g_devices[1] = {};
}

// L15 r5 (#141 B2 + I7): PCI BDF-keyed quarantine table preserves the stuck
// controller's runtime slot AND excludes its physical PCI (bus, dev, func) from
// ever being reassigned onto another runtime slot, while allowing healthy PCI
// controllers to re-initialize cleanly across restarts; also verifies exact
// aggregate shutdown frame tracking covers all 4 max-scratchpad controllers.
void TestPciBdfQuarantineAndMultiControllerRestartCap()
{
    XhciControllerQuarantineTable q{};
    // Initial boot: PCI (0,4,0) -> slot 0, PCI (0,5,0) -> slot 1, PCI (0,6,0) -> slot 2.
    u32 cursor = 0u;
    u32 s0 = 99u, s1 = 99u, s2 = 99u;
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 4, 0, &cursor, &s0));
    EXPECT_EQ(s0, 0u);
    cursor = s0 + 1u;
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 5, 0, &cursor, &s1));
    EXPECT_EQ(s1, 1u);
    cursor = s1 + 1u;
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 6, 0, &cursor, &s2));
    EXPECT_EQ(s2, 2u);

    // Controller 0 (PCI 0:4.0) times out draining -> quarantined at slot 0.
    q.QuarantineSlot(0u, 0, 4, 0);
    EXPECT_TRUE(q.IsRuntimeQuarantined(0u));
    EXPECT_FALSE(q.IsRuntimeQuarantined(1u));
    EXPECT_TRUE(q.IsPciQuarantined(0, 4, 0));
    EXPECT_FALSE(q.IsPciQuarantined(0, 5, 0));

    // Restart re-init: cursor starts at 0.
    //   - Stuck PCI (0,4,0) MUST be rejected (never reassigned to slot 1!).
    //   - Healthy PCI (0,5,0) skips quarantined runtime slot 0 -> takes slot 1!
    //   - Healthy PCI (0,6,0) takes slot 2!
    cursor = 0u;
    u32 out_slot = 99u;
    EXPECT_FALSE(q.AllocateRuntimeSlotForPci(0, 4, 0, &cursor, &out_slot));
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 5, 0, &cursor, &out_slot));
    EXPECT_EQ(out_slot, 1u);
    cursor = out_slot + 1u;
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 6, 0, &cursor, &out_slot));
    EXPECT_EQ(out_slot, 2u);

    // Second incident: healthy PCI (0,5,0) at slot 1 later quarantines too.
    // Healthy PCI (0,6,0) must skip slots 0 and 1 and re-init at slot 2.
    q.QuarantineSlot(1u, 0, 5, 0);
    cursor = 0u;
    EXPECT_FALSE(q.AllocateRuntimeSlotForPci(0, 4, 0, &cursor, &out_slot));
    EXPECT_FALSE(q.AllocateRuntimeSlotForPci(0, 5, 0, &cursor, &out_slot));
    EXPECT_TRUE(q.AllocateRuntimeSlotForPci(0, 6, 0, &cursor, &out_slot));
    EXPECT_EQ(out_slot, 2u);

    // I7: aggregate tracking capacity holds all 4 max-sized controllers
    // (each 5 fixed frames + 512 scratchpad buffers = 517; 4 * 517 = 2068).
    EXPECT_TRUE(kXhciShutdownFreedTrackCap >= kXhciMaxControllersCap * (5u + kXhciScratchEntriesPerPage));
    EXPECT_TRUE(kXhciShutdownFreedTrackCap >= 2u * (5u + kXhciScratchEntriesPerPage));
}

} // namespace

int main()
{
    TestFramesVisitor();
    TestAutoResetDecide();
    TestFailedDisableSlotRequestsReset();
    TestDeviceDetachPending();
    TestAc64LimitsBulkConfigureAndSubmit();
    TestMultiControllerTokenRouting();
    TestPciBdfQuarantineAndMultiControllerRestartCap();
    return duetos_host_test::finish_main("xhci_controller_frames");
}
