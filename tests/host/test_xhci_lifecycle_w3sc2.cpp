// Hosted regression test for the xHCI device lifecycle (deep-pass wave 3
// security lane w3s-c2). Real code under test:
//   kernel/drivers/usb/xhci_enum.cpp  (AddressDevice, XhciPortDetach,
//   ConfigureHidInterruptIn via BringUpHidKeyboard, TeardownDeviceState)
//
//   S12  every DMA page a device record owns (device + input context, EP0
//        ring, scratch, HID ring + report buffer, bulk rings) goes back to
//        the frame allocator once Disable Slot completes; 100 attach /
//        detach cycles leave the allocator where it started
//   S12  a failed Disable Slot quarantines the pages instead of freeing
//        them (the controller may still DMA into them)
//   S12  Address Device failure paths free pages the controller never saw;
//        a timed-out or refused Address Device parks the record until the
//        caller's Disable Slot, which frees the pages (or quarantines them
//        when it fails); DisableSlotAndRetireParked does the same for the
//        hub-child path
//   S12  a HID completion held in flight (HidConsumerClaim, as the poll
//        task's HidRouteCompletion holds it) across XhciPortDetach: no
//        frame is freed until it leaves, and a stale generation never
//        claims the retired or the re-allocated record
//   S24  the hub status-change ring: stored in the hub's evt_in_* slot on
//        success and freed by teardown; freed when the Configure Endpoint
//        is refused or never submitted; quarantined when it times out
//   S11  XhciPortDetach hands each class driver the exact device token of
//        the retired incarnation plus whether the slot's DMA was released,
//        before the record is reset
//
// Everything xhci_enum.cpp reaches outside itself (command ring, EP0
// control transfers, descriptor parsing, frame allocator, class drivers)
// is a recording fake below.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <array>
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- frame allocator: a counting pool ----
constexpr u32 kPoolFrames = 64;
constexpr duetos::mm::PhysAddr kPoolBase = 0x200000;
alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};
u32 g_double_frees = 0;
u32 g_alloc_calls = 0;
u32 g_fail_alloc_call = 0; // 1-based AllocateFrame call that fails; 0 = none

u32 FramesInUse()
{
    u32 n = 0;
    for (bool u : g_used)
        n += u ? 1u : 0u;
    return n;
}

// ---- command ring fake ----
bool g_submit_ok = true;
bool g_wait_ok = true;
u32 g_completion_code = 1; // kCompletionCodeSuccess
bool g_disable_ok = true;
u32 g_disable_calls = 0;
u64 g_next_cmd = 0x7000;

// ---- class-driver detach callbacks ----
struct DetachCall
{
    u64 token;
    bool dma_released;
    u32 frames_in_use; // allocator state when the callback ran
};
std::vector<DetachCall> g_cdc_detaches;
std::vector<DetachCall> g_rndis_detaches;
std::vector<DetachCall> g_btusb_detaches;

// ---- hub descriptor fakes (EnumerateHubDownstream) ----
bool g_hub_mode = false;
u32 g_wait_fail_after = 0; // fail WaitCmdCompletion once this many more calls succeeded; 0 = off

std::array<u64, 256> g_dcbaa{};
std::array<duetos::drivers::usb::xhci::internal::Trb, 16> g_cmd_ring{};

} // namespace

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    ++g_alloc_calls;
    if (g_alloc_calls == g_fail_alloc_call)
        return core::Err{core::ErrorCode::OutOfMemory};
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (!g_used[i])
        {
            g_used[i] = true;
            return core::Result<PhysAddr>(kPoolBase + PhysAddr(i) * 0x1000);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    if (frame < kPoolBase || frame >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000 || (frame & 0xFFF) != 0)
    {
        ++g_double_frees;
        return;
    }
    const u32 i = static_cast<u32>((frame - kPoolBase) / 0x1000);
    if (!g_used[i])
        ++g_double_frees;
    g_used[i] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBase || phys >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        return nullptr;
    return g_frames[(phys - kPoolBase) / 0x1000].data();
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 0;
}
} // namespace duetos::time

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace duetos::drivers::input
{
void GamepadDisconnect(u32) {}
u32 GamepadConnect(const HidGamepadLayout*)
{
    return kGamepadMaxSlots;
}
bool GamepadBindRumbleSink(u32, GamepadRumbleWriteFn, void*)
{
    return false;
}
bool GamepadExtractLayout(const u8*, u32, HidGamepadLayout*)
{
    return false;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::usb::hid
{
bool HidParseDescriptor(const u8*, u32, HidReportSummary*)
{
    return false;
}
bool HidExtractMouseLayout(const u8*, u32, HidMouseLayout*)
{
    return false;
}
} // namespace duetos::drivers::usb::hid

namespace duetos::drivers::usb
{
bool UsbAudioDetachSlot(u8)
{
    return false;
}
bool UsbAudioAttachFromConfig(u8, const u8*, u32)
{
    return false;
}
bool CdcEcmDetachDevice(u64 device_token, bool dma_released)
{
    g_cdc_detaches.push_back(DetachCall{device_token, dma_released, FramesInUse()});
    return false;
}
bool RndisDetachDevice(u64 device_token, bool dma_released)
{
    g_rndis_detaches.push_back(DetachCall{device_token, dma_released, FramesInUse()});
    return false;
}
bool BtusbDetachDevice(u64 device_token, bool dma_released)
{
    g_btusb_detaches.push_back(DetachCall{device_token, dma_released, FramesInUse()});
    return false;
}
} // namespace duetos::drivers::usb

namespace duetos::drivers::usb::xhci
{
bool XhciConfigureInterruptOutEndpoint(u8, u8, u16, u8)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci

namespace duetos::drivers::usb::xhci::internal
{
constinit ControllerInfo g_controllers[kMaxControllers] = {};
constinit u32 g_controller_count = 0;
constinit bool g_init_done = false;
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
constinit u32 g_device_count = 0;
constinit PollTaskArg g_poll_args[kMaxControllers] = {};
constinit Runtime g_poll_rt[kMaxControllers] = {};

bool AllocZeroPage(mm::PhysAddr* out_phys, void** out_virt)
{
    auto r = mm::AllocateFrame();
    if (!r)
        return false;
    *out_phys = r.value();
    *out_virt = mm::PhysToVirt(r.value());
    auto* p = static_cast<u8*>(*out_virt);
    for (u32 i = 0; i < 4096; ++i)
        p[i] = 0;
    return true;
}
u64 SubmitCmd(Runtime&, u32, u32, u32, u32, u32)
{
    return g_submit_ok ? (g_next_cmd += 16) : 0;
}
bool WaitCmdCompletion(Runtime&, u64, u32* out_status, u8* out_slot_id)
{
    if (!g_wait_ok)
        return false;
    if (g_wait_fail_after != 0 && --g_wait_fail_after == 0)
    {
        g_wait_ok = false;
        return false;
    }
    if (out_status != nullptr)
        *out_status = g_completion_code << 24;
    if (out_slot_id != nullptr)
        *out_slot_id = 0;
    return true;
}
bool XhciDisableSlot(Runtime& rt, u8 slot_id)
{
    ++g_disable_calls;
    if (g_disable_ok && rt.dcbaa != nullptr)
        rt.dcbaa[slot_id] = 0;
    return g_disable_ok;
}
const char* CompletionCodeName(u32)
{
    return "stub";
}
void BuildAddressDeviceInputContext(void*, u32, u8, u8, u32, u64) {}
void BuildConfigureEndpointInputContext(void*, u32, u8, u8, u8, u32, u32, u32, u64, u8) {}
u32 DefaultMaxPacketSize0(u8)
{
    return 8;
}
u32 HidXhciInterval(u8, u8)
{
    return 3;
}
u8 EndpointDci(u8 ep_addr)
{
    return static_cast<u8>((ep_addr & 0x0Fu) * 2u + ((ep_addr & 0x80u) != 0 ? 1u : 0u));
}
u64 HidEnqueueNormalTrb(HidEndpoint* ep, u64, u32)
{
    return ep != nullptr && ep->ring != nullptr ? ep->ring_phys : 0;
}
void RingDoorbell(Runtime&, u32, u32, u32) {}
bool DoControlInActual(Runtime&, DeviceState*, u8, u8, u16, u16, u16, const char*, u16* out_actual)
{
    if (out_actual != nullptr)
        *out_actual = 0;
    return true;
}
bool DoControlIn(Runtime&, DeviceState* dev, u8, u8 bRequest, u16 wValue, u16, u16 wLength, const char*)
{
    if (!g_hub_mode || dev == nullptr || dev->scratch_virt == nullptr)
        return true;
    if (wValue == 0x2900u && wLength >= 9u)
    {
        // USB 2.0 hub descriptor: one downstream port.
        const u8 hub[9] = {9u, 0x29u, 1u, 0u, 0u, 0u, 0u, 0u, 0xFFu};
        for (u32 i = 0; i < 9u; ++i)
            dev->scratch_virt[i] = hub[i];
    }
    else if (bRequest == 0x06u && (wValue >> 8) == 0x02u && wLength >= 4u)
    {
        dev->scratch_virt[2] = 9u; // wTotalLength = header only
        dev->scratch_virt[3] = 0u;
    }
    return true;
}
bool DoControlNoData(Runtime&, DeviceState*, u8, u8, u16, u16, const char*)
{
    return true;
}
bool ParseConfigForHidBoot(const u8*, u32, PortRecord&)
{
    return false;
}
bool ParseConfigForMscBulk(const u8*, u32, PortRecord&)
{
    return false;
}
bool ParseConfigForHubInterruptIn(const u8*, u32, u8* cfg, u8* ep, u16* mps, u8* interval)
{
    if (!g_hub_mode)
        return false;
    *cfg = 1;
    *ep = 0x81;
    *mps = 2;
    *interval = 12;
    return true;
}
bool HidGamepadRumbleSink(void*, const u8*, u32)
{
    return false;
}
void XhciMarkControllerGone(Runtime& rt, u32, const char*)
{
    rt.gone = true;
}
bool XhciCheckControllerGone(Runtime& rt, const char*)
{
    return XhciIsControllerGone(rt);
}
DeviceState* DeviceForSlot(u8 slot_id)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (g_devices[i].in_use && !XhciIsDeviceGone(g_devices[i]) && g_devices[i].slot_id == slot_id)
            return &g_devices[i];
    }
    return nullptr;
}
} // namespace duetos::drivers::usb::xhci::internal

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;

constexpr u8 kSlot = 3;
constexpr u8 kPort = 1;

Runtime& ResetWorld()
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        ResetDeviceState(g_devices[i], /*keep_gone=*/false);
    g_device_count = 0;
    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controllers[0].max_slots = 16;
    g_controller_count = 1;
    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.info = &g_controllers[0];
    rt.dcbaa = g_dcbaa.data();
    rt.cmd_ring = g_cmd_ring.data();
    rt.ctx_bytes = 32;
    rt.max_slots = 16;
    rt.ac64 = true;
    g_submit_ok = true;
    g_wait_ok = true;
    g_completion_code = kCompletionCodeSuccess;
    g_disable_ok = true;
    g_disable_calls = 0;
    g_alloc_calls = 0;
    g_fail_alloc_call = 0;
    g_hub_mode = false;
    g_wait_fail_after = 0;
    g_cdc_detaches.clear();
    g_rndis_detaches.clear();
    g_btusb_detaches.clear();
    return rt;
}

PortRecord& FreshPort()
{
    PortRecord& rec = g_controllers[0].ports[kPort - 1];
    rec = {};
    rec.port_num = kPort;
    rec.connected = true;
    rec.slot_ok = true;
    rec.slot_id = kSlot;
    rec.speed = 3;
    g_controllers[0].slots_enabled = 1;
    return rec;
}

// Address a device on kPort and give it a HID keyboard endpoint plus a
// bulk pair, as a class driver would. Returns the record or nullptr.
DeviceState* AttachDevice(Runtime& rt)
{
    PortRecord& rec = FreshPort();
    if (!AddressDevice(rt, rec))
        return nullptr;
    DeviceState* dev = DeviceForSlot(kSlot);
    if (dev == nullptr)
        return nullptr;
    HidInterfaceRecord& iface = rec.hid_ifaces[0];
    iface = {};
    iface.kind = HidIfaceKind::BootKeyboard;
    iface.interface_num = 0;
    iface.ep_addr = 0x81;
    iface.ep_max_packet = 8;
    iface.ep_interval = 10;
    rec.hid_iface_count = 1;
    rec.hid_config_value = 1;
    EXPECT_TRUE(BringUpHidKeyboard(rt, rec, iface));
    void* v = nullptr;
    EXPECT_TRUE(AllocZeroPage(&dev->bulk_in_ring_phys, &v));
    EXPECT_TRUE(AllocZeroPage(&dev->bulk_out_ring_phys, &v));
    return dev;
}

void TestDetachFreesEveryPageAcrossCycles()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    for (u32 cycle = 0; cycle < 100; ++cycle)
    {
        DeviceState* dev = AttachDevice(rt);
        EXPECT_TRUE(dev != nullptr);
        if (dev == nullptr)
            return;
        // 4 address-device pages + HID ring/buffer + bulk pair.
        EXPECT_EQ(FramesInUse(), base + 8u);
        const u32 index = static_cast<u32>(dev - g_devices);
        const u64 token = XhciMakeDeviceToken(index, dev->device_gen);
        g_cdc_detaches.clear();
        EXPECT_TRUE(XhciPortDetach(0, kPort));
        EXPECT_EQ(FramesInUse(), base);
        EXPECT_EQ(g_cdc_detaches.size(), 1u);
        EXPECT_EQ(g_rndis_detaches.size(), cycle + 1u);
        EXPECT_EQ(g_btusb_detaches.size(), cycle + 1u);
        if (!g_cdc_detaches.empty())
        {
            EXPECT_EQ(g_cdc_detaches[0].token, token);
            EXPECT_TRUE(g_cdc_detaches[0].dma_released);
            // Class drivers run before the record's pages are released.
            EXPECT_EQ(g_cdc_detaches[0].frames_in_use, base + 8u);
        }
        EXPECT_FALSE(dev->in_use);
        EXPECT_NE(XhciMakeDeviceToken(index, dev->device_gen), token);
    }
    EXPECT_EQ(g_double_frees, 0u);
}

void TestFailedDisableSlotQuarantines()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    g_disable_ok = false;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(g_disable_calls, 1u);
    // Pages stay allocated (quarantined), the record is still reset.
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_FALSE(dev->in_use);
    EXPECT_EQ(g_cdc_detaches.size(), 1u);
    if (!g_cdc_detaches.empty())
        EXPECT_FALSE(g_cdc_detaches[0].dma_released);
    EXPECT_EQ(g_double_frees, 0u);
    // Return the quarantined pages so later tests start clean.
    g_used.fill(false);
}

void TestControllerGoneQuarantines()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    EXPECT_TRUE(AttachDevice(rt) != nullptr);
    rt.gone = true;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(g_disable_calls, 0u);
    EXPECT_EQ(FramesInUse(), base + 8u);
    if (!g_btusb_detaches.empty())
        EXPECT_FALSE(g_btusb_detaches[0].dma_released);
    g_used.fill(false);
}

void TestAddressDeviceFailurePaths()
{
    // Allocation failure part-way: the pages already taken are freed.
    Runtime& rt = ResetWorld();
    u32 base = FramesInUse();
    g_fail_alloc_call = 3; // device ctx, input ctx, then EP0 ring fails
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    EXPECT_EQ(FramesInUse(), base);

    // The command never reached the ring: freed.
    rt = ResetWorld();
    g_submit_ok = false;
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_dcbaa[kSlot], 0u);

    // Completion never arrived: the controller may own the contexts, so
    // the record is parked (hidden from lookups, pages intact) until the
    // caller's Disable Slot. XhciPortDetach (the reattach path) finds it by
    // port and frees the pages once that Disable Slot completes.
    rt = ResetWorld();
    g_wait_ok = false;
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    EXPECT_EQ(FramesInUse(), base + 4u);
    EXPECT_TRUE(DeviceForSlot(kSlot) == nullptr);
    g_wait_ok = true;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(g_disable_calls, 1u);
    EXPECT_EQ(FramesInUse(), base);

    // Refused with an error completion: parked the same way, then freed by
    // the reattach path's Disable Slot.
    rt = ResetWorld();
    g_completion_code = 4; // USB Transaction Error
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    EXPECT_EQ(FramesInUse(), base + 4u);
    g_completion_code = kCompletionCodeSuccess;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);

    // Repeated refusals across reconnects drain nothing.
    for (u32 attempt = 0; attempt < 32; ++attempt)
    {
        g_completion_code = 4;
        EXPECT_FALSE(AddressDevice(rt, FreshPort()));
        g_completion_code = kCompletionCodeSuccess;
        EXPECT_TRUE(XhciPortDetach(0, kPort));
    }
    EXPECT_EQ(FramesInUse(), base);

    // Refused, and the follow-up Disable Slot fails too: the controller
    // still owns the slot, so the parked pages are quarantined.
    rt = ResetWorld();
    g_completion_code = 4;
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    g_completion_code = kCompletionCodeSuccess;
    g_disable_ok = false;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base + 4u);
    g_used.fill(false);

    // Hub-child path: DisableSlotAndRetireParked retires the parked record
    // with its own Disable Slot's result.
    rt = ResetWorld();
    g_completion_code = 4;
    EXPECT_FALSE(AddressDevice(rt, FreshPort()));
    g_completion_code = kCompletionCodeSuccess;
    EXPECT_TRUE(DisableSlotAndRetireParked(rt, kSlot));
    EXPECT_EQ(FramesInUse(), base);
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        EXPECT_FALSE(g_devices[i].in_use);
    EXPECT_EQ(g_double_frees, 0u);
}

void TestHidConfigureFailureFreesRing()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    PortRecord& rec = FreshPort();
    EXPECT_TRUE(AddressDevice(rt, rec));
    HidInterfaceRecord& iface = rec.hid_ifaces[0];
    iface = {};
    iface.kind = HidIfaceKind::BootKeyboard;
    iface.ep_addr = 0x81;
    iface.ep_max_packet = 8;
    iface.ep_interval = 10;
    rec.hid_iface_count = 1;
    rec.hid_config_value = 1;
    // Configure Endpoint refused: the ring + report buffer were never the
    // controller's, so they are freed with the endpoint record.
    g_completion_code = 5;
    EXPECT_FALSE(BringUpHidKeyboard(rt, rec, iface));
    EXPECT_EQ(FramesInUse(), base + 4u);
    g_completion_code = kCompletionCodeSuccess;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);
}

// The HID poll task holds HidConsumerClaim across one report hand-off and
// TRB re-queue (HidRouteCompletion). A detach on another task must not
// free the HID ring / report buffer (or any other page) until it leaves.
void TestHidCompletionInFlightAcrossDetach()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    const u32 gen = dev->device_gen;
    EXPECT_TRUE(HidConsumerClaim(*dev, gen));
    // A second claim on the same record fails without blocking.
    EXPECT_FALSE(HidConsumerClaim(*dev, gen));

    std::atomic<bool> detached{false};
    std::thread hotplug(
        [&]
        {
            (void)XhciPortDetach(0, kPort);
            detached.store(true);
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    // Still inside the hand-off: the detach waits, every page is still ours.
    EXPECT_FALSE(detached.load());
    EXPECT_EQ(FramesInUse(), base + 8u);
    HidConsumerRelease(*dev);
    hotplug.join();
    EXPECT_TRUE(detached.load());
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);

    // A completion claimed before the detach, routed after it, is dropped.
    EXPECT_FALSE(HidConsumerClaim(*dev, gen));
    // The record re-allocated to a new device: the stale generation still
    // fails, the new one succeeds.
    DeviceState* again = AttachDevice(rt);
    EXPECT_TRUE(again == dev);
    if (again == nullptr)
        return;
    EXPECT_FALSE(HidConsumerClaim(*again, gen));
    EXPECT_TRUE(HidConsumerClaim(*again, again->device_gen));
    HidConsumerRelease(*again);
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);
}

// Address a hub on kPort and run the downstream enumeration up to the
// hub Configure Endpoint (one downstream port, nothing connected).
DeviceState* AttachHub(Runtime& rt)
{
    PortRecord& rec = FreshPort();
    if (!AddressDevice(rt, rec))
        return nullptr;
    DeviceState* hub = DeviceForSlot(kSlot);
    if (hub == nullptr)
        return nullptr;
    g_hub_mode = true;
    EnumerateHubDownstream(rt, g_controllers[0], rec, hub, 0);
    g_hub_mode = false;
    return hub;
}

void TestHubStatusChangeRing()
{
    // Success: the ring is the hub's evt_in ring and teardown frees it.
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* hub = AttachHub(rt);
    EXPECT_TRUE(hub != nullptr);
    if (hub == nullptr)
        return;
    EXPECT_TRUE(hub->evt_in_ready);
    EXPECT_NE(hub->evt_in_ring_phys, 0u);
    EXPECT_EQ(FramesInUse(), base + 5u);
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);

    // Configure Endpoint refused: the controller never took the ring.
    rt = ResetWorld();
    g_completion_code = kCompletionCodeSuccess;
    {
        PortRecord& rec = FreshPort();
        EXPECT_TRUE(AddressDevice(rt, rec));
        DeviceState* h = DeviceForSlot(kSlot);
        EXPECT_TRUE(h != nullptr);
        if (h == nullptr)
            return;
        g_completion_code = 5;
        g_hub_mode = true;
        EnumerateHubDownstream(rt, g_controllers[0], rec, h, 0);
        g_hub_mode = false;
        g_completion_code = kCompletionCodeSuccess;
        EXPECT_FALSE(h->evt_in_ready);
        EXPECT_EQ(FramesInUse(), base + 4u);
    }
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);

    // Never submitted: freed.
    rt = ResetWorld();
    {
        PortRecord& rec = FreshPort();
        EXPECT_TRUE(AddressDevice(rt, rec));
        DeviceState* h = DeviceForSlot(kSlot);
        if (h == nullptr)
            return;
        g_submit_ok = false;
        g_hub_mode = true;
        EnumerateHubDownstream(rt, g_controllers[0], rec, h, 0);
        g_hub_mode = false;
        g_submit_ok = true;
        EXPECT_EQ(FramesInUse(), base + 4u);
    }
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);

    // Timed out: the controller may own the ring, so it is quarantined
    // (one page stays allocated after the hub itself is torn down).
    rt = ResetWorld();
    {
        PortRecord& rec = FreshPort();
        EXPECT_TRUE(AddressDevice(rt, rec));
        DeviceState* h = DeviceForSlot(kSlot);
        if (h == nullptr)
            return;
        g_wait_fail_after = 1; // the hub Configure Endpoint is the next command
        g_hub_mode = true;
        EnumerateHubDownstream(rt, g_controllers[0], rec, h, 0);
        g_hub_mode = false;
        g_wait_ok = true;
        g_wait_fail_after = 0;
        EXPECT_FALSE(h->evt_in_ready);
        EXPECT_EQ(FramesInUse(), base + 5u);
    }
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base + 1u);
    g_used.fill(false);
    EXPECT_EQ(g_double_frees, 0u);
}

} // namespace

int main()
{
    TestDetachFreesEveryPageAcrossCycles();
    TestFailedDisableSlotQuarantines();
    TestControllerGoneQuarantines();
    TestAddressDeviceFailurePaths();
    TestHidConfigureFailureFreesRing();
    TestHidCompletionInFlightAcrossDetach();
    TestHubStatusChangeRing();
    return duetos_host_test::finish_main("xhci_lifecycle_w3sc2");
}
