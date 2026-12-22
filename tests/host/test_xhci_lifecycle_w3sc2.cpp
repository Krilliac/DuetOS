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
//   class drivers and keyboard lights reach a device only after enumeration
//        has sent its last control transfer to it (b1-usb-input-net)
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
#include "drivers/input/keyboard_leds.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_audio_isoch.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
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
u32 g_reset_requests = 0;
u64 g_next_cmd = 0x7000;
bool g_gamepad_mode = false;
std::vector<u64> g_int_out_cfg_tokens;
u32 g_int_out_cfg_slot_calls = 0;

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
std::vector<DetachCall> g_audio_isoch_detaches;
std::vector<DetachCall> g_msc_detaches; // L15: USB mass storage rides the same detach path

// ---- hub descriptor fakes (EnumerateHubDownstream) ----
bool g_hub_mode = false;
u32 g_wait_fail_after = 0; // fail WaitCmdCompletion once this many more calls succeeded; 0 = off

// ---- devices that answer enumeration (EnumerateScripted) ----
struct FakeUsbDevice
{
    u8 device_class = 0;
    std::vector<u8> config;
};
std::map<u8, FakeUsbDevice> g_fake_devices; // by slot id
u8 g_next_slot = 0;                         // slot the next Enable Slot returns; 0 = always answer 0
u8 g_hub_ports = 1;
bool g_hub_child = false;           // a device sits on hub port 1
std::function<void()> g_on_control; // runs for every enumeration control transfer
bool g_composite_keyboard = false;  // the configuration has a keyboard and a mouse interface
u32 g_bind_arrivals = 0;
u32 g_led_refreshes = 0;

std::array<u64, 256> g_dcbaa{};
std::array<duetos::drivers::usb::xhci::internal::Trb, 16> g_cmd_ring{};
std::mutex g_life_lock_mutex;
std::atomic<u32> g_life_lock_acquires{0};
alignas(64) std::array<u8, 0x600> g_fake_op_mmio{};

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
    static const auto kStart = std::chrono::steady_clock::now();
    const auto now = std::chrono::steady_clock::now();
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(now - kStart).count()) + 1ULL;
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
} // namespace duetos::core

namespace duetos::drivers::input
{
void GamepadDisconnect(u32) {}
u32 GamepadConnect(const HidGamepadLayout*)
{
    return g_gamepad_mode ? 0u : kGamepadMaxSlots;
}
bool GamepadBindRumbleSink(u32, GamepadRumbleWriteFn, void*)
{
    return g_gamepad_mode;
}
bool GamepadExtractLayout(const u8*, u32, HidGamepadLayout* out)
{
    if (!g_gamepad_mode || out == nullptr)
        return false;
    *out = {};
    out->valid = true;
    out->rumble_present = true;
    out->rumble_report_id = 0x05u;
    return true;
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
bool HidExtractKeyboardLayout(const u8*, u32, HidKeyboardLayout*)
{
    return false;
}
} // namespace duetos::drivers::usb::hid

namespace duetos::drivers::input
{
void KeyboardLedsRefresh()
{
    ++g_led_refreshes;
}
} // namespace duetos::drivers::input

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
void UsbAudioIsochStartDrainTask() {}
void UsbClassBindArrived()
{
    ++g_bind_arrivals;
}
bool UsbAudioIsochDetachDevice(u64 device_token, bool dma_released)
{
    g_audio_isoch_detaches.push_back(DetachCall{device_token, dma_released, FramesInUse()});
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

namespace duetos::drivers::usb::msc
{
bool MscDetachDevice(u64 device_token, bool dma_released)
{
    g_msc_detaches.push_back(DetachCall{device_token, dma_released, FramesInUse()});
    return false;
}
} // namespace duetos::drivers::usb::msc

namespace duetos::drivers::usb::xhci
{
bool XhciConfigureInterruptOutEndpoint(u8, u8, u16, u8)
{
    ++g_int_out_cfg_slot_calls;
    return false;
}
bool XhciConfigureInterruptOutEndpointByToken(u64 token, u8, u16, u8)
{
    g_int_out_cfg_tokens.push_back(token);
    return g_gamepad_mode;
}
} // namespace duetos::drivers::usb::xhci

namespace duetos::drivers::usb::xhci::internal
{
void HidKeyboardReleaseAll(HidEndpoint&) {}
constinit ControllerInfo g_controllers[kMaxControllers] = {};
constinit u32 g_controller_count = 0;
constinit bool g_init_done = false;
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
constinit u32 g_device_count = 0;
constinit PollTaskArg g_poll_args[kMaxControllers] = {};
constinit Runtime g_poll_rt[kMaxControllers] = {};

void XhciLifeLockAcquire()
{
    g_life_lock_mutex.lock();
    g_life_lock_acquires.fetch_add(1u, std::memory_order_relaxed);
}
void XhciLifeLockRelease()
{
    g_life_lock_mutex.unlock();
}
bool AllocZeroPageForAc64(bool ac64, mm::PhysAddr* out_phys, void** out_virt)
{
    auto r = mm::AllocateFrame();
    if (!r)
        return false;
    if (!XhciPhysRangeAllowed(r.value(), static_cast<u32>(mm::kPageSize), ac64))
    {
        mm::FreeFrame(r.value());
        return false;
    }
    *out_phys = r.value();
    *out_virt = mm::PhysToVirt(r.value());
    auto* p = static_cast<u8*>(*out_virt);
    for (u32 i = 0; i < 4096; ++i)
        p[i] = 0;
    return true;
}
bool AllocZeroPage(mm::PhysAddr* out_phys, void** out_virt)
{
    return AllocZeroPageForAc64(/*ac64=*/true, out_phys, out_virt);
}
u32 g_last_cmd_type = 0;
u64 SubmitCmd(Runtime&, u32 type, u32, u32, u32, u32)
{
    g_last_cmd_type = type;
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
        *out_slot_id = g_next_slot != 0 && g_last_cmd_type == kTrbTypeEnableSlot ? g_next_slot++ : u8(0);
    return true;
}
bool XhciDisableSlot(Runtime& rt, u8 slot_id)
{
    ++g_disable_calls;
    if (g_disable_ok && rt.dcbaa != nullptr)
        rt.dcbaa[slot_id] = 0;
    return g_disable_ok;
}
void XhciRequestControllerReset(const char*)
{
    ++g_reset_requests;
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
DeviceState* g_last_control_dev = nullptr;
bool DoControlIn(Runtime&, DeviceState* dev, u8, u8 bRequest, u16 wValue, u16 wIndex, u16 wLength, const char*)
{
    g_last_control_dev = dev;
    if (g_on_control)
        g_on_control();
    if (dev == nullptr || dev->scratch_virt == nullptr)
        return false;
    if (bRequest == 0x06u && (wValue >> 8) == 0x01u && wLength >= 18u)
    {
        // Distinct VID/PID per controller so overlapping-slot tests verify routing.
        const auto it = g_fake_devices.find(dev->slot_id);
        dev->scratch_virt[4] = it != g_fake_devices.end() ? it->second.device_class : u8(0);
        dev->scratch_virt[7] = 64u;
        dev->scratch_virt[8] = static_cast<u8>(0x10u + dev->ctrlr_idx);
        dev->scratch_virt[9] = 0x12u;
        dev->scratch_virt[10] = static_cast<u8>(0x20u + dev->ctrlr_idx);
        dev->scratch_virt[11] = 0x34u;
        return true;
    }
    if (bRequest == 0x06u && (wValue >> 8) == 0x02u && wLength >= 4u)
    {
        const auto it = g_fake_devices.find(dev->slot_id);
        if (it != g_fake_devices.end())
        {
            for (u32 i = 0; i < wLength && i < it->second.config.size(); ++i)
                dev->scratch_virt[i] = it->second.config[i];
            return true;
        }
        dev->scratch_virt[2] = 9u; // wTotalLength = header only
        dev->scratch_virt[3] = 0u;
        return true;
    }
    if (!g_hub_mode)
        return true;
    if (wValue == 0x2900u && wLength >= 9u)
    {
        const u8 hub[9] = {9u, 0x29u, g_hub_ports, 0u, 0u, 0u, 0u, 0u, 0xFFu};
        for (u32 i = 0; i < 9u; ++i)
            dev->scratch_virt[i] = hub[i];
    }
    if (bRequest == 0x00u && wLength == 4u && g_hub_child && wIndex == 1u)
    {
        // Port status: connected, enabled, powered, high speed.
        dev->scratch_virt[0] = 0x03u;
        dev->scratch_virt[1] = 0x05u;
    }
    return true;
}
bool DoControlNoData(Runtime&, DeviceState*, u8, u8, u16, u16, const char*)
{
    if (g_on_control)
        g_on_control();
    return true;
}
bool ParseConfigForHidBoot(const u8*, u32, PortRecord& port)
{
    if (!g_composite_keyboard)
        return false;
    port.hid_config_value = 1;
    port.hid_iface_count = 2;
    for (u8 i = 0; i < 2; ++i)
    {
        HidInterfaceRecord& iface = port.hid_ifaces[i];
        iface.kind = i == 0 ? HidIfaceKind::BootKeyboard : HidIfaceKind::BootMouse;
        iface.interface_num = i;
        iface.ep_addr = static_cast<u8>(0x81 + i);
        iface.ep_max_packet = 8;
        iface.ep_interval = 10;
    }
    return true;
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
DeviceState* DeviceForControllerSlot(u32 ctrlr_idx, u8 slot_id)
{
    if (slot_id == 0u || ctrlr_idx >= kMaxControllers)
        return nullptr;
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (g_devices[i].in_use && !XhciIsDeviceGone(g_devices[i]) && g_devices[i].ctrlr_idx == ctrlr_idx &&
            g_devices[i].slot_id == slot_id)
            return &g_devices[i];
    }
    return nullptr;
}
DeviceState* DeviceOpAcquireByToken(u64 token)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (g_devices[i].in_use && XhciMakeDeviceToken(i, g_devices[i].device_gen) == token)
            return &g_devices[i];
    }
    return nullptr;
}
void DeviceOpRelease(DeviceState&) {}
} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::drivers::usb::xhci
{
using namespace internal;
#include "xlc_device_class_driver.inc"
} // namespace duetos::drivers::usb::xhci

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
    g_msc_detaches.clear();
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
        g_msc_detaches.clear();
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
        // L15: the MSC binding of the same incarnation is retired the same
        // way (block device unregistered, staging frame freed) before the
        // record resets.
        EXPECT_EQ(g_msc_detaches.size(), 1u);
        if (!g_msc_detaches.empty())
        {
            EXPECT_EQ(g_msc_detaches[0].token, token);
            EXPECT_TRUE(g_msc_detaches[0].dma_released);
            EXPECT_EQ(g_msc_detaches[0].frames_in_use, base + 8u);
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
    EXPECT_EQ(g_msc_detaches.size(), 1u);
    if (!g_msc_detaches.empty())
        EXPECT_FALSE(g_msc_detaches[0].dma_released);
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

// L15 (#33 IMPORTANT #4): if a USB device disconnects and replugs before the
// first XhciHotplugPoll() (so XhciHealthPoll() already marked its DeviceState
// gone while PORTSC now shows CCS=1 | CSC=1), the first-poll priming branch
// must NOT swallow CSC and leave the stale DeviceState stranded.
void TestFirstPollDetachesAlreadyGoneDevice()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    const u32 index = static_cast<u32>(dev - g_devices);
    const u64 old_token = XhciMakeDeviceToken(index, dev->device_gen);
    // Simulate XhciHealthPoll noticing disconnect before first hotplug poll.
    __atomic_store_n(&dev->gone, true, __ATOMIC_RELEASE);

    g_fake_op_mmio.fill(0);
    // Port 1 PORTSC at op + 0x400: CCS=1, PED=1, PP=1, CSC=1 (fast replug).
    const u32 portsc = kXhciPortScCcs | kXhciPortScPed | kXhciPortScPp | kXhciPortScCsc;
    *reinterpret_cast<u32*>(&g_fake_op_mmio[0x400]) = portsc;
    rt.op = g_fake_op_mmio.data();
    g_controllers[0].max_ports = 1;
    // Let Reattach stop cleanly after Enable Slot fails so we isolate the detach.
    g_submit_ok = false;
    g_msc_detaches.clear();
    g_disable_calls = 0;
    XhciResetHotplugPrimed();
    const u32 locks_before = g_life_lock_acquires.load();
    XhciHotplugPoll();
    EXPECT_TRUE(g_life_lock_acquires.load() > locks_before);
    EXPECT_EQ(g_disable_calls, 1u);
    EXPECT_EQ(g_msc_detaches.size(), 1u);
    if (!g_msc_detaches.empty())
        EXPECT_EQ(g_msc_detaches[0].token, old_token);
    EXPECT_FALSE(dev->in_use);
    EXPECT_EQ(FramesInUse(), base);
    g_submit_ok = true;
}

// L15 (#33 IMPORTANT #4): ResetDeviceState's drain loops are bounded — a
// permanently stuck HID consumer cannot hang XhciPortDetach forever; pages and
// the DeviceState slot are quarantined and a fresh attach uses another slot.
void TestBoundedTeardownDrainQuarantines()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    const u32 gen = dev->device_gen;
    EXPECT_TRUE(HidConsumerClaim(*dev, gen));

    EXPECT_TRUE(XhciPortDetach(0, kPort));
    // Stuck holder did not drain: pages stay quarantined and slot stays busy.
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_TRUE(dev->in_use);
    EXPECT_TRUE(XhciIsDeviceGone(*dev));
    EXPECT_EQ(g_double_frees, 0u);

    // Re-attaching allocates a distinct DeviceState slot without touching `dev`.
    DeviceState* fresh = AttachDevice(rt);
    EXPECT_TRUE(fresh != nullptr);
    EXPECT_TRUE(fresh != dev);
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    // Only the fresh device's 8 pages were freed; quarantined pages remain held.
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_EQ(g_double_frees, 0u);
    // Late holder exit + subsequent teardown must skip the quarantined slot
    // without touching or double-freeing its pages.
    HidConsumerRelease(*dev);
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev));
    EXPECT_FALSE(ResetDeviceState(*dev, /*keep_gone=*/true));
    TeardownDeviceState(*dev, /*dma_released=*/true, /*keep_gone=*/true);
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_EQ(g_double_frees, 0u);
}

// L15 r4 (#134 B5): TeardownDeviceState must collect DMA pages STRICTLY AFTER
// ResetDeviceState drains `op_inflight`, so a concurrent Configure*Endpoint
// publishing a new ring while still pinned inside DeviceOpScope is collected
// and freed instead of leaking.
void TestCollectPagesAfterDrainCapturesConcurrentRing()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    __atomic_store_n(&dev->op_inflight, 1u, __ATOMIC_RELEASE);

    std::atomic<bool> td_result{false};
    std::thread teardown([&] { td_result.store(TeardownDeviceState(*dev, /*dma_released=*/true)); });

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(400);
    bool closing_seen = false;
    while (std::chrono::steady_clock::now() < deadline)
    {
        if ((__atomic_load_n(&dev->op_inflight, __ATOMIC_ACQUIRE) & kDeviceOpClosing) != 0u)
        {
            closing_seen = true;
            break;
        }
        std::this_thread::yield();
    }
    EXPECT_TRUE(closing_seen);

    // Simulate a pinned ConfigureInterruptInEndpoint publishing its ring AFTER
    // TeardownDeviceState entered the drain wait, then exiting DeviceOpScope.
    EXPECT_EQ(dev->evt_in_ring_phys, 0u);
    auto late_ring = duetos::mm::AllocateFrame();
    EXPECT_TRUE(late_ring.has_value());
    if (late_ring.has_value())
        dev->evt_in_ring_phys = late_ring.value();
    __atomic_fetch_sub(&dev->op_inflight, 1u, __ATOMIC_RELEASE);
    teardown.join();

    EXPECT_TRUE(td_result.load());
    // Every page including the late-published evt_in_ring_phys must be freed.
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);
}

// L15 r3/r4 (#93 B4, #134 B5): an active op_inflight bulk/transfer claim
// blocks XhciPortDetach BEFORE Disable Slot: if drain times out, Disable Slot
// is NOT issued (hardware slot stays reserved, never handed to a replacement),
// XhciRequestControllerReset is invoked, class detach callbacks receive
// dma_released=false, XhciPortReattach refuses the quarantined controller, and
// the record/ring pointers stay intact without UAF or double-free.
void TestBoundedBulkOpDrainQuarantines()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    // Give the device a fake bulk ring pointer and simulate an active pinned bulk op.
    Trb fake_ring[4]{};
    dev->bulk_out_ready = true;
    dev->bulk_out_ring = fake_ring;
    dev->bulk_out_ring_slots = 4;
    __atomic_store_n(&dev->op_inflight, 1u, __ATOMIC_RELEASE);

    const u32 disables_before = g_disable_calls;
    const u32 resets_before = g_reset_requests;
    const u64 qdevs_before = XhciQuarantinedDevicesCount();
    g_cdc_detaches.clear();
    g_msc_detaches.clear();

    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev));
    EXPECT_EQ(XhciQuarantinedDevicesCount(), qdevs_before + 1u);
    // Hardware slot must NOT be freed while the pinned op is still stalled.
    EXPECT_EQ(g_disable_calls, disables_before);
    EXPECT_EQ(g_reset_requests, resets_before + 1u);
    EXPECT_EQ(g_cdc_detaches.size(), 1u);
    EXPECT_FALSE(g_cdc_detaches.back().dma_released);
    EXPECT_EQ(g_msc_detaches.size(), 1u);
    EXPECT_FALSE(g_msc_detaches.back().dma_released);
    // Live bulk worker's ring pointer and DMA pages stay intact.
    EXPECT_TRUE(dev->bulk_out_ring == fake_ring);
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_EQ(g_double_frees, 0u);
    // Controller with a drain-quarantined device refuses hotplug reattach.
    EXPECT_TRUE(ControllerHasDrainQuarantinedDevice(0));
    rt.op = g_fake_op_mmio.data();
    EXPECT_FALSE(XhciPortReattach(0, kPort));
    // Closing bit remains latched so no new claim can enter even after exit.
    EXPECT_NE(__atomic_load_n(&dev->op_inflight, __ATOMIC_ACQUIRE) & kDeviceOpClosing, 0u);
    __atomic_fetch_sub(&dev->op_inflight, 1u, __ATOMIC_RELEASE);
    EXPECT_FALSE(TeardownDeviceState(*dev, /*dma_released=*/true, /*keep_gone=*/true));
    EXPECT_EQ(FramesInUse(), base + 8u);
    EXPECT_EQ(g_double_frees, 0u);
}

// L15 r3/r4 (#93 B3, #134 B6): two controllers both allocate slot_id=3. Real
// FetchDeviceDescriptor, FetchAndParseConfig, and BringUpHidGamepad on
// controller 1 must route strictly to controller 1's DeviceState / device_token
// (including XhciConfigureInterruptOutEndpointByToken and rumble.device_token).
void TestMultiControllerOverlappingSlotEnumeration()
{
    Runtime& rt0 = ResetWorld();
    g_controllers[1] = {};
    g_controllers[1].init_ok = true;
    g_controllers[1].max_slots = 16;
    g_controller_count = 2;
    std::array<u64, 64> dcbaa1{};
    std::array<Trb, 16> cmd1{};
    Runtime& rt1 = g_poll_rt[1];
    rt1 = {};
    rt1.info = &g_controllers[1];
    rt1.dcbaa = dcbaa1.data();
    rt1.cmd_ring = cmd1.data();
    rt1.ctx_bytes = 32;
    rt1.max_slots = 16;
    rt1.ac64 = true;

    PortRecord& p0 = g_controllers[0].ports[0];
    p0 = {};
    p0.port_num = 1;
    p0.connected = true;
    p0.slot_ok = true;
    p0.slot_id = kSlot;
    p0.speed = 3;
    g_controllers[0].slots_enabled = 1;
    PortRecord& p1 = g_controllers[1].ports[0];
    p1 = {};
    p1.port_num = 1;
    p1.connected = true;
    p1.slot_ok = true;
    p1.slot_id = kSlot;
    p1.speed = 3;
    g_controllers[1].slots_enabled = 1;

    // Both controllers allocate the identical slot_id (kSlot = 3).
    EXPECT_TRUE(AddressDevice(rt0, p0));
    EXPECT_TRUE(AddressDevice(rt1, p1));
    EXPECT_EQ(p0.slot_id, kSlot);
    EXPECT_EQ(p1.slot_id, kSlot);

    DeviceState* d0 = DeviceForControllerSlot(0, kSlot);
    DeviceState* d1 = DeviceForControllerSlot(1, kSlot);
    EXPECT_TRUE(d0 != nullptr && d1 != nullptr && d0 != d1);

    g_last_control_dev = nullptr;
    EXPECT_TRUE(FetchDeviceDescriptor(rt1, p1));
    EXPECT_TRUE(g_last_control_dev == d1);
    EXPECT_EQ(p1.vendor_id, 0x1211u);
    EXPECT_EQ(p1.product_id, 0x3421u);

    g_last_control_dev = nullptr;
    EXPECT_FALSE(FetchAndParseConfig(rt1, p1)); // minimal header-only config has no HID/MSC
    EXPECT_TRUE(g_last_control_dev == d1);

    g_last_control_dev = nullptr;
    EXPECT_TRUE(FetchDeviceDescriptor(rt0, p0));
    EXPECT_TRUE(g_last_control_dev == d0);
    EXPECT_EQ(p0.vendor_id, 0x1210u);

    // B6 regression: gamepad interrupt-OUT configuration on controller 1 must
    // call XhciConfigureInterruptOutEndpointByToken(d1_token, ...) — NEVER the
    // global slot_id helper — and bind d1_token into rumble.device_token.
    const u64 d1_token = XhciMakeDeviceToken(static_cast<u32>(d1 - g_devices), d1->device_gen);
    p1.hid_config_value = 1;
    HidInterfaceRecord& gp = p1.hid_ifaces[0];
    gp = {};
    gp.kind = HidIfaceKind::GamepadCandidate;
    gp.interface_num = 0;
    gp.ep_addr = 0x81;
    gp.ep_max_packet = 32;
    gp.ep_interval = 4;
    gp.out_ep_addr = 0x02;
    gp.out_ep_max_packet = 32;
    gp.out_ep_interval = 4;
    gp.report_desc_length = 32;
    p1.hid_iface_count = 1;
    g_gamepad_mode = true;
    g_int_out_cfg_tokens.clear();
    g_int_out_cfg_slot_calls = 0;
    EXPECT_TRUE(BringUpHidGamepad(rt1, p1, gp));
    g_gamepad_mode = false;
    EXPECT_EQ(g_int_out_cfg_slot_calls, 0u);
    EXPECT_EQ(g_int_out_cfg_tokens.size(), 1u);
    if (!g_int_out_cfg_tokens.empty())
        EXPECT_EQ(g_int_out_cfg_tokens[0], d1_token);
    EXPECT_EQ(d1->hid_eps[0].rumble.device_token, d1_token);
    EXPECT_EQ(d1->hid_eps[0].rumble.int_out_ep, 0x02u);

    EXPECT_TRUE(XhciPortDetach(0, 1));
    EXPECT_TRUE(XhciPortDetach(1, 1));
}

// L15 r5 (#141 B2 + B3):
//   - Failed drain never calls CollectDevicePages() on concurrently mutable
//     ring fields (race-free under ASan/UBSan while a stalled consumer mutates
//     evt_in_ring_phys) and accounts via XhciQuarantinedDevicesCount().
//   - At controller shutdown time, TryReclaimDrainQuarantinedDevice stays
//     quarantined while a consumer is still pinned, then cleanly reclaims
//     (clearing quarantine and freeing every page including late-published rings)
//     once the stalled consumer exits so the controller is not permanently wedged.
void TestQuarantinedDeviceReclaimAtShutdownAndNoRaceOnFailedDrain()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;

    __atomic_store_n(&dev->op_inflight, 1u, __ATOMIC_RELEASE);
    const u32 dev_idx = static_cast<u32>(dev - g_devices);
    const u64 orig_token = XhciMakeDeviceToken(dev_idx, __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE));
    EXPECT_NE(orig_token, 0u);
    const u64 qdevs_before = XhciQuarantinedDevicesCount();

    // Concurrent stalled consumer publishes evt_in_ring_phys while
    // TeardownDeviceState times out draining. Because failed drain does NOT
    // call CollectDevicePages, there is no data race on evt_in_ring_phys.
    auto late_ring = duetos::mm::AllocateFrame();
    EXPECT_TRUE(late_ring.has_value());
    std::atomic<bool> stop_mutating{false};
    std::thread stalled_cfg(
        [&]()
        {
            while (!stop_mutating.load(std::memory_order_acquire))
            {
                dev->evt_in_ring_phys = late_ring.has_value() ? late_ring.value() : 0u;
                std::this_thread::yield();
            }
        });

    EXPECT_FALSE(TeardownDeviceState(*dev, /*dma_released=*/true, /*keep_gone=*/true));
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev));
    EXPECT_EQ(XhciQuarantinedDevicesCount(), qdevs_before + 1u);
    // Generation already bumped during drain: current token != orig_token.
    EXPECT_NE(XhciMakeDeviceToken(dev_idx, __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE)), orig_token);
    // Still pinned -> shutdown-time non-blocking reclaim must stay quarantined
    // and preserve `orig_token` without returning it prematurely.
    u64 reclaimed_token = 0xDEADBEEFull;
    EXPECT_FALSE(TryReclaimDrainQuarantinedDevice(*dev, /*dma_released=*/true, /*keep_gone=*/true, &reclaimed_token));
    EXPECT_EQ(reclaimed_token, 0u);
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev));
    EXPECT_EQ(FramesInUse(), base + 9u);

    stop_mutating.store(true, std::memory_order_release);
    stalled_cfg.join();
    // Stalled consumer exits: shutdown-time TryReclaimDrainQuarantinedDevice
    // proves quiescence, clears quarantine, frees all 9 pages, AND returns
    // the exact pre-bump `orig_token` so class drivers can reclaim their
    // quarantined DMA slots (L15 r6 B3).
    __atomic_fetch_sub(&dev->op_inflight, 1u, __ATOMIC_RELEASE);
    EXPECT_TRUE(TryReclaimDrainQuarantinedDevice(*dev, /*dma_released=*/true, /*keep_gone=*/true, &reclaimed_token));
    EXPECT_EQ(reclaimed_token, orig_token);
    EXPECT_FALSE(IsDeviceDrainQuarantined(*dev));
    EXPECT_FALSE(ControllerHasDrainQuarantinedDevice(0));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);

    // Also verify the XhciPortDetach timeout path directly: port detach delivers
    // `(detach_token, dma_released=false)` to class drivers and quarantines the
    // device; later shutdown reclaim MUST return that exact `detach_token` so
    // XhciShutdownLocked can deliver `(detach_token, dma_released=true)`.
    DeviceState* dev2 = AttachDevice(rt);
    EXPECT_TRUE(dev2 != nullptr);
    if (dev2 == nullptr)
        return;
    const u32 idx2 = static_cast<u32>(dev2 - g_devices);
    const u64 detach_token = XhciMakeDeviceToken(idx2, __atomic_load_n(&dev2->device_gen, __ATOMIC_ACQUIRE));
    g_cdc_detaches.clear();
    g_rndis_detaches.clear();
    g_btusb_detaches.clear();
    g_msc_detaches.clear();
    __atomic_store_n(&dev2->op_inflight, 1u, __ATOMIC_RELEASE);
    EXPECT_TRUE(XhciPortDetach(0, 1));
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev2));
    EXPECT_EQ(g_cdc_detaches.size(), 1u);
    EXPECT_EQ(g_rndis_detaches.size(), 1u);
    EXPECT_EQ(g_btusb_detaches.size(), 1u);
    EXPECT_EQ(g_msc_detaches.size(), 1u);
    if (!g_cdc_detaches.empty())
    {
        EXPECT_EQ(g_cdc_detaches[0].token, detach_token);
        EXPECT_FALSE(g_cdc_detaches[0].dma_released);
    }
    if (!g_msc_detaches.empty())
    {
        EXPECT_EQ(g_msc_detaches[0].token, detach_token);
        EXPECT_FALSE(g_msc_detaches[0].dma_released);
    }
    __atomic_fetch_sub(&dev2->op_inflight, 1u, __ATOMIC_RELEASE);
    u64 saved_detach_token = 0u;
    EXPECT_TRUE(
        TryReclaimDrainQuarantinedDevice(*dev2, /*dma_released=*/true, /*keep_gone=*/true, &saved_detach_token));
    EXPECT_EQ(saved_detach_token, detach_token);
    EXPECT_FALSE(IsDeviceDrainQuarantined(*dev2));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);

    // L15 r7 I1: second-drain token preservation. If DrainDeviceConsumers
    // already succeeded (bumping device_gen G -> G+1) and class drivers
    // quarantined the pre-bump token (idx, G) because Disable Slot failed, a
    // subsequent timeout inside TeardownDeviceState(*dev, false, true, orig)
    // MUST still preserve `(idx, G)` rather than the drifted `(idx, G+1)`.
    DeviceState* dev3 = AttachDevice(rt);
    EXPECT_TRUE(dev3 != nullptr);
    if (dev3 == nullptr)
        return;
    const u32 idx3 = static_cast<u32>(dev3 - g_devices);
    const u64 orig_tok3 = XhciMakeDeviceToken(idx3, __atomic_load_n(&dev3->device_gen, __ATOMIC_ACQUIRE));
    EXPECT_TRUE(DrainDeviceConsumers(*dev3)); // bumps device_gen G -> G+1
    const u64 bumped_tok3 = XhciMakeDeviceToken(idx3, __atomic_load_n(&dev3->device_gen, __ATOMIC_ACQUIRE));
    EXPECT_NE(bumped_tok3, orig_tok3);
    // Simulate a late HID consumer holding hid_busy when TeardownDeviceState runs.
    __atomic_store_n(&dev3->hid_busy, 1u, __ATOMIC_RELEASE);
    EXPECT_FALSE(TeardownDeviceState(*dev3, /*dma_released=*/false, /*keep_gone=*/true, orig_tok3));
    EXPECT_TRUE(IsDeviceDrainQuarantined(*dev3));
    __atomic_store_n(&dev3->hid_busy, 0u, __ATOMIC_RELEASE);
    u64 saved_tok3 = 0u;
    EXPECT_TRUE(TryReclaimDrainQuarantinedDevice(*dev3, /*dma_released=*/true, /*keep_gone=*/true, &saved_tok3));
    EXPECT_EQ(saved_tok3, orig_tok3);
    EXPECT_NE(saved_tok3, bumped_tok3);
    EXPECT_FALSE(IsDeviceDrainQuarantined(*dev3));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_double_frees, 0u);
}

void TestIsochRingPagesFreedOnDetach()
{
    Runtime& rt = ResetWorld();
    const u32 base = FramesInUse();
    DeviceState* dev = AttachDevice(rt);
    EXPECT_TRUE(dev != nullptr);
    if (dev == nullptr)
        return;
    void* v = nullptr;
    EXPECT_TRUE(AllocZeroPage(&dev->isoch_in.ring_phys, &v));
    dev->isoch_in.ready = true;
    EXPECT_TRUE(AllocZeroPage(&dev->isoch_out.ring_phys, &v));
    dev->isoch_out.ready = true;
    EXPECT_EQ(FramesInUse(), base + 10u);

    const u32 index = static_cast<u32>(dev - g_devices);
    const u64 token = XhciMakeDeviceToken(index, dev->device_gen);
    g_audio_isoch_detaches.clear();
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_audio_isoch_detaches.size(), 1u);
    if (!g_audio_isoch_detaches.empty())
    {
        EXPECT_EQ(g_audio_isoch_detaches[0].token, token);
        EXPECT_TRUE(g_audio_isoch_detaches[0].dma_released);
        EXPECT_EQ(g_audio_isoch_detaches[0].frames_in_use, base + 10u);
    }
    EXPECT_EQ(g_double_frees, 0u);
}

// RNDIS control (EF/04/01) and data interfaces, optionally next to a hub one.
std::vector<u8> RndisConfig(bool hub_interface)
{
    std::vector<u8> c = {9, 2, 0, 0, 2, 1, 0,    0xC0, 50, 9, 4, 0, 0,    1, 0xEF, 4, 1, 0, 7, 5,    0x81, 3, 8, 0,
                         9, 9, 4, 1, 0, 2, 0x0A, 0,    0,  0, 7, 5, 0x82, 2, 0,    2, 0, 7, 5, 0x02, 2,    0, 2, 0};
    if (hub_interface)
        c.insert(c.end(), {9, 4, 2, 0, 1, 9, 0, 0, 0, 7, 5, 0x83, 3, 1, 0, 12});
    c[2] = static_cast<u8>(c.size());
    return c;
}

// The network driver any live device is offered to right now.
duetos::drivers::usb::UsbClassDriver OfferedDriver()
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        const auto driver = XhciDeviceClassDriver(XhciMakeDeviceToken(i, g_devices[i].device_gen));
        if (driver != duetos::drivers::usb::UsbClassDriver::None)
            return driver;
    }
    return duetos::drivers::usb::UsbClassDriver::None;
}

// Plug g_fake_devices into the root port. Returns how many control transfers
// enumeration sent while something else was already told to use a device.
u32 EnumerateScripted(bool hub)
{
    Runtime& rt = ResetWorld();
    g_fake_op_mmio.fill(0);
    *reinterpret_cast<u32*>(&g_fake_op_mmio[0x400]) = kXhciPortScCcs | kXhciPortScPed | kXhciPortScPp | (3u << 10);
    rt.op = g_fake_op_mmio.data();
    g_controllers[0].max_ports = 1;
    g_hub_mode = hub;
    g_next_slot = 1;
    g_bind_arrivals = 0;
    g_led_refreshes = 0;
    u32 shared = 0;
    u32 transfers = 0;
    g_on_control = [&]
    {
        ++transfers;
        if (OfferedDriver() != duetos::drivers::usb::UsbClassDriver::None || g_bind_arrivals != 0 ||
            g_led_refreshes != 0)
            ++shared;
    };
    EXPECT_TRUE(XhciPortReattach(0, kPort));
    EXPECT_TRUE(transfers >= 3u);
    g_on_control = nullptr;
    g_next_slot = 0;
    g_hub_mode = false;
    return shared;
}

void TestNobodySharesADeviceWithEnumeration()
{
    using duetos::drivers::usb::UsbClassDriver;
    const u32 base = FramesInUse();

    // An adapter behind a hub: the hub's other port is scanned after it.
    g_fake_devices = {{1, {9, {9, 2, 9, 0, 1, 1, 0, 0xE0, 0}}}, {2, {0, RndisConfig(false)}}};
    g_hub_ports = 2;
    g_hub_child = true;
    EXPECT_EQ(EnumerateScripted(true), 0u);
    EXPECT_TRUE(OfferedDriver() == UsbClassDriver::Rndis);
    EXPECT_EQ(g_bind_arrivals, 1u);
    EXPECT_TRUE(XhciPortDetach(0, kPort));

    // A hub that says it is a network adapter as well stays a hub.
    g_hub_ports = 1;
    g_hub_child = false;
    for (const FakeUsbDevice& hub : {FakeUsbDevice{9, RndisConfig(false)}, FakeUsbDevice{0, RndisConfig(true)}})
    {
        g_fake_devices = {{1, hub}};
        EXPECT_EQ(EnumerateScripted(hub.device_class == 9), 0u);
        EXPECT_TRUE(OfferedDriver() == UsbClassDriver::None);
        EXPECT_EQ(g_bind_arrivals, 0u);
        EXPECT_TRUE(XhciPortDetach(0, kPort));
    }

    // A keyboard with a mouse interface: its light waits for the last interface.
    g_fake_devices.clear();
    g_composite_keyboard = true;
    EXPECT_EQ(EnumerateScripted(false), 0u);
    EXPECT_EQ(g_led_refreshes, 1u);
    g_composite_keyboard = false;
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_EQ(FramesInUse(), base);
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
    TestFirstPollDetachesAlreadyGoneDevice();
    TestNobodySharesADeviceWithEnumeration();
    TestCollectPagesAfterDrainCapturesConcurrentRing();
    TestMultiControllerOverlappingSlotEnumeration();
    TestQuarantinedDeviceReclaimAtShutdownAndNoRaceOnFailedDrain();
    TestBoundedTeardownDrainQuarantines();
    TestBoundedBulkOpDrainQuarantines();
    TestIsochRingPagesFreedOnDetach();
    return duetos_host_test::finish_main("xhci_lifecycle_w3sc2");
}
