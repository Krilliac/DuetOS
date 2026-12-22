// Host test (m-usb-input): keyboards on a model xHCI controller, from the port
// scan to the Caps Lock report.
//
// Real code under test: xhci_enum.cpp (bring-up), xhci_descparse.cpp,
// hid_descriptor.cpp with the usbhid Rust parser, xhci_control.cpp,
// xhci_event.cpp, xhci_xfer.cpp, xhci_ep_recover.cpp, xhci_input.cpp
// (XhciKeyboardsSetLeds, the report decoder) and, verbatim from xhci_ring.cpp,
// the ring producers. RingDoorbell is the model: it executes the TRBs at once,
// answers for the scripted device and posts the events. A STALL leaves
// endpoint 0 Halted until Reset Endpoint, as on hardware.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/keyboard_leds.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_audio_isoch.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_ep_recover.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "time/timekeeper.h"

#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <set>
#include <vector>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using Bytes = std::vector<u8>;

constexpr u32 kPoolFrames = 64;
constexpr duetos::mm::PhysAddr kPoolBase = 0x200000;
alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};

std::vector<duetos::drivers::input::KeyEvent> g_keys;
const duetos::drivers::input::Keymap* g_keymap = &duetos::drivers::input::kKeymapDefault;

// The slot GamepadConnect hands out; kGamepadMaxSlots = the device is no gamepad.
u32 g_pad_slot = duetos::drivers::input::kGamepadMaxSlots;
} // namespace

extern "C" void rust_eh_personality() {}

// ---- what the linked files reach outside themselves ----
namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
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
    g_used.at((frame - kPoolBase) / 0x1000) = false;
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBase || phys >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        return nullptr;
    return g_frames[(phys - kPoolBase) / 0x1000].data() + (phys & 0xFFF);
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
    return static_cast<u64>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
} // namespace duetos::time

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
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::exit(1);
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    Panic(subsystem, message);
}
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

namespace duetos::drivers::input
{
void GamepadDisconnect(u32) {}
u32 GamepadConnect(const HidGamepadLayout*)
{
    return g_pad_slot;
}
bool GamepadBindRumbleSink(u32, GamepadRumbleWriteFn, void*)
{
    return false;
}
bool GamepadExtractLayout(const u8*, u32, HidGamepadLayout*)
{
    return g_pad_slot < kGamepadMaxSlots;
}
void MouseInjectPacket(const MousePacket&) {}
void KeyboardInjectEvent(const KeyEvent& ev)
{
    g_keys.push_back(ev);
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    return *g_keymap;
}
void KeyboardLedsRefresh() {}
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
bool UsbAudioIsochDetachDevice(u64, bool)
{
    return false;
}
void UsbClassBindArrived() {}
bool CdcEcmDetachDevice(u64, bool)
{
    return false;
}
bool RndisDetachDevice(u64, bool)
{
    return false;
}
bool BtusbDetachDevice(u64, bool)
{
    return false;
}
} // namespace duetos::drivers::usb

namespace duetos::drivers::usb::msc
{
bool MscDetachDevice(u64, bool)
{
    return false;
}
} // namespace duetos::drivers::usb::msc

// ---- the model: one controller, one device in slot 1 ----
namespace
{
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;
namespace epr = duetos::drivers::usb::xhci::eprecover;

constexpr u8 kSlot = 1;
constexpr u8 kPort = 1;
constexpr u32 kCcStall = 6;
constexpr u32 kCcStopped = 26;

enum class Answer : u8
{
    Ok,
    Stall,       // refuse the request at its first handshake
    StallStatus, // take the data, then refuse
    Ignore,      // never complete it
    Unplug,      // vanish instead of completing it
};

struct SetReport
{
    u8 iface;
    u8 id;
    Bytes data;
    bool operator==(const SetReport&) const = default;
};

struct Request
{
    u8 type, request;
    u16 value, index, length;
};

struct Device
{
    Bytes config;
    std::map<u8, Bytes> reports; // report descriptor by interface; a missing one is refused
    std::function<Answer(const Request&)> answer;
};

Device g_device;
std::vector<SetReport> g_set_reports; // accepted ones
u32 g_set_report_requests = 0;        // all of them
std::vector<u32> g_commands;          // endpoint commands for DCI 1
u32 g_refuse_command = 0;             // the next one of this type fails

// A HID interrupt endpoint as its doorbell was rung: from then on the poll
// task takes its reports.
struct Primed
{
    bool ready, is_mouse, is_gamepad;
    u32 gamepad_slot;
    bool operator==(const Primed&) const = default;
};
std::vector<Primed> g_primed;

enum class Ep0 : u8
{
    Running,
    Halted,
    Stopped,
};
Ep0 g_ep0 = Ep0::Stopped;
u64 g_ep0_deq = 0;
u32 g_ep0_cycle = 1;
u64 g_ep0_busy = 0; // TRB the ignoring device keeps
u32 g_cmd_idx = 0;
u32 g_cmd_cycle = 1;
u32 g_evt_idx = 0;
u32 g_evt_cycle = 1;

std::array<Trb, 64> g_cmd_ring{};
std::array<Trb, 64> g_evt_ring{};
std::array<u32, 64> g_doorbells{};
std::array<u64, 256> g_dcbaa{};
alignas(64) std::array<u8, 0x600> g_op_regs{};

void Post(u32 type, u64 ptr, u32 code, u32 residual = 0, u8 slot = 0)
{
    Trb& t = g_evt_ring[g_evt_idx];
    t.param_lo = static_cast<u32>(ptr);
    t.param_hi = static_cast<u32>(ptr >> 32);
    t.status = (code << 24) | residual;
    t.control = (type << 10) | (u32(slot) << 24) | g_evt_cycle;
    if (++g_evt_idx == g_evt_ring.size())
    {
        g_evt_idx = 0;
        g_evt_cycle ^= 1;
    }
}

Trb* Ep0Trb()
{
    auto* t = static_cast<Trb*>(duetos::mm::PhysToVirt(g_ep0_deq));
    return t != nullptr && (t->control & 1u) == g_ep0_cycle ? t : nullptr;
}

// Stops at the first TRB the producer has not handed over.
void Ep0Step()
{
    g_ep0_deq += sizeof(Trb);
    auto* t = static_cast<Trb*>(duetos::mm::PhysToVirt(g_ep0_deq));
    if (((t->control >> 10) & 0x3F) == kTrbTypeLink && (t->control & 1u) == g_ep0_cycle)
    {
        g_ep0_deq = (u64(t->param_hi) << 32) | t->param_lo;
        g_ep0_cycle ^= 1;
    }
}

Bytes Descriptor(const Request& r)
{
    const u8 kind = static_cast<u8>(r.value >> 8);
    if (kind == 1)
        return {18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0x78, 0x56, 0, 1, 0, 0, 0, 1};
    if (kind == 2)
        return g_device.config;
    const auto it = g_device.reports.find(static_cast<u8>(r.index));
    return kind == 0x22 && it != g_device.reports.end() ? it->second : Bytes{};
}

void Refuse()
{
    Post(kTrbTypeTransferEvent, g_ep0_deq, kCcStall);
    g_ep0 = Ep0::Halted;
}

void RunEp0()
{
    if (g_ep0 == Ep0::Halted || g_ep0_busy != 0)
        return;
    g_ep0 = Ep0::Running;
    while (const Trb* setup = Ep0Trb())
    {
        const Request r{static_cast<u8>(setup->param_lo), static_cast<u8>(setup->param_lo >> 8),
                        static_cast<u16>(setup->param_lo >> 16), static_cast<u16>(setup->param_hi),
                        static_cast<u16>(setup->param_hi >> 16)};
        Ep0Step();
        Answer answer = g_device.answer ? g_device.answer(r) : Answer::Ok;
        const bool in = (r.type & 0x80) != 0;
        const Bytes reply = in ? Descriptor(r) : Bytes{};
        if (in && reply.empty())
            answer = Answer::Stall;
        if (r.type == 0x21 && r.request == 9)
            ++g_set_report_requests;
        // The handshake that fails is the one of the data stage, if there is one.
        if (answer == Answer::Stall)
            return Refuse();
        if (answer == Answer::Ignore || answer == Answer::Unplug)
        {
            g_ep0_busy = g_ep0_deq;
            if (answer == Answer::Unplug)
                g_devices[0].gone = true;
            return;
        }
        if (r.length != 0)
        {
            const Trb* data = Ep0Trb();
            auto* buf = static_cast<u8*>(duetos::mm::PhysToVirt((u64(data->param_hi) << 32) | data->param_lo));
            if (in)
            {
                const size_t n = reply.size() < r.length ? reply.size() : r.length;
                std::copy_n(reply.begin(), n, buf);
                if (n < r.length)
                    Post(kTrbTypeTransferEvent, g_ep0_deq, kCompletionCodeShortPacket, static_cast<u32>(r.length - n));
            }
            else if (r.type == 0x21 && r.request == 9 && answer == Answer::Ok)
            {
                g_set_reports.push_back(
                    {static_cast<u8>(r.index), static_cast<u8>(r.value), Bytes(buf, buf + r.length)});
            }
            Ep0Step();
        }
        if (answer == Answer::StallStatus)
            return Refuse();
        Post(kTrbTypeTransferEvent, g_ep0_deq, kCompletionCodeSuccess);
        Ep0Step();
    }
}

void RunCommands()
{
    for (;;)
    {
        Trb& t = g_cmd_ring[g_cmd_idx];
        if ((t.control & 1u) != g_cmd_cycle)
            return;
        const u32 type = (t.control >> 10) & 0x3F;
        if (type == kTrbTypeLink)
        {
            g_cmd_idx = 0;
            g_cmd_cycle ^= 1;
            continue;
        }
        u32 code = kCompletionCodeSuccess;
        if (type == kTrbTypeAddressDevice)
        {
            g_ep0 = Ep0::Running;
            g_ep0_deq = g_devices[0].ep0_ring_phys;
            g_ep0_cycle = 1;
            g_ep0_busy = 0;
        }
        if (type >= epr::kTrbTypeResetEndpoint && type <= epr::kTrbTypeSetTrDequeue)
        {
            EXPECT_EQ((t.control >> 16) & 0x1Fu, 1u);
            g_commands.push_back(type);
            const Ep0 want = type == epr::kTrbTypeStopEndpoint    ? Ep0::Running
                             : type == epr::kTrbTypeResetEndpoint ? Ep0::Halted
                                                                  : Ep0::Stopped;
            if (type == g_refuse_command)
            {
                g_refuse_command = 0;
                code = 5; // TRB Error
            }
            else if (g_ep0 != want)
            {
                code = epr::kCcContextStateError;
            }
            else if (type == epr::kTrbTypeSetTrDequeue)
            {
                const u64 deq = (u64(t.param_hi) << 32) | t.param_lo;
                g_ep0_deq = deq & ~0xFull;
                g_ep0_cycle = static_cast<u32>(deq & 1u);
            }
            else
            {
                if (g_ep0_busy != 0)
                    Post(kTrbTypeTransferEvent, g_ep0_busy, kCcStopped);
                g_ep0_busy = 0;
                g_ep0 = Ep0::Stopped;
            }
        }
        Post(kTrbTypeCmdCompletion, g_poll_rt[0].cmd_phys + g_cmd_idx * sizeof(Trb), code, 0, kSlot);
        ++g_cmd_idx;
    }
}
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

void XhciLifeLockAcquire() {}
void XhciLifeLockRelease() {}
const char* CompletionCodeName(u32)
{
    return "stub";
}
void RingDoorbell(Runtime&, u32 db_index, u32 target, u32)
{
    if (db_index == 0)
        RunCommands();
    else if (target == 1)
        RunEp0();
    else
    {
        for (const HidEndpoint& ep : g_devices[0].hid_eps)
        {
            if (ep.ep_xhci_idx == target)
                g_primed.push_back({__atomic_load_n(&ep.ready, __ATOMIC_ACQUIRE), ep.is_mouse, ep.is_gamepad,
                                    ep.gamepad_slot});
        }
    }
}
#include "xke_alloc_ac64.inc"
#include "xke_alloc.inc"
#include "xke_poll_until.inc"
#include "xke_enqueue.inc"
#include "xke_submit.inc"
#include "xke_advance.inc"
} // namespace duetos::drivers::usb::xhci::internal

namespace
{
using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::kHidLedCapsLock;

struct Interface
{
    u8 subclass, protocol;
    u16 max_packet;
    Bytes report; // empty: the device refuses to show it
};

void Append(Bytes& to, const Bytes& from)
{
    to.insert(to.end(), from.begin(), from.end());
}

Bytes WithId(u8 id, const Bytes& items)
{
    Bytes b = id != 0 ? Bytes{0x85, id} : Bytes{};
    Append(b, items);
    return b;
}

// Modifiers, a reserved byte and six keys: the boot layout.
Bytes KeyItems()
{
    return {0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x08,
            0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00,
            0x26, 0xFF, 0x00, 0x05, 0x07, 0x19, 0x00, 0x2A, 0xFF, 0x00, 0x81, 0x00};
}
// `skip` padding bits, five lights, padding to the byte.
Bytes LedItems(u8 skip = 0)
{
    Bytes b;
    if (skip != 0)
        b = {0x75, 0x01, 0x95, skip, 0x91, 0x01};
    Append(b, {0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x75, 0x01, 0x95, 0x05, 0x91, 0x02});
    if (skip < 3)
        Append(b, {0x75, 0x01, 0x95, static_cast<u8>(3 - skip), 0x91, 0x01});
    return b;
}
Bytes Application(u8 page, u8 usage, const Bytes& items)
{
    Bytes b = {0x05, page, 0x09, usage, 0xA1, 0x01};
    Append(b, items);
    b.push_back(0xC0);
    return b;
}
Bytes Keyboard(u8 key_id, bool led, u8 led_id = 0, u8 led_skip = 0)
{
    Bytes items = WithId(key_id, KeyItems());
    if (led)
        Append(items, WithId(led_id, LedItems(led_skip)));
    return Application(1, 6, items);
}
Bytes MediaKeys(u8 id)
{
    return Application(
        0x0C, 1,
        WithId(id, {0x19, 0x00, 0x2A, 0x3C, 0x02, 0x15, 0x00, 0x26, 0x3C, 0x02, 0x75, 0x10, 0x95, 0x04, 0x81, 0x00}));
}
Bytes Mouse()
{
    return Application(1, 2, {0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06});
}

// Plugs the device in through the real port scan.
bool Plug(const std::vector<Interface>& ifaces, std::function<Answer(const Request&)> answer = nullptr)
{
    g_frames = {};
    g_used = {};
    g_cmd_ring = {};
    g_evt_ring = {};
    g_cmd_idx = g_evt_idx = 0;
    g_cmd_cycle = g_evt_cycle = 1;
    g_ep0 = Ep0::Stopped;
    g_ep0_busy = 0;
    g_set_reports.clear();
    g_set_report_requests = 0;
    g_commands.clear();
    g_refuse_command = 0;
    g_keys.clear();
    g_primed.clear();
    g_op_regs.fill(0);
    *reinterpret_cast<u32*>(&g_op_regs[0x400]) = kPortScCcs | kPortScPed | kPortScPp | (3u << 10);

    g_controllers[0] = {};
    g_controllers[0].init_ok = true;
    g_controllers[0].max_slots = 16;
    g_controllers[0].max_ports = 1;
    g_controller_count = 1;
    g_devices[0] = {};
    g_device_count = 0;
    Runtime& rt = g_poll_rt[0];
    rt = {};
    rt.info = &g_controllers[0];
    rt.op = g_op_regs.data();
    rt.dcbaa = g_dcbaa.data();
    rt.db_base = g_doorbells.data();
    rt.ctx_bytes = 32;
    rt.max_slots = 16;
    rt.ac64 = true;
    rt.cmd_ring = g_cmd_ring.data();
    rt.cmd_phys = 0x10000;
    rt.cmd_slots = static_cast<u32>(g_cmd_ring.size());
    rt.cmd_cycle = 1;
    g_cmd_ring.back().control = (kTrbTypeLink << 10) | 2u;
    rt.evt_ring = g_evt_ring.data();
    rt.evt_phys = 0x20000;
    rt.evt_slots = static_cast<u32>(g_evt_ring.size());
    rt.evt_cycle = 1;

    g_device = {};
    g_device.answer = std::move(answer);
    Bytes body;
    for (size_t i = 0; i < ifaces.size(); ++i)
    {
        const Interface& f = ifaces[i];
        const u8 n = static_cast<u8>(i);
        const u8 desc_len = static_cast<u8>(f.report.empty() ? 64 : f.report.size());
        Append(body, {9, 4, n, 0, 1, 3, f.subclass, f.protocol, 0});
        Append(body, {9, 0x21, 0x11, 1, 0, 1, 0x22, desc_len, 0});
        Append(body, {7, 5, static_cast<u8>(0x81 + i), 3, static_cast<u8>(f.max_packet), 0, 1});
        if (!f.report.empty())
            g_device.reports[n] = f.report;
    }
    const u32 total = 9 + static_cast<u32>(body.size());
    g_device.config = {
        9, 2, static_cast<u8>(total), static_cast<u8>(total >> 8), static_cast<u8>(ifaces.size()), 1, 0, 0xA0, 50};
    Append(g_device.config, body);
    return XhciPortReattach(0, kPort);
}

const Interface kBootMouse{1, 2, 8, Mouse()};
const Interface kMedia{0, 0, 16, MediaKeys(1)};
const Interface kBootKeyboard{1, 1, 8, Keyboard(0, true)};

using Reports = std::vector<SetReport>;

void LightsGoToTheKeyboardThatHasThem()
{
    // A gaming mouse: 0 is the mouse, 1 types macros and has no lights.
    EXPECT_TRUE(Plug({kBootMouse, {0, 0, 16, Keyboard(0, false)}}));
    EXPECT_EQ(g_devices[0].hid_ep_count, 2u);
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_EQ(g_set_report_requests, 0u);

    // The same with lights: interface 1, not the mouse.
    EXPECT_TRUE(Plug({kBootMouse, {0, 0, 16, Keyboard(0, true)}}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{1, 0, {0x02}}}));

    // Media keys, a boot keyboard and an n-key keyboard with report IDs.
    EXPECT_TRUE(Plug({kMedia, kBootKeyboard, {0, 0, 32, Keyboard(1, true, 1)}}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{1, 0, {0x02}}, {2, 1, {1, 0x02}}}));
    g_set_reports.clear();
    EXPECT_TRUE(XhciKeyboardsSetLeds(0));
    EXPECT_TRUE((g_set_reports == Reports{{1, 0, {0x00}}, {2, 1, {1, 0x00}}}));
}

void LightsHaveTheirOwnReportAndBit()
{
    // Keys in report 1, the lights in report 4 behind three spare bits.
    EXPECT_TRUE(Plug({{0, 0, 16, Keyboard(1, true, 4, 3)}}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{0, 4, {4, 0x10}}}));

    // A boot-class keyboard that stays in report protocol uses its IDs too.
    EXPECT_TRUE(Plug({{1, 1, 32, Keyboard(2, true, 2)}}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{0, 2, {2, 0x02}}}));

    // In boot protocol the light byte has no ID, whatever the descriptor says.
    EXPECT_TRUE(Plug({{1, 1, 8, Keyboard(2, true, 2)}}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{0, 0, {0x02}}}));
}

// Nothing changed: nothing is sent. The repeat rate goes the same way as the
// lights and must not make traffic of its own.
void LightsAreSentOnceEach()
{
    EXPECT_TRUE(Plug({kBootKeyboard}));
    EXPECT_TRUE(XhciKeyboardsSetLeds(0));
    EXPECT_EQ(g_set_report_requests, 0u); // off is the state after power-on
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_EQ(g_set_report_requests, 1u);
}

// One interface, keys in report 1 and media keys in report 2.
void OnlyTheKeyReportTypes()
{
    Bytes both = Keyboard(1, false);
    Append(both, MediaKeys(2));
    EXPECT_TRUE(Plug({{0, 0, 16, both}}));
    HidEndpoint& ep = g_devices[0].hid_eps[0];
    const u8 media[9] = {2, 0xE9, 0, 0x04, 0, 0, 0, 0, 0};
    HidKeyboardReportInject(ep, media, sizeof(media));
    EXPECT_TRUE(g_keys.empty());
    const u8 key[9] = {1, 0, 0, 0x04, 0, 0, 0, 0, 0};
    HidKeyboardReportInject(ep, key, sizeof(key));
    EXPECT_EQ(g_keys.size(), size_t(1));
    EXPECT_TRUE(!g_keys.empty() && g_keys[0].code == u16('a'));

    // Two reports with keys (six-key and n-key): both type.
    both = Keyboard(1, false);
    Append(both, Keyboard(3, false));
    EXPECT_TRUE(Plug({{0, 0, 16, both}}));
    const u8 other[9] = {3, 0, 0, 0x05, 0, 0, 0, 0, 0};
    HidKeyboardReportInject(g_devices[0].hid_eps[0], key, sizeof(key));
    HidKeyboardReportInject(g_devices[0].hid_eps[0], other, sizeof(other));
    EXPECT_EQ(g_keys.size(), size_t(3)); // a down, a up, b down
}

bool IsSetReport(const Request& r)
{
    return r.type == 0x21 && r.request == 9;
}

using Commands = std::vector<u32>;
const Commands kAfterStall = {epr::kTrbTypeStopEndpoint, epr::kTrbTypeResetEndpoint, epr::kTrbTypeSetTrDequeue};
const Commands kAfterTimeout = {epr::kTrbTypeStopEndpoint, epr::kTrbTypeSetTrDequeue};

// Interface 1 refuses its light. The keyboard on interface 0 must keep
// working, and nobody asks interface 1 again.
void ARefusedLightCostsOnlyItself(Answer refusal)
{
    EXPECT_TRUE(Plug({kBootKeyboard, {0, 0, 16, Keyboard(0, true)}},
                     [refusal](const Request& r) { return IsSetReport(r) && r.index == 1 ? refusal : Answer::Ok; }));
    g_commands.clear();
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock)); // refused, but nothing to retry
    EXPECT_TRUE(g_commands == kAfterStall);
    EXPECT_EQ(g_set_report_requests, 2u);
    EXPECT_TRUE(XhciKeyboardsSetLeds(0));
    EXPECT_EQ(g_set_report_requests, 3u);
    EXPECT_TRUE((g_set_reports == Reports{{0, 0, {0x02}}, {0, 0, {0x00}}}));
}

// SET_IDLE, SET_PROTOCOL and the report descriptor are often refused during
// bring-up. The control endpoint still works after each.
void RefusalsDuringBringUp()
{
    EXPECT_TRUE(Plug({{1, 1, 8, {}}, {1, 1, 8, {}}},
                     [](const Request& r) { return r.type == 0x21 && r.request != 9 ? Answer::Stall : Answer::Ok; }));
    EXPECT_EQ(g_devices[0].hid_ep_count, 2u);
    EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
    EXPECT_TRUE((g_set_reports == Reports{{0, 0, {0x02}}, {1, 0, {0x02}}}));
}

u64 g_timeout_ns = 0;

u64 TimedLights(bool want_ok)
{
    const u64 start = duetos::time::MonotonicNs();
    EXPECT_EQ(XhciKeyboardsSetLeds(kHidLedCapsLock), want_ok);
    return duetos::time::MonotonicNs() - start;
}

// A request that never completes is worth another try, and that one works,
// also when the first recovery failed half-way.
void ATimeoutIsRecovered()
{
    for (const u32 refuse : {0u, epr::kTrbTypeSetTrDequeue})
    {
        EXPECT_TRUE(Plug({kBootKeyboard}, [](const Request& r)
                         { return IsSetReport(r) && g_set_report_requests == 0 ? Answer::Ignore : Answer::Ok; }));
        g_commands.clear();
        g_refuse_command = refuse;
        g_timeout_ns = TimedLights(false);
        EXPECT_TRUE(g_commands == kAfterTimeout);
        EXPECT_TRUE(XhciKeyboardsSetLeds(kHidLedCapsLock));
        EXPECT_TRUE((g_set_reports == Reports{{0, 0, {0x02}}}));
    }
}

// Teardown waits 500 ms for users of the device; a wait that outlives it
// costs a controller restart.
void AnUnpluggedDeviceEndsTheWait()
{
    EXPECT_TRUE(Plug({kBootKeyboard}, [](const Request& r) { return IsSetReport(r) ? Answer::Unplug : Answer::Ok; }));
    g_commands.clear();
    EXPECT_TRUE(TimedLights(false) < g_timeout_ns / 10);
    EXPECT_TRUE(g_commands.empty());
}

// One report of a keyboard with one key: 8 bytes, or a bitmap.
void Report(bool bitmap, u8 modifiers, u8 usage)
{
    u8 r[16] = {modifiers};
    if (!bitmap)
        r[2] = usage;
    else if (usage != 0)
        r[1 + usage / 8] = static_cast<u8>(1u << (usage % 8));
    HidKeyboardReportInject(g_devices[0].hid_eps[0], r, bitmap ? 16 : 8);
}

// Shift or AltGr changes between a key's press and its release: the release
// still names what the press sent.
void AReleaseNamesThePressedCode()
{
    using duetos::drivers::input::KeyboardLayout;
    using duetos::drivers::input::KeymapForLayout;
    constexpr u8 kQ = 0x14, kW = 0x1A, k2 = 0x1F, kShift = 0x02, kAltGr = 0x40;
    struct Case
    {
        KeyboardLayout layout;
        u8 key, before, after;
        u16 code;
    };
    for (const bool bitmap : {false, true})
    {
        EXPECT_TRUE(Plug({bitmap ? Interface{0, 0, 32, Keyboard(0, false)} : kBootKeyboard}));
        for (const Case& c :
             {Case{KeyboardLayout::DE, kQ, kAltGr, 0, '@'}, Case{KeyboardLayout::DE, kW, 0, kAltGr, 'w'},
              Case{KeyboardLayout::US, k2, kShift, 0, '@'}, Case{KeyboardLayout::US, k2, 0, kShift, '2'}})
        {
            g_keymap = KeymapForLayout(c.layout);
            g_keys.clear();
            Report(bitmap, c.before, c.key);
            Report(bitmap, c.after, c.key);
            Report(bitmap, c.after, 0);
            Report(bitmap, 0, 0);
            std::multiset<u16> down;
            u32 presses = 0;
            for (const KeyEvent& ev : g_keys)
            {
                if (ev.code == 0)
                    continue;
                EXPECT_EQ(ev.code, c.code);
                presses += ev.is_release ? 0 : 1;
                if (ev.is_release)
                    down.erase(ev.code);
                else
                    down.insert(ev.code);
            }
            EXPECT_EQ(presses, 1u);
            EXPECT_TRUE(down.empty());
        }
    }
    g_keymap = KeymapForLayout(KeyboardLayout::US);
}

// Shift and Q are down when the keyboard goes away: nobody reports their
// release any more. `stuck` pins the device, so that its teardown gives up.
void AnUnpluggedKeyboardLetsGoOfItsKeysOnce(bool bitmap, bool stuck)
{
    constexpr u8 kQ = 0x14, kShift = 0x02;
    EXPECT_TRUE(Plug({bitmap ? Interface{0, 0, 32, Keyboard(0, false)} : kBootKeyboard}));
    Report(bitmap, kShift, kQ);
    const u32 gen = g_devices[0].device_gen;
    g_keys.clear();
    if (stuck)
        g_devices[0].op_inflight = 1;
    (void)XhciPortDetach(0, kPort);
    (void)XhciPortDetach(0, kPort);
    u32 releases = 0;
    for (const KeyEvent& ev : g_keys)
    {
        EXPECT_TRUE(ev.code == 0 || (ev.code == u16('Q') && ev.is_release));
        releases += ev.code == u16('Q') ? 1 : 0;
    }
    EXPECT_EQ(releases, 1u);
    EXPECT_TRUE(!g_keys.empty() && g_keys.back().modifiers == 0);
    EXPECT_FALSE(HidConsumerClaim(g_devices[0], gen)); // a late report is not taken
}

// A report that completes right at the doorbell is routed by the kind of the
// endpoint: with neither flag set it is typed as boot keyboard input.
void TheKindIsSetWhenTheEndpointGoesLive()
{
    using Seen = std::vector<Primed>;
    EXPECT_TRUE(Plug({kBootKeyboard}));
    EXPECT_TRUE((g_primed == Seen{{true, false, false, 0}}));
    EXPECT_TRUE(Plug({kBootMouse}));
    EXPECT_TRUE((g_primed == Seen{{true, true, false, 0}}));
    EXPECT_TRUE(Plug({{0, 0, 8, Mouse()}})); // a mouse without the boot protocol
    EXPECT_TRUE((g_primed == Seen{{true, true, false, 0}}));
    EXPECT_TRUE(Plug({{0, 0, 8, Keyboard(0, false)}})); // NKRO
    EXPECT_TRUE((g_primed == Seen{{true, false, false, 0}}));

    g_pad_slot = 2;
    EXPECT_TRUE(Plug({{0, 0, 8, Application(1, 5, {0x09, 0x30, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02})}}));
    EXPECT_TRUE((g_primed == Seen{{true, false, true, 2}}));
    EXPECT_TRUE(g_devices[0].hid_eps[0].is_gamepad);
    g_pad_slot = duetos::drivers::input::kGamepadMaxSlots;
}
} // namespace

int main()
{
    TheKindIsSetWhenTheEndpointGoesLive();
    LightsGoToTheKeyboardThatHasThem();
    LightsHaveTheirOwnReportAndBit();
    LightsAreSentOnceEach();
    OnlyTheKeyReportTypes();
    ARefusedLightCostsOnlyItself(Answer::Stall);
    ARefusedLightCostsOnlyItself(Answer::StallStatus);
    RefusalsDuringBringUp();
    ATimeoutIsRecovered();
    AnUnpluggedDeviceEndsTheWait();
    AReleaseNamesThePressedCode();
    AnUnpluggedKeyboardLetsGoOfItsKeysOnce(/*bitmap=*/false, /*stuck=*/false);
    AnUnpluggedKeyboardLetsGoOfItsKeysOnce(/*bitmap=*/true, /*stuck=*/false);
    AnUnpluggedKeyboardLetsGoOfItsKeysOnce(/*bitmap=*/false, /*stuck=*/true); // last: the record stays quarantined
    return duetos_host_test::finish_main("xhci_keyboard_ep0");
}
