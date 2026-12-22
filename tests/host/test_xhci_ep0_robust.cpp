// Hosted test for control transfers to a device that refuses, stays silent or
// goes away:
//   - a refused transfer (STALL) and an unanswered one leave endpoint 0 usable,
//     so the next transfer on the device succeeds;
//   - the driver stops asking a silent hub, and a silent device that is still
//     being enumerated, after a few unanswered transfers, while a hub that only
//     refuses is walked to the end;
//   - a wait ends when the device is gone, so a detach is not held up.
// Real code: xhci_{enum,control,event,ring,xfer,ep_recover,context,descparse,
// speed,complete}.cpp. A thread plays the controller: it consumes the command
// ring and the EP0 ring and keeps the EP0 state (xHCI 1.2 4.8.3).

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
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
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace
{
constexpr duetos::u32 kPoolFrames = 32;
alignas(4096) std::array<std::array<duetos::u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};
std::mutex g_life_lock;
} // namespace

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (!g_used[i])
        {
            g_used[i] = true;
            return reinterpret_cast<PhysAddr>(g_frames[i].data());
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (reinterpret_cast<PhysAddr>(g_frames[i].data()) == frame)
            g_used[i] = false;
    }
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

namespace duetos::time
{
u64 MonotonicNs()
{
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}
} // namespace duetos::time

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
}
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
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    std::printf("FAIL: kernel panic from %s: %s\n", subsystem, message);
    std::exit(1);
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
void KeyboardLedsRefresh() {}
} // namespace duetos::drivers::input

namespace duetos::drivers::usb::hid
{
bool HidParseDescriptor(const u8*, u32, HidReportSummary*)
{
    return false;
}
bool HidExtractKeyboardLayout(const u8*, u32, HidKeyboardLayout*)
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
void UsbAudioIsochStartDrainTask() {}
void UsbClassBindArrived() {}
bool UsbAudioIsochDetachDevice(u64, bool)
{
    return false;
}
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
    g_life_lock.lock();
}
void XhciLifeLockRelease()
{
    g_life_lock.unlock();
}
bool HidGamepadRumbleSink(void*, const u8*, u32)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci::internal

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;
namespace epr = duetos::drivers::usb::xhci::eprecover;

constexpr u8 kSlot = 1;
constexpr u8 kPort = 1;
constexpr u8 kHubPorts = 4;
constexpr u32 kCodeStall = 6;

struct Setup
{
    u8 type;
    u8 request;
    u16 value;
    u16 index;
    u16 length;
};

struct Answer
{
    enum class Kind : u8
    {
        Ok,
        Stall,
        Silent,
    } kind = Kind::Ok;
    std::vector<u8> data{};
};

using DeviceModel = std::function<Answer(const Setup&)>;

struct Command
{
    u32 type;
    u32 endpoint;
};

std::array<Trb, 64> g_evt{};
std::array<Trb, 128> g_cmd{};
std::array<Trb, 32> g_ep0{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
alignas(64) std::array<u8, 4096> g_scratch{};
alignas(64) std::array<u8, 4096> g_input_ctx{};

u64 PhysOf(const void* p)
{
    return reinterpret_cast<u64>(p);
}

u32 LoadControl(Trb& t)
{
    return std::atomic_ref<u32>(t.control).load(std::memory_order_acquire);
}

// One controller with one addressed device on slot kSlot.
class FakeController
{
  public:
    explicit FakeController(DeviceModel model) : m_model(std::move(model))
    {
        m_thread = std::thread([this] { Run(); });
    }
    ~FakeController()
    {
        m_stop.store(true);
        m_thread.join();
    }
    FakeController(const FakeController&) = delete;
    FakeController& operator=(const FakeController&) = delete;

    std::vector<Setup> Setups()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_setups;
    }
    bool SawCommand(u32 type, u32 endpoint)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const Command& c : m_commands)
        {
            if (c.type == type && c.endpoint == endpoint)
                return true;
        }
        return false;
    }

  private:
    enum class Ep0State : u8
    {
        Running,
        Halted,
        Stopped,
    };

    void Run()
    {
        while (!m_stop.load())
        {
            bool worked = StepCommand();
            // One doorbell, one TD: the driver has one transfer at a time on EP0
            // and rings after its last TRB. Looking at the ring without a
            // doorbell could find a SETUP whose other stages are not there yet.
            if (std::atomic_ref<u32>(g_db[kSlot]).exchange(0u) == 1u && m_ep0 != Ep0State::Halted)
            {
                m_ep0 = Ep0State::Running;
                worked = true;
                if (!m_unanswered)
                    StepControl();
            }
            if (!worked)
                std::this_thread::yield();
        }
    }

    bool StepCommand()
    {
        if (m_cmd_idx == g_cmd.size() - 1u)
        {
            m_cmd_idx = 0;
            m_cmd_cycle ^= 1u;
        }
        Trb& t = g_cmd[m_cmd_idx];
        const u32 control = LoadControl(t);
        if ((control & 1u) != m_cmd_cycle)
            return false;
        ++m_cmd_idx;
        const u32 type = (control >> 10) & 0x3Fu;
        const u32 endpoint = (control >> 16) & 0x1Fu;
        u32 code = kCompletionCodeSuccess;
        if (endpoint == 1u && type == epr::kTrbTypeStopEndpoint)
        {
            if (m_ep0 == Ep0State::Running)
                m_ep0 = Ep0State::Stopped;
            else
                code = epr::kCcContextStateError;
        }
        else if (endpoint == 1u && type == epr::kTrbTypeResetEndpoint)
        {
            if (m_ep0 == Ep0State::Halted)
                m_ep0 = Ep0State::Stopped;
            else
                code = epr::kCcContextStateError;
        }
        else if (endpoint == 1u && type == epr::kTrbTypeSetTrDequeue)
        {
            if (m_ep0 == Ep0State::Stopped)
            {
                const u64 dequeue = (static_cast<u64>(t.param_hi) << 32) | t.param_lo;
                m_ep0_idx = static_cast<u32>(((dequeue & ~0xFull) - PhysOf(g_ep0.data())) / sizeof(Trb));
                m_ep0_cycle = static_cast<u32>(dequeue & 1u);
                m_unanswered = false;
            }
            else
            {
                code = epr::kCcContextStateError;
            }
        }
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_commands.push_back(Command{type, endpoint});
        }
        PostEvent(kTrbTypeCmdCompletion, PhysOf(&t), code << 24);
        return true;
    }

    // Takes one whole control TD off the ring.
    void StepControl()
    {
        Trb setup_trb{};
        if (!NextControlTrb(&setup_trb, nullptr))
            return;
        Setup s{};
        s.type = static_cast<u8>(setup_trb.param_lo);
        s.request = static_cast<u8>(setup_trb.param_lo >> 8);
        s.value = static_cast<u16>(setup_trb.param_lo >> 16);
        s.index = static_cast<u16>(setup_trb.param_hi);
        s.length = static_cast<u16>(setup_trb.param_hi >> 16);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_setups.push_back(s);
        }
        const Answer answer = m_model(s);
        if (answer.kind == Answer::Kind::Silent)
        {
            m_unanswered = true;
            return;
        }
        Trb stage{};
        u64 stage_phys = 0;
        if (!NextControlTrb(&stage, &stage_phys))
            return;
        // The first stage after SETUP carries the STALL.
        if (answer.kind == Answer::Kind::Stall)
        {
            m_ep0 = Ep0State::Halted;
            PostEvent(kTrbTypeTransferEvent, stage_phys, kCodeStall << 24);
            return;
        }
        if (((stage.control >> 10) & 0x3Fu) == kTrbTypeDataStage)
        {
            if ((s.type & 0x80u) != 0u)
            {
                const u64 buf = (static_cast<u64>(stage.param_hi) << 32) | stage.param_lo;
                const u32 n = std::min<u32>(s.length, static_cast<u32>(answer.data.size()));
                if (n != 0u)
                    std::memcpy(reinterpret_cast<void*>(buf), answer.data.data(), n);
                if (n < s.length)
                    PostEvent(kTrbTypeTransferEvent, stage_phys, (kCompletionCodeShortPacket << 24) | (s.length - n));
            }
            if (!NextControlTrb(&stage, &stage_phys))
                return;
        }
        PostEvent(kTrbTypeTransferEvent, stage_phys, kCompletionCodeSuccess << 24);
    }

    bool NextControlTrb(Trb* out, u64* out_phys)
    {
        Trb* t = &g_ep0[m_ep0_idx];
        u32 control = LoadControl(*t);
        if ((control & 1u) != m_ep0_cycle)
            return false;
        if (((control >> 10) & 0x3Fu) == kTrbTypeLink)
        {
            m_ep0_idx = 0;
            m_ep0_cycle ^= 1u;
            t = &g_ep0[0];
            control = LoadControl(*t);
            if ((control & 1u) != m_ep0_cycle)
                return false;
        }
        *out = *t;
        if (out_phys != nullptr)
            *out_phys = PhysOf(t);
        ++m_ep0_idx;
        return true;
    }

    void PostEvent(u32 type, u64 ptr, u32 status)
    {
        Trb& t = g_evt[m_evt_idx];
        t.param_lo = static_cast<u32>(ptr);
        t.param_hi = static_cast<u32>(ptr >> 32);
        t.status = status;
        std::atomic_ref<u32>(t.control).store((type << 10) | (u32(kSlot) << 24) | (1u << 16) | m_evt_cycle,
                                              std::memory_order_release);
        if (++m_evt_idx == g_evt.size())
        {
            m_evt_idx = 0;
            m_evt_cycle ^= 1u;
        }
    }

    DeviceModel m_model;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::mutex m_mutex;
    std::vector<Setup> m_setups;
    std::vector<Command> m_commands;
    Ep0State m_ep0 = Ep0State::Running;
    bool m_unanswered = false;
    u32 m_ep0_idx = 0;
    u32 m_ep0_cycle = 1;
    u32 m_cmd_idx = 0;
    u32 m_cmd_cycle = 1;
    u32 m_evt_idx = 0;
    u32 m_evt_cycle = 1;
};

void MakeRing(Trb* ring, u32 slots)
{
    Trb& link = ring[slots - 1u];
    link.param_lo = static_cast<u32>(PhysOf(ring));
    link.param_hi = static_cast<u32>(PhysOf(ring) >> 32);
    link.control = (kTrbTypeLink << 10) | (1u << 1);
}

Runtime& ResetWorld(bool enumerated)
{
    g_evt = {};
    g_cmd = {};
    g_ep0 = {};
    g_db = {};
    g_dcbaa = {};
    g_scratch = {};
    g_used = {};
    MakeRing(g_cmd.data(), static_cast<u32>(g_cmd.size()));
    MakeRing(g_ep0.data(), static_cast<u32>(g_ep0.size()));
    (void)XhciTakeControllerResetRequest(nullptr);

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
    rt.ctx_bytes = 32;
    rt.ac64 = true;
    rt.info = &g_controllers[0];

    DeviceState& dev = g_devices[0];
    dev = {};
    dev.slot_id = kSlot;
    dev.port_num = kPort;
    dev.speed = 3; // high speed
    dev.device_gen = 1;
    dev.ep0_ring = g_ep0.data();
    dev.ep0_ring_phys = PhysOf(g_ep0.data());
    dev.ep0_slots = static_cast<u32>(g_ep0.size());
    dev.ep0_cycle = 1;
    dev.scratch_virt = g_scratch.data();
    dev.scratch_phys = PhysOf(g_scratch.data());
    dev.input_ctx_virt = g_input_ctx.data();
    dev.input_ctx_phys = PhysOf(g_input_ctx.data());
    dev.enumerated = enumerated;
    dev.in_use = true;
    g_device_count = 1;
    return rt;
}

// Requests the driver queued since ResetWorld, answered or not (valid while the
// EP0 ring has not wrapped).
u32 QueuedRequests()
{
    u32 n = 0;
    for (const Trb& t : g_ep0)
        n += ((t.control >> 10) & 0x3Fu) == kTrbTypeSetupStage ? 1u : 0u;
    return n;
}

Answer Refuse()
{
    return Answer{Answer::Kind::Stall, {}};
}
Answer StaySilent()
{
    return Answer{Answer::Kind::Silent, {}};
}

constexpr u8 kReqGood = 0x06;
constexpr u8 kReqBad = 0x0A;

bool GoodRead(Runtime& rt, DeviceState& dev)
{
    g_scratch = {};
    u16 actual = 0;
    return DoControlInActual(rt, &dev, 0x80, kReqGood, 0x0100, 0, 8, "good", &actual) && actual == 4u &&
           g_scratch[0] == 0xA1u && g_scratch[3] == 0xA4u;
}

Answer GoodAnswer()
{
    return Answer{Answer::Kind::Ok, {0xA1, 0xA2, 0xA3, 0xA4}};
}

// ---- a refused or unanswered transfer leaves endpoint 0 usable ----

void TestRefusedTransfersLeaveEp0Usable()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    DeviceState& dev = g_devices[0];
    FakeController ctrl([](const Setup& s) { return s.request == kReqBad ? Refuse() : GoodAnswer(); });

    EXPECT_FALSE(DoControlIn(rt, &dev, 0x81, kReqBad, 0, 0, 64, "refused-in"));
    EXPECT_TRUE(ctrl.SawCommand(epr::kTrbTypeResetEndpoint, 1u));
    EXPECT_TRUE(ctrl.SawCommand(epr::kTrbTypeSetTrDequeue, 1u));
    EXPECT_TRUE(GoodRead(rt, dev));

    EXPECT_FALSE(DoControlNoData(rt, &dev, 0x21, kReqBad, 0, 0, "refused-nodata"));
    EXPECT_TRUE(GoodRead(rt, dev));

    const u8 payload[4] = {1, 2, 3, 4};
    EXPECT_FALSE(ControlOutWithData(rt, &dev, 0x21, kReqBad, 0, 0, payload, sizeof(payload), "refused-out"));
    EXPECT_TRUE(GoodRead(rt, dev));
}

// Often enough to take the ring across its Link TRB several times.
void TestManyRefusalsAcrossTheRingWrap()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    DeviceState& dev = g_devices[0];
    dev.enumerated = true; // no enumeration limit in the way
    FakeController ctrl([](const Setup& s) { return s.request == kReqBad ? Refuse() : GoodAnswer(); });
    u32 good = 0;
    for (u32 i = 0; i < 24u; ++i)
    {
        EXPECT_FALSE(DoControlNoData(rt, &dev, 0x21, kReqBad, 0, 0, "refused"));
        const bool ok = GoodRead(rt, dev);
        good += ok ? 1u : 0u;
        if (!ok)
            break;
    }
    EXPECT_EQ(good, 24u);
}

void TestUnansweredTransferLeavesEp0Usable()
{
    Runtime& rt = ResetWorld(/*enumerated=*/true);
    DeviceState& dev = g_devices[0];
    FakeController ctrl([](const Setup& s) { return s.request == kReqBad ? StaySilent() : GoodAnswer(); });

    EXPECT_FALSE(DoControlNoData(rt, &dev, 0x21, kReqBad, 0, 0, "unanswered"));
    EXPECT_TRUE(ctrl.SawCommand(epr::kTrbTypeStopEndpoint, 1u));
    EXPECT_TRUE(ctrl.SawCommand(epr::kTrbTypeSetTrDequeue, 1u));
    EXPECT_TRUE(GoodRead(rt, dev));
}

// ---- a silent device does not hold up enumeration ----

void TestSilentDeviceIsGivenUp()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    DeviceState& dev = g_devices[0];
    FakeController ctrl([](const Setup&) { return StaySilent(); });
    for (u32 i = 0; i < 6u; ++i)
        EXPECT_FALSE(DoControlNoData(rt, &dev, 0x21, kReqBad, 0, 0, "unanswered"));
    EXPECT_EQ(QueuedRequests(), 3u);
}

// ---- hubs ----

constexpr u8 kReqGetStatus = 0x00;
constexpr u8 kReqSetFeature = 0x03;
constexpr u8 kReqGetDescriptor = 0x06;

// The hub answers up to and including its hub descriptor.
Answer HubDescriptors(const Setup& s, bool* past_descriptor)
{
    if (s.request == kReqGetDescriptor && (s.value >> 8) == 0x02u)
    {
        return Answer{Answer::Kind::Ok, {9, 2, 25,   0, 1, 1, 0, 0xE0, 0, // configuration
                                         9, 4, 0,    0, 1, 9, 0, 0,    0, // hub interface
                                         7, 5, 0x81, 3, 1, 0, 12}};       // status-change endpoint
    }
    if (s.request == kReqGetDescriptor && (s.value >> 8) == 0x29u)
    {
        *past_descriptor = true;
        return Answer{Answer::Kind::Ok, {9, 0x29, kHubPorts, 0, 0, 0, 0, 0, 0xFF}};
    }
    return Answer{};
}

u32 CountRequests(FakeController& ctrl, u8 type, u8 request)
{
    u32 n = 0;
    for (const Setup& s : ctrl.Setups())
        n += (s.type == type && s.request == request) ? 1u : 0u;
    return n;
}

void TestSilentHubStopsTheWalk()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    std::atomic<u32> answered{0};
    bool past = false;
    FakeController ctrl(
        [&](const Setup& s)
        {
            if (past)
                return StaySilent();
            ++answered;
            return HubDescriptors(s, &past);
        });
    PortRecord hub_port{};
    EnumerateHubDownstream(rt, g_controllers[0], hub_port, &g_devices[0], /*depth=*/0);
    EXPECT_TRUE(hub_port.is_hub);
    EXPECT_EQ(QueuedRequests(), answered.load() + 1u);
}

void TestRefusingHubIsWalkedToTheEnd()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    bool past = false;
    FakeController ctrl(
        [&](const Setup& s)
        {
            if (!past)
                return HubDescriptors(s, &past);
            if (s.request == kReqSetFeature)
                return Refuse();
            return Answer{Answer::Kind::Ok, {0, 0, 0, 0}}; // nothing connected
        });
    PortRecord hub_port{};
    EnumerateHubDownstream(rt, g_controllers[0], hub_port, &g_devices[0], /*depth=*/0);
    EXPECT_EQ(CountRequests(ctrl, 0x23, kReqSetFeature), u32(kHubPorts));
    EXPECT_EQ(CountRequests(ctrl, 0xA3, kReqGetStatus), u32(kHubPorts));
}

// An optional request it left unanswered before its descriptor costs a hub nothing.
void TestHubThatAnswersAgainIsWalked()
{
    Runtime& rt = ResetWorld(/*enumerated=*/false);
    g_devices[0].ep0_timeouts = 1;
    bool past = false;
    FakeController ctrl([&](const Setup& s)
                        { return past ? Answer{Answer::Kind::Ok, {0, 0, 0, 0}} : HubDescriptors(s, &past); });
    PortRecord hub_port{};
    EnumerateHubDownstream(rt, g_controllers[0], hub_port, &g_devices[0], /*depth=*/0);
    EXPECT_EQ(CountRequests(ctrl, 0xA3, kReqGetStatus), u32(kHubPorts));
}

// ---- a wait ends with the device ----

// Slows every look at the event ring down, so that a wait which runs to its
// iteration limit lasts far longer than the 500 ms detach drain. Released after
// the verdict, or a waiter that ignores the detach would outlive the test.
class SlowEventRing
{
  public:
    explicit SlowEventRing(Runtime& rt)
        : m_thread(
              [this, &rt]
              {
                  while (!m_stop.load())
                  {
                      {
                          XhciSpinLockGuard guard(rt.evt_lock);
                          std::this_thread::sleep_for(std::chrono::microseconds(50));
                      }
                      std::this_thread::sleep_for(std::chrono::microseconds(1));
                  }
              })
    {
    }
    ~SlowEventRing() { Release(); }
    void Release()
    {
        m_stop.store(true);
        if (m_thread.joinable())
            m_thread.join();
    }
    SlowEventRing(const SlowEventRing&) = delete;
    SlowEventRing& operator=(const SlowEventRing&) = delete;

  private:
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
};

void WaitUntil(const std::function<bool()>& done, u32 ms)
{
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (!done() && std::chrono::steady_clock::now() < end)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

void TestDetachIsNotHeldUpByAWait()
{
    Runtime& rt = ResetWorld(/*enumerated=*/true);
    DeviceState& dev = g_devices[0];
    FakeController ctrl([](const Setup&) { return StaySilent(); });
    SlowEventRing slow(rt);
    const u64 token = XhciMakeDeviceToken(0, dev.device_gen);
    std::atomic<bool> returned{false};
    std::atomic<bool> result{true};
    std::thread worker(
        [&]
        {
            u8 buf[8] = {};
            result.store(XhciControlInByToken(token, 0x80, kReqGood, 0x0100, 0, buf, sizeof(buf)));
            returned.store(true);
        });
    WaitUntil([&] { return !ctrl.Setups().empty(); }, 5000u);
    EXPECT_EQ(ctrl.Setups().size(), std::size_t{1});
    EXPECT_FALSE(returned.load());

    // Not our pages: a detach that completes would hand them to FreeFrame.
    EXPECT_TRUE(XhciPortDetach(0, kPort));
    EXPECT_FALSE(IsDeviceDrainQuarantined(dev));
    EXPECT_FALSE(XhciTakeControllerResetRequest(nullptr));
    WaitUntil([&] { return returned.load(); }, 200u);
    EXPECT_TRUE(returned.load());
    EXPECT_EQ(dev.op_inflight & ~kDeviceOpClosing, 0u);
    slow.Release();
    worker.join();
    EXPECT_FALSE(result.load());
}

} // namespace

int main()
{
    TestRefusedTransfersLeaveEp0Usable();
    TestManyRefusalsAcrossTheRingWrap();
    TestUnansweredTransferLeavesEp0Usable();
    TestSilentDeviceIsGivenUp();
    TestSilentHubStopsTheWalk();
    TestRefusingHubIsWalkedToTheEnd();
    TestHubThatAnswersAgainIsWalked();
    TestDetachIsNotHeldUpByAWait(); // last: a failed drain quarantines the record for good
    return duetos_host_test::finish_main("xhci_ep0_robust");
}
