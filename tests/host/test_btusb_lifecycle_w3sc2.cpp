// Hosted regression test for the btusb binding lifecycle (deep-pass wave 3
// security lane w3s-c2, S11). Real code under test:
//   kernel/drivers/usb/btusb.cpp, built WITHOUT DUETOS_HOST_TEST so the live
//   driver (BringUp, probe, ACL TX, detach, RetireBinding) is compiled in,
//   and kernel/drivers/usb/usb_class_gate.h.
//
//   S11  btusb binds to the xHCI device token it brought up: once the slot
//        names another device incarnation, ACL TX fails closed without a
//        bulk submit
//   S11  BtusbDetachDevice for that exact token takes the adapter offline,
//        unhooks the HID ACL sink, unregisters the diag adapter and frees its
//        three DMA buffers (or quarantines them when the controller kept the
//        slot); a detach for another token changes nothing
//   S11  an adapter whose token changes during bring-up is not bound and its
//        buffers go straight back
//   S11  a TX worker stuck inside the gate past the drain bound leaves the
//        buffers quarantined and no probe rebinds until it has left
//   B30-class  a timed-out ACL bulk-OUT keeps the TX buffer: later packets
//        are refused without a submit until the TRB is reaped, and
//        BtusbSendAcl reports its own transfer's result
//
// Every surface btusb.cpp reaches outside itself (xHCI, frame allocator,
// scheduler, Bluetooth host stack, diag, firmware loader) is a recording
// fake below. The pump tasks are never started (SchedCreate is a fake), so
// only the TX / probe / detach paths run.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/xhci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "sched/sched.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- frame allocator: a counting pool ----
constexpr u32 kPoolFrames = 32;
constexpr duetos::mm::PhysAddr kPoolBase = 0x300000;
alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};
u32 g_bad_frees = 0;

u32 FramesInUse()
{
    u32 n = 0;
    for (bool u : g_used)
        n += u ? 1u : 0u;
    return n;
}

// ---- fake xHCI device ----
constexpr u8 kSlot = 2;
std::atomic<u64> g_token{duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 1)};
std::atomic<u64> g_slot_lookup_override{0}; // non-zero simulates another controller owning the same global slot_id
u32 g_token_calls = 0;
u32 g_token_flip_on_call = 0; // 1-based XhciDeviceToken call that returns a new token; 0 = never
u64 g_next_trb = 0x9000;
std::vector<u64> g_submits;
std::vector<u64> g_ctrl_out_tokens;
bool g_complete_submits = true;
std::atomic<bool> g_block_poll{false};
std::atomic<bool> g_in_poll{false};

bool WaitForFlag(const std::atomic<bool>& flag, u32 timeout_ms = 5000)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (!flag.load())
    {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::yield();
    }
    return true;
}

// ---- fake host stack ----
u32 g_sink_sets = 0;
u32 g_sink_clears = 0;
u32 g_diag_registered = 0;
u32 g_diag_unregistered = 0;
u32 g_evt_recorded = 0;
u32 g_acl_delivered = 0;

// Controlled RX pump harness (captures EvtRxEntry / AclRxEntry from SchedCreate
// and tests parked RX TRBs across an equal-slot collision).
struct StopRxPump
{
};
enum class RxHarnessPhase
{
    Off,
    ParkFirstSubmit,
    CompleteParked,
    StopNext,
};
duetos::sched::TaskEntry g_bt_evt_entry = nullptr;
duetos::sched::TaskEntry g_bt_acl_entry = nullptr;
RxHarnessPhase g_rx_phase = RxHarnessPhase::Off;
u64 g_rx_collision_token = 0;
u64 g_rx_parked_trb = 0;
u64 g_rx_parked_buf_phys = 0;
u32 g_rx_submits = 0;
bool g_rx_poll_matched_parked = false;
std::vector<u8> g_rx_payload;

std::atomic<bool> g_park_is_alive{false};
std::atomic<bool> g_in_is_alive{false};
std::atomic<bool> g_release_is_alive{false};

std::mutex g_sched_mutex_map_lock;
std::unordered_map<duetos::sched::Mutex*, std::unique_ptr<std::mutex>> g_sched_mutexes;
std::mutex& HostMutexFor(duetos::sched::Mutex* m)
{
    std::lock_guard<std::mutex> guard(g_sched_mutex_map_lock);
    auto& ptr = g_sched_mutexes[m];
    if (!ptr)
        ptr = std::make_unique<std::mutex>();
    return *ptr;
}

// A Bluetooth primary interface: interrupt-IN 0x81 (events), bulk-IN 0x82,
// bulk-OUT 0x02 (ACL).
constexpr u8 kConfig[] = {
    9, 2, 39,   0,    1,  1,    0,    0x80, 50, // configuration, wTotalLength = 39
    9, 4, 0,    0,    3,  0xE0, 0x01, 0x01, 0,  // interface 0: E0/01/01
    7, 5, 0x81, 0x03, 16, 0,    1,              // interrupt-IN events
    7, 5, 0x82, 0x02, 64, 0,    0,              // bulk-IN ACL
    7, 5, 0x02, 0x02, 64, 0,    0,              // bulk-OUT ACL
};
static_assert(sizeof(kConfig) == 39);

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
            return core::Result<PhysAddr>(kPoolBase + PhysAddr(i) * 0x1000);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
core::Result<PhysAddr> AllocateFrameInRange(PhysAddr max_phys_addr)
{
    auto r = AllocateFrame();
    if (!r.has_value())
        return r;
    if (max_phys_addr != 0 && r.value() >= max_phys_addr)
    {
        FreeFrame(r.value());
        return core::Err{core::ErrorCode::OutOfMemory};
    }
    return r;
}
void FreeFrame(PhysAddr frame)
{
    const u32 i = static_cast<u32>((frame - kPoolBase) / 0x1000);
    if (frame < kPoolBase || i >= kPoolFrames || !g_used[i])
    {
        ++g_bad_frees;
        return;
    }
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
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}
void FwRelease(const FwBlob&) {}
} // namespace duetos::core

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    if (m != nullptr)
        HostMutexFor(m).lock();
}
void MutexUnlock(Mutex* m)
{
    if (m != nullptr)
        HostMutexFor(m).unlock();
}
void SchedSleepTicks(u64)
{
    if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit && g_rx_parked_trb != 0)
    {
        g_slot_lookup_override.store(g_rx_collision_token);
        void* virt = duetos::mm::PhysToVirt(g_rx_parked_buf_phys);
        if (virt != nullptr && !g_rx_payload.empty())
            std::memcpy(virt, g_rx_payload.data(), g_rx_payload.size());
        g_rx_phase = RxHarnessPhase::CompleteParked;
    }
    else if (g_rx_phase == RxHarnessPhase::StopNext || g_rx_phase == RxHarnessPhase::CompleteParked)
    {
        g_rx_phase = RxHarnessPhase::Off;
        throw StopRxPump{};
    }
}
TaskCreateResult SchedCreate(TaskEntry fn, void*, const char* name, TaskPriority)
{
    if (name != nullptr && std::strcmp(name, "btusb-evt-rx") == 0)
        g_bt_evt_entry = fn;
    else if (name != nullptr && std::strcmp(name, "btusb-acl-rx") == 0)
        g_bt_acl_entry = fn;
    return TaskCreateResult{true, 1};
}
} // namespace duetos::sched

namespace duetos::net::bluetooth
{
core::Result<u32> BluetoothDiagRegisterAdapter(BluetoothTransport)
{
    ++g_diag_registered;
    return core::Result<u32>(0u);
}
void BluetoothDiagUnregisterAdapter(u32)
{
    ++g_diag_unregistered;
}
void BluetoothDiagStampLocalVersion(u32, const HciReadLocalVersion&) {}
void BluetoothDiagStampBdAddr(u32, const HciReadBdAddr&) {}
void BluetoothDiagSetName(u32, const char*) {}
void BluetoothDiagRecordEvent(u32, const HciEventHeader&)
{
    ++g_evt_recorded;
}
const BluetoothAdapter& BluetoothDiagAdapter(u32)
{
    static BluetoothAdapter adapter{};
    return adapter;
}
void BtHidInit() {}
core::Result<void> BtHidRegisterLeKeyboard(u16, u16)
{
    return {};
}
void BtHidUnregister(u16) {}
void BtHidDeliverAcl(const u8*, u32)
{
    ++g_acl_delivered;
}
void BtHidSetAclSink(BtHidAclSink sink)
{
    if (sink != nullptr)
        ++g_sink_sets;
    else
        ++g_sink_clears;
}
bool BtHidParseAclHeader(const u8*, u32, BtHidAclHeader*, const u8**, u32*)
{
    return false;
}
u32 BtHidConnectionCount()
{
    return 0;
}
bool BtHostAttach()
{
    return true;
}
void L2capMux::DropAclConnection(u16) {}
L2capMux& BtL2capGlobalMux()
{
    static L2capMux mux;
    return mux;
}
u32 HciBuildCmd(u8*, u32, u8, u16)
{
    return 0;
}
u32 HciBuildCmdWithParams(u8* out, u32 out_cap, u8 ogf, u16 ocf, const u8* params, u8 param_len)
{
    const u32 total = 3u + static_cast<u32>(param_len);
    if (out == nullptr || out_cap < total)
        return 0;
    const u16 opcode = static_cast<u16>((static_cast<u32>(ogf & 0x3Fu) << 10u) | static_cast<u32>(ocf & 0x03FFu));
    out[0] = static_cast<u8>(opcode & 0xFFu);
    out[1] = static_cast<u8>(opcode >> 8);
    out[2] = param_len;
    for (u32 i = 0; i < param_len; ++i)
        out[3u + i] = params != nullptr ? params[i] : 0u;
    return total;
}
u32 HciBuildCmdReset(u8*, u32)
{
    return 0;
}
u32 HciBuildCmdLeSetScanEnable(u8* out, u32 out_cap, u8 enable, u8 filter_dup)
{
    const u8 params[2] = {enable, filter_dup};
    return HciBuildCmdWithParams(out, out_cap, 0x08u, 0x000Cu, params, 2u);
}
bool HciParseEventHeader(const u8* buf, u32 len, HciEventHeader* out)
{
    if (buf == nullptr || out == nullptr || len < 2u || len < 2u + static_cast<u32>(buf[1]))
        return false;
    out->event_code = buf[0];
    out->parameter_total_length = buf[1];
    out->parameters = (buf[1] > 0) ? (buf + 2) : nullptr;
    return true;
}
bool HciParseCommandComplete(const u8*, u32, HciCommandComplete*)
{
    return false;
}
bool HciParseReadLocalVersion(const u8*, u32, HciReadLocalVersion*)
{
    return false;
}
bool HciParseReadBdAddr(const u8*, u32, HciReadBdAddr*)
{
    return false;
}
} // namespace duetos::net::bluetooth

namespace duetos::drivers::usb::xhci
{
u64 XhciDeviceToken(u8 slot_id)
{
    if (slot_id != kSlot)
        return 0;
    const u64 ov = g_slot_lookup_override.load();
    if (ov != 0)
        return ov;
    ++g_token_calls;
    if (g_token_flip_on_call != 0 && g_token_calls == g_token_flip_on_call)
        g_token.store(g_token.load() + 1);
    return g_token.load();
}
u8 XhciFindDeviceByClass(u8 class_code, u8)
{
    return class_code == 0xE0 ? kSlot : 0;
}
u32 XhciEnumerateDevices(u8*, u32)
{
    return 0;
}
u8 XhciSlotSpeed(u8)
{
    return 3;
}
u32 XhciIntervalFromBInterval(u8, u8)
{
    return 4;
}
bool XhciControlIn(u8, u8, u8, u16 wValue, u16, void* buf, u16 len)
{
    auto* out = static_cast<u8*>(buf);
    if ((wValue >> 8) == 0x02)
    {
        for (u16 i = 0; i < len && i < sizeof(kConfig); ++i)
            out[i] = kConfig[i];
        return true;
    }
    return false; // device descriptor: vendor classification just records nothing
}
bool XhciControlOut(u8, u8, u8, u16, u16, const void*, u16)
{
    return true;
}
bool XhciConfigureBulkEndpoint(u8, u8, u16)
{
    return true;
}
bool XhciConfigureInterruptInEndpoint(u8, u8, u16, u8)
{
    return true;
}
u64 XhciBulkSubmit(u8, u8 ep_addr, u64 buf_phys, u32)
{
    if ((ep_addr & 0x80u) != 0u && g_rx_phase != RxHarnessPhase::Off)
    {
        if (g_rx_phase == RxHarnessPhase::StopNext)
            return 0;
        const u64 trb = (g_next_trb += 0x10);
        ++g_rx_submits;
        if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit)
        {
            g_rx_parked_trb = trb;
            g_rx_parked_buf_phys = buf_phys;
        }
        return trb;
    }
    const u64 trb = (g_next_trb += 0x10);
    g_submits.push_back(trb);
    return trb;
}
bool XhciBulkPoll(u8, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64)
{
    if ((ep_addr & 0x80u) != 0u && g_rx_phase != RxHarnessPhase::Off)
    {
        if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit && trb_phys == g_rx_parked_trb)
            return false;
        if (g_rx_phase == RxHarnessPhase::CompleteParked && trb_phys == g_rx_parked_trb)
        {
            g_rx_poll_matched_parked = true;
            if (out_bytes != nullptr)
                *out_bytes = static_cast<u32>(g_rx_payload.size());
            g_rx_phase = RxHarnessPhase::StopNext;
            return true;
        }
        return false;
    }
    if (g_block_poll.load())
    {
        g_in_poll.store(true);
        while (g_block_poll.load())
            std::this_thread::yield();
        g_in_poll.store(false);
        if (!g_complete_submits)
            return false;
    }
    if (!g_complete_submits)
        return false; // still in flight: out_bytes untouched, like the real poll
    if (out_bytes != nullptr)
        *out_bytes = 8;
    return true;
}
bool XhciEndpointRecover(u8, u8, u64, XhciEndpointRecoverResult* out)
{
    if (out != nullptr)
        *out = XhciEndpointRecoverResult{};
    return false;
}
u64 XhciInterruptInSubmit(u8, u8, u64 buf_phys, u32)
{
    if (g_rx_phase == RxHarnessPhase::Off || g_rx_phase == RxHarnessPhase::StopNext)
        return 0;
    const u64 trb = (g_next_trb += 0x10);
    ++g_rx_submits;
    if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit)
    {
        g_rx_parked_trb = trb;
        g_rx_parked_buf_phys = buf_phys;
    }
    return trb;
}
bool XhciInterruptInPoll(u8, u8, u64 trb_phys, u32* out_bytes, u64)
{
    if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit && trb_phys == g_rx_parked_trb)
        return false;
    if (g_rx_phase == RxHarnessPhase::CompleteParked && trb_phys == g_rx_parked_trb)
    {
        g_rx_poll_matched_parked = true;
        if (out_bytes != nullptr)
            *out_bytes = static_cast<u32>(g_rx_payload.size());
        g_rx_phase = RxHarnessPhase::StopNext;
        return true;
    }
    return false;
}
bool XhciDeviceIsAlive(u64 device_token)
{
    if (g_park_is_alive.exchange(false, std::memory_order_acq_rel))
    {
        g_in_is_alive.store(true, std::memory_order_release);
        while (!g_release_is_alive.load(std::memory_order_acquire))
            std::this_thread::yield();
        g_in_is_alive.store(false, std::memory_order_release);
        return false;
    }
    if (device_token == 0)
        return false;
    ++g_token_calls;
    if (g_token_flip_on_call != 0 && g_token_calls == g_token_flip_on_call)
        g_token.store(g_token.load() + 1);
    return device_token == g_token.load();
}
u8 XhciDeviceSlotId(u64 device_token)
{
    return (device_token != 0 && device_token == g_token.load()) ? kSlot : 0;
}
u8 XhciDeviceSlotSpeed(u64 device_token)
{
    return (device_token != 0 && device_token == g_token.load()) ? 3 : 0;
}
bool XhciDeviceAllows64BitDma(u64)
{
    return true;
}
u64 XhciFindDeviceTokenByClass(u8 class_code, u8)
{
    return class_code == 0xE0 ? g_token.load() : 0;
}
u32 XhciEnumerateDeviceTokens(u64*, u32)
{
    return 0;
}
bool XhciControlInByToken(u64 device_token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciControlIn(kSlot, bmRequestType, bRequest, wValue, wIndex, buf, len);
}
bool XhciControlOutByToken(u64 device_token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf,
                           u16 len)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    g_ctrl_out_tokens.push_back(device_token);
    return XhciControlOut(kSlot, bmRequestType, bRequest, wValue, wIndex, buf, len);
}
bool XhciConfigureBulkEndpointByToken(u64 device_token, u8 ep_addr, u16 max_packet_size)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciConfigureBulkEndpoint(kSlot, ep_addr, max_packet_size);
}
bool XhciConfigureInterruptInEndpointByToken(u64 device_token, u8 ep_addr, u16 max_packet_size, u8 interval)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciConfigureInterruptInEndpoint(kSlot, ep_addr, max_packet_size, interval);
}
u64 XhciBulkSubmitByToken(u64 device_token, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (device_token == 0 || device_token != g_token.load())
        return 0;
    return XhciBulkSubmit(kSlot, ep_addr, buf_phys, len);
}
bool XhciBulkPollByToken(u64 device_token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciBulkPoll(kSlot, ep_addr, trb_phys, out_bytes, timeout_us);
}
bool XhciEndpointRecoverByToken(u64 device_token, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciEndpointRecover(kSlot, ep_addr, stuck_trb, out);
}
u64 XhciInterruptInSubmitByToken(u64 device_token, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (device_token == 0 || device_token != g_token.load())
        return 0;
    return XhciInterruptInSubmit(kSlot, ep_addr, buf_phys, len);
}
bool XhciInterruptInPollByToken(u64 device_token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciInterruptInPoll(kSlot, ep_addr, trb_phys, out_bytes, timeout_us);
}
} // namespace duetos::drivers::usb::xhci

namespace
{

using namespace duetos::drivers::usb;

const u8 kAcl[8] = {0x40, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00};

void TestBindAndTxKeepsTimedOutBuffer()
{
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u); // ACL RX, ACL TX, event RX
    EXPECT_EQ(g_sink_sets, 1u);
    EXPECT_EQ(g_diag_registered, 1u);
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 1u);
    // The next transfer times out: reported as a failure, buffer kept.
    g_complete_submits = false;
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 2u);
    // Still pending: refused without touching the buffer or the ring.
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 2u);
    // Reaped: TX resumes.
    g_complete_submits = true;
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 3u);
}

void TestStaleTokenFailsClosedThenDetachRetires()
{
    const u64 bound = g_token.load();
    // A detach for another device leaves btusb bound.
    EXPECT_FALSE(BtusbDetachDevice(bound + 7, /*dma_released=*/true));
    EXPECT_TRUE(BtusbStatsRead().online);
    // The slot now names a different incarnation: TX fails closed.
    g_token.store(bound + 1);
    const size_t submits = g_submits.size();
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), submits);
    // The detach for the bound incarnation retires everything.
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_sink_clears, 1u);
    EXPECT_EQ(g_diag_unregistered, 1u);
    EXPECT_FALSE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_EQ(g_bad_frees, 0u);
}

void TestDetachQuarantinesWhenSlotKept()
{
    EXPECT_TRUE(BtusbProbe()); // binds the incarnation the slot names now
    const u64 bound = g_token.load();
    EXPECT_EQ(FramesInUse(), 3u);
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/false));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u); // the controller may still DMA into them
    // A subsequent exact-token detach confirming DMA release reclaims the stash.
    EXPECT_FALSE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 0u);
}

void TestTokenChangeDuringBringUpIsNotBound()
{
    const u32 unregistered = g_diag_unregistered;
    g_token_calls = 0;
    g_token_flip_on_call = 1; // the XhciDeviceIsAlive re-check just before the gate opens
    EXPECT_FALSE(BtusbProbe());
    g_token_flip_on_call = 0;
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u); // never used by a transfer: freed
    EXPECT_EQ(g_diag_unregistered, unregistered + 1u);
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_bad_frees, 0u);
}

void TestDrainTimeoutQuarantinesAndBlocksRebind()
{
    EXPECT_TRUE(BtusbProbe());
    const u64 bound = g_token.load();
    EXPECT_EQ(FramesInUse(), 3u);

    // Seed a pending ACL TX TRB first so the parked worker enters
    // XhciBulkPollByToken during the pre-copy reap path; when unparked after
    // DetachDevice times out, the reap completes and the worker copies into
    // `tx_buf_virt` without a null-pointer dereference (B5).
    g_complete_submits = false;
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    g_complete_submits = true;

    const size_t submits_before_park = g_submits.size();
    const u32 diag_unreg_before = g_diag_unregistered;
    g_block_poll.store(true);
    std::thread tx([] { (void)BtusbSendAcl(kAcl, sizeof(kAcl)); });
    const bool entered = WaitForFlag(g_in_poll);
    EXPECT_TRUE(entered);
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u);                      // a worker is still inside: buffers kept valid
    EXPECT_EQ(g_diag_unregistered, diag_unreg_before); // diag slot stays intact until gate is idle
    EXPECT_FALSE(BtusbProbe());                        // and nothing rebinds until it leaves
    g_block_poll.store(false);
    tx.join();
    EXPECT_EQ(g_submits.size(), submits_before_park + 1u);

    // I4 (#141 IMPORTANT #2): the moment the last gate holder leaves,
    // MaybeReapDeferredOnGateExit MUST unregister the diag slot and free all 3
    // old frames IMMEDIATELY — without waiting for a subsequent Probe or Detach!
    EXPECT_EQ(g_diag_unregistered, diag_unreg_before + 1u);
    EXPECT_EQ(FramesInUse(), 0u);

    // Subsequent Probe cleanly allocates 3 fresh frames and brings adapter online.
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(g_diag_unregistered, diag_unreg_before + 1u);
    EXPECT_EQ(FramesInUse(), 3u);
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_bad_frees, 0u);
}

// L15 r6 B1(b): rejected gate admission `1 -> 2 -> 1 -> 0` race on btusb
// SendHciCommandGated (which relies solely on UsbClassGateEnterByToken's
// out_last_closed without any polling fallback). Holder A (BtusbSendAcl) holds
// the gate; Worker B (BtusbSendHciCommand) increments 1 -> 2 and parks inside
// XhciDeviceIsAlive; Detach closes the gate; Holder A exits 2 -> 1 (not last);
// Worker B rejects 1 -> 0 and MUST immediately reap diag + all 3 DMA frames.
void TestRejectedGateAdmissionTriggersDeferredReap()
{
    EXPECT_TRUE(BtusbStatsRead().online);
    const u64 bound = g_token.load();
    EXPECT_EQ(FramesInUse(), 3u);

    g_complete_submits = false;
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    g_complete_submits = true;

    const u32 diag_before = g_diag_unregistered;
    g_block_poll.store(true);
    std::thread holder_a([] { (void)BtusbSendAcl(kAcl, sizeof(kAcl)); });
    EXPECT_TRUE(WaitForFlag(g_in_poll));

    const u8 raw_cmd[4] = {0x01, 0x10, 0x01, 0xBB};
    g_release_is_alive.store(false, std::memory_order_release);
    g_park_is_alive.store(true, std::memory_order_release);
    bool cmd_ok = true;
    std::thread worker_b([&] { cmd_ok = BtusbSendHciCommand(raw_cmd, sizeof(raw_cmd)); });
    EXPECT_TRUE(WaitForFlag(g_in_is_alive));

    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_FALSE(BtusbStatsRead().online);

    // Holder A leaves 2 -> 1: NOT last, so diag + 3 DMA frames remain intact.
    g_block_poll.store(false);
    holder_a.join();
    EXPECT_EQ(FramesInUse(), 3u);
    EXPECT_EQ(g_diag_unregistered, diag_before);

    // Worker B rejects 1 -> 0 on the closed gate: MUST immediately reap!
    g_release_is_alive.store(true, std::memory_order_release);
    worker_b.join();
    EXPECT_FALSE(cmd_ok);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_diag_unregistered, diag_before + 1u);

    // Re-bind for the following test.
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u);
    EXPECT_EQ(g_bad_frees, 0u);
}

// B1 + B2 + I4 regression:
//   - runtime HCI commands pass full 64-bit device_token (B1);
//   - ACL TX, HCI commands, AND parked EVT/ACL RX TRBs enter via
//     UsbClassGateEnterByToken so a dual-controller equal-slot collision never
//     rejects live ops or drops/resubmits parked RX TRBs (B2 + #141 IMPORTANT #1);
//   - bounded multi-slot quarantine table retains consecutive quarantined
//     bindings, reclaims each by exact token, and refuses reuse when full (#141 IMPORTANT #3).
void TestPostProbeHciCommandsAndDualControllerCollision()
{
    // Adapter is already online from the previous test on `g_token`.
    EXPECT_TRUE(BtusbStatsRead().online);
    const u64 bound = g_token.load();
    const u64 collide_tok = duetos::drivers::usb::xhci::XhciMakeDeviceToken(3, 99);
    g_slot_lookup_override.store(collide_tok);

    const size_t ctrl_before = g_ctrl_out_tokens.size();
    const u8 raw_cmd[4] = {0x01, 0x10, 0x01, 0xAA};
    EXPECT_TRUE(BtusbSendHciCommand(raw_cmd, sizeof(raw_cmd)));
    EXPECT_TRUE(BtusbLeSetScanEnable(true, true));
    const u8 peer[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    EXPECT_TRUE(BtusbLeCreateConnection(0u, peer, 0x0018u, 0x0028u, 0x0100u));
    EXPECT_EQ(g_ctrl_out_tokens.size(), ctrl_before + 3u);
    for (size_t i = ctrl_before; i < g_ctrl_out_tokens.size(); ++i)
        EXPECT_EQ(g_ctrl_out_tokens[i], bound);

    // ACL TX must also succeed despite the global slot_id collision.
    const size_t submits_before = g_submits.size();
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), submits_before + 1u);
    g_slot_lookup_override.store(0);

    // Parked HCI event interrupt-IN TRB survives equal-slot collision with 1 submit.
    EXPECT_TRUE(g_bt_evt_entry != nullptr);
    const u32 evts_before = g_evt_recorded;
    g_rx_phase = RxHarnessPhase::ParkFirstSubmit;
    g_rx_collision_token = collide_tok;
    g_rx_parked_trb = 0;
    g_rx_parked_buf_phys = 0;
    g_rx_submits = 0;
    g_rx_poll_matched_parked = false;
    g_rx_payload = {0x13u, 0x02u, 0x01u, 0x02u}; // valid HCI event header (2 + 2 bytes)
    try
    {
        g_bt_evt_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    g_slot_lookup_override.store(0);
    EXPECT_EQ(g_rx_submits, 1u);
    EXPECT_TRUE(g_rx_poll_matched_parked);
    EXPECT_EQ(g_evt_recorded, evts_before + 1u);

    // Parked ACL bulk-IN TRB survives equal-slot collision with 1 submit.
    EXPECT_TRUE(g_bt_acl_entry != nullptr);
    const u32 acls_before = g_acl_delivered;
    g_rx_phase = RxHarnessPhase::ParkFirstSubmit;
    g_rx_collision_token = collide_tok;
    g_rx_parked_trb = 0;
    g_rx_parked_buf_phys = 0;
    g_rx_submits = 0;
    g_rx_poll_matched_parked = false;
    g_rx_payload = {0x40u, 0x20u, 0x04u, 0x00u, 0x01u, 0x02u, 0x03u, 0x04u};
    try
    {
        g_bt_acl_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    g_slot_lookup_override.store(0);
    EXPECT_EQ(g_rx_submits, 1u);
    EXPECT_TRUE(g_rx_poll_matched_parked);
    EXPECT_EQ(g_acl_delivered, acls_before + 1u);

    // Multi-slot quarantine table: two consecutive probe-driven retirements
    // with dma_released=false BOTH stash their 3 frames by exact token and BOTH
    // reclaim cleanly on subsequent exact-token detaches.
    const u64 tok_b = bound + 1u;
    const u64 tok_c = bound + 2u;
    g_token.store(tok_b);
    EXPECT_TRUE(BtusbProbe()); // retires `bound` (quarantines 3), binds `tok_b` (3)
    EXPECT_EQ(FramesInUse(), 6u);
    g_token.store(tok_c);
    EXPECT_TRUE(BtusbProbe()); // retires `tok_b` (quarantines 3), binds `tok_c` (3)
    EXPECT_EQ(FramesInUse(), 9u);
    EXPECT_FALSE(BtusbDetachDevice(bound, /*dma_released=*/true)); // reclaims `bound`'s 3 frames
    EXPECT_EQ(FramesInUse(), 6u);
    EXPECT_FALSE(BtusbDetachDevice(tok_b, /*dma_released=*/true)); // reclaims `tok_b`'s 3 frames
    EXPECT_EQ(FramesInUse(), 3u);

    // Exhaust all 8 quarantine slots: 9th probe must refuse reuse until one
    // quarantined binding is reclaimed, preventing silent frame-reference loss.
    std::vector<u64> q_tokens;
    u64 cur = tok_c;
    for (u32 i = 0; i < 8u; ++i)
    {
        q_tokens.push_back(cur);
        cur += 1u;
        g_token.store(cur);
        if (i < 7u)
        {
            EXPECT_TRUE(BtusbProbe());
        }
        else
        {
            // 8th retirement fills the 8th quarantine slot; Probe retires `cur-1`
            // into slot 7, sees quarantine table full, and defers binding `cur`.
            EXPECT_FALSE(BtusbProbe());
            EXPECT_FALSE(BtusbStatsRead().online);
        }
    }
    EXPECT_EQ(FramesInUse(), 24u); // 8 quarantined bindings * 3 frames each
    EXPECT_FALSE(BtusbProbe());    // still full -> deferred
    // Reclaiming one quarantined token frees a slot so Probe succeeds again.
    EXPECT_FALSE(BtusbDetachDevice(q_tokens[0], /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 21u);
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 24u); // 7 quarantined + 1 live
    for (size_t i = 1; i < q_tokens.size(); ++i)
        EXPECT_FALSE(BtusbDetachDevice(q_tokens[i], /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), 3u); // only live binding remains
    EXPECT_EQ(g_bad_frees, 0u);
}

} // namespace

int main()
{
    TestBindAndTxKeepsTimedOutBuffer();
    TestStaleTokenFailsClosedThenDetachRetires();
    TestDetachQuarantinesWhenSlotKept();
    TestTokenChangeDuringBringUpIsNotBound();
    TestDrainTimeoutQuarantinesAndBlocksRebind();
    TestRejectedGateAdmissionTriggersDeferredReap();
    TestPostProbeHciCommandsAndDualControllerCollision();
    return duetos_host_test::finish_main("btusb_lifecycle_w3sc2");
}
