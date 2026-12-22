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
#include "debug/probes.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_isoch_encode.h"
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
u32 g_hid_unregisters = 0;
u32 g_l2cap_drops = 0;
bool g_host_attach_result = true;
void (*g_on_host_attach)() = nullptr;
std::mutex g_fake_host_mu;
std::atomic<bool> g_detach_lock_host_mu{false};
std::atomic<bool> g_in_host_detach{false};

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
duetos::sched::TaskEntry g_bt_sco_entry = nullptr;
RxHarnessPhase g_rx_phase = RxHarnessPhase::Off;
u64 g_rx_collision_token = 0;
u64 g_rx_parked_trb = 0;
u64 g_rx_parked_buf_phys = 0;
u32 g_rx_submits = 0;
bool g_rx_poll_matched_parked = false;
std::vector<u8> g_rx_payload;

// L16 test harnesses: lock-free detach during BringUp, Realtek epatch v1
// synchronous download + evt_handoff_trb, and SCO isoch alt-select/pump.
std::atomic<bool> g_park_ctrl_in{false};
std::atomic<bool> g_in_ctrl_in{false};
std::atomic<bool> g_release_ctrl_in{false};

struct ScriptedIsochRx
{
    bool done;
    u32 code;
    std::vector<u8> payload;
};

bool g_use_sco_config = false;
u32 g_isoch_cfg_calls = 0;
u32 g_isoch_drop_calls = 0;
u8 g_last_set_iface = 0;
u8 g_last_set_alt = 0xFFu;
std::vector<u8> g_isoch_rx_feed;
std::vector<ScriptedIsochRx> g_isoch_rx_script;
size_t g_isoch_rx_script_idx = 0u;
std::unordered_map<u64, std::pair<u64, ScriptedIsochRx>> g_isoch_rx_map;
std::vector<std::vector<u8>> g_isoch_tx_seen;
u32 g_isoch_tx_doorbells = 0u;
int g_isoch_tx_fail_after = -1;
u8 g_fail_isoch_cfg_and_request_alt = 0u;
u64 g_isoch_rx_trb = 0;
u64 g_isoch_rx_phys = 0;
u32 g_sco_ticks_left = 0;

bool g_rtl_mode = false;
bool g_rtl_timeout_on_cmd = false;
bool g_rtl_spam_unrelated_events = false;
std::vector<u8> g_rtl_blob;
std::vector<u16> g_rtl_seen_opcodes;
std::vector<u8> g_rtl_pending_evt;
u64 g_rtl_evt_trb = 0;
u64 g_rtl_evt_buf_phys = 0;
u32 g_probe_fires = 0;

std::atomic<bool> g_park_is_alive{false};
std::atomic<bool> g_in_is_alive{false};
std::atomic<bool> g_release_is_alive{false};

// Parks a retirement between closing the gate and writing the quarantine entry.
std::atomic<bool> g_park_retire{false};
std::atomic<bool> g_in_retire{false};
std::atomic<bool> g_release_retire{false};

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

// Same primary interface plus interface 1 SCO alt 0 (idle), alt 1 (9B isoch),
// and alt 2 (17B isoch).
constexpr u8 kConfigWithSco[] = {
    9,    2,    94,   0,    2, 1, 0,    0x80, 50,   9,    4,    0, 0, 3,    0xE0, 0x01, 0x01, 0,    7,
    5,    0x81, 0x03, 16,   0, 1, 7,    5,    0x82, 0x02, 64,   0, 0, 7,    5,    0x02, 0x02, 64,   0,
    0,    9,    4,    1,    0, 0, 0xE0, 0x01, 0x01, 0,    9,    4, 1, 1,    2,    0xE0, 0x01, 0x01, 0,
    7,    5,    0x83, 0x01, 9, 0, 1,    7,    5,    0x03, 0x01, 9, 0, 1,    9,    4,    1,    2,    2,
    0xE0, 0x01, 0x01, 0,    7, 5, 0x83, 0x01, 17,   0,    1,    7, 5, 0x03, 0x01, 17,   0,    1,
};
static_assert(sizeof(kConfigWithSco) == 94);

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
    return g_frames[(phys - kPoolBase) / 0x1000].data() + (phys & 0xFFFu);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64)
{
    ++g_probe_fires;
}
} // namespace duetos::debug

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
    if (g_rtl_mode && !g_rtl_blob.empty())
    {
        FwBlob b{};
        b.data = g_rtl_blob.data();
        b.size = static_cast<u32>(g_rtl_blob.size());
        return b;
    }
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
bool MutexTryLock(Mutex* m)
{
    if (m == nullptr)
        return true;
    return HostMutexFor(m).try_lock();
}
void SchedExemptCurrentFromHungTask() {}
void SchedSleepTicks(u64)
{
    if (g_sco_ticks_left > 0u)
    {
        --g_sco_ticks_left;
        if (g_sco_ticks_left == 0u)
            throw StopRxPump{};
        return;
    }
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
    else if (name != nullptr && std::strcmp(name, "btusb-sco") == 0)
        g_bt_sco_entry = fn;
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
    if (g_park_retire.exchange(false))
    {
        g_in_retire.store(true);
        while (!g_release_retire.load())
            std::this_thread::yield();
        g_in_retire.store(false);
    }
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
void BtHidUnregister(u16)
{
    ++g_hid_unregisters;
}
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
std::atomic<u32> g_host_attaches{0};
std::atomic<u32> g_host_detaches{0};

bool BtHostAttach(const BtHciTransport& t)
{
    if (t.send_cmd == nullptr || t.send_acl == nullptr || t.set_rx_sinks == nullptr)
        return false;
    if (g_on_host_attach != nullptr)
        g_on_host_attach();
    if (!g_host_attach_result)
        return false;
    g_host_attaches.fetch_add(1u, std::memory_order_relaxed);
    return true;
}
void BtHostDetach(const BtHciTransport& t)
{
    if (g_detach_lock_host_mu.load(std::memory_order_acquire))
    {
        g_in_host_detach.store(true, std::memory_order_release);
        std::lock_guard<std::mutex> lk(g_fake_host_mu);
        if (t.set_rx_sinks != nullptr)
            t.set_rx_sinks(t.ctx, nullptr, nullptr);
        g_host_detaches.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    if (t.set_rx_sinks != nullptr)
        t.set_rx_sinks(t.ctx, nullptr, nullptr);
    g_host_detaches.fetch_add(1u, std::memory_order_relaxed);
}
void L2capMux::DropAclConnection(u16)
{
    ++g_l2cap_drops;
}
L2capMux& BtL2capGlobalMux()
{
    static L2capMux mux;
    return mux;
}
u32 HciBuildCmd(u8* out, u32 out_cap, u8 ogf, u16 ocf)
{
    if (!g_rtl_mode)
        return 0;
    return HciBuildCmdWithParams(out, out_cap, ogf, ocf, nullptr, 0u);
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
u32 HciBuildCmdReset(u8* out, u32 out_cap)
{
    if (!g_rtl_mode)
        return 0;
    return HciBuildCmdWithParams(out, out_cap, 0x03u, 0x0003u, nullptr, 0u);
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
bool HciParseCommandComplete(const u8* buf, u32 len, HciCommandComplete* out)
{
    if (!g_rtl_mode || buf == nullptr || out == nullptr || len < 5u || buf[0] != 0x0Eu)
        return false;
    const u32 plen = buf[1];
    if (plen < 3u || len < 2u + plen)
        return false;
    out->num_hci_command_packets = buf[2];
    out->command_opcode = static_cast<u16>(static_cast<u16>(buf[3]) | (static_cast<u16>(buf[4]) << 8u));
    out->return_parameters = (plen > 3u) ? (buf + 5) : nullptr;
    out->return_parameters_size = static_cast<u8>(plen - 3u);
    return true;
}
bool HciParseReadLocalVersion(const u8* rp, u32 rp_len, HciReadLocalVersion* out)
{
    if (!g_rtl_mode || rp == nullptr || out == nullptr || rp_len < 9u)
        return false;
    *out = {};
    out->status = rp[0];
    out->hci_version = rp[1];
    out->hci_revision = static_cast<u16>(static_cast<u16>(rp[2]) | (static_cast<u16>(rp[3]) << 8u));
    out->lmp_version = rp[4];
    out->manufacturer_name = static_cast<u16>(static_cast<u16>(rp[5]) | (static_cast<u16>(rp[6]) << 8u));
    out->lmp_subversion = static_cast<u16>(static_cast<u16>(rp[7]) | (static_cast<u16>(rp[8]) << 8u));
    return true;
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
    if (g_park_ctrl_in.exchange(false, std::memory_order_acq_rel))
    {
        g_in_ctrl_in.store(true, std::memory_order_release);
        while (!g_release_ctrl_in.load(std::memory_order_acquire))
            std::this_thread::yield();
        g_in_ctrl_in.store(false, std::memory_order_release);
    }
    auto* out = static_cast<u8*>(buf);
    if ((wValue >> 8) == 0x02)
    {
        const u8* src = g_use_sco_config ? kConfigWithSco : kConfig;
        const u32 sz = g_use_sco_config ? static_cast<u32>(sizeof(kConfigWithSco)) : static_cast<u32>(sizeof(kConfig));
        for (u16 i = 0; i < len && i < sz; ++i)
            out[i] = src[i];
        return true;
    }
    if ((wValue >> 8) == 0x01 && g_rtl_mode && len >= 18u)
    {
        std::memset(out, 0, len);
        out[0] = 18u;
        out[1] = 0x01u;
        // Realtek RTL8821CE: VID 0x0BDA, PID 0xC821
        out[8] = 0xDAu;
        out[9] = 0x0Bu;
        out[10] = 0x21u;
        out[11] = 0xC8u;
        return true;
    }
    return false; // device descriptor: vendor classification just records nothing
}
bool XhciControlOut(u8, u8 bmRequestType, u8 bRequest, u16, u16, const void* buf, u16 len)
{
    if (g_rtl_mode && bmRequestType == 0x20u && bRequest == 0x00u && buf != nullptr && len >= 3u)
    {
        const auto* cmd = static_cast<const u8*>(buf);
        const u16 op = static_cast<u16>(static_cast<u16>(cmd[0]) | (static_cast<u16>(cmd[1]) << 8u));
        g_rtl_seen_opcodes.push_back(op);
        if (!g_rtl_timeout_on_cmd)
        {
            g_rtl_pending_evt.clear();
            if (op == 0x0C03u || op == 0xFC20u)
            {
                // Command_Complete: status = 0
                g_rtl_pending_evt = {0x0Eu, 4u, 1u, static_cast<u8>(op & 0xFFu), static_cast<u8>(op >> 8u), 0x00u};
            }
            else if (op == 0x1001u)
            {
                // Read_Local_Version: status=0, hci=9, hci_sub=0, lmp=9, mfr=0x005D, lmp_sub=0x8821
                g_rtl_pending_evt = {0x0Eu, 12u, 1u, 0x01u, 0x10u, 0x00u, 9u, 0u, 0u, 9u, 0x5Du, 0x00u, 0x21u, 0x88u};
            }
            else if (op == 0xFC6Du)
            {
                // Read ROM Version: status=0, rom_version=1
                g_rtl_pending_evt = {0x0Eu, 5u, 1u, 0x6Du, 0xFCu, 0x00u, 0x01u};
            }
        }
    }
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
    if (g_rtl_mode)
    {
        const u64 trb = (g_next_trb += 0x10);
        g_rtl_evt_trb = trb;
        g_rtl_evt_buf_phys = buf_phys;
        return trb;
    }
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
    if (g_rtl_mode)
    {
        if (g_rtl_spam_unrelated_events && trb_phys == g_rtl_evt_trb)
        {
            // Valid unrelated HCI event (Number Of Completed Packets, 0x13) to
            // exhaust HciCmdSync's 32-event loop without timing out.
            static constexpr u8 kUnrelatedEvt[4] = {0x13u, 0x02u, 0x01u, 0x02u};
            void* virt = duetos::mm::PhysToVirt(g_rtl_evt_buf_phys);
            if (virt != nullptr)
                std::memcpy(virt, kUnrelatedEvt, sizeof(kUnrelatedEvt));
            if (out_bytes != nullptr)
                *out_bytes = static_cast<u32>(sizeof(kUnrelatedEvt));
            return true;
        }
        if (g_rtl_timeout_on_cmd || g_rtl_pending_evt.empty() || trb_phys != g_rtl_evt_trb)
            return false;
        void* virt = duetos::mm::PhysToVirt(g_rtl_evt_buf_phys);
        if (virt != nullptr)
            std::memcpy(virt, g_rtl_pending_evt.data(), g_rtl_pending_evt.size());
        if (out_bytes != nullptr)
            *out_bytes = static_cast<u32>(g_rtl_pending_evt.size());
        g_rtl_pending_evt.clear();
        return true;
    }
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
bool XhciSetInterface(u8, u8 iface, u8 alt)
{
    g_last_set_iface = iface;
    g_last_set_alt = alt;
    return true;
}
bool XhciSetInterfaceByToken(u64 device_token, u8 iface, u8 alt)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciSetInterface(kSlot, iface, alt);
}
bool XhciConfigureIsochEndpoint(u8, u8, u16, u8, u8* out_interval)
{
    ++g_isoch_cfg_calls;
    if (g_fail_isoch_cfg_and_request_alt != 0u)
    {
        const u8 next_alt = g_fail_isoch_cfg_and_request_alt;
        g_fail_isoch_cfg_and_request_alt = 0u;
        (void)duetos::drivers::usb::BtusbScoRequestAlt(next_alt);
        return false;
    }
    if (out_interval != nullptr)
        *out_interval = 3u;
    return true;
}
bool XhciConfigureIsochEndpointByToken(u64 device_token, u8 ep_addr, u16 w_max_packet, u8 b_interval, u8* out_interval)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciConfigureIsochEndpoint(kSlot, ep_addr, w_max_packet, b_interval, out_interval);
}
bool XhciDropIsochEndpoint(u8, u8)
{
    ++g_isoch_drop_calls;
    return true;
}
bool XhciDropIsochEndpointByToken(u64 device_token, u8 ep_addr)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciDropIsochEndpoint(kSlot, ep_addr);
}
u64 XhciIsochSubmit(u8, u8 ep_addr, u64 buf_phys, u32 len, bool, bool ring_doorbell)
{
    if ((ep_addr & 0x80u) == 0u && g_isoch_tx_fail_after >= 0)
    {
        if (g_isoch_tx_fail_after == 0)
            return 0u;
        --g_isoch_tx_fail_after;
    }
    const u64 trb = (g_next_trb += 0x10);
    if ((ep_addr & 0x80u) != 0u)
    {
        if (!g_isoch_rx_script.empty())
        {
            if (g_isoch_rx_script_idx < g_isoch_rx_script.size())
                g_isoch_rx_map[trb] = {buf_phys, g_isoch_rx_script[g_isoch_rx_script_idx++]};
        }
        else if (g_isoch_rx_trb == 0u)
        {
            g_isoch_rx_trb = trb;
            g_isoch_rx_phys = buf_phys;
        }
    }
    else
    {
        if (ring_doorbell)
            ++g_isoch_tx_doorbells;
        void* virt = duetos::mm::PhysToVirt(buf_phys);
        if (virt != nullptr && len > 0u)
        {
            const auto* b = static_cast<const u8*>(virt);
            g_isoch_tx_seen.emplace_back(b, b + len);
        }
    }
    return trb;
}
u64 XhciIsochSubmitByToken(u64 device_token, u8 ep_addr, u64 buf_phys, u32 len, bool ioc, bool ring_doorbell)
{
    if (device_token == 0 || device_token != g_token.load())
        return 0u;
    return XhciIsochSubmit(kSlot, ep_addr, buf_phys, len, ioc, ring_doorbell);
}
bool XhciIsochPoll(u8, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64)
{
    if ((ep_addr & 0x80u) != 0u)
    {
        if (!g_isoch_rx_script.empty())
        {
            auto it = g_isoch_rx_map.find(trb_phys);
            if (it == g_isoch_rx_map.end() || !it->second.second.done)
                return false;
            const u64 buf_phys = it->second.first;
            const ScriptedIsochRx rec = it->second.second;
            g_isoch_rx_map.erase(it);
            void* virt = duetos::mm::PhysToVirt(buf_phys);
            if (virt != nullptr && !rec.payload.empty())
                std::memcpy(virt, rec.payload.data(), rec.payload.size());
            if (out_bytes != nullptr)
                *out_bytes = static_cast<u32>(rec.payload.size());
            if (out_code != nullptr)
                *out_code = rec.code;
            return true;
        }
        if (trb_phys == g_isoch_rx_trb && !g_isoch_rx_feed.empty())
        {
            void* virt = duetos::mm::PhysToVirt(g_isoch_rx_phys);
            if (virt != nullptr)
                std::memcpy(virt, g_isoch_rx_feed.data(), g_isoch_rx_feed.size());
            if (out_bytes != nullptr)
                *out_bytes = static_cast<u32>(g_isoch_rx_feed.size());
            if (out_code != nullptr)
                *out_code = kXhciCcSuccess;
            g_isoch_rx_feed.clear();
            return true;
        }
        return false;
    }
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (out_code != nullptr)
        *out_code = kXhciCcSuccess;
    return true;
}
bool XhciIsochPollByToken(u64 device_token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us)
{
    if (device_token == 0 || device_token != g_token.load())
        return false;
    return XhciIsochPoll(kSlot, ep_addr, trb_phys, out_bytes, out_code, timeout_us);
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
    const u32 detaches_before = duetos::net::bluetooth::g_host_detaches.load();
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_EQ(duetos::net::bluetooth::g_host_detaches.load(), detaches_before + 1u);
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

void TestLockFreeDetachDoesNotBlockDuringBringUp()
{
    const u32 base = FramesInUse();
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_park_ctrl_in.store(true, std::memory_order_release);
    g_in_ctrl_in.store(false, std::memory_order_release);
    g_release_ctrl_in.store(false, std::memory_order_release);

    std::thread prober([] { (void)BtusbProbe(); });
    EXPECT_TRUE(WaitForFlag(g_in_ctrl_in));

    // Unrelated device unplug while BringUp holds g_life_mutex must return
    // immediately via the lock-free fast path without deadlocking.
    const u64 unrelated = tok + 77u;
    EXPECT_FALSE(BtusbDetachDevice(unrelated, /*dma_released=*/true));

    g_release_ctrl_in.store(true, std::memory_order_release);
    prober.join();
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
}

void TestRealtekEpatchDownloadAndEvtHandoffTrb()
{
    const u32 base = FramesInUse();
    // Build a minimal valid Realtek epatch v1 blob (project 10 -> 0x8821, chip_id=2 -> rom_ver=1, 16-byte body).
    g_rtl_blob.assign(14u + 8u + 16u, 0u);
    std::memcpy(g_rtl_blob.data(), "Realtech", 8u);
    // fw_version = 0x11223344 LE
    g_rtl_blob[8] = 0x44u;
    g_rtl_blob[9] = 0x33u;
    g_rtl_blob[10] = 0x22u;
    g_rtl_blob[11] = 0x11u;
    g_rtl_blob[12] = 1u; // num_patches = 1
    g_rtl_blob[14] = 2u; // chip_id = 2 (rom_ver = 1)
    g_rtl_blob[16] = 16u;
    g_rtl_blob[18] = 22u; // offset = 14 + 8
    g_rtl_blob.push_back(0xFFu);
    g_rtl_blob.push_back(10u); // project_id = 10 (RTL8821C)
    g_rtl_blob.push_back(0x01u);
    g_rtl_blob.push_back(0x00u);
    g_rtl_blob.push_back(0x51u);
    g_rtl_blob.push_back(0x04u);
    g_rtl_blob.push_back(0xFDu);
    g_rtl_blob.push_back(0x77u);

    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_rtl_mode = true;
    g_rtl_timeout_on_cmd = false;
    g_rtl_seen_opcodes.clear();
    g_rtl_pending_evt.clear();

    EXPECT_TRUE(BtusbProbe());
    const BtusbStats st = BtusbStatsRead();
    EXPECT_TRUE(st.fw_required);
    EXPECT_TRUE(st.fw_staged);
    EXPECT_TRUE(st.fw_downloaded);
    EXPECT_EQ(st.fw_version, 0x11223344u);
    bool saw_read_rom = false;
    bool saw_download = false;
    for (u16 op : g_rtl_seen_opcodes)
    {
        if (op == 0xFC6Du)
            saw_read_rom = true;
        if (op == 0xFC20u)
            saw_download = true;
    }
    EXPECT_TRUE(saw_read_rom);
    EXPECT_TRUE(saw_download);
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);

    // Timeout during HciCmdSync fires KBP_PROBE_V and leaves evt_handoff_trb
    // intact so EvtRxEntry adopts that exact TRB (no duplicate submit).
    const u64 tok2 = tok + 1u;
    g_token.store(tok2);
    g_rtl_timeout_on_cmd = true;
    g_rtl_evt_trb = 0u;
    const u32 probes_before = g_probe_fires;
    EXPECT_TRUE(BtusbProbe());
    EXPECT_FALSE(BtusbStatsRead().fw_downloaded);
    EXPECT_TRUE(g_probe_fires > probes_before);
    const u64 handoff_trb = g_rtl_evt_trb;
    EXPECT_NE(handoff_trb, 0ull);

    // Hand control to EvtRxEntry: it must poll `handoff_trb` rather than submit a fresh TRB.
    g_rtl_mode = false;
    g_rtl_timeout_on_cmd = false;
    g_rx_phase = RxHarnessPhase::CompleteParked;
    g_rx_parked_trb = handoff_trb;
    g_rx_parked_buf_phys = g_rtl_evt_buf_phys;
    g_rx_payload = {0x0Eu, 4u, 1u, 0x03u, 0x0Cu, 0x00u};
    g_rx_submits = 0u;
    g_rx_poll_matched_parked = false;
    if (g_bt_evt_entry != nullptr)
    {
        try
        {
            g_bt_evt_entry(nullptr);
        }
        catch (const StopRxPump&)
        {
        }
    }
    EXPECT_EQ(g_rx_submits, 0u);
    EXPECT_TRUE(g_rx_poll_matched_parked);
    EXPECT_TRUE(BtusbDetachDevice(tok2, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    g_rtl_blob.clear();
}

void TestScoAltSelectPumpAndDetachFreesBuffers()
{
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_use_sco_config = true;
    g_isoch_cfg_calls = 0u;
    g_isoch_drop_calls = 0u;
    g_last_set_iface = 0u;
    g_last_set_alt = 0xFFu;
    g_isoch_tx_seen.clear();
    g_isoch_rx_trb = 0u;
    g_isoch_rx_feed = {0x0Bu, 0x00u, 4u, 0xDEu, 0xADu, 0xBEu, 0xEFu};

    const u32 base = FramesInUse();
    EXPECT_TRUE(BtusbProbe());
    EXPECT_EQ(FramesInUse(), base + 3u); // SCO DMA pages allocated lazily on alt select

    std::vector<u8> rx_got;
    BtusbSetScoIngressHook([](void* ctx, const u8* pkt, u32 len)
                           { static_cast<std::vector<u8>*>(ctx)->assign(pkt, pkt + len); }, &rx_got);

    // Invalid alt rejected; valid alt 2 accepted asynchronously.
    EXPECT_FALSE(BtusbScoRequestAlt(7u));
    EXPECT_TRUE(BtusbScoRequestAlt(2u));

    // Queue a 24-byte SCO packet -> splits into 17 + 7 bytes at alt-2 MPS 17.
    u8 tx_pkt[24] = {0x0Bu, 0x00u, 21u};
    for (u32 i = 0u; i < 21u; ++i)
        tx_pkt[3u + i] = static_cast<u8>(0x50u + i);
    EXPECT_TRUE(BtusbSendSco(tx_pkt, sizeof(tx_pkt)));

    // Run 2 ticks of btusb-sco: tick 1 configures alt 2, submits RX & TX; tick 2 reaps RX.
    g_sco_ticks_left = 2u;
    if (g_bt_sco_entry != nullptr)
    {
        try
        {
            g_bt_sco_entry(nullptr);
        }
        catch (const StopRxPump&)
        {
        }
    }
    EXPECT_EQ(g_isoch_cfg_calls, 2u);
    EXPECT_EQ(g_last_set_iface, 1u);
    EXPECT_EQ(g_last_set_alt, 2u);
    EXPECT_EQ(BtusbStatsRead().sco_alt, 2u);
    EXPECT_EQ(FramesInUse(), base + 5u); // +2 SCO DMA pages
    EXPECT_EQ(g_isoch_tx_seen.size(), 2u);
    if (g_isoch_tx_seen.size() == 2u)
    {
        EXPECT_EQ(g_isoch_tx_seen[0].size(), 17u);
        EXPECT_EQ(g_isoch_tx_seen[1].size(), 7u);
    }
    EXPECT_EQ(rx_got.size(), 7u);
    EXPECT_EQ(BtusbStatsRead().sco_packets_rx, 1u);
    EXPECT_EQ(BtusbStatsRead().sco_packets_tx, 1u);

    BtusbSetScoIngressHook(nullptr, nullptr);
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base); // all 5 pages returned!
    EXPECT_EQ(g_bad_frees, 0u);
    g_use_sco_config = false;
}

void RunScoTicks(u32 ticks)
{
    g_sco_ticks_left = ticks;
    if (g_bt_sco_entry != nullptr)
    {
        try
        {
            g_bt_sco_entry(nullptr);
        }
        catch (const StopRxPump&)
        {
        }
    }
}

void TestScoRxHoleResetsReassembler()
{
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_use_sco_config = true;
    g_isoch_rx_feed.clear();
    g_isoch_rx_map.clear();
    g_isoch_rx_script_idx = 0u;
    g_isoch_rx_script = {
        // Case 1: partial 4/10B SCO packet + skipped TD (!done) + valid 7B packet.
        {true, xhci::kXhciCcSuccess, {0x0Bu, 0x00u, 7u, 0xAAu}},
        {false, 0u, {}},
        {true, xhci::kXhciCcSuccess, {0x0Cu, 0x00u, 4u, 0x11u, 0x22u, 0x33u, 0x44u}},
        // Case 2: partial 4/10B SCO packet + Missed Service completion + valid 7B packet.
        {true, xhci::kXhciCcSuccess, {0x0Bu, 0x00u, 7u, 0xBBu}},
        {true, xhci::kXhciCcMissedService, {}},
        {true, xhci::kXhciCcSuccess, {0x0Du, 0x00u, 4u, 0x55u, 0x66u, 0x77u, 0x88u}},
        // Case 3: split 3B + 4B packet separated by a legitimate ZLP (must NOT reset).
        {true, xhci::kXhciCcSuccess, {0x0Eu, 0x00u, 4u}},
        {true, xhci::kXhciCcSuccess, {}},
        {true, xhci::kXhciCcSuccess, {0xCAu, 0xFEu, 0xBAu, 0xBEu}},
    };

    const u32 base = FramesInUse();
    EXPECT_TRUE(BtusbProbe());

    std::vector<std::vector<u8>> rx_pkts;
    BtusbSetScoIngressHook([](void* ctx, const u8* pkt, u32 len)
                           { static_cast<std::vector<std::vector<u8>>*>(ctx)->emplace_back(pkt, pkt + len); },
                           &rx_pkts);
    EXPECT_TRUE(BtusbScoRequestAlt(2u));

    // Tick 1 configures alt 2 & submits 16 RX TDs; Tick 2 reaps TDs 0..8 via XhciIsochRetireCount.
    RunScoTicks(2u);

    const std::vector<u8> expect0 = {0x0Cu, 0x00u, 4u, 0x11u, 0x22u, 0x33u, 0x44u};
    const std::vector<u8> expect1 = {0x0Du, 0x00u, 4u, 0x55u, 0x66u, 0x77u, 0x88u};
    const std::vector<u8> expect2 = {0x0Eu, 0x00u, 4u, 0xCAu, 0xFEu, 0xBAu, 0xBEu};
    EXPECT_EQ(rx_pkts.size(), 3u);
    if (rx_pkts.size() == 3u)
    {
        EXPECT_TRUE(rx_pkts[0] == expect0);
        EXPECT_TRUE(rx_pkts[1] == expect1);
        EXPECT_TRUE(rx_pkts[2] == expect2);
    }

    BtusbSetScoIngressHook(nullptr, nullptr);
    g_isoch_rx_script.clear();
    g_isoch_rx_map.clear();
    g_isoch_rx_script_idx = 0u;
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    g_use_sco_config = false;
}

void TestScoTxLargePacketStreamsAcrossTicksOnAlt1()
{
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_use_sco_config = true;
    g_isoch_tx_seen.clear();
    g_isoch_tx_doorbells = 0u;
    g_isoch_tx_fail_after = -1;
    g_isoch_rx_feed.clear();
    g_isoch_rx_script.clear();
    g_isoch_rx_map.clear();

    const u32 base = FramesInUse();
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbScoRequestAlt(1u)); // alt 1: out_mps = 9

    const u64 tx_before = BtusbStatsRead().sco_packets_tx;
    const u64 drops_before = BtusbStatsRead().sco_tx_drops;

    // Packet 1: 160 bytes (3-byte HCI SCO hdr + 157-byte payload) -> 18 TDs at MPS 9 (> kScoInFlight=16).
    std::vector<u8> pkt1(160u, 0u);
    pkt1[0] = 0x11u;
    pkt1[1] = 0x00u;
    pkt1[2] = 157u;
    for (u32 i = 0u; i < 157u; ++i)
        pkt1[3u + i] = static_cast<u8>(i ^ 0xA5u);

    // Packet 2: 12 bytes (3-byte hdr + 9-byte payload) -> 2 TDs at MPS 9.
    std::vector<u8> pkt2(12u, 0u);
    pkt2[0] = 0x11u;
    pkt2[1] = 0x00u;
    pkt2[2] = 9u;
    for (u32 i = 0u; i < 9u; ++i)
        pkt2[3u + i] = static_cast<u8>(0x40u + i);

    EXPECT_TRUE(BtusbSendSco(pkt1.data(), static_cast<u32>(pkt1.size())));
    EXPECT_TRUE(BtusbSendSco(pkt2.data(), static_cast<u32>(pkt2.size())));

    // Tick 1 submits 16 TDs (first 144B of pkt1); Tick 2 reaps 16 & submits remaining 2 + 2 TDs; Tick 3 reaps.
    RunScoTicks(3u);

    EXPECT_EQ(BtusbStatsRead().sco_alt, 1u);
    EXPECT_EQ(BtusbStatsRead().sco_packets_tx, tx_before + 2u);
    EXPECT_EQ(BtusbStatsRead().sco_tx_drops, drops_before);
    EXPECT_TRUE(g_isoch_tx_doorbells >= 2u);
    EXPECT_EQ(g_isoch_tx_seen.size(), 20u);
    if (g_isoch_tx_seen.size() == 20u)
    {
        std::vector<u8> reasm1;
        for (size_t i = 0u; i < 18u; ++i)
        {
            EXPECT_TRUE(g_isoch_tx_seen[i].size() <= 9u);
            reasm1.insert(reasm1.end(), g_isoch_tx_seen[i].begin(), g_isoch_tx_seen[i].end());
        }
        std::vector<u8> reasm2;
        for (size_t i = 18u; i < 20u; ++i)
        {
            EXPECT_TRUE(g_isoch_tx_seen[i].size() <= 9u);
            reasm2.insert(reasm2.end(), g_isoch_tx_seen[i].begin(), g_isoch_tx_seen[i].end());
        }
        EXPECT_TRUE(reasm1 == pkt1);
        EXPECT_TRUE(reasm2 == pkt2);
    }

    // Mid-packet trb == 0: TD 0 must already have rung the doorbell (no stranded TRB),
    // remainder drops cleanly, and a subsequent packet transmits without wedging.
    g_isoch_tx_seen.clear();
    const u32 db_before_fail = g_isoch_tx_doorbells;
    g_isoch_tx_fail_after = 1; // TD 0 succeeds, TD 1 returns 0
    u8 pkt3[24] = {0x11u, 0x00u, 21u};
    EXPECT_TRUE(BtusbSendSco(pkt3, sizeof(pkt3)));
    RunScoTicks(1u);
    EXPECT_EQ(g_isoch_tx_seen.size(), 1u);
    EXPECT_EQ(g_isoch_tx_doorbells, db_before_fail + 1u);
    EXPECT_EQ(BtusbStatsRead().sco_tx_drops, drops_before + 1u);

    g_isoch_tx_fail_after = -1;
    EXPECT_TRUE(BtusbSendSco(pkt2.data(), static_cast<u32>(pkt2.size())));
    RunScoTicks(2u);
    EXPECT_EQ(BtusbStatsRead().sco_packets_tx, tx_before + 3u);

    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    g_use_sco_config = false;
}

void TestScoApplyAltFailurePreservesConcurrentRequest()
{
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_use_sco_config = true;
    g_isoch_rx_script.clear();
    g_isoch_rx_map.clear();
    g_isoch_rx_feed.clear();

    const u32 base = FramesInUse();
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbScoRequestAlt(2u));
    // While ScoApplyAlt(2) fails XhciConfigureIsochEndpoint, a concurrent caller
    // requests alt 1. The failed alt 2 must NOT overwrite g_sco_want_alt back to 0.
    g_fail_isoch_cfg_and_request_alt = 1u;

    RunScoTicks(2u);
    EXPECT_EQ(BtusbStatsRead().sco_alt, 1u);
    EXPECT_EQ(g_last_set_alt, 1u);

    g_fail_isoch_cfg_and_request_alt = 0u;
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    g_use_sco_config = false;
}

void TestHciCmdSyncEventLimitFiresProbe()
{
    const u32 base = FramesInUse();
    g_rtl_blob.assign(14u + 8u + 16u, 0u);
    std::memcpy(g_rtl_blob.data(), "Realtech", 8u);
    g_rtl_blob[12] = 1u;
    g_rtl_blob[14] = 2u;
    g_rtl_blob[16] = 16u;
    g_rtl_blob[18] = 22u;
    g_rtl_blob.push_back(0xFFu);
    g_rtl_blob.push_back(10u);
    g_rtl_blob.push_back(0x01u);
    g_rtl_blob.push_back(0x00u);
    g_rtl_blob.push_back(0x51u);
    g_rtl_blob.push_back(0x04u);
    g_rtl_blob.push_back(0xFDu);
    g_rtl_blob.push_back(0x77u);

    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    g_rtl_mode = true;
    g_rtl_timeout_on_cmd = false;
    g_rtl_spam_unrelated_events = true;
    const u32 probes_before = g_probe_fires;

    EXPECT_TRUE(BtusbProbe());
    EXPECT_FALSE(BtusbStatsRead().fw_downloaded);
    EXPECT_TRUE(g_probe_fires > probes_before);

    g_rtl_spam_unrelated_events = false;
    g_rtl_mode = false;
    g_rtl_blob.clear();
    EXPECT_TRUE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
}

void TestRefusedHostAttachStaysOfflineAndBlocksCrossAdapterHijack()
{
    const u32 base = FramesInUse();
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);

    const u32 sinks_before = g_sink_sets;
    const u32 clears_before = g_sink_clears;
    const u32 acl_before = g_acl_delivered;
    const u32 unreg_before = g_hid_unregisters;
    const u32 drops_before = g_l2cap_drops;

    // Simulate RX pumps running inside the window where BringUp has opened
    // g_gate and BtHostAttach is about to refuse btusb (e.g. btuart already
    // owns bt_host): neither ACL nor Disconnection_Complete may reach the
    // global HID/L2CAP tables belonging to the active controller.
    g_on_host_attach = []()
    {
        BtusbDeliverAclPacket(kAcl, sizeof(kAcl));
        if (g_bt_evt_entry != nullptr)
        {
            g_rx_phase = RxHarnessPhase::ParkFirstSubmit;
            g_rx_collision_token = 0u;
            g_rx_parked_trb = 0u;
            g_rx_parked_buf_phys = 0u;
            g_rx_submits = 0u;
            g_rx_poll_matched_parked = false;
            g_rx_payload = {0x05u, 0x04u, 0x00u, 0x40u, 0x00u, 0x13u}; // Disconnection_Complete(handle=0x0040)
            try
            {
                g_bt_evt_entry(nullptr);
            }
            catch (const StopRxPump&)
            {
            }
            g_rx_phase = RxHarnessPhase::Off;
        }
    };
    g_host_attach_result = false;
    const bool probed = BtusbProbe();
    g_host_attach_result = true;
    g_on_host_attach = nullptr;

    EXPECT_FALSE(probed);
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(g_sink_sets, sinks_before);
    EXPECT_EQ(g_sink_clears, clears_before);
    EXPECT_EQ(g_acl_delivered, acl_before);
    EXPECT_EQ(g_hid_unregisters, unreg_before);
    EXPECT_EQ(g_l2cap_drops, drops_before);

    // Direct ACL delivery after a refused probe must also drop without touching HID.
    BtusbDeliverAclPacket(kAcl, sizeof(kAcl));
    EXPECT_EQ(g_acl_delivered, acl_before);

    // Reclaim quarantined DMA buffers from the refused bring-up.
    EXPECT_FALSE(BtusbDetachDevice(tok, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_bad_frees, 0u);
}

// The adapter is unplugged while the probe retires its binding: the gate is
// closed already, the quarantine entry is not written yet. The detach has to
// wait for that entry, or nobody ever hears that the DMA pages are free.
void DetachDuringRetirement(u64 retired)
{
    g_park_retire.store(true);
    g_release_retire.store(false);
    std::thread prober([] { (void)BtusbProbe(); });
    EXPECT_TRUE(WaitForFlag(g_in_retire));

    std::atomic<bool> detached{false};
    std::thread unplug(
        [&]
        {
            (void)BtusbDetachDevice(retired, /*dma_released=*/true);
            detached.store(true);
        });
    EXPECT_FALSE(WaitForFlag(detached, 200));
    EXPECT_FALSE(BtusbDetachDevice(retired + 77u, /*dma_released=*/true)); // another device does not wait
    g_release_retire.store(true);
    prober.join();
    unplug.join();
}

void TestUnplugDuringRetirementReleasesTheBuffers()
{
    const u32 base = FramesInUse();

    // The host stack refuses the new adapter.
    const u64 refused = g_token.load() + 1u;
    g_token.store(refused);
    g_host_attach_result = false;
    DetachDuringRetirement(refused);
    g_host_attach_result = true;
    EXPECT_EQ(FramesInUse(), base);

    // The adapter was reset under its binding.
    const u64 stale = g_token.load() + 1u;
    g_token.store(stale);
    EXPECT_TRUE(BtusbProbe());
    const u64 live = stale + 1u;
    g_token.store(live);
    DetachDuringRetirement(stale);
    EXPECT_TRUE(BtusbDetachDevice(live, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_bad_frees, 0u);
}

void TestDetachUnderInFlightTxDoesNotDeadlock()
{
    const u32 base = FramesInUse();
    const u64 tok = g_token.load() + 1u;
    g_token.store(tok);
    EXPECT_TRUE(BtusbProbe());
    EXPECT_EQ(FramesInUse(), base + 3u);

    // Seed a pending bulk-OUT TRB so the next BtusbSendAcl parks inside
    // XhciBulkPollByToken while holding g_gate.
    g_complete_submits = false;
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    g_complete_submits = true;

    const u32 diag_before = g_diag_unregistered;
    g_block_poll.store(true, std::memory_order_release);
    g_in_poll.store(false, std::memory_order_release);
    g_in_host_detach.store(false, std::memory_order_release);
    g_detach_lock_host_mu.store(true, std::memory_order_release);

    // Simulate a bt_host TX thread holding bt_host::g_mu across BtusbSendAcl.
    std::thread tx(
        [&]()
        {
            std::lock_guard<std::mutex> lk(g_fake_host_mu);
            (void)BtusbSendAcl(kAcl, sizeof(kAcl));
        });
    EXPECT_TRUE(WaitForFlag(g_in_poll));

    // Concurrent USB detach holds g_life_mutex, times out drain, arms deferred
    // reclaim, and calls BtHostDetach (which blocks on g_fake_host_mu).
    bool detached = false;
    std::thread detacher([&]() { detached = BtusbDetachDevice(tok, /*dma_released=*/true); });
    EXPECT_TRUE(WaitForFlag(g_in_host_detach));

    // Release TX: exiting g_gate triggers MaybeReapDeferredOnGateExit while
    // holding g_fake_host_mu. Try-locking g_life_mutex avoids ABBA deadlock and
    // BtusbDetachDevice reaps the retired buffers immediately after BtHostDetach.
    g_block_poll.store(false, std::memory_order_release);
    tx.join();
    detacher.join();
    g_detach_lock_host_mu.store(false, std::memory_order_release);

    EXPECT_TRUE(detached);
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), base);
    EXPECT_EQ(g_diag_unregistered, diag_before + 1u);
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
    TestLockFreeDetachDoesNotBlockDuringBringUp();
    TestRealtekEpatchDownloadAndEvtHandoffTrb();
    TestScoAltSelectPumpAndDetachFreesBuffers();
    TestScoRxHoleResetsReassembler();
    TestScoTxLargePacketStreamsAcrossTicksOnAlt1();
    TestScoApplyAltFailurePreservesConcurrentRequest();
    TestHciCmdSyncEventLimitFiresProbe();
    TestRefusedHostAttachStaysOfflineAndBlocksCrossAdapterHijack();
    TestDetachUnderInFlightTxDoesNotDeadlock();
    TestUnplugDuringRetirementReleasesTheBuffers();
    return duetos_host_test::finish_main("btusb_lifecycle_w3sc2");
}
