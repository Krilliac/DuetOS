// Hosted regression test for the USB Ethernet class drivers (deep-pass
// wave 3, lane w3c-4). Real code under test:
//   kernel/drivers/usb/cdc_ecm.cpp, rndis.cpp, usb_net.h
// driven through the public CdcEcmProbe / RndisProbe entry points and
// the TX callback each driver hands NetStackBindInterfaceOwned. The
// xHCI, mm, net and sched surfaces below are recording fakes.
//
//   B29  each driver binds the highest free net-stack slot (never slot
//        0, never a slot another NIC holds) and backs out when no slot
//        can be bound
//   B30  a bulk-OUT that times out keeps owning the TX buffer: later
//        frames are dropped without a new submit until it completes
//   B31  RNDIS INITIALIZE advertises the 2 KiB RX buffer actually
//        posted; TX is capped by the device's MaxTransferSize, and a
//        device max below the 44-byte header admits no frame at all
//   B47  CDC-ECM sends SET_ETHERNET_PACKET_FILTER to the comm interface
//        the CDC Union descriptor names
//   B48  a half-allocated rx/tx DMA pair is freed on failure
//   L15  a timed-out or failed bulk-OUT is reclaimed (XhciEndpointRecover)
//        and the next frame goes out; only a failed reclaim of a still-
//        queued TRB keeps the buffer, retried on the next send
//   S11  (lane w3s-c2) each driver is bound to the xHCI device token it
//        brought up: once the slot names another device, TX fails closed
//        without a submit; the detach callback for that exact token takes
//        the driver offline, unbinds the stack interface, frees its DMA
//        pair (or quarantines it when the controller kept the slot) and a
//        re-probe binds the new device; an unbind whose drain timed out is
//        retried before anything new is bound; a worker stuck inside the
//        gate past the drain bound leaves its buffers quarantined, and no
//        probe rebinds until it has left
//
// Driver state is file-local and latches "online", so the scenarios run
// in a fixed order: failing bring-ups first, then the one successful
// bring-up per driver, then TX. The tiny-MaxTransferSize RNDIS case
// needs its own bring-up and runs as a separate ctest entry
// (argv[1] == "rndis-small-max").

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_class_gate.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/stack.h"
#include "sched/sched.h"

#include <array>
#include <atomic>
#include <chrono>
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

// ---- mm: a small frame pool with an injectable allocation failure ----
constexpr u32 kPoolFrames = 32;
constexpr duetos::mm::PhysAddr kPoolBase = 0x100000;
alignas(16) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_frame_used{};
u32 g_alloc_calls = 0;
u32 g_fail_alloc_call = 0; // 1-based AllocateFrame call that fails; 0 = none
std::vector<duetos::mm::PhysAddr> g_freed;

u32 FramesInUse()
{
    u32 n = 0;
    for (bool used : g_frame_used)
        n += used ? 1u : 0u;
    return n;
}

// ---- net: slot table + recorded binds ----
std::array<bool, duetos::net::kMaxNetInterfaces> g_bound{};
bool g_refuse_all_binds = false;
bool g_fail_sched_create = false;
struct BindRecord
{
    u32 slot;
    duetos::net::NetTxContextFn tx;
    duetos::net::NetInterfaceBinding binding;
};
std::vector<BindRecord> g_binds;
u64 g_next_generation = 1;
std::vector<duetos::net::NetInterfaceBinding> g_unbinds;
duetos::net::NetInterfaceUnbindResult g_unbind_result = duetos::net::NetInterfaceUnbindResult::Unbound;
std::atomic<u32> g_active_tx_pins{0};
std::atomic<u32> g_unbind_while_tx_pinned{0};
std::atomic<bool> g_park_is_alive{false};
std::atomic<bool> g_park_control{false}; // the next control-IN waits for g_release_control
std::atomic<bool> g_in_control{false};
std::atomic<bool> g_release_control{false};
std::atomic<bool> g_in_is_alive{false};
std::atomic<bool> g_release_is_alive{false};
thread_local bool g_in_rx_harness = false;

struct RxHarnessScope
{
    RxHarnessScope() { g_in_rx_harness = true; }
    ~RxHarnessScope() { g_in_rx_harness = false; }
};

struct ActiveTxPinGuard
{
    ActiveTxPinGuard() { g_active_tx_pins.fetch_add(1u, std::memory_order_acq_rel); }
    ~ActiveTxPinGuard() { g_active_tx_pins.fetch_sub(1u, std::memory_order_acq_rel); }
};

// ---- xhci: the fake device ----
enum class Device
{
    None,
    CdcEcm,
    Rndis,
};
Device g_device = Device::None;
std::vector<u8> g_config;      // configuration descriptor served for GET_DESCRIPTOR(Config)
u32 g_rndis_dev_max_xfer = 0;  // INITIALIZE_CMPLT MaxTransferSize
u32 g_rndis_init_host_max = 0; // MaxTransferSize the host advertised in INITIALIZE_MSG
std::vector<u8> g_rndis_reply; // pending GET_ENCAPSULATED_RESPONSE payload

struct ControlOutRecord
{
    u8 bm_request_type;
    u8 b_request;
    u16 w_value;
    u16 w_index;
};
std::vector<ControlOutRecord> g_control_out;

struct BulkSubmitRecord
{
    u64 buf_phys;
    u32 len;
    u64 trb;
    std::vector<u8> bytes; // buffer contents at submit time
};
std::vector<BulkSubmitRecord> g_bulk_submits;
u64 g_next_trb = 0x9000;
bool g_complete_new_submits = false;   // fake controller completes each new TRB at once
std::vector<u64> g_completed_trbs;     // TRBs whose completion the next poll will report
std::atomic<bool> g_block_poll{false}; // XhciBulkPoll parks its caller while set
std::atomic<bool> g_in_poll{false};    // a caller is parked in XhciBulkPoll
bool g_block_poll_fallthrough = false; // after unparking, fall through to completion check
u32 g_polls_with_zero_timeout = 0;
bool g_fail_completions = false; // completed TRBs report an error code (stall)
bool g_recover_ok = false;       // XhciEndpointRecover result
duetos::drivers::usb::xhci::XhciEndpointRecoverResult g_recover_result{};
bool g_control_out_ok = true;
std::vector<u64> g_recovered; // stuck TRBs handed to XhciEndpointRecover

constexpr u8 kSlot = 1;
// xhci::XhciDeviceToken of the device the fake slot names right now.
u64 g_device_token = duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 1);
// When non-zero, simulates another controller owning the same global slot_id
// while our bound device stays alive on its own unique token.
u64 g_slot_lookup_override = 0;
const u8 kMac[6] = {0x02, 0x00, 0x00, 0xAA, 0xBB, 0xCC};

// Controlled RX pump harness (captures the real RxPollEntry from SchedCreate
// and drives parked RX TRBs across an equal-slot collision).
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
duetos::sched::TaskEntry g_cdc_rx_entry = nullptr;
duetos::sched::TaskEntry g_rndis_rx_entry = nullptr;
RxHarnessPhase g_rx_phase = RxHarnessPhase::Off;
u64 g_rx_collision_token = 0;
u64 g_rx_parked_trb = 0;
u64 g_rx_parked_buf_phys = 0;
u32 g_rx_submits = 0;
bool g_rx_poll_matched_parked = false;
u32 g_rx_injected = 0;
std::vector<u8> g_rx_payload;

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

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

u32 LoadLe32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

// Answer one RNDIS control message the way a compliant device would.
void RndisDeviceHandle(const u8* msg, u16 len)
{
    if (len < 12)
        return;
    const u32 type = LoadLe32(msg);
    const u32 request_id = LoadLe32(msg + 8);
    g_rndis_reply.clear();
    if (type == 0x00000002u && len >= 24) // INITIALIZE_MSG
    {
        g_rndis_init_host_max = LoadLe32(msg + 20);
        g_rndis_reply.assign(52, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000002u);
        StoreLe32(&g_rndis_reply[4], 52);
        StoreLe32(&g_rndis_reply[8], request_id);
        StoreLe32(&g_rndis_reply[16], 1); // MajorVersion
        StoreLe32(&g_rndis_reply[32], 1); // MaxPacketsPerTransfer
        StoreLe32(&g_rndis_reply[36], g_rndis_dev_max_xfer);
    }
    else if (type == 0x00000005u) // SET_MSG
    {
        g_rndis_reply.assign(16, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000005u);
        StoreLe32(&g_rndis_reply[4], 16);
        StoreLe32(&g_rndis_reply[8], request_id);
    }
    else if (type == 0x00000004u) // QUERY_MSG (permanent address)
    {
        g_rndis_reply.assign(30, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000004u);
        StoreLe32(&g_rndis_reply[4], 30);
        StoreLe32(&g_rndis_reply[8], request_id);
        StoreLe32(&g_rndis_reply[16], 6);  // InformationBufferLength
        StoreLe32(&g_rndis_reply[20], 16); // InformationBufferOffset (from RequestID)
        for (u32 i = 0; i < 6; ++i)
            g_rndis_reply[24 + i] = kMac[i];
    }
}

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
        if (!g_frame_used[i])
        {
            g_frame_used[i] = true;
            g_frames[i].fill(0);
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
    g_freed.push_back(frame);
    if (frame >= kPoolBase && frame < kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        g_frame_used[(frame - kPoolBase) / 0x1000] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBase || phys >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        return nullptr;
    return g_frames[(phys - kPoolBase) / 0x1000].data();
}
} // namespace duetos::mm

namespace duetos::net
{
void NetStackInjectRx(u32, const void*, u64) {}
bool InterfaceIsBound(u32 iface_index)
{
    return iface_index < g_bound.size() && g_bound[iface_index];
}
bool NetStackBindInterfaceOwned(u32 iface_index, MacAddress, Ipv4Address, NetTxContextFn tx, void*,
                                NetInterfaceBinding* out_binding)
{
    if (g_refuse_all_binds || iface_index >= g_bound.size() || g_bound[iface_index] || out_binding == nullptr)
        return false;
    g_bound[iface_index] = true;
    *out_binding = NetInterfaceBinding{iface_index, g_next_generation++};
    g_binds.push_back(BindRecord{iface_index, tx, *out_binding});
    return true;
}
NetInterfaceUnbindResult NetStackUnbindInterface(NetInterfaceBinding binding, u64)
{
    g_unbinds.push_back(binding);
    if (g_active_tx_pins.load(std::memory_order_acquire) > 0u)
    {
        g_unbind_while_tx_pinned.fetch_add(1u, std::memory_order_acq_rel);
        return NetInterfaceUnbindResult::DrainTimedOut;
    }
    if (g_unbind_result == NetInterfaceUnbindResult::Unbound && binding.iface_index < g_bound.size())
        g_bound[binding.iface_index] = false;
    return g_unbind_result;
}
void NetStackInjectRx(NetInterfaceBinding, const void*, u64)
{
    ++g_rx_injected;
}
bool DhcpStart(u32)
{
    return true;
}
} // namespace duetos::net

namespace duetos::sched
{
// Capture the real RX poll task entrypoints without spawning background loops.
TaskCreateResult SchedCreate(TaskEntry fn, void*, const char* name, TaskPriority)
{
    if (g_fail_sched_create)
        return TaskCreateResult{false, 0};
    if (name != nullptr && std::strcmp(name, "cdc-ecm-rx") == 0)
        g_cdc_rx_entry = fn;
    else if (name != nullptr && std::strcmp(name, "rndis-rx") == 0)
        g_rndis_rx_entry = fn;
    return TaskCreateResult{true, 1};
}
void SchedSleepTicks(u64)
{
    if (!g_in_rx_harness)
        return;
    if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit && g_rx_parked_trb != 0)
    {
        // Step 1 parked a bulk-IN TRB; now introduce the equal-slot collision
        // and stage the RX payload into the parked DMA buffer for step 2.
        g_slot_lookup_override = g_rx_collision_token;
        void* virt = duetos::mm::PhysToVirt(g_rx_parked_buf_phys);
        if (virt != nullptr && !g_rx_payload.empty())
            std::memcpy(virt, g_rx_payload.data(), g_rx_payload.size());
        g_rx_phase = RxHarnessPhase::CompleteParked;
    }
    else if (g_rx_phase == RxHarnessPhase::StopNext)
    {
        g_rx_phase = RxHarnessPhase::Off;
        throw StopRxPump{};
    }
    else if (g_rx_phase == RxHarnessPhase::CompleteParked)
    {
        // Gate entry failed under collision instead of resuming the parked TRB.
        g_rx_phase = RxHarnessPhase::Off;
        throw StopRxPump{};
    }
}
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
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::drivers::usb::xhci
{
u64 XhciDeviceToken(u8 slot_id)
{
    if (g_device == Device::None || slot_id != kSlot)
        return 0;
    return g_slot_lookup_override != 0 ? g_slot_lookup_override : g_device_token;
}
bool XhciControlInActual(u8, u8 bmRequestType, u8 bRequest, u16 wValue, u16, void* buf, u16 len, u16* out_actual)
{
    if (g_park_control.exchange(false, std::memory_order_acq_rel))
    {
        g_in_control.store(true, std::memory_order_release);
        while (!g_release_control.load(std::memory_order_acquire))
            std::this_thread::yield();
    }
    auto* out = static_cast<u8*>(buf);
    std::vector<u8> reply;
    if (bmRequestType == 0x80 && bRequest == 0x06 && (wValue >> 8) == 0x02)
    {
        reply = g_config;
    }
    else if (bmRequestType == 0x80 && bRequest == 0x06 && (wValue >> 8) == 0x03)
    {
        // iMACAddress: 12 ASCII-hex chars as UTF-16LE.
        static const char kHex[] = "0123456789ABCDEF";
        reply.assign(26, 0);
        reply[0] = 26;
        reply[1] = 0x03;
        for (u32 i = 0; i < 6; ++i)
        {
            reply[2 + (i * 2 + 0) * 2] = static_cast<u8>(kHex[kMac[i] >> 4]);
            reply[2 + (i * 2 + 1) * 2] = static_cast<u8>(kHex[kMac[i] & 0xF]);
        }
    }
    else if (bmRequestType == 0xA1 && bRequest == 0x01)
    {
        reply = g_rndis_reply;
    }
    const u32 n = reply.size() < len ? static_cast<u32>(reply.size()) : len;
    for (u32 i = 0; i < len; ++i)
        out[i] = i < n ? reply[i] : 0;
    if (out_actual != nullptr)
        *out_actual = static_cast<u16>(n);
    return true;
}
bool XhciControlIn(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    return XhciControlInActual(slot_id, bmRequestType, bRequest, wValue, wIndex, buf, len, nullptr);
}
bool XhciControlOut(u8, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len)
{
    g_control_out.push_back(ControlOutRecord{bmRequestType, bRequest, wValue, wIndex});
    if (bmRequestType == 0x21 && bRequest == 0x00 && buf != nullptr)
        RndisDeviceHandle(static_cast<const u8*>(buf), len);
    return g_control_out_ok;
}
bool XhciConfigureBulkEndpoint(u8, u8, u16)
{
    return true;
}
u64 XhciBulkSubmit(u8, u8, u64 buf_phys, u32 len)
{
    const auto* virt = static_cast<const u8*>(duetos::mm::PhysToVirt(buf_phys));
    const u64 trb = g_next_trb;
    g_next_trb += 0x10;
    BulkSubmitRecord rec{buf_phys, len, trb, {}};
    if (virt != nullptr)
        rec.bytes.assign(virt, virt + len);
    g_bulk_submits.push_back(rec);
    if (g_complete_new_submits)
        g_completed_trbs.push_back(trb);
    return trb;
}
// Reports a completion only for TRBs the fake controller has finished;
// a timeout returns false WITHOUT writing out_bytes, like the real one.
bool XhciBulkPoll(u8, u8, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (g_block_poll.load())
    {
        g_in_poll.store(true);
        while (g_block_poll.load())
            std::this_thread::yield();
        g_in_poll.store(false);
        if (!g_block_poll_fallthrough)
            return false;
    }
    if (timeout_us == 0)
        ++g_polls_with_zero_timeout;
    if (g_rx_phase == RxHarnessPhase::ParkFirstSubmit && trb_phys == g_rx_parked_trb)
        return false; // time out cleanly leaving pending_trb parked
    if (g_rx_phase == RxHarnessPhase::CompleteParked && trb_phys == g_rx_parked_trb)
    {
        g_rx_poll_matched_parked = true;
        if (out_bytes != nullptr)
            *out_bytes = static_cast<u32>(g_rx_payload.size());
        g_rx_phase = RxHarnessPhase::StopNext;
        return true;
    }
    for (size_t i = 0; i < g_completed_trbs.size(); ++i)
    {
        if (g_completed_trbs[i] != trb_phys)
            continue;
        g_completed_trbs.erase(g_completed_trbs.begin() + static_cast<long>(i));
        u32 len = 0;
        for (const BulkSubmitRecord& rec : g_bulk_submits)
        {
            if (rec.trb == trb_phys)
                len = rec.len;
        }
        if (out_bytes != nullptr)
            *out_bytes = g_fail_completions ? 0u : len;
        return !g_fail_completions;
    }
    return false;
}
// Records the reclaim; a successful one means the controller dropped the TD.
bool XhciEndpointRecover(u8, u8, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    if (out != nullptr)
        *out = g_recover_result;
    g_recovered.push_back(stuck_trb);
    return g_recover_ok;
}
u8 XhciFindDeviceByClass(u8 cls, u8 subclass)
{
    return (g_device == Device::CdcEcm && cls == 0x02 && subclass == 0x06) ? kSlot : 0;
}
u32 XhciEnumerateDevices(u8* out, u32 max)
{
    // CDC-ECM is found by class above; only RNDIS walks the device list.
    if (g_device != Device::Rndis || max == 0)
        return 0;
    out[0] = kSlot;
    return 1;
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
    return g_device != Device::None && device_token != 0 && device_token == g_device_token;
}
u8 XhciDeviceSlotId(u64 device_token)
{
    return XhciDeviceIsAlive(device_token) ? kSlot : 0;
}
bool XhciDeviceAllows64BitDma(u64)
{
    return true;
}
u64 XhciFindDeviceTokenByClass(u8 cls, u8 subclass)
{
    return (g_device == Device::CdcEcm && cls == 0x02 && subclass == 0x06) ? g_device_token : 0;
}
u32 XhciEnumerateDeviceTokens(u64* out, u32 max)
{
    if (g_device != Device::Rndis || max == 0 || out == nullptr)
        return 0;
    out[0] = g_device_token;
    return 1;
}
bool XhciControlInActualByToken(u64 device_token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf,
                                u16 len, u16* out_actual)
{
    if (!XhciDeviceIsAlive(device_token))
        return false;
    return XhciControlInActual(kSlot, bmRequestType, bRequest, wValue, wIndex, buf, len, out_actual);
}
bool XhciControlInByToken(u64 device_token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    return XhciControlInActualByToken(device_token, bmRequestType, bRequest, wValue, wIndex, buf, len, nullptr);
}
bool XhciControlOutByToken(u64 device_token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf,
                           u16 len)
{
    if (!XhciDeviceIsAlive(device_token))
        return false;
    return XhciControlOut(kSlot, bmRequestType, bRequest, wValue, wIndex, buf, len);
}
bool XhciConfigureBulkEndpointByToken(u64 device_token, u8 ep_addr, u16 max_packet_size)
{
    if (!XhciDeviceIsAlive(device_token))
        return false;
    return XhciConfigureBulkEndpoint(kSlot, ep_addr, max_packet_size);
}
u64 XhciBulkSubmitByToken(u64 device_token, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (!XhciDeviceIsAlive(device_token))
        return 0;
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
    return XhciBulkSubmit(kSlot, ep_addr, buf_phys, len);
}
bool XhciBulkPollByToken(u64 device_token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (!XhciDeviceIsAlive(device_token))
        return false;
    return XhciBulkPoll(kSlot, ep_addr, trb_phys, out_bytes, timeout_us);
}
bool XhciEndpointRecoverByToken(u64 device_token, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    if (!XhciDeviceIsAlive(device_token))
        return false;
    return XhciEndpointRecover(kSlot, ep_addr, stuck_trb, out);
}
} // namespace duetos::drivers::usb::xhci

namespace
{

using namespace duetos::drivers::usb;

duetos::net::NetTxContextFn g_cdc_tx = nullptr;
u32 g_cdc_slot = 0;
duetos::net::NetTxContextFn g_rndis_tx = nullptr;
u64 g_rndis_token = 0;

void ResetFakes(Device device)
{
    g_device = device;
    g_alloc_calls = 0;
    g_fail_alloc_call = 0;
    g_freed.clear();
    g_control_out.clear();
    g_bulk_submits.clear();
    g_completed_trbs.clear();
    g_complete_new_submits = false;
    g_block_poll_fallthrough = false;
    g_polls_with_zero_timeout = 0;
    g_refuse_all_binds = false;
    g_fail_sched_create = false;
    g_fail_completions = false;
    g_recover_ok = false;
    g_recover_result = {};
    g_control_out_ok = true;
    g_slot_lookup_override = 0;
    g_active_tx_pins.store(0u, std::memory_order_release);
    g_unbind_while_tx_pinned.store(0u, std::memory_order_release);
    g_park_is_alive.store(false, std::memory_order_release);
    g_in_is_alive.store(false, std::memory_order_release);
    g_release_is_alive.store(false, std::memory_order_release);
    g_recovered.clear();
}

// Comm interface 5 (Union names it as data interface 1's controller),
// so the old "data iface - 1" guess (0) is wrong for this device.
std::vector<u8> CdcEcmConfig()
{
    std::vector<u8> c = {
        9,  0x02, 0,    0,    2,    1,    0,    0x80, 50,                  // configuration (wTotalLength patched below)
        9,  0x04, 5,    0,    0,    0x02, 0x06, 0,    0,                   // comm iface 5: CDC / ECM
        5,  0x24, 0x06, 5,    1,                                           // Union: control 5, subordinate 1
        13, 0x24, 0x0F, 4,    0,    0,    0,    0,    0xEA, 0x05, 0, 0, 0, // Ethernet functional, iMACAddress = 4
        9,  0x04, 1,    0,    0,    0x0A, 0,    0,    0,                   // data iface 1 alt 0
        9,  0x04, 1,    1,    2,    0x0A, 0,    0,    0,                   // data iface 1 alt 1
        7,  0x05, 0x81, 0x02, 0x00, 0x02, 0,                               // bulk IN
        7,  0x05, 0x02, 0x02, 0x00, 0x02, 0,                               // bulk OUT
    };
    c[2] = static_cast<u8>(c.size());
    c[3] = static_cast<u8>(c.size() >> 8);
    return c;
}

std::vector<u8> RndisConfig()
{
    std::vector<u8> c = {
        9, 0x02, 0,    0,    2,    1,    0,    0x80, 50, // configuration
        9, 0x04, 0,    0,    1,    0x02, 0x02, 0xFF, 0,  // comm iface 0: RNDIS
        9, 0x04, 1,    0,    2,    0x0A, 0,    0,    0,  // data iface 1
        7, 0x05, 0x81, 0x02, 0x00, 0x02, 0,              // bulk IN
        7, 0x05, 0x02, 0x02, 0x00, 0x02, 0,              // bulk OUT
    };
    c[2] = static_cast<u8>(c.size());
    c[3] = static_cast<u8>(c.size() >> 8);
    return c;
}

std::vector<u8> Frame(u8 fill, u32 len)
{
    return std::vector<u8>(len, fill);
}

// L15 r7 B3: BringUp() must spawn the RX/deferred-unbind worker BEFORE binding
// a network interface and fail closed (freeing DMA frames with 0 binds) if
// SchedCreate fails, so TX-deferred net_unbind_pending can never be stranded.
void TestFailedRxTaskSpawnRefusesBind()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_fail_sched_create = true;
    EXPECT_FALSE(CdcEcmProbe());
    EXPECT_FALSE(CdcEcmStatsRead().online);
    EXPECT_TRUE(g_binds.empty());
    EXPECT_EQ(FramesInUse(), 0u);

    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = 4096u;
    g_fail_sched_create = true;
    EXPECT_FALSE(RndisProbe());
    EXPECT_FALSE(RndisStatsRead().online);
    EXPECT_TRUE(g_binds.empty());
    EXPECT_EQ(FramesInUse(), 0u);
    g_fail_sched_create = false;
}

void TestCdcFreesHalfAllocatedDmaPair()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_fail_alloc_call = 3; // 1 = config descriptor, 2 = rx, 3 = tx
    EXPECT_FALSE(CdcEcmProbe());
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_freed.size(), 2u); // the config frame and the orphaned rx frame
    EXPECT_TRUE(g_binds.empty());
}

void TestCdcBindFailureBacksOut()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_refuse_all_binds = true;
    EXPECT_FALSE(CdcEcmProbe());
    EXPECT_FALSE(CdcEcmStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u);
}

void TestCdcBindsFreeSlotAndUsesUnionCommIface()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_bound[3] = true; // another NIC already holds the top slot
    EXPECT_TRUE(CdcEcmProbe());
    EXPECT_EQ(g_binds.size(), 1u);
    if (g_binds.empty())
        return;
    EXPECT_EQ(g_binds.back().slot, 2u);
    g_cdc_slot = g_binds.back().slot;
    g_cdc_tx = g_binds.back().tx;
    u32 filter_requests = 0;
    for (const ControlOutRecord& r : g_control_out)
    {
        if (r.bm_request_type != 0x21 || r.b_request != 0x43)
            continue;
        ++filter_requests;
        EXPECT_EQ(r.w_index, 5u);
    }
    EXPECT_EQ(filter_requests, 1u);
    EXPECT_EQ(FramesInUse(), 2u); // rx + tx
}

void TestCdcTxKeepsTimedOutBufferOwned()
{
    ResetFakes(Device::CdcEcm);
    EXPECT_TRUE(g_cdc_tx != nullptr);
    if (g_cdc_tx == nullptr)
        return;
    const std::vector<u8> a = Frame(0x11, 60);
    const std::vector<u8> b = Frame(0x22, 60);
    const std::vector<u8> c = Frame(0x33, 60);
    // Frame A's bulk-OUT times out: the TRB stays queued.
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (g_bulk_submits.size() != 1)
        return;
    const BulkSubmitRecord first = g_bulk_submits[0];
    // Frame B: A is still outstanding, so B is dropped without a submit
    // and without touching the buffer the controller may still read.
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    EXPECT_EQ(g_polls_with_zero_timeout, 1u); // a non-blocking reap of A
    const auto* tx_buf = static_cast<const u8*>(duetos::mm::PhysToVirt(first.buf_phys));
    EXPECT_TRUE(tx_buf != nullptr && tx_buf[0] == 0x11);
    // A completes; frame C goes out normally.
    g_completed_trbs.push_back(first.trb);
    g_complete_new_submits = true;
    EXPECT_TRUE(g_cdc_tx(nullptr, g_cdc_slot, c.data(), c.size()));
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    if (g_bulk_submits.size() == 2)
        EXPECT_EQ(g_bulk_submits[1].bytes[0], 0x33u);
}

// L15 (bulk-out-timeout-no-reclaim): a timed-out or failed bulk-OUT is
// reclaimed (XhciEndpointRecover) and its frame dropped, so the next frame
// goes out at once instead of TX staying paused. Only a failed reclaim of a
// still-queued TRB keeps the buffer, and the next send retries the reclaim.
// `tx` is the driver's TX callback, `slot` its net slot, `payload_at` the
// payload offset in the TX buffer.
template <typename TxFn> void CheckTxReclaim(TxFn tx, u32 slot, u32 payload_at)
{
    const std::vector<u8> a = Frame(0x51, 60);
    const std::vector<u8> b = Frame(0x52, 60);
    const std::vector<u8> c = Frame(0x53, 60);
    const std::vector<u8> d = Frame(0x54, 60);
    const std::vector<u8> e = Frame(0x55, 60);
    // A times out; the reclaim succeeds; B is submitted right away.
    g_recover_ok = true;
    EXPECT_FALSE(tx(nullptr, slot, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    EXPECT_EQ(g_recovered.size(), 1u);
    if (g_bulk_submits.size() != 1 || g_recovered.size() != 1)
        return;
    EXPECT_EQ(g_recovered[0], g_bulk_submits[0].trb);
    EXPECT_FALSE(tx(nullptr, slot, b.data(), b.size())); // B times out too (no completion), reclaimed
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    if (g_bulk_submits.size() == 2)
        EXPECT_EQ(g_bulk_submits[1].bytes[payload_at], 0x52u);
    // C times out and its reclaim fails: TX keeps the buffer; D is dropped
    // without a submit after one more reclaim attempt of C's TRB.
    g_recover_ok = false;
    EXPECT_FALSE(tx(nullptr, slot, c.data(), c.size()));
    EXPECT_EQ(g_bulk_submits.size(), 3u);
    const u64 c_trb = g_bulk_submits.back().trb;
    const size_t recovers = g_recovered.size();
    EXPECT_FALSE(tx(nullptr, slot, d.data(), d.size()));
    EXPECT_EQ(g_bulk_submits.size(), 3u);
    EXPECT_EQ(g_recovered.size(), recovers + 1);
    if (g_recovered.size() == recovers + 1)
        EXPECT_EQ(g_recovered.back(), c_trb);
    // The reclaim works now (or the TRB's event was evicted): E goes out.
    g_recover_ok = true;
    g_complete_new_submits = true;
    EXPECT_TRUE(tx(nullptr, slot, e.data(), e.size()));
    EXPECT_EQ(g_bulk_submits.size(), 4u);
    // A stalled (error) completion whose reclaim FAILS leaves the endpoint
    // Halted: the next frame must NOT be submitted until recovery succeeds.
    g_fail_completions = true;
    g_recover_ok = false;
    const size_t before = g_recovered.size();
    const size_t submits_before_stall = g_bulk_submits.size();
    EXPECT_FALSE(tx(nullptr, slot, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_stall + 1u);
    EXPECT_EQ(g_recovered.size(), before + 1u);
    // While recovery still fails, B is rejected without submitting a new TRB.
    g_fail_completions = false;
    EXPECT_FALSE(tx(nullptr, slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_stall + 1u);
    EXPECT_EQ(g_recovered.size(), before + 2u);
    // Once recovery succeeds, B goes out cleanly.
    g_recover_ok = true;
    EXPECT_TRUE(tx(nullptr, slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_stall + 2u);

    // Delayed error completion arriving for a timed-out TRB must NOT bypass
    // XhciEndpointRecover on the next TX call.
    g_complete_new_submits = false;
    g_recover_ok = false;
    const size_t submits_before_delayed = g_bulk_submits.size();
    EXPECT_FALSE(tx(nullptr, slot, c.data(), c.size())); // times out, recover fails
    const u64 delayed_trb = g_bulk_submits.back().trb;
    // Delayed error completion arrives for delayed_trb while recover still fails.
    g_completed_trbs.push_back(delayed_trb);
    g_fail_completions = true;
    const size_t rec_before_delayed = g_recovered.size();
    EXPECT_FALSE(tx(nullptr, slot, d.data(), d.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_delayed + 1u); // no new submit!
    EXPECT_EQ(g_recovered.size(), rec_before_delayed + 1u);        // recovery attempted!
    // Once recovery succeeds, TX resumes cleanly.
    g_fail_completions = false;
    g_recover_ok = true;
    g_complete_new_submits = true;
    EXPECT_TRUE(tx(nullptr, slot, e.data(), e.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_delayed + 2u);

    // Halted endpoint where CLEAR_FEATURE(ENDPOINT_HALT) failed must hold off
    // TX until the device halt is actually cleared.
    g_fail_completions = true;
    g_recover_ok = true;
    g_recover_result = {true, false, 0};
    g_control_out_ok = false;
    const size_t submits_before_halt = g_bulk_submits.size();
    EXPECT_FALSE(tx(nullptr, slot, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_halt + 1u);
    g_fail_completions = false;
    g_recover_result = {};
    // CLEAR_FEATURE still fails: B must not submit.
    EXPECT_FALSE(tx(nullptr, slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_halt + 1u);
    // CLEAR_FEATURE succeeds: B goes out cleanly.
    g_control_out_ok = true;
    EXPECT_TRUE(tx(nullptr, slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), submits_before_halt + 2u);
}

void TestCdcTxTimeoutReclaimed()
{
    ResetFakes(Device::CdcEcm);
    EXPECT_TRUE(g_cdc_tx != nullptr);
    if (g_cdc_tx != nullptr)
        CheckTxReclaim(g_cdc_tx, g_cdc_slot, 0);
}

} // namespace

namespace
{

constexpr u32 kRndisHeader = 44;
constexpr u32 kRndisDeviceMax = 1000;

void TestRndisFreesHalfAllocatedDmaPair()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    const u32 before = FramesInUse();
    const size_t binds_before = g_binds.size();
    g_fail_alloc_call = 3; // 1 = config descriptor, 2 = rx, 3 = tx
    EXPECT_FALSE(RndisProbe());
    EXPECT_EQ(FramesInUse(), before);
    EXPECT_EQ(g_freed.size(), 2u);
    EXPECT_EQ(g_binds.size(), binds_before);
}

void TestRndisAdvertisesRxBufferAndBindsFreeSlot()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    const size_t binds_before = g_binds.size();
    EXPECT_TRUE(RndisProbe());
    EXPECT_EQ(g_rndis_init_host_max, 2048u); // the RX buffer actually posted
    EXPECT_EQ(g_binds.size(), binds_before + 1);
    if (g_binds.size() != binds_before + 1)
        return;
    // Slot 3 is another NIC's and slot 2 is CDC-ECM's.
    EXPECT_EQ(g_binds.back().slot, 1u);
    EXPECT_NE(g_binds.back().slot, g_cdc_slot);
    g_rndis_tx = g_binds.back().tx;
    g_rndis_token = g_device_token;
}

void TestRndisTxCappedByDeviceMaxTransfer()
{
    ResetFakes(Device::Rndis);
    EXPECT_TRUE(g_rndis_tx != nullptr);
    if (g_rndis_tx == nullptr)
        return;
    g_complete_new_submits = true;
    const std::vector<u8> fits = Frame(0x44, kRndisDeviceMax - kRndisHeader);
    const std::vector<u8> too_big = Frame(0x45, kRndisDeviceMax - kRndisHeader + 1);
    EXPECT_TRUE(g_rndis_tx(nullptr, 1, fits.data(), fits.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (!g_bulk_submits.empty())
        EXPECT_EQ(g_bulk_submits[0].len, kRndisDeviceMax);
    EXPECT_FALSE(g_rndis_tx(nullptr, 1, too_big.data(), too_big.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
}

void TestRndisTxKeepsTimedOutBufferOwned()
{
    ResetFakes(Device::Rndis);
    if (g_rndis_tx == nullptr)
        return;
    const std::vector<u8> a = Frame(0x11, 60);
    const std::vector<u8> b = Frame(0x22, 60);
    const std::vector<u8> c = Frame(0x33, 60);
    EXPECT_FALSE(g_rndis_tx(nullptr, 1, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (g_bulk_submits.size() != 1)
        return;
    const BulkSubmitRecord first = g_bulk_submits[0];
    EXPECT_FALSE(g_rndis_tx(nullptr, 1, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    EXPECT_EQ(g_polls_with_zero_timeout, 1u);
    const auto* tx_buf = static_cast<const u8*>(duetos::mm::PhysToVirt(first.buf_phys));
    EXPECT_TRUE(tx_buf != nullptr && tx_buf[kRndisHeader] == 0x11);
    g_completed_trbs.push_back(first.trb);
    g_complete_new_submits = true;
    EXPECT_TRUE(g_rndis_tx(nullptr, 1, c.data(), c.size()));
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    if (g_bulk_submits.size() == 2)
        EXPECT_EQ(g_bulk_submits[1].bytes[kRndisHeader], 0x33u);
}

void TestRndisTxTimeoutReclaimed()
{
    ResetFakes(Device::Rndis);
    EXPECT_TRUE(g_rndis_tx != nullptr);
    if (g_rndis_tx != nullptr)
        CheckTxReclaim(g_rndis_tx, 1u, kRndisHeader);
}

// Separate process (own ctest entry): a device whose MaxTransferSize
// is smaller than the RNDIS_PACKET_MSG header admits no frame, and the
// size check must not underflow into accepting one.
void TestRndisTinyMaxTransferRefusesTx()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = 40;
    EXPECT_TRUE(RndisProbe());
    EXPECT_FALSE(g_binds.empty());
    if (g_binds.empty())
        return;
    g_complete_new_submits = true;
    const std::vector<u8> one = Frame(0x55, 1);
    EXPECT_FALSE(g_binds.back().tx(nullptr, g_binds.back().slot, one.data(), one.size()));
    EXPECT_EQ(g_bulk_submits.size(), 0u);
}

// ---- S11: device-incarnation binding and detach ----

void TestCdcStaleSlotFailsClosedThenDetachRetires()
{
    using duetos::drivers::usb::xhci::XhciMakeDeviceToken;
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    EXPECT_TRUE(CdcEcmStatsRead().online);
    const u64 old_token = g_device_token;
    const u32 frames_before = FramesInUse();
    // A detach for another device leaves CDC-ECM bound.
    EXPECT_FALSE(CdcEcmDetachDevice(old_token + 1, /*dma_released=*/true));
    EXPECT_TRUE(CdcEcmStatsRead().online);
    // The slot now names a different device: TX fails closed, no submit.
    g_device_token = XhciMakeDeviceToken(5, 9);
    g_complete_new_submits = true;
    const std::vector<u8> f = Frame(0x66, 60);
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 0u);
    // The detach for the bound incarnation retires the binding.
    g_unbinds.clear();
    EXPECT_TRUE(CdcEcmDetachDevice(old_token, /*dma_released=*/true));
    EXPECT_FALSE(CdcEcmStatsRead().online);
    EXPECT_EQ(FramesInUse(), frames_before - 2u);
    EXPECT_EQ(g_unbinds.size(), 1u);
    if (!g_unbinds.empty())
        EXPECT_EQ(g_unbinds[0].iface_index, g_cdc_slot);
    EXPECT_FALSE(g_bound[g_cdc_slot]);
    EXPECT_FALSE(CdcEcmDetachDevice(old_token, /*dma_released=*/true)); // already retired
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 0u);
    // A re-probe binds the device the slot names now.
    const size_t binds = g_binds.size();
    EXPECT_TRUE(CdcEcmProbe());
    EXPECT_TRUE(CdcEcmStatsRead().online);
    EXPECT_EQ(FramesInUse(), frames_before);
    EXPECT_EQ(g_binds.size(), binds + 1);
    if (g_binds.size() != binds + 1)
        return;
    g_cdc_slot = g_binds.back().slot;
    g_cdc_tx = g_binds.back().tx;
    EXPECT_TRUE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
}

void TestCdcProbeRetiresBindingResetUnderIt()
{
    using duetos::drivers::usb::xhci::XhciMakeDeviceToken;
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    EXPECT_TRUE(CdcEcmStatsRead().online);
    const u64 old_token = g_device_token;
    // An xHCI restart reset the device without a detach callback.
    g_device_token = XhciMakeDeviceToken(6, 11);
    const u32 frames_before = FramesInUse();
    g_unbinds.clear();
    EXPECT_TRUE(CdcEcmProbe());
    // The old pair is quarantined (stashed by exact token), a new pair is live.
    EXPECT_EQ(FramesInUse(), frames_before + 2u);
    EXPECT_EQ(g_unbinds.size(), 1u);
    EXPECT_TRUE(CdcEcmStatsRead().online);
    // A delayed exact-token detach with dma_released=true reclaims the stashed pair
    // without touching the active replacement binding.
    EXPECT_FALSE(CdcEcmDetachDevice(old_token, /*dma_released=*/true));
    EXPECT_EQ(FramesInUse(), frames_before);
    EXPECT_TRUE(CdcEcmStatsRead().online);
}

void TestRndisDetachQuarantinesUnreleasedSlot()
{
    ResetFakes(Device::Rndis);
    EXPECT_TRUE(RndisStatsRead().online);
    EXPECT_NE(g_rndis_token, 0u);
    const u32 frames_before = FramesInUse();
    g_unbinds.clear();
    EXPECT_TRUE(RndisDetachDevice(g_rndis_token, /*dma_released=*/false));
    EXPECT_FALSE(RndisStatsRead().online);
    EXPECT_EQ(FramesInUse(), frames_before); // kept: the controller may still DMA
    EXPECT_TRUE(g_freed.empty());
    EXPECT_EQ(g_unbinds.size(), 1u);
    const std::vector<u8> f = Frame(0x77, 60);
    g_complete_new_submits = true;
    EXPECT_FALSE(g_rndis_tx(nullptr, 1, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 0u);
}

void TestRndisUnbindTimeoutRetriedBeforeRebind()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    EXPECT_TRUE(RndisProbe());
    const u64 token = g_device_token;
    const u32 frames_bound = FramesInUse();
    g_unbind_result = duetos::net::NetInterfaceUnbindResult::DrainTimedOut;
    EXPECT_TRUE(RndisDetachDevice(token, /*dma_released=*/true));
    EXPECT_FALSE(RndisStatsRead().online);
    EXPECT_EQ(FramesInUse(), frames_bound - 2u);
    const size_t binds = g_binds.size();
    g_unbinds.clear();
    EXPECT_FALSE(RndisProbe()); // the stale binding still holds its slot
    EXPECT_EQ(g_unbinds.size(), 1u);
    EXPECT_EQ(g_binds.size(), binds);
    g_unbind_result = duetos::net::NetInterfaceUnbindResult::Unbound;
    EXPECT_TRUE(RndisProbe());
    EXPECT_EQ(g_unbinds.size(), 2u);
    EXPECT_EQ(g_binds.size(), binds + 1);
    EXPECT_TRUE(RndisStatsRead().online);
}

// A TX worker stuck inside the gate (parked in a bulk poll here; in the
// kernel, an upper-stack callback or stalled poll that outlasts the bounded
// detach drain): the detach still retires the binding, keeps worker-visible
// buffer pointers (`tx_buf_virt` / `rx_buf_virt`) valid until the gate goes
// idle (no null-pointer deref if the worker resumes and copies into the TX
// buffer!), blocks rebind while the worker is inside, and reclaims the old
// frames cleanly once the worker exits and `dma_released == true`.
void TestCdcDrainTimeoutQuarantinesAndBlocksRebind()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    EXPECT_TRUE(CdcEcmStatsRead().online);
    const u64 token = g_device_token;
    const u32 frames_bound = FramesInUse();
    const std::vector<u8> f = Frame(0x5A, 60);

    // Seed a pending TX TRB first so the parked worker enters `XhciBulkPollByToken`
    // during the pre-copy reap path; when unparked after DetachDevice, it reaps
    // the old TRB and proceeds directly to copying into `tx_buf_virt`. Before
    // B5's deferred-clear fix, RetireBinding nulled `tx_buf_virt` and this
    // crashed with a null-pointer dereference.
    g_complete_new_submits = false;
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    const u64 first_trb = g_bulk_submits.back().trb;
    g_completed_trbs.push_back(first_trb);
    g_block_poll_fallthrough = true;

    g_block_poll.store(true);
    std::thread tx(
        [&]
        {
            // Model kernel/net/stack.cpp IfaceTxForGeneration holding an
            // InterfaceOperation pin across the entire driver TX callback.
            ActiveTxPinGuard pin;
            (void)g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size());
        });
    const bool entered = WaitForFlag(g_in_poll);
    EXPECT_TRUE(entered);
    g_unbinds.clear();
    EXPECT_TRUE(CdcEcmDetachDevice(token, /*dma_released=*/true));
    EXPECT_FALSE(CdcEcmStatsRead().online);
    // I4/Codex #12: ReleaseNetBinding() MUST be deferred while the worker is
    // still inside g_gate (preventing concurrent g_state.binding mutation).
    EXPECT_EQ(g_unbinds.size(), 0u);
    EXPECT_EQ(FramesInUse(), frames_bound); // kept valid while worker is still inside
    const size_t binds = g_binds.size();
    EXPECT_FALSE(CdcEcmProbe()); // the worker is still inside the gate
    EXPECT_EQ(g_unbinds.size(), 0u);
    EXPECT_EQ(g_binds.size(), binds);

    // Unblock the parked poll so the worker completes the reap and runs the TX
    // buffer copy path against the preserved `tx_buf_virt` without crashing.
    g_block_poll.store(false);
    tx.join();
    g_block_poll_fallthrough = false;
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    EXPECT_TRUE(g_bulk_submits.back().bytes == f);

    // L15 r6 B1(a): TX MUST NEVER call NetStackUnbindInterface synchronously
    // while holding IfaceTxForGeneration's InterfaceOperation pin (which would
    // self-timeout and strand ifc.retiring). DMA frames reap immediately on TX
    // exit, and net_unbind_pending stays set for RxPollEntry outside TX pins.
    EXPECT_EQ(g_unbind_while_tx_pinned.load(), 0u);
    EXPECT_EQ(g_unbinds.size(), 0u);
    EXPECT_TRUE(g_bound[g_cdc_slot]);
    EXPECT_EQ(FramesInUse(), frames_bound - 2u);

    // One closed-gate iteration of RxPollEntry (outside IfaceTxForGeneration)
    // completes ReleaseNetBinding() without waiting for a Probe or Detach.
    EXPECT_TRUE(g_cdc_rx_entry != nullptr);
    g_rx_phase = RxHarnessPhase::StopNext;
    try
    {
        RxHarnessScope rx_scope;
        g_cdc_rx_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    EXPECT_EQ(g_unbind_while_tx_pinned.load(), 0u);
    EXPECT_EQ(g_unbinds.size(), 1u);
    EXPECT_FALSE(g_bound[g_cdc_slot]);
    EXPECT_EQ(FramesInUse(), frames_bound - 2u);

    // Subsequent Probe cleanly binds a fresh interface + 2 DMA frames (0 leaks).
    EXPECT_TRUE(CdcEcmProbe());
    EXPECT_EQ(g_unbinds.size(), 1u);
    EXPECT_EQ(g_binds.size(), binds + 1);
    EXPECT_EQ(FramesInUse(), frames_bound);
    EXPECT_TRUE(CdcEcmStatsRead().online);
}

// L15 r6 B1(a) + B1(b):
//   - RNDIS TX exiting a closed gate while holding IfaceTxForGeneration's pin
//     never calls NetStackUnbindInterface synchronously; DMA buffers reap on TX
//     exit and RxPollEntry completes unbind cleanly outside TX pins.
//   - Rejected gate admission (`1 -> 2 -> 1 -> 0` race) reports `last_closed`
//     on both the standalone UsbClassGateEnterByToken primitive and a real
//     concurrent CDC-ECM TX + RX pump detach interleaving.
void TestRndisDeferredUnbindOutsideTxPinAndRejectedAdmissionRace()
{
    using duetos::drivers::usb::xhci::XhciMakeDeviceToken;
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    EXPECT_TRUE(RndisStatsRead().online);
    const u64 token = g_device_token;
    const u32 frames_bound = FramesInUse();
    const std::vector<u8> f = Frame(0x7B, 60);

    // Seed a pending TX TRB so the parked worker stalls in XhciBulkPollByToken.
    g_complete_new_submits = false;
    EXPECT_FALSE(g_rndis_tx(nullptr, 1, f.data(), f.size()));
    const u64 first_trb = g_bulk_submits.back().trb;
    g_completed_trbs.push_back(first_trb);
    g_block_poll_fallthrough = true;

    g_block_poll.store(true);
    std::thread tx(
        [&]
        {
            ActiveTxPinGuard pin;
            (void)g_rndis_tx(nullptr, 1, f.data(), f.size());
        });
    EXPECT_TRUE(WaitForFlag(g_in_poll));
    g_unbinds.clear();
    EXPECT_TRUE(RndisDetachDevice(token, /*dma_released=*/true));
    EXPECT_EQ(g_unbinds.size(), 0u);
    EXPECT_EQ(FramesInUse(), frames_bound);

    g_block_poll.store(false);
    tx.join();
    g_block_poll_fallthrough = false;

    // TX reaped DMA frames without calling unbind under the TX pin.
    EXPECT_EQ(g_unbind_while_tx_pinned.load(), 0u);
    EXPECT_EQ(g_unbinds.size(), 0u);
    EXPECT_EQ(FramesInUse(), frames_bound - 2u);

    // RxPollEntry's closed-gate loop completes the deferred network unbind.
    EXPECT_TRUE(g_rndis_rx_entry != nullptr);
    g_rx_phase = RxHarnessPhase::StopNext;
    try
    {
        RxHarnessScope rx_scope;
        g_rndis_rx_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    EXPECT_EQ(g_unbind_while_tx_pinned.load(), 0u);
    EXPECT_EQ(g_unbinds.size(), 1u);
    EXPECT_TRUE(RndisProbe());
    EXPECT_TRUE(RndisStatsRead().online);

    // Synchronous detach hitting DrainTimedOut (active TX pin outside g_gate)
    // must retain net_unbind_pending so RxPollEntry finishes unbind once the
    // TX pin releases.
    const u64 token2 = g_device_token;
    g_unbinds.clear();
    {
        ActiveTxPinGuard pin;
        EXPECT_TRUE(RndisDetachDevice(token2, /*dma_released=*/true));
        EXPECT_EQ(g_unbinds.size(), 1u); // attempted and got DrainTimedOut
    }
    g_rx_phase = RxHarnessPhase::StopNext;
    try
    {
        RxHarnessScope rx_scope;
        g_rndis_rx_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    EXPECT_EQ(g_unbinds.size(), 2u); // retried outside TX pin and succeeded
    EXPECT_TRUE(RndisProbe());

    // Direct 1 -> 2 -> 1 -> 0 rejected-admission race on UsbClassGateEnterByToken:
    // Holder A enters (1); Worker B enters (2) and parks in XhciDeviceIsAlive;
    // gate closes; Holder A leaves (2 -> 1, last_closed=false); Worker B rejects
    // (1 -> 0, rejected_last_closed MUST be true).
    const u64 saved_token = g_device_token;
    UsbClassGate g{};
    const u64 tok = XhciMakeDeviceToken(0, 777);
    g_device_token = tok;
    UsbClassGateOpen(g, 1, tok);
    EXPECT_TRUE(UsbClassGateEnterByToken(g));
    bool b_entered = true;
    bool b_last_closed = false;
    g_release_is_alive.store(false, std::memory_order_release);
    g_park_is_alive.store(true, std::memory_order_release);
    std::thread worker_b([&] { b_entered = UsbClassGateEnterByToken(g, &b_last_closed); });
    EXPECT_TRUE(WaitForFlag(g_in_is_alive));
    EXPECT_TRUE(UsbClassGateCloseAndDrain(g, tok, 0) == UsbClassGateDrain::TimedOut);
    EXPECT_FALSE(UsbClassGateLeaveAndCheckLastClosed(g)); // 2 -> 1: NOT last
    g_release_is_alive.store(true, std::memory_order_release);
    worker_b.join();
    g_device_token = saved_token;
    EXPECT_FALSE(b_entered);
    EXPECT_TRUE(b_last_closed); // 1 -> 0 on closed gate MUST report last_closed!

    // End-to-end 1 -> 2 -> 1 -> 0 race on real CDC-ECM driver:
    // Holder A (TX) parked in bulk poll; Worker B (RxPollEntry) parked inside
    // UsbClassGateEnterByToken; Detach closes gate; Holder A exits 2 -> 1
    // (does NOT reap); Worker B rejects 1 -> 0 and reaps BOTH DMA + net unbind.
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    EXPECT_TRUE(CdcEcmStatsRead().online);
    const u64 cdc_tok = g_device_token;
    const u32 cdc_frames = FramesInUse();
    g_complete_new_submits = false;
    EXPECT_FALSE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    g_completed_trbs.push_back(g_bulk_submits.back().trb);
    g_block_poll_fallthrough = true;
    g_block_poll.store(true);
    std::thread holder_a(
        [&]
        {
            ActiveTxPinGuard pin;
            (void)g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size());
        });
    EXPECT_TRUE(WaitForFlag(g_in_poll));

    g_rx_phase = RxHarnessPhase::StopNext;
    g_release_is_alive.store(false, std::memory_order_release);
    g_park_is_alive.store(true, std::memory_order_release);
    std::thread rx_b(
        [&]
        {
            try
            {
                RxHarnessScope rx_scope;
                g_cdc_rx_entry(nullptr);
            }
            catch (const StopRxPump&)
            {
            }
        });
    EXPECT_TRUE(WaitForFlag(g_in_is_alive));
    g_unbinds.clear();
    EXPECT_TRUE(CdcEcmDetachDevice(cdc_tok, /*dma_released=*/true));
    g_block_poll.store(false);
    holder_a.join();
    g_block_poll_fallthrough = false;
    // Holder A dropped inflight 2 -> 1: nothing reaped yet.
    EXPECT_EQ(FramesInUse(), cdc_frames);
    EXPECT_EQ(g_unbinds.size(), 0u);
    // Worker B rejects 1 -> 0: immediately reaps DMA frames AND unbinds net.
    g_release_is_alive.store(true, std::memory_order_release);
    rx_b.join();
    EXPECT_EQ(g_unbind_while_tx_pinned.load(), 0u);
    EXPECT_EQ(FramesInUse(), cdc_frames - 2u);
    EXPECT_EQ(g_unbinds.size(), 1u);

    // Re-bind CDC-ECM so following tests find both CDC-ECM and RNDIS online.
    EXPECT_TRUE(CdcEcmProbe());
    EXPECT_TRUE(CdcEcmStatsRead().online);
}

// B2 regression (#134 B2 + #141 IMPORTANT #1): CDC-ECM and RNDIS TX AND RX
// pumps must use UsbClassGateEnterByToken so a second controller sharing the
// same global slot_id neither breaks TX nor drops/resubmits a parked RX TRB.
void TestDualControllerEqualSlotCollisionForCdcAndRndis()
{
    using duetos::drivers::usb::xhci::XhciMakeDeviceToken;
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    EXPECT_TRUE(CdcEcmStatsRead().online);
    const std::vector<u8> f = Frame(0xC1, 60);
    g_complete_new_submits = true;
    g_slot_lookup_override = XhciMakeDeviceToken(5, 77); // different controller, same slot_id
    EXPECT_TRUE(g_cdc_tx(nullptr, g_cdc_slot, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    g_slot_lookup_override = 0;

    // CDC-ECM RX pump: park one bulk-IN TRB, introduce equal-slot collision,
    // resume polling, and verify the SAME parked TRB completes with 1 submit.
    EXPECT_TRUE(g_cdc_rx_entry != nullptr);
    const u32 cdc_rx_before = CdcEcmStatsRead().rx_packets;
    g_rx_phase = RxHarnessPhase::ParkFirstSubmit;
    g_rx_collision_token = XhciMakeDeviceToken(5, 77);
    g_rx_parked_trb = 0;
    g_rx_parked_buf_phys = 0;
    g_rx_submits = 0;
    g_rx_poll_matched_parked = false;
    g_rx_injected = 0;
    g_rx_payload = Frame(0xE1, 60);
    try
    {
        RxHarnessScope rx_scope;
        g_cdc_rx_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    g_slot_lookup_override = 0;
    EXPECT_EQ(g_rx_submits, 1u);
    EXPECT_TRUE(g_rx_poll_matched_parked);
    EXPECT_EQ(g_rx_injected, 1u);
    EXPECT_EQ(CdcEcmStatsRead().rx_packets, cdc_rx_before + 1u);

    // RNDIS equal-slot collision on TX and parked RX TRB.
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    EXPECT_TRUE(RndisStatsRead().online);
    g_complete_new_submits = true;
    g_slot_lookup_override = XhciMakeDeviceToken(6, 88);
    EXPECT_TRUE(g_rndis_tx(nullptr, 1, f.data(), f.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    g_slot_lookup_override = 0;

    EXPECT_TRUE(g_rndis_rx_entry != nullptr);
    const u32 rndis_rx_before = RndisStatsRead().rx_packets;
    std::vector<u8> rndis_pkt(44 + 60, 0);
    StoreLe32(&rndis_pkt[0], 0x00000001u); // RNDIS_PACKET_MSG
    StoreLe32(&rndis_pkt[4], static_cast<u32>(rndis_pkt.size()));
    StoreLe32(&rndis_pkt[8], 36u); // data_offset from byte 8 -> payload starts at byte 44
    StoreLe32(&rndis_pkt[12], 60u);
    for (u32 i = 0; i < 60u; ++i)
        rndis_pkt[44 + i] = static_cast<u8>(0x50u + i);
    g_rx_phase = RxHarnessPhase::ParkFirstSubmit;
    g_rx_collision_token = XhciMakeDeviceToken(6, 88);
    g_rx_parked_trb = 0;
    g_rx_parked_buf_phys = 0;
    g_rx_submits = 0;
    g_rx_poll_matched_parked = false;
    g_rx_injected = 0;
    g_rx_payload = rndis_pkt;
    try
    {
        RxHarnessScope rx_scope;
        g_rndis_rx_entry(nullptr);
    }
    catch (const StopRxPump&)
    {
    }
    g_slot_lookup_override = 0;
    EXPECT_EQ(g_rx_submits, 1u);
    EXPECT_TRUE(g_rx_poll_matched_parked);
    EXPECT_EQ(g_rx_injected, 1u);
    EXPECT_EQ(RndisStatsRead().rx_packets, rndis_rx_before + 1u);

    // I4 (#141 IMPORTANT #3): two consecutive quarantined CDC-ECM bindings
    // must BOTH retain their physical frame addresses in the bounded quarantine
    // table and BOTH reclaim cleanly on later exact-token detach.
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    const u32 frames_start = FramesInUse();
    const u64 tok_a = g_device_token;
    g_device_token = XhciMakeDeviceToken(0, 200);
    EXPECT_TRUE(CdcEcmProbe()); // retires tok_a (quarantines 2), binds tok_b (2)
    EXPECT_EQ(FramesInUse(), frames_start + 2u);
    const u64 tok_b = g_device_token;
    g_device_token = XhciMakeDeviceToken(0, 201);
    EXPECT_TRUE(CdcEcmProbe()); // retires tok_b (quarantines 2), binds tok_c (2)
    EXPECT_EQ(FramesInUse(), frames_start + 4u);
    EXPECT_FALSE(CdcEcmDetachDevice(tok_a, /*dma_released=*/true)); // reclaims tok_a's 2 frames
    EXPECT_EQ(FramesInUse(), frames_start + 2u);
    EXPECT_FALSE(CdcEcmDetachDevice(tok_b, /*dma_released=*/true)); // reclaims tok_b's 2 frames
    EXPECT_EQ(FramesInUse(), frames_start);
}

// A bring-up waits for a slow device under the driver's life lock. Taking out
// any other USB device must not wait for it: the detach callback runs on the
// hot-plug task. Taking out the device itself must.
void TestDetachOfAnotherDeviceDoesNotWaitForBringUp()
{
    using duetos::drivers::usb::xhci::XhciMakeDeviceToken;
    (void)CdcEcmDetachDevice(g_device_token, /*dma_released=*/true);
    (void)RndisDetachDevice(XhciMakeDeviceToken(6, 11), /*dma_released=*/true);
    const u64 unrelated = XhciMakeDeviceToken(9, 3);
    const u64 token = XhciMakeDeviceToken(1, 300);
    for (const Device kind : {Device::CdcEcm, Device::Rndis})
    {
        ResetFakes(kind);
        const bool cdc = kind == Device::CdcEcm;
        EXPECT_FALSE(cdc ? CdcEcmStatsRead().online : RndisStatsRead().online);
        g_config = cdc ? CdcEcmConfig() : RndisConfig();
        g_device_token = token;
        const u32 frames = FramesInUse();
        g_in_control.store(false);
        g_release_control.store(false);
        g_park_control.store(true);
        std::thread bring_up([&] { (void)(cdc ? CdcEcmProbeDevice(token) : RndisProbeDevice(token)); });
        EXPECT_TRUE(WaitForFlag(g_in_control));

        std::atomic<bool> other_done{false};
        std::atomic<bool> own_done{false};
        std::thread other(
            [&]
            {
                EXPECT_FALSE(cdc ? CdcEcmDetachDevice(unrelated, true) : RndisDetachDevice(unrelated, true));
                other_done.store(true);
            });
        EXPECT_TRUE(WaitForFlag(other_done));
        std::thread own(
            [&]
            {
                EXPECT_TRUE(cdc ? CdcEcmDetachDevice(token, true) : RndisDetachDevice(token, true));
                own_done.store(true);
            });
        EXPECT_FALSE(WaitForFlag(own_done, 100));
        g_release_control.store(true);
        bring_up.join();
        other.join();
        own.join();
        EXPECT_FALSE(cdc ? CdcEcmStatsRead().online : RndisStatsRead().online);
        EXPECT_EQ(FramesInUse(), frames);
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "rndis-small-max") == 0)
    {
        TestRndisTinyMaxTransferRefusesTx();
        return duetos_host_test::finish_main("usbnet_w3c4_rndis_small_max");
    }
    TestFailedRxTaskSpawnRefusesBind();
    TestCdcFreesHalfAllocatedDmaPair();
    TestCdcBindFailureBacksOut();
    TestCdcBindsFreeSlotAndUsesUnionCommIface();
    TestCdcTxKeepsTimedOutBufferOwned();
    TestCdcTxTimeoutReclaimed();
    TestRndisFreesHalfAllocatedDmaPair();
    TestRndisAdvertisesRxBufferAndBindsFreeSlot();
    TestRndisTxCappedByDeviceMaxTransfer();
    TestRndisTxKeepsTimedOutBufferOwned();
    TestRndisTxTimeoutReclaimed();
    TestCdcStaleSlotFailsClosedThenDetachRetires();
    TestCdcProbeRetiresBindingResetUnderIt();
    TestRndisDetachQuarantinesUnreleasedSlot();
    TestRndisUnbindTimeoutRetriedBeforeRebind();
    TestCdcDrainTimeoutQuarantinesAndBlocksRebind();
    TestRndisDeferredUnbindOutsideTxPinAndRejectedAdmissionRace();
    TestDualControllerEqualSlotCollisionForCdcAndRndis();
    TestDetachOfAnotherDeviceDoesNotWaitForBringUp();
    return duetos_host_test::finish_main("usbnet_w3c4");
}
