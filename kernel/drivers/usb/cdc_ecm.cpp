#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/usb_class_gate.h"
#include "drivers/usb/usb_net.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "drivers/usb/xhci.h"

namespace duetos::drivers::usb
{

namespace
{

// USB descriptor types.
constexpr u8 kDescTypeConfig = 0x02;
constexpr u8 kDescTypeString = 0x03;
constexpr u8 kDescTypeInterface = 0x04;
constexpr u8 kDescTypeEndpoint = 0x05;
constexpr u8 kDescTypeCsInterface = 0x24; // Class-Specific Interface descriptor

// CDC functional-descriptor subtypes (CDC1.2 §5.2.3).
constexpr u8 kCdcFuncSubtypeUnion = 0x06;
constexpr u8 kCdcFuncSubtypeEthernet = 0x0F;

// USB class codes.
constexpr u8 kUsbClassCdcComm = 0x02;
constexpr u8 kUsbSubclassEcm = 0x06;
constexpr u8 kUsbClassCdcData = 0x0A;

// Standard USB requests.
constexpr u8 kUsbReqGetDescriptor = 0x06;
constexpr u8 kUsbReqSetConfiguration = 0x09;
constexpr u8 kUsbReqSetInterface = 0x0B;
constexpr u8 kReqTypeStandardIn = 0x80;       // dev->host | standard | device
constexpr u8 kReqTypeStandardOut = 0x00;      // host->dev | standard | device
constexpr u8 kReqTypeStandardIfaceOut = 0x01; // host->dev | standard | interface

// Class-specific (CDC) requests.
constexpr u8 kCdcReqSetEthernetPacketFilter = 0x43;
constexpr u8 kReqTypeClassIfaceOut = 0x21; // host->dev | class | interface

// Packet filter bits (CDC1.2 §6.2.4).
constexpr u16 kPktFilterAllMulticast = 1u << 1;
constexpr u16 kPktFilterDirected = 1u << 2;
constexpr u16 kPktFilterBroadcast = 1u << 3;
constexpr u16 kPktFilterDefault = kPktFilterDirected | kPktFilterBroadcast | kPktFilterAllMulticast;

// English (US) language ID for GET_DESCRIPTOR(STRING).
constexpr u16 kLangIdEnUs = 0x0409;

// RX / TX buffer size — Ethernet MTU + slack, single page each.
constexpr u32 kRxBufBytes = 2048;
constexpr u32 kTxBufBytes = 2048;

// Sentinel for "XhciBulkPoll saw no completion" (it only writes
// out_bytes when it consumes one).
constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;

constexpr u32 kMaxQuarantinedBindings = 8u;

struct QuarantinedDma
{
    u64 token;
    mm::PhysAddr rx_phys;
    mm::PhysAddr tx_phys;
};

struct CdcEcmState
{
    u8 slot_id;
    u64 device_token; // device incarnation for token-routed xHCI transfers (kept intact until gate is idle)
    u8 mac[6];
    u8 config_value;
    u8 data_iface;
    u8 comm_iface; // from the CDC Union descriptor's bControlInterface
    bool have_union;
    u8 bulk_in_ep;
    u8 bulk_out_ep;
    u16 bulk_in_mps;
    u16 bulk_out_mps;
    u8 imac_string_idx;
    net::NetInterfaceBinding binding; // owned stack binding; generation 0 = none
    bool rx_task_started;             // the single cdc-ecm-rx task is running
    u32 buffers_pending_reclaim;      // 1 while timed-out drain awaits last gate holder exit (SEQ_CST handoff)
    u32 net_unbind_pending;           // 1 while network unbind is deferred or retrying outside TX pins
    bool buffers_dma_released;        // controller dropped slot DMA for deferred buffers
    QuarantinedDma quarantined[kMaxQuarantinedBindings];

    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    mm::PhysAddr tx_buf_phys;
    u8* tx_buf_virt;
    u64 tx_pending_trb;        // timed-out bulk-OUT TRB still owning tx_buf, 0 = none
    bool tx_recovery_needed;   // bulk-OUT endpoint still needs XhciEndpointRecover before submit
    bool tx_halt_clear_needed; // device-side CLEAR_FEATURE(ENDPOINT_HALT) still pending on bulk-OUT

    CdcEcmStats stats;
};

constinit CdcEcmState g_state = {};

// Binds every transfer to the device incarnation brought up (see
// usb_class_gate.h). Open == the driver is online.
constinit UsbClassGate g_gate = {};

// Serialises TX: one bulk-OUT transfer and one writer of tx_buf at a
// time. Held across XhciBulkPoll (which sleeps), so a sleeping mutex.
constinit ::duetos::sched::Mutex g_tx_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// Serialises the binding lifecycle: probe / bring-up against the
// detach callback, so a detach that lands mid-bring-up waits and then
// sees the finished binding. Lock order: g_life_mutex before g_tx_mutex
// (the detach path never takes g_tx_mutex; the gate drain covers TX).
constinit ::duetos::sched::Mutex g_life_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// The device a bring-up or the retirement of a stale binding works on under
// g_life_mutex, 0 = none. Read without the lock by MayInvolveDevice.
constinit u64 g_life_token = 0u;

class LifeTokenScope
{
  public:
    explicit LifeTokenScope(u64 token) { gate_detail::Store(g_life_token, token); }
    ~LifeTokenScope() { gate_detail::Store(g_life_token, 0u); }
    LifeTokenScope(const LifeTokenScope&) = delete;
    LifeTokenScope& operator=(const LifeTokenScope&) = delete;
};

bool ParseHexNibble(u8 c, u8& out)
{
    if (c >= '0' && c <= '9')
    {
        out = u8(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f')
    {
        out = u8(10 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F')
    {
        out = u8(10 + (c - 'A'));
        return true;
    }
    return false;
}

// Parse the 9-byte top-level Config descriptor + walk its full
// `wTotalLength` bytes looking for:
//  - the data interface (class 0x0A) with bAlternateSetting=1
//  - that interface's bulk-IN + bulk-OUT endpoint descriptors
//  - the CDC Ethernet Functional Descriptor's iMACAddress index
//  - the CDC Union Functional Descriptor naming the communication
//    interface whose subordinate is that data interface (CDC1.2
//    §5.2.3.2) — class requests go to that interface
// Returns true iff every required field was filled.
bool ParseConfigDescriptor(const u8* buf, u32 len, CdcEcmState& s)
{
    if (len < 9 || buf[1] != kDescTypeConfig)
        return false;
    s.config_value = buf[5];
    const u32 total = u32(buf[2]) | (u32(buf[3]) << 8);
    if (total > len)
        return false;

    bool got_data_iface = false;
    bool got_bulk_in = false;
    bool got_bulk_out = false;
    bool got_imac = false;
    u8 cur_iface = 0xFF;
    u8 cur_iface_class = 0xFF;
    u8 cur_iface_alt = 0xFF;
    // Union descriptors seen (control iface, first subordinate). One
    // ECM function normally has one; a composite device may have more.
    constexpr u32 kMaxUnions = 4;
    u8 union_ctrl[kMaxUnions] = {};
    u8 union_sub0[kMaxUnions] = {};
    u32 union_count = 0;
    s.have_union = false;
    s.comm_iface = 0;

    for (u32 off = 0; off + 2 <= total;)
    {
        const u8 desc_len = buf[off];
        const u8 desc_type = buf[off + 1];
        if (desc_len < 2 || off + desc_len > total)
            break;
        switch (desc_type)
        {
        case kDescTypeInterface:
        {
            // bLength=9, bInterfaceNumber, bAlternateSetting,
            // bNumEndpoints, bInterfaceClass, ...
            if (desc_len < 9)
                break;
            cur_iface = buf[off + 2];
            cur_iface_alt = buf[off + 3];
            cur_iface_class = buf[off + 5];
            if (cur_iface_class == kUsbClassCdcData && cur_iface_alt == 1)
            {
                s.data_iface = cur_iface;
                got_data_iface = true;
            }
            break;
        }
        case kDescTypeCsInterface:
        {
            // bLength, bDescriptorType=0x24, bDescriptorSubtype, ...
            if (desc_len >= 5 && buf[off + 2] == kCdcFuncSubtypeUnion && union_count < kMaxUnions)
            {
                // Union: bControlInterface, bSubordinateInterface0, ...
                union_ctrl[union_count] = buf[off + 3];
                union_sub0[union_count] = buf[off + 4];
                ++union_count;
            }
            else if (desc_len >= 13 && buf[off + 2] == kCdcFuncSubtypeEthernet)
            {
                // Ethernet Networking Functional Descriptor:
                //  bLength=13, bDescriptorType=0x24, bDescriptorSubtype=0x0F,
                //  iMACAddress (1 byte string index), bmEthernetStatistics (4),
                //  wMaxSegmentSize (2), wNumberMCFilters (2), bNumberPowerFilters (1).
                s.imac_string_idx = buf[off + 3];
                got_imac = true;
            }
            break;
        }
        case kDescTypeEndpoint:
        {
            // bLength=7, bDescriptorType=0x05, bEndpointAddress,
            // bmAttributes, wMaxPacketSize (2), bInterval.
            if (desc_len < 7)
                break;
            // Only consider endpoints inside our chosen data
            // interface (alt 1). bmAttributes bits 0..1 == 0b10 = bulk.
            if (cur_iface_class != kUsbClassCdcData || cur_iface_alt != 1)
                break;
            const u8 ep_addr = buf[off + 2];
            const u8 attr = buf[off + 3];
            if ((attr & 0x03) != 0x02 /* bulk */)
                break;
            const u16 mps = u16(u32(buf[off + 4]) | (u32(buf[off + 5]) << 8));
            if ((ep_addr & 0x80) != 0)
            {
                s.bulk_in_ep = ep_addr;
                s.bulk_in_mps = mps;
                got_bulk_in = true;
            }
            else
            {
                s.bulk_out_ep = ep_addr;
                s.bulk_out_mps = mps;
                got_bulk_out = true;
            }
            break;
        }
        default:
            break;
        }
        off += desc_len;
    }
    if (got_data_iface)
    {
        for (u32 i = 0; i < union_count; ++i)
        {
            if (union_sub0[i] == s.data_iface)
            {
                s.comm_iface = union_ctrl[i];
                s.have_union = true;
                break;
            }
        }
    }
    return got_data_iface && got_bulk_in && got_bulk_out && got_imac;
}

bool ReadMacFromString(u64 device_token, u8 string_idx, u8 mac[6])
{
    if (string_idx == 0)
        return false;
    // GET_DESCRIPTOR(STRING) writes the descriptor into `buf`.
    // Layout: bLength, bDescriptorType=0x03, then UTF-16LE chars.
    // CDC Ethernet's iMACAddress is 12 hex chars = 24 UTF-16 bytes.
    u8 buf[64];
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeString) << 8) | string_idx, kLangIdEnUs, buf, sizeof(buf)))
        return false;
    if (buf[1] != kDescTypeString || buf[0] < 2 + 24)
        return false;
    // Walk 12 UTF-16LE chars, take the low byte (ASCII), pair into hex bytes.
    for (u32 i = 0; i < 6; ++i)
    {
        u8 hi = 0, lo = 0;
        if (!ParseHexNibble(buf[2 + (i * 2 + 0) * 2], hi) || !ParseHexNibble(buf[2 + (i * 2 + 1) * 2], lo))
            return false;
        mac[i] = u8((hi << 4) | lo);
    }
    return true;
}

// Caller holds g_tx_mutex and is inside g_gate.
bool CdcEcmSendLocked(const u8* data, u32 len)
{
    if (data == nullptr || len == 0 || len > kTxBufBytes || g_state.tx_buf_virt == nullptr)
        return false;
    const u64 token = g_state.device_token;
    if (token == 0)
        return false;
    // A previous transfer whose reclaim failed may still be queued (owning
    // tx_buf) or have left the endpoint Halted / Stopped or the device halt
    // uncleared. Reap / recover before touching tx_buf or submitting.
    if (g_state.tx_pending_trb != 0 || g_state.tx_recovery_needed || g_state.tx_halt_clear_needed)
    {
        if (g_state.tx_pending_trb != 0 || g_state.tx_recovery_needed)
        {
            bool reaped_ok = false;
            if (!g_state.tx_recovery_needed && g_state.tx_pending_trb != 0)
            {
                u32 reaped = kPollNoCompletion;
                // Only a Success / Short-Packet completion retires the TRB with
                // the endpoint still Running. A delayed error / Stopped event
                // leaves the endpoint Halted or Stopped and still needs recovery.
                reaped_ok = xhci::XhciBulkPollByToken(token, g_state.bulk_out_ep, g_state.tx_pending_trb, &reaped,
                                                      /*timeout_us=*/0);
                if (!reaped_ok && reaped != kPollNoCompletion)
                {
                    g_state.tx_pending_trb = 0;
                    g_state.tx_recovery_needed = true;
                }
            }
            if (!reaped_ok)
            {
                xhci::XhciEndpointRecoverResult r{};
                if (!xhci::XhciEndpointRecoverByToken(token, g_state.bulk_out_ep, g_state.tx_pending_trb, &r))
                {
                    if (r.failed_stage == 3u)
                        g_state.tx_recovery_needed = true;
                    ++g_state.stats.tx_failures;
                    return false;
                }
                g_state.tx_pending_trb = 0;
                g_state.tx_recovery_needed = false;
                if (r.was_halted && !r.device_halt_cleared)
                {
                    g_state.tx_halt_clear_needed = true;
                    ++g_state.stats.tx_failures;
                    return false;
                }
            }
            else
            {
                g_state.tx_pending_trb = 0;
            }
        }
        if (g_state.tx_halt_clear_needed)
        {
            if (!xhci::XhciControlOutByToken(token, /*bmRequestType=*/0x02, /*CLEAR_FEATURE=*/0x01,
                                             /*ENDPOINT_HALT=*/0, u16(g_state.bulk_out_ep), nullptr, 0))
            {
                ++g_state.stats.tx_failures;
                return false;
            }
            g_state.tx_halt_clear_needed = false;
        }
    }
    for (u32 i = 0; i < len; ++i)
        g_state.tx_buf_virt[i] = data[i];
    const u64 trb_phys = xhci::XhciBulkSubmitByToken(token, g_state.bulk_out_ep, g_state.tx_buf_phys, len);
    if (trb_phys == 0)
    {
        ++g_state.stats.tx_failures;
        return false;
    }
    u32 sent = kPollNoCompletion;
    if (!xhci::XhciBulkPollByToken(token, g_state.bulk_out_ep, trb_phys, &sent, /*timeout_us=*/200000))
    {
        // Timed out or failed (stall -> Halted): reclaim and drop the frame.
        // If reclaim fails or leaves device halt uncleared, hold off future
        // submits until recovery succeeds (and keep tx_buf owned when the
        // timed-out TRB may still be queued).
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.bulk_out_ep, trb_phys, &r))
        {
            if (sent == kPollNoCompletion)
            {
                g_state.tx_pending_trb = trb_phys;
                if (r.failed_stage == 3u)
                    g_state.tx_recovery_needed = true;
                KLOG_WARN_V("drivers/usb/cdc-ecm", "bulk-OUT timed out and endpoint reclaim failed - TX paused, trb",
                            trb_phys);
            }
            else
            {
                g_state.tx_recovery_needed = true;
                KLOG_WARN_V("drivers/usb/cdc-ecm", "bulk-OUT failed and endpoint reclaim failed - TX paused, trb",
                            trb_phys);
            }
        }
        else if (r.was_halted && !r.device_halt_cleared)
        {
            g_state.tx_halt_clear_needed = true;
            KLOG_WARN_V("drivers/usb/cdc-ecm", "bulk-OUT CLEAR_FEATURE(ENDPOINT_HALT) failed - TX paused, ep",
                        g_state.bulk_out_ep);
        }
        ++g_state.stats.tx_failures;
        return false;
    }
    ++g_state.stats.tx_packets;
    g_state.stats.tx_bytes += sent;
    return true;
}

void MaybeReapDeferredOnGateExit(bool allow_net_unbind);

bool CdcEcmSendImpl(const u8* data, u32 len)
{
    ::duetos::sched::MutexLock(&g_tx_mutex);
    bool ok = false;
    bool need_reap = false;
    if (UsbClassGateEnterByToken(g_gate, &need_reap))
    {
        ok = CdcEcmSendLocked(data, len);
        need_reap = UsbClassGateLeaveAndCheckLastClosed(g_gate);
    }
    ::duetos::sched::MutexUnlock(&g_tx_mutex);
    // Never call NetStackUnbindInterface synchronously inside TX:
    // IfaceTxForGeneration holds an InterfaceOperation pin until we return.
    // Reap DMA buffers immediately here and let RxPollEntry complete unbind
    // outside any TX pin.
    if (need_reap)
        MaybeReapDeferredOnGateExit(/*allow_net_unbind=*/false);
    return ok;
}

bool TxTrampoline(void* driver_context, u32 iface_index, const void* frame, u64 len)
{
    (void)driver_context;
    (void)iface_index;
    if (len == 0 || len > kTxBufBytes)
        return false;
    return CdcEcmSendImpl(static_cast<const u8*>(frame), static_cast<u32>(len));
}

// One RX step on the bound device; the caller is inside g_gate. Returns
// the ticks to sleep after leaving the gate.
u64 RxPollOnce(u64& pending_trb, bool& recovery_needed, bool& halt_clear_needed)
{
    const u64 token = g_state.device_token;
    if (token == 0 || g_state.rx_buf_virt == nullptr)
        return 10;
    if (recovery_needed)
    {
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.bulk_in_ep, 0, &r))
            return 10;
        recovery_needed = false;
        if (r.was_halted && !r.device_halt_cleared)
        {
            halt_clear_needed = true;
            return 10;
        }
    }
    if (halt_clear_needed)
    {
        if (!xhci::XhciControlOutByToken(token, /*bmRequestType=*/0x02, /*CLEAR_FEATURE=*/0x01, /*ENDPOINT_HALT=*/0,
                                         u16(g_state.bulk_in_ep), nullptr, 0))
            return 10;
        halt_clear_needed = false;
    }
    if (pending_trb == 0)
    {
        pending_trb = xhci::XhciBulkSubmitByToken(token, g_state.bulk_in_ep, g_state.rx_buf_phys, kRxBufBytes);
        if (pending_trb == 0)
            return 10;
    }
    u32 got = kPollNoCompletion;
    if (xhci::XhciBulkPollByToken(token, g_state.bulk_in_ep, pending_trb, &got, /*timeout_us=*/100000))
    {
        // TRB retired — consume buffer before submitting the next TRB.
        pending_trb = 0;
        if (got >= 14 && got <= kRxBufBytes)
        {
            ++g_state.stats.rx_packets;
            g_state.stats.rx_bytes += got;
            duetos::net::NetStackInjectRx(g_state.binding, g_state.rx_buf_virt, got);
        }
        else
        {
            ++g_state.stats.rx_dropped;
        }
        return 0;
    }
    if (got != kPollNoCompletion)
    {
        // Error completion (stall / babble leaves bulk-IN Halted, and a fresh
        // TRB on a Halted endpoint never runs): reclaim before resubmitting.
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.bulk_in_ep, pending_trb, &r))
            recovery_needed = true;
        else if (r.was_halted && !r.device_halt_cleared)
            halt_clear_needed = true;
        pending_trb = 0;
        ++g_state.stats.rx_dropped;
        return 10;
    }
    // Timed out with pending_trb still active on the transfer ring;
    // keep polling the same TRB instead of wrapping the ring or racing DMA.
    return 1;
}

// The single RX task (spawned once, reused across re-probes). Each step
// runs inside g_gate, so a detach waits for it to leave the xHCI calls
// before the buffers go; a TRB pending on an earlier incarnation is
// forgotten (that slot was disabled).
void RxPollEntry(void*)
{
    u64 pending_trb = 0;
    u64 pending_token = 0;
    bool recovery_needed = false;
    bool halt_clear_needed = false;
    for (;;)
    {
        bool rejected_last_closed = false;
        if (!UsbClassGateEnterByToken(g_gate, &rejected_last_closed))
        {
            pending_trb = 0;
            recovery_needed = false;
            halt_clear_needed = false;
            if (rejected_last_closed || gate_detail::Load(g_state.buffers_pending_reclaim) != 0u ||
                gate_detail::Load(g_state.net_unbind_pending) != 0u)
            {
                MaybeReapDeferredOnGateExit(/*allow_net_unbind=*/true);
            }
            duetos::sched::SchedSleepTicks(10);
            continue;
        }
        const u64 token = UsbClassGateToken(g_gate);
        if (token != pending_token)
        {
            pending_trb = 0;
            recovery_needed = false;
            halt_clear_needed = false;
            pending_token = token;
        }
        const u64 sleep_ticks = RxPollOnce(pending_trb, recovery_needed, halt_clear_needed);
        if (UsbClassGateLeaveAndCheckLastClosed(g_gate))
            MaybeReapDeferredOnGateExit(/*allow_net_unbind=*/true);
        if (sleep_ticks != 0)
            duetos::sched::SchedSleepTicks(sleep_ticks);
    }
}

bool HasFreeQuarantineSlotLocked()
{
    for (const QuarantinedDma& q : g_state.quarantined)
    {
        if (gate_detail::Load(q.token) == 0)
            return true;
    }
    return false;
}

// False only when this driver has nothing to do with the device: a detach then
// need not wait for g_life_mutex, which a bring-up holds for as long as its
// device takes to answer. g_life_token is read on both sides of the gate: a
// bring-up opens the gate before it clears the token, and a retirement sets
// the token before it closes the gate.
bool MayInvolveDevice(u64 device_token)
{
    if (gate_detail::Load(g_life_token) == device_token)
        return true;
    if (UsbClassGateIsOpen(g_gate) && UsbClassGateToken(g_gate) == device_token)
        return true;
    if (gate_detail::Load(g_life_token) == device_token || gate_detail::Load(g_state.buffers_pending_reclaim) != 0u ||
        gate_detail::Load(g_state.net_unbind_pending) != 0u)
        return true;
    for (const QuarantinedDma& q : g_state.quarantined)
    {
        if (gate_detail::Load(q.token) == device_token)
            return true;
    }
    return false;
}

void ReclaimQuarantinedDmaLocked(u64 device_token)
{
    if (device_token == 0)
        return;
    for (QuarantinedDma& q : g_state.quarantined)
    {
        if (gate_detail::Load(q.token) != device_token)
            continue;
        if (q.rx_phys != mm::kNullFrame)
        {
            mm::FreeFrame(q.rx_phys);
            q.rx_phys = mm::kNullFrame;
        }
        if (q.tx_phys != mm::kNullFrame)
        {
            mm::FreeFrame(q.tx_phys);
            q.tx_phys = mm::kNullFrame;
        }
        gate_detail::Store(q.token, 0u);
    }
}

// Drop the DMA buffer references. `free_frames` returns them to the
// allocator; without it they are quarantined (and stashed by exact token in
// the bounded quarantine table so a later `dma_released=true` detach can still
// reclaim them).
void ForgetDmaBuffers(bool free_frames, u64 owner_token = 0)
{
    if (free_frames)
    {
        if (g_state.rx_buf_phys != mm::kNullFrame)
            mm::FreeFrame(g_state.rx_buf_phys);
        if (g_state.tx_buf_phys != mm::kNullFrame)
            mm::FreeFrame(g_state.tx_buf_phys);
    }
    else if (g_state.rx_buf_phys != mm::kNullFrame || g_state.tx_buf_phys != mm::kNullFrame)
    {
        if (owner_token != 0)
        {
            for (QuarantinedDma& q : g_state.quarantined)
            {
                if (gate_detail::Load(q.token) == 0)
                {
                    q.rx_phys = g_state.rx_buf_phys;
                    q.tx_phys = g_state.tx_buf_phys;
                    gate_detail::Store(q.token, owner_token);
                    break;
                }
            }
        }
        KLOG_WARN("drivers/usb/cdc-ecm", "slot not released by the controller - RX/TX buffers quarantined");
    }
    g_state.rx_buf_phys = mm::kNullFrame;
    g_state.tx_buf_phys = mm::kNullFrame;
    g_state.rx_buf_virt = nullptr;
    g_state.tx_buf_virt = nullptr;
    g_state.tx_pending_trb = 0;
    g_state.tx_recovery_needed = false;
    g_state.tx_halt_clear_needed = false;
}

void ReleaseDmaBuffers()
{
    ForgetDmaBuffers(/*free_frames=*/true);
}

// Unbind the network interface. False while the stack still holds
// admitted callbacks (DrainTimedOut): the receipt is kept and RxPollEntry /
// the next lifecycle step retries before binding anything new.
bool ReleaseNetBinding()
{
    if (!duetos::net::NetInterfaceBindingIsValid(g_state.binding))
    {
        gate_detail::Store(g_state.net_unbind_pending, 0u);
        return true;
    }
    const duetos::net::NetInterfaceUnbindResult r =
        duetos::net::NetStackUnbindInterface(g_state.binding, kUsbNetUnbindDrainTicks);
    if (r == duetos::net::NetInterfaceUnbindResult::DrainTimedOut)
    {
        gate_detail::Store(g_state.net_unbind_pending, 1u);
        KLOG_WARN_V("drivers/usb/cdc-ecm", "network unbind drain timed out - retrying on next poll/probe, iface",
                    g_state.binding.iface_index);
        return false;
    }
    g_state.binding = duetos::net::kInvalidNetInterfaceBinding;
    gate_detail::Store(g_state.net_unbind_pending, 0u);
    return true;
}

void ReapRetiredBuffersLocked(bool allow_net_unbind)
{
    if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u && UsbClassGateWaitIdle(g_gate, 0))
    {
        const bool free_frames = g_state.buffers_dma_released;
        const u64 retired_token = g_state.device_token;
        if (duetos::net::NetInterfaceBindingIsValid(g_state.binding))
            gate_detail::Store(g_state.net_unbind_pending, 1u);
        g_state.buffers_dma_released = false;
        ForgetDmaBuffers(free_frames, retired_token);
        // After the quarantine entry: MayInvolveDevice looks at both.
        gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
        g_state.slot_id = 0;
        g_state.device_token = 0;
    }
    if (allow_net_unbind && gate_detail::Load(g_state.net_unbind_pending) != 0u && !UsbClassGateIsOpen(g_gate) &&
        UsbClassGateWaitIdle(g_gate, 0))
    {
        (void)ReleaseNetBinding();
    }
}

void MaybeReapDeferredOnGateExit(bool allow_net_unbind)
{
    const bool need_bufs = gate_detail::Load(g_state.buffers_pending_reclaim) != 0u;
    const bool need_unbind = allow_net_unbind && gate_detail::Load(g_state.net_unbind_pending) != 0u;
    if (!need_bufs && !need_unbind)
        return;
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked(allow_net_unbind);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}

// Retire the current binding. The gate is closed; when `gate_drained` is false,
// a worker is still inside `g_gate` reading `g_state.binding`, `rx_buf_virt`,
// `tx_buf_virt`, and `device_token`: defer BOTH ReleaseNetBinding() and
// ForgetDmaBuffers() until the last holder leaves (MaybeReapDeferredOnGateExit)
// or ReapRetiredBuffersLocked observes the gate idle.
void RetireBinding(bool dma_released, bool gate_drained)
{
    g_state.stats.online = false;
    if (gate_drained || UsbClassGateWaitIdle(g_gate, 0))
    {
        gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
        g_state.buffers_dma_released = false;
        (void)ReleaseNetBinding();
        ForgetDmaBuffers(dma_released, g_state.device_token);
        g_state.slot_id = 0;
        g_state.device_token = 0;
        return;
    }
    g_state.buffers_dma_released = dma_released;
    if (duetos::net::NetInterfaceBindingIsValid(g_state.binding))
        gate_detail::Store(g_state.net_unbind_pending, 1u);
    gate_detail::Store(g_state.buffers_pending_reclaim, 1u);
    if (UsbClassGateWaitIdle(g_gate, 0))
        ReapRetiredBuffersLocked(/*allow_net_unbind=*/true);
}

bool BringUp(u64 device_token)
{
    KLOG_TRACE_SCOPE("drivers/usb/cdc-ecm", "BringUp");
    if (device_token == 0)
        return false;
    const LifeTokenScope life(device_token);
    const u8 slot_id = xhci::XhciDeviceSlotId(device_token);
    if (slot_id == 0)
        return false;
    g_state.slot_id = slot_id;
    g_state.device_token = device_token;

    // GET_DESCRIPTOR(Config) — first 9 bytes to learn wTotalLength,
    // then full descriptor.
    u8 hdr[9];
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, /*wIndex=*/0, hdr, sizeof(hdr)))
    {
        return false;
    }
    const u16 total = u16(u32(hdr[2]) | (u32(hdr[3]) << 8));
    if (total > 1024)
    {
        arch::SerialWrite("[cdc-ecm] config descriptor too large\n");
        return false;
    }
    // Pull the full config descriptor into an allocated page so we
    // don't need large stack arrays (no memset in freestanding).
    auto cfg_phys_r = mm::AllocateFrame();
    if (!cfg_phys_r)
        return false;
    const mm::PhysAddr cfg_phys = cfg_phys_r.value();
    auto* cfg = static_cast<u8*>(mm::PhysToVirt(cfg_phys));
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, /*wIndex=*/0, cfg, total))
    {
        KLOG_ERROR("drivers/usb/cdc-ecm", "GET_DESCRIPTOR(Config, full) failed");
        mm::FreeFrame(cfg_phys);
        return false;
    }
    const bool parsed = ParseConfigDescriptor(cfg, total, g_state);
    mm::FreeFrame(cfg_phys);
    if (!parsed)
    {
        // Not CDC-ECM — silent to avoid log noise since we probe
        // every enumerated device.
        return false;
    }

    if (!ReadMacFromString(device_token, g_state.imac_string_idx, g_state.mac))
    {
        KLOG_ERROR("drivers/usb/cdc-ecm", "failed to parse MAC from iMACAddress string descriptor");
        return false;
    }

    // SET_CONFIGURATION (no data stage).
    if (!xhci::XhciControlOutByToken(device_token, kReqTypeStandardOut, kUsbReqSetConfiguration, g_state.config_value,
                                     0, nullptr, 0))
    {
        KLOG_ERROR_V("drivers/usb/cdc-ecm", "SET_CONFIGURATION failed (config_value)", g_state.config_value);
        return false;
    }

    // SET_INTERFACE 1 on the data interface (enables bulk endpoints).
    if (!xhci::XhciControlOutByToken(device_token, kReqTypeStandardIfaceOut, kUsbReqSetInterface, /*wValue=*/1,
                                     /*wIndex=*/g_state.data_iface, nullptr, 0))
    {
        KLOG_ERROR_V("drivers/usb/cdc-ecm", "SET_INTERFACE 1 failed (data_iface)", g_state.data_iface);
        return false;
    }

    // Configure bulk endpoints in the xHCI device context.
    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, g_state.bulk_in_ep, g_state.bulk_in_mps))
    {
        KLOG_ERROR_V("drivers/usb/cdc-ecm", "configure bulk-IN failed (ep)", g_state.bulk_in_ep);
        return false;
    }
    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, g_state.bulk_out_ep, g_state.bulk_out_mps))
    {
        KLOG_ERROR_V("drivers/usb/cdc-ecm", "configure bulk-OUT failed (ep)", g_state.bulk_out_ep);
        return false;
    }

    // SET_ETHERNET_PACKET_FILTER — class request to the
    // communication interface named by the CDC Union descriptor.
    u8 comm_iface = g_state.comm_iface;
    if (!g_state.have_union)
    {
        // GAP: no Union descriptor (non-compliant device) — fall back to
        // the common "comm interface precedes its data interface"
        // layout — revisit if a device in the field breaks this.
        KLOG_ONCE_WARN("drivers/usb/cdc-ecm", "no CDC Union descriptor — assuming comm iface = data iface - 1");
        comm_iface = u8(g_state.data_iface == 0 ? 0 : g_state.data_iface - 1);
    }
    if (!xhci::XhciControlOutByToken(device_token, kReqTypeClassIfaceOut, kCdcReqSetEthernetPacketFilter,
                                     /*wValue=*/kPktFilterDefault, /*wIndex=*/comm_iface, nullptr, 0))
    {
        // Soft failure: QEMU's emulation accepts the device even
        // without this request; some real-device firmwares reject
        // it and the RX path still works. Log once at warn level
        // (not error) so the operator can correlate against any
        // RX dropouts that DO happen with a specific NIC.
        KLOG_ONCE_WARN("drivers/usb/cdc-ecm",
                       "SET_ETHERNET_PACKET_FILTER refused — continuing (some devices reject this)");
        // Don't bail — see above.
    }

    // DMA buffers (respecting AC64). Nothing has been submitted on them yet,
    // so a partial allocation can be returned outright.
    const bool ac64 = xhci::XhciDeviceAllows64BitDma(device_token);
    const mm::PhysAddr dma_cap = ac64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL};
    g_state.rx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    g_state.tx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    if (g_state.rx_buf_phys == mm::kNullFrame || g_state.tx_buf_phys == mm::kNullFrame)
    {
        KLOG_ERROR("drivers/usb/cdc-ecm", "DMA buffer allocation failed (rx or tx frame)");
        ReleaseDmaBuffers();
        return false;
    }
    g_state.rx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.rx_buf_phys));
    g_state.tx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.tx_buf_phys));
    g_state.tx_pending_trb = 0;
    g_state.tx_recovery_needed = false;
    g_state.tx_halt_clear_needed = false;

    // A device that vanished (or was reset) during bring-up is not bound.
    if (!xhci::XhciDeviceIsAlive(device_token))
    {
        ReleaseDmaBuffers();
        return false;
    }

    // Ensure the RX / deferred-unbind worker is running BEFORE binding a
    // network interface: it sleeps cleanly on the closed gate until
    // UsbClassGateOpen, and if SchedCreate fails we must not publish a binding
    // whose TX-deferred unbind has no worker to complete it.
    if (!g_state.rx_task_started)
    {
        g_state.rx_task_started = duetos::sched::SchedCreate(RxPollEntry, nullptr, "cdc-ecm-rx").created;
        if (!g_state.rx_task_started)
        {
            KLOG_ERROR("drivers/usb/cdc-ecm", "failed to spawn cdc-ecm-rx worker - aborting bring-up");
            ReleaseDmaBuffers();
            return false;
        }
    }

    duetos::net::MacAddress mac{};
    for (u32 i = 0; i < 6; ++i)
        mac.octets[i] = g_state.mac[i];
    // Bind before opening the gate: TxTrampoline refuses frames until
    // then, and a failed bind leaves nothing to unwind but the (never
    // submitted) DMA buffers.
    if (!UsbNetBindFreeInterface(mac, TxTrampoline, nullptr, &g_state.binding))
    {
        KLOG_ERROR("drivers/usb/cdc-ecm", "no free network-stack interface slot");
        ReleaseDmaBuffers();
        return false;
    }
    UsbClassGateOpen(g_gate, slot_id, device_token);
    g_state.stats.online = true;
    g_state.stats.slot_id = slot_id;
    g_state.stats.bulk_in_ep = g_state.bulk_in_ep;
    g_state.stats.bulk_out_ep = g_state.bulk_out_ep;
    g_state.stats.bulk_in_mps = g_state.bulk_in_mps;
    g_state.stats.bulk_out_mps = g_state.bulk_out_mps;
    for (u32 i = 0; i < 6; ++i)
        g_state.stats.mac[i] = g_state.mac[i];

    arch::SerialWrite("[cdc-ecm] online slot=");
    arch::SerialWriteHex(slot_id);
    arch::SerialWrite(" mac=");
    for (u32 i = 0; i < 6; ++i)
    {
        if (i != 0)
            arch::SerialWrite(":");
        arch::SerialWriteHex(g_state.mac[i]);
    }
    arch::SerialWrite(" bulk_in=");
    arch::SerialWriteHex(g_state.bulk_in_ep);
    arch::SerialWrite("/");
    arch::SerialWriteHex(g_state.bulk_in_mps);
    arch::SerialWrite(" bulk_out=");
    arch::SerialWriteHex(g_state.bulk_out_ep);
    arch::SerialWrite("/");
    arch::SerialWriteHex(g_state.bulk_out_mps);
    arch::SerialWrite(" iface=");
    arch::SerialWriteHex(g_state.binding.iface_index);
    arch::SerialWrite("\n");

    duetos::net::DhcpStart(g_state.binding.iface_index);
    return true;
}

// `only_token` limits the probe to that device; 0 tries every live one.
bool ProbeLocked(u64 only_token)
{
    ReapRetiredBuffersLocked(/*allow_net_unbind=*/false);
    if (UsbClassGateIsOpen(g_gate))
    {
        const u64 token = UsbClassGateToken(g_gate);
        if (xhci::XhciDeviceIsAlive(token))
            return true;
        // The device was reset under the binding without a detach callback
        // (xHCI shutdown / restart). Its slot is gone; whether the halted
        // controller released the buffers is unknown, so quarantine them.
        const LifeTokenScope life(token);
        const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, token);
        if (drain != UsbClassGateDrain::NotBound)
            RetireBinding(/*dma_released=*/false, drain == UsbClassGateDrain::Drained);
    }
    // A worker left inside by a timed-out drain must leave before a new
    // binding overwrites the state it may still read.
    if (!UsbClassGateWaitIdle(g_gate))
    {
        KLOG_WARN("drivers/usb/cdc-ecm", "probe deferred - a worker of the previous binding is still inside the gate");
        return false;
    }
    ReapRetiredBuffersLocked(/*allow_net_unbind=*/false);
    if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u)
        return false;
    if (!HasFreeQuarantineSlotLocked())
    {
        KLOG_WARN("drivers/usb/cdc-ecm", "probe deferred - DMA quarantine table full");
        return false;
    }
    // An earlier unbind that timed out still holds a stack slot.
    if (!ReleaseNetBinding())
        return false;

    // The xHCI event-ring consumer routes completions by TRB (events
    // it doesn't own go to the side cache our waits read), so the
    // control / bulk transfers below need no pause of the poll task.

    // First try the cheap device-level class match (token-qualified).
    const u64 class_token = only_token != 0 ? 0 : xhci::XhciFindDeviceTokenByClass(kUsbClassCdcComm, kUsbSubclassEcm);
    if (class_token != 0 && BringUp(class_token))
        return true;

    // Fall back to "walk every live device token, try-parse each". Covers the
    // composite-device case where the device reports class 0x00 or
    // 0xEF (Misc + IAD) and CDC-ECM lives at an interface.
    u64 tokens[xhci::kMaxDeviceTokens] = {only_token};
    const u32 n = only_token != 0 ? 1u : xhci::XhciEnumerateDeviceTokens(tokens, xhci::kMaxDeviceTokens);
    for (u32 i = 0; i < n; ++i)
    {
        if (tokens[i] == 0)
            continue;
        if (BringUp(tokens[i]))
            return true;
        g_state.slot_id = 0;
        g_state.device_token = 0;
        g_state.stats.online = false;
    }
    return false;
}

} // namespace

bool CdcEcmProbe()
{
    KLOG_TRACE_SCOPE("drivers/usb/cdc-ecm", "Probe");
    ::duetos::sched::MutexLock(&g_life_mutex);
    const bool ok = ProbeLocked(/*only_token=*/0);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return ok;
}

UsbClassBindResult CdcEcmProbeDevice(u64 device_token)
{
    if (device_token == 0)
        return UsbClassBindResult::Failed;
    ::duetos::sched::MutexLock(&g_life_mutex);
    (void)ProbeLocked(device_token);
    const UsbClassBindResult result = UsbClassBindOutcome(g_gate, device_token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return result;
}

bool CdcEcmDetachDevice(u64 device_token, bool dma_released)
{
    if (device_token == 0 || !MayInvolveDevice(device_token))
        return false;
    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked(/*allow_net_unbind=*/true);
    const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, device_token);
    if (drain == UsbClassGateDrain::TimedOut)
    {
        // A worker is still inside the gate (stuck in an upper-stack
        // callback): its buffers stay valid until the gate goes idle.
        KLOG_WARN_V("drivers/usb/cdc-ecm",
                    "detach drain timed out - worker still inside, buffers kept until idle, token", device_token);
    }
    if (drain != UsbClassGateDrain::NotBound)
    {
        RetireBinding(dma_released, drain == UsbClassGateDrain::Drained);
        KLOG_INFO_V("drivers/usb/cdc-ecm", "device detached - offline, token", device_token);
    }
    else if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u && g_state.device_token == device_token &&
             dma_released)
    {
        g_state.buffers_dma_released = true;
        ReapRetiredBuffersLocked(/*allow_net_unbind=*/true);
    }
    else if (dma_released)
    {
        ReclaimQuarantinedDmaLocked(device_token);
    }
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return drain != UsbClassGateDrain::NotBound;
}

CdcEcmStats CdcEcmStatsRead()
{
    return g_state.stats;
}

} // namespace duetos::drivers::usb
