/*
 * DuetOS — USB RNDIS Ethernet class driver: implementation.
 *
 * Companion to rndis.h — see there for the device-record shape
 * and integration with the network driver layer (drivers/net).
 *
 * WHAT
 *   Talks RNDIS (Microsoft's USB-Ethernet variant) over a USB
 *   bulk pair. Issues control plane (`INITIALIZE_MSG`,
 *   `QUERY_MSG` for OID values, `SET_MSG` for filter), then
 *   moves Ethernet frames through bulk-IN/OUT.
 *
 * HOW
 *   Control messages go through the device's control endpoint;
 *   data through bulk endpoints discovered from the
 *   class-specific descriptor. RNDIS frames a single Ethernet
 *   packet inside a `RNDIS_PACKET_MSG` header; the framer/
 *   deframer lives here.
 *
 *   RX keeps one bulk-IN transfer in flight; TX keeps at most one
 *   bulk-OUT transfer in flight, serialised by g_tx_mutex. A TX
 *   transfer that times out stays owned by the controller (its TRB
 *   may still run) until its completion is seen, and the TX buffer
 *   is not rewritten before then.
 *
 *   Every transfer after bring-up runs inside a UsbClassGate bound to
 *   the device incarnation (usb_class_gate.h); XhciPortDetach calls
 *   RndisDetachDevice, which closes the gate, drains the RX task and
 *   TX, unbinds the stack interface and frees the buffers once the
 *   controller has dropped the slot.
 *
 *   Every length the device reports (control replies, RX records)
 *   is bounded by what was actually transferred; see rndis_rx.h.
 */

#include "drivers/usb/rndis.h"
#include "drivers/usb/rndis_rx.h"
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

// USB descriptor types we walk to find bulk endpoints.
constexpr u8 kDescTypeConfig = 0x02;
constexpr u8 kDescTypeInterface = 0x04;
constexpr u8 kDescTypeEndpoint = 0x05;

// USB standard requests.
constexpr u8 kUsbReqGetDescriptor = 0x06;
constexpr u8 kUsbReqSetConfiguration = 0x09;
constexpr u8 kReqTypeStandardIn = 0x80;
constexpr u8 kReqTypeStandardOut = 0x00;

// RNDIS class-specific requests on EP0 (bRequest field).
constexpr u8 kRndisSendEncap = 0x00;
constexpr u8 kRndisGetEncap = 0x01;
constexpr u8 kReqTypeClassIfaceOut = 0x21; // host->dev | class | interface
constexpr u8 kReqTypeClassIfaceIn = 0xA1;  // dev->host | class | interface

// RNDIS message types (msft RNDIS spec §3.1).
constexpr u32 kRndisMsgPacket = 0x00000001;
constexpr u32 kRndisMsgInit = 0x00000002;
constexpr u32 kRndisMsgInitCmplt = 0x80000002;
constexpr u32 kRndisMsgQuery = 0x00000004;
constexpr u32 kRndisMsgQueryCmplt = 0x80000004;
constexpr u32 kRndisMsgSet = 0x00000005;
constexpr u32 kRndisMsgSetCmplt = 0x80000005;

// RNDIS status codes.
constexpr u32 kRndisStatusSuccess = 0x00000000;

// NDIS OIDs we use.
constexpr u32 kOidGenCurrentPacketFilter = 0x0001010E;
constexpr u32 kOid8023PermanentAddress = 0x01010101;

// Packet filter bits.
constexpr u32 kPktFilterDirected = 1u << 0;
constexpr u32 kPktFilterAllMulticast = 1u << 1;
constexpr u32 kPktFilterBroadcast = 1u << 2;

// MTU + buffer sizing. RNDIS adds a 44-byte header to each
// Ethernet frame, plus possible alignment padding. The RX size is
// also what INITIALIZE_MSG advertises as the host's MaxTransferSize,
// so the device never sends a transfer larger than the posted buffer.
constexpr u32 kRxBufBytes = 2048;
constexpr u32 kTxBufBytes = 2048;

// Sentinel for "XhciBulkPoll saw no completion" (it only writes
// out_bytes when it consumes one).
constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;

// RNDIS packet header (44 bytes, §3.4.4).
struct alignas(4) RndisPacketHeader
{
    u32 message_type;          // = kRndisMsgPacket
    u32 message_length;        // total bytes (header + data)
    u32 data_offset;           // offset from this field to data start
    u32 data_length;           // ethernet payload size
    u32 oob_data_offset;       // 0
    u32 oob_data_length;       // 0
    u32 num_oob_data_elements; // 0
    u32 per_pkt_info_offset;   // 0
    u32 per_pkt_info_length;   // 0
    u32 vc_handle;             // 0
    u32 reserved;              // 0
};
static_assert(sizeof(RndisPacketHeader) == 44, "RNDIS_PACKET_MSG header must be 44 bytes");

constexpr u32 kMaxQuarantinedBindings = 8u;

struct QuarantinedDma
{
    u64 token;
    mm::PhysAddr rx_phys;
    mm::PhysAddr tx_phys;
};

struct RndisState
{
    u8 slot_id;
    u64 device_token; // device incarnation for token-routed xHCI transfers (kept intact until gate is idle)
    u8 mac[6];
    u8 ctrl_iface; // class-IFACE wIndex for SEND_/GET_ENCAPSULATED
    u8 bulk_in_ep;
    u8 bulk_out_ep;
    u16 bulk_in_mps;
    u16 bulk_out_mps;
    u32 next_request_id;
    u32 device_max_xfer;
    u32 packet_alignment;
    net::NetInterfaceBinding binding; // owned stack binding; generation 0 = none
    bool rx_task_started;             // the single rndis-rx task is running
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

    RndisStats stats;
};

constinit RndisState g_state = {};

// Binds every transfer to the device incarnation brought up (see
// usb_class_gate.h). Open == the driver is online.
constinit UsbClassGate g_gate = {};

// Serialises TX: one bulk-OUT transfer and one writer of tx_buf at a
// time. Held across XhciBulkPoll (which sleeps), so a sleeping mutex.
constinit ::duetos::sched::Mutex g_tx_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// Serialises the binding lifecycle (probe / bring-up vs the detach
// callback). Lock order: g_life_mutex before g_tx_mutex; the detach
// path never takes g_tx_mutex (the gate drain covers TX).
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

// Little-endian u32 read/write helpers — RNDIS messages are LE on
// the wire. The kernel runs on x86_64 (LE) so a direct memcpy
// works, but go through helpers for explicitness.
u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

void StoreLeU32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFF);
    p[1] = u8((v >> 8) & 0xFF);
    p[2] = u8((v >> 16) & 0xFF);
    p[3] = u8((v >> 24) & 0xFF);
}

bool RndisSendCommand(const u8* msg, u16 len)
{
    ++g_state.stats.control_msgs;
    if (!xhci::XhciControlOutByToken(g_state.device_token, kReqTypeClassIfaceOut, kRndisSendEncap,
                                     /*wValue=*/0, /*wIndex=*/g_state.ctrl_iface, msg, len))
    {
        ++g_state.stats.control_failures;
        return false;
    }
    return true;
}

// GET_ENCAPSULATED_RESPONSE. Succeeds only when the device sent at
// least `min_len` bytes and the reply's own MessageLength fits inside
// what was actually received; bytes past `*out_got` are zero.
bool RndisFetchResponse(u8* buf, u16 len, u16 min_len, u16* out_got)
{
    u16 got = 0;
    if (!xhci::XhciControlInActualByToken(g_state.device_token, kReqTypeClassIfaceIn, kRndisGetEncap,
                                          /*wValue=*/0, /*wIndex=*/g_state.ctrl_iface, buf, len, &got))
    {
        ++g_state.stats.control_failures;
        return false;
    }
    if (got < min_len || got < 8 || LeU32(buf + 4) > got || LeU32(buf + 4) < min_len)
    {
        ++g_state.stats.control_failures;
        return false;
    }
    if (out_got != nullptr)
        *out_got = got;
    return true;
}

// Send INITIALIZE_MSG, fetch INITIALIZE_CMPLT, learn max_transfer_size.
bool RndisInitialize()
{
    u8 msg[24];
    StoreLeU32(msg + 0, kRndisMsgInit);
    StoreLeU32(msg + 4, 24);                        // MessageLength
    StoreLeU32(msg + 8, ++g_state.next_request_id); // RequestID
    StoreLeU32(msg + 12, 1);                        // MajorVersion
    StoreLeU32(msg + 16, 0);                        // MinorVersion
    StoreLeU32(msg + 20, kRxBufBytes);              // MaxTransferSize host can RX
    if (!RndisSendCommand(msg, sizeof(msg)))
        return false;

    u8 reply[52];
    if (!RndisFetchResponse(reply, sizeof(reply), /*min_len=*/44, nullptr))
        return false;
    if (LeU32(reply + 0) != kRndisMsgInitCmplt)
        return false;
    if (LeU32(reply + 12) != kRndisStatusSuccess)
        return false;

    // Reply layout (RNDIS spec §3.2.2):
    //   off 0  MessageType, off 4  MessageLength, off 8  RequestID,
    //   off 12 Status, off 16 MajorVersion, off 20 MinorVersion,
    //   off 24 DeviceFlags, off 28 Medium,
    //   off 32 MaxPacketsPerTransfer,
    //   off 36 MaxTransferSize  (← what we want)
    //   off 40 PacketAlignmentFactor (log2; 0 = byte-aligned)
    g_state.device_max_xfer = LeU32(reply + 36);
    g_state.packet_alignment = LeU32(reply + 40);
    g_state.stats.device_max_xfer = g_state.device_max_xfer;
    g_state.stats.packet_alignment = g_state.packet_alignment;
    return true;
}

bool RndisSetU32Oid(u32 oid, u32 value)
{
    u8 msg[32];
    StoreLeU32(msg + 0, kRndisMsgSet);
    StoreLeU32(msg + 4, 32);                        // MessageLength
    StoreLeU32(msg + 8, ++g_state.next_request_id); // RequestID
    StoreLeU32(msg + 12, oid);
    StoreLeU32(msg + 16, 4);  // InfoBufferLength
    StoreLeU32(msg + 20, 20); // InfoBufferOffset (from start of RequestID)
    StoreLeU32(msg + 24, 0);  // Reserved
    StoreLeU32(msg + 28, value);
    if (!RndisSendCommand(msg, sizeof(msg)))
        return false;

    u8 reply[16];
    if (!RndisFetchResponse(reply, sizeof(reply), /*min_len=*/16, nullptr))
        return false;
    if (LeU32(reply + 0) != kRndisMsgSetCmplt)
        return false;
    if (LeU32(reply + 12) != kRndisStatusSuccess)
        return false;
    return true;
}

bool RndisQueryMac(u8 mac_out[6])
{
    u8 msg[28];
    StoreLeU32(msg + 0, kRndisMsgQuery);
    StoreLeU32(msg + 4, 28);                        // MessageLength
    StoreLeU32(msg + 8, ++g_state.next_request_id); // RequestID
    StoreLeU32(msg + 12, kOid8023PermanentAddress);
    StoreLeU32(msg + 16, 0); // InfoBufferLength (0 for queries)
    StoreLeU32(msg + 20, 0); // InfoBufferOffset
    StoreLeU32(msg + 24, 0); // Reserved
    if (!RndisSendCommand(msg, sizeof(msg)))
        return false;

    u8 reply[64];
    u16 got = 0;
    if (!RndisFetchResponse(reply, sizeof(reply), /*min_len=*/24, &got))
        return false;
    if (LeU32(reply + 0) != kRndisMsgQueryCmplt)
        return false;
    if (LeU32(reply + 12) != kRndisStatusSuccess)
        return false;
    const u32 info_len = LeU32(reply + 16);
    const u32 info_off = LeU32(reply + 20);
    if (info_len < 6)
        return false;
    // info_off is from the start of RequestID (offset 8); add 8 to
    // get an absolute offset into the reply buffer.
    //
    // Overflow-safe bound: a malicious peer that returns info_off
    // close to UINT32_MAX would make `8 + info_off` wrap u32 small.
    // Compare the difference against the bytes actually received
    // (got >= 24 here, so `got - 14` cannot underflow) — the MAC must
    // come from this reply, not from the zero fill behind it.
    if (info_off > u32(got) - 14u)
        return false;
    const u32 abs = 8 + info_off;
    for (u32 i = 0; i < 6; ++i)
        mac_out[i] = reply[abs + i];
    return true;
}

// Walk the configuration descriptor to find the comm interface
// number (where RNDIS lives) + the bulk endpoints. RNDIS uses
// the same interface layout as CDC-ECM but the comm interface
// has subclass 0x02 (ACM-style) protocol 0xFF (vendor / RNDIS).
bool RndisParseConfig(const u8* buf, u32 total, RndisState& s)
{
    if (total < 9 || buf[1] != kDescTypeConfig)
        return false;
    const u8 config_value = buf[5];
    s.ctrl_iface = 0xFF; // sentinel
    bool got_bulk_in = false;
    bool got_bulk_out = false;
    bool got_ctrl_iface = false;
    u8 cur_iface_class = 0xFF;
    u8 cur_iface_alt = 0xFF;
    u8 cur_iface = 0xFF;
    for (u32 off = 0; off + 2 <= total;)
    {
        const u8 desc_len = buf[off];
        const u8 desc_type = buf[off + 1];
        if (desc_len < 2 || off + desc_len > total)
            break;
        if (desc_type == kDescTypeInterface && desc_len >= 9)
        {
            cur_iface = buf[off + 2];
            cur_iface_alt = buf[off + 3];
            cur_iface_class = buf[off + 5];
            const u8 sub = buf[off + 6];
            const u8 prot = buf[off + 7];
            if (UsbIsRndisControl(cur_iface_class, sub, prot) && cur_iface_alt == 0)
            {
                s.ctrl_iface = cur_iface;
                got_ctrl_iface = true;
            }
        }
        else if (desc_type == kDescTypeEndpoint && desc_len >= 7)
        {
            // Find bulk endpoints inside the data interface. RNDIS
            // data interface follows the comm interface at
            // bInterfaceNumber+1, class 0x0A. We accept any alt.
            if (cur_iface_class == 0x0A)
            {
                const u8 ep_addr = buf[off + 2];
                const u8 attr = buf[off + 3];
                if ((attr & 0x03) == 0x02 /* bulk */)
                {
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
                }
            }
        }
        off += desc_len;
    }
    if (got_ctrl_iface && got_bulk_in && got_bulk_out)
    {
        // BringUp reads bConfigurationValue straight from the
        // descriptor (cfg[5]) for SET_CONFIGURATION, so the parsed
        // copy is not kept.
        (void)config_value;
        return true;
    }
    return false;
}

// Largest RNDIS_PACKET_MSG (header + frame) one bulk-OUT transfer may
// carry: the TX buffer, further capped by the device's
// INITIALIZE_CMPLT MaxTransferSize when it reported one.
u32 TxLimitBytes()
{
    const u32 dev_max = g_state.device_max_xfer;
    return (dev_max != 0 && dev_max < kTxBufBytes) ? dev_max : kTxBufBytes;
}

// Caller holds g_tx_mutex and is inside g_gate.
bool RndisSendLocked(const u8* data, u32 len)
{
    // A device MaxTransferSize too small for the header alone admits
    // no frame at all (and must not underflow the bound below).
    const u32 limit = TxLimitBytes();
    if (data == nullptr || len == 0 || limit <= sizeof(RndisPacketHeader) || len > limit - sizeof(RndisPacketHeader))
        return false;
    // A previous transfer whose reclaim failed may still be queued (owning
    const u64 token = g_state.device_token;
    if (token == 0 || g_state.tx_buf_virt == nullptr)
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
    const u32 total = sizeof(RndisPacketHeader) + len;
    auto* hdr = reinterpret_cast<RndisPacketHeader*>(g_state.tx_buf_virt);
    hdr->message_type = kRndisMsgPacket;
    hdr->message_length = total;
    hdr->data_offset = sizeof(RndisPacketHeader) - 8; // offset relative to "DataOffset" field (offset 8 in header)
    hdr->data_length = len;
    hdr->oob_data_offset = 0;
    hdr->oob_data_length = 0;
    hdr->num_oob_data_elements = 0;
    hdr->per_pkt_info_offset = 0;
    hdr->per_pkt_info_length = 0;
    hdr->vc_handle = 0;
    hdr->reserved = 0;
    u8* payload = g_state.tx_buf_virt + sizeof(RndisPacketHeader);
    for (u32 i = 0; i < len; ++i)
        payload[i] = data[i];
    const u64 trb_phys = xhci::XhciBulkSubmitByToken(token, g_state.bulk_out_ep, g_state.tx_buf_phys, total);
    if (trb_phys == 0)
    {
        ++g_state.stats.tx_failures;
        return false;
    }
    u32 sent = kPollNoCompletion;
    if (!xhci::XhciBulkPollByToken(token, g_state.bulk_out_ep, trb_phys, &sent, /*timeout_us=*/50000))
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
                KLOG_WARN_V("drivers/usb/rndis", "bulk-OUT timed out and endpoint reclaim failed - TX paused, trb",
                            trb_phys);
            }
            else
            {
                g_state.tx_recovery_needed = true;
                KLOG_WARN_V("drivers/usb/rndis", "bulk-OUT failed and endpoint reclaim failed - TX paused, trb",
                            trb_phys);
            }
        }
        else if (r.was_halted && !r.device_halt_cleared)
        {
            g_state.tx_halt_clear_needed = true;
            KLOG_WARN_V("drivers/usb/rndis", "bulk-OUT CLEAR_FEATURE(ENDPOINT_HALT) failed - TX paused, ep",
                        g_state.bulk_out_ep);
        }
        ++g_state.stats.tx_failures;
        return false;
    }
    ++g_state.stats.tx_packets;
    g_state.stats.tx_bytes += len;
    return true;
}

void MaybeReapDeferredOnGateExit(bool allow_net_unbind);

bool RndisSendImpl(const u8* data, u32 len)
{
    ::duetos::sched::MutexLock(&g_tx_mutex);
    bool ok = false;
    bool need_reap = false;
    if (UsbClassGateEnterByToken(g_gate, &need_reap))
    {
        ok = RndisSendLocked(data, len);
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
    if (len == 0 || len > kTxBufBytes - sizeof(RndisPacketHeader))
        return false;
    return RndisSendImpl(static_cast<const u8*>(frame), static_cast<u32>(len));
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
    // Short timeout per poll cycle so an offline transition is
    // noticed promptly. Keep the same pending_trb across timeouts
    // so the ring does not wrap or race DMA against rx_buf_virt
    // parsing.
    if (xhci::XhciBulkPollByToken(token, g_state.bulk_in_ep, pending_trb, &got, /*timeout_us=*/5000))
    {
        pending_trb = 0;
        if (got > kRxBufBytes)
            got = kRxBufBytes;
        // Each transfer can carry one or more RNDIS_PACKET_MSG
        // records back to back; rndis_rx.h bounds every device-
        // supplied length against the bytes actually received.
        const RndisRxWalkResult walk =
            RndisWalkRxRecords(g_state.rx_buf_virt, got,
                               [](const u8* frame, u32 frame_len)
                               {
                                   ++g_state.stats.rx_packets;
                                   g_state.stats.rx_bytes += frame_len;
                                   duetos::net::NetStackInjectRx(g_state.binding, frame, frame_len);
                               });
        g_state.stats.rx_dropped += walk.dropped;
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
        KLOG_WARN("drivers/usb/rndis", "slot not released by the controller - RX/TX buffers quarantined");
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
        KLOG_WARN_V("drivers/usb/rndis", "network unbind drain timed out - retrying on next poll/probe, iface",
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
    KLOG_TRACE_SCOPE("drivers/usb/rndis", "BringUp");
    if (device_token == 0)
        return false;
    const LifeTokenScope life(device_token);
    const u8 slot_id = xhci::XhciDeviceSlotId(device_token);
    if (slot_id == 0)
        return false;
    g_state.slot_id = slot_id;
    g_state.device_token = device_token;
    g_state.next_request_id = 0;

    // Pull the full config descriptor.
    u8 hdr[9];
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, /*wIndex=*/0, hdr, sizeof(hdr)))
        return false;
    const u16 total = u16(u32(hdr[2]) | (u32(hdr[3]) << 8));
    if (total > 1024)
        return false;
    auto cfg_phys_r = mm::AllocateFrame();
    if (!cfg_phys_r)
        return false;
    const mm::PhysAddr cfg_phys = cfg_phys_r.value();
    auto* cfg = static_cast<u8*>(mm::PhysToVirt(cfg_phys));
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, /*wIndex=*/0, cfg, total))
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }

    if (!RndisParseConfig(cfg, total, g_state))
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }
    const u8 config_value = cfg[5];
    mm::FreeFrame(cfg_phys);

    // SET_CONFIGURATION.
    if (!xhci::XhciControlOutByToken(device_token, kReqTypeStandardOut, kUsbReqSetConfiguration, config_value, 0,
                                     nullptr, 0))
    {
        KLOG_ERROR("drivers/usb/rndis", "SET_CONFIGURATION failed");
        return false;
    }

    // Configure both bulk endpoints.
    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, g_state.bulk_in_ep, g_state.bulk_in_mps))
    {
        KLOG_ERROR_V("drivers/usb/rndis", "configure bulk-IN failed (ep)", g_state.bulk_in_ep);
        return false;
    }
    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, g_state.bulk_out_ep, g_state.bulk_out_mps))
    {
        KLOG_ERROR_V("drivers/usb/rndis", "configure bulk-OUT failed (ep)", g_state.bulk_out_ep);
        return false;
    }

    // RNDIS protocol bring-up.
    if (!RndisInitialize())
    {
        KLOG_ERROR("drivers/usb/rndis", "INITIALIZE failed");
        return false;
    }
    if (!RndisSetU32Oid(kOidGenCurrentPacketFilter, kPktFilterDirected | kPktFilterBroadcast | kPktFilterAllMulticast))
    {
        KLOG_ERROR("drivers/usb/rndis", "SET packet filter failed");
        return false;
    }
    if (!RndisQueryMac(g_state.mac))
    {
        KLOG_ERROR("drivers/usb/rndis", "QUERY mac failed");
        return false;
    }

    // DMA buffers (respecting AC64). Nothing has been submitted on them yet,
    // so a partial allocation can be returned outright.
    const bool ac64 = xhci::XhciDeviceAllows64BitDma(device_token);
    const mm::PhysAddr dma_cap = ac64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL};
    g_state.rx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    g_state.tx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    if (g_state.rx_buf_phys == mm::kNullFrame || g_state.tx_buf_phys == mm::kNullFrame)
    {
        KLOG_ERROR("drivers/usb/rndis", "DMA buffer allocation failed (rx or tx frame)");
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
        g_state.rx_task_started = duetos::sched::SchedCreate(RxPollEntry, nullptr, "rndis-rx").created;
        if (!g_state.rx_task_started)
        {
            KLOG_ERROR("drivers/usb/rndis", "failed to spawn rndis-rx worker - aborting bring-up");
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
        KLOG_ERROR("drivers/usb/rndis", "no free network-stack interface slot");
        ReleaseDmaBuffers();
        return false;
    }
    UsbClassGateOpen(g_gate, slot_id, device_token);
    g_state.stats.online = true;
    g_state.stats.slot_id = slot_id;
    for (u32 i = 0; i < 6; ++i)
        g_state.stats.mac[i] = g_state.mac[i];

    arch::SerialWrite("[rndis] online slot=");
    arch::SerialWriteHex(slot_id);
    arch::SerialWrite(" mac=");
    for (u32 i = 0; i < 6; ++i)
    {
        if (i != 0)
            arch::SerialWrite(":");
        arch::SerialWriteHex(g_state.mac[i]);
    }
    arch::SerialWrite(" max_xfer=");
    arch::SerialWriteHex(g_state.device_max_xfer);
    arch::SerialWrite(" bulk_in=");
    arch::SerialWriteHex(g_state.bulk_in_ep);
    arch::SerialWrite(" bulk_out=");
    arch::SerialWriteHex(g_state.bulk_out_ep);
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
        KLOG_WARN("drivers/usb/rndis", "probe deferred - a worker of the previous binding is still inside the gate");
        return false;
    }
    ReapRetiredBuffersLocked(/*allow_net_unbind=*/false);
    if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u)
        return false;
    if (!HasFreeQuarantineSlotLocked())
    {
        KLOG_WARN("drivers/usb/rndis", "probe deferred - DMA quarantine table full");
        return false;
    }
    // An earlier unbind that timed out still holds a stack slot.
    if (!ReleaseNetBinding())
        return false;

    // The xHCI event-ring consumer routes completions by TRB, so the
    // control / bulk transfers below need no pause of the poll task.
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

bool RndisProbe()
{
    KLOG_TRACE_SCOPE("drivers/usb/rndis", "Probe");
    ::duetos::sched::MutexLock(&g_life_mutex);
    const bool ok = ProbeLocked(/*only_token=*/0);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return ok;
}

UsbClassBindResult RndisProbeDevice(u64 device_token)
{
    if (device_token == 0)
        return UsbClassBindResult::Failed;
    ::duetos::sched::MutexLock(&g_life_mutex);
    (void)ProbeLocked(device_token);
    const UsbClassBindResult result = UsbClassBindOutcome(g_gate, device_token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return result;
}

bool RndisDetachDevice(u64 device_token, bool dma_released)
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
        KLOG_WARN_V("drivers/usb/rndis", "detach drain timed out - worker still inside, buffers kept until idle, token",
                    device_token);
    }
    if (drain != UsbClassGateDrain::NotBound)
    {
        RetireBinding(dma_released, drain == UsbClassGateDrain::Drained);
        KLOG_INFO_V("drivers/usb/rndis", "device detached - offline, token", device_token);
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

RndisStats RndisStatsRead()
{
    return g_state.stats;
}

} // namespace duetos::drivers::usb
