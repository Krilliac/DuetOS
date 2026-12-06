#include "drivers/usb/btusb.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "sched/sched.h"

namespace duetos::drivers::usb
{

namespace
{

// EP0 request-type bytes (mirrors cdc_ecm.cpp's local set).
constexpr u8 kReqTypeStandardIn = 0x80;  // dev->host | standard | device
constexpr u8 kReqTypeStandardOut = 0x00; // host->dev | standard | device

constexpr u8 kUsbReqGetDescriptor = 0x06;
constexpr u8 kUsbReqSetConfiguration = 0x09;
constexpr u8 kDescTypeConfig = 0x02;
constexpr u8 kDescTypeInterface = 0x04;
constexpr u8 kDescTypeEndpoint = 0x05;

// USB endpoint bmAttributes transfer-type field (bits 1:0).
constexpr u8 kEpXferBulk = 0x02;
constexpr u8 kEpXferInterrupt = 0x03;

// Bluetooth primary interface identity (Vol 4 Part B §2.1).
constexpr u8 kBtIfaceClass = 0xE0;
constexpr u8 kBtIfaceSubclass = 0x01;
constexpr u8 kBtIfaceProtocol = 0x01;

constexpr u32 kAclRxBufBytes = 4096;

// Minimum bytes for a hand-off to the HID stack: a valid HCI ACL
// packet is at least its 4-byte header (handle + length).
constexpr u32 kAclMinBytes = 4;

// Fixed xHCI Interval for the HCI event endpoint (period = 2^N ×
// 125 µs; N=6 → 8 ms). HCI events are not isochronous and we drain
// the ring in a task with its own timeout, so the exact period is
// not latency-critical. GAP: not derived from the descriptor's
// bInterval — fine for events, would need refining for an
// isochronous (SCO) path which v0 does not have.
constexpr u8 kEvtInterval = 6;

constexpr u32 kEvtRxBufBytes = 260; // HCI event max = 2-byte hdr + 255 params.

struct BtusbState
{
    bool online;
    u8 slot_id;
    u8 acl_in_ep;
    u16 acl_in_mps;
    u8 acl_out_ep;
    u16 acl_out_mps;
    u8 event_in_ep;
    u16 event_in_mps;
    u32 diag_slot;
    bool diag_slot_valid;
    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    mm::PhysAddr evt_buf_phys;
    u8* evt_buf_virt;
    mm::PhysAddr tx_buf_phys;
    u8* tx_buf_virt;
    BtusbAclTxHook acl_tx_hook;
    void* acl_tx_ctx;
    BtusbAclIngressHook acl_ingress_hook;
    void* acl_ingress_ctx;
    BtusbStats stats;
};

constinit BtusbState g_state{};

constexpr u16 kOcfLeCreateConnection = 0x000Du;

void WriteLe16Local(u8* dst, u16 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

// Pure: a received bulk-IN length is worth handing to the HID
// stack iff it could contain at least an ACL header. Exposed shape
// so the self-test can pin the boundary.
bool AclAcceptLen(u32 got)
{
    return got >= kAclMinBytes;
}

// Pure: walk a USB configuration descriptor and classify the
// Bluetooth primary interface's endpoints. Returns true iff the
// ACL bulk-IN + bulk-OUT pair (mandatory for the keyboard data
// path) were found. The interrupt-IN (events) endpoint is recorded
// when present but is not required by v0 (see GAP). Bounds-checked
// against `len`; a malformed descriptor yields false.
bool ClassifyEndpoints(const u8* cfg, u32 len, u8* acl_in, u16* acl_in_mps, u8* acl_out, u16* acl_out_mps, u8* event_in,
                       u16* event_in_mps)
{
    if (cfg == nullptr || acl_in == nullptr || acl_out == nullptr || event_in == nullptr || event_in_mps == nullptr)
        return false;
    *acl_in = 0;
    *acl_out = 0;
    *event_in = 0;
    *acl_in_mps = 0;
    *acl_out_mps = 0;
    *event_in_mps = 0;

    bool in_bt_iface = false;
    bool got_in = false;
    bool got_out = false;
    u32 off = 0;
    while (off + 2 <= len)
    {
        const u8 desc_len = cfg[off];
        const u8 desc_type = cfg[off + 1];
        if (desc_len < 2 || off + desc_len > len)
            break;

        if (desc_type == kDescTypeInterface && desc_len >= 9)
        {
            const u8 if_class = cfg[off + 5];
            const u8 if_sub = cfg[off + 6];
            const u8 if_proto = cfg[off + 7];
            in_bt_iface = (if_class == kBtIfaceClass && if_sub == kBtIfaceSubclass && if_proto == kBtIfaceProtocol);
        }
        else if (desc_type == kDescTypeEndpoint && desc_len >= 7 && in_bt_iface)
        {
            const u8 ep_addr = cfg[off + 2];
            const u8 attr = cfg[off + 3];
            const u16 mps = u16(u16(cfg[off + 4]) | (u16(cfg[off + 5]) << 8));
            const bool is_in = (ep_addr & 0x80) != 0;
            switch (attr & 0x03)
            {
            case kEpXferBulk:
                if (is_in)
                {
                    *acl_in = ep_addr;
                    *acl_in_mps = mps;
                    got_in = true;
                }
                else
                {
                    *acl_out = ep_addr;
                    *acl_out_mps = mps;
                    got_out = true;
                }
                break;
            case kEpXferInterrupt:
                if (is_in)
                {
                    *event_in = ep_addr;
                    *event_in_mps = mps;
                }
                break;
            default:
                break;
            }
        }
        off += desc_len;
    }
    return got_in && got_out;
}

// Push one HCI Command down EP0 via the Bluetooth class request.
bool SendHciCommand(u8 slot_id, const u8* cmd, u16 cmd_len)
{
    const bool ok = xhci::XhciControlOut(slot_id, kBtusbReqTypeHciCommand, kBtusbReqHciCommand,
                                         /*wValue=*/0, /*wIndex=*/0, cmd, cmd_len);
    if (ok)
        ++g_state.stats.hci_cmds_sent;
    return ok;
}

// ACL egress sink registered with the HID stack: ship one host->
// controller ACL packet (today only the small ATT Handle Value
// Confirmation) out the bulk-OUT endpoint. Called from the single
// ACL RX pump task (BtHidDeliverAcl), so the shared tx buffer needs
// no extra serialisation; the short poll bounds the RX-pump stall.
void AclTxSink(const u8* pkt, u32 len)
{
    if (pkt == nullptr || len == 0 || g_state.tx_buf_virt == nullptr || !g_state.online)
        return;
    if (len > mm::kPageSize)
        return; // confirmations are ~9 bytes; never near a page
    for (u32 i = 0; i < len; ++i)
        g_state.tx_buf_virt[i] = pkt[i];
    const u64 trb = xhci::XhciBulkSubmit(g_state.slot_id, g_state.acl_out_ep, g_state.tx_buf_phys, len);
    if (trb == 0)
        return;
    if (xhci::XhciBulkPoll(g_state.slot_id, g_state.acl_out_ep, trb, nullptr, /*timeout_us=*/50000))
        ++g_state.stats.acl_packets_tx;
}

// Parse + act on one HCI event packet from the interrupt-IN
// endpoint. Records it in the diag ring, stamps the adapter on the
// identity bring-up responses, and tears down a HID connection on
// Disconnection_Complete. Pure w.r.t. btusb state (only touches the
// kernel-owned diag + HID tables) so the self-test can drive it
// with canned event bytes.
void ProcessHciEvent(const u8* buf, u32 len)
{
    using namespace duetos::net::bluetooth;
    HciEventHeader hdr;
    if (!HciParseEventHeader(buf, len, &hdr))
        return;

    if (g_state.diag_slot_valid)
        BluetoothDiagRecordEvent(g_state.diag_slot, hdr);

    if (hdr.event_code == kEvtCommandComplete)
    {
        HciCommandComplete cc;
        if (!HciParseCommandComplete(buf, len, &cc) || cc.return_parameters == nullptr)
            return;
        if (!g_state.diag_slot_valid)
            return;
        if (cc.command_opcode == HciOpcode(kOgfInformational, kOcfReadLocalVersion))
        {
            HciReadLocalVersion v;
            if (HciParseReadLocalVersion(cc.return_parameters, cc.return_parameters_size, &v) && v.status == 0)
                BluetoothDiagStampLocalVersion(g_state.diag_slot, v);
        }
        else if (cc.command_opcode == HciOpcode(kOgfInformational, kOcfReadBdAddr))
        {
            HciReadBdAddr a;
            if (HciParseReadBdAddr(cc.return_parameters, cc.return_parameters_size, &a) && a.status == 0)
                BluetoothDiagStampBdAddr(g_state.diag_slot, a);
        }
        return;
    }

    if (hdr.event_code == kEvtDisconnectionComplete)
    {
        // §7.7.5: [0]=status, [1..2]=connection_handle LE (12-bit), [3]=reason.
        if (hdr.parameter_total_length >= 4u && hdr.parameters != nullptr && hdr.parameters[0] == 0x00u)
        {
            const u16 handle = static_cast<u16>(
                (static_cast<u32>(hdr.parameters[1]) | (static_cast<u32>(hdr.parameters[2]) << 8)) & 0x0FFFu);
            BtHidUnregister(handle);
            BtL2capGlobalMux().DropAclConnection(handle);
        }
    }
}

// HCI event pump: drain the interrupt-IN endpoint and feed each
// event through ProcessHciEvent. Retain any timed-out pending TRB
// until completion so the ring cannot wrap onto live buffers.
void EvtRxEntry(void*)
{
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    u64 pending_trb = 0;
    for (;;)
    {
        if (!g_state.online)
        {
            pending_trb = 0;
            duetos::sched::SchedSleepTicks(10);
            continue;
        }
        if (pending_trb == 0)
        {
            pending_trb =
                xhci::XhciInterruptInSubmit(g_state.slot_id, g_state.event_in_ep, g_state.evt_buf_phys, kEvtRxBufBytes);
            if (pending_trb == 0)
            {
                duetos::sched::SchedSleepTicks(10);
                continue;
            }
        }
        u32 got = kPollNoCompletion;
        if (xhci::XhciInterruptInPoll(g_state.slot_id, g_state.event_in_ep, pending_trb, &got, /*timeout_us=*/100000))
        {
            pending_trb = 0;
            if (got >= 2 && got <= kEvtRxBufBytes)
                ProcessHciEvent(g_state.evt_buf_virt, got);
        }
        else if (got != kPollNoCompletion)
        {
            pending_trb = 0;
            duetos::sched::SchedSleepTicks(10);
        }
        else
        {
            duetos::sched::SchedSleepTicks(1);
        }
    }
}

// Real, wired keyboard data path: drain bulk-IN ACL packets and
// hand each to the HID upper stack. One report = one short ACL
// packet in practice; the stack tolerates fragmentation anyway.
void AclRxEntry(void*)
{
    using namespace duetos::net::bluetooth;
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    u64 pending_trb = 0;
    for (;;)
    {
        if (!g_state.online)
        {
            pending_trb = 0;
            duetos::sched::SchedSleepTicks(10);
            continue;
        }
        if (pending_trb == 0)
        {
            pending_trb = xhci::XhciBulkSubmit(g_state.slot_id, g_state.acl_in_ep, g_state.rx_buf_phys, kAclRxBufBytes);
            if (pending_trb == 0)
            {
                duetos::sched::SchedSleepTicks(10);
                continue;
            }
        }
        u32 got = kPollNoCompletion;
        if (xhci::XhciBulkPoll(g_state.slot_id, g_state.acl_in_ep, pending_trb, &got, /*timeout_us=*/100000))
        {
            pending_trb = 0;
            if (got <= kAclRxBufBytes && AclAcceptLen(got))
            {
                ++g_state.stats.acl_packets_rx;
                g_state.stats.acl_bytes_rx += got;
                BtusbDeliverAclPacket(g_state.rx_buf_virt, got);
            }
            else
            {
                ++g_state.stats.acl_short_drops;
            }
        }
        else if (got != kPollNoCompletion)
        {
            pending_trb = 0;
            ++g_state.stats.acl_short_drops;
            duetos::sched::SchedSleepTicks(10);
        }
        else
        {
            duetos::sched::SchedSleepTicks(1);
        }
    }
}

bool BringUp(u8 slot_id)
{
    KLOG_TRACE_SCOPE("drivers/usb/btusb", "BringUp");

    // GET_DESCRIPTOR(Config) header first to learn wTotalLength,
    // then the full descriptor.
    auto cfg_phys_r = mm::AllocateFrame();
    if (!cfg_phys_r)
        return false;
    mm::PhysAddr cfg_phys = cfg_phys_r.value();
    auto* cfg = static_cast<u8*>(mm::PhysToVirt(cfg_phys));

    if (!xhci::XhciControlIn(slot_id, kReqTypeStandardIn, kUsbReqGetDescriptor, u16(u16(kDescTypeConfig) << 8) | 0, 0,
                             cfg, 9))
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }
    const u16 total = u16(u16(cfg[2]) | (u16(cfg[3]) << 8));
    if (total < 9 || total > 1024)
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }
    if (!xhci::XhciControlIn(slot_id, kReqTypeStandardIn, kUsbReqGetDescriptor, u16(u16(kDescTypeConfig) << 8) | 0, 0,
                             cfg, total))
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }

    u8 acl_in = 0, acl_out = 0, evt_in = 0;
    u16 acl_in_mps = 0, acl_out_mps = 0, evt_in_mps = 0;
    const bool classified =
        ClassifyEndpoints(cfg, total, &acl_in, &acl_in_mps, &acl_out, &acl_out_mps, &evt_in, &evt_in_mps);
    const u8 config_value = cfg[5];
    mm::FreeFrame(cfg_phys);
    if (!classified)
        return false;

    if (!xhci::XhciControlOut(slot_id, kReqTypeStandardOut, kUsbReqSetConfiguration, config_value, 0, nullptr, 0))
        return false;

    if (!xhci::XhciConfigureBulkEndpoint(slot_id, acl_in, acl_in_mps))
        return false;
    if (!xhci::XhciConfigureBulkEndpoint(slot_id, acl_out, acl_out_mps))
        return false;

    g_state.rx_buf_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (g_state.rx_buf_phys == mm::kNullFrame)
        return false;
    g_state.rx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.rx_buf_phys));

    g_state.tx_buf_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (g_state.tx_buf_phys == mm::kNullFrame)
    {
        mm::FreeFrame(g_state.rx_buf_phys);
        g_state.rx_buf_phys = mm::kNullFrame;
        g_state.rx_buf_virt = nullptr;
        return false;
    }
    g_state.tx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.tx_buf_phys));

    g_state.slot_id = slot_id;
    g_state.acl_in_ep = acl_in;
    g_state.acl_in_mps = acl_in_mps;
    g_state.acl_out_ep = acl_out;
    g_state.acl_out_mps = acl_out_mps;
    g_state.event_in_ep = evt_in;
    g_state.event_in_mps = evt_in_mps;

    // Register a diag adapter so the `bt` shell command shows the
    // controller and the event pump has a slot to stamp/record into.
    {
        auto reg =
            duetos::net::bluetooth::BluetoothDiagRegisterAdapter(duetos::net::bluetooth::BluetoothTransport::Usb);
        if (reg.has_value())
        {
            g_state.diag_slot = reg.value();
            g_state.diag_slot_valid = true;
            duetos::net::bluetooth::BluetoothDiagSetName(g_state.diag_slot, "btusb");
        }
    }

    // Configure + drain the HCI event interrupt-IN endpoint if the
    // device exposes one (it is mandatory per the BT USB transport
    // spec; a device without it can still pump ACL but won't report
    // bring-up responses).
    bool evt_ok = false;
    if (evt_in != 0 && evt_in_mps != 0 &&
        xhci::XhciConfigureInterruptInEndpoint(slot_id, evt_in, evt_in_mps, kEvtInterval))
    {
        g_state.evt_buf_phys = mm::AllocateFrame().value_or(mm::kNullFrame);
        if (g_state.evt_buf_phys != mm::kNullFrame)
        {
            g_state.evt_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.evt_buf_phys));
            evt_ok = true;
        }
    }

    // HCI identity bring-up. With the event endpoint drained, the
    // EvtRxEntry pump reads the Command_Complete answers and stamps
    // the diag adapter (version + BD_ADDR). Build via the shared
    // HCI encoder.
    u8 cmd[8];
    u32 n = duetos::net::bluetooth::HciBuildCmdReset(cmd, sizeof(cmd));
    if (n != 0)
        SendHciCommand(slot_id, cmd, u16(n));
    n = duetos::net::bluetooth::HciBuildCmd(cmd, sizeof(cmd), duetos::net::bluetooth::kOgfInformational,
                                            duetos::net::bluetooth::kOcfReadLocalVersion);
    if (n != 0)
        SendHciCommand(slot_id, cmd, u16(n));
    n = duetos::net::bluetooth::HciBuildCmd(cmd, sizeof(cmd), duetos::net::bluetooth::kOgfInformational,
                                            duetos::net::bluetooth::kOcfReadBdAddr);
    if (n != 0)
        SendHciCommand(slot_id, cmd, u16(n));

    g_state.online = true;
    g_state.stats.online = true;
    g_state.stats.slot_id = slot_id;
    g_state.stats.acl_in_ep = acl_in;
    g_state.stats.acl_out_ep = acl_out;
    g_state.stats.event_in_ep = evt_in;

    // Wire the HID stack's ACL egress (ATT Handle Value Confirmation
    // for indication-type keyboards) to the bulk-OUT endpoint before
    // the RX pump can deliver an indication.
    duetos::net::bluetooth::BtHidSetAclSink(AclTxSink);

    if (evt_ok)
        duetos::sched::SchedCreate(EvtRxEntry, nullptr, "btusb-evt-rx");
    duetos::sched::SchedCreate(AclRxEntry, nullptr, "btusb-acl-rx");
    KLOG_INFO("drivers/usb/btusb", "online — ACL + event RX pumps started");
    return true;
}

} // namespace

bool BtusbProbe()
{
    if (g_state.online)
        return true;

    xhci::XhciPauseEventConsumer(true);
    duetos::sched::SchedSleepTicks(1);

    bool ok = false;
    u8 slot = xhci::XhciFindDeviceByClass(kUsbClassWireless, kUsbWirelessSubclassRf);
    if (slot != 0 && BringUp(slot))
    {
        ok = true;
    }
    else
    {
        u8 slots[8];
        const u32 cnt = xhci::XhciEnumerateDevices(slots, 8);
        for (u32 i = 0; i < cnt && !ok; ++i)
        {
            if (slots[i] != 0 && BringUp(slots[i]))
                ok = true;
        }
    }

    // Leave the consumer paused on success for the same reason
    // cdc-ecm does: the ACL RX task races HidPollEntry on the
    // shared event ring until the TRB-dispatch slice lands. With no
    // HID device on a BT-only config the drain is a no-op.
    if (!ok)
        xhci::XhciPauseEventConsumer(false);
    return ok;
}

BtusbStats BtusbStatsRead()
{
    return g_state.stats;
}

u32 BtusbBuildLeScanEnableCmd(u8* out, u32 out_cap, bool enable, bool filter_duplicates)
{
    return duetos::net::bluetooth::HciBuildCmdLeSetScanEnable(out, out_cap, enable ? 1u : 0u,
                                                              filter_duplicates ? 1u : 0u);
}

u32 BtusbBuildLeCreateConnectionCmd(u8* out, u32 out_cap, u16 scan_interval, u16 scan_window, u8 peer_addr_type,
                                    const u8 peer_addr[6], u16 conn_interval_min, u16 conn_interval_max,
                                    u16 max_latency, u16 supervision_timeout)
{
    if (out == nullptr || peer_addr == nullptr)
        return 0u;
    if (scan_interval < 0x0004u || scan_interval > 0x4000u || scan_window < 0x0004u || scan_window > scan_interval)
        return 0u;
    if (peer_addr_type > 0x03u)
        return 0u;
    if (conn_interval_min < 0x0006u || conn_interval_max > 0x0C80u || conn_interval_min > conn_interval_max)
        return 0u;
    if (max_latency > 0x01F3u || supervision_timeout < 0x000Au || supervision_timeout > 0x0C80u)
        return 0u;

    // Bluetooth Core 5.4 Vol 4 Part E §7.8.12: 25 parameter bytes.
    u8 p[25] = {};
    WriteLe16Local(p + 0, scan_interval);
    WriteLe16Local(p + 2, scan_window);
    p[4] = 0x00u; // Initiator_Filter_Policy: use Peer_Address
    p[5] = peer_addr_type;
    for (u32 i = 0; i < 6u; ++i)
        p[6u + i] = peer_addr[i];
    p[12] = duetos::net::bluetooth::kLeOwnAddrTypePublic;
    WriteLe16Local(p + 13, conn_interval_min);
    WriteLe16Local(p + 15, conn_interval_max);
    WriteLe16Local(p + 17, max_latency);
    WriteLe16Local(p + 19, supervision_timeout);
    WriteLe16Local(p + 21, 0u); // Min_CE_Length
    WriteLe16Local(p + 23, 0u); // Max_CE_Length

    return duetos::net::bluetooth::HciBuildCmdWithParams(out, out_cap, duetos::net::bluetooth::kOgfLeController,
                                                         kOcfLeCreateConnection, p, static_cast<u8>(sizeof(p)));
}

bool BtusbLeSetScanEnable(bool enable, bool filter_duplicates)
{
    if (!g_state.online)
        return false;
    u8 cmd[8];
    const u32 n = BtusbBuildLeScanEnableCmd(cmd, sizeof(cmd), enable, filter_duplicates);
    if (n == 0u)
        return false;
    return SendHciCommand(g_state.slot_id, cmd, static_cast<u16>(n));
}

bool BtusbLeCreateConnection(u8 peer_addr_type, const u8 peer_addr[6], u16 conn_interval_min, u16 conn_interval_max,
                             u16 supervision_timeout)
{
    if (!g_state.online)
        return false;
    u8 cmd[32];
    const u32 n = BtusbBuildLeCreateConnectionCmd(cmd, sizeof(cmd), /*scan_interval=*/0x0060u, /*scan_window=*/0x0030u,
                                                  peer_addr_type, peer_addr, conn_interval_min, conn_interval_max,
                                                  /*max_latency=*/0u, supervision_timeout);
    if (n == 0u)
        return false;
    return SendHciCommand(g_state.slot_id, cmd, static_cast<u16>(n));
}

bool BtusbSendAcl(const u8* acl_pkt, u32 len)
{
    if (acl_pkt == nullptr || len < kAclMinBytes || len > mm::kPageSize)
        return false;
    if (g_state.acl_tx_hook != nullptr)
    {
        const bool ok = g_state.acl_tx_hook(g_state.acl_tx_ctx, acl_pkt, len);
        if (ok)
            ++g_state.stats.acl_packets_tx;
        return ok;
    }
    if (!g_state.online || g_state.tx_buf_virt == nullptr)
        return false;
    const u64 before = g_state.stats.acl_packets_tx;
    AclTxSink(acl_pkt, len);
    return g_state.stats.acl_packets_tx > before;
}

bool BtusbSendL2capPdu(u16 acl_handle, const u8* l2cap_pdu, u32 pdu_len)
{
    if (l2cap_pdu == nullptr || pdu_len < duetos::net::bluetooth::kL2capHeaderBytes ||
        pdu_len > duetos::net::bluetooth::kL2capHeaderBytes + duetos::net::bluetooth::kL2capMaxMtu)
        return false;
    u8 acl[4u + duetos::net::bluetooth::kL2capHeaderBytes + duetos::net::bluetooth::kL2capMaxMtu];
    const u16 hf = static_cast<u16>((acl_handle & 0x0FFFu) | (2u << 12)); // PB=2 Start, BC=0
    WriteLe16Local(acl, hf);
    WriteLe16Local(acl + 2, static_cast<u16>(pdu_len));
    for (u32 i = 0; i < pdu_len; ++i)
        acl[4u + i] = l2cap_pdu[i];
    return BtusbSendAcl(acl, 4u + pdu_len);
}

void BtusbSetAclTxHook(BtusbAclTxHook hook, void* ctx)
{
    g_state.acl_tx_hook = hook;
    g_state.acl_tx_ctx = ctx;
}

void BtusbSetAclIngressHook(BtusbAclIngressHook hook, void* ctx)
{
    g_state.acl_ingress_hook = hook;
    g_state.acl_ingress_ctx = ctx;
}

void BtusbDeliverAclPacket(const u8* acl_pkt, u32 len)
{
    using namespace duetos::net::bluetooth;
    if (acl_pkt == nullptr || !AclAcceptLen(len))
        return;
    // When an upper-stack L2CAP ingress hook is installed, it owns L2CAP/ATT
    // demultiplexing (including forwarding HOGP reports into BtHidDeliverAttSdu
    // / BtHidDeliverHidpSdu) so we must not double-dispatch into BtHidDeliverAcl.
    if (g_state.acl_ingress_hook != nullptr)
    {
        BtHidAclHeader hdr{};
        const u8* payload = nullptr;
        u32 payload_len = 0u;
        if (BtHidParseAclHeader(acl_pkt, len, &hdr, &payload, &payload_len) && hdr.bc == 0u &&
            hdr.pb != kAclPbContinuation && hdr.pb != 0x03u && payload != nullptr && payload_len >= kL2capHeaderBytes)
        {
            g_state.acl_ingress_hook(g_state.acl_ingress_ctx, hdr.handle, payload, payload_len);
        }
        return;
    }
    BtHidDeliverAcl(acl_pkt, len);
}

namespace
{

void Expect(bool cond, const char* what)
{
    if (cond)
        return;
    arch::SerialWrite("[btusb] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    core::Panic("drivers/usb/btusb", "btusb self-test mismatch");
}

} // namespace

void BtusbSelfTest()
{
    // Class-request constants the HCI command path depends on
    // (Vol 4 Part B §2.2.2).
    Expect(kBtusbReqTypeHciCommand == 0x20, "HCI command bmRequestType");
    Expect(kBtusbReqHciCommand == 0x00, "HCI command bRequest");

    // ACL hand-off boundary: a packet shorter than the 4-byte ACL
    // header can't be a real ACL packet.
    Expect(!AclAcceptLen(0), "len 0 dropped");
    Expect(!AclAcceptLen(3), "len 3 dropped");
    Expect(AclAcceptLen(4), "len 4 accepted");
    Expect(AclAcceptLen(64), "len 64 accepted");

    // Synthetic Bluetooth-interface config descriptor:
    //   config(9) + interface(9, class E0/01/01)
    //   + interrupt-IN 0x81 + bulk-OUT 0x02 + bulk-IN 0x82.
    const u8 cfg[] = {// config descriptor
                      9, kDescTypeConfig, 39, 0, 1, 1, 0, 0xC0, 50,
                      // interface descriptor (class 0xE0 / sub 0x01 / proto 0x01)
                      9, kDescTypeInterface, 0, 0, 3, kBtIfaceClass, kBtIfaceSubclass, kBtIfaceProtocol, 0,
                      // interrupt-IN endpoint 0x81, mps=16
                      7, kDescTypeEndpoint, 0x81, kEpXferInterrupt, 16, 0, 1,
                      // bulk-OUT endpoint 0x02, mps=64
                      7, kDescTypeEndpoint, 0x02, kEpXferBulk, 64, 0, 0,
                      // bulk-IN endpoint 0x82, mps=64
                      7, kDescTypeEndpoint, 0x82, kEpXferBulk, 64, 0, 0};

    u8 ai = 0, ao = 0, ei = 0;
    u16 aimps = 0, aomps = 0, eimps = 0;
    Expect(ClassifyEndpoints(cfg, sizeof(cfg), &ai, &aimps, &ao, &aomps, &ei, &eimps), "classify ok");
    Expect(ai == 0x82 && aimps == 64, "acl-in ep + mps");
    Expect(ao == 0x02 && aomps == 64, "acl-out ep + mps");
    Expect(ei == 0x81 && eimps == 16, "event-in ep + mps located");

    // Endpoints outside a Bluetooth interface must be ignored.
    const u8 not_bt[] = {9,
                         kDescTypeConfig,
                         23,
                         0,
                         1,
                         1,
                         0,
                         0xC0,
                         50,
                         9,
                         kDescTypeInterface,
                         0,
                         0,
                         1,
                         0x08 /* mass-storage, not BT */,
                         0x06,
                         0x50,
                         0,
                         7,
                         kDescTypeEndpoint,
                         0x82,
                         kEpXferBulk,
                         64,
                         0,
                         0};
    Expect(!ClassifyEndpoints(not_bt, sizeof(not_bt), &ai, &aimps, &ao, &aomps, &ei, &eimps), "non-BT iface ignored");

    // Missing the bulk pair (only interrupt-IN) → not usable.
    const u8 no_bulk[] = {9,
                          kDescTypeConfig,
                          25,
                          0,
                          1,
                          1,
                          0,
                          0xC0,
                          50,
                          9,
                          kDescTypeInterface,
                          0,
                          0,
                          1,
                          kBtIfaceClass,
                          kBtIfaceSubclass,
                          kBtIfaceProtocol,
                          0,
                          7,
                          kDescTypeEndpoint,
                          0x81,
                          kEpXferInterrupt,
                          16,
                          0,
                          1};
    Expect(!ClassifyEndpoints(no_bulk, sizeof(no_bulk), &ai, &aimps, &ao, &aomps, &ei, &eimps),
           "no bulk pair rejected");

    // Malformed: a zero-length descriptor mid-stream must bail
    // without running off the buffer.
    const u8 bad[] = {9, kDescTypeConfig, 12, 0, 1, 1, 0, 0xC0, 50, 0 /*bLength=0*/, 0, 0};
    Expect(!ClassifyEndpoints(bad, sizeof(bad), &ai, &aimps, &ao, &aomps, &ei, &eimps), "malformed descriptor safe");

    // Null-arg guard.
    Expect(!ClassifyEndpoints(nullptr, 0, &ai, &aimps, &ao, &aomps, &ei, &eimps), "null cfg rejected");

    // ---- HCI event processing (interrupt-IN path). -------------
    // ProcessHciEvent drives the kernel-owned diag + HID tables, so
    // we can assert it end-to-end. Register a scratch diag adapter,
    // point g_state at it, feed canned events, check the effects,
    // then restore production state.
    {
        using namespace duetos::net::bluetooth;
        auto reg = BluetoothDiagRegisterAdapter(BluetoothTransport::Loopback);
        Expect(reg.has_value(), "diag adapter registered for test");
        const u32 slot = reg.value();
        const bool saved_valid = g_state.diag_slot_valid;
        const u32 saved_slot = g_state.diag_slot;
        g_state.diag_slot = slot;
        g_state.diag_slot_valid = true;

        auto wle = [](u8* d, u16 v)
        {
            d[0] = u8(v & 0xFF);
            d[1] = u8(v >> 8);
        };

        // Command_Complete(Read_BD_ADDR): status + 6-byte addr.
        {
            const u16 op = HciOpcode(kOgfInformational, kOcfReadBdAddr);
            u8 e[2 + 3 + 7];
            e[0] = kEvtCommandComplete;
            e[1] = 3 + 7;
            e[2] = 1;
            wle(e + 3, op);
            e[5] = 0x00; // status
            e[6] = 0x66;
            e[7] = 0x55;
            e[8] = 0x44;
            e[9] = 0x33;
            e[10] = 0x22;
            e[11] = 0x11;
            ProcessHciEvent(e, sizeof(e));
            const auto& a = BluetoothDiagAdapter(slot);
            Expect(a.bd_addr_valid, "BD_ADDR stamped from event");
            Expect(a.bd_addr[0] == 0x66 && a.bd_addr[5] == 0x11, "BD_ADDR bytes");
            Expect(a.events_seen >= 1, "event recorded in diag ring");
        }

        // Command_Complete(Read_Local_Version): 9-byte rparams.
        {
            const u16 op = HciOpcode(kOgfInformational, kOcfReadLocalVersion);
            u8 e[2 + 3 + 9];
            e[0] = kEvtCommandComplete;
            e[1] = 3 + 9;
            e[2] = 1;
            wle(e + 3, op);
            const u8 rp[9] = {0x00, 0x0C, 0x34, 0x12, 0x0C, 0x0F, 0x00, 0x16, 0x61};
            for (u32 i = 0; i < 9; ++i)
                e[5 + i] = rp[i];
            ProcessHciEvent(e, sizeof(e));
            const auto& a = BluetoothDiagAdapter(slot);
            Expect(a.hci_version == 0x0C, "HCI version stamped");
            Expect(a.manufacturer_id == 0x000F, "manufacturer stamped");
        }

        // Disconnection_Complete tears down the matching HID
        // connection (only when status == 0; upper 4 handle bits masked).
        {
            BtHidInit();
            Expect(BtHidRegisterLeKeyboard(0x0040, 0x002A).has_value(), "register LE kbd for disc test");
            Expect(BtHidConnectionCount() == 1, "one connection before disconnect");
            // Non-zero status must NOT tear down the live connection.
            u8 e_fail[6];
            e_fail[0] = kEvtDisconnectionComplete;
            e_fail[1] = 4;
            e_fail[2] = 0x02; // status != 0 (unknown connection)
            wle(e_fail + 3, 0x0040);
            e_fail[5] = 0x13;
            ProcessHciEvent(e_fail, sizeof(e_fail));
            Expect(BtHidConnectionCount() == 1, "non-zero status disconnect ignored");

            // Status == 0 with upper reserved bits set in handle still matches 0x0040.
            u8 e[6];
            e[0] = kEvtDisconnectionComplete;
            e[1] = 4;
            e[2] = 0x00; // status
            wle(e + 3, 0xF040);
            e[5] = 0x13; // reason: remote terminated
            ProcessHciEvent(e, sizeof(e));
            Expect(BtHidConnectionCount() == 0, "connection torn down on disconnect");
        }

        // Restore production state.
        BluetoothDiagUnregisterAdapter(slot);
        g_state.diag_slot_valid = saved_valid;
        g_state.diag_slot = saved_slot;
    }

    // ---- LE command builders + ACL TX/ingress hooks. -----------
    {
        u8 cmd[32] = {};
        const u32 n_scan = BtusbBuildLeScanEnableCmd(cmd, sizeof(cmd), true, true);
        Expect(n_scan == 5u && cmd[0] == 0x0Cu && cmd[1] == 0x20u && cmd[2] == 2u && cmd[3] == 1u && cmd[4] == 1u,
               "LE scan enable cmd");

        const u8 peer[6] = {0x66u, 0x55u, 0x44u, 0x33u, 0x22u, 0x11u};
        const u32 n_conn = BtusbBuildLeCreateConnectionCmd(cmd, sizeof(cmd), 0x0060u, 0x0030u, 1u, peer, 0x0018u,
                                                           0x0028u, 0u, 0x0190u);
        Expect(n_conn == 28u && cmd[0] == 0x0Du && cmd[1] == 0x20u && cmd[2] == 25u && cmd[8] == 1u && cmd[9] == 0x66u,
               "LE create connection cmd");
        Expect(BtusbBuildLeCreateConnectionCmd(cmd, sizeof(cmd), 0x0020u, 0x0040u, 0u, peer, 0x0018u, 0x0028u, 0u,
                                               0x0190u) == 0u,
               "LE create conn invalid window rejected");

        struct HookCap
        {
            u32 tx_len;
            u16 rx_handle;
            u32 rx_len;
        } cap{};

        auto tx_hook = [](void* ctx, const u8*, u32 len) -> bool
        {
            static_cast<HookCap*>(ctx)->tx_len = len;
            return true;
        };
        auto rx_hook = [](void* ctx, u16 h, const u8*, u32 len)
        {
            auto* c = static_cast<HookCap*>(ctx);
            c->rx_handle = h;
            c->rx_len = len;
        };

        const u64 saved_tx_pkts = g_state.stats.acl_packets_tx;
        BtusbSetAclTxHook(tx_hook, &cap);
        BtusbSetAclIngressHook(rx_hook, &cap);
        const u8 l2_pdu[6] = {2u, 0u, 0x04u, 0x00u, 0x0Au, 0x01u};
        Expect(BtusbSendL2capPdu(0x0044u, l2_pdu, sizeof(l2_pdu)), "BtusbSendL2capPdu via hook");
        Expect(cap.tx_len == 10u, "BtusbSendL2capPdu ACL len");

        const u8 rx_acl[10] = {0x44u, 0x20u, 6u, 0u, 2u, 0u, 0x04u, 0x00u, 0x0Au, 0x01u};
        BtusbDeliverAclPacket(rx_acl, sizeof(rx_acl));
        Expect(cap.rx_handle == 0x0044u && cap.rx_len == 6u, "BtusbDeliverAclPacket ingress hook");
        BtusbSetAclTxHook(nullptr, nullptr);
        BtusbSetAclIngressHook(nullptr, nullptr);
        g_state.stats.acl_packets_tx = saved_tx_pkts;
    }

    arch::SerialWrite("[btusb] selftest pass\n");
}

} // namespace duetos::drivers::usb
