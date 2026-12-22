#include "drivers/usb/btusb.h"

#include "drivers/usb/btusb_rtl.h"
#include "drivers/usb/xhci_isoch_encode.h"
#include "net/bluetooth/sco.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/usb_class_gate.h"
#include "drivers/usb/xhci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/bluetooth/acl_ingress.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hci_transport.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#endif

namespace duetos::drivers::usb
{

namespace
{

void ZeroMemLocal(void* dst, usize n)
{
    auto* p = static_cast<u8*>(dst);
    for (usize i = 0u; i < n; ++i)
    {
        p[i] = 0u;
    }
}

[[maybe_unused]] void WriteLe16Local(u8* dst, u16 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

u16 ReadLe16Local(const u8* src)
{
    return static_cast<u16>(static_cast<u16>(src[0]) | (static_cast<u16>(src[1]) << 8u));
}

u32 ReadLe32Local(const u8* src)
{
    return static_cast<u32>(src[0]) | (static_cast<u32>(src[1]) << 8u) | (static_cast<u32>(src[2]) << 16u) |
           (static_cast<u32>(src[3]) << 24u);
}

u64 ReadLe64Local(const u8* src)
{
    return static_cast<u64>(ReadLe32Local(src)) | (static_cast<u64>(ReadLe32Local(src + 4u)) << 32u);
}

constexpr BtusbDeviceMatch kKnownBtusbDevices[] = {
    // Intel Wireless Bluetooth (0x8087)
    {kBtusbVendorIntel, 0x0A2Bu, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel 8265", "intel-bt",
     "intel/ibt-12-16.sfi", true, false},
    {kBtusbVendorIntel, 0x0AAAu, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel 9560", "intel-bt",
     "intel/ibt-17-16-1.sfi", true, false},
    {kBtusbVendorIntel, 0x0025u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel 9260", "intel-bt",
     "intel/ibt-18-16-1.sfi", true, false},
    {kBtusbVendorIntel, 0x0026u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel AX201", "intel-bt",
     "intel/ibt-19-0-4.sfi", true, false},
    {kBtusbVendorIntel, 0x0029u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel AX200", "intel-bt",
     "intel/ibt-20-1-3.sfi", true, false},
    {kBtusbVendorIntel, 0x0032u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel AX210", "intel-bt",
     "intel/ibt-0041-0041.sfi", true, false},
    {kBtusbVendorIntel, 0x0033u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel AX211", "intel-bt",
     "intel/ibt-0040-0041.sfi", true, false},
    {kBtusbVendorIntel, 0x0036u, BtusbVendorFamily::Intel, BtusbFwFormat::IntelTlv, "Intel BE200", "intel-bt",
     "intel/ibt-0291-0291.sfi", true, false},

    // Realtek Semiconductor (0x0BDA) & IMC/AzureWave Realtek modules (0x13D3)
    {kBtusbVendorRealtek, 0xC821u, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "Realtek RTL8821CE", "realtek-bt",
     "rtl_bt/rtl8821c_fw.bin", true, false},
    {kBtusbVendorRealtek, 0xB00Cu, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "Realtek RTL8822CE", "realtek-bt",
     "rtl_bt/rtl8822cu_fw.bin", true, false},
    {kBtusbVendorRealtek, 0x2852u, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "Realtek RTL8852AE", "realtek-bt",
     "rtl_bt/rtl8852au_fw.bin", true, false},
    {kBtusbVendorRealtek, 0xB85Bu, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "Realtek RTL8852BE", "realtek-bt",
     "rtl_bt/rtl8852bu_fw.bin", true, false},
    {kBtusbVendorRealtek, 0x887Bu, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "Realtek RTL8852CE", "realtek-bt",
     "rtl_bt/rtl8852cu_fw.bin", true, false},
    {kBtusbVendorImcRealtek, 0x3548u, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "AzureWave RTL8821CE",
     "realtek-bt", "rtl_bt/rtl8821c_fw.bin", true, false},
    {kBtusbVendorImcRealtek, 0x3557u, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "AzureWave RTL8822CE",
     "realtek-bt", "rtl_bt/rtl8822cu_fw.bin", true, false},
    {kBtusbVendorImcRealtek, 0x3570u, BtusbVendorFamily::Realtek, BtusbFwFormat::RtlFw, "AzureWave RTL8852BE",
     "realtek-bt", "rtl_bt/rtl8852bu_fw.bin", true, false},

    // MediaTek Bluetooth (0x0E8D)
    {kBtusbVendorMediaTek, 0x7961u, BtusbVendorFamily::MediaTek, BtusbFwFormat::MtkRomPatch, "MediaTek MT7921",
     "mediatek-bt", "mediatek/BT_RAM_CODE_MT7961_1_2_hdr.bin", true, true},
    {kBtusbVendorMediaTek, 0x0608u, BtusbVendorFamily::MediaTek, BtusbFwFormat::MtkRomPatch, "MediaTek MT7921K",
     "mediatek-bt", "mediatek/BT_RAM_CODE_MT7961_1_2_hdr.bin", true, true},
    {kBtusbVendorMediaTek, 0x7922u, BtusbVendorFamily::MediaTek, BtusbFwFormat::MtkRomPatch, "MediaTek MT7922",
     "mediatek-bt", "mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin", true, true},
    {kBtusbVendorMediaTek, 0x0616u, BtusbVendorFamily::MediaTek, BtusbFwFormat::MtkRomPatch, "MediaTek MT7922A",
     "mediatek-bt", "mediatek/BT_RAM_CODE_MT7922_1_1_hdr.bin", true, true},
    {kBtusbVendorMediaTek, 0x7925u, BtusbVendorFamily::MediaTek, BtusbFwFormat::MtkRomPatch, "MediaTek MT7925",
     "mediatek-bt", "mediatek/BT_RAM_CODE_MT7925_1_1_hdr.bin", true, true},

    // Qualcomm Atheros Bluetooth (0x0CF3)
    {kBtusbVendorQualcomm, 0xE300u, BtusbVendorFamily::Qualcomm, BtusbFwFormat::QcaRampatch, "Qualcomm QCA6174A",
     "qca-bt", "qca/rampatch_usb_00000302.bin", true, false},
    {kBtusbVendorQualcomm, 0xE500u, BtusbVendorFamily::Qualcomm, BtusbFwFormat::QcaRampatch, "Qualcomm QCA9377",
     "qca-bt", "qca/rampatch_usb_00000201.bin", true, false},
    {kBtusbVendorQualcomm, 0xE600u, BtusbVendorFamily::Qualcomm, BtusbFwFormat::QcaRampatch, "Qualcomm WCN6855",
     "qca-bt", "qca/hpbtfw21.tlv", true, false},
};

constexpr u32 kKnownBtusbDeviceCount = static_cast<u32>(sizeof(kKnownBtusbDevices) / sizeof(kKnownBtusbDevices[0]));

// USB descriptor and Bluetooth class constants shared between the pure
// descriptor parsers (host-testable) and the live kernel transport.
constexpr u8 kDescTypeInterface = 0x04;
constexpr u8 kDescTypeEndpoint = 0x05;

// USB endpoint bmAttributes transfer-type field (bits 1:0).
constexpr u8 kEpXferIsoch = 0x01;

// Bluetooth primary / SCO interface identity (Vol 4 Part B §2.1).
constexpr u8 kBtIfaceClass = 0xE0;
constexpr u8 kBtIfaceSubclass = 0x01;
constexpr u8 kBtIfaceProtocol = 0x01;

#if !defined(DUETOS_HOST_TEST)

constexpr u8 kDescTypeDevice = 0x01;
constexpr u8 kDescTypeConfig = 0x02;
constexpr u8 kEpXferBulk = 0x02;
constexpr u8 kEpXferInterrupt = 0x03;

// EP0 request-type bytes (mirrors cdc_ecm.cpp's local set).
constexpr u8 kReqTypeStandardIn = 0x80;  // dev->host | standard | device
constexpr u8 kReqTypeStandardOut = 0x00; // host->dev | standard | device

constexpr u8 kUsbReqGetDescriptor = 0x06;
constexpr u8 kUsbReqSetConfiguration = 0x09;

constexpr u32 kAclRxBufBytes = 4096;

// Minimum bytes for a hand-off to the HID stack: a valid HCI ACL
// packet is at least its 4-byte header (handle + length).
constexpr u32 kAclMinBytes = 4;

// Fallback xHCI Interval for the HCI event endpoint (period = 2^N x
// 125 us; N=6 -> 8 ms), used only when the descriptor carries no
// usable bInterval or the slot's speed is unknown. Normally the
// Interval is derived from the endpoint's bInterval and the device
// speed via xhci::XhciIntervalFromBInterval.
constexpr u8 kEvtInterval = 6;

constexpr u32 kEvtRxBufBytes = 260; // HCI event max = 2-byte hdr + 255 params.

constexpr u32 kMaxQuarantinedBindings = 8u;
constexpr u32 kScoInFlight = 16u;
static_assert(kScoInFlight <= xhci::kXhciIsochMaxInFlight);
constexpr u32 kScoSlotBytes = 256u; // 16 * 256 == 4096 bytes (1 DMA page per direction)
constexpr u32 kScoTxQueueSlots = 16u;
constexpr u32 kScoMaxPktBytes = duetos::net::bluetooth::kScoHeaderBytes + duetos::net::bluetooth::kScoMaxPayload;

struct QuarantinedDma
{
    u64 token; // atomically accessed for lock-free BtusbDetachDevice fast path
    mm::PhysAddr rx_phys;
    mm::PhysAddr evt_phys;
    mm::PhysAddr tx_phys;
    mm::PhysAddr sco_rx_phys;
    mm::PhysAddr sco_tx_phys;
};

struct ScoTxQueuedPkt
{
    u16 len;
    u8 data[kScoMaxPktBytes];
};

struct ScoTdSlot
{
    u64 trb_phys;
    u32 age;
    u16 buf_slot;
};

struct BtusbState
{
    u8 slot_id;
    u64 device_token; // device incarnation for token-routed xHCI transfers (kept intact until gate is idle)
    u8 acl_in_ep;
    u16 acl_in_mps;
    u8 acl_out_ep;
    u16 acl_out_mps;
    u8 event_in_ep;
    u16 event_in_mps;
    BtusbScoIface sco_iface;
    u32 diag_slot;
    bool diag_slot_valid;
    bool host_attached;          // guarded by g_upcall_mutex; true only after BtHostAttach succeeds
    u32 buffers_pending_reclaim; // 1 while timed-out drain awaits last gate holder exit (SEQ_CST handoff)
    bool buffers_dma_released;   // controller dropped slot DMA for deferred buffers
    QuarantinedDma quarantined[kMaxQuarantinedBindings];
    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    mm::PhysAddr evt_buf_phys;
    u8* evt_buf_virt;
    mm::PhysAddr tx_buf_phys;
    u8* tx_buf_virt;
    mm::PhysAddr sco_rx_phys;
    u8* sco_rx_virt;
    mm::PhysAddr sco_tx_phys;
    u8* sco_tx_virt;
    u64 evt_handoff_trb;       // pending event-IN TRB left by BringUp HciCmdSync for EvtRxEntry to adopt
    u64 tx_pending_trb;        // timed-out bulk-OUT TRB still owning tx_buf, 0 = none
    bool tx_recovery_needed;   // bulk-OUT endpoint still needs XhciEndpointRecover before submit
    bool tx_halt_clear_needed; // device-side CLEAR_FEATURE(ENDPOINT_HALT) still pending on bulk-OUT
    bool evt_task_started;
    bool acl_task_started;
    bool sco_task_started;
    BtusbAclTxHook acl_tx_hook;
    void* acl_tx_ctx;
    BtusbAclIngressHook acl_ingress_hook;
    void* acl_ingress_ctx;
    BtusbHciEventHook hci_event_hook;
    void* hci_event_ctx;
    BtusbScoIngressHook sco_ingress_hook;
    void* sco_ingress_ctx;
    BtusbStats stats;
};

constinit BtusbState g_state{};

// Binds every transfer after bring-up to the device incarnation brought
// up (usb_class_gate.h). Open == the driver is online.
constinit UsbClassGate g_gate = {};

// The device a bring-up or the retirement of a binding works on under
// g_life_mutex (0 = none). Lets BtusbDetachDevice skip g_life_mutex for
// unrelated devices so a Realtek firmware download never stalls hotplug of
// other USB ports. A retirement sets it before it closes the gate and keeps
// it until the quarantine entry is written.
constinit u64 g_bringup_token = 0u;

class BringupTokenScope
{
  public:
    explicit BringupTokenScope(u64 token) { gate_detail::Store(g_bringup_token, token); }
    ~BringupTokenScope() { gate_detail::Store(g_bringup_token, 0u); }
    BringupTokenScope(const BringupTokenScope&) = delete;
    BringupTokenScope& operator=(const BringupTokenScope&) = delete;
};

// Desired SCO interface-1 alternate setting written atomically by
// BtusbScoRequestAlt / RetireBinding and applied asynchronously by the
// btusb-sco pump task (never blocks HCI event hooks or detach).
constinit u32 g_sco_want_alt = 0u;

// Serialises ACL TX: one bulk-OUT transfer and one writer of tx_buf at a
// time (BtusbSendAcl callers and the RX pump's ATT confirmations).
constinit ::duetos::sched::Mutex g_tx_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// Serialises the binding lifecycle (probe / bring-up vs the detach
// callback). Lock order: g_life_mutex -> g_upcall_mutex -> bt_host::g_mu;
// g_life_mutex also precedes g_tx_mutex / g_sco_tx_mutex; detach never takes
// g_tx_mutex or g_sco_tx_mutex, and gate-exit reap only try-locks g_life_mutex
// so a bt_host caller holding bt_host::g_mu can never ABBA-deadlock.
constinit ::duetos::sched::Mutex g_life_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// Serialises upper-stack callbacks (HCI event hook on btusb-evt-rx and SCO
// ingress hook on btusb-sco) plus hook installation/removal.
constinit ::duetos::sched::Mutex g_upcall_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// Serialises the bounded SCO TX packet ring between BtusbSendSco callers
// and the btusb-sco pump task (never held across xHCI calls).
constinit ::duetos::sched::Mutex g_sco_tx_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = ::duetos::sync::kLockClassUnclassified};

// SCO pump-private state (touched only by ScoPumpEntry inside g_gate).
struct ScoPumpState
{
    u64 binding_token;
    u8 active_alt;
    BtusbScoAlt active_desc;
    u32 td_max_age;
    ScoTdSlot rx_q[kScoInFlight];
    u32 rx_head;
    u32 rx_count;
    u16 rx_next_buf;
    ScoTdSlot tx_q[kScoInFlight];
    u32 tx_head;
    u32 tx_count;
    u16 tx_next_buf;
    ScoTxQueuedPkt tx_cur;
    u32 tx_cur_off;
    bool tx_cur_active;
    duetos::net::bluetooth::ScoIsochReassembler reasm;
};

constinit ScoPumpState g_sco_pump = {};

struct ScoTxRing
{
    ScoTxQueuedPkt slots[kScoTxQueueSlots];
    u32 head;
    u32 count;
};

constinit ScoTxRing g_sco_tx_ring = {};

// L2CAP reassembly for the ingress hook (Vol 4 Part E 5.4.2 PB flag),
// shared with BtUartHciLink via net/bluetooth/acl_ingress.h. Guarded by
// g_upcall_mutex alongside the RX hook pointers.
constinit duetos::net::bluetooth::BtAclReassembler g_acl_reasm = {};

constexpr u16 kOcfLeCreateConnection = 0x000Du;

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
// when present but is not required for ACL bring-up. Bounds-checked
// against `len`; a malformed descriptor yields false.
bool ClassifyEndpoints(const u8* cfg, u32 len, u8* acl_in, u16* acl_in_mps, u8* acl_out, u16* acl_out_mps, u8* event_in,
                       u16* event_in_mps, u8* event_in_binterval = nullptr)
{
    if (cfg == nullptr || acl_in == nullptr || acl_in_mps == nullptr || acl_out == nullptr || acl_out_mps == nullptr ||
        event_in == nullptr || event_in_mps == nullptr)
        return false;
    if (event_in_binterval != nullptr)
        *event_in_binterval = 0;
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
                    if (event_in_binterval != nullptr)
                        *event_in_binterval = cfg[off + 6];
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
bool SendHciCommand(u64 device_token, const u8* cmd, u16 cmd_len)
{
    const bool ok = xhci::XhciControlOutByToken(device_token, kBtusbReqTypeHciCommand, kBtusbReqHciCommand,
                                                /*wValue=*/0, /*wIndex=*/0, cmd, cmd_len);
    if (ok)
        ++g_state.stats.hci_cmds_sent;
    return ok;
}

// One ACL packet out the bulk-OUT endpoint. Caller holds g_tx_mutex
// and is inside g_gate. A transfer that timed out or failed is reclaimed
// (xhci::XhciEndpointRecoverByToken) and its packet dropped; only when the
// reclaim fails and the TRB is still queued does tx_buf stay the
// controller's, and the next call retries the reclaim (frames offered
// meanwhile are dropped). Returns whether this packet completed.
bool AclTxLocked(const u8* pkt, u32 len)
{
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    const u64 token = g_state.device_token;
    if (token == 0 || g_state.tx_buf_virt == nullptr)
        return false;
    if (g_state.tx_pending_trb != 0 || g_state.tx_recovery_needed || g_state.tx_halt_clear_needed)
    {
        if (g_state.tx_pending_trb != 0 || g_state.tx_recovery_needed)
        {
            bool reaped_ok = false;
            if (!g_state.tx_recovery_needed && g_state.tx_pending_trb != 0)
            {
                u32 reaped = kPollNoCompletion;
                reaped_ok = xhci::XhciBulkPollByToken(token, g_state.acl_out_ep, g_state.tx_pending_trb, &reaped,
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
                if (!xhci::XhciEndpointRecoverByToken(token, g_state.acl_out_ep, g_state.tx_pending_trb, &r))
                {
                    if (r.failed_stage == 3u)
                        g_state.tx_recovery_needed = true;
                    return false;
                }
                g_state.tx_pending_trb = 0;
                g_state.tx_recovery_needed = false;
                if (r.was_halted && !r.device_halt_cleared)
                {
                    g_state.tx_halt_clear_needed = true;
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
                                             /*ENDPOINT_HALT=*/0, u16(g_state.acl_out_ep), nullptr, 0))
                return false;
            g_state.tx_halt_clear_needed = false;
        }
    }
    for (u32 i = 0; i < len; ++i)
        g_state.tx_buf_virt[i] = pkt[i];
    const u64 trb = xhci::XhciBulkSubmitByToken(token, g_state.acl_out_ep, g_state.tx_buf_phys, len);
    if (trb == 0)
        return false;
    u32 sent = kPollNoCompletion;
    if (xhci::XhciBulkPollByToken(token, g_state.acl_out_ep, trb, &sent, /*timeout_us=*/50000))
    {
        ++g_state.stats.acl_packets_tx;
        return true;
    }
    // Timed out (device NAKing) or failed (stall leaves the endpoint Halted):
    // reclaim the endpoint and drop this packet. If reclaim fails or leaves
    // device halt uncleared, hold off future submits until recovery succeeds.
    xhci::XhciEndpointRecoverResult r{};
    if (!xhci::XhciEndpointRecoverByToken(token, g_state.acl_out_ep, trb, &r))
    {
        if (sent == kPollNoCompletion)
        {
            g_state.tx_pending_trb = trb;
            if (r.failed_stage == 3u)
                g_state.tx_recovery_needed = true;
            KLOG_WARN_V("drivers/usb/btusb", "ACL bulk-OUT timed out and endpoint reclaim failed - TX paused, trb",
                        trb);
        }
        else
        {
            g_state.tx_recovery_needed = true;
            KLOG_WARN_V("drivers/usb/btusb", "ACL bulk-OUT failed and endpoint reclaim failed - TX paused, trb", trb);
        }
    }
    else if (r.was_halted && !r.device_halt_cleared)
    {
        g_state.tx_halt_clear_needed = true;
        KLOG_WARN_V("drivers/usb/btusb", "ACL bulk-OUT CLEAR_FEATURE(ENDPOINT_HALT) failed - TX paused, ep",
                    g_state.acl_out_ep);
    }
    return false;
}

void MaybeReapDeferredOnGateExit();

// One ACL packet on the bound adapter: g_tx_mutex, then the gate.
bool AclTxGated(const u8* pkt, u32 len)
{
    if (pkt == nullptr || len == 0)
        return false;
    if (len > mm::kPageSize)
        return false; // never near a page (confirmations are ~9 bytes)
    bool ok = false;
    bool need_reap = false;
    ::duetos::sched::MutexLock(&g_tx_mutex);
    if (UsbClassGateEnterByToken(g_gate, &need_reap))
    {
        ok = AclTxLocked(pkt, len);
        need_reap = UsbClassGateLeaveAndCheckLastClosed(g_gate);
    }
    ::duetos::sched::MutexUnlock(&g_tx_mutex);
    if (need_reap)
        MaybeReapDeferredOnGateExit();
    return ok;
}

// ACL egress sink registered with the HID stack: ship one host->
// controller ACL packet (today only the small ATT Handle Value
// Confirmation) out the bulk-OUT endpoint. Called from the ACL RX pump
// task (BtHidDeliverAcl) and from BtusbSendAcl; g_tx_mutex serialises
// the shared tx buffer and the short poll bounds the RX-pump stall.
void AclTxSink(const u8* pkt, u32 len)
{
    (void)AclTxGated(pkt, len);
}

// HCI command down EP0 on the bound adapter (public API callers).
bool SendHciCommandGated(const u8* cmd, u16 cmd_len)
{
    bool rejected_last_closed = false;
    if (!UsbClassGateEnterByToken(g_gate, &rejected_last_closed))
    {
        if (rejected_last_closed)
            MaybeReapDeferredOnGateExit();
        return false;
    }
    const bool ok = SendHciCommand(g_state.device_token, cmd, cmd_len);
    if (UsbClassGateLeaveAndCheckLastClosed(g_gate))
        MaybeReapDeferredOnGateExit();
    return ok;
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

    // Host stack (LE connection manager, SMP, SSP, SCO) sees every event.
    // Serialised with SCO ingress callbacks via g_upcall_mutex.
    bool dispatched_to_event_hook = false;
    bool host_attached = false;
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    host_attached = g_state.host_attached;
    g_acl_reasm.OnHciEvent(buf, 2u + hdr.parameter_total_length);
    if (g_state.hci_event_hook != nullptr)
    {
        dispatched_to_event_hook = true;
        g_state.hci_event_hook(g_state.hci_event_ctx, buf, 2u + hdr.parameter_total_length);
    }
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);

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

    if (hdr.event_code == kEvtDisconnectionComplete && host_attached && !dispatched_to_event_hook)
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

// One HCI event-pump step on the bound adapter (caller inside g_gate).
// Retains a timed-out pending TRB until completion so the ring cannot
// wrap onto live buffers. Returns the ticks to sleep after the gate.
u64 EvtRxOnce(u64& pending_trb, bool& recovery_needed, bool& halt_clear_needed)
{
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    const u64 token = g_state.device_token;
    if (token == 0 || g_state.evt_buf_virt == nullptr)
        return 10;
    if (recovery_needed)
    {
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.event_in_ep, 0, &r))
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
                                         u16(g_state.event_in_ep), nullptr, 0))
            return 10;
        halt_clear_needed = false;
    }
    if (pending_trb == 0 && g_state.evt_handoff_trb != 0u)
    {
        // Adopt an event-IN TRB left live by BringUp's synchronous firmware
        // download (HciCmdSync) so neither completion nor DMA ownership is lost.
        pending_trb = g_state.evt_handoff_trb;
        g_state.evt_handoff_trb = 0u;
    }
    if (pending_trb == 0)
    {
        pending_trb =
            xhci::XhciInterruptInSubmitByToken(token, g_state.event_in_ep, g_state.evt_buf_phys, kEvtRxBufBytes);
        if (pending_trb == 0)
            return 10;
    }
    u32 got = kPollNoCompletion;
    if (xhci::XhciInterruptInPollByToken(token, g_state.event_in_ep, pending_trb, &got, /*timeout_us=*/100000))
    {
        pending_trb = 0;
        if (got >= 2 && got <= kEvtRxBufBytes)
            ProcessHciEvent(g_state.evt_buf_virt, got);
        return 0;
    }
    if (got != kPollNoCompletion)
    {
        // Error completion (stall / babble halts the endpoint; a fresh TRB on a
        // Halted endpoint never runs): reclaim before resubmitting.
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.event_in_ep, pending_trb, &r))
            recovery_needed = true;
        else if (r.was_halted && !r.device_halt_cleared)
            halt_clear_needed = true;
        pending_trb = 0;
        return 10;
    }
    return 1;
}

// One ACL RX step (caller inside g_gate): drain bulk-IN ACL packets and
// hand each to the HID upper stack. One report = one short ACL packet in
// practice; the stack tolerates fragmentation anyway.
u64 AclRxOnce(u64& pending_trb, bool& recovery_needed, bool& halt_clear_needed)
{
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    const u64 token = g_state.device_token;
    if (token == 0 || g_state.rx_buf_virt == nullptr)
        return 10;
    if (recovery_needed)
    {
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.acl_in_ep, 0, &r))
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
                                         u16(g_state.acl_in_ep), nullptr, 0))
            return 10;
        halt_clear_needed = false;
    }
    if (pending_trb == 0)
    {
        pending_trb = xhci::XhciBulkSubmitByToken(token, g_state.acl_in_ep, g_state.rx_buf_phys, kAclRxBufBytes);
        if (pending_trb == 0)
            return 10;
    }
    u32 got = kPollNoCompletion;
    if (xhci::XhciBulkPollByToken(token, g_state.acl_in_ep, pending_trb, &got, /*timeout_us=*/100000))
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
        return 0;
    }
    if (got != kPollNoCompletion)
    {
        // Error completion (stall / babble halts the endpoint; a fresh TRB on a
        // Halted endpoint never runs): reclaim before resubmitting.
        xhci::XhciEndpointRecoverResult r{};
        if (!xhci::XhciEndpointRecoverByToken(token, g_state.acl_in_ep, pending_trb, &r))
            recovery_needed = true;
        else if (r.was_halted && !r.device_halt_cleared)
            halt_clear_needed = true;
        pending_trb = 0;
        ++g_state.stats.acl_short_drops;
        return 10;
    }
    return 1;
}

// Shared pump loop (one task per endpoint, spawned once and reused across
// re-probes). Each step runs inside g_gate so a detach waits for it to
// leave the xHCI calls; a TRB pending on an earlier incarnation is
// forgotten (that slot was disabled).
void PumpLoop(u64 (*step)(u64& pending_trb, bool& recovery_needed, bool& halt_clear_needed))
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
            if (rejected_last_closed || gate_detail::Load(g_state.buffers_pending_reclaim) != 0u)
                MaybeReapDeferredOnGateExit();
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
        const u64 sleep_ticks = step(pending_trb, recovery_needed, halt_clear_needed);
        if (UsbClassGateLeaveAndCheckLastClosed(g_gate))
            MaybeReapDeferredOnGateExit();
        if (sleep_ticks != 0)
            duetos::sched::SchedSleepTicks(sleep_ticks);
    }
}

void EvtRxEntry(void*)
{
    PumpLoop(EvtRxOnce);
}

// Real, wired keyboard data path (see AclRxOnce).
void AclRxEntry(void*)
{
    PumpLoop(AclRxOnce);
}

void ScoDeliverRx(void*, const u8* pkt, u32 len)
{
    ++g_state.stats.sco_packets_rx;
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    if (g_state.sco_ingress_hook != nullptr)
        g_state.sco_ingress_hook(g_state.sco_ingress_ctx, pkt, len);
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
}

void ScoResetForBinding(u64 token)
{
    g_sco_pump.binding_token = token;
    g_sco_pump.active_alt = 0u;
    g_sco_pump.active_desc = {};
    g_sco_pump.td_max_age = 8u;
    g_sco_pump.rx_head = 0u;
    g_sco_pump.rx_count = 0u;
    g_sco_pump.rx_next_buf = 0u;
    g_sco_pump.tx_head = 0u;
    g_sco_pump.tx_count = 0u;
    g_sco_pump.tx_next_buf = 0u;
    g_sco_pump.tx_cur_off = 0u;
    g_sco_pump.tx_cur_active = false;
    g_sco_pump.reasm.Reset();
}

bool ClearScoWantAltIfUnchanged(u8 expected_alt)
{
    u32 expected = static_cast<u32>(expected_alt);
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(g_sco_want_alt).compare_exchange_strong(expected, 0u, std::memory_order_seq_cst);
#else
    return __atomic_compare_exchange_n(&g_sco_want_alt, &expected, 0u, /*weak=*/false, __ATOMIC_SEQ_CST,
                                       __ATOMIC_SEQ_CST);
#endif
}

bool ScoEnsureBuffers(u64 token)
{
    if (g_state.sco_rx_virt != nullptr && g_state.sco_tx_virt != nullptr)
        return true;
    const bool ac64 = xhci::XhciDeviceAllows64BitDma(token);
    const mm::PhysAddr dma_cap = ac64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL};
    if (g_state.sco_rx_phys == mm::kNullFrame)
    {
        const mm::PhysAddr p = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
        if (p == mm::kNullFrame)
            return false;
        void* v = mm::PhysToVirt(p);
        if (v == nullptr)
        {
            mm::FreeFrame(p);
            return false;
        }
        ZeroMemLocal(v, mm::kPageSize);
        g_state.sco_rx_phys = p;
        g_state.sco_rx_virt = static_cast<u8*>(v);
    }
    if (g_state.sco_tx_phys == mm::kNullFrame)
    {
        const mm::PhysAddr p = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
        if (p == mm::kNullFrame)
            return false;
        void* v = mm::PhysToVirt(p);
        if (v == nullptr)
        {
            mm::FreeFrame(p);
            return false;
        }
        ZeroMemLocal(v, mm::kPageSize);
        g_state.sco_tx_phys = p;
        g_state.sco_tx_virt = static_cast<u8*>(v);
    }
    return true;
}

void ScoApplyAlt(u64 token, u8 want_alt)
{
    if (g_sco_pump.active_alt != 0u)
    {
        (void)xhci::XhciSetInterfaceByToken(token, g_state.sco_iface.iface_num, 0u);
        (void)xhci::XhciDropIsochEndpointByToken(token, g_sco_pump.active_desc.in_ep);
        (void)xhci::XhciDropIsochEndpointByToken(token, g_sco_pump.active_desc.out_ep);
        g_sco_pump.active_alt = 0u;
        g_sco_pump.active_desc = {};
        g_sco_pump.rx_head = 0u;
        g_sco_pump.rx_count = 0u;
        g_sco_pump.rx_next_buf = 0u;
        g_sco_pump.tx_head = 0u;
        g_sco_pump.tx_count = 0u;
        g_sco_pump.tx_next_buf = 0u;
        if (g_sco_pump.tx_cur_active)
            ++g_state.stats.sco_tx_drops;
        g_sco_pump.tx_cur_off = 0u;
        g_sco_pump.tx_cur_active = false;
        g_sco_pump.reasm.Reset();
        g_state.stats.sco_alt = 0u;
    }
    if (want_alt == 0u)
        return;

    const BtusbScoAlt* desc = BtusbScoFindAlt(g_state.sco_iface, want_alt);
    if (desc == nullptr || !ScoEnsureBuffers(token))
    {
        (void)ClearScoWantAltIfUnchanged(want_alt);
        return;
    }

    u8 in_iv = 3u;
    u8 out_iv = 3u;
    if (!xhci::XhciConfigureIsochEndpointByToken(token, desc->in_ep, desc->in_mps, desc->in_interval, &in_iv))
    {
        (void)ClearScoWantAltIfUnchanged(want_alt);
        return;
    }
    if (!xhci::XhciConfigureIsochEndpointByToken(token, desc->out_ep, desc->out_mps, desc->out_interval, &out_iv))
    {
        (void)xhci::XhciDropIsochEndpointByToken(token, desc->in_ep);
        (void)ClearScoWantAltIfUnchanged(want_alt);
        return;
    }
    if (!xhci::XhciSetInterfaceByToken(token, g_state.sco_iface.iface_num, desc->alt))
    {
        (void)xhci::XhciDropIsochEndpointByToken(token, desc->out_ep);
        (void)xhci::XhciDropIsochEndpointByToken(token, desc->in_ep);
        (void)ClearScoWantAltIfUnchanged(want_alt);
        return;
    }

    // Derive TD age-out threshold from the slower endpoint's xHCI interval
    // (period = 2^iv * 125 us). Each pump iteration sleeps 1 tick (10 ms), so
    // allow at least 8 ticks (80 ms) or 4 * queue_span before declaring a TD lost.
    const u8 slow_iv = (in_iv > out_iv) ? in_iv : out_iv;
    const u64 period_us = (slow_iv < 16u) ? (125ull << slow_iv) : 1000ull;
    const u64 queue_ticks = (static_cast<u64>(kScoInFlight) * period_us + 9'999ull) / 10'000ull;
    u32 max_age = static_cast<u32>(queue_ticks * 4u);
    if (max_age < 8u)
        max_age = 8u;

    g_sco_pump.active_alt = want_alt;
    g_sco_pump.active_desc = *desc;
    g_sco_pump.td_max_age = max_age;
    g_sco_pump.rx_head = 0u;
    g_sco_pump.rx_count = 0u;
    g_sco_pump.rx_next_buf = 0u;
    g_sco_pump.tx_head = 0u;
    g_sco_pump.tx_count = 0u;
    g_sco_pump.tx_next_buf = 0u;
    g_sco_pump.tx_cur_off = 0u;
    g_sco_pump.tx_cur_active = false;
    g_sco_pump.reasm.Reset();
    g_state.stats.sco_alt = want_alt;
}

void ScoPumpStep(u64 token)
{
    if (token != g_sco_pump.binding_token)
        ScoResetForBinding(token);

    const u8 want_alt = static_cast<u8>(gate_detail::Load(g_sco_want_alt));
    if (want_alt != g_sco_pump.active_alt)
        ScoApplyAlt(token, want_alt);
    if (g_sco_pump.active_alt == 0u || g_state.sco_rx_virt == nullptr || g_state.sco_tx_virt == nullptr)
        return;

    // ---- 1. Reap RX TDs using in-order retire count (handles Missed Service skips) ----
    if (g_sco_pump.rx_count > 0u)
    {
        bool done[kScoInFlight] = {};
        u32 age[kScoInFlight] = {};
        u32 bytes[kScoInFlight] = {};
        u32 code[kScoInFlight] = {};
        for (u32 k = 0u; k < g_sco_pump.rx_count; ++k)
        {
            ScoTdSlot& s = g_sco_pump.rx_q[(g_sco_pump.rx_head + k) % kScoInFlight];
            if (xhci::XhciIsochPollByToken(token, g_sco_pump.active_desc.in_ep, s.trb_phys, &bytes[k], &code[k], 0u))
            {
                done[k] = true;
            }
            else
            {
                ++s.age;
                age[k] = s.age;
            }
        }
        const u32 retire = xhci::XhciIsochRetireCount(done, age, g_sco_pump.rx_count, g_sco_pump.td_max_age);
        for (u32 k = 0u; k < retire; ++k)
        {
            const ScoTdSlot& s = g_sco_pump.rx_q[(g_sco_pump.rx_head + k) % kScoInFlight];
            if (done[k] && (code[k] == xhci::kXhciCcSuccess || code[k] == xhci::kXhciCcShortPacket))
            {
                if (bytes[k] > 0u)
                {
                    const u32 n = (bytes[k] > kScoSlotBytes) ? kScoSlotBytes : bytes[k];
                    g_sco_pump.reasm.Feed(g_state.sco_rx_virt + static_cast<u32>(s.buf_slot) * kScoSlotBytes, n,
                                          ScoDeliverRx, nullptr);
                }
            }
            else
            {
                // Skipped (!done[k]) or error/MissedService completion: drop any
                // partial SCO prefix so later valid packets cannot stitch onto it.
                g_sco_pump.reasm.Reset();
            }
        }
        g_sco_pump.rx_head = (g_sco_pump.rx_head + retire) % kScoInFlight;
        g_sco_pump.rx_count -= retire;
    }

    // ---- 2. Refill RX isoch IN queue up to kScoInFlight ----
    const u32 rx_mps_raw = static_cast<u32>(g_sco_pump.active_desc.in_mps & 0x7FFu);
    const u32 rx_len = (rx_mps_raw > kScoSlotBytes) ? kScoSlotBytes : rx_mps_raw;
    const u32 rx_need = (rx_len > 0u) ? (kScoInFlight - g_sco_pump.rx_count) : 0u;
    for (u32 k = 0u; k < rx_need; ++k)
    {
        const u16 slot = g_sco_pump.rx_next_buf;
        const u64 phys = g_state.sco_rx_phys + static_cast<u64>(slot) * kScoSlotBytes;
        const u64 trb = xhci::XhciIsochSubmitByToken(token, g_sco_pump.active_desc.in_ep, phys, rx_len, /*ioc=*/true,
                                                     /*ring_doorbell=*/true);
        if (trb == 0u)
            break;
        ScoTdSlot& dst = g_sco_pump.rx_q[(g_sco_pump.rx_head + g_sco_pump.rx_count) % kScoInFlight];
        dst = {trb, 0u, slot};
        ++g_sco_pump.rx_count;
        g_sco_pump.rx_next_buf = static_cast<u16>((slot + 1u) % kScoInFlight);
    }

    // ---- 3. Reap TX TDs using in-order retire count ----
    if (g_sco_pump.tx_count > 0u)
    {
        bool done[kScoInFlight] = {};
        u32 age[kScoInFlight] = {};
        for (u32 k = 0u; k < g_sco_pump.tx_count; ++k)
        {
            ScoTdSlot& s = g_sco_pump.tx_q[(g_sco_pump.tx_head + k) % kScoInFlight];
            u32 dummy_bytes = 0u;
            u32 dummy_code = 0u;
            if (xhci::XhciIsochPollByToken(token, g_sco_pump.active_desc.out_ep, s.trb_phys, &dummy_bytes, &dummy_code,
                                           0u))
            {
                done[k] = true;
            }
            else
            {
                ++s.age;
                age[k] = s.age;
            }
        }
        const u32 retire = xhci::XhciIsochRetireCount(done, age, g_sco_pump.tx_count, g_sco_pump.td_max_age);
        g_sco_pump.tx_head = (g_sco_pump.tx_head + retire) % kScoInFlight;
        g_sco_pump.tx_count -= retire;
    }

    // ---- 4. Drain queued SCO TX packets segmented to isoch OUT MPS ----
    const u32 tx_mps_raw = static_cast<u32>(g_sco_pump.active_desc.out_mps & 0x7FFu);
    const u32 tx_mps = (tx_mps_raw > kScoSlotBytes) ? kScoSlotBytes : tx_mps_raw;
    if (tx_mps == 0u)
        return;

    while (g_sco_pump.tx_count < kScoInFlight)
    {
        if (!g_sco_pump.tx_cur_active)
        {
            ::duetos::sched::MutexLock(&g_sco_tx_mutex);
            if (g_sco_tx_ring.count > 0u)
            {
                g_sco_pump.tx_cur = g_sco_tx_ring.slots[g_sco_tx_ring.head];
                g_sco_tx_ring.head = (g_sco_tx_ring.head + 1u) % kScoTxQueueSlots;
                --g_sco_tx_ring.count;
                g_sco_pump.tx_cur_off = 0u;
                g_sco_pump.tx_cur_active = (g_sco_pump.tx_cur.len > 0u);
            }
            ::duetos::sched::MutexUnlock(&g_sco_tx_mutex);
            if (!g_sco_pump.tx_cur_active)
                break;
        }

        const u16 slot = g_sco_pump.tx_next_buf;
        u8* dst_virt = g_state.sco_tx_virt + static_cast<u32>(slot) * kScoSlotBytes;
        const u32 n = duetos::net::bluetooth::ScoIsochSegment(g_sco_pump.tx_cur.data, g_sco_pump.tx_cur.len, tx_mps,
                                                              g_sco_pump.tx_cur_off, dst_virt, kScoSlotBytes);
        if (n == 0u)
        {
            g_sco_pump.tx_cur_active = false;
            g_sco_pump.tx_cur_off = 0u;
            ++g_state.stats.sco_tx_drops;
            continue;
        }
        const u64 phys = g_state.sco_tx_phys + static_cast<u64>(slot) * kScoSlotBytes;
        const u64 trb = xhci::XhciIsochSubmitByToken(token, g_sco_pump.active_desc.out_ep, phys, n, /*ioc=*/true,
                                                     /*ring_doorbell=*/true);
        if (trb == 0u)
        {
            // Transfer ring full or device detached: drop the remainder of this
            // partially-sent packet. Every prior TD already rang the doorbell,
            // so nothing is left stranded in the transfer ring.
            g_sco_pump.tx_cur_active = false;
            g_sco_pump.tx_cur_off = 0u;
            ++g_state.stats.sco_tx_drops;
            break;
        }
        ScoTdSlot& qslot = g_sco_pump.tx_q[(g_sco_pump.tx_head + g_sco_pump.tx_count) % kScoInFlight];
        qslot = {trb, 0u, slot};
        ++g_sco_pump.tx_count;
        g_sco_pump.tx_next_buf = static_cast<u16>((slot + 1u) % kScoInFlight);
        g_sco_pump.tx_cur_off += n;
        if (g_sco_pump.tx_cur_off >= g_sco_pump.tx_cur.len)
        {
            g_sco_pump.tx_cur_active = false;
            g_sco_pump.tx_cur_off = 0u;
            ++g_state.stats.sco_packets_tx;
        }
    }
}

void ScoPumpEntry(void*)
{
    ::duetos::sched::SchedExemptCurrentFromHungTask();
    for (;;)
    {
        bool rejected_last_closed = false;
        if (!UsbClassGateEnterByToken(g_gate, &rejected_last_closed))
        {
            if (rejected_last_closed || gate_detail::Load(g_state.buffers_pending_reclaim) != 0u)
                MaybeReapDeferredOnGateExit();
            duetos::sched::SchedSleepTicks(10u);
            continue;
        }
        const u64 token = UsbClassGateToken(g_gate);
        ScoPumpStep(token);
        if (UsbClassGateLeaveAndCheckLastClosed(g_gate))
            MaybeReapDeferredOnGateExit();
        duetos::sched::SchedSleepTicks(g_sco_pump.active_alt != 0u ? 1u : 5u);
    }
}

bool HasFreeQuarantineSlotLocked()
{
    for (const QuarantinedDma& q : g_state.quarantined)
    {
        if (gate_detail::Load(q.token) == 0u)
            return true;
    }
    return false;
}

bool HasQuarantinedTokenLockFree(u64 device_token)
{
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
        mm::PhysAddr* const bufs[] = {&q.rx_phys, &q.evt_phys, &q.tx_phys, &q.sco_rx_phys, &q.sco_tx_phys};
        for (mm::PhysAddr* b : bufs)
        {
            if (*b != mm::kNullFrame)
            {
                mm::FreeFrame(*b);
                *b = mm::kNullFrame;
            }
        }
        gate_detail::Store(q.token, 0u);
    }
}

// Drop the DMA buffer references; `free_frames` returns them to the
// allocator, otherwise they are quarantined (the controller may still
// DMA into them). When `owner_token` is supplied, retain the physical
// addresses in the bounded token-indexed quarantine table so a later
// exact-token detach with `dma_released=true` can still reclaim them.
void ForgetDmaBuffers(bool free_frames, u64 owner_token = 0)
{
    mm::PhysAddr* const bufs[] = {&g_state.rx_buf_phys, &g_state.evt_buf_phys, &g_state.tx_buf_phys,
                                  &g_state.sco_rx_phys, &g_state.sco_tx_phys};
    QuarantinedDma* slot = nullptr;
    if (!free_frames && owner_token != 0)
    {
        for (QuarantinedDma& q : g_state.quarantined)
        {
            if (gate_detail::Load(q.token) == 0u)
            {
                slot = &q;
                break;
            }
        }
    }
    mm::PhysAddr* const qbufs[] = {
        slot != nullptr ? &slot->rx_phys : nullptr, slot != nullptr ? &slot->evt_phys : nullptr,
        slot != nullptr ? &slot->tx_phys : nullptr, slot != nullptr ? &slot->sco_rx_phys : nullptr,
        slot != nullptr ? &slot->sco_tx_phys : nullptr};
    bool quarantined = false;
    for (u32 i = 0; i < 5u; ++i)
    {
        if (*bufs[i] == mm::kNullFrame)
            continue;
        if (free_frames)
        {
            mm::FreeFrame(*bufs[i]);
        }
        else
        {
            if (qbufs[i] != nullptr)
                *qbufs[i] = *bufs[i];
            quarantined = true;
        }
        *bufs[i] = mm::kNullFrame;
    }
    if (quarantined)
    {
        if (slot != nullptr)
            gate_detail::Store(slot->token, owner_token);
        KLOG_WARN("drivers/usb/btusb", "slot not released by the controller - DMA buffers quarantined");
    }
    g_state.rx_buf_virt = nullptr;
    g_state.evt_buf_virt = nullptr;
    g_state.tx_buf_virt = nullptr;
    g_state.sco_rx_virt = nullptr;
    g_state.sco_tx_virt = nullptr;
    g_state.evt_handoff_trb = 0;
    g_state.tx_pending_trb = 0;
    g_state.tx_recovery_needed = false;
    g_state.tx_halt_clear_needed = false;
}

void ReapRetiredBuffersLocked()
{
    if (gate_detail::Load(g_state.buffers_pending_reclaim) == 0u)
        return;
    if (!UsbClassGateWaitIdle(g_gate, 0))
        return;
    const bool free_frames = g_state.buffers_dma_released;
    const u64 retired_token = g_state.device_token;
    g_state.buffers_dma_released = false;
    if (g_state.diag_slot_valid)
    {
        duetos::net::bluetooth::BluetoothDiagUnregisterAdapter(g_state.diag_slot);
        g_state.diag_slot_valid = false;
    }
    ForgetDmaBuffers(free_frames, retired_token);
    // After the quarantine entry: BtusbDetachDevice looks at both without the lock.
    gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
    g_state.slot_id = 0;
    g_state.device_token = 0;
}

void MaybeReapDeferredOnGateExit()
{
    if (gate_detail::Load(g_state.buffers_pending_reclaim) == 0u)
        return;
    // Non-blocking: a bt_host caller exiting SendHciCommandGated / AclTxGated
    // may hold bt_host::g_mu while BtusbDetachDevice holds g_life_mutex and
    // waits on BtHostDetach -> bt_host::g_mu (lock order: g_life_mutex ->
    // g_upcall_mutex -> bt_host::g_mu). Callers retry ReapRetiredBuffersLocked
    // right after BtHostDetach (and pump loops retry every 10 ticks).
    if (!::duetos::sched::MutexTryLock(&g_life_mutex))
        return;
    ReapRetiredBuffersLocked();
    ::duetos::sched::MutexUnlock(&g_life_mutex);
}

// Retire the current binding. The gate is closed; when `gate_drained` is false,
// a worker is still inside `g_gate` reading `rx_buf_virt`/`evt_buf_virt`/
// `tx_buf_virt`/`diag_slot`/`device_token`: keep all worker-visible state
// intact until the last holder leaves (MaybeReapDeferredOnGateExit) or
// ReapRetiredBuffersLocked observes the gate idle.
void RetireBinding(bool dma_released, bool gate_drained)
{
    g_state.stats.online = false;
    g_state.stats.sco_alt = 0u;
    gate_detail::Store(g_sco_want_alt, 0u);
    ::duetos::sched::MutexLock(&g_sco_tx_mutex);
    g_sco_tx_ring.head = 0u;
    g_sco_tx_ring.count = 0u;
    ::duetos::sched::MutexUnlock(&g_sco_tx_mutex);
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    const bool was_host_attached = g_state.host_attached;
    g_state.host_attached = false;
    g_state.hci_event_hook = nullptr;
    g_state.hci_event_ctx = nullptr;
    g_state.acl_ingress_hook = nullptr;
    g_state.acl_ingress_ctx = nullptr;
    g_state.sco_ingress_hook = nullptr;
    g_state.sco_ingress_ctx = nullptr;
    g_acl_reasm.Reset();
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
    if (was_host_attached)
        duetos::net::bluetooth::BtHidSetAclSink(nullptr);
    if (gate_drained || UsbClassGateWaitIdle(g_gate, 0))
    {
        gate_detail::Store(g_state.buffers_pending_reclaim, 0u);
        g_state.buffers_dma_released = false;
        if (g_state.diag_slot_valid)
        {
            duetos::net::bluetooth::BluetoothDiagUnregisterAdapter(g_state.diag_slot);
            g_state.diag_slot_valid = false;
        }
        ForgetDmaBuffers(dma_released, g_state.device_token);
        g_state.slot_id = 0;
        g_state.device_token = 0;
        g_state.sco_iface = {};
        return;
    }
    g_state.buffers_dma_released = dma_released;
    gate_detail::Store(g_state.buffers_pending_reclaim, 1u);
    if (UsbClassGateWaitIdle(g_gate, 0))
        ReapRetiredBuffersLocked();
}

// Synchronous HCI command round-trip used ONLY during BringUp (while g_gate
// is closed and EvtRxEntry is idle). Submits/polls the event interrupt-IN
// endpoint directly and hands off any still-pending TRB in evt_handoff_trb.
bool HciCmdSync(u64 device_token, const u8* cmd, u16 cmd_len, u8* out_rp, u32 out_cap, u32* out_rp_len)
{
    using namespace duetos::net::bluetooth;
    constexpr u32 kPollNoCompletion = 0xFFFFFFFFu;
    if (out_rp_len != nullptr)
        *out_rp_len = 0u;
    if (cmd == nullptr || cmd_len < 3u || g_state.evt_buf_virt == nullptr || g_state.event_in_ep == 0u)
        return false;
    const u16 expect_op = ReadLe16Local(cmd);
    if (!SendHciCommand(device_token, cmd, cmd_len))
        return false;

    u32 timeouts = 0u;
    for (u32 step = 0u; step < 32u; ++step)
    {
        if (!xhci::XhciDeviceIsAlive(device_token))
            return false;
        if (g_state.evt_handoff_trb == 0u)
        {
            g_state.evt_handoff_trb = xhci::XhciInterruptInSubmitByToken(device_token, g_state.event_in_ep,
                                                                         g_state.evt_buf_phys, kEvtRxBufBytes);
            if (g_state.evt_handoff_trb == 0u)
                return false;
        }
        u32 got = kPollNoCompletion;
        if (xhci::XhciInterruptInPollByToken(device_token, g_state.event_in_ep, g_state.evt_handoff_trb, &got,
                                             /*timeout_us=*/100'000u))
        {
            g_state.evt_handoff_trb = 0u;
            timeouts = 0u;
            if (got < 2u || got > kEvtRxBufBytes)
                continue;
            ProcessHciEvent(g_state.evt_buf_virt, got);
            HciEventHeader hdr{};
            HciCommandComplete cc{};
            if (HciParseEventHeader(g_state.evt_buf_virt, got, &hdr) && hdr.event_code == kEvtCommandComplete &&
                HciParseCommandComplete(g_state.evt_buf_virt, got, &cc) && cc.command_opcode == expect_op)
            {
                if (out_rp != nullptr && cc.return_parameters != nullptr)
                {
                    const u32 n = (cc.return_parameters_size < out_cap) ? cc.return_parameters_size : out_cap;
                    for (u32 i = 0u; i < n; ++i)
                        out_rp[i] = cc.return_parameters[i];
                    if (out_rp_len != nullptr)
                        *out_rp_len = n;
                }
                else if (out_rp_len != nullptr)
                {
                    *out_rp_len = cc.return_parameters_size;
                }
                return true;
            }
            continue;
        }
        if (got != kPollNoCompletion)
        {
            const u64 failed_trb = g_state.evt_handoff_trb;
            g_state.evt_handoff_trb = 0u;
            xhci::XhciEndpointRecoverResult r{};
            (void)xhci::XhciEndpointRecoverByToken(device_token, g_state.event_in_ep, failed_trb, &r);
            KLOG_WARN_2V("drivers/usb/btusb", "HciCmdSync: event-IN error completion", "opcode",
                         static_cast<u64>(expect_op), "got", static_cast<u64>(got));
            KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, static_cast<u64>(expect_op));
            return false;
        }
        ++timeouts;
        if (timeouts >= 5u)
        {
            KLOG_WARN_2V("drivers/usb/btusb", "HciCmdSync: timed out waiting for Command_Complete", "opcode",
                         static_cast<u64>(expect_op), "timeouts", static_cast<u64>(timeouts));
            KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, static_cast<u64>(expect_op));
            return false;
        }
    }
    KLOG_WARN_2V("drivers/usb/btusb", "HciCmdSync: exceeded event limit waiting for Command_Complete", "opcode",
                 static_cast<u64>(expect_op), "steps", static_cast<u64>(32u));
    KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, static_cast<u64>(expect_op));
    return false;
}

bool HciCmdOk(u64 device_token, const u8* cmd, u16 cmd_len)
{
    u8 rp[4] = {};
    u32 rp_len = 0u;
    return HciCmdSync(device_token, cmd, cmd_len, rp, sizeof(rp), &rp_len) && rp_len >= 1u && rp[0] == 0u;
}

bool RtlDownloadFromBlob(u64 device_token, const u8* blob, u32 blob_len)
{
    using namespace duetos::net::bluetooth;
    u8 project_id = 0u;
    if (!rtl::EpatchProjectId(blob, blob_len, &project_id))
    {
        KLOG_WARN("drivers/usb/btusb", "Realtek staged firmware lacks valid epatch v1 extension tail");
        return false;
    }
    const u16 expect_rom_lmp = rtl::ProjectRomLmpSubver(project_id);
    if (expect_rom_lmp == 0u)
    {
        KLOG_WARN_V("drivers/usb/btusb", "Realtek epatch v1 unsupported project id", project_id);
        return false;
    }

    u8 cmd[rtl::kDownloadCmdMax] = {};
    u32 n = HciBuildCmdReset(cmd, sizeof(cmd));
    if (n == 0u || !HciCmdOk(device_token, cmd, static_cast<u16>(n)))
        return false;

    u8 rp[16] = {};
    u32 rp_len = 0u;
    n = HciBuildCmd(cmd, sizeof(cmd), kOgfInformational, kOcfReadLocalVersion);
    if (n == 0u || !HciCmdSync(device_token, cmd, static_cast<u16>(n), rp, sizeof(rp), &rp_len))
        return false;
    HciReadLocalVersion ver{};
    if (!HciParseReadLocalVersion(rp, rp_len, &ver) || ver.status != 0u)
        return false;

    if (ver.lmp_subversion != expect_rom_lmp)
    {
        if (rtl::IsKnownRomLmpSubver(ver.lmp_subversion))
        {
            KLOG_WARN_2V("drivers/usb/btusb", "Realtek epatch targets different ROM silicon - skipping", "device_lmp",
                         static_cast<u64>(ver.lmp_subversion), "blob_rom_lmp", static_cast<u64>(expect_rom_lmp));
        }
        else
        {
            KLOG_INFO_2V("drivers/usb/btusb", "Realtek controller already patched (warm boot) - skipping download",
                         "lmp_subver", static_cast<u64>(ver.lmp_subversion), "rom_lmp",
                         static_cast<u64>(expect_rom_lmp));
        }
        return false;
    }

    n = rtl::BuildReadRomVersionCmd(cmd, sizeof(cmd));
    u8 rom_ver = 0u;
    if (n == 0u || !HciCmdSync(device_token, cmd, static_cast<u16>(n), rp, sizeof(rp), &rp_len) ||
        !rtl::ParseReadRomVersion(rp, rp_len, &rom_ver))
        return false;

    rtl::EpatchSelection sel{};
    if (!rtl::EpatchSelect(blob, blob_len, rom_ver, &sel))
    {
        KLOG_WARN_2V("drivers/usb/btusb", "Realtek epatch has no entry for ROM version", "rom_ver",
                     static_cast<u64>(rom_ver), "project_id", static_cast<u64>(project_id));
        return false;
    }

    const u32 count = rtl::FragmentCount(sel);
    for (u32 frag = 0u; frag < count; ++frag)
    {
        if (!xhci::XhciDeviceIsAlive(device_token))
            return false;
        const u32 clen = rtl::BuildDownloadCmd(blob, blob_len, sel, frag, cmd, static_cast<u32>(sizeof(cmd)));
        if (clen == 0u || !HciCmdOk(device_token, cmd, static_cast<u16>(clen)))
        {
            KLOG_WARN_2V("drivers/usb/btusb", "Realtek epatch download failed at fragment", "frag",
                         static_cast<u64>(frag), "count", static_cast<u64>(count));
            return false;
        }
    }

    // Confirm post-download version via Read_Local_Version (also updates diag).
    n = HciBuildCmd(cmd, sizeof(cmd), kOgfInformational, kOcfReadLocalVersion);
    if (n != 0u)
        (void)HciCmdSync(device_token, cmd, static_cast<u16>(n), rp, sizeof(rp), &rp_len);

    g_state.stats.fw_downloaded = true;
    g_state.stats.fw_version = sel.fw_version;
    KLOG_INFO_2V("drivers/usb/btusb", "Realtek epatch v1 RAM patch downloaded", "fw_version",
                 static_cast<u64>(sel.fw_version), "fragments", static_cast<u64>(count));
    return true;
}

void RtlDownloadPatch(u64 device_token, const BtusbDeviceMatch& match, bool evt_ok)
{
    if (match.fw_vendor_key == nullptr || match.fw_basename == nullptr)
        return;
    ::duetos::core::FwLoadRequest req{};
    req.vendor = match.fw_vendor_key;
    req.basename = match.fw_basename;
    req.min_bytes = 20u;
    req.max_bytes = 2u * 1024u * 1024u;
    req.allow_custom_lab_image = false;

    auto loaded = ::duetos::core::FwLoad(req);
    if (!loaded.has_value())
    {
        KLOG_WARN_2V("drivers/usb/btusb", "Realtek adapter wants epatch (none staged in /lib/firmware) - ROM firmware",
                     "vid", g_state.stats.vendor_id, "pid", g_state.stats.product_id);
        return;
    }
    const ::duetos::core::FwBlob blob = loaded.value();
    u8 project_id = 0u;
    g_state.stats.fw_staged = rtl::EpatchProjectId(blob.data, blob.size, &project_id);
    if (!g_state.stats.fw_staged)
    {
        KLOG_WARN_2V("drivers/usb/btusb", "Realtek staged firmware is not epatch v1 (epatch v2/corrupt) - ROM firmware",
                     "vid", g_state.stats.vendor_id, "pid", g_state.stats.product_id);
        ::duetos::core::FwRelease(blob);
        return;
    }
    if (!evt_ok)
    {
        KLOG_WARN_2V("drivers/usb/btusb", "Realtek epatch staged but event endpoint unavailable - ROM firmware", "vid",
                     g_state.stats.vendor_id, "pid", g_state.stats.product_id);
        ::duetos::core::FwRelease(blob);
        return;
    }
    (void)RtlDownloadFromBlob(device_token, blob.data, blob.size);
    ::duetos::core::FwRelease(blob);
}

// Classify the adapter by VID/PID against the vendor silicon table. For
// Realtek epatch v1 adapters, download a staged patch synchronously over
// EP0 + interrupt-IN before opening the gate; other vendor families check
// /lib/firmware staging and stay on ROM firmware.
void ClassifyVendorFirmware(u64 device_token, bool evt_ok)
{
    g_state.stats.vendor_id = 0;
    g_state.stats.product_id = 0;
    g_state.stats.fw_required = false;
    g_state.stats.fw_staged = false;
    g_state.stats.fw_downloaded = false;
    g_state.stats.fw_version = 0;
    u8 dd[18];
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeDevice) << 8), 0, dd, sizeof(dd)) ||
        dd[0] < sizeof(dd) || dd[1] != kDescTypeDevice)
        return;
    g_state.stats.vendor_id = ReadLe16Local(dd + 8);
    g_state.stats.product_id = ReadLe16Local(dd + 10);
    BtusbDeviceMatch match;
    if (!BtusbClassifyDevice(g_state.stats.vendor_id, g_state.stats.product_id, &match) || !match.requires_firmware)
        return;
    g_state.stats.fw_required = true;
    if (match.family == BtusbVendorFamily::Realtek)
    {
        RtlDownloadPatch(device_token, match, evt_ok);
        return;
    }

    BtusbFwPatchState st;
    BtusbFwPatchInit(&st, match);
    u32 blob_size = 0;
    g_state.stats.fw_staged = BtusbTryLoadFirmware(&st, &blob_size);
    // GAP: Realtek epatch v1 is downloaded above; Intel (.sfi across 3
    // bootloader generations, 0xFC05/0xFC09, vendor events 0xFF/0x02 &
    // 0xFF/0x06, .ddc), MediaTek WMT, Qualcomm rampatch, and Realtek epatch
    // v2 (RTBTCore) stay on ROM firmware. The ITLV/MTKP/RQCA parsers in
    // BtusbParseFwEnvelope are synthetic container placeholders — revisit per
    // vendor family against real hardware blobs.
    KLOG_WARN_2V("drivers/usb/btusb",
                 g_state.stats.fw_staged ? "adapter wants a vendor patch (staged, not downloaded) - ROM firmware"
                                         : "adapter wants a vendor patch (none staged) - ROM firmware",
                 "vid", g_state.stats.vendor_id, "pid", g_state.stats.product_id);
    if (g_state.stats.fw_staged)
        KLOG_DEBUG_V("drivers/usb/btusb", "staged patch blob bytes", blob_size);
}

bool BringUp(u64 device_token)
{
    KLOG_TRACE_SCOPE("drivers/usb/btusb", "BringUp");
    if (device_token == 0)
        return false;
    const BringupTokenScope bringup(device_token);
    const u8 slot_id = xhci::XhciDeviceSlotId(device_token);
    if (slot_id == 0)
        return false;

    // GET_DESCRIPTOR(Config) header first to learn wTotalLength,
    // then the full descriptor.
    auto cfg_phys_r = mm::AllocateFrame();
    if (!cfg_phys_r)
        return false;
    mm::PhysAddr cfg_phys = cfg_phys_r.value();
    auto* cfg = static_cast<u8*>(mm::PhysToVirt(cfg_phys));

    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, 0, cfg, 9))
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
    if (!xhci::XhciControlInByToken(device_token, kReqTypeStandardIn, kUsbReqGetDescriptor,
                                    u16(u16(kDescTypeConfig) << 8) | 0, 0, cfg, total))
    {
        mm::FreeFrame(cfg_phys);
        return false;
    }

    u8 acl_in = 0, acl_out = 0, evt_in = 0;
    u8 evt_binterval = 0;
    u16 acl_in_mps = 0, acl_out_mps = 0, evt_in_mps = 0;
    const bool classified = ClassifyEndpoints(cfg, total, &acl_in, &acl_in_mps, &acl_out, &acl_out_mps, &evt_in,
                                              &evt_in_mps, &evt_binterval);
    BtusbScoIface sco_iface{};
    (void)BtusbParseScoInterface(cfg, total, &sco_iface);
    const u8 config_value = cfg[5];
    mm::FreeFrame(cfg_phys);
    if (!classified)
        return false;

    if (!xhci::XhciControlOutByToken(device_token, kReqTypeStandardOut, kUsbReqSetConfiguration, config_value, 0,
                                     nullptr, 0))
        return false;

    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, acl_in, acl_in_mps))
        return false;
    if (!xhci::XhciConfigureBulkEndpointByToken(device_token, acl_out, acl_out_mps))
        return false;

    const bool ac64 = xhci::XhciDeviceAllows64BitDma(device_token);
    const mm::PhysAddr dma_cap = ac64 ? mm::PhysAddr{0} : mm::PhysAddr{0x100000000ULL};
    g_state.rx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    if (g_state.rx_buf_phys == mm::kNullFrame)
        return false;
    g_state.rx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.rx_buf_phys));

    g_state.tx_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
    if (g_state.tx_buf_phys == mm::kNullFrame)
    {
        mm::FreeFrame(g_state.rx_buf_phys);
        g_state.rx_buf_phys = mm::kNullFrame;
        g_state.rx_buf_virt = nullptr;
        return false;
    }
    g_state.tx_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.tx_buf_phys));
    g_state.tx_pending_trb = 0;
    g_state.tx_recovery_needed = false;
    g_state.tx_halt_clear_needed = false;

    g_state.slot_id = slot_id;
    g_state.device_token = device_token;
    g_state.acl_in_ep = acl_in;
    g_state.acl_in_mps = acl_in_mps;
    g_state.acl_out_ep = acl_out;
    g_state.acl_out_mps = acl_out_mps;
    g_state.event_in_ep = evt_in;
    g_state.event_in_mps = evt_in_mps;
    g_state.sco_iface = sco_iface;
    g_state.evt_handoff_trb = 0u;
    gate_detail::Store(g_sco_want_alt, 0u);
    ::duetos::sched::MutexLock(&g_sco_tx_mutex);
    g_sco_tx_ring.head = 0u;
    g_sco_tx_ring.count = 0u;
    ::duetos::sched::MutexUnlock(&g_sco_tx_mutex);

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
    u8 evt_interval = kEvtInterval;
    {
        const u8 speed = xhci::XhciDeviceSlotSpeed(device_token);
        if (speed != 0 && evt_binterval != 0)
            evt_interval = u8(xhci::XhciIntervalFromBInterval(speed, evt_binterval));
    }
    if (evt_in != 0 && evt_in_mps != 0 &&
        xhci::XhciConfigureInterruptInEndpointByToken(device_token, evt_in, evt_in_mps, evt_interval))
    {
        g_state.evt_buf_phys = mm::AllocateFrameInRange(dma_cap).value_or(mm::kNullFrame);
        if (g_state.evt_buf_phys != mm::kNullFrame)
        {
            g_state.evt_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_state.evt_buf_phys));
            evt_ok = true;
        }
    }

    ClassifyVendorFirmware(device_token, evt_ok);

    // HCI identity bring-up. With the event endpoint drained, the
    // EvtRxEntry pump reads the Command_Complete answers and stamps
    // the diag adapter (version + BD_ADDR). Build via the shared
    // HCI encoder.
    u8 cmd[8];
    u32 n = duetos::net::bluetooth::HciBuildCmdReset(cmd, sizeof(cmd));
    if (n != 0)
        SendHciCommand(device_token, cmd, u16(n));
    n = duetos::net::bluetooth::HciBuildCmd(cmd, sizeof(cmd), duetos::net::bluetooth::kOgfInformational,
                                            duetos::net::bluetooth::kOcfReadLocalVersion);
    if (n != 0)
        SendHciCommand(device_token, cmd, u16(n));
    n = duetos::net::bluetooth::HciBuildCmd(cmd, sizeof(cmd), duetos::net::bluetooth::kOgfInformational,
                                            duetos::net::bluetooth::kOcfReadBdAddr);
    if (n != 0)
        SendHciCommand(device_token, cmd, u16(n));

    // An adapter that vanished (or was reset) during bring-up is not bound.
    // Free DMA buffers only if HciCmdSync did not leave an event-IN TRB live
    // on the controller; otherwise quarantine them until detach releases DMA.
    if (!xhci::XhciDeviceIsAlive(device_token))
    {
        const bool dma_released = (g_state.evt_handoff_trb == 0u);
        RetireBinding(dma_released, /*gate_drained=*/true);
        return false;
    }
    UsbClassGateOpen(g_gate, slot_id, device_token);
    g_state.stats.online = true;
    g_state.stats.slot_id = slot_id;
    g_state.stats.acl_in_ep = acl_in;
    g_state.stats.acl_out_ep = acl_out;
    g_state.stats.event_in_ep = evt_in;
    g_state.stats.sco_alt = 0u;

    // One pump task per endpoint, spawned once and reused by every later
    // bring-up (a pump only runs while the gate is open). Note: BtHidSetAclSink
    // is intentionally installed in ProbeLocked() ONLY after BtHostAttach()
    // returns true so a refused second adapter never hijacks another transport.
    if (evt_ok && !g_state.evt_task_started)
        g_state.evt_task_started = duetos::sched::SchedCreate(EvtRxEntry, nullptr, "btusb-evt-rx").created;
    if (!g_state.acl_task_started)
        g_state.acl_task_started = duetos::sched::SchedCreate(AclRxEntry, nullptr, "btusb-acl-rx").created;
    if (g_state.sco_iface.valid && !g_state.sco_task_started)
        g_state.sco_task_started = duetos::sched::SchedCreate(ScoPumpEntry, nullptr, "btusb-sco").created;
    KLOG_INFO("drivers/usb/btusb", "online — ACL + event RX pumps started");
    return true;
}

#endif // !defined(DUETOS_HOST_TEST)

} // namespace

// ---------------------------------------------------------------------------
// Wave 23: Real-Silicon USB BT Vendor Table & Firmware Patch Dispatch
// ---------------------------------------------------------------------------

bool BtusbClassifyDevice(u16 vendor_id, u16 product_id, BtusbDeviceMatch* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroMemLocal(out, sizeof(*out));
    for (u32 i = 0u; i < kKnownBtusbDeviceCount; ++i)
    {
        if (kKnownBtusbDevices[i].vendor_id == vendor_id && kKnownBtusbDevices[i].product_id == product_id)
        {
            *out = kKnownBtusbDevices[i];
            return true;
        }
    }

    out->vendor_id = vendor_id;
    out->product_id = product_id;
    out->family = BtusbVendorFamily::Generic;
    out->fw_format = BtusbFwFormat::None;
    out->chip_name = "Generic USB Bluetooth";
    out->fw_vendor_key = nullptr;
    out->fw_basename = nullptr;
    out->requires_firmware = false;
    out->uses_bulk_fw_download = false;
    return false;
}

u32 BtusbKnownDeviceCount()
{
    return kKnownBtusbDeviceCount;
}

const BtusbDeviceMatch* BtusbKnownDeviceAt(u32 index)
{
    if (index >= kKnownBtusbDeviceCount)
    {
        return nullptr;
    }
    return &kKnownBtusbDevices[index];
}

bool BtusbParseFwEnvelope(BtusbFwFormat expected_format, const u8* blob, u32 blob_len, BtusbFwEnvelopeInfo* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroMemLocal(out, sizeof(*out));
    if (blob == nullptr || blob_len < 16u || expected_format == BtusbFwFormat::None)
    {
        return false;
    }

    switch (expected_format)
    {
    case BtusbFwFormat::IntelTlv:
    {
        // Intel_TLV envelope:
        //   [0..3]   magic "ITLV" (kBtIntelTlvMagic)
        //   [4..7]   fw_version LE u32
        //   [8..9]   tlv_count LE u16
        //   [10..11] header_bytes LE u16 (>= 12)
        //   [12..header_bytes) TLV stream of (u8 type, u8 len, u8 val[len])
        //   [header_bytes..blob_len) patch payload bytes
        if (ReadLe32Local(blob + 0u) != kBtIntelTlvMagic)
        {
            return false;
        }
        const u32 fw_ver = ReadLe32Local(blob + 4u);
        const u16 declared_tlvs = ReadLe16Local(blob + 8u);
        const u16 hdr_bytes = ReadLe16Local(blob + 10u);
        if (hdr_bytes < 12u || static_cast<u32>(hdr_bytes) >= blob_len)
        {
            return false;
        }
        u32 off = 12u;
        u16 parsed_tlvs = 0u;
        while (off < static_cast<u32>(hdr_bytes))
        {
            if (off + 2u > static_cast<u32>(hdr_bytes))
            {
                return false;
            }
            const u8 tlv_len = blob[off + 1u];
            if (off + 2u + static_cast<u32>(tlv_len) > static_cast<u32>(hdr_bytes))
            {
                return false;
            }
            off += 2u + static_cast<u32>(tlv_len);
            ++parsed_tlvs;
        }
        if (declared_tlvs != 0u && parsed_tlvs != declared_tlvs)
        {
            return false;
        }
        out->valid = true;
        out->format = BtusbFwFormat::IntelTlv;
        out->payload_offset = static_cast<u32>(hdr_bytes);
        out->payload_bytes = blob_len - static_cast<u32>(hdr_bytes);
        out->fw_version = fw_ver;
        out->patch_count = parsed_tlvs;
        out->chunk_size = 252u;
        out->hci_download_opcode = kHciOpIntelSecureSend;
        return out->payload_bytes > 0u;
    }

    case BtusbFwFormat::RtlFw:
    {
        // Realtek RTL_FW (btrtl epatch header):
        //   [0..7]   "Realtech" (kBtRtlFwMagic)
        //   [8..11]  fw_version LE u32
        //   [12..13] num_patches LE u16 (> 0)
        //   [14..blob_len) patch table + firmware body
        if (ReadLe64Local(blob + 0u) != kBtRtlFwMagic)
        {
            return false;
        }
        const u32 fw_ver = ReadLe32Local(blob + 8u);
        const u16 num_patches = ReadLe16Local(blob + 12u);
        if (num_patches == 0u || blob_len <= 14u)
        {
            return false;
        }
        out->valid = true;
        out->format = BtusbFwFormat::RtlFw;
        out->payload_offset = 14u;
        out->payload_bytes = blob_len - 14u;
        out->fw_version = fw_ver;
        out->patch_count = num_patches;
        out->chunk_size = 252u;
        out->hci_download_opcode = kHciOpRtlDownload;
        return true;
    }

    case BtusbFwFormat::MtkRomPatch:
    {
        // MediaTek BT ROM patch header:
        //   [0..3]   magic "MTKP" (kBtMtkPatchMagic)
        //   [4..7]   fw_version LE u32
        //   [8..11]  section_count LE u32 (> 0)
        //   [12..15] payload_len LE u32
        //   [16..16+payload_len) patch body
        if (ReadLe32Local(blob + 0u) != kBtMtkPatchMagic)
        {
            return false;
        }
        const u32 fw_ver = ReadLe32Local(blob + 4u);
        const u32 sections = ReadLe32Local(blob + 8u);
        const u32 payload_len = ReadLe32Local(blob + 12u);
        if (sections == 0u || payload_len == 0u || payload_len > (blob_len - 16u))
        {
            return false;
        }
        out->valid = true;
        out->format = BtusbFwFormat::MtkRomPatch;
        out->payload_offset = 16u;
        out->payload_bytes = payload_len;
        out->fw_version = fw_ver;
        out->patch_count = static_cast<u16>((sections > 0xFFFFu) ? 0xFFFFu : sections);
        out->chunk_size = 250u;
        out->hci_download_opcode = kHciOpMtkWmtDownload;
        return true;
    }

    case BtusbFwFormat::QcaRampatch:
    {
        // Qualcomm QCA rampatch header:
        //   [0..3]   magic "RQCA" (kBtQcaRampatchMagic)
        //   [4..7]   rom_version LE u32
        //   [8..11]  patch_version LE u32
        //   [12..15] payload_len LE u32
        //   [16..16+payload_len) TLV / rampatch payload
        if (ReadLe32Local(blob + 0u) != kBtQcaRampatchMagic)
        {
            return false;
        }
        const u32 patch_ver = ReadLe32Local(blob + 8u);
        const u32 payload_len = ReadLe32Local(blob + 12u);
        if (payload_len == 0u || payload_len > (blob_len - 16u))
        {
            return false;
        }
        out->valid = true;
        out->format = BtusbFwFormat::QcaRampatch;
        out->payload_offset = 16u;
        out->payload_bytes = payload_len;
        out->fw_version = patch_ver;
        out->patch_count = 1u;
        out->chunk_size = 243u;
        out->hci_download_opcode = kHciOpQcaDownload;
        return true;
    }

    case BtusbFwFormat::None:
    default:
        return false;
    }
}

void BtusbFwPatchInit(BtusbFwPatchState* st, const BtusbDeviceMatch& dev)
{
    if (st == nullptr)
    {
        return;
    }
    ZeroMemLocal(st, sizeof(*st));
    st->device = dev;
    st->phase = dev.requires_firmware ? BtusbFwPhase::QueryVersion : BtusbFwPhase::Complete;
}

bool BtusbFwPatchLoadBuffer(BtusbFwPatchState* st, const u8* blob, u32 blob_len)
{
    if (st == nullptr)
    {
        return false;
    }
    if (!st->device.requires_firmware)
    {
        st->phase = BtusbFwPhase::Complete;
        return true;
    }
    st->phase = BtusbFwPhase::LoadingBlob;
    BtusbFwEnvelopeInfo info{};
    if (!BtusbParseFwEnvelope(st->device.fw_format, blob, blob_len, &info) || info.chunk_size == 0u)
    {
        st->phase = BtusbFwPhase::Failed;
        return false;
    }
    st->envelope = info;
    st->bytes_sent = 0u;
    st->chunks_sent = 0u;
    const u32 cs = static_cast<u32>(info.chunk_size);
    st->total_chunks = (info.payload_bytes + cs - 1u) / cs;
    st->last_hci_status = 0u;
    st->phase = BtusbFwPhase::StreamingChunks;
    return true;
}

bool BtusbParseScoInterface(const u8* cfg, u32 len, BtusbScoIface* out)
{
    if (out == nullptr)
        return false;
    ZeroMemLocal(out, sizeof(*out));
    if (cfg == nullptr || len < 9u)
        return false;

    bool have_iface = false;
    bool in_sco_alt = false;
    BtusbScoAlt cur{};
    auto flush_cur = [&]()
    {
        if (!in_sco_alt)
            return;
        if (cur.alt != 0u && cur.in_ep != 0u && cur.out_ep != 0u && (cur.in_mps & 0x7FFu) != 0u &&
            (cur.out_mps & 0x7FFu) != 0u && out->alt_count < kBtusbMaxScoAlts)
        {
            bool dup = false;
            for (u8 i = 0u; i < out->alt_count; ++i)
            {
                if (out->alts[i].alt == cur.alt)
                {
                    dup = true;
                    break;
                }
            }
            if (!dup)
                out->alts[out->alt_count++] = cur;
        }
        in_sco_alt = false;
        ZeroMemLocal(&cur, sizeof(cur));
    };

    u32 off = 0u;
    while (off + 2u <= len)
    {
        const u8 desc_len = cfg[off];
        const u8 desc_type = cfg[off + 1u];
        if (desc_len < 2u || off + desc_len > len)
            break;
        if (desc_type == kDescTypeInterface && desc_len >= 9u)
        {
            flush_cur();
            const u8 if_num = cfg[off + 2u];
            const u8 if_alt = cfg[off + 3u];
            const u8 if_class = cfg[off + 5u];
            const u8 if_sub = cfg[off + 6u];
            const u8 if_proto = cfg[off + 7u];
            if (if_num != 0u && if_class == kBtIfaceClass && if_sub == kBtIfaceSubclass && if_proto == kBtIfaceProtocol)
            {
                if (!have_iface)
                {
                    have_iface = true;
                    out->iface_num = if_num;
                }
                if (if_num == out->iface_num)
                {
                    in_sco_alt = true;
                    ZeroMemLocal(&cur, sizeof(cur));
                    cur.alt = if_alt;
                }
            }
        }
        else if (desc_type == kDescTypeEndpoint && desc_len >= 7u && in_sco_alt)
        {
            const u8 ep_addr = cfg[off + 2u];
            const u8 attr = cfg[off + 3u];
            const u16 w_mps = ReadLe16Local(cfg + off + 4u);
            const u8 b_interval = cfg[off + 6u];
            if ((attr & 0x03u) == kEpXferIsoch)
            {
                if ((ep_addr & 0x80u) != 0u)
                {
                    cur.in_ep = ep_addr;
                    cur.in_mps = w_mps;
                    cur.in_interval = b_interval;
                }
                else
                {
                    cur.out_ep = ep_addr;
                    cur.out_mps = w_mps;
                    cur.out_interval = b_interval;
                }
            }
        }
        off += desc_len;
    }
    flush_cur();
    out->valid = (out->alt_count > 0u);
    return out->valid;
}

const BtusbScoAlt* BtusbScoFindAlt(const BtusbScoIface& iface, u8 alt)
{
    if (!iface.valid || alt == 0u)
        return nullptr;
    for (u8 i = 0u; i < iface.alt_count && i < kBtusbMaxScoAlts; ++i)
    {
        if (iface.alts[i].alt == alt)
            return &iface.alts[i];
    }
    return nullptr;
}

bool BtusbTryLoadFirmware(BtusbFwPatchState* st, u32* out_blob_size)
{
    if (out_blob_size != nullptr)
    {
        *out_blob_size = 0u;
    }
    if (st == nullptr)
    {
        return false;
    }
    if (!st->device.requires_firmware)
    {
        st->phase = BtusbFwPhase::Complete;
        return true;
    }
    st->fw_load_attempted = true;
    st->fw_load_succeeded = false;
#if !defined(DUETOS_HOST_TEST)
    if (st->device.fw_vendor_key == nullptr || st->device.fw_basename == nullptr)
    {
        st->phase = BtusbFwPhase::Failed;
        return false;
    }
    ::duetos::core::FwLoadRequest req{};
    req.vendor = st->device.fw_vendor_key;
    req.basename = st->device.fw_basename;
    req.min_bytes = 16u;
    req.max_bytes = 2u * 1024u * 1024u;
    req.allow_custom_lab_image = false;

    auto loaded = ::duetos::core::FwLoad(req);
    if (!loaded.has_value())
    {
        st->phase = BtusbFwPhase::Failed;
        return false;
    }
    const ::duetos::core::FwBlob blob = loaded.value();
    const bool ok = BtusbFwPatchLoadBuffer(st, blob.data, blob.size);
    if (ok && out_blob_size != nullptr)
    {
        *out_blob_size = blob.size;
    }
    st->fw_load_succeeded = ok;
    ::duetos::core::FwRelease(blob);
    return ok;
#else
    return false;
#endif
}

#if !defined(DUETOS_HOST_TEST)

namespace
{

bool BtusbTransportSendCmd(void*, const u8* cmd, u32 len)
{
    return BtusbSendHciCommand(cmd, len);
}

bool BtusbTransportSendAcl(void*, const u8* acl_pkt, u32 len)
{
    return BtusbSendAcl(acl_pkt, len);
}

void BtusbTransportSetRxSinks(void*, duetos::net::bluetooth::BtHostEventSink on_event,
                              duetos::net::bluetooth::BtHostAclSink on_acl)
{
    BtusbSetHciEventHook(on_event, nullptr);
    BtusbSetAclIngressHook(on_acl, nullptr);
}

constexpr duetos::net::bluetooth::BtHciTransport kBtusbHciTransport{"btusb", nullptr, &BtusbTransportSendCmd,
                                                                    &BtusbTransportSendAcl, &BtusbTransportSetRxSinks};

// `only_token` limits the probe to that device; 0 tries every live one.
bool ProbeLocked(u64 only_token)
{
    ReapRetiredBuffersLocked();
    if (UsbClassGateIsOpen(g_gate))
    {
        const u64 token = UsbClassGateToken(g_gate);
        if (xhci::XhciDeviceIsAlive(token))
            return true;
        // The adapter was reset under the binding without a detach
        // callback (xHCI shutdown / restart): retire it, quarantining the
        // buffers since the halted controller's release is unknown.
        const BringupTokenScope retiring(token); // a detach of it waits for the quarantine entry
        const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, token);
        if (drain != UsbClassGateDrain::NotBound)
        {
            RetireBinding(/*dma_released=*/false, drain == UsbClassGateDrain::Drained);
            duetos::net::bluetooth::BtHostDetach(kBtusbHciTransport);
            ReapRetiredBuffersLocked();
        }
    }
    // A worker left inside by a timed-out drain must leave before a new
    // binding overwrites the state it may still read.
    if (!UsbClassGateWaitIdle(g_gate))
    {
        KLOG_WARN("drivers/usb/btusb", "probe deferred - a worker of the previous binding is still inside the gate");
        return false;
    }
    ReapRetiredBuffersLocked();
    if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u)
        return false;
    if (!HasFreeQuarantineSlotLocked())
    {
        KLOG_WARN("drivers/usb/btusb", "probe deferred - DMA quarantine table full");
        return false;
    }

    // The xHCI event-ring consumer routes completions by TRB (events it
    // doesn't own go to the side cache our waits read), so bring-up needs
    // no pause of the poll task.
    bool ok = false;
    const u64 class_token =
        only_token != 0 ? only_token : xhci::XhciFindDeviceTokenByClass(kUsbClassWireless, kUsbWirelessSubclassRf);
    if (class_token != 0 && BringUp(class_token))
    {
        ok = true;
    }
    else if (only_token == 0)
    {
        u64 tokens[xhci::kMaxDeviceTokens];
        const u32 cnt = xhci::XhciEnumerateDeviceTokens(tokens, xhci::kMaxDeviceTokens);
        for (u32 i = 0; i < cnt && !ok; ++i)
        {
            if (tokens[i] != 0 && BringUp(tokens[i]))
                ok = true;
        }
    }

    if (ok)
    {
        if (!duetos::net::bluetooth::BtHostAttach(kBtusbHciTransport)) // LE/SMP/GATT/SSP/SCO host stack
        {
            const u64 token = UsbClassGateToken(g_gate);
            const BringupTokenScope retiring(token); // as above
            duetos::net::bluetooth::BtHostDetach(kBtusbHciTransport);
            const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, token);
            RetireBinding(/*dma_released=*/false, drain == UsbClassGateDrain::Drained);
            ReapRetiredBuffersLocked();
            KLOG_WARN("drivers/usb/btusb", "host attach refused or failed - retiring USB Bluetooth binding");
            return false;
        }
        ::duetos::sched::MutexLock(&g_upcall_mutex);
        g_state.host_attached = true;
        ::duetos::sched::MutexUnlock(&g_upcall_mutex);
        duetos::net::bluetooth::BtHidSetAclSink(AclTxSink);
    }
    return ok;
}

} // namespace

bool BtusbProbe()
{
    ::duetos::sched::MutexLock(&g_life_mutex);
    const bool ok = ProbeLocked(/*only_token=*/0);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return ok;
}

UsbClassBindResult BtusbProbeDevice(u64 device_token)
{
    if (device_token == 0)
        return UsbClassBindResult::Failed;
    ::duetos::sched::MutexLock(&g_life_mutex);
    (void)ProbeLocked(device_token);
    const UsbClassBindResult result = UsbClassBindOutcome(g_gate, device_token);
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return result;
}

bool BtusbDetachDevice(u64 device_token, bool dma_released)
{
    if (device_token == 0u)
        return false;
    // Lock-free fast path: skip g_life_mutex for unrelated devices so a long
    // Realtek firmware download during BringUp never stalls non-BT hotplug.
    if (gate_detail::Load(g_bringup_token) != device_token &&
        (!UsbClassGateIsOpen(g_gate) || UsbClassGateToken(g_gate) != device_token) &&
        gate_detail::Load(g_bringup_token) != device_token && // set before a retirement closes the gate
        gate_detail::Load(g_state.buffers_pending_reclaim) == 0u && !HasQuarantinedTokenLockFree(device_token))
        return false;

    ::duetos::sched::MutexLock(&g_life_mutex);
    ReapRetiredBuffersLocked();
    const UsbClassGateDrain drain = UsbClassGateCloseAndDrain(g_gate, device_token);
    if (drain == UsbClassGateDrain::TimedOut)
    {
        // A worker is still inside the gate (stuck in an upper-stack
        // callback): its buffers stay valid until the gate goes idle.
        KLOG_WARN_V("drivers/usb/btusb", "detach drain timed out - worker still inside, buffers kept until idle, token",
                    device_token);
    }
    if (drain != UsbClassGateDrain::NotBound)
    {
        RetireBinding(dma_released, drain == UsbClassGateDrain::Drained);
        duetos::net::bluetooth::BtHostDetach(kBtusbHciTransport);
        ReapRetiredBuffersLocked();
        KLOG_INFO_V("drivers/usb/btusb", "adapter detached - offline, token", device_token);
    }
    else if (gate_detail::Load(g_state.buffers_pending_reclaim) != 0u && g_state.device_token == device_token &&
             dma_released)
    {
        g_state.buffers_dma_released = true;
        ReapRetiredBuffersLocked();
    }
    else if (dma_released)
    {
        ReclaimQuarantinedDmaLocked(device_token);
    }
    ::duetos::sched::MutexUnlock(&g_life_mutex);
    return drain != UsbClassGateDrain::NotBound;
}

bool BtusbScoRequestAlt(u8 alt)
{
    if (alt == 0u)
    {
        gate_detail::Store(g_sco_want_alt, 0u);
        return true;
    }
    bool rejected_last_closed = false;
    if (!UsbClassGateEnterByToken(g_gate, &rejected_last_closed))
    {
        if (rejected_last_closed)
            MaybeReapDeferredOnGateExit();
        return false;
    }
    const bool valid = (BtusbScoFindAlt(g_state.sco_iface, alt) != nullptr);
    if (valid)
        gate_detail::Store(g_sco_want_alt, static_cast<u32>(alt));
    if (UsbClassGateLeaveAndCheckLastClosed(g_gate))
        MaybeReapDeferredOnGateExit();
    return valid;
}

bool BtusbSendSco(const u8* sco_pkt, u32 len)
{
    if (sco_pkt == nullptr || len < duetos::net::bluetooth::kScoHeaderBytes || len > kScoMaxPktBytes)
    {
        ++g_state.stats.sco_tx_drops;
        return false;
    }
    if (gate_detail::Load(g_sco_want_alt) == 0u || !UsbClassGateIsOpen(g_gate))
    {
        ++g_state.stats.sco_tx_drops;
        return false;
    }
    bool queued = false;
    ::duetos::sched::MutexLock(&g_sco_tx_mutex);
    if (g_sco_tx_ring.count < kScoTxQueueSlots)
    {
        ScoTxQueuedPkt& dst = g_sco_tx_ring.slots[(g_sco_tx_ring.head + g_sco_tx_ring.count) % kScoTxQueueSlots];
        dst.len = static_cast<u16>(len);
        for (u32 i = 0u; i < len; ++i)
            dst.data[i] = sco_pkt[i];
        ++g_sco_tx_ring.count;
        queued = true;
    }
    ::duetos::sched::MutexUnlock(&g_sco_tx_mutex);
    if (!queued)
        ++g_state.stats.sco_tx_drops;
    return queued;
}

void BtusbSetScoIngressHook(BtusbScoIngressHook hook, void* ctx)
{
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    g_state.sco_ingress_hook = hook;
    g_state.sco_ingress_ctx = ctx;
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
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
    u8 cmd[8];
    const u32 n = BtusbBuildLeScanEnableCmd(cmd, sizeof(cmd), enable, filter_duplicates);
    if (n == 0u)
        return false;
    return SendHciCommandGated(cmd, static_cast<u16>(n));
}

bool BtusbLeCreateConnection(u8 peer_addr_type, const u8 peer_addr[6], u16 conn_interval_min, u16 conn_interval_max,
                             u16 supervision_timeout)
{
    u8 cmd[32];
    const u32 n = BtusbBuildLeCreateConnectionCmd(cmd, sizeof(cmd), /*scan_interval=*/0x0060u, /*scan_window=*/0x0030u,
                                                  peer_addr_type, peer_addr, conn_interval_min, conn_interval_max,
                                                  /*max_latency=*/0u, supervision_timeout);
    if (n == 0u)
        return false;
    return SendHciCommandGated(cmd, static_cast<u16>(n));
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
    return AclTxGated(acl_pkt, len);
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
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    g_state.acl_ingress_hook = hook;
    g_state.acl_ingress_ctx = ctx;
    g_acl_reasm.Reset();
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
}

void BtusbSetHciEventHook(BtusbHciEventHook hook, void* ctx)
{
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    g_state.hci_event_hook = hook;
    g_state.hci_event_ctx = ctx;
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
}

bool BtusbSendHciCommand(const u8* cmd, u32 len)
{
    if (cmd == nullptr || len < 3u || len > 3u + 255u)
        return false;
    if (len != 3u + static_cast<u32>(cmd[2]))
        return false; // header length must match the buffer
    return SendHciCommandGated(cmd, static_cast<u16>(len));
}

void BtusbDeliverAclPacket(const u8* acl_pkt, u32 len)
{
    using namespace duetos::net::bluetooth;
    if (acl_pkt == nullptr || !AclAcceptLen(len))
        return;
    // When an upper-stack L2CAP ingress hook is installed, it owns L2CAP/ATT
    // demultiplexing (including forwarding HOGP reports into BtHidDeliverAttSdu
    // / BtHidDeliverHidpSdu) so we must not double-dispatch into BtHidDeliverAcl.
    ::duetos::sched::MutexLock(&g_upcall_mutex);
    const bool host_attached = g_state.host_attached;
    if (g_state.acl_ingress_hook != nullptr)
    {
        (void)g_acl_reasm.FeedAclPacket(acl_pkt, len, g_state.acl_ingress_hook, g_state.acl_ingress_ctx);
        ::duetos::sched::MutexUnlock(&g_upcall_mutex);
        return;
    }
    ::duetos::sched::MutexUnlock(&g_upcall_mutex);
    if (!host_attached)
        return;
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
    {
        u8 bi = 0xFF;
        Expect(ClassifyEndpoints(cfg, sizeof(cfg), &ai, &aimps, &ao, &aomps, &ei, &eimps, &bi) && bi == 1,
               "event-in bInterval captured");
    }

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
            BluetoothAdapter a{};
            Expect(BluetoothDiagAdapterCopy(slot, &a), "adapter in diag table");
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
            BluetoothAdapter a{};
            Expect(BluetoothDiagAdapterCopy(slot, &a), "adapter still in diag table");
            Expect(a.hci_version == 0x0C, "HCI version stamped");
            Expect(a.manufacturer_id == 0x000F, "manufacturer stamped");
        }

        // Disconnection_Complete tears down the matching HID
        // connection (only when attached to BtHost, status == 0; upper
        // 4 handle bits masked).
        {
            BtHidInit();
            Expect(BtHidRegisterLeKeyboard(0x0040, 0x002A).has_value(), "register LE kbd for disc test");
            Expect(BtHidConnectionCount() == 1, "one connection before disconnect");

            // Status == 0 with upper reserved bits set in handle still matches 0x0040.
            u8 e[6];
            e[0] = kEvtDisconnectionComplete;
            e[1] = 4;
            e[2] = 0x00; // status
            wle(e + 3, 0xF040);
            e[5] = 0x13; // reason: remote terminated

            // Detached/refused adapter must NOT tear down another transport's HID connection.
            ::duetos::sched::MutexLock(&g_upcall_mutex);
            const bool saved_host_attached = g_state.host_attached;
            g_state.host_attached = false;
            ::duetos::sched::MutexUnlock(&g_upcall_mutex);
            ProcessHciEvent(e, sizeof(e));
            Expect(BtHidConnectionCount() == 1, "detached disconnect ignored");

            // Once attached, non-zero status is still ignored and status == 0 tears down 0x0040.
            ::duetos::sched::MutexLock(&g_upcall_mutex);
            g_state.host_attached = true;
            ::duetos::sched::MutexUnlock(&g_upcall_mutex);

            u8 e_fail[6];
            e_fail[0] = kEvtDisconnectionComplete;
            e_fail[1] = 4;
            e_fail[2] = 0x02; // status != 0 (unknown connection)
            wle(e_fail + 3, 0x0040);
            e_fail[5] = 0x13;
            ProcessHciEvent(e_fail, sizeof(e_fail));
            Expect(BtHidConnectionCount() == 1, "non-zero status disconnect ignored");

            ProcessHciEvent(e, sizeof(e));
            Expect(BtHidConnectionCount() == 0, "connection torn down on disconnect");

            ::duetos::sched::MutexLock(&g_upcall_mutex);
            g_state.host_attached = saved_host_attached;
            ::duetos::sched::MutexUnlock(&g_upcall_mutex);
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

    // ---- Wave 23: Vendor classification & firmware envelope patch FSM. ----
    {
        BtusbDeviceMatch m{};
        Expect(BtusbClassifyDevice(kBtusbVendorIntel, 0x0032u, &m), "Intel AX210 match");
        Expect(m.family == BtusbVendorFamily::Intel && m.fw_format == BtusbFwFormat::IntelTlv, "Intel TLV format");
        Expect(BtusbClassifyDevice(kBtusbVendorRealtek, 0xB85Bu, &m), "Realtek RTL8852BE match");
        Expect(m.family == BtusbVendorFamily::Realtek && m.fw_format == BtusbFwFormat::RtlFw, "RTL_FW format");
        Expect(BtusbClassifyDevice(kBtusbVendorMediaTek, 0x7961u, &m), "MediaTek MT7921 match");
        Expect(BtusbClassifyDevice(kBtusbVendorQualcomm, 0xE300u, &m), "Qualcomm QCA6174A match");

        u8 rtl_blob[32] = {};
        const char sig[] = "Realtech";
        for (u32 i = 0u; i < 8u; ++i)
            rtl_blob[i] = static_cast<u8>(sig[i]);
        rtl_blob[12] = 1u; // num_patches = 1
        BtusbClassifyDevice(kBtusbVendorRealtek, 0xB85Bu, &m);
        BtusbFwPatchState st{};
        BtusbFwPatchInit(&st, m);
        Expect(BtusbFwPatchLoadBuffer(&st, rtl_blob, sizeof(rtl_blob)), "RTL_FW load ok");
        Expect(st.phase == BtusbFwPhase::StreamingChunks && st.envelope.payload_bytes == 18u, "RTL_FW envelope bound");
    }

    // ---- SCO interface-1 descriptor parse + isoch reassembler. ----
    {
        const u8 sco_cfg[] = {
            9,
            kDescTypeConfig,
            41,
            0,
            2,
            1,
            0,
            0xC0,
            50,
            9,
            kDescTypeInterface,
            1,
            0,
            0,
            kBtIfaceClass,
            kBtIfaceSubclass,
            kBtIfaceProtocol,
            0,
            9,
            kDescTypeInterface,
            1,
            2,
            2,
            kBtIfaceClass,
            kBtIfaceSubclass,
            kBtIfaceProtocol,
            0,
            7,
            kDescTypeEndpoint,
            0x83,
            kEpXferIsoch,
            17,
            0,
            1,
            7,
            kDescTypeEndpoint,
            0x03,
            kEpXferIsoch,
            17,
            0,
            1,
        };
        BtusbScoIface sco_if{};
        Expect(BtusbParseScoInterface(sco_cfg, sizeof(sco_cfg), &sco_if) && sco_if.iface_num == 1u,
               "SCO iface 1 parsed");
        const BtusbScoAlt* a2 = BtusbScoFindAlt(sco_if, 2u);
        Expect(a2 != nullptr && a2->in_ep == 0x83u && a2->out_ep == 0x03u && a2->in_mps == 17u, "SCO alt 2 parsed");

        duetos::net::bluetooth::ScoIsochReassembler reasm;
        u32 got_pkts = 0u;
        const u8 sco_pkt[7] = {0x0Bu, 0x00u, 4u, 1u, 2u, 3u, 4u};
        reasm.Feed(sco_pkt, 2u, nullptr, nullptr);
        reasm.Feed(
            sco_pkt + 2u, 5u,
            [](void* c, const u8*, u32 len)
            {
                if (len == 7u)
                    ++(*static_cast<u32*>(c));
            },
            &got_pkts);
        Expect(got_pkts == 1u && reasm.Dropped() == 0u, "SCO isoch reassembler split header");
    }

    arch::SerialWrite("[btusb] selftest pass\n");
}

#endif // !defined(DUETOS_HOST_TEST)

} // namespace duetos::drivers::usb
