#include "net/bluetooth/hid.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/hid_keyboard.h"
#include "log/klog.h"
#include "sync/spinlock.h"

namespace duetos::net::bluetooth
{

namespace
{

u16 ReadLeU16(const u8* p)
{
    return u16(u16(p[0]) | (u16(p[1]) << 8));
}

void CopyBytes(u8* dst, const u8* src, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        dst[i] = src[i];
}

// Normalise a HID Input report payload (after ATT/HIDP framing has
// been stripped) into the 8-byte boot keyboard report. Accepts the
// bare 8-byte boot report, or a 9-byte report whose leading byte is
// a Report ID prefix (HOGP report maps commonly carry one). Other
// lengths belong to report-protocol devices and are decoded through an
// attached report descriptor instead (see MapDecodeLocked).
bool NormaliseBootReport(const u8* value, u32 value_len, u8 out[8])
{
    if (value == nullptr)
        return false;
    if (value_len == 8)
    {
        CopyBytes(out, value, 8);
        return true;
    }
    if (value_len == 9)
    {
        CopyBytes(out, value + 1, 8); // strip Report ID prefix
        return true;
    }
    return false;
}

void WriteLe16(u8* d, u16 v)
{
    d[0] = u8(v & 0xFF);
    d[1] = u8((v >> 8) & 0xFF);
}

// Build one HCI ACL packet wrapping an L2CAP B-frame around `sdu`.
// Returns total length written into `out`.
u32 BuildAcl(u8* out, u16 acl_handle, u8 pb, u16 cid, const u8* sdu, u32 sdu_len)
{
    const u16 hf = u16((acl_handle & 0x0FFF) | (u16(pb & 0x3) << 12));
    const u16 l2cap_total = u16(4 + sdu_len);
    WriteLe16(out, hf);
    WriteLe16(out + 2, l2cap_total);
    WriteLe16(out + 4, u16(sdu_len)); // L2CAP payload length
    WriteLe16(out + 6, cid);          // L2CAP CID
    for (u32 i = 0; i < sdu_len; ++i)
        out[8 + i] = sdu[i];
    return 8 + sdu_len;
}

} // namespace

bool BtHidParseAclHeader(const u8* p, u32 len, BtHidAclHeader* out, const u8** payload, u32* payload_len)
{
    if (p == nullptr || out == nullptr || payload == nullptr || payload_len == nullptr)
        return false;
    *out = {};
    *payload = nullptr;
    *payload_len = 0;
    if (len < 4)
        return false;
    const u16 hf = ReadLeU16(p);
    out->handle = u16(hf & 0x0FFF);
    out->pb = u8((hf >> 12) & 0x3);
    out->bc = u8((hf >> 14) & 0x3);
    out->data_len = ReadLeU16(p + 2);
    if (u32(4) + out->data_len > len)
        return false;
    *payload = (out->data_len > 0) ? (p + 4) : nullptr;
    *payload_len = out->data_len;
    return true;
}

bool BtHidParseL2cap(const u8* pdu, u32 len, u16* cid, const u8** sdu, u32* sdu_len)
{
    if (pdu == nullptr || cid == nullptr || sdu == nullptr || sdu_len == nullptr)
        return false;
    *cid = 0;
    *sdu = nullptr;
    *sdu_len = 0;
    if (len < 4)
        return false;
    const u16 plen = ReadLeU16(pdu);
    *cid = ReadLeU16(pdu + 2);
    if (u32(4) + plen > len)
        return false;
    *sdu = (plen > 0) ? (pdu + 4) : nullptr;
    *sdu_len = plen;
    return true;
}

bool BtHidExtractBootReport(BtHidKind kind, u16 att_match_handle, const u8* sdu, u32 sdu_len, u8 out_report[8])
{
    if (sdu == nullptr || out_report == nullptr || sdu_len == 0)
        return false;

    if (kind == BtHidKind::LeHogp)
    {
        // ATT PDU: [0]=opcode, [1..2]=attr handle LE, [3..]=value.
        const u8 op = sdu[0];
        if (op != kAttHandleValueNotification && op != kAttHandleValueIndication)
            return false;
        if (sdu_len < 3)
            return false;
        const u16 attr = ReadLeU16(sdu + 1);
        if (att_match_handle != 0 && attr != att_match_handle)
            return false;
        // An Indication (0x1D) is acknowledged by the dispatcher with
        // an ATT Handle Value Confirmation pushed back through the
        // transport's ACL egress sink (see DispatchL2capLocked); the
        // report value itself is normalised the same as a Notification.
        return NormaliseBootReport(sdu + 3, sdu_len - 3, out_report);
    }

    if (kind == BtHidKind::Classic)
    {
        // HIDP: [0]=header. DATA/Input only.
        if (sdu[0] != kHidpHdrDataInput)
            return false;
        return NormaliseBootReport(sdu + 1, sdu_len - 1, out_report);
    }

    return false;
}

namespace
{

struct BtHidConnection
{
    bool live;
    BtHidKind kind;
    u16 acl_handle;
    u16 att_report_handle; // LeHogp: 0 = accept any
    u16 interrupt_cid;     // Classic
    u8 prev[8];            // last boot report, for press/release diffing
    duetos::drivers::input::HeldKeys held_keys;

    // Per-connection L2CAP reassembly. Boot keyboard reports never
    // fragment in practice (≤ ~10 bytes, ATT_MTU ≥ 23) but a
    // correct host must follow the PB flag regardless.
    u8 reasm[kBtHidReasmMax];
    u32 reasm_len;
    bool reasm_active;

    u64 reports_seen;
    bool battery_valid;
    u8 battery_level;

    // Report-protocol state (BtHidAttachReportMap).
    bool map_valid;
    bool gamepad_valid;
    u32 handle_count;
    u16 report_handles[kBtHidMaxReportHandles];
    u8 report_ids[kBtHidMaxReportHandles];
    HidReportMap map;
    duetos::drivers::input::HidGamepadLayout gamepad;
};

// Work produced under g_hid_lock and delivered to a sink after it is
// dropped (sinks may take other locks).
enum class BtHidDeferredKind : u8
{
    None = 0,
    Pointer,
    Gamepad,
};

struct BtHidDeferred
{
    BtHidDeferredKind kind;
    HidMouseInput mouse;
    u32 len;
    u8 report[kHidMaxReportBytes + 1u];
};

struct BtHidState
{
    BtHidConnection conns[kBtHidMaxConnections];
    bool init_done;
};

constinit BtHidState g_state{};
constinit duetos::sync::SpinLock g_hid_lock{};

// Self-test capture seam. When armed, EmitReport diffs into this
// buffer instead of calling KeyboardInjectEvent, so the boot
// self-test can prove the whole ACL→KeyEvent chain without leaking
// phantom keystrokes into the live shell input queue. Off in
// production; only BtHidSelfTest toggles it, single-threaded, at
// boot.
constinit bool g_capture_active = false;
constinit duetos::drivers::input::KeyEvent g_capture_buf[duetos::drivers::input::kHidKbMaxEventsPerDiff * 4] = {};
constinit u32 g_capture_count = 0;

// ACL egress sink — the transport driver's bulk-OUT submit, set once
// at btusb bring-up before any RX pump runs. Read lock-free on the
// confirmation path (pointer-aligned, set-once); writes go through
// g_hid_lock for ordering against teardown.
constinit BtHidAclSink g_acl_sink = nullptr;

// Report-protocol sinks; written under g_hid_lock, snapshotted under it
// by the delivery paths and invoked after release.
constinit BtHidPointerSink g_pointer_sink = nullptr;
constinit void* g_pointer_ctx = nullptr;
constinit BtHidGamepadSink g_gamepad_sink = nullptr;
constinit void* g_gamepad_ctx = nullptr;

// Input authorization (BtHidSetRequireAuthorizedInput). Guarded by
// g_hid_lock. Separate from the connection table: trust is decided at
// pairing time, before GATT discovery registers the report handles.
struct BtHidAuthEntry
{
    bool live;
    u16 acl_handle;
    u64 adapter_gen;
};
constinit bool g_require_auth = false;
constinit BtHidAuthEntry g_auth[kBtHidMaxConnections] = {};
constinit u64 g_unauth_drops = 0u;
constinit u64 g_adapter_gen = 1u;

BtHidAuthEntry* FindAuthLocked(u16 acl_handle)
{
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
    {
        if (g_auth[i].live && g_auth[i].acl_handle == acl_handle && g_auth[i].adapter_gen == g_adapter_gen)
            return &g_auth[i];
    }
    return nullptr;
}

// True if input from `acl_handle` may reach the input subsystem; counts
// the drop otherwise. Caller holds g_hid_lock.
bool InputAllowedLocked(u16 acl_handle)
{
    if (!g_require_auth || FindAuthLocked(acl_handle) != nullptr)
        return true;
    ++g_unauth_drops;
    return false;
}

BtHidConnection* FindByHandleLocked(u16 acl_handle)
{
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
    {
        if (g_state.conns[i].live && g_state.conns[i].acl_handle == acl_handle)
            return &g_state.conns[i];
    }
    return nullptr;
}

BtHidConnection* AllocSlotLocked()
{
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
    {
        if (!g_state.conns[i].live)
            return &g_state.conns[i];
    }
    return nullptr;
}

// Diff this connection's previous report against `report` and
// surface the KeyEvents. Production path injects into the kernel
// input queue (same as USB HID); the self-test capture path records
// them for assertion. Caller holds g_hid_lock.
void EmitReportLocked(BtHidConnection& c, const u8 report[8])
{
    if (g_capture_active)
    {
        duetos::drivers::input::KeyEvent evs[duetos::drivers::input::kHidKbMaxEventsPerDiff];
        const u32 n = duetos::drivers::input::HidKeyboardDiffEvents(
            c.prev, report, evs, duetos::drivers::input::kHidKbMaxEventsPerDiff, &c.held_keys);
        for (u32 i = 0; i < n; ++i)
        {
            const u32 cap = sizeof(g_capture_buf) / sizeof(g_capture_buf[0]);
            if (g_capture_count < cap)
                g_capture_buf[g_capture_count++] = evs[i];
        }
    }
    else
    {
        duetos::drivers::input::HidKeyboardDiffAndInject(c.prev, report, &c.held_keys);
    }
    // An ErrorRollOver report yields no events above; keep the last trusted
    // report as the diff base so held keys are not pressed again after it.
    if (!duetos::drivers::input::HidKeyboardReportIsRollover(report))
        CopyBytes(c.prev, report, 8);
    ++c.reports_seen;
}

// Release whatever a connection still holds: its previous report is the only
// record of held keys, and no later report can correct it. Caller holds
// g_hid_lock.
void ReleaseHeldKeysLocked(BtHidConnection& c)
{
    const u8 none_held[8] = {};
    if (c.live)
        EmitReportLocked(c, none_held); // no events when nothing was held
}

// Forget a connection. Caller holds g_hid_lock.
void DropConnectionLocked(BtHidConnection& c)
{
    ReleaseHeldKeysLocked(c);
    c = {};
}

// Decode one Input report through the attached map. Returns true if the
// map declares this Input report (it is then consumed here, decoded or
// deliberately dropped), false if the caller may fall back to the boot
// path. Caller holds g_hid_lock.
bool MapDecodeLocked(BtHidConnection& c, u8 report_id, const u8* payload, u32 len, BtHidDeferred* d)
{
    if (!c.map_valid || HidReportBits(c.map, HidReportType::Input, report_id) == 0u)
        return false;
    switch (HidInputReportKind(c.map, report_id))
    {
    case HidAppKind::Keyboard:
    {
        u8 boot[8];
        // ErrorRollOver / short report: keep the previous key state.
        if (HidDecodeKeyboardInput(c.map, report_id, payload, len, boot, nullptr))
            EmitReportLocked(c, boot);
        return true;
    }
    case HidAppKind::Mouse:
    {
        HidMouseInput m{};
        if (HidDecodeMouseInput(c.map, report_id, payload, len, &m))
        {
            d->kind = BtHidDeferredKind::Pointer;
            d->mouse = m;
            ++c.reports_seen;
        }
        return true;
    }
    case HidAppKind::Gamepad:
    case HidAppKind::Joystick:
    {
        if (!c.gamepad_valid || c.gamepad.report_id != report_id || len > kHidMaxReportBytes)
            return true;
        if (static_cast<u64>(len) * 8u < c.gamepad.report_size_bits)
            return true; // short report
        u32 n = 0u;
        if (c.map.uses_report_ids)
            d->report[n++] = report_id;
        CopyBytes(d->report + n, payload, len);
        d->len = n + len;
        d->kind = BtHidDeferredKind::Gamepad;
        ++c.reports_seen;
        return true;
    }
    default:
        return true; // consumer / vendor collections: not routed
    }
}

// LE HOGP: route a Handle Value Notification / Indication on a mapped
// handle through the report map.
bool LeMapDispatchLocked(BtHidConnection& c, const u8* sdu, u32 sdu_len, BtHidDeferred* d)
{
    if (!c.map_valid || sdu == nullptr || sdu_len < 3u)
        return false;
    if (sdu[0] != kAttHandleValueNotification && sdu[0] != kAttHandleValueIndication)
        return false;
    const u16 attr = ReadLeU16(sdu + 1);
    for (u32 i = 0; i < c.handle_count && i < kBtHidMaxReportHandles; ++i)
    {
        if (c.report_handles[i] == attr)
            return MapDecodeLocked(c, c.report_ids[i], sdu + 3, sdu_len - 3u, d);
    }
    return false;
}

// Classic HIDP: DATA/Input carries the Report ID byte in-band when the
// map uses IDs. Returns true if consumed (a classic link with a map
// never falls back to boot normalisation).
bool ClassicMapDispatchLocked(BtHidConnection& c, const u8* sdu, u32 sdu_len, BtHidDeferred* d)
{
    if (!c.map_valid)
        return false;
    if (sdu == nullptr || sdu_len < 2u || sdu[0] != kHidpHdrDataInput)
        return true;
    const u8* p = sdu + 1;
    u32 n = sdu_len - 1u;
    u8 id = 0u;
    if (c.map.uses_report_ids)
    {
        id = p[0];
        ++p;
        --n;
    }
    (void)MapDecodeLocked(c, id, p, n, d);
    return true;
}

// Deliver deferred pointer / gamepad work. Caller does NOT hold g_hid_lock.
void FlushDeferred(u16 acl_handle, const BtHidDeferred& d, BtHidPointerSink ps, void* pctx, BtHidGamepadSink gs,
                   void* gctx)
{
    if (d.kind == BtHidDeferredKind::Pointer && ps != nullptr)
        ps(pctx, acl_handle, d.mouse);
    else if (d.kind == BtHidDeferredKind::Gamepad && gs != nullptr)
        gs(gctx, acl_handle, d.report, d.len);
}

// Route one fully-reassembled L2CAP PDU for a connection. Caller
// holds g_hid_lock. Returns true if an ATT Handle Value Confirmation
// is owed for `c.acl_handle`. The caller emits the confirmation after
// dropping g_hid_lock so the transport submit never runs under it.
bool DispatchL2capLocked(BtHidConnection& c, const u8* pdu, u32 pdu_len, BtHidDeferred* d)
{
    u16 cid = 0;
    const u8* sdu = nullptr;
    u32 sdu_len = 0;
    if (!BtHidParseL2cap(pdu, pdu_len, &cid, &sdu, &sdu_len))
        return false;

    bool match = false;
    if (c.kind == BtHidKind::LeHogp)
        match = (cid == kL2capCidAtt);
    else if (c.kind == BtHidKind::Classic)
        match = (cid == c.interrupt_cid);
    if (!match)
        return false;

    // An Indication on the ATT bearer must be confirmed regardless of
    // which attribute it carried or whether we decode its value —
    // the confirmation acknowledges receipt at the ATT layer, and
    // the server stalls all further indications until it arrives.
    const bool needs_confirm =
        (c.kind == BtHidKind::LeHogp && sdu != nullptr && sdu_len >= 1 && sdu[0] == kAttHandleValueIndication);
    if (!InputAllowedLocked(c.acl_handle))
        return needs_confirm; // unauthorized link: no report reaches input

    const bool mapped = (c.kind == BtHidKind::LeHogp) ? LeMapDispatchLocked(c, sdu, sdu_len, d)
                                                      : ClassicMapDispatchLocked(c, sdu, sdu_len, d);
    u8 report[8];
    if (!mapped && BtHidExtractBootReport(c.kind, c.att_report_handle, sdu, sdu_len, report))
        EmitReportLocked(c, report);

    return needs_confirm;
}

} // namespace

void BtHidInit()
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    if (g_state.init_done)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return;
    }
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
        g_state.conns[i] = {};
    g_state.init_done = true;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    KLOG_INFO("net/bluetooth/hid", "online");
}

void BtHidResetAll(bool clear_acl_sink)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
    {
        DropConnectionLocked(g_state.conns[i]);
        g_auth[i] = {};
    }
    if (clear_acl_sink)
        g_acl_sink = nullptr;
    ++g_adapter_gen;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

u64 BtHidAdapterGeneration()
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const u64 gen = g_adapter_gen;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return gen;
}

::duetos::core::Result<void> BtHidRegisterLeKeyboard(u16 acl_handle, u16 att_report_handle)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    if (FindByHandleLocked(acl_handle) != nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};
    }
    BtHidConnection* c = AllocSlotLocked();
    if (c == nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    *c = {};
    c->live = true;
    c->kind = BtHidKind::LeHogp;
    c->acl_handle = acl_handle;
    c->att_report_handle = att_report_handle;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return {};
}

::duetos::core::Result<void> BtHidRegisterClassicKeyboard(u16 acl_handle, u16 interrupt_cid)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    if (FindByHandleLocked(acl_handle) != nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};
    }
    BtHidConnection* c = AllocSlotLocked();
    if (c == nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    *c = {};
    c->live = true;
    c->kind = BtHidKind::Classic;
    c->acl_handle = acl_handle;
    c->interrupt_cid = interrupt_cid;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return {};
}

void BtHidUnregister(u16 acl_handle)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c != nullptr)
        DropConnectionLocked(*c);
    BtHidAuthEntry* a = FindAuthLocked(acl_handle);
    if (a != nullptr)
        *a = {}; // a reused handle starts untrusted
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

void BtHidSetRequireAuthorizedInput(bool require)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    g_require_auth = require;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

bool BtHidSetLinkAuthorized(u16 acl_handle, bool authorized)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidAuthEntry* a = FindAuthLocked(acl_handle);
    bool ok = true;
    if (!authorized)
    {
        if (a != nullptr)
            *a = {};
        // The key-up report of this link is not taken any more.
        if (BtHidConnection* c = FindByHandleLocked(acl_handle); c != nullptr)
            ReleaseHeldKeysLocked(*c);
    }
    else if (a == nullptr)
    {
        ok = false;
        for (u32 i = 0; i < kBtHidMaxConnections; ++i)
        {
            if (!g_auth[i].live)
            {
                g_auth[i].live = true;
                g_auth[i].acl_handle = acl_handle;
                g_auth[i].adapter_gen = g_adapter_gen;
                ok = true;
                break;
            }
        }
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return ok;
}

bool BtHidLinkAuthorized(u16 acl_handle)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const bool ok = FindAuthLocked(acl_handle) != nullptr;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return ok;
}

u64 BtHidUnauthorizedDrops()
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const u64 n = g_unauth_drops;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return n;
}

void BtHidDeliverAcl(const u8* acl_pkt, u32 len)
{
    BtHidAclHeader hdr;
    const u8* frag = nullptr;
    u32 frag_len = 0;
    if (!BtHidParseAclHeader(acl_pkt, len, &hdr, &frag, &frag_len))
        return;
    if (frag == nullptr || frag_len == 0)
        return;
    // Reject broadcast ACL frames (bc != 0) and reserved PB value 0b11 per
    // Bluetooth Core 5.4 Vol 4 Part E §5.4.2; keyboard HID links are strictly
    // point-to-point unicast.
    if (hdr.bc != 0 || hdr.pb == 0x03)
        return;

    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(hdr.handle);
    if (c == nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return; // unknown connection — not a registered keyboard
    }

    if (hdr.pb == kAclPbContinuation)
    {
        // Append only to an active in-progress PDU. Orphaned continuations
        // and continuations following an overflow/drop must never start a
        // fresh L2CAP header (prevents fragment-boundary keystroke spoofing).
        if (!c->reasm_active)
        {
            duetos::sync::SpinLockRelease(g_hid_lock, flags);
            return;
        }
        if (frag_len <= kBtHidReasmMax - c->reasm_len)
        {
            CopyBytes(c->reasm + c->reasm_len, frag, frag_len);
            c->reasm_len += frag_len;
        }
        else
        {
            c->reasm_len = 0;
            c->reasm_active = false; // overflow — drop the entire partial PDU
        }
    }
    else
    {
        // Start of a new L2CAP PDU (pb == 0x00 or 0x02).
        c->reasm_len = 0;
        c->reasm_active = false;
        if (frag_len <= kBtHidReasmMax)
        {
            CopyBytes(c->reasm, frag, frag_len);
            c->reasm_len = frag_len;
            c->reasm_active = true;
        }
    }

    // Dispatch once the full L2CAP PDU (4-byte header + declared
    // payload) has arrived. Drop immediately if the declared PDU
    // exceeds our reassembly cap or if trailing bytes overrun `want`.
    bool send_confirm = false;
    u16 confirm_handle = 0;
    BtHidAclSink sink = nullptr;
    BtHidDeferred deferred{};
    const BtHidPointerSink psink = g_pointer_sink;
    void* const pctx = g_pointer_ctx;
    const BtHidGamepadSink gsink = g_gamepad_sink;
    void* const gctx = g_gamepad_ctx;
    if (c->reasm_active && c->reasm_len >= 4)
    {
        const u32 want = u32(4) + ReadLeU16(c->reasm);
        if (want > kBtHidReasmMax || c->reasm_len > want)
        {
            c->reasm_len = 0;
            c->reasm_active = false;
        }
        else if (c->reasm_len == want)
        {
            send_confirm = DispatchL2capLocked(*c, c->reasm, want, &deferred);
            confirm_handle = c->acl_handle;
            sink = g_acl_sink;
            c->reasm_len = 0;
            c->reasm_active = false;
        }
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    FlushDeferred(hdr.handle, deferred, psink, pctx, gsink, gctx);

    // Emit the ATT Handle Value Confirmation outside g_hid_lock — the
    // transport's bulk-OUT submit may poll/block and must never run
    // under the connection-table spinlock.
    if (send_confirm && sink != nullptr)
    {
        const u8 confirm = kAttHandleValueConfirmation;
        u8 pkt[16];
        const u32 n = BuildAcl(pkt, confirm_handle, 2 /*start*/, kL2capCidAtt, &confirm, 1);
        sink(pkt, n);
    }
}

void BtHidSetAclSink(BtHidAclSink sink)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    g_acl_sink = sink;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

bool BtHidDeliverAttSdu(u16 acl_handle, const u8* sdu, u32 sdu_len, bool emit_confirm)
{
    if (sdu == nullptr || sdu_len == 0u)
        return false;

    bool decoded = false;
    bool send_confirm = false;
    BtHidAclSink sink = nullptr;
    BtHidDeferred deferred{};

    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const BtHidPointerSink psink = g_pointer_sink;
    void* const pctx = g_pointer_ctx;
    const BtHidGamepadSink gsink = g_gamepad_sink;
    void* const gctx = g_gamepad_ctx;
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c != nullptr && c->kind == BtHidKind::LeHogp)
    {
        send_confirm = emit_confirm && (sdu[0] == kAttHandleValueIndication);
        sink = g_acl_sink;
    }
    if (c != nullptr && c->kind == BtHidKind::LeHogp && InputAllowedLocked(acl_handle))
    {
        const u64 before = c->reports_seen;
        u8 report[8];
        if (LeMapDispatchLocked(*c, sdu, sdu_len, &deferred))
        {
            decoded = c->reports_seen != before;
        }
        else if (BtHidExtractBootReport(BtHidKind::LeHogp, c->att_report_handle, sdu, sdu_len, report))
        {
            EmitReportLocked(*c, report);
            decoded = true;
        }
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    FlushDeferred(acl_handle, deferred, psink, pctx, gsink, gctx);

    if (send_confirm && sink != nullptr)
    {
        const u8 confirm = kAttHandleValueConfirmation;
        u8 pkt[16];
        const u32 n = BuildAcl(pkt, acl_handle, 2u /*start*/, kL2capCidAtt, &confirm, 1u);
        sink(pkt, n);
    }
    return decoded;
}

bool BtHidDeliverHidpSdu(u16 acl_handle, u16 cid, const u8* sdu, u32 sdu_len)
{
    if (sdu == nullptr || sdu_len == 0u)
        return false;

    bool decoded = false;
    BtHidDeferred deferred{};
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const BtHidPointerSink psink = g_pointer_sink;
    void* const pctx = g_pointer_ctx;
    const BtHidGamepadSink gsink = g_gamepad_sink;
    void* const gctx = g_gamepad_ctx;
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c != nullptr && c->kind == BtHidKind::Classic && (c->interrupt_cid == 0u || c->interrupt_cid == cid) &&
        InputAllowedLocked(acl_handle))
    {
        const u64 before = c->reports_seen;
        u8 report[8];
        if (ClassicMapDispatchLocked(*c, sdu, sdu_len, &deferred))
        {
            decoded = c->reports_seen != before;
        }
        else if (BtHidExtractBootReport(BtHidKind::Classic, 0u, sdu, sdu_len, report))
        {
            EmitReportLocked(*c, report);
            decoded = true;
        }
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    FlushDeferred(acl_handle, deferred, psink, pctx, gsink, gctx);
    return decoded;
}

void BtHidL2capPsmDispatch(void*, u16 acl_handle, u16 local_cid, u16, const u8* sdu, u32 sdu_len)
{
    (void)BtHidDeliverHidpSdu(acl_handle, local_cid, sdu, sdu_len);
}

bool BtHidAttachReportMap(u16 acl_handle, const u8* desc, u32 len)
{
    if (desc == nullptr || len == 0u || len > kHidMaxDescriptorBytes)
        return false;
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c == nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return false;
    }
    c->map_valid = false;
    c->gamepad_valid = false;
    c->handle_count = 0u;
    const bool ok = HidParseReportDescriptor(desc, len, &c->map);
    if (ok)
    {
        c->map_valid = true;
        c->gamepad = {};
        c->gamepad_valid = HidBuildGamepadLayout(c->map, &c->gamepad);
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return ok;
}

bool BtHidMapReportHandle(u16 acl_handle, u16 att_handle, u8 report_id)
{
    if (att_handle == 0u)
        return false;
    bool ok = false;
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c != nullptr && c->kind == BtHidKind::LeHogp && c->map_valid)
    {
        for (u32 i = 0; i < c->handle_count; ++i)
        {
            if (c->report_handles[i] == att_handle)
            {
                c->report_ids[i] = report_id;
                ok = true;
            }
        }
        if (!ok && c->handle_count < kBtHidMaxReportHandles)
        {
            c->report_handles[c->handle_count] = att_handle;
            c->report_ids[c->handle_count] = report_id;
            ++c->handle_count;
            ok = true;
        }
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return ok;
}

bool BtHidHasReportMap(u16 acl_handle)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const BtHidConnection* c = FindByHandleLocked(acl_handle);
    const bool has = c != nullptr && c->map_valid;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return has;
}

bool BtHidGetGamepadLayout(u16 acl_handle, drivers::input::HidGamepadLayout* out)
{
    if (out == nullptr)
        return false;
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    const BtHidConnection* c = FindByHandleLocked(acl_handle);
    const bool has = c != nullptr && c->map_valid && c->gamepad_valid;
    if (has)
        *out = c->gamepad;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return has;
}

void BtHidSetPointerSink(BtHidPointerSink sink, void* ctx)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    g_pointer_sink = sink;
    g_pointer_ctx = ctx;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

void BtHidSetGamepadSink(BtHidGamepadSink sink, void* ctx)
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    g_gamepad_sink = sink;
    g_gamepad_ctx = ctx;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
}

bool BtHidUpdateBatteryLevel(u16 acl_handle, u8 level_pct)
{
    if (level_pct > 100u)
        return false;
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c == nullptr)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return false;
    }
    c->battery_level = level_pct;
    c->battery_valid = true;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return true;
}

bool BtHidGetBatteryLevel(u16 acl_handle, u8* out_level_pct)
{
    if (out_level_pct == nullptr)
        return false;
    *out_level_pct = 0u;
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    BtHidConnection* c = FindByHandleLocked(acl_handle);
    if (c == nullptr || !c->battery_valid)
    {
        duetos::sync::SpinLockRelease(g_hid_lock, flags);
        return false;
    }
    *out_level_pct = c->battery_level;
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return true;
}

u32 BtHidConnectionCount()
{
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    u32 n = 0;
    for (u32 i = 0; i < kBtHidMaxConnections; ++i)
    {
        if (g_state.conns[i].live)
            ++n;
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return n;
}

BtHidConnectionInfo BtHidConnectionAt(u32 index)
{
    BtHidConnectionInfo info{};
    auto flags = duetos::sync::SpinLockAcquire(g_hid_lock);
    if (index < kBtHidMaxConnections)
    {
        const BtHidConnection& c = g_state.conns[index];
        info.live = c.live;
        info.kind = c.kind;
        info.acl_handle = c.acl_handle;
        info.match_id = (c.kind == BtHidKind::Classic) ? c.interrupt_cid : c.att_report_handle;
        info.reports_seen = c.reports_seen;
        info.battery_valid = c.battery_valid;
        info.battery_level = c.battery_level;
    }
    duetos::sync::SpinLockRelease(g_hid_lock, flags);
    return info;
}

namespace
{

void Expect(bool cond, const char* what)
{
    if (cond)
        return;
    arch::SerialWrite("[bt-hid] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    core::Panic("net/bluetooth/hid", "BT HID self-test mismatch");
}

// Capture seam for the egress sink: BtHidSelfTest registers this so
// it can assert the ATT confirmation bytes without a live radio.
constinit u8 g_tx_capture[32] = {};
constinit u32 g_tx_capture_len = 0;

void TestAclSink(const u8* pkt, u32 len)
{
    g_tx_capture_len = (len <= sizeof(g_tx_capture)) ? len : 0;
    for (u32 i = 0; i < g_tx_capture_len; ++i)
        g_tx_capture[i] = pkt[i];
}

} // namespace

void BtHidSelfTest()
{
    BtHidInit();

    // ---- Pure ACL header parse. --------------------------------
    {
        // handle=0x0040, pb=2 (start), data_len=15 (4 header + 15
        // payload = 19 bytes total).
        const u8 pkt[] = {0x40, 0x20, 0x0F, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        BtHidAclHeader h;
        const u8* pl = nullptr;
        u32 pll = 0;
        Expect(BtHidParseAclHeader(pkt, sizeof(pkt), &h, &pl, &pll), "acl header parse ok");
        Expect(h.handle == 0x0040, "acl handle");
        Expect(h.pb == 2, "acl pb=start");
        Expect(h.data_len == 15 && pll == 15, "acl data_len");
        // Short buffer + lying length rejected.
        Expect(!BtHidParseAclHeader(pkt, 3, &h, &pl, &pll), "short acl rejected");
        const u8 lying[] = {0x40, 0x20, 0x40, 0x00, 0x01};
        Expect(!BtHidParseAclHeader(lying, sizeof(lying), &h, &pl, &pll), "lying acl len rejected");
    }

    // ---- Pure L2CAP + ATT extraction. --------------------------
    {
        const u8 press_a[8] = {0, 0, 0x04, 0, 0, 0, 0, 0};
        u8 att[3 + 8];
        att[0] = kAttHandleValueNotification;
        WriteLe16(att + 1, 0x002A);
        for (u32 i = 0; i < 8; ++i)
            att[3 + i] = press_a[i];
        u8 l2[4 + sizeof(att)];
        WriteLe16(l2, sizeof(att));
        WriteLe16(l2 + 2, kL2capCidAtt);
        for (u32 i = 0; i < sizeof(att); ++i)
            l2[4 + i] = att[i];

        u16 cid = 0;
        const u8* sdu = nullptr;
        u32 sl = 0;
        Expect(BtHidParseL2cap(l2, sizeof(l2), &cid, &sdu, &sl), "l2cap parse ok");
        Expect(cid == kL2capCidAtt, "l2cap cid=ATT");
        Expect(sl == sizeof(att), "l2cap sdu len");

        u8 rep[8];
        Expect(BtHidExtractBootReport(BtHidKind::LeHogp, 0x002A, sdu, sl, rep), "att extract ok");
        Expect(rep[2] == 0x04, "att report usage 'a'");
        Expect(!BtHidExtractBootReport(BtHidKind::LeHogp, 0x0099, sdu, sl, rep), "att handle mismatch rejected");
        att[0] = 0x0B; // ATT Read Response — not a notification
        Expect(!BtHidExtractBootReport(BtHidKind::LeHogp, 0x002A, att, sizeof(att), rep), "non-notification rejected");
    }

    // ---- End-to-end: BLE HOGP press / release with capture. ----
    g_capture_active = true;
    {
        Expect(BtHidRegisterLeKeyboard(0x0040, 0x002A).has_value(), "register LE kbd");
        Expect(!BtHidRegisterLeKeyboard(0x0040, 0x002A).has_value(), "dup register rejected");
        Expect(BtHidConnectionCount() == 1, "one connection after register");

        auto deliver = [](u16 handle, const u8 boot[8])
        {
            u8 att[3 + 8];
            att[0] = kAttHandleValueNotification;
            WriteLe16(att + 1, 0x002A);
            for (u32 i = 0; i < 8; ++i)
                att[3 + i] = boot[i];
            u8 pkt[64];
            const u32 n = BuildAcl(pkt, handle, 2 /*start*/, kL2capCidAtt, att, sizeof(att));
            g_capture_count = 0;
            BtHidDeliverAcl(pkt, n);
        };

        const u8 press_a[8] = {0, 0, 0x04, 0, 0, 0, 0, 0};
        deliver(0x0040, press_a);
        Expect(g_capture_count == 1, "press 'a' -> 1 event");
        Expect(g_capture_buf[0].code == u16('a') && !g_capture_buf[0].is_release, "press 'a' decoded");

        const u8 release[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        deliver(0x0040, release);
        Expect(g_capture_count == 1, "release 'a' -> 1 event");
        Expect(g_capture_buf[0].code == u16('a') && g_capture_buf[0].is_release, "release 'a' decoded");

        // Report-ID-prefixed 9-byte value: press 'b' (usage 0x05).
        {
            const u8 ridrep[9] = {0x01, 0, 0, 0x05, 0, 0, 0, 0, 0};
            u8 att[3 + 9];
            att[0] = kAttHandleValueNotification;
            WriteLe16(att + 1, 0x002A);
            for (u32 i = 0; i < 9; ++i)
                att[3 + i] = ridrep[i];
            u8 pkt[64];
            const u32 n = BuildAcl(pkt, 0x0040, 2, kL2capCidAtt, att, sizeof(att));
            g_capture_count = 0;
            BtHidDeliverAcl(pkt, n);
            Expect(g_capture_count == 1 && g_capture_buf[0].code == u16('b'), "report-id strip -> 'b'");
        }
    }

    // ---- ATT Indication -> Handle Value Confirmation egress. ----
    // An indication-type keyboard (op 0x1D) must see a 0x1E pushed
    // back through the ACL sink, AND its report still decodes. Use a
    // dedicated connection so the press diffs against a clean prev.
    {
        Expect(BtHidRegisterLeKeyboard(0x0042, 0x002A).has_value(), "register LE kbd #3");
        BtHidSetAclSink(TestAclSink);
        g_tx_capture_len = 0;
        const u8 press_e[8] = {0, 0, 0x08, 0, 0, 0, 0, 0};
        u8 att[3 + 8];
        att[0] = kAttHandleValueIndication;
        WriteLe16(att + 1, 0x002A);
        for (u32 i = 0; i < 8; ++i)
            att[3 + i] = press_e[i];
        u8 pkt[64];
        const u32 n = BuildAcl(pkt, 0x0042, 2, kL2capCidAtt, att, sizeof(att));
        g_capture_count = 0;
        BtHidDeliverAcl(pkt, n);
        Expect(g_capture_count == 1 && g_capture_buf[0].code == u16('e'), "indication report decoded");
        // Confirmation = ACL{handle=0x42,pb=2} + L2CAP{len=1,cid=ATT}
        // + ATT{0x1E} = 9 bytes.
        Expect(g_tx_capture_len == 9, "confirmation packet length");
        Expect(g_tx_capture[0] == 0x42 && g_tx_capture[1] == 0x20, "confirmation ACL handle/pb");
        Expect(g_tx_capture[4] == 0x01 && g_tx_capture[5] == 0x00, "confirmation L2CAP len=1");
        Expect(g_tx_capture[6] == 0x04 && g_tx_capture[7] == 0x00, "confirmation L2CAP cid=ATT");
        Expect(g_tx_capture[8] == kAttHandleValueConfirmation, "confirmation ATT opcode 0x1E");
        // A Notification on the same link gets NO confirmation.
        att[0] = kAttHandleValueNotification;
        const u32 n2 = BuildAcl(pkt, 0x0042, 2, kL2capCidAtt, att, sizeof(att));
        g_tx_capture_len = 0;
        BtHidDeliverAcl(pkt, n2);
        Expect(g_tx_capture_len == 0, "notification gets no confirmation");
        BtHidSetAclSink(nullptr);
        BtHidUnregister(0x0042);
    }

    // ---- Fragmented L2CAP reassembly (START + CONT). -----------
    {
        Expect(BtHidRegisterLeKeyboard(0x0041, 0x002A).has_value(), "register LE kbd #2");
        const u8 press_c[8] = {0, 0, 0x06, 0, 0, 0, 0, 0};
        u8 att[3 + 8];
        att[0] = kAttHandleValueNotification;
        WriteLe16(att + 1, 0x002A);
        for (u32 i = 0; i < 8; ++i)
            att[3 + i] = press_c[i];
        // Full L2CAP frame = 4 + 11 = 15 bytes. Split at byte 6.
        u8 l2[4 + sizeof(att)];
        WriteLe16(l2, sizeof(att));
        WriteLe16(l2 + 2, kL2capCidAtt);
        for (u32 i = 0; i < sizeof(att); ++i)
            l2[4 + i] = att[i];
        const u32 total = sizeof(l2);
        const u32 split = 6;

        u8 f1[16];
        WriteLe16(f1, u16(0x0041 | (2u << 12))); // pb=start
        WriteLe16(f1 + 2, u16(split));
        for (u32 i = 0; i < split; ++i)
            f1[4 + i] = l2[i];
        u8 f2[16];
        WriteLe16(f2, u16(0x0041 | (u16(kAclPbContinuation) << 12)));
        WriteLe16(f2 + 2, u16(total - split));
        for (u32 i = 0; i < total - split; ++i)
            f2[4 + i] = l2[split + i];

        g_capture_count = 0;
        BtHidDeliverAcl(f1, 4 + split);
        Expect(g_capture_count == 0, "partial PDU not yet dispatched");
        BtHidDeliverAcl(f2, 4 + (total - split));
        Expect(g_capture_count == 1 && g_capture_buf[0].code == u16('c'), "reassembled -> press 'c'");
    }

    // ---- Classic HIDP DATA/Input. ------------------------------
    {
        Expect(BtHidRegisterClassicKeyboard(0x0050, 0x0045).has_value(), "register classic kbd");
        u8 sdu[1 + 8];
        sdu[0] = kHidpHdrDataInput;
        const u8 press_d[8] = {0, 0, 0x07, 0, 0, 0, 0, 0};
        for (u32 i = 0; i < 8; ++i)
            sdu[1 + i] = press_d[i];
        u8 pkt[64];
        const u32 n = BuildAcl(pkt, 0x0050, 2, 0x0045, sdu, sizeof(sdu));
        g_capture_count = 0;
        BtHidDeliverAcl(pkt, n);
        Expect(g_capture_count == 1 && g_capture_buf[0].code == u16('d'), "HIDP -> press 'd'");
        // Wrong HIDP header (not DATA/Input) is ignored.
        sdu[0] = 0xA2;
        const u32 n2 = BuildAcl(pkt, 0x0050, 2, 0x0045, sdu, sizeof(sdu));
        g_capture_count = 0;
        BtHidDeliverAcl(pkt, n2);
        Expect(g_capture_count == 0, "non-DATA/Input HIDP ignored");
    }

    // ---- Teardown: leave the table pristine for production. ----
    BtHidUnregister(0x0040);
    BtHidUnregister(0x0041);
    BtHidUnregister(0x0050);
    BtHidUnregister(0x0040); // idempotent
    Expect(BtHidConnectionCount() == 0, "table empty after teardown");
    g_capture_active = false;
    g_capture_count = 0;

    arch::SerialWrite("[bt-hid] selftest pass\n");
}

// ---------------------------------------------------------------------------
// Classic HIDP Transaction Codecs (HID Profile 1.1.1 §7.4)
// ---------------------------------------------------------------------------

namespace
{

i16 ReadLeI16(const u8* p)
{
    return static_cast<i16>(ReadLeU16(p));
}

bool IsValidHandshakeCode(u8 code)
{
    return code <= kHidpHandshakeErrInvalidParameter || code == kHidpHandshakeErrUnknown ||
           code == kHidpHandshakeErrFatal;
}

bool IsValidHidReportType(u8 rt)
{
    return rt >= kHidpReportTypeInput && rt <= kHidpReportTypeFeature;
}

} // namespace

bool HidpDecodeTransaction(const u8* buf, u32 len, HidpTransaction* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || len < 1u)
        return false;
    out->trans_type = static_cast<u8>(buf[0] & kHidpTransTypeMask);
    out->param = static_cast<u8>(buf[0] & kHidpParamMask);
    out->payload_len = len - 1u;
    out->payload = (out->payload_len > 0u) ? (buf + 1u) : nullptr;
    return true;
}

bool HidpEncodeHandshake(u8 result_code, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u || !IsValidHandshakeCode(result_code))
        return false;
    out[0] = static_cast<u8>(kHidpTransHandshake | (result_code & kHidpParamMask));
    *out_len = 1u;
    return true;
}

bool HidpDecodeHandshake(const u8* buf, u32 len, u8* out_result_code)
{
    if (out_result_code == nullptr || buf == nullptr || len != 1u)
        return false;
    if ((buf[0] & kHidpTransTypeMask) != kHidpTransHandshake)
        return false;
    const u8 code = static_cast<u8>(buf[0] & kHidpParamMask);
    if (!IsValidHandshakeCode(code))
        return false;
    *out_result_code = code;
    return true;
}

bool HidpEncodeHidControl(u8 ctrl_op, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u || ctrl_op > kHidpCtrlVirtualCableUnplug)
        return false;
    out[0] = static_cast<u8>(kHidpTransHidControl | (ctrl_op & kHidpParamMask));
    *out_len = 1u;
    return true;
}

bool HidpDecodeHidControl(const u8* buf, u32 len, u8* out_ctrl_op)
{
    if (out_ctrl_op == nullptr || buf == nullptr || len != 1u)
        return false;
    if ((buf[0] & kHidpTransTypeMask) != kHidpTransHidControl)
        return false;
    const u8 op = static_cast<u8>(buf[0] & kHidpParamMask);
    if (op > kHidpCtrlVirtualCableUnplug)
        return false;
    *out_ctrl_op = op;
    return true;
}

bool HidpEncodeGetReport(const HidpGetReportCmd& cmd, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || !IsValidHidReportType(cmd.report_type))
        return false;
    *out_len = 0u;
    const u32 total = 1u + (cmd.has_report_id ? 1u : 0u) + (cmd.has_buffer_size ? 2u : 0u);
    if (out_cap < total)
        return false;
    out[0] = static_cast<u8>(kHidpTransGetReport | (cmd.has_buffer_size ? kHidpGetReportSizeFlag : 0u) |
                             (cmd.report_type & 0x03u));
    u32 off = 1u;
    if (cmd.has_report_id)
        out[off++] = cmd.report_id;
    if (cmd.has_buffer_size)
    {
        WriteLe16(out + off, cmd.buffer_size);
        off += 2u;
    }
    *out_len = off;
    return true;
}

bool HidpDecodeGetReport(const u8* buf, u32 len, bool expect_report_id, HidpGetReportCmd* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr || len < 1u || (buf[0] & kHidpTransTypeMask) != kHidpTransGetReport)
        return false;
    const u8 param = static_cast<u8>(buf[0] & kHidpParamMask);
    if ((param & 0x04u) != 0u)
        return false; // reserved bit 2 must be 0
    const u8 rt = static_cast<u8>(param & 0x03u);
    if (!IsValidHidReportType(rt))
        return false;
    const bool has_size = (param & kHidpGetReportSizeFlag) != 0u;
    const u32 expected = 1u + (expect_report_id ? 1u : 0u) + (has_size ? 2u : 0u);
    if (len != expected)
        return false;

    out->report_type = rt;
    out->has_report_id = expect_report_id;
    out->has_buffer_size = has_size;
    u32 off = 1u;
    if (expect_report_id)
        out->report_id = buf[off++];
    if (has_size)
        out->buffer_size = ReadLeU16(buf + off);
    return true;
}

bool HidpEncodeSetReport(u8 report_type, const u8* data, u32 data_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || !IsValidHidReportType(report_type))
        return false;
    *out_len = 0u;
    if (data_len > 0u && data == nullptr)
        return false;
    if (out_cap < 1u || data_len > out_cap - 1u)
        return false;
    out[0] = static_cast<u8>(kHidpTransSetReport | (report_type & 0x03u));
    if (data_len > 0u)
        CopyBytes(out + 1u, data, data_len);
    *out_len = 1u + data_len;
    return true;
}

bool HidpDecodeSetReport(const u8* buf, u32 len, u8* out_report_type, const u8** out_data, u32* out_data_len)
{
    if (out_report_type == nullptr || out_data == nullptr || out_data_len == nullptr)
        return false;
    *out_report_type = 0u;
    *out_data = nullptr;
    *out_data_len = 0u;
    if (buf == nullptr || len < 1u || (buf[0] & kHidpTransTypeMask) != kHidpTransSetReport)
        return false;
    const u8 param = static_cast<u8>(buf[0] & kHidpParamMask);
    if ((param & 0x0Cu) != 0u || !IsValidHidReportType(param))
        return false;
    *out_report_type = param;
    *out_data_len = len - 1u;
    *out_data = (*out_data_len > 0u) ? (buf + 1u) : nullptr;
    return true;
}

bool HidpEncodeGetProtocol(u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u)
        return false;
    out[0] = kHidpTransGetProtocol;
    *out_len = 1u;
    return true;
}

bool HidpDecodeGetProtocol(const u8* buf, u32 len)
{
    return buf != nullptr && len == 1u && buf[0] == kHidpTransGetProtocol;
}

bool HidpEncodeSetProtocol(BtHidProtocolMode mode, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || out_cap < 1u)
        return false;
    const u8 m = static_cast<u8>(mode);
    if (m > 1u)
        return false;
    out[0] = static_cast<u8>(kHidpTransSetProtocol | m);
    *out_len = 1u;
    return true;
}

bool HidpDecodeSetProtocol(const u8* buf, u32 len, BtHidProtocolMode* out_mode)
{
    if (out_mode == nullptr || buf == nullptr || len != 1u)
        return false;
    if ((buf[0] & kHidpTransTypeMask) != kHidpTransSetProtocol)
        return false;
    const u8 param = static_cast<u8>(buf[0] & kHidpParamMask);
    if (param > 1u)
        return false;
    *out_mode = static_cast<BtHidProtocolMode>(param);
    return true;
}

bool HidpEncodeData(u8 report_type, const u8* data, u32 data_len, u8* out, u32 out_cap, u32* out_len)
{
    if (out == nullptr || out_len == nullptr || report_type > kHidpReportTypeFeature)
        return false;
    *out_len = 0u;
    if (data_len > 0u && data == nullptr)
        return false;
    if (out_cap < 1u || data_len > out_cap - 1u)
        return false;
    out[0] = static_cast<u8>(kHidpTransData | (report_type & 0x03u));
    if (data_len > 0u)
        CopyBytes(out + 1u, data, data_len);
    *out_len = 1u + data_len;
    return true;
}

bool HidpDecodeData(const u8* buf, u32 len, u8* out_report_type, const u8** out_data, u32* out_data_len)
{
    if (out_report_type == nullptr || out_data == nullptr || out_data_len == nullptr)
        return false;
    *out_report_type = 0u;
    *out_data = nullptr;
    *out_data_len = 0u;
    if (buf == nullptr || len < 1u || (buf[0] & kHidpTransTypeMask) != kHidpTransData)
        return false;
    const u8 param = static_cast<u8>(buf[0] & kHidpParamMask);
    if (param > kHidpReportTypeFeature)
        return false;
    *out_report_type = param;
    *out_data_len = len - 1u;
    *out_data = (*out_data_len > 0u) ? (buf + 1u) : nullptr;
    return true;
}

// ---------------------------------------------------------------------------
// Extended HID Report Decoders (NKRO Keyboard, High-DPI Mouse, Gamepad)
// ---------------------------------------------------------------------------

bool BtHidNkroIsUsagePressed(const BtHidNkroReport& rep, u8 usage)
{
    const u32 byte_idx = static_cast<u32>(usage) >> 3u;
    if (byte_idx >= rep.bitmap_bytes || byte_idx >= kBtHidNkroBitmapBytes)
        return false;
    return (rep.key_bitmap[byte_idx] & static_cast<u8>(1u << (usage & 7u))) != 0u;
}

bool BtHidDecodeNkroKeyboardReport(const u8* report, u32 len, bool has_report_id, BtHidNkroReport* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (report == nullptr)
        return false;
    const u32 hdr_bytes = has_report_id ? 2u : 1u;
    if (len <= hdr_bytes)
        return false;
    const u32 bbytes = len - hdr_bytes;
    if (bbytes > kBtHidNkroBitmapBytes)
        return false;

    out->has_report_id = has_report_id;
    u32 off = 0u;
    if (has_report_id)
        out->report_id = report[off++];
    out->modifiers = report[off++];
    out->bitmap_bytes = static_cast<u8>(bbytes);
    CopyBytes(out->key_bitmap, report + off, bbytes);

    u16 count = 0u;
    for (u32 usage = 0x04u; usage < bbytes * 8u; ++usage)
    {
        if (BtHidNkroIsUsagePressed(*out, static_cast<u8>(usage)))
            ++count;
    }
    out->pressed_count = count;
    return true;
}

u32 BtHidDiffNkroKeyboard(const BtHidNkroReport& prev, const BtHidNkroReport& curr, BtHidNkroKeyEdge* out_edges,
                          u32 max_edges)
{
    if (out_edges == nullptr || max_edges == 0u)
        return 0u;
    u32 n = 0u;
    if (prev.modifiers != curr.modifiers && n < max_edges)
    {
        out_edges[n++] = BtHidNkroKeyEdge{0u, curr.modifiers, false, true};
    }
    const u32 max_bytes = (prev.bitmap_bytes > curr.bitmap_bytes) ? prev.bitmap_bytes : curr.bitmap_bytes;
    const u32 max_usage = (max_bytes <= kBtHidNkroBitmapBytes) ? (max_bytes * 8u) : (kBtHidNkroBitmapBytes * 8u);
    for (u32 u = 0x04u; u < max_usage && n < max_edges; ++u)
    {
        const u8 usage = static_cast<u8>(u);
        if (BtHidNkroIsUsagePressed(prev, usage) && !BtHidNkroIsUsagePressed(curr, usage))
            out_edges[n++] = BtHidNkroKeyEdge{usage, curr.modifiers, true, false};
    }
    for (u32 u = 0x04u; u < max_usage && n < max_edges; ++u)
    {
        const u8 usage = static_cast<u8>(u);
        if (!BtHidNkroIsUsagePressed(prev, usage) && BtHidNkroIsUsagePressed(curr, usage))
            out_edges[n++] = BtHidNkroKeyEdge{usage, curr.modifiers, false, false};
    }
    return n;
}

bool BtHidDecodeHighDpiMouseReport(const u8* report, u32 len, bool has_report_id, BtHidMouseReport* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (report == nullptr)
        return false;
    u32 off = 0u;
    if (has_report_id)
    {
        if (len < 1u)
            return false;
        out->has_report_id = true;
        out->report_id = report[0];
        off = 1u;
    }
    const u32 rem = len - off;
    if (rem != 7u && rem != 9u)
        return false;

    const u8* p = report + off;
    out->buttons = static_cast<u8>(p[0] & kBtHidMouseBtnMask);
    out->dx = ReadLeI16(p + 1u);
    out->dy = ReadLeI16(p + 3u);
    if (rem == 7u)
    {
        out->wheel = static_cast<i16>(static_cast<i8>(p[5]));
        out->ac_pan = static_cast<i16>(static_cast<i8>(p[6]));
    }
    else
    {
        out->wheel = ReadLeI16(p + 5u);
        out->ac_pan = ReadLeI16(p + 7u);
    }
    return true;
}

bool BtHidDecodeGamepadReport(const u8* report, u32 len, bool has_report_id, BtHidGamepadReport* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (report == nullptr)
        return false;
    u32 off = 0u;
    if (has_report_id)
    {
        if (len < 1u)
            return false;
        out->has_report_id = true;
        out->report_id = report[0];
        off = 1u;
    }
    if (len - off != 13u)
        return false;

    const u8* p = report + off;
    out->buttons = ReadLeU16(p);
    out->hat = p[2];
    switch (out->hat)
    {
    case 0u:
        out->dpad_mask = kBtHidDpadUp;
        break;
    case 1u:
        out->dpad_mask = static_cast<u8>(kBtHidDpadUp | kBtHidDpadRight);
        break;
    case 2u:
        out->dpad_mask = kBtHidDpadRight;
        break;
    case 3u:
        out->dpad_mask = static_cast<u8>(kBtHidDpadDown | kBtHidDpadRight);
        break;
    case 4u:
        out->dpad_mask = kBtHidDpadDown;
        break;
    case 5u:
        out->dpad_mask = static_cast<u8>(kBtHidDpadDown | kBtHidDpadLeft);
        break;
    case 6u:
        out->dpad_mask = kBtHidDpadLeft;
        break;
    case 7u:
        out->dpad_mask = static_cast<u8>(kBtHidDpadUp | kBtHidDpadLeft);
        break;
    default:
        out->dpad_mask = 0u;
        break;
    }
    out->left_trigger = p[3];
    out->right_trigger = p[4];
    out->thumb_lx = ReadLeI16(p + 5u);
    out->thumb_ly = ReadLeI16(p + 7u);
    out->thumb_rx = ReadLeI16(p + 9u);
    out->thumb_ry = ReadLeI16(p + 11u);
    return true;
}

i16 BtHidGamepadApplyDeadzone(i16 value, u16 deadzone)
{
    const i32 v = static_cast<i32>(value);
    const u32 abs_v = (v < 0) ? static_cast<u32>(-v) : static_cast<u32>(v);
    return (abs_v <= static_cast<u32>(deadzone)) ? static_cast<i16>(0) : value;
}

// ---------------------------------------------------------------------------
// Automatic Reconnect Backoff State Machine
// ---------------------------------------------------------------------------

void BtHidReconnectBackoff::Init(const BtHidReconnectConfig& cfg)
{
    cfg_.initial_delay_ms = (cfg.initial_delay_ms > 0u) ? cfg.initial_delay_ms : 500u;
    cfg_.max_delay_ms = (cfg.max_delay_ms >= cfg_.initial_delay_ms) ? cfg.max_delay_ms : cfg_.initial_delay_ms;
    cfg_.max_attempts = cfg.max_attempts;
    Reset();
}

void BtHidReconnectBackoff::Reset()
{
    state_ = BtHidReconnectState::Idle;
    attempts_ = 0u;
    current_delay_ms_ = cfg_.initial_delay_ms;
    next_retry_ms_ = 0u;
}

void BtHidReconnectBackoff::OnLinkLost(u64 now_ms)
{
    if (state_ == BtHidReconnectState::DisabledUnplugged)
        return;
    attempts_ = 1u;
    current_delay_ms_ = cfg_.initial_delay_ms;
    next_retry_ms_ = now_ms + static_cast<u64>(current_delay_ms_);
    state_ = BtHidReconnectState::Scheduled;
}

bool BtHidReconnectBackoff::PollShouldReconnect(u64 now_ms)
{
    if (state_ != BtHidReconnectState::Scheduled || now_ms < next_retry_ms_)
        return false;
    state_ = BtHidReconnectState::Connecting;
    return true;
}

void BtHidReconnectBackoff::OnReconnectFailed(u64 now_ms)
{
    if (state_ == BtHidReconnectState::DisabledUnplugged)
        return;
    if (cfg_.max_attempts > 0u && attempts_ >= cfg_.max_attempts)
    {
        state_ = BtHidReconnectState::Exhausted;
        return;
    }
    ++attempts_;
    if (current_delay_ms_ > cfg_.max_delay_ms / 2u)
        current_delay_ms_ = cfg_.max_delay_ms;
    else
        current_delay_ms_ *= 2u;
    next_retry_ms_ = now_ms + static_cast<u64>(current_delay_ms_);
    state_ = BtHidReconnectState::Scheduled;
}

void BtHidReconnectBackoff::OnConnected()
{
    if (state_ == BtHidReconnectState::DisabledUnplugged)
        return;
    attempts_ = 0u;
    current_delay_ms_ = cfg_.initial_delay_ms;
    next_retry_ms_ = 0u;
    state_ = BtHidReconnectState::Connected;
}

void BtHidReconnectBackoff::OnVirtualCableUnplug()
{
    state_ = BtHidReconnectState::DisabledUnplugged;
    next_retry_ms_ = 0u;
}

// ---------------------------------------------------------------------------
// Classic HID Dual-Channel (PSM 0x0011 Control + PSM 0x0013 Interrupt)
// ---------------------------------------------------------------------------

void BtHidClassicSession::Init(u16 acl_handle, BtHidProtocolMode desired_protocol,
                               const BtHidReconnectConfig& reconnect_cfg)
{
    Reset();
    acl_handle_ = acl_handle;
    desired_protocol_ = desired_protocol;
    active_protocol_ = BtHidProtocolMode::Report;
    pending_protocol_ = desired_protocol;
    reconnect_.Init(reconnect_cfg);
}

void BtHidClassicSession::Reset()
{
    acl_handle_ = 0u;
    control_cid_ = 0u;
    interrupt_cid_ = 0u;
    state_ = BtHidSessionState::Disconnected;
    desired_protocol_ = BtHidProtocolMode::Report;
    active_protocol_ = BtHidProtocolMode::Report;
    pending_protocol_ = BtHidProtocolMode::Report;
    pending_op_ = BtHidPendingControlOp::None;
    last_handshake_ = kHidpHandshakeSuccessful;
    tx_cb_ = nullptr;
    tx_ctx_ = nullptr;
    input_cb_ = nullptr;
    input_ctx_ = nullptr;
    last_get_report_len_ = 0u;
    control_rx_ = 0u;
    interrupt_rx_ = 0u;
    reconnect_.Reset();
}

void BtHidClassicSession::SetTxCallback(BtHidChannelTxCallback cb, void* ctx)
{
    tx_cb_ = cb;
    tx_ctx_ = ctx;
}

void BtHidClassicSession::SetInputCallback(BtHidInputReportCallback cb, void* ctx)
{
    input_cb_ = cb;
    input_ctx_ = ctx;
}

bool BtHidClassicSession::OnChannelOpened(u16 psm, u16 local_cid)
{
    if (state_ == BtHidSessionState::Unplugged || local_cid < kL2capCidDynamicMin)
        return false;
    if (psm == kL2capPsmHidControl)
    {
        control_cid_ = local_cid;
        if (interrupt_cid_ != 0u)
        {
            state_ = BtHidSessionState::Active;
            reconnect_.OnConnected();
        }
        else
        {
            state_ = BtHidSessionState::ControlOpenOnly;
        }
        return true;
    }
    if (psm == kL2capPsmHidInterrupt)
    {
        interrupt_cid_ = local_cid;
        if (control_cid_ != 0u)
        {
            state_ = BtHidSessionState::Active;
            reconnect_.OnConnected();
        }
        return true;
    }
    return false;
}

void BtHidClassicSession::OnChannelClosed(u16 psm, u64 now_ms)
{
    if (psm == kL2capPsmHidControl)
        control_cid_ = 0u;
    else if (psm == kL2capPsmHidInterrupt)
        interrupt_cid_ = 0u;
    else
        return;

    pending_op_ = BtHidPendingControlOp::None;
    if (state_ == BtHidSessionState::Unplugged)
        return;
    if (control_cid_ == 0u && interrupt_cid_ == 0u)
    {
        state_ = BtHidSessionState::Disconnected;
        reconnect_.OnLinkLost(now_ms);
    }
    else if (control_cid_ != 0u)
    {
        state_ = BtHidSessionState::ControlOpenOnly;
    }
    else
    {
        state_ = BtHidSessionState::Disconnected;
        reconnect_.OnLinkLost(now_ms);
    }
}

bool BtHidClassicSession::SendControlPdu(const u8* pdu, u32 pdu_len)
{
    if (tx_cb_ == nullptr || control_cid_ == 0u || pdu == nullptr || pdu_len == 0u)
        return false;
    return tx_cb_(tx_ctx_, acl_handle_, control_cid_, kL2capPsmHidControl, pdu, pdu_len);
}

bool BtHidClassicSession::RequestGetProtocol()
{
    if (state_ != BtHidSessionState::Active && state_ != BtHidSessionState::ControlOpenOnly)
        return false;
    if (pending_op_ != BtHidPendingControlOp::None)
        return false;
    u8 pdu[4] = {};
    u32 len = 0u;
    if (!HidpEncodeGetProtocol(pdu, sizeof(pdu), &len))
        return false;
    pending_op_ = BtHidPendingControlOp::GetProtocol;
    if (!SendControlPdu(pdu, len))
    {
        pending_op_ = BtHidPendingControlOp::None;
        return false;
    }
    return true;
}

bool BtHidClassicSession::RequestSetProtocol(BtHidProtocolMode mode)
{
    if (state_ != BtHidSessionState::Active && state_ != BtHidSessionState::ControlOpenOnly)
        return false;
    if (pending_op_ != BtHidPendingControlOp::None)
        return false;
    u8 pdu[4] = {};
    u32 len = 0u;
    if (!HidpEncodeSetProtocol(mode, pdu, sizeof(pdu), &len))
        return false;
    pending_protocol_ = mode;
    pending_op_ = BtHidPendingControlOp::SetProtocol;
    if (!SendControlPdu(pdu, len))
    {
        pending_op_ = BtHidPendingControlOp::None;
        return false;
    }
    return true;
}

bool BtHidClassicSession::RequestGetReport(const HidpGetReportCmd& cmd)
{
    if (state_ != BtHidSessionState::Active && state_ != BtHidSessionState::ControlOpenOnly)
        return false;
    if (pending_op_ != BtHidPendingControlOp::None)
        return false;
    u8 pdu[8] = {};
    u32 len = 0u;
    if (!HidpEncodeGetReport(cmd, pdu, sizeof(pdu), &len))
        return false;
    pending_op_ = BtHidPendingControlOp::GetReport;
    if (!SendControlPdu(pdu, len))
    {
        pending_op_ = BtHidPendingControlOp::None;
        return false;
    }
    return true;
}

bool BtHidClassicSession::RequestSetReport(u8 report_type, const u8* data, u32 data_len)
{
    if (state_ != BtHidSessionState::Active && state_ != BtHidSessionState::ControlOpenOnly)
        return false;
    if (pending_op_ != BtHidPendingControlOp::None || data_len > kBtHidMaxControlPayload)
        return false;
    u8 pdu[1u + kBtHidMaxControlPayload] = {};
    u32 len = 0u;
    if (!HidpEncodeSetReport(report_type, data, data_len, pdu, sizeof(pdu), &len))
        return false;
    pending_op_ = BtHidPendingControlOp::SetReport;
    if (!SendControlPdu(pdu, len))
    {
        pending_op_ = BtHidPendingControlOp::None;
        return false;
    }
    return true;
}

bool BtHidClassicSession::SendSuspend()
{
    if (state_ != BtHidSessionState::Active)
        return false;
    u8 pdu[4] = {};
    u32 len = 0u;
    if (!HidpEncodeHidControl(kHidpCtrlSuspend, pdu, sizeof(pdu), &len) || !SendControlPdu(pdu, len))
        return false;
    state_ = BtHidSessionState::Suspended;
    return true;
}

bool BtHidClassicSession::SendExitSuspend()
{
    if (state_ != BtHidSessionState::Suspended)
        return false;
    u8 pdu[4] = {};
    u32 len = 0u;
    if (!HidpEncodeHidControl(kHidpCtrlExitSuspend, pdu, sizeof(pdu), &len) || !SendControlPdu(pdu, len))
        return false;
    state_ = BtHidSessionState::Active;
    return true;
}

bool BtHidClassicSession::SendVirtualCableUnplug()
{
    if (control_cid_ == 0u || state_ == BtHidSessionState::Unplugged)
        return false;
    u8 pdu[4] = {};
    u32 len = 0u;
    if (!HidpEncodeHidControl(kHidpCtrlVirtualCableUnplug, pdu, sizeof(pdu), &len) || !SendControlPdu(pdu, len))
        return false;
    state_ = BtHidSessionState::Unplugged;
    control_cid_ = 0u;
    interrupt_cid_ = 0u;
    pending_op_ = BtHidPendingControlOp::None;
    reconnect_.OnVirtualCableUnplug();
    return true;
}

bool BtHidClassicSession::HandleControlSdu(const u8* sdu, u32 sdu_len)
{
    if (control_cid_ == 0u || state_ == BtHidSessionState::Unplugged)
        return false;
    HidpTransaction tx{};
    if (!HidpDecodeTransaction(sdu, sdu_len, &tx))
        return false;
    ++control_rx_;

    if (tx.trans_type == kHidpTransHandshake)
    {
        u8 code = 0u;
        if (!HidpDecodeHandshake(sdu, sdu_len, &code))
            return false;
        last_handshake_ = code;
        if (pending_op_ == BtHidPendingControlOp::SetProtocol && code == kHidpHandshakeSuccessful)
            active_protocol_ = pending_protocol_;
        pending_op_ = BtHidPendingControlOp::None;
        return true;
    }

    if (tx.trans_type == kHidpTransHidControl)
    {
        u8 op = 0u;
        if (!HidpDecodeHidControl(sdu, sdu_len, &op))
            return false;
        if (op == kHidpCtrlSuspend && state_ == BtHidSessionState::Active)
            state_ = BtHidSessionState::Suspended;
        else if (op == kHidpCtrlExitSuspend && state_ == BtHidSessionState::Suspended)
            state_ = BtHidSessionState::Active;
        else if (op == kHidpCtrlVirtualCableUnplug)
        {
            state_ = BtHidSessionState::Unplugged;
            control_cid_ = 0u;
            interrupt_cid_ = 0u;
            pending_op_ = BtHidPendingControlOp::None;
            reconnect_.OnVirtualCableUnplug();
        }
        return true;
    }

    if (tx.trans_type == kHidpTransData)
    {
        u8 rt = 0u;
        const u8* data = nullptr;
        u32 dlen = 0u;
        if (!HidpDecodeData(sdu, sdu_len, &rt, &data, &dlen))
            return false;
        if (pending_op_ == BtHidPendingControlOp::GetProtocol)
        {
            if (rt != kHidpReportTypeOther || dlen != 1u || data[0] > 1u)
                return false;
            active_protocol_ = static_cast<BtHidProtocolMode>(data[0]);
            pending_op_ = BtHidPendingControlOp::None;
            return true;
        }
        if (pending_op_ == BtHidPendingControlOp::GetReport)
        {
            if (!IsValidHidReportType(rt) || dlen > kBtHidMaxControlPayload)
                return false;
            if (dlen > 0u)
                CopyBytes(last_get_report_, data, dlen);
            last_get_report_len_ = dlen;
            pending_op_ = BtHidPendingControlOp::None;
            return true;
        }
        return false;
    }

    return false;
}

bool BtHidClassicSession::HandleInterruptSdu(const u8* sdu, u32 sdu_len)
{
    if (state_ != BtHidSessionState::Active || interrupt_cid_ == 0u)
        return false;
    u8 rt = 0u;
    const u8* data = nullptr;
    u32 dlen = 0u;
    if (!HidpDecodeData(sdu, sdu_len, &rt, &data, &dlen) || rt != kHidpReportTypeInput || dlen == 0u)
        return false;
    ++interrupt_rx_;
    if (input_cb_ != nullptr)
        input_cb_(input_ctx_, acl_handle_, data, dlen);
    return true;
}

} // namespace duetos::net::bluetooth
