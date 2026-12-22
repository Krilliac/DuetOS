#include "net/bluetooth/le_conn.h"

#include "net/bluetooth/hci.h"

namespace duetos::net::bluetooth
{

namespace
{

// Local command framing (kept independent of hci.cpp, which links the
// Rust HCI parser, so this TU stays host-testable on its own).
u32 BuildCmd(u8* out, u32 cap, u8 ogf, u16 ocf, const u8* params, u32 plen)
{
    if (out == nullptr || plen > kHciCmdMaxParamLen || cap < kHciCmdHeaderBytes + plen)
        return 0u;
    if (plen > 0u && params == nullptr)
        return 0u;
    const u16 op = HciOpcode(ogf, ocf);
    out[0] = static_cast<u8>(op & 0xFFu);
    out[1] = static_cast<u8>(op >> 8);
    out[2] = static_cast<u8>(plen);
    for (u32 i = 0u; i < plen; ++i)
        out[kHciCmdHeaderBytes + i] = params[i];
    return kHciCmdHeaderBytes + plen;
}

void Put16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>(v >> 8);
}

void Put64(u8* p, u64 v)
{
    for (u32 i = 0u; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
}

u16 Get16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

bool AddrEq(const LeAddress& a, const LeAddress& b)
{
    if (a.type != b.type)
        return false;
    for (u32 i = 0u; i < 6u; ++i)
    {
        if (a.addr[i] != b.addr[i])
            return false;
    }
    return true;
}

} // namespace

bool LeParseAdvData(const u8* data, u32 len, LeAdvData* out)
{
    if (out == nullptr)
        return false;
    if (data == nullptr || len == 0u)
        return len == 0u;
    u32 off = 0u;
    while (off < len)
    {
        const u32 slen = data[off];
        if (slen == 0u)
            return true; // zero-length structure terminates (early padding)
        if (slen > len - off - 1u)
            return false;
        const u8 type = data[off + 1u];
        const u8* v = data + off + 2u;
        const u32 vlen = slen - 1u;
        switch (type)
        {
        case kAdFlags:
            if (vlen >= 1u)
            {
                out->has_flags = true;
                out->flags = v[0];
            }
            break;
        case kAdUuid16Incomplete:
        case kAdUuid16Complete:
            for (u32 i = 0u; i + 2u <= vlen; i += 2u)
            {
                if (out->uuid16_count < kLeMaxUuid16)
                    out->uuid16[out->uuid16_count++] = Get16(v + i);
            }
            break;
        case kAdNameShort:
        case kAdNameComplete:
            // A complete name always wins over a shortened one.
            if (type == kAdNameComplete || !out->name_complete)
            {
                const u32 n = (vlen > kLeMaxNameBytes) ? kLeMaxNameBytes : vlen;
                for (u32 i = 0u; i < n; ++i)
                {
                    const u8 c = v[i];
                    out->name[i] = (c >= 0x20u && c < 0x7Fu) ? static_cast<char>(c) : '?'; // ASCII-safe copy
                }
                out->name[n] = '\0';
                out->name_len = static_cast<u8>(n);
                out->name_complete = (type == kAdNameComplete);
            }
            break;
        case kAdAppearance:
            if (vlen >= 2u)
            {
                out->has_appearance = true;
                out->appearance = Get16(v);
            }
            break;
        default:
            break;
        }
        off += 1u + slen;
    }
    return true;
}

bool LeAdvHasUuid16(const LeAdvData& ad, u16 uuid)
{
    for (u32 i = 0u; i < ad.uuid16_count && i < kLeMaxUuid16; ++i)
    {
        if (ad.uuid16[i] == uuid)
            return true;
    }
    return false;
}

bool LeForEachAdvReport(const u8* params, u32 len, void (*cb)(void* ctx, const LeAdvReport& r), void* ctx)
{
    // [0]=subevent, [1]=num_reports, then per report:
    // event_type(1) addr_type(1) addr(6) data_len(1) data(n) rssi(1).
    if (params == nullptr || len < 2u || params[0] != kLeSubEvtAdvertisingReport)
        return false;
    const u32 n = params[1];
    if (n == 0u || n > 25u)
        return false;
    u32 off = 2u;
    for (u32 i = 0u; i < n; ++i)
    {
        if (len - off < 9u)
            return false;
        LeAdvReport r{};
        r.event_type = params[off];
        r.addr.type = params[off + 1u];
        for (u32 k = 0u; k < 6u; ++k)
            r.addr.addr[k] = params[off + 2u + k];
        r.data_len = params[off + 8u];
        if (r.data_len > 31u || len - off - 9u < static_cast<u32>(r.data_len) + 1u)
            return false;
        r.data = params + off + 9u;
        r.rssi = static_cast<i8>(params[off + 9u + r.data_len]);
        if (r.event_type > kLeAdvScanRsp)
            return false;
        off += 10u + r.data_len;
        if (cb != nullptr)
            cb(ctx, r);
    }
    return true;
}

bool LeParseConnectionComplete(const u8* params, u32 len, LeConnectionCompleteEvt* out)
{
    if (params == nullptr || out == nullptr || len < 1u)
        return false;
    const bool enhanced = params[0] == kLeSubEvtEnhancedConnectionComplete;
    if (!enhanced && params[0] != kLeSubEvtConnectionComplete)
        return false;
    // Basic: 19 bytes incl. subevent; Enhanced adds two 6-byte RPAs.
    const u32 need = enhanced ? 31u : 19u;
    if (len < need)
        return false;
    *out = {};
    out->status = params[1];
    out->handle = static_cast<u16>(Get16(params + 2) & 0x0FFFu);
    out->role = params[4];
    out->peer.type = params[5];
    for (u32 i = 0u; i < 6u; ++i)
        out->peer.addr[i] = params[6u + i];
    const u32 tail = enhanced ? 24u : 12u;
    out->interval = Get16(params + tail);
    out->latency = Get16(params + tail + 2u);
    out->supervision_timeout = Get16(params + tail + 4u);
    if (out->role > 1u)
        return false;
    return true;
}

u32 HciBuildSetEventMask(u8* out, u32 cap, u64 mask)
{
    u8 p[8];
    Put64(p, mask);
    return BuildCmd(out, cap, kOgfHostController, kOcfSetEventMask, p, 8u);
}

u32 HciBuildLeSetEventMask(u8* out, u32 cap, u64 mask)
{
    u8 p[8];
    Put64(p, mask);
    return BuildCmd(out, cap, kOgfLeController, kOcfLeSetEventMask, p, 8u);
}

bool LeConnParamsValid(u16 interval_min, u16 interval_max, u16 latency, u16 timeout)
{
    if (interval_min < 0x0006u || interval_max > 0x0C80u || interval_min > interval_max)
        return false;
    if (latency > 0x01F3u || timeout < 0x000Au || timeout > 0x0C80u)
        return false;
    // Supervision timeout must exceed (1 + latency) * interval_max * 2.
    const u32 min_to_ms = (1u + latency) * static_cast<u32>(interval_max) * 125u * 2u / 100u; // 1.25 ms units
    return static_cast<u32>(timeout) * 10u > min_to_ms;
}

u32 HciBuildLeCreateConnection(u8* out, u32 cap, u16 scan_interval, u16 scan_window, const LeAddress& peer,
                               u8 own_addr_type, u16 interval_min, u16 interval_max, u16 latency, u16 timeout)
{
    // Parameter ranges from section 7.8.12.
    if (scan_interval < 0x0004u || scan_interval > 0x4000u || scan_window < 0x0004u || scan_window > scan_interval)
        return 0u;
    if (peer.type > 0x03u || own_addr_type > 0x03u)
        return 0u;
    if (!LeConnParamsValid(interval_min, interval_max, latency, timeout))
        return 0u;
    u8 p[25] = {};
    Put16(p + 0, scan_interval);
    Put16(p + 2, scan_window);
    p[4] = 0x00u; // use peer address, not the filter accept list
    p[5] = peer.type;
    for (u32 i = 0u; i < 6u; ++i)
        p[6u + i] = peer.addr[i];
    p[12] = own_addr_type;
    Put16(p + 13, interval_min);
    Put16(p + 15, interval_max);
    Put16(p + 17, latency);
    Put16(p + 19, timeout);
    Put16(p + 21, 0u); // min CE length
    Put16(p + 23, 0u); // max CE length
    return BuildCmd(out, cap, kOgfLeController, kOcfLeCreateConnection, p, 25u);
}

u32 HciBuildLeCreateConnectionCancel(u8* out, u32 cap)
{
    return BuildCmd(out, cap, kOgfLeController, kOcfLeCreateConnectionCancel, nullptr, 0u);
}

u32 HciBuildLeConnectionUpdate(u8* out, u32 cap, u16 handle, u16 interval_min, u16 interval_max, u16 latency,
                               u16 timeout)
{
    if (handle > 0x0EFFu || !LeConnParamsValid(interval_min, interval_max, latency, timeout))
        return 0u;
    u8 p[14] = {}; // the last four octets: min / max CE length 0, as in Create Connection
    Put16(p, handle);
    Put16(p + 2, interval_min);
    Put16(p + 4, interval_max);
    Put16(p + 6, latency);
    Put16(p + 8, timeout);
    return BuildCmd(out, cap, kOgfLeController, kOcfLeConnectionUpdate, p, sizeof(p));
}

u32 HciBuildDisconnect(u8* out, u32 cap, u16 handle, u8 reason)
{
    if (handle > 0x0EFFu)
        return 0u;
    u8 p[3];
    Put16(p, handle);
    p[2] = reason;
    return BuildCmd(out, cap, kOgfLinkControl, kOcfDisconnect, p, 3u);
}

u32 HciBuildLeEnableEncryption(u8* out, u32 cap, u16 handle, const u8 rand[8], u16 ediv, const u8 ltk[16])
{
    if (rand == nullptr || ltk == nullptr || handle > 0x0EFFu)
        return 0u;
    u8 p[28];
    Put16(p, handle);
    for (u32 i = 0u; i < 8u; ++i)
        p[2u + i] = rand[i];
    Put16(p + 10, ediv);
    for (u32 i = 0u; i < 16u; ++i)
        p[12u + i] = ltk[i];
    const u32 n = BuildCmd(out, cap, kOgfLeController, kOcfLeEnableEncryption, p, 28u);
    for (u32 i = 0u; i < sizeof(p); ++i)
        p[i] = 0u; // do not leave the LTK on the stack
    return n;
}

u32 HciBuildLeLtkRequestNegativeReply(u8* out, u32 cap, u16 handle)
{
    if (handle > 0x0EFFu)
        return 0u;
    u8 p[2];
    Put16(p, handle);
    return BuildCmd(out, cap, kOgfLeController, kOcfLeLtkRequestNegativeReply, p, 2u);
}

LeConnParams LeDefaultConnParams()
{
    LeConnParams p{};
    p.scan_interval = 0x0060u; // 60 ms
    p.scan_window = 0x0030u;   // 30 ms
    p.interval_min = 0x0006u;  // 7.5 ms
    p.interval_max = 0x000Cu;  // 15 ms
    p.latency = 0u;
    p.supervision_timeout = 0x0190u; // 4 s
    return p;
}

// ---------------------------------------------------------------------------
// LeConnManager
// ---------------------------------------------------------------------------

void LeConnManager::Reset()
{
    sink_ = nullptr;
    sink_ctx_ = nullptr;
    listener_ = {};
    state_ = LeManagerState::Idle;
    scan_enabled_ = false;
    scan_params_ok_ = false;
    scan_cmds_pending_ = 0u;
    scan_retry_at_ms_ = 0u;
    pending_peer_ = {};
    now_ms_ = 0u;
    attempt_since_ms_ = 0u;
    attempt_timeout_ms_ = 0u;
    malformed_ = 0u;
    scan_seq_ = 0u;
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
        results_[i] = {};
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
        conns_[i] = {};
    refused_ = {};
}

void LeConnManager::SetCommandSink(LeCommandSink sink, void* ctx)
{
    sink_ = sink;
    sink_ctx_ = ctx;
}

bool LeConnManager::Send(const u8* cmd, u32 len)
{
    if (sink_ == nullptr || len == 0u)
        return false;
    return sink_(sink_ctx_, cmd, len);
}

bool LeConnManager::ConfigureController()
{
    u8 cmd[16];
    u32 n = HciBuildSetEventMask(cmd, sizeof(cmd), kHciEventMaskDuetOs);
    if (!Send(cmd, n))
        return false;
    n = HciBuildLeSetEventMask(cmd, sizeof(cmd), kLeEventMaskDuetOs);
    return Send(cmd, n);
}

// Counted before Send: a transport that refuses the command at once reports its
// failure from inside Send.
bool LeConnManager::SendScanCommand(const u8* cmd, u32 len)
{
    ++scan_cmds_pending_;
    if (Send(cmd, len))
        return true;
    --scan_cmds_pending_;
    return false;
}

// Results arrive in the order the commands were sent, and a start is the
// parameters followed by the enable. So the last enable says what the
// controller does now, together with the parameters result before it.
void LeConnManager::ScanCommandDone(u16 opcode, u8 status)
{
    if (scan_cmds_pending_ > 0u)
        --scan_cmds_pending_;
    if (opcode == HciOpcode(kOgfLeController, kOcfLeSetScanParameters))
    {
        scan_params_ok_ = (status == 0u);
        return;
    }
    if (scan_cmds_pending_ != 0u)
        return;
    if (state_ != LeManagerState::Scanning)
    {
        // The last enable was a stop. "Disallowed" can mean that no scan runs.
        if (status != 0u && status != kHciStatusCommandDisallowed)
        {
            scan_enabled_ = true;
            scan_retry_at_ms_ = now_ms_ + kLeScanRetryDelayMs;
        }
        return;
    }
    if (status == 0u && scan_params_ok_)
        return;
    // scan_enabled_ stays set: if only the answer was lost, the scan runs, and
    // the next start or connect has to stop it first.
    state_ = LeManagerState::Idle;
    scan_retry_at_ms_ = now_ms_ + kLeScanRetryDelayMs;
    if (status == kHciStatusCommandDisallowed)
    {
        // The controller may still be busy with a connection attempt whose
        // cancel was lost. Without one, this cancel does nothing.
        u8 cmd[8];
        (void)Send(cmd, HciBuildLeCreateConnectionCancel(cmd, sizeof(cmd)));
    }
}

bool LeConnManager::StartScan(bool active, u16 interval, u16 window, bool filter_duplicates)
{
    if (state_ == LeManagerState::Connecting || state_ == LeManagerState::Cancelling)
        return false;
    if (interval < 0x0004u || interval > 0x4000u || window < 0x0004u || window > interval)
        return false;
    if (now_ms_ < scan_retry_at_ms_)
        return false;
    u8 p[7];
    p[0] = active ? kLeScanTypeActive : kLeScanTypePassive;
    Put16(p + 1, interval);
    Put16(p + 3, window);
    p[5] = kLeOwnAddrTypePublic;
    p[6] = kLeFilterPolicyAll;
    u8 cmd[16];
    if (scan_enabled_ && !StopScan())
        return false;
    u32 n = BuildCmd(cmd, sizeof(cmd), kOgfLeController, kOcfLeSetScanParameters, p, 7u);
    if (!SendScanCommand(cmd, n))
        return false;
    const u8 en[2] = {1u, static_cast<u8>(filter_duplicates ? 1u : 0u)};
    n = BuildCmd(cmd, sizeof(cmd), kOgfLeController, kOcfLeSetScanEnable, en, 2u);
    // State first: the command may fail inside Send.
    scan_enabled_ = true;
    state_ = LeManagerState::Scanning;
    if (!SendScanCommand(cmd, n))
    {
        scan_enabled_ = false;
        state_ = LeManagerState::Idle;
    }
    return state_ == LeManagerState::Scanning;
}

bool LeConnManager::StopScan()
{
    const u8 en[2] = {0u, 0u};
    u8 cmd[8];
    const u32 n = BuildCmd(cmd, sizeof(cmd), kOgfLeController, kOcfLeSetScanEnable, en, 2u);
    // State first: the command may fail inside Send.
    const LeManagerState before = state_;
    scan_enabled_ = false;
    if (state_ == LeManagerState::Scanning)
        state_ = LeManagerState::Idle;
    if (SendScanCommand(cmd, n))
        return true;
    scan_enabled_ = true;
    state_ = before;
    return false;
}

void LeConnManager::ClearScanResults()
{
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
        results_[i] = {};
}

bool LeConnManager::Connect(const LeAddress& peer, const LeConnParams& p, u64 timeout_ms)
{
    if (state_ == LeManagerState::Connecting || state_ == LeManagerState::Cancelling)
        return false;
    if (FindByPeer(peer) != nullptr)
        return false; // already connected
    u8 cmd[32];
    const u32 n =
        HciBuildLeCreateConnection(cmd, sizeof(cmd), p.scan_interval, p.scan_window, peer, kLeOwnAddrTypePublic,
                                   p.interval_min, p.interval_max, p.latency, p.supervision_timeout);
    if (n == 0u)
        return false;
    if (scan_enabled_ && !StopScan())
        return false;
    // State first: a transport that refuses the command at once ends the
    // attempt from inside Send.
    pending_peer_ = peer;
    attempt_since_ms_ = now_ms_;
    attempt_timeout_ms_ = timeout_ms;
    state_ = LeManagerState::Connecting;
    if (!Send(cmd, n))
        state_ = LeManagerState::Idle;
    return state_ == LeManagerState::Connecting;
}

bool LeConnManager::CancelConnect()
{
    if (state_ != LeManagerState::Connecting)
        return false;
    u8 cmd[8];
    const u32 n = HciBuildLeCreateConnectionCancel(cmd, sizeof(cmd));
    if (!Send(cmd, n))
        return false;
    // The controller answers with LE Connection Complete (status 0x02)
    // or, if the link won the race, a successful one.
    state_ = LeManagerState::Cancelling;
    attempt_since_ms_ = now_ms_;
    return true;
}

void LeConnManager::AttemptFailed(u8 status)
{
    state_ = LeManagerState::Idle;
    if (listener_.on_connect_failed != nullptr)
        listener_.on_connect_failed(listener_.ctx, status);
}

void LeConnManager::Tick(u64 now_ms)
{
    now_ms_ = now_ms;
    for (LeConnection& c : conns_)
    {
        if (c.live && c.close_due && now_ms >= c.close_at_ms)
            SendDisconnect(c);
    }
    if (refused_.live && refused_.close_due && now_ms >= refused_.close_at_ms)
        SendDisconnect(refused_);
    if (now_ms < attempt_since_ms_)
        return;
    const u64 elapsed = now_ms - attempt_since_ms_;
    if (state_ == LeManagerState::Connecting && elapsed >= attempt_timeout_ms_)
    {
        // False when the command queue is full: still Connecting, so the
        // next Tick tries again.
        (void)CancelConnect();
    }
    else if (state_ == LeManagerState::Cancelling && elapsed >= kLeCancelTimeoutMs)
    {
        // The answer to the cancel was lost. Report what it would have said.
        AttemptFailed(kHciStatusUnknownConnectionId);
    }
}

bool LeConnManager::Disconnect(u16 handle, u8 reason)
{
    LeConnection* c = FindMut(handle);
    if (c == nullptr)
        return false;
    c->closing = true;
    c->close_reason = reason;
    SendDisconnect(*c);
    return true;
}

void LeConnManager::SendDisconnect(LeConnection& c)
{
    u8 cmd[8];
    c.close_due = false; // before Send: the command may fail inside it
    if (Send(cmd, HciBuildDisconnect(cmd, sizeof(cmd), c.handle, c.close_reason)))
        return;
    c.close_due = true; // the command queue is full: on the next Tick
    c.close_at_ms = now_ms_;
}

// The event names no handle. A link that is ending already gets one more
// disconnect at worst, which the controller refuses.
void LeConnManager::DisconnectFailed()
{
    const auto again = [this](LeConnection& c)
    {
        if (!c.live || !c.closing || c.close_due)
            return;
        c.close_due = true;
        c.close_at_ms = now_ms_ + kLeDisconnectRetryDelayMs;
    };
    for (LeConnection& c : conns_)
        again(c);
    again(refused_);
}

bool LeConnManager::UpdateConnection(u16 handle, u16 interval_min, u16 interval_max, u16 latency, u16 timeout)
{
    LeConnection* c = FindMut(handle);
    if (c == nullptr || c->role != 0u || c->update_pending)
        return false;
    u8 cmd[20];
    // Before Send: a transport that refuses the command at once clears it from
    // inside Send, and no completion follows.
    c->update_pending = true;
    if (!Send(cmd, HciBuildLeConnectionUpdate(cmd, sizeof(cmd), handle, interval_min, interval_max, latency, timeout)))
        c->update_pending = false;
    return c->update_pending;
}

bool LeConnManager::StartEncryption(u16 handle, const u8 ltk[16], u16 ediv, const u8 rand[8])
{
    const LeConnection* c = Find(handle);
    if (c == nullptr || c->role != 0u)
        return false; // only the central starts encryption
    u8 cmd[32];
    const u32 n = HciBuildLeEnableEncryption(cmd, sizeof(cmd), handle, rand, ediv, ltk);
    const bool ok = Send(cmd, n);
    for (u32 i = 0u; i < sizeof(cmd); ++i)
        cmd[i] = 0u;
    return ok;
}

LeConnection* LeConnManager::FindMut(u16 handle)
{
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (conns_[i].live && conns_[i].handle == handle)
            return &conns_[i];
    }
    return nullptr;
}

const LeConnection* LeConnManager::Find(u16 handle) const
{
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (conns_[i].live && conns_[i].handle == handle)
            return &conns_[i];
    }
    return nullptr;
}

const LeConnection* LeConnManager::FindByPeer(const LeAddress& peer) const
{
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (conns_[i].live && AddrEq(conns_[i].peer, peer))
            return &conns_[i];
    }
    return nullptr;
}

u32 LeConnManager::ConnectionCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
        n += conns_[i].live ? 1u : 0u;
    return n;
}

const LeConnection* LeConnManager::ConnectionAt(u32 index) const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (!conns_[i].live)
            continue;
        if (n++ == index)
            return &conns_[i];
    }
    return nullptr;
}

u32 LeConnManager::ScanResultCount() const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
        n += results_[i].live ? 1u : 0u;
    return n;
}

const LeScanResult* LeConnManager::ScanResultAt(u32 index) const
{
    u32 n = 0u;
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
    {
        if (!results_[i].live)
            continue;
        if (n++ == index)
            return &results_[i];
    }
    return nullptr;
}

const LeScanResult* LeConnManager::FindScanResult(const LeAddress& a) const
{
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
    {
        if (results_[i].live && AddrEq(results_[i].addr, a))
            return &results_[i];
    }
    return nullptr;
}

void LeConnManager::AdvTrampoline(void* ctx, const LeAdvReport& r)
{
    static_cast<LeConnManager*>(ctx)->OnAdvReport(r);
}

void LeConnManager::OnAdvReport(const LeAdvReport& r)
{
    LeScanResult* slot = nullptr;
    for (u32 i = 0u; i < kLeMaxScanResults; ++i)
    {
        if (results_[i].live && AddrEq(results_[i].addr, r.addr))
        {
            slot = &results_[i];
            break;
        }
    }
    if (slot == nullptr)
    {
        // New device: take a free slot, else evict the least recently seen.
        u32 victim = 0u;
        for (u32 i = 0u; i < kLeMaxScanResults; ++i)
        {
            if (!results_[i].live)
            {
                victim = i;
                break;
            }
            if (results_[i].seen < results_[victim].seen)
                victim = i;
        }
        slot = &results_[victim];
        *slot = {};
        slot->live = true;
        slot->addr = r.addr;
    }
    slot->seen = ++scan_seq_;
    slot->rssi = r.rssi;
    if (r.event_type != kLeAdvScanRsp)
    {
        slot->event_type = r.event_type;
        slot->connectable = (r.event_type == kLeAdvInd || r.event_type == kLeAdvDirectInd);
    }
    if (!LeParseAdvData(r.data, r.data_len, &slot->ad))
        ++malformed_;
    if (listener_.on_adv != nullptr)
        listener_.on_adv(listener_.ctx, *slot);
}

void LeConnManager::ConnectionComplete(const LeConnectionCompleteEvt& e)
{
    const bool was_initiating = (state_ == LeManagerState::Connecting || state_ == LeManagerState::Cancelling);
    if (was_initiating)
        state_ = LeManagerState::Idle;
    if (e.status != 0u)
    {
        if (listener_.on_connect_failed != nullptr)
            listener_.on_connect_failed(listener_.ctx, e.status);
        return;
    }
    if (refused_.handle == e.handle)
        refused_ = {}; // the controller uses the number again, so that link is gone
    if (FindMut(e.handle) != nullptr)
    {
        ++malformed_; // duplicate handle: ignore the second report
        return;
    }
    LeConnection* c = nullptr;
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (!conns_[i].live)
        {
            c = &conns_[i];
            break;
        }
    }
    if (c == nullptr)
    {
        // No room to track it: refuse the link rather than run it blind.
        refused_ = {};
        refused_.live = true;
        refused_.handle = e.handle;
        refused_.closing = true;
        refused_.close_reason = kHciReasonRemoteUserTerminated;
        SendDisconnect(refused_);
        return;
    }
    *c = {};
    c->live = true;
    c->handle = e.handle;
    c->role = e.role;
    c->peer = e.peer;
    c->interval = e.interval;
    c->latency = e.latency;
    c->supervision_timeout = e.supervision_timeout;
    if (listener_.on_connected != nullptr)
        listener_.on_connected(listener_.ctx, *c);
}

bool LeConnManager::HandleLeMeta(const u8* params, u32 len)
{
    if (len < 1u)
        return false;
    switch (params[0])
    {
    case kLeSubEvtAdvertisingReport:
        if (!LeForEachAdvReport(params, len, &LeConnManager::AdvTrampoline, this))
            ++malformed_;
        return true;
    case kLeSubEvtConnectionComplete:
    case kLeSubEvtEnhancedConnectionComplete:
    {
        LeConnectionCompleteEvt e{};
        if (!LeParseConnectionComplete(params, len, &e))
        {
            ++malformed_;
            return true;
        }
        ConnectionComplete(e);
        return true;
    }
    case kLeSubEvtConnectionUpdateComplete:
    {
        // [0]=sub [1]=status [2..3]=handle [4..5]=interval [6..7]=latency [8..9]=timeout
        if (len < 10u)
        {
            ++malformed_;
            return true;
        }
        LeConnection* c = FindMut(static_cast<u16>(Get16(params + 2) & 0x0FFFu));
        if (c != nullptr)
            c->update_pending = false;
        if (c != nullptr && params[1] == 0u)
        {
            c->interval = Get16(params + 4);
            c->latency = Get16(params + 6);
            c->supervision_timeout = Get16(params + 8);
        }
        return true;
    }
    case kLeSubEvtLtkRequest:
    {
        // We only act as central; a peripheral-role LTK request is refused.
        if (len < 13u)
        {
            ++malformed_;
            return true;
        }
        u8 cmd[8];
        const u32 n =
            HciBuildLeLtkRequestNegativeReply(cmd, sizeof(cmd), static_cast<u16>(Get16(params + 1) & 0x0FFFu));
        (void)Send(cmd, n);
        return true;
    }
    default:
        return false;
    }
}

bool LeConnManager::HandleEvent(const u8* evt, u32 len)
{
    if (evt == nullptr || len < 2u)
        return false;
    const u8 code = evt[0];
    const u32 plen = evt[1];
    if (plen > len - 2u)
    {
        ++malformed_;
        return false;
    }
    const u8* p = evt + 2;
    switch (code)
    {
    case kEvtLeMetaEvent:
        return HandleLeMeta(p, plen);
    case kEvtDisconnectionComplete:
    {
        if (plen < 4u)
        {
            ++malformed_;
            return true;
        }
        if (p[0] != 0u)
            return true;
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        if (refused_.live && refused_.handle == h)
        {
            refused_ = {};
            return true;
        }
        LeConnection* c = FindMut(h);
        if (c == nullptr)
            return false; // not an LE link we track (classic / SCO)
        *c = {};
        if (listener_.on_disconnected != nullptr)
            listener_.on_disconnected(listener_.ctx, h, p[3]);
        return true;
    }
    case kEvtEncryptionChange:
    case kEvtEncryptionKeyRefreshComplete:
    {
        const u32 need = (code == kEvtEncryptionChange) ? 4u : 3u;
        if (plen < need)
        {
            ++malformed_;
            return true;
        }
        const u16 h = static_cast<u16>(Get16(p + 1) & 0x0FFFu);
        LeConnection* c = FindMut(h);
        if (c == nullptr)
            return false;
        const bool enabled = (code == kEvtEncryptionChange) ? (p[3] != 0u) : (p[0] == 0u);
        const bool enc_ok = (p[0] == 0u && enabled);
        c->encrypted = enc_ok;
        if (listener_.on_encryption != nullptr)
            listener_.on_encryption(listener_.ctx, h, p[0], enc_ok);
        return true;
    }
    case kEvtCommandComplete:
    {
        // [0]=num_packets [1..2]=opcode [3]=status
        const u16 opcode = (plen >= 4u) ? Get16(p + 1) : static_cast<u16>(0u);
        if (opcode != HciOpcode(kOgfLeController, kOcfLeSetScanParameters) &&
            opcode != HciOpcode(kOgfLeController, kOcfLeSetScanEnable))
            return false;
        ScanCommandDone(opcode, p[3]);
        return true;
    }
    case kEvtCommandStatus:
    {
        // [0]=status [1]=num_packets [2..3]=opcode
        if (plen < 4u)
        {
            ++malformed_;
            return false;
        }
        if (p[0] != 0u && (Get16(p + 2) == HciOpcode(kOgfLeController, kOcfLeSetScanParameters) ||
                           Get16(p + 2) == HciOpcode(kOgfLeController, kOcfLeSetScanEnable)))
        {
            ScanCommandDone(Get16(p + 2), p[0]);
            return true;
        }
        if (Get16(p + 2) == HciOpcode(kOgfLinkControl, kOcfDisconnect) && p[0] != 0u)
        {
            if (p[0] == kHciStatusUnknownConnectionId)
                return false; // nothing left to end
            DisconnectFailed();
            return false; // the classic manager sends disconnects too
        }
        if (Get16(p + 2) == HciOpcode(kOgfLeController, kOcfLeConnectionUpdate) && p[0] != 0u)
        {
            // The event names no handle. Forgetting every pending update only
            // means that one more may be sent.
            for (u32 i = 0u; i < kLeMaxConnections; ++i)
                conns_[i].update_pending = false;
            return true;
        }
        if (Get16(p + 2) == HciOpcode(kOgfLeController, kOcfLeCreateConnection) && p[0] != 0u &&
            (state_ == LeManagerState::Connecting || state_ == LeManagerState::Cancelling))
        {
            // Command Disallowed: the controller may still be busy with an
            // attempt whose cancel was lost. Stop that one, or every later
            // connect would be refused the same way.
            u8 cmd[8];
            if (p[0] == kHciStatusCommandDisallowed)
                (void)Send(cmd, HciBuildLeCreateConnectionCancel(cmd, sizeof(cmd)));
            AttemptFailed(p[0]);
            return true;
        }
        return false;
    }
    default:
        return false;
    }
}

} // namespace duetos::net::bluetooth
