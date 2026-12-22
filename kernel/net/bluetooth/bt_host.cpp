#include "net/bluetooth/bt_host.h"

#include "arch/x86_64/timer.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "net/bluetooth/bt_host_policy.h"
#include "net/bluetooth/gatt.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hci_flow.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/hid_report_desc.h"
#include "net/bluetooth/l2cap.h"
#include "net/bluetooth/sco.h"
#include "net/bluetooth/smp.h"
#include "net/bluetooth/ssp.h"
#include "net/hci_rust/include/hci_rust.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#include "util/random.h"

namespace duetos::net::bluetooth
{

namespace
{

constexpr const char* kSubsys = "net/bluetooth/host";
// Watchdog / SMP-timer cadence when no HCI traffic arrives. The SMP
// timeout is 30 s and the command timeout 2 s, so 250 ms is ample.
constexpr u64 kHostTimerPeriodMs = 250u;
constexpr u32 kNoGamepadSlot = 0xFFFFFFFFu;
// Background scan: 30 ms of every 320 ms. A returning keyboard sends directed
// adverts for 1.28 s, so it meets several windows.
constexpr u16 kBackgroundScanInterval = 0x0200u;
constexpr u16 kBackgroundScanWindow = 0x0030u;

struct HostLink
{
    bool live;
    u16 handle;
    LeAddress peer;
    bool gatt_started;
    bool closing; // DropLink: never trusted again, only waits for its end
    u32 gamepad_slot;
    u32 code;         // pairing code last shown to the user
    u8 mouse_buttons; // last injected mask, released when the link drops
    SmpSession smp;
    GattClientSession gatt;
};

enum class ScanMode : u8
{
    Off = 0,
    Background, // passive, low duty: waits for bonded devices only
    Discovery,  // active, for the user's list of nearby devices
};

struct HostState
{
    bool attached;
    ScanMode scan_mode;              // valid while the manager is Scanning
    u64 discovery_until_ms;          // 0: no discovery
    bool auto_attempt;               // the running connection attempt is automatic,
    SmpAddress auto_bond;            // and is for this bond (SmpBond::peer)
    u64 user_waits_until_ms;         // 0: no user connect waits for an automatic attempt to end
    LeAddress user_peer;             // whom that connect is for
    BtAutoConnectPolicy autoconnect; // bonded-HID reconnect only, never unknown advertisers
    bool have_local_addr;
    u8 local_addr[6];
    char passkey_msg[96]; // LogDecimal6 checks that every prompt fits
};

constinit sync::AdaptiveMutex g_mu{};
constinit HostState g_host{};
constinit BtHciTransport g_transport{}; // the one attached controller transport
constinit HciCommandFlow g_cmd{};       // command queue + credits + lost-completion watchdog
constinit LeAclFlow g_acl{};            // LE ACL buffer credits (Number Of Completed Packets)
constinit bool g_timer_started = false;
constinit LeConnManager g_le{};
constinit L2capMux g_mux{};
constinit SmpBondStore g_smp_store{};
constinit SspManager g_ssp{};
constinit ScoManager g_sco{};
constinit BtReconnectBackoff g_backoff{};
constinit GattServerTable g_gatt_server{}; // what peers may read about us; same for every link
constinit HostLink g_links[kLeMaxConnections] = {};
constinit SmpHost g_smp_host{};

void Lock()
{
    sync::AdaptiveMutexLock(g_mu);
}

void Unlock()
{
    sync::AdaptiveMutexUnlock(g_mu);
}

u64 NowMs()
{
    return arch::TimerTicks() * (1000u / arch::kTickFrequencyHz);
}

// ---- HCI command queue (caller holds g_mu) --------------------------------

bool CmdTransportSend(void*, const u8* cmd, u32 len)
{
    return g_transport.send_cmd != nullptr && g_transport.send_cmd(g_transport.ctx, cmd, len);
}

// A command that will never complete (lost Command Complete / Status, or
// the transport refused it). Fail its waiter through the normal event
// path: a synthesized Command Status carrying an error reaches the
// LE connection manager (LE Create Connection waits on exactly that), and
// a failed buffer-size read drops the ACL flow to conservative defaults.
void CmdFailed(void*, u16 opcode)
{
    KLOG_WARN_V(kSubsys, "HCI command lost or refused, failing its waiter; opcode", opcode);
    const u8 lo = static_cast<u8>(opcode & 0xFFu);
    const u8 hi = static_cast<u8>(opcode >> 8);
    const u8 cs[6] = {kEvtCommandStatus, 4u, kHciStatusUnspecifiedError, 0u, lo, hi};
    (void)g_le.HandleEvent(cs, sizeof(cs));
    (void)g_ssp.HandleEvent(cs, sizeof(cs));
    (void)g_sco.HandleEvent(cs, sizeof(cs));
    if (opcode == HciOpcode(kOgfInformational, kOcfReadBufferSize) ||
        opcode == HciOpcode(kOgfLeController, kOcfLeReadBufferSize))
    {
        // Command Complete with an error status and zeroed return values.
        u8 cc[2u + 3u + 8u] = {kEvtCommandComplete, 3u + 8u, 0u, lo, hi, kHciStatusUnspecifiedError};
        (void)g_acl.HandleEvent(cc, sizeof(cc));
    }
}

bool QueueCommand(void*, const u8* cmd, u32 len)
{
    return g_cmd.Enqueue(cmd, len, NowMs());
}

// ---- LE ACL egress ---------------------------------------------------------

bool AclTransportSend(void*, const u8* pkt, u32 len)
{
    return g_transport.send_acl != nullptr && g_transport.send_acl(g_transport.ctx, pkt, len);
}

HostLink* LinkFor(u16 handle)
{
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (g_links[i].live && g_links[i].handle == handle)
            return &g_links[i];
    }
    return nullptr;
}

// An LE or classic ACL link that still owns `handle`.
bool HandleIsLive(u16 handle)
{
    return LinkFor(handle) != nullptr || g_ssp.HasLink(handle);
}

// L2CAP mux TX: LeAclFlow fragments the B-frame to the controller's LE
// ACL packet length and sends as buffer credits allow (queues the rest).
// Never for a handle without a link: its credits would not come back.
bool MuxTx(void*, u16 acl_handle, const u8* pdu, u32 len)
{
    return HandleIsLive(acl_handle) && g_acl.Send(acl_handle, pdu, len);
}

// ---- Scanning and automatic reconnect ----------------------------------------

const SmpBond* BondFor(const LeAddress& peer)
{
    return g_smp_store.Find(BtToSmpAddress(peer));
}

// The live link of a bonded device, or nullptr.
HostLink* LinkForBond(const SmpBond* bond)
{
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (g_links[i].live && BondFor(g_links[i].peer) == bond)
            return &g_links[i];
    }
    return nullptr;
}

// Let go of the buttons this link still holds. The device's own release does
// not arrive any more, or is not taken.
void ReleasePointers(HostLink* l)
{
    if (l->gamepad_slot != kNoGamepadSlot)
        drivers::input::GamepadDisconnect(l->gamepad_slot);
    l->gamepad_slot = kNoGamepadSlot;
    if (l->mouse_buttons != 0u)
        drivers::input::MouseInjectPacket(drivers::input::MousePacket{}); // no motion, no buttons
    l->mouse_buttons = 0u;
}

// End a link and stop trusting it now. The disconnect can take a while (g_le
// repeats one that fails), and events already under way (encryption, pairing)
// must not make the link trusted meanwhile.
void DropLink(HostLink* l, u8 reason)
{
    l->gatt_started = false;
    l->closing = true;
    (void)BtHidSetLinkAuthorized(l->handle, false); // releases held keys
    ReleasePointers(l);
    (void)g_le.Disconnect(l->handle, reason);
}

void DescribeLink(const HostLink* l, BtHostKnownDevice* d)
{
    if (l == nullptr)
        return;
    d->connected = true;
    d->handle = l->handle;
    d->code = l->code;
    if (l->closing)
        return; // no answer counts any more
    const SmpState s = l->smp.State();
    if (s == SmpState::WaitJustWorksApproval)
        d->waiting = BtHostWaiting::Approval;
    else if (s == SmpState::WaitUserConfirm)
        d->waiting = BtHostWaiting::CompareCode;
    else if (l->smp.Method() == SmpMethod::PasskeyDisplay && s != SmpState::Paired && s != SmpState::Failed)
        d->waiting = BtHostWaiting::TypeCode;
}

// Is there a trusted bond without a link that an advert could bring back?
bool ReconnectWanted()
{
    if (!g_host.autoconnect.reconnect_bonded_hid || g_le.ConnectionCount() >= kLeMaxConnections)
        return false;
    const SmpBond* linked[kLeMaxConnections] = {};
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
        linked[i] = g_links[i].live ? BondFor(g_links[i].peer) : nullptr;
    for (u32 n = 0u; const SmpBond* b = g_smp_store.At(n); ++n)
    {
        bool connected = false;
        for (const SmpBond* l : linked)
            connected = connected || l == b;
        if (!connected && BtBondTrustedForInput(b) && !g_backoff.Held(b->peer))
            return true;
    }
    return false;
}

// The user's connect that waited for an automatic attempt to end. False while
// it still has to wait.
bool StartWaitingConnect(u64 now)
{
    if (g_host.user_waits_until_ms == 0u)
        return true;
    if (g_le.Connect(g_host.user_peer, LeDefaultConnParams()))
    {
        g_host.auto_attempt = false;
        if (const SmpBond* bond = BondFor(g_host.user_peer); bond != nullptr)
            g_backoff.Succeeded(bond->peer);
    }
    else if (g_le.FindByPeer(g_host.user_peer) == nullptr && now < g_host.user_waits_until_ms)
    {
        return false; // the command queue is full: again on the next tick
    }
    g_host.user_waits_until_ms = 0u;
    return true;
}

// Bring the radio in line with what the host needs now: first a connect that
// the user waits for, then the scan. Connecting stops the scan, so this runs on
// every tick; a full command queue and a refused scan are retried that way.
void UpdateScan(u64 now)
{
    if (g_le.State() == LeManagerState::Connecting || g_le.State() == LeManagerState::Cancelling)
        return;
    if (!StartWaitingConnect(now))
        return;
    const LeManagerState state = g_le.State();
    if (state == LeManagerState::Connecting)
        return;
    const ScanMode have = (state == LeManagerState::Scanning) ? g_host.scan_mode : ScanMode::Off;
    if (g_host.discovery_until_ms != 0u && now >= g_host.discovery_until_ms)
        g_host.discovery_until_ms = 0u;
    ScanMode want = ScanMode::Off;
    if (g_host.discovery_until_ms != 0u)
        want = ScanMode::Discovery;
    else if (ReconnectWanted())
        want = ScanMode::Background;
    if (want == have && (want != ScanMode::Off || !g_le.ScanStopDue()))
        return;
    bool started = false;
    if (want == ScanMode::Off)
        (void)g_le.StopScan();
    else if (want == ScanMode::Discovery)
        started = g_le.StartScan(/*active=*/true, 0x0060u, 0x0030u, /*filter_duplicates=*/true);
    else // every advert counts: one that arrives during a back-off must not hide the next
        started = g_le.StartScan(/*active=*/false, kBackgroundScanInterval, kBackgroundScanWindow,
                                 /*filter_duplicates=*/false);
    if (started)
        g_host.scan_mode = want;
}

// ---- Logging helpers ---------------------------------------------------------

template <u32 N> void LogDecimal6(const char (&prefix)[N], u32 value)
{
    // "<prefix>NNNNNN": the user has to read / type it, so decimal.
    static_assert(N + 6u <= sizeof(g_host.passkey_msg), "the code would overwrite the end of the prompt");
    constexpr u32 n = N - 1u;
    for (u32 i = 0u; i < n; ++i)
        g_host.passkey_msg[i] = prefix[i];
    u32 v = value % 1000000u;
    for (int d = 5; d >= 0; --d)
    {
        g_host.passkey_msg[n + static_cast<u32>(d)] = static_cast<char>('0' + v % 10u);
        v /= 10u;
    }
    g_host.passkey_msg[n + 6u] = '\0';
    KLOG_INFO(kSubsys, g_host.passkey_msg);
}

// ---- SMP host callbacks (run under g_mu) ------------------------------------

bool SmpSend(void*, u16 handle, const u8* pdu, u32 len)
{
    return len <= 0xFFFFu && g_mux.SendFixedSdu(handle, kL2capCidSmp, pdu, static_cast<u16>(len));
}

bool SmpStartEncryption(void*, u16 handle, const u8 ltk[16], u16 ediv, const u8 rand[8])
{
    return g_le.StartEncryption(handle, ltk, ediv, rand);
}

void SmpRandom(void*, u8* buf, u32 len)
{
    core::RandomFillBytes(buf, len);
}

void SmpNumericComparison(void*, u16 handle, u32 value)
{
    LogDecimal6("confirm pairing code matches the device (`bt confirm <handle> yes|no`): ", value);
    KLOG_INFO_V(kSubsys, "pairing code is for handle", handle);
    if (HostLink* l = LinkFor(handle); l != nullptr)
        l->code = value;
}

void SmpApproveJustWorks(void*, u16 handle)
{
    // Just Works cannot tell this peer from an attacker next to it; only
    // the user, who knows what they just switched into pairing mode, can.
    KLOG_WARN_V(kSubsys,
                "unauthenticated (Just Works) pairing requested; approve with `bt confirm <handle> yes`, "
                "handle",
                handle);
}

void SmpDisplayPasskey(void*, u16 handle, u32 passkey)
{
    if (HostLink* l = LinkFor(handle); l != nullptr)
        l->code = passkey;
    LogDecimal6("type this passkey on the keyboard, then Enter: ", passkey);
}

bool GattTx(void*, u16 acl, const u8* pdu, u32 len)
{
    return len <= 0xFFFFu && g_mux.SendFixedSdu(acl, kL2capCidAtt, pdu, static_cast<u16>(len));
}

void SmpComplete(void*, u16 handle, u8 status, const SmpBond* bond)
{
    HostLink* l = LinkFor(handle);
    if (l == nullptr || l->closing)
        return;
    if (status == kSmpErrLocalBondConflict)
    {
        KLOG_WARN_V(kSubsys, "bond conflict: weaker re-pair of a bonded identity refused, disconnecting", handle);
        DropLink(l, kHciReasonAuthFailure);
        return;
    }
    if (status != 0u)
    {
        KLOG_WARN_V(kSubsys, "LE pairing / encryption failed, reason", status);
        if (status == kSmpErrLocalEncryptionFailed && BondFor(l->peer) != nullptr)
            KLOG_WARN(kSubsys, "a bonded device did not accept the stored key; if it was reset or paired elsewhere, "
                               "run `bt forget <address>`, then `bt connect <address>`");
        DropLink(l, kHciReasonAuthFailure);
        return;
    }
    if (!BtBondTrustedForInput(bond))
    {
        // Encrypted but neither MITM-authenticated nor user-approved: an
        // input device on this link could type into the system.
        KLOG_WARN_V(kSubsys, "LE link not authenticated or approved, refusing input device", handle);
        DropLink(l, kHciReasonAuthFailure);
        return;
    }
    if (!BtHidSetLinkAuthorized(handle, true))
    {
        KLOG_WARN_V(kSubsys, "HID authorization table full, disconnecting", handle);
        DropLink(l, kHciReasonRemoteUserTerminated);
        return;
    }
    KLOG_INFO_V(kSubsys, "LE link encrypted and trusted, handle", handle);
    if (const SmpBond* stored = BondFor(l->peer); stored != nullptr)
        g_backoff.Succeeded(stored->peer);
    if (l->gatt_started)
        return;
    l->gatt_started = true;
    l->gatt.Reset(handle);
    l->gatt.SetTxCallback(GattTx, nullptr);
    // ATT_MTU 23: every ATT PDU fits one 27-byte LE ACL buffer; the
    // Report Map is read with Read Blob instead.
    if (!l->gatt.StartDiscovery(23u))
        KLOG_WARN_V(kSubsys, "GATT discovery failed to start, handle", handle);
}

// ---- L2CAP fixed channels (run under g_mu) ----------------------------------

// GAP (name, appearance) and GATT services. Public, read-only, no CCCD: a
// request can neither change anything nor learn more than our adverts would say.
void BuildGattServer()
{
    static constexpr u8 kName[] = {'D', 'u', 'e', 't', 'O', 'S'};
    static constexpr u8 kAppearanceComputer[] = {0x80u, 0x00u};
    u16 decl = 0u;
    u16 value = 0u;
    g_gatt_server.Clear();
    // ATT_MTU is per bearer and our client side uses 23 on it.
    g_gatt_server.SetMtu(kAttDefaultMtu);
    const bool ok =
        g_gatt_server.AddPrimaryService16(kGattUuidGenericAccess, &decl) &&
        g_gatt_server.AddCharacteristic16(kGattPropRead, kGattUuidDeviceName, kGattPermRead, kName, sizeof(kName),
                                          &decl, &value) &&
        g_gatt_server.AddCharacteristic16(kGattPropRead, kGattUuidAppearance, kGattPermRead, kAppearanceComputer,
                                          sizeof(kAppearanceComputer), &decl, &value) &&
        g_gatt_server.AddPrimaryService16(kGattUuidGenericAttribute, &decl);
    if (!ok)
        KLOG_WARN(kSubsys, "GATT server table incomplete");
}

// Every ATT request opcode (Vol 3 Part F 3.4.8), also those the server table
// only answers with Request Not Supported. Commands, responses, notifications
// and confirmations are not requests and get no reply.
bool IsAttRequest(u8 opcode)
{
    switch (opcode)
    {
    case kAttOpExchangeMtuReq:
    case kAttOpFindInfoReq:
    case 0x06u: // Find By Type Value
    case kAttOpReadByTypeReq:
    case kAttOpReadReq:
    case kAttOpReadBlobReq:
    case 0x0Eu: // Read Multiple
    case kAttOpReadByGroupTypeReq:
    case kAttOpWriteReq:
    case 0x16u: // Prepare Write
    case 0x18u: // Execute Write
    case 0x20u: // Read Multiple Variable Length
        return true;
    default:
        return false;
    }
}

void AttRx(void*, u16 acl, u16, u16, const u8* sdu, u32 len)
{
    HostLink* l = LinkFor(acl);
    if (l == nullptr || sdu == nullptr || len == 0u)
        return;
    if (IsAttRequest(sdu[0]))
    {
        // Answer at any time, also before encryption: a peer whose request
        // stays open for 30 s sends nothing more, key reports included
        // (Vol 3 Part F 3.3.3).
        u8 rsp[kAttDefaultMtu];
        u32 rsp_len = 0u;
        if (g_gatt_server.HandleAttRequest(sdu, len, rsp, sizeof(rsp), &rsp_len) && rsp_len > 0u)
            (void)GattTx(nullptr, acl, rsp, rsp_len);
        return;
    }
    // Our own client only runs once the link is encrypted (GATT started then).
    if (l->gatt_started)
        (void)l->gatt.HandleAttPdu(sdu, len);
}

void SmpRx(void*, u16 acl, u16, u16, const u8* sdu, u32 len)
{
    HostLink* l = LinkFor(acl);
    if (l != nullptr && !l->closing)
        (void)l->smp.HandlePdu(sdu, len);
}

// A peripheral asks for slower, power-saving link settings once it is set up.
bool ConnParamUpdate(void*, u16 acl, const L2capConnParamUpdateReq& r)
{
    return LinkFor(acl) != nullptr && g_le.UpdateConnection(acl, r.interval_min, r.interval_max, r.latency, r.timeout);
}

// ---- HID sinks (run under g_mu, HID lock already released) ------------------

void PointerSink(void*, u16 acl, const HidMouseInput& m)
{
    if (m.absolute)
        return; // digitizer-style absolute pointers are not mapped yet
    drivers::input::MousePacket p{};
    p.dx = m.dx;
    p.dy = m.dy;
    p.dz = m.has_wheel ? m.wheel : 0;
    p.buttons = static_cast<u8>(m.buttons & 0x1Fu);
    if (HostLink* l = LinkFor(acl); l != nullptr)
        l->mouse_buttons = p.buttons;
    drivers::input::MouseInjectPacket(p);
}

void GamepadSink(void*, u16 acl, const u8* report, u32 len)
{
    HostLink* l = LinkFor(acl);
    if (l == nullptr)
        return;
    if (l->gamepad_slot == kNoGamepadSlot)
    {
        drivers::input::HidGamepadLayout layout{};
        if (!BtHidGetGamepadLayout(acl, &layout))
            return;
        l->gamepad_slot = drivers::input::GamepadConnect(&layout);
        if (l->gamepad_slot == kNoGamepadSlot)
            return; // all gamepad slots in use
    }
    drivers::input::GamepadInjectReport(l->gamepad_slot, report, len);
}

// ---- LE connection manager listener (run under g_mu) ------------------------

void OnAdv(void*, const LeScanResult& r)
{
    // Reconnect bonded, trusted HID devices only; new devices need an
    // explicit BtHostConnect from the user.
    if (!BtShouldAutoConnect(g_host.autoconnect, r, g_smp_store))
        return;
    if (g_le.State() == LeManagerState::Connecting || g_le.State() == LeManagerState::Cancelling ||
        g_host.user_waits_until_ms != 0u)
        return;
    if (g_le.FindByPeer(r.addr) != nullptr || g_le.ConnectionCount() >= kLeMaxConnections)
        return;
    const SmpBond* bond = BondFor(r.addr);
    if (bond == nullptr || g_backoff.Blocked(bond->peer, NowMs()))
        return;
    if (g_le.Connect(r.addr, LeDefaultConnParams(), kLeAutoConnectTimeoutMs))
    {
        g_host.auto_attempt = true;
        g_host.auto_bond = bond->peer;
        KLOG_INFO(kSubsys, "connecting to HID advertiser");
    }
}

void OnConnected(void*, const LeConnection& c)
{
    // The automatic attempt that a waiting user connect tried to cancel may be
    // for the same device: then this is the link the user asked for.
    const SmpBond* bond = BondFor(c.peer);
    if (g_host.user_waits_until_ms != 0u && (BtSameAddress(BtToSmpAddress(c.peer), BtToSmpAddress(g_host.user_peer)) ||
                                             (bond != nullptr && bond == BondFor(g_host.user_peer))))
    {
        g_host.user_waits_until_ms = 0u;
        g_host.auto_attempt = false;
    }
    // `bt forget` came too late to stop the attempt. Only the user pairs.
    const bool withdrawn = g_host.auto_attempt && bond == nullptr;
    g_host.auto_attempt = false;
    HostLink* l = nullptr;
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (!g_links[i].live)
        {
            l = &g_links[i];
            break;
        }
    }
    if (l == nullptr || c.role != 0u)
    {
        (void)g_le.Disconnect(c.handle, kHciReasonRemoteUserTerminated);
        return;
    }
    l->live = true;
    l->handle = c.handle;
    l->peer = c.peer;
    l->gatt_started = false;
    l->closing = false;
    l->gamepad_slot = kNoGamepadSlot;
    l->mouse_buttons = 0u;
    l->code = 0u;
    SmpAddress local{};
    local.type = 0u; // public: LE Create Connection uses the public address
    for (u32 i = 0u; i < 6u; ++i)
        local.addr[i] = g_host.local_addr[i];
    // SmpSession refuses to start pairing without a random source, whichever side asks for it. A bonded peer still
    // reconnects: that needs only the stored key.
    g_smp_host.random = core::RandomIsSeeded() ? SmpRandom : nullptr;
    if (g_smp_host.random == nullptr)
        KLOG_WARN(kSubsys, "no secure random source, pairing refused");
    l->smp.Init(c.handle, local, BtToSmpAddress(c.peer), SmpDefaultPolicy(), &g_smp_host, &g_smp_store);
    l->smp.Tick(NowMs()); // start the session's clock before its first PDU
    KLOG_INFO_V(kSubsys, "LE connected, handle", c.handle);
    if (withdrawn)
    {
        DropLink(l, kHciReasonRemoteUserTerminated);
        return;
    }
    if (!g_host.have_local_addr || !l->smp.StartSecurity())
    {
        KLOG_WARN_V(kSubsys, "cannot start LE security, disconnecting", c.handle);
        DropLink(l, kHciReasonAuthFailure);
    }
}

void OnConnectFailed(void*, u8 status)
{
    KLOG_INFO_V(kSubsys, "LE connect failed, status", status);
    if (g_host.auto_attempt)
        g_backoff.Failed(g_host.auto_bond, NowMs());
    g_host.auto_attempt = false;
}

void OnDisconnected(void*, u16 handle, u8 reason)
{
    HostLink* l = LinkFor(handle);
    if (l != nullptr)
    {
        ReleasePointers(l);
        // gatt_started: the link got as far as trusted and stayed so. If not,
        // this may be someone else using a bonded address.
        const SmpBond* bond = l->gatt_started ? nullptr : BondFor(l->peer);
        if (bond != nullptr)
            g_backoff.Failed(bond->peer, NowMs());
        l->live = false;
        l->gatt_started = false;
    }
    BtHidUnregister(handle);
    g_mux.DropAclConnection(handle);
    g_acl.OnDisconnect(handle); // the controller flushed this handle's packets
    KLOG_INFO_V(kSubsys, "LE disconnected, reason", reason);
}

void OnEncryption(void*, u16 handle, u8 status, bool enabled)
{
    HostLink* l = LinkFor(handle);
    if (l == nullptr || l->closing)
        return;
    const bool was_trusted = (l->smp.State() == SmpState::Paired || l->gatt_started);
    l->smp.OnEncryptionChanged(status, enabled);
    if ((status != 0u || !enabled) && was_trusted)
    {
        // Fail closed immediately on encryption disable or failed key refresh
        // (gm:s28:00): stop ATT/GATT, revoke HID authorization, and tear down
        // the link even if SMP was no longer waiting for encryption.
        l->gatt_started = false;
        (void)BtHidSetLinkAuthorized(handle, false);
        if (l->smp.State() != SmpState::Failed)
            DropLink(l, kHciReasonAuthFailure);
    }
}

// ---- Classic SSP / SCO callbacks (run under g_mu) ---------------------------

void SspDisplay(void*, const u8*, u32 passkey)
{
    LogDecimal6("classic: type this passkey on the keyboard, then Enter: ", passkey);
}

// Numeric Comparison (Vol 3 Part C 5.2.2.6): both sides show the same six
// digits and the user answers `bt confirm <handle> yes|no` -- the same flow
// as LE (SmpNumericComparison) and classic Just Works. No answer -> the
// controller's pairing timeout fails the pairing (fail closed).
void SspConfirm(void*, const u8*, u16 handle, u32 value)
{
    if (handle == 0xFFFFu)
    {
        KLOG_WARN(kSubsys, "classic: numeric comparison from an untracked link; cannot be confirmed, it will "
                           "time out");
        return;
    }
    LogDecimal6("classic: confirm pairing code matches the device (`bt confirm <handle> yes|no`): ", value);
    KLOG_INFO_V(kSubsys, "classic: pairing code is for handle", handle);
}

void SspApproveJustWorks(void*, const u8*, u16 handle)
{
    // Same rule as LE (SmpApproveJustWorks): only the user can tell this
    // peer from an attacker next to it. No answer -> the controller's
    // pairing timeout fails the pairing (fail closed).
    if (handle == 0xFFFFu)
    {
        KLOG_WARN(kSubsys, "classic: unauthenticated (Just Works) pairing from an untracked link; cannot be "
                           "approved, it will time out");
        return;
    }
    KLOG_WARN_V(kSubsys,
                "classic: unauthenticated (Just Works) pairing requested; approve with `bt confirm <handle> yes`, "
                "handle",
                handle);
}

// BR/EDR Connection Complete (Vol 4 Part E 7.7.3): Status, Connection_Handle,
// BD_ADDR, Link_Type, Encryption_Enabled. Tracking classic ACL handles lets
// `bt confirm <handle>` answer classic SSP approvals.
constexpr u8 kEvtBrEdrConnectionComplete = 0x03u;

void TrackClassicLink(const u8* evt, u32 len)
{
    if (evt[0] == kEvtBrEdrConnectionComplete)
    {
        const u32 plen = evt[1];
        if (plen > len - 2u)
            return;
        const u8* p = evt + 2;
        if (plen >= 11u && p[0] == 0u && p[9] == kLinkTypeAcl)
            g_ssp.OnClassicConnected(static_cast<u16>((p[1] | (p[2] << 8)) & 0x0FFF), p + 3);
        return;
    }
    if (evt[0] != kEvtDisconnectionComplete)
        return;
    // Untrusted controller bytes: the Rust walker owns the bounds checks.
    ::duetos::net::hci_rust::DuetosHciDisconnectionComplete dc{};
    if (::duetos::net::hci_rust::duetos_hci_parse_disconnection_complete(evt, len, &dc) && dc.ok != 0 &&
        dc.status == 0u)
    {
        const u16 handle = static_cast<u16>(dc.connection_handle & 0x0FFFu);
        if (!g_ssp.HasLink(handle))
            return; // LE: OnDisconnected; SCO: ScoManager
        g_ssp.OnClassicDisconnected(handle);
        g_mux.DropAclConnection(handle);
        g_acl.OnDisconnect(handle); // the controller flushed this handle's packets
    }
}

void SspOutcomeLog(void*, const u8*, u16, SspOutcome o, u8 status)
{
    switch (o)
    {
    case SspOutcome::Paired:
        KLOG_INFO(kSubsys, "classic pairing complete");
        break;
    case SspOutcome::Encrypted:
        KLOG_INFO(kSubsys, "classic link encrypted");
        break;
    case SspOutcome::BondConflict:
        KLOG_WARN(kSubsys, "classic bond conflict: re-pair of a bonded device refused");
        break;
    case SspOutcome::RejectedKey:
        KLOG_WARN(kSubsys, "classic link key refused by policy (debug / legacy / weak)");
        break;
    case SspOutcome::WeakEncryption:
        KLOG_WARN(kSubsys, "classic encryption key too short, disconnecting");
        break;
    default:
        KLOG_WARN_V(kSubsys, "classic pairing failed, status", status);
        break;
    }
}

// ---- Transport hooks ---------------------------------------------------------

void TickSessions()
{
    const u64 now = NowMs();
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        HostLink& l = g_links[i];
        if (l.live && !l.closing)
            l.smp.Tick(now);
    }
    g_le.Tick(now);
}

void HandleCommandFlow(const u8* evt, u32 len, u64 now)
{
    (void)g_cmd.HandleEvent(evt, len, now);
    (void)g_acl.HandleEvent(evt, len);
    if (len >= 5u && evt[0] == kEvtCommandComplete)
    {
        HciCommandComplete cc{};
        HciReadBdAddr a{};
        if (HciParseCommandComplete(evt, len, &cc) &&
            cc.command_opcode == HciOpcode(kOgfInformational, kOcfReadBdAddr) &&
            HciParseReadBdAddr(cc.return_parameters, cc.return_parameters_size, &a) && a.status == 0u)
        {
            for (u32 i = 0u; i < 6u; ++i)
                g_host.local_addr[i] = a.bd_addr[i];
            if (!g_host.have_local_addr)
                KLOG_INFO_S(kSubsys, "controller BD_ADDR read over transport", "transport",
                            g_transport.name != nullptr ? g_transport.name : "?");
            g_host.have_local_addr = true;
        }
    }
}

void EventHook(void*, const u8* evt, u32 len)
{
    if (evt == nullptr || len < 2u)
        return;
    Lock();
    if (!g_host.attached)
    {
        Unlock();
        return;
    }
    const u64 now = NowMs();
    TickSessions(); // first: SMP stamps activity with the session clock
    HandleCommandFlow(evt, len, now);
    (void)g_le.HandleEvent(evt, len);
    TrackClassicLink(evt, len);
    (void)g_ssp.HandleEvent(evt, len);
    (void)g_sco.HandleEvent(evt, len);
    UpdateScan(now);
    g_cmd.Tick(now);
    Unlock();
}

void AclIngress(void*, u16 acl_handle, const u8* pdu, u32 len)
{
    Lock();
    if (!g_host.attached)
    {
        Unlock();
        return;
    }
    TickSessions();
    // Events and ACL data reach us on different paths, so data can still arrive
    // after its Disconnection Complete. Answering it would spend controller
    // buffers on a handle that never reports them completed.
    if (!HandleIsLive(acl_handle))
    {
        KLOG_DEBUG_V(kSubsys, "ACL data without a link dropped, handle", acl_handle);
    }
    else
    {
        // CID 0x0001 is the BR/EDR signalling channel; LE signals on CID 0x0005
        // (Vol 3 Part A 2.1). Answering it on an LE link only helps a flooder.
        const bool classic_signalling = pdu != nullptr && len >= 4u && pdu[2] == kL2capCidSignaling && pdu[3] == 0u;
        if (!classic_signalling || LinkFor(acl_handle) == nullptr)
            (void)g_mux.HandleRxPdu(acl_handle, pdu, len);
    }
    g_cmd.Tick(NowMs());
    Unlock();
}

// Drives the SMP 30 s transaction timer (Core Vol 3 Part H 3.4), the LE
// connection-attempt deadline and the HCI command watchdog even when the
// controller is silent -- exactly the case these timers exist for.
void HostTimerEntry(void*)
{
    for (;;)
    {
        sched::SchedSleepTicks(kHostTimerPeriodMs * arch::kTickFrequencyHz / 1000u);
        Lock();
        if (g_host.attached)
        {
            TickSessions();
            UpdateScan(NowMs());
            g_cmd.Tick(NowMs());
        }
        Unlock();
    }
}

} // namespace

bool BtHostAttach(const BtHciTransport& transport)
{
    if (transport.send_cmd == nullptr || transport.send_acl == nullptr || transport.set_rx_sinks == nullptr)
        return false;
    Lock();
    if (g_host.attached)
    {
        // One controller at a time: a re-probe of the same transport is a
        // no-op; a second controller is refused instead of silently taking
        // over the bonds and links of the first.
        const bool same = g_transport.send_cmd == transport.send_cmd && g_transport.ctx == transport.ctx;
        const char* holder = g_transport.name;
        Unlock();
        if (!same)
            KLOG_WARN_S(kSubsys, "second HCI transport refused; host already attached", "transport",
                        holder != nullptr ? holder : "?");
        return same;
    }
    g_transport = transport;
    g_host = {};
    g_host.autoconnect = BtDefaultAutoConnectPolicy();
    g_cmd.Init(CmdTransportSend, CmdFailed, nullptr, kHciCmdTimeoutMs);
    g_acl.Init(AclTransportSend, nullptr);
    g_smp_store.Clear();
    g_backoff.Clear();
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        g_links[i].live = false;
        g_links[i].gatt_started = false;
        g_links[i].gamepad_slot = kNoGamepadSlot;
    }

    g_smp_host = {};
    g_smp_host.send_pdu = SmpSend;
    g_smp_host.start_encryption = SmpStartEncryption;
    g_smp_host.random = nullptr; // set on connect, once the pool is known to be seeded
    g_smp_host.numeric_comparison = SmpNumericComparison;
    g_smp_host.display_passkey = SmpDisplayPasskey;
    g_smp_host.request_passkey = nullptr; // no input UI: refuse "we type" passkey pairing
    g_smp_host.approve_just_works = SmpApproveJustWorks;
    g_smp_host.complete = SmpComplete;

    BuildGattServer();
    g_mux.Reset();
    g_mux.SetTxCallback(MuxTx, nullptr);
    g_mux.SetConnParamCallback(ConnParamUpdate, nullptr);
    (void)g_mux.RegisterFixedHandler(kL2capCidAtt, AttRx, nullptr);
    (void)g_mux.RegisterFixedHandler(kL2capCidSmp, SmpRx, nullptr);

    g_le.Reset();
    g_le.SetCommandSink(QueueCommand, nullptr);
    LeConnListener l{};
    l.on_adv = OnAdv;
    l.on_connected = OnConnected;
    l.on_connect_failed = OnConnectFailed;
    l.on_disconnected = OnDisconnected;
    l.on_encryption = OnEncryption;
    g_le.SetListener(l);

    SspHost sh{};
    sh.send_cmd = QueueCommand;
    sh.confirm = SspConfirm;                     // Numeric Comparison: 6 digits shown, `bt confirm <handle> yes|no`
    sh.approve_just_works = SspApproveJustWorks; // Just Works only on `bt confirm <handle> yes`
    sh.display_passkey = SspDisplay;
    sh.request_passkey = nullptr;
    sh.outcome = SspOutcomeLog;
    g_ssp.Init(sh, SspDefaultPolicy());

    ScoHost ch{};
    ch.send_cmd = QueueCommand;
    ch.accept = nullptr; // no isochronous audio path: reject incoming SCO
    g_sco.Init(ch, ScoDefaultParams());

    // Start every adapter incarnation with a fresh generation and zero
    // inherited HID connections or link authorizations (db:s17:00), while
    // keeping any transport ACL egress sink registered during bring-up.
    BtHidResetAll(/*clear_acl_sink=*/false);
    BtHidInit();
    BtHidSetPointerSink(PointerSink, nullptr);
    BtHidSetGamepadSink(GamepadSink, nullptr);
    // Before any link exists: input flows only from links SmpComplete
    // authorized (authenticated or user-approved bond).
    BtHidSetRequireAuthorizedInput(true);
    g_host.attached = true;
    Unlock();

    // Install RX sinks outside g_mu so transport upcall locks (e.g. btusb
    // g_upcall_mutex) always order strictly before g_mu, and before any
    // command is queued so the first Command Complete is routed.
    transport.set_rx_sinks(transport.ctx, EventHook, AclIngress);

    Lock();
    if (!g_host.attached || g_transport.send_cmd != transport.send_cmd || g_transport.ctx != transport.ctx)
    {
        Unlock();
        if (transport.set_rx_sinks != nullptr)
            transport.set_rx_sinks(transport.ctx, nullptr, nullptr);
        return false;
    }

    u8 cmd[8];
    u32 n = HciBuildCmdWithParams(cmd, sizeof(cmd), kOgfInformational, kOcfReadBdAddr, nullptr, 0u);
    bool ok = QueueCommand(nullptr, cmd, n);
    // ACL buffer sizes before any link exists: LE first-class buffers, and
    // the shared BR/EDR pool LE falls back to when it reports none.
    n = HciBuildCmdWithParams(cmd, sizeof(cmd), kOgfInformational, kOcfReadBufferSize, nullptr, 0u);
    ok = QueueCommand(nullptr, cmd, n) && ok;
    n = HciBuildCmdWithParams(cmd, sizeof(cmd), kOgfLeController, kOcfLeReadBufferSize, nullptr, 0u);
    ok = QueueCommand(nullptr, cmd, n) && ok;
    ok = g_le.ConfigureController() && ok;
    ok = g_ssp.ConfigureController() && ok;
    // No scan yet: the bond store is empty, so no advert could connect anything.
    const bool start_timer = !g_timer_started;
    g_timer_started = true;
    Unlock();
    if (start_timer && sched::SchedCreate(HostTimerEntry, nullptr, "bt-host-timer") == nullptr)
        KLOG_WARN(kSubsys, "timer task not started: SMP / HCI timeouts only advance on HCI traffic");
    KLOG_INFO(kSubsys, ok ? "attached, waiting for `bt connect`" : "attached with command errors");
    return ok;
}

void BtHostDetach(const BtHciTransport& transport)
{
    Lock();
    if (!g_host.attached || g_transport.send_cmd != transport.send_cmd || g_transport.ctx != transport.ctx)
    {
        Unlock();
        return;
    }
    for (u32 i = 0u; i < kLeMaxConnections; ++i)
    {
        if (g_links[i].live)
            OnDisconnected(nullptr, g_links[i].handle, kHciReasonRemoteUserTerminated);
    }
    g_le.Reset();
    g_mux.Reset();
    g_cmd.Init(CmdTransportSend, CmdFailed, nullptr, kHciCmdTimeoutMs);
    g_acl.Init(AclTransportSend, nullptr);
    g_smp_store.Clear();
    SspHost empty_ssp{};
    g_ssp.Init(empty_ssp, SspDefaultPolicy());
    ScoHost empty_sco{};
    g_sco.Init(empty_sco, ScoDefaultParams());
    BtHidResetAll();
    g_host.attached = false; // stops HostTimerEntry ticking
    g_host.have_local_addr = false;
    g_transport = {}; // CmdTransportSend / AclTransportSend now refuse
    Unlock();
    if (transport.set_rx_sinks != nullptr)
        transport.set_rx_sinks(transport.ctx, nullptr, nullptr);
    KLOG_INFO_S(kSubsys, "detached", "transport", transport.name != nullptr ? transport.name : "?");
}

bool BtHostStartDiscovery()
{
    Lock();
    const bool ok = g_host.attached;
    if (ok)
    {
        const u64 now = NowMs();
        g_le.ClearScanResults();
        g_host.scan_mode = ScanMode::Off; // restart a running scan: its duplicate filter hides known devices
        g_host.discovery_until_ms = now + kBtHostDiscoveryMs;
        UpdateScan(now);
    }
    Unlock();
    return ok;
}

u32 BtHostScanSnapshot(BtHostNearbyDevice* out, u32 cap)
{
    if (out == nullptr)
        return 0u;
    Lock();
    u32 n = 0u;
    while (g_host.attached && n < cap)
    {
        const LeScanResult* r = g_le.ScanResultAt(n);
        if (r == nullptr)
            break;
        BtHostNearbyDevice& d = out[n++];
        d = {};
        d.addr = r->addr;
        for (u32 i = 0u; i < r->ad.name_len && i < kLeMaxNameBytes; ++i)
            d.name[i] = r->ad.name[i];
        d.rssi = r->rssi;
        d.input_device = BtIsHidAdvertiser(*r);
        d.connectable = r->connectable;
        const SmpBond* bond = BondFor(r->addr);
        d.bonded = bond != nullptr;
        d.connected = g_le.FindByPeer(r->addr) != nullptr || (bond != nullptr && LinkForBond(bond) != nullptr);
    }
    Unlock();
    return n;
}

u32 BtHostKnownSnapshot(BtHostKnownDevice* out, u32 cap)
{
    if (out == nullptr)
        return 0u;
    Lock();
    u32 n = 0u;
    for (u32 i = 0u; g_host.attached && n < cap; ++i)
    {
        const SmpBond* b = g_smp_store.At(i);
        if (b == nullptr)
            break;
        BtHostKnownDevice& d = out[n++];
        d = {};
        d.addr.type = b->peer.type;
        for (u32 k = 0u; k < 6u; ++k)
            d.addr.addr[k] = b->peer.addr[k];
        d.bonded = true;
        DescribeLink(LinkForBond(b), &d);
    }
    for (u32 i = 0u; g_host.attached && i < kLeMaxConnections && n < cap; ++i)
    {
        if (!g_links[i].live || BondFor(g_links[i].peer) != nullptr)
            continue;
        BtHostKnownDevice& d = out[n++];
        d = {};
        d.addr = g_links[i].peer;
        DescribeLink(&g_links[i], &d);
    }
    Unlock();
    return n;
}

bool BtHostConnect(const LeAddress& peer)
{
    Lock();
    TickSessions(); // the attempt's deadline counts from now
    bool ok = false;
    if (g_host.attached && g_host.user_waits_until_ms == 0u && g_host.auto_attempt)
    {
        // Whoever sends adverts with a bonded address starts such attempts, so
        // they must not keep the user out. The controller runs one at a time.
        ok = g_le.FindByPeer(peer) == nullptr;
        if (ok)
        {
            g_host.user_peer = peer;
            g_host.user_waits_until_ms = NowMs() + kLeUserConnectTimeoutMs;
            (void)g_le.CancelConnect(); // queue full: the attempt's own deadline does it
        }
    }
    else if (g_host.attached && g_host.user_waits_until_ms == 0u)
    {
        ok = g_le.Connect(peer, LeDefaultConnParams());
        if (const SmpBond* bond = ok ? BondFor(peer) : nullptr; bond != nullptr)
            g_backoff.Succeeded(bond->peer); // wanted again after a disconnect
    }
    Unlock();
    return ok;
}

bool BtHostDisconnect(u16 handle)
{
    Lock();
    HostLink* l = g_host.attached ? LinkFor(handle) : nullptr;
    if (l != nullptr)
    {
        if (const SmpBond* bond = BondFor(l->peer); bond != nullptr)
            g_backoff.Hold(bond->peer); // it would be back with its next advert
        DropLink(l, kHciReasonRemoteUserTerminated);
    }
    // A link we refused to use has no HostLink.
    const bool ok = l != nullptr || (g_host.attached && g_le.Disconnect(handle, kHciReasonRemoteUserTerminated));
    Unlock();
    return ok;
}

bool BtHostForget(const LeAddress& peer)
{
    Lock();
    bool removed = false;
    const SmpBond* bond = g_host.attached ? BondFor(peer) : nullptr;
    if (bond != nullptr)
    {
        // Links first: a link under a private address is only known to be this
        // device while the bond exists.
        for (u32 i = 0u; i < kLeMaxConnections; ++i)
        {
            HostLink& l = g_links[i];
            if (!l.live || BondFor(l.peer) != bond)
                continue;
            DropLink(&l, kHciReasonRemoteUserTerminated);
        }
        const SmpAddress stored = bond->peer;
        if (g_host.auto_attempt && BtSameAddress(g_host.auto_bond, stored))
            (void)g_le.CancelConnect();
        g_backoff.Succeeded(stored); // no bond, nothing to hold back
        removed = g_smp_store.Remove(stored);
    }
    if (g_host.attached && peer.type == 0u) // classic addresses are public
        removed = g_ssp.Forget(peer.addr) || removed;
    if (g_host.attached)
        UpdateScan(NowMs());
    Unlock();
    return removed;
}

void BtHostSetAutoConnectHid(bool on)
{
    Lock();
    g_host.autoconnect.reconnect_bonded_hid = on;
    if (g_host.attached)
        UpdateScan(NowMs());
    Unlock();
}

bool BtHostConfirm(u16 handle, bool accept)
{
    Lock();
    TickSessions();
    HostLink* l = LinkFor(handle);
    // LE link first; otherwise a classic SSP approval on that ACL handle.
    const bool ok =
        (l != nullptr) ? !l->closing && l->smp.UserConfirm(accept) : g_ssp.UserConfirmHandle(handle, accept);
    g_cmd.Tick(NowMs());
    Unlock();
    return ok;
}

bool BtHostPasskey(u16 handle, u32 passkey)
{
    Lock();
    TickSessions();
    HostLink* l = LinkFor(handle);
    const bool ok = l != nullptr && !l->closing && l->smp.UserPasskey(passkey);
    g_cmd.Tick(NowMs());
    Unlock();
    return ok;
}

void BtHostAllowRepair(bool allow)
{
    Lock();
    g_smp_store.SetAllowRepair(allow);
    SspPolicy p = g_ssp.Policy();
    p.allow_repair = allow;
    g_ssp.SetPolicy(p);
    Unlock();
}

BtHostStats BtHostStatsRead()
{
    Lock();
    BtHostStats s{};
    s.attached = g_host.attached;
    s.le_links = g_le.ConnectionCount();
    s.smp_bonds = g_smp_store.Count();
    s.ssp_bonds = g_ssp.BondCount();
    s.bond_conflicts = g_smp_store.Conflicts() + g_ssp.Conflicts();
    const HciCmdFlowStats cs = g_cmd.Stats();
    s.hci_cmds_queued = cs.queued;
    s.hci_cmds_dropped = cs.dropped + cs.send_failed;
    s.hci_cmd_timeouts = cs.timeouts;
    s.hci_cmd_credits = g_cmd.Credits();
    const LeAclFlowStats as = g_acl.Stats();
    s.acl_configured = g_acl.Configured();
    s.acl_fragment_bytes = g_acl.FragmentBytes();
    s.acl_credits_free = g_acl.FreeCredits();
    s.acl_credits_total = g_acl.TotalCredits();
    s.acl_packets_sent = as.packets_sent;
    s.acl_packets_waited = as.packets_queued;
    s.acl_pdus_rejected = as.pdus_rejected;
    s.malformed_events = g_le.MalformedEvents();
    Unlock();
    return s;
}

} // namespace duetos::net::bluetooth
