#include "net/drsh/drsh.h"
#include "net/drsh/drsh_desktop_wire.h"
#include "net/drsh/drsh_internal.h"

#include "arch/x86_64/serial.h"
#include "crypto/spake2plus.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "security/event_ring.h"
#include "time/timekeeper.h"
#include "util/random.h"

/*
 * DRSH — service orchestration.
 *
 * Owns the singleton DrshGlobal, the listener socket, and the server
 * task. `DrshServerStart` opens the listener and spawns the task;
 * accepted sockets are handed to bounded per-session worker tasks.
 * `DrshServerStop` flips the listener flag and each worker's stop flag;
 * bounded receive polling then lets every worker tear down cleanly.
 *
 * Accept loop discipline: SocketAcceptNonblocking probes either the
 * loopback accept queue or the TCP listener's established-child queue. We
 * sleep one tick between empty probes so `DrshServerStop` can reliably
 * observe its cancellation flag rather than being trapped in a blocking
 * accept call. Once a connection arrives we reserve a session slot, publish
 * a worker task, and return to accepting other clients. Each worker drives
 * its own handshake and channel-multiplex loop until the client disconnects
 * or any frame returns false (link drop).
 *
 * Session lifecycle:
 *
 *   listener -> accept -> reserve -> worker -> handshake
 *     pass: ServerHandshake fills the worker's private session record,
 *           marks that slot authenticated, and increments ConnectionsTotal
 *     fail: drop link, AuthFailuresTotal++
 *
 *   while authenticated:
 *     RecvFrame
 *       ChannelOpen{ kind=Shell|Desktop } -> open exactly one
 *           channel of that kind, run ShellChannelService /
 *           DesktopChannelService until it returns
 *       ChannelClose / Disconnect -> tear down session
 *       anything else -> tear down (protocol violation)
 *
 *   session teardown clears every byte of session keys with an
 *   explicit overwrite — leaving the slab cell with old AES round
 *   keys in it would be a recovery target for a later allocation.
 */

namespace duetos::net::drsh
{

namespace internal
{

namespace
{

constinit DrshGlobal g_global = {};
constexpr u64 kHandshakeRecvTimeoutTicks = 5;      // 50 ms at 100 Hz.
constexpr u64 kAuthenticatedRecvTimeoutTicks = 50; // 500 ms idle poll.

void ResetSessionKeys(DrshSession& sess)
{
    // Whole-struct wipe: a field added to DrshSession later cannot be missed.
    crypto::VolatileZero(&sess, sizeof(sess));
}

// ----------------------------------------------------------------
// Brute-force lockout — per-peer IPv4 streaks plus a looser global
// cap for untrusted peers (net/drsh/drsh_lockout.h). State lives in
// DrshGlobal::lockout under g_global.state_lock; events are published
// outside the lock.
// ----------------------------------------------------------------

bool LockoutRefusesPeer(Ipv4Address peer_ip, u64 now_ns)
{
    bool thawed = false;
    bool refused = false;
    {
        sync::SpinLockGuard guard(g_global.state_lock);
        const u32 ip = lockout::PackIp(peer_ip.octets);
        refused = (lockout::Check(g_global.lockout, ip, now_ns, &thawed) != lockout::Admit::Ok);
    }
    if (thawed)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0, 0 /*expired*/, 0,
                                               "drshd");
    }
    return refused;
}

// A successful handshake clears that peer's streak and marks it trusted
// (exempt from the global cap under the current password).
void RegisterAuthSuccess(Ipv4Address peer_ip, u64 now_ns)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    lockout::RegisterSuccess(g_global.lockout, lockout::PackIp(peer_ip.octets), now_ns);
}

// A genuine wrong-credential handshake updates the peer streak and global
// window; publishes events outside state_lock.
void RegisterAuthFailure(Ipv4Address peer_ip, u64 now_ns)
{
    lockout::FailureResult res{};
    {
        sync::SpinLockGuard guard(g_global.state_lock);
        res = lockout::RegisterFailure(g_global.lockout, lockout::PackIp(peer_ip.octets), now_ns);
    }
    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthLoginFailure, 0, 0, res.peer_streak,
                                           "drshd");
    if (res.peer_locked_now)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountLocked, 0, res.peer_streak,
                                               kDrshLockoutDurationNs, "drshd");
        KLOG_WARN("net/drsh", "peer locked (consecutive bad-credential handshakes)");
    }
    if (res.global_locked_now)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountLocked, 0,
                                               kDrshGlobalLockoutThreshold, kDrshLockoutDurationNs, "drshd");
        KLOG_WARN("net/drsh", "global untrusted lockout armed (distributed bad credentials)");
    }
}

bool ListenerRunning()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    return g_global.listener_running;
}

bool PasswordConfigured()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    return g_global.password_set;
}

bool PeerAllowed(Ipv4Address peer_ip)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (g_global.allow_external || peer_ip.octets[0] == 127)
        return true;
    ++g_global.policy_rejections_total;
    return false;
}

DrshClientSession* ReserveSession(u32 socket_idx, Ipv4Address peer_ip)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (g_global.active_sessions >= kDrshMaxSessions)
    {
        ++g_global.capacity_rejections_total;
        return nullptr;
    }
    for (u32 i = 0; i < kDrshMaxSessions; ++i)
    {
        DrshClientSession& client = g_global.sessions[i];
        if (client.in_use)
            continue;
        client.in_use = true;
        client.authenticated = false;
        client.socket_idx = socket_idx;
        client.peer_ip = peer_ip;
        client.stop_requested = false;
        ResetSessionKeys(client.session);
        ++g_global.active_sessions;
        return &client;
    }
    ++g_global.capacity_rejections_total;
    return nullptr;
}

void MarkSessionAuthenticated(DrshClientSession& client)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (!client.authenticated)
    {
        client.authenticated = true;
        ++g_global.authenticated_sessions;
        ++g_global.connections_total;
    }
}

void FinishSession(DrshClientSession& client)
{
    const u64 frames_rx = client.session.frames_rx;
    const u64 frames_tx = client.session.frames_tx;
    const u64 bytes_rx = client.session.bytes_rx;
    const u64 bytes_tx = client.session.bytes_tx;
    sync::SpinLockGuard guard(g_global.state_lock);
    if (client.authenticated && g_global.authenticated_sessions > 0)
        --g_global.authenticated_sessions;
    if (g_global.active_sessions > 0)
        --g_global.active_sessions;
    g_global.frames_rx_total += frames_rx;
    g_global.frames_tx_total += frames_tx;
    g_global.bytes_rx_total += bytes_rx;
    g_global.bytes_tx_total += bytes_tx;
    ResetSessionKeys(client.session);
    client.authenticated = false;
    client.in_use = false;
    client.socket_idx = 0;
    client.peer_ip = {};
    client.stop_requested = false;
}

bool OpenListenerSocket(u16 port, i32* out_idx)
{
    const i32 idx = duetos::net::SocketAlloc(duetos::net::kSocketDomainInet, duetos::net::kSocketTypeStream);
    if (idx < 0)
        return false;
    duetos::net::Ipv4Address any = {{0, 0, 0, 0}};
    if (!duetos::net::SocketBind(static_cast<u32>(idx), any, port))
    {
        duetos::net::SocketRelease(static_cast<u32>(idx));
        return false;
    }
    if (!duetos::net::SocketListen(static_cast<u32>(idx), kDrshMaxSessions))
    {
        duetos::net::SocketRelease(static_cast<u32>(idx));
        return false;
    }
    *out_idx = idx;
    return true;
}

bool TryAcquireShellChannel()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (g_global.shell_channel_active)
        return false;
    g_global.shell_channel_active = true;
    return true;
}

void ReleaseShellChannel()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    g_global.shell_channel_active = false;
}

bool TryEnterPreAuth(Ipv4Address peer_ip, u64 now_ns, crypto::Spake2pVerifier& out_verifier,
                     u8 out_pw[kDrshMaxPasswordBytes], u32* out_pw_len, bool* out_allow_legacy)
{
    bool thawed = false;
    bool entered = false;
    {
        sync::SpinLockGuard guard(g_global.state_lock);
        if (!g_global.password_set)
        {
            ++g_global.throttled_total;
        }
        else if (lockout::TryEnter(g_global.lockout, lockout::PackIp(peer_ip.octets), now_ns, &thawed) !=
                 lockout::Admit::Ok)
        {
            ++g_global.throttled_total;
        }
        else
        {
            out_verifier = g_global.verifier;
            *out_allow_legacy = g_global.allow_legacy_v2;
            if (g_global.allow_legacy_v2)
            {
                *out_pw_len = g_global.password_len;
                for (u32 i = 0; i < g_global.password_len && i < kDrshMaxPasswordBytes; ++i)
                    out_pw[i] = g_global.password[i];
            }
            else
            {
                *out_pw_len = 0;
                crypto::VolatileZero(out_pw, kDrshMaxPasswordBytes);
            }
            entered = true;
        }
    }
    if (thawed)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0, 0 /*expired*/, 0,
                                               "drshd");
    }
    return entered;
}

void LeavePreAuth(Ipv4Address peer_ip)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    lockout::Leave(g_global.lockout, lockout::PackIp(peer_ip.octets));
}

bool HandleSessionFrames(DrshTransport& t, DrshSession& sess, volatile bool* stop_requested)
{
    u8 payload[kDrshMaxPayload];
    u32 plen = 0;
    u8 type = 0;
    u8 chan = 0;
    while (stop_requested == nullptr || !*stop_requested)
    {
        if (!RecvFrame(t, sess, &type, &chan, payload, &plen))
            return false;
        if (chan != kDrshChannelControl)
        {
            // Channel data outside an open channel — protocol error.
            return false;
        }
        if (type == kDrshFrameDisconnect)
            return true;
        if (type == kDrshFramePing)
        {
            if (!SendFrame(t, sess, kDrshFramePong, kDrshChannelControl, nullptr, 0))
                return false;
            continue;
        }
        if (type != kDrshFrameChannelOpen)
            return false;
        if (plen < 1)
            return false;
        const u8 kind = payload[0];
        if (kind == kDrshKindShell)
        {
            if (plen != 1)
                return false;
            if (!TryAcquireShellChannel())
            {
                const u8 reason = 1; // shell channel busy on another session
                (void)SendFrame(t, sess, kDrshFrameChannelDenied, kDrshChannelControl, &reason, 1);
                continue;
            }
            u8 ack = kDrshChannelShell;
            if (!SendFrame(t, sess, kDrshFrameChannelOpenAck, kDrshChannelControl, &ack, 1))
            {
                ReleaseShellChannel();
                return false;
            }
            const bool ok = ShellChannelService(t, sess, kDrshChannelShell, stop_requested);
            ReleaseShellChannel();
            if (!ok)
                return false;
        }
        else if (kind == kDrshKindDesktop)
        {
            desktop_wire::DesktopOpenRequest request{};
            if (!desktop_wire::DecodeOpenRequest(payload, plen, &request))
                return false;
            u8 ack = kDrshChannelDesktop;
            if (!SendFrame(t, sess, kDrshFrameChannelOpenAck, kDrshChannelControl, &ack, 1))
                return false;
            if (!DesktopChannelService(t, sess, kDrshChannelDesktop, request.width, request.height, stop_requested,
                                       request.flags))
                return false;
        }
        else
        {
            const u8 reason = 0;
            (void)SendFrame(t, sess, kDrshFrameChannelDenied, kDrshChannelControl, &reason, 1);
            // Stay on the control channel so the client can ask for
            // a different kind without re-handshaking.
        }
    }
    return true;
}

void RunOneSession(DrshClientSession& client)
{
    const u32 accepted_idx = client.socket_idx;
    if (client.stop_requested)
    {
        duetos::net::SocketRelease(accepted_idx);
        FinishSession(client);
        return;
    }

    // Bound pre-auth reads so a silent TCP peer cannot monopolize a worker.
    duetos::net::SocketSetRecvTimeout(accepted_idx, kHandshakeRecvTimeoutTicks);

    DrshTransport t{};
    if (!MakeSocketTransport(accepted_idx, &client.stop_requested, t))
    {
        duetos::net::SocketRelease(accepted_idx);
        FinishSession(client);
        return;
    }

    crypto::Spake2pVerifier local_ver{};
    u8 local_pw[kDrshMaxPasswordBytes]{};
    u32 local_pw_len = 0;
    bool local_allow_legacy = false;
    crypto::ScopeWipe wipe_local_ver(&local_ver, sizeof(local_ver));
    crypto::ScopeWipe wipe_local_pw(local_pw, sizeof(local_pw));
    if (!TryEnterPreAuth(client.peer_ip, duetos::time::MonotonicNs(), local_ver, local_pw, &local_pw_len,
                         &local_allow_legacy))
    {
        if (t.Close != nullptr)
            t.Close(t.ctx);
        duetos::net::SocketRelease(accepted_idx);
        FinishSession(client);
        return;
    }

    const HandshakeOutcome outcome =
        ServerHandshake(t, local_ver, client.session, local_allow_legacy ? local_pw : nullptr,
                        local_allow_legacy ? local_pw_len : 0u, local_allow_legacy);
    crypto::VolatileZero(local_pw, sizeof(local_pw));
    crypto::Spake2pWipeVerifier(local_ver);
    LeavePreAuth(client.peer_ip);

    if (outcome == HandshakeOutcome::Ok)
    {
        MarkSessionAuthenticated(client);
        RegisterAuthSuccess(client.peer_ip, duetos::time::MonotonicNs());
        TransportMarkAuthenticated(t);
        duetos::net::SocketSetRecvTimeout(accepted_idx, kAuthenticatedRecvTimeoutTicks);
        (void)HandleSessionFrames(t, client.session, &client.stop_requested);
    }
    else
    {
        // Any non-Ok outcome counts as a refused handshake for the
        // visible counter, but only a genuine wrong-password attempt
        // (BadCredentials) feeds the brute-force lockout — wire noise
        // and malformed frames must not let a scanner lock out the
        // legitimate admin. See kDrshLockoutThreshold in drsh.h.
        {
            sync::SpinLockGuard guard(g_global.state_lock);
            ++g_global.auth_failures_total;
        }
        if (outcome == HandshakeOutcome::BadCredentials)
            RegisterAuthFailure(client.peer_ip, duetos::time::MonotonicNs());
        KLOG_WARN("net/drsh", "handshake refused");
    }

    // Best-effort orderly disconnect; ignore failure (likely the
    // peer already closed). Note: cannot send a MAC'd disconnect
    // if auth never completed, but SendFrame handles that.
    (void)SendFrame(t, client.session, kDrshFrameDisconnect, kDrshChannelControl, nullptr, 0);

    if (t.Close != nullptr)
        t.Close(t.ctx);
    duetos::net::SocketRelease(accepted_idx);

    FinishSession(client);
}

void SessionTaskEntry(void* arg)
{
    auto* client = reinterpret_cast<DrshClientSession*>(arg);
    if (client != nullptr)
        RunOneSession(*client);
}

void ServerTaskEntry(void* /*arg*/)
{
    if (!ListenerRunning())
        return;
    i32 listener_idx = -1;
    if (!OpenListenerSocket(g_global.listen_port, &listener_idx))
    {
        KLOG_ERROR("net/drsh", "listener bind failed");
        sync::SpinLockGuard guard(g_global.state_lock);
        g_global.listener_running = false;
        return;
    }
    KLOG_INFO_V("net/drsh", "listening on TCP port", g_global.listen_port);

    while (ListenerRunning())
    {
        duetos::net::Ipv4Address peer_ip{};
        u16 peer_port = 0;
        const i32 accepted = duetos::net::SocketAcceptNonblocking(static_cast<u32>(listener_idx), &peer_ip, &peer_port);
        if (accepted < 0)
        {
            // No pending child (EAGAIN) or a listener error. Sleep one tick
            // before re-polling so an idle service does not spin; the stop
            // flag is re-read at the top of the loop within ~10 ms.
            duetos::sched::SchedSleepTicks(1);
            continue;
        }
        // Interactive request/response: Nagle would park a keystroke echo behind the peer's delayed ACK.
        duetos::net::SocketSetTcpNodelay(static_cast<u32>(accepted), true);
        if (!PasswordConfigured())
        {
            // Listener was running but the password got cleared
            // mid-flight — refuse the connection without crypto.
            duetos::net::SocketRelease(static_cast<u32>(accepted));
            continue;
        }
        if (LockoutRefusesPeer(peer_ip, duetos::time::MonotonicNs()))
        {
            // Brute-force wall is up for this peer (or globally for untrusted
            // peers): drop before reserving a worker or running auth crypto.
            {
                sync::SpinLockGuard guard(g_global.state_lock);
                ++g_global.throttled_total;
            }
            duetos::net::SocketRelease(static_cast<u32>(accepted));
            continue;
        }
        if (!PeerAllowed(peer_ip))
        {
            // Local-only is the default. Reject before reserving a worker or
            // entering PBKDF2 so an external scanner cannot consume a DRSH
            // session slot or authentication CPU.
            duetos::net::SocketRelease(static_cast<u32>(accepted));
            continue;
        }
        DrshClientSession* client = ReserveSession(static_cast<u32>(accepted), peer_ip);
        if (client == nullptr)
        {
            duetos::net::SocketRelease(static_cast<u32>(accepted));
            continue;
        }
        if (duetos::sched::SchedCreate(&SessionTaskEntry, client, "drshd-session") == nullptr)
        {
            {
                sync::SpinLockGuard guard(g_global.state_lock);
                ResetSessionKeys(client->session);
                client->in_use = false;
                client->authenticated = false;
                if (g_global.active_sessions > 0)
                    --g_global.active_sessions;
            }
            duetos::net::SocketRelease(static_cast<u32>(accepted));
        }
    }

    KLOG_INFO("net/drsh", "listener stopping");
    duetos::net::SocketRelease(static_cast<u32>(listener_idx));
    {
        sync::SpinLockGuard guard(g_global.state_lock);
        g_global.listener_running = false;
    }
}

} // namespace

DrshGlobal& Globals()
{
    return g_global;
}

bool RunLockoutSelfTest()
{
    const lockout::State saved_lockout = g_global.lockout;
    const u64 saved_throttled = g_global.throttled_total;

    bool ok = true;
    const u64 t0 = 1'000'000'000ull;
    const Ipv4Address peer_a = {{10, 0, 0, 1}};
    const Ipv4Address peer_b = {{10, 0, 0, 2}};

    g_global.lockout = lockout::State{};

    // Below threshold: no lock.
    for (u32 i = 0; i + 1 < kDrshLockoutThreshold; ++i)
        RegisterAuthFailure(peer_a, t0);
    if (LockoutRefusesPeer(peer_a, t0))
        ok = false;

    // Crossing the threshold locks peer A, NOT peer B.
    RegisterAuthFailure(peer_a, t0);
    if (!LockoutRefusesPeer(peer_a, t0))
        ok = false;
    if (LockoutRefusesPeer(peer_b, t0))
        ok = false;
    if (!LockoutRefusesPeer(peer_a, t0 + kDrshLockoutDurationNs - 1))
        ok = false;

    // Past expiry: auto-thaw clears peer A.
    if (LockoutRefusesPeer(peer_a, t0 + kDrshLockoutDurationNs))
        ok = false;
    if (lockout::LockedPeerCount(g_global.lockout, t0 + kDrshLockoutDurationNs) != 0)
        ok = false;

    // Re-arm, then confirm manual Reset clears it.
    for (u32 i = 0; i < kDrshLockoutThreshold; ++i)
        RegisterAuthFailure(peer_a, t0);
    if (!LockoutRefusesPeer(peer_a, t0))
        ok = false;
    if (!lockout::Reset(g_global.lockout, /*forget_trust=*/true))
        ok = false;
    if (LockoutRefusesPeer(peer_a, t0))
        ok = false;

    g_global.lockout = saved_lockout;
    g_global.throttled_total = saved_throttled;
    return ok;
}

} // namespace internal

void DrshInit()
{
    auto& g = internal::g_global;
    if (g.initialized)
        return;
    g.initialized = true;
    g.password_set = false;
    g.listener_running = false;
    g.allow_external = false;
    g.allow_legacy_v2 = false;
    g.listen_port = kDrshDefaultPort;
    crypto::Spake2pWipeVerifier(g.verifier);
    g.password_len = 0;
    g.active_sessions = 0;
    g.authenticated_sessions = 0;
    for (u32 i = 0; i < kDrshMaxPasswordBytes; ++i)
        g.password[i] = 0;
    g.connections_total = 0;
    g.auth_failures_total = 0;
    g.policy_rejections_total = 0;
    g.capacity_rejections_total = 0;
    g.frames_rx_total = 0;
    g.frames_tx_total = 0;
    g.bytes_rx_total = 0;
    g.bytes_tx_total = 0;
    g.lockout = lockout::State{};
    g.throttled_total = 0;
    g.shell_channel_active = false;
    for (u32 i = 0; i < kDrshMaxSessions; ++i)
    {
        g.sessions[i].in_use = false;
        g.sessions[i].authenticated = false;
        g.sessions[i].socket_idx = 0;
        g.sessions[i].peer_ip = {};
        g.sessions[i].stop_requested = false;
        internal::ResetSessionKeys(g.sessions[i].session);
    }
}

bool DrshSetPassword(const char* password)
{
    DrshInit();
    auto& g = internal::g_global;
    if (password == nullptr)
        return false;
    u32 len = 0;
    while (password[len] != '\0' && len < kDrshMaxPasswordBytes)
        ++len;
    if (password[len] != '\0' && len == kDrshMaxPasswordBytes)
        return false; // overflow

    // Derive the SPAKE2+ verifier outside state_lock so PBKDF2-100k never
    // blocks accept/status readers.
    crypto::Spake2pVerifier new_ver{};
    crypto::ScopeWipe wipe_new_ver(&new_ver, sizeof(new_ver));
    if (len > 0)
    {
        if (!duetos::core::RandomIsSeeded())
            return false;
        u8 salt[kDrshSpake2pSaltBytes];
        duetos::core::RandomFillBytes(salt, sizeof(salt));
        if (!crypto::Spake2pDeriveVerifier(reinterpret_cast<const u8*>(password), len, salt, kDrshPbkdfIters, new_ver))
            return false;
    }

    sync::SpinLockGuard guard(g.state_lock);
    if (g.listener_running || g.active_sessions != 0)
    {
        // Refuse to rotate while the listener or a worker is in flight; the
        // verifier binds the password into the session keys, and a rotation
        // now would break an in-flight handshake without letting the client retry.
        return false;
    }
    crypto::Spake2pWipeVerifier(g.verifier);
    crypto::VolatileZero(g.password, sizeof(g.password));
    g.password_len = 0;
    if (len > 0)
    {
        g.verifier = new_ver;
        if (g.allow_legacy_v2)
        {
            for (u32 i = 0; i < len; ++i)
                g.password[i] = static_cast<u8>(password[i]);
            g.password_len = len;
        }
    }
    g.password_set = (len > 0);
    // A key rotation is a clean slate, mirroring AuthChangePassword:
    // lift any standing lockout and drop prior peer trust.
    (void)lockout::Reset(g.lockout, /*forget_trust=*/true);
    return true;
}

bool DrshSetLegacyV2Enabled(bool enabled)
{
    DrshInit();
    auto& g = internal::g_global;
    sync::SpinLockGuard guard(g.state_lock);
    if (g.listener_running || g.active_sessions != 0)
        return false;
    if (enabled && g.password_set && g.password_len == 0)
        return false; // password was set while legacy v2 was off (no plaintext kept)
    g.allow_legacy_v2 = enabled;
    if (!enabled)
    {
        crypto::VolatileZero(g.password, sizeof(g.password));
        g.password_len = 0;
    }
    return true;
}

bool DrshServerStart(u16 port, bool allow_external)
{
    DrshInit();
    auto& g = internal::g_global;
    bool missing_password = false;
    {
        sync::SpinLockGuard guard(g.state_lock);
        if (g.listener_running || g.active_sessions != 0)
            return false;
        if (!g.password_set)
        {
            missing_password = true;
        }
        else
        {
            g.listen_port = (port == 0) ? kDrshDefaultPort : port;
            g.allow_external = allow_external;
            g.listener_running = true;
        }
    }
    if (missing_password)
    {
        KLOG_WARN("net/drsh", "refusing to start: no password set");
        return false;
    }
    if (duetos::sched::SchedCreate(&internal::ServerTaskEntry, nullptr, "drshd") == nullptr)
    {
        sync::SpinLockGuard guard(g.state_lock);
        g.listener_running = false;
        return false;
    }
    return true;
}

void DrshServerStop()
{
    auto& g = internal::g_global;
    sync::SpinLockGuard guard(g.state_lock);
    g.listener_running = false;
    for (u32 i = 0; i < kDrshMaxSessions; ++i)
    {
        if (g.sessions[i].in_use)
            g.sessions[i].stop_requested = true;
    }
    // The listener exits on its next accept poll (~10 ms), while each
    // do NOT block here — caller is a shell command and the user
    // will see the listener_running flag flip in `drshd status`.
}

void DrshUnlock()
{
    bool was_locked = false;
    {
        sync::SpinLockGuard guard(internal::Globals().state_lock);
        was_locked = lockout::Reset(internal::Globals().lockout, /*forget_trust=*/false);
    }
    if (was_locked)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0, 1 /*manual*/, 0,
                                               "drshd");
    }
}

DrshStatus DrshServerStatus()
{
    auto& g = internal::Globals();
    DrshStatus s{};
    {
        sync::SpinLockGuard guard(g.state_lock);
        const u64 now_ns = duetos::time::MonotonicNs();
        s.running = g.listener_running;
        s.listening = g.listener_running;
        s.session_active = g.active_sessions != 0;
        s.authenticated = g.authenticated_sessions != 0;
        s.allow_external = g.allow_external;
        s.password_set = g.password_set ? 1 : 0;
        s.listen_port = g.listen_port;
        s.active_sessions = g.active_sessions;
        s.authenticated_sessions = g.authenticated_sessions;
        s.max_sessions = kDrshMaxSessions;
        s.connections_total = g.connections_total;
        s.auth_failures_total = g.auth_failures_total;
        s.policy_rejections_total = g.policy_rejections_total;
        s.capacity_rejections_total = g.capacity_rejections_total;
        s.frames_rx = g.frames_rx_total;
        s.frames_tx = g.frames_tx_total;
        s.bytes_rx = g.bytes_rx_total;
        s.bytes_tx = g.bytes_tx_total;
        s.throttled_total = g.throttled_total;
        s.locked_until_ns = g.lockout.global_locked_until_ns;
        s.failed_streak = g.lockout.global_failures;
        s.locked_peers = lockout::LockedPeerCount(g.lockout, now_ns);
    }
    return s;
}

namespace
{

// In-memory single-stream pipe for the self-tests: one SendFrame output
// can be read back (round trip), re-read (replay) or read by the sender
// (reflection).
struct SelfPipe
{
    u8 buf[internal::kDrshFrameHdrBytes + kDrshMaxPayload + kDrshHmacTagBytes];
    u32 len;
    u32 read_off;
};

bool SelfPipeWrite(void* ctx, const u8* b, u32 n)
{
    auto* p = static_cast<SelfPipe*>(ctx);
    if (p->len + n > sizeof(p->buf))
        return false;
    for (u32 i = 0; i < n; ++i)
        p->buf[p->len + i] = b[i];
    p->len += n;
    return true;
}

bool SelfPipeRead(void* ctx, u8* b, u32 n)
{
    auto* p = static_cast<SelfPipe*>(ctx);
    if (p->read_off + n > p->len)
        return false;
    for (u32 i = 0; i < n; ++i)
        b[i] = p->buf[p->read_off + i];
    p->read_off += n;
    return true;
}

internal::DrshTransport MakeSelfTransport(SelfPipe* pipe)
{
    internal::DrshTransport t{};
    t.ctx = pipe;
    t.WriteAll = SelfPipeWrite;
    t.ReadExact = SelfPipeRead;
    t.Close = nullptr;
    return t;
}

// Fixed key material; a real server and client derive from the handshake.
void SelfTestMakePeers(internal::DrshSession& srv, internal::DrshSession& cli)
{
    const u8 pmk[kDrshPmkBytes] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    };
    const u8 nonce_s[kDrshNonceBytes] = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                                         0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    const u8 nonce_c[kDrshNonceBytes] = {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
                                         0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF};
    srv = internal::DrshSession{};
    cli = internal::DrshSession{};
    internal::DeriveSessionKeys(pmk, nonce_s, nonce_c, internal::DrshRole::Server, srv);
    internal::DeriveSessionKeys(pmk, nonce_s, nonce_c, internal::DrshRole::Client, cli);
    srv.authenticated = true;
    cli.authenticated = true;
}

// Server -> client round trip, then a replay of the same bytes must fail.
[[gnu::noinline]] bool RunRoundTripSelfTest()
{
    internal::DrshSession tx{};
    internal::DrshSession rx{};
    SelfTestMakePeers(tx, rx);

    SelfPipe pipe{};
    internal::DrshTransport sink = MakeSelfTransport(&pipe);

    const u8 msg[] = "DRSH-SELFTEST";
    if (!internal::SendFrame(sink, tx, kDrshFrameChannelData, kDrshChannelShell, msg, sizeof(msg) - 1))
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (send)\n");
        return false;
    }
    u8 type = 0;
    u8 chan = 0;
    u8 got[kDrshMaxPayload];
    u32 got_len = 0;
    if (!internal::RecvFrame(sink, rx, &type, &chan, got, &got_len))
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (recv)\n");
        return false;
    }
    if (type != kDrshFrameChannelData || chan != kDrshChannelShell || got_len != sizeof(msg) - 1)
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (shape)\n");
        return false;
    }
    for (u32 i = 0; i < got_len; ++i)
    {
        if (got[i] != msg[i])
        {
            arch::SerialWrite("[net/drsh-selftest] FAIL (mismatch)\n");
            return false;
        }
    }
    // Replay: the same bytes again are a frame at the wrong sequence.
    pipe.read_off = 0;
    if (internal::RecvFrame(sink, rx, &type, &chan, got, &got_len))
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (replay)\n");
        return false;
    }
    return true;
}

// Replay of a zero-length frame, reflection to the sender and a dropped
// frame must all fail the MAC; in-order delivery in both directions works.
[[gnu::noinline]] bool RunFrameIntegritySelfTest()
{
    internal::DrshSession srv{};
    internal::DrshSession cli{};
    u8 type = 0;
    u8 chan = 0;
    u8 got[kDrshMaxPayload];
    u32 got_len = 0;

    // Replayed zero-length ChannelClose (constant tag before the fix).
    {
        SelfTestMakePeers(srv, cli);
        SelfPipe pipe{};
        internal::DrshTransport t = MakeSelfTransport(&pipe);
        if (!internal::SendFrame(t, cli, kDrshFrameChannelClose, kDrshChannelShell, nullptr, 0) ||
            !internal::RecvFrame(t, srv, &type, &chan, got, &got_len))
            return false;
        pipe.read_off = 0;
        if (internal::RecvFrame(t, srv, &type, &chan, got, &got_len))
            return false;
    }
    // Reflection: a server frame bounced back at the server.
    {
        SelfTestMakePeers(srv, cli);
        SelfPipe pipe{};
        internal::DrshTransport t = MakeSelfTransport(&pipe);
        if (!internal::SendFrame(t, srv, kDrshFramePing, kDrshChannelControl, nullptr, 0))
            return false;
        if (internal::RecvFrame(t, srv, &type, &chan, got, &got_len))
            return false;
    }
    // Drop: the first of two frames never arrives.
    {
        SelfTestMakePeers(srv, cli);
        SelfPipe pipe{};
        internal::DrshTransport t = MakeSelfTransport(&pipe);
        if (!internal::SendFrame(t, cli, kDrshFramePing, kDrshChannelControl, nullptr, 0))
            return false;
        const u32 first_end = pipe.len;
        if (!internal::SendFrame(t, cli, kDrshFramePing, kDrshChannelControl, nullptr, 0))
            return false;
        pipe.read_off = first_end;
        if (internal::RecvFrame(t, srv, &type, &chan, got, &got_len))
            return false;
    }
    // In order, both directions.
    {
        SelfTestMakePeers(srv, cli);
        SelfPipe pipe{};
        internal::DrshTransport t = MakeSelfTransport(&pipe);
        const u8 m[2] = {'o', 'k'};
        if (!internal::SendFrame(t, cli, kDrshFramePing, kDrshChannelControl, nullptr, 0) ||
            !internal::SendFrame(t, cli, kDrshFrameChannelData, kDrshChannelShell, m, sizeof(m)) ||
            !internal::RecvFrame(t, srv, &type, &chan, got, &got_len) || type != kDrshFramePing ||
            !internal::RecvFrame(t, srv, &type, &chan, got, &got_len) || got_len != sizeof(m) || got[0] != 'o')
            return false;
        SelfPipe back{};
        internal::DrshTransport bt = MakeSelfTransport(&back);
        if (!internal::SendFrame(bt, srv, kDrshFramePong, kDrshChannelControl, nullptr, 0) ||
            !internal::RecvFrame(bt, cli, &type, &chan, got, &got_len) || type != kDrshFramePong)
            return false;
    }
    return true;
}

} // namespace

void DrshSelfTest()
{
    // Round trip, integrity and lockout run as separate noinline frames so
    // their ~4 KiB buffers never nest on the boot self-test stack.
    if (!RunRoundTripSelfTest())
        return;
    if (!RunFrameIntegritySelfTest())
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (frame integrity: replay/reflection/drop)\n");
        return;
    }
    if (!internal::RunLockoutSelfTest())
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (lockout)\n");
        return;
    }
    if (!internal::RunSpake2pSelfTest())
    {
        arch::SerialWrite("[net/drsh-selftest] FAIL (spake2p)\n");
        return;
    }

    arch::SerialWrite("[net/drsh-selftest] PASS (frame round-trip + integrity + lockout + spake2p)\n");
}

} // namespace duetos::net::drsh
