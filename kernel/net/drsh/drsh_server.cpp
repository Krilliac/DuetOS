#include "net/drsh/drsh.h"
#include "net/drsh/drsh_desktop_wire.h"
#include "net/drsh/drsh_internal.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "security/event_ring.h"
#include "time/timekeeper.h"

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
// Brute-force lockout — the same shape as security/auth.cpp's
// per-account lockout, applied to the system-wide DRSH pre-shared key.
// State lives in DrshGlobal and is shared by the listener, session workers,
// and admin shell commands under the state lock.
// ----------------------------------------------------------------

// True iff the listener is currently refusing connections because the
// failure threshold was crossed. Side effect (mirrors auth.cpp's
// AccountIsLocked): an expired lockout auto-thaws — the streak and
// timer are cleared and an unlock event is published — so the next
// accept boundary that runs past the threshold window re-opens the
// door without a separate sweep.
bool LockoutActiveLocked(u64 now_ns)
{
    if (g_global.locked_until_ns == 0)
        return false;
    if (now_ns < g_global.locked_until_ns)
        return true;
    g_global.locked_until_ns = 0;
    g_global.failed_streak = 0;
    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0, 0 /*expired*/, 0,
                                           "drshd");
    return false;
}

bool LockoutActive(u64 now_ns)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    return LockoutActiveLocked(now_ns);
}

// A successful handshake clears the streak — the legitimate admin just
// proved they hold the key, so an attacker's prior misses shouldn't
// keep them on the brink.
void RegisterAuthSuccess()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    g_global.failed_streak = 0;
    g_global.locked_until_ns = 0;
}

// A genuine wrong-credential handshake bumps the streak and, on
// crossing the threshold, arms the timed lockout.
void RegisterAuthFailure(u64 now_ns)
{
    u32 streak = 0;
    bool locked_now = false;
    {
        sync::SpinLockGuard guard(g_global.state_lock);
        if (g_global.failed_streak < 0xFFFFFFFFu)
            ++g_global.failed_streak;
        streak = g_global.failed_streak;
        if (g_global.failed_streak >= kDrshLockoutThreshold && g_global.locked_until_ns == 0)
        {
            g_global.locked_until_ns = now_ns + kDrshLockoutDurationNs;
            locked_now = true;
        }
    }
    duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthLoginFailure, 0, 0, streak, "drshd");
    if (locked_now)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountLocked, 0, streak,
                                               kDrshLockoutDurationNs, "drshd");
        KLOG_WARN("net/drsh", "listener locked (consecutive bad-credential handshakes)");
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
    return g_global.password_len != 0;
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

bool TryEnterPreAuth(u64 now_ns, u8 out_pw[kDrshMaxPasswordBytes], u32* out_pw_len)
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (LockoutActiveLocked(now_ns))
    {
        ++g_global.throttled_total;
        return false;
    }
    // Cap simultaneous pre-auth handshakes at the remaining lockout headroom
    // so parallel connections cannot overshoot kDrshLockoutThreshold guesses.
    const u32 remaining =
        (g_global.failed_streak < kDrshLockoutThreshold) ? (kDrshLockoutThreshold - g_global.failed_streak) : 0u;
    if (g_global.preauth_in_flight >= remaining || g_global.password_len == 0)
    {
        ++g_global.throttled_total;
        return false;
    }
    ++g_global.preauth_in_flight;
    *out_pw_len = g_global.password_len;
    for (u32 i = 0; i < g_global.password_len && i < kDrshMaxPasswordBytes; ++i)
        out_pw[i] = g_global.password[i];
    return true;
}

void LeavePreAuth()
{
    sync::SpinLockGuard guard(g_global.state_lock);
    if (g_global.preauth_in_flight > 0)
        --g_global.preauth_in_flight;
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

    u8 local_pw[kDrshMaxPasswordBytes];
    u32 local_pw_len = 0;
    if (!TryEnterPreAuth(duetos::time::MonotonicNs(), local_pw, &local_pw_len))
    {
        if (t.Close != nullptr)
            t.Close(t.ctx);
        duetos::net::SocketRelease(accepted_idx);
        FinishSession(client);
        return;
    }

    const HandshakeOutcome outcome = ServerHandshake(t, local_pw, local_pw_len, client.session);
    for (u32 i = 0; i < kDrshMaxPasswordBytes; ++i)
        reinterpret_cast<volatile u8*>(local_pw)[i] = 0;
    LeavePreAuth();

    if (outcome == HandshakeOutcome::Ok)
    {
        MarkSessionAuthenticated(client);
        RegisterAuthSuccess();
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
            RegisterAuthFailure(duetos::time::MonotonicNs());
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
        if (LockoutActive(duetos::time::MonotonicNs()))
        {
            // Brute-force wall is up: drop the connection before any
            // crypto runs, so a flood of attempts during the lockout
            // window costs the box a SocketRelease, not a PBKDF2.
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
    // Snapshot the live lockout fields so the boot self-test is
    // non-destructive — the service is off at boot, but the streak /
    // timer are real global state and we must hand them back intact.
    const u32 saved_streak = g_global.failed_streak;
    const u64 saved_until = g_global.locked_until_ns;
    const u64 saved_throttled = g_global.throttled_total;

    bool ok = true;
    const u64 t0 = 1'000'000'000ull; // arbitrary synthetic clock base

    g_global.failed_streak = 0;
    g_global.locked_until_ns = 0;

    // Below threshold: no lock.
    for (u32 i = 0; i + 1 < kDrshLockoutThreshold; ++i)
        RegisterAuthFailure(t0);
    if (LockoutActive(t0))
        ok = false;

    // Crossing the threshold arms the timed lockout.
    RegisterAuthFailure(t0);
    if (!LockoutActive(t0))
        ok = false;
    // A wrong attempt while locked must still be refused by the clock,
    // not re-armed past the original window.
    if (!LockoutActive(t0 + kDrshLockoutDurationNs - 1))
        ok = false;

    // Past expiry: auto-thaw clears both the timer and the streak.
    if (LockoutActive(t0 + kDrshLockoutDurationNs))
        ok = false;
    if (g_global.locked_until_ns != 0 || g_global.failed_streak != 0)
        ok = false;

    // Re-arm, then confirm the manual clear path drops the lock.
    for (u32 i = 0; i < kDrshLockoutThreshold; ++i)
        RegisterAuthFailure(t0);
    if (!LockoutActive(t0))
        ok = false;
    g_global.failed_streak = 0;
    g_global.locked_until_ns = 0;
    if (LockoutActive(t0))
        ok = false;

    // Restore.
    g_global.failed_streak = saved_streak;
    g_global.locked_until_ns = saved_until;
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
    g.listen_port = kDrshDefaultPort;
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
    g.failed_streak = 0;
    g.preauth_in_flight = 0;
    g.locked_until_ns = 0;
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

    sync::SpinLockGuard guard(g.state_lock);
    if (g.listener_running || g.active_sessions != 0)
    {
        // Refuse to rotate while the listener or a worker is in flight; the
        // KDF binds the password into the session keys, and a
        // rotation now would break an in-flight handshake without
        // any way for the client to learn it should retry.
        return false;
    }
    for (u32 i = 0; i < kDrshMaxPasswordBytes; ++i)
        g.password[i] = 0;
    for (u32 i = 0; i < len; ++i)
        g.password[i] = static_cast<u8>(password[i]);
    g.password_len = len;
    g.password_set = (len > 0);
    // A key rotation is a clean slate, mirroring AuthChangePassword:
    // lift any standing lockout and zero the failure streak so the
    // admin who just set a new secret isn't left locked out by the
    // attempts that prompted the rotation.
    g.failed_streak = 0;
    g.locked_until_ns = 0;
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
    auto& g = internal::g_global;
    bool was_locked = false;
    {
        sync::SpinLockGuard guard(g.state_lock);
        was_locked = g.locked_until_ns != 0;
        g.failed_streak = 0;
        g.locked_until_ns = 0;
    }
    if (was_locked)
    {
        duetos::security::EventRingPublishKind(duetos::security::EventKind::AuthAccountUnlocked, 0, 1 /*manual*/, 0,
                                               "drshd");
    }
}

DrshStatus DrshServerStatus()
{
    auto& g = internal::g_global;
    DrshStatus s{};
    {
        sync::SpinLockGuard guard(g.state_lock);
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
        s.locked_until_ns = g.locked_until_ns;
        s.failed_streak = g.failed_streak;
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

    arch::SerialWrite("[net/drsh-selftest] PASS (frame round-trip + integrity + lockout)\n");
}

} // namespace duetos::net::drsh
