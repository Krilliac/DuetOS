#include "net/smb2_tcp.h"

#include "crypto/wipe.h"

/*
 * DuetOS - SMB2 over direct TCP (see smb2_tcp.h).
 */

namespace duetos::net::smb2
{

namespace
{

bool OpsUsable(const Smb2NetOps& ops)
{
    return ops.socket_open != nullptr && ops.connect != nullptr && ops.send != nullptr && ops.recv != nullptr &&
           ops.close != nullptr && ops.monotonic_ticks != nullptr;
}

bool SessionUsable(const Smb2TcpSession* s)
{
    return s != nullptr && s->connected && !s->failed && s->sock >= 0;
}

u64 Elapsed(u64 start, u64 now)
{
    return (now >= start) ? (now - start) : 0u;
}

i64 Fail(Smb2TcpSession* s)
{
    s->failed = true;
    return -1;
}

// Wait for the socket to make progress, or report that the no-progress
// window has run out. `start` is the tick of the call's last progress.
bool WaitOrTimeout(Smb2TcpSession* s, u64 start)
{
    const u64 elapsed = Elapsed(start, s->ops.monotonic_ticks(s->ops.ctx));
    if (elapsed >= s->timeout_ticks)
    {
        return false;
    }
    if (s->ops.poll_readable != nullptr)
    {
        // The kernel backend sleeps at most one tick per call; the window is
        // re-checked on the next pass either way.
        const u64 rem = s->timeout_ticks - elapsed;
        (void)s->ops.poll_readable(s->ops.ctx, s->sock, (rem > 1u) ? 1u : rem);
    }
    return true;
}

i64 TcpRead(void* ctx, u8* buf, u32 len)
{
    auto* s = static_cast<Smb2TcpSession*>(ctx);
    if (!SessionUsable(s))
    {
        return -1;
    }
    if (buf == nullptr || len == 0u)
    {
        return Fail(s);
    }
    const u64 start = s->ops.monotonic_ticks(s->ops.ctx);
    for (u32 iter = 0u; iter < kSmb2TcpMaxPollIters; ++iter)
    {
        const i64 n = s->ops.recv(s->ops.ctx, s->sock, buf, len);
        if (n > 0)
        {
            if (static_cast<u64>(n) > static_cast<u64>(len))
            {
                return Fail(s); // backend overran the buffer it was given
            }
            s->bytes_received += static_cast<u64>(n);
            return n;
        }
        if (n != nfs::kNfsNetWouldBlock)
        {
            return Fail(s); // 0 = peer closed mid-stream; < 0 = socket error
        }
        if (!WaitOrTimeout(s, start))
        {
            return Fail(s);
        }
    }
    return Fail(s);
}

i64 TcpWrite(void* ctx, const u8* buf, u32 len)
{
    auto* s = static_cast<Smb2TcpSession*>(ctx);
    if (!SessionUsable(s))
    {
        return -1;
    }
    if (buf == nullptr || len == 0u)
    {
        return Fail(s);
    }
    const u64 start = s->ops.monotonic_ticks(s->ops.ctx);
    for (u32 iter = 0u; iter < kSmb2TcpMaxPollIters; ++iter)
    {
        const i64 n = s->ops.send(s->ops.ctx, s->sock, buf, len);
        if (n > 0)
        {
            if (static_cast<u64>(n) > static_cast<u64>(len))
            {
                return Fail(s);
            }
            s->bytes_sent += static_cast<u64>(n);
            return n;
        }
        if (n != nfs::kNfsNetWouldBlock)
        {
            return Fail(s);
        }
        if (!WaitOrTimeout(s, start))
        {
            return Fail(s);
        }
    }
    return Fail(s);
}

bool AppendStr(char* out, usize cap, usize* pos, const char* s)
{
    for (usize i = 0u; s[i] != '\0'; ++i)
    {
        if (*pos + 1u >= cap)
        {
            return false;
        }
        out[(*pos)++] = s[i];
    }
    out[*pos] = '\0';
    return true;
}

bool HasSeparator(const char* s)
{
    for (usize i = 0u; s[i] != '\0'; ++i)
    {
        if (s[i] == '\\' || s[i] == '/')
        {
            return true;
        }
    }
    return false;
}

void SetErrors(Smb2TcpMountError* out_error, Smb2Error* out_client_error, Smb2TcpMountError e, Smb2Error ce)
{
    if (out_error != nullptr)
    {
        *out_error = e;
    }
    if (out_client_error != nullptr)
    {
        *out_client_error = ce;
    }
}

} // namespace

bool Smb2TcpConnect(Smb2TcpSession* session, const Smb2NetOps& ops, Ipv4Address server, u16 port, u64 timeout_ticks)
{
    if (session == nullptr || session->connected || session->sock >= 0 || !OpsUsable(ops) || port == 0u)
    {
        return false;
    }
    *session = Smb2TcpSession{};
    session->ops = ops;
    session->timeout_ticks = (timeout_ticks == 0u) ? kSmb2TcpDefaultTimeoutTicks : timeout_ticks;
    const i32 h = ops.socket_open(ops.ctx, /*use_tcp=*/true);
    if (h < 0)
    {
        return false;
    }
    if (!ops.connect(ops.ctx, h, server, port, nfs::kNfsConnectTimeoutTicks))
    {
        ops.close(ops.ctx, h);
        return false;
    }
    session->sock = h;
    session->connected = true;
    return true;
}

void Smb2TcpClose(Smb2TcpSession* session)
{
    if (session == nullptr)
    {
        return;
    }
    if (session->sock >= 0 && session->ops.close != nullptr)
    {
        session->ops.close(session->ops.ctx, session->sock);
    }
    session->sock = -1;
    session->connected = false;
    session->failed = false;
}

static u64 TcpTicks(void* ctx)
{
    const auto* s = static_cast<const Smb2TcpSession*>(ctx);
    return (s != nullptr && s->ops.monotonic_ticks != nullptr) ? s->ops.monotonic_ticks(s->ops.ctx) : 0u;
}

Smb2Transport Smb2TcpTransport(Smb2TcpSession* session)
{
    return Smb2Transport{&TcpRead, &TcpWrite, session, &TcpTicks};
}

u32 Smb2TcpMount(Smb2TcpSession* session, const Smb2NetOps& ops, const Smb2TcpMountParams& params,
                 const Smb2Credentials& creds, Smb2TcpMountError* out_error, Smb2Error* out_client_error)
{
    SetErrors(out_error, out_client_error, Smb2TcpMountError::kNone, Smb2Error::kNone);
    if (session == nullptr || params.name == nullptr || params.mount_point == nullptr ||
        params.server_label == nullptr || params.share == nullptr || params.server_label[0] == '\0' ||
        params.share[0] == '\0' || HasSeparator(params.server_label) || HasSeparator(params.share) ||
        creds.username == nullptr || creds.username[0] == '\0' || creds.password == nullptr)
    {
        SetErrors(out_error, out_client_error, Smb2TcpMountError::kBadParams, Smb2Error::kNone);
        return kSmb2InvalidHandle;
    }

    char unc[2u + 64u + 1u + 64u + 1u] = {};
    usize pos = 0u;
    if (!AppendStr(unc, sizeof(unc), &pos, "\\\\") || !AppendStr(unc, sizeof(unc), &pos, params.server_label) ||
        !AppendStr(unc, sizeof(unc), &pos, "\\") || !AppendStr(unc, sizeof(unc), &pos, params.share))
    {
        SetErrors(out_error, out_client_error, Smb2TcpMountError::kBadParams, Smb2Error::kNone);
        return kSmb2InvalidHandle;
    }

    if (!Smb2TcpConnect(session, ops, params.server_ip, params.port, params.timeout_ticks))
    {
        SetErrors(out_error, out_client_error, Smb2TcpMountError::kConnect, Smb2Error::kNone);
        return kSmb2InvalidHandle;
    }

    Smb2Client client{};
    Smb2ClientInit(&client, Smb2TcpTransport(session));
    Smb2TcpMountError step = Smb2TcpMountError::kNone;
    if (!Smb2Negotiate(&client))
    {
        step = Smb2TcpMountError::kNegotiate;
    }
    else if (!Smb2SessionSetupNtlmv2(&client, creds))
    {
        step = Smb2TcpMountError::kAuth;
    }
    else if (!Smb2TreeConnect(&client, unc))
    {
        step = Smb2TcpMountError::kTreeConnect;
    }

    u32 handle = kSmb2InvalidHandle;
    if (step == Smb2TcpMountError::kNone)
    {
        handle = Smb2RegisterMount(params.name, params.mount_point, params.server_label, params.share, client,
                                   params.read_only);
        if (handle == kSmb2InvalidHandle)
        {
            step = Smb2TcpMountError::kRegistry;
        }
    }
    const Smb2Error client_error = client.last_error;
    // On success Smb2RegisterMount already moved the session out and wiped
    // `client`; on failure this is the only copy of the keys.
    Smb2ClientWipeKeys(&client);
    crypto::VolatileZero(&client, sizeof(client));
    if (handle == kSmb2InvalidHandle)
    {
        Smb2TcpClose(session);
        SetErrors(out_error, out_client_error, step, client_error);
    }
    return handle;
}

} // namespace duetos::net::smb2
