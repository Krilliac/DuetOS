#include "shell/shell_wireguard.h"

#include "net/stack.h"
#include "net/wireguard.h"
#include "net/wireguard_udp.h"

#if !defined(DUETOS_HOST_TEST)
#include "drivers/video/console.h"
#include "shell/shell_internal.h"
#endif

namespace duetos::core::shell::internal
{

namespace
{

#if defined(DUETOS_HOST_TEST)
bool (*g_host_is_admin)() = nullptr;
void (*g_host_out)(const char* text, void* ctx) = nullptr;
void* g_host_out_ctx = nullptr;
i32* g_host_last_exit = nullptr;
bool g_host_fail_next_allowed_ip = false;
#endif

// AddAllowedIp4, with a host-test fault seam: the engine only refuses it when the interface or the
// peer vanished between the two calls, which a single-threaded test cannot arrange.
bool AddAllowedIp(u32 iface, u32 peer, duetos::net::Ipv4Address prefix, u8 len)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_fail_next_allowed_ip)
    {
        g_host_fail_next_allowed_ip = false;
        return false;
    }
#endif
    return duetos::net::wireguard::AddAllowedIp4(iface, peer, prefix, len);
}

bool LineIsAdmin()
{
#if defined(DUETOS_HOST_TEST)
    return (g_host_is_admin != nullptr) ? g_host_is_admin() : false;
#else
    // The calling line's admin authority (shell_internal.h), not the console-global role.
    return ShellLineIsAdmin();
#endif
}

void SetExit(i32 code)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_last_exit != nullptr)
        *g_host_last_exit = code;
#else
    ShellSetExit(code);
#endif
}

void Out(const char* s)
{
    if (s == nullptr)
        return;
#if defined(DUETOS_HOST_TEST)
    if (g_host_out != nullptr)
        g_host_out(s, g_host_out_ctx);
#else
    duetos::drivers::video::ConsoleWrite(s);
#endif
}

void OutLn(const char* s)
{
    Out(s);
    Out("\n");
}

void OutDec(u64 v)
{
    char buf[24];
    u32 n = 0;
    do
    {
        buf[n++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    } while (v != 0 && n < sizeof(buf) - 1);
    char out[24];
    for (u32 i = 0; i < n; ++i)
        out[i] = buf[n - 1 - i];
    out[n] = '\0';
    Out(out);
}

void OutHexByte(u8 v)
{
    static const char kHex[] = "0123456789abcdef";
    const char out[3] = {kHex[v >> 4], kHex[v & 0x0F], '\0'};
    Out(out);
}

void OutIpv4(duetos::net::Ipv4Address ip)
{
    for (u32 i = 0; i < 4; ++i)
    {
        if (i != 0)
            Out(".");
        OutDec(ip.octets[i]);
    }
}

bool TokEq(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i])
        ++i;
    return a[i] == '\0' && b[i] == '\0';
}

// Strict decimal: digits only, no sign, at least one digit, value <= max.
bool ParseDec(const char* s, u64 max, u64* out)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    u64 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u64>(s[i] - '0');
        if (v > max)
            return false;
    }
    *out = v;
    return true;
}

// Dotted quad ending at `end_char` ('\0' or '/'). On success *consumed is the index of end_char.
bool ParseIpv4Prefix(const char* s, duetos::net::Ipv4Address* out, u32* consumed)
{
    u8 tmp[4] = {};
    u32 pos = 0;
    for (u32 octet = 0; octet < 4; ++octet)
    {
        u32 v = 0;
        u32 digits = 0;
        while (s[pos] >= '0' && s[pos] <= '9')
        {
            v = v * 10u + static_cast<u32>(s[pos] - '0');
            ++digits;
            ++pos;
            if (digits > 3 || v > 255)
                return false;
        }
        if (digits == 0)
            return false;
        tmp[octet] = static_cast<u8>(v);
        if (octet < 3)
        {
            if (s[pos] != '.')
                return false;
            ++pos;
        }
    }
    for (u32 i = 0; i < 4; ++i)
        out->octets[i] = tmp[i];
    *consumed = pos;
    return true;
}

bool ParseIpv4Strict(const char* s, duetos::net::Ipv4Address* out)
{
    u32 n = 0;
    return s != nullptr && ParseIpv4Prefix(s, out, &n) && s[n] == '\0';
}

// 64 hex characters -> 32 bytes. Returns false on any other length or a non-hex character.
bool ParseHexKey(const char* s, u8 out[32])
{
    for (u32 i = 0; i < 64; ++i)
    {
        const char c = s[i];
        u8 d;
        if (c >= '0' && c <= '9')
            d = static_cast<u8>(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = static_cast<u8>(10 + c - 'a');
        else if (c >= 'A' && c <= 'F')
            d = static_cast<u8>(10 + c - 'A');
        else
            return false; // includes an early NUL
        if ((i & 1u) == 0)
            out[i / 2] = static_cast<u8>(d << 4);
        else
            out[i / 2] = static_cast<u8>(out[i / 2] | d);
    }
    return s[64] == '\0';
}

// "a.b.c.d/len" -> prefix + length. A bare address means /32.
bool ParseCidr(const char* s, duetos::net::Ipv4Address* ip, u8* len)
{
    u32 n = 0;
    if (s == nullptr || !ParseIpv4Prefix(s, ip, &n))
        return false;
    if (s[n] == '\0')
    {
        *len = 32;
        return true;
    }
    if (s[n] != '/')
        return false;
    u64 v = 0;
    if (!ParseDec(s + n + 1, 32, &v))
        return false;
    *len = static_cast<u8>(v);
    return true;
}

void PrintUsage()
{
    OutLn("WG: usage: wg status | new PORT | peer IF PUBKEY64HEX IPV4 PORT CIDR | up IF [L2] | down | unblock | "
          "del IF");
}

void CmdStatus()
{
    namespace wgn = duetos::net::wireguard;
    namespace wgu = duetos::net::wg_udp;
    const auto st = wgn::StatsRead();
    const auto us = wgu::WgUdpStatsRead();
    // The public key is the secret input to a handshake's mac1, and the peer endpoints identify
    // the remote side: both are admin-only; everyone else sees counts and session state.
    const bool admin = LineIsAdmin();
    Out("WG: transport ");
    OutLn(wgu::WgUdpActive() ? "UP" : (wgu::WgUdpHoldActive() ? "off (tunnel routes blocked; `wg unblock`)" : "off"));
    for (u32 i = 0; i < wgn::kWgMaxInterfaces; ++i)
    {
        u8 pub[wgn::kWgKeyBytes];
        if (!wgn::GetInterfacePublicKey(i, pub))
            continue;
        Out("  wg");
        OutDec(i);
        Out(" port ");
        OutDec(wgn::InterfaceListenPort(i));
        if (admin)
        {
            Out(" pub ");
            for (u32 k = 0; k < wgn::kWgKeyBytes; ++k)
                OutHexByte(pub[k]);
        }
        else
        {
            Out(" pub (admin only)");
        }
        Out("\n");
        for (u32 p = 0; p < wgn::kWgMaxPeersPerInterface; ++p)
        {
            duetos::net::Ipv4Address ep{};
            u16 ep_port = 0;
            if (!wgn::GetPeerEndpoint(i, p, &ep, &ep_port))
                continue;
            Out("    peer ");
            OutDec(p);
            if (admin)
            {
                Out(" endpoint ");
                OutIpv4(ep);
                Out(":");
                OutDec(ep_port);
            }
            Out(wgn::PeerHasActiveSession(i, p) ? " session UP\n" : " no session\n");
        }
    }
    Out("  hs_tx=");
    OutDec(st.handshakes_init_tx);
    Out(" hs_rx=");
    OutDec(st.handshakes_init_rx);
    Out(" tx=");
    OutDec(st.transport_tx);
    Out(" rx=");
    OutDec(st.transport_rx);
    Out(" replay_drops=");
    OutDec(st.replay_drops);
    Out(" allowed_ip_drops=");
    OutDec(st.allowed_ip_drops);
    Out("\n  udp: queued=");
    OutDec(us.rx_queued);
    Out(" dropped=");
    OutDec(us.rx_dropped);
    Out(" tx=");
    OutDec(us.tx_sent);
    Out(" inner_in=");
    OutDec(us.inner_delivered);
    Out(" egress=");
    OutDec(us.egress_queued);
    Out(" blocked=");
    OutDec(us.egress_blocked);
    Out("\n");
    SetExit(0);
}

} // namespace

void CmdWg(u32 argc, char** argv)
{
    namespace wgn = duetos::net::wireguard;
    namespace wgu = duetos::net::wg_udp;
    const char* sub = (argc >= 2 && argv != nullptr && argv[1] != nullptr) ? argv[1] : "status";
    if (TokEq(sub, "status"))
    {
        CmdStatus();
        return;
    }
    if (!LineIsAdmin())
    {
        OutLn("WG: DENIED (admin role required)");
        SetExit(1);
        return;
    }
    if (TokEq(sub, "new") && argc >= 3)
    {
        u64 port = 0;
        if (!ParseDec(argv[2], 65535, &port) || port == 0)
        {
            OutLn("WG: new: bad port");
            SetExit(2);
            return;
        }
        const i32 id = wgn::CreateInterfaceGenerated(static_cast<u16>(port));
        if (id < 0)
        {
            OutLn("WG: new: failed (no free slot or entropy pool not seeded)");
            SetExit(1);
            return;
        }
        Out("WG: created wg");
        OutDec(static_cast<u64>(id));
        OutLn(" (see `wg status` for the public key)");
        SetExit(0);
        return;
    }
    if (TokEq(sub, "peer") && argc >= 7)
    {
        u64 id = 0;
        u64 port = 0;
        u8 key[wgn::kWgKeyBytes];
        duetos::net::Ipv4Address ep{};
        duetos::net::Ipv4Address allowed{};
        u8 plen = 0;
        if (!ParseDec(argv[2], wgn::kWgMaxInterfaces - 1, &id) || !ParseHexKey(argv[3], key) ||
            !ParseIpv4Strict(argv[4], &ep) || !ParseDec(argv[5], 65535, &port) || !ParseCidr(argv[6], &allowed, &plen))
        {
            OutLn("WG: peer: usage wg peer IF PUBKEY64HEX ENDPOINT_IPV4 PORT ALLOWED_CIDR");
            SetExit(2);
            return;
        }
        const i32 peer = wgn::AddPeer(static_cast<u32>(id), key, nullptr, ep, static_cast<u16>(port));
        if (peer < 0)
        {
            OutLn("WG: peer: failed");
            SetExit(1);
            return;
        }
        if (!AddAllowedIp(static_cast<u32>(id), static_cast<u32>(peer), allowed, plen))
        {
            // A peer with no AllowedIPs would be a half-configured entry; do not leave it behind.
            (void)wgn::RemovePeer(static_cast<u32>(id), static_cast<u32>(peer));
            OutLn("WG: peer: failed (allowed-ip rejected, peer removed)");
            SetExit(1);
            return;
        }
        Out("WG: peer ");
        OutDec(static_cast<u64>(peer));
        OutLn(" added");
        SetExit(0);
        return;
    }
    if (TokEq(sub, "up") && argc >= 3)
    {
        u64 id = 0;
        if (!ParseDec(argv[2], wgn::kWgMaxInterfaces - 1, &id))
        {
            OutLn("WG: up: bad interface");
            SetExit(2);
            return;
        }
        u32 l2 = duetos::net::kInvalidNetInterfaceIndex;
        if (argc >= 4)
        {
            u64 v = 0;
            if (!ParseDec(argv[3], duetos::net::kMaxNetInterfaces - 1, &v))
            {
                OutLn("WG: up: bad L2 interface");
                SetExit(2);
                return;
            }
            l2 = static_cast<u32>(v);
        }
        else
        {
            duetos::net::Ipv4InterfaceConfig cfg{};
            if (!duetos::net::ActiveIpv4ConfigRead(&l2, &cfg))
            {
                OutLn("WG: up: no configured network interface");
                SetExit(1);
                return;
            }
        }
        const bool ok = wgu::WgUdpStart(l2, static_cast<u32>(id));
        OutLn(ok ? "WG: transport UP" : "WG: up: failed (port unusable/taken, or a transport is already active)");
        SetExit(ok ? 0 : 1);
        return;
    }
    if (TokEq(sub, "down"))
    {
        wgu::WgUdpStop();
        OutLn(wgu::WgUdpHoldActive()
                  ? "WG: transport stopped; tunnel routes stay blocked until `wg unblock` or the next `wg up`"
                  : "WG: transport stopped");
        SetExit(0);
        return;
    }
    if (TokEq(sub, "unblock"))
    {
        if (wgu::WgUdpActive())
        {
            OutLn("WG: unblock: transport is UP (nothing is blocked)");
            SetExit(1);
            return;
        }
        OutLn(wgu::WgUdpClearHold() ? "WG: tunnel routes unblocked (they now use the carrier in cleartext)"
                                    : "WG: unblock: nothing was blocked");
        SetExit(0);
        return;
    }
    if (TokEq(sub, "del") && argc >= 3)
    {
        u64 id = 0;
        if (!ParseDec(argv[2], wgn::kWgMaxInterfaces - 1, &id))
        {
            OutLn("WG: del: bad interface");
            SetExit(2);
            return;
        }
        (void)wgu::WgUdpStopIface(static_cast<u32>(id));
        const bool ok = wgn::DestroyInterface(static_cast<u32>(id));
        OutLn(ok ? "WG: interface destroyed" : "WG: del: no such interface");
        SetExit(ok ? 0 : 1);
        return;
    }
    PrintUsage();
    SetExit(2);
}

#if defined(DUETOS_HOST_TEST)
void SetShellWgHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                         i32* last_exit_out)
{
    g_host_is_admin = is_admin_fn;
    g_host_out = out_fn;
    g_host_out_ctx = out_ctx;
    g_host_last_exit = last_exit_out;
}

void SetShellWgHostFailNextAllowedIp(bool fail)
{
    g_host_fail_next_allowed_ip = fail;
}
#endif

} // namespace duetos::core::shell::internal
