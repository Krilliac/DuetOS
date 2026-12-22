#include "shell/shell_resolver.h"

#include "net/mdns_service.h"
#include "net/name_resolver.h"
#include "net/stack.h"
#include "sched/sched.h"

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
#endif

inline constexpr u32 kLookupWaitTicks = 300; // 3 s at 100 Hz

bool LineIsAdmin()
{
#if defined(DUETOS_HOST_TEST)
    return (g_host_is_admin != nullptr) ? g_host_is_admin() : false;
#else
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

void OutIpv4(const u8 ip[4])
{
    for (u32 i = 0; i < 4; ++i)
    {
        if (i != 0)
            Out(".");
        OutDec(ip[i]);
    }
}

bool TokEq(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0' && a[i] == b[i])
        ++i;
    return a[i] == '\0' && b[i] == '\0';
}

bool ParsePort(const char* s, u16* out)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    u32 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u32>(s[i] - '0');
        if (v > 65535)
            return false;
    }
    if (v == 0)
        return false;
    *out = static_cast<u16>(v);
    return true;
}

void PrintUsage()
{
    OutLn(
        "RESOLVER: usage: resolver status | lookup NAME | cache | flush | mdns on|off | mdns respond on [LABEL]|off |");
    OutLn("          doh on IPV4 HOST [PORT] [fallback] | doh off | doq on IPV4 HOST [PORT] [fallback] | doq off");
}

bool RequireAdmin()
{
    if (LineIsAdmin())
        return true;
    OutLn("RESOLVER: DENIED (admin role required)");
    SetExit(1);
    return false;
}

void CmdStatus()
{
    namespace res = duetos::net::resolver;
    const res::ResolverPolicy p = res::PolicySnapshot();
    const res::ResolverCounters c = res::CountersRead();
    OutLn("RESOLVER STATUS:");
    Out("  mdns routing  : ");
    OutLn(p.mdns_enabled ? "on (*.local -> 224.0.0.251:5353, never the unicast resolver)" : "off (*.local uses DNS)");
    Out("  mdns responder: ");
    if (duetos::net::mdns::MdnsServiceActive())
    {
        char name[96];
        duetos::net::mdns::MdnsServiceHostname(name, sizeof(name));
        Out("on (UDP 5353, publishing ");
        Out(name);
        OutLn(")");
    }
    else
    {
        OutLn("off (no listener)");
    }
    Out("  doh           : ");
    if (p.doh_enabled)
    {
        Out("on ");
        OutIpv4(p.doh_server_ipv4);
        Out(":");
        OutDec(p.doh_port);
        Out(" host ");
        Out(p.doh_host);
        OutLn(p.doh_fallback_udp ? " (fallback to UDP on failure)" : " (strict: no plaintext fallback)");
    }
    else
    {
        OutLn("off");
    }
    Out("  doq           : ");
    if (p.doq_enabled)
    {
        Out("on ");
        OutIpv4(p.doq_server_ipv4);
        Out(":");
        OutDec(p.doq_port);
        Out(" host ");
        Out(p.doq_host);
        OutLn(p.doq_fallback_udp ? " (fallback to UDP on failure)" : " (strict: no plaintext fallback)");
    }
    else
    {
        OutLn("off");
    }
    Out("  counters      : literal=");
    OutDec(c.literal);
    Out(" mdns=");
    OutDec(c.mdns);
    Out(" udp=");
    OutDec(c.udp);
    Out(" doh_ok=");
    OutDec(c.doh_ok);
    Out(" doh_negative=");
    OutDec(c.doh_negative);
    Out(" doh_failed=");
    OutDec(c.doh_failed);
    Out(" doh_fallback=");
    OutDec(c.doh_fallback);
    Out(" doq_ok=");
    OutDec(c.doq_ok);
    Out(" doq_negative=");
    OutDec(c.doq_negative);
    Out(" doq_failed=");
    OutDec(c.doq_failed);
    Out(" doq_fallback=");
    OutDec(c.doq_fallback);
    Out(" refused=");
    OutDec(c.refused);
    Out("\n");
    const duetos::net::mdns::MdnsServiceStats m = duetos::net::mdns::MdnsServiceStatsRead();
    Out("  responder     : queries=");
    OutDec(m.queries_queued);
    Out(" multicast=");
    OutDec(m.replies_multicast);
    Out(" unicast=");
    OutDec(m.replies_unicast);
    Out(" not_ours=");
    OutDec(m.not_ours);
    Out(" off_link=");
    OutDec(m.off_link_refused);
    Out(" rate_limited=");
    OutDec(m.rate_limited);
    Out("\n");
    SetExit(0);
}

const char* RouteName(duetos::net::resolver::ResolveRoute r)
{
    using duetos::net::resolver::ResolveRoute;
    switch (r)
    {
    case ResolveRoute::Literal:
        return "literal";
    case ResolveRoute::Mdns:
        return "mdns";
    case ResolveRoute::Doq:
        return "doq";
    case ResolveRoute::Doh:
        return "doh";
    case ResolveRoute::Udp:
    default:
        return "udp";
    }
}

void CmdLookup(const char* name)
{
    namespace net = duetos::net;
    u8 literal[4] = {};
    const net::resolver::ResolveRoute route =
        net::resolver::RouteForName(net::resolver::PolicySnapshot(), name, literal);
    u32 iface = net::kInvalidNetInterfaceIndex;
    net::Ipv4InterfaceConfig cfg{};
    if (!net::ActiveIpv4ConfigRead(&iface, &cfg))
    {
        OutLn("RESOLVER LOOKUP FAIL (no configured interface)");
        SetExit(1);
        return;
    }
    net::DnsQueryReceipt receipt = net::kInvalidDnsQueryReceipt;
    const net::DnsQueryHold hold(receipt); // given back on every way out
    if (!net::NetDnsQueryA(iface, cfg.dns, name, &receipt))
    {
        Out("RESOLVER LOOKUP FAIL ");
        Out(name);
        Out(" (via ");
        Out(RouteName(route));
        OutLn(": not sent or refused by policy)");
        SetExit(1);
        return;
    }
    const char* why = ": no answer)";
    for (u32 i = 0; i <= kLookupWaitTicks; ++i)
    {
        const net::DnsResult r = net::NetDnsResultWait(receipt, 1);
        if (r.resolved)
        {
            Out("RESOLVER LOOKUP OK ");
            Out(name);
            Out(" -> ");
            OutIpv4(r.ip.octets);
            Out(" (via ");
            Out(RouteName(route));
            OutLn(")");
            SetExit(0);
            return;
        }
        if (r.superseded)
        {
            if (r.no_such_name)
                why = ": no such name)";
            else if (r.server_failed)
                why = ": the server could not answer)";
            break;
        }
    }
    Out("RESOLVER LOOKUP FAIL ");
    Out(name);
    Out(" (via ");
    Out(RouteName(route));
    OutLn(why);
    SetExit(1);
}

void CmdCacheList()
{
    namespace net = duetos::net;
    u32 slots = 0;
    u32 listed = 0;
    net::DnsCacheView view{};
    (void)net::resolver::CacheRead(0, &view, &slots);
    for (u32 i = 0; i < slots; ++i)
    {
        if (!net::resolver::CacheRead(i, &view, nullptr))
            continue;
        ++listed;
        Out(view.name);
        for (u32 a = 0; a < view.addr_count; ++a)
        {
            Out(" ");
            OutIpv4(view.addrs[a].octets);
        }
        if (view.addr_count == 0)
            Out(" (no such name)");
        Out(" ttl=");
        OutDec(view.ttl_secs);
        OutLn("s");
    }
    Out("RESOLVER CACHE: ");
    OutDec(listed);
    OutLn(" names");
    SetExit(0);
}

} // namespace

void CmdResolver(u32 argc, char** argv)
{
    namespace res = duetos::net::resolver;
    const char* sub = (argc >= 2 && argv != nullptr && argv[1] != nullptr) ? argv[1] : "status";
    if (TokEq(sub, "status"))
    {
        CmdStatus();
        return;
    }
    if (TokEq(sub, "lookup"))
    {
        if (argc != 3)
        {
            PrintUsage();
            SetExit(2);
            return;
        }
        CmdLookup(argv[2]);
        return;
    }
    if (TokEq(sub, "cache") || TokEq(sub, "flush"))
    {
        // The names tell which sites other users and programs visited.
        if (!RequireAdmin())
            return;
        if (argc != 2)
        {
            PrintUsage();
            SetExit(2);
            return;
        }
        if (TokEq(sub, "cache"))
        {
            CmdCacheList();
            return;
        }
        duetos::net::NetDnsCacheFlush();
        OutLn("RESOLVER: cache flushed");
        SetExit(0);
        return;
    }
    if (TokEq(sub, "mdns"))
    {
        if (!RequireAdmin())
            return;
        if (argc == 3 && TokEq(argv[2], "on"))
        {
            res::PolicySetMdns(true);
            OutLn("RESOLVER: mdns routing on");
            SetExit(0);
            return;
        }
        if (argc == 3 && TokEq(argv[2], "off"))
        {
            res::PolicySetMdns(false);
            OutLn("RESOLVER: mdns routing off (*.local now goes to DNS)");
            SetExit(0);
            return;
        }
        if (argc >= 4 && TokEq(argv[2], "respond") && TokEq(argv[3], "on") && argc <= 5)
        {
            u32 iface = duetos::net::kInvalidNetInterfaceIndex;
            duetos::net::Ipv4InterfaceConfig cfg{};
            if (!duetos::net::ActiveIpv4ConfigRead(&iface, &cfg))
            {
                OutLn("RESOLVER: mdns respond: no configured network interface");
                SetExit(1);
                return;
            }
            const bool ok = duetos::net::mdns::MdnsServiceStart(iface, (argc == 5) ? argv[4] : nullptr);
            OutLn(ok ? "RESOLVER: mdns responder on (UDP 5353)"
                     : "RESOLVER: mdns respond: failed (bad label, port taken, or already running)");
            SetExit(ok ? 0 : 1);
            return;
        }
        if (argc == 4 && TokEq(argv[2], "respond") && TokEq(argv[3], "off"))
        {
            duetos::net::mdns::MdnsServiceStop();
            OutLn("RESOLVER: mdns responder off");
            SetExit(0);
            return;
        }
        PrintUsage();
        SetExit(2);
        return;
    }
    if (TokEq(sub, "doh"))
    {
        if (!RequireAdmin())
            return;
        if (argc == 3 && TokEq(argv[2], "off"))
        {
            res::PolicyClearDoh();
            OutLn("RESOLVER: doh off");
            SetExit(0);
            return;
        }
        if (argc >= 5 && argc <= 7 && TokEq(argv[2], "on"))
        {
            u8 server[4] = {};
            u16 port = 443;
            bool fallback = false;
            bool ok = res::ParseIpv4Literal(argv[3], server);
            for (u32 i = 5; ok && i < argc; ++i)
            {
                if (TokEq(argv[i], "fallback") && !fallback)
                    fallback = true;
                else if (i == 5 && ParsePort(argv[i], &port))
                    continue;
                else
                    ok = false;
            }
            if (!ok)
            {
                OutLn("RESOLVER: doh on: usage resolver doh on IPV4 HOST [PORT] [fallback]");
                SetExit(2);
                return;
            }
            if (!res::PolicySetDoh(server, port, argv[4], fallback))
            {
                OutLn("RESOLVER: doh on: rejected (zero address, or host name empty or too long)");
                SetExit(2);
                return;
            }
            OutLn(fallback ? "RESOLVER: doh on (fallback to UDP on failure)"
                           : "RESOLVER: doh on (strict: a DoH failure fails the lookup)");
            SetExit(0);
            return;
        }
        PrintUsage();
        SetExit(2);
        return;
    }
    if (TokEq(sub, "doq"))
    {
        if (!RequireAdmin())
            return;
        if (argc == 3 && TokEq(argv[2], "off"))
        {
            res::PolicyClearDoq();
            OutLn("RESOLVER: doq off");
            SetExit(0);
            return;
        }
        if (argc >= 5 && argc <= 7 && TokEq(argv[2], "on"))
        {
            u8 server[4] = {};
            u16 port = res::kResolverDefaultDoqPort;
            bool fallback = false;
            bool ok = res::ParseIpv4Literal(argv[3], server);
            for (u32 i = 5; ok && i < argc; ++i)
            {
                if (TokEq(argv[i], "fallback") && !fallback)
                    fallback = true;
                else if (i == 5 && ParsePort(argv[i], &port))
                    continue;
                else
                    ok = false;
            }
            if (!ok)
            {
                OutLn("RESOLVER: doq on: usage resolver doq on IPV4 HOST [PORT] [fallback]");
                SetExit(2);
                return;
            }
            if (!res::PolicySetDoq(server, port, argv[4], fallback))
            {
                OutLn("RESOLVER: doq on: rejected (zero address, or host name empty, invalid, or too long)");
                SetExit(2);
                return;
            }
            OutLn(fallback ? "RESOLVER: doq on (fallback to UDP on failure)"
                           : "RESOLVER: doq on (strict: a DoQ failure fails the lookup)");
            SetExit(0);
            return;
        }
        PrintUsage();
        SetExit(2);
        return;
    }
    PrintUsage();
    SetExit(2);
}

#if defined(DUETOS_HOST_TEST)
void SetShellResolverHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                               i32* last_exit_out)
{
    g_host_is_admin = is_admin_fn;
    g_host_out = out_fn;
    g_host_out_ctx = out_ctx;
    g_host_last_exit = last_exit_out;
}
#endif

} // namespace duetos::core::shell::internal
