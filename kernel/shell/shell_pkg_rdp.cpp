#include "shell/shell_pkg_rdp.h"

#include "arch/x86_64/serial.h"
#include "fs/pkg_vfs_store.h"
#include "net/rdp_proto.h"
#include "security/session_switch.h"
#include "shell/shell_internal.h"
#include "shell/shell_pkg_tool.h"

#if !defined(DUETOS_HOST_TEST)
#include "drivers/video/console.h"
#include "security/auth.h"
#endif

namespace duetos::core::shell::internal
{

namespace
{

inline constexpr u32 kArgBufCap = 256u;
inline constexpr u32 kMaxTokens = 8u;

#if defined(DUETOS_HOST_TEST)
bool (*g_host_is_admin)() = nullptr;
void (*g_host_out)(const char* text, void* ctx) = nullptr;
void* g_host_out_ctx = nullptr;
i32* g_host_last_exit = nullptr;
#endif

bool IsCurrentUserAdmin()
{
#if defined(DUETOS_HOST_TEST)
    return (g_host_is_admin != nullptr) ? g_host_is_admin() : false;
#else
    // The calling line's admin authority (shell_internal.h), not the
    // console-global role.
    return ShellLineIsAdmin();
#endif
}

void SetCmdExit(i32 code)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_last_exit != nullptr)
    {
        *g_host_last_exit = code;
    }
#else
    ShellSetExit(code);
#endif
}

void OutStr(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
#if defined(DUETOS_HOST_TEST)
    if (g_host_out != nullptr)
    {
        g_host_out(s, g_host_out_ctx);
    }
    else
    {
        duetos::arch::SerialWrite(s);
    }
#else
    duetos::drivers::video::ConsoleWrite(s);
#endif
}

void OutLn(const char* s)
{
#if defined(DUETOS_HOST_TEST)
    if (s != nullptr)
    {
        OutStr(s);
    }
    OutStr("\n");
#else
    duetos::drivers::video::ConsoleWriteln(s != nullptr ? s : "");
#endif
}

void OutU64(u64 value)
{
    char buf[24] = {};
    u32 n = 0u;
    if (value == 0ull)
    {
        buf[n++] = '0';
    }
    else
    {
        char rev[24] = {};
        u64 v = value;
        while (v > 0ull)
        {
            rev[n++] = static_cast<char>('0' + (v % 10ull));
            v /= 10ull;
        }
        for (u32 i = 0u; i < n; ++i)
        {
            buf[i] = rev[n - 1u - i];
        }
    }
    buf[n] = '\0';
    OutStr(buf);
}

void OutSemVer(const duetos::fs::pkg::SemVer& v)
{
    OutU64(static_cast<u64>(v.major));
    OutStr(".");
    OutU64(static_cast<u64>(v.minor));
    OutStr(".");
    OutU64(static_cast<u64>(v.patch));
}

void OutConstraint(const duetos::fs::pkg::VersionConstraint& c)
{
    using duetos::fs::pkg::ConstraintOp;
    switch (c.op)
    {
    case ConstraintOp::Any:
        OutStr("*");
        return;
    case ConstraintOp::Exact:
        OutStr("=");
        OutSemVer(c.version);
        return;
    case ConstraintOp::GreaterEq:
        OutStr(">=");
        OutSemVer(c.version);
        return;
    case ConstraintOp::Caret:
        OutStr("^");
        OutSemVer(c.version);
        return;
    case ConstraintOp::Tilde:
        OutStr("~");
        OutSemVer(c.version);
        return;
    default:
        OutStr("?");
        return;
    }
}

void OutSha256Hex(const u8 digest[duetos::crypto::kSha256DigestBytes])
{
    static constexpr char kHex[] = "0123456789abcdef";
    char hex[65] = {};
    for (u32 i = 0u; i < duetos::crypto::kSha256DigestBytes; ++i)
    {
        hex[i * 2u] = kHex[(digest[i] >> 4u) & 0x0Fu];
        hex[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
    }
    hex[64] = '\0';
    OutStr(hex);
}

bool TokEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

bool IsWs(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

u32 SplitArgs(const char* args, char buf[kArgBufCap], const char* out_toks[kMaxTokens])
{
    buf[0] = '\0';
    if (args == nullptr)
    {
        return 0u;
    }
    u32 len = 0u;
    while (len + 1u < kArgBufCap && args[len] != '\0')
    {
        buf[len] = args[len];
        ++len;
    }
    buf[len] = '\0';

    u32 count = 0u;
    u32 i = 0u;
    while (i < len && count < kMaxTokens)
    {
        while (i < len && IsWs(buf[i]))
        {
            ++i;
        }
        if (i >= len)
        {
            break;
        }
        out_toks[count++] = &buf[i];
        while (i < len && !IsWs(buf[i]))
        {
            ++i;
        }
        if (i < len)
        {
            buf[i++] = '\0';
        }
    }
    return count;
}

void JoinArgvTail(u32 argc, char** argv, char buf[kArgBufCap])
{
    buf[0] = '\0';
    if (argv == nullptr || argc <= 1u)
    {
        return;
    }
    u32 pos = 0u;
    for (u32 a = 1u; a < argc; ++a)
    {
        if (argv[a] == nullptr)
        {
            continue;
        }
        if (pos > 0u && pos + 1u < kArgBufCap)
        {
            buf[pos++] = ' ';
        }
        for (u32 j = 0u; argv[a][j] != '\0' && pos + 1u < kArgBufCap; ++j)
        {
            buf[pos++] = argv[a][j];
        }
    }
    buf[pos] = '\0';
}

bool ParseStrictU32(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0' || out == nullptr)
    {
        return false;
    }
    u32 val = 0u;
    for (usize i = 0u; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        if (c < '0' || c > '9')
        {
            return false;
        }
        const u32 d = static_cast<u32>(c - '0');
        if (val > (0xFFFFFFFFu - d) / 10u)
        {
            return false;
        }
        val = val * 10u + d;
    }
    *out = val;
    return true;
}

bool RequirePkgMutationGate(const char* verb)
{
    if (!IsCurrentUserAdmin())
    {
        OutStr("PKG ");
        OutStr(verb);
        OutLn(": DENIED (admin role required)");
        SetCmdExit(1);
        return false;
    }
    if (!duetos::fs::pkg::GlobalOpsHasActiveCapability(duetos::security::session::kCapPkgInstall))
    {
        OutStr("PKG ");
        OutStr(verb);
        OutLn(": DENIED (active unlocked session with kCapPkgInstall required)");
        SetCmdExit(1);
        return false;
    }
    return true;
}

void PrintPkgUsage()
{
    OutLn("PKG: USAGE: pkg { list | info <name> | verify <name> | pin <name> | unpin <name> | remove <name> "
          "[--cascade] | demo-seed |");
    OutLn("                  install <src> <sha256> <dest> | verify-file <path> <sha256> }");
}

// True for `install SRC SHA256 DEST` and `verify-file PATH SHA256` in any
// argument count, so a wrong count gets their usage line. `install demo` is
// the older spelling of `demo-seed`.
bool IsPkgToolVerb(u32 ntok, const char* const* toks)
{
    if (ntok == 0u)
    {
        return false;
    }
    if (TokEq(toks[0], "install"))
    {
        return !(ntok == 2u && TokEq(toks[1], "demo"));
    }
    return TokEq(toks[0], "verify-file");
}

void CmdPkgTool(u32 ntok, const char* const* toks)
{
    const bool install = TokEq(toks[0], "install");
    if (!RequirePkgMutationGate(install ? "INSTALL" : "VERIFY-FILE"))
    {
        return;
    }
    if (ntok != (install ? 4u : 3u))
    {
        OutLn(install ? "PKG INSTALL: USAGE: pkg install <src> <sha256> <dest>"
                      : "PKG VERIFY-FILE: USAGE: pkg verify-file <path> <sha256>");
        SetCmdExit(2);
        return;
    }
    // GAP: no /tmp - programs see the RAM volume there, this shell its own
    // tmpfs, so the tool would check or leave files that ls, cat and rm here
    // cannot see; revisit when the shell's /tmp goes through the VFS.
    if (TmpLeaf(toks[1]) != nullptr || (install && TmpLeaf(toks[3]) != nullptr))
    {
        OutStr(install ? "PKG INSTALL" : "PKG VERIFY-FILE");
        OutLn(": FOR PROGRAMS /tmp IS NOT THE SHELL'S /tmp; USE A PATH ON A DISK (/fat/...)");
        SetCmdExit(1);
        return;
    }
    // The tool opens files as programs do and does not know this shell's /fat
    // alias. The alias is three characters shorter than what it stands for.
    char path_buf[kInputMax + 4];
    char dest_buf[kInputMax + 4];
    const char* path = DiskAliasPath(toks[1], path_buf, sizeof(path_buf));
    const char* dest = install ? DiskAliasPath(toks[3], dest_buf, sizeof(dest_buf)) : nullptr;
    const char* tool_argv[5] = {"duet-pkg", install ? "install" : "verify", path, toks[2], dest};
    SetCmdExit(ShellRunDuetPkg(ntok + 1u, tool_argv, /*writes_files=*/install));
}

void PrintRdpUsage()
{
    OutLn("RDP: USAGE: rdp { status | init <w> <h> | bind <sid> | lock | unlock [sid] | close |");
    OutLn("                  listen start [port] [--external] | listen stop }");
}

constinit const RdpListenerShellOps* g_listener_ops = nullptr;

// `rdp status` transport line: what, if anything, is reachable over TCP.
void PrintRdpTransportLine()
{
    const RdpListenerShellOps* ops = g_listener_ops;
    if (ops == nullptr)
    {
        OutLn("  transport     : none (TCP listener not available; shell-driven session only)");
        return;
    }
    const duetos::net::rdp::listener::ListenerStatus st = ops->status();
    if (!st.listening)
    {
        OutLn("  transport     : off (TCP listener stopped; `rdp listen start` to open it)");
    }
    else
    {
        OutStr("  transport     : listening tcp/");
        OutU64(st.port);
        OutStr(st.allow_external ? " (external peers allowed" : " (loopback only");
        OutStr(st.client_active ? ", client active" : (st.client_connected ? ", client connecting" : ", no client"));
        OutStr(st.locked_out ? ", LOCKED OUT after failed logins" : "");
        OutLn("; unencrypted, access-key login)");
    }
    OutStr("  listener      : accepted=");
    OutU64(st.accepted);
    OutStr(" served=");
    OutU64(st.sessions_served);
    OutStr(" auth_failures=");
    OutU64(st.auth_failures);
    OutStr(" refused_external=");
    OutU64(st.refused_external);
    OutStr(" refused_lockout=");
    OutU64(st.refused_lockout);
    OutStr(" input_events=");
    OutU64(st.input_events);
    OutStr(" tile_bytes=");
    OutU64(st.tile_bytes);
    OutLn("");
}

void OutKeyHex(const u8* key, u32 len)
{
    static const char kHex[] = "0123456789abcdef";
    char buf[3] = {0, 0, 0};
    for (u32 i = 0; i < len; ++i)
    {
        buf[0] = kHex[key[i] >> 4];
        buf[1] = kHex[key[i] & 0x0Fu];
        OutStr(buf);
    }
}

// `rdp listen start [port] [--external]` / `rdp listen stop`. Admin only; the listener is off
// until this runs and is loopback-only unless --external is given.
void CmdRdpListen(const char* const* toks, u32 ntok)
{
    namespace lst = duetos::net::rdp::listener;
    if (!IsCurrentUserAdmin())
    {
        OutLn("RDP LISTEN: DENIED (admin role required)");
        SetCmdExit(1);
        return;
    }
    const RdpListenerShellOps* ops = g_listener_ops;
    if (ntok == 2u && TokEq(toks[1], "stop"))
    {
        if (ops != nullptr)
        {
            ops->stop();
        }
        OutLn("RDP LISTEN: stopped");
        SetCmdExit(0);
        return;
    }
    if (ntok < 2u || ntok > 4u || !TokEq(toks[1], "start"))
    {
        OutLn("RDP LISTEN: USAGE: rdp listen start [port] [--external] | rdp listen stop");
        SetCmdExit(2);
        return;
    }
    u32 port = lst::kDefaultPort;
    bool external = false;
    bool have_port = false;
    for (u32 i = 2u; i < ntok; ++i)
    {
        u32 parsed = 0u;
        if (TokEq(toks[i], "--external") && !external)
        {
            external = true;
        }
        else if (!have_port && ParseStrictU32(toks[i], &parsed) && parsed != 0u && parsed <= 65535u)
        {
            port = parsed;
            have_port = true;
        }
        else
        {
            OutLn("RDP LISTEN: USAGE: rdp listen start [port] [--external] | rdp listen stop");
            SetCmdExit(2);
            return;
        }
    }
    if (ops == nullptr)
    {
        OutLn("RDP LISTEN: failed (listener not available in this build)");
        SetCmdExit(1);
        return;
    }
    u8 key[lst::kAccessKeyBytes] = {};
    const lst::StartResult r = ops->start(static_cast<u16>(port), external, key);
    if (r != lst::StartResult::Ok)
    {
        OutStr("RDP LISTEN: failed (");
        OutStr(lst::StartResultName(r));
        OutLn(")");
        SetCmdExit(1);
        return;
    }
    OutStr("RDP LISTEN: tcp/");
    OutU64(port);
    OutLn(external ? " open to EXTERNAL peers (traffic is not encrypted)" : " open on loopback only");
    // Shown once, to the admin who opened the listener; it is not stored anywhere readable.
    OutStr("RDP LISTEN: access key ");
    OutKeyHex(key, sizeof(key));
    OutLn("");
    volatile u8* wipe = key;
    for (u32 i = 0; i < sizeof(key); ++i)
    {
        wipe[i] = 0;
    }
    SetCmdExit(0);
}

} // namespace

void CmdPkg(const char* args)
{
    namespace pkg = duetos::fs::pkg;

    char line_buf[kArgBufCap] = {};
    const char* toks[kMaxTokens] = {};
    const u32 ntok = SplitArgs(args, line_buf, toks);

    if (ntok == 0u)
    {
        PrintPkgUsage();
        SetCmdExit(2);
        return;
    }

    if (IsPkgToolVerb(ntok, toks))
    {
        CmdPkgTool(ntok, toks);
        return;
    }

    const char* sub = toks[0];

    if (TokEq(sub, "list"))
    {
        const u32 count = pkg::GlobalPkgCount();
        OutStr("INSTALLED PACKAGES (");
        OutU64(static_cast<u64>(count));
        OutLn("):");
        for (u32 i = 0u; i < count; ++i)
        {
            pkg::InstalledPkg rec{};
            if (!pkg::GlobalPkgGetInstalledAt(i, &rec))
            {
                break;
            }
            OutStr("  ");
            OutStr(rec.name);
            OutStr("  ");
            OutSemVer(rec.version);
            OutStr("  size=");
            OutU64(static_cast<u64>(rec.payload_size));
            OutStr("  refs=");
            OutU64(static_cast<u64>(rec.refcount));
            if (rec.pinned)
            {
                OutStr("  [pinned]");
            }
            OutLn("");
        }
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "info"))
    {
        if (ntok < 2u)
        {
            OutLn("PKG INFO: USAGE: pkg info <name>");
            SetCmdExit(2);
            return;
        }
        pkg::InstalledPkg rec{};
        if (!pkg::GlobalPkgFind(toks[1], &rec))
        {
            OutStr("PKG INFO: not installed: ");
            OutLn(toks[1]);
            SetCmdExit(1);
            return;
        }
        OutStr("PACKAGE: ");
        OutLn(rec.name);
        OutStr("  version     : ");
        OutSemVer(rec.version);
        OutLn("");
        OutStr("  payload_size: ");
        OutU64(static_cast<u64>(rec.payload_size));
        OutLn(" bytes");
        OutStr("  pinned      : ");
        OutLn(rec.pinned ? "yes" : "no");
        OutStr("  refcount    : ");
        OutU64(static_cast<u64>(rec.refcount));
        OutLn("");
        OutStr("  sha256      : ");
        OutSha256Hex(rec.sha256);
        OutLn("");
        OutStr("  deps (");
        OutU64(static_cast<u64>(rec.dep_count));
        OutStr(")    :");
        if (rec.dep_count == 0u)
        {
            OutLn(" (none)");
        }
        else
        {
            for (u32 d = 0u; d < rec.dep_count; ++d)
            {
                OutStr(" ");
                OutStr(rec.deps[d].name);
                OutStr(":");
                OutConstraint(rec.deps[d].constraint);
            }
            OutLn("");
        }
        if (rec.conflict_count > 0u)
        {
            OutStr("  conflicts   :");
            for (u32 c = 0u; c < rec.conflict_count; ++c)
            {
                OutStr(" ");
                OutStr(rec.conflicts[c].name);
                OutStr(":");
                OutConstraint(rec.conflicts[c].constraint);
            }
            OutLn("");
        }
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "verify"))
    {
        if (ntok < 2u)
        {
            OutLn("PKG VERIFY: USAGE: pkg verify <name>");
            SetCmdExit(2);
            return;
        }
        bool found = false;
        const bool ok = pkg::GlobalPkgVerify(toks[1], &found);
        if (!found)
        {
            OutStr("PKG VERIFY: not installed: ");
            OutLn(toks[1]);
            SetCmdExit(1);
            return;
        }
        if (ok)
        {
            OutStr("PKG VERIFY ");
            OutStr(toks[1]);
            OutLn(": OK (sha256 verified)");
            SetCmdExit(0);
            return;
        }
        OutStr("PKG VERIFY ");
        OutStr(toks[1]);
        OutLn(": FAIL (missing file or sha256 mismatch)");
        SetCmdExit(1);
        return;
    }

    if (TokEq(sub, "pin") || TokEq(sub, "unpin"))
    {
        const bool do_pin = TokEq(sub, "pin");
        if (!RequirePkgMutationGate(do_pin ? "PIN" : "UNPIN"))
        {
            return;
        }
        if (ntok < 2u)
        {
            OutLn(do_pin ? "PKG PIN: USAGE: pkg pin <name>" : "PKG UNPIN: USAGE: pkg unpin <name>");
            SetCmdExit(2);
            return;
        }
        const pkg::PkgMgrStatus st = pkg::GlobalPkgSetPinned(toks[1], do_pin);
        if (st != pkg::PkgMgrStatus::Ok)
        {
            OutStr(do_pin ? "PKG PIN: failed (" : "PKG UNPIN: failed (");
            OutStr(pkg::PkgMgrStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutStr("PKG ");
        OutStr(do_pin ? "PINNED: " : "UNPINNED: ");
        OutLn(toks[1]);
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "remove"))
    {
        if (!RequirePkgMutationGate("REMOVE"))
        {
            return;
        }
        if (ntok < 2u)
        {
            OutLn("PKG REMOVE: USAGE: pkg remove <name> [--cascade]");
            SetCmdExit(2);
            return;
        }
        bool cascade = false;
        if (ntok >= 3u)
        {
            if (TokEq(toks[2], "--cascade"))
            {
                cascade = true;
            }
            else
            {
                OutStr("PKG REMOVE: unknown option '");
                OutStr(toks[2]);
                OutLn("' (expected --cascade)");
                SetCmdExit(2);
                return;
            }
        }
        u32 removed = 0u;
        u32 orphaned = 0u;
        const pkg::PkgMgrStatus st = pkg::GlobalPkgRemove(toks[1], cascade, &removed, &orphaned);
        if (st != pkg::PkgMgrStatus::Ok)
        {
            OutStr("PKG REMOVE: failed (");
            OutStr(pkg::PkgMgrStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutStr("PKG REMOVED ");
        OutStr(toks[1]);
        OutStr(" (count=");
        OutU64(static_cast<u64>(removed));
        OutLn(")");
        if (orphaned != 0u)
        {
            // The packages are gone from installed.db; only payload files stayed behind.
            OutStr("PKG REMOVE: warning: ");
            OutU64(static_cast<u64>(orphaned));
            OutLn(" payload file(s) could not be erased (unreferenced, left on disk)");
        }
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "demo-seed") || TokEq(sub, "install"))
    {
        if (!RequirePkgMutationGate("DEMO-SEED"))
        {
            return;
        }
        u32 installed = 0u;
        const pkg::PkgMgrStatus st = pkg::GlobalPkgDemoSeed(&installed);
        if (st == pkg::PkgMgrStatus::LabOnly)
        {
            OutLn("PKG DEMO-SEED: unavailable (release build; lab builds only)");
            SetCmdExit(1);
            return;
        }
        if (st != pkg::PkgMgrStatus::Ok)
        {
            OutStr("PKG DEMO-SEED: failed (");
            OutStr(pkg::PkgMgrStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutStr("PKG DEMO-SEED: installed ");
        OutU64(static_cast<u64>(installed));
        OutLn(" signed packages (duet-base, duet-libc, duet-tools)");
        SetCmdExit(0);
        return;
    }

    OutStr("PKG: unknown subcommand '");
    OutStr(sub);
    OutLn("'");
    PrintPkgUsage();
    SetCmdExit(2);
}

void CmdPkg(u32 argc, char** argv)
{
    // Paths go through as the shell split them; joining and splitting again
    // would break a quoted path that holds a space.
    if (argv != nullptr && argc > 1u && IsPkgToolVerb(argc - 1u, argv + 1))
    {
        CmdPkgTool(argc - 1u, argv + 1);
        return;
    }
    char joined[kArgBufCap] = {};
    JoinArgvTail(argc, argv, joined);
    CmdPkg(joined);
}

void CmdRdp(const char* args)
{
    namespace pkg = duetos::fs::pkg;
    namespace rdp = duetos::net::rdp;
    namespace sess = duetos::security::session;

    char line_buf[kArgBufCap] = {};
    const char* toks[kMaxTokens] = {};
    const u32 ntok = SplitArgs(args, line_buf, toks);

    if (ntok == 0u)
    {
        PrintRdpUsage();
        SetCmdExit(2);
        return;
    }

    const char* sub = toks[0];

    if (TokEq(sub, "status"))
    {
        const pkg::RdpStatusSnapshot snap = pkg::GlobalRdpStatus();
        OutLn("RDP SERVER STATUS:");
        OutStr("  state         : ");
        OutLn(pkg::RdpServerStateName(snap.state));
        OutStr("  desktop       : ");
        OutU64(static_cast<u64>(snap.desktop_width));
        OutStr("x");
        OutU64(static_cast<u64>(snap.desktop_height));
        OutLn("");
        OutStr("  suspended     : ");
        OutLn(snap.suspended ? "yes" : "no");
        OutStr("  bound_sid     : ");
        OutU64(static_cast<u64>(snap.bound_sid));
        OutLn("");
        OutStr("  active_sid    : ");
        OutU64(static_cast<u64>(snap.active_sid));
        OutLn("");
        OutStr("  live_sessions : ");
        OutU64(static_cast<u64>(snap.live_sessions));
        OutLn("");
        PrintRdpTransportLine();
        OutStr("  access        : ");
        OutLn(pkg::RdpServerStatusName(snap.live_access_status));
        OutStr("  counters      : pdus=");
        OutU64(snap.pdus_processed);
        OutStr(" tiles=");
        OutU64(snap.tiles_sent);
        OutStr(" input=");
        OutU64(snap.input_events_forwarded);
        OutStr(" blocked=");
        OutU64(snap.frame_exports_blocked);
        OutLn("");
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "init"))
    {
        if (!IsCurrentUserAdmin())
        {
            OutLn("RDP INIT: DENIED (admin role required)");
            SetCmdExit(1);
            return;
        }
        if (!pkg::GlobalOpsHasActiveCapability(sess::kCapRemoteDesktop))
        {
            OutLn("RDP INIT: DENIED (active unlocked session with kCapRemoteDesktop required)");
            SetCmdExit(1);
            return;
        }
        if (ntok < 3u)
        {
            OutLn("RDP INIT: USAGE: rdp init <width> <height>");
            SetCmdExit(2);
            return;
        }
        u32 w = 0u;
        u32 h = 0u;
        if (!ParseStrictU32(toks[1], &w) || !ParseStrictU32(toks[2], &h) || w == 0u || h == 0u ||
            w > static_cast<u32>(rdp::kRdpMaxFbDim) || h > static_cast<u32>(rdp::kRdpMaxFbDim))
        {
            OutLn("RDP INIT: invalid desktop geometry");
            SetCmdExit(2);
            return;
        }
        const rdp::RdpServerStatus st =
            pkg::GlobalRdpInit(static_cast<u16>(w), static_cast<u16>(h), rdp::RdpPixelFormat::Bgra32);
        if (st != rdp::RdpServerStatus::Ok)
        {
            OutStr("RDP INIT: failed (");
            OutStr(pkg::RdpServerStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        // "Initialised", not "ready": no client can connect until `rdp bind` and `rdp listen start`.
        OutStr("RDP INIT: session initialised ");
        OutU64(static_cast<u64>(w));
        OutStr("x");
        OutU64(static_cast<u64>(h));
        OutLn(" (BGRA32); not listening (see `rdp bind`, `rdp listen start`)");
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "bind"))
    {
        if (!IsCurrentUserAdmin())
        {
            OutLn("RDP BIND: DENIED (admin role required)");
            SetCmdExit(1);
            return;
        }
        if (ntok < 2u)
        {
            OutLn("RDP BIND: USAGE: rdp bind <sid>");
            SetCmdExit(2);
            return;
        }
        u32 sid = 0u;
        if (!ParseStrictU32(toks[1], &sid) || sid == sess::kInvalidSessionId)
        {
            OutLn("RDP BIND: invalid session id");
            SetCmdExit(2);
            return;
        }
        // Pass auth_verified=true only after ShellLineIsAdmin() passed above;
        // RdpServerSession::BindSession still enforces unlocked Active session
        // ownership and kCapRemoteDesktop fail-closed.
        const rdp::RdpServerStatus st = pkg::GlobalRdpBind(sid, /*auth_verified=*/true);
        if (st != rdp::RdpServerStatus::Ok)
        {
            OutStr("RDP BIND: DENIED (");
            OutStr(pkg::RdpServerStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutStr("RDP BOUND: sid=");
        OutU64(static_cast<u64>(sid));
        OutLn("");
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "lock"))
    {
        if (!IsCurrentUserAdmin())
        {
            OutLn("RDP LOCK: DENIED (admin role required)");
            SetCmdExit(1);
            return;
        }
        const rdp::RdpServerStatus st = pkg::GlobalRdpLock();
        if (st != rdp::RdpServerStatus::Ok)
        {
            OutStr("RDP LOCK: failed (");
            OutStr(pkg::RdpServerStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutLn("RDP LOCKED: active session locked and remote streaming suspended");
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "unlock"))
    {
        if (!IsCurrentUserAdmin())
        {
            OutLn("RDP UNLOCK: DENIED (admin role required)");
            SetCmdExit(1);
            return;
        }
        u32 sid = sess::kInvalidSessionId;
        if (ntok >= 2u)
        {
            if (!ParseStrictU32(toks[1], &sid) || sid == sess::kInvalidSessionId)
            {
                OutLn("RDP UNLOCK: invalid session id");
                SetCmdExit(2);
                return;
            }
        }
        const rdp::RdpServerStatus st = pkg::GlobalRdpUnlock(sid, /*auth_verified=*/true);
        if (st != rdp::RdpServerStatus::Ok)
        {
            OutStr("RDP UNLOCK: failed (");
            OutStr(pkg::RdpServerStatusName(st));
            OutLn(")");
            SetCmdExit(1);
            return;
        }
        OutLn("RDP UNLOCKED: session active (re-bind with 'rdp bind <sid>' to resume streaming)");
        SetCmdExit(0);
        return;
    }

    if (TokEq(sub, "listen"))
    {
        CmdRdpListen(toks, ntok);
        return;
    }

    if (TokEq(sub, "close"))
    {
        if (!IsCurrentUserAdmin())
        {
            OutLn("RDP CLOSE: DENIED (admin role required)");
            SetCmdExit(1);
            return;
        }
        pkg::GlobalRdpClose();
        OutLn("RDP CLOSED");
        SetCmdExit(0);
        return;
    }

    OutStr("RDP: unknown subcommand '");
    OutStr(sub);
    OutLn("'");
    PrintRdpUsage();
    SetCmdExit(2);
}

void SetShellRdpListenerOps(const RdpListenerShellOps* ops)
{
    g_listener_ops = ops;
}

void CmdRdp(u32 argc, char** argv)
{
    char joined[kArgBufCap] = {};
    JoinArgvTail(argc, argv, joined);
    CmdRdp(joined);
}

#if defined(DUETOS_HOST_TEST)
void SetShellPkgRdpHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                             i32* last_exit_out)
{
    g_host_is_admin = is_admin_fn;
    g_host_out = out_fn;
    g_host_out_ctx = out_ctx;
    g_host_last_exit = last_exit_out;
}
#endif

} // namespace duetos::core::shell::internal
