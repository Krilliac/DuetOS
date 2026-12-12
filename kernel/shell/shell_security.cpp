/*
 * DuetOS — kernel shell: account / authentication commands.
 *
 * Sibling TU of shell.cpp. Houses users / useradd / userdel /
 * passwd / logout / su / login. Every handler is a thin wrapper
 * around auth.h plus admin-gating inside the function body so
 * the kernel-side API stays pure data-access and is callable
 * from the login gate without capability juggling.
 */

#include "shell/shell_internal.h"

#include "core/session_restore.h"
#include "security/auth.h"
#include "security/login.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/console.h"
#include "security/attack_sim.h"
#include "security/broker.h"
#include "security/cap_audit.h"
#include "security/event_ring.h"
#include "security/grace.h"
#include "security/exception_id.h"
#include "security/guard.h"
#include "security/policy.h"
#include "security/purple_team.h"
#include "security/rbac.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// Which console the running line came from. Kernel shell lines only ever
// run on kernel tasks (a user process cannot dispatch one), one per input:
//   - a drsh session task binds itself Remote around each line
//     (net/drsh/drsh_shell.cpp, AuthTaskChannelBind): the explicit binding
//     wins;
//   - the serial-input pump (core/serial_input.cpp, kernel task
//     "serial-input", a name kernel code chose) runs ShellSubmit for a line
//     ended on COM1: Serial;
//   - every other feeder (PS/2 / HID keyboard reader, desktop) is Local.
duetos::core::AuthChannel ShellLineChannel()
{
    using duetos::core::AuthChannel;
    const sched::Task* t = sched::CurrentTask();
    const char* name = (t != nullptr) ? sched::TaskName(t) : nullptr;
    const AuthChannel by_task =
        (name != nullptr && StrEq(name, "serial-input")) ? AuthChannel::Serial : AuthChannel::Local;
    return duetos::core::AuthTaskChannelOr(sched::CurrentTaskId(), by_task);
}

const char* RoleName(AuthRole r)
{
    switch (r)
    {
    case AuthRole::Admin:
        return "admin";
    case AuthRole::User:
        return "user";
    case AuthRole::Guest:
        return "guest";
    default:
        return "?";
    }
}

AuthRole RoleFromArg(const char* s)
{
    if (StrEq(s, "admin"))
        return AuthRole::Admin;
    if (StrEq(s, "guest"))
        return AuthRole::Guest;
    return AuthRole::User;
}

// Shell pseudo-process state — the broker's target for shell-side
// elevation grants. RequireCap (just below) and the elevate /
// roles / elevations commands (further down) all consult these.
constexpr u64 kShellPseudoPid = ~0ull;
inline duetos::core::Process g_shell_proc{};
inline bool g_shell_proc_initialized = false;

inline void EnsureShellProcInitialized()
{
    if (g_shell_proc_initialized)
        return;
    g_shell_proc.pid = kShellPseudoPid;
    g_shell_proc_initialized =
        duetos::core::AuthorizationCreateTrusted(duetos::core::CapSetEmpty(), duetos::core::CapSetTrusted(),
                                                 duetos::core::kTickBudgetTrusted, &g_shell_proc.authorization);
}

inline void ClearShellElevation()
{
    EnsureShellProcInitialized();
    duetos::security::GraceCacheExpirePid(kShellPseudoPid);
    duetos::core::ProcessCapsDisableMask(&g_shell_proc, duetos::core::CapSetTrusted().bits);
}

} // namespace

bool RequireCap(::duetos::core::Cap cap, const char* cmd)
{
    using namespace duetos::core;
    using namespace duetos::security;

    if (AuthIsAdmin())
        return true;

    // Process authority owns the deadline. Grace-cache rows are only
    // prompt-suppression metadata and may be evicted independently.
    EnsureShellProcInitialized();
    if (ProcessHasCap(&g_shell_proc, cap))
        return true;

    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWrite(" REQUIRES CAP ");
    ConsoleWriteln(CapName(cap));

    // Hint path: if the active user's roles WOULD grant this cap,
    // tell them which elevate command to run. Without this hint
    // an unhelpful user just sees "denied" and never discovers the
    // broker UX.
    const char* user = AuthCurrentUserName();
    RoleId resolved = kRbacRoleInvalid;
    if (user != nullptr && RbacResolveElevation(user, cap, &resolved, nullptr))
    {
        ConsoleWrite("  (your roles allow this — run `elevate ");
        // CapName returns "kCapFsWrite" etc. The elevate command
        // accepts the "kCap" prefix as well, but the friendlier
        // form is without — strip it for the hint.
        const char* n = CapName(cap);
        if (n[0] == 'k' && n[1] == 'C' && n[2] == 'a' && n[3] == 'p')
            n += 4;
        ConsoleWrite(n);
        ConsoleWriteln("` to authenticate)");
    }

    duetos::core::Log(LogLevel::Warn, "shell", "cap-gated command denied");
    duetos::arch::SerialWrite("[shell] denied (cap): ");
    duetos::arch::SerialWrite(cmd);
    duetos::arch::SerialWrite("\n");
    return false;
}

bool RequireAdmin(const char* cmd)
{
    // Explicit administrator-role gate. Must NOT delegate to kCapFsWrite:
    // non-admin roles such as developer may elevate kCapFsWrite for builds
    // without acquiring hardware/kernel/exec/account privileges.
    if (AuthIsAdmin())
        return true;

    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWriteln(" REQUIRES ADMIN");
    duetos::core::Log(LogLevel::Warn, "shell", "admin-gated command denied");
    duetos::arch::SerialWrite("[shell] denied (non-admin): ");
    duetos::arch::SerialWrite(cmd);
    duetos::arch::SerialWrite("\n");
    return false;
}

void CmdUsers()
{
    if (duetos::core::AuthPersistenceBlocked())
    {
        ConsoleWriteln("AUTH STORE UNREADABLE; CHANGES WILL NOT BE SAVED (ADMIN: UNLOCK --AUTH-STORE)");
    }
    const u32 n = AuthAccountCount();
    ConsoleWrite("USERS (");
    WriteU64Dec(n);
    ConsoleWriteln(" accounts)");
    const char* active = AuthCurrentUserName();
    for (u32 i = 0; i < n; ++i)
    {
        AccountView v = {};
        if (!AuthAccountAt(i, &v))
            continue;
        ConsoleWrite("  ");
        ConsoleWrite(v.username);
        ConsoleWrite("  [");
        ConsoleWrite(RoleName(v.role));
        ConsoleWrite("]");
        if (!v.has_password)
        {
            ConsoleWrite("  (no password)");
        }
        if (v.locked)
        {
            ConsoleWrite("  LOCKED");
        }
        if (v.failed_attempts > 0)
        {
            ConsoleWrite("  fails=");
            WriteU64Dec(v.failed_attempts);
        }
        ConsoleWrite("  logins=");
        WriteU64Dec(v.total_logins);
        if (active[0] != '\0' && StrEq(active, v.username))
        {
            ConsoleWrite("  *");
        }
        ConsoleWriteChar('\n');
    }
}

void CmdUnlock(u32 argc, char** argv)
{
    if (!AuthIsAdmin())
    {
        ConsoleWriteln("UNLOCK: PERMISSION DENIED (ADMIN ONLY)");
        return;
    }
    if (argc < 2)
    {
        ConsoleWriteln("UNLOCK: USAGE: UNLOCK <NAME> | UNLOCK --auth-store <ADMIN-PASSWORD>");
        return;
    }
    // Recovery for an unreadable sealed account store (AuthInit kept it and
    // runs this boot RAM-only): replace it with the current accounts.
    if (StrEq(argv[1], "--auth-store"))
    {
        if (!duetos::core::AuthPersistenceBlocked())
        {
            ConsoleWriteln("UNLOCK: AUTH STORE IS READABLE; NOTHING TO REPLACE");
            return;
        }
        // Overwriting the kept store destroys it: the admin re-enters their
        // password, from the console that owns the session.
        if (argc < 3)
        {
            ConsoleWriteln("UNLOCK: --auth-store OVERWRITES THE KEPT STORE AND NEEDS YOUR PASSWORD");
            ConsoleWriteln("UNLOCK: USAGE: UNLOCK --auth-store <ADMIN-PASSWORD>");
            return;
        }
        using duetos::core::AuthReplaceResult;
        switch (duetos::core::AuthReplaceUnreadableStore(ShellLineChannel(), argv[2]))
        {
        case AuthReplaceResult::Replaced:
            ConsoleWriteln("UNLOCK: UNREADABLE AUTH STORE REPLACED; CHANGES ARE SAVED AGAIN");
            return;
        case AuthReplaceResult::WrongChannel:
            ConsoleWriteln("UNLOCK: REFUSED: RUN IT FROM THE CONSOLE THAT OWNS THE ADMIN SESSION");
            return;
        case AuthReplaceResult::RemoteRefused:
            ConsoleWriteln("UNLOCK: REFUSED: NOT ALLOWED FROM A REMOTE SHELL OR A REMOTE SESSION");
            return;
        case AuthReplaceResult::BadPassword:
            ConsoleWriteln("UNLOCK: REFUSED: WRONG PASSWORD");
            return;
        case AuthReplaceResult::NotBlocked:
            ConsoleWriteln("UNLOCK: AUTH STORE IS READABLE; NOTHING TO REPLACE");
            return;
        case AuthReplaceResult::NotAdmin:
        case AuthReplaceResult::SessionChanged:
            ConsoleWriteln("UNLOCK: REFUSED: ADMIN SESSION CHANGED");
            return;
        case AuthReplaceResult::SaveFailed:
            break;
        }
        ConsoleWriteln("UNLOCK: FAILED TO SAVE THE AUTH STORE");
        return;
    }
    if (!AuthUnlockUser(argv[1]))
    {
        ConsoleWriteln("UNLOCK: FAILED (UNKNOWN USER)");
        return;
    }
    ConsoleWrite("UNLOCK: CLEARED LOCKOUT FOR ");
    ConsoleWriteln(argv[1]);
}

void CmdUseradd(u32 argc, char** argv)
{
    if (!AuthIsAdmin())
    {
        ConsoleWriteln("USERADD: PERMISSION DENIED (ADMIN ONLY)");
        return;
    }
    if (argc < 3)
    {
        ConsoleWriteln("USERADD: USAGE: USERADD <NAME> <PASSWORD> [ROLE]");
        ConsoleWriteln("  ROLE: admin | user (default) | guest");
        return;
    }
    const AuthRole role = (argc >= 4) ? RoleFromArg(argv[3]) : AuthRole::User;
    if (!AuthAddUser(argv[1], argv[2], role))
    {
        ConsoleWriteln("USERADD: FAILED (DUPLICATE, FULL TABLE, OR INVALID NAME/PASSWORD)");
        return;
    }
    ConsoleWrite("USERADD: CREATED ");
    ConsoleWrite(argv[1]);
    ConsoleWrite(" [");
    ConsoleWrite(RoleName(role));
    ConsoleWriteln("]");
}

void CmdUserdel(u32 argc, char** argv)
{
    if (!AuthIsAdmin())
    {
        ConsoleWriteln("USERDEL: PERMISSION DENIED (ADMIN ONLY)");
        return;
    }
    if (argc < 2)
    {
        ConsoleWriteln("USERDEL: USAGE: USERDEL <NAME>");
        return;
    }
    if (!AuthDeleteUser(argv[1]))
    {
        ConsoleWriteln("USERDEL: FAILED (UNKNOWN USER OR LAST ADMIN)");
        return;
    }
    ConsoleWrite("USERDEL: REMOVED ");
    ConsoleWriteln(argv[1]);
}

void CmdPasswd(u32 argc, char** argv)
{
    // Self-service flow: `passwd <old> <new>` — change the
    // current user's password. Admin flow: `passwd <name>
    // <new> --force` — force-set another user's password.
    const char* me = AuthCurrentUserName();
    if (me[0] == '\0')
    {
        ConsoleWriteln("PASSWD: NO ACTIVE SESSION");
        return;
    }
    if (argc == 3)
    {
        if (!AuthChangePassword(me, argv[1], argv[2]))
        {
            ConsoleWriteln("PASSWD: FAILED (WRONG OLD PASSWORD OR INVALID NEW PASSWORD)");
            return;
        }
        ConsoleWriteln("PASSWD: PASSWORD UPDATED");
        return;
    }
    if (argc == 4)
    {
        if (!AuthIsAdmin())
        {
            ConsoleWriteln("PASSWD: PERMISSION DENIED (ADMIN ONLY FOR FORCE RESET)");
            return;
        }
        if (!StrEq(argv[3], "--force"))
        {
            ConsoleWriteln("PASSWD: USAGE: PASSWD <USER> <NEW_PW> --force");
            return;
        }
        if (!AuthChangePassword(argv[1], nullptr, argv[2]))
        {
            ConsoleWriteln("PASSWD: FAILED (UNKNOWN USER OR INVALID PASSWORD)");
            return;
        }
        ConsoleWrite("PASSWD: PASSWORD FOR ");
        ConsoleWrite(argv[1]);
        ConsoleWriteln(" UPDATED");
        return;
    }
    ConsoleWriteln("PASSWD: USAGE:");
    ConsoleWriteln("  PASSWD <OLD_PW> <NEW_PW>                (SELF-SERVICE)");
    ConsoleWriteln("  PASSWD <USER> <NEW_PW> --force          (ADMIN RESET)");
}

void CmdLogout()
{
    ClearShellElevation();
    if (!AuthIsAuthenticated())
    {
        ConsoleWriteln("LOGOUT: NO ACTIVE SESSION");
        return;
    }
    ConsoleWrite("LOGOUT: GOODBYE, ");
    ConsoleWriteln(AuthCurrentUserName());
    // Snapshot theme + window positions before the gate goes
    // back up — the next login should land in the same desktop
    // layout the user just left.
    duetos::core::SessionRestoreSave();
    LoginReopen();
}

void CmdSu(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("SU: USAGE: SU <USER> <PASSWORD>");
        return;
    }
    if (!duetos::core::AuthLoginOn(argv[1], argv[2], ShellLineChannel()))
    {
        ConsoleWriteln("SU: AUTHENTICATION FAILED");
        return;
    }
    ClearShellElevation();
    ConsoleWrite("SU: SWITCHED TO ");
    ConsoleWriteln(argv[1]);
}

void CmdLoginCmd(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("LOGIN: USAGE: LOGIN <USER> <PASSWORD>");
        return;
    }
    // First-boot one-time password (A-S3): AuthLogin refuses it, so the
    // shell path, like the login gate, must change it before logging in.
    if (duetos::core::AuthPasswordChangeRequired(argv[1]))
    {
        constexpr u32 kMinNewPasswordChars = 8;
        if (argc < 4)
        {
            ConsoleWriteln("LOGIN: ONE-TIME PASSWORD MUST BE CHANGED: LOGIN <USER> <ONE-TIME> <NEW>");
            return;
        }
        u32 new_len = 0;
        while (argv[3][new_len] != '\0')
        {
            ++new_len;
        }
        if (new_len < kMinNewPasswordChars || StrEq(argv[2], argv[3]))
        {
            ConsoleWriteln("LOGIN: NEW PASSWORD MUST BE 8+ CHARACTERS AND DIFFER FROM THE ONE-TIME PASSWORD");
            return;
        }
        // Pre-verify through the counted, lockout-aware one-time path;
        // AuthChangePassword alone does not count failures.
        if (!duetos::core::AuthVerifyOneTimePassword(argv[1], argv[2]) ||
            !duetos::core::AuthChangePassword(argv[1], argv[2], argv[3]) ||
            !duetos::core::AuthLoginOn(argv[1], argv[3], ShellLineChannel()))
        {
            ConsoleWriteln("LOGIN: AUTHENTICATION FAILED");
            return;
        }
        ClearShellElevation();
        ConsoleWrite("LOGIN: PASSWORD CHANGED. WELCOME, ");
        ConsoleWriteln(argv[1]);
        return;
    }
    if (!duetos::core::AuthLoginOn(argv[1], argv[2], ShellLineChannel()))
    {
        ConsoleWriteln("LOGIN: AUTHENTICATION FAILED");
        return;
    }
    ClearShellElevation();
    ConsoleWrite("LOGIN: WELCOME, ");
    ConsoleWriteln(argv[1]);
}

void CmdIdleLock(u32 argc, char** argv)
{
    using duetos::core::IdleLockSetThresholdSeconds;
    using duetos::core::IdleLockThresholdSeconds;
    using duetos::core::InputLastActivityTicks;

    if (argc < 2 || StrEq(argv[1], "show") || StrEq(argv[1], "status"))
    {
        const u32 secs = IdleLockThresholdSeconds();
        ConsoleWrite("IDLELOCK: threshold=");
        WriteU64Dec(secs);
        ConsoleWrite(" sec");
        if (secs == 0)
        {
            ConsoleWrite(" (DISABLED)");
        }
        ConsoleWriteln("");
        ConsoleWrite("IDLELOCK: last_activity_tick=");
        WriteU64Dec(InputLastActivityTicks());
        ConsoleWriteln("");
        return;
    }
    if (StrEq(argv[1], "off") || StrEq(argv[1], "disable"))
    {
        if (!RequireAdmin("IDLELOCK SET"))
            return;
        IdleLockSetThresholdSeconds(0);
        ConsoleWriteln("IDLELOCK: disabled");
        return;
    }
    if (StrEq(argv[1], "set") && argc >= 3)
    {
        if (!RequireAdmin("IDLELOCK SET"))
            return;
        const i64 secs = ParseInt(argv[2]);
        if (secs < 0 || secs > 86400)
        {
            ConsoleWriteln("IDLELOCK: seconds out of range (0..86400; 0 disables)");
            return;
        }
        IdleLockSetThresholdSeconds(static_cast<u32>(secs));
        ConsoleWrite("IDLELOCK: threshold set to ");
        WriteU64Dec(secs);
        ConsoleWriteln(" sec");
        return;
    }
    ConsoleWriteln("IDLELOCK: usage: idlelock <show|set <seconds>|off>");
}

// `guard except` — the operator-facing exception surface.
//
//   guard except              list current exceptions
//   guard except add <sha256> pre-approve an image by digest
//   guard except del <index>  revoke one
//
// Listing is unprivileged (an allowlist is configuration, not a
// secret, and an operator being able to SEE what is excepted is
// what makes the mechanism auditable). Mutation is capability-
// gated: adding an exception is exactly "let this image past the
// image-load gate", so it carries the same cap as flipping the
// guard mode. A guest PE has no route to either — the shell is a
// kernel-side console, and every mutating branch below re-checks
// the cap rather than trusting the caller's earlier check.
void CmdGuardExcept(u32 argc, char** argv)
{
    namespace sec = duetos::security;

    if (argc < 3 || StrEq(argv[2], "list"))
    {
        ConsoleWrite("GUARD EXCEPTIONS: ");
        WriteU64Dec(sec::GuardExceptionCount());
        ConsoleWrite(" (");
        WriteU64Dec(sec::GuardCmdlineSeededCount());
        ConsoleWriteln(" from boot cmdline)");
        for (u32 i = 0; i < sec::GuardExceptionCount(); ++i)
        {
            u8 h[32];
            if (!sec::GuardExceptionGet(i, h))
                continue;
            char hex[sec::kImageDigestHexChars + 1];
            sec::FormatHexDigest(h, hex);
            hex[sec::kImageDigestHexChars] = '\0';
            ConsoleWrite("  [");
            WriteU64Dec(i);
            ConsoleWrite("] ");
            ConsoleWriteln(hex);
        }
        ConsoleWriteln("USAGE: GUARD EXCEPT [LIST | ADD <sha256> | DEL <index>]");
        return;
    }

    if (StrEq(argv[2], "add"))
    {
        if (!RequireCap(duetos::core::kCapDebug, "GUARD EXCEPT ADD"))
            return;
        if (argc < 4)
        {
            ConsoleWriteln("USAGE: GUARD EXCEPT ADD <64-hex-sha256>");
            return;
        }
        u8 h[32];
        const u32 len = static_cast<u32>(duetos::core::StrLen(argv[3]));
        if (!sec::ParseHexDigest(argv[3], len, h))
        {
            ConsoleWriteln("GUARD EXCEPT: NOT A 64-CHAR SHA-256 DIGEST");
            return;
        }
        sec::GuardRememberAllow(h);
        ConsoleWriteln("GUARD EXCEPT: ADDED");
        return;
    }

    if (StrEq(argv[2], "del"))
    {
        if (!RequireCap(duetos::core::kCapDebug, "GUARD EXCEPT DEL"))
            return;
        if (argc < 4)
        {
            ConsoleWriteln("USAGE: GUARD EXCEPT DEL <index>");
            return;
        }
        u64 idx = 0;
        if (!ParseU64Str(argv[3], &idx) || !sec::GuardForgetException(static_cast<u32>(idx)))
        {
            ConsoleWriteln("GUARD EXCEPT: NO SUCH INDEX");
            return;
        }
        ConsoleWriteln("GUARD EXCEPT: REMOVED");
        return;
    }

    ConsoleWriteln("USAGE: GUARD EXCEPT [LIST | ADD <sha256> | DEL <index>]");
}

void CmdGuard(u32 argc, char** argv)
{
    // Show / control the security guard.
    //   guard                  status line
    //   guard on | advisory    switch to advisory mode
    //   guard enforce          switch to enforce mode (prompts on Warn/Deny)
    //   guard off              disable the guard entirely (use sparingly)
    //   guard test             re-run GuardSelfTest
    namespace sec = duetos::security;
    if (argc < 2)
    {
        ConsoleWrite("GUARD MODE   : ");
        ConsoleWriteln(sec::GuardModeName(sec::GuardMode()));
        ConsoleWrite("SCANS  : ");
        WriteU64Hex(sec::GuardScanCount(), 0);
        ConsoleWriteln("");
        ConsoleWrite("ALLOW  : ");
        WriteU64Hex(sec::GuardAllowCount(), 0);
        ConsoleWriteln("");
        ConsoleWrite("WARN   : ");
        WriteU64Hex(sec::GuardWarnCount(), 0);
        ConsoleWriteln("");
        ConsoleWrite("DENY   : ");
        WriteU64Hex(sec::GuardDenyCount(), 0);
        ConsoleWriteln("");
        const sec::Report* last = sec::GuardLastReport();
        if (last != nullptr && last->finding_count > 0)
        {
            ConsoleWrite("LAST REPORT FINDINGS: ");
            WriteU64Hex(last->finding_count, 0);
            ConsoleWriteln("");
        }
        ConsoleWrite("EXCEPT : ");
        WriteU64Dec(sec::GuardExceptionCount());
        if (sec::GuardCmdlineSeededCount() > 0)
        {
            // A boot that ran pre-authorised must say so on the
            // status line, not only in the boot log an operator may
            // never scroll back to.
            ConsoleWrite(" (");
            WriteU64Dec(sec::GuardCmdlineSeededCount());
            ConsoleWrite(" SEEDED FROM BOOT CMDLINE)");
        }
        ConsoleWriteln("");
        ConsoleWriteln("USAGE: GUARD [ON|ADVISORY|ENFORCE|OFF|TEST|EXCEPT]");
        return;
    }
    // Mutating subcommands change the kernel's security posture
    // and must be admin-gated so a passwordless guest can't flip
    // the guard to Off and disable image-load protection. Status
    // read above is harmless (just counters).
    if (StrEq(argv[1], "on") || StrEq(argv[1], "advisory"))
    {
        // GUARD MODE flips kernel-wide security policy — bound it
        // to kCapDebug so an unprivileged user can't quietly turn
        // image-load protection off.
        if (!RequireCap(duetos::core::kCapDebug, "GUARD MODE"))
            return;
        sec::SetGuardMode(sec::Mode::Advisory);
        ConsoleWriteln("GUARD: ADVISORY (logs, never blocks)");
        return;
    }
    if (StrEq(argv[1], "enforce"))
    {
        if (!RequireCap(duetos::core::kCapDebug, "GUARD MODE"))
            return;
        sec::SetGuardMode(sec::Mode::Enforce);
        ConsoleWriteln("GUARD: ENFORCE (prompts on Warn/Deny, default-deny on timeout)");
        return;
    }
    if (StrEq(argv[1], "off"))
    {
        if (!RequireCap(duetos::core::kCapDebug, "GUARD MODE"))
            return;
        sec::SetGuardMode(sec::Mode::Off);
        ConsoleWriteln("GUARD: OFF (all images pass through)");
        return;
    }
    if (StrEq(argv[1], "test"))
    {
        if (!RequireAdmin("GUARD TEST"))
            return;
        sec::GuardSelfTest();
        ConsoleWriteln("(self-test output on COM1)");
        return;
    }
    if (StrEq(argv[1], "except"))
    {
        CmdGuardExcept(argc, argv);
        return;
    }
    ConsoleWriteln("GUARD: UNKNOWN SUBCOMMAND");
}

void CmdAttackSim()
{
    duetos::security::AttackSimRun();
    const auto& s = duetos::security::AttackSimSummary();
    ConsoleWrite("ATTACK SIM COMPLETE: ");
    WriteU64Dec(s.passed);
    ConsoleWrite(" passed, ");
    WriteU64Dec(s.failed);
    ConsoleWrite(" failed, ");
    WriteU64Dec(s.skipped);
    ConsoleWriteln(" skipped");
    for (u64 i = 0; i < s.count; ++i)
    {
        ConsoleWrite("  [");
        ConsoleWrite(duetos::security::AttackOutcomeName(s.results[i].outcome));
        ConsoleWrite("] ");
        ConsoleWrite(s.results[i].name);
        ConsoleWrite(" -> ");
        ConsoleWriteln(s.results[i].detector);
    }
}

void CmdSecEvents(u32 argc, char** argv)
{
    namespace sec = duetos::security;
    u64 n = 32;
    if (argc >= 2)
    {
        // Parse a small unsigned decimal. Bad input falls back to default.
        u64 parsed = 0;
        bool any = false;
        for (const char* p = argv[1]; *p != '\0'; ++p)
        {
            if (*p < '0' || *p > '9')
            {
                any = false;
                break;
            }
            parsed = parsed * 10 + static_cast<u64>(*p - '0');
            any = true;
        }
        if (any)
            n = parsed;
    }
    const auto stats = sec::EventRingStatsRead();
    ConsoleWrite("SECEVENTS: published=");
    WriteU64Dec(stats.published_total);
    ConsoleWrite(" dropped_oldest=");
    WriteU64Dec(stats.dropped_oldest);
    ConsoleWrite(" capacity=");
    WriteU64Dec(stats.capacity);
    ConsoleWriteln("");
    ConsoleWriteln("(detailed event lines on COM1)");
    sec::EventRingDumpRecent(n);
}

void CmdPolicy(u32 argc, char** argv)
{
    namespace sec = duetos::security;
    if (argc < 2 || StrEq(argv[1], "show"))
    {
        const auto snap = sec::PolicyCurrent();
        ConsoleWrite("POLICY PROFILE : ");
        ConsoleWriteln(sec::PolicyProfileName(snap.profile));
        ConsoleWrite("GUARD          : ");
        ConsoleWriteln(sec::GuardModeName(snap.guard_mode));
        ConsoleWrite("PERSISTENCE    : ");
        ConsoleWriteln(snap.persistence_mode == sec::PersistenceMode::Deny ? "DENY" : "ADVISORY");
        ConsoleWrite("BLOCKGUARD     : ");
        ConsoleWriteln(snap.write_guard_mode == duetos::drivers::storage::WriteGuardMode::Deny       ? "DENY"
                       : snap.write_guard_mode == duetos::drivers::storage::WriteGuardMode::Advisory ? "ADVISORY"
                                                                                                     : "OFF");
        ConsoleWriteln("USAGE: POLICY [SHOW|SET <PROFILE>|DIFF <PROFILE>]");
        return;
    }
    if (StrEq(argv[1], "set") && argc >= 3)
    {
        if (!RequireAdmin("POLICY SET"))
            return;
        sec::PolicyProfile p = sec::PolicyProfile::Default;
        if (StrEq(argv[2], "default") || StrEq(argv[2], "DEFAULT"))
            p = sec::PolicyProfile::Default;
        else if (StrEq(argv[2], "lab") || StrEq(argv[2], "LAB"))
            p = sec::PolicyProfile::Lab;
        else if (StrEq(argv[2], "production") || StrEq(argv[2], "PRODUCTION") || StrEq(argv[2], "prod"))
            p = sec::PolicyProfile::Production;
        else if (StrEq(argv[2], "forensic") || StrEq(argv[2], "FORENSIC"))
            p = sec::PolicyProfile::Forensic;
        else
        {
            ConsoleWriteln("POLICY: UNKNOWN PROFILE (use default|lab|production|forensic)");
            return;
        }
        sec::PolicySet(p, 0);
        ConsoleWrite("POLICY SET TO ");
        ConsoleWriteln(sec::PolicyProfileName(p));
        return;
    }
    if (StrEq(argv[1], "diff") && argc >= 3)
    {
        ConsoleWriteln("(policy diff: see COM1 — not yet wired into console)");
        return;
    }
    ConsoleWriteln("POLICY: UNKNOWN SUBCOMMAND");
}

// ---------------------------------------------------------------
// RBAC + elevation broker surface.
//
// `elevate <cap>`   — prompt for the current user's password and,
//                     on success, install a bounded lease on the
//                     kernel shell's pseudo-process. Future shell
//                     commands consume its effective snapshot.
// `elevate off`     — clear durable and leased live authority while
//                     preserving the pseudo-process grant ceiling.
// `roles [me]`      — list every registered role (or, with `me`,
//                     the roles the active session belongs to).
// `elevations`      — dump the live grace-cache rows so the
//                     operator can see what is currently elevated
//                     and how long is left.
//
// The pseudo-process is a `core::Process` with a sentinel pid; the
// broker installs its lease and keys cache metadata against that pid
// the same way it would for a real ring-3 process.
// ---------------------------------------------------------------
namespace
{

duetos::core::Cap ParseCapArg(const char* s)
{
    if (s == nullptr || s[0] == '\0')
        return duetos::core::kCapNone;
    // Accept both "FsWrite" and "kCapFsWrite" forms.
    for (u32 c = 1; c < static_cast<u32>(duetos::core::kCapCount); ++c)
    {
        const char* name = duetos::core::CapName(static_cast<duetos::core::Cap>(c));
        if (name == nullptr)
            continue;
        if (StrEq(s, name))
            return static_cast<duetos::core::Cap>(c);
        // Tolerate the "kCap" prefix being omitted.
        if (name[0] == 'k' && name[1] == 'C' && name[2] == 'a' && name[3] == 'p')
        {
            if (StrEq(s, name + 4))
                return static_cast<duetos::core::Cap>(c);
        }
    }
    return duetos::core::kCapNone;
}

void PrintCapBundle(u64 mask)
{
    bool first = true;
    for (u32 c = 1; c < static_cast<u32>(duetos::core::kCapCount); ++c)
    {
        if ((mask & (1ULL << c)) == 0)
            continue;
        if (!first)
            ConsoleWrite(", ");
        ConsoleWrite(duetos::core::CapName(static_cast<duetos::core::Cap>(c)));
        first = false;
    }
    if (first)
        ConsoleWrite("(empty)");
}

} // namespace

bool ShellIsElevatedNow()
{
    EnsureShellProcInitialized();
    // Cache metadata and Process authority expire independently; the
    // Process snapshot is authoritative for the shell operation.
    duetos::security::GraceCacheReap();
    return duetos::core::ProcessCapsSnapshot(&g_shell_proc).bits != 0;
}

void CmdElevate(u32 argc, char** argv)
{
    EnsureShellProcInitialized();
    if (argc < 2)
    {
        ConsoleWriteln("ELEVATE: USAGE:");
        ConsoleWriteln("  ELEVATE <CAP>           prompt + grant cap for grace window");
        ConsoleWriteln("  ELEVATE ROLE <NAME>     prompt once, grant every cap in role");
        ConsoleWriteln("  ELEVATE OFF             drop every active elevation");
        ConsoleWriteln("  (CAP example: FsWrite, NetAdmin, Debug — see ROLES)");
        return;
    }
    if (StrEq(argv[1], "off") || StrEq(argv[1], "OFF"))
    {
        duetos::security::GraceCacheExpirePid(kShellPseudoPid);
        duetos::core::ProcessCapsDisableMask(&g_shell_proc, duetos::core::CapSetTrusted().bits);
        ConsoleWriteln("ELEVATE: cleared shell elevation state");
        return;
    }
    if ((StrEq(argv[1], "role") || StrEq(argv[1], "ROLE")) && argc >= 3)
    {
        const duetos::security::RoleId rid = duetos::security::RbacFindRole(argv[2]);
        if (rid == duetos::security::kRbacRoleInvalid)
        {
            ConsoleWrite("ELEVATE: UNKNOWN ROLE '");
            ConsoleWrite(argv[2]);
            ConsoleWriteln("' — run ROLES to list");
            return;
        }
        duetos::security::Role r{};
        if (!duetos::security::RbacGetRole(rid, &r))
        {
            ConsoleWriteln("ELEVATE: failed to read role");
            return;
        }
        // Walk every cap in the role's bundle. Leases and prompt-
        // suppression metadata are per-cap, so each missing cap may
        // prompt independently and is denied if the active user's
        // roles do not also grant it.
        bool any_granted = false;
        bool any_denied = false;
        for (u32 c = 1; c < static_cast<u32>(duetos::core::kCapCount); ++c)
        {
            if ((r.policy.cap_mask & (1ULL << c)) == 0)
                continue;
            duetos::security::BrokerRequest req{};
            req.proc = &g_shell_proc;
            req.cap = static_cast<duetos::core::Cap>(c);
            req.reason = r.name;
            const auto o = duetos::security::BrokerRequestElevation(req);
            if (o == duetos::security::BrokerOutcome::Granted)
                any_granted = true;
            else
                any_denied = true;
            // First non-Granted that isn't a cache miss is a hard
            // stop — bail so we don't spam N password prompts.
            if (o == duetos::security::BrokerOutcome::Cancelled || o == duetos::security::BrokerOutcome::BadPassword ||
                o == duetos::security::BrokerOutcome::NoSession)
                break;
        }
        ConsoleWrite("ELEVATE ROLE ");
        ConsoleWrite(r.name);
        ConsoleWrite(": ");
        if (any_granted && !any_denied)
            ConsoleWriteln("full bundle granted");
        else if (any_granted)
            ConsoleWriteln("partial bundle granted (some caps denied by role gate)");
        else
            ConsoleWriteln("denied");
        return;
    }
    const duetos::core::Cap cap = ParseCapArg(argv[1]);
    if (cap == duetos::core::kCapNone)
    {
        ConsoleWrite("ELEVATE: UNKNOWN CAP '");
        ConsoleWrite(argv[1]);
        ConsoleWriteln("' — run ROLES to see available caps");
        return;
    }
    duetos::security::BrokerRequest req{};
    req.proc = &g_shell_proc;
    req.cap = cap;
    req.reason = argv[1];
    const auto outcome = duetos::security::BrokerRequestElevation(req);
    ConsoleWrite("ELEVATE: ");
    ConsoleWrite(duetos::security::BrokerOutcomeName(outcome));
    if (outcome == duetos::security::BrokerOutcome::Granted)
    {
        ConsoleWrite(" — cap ");
        ConsoleWrite(duetos::core::CapName(cap));
        ConsoleWriteln(" held for grace window");
    }
    else
    {
        ConsoleWriteln("");
    }
}

void CmdRoles(u32 argc, char** argv)
{
    if (argc >= 2 && (StrEq(argv[1], "me") || StrEq(argv[1], "ME")))
    {
        const char* who = AuthCurrentUserName();
        ConsoleWrite("ROLES FOR ");
        ConsoleWrite((who != nullptr && who[0] != '\0') ? who : "(no session)");
        ConsoleWriteln(":");
        const u32 mask = duetos::security::RbacAccountRoleMask(who);
        if (mask == 0)
        {
            ConsoleWriteln("  (none — no roles attached, broker will deny every request)");
            return;
        }
        const u32 n = duetos::security::RbacRoleCount();
        for (u32 i = 0; i < n; ++i)
        {
            duetos::security::Role r{};
            if (!duetos::security::RbacRoleAt(i, &r))
                continue;
            const duetos::security::RoleId id = duetos::security::RbacFindRole(r.name);
            if ((mask & (1u << id)) == 0)
                continue;
            ConsoleWrite("  ");
            ConsoleWrite(r.name);
            ConsoleWrite(" -> ");
            PrintCapBundle(r.policy.cap_mask);
            ConsoleWriteln("");
        }
        return;
    }
    const u32 n = duetos::security::RbacRoleCount();
    ConsoleWrite("ROLES (");
    WriteU64Dec(n);
    ConsoleWriteln("):");
    for (u32 i = 0; i < n; ++i)
    {
        duetos::security::Role r{};
        if (!duetos::security::RbacRoleAt(i, &r))
            continue;
        ConsoleWrite("  ");
        ConsoleWrite(r.name);
        ConsoleWrite("  caps: ");
        PrintCapBundle(r.policy.cap_mask);
        ConsoleWriteln("");
    }
}

void CmdRoleAdd(u32 argc, char** argv)
{
    if (!RequireAdmin("ROLEADD"))
        return;
    if (argc < 3)
    {
        ConsoleWriteln("ROLEADD: USAGE: ROLEADD <USER> <ROLE>");
        ConsoleWriteln("  Adds the role membership; user keeps any existing roles.");
        return;
    }
    const duetos::security::RoleId rid = duetos::security::RbacFindRole(argv[2]);
    if (rid == duetos::security::kRbacRoleInvalid)
    {
        ConsoleWrite("ROLEADD: UNKNOWN ROLE '");
        ConsoleWrite(argv[2]);
        ConsoleWriteln("'");
        return;
    }
    if (!duetos::security::RbacAddMembership(argv[1], rid))
    {
        ConsoleWriteln("ROLEADD: FAILED (membership table full, or bad user)");
        return;
    }
    ConsoleWrite("ROLEADD: ");
    ConsoleWrite(argv[1]);
    ConsoleWrite(" now a member of ");
    ConsoleWriteln(argv[2]);
}

void CmdRoleDel(u32 argc, char** argv)
{
    if (!RequireAdmin("ROLEDEL"))
        return;
    if (argc < 3)
    {
        ConsoleWriteln("ROLEDEL: USAGE: ROLEDEL <USER> <ROLE>");
        return;
    }
    const duetos::security::RoleId rid = duetos::security::RbacFindRole(argv[2]);
    if (rid == duetos::security::kRbacRoleInvalid)
    {
        ConsoleWrite("ROLEDEL: UNKNOWN ROLE '");
        ConsoleWrite(argv[2]);
        ConsoleWriteln("'");
        return;
    }
    if (!duetos::security::RbacRemoveMembership(argv[1], rid))
    {
        ConsoleWriteln("ROLEDEL: not a member (or unknown user)");
        return;
    }
    ConsoleWrite("ROLEDEL: ");
    ConsoleWrite(argv[1]);
    ConsoleWrite(" removed from ");
    ConsoleWriteln(argv[2]);
}

void CmdElevations()
{
    duetos::security::GraceCacheReap();
    const u32 n = duetos::security::GraceCacheLiveCount();
    ConsoleWrite("ELEVATIONS LIVE: ");
    WriteU64Dec(n);
    ConsoleWriteln("");
    for (u32 i = 0; i < n; ++i)
    {
        duetos::security::GraceEntry e{};
        if (!duetos::security::GraceCacheEntryAt(i, &e))
            continue;
        ConsoleWrite("  pid=");
        WriteU64Hex(e.pid, 0);
        ConsoleWrite("  cap=");
        ConsoleWrite(duetos::core::CapName(e.cap));
        ConsoleWrite("  expires_ns=");
        WriteU64Hex(e.deadline_ns, 0);
        ConsoleWriteln("");
    }
}

void CmdPurple()
{
    if (!RequireAdmin("PURPLE"))
        return;
    const auto s = duetos::security::PurpleTeamRunAll();
    ConsoleWrite("PURPLE: attacks=");
    WriteU64Dec(s.attacks_run);
    ConsoleWrite(" passed=");
    WriteU64Dec(s.attacks_passed);
    ConsoleWrite(" coverage=");
    WriteU64Dec(s.coverage_pct);
    ConsoleWriteln("%");
    ConsoleWrite("PURPLE: events_observed=");
    WriteU64Dec(s.events_observed);
    ConsoleWrite(" runbooks=");
    WriteU64Dec(s.runbooks_emitted);
    ConsoleWriteln("");
}

// ---------------------------------------------------------------
// caplog — operator-readout for the last N cap-gate denials.
//
// The `security::CapAuditTrace` hook fires for every cap-gated
// syscall and captures denials into a fixed 256-entry ring. This
// command drains the ring, newest-first, printing one row per
// denial: sequence, tick, pid, syscall #, missing cap. With no
// arguments, prints up to 32 rows. A numeric arg overrides the
// row cap, clamped at the ring's depth.
//
// Operator workflow: `caplog` after a workload to see what cap
// gates fired; cross-reference with the originating process's
// `ps` row + the syscall name table to identify which subsystem
// asked for something it didn't have.
// ---------------------------------------------------------------
void CmdCaplog(u32 argc, char** argv)
{
    u64 want = 32;
    if (argc >= 2)
    {
        u64 v = 0;
        bool ok = false;
        for (const char* s = argv[1]; *s != '\0'; ++s)
        {
            if (*s < '0' || *s > '9')
            {
                ok = false;
                break;
            }
            v = v * 10 + static_cast<u64>(*s - '0');
            ok = true;
        }
        if (!ok)
        {
            ConsoleWriteln("CAPLOG: USAGE: CAPLOG [COUNT]");
            return;
        }
        want = v;
    }
    if (want > 256)
        want = 256;
    duetos::security::CapAuditDenialRecord recs[256];
    const u64 got = duetos::security::CapAuditCopyRecentDenials(recs, want);
    ConsoleWrite("CAP-AUDIT: calls=");
    WriteU64Dec(duetos::security::CapAuditCallCount());
    ConsoleWrite(" denies=");
    WriteU64Dec(duetos::security::CapAuditDenyCount());
    ConsoleWrite(" ring-dropped=");
    WriteU64Dec(duetos::security::CapAuditDenialDropCount());
    ConsoleWriteln("");
    if (got == 0)
    {
        ConsoleWriteln("CAPLOG: NO DENIALS RECORDED");
        return;
    }
    ConsoleWriteln("  SEQ      TICK      PID  SYS#  MISSING-CAP");
    for (u64 i = 0; i < got; ++i)
    {
        const auto& r = recs[i];
        ConsoleWrite("  ");
        WriteU64Dec(r.sequence);
        ConsoleWrite("  ");
        WriteU64Dec(r.boot_tick);
        ConsoleWrite("  ");
        WriteU64Dec(r.proc_id);
        ConsoleWrite("  ");
        WriteU64Dec(r.syscall_number);
        ConsoleWrite("  ");
        ConsoleWriteln(duetos::core::CapName(r.missing));
    }
}

} // namespace duetos::core::shell::internal
