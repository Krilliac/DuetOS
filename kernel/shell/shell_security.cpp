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
#include "drivers/tpm/tpm_measure.h"
#include "security/auth.h"
#include "security/login.h"
#include "shell/shell.h"

#include "arch/x86_64/serial.h"
#include "drivers/video/console.h"
#include "drivers/video/widget.h"
#include "security/attack_sim.h"
#include "security/broker.h"
#include "security/cap_audit.h"
#include "net/drsh/drsh.h"
#include "security/event_ring.h"
#include "security/grace.h"
#include "security/exception_id.h"
#include "security/guard.h"
#include "security/local_presence.h"
#include "security/policy.h"
#include "security/purple_team.h"
#include "security/rbac.h"
#include "log/klog.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "sched/sched.h"

namespace duetos::core::shell::internal
{

// Which console the running line came from. Kernel shell lines only ever
// run on kernel tasks (a user process cannot dispatch one), and every
// non-local feeder binds its task around each line it runs
// (security/auth.h AuthTaskChannelBind):
//   - the serial-input pump (core/serial_input.cpp): Serial;
//   - a drsh session task (net/drsh/drsh_shell.cpp): Remote;
//   - unbound (PS/2 / HID keyboard reader, desktop): Local.
duetos::core::AuthChannel ShellLineChannel()
{
    return duetos::core::AuthTaskChannelOr(sched::CurrentTaskId(), duetos::core::AuthChannel::Local);
}

u64 ShellDesktopTurn()
{
    return ShellLineChannel() == duetos::core::AuthChannel::Local ? duetos::core::DesktopTurnNow() : 0;
}

bool ShellLineOwnsSession(duetos::core::AuthSessionSnapshot* out)
{
    const duetos::core::AuthSessionSnapshot s = duetos::core::AuthCurrentSession();
    if (out != nullptr)
        *out = s;
    return s.active && duetos::core::AuthSnapshotOwnedByLine(s, ShellLineChannel());
}

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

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

// Owner of the leases g_shell_proc holds: the line channel and the session
// generation (security/auth.h AuthSessionSnapshot) of the `elevate` that took
// them. g_shell_proc is one pseudo-process for every console, so without this
// stamp a lease taken on the keyboard would also pass RequireCap for COM1 and
// drsh lines. Packed into one word, so a reader can never pair one elevation's
// channel with another's generation:
//   (generation << 3) | (channel << 1) | 1   (0: no owner, nothing honoured).
// generation < 2^61 for any real boot (one increment per session write).
// Written with release / read with acquire from any shell task.
constinit u64 g_shell_elevation_owner = 0;

// 1 while an `elevate` (and its broker password prompt) runs on some console.
// Shell lines run on kernel tasks, which SchedKillByTid refuses (Protected),
// and the broker's prompt wait is not cancellable, so the destructor is the
// normal release. While held, g_shell_elevate_node also sits on the holding
// task's abandonable-ownership ledger (sched.h): if a holder ever dies with
// the slot held, the reaper frees it instead of wedging `elevate` on every
// console. drsh lines never reach the slot (CmdElevate refuses Remote first).
// Only the holder touches the node.
constinit u32 g_shell_elevate_in_flight = 0;
constinit duetos::sched::AbandonableOwnershipNode g_shell_elevate_node{};

void ReleaseAbandonedElevateSlot(duetos::sched::AbandonableOwnershipNode*)
{
    __atomic_store_n(&g_shell_elevate_in_flight, 0u, __ATOMIC_RELEASE);
}

// RAII holder of the one `elevate` slot (task context; not copyable).
// Claim + ledger registration, and untrack + release, each run with task
// cancellation deferred, so the slot is never held off the ledger.
class ElevateSlot
{
  public:
    ElevateSlot()
    {
        duetos::sched::ScopedTaskCancellationDeferral no_cancel;
        if (__atomic_exchange_n(&g_shell_elevate_in_flight, 1u, __ATOMIC_ACQ_REL) != 0u)
            return;
        g_shell_elevate_node =
            duetos::sched::AbandonableOwnershipNode{nullptr, nullptr, nullptr, &ReleaseAbandonedElevateSlot};
        if (!duetos::sched::SchedTrackCurrentAbandonableOwnership(&g_shell_elevate_node))
        {
            __atomic_store_n(&g_shell_elevate_in_flight, 0u, __ATOMIC_RELEASE);
            return;
        }
        m_held = true;
    }

    ~ElevateSlot()
    {
        if (!m_held)
            return;
        duetos::sched::ScopedTaskCancellationDeferral no_cancel;
        // Untrack fails only if this task no longer owns the node; then the
        // reaper (or nobody) owns the release, not us. With cancellation
        // deferred that should not happen for a live holder: say so loudly,
        // because the slot then stays set until the reaper runs.
        if (duetos::sched::SchedUntrackCurrentAbandonableOwnership(&g_shell_elevate_node))
            __atomic_store_n(&g_shell_elevate_in_flight, 0u, __ATOMIC_RELEASE);
        else
            KLOG_WARN("shell", "elevate slot: holder no longer owns its ledger node; slot left to the reaper");
    }

    ElevateSlot(const ElevateSlot&) = delete;
    ElevateSlot& operator=(const ElevateSlot&) = delete;

    bool Held() const { return m_held; }

  private:
    bool m_held = false;
};

constexpr u64 PackShellElevationOwner(duetos::core::AuthChannel channel, u64 generation)
{
    return (generation << 3) | (static_cast<u64>(channel) << 1) | 1u;
}

inline void ClearShellElevation()
{
    EnsureShellProcInitialized();
    __atomic_store_n(&g_shell_elevation_owner, u64{0}, __ATOMIC_RELEASE);
    duetos::security::GraceCacheExpirePid(kShellPseudoPid);
    duetos::core::ProcessCapsDisableMask(&g_shell_proc, duetos::core::CapSetTrusted().bits);
}

} // namespace

// True when the calling line may spend the shell elevation leases: it is the
// line that elevated, under the same session in the same state. A logout, a
// new login on any console, the COM1 re-mark or a role change all move the
// session generation, so a stale lease is never honoured even before the
// shell's own ClearShellElevation calls run (GUI logout, AuthSetRole).
// Callers check ProcessHasCap FIRST and this SECOND: `elevate` stamps the new
// owner before the broker publishes the lease (under the process cap lock),
// so a reader that saw the new lease also sees the new owner.
bool ShellElevationOwnedByLine()
{
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();
    if (!session.active)
        return false;
    return __atomic_load_n(&g_shell_elevation_owner, __ATOMIC_ACQUIRE) ==
           PackShellElevationOwner(ShellLineChannel(), session.generation);
}

namespace
{

// Before `elevate` asks the broker, and only once CmdElevate has checked that
// `line` owns the session whose `generation` it captured: if the held leases
// belong to another line or an older session state, drop them, so the broker
// cannot re-publish them on this line without a password (its live-lease fast
// path), and stamp this line as the owner. The stamp precedes any new lease
// (see ShellElevationOwnedByLine).
void ClaimShellElevationForLine(duetos::core::AuthChannel line, u64 generation)
{
    const u64 owner = PackShellElevationOwner(line, generation);
    if (__atomic_load_n(&g_shell_elevation_owner, __ATOMIC_ACQUIRE) == owner)
        return;
    ClearShellElevation();
    __atomic_store_n(&g_shell_elevation_owner, owner, __ATOMIC_RELEASE);
}

} // namespace

// The admin rule for a shell line (security/auth.h AuthSnapshotAdminOnLine):
// role and session console from one auth snapshot, compared with the
// console this line arrived on. A command typed on COM1 or a drsh line while
// a keyboard admin is logged in is not an admin command; a drsh line passes
// only for a session opened by `login` on drsh itself.
bool ShellLineIsAdmin()
{
    return duetos::core::AuthSnapshotAdminOnLine(duetos::core::AuthCurrentSession(), ShellLineChannel());
}

bool RequireCap(::duetos::core::Cap cap, const char* cmd)
{
    using namespace duetos::core;
    using namespace duetos::security;

    if (ShellLineIsAdmin())
        return true;

    // Process authority owns the deadline. Grace-cache rows are only
    // prompt-suppression metadata and may be evicted independently.
    // The lease must also belong to this line and session state; the
    // lease is read before its owner (ShellElevationOwnedByLine).
    EnsureShellProcInitialized();
    if (ProcessHasCap(&g_shell_proc, cap) && ShellElevationOwnedByLine())
        return true;

    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWrite(" REQUIRES CAP ");
    ConsoleWriteln(CapName(cap));

    // Hint path: if the active user's roles WOULD grant this cap,
    // tell them which elevate command to run. Without this hint
    // an unhelpful user just sees "denied" and never discovers the
    // broker UX. Only for a line `elevate` would serve (CmdElevate's
    // rule): it owns the session and is not a drsh line. The user name
    // is a second read, but it only picks the hint text.
    const duetos::core::AuthChannel line = ShellLineChannel();
    const bool line_may_elevate = AuthSnapshotOwnedByLine(AuthCurrentSession(), line) && line != AuthChannel::Remote;
    const char* user = AuthCurrentUserName();
    RoleId resolved = kRbacRoleInvalid;
    if (line_may_elevate && user != nullptr && RbacResolveElevation(user, cap, &resolved, nullptr))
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
    // The role is the calling line's, not the console-global one: one auth
    // snapshot plus this line's channel (ShellLineIsAdmin's rule). The
    // denial does not say whether an admin session is open elsewhere.
    if (ShellLineIsAdmin())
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

bool RequirePowerRight(const char* cmd)
{
    const duetos::core::AuthChannel line = ShellLineChannel();
    if (duetos::core::AuthLineMayPower(line))
        return true;
    if (line != duetos::core::AuthChannel::Local)
        return RequireAdmin(cmd);

    ShellSetExit(1);
    ConsoleWrite("DENIED: ");
    ConsoleWrite(cmd);
    ConsoleWriteln(" IS FOR SOMEONE SIGNED IN AT THIS COMPUTER");
    duetos::arch::SerialWrite("[shell] denied (not signed in here): ");
    duetos::arch::SerialWrite(cmd);
    duetos::arch::SerialWrite("\n");
    return false;
}

void CmdUsers()
{
    // Account roles, lock state, failure and login counters are on-demand
    // enumeration data: only an admin line (one that owns an Admin session)
    // may read them, like useradd / userdel / unlock (opus-sec-authz:5).
    // Scope: COM1 stays a privileged observer through the serial mirror and
    // klog, so this stops a non-owning or non-admin line querying on demand,
    // it does not make account names secret from a COM1 observer.
    if (!ShellLineIsAdmin())
    {
        ShellSetExit(1);
        ConsoleWriteln("USERS: PERMISSION DENIED (ADMIN ONLY)");
        return;
    }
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
    if (!ShellLineIsAdmin())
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
        case AuthReplaceResult::ReplacedRbacUnsaved:
            ConsoleWriteln("UNLOCK: UNREADABLE AUTH STORE REPLACED; ACCOUNT CHANGES ARE SAVED AGAIN");
            ConsoleWriteln("UNLOCK: RBAC NOT SAVED: this boot's ROLEADD / ROLEDEL / USERDEL role changes are in RAM");
            ConsoleWriteln("  only; the RBAC store still holds the old roles, and a deleted name cannot be created");
            ConsoleWriteln("  again until it is saved");
            if (duetos::security::RbacPersistenceBlocked())
            {
                ConsoleWriteln("  The RBAC store is unusable this boot, so no account can be created either. After");
                ConsoleWriteln("  the next boot, check ROLES and redo the role changes");
            }
            else
            {
                ConsoleWriteln("  The save failed and is retried on the next role change: run ROLEADD or ROLEDEL. If");
                ConsoleWriteln("  it keeps failing, check the system volume, then ROLES after the next boot");
            }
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

// The account mutators keep their RAM change when the durable save fails; say so instead of
// reporting a plain success.
namespace
{
void WarnIfAuthSaveFailed(const char* cmd)
{
    if (duetos::core::AuthLastSaveFailed())
    {
        ConsoleWrite(cmd);
        ConsoleWriteln(": WARNING: NOT SAVED; THE CHANGE IS IN MEMORY ONLY AND WILL BE LOST AT REBOOT");
    }
}

} // namespace

void CmdUseradd(u32 argc, char** argv)
{
    if (!ShellLineIsAdmin())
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
    WarnIfAuthSaveFailed("USERADD");
}

void CmdUserdel(u32 argc, char** argv)
{
    if (!ShellLineIsAdmin())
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
    if (duetos::core::AuthAccountTableBlocked())
    {
        // Neither the account table nor RBAC.DUE is written in this state.
        ConsoleWriteln("USERDEL: NOT SAVED: AUTH STORE UNREADABLE; THIS BOOT ONLY (ADMIN: UNLOCK --AUTH-STORE)");
    }
    else
    {
        WarnIfAuthSaveFailed("USERDEL");
    }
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
        // Self-service acts on the session's own account, so the line must
        // own that session (CmdLogout's rule): a COM1 or drsh line typed
        // while a keyboard session is open may not drive that user's
        // failure counter or change its password. Nothing runs and nothing
        // is counted for a non-owning line (opus-sec-authz:5).
        duetos::core::AuthSessionSnapshot session{};
        if (!ShellLineOwnsSession(&session))
        {
            ShellSetExit(1);
            ConsoleWriteln("PASSWD: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
            return;
        }
        // Take the name by value, then confirm the session did not change
        // between the ownership check and the name read.
        char owner_name[duetos::core::kAuthNameMax] = {};
        EnvCopy(owner_name, me, sizeof(owner_name));
        if (duetos::core::AuthCurrentSession().generation != session.generation)
        {
            ShellSetExit(1);
            ConsoleWriteln("PASSWD: DENIED (SESSION CHANGED)");
            return;
        }
        if (!AuthChangePassword(owner_name, argv[1], argv[2]))
        {
            ConsoleWriteln("PASSWD: FAILED (WRONG OLD PASSWORD OR INVALID NEW PASSWORD)");
            return;
        }
        ConsoleWriteln("PASSWD: PASSWORD UPDATED");
        WarnIfAuthSaveFailed("PASSWD");
        return;
    }
    if (argc == 4)
    {
        if (!ShellLineIsAdmin())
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
        WarnIfAuthSaveFailed("PASSWD");
        return;
    }
    ConsoleWriteln("PASSWD: USAGE:");
    ConsoleWriteln("  PASSWD <OLD_PW> <NEW_PW>                (SELF-SERVICE)");
    ConsoleWriteln("  PASSWD <USER> <NEW_PW> --force          (ADMIN RESET)");
}

void CmdLogout()
{
    // Only the line that owns the session ends it (CmdElevate's rule): one
    // snapshot gives the session's console. A COM1 or drsh line typed while
    // a keyboard session is open is refused here and changes nothing: the
    // owner's session, leases and owner stamp all stay. With no session there
    // is nothing to end and no lease is honoured (ShellElevationOwnedByLine),
    // so that path changes nothing either.
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();
    if (!session.active)
    {
        ConsoleWriteln("LOGOUT: NO ACTIVE SESSION");
        return;
    }
    if (!duetos::core::AuthSnapshotOwnedByLine(session, ShellLineChannel()))
    {
        ShellSetExit(1);
        ConsoleWriteln("LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    ClearShellElevation();
    // Snapshot theme + window positions before the gate goes
    // back up — the next login should land in the same desktop
    // layout the user just left.
    duetos::core::SessionRestoreSave();
    // End the session only if it is still the one checked above. A login on
    // another console since the snapshot opened a new session (new
    // generation) that this line does not own: it survives, nothing ends.
    char user[duetos::core::kAuthNameMax] = {};
    const u64 turn = ShellDesktopTurn(); // 0 on a COM1 or drsh line: not the desktop's logout
    if (!duetos::core::AuthLogoutIfGeneration(session.generation, user, sizeof(user)))
    {
        ShellSetExit(1);
        ConsoleWriteln("LOGOUT: SESSION CHANGED SINCE THE CHECK; NOTHING ENDED");
        return;
    }
    duetos::core::AuthEndDesktopTurn(turn); // the programs started here are closed
    // The ended session's command lines must not reach the next user
    // through `history`, `!N` or arrow-up recall (any console, any session).
    duetos::core::ShellHistorySecureWipe();
    ConsoleWrite("LOGOUT: GOODBYE, ");
    ConsoleWriteln(user);
    // The gate paints the screen and closes the shell overlays, both
    // compositor-lock state (login.h). A shell line runs with no lock held
    // (as `theme` relies on), so take it here; without it the gate raced
    // the mouse reader and the UI ticker.
    duetos::drivers::video::CompositorLock();
    LoginReopenGate();
    duetos::drivers::video::CompositorUnlock();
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
        u32 secs = 0;
        if (!ParseU32Str(argv[2], &secs) || secs > 86400)
        {
            ConsoleWriteln("IDLELOCK: seconds out of range (0..86400; 0 disables)");
            return;
        }
        IdleLockSetThresholdSeconds(secs);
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
        if (!RequireAdmin("GUARD EXCEPT ADD"))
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
        if (!RequireAdmin("GUARD EXCEPT DEL"))
            return;
        if (argc < 4)
        {
            ConsoleWriteln("USAGE: GUARD EXCEPT DEL <index>");
            return;
        }
        u32 idx = 0;
        if (!ParseU32Str(argv[3], &idx) || !sec::GuardForgetException(idx))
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
        // GUARD MODE flips kernel-wide security policy: admin only (a
        // developer role holds kCapDebug), so nobody else can quietly turn
        // image-load protection off.
        if (!RequireAdmin("GUARD MODE"))
            return;
        sec::SetGuardMode(sec::Mode::Advisory);
        ConsoleWriteln("GUARD: ADVISORY (logs, never blocks)");
        return;
    }
    if (StrEq(argv[1], "enforce"))
    {
        if (!RequireAdmin("GUARD MODE"))
            return;
        sec::SetGuardMode(sec::Mode::Enforce);
        ConsoleWriteln("GUARD: ENFORCE (prompts on Warn/Deny, default-deny on timeout)");
        return;
    }
    if (StrEq(argv[1], "off"))
    {
        if (!RequireAdmin("GUARD MODE"))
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
    // The lines name accounts, programs and file names.
    if (!RequireAdmin("SECEVENTS"))
        return;
    u64 n = 32;
    sec::EventKind kind = sec::EventKind::Count; // any
    for (u32 a = 1; a < argc; ++a)
    {
        const char* arg = argv[a];
        if (arg[0] == 'k' && arg[1] == 'i' && arg[2] == 'n' && arg[3] == 'd' && arg[4] == '=')
        {
            if (sec::EventKindFromName(arg + 5, &kind))
                continue;
            ShellSetExit(1);
            ConsoleWrite("SECEVENTS: UNKNOWN KIND '");
            ConsoleWrite(arg + 5);
            ConsoleWriteln("'. KINDS:");
            for (u32 i = 1; i < static_cast<u32>(sec::EventKind::Count); ++i)
            {
                ConsoleWrite("  ");
                ConsoleWriteln(sec::EventKindName(static_cast<sec::EventKind>(i)));
            }
            return;
        }
        u64 parsed = 0;
        bool ok = arg[0] != '\0';
        for (const char* p = arg; *p != '\0' && ok; ++p)
            ok = *p >= '0' && *p <= '9' && AccumulateDigit(&parsed, 10, static_cast<u64>(*p - '0'), ~0ull);
        if (!ok)
        {
            ShellSetExit(1);
            ConsoleWriteln("SECEVENTS: USAGE: SECEVENTS [COUNT] [kind=NAME]");
            return;
        }
        n = parsed;
    }
    sec::EventRingDumpRecent(n, kind, [](const char* line, void*) { ConsoleWrite(line); });
    // A copy on COM1, unless this shell's console is COM1.
    if (ShellLineChannel() != duetos::core::AuthChannel::Serial)
        sec::EventRingDumpRecent(n, kind);
}

void CmdPolicy(u32 argc, char** argv)
{
    namespace sec = duetos::security;
    if (argc < 2 || StrEq(argv[1], "show"))
    {
        const auto snap = sec::PolicyCurrent();
        ConsoleWrite("POLICY PROFILE : ");
        ConsoleWrite(sec::PolicyProfileName(snap.profile));
        // A subsystem was switched on its own since the profile was applied.
        ConsoleWriteln(sec::PolicyModesMatch(snap, sec::PolicyResolve(snap.profile)) ? "" : " (modified)");
        ConsoleWrite("GUARD          : ");
        ConsoleWriteln(sec::GuardModeName(snap.guard_mode));
        ConsoleWrite("PERSISTENCE    : ");
        ConsoleWriteln(snap.persistence_mode == sec::PersistenceMode::Deny ? "DENY" : "ADVISORY");
        ConsoleWrite("BLOCKGUARD     : ");
        ConsoleWriteln(snap.write_guard_mode == duetos::drivers::storage::WriteGuardMode::Deny       ? "DENY"
                       : snap.write_guard_mode == duetos::drivers::storage::WriteGuardMode::Advisory ? "ADVISORY"
                                                                                                     : "OFF");
        ConsoleWrite("OWNED WRITES   : ");
        ConsoleWriteln(snap.owned_write_mode == duetos::drivers::storage::WriteGuardMode::Deny       ? "DENY"
                       : snap.owned_write_mode == duetos::drivers::storage::WriteGuardMode::Advisory ? "ADVISORY"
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
        if (!sec::PolicyModesMatch(sec::PolicyCurrent(), sec::PolicyResolve(p)))
        {
            ShellSetExit(1);
            ConsoleWrite("POLICY: FAILED, NOT EVERY MODE OF ");
            ConsoleWrite(sec::PolicyProfileName(p));
            ConsoleWriteln(" IS IN FORCE (SEE POLICY SHOW)");
            return;
        }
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

// What `elevate` was asked for. Parsed and validated before CmdElevate
// claims the slot or drops any lease, so a bad argument changes nothing.
struct ElevateTarget
{
    bool is_role;                // `elevate role <name>`: every cap in `role`
    duetos::security::Role role; // valid when is_role
    duetos::core::Cap cap;       // the one cap otherwise
};

// Fills `out` from argv; prints the reason and returns false on an unknown
// role or cap.
bool ParseElevateTarget(u32 argc, char** argv, ElevateTarget* out)
{
    if ((StrEq(argv[1], "role") || StrEq(argv[1], "ROLE")) && argc >= 3)
    {
        const duetos::security::RoleId rid = duetos::security::RbacFindRole(argv[2]);
        if (rid == duetos::security::kRbacRoleInvalid)
        {
            ConsoleWrite("ELEVATE: UNKNOWN ROLE '");
            ConsoleWrite(argv[2]);
            ConsoleWriteln("' — run ROLES to list");
            return false;
        }
        if (!duetos::security::RbacGetRole(rid, &out->role))
        {
            ConsoleWriteln("ELEVATE: failed to read role");
            return false;
        }
        out->is_role = true;
        return true;
    }
    out->cap = ParseCapArg(argv[1]);
    if (out->cap == duetos::core::kCapNone)
    {
        ConsoleWrite("ELEVATE: UNKNOWN CAP '");
        ConsoleWrite(argv[1]);
        ConsoleWriteln("' — run ROLES to see available caps");
        return false;
    }
    out->is_role = false;
    return true;
}

// One broker request for the shell pseudo-process. The prompt names the
// console that asked, so whoever answers at the local keyboard knows a COM1
// request from their own.
duetos::security::BrokerOutcome RequestShellLease(duetos::core::Cap cap, const char* reason,
                                                  duetos::core::AuthChannel line)
{
    duetos::security::BrokerRequest req{};
    req.proc = &g_shell_proc;
    req.cap = cap;
    req.reason = reason;
    req.origin = line == duetos::core::AuthChannel::Serial ? "COM1 SERIAL CONSOLE" : "LOCAL KEYBOARD";
    return duetos::security::BrokerRequestElevation(req);
}

// After the broker returns: the session the leases were asked for must still
// be the open one in the same state (equal generation). Otherwise the owner
// stamp is already stale, so nothing would be honoured; drop the leases as
// well and say so.
bool ElevationSessionUnchanged(const duetos::core::AuthSessionSnapshot& asked)
{
    if (duetos::core::AuthCurrentSession().generation == asked.generation)
        return true;
    ClearShellElevation();
    ShellSetExit(1);
    ConsoleWriteln("ELEVATE: SESSION CHANGED DURING THE PROMPT; ELEVATION DROPPED");
    return false;
}

} // namespace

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
    // Only the line that owns the session acts on its elevation: one snapshot
    // gives the session's console and generation together. A COM1 or drsh
    // line typed while a keyboard session is open is refused here, before it
    // can drop the owner's leases or raise a prompt on the owner's keyboard.
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();
    const duetos::core::AuthChannel line = ShellLineChannel();
    if (!duetos::core::AuthSnapshotOwnedByLine(session, line))
    {
        ShellSetExit(1);
        ConsoleWriteln("ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    if (StrEq(argv[1], "off") || StrEq(argv[1], "OFF"))
    {
        ClearShellElevation();
        ConsoleWriteln("ELEVATE: cleared shell elevation state");
        return;
    }
    // The broker's password prompt reads only the local keyboard: a drsh
    // session cannot answer it, and the local keyboard must not answer for it.
    if (line == duetos::core::AuthChannel::Remote)
    {
        ShellSetExit(1);
        ConsoleWriteln("ELEVATE: NOT AVAILABLE OVER DRSH (THE PROMPT READS THE LOCAL KEYBOARD)");
        return;
    }
    ElevateTarget target{};
    if (!ParseElevateTarget(argc, argv, &target))
        return;
    // One `elevate` at a time across every console. The owner stamp is set
    // before the broker prompts; a second console's concurrent prompt could
    // otherwise publish its lease under the first console's stamp.
    const ElevateSlot slot;
    if (!slot.Held())
    {
        ShellSetExit(1);
        ConsoleWriteln("ELEVATE: ANOTHER CONSOLE IS ELEVATING; TRY AGAIN");
        return;
    }
    // Leases held for another line or an older session state are dropped
    // here, so this line must authenticate for its own.
    ClaimShellElevationForLine(line, session.generation);
    if (target.is_role)
    {
        // Leases and prompt-suppression metadata are per-cap, so each missing
        // cap may prompt independently and is denied if the active user's
        // roles do not also grant it.
        bool any_granted = false;
        bool any_denied = false;
        for (u32 c = 1; c < static_cast<u32>(duetos::core::kCapCount); ++c)
        {
            if ((target.role.policy.cap_mask & (1ULL << c)) == 0)
                continue;
            const auto o = RequestShellLease(static_cast<duetos::core::Cap>(c), target.role.name, line);
            if (o == duetos::security::BrokerOutcome::Granted)
                any_granted = true;
            else
                any_denied = true;
            // First non-Granted that isn't a cache miss is a hard
            // stop — bail so we don't spam N password prompts.
            if (o == duetos::security::BrokerOutcome::Cancelled || o == duetos::security::BrokerOutcome::BadPassword ||
                o == duetos::security::BrokerOutcome::NoSession || o == duetos::security::BrokerOutcome::Busy)
                break;
        }
        if (!ElevationSessionUnchanged(session))
            return;
        ConsoleWrite("ELEVATE ROLE ");
        ConsoleWrite(target.role.name);
        ConsoleWrite(": ");
        if (any_granted && !any_denied)
            ConsoleWriteln("full bundle granted");
        else if (any_granted)
            ConsoleWriteln("partial bundle granted (some caps denied by role gate)");
        else
            ConsoleWriteln("denied");
        return;
    }
    const auto outcome = RequestShellLease(target.cap, argv[1], line);
    if (!ElevationSessionUnchanged(session))
        return;
    ConsoleWrite("ELEVATE: ");
    ConsoleWrite(duetos::security::BrokerOutcomeName(outcome));
    if (outcome == duetos::security::BrokerOutcome::Granted)
    {
        ConsoleWrite(" — cap ");
        ConsoleWrite(duetos::core::CapName(target.cap));
        ConsoleWriteln(" held for grace window");
    }
    else if (outcome == duetos::security::BrokerOutcome::Busy)
    {
        ConsoleWriteln(" - ANOTHER REQUEST IS WAITING AT THE LOCAL KEYBOARD; TRY AGAIN");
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
        // The session user's name and role memberships belong to the line
        // that owns the session; any other line sees no session
        // (opus-sec-authz:5).
        const char* who = ShellLineOwnsSession(nullptr) ? AuthCurrentUserName() : "";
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
        ConsoleWriteln("ROLEADD: FAILED (no such account, membership table full, or the account was replaced)");
        return;
    }
    ConsoleWrite("ROLEADD: ");
    ConsoleWrite(argv[1]);
    ConsoleWrite(" now a member of ");
    ConsoleWriteln(argv[2]);
    if (duetos::core::AuthAccountTableBlocked())
    {
        // RbacSavePersisted refuses while the auth table is blocked.
        ConsoleWriteln("ROLEADD: NOT SAVED: AUTH STORE UNREADABLE; THIS BOOT ONLY (ADMIN: UNLOCK --AUTH-STORE)");
    }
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
    const duetos::security::RbacRemoveResult removed = duetos::security::RbacRemoveMembership(argv[1], rid);
    if (removed == duetos::security::RbacRemoveResult::NotMember)
    {
        ConsoleWriteln("ROLEDEL: not a member (or unknown user)");
        return;
    }
    if (removed == duetos::security::RbacRemoveResult::PersistFailed && duetos::core::AuthAccountTableBlocked())
    {
        ConsoleWriteln("ROLEDEL: NOT SAVED: AUTH STORE UNREADABLE; the role is removed for this boot only. The");
        ConsoleWriteln("  RBAC store still holds it and is rewritten once an admin runs UNLOCK --AUTH-STORE");
        return;
    }
    if (removed == duetos::security::RbacRemoveResult::PersistFailed)
    {
        ConsoleWriteln("ROLEDEL: FAILED TO SAVE: the role is removed for this boot, but the RBAC store still");
        ConsoleWriteln("  holds it and would restore it at the next boot (the save is retried on the next");
        ConsoleWriteln("  RBAC change)");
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
    // Which process was refused which capability in which syscall, for every
    // process: an admin's view, like `cap-audit` and `secevents`.
    if (!RequireAdmin("CAPLOG"))
        return;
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
            if (!AccumulateDigit(&v, 10, static_cast<u64>(*s - '0'), ~0ull))
                v = ~0ull; // a count: everything there is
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

bool RequireLocalPresence(const char* cmd)
{
    namespace sec = ::duetos::security;
    const bool line_local = ShellLineChannel() == ::duetos::core::AuthChannel::Local;
    const bool desktop_open = ::duetos::net::drsh::DrshDesktopChannelOpen();
    const sec::PresenceVerdict pre = sec::DecidePresence(line_local, desktop_open, false);
    const char* why = nullptr;
    if (pre == sec::PresenceVerdict::NotLocalChannel)
        why = "needs the local console (physical presence), not COM1 or drsh";
    else if (pre == sec::PresenceVerdict::RemoteDesktopOpen)
        why = "refused while a drsh desktop channel is open (its keys are injected into the local keyboard)";
    if (why == nullptr)
    {
        switch (sec::BrokerConfirmLocalAdminPassword(cmd))
        {
        case sec::LocalAdminResult::Confirmed:
            return true;
        case sec::LocalAdminResult::RemoteKeystroke:
            // sec::DecidePresence(true, false, true) == RemoteKeystroke: this is that verdict.
            why = "a key of the password prompt came from a remote injector (physical presence not proven)";
            break;
        case sec::LocalAdminResult::NoSession:
            why = "no admin session";
            break;
        case sec::LocalAdminResult::Cancelled:
            why = "password entry cancelled";
            break;
        case sec::LocalAdminResult::BadPassword:
            why = "wrong admin password";
            break;
        }
    }
    ShellSetExit(1);
    ConsoleWrite(cmd);
    ConsoleWrite(": DENIED: ");
    ConsoleWriteln(why);
    ::duetos::arch::SerialWrite("[shell] denied (physical presence): ");
    ::duetos::arch::SerialWrite(cmd);
    ::duetos::arch::SerialWrite("\n");
    return false;
}

// `tpm baseline reseal confirm`: owner-authorised re-provision of the sealed
// measured-boot baseline (TpmReprovisionSealedBaseline). Authority: an admin
// session on a LOCAL line plus RequireLocalPresence: the admin password is typed
// again at command time on the hardware keyboard (a key injected by the drsh
// desktop channel fails it), and no drsh desktop channel may be open; a COM1 or
// drsh line is refused even when it carries an admin session. The literal `confirm` argument makes
// the keypress deliberate: the command deletes TPMBASE.DAT and advances the
// TPM NV epoch counter, so it is not undoable.
void CmdTpm(u32 argc, char** argv)
{
    namespace tpm = ::duetos::drivers::tpm;
    const bool is_reseal = argc >= 3 && StrEq(argv[1], "baseline") && StrEq(argv[2], "reseal");
    if (!is_reseal)
    {
        ConsoleWriteln("TPM: USAGE: TPM BASELINE RESEAL CONFIRM   (admin session, local console only)");
        return;
    }
    if (!RequireAdmin("TPM"))
        return;
    if (ShellLineChannel() != ::duetos::core::AuthChannel::Local)
    {
        ShellSetExit(1);
        ConsoleWriteln("TPM BASELINE RESEAL: DENIED: needs the local console (physical presence), not COM1 or drsh");
        ::duetos::arch::SerialWrite("[shell] denied (non-local): tpm baseline reseal\n");
        return;
    }
    if (argc < 4 || !StrEq(argv[3], "confirm"))
    {
        ConsoleWriteln("TPM BASELINE RESEAL: this deletes TPMBASE.DAT and re-seals the baseline to THIS boot's PCRs.");
        ConsoleWriteln("TPM BASELINE RESEAL: re-run as `tpm baseline reseal confirm` to proceed");
        return;
    }
    if (!RequireLocalPresence("TPM BASELINE RESEAL"))
        return;
    const auto r = tpm::TpmReprovisionSealedBaseline();
    if (!r.has_value())
    {
        ShellSetExit(1);
        ConsoleWrite("TPM BASELINE RESEAL: failed - ");
        ConsoleWriteln(::duetos::core::ErrorCodeName(r.error()));
        return;
    }
    ConsoleWrite("TPM BASELINE RESEAL: outcome=");
    ConsoleWriteln(tpm::TpmSealedBaselineOutcomeName(r.value()));
    if (r.value() != tpm::TpmSealedBaselineOutcome::Provisioned)
    {
        ShellSetExit(1);
        ConsoleWriteln("TPM BASELINE RESEAL: no baseline store exists now; the next boot reports store-missing");
    }
}

} // namespace duetos::core::shell::internal
