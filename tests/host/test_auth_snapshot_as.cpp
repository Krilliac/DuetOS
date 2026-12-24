// Lane as (auth snapshot): the single-snapshot session accessor and the
// line-bound admin gates built on it.
//
// Drives the REAL kernel/security/auth.cpp (AuthCurrentSession, the session
// generation, AuthTaskChannelBind) and the REAL gate bodies, extracted from
// their kernel TUs by host_kernel_function:
//   - shell_security.cpp ShellLineChannel / ShellLineIsAdmin / RequireAdmin,
//     the shell elevation lease owner (PackShellElevationOwner /
//     ShellElevationOwnedByLine / ClaimShellElevationForLine), and the whole
//     `elevate` / cap gate: CmdElevate (with ParseElevateTarget,
//     RequestShellLease, ElevationSessionUnchanged, ParseCapArg) and
//     RequireCap, against a recording stand-in for the broker, and CmdLogout;
//   - fs/installer.cpp CallerMaySpendInstallGrant, compiled inside a shim
//     namespace that interposes AuthTaskChannelOr so a logout + login can be
//     injected after the gate's session snapshot.
//
// Pins:
//   - the generation moves on every session write (login, logout, the COM1
//     re-mark, a live role change) and only then;
//   - a snapshot never pairs one session's role with another's console, even
//     with logins racing it;
//   - a keyboard (Local) admin does not make a Serial or drsh (Remote) line
//     an admin line; a Serial admin on its own Serial line is admin; a drsh
//     session opened by `login` on drsh is admin on drsh lines only;
//   - the installer additionally refuses every Remote session, and its check
//     cannot be split by a session change between two auth reads;
//   - a shell elevation lease is honoured only on the line that took it and
//     only while the session generation it was taken under is current;
//   - `elevate` serves only the line that owns the session: a COM1 or drsh
//     line under a keyboard session is refused before it can drop the
//     owner's leases or raise a prompt, whatever its argument; drsh never
//     prompts; the prompt names the console that asked; a session change
//     during the prompt drops the elevation;
//   - `logout` follows the same rule: a COM1 or drsh line under a keyboard
//     session is refused and drops neither the session nor the owner's
//     leases; the owning line's logout drops both;
//   - logout ends only the session it checked (AuthLogoutIfGeneration): a
//     login on another console landing between CmdLogout's snapshot and the
//     logout opens a new session that survives, and the gate stays down.
//
// Reuses the host stubs of test_auth_persist_wave22.cpp; its main() is
// compiled out by DUETOS_W2G_AUTH_WINDOW_TEST (the switch w2g introduced for
// this reuse).

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_auth_persist_wave22.cpp"
#pragma GCC diagnostic pop

#include "proc/desktop_turn.h"

#include "security/broker.h"
#include "security/rbac.h"

#include "util/string.h"

// The real CapName (proc/process.cpp) and BrokerOutcomeName (broker.cpp).
namespace duetos::core
{
#include "as_cap_name.inc"
} // namespace duetos::core
namespace duetos::security
{
#include "as_broker_outcome_name.inc"
} // namespace duetos::security

// Leases the stand-in broker has published on the shell pseudo-process (one
// bit per Cap). ProcessHasCap reads it; ClearShellElevation empties it.
namespace as_fake
{
duetos::u64 g_lease_mask = 0;
} // namespace as_fake

namespace duetos::sched
{
u64 g_as_current_task = 0x51u;
u64 CurrentTaskId()
{
    return g_as_current_task;
}
} // namespace duetos::sched

// Logout snapshots the desktop layout for the next login; not under test.
// It runs between CmdLogout's session snapshot and the logout itself, so
// `g_as_during_save` injects a login from another console into that window.
namespace duetos::core
{
u32 g_as_session_saves = 0;
void (*g_as_during_save)() = nullptr;
void SessionRestoreSave()
{
    ++g_as_session_saves;
    if (g_as_during_save != nullptr)
        g_as_during_save();
}
// A successful logout wipes the shell history (E-S4); counted so the tests
// can tell a refused logout (no wipe) from an ended session (one wipe).
u32 g_as_history_wipes = 0;
void ShellHistorySecureWipe()
{
    ++g_as_history_wipes;
}
} // namespace duetos::core

// The compositor lock. `logout` runs on a shell line with no lock held, and
// the gate it raises paints the screen and closes the shell overlays, which
// is compositor-lock work (login.h): CmdLogout takes the lock around
// LoginReopenGate. Depth, so a missing unlock shows too.
int g_as_compositor_depth = 0;
namespace duetos::drivers::video
{
void CompositorLock()
{
    ++g_as_compositor_depth;
}
void CompositorUnlock()
{
    --g_as_compositor_depth;
}
} // namespace duetos::drivers::video

// The shell gate bodies, compiled in their own namespace with console stubs.
namespace duetos::core::shell::internal
{
i32 g_as_last_exit = 0;
std::string g_as_console;
void ShellSetExit(i32 code)
{
    g_as_last_exit = code;
}
void ConsoleWrite(const char* s)
{
    g_as_console += s;
}
void ConsoleWriteln(const char* s)
{
    g_as_console += s;
    g_as_console += '\n';
}
inline bool StrEq(const char* a, const char* b)
{
    return duetos::core::StrEqual(a, b);
}
#include "as_shell_line_channel.inc"
#include "as_shell_line_is_admin.inc"
#include "as_require_admin.inc"
#include "as_require_power_right.inc"

// Lease owner state (shell_security.cpp) and a stand-in for the kernel's
// ClearShellElevation, whose lease-dropping half needs the process authority
// layer: here it resets the owner stamp, drops the fake leases and counts.
constinit u64 g_shell_elevation_owner = 0;
u32 g_as_elevation_clears = 0;
void ClearShellElevation()
{
    ++g_as_elevation_clears;
    __atomic_store_n(&g_shell_elevation_owner, u64{0}, __ATOMIC_RELEASE);
    as_fake::g_lease_mask = 0;
}
#include "as_pack_elevation_owner.inc"
#include "as_elevation_owned_by_line.inc"
#include "as_claim_elevation.inc"

// The shell pseudo-process and the one-elevate-at-a-time slot. The slot's
// scheduler ledger is not under test here; `g_as_slot_busy` stands in for
// another console's `elevate` holding it.
duetos::core::Process g_shell_proc{};
void EnsureShellProcInitialized() {}
bool g_as_slot_busy = false;
class ElevateSlot
{
  public:
    ElevateSlot() : m_held(!g_as_slot_busy) { g_as_slot_busy = true; }
    ~ElevateSlot()
    {
        if (m_held)
            g_as_slot_busy = false;
    }
    ElevateSlot(const ElevateSlot&) = delete;
    ElevateSlot& operator=(const ElevateSlot&) = delete;
    bool Held() const { return m_held; }

  private:
    bool m_held;
};
#include "as_parse_cap_arg.inc"
#include "as_elevate_target.inc"
#include "as_parse_elevate_target.inc"
#include "as_request_shell_lease.inc"
#include "as_elevation_session_unchanged.inc"
#include "as_cmd_elevate.inc"
#include "as_require_cap.inc"

// The logout path past the gate: LoginReopenGate raises the login gate only
// (CmdLogout has already ended the session with AuthLogout). The gate is not
// under test. LoginReopen no longer exists in kernel/security/login.cpp (it
// ended the session itself, then raised the gate); this fake keeps its old
// behaviour only so a RED build of the pre-fix CmdLogout, which called it,
// still links.
u32 g_as_login_reopens = 0;
u32 g_as_login_reopens_locked = 0; // of those, raised with the compositor lock held
void LoginReopenGate()
{
    ++g_as_login_reopens;
    if (g_as_compositor_depth == 1)
    {
        ++g_as_login_reopens_locked;
    }
}
void LoginReopen()
{
    duetos::core::AuthLogout();
    LoginReopenGate();
}
#include "as_shell_desktop_turn.inc"
#include "as_cmd_logout.inc"
} // namespace duetos::core::shell::internal

namespace duetos::core
{
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process == &shell::internal::g_shell_proc && (as_fake::g_lease_mask & (1ULL << static_cast<u32>(cap))) != 0;
}
} // namespace duetos::core

// Stand-in broker: the real one's session check and live-lease fast path,
// then a "prompt" that succeeds unless told otherwise. Records each call with
// the owner stamp in force when it ran (the stamp must precede the lease).
namespace duetos::security
{
struct AsBrokerCall
{
    duetos::core::Cap cap;
    std::string origin; // "(none)" for a request without one
    bool prompted;
    u64 owner_at_call;
};
std::vector<AsBrokerCall> g_as_broker_calls;
BrokerOutcome g_as_prompt_outcome = BrokerOutcome::Granted;
void (*g_as_during_prompt)() = nullptr;

BrokerOutcome BrokerRequestElevation(const BrokerRequest& req)
{
    AsBrokerCall call{req.cap, req.origin != nullptr ? req.origin : "(none)", false,
                      __atomic_load_n(&duetos::core::shell::internal::g_shell_elevation_owner, __ATOMIC_ACQUIRE)};
    if (!duetos::core::AuthIsAuthenticated())
    {
        g_as_broker_calls.push_back(call);
        return BrokerOutcome::NoSession;
    }
    if (duetos::core::ProcessHasCap(req.proc, req.cap))
    {
        g_as_broker_calls.push_back(call);
        return BrokerOutcome::Granted;
    }
    call.prompted = true;
    g_as_broker_calls.push_back(call);
    if (g_as_during_prompt != nullptr)
        g_as_during_prompt();
    if (g_as_prompt_outcome == BrokerOutcome::Granted)
        as_fake::g_lease_mask |= 1ULL << static_cast<u32>(req.cap);
    return g_as_prompt_outcome;
}
} // namespace duetos::security

// The installer gate body. `core::` / `sched::` resolve to the shim
// namespaces below: qualified lookup finds a shim's own declaration first
// and only otherwise falls through the using-directive to duetos::core.
namespace as_inst
{
constexpr const char* kAdminPw = "as-admin-pass-0001";
constexpr const char* kUserPw = "as-user-pass-0001";
bool g_switch_armed = false;

// A logout + a login of a different session (a non-admin on COM1), run once
// by whichever interposed auth read the installer gate reaches first.
void SwitchToSerialUser()
{
    if (!g_switch_armed)
        return;
    g_switch_armed = false;
    duetos::core::AuthLogout();
    EXPECT_TRUE(duetos::core::AuthLoginOn("as_user", kUserPw, duetos::core::AuthChannel::Serial));
}

namespace core
{
using namespace duetos::core;
inline AuthChannel AuthTaskChannelOr(duetos::u64 task_id, AuthChannel fallback)
{
    SwitchToSerialUser();
    return duetos::core::AuthTaskChannelOr(task_id, fallback);
}
} // namespace core
namespace sched
{
using duetos::sched::CurrentTaskId;
} // namespace sched
#include "as_caller_may_spend.inc"
} // namespace as_inst

namespace
{

using as_inst::kAdminPw;
using as_inst::kUserPw;
using duetos::core::AuthChannel;
using duetos::core::AuthRole;

void ResetWithAccounts()
{
    using namespace duetos::core;
    ResetCleanAuth();
    EXPECT_TRUE(AuthAddUser("as_admin", kAdminPw, AuthRole::Admin));
    EXPECT_TRUE(AuthAddUser("as_user", kUserPw, AuthRole::User));
    AuthTaskChannelUnbind(duetos::sched::g_as_current_task);
}

// The calling line arrives on `line`: bound like the serial pump / drsh do,
// unbound (keyboard) for Local.
void SetLine(AuthChannel line)
{
    const duetos::u64 task = duetos::sched::g_as_current_task;
    duetos::core::AuthTaskChannelUnbind(task);
    if (line != AuthChannel::Local)
        EXPECT_TRUE(duetos::core::AuthTaskChannelBind(task, line));
}

bool LoginAs(const char* user, const char* pw, AuthChannel session)
{
    return duetos::core::AuthLoginOn(user, pw, session);
}

void TestGenerationMovesOnEverySessionWrite()
{
    using namespace duetos::core;
    ResetWithAccounts();

    const AuthSessionSnapshot none = AuthCurrentSession();
    EXPECT_FALSE(none.active);
    EXPECT_TRUE(none.role == AuthRole::Guest);
    EXPECT_TRUE(none.channel == AuthChannel::Local);

    // A logout with nothing open writes nothing.
    AuthLogout();
    EXPECT_EQ(AuthCurrentSession().generation, none.generation);

    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Local));
    const AuthSessionSnapshot admin = AuthCurrentSession();
    EXPECT_TRUE(admin.active);
    EXPECT_TRUE(admin.role == AuthRole::Admin);
    EXPECT_TRUE(admin.channel == AuthChannel::Local);
    EXPECT_TRUE(admin.generation > none.generation);
    // Reads do not move it.
    EXPECT_EQ(AuthCurrentSession().generation, admin.generation);

    // The COM1 login gate re-marks the console: a new state, a new generation.
    AuthMarkSessionSerialConsole();
    const AuthSessionSnapshot marked = AuthCurrentSession();
    EXPECT_TRUE(marked.channel == AuthChannel::Serial);
    EXPECT_TRUE(marked.generation > admin.generation);

    // A live role change of the session's own account.
    EXPECT_TRUE(AuthSetRole("as_admin", AuthRole::User));
    const AuthSessionSnapshot demoted = AuthCurrentSession();
    EXPECT_TRUE(demoted.role == AuthRole::User);
    EXPECT_TRUE(demoted.generation > marked.generation);
    EXPECT_TRUE(AuthSetRole("as_admin", AuthRole::Admin));

    // Re-login of the same user on the same console is still a new session.
    const u64 before_relogin = AuthCurrentSession().generation;
    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Serial));
    EXPECT_TRUE(AuthCurrentSession().generation > before_relogin);

    const u64 before_logout = AuthCurrentSession().generation;
    AuthLogout();
    const AuthSessionSnapshot after = AuthCurrentSession();
    EXPECT_FALSE(after.active);
    EXPECT_TRUE(after.role == AuthRole::Guest);
    EXPECT_TRUE(after.channel == AuthChannel::Local);
    EXPECT_TRUE(after.generation > before_logout);

    // Deleting the logged-in user ends the session (AuthLogout).
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    const u64 before_delete = AuthCurrentSession().generation;
    EXPECT_TRUE(AuthDeleteUser("as_user"));
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_TRUE(AuthCurrentSession().generation > before_delete);

    // AuthInit resets the slot; the generation never goes backwards.
    const u64 before_init = AuthCurrentSession().generation;
    ResetWithAccounts();
    EXPECT_TRUE(AuthCurrentSession().generation > before_init);
}

// Two sessions alternate as fast as logins allow: an admin on the keyboard
// and a non-admin on COM1. Every snapshot must be one of them (or none),
// never the admin role with the COM1 console, and generations never go back.
void TestSnapshotNeverMixesSessions()
{
    using namespace duetos::core;
    ResetWithAccounts();
    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Local));

    std::atomic<bool> done{false};
    std::thread writer(
        [&done]
        {
            for (int i = 0; i < 24; ++i)
            {
                EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Serial));
                AuthLogout();
                EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Local));
            }
            done.store(true, std::memory_order_release);
        });

    u64 last_generation = 0;
    u64 snapshots = 0;
    u64 mixed = 0;
    u64 backwards = 0;
    while (!done.load(std::memory_order_acquire))
    {
        const AuthSessionSnapshot s = AuthCurrentSession();
        ++snapshots;
        const bool admin_local = s.active && s.role == AuthRole::Admin && s.channel == AuthChannel::Local;
        const bool user_serial = s.active && s.role == AuthRole::User && s.channel == AuthChannel::Serial;
        const bool none = !s.active && s.role == AuthRole::Guest && s.channel == AuthChannel::Local;
        if (!admin_local && !user_serial && !none)
            ++mixed;
        if (s.generation < last_generation)
            ++backwards;
        last_generation = s.generation;
        // A COM1 line is never an admin line for either session.
        if (AuthSnapshotAdminOnLine(s, AuthChannel::Serial))
            ++mixed;
    }
    writer.join();
    EXPECT_TRUE(snapshots > 0u);
    EXPECT_EQ(mixed, u64{0});
    EXPECT_EQ(backwards, u64{0});
}

struct GateCase
{
    const char* what;
    const char* user; // nullptr: no session
    AuthChannel session;
    AuthChannel line;
    bool shell_admin;     // RequireAdmin / ShellLineIsAdmin
    bool installer_admin; // CallerMaySpendInstallGrant (never Remote)
};

constexpr GateCase kGateCases[] = {
    {"keyboard admin, keyboard line", "as_admin", AuthChannel::Local, AuthChannel::Local, true, true},
    {"keyboard admin, COM1 line", "as_admin", AuthChannel::Local, AuthChannel::Serial, false, false},
    {"keyboard admin, drsh line", "as_admin", AuthChannel::Local, AuthChannel::Remote, false, false},
    {"COM1 admin, COM1 line", "as_admin", AuthChannel::Serial, AuthChannel::Serial, true, true},
    {"COM1 admin, keyboard line", "as_admin", AuthChannel::Serial, AuthChannel::Local, false, false},
    {"COM1 admin, drsh line", "as_admin", AuthChannel::Serial, AuthChannel::Remote, false, false},
    {"drsh admin, drsh line", "as_admin", AuthChannel::Remote, AuthChannel::Remote, true, false},
    {"drsh admin, keyboard line", "as_admin", AuthChannel::Remote, AuthChannel::Local, false, false},
    {"keyboard user, keyboard line", "as_user", AuthChannel::Local, AuthChannel::Local, false, false},
    {"no session, keyboard line", nullptr, AuthChannel::Local, AuthChannel::Local, false, false},
};

void TestLineBoundAdminGates()
{
    namespace sh = duetos::core::shell::internal;
    for (const GateCase& c : kGateCases)
    {
        ResetWithAccounts();
        if (c.user != nullptr)
            EXPECT_TRUE(LoginAs(c.user, std::strcmp(c.user, "as_admin") == 0 ? kAdminPw : kUserPw, c.session));
        SetLine(c.line);

        const duetos::core::AuthSessionSnapshot s = duetos::core::AuthCurrentSession();
        const bool pure = duetos::core::AuthSnapshotAdminOnLine(s, c.line);
        sh::g_as_last_exit = 0;
        sh::g_as_console.clear();
        const bool shell = sh::RequireAdmin("AS-PROBE");
        const bool silent = sh::ShellLineIsAdmin();
        const bool installer = as_inst::CallerMaySpendInstallGrant();
        if (pure != c.shell_admin || shell != c.shell_admin || silent != c.shell_admin ||
            installer != c.installer_admin)
        {
            std::fprintf(stderr, "gate case '%s': pure=%d RequireAdmin=%d ShellLineIsAdmin=%d installer=%d\n", c.what,
                         pure, shell, silent, installer);
        }
        EXPECT_EQ(pure, c.shell_admin);
        EXPECT_EQ(shell, c.shell_admin);
        EXPECT_EQ(silent, c.shell_admin);
        EXPECT_EQ(installer, c.installer_admin);
        // A refusal is visible: exit status 1 and a DENIED line.
        EXPECT_EQ(sh::g_as_last_exit, c.shell_admin ? 0 : 1);
        EXPECT_EQ(sh::g_as_console.find("DENIED: AS-PROBE REQUIRES ADMIN") != std::string::npos, !c.shell_admin);
    }
    SetLine(AuthChannel::Local);
}

// `logout` closes the desktop's programs (proc/desktop_turn.h) when the line and
// the session are the local console's, and only when it ended the session.
void TestShellLogoutAndTheDesktopsPrograms()
{
    using namespace duetos::core;
    for (AuthChannel session : {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote})
    {
        for (AuthChannel line : {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote})
        {
            ResetWithAccounts();
            DesktopTurnOpen();
            EXPECT_TRUE(LoginAs("as_user", kUserPw, session));
            const u64 turn = DesktopTurnNow();
            EXPECT_TRUE(turn != 0u);
            SetLine(line);
            duetos::core::shell::internal::CmdLogout();
            EXPECT_EQ(AuthCurrentSession().active, session != line);
            EXPECT_EQ(DesktopTurnStale(turn), session == AuthChannel::Local && line == session);
            SetLine(AuthChannel::Local);
        }
    }
}

// Restart / shut down (AuthLineMayPower, RequirePowerRight): any session opened
// at the machine on its own line, or an admin on the line that owns the
// session. An autologin desktop has no session and counts until the first
// session change or login gate; the restriction switch puts admin back.
void TestPowerRights()
{
    using namespace duetos::core;
    namespace shp = duetos::core::shell::internal;
    constexpr AuthChannel kLines[] = {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote};
    for (const char* user : {"as_admin", "as_user"})
    {
        const bool admin = std::strcmp(user, "as_admin") == 0;
        for (AuthChannel session : kLines)
        {
            ResetWithAccounts();
            EXPECT_TRUE(LoginAs(user, admin ? kAdminPw : kUserPw, session));
            for (AuthChannel line : kLines)
            {
                const bool want = line == session && (admin || line == AuthChannel::Local);
                SetLine(line);
                EXPECT_EQ(AuthLineMayPower(line), want);
                shp::g_as_console.clear();
                shp::g_as_last_exit = 0;
                EXPECT_EQ(shp::RequirePowerRight("AS-POWER"), want);
                EXPECT_EQ(shp::g_as_last_exit, want ? 0 : 1);
                // The refusal names what is missing on this line.
                const char* why = line == AuthChannel::Local ? "DENIED: AS-POWER IS FOR SOMEONE SIGNED IN"
                                                             : "DENIED: AS-POWER REQUIRES ADMIN";
                EXPECT_EQ(shp::g_as_console.find(why) != std::string::npos, !want);
            }
            EXPECT_EQ(AuthLocalConsoleMayPower(), session == AuthChannel::Local);
        }
    }
    SetLine(AuthChannel::Local);

    ResetWithAccounts();
    AuthLogout();
    AuthEndAutologinDesktop();
    EXPECT_FALSE(AuthLocalConsoleMayPower());
    AuthMarkAutologinDesktop();
    EXPECT_TRUE(AuthLocalConsoleMayPower());
    EXPECT_FALSE(AuthLineMayPower(AuthChannel::Serial));
    EXPECT_FALSE(AuthLineMayPower(AuthChannel::Remote));
    AuthEndAutologinDesktop(); // the login gate went up
    EXPECT_FALSE(AuthLocalConsoleMayPower());

    AuthMarkAutologinDesktop();
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Serial));
    EXPECT_FALSE(AuthLocalConsoleMayPower());
    AuthLogout();
    EXPECT_FALSE(AuthLocalConsoleMayPower());

    // Last: the restriction lasts until reboot.
    AuthMarkAutologinDesktop();
    AuthRestrictPowerToAdmin();
    EXPECT_FALSE(AuthLocalConsoleMayPower());
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    EXPECT_FALSE(AuthLocalConsoleMayPower());
    AuthLogout();
    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Local));
    EXPECT_TRUE(AuthLocalConsoleMayPower());
}

// The installer gate reads the session once: a logout + login of a COM1
// non-admin injected after its snapshot (at the line-channel read) cannot
// pair the keyboard admin's role with the COM1 console of the line.
void TestInstallerCheckIsOneSnapshot()
{
    using namespace duetos::core;
    ResetWithAccounts();
    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Local));
    SetLine(AuthChannel::Serial);
    as_inst::g_switch_armed = true;
    EXPECT_FALSE(as_inst::CallerMaySpendInstallGrant());
    // The injected switch did run (the race was exercised, not skipped).
    EXPECT_FALSE(as_inst::g_switch_armed);
    const AuthSessionSnapshot now = AuthCurrentSession();
    EXPECT_TRUE(now.active && now.role == AuthRole::User && now.channel == AuthChannel::Serial);
    as_inst::g_switch_armed = false;
    SetLine(AuthChannel::Local);
}

namespace sh = duetos::core::shell::internal;
using duetos::security::g_as_broker_calls;

// Runs `elevate <args...>` through the real CmdElevate on the current line.
std::string Elevate(const std::vector<const char*>& args)
{
    std::vector<std::string> words{"elevate"};
    for (const char* a : args)
        words.emplace_back(a);
    std::vector<char*> argv;
    for (std::string& w : words)
        argv.push_back(w.data());
    sh::g_as_console.clear();
    sh::g_as_last_exit = 0;
    sh::CmdElevate(static_cast<duetos::u32>(argv.size()), argv.data());
    return sh::g_as_console;
}

// The real RequireCap on the current line; the console text lands in
// sh::g_as_console.
bool CapGate(duetos::core::Cap cap)
{
    sh::g_as_console.clear();
    sh::g_as_last_exit = 0;
    return sh::RequireCap(cap, "AS-CAP");
}

bool Has(const std::string& text, const char* needle)
{
    return text.find(needle) != std::string::npos;
}

// Accounts plus the built-in roles; as_user holds `developer` (FsWrite,
// Debug, ... but not NetAdmin). No leases, no owner, no broker history.
void ResetForElevate()
{
    ResetWithAccounts();
    duetos::security::RbacInit();
    EXPECT_TRUE(duetos::security::RbacAddMembership("as_user", duetos::security::RbacFindRole("developer")));
    sh::ClearShellElevation();
    sh::g_as_elevation_clears = 0;
    sh::g_as_slot_busy = false;
    g_as_broker_calls.clear();
    duetos::security::g_as_prompt_outcome = duetos::security::BrokerOutcome::Granted;
    duetos::security::g_as_during_prompt = nullptr;
}

// The shell's one elevation pseudo-process serves every console. A lease
// taken by `elevate` on the keyboard must pass RequireCap only there, and
// must not outlive the session state it was taken under. Drives the real
// CmdElevate + RequireCap with a role-holding (non-admin) user.
void TestElevationLeaseIsLineBound()
{
    using namespace duetos::core;
    ResetForElevate();

    // No session: nothing is ever honoured, even a stale stamp.
    SetLine(AuthChannel::Local);
    EXPECT_FALSE(sh::ShellElevationOwnedByLine());

    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    EXPECT_FALSE(sh::ShellElevationOwnedByLine()); // nobody elevated yet
    EXPECT_FALSE(CapGate(kCapFsWrite));

    // `elevate` on the keyboard: the old (empty) owner is dropped, the
    // keyboard line is stamped BEFORE the broker publishes, and the lease
    // counts on the keyboard line only.
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_EQ(sh::g_as_elevation_clears, 1u);
    EXPECT_EQ(g_as_broker_calls.size(), size_t{1});
    EXPECT_TRUE(g_as_broker_calls.back().prompted);
    EXPECT_EQ(g_as_broker_calls.back().owner_at_call,
              sh::PackShellElevationOwner(AuthChannel::Local, AuthCurrentSession().generation));
    EXPECT_TRUE(CapGate(kCapFsWrite));
    SetLine(AuthChannel::Serial);
    EXPECT_FALSE(CapGate(kCapFsWrite));
    SetLine(AuthChannel::Remote);
    EXPECT_FALSE(CapGate(kCapFsWrite));

    // A second `elevate` on the same line in the same state keeps the lease
    // (no drop, so the broker's fast path answers without a prompt).
    SetLine(AuthChannel::Local);
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_EQ(sh::g_as_elevation_clears, 1u);
    EXPECT_FALSE(g_as_broker_calls.back().prompted);
    EXPECT_TRUE(CapGate(kCapFsWrite));

    // Any session write retires the lease without a shell-side clear: a live
    // role change, then a logout + re-login of the same user.
    EXPECT_TRUE(AuthSetRole("as_user", AuthRole::Guest));
    EXPECT_FALSE(CapGate(kCapFsWrite));
    EXPECT_TRUE(AuthSetRole("as_user", AuthRole::User));
    EXPECT_FALSE(CapGate(kCapFsWrite));
    // Re-elevating drops the stale lease, so the broker must prompt again.
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_EQ(sh::g_as_elevation_clears, 2u);
    EXPECT_TRUE(g_as_broker_calls.back().prompted);
    EXPECT_TRUE(CapGate(kCapFsWrite));
    AuthLogout();
    EXPECT_FALSE(CapGate(kCapFsWrite));
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    EXPECT_FALSE(CapGate(kCapFsWrite));

    // `elevate off` on the owning line drops everything.
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_TRUE(CapGate(kCapFsWrite));
    EXPECT_TRUE(Has(Elevate({"off"}), "cleared shell elevation state"));
    EXPECT_FALSE(CapGate(kCapFsWrite));
    EXPECT_FALSE(sh::ShellElevationOwnedByLine());

    // The packed owner keeps channel and generation apart.
    EXPECT_TRUE(sh::PackShellElevationOwner(AuthChannel::Local, 5) !=
                sh::PackShellElevationOwner(AuthChannel::Serial, 5));
    EXPECT_TRUE(sh::PackShellElevationOwner(AuthChannel::Remote, 5) !=
                sh::PackShellElevationOwner(AuthChannel::Local, 6));
    EXPECT_TRUE(sh::PackShellElevationOwner(AuthChannel::Local, 0) != 0u);
    SetLine(AuthChannel::Local);
}

// A line that does not own the session gets a plain refusal from `elevate`,
// whatever it asks for (a known cap, an unknown one, a role, `off`): no
// broker prompt on the owner's keyboard, no lease dropped, no owner change.
void ExpectNonOwnerRefused(duetos::core::AuthChannel line, duetos::core::Cap owners_cap)
{
    using namespace duetos::core;
    const u64 owner = __atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE);
    const u32 clears = sh::g_as_elevation_clears;
    const size_t calls = g_as_broker_calls.size();
    const AuthChannel session_line = AuthCurrentSession().channel;
    const std::vector<std::vector<const char*>> cases = {
        {"FsWrite"}, {"NoSuchCap"}, {"role", "developer"}, {"off"}, {"OFF"}};
    for (const std::vector<const char*>& args : cases)
    {
        SetLine(line);
        const std::string out = Elevate(args);
        if (!Has(out, "ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"))
            std::fprintf(stderr, "non-owner elevate %s: '%s'\n", args.front(), out.c_str());
        EXPECT_TRUE(Has(out, "ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"));
        EXPECT_EQ(sh::g_as_last_exit, 1);
        EXPECT_FALSE(Has(out, "UNKNOWN"));
        EXPECT_EQ(__atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE), owner);
        EXPECT_EQ(sh::g_as_elevation_clears, clears);
        EXPECT_EQ(g_as_broker_calls.size(), calls);
        // The owner still spends its lease; the refused line still cannot.
        EXPECT_FALSE(CapGate(owners_cap));
        // ...and is not told to run `elevate` (it would be refused).
        EXPECT_FALSE(Has(sh::g_as_console, "your roles allow this"));
        SetLine(session_line);
        EXPECT_TRUE(CapGate(owners_cap));
    }
}

void TestElevateRequiresSessionOwner()
{
    using namespace duetos::core;
    using duetos::security::BrokerOutcome;
    ResetForElevate();

    // Keyboard session with a live FsWrite lease.
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    SetLine(AuthChannel::Local);
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_EQ(g_as_broker_calls.back().origin, std::string("LOCAL KEYBOARD"));
    EXPECT_TRUE(CapGate(kCapFsWrite));
    // The denial hint is for the owning line only: Debug is in as_user's
    // roles but not leased.
    EXPECT_FALSE(CapGate(kCapDebug));
    EXPECT_TRUE(Has(sh::g_as_console, "run `elevate Debug`"));
    ExpectNonOwnerRefused(AuthChannel::Serial, kCapFsWrite);
    ExpectNonOwnerRefused(AuthChannel::Remote, kCapFsWrite);

    // The owning line's bad argument is rejected before anything is
    // dropped: the claim runs only after the cap / role parses.
    SetLine(AuthChannel::Local);
    const u32 clears = sh::g_as_elevation_clears;
    const size_t calls = g_as_broker_calls.size();
    __atomic_store_n(&sh::g_shell_elevation_owner, u64{0x5u}, __ATOMIC_RELEASE); // a foreign stamp
    EXPECT_TRUE(Has(Elevate({"NoSuchCap"}), "ELEVATE: UNKNOWN CAP"));
    EXPECT_TRUE(Has(Elevate({"role", "nosuchrole"}), "ELEVATE: UNKNOWN ROLE"));
    EXPECT_EQ(__atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE), u64{0x5u});
    EXPECT_EQ(sh::g_as_elevation_clears, clears);
    EXPECT_EQ(g_as_broker_calls.size(), calls);
    sh::ClearShellElevation();

    // Another console's `elevate` holds the slot: refused, nothing claimed.
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    const u64 owner = __atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE);
    sh::g_as_slot_busy = true;
    EXPECT_TRUE(Has(Elevate({"Debug"}), "ANOTHER CONSOLE IS ELEVATING"));
    EXPECT_EQ(__atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE), owner);
    sh::g_as_slot_busy = false;

    // The session changes while the prompt is up (logout + a new login of
    // the same user on the same console): the generation captured before
    // the prompt no longer matches, so the elevation is dropped and the new
    // session holds nothing.
    duetos::security::g_as_during_prompt = []
    {
        duetos::core::AuthLogout();
        EXPECT_TRUE(duetos::core::AuthLoginOn("as_user", kUserPw, duetos::core::AuthChannel::Local));
    };
    const std::string changed = Elevate({"Debug"});
    duetos::security::g_as_during_prompt = nullptr;
    EXPECT_TRUE(Has(changed, "ELEVATE: SESSION CHANGED DURING THE PROMPT; ELEVATION DROPPED"));
    EXPECT_FALSE(Has(changed, "Granted"));
    EXPECT_EQ(sh::g_as_last_exit, 1);
    EXPECT_FALSE(CapGate(kCapDebug));
    EXPECT_FALSE(CapGate(kCapFsWrite));
    EXPECT_EQ(as_fake::g_lease_mask, u64{0});

    // A COM1 session: its own line elevates (the prompt names COM1); the
    // keyboard line is now the non-owner.
    AuthLogout();
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Serial));
    SetLine(AuthChannel::Serial);
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_EQ(g_as_broker_calls.back().origin, std::string("COM1 SERIAL CONSOLE"));
    EXPECT_EQ(g_as_broker_calls.back().owner_at_call,
              sh::PackShellElevationOwner(AuthChannel::Serial, AuthCurrentSession().generation));
    EXPECT_TRUE(CapGate(kCapFsWrite));
    ExpectNonOwnerRefused(AuthChannel::Local, kCapFsWrite);
    ExpectNonOwnerRefused(AuthChannel::Remote, kCapFsWrite);

    // A drsh session owns its drsh line, but the prompt reads only the local
    // keyboard: no broker call, no lease. `elevate off` still works there.
    AuthLogout();
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Remote));
    SetLine(AuthChannel::Remote);
    const size_t before_drsh = g_as_broker_calls.size();
    const std::string drsh = Elevate({"FsWrite"});
    EXPECT_TRUE(Has(drsh, "ELEVATE: NOT AVAILABLE OVER DRSH"));
    EXPECT_EQ(sh::g_as_last_exit, 1);
    EXPECT_EQ(g_as_broker_calls.size(), before_drsh);
    EXPECT_FALSE(CapGate(kCapFsWrite));
    EXPECT_FALSE(Has(sh::g_as_console, "your roles allow this"));
    EXPECT_TRUE(Has(Elevate({"off"}), "cleared shell elevation state"));

    // No session at all: every line is a non-owner.
    AuthLogout();
    SetLine(AuthChannel::Local);
    const size_t before_none = g_as_broker_calls.size();
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"));
    EXPECT_EQ(g_as_broker_calls.size(), before_none);
    SetLine(AuthChannel::Local);
}

// The real CmdLogout on the current line; the console text lands in
// sh::g_as_console.
std::string Logout()
{
    sh::g_as_console.clear();
    sh::g_as_last_exit = 0;
    sh::CmdLogout();
    return sh::g_as_console;
}

// `logout` ends the session only for the line that owns it (CmdElevate's
// rule). A COM1 or drsh line typed while a keyboard session holds a lease
// gets a plain refusal: the session, its generation, the owner stamp and
// the lease all stay, and the owner still spends it. The owning line's
// logout is unchanged: leases dropped, layout saved, session ended.
void TestLogoutRequiresSessionOwner()
{
    using namespace duetos::core;
    ResetForElevate();
    const u32 reopens_at_start = sh::g_as_login_reopens;
    const u32 saves_at_start = g_as_session_saves;
    const u32 wipes_at_start = g_as_history_wipes;

    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    SetLine(AuthChannel::Local);
    EXPECT_TRUE(Has(Elevate({"FsWrite"}), "ELEVATE: Granted"));
    EXPECT_TRUE(CapGate(kCapFsWrite));

    for (const AuthChannel line : {AuthChannel::Serial, AuthChannel::Remote})
    {
        const AuthSessionSnapshot before = AuthCurrentSession();
        const u64 owner = __atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE);
        const u32 clears = sh::g_as_elevation_clears;
        const u64 leases = as_fake::g_lease_mask;
        SetLine(line);
        const std::string out = Logout();
        if (!Has(out, "LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"))
            std::fprintf(stderr, "non-owner logout on channel %u: '%s'\n", static_cast<unsigned>(line), out.c_str());
        EXPECT_TRUE(Has(out, "LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"));
        EXPECT_FALSE(Has(out, "GOODBYE"));
        EXPECT_EQ(sh::g_as_last_exit, 1);
        EXPECT_EQ(sh::g_as_elevation_clears, clears);
        EXPECT_EQ(as_fake::g_lease_mask, leases);
        EXPECT_EQ(__atomic_load_n(&sh::g_shell_elevation_owner, __ATOMIC_ACQUIRE), owner);
        EXPECT_EQ(sh::g_as_login_reopens, reopens_at_start);
        EXPECT_EQ(g_as_session_saves, saves_at_start);
        EXPECT_EQ(g_as_history_wipes, wipes_at_start);
        const AuthSessionSnapshot after = AuthCurrentSession();
        EXPECT_TRUE(after.active);
        EXPECT_EQ(after.generation, before.generation);
        EXPECT_TRUE(after.channel == AuthChannel::Local);
        SetLine(AuthChannel::Local);
        EXPECT_TRUE(CapGate(kCapFsWrite));
    }

    // The owning line: leases dropped, layout saved, session ended.
    SetLine(AuthChannel::Local);
    const u32 clears = sh::g_as_elevation_clears;
    const std::string bye = Logout();
    EXPECT_TRUE(Has(bye, "LOGOUT: GOODBYE, as_user"));
    EXPECT_EQ(sh::g_as_last_exit, 0);
    EXPECT_EQ(sh::g_as_elevation_clears, clears + 1u);
    EXPECT_EQ(as_fake::g_lease_mask, u64{0});
    EXPECT_EQ(sh::g_as_login_reopens, reopens_at_start + 1u);
    // The gate went up under the compositor lock, and the lock was let go.
    EXPECT_EQ(sh::g_as_login_reopens_locked, sh::g_as_login_reopens);
    EXPECT_EQ(g_as_compositor_depth, 0);
    EXPECT_EQ(g_as_session_saves, saves_at_start + 1u);
    EXPECT_EQ(g_as_history_wipes, wipes_at_start + 1u);
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_FALSE(CapGate(kCapFsWrite));

    // No session: nothing to end, nothing dropped, on any line.
    for (const AuthChannel line : {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote})
    {
        SetLine(line);
        const u32 none_clears = sh::g_as_elevation_clears;
        EXPECT_TRUE(Has(Logout(), "LOGOUT: NO ACTIVE SESSION"));
        EXPECT_EQ(sh::g_as_elevation_clears, none_clears);
        EXPECT_EQ(g_as_history_wipes, wipes_at_start + 1u);
        EXPECT_EQ(sh::g_as_login_reopens, reopens_at_start + 1u);
    }

    // A COM1 session: its own line logs out; the keyboard line cannot.
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Serial));
    SetLine(AuthChannel::Local);
    EXPECT_TRUE(Has(Logout(), "LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)"));
    EXPECT_TRUE(AuthCurrentSession().active);
    SetLine(AuthChannel::Serial);
    EXPECT_TRUE(Has(Logout(), "LOGOUT: GOODBYE, as_user"));
    EXPECT_FALSE(AuthCurrentSession().active);
    SetLine(AuthChannel::Local);
}

// AuthLogoutIfGeneration ends a session only at the generation its caller
// captured, in one lock hold: any session write since (a login replacing the
// session, a logout, a role change) makes it a no-op, and a snapshot taken
// with no session never ends anything.
void TestLogoutIfGenerationEndsOnlyTheCheckedSession()
{
    using namespace duetos::core;
    ResetWithAccounts();
    char user[kAuthNameMax] = {};

    // No session captured: nothing to end, the generation stays.
    const AuthSessionSnapshot none = AuthCurrentSession();
    EXPECT_FALSE(AuthLogoutIfGeneration(none.generation, user, sizeof(user)));
    EXPECT_EQ(AuthCurrentSession().generation, none.generation);
    EXPECT_EQ(user[0], '\0');

    // A login on COM1 replaced the checked keyboard session: it survives.
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    const AuthSessionSnapshot checked = AuthCurrentSession();
    EXPECT_TRUE(LoginAs("as_admin", kAdminPw, AuthChannel::Serial));
    const AuthSessionSnapshot replaced = AuthCurrentSession();
    EXPECT_FALSE(AuthLogoutIfGeneration(checked.generation, user, sizeof(user)));
    EXPECT_EQ(user[0], '\0');
    const AuthSessionSnapshot survived = AuthCurrentSession();
    EXPECT_TRUE(survived.active);
    EXPECT_TRUE(survived.channel == AuthChannel::Serial);
    EXPECT_TRUE(survived.role == AuthRole::Admin);
    EXPECT_EQ(survived.generation, replaced.generation);

    // A live role change moves the generation too.
    EXPECT_TRUE(AuthSetRole("as_admin", AuthRole::User));
    EXPECT_FALSE(AuthLogoutIfGeneration(replaced.generation, nullptr, 0u));
    EXPECT_TRUE(AuthCurrentSession().active);
    EXPECT_TRUE(AuthSetRole("as_admin", AuthRole::Admin));

    // The current generation ends it, names the ended user, moves the
    // generation; the same generation is then stale.
    const AuthSessionSnapshot current = AuthCurrentSession();
    EXPECT_TRUE(AuthLogoutIfGeneration(current.generation, user, sizeof(user)));
    EXPECT_TRUE(std::string(user) == "as_admin");
    const AuthSessionSnapshot ended = AuthCurrentSession();
    EXPECT_FALSE(ended.active);
    EXPECT_TRUE(ended.generation > current.generation);
    EXPECT_FALSE(AuthLogoutIfGeneration(current.generation, nullptr, 0u));
    EXPECT_EQ(AuthCurrentSession().generation, ended.generation);

    // A small buffer truncates, NUL-terminated.
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    char small[4] = {'x', 'x', 'x', 'x'};
    EXPECT_TRUE(AuthLogoutIfGeneration(AuthCurrentSession().generation, small, sizeof(small)));
    EXPECT_TRUE(std::string(small) == "as_");

    // Deleting the logged-in user ends its session in the same hold.
    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    EXPECT_TRUE(AuthDeleteUser("as_user"));
    EXPECT_FALSE(AuthCurrentSession().active);
}

// The race the generation check closes: the keyboard line owns the session
// when CmdLogout snapshots it, then a login on COM1 completes before the
// logout runs (injected through SessionRestoreSave, which sits in that
// window). The COM1 session must survive, the gate must not reopen over it,
// and the keyboard line is told nothing ended.
void TestLogoutSparesASessionOpenedAfterTheCheck()
{
    using namespace duetos::core;
    ResetForElevate();
    const u32 reopens_at_start = sh::g_as_login_reopens;
    const u32 wipes_at_start = g_as_history_wipes;

    EXPECT_TRUE(LoginAs("as_user", kUserPw, AuthChannel::Local));
    SetLine(AuthChannel::Local);
    g_as_during_save = []
    {
        g_as_during_save = nullptr;
        EXPECT_TRUE(duetos::core::AuthLoginOn("as_admin", kAdminPw, duetos::core::AuthChannel::Serial));
    };
    const std::string out = Logout();
    g_as_during_save = nullptr;
    const AuthSessionSnapshot after = AuthCurrentSession();
    if (!after.active)
        std::fprintf(stderr, "logout ended the COM1 session opened after its check: '%s'\n", out.c_str());
    EXPECT_TRUE(after.active);
    EXPECT_TRUE(after.channel == AuthChannel::Serial);
    EXPECT_TRUE(after.role == AuthRole::Admin);
    EXPECT_TRUE(Has(out, "LOGOUT: SESSION CHANGED SINCE THE CHECK; NOTHING ENDED"));
    EXPECT_FALSE(Has(out, "GOODBYE"));
    EXPECT_EQ(sh::g_as_last_exit, 1);
    EXPECT_EQ(sh::g_as_login_reopens, reopens_at_start);
    EXPECT_EQ(g_as_history_wipes, wipes_at_start);

    // The COM1 session's own line still logs it out normally.
    SetLine(AuthChannel::Serial);
    EXPECT_TRUE(Has(Logout(), "LOGOUT: GOODBYE, as_admin"));
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_EQ(sh::g_as_login_reopens, reopens_at_start + 1u);
    EXPECT_EQ(g_as_history_wipes, wipes_at_start + 1u);
    SetLine(AuthChannel::Local);
}

} // namespace

namespace duetos::security
{
void SetHostTestArgon2idProfile(u32 memory_kib, u32 time_cost); // password_hash.cpp, DUETOS_HOST_TEST only
}

int main()
{
    // Exercises session snapshot/generation/channel gates, not Argon2id cost policy.
    duetos::security::SetHostTestArgon2idProfile(16u, 1u);
    TestGenerationMovesOnEverySessionWrite();
    TestSnapshotNeverMixesSessions();
    TestLineBoundAdminGates();
    TestInstallerCheckIsOneSnapshot();
    TestElevationLeaseIsLineBound();
    TestElevateRequiresSessionOwner();
    TestLogoutRequiresSessionOwner();
    TestLogoutIfGenerationEndsOnlyTheCheckedSession();
    TestLogoutSparesASessionOpenedAfterTheCheck();
    TestShellLogoutAndTheDesktopsPrograms();
    TestPowerRights();
    EXPECT_EQ(g_lock_contract_violations.load(), u64{0});
    return ::duetos_host_test::finish_main("tests/host/test_auth_snapshot_as.cpp");
}
