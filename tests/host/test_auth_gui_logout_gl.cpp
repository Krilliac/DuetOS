// Lane gl: desktop (GUI) logouts end only a session opened at the local
// console, only the session the desktop checked, and raise the GUI gate.
//
// Drives the REAL kernel/security/auth.cpp and real kernel bodies, extracted
// from their TUs by host_kernel_function:
//   - security/login.cpp LoginDesktopLogout (the rule every desktop logout
//     goes through), ReopenGateIn / LoginReopenGate (the gate re-open),
//     GateModeForDisplay + LoginLock (the lock), LoginSwitchUser (Ctrl+Alt+S
//     on the locked gate), and the form helpers they use (ClearField,
//     CopyName). They compile in a shim namespace over a stand-in for
//     login.cpp's gate state, whose AuthCurrentSession can run an injected
//     login right after the real snapshot is taken;
//   - apps/settings.cpp DoLogOut (Settings "Log out"), the desktop caller, and
//     core/desktop_logout.cpp, which it shares with the menus' LOG OUT.
// LoginStart is a recording stand-in (painting is not under test): it
// records the mode the gate went up in and stores it like the real one.
//
// Pins:
//   - a desktop logout under a COM1 (Serial) or drsh (Remote) session is
//     refused: the session, its generation and the gate stay as they were,
//     and the refusal is shown as a Warning toast;
//   - a desktop logout under a local-console session ends it and raises the
//     gate once, in GUI mode, even when the last gate shown was the TTY one
//     or no gate was ever shown (autologin: the stored mode is the zero
//     value, Tty). The previous lane state re-opened in the stored mode, so
//     these raised a TTY gate on the desktop: RED;
//   - with no session open the gate goes up (GUI) and nothing is ended, even
//     when a COM1 login lands right after the check;
//   - a login landing between the snapshot and the logout (any console)
//     moves the generation: it survives, the gate stays down;
//   - switch-user on a locked gate ends a local session and re-opens in the
//     locked gate's own mode; under a COM1 session it is refused, the gate
//     stays locked to the same user and its status line says why;
//   - LoginLock and LoginReopenGate (shell `logout`) raise the GUI gate on
//     every screen, text mode included (its console holds what the session
//     typed, and the TTY gate would only append to it), whatever the stored
//     mode; the TTY gate only without a screen.
//
// Reuses the host stubs of test_auth_persist_wave22.cpp; its main() is
// compiled out by DUETOS_W2G_AUTH_WINDOW_TEST.

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "test_auth_persist_wave22.cpp"
#pragma GCC diagnostic pop

#if __has_include("core/desktop_logout.h")
#include "core/desktop_logout.h"
#endif
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "security/login.h"

#include <cstring>

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 0x61u;
}
} // namespace duetos::sched

namespace duetos::core
{
// The lifted login bodies log with a string (auth.cpp does not).
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (g_spinlock_depth != 0)
    {
        g_lock_contract_violations.fetch_add(1u, std::memory_order_relaxed);
    }
}
} // namespace duetos::core

namespace duetos::drivers::video
{
DisplayMode g_gl_display = DisplayMode::Desktop;
DisplayMode GetDisplayMode()
{
    return g_gl_display;
}
bool g_gl_have_screen = true;
bool FramebufferAvailable()
{
    return g_gl_have_screen;
}

std::string g_gl_toast;
NotifyKind g_gl_toast_kind = NotifyKind::Info;
u32 g_gl_toasts = 0;
void NotifyShowKind(const char* text, NotifyKind kind)
{
    ++g_gl_toasts;
    g_gl_toast = text != nullptr ? text : "";
    g_gl_toast_kind = kind;
}
} // namespace duetos::drivers::video

// Stand-in for login.cpp's gate state: the fields the lifted bodies touch,
// with the same names, types and zero initial value (mode == Tty).
namespace gl_shim
{
using namespace duetos::core;
constexpr u32 kUsernameFieldMax = kAuthNameMax;
constexpr u32 kPasswordFieldMax = kAuthPasswordMax;
enum class Field : u8
{
    Username = 0,
    Password = 1,
};
struct State
{
    bool active;
    LoginMode mode;
    Field focus;
    char username[kUsernameFieldMax];
    char password[kPasswordFieldMax];
    u32 username_len;
    u32 password_len;
    const char* status;
    bool locked;
    char locked_user[kUsernameFieldMax];
    char desktop_owner[kUsernameFieldMax];
    duetos::u64 desktop_generation;
    duetos::u64 gate_generation;
    bool desktop_bound;
};
State g_login = {};
u32 g_repaints = 0;
void LoginRepaint()
{
    ++g_repaints;
}
#include "gl_login_clear_field.inc"
#include "gl_login_copy_name.inc"
} // namespace gl_shim

// Gate + layout stand-ins. LoginStart records the mode and stores it the
// way the real one does (g_login.mode, gate active).
namespace duetos::core
{
u32 g_gl_session_saves = 0;
u32 g_gl_gate_raises = 0;
u32 g_gl_history_wipes = 0;
LoginMode g_gl_gate_mode = LoginMode::Tty;
void SessionRestoreSave()
{
    ++g_gl_session_saves;
}
void ShellHistorySecureWipe()
{
    ++g_gl_history_wipes;
}
void LoginStart(LoginMode mode)
{
    ++g_gl_gate_raises;
    g_gl_gate_mode = mode;
    gl_shim::g_login.active = true;
    gl_shim::g_login.mode = mode;
}
} // namespace duetos::core

#if defined(GL_HAVE_DESKTOP_LOGOUT)
// The real login.cpp bodies. Unqualified AuthCurrentSession resolves to the
// shim below (found in gl_shim before the using-directive's names), so a
// test can land a login right after the real snapshot was taken.
// LoginDesktopLogout is renamed while the bodies compile: it takes a
// duetos::core::LoginMode, so an unqualified call would also find the
// header's declaration by argument-dependent lookup and be ambiguous.
#define LoginDesktopLogout GlLoginDesktopLogout
namespace gl_shim
{
void (*g_after_snapshot)() = nullptr;
AuthSessionSnapshot AuthCurrentSession()
{
    const AuthSessionSnapshot snapshot = duetos::core::AuthCurrentSession();
    if (g_after_snapshot != nullptr)
    {
        void (*inject)() = g_after_snapshot;
        g_after_snapshot = nullptr;
        inject();
    }
    return snapshot;
}
#include "gl_login_desktop_input_channel.inc"
#include "gl_login_reopen_gate_in.inc"
#include "gl_login_gate_mode_for_display.inc"
#include "gl_login_reopen_gate.inc"
#include "gl_login_desktop_logout.inc"
#include "gl_login_switch_user.inc"
#include "gl_login_lock.inc"
} // namespace gl_shim
#undef LoginDesktopLogout

namespace duetos::core
{
#if defined(GL_DESKTOP_LOGOUT_TAKES_MODE)
DesktopLogoutResult LoginDesktopLogout(LoginMode gate_mode)
{
    return gl_shim::GlLoginDesktopLogout(gate_mode);
}
#else
// The previous lane state: no mode, the gate re-opened in the stored mode.
DesktopLogoutResult LoginDesktopLogout()
{
    return gl_shim::GlLoginDesktopLogout();
}
#endif
} // namespace duetos::core

namespace
{
// A desktop caller's logout (Settings, menu 43 and Aero Start pass Gui).
duetos::core::DesktopLogoutResult DesktopLogout()
{
#if defined(GL_DESKTOP_LOGOUT_TAKES_MODE)
    return duetos::core::LoginDesktopLogout(duetos::core::LoginMode::Gui);
#else
    return duetos::core::LoginDesktopLogout();
#endif
}
} // namespace
#endif

// The real Settings "Log out" handler.
namespace duetos::apps::settings
{
#include "gl_settings_do_log_out.inc"
} // namespace duetos::apps::settings

namespace
{

using duetos::core::AuthChannel;
using duetos::core::AuthRole;
using duetos::core::AuthSessionSnapshot;
using duetos::core::LoginMode;

constexpr const char* kAdminPw = "gl-admin-pass-0001";
constexpr const char* kUserPw = "gl-user-pass-0001";

void ResetWithAccounts()
{
    using namespace duetos::core;
    ResetCleanAuth();
    EXPECT_TRUE(AuthAddUser("gl_admin", kAdminPw, AuthRole::Admin));
    EXPECT_TRUE(AuthAddUser("gl_user", kUserPw, AuthRole::User));
    g_gl_gate_raises = 0;
    g_gl_history_wipes = 0;
    g_gl_gate_mode = LoginMode::Tty;
    g_gl_session_saves = 0;
    gl_shim::g_login = {}; // no gate shown yet: stored mode is the zero value, Tty
    gl_shim::g_repaints = 0;
    duetos::drivers::video::g_gl_display = duetos::drivers::video::DisplayMode::Desktop;
    duetos::drivers::video::g_gl_have_screen = true;
    duetos::drivers::video::g_gl_toasts = 0;
    duetos::drivers::video::g_gl_toast.clear();
}

bool SameSession(const AuthSessionSnapshot& a, const AuthSessionSnapshot& b)
{
    return a.active == b.active && a.role == b.role && a.channel == b.channel && a.generation == b.generation;
}

// A Settings "Log out" under a session opened on `console` (Serial: the COM1
// login gate; Remote: `login` on a drsh line) changes nothing.
void ExpectSettingsLogoutRefused(AuthChannel console)
{
    using namespace duetos::core;
    ResetWithAccounts();
    EXPECT_TRUE(AuthLoginOn("gl_admin", kAdminPw, console));
    const AuthSessionSnapshot before = AuthCurrentSession();
    EXPECT_TRUE(before.active);
    EXPECT_TRUE(before.channel == console);

    duetos::apps::settings::DoLogOut();

    EXPECT_TRUE(SameSession(AuthCurrentSession(), before));
    EXPECT_EQ(g_gl_gate_raises, 0u);
    EXPECT_EQ(g_gl_history_wipes, 0u);
    EXPECT_EQ(g_gl_session_saves, 1u);
    EXPECT_EQ(duetos::drivers::video::g_gl_toasts, 1u);
    EXPECT_TRUE(duetos::drivers::video::g_gl_toast_kind == duetos::drivers::video::NotifyKind::Warning);
#if defined(GL_HAVE_DESKTOP_LOGOUT)
    EXPECT_TRUE(duetos::drivers::video::g_gl_toast == DesktopLogoutRefusalText(DesktopLogoutResult::NotLocal));
#endif
}

void TestSettingsLogoutRefusesSerialSession()
{
    ExpectSettingsLogoutRefused(AuthChannel::Serial);
}

void TestSettingsLogoutRefusesRemoteSession()
{
    ExpectSettingsLogoutRefused(AuthChannel::Remote);
}

// A Settings "Log out" under a local session ends it and raises the GUI gate
// once. `last_gate` is what the stored gate mode holds beforehand: nullptr =
// no gate ever shown (autologin boot, zero value Tty); otherwise a gate was
// shown in that mode and dismissed (a TTY login, then the display switched
// to the desktop).
void ExpectSettingsLogoutEndsLocalSession(const LoginMode* last_gate)
{
    using namespace duetos::core;
    ResetWithAccounts();
    if (last_gate != nullptr)
    {
        gl_shim::g_login.mode = *last_gate;
        gl_shim::g_login.active = false;
    }
    EXPECT_TRUE(AuthLoginOn("gl_user", kUserPw, AuthChannel::Local));
    const AuthSessionSnapshot before = AuthCurrentSession();

    duetos::apps::settings::DoLogOut();

    const AuthSessionSnapshot after = AuthCurrentSession();
    EXPECT_FALSE(after.active);
    EXPECT_TRUE(after.generation > before.generation);
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_EQ(g_gl_history_wipes, 1u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
    EXPECT_EQ(duetos::drivers::video::g_gl_toasts, 0u);
}

void TestSettingsLogoutEndsLocalSession()
{
    constexpr LoginMode kTty = LoginMode::Tty;
    constexpr LoginMode kGui = LoginMode::Gui;
    ExpectSettingsLogoutEndsLocalSession(nullptr);
    ExpectSettingsLogoutEndsLocalSession(&kTty);
    ExpectSettingsLogoutEndsLocalSession(&kGui);
}

void TestSettingsLogoutWithNoSessionRaisesGuiGateOnly()
{
    using namespace duetos::core;
    ResetWithAccounts();
    gl_shim::g_login.mode = LoginMode::Tty; // last gate shown was the TTY one
    const AuthSessionSnapshot before = AuthCurrentSession();
    EXPECT_FALSE(before.active);

    duetos::apps::settings::DoLogOut();

    EXPECT_TRUE(SameSession(AuthCurrentSession(), before));
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_EQ(g_gl_history_wipes, 0u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
    EXPECT_EQ(duetos::drivers::video::g_gl_toasts, 0u);
}

#if defined(GL_HAVE_DESKTOP_LOGOUT)
void LogInOtherUserOnCom1()
{
    duetos::core::AuthLogout();
    EXPECT_TRUE(duetos::core::AuthLoginOn("gl_user", kUserPw, AuthChannel::Serial));
}

void LogInOtherUserLocally()
{
    duetos::core::AuthLogout();
    EXPECT_TRUE(duetos::core::AuthLoginOn("gl_user", kUserPw, AuthChannel::Local));
}

void LogInOnCom1FromNothing()
{
    EXPECT_TRUE(duetos::core::AuthLoginOn("gl_user", kUserPw, AuthChannel::Serial));
}

// A login landing between the snapshot and the logout opens a session the
// desktop never checked: it survives, whichever console it came from.
void ExpectSessionOpenedAfterCheckSurvives(void (*inject)(), AuthChannel landed_on)
{
    using namespace duetos::core;
    ResetWithAccounts();
    EXPECT_TRUE(AuthLoginOn("gl_admin", kAdminPw, AuthChannel::Local));
    gl_shim::g_after_snapshot = inject;

    EXPECT_TRUE(DesktopLogout() == DesktopLogoutResult::SessionChanged);

    EXPECT_TRUE(gl_shim::g_after_snapshot == nullptr); // the injection ran
    const AuthSessionSnapshot after = AuthCurrentSession();
    EXPECT_TRUE(after.active);
    EXPECT_TRUE(after.channel == landed_on);
    EXPECT_TRUE(after.role == AuthRole::User);
    EXPECT_EQ(g_gl_gate_raises, 0u);
    EXPECT_EQ(g_gl_history_wipes, 0u);
}

void TestSessionOpenedAfterCheckSurvives()
{
    ExpectSessionOpenedAfterCheckSurvives(LogInOtherUserOnCom1, AuthChannel::Serial);
    ExpectSessionOpenedAfterCheckSurvives(LogInOtherUserLocally, AuthChannel::Local);
}

void TestNoSessionCheckNeverEndsALateLogin()
{
    using namespace duetos::core;
    ResetWithAccounts();
    gl_shim::g_after_snapshot = LogInOnCom1FromNothing;

    EXPECT_TRUE(DesktopLogout() == DesktopLogoutResult::NoSession);

    const AuthSessionSnapshot after = AuthCurrentSession();
    EXPECT_TRUE(after.active);
    EXPECT_TRUE(after.channel == AuthChannel::Serial);
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_EQ(g_gl_history_wipes, 0u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
}

// Lock the screen under a session opened on `console` with the display in
// `display`.
void LockUnder(AuthChannel console, duetos::drivers::video::DisplayMode display)
{
    using namespace duetos::core;
    ResetWithAccounts();
    duetos::drivers::video::g_gl_display = display;
    EXPECT_TRUE(AuthLoginOn("gl_admin", kAdminPw, console));
    gl_shim::LoginLock();
    EXPECT_TRUE(gl_shim::g_login.locked);
    EXPECT_TRUE(std::strcmp(gl_shim::g_login.locked_user, "gl_admin") == 0);
    EXPECT_EQ(g_gl_gate_raises, 1u);
    g_gl_gate_raises = 0;
}

void TestLockCoversEveryScreen()
{
    using namespace duetos::core;
    using duetos::drivers::video::DisplayMode;
    // Stored mode is the zero value (Tty, no gate shown since an autologin
    // boot): on the desktop the lock must still be the GUI gate.
    LockUnder(AuthChannel::Local, DisplayMode::Desktop);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
    LockUnder(AuthChannel::Local, DisplayMode::Tty);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
}

// Shell `logout` re-opens through LoginReopenGate: the same choice, even when
// the stored mode is the zero value Tty (autologin boot).
void TestReopenGateCoversEveryScreen()
{
    using namespace duetos::core;
    using duetos::drivers::video::DisplayMode;
    ResetWithAccounts();
    gl_shim::g_login.locked = true;
    gl_shim::LoginReopenGate();
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);
    EXPECT_FALSE(gl_shim::g_login.locked);

    ResetWithAccounts();
    duetos::drivers::video::g_gl_display = DisplayMode::Tty;
    gl_shim::LoginReopenGate();
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Gui);

    ResetWithAccounts();
    duetos::drivers::video::g_gl_display = DisplayMode::Tty;
    duetos::drivers::video::g_gl_have_screen = false;
    gl_shim::g_login.mode = LoginMode::Gui;
    gl_shim::LoginReopenGate();
    EXPECT_EQ(g_gl_gate_raises, 1u);
    EXPECT_TRUE(g_gl_gate_mode == LoginMode::Tty);
}

void TestSwitchUserEndsLocalSessionInTheLockedGatesMode()
{
    using namespace duetos::core;
    using duetos::drivers::video::DisplayMode;
    const DisplayMode displays[] = {DisplayMode::Desktop, DisplayMode::Tty};
    for (const DisplayMode display : displays)
    {
        LockUnder(AuthChannel::Local, display);
        const LoginMode locked_mode = g_gl_gate_mode;
        const AuthSessionSnapshot before = AuthCurrentSession();

        gl_shim::LoginSwitchUser();

        const AuthSessionSnapshot after = AuthCurrentSession();
        EXPECT_FALSE(after.active);
        EXPECT_TRUE(after.generation > before.generation);
        EXPECT_EQ(g_gl_gate_raises, 1u);
        EXPECT_EQ(g_gl_history_wipes, 1u);
        EXPECT_TRUE(g_gl_gate_mode == locked_mode);
        EXPECT_FALSE(gl_shim::g_login.locked);
        EXPECT_EQ(gl_shim::g_login.locked_user[0], '\0');
    }
}

void TestSwitchUserRefusedForCom1Session()
{
    using namespace duetos::core;
    LockUnder(AuthChannel::Serial, duetos::drivers::video::DisplayMode::Desktop);
    const AuthSessionSnapshot before = AuthCurrentSession();

    gl_shim::LoginSwitchUser();

    EXPECT_TRUE(SameSession(AuthCurrentSession(), before));
    EXPECT_EQ(g_gl_gate_raises, 0u);
    EXPECT_EQ(g_gl_history_wipes, 0u);
    EXPECT_TRUE(gl_shim::g_login.locked);
    EXPECT_TRUE(std::strcmp(gl_shim::g_login.locked_user, "gl_admin") == 0);
    EXPECT_TRUE(gl_shim::g_login.status != nullptr);
    EXPECT_EQ(gl_shim::g_repaints, 1u);
}

// A drsh desktop client (Remote line) pressing the switch-user chord must not
// touch the local gate at all: no session ends, no refusal text is written on
// it, nothing repaints. The same chord from the local keyboard then works.
void TestSwitchUserIgnoredFromRemoteLine()
{
    using namespace duetos::core;
    LockUnder(AuthChannel::Local, duetos::drivers::video::DisplayMode::Desktop);
    const AuthSessionSnapshot before = AuthCurrentSession();
    gl_shim::g_login.status = nullptr;
    const u32 repaints = gl_shim::g_repaints;
    const u32 raises = g_gl_gate_raises;

    EXPECT_TRUE(AuthTaskChannelBind(duetos::sched::CurrentTaskId(), AuthChannel::Remote));
    gl_shim::LoginSwitchUser();
    AuthTaskChannelUnbind(duetos::sched::CurrentTaskId());

    EXPECT_TRUE(SameSession(AuthCurrentSession(), before));
    EXPECT_TRUE(gl_shim::g_login.locked);
    EXPECT_TRUE(gl_shim::g_login.status == nullptr);
    EXPECT_EQ(gl_shim::g_repaints, repaints);
    EXPECT_EQ(g_gl_gate_raises, raises);

    gl_shim::LoginSwitchUser();
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_FALSE(gl_shim::g_login.locked);
}

void TestRefusalText()
{
    using namespace duetos::core;
    EXPECT_TRUE(DesktopLogoutRefusalText(DesktopLogoutResult::Ended) == nullptr);
    EXPECT_TRUE(DesktopLogoutRefusalText(DesktopLogoutResult::NoSession) == nullptr);
    EXPECT_TRUE(DesktopLogoutRefusalText(DesktopLogoutResult::NotLocal) != nullptr);
    EXPECT_TRUE(DesktopLogoutRefusalText(DesktopLogoutResult::SessionChanged) != nullptr);
}
#endif

} // namespace

#if defined(GL_HAVE_DESKTOP_LOGOUT)
#include "auth_desktop_account_cases.h"
#include "auth_desktop_turn_cases.h"
#endif

namespace duetos::security
{
void SetHostTestArgon2idProfile(u32 memory_kib, u32 time_cost); // password_hash.cpp, DUETOS_HOST_TEST only
}

int main()
{
    // Exercises desktop logout channel/generation rules, not Argon2id cost policy.
    duetos::security::SetHostTestArgon2idProfile(16u, 1u);
    TestSettingsLogoutRefusesSerialSession();
    TestSettingsLogoutRefusesRemoteSession();
    TestSettingsLogoutEndsLocalSession();
    TestSettingsLogoutWithNoSessionRaisesGuiGateOnly();
#if defined(GL_HAVE_DESKTOP_LOGOUT)
    TestSessionOpenedAfterCheckSurvives();
    TestNoSessionCheckNeverEndsALateLogin();
    TestLockCoversEveryScreen();
    TestReopenGateCoversEveryScreen();
    TestSwitchUserEndsLocalSessionInTheLockedGatesMode();
    TestSwitchUserRefusedForCom1Session();
    TestSwitchUserIgnoredFromRemoteLine();
    TestRefusalText();
    RunDesktopAccountCases();
    RunDesktopTurnCases();
#else
    // A tree without LoginDesktopLogout has no desktop logout rule to test.
    EXPECT_TRUE(false);
#endif
    EXPECT_EQ(g_lock_contract_violations.load(), duetos::u64{0});
    return ::duetos_host_test::finish_main("tests/host/test_auth_gui_logout_gl.cpp");
}
