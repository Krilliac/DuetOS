#pragma once

// Included by test_auth_gui_logout_gl.cpp: whose programs may write while
// accounts come and go. A program's data-folder grant holds until another
// account opens a session at the local console (proc/path_grants.h).
//
// Real code: auth.cpp (every sign-in below is AuthLoginOn), login.cpp
// BindDesktopToSession / HandDesktopTo / LoginDesktopFollowSession (what the
// gate and the first Notes key run), shell_security.cpp CmdSu and
// shell_exec.cpp ShellUserLaunchInit (PEEXEC). UserLaunchContextInit is a
// stand-in that grants "/APPDATA/<account>" without a disk; the real one is
// test_app_path_grants.cpp's subject.

#include "apps/calendar.h"
#if __has_include("apps/desktop_launch.h")
#include "apps/desktop_launch.h"
#endif
#include "apps/user_scope.h"
#include "drivers/video/console.h"
#include "drivers/video/dialog.h"
#include "proc/user_launch.h"
#include "util/string.h"

#include <atomic>
#include <string>
#include <thread>

namespace duetos::apps::calendar
{
bool CalendarLoad()
{
    return true;
}
} // namespace duetos::apps::calendar

namespace duetos::drivers::video
{
void DialogOpenerCameBack() {}
} // namespace duetos::drivers::video

namespace duetos::core
{
void UserLaunchContextInit(UserLaunchContext* context, UserLaunchImage, const char* user, u32 volume, const char*,
                           u64 mount_incarnation)
{
    *context = UserLaunchContext{};
    context->grants.epoch = PathGrantEpochNow();
    if (user != nullptr && user[0] != '\0')
    {
        const std::string data = std::string("/APPDATA/") + user;
        EXPECT_TRUE(
            PathGrantTableAdd(context->grants, volume, mount_incarnation, data.c_str(), PathGrantAccess::Write));
    }
}
} // namespace duetos::core

namespace gl_shim
{
u32 g_scrubs = 0;
void ScrubDesktopState()
{
    ++g_scrubs;
}
bool LoginActiveLoad()
{
    return g_login.active;
}
#include "gl_login_bind_desktop.inc"
#include "gl_login_hand_desktop.inc"
#include "gl_login_follow_session.inc"
} // namespace gl_shim

namespace duetos::drivers::video
{
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
} // namespace duetos::drivers::video

namespace duetos::apps::user_scope
{
#include "gl_desktop_session_user.inc"
} // namespace duetos::apps::user_scope

namespace gl_shell
{
using namespace duetos;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;
core::AuthChannel g_line = core::AuthChannel::Local;
core::AuthChannel ShellLineChannel()
{
    return g_line;
}
void ClearShellElevation() {}
#include "gl_shell_cmd_su.inc"
#include "gl_shell_desktop_turn.inc"
#include "gl_shell_launch_init.inc"
} // namespace gl_shell

namespace
{

using duetos::u32;
using duetos::u64;

constexpr const char* kBob = "gl_user";
constexpr const char* kAlice = "gl_admin";

// One started program: the grants it was given.
struct Program
{
    duetos::core::PathGrantTable grants{};
    std::string save; // a file in its data folder

    explicit Program(const char* user, bool from_shell = true)
    {
        duetos::core::UserLaunchContext ctx;
        if (from_shell)
            gl_shell::ShellUserLaunchInit(&ctx, "/GAMES/quake.exe", 7);
        else
        {
#if __has_include("apps/desktop_launch.h")
            duetos::apps::DesktopUserLaunchInit(&ctx, duetos::core::UserLaunchImage::Pe, "/GAMES/quake.exe", 7);
#else
            char name[duetos::core::kAuthNameMax] = {};
            (void)duetos::apps::user_scope::DesktopSessionUser(name, sizeof(name));
            duetos::core::UserLaunchContextInit(&ctx, duetos::core::UserLaunchImage::Pe, name, 0, "/GAMES/quake.exe",
                                                7);
#endif
        }
        grants = ctx.grants;
        save = std::string("/APPDATA/") + user + "/save.dat";
    }
    bool Writes() const
    {
        using duetos::core::PathGrantAccess;
        return duetos::core::PathGrantLookup(grants, 0, 7, save.c_str()) == PathGrantAccess::Write;
    }
};

void Su(const char* user, const char* password, AuthChannel line = AuthChannel::Local)
{
    std::string name = user;
    std::string pw = password;
    char verb[] = "su";
    char* argv[] = {verb, name.data(), pw.data()};
    gl_shell::g_line = line;
    gl_shell::CmdSu(3, argv);
    gl_shell::g_line = AuthChannel::Local;
}

// The gate admits `user` and hands the desktop over.
void SignInAtGate(const char* user, const char* password)
{
    EXPECT_TRUE(duetos::core::AuthLoginOn(user, password, AuthChannel::Local));
    gl_shim::HandDesktopTo(user);
    gl_shim::g_login.active = false;
}

// The first key in Notes after a session change that raised no gate.
bool NotesKey()
{
    return gl_shim::LoginDesktopFollowSession();
}

// `su bob` in the desktop Terminal: Alice's programs lose her folder at once,
// not when Bob first uses Notes, and what Bob starts before that keeps his.
void TestSuEndsTheGrantsAtOnce()
{
    ResetWithAccounts();
    SignInAtGate(kAlice, kAdminPw);
    const Program alices(kAlice);
    const Program alices_too(kAlice, false);
    EXPECT_TRUE(alices.Writes());
    EXPECT_TRUE(alices_too.Writes());

    Su(kBob, kUserPw);
    EXPECT_FALSE(alices.Writes());
    EXPECT_FALSE(alices_too.Writes());
    const Program bobs(kBob);
    const Program bobs_too(kBob, false);
    EXPECT_TRUE(bobs.Writes());
    EXPECT_TRUE(bobs_too.Writes());
    EXPECT_TRUE(NotesKey());
    EXPECT_TRUE(bobs.Writes());
    EXPECT_TRUE(bobs_too.Writes());

    // Bob logs out and comes back through the gate.
    duetos::core::AuthLogout();
    EXPECT_TRUE(bobs.Writes());
    SignInAtGate(kBob, kUserPw);
    EXPECT_TRUE(bobs.Writes());
    EXPECT_TRUE(bobs_too.Writes());
    EXPECT_FALSE(alices.Writes());

    // Alice again: nobody's old program writes, her new one does.
    SignInAtGate(kAlice, kAdminPw);
    EXPECT_FALSE(alices.Writes());
    EXPECT_FALSE(bobs.Writes());
    EXPECT_TRUE(Program(kAlice).Writes());
}

// The desktop is bound to nobody for a while (a Notes key between shell
// `logout` and its gate): that is no other account.
void TestNobodyIsNotAnotherAccount()
{
    ResetWithAccounts();
    SignInAtGate(kAlice, kAdminPw);
    const Program alices(kAlice);
    duetos::core::AuthLogout();
    EXPECT_TRUE(NotesKey());
    EXPECT_EQ(gl_shim::g_login.desktop_owner[0], '\0');
    EXPECT_TRUE(alices.Writes());
    SignInAtGate(kAlice, kAdminPw);
    EXPECT_TRUE(alices.Writes());

    // `su` to the same account, and refused sign-ins, change nothing.
    Su(kAlice, kAdminPw);
    Su(kBob, "wrong");
    EXPECT_FALSE(duetos::core::AuthLoginOn("", "", AuthChannel::Local));
    EXPECT_FALSE(duetos::core::AuthLoginOn(nullptr, nullptr, AuthChannel::Local));
    (void)NotesKey();
    EXPECT_TRUE(alices.Writes());
}

// `login bob` on COM1 or drsh replaces the session, not the person at the
// desktop, whatever is typed there next.
void TestLoginOnAnotherLineLeavesTheDesktopsPrograms()
{
    for (const AuthChannel line : {AuthChannel::Serial, AuthChannel::Remote})
    {
        ResetWithAccounts();
        SignInAtGate(kAlice, kAdminPw);
        const Program alices(kAlice);
        Su(kBob, kUserPw, line);
        EXPECT_TRUE(duetos::core::AuthCurrentSession().channel == line);
        EXPECT_TRUE(alices.Writes());
        EXPECT_TRUE(NotesKey());
        EXPECT_TRUE(alices.Writes());
        // Nothing started at the desktop now gets Bob's folder.
        EXPECT_EQ(Program(kBob, false).grants.count, 0u);
        Su(kAlice, kAdminPw);
        EXPECT_TRUE(NotesKey());
        EXPECT_TRUE(alices.Writes());

        // Bob lands on that line while the Notes key is being handled.
        Su(kAlice, kAdminPw);
        gl_shim::g_after_snapshot = (line == AuthChannel::Serial) ? +[] { Su(kBob, kUserPw, AuthChannel::Serial); }
                                                                  : +[] { Su(kBob, kUserPw, AuthChannel::Remote); };
        EXPECT_TRUE(NotesKey());
        EXPECT_EQ(gl_shim::g_login.desktop_owner[0], '\0');
        EXPECT_TRUE(alices.Writes());
    }

    // The gate on the screen, answered from COM1: that hands the desktop over.
    ResetWithAccounts();
    SignInAtGate(kAlice, kAdminPw);
    const Program alices(kAlice);
    SignInAtGate(kBob, kUserPw);
    duetos::core::AuthMarkSessionSerialConsole();
    EXPECT_FALSE(alices.Writes());
}

// Names of the greatest length that differ in the last character only.
void TestLongestNames()
{
    ResetWithAccounts();
    const std::string a = std::string(duetos::core::kAuthNameMax - 2, 'n') + "a";
    const std::string b = std::string(duetos::core::kAuthNameMax - 2, 'n') + "b";
    EXPECT_TRUE(duetos::core::AuthAddUser(a.c_str(), kUserPw, AuthRole::User));
    EXPECT_TRUE(duetos::core::AuthAddUser(b.c_str(), kUserPw, AuthRole::User));
    SignInAtGate(a.c_str(), kUserPw);
    const Program first(a.c_str());
    EXPECT_TRUE(first.Writes());
    Su(a.c_str(), kUserPw);
    EXPECT_TRUE(first.Writes());
    Su(b.c_str(), kUserPw);
    EXPECT_FALSE(first.Writes());
    EXPECT_TRUE(Program(b.c_str()).Writes());
}

// Programs are started while accounts change on another CPU: a grant that
// names the account before is never current.
void TestLaunchDuringAccountChanges()
{
    using namespace duetos::core;
    ResetWithAccounts();
    SignInAtGate(kAlice, kAdminPw);
    const u64 first = PathGrantEpochNow();
    constexpr u32 kChanges = 40;
    std::atomic<bool> done{false};
    std::atomic<u32> wrong{0};
    std::atomic<u32> launches{0};
    std::thread launcher(
        [&]
        {
            while (!done.load() || launches.load() == 0)
            {
                UserLaunchContext ctx;
                gl_shell::ShellUserLaunchInit(&ctx, "/GAMES/quake.exe", 7);
                const bool current = PathGrantsCurrent(ctx.grants);
                const char* of_epoch = ((ctx.grants.epoch - first) % 2 == 0) ? "/APPDATA/gl_admin" : "/APPDATA/gl_user";
                if (current && ctx.grants.count != 0 && std::strcmp(ctx.grants.grants[0].prefix, of_epoch) != 0)
                    wrong.fetch_add(1);
                launches.fetch_add(1);
            }
        });
    for (u32 i = 0; i < kChanges; ++i)
    {
        const bool bob = i % 2 == 0;
        EXPECT_TRUE(AuthLoginOn(bob ? kBob : kAlice, bob ? kUserPw : kAdminPw, AuthChannel::Local));
    }
    done.store(true);
    launcher.join();
    EXPECT_TRUE(launches.load() > 0u);
    EXPECT_EQ(wrong.load(), 0u);
    EXPECT_EQ(PathGrantEpochNow(), first + kChanges);
}

void RunDesktopAccountCases()
{
    TestSuEndsTheGrantsAtOnce();
    TestNobodyIsNotAnotherAccount();
    TestLoginOnAnotherLineLeavesTheDesktopsPrograms();
    TestLongestNames();
    TestLaunchDuringAccountChanges();
}

} // namespace
