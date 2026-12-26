#pragma once

// Included by test_auth_gui_logout_gl.cpp after auth_desktop_account_cases.h:
// which session changes end the programs of the desktop (OD-30). A program
// belongs to one turn at the desktop (proc/desktop_turn.h); it is to be ended
// once that turn is over. Real code: auth.cpp, login.cpp's gate bodies, the
// launchers' context (DesktopUserLaunchInit, ShellUserLaunchInit) and
// core/desktop_logout.cpp (LOG OUT). What then happens to the programs is
// test_desktop_turn.cpp's subject.

#if __has_include("proc/desktop_turn.h") && __has_include("core/desktop_logout.h")
#include "core/desktop_logout.h"
#include "proc/desktop_turn.h"

namespace gl_turn
{
duetos::u32 g_programs = 0;    // DesktopTurnProgramCount
duetos::u32 g_captions = 0;    // UiClearNarrationCaption
bool g_dialog_refused = false; // another dialog is up
duetos::drivers::video::DialogResultFn g_answer = nullptr;
std::string g_question;
duetos::u32 g_ends = 0; // desktop-end hook calls
int g_compositor = 0;   // it is no recursive lock
} // namespace gl_turn

namespace duetos::core
{
u32 DesktopTurnProgramCount()
{
    return gl_turn::g_programs;
}
} // namespace duetos::core

namespace duetos::i18n
{
void UiClearNarrationCaption()
{
    ++gl_turn::g_captions;
}
} // namespace duetos::i18n

namespace duetos::drivers::video
{
void CompositorLock()
{
    EXPECT_EQ(gl_turn::g_compositor++, 0);
}
void CompositorUnlock()
{
    EXPECT_EQ(--gl_turn::g_compositor, 0);
}
bool MessageBoxOpen(const char*, const char* body, DialogResultFn cb, void*, const char*, const char*)
{
    if (gl_turn::g_dialog_refused)
        return false;
    gl_turn::g_question = body;
    gl_turn::g_answer = cb;
    return true;
}
} // namespace duetos::drivers::video

namespace
{

using duetos::drivers::video::DialogResult;

struct TurnProgram
{
    u64 turn;
    explicit TurnProgram(AuthChannel line = AuthChannel::Local, bool from_shell = true)
    {
        duetos::core::UserLaunchContext ctx;
        gl_shell::g_line = line;
        if (from_shell)
            gl_shell::ShellUserLaunchInit(&ctx, "/GAMES/quake.exe", 7);
        else
            duetos::apps::DesktopUserLaunchInit(&ctx, duetos::core::UserLaunchImage::Pe, "/GAMES/quake.exe", 7);
        gl_shell::g_line = AuthChannel::Local;
        turn = ctx.desktop_turn;
    }
    bool Ended() const { return duetos::core::DesktopTurnStale(turn); }
};

// A click on LOG OUT: the mouse reader holds the compositor lock.
void SettingsLogOut()
{
    duetos::drivers::video::CompositorLock();
    duetos::apps::settings::DoLogOut();
    duetos::drivers::video::CompositorUnlock();
}

// Runs with no auth lock held: it takes it itself.
void OnDesktopEnd()
{
    ++gl_turn::g_ends;
    (void)duetos::core::AuthCurrentSession();
}

void TurnReset()
{
    ResetWithAccounts();
    duetos::core::DesktopTurnOpen();
    duetos::core::AuthSetDesktopEndHook(&OnDesktopEnd);
    gl_turn::g_programs = 0;
    gl_turn::g_dialog_refused = false;
    gl_turn::g_answer = nullptr;
    gl_turn::g_question.clear();
    gl_turn::g_ends = 0;
}

void TestBootProgramsBelongToNobody()
{
    ResetWithAccounts();
    EXPECT_EQ(duetos::core::DesktopTurnNow(), 0u);
    const TurnProgram boot; // a line of /etc/profile
    EXPECT_EQ(boot.turn, 0u);
    // Sign-ins of boot self-tests end nothing and start nothing.
    SignInAtGate(kAlice, kAdminPw);
    SignInAtGate(kBob, kUserPw);
    EXPECT_EQ(duetos::core::DesktopTurnNow(), 0u);
    duetos::core::DesktopTurnOpen();
    const u64 first = duetos::core::DesktopTurnNow();
    EXPECT_TRUE(first != 0u);
    duetos::core::DesktopTurnOpen();
    EXPECT_EQ(duetos::core::DesktopTurnNow(), first);
    SignInAtGate(kAlice, kAdminPw);
    EXPECT_FALSE(boot.Ended());
}

// Another account at the local console ends the programs at once, by the gate
// and by `su`; the same account does not.
void TestAnotherAccountEndsThePrograms()
{
    for (const bool gate : {true, false})
    {
        TurnReset();
        SignInAtGate(kAlice, kAdminPw);
        gl_turn::g_ends = 0;
        const TurnProgram shell;
        const TurnProgram files(AuthChannel::Local, false);
        EXPECT_TRUE(shell.turn != 0u);
        EXPECT_EQ(shell.turn, files.turn);
        Su(kAlice, kAdminPw);
        SignInAtGate(kAlice, kAdminPw);
        Su(kBob, "wrong");
        EXPECT_FALSE(shell.Ended());
        EXPECT_EQ(gl_turn::g_ends, 0u);
        if (gate)
            SignInAtGate(kBob, kUserPw);
        else
            Su(kBob, kUserPw);
        EXPECT_TRUE(shell.Ended());
        EXPECT_TRUE(files.Ended());
        EXPECT_EQ(gl_turn::g_ends, 1u);
        EXPECT_FALSE(TurnProgram().Ended());
    }
}

// Every lock keeps the programs for the account that comes back.
void TestLocksKeepThePrograms()
{
    using namespace duetos::core;
    for (u32 how = 0; how < 4; ++how)
    {
        TurnReset();
        SignInAtGate(kAlice, kAdminPw);
        const TurnProgram program;
        switch (how)
        {
        case 0: // Ctrl+Alt+K and "lock" on the secure screen end the session
            AuthLogout();
            break;
        case 1:
            gl_shim::LoginLock();
            break;
        case 2: // the Aero start menu's Lock
            EXPECT_TRUE(DesktopLogout() == DesktopLogoutResult::Ended);
            break;
        case 3: // anybody can press the switch-user chord on a locked screen
            gl_shim::LoginLock();
            gl_shim::LoginSwitchUser();
            break;
        }
        EXPECT_FALSE(program.Ended());
        SignInAtGate(kAlice, kAdminPw);
        EXPECT_FALSE(program.Ended());
        AuthLogout();
        SignInAtGate(kBob, kUserPw);
        EXPECT_TRUE(program.Ended());
    }
}

// LOG OUT ends them, also with no session open: the desktop goes to nobody.
void TestLogOutEndsThePrograms()
{
    using namespace duetos::core;
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const TurnProgram program;
    gl_turn::g_ends = 0;
    SettingsLogOut();
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_TRUE(program.Ended());
    EXPECT_EQ(gl_turn::g_ends, 1u);
    // Between two people: ended by whoever is not the last one, kept by her.
    const TurnProgram between;
    EXPECT_FALSE(between.Ended());
    SignInAtGate(kAlice, kAdminPw);
    EXPECT_TRUE(program.Ended());
    EXPECT_FALSE(between.Ended());
    SignInAtGate(kBob, kUserPw);
    EXPECT_TRUE(between.Ended());

    // Autologin, or a session that a COM1 login replaced and ended.
    TurnReset();
    const TurnProgram nobodys;
    SettingsLogOut();
    EXPECT_TRUE(nobodys.Ended());

    // Refused: nothing ends.
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const TurnProgram kept;
    Su(kBob, kUserPw, AuthChannel::Serial);
    SettingsLogOut();
    EXPECT_FALSE(kept.Ended());
}

// With programs open LOG OUT asks first.
void TestLogOutAsksWhenProgramsAreOpen()
{
    using namespace duetos::core;
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const TurnProgram program;
    gl_turn::g_programs = 2;
    SettingsLogOut();
    EXPECT_TRUE(AuthCurrentSession().active);
    EXPECT_FALSE(program.Ended());
    EXPECT_TRUE(gl_turn::g_question.find("closed") != std::string::npos);
    EXPECT_TRUE(gl_turn::g_answer != nullptr);
    if (gl_turn::g_answer == nullptr)
        return;
    gl_turn::g_answer(DialogResult::Cancel, nullptr, nullptr);
    EXPECT_TRUE(AuthCurrentSession().active);
    EXPECT_EQ(g_gl_gate_raises, 0u);
    gl_turn::g_answer(DialogResult::Ok, nullptr, nullptr);
    EXPECT_FALSE(AuthCurrentSession().active);
    EXPECT_TRUE(program.Ended());
    EXPECT_EQ(g_gl_gate_raises, 1u);

    // Another dialog is up: nothing ends unasked.
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    gl_turn::g_programs = 1;
    gl_turn::g_dialog_refused = true;
    SettingsLogOut();
    EXPECT_TRUE(AuthCurrentSession().active);
    EXPECT_EQ(duetos::drivers::video::g_gl_toasts, 1u);
}

// COM1 and drsh logins, logouts and programs are not the desktop's.
void TestOtherLinesDoNotCount()
{
    for (const AuthChannel line : {AuthChannel::Serial, AuthChannel::Remote})
    {
        TurnReset();
        SignInAtGate(kAlice, kAdminPw);
        const TurnProgram alices;
        Su(kBob, kUserPw, line);
        const TurnProgram bobs(line);
        EXPECT_EQ(bobs.turn, 0u);
        EXPECT_FALSE(alices.Ended());
        EXPECT_TRUE(duetos::core::AuthLogoutIfGeneration(duetos::core::AuthCurrentSession().generation, nullptr, 0));
        EXPECT_FALSE(alices.Ended());
        SignInAtGate(kAlice, kAdminPw);
        EXPECT_FALSE(alices.Ended());
        SignInAtGate(kBob, kUserPw);
        EXPECT_TRUE(alices.Ended());
        EXPECT_FALSE(bobs.Ended());
    }
}

// Deleting the account ends its programs, with its session open or replaced.
void TestDeletedAccountEndsThePrograms()
{
    using namespace duetos::core;
    for (const bool replaced : {false, true})
    {
        TurnReset();
        SignInAtGate(kBob, kUserPw);
        const TurnProgram bobs;
        if (replaced)
            Su(kAlice, kAdminPw, AuthChannel::Serial);
        gl_turn::g_ends = 0;
        EXPECT_FALSE(AuthDeleteUser("nobody-here"));
        EXPECT_FALSE(bobs.Ended());
        EXPECT_TRUE(AuthDeleteUser(kBob));
        EXPECT_TRUE(bobs.Ended());
        EXPECT_EQ(gl_turn::g_ends, 1u);
    }
    // Somebody else's account: nothing of the desktop's.
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const TurnProgram alices;
    EXPECT_TRUE(AuthDeleteUser(kBob));
    EXPECT_FALSE(alices.Ended());
}

// An end that was meant for one turn does not touch the next.
void TestEndNamesItsTurn()
{
    using namespace duetos::core;
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const u64 alices = DesktopTurnNow();
    SignInAtGate(kBob, kUserPw);
    const TurnProgram bobs;
    gl_turn::g_ends = 0;
    AuthEndDesktopTurn(alices);
    AuthEndDesktopTurn(0);
    AuthEndDesktopTurn(DesktopTurnNow() + 1);
    EXPECT_FALSE(bobs.Ended());
    EXPECT_EQ(gl_turn::g_ends, 0u);
    AuthEndDesktopTurn(DesktopTurnNow());
    EXPECT_TRUE(bobs.Ended());
    EXPECT_EQ(gl_turn::g_ends, 1u);
}

// Programs are started while accounts change on another CPU: one that was
// started for the account before never counts as the next one's.
void TestLaunchDuringTurnChanges()
{
    using namespace duetos::core;
    TurnReset();
    SignInAtGate(kAlice, kAdminPw);
    const u64 first = DesktopTurnNow();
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
                const bool alices = ctx.grants.count != 0 &&
                                    std::strcmp(ctx.grants.grants[0].prefix, "/APPDATA/gl_admin") == 0;
                if (ctx.grants.count != 0 && !DesktopTurnStale(ctx.desktop_turn) &&
                    ((ctx.desktop_turn - first) % 2 == 0) != alices)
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
    EXPECT_EQ(wrong.load(), 0u);
    EXPECT_EQ(DesktopTurnNow(), first + kChanges);
}

void RunDesktopTurnCases()
{
    TestBootProgramsBelongToNobody(); // first: the turn has not begun yet
    TestAnotherAccountEndsThePrograms();
    TestLocksKeepThePrograms();
    TestLogOutEndsThePrograms();
    TestLogOutAsksWhenProgramsAreOpen();
    TestOtherLinesDoNotCount();
    TestDeletedAccountEndsThePrograms();
    TestEndNamesItsTurn();
    TestLaunchDuringTurnChanges();
}

} // namespace

#else // the tree before OD-30: nothing ends a program at a user switch

namespace
{
void RunDesktopTurnCases()
{
    ResetWithAccounts();
    SignInAtGate(kAlice, kAdminPw);
    const Program alices(kAlice);
    SignInAtGate(kBob, kUserPw);
    const bool ended = false;
    EXPECT_TRUE(ended);
}
} // namespace

#endif
