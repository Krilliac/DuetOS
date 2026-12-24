#pragma once

// Included by test_app_path_grants.cpp: who the data folder belongs to over
// time. LocalAccountOpenedLocked (security/auth.cpp, what a sign-in at the
// local console runs) and ShellUserLaunchInit (shell/shell_exec.cpp) are the
// kernel's own; the session they ask about is g_session below. Real sign-ins
// are test_auth_gui_logout_gl.cpp's subject.

#include "proc/desktop_turn.h"
#include "security/auth.h"

namespace duetos::core
{

namespace
{

char g_last_local_name[kAuthNameMax] = {};

void StrCopy(char* dst, const char* src, u32 cap)
{
    std::snprintf(dst, cap, "%s", src);
}

bool StrEqual(const char* a, const char* b)
{
    return std::strcmp(a, b) == 0;
}

struct
{
    AuthSessionSnapshot snapshot;
    const char* user;
    AuthChannel line;
} g_session;

void DesktopTurnOverLocked(u64) {}
#include "apg_local_account_opened.inc"

} // namespace

#include "apg_turn_prepare_child.inc"

AuthSessionSnapshot AuthCurrentSessionUser(char* out_user, u32 out_cap)
{
    StrCopy(out_user, g_session.snapshot.active ? g_session.user : "", out_cap);
    return g_session.snapshot;
}

} // namespace duetos::core

namespace
{

core::AuthChannel ShellLineChannel()
{
    return core::g_session.line;
}

u64 ShellDesktopTurn()
{
    return 5;
}
#include "apg_shell_launch_init.inc"

// A program outlives the session that started it. The next account at the
// desktop sees its window, so it must not go on using the first one's folder.
void TestDataFolderEndsWithItsAccount()
{
    core::LocalAccountOpenedLocked("alice");
    Disk disk;
    App app("/GAMES/Quake/quake.exe", "alice");
    app.proc.resource_domain = core::ResourceDomainKey{0, 1};
    app.proc.credentials = core::CredentialKey{0, 1};
    app.proc.authorization = core::AuthorizationContextKey{0, 1};
    app.proc.desktop_turn = 3;
    const u64 h = app.Create(app.data + "/save.dat", "one");
    EXPECT_TRUE(h != kBad);
    const std::string save = app.data.substr(7) + "/save.dat";

    // Alice locks the screen and comes back: a new session, the same account.
    core::LocalAccountOpenedLocked("alice");
    EXPECT_EQ(app.Write(h, "two"), 3u);
    EXPECT_TRUE(app.Reads(app.data + "/save.dat"));
    EXPECT_TRUE(app.Creates(app.data + "/more.dat"));

    // Bob signs in.
    core::LocalAccountOpenedLocked("bob");
    const std::string before = model::Find(save.c_str())->data;
    EXPECT_EQ(app.Write(h, "bob"), kBad);
    EXPECT_EQ(WriteAtForProcess(&app.proc, h, "bob", 3, 0), kBad);
    EXPECT_EQ(TruncateForProcess(&app.proc, h, 0), kBad);
    EXPECT_TRUE(model::Find(save.c_str())->data == before);
    EXPECT_FALSE(app.Reads(app.data + "/save.dat"));
    EXPECT_FALSE(app.Stats(app.data + "/save.dat"));
    EXPECT_FALSE(app.Lists(app.data));
    EXPECT_FALSE(app.Creates(app.data + "/new.dat"));
    EXPECT_FALSE(app.Creates("/disk/0/Users/Default/AppData/Local/new.dat"));
    EXPECT_FALSE(app.Mkdir(app.data + "/dir"));
    EXPECT_FALSE(app.Rename(app.data + "/save.dat", app.data + "/s2.dat"));
    EXPECT_TRUE(app.DeleteFile(app.data + "/save.dat") != 0);
    EXPECT_TRUE(model::Find(save.c_str()) != nullptr);
    // What it was limited to stays the limit: nothing opens up instead.
    EXPECT_FALSE(app.Creates("/disk/0/SECRET/new.txt"));
    EXPECT_FALSE(app.Creates("/duetfs/new.txt"));
    // It still reads the folder it was started from, and a child gets no more.
    EXPECT_TRUE(app.Reads("/disk/0/GAMES/Quake/data.bin"));
    core::Process* child = Spawn(&app.proc, RamfsSandboxRoot());
    EXPECT_EQ(CreateForProcess(child, (app.data + "/c.dat").c_str(), "c", 1), kBad);
    // It belongs to the same turn at the desktop, whatever root it runs in.
    EXPECT_EQ(child->desktop_turn, app.proc.desktop_turn);
    EXPECT_TRUE(child->desktop_turn != 0u);
    mm::KFree(child);

    // Bob's own program is not touched by that, and has another folder.
    App bobs("/GAMES/Quake/quake.exe", "bob");
    EXPECT_TRUE(bobs.data != app.data);
    EXPECT_TRUE(bobs.Creates(bobs.data + "/save.dat"));
    EXPECT_FALSE(core::PathGrantTablesEqual(app.proc.path_grants, bobs.proc.path_grants));

    // Alice again: her old program does not get the folder back, a new start does.
    core::LocalAccountOpenedLocked("alice");
    EXPECT_FALSE(app.Creates(app.data + "/new.dat"));
    EXPECT_FALSE(bobs.Creates(bobs.data + "/new.dat"));
    App again("/GAMES/Quake/quake.exe", "alice");
    EXPECT_TRUE(again.data == app.data);
    EXPECT_TRUE(again.Reads(again.data + "/save.dat"));
    EXPECT_TRUE(again.Creates(again.data + "/new.dat"));
}

// PEEXEC gives the data folder of the account that owns the command line.
void TestShellLineGetsItsOwnAccountsFolder()
{
    using core::AuthChannel;
    Disk disk;
    static core::UserLaunchContext ctx;
    core::g_session.user = "alice";
    core::g_session.snapshot = {};
    core::g_session.snapshot.active = true;
    for (const AuthChannel session : {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote})
    {
        for (const AuthChannel line : {AuthChannel::Local, AuthChannel::Serial, AuthChannel::Remote})
        {
            core::g_session.snapshot.channel = session;
            core::g_session.line = line;
            ShellUserLaunchInit(&ctx, "/GAMES/Quake/quake.exe", model::g_incarnation);
            EXPECT_EQ(core::PathGrantTableHasWrite(ctx.grants), session == line);
            EXPECT_EQ(ctx.grants.count, session == line ? 2u : 1u);
        }
    }
    core::g_session.snapshot.active = false;
    ShellUserLaunchInit(&ctx, "/GAMES/Quake/quake.exe", model::g_incarnation);
    EXPECT_FALSE(core::PathGrantTableHasWrite(ctx.grants));
}

// The "/disk/<n>" fallback for a disk without a mount entry is not a way
// around the grant.
void TestDiskFallbackStaysReadOnly()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    g_mounts[0].in_use = false;
    model::g_disk_graft = true;
    const u64 h = app.Open("/disk/0/SECRET/KEYS.TXT", kGenericRead | kGenericWrite);
    if (h != kBad)
        EXPECT_EQ(app.Write(h, "x"), kBad);
    EXPECT_FALSE(app.Creates("/disk/0/SECRET/new.txt"));
    EXPECT_FALSE(app.Mkdir("/disk/0/SECRET/new"));
    EXPECT_FALSE(app.Rename("/disk/0/SECRET/KEYS.TXT", "/disk/0/SECRET/K2.TXT"));
    EXPECT_FALSE(UnlinkForProcess(&app.proc, "/disk/0/SECRET/KEYS.TXT", nullptr));
    EXPECT_TRUE(model::Find("/SECRET/KEYS.TXT")->data == "content");
}

// A child that already has grants (a launcher that ran inside a granted
// process) would run with the wrong ones: it is not started.
void TestLaunchWithForeignGrantsIsRefused()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    static core::UserLaunchContext ctx;
    core::UserLaunchContextInit(&ctx, core::UserLaunchImage::Elf, "alice", 0, "/GAMES/Other/other.exe",
                                model::g_incarnation);
    EXPECT_FALSE(core::UserLaunchPrepareChild(&app.proc, &ctx));
    // No grants to give is no failure: the program runs with none.
    core::UserLaunchContextInit(&ctx, core::UserLaunchImage::Elf, nullptr, 0, "/root.exe", model::g_incarnation);
    core::Process fresh{};
    fresh.root = RamfsSandboxRoot();
    fresh.refcount = 1;
    EXPECT_EQ(ctx.desktop_turn, 0u);
    ctx.desktop_turn = 9;
    EXPECT_TRUE(core::UserLaunchPrepareChild(&fresh, &ctx));
    EXPECT_EQ(fresh.desktop_turn, 9u);
}

// The volume cannot be swapped between the check of its incarnation and the
// folders made on it.
void TestDataFolderIsMadeOnAPinnedVolume()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    EXPECT_FALSE(app.data.empty());
    EXPECT_EQ(model::g_unpinned_mkdirs, 0u);
    EXPECT_EQ(model::g_pins, 0u);
}

void RunSessionCases()
{
    TestDataFolderEndsWithItsAccount();
    TestShellLineGetsItsOwnAccountsFolder();
    TestDiskFallbackStaysReadOnly();
    TestLaunchWithForeignGrantsIsRefused();
    TestDataFolderIsMadeOnAPinnedVolume();
}

} // namespace
