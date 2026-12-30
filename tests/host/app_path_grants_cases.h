#pragma once

#include "subsystems/win32/proc_env.h"

// Included by test_app_path_grants.cpp inside its translation unit: the cases
// that need the launch grants to exist.

namespace
{

core::PathGrantTable TableFor(const char* dir, core::PathGrantAccess access)
{
    core::PathGrantTable t{};
    EXPECT_TRUE(core::PathGrantTableAdd(t, 0, 7, dir, access));
    return t;
}

void TestEverythingElseIsRefused()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    App other("/GAMES/Other/other.exe");
    App bob("/GAMES/Quake/quake.exe", "bob");
    App case_user("/GAMES/Quake/quake.exe", "ALICE");
    App lower("games/quake/QUAKE.EXE");
    EXPECT_TRUE(!app.data.empty() && app.data != other.data && app.data != bob.data && app.data != case_user.data);
    EXPECT_TRUE(app.data == lower.data); // one program, however the launcher spelled it
    EXPECT_TRUE(other.Creates(other.data + "/secret.txt"));

    // Siblings, a name that only starts like the folder, the parent, the root.
    for (const char* p : {"/disk/0/GAMES/Quake2/data.bin", "/disk/0/GAMES/Other/data.bin", "/disk/0/GAMES/readme.txt",
                          "/disk/0/SECRET/KEYS.TXT", "/disk/0/AUTH.DUE", "/disk/0/root.exe", "/disk/0/GAMES", "/disk/0",
                          "/disk/0/", "/disk/0/APPDATA"})
    {
        EXPECT_FALSE(app.Reads(p));
        EXPECT_FALSE(app.Stats(p));
    }
    // "..", '\', '.', and a symlink on a volume that has them.
    EXPECT_FALSE(app.Reads("/disk/0/GAMES/Quake/../Other/data.bin"));
    EXPECT_FALSE(app.Reads(app.data + "/../../SECRET/KEYS.TXT"));
    EXPECT_FALSE(app.Reads("/disk/0/GAMES/Quake/..\\Other\\data.bin"));
    EXPECT_FALSE(app.Reads("/duetfs/link"));
    EXPECT_FALSE(app.Reads("/duetfs/file"));
    EXPECT_FALSE(app.Reads("/exfat/file"));
    EXPECT_FALSE(app.Reads("/tmp/file"));

    // Another program's and another account's data folder.
    EXPECT_FALSE(app.Reads(other.data + "/secret.txt"));
    EXPECT_FALSE(bob.Reads(other.data + "/secret.txt"));
    EXPECT_FALSE(app.Creates(other.data + "/planted.txt"));
    EXPECT_FALSE(app.Creates(bob.data + "/planted.txt"));

    // Writes outside the data folder, each through gate and route.
    for (const char* p : {"/disk/0/GAMES/Quake/new.txt", "/disk/0/SECRET/new.txt", "/disk/0/AUTH.NEW",
                          "/disk/0/APPDATA/new.txt", "/duetfs/new.txt", "/tmp/new.txt"})
    {
        EXPECT_FALSE(app.Creates(p));
        EXPECT_FALSE(app.Mkdir(p));
    }
    EXPECT_TRUE(app.Creates(app.data + "/a.txt"));
    EXPECT_FALSE(app.Rename(app.data + "/a.txt", "/disk/0/SECRET/a.txt"));
    EXPECT_FALSE(app.Rename("/disk/0/GAMES/Quake/data.bin", app.data + "/data.bin"));
    EXPECT_FALSE(app.Rename("/disk/0/SECRET/KEYS.TXT", app.data + "/keys.txt"));
    EXPECT_FALSE(UnlinkForProcess(&app.proc, "/disk/0/GAMES/Quake/data.bin", nullptr));
    EXPECT_FALSE(UnlinkForProcess(&app.proc, "/disk/0/SECRET/KEYS.TXT", nullptr));
    EXPECT_FALSE(app.Rename(app.data, app.data + "2")); // the folder itself stays
    EXPECT_TRUE(UnlinkForProcess(&app.proc, (app.data + "/a.txt").c_str(), nullptr));

    // The gate opens for the calls the file routes check and for no other.
    for (u64 nr : {u64(core::SYS_FILE_SYMLINK), u64(core::SYS_FILE_LINK), u64(core::SYS_FILE_SET_MODE)})
        EXPECT_FALSE(app.Gate(nr));
    // It stands in for kCapFsWrite, not for a second missing cap.
    constexpr u64 kWriteBit = 1ULL << static_cast<u32>(core::kCapFsWrite);
    constexpr u64 kNetBit = 1ULL << static_cast<u32>(core::kCapNet);
    EXPECT_TRUE(core::GrantCoversGate(core::SYS_FILE_CREATE, kWriteBit, core::CapSetEmpty(), &app.proc));
    EXPECT_FALSE(core::GrantCoversGate(core::SYS_FILE_CREATE, kWriteBit | kNetBit, core::CapSetEmpty(), &app.proc));
}

void TestHandlesOutsideTheGrantStayReadOnly()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    // Opened for writing the app folder is refused or read-only, never writable.
    const u64 ro = app.Open("/disk/0/GAMES/Quake/data.bin", kGenericRead);
    EXPECT_TRUE(ro != kBad);
    EXPECT_EQ(app.Write(ro, "x"), kBad);
    EXPECT_EQ(WriteAtForProcess(&app.proc, ro, "x", 1, 0), kBad);
    EXPECT_EQ(TruncateForProcess(&app.proc, ro, 0), kBad);
    const u64 rw = app.Open("/disk/0/GAMES/Quake/data.bin", kGenericRead | kGenericWrite);
    if (rw != kBad)
        EXPECT_EQ(app.Write(rw, "x"), kBad);
    // The mark cannot be asked for.
    const u64 forged = OpenForProcess(&app.proc, "/disk/0/GAMES/Quake/data.bin", core::kPathGrantWriteRow | 0x3, 0);
    if (forged != kBad)
        EXPECT_EQ(app.Write(forged, "x"), kBad);
    // Nor does a read-only row keep it from a mask that no syscall passes
    // (SYS_FILE_OPEN normalises its mask; a kernel caller might not).
    const u64 marked = OpenForProcess(&app.proc, "/disk/0/GAMES/Quake/data.bin",
                                      core::kPathGrantWriteRow | kWin32FileAccessTracked | kWin32FileNeedRead, 0);
    EXPECT_TRUE(marked != kBad);
    if (marked != kBad)
        EXPECT_EQ(model::g_rows[marked].granted_access & core::kPathGrantWriteRow, 0u);
    EXPECT_TRUE(model::Find("/GAMES/Quake/data.bin")->data == "content");
    // A row that came from elsewhere without the mark (unchecked, as an
    // inherited one would be) is refused too.
    model::g_rows[ro].granted_access = 0;
    EXPECT_EQ(app.Write(ro, "x"), kBad);
    EXPECT_EQ(WriteAtForProcess(&app.proc, ro, "x", 1, 0), kBad);
    EXPECT_EQ(TruncateForProcess(&app.proc, ro, 0), kBad);

    const u64 h = app.Create(app.data + "/s.dat", "abcdef");
    EXPECT_TRUE(h != kBad);
    const u64 again = app.Open(app.data + "/s.dat", kGenericRead | kGenericWrite);
    EXPECT_TRUE(again != kBad);
    EXPECT_EQ(app.Write(again, "XY"), 2u);
    EXPECT_TRUE(app.Gate(core::SYS_FILE_TRUNCATE));
}

// A program picked from a listing that is older than the mount in the slot
// (SpawnPeFromFat32 refuses to start it): no grants, and nothing is made on
// the volume that is there now.
void TestStaleListingMakesNothing()
{
    Disk disk;
    static core::UserLaunchContext ctx;
    for (const core::UserLaunchImage image : {core::UserLaunchImage::Pe, core::UserLaunchImage::Elf})
    {
        for (const u64 found_on : {u64{0}, model::g_incarnation - 1, model::g_incarnation + 1, ~u64{0}})
        {
            core::UserLaunchContextInit(&ctx, image, "alice", 0, "/GAMES/Quake/quake.exe", found_on);
            EXPECT_EQ(ctx.grants.count, 0u);
            EXPECT_TRUE(ctx.cwd[0] == '\0' && ctx.module_path[0] == '\0');
            EXPECT_TRUE(model::Find("/APPDATA") == nullptr);
        }
    }
    // Found on the mount that is there: both grants, as everywhere else here.
    core::UserLaunchContextInit(&ctx, core::UserLaunchImage::Pe, "alice", 0, "/GAMES/Quake/quake.exe",
                                model::g_incarnation);
    EXPECT_EQ(ctx.grants.count, 2u);
    EXPECT_TRUE(model::Find("/APPDATA") != nullptr);
}

void TestRemount()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    model::g_incarnation = 8; // another disk behind the same mount point
    EXPECT_FALSE(app.Reads("/disk/0/GAMES/Quake/data.bin"));
    EXPECT_FALSE(app.Creates(app.data + "/s.dat"));
}

void TestProfileFolders()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    const char* const profile = "/disk/0/Users/duetos/AppData/Roaming/settings.ini";
    EXPECT_TRUE(app.Creates(profile));
    EXPECT_TRUE(app.Reads(app.data + "/Roaming/settings.ini"));
    EXPECT_TRUE(app.Reads("/disk/0/users/anyone/appdata/roaming/SETTINGS.INI"));
    EXPECT_FALSE(app.Reads("/disk/0/Users/duetos/Documents/x.txt"));
    EXPECT_FALSE(app.Creates("/disk/0/Users/duetos/AppData/evil.txt"));
    App other("/GAMES/Other/other.exe");
    EXPECT_FALSE(other.Reads(profile));
}

void TestWhoGetsWhat()
{
    Disk disk;
    App none("/GAMES/Quake/quake.exe", "");
    EXPECT_TRUE(none.data.empty());
    EXPECT_TRUE(none.Reads("/disk/0/GAMES/Quake/data.bin"));
    EXPECT_FALSE(none.Gate(core::SYS_FILE_CREATE)); // no write grant: the gate is as before

    App apps("/APPS/tool.exe");
    EXPECT_TRUE(apps.Reads("/disk/0/APPS/tool.dat"));
    EXPECT_FALSE(apps.Reads("/disk/0/APPS/Other/data.bin"));
    // /APPS holds many programs side by side: its own files, and the listing
    // of /APPS itself, but no look into a neighbour's folder.
    EXPECT_TRUE(apps.Stats("/disk/0/APPS/tool.dat"));
    EXPECT_TRUE(apps.Lists("/disk/0/APPS"));
    for (const char* p : {"/disk/0/APPS/Other", "/disk/0/apps/OTHER", "/disk/0/APPS/Other/SUB"})
    {
        EXPECT_FALSE(apps.Stats(p));
        EXPECT_FALSE(apps.Lists(p));
        VfsBackendTarget target{};
        EXPECT_FALSE(VfsMapPathForProcess(&apps.proc, p, 256, &target) && target.backend == VfsBackend::Fat32);
    }
    EXPECT_FALSE(apps.Reads("/disk/0/APPS/missing.dat"));

    App root("/root.exe");
    EXPECT_FALSE(root.Reads("/disk/0/AUTH.DUE"));
    EXPECT_FALSE(root.Reads("/disk/0/root.exe"));
    EXPECT_TRUE(root.Creates(root.data + "/s.dat"));

    App download("/DOWNLOAD/setup.exe");
    EXPECT_FALSE(download.Reads("/disk/0/DOWNLOAD/bank.pdf"));

    for (const char* d :
         {"/",         "",       "/APPDATA/0123", "/notes",       "/Calendar", "/BOOKMARK",  "/TRASH/META",
          "/EFI/BOOT", "/boot",  "/Download",     "/x/Documents", "/Users",    "/Users/bob", "/home/bob",
          "/tmp",      "/unzip", "/A/..",         "/A//B",        "/A/",       "A"})
        EXPECT_TRUE(core::PathGrantAppFolderAccess(d) == core::PathGrantAccess::None);
    EXPECT_TRUE(core::PathGrantAppFolderAccess("/DOWNLOAD/Quake") == core::PathGrantAccess::ReadTree);
    EXPECT_TRUE(core::PathGrantAppFolderAccess("/unzip/Quake") == core::PathGrantAccess::ReadTree);
    EXPECT_TRUE(core::PathGrantAppFolderAccess("/APPS/Quake") == core::PathGrantAccess::ReadTree);

    // Something that is not a folder sits where the data folder belongs.
    Disk blocked;
    (void)model::Add("/APPDATA", false, "x");
    App no_data("/GAMES/Quake/quake.exe");
    EXPECT_TRUE(no_data.data.empty());
}

void TestChildrenAndTheSetter()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    // The one way in: a private process in the sandbox root, without
    // kCapFsWrite, that has no grants yet. No child can widen what it copied.
    const core::PathGrantTable wide = TableFor("/SECRET", core::PathGrantAccess::Write);
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&app.proc, wide));
    core::Process fresh{};
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&fresh, wide)); // no sandbox root
    fresh.root = RamfsTrustedRoot();
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&fresh, wide));
    fresh.root = RamfsSandboxRoot();
    fresh.refcount = 2;
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&fresh, wide)); // someone else sees it already
    fresh.refcount = 1;
    core::CapSetAdd(model::g_caps, core::kCapFsWrite);
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&fresh, wide));
    model::g_caps = core::CapSetUserLaunch();
    EXPECT_FALSE(core::ProcessSetPathGrantsBeforePublish(&fresh, core::PathGrantTable{}));
    EXPECT_TRUE(core::ProcessSetPathGrantsBeforePublish(&fresh, wide));

    // A child holding more than its parent's caps is still held to the grants.
    App child("/GAMES/Quake/quake.exe");
    core::CapSetAdd(model::g_caps, core::kCapFsWrite);
    EXPECT_FALSE(child.Creates("/disk/0/SECRET/new.txt"));
    EXPECT_FALSE(child.Creates("/duetfs/new.txt"));
    EXPECT_FALSE(child.Reads("/disk/0/SECRET/KEYS.TXT"));
    EXPECT_TRUE(child.Creates(child.data + "/ok.txt"));

    EXPECT_TRUE(core::PathGrantTablesEqual(app.proc.path_grants, child.proc.path_grants));
    EXPECT_FALSE(core::PathGrantTablesEqual(app.proc.path_grants, wide));
}

// The unlink route refuses a folder, empty or not; only its files go.
void TestDeleteFileRefusesFolders()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    EXPECT_TRUE(app.Mkdir(app.data + "/empty"));
    EXPECT_TRUE(app.Mkdir(app.data + "/full"));
    EXPECT_TRUE(app.Creates(app.data + "/full/inner.txt"));
    EXPECT_TRUE(app.DeleteFile(app.data + "/empty") != 0);
    EXPECT_TRUE(app.DeleteFile(app.data + "/full") != 0);
    EXPECT_TRUE(app.Stats(app.data + "/empty"));
    EXPECT_TRUE(app.Stats(app.data + "/full"));
    EXPECT_TRUE(app.Reads(app.data + "/full/inner.txt"));
    EXPECT_EQ(app.DeleteFile(app.data + "/full/inner.txt"), 0u);
}

// The DeleteFile handler has its own gate: kCapFsWrite or a write grant.
void TestDeleteFileGate()
{
    constexpr u64 kAccessDenied = 0xC0000022ULL;
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    EXPECT_TRUE(app.Creates(app.data + "/a.txt"));
    EXPECT_EQ(app.DeleteFile(app.data + "/a.txt"), 0u);
    EXPECT_TRUE(app.DeleteFile("/disk/0/GAMES/Quake/data.bin") != 0);
    EXPECT_TRUE(app.DeleteFile("/disk/0/SECRET/KEYS.TXT") != 0);

    App none("/GAMES/Quake/quake.exe", ""); // reads its folder, has no data folder
    EXPECT_EQ(none.DeleteFile("/disk/0/GAMES/Quake/data.bin"), kAccessDenied);
    core::Process trusted{};
    trusted.root = RamfsTrustedRoot();
    arch::TrapFrame frame{};
    const char* const victim = "/disk/0/GAMES/readme.txt";
    frame.rdi = reinterpret_cast<u64>(victim);
    frame.rsi = std::strlen(victim);
    model::g_current = &trusted;
    subsystems::win32::DoFileUnlink(&frame);
    EXPECT_EQ(frame.rax, kAccessDenied);
    core::CapSetAdd(model::g_caps, core::kCapFsWrite);
    subsystems::win32::DoFileUnlink(&frame);
    EXPECT_EQ(frame.rax, 0u);
    EXPECT_TRUE(model::Find("/GAMES/readme.txt") == nullptr);
    EXPECT_TRUE(model::Find("/GAMES/Quake/data.bin") != nullptr);
    EXPECT_TRUE(model::Find("/SECRET/KEYS.TXT") != nullptr);
}

// RemoveDirectory has the same gate as DeleteFile: kCapFsWrite or a write
// grant, and with the grant alone nothing outside the data folder goes.
void TestRemoveDirectoryGate()
{
    constexpr u64 kAccessDenied = 0xC0000022ULL;
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    (void)model::Add("/GAMES/Quake/empty", true);
    (void)model::Add("/SECRET/empty", true);
    EXPECT_TRUE(app.Mkdir(app.data + "/cache"));
    EXPECT_TRUE(app.Mkdir(app.data + "/full"));
    EXPECT_TRUE(app.Creates(app.data + "/full/inner.txt"));
    EXPECT_EQ(app.RemoveDirectory(app.data + "/cache"), 0u);
    EXPECT_FALSE(app.Stats(app.data + "/cache"));
    EXPECT_EQ(model::g_denials, 0u); // 100 of them end the process

    EXPECT_EQ(app.RemoveDirectory(app.data + "/full"), kBad);
    EXPECT_EQ(app.RemoveDirectory(app.data + "/full/inner.txt"), kBad); // a file
    EXPECT_EQ(app.DeleteFile(app.data + "/full/inner.txt"), 0u);
    EXPECT_EQ(app.RemoveDirectory(app.data + "/full"), 0u);
    EXPECT_EQ(app.RemoveDirectory(app.data), kBad); // empty now, but the folder itself is not the app's
    EXPECT_EQ(app.RemoveDirectory(app.data + "/../../SECRET/empty"), kBad);
    EXPECT_EQ(app.RemoveDirectory("/disk/0/GAMES/Quake/empty"), kBad);
    EXPECT_EQ(app.RemoveDirectory("/disk/0/SECRET/empty"), kBad);
    EXPECT_EQ(app.RemoveDirectory("/disk/0"), kBad);
    EXPECT_EQ(app.RemoveDirectory(""), kBad);
    EXPECT_EQ(app.RemoveDirectory(std::string(255, 'a')), kBad);
    EXPECT_EQ(app.RemoveDirectory(std::string(256, 'a')), kBad);
    model::g_tmp_graft = true;
    EXPECT_EQ(app.RemoveDirectory("/tmp/dir"), kBad);
    model::g_tmp_graft = false;
    EXPECT_TRUE(model::Find(app.data.c_str() + 7) != nullptr); // without "/disk/0"
    EXPECT_TRUE(model::Find("/GAMES/Quake/empty") != nullptr);
    EXPECT_TRUE(model::Find("/SECRET/empty") != nullptr);

    model::g_denials = 0;
    App none("/GAMES/Quake/quake.exe", ""); // no data folder, so no write grant
    EXPECT_EQ(none.RemoveDirectory("/disk/0/GAMES/Quake/empty"), kAccessDenied);
    core::Process trusted{};
    trusted.root = RamfsTrustedRoot();
    const char* const victim = "/disk/0/SECRET/empty";
    EXPECT_EQ(subsystems::win32::OpRemoveDirectory(&trusted, reinterpret_cast<u64>(victim), std::strlen(victim)),
              kAccessDenied);
    EXPECT_EQ(model::g_denials, 2u);
    core::CapSetAdd(model::g_caps, core::kCapFsWrite);
    EXPECT_EQ(subsystems::win32::OpRemoveDirectory(&trusted, reinterpret_cast<u64>(victim), std::strlen(victim)), 0u);
    EXPECT_TRUE(model::Find("/SECRET/empty") == nullptr);
}

// The gate lets a write grant past kCapFsWrite, so a mount the process's own
// root shows writable must still be read-only to it.
void TestVisibleMountStaysReadOnly()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    model::g_tmp_graft = true;
    VfsBackendTarget target{};
    EXPECT_TRUE(VfsMapPathForProcess(&app.proc, "/tmp/file", 256, &target));
    EXPECT_TRUE(target.backend == VfsBackend::RamVol); // the mount is in view: the refusals below are the clamp's
    EXPECT_TRUE(target.read_only);
    EXPECT_FALSE(app.Creates("/tmp/new.txt"));
    EXPECT_FALSE(app.Mkdir("/tmp/dir"));
    EXPECT_FALSE(app.Rename("/tmp/file", "/tmp/other"));
    EXPECT_TRUE(app.DeleteFile("/tmp/file") != 0);

    // The same mount is writable to a process that is not held to a grant.
    App none("/GAMES/Quake/quake.exe", "");
    EXPECT_TRUE(VfsMapPathForProcess(&none.proc, "/tmp/file", 256, &target));
    EXPECT_FALSE(target.read_only);
}

// The disk quota (fs/quota_hooks.h) as the file routes see it.
namespace quota_probe
{
bool g_refuse = false;
u64 g_charged = 0; // bytes charged and not refunded
bool Active(const quota::QuotaHookTarget&)
{
    return true;
}
bool Charge(const quota::QuotaHookTarget& target, u32, u64 old_bytes, u64 new_bytes, u32* out_uid)
{
    EXPECT_TRUE(target.backend == quota::QuotaHookBackend::Fat32 && target.handle == 0u);
    if (out_uid != nullptr)
        *out_uid = 65534u;
    if (new_bytes <= old_bytes)
        return true;
    if (g_refuse)
        return false;
    g_charged += new_bytes - old_bytes;
    return true;
}
void Release(const quota::QuotaHookTarget&, u32, u32, u64 old_bytes, u64 new_bytes)
{
    if (old_bytes > new_bytes)
        g_charged -= old_bytes - new_bytes;
}
} // namespace quota_probe

// A write grant stands in for kCapFsWrite and for nothing else: a save into
// the data folder is charged to the disk quota like any other, and a refused
// one leaves nothing behind.
void TestQuotaCoversTheDataFolder()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    const std::string save = app.data + "/q.sav";
    const quota::QuotaHookTable table{&quota_probe::Active, &quota_probe::Charge, &quota_probe::Release};
    quota_probe::g_charged = 0;
    quota_probe::g_refuse = true;
    quota::g_quota_hooks = &table;

    // Over the limit: no file with content, no growth of an empty one.
    EXPECT_EQ(app.Create(save, "12345"), kBad);
    EXPECT_TRUE(model::Find(save.substr(7).c_str()) == nullptr);
    const u64 h = app.Create(save);
    EXPECT_TRUE(h != kBad);
    EXPECT_EQ(app.Write(h, "12345"), kBad);
    EXPECT_EQ(WriteAtForProcess(&app.proc, h, "12345", 5, 0), kBad);
    EXPECT_EQ(TruncateForProcess(&app.proc, h, 4096), kBad);
    EXPECT_TRUE(model::Find(save.substr(7).c_str())->data.empty());
    EXPECT_EQ(quota_probe::g_charged, 0u);

    // Inside the limit: every byte the file gains is charged, once.
    quota_probe::g_refuse = false;
    EXPECT_EQ(app.Write(h, "12345"), 5u);
    EXPECT_EQ(quota_probe::g_charged, 5u);
    EXPECT_EQ(WriteAtForProcess(&app.proc, h, "ab", 2, 5), 2u);
    EXPECT_EQ(quota_probe::g_charged, 7u);
    EXPECT_EQ(WriteAtForProcess(&app.proc, h, "XY", 2, 0), 2u); // no growth
    EXPECT_EQ(quota_probe::g_charged, 7u);
    const u64 second = app.Create(app.data + "/r.sav", "abc");
    EXPECT_TRUE(second != kBad);
    EXPECT_EQ(quota_probe::g_charged, 10u);

    quota::g_quota_hooks = nullptr;
}

core::Process* Spawn(core::Process* parent, const RamfsNode* root)
{
    alignas(16) static unsigned char as_storage[sizeof(mm::AddressSpace)] = {}; // only its frame budget is read
    model::g_current = parent;
    core::Process* child =
        core::ProcessCreate("child", reinterpret_cast<mm::AddressSpace*>(as_storage), core::CapSetUserLaunch(), root,
                            0x1000, 0x2000, 1000, core::CapSetUserLaunch());
    model::g_current = nullptr;
    EXPECT_TRUE(child != nullptr);
    return child;
}

void TestSpawnedChildrenInheritGrants()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    app.proc.resource_domain = core::ResourceDomainKey{0, 1};
    app.proc.credentials = core::CredentialKey{0, 1};
    app.proc.authorization = core::AuthorizationContextKey{0, 1};
    EXPECT_EQ(app.proc.path_grants.count, 2u);

    core::Process* same = Spawn(&app.proc, RamfsSandboxRoot());
    EXPECT_TRUE(core::PathGrantTablesEqual(same->path_grants, app.proc.path_grants));
    // Another namespace, or no parent at all: no grants.
    core::Process* elsewhere = Spawn(&app.proc, RamfsTrustedRoot());
    EXPECT_EQ(elsewhere->path_grants.count, 0u);
    core::Process* orphan = Spawn(nullptr, RamfsSandboxRoot());
    EXPECT_EQ(orphan->path_grants.count, 0u);

    // A save file handed to a child: still writable under the same grants,
    // read-only in a process that holds other ones.
    const u64 h = app.Create(app.data + "/s.dat", "abc");
    EXPECT_TRUE(h != kBad);
    const u64 kept = DuplicateForChild(&app.proc, h, same);
    EXPECT_TRUE(kept != 0);
    EXPECT_EQ(WriteForProcessSyscall(same, kept, "X", 1, {}), 1u);
    App other("/GAMES/Other/other.exe");
    const u64 dropped = DuplicateForChild(&app.proc, h, &other.proc);
    EXPECT_TRUE(dropped != 0);
    EXPECT_EQ(model::g_rows[dropped].granted_access & core::kPathGrantWriteRow, 0u);
    EXPECT_EQ(other.Write(dropped, "Y"), kBad);
    EXPECT_EQ(WriteAtForProcess(&other.proc, dropped, "Y", 1, 0), kBad);
    EXPECT_EQ(TruncateForProcess(&other.proc, dropped, 0), kBad);
    EXPECT_TRUE(model::Find((app.data.substr(7) + "/s.dat").c_str())->data[0] == 'X');

    for (core::Process* p : {same, elsewhere, orphan})
        mm::KFree(p);
}

void TestPeFindsItsOwnFolder()
{
    Disk disk;
    const auto launch = [](const char* path)
    {
        model::g_user_strings.clear();
        core::Process proc{};
        proc.root = RamfsSandboxRoot();
        proc.refcount = 1;
        proc.as = reinterpret_cast<mm::AddressSpace*>(&proc); // only passed on to the recording shim
        static core::UserLaunchContext ctx;
        core::UserLaunchContextInit(&ctx, core::UserLaunchImage::Pe, "alice", 0, path, model::g_incarnation);
        EXPECT_TRUE(core::UserLaunchPrepareChild(&proc, &ctx));
    };
    const u64 cwd = win32::kProcEnvVa + win32::kProcEnvCwdAOff;
    const u64 module = win32::kProcEnvVa + win32::kProcEnvStringOff;
    launch("GAMES/Quake/quake.exe");
    EXPECT_TRUE(model::g_user_strings[cwd] == std::string("X:\\GAMES\\Quake", 15));
    EXPECT_TRUE(model::g_user_strings[module] == std::string("X:\\GAMES\\Quake\\quake.exe", 25));
    // No folder grant, no change of directory: the default stays.
    launch("root.exe");
    EXPECT_EQ(model::g_user_strings.count(cwd), 0u);
}

void RunGrantCases()
{
    TestPeFindsItsOwnFolder();
    TestEverythingElseIsRefused();
    TestHandlesOutsideTheGrantStayReadOnly();
    TestRemount();
    TestProfileFolders();
    TestWhoGetsWhat();
    TestChildrenAndTheSetter();
    TestDeleteFileRefusesFolders();
    TestDeleteFileGate();
    TestRemoveDirectoryGate();
    TestVisibleMountStaysReadOnly();
    TestSpawnedChildrenInheritGrants();
    TestQuotaCoversTheDataFolder();
    TestStaleListingMakesNothing();
}

} // namespace
