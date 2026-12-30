/*
 * An app started by the user (CapSetUserLaunch, sandbox root) reads its own
 * folder and saves into its private data folder, and reaches nothing else.
 *
 * The path mapping (fs/vfs.cpp), the file routes (fs/file_route.cpp), the
 * syscall gate (syscall/cap_gate.cpp) and the launch policy
 * (proc/user_launch.cpp, proc/path_grants.h) are the kernel's own code; the
 * FAT32 volume behind them is the in-memory model in app_path_grants_shims.h.
 * Child inheritance, handle duplication and DeleteFile run the kernel's own
 * functions too (app_path_grants_spawn.h).
 */

#include "app_path_grants_shims.h"

#include "proc/user_launch.h"

namespace duetos::fs
{
namespace
{
// Mount point plus a full backend path, as in fs/vfs.cpp.
constexpr u32 kGrantGlobalPathCap = sizeof(MountEntry::mount_point) + sizeof(VfsBackendTarget::backend_path);
#include "apg_fill_target.inc"
#include "apg_map_by_root.inc"
#include "apg_map_through_grant.inc"
} // namespace
#include "apg_vfs_resolve_root.inc"
#include "apg_vfs_map.inc"
#include "apg_vfs_resolve.inc"
} // namespace duetos::fs

namespace duetos::fs::routing
{
namespace
{
#include "apg_ro_access.inc"
#include "apg_canary_node.inc"
#include "apg_parse_disk.inc"
#include "apg_parse_duetfs.inc"
#include "apg_duetfs_pin.inc"
#include "apg_parse_ramvol.inc"
#include "apg_parse_ntfs.inc"
#include "apg_parse_exfat.inc"
#include "apg_rename_endpoints.inc"
} // namespace
#include "apg_open.inc"
#include "apg_write_kind.inc"
#include "apg_write_impl.inc"
#include "apg_write_syscall.inc"
#include "apg_write_at.inc"
#include "apg_truncate_handle.inc"
#include "apg_create.inc"
#include "apg_unlink.inc"
#include "apg_rename.inc"
#include "apg_mkdir.inc"
#include "apg_rmdir.inc"
#include "apg_stat.inc"
} // namespace duetos::fs::routing

namespace duetos::core
{
namespace
{
#include "apg_first_missing_cap.inc"
#include "apg_grant_covers_gate.inc"
constinit bool g_in_self_test = true; // no log lines for the denials below
} // namespace
#include "apg_set_grants.inc"
#include "apg_required_mask.inc"
#include "apg_syscall_gate.inc"
} // namespace duetos::core

#include "app_path_grants_spawn.h"

namespace
{

using namespace duetos::fs;
using namespace duetos::fs::routing;

constexpr u64 kBad = u64(-1);

struct Disk
{
    Disk()
    {
        model::g_tree.clear();
        std::memset(model::g_row_used, 0, sizeof(model::g_row_used));
        model::g_incarnation = 7;
        model::g_caps = core::CapSetUserLaunch();
        model::g_tmp_graft = false;
        model::g_denials = 0;
        model::g_disk_graft = false;
        model::g_unpinned_mkdirs = 0;
        model::g_current = nullptr;
        const char* const dirs[] = {"/GAMES", "/GAMES/Quake", "/GAMES/Quake/maps", "/GAMES/Quake2", "/GAMES/Other",
                                    "/APPS",  "/APPS/Other",  "/APPS/Other/SUB",   "/SECRET",       "/DOWNLOAD"};
        for (const char* d : dirs)
            (void)model::Add(d, true);
        const char* const files[] = {"/GAMES/Quake/quake.exe",
                                     "/GAMES/Quake/data.bin",
                                     "/GAMES/Quake/maps/e1.bsp",
                                     "/GAMES/Quake2/data.bin",
                                     "/GAMES/Other/data.bin",
                                     "/APPS/tool.exe",
                                     "/APPS/tool.dat",
                                     "/APPS/Other/data.bin",
                                     "/SECRET/KEYS.TXT",
                                     "/DOWNLOAD/setup.exe",
                                     "/DOWNLOAD/bank.pdf",
                                     "/AUTH.DUE",
                                     "/root.exe",
                                     "/GAMES/readme.txt"};
        for (const char* f : files)
            (void)model::Add(f, false, "content");
        g_mounts[0] = MountEntry{};
        std::strcpy(g_mounts[0].mount_point, "/disk/0");
        g_mounts[0].fs_type = FsType::Fat32;
        g_mounts[0].in_use = true;
        g_mounts[0].expected_mount_incarnation = 7;
        g_mounts[1] = MountEntry{};
        std::strcpy(g_mounts[1].mount_point, "/duetfs");
        g_mounts[1].fs_type = FsType::DuetFs;
        g_mounts[1].block_handle = 3;
        g_mounts[1].in_use = true;
        g_mounts[2] = MountEntry{};
        std::strcpy(g_mounts[2].mount_point, "/tmp");
        g_mounts[2].fs_type = FsType::RamVol;
        g_mounts[2].in_use = true;
        g_mounts[3] = MountEntry{};
        std::strcpy(g_mounts[3].mount_point, "/exfat");
        g_mounts[3].fs_type = FsType::Exfat;
        g_mounts[3].in_use = true;
    }
};

// What the launchers do: CapSetUserLaunch, the sandbox root and the launch
// grants for this path and this user.
struct App
{
    core::Process proc{};
    std::string data; // "/disk/0/APPDATA/<id>", empty without a data folder

    explicit App(const char* path, const char* user = "alice")
    {
        proc.root = RamfsSandboxRoot();
        proc.refcount = 1;
        static core::UserLaunchContext ctx;
        core::UserLaunchContextInit(&ctx, core::UserLaunchImage::Elf, user, 0, path, model::g_incarnation);
        EXPECT_TRUE(core::UserLaunchPrepareChild(&proc, &ctx));
        for (u32 i = 0; i < proc.path_grants.count; ++i)
        {
            if (proc.path_grants.grants[i].access == core::PathGrantAccess::Write)
                data = std::string("/disk/0") + proc.path_grants.grants[i].prefix;
        }
    }

    // The syscalls, reduced to gate + route.
    bool Gate(u64 nr) const { return core::SyscallGate(nr, &proc).has_value(); }
    u64 Open(const std::string& p, u32 access = kGenericRead)
    {
        return OpenForProcess(&proc, p.c_str(), Win32FileAccessNormalize(access), 0);
    }
    bool Reads(const std::string& p) { return Open(p) != kBad; }
    u64 Create(const std::string& p, const char* text = "")
    {
        if (!Gate(core::SYS_FILE_CREATE))
            return kBad;
        return CreateForProcess(&proc, p.c_str(), text, std::strlen(text));
    }
    bool Creates(const std::string& p) { return Create(p) != kBad; }
    bool Mkdir(const std::string& p) { return Gate(core::SYS_FILE_MKDIR) && MkdirForProcess(&proc, p.c_str()); }
    bool Rename(const std::string& a, const std::string& b)
    {
        return Gate(core::SYS_FILE_RENAME) && RenameForProcess(&proc, a.c_str(), b.c_str(), nullptr);
    }
    u64 Write(u64 h, const char* text) { return WriteForProcessSyscall(&proc, h, text, std::strlen(text), {}); }
    bool Stats(const std::string& p)
    {
        u64 size = 0;
        bool dir = false;
        return StatPathForProcess(&proc, p.c_str(), &size, &dir, nullptr);
    }
    // Every directory listing (fs/dir_snapshot.cpp, Linux getdents, inotify)
    // starts from this resolve and needs a directory node.
    bool Lists(const std::string& p)
    {
        const VfsNode node = VfsResolveForProcess(&proc, p.c_str(), 256);
        return VfsNodeIsValid(node) && VfsNodeIsDir(node);
    }
    // SYS_FILE_UNLINK, the whole handler: NTSTATUS, 0 = deleted.
    u64 DeleteFile(const std::string& p)
    {
        arch::TrapFrame frame{};
        frame.rdi = reinterpret_cast<u64>(p.c_str());
        frame.rsi = p.size();
        model::g_current = &proc;
        subsystems::win32::DoFileUnlink(&frame);
        model::g_current = nullptr;
        return frame.rax;
    }
    // SYS_WIN32_EXT_OP op 19: 0 = removed, NTSTATUS access denied, or -1.
    u64 RemoveDirectory(const std::string& p)
    {
        return subsystems::win32::OpRemoveDirectory(&proc, reinterpret_cast<u64>(p.c_str()), p.size());
    }
};

void TestOwnFolderAndDataFolder()
{
    Disk disk;
    App app("/GAMES/Quake/quake.exe");
    EXPECT_TRUE(app.Reads("/disk/0/GAMES/Quake/data.bin"));
    EXPECT_TRUE(app.Reads("/disk/0/games/QUAKE/maps/e1.bsp"));
    EXPECT_TRUE(app.Stats("/disk/0/GAMES/Quake"));

    const u64 h = app.Create(app.data + "/save.dat", "one");
    EXPECT_TRUE(h != kBad);
    if (h == kBad)
        return;
    EXPECT_EQ(app.Write(h, "slot"), 4u);
    EXPECT_TRUE(app.Mkdir(app.data + "/profiles"));
    EXPECT_TRUE(app.Rename(app.data + "/save.dat", app.data + "/profiles/save.dat"));
    EXPECT_TRUE(app.Reads(app.data + "/profiles/save.dat"));
}

} // namespace

#include "app_path_grants_cases.h"
#include "app_path_grants_sessions.h"

int main()
{
    TestOwnFolderAndDataFolder();
    RunSessionCases();
    RunGrantCases();
    return ::duetos_host_test::finish_main("test_app_path_grants");
}
