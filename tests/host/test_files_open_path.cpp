// Hosted test for FilesOpenPath (kernel/apps/files.cpp) and SplitDuetFsPath
// (kernel/apps/files_path.h).
//
// Choosing a path in the start menu or the Quick Launcher ("/duetfs/etc",
// or any "/..." the user typed) opened the Files app and showed the path
// in a toast; Files itself stayed wherever it was. FilesOpenPath now walks
// the main-drive view to the folder.
//
// Two halves:
//   - SplitDuetFsPath turns the text into folder names. It must refuse,
//     not guess, for anything the Files breadcrumb cannot hold exactly.
//   - The walk itself: the kernel's own FilesOpenPath, EnterDriveRoot,
//     DuetFsEnter and RescanDuetFs (lifted by host_kernel_function) run
//     over a small fake volume served through the real duetfs_readdir
//     signature. Files' boot self-test cannot cover this: it runs before
//     /duetfs is mounted.
//
// A path that names a file ends in its folder with the file selected, and
// every outcome says what happened in its own toast: the folder opened, the
// file was selected, nothing by that name exists, or the text is not a
// main-drive path at all. ("Folder not found" used to cover the last three,
// and the Aero start menu showed the requested path as if it had opened.)
#include "apps/files_path.h"
#include "drivers/video/notify.h"
#include "fs/duetfs/include/duetfs.h"
#include "host_test_helper.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// ---- a fake main drive ---------------------------------------------------
namespace
{

struct FakeNode
{
    duetos::u32 id;
    duetos::u32 parent;
    duetos::u32 kind;
    const char* name;
};

// Slot order within a directory is table order.
std::vector<FakeNode> g_volume;
duetos::u32 g_readdir_calls = 0;

void BuildVolume()
{
    using namespace duetos::fs::duetfs;
    g_volume = {
        {1, kRootNodeId, kKindDir, "etc"},
        {2, kRootNodeId, kKindDir, "bin"},
        {3, 1, kKindFile, "version"},
        {4, kRootNodeId, kKindDir, "var"},
        {5, 4, kKindDir, "log"},
        {6, kRootNodeId, kKindFile, "tmp"},
        {7, kRootNodeId, kKindDir, "varx"},
        {8, kRootNodeId, kKindFile, "data"},
        {9, kRootNodeId, kKindDir, "d1"},
        {10, 9, kKindDir, "d2"},
        {11, 10, kKindDir, "d3"},
        {12, 11, kKindDir, "d4"},
        {13, 12, kKindDir, "d5"},
        {14, 13, kKindDir, "d6"},
        {15, 14, kKindDir, "d7"},
        {16, 15, kKindDir, "d8"},
    };
    // /bin holds more entries than one readdir batch (16); the folder the
    // test wants is the last of them.
    static char names[20][16];
    for (duetos::u32 i = 0; i < 20; ++i)
    {
        std::snprintf(names[i], sizeof(names[i]), "tool%02u", i);
        g_volume.push_back({100 + i, 2, kKindFile, names[i]});
    }
    g_volume.push_back({200, 2, kKindDir, "last"});
}

} // namespace

namespace duetos::fs::duetfs
{

// The two calls of the kernel's mount layer (kernel/fs/duetfs.h) that
// RescanDuetFs makes; the fake volume needs no device.
u32 BootHandle()
{
    return 0xFFFFFFFFu;
}
Device DeviceForMountHandle(u32)
{
    return Device{};
}

extern "C" u32 duetfs_readdir(const Device*, u32 dir_node_id, u32 start_index, DirEntry* out, usize out_max,
                              usize* out_count)
{
    ++g_readdir_calls;
    u32 slot = 0;
    usize produced = 0;
    for (const FakeNode& n : g_volume)
    {
        if (n.parent != dir_node_id)
        {
            continue;
        }
        if (slot++ < start_index || produced >= out_max)
        {
            continue;
        }
        DirEntry& e = out[produced++];
        e = {};
        e.node_id = n.id;
        e.kind = n.kind;
        e.name_len = static_cast<u32>(std::strlen(n.name));
        std::memcpy(e.name, n.name, e.name_len);
    }
    *out_count = produced;
    return kStatusOk;
}

} // namespace duetos::fs::duetfs

// ---- the toast FilesOpenPath shows ---------------------------------------
namespace
{
std::string g_toast_text;
duetos::drivers::video::NotifyKind g_toast_kind = duetos::drivers::video::NotifyKind::Info;
duetos::u32 g_toasts = 0;
} // namespace

namespace duetos::drivers::video
{
void NotifyShowKind(const char* text, NotifyKind kind)
{
    g_toast_text = text;
    g_toast_kind = kind;
    ++g_toasts;
}
void NotifyShow(const char* text)
{
    NotifyShowKind(text, NotifyKind::Info);
}
} // namespace duetos::drivers::video

// ---- the slice of files.cpp the walk reads -------------------------------
namespace duetos::apps::files
{

namespace fpath = duetos::apps::files::path;

constexpr u32 kMaxDepth = fpath::kMaxFolderDepth;
constexpr u32 kFatMax = 64;

enum class Mode : u8
{
    Ramfs = 0,
    Fat32 = 1,
    Trash = 2,
    DuetFs = 3,
};

struct TestFilter
{
    u32 len = 0;
    void Clear() { len = 0; }
};

struct TestState
{
    Mode mode = Mode::Ramfs;
    duetos::fs::duetfs::DirEntry duet_entries[kFatMax] = {};
    u32 duet_count = 0;
    u32 duet_selection = 0;
    u32 duet_stack[kMaxDepth] = {};
    char duet_names[kMaxDepth][64] = {};
    u32 duet_depth = 0;
    TestFilter filter{};
    u32 hover_row_1 = 0;
    u32 crumb_hover_1 = 0;
};
TestState g_state{};

u32 g_pending_cleared = 0;
void ClearPending()
{
    ++g_pending_cleared;
}
void TypeaheadReset() {}

#include "fop_rescan_duetfs.inc"
#include "fop_enter_drive_root.inc"
#include "fop_duetfs_enter.inc"
#include "fop_files_open_path.inc"

} // namespace duetos::apps::files

namespace
{

using namespace duetos;
using namespace duetos::apps::files::path;

bool Is(const DuetFsFolders& f, u32 i, const char* want)
{
    return i < f.count && std::strcmp(f.names[i], want) == 0;
}

void TestRootOfTheDrive()
{
    DuetFsFolders f{};
    EXPECT_TRUE(SplitDuetFsPath("/duetfs", &f));
    EXPECT_EQ(f.count, 0u);
    EXPECT_TRUE(SplitDuetFsPath("/duetfs/", &f));
    EXPECT_EQ(f.count, 0u);
}

void TestFolderNamesInOrder()
{
    DuetFsFolders f{};
    EXPECT_TRUE(SplitDuetFsPath("/duetfs/etc", &f));
    EXPECT_EQ(f.count, 1u);
    EXPECT_TRUE(Is(f, 0, "etc"));

    EXPECT_TRUE(SplitDuetFsPath("/duetfs/var/log", &f));
    EXPECT_EQ(f.count, 2u);
    EXPECT_TRUE(Is(f, 0, "var"));
    EXPECT_TRUE(Is(f, 1, "log"));

    // Doubled and trailing separators name the same folder.
    EXPECT_TRUE(SplitDuetFsPath("/duetfs//var///log/", &f));
    EXPECT_EQ(f.count, 2u);
    EXPECT_TRUE(Is(f, 0, "var"));
    EXPECT_TRUE(Is(f, 1, "log"));

    // A second call does not keep names from the first.
    EXPECT_TRUE(SplitDuetFsPath("/duetfs/tmp", &f));
    EXPECT_EQ(f.count, 1u);
    EXPECT_TRUE(Is(f, 0, "tmp"));
}

void TestOnlyTheMainDriveMount()
{
    DuetFsFolders f{};
    f.count = 5u;
    EXPECT_FALSE(SplitDuetFsPath("/etc", &f));
    EXPECT_EQ(f.count, 0u); // a refusal leaves nothing to walk
    EXPECT_FALSE(SplitDuetFsPath("duetfs/etc", &f));
    EXPECT_FALSE(SplitDuetFsPath("/duetfsx/etc", &f));
    EXPECT_FALSE(SplitDuetFsPath("/duet", &f));
    EXPECT_FALSE(SplitDuetFsPath("/DUETFS/etc", &f));
    EXPECT_FALSE(SplitDuetFsPath("", &f));
    EXPECT_FALSE(SplitDuetFsPath(nullptr, &f));
    EXPECT_FALSE(SplitDuetFsPath("/duetfs/etc", nullptr));
}

void TestNoDotComponents()
{
    // The view is a stack of folders entered by name; "." and ".." are not
    // names, and resolving them here would be a second path parser.
    DuetFsFolders f{};
    EXPECT_FALSE(SplitDuetFsPath("/duetfs/../etc", &f));
    EXPECT_FALSE(SplitDuetFsPath("/duetfs/./etc", &f));
    EXPECT_FALSE(SplitDuetFsPath("/duetfs/etc/..", &f));
    EXPECT_EQ(f.count, 0u);
    // A name that merely starts with dots is a name.
    EXPECT_TRUE(SplitDuetFsPath("/duetfs/..data/.cache", &f));
    EXPECT_EQ(f.count, 2u);
    EXPECT_TRUE(Is(f, 0, "..data"));
    EXPECT_TRUE(Is(f, 1, ".cache"));
}

void TestNamesAreNeverCut()
{
    DuetFsFolders f{};
    const std::string fits = "/duetfs/" + std::string(kDuetFsFolderNameCap - 1u, 'a');
    const std::string too_long = "/duetfs/" + std::string(kDuetFsFolderNameCap, 'a');
    EXPECT_TRUE(SplitDuetFsPath(fits.c_str(), &f));
    EXPECT_EQ(f.count, 1u);
    EXPECT_EQ(std::strlen(f.names[0]), static_cast<size_t>(kDuetFsFolderNameCap - 1u));
    // Cutting it would name a different (shorter-named) sibling folder.
    EXPECT_FALSE(SplitDuetFsPath(too_long.c_str(), &f));
    EXPECT_EQ(f.count, 0u);
}

void TestDepthIsWhatFilesCanHold()
{
    // Files keeps kMaxFolderDepth frames and the first is the drive root.
    EXPECT_EQ(kDuetFsMaxFolders, kMaxFolderDepth - 1u);
    std::string path = "/duetfs";
    for (u32 i = 0; i < kDuetFsMaxFolders; ++i)
    {
        path += "/d";
    }
    DuetFsFolders f{};
    EXPECT_TRUE(SplitDuetFsPath(path.c_str(), &f));
    EXPECT_EQ(f.count, kDuetFsMaxFolders);
    path += "/d";
    EXPECT_FALSE(SplitDuetFsPath(path.c_str(), &f));
    EXPECT_EQ(f.count, 0u);
}

// ---- the walk --------------------------------------------------------------

using duetos::apps::files::FilesOpenPath;
using duetos::apps::files::g_state;
using duetos::apps::files::Mode;

void ResetFiles()
{
    BuildVolume();
    g_state = {};
    duetos::apps::files::g_pending_cleared = 0;
    g_toast_text.clear();
    g_toast_kind = duetos::drivers::video::NotifyKind::Info;
    g_toasts = 0;
}

bool At(u32 depth, const char* leaf)
{
    return g_state.mode == Mode::DuetFs && g_state.duet_depth == depth &&
           (depth < 2u || std::strcmp(g_state.duet_names[depth - 1u], leaf) == 0);
}

bool Lists(const char* name)
{
    for (u32 i = 0; i < g_state.duet_count; ++i)
    {
        const auto& e = g_state.duet_entries[i];
        if (e.name_len == std::strlen(name) && std::memcmp(e.name, name, e.name_len) == 0)
        {
            return true;
        }
    }
    return false;
}

void TestWalksToTheFolder()
{
    ResetFiles();
    g_state.filter.len = 3u; // a filter typed in the view Files was showing
    g_state.hover_row_1 = 2u;
    EXPECT_TRUE(FilesOpenPath("/duetfs/etc"));
    EXPECT_TRUE(At(2u, "etc"));
    EXPECT_EQ(g_state.duet_stack[1], 1u);
    EXPECT_EQ(g_state.duet_count, 1u);
    EXPECT_TRUE(Lists("version"));
    // It left the old view the way the DRIVE button does.
    EXPECT_EQ(g_state.filter.len, 0u);
    EXPECT_EQ(g_state.hover_row_1, 0u);
    EXPECT_EQ(g_state.duet_selection, 0u);
    EXPECT_TRUE(duetos::apps::files::g_pending_cleared > 0u);

    EXPECT_TRUE(FilesOpenPath("/duetfs/var/log"));
    EXPECT_TRUE(At(3u, "log"));
    EXPECT_TRUE(std::strcmp(g_state.duet_names[1], "var") == 0);
    EXPECT_EQ(g_state.duet_stack[2], 5u);
    EXPECT_EQ(g_state.duet_count, 0u);

    // Always from the drive root, never relative to where the view was.
    EXPECT_TRUE(FilesOpenPath("/duetfs/etc"));
    EXPECT_TRUE(At(2u, "etc"));

    EXPECT_TRUE(FilesOpenPath("/duetfs"));
    EXPECT_TRUE(At(1u, ""));
    EXPECT_TRUE(Lists("etc"));
    EXPECT_TRUE(Lists("varx"));
}

void TestStopsAtTheDeepestFolderThatExists()
{
    ResetFiles();
    EXPECT_FALSE(FilesOpenPath("/duetfs/etc/missing"));
    EXPECT_TRUE(At(2u, "etc"));
    EXPECT_TRUE(Lists("version"));

    EXPECT_FALSE(FilesOpenPath("/duetfs/home"));
    EXPECT_TRUE(At(1u, ""));
}

void TestNamesMatchExactlyAndOnlyFolders()
{
    ResetFiles();
    // "va" is a prefix of two folders and the name of none.
    EXPECT_FALSE(FilesOpenPath("/duetfs/va"));
    EXPECT_TRUE(At(1u, ""));
    // "varx" is its own folder, not "var".
    EXPECT_TRUE(FilesOpenPath("/duetfs/varx"));
    EXPECT_TRUE(At(2u, "varx"));
    EXPECT_EQ(g_state.duet_stack[1], 7u);
    EXPECT_FALSE(FilesOpenPath("/duetfs/Etc"));
}

// A path that names a file: Files shows its folder with the file selected.
void TestAFileIsSelectedInItsFolder()
{
    using duetos::drivers::video::NotifyKind;
    ResetFiles();
    // Root rows in slot order: etc, bin, var, tmp, varx, data, d1.
    EXPECT_TRUE(FilesOpenPath("/duetfs/data"));
    EXPECT_TRUE(At(1u, ""));
    EXPECT_EQ(g_state.duet_selection, 5u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Info);
    EXPECT_TRUE(g_toast_text.find("File") != std::string::npos);

    EXPECT_TRUE(FilesOpenPath("/duetfs/etc/version"));
    EXPECT_TRUE(At(2u, "etc"));
    EXPECT_EQ(g_state.duet_selection, 0u);

    // Past the first readdir batch of its folder.
    EXPECT_TRUE(FilesOpenPath("/duetfs/bin/tool17"));
    EXPECT_TRUE(At(2u, "bin"));
    EXPECT_EQ(g_state.duet_selection, 17u);

    // A file is not a folder: nothing lives under it.
    EXPECT_FALSE(FilesOpenPath("/duetfs/data/inside"));
    EXPECT_TRUE(At(1u, ""));
    EXPECT_TRUE(g_toast_kind == NotifyKind::Warning);
    // Names still match exactly.
    EXPECT_FALSE(FilesOpenPath("/duetfs/dat"));
    EXPECT_FALSE(FilesOpenPath("/duetfs/etc/Version"));
}

// One toast per call, and the four outcomes do not share a text.
void TestEveryOutcomeSaysWhatHappened()
{
    using duetos::drivers::video::NotifyKind;
    ResetFiles();
    EXPECT_TRUE(FilesOpenPath("/duetfs/var/log"));
    EXPECT_EQ(g_toasts, 1u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Info);
    EXPECT_TRUE(g_toast_text == "/duetfs/var/log");

    EXPECT_TRUE(FilesOpenPath("/duetfs/etc/version"));
    EXPECT_EQ(g_toasts, 2u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Info);
    const std::string file_text = g_toast_text;
    EXPECT_TRUE(file_text != "/duetfs/etc/version");

    EXPECT_FALSE(FilesOpenPath("/duetfs/home"));
    EXPECT_EQ(g_toasts, 3u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Warning);
    const std::string missing_text = g_toast_text;
    EXPECT_TRUE(missing_text.find("ot found") != std::string::npos);
    EXPECT_TRUE(missing_text.find("Folder") == std::string::npos); // it may have been a file name

    EXPECT_FALSE(FilesOpenPath("Calculator")); // an Aero "recent" row that is a window title
    EXPECT_EQ(g_toasts, 4u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Warning);
    EXPECT_TRUE(g_toast_text != missing_text);
    EXPECT_TRUE(g_toast_text != file_text);

    EXPECT_FALSE(FilesOpenPath(nullptr));
    EXPECT_EQ(g_toasts, 5u);
    EXPECT_TRUE(g_toast_kind == NotifyKind::Warning);
}

void TestAPathOutsideTheDriveLeavesFilesAlone()
{
    ResetFiles();
    g_state.mode = Mode::Fat32;
    g_state.duet_depth = 5u;
    g_state.filter.len = 3u;
    EXPECT_FALSE(FilesOpenPath("/etc"));
    EXPECT_FALSE(FilesOpenPath("APPS/STUDIO3D.EXE"));
    EXPECT_FALSE(FilesOpenPath("/duetfs/../etc"));
    EXPECT_FALSE(FilesOpenPath(nullptr));
    EXPECT_TRUE(g_state.mode == Mode::Fat32);
    EXPECT_EQ(g_state.duet_depth, 5u);
    EXPECT_EQ(g_state.filter.len, 3u);
    EXPECT_EQ(duetos::apps::files::g_pending_cleared, 0u);
}

void TestAFolderPastTheFirstReaddirBatch()
{
    ResetFiles();
    EXPECT_TRUE(FilesOpenPath("/duetfs/bin/last"));
    EXPECT_TRUE(At(3u, "last"));
    EXPECT_EQ(g_state.duet_stack[2], 200u);
}

void TestTheDeepestPathFilesCanHold()
{
    ResetFiles();
    EXPECT_TRUE(FilesOpenPath("/duetfs/d1/d2/d3/d4/d5/d6/d7"));
    EXPECT_TRUE(At(duetos::apps::files::kMaxDepth, "d7"));
    EXPECT_TRUE(Lists("d8"));
    // One more level does not fit the stack: refused before anything moves.
    EXPECT_FALSE(FilesOpenPath("/duetfs/d1/d2/d3/d4/d5/d6/d7/d8"));
    EXPECT_TRUE(At(duetos::apps::files::kMaxDepth, "d7"));
}

// Each readdir call checks the whole directory, and the view keeps kFatMax
// entries: a folder with thousands of them must not be paged to its end.
void TestLargeFolderIsReadOnce()
{
    ResetFiles();
    static char names[1000][16];
    for (u32 i = 0; i < 1000; ++i)
    {
        std::snprintf(names[i], sizeof(names[i]), "many%04u", i);
        g_volume.push_back({1000 + i, 4, duetos::fs::duetfs::kKindFile, names[i]});
    }
    FilesOpenPath("/duetfs/var");
    EXPECT_TRUE(At(2, "var"));
    g_readdir_calls = 0;
    duetos::apps::files::RescanDuetFs();
    EXPECT_EQ(g_state.duet_count, 64u);
    EXPECT_TRUE(Lists("log"));
    EXPECT_TRUE(Lists("many0062"));
    EXPECT_FALSE(Lists("many0063"));
    EXPECT_TRUE(g_readdir_calls <= 2u);
}

} // namespace

int main()
{
    TestLargeFolderIsReadOnce();
    TestWalksToTheFolder();
    TestStopsAtTheDeepestFolderThatExists();
    TestNamesMatchExactlyAndOnlyFolders();
    TestAFileIsSelectedInItsFolder();
    TestEveryOutcomeSaysWhatHappened();
    TestAPathOutsideTheDriveLeavesFilesAlone();
    TestAFolderPastTheFirstReaddirBatch();
    TestTheDeepestPathFilesCanHold();
    TestRootOfTheDrive();
    TestFolderNamesInOrder();
    TestOnlyTheMainDriveMount();
    TestNoDotComponents();
    TestNamesAreNeverCut();
    TestDepthIsWhatFilesCanHold();
    return ::duetos_host_test::finish_main("files_open_path");
}
