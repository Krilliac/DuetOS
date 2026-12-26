// Hosted test for the main-drive name index (kernel/drivers/video/
// drive_index.h) and the catalog rows made from it
// (QuickLauncherCoreState::AddDrivePath, QuickLaunchListsWindow).
//
// The start menu and the Quick Launcher find folders and files by name
// from a small table the UI ticker builds by walking the volume. The walk
// must stay bounded whatever the volume holds, list the folders near the
// root first, and never list a path it had to cut: the executor hands the
// row's text to Files as the path.
#include "drivers/video/drive_index.h"
#include "drivers/video/quick_launcher_index.h"
#include "host_test_helper.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;

struct FakeNode
{
    u32 id;
    u32 parent;
    bool is_dir;
    std::string name;
};

constexpr u32 kRoot = 0u;
std::vector<FakeNode> g_volume;
u32 g_reads = 0;
u32 g_fail_dir = 0xFFFFFFFFu; // reading this directory fails

template <typename Visit> bool ReadDir(u32 dir_node, u32 max, const Visit& visit)
{
    ++g_reads;
    if (dir_node == g_fail_dir)
    {
        return false;
    }
    u32 slot = 0;
    for (const FakeNode& n : g_volume)
    {
        if (n.parent != dir_node)
        {
            continue;
        }
        if (slot++ >= max)
        {
            break;
        }
        DriveDirChild c{};
        c.node = n.id;
        c.is_dir = n.is_dir;
        c.name_len = static_cast<u32>(n.name.size());
        std::memcpy(c.name, n.name.data(),
                    n.name.size() < kDriveIndexNameCap ? n.name.size() : kDriveIndexNameCap - 1u);
        if (!visit(c))
        {
            break;
        }
    }
    return true;
}

constexpr auto kReadDir = [](u32 dir_node, u32 max, const auto& visit) { return ReadDir(dir_node, max, visit); };

DriveIndex Walk()
{
    g_reads = 0;
    DriveIndex index{};
    BuildDriveIndex("/duetfs", kRoot, kReadDir, &index);
    return index;
}

const DriveIndexEntry* Find(const DriveIndex& index, const char* path)
{
    for (u32 i = 0; i < index.count; ++i)
    {
        if (std::strcmp(index.entries[i].path, path) == 0)
        {
            return &index.entries[i];
        }
    }
    return nullptr;
}

// The volume the boot image ships: /etc, /bin, /system, /tmp and two files.
void TestTheBootVolume()
{
    g_volume = {
        {1, kRoot, true, "etc"}, {2, kRoot, true, "bin"},  {3, kRoot, true, "system"},
        {4, kRoot, true, "tmp"}, {5, 1, false, "version"}, {6, 1, false, "root_mode"},
    };
    const DriveIndex index = Walk();
    EXPECT_EQ(index.count, 6u);
    EXPECT_TRUE(index.complete);
    // Level by level: the four folders, then what /etc holds.
    EXPECT_TRUE(std::strcmp(index.entries[0].path, "/duetfs/etc") == 0);
    EXPECT_TRUE(index.entries[0].is_dir);
    EXPECT_TRUE(std::strcmp(index.entries[3].path, "/duetfs/tmp") == 0);
    EXPECT_TRUE(std::strcmp(index.entries[4].path, "/duetfs/etc/version") == 0);
    EXPECT_FALSE(index.entries[4].is_dir);
    EXPECT_TRUE(Find(index, "/duetfs/etc/root_mode") != nullptr);
    // Nothing the volume does not hold.
    EXPECT_TRUE(Find(index, "/duetfs/home") == nullptr);

    // An empty volume, and no table to fill.
    g_volume.clear();
    EXPECT_EQ(Walk().count, 0u);
    BuildDriveIndex("/duetfs", kRoot, kReadDir, nullptr);
}

// A volume larger than the table: the walk stops at the cap, says so, and
// the folders near the root are the ones that made it.
void TestBoundedAndShallowFirst()
{
    g_volume.clear();
    g_volume.push_back({1, kRoot, true, "deep"});
    for (u32 i = 0; i < 200u; ++i)
    {
        char name[16];
        std::snprintf(name, sizeof(name), "f%03u", i);
        g_volume.push_back({100u + i, 1, false, name});
    }
    g_volume.push_back({2, kRoot, true, "late"});
    g_volume.push_back({3, kRoot, false, "readme"});
    const DriveIndex index = Walk();
    EXPECT_EQ(index.count, kDriveIndexMaxEntries);
    EXPECT_FALSE(index.complete);
    EXPECT_TRUE(Find(index, "/duetfs/deep") != nullptr);
    EXPECT_TRUE(Find(index, "/duetfs/late") != nullptr);
    EXPECT_TRUE(Find(index, "/duetfs/readme") != nullptr);
    EXPECT_TRUE(Find(index, "/duetfs/deep/f000") != nullptr);
    EXPECT_TRUE(Find(index, "/duetfs/deep/f199") == nullptr);
    // The root and "deep", each read once; "late" is not read any more.
    EXPECT_EQ(g_reads, 2u);

    // One huge folder with nothing listable after it still ends.
    g_volume.clear();
    for (u32 i = 0; i < 5000u; ++i)
    {
        g_volume.push_back({10u + i, kRoot, false, ".."});
    }
    const DriveIndex odd = Walk();
    EXPECT_EQ(odd.count, 0u);
    EXPECT_FALSE(odd.complete);
    EXPECT_EQ(g_reads, 1u);
}

// A path is listed whole or not at all.
void TestNeverACutPath()
{
    // "/duetfs/" is 8 bytes; a row holds 47 plus the NUL.
    const std::string fits(kDriveIndexPathCap - 1u - 8u, 'a');
    const std::string too_long(kDriveIndexPathCap - 8u, 'b');
    g_volume = {
        {1, kRoot, false, fits},
        {2, kRoot, false, too_long},
        {3, kRoot, true, std::string(30, 'd')},
        {4, 3, false, std::string(20, 'q')}, // 8 + 30 + 1 + 20 does not fit
        {5, 3, false, "ok"},
    };
    const DriveIndex index = Walk();
    EXPECT_FALSE(index.complete);
    EXPECT_EQ(index.count, 3u);
    EXPECT_TRUE(Find(index, ("/duetfs/" + fits).c_str()) != nullptr);
    EXPECT_TRUE(Find(index, ("/duetfs/" + std::string(30, 'd') + "/ok").c_str()) != nullptr);
    for (u32 i = 0; i < index.count; ++i)
    {
        EXPECT_TRUE(std::strlen(index.entries[i].path) < kDriveIndexPathCap);
        EXPECT_TRUE(std::strchr(index.entries[i].path, 'b') == nullptr);
        EXPECT_TRUE(std::strchr(index.entries[i].path, 'q') == nullptr);
    }
}

// Names Files could not match or the row could not show are left out.
void TestUnlistableNames()
{
    g_volume = {
        {1, kRoot, true, "."},       {2, kRoot, true, ".."},           {3, kRoot, false, "a/b"},
        {4, kRoot, false, "tab\tx"}, {5, kRoot, false, "caf\xC3\xA9"}, {6, kRoot, false, ""},
        {7, kRoot, false, ".cache"}, {8, 2, false, "inside"},
    };
    const DriveIndex index = Walk();
    EXPECT_EQ(index.count, 1u);
    EXPECT_TRUE(Find(index, "/duetfs/.cache") != nullptr);
    EXPECT_FALSE(index.complete);
}

// Nothing deeper than Files walks to, and a directory that cannot be read
// costs its own rows only.
void TestDepthAndReadErrors()
{
    g_volume.clear();
    for (u32 d = 1; d <= 9u; ++d)
    {
        char name[4];
        std::snprintf(name, sizeof(name), "d%u", d);
        g_volume.push_back({d, d - 1u, true, name});
    }
    const DriveIndex index = Walk();
    EXPECT_EQ(index.count, kDriveIndexMaxDepth);
    EXPECT_TRUE(Find(index, "/duetfs/d1/d2/d3/d4/d5/d6/d7") != nullptr);
    EXPECT_TRUE(Find(index, "/duetfs/d1/d2/d3/d4/d5/d6/d7/d8") == nullptr);
    EXPECT_FALSE(index.complete);

    g_volume = {{1, kRoot, true, "bad"}, {2, kRoot, true, "good"}, {3, 1, false, "lost"}, {4, 2, false, "kept"}};
    g_fail_dir = 1u;
    const DriveIndex partial = Walk();
    g_fail_dir = 0xFFFFFFFFu;
    EXPECT_FALSE(partial.complete);
    EXPECT_TRUE(Find(partial, "/duetfs/bad") != nullptr);
    EXPECT_TRUE(Find(partial, "/duetfs/bad/lost") == nullptr);
    EXPECT_TRUE(Find(partial, "/duetfs/good/kept") != nullptr);
}

// The catalog row: the title is the path, and a path that does not fit is
// refused rather than cut.
void TestCatalogRows()
{
    QuickLauncherCoreState core{};
    core.OpenCommandPalette();
    const u32 before = core.ItemCount();
    for (u32 i = 0; i < before; ++i)
    {
        EXPECT_TRUE(core.ItemAt(i).kind != QuickLaunchKind::Path); // no folder is named in the catalog itself
    }
    EXPECT_TRUE(core.AddDrivePath("/duetfs/etc", true));
    EXPECT_TRUE(core.AddDrivePath("/duetfs/etc/version", false));
    EXPECT_FALSE(core.AddDrivePath(nullptr, false));
    EXPECT_FALSE(core.AddDrivePath("etc/version", false));
    EXPECT_FALSE(core.AddDrivePath(("/" + std::string(kQuickLauncherTitleCap, 'x')).c_str(), false));
    EXPECT_EQ(core.ItemCount(), before + 2u);
    const QuickLaunchItem& folder = core.ItemAt(before);
    const QuickLaunchItem& file = core.ItemAt(before + 1u);
    EXPECT_TRUE(folder.kind == QuickLaunchKind::Path && folder.cmd == QuickLaunchCommand::OpenPath);
    EXPECT_TRUE(std::strcmp(file.title, "/duetfs/etc/version") == 0);
    EXPECT_TRUE(std::strcmp(folder.subtitle, file.subtitle) != 0); // a folder and a file read differently

    EXPECT_EQ(kDriveIndexPathCap, kQuickLauncherTitleCap);
}

// Which hidden windows a catalog offers.
void TestWhichWindowsAreListed()
{
    EXPECT_TRUE(QuickLaunchListsWindow(true, false, false));          // open
    EXPECT_FALSE(QuickLaunchListsWindow(false, false, false));        // a kernel app nobody opened
    EXPECT_TRUE(QuickLaunchListsWindow(false, true, false));          // the user minimized it
    EXPECT_TRUE(QuickLaunchListsWindow(false, false, true));          // a ring-3 program's hidden window
    EXPECT_TRUE(QuickLaunchListsWindow(false, false, false, true));   // hidden by Show Desktop
    EXPECT_FALSE(QuickLaunchListsWindow(false, false, false, false)); // closed or never opened
}

} // namespace

int main()
{
    TestTheBootVolume();
    TestBoundedAndShallowFirst();
    TestNeverACutPath();
    TestUnlistableNames();
    TestDepthAndReadErrors();
    TestCatalogRows();
    TestWhichWindowsAreListed();
    return ::duetos_host_test::finish_main("drive_index");
}
