// Hosted test for SplitDuetFsPath (kernel/apps/files_path.h).
//
// Choosing a path in the start menu or the Quick Launcher ("/duetfs/etc",
// or any "/..." the user typed) opened the Files app and showed the path
// in a toast; Files itself stayed wherever it was. FilesOpenPath now walks
// the main-drive view to the folder, and this is the part of it that turns
// the text into folder names. It must refuse, not guess, for anything the
// Files breadcrumb cannot hold exactly.
#include "apps/files_path.h"
#include "host_test_helper.h"

#include <cstring>
#include <string>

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

} // namespace

int main()
{
    TestRootOfTheDrive();
    TestFolderNamesInOrder();
    TestOnlyTheMainDriveMount();
    TestNoDotComponents();
    TestNamesAreNeverCut();
    TestDepthIsWhatFilesCanHold();
    return ::duetos_host_test::finish_main("files_open_path");
}
