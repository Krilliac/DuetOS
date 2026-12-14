/*
 * Hosted test for kernel/apps/files_path.h (wave-2 lane w2m).
 *
 * The FAT32 decoder copies a long file name into DirEntry::name (128
 * bytes) and cuts it there, so a decoded name of 127 bytes may be the
 * prefix of a longer real name. Files used to treat such a folder as
 * exact and built paths from it for trash, rename, drag-and-drop and PE
 * launch (where the path also picks the side-by-side DLL directory), and
 * the launch path cut the whole path at 128 bytes. Each could name a
 * different file. BuildExactPath must refuse instead of cutting.
 */

#include "apps/files_path.h"
#include "host_test_helper.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::apps::files::path;

constexpr u32 kNameCap = 128; // sizeof(fs::fat32::DirEntry::name)

void TestTruncationDetection()
{
    const std::string n126(126, 'A');
    const std::string n127(127, 'A');
    EXPECT_FALSE(NameMayBeTruncated(n126.c_str(), kNameCap));
    EXPECT_TRUE(NameMayBeTruncated(n127.c_str(), kNameCap)); // fills the buffer: may be cut
    EXPECT_FALSE(NameMayBeTruncated("A.TXT", kNameCap));
}

void TestExactPaths()
{
    char out[MaxExactPathBytes(8, kNameCap)];
    const char* dirs[] = {"SUB", "DEEP"};
    const bool exact[] = {true, true};
    EXPECT_TRUE(BuildExactPath(dirs, exact, 2, "A.TXT", kNameCap, true, out, sizeof(out)) == PathStatus::Ok);
    EXPECT_TRUE(std::strcmp(out, "/SUB/DEEP/A.TXT") == 0);
    EXPECT_TRUE(BuildExactPath(nullptr, nullptr, 0, "A.TXT", kNameCap, true, out, sizeof(out)) == PathStatus::Ok);
    EXPECT_TRUE(std::strcmp(out, "/A.TXT") == 0);
    EXPECT_TRUE(BuildExactPath(nullptr, nullptr, 0, "A.TXT", kNameCap, false, out, sizeof(out)) == PathStatus::Ok);
    EXPECT_TRUE(std::strcmp(out, "A.TXT") == 0);
}

void TestCutFolderIsRefused()
{
    // A 127-byte decoded folder name: the real folder may be longer, and a
    // sibling named exactly these 127 bytes would be the one addressed.
    const std::string cut(127, 'F');
    const char* dirs[] = {cut.c_str()};
    const bool exact[] = {true};
    char out[MaxExactPathBytes(8, kNameCap)];
    std::memset(out, 'X', sizeof(out));
    EXPECT_TRUE(BuildExactPath(dirs, exact, 1, "A.TXT", kNameCap, true, out, sizeof(out)) == PathStatus::InexactFolder);
    EXPECT_EQ(out[0], '\0');

    // A reconstructed (not copied) frame is refused too.
    const char* dirs2[] = {"SUB"};
    const bool not_exact[] = {false};
    EXPECT_TRUE(BuildExactPath(dirs2, not_exact, 1, "A.TXT", kNameCap, true, out, sizeof(out)) ==
                PathStatus::InexactFolder);

    // A 126-byte folder is exact and fits the sized buffer whole.
    const std::string full(126, 'F');
    const char* dirs3[] = {full.c_str()};
    EXPECT_TRUE(BuildExactPath(dirs3, exact, 1, "A.TXT", kNameCap, true, out, sizeof(out)) == PathStatus::Ok);
    EXPECT_EQ(std::strlen(out), 1u + 126u + 1u + 5u);
}

void TestCutLeafIsRefused()
{
    const std::string cut(127, 'L');
    char out[MaxExactPathBytes(8, kNameCap)];
    EXPECT_TRUE(BuildExactPath(nullptr, nullptr, 0, cut.c_str(), kNameCap, true, out, sizeof(out)) ==
                PathStatus::InexactName);
}

void TestOverflowIsRefusedNotCut()
{
    // The old launch path: a 128-byte buffer cut "/<100 chars>/<40 chars>"
    // into a prefix naming some other file. Now: Overflow, empty output.
    const std::string d(100, 'D');
    const std::string leaf = std::string(36, 'E') + ".EXE";
    const char* dirs[] = {d.c_str()};
    const bool exact[] = {true};
    char small[128];
    EXPECT_TRUE(BuildExactPath(dirs, exact, 1, leaf.c_str(), kNameCap, false, small, sizeof(small)) ==
                PathStatus::Overflow);
    EXPECT_EQ(small[0], '\0');
    // Sized from the real maximum, the same path builds whole.
    char big[MaxExactPathBytes(8, kNameCap)];
    EXPECT_TRUE(BuildExactPath(dirs, exact, 1, leaf.c_str(), kNameCap, false, big, sizeof(big)) == PathStatus::Ok);
    EXPECT_EQ(std::strlen(big), 1u + 100u + 1u + 40u);

    // Deepest exact path fits MaxExactPathBytes exactly.
    const std::string seg(126, 'S');
    const char* deep[8];
    bool deep_exact[8];
    for (int i = 0; i < 8; ++i)
    {
        deep[i] = seg.c_str();
        deep_exact[i] = true;
    }
    EXPECT_TRUE(BuildExactPath(deep, deep_exact, 8, seg.c_str(), kNameCap, true, big, sizeof(big)) == PathStatus::Ok);
}

} // namespace

int main()
{
    TestTruncationDetection();
    TestExactPaths();
    TestCutFolderIsRefused();
    TestCutLeafIsRefused();
    TestOverflowIsRefusedNotCut();
    return ::duetos_host_test::finish_main("files_path_w2m");
}
