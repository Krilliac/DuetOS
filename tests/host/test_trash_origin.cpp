/*
 * Hosted test for kernel/apps/trash_origin.h: the original-path record a
 * trashed file carries so TrashRestore can return it to its folder. Decode
 * must fail closed on every defect (the caller then restores into the
 * volume root), never yield a path outside the recorded leaf.
 */

#include "apps/trash_origin.h"
#include "host_test_helper.h"

#include <cstring>

namespace
{

namespace origin = duetos::apps::trash::origin;
using duetos::u32;

bool Decode(const char* rec, const char* leaf, char* out, u32 cap)
{
    return origin::DecodeRecord(rec, static_cast<u32>(std::strlen(rec)), leaf, out, cap);
}

void TestRoundTrip()
{
    char rec[origin::kRecordCap];
    char path[origin::kPathCap];
    const u32 n = origin::EncodeRecord("A.TXT", "/SUB/A.TXT", rec, sizeof(rec));
    EXPECT_TRUE(n > 0);
    EXPECT_TRUE(origin::DecodeRecord(rec, n, "a.txt", path, sizeof(path)));
    EXPECT_EQ(std::strcmp(path, "SUB/A.TXT"), 0);
    const u32 r = origin::EncodeRecord("B.BIN", "B.BIN", rec, sizeof(rec));
    EXPECT_TRUE(r > 0);
    EXPECT_TRUE(origin::DecodeRecord(rec, r, "B.BIN", path, sizeof(path)));
    EXPECT_EQ(std::strcmp(path, "B.BIN"), 0);
}

void TestDecodeFailsClosed()
{
    char path[origin::kPathCap];
    const char* const bad[] = {
        "DTO1\nA.TXT\nSUB/../A.TXT\n", "DTO1\nA.TXT\nSUB//A.TXT\n", "DTO1\nA.TXT\nS\\B/A.TXT\n",
        "DTO1\nA.TXT\nSUB/B.TXT\n",    "DTO2\nA.TXT\nA.TXT\n",      "DTO1\nA.TXT\nA.TXT",
        "DTO1\nA.TXT\nA.TXT\nX",       "DTO1\nA.TXT\n\n",
    };
    for (const char* rec : bad)
    {
        path[0] = 'Z';
        EXPECT_FALSE(Decode(rec, "A.TXT", path, sizeof(path)));
        EXPECT_EQ(path[0], '\0');
    }
    EXPECT_FALSE(Decode("DTO1\nA.TXT\nSUB/A.TXT\n", "B.TXT", path, sizeof(path)));
    char small[9]; // "SUB/A.TXT" + NUL needs 10
    EXPECT_FALSE(Decode("DTO1\nA.TXT\nSUB/A.TXT\n", "A.TXT", small, sizeof(small)));
    char exact[10];
    EXPECT_TRUE(Decode("DTO1\nA.TXT\n/SUB/A.TXT\n", "A.TXT", exact, sizeof(exact)));
    EXPECT_EQ(std::strcmp(exact, "SUB/A.TXT"), 0);
}

void TestEncodeRejects()
{
    char rec[origin::kRecordCap];
    EXPECT_EQ(origin::EncodeRecord("A.TXT", "SUB/B.TXT", rec, sizeof(rec)), 0u);
    EXPECT_EQ(origin::EncodeRecord("A.TXT", "../A.TXT", rec, sizeof(rec)), 0u);
    EXPECT_EQ(origin::EncodeRecord("A.TXT", "SUB/A.TXT", rec, 8u), 0u);
    EXPECT_EQ(origin::EncodeRecord("", "SUB/A.TXT", rec, sizeof(rec)), 0u);
}

void TestSidecarPath()
{
    char a[origin::kSidecarPathCap];
    char b[origin::kSidecarPathCap];
    EXPECT_TRUE(origin::SidecarPath("Readme.Txt", a, sizeof(a)));
    EXPECT_TRUE(origin::SidecarPath("README.TXT", b, sizeof(b)));
    EXPECT_EQ(std::strcmp(a, b), 0);
    EXPECT_EQ(static_cast<u32>(std::strlen(a)), static_cast<u32>(sizeof(a) - 1));
    EXPECT_EQ(std::strncmp(a, "TRASH/META/", 11), 0);
    EXPECT_EQ(std::strcmp(a + std::strlen(a) - 4, ".ORG"), 0);
    char small[origin::kSidecarPathCap - 1];
    EXPECT_FALSE(origin::SidecarPath("A.TXT", small, sizeof(small)));
    EXPECT_FALSE(origin::SidecarPath("", a, sizeof(a)));
}

} // namespace

int main()
{
    TestRoundTrip();
    TestDecodeFailsClosed();
    TestEncodeRejects();
    TestSidecarPath();
    return ::duetos_host_test::finish_main("trash_origin");
}
