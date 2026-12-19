/*
 * Hosted test for kernel/apps/notes_doc.h: a file opened from Files is never
 * saved over the user's own notes, and a truncated / filtered load is
 * flagged so it cannot be saved.
 */

#include "apps/notes_doc.h"
#include "host_test_helper.h"

#include <cstring>

namespace
{

using duetos::u32;
using namespace duetos::apps::notes::detail;

constexpr u32 kCap = 4096; // notes_internal.h kBufCap

void TestPlainTextIsExact()
{
    const char in[] = "hello\nworld\n";
    static char out[kCap];
    u32 n = 0;
    EXPECT_FALSE(FilterLoadedText(in, sizeof(in) - 1, sizeof(in) - 1, out, kCap, &n));
    EXPECT_EQ(n, static_cast<u32>(sizeof(in) - 1));
    EXPECT_TRUE(std::memcmp(out, in, n) == 0);
}

void TestOversizeIsLossy()
{
    static char in[5000];
    std::memset(in, 'a', sizeof(in));
    static char out[kCap];
    u32 n = 0;
    // StageLoadFromPath reads at most kBufCap bytes of a 5000-byte file.
    EXPECT_TRUE(FilterLoadedText(in, kCap, sizeof(in), out, kCap, &n));
    EXPECT_EQ(n, kCap);
}

void TestFilteredBytesAreLossy()
{
    char out[16];
    u32 n = 0;
    EXPECT_TRUE(FilterLoadedText("a\r\nb", 4, 4, out, sizeof(out), &n));
    EXPECT_EQ(n, 3u);
    EXPECT_TRUE(out[0] == 'a' && out[1] == '\n' && out[2] == 'b');
    EXPECT_TRUE(FilterLoadedText("a\tb", 3, 3, out, sizeof(out), &n));
    EXPECT_EQ(n, 2u);
    EXPECT_TRUE(FilterLoadedText("\xC3\xA9", 2, 2, out, sizeof(out), &n));
    EXPECT_EQ(n, 0u);
    EXPECT_FALSE(FilterLoadedText(nullptr, 0, 0, out, sizeof(out), &n)); // empty file
    EXPECT_EQ(n, 0u);
}

void TestOutputCapIsLossy()
{
    char out[4];
    u32 n = 0;
    EXPECT_TRUE(FilterLoadedText("abcdefghij", 10, 10, out, sizeof(out), &n));
    EXPECT_EQ(n, 4u);
}

void TestSaveRefusal()
{
    DocState d{};
    EXPECT_TRUE(SaveRefusal(d) == nullptr); // the user's own clean notes
    SetDocState(&d, DocOrigin::External, "/SUB/README.TXT", false);
    EXPECT_TRUE(SaveRefusal(d) != nullptr); // opened file: never saved into the user's notes
    EXPECT_EQ(std::strcmp(d.path, "/SUB/README.TXT"), 0);
    SetDocState(&d, DocOrigin::UserNotes, nullptr, true);
    EXPECT_TRUE(SaveRefusal(d) != nullptr); // truncated copy of own notes
    EXPECT_EQ(d.path[0], '\0');
    SetDocState(&d, DocOrigin::UserNotes, nullptr, false);
    EXPECT_TRUE(SaveRefusal(d) == nullptr);
}

void TestLongPathBounded()
{
    char p[200];
    std::memset(p, 'x', sizeof(p) - 1);
    p[sizeof(p) - 1] = '\0';
    DocState d{};
    SetDocState(&d, DocOrigin::External, p, false);
    EXPECT_EQ(static_cast<u32>(std::strlen(d.path)), kDocPathCap - 1);
}

// Save goes back where the document came from, and asks before it
// overwrites anything but the user's own clean notes.
void TestSaveTargetAndAsk()
{
    DocState d{};
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::None); // own notes: save at once

    // A file opened from a FAT32 path: written back there, after asking.
    SetDocFile(&d, "/SUB/README.TXT", false, 0x1000u, 7u);
    EXPECT_TRUE(d.origin == DocOrigin::External);
    EXPECT_TRUE(d.writable);
    EXPECT_EQ(d.slot_pos, 0x1000u);
    EXPECT_EQ(d.slot_gen, 7u);
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::OverwriteFile);
    EXPECT_TRUE(SaveRefusal(d) != nullptr); // never through the unasked save
    SetDocFile(&d, "/SUB/README.TXT", true, 0x1000u, 7u);
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::OverwriteFile); // lossy: still asked, still its own path

    // Bytes (RAM / DuetFS / Trash preview) have nowhere to go back to.
    SetDocState(&d, DocOrigin::External, "README", false);
    EXPECT_FALSE(d.writable);
    EXPECT_EQ(d.slot_pos, 0u);
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::ReadOnly);

    // A path that does not fit would name another file: read-only, not cut.
    char longp[200];
    std::memset(longp, 'x', sizeof(longp) - 1);
    longp[sizeof(longp) - 1] = '\0';
    SetDocFile(&d, longp, false, 0x1000u, 7u);
    EXPECT_FALSE(d.writable);
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::ReadOnly);
    char fits[kDocPathCap];
    std::memset(fits, 'y', sizeof(fits) - 1);
    fits[sizeof(fits) - 1] = '\0';
    SetDocFile(&d, fits, false, 0x1000u, 7u);
    EXPECT_TRUE(d.writable); // exactly kDocPathCap - 1 bytes: whole
    EXPECT_EQ(std::strcmp(d.path, fits), 0);
    SetDocFile(&d, "", false, 0x1000u, 7u);
    EXPECT_FALSE(d.writable);

    // The user's own notes, loaded truncated: ask before replacing them.
    SetDocState(&d, DocOrigin::UserNotes, nullptr, true);
    EXPECT_TRUE(SaveNeedsAsk(d) == SaveAsk::OverwriteLossyNotes);
}

// A confirm applies only to the document the dialog asked about.
void TestDocSame()
{
    DocState a{};
    DocState b{};
    EXPECT_TRUE(DocSame(a, b));
    SetDocFile(&a, "/A.TXT", false, 0x1000u, 7u);
    SetDocFile(&b, "/A.TXT", false, 0x1000u, 7u);
    EXPECT_TRUE(DocSame(a, b));
    SetDocFile(&b, "/B.TXT", false, 0x1000u, 7u);
    EXPECT_FALSE(DocSame(a, b)); // another path
    SetDocFile(&b, "/A.TXT", false, 0x1000u, 8u);
    EXPECT_FALSE(DocSame(a, b)); // same name, another incarnation
    SetDocFile(&b, "/A.TXT", true, 0x1000u, 7u);
    EXPECT_FALSE(DocSame(a, b));
    SetDocState(&b, DocOrigin::External, "/A.TXT", false);
    EXPECT_FALSE(DocSame(a, b)); // bytes with the same label
    EXPECT_FALSE(DocSame(a, DocState{}));
}

void TestReplaceAsksOnlyWhenDirty()
{
    EXPECT_TRUE(ReplaceNeedsConfirm(true));
    EXPECT_FALSE(ReplaceNeedsConfirm(false));
}

} // namespace

int main()
{
    TestPlainTextIsExact();
    TestOversizeIsLossy();
    TestFilteredBytesAreLossy();
    TestOutputCapIsLossy();
    TestSaveRefusal();
    TestLongPathBounded();
    TestSaveTargetAndAsk();
    TestDocSame();
    TestReplaceAsksOnlyWhenDirty();
    return ::duetos_host_test::finish_main("notes_doc");
}
