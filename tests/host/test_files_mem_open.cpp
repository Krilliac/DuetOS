/*
 * Hosted test for the Files open-by-content rule (kernel/apps/files.h
 * PickMemOpenTarget): every view opens a non-launchable file by what its
 * bytes are, not by its extension, and an empty stage never reaches Notes
 * (it would replace the user's document with nothing).
 */

#include "apps/files.h"
#include "host_test_helper.h"

namespace
{

using duetos::u32;
using duetos::u8;
using duetos::apps::files::MemOpenTarget;
using duetos::apps::files::PickMemOpenTarget;

void TestTextGoesToNotes()
{
    // Extension-less man-page-like text: the RAM view has no ".TXT" to key on.
    const u8 text[] = "LS(1)\nNAME\n    ls - list directory\n";
    EXPECT_TRUE(PickMemOpenTarget(text, sizeof(text) - 1) == MemOpenTarget::Notes);
    const u8 one[] = {'x'};
    EXPECT_TRUE(PickMemOpenTarget(one, 1) == MemOpenTarget::Notes);
}

void TestBinaryGoesToHexView()
{
    const u8 nul[] = {'a', 'b', 0, 'c'};
    EXPECT_TRUE(PickMemOpenTarget(nul, sizeof(nul)) == MemOpenTarget::HexView);
    const u8 elf[] = {0x7F, 'E', 'L', 'F', 2, 1, 1, 0};
    EXPECT_TRUE(PickMemOpenTarget(elf, sizeof(elf)) == MemOpenTarget::HexView);
    const u8 png[] = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};
    EXPECT_TRUE(PickMemOpenTarget(png, sizeof(png)) == MemOpenTarget::HexView);
    const u8 mz[] = {'M', 'Z', 0x90, 0x00};
    EXPECT_TRUE(PickMemOpenTarget(mz, sizeof(mz)) == MemOpenTarget::HexView);
    const u8 bmp[] = {'B', 'M', 0x36, 0x00, 0x00, 0x00, 0x00, 0x00};
    EXPECT_TRUE(PickMemOpenTarget(bmp, sizeof(bmp)) == MemOpenTarget::HexView);
}

void TestEmptyStageIsRefused()
{
    // An empty file and a copy that returned 0 bytes look the same: neither
    // may be handed to Notes or HexView.
    const u8 text[] = "abc";
    EXPECT_TRUE(PickMemOpenTarget(nullptr, 0) == MemOpenTarget::Refuse);
    EXPECT_TRUE(PickMemOpenTarget(text, 0) == MemOpenTarget::Refuse);
    EXPECT_TRUE(PickMemOpenTarget(nullptr, 5) == MemOpenTarget::Refuse);
}

} // namespace

int main()
{
    TestTextGoesToNotes();
    TestBinaryGoesToHexView();
    TestEmptyStageIsRefused();
    return ::duetos_host_test::finish_main("files_mem_open");
}
