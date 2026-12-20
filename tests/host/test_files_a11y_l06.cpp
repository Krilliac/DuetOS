/*
 * Hosted test for kernel/apps/files_a11y.h (lane L06).
 *
 * Files reported nothing to the screen reader: a narrator user could not
 * tell which row was selected. files.cpp now speaks the selected row through
 * the two pieces tested here: the spoken line, and the speak-once rule that
 * keeps nested input entry points and mouse moves from repeating it.
 */

#include "apps/files_a11y.h"
#include "host_test_helper.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::apps::files::a11y;

void TestSpokenLine()
{
    char out[kSelectionTextCap] = {};

    FormatSelectionAnnouncement("REPORT.TXT", 2u, 12u, out, sizeof(out));
    EXPECT_STREQ(out, "REPORT.TXT, 3 of 12");

    FormatSelectionAnnouncement("docs", 0u, 1u, out, sizeof(out));
    EXPECT_STREQ(out, "docs, 1 of 1");

    // Empty list, and a row with no readable name.
    FormatSelectionAnnouncement("ignored", 0u, 0u, out, sizeof(out));
    EXPECT_STREQ(out, "no items");
    FormatSelectionAnnouncement(nullptr, 4u, 9u, out, sizeof(out));
    EXPECT_STREQ(out, "5 of 9");
    FormatSelectionAnnouncement("", 4u, 9u, out, sizeof(out));
    EXPECT_STREQ(out, "5 of 9");

    // A selection past the end is reported as the last row, never "13 of 12".
    FormatSelectionAnnouncement("x", 40u, 12u, out, sizeof(out));
    EXPECT_STREQ(out, "x, 12 of 12");
}

void TestLongNameKeepsThePosition()
{
    char out[kSelectionTextCap] = {};
    const std::string long_name(127, 'A');
    FormatSelectionAnnouncement(long_name.c_str(), 99u, 255u, out, sizeof(out));
    const std::string got(out);
    EXPECT_EQ(got.size(), static_cast<size_t>(kSelectionTextCap - 1u));
    const std::string tail = ", 100 of 255";
    EXPECT_TRUE(got.size() > tail.size() && got.compare(got.size() - tail.size(), tail.size(), tail) == 0);

    // The cut never lands inside a UTF-8 sequence: 25 two-byte characters
    // put a lead byte exactly on the 51-byte name budget of this line.
    std::string accents;
    for (int i = 0; i < 40; ++i)
    {
        accents += "\xC3\xA9";
    }
    FormatSelectionAnnouncement(accents.c_str(), 99u, 255u, out, sizeof(out));
    const std::string got2(out);
    const size_t comma = got2.find(", 100 of 255");
    EXPECT_NE(comma, std::string::npos);
    EXPECT_EQ(comma % 2u, static_cast<size_t>(0)); // whole characters only
    EXPECT_EQ(static_cast<unsigned char>(got2[comma - 1u]), 0xA9u);

    // A buffer too small for a name still carries the position.
    char tiny[8] = {};
    FormatSelectionAnnouncement("NAME", 0u, 3u, tiny, sizeof(tiny));
    EXPECT_STREQ(tiny, "1 of 3");

    // Zero capacity and null output are ignored.
    FormatSelectionAnnouncement("NAME", 0u, 3u, tiny, 0u);
    FormatSelectionAnnouncement("NAME", 0u, 3u, nullptr, 8u);
    EXPECT_STREQ(tiny, "1 of 3");
}

void TestSpeakOnce()
{
    SelectionAnnouncer a{};

    // First line is spoken; the same line in the same view is not.
    EXPECT_TRUE(a.ShouldSpeak(1u, "a.txt, 1 of 3"));
    EXPECT_FALSE(a.ShouldSpeak(1u, "a.txt, 1 of 3"));
    // A different row is.
    EXPECT_TRUE(a.ShouldSpeak(1u, "b.txt, 2 of 3"));
    // The same words in another view (another folder depth or drive) are.
    EXPECT_TRUE(a.ShouldSpeak(2u, "b.txt, 2 of 3"));
    EXPECT_FALSE(a.ShouldSpeak(2u, "b.txt, 2 of 3"));
    // Null text never speaks and does not disturb the record.
    EXPECT_FALSE(a.ShouldSpeak(2u, nullptr));
    EXPECT_FALSE(a.ShouldSpeak(2u, "b.txt, 2 of 3"));
    // Forget makes the same line speak again.
    a.Forget();
    EXPECT_TRUE(a.ShouldSpeak(2u, "b.txt, 2 of 3"));
}

void TestOnlyOutermostEntryPointSpeaks()
{
    SelectionAnnouncer a{};
    a.Enter(); // FilesOnDoubleClick
    a.Enter(); // ... calls FilesFeedChar
    EXPECT_FALSE(a.Leave());
    EXPECT_TRUE(a.Leave());
    // An unbalanced Leave does not wrap the depth.
    EXPECT_TRUE(a.Leave());
    a.Enter();
    EXPECT_TRUE(a.Leave());
}

} // namespace

int main()
{
    TestSpokenLine();
    TestLongNameKeepsThePosition();
    TestSpeakOnce();
    TestOnlyOutermostEntryPointSpeaks();
    return ::duetos_host_test::finish_main("files_a11y_l06");
}
