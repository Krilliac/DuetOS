// test_files_search_filter.cpp — hosted ASan+UBSan unit tests for
// kernel/apps/files_filter.h (live case-insensitive directory/process
// filter, bounded query buffer, smooth wheel clamping, Notes Find, and
// Notes cursor status formatting).

#include "host_test_helper.h"

#include "apps/files_filter.h"

#include <cstdint>
#include <cstring>

using namespace duetos_host_test;
namespace ux = duetos::apps::ux;

using duetos::i32;
using duetos::u32;

int main()
{
    // 1. Case-insensitive substring matching (Files + Taskman live filter).
    EXPECT_TRUE(ux::ContainsCi("SHOT0001.BMP", nullptr));
    EXPECT_TRUE(ux::ContainsCi("SHOT0001.BMP", ""));
    EXPECT_TRUE(ux::ContainsCi("SHOT0001.BMP", "shot"));
    EXPECT_TRUE(ux::ContainsCi("SHOT0001.BMP", "0001"));
    EXPECT_TRUE(ux::ContainsCi("SHOT0001.BMP", ".bmp"));
    EXPECT_TRUE(ux::ContainsCi("serviced", "VICE"));
    EXPECT_FALSE(ux::ContainsCi("SHOT0001.BMP", "notes"));
    EXPECT_FALSE(ux::ContainsCi("a.b", "a.b.c"));
    EXPECT_FALSE(ux::ContainsCi(nullptr, "a"));
    EXPECT_TRUE(ux::ContainsCi(nullptr, ""));

    // 2. QueryBuffer bounds, control-char rejection, Backspace, Clear.
    ux::QueryBuffer<8> q{};
    EXPECT_FALSE(q.Append('\n'));
    EXPECT_FALSE(q.Append(static_cast<char>(0x08)));
    EXPECT_FALSE(q.Append(static_cast<char>(0x7F)));
    EXPECT_TRUE(q.Append('a'));
    EXPECT_TRUE(q.Append('b'));
    EXPECT_TRUE(q.Append('c'));
    EXPECT_TRUE(q.Append('d'));
    EXPECT_TRUE(q.Append('e'));
    EXPECT_TRUE(q.Append('f'));
    EXPECT_TRUE(q.Append('g'));
    EXPECT_FALSE(q.Append('h')); // cap - 1 == 7
    EXPECT_EQ(q.len, u32(7));
    EXPECT_EQ(std::strcmp(q.buf, "abcdefg"), 0);
    EXPECT_TRUE(q.active);

    EXPECT_TRUE(q.Backspace());
    EXPECT_EQ(q.len, u32(6));
    EXPECT_EQ(std::strcmp(q.buf, "abcdef"), 0);

    q.Set("0123456789");
    EXPECT_EQ(q.len, u32(7));
    EXPECT_EQ(std::strcmp(q.buf, "0123456"), 0);

    q.Set(nullptr);
    EXPECT_EQ(q.len, u32(0));
    EXPECT_FALSE(q.active);

    q.focused = true;
    q.active = true;
    q.Append('x');
    q.Clear();
    EXPECT_EQ(q.len, u32(0));
    EXPECT_EQ(q.buf[0], '\0');
    EXPECT_FALSE(q.active);
    EXPECT_FALSE(q.focused);

    // 3. ClampSelection & smooth WheelStepSelection.
    EXPECT_EQ(ux::ClampSelection(5, 0), u32(0));
    EXPECT_EQ(ux::ClampSelection(5, 3), u32(2));
    EXPECT_EQ(ux::ClampSelection(1, 3), u32(1));

    EXPECT_EQ(ux::WheelStepSelection(0, 0, -1), u32(0));
    EXPECT_EQ(ux::WheelStepSelection(0, 10, -1), u32(3));
    EXPECT_EQ(ux::WheelStepSelection(3, 10, -2), u32(9));
    EXPECT_EQ(ux::WheelStepSelection(8, 10, -5), u32(9));
    EXPECT_EQ(ux::WheelStepSelection(5, 10, 1), u32(2));
    EXPECT_EQ(ux::WheelStepSelection(2, 10, 5), u32(0));
    EXPECT_EQ(ux::WheelStepSelection(4, 10, -1, 1), u32(5)); // Shift+wheel 1-row step
    EXPECT_EQ(ux::WheelStepSelection(2, 10, -1000000), u32(9));
    EXPECT_EQ(ux::WheelStepSelection(8, 10, 1000000), u32(0));
    EXPECT_EQ(ux::WheelStepSelection(8, 10, INT32_MIN), u32(9));
    EXPECT_EQ(ux::WheelStepViewTop(15, 30, 10, INT32_MIN), u32(20));
    EXPECT_EQ(ux::WheelStepBackOffset(5, 64, INT32_MIN), u32(0));

    // 4. WheelStepViewTop (Notes) & WheelStepBackOffset (Terminal / Sysmon).
    EXPECT_EQ(ux::WheelStepViewTop(0, 10, 10, -1), u32(0));
    EXPECT_EQ(ux::WheelStepViewTop(0, 5, 10, -1), u32(0));
    EXPECT_EQ(ux::WheelStepViewTop(0, 30, 10, -1), u32(3));
    EXPECT_EQ(ux::WheelStepViewTop(18, 30, 10, -2), u32(20));
    EXPECT_EQ(ux::WheelStepViewTop(20, 30, 10, 1), u32(17));
    EXPECT_EQ(ux::WheelStepViewTop(1, 30, 10, 5), u32(0));

    EXPECT_EQ(ux::WheelStepBackOffset(0, 64, 1), u32(3));
    EXPECT_EQ(ux::WheelStepBackOffset(62, 64, 5), u32(64));
    EXPECT_EQ(ux::WheelStepBackOffset(10, 64, -2), u32(4));
    EXPECT_EQ(ux::WheelStepBackOffset(2, 64, -5), u32(0));
    EXPECT_EQ(ux::WheelStepBackOffset(0, 64, -1), u32(0));

    // 5. Case-insensitive FindForwardCi & non-overlapping ComputeFindStats.
    const char* doc = "Alpha beta\nALPHA gamma\naaa";
    const u32 dlen = static_cast<u32>(std::strlen(doc));
    EXPECT_EQ(ux::FindForwardCi(doc, dlen, 0, "alpha", 5), u32(0));
    EXPECT_EQ(ux::FindForwardCi(doc, dlen, 1, "alpha", 5), u32(11));
    EXPECT_EQ(ux::FindForwardCi(doc, dlen, 12, "alpha", 5), static_cast<u32>(-1));
    EXPECT_EQ(ux::FindForwardCi(doc, dlen, 0, "", 0), static_cast<u32>(-1));

    u32 total = 99;
    u32 cur = 99;
    EXPECT_TRUE(ux::ComputeFindStats(doc, dlen, "alpha", 5, 11, &total, &cur));
    EXPECT_EQ(total, u32(2));
    EXPECT_EQ(cur, u32(2));

    // Non-overlapping count: "aa" in trailing "aaa" counts once.
    EXPECT_TRUE(ux::ComputeFindStats("aaa", 3, "aa", 2, 0, &total, &cur));
    EXPECT_EQ(total, u32(1));
    EXPECT_EQ(cur, u32(1));

    EXPECT_FALSE(ux::ComputeFindStats(doc, dlen, "missing", 7, 0, &total, &cur));
    EXPECT_EQ(total, u32(0));
    EXPECT_EQ(cur, u32(0));

    // 6. Notes status line formatter + small buffer truncation safety.
    char status[64];
    ux::FormatNotesStatus(status, sizeof(status), "NOTES.TXT", false, 1, 1, 0);
    EXPECT_EQ(std::strcmp(status, "NOTES.TXT  Ln 1, Col 1 | 0 chars"), 0);

    ux::FormatNotesStatus(status, sizeof(status), "NOTES.TXT", true, 12, 34, 1);
    EXPECT_EQ(std::strcmp(status, "NOTES.TXT*  Ln 12, Col 34 | 1 char"), 0);

    char tiny[8];
    ux::FormatNotesStatus(tiny, sizeof(tiny), "NOTES.TXT", true, 99, 99, 1024);
    EXPECT_EQ(tiny[sizeof(tiny) - 1], '\0');

    return finish_main("files_search_filter");
}
