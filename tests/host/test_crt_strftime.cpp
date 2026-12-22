// The formatter shared by ucrtbase and msvcrt takes broken-down CRT fields.
#include "host_test_helper.h"
#include "userland/libs/common/crt_strftime.h"

#include <array>
#include <cstring>
#include <string>

namespace
{
// Sunday, 7 April 2024, the 98th day of a leap year.
auto Format(char* dst, size_t cap, const char* fmt, int hour = 13)
{
    return duet_strftime_format(dst, cap, fmt, 9, 5, hour, 7, 3, 124, 0, 97);
}

template <size_t N> void Check(const char* fmt, const char (&expected)[N], int hour = 13)
{
    std::array<char, N + 2> buf;
    buf.fill('@');
    EXPECT_EQ(Format(buf.data() + 1, N, fmt, hour), N - 1);
    EXPECT_TRUE(std::memcmp(buf.data() + 1, expected, N) == 0);
    EXPECT_EQ(buf.front(), '@');
    EXPECT_EQ(buf.back(), '@');

    buf.fill('@');
    EXPECT_EQ(Format(buf.data() + 1, N - 1, fmt, hour), 0u);
    EXPECT_EQ(buf[1], '\0');
    EXPECT_EQ(buf.front(), '@');
    EXPECT_EQ(buf[N], '@');
}
} // namespace

void TestHashFlagAndWeekCodes()
{
    char buf[64];
    auto at = [&buf](const char* fmt, int sec, int min, int hour, int mday, int mon, int year, int wday, int yday)
    {
        buf[0] = '?';
        (void)duet_strftime_format(buf, sizeof(buf), fmt, sec, min, hour, mday, mon, year, wday, yday);
        return std::string(buf);
    };
    // Monday 5 January 2026.
    EXPECT_TRUE(at("%#d/%#m", 0, 0, 0, 5, 0, 126, 1, 4) == "5/1");
    EXPECT_TRUE(at("%#I:%M %#S %#j %#y %#H", 9, 5, 13, 5, 0, 126, 1, 4) == "1:05 9 5 26 13");
    EXPECT_TRUE(at("%#B %#p", 0, 0, 1, 5, 0, 126, 1, 4) == "January AM"); // ignored elsewhere
    // The composite codes and %V drop the zeros in every field, as the Windows UCRT does.
    EXPECT_TRUE(at("%#D|%#F", 9, 5, 13, 5, 0, 126, 1, 4) == "1/5/26|2026-1-5");
    EXPECT_TRUE(at("%#r|%#R|%#T|%#V", 9, 5, 13, 5, 0, 126, 1, 4) == "1:5:9 PM|13:5|13:5:9|2");
    EXPECT_TRUE(at("%#X|%D|%F|%r|%V", 9, 5, 13, 5, 0, 126, 1, 4) == "13:05:09|01/05/26|2026-01-05|01:05:09 PM|02");
    EXPECT_TRUE(at("%#x", 0, 0, 0, 5, 0, 126, 1, 4) == "Monday, January 05, 2026");
    EXPECT_TRUE(at("%#c", 9, 5, 13, 5, 0, 126, 1, 4) == "Monday, January 05, 2026 13:05:09");
    EXPECT_TRUE(at("%r", 9, 5, 13, 5, 0, 126, 1, 4) == "01:05:09 PM");
    // ISO 8601 week dates around new year.
    EXPECT_TRUE(at("%G-W%V %g", 0, 0, 0, 1, 0, 127, 5, 0) == "2026-W53 26"); // Fri 2027-01-01
    EXPECT_TRUE(at("%G-W%V", 0, 0, 0, 29, 11, 125, 1, 362) == "2026-W01");   // Mon 2025-12-29
    EXPECT_TRUE(at("%G-W%V", 0, 0, 0, 31, 11, 126, 4, 364) == "2026-W53");   // Thu 2026-12-31
    EXPECT_TRUE(at("%G-W%V", 0, 0, 0, 30, 11, 124, 1, 364) == "2025-W01");   // Mon 2024-12-30
    // The UCRT ignores # on %g: Wednesday 2003-01-08 keeps both digits.
    EXPECT_TRUE(at("%#g|%g|%#G", 0, 0, 0, 8, 0, 103, 3, 7) == "03|03|2003");
    // 1 January on each weekday: week 1 starts on the first Sunday / Monday.
    for (int wday = 0; wday < 7; ++wday)
    {
        const std::string want = std::string(wday == 0 ? "01" : "00") + " " + (wday == 1 ? "01" : "00");
        EXPECT_TRUE(at("%U %W", 0, 0, 0, 1, 0, 126, wday, 0) == want);
    }
}

int main()
{
    TestHashFlagAndWeekCodes();
    Check("__?DATE?__=\"%Y-%m-%d\"", "__?DATE?__=\"2024-04-07\"");
    Check("__?DATE_NUM?__=%Y%m%d", "__?DATE_NUM?__=20240407");
    Check("__?TIME?__=\"%H:%M:%S\"", "__?TIME?__=\"13:05:09\"");
    Check("__?TIME_NUM?__=%H%M%S", "__?TIME_NUM?__=130509");
    Check("literal [%%]", "literal [%]");
    Check("%F %T %R %D", "2024-04-07 13:05:09 13:05 04/07/24");
    Check("%c", "Sun Apr  7 13:05:09 2024");
    Check("%a/%A %b/%B", "Sun/Sunday Apr/April");
    Check("%I %p", "12 AM", 0);
    Check("%I %p", "12 PM", 12);
    Check("%I:%M %p", "01:05 PM");
    Check("%j %w %u", "098 0 7");
    Check("%z %Z", "+0000 UTC");
    Check("%EY-%Om-%Od", "2024-04-07");

    char ch = '!';
    EXPECT_EQ(Format(nullptr, 1, "%Y"), 0u);
    EXPECT_EQ(Format(&ch, 0, "%Y"), 0u);
    EXPECT_EQ(ch, '!');
    EXPECT_EQ(Format(&ch, 1, nullptr), 0u);
    EXPECT_EQ(ch, '\0');
    return duetos_host_test::finish_main("crt_strftime");
}
