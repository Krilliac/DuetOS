// The formatter shared by ucrtbase and msvcrt takes broken-down CRT fields.
#include "host_test_helper.h"
#include "userland/libs/common/crt_strftime.h"

#include <array>
#include <cstring>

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

int main()
{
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
