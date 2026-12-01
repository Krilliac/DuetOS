#pragma once

/*
 * Freestanding strftime formatter shared by ucrtbase.dll and msvcrt.dll
 * (and directly unit-testable on the host).
 *
 * Preserves literal characters verbatim and expands standard POSIX/C89/C99
 * conversion specifiers from broken-down time fields. Returns the number of
 * bytes written (excluding the terminating NUL), or 0 if the formatted result
 * would exceed `maxsize - 1` (leaving `str` NUL-terminated when maxsize > 0).
 */

static inline int duet_strftime_push(char* dst, unsigned long long maxsize, unsigned long long* pos, char c)
{
    if (*pos + 1 >= maxsize)
        return 0;
    dst[(*pos)++] = c;
    return 1;
}

static inline int duet_strftime_push_str(char* dst, unsigned long long maxsize, unsigned long long* pos, const char* s)
{
    while (*s)
    {
        if (!duet_strftime_push(dst, maxsize, pos, *s++))
            return 0;
    }
    return 1;
}

static inline int duet_strftime_push_uint(char* dst, unsigned long long maxsize, unsigned long long* pos, int val,
                                          int width, char pad)
{
    if (val < 0)
        val = 0;
    char tmp[16];
    int n = 0;
    unsigned int u = (unsigned int)val;
    do
    {
        tmp[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u != 0u && n < 15);
    while (n < width && n < 15)
        tmp[n++] = pad;
    while (n > 0)
    {
        if (!duet_strftime_push(dst, maxsize, pos, tmp[--n]))
            return 0;
    }
    return 1;
}

static inline unsigned long long duet_strftime_format(char* str, unsigned long long maxsize, const char* fmt, int sec,
                                                      int min, int hour, int mday, int mon, int year, int wday,
                                                      int yday)
{
    static const char* const kWdayAbbr[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char* const kWdayFull[7] = {"Sunday",   "Monday", "Tuesday", "Wednesday",
                                             "Thursday", "Friday", "Saturday"};
    static const char* const kMonAbbr[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    static const char* const kMonFull[12] = {"January", "February", "March",     "April",   "May",      "June",
                                             "July",    "August",   "September", "October", "November", "December"};

    if (!str || maxsize == 0)
        return 0;
    str[0] = '\0';
    if (!fmt)
        return 0;

    const int full_year = year + 1900;
    const int month_1 = (mon >= 0 && mon <= 11) ? (mon + 1) : 1;
    const int day_1 = (mday >= 1 && mday <= 31) ? mday : 1;
    const int wd = (wday >= 0 && wday <= 6) ? wday : 0;
    const int mn = (mon >= 0 && mon <= 11) ? mon : 0;
    const int hr = (hour >= 0 && hour <= 23) ? hour : 0;
    const int mi = (min >= 0 && min <= 59) ? min : 0;
    const int sc = (sec >= 0 && sec <= 60) ? sec : 0;
    const int yd = (yday >= 0 && yday <= 365) ? (yday + 1) : 1;

    unsigned long long pos = 0;
    for (const char* p = fmt; *p != '\0'; ++p)
    {
        if (*p != '%')
        {
            if (!duet_strftime_push(str, maxsize, &pos, *p))
            {
                str[0] = '\0';
                return 0;
            }
            continue;
        }
        ++p;
        if (*p == 'E' || *p == 'O')
            ++p;
        if (*p == '\0')
            break;

        int ok = 1;
        switch (*p)
        {
        case '%':
            ok = duet_strftime_push(str, maxsize, &pos, '%');
            break;
        case 'Y':
            ok = duet_strftime_push_uint(str, maxsize, &pos, full_year, 4, '0');
            break;
        case 'y':
            ok = duet_strftime_push_uint(str, maxsize, &pos, full_year % 100, 2, '0');
            break;
        case 'C':
            ok = duet_strftime_push_uint(str, maxsize, &pos, full_year / 100, 2, '0');
            break;
        case 'm':
            ok = duet_strftime_push_uint(str, maxsize, &pos, month_1, 2, '0');
            break;
        case 'd':
            ok = duet_strftime_push_uint(str, maxsize, &pos, day_1, 2, '0');
            break;
        case 'e':
            ok = duet_strftime_push_uint(str, maxsize, &pos, day_1, 2, ' ');
            break;
        case 'H':
            ok = duet_strftime_push_uint(str, maxsize, &pos, hr, 2, '0');
            break;
        case 'I':
        {
            int h12 = hr % 12;
            if (h12 == 0)
                h12 = 12;
            ok = duet_strftime_push_uint(str, maxsize, &pos, h12, 2, '0');
            break;
        }
        case 'M':
            ok = duet_strftime_push_uint(str, maxsize, &pos, mi, 2, '0');
            break;
        case 'S':
            ok = duet_strftime_push_uint(str, maxsize, &pos, sc, 2, '0');
            break;
        case 'p':
            ok = duet_strftime_push_str(str, maxsize, &pos, hr < 12 ? "AM" : "PM");
            break;
        case 'a':
            ok = duet_strftime_push_str(str, maxsize, &pos, kWdayAbbr[wd]);
            break;
        case 'A':
            ok = duet_strftime_push_str(str, maxsize, &pos, kWdayFull[wd]);
            break;
        case 'b':
        case 'h':
            ok = duet_strftime_push_str(str, maxsize, &pos, kMonAbbr[mn]);
            break;
        case 'B':
            ok = duet_strftime_push_str(str, maxsize, &pos, kMonFull[mn]);
            break;
        case 'j':
            ok = duet_strftime_push_uint(str, maxsize, &pos, yd, 3, '0');
            break;
        case 'w':
            ok = duet_strftime_push_uint(str, maxsize, &pos, wd, 1, '0');
            break;
        case 'u':
            ok = duet_strftime_push_uint(str, maxsize, &pos, wd == 0 ? 7 : wd, 1, '0');
            break;
        case 'F':
            ok = duet_strftime_push_uint(str, maxsize, &pos, full_year, 4, '0') &&
                 duet_strftime_push(str, maxsize, &pos, '-') &&
                 duet_strftime_push_uint(str, maxsize, &pos, month_1, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, '-') &&
                 duet_strftime_push_uint(str, maxsize, &pos, day_1, 2, '0');
            break;
        case 'T':
        case 'X':
            ok = duet_strftime_push_uint(str, maxsize, &pos, hr, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ':') &&
                 duet_strftime_push_uint(str, maxsize, &pos, mi, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ':') && duet_strftime_push_uint(str, maxsize, &pos, sc, 2, '0');
            break;
        case 'R':
            ok = duet_strftime_push_uint(str, maxsize, &pos, hr, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ':') && duet_strftime_push_uint(str, maxsize, &pos, mi, 2, '0');
            break;
        case 'D':
        case 'x':
            ok = duet_strftime_push_uint(str, maxsize, &pos, month_1, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, '/') &&
                 duet_strftime_push_uint(str, maxsize, &pos, day_1, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, '/') &&
                 duet_strftime_push_uint(str, maxsize, &pos, full_year % 100, 2, '0');
            break;
        case 'c':
            ok = duet_strftime_push_str(str, maxsize, &pos, kWdayAbbr[wd]) &&
                 duet_strftime_push(str, maxsize, &pos, ' ') &&
                 duet_strftime_push_str(str, maxsize, &pos, kMonAbbr[mn]) &&
                 duet_strftime_push(str, maxsize, &pos, ' ') &&
                 duet_strftime_push_uint(str, maxsize, &pos, day_1, 2, ' ') &&
                 duet_strftime_push(str, maxsize, &pos, ' ') &&
                 duet_strftime_push_uint(str, maxsize, &pos, hr, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ':') &&
                 duet_strftime_push_uint(str, maxsize, &pos, mi, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ':') &&
                 duet_strftime_push_uint(str, maxsize, &pos, sc, 2, '0') &&
                 duet_strftime_push(str, maxsize, &pos, ' ') &&
                 duet_strftime_push_uint(str, maxsize, &pos, full_year, 4, '0');
            break;
        case 'z':
            ok = duet_strftime_push_str(str, maxsize, &pos, "+0000");
            break;
        case 'Z':
            ok = duet_strftime_push_str(str, maxsize, &pos, "UTC");
            break;
        case 'n':
            ok = duet_strftime_push(str, maxsize, &pos, '\n');
            break;
        case 't':
            ok = duet_strftime_push(str, maxsize, &pos, '\t');
            break;
        default:
            ok = duet_strftime_push(str, maxsize, &pos, '%') && duet_strftime_push(str, maxsize, &pos, *p);
            break;
        }
        if (!ok)
        {
            str[0] = '\0';
            return 0;
        }
    }
    str[pos] = '\0';
    return pos;
}
