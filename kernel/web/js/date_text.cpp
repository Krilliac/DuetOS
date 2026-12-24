#include "web/js/date_text.h"

namespace duetos::web::js
{

namespace
{

constexpr const char* kMonths[12] = {"january", "february", "march",     "april",   "may",      "june",
                                     "july",    "august",   "september", "october", "november", "december"};
constexpr const char* kWeekdays[7] = {"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"};

struct Writer
{
    char* data;
    u32 len = 0;

    void Put(char c)
    {
        if (len < kDateTextMax)
            data[len++] = c;
    }
    void Put(const char* s)
    {
        for (; *s; ++s)
            Put(*s);
    }
    // The first three letters of a name, the first one in upper case.
    void PutName(const char* name)
    {
        Put(static_cast<char>(name[0] - 'a' + 'A'));
        Put(name[1]);
        Put(name[2]);
    }
    void PutNumber(i64 v, u32 width)
    {
        if (v < 0)
            Put('-');
        u64 mag = v < 0 ? 0 - static_cast<u64>(v) : static_cast<u64>(v);
        char tmp[20];
        u32 n = 0;
        do
        {
            tmp[n++] = static_cast<char>('0' + mag % 10);
            mag /= 10;
        } while (mag != 0);
        for (u32 k = n; k < width; ++k)
            Put('0');
        while (n != 0)
            Put(tmp[--n]);
    }
    void PutClock(const CivilTime& t)
    {
        PutNumber(t.hour, 2);
        Put(':');
        PutNumber(t.minute, 2);
        Put(':');
        PutNumber(t.second, 2);
    }
};

char Lower(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}
bool IsDigit(char c)
{
    return c >= '0' && c <= '9';
}
bool IsLetter(char c)
{
    return Lower(c) >= 'a' && Lower(c) <= 'z';
}

// Index of the name that `word` is, or starts with at least three letters of.
i32 NameIndex(const char* word, u32 len, const char* const* names, u32 count)
{
    if (len < 3)
        return -1;
    for (u32 n = 0; n < count; ++n)
    {
        u32 k = 0;
        while (k < len && names[n][k] != 0 && Lower(word[k]) == names[n][k])
            ++k;
        if (k == len)
            return static_cast<i32>(n);
    }
    return -1;
}

bool WordIs(const char* word, u32 len, const char* lit)
{
    u32 k = 0;
    while (k < len && lit[k] != 0 && Lower(word[k]) == lit[k])
        ++k;
    return k == len && lit[k] == 0;
}

// A run of at most 9 digits at s[i]; `digits` gets its length.
bool ReadNumber(const char* s, u32 len, u32& i, i64& value, u32& digits)
{
    const u32 start = i;
    value = 0;
    while (i < len && IsDigit(s[i]))
    {
        if (i - start >= 9)
            return false;
        value = value * 10 + (s[i] - '0');
        ++i;
    }
    digits = i - start;
    return digits != 0;
}

// A year written with one or two digits: 0..49 are 2000.., 50..99 are 1950..
i64 ShortYear(i64 value, u32 digits)
{
    if (digits > 2)
        return value;
    return value < 50 ? 2000 + value : 1900 + value;
}

} // namespace

u32 FormatDateText(DateText form, const CivilTime& t, char (&out)[kDateTextMax])
{
    Writer w{out};
    const bool pm = t.hour >= 12;
    const i64 hour12 = t.hour % 12 == 0 ? 12 : t.hour % 12;
    switch (form)
    {
    case DateText::Full:
    case DateText::DateOnly:
        w.PutName(kWeekdays[t.weekday]);
        w.Put(' ');
        w.PutName(kMonths[t.month]);
        w.Put(' ');
        w.PutNumber(t.day, 2);
        w.Put(' ');
        w.PutNumber(t.year, 4);
        if (form == DateText::DateOnly)
            break;
        w.Put(' ');
        [[fallthrough]];
    case DateText::TimeOnly:
        w.PutClock(t);
        w.Put(" GMT+0000 (Coordinated Universal Time)");
        break;
    case DateText::Utc:
        w.PutName(kWeekdays[t.weekday]);
        w.Put(", ");
        w.PutNumber(t.day, 2);
        w.Put(' ');
        w.PutName(kMonths[t.month]);
        w.Put(' ');
        w.PutNumber(t.year, 4);
        w.Put(' ');
        w.PutClock(t);
        w.Put(" GMT");
        break;
    case DateText::LocaleDate:
    case DateText::Locale:
        w.PutNumber(t.month + 1, 1);
        w.Put('/');
        w.PutNumber(t.day, 1);
        w.Put('/');
        w.PutNumber(t.year, 1);
        if (form == DateText::LocaleDate)
            break;
        w.Put(", ");
        [[fallthrough]];
    case DateText::LocaleTime:
        w.PutNumber(hour12, 1);
        w.Put(':');
        w.PutNumber(t.minute, 2);
        w.Put(':');
        w.PutNumber(t.second, 2);
        w.Put(pm ? " PM" : " AM");
        break;
    }
    return w.len;
}

bool ParseDateWords(const char* s, u32 len, WordDate& out)
{
    bool haveYear = false, haveMonth = false, haveDay = false, haveTime = false, haveZone = false;
    bool haveOffset = false, haveMeridiem = false;
    out = {};
    u32 i = 0;
    while (i < len)
    {
        const char c = s[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',')
        {
            ++i;
            continue;
        }
        if (c == '(') // a comment, to its closing parenthesis or the end
        {
            u32 depth = 0;
            do
            {
                if (s[i] == '(')
                    ++depth;
                else if (s[i] == ')')
                    --depth;
                ++i;
            } while (i < len && depth != 0);
            continue;
        }
        if (IsLetter(c))
        {
            const u32 start = i;
            while (i < len && IsLetter(s[i]))
                ++i;
            const char* word = s + start;
            const u32 n = i - start;
            if (i < len && s[i] == '.') // "Mar."
                ++i;
            const i32 month = NameIndex(word, n, kMonths, 12);
            if (month >= 0)
            {
                if (haveMonth)
                    return false;
                haveMonth = true;
                out.month = month;
            }
            else if (WordIs(word, n, "am") || WordIs(word, n, "pm"))
            {
                if (!haveTime || haveMeridiem || out.hour < 1 || out.hour > 12)
                    return false;
                haveMeridiem = true;
                out.hour = out.hour % 12 + (Lower(word[0]) == 'p' ? 12 : 0);
            }
            else if (WordIs(word, n, "gmt") || WordIs(word, n, "utc") || WordIs(word, n, "ut") || WordIs(word, n, "z"))
            {
                if (haveZone)
                    return false;
                haveZone = true;
            }
            else if (NameIndex(word, n, kWeekdays, 7) < 0)
            {
                return false;
            }
            continue;
        }
        if ((c == '+' || c == '-') && (haveTime || haveZone) && i + 1 < len && IsDigit(s[i + 1]))
        {
            // +hh, +hhmm or +hh:mm after a time or a zone name.
            ++i;
            i64 value = 0, minutes = 0;
            u32 digits = 0;
            if (haveOffset || !ReadNumber(s, len, i, value, digits) || (digits != 2 && digits != 4))
                return false;
            if (digits == 4)
            {
                minutes = value % 100;
                value /= 100;
            }
            else if (i < len && s[i] == ':')
            {
                ++i;
                if (!ReadNumber(s, len, i, minutes, digits) || digits != 2)
                    return false;
            }
            if (value > 23 || minutes > 59)
                return false;
            haveOffset = true;
            out.offsetMinutes = (value * 60 + minutes) * (c == '-' ? -1 : 1);
            continue;
        }
        if (c == '-') // "7-Mar-2025"
        {
            ++i;
            continue;
        }
        i64 value = 0;
        u32 digits = 0;
        if (!ReadNumber(s, len, i, value, digits))
            return false;
        if (i < len && s[i] == ':')
        {
            ++i;
            u32 minuteDigits = 0;
            if (haveTime || value > 23 || !ReadNumber(s, len, i, out.minute, minuteDigits) || out.minute > 59)
                return false;
            haveTime = true;
            out.hour = value;
            if (i < len && s[i] == ':')
            {
                ++i;
                u32 secondDigits = 0;
                if (!ReadNumber(s, len, i, out.second, secondDigits) || out.second > 59)
                    return false;
                if (i < len && s[i] == '.')
                {
                    ++i;
                    i64 scale = 100;
                    if (i >= len || !IsDigit(s[i]))
                        return false;
                    for (; i < len && IsDigit(s[i]); ++i, scale /= 10)
                        out.millis += (s[i] - '0') * scale; // digits past the third add 0
                }
            }
        }
        else if (i < len && s[i] == '/')
        {
            // month/day/year
            ++i;
            u32 dayDigits = 0, yearDigits = 0;
            if (haveMonth || haveDay || haveYear || value < 1 || value > 12 ||
                !ReadNumber(s, len, i, out.day, dayDigits) || i >= len || s[i] != '/')
                return false;
            ++i;
            if (!ReadNumber(s, len, i, out.year, yearDigits))
                return false;
            out.year = ShortYear(out.year, yearDigits);
            out.month = value - 1;
            haveMonth = haveDay = haveYear = true;
        }
        else if (digits >= 3 || value > 31 || haveDay)
        {
            if (haveYear)
                return false;
            haveYear = true;
            out.year = ShortYear(value, digits);
        }
        else
        {
            haveDay = true;
            out.day = value;
        }
    }
    return haveYear && haveMonth && haveDay && out.day >= 1 && out.day <= 31;
}

} // namespace duetos::web::js
