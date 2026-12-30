/*
 * msvcrt_names.c - formatting, conversion and clock names that msvcrt.dll did
 * not export. A program that imported one ran the loader's miss stub, which
 * returns 0 and leaves the buffer unwritten. Built on the formatter and the
 * clock in msvcrt.c, so output and errno stay those of this DLL.
 */
typedef unsigned long long size_t;
typedef unsigned short wchar_t16;
typedef __builtin_va_list msvcrt_va_list;

/* As in msvcrt.c. */
struct msvcrt_tm
{
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};
void msvcrt_tm_from_time(long long t, struct msvcrt_tm* out);

__declspec(dllexport) int _vsnprintf(char* buf, size_t cap, const char* fmt, msvcrt_va_list ap);
__declspec(dllexport) int _vsnwprintf(wchar_t16* buf, size_t cap, const wchar_t16* wfmt, msvcrt_va_list ap);
__declspec(dllexport) long long atoll(const char* s);
__declspec(dllexport) long long _time64(long long* out);
__declspec(dllexport) int* _errno(void);

#define MSVCRT_NO_LIMIT ((size_t)0x7FFFFFFF)

__declspec(dllexport) int sprintf(char* buf, const char* fmt, ...)
{
    msvcrt_va_list ap;
    __builtin_va_start(ap, fmt);
    const int n = _vsnprintf(buf, MSVCRT_NO_LIMIT, fmt, ap);
    __builtin_va_end(ap);
    return n;
}

/* GAP: output of exactly `count` characters reports -1 and is terminated,
 * where Windows returns `count` without a terminator - revisit with a caller
 * that needs the unterminated form. */
__declspec(dllexport) int _snprintf(char* buf, size_t count, const char* fmt, ...)
{
    msvcrt_va_list ap;
    __builtin_va_start(ap, fmt);
    const int n = _vsnprintf(buf, count, fmt, ap);
    __builtin_va_end(ap);
    if (buf == (char*)0 && count == 0)
        return n; /* the sizing call */
    return n < 0 || (size_t)n >= count ? -1 : n;
}

/* msvcrt.dll keeps the pre-C99 form: no count argument. */
__declspec(dllexport) int swprintf(wchar_t16* buf, const wchar_t16* fmt, ...)
{
    msvcrt_va_list ap;
    __builtin_va_start(ap, fmt);
    const int n = _vsnwprintf(buf, MSVCRT_NO_LIMIT, fmt, ap);
    __builtin_va_end(ap);
    return n;
}

/* Digits of `value` in `radix`, most significant first, into out[34].
 * Returns the length; 0 for a radix outside 2..36. Only radix 10 is signed. */
static int msvcrt_digits(unsigned int value, int negative, int radix, char* out)
{
    char rev[34];
    int n = 0;
    if (radix < 2 || radix > 36)
    {
        out[0] = 0;
        return 0;
    }
    if (negative)
        value = 0u - value;
    do
    {
        const unsigned int d = value % (unsigned int)radix;
        rev[n++] = (char)(d < 10u ? '0' + d : 'a' + (d - 10u));
        value /= (unsigned int)radix;
    } while (value != 0u);
    if (negative)
        rev[n++] = '-';
    for (int i = 0; i < n; ++i)
        out[i] = rev[n - 1 - i];
    out[n] = 0;
    return n;
}

__declspec(dllexport) char* _itoa(int value, char* buf, int radix)
{
    if (buf != (char*)0)
        (void)msvcrt_digits((unsigned int)value, radix == 10 && value < 0, radix, buf);
    return buf;
}

/* `long` is 32 bits on Windows. */
__declspec(dllexport) char* _ltoa(long value, char* buf, int radix)
{
    return _itoa((int)value, buf, radix);
}

__declspec(dllexport) char* _ultoa(unsigned long value, char* buf, int radix)
{
    if (buf != (char*)0)
        (void)msvcrt_digits((unsigned int)value, 0, radix, buf);
    return buf;
}

__declspec(dllexport) wchar_t16* _itow(int value, wchar_t16* buf, int radix)
{
    char digits[35];
    if (buf == (wchar_t16*)0)
        return buf;
    const int n = msvcrt_digits((unsigned int)value, radix == 10 && value < 0, radix, digits);
    for (int i = 0; i <= n; ++i)
        buf[i] = (wchar_t16)(unsigned char)digits[i];
    return buf;
}

__declspec(dllexport) long long _atoi64(const char* s)
{
    return atoll(s);
}

__declspec(dllexport) long long time(long long* out)
{
    return _time64(out);
}

/* "ab" + separator, for the fixed-width clock strings. */
static char* msvcrt_two_digits(char* p, int v, char sep)
{
    p[0] = (char)('0' + v / 10 % 10);
    p[1] = (char)('0' + v % 10);
    p[2] = sep;
    return p + 3;
}

/* The time zone is UTC throughout this DLL (_tzname). */
__declspec(dllexport) char* _strtime(char* buf)
{
    if (buf == (char*)0)
        return buf;
    struct msvcrt_tm tm;
    msvcrt_tm_from_time(_time64((long long*)0), &tm);
    (void)msvcrt_two_digits(msvcrt_two_digits(msvcrt_two_digits(buf, tm.tm_hour, ':'), tm.tm_min, ':'), tm.tm_sec, 0);
    return buf;
}

__declspec(dllexport) char* _strdate(char* buf)
{
    if (buf == (char*)0)
        return buf;
    struct msvcrt_tm tm;
    msvcrt_tm_from_time(_time64((long long*)0), &tm);
    (void)msvcrt_two_digits(msvcrt_two_digits(msvcrt_two_digits(buf, tm.tm_mon + 1, '/'), tm.tm_mday, '/'), tm.tm_year,
                            0);
    return buf;
}

__declspec(dllexport) int _get_errno(int* value)
{
    if (value == (int*)0)
        return 22; /* EINVAL */
    *value = *_errno();
    return 0;
}
