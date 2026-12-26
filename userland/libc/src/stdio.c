/*
 * DuetOS — userland stdio helpers, v0.
 *
 * Companion to `include/stdio.h`. Every output path eventually
 * lands in `write(STDOUT_FILENO, ...)`. The format spec is a
 * tight subset (see header) — a future workload that needs the
 * full ISO C printf surface gets a separate dedicated library.
 */

#include "stdio.h"
#include "string.h"
#include "unistd.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

size_t puts_char(char c)
{
    char buf[1] = {c};
    const ssize_t rc = write(STDOUT_FILENO, buf, 1);
    return rc > 0 ? (size_t)rc : 0;
}

size_t puts_str(const char* s)
{
    if (s == NULL)
        return 0;
    const size_t n = strlen(s);
    if (n == 0)
        return 0;
    const ssize_t rc = write(STDOUT_FILENO, s, n);
    return rc > 0 ? (size_t)rc : 0;
}

/* Convert unsigned `u` into base-10 ASCII at `out` (caller-sized buffer
 * of at least 20 bytes for ULONG_MAX). Returns the number of bytes
 * written. */
static size_t format_unsigned_decimal(unsigned long u, char* out)
{
    char tmp[24];
    size_t n = 0;
    if (u == 0)
    {
        tmp[n++] = '0';
    }
    while (u > 0 && n < sizeof(tmp))
    {
        tmp[n++] = (char)('0' + (u % 10));
        u /= 10;
    }
    size_t w = 0;
    while (n > 0)
        out[w++] = tmp[--n];
    return w;
}

/* Convert signed `v` into base-10 ASCII at `out` (caller-sized buffer
 * of at least 21 bytes for LONG_MIN). Returns the number of bytes
 * written. */
static size_t format_decimal(long v, char* out)
{
    if (v < 0)
    {
        out[0] = '-';
        /* Unsigned negation: well-defined for LONG_MIN, no signed overflow. */
        return 1 + format_unsigned_decimal(0ul - (unsigned long)v, out + 1);
    }
    return format_unsigned_decimal((unsigned long)v, out);
}

size_t print_int(long v)
{
    char buf[24];
    const size_t w = format_decimal(v, buf);
    const ssize_t rc = write(STDOUT_FILENO, buf, w);
    return rc > 0 ? (size_t)rc : 0;
}

/* Format `v` as hex into `out`. Always emits at least one digit;
 * pads with leading zeros up to `width` (capped at 16). When
 * `prefix` is non-zero, prepends "0x". Returns bytes written. */
static size_t format_hex(unsigned long v, unsigned width, int prefix, char* out)
{
    static const char kHex[] = "0123456789abcdef";
    if (width > 16)
        width = 16;
    char tmp[16];
    size_t n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v > 0 && n < sizeof(tmp))
    {
        tmp[n++] = kHex[v & 0xF];
        v >>= 4;
    }
    /* Pad. */
    while (n < width && n < sizeof(tmp))
        tmp[n++] = '0';
    size_t w = 0;
    if (prefix)
    {
        out[w++] = '0';
        out[w++] = 'x';
    }
    while (n > 0)
        out[w++] = tmp[--n];
    return w;
}

size_t print_hex(unsigned long v, unsigned width)
{
    char buf[24];
    const size_t w = format_hex(v, width, /*prefix=*/(width != 0 || v != 0) ? 1 : 0, buf);
    const ssize_t rc = write(STDOUT_FILENO, buf, w);
    return rc > 0 ? (size_t)rc : 0;
}

/* print_fmt and println collect their output here and hands it to write() once, so a
 * line from one program is not split by another's. Output longer than the
 * buffer goes out in buffer-sized pieces. */
typedef struct
{
    char data[512];
    size_t len;
    size_t total; /* bytes write() accepted */
} FmtOut;

static void fmt_flush(FmtOut* out)
{
    if (out->len == 0)
        return;
    const ssize_t rc = write(STDOUT_FILENO, out->data, out->len);
    if (rc > 0)
        out->total += (size_t)rc;
    out->len = 0;
}

static void fmt_put(FmtOut* out, const char* s, size_t n)
{
    for (size_t i = 0; i < n; ++i)
    {
        if (out->len == sizeof(out->data))
            fmt_flush(out);
        out->data[out->len++] = s[i];
    }
}

size_t println(const char* s)
{
    FmtOut out;
    out.len = 0;
    out.total = 0;
    if (s != NULL)
        fmt_put(&out, s, strlen(s));
    fmt_put(&out, "\n", 1);
    fmt_flush(&out);
    return out.total;
}

/* Tiny printf — see header for the supported specifier subset. */
size_t print_fmt(const char* fmt, ...)
{
    if (fmt == NULL)
        return 0;
    va_list ap;
    va_start(ap, fmt);
    FmtOut out;
    out.len = 0;
    out.total = 0;
    for (; *fmt != '\0'; ++fmt)
    {
        if (*fmt != '%')
        {
            fmt_put(&out, fmt, 1);
            continue;
        }
        ++fmt; /* past '%' */
        int is_long = 0;
        if (*fmt == 'l')
        {
            is_long = 1;
            ++fmt;
        }
        char buf[24];
        switch (*fmt)
        {
        case 's':
        {
            const char* s = va_arg(ap, const char*);
            if (s == NULL)
                s = "(null)";
            fmt_put(&out, s, strlen(s));
            break;
        }
        case 'c':
        {
            buf[0] = (char)va_arg(ap, int);
            fmt_put(&out, buf, 1);
            break;
        }
        case 'd':
        {
            const long v = is_long ? va_arg(ap, long) : (long)va_arg(ap, int);
            fmt_put(&out, buf, format_decimal(v, buf));
            break;
        }
        case 'u':
        {
            const unsigned long u = is_long ? va_arg(ap, unsigned long) : (unsigned long)va_arg(ap, unsigned);
            fmt_put(&out, buf, format_unsigned_decimal(u, buf));
            break;
        }
        case 'x':
        {
            const unsigned long v = is_long ? va_arg(ap, unsigned long) : (unsigned long)va_arg(ap, unsigned);
            fmt_put(&out, buf, format_hex(v, 0, /*prefix=*/0, buf));
            break;
        }
        case 'p':
        {
            void* p = va_arg(ap, void*);
            fmt_put(&out, buf, format_hex((unsigned long)p, 16, /*prefix=*/1, buf));
            break;
        }
        case '%':
        {
            fmt_put(&out, "%", 1);
            break;
        }
        default:
            /* Echo the unrecognised directive verbatim so
             * mistakes are visible. */
            fmt_put(&out, "%", 1);
            fmt_put(&out, fmt, *fmt != '\0' ? 1 : 0);
            break;
        }
        if (*fmt == '\0')
            break;
    }
    fmt_flush(&out);
    va_end(ap);
    return out.total;
}
