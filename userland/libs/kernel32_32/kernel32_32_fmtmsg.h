/*
 * userland/libs/kernel32_32/kernel32_32_fmtmsg.h
 *
 * Pure freestanding Win32 FormatMessage insert-expansion engine (%1..%9,
 * optional !printf-spec!, escapes %%/%%n/%r/%t/%0, FORMAT_MESSAGE_FROM_STRING,
 * FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
 * FORMAT_MESSAGE_ARGUMENT_ARRAY).
 *
 * Shared between userland/libs/kernel32_32/kernel32_32_misc.c and host tests.
 */
#ifndef DUETOS_KERNEL32_32_FMTMSG_H
#define DUETOS_KERNEL32_32_FMTMSG_H

#define DUET_FM_ALLOCATE_BUFFER 0x00000100u
#define DUET_FM_IGNORE_INSERTS 0x00000200u
#define DUET_FM_FROM_STRING 0x00000400u
#define DUET_FM_FROM_SYSTEM 0x00001000u
#define DUET_FM_ARGUMENT_ARRAY 0x00002000u

#if defined(_WIN64) || defined(__x86_64__) || defined(__aarch64__)
typedef unsigned long long duet_fm_uptr;
#else
typedef unsigned long duet_fm_uptr;
#endif

static inline const char* duet_fm_system_message_a(unsigned int msg_id)
{
    switch (msg_id)
    {
    case 0u:
        return "The operation completed successfully.";
    case 1u:
        return "Incorrect function.";
    case 2u:
        return "The system cannot find the file specified.";
    case 3u:
        return "The system cannot find the path.";
    case 5u:
        return "Access is denied.";
    case 6u:
        return "The handle is invalid.";
    case 8u:
        return "Not enough memory resources are available to process this command.";
    case 18u:
        return "There are no more files.";
    case 32u:
        return "The process cannot access the file because it is being used by another process.";
    case 50u:
        return "The request is not supported.";
    case 80u:
        return "The file exists.";
    case 87u:
        return "The parameter is incorrect.";
    case 122u:
        return "The data area passed to a system call is too small.";
    case 126u:
        return "The specified module could not be found.";
    case 127u:
        return "The specified procedure could not be found.";
    case 183u:
        return "Cannot create a file when that file already exists.";
    case 234u:
        return "More data is available.";
    case 258u:
        return "The wait operation timed out.";
    default:
        return "Generic failure.";
    }
}

static inline void duet_fm_emit_w(unsigned short* out, unsigned int cap, unsigned int* pos, unsigned short ch)
{
    if (out != (unsigned short*)0 && *pos + 1u < cap)
        out[*pos] = ch;
    ++(*pos);
}

static inline void duet_fm_emit_a(char* out, unsigned int cap, unsigned int* pos, char ch)
{
    if (out != (char*)0 && *pos + 1u < cap)
        out[*pos] = ch;
    ++(*pos);
}

static inline unsigned int duet_fm_uint_to_str(char* tmp, unsigned int v, unsigned int base, int upper)
{
    const char* digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    unsigned int n = 0;
    do
    {
        tmp[n++] = digs[v % base];
        v /= base;
    } while (v != 0u && n < 16u);
    return n;
}

/* The width or precision at `tmpl[*k]`: digits, or '*' for the next argument
 * (`*idx`, which moves on). A number too large to matter stops growing, a
 * missing argument reads as 0. */
static inline int duet_fm_number(const unsigned short* tmpl, unsigned int* k, const duet_fm_uptr* args,
                                 unsigned int arg_count, unsigned int* idx)
{
    if (tmpl[*k] == (unsigned short)'*')
    {
        ++*k;
        const unsigned int at = (*idx)++;
        const int arg = args != (const duet_fm_uptr*)0 && at < arg_count ? (int)(unsigned int)args[at] : 0;
        return arg > 100000000 ? 100000000 : arg;
    }
    int v = 0;
    for (; tmpl[*k] >= (unsigned short)'0' && tmpl[*k] <= (unsigned short)'9'; ++*k)
        if (v < 100000000)
            v = v * 10 + (int)(tmpl[*k] - (unsigned short)'0');
    return v;
}

/* Core wide formatter: expands `%1..%9` (plus optional `!spec!`) from
 * `tmpl` (UTF-16) using `args` (array of pointer-sized values, 0-based for
 * %1..%9). Returns total character count needed (excluding NUL) and writes
 * NUL-terminated output into `out[0..cap)` when `out != NULL && cap > 0`. */
static inline unsigned int duet_fm_format_w(const unsigned short* tmpl, unsigned int flags, const duet_fm_uptr* args,
                                            unsigned int arg_count, int default_wide_str, unsigned short* out,
                                            unsigned int cap)
{
    unsigned int pos = 0;
    if (tmpl == (const unsigned short*)0)
        return 0;

    const int ignore_inserts = (flags & DUET_FM_IGNORE_INSERTS) != 0u;
    for (unsigned int i = 0; tmpl[i] != 0u; ++i)
    {
        if (tmpl[i] != (unsigned short)'%' || ignore_inserts)
        {
            duet_fm_emit_w(out, cap, &pos, tmpl[i]);
            continue;
        }
        const unsigned short next = tmpl[i + 1u];
        if (next == 0u)
        {
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'%');
            break;
        }
        if (next == (unsigned short)'%')
        {
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'%');
            ++i;
            continue;
        }
        if (next == (unsigned short)'0')
        {
            break; /* %0 terminates output without trailing newline */
        }
        if (next == (unsigned short)'n')
        {
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'\r');
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'\n');
            ++i;
            continue;
        }
        if (next == (unsigned short)'r')
        {
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'\r');
            ++i;
            continue;
        }
        if (next == (unsigned short)'t')
        {
            duet_fm_emit_w(out, cap, &pos, (unsigned short)'\t');
            ++i;
            continue;
        }
        if (next >= (unsigned short)'1' && next <= (unsigned short)'9')
        {
            unsigned int idx = (unsigned int)(next - (unsigned short)'1');
            i += 1u; /* advance onto digit */

            /* Optional !printf-spec! (e.g. %1!d!, %1!04X!, %1!hs!, %1!ls!, %1!.8s!, %1!*.*s!) */
            char spec = 's';
            int spec_wide = default_wide_str;
            int width = 0;
            int prec = -1; /* negative, also from '*': none given */
            int zero_pad = 0;
            int left = 0;
            if (tmpl[i + 1u] == (unsigned short)'!')
            {
                unsigned int j = i + 2u;
                while (tmpl[j] != 0u && tmpl[j] != (unsigned short)'!')
                    ++j;
                if (tmpl[j] == (unsigned short)'!')
                {
                    unsigned int k = i + 2u;
                    while (k < j && (tmpl[k] == (unsigned short)'-' || tmpl[k] == (unsigned short)'0'))
                    {
                        if (tmpl[k] == (unsigned short)'-')
                            left = 1;
                        else if (tmpl[k] == (unsigned short)'0')
                            zero_pad = 1;
                        ++k;
                    }
                    width = duet_fm_number(tmpl, &k, args, arg_count, &idx);
                    if (width < 0)
                    {
                        left = 1;
                        width = (int)(0u - (unsigned int)width);
                    }
                    if (tmpl[k] == (unsigned short)'.')
                    {
                        ++k;
                        prec = duet_fm_number(tmpl, &k, args, arg_count, &idx);
                    }
                    int sized = 0;
                    while (k < j && (tmpl[k] == (unsigned short)'l' || tmpl[k] == (unsigned short)'h' ||
                                     tmpl[k] == (unsigned short)'w'))
                    {
                        if (tmpl[k] == (unsigned short)'h')
                            spec_wide = 0;
                        else
                            spec_wide = 1;
                        sized = 1;
                        ++k;
                    }
                    if (k < j)
                    {
                        spec = (char)(tmpl[k] & 0xFFu);
                        if (spec == 'S' && !sized)
                            spec_wide = !default_wide_str;
                    }
                    i = j; /* advance onto closing '!' */
                }
            }

            if (args == (const duet_fm_uptr*)0 || idx >= arg_count)
                continue;
            const duet_fm_uptr val = args[idx];

            if (spec == 's' || spec == 'S')
            {
                if (spec_wide)
                {
                    const unsigned short* ws = (const unsigned short*)val;
                    unsigned int slen = 0;
                    if (ws != (const unsigned short*)0)
                    {
                        /* The precision bounds the reads too: the field
                         * need not be NUL-terminated. */
                        while ((prec < 0 || slen < (unsigned int)prec) && ws[slen] != 0u)
                            ++slen;
                    }
                    if (!left)
                    {
                        for (int p = (int)slen; p < width; ++p)
                            duet_fm_emit_w(out, cap, &pos, (unsigned short)' ');
                    }
                    for (unsigned int p = 0; p < slen; ++p)
                        duet_fm_emit_w(out, cap, &pos, ws[p]);
                    if (left)
                    {
                        for (int p = (int)slen; p < width; ++p)
                            duet_fm_emit_w(out, cap, &pos, (unsigned short)' ');
                    }
                }
                else
                {
                    const char* as = (const char*)val;
                    unsigned int slen = 0;
                    if (as != (const char*)0)
                    {
                        while ((prec < 0 || slen < (unsigned int)prec) && as[slen] != '\0')
                            ++slen;
                    }
                    if (!left)
                    {
                        for (int p = (int)slen; p < width; ++p)
                            duet_fm_emit_w(out, cap, &pos, (unsigned short)' ');
                    }
                    for (unsigned int p = 0; p < slen; ++p)
                        duet_fm_emit_w(out, cap, &pos, (unsigned short)(unsigned char)as[p]);
                    if (left)
                    {
                        for (int p = (int)slen; p < width; ++p)
                            duet_fm_emit_w(out, cap, &pos, (unsigned short)' ');
                    }
                }
            }
            else if (spec == 'c')
            {
                duet_fm_emit_w(out, cap, &pos, (unsigned short)(val & 0xFFFFu));
            }
            else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p')
            {
                char tmp[16];
                int neg = 0;
                unsigned int uval = (unsigned int)val;
                if (spec == 'd' || spec == 'i')
                {
                    int sval = (int)(unsigned int)val;
                    if (sval < 0)
                    {
                        neg = 1;
                        uval = (unsigned int)(-(sval + 1)) + 1u;
                    }
                    else
                    {
                        uval = (unsigned int)sval;
                    }
                }
                const unsigned int base = (spec == 'x' || spec == 'X' || spec == 'p') ? 16u : 10u;
                const int upper = (spec == 'X' || spec == 'p') ? 1 : 0;
                const unsigned int n = (prec == 0 && uval == 0u) ? 0u : duet_fm_uint_to_str(tmp, uval, base, upper);
                const int zeros = prec > (int)n ? prec - (int)n : 0; /* least number of digits */
                const int total = (int)n + zeros + (neg ? 1 : 0);
                const unsigned short pad = (zero_pad && !left && prec < 0) ? (unsigned short)'0' : (unsigned short)' ';
                if (neg && pad == (unsigned short)'0')
                    duet_fm_emit_w(out, cap, &pos, (unsigned short)'-');
                if (!left)
                {
                    for (int p = total; p < width; ++p)
                        duet_fm_emit_w(out, cap, &pos, pad);
                }
                if (neg && pad != (unsigned short)'0')
                    duet_fm_emit_w(out, cap, &pos, (unsigned short)'-');
                for (int p = 0; p < zeros; ++p)
                    duet_fm_emit_w(out, cap, &pos, (unsigned short)'0');
                for (unsigned int p = n; p > 0u; --p)
                    duet_fm_emit_w(out, cap, &pos, (unsigned short)(unsigned char)tmp[p - 1u]);
                if (left)
                {
                    for (int p = total; p < width; ++p)
                        duet_fm_emit_w(out, cap, &pos, (unsigned short)' ');
                }
            }
            continue;
        }
        /* Any other %<char> emits the literal character per FormatMessage rules. */
        duet_fm_emit_w(out, cap, &pos, next);
        ++i;
    }

    if (out != (unsigned short*)0 && cap > 0u)
        out[pos < cap ? pos : cap - 1u] = 0u;
    return pos;
}

#endif /* DUETOS_KERNEL32_32_FMTMSG_H */
