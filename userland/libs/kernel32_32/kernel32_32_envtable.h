/*
 * userland/libs/kernel32_32/kernel32_32_envtable.h
 *
 * Freestanding pure-logic core of the i386 (PE32) kernel32 companion's
 * process environment: a fixed-capacity, case-insensitive NAME=VALUE
 * table plus the Win32 contracts layered on it (Get / Set / Expand /
 * block builder / kernel-block parser). No syscalls, no globals, no
 * allocation — so the hosted unit test (tests/host/test_wow64_parity.cpp)
 * can include this header directly and pin the behaviour without a
 * kernel or a PE32 process, exactly as kernel32_32_paths.h does for the
 * file surface.
 *
 * Callers: kernel32_32_env.c (which owns the single per-process table,
 * its spinlock, the lazy seeding and the heap-backed environment
 * blocks).
 *
 * Width handling: every entry point takes a `wide` flag instead of
 * being stamped out twice. A strings are treated as Latin-1 bytes (the
 * same low-byte widening the 64-bit kernel32 uses); a wide character
 * that does not fit a byte becomes '?' on the way out to an A buffer.
 * The table itself always stores UTF-16 code units, so a W caller
 * round-trips non-ASCII values losslessly.
 *
 * Error codes are the Win32 numbers themselves (not an enum of our
 * own) so the DLL can hand them straight to SetLastError.
 *
 * i386 note: nothing here uses a 64-bit local, so no function in this
 * header can force an EBP frame pointer into a TU that also issues a
 * 6-argument duet_syscall6.
 */

#ifndef DUETOS_KERNEL32_32_ENVTABLE_H
#define DUETOS_KERNEL32_32_ENVTABLE_H

#define DUET32_ENV_MAX 32      /* slots in the per-process table */
#define DUET32_ENV_NAME_MAX 48 /* name capacity, including the NUL */
#define DUET32_ENV_VAL_MAX 260 /* value capacity, including the NUL */

#define DUET32_ENV_OK 0u
#define DUET32_ENV_ERR_NOT_ENOUGH_MEMORY 8u  /* ERROR_NOT_ENOUGH_MEMORY */
#define DUET32_ENV_ERR_INVALID_PARAMETER 87u /* ERROR_INVALID_PARAMETER */
#define DUET32_ENV_ERR_ENVVAR_NOT_FOUND 203u /* ERROR_ENVVAR_NOT_FOUND */

typedef struct Duet32EnvSlot
{
    unsigned short name[DUET32_ENV_NAME_MAX];
    unsigned short val[DUET32_ENV_VAL_MAX];
    int in_use;
} Duet32EnvSlot;

typedef struct Duet32EnvTable
{
    Duet32EnvSlot slots[DUET32_ENV_MAX];
} Duet32EnvTable;

/* ------------------------------------------------------------------
 * Width-agnostic character access
 * ------------------------------------------------------------------ */

static inline unsigned Duet32EnvCh(const void* p, int wide, unsigned i)
{
    return wide ? (unsigned)((const unsigned short*)p)[i] : (unsigned)((const unsigned char*)p)[i];
}

static inline void Duet32EnvPut(void* p, int wide, unsigned i, unsigned c)
{
    if (wide)
        ((unsigned short*)p)[i] = (unsigned short)c;
    else
        ((unsigned char*)p)[i] = (unsigned char)(c < 0x100u ? c : (unsigned)'?');
}

static inline unsigned Duet32EnvLen(const void* p, int wide)
{
    unsigned n = 0;
    while (Duet32EnvCh(p, wide, n) != 0)
        ++n;
    return n;
}

/* ASCII-only case fold — environment names compare case-insensitively
 * but the table never folds non-ASCII (matches the 64-bit kernel32). */
static inline unsigned Duet32EnvFold(unsigned c)
{
    return (c >= (unsigned)'A' && c <= (unsigned)'Z') ? c + 32u : c;
}

/* ------------------------------------------------------------------
 * Table primitives
 * ------------------------------------------------------------------ */

static inline void Duet32EnvClear(Duet32EnvTable* t)
{
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
    {
        t->slots[i].in_use = 0;
        t->slots[i].name[0] = 0;
        t->slots[i].val[0] = 0;
    }
}

/* Index of the slot whose name equals name[0..nlen) case-insensitively,
 * or -1. `name` need not be NUL-terminated at nlen. */
static inline int Duet32EnvFindN(const Duet32EnvTable* t, const void* name, int wide, unsigned nlen)
{
    if (nlen >= DUET32_ENV_NAME_MAX)
        return -1; /* no stored name can be this long */
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
    {
        if (!t->slots[i].in_use)
            continue;
        unsigned k = 0;
        for (; k < nlen; ++k)
        {
            const unsigned a = Duet32EnvFold(t->slots[i].name[k]);
            const unsigned b = Duet32EnvFold(Duet32EnvCh(name, wide, k));
            if (a == 0 || a != b)
                break;
        }
        if (k == nlen && t->slots[i].name[nlen] == 0)
            return (int)i;
    }
    return -1;
}

/* Valid variable names are non-empty and contain no '='. Returns the
 * length, or 0 when the name is NULL / empty / has an '='. */
static inline unsigned Duet32EnvNameLen(const void* name, int wide)
{
    if (name == 0)
        return 0;
    unsigned n = 0;
    for (;; ++n)
    {
        const unsigned c = Duet32EnvCh(name, wide, n);
        if (c == 0)
            return n;
        if (c == (unsigned)'=')
            return 0;
    }
}

/* Insert, update or delete. `val == 0` deletes. `vlen` is ignored on
 * delete. Returns 0 or the Win32 error to report. */
static inline unsigned Duet32EnvSetN(Duet32EnvTable* t, const void* name, int nwide, unsigned nlen, const void* val,
                                     int vwide, unsigned vlen)
{
    if (nlen == 0)
        return DUET32_ENV_ERR_INVALID_PARAMETER;
    const int idx = Duet32EnvFindN(t, name, nwide, nlen);
    if (val == 0)
    {
        if (idx < 0)
            return DUET32_ENV_OK; /* Win32 & 64-bit kernel32: deleting an absent var succeeds */
        t->slots[idx].in_use = 0;
        t->slots[idx].name[0] = 0;
        t->slots[idx].val[0] = 0;
        return DUET32_ENV_OK;
    }
    /* Reject rather than silently truncate: a half-stored PATH is worse
     * than a refused SetEnvironmentVariable. */
    if (nlen >= DUET32_ENV_NAME_MAX || vlen >= DUET32_ENV_VAL_MAX)
        return DUET32_ENV_ERR_NOT_ENOUGH_MEMORY;
    int slot = idx;
    if (slot < 0)
    {
        for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
        {
            if (!t->slots[i].in_use)
            {
                slot = (int)i;
                break;
            }
        }
        if (slot < 0)
            return DUET32_ENV_ERR_NOT_ENOUGH_MEMORY;
        for (unsigned k = 0; k < nlen; ++k)
            t->slots[slot].name[k] = (unsigned short)Duet32EnvCh(name, nwide, k);
        t->slots[slot].name[nlen] = 0;
    }
    for (unsigned k = 0; k < vlen; ++k)
        t->slots[slot].val[k] = (unsigned short)Duet32EnvCh(val, vwide, k);
    t->slots[slot].val[vlen] = 0;
    t->slots[slot].in_use = 1;
    return DUET32_ENV_OK;
}

static inline unsigned Duet32EnvSet(Duet32EnvTable* t, const void* name, int nwide, const void* val, int vwide)
{
    const unsigned nlen = Duet32EnvNameLen(name, nwide);
    if (nlen == 0)
        return DUET32_ENV_ERR_INVALID_PARAMETER;
    return Duet32EnvSetN(t, name, nwide, nlen, val, vwide, val ? Duet32EnvLen(val, vwide) : 0u);
}

/*
 * GetEnvironmentVariable contract.
 *   found, value fits   -> returns length (excluding NUL), `*err` = 0.
 *   found, too small    -> returns length + 1 (the size needed), buffer
 *                          untouched, `*err` = 0.
 *   not found / bad name-> returns 0, `*err` = ERROR_ENVVAR_NOT_FOUND.
 * An empty value returns 0 with `*err` = 0 — callers tell it apart from
 * "not found" by GetLastError, which the DLL clears in that case.
 */
static inline unsigned Duet32EnvGet(const Duet32EnvTable* t, const void* name, int nwide, void* buf, int bwide,
                                    unsigned size, unsigned* err)
{
    *err = DUET32_ENV_OK;
    const unsigned nlen = Duet32EnvNameLen(name, nwide);
    const int idx = nlen ? Duet32EnvFindN(t, name, nwide, nlen) : -1;
    if (idx < 0)
    {
        *err = DUET32_ENV_ERR_ENVVAR_NOT_FOUND;
        return 0;
    }
    unsigned vlen = 0;
    while (t->slots[idx].val[vlen] != 0)
        ++vlen;
    if (buf == 0 || size < vlen + 1u)
        return vlen + 1u;
    for (unsigned k = 0; k < vlen; ++k)
        Duet32EnvPut(buf, bwide, k, t->slots[idx].val[k]);
    Duet32EnvPut(buf, bwide, vlen, 0);
    return vlen;
}

/*
 * Build the "NAME=VALUE\0NAME=VALUE\0\0" block. Returns the number of
 * code units the block needs (an empty environment is "\0\0", i.e. 2).
 * Writes only when `out` is non-NULL and `cap` is large enough.
 */
static inline unsigned Duet32EnvBuildBlock(const Duet32EnvTable* t, void* out, int wide, unsigned cap)
{
    unsigned total = 0;
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
    {
        if (!t->slots[i].in_use)
            continue;
        unsigned nlen = 0;
        while (t->slots[i].name[nlen] != 0)
            ++nlen;
        unsigned vlen = 0;
        while (t->slots[i].val[vlen] != 0)
            ++vlen;
        total += nlen + 1u + vlen + 1u;
    }
    total += 1u; /* the list terminator */
    if (total < 2u)
        total = 2u;
    if (out == 0 || cap < total)
        return total;
    unsigned o = 0;
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
    {
        if (!t->slots[i].in_use)
            continue;
        for (unsigned k = 0; t->slots[i].name[k] != 0; ++k)
            Duet32EnvPut(out, wide, o++, t->slots[i].name[k]);
        Duet32EnvPut(out, wide, o++, (unsigned)'=');
        for (unsigned k = 0; t->slots[i].val[k] != 0; ++k)
            Duet32EnvPut(out, wide, o++, t->slots[i].val[k]);
        Duet32EnvPut(out, wide, o++, 0);
    }
    Duet32EnvPut(out, wide, o++, 0);
    if (o < 2u)
        Duet32EnvPut(out, wide, o++, 0);
    return total;
}

/*
 * Merge a kernel-provided wide "NAME=VALUE\0...\0\0" block (the proc-env
 * page's envBlockW, kernel/subsystems/win32/proc_env.h) into the table.
 * Bounded by `max_units`; an entry that runs off the end of the window
 * is dropped. Entries with an empty name or a leading '=' (cmd's
 * "=C:=..." drive cwd records) are skipped. Returns the number of
 * entries merged. Today the kernel ships an empty block, so this is a
 * forward-compatible seed: the day the kernel populates it, PE32
 * processes see it without a DLL change.
 */
static inline unsigned Duet32EnvMergeBlockW(Duet32EnvTable* t, const unsigned short* block, unsigned max_units)
{
    if (block == 0)
        return 0;
    unsigned merged = 0;
    unsigned pos = 0;
    while (pos < max_units && block[pos] != 0)
    {
        unsigned end = pos;
        while (end < max_units && block[end] != 0)
            ++end;
        if (end >= max_units)
            break; /* unterminated at the window edge */
        unsigned eq = pos;
        while (eq < end && block[eq] != (unsigned short)'=')
            ++eq;
        if (eq > pos && eq < end)
        {
            if (Duet32EnvSetN(t, &block[pos], 1, eq - pos, &block[eq + 1], 1, end - eq - 1u) == DUET32_ENV_OK)
                ++merged;
        }
        pos = end + 1u;
    }
    return merged;
}

/* Seed one ASCII NAME/VALUE pair (used for the built-in defaults). */
static inline unsigned Duet32EnvSeedA(Duet32EnvTable* t, const char* name, const char* val)
{
    return Duet32EnvSet(t, name, 0, val, 0);
}

/*
 * The built-in defaults. They mirror the 64-bit kernel32's seed list
 * (userland/libs/kernel32/kernel32_env.c) so a PE32 and a PE32+ process
 * see the same world, with the two deliberate WoW64 differences real
 * Windows has too: a 32-bit process reports PROCESSOR_ARCHITECTURE=x86
 * and additionally carries PROCESSOR_ARCHITEW6432=AMD64.
 */
static inline void Duet32EnvSeedDefaults(Duet32EnvTable* t)
{
    (void)Duet32EnvSeedA(t, "PATH", "X:\\System32;X:\\");
    (void)Duet32EnvSeedA(t, "OS", "DuetOS");
    (void)Duet32EnvSeedA(t, "USERNAME", "user");
    (void)Duet32EnvSeedA(t, "USERDOMAIN", "DUETOS");
    (void)Duet32EnvSeedA(t, "COMPUTERNAME", "DUETOS");
    (void)Duet32EnvSeedA(t, "SystemRoot", "X:\\");
    (void)Duet32EnvSeedA(t, "windir", "X:\\");
    (void)Duet32EnvSeedA(t, "TEMP", "X:\\");
    (void)Duet32EnvSeedA(t, "TMP", "X:\\");
    (void)Duet32EnvSeedA(t, "USERPROFILE", "X:\\Users\\user");
    (void)Duet32EnvSeedA(t, "PROCESSOR_ARCHITECTURE", "x86");
    (void)Duet32EnvSeedA(t, "PROCESSOR_ARCHITEW6432", "AMD64");
}

/* ------------------------------------------------------------------
 * ExpandEnvironmentStrings
 * ------------------------------------------------------------------ */

/* One pass over `src`. Counts the output units (excluding the NUL) and,
 * when `write` is set, stores them into `dst`. `%NAME%` is replaced
 * when NAME exists; an unknown or unterminated reference is copied
 * verbatim, as Win32 does. */
static inline unsigned Duet32EnvExpandPass(const Duet32EnvTable* t, const void* src, int swide, void* dst, int dwide,
                                           int write)
{
    unsigned out = 0;
    unsigned i = 0;
    for (;;)
    {
        const unsigned c = Duet32EnvCh(src, swide, i);
        if (c == 0)
            break;
        if (c == (unsigned)'%')
        {
            unsigned k = 0;
            while (k < DUET32_ENV_NAME_MAX - 1u)
            {
                const unsigned d = Duet32EnvCh(src, swide, i + 1u + k);
                if (d == 0 || d == (unsigned)'%')
                    break;
                ++k;
            }
            if (k > 0 && Duet32EnvCh(src, swide, i + 1u + k) == (unsigned)'%')
            {
                int has_eq = 0;
                for (unsigned m = 0; m < k; ++m)
                {
                    if (Duet32EnvCh(src, swide, i + 1u + m) == (unsigned)'=')
                        has_eq = 1;
                }
                const int idx =
                    has_eq ? -1 : Duet32EnvFindN(t, (const char*)src + (swide ? 2u : 1u) * (i + 1u), swide, k);
                if (idx >= 0)
                {
                    for (unsigned m = 0; t->slots[idx].val[m] != 0; ++m)
                    {
                        if (write)
                            Duet32EnvPut(dst, dwide, out, t->slots[idx].val[m]);
                        ++out;
                    }
                    i += k + 2u;
                    continue;
                }
                /* Unmatched "%...%": leave the closing '%' unconsumed so a
                 * following "%VAR%" (e.g. "100% %OS%" or "%NOPE%%OS%")
                 * still expands, matching Windows RtlExpandEnvironmentStrings. */
                for (unsigned m = 0; m < k + 1u; ++m)
                {
                    if (write)
                        Duet32EnvPut(dst, dwide, out, Duet32EnvCh(src, swide, i + m));
                    ++out;
                }
                i += k + 1u;
                continue;
            }
        }
        if (write)
            Duet32EnvPut(dst, dwide, out, c);
        ++out;
        ++i;
    }
    if (write)
        Duet32EnvPut(dst, dwide, out, 0);
    return out;
}

/* Win32 contract: returns the size needed (characters, including the
 * NUL). `dst` is written only when the whole expansion fits in `size`.
 * Returns 0 for a NULL source. */
static inline unsigned Duet32EnvExpand(const Duet32EnvTable* t, const void* src, int swide, void* dst, int dwide,
                                       unsigned size)
{
    if (src == 0)
        return 0;
    const unsigned need = Duet32EnvExpandPass(t, src, swide, 0, dwide, 0) + 1u;
    if (dst != 0 && size >= need)
        (void)Duet32EnvExpandPass(t, src, swide, dst, dwide, 1);
    return need;
}

#endif /* DUETOS_KERNEL32_32_ENVTABLE_H */
