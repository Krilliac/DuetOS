/*
 * userland/apps/smoke_common.h - shared verdict plumbing for the
 * mingw-built PE-compat smoke battery (userland/apps/build-smokes.sh
 * APPS map).
 *
 * Contract with kernel/proc/ring3_smoke.cpp's PE-compat battery:
 * every row prints exactly one "[ring3-<name>] PASS" or
 * "[ring3-<name>] FAIL" line, in a SINGLE console write (the battery
 * observer PeCompatSmokeObserve scans one SYS_WRITE buffer for it).
 * The verdict is derived from the checks this process actually
 * performed. It is never printed unconditionally:
 *
 *   SmokeExpect(ok, pass_text, fail_text)  prints the result tail of a
 *                                          "[tag] step = " line and
 *                                          counts the step if !ok
 *   SmokeFail(text)                        prints a failure line and counts it
 *   SmokeAbort(label, reason)              early "[label] FAIL reason", exit 1
 *   SmokeSkip(label, reason)               early "[label] SKIP reason", exit 0:
 *                                          the checks cannot run on this boot;
 *                                          the row counts as skipped, not passed
 *   SmokeVerdict(label) + SmokeExit()      the same, split around a delay
 *   SmokeFinish("ring3-<name>")            PASS iff no step failed;
 *                                          ExitProcess(0) / ExitProcess(1)
 *
 * A step whose API returns nothing must assert an observable
 * post-condition, or print a "= returned" note with no PASS word.
 * Callers must join any worker threads before SmokeFinish so a late
 * failure cannot be missed. tools/test/test-smoke-verdict-contract.py
 * enforces the rules statically.
 *
 * Freestanding: uses only kernel32 GetStdHandle / WriteConsoleA /
 * ExitProcess and the inline InterlockedIncrement. Compiles as C and
 * C++ so tests/host can build it against a shim windows.h.
 */
#ifndef DUETOS_SMOKE_COMMON_H
#define DUETOS_SMOKE_COMMON_H

#include <windows.h>

static volatile LONG g_smoke_failures = 0;

static inline DWORD SmokeStrLen(const char* s)
{
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    return len;
}

static inline void SmokeOut(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteConsoleA(h, s, SmokeStrLen(s), &written, 0);
}

/* Print pass_text or fail_text (the tail of a "[tag] step = " line) and
 * count the failure. Thread-safe: some smokes check from workers. The
 * condition is normalised to 0/1 by the macro so a pointer or a 64-bit
 * value is never truncated to int. */
static inline int SmokeExpectImpl(int ok, const char* pass_text, const char* fail_text)
{
    SmokeOut(ok ? pass_text : fail_text);
    if (!ok)
        InterlockedIncrement(&g_smoke_failures);
    return ok;
}
#define SmokeExpect(cond, pass_text, fail_text) SmokeExpectImpl((cond) ? 1 : 0, (pass_text), (fail_text))

static inline DWORD SmokeAppend(char* buf, DWORD len, DWORD cap, const char* s);

/* A whole verdict line in ONE write, so that no other task's output can land
 * between the label and the verdict that CI greps for. */
static inline int SmokeCheckImpl(const char* label, int ok, const char* pass_text, const char* fail_text)
{
    char line[256];
    DWORD len = SmokeAppend(line, 0, sizeof(line) - 1, label);
    len = SmokeAppend(line, len, sizeof(line) - 1, ok ? pass_text : fail_text);
    line[len] = '\0';
    SmokeOut(line);
    if (!ok)
        InterlockedIncrement(&g_smoke_failures);
    return ok;
}

#define SmokeCheck(label, cond, pass_text, fail_text) SmokeCheckImpl((label), (cond) ? 1 : 0, (pass_text), (fail_text))

/* Print a failure line (any text containing FAIL) and count it. Use this
 * for if/else and early-exit failure branches where SmokeExpect's
 * single-condition shape does not fit. */
static inline void SmokeFail(const char* text)
{
    SmokeOut(text);
    InterlockedIncrement(&g_smoke_failures);
}

static inline DWORD SmokeAppend(char* buf, DWORD len, DWORD cap, const char* s)
{
    while (*s != '\0' && len + 1 < cap)
        buf[len++] = *s++;
    buf[len] = '\0';
    return len;
}

/* Early-exit failure for a smoke that cannot continue (a setup step
 * failed). Emits "[label] FAIL <reason>" as ONE console write, which the
 * battery observer reads as the row's FAIL verdict, then exits 1. */
static inline void SmokeAbort(const char* label, const char* reason)
{
    char line[160];
    const DWORD cap = (DWORD)sizeof(line);
    DWORD len = 0;
    len = SmokeAppend(line, 0, cap, "[");
    len = SmokeAppend(line, len, cap, label);
    len = SmokeAppend(line, len, cap, "] FAIL");
    if (reason[0] != '\0')
    {
        len = SmokeAppend(line, len, cap, " ");
        len = SmokeAppend(line, len, cap, reason);
    }
    SmokeAppend(line, len, cap, "\r\n");
    SmokeOut(line);
    InterlockedIncrement(&g_smoke_failures);
    ExitProcess(1u);
}

/* Print the row verdict ("[label] PASS" or "[label] FAIL") derived from the
 * failure counter, without exiting. For smokes that must keep the process
 * alive after the verdict (e.g. a screenshot-settle sleep); pair with
 * SmokeExit(). Everyone else calls SmokeFinish(). */
static inline void SmokeVerdict(const char* label)
{
    const LONG failures = g_smoke_failures;
    char line[128];
    const DWORD cap = (DWORD)sizeof(line);
    DWORD len = 0;

    if (failures != 0)
    {
        /* Detail line deliberately avoids "[<label>]" so the battery
         * observer only ever sees one verdict token for this row. */
        char number[12];
        char digits[12];
        unsigned long v = (unsigned long)failures;
        int nd = 0;
        int i;
        do
        {
            digits[nd++] = (char)('0' + (v % 10));
            v /= 10;
        } while (v != 0 && nd < 11);
        for (i = 0; i < nd; ++i)
            number[i] = digits[nd - 1 - i];
        number[nd] = '\0';
        len = SmokeAppend(line, 0, cap, "[pe-smoke-verdict] label=");
        len = SmokeAppend(line, len, cap, label);
        len = SmokeAppend(line, len, cap, " failed_checks=");
        len = SmokeAppend(line, len, cap, number);
        SmokeAppend(line, len, cap, "\r\n");
        SmokeOut(line);
    }

    /* One buffer, one WriteConsoleA: the observer scans a single write
     * for "[label] PASS|FAIL". Labels are <= 48 chars
     * (kPeCompatLabelMax), so 128 bytes always fits the suffix. */
    len = SmokeAppend(line, 0, cap, "[");
    len = SmokeAppend(line, len, cap, label);
    SmokeAppend(line, len, cap, failures == 0 ? "] PASS\r\n" : "] FAIL\r\n");
    SmokeOut(line);
}

/* Exit 0 if no step failed, 1 otherwise. */
static inline void SmokeExit(void)
{
    ExitProcess(g_smoke_failures == 0 ? 0u : 1u);
}

static inline void SmokeFinish(const char* label)
{
    SmokeVerdict(label);
    SmokeExit();
}

/* The state of the machine, not a defect, keeps the checks from running.
 * One console write, read by the battery observer as the row's outcome. A
 * check that already failed is not hidden: the row then reports FAIL. */
static inline void SmokeSkip(const char* label, const char* reason)
{
    char line[160];
    const DWORD cap = (DWORD)sizeof(line);
    DWORD len = 0;
    if (g_smoke_failures != 0)
    {
        SmokeFinish(label);
        return;
    }
    len = SmokeAppend(line, 0, cap, "[");
    len = SmokeAppend(line, len, cap, label);
    len = SmokeAppend(line, len, cap, "] SKIP ");
    len = SmokeAppend(line, len, cap, reason);
    SmokeAppend(line, len, cap, "\r\n");
    SmokeOut(line);
    ExitProcess(0u);
}

#endif /* DUETOS_SMOKE_COMMON_H */
