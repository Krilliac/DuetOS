#pragma once

#include "util/types.h"

/*
 * GUI fuzz driver — a self-driving stress harness that pumps a
 * seeded, randomised stream of keyboard + mouse events through the
 * live desktop dispatch (kbd-reader / mouse-reader in
 * kernel/core/boot_tasks.cpp) to shake out crashes in the window
 * manager, widgets, menus, calendar, console and hotkey paths.
 *
 *   - Armed only when the kernel cmdline contains `gui-fuzz` (or
 *     `gui-fuzz=<seconds>`; default 20s). Optional `gui-fuzz-seed=
 *     <n>` (decimal, `0x`-prefixed hex, or bare hex with a-f) makes
 *     a failing run byte-for-byte reproducible.
 *   - No-op on a normal boot — a missing token costs nothing.
 *   - Waits for the login session to open (pair with `autologin=1`)
 *     and verifies a live framebuffer is attached before injecting,
 *     failing closed via a non-PASS isa-debug-exit status otherwise.
 *   - Emits `[gui-fuzz] start ...`, periodic `[gui-fuzz] t=...`
 *     progress, and a terminal `[gui-fuzz] complete iters=...`
 *     sentinel, then exits QEMU via the isa-debug-exit device so a
 *     headless run terminates deterministically. A panic / oops /
 *     triple-fault during the run is caught by the normal
 *     boot-log regression scan.
 */

namespace duetos::security
{

inline constexpr u8 kGuiFuzzExitPass = 0x10u;

/// Parse whitespace-delimited `key=value` (or bare `key`) from `cmdline`.
constexpr bool GuiFuzzCmdlineGet(const char* cmdline, const char* key, char* out, u32 cap)
{
    if (cmdline == nullptr || key == nullptr || out == nullptr || cap == 0)
    {
        return false;
    }
    out[0] = '\0';
    const char* p = cmdline;
    while (*p != '\0')
    {
        while (*p == ' ' || *p == '\t')
        {
            ++p;
        }
        if (*p == '\0')
        {
            break;
        }
        const char* tok = p;
        while (*p != '\0' && *p != ' ' && *p != '\t')
        {
            ++p;
        }
        const char* k = key;
        const char* q = tok;
        while (*k != '\0' && q < p && *q == *k)
        {
            ++k;
            ++q;
        }
        if (*k == '\0' && q < p && *q == '=')
        {
            ++q;
            u32 n = 0;
            while (q < p && n + 1 < cap)
            {
                out[n++] = *q++;
            }
            out[n] = '\0';
            return true;
        }
        if (*k == '\0' && q == p)
        {
            out[0] = '\0';
            return true;
        }
    }
    return false;
}

/// Parse a fuzz seed:
///   - `0x` / `0X` prefix -> strict base-16 (requires >= 1 hex digit).
///   - digits-only (`0-9`) -> strict base-10.
///   - bare hex digits containing `a-f` / `A-F` -> strict base-16.
/// Rejects null/empty strings, invalid characters, and u64 overflow.
constexpr bool GuiFuzzParseSeed(const char* s, u64* out)
{
    if (s == nullptr || out == nullptr || s[0] == '\0')
    {
        return false;
    }
    bool explicit_hex = false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
    {
        explicit_hex = true;
        s += 2;
        if (s[0] == '\0')
        {
            return false;
        }
    }
    bool has_hex_letter = false;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        if (c >= '0' && c <= '9')
        {
            continue;
        }
        if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
        {
            has_hex_letter = true;
            continue;
        }
        return false;
    }
    const u64 base = (explicit_hex || has_hex_letter) ? 16ULL : 10ULL;
    constexpr u64 kMaxU64 = ~0ULL;
    u64 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        u64 d = 0;
        if (c >= '0' && c <= '9')
        {
            d = static_cast<u64>(c - '0');
        }
        else if (c >= 'a' && c <= 'f')
        {
            d = static_cast<u64>(c - 'a' + 10);
        }
        else
        {
            d = static_cast<u64>(c - 'A' + 10);
        }
        if (v > (kMaxU64 - d) / base)
        {
            return false;
        }
        v = v * base + d;
    }
    *out = v;
    return true;
}

/// Strict unsigned base-10 u32 parser with overflow rejection.
constexpr bool GuiFuzzParseU32Dec(const char* s, u32* out)
{
    if (s == nullptr || out == nullptr || s[0] == '\0')
    {
        return false;
    }
    constexpr u32 kMaxU32 = ~0u;
    u32 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return false;
        }
        const u32 d = static_cast<u32>(s[i] - '0');
        if (v > (kMaxU32 - d) / 10u)
        {
            return false;
        }
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

/// Parse the cmdline; if `gui-fuzz` is present, spawn the fuzz
/// runner task. Call AFTER the kbd-reader + mouse-reader tasks are
/// live (otherwise the injection rings have no drainer). Idempotent.
void GuiFuzzArm(const char* cmdline);

} // namespace duetos::security
