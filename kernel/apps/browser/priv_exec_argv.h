#pragma once

#include "util/types.h"

/*
 * DuetOS — Privileged-Origin Mode structured child argv payload & validator.
 *
 * Pure, header-only, JS-free validation and packaging of bounded child argv
 * vectors (`argc <= kMaxPrivArgv`, per-arg length `< kMaxPrivArgLen`, NUL/
 * control-free, no shell metacharacter injection). Shared by
 * `kernel/web/priv_binding.{h,cpp}`, `kernel/apps/browser/priv_exec.{h,cpp}`,
 * and host unit tests without pulling in the JS interpreter or freestanding
 * `util/string.h`.
 */

namespace duetos::web::priv
{

inline constexpr duetos::u32 kMaxPrivArgv = 16;
inline constexpr duetos::u32 kMaxPrivArgLen = 128;

enum class PrivArgvStatus : duetos::u8
{
    Ok = 0,
    TooManyArgs = 1,
    ArgTooLong = 2,
    NullArg = 3,
    ControlOrNulRejected = 4,
    ShellMetaRejected = 5,
};

struct PrivExecArgv
{
    char args[kMaxPrivArgv][kMaxPrivArgLen] = {};
    duetos::u32 argc = 0;
    bool valid = false;

    const char* At(duetos::u32 i) const { return (valid && i < argc) ? args[i] : nullptr; }
};

/// Returns true iff `c` is a disallowed shell metacharacter that could enable
/// command chaining, substitution, or redirection injection if forwarded to a
/// shell-like consumer.
inline bool PrivArgvIsShellMeta(char c)
{
    switch (c)
    {
    case ';':
    case '|':
    case '&':
    case '$':
    case '`':
    case '<':
    case '>':
    case '(':
    case ')':
    case '{':
    case '}':
    case '!':
    case '*':
    case '?':
    case '\\':
    case '\'':
    case '"':
        return true;
    default:
        return false;
    }
}

/// Validate, sanitize-check (NUL-free, no ASCII control bytes, no shell
/// metacharacter injection, bounded argc <= kMaxPrivArgv and per-arg length
/// < kMaxPrivArgLen), and package `[argv, argv + argc)` into `*out`.
/// When `argLens` is non-null, checks exact byte spans (catching embedded NULs).
/// Fails closed on any violation (`out->valid = false`, `out->argc = 0`).
inline PrivArgvStatus ValidateAndPackagePrivArgv(const char* const* argv, const duetos::u32* argLens, duetos::u32 argc,
                                                 PrivExecArgv* out)
{
    if (out == nullptr)
        return PrivArgvStatus::NullArg;
    *out = PrivExecArgv{};
    if (argc > kMaxPrivArgv)
        return PrivArgvStatus::TooManyArgs;
    if (argc == 0u)
    {
        out->valid = true;
        return PrivArgvStatus::Ok;
    }
    if (argv == nullptr)
        return PrivArgvStatus::NullArg;

    for (duetos::u32 i = 0u; i < argc; ++i)
    {
        const char* s = argv[i];
        if (s == nullptr)
        {
            *out = PrivExecArgv{};
            return PrivArgvStatus::NullArg;
        }
        duetos::u32 len = 0u;
        if (argLens != nullptr)
        {
            len = argLens[i];
        }
        else
        {
            while (len < kMaxPrivArgLen && s[len] != '\0')
                ++len;
        }
        if (len >= kMaxPrivArgLen)
        {
            *out = PrivExecArgv{};
            return PrivArgvStatus::ArgTooLong;
        }
        for (duetos::u32 j = 0u; j < len; ++j)
        {
            const char c = s[j];
            const duetos::u8 uc = static_cast<duetos::u8>(c);
            if (uc <= 0x20u || uc >= 0x7Fu)
            {
                *out = PrivExecArgv{};
                return PrivArgvStatus::ControlOrNulRejected;
            }
            if (PrivArgvIsShellMeta(c))
            {
                *out = PrivExecArgv{};
                return PrivArgvStatus::ShellMetaRejected;
            }
            out->args[i][j] = c;
        }
        out->args[i][len] = '\0';
    }
    out->argc = argc;
    out->valid = true;
    return PrivArgvStatus::Ok;
}

} // namespace duetos::web::priv
