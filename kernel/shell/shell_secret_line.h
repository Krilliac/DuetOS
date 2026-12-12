#pragma once

#include "util/types.h"

/*
 * Where a typed shell line starts carrying a secret, so the line editor can
 * echo `*` instead of the plaintext. Covers the commands that take a
 * password or pre-shared key as an argument:
 *
 *   login   <user> <password> [<new password>]
 *   su      <user> <password>
 *   passwd  <user> <old> <new>   |   passwd <user> <new> --force
 *   useradd <name> <password> [role]
 *   drshd   passwd|password <key>
 *
 * Everything after the first argument (the user name; for drshd, after the
 * `passwd` word) is masked, including any trailing role / flag words: the
 * echo leaks nothing and the command still receives the real text.
 *
 * Pure, freestanding, no state: safe from any context. Header-only so the
 * hosted tests exercise the exact logic the kernel shell runs.
 */

namespace duetos::core
{

inline constexpr u32 kShellNoSecret = 0xFFFFFFFFu;

/// Index of the first secret character in `line[0..len)`, or kShellNoSecret
/// when the prefix typed so far does not (yet) reach a secret argument. The
/// returned index may equal `len` (the next typed character is secret).
[[nodiscard]] constexpr u32 ShellSecretArgsStart(const char* line, u32 len) noexcept
{
    if (line == nullptr)
    {
        return kShellNoSecret;
    }
    auto is_ws = [](char c) { return c == ' ' || c == '\t'; };
    auto lower = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    u32 i = 0;
    auto skip_ws = [&]()
    {
        while (i < len && is_ws(line[i]))
        {
            ++i;
        }
    };
    // Match `tok` at i, followed by at least one whitespace; advances past
    // the token (not the whitespace) on success.
    auto match_word = [&](const char* tok) -> bool
    {
        u32 j = 0;
        while (tok[j] != '\0')
        {
            if (i + j >= len || lower(line[i + j]) != tok[j])
            {
                return false;
            }
            ++j;
        }
        if (i + j >= len || !is_ws(line[i + j]))
        {
            return false;
        }
        i += j;
        return true;
    };

    skip_ws();
    if (match_word("login") || match_word("su") || match_word("passwd") || match_word("useradd"))
    {
        skip_ws();
        const u32 user_start = i;
        while (i < len && !is_ws(line[i]))
        {
            ++i;
        }
        if (i == user_start || i >= len)
        {
            return kShellNoSecret; // user name not finished yet
        }
        skip_ws();
        return i;
    }
    if (match_word("drshd"))
    {
        skip_ws();
        if (match_word("passwd") || match_word("password"))
        {
            skip_ws();
            return i;
        }
    }
    return kShellNoSecret;
}

} // namespace duetos::core
