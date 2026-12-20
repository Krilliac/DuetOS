#pragma once

// Quote rules of the kernel shell, shared by every splitter: the Dispatch
// tokenizer and its pipe split (shell_dispatch.cpp), the builtin pipe stage
// (shell_pipe.cpp), the script interpreter (shell_script.cpp) and the
// wrappers that rebuild a line from argv and re-dispatch it (repeat / time /
// watch / assert / script). Header-only and free of kernel dependencies, so
// tests/host/test_shell_tokenize.cpp runs the exact code the kernel runs.
//
// Rules (mirrored on wiki/reference/Shell-Commands.md):
//   - unquoted space / tab separate tokens; runs collapse;
//   - '...' and "..." spans are copied without their quotes and keep inner
//     whitespace, '|', '>' and ';'; adjacent spans join one token
//     (x"y z"w -> xy zw); "" is an empty token;
//   - no backslash escapes, no nesting; a quote still open at end of line is
//     an error (callers refuse the line);
//   - a token that held a single-quoted span is literal: $NAME substitution
//     skips it. A double-quoted "$NAME" substitutes like a bare one.
//
// Ownership: every function works on caller-owned buffers and keeps no
// state. Thread affinity: none (pure). No allocation.

#include "util/types.h"

namespace duetos::core::shell::internal
{

// Most tokens a line may hold. A kInputMax line can hold 128; 32 bounds the
// argv array of the free-text commands (echo / set / alias) and the masks
// below. Every other command is refused past kMaxArgs (shell_internal.h).
inline constexpr u32 kMaxLineTokens = 32;
static_assert(kMaxLineTokens <= 32, "ShellTokens masks hold one bit per token");

struct ShellTokens
{
    u32 argc;
    u32 quoted_mask;   // bit i: token i held a quoted span
    u32 literal_mask;  // bit i: token i held a single-quoted span
    bool overflow;     // a token was left after `cap` tokens
    bool unterminated; // a quote was still open at end of line
};

// Index of the first `ch` outside a '...' / "..." span, or -1. The builtin
// pipe split and the script `; then` / `; do` split use it.
inline i32 ShellFindUnquoted(const char* s, char ch)
{
    char quote = '\0';
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        if (quote != '\0')
        {
            if (c == quote)
            {
                quote = '\0';
            }
            continue;
        }
        if (c == '"' || c == '\'')
        {
            quote = c;
            continue;
        }
        if (c == ch)
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

// True when every quote opened in `s` is closed again.
inline bool ShellQuotesBalanced(const char* s)
{
    char quote = '\0';
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        if (quote != '\0')
        {
            if (c == quote)
            {
                quote = '\0';
            }
        }
        else if (c == '"' || c == '\'')
        {
            quote = c;
        }
    }
    return quote == '\0';
}

// True when the first token of `s` (leading blanks skipped, quote characters
// dropped) is exactly `word`. An unquoted '|' also ends the token, so this
// reads the command word of one pipe stage. The tokenizer strips quotes, so
// "echo", 'echo' and ec"ho" all name the `echo` command.
inline bool ShellFirstWordIs(const char* s, const char* word)
{
    u32 i = 0;
    while (s[i] == ' ' || s[i] == '\t')
    {
        ++i;
    }
    char quote = '\0';
    u32 v = 0;
    for (; s[i] != '\0'; ++i)
    {
        const char c = s[i];
        if (quote != '\0')
        {
            if (c == quote)
            {
                quote = '\0';
                continue;
            }
        }
        else
        {
            if (c == ' ' || c == '\t' || c == '|')
            {
                break;
            }
            if (c == '"' || c == '\'')
            {
                quote = c;
                continue;
            }
        }
        if (word[v] == '\0' || word[v] != c)
        {
            return false;
        }
        ++v;
    }
    return quote == '\0' && v > 0 && word[v] == '\0';
}

// Tokens in text[0..len) (stops early at a NUL), counted the way
// ShellTokenize splits them: a quoted span never ends a token.
inline u32 ShellCountTokens(const char* text, u32 len)
{
    u32 count = 0;
    bool in_token = false;
    char quote = '\0';
    for (u32 i = 0; i < len && text[i] != '\0'; ++i)
    {
        const char c = text[i];
        if (quote != '\0')
        {
            if (c == quote)
            {
                quote = '\0';
            }
            continue;
        }
        const bool sep = c == ' ' || c == '\t';
        if (!sep && !in_token)
        {
            ++count;
        }
        in_token = !sep;
        if (c == '"' || c == '\'')
        {
            quote = c;
        }
    }
    return count;
}

// GAP: no backslash escapes inside quotes, so one quoted span cannot hold its
// own quote character; an argument with both kinds is typed as adjacent
// spans ('a"b'"c'd") and ShellJoinQuoted cannot rebuild it - revisit when a
// caller needs both in one argument.
// Split `buf` in place into at most `cap` tokens (argv[0..argc)). Every write
// lands at or before the read cursor, so nothing past the line's NUL is
// touched (callers hand in buffers of every size).
inline ShellTokens ShellTokenize(char* buf, char** argv, u32 cap)
{
    ShellTokens t{0u, 0u, 0u, false, false};
    // `w` trails `r`: dropping quote bytes only shortens a token, so the
    // in-place copy never overwrites a byte not yet read.
    char* r = buf;
    char* w = buf;
    for (;;)
    {
        while (*r == ' ' || *r == '\t')
        {
            ++r;
        }
        if (*r == '\0')
        {
            break;
        }
        if (t.argc >= cap)
        {
            t.overflow = true;
            break;
        }
        const u32 idx = t.argc;
        const u32 bit = (idx < 32u) ? (1u << idx) : 0u;
        argv[t.argc++] = w;
        char quote = '\0';
        while (*r != '\0')
        {
            const char c = *r;
            if (quote != '\0')
            {
                ++r;
                if (c == quote)
                {
                    quote = '\0';
                }
                else
                {
                    *w++ = c;
                }
                continue;
            }
            if (c == ' ' || c == '\t')
            {
                break;
            }
            ++r;
            if (c == '"' || c == '\'')
            {
                quote = c;
                t.quoted_mask |= bit;
                if (c == '\'')
                {
                    t.literal_mask |= bit;
                }
                continue;
            }
            *w++ = c;
        }
        if (quote != '\0')
        {
            *w = '\0';
            t.unterminated = true;
            break;
        }
        const bool more = *r != '\0';
        *w++ = '\0';
        if (more)
        {
            ++r;
        }
    }
    return t;
}

// GAP: a token that was a quoted '>' / '>>' comes back unquoted and acts as
// a redirect when a wrapper re-dispatches `echo` - revisit if wrappers ever
// receive the outer line's quoted_mask.
// GAP: a first token that was a quoted '!!' / '!N' likewise comes back bare
// and the re-dispatch runs it as history recall (`time '!!'`); quoting it
// here would also stop the unquoted `time !!` - same revisit.
// Append `tok` (after a separating space when *o > 0) to out[*o..] so
// ShellTokenize reads it back as the same single token that is not
// $NAME-substituted again. A token that is empty, holds whitespace / '|' /
// ';' / a quote, or starts with '$' is wrapped in '...' ("..." when it holds
// a '). Returns false, with `out` unusable, when the result does not fit
// `cap` bytes or the token cannot be quoted (both quote kinds, or a leading
// '$' plus a ').
inline bool ShellAppendToken(char* out, u32 cap, u32* o, const char* tok)
{
    bool needs = tok[0] == '\0' || tok[0] == '$';
    bool has_sq = false;
    bool has_dq = false;
    for (u32 i = 0; tok[i] != '\0'; ++i)
    {
        const char c = tok[i];
        if (c == ' ' || c == '\t' || c == '|' || c == ';')
        {
            needs = true;
        }
        else if (c == '\'')
        {
            has_sq = true;
            needs = true;
        }
        else if (c == '"')
        {
            has_dq = true;
            needs = true;
        }
    }
    if (has_sq && (has_dq || tok[0] == '$'))
    {
        return false;
    }
    const char q = needs ? (has_sq ? '"' : '\'') : '\0';
    u32 n = *o;
    const auto put = [&](char c) -> bool
    {
        if (n + 1u >= cap)
        {
            return false;
        }
        out[n++] = c;
        return true;
    };
    if (n > 0u && !put(' '))
    {
        return false;
    }
    if (q != '\0' && !put(q))
    {
        return false;
    }
    for (u32 i = 0; tok[i] != '\0'; ++i)
    {
        if (!put(tok[i]))
        {
            return false;
        }
    }
    if (q != '\0' && !put(q))
    {
        return false;
    }
    out[n] = '\0';
    *o = n;
    return true;
}

// Re-join argv[from..argc) into `out` with ShellAppendToken so Dispatch
// re-tokenizes it to the same argv. False (out[0] == '\0') when it does not
// fit or a token cannot be quoted; the caller refuses the command instead of
// running a cut-off line.
inline bool ShellJoinQuoted(char* const* argv, u32 from, u32 argc, char* out, u32 cap)
{
    if (cap == 0u)
    {
        return false;
    }
    u32 o = 0;
    out[0] = '\0';
    for (u32 i = from; i < argc; ++i)
    {
        if (!ShellAppendToken(out, cap, &o, argv[i]))
        {
            out[0] = '\0';
            return false;
        }
    }
    return true;
}

// Join argv[from .. argc - keep_tail) with single spaces into `out`, make
// the result argv[from] and move the last `keep_tail` tokens down behind it.
// Returns the new argc; argc unchanged when fewer than two tokens would
// join; 0 when the joined text does not fit `out_cap` bytes (NUL included).
inline u32 ShellFoldTokens(char** argv, u32 argc, u32 from, u32 keep_tail, char* out, u32 out_cap)
{
    if (from >= argc || keep_tail > argc - from || argc - keep_tail <= from + 1u)
    {
        return argc;
    }
    if (out_cap == 0u)
    {
        return 0u;
    }
    const u32 end = argc - keep_tail;
    u32 o = 0;
    for (u32 i = from; i < end; ++i)
    {
        if (i > from)
        {
            if (o + 1u >= out_cap)
            {
                out[0] = '\0';
                return 0u;
            }
            out[o++] = ' ';
        }
        for (u32 k = 0; argv[i][k] != '\0'; ++k)
        {
            if (o + 1u >= out_cap)
            {
                out[0] = '\0';
                return 0u;
            }
            out[o++] = argv[i][k];
        }
    }
    out[o] = '\0';
    argv[from] = out;
    for (u32 i = 0; i < keep_tail; ++i)
    {
        argv[from + 1u + i] = argv[end + i];
    }
    return from + 1u + keep_tail;
}

} // namespace duetos::core::shell::internal
