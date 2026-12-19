#pragma once

#include "util/types.h"

/*
 * Which part of a typed shell line carries a secret, so the line editor
 * echoes `*` instead of the plaintext and history never records the line.
 *
 * kShellSecretVerbs is the single table of commands that take a password
 * or key as an argument, with each verb's real argument grammar (the
 * handlers in shell_security.cpp, shell_drsh.cpp and shell_network.cpp):
 *
 *   login   <user> <password> [<new password>]      secret from word 2
 *   su      <user> <password>                       secret from word 2
 *   passwd  <old> <new>             (self-service)  secret from word 1
 *   passwd  <user> <new> --force    (admin reset)   (word 1 masked too: the
 *                                                    form is not known yet)
 *   useradd <name> <password> [role]                secret from word 2
 *   unlock  --auth-store <password>                 secret from word 2
 *                                (`unlock <user>` carries no secret)
 *   drshd   passwd|password <key>                   secret from word 2
 *   wifi    connect <ssid> [psk]                    secret from word 3
 *   bt | bluetooth  passkey <handle> <000000-999999> secret from word 3
 *           (a sub-verb word the lookup expands, `wifi $C ssid psk`, counts
 *            as the sub-verb whatever its value: over-masks, fails closed)
 *   mount   ...                                     secret from word 5
 *           (`mount -t smb2 [-o ro|rw] <src> <mp> <password>`: the parser
 *            in fs/mount_request.h refuses an option after an operand, so
 *            the password is word 5 or later in every order it accepts.
 *            Word 1 is not checked: a `$NAME` there becomes `-t` only after
 *            the echo. Other long `mount` lines are over-masked from word
 *            5; `mount` and `mount -u <mp>` are not masked)
 *
 * Everything from the first secret word to the end of the line is masked
 * (later words, pipe stages and flags included): the echo can never be
 * retracted, so masking errs on the side of too much.
 *
 * A verb is recognised as ANY word of the line, not only the first: that
 * covers pipe stages (`ls | login ...`; `|` splits words even without
 * spaces), wrappers that re-dispatch the rest of the line (`time`,
 * `repeat N`, `watch S`, `script F`), and lines that merely mention one
 * (`alias x=login a b`, over-masked, harmless). A word that names an alias
 * whose expansion mentions a secret verb masks everything after it. The
 * lookup also maps `$NAME` words to their env value (Dispatch substitutes
 * them before a wrapper re-dispatches), and an expansion is searched again
 * for aliases / `$NAME`s it names (`alias t=time a` with `alias a=login`),
 * kSecretLookupDepth levels deep within kSecretLookupBudget lookups per
 * word. A word that still expands when either limit runs out counts as
 * secret (fails closed: `time` re-dispatches through alias expansion with
 * no limit of its own); a direct self-reference (`alias ls=ls -la`) is
 * skipped, so it is not over-masked.
 * Matching is case-insensitive and drops every quote character of a word
 * (`"login"`, `lo"gin"`, `'login a pw'`), as the tokenizer does; the lookup
 * resolves a quoted `"$NAME"` / `"alias"` word like the bare one.
 *
 * Pure, freestanding, no state: safe from any context. Header-only so the
 * hosted tests exercise the exact logic the kernel shell runs.
 */

namespace duetos::core
{

inline constexpr u32 kShellNoSecret = 0xFFFFFFFFu;

struct ShellSecretVerb
{
    const char* verb;
    const char* sub_a;     // required second word (nullptr = none)
    const char* sub_b;     // alternative spelling of sub_a (nullptr = none)
    u32 first_secret_word; // word index (verb = 0) where the secret starts
};

inline constexpr ShellSecretVerb kShellSecretVerbs[] = {
    {"login", nullptr, nullptr, 2u},   {"su", nullptr, nullptr, 2u},          {"passwd", nullptr, nullptr, 1u},
    {"useradd", nullptr, nullptr, 2u}, {"drshd", "passwd", "password", 2u},   {"wifi", "connect", nullptr, 3u},
    {"bt", "passkey", nullptr, 3u},    {"bluetooth", "passkey", nullptr, 3u}, {"unlock", "--auth-store", nullptr, 2u},
    {"mount", nullptr, nullptr, 5u},
};

/// Alias lookup supplied by the shell: the expansion of the alias named by
/// `word[0..len)` (the kernel shell also maps `$NAME` to its env value), or
/// nullptr. May be nullptr (no aliases).
using ShellAliasLookupFn = const char* (*)(const char* word, u32 len);

/// Expansion levels searched below a top-level word's own expansion, and
/// the lookups one top-level word may spend doing so (worst case per
/// keystroke: 128 words x kSecretLookupBudget lookups of 8-slot tables).
inline constexpr u32 kSecretLookupDepth = 3;
inline constexpr u32 kSecretLookupBudget = 64;

namespace secret_line_detail
{

constexpr bool IsSep(char c)
{
    return c == ' ' || c == '\t' || c == '|';
}

constexpr char Lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

// Case-insensitive compare of line[b..e) with `tok`, with every ' and "
// dropped: the tokenizer (shell_tokenize.h) strips quote characters, so
// "login", 'login', lo"gin" and the first word of 'login a pw' all run
// `login`. Words are still split on blanks inside quotes, which can only move
// the secret start earlier (over-masks, never under-masks).
constexpr bool WordIs(const char* line, u32 b, u32 e, const char* tok)
{
    if (tok == nullptr)
    {
        return false;
    }
    u32 j = 0;
    for (u32 k = b; k < e; ++k)
    {
        if (line[k] == '"' || line[k] == '\'')
        {
            continue;
        }
        if (tok[j] == '\0' || Lower(line[k]) != tok[j])
        {
            return false;
        }
        ++j;
    }
    return j > 0 && tok[j] == '\0';
}

constexpr const ShellSecretVerb* VerbAt(const char* line, u32 b, u32 e)
{
    for (const ShellSecretVerb& v : kShellSecretVerbs)
    {
        if (WordIs(line, b, e, v.verb))
        {
            return &v;
        }
    }
    return nullptr;
}

// True when text[b..e) and word[0..len) are the same bytes.
constexpr bool SameWord(const char* text, u32 b, u32 e, const char* word, u32 len)
{
    if (e - b != len)
    {
        return false;
    }
    for (u32 k = 0; k < len; ++k)
    {
        if (text[b + k] != word[k])
        {
            return false;
        }
    }
    return true;
}

// True when NUL-terminated `text`, the expansion of the word
// owner[0..owner_len), contains a secret verb as a word, or a word that
// `alias` expands to text that does, following at most `depth` further
// levels. A word naming `owner` itself (`alias ls=ls -la`) is skipped: it
// is a direct self-reference, never a different command. Fails closed
// (true) when a word still expands but `depth` or `budget` (one unit per
// lookup) has run out: wrappers such as `time` re-dispatch their arguments
// through alias expansion with no depth limit of their own, so an
// unfollowed chain may end in a secret verb.
constexpr bool TextMentionsSecretVerb(const char* text, const char* owner, u32 owner_len, ShellAliasLookupFn alias,
                                      u32 depth, u32& budget)
{
    u32 i = 0;
    while (text[i] != '\0')
    {
        while (text[i] != '\0' && IsSep(text[i]))
        {
            ++i;
        }
        const u32 b = i;
        while (text[i] != '\0' && !IsSep(text[i]))
        {
            ++i;
        }
        if (i == b)
        {
            continue;
        }
        if (VerbAt(text, b, i) != nullptr)
        {
            return true;
        }
        if (alias == nullptr || SameWord(text, b, i, owner, owner_len))
        {
            continue;
        }
        if (budget == 0)
        {
            return true;
        }
        --budget;
        const char* next = alias(text + b, i - b);
        if (next == nullptr)
        {
            continue;
        }
        if (depth == 0 || TextMentionsSecretVerb(next, text + b, i - b, alias, depth - 1, budget))
        {
            return true;
        }
    }
    return false;
}

// True when the expansion `alias` gives the top-level word line[b..e)
// mentions a secret verb (directly or through further expansions).
constexpr bool WordExpandsToSecret(const char* line, u32 b, u32 e, ShellAliasLookupFn alias)
{
    if (alias == nullptr)
    {
        return false;
    }
    const char* expansion = alias(line + b, e - b);
    u32 budget = kSecretLookupBudget;
    return expansion != nullptr &&
           TextMentionsSecretVerb(expansion, line + b, e - b, alias, kSecretLookupDepth, budget);
}

} // namespace secret_line_detail

/// Index of the first character of `line[0..len)` that must not be echoed
/// (everything from there on is secret), or kShellNoSecret. The result may
/// equal `len`: the next typed character is secret. Decisions depend only on
/// the prefix, so a character judged plain stays plain as the line grows.
[[nodiscard]] inline u32 ShellSecretArgsStart(const char* line, u32 len, ShellAliasLookupFn alias = nullptr) noexcept
{
    using namespace secret_line_detail;
    if (line == nullptr)
    {
        return kShellNoSecret;
    }
    // Word table: [begin, end). kInputMax (256) bounds a line to 128 words;
    // u16 keeps it at 512 bytes of stack (this runs per keystroke from the
    // kbd-reader and serial pump). Longer input is clamped to 0xFFFF.
    constexpr u32 kMaxWords = 128;
    if (len > 0xFFFFu)
    {
        len = 0xFFFFu;
    }
    u16 wb[kMaxWords] = {};
    u16 we[kMaxWords] = {};
    u32 n = 0;
    u32 i = 0;
    while (i < len && n < kMaxWords)
    {
        while (i < len && IsSep(line[i]))
        {
            ++i;
        }
        if (i >= len)
        {
            break;
        }
        wb[n] = static_cast<u16>(i);
        while (i < len && !IsSep(line[i]))
        {
            ++i;
        }
        we[n] = static_cast<u16>(i);
        ++n;
    }
    // A word is finished once a separator follows it inside the prefix.
    auto finished = [&](u32 w) { return we[w] < len; };
    // Start of the text after word w's separator run (or len).
    auto after = [&](u32 w) -> u32
    {
        u32 p = we[w];
        while (p < len && IsSep(line[p]))
        {
            ++p;
        }
        return p;
    };

    u32 best = kShellNoSecret;
    for (u32 w = 0; w < n && finished(w); ++w)
    {
        u32 start = kShellNoSecret;
        if (const ShellSecretVerb* v = VerbAt(line, wb[w], we[w]); v != nullptr)
        {
            bool ok = true;
            if (v->sub_a != nullptr)
            {
                // A sub-verb word that the lookup expands (`set C connect`,
                // then `wifi $C ssid psk`) counts as the sub-verb whatever
                // its value: Dispatch substitutes it after the echo.
                ok = w + 1 < n && finished(w + 1);
                if (ok)
                {
                    const u32 sb = wb[w + 1];
                    const u32 se = we[w + 1];
                    ok = WordIs(line, sb, se, v->sub_a) || WordIs(line, sb, se, v->sub_b) ||
                         (alias != nullptr && alias(line + sb, se - sb) != nullptr);
                }
            }
            // Every word before the first secret word must be complete.
            for (u32 k = 1; ok && k < v->first_secret_word; ++k)
            {
                ok = w + k < n && finished(w + k);
            }
            if (ok)
            {
                start = after(w + v->first_secret_word - 1u);
            }
        }
        else if (WordExpandsToSecret(line, wb[w], we[w], alias))
        {
            start = after(w);
        }
        if (start < best)
        {
            best = start;
        }
    }
    return best;
}

/// History redaction: true when the complete line mentions a secret verb
/// (or an alias that expands to one) anywhere, even without arguments.
[[nodiscard]] inline bool ShellLineHasSecret(const char* line, ShellAliasLookupFn alias = nullptr) noexcept
{
    using namespace secret_line_detail;
    if (line == nullptr)
    {
        return false;
    }
    u32 i = 0;
    while (line[i] != '\0')
    {
        while (line[i] != '\0' && IsSep(line[i]))
        {
            ++i;
        }
        const u32 b = i;
        while (line[i] != '\0' && !IsSep(line[i]))
        {
            ++i;
        }
        if (i == b)
        {
            continue;
        }
        if (VerbAt(line, b, i) != nullptr)
        {
            return true;
        }
        if (WordExpandsToSecret(line, b, i, alias))
        {
            return true;
        }
    }
    return false;
}

} // namespace duetos::core
