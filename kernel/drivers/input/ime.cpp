#include "drivers/input/ime.h"

#include "sync/spinlock.h"

namespace duetos::drivers::input::ime
{

namespace
{

constinit sync::SpinLock g_ime_lock{};
constinit ImeContext g_global_ime{};

struct DeadKeyEntry
{
    char dead;
    char base;
    const char* utf8;
};

// Precomposed Latin-1 / Latin-Extended-A UTF-8 byte sequences using explicit \xNN escapes.
constexpr DeadKeyEntry kDeadKeyTable[] = {
    // Acute (')
    {'\'', 'a', "\xC3\xA1"},
    {'\'', 'e', "\xC3\xA9"},
    {'\'', 'i', "\xC3\xAD"},
    {'\'', 'o', "\xC3\xB3"},
    {'\'', 'u', "\xC3\xBA"},
    {'\'', 'y', "\xC3\xBD"},
    {'\'', 'c', "\xC3\xA7"},
    {'\'', 'A', "\xC3\x81"},
    {'\'', 'E', "\xC3\x89"},
    {'\'', 'I', "\xC3\x8D"},
    {'\'', 'O', "\xC3\x93"},
    {'\'', 'U', "\xC3\x9A"},
    {'\'', 'Y', "\xC3\x9D"},
    {'\'', 'C', "\xC3\x87"},
    // Grave (`)
    {'`', 'a', "\xC3\xA0"},
    {'`', 'e', "\xC3\xA8"},
    {'`', 'i', "\xC3\xAC"},
    {'`', 'o', "\xC3\xB2"},
    {'`', 'u', "\xC3\xB9"},
    {'`', 'A', "\xC3\x80"},
    {'`', 'E', "\xC3\x88"},
    {'`', 'I', "\xC3\x8C"},
    {'`', 'O', "\xC3\x92"},
    {'`', 'U', "\xC3\x99"},
    // Circumflex (^)
    {'^', 'a', "\xC3\xA2"},
    {'^', 'e', "\xC3\xAA"},
    {'^', 'i', "\xC3\xAE"},
    {'^', 'o', "\xC3\xB4"},
    {'^', 'u', "\xC3\xBB"},
    {'^', 'A', "\xC3\x82"},
    {'^', 'E', "\xC3\x8A"},
    {'^', 'I', "\xC3\x8E"},
    {'^', 'O', "\xC3\x94"},
    {'^', 'U', "\xC3\x9B"},
    // Tilde (~)
    {'~', 'a', "\xC3\xA3"},
    {'~', 'n', "\xC3\xB1"},
    {'~', 'o', "\xC3\xB5"},
    {'~', 'A', "\xC3\x83"},
    {'~', 'N', "\xC3\x91"},
    {'~', 'O', "\xC3\x95"},
    // Diaeresis / Umlaut (")
    {'"', 'a', "\xC3\xA4"},
    {'"', 'e', "\xC3\xAB"},
    {'"', 'i', "\xC3\xAF"},
    {'"', 'o', "\xC3\xB6"},
    {'"', 'u', "\xC3\xBC"},
    {'"', 'y', "\xC3\xBF"},
    {'"', 'A', "\xC3\x84"},
    {'"', 'E', "\xC3\x8B"},
    {'"', 'I', "\xC3\x8F"},
    {'"', 'O', "\xC3\x96"},
    {'"', 'U', "\xC3\x9C"},
    {'"', 'Y', "\xC5\xB8"},
};

struct RomajiRule
{
    const char* romaji;
    const char* kana;
};

constexpr const char* kHiraganaN = "\xE3\x82\x93";
constexpr const char* kHiraganaSmallTsu = "\xE3\x81\xA3";

constexpr RomajiRule kRomajiTable[] = {
    // Vowels
    {"a", "\xE3\x81\x82"},
    {"i", "\xE3\x81\x84"},
    {"u", "\xE3\x81\x86"},
    {"e", "\xE3\x81\x88"},
    {"o", "\xE3\x81\x8A"},
    // K-row
    {"ka", "\xE3\x81\x8B"},
    {"ki", "\xE3\x81\x8D"},
    {"ku", "\xE3\x81\x8F"},
    {"ke", "\xE3\x81\x91"},
    {"ko", "\xE3\x81\x93"},
    // S-row
    {"sa", "\xE3\x81\x95"},
    {"shi", "\xE3\x81\x97"},
    {"si", "\xE3\x81\x97"},
    {"su", "\xE3\x81\x99"},
    {"se", "\xE3\x81\x9B"},
    {"so", "\xE3\x81\x9D"},
    // T-row
    {"ta", "\xE3\x81\x9F"},
    {"chi", "\xE3\x81\xA1"},
    {"ti", "\xE3\x81\xA1"},
    {"tsu", "\xE3\x81\xA4"},
    {"tu", "\xE3\x81\xA4"},
    {"te", "\xE3\x81\xA6"},
    {"to", "\xE3\x81\xA8"},
    // N-row
    {"na", "\xE3\x81\xAA"},
    {"ni", "\xE3\x81\xAB"},
    {"nu", "\xE3\x81\xAC"},
    {"ne", "\xE3\x81\xAD"},
    {"no", "\xE3\x81\xAE"},
    // H-row
    {"ha", "\xE3\x81\xAF"},
    {"hi", "\xE3\x81\xB2"},
    {"fu", "\xE3\x81\xB5"},
    {"hu", "\xE3\x81\xB5"},
    {"he", "\xE3\x81\xB8"},
    {"ho", "\xE3\x81\xBB"},
    // M-row
    {"ma", "\xE3\x81\xBE"},
    {"mi", "\xE3\x81\xBF"},
    {"mu", "\xE3\x82\x80"},
    {"me", "\xE3\x82\x81"},
    {"mo", "\xE3\x82\x82"},
    // Y-row
    {"ya", "\xE3\x82\x84"},
    {"yu", "\xE3\x82\x86"},
    {"yo", "\xE3\x82\x88"},
    // R-row
    {"ra", "\xE3\x82\x89"},
    {"ri", "\xE3\x82\x8A"},
    {"ru", "\xE3\x82\x8B"},
    {"re", "\xE3\x82\x8C"},
    {"ro", "\xE3\x82\x8D"},
    // W-row & moraic N
    {"wa", "\xE3\x82\x8F"},
    {"wo", "\xE3\x82\x92"},
    {"nn", "\xE3\x82\x93"},
    {"n'", "\xE3\x82\x93"},
    // Voiced (dakuten)
    {"ga", "\xE3\x81\x8C"},
    {"gi", "\xE3\x81\x8E"},
    {"gu", "\xE3\x81\x90"},
    {"ge", "\xE3\x81\x92"},
    {"go", "\xE3\x81\x94"},
    {"za", "\xE3\x81\x96"},
    {"ji", "\xE3\x81\x98"},
    {"zi", "\xE3\x81\x98"},
    {"zu", "\xE3\x81\x9A"},
    {"ze", "\xE3\x81\x9C"},
    {"zo", "\xE3\x81\x9E"},
    {"da", "\xE3\x81\xA0"},
    {"di", "\xE3\x81\xA2"},
    {"du", "\xE3\x81\xA5"},
    {"de", "\xE3\x81\xA7"},
    {"do", "\xE3\x81\xA9"},
    {"ba", "\xE3\x81\xB0"},
    {"bi", "\xE3\x81\xB3"},
    {"bu", "\xE3\x81\xB6"},
    {"be", "\xE3\x81\xB9"},
    {"bo", "\xE3\x81\xBC"},
    // Semi-voiced (handakuten)
    {"pa", "\xE3\x81\xB1"},
    {"pi", "\xE3\x81\xB4"},
    {"pu", "\xE3\x81\xB7"},
    {"pe", "\xE3\x81\xBA"},
    {"po", "\xE3\x81\xBD"},
    // Palatalized digraphs (yoon)
    {"kya", "\xE3\x81\x8D\xE3\x82\x83"},
    {"kyu", "\xE3\x81\x8D\xE3\x82\x85"},
    {"kyo", "\xE3\x81\x8D\xE3\x82\x87"},
    {"sha", "\xE3\x81\x97\xE3\x82\x83"},
    {"shu", "\xE3\x81\x97\xE3\x82\x85"},
    {"sho", "\xE3\x81\x97\xE3\x82\x87"},
    {"cha", "\xE3\x81\xA1\xE3\x82\x83"},
    {"chu", "\xE3\x81\xA1\xE3\x82\x85"},
    {"cho", "\xE3\x81\xA1\xE3\x82\x87"},
    {"nya", "\xE3\x81\xAB\xE3\x82\x83"},
    {"nyu", "\xE3\x81\xAB\xE3\x82\x85"},
    {"nyo", "\xE3\x81\xAB\xE3\x82\x87"},
    {"hya", "\xE3\x81\xB2\xE3\x82\x83"},
    {"hyu", "\xE3\x81\xB2\xE3\x82\x85"},
    {"hyo", "\xE3\x81\xB2\xE3\x82\x87"},
    {"mya", "\xE3\x81\xBF\xE3\x82\x83"},
    {"myu", "\xE3\x81\xBF\xE3\x82\x85"},
    {"myo", "\xE3\x81\xBF\xE3\x82\x87"},
    {"rya", "\xE3\x82\x8A\xE3\x82\x83"},
    {"ryu", "\xE3\x82\x8A\xE3\x82\x85"},
    {"ryo", "\xE3\x82\x8A\xE3\x82\x87"},
    {"ja", "\xE3\x81\x98\xE3\x82\x83"},
    {"ju", "\xE3\x81\x98\xE3\x82\x85"},
    {"jo", "\xE3\x81\x98\xE3\x82\x87"},
};

struct KanaDictEntry
{
    const char* reading;
    const char* candidates[4];
    u32 count;
};

constexpr KanaDictEntry kKanaDict[] = {
    {"\xE3\x81\x8B", {"\xE7\x81\xAB", "\xE8\x8A\xB1", "\xE7\xA7\x91", "\xE8\x9A\x8A"}, 4u},
    {"\xE3\x81\x8D", {"\xE6\x9C\xA8", "\xE6\xB0\x97", "\xE9\xBB\x84", nullptr}, 3u},
    {"\xE3\x81\x8F", {"\xE5\x8C\xBA", "\xE4\xB9\x9D", "\xE5\x8F\xA5", nullptr}, 3u},
    {"\xE3\x81\x95", {"\xE5\xB7\xAE", "\xE5\xB7\xA6", "\xE4\xBD\x90", nullptr}, 3u},
    {"\xE3\x81\x97", {"\xE5\xB8\x82", "\xE5\x9B\x9B", "\xE8\xA9\xA9", nullptr}, 3u},
    {"\xE3\x81\xAB\xE3\x81\xBB\xE3\x82\x93",
     {"\xE6\x97\xA5\xE6\x9C\xAC", "\xE4\xBA\x8C\xE6\x9C\xAC", nullptr, nullptr},
     2u},
    {"\xE3\x81\x9B\xE3\x81\xA3\xE3\x81\xA6\xE3\x81\x84", {"\xE8\xA8\xAD\xE5\xAE\x9A", nullptr, nullptr, nullptr}, 1u},
    {"\xE3\x81\x8B\xE3\x82\x93\xE3\x81\x98",
     {"\xE6\xBC\xA2\xE5\xAD\x97", "\xE6\x84\x9F\xE3\x81\x98", "\xE5\xB9\xB9\xE4\xBA\x8B", nullptr},
     3u},
    {"\xE3\x81\xBB\xE3\x81\x9E\xE3\x82\x93", {"\xE4\xBF\x9D\xE5\xAD\x98", nullptr, nullptr, nullptr}, 1u},
    {"\xE3\x81\xB2\xE3\x82\x89\xE3\x81\x8F", {"\xE9\x96\x8B\xE3\x81\x8F", nullptr, nullptr, nullptr}, 1u},
    {"\xE3\x81\xA5\xE3\x81\x88\xE3\x81\xA8",
     {"\xE3\x83\x87\xE3\x83\xA5\xE3\x82\xA8\xE3\x83\x83\xE3\x83\x88", "DuetOS", nullptr, nullptr},
     2u},
};

u32 StrLen(const char* s) noexcept
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool StrEq(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    u32 i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

bool StrStartsWith(const char* str, const char* prefix, u32 prefix_len) noexcept
{
    for (u32 i = 0u; i < prefix_len; ++i)
    {
        if (str[i] == '\0' || str[i] != prefix[i])
        {
            return false;
        }
    }
    return true;
}

void CopyStrBounded(char* dst, u32 cap, const char* src, u32* out_len) noexcept
{
    if (cap == 0u)
    {
        if (out_len != nullptr)
        {
            *out_len = 0u;
        }
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        while (i + 1u < cap && src[i] != '\0')
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
    if (out_len != nullptr)
    {
        *out_len = i;
    }
}

bool AppendBytes(char* dst, u32 cap, u32& cur_len, const char* src, u32 src_len) noexcept
{
    if (cap == 0u || cur_len + src_len >= cap)
    {
        return false;
    }
    for (u32 i = 0u; i < src_len; ++i)
    {
        dst[cur_len++] = src[i];
    }
    dst[cur_len] = '\0';
    return true;
}

bool AppendStr(char* dst, u32 cap, u32& cur_len, const char* src) noexcept
{
    return AppendBytes(dst, cap, cur_len, src, StrLen(src));
}

bool AppendChar(char* dst, u32 cap, u32& cur_len, char c) noexcept
{
    if (cap == 0u || cur_len + 1u >= cap)
    {
        return false;
    }
    dst[cur_len++] = c;
    dst[cur_len] = '\0';
    return true;
}

constexpr bool IsAsciiPrintable(u16 keycode) noexcept
{
    return keycode >= 0x20u && keycode <= 0x7Eu;
}

constexpr bool IsVowel(char c) noexcept
{
    return c == 'a' || c == 'i' || c == 'u' || c == 'e' || c == 'o';
}

constexpr bool IsLowerAlpha(char c) noexcept
{
    return c >= 'a' && c <= 'z';
}

const char* FindExactRomaji(const char* buf, u32 len) noexcept
{
    for (const RomajiRule& rule : kRomajiTable)
    {
        if (StrLen(rule.romaji) == len && StrStartsWith(rule.romaji, buf, len))
        {
            return rule.kana;
        }
    }
    return nullptr;
}

bool HasRomajiPrefix(const char* buf, u32 len) noexcept
{
    for (const RomajiRule& rule : kRomajiTable)
    {
        if (StrStartsWith(rule.romaji, buf, len))
        {
            return true;
        }
    }
    return false;
}

void ClearComposition(ImeContext& ctx) noexcept
{
    ctx.pending_dead_key = '\0';
    ctx.kana_preedit[0] = '\0';
    ctx.kana_preedit_len = 0u;
    ctx.pending_romaji[0] = '\0';
    ctx.pending_romaji_len = 0u;
    ctx.raw_romaji[0] = '\0';
    ctx.raw_romaji_len = 0u;
    ctx.preedit[0] = '\0';
    ctx.preedit_len = 0u;
    for (u32 i = 0u; i < kMaxCandidates; ++i)
    {
        ctx.candidates[i].text[0] = '\0';
        ctx.candidates[i].len = 0u;
    }
    ctx.candidate_count = 0u;
    ctx.selected_candidate = 0u;
}

void AddCandidateUnique(ImeContext& ctx, const char* text) noexcept
{
    if (text == nullptr || text[0] == '\0' || ctx.candidate_count >= kMaxCandidates)
    {
        return;
    }
    for (u32 i = 0u; i < ctx.candidate_count; ++i)
    {
        if (StrEq(ctx.candidates[i].text, text))
        {
            return;
        }
    }
    ImeCandidate& slot = ctx.candidates[ctx.candidate_count];
    CopyStrBounded(slot.text, kMaxCandidateBytes, text, &slot.len);
    if (slot.len > 0u)
    {
        ++ctx.candidate_count;
    }
}

// Convert UTF-8 Hiragana codepoints (U+3041..U+3096) to Katakana (U+30A1..U+30F6).
// Non-hiragana bytes are copied verbatim. Returns true iff at least one glyph converted.
bool ConvertHiraganaToKatakana(const char* src, char* dst, u32 dst_cap) noexcept
{
    if (src == nullptr || dst == nullptr || dst_cap == 0u)
    {
        return false;
    }
    u32 in = 0u;
    u32 out = 0u;
    bool converted = false;
    while (src[in] != '\0')
    {
        const u8 b0 = static_cast<u8>(src[in]);
        if (b0 == 0xE3u && src[in + 1u] != '\0' && src[in + 2u] != '\0')
        {
            const u8 b1 = static_cast<u8>(src[in + 1u]);
            const u8 b2 = static_cast<u8>(src[in + 2u]);
            const u32 cp = (static_cast<u32>(b0 & 0x0Fu) << 12u) | (static_cast<u32>(b1 & 0x3Fu) << 6u) |
                           static_cast<u32>(b2 & 0x3Fu);
            if (cp >= 0x3041u && cp <= 0x3096u)
            {
                if (out + 3u >= dst_cap)
                {
                    break;
                }
                const u32 kata = cp + 0x60u;
                dst[out++] = static_cast<char>(0xE0u | ((kata >> 12u) & 0x0Fu));
                dst[out++] = static_cast<char>(0x80u | ((kata >> 6u) & 0x3Fu));
                dst[out++] = static_cast<char>(0x80u | (kata & 0x3Fu));
                in += 3u;
                converted = true;
                continue;
            }
        }
        if (out + 1u >= dst_cap)
        {
            break;
        }
        dst[out++] = src[in++];
    }
    dst[out] = '\0';
    return converted;
}

void RebuildRomajiPreeditAndCandidates(ImeContext& ctx) noexcept
{
    // Combined visible preedit = kana_preedit + pending_romaji.
    ctx.preedit[0] = '\0';
    ctx.preedit_len = 0u;
    (void)AppendBytes(ctx.preedit, kMaxPreeditBytes, ctx.preedit_len, ctx.kana_preedit, ctx.kana_preedit_len);
    (void)AppendBytes(ctx.preedit, kMaxPreeditBytes, ctx.preedit_len, ctx.pending_romaji, ctx.pending_romaji_len);

    // Clear previous candidate list.
    for (u32 i = 0u; i < kMaxCandidates; ++i)
    {
        ctx.candidates[i].text[0] = '\0';
        ctx.candidates[i].len = 0u;
    }
    ctx.candidate_count = 0u;
    ctx.selected_candidate = 0u;

    if (ctx.preedit_len == 0u)
    {
        return;
    }

    // Build commit-resolved Hiragana reading: trailing standalone 'n' resolves to moraic 'n' (U+3093).
    char resolved[kMaxCandidateBytes] = {};
    u32 resolved_len = 0u;
    (void)AppendBytes(resolved, kMaxCandidateBytes, resolved_len, ctx.kana_preedit, ctx.kana_preedit_len);
    if (ctx.pending_romaji_len == 1u && ctx.pending_romaji[0] == 'n')
    {
        (void)AppendStr(resolved, kMaxCandidateBytes, resolved_len, kHiraganaN);
    }
    else if (ctx.pending_romaji_len > 0u)
    {
        (void)AppendBytes(resolved, kMaxCandidateBytes, resolved_len, ctx.pending_romaji, ctx.pending_romaji_len);
    }

    // Candidate 0: Hiragana reading.
    AddCandidateUnique(ctx, resolved);

    // Candidate 1: Katakana equivalent (when Hiragana glyphs are present).
    char katakana[kMaxCandidateBytes] = {};
    if (ConvertHiraganaToKatakana(resolved, katakana, kMaxCandidateBytes))
    {
        AddCandidateUnique(ctx, katakana);
    }

    // Candidates 2+: Dictionary Kanji/word candidates matching the Hiragana reading.
    for (const KanaDictEntry& entry : kKanaDict)
    {
        if (StrEq(entry.reading, resolved))
        {
            for (u32 i = 0u; i < entry.count; ++i)
            {
                AddCandidateUnique(ctx, entry.candidates[i]);
            }
            break;
        }
    }

    // Trailing fallback candidate: raw Latin romaji string if distinct.
    if (ctx.raw_romaji_len > 0u)
    {
        AddCandidateUnique(ctx, ctx.raw_romaji);
    }
}

ImeResult MakeCommitStr(const char* text) noexcept
{
    ImeResult r{};
    r.outcome = ImeOutcome::Committed;
    r.consumed = true;
    CopyStrBounded(r.committed, kMaxCommitBytes, text, &r.committed_len);
    return r;
}

ImeResult MakeCommitChar(char c) noexcept
{
    ImeResult r{};
    r.outcome = ImeOutcome::Committed;
    r.consumed = true;
    r.committed[0] = c;
    r.committed[1] = '\0';
    r.committed_len = 1u;
    return r;
}

ImeResult FeedDirectAscii(u16 keycode) noexcept
{
    if (IsAsciiPrintable(keycode))
    {
        return MakeCommitChar(static_cast<char>(keycode));
    }
    return ImeResult{};
}

ImeResult FeedDeadKeyLatin(ImeContext& ctx, u16 keycode) noexcept
{
    if (ctx.pending_dead_key == '\0')
    {
        if (IsAsciiPrintable(keycode))
        {
            const char ch = static_cast<char>(keycode);
            if (ImeIsDeadKey(ch))
            {
                ctx.pending_dead_key = ch;
                ctx.preedit[0] = ch;
                ctx.preedit[1] = '\0';
                ctx.preedit_len = 1u;
                ImeResult r{};
                r.outcome = ImeOutcome::Composing;
                r.consumed = true;
                return r;
            }
            return MakeCommitChar(ch);
        }
        return ImeResult{};
    }

    // A dead key is currently pending.
    const char dead = ctx.pending_dead_key;
    if (keycode == kImeKeyEsc)
    {
        ClearComposition(ctx);
        ImeResult r{};
        r.outcome = ImeOutcome::Cancelled;
        r.consumed = true;
        return r;
    }
    if (keycode == kImeKeyBackspace)
    {
        ClearComposition(ctx);
        ImeResult r{};
        r.outcome = ImeOutcome::Composing;
        r.consumed = true;
        return r;
    }
    if (keycode == kImeKeySpace || keycode == kImeKeyEnter)
    {
        ClearComposition(ctx);
        return MakeCommitChar(dead);
    }
    if (IsAsciiPrintable(keycode))
    {
        const char base = static_cast<char>(keycode);
        ClearComposition(ctx);
        const char* combined = ImeLookupDeadKey(dead, base);
        if (combined != nullptr)
        {
            return MakeCommitStr(combined);
        }
        // Non-combining pair: emit literal dead key followed by the base char.
        char pair[3] = {dead, base, '\0'};
        return MakeCommitStr(pair);
    }
    return ImeResult{};
}

void ProcessRomajiPending(ImeContext& ctx) noexcept
{
    // Loop until pending_romaji is either empty or a valid proper prefix in the table.
    while (ctx.pending_romaji_len > 0u)
    {
        // 1. Exact match in the Romaji->Hiragana table.
        if (const char* kana = FindExactRomaji(ctx.pending_romaji, ctx.pending_romaji_len); kana != nullptr)
        {
            (void)AppendStr(ctx.kana_preedit, kMaxPreeditBytes, ctx.kana_preedit_len, kana);
            ctx.pending_romaji[0] = '\0';
            ctx.pending_romaji_len = 0u;
            return;
        }

        // 2. Valid prefix of a longer syllable (e.g. "s", "sh", "k", "ts", "n"): wait for next key.
        if (HasRomajiPrefix(ctx.pending_romaji, ctx.pending_romaji_len))
        {
            return;
        }

        // 3. Moraic 'n' before non-vowel / non-'y' / non-'n' / non-apostrophe (e.g. "nk" -> U+3093 + "k").
        if (ctx.pending_romaji_len >= 2u && ctx.pending_romaji[0] == 'n')
        {
            const char second = ctx.pending_romaji[1];
            if (!IsVowel(second) && second != 'y' && second != 'n' && second != '\'')
            {
                (void)AppendStr(ctx.kana_preedit, kMaxPreeditBytes, ctx.kana_preedit_len, kHiraganaN);
                for (u32 i = 1u; i < ctx.pending_romaji_len; ++i)
                {
                    ctx.pending_romaji[i - 1u] = ctx.pending_romaji[i];
                }
                --ctx.pending_romaji_len;
                ctx.pending_romaji[ctx.pending_romaji_len] = '\0';
                continue;
            }
        }

        // 4. Sokuon: doubled consonant (e.g. "kk", "tt", "pp", "ss") emits small tsu (U+3063).
        if (ctx.pending_romaji_len >= 2u && ctx.pending_romaji[0] == ctx.pending_romaji[1] &&
            IsLowerAlpha(ctx.pending_romaji[0]) && !IsVowel(ctx.pending_romaji[0]) && ctx.pending_romaji[0] != 'n')
        {
            (void)AppendStr(ctx.kana_preedit, kMaxPreeditBytes, ctx.kana_preedit_len, kHiraganaSmallTsu);
            for (u32 i = 1u; i < ctx.pending_romaji_len; ++i)
            {
                ctx.pending_romaji[i - 1u] = ctx.pending_romaji[i];
            }
            --ctx.pending_romaji_len;
            ctx.pending_romaji[ctx.pending_romaji_len] = '\0';
            continue;
        }

        // 5. No match and not a prefix: flush the oldest pending byte literally and re-evaluate tail.
        (void)AppendChar(ctx.kana_preedit, kMaxPreeditBytes, ctx.kana_preedit_len, ctx.pending_romaji[0]);
        for (u32 i = 1u; i < ctx.pending_romaji_len; ++i)
        {
            ctx.pending_romaji[i - 1u] = ctx.pending_romaji[i];
        }
        --ctx.pending_romaji_len;
        ctx.pending_romaji[ctx.pending_romaji_len] = '\0';
    }
}

ImeResult FeedRomajiKana(ImeContext& ctx, u16 keycode) noexcept
{
    const bool composing = ctx.IsComposing();

    // Esc cancels active composition.
    if (keycode == kImeKeyEsc)
    {
        if (!composing)
        {
            return ImeResult{};
        }
        ClearComposition(ctx);
        ImeResult r{};
        r.outcome = ImeOutcome::Cancelled;
        r.consumed = true;
        return r;
    }

    // Backspace edits pending romaji first, then pops one UTF-8 character from kana_preedit.
    if (keycode == kImeKeyBackspace)
    {
        if (!composing)
        {
            return ImeResult{};
        }
        if (ctx.pending_romaji_len > 0u)
        {
            --ctx.pending_romaji_len;
            ctx.pending_romaji[ctx.pending_romaji_len] = '\0';
            if (ctx.raw_romaji_len > 0u)
            {
                --ctx.raw_romaji_len;
                ctx.raw_romaji[ctx.raw_romaji_len] = '\0';
            }
        }
        else if (ctx.kana_preedit_len > 0u)
        {
            u32 new_len = ctx.kana_preedit_len - 1u;
            while (new_len > 0u && (static_cast<u8>(ctx.kana_preedit[new_len]) & 0xC0u) == 0x80u)
            {
                --new_len;
            }
            ctx.kana_preedit_len = new_len;
            ctx.kana_preedit[ctx.kana_preedit_len] = '\0';
            if (ctx.kana_preedit_len == 0u)
            {
                ctx.raw_romaji[0] = '\0';
                ctx.raw_romaji_len = 0u;
            }
        }
        RebuildRomajiPreeditAndCandidates(ctx);
        ImeResult r{};
        r.outcome = ImeOutcome::Composing;
        r.consumed = true;
        return r;
    }

    // Tab / ArrowDown / ArrowUp cycle candidate selection during active composition.
    if (composing && ctx.candidate_count > 0u)
    {
        if (keycode == kImeKeyTab || keycode == kImeKeyArrowDown)
        {
            ctx.selected_candidate = (ctx.selected_candidate + 1u) % ctx.candidate_count;
            ImeResult r{};
            r.outcome = ImeOutcome::Composing;
            r.consumed = true;
            return r;
        }
        if (keycode == kImeKeyArrowUp)
        {
            ctx.selected_candidate = (ctx.selected_candidate + ctx.candidate_count - 1u) % ctx.candidate_count;
            ImeResult r{};
            r.outcome = ImeOutcome::Composing;
            r.consumed = true;
            return r;
        }
    }

    // Space / Enter commit the currently selected candidate when composing.
    if (keycode == kImeKeySpace || keycode == kImeKeyEnter)
    {
        if (!composing)
        {
            if (keycode == kImeKeySpace)
            {
                return MakeCommitChar(' ');
            }
            return ImeResult{};
        }
        char commit_buf[kMaxCommitBytes] = {};
        if (ctx.candidate_count > 0u && ctx.selected_candidate < ctx.candidate_count)
        {
            CopyStrBounded(commit_buf, kMaxCommitBytes, ctx.candidates[ctx.selected_candidate].text, nullptr);
        }
        else
        {
            CopyStrBounded(commit_buf, kMaxCommitBytes, ctx.preedit, nullptr);
        }
        ClearComposition(ctx);
        return MakeCommitStr(commit_buf);
    }

    // Number keys 1..8 select and commit the matching candidate during active composition.
    if (composing && keycode >= static_cast<u16>('1') && keycode <= static_cast<u16>('8'))
    {
        const u32 idx = static_cast<u32>(keycode - static_cast<u16>('1'));
        if (idx < ctx.candidate_count)
        {
            char commit_buf[kMaxCommitBytes] = {};
            CopyStrBounded(commit_buf, kMaxCommitBytes, ctx.candidates[idx].text, nullptr);
            ClearComposition(ctx);
            return MakeCommitStr(commit_buf);
        }
        ImeResult r{};
        r.outcome = ImeOutcome::Composing;
        r.consumed = true;
        return r;
    }

    // Lowercase ASCII letters (and apostrophe after 'n' for explicit moraic "n'") drive Romaji trie.
    if (IsAsciiPrintable(keycode))
    {
        const char ch = static_cast<char>(keycode);
        const bool is_romaji_char =
            IsLowerAlpha(ch) || (ch == '\'' && ctx.pending_romaji_len == 1u && ctx.pending_romaji[0] == 'n');
        if (is_romaji_char)
        {
            (void)AppendChar(ctx.raw_romaji, kMaxRawRomaji, ctx.raw_romaji_len, ch);
            (void)AppendChar(ctx.pending_romaji, kMaxRomajiPending, ctx.pending_romaji_len, ch);
            ProcessRomajiPending(ctx);
            RebuildRomajiPreeditAndCandidates(ctx);
            ImeResult r{};
            r.outcome = ImeOutcome::Composing;
            r.consumed = true;
            return r;
        }
        if (!composing)
        {
            return MakeCommitChar(ch);
        }
        // While composing, non-romaji printable char commits current candidate + appends char.
        char commit_buf[kMaxCommitBytes] = {};
        u32 commit_len = 0u;
        if (ctx.candidate_count > 0u && ctx.selected_candidate < ctx.candidate_count)
        {
            CopyStrBounded(commit_buf, kMaxCommitBytes, ctx.candidates[ctx.selected_candidate].text, &commit_len);
        }
        else
        {
            CopyStrBounded(commit_buf, kMaxCommitBytes, ctx.preedit, &commit_len);
        }
        (void)AppendChar(commit_buf, kMaxCommitBytes, commit_len, ch);
        ClearComposition(ctx);
        return MakeCommitStr(commit_buf);
    }

    return ImeResult{};
}

} // namespace

void ImeReset(ImeContext& ctx) noexcept
{
    ClearComposition(ctx);
}

void ImeSetMode(ImeContext& ctx, ImeMode mode) noexcept
{
    ClearComposition(ctx);
    ctx.mode = mode;
}

ImeMode ImeGetMode(const ImeContext& ctx) noexcept
{
    return ctx.mode;
}

const char* ImeLookupDeadKey(char dead, char base) noexcept
{
    for (const DeadKeyEntry& e : kDeadKeyTable)
    {
        if (e.dead == dead && e.base == base)
        {
            return e.utf8;
        }
    }
    return nullptr;
}

ImeResult ImeFeedKey(ImeContext& ctx, u16 keycode, bool is_release) noexcept
{
    if (is_release || keycode == kImeKeyNone)
    {
        return ImeResult{};
    }
    switch (ctx.mode)
    {
    case ImeMode::DirectAscii:
        return FeedDirectAscii(keycode);
    case ImeMode::DeadKeyLatin:
        return FeedDeadKeyLatin(ctx, keycode);
    case ImeMode::RomajiKana:
        return FeedRomajiKana(ctx, keycode);
    }
    return ImeResult{};
}

ImeResult ImeFeedChar(ImeContext& ctx, char ch) noexcept
{
    return ImeFeedKey(ctx, static_cast<u16>(static_cast<u8>(ch)), false);
}

bool ImeSelectCandidate(ImeContext& ctx, u32 index) noexcept
{
    if (index >= ctx.candidate_count)
    {
        return false;
    }
    ctx.selected_candidate = index;
    return true;
}

void ImeGlobalReset()
{
    sync::SpinLockGuard guard(g_ime_lock);
    g_global_ime.mode = ImeMode::DirectAscii;
    ClearComposition(g_global_ime);
}

void ImeGlobalSetMode(ImeMode mode)
{
    sync::SpinLockGuard guard(g_ime_lock);
    ImeSetMode(g_global_ime, mode);
}

ImeMode ImeGlobalGetMode()
{
    sync::SpinLockGuard guard(g_ime_lock);
    return g_global_ime.mode;
}

ImeResult ImeGlobalFeedKey(u16 keycode, bool is_release)
{
    sync::SpinLockGuard guard(g_ime_lock);
    return ImeFeedKey(g_global_ime, keycode, is_release);
}

bool ImeGlobalIsComposing()
{
    sync::SpinLockGuard guard(g_ime_lock);
    return g_global_ime.IsComposing();
}

} // namespace duetos::drivers::input::ime
