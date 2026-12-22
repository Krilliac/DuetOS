#include "accessibility/speech_rules.h"
#include "accessibility/speech_synth.h"
#include "util/utf8.h"

/*
 * DuetOS - Text to speech units (see speech_synth.h, stage 1). Pure.
 */

namespace duetos::accessibility::speech
{

namespace
{

constexpr u32 kWordCap = 40u;
constexpr u32 kPhonemeCount = static_cast<u32>(Phoneme::Count);

constexpr const char* kPhonemeNames[kPhonemeCount] = {
    ".",  "?",  ",",  "|",  "AA", "AE", "AH", "AO", "AW", "AX", "AY", "EH", "ER", "EY", "IH",
    "IY", "OW", "OY", "UH", "UW", "P",  "B",  "T",  "D",  "K",  "G",  "CH", "JH", "F",  "V",
    "TH", "DH", "S",  "Z",  "SH", "ZH", "HH", "M",  "N",  "NG", "L",  "R",  "W",  "Y",
};
static_assert(kPhonemeNames[kPhonemeCount - 1u] != nullptr, "one name per phoneme");

constexpr bool IsVowelSound(Phoneme p) noexcept
{
    return p >= Phoneme::AA && p <= Phoneme::UW;
}

constexpr bool IsDigit(u32 cp) noexcept
{
    return cp >= '0' && cp <= '9';
}

constexpr bool IsAsciiLetter(u32 cp) noexcept
{
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z');
}

constexpr bool IsVowelLetter(char c) noexcept
{
    return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y';
}

constexpr bool IsConsonantLetter(char c) noexcept
{
    return c >= 'a' && c <= 'z' && !IsVowelLetter(c);
}

bool StrEq(const char* a, const char* b) noexcept
{
    u32 i = 0u;
    while (a[i] != '\0' && a[i] == b[i])
    {
        ++i;
    }
    return a[i] == b[i];
}

u32 StrLen(const char* s) noexcept
{
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

// Letters with an accent, reduced to the plain letter they are built on.
constexpr char kLatin1Base[] = "AAAAAAACEEEEIIIIDNOOOOO OUUUUYTsaaaaaaaceeeeiiiidnooooo ouuuuyty";
constexpr char kLatinABase[] = "AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiIiJjKkkLlLlLlLlLlNnNnNnnNnOoOoOoOo"
                               "RrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs";
static_assert(sizeof(kLatin1Base) == 0x40u + 1u, "U+00C0..U+00FF");
static_assert(sizeof(kLatinABase) == 0x80u + 1u, "U+0100..U+017F");

/// The ASCII letter `cp` is read as, or 0 when it is not a Latin letter.
char FoldLetter(u32 cp) noexcept
{
    char c = 0;
    if (IsAsciiLetter(cp))
    {
        c = static_cast<char>(cp);
    }
    else if (cp >= 0xC0u && cp <= 0xFFu)
    {
        c = kLatin1Base[cp - 0xC0u];
    }
    else if (cp >= 0x100u && cp <= 0x17Fu)
    {
        c = kLatinABase[cp - 0x100u];
    }
    return c == ' ' ? '\0' : c;
}

/// Bounded unit writer. A word that does not fit is taken back whole and
/// nothing after it is written.
struct UnitWriter
{
    SpeechUnit* out;
    u32 cap;
    u32 count;
    u32 word_start;
    bool full;

    void Put(Phoneme p, bool stressed) noexcept
    {
        if (full)
        {
            return;
        }
        if (count >= cap)
        {
            count = word_start;
            full = true;
            return;
        }
        out[count].phoneme = p;
        out[count].stressed = stressed;
        ++count;
    }

    /// End the word (or line): `p` is Gap or a pause. Runs of them collapse
    /// into the strongest, and none is written before the first sound.
    void Break(Phoneme p) noexcept
    {
        if (count == 0u || full)
        {
            return;
        }
        Phoneme& last = out[count - 1u].phoneme;
        if (last <= Phoneme::Gap)
        {
            // Smaller enumerator = stronger break. A question stays one.
            last = (p < last && last != Phoneme::PauseAsk) ? p : last;
        }
        else
        {
            Put(p, false);
        }
        word_start = count;
    }
};

/// Append phonemes written as text ("N OW1 T").
void PutPhonemes(UnitWriter& w, const char* text) noexcept
{
    u32 i = 0u;
    while (text[i] != '\0')
    {
        char name[3] = {};
        u32 n = 0u;
        while (text[i] >= 'A' && text[i] <= 'Z')
        {
            if (n < 2u)
            {
                name[n++] = text[i];
            }
            ++i;
        }
        const bool stressed = text[i] == '1';
        if (stressed)
        {
            ++i;
        }
        while (text[i] == ' ')
        {
            ++i;
        }
        for (u32 p = static_cast<u32>(Phoneme::AA); n != 0u && p < kPhonemeCount; ++p)
        {
            if (StrEq(name, kPhonemeNames[p]))
            {
                w.Put(static_cast<Phoneme>(p), stressed);
                break;
            }
        }
        if (n == 0u && text[i] != '\0' && !(text[i] >= 'A' && text[i] <= 'Z'))
        {
            ++i; // not a phoneme name: skip it rather than loop
        }
    }
}

const char* FindWord(const char* word, u32 len) noexcept
{
    for (const detail::SpeechWord& entry : detail::kSpeechWords)
    {
        u32 i = 0u;
        while (i < len && entry.word[i] == word[i])
        {
            ++i;
        }
        if (i == len && entry.word[i] == '\0')
        {
            return entry.phonemes;
        }
    }
    return nullptr;
}

bool SuffixMatches(const char* rest, bool silent_e_only) noexcept
{
    static constexpr const char* kSuffixes[] = {"e", "es", "ed", "er", "ers", "ing", "able"};
    const u32 count = silent_e_only ? 3u : static_cast<u32>(sizeof(kSuffixes) / sizeof(kSuffixes[0]));
    for (u32 i = 0u; i < count; ++i)
    {
        if (StrEq(rest, kSuffixes[i]))
        {
            return true;
        }
    }
    return false;
}

bool ClassMatches(char cls, char c) noexcept
{
    switch (cls)
    {
    case '_':
        return c == '\0';
    case 'V':
        return IsVowelLetter(c);
    case 'C':
        return IsConsonantLetter(c);
    case 'F':
        return c == 'e' || c == 'i' || c == 'y';
    case 'K':
        return c == 'c' || c == 'f' || c == 'k' || c == 'p' || c == 's' || c == 't' || c == 'x';
    default:
        return cls == c;
    }
}

/// `word` has a NUL before its first letter (word[-1]) and after its last.
bool RuleMatches(const detail::SpeechRule& rule, const char* word, u32 pos) noexcept
{
    u32 end = pos;
    for (u32 i = 0u; rule.match[i] != '\0'; ++i, ++end)
    {
        if (word[end] != rule.match[i])
        {
            return false;
        }
    }
    const char* right = word + end;
    for (u32 i = 0u; rule.right[i] != '\0'; ++i)
    {
        const char cls = rule.right[i];
        if (cls == 'S' || cls == 'M')
        {
            return SuffixMatches(right, cls == 'M'); // always last in a pattern
        }
        if (!ClassMatches(cls, *right))
        {
            return false;
        }
        if (*right != '\0')
        {
            ++right;
        }
    }
    const char* left = word + pos;
    for (u32 i = StrLen(rule.left); i > 0u; --i)
    {
        const char cls = rule.left[i - 1u];
        if (cls == 'Z')
        {
            while (IsConsonantLetter(left[-1]))
            {
                --left;
            }
            continue;
        }
        if (!ClassMatches(cls, left[-1]))
        {
            return false;
        }
        if (left[-1] != '\0')
        {
            --left;
        }
    }
    return true;
}

/// Mark the stressed vowel of a word that came from the rules: the one before
/// "-tion" / "-sion", else the first full vowel, skipping a short prefix.
void PlaceStress(UnitWriter& w, u32 start, const char* word) noexcept
{
    static constexpr const char* kPrefixes[] = {"re", "de", "be", "un", "dis", "pre", "con", "com"};
    if (w.full)
    {
        return;
    }
    u32 first = w.count;
    u32 second = w.count;
    for (u32 i = start; i < w.count; ++i)
    {
        if (w.out[i].stressed)
        {
            return;
        }
        if (!IsVowelSound(w.out[i].phoneme))
        {
            continue;
        }
        const bool reduced = w.out[i].phoneme == Phoneme::AX;
        const bool before_tion = i + 2u < w.count && w.out[i + 2u].phoneme == Phoneme::AX &&
                                 (w.out[i + 1u].phoneme == Phoneme::SH || w.out[i + 1u].phoneme == Phoneme::ZH);
        if (before_tion && !reduced)
        {
            w.out[i].stressed = true;
            return;
        }
        if (first == w.count)
        {
            first = i;
        }
        else if (second == w.count && !reduced)
        {
            second = i;
        }
    }
    if (first == w.count)
    {
        return;
    }
    bool skip = w.out[first].phoneme == Phoneme::AX;
    for (const char* prefix : kPrefixes)
    {
        const u32 n = StrLen(prefix);
        bool same = true;
        for (u32 i = 0u; same && i < n; ++i)
        {
            same = word[i] == prefix[i];
        }
        skip = skip || same;
    }
    w.out[(skip && second != w.count) ? second : first].stressed = true;
}

void PutLetterName(UnitWriter& w, char letter) noexcept
{
    PutPhonemes(w, detail::kLetterNames[letter - 'a']);
    w.Break(Phoneme::Gap);
}

/// Plural, past and -ing forms of a listed word ("windows", "selected",
/// "opening"). Returns true when it was said.
bool PutInflected(UnitWriter& w, const char* word, u32 len) noexcept
{
    const char* stem = nullptr;
    enum class Ending
    {
        Plural,
        Past,
        Ing,
    } ending = Ending::Plural;
    // Short stems are left alone: "noted" is not "not" + "ed".
    if (len > 3u && word[len - 1u] == 's')
    {
        const char before = word[len - 2u] == 'e' ? word[len - 3u] : '\0';
        stem = FindWord(word, len - 1u);
        if (stem == nullptr && (before == 's' || before == 'x' || before == 'h'))
        {
            stem = FindWord(word, len - 2u);
        }
    }
    else if (len > 5u && word[len - 2u] == 'e' && word[len - 1u] == 'd')
    {
        ending = Ending::Past;
        stem = FindWord(word, len - 2u);
        if (stem == nullptr)
        {
            stem = FindWord(word, len - 1u);
        }
    }
    else if (len > 6u && word[len - 3u] == 'i' && word[len - 2u] == 'n' && word[len - 1u] == 'g')
    {
        ending = Ending::Ing;
        stem = FindWord(word, len - 3u);
        if (stem == nullptr)
        {
            char with_e[kWordCap] = {};
            for (u32 i = 0u; i < len - 3u; ++i)
            {
                with_e[i] = word[i];
            }
            with_e[len - 3u] = 'e';
            stem = FindWord(with_e, len - 2u);
        }
    }
    if (stem == nullptr || stem[0] == '=' || w.full)
    {
        return false;
    }
    PutPhonemes(w, stem);
    if (w.full || w.count == 0u)
    {
        return true;
    }
    const Phoneme last = w.out[w.count - 1u].phoneme;
    const bool hiss = last == Phoneme::S || last == Phoneme::Z || last == Phoneme::SH || last == Phoneme::ZH ||
                      last == Phoneme::CH || last == Phoneme::JH;
    const bool voiceless = last == Phoneme::P || last == Phoneme::T || last == Phoneme::K || last == Phoneme::F ||
                           last == Phoneme::TH || last == Phoneme::S || last == Phoneme::SH || last == Phoneme::CH;
    switch (ending)
    {
    case Ending::Plural:
        PutPhonemes(w, hiss ? "IH Z" : (voiceless ? "S" : "Z"));
        break;
    case Ending::Past:
        PutPhonemes(w, (last == Phoneme::T || last == Phoneme::D) ? "IH D" : (voiceless ? "T" : "D"));
        break;
    case Ending::Ing:
        PutPhonemes(w, "IH NG");
        break;
    }
    return true;
}

/// True when the rules would make noise of `word`: no vowel at all, a long
/// run of consonants, or the same letter three times.
bool NeedsSpelling(const char* word, u32 len) noexcept
{
    u32 run = 0u;
    bool vowel = false;
    for (u32 i = 0u; i < len; ++i)
    {
        if (i >= 2u && word[i] == word[i - 1u] && word[i] == word[i - 2u])
        {
            return true;
        }
        if (IsVowelLetter(word[i]))
        {
            vowel = true;
            run = 0u;
        }
        else if (++run > 5u)
        {
            return true;
        }
    }
    return !vowel;
}

/// Say one word. `padded` holds a NUL, `len` lower-case letters and a NUL.
/// `spell_short` is set for capitals and for letters next to digits, where a
/// short word is more likely an abbreviation.
void PutWord(UnitWriter& w, const char* padded, u32 len, bool spell_short) noexcept
{
    const char* word = padded + 1;
    if (len == 0u || w.full)
    {
        return;
    }
    const char* listed = (len == 1u && spell_short) ? nullptr : FindWord(word, len);
    const bool spell = (listed != nullptr && listed[0] == '=') ||
                       (listed == nullptr && (len == 1u || (spell_short && len <= 3u) || NeedsSpelling(word, len)));
    if (spell)
    {
        for (u32 i = 0u; i < len; ++i)
        {
            PutLetterName(w, word[i]);
        }
        return;
    }
    if (listed != nullptr)
    {
        PutPhonemes(w, listed);
    }
    else if (!PutInflected(w, word, len))
    {
        const u32 start = w.count;
        u32 pos = 0u;
        while (pos < len)
        {
            u32 used = 1u;
            for (const detail::SpeechRule& rule : detail::kSpeechRules)
            {
                if (rule.match[0] == word[pos] && RuleMatches(rule, word, pos))
                {
                    PutPhonemes(w, rule.phonemes);
                    used = StrLen(rule.match);
                    break;
                }
            }
            pos += used;
        }
        PlaceStress(w, start, word);
    }
    w.Break(Phoneme::Gap);
}

/// Say a phrase of plain lower-case words.
void PutPhrase(UnitWriter& w, const char* phrase) noexcept
{
    char padded[kWordCap + 2u] = {};
    u32 len = 0u;
    for (u32 i = 0u;; ++i)
    {
        const char c = phrase[i];
        if (c >= 'a' && c <= 'z' && len < kWordCap)
        {
            padded[1u + len++] = c;
            continue;
        }
        padded[1u + len] = '\0';
        PutWord(w, padded, len, false);
        len = 0u;
        if (c == '\0')
        {
            return;
        }
    }
}

void PutBelowThousand(UnitWriter& w, u32 v) noexcept
{
    if (v >= 100u)
    {
        PutPhrase(w, detail::kSmallNumbers[v / 100u]);
        PutPhrase(w, "hundred");
        v %= 100u;
        if (v == 0u)
        {
            return;
        }
    }
    if (v >= 20u)
    {
        PutPhrase(w, detail::kTens[v / 10u]);
        v %= 10u;
        if (v == 0u)
        {
            return;
        }
    }
    PutPhrase(w, detail::kSmallNumbers[v]);
}

/// Read a run of digits: as a number up to 999 999 999, else (and with a
/// leading zero) digit by digit.
void PutNumber(UnitWriter& w, const char* digits, u32 len, bool one_by_one) noexcept
{
    if (one_by_one || len > 9u || (len > 1u && digits[0] == '0'))
    {
        for (u32 i = 0u; i < len; ++i)
        {
            PutPhrase(w, detail::kSmallNumbers[digits[i] - '0']);
        }
        return;
    }
    u32 v = 0u;
    for (u32 i = 0u; i < len; ++i)
    {
        v = v * 10u + static_cast<u32>(digits[i] - '0');
    }
    if (v >= 1000000u)
    {
        PutBelowThousand(w, v / 1000000u);
        PutPhrase(w, "million");
        v %= 1000000u;
        if (v == 0u)
        {
            return;
        }
    }
    if (v >= 1000u)
    {
        PutBelowThousand(w, v / 1000u);
        PutPhrase(w, "thousand");
        v %= 1000u;
        if (v == 0u)
        {
            return;
        }
    }
    PutBelowThousand(w, v);
}

/// Name of an ASCII symbol or a common Latin-1 one; null for the rest.
const char* SymbolName(u32 cp) noexcept
{
    switch (cp)
    {
    case '!':
        return "exclamation mark";
    case '"':
        return "quote";
    case '#':
        return "number sign";
    case '$':
        return "dollar";
    case '%':
        return "percent";
    case '&':
        return "and";
    case '\'':
        return "apostrophe";
    case '(':
        return "left paren";
    case ')':
        return "right paren";
    case '*':
        return "star";
    case '+':
        return "plus";
    case ',':
        return "comma";
    case '-':
        return "dash";
    case '.':
        return "dot";
    case '/':
        return "slash";
    case ':':
        return "colon";
    case ';':
        return "semicolon";
    case '<':
        return "less than";
    case '=':
        return "equals";
    case '>':
        return "greater than";
    case '?':
        return "question mark";
    case '@':
        return "at";
    case '[':
        return "left bracket";
    case '\\':
        return "backslash";
    case ']':
        return "right bracket";
    case '^':
        return "caret";
    case '_':
        return "underscore";
    case '`':
        return "back quote";
    case '{':
        return "left brace";
    case '|':
        return "bar";
    case '}':
        return "right brace";
    case '~':
        return "tilde";
    case 0xA3u:
        return "pound";
    case 0xB0u:
        return "degrees";
    case 0xB1u:
        return "plus or minus";
    case 0xD7u:
        return "times";
    case 0xF7u:
        return "divided by";
    case 0x20ACu:
        return "euro";
    default:
        return nullptr;
    }
}

/// Punctuation that is heard as a pause (or not at all) inside text, and only
/// named when the text holds nothing else. `Phoneme::Count` means: not that
/// kind of symbol.
Phoneme SilentPunctuation(u32 cp) noexcept
{
    switch (cp)
    {
    case '.':
    case '!':
        return Phoneme::Pause;
    case '?':
        return Phoneme::PauseAsk;
    case ',':
    case ';':
    case ':':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '-':
    case 0x2013u: // en dash
    case 0x2014u: // em dash
    case 0x2026u: // ellipsis
        return Phoneme::Comma;
    case '"':
    case '\'':
    case '`':
    case 0x2018u: // curly quotes
    case 0x2019u:
    case 0x201Cu:
    case 0x201Du:
    case 0x00B7u: // middle dot
    case 0x2022u: // bullet
        return Phoneme::Gap;
    default:
        return Phoneme::Count;
    }
}

} // namespace

const char* SpeechPhonemeName(Phoneme p) noexcept
{
    const u32 i = static_cast<u32>(p);
    return i < kPhonemeCount ? kPhonemeNames[i] : "";
}

u32 SpeechTextToUnits(const char* text, SpeechUnit* out, u32 cap) noexcept
{
    if (text == nullptr || out == nullptr || cap == 0u)
    {
        return 0u;
    }
    UnitWriter w{out, cap, 0u, 0u, false};

    // A lone symbol ("," typed into a field) is named; in running text the
    // same character is only a pause.
    bool has_word = false;
    for (u32 i = 0u; text[i] != '\0';)
    {
        u32 used = 1u;
        const u32 cp = util::Utf8DecodeNext(text + i, util::kUtf8NulTerminated, &used);
        has_word = has_word || IsDigit(cp) || FoldLetter(cp) != '\0';
        i += used;
    }

    u32 prev = 0u; // code point before the current one
    for (u32 i = 0u; text[i] != '\0' && !w.full;)
    {
        u32 used = 1u;
        const u32 cp = util::Utf8DecodeNext(text + i, util::kUtf8NulTerminated, &used);

        // --- a word ---
        if (FoldLetter(cp) != '\0')
        {
            char padded[kWordCap + 2u] = {};
            u32 len = 0u;
            u32 capitals = 0u;
            bool last_lower = false;
            const bool after_digit = IsDigit(prev);
            const bool from_start = i == 0u;
            u32 c = cp;
            while (len < kWordCap)
            {
                const char letter = FoldLetter(c);
                if (letter == '\0')
                {
                    // An apostrophe inside a word is not heard.
                    if ((c == '\'' || c == 0x2019u) && IsAsciiLetter(static_cast<u8>(text[i + used])))
                    {
                        i += used;
                        c = util::Utf8DecodeNext(text + i, util::kUtf8NulTerminated, &used);
                        continue;
                    }
                    break;
                }
                const bool upper = letter >= 'A' && letter <= 'Z';
                if (upper && last_lower && FindWord(padded + 1, len) != nullptr)
                {
                    break; // "ScreenShot": two words when the first is one
                }
                capitals += upper ? 1u : 0u;
                last_lower = !upper;
                padded[1u + len++] = static_cast<char>(upper ? letter + ('a' - 'A') : letter);
                prev = c;
                i += used;
                if (text[i] == '\0')
                {
                    c = 0u;
                    break;
                }
                c = util::Utf8DecodeNext(text + i, util::kUtf8NulTerminated, &used);
            }
            padded[1u + len] = '\0';
            // A capital, or a letter that is the whole text (typing echo).
            const bool alone = len == 1u && (capitals == 1u || (from_start && c == 0u));
            PutWord(w, padded, len, alone || after_digit || IsDigit(c) || (capitals == len && len > 1u));
            continue;
        }

        // --- a number ---
        if (IsDigit(cp))
        {
            char digits[12] = {};
            u32 len = 0u;
            const bool fraction = prev == '.';
            while (IsDigit(static_cast<u8>(text[i])))
            {
                if (len == sizeof(digits))
                {
                    PutNumber(w, digits, len, true);
                    len = 0u;
                }
                digits[len++] = text[i++];
                // "1,234": a comma between groups of three is not a pause.
                if (text[i] == ',' && len <= 6u && IsDigit(static_cast<u8>(text[i + 1u])) &&
                    IsDigit(static_cast<u8>(text[i + 2u])) && IsDigit(static_cast<u8>(text[i + 3u])) &&
                    !IsDigit(static_cast<u8>(text[i + 4u])))
                {
                    ++i;
                }
            }
            PutNumber(w, digits, len, fraction);
            prev = '0';
            continue;
        }

        // --- everything else ---
        i += used;
        const u32 next = static_cast<u8>(text[i]);
        const bool next_word = IsDigit(next) || IsAsciiLetter(next);
        const bool prev_word = IsDigit(prev) || FoldLetter(prev) != '\0';
        const Phoneme silent = SilentPunctuation(cp);
        if (cp <= ' ' || cp == 0xA0u)
        {
            w.Break(Phoneme::Gap);
        }
        else if (cp == '-' && IsDigit(next) && !prev_word)
        {
            PutPhrase(w, "minus");
        }
        else if (has_word && prev_word && next_word && (cp == '.' || cp == '-' || cp == ':'))
        {
            // Inside a file name, a number, a time or a hyphenated word.
            if (cp == '.')
            {
                PutPhrase(w, (IsDigit(prev) && IsDigit(next)) ? "point" : "dot");
            }
        }
        else if (has_word && cp == '.' && next_word)
        {
            PutPhrase(w, "dot"); // ".config"
        }
        else if (has_word && silent != Phoneme::Count)
        {
            w.Break(silent);
        }
        else if (cp == prev)
        {
            // "=====": once is enough.
        }
        else if (const char* name = SymbolName(cp); name != nullptr)
        {
            PutPhrase(w, name);
        }
        else if (silent == Phoneme::Count && (prev < 0x80u || SymbolName(prev) != nullptr || FoldLetter(prev) != '\0'))
        {
            // A run of characters from another script is announced once.
            PutPhrase(w, "unreadable text");
        }
        prev = cp;
    }
    w.Break(Phoneme::Pause);
    return w.count;
}

} // namespace duetos::accessibility::speech
