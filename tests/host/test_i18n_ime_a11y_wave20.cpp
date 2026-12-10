// tests/host/test_i18n_ime_a11y_wave20.cpp
//
// Wave 20 Track 15 host unit tests covering:
//   - kernel/i18n/locale_table.{h,cpp} : 5-locale UTF-8 string catalog, BCP-47
//     tag parser with primary-language fallback to en-US, guaranteed non-null
//     lookups, and global/per-session locale state.
//   - kernel/drivers/input/ime.{h,cpp} : DirectAscii, DeadKeyLatin combining
//     sequences / non-combining fallback / cancellation, and RomajiKana trie
//     with preedit, sokuon, moraic n, bounded candidate list (kMaxCandidates=8),
//     Space/1..8/Enter commit, Tab/Arrow navigation, Backspace UTF-8 edit, Esc cancel.
//   - kernel/accessibility/screen_reader.{h,cpp} : AT-SPI-equivalent 64-node
//     accessibility tree, roles/states/parent-child links, focus/value/state
//     mutation narration, 32-slot bounded utterance ring with assertive live-region
//     priority preemption, enable/disable toggle, and I18nImeA11ySelfTest().

#include "host_test_helper.h"

#include "accessibility/screen_reader.h"
#include "crypto_host_shims.h"
#include "drivers/input/ime.h"
#include "i18n/locale_table.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace
{

using namespace duetos;
using namespace duetos::i18n;
using namespace duetos::drivers::input::ime;
using namespace duetos::accessibility;

// ---------------------------------------------------------------------------
// 1. I18N Locale String Catalog & BCP-47 Parser
// ---------------------------------------------------------------------------

void TestI18nLocalesAndBcp47Fallback()
{
    ResetLocaleState();

    // Canonical tags & native names for all 5 locales.
    EXPECT_STREQ(LocaleTag(LocaleId::EnUs), "en-US");
    EXPECT_STREQ(LocaleTag(LocaleId::EsEs), "es-ES");
    EXPECT_STREQ(LocaleTag(LocaleId::FrFr), "fr-FR");
    EXPECT_STREQ(LocaleTag(LocaleId::DeDe), "de-DE");
    EXPECT_STREQ(LocaleTag(LocaleId::JaJp), "ja-JP");
    EXPECT_STREQ(LocaleTag(LocaleId::Count), "en-US");

    EXPECT_STREQ(LocaleNativeName(LocaleId::EnUs), "English (US)");
    EXPECT_STREQ(LocaleNativeName(LocaleId::EsEs), "Espa\xC3\xB1ol");
    EXPECT_STREQ(LocaleNativeName(LocaleId::FrFr), "Fran\xC3\xA7"
                                                   "ais");
    EXPECT_STREQ(LocaleNativeName(LocaleId::DeDe), "Deutsch");
    EXPECT_STREQ(LocaleNativeName(LocaleId::JaJp), "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E");

    // Exact BCP-47 tags (case-insensitive, '-' or '_', POSIX encoding suffix).
    EXPECT_EQ(ParseLocaleTag("en-US"), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag("es-ES"), LocaleId::EsEs);
    EXPECT_EQ(ParseLocaleTag("fr-FR"), LocaleId::FrFr);
    EXPECT_EQ(ParseLocaleTag("de-DE"), LocaleId::DeDe);
    EXPECT_EQ(ParseLocaleTag("ja-JP"), LocaleId::JaJp);
    EXPECT_EQ(ParseLocaleTag("JA_jp"), LocaleId::JaJp);
    EXPECT_EQ(ParseLocaleTag("  fr_FR.UTF-8"), LocaleId::FrFr);

    // Regional / script fallback to primary language.
    EXPECT_EQ(ParseLocaleTag("es-MX"), LocaleId::EsEs);
    EXPECT_EQ(ParseLocaleTag("es-AR"), LocaleId::EsEs);
    EXPECT_EQ(ParseLocaleTag("fr-CA"), LocaleId::FrFr);
    EXPECT_EQ(ParseLocaleTag("de-AT"), LocaleId::DeDe);
    EXPECT_EQ(ParseLocaleTag("de-CH"), LocaleId::DeDe);
    EXPECT_EQ(ParseLocaleTag("ja"), LocaleId::JaJp);
    EXPECT_EQ(ParseLocaleTag("ja-Latn-JP"), LocaleId::JaJp);
    EXPECT_EQ(ParseLocaleTag("en-GB"), LocaleId::EnUs);

    // Unknown / empty / malformed / null tags default safely to EnUs.
    EXPECT_EQ(ParseLocaleTag(nullptr), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag(""), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag("   "), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag("xx-YY"), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag("zh-CN"), LocaleId::EnUs);
    EXPECT_EQ(ParseLocaleTag("123"), LocaleId::EnUs);

    // Every built-in locale must provide explicit non-empty UTF-8 strings for every MsgId.
    for (u32 loc = 0u; loc < kLocaleCount; ++loc)
    {
        const LocaleId lid = static_cast<LocaleId>(loc);
        for (u32 m = 0u; m < kMsgCount; ++m)
        {
            const MsgId mid = static_cast<MsgId>(m);
            EXPECT_TRUE(LocaleHasExplicitTranslation(lid, mid));
            const char* s = LookupString(lid, mid);
            EXPECT_NE(s, nullptr);
            if (s != nullptr)
            {
                EXPECT_NE(s[0], '\0');
            }
        }
    }

    // Spot-check UTF-8 byte sequences across all 5 locales.
    EXPECT_STREQ(LookupString(LocaleId::EnUs, MsgId::FileSave), "Save File");
    EXPECT_STREQ(LookupString(LocaleId::EsEs, MsgId::Ok), "Aceptar");
    EXPECT_STREQ(LookupString(LocaleId::EsEs, MsgId::Settings), "Configuraci\xC3\xB3n");
    EXPECT_STREQ(LookupString(LocaleId::EsEs, MsgId::BatteryLow), "Bater\xC3\xAD"
                                                                  "a baja");
    EXPECT_STREQ(LookupString(LocaleId::FrFr, MsgId::AccessScreenReader), "Lecteur d'\xC3\xA9"
                                                                          "cran");
    EXPECT_STREQ(LookupString(LocaleId::FrFr, MsgId::NetworkConnected), "R\xC3\xA9seau connect\xC3\xA9");
    EXPECT_STREQ(LookupString(LocaleId::DeDe, MsgId::Close), "Schlie\xC3\x9F"
                                                             "en");
    EXPECT_STREQ(LookupString(LocaleId::DeDe, MsgId::FileOpen), "Datei \xC3\xB6"
                                                                "ffnen");
    EXPECT_STREQ(LookupString(LocaleId::JaJp, MsgId::Settings), "\xE8\xA8\xAD\xE5\xAE\x9A");
    EXPECT_STREQ(LookupString(LocaleId::JaJp, MsgId::AccessScreenReader),
                 "\xE3\x82\xB9\xE3\x82\xAF\xE3\x83\xAA\xE3\x83\xBC\xE3\x83\xB3"
                 "\xE3\x83\xAA\xE3\x83\xBC\xE3\x83\x80\xE3\x83\xBC");

    // Out-of-range locale falls back to EnUs; out-of-range MsgId returns non-null "".
    EXPECT_STREQ(LookupString(static_cast<LocaleId>(99u), MsgId::Settings), "Settings");
    const char* bad_msg = LookupString(LocaleId::EnUs, MsgId::Count);
    EXPECT_NE(bad_msg, nullptr);
    EXPECT_STREQ(bad_msg, "");

    // Global & per-session locale state.
    EXPECT_EQ(GetActiveLocale(), LocaleId::EnUs);
    EXPECT_FALSE(SetActiveLocale(LocaleId::Count));
    EXPECT_EQ(SetActiveLocaleByTag("es-MX"), LocaleId::EsEs);
    EXPECT_EQ(GetActiveLocale(), LocaleId::EsEs);
    EXPECT_STREQ(LookupActiveString(MsgId::Cancel), "Cancelar");

    // Session 1 inherits global EsEs; Session 2 overrides to JaJp.
    EXPECT_FALSE(HasSessionLocale(1u));
    EXPECT_EQ(GetSessionLocale(1u), LocaleId::EsEs);
    EXPECT_TRUE(SetSessionLocale(2u, LocaleId::JaJp));
    EXPECT_TRUE(HasSessionLocale(2u));
    EXPECT_EQ(GetSessionLocale(2u), LocaleId::JaJp);
    EXPECT_STREQ(LookupSessionString(2u, MsgId::Terminal),
                 "\xE3\x82\xBF\xE3\x83\xBC\xE3\x83\x9F\xE3\x83\x8A\xE3\x83\xAB");
    EXPECT_STREQ(LookupSessionString(1u, MsgId::Terminal), "Terminal");

    // Clearing session 2 reverts to global locale.
    EXPECT_TRUE(ClearSessionLocale(2u));
    EXPECT_FALSE(HasSessionLocale(2u));
    EXPECT_EQ(GetSessionLocale(2u), LocaleId::EsEs);

    // Out-of-bounds session ids rejected cleanly.
    EXPECT_FALSE(SetSessionLocale(kMaxLocaleSessions, LocaleId::FrFr));
    EXPECT_FALSE(ClearSessionLocale(kMaxLocaleSessions));
    EXPECT_EQ(GetSessionLocale(kMaxLocaleSessions), LocaleId::EsEs);

    ResetLocaleState();
    EXPECT_EQ(GetActiveLocale(), LocaleId::EnUs);
}

// ---------------------------------------------------------------------------
// 2. Dead-Key Latin IME & DirectAscii Mode
// ---------------------------------------------------------------------------

void TestImeDirectAndDeadKeyLatin()
{
    ImeContext ctx{};
    EXPECT_EQ(ImeGetMode(ctx), ImeMode::DirectAscii);

    // DirectAscii commits printable ASCII, ignores releases, passes through control keys.
    ImeResult r = ImeFeedChar(ctx, 'A');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_TRUE(r.consumed);
    EXPECT_STREQ(r.committed, "A");

    r = ImeFeedKey(ctx, static_cast<u16>('A'), true); // release ignored
    EXPECT_EQ(r.outcome, ImeOutcome::PassThrough);
    EXPECT_FALSE(r.consumed);

    r = ImeFeedKey(ctx, kImeKeyBackspace);
    EXPECT_EQ(r.outcome, ImeOutcome::PassThrough);
    EXPECT_FALSE(r.consumed);

    // DeadKeyLatin: all 5 dead keys combining with vowels / n / c / uppercase.
    ImeSetMode(ctx, ImeMode::DeadKeyLatin);
    struct DeadPair
    {
        char dead;
        char base;
        const char* expected;
    };
    constexpr DeadPair kPairs[] = {
        {'\'', 'a', "\xC3\xA1"}, // a-acute
        {'\'', 'e', "\xC3\xA9"}, // e-acute
        {'\'', 'c', "\xC3\xA7"}, // c-cedilla
        {'\'', 'E', "\xC3\x89"}, // E-acute
        {'`', 'a', "\xC3\xA0"},  // a-grave
        {'`', 'e', "\xC3\xA8"},  // e-grave
        {'^', 'e', "\xC3\xAA"},  // e-circumflex
        {'^', 'o', "\xC3\xB4"},  // o-circumflex
        {'~', 'n', "\xC3\xB1"},  // n-tilde
        {'~', 'N', "\xC3\x91"},  // N-tilde
        {'"', 'u', "\xC3\xBC"},  // u-umlaut
        {'"', 'a', "\xC3\xA4"},  // a-umlaut
        {'"', 'O', "\xC3\x96"},  // O-umlaut
    };

    for (const DeadPair& p : kPairs)
    {
        r = ImeFeedChar(ctx, p.dead);
        EXPECT_EQ(r.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(r.consumed);
        EXPECT_TRUE(ctx.IsComposing());
        EXPECT_EQ(ctx.preedit[0], p.dead);

        r = ImeFeedChar(ctx, p.base);
        EXPECT_EQ(r.outcome, ImeOutcome::Committed);
        EXPECT_TRUE(r.consumed);
        EXPECT_STREQ(r.committed, p.expected);
        EXPECT_FALSE(ctx.IsComposing());
    }

    // Non-combining pair emits literal dead key + base character.
    r = ImeFeedChar(ctx, '\'');
    EXPECT_EQ(r.outcome, ImeOutcome::Composing);
    r = ImeFeedChar(ctx, 'k');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "'k");
    EXPECT_FALSE(ctx.IsComposing());

    r = ImeFeedChar(ctx, '~');
    r = ImeFeedChar(ctx, 'b');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "~b");

    // Dead key + Space emits standalone dead key character.
    r = ImeFeedChar(ctx, '^');
    r = ImeFeedKey(ctx, kImeKeySpace);
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "^");
    EXPECT_FALSE(ctx.IsComposing());

    // Dead key + Esc cancels cleanly.
    r = ImeFeedChar(ctx, '"');
    EXPECT_TRUE(ctx.IsComposing());
    r = ImeFeedKey(ctx, kImeKeyEsc);
    EXPECT_EQ(r.outcome, ImeOutcome::Cancelled);
    EXPECT_TRUE(r.consumed);
    EXPECT_FALSE(ctx.IsComposing());

    // Dead key + Backspace clears pending dead key without committing.
    r = ImeFeedChar(ctx, '`');
    EXPECT_TRUE(ctx.IsComposing());
    r = ImeFeedKey(ctx, kImeKeyBackspace);
    EXPECT_EQ(r.outcome, ImeOutcome::Composing);
    EXPECT_TRUE(r.consumed);
    EXPECT_FALSE(ctx.IsComposing());
}

// ---------------------------------------------------------------------------
// 3. Romaji->Kana IME: Trie, Preedit, Candidates, Commit, Backspace, Esc
// ---------------------------------------------------------------------------

void TestImeRomajiKana()
{
    ImeContext ctx{};
    ImeSetMode(ctx, ImeMode::RomajiKana);

    // Basic syllables: ka, ki, ku, sa, shi -> Hiragana UTF-8 sequences.
    auto feed_str = [&](const char* s)
    {
        for (u32 i = 0u; s[i] != '\0'; ++i)
        {
            const ImeResult res = ImeFeedChar(ctx, s[i]);
            EXPECT_EQ(res.outcome, ImeOutcome::Composing);
            EXPECT_TRUE(res.consumed);
        }
    };

    // "ka" -> Hiragana KA + candidates (Hiragana, Katakana, Kanji, raw) committed via Enter.
    feed_str("ka");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8B");
    EXPECT_TRUE(ctx.candidate_count >= 6u && ctx.candidate_count <= kMaxCandidates);
    EXPECT_STREQ(ctx.candidates[0].text, "\xE3\x81\x8B"); // Hiragana ka
    EXPECT_STREQ(ctx.candidates[1].text, "\xE3\x82\xAB"); // Katakana ka
    EXPECT_STREQ(ctx.candidates[2].text, "\xE7\x81\xAB"); // Kanji fire
    ImeResult r = ImeFeedKey(ctx, kImeKeyEnter);
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE3\x81\x8B");
    EXPECT_FALSE(ctx.IsComposing());

    // "ki" -> Hiragana ki, select candidate '3' (Kanji tree, U+6728).
    feed_str("ki");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8D");
    r = ImeFeedChar(ctx, '3');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE6\x9C\xA8");

    // "ku" -> Hiragana ku, commit via Space.
    feed_str("ku");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8F");
    r = ImeFeedKey(ctx, kImeKeySpace);
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE3\x81\x8F");

    // "sashi" -> Hiragana sashi, ArrowDown selects Katakana sashi, Space commits it.
    feed_str("sashi");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x95\xE3\x81\x97");
    EXPECT_STREQ(ctx.candidates[1].text, "\xE3\x82\xB5\xE3\x82\xB7");
    r = ImeFeedKey(ctx, kImeKeyArrowDown);
    EXPECT_EQ(r.outcome, ImeOutcome::Composing);
    EXPECT_EQ(ctx.selected_candidate, 1u);
    r = ImeFeedKey(ctx, kImeKeySpace);
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE3\x82\xB5\xE3\x82\xB7");

    // Moraic n: standalone 'n' commits U+3093; "nka" -> U+3093+ka; "nihon" -> candidate '3' = Nihon.
    feed_str("n");
    EXPECT_STREQ(ctx.candidates[0].text, "\xE3\x82\x93");
    r = ImeFeedKey(ctx, kImeKeyEnter);
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE3\x82\x93");

    feed_str("nka");
    EXPECT_STREQ(ctx.preedit, "\xE3\x82\x93\xE3\x81\x8B");
    r = ImeFeedKey(ctx, kImeKeyEsc);
    EXPECT_EQ(r.outcome, ImeOutcome::Cancelled);
    EXPECT_FALSE(ctx.IsComposing());

    feed_str("nihon");
    EXPECT_STREQ(ctx.candidates[0].text, "\xE3\x81\xAB\xE3\x81\xBB\xE3\x82\x93"); // Hiragana nihon
    EXPECT_STREQ(ctx.candidates[2].text, "\xE6\x97\xA5\xE6\x9C\xAC");             // Kanji Nihon
    r = ImeFeedChar(ctx, '3');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE6\x97\xA5\xE6\x9C\xAC");

    // Sokuon (double consonant): "settei" -> Hiragana settei, candidate '3' = Kanji Settings.
    feed_str("settei");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x9B\xE3\x81\xA3\xE3\x81\xA6\xE3\x81\x84");
    EXPECT_STREQ(ctx.candidates[2].text, "\xE8\xA8\xAD\xE5\xAE\x9A");
    r = ImeFeedChar(ctx, '3');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "\xE8\xA8\xAD\xE5\xAE\x9A");

    // "duet" -> Hiragana du+e + pending 't', then 'o' -> du+e+to, candidate '4' = "DuetOS".
    feed_str("duet");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\xA5\xE3\x81\x88t");
    feed_str("o");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\xA5\xE3\x81\x88\xE3\x81\xA8");
    EXPECT_STREQ(ctx.candidates[2].text, "\xE3\x83\x87\xE3\x83\xA5\xE3\x82\xA8\xE3\x83\x83\xE3\x83\x88");
    EXPECT_STREQ(ctx.candidates[3].text, "DuetOS");
    r = ImeFeedChar(ctx, '4');
    EXPECT_EQ(r.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r.committed, "DuetOS");

    // Backspace edits pending romaji first, then whole UTF-8 kana glyphs, then passes through.
    feed_str("kash");
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8Bsh");
    r = ImeFeedKey(ctx, kImeKeyBackspace); // deletes 'h'
    EXPECT_EQ(r.outcome, ImeOutcome::Composing);
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8Bs");
    r = ImeFeedKey(ctx, kImeKeyBackspace); // deletes 's'
    EXPECT_STREQ(ctx.preedit, "\xE3\x81\x8B");
    r = ImeFeedKey(ctx, kImeKeyBackspace); // deletes full 3-byte UTF-8 Hiragana ka
    EXPECT_EQ(ctx.preedit_len, 0u);
    EXPECT_FALSE(ctx.IsComposing());
    r = ImeFeedKey(ctx, kImeKeyBackspace); // now empty -> PassThrough
    EXPECT_EQ(r.outcome, ImeOutcome::PassThrough);
    EXPECT_FALSE(r.consumed);

    // Global IME wrapper sanity.
    ImeGlobalReset();
    ImeGlobalSetMode(ImeMode::DeadKeyLatin);
    EXPECT_EQ(ImeGlobalGetMode(), ImeMode::DeadKeyLatin);
    r = ImeGlobalFeedKey(static_cast<u16>('\''));
    EXPECT_TRUE(ImeGlobalIsComposing());
    r = ImeGlobalFeedKey(static_cast<u16>('a'));
    EXPECT_STREQ(r.committed, "\xC3\xA1");
    EXPECT_FALSE(ImeGlobalIsComposing());
    ImeGlobalReset();
}

// ---------------------------------------------------------------------------
// 4. Accessibility Tree & Screen Reader Narrator Queue
// ---------------------------------------------------------------------------

void TestAccessibilityTreeAndScreenReader()
{
    ScreenReaderReset(true);
    EXPECT_TRUE(ScreenReaderIsEnabled());
    EXPECT_EQ(NodeCount(), 0u);
    EXPECT_EQ(GetFocusedNode(), kInvalidNodeId);

    // Build window -> {menu -> menuitem, checkbox, textfield, button, label, listitem}.
    const u32 win = CreateNode(A11yRole::Window, "DuetOS Settings", kInvalidNodeId, A11yRect{10, 20, 800u, 600u});
    const u32 menu = CreateNode(A11yRole::Menu, "File", win, A11yRect{10, 20, 80u, 24u});
    const u32 item = CreateNode(A11yRole::MenuItem, "Open", menu, A11yRect{10, 44, 120u, 22u});
    const u32 chk = CreateNode(A11yRole::CheckBox, "High Contrast", win, A11yRect{24, 80, 160u, 24u});
    const u32 txt = CreateNode(A11yRole::TextField, "Hostname", win, A11yRect{24, 112, 200u, 24u});
    const u32 btn = CreateNode(A11yRole::Button, "Apply", win, A11yRect{24, 150, 96u, 28u}, kA11yStateDisabled);
    const u32 lbl = CreateNode(A11yRole::Label, "Status", win, A11yRect{24, 184, 200u, 20u});
    const u32 li = CreateNode(A11yRole::ListItem, "en-US", win, A11yRect{24, 210, 180u, 20u});

    EXPECT_EQ(NodeCount(), 8u);
    EXPECT_NE(win, kInvalidNodeId);
    EXPECT_NE(item, kInvalidNodeId);
    EXPECT_NE(lbl, kInvalidNodeId);
    EXPECT_NE(li, kInvalidNodeId);

    // Verify parent/child/sibling links and geometry.
    A11yNode snap{};
    EXPECT_TRUE(GetNode(win, &snap));
    EXPECT_EQ(snap.first_child_id, menu);
    EXPECT_EQ(snap.bounds.w, 800u);
    EXPECT_TRUE(GetNode(menu, &snap));
    EXPECT_EQ(snap.parent_id, win);
    EXPECT_EQ(snap.first_child_id, item);
    EXPECT_EQ(snap.next_sibling_id, chk);

    // Focus transition updates Focused state bit and narrates role + states.
    EXPECT_TRUE(SetFocus(chk));
    EXPECT_EQ(GetFocusedNode(), chk);
    EXPECT_TRUE(GetNode(chk, &snap));
    EXPECT_TRUE((snap.states & kA11yStateFocused) != 0u);

    Utterance u{};
    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_EQ(u.kind, UtteranceKind::Focus);
    EXPECT_EQ(u.node_id, chk);
    EXPECT_EQ(u.role, A11yRole::CheckBox);
    EXPECT_FALSE(u.assertive);
    EXPECT_STREQ(u.text, "High Contrast, checkbox, unchecked");

    // Toggling CheckBox state preserves Focused bit and narrates checked state.
    EXPECT_TRUE(SetNodeStates(chk, kA11yStateChecked));
    EXPECT_TRUE(GetNode(chk, &snap));
    EXPECT_TRUE((snap.states & kA11yStateFocused) != 0u);
    EXPECT_TRUE((snap.states & kA11yStateChecked) != 0u);
    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_EQ(u.kind, UtteranceKind::StateChange);
    EXPECT_STREQ(u.text, "High Contrast, checkbox, checked");

    // Moving focus to disabled button clears Focused on checkbox and narrates "disabled".
    EXPECT_TRUE(SetFocus(btn));
    EXPECT_EQ(GetFocusedNode(), btn);
    EXPECT_TRUE(GetNode(chk, &snap));
    EXPECT_FALSE((snap.states & kA11yStateFocused) != 0u);
    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_STREQ(u.text, "Apply, button, disabled");

    // Value update narrates field name + role + new value.
    EXPECT_TRUE(UpdateValue(txt, "duet-box"));
    EXPECT_TRUE(GetNode(txt, &snap));
    EXPECT_STREQ(snap.value, "duet-box");
    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_EQ(u.kind, UtteranceKind::ValueChange);
    EXPECT_STREQ(u.text, "Hostname, text field: duet-box");

    // Live regions: polite appends FIFO; assertive preempts pending non-assertive items
    // while keeping earlier assertive items in FIFO order.
    EXPECT_TRUE(AnnounceLiveRegion("Download finished", LivePoliteness::Polite));
    EXPECT_TRUE(AnnounceLiveRegion("Sync complete", false));
    EXPECT_EQ(ScreenReaderPendingCount(), 2u);

    EXPECT_TRUE(AnnounceLiveRegion("Battery critically low", LivePoliteness::Assertive));
    EXPECT_EQ(ScreenReaderPendingCount(), 1u);
    EXPECT_EQ(ScreenReaderPreemptedCount(), 2u);

    // Queue a polite after the assertive, then another assertive -> keeps both assertives!
    EXPECT_TRUE(AnnounceLiveRegion("Background tick", LivePoliteness::Polite));
    EXPECT_TRUE(AnnounceLiveRegion("Thermal shutdown imminent", true));
    EXPECT_EQ(ScreenReaderPendingCount(), 2u);
    EXPECT_EQ(ScreenReaderPreemptedCount(), 3u);

    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_TRUE(u.assertive);
    EXPECT_EQ(u.kind, UtteranceKind::LiveAssertive);
    EXPECT_STREQ(u.text, "Battery critically low");

    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_TRUE(u.assertive);
    EXPECT_STREQ(u.text, "Thermal shutdown imminent");
    EXPECT_FALSE(ScreenReaderPopUtterance(&u));

    // Bounded utterance ring overflow (kMaxUtterances = 32): pushing 40 drops oldest 8.
    for (u32 i = 0u; i < kMaxUtterances + 8u; ++i)
    {
        char msg[32] = {};
        std::snprintf(msg, sizeof(msg), "msg-%u", i);
        EXPECT_TRUE(AnnounceLiveRegion(msg, LivePoliteness::Polite));
    }
    EXPECT_EQ(ScreenReaderPendingCount(), kMaxUtterances);
    EXPECT_EQ(ScreenReaderDroppedCount(), 8u);
    EXPECT_TRUE(ScreenReaderPopUtterance(&u));
    EXPECT_STREQ(u.text, "msg-8");
    ScreenReaderClearQueue();
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);

    // Disabled toggle suppresses narration without breaking tree mutations.
    ScreenReaderSetEnabled(false);
    EXPECT_FALSE(ScreenReaderIsEnabled());
    EXPECT_FALSE(AnnounceLiveRegion("Suppressed alert", LivePoliteness::Assertive));
    EXPECT_TRUE(SetFocus(txt));
    EXPECT_EQ(GetFocusedNode(), txt);
    EXPECT_TRUE(UpdateValue(txt, "silent-update"));
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);

    // DestroyNode unlinks from parent, clears focus, and frees slot.
    EXPECT_TRUE(DestroyNode(txt));
    EXPECT_EQ(GetFocusedNode(), kInvalidNodeId);
    EXPECT_FALSE(GetNode(txt, &snap));
    EXPECT_EQ(NodeCount(), 7u);

    // Pool capacity check: fill to kMaxA11yNodes (64), 65th fails cleanly.
    while (NodeCount() < kMaxA11yNodes)
    {
        EXPECT_NE(CreateNode(A11yRole::Label, "filler", win), kInvalidNodeId);
    }
    EXPECT_EQ(NodeCount(), kMaxA11yNodes);
    EXPECT_EQ(CreateNode(A11yRole::Label, "overflow", win), kInvalidNodeId);

    ScreenReaderReset(false);
}

// ---------------------------------------------------------------------------
// 5. Combined Boot Self-Test `I18nImeA11ySelfTest()` Serial Verification
// ---------------------------------------------------------------------------

void TestI18nImeA11yBootSelfTest()
{
    g_crypto_serial.clear();
    I18nImeA11ySelfTest();
    EXPECT_NE(g_crypto_serial.find("[i18n-ime-a11y-selftest] PASS (i18n-locale-catalog)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[i18n-ime-a11y-selftest] PASS (ime-deadkey-romaji)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[i18n-ime-a11y-selftest] PASS (a11y-screen-reader)"), std::string::npos);
    EXPECT_NE(g_crypto_serial.find("[i18n-ime-a11y-selftest] PASS (all)"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestI18nLocalesAndBcp47Fallback();
    TestImeDirectAndDeadKeyLatin();
    TestImeRomajiKana();
    TestAccessibilityTreeAndScreenReader();
    TestI18nImeA11yBootSelfTest();
    return ::duetos_host_test::finish_main("i18n_ime_a11y_wave20");
}
