// Tests for the Browser's key routing and its text fitting
// (kernel/apps/browser/key_route.h, text_fit.h). Each case is a defect seen
// on the live desktop; see item appux-01-browser-omnibox-editing.

#include "apps/browser/key_route.h"
#include "apps/browser/page_key.h"
#include "apps/browser/text_fit.h"
#include "host_test_helper.h"

#include <cstring>
#include <string>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u8;
using duetos::apps::browser::BrowserKeyRoute;
using duetos::apps::browser::BrowserKeyState;
using duetos::apps::browser::CellsBetween;
using duetos::apps::browser::FitText;
using duetos::apps::browser::RouteBrowserKey;
using duetos::apps::browser::WrapNextLine;
using namespace duetos::drivers::input;

constexpr u8 kCtrl = kKeyModCtrl;
constexpr u8 kShift = kKeyModShift;
constexpr u8 kAlt = kKeyModAlt;

BrowserKeyState Bar()
{
    BrowserKeyState s;
    s.barFocused = true;
    return s;
}

BrowserKeyState StartPage()
{
    BrowserKeyState s;
    s.startPage = true;
    return s;
}

BrowserKeyState Page()
{
    return BrowserKeyState{};
}

BrowserKeyRoute R(const BrowserKeyState& s, u16 key, u8 mods = 0)
{
    return RouteBrowserKey(s, key, mods);
}

// "Ctrl+A in the address bar types the letter a."
void TestCtrlChordsNeverTypeALetter()
{
    EXPECT_TRUE(R(Bar(), 'a', kCtrl) == BrowserKeyRoute::BarSelectAll);
    EXPECT_TRUE(R(Bar(), 'A', kCtrl) == BrowserKeyRoute::BarSelectAll);
    EXPECT_TRUE(R(Bar(), 'c', kCtrl) == BrowserKeyRoute::BarCopy);
    EXPECT_TRUE(R(Bar(), 'x', kCtrl) == BrowserKeyRoute::BarCut);
    EXPECT_TRUE(R(Bar(), 'v', kCtrl) == BrowserKeyRoute::BarPaste);

    // No printable key reaches the address bar as text while Ctrl is held.
    for (u16 key = 0x20; key <= 0x7E; ++key)
    {
        for (u8 mods : {kCtrl, static_cast<u8>(kCtrl | kShift)})
        {
            EXPECT_TRUE(R(Bar(), key, mods) != BrowserKeyRoute::BarEdit);
            EXPECT_TRUE(R(Bar(), key, mods) != BrowserKeyRoute::BarFocusType);
            EXPECT_TRUE(R(StartPage(), key, mods) != BrowserKeyRoute::BarFocusType);
        }
    }
    // An unbound chord is dropped, not handed on to something that types it.
    EXPECT_TRUE(R(Bar(), 'f', kCtrl) == BrowserKeyRoute::Swallow);
    EXPECT_TRUE(R(Page(), 'a', kCtrl) == BrowserKeyRoute::Swallow);
    // The browser's own chords keep working from the address bar.
    for (const char* chord = "twlrbhj"; *chord != '\0'; ++chord)
        EXPECT_TRUE(R(Bar(), static_cast<u16>(*chord), kCtrl) == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(Bar(), kKeyTab, kCtrl) == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(Page(), kKeyArrowLeft, kAlt) == BrowserKeyRoute::Legacy);
}

void TestAddressBarGetsTheEditingKeys()
{
    for (u16 key : {static_cast<u16>(kKeyArrowLeft), static_cast<u16>(kKeyArrowRight), static_cast<u16>(kKeyHome),
                    static_cast<u16>(kKeyEnd), static_cast<u16>(kKeyDelete), static_cast<u16>(kKeyBackspace)})
    {
        EXPECT_TRUE(R(Bar(), key) == BrowserKeyRoute::BarEdit);
        EXPECT_TRUE(R(Bar(), key, kShift) == BrowserKeyRoute::BarEdit);
    }
    EXPECT_TRUE(R(Bar(), kKeyHome, kCtrl) == BrowserKeyRoute::BarEdit);
    EXPECT_TRUE(R(Bar(), kKeyEnter) == BrowserKeyRoute::BarSubmit);
    EXPECT_TRUE(R(Bar(), kKeyEsc) == BrowserKeyRoute::BarCancel);
    // Every printable character is text there, the page shortcut letters too.
    for (u16 key = 0x20; key <= 0x7E; ++key)
        EXPECT_TRUE(R(Bar(), key) == BrowserKeyRoute::BarEdit);
    // Keys with no meaning in a one-line field stop here.
    EXPECT_TRUE(R(Bar(), kKeyArrowUp) == BrowserKeyRoute::Swallow);
    EXPECT_TRUE(R(Bar(), kKeyPageDown) == BrowserKeyRoute::Swallow);
    EXPECT_TRUE(R(Bar(), kKeyTab) == BrowserKeyRoute::Swallow);
}

// "Typing 'github.com' in a new tab runs the one-letter page shortcuts
//  (t opened another tab, h opened History)."
void TestStartPageHasNoOneLetterShortcuts()
{
    for (const char* p = "github.com"; *p != '\0'; ++p)
        EXPECT_TRUE(R(StartPage(), static_cast<u16>(*p)) == BrowserKeyRoute::BarFocusType);
    for (u16 key = 0x20; key <= 0x7E; ++key)
        EXPECT_TRUE(R(StartPage(), key) == BrowserKeyRoute::BarFocusType);
    // A rendered page keeps its shortcuts; so does the list view.
    EXPECT_TRUE(R(Page(), 't') == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(Page(), 'h') == BrowserKeyRoute::Legacy);
    BrowserKeyState list;
    list.listMode = true;
    list.startPage = true; // never both in the browser; the list wins
    EXPECT_TRUE(R(list, 'j') == BrowserKeyRoute::Legacy);
    // The Assistant's question line owns its keys.
    BrowserKeyState ask;
    ask.assistantFocused = true;
    ask.startPage = true;
    EXPECT_TRUE(R(ask, 't') == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(ask, 'v', kCtrl) == BrowserKeyRoute::AssistantPaste);
    EXPECT_TRUE(R(ask, 'a', kCtrl) == BrowserKeyRoute::Swallow);
}

// A page with a keydown listener hears keys, except what belongs to the browser.
void TestPageHearsOnlyItsOwnKeys()
{
    BrowserKeyState page;
    page.pageListens = true;
    const u16 kNamed[] = {kKeyEsc,       kKeyEnter,      kKeyTab,    kKeyBackspace, kKeyArrowUp, kKeyArrowDown,
                          kKeyArrowLeft, kKeyArrowRight, kKeyPageUp, kKeyPageDown,  kKeyHome,    kKeyEnd,
                          kKeyDelete,    kKeyInsert,     kKeyF1,     kKeyF12};
    for (u16 key : kNamed)
        EXPECT_TRUE(R(page, key) == BrowserKeyRoute::Page);
    for (u16 key = 0x20; key <= 0x7E; ++key)
        EXPECT_TRUE(R(page, key) == BrowserKeyRoute::Page);
    EXPECT_TRUE(R(page, 'k', kCtrl) == BrowserKeyRoute::Page);
    EXPECT_TRUE(R(page, kKeyEnter, kCtrl) == BrowserKeyRoute::Page);

    // Reserved: a page cannot take these.
    EXPECT_TRUE(R(page, kKeyF5) == BrowserKeyRoute::Legacy);
    for (const char* chord = "twlrbhj"; *chord != '\0'; ++chord)
        EXPECT_TRUE(R(page, static_cast<u16>(*chord), kCtrl) == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(page, kKeyTab, kCtrl) == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(page, 'c', kCtrl) == BrowserKeyRoute::CopyPageUrl);
    EXPECT_TRUE(R(page, 'v', kCtrl) == BrowserKeyRoute::Swallow);
    EXPECT_TRUE(R(page, kKeyArrowLeft, kAlt) == BrowserKeyRoute::Legacy);

    // Whatever else has the keyboard, with every key and modifier.
    for (u32 focus = 0; focus < 5; ++focus)
    {
        BrowserKeyState s = page;
        s.barFocused = focus == 0;
        s.assistantFocused = focus == 1;
        s.listMode = focus == 2;
        s.startPage = focus == 3;
        s.loading = focus == 4;
        for (u32 key = 0; key <= 0x1FF; ++key)
            for (u8 mods : {u8{0}, kShift, kCtrl, static_cast<u8>(kCtrl | kShift), kAlt})
                EXPECT_TRUE(R(s, static_cast<u16>(key), mods) != BrowserKeyRoute::Page);
    }
}

// KeyboardEvent key / code / keyCode, as other browsers report them.
void TestPageKeyNames()
{
    using duetos::apps::browser::PageKey;
    using duetos::apps::browser::PageKeyOf;
    const struct
    {
        u16 key;
        const char* name;
        const char* code;
        u32 keyCode;
        bool shifted;
    } kRows[] = {
        {'a', "a", "KeyA", 65, false},
        {'Z', "Z", "KeyZ", 90, true},
        {' ', " ", "Space", 32, false},
        {'0', "0", "Digit0", 48, false},
        {'!', "!", "Digit1", 49, true},
        {'/', "/", "Slash", 191, false},
        {'?', "?", "Slash", 191, true},
        {'~', "~", "Backquote", 192, true},
        {kKeyEsc, "Escape", "Escape", 27, false},
        {kKeyEnter, "Enter", "Enter", 13, false},
        {kKeyArrowRight, "ArrowRight", "ArrowRight", 39, false},
        {kKeyF1, "F1", "F1", 112, false},
        {kKeyF9, "F9", "F9", 120, false},
        {kKeyF10, "F10", "F10", 121, false},
        {kKeyF12, "F12", "F12", 123, false},
    };
    for (const auto& row : kRows)
    {
        const PageKey k = PageKeyOf(row.key);
        EXPECT_STREQ(k.key, row.name);
        EXPECT_STREQ(k.code, row.code);
        EXPECT_EQ(k.keyCode, row.keyCode);
        EXPECT_EQ(k.shifted, row.shifted);
    }
    // Every printable character has a name; nothing else of the range has.
    for (u32 key = 0; key <= 0xFFFF; ++key)
    {
        const PageKey k = PageKeyOf(static_cast<u16>(key));
        const bool named = key == 8 || key == 9 || key == 10 || key == 27 || (key >= 0x20 && key <= 0x7E) ||
                           (key >= kKeyArrowUp && key <= kKeyF12);
        EXPECT_EQ(k.key[0] != '\0', named);
        EXPECT_EQ(k.keyCode != 0, named);
    }
}

// "While a page loads every key is swallowed, so Esc cannot stop it."
void TestEscStopsALoad()
{
    BrowserKeyState loading;
    loading.loading = true;
    EXPECT_TRUE(R(loading, kKeyEsc) == BrowserKeyRoute::StopLoad);
    EXPECT_TRUE(R(loading, 't') == BrowserKeyRoute::Legacy); // still ignored by the older code
    // From the address bar Esc puts the address back (and stops the load).
    loading.barFocused = true;
    EXPECT_TRUE(R(loading, kKeyEsc) == BrowserKeyRoute::BarCancel);
    // Without a load Esc keeps its older meaning (close panels, drop focus).
    EXPECT_TRUE(R(Page(), kKeyEsc) == BrowserKeyRoute::Legacy);
    EXPECT_TRUE(R(Page(), 'c', kCtrl) == BrowserKeyRoute::CopyPageUrl);
}

std::string Fit(const char* s, u32 maxChars)
{
    char out[96];
    const u32 n = FitText(s, maxChars, out, sizeof(out));
    EXPECT_EQ(n, static_cast<u32>(std::strlen(out)));
    return std::string(out);
}

void TestFitTextNeverExceedsItsCells()
{
    EXPECT_TRUE(Fit("short", 10) == "short");
    EXPECT_TRUE(Fit("exactly-10", 10) == "exactly-10");
    EXPECT_TRUE(Fit("https://example.com/a/long/path", 12) == "https://ex..");
    EXPECT_TRUE(Fit("abcdef", 2) == "ab");
    EXPECT_TRUE(Fit("abcdef", 0).empty());
    EXPECT_TRUE(Fit(nullptr, 8).empty());

    const std::string longUrl(300, 'u');
    for (u32 cells = 0; cells <= 120; ++cells)
        EXPECT_TRUE(Fit(longUrl.c_str(), cells).size() <= cells);
    // The output buffer bounds it too.
    char tiny[5];
    EXPECT_EQ(FitText(longUrl.c_str(), 40, tiny, sizeof(tiny)), 4u);
    EXPECT_TRUE(std::strcmp(tiny, "uu..") == 0);

    EXPECT_EQ(CellsBetween(100, 180), 10u);
    EXPECT_EQ(CellsBetween(100, 187), 10u); // a partly visible cell does not count
    EXPECT_EQ(CellsBetween(200, 180), 0u);
}

// "The error page draws a long URL across the window edge onto the desktop."
// The address is wrapped: every line fits, and no character is lost.
void TestWrapKeepsEveryLineInsideAndLosesNothing()
{
    const char url[] =
        "https://example.comen.wikipedia.org/wiki/Operating_systemen.wikipedia.org/wiki/Operating_system";
    for (u32 cells : {1u, 7u, 20u, 77u, 200u})
    {
        std::string joined;
        u32 pos = 0;
        for (int guard = 0; guard < 200 && url[pos] != '\0'; ++guard)
        {
            char line[96];
            const u32 next = WrapNextLine(url, pos, cells, line, sizeof(line));
            EXPECT_TRUE(std::strlen(line) <= cells);
            EXPECT_TRUE(std::strlen(line) <= sizeof(line) - 1);
            EXPECT_TRUE(next > pos); // always makes progress
            joined += line;
            pos = next;
        }
        EXPECT_TRUE(joined == url);
    }

    // Prose breaks at spaces and the spaces at a break are not carried over.
    const char prose[] = "Press R to retry, or edit the address bar";
    char line[96];
    u32 pos = WrapNextLine(prose, 0, 20, line, sizeof(line));
    EXPECT_TRUE(std::strcmp(line, "Press R to retry, or") == 0);
    pos = WrapNextLine(prose, pos, 20, line, sizeof(line));
    EXPECT_TRUE(std::strcmp(line, "edit the address bar") == 0);
    EXPECT_EQ(prose[pos], '\0');

    // No room: nothing is produced and the caller's loop can stop.
    EXPECT_EQ(WrapNextLine(prose, 0, 0, line, sizeof(line)), 0u);
    EXPECT_EQ(line[0], '\0');
}

} // namespace

int main()
{
    TestCtrlChordsNeverTypeALetter();
    TestAddressBarGetsTheEditingKeys();
    TestStartPageHasNoOneLetterShortcuts();
    TestEscStopsALoad();
    TestPageHearsOnlyItsOwnKeys();
    TestPageKeyNames();
    TestFitTextNeverExceedsItsCells();
    TestWrapKeepsEveryLineInsideAndLosesNothing();
    return ::duetos_host_test::finish_main("browser_omnibox_keys");
}
