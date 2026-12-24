#pragma once

#include "drivers/input/ps2kbd.h" // KeyCode, KeyModifier
#include "util/types.h"

/*
 * DuetOS browser: which part of the browser a key press belongs to.
 *
 * One pure decision, taken before any of the older per-mode key code runs, so
 * the rules a user relies on hold in every state:
 *   - a focused text field gets the text keys; page shortcuts never fire there;
 *   - the start page has no one-letter shortcuts: typing starts an address;
 *   - a Ctrl chord never types its letter;
 *   - Esc stops a page load;
 *   - a page that listens for keys hears one before the browser acts on it,
 *     but never a reserved chord and never what is typed into the browser.
 * browser.cpp carries the routes out (BrowserFeedKey / BrowserFeedChar). No
 * state, no allocation; callers hold CompositorLock like every key handler.
 */

namespace duetos::apps::browser
{

struct BrowserKeyState
{
    bool barFocused = false;       // the address bar is being edited
    bool assistantFocused = false; // the Assistant's question line is being edited
    bool listMode = false;         // the full-pane History / Bookmarks list
    bool startPage = false;        // a blank tab's start page is showing
    bool loading = false;          // a navigation is in flight
    bool pageListens = false;      // the page has the keyboard and a keydown listener
};

enum class BrowserKeyRoute : duetos::u8
{
    Legacy = 0,     // not decided here: tab / reload / library chords, scrolling, page shortcuts
    BarEdit,        // caret, selection, delete or a typed character in the address bar
    BarSubmit,      // Enter in the address bar
    BarCancel,      // Esc in the address bar: put the address back, stop a load
    BarSelectAll,   // Ctrl+A
    BarCopy,        // Ctrl+C
    BarCut,         // Ctrl+X
    BarPaste,       // Ctrl+V
    BarFocusType,   // start page: focus the address bar, then type this character
    CopyPageUrl,    // Ctrl+C with no text field focused
    AssistantPaste, // Ctrl+V in the Assistant's question line
    StopLoad,       // Esc while a page loads
    Page,           // offer it to the page's keydown listeners, then as Legacy
    Swallow,        // means nothing here; must not fall through and type a letter
};

constexpr BrowserKeyRoute RouteBrowserKey(const BrowserKeyState& s, duetos::u16 key, duetos::u8 mods)
{
    using namespace duetos::drivers::input;
    const bool ctrl = (mods & kKeyModCtrl) != 0;
    const bool alt = (mods & kKeyModAlt) != 0;
    const bool shift = (mods & kKeyModShift) != 0;
    const bool printable = key >= 0x20 && key <= 0x7E;
    const char lower =
        (key >= 'A' && key <= 'Z') ? static_cast<char>(key - 'A' + 'a') : (printable ? static_cast<char>(key) : '\0');
    const bool caretKey = key == kKeyArrowLeft || key == kKeyArrowRight || key == kKeyHome || key == kKeyEnd ||
                          key == kKeyDelete || key == kKeyBackspace;

    if (alt)
        return BrowserKeyRoute::Legacy; // Alt+Left / Alt+Right history

    if (ctrl)
    {
        const bool clip = lower == 'a' || lower == 'c' || lower == 'x' || lower == 'v';
        if (clip && !shift)
        {
            if (s.barFocused)
            {
                return (lower == 'a')   ? BrowserKeyRoute::BarSelectAll
                       : (lower == 'c') ? BrowserKeyRoute::BarCopy
                       : (lower == 'x') ? BrowserKeyRoute::BarCut
                                        : BrowserKeyRoute::BarPaste;
            }
            if (s.assistantFocused)
                return (lower == 'v') ? BrowserKeyRoute::AssistantPaste : BrowserKeyRoute::Swallow;
            return (lower == 'c') ? BrowserKeyRoute::CopyPageUrl : BrowserKeyRoute::Swallow;
        }
        // The browser's own chords stay with the older code.
        const bool chord = lower == 't' || lower == 'w' || lower == 'l' || lower == 'r' || lower == 'b' ||
                           lower == 'h' || lower == 'j' || key == kKeyTab;
        if (chord)
            return BrowserKeyRoute::Legacy;
        if (s.barFocused && caretKey)
            return BrowserKeyRoute::BarEdit; // Ctrl+Home / Ctrl+End act as Home / End
        const bool browserFocus = s.barFocused || s.assistantFocused || s.listMode || s.startPage || s.loading;
        if (s.pageListens && !browserFocus)
            return BrowserKeyRoute::Page;
        return printable ? BrowserKeyRoute::Swallow : BrowserKeyRoute::Legacy;
    }

    if (s.barFocused)
    {
        if (key == kKeyEnter)
            return BrowserKeyRoute::BarSubmit;
        if (key == kKeyEsc)
            return BrowserKeyRoute::BarCancel;
        if (caretKey || printable)
            return BrowserKeyRoute::BarEdit;
        // Up / Down / PgUp / PgDn / Tab have no meaning in a one-line field.
        const bool scrollKey =
            key == kKeyArrowUp || key == kKeyArrowDown || key == kKeyPageUp || key == kKeyPageDown || key == kKeyTab;
        return scrollKey ? BrowserKeyRoute::Swallow : BrowserKeyRoute::Legacy;
    }

    if (s.assistantFocused || s.listMode)
        return BrowserKeyRoute::Legacy;

    if (s.loading)
        return (key == kKeyEsc) ? BrowserKeyRoute::StopLoad : BrowserKeyRoute::Legacy;

    if (s.startPage && printable)
        return BrowserKeyRoute::BarFocusType;

    // F5 always reloads: a page cannot take the way out of itself.
    if (s.pageListens && !s.startPage && key != kKeyF5)
        return BrowserKeyRoute::Page;

    return BrowserKeyRoute::Legacy;
}

} // namespace duetos::apps::browser
