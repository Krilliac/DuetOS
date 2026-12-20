// test_shortcut_table_l06.cpp - the shared keyboard-shortcut reference table
// (kernel/apps/shortcut_table.h) that both the F1 Help window and the console
// quick reference render.
//
// Pins:
//   1. Shape: every section has rows, binding rows are indented, ASCII only,
//      and a chord column never runs into the action column (column 20).
//   2. No stale Files / Notes rows: the bare-letter Files keys became
//      type-ahead and the notes file is per user.
//   3. Every row that only one of the two old lists carried, and every
//      global chord that neither carried, is present (the union step of the
//      merge), plus the rebound TGA chord and the on-screen keyboard chord.

#include "apps/shortcut_table.h"
#include "host_test_helper.h"

#include <cstring>

namespace
{

using duetos::u32;
using duetos::apps::help::kShortcutRowCount;
using duetos::apps::help::kShortcutRows;

constexpr u32 kActionColumn = 20;

bool AnyRowContains(const char* needle)
{
    for (u32 i = 0; i < kShortcutRowCount; ++i)
    {
        if (std::strstr(kShortcutRows[i].text, needle) != nullptr)
        {
            return true;
        }
    }
    return false;
}

// True iff section `section` has a row that starts (after the indent) with
// `chord` followed by a space or the end of the row.
bool SectionHasChord(const char* section, const char* chord)
{
    bool in_section = false;
    const std::size_t n = std::strlen(chord);
    for (u32 i = 0; i < kShortcutRowCount; ++i)
    {
        const char* t = kShortcutRows[i].text;
        if (kShortcutRows[i].is_section)
        {
            in_section = std::strcmp(t, section) == 0;
            continue;
        }
        if (in_section && std::strncmp(t, "  ", 2) == 0 && std::strncmp(t + 2, chord, n) == 0 &&
            (t[2 + n] == ' ' || t[2 + n] == '\0'))
        {
            return true;
        }
    }
    return false;
}

void TestShape()
{
    EXPECT_TRUE(kShortcutRowCount > 0);
    EXPECT_TRUE(kShortcutRows[0].is_section);
    for (u32 i = 0; i < kShortcutRowCount; ++i)
    {
        const char* t = kShortcutRows[i].text;
        EXPECT_TRUE(t != nullptr);
        if (t == nullptr)
        {
            continue;
        }
        const std::size_t len = std::strlen(t);
        EXPECT_TRUE(len > 0);
        for (std::size_t k = 0; k < len; ++k)
        {
            const unsigned char c = static_cast<unsigned char>(t[k]);
            EXPECT_TRUE(c >= 0x20 && c < 0x7F);
        }
        if (kShortcutRows[i].is_section)
        {
            EXPECT_TRUE(t[0] != ' ');
            // A header with nothing under it is a stray title.
            EXPECT_TRUE(i + 1 < kShortcutRowCount && !kShortcutRows[i + 1].is_section);
            continue;
        }
        EXPECT_TRUE(len > 2 && t[0] == ' ' && t[1] == ' ' && t[2] != ' ');
        // Rows that use the two-column form (a run of 2+ spaces after the
        // chord) start the action at kActionColumn, so the columns line up.
        const char* gap = std::strstr(t + 2, "  ");
        if (gap != nullptr)
        {
            const char* action = gap;
            while (*action == ' ')
            {
                ++action;
            }
            EXPECT_EQ(static_cast<std::size_t>(action - t), static_cast<std::size_t>(kActionColumn));
        }
    }
}

void TestNoStaleRows()
{
    // Files: bare letters are type-ahead now; Delete / F5 arm the
    // destructive actions.
    EXPECT_FALSE(AnyRowContains("X THEN Y"));
    EXPECT_FALSE(AnyRowContains("E THEN Y"));
    EXPECT_FALSE(AnyRowContains("D / M / T"));
    EXPECT_FALSE(AnyRowContains("UP ONE LEVEL (RAM MODE)"));
    EXPECT_FALSE(SectionHasChord("FILES", "B"));
    EXPECT_FALSE(SectionHasChord("FILES", "R"));
    EXPECT_FALSE(SectionHasChord("FILES", "S"));
    // Notes: the document is the per-user NOTES/<id>.TXT.
    EXPECT_FALSE(AnyRowContains("NOTES.TXT"));
}

void TestRequiredRows()
{
    struct Need
    {
        const char* section;
        const char* chord;
    };
    static const Need kRequired[] = {
        // Global chords neither old list carried.
        {"DESKTOP / SYSTEM", "CTRL+ESC"},
        {"DESKTOP / SYSTEM", "CTRL+SPACE"},
        {"DESKTOP / SYSTEM", "ALT+SPACE"},
        {"DESKTOP / SYSTEM", "WIN+`"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+SHIFT+C"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+F5 / F6"},
        {"DESKTOP / SYSTEM", "CTRL+SHIFT+C"},
        {"DESKTOP / SYSTEM", "CTRL+SHIFT+N"},
        {"DESKTOP / SYSTEM", "CTRL+SHIFT+ESC"},
        {"WINDOWS", "CTRL+ALT+C"},
        {"WINDOWS", "WIN+T"},
        {"WINDOWS", "WIN+1..4"},
        // Rows only the console list carried.
        {"DESKTOP / SYSTEM", "CTRL+ALT+B"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+F1 / F2"},
        {"WINDOWS", "CTRL+ALT+SHFT+ARR"},
        {"TASK MANAGER", "PGUP / PGDN"},
        {"TASK MANAGER", "HOME / END"},
        // Rows both lists carried and must keep.
        {"DESKTOP / SYSTEM", "F1"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+T"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+L"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+K"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+Y"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+1..9"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+P"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+M"},
        {"DESKTOP / SYSTEM", "CTRL+C"},
        {"DESKTOP / SYSTEM", "CTRL+SHIFT+V"},
        {"WINDOWS", "ALT+TAB"},
        {"WINDOWS", "CTRL+ALT+UP"},
        {"WINDOWS", "CTRL+ALT+DOWN"},
        {"WINDOWS", "CTRL+ALT+LEFT/R"},
        {"WINDOWS", "CTRL+ALT+, / ."},
        // This lane's chords.
        {"DESKTOP / SYSTEM", "CTRL+ALT+SHIFT+P"},
        {"DESKTOP / SYSTEM", "CTRL+ALT+O"},
        {"SETTINGS", "L / R / O"},
        // Notes.
        {"NOTES", "CTRL+S / CTRL+O"},
        {"NOTES", "CTRL+N"},
        {"NOTES", "CTRL+Z"},
        {"NOTES", "CTRL+F"},
        {"NOTES", "F3"},
        {"NOTES", "CTRL+H"},
        {"NOTES", "CTRL+A"},
        {"NOTES", "CTRL+G"},
        // Files, as files.h documents the handlers.
        {"FILES", "UP / DN"},
        {"FILES", "HOME / END"},
        {"FILES", "PGUP / PGDN"},
        {"FILES", "ENTER"},
        {"FILES", "BACKSPACE"},
        {"FILES", "[ / ]"},
        {"FILES", "A..Z 0..9"},
        {"FILES", "/ OR CTRL+F"},
        {"FILES", "ESC"},
        {"FILES", "F2"},
        {"FILES", "CTRL+C / X / V"},
        {"FILES", "CTRL+D"},
        {"FILES", "DEL THEN Y"},
        {"FILES", "F4"},
        {"FILES", "F5 THEN Y"},
        {"FILES", "TOOLBAR"},
        // Browser.
        {"BROWSER", "U / TAB / CTRL+L"},
        {"BROWSER", "ALT+LEFT / RIGHT"},
        {"BROWSER", "CTRL+T / CTRL+W"},
        {"BROWSER", "CTRL+TAB"},
        {"CALENDAR", "CTRL+S / CTRL+O"},
    };
    for (const Need& n : kRequired)
    {
        if (!SectionHasChord(n.section, n.chord))
        {
            std::fprintf(stderr, "missing row: [%s] %s\n", n.section, n.chord);
        }
        EXPECT_TRUE(SectionHasChord(n.section, n.chord));
    }
    static const char* const kSections[] = {
        "GETTING STARTED", "WINDOWS",      "DESKTOP / SYSTEM", "NOTES",    "FILES",    "IMAGE VIEWER",
        "CALCULATOR",      "TASK MANAGER", "BROWSER",          "CALENDAR", "SETTINGS",
    };
    for (const char* sec : kSections)
    {
        bool found = false;
        for (u32 i = 0; i < kShortcutRowCount; ++i)
        {
            found = found || (kShortcutRows[i].is_section && std::strcmp(kShortcutRows[i].text, sec) == 0);
        }
        EXPECT_TRUE(found);
    }
    EXPECT_TRUE(AnyRowContains("SHOTNNNN.TGA"));
    EXPECT_TRUE(AnyRowContains("NOTES/<ID>.TXT"));
    EXPECT_TRUE(AnyRowContains("TYPE 'HELP' AT THE PROMPT"));
}

} // namespace

int main()
{
    TestShape();
    TestNoStaleRows();
    TestRequiredRows();
    return duetos_host_test::finish_main("shortcut_table_l06");
}
