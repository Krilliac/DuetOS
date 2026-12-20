#pragma once

#include "util/types.h"

/*
 * DuetOS keyboard-shortcut reference: the one table.
 *
 * WHAT
 *   Every row the F1 Help window (kernel/apps/help.cpp) and the console
 *   quick reference (`PrintShortcutHelp`, kernel/core/menu_dispatch.cpp)
 *   show. Both render from `kShortcutRows`; neither carries rows of its
 *   own.
 *
 * WHY
 *   The two surfaces used to hold separate hand-written lists. They drifted
 *   from each other and from the handlers: Files still advertised bare-letter
 *   keys that had become type-ahead, and a dozen global chords were missing.
 *
 * EDITING
 *   A row documents a binding that a handler implements today: read the
 *   handler (core/boot_tasks.cpp KbdReaderTask for global and window-gated
 *   chords, the app's FeedKey / FeedChar for the rest) before changing one.
 *   Binding rows are two spaces, the chord, then the action starting at
 *   column 20. ASCII only. tests/host/test_shortcut_table_l06.cpp pins the
 *   shape and the rows that have regressed before;
 *   tools/test/test-a11y-shortcut-wiring-contract.py pins that both surfaces
 *   use this table.
 *
 * Freestanding: depends only on util/types.h, so host tests include it.
 */

namespace duetos::apps::help
{

/// One line of the reference. `is_section` marks a section header (painted
/// in the banner colour, no indentation); every other row is a binding or a
/// free-text hint under the preceding header.
struct ShortcutRow
{
    const char* text;
    bool is_section;
};

inline constexpr ShortcutRow kShortcutRows[] = {
    {"GETTING STARTED", true},
    {"  CLICK [START] OR PRESS CTRL+ESC TO LAUNCH APPS", false},
    {"  CLICK A TASKBAR TAB TO RAISE THAT WINDOW", false},
    {"  DRAG A TITLE BAR TO MOVE A WINDOW", false},
    {"  [X] OR ALT+F4 TO CLOSE", false},
    {"  TYPE 'HELP' AT THE PROMPT FOR SHELL COMMANDS", false},
    {"WINDOWS", true},
    {"  ALT+TAB           CYCLE ACTIVE WINDOW", false},
    {"  ALT+F4            CLOSE ACTIVE WINDOW", false},
    {"  CTRL+ALT+UP       MAXIMISE / RESTORE", false},
    {"  CTRL+ALT+DOWN     RESTORE / MINIMISE", false},
    {"  CTRL+ALT+LEFT/R   SNAP HALF-SCREEN", false},
    {"  CTRL+ALT+SHFT+ARR GROW / SHRINK 32 PX", false},
    {"  CTRL+ALT+C        CENTER ACTIVE WINDOW", false},
    {"  CTRL+ALT+, / .    OPACITY DOWN / UP", false},
    {"  WIN+T             TOGGLE BSP TILING", false},
    {"  WIN+1..4          SWITCH WORKSPACE", false},
    {"DESKTOP / SYSTEM", true},
    {"  F1                THIS HELP", false},
    {"  CTRL+ESC          START MENU", false},
    {"  CTRL+SPACE        QUICK SEARCH", false},
    {"  ALT+SPACE         COMMAND PALETTE", false},
    {"  WIN+`             QUAKE SHELL", false},
    {"  CTRL+ALT+T        TOGGLE DESKTOP / TTY", false},
    {"  CTRL+ALT+F1 / F2  SHELL / KLOG CONSOLE", false},
    {"  CTRL+ALT+SHIFT+C  SHOW / HIDE CONSOLE", false},
    {"  CTRL+ALT+B        TASKBAR TOP / BOTTOM", false},
    {"  CTRL+ALT+L        LOCK / UNLOCK TASKBAR", false},
    {"  CTRL+ALT+K        LOCK SCREEN", false},
    {"  CTRL+ALT+Y        CYCLE THEME", false},
    {"  CTRL+ALT+1..9     PICK THEME DIRECTLY", false},
    {"  CTRL+ALT+F5 / F6  BACKLIGHT DOWN / UP", false},
    {"  CTRL+ALT+P        SCREENSHOT TO SHOTNNNN.BMP", false},
    {"  CTRL+ALT+SHIFT+P  SCREENSHOT TO SHOTNNNN.TGA", false},
    {"  CTRL+ALT+M        TOGGLE MAGNIFIER", false},
    {"  CTRL+ALT+O        TOGGLE ON-SCREEN KEYBOARD", false},
    {"  CTRL+C            INTERRUPT SHELL CMD", false},
    {"  CTRL+SHIFT+C      COPY TERMINAL VIEW (TERMINAL ACTIVE)", false},
    {"  CTRL+L            CLEAR TERMINAL (TERMINAL ACTIVE)", false},
    {"  CTRL+SHIFT+V      ROTATE CLIP HISTORY", false},
    {"  CTRL+SHIFT+N      LIST RECENT NOTIFICATIONS", false},
    {"  CTRL+SHIFT+ESC    REVOKE BROWSER PAGE PRIVILEGE", false},
    {"NOTES", true},
    {"  CTRL+C / CTRL+V   COPY / PASTE CLIPBOARD", false},
    {"  CTRL+S / CTRL+O   SAVE / LOAD (NOTES/<ID>.TXT)", false},
    {"  CTRL+N            NEW BLANK DOCUMENT", false},
    {"  CTRL+Z            UNDO", false},
    {"  CTRL+F            FIND (case-insensitive)", false},
    {"  F3                FIND NEXT (wraps to start)", false},
    {"  CTRL+H            FIND-AND-REPLACE (two prompts)", false},
    {"  CTRL+A            SELECT ALL", false},
    {"  CTRL+G            GO TO LINE", false},
    {"  STATUS FOOTER     L:line C:col + word/char count", false},
    {"  *MOD              UNSAVED CHANGES", false},
    {"FILES", true},
    {"  UP / DN           MOVE SELECTION", false},
    {"  HOME / END        FIRST / LAST ROW", false},
    {"  PGUP / PGDN       PAGE UP / DOWN", false},
    {"  ENTER             OPEN (DESCEND / LAUNCH)", false},
    {"  BACKSPACE         UP ONE LEVEL", false},
    {"  [ / ]             BACK / FORWARD (DISK VIEW)", false},
    {"  A..Z 0..9         TYPE-AHEAD JUMP TO NAME", false},
    {"  / OR CTRL+F       FILTER BY NAME", false},
    {"  ESC               CLEAR FILTER / CANCEL PROMPT", false},
    {"  F2                RENAME SELECTED", false},
    {"  CTRL+C / X / V    COPY / CUT / PASTE (DISK VIEW)", false},
    {"  CTRL+D            DRAG SELECTED ROW", false},
    {"  DEL THEN Y        DISK: TO TRASH; TRASH: PERM-DEL", false},
    {"  F4                RESTORE FROM TRASH (TRASH VIEW)", false},
    {"  F5 THEN Y         EMPTY TRASH (TRASH VIEW)", false},
    {"  TOOLBAR           RAM/DISK/TRASH/DRIVE/REFRESH/SORT", false},
    {"IMAGE VIEWER", true},
    {"  N / P / LEFT/RT   NEXT / PREV IMAGE", false},
    {"  R                 RESCAN DISK FOR IMAGES", false},
    {"  + / -             ZOOM IN / OUT (resize window)", false},
    {"  CTRL+WHEEL        ZOOM IN / OUT (mouse)", false},
    {"CALCULATOR", true},
    {"  0..9 + - * / =    BASIC ARITHMETIC", false},
    {"  C                 CLEAR", false},
    {"  %                 PERCENT", false},
    {"  N / _             SIGN TOGGLE", false},
    {"  BACKSPACE         REMOVE LAST DIGIT", false},
    {"  M / S             MEMORY RECALL / STORE", false},
    {"  A / B             MEMORY ADD / SUBTRACT", false},
    {"  L                 MEMORY CLEAR", false},
    {"  Q / X / Y / R / ! SQRT / SQUARE / ABS / 1OVERN / FACTORIAL", false},
    {"  & | ^             BITWISE AND / OR / XOR (binary)", false},
    {"  < / >             SHIFT LEFT / RIGHT (binary)", false},
    {"  ~                 BITWISE NOT (unary)", false},
    {"  HEX / BIN / OCT   shown live below decimal display", false},
    {"TASK MANAGER", true},
    {"  TAB               CYCLE PROCESSES / PERFORMANCE", false},
    {"  UP / DN           MOVE SELECTION (PROCESSES TAB)", false},
    {"  PGUP / PGDN       PAGE-STEP SELECTION", false},
    {"  HOME / END        FIRST / LAST ROW", false},
    {"  S                 CYCLE SORT (CPU/PID/NAME/STATE)", false},
    {"  K / DEL           KILL SELECTED PROCESS (CONFIRM)", false},
    {"  R                 FORCE SNAPSHOT REBUILD", false},
    {"BROWSER", true},
    {"  U / TAB / CTRL+L  URL EDIT", false},
    {"  ENTER / ESC       FETCH / CANCEL (in URL edit)", false},
    {"  B / F             BACK / FORWARD", false},
    {"  ALT+LEFT / RIGHT  BACK / FORWARD", false},
    {"  CTRL+T / CTRL+W   NEW TAB / CLOSE TAB", false},
    {"  CTRL+TAB          NEXT TAB (SHIFT: PREVIOUS)", false},
    {"  R                 RELOAD", false},
    {"  H / L             HISTORY / BOOKMARKS LIST", false},
    {"  M                 BOOKMARK CURRENT", false},
    {"  S                 SAVE TO DLNNNN.HTM", false},
    {"  J / K / UP / DN   SCROLL", false},
    {"CALENDAR", true},
    {"  [ ] LEFT/RT       PREV / NEXT MONTH", false},
    {"  { } UP / DN       PREV / NEXT YEAR", false},
    {"  T                 JUMP TO TODAY", false},
    {"  SHIFT+LEFT/RT     STEP SELECTION 1 DAY", false},
    {"  SHIFT+UP/DN       STEP SELECTION 7 DAYS", false},
    {"  ENTER             ADD EVENT (selected date)", false},
    {"  DEL               REMOVE EVENT (selected date)", false},
    {"  CTRL+S / CTRL+O   SAVE / LOAD YOUR CALENDAR", false},
    {"  *DOT*             cell carries an event", false},
    {"SETTINGS", true},
    {"  THEME / OPACITY / TZ / LOG OUT", false},
    {"  REBOOT / SHUTDOWN", false},
    {"  L / R / O         DISPLAY: LOCALE / SCREEN READER / OSK", false},
};

inline constexpr u32 kShortcutRowCount = sizeof(kShortcutRows) / sizeof(kShortcutRows[0]);

} // namespace duetos::apps::help
