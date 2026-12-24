/*
 * DuetOS — kernel shell: command dispatcher + tightly-coupled
 * companion commands.
 *
 * Carries everything the original shell.cpp kept clustered
 * around the central `Dispatch` if/else chain: the `!`-history +
 * pipe + alias + $VAR preprocessing (quote rules: shell_tokenize.h), the per-command if/else dispatch, and the
 * companion handlers that were never able to leave shell.cpp
 * for a sibling TU because they (a) recurse through Dispatch
 * (CmdTime / CmdSource / CmdRepeat), (b) read the command table
 * (CmdHelp / CmdWhich, shell_command_table.h), (c) own a TU-private repaint helper (CmdTheme +
 * ApplyThemeAndRepaint), or (d) are long static text dumps
 * tightly coupled to the dispatch order (CmdHelp / CmdSysinfo /
 * CmdWindows). CmdRebootNow and CmdHaltNow ride along — they're
 * single-line wrappers around arch primitives that nothing else
 * calls.
 *
 * Public entry points (declared in shell_internal.h):
 *   - Dispatch(char* line)   — invoked by ShellSubmit + the
 *                              recursing-companion commands.
 *   - Prompt()                — invoked by ShellInit / ShellSubmit
 *                              and by the tab-completer's pretty-
 *                              print branch.
 */

#include "shell/shell.h"
#include "shell/shell_depth.h"
#include "shell/shell_fs_gate.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "ipc/pipe_pool.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/loadavg.h"
#include "sched/sched.h"
#include "diag/cleanroom_trace.h"
#include "diag/crprobe.h"
#include "power/reboot.h"
#include "power/shutdown.h"
#include "security/auth.h"
#include "security/exploit_regression.h"
#include "shell/shell_internal.h"
#include "shell/shell_pipe.h"
#include "shell/shell_pkg_rdp.h"
#include "shell/shell_resolver.h"
#include "shell/shell_tokenize.h"

// ShellSessionOwnerWord masks the channel with &3: a 4th AuthChannel would
// alias to Local and inherit Local session slots.
static_assert(static_cast<unsigned>(duetos::core::AuthChannel::Remote) < 4u,
              "AuthChannel must fit the 2-bit owner-word channel field");

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;


// ============================================================
// Companion commands clustered with the dispatcher.
// ============================================================

// `help` is driven by the command table (shell_command_table.h): the table
// is the only place a command's usage text lives, so a command cannot be
// dispatched without one.

u32 HelpStrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

// Case-insensitive substring test (ASCII letters only).
bool HelpContains(const char* hay, const char* needle)
{
    const auto lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    for (u32 i = 0; hay[i] != '\0'; ++i)
    {
        u32 k = 0;
        while (needle[k] != '\0' && hay[i + k] != '\0' && lower(hay[i + k]) == lower(needle[k]))
        {
            ++k;
        }
        if (needle[k] == '\0')
        {
            return true;
        }
    }
    return false;
}

// One table row: "  <synopsis>   <SUMMARY>" with the summary at a fixed
// column, or on its own indented line when the pair would pass column 78
// (the console is 80 wide).
void WriteCommandRow(const ShellCommandInfo& c)
{
    constexpr u32 kSummaryCol = 24;
    constexpr u32 kLineMax = 78;
    const u32 syn_len = HelpStrLen(c.synopsis);
    ConsoleWrite("  ");
    ConsoleWrite(c.synopsis);
    const u32 pad_to = (syn_len + 2u > kSummaryCol) ? syn_len + 2u : kSummaryCol;
    if (2u + pad_to + HelpStrLen(c.summary) > kLineMax)
    {
        ConsoleWriteChar('\n');
        ConsoleWrite("        ");
    }
    else
    {
        for (u32 i = syn_len; i < pad_to; ++i)
        {
            ConsoleWriteChar(' ');
        }
    }
    ConsoleWriteln(c.summary);
}

// The extra usage lines of one command (`help <cmd>` and the `man`
// fallback), each indented under its row.
void WriteCommandDetail(const ShellCommandInfo& c)
{
    if (c.detail == nullptr)
    {
        return;
    }
    ConsoleWrite("      ");
    for (u32 i = 0; c.detail[i] != '\0'; ++i)
    {
        ConsoleWriteChar(c.detail[i]);
        if (c.detail[i] == '\n')
        {
            ConsoleWrite("      ");
        }
    }
    ConsoleWriteChar('\n');
}

// One group's commands. False when ^C stopped the listing.
bool WriteHelpGroup(const ShellHelpGroupInfo& g)
{
    ConsoleWrite(g.title);
    ConsoleWriteln(":");
    for (u32 i = 0; i < kCommandCount; ++i)
    {
        if (kCommandSet[i].group != g.id)
        {
            continue;
        }
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("^C");
            return false;
        }
        WriteCommandRow(kCommandSet[i]);
    }
    return true;
}

void WriteHelpKeys()
{
    ConsoleWriteln("KEYS:  UP/DOWN = HISTORY   TAB = COMPLETE");
    ConsoleWriteln("       CTRL+ALT+T = TOGGLE MODE");
    ConsoleWriteln("       CTRL+ALT+F1 = SHELL   CTRL+ALT+F2 = KLOG");
    ConsoleWriteln("       CTRL+ALT+F5/F6 = BRIGHTNESS DOWN/UP");
    ConsoleWriteln("       ALT+TAB = CYCLE WINDOW  ALT+F4 = CLOSE WINDOW");
}

// The no-argument index: the groups with their command counts. It fits one
// 80x24 screen, so nothing scrolls away; there is no pager because Dispatch
// also serves serial / drsh / scripts and cannot block for a keypress.
void WriteHelpIndex()
{
    ConsoleWriteln("HELP <GROUP>   LIST A GROUP          HELP <CMD>   USAGE OF ONE COMMAND");
    ConsoleWriteln("HELP -K WORD   SEARCH ALL COMMANDS   HELP ALL     EVERYTHING (^C STOPS)");
    ConsoleWriteln("HELP KEYS      KEYBOARD SHORTCUTS    MAN <CMD>    DETAILED PAGE OR USAGE");
    ConsoleWriteln("GROUPS:");
    for (u32 g = 0; g < kShellHelpGroupCount; ++g)
    {
        u32 count = 0;
        for (u32 i = 0; i < kCommandCount; ++i)
        {
            if (kCommandSet[i].group == kShellHelpGroups[g].id)
            {
                ++count;
            }
        }
        ConsoleWrite("  ");
        ConsoleWrite(kShellHelpGroups[g].name);
        for (u32 len = HelpStrLen(kShellHelpGroups[g].name); len < 12u; ++len)
        {
            ConsoleWriteChar(' ');
        }
        ConsoleWrite(kShellHelpGroups[g].title);
        ConsoleWrite(" (");
        WriteU64Dec(count);
        ConsoleWriteln(")");
    }
    ConsoleWriteln("QUOTES: \"A B\" / 'A B' KEEP BLANKS AND | IN ONE ARGUMENT; '$X' STAYS LITERAL");
}

// help              group index (one screen)
// help <group>      that group's commands
// help <cmd>        one command's usage row + its extra usage lines
// help -k WORD      every command whose name / usage / summary holds WORD
// help all          every group (^C stops)
// help keys         keyboard shortcuts
// $? = 1 for an unknown topic or a search with no match, 2 for misuse.
void CmdHelp(u32 argc, char** argv)
{
    const bool keyword = argc == 3 && StrEq(argv[1], "-k");
    if (argc > 2 && !keyword)
    {
        ShellSetExit(2);
        ConsoleWriteln("HELP: USAGE: HELP [GROUP|CMD|ALL|KEYS] | HELP -K WORD");
        return;
    }
    if (argc < 2)
    {
        WriteHelpIndex();
        return;
    }
    if (keyword)
    {
        u32 hits = 0;
        for (u32 i = 0; i < kCommandCount; ++i)
        {
            const ShellCommandInfo& c = kCommandSet[i];
            if (!HelpContains(c.name, argv[2]) && !HelpContains(c.synopsis, argv[2]) &&
                !HelpContains(c.summary, argv[2]) && (c.detail == nullptr || !HelpContains(c.detail, argv[2])))
            {
                continue;
            }
            if (ShellInterruptRequested())
            {
                ConsoleWriteln("^C");
                return;
            }
            WriteCommandRow(c);
            ++hits;
        }
        if (hits == 0)
        {
            ShellSetExit(1);
            ConsoleWriteln("HELP: NO MATCHES");
        }
        return;
    }
    const char* topic = argv[1];
    if (StrEq(topic, "all"))
    {
        for (u32 g = 0; g < kShellHelpGroupCount; ++g)
        {
            if (!WriteHelpGroup(kShellHelpGroups[g]))
            {
                return;
            }
            ConsoleWriteln("");
        }
        WriteHelpKeys();
        return;
    }
    if (StrEq(topic, "keys"))
    {
        WriteHelpKeys();
        return;
    }
    if (const ShellHelpGroupInfo* g = ShellHelpGroupFind(topic); g != nullptr)
    {
        (void)WriteHelpGroup(*g);
        return;
    }
    if (const ShellCommandInfo* c = ShellCommandFind(topic); c != nullptr)
    {
        WriteCommandRow(*c);
        WriteCommandDetail(*c);
        return;
    }
    ShellSetExit(1);
    if (AliasFind(topic) != nullptr)
    {
        ConsoleWrite("HELP: ");
        ConsoleWrite(topic);
        ConsoleWriteln(" IS AN ALIAS; `ALIAS` SHOWS ITS EXPANSION");
        return;
    }
    ConsoleWrite("HELP: NO SUCH COMMAND OR GROUP: ");
    ConsoleWriteln(topic);
    ConsoleWriteln("HELP: TRY `help` FOR THE GROUPS OR `help -k WORD` TO SEARCH");
}

// CmdAbout / CmdVersion / CmdClear / CmdUptime / CmdDate moved
// to shell_core.cpp.

void CmdWindows()
{
    using namespace duetos::drivers::video;
    ConsoleWriteln("REGISTERED WINDOWS:");
    for (u32 h = 0; h < WindowRegistryCount(); ++h)
    {
        ConsoleWrite("  [");
        WriteU64Dec(h);
        ConsoleWrite("] ");
        ConsoleWrite(WindowIsAlive(h) ? "ALIVE  " : "DEAD   ");
        const char* t = WindowTitle(h);
        ConsoleWriteln((t != nullptr) ? t : "(UNTITLED)");
    }
}

// path in main.cpp: take the compositor lock, publish the new
// palette to every chrome surface, and force one DesktopCompose
// so the switch is visible in the same call. Separated so both
// the "name" and "next" branches share identical repaint logic.
void ApplyThemeAndRepaint()
{
    using namespace duetos::drivers::video;
    CompositorLock();
    ThemeApplyToAll();
    const bool is_tty = (GetDisplayMode() == DisplayMode::Tty);
    if (is_tty)
    {
        DesktopCompose(0x00000000, nullptr);
    }
    else
    {
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
    }
    CompositorUnlock();
}


// `theme`                 — print the current theme.
// `theme list`            — list every registered theme, mark the current.
// `theme next` / `cycle`  — advance to the next theme and repaint.
// `theme <name>`          — switch by name (case-insensitive); the current
//                           theme's name repaints it; no-op + error if the
//                           name doesn't match a registered theme.
void CmdTheme(u32 argc, char** argv)
{
    using namespace duetos::drivers::video;

    if (argc < 2)
    {
        ConsoleWrite("CURRENT THEME: ");
        ConsoleWriteln(ThemeIdName(ThemeCurrentId()));
        return;
    }

    const char* arg = argv[1];
    if (StrEq(arg, "list") || StrEq(arg, "-l"))
    {
        const ThemeId current = ThemeCurrentId();
        ConsoleWriteln("AVAILABLE THEMES:");
        for (u32 i = 0; i < static_cast<u32>(ThemeId::kCount); ++i)
        {
            const auto id = static_cast<ThemeId>(i);
            ConsoleWrite((id == current) ? "  * " : "    ");
            ConsoleWriteln(ThemeIdName(id));
        }
        return;
    }
    if (StrEq(arg, "next") || StrEq(arg, "cycle"))
    {
        ThemeCycle();
        ApplyThemeAndRepaint();
        ConsoleWrite("THEME -> ");
        ConsoleWriteln(ThemeIdName(ThemeCurrentId()));
        return;
    }

    ThemeId id;
    if (!ThemeIdFromName(arg, &id))
    {
        ConsoleWrite("THEME: UNKNOWN NAME '");
        ConsoleWrite(arg);
        ConsoleWriteln("' (try: theme list)");
        return;
    }
    if (id == ThemeCurrentId())
    {
        // Publish anyway: someone who names the theme they already have is
        // looking at a desktop that does not show it.
        ApplyThemeAndRepaint();
        ConsoleWrite(ThemeDisplayName(id));
        ConsoleWriteln(" is already the theme. Repainted.");
        return;
    }
    ThemeSet(id);
    ApplyThemeAndRepaint();
    ConsoleWrite("THEME -> ");
    ConsoleWriteln(ThemeIdName(ThemeCurrentId()));
}

// `tactility`               - print effective tactility state.
// `tactility on`            - force tactility ON (overrides theme default).
// `tactility off`           - force tactility OFF.
// `tactility default`       - clear override, follow active theme.
void CmdTactility(u32 argc, char** argv)
{
    using namespace duetos::drivers::video;

    if (argc < 2)
    {
        ConsoleWrite("TACTILITY: ");
        ConsoleWrite(ThemeTactilityEffective() ? "ON" : "OFF");
        const i8 ov = ThemeTactilityOverride();
        if (ov == -1)
        {
            ConsoleWriteln(" (follows theme default)");
        }
        else
        {
            ConsoleWriteln(" (override)");
        }
        return;
    }

    const char* arg = argv[1];
    if (StrEq(arg, "on"))
    {
        ThemeSetTactilityOverride(1);
        ConsoleWriteln("TACTILITY -> ON (override)");
    }
    else if (StrEq(arg, "off"))
    {
        ThemeSetTactilityOverride(0);
        ConsoleWriteln("TACTILITY -> OFF (override)");
    }
    else if (StrEq(arg, "default"))
    {
        ThemeSetTactilityOverride(-1);
        ConsoleWrite("TACTILITY -> ");
        ConsoleWrite(ThemeTactilityEffective() ? "ON" : "OFF");
        ConsoleWriteln(" (follows theme default)");
    }
    else
    {
        ConsoleWriteln("USAGE: tactility [on|off|default]");
    }
}

void CmdWhich(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("WHICH: MISSING NAME");
        return;
    }
    if (ShellCommandFind(argv[1]) != nullptr)
    {
        ConsoleWrite(argv[1]);
        ConsoleWriteln(": SHELL BUILTIN");
        return;
    }
    if (AliasFind(argv[1]) != nullptr)
    {
        ConsoleWrite(argv[1]);
        ConsoleWriteln(": SHELL ALIAS");
        return;
    }
    ConsoleWrite(argv[1]);
    ConsoleWriteln(": NOT FOUND");
}

void CmdTime(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("TIME: USAGE: TIME CMD ARGS...");
        return;
    }
    // Reconstruct the inner command line from argv[1..]. The
    // sub-dispatch goes through the full pipeline (alias /
    // env / redirect), so `time alias` and `time ls /etc`
    // both work.
    // May hold a secret verb's line (`time login a pw`): wiped on exit.
    // Each token is re-quoted (ShellJoinQuoted) so a quoted '|' / blank /
    // literal '$X' stays one literal token on re-dispatch; a line that
    // will not fit is refused, never run cut off.
    char buf[kInputMax];
    duetos::crypto::ScopeWipe wipe_buf{buf, sizeof(buf)};
    if (!ShellJoinQuoted(argv, 1, argc, buf, sizeof(buf)))
    {
        ShellSetExit(2);
        ConsoleWriteln("TIME: COMMAND TOO LONG OR NOT QUOTABLE, NOT RUN");
        return;
    }
    const u64 t0 = duetos::sched::SchedNowTicks();
    Dispatch(buf);
    const u64 t1 = duetos::sched::SchedNowTicks();
    // 100 Hz scheduler tick → each tick is 10 ms. Round-trip
    // resolution is therefore one tick; sub-tick durations
    // show as 0 ms, which is honest given the time source.
    const u64 ms = (t1 - t0) * 10;
    ConsoleWrite("real    ");
    WriteU64Dec(ms);
    ConsoleWriteln(" ms");
}

// CmdSource recurses via Dispatch (declared cross-TU above).
void CmdSource(u32 argc, char** argv)
{
    // Per invocation chain, like Dispatch's caps (shell_depth.h): joins
    // the chain of the Dispatch that ran this command.
    DispatchChain chain;
    if (!chain.Ok())
    {
        ShellSetExit(1);
        ConsoleWriteln("SOURCE: TOO MANY CONCURRENT SHELL COMMANDS");
        return;
    }
    u32& source_depth = chain.Depths().source;
    constexpr u32 kMaxSourceDepth = 8;
    if (source_depth >= kMaxSourceDepth)
    {
        ShellSetExit(1);
        ConsoleWriteln("SOURCE: MAX NESTING DEPTH EXCEEDED");
        return;
    }
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("SOURCE: MISSING PATH");
        return;
    }
    // Stack of nested `source` invocations is bounded by kMaxSourceDepth; the
    // script itself lives on the heap.
    struct SourceDepthGuard
    {
        u32& depth;
        explicit SourceDepthGuard(u32& d) : depth(d) { ++depth; }
        ~SourceDepthGuard() { --depth; }
    } depth_guard(source_depth);

    // Owns the split script for the run below.
    struct ScriptLines
    {
        char (*lines)[kScriptLineMax] = nullptr;
        u32 bytes = 0;
        ~ScriptLines()
        {
            if (lines != nullptr)
            {
                duetos::crypto::VolatileZero(lines, bytes); // a script may hold secrets
                duetos::mm::KFree(lines);
            }
        }
    } script;
    u32 lc = 0;
    {
        // Nothing of a script runs unless all of it can: the body and the
        // line table go away again before it does.
        ShellFileBody body;
        ShellLineTable table;
        if (!body.Load("SOURCE", argv[1], kShellFileMax, ShellLookup::MountTable) ||
            !table.Build("SOURCE", argv[1], body.Text(), body.Size()))
        {
            return;
        }
        for (u32 i = 0; i < table.Count(); ++i)
        {
            const char* line = body.Text() + table.Offset(i);
            u32 len = table.Length(i);
            while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r'))
            {
                --len;
            }
            u32 lead = 0;
            while (lead < len && (line[lead] == ' ' || line[lead] == '\t'))
            {
                ++lead;
            }
            // A cut comment is still a comment; a cut command is another one.
            if (len >= kScriptLineMax && line[lead] != '#')
            {
                ShellSetExit(1);
                ConsoleWrite("SOURCE: LINE ");
                WriteU64Dec(i + 1);
                ConsoleWrite(" TOO LONG (MAX ");
                WriteU64Dec(kScriptLineMax - 1);
                ConsoleWrite(" CHARS): ");
                ConsoleWriteln(argv[1]);
                return;
            }
        }
        script.bytes = table.Count() * kScriptLineMax; // at most 4096 lines
        script.lines = static_cast<char(*)[kScriptLineMax]>(duetos::mm::KMalloc(script.bytes));
        if (script.lines == nullptr)
        {
            ShellSetExit(1);
            ConsoleWrite("SOURCE: OUT OF MEMORY: ");
            ConsoleWriteln(argv[1]);
            return;
        }
        // ScriptSplitLines breaks the body into trimmed lines;
        // ScriptExecute walks them honouring control-flow blocks
        // (if/elif/else/fi, while/do/done, for VAR in ... do/done).
        // Comments + blank lines are skipped inside the executor.
        lc = ScriptSplitLines(body.Text(), body.Size(), script.lines, table.Count());
    }
    ScriptExecute(script.lines, lc, chain.Depths().blocks);
}

void CmdSysinfo()
{
    // One-shot dump of the introspection surface — saves a user
    // from typing version / uptime / date / mem / stats / windows
    // in sequence. Read-only; all data comes from the same
    // accessors the individual commands use.
    ConsoleWriteln("DUETOS v0  (WINDOWED DESKTOP SHELL)");
    ConsoleWrite("UPTIME:  ");
    const u64 secs = duetos::sched::SchedNowTicks() / 100;
    WriteU64Dec(secs);
    ConsoleWriteln(" SECONDS");
    u32 load_one = 0;
    u32 load_five = 0;
    u32 load_fifteen = 0;
    duetos::sched::LoadavgSnapshot(&load_one, &load_five, &load_fifteen);
    char load_buf[16];
    ConsoleWrite("LOAD:    ");
    duetos::sched::LoadavgFormat(load_buf, sizeof(load_buf), load_one);
    ConsoleWrite(load_buf);
    ConsoleWrite(", ");
    duetos::sched::LoadavgFormat(load_buf, sizeof(load_buf), load_five);
    ConsoleWrite(load_buf);
    ConsoleWrite(", ");
    duetos::sched::LoadavgFormat(load_buf, sizeof(load_buf), load_fifteen);
    ConsoleWriteln(load_buf);
    duetos::arch::RtcTime t{};
    duetos::arch::RtcRead(&t);
    ConsoleWrite("WALL:    ");
    WriteU8TwoDigits(t.hour);
    ConsoleWriteChar(':');
    WriteU8TwoDigits(t.minute);
    ConsoleWriteChar(':');
    WriteU8TwoDigits(t.second);
    ConsoleWriteChar(' ');
    WriteU64Dec(t.year);
    ConsoleWriteChar('-');
    WriteU8TwoDigits(t.month);
    ConsoleWriteChar('-');
    WriteU8TwoDigits(t.day);
    ConsoleWriteChar('\n');
    const auto s = duetos::sched::SchedStatsRead();
    ConsoleWrite("TASKS:   ");
    WriteU64Dec(s.tasks_live);
    ConsoleWrite(" LIVE, ");
    WriteU64Dec(s.tasks_sleeping);
    ConsoleWrite(" SLEEPING, ");
    WriteU64Dec(s.tasks_blocked);
    ConsoleWriteln(" BLOCKED");
    const u64 total = duetos::mm::TotalFrames();
    const u64 free_frames = duetos::mm::FreeFramesCount();
    ConsoleWrite("MEMORY:  ");
    WriteU64Dec((total - free_frames) * 4);
    ConsoleWrite(" KIB USED / ");
    WriteU64Dec(total * 4);
    ConsoleWriteln(" KIB TOTAL");
    u32 alive = 0;
    for (u32 h = 0; h < duetos::drivers::video::WindowRegistryCount(); ++h)
    {
        if (duetos::drivers::video::WindowIsAlive(h))
            ++alive;
    }
    ConsoleWrite("WINDOWS: ");
    WriteU64Dec(alive);
    ConsoleWriteln(" ALIVE");
    ConsoleWrite("MODE:    ");
    ConsoleWriteln(duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty ? "TTY"
                                                                                                        : "DESKTOP");
}

void CmdRepeat(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("REPEAT: USAGE: REPEAT N CMD...");
        return;
    }
    u32 n = 0;
    for (u32 i = 0; argv[1][i] != '\0'; ++i)
    {
        if (argv[1][i] < '0' || argv[1][i] > '9')
        {
            ConsoleWriteln("REPEAT: BAD COUNT");
            return;
        }
        if (n <= 100) // past the cap below already: further digits cannot wrap it
            n = n * 10 + static_cast<u32>(argv[1][i] - '0');
    }
    // Cap at 100 to keep the output bounded until we have
    // proper stdout throttling.
    if (n > 100)
    {
        n = 100;
    }
    // Join argv[2..] into one line for Dispatch, re-quoting every token
    // (ShellJoinQuoted) so a quoted '|' / blank / literal '$X' stays one
    // literal token on re-dispatch. A line that will not fit is refused,
    // never run cut off.
    // The joined line may be a secret verb's (`repeat 1 login a pw`):
    // wiped with its per-iteration copy on every exit.
    char line[kInputMax];
    char copy[kInputMax];
    duetos::crypto::ScopeWipe wipe_line{line, sizeof(line)};
    duetos::crypto::ScopeWipe wipe_copy{copy, sizeof(copy)};
    if (!ShellJoinQuoted(argv, 2, argc, line, sizeof(line)))
    {
        ShellSetExit(2);
        ConsoleWriteln("REPEAT: COMMAND TOO LONG OR NOT QUOTABLE, NOT RUN");
        return;
    }
    for (u32 i = 0; i < n; ++i)
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("^C");
            return;
        }
        // Dispatch mutates `line`, so we need a fresh copy
        // each iteration.
        for (u32 j = 0; j < sizeof(copy); ++j)
        {
            copy[j] = line[j];
            if (line[j] == '\0')
                break;
        }
        Dispatch(copy);
    }
}

[[noreturn]] void CmdRebootNow()
{
    ConsoleWriteln("REBOOTING...");
    // Serial also carries the notice so a headless run sees
    // the final line before the reset reg fires.
    duetos::arch::SerialWrite("[shell] user invoked reboot\n");
    duetos::core::KernelReboot();
}

[[noreturn]] void CmdHaltNow()
{
    duetos::arch::SerialWrite("[shell] user invoked halt\n");
    // "Safe to power off" is only true once the session and klog are
    // persisted and every device write cache is flushed (NVMe CC.SHN,
    // ATA STANDBY IMMEDIATE): the operator is about to pull the power.
    (void)duetos::power::PowerShutdownPrepare(duetos::power::ShutdownKind::PowerOff);
    ConsoleWriteln("HALTING. SAFE TO POWER OFF.");
    // Infinite "cli; hlt" via arch::Halt on THIS CPU only.
    // GAP: APs keep running tasks; storage is offline, so their periodic persist writes fail -- revisit with an SMP
    // stop-all IPI.
    duetos::arch::Halt();
}

// Pipeline-stage tokenizer (ExecuteMultiAbiPipeline): the ShellTokenize
// quote rules (shell_tokenize.h) capped at kMaxArgs. Mutates `buf` in place.
// *truncated reports a token left over OR an unterminated quote (callers
// refuse such a stage: running it would drop or alter arguments).
// *literal_mask: bit i set = token i held a '...' span; the stage $NAME loop
// skips those tokens exactly as Dispatch does.
static_assert(kMaxArgs == 8, "the TOO MANY ARGUMENTS (MAX 8) messages name kMaxArgs");

u32 Tokenize(char* buf, char** argv, bool* truncated, u32* literal_mask)
{
    const ShellTokens t = ShellTokenize(buf, argv, kMaxArgs);
    *truncated = t.overflow || t.unterminated;
    *literal_mask = t.literal_mask;
    return t.argc;
}

void CmdExploitSelftest()
{
    using namespace duetos::security;
    const ExploitRegressionSummary summary = ExploitRegressionRunAll();
    ConsoleWrite("EXPLOIT-SELFTEST: TOTAL=");
    WriteU64Dec(summary.total);
    ConsoleWrite(" PASSED=");
    WriteU64Dec(summary.passed);
    ConsoleWrite(" FAILED=");
    WriteU64Dec(summary.failed);
    ConsoleWrite(" SKIPPED=");
    WriteU64Dec(summary.skipped);
    ConsoleWriteln("");
    for (u32 i = 0; i < summary.total; ++i)
    {
        const ExploitCheckResult& item = summary.results[i];
        if (item.outcome == ExploitOutcome::Passed)
        {
            ConsoleWrite("  [PASS] ");
        }
        else if (item.outcome == ExploitOutcome::Skipped)
        {
            ConsoleWrite("  [SKIP] ");
        }
        else
        {
            ConsoleWrite("  [FAIL] ");
        }
        ConsoleWrite(item.name);
        if (item.outcome == ExploitOutcome::Failed)
        {
            ConsoleWrite(" detail=");
            WriteU64Dec(item.detail);
        }
        ConsoleWriteln("");
    }
    ShellSetExit(summary.failed == 0u ? 0 : 1);
}

constexpr u32 kMaxPipelineStages = 8;

struct PipelineScratch
{
    char raw_stages[kMaxPipelineStages][kInputMax];
    char tok_stages[kMaxPipelineStages][kInputMax];
    char env_vals[kMaxPipelineStages][kMaxArgs][kEnvValueMax];
    char* argv[kMaxPipelineStages][kMaxArgs];
    u32 argc[kMaxPipelineStages];
    ShellExternalKind kind[kMaxPipelineStages];
    // A program's output for a builtin stage, or a builtin's for a program.
    // One byte past the limit shows overflow; a capture keeps one byte free.
    char capture_buf[duetos::fs::kTmpFsPrivateContentMax + 2];
};

void ExpandStageAlias(char (&stage)[kInputMax])
{
    u32 wend = 0;
    while (stage[wend] != '\0' && stage[wend] != ' ' && stage[wend] != '\t')
        ++wend;
    const char saved = stage[wend];
    stage[wend] = '\0';
    AliasSlot* a = AliasFind(stage);
    stage[wend] = saved;
    if (a == nullptr)
        return;

    char scratch[kInputMax + kAliasExpansionMax];
    u32 o = 0;
    for (u32 i = 0; a->expansion[i] != '\0' && o + 1 < sizeof(scratch); ++i)
        scratch[o++] = a->expansion[i];
    for (u32 i = wend; stage[i] != '\0' && o + 1 < sizeof(scratch); ++i)
        scratch[o++] = stage[i];
    scratch[o] = '\0';
    u32 j = 0;
    for (; scratch[j] != '\0' && j + 1 < kInputMax; ++j)
        stage[j] = scratch[j];
    stage[j] = '\0';
}

void FormatShellLastExit(char (&out)[16])
{
    // i64: negating INT32_MIN in i32 would overflow.
    i64 v = ShellLastExit();
    u32 n = 0;
    if (v < 0)
    {
        out[n++] = '-';
        v = -v;
    }
    char digits[12];
    u32 d = 0;
    if (v == 0)
    {
        digits[d++] = '0';
    }
    else
    {
        while (v > 0 && d < sizeof(digits))
        {
            digits[d++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    while (d > 0 && n + 1 < sizeof(out))
        out[n++] = digits[--d];
    out[n] = '\0';
}

// Split `line` at unquoted '|' into trimmed `raw_stages`. Returns 0 on syntax
// error (empty stage or > kMaxPipelineStages) when `has_pipe` is true.
u32 SplitPipelineStages(const char* line, char (*out_stages)[kInputMax], bool* out_has_pipe)
{
    *out_has_pipe = false;
    u32 count = 0;
    u32 seg_start = 0;
    char quote = '\0';

    for (u32 i = 0;; ++i)
    {
        const char c = line[i];
        if (quote != '\0')
        {
            if (c == quote)
                quote = '\0';
            else if (c == '\0')
                return 0;
            continue;
        }
        if (c == '"' || c == '\'')
        {
            quote = c;
            continue;
        }
        if (c == '|' || c == '\0')
        {
            if (c == '|')
                *out_has_pipe = true;
            if (count >= kMaxPipelineStages)
                return 0;

            u32 b = seg_start;
            while (b < i && (line[b] == ' ' || line[b] == '\t'))
                ++b;
            u32 e = i;
            while (e > b && (line[e - 1] == ' ' || line[e - 1] == '\t'))
                --e;
            if (*out_has_pipe && b == e)
                return 0;

            u32 w = 0;
            for (u32 k = b; k < e && w + 1 < kInputMax; ++k)
                out_stages[count][w++] = line[k];
            out_stages[count][w] = '\0';
            ++count;

            if (c == '\0')
                break;
            seg_start = i + 1;
        }
    }
    return count;
}

// True when a stage of the pipeline `line` runs `linuxexec` / `peexec`
// (directly or through an alias). Stages split at '|' outside quotes and the
// command word is read with its quotes dropped (shell_tokenize.h), the same
// way ExecuteMultiAbiPipeline splits and tokenizes them.
bool PipelineHasExternalStage(const char* line)
{
    if (ShellFindUnquoted(line, '|') < 0)
        return false;

    const char* stage = line;
    for (;;)
    {
        while (*stage == ' ' || *stage == '\t')
            ++stage;
        // Alias lookup takes the raw first word, as ExpandStageAlias does.
        char verb[kEnvNameMax] = {};
        u32 vw = 0;
        while (stage[vw] != '\0' && stage[vw] != ' ' && stage[vw] != '\t' && stage[vw] != '|' && vw + 1 < sizeof(verb))
        {
            verb[vw] = stage[vw];
            ++vw;
        }
        verb[vw] = '\0';
        // A first word too long for an alias name names no alias.
        const char after = stage[vw];
        const bool whole = after == '\0' || after == ' ' || after == '\t' || after == '|';
        const AliasSlot* a = whole ? AliasFind(verb) : nullptr;
        const char* eff = (a != nullptr) ? a->expansion : stage;
        if (ShellFirstWordIs(eff, "linuxexec") || ShellFirstWordIs(eff, "peexec"))
            return true;

        const i32 bar = ShellFindUnquoted(stage, '|');
        if (bar < 0)
            return false;
        stage += static_cast<u32>(bar) + 1u;
    }
}

void KillPipelineChildren(duetos::core::ScopedProcessRef* procs, const u64* pids, u32 proc_count, u32 exit_code)
{
    for (u32 i = 0; i < proc_count; ++i)
    {
        if (procs[i].Get() != nullptr && pids[i] != 0)
            (void)duetos::sched::SchedKillByProcess(procs[i].Get(), exit_code);
    }
}

bool DrainPipeToBufferOrConsole(u32 pipe_idx, char* dst_buf, u32 dst_cap, u32* out_len, bool echo_console,
                                duetos::core::ScopedProcessRef* procs, const u64* pids, u32 proc_count,
                                bool* out_interrupted)
{
    if (out_len != nullptr)
        *out_len = 0;
    *out_interrupted = false;

    u8 chunk[256];
    for (;;)
    {
        if (ShellInterruptRequested())
        {
            *out_interrupted = true;
            ConsoleWriteln("^C");
            KillPipelineChildren(procs, pids, proc_count, 130);
            return false;
        }

        // Wait one tick at most: a child that prints nothing must not hold off
        // the interrupt check above until it ends.
        const i64 rc = ::duetos::ipc::PipeReadKernelTimeout(pipe_idx, chunk, sizeof(chunk), 1);
        if (rc == ::duetos::ipc::kPipeErrWouldBlock)
            continue;
        if (rc == 0)
            return true;
        if (rc < 0)
            return rc == ::duetos::ipc::kPipeErrInterrupted ? false : true;

        const u32 got = static_cast<u32>(rc);
        if (dst_buf != nullptr && out_len != nullptr)
        {
            for (u32 i = 0; i < got && *out_len < dst_cap; ++i)
                dst_buf[(*out_len)++] = static_cast<char>(chunk[i]);
            // Full: the caller refuses this output, and a producer that never
            // ends would be read for ever. End the children and stop.
            if (*out_len == dst_cap)
            {
                KillPipelineChildren(procs, pids, proc_count, 1);
                return false;
            }
        }
        if (echo_console)
        {
            for (u32 i = 0; i < got; ++i)
                ConsoleWriteChar(static_cast<char>(chunk[i]));
        }
    }
}

void WaitForPipelineChildren(duetos::core::ScopedProcessRef* procs, const u64* pids, u32 proc_count,
                             bool already_interrupted, i32* out_last_exit)
{
    constexpr u64 kMaxWaitTicks = 3000; // 30s ceiling at 100 Hz
    u64 waited = 0;
    bool interrupted = already_interrupted;

    while (waited < kMaxWaitTicks)
    {
        bool all_done = true;
        for (u32 i = 0; i < proc_count; ++i)
        {
            const duetos::core::Process* p = procs[i].Get();
            if (p == nullptr || pids[i] == 0)
                continue;
            const bool exited =
                (duetos::core::ProcessLifecycleLoad(p) == duetos::core::ProcessLifecycleState::Exited) &&
                !duetos::sched::SchedProcessAlive(pids[i]);
            if (!exited)
            {
                all_done = false;
                break;
            }
        }
        if (all_done)
            break;

        if (!interrupted && ShellInterruptRequested())
        {
            interrupted = true;
            ConsoleWriteln("^C");
            KillPipelineChildren(procs, pids, proc_count, 130);
        }
        duetos::sched::SchedSleepTicks(1);
        ++waited;
    }

    if (waited >= kMaxWaitTicks)
        KillPipelineChildren(procs, pids, proc_count, 124);

    if (out_last_exit != nullptr && proc_count > 0)
    {
        const duetos::core::Process* last_p = procs[proc_count - 1].Get();
        if (interrupted)
        {
            *out_last_exit = 130;
        }
        else if (last_p != nullptr &&
                 duetos::core::ProcessLifecycleLoad(last_p) == duetos::core::ProcessLifecycleState::Exited)
        {
            *out_last_exit = static_cast<i32>(duetos::core::ProcessWin32ExitCodeSnapshot(last_p));
        }
    }
}

// `chain_index` names this chain's private tmpfs pipe file (shell_pipe.h)
// for builtin stages fed by a process stage.
void ExecuteMultiAbiPipeline(const char* line, u32 chain_index)
{
    char pipe_name[kPipeFileNameMax];
    PipeFileName(chain_index, pipe_name);
    auto* ws = static_cast<PipelineScratch*>(duetos::mm::KMalloc(sizeof(PipelineScratch)));
    if (ws == nullptr)
    {
        ShellSetExit(1);
        ConsoleWriteln("SHELL: OUT OF MEMORY FOR PIPELINE");
        return;
    }
    struct ScratchGuard
    {
        PipelineScratch* p;
        ~ScratchGuard()
        {
            duetos::crypto::VolatileZero(p->capture_buf, sizeof(p->capture_buf));
            duetos::mm::KFree(p);
        }
    } ws_guard{ws};

    bool has_pipe = false;
    const u32 stage_count = SplitPipelineStages(line, ws->raw_stages, &has_pipe);
    if (!has_pipe || stage_count < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: INVALID PIPELINE");
        return;
    }

    char exit_str[16] = {};
    FormatShellLastExit(exit_str);

    for (u32 s = 0; s < stage_count; ++s)
    {
        ExpandStageAlias(ws->raw_stages[s]);
        // The line's quotes were balanced before the split (Dispatch); an
        // alias expansion can still bring an open quote.
        if (!ShellQuotesBalanced(ws->raw_stages[s]))
        {
            ShellSetExit(2);
            ConsoleWriteln("SHELL: UNTERMINATED QUOTE, PIPELINE NOT RUN");
            return;
        }
        for (u32 j = 0; j < kInputMax; ++j)
        {
            ws->tok_stages[s][j] = ws->raw_stages[s][j];
            if (ws->raw_stages[s][j] == '\0')
                break;
        }
        for (u32 a = 0; a < kMaxArgs; ++a)
            ws->argv[s][a] = nullptr;

        bool too_many = false;
        u32 stage_literal = 0;
        ws->argc[s] = Tokenize(ws->tok_stages[s], ws->argv[s], &too_many, &stage_literal);
        if (too_many)
        {
            ShellSetExit(2);
            ConsoleWriteln("SHELL: TOO MANY ARGUMENTS (MAX 8), PIPELINE NOT RUN");
            return;
        }
        if (ws->argc[s] == 0)
        {
            ShellSetExit(2);
            ConsoleWriteln("SHELL: INVALID PIPELINE");
            return;
        }

        for (u32 a = 1; a < ws->argc[s]; ++a)
        {
            if (((stage_literal >> a) & 1u) != 0u)
                continue; // '$X' stays literal, as in Dispatch
            if (ws->argv[s][a][0] != '$' || ws->argv[s][a][1] == '\0')
                continue;
            if (ws->argv[s][a][1] == '?' && ws->argv[s][a][2] == '\0')
            {
                EnvCopy(ws->env_vals[s][a], exit_str, kEnvValueMax);
                ws->argv[s][a] = ws->env_vals[s][a];
                continue;
            }
            EnvSlot* slot = EnvFind(ws->argv[s][a] + 1);
            EnvCopy(ws->env_vals[s][a], (slot != nullptr) ? slot->value : "", kEnvValueMax);
            ws->argv[s][a] = ws->env_vals[s][a];
        }

        const char* verb = ws->argv[s][0];
        if (StrEq(verb, "linuxexec"))
        {
            if (ws->argc[s] < 2)
            {
                ShellSetExit(2);
                ConsoleWriteln("LINUXEXEC: USAGE: LINUXEXEC PATH [ARGS...]");
                return;
            }
            if (!RequireAdmin("LINUXEXEC"))
            {
                ShellSetExit(1);
                return;
            }
            ws->kind[s] = ShellExternalKind::LinuxExec;
        }
        else if (StrEq(verb, "peexec"))
        {
            if (ws->argc[s] < 2)
            {
                ShellSetExit(2);
                ConsoleWriteln("PEEXEC: USAGE: PEEXEC PATH [ARGS...]");
                return;
            }
            if (!RequireAdmin("PEEXEC"))
            {
                ShellSetExit(1);
                return;
            }
            ws->kind[s] = ShellExternalKind::PeExec;
        }
        else
        {
            ws->kind[s] = ShellExternalKind::None;
        }
    }

    duetos::core::ScopedProcessRef stage_procs[kMaxPipelineStages];
    u64 stage_pids[kMaxPipelineStages] = {};
    u32 spawned_count = 0;

    i32 prev_read_pipe = -1;
    i32 final_console_pipe = -1;
    bool spawn_failed = false;
    bool interrupted = false;
    bool final_was_builtin = false;

    for (u32 s = 0; s < stage_count; ++s)
    {
        const bool is_last = (s + 1 == stage_count);
        i32 next_pipe = -1;
        if (!is_last || ws->kind[s] != ShellExternalKind::None)
        {
            next_pipe = ::duetos::ipc::PipeAlloc();
            if (next_pipe < 0)
            {
                if (prev_read_pipe >= 0)
                {
                    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(prev_read_pipe));
                    prev_read_pipe = -1;
                }
                ConsoleWriteln("SHELL: PIPE ALLOCATION FAILED");
                spawn_failed = true;
                break;
            }
        }

        if (ws->kind[s] == ShellExternalKind::None)
        {
            // A builtin stage that cannot run as asked is refused, never run
            // altered: a line (plus the pipe path when it reads the previous
            // stage) that does not fit, a pipe file that cannot be written,
            // or no free capture level for a mid-pipeline stage.
            const auto refuse = [&](const char* why)
            {
                if (prev_read_pipe >= 0)
                {
                    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(prev_read_pipe));
                    prev_read_pipe = -1;
                }
                if (next_pipe >= 0)
                {
                    ::duetos::ipc::PipeReleaseRead(static_cast<u32>(next_pipe));
                    ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(next_pipe));
                }
                ConsoleWriteln(why);
                spawn_failed = true;
            };

            const bool reads_prev = prev_read_pipe >= 0;
            const char path_prefix[] = " /tmp/";
            const char* const parts[] = {ws->raw_stages[s], reads_prev ? path_prefix : "", reads_prev ? pipe_name : ""};
            char builtin_cmd[kInputMax] = {};
            duetos::crypto::ScopeWipe wipe_cmd{builtin_cmd, sizeof(builtin_cmd)};
            u32 bw = 0;
            bool fits = true;
            for (const char* part : parts)
            {
                for (u32 k = 0; fits && part[k] != '\0'; ++k)
                {
                    fits = bw + 1 < sizeof(builtin_cmd);
                    if (fits)
                    {
                        builtin_cmd[bw++] = part[k];
                    }
                }
            }
            builtin_cmd[bw] = '\0';
            if (!fits)
            {
                refuse("SHELL: PIPE LINE TOO LONG");
                break;
            }
            if (reads_prev && CountShellTokens(ws->raw_stages[s], kInputMax) >= kMaxArgs)
            {
                refuse("SHELL: PIPE STAGE HAS NO ROOM FOR THE PIPE PATH (MAX 8 ARGS), NOT RUN");
                break;
            }

            if (reads_prev)
            {
                u32 drained = 0;
                (void)DrainPipeToBufferOrConsole(static_cast<u32>(prev_read_pipe), ws->capture_buf,
                                                 sizeof(ws->capture_buf), &drained, /*echo_console=*/false, stage_procs,
                                                 stage_pids, spawned_count, &interrupted);
                ::duetos::ipc::PipeReleaseRead(static_cast<u32>(prev_read_pipe));
                prev_read_pipe = -1;
                if (interrupted)
                {
                    if (next_pipe >= 0)
                    {
                        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(next_pipe));
                        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(next_pipe));
                    }
                    break;
                }
                if (drained > duetos::fs::kTmpFsPrivateContentMax)
                {
                    refuse("SHELL: PIPE OUTPUT TOO LARGE (MAX 262144 BYTES), RIGHT SIDE NOT RUN");
                    break;
                }
                // Private to this chain (shell_pipe.h), like the builtin pipe.
                if (!duetos::fs::TmpFsWritePrivate(pipe_name, ws->capture_buf, drained))
                {
                    refuse("SHELL: PIPE FILE COULD NOT BE WRITTEN");
                    break;
                }
            }

            if (is_last)
            {
                Dispatch(builtin_cmd);
                if (reads_prev)
                    (void)duetos::fs::TmpFsUnlink(pipe_name);
                final_was_builtin = true;
                break;
            }

            u32 captured = 0;
            const bool capturing =
                duetos::drivers::video::ConsoleBeginCapture(ws->capture_buf, sizeof(ws->capture_buf), &captured);
            if (capturing)
            {
                Dispatch(builtin_cmd);
            }
            duetos::drivers::video::ConsoleEndCapture();
            if (reads_prev)
                (void)duetos::fs::TmpFsUnlink(pipe_name);
            if (!capturing)
            {
                // Uncaptured, the stage's output would reach the console
                // (or another capture) and the next stage would get nothing.
                refuse("SHELL: PIPE CAPTURE BUSY, COMMAND NOT RUN");
                break;
            }
            // As in RunBuiltinPipeStage: Ctrl+C ends the whole pipeline, also
            // a program further left that still runs.
            if (ShellStopRequested())
            {
                interrupted = true;
                KillPipelineChildren(stage_procs, stage_pids, spawned_count, 130);
                ::duetos::ipc::PipeReleaseRead(static_cast<u32>(next_pipe));
                ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(next_pipe));
                break;
            }

            // The next program has not started, so the kernel pipe takes only
            // what its ring holds: more is refused, never cut.
            static_assert(::duetos::ipc::kPipeBufBytes == 4096, "the message below names the size");
            if (captured > ::duetos::ipc::kPipeBufBytes)
            {
                refuse("SHELL: PIPE OUTPUT TOO LARGE (MAX 4096 BYTES), RIGHT SIDE NOT RUN");
                break;
            }
            if (captured > 0)
            {
                (void)::duetos::ipc::PipeWriteKernel(static_cast<u32>(next_pipe),
                                                     reinterpret_cast<const u8*>(ws->capture_buf), captured);
            }
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(next_pipe));
            prev_read_pipe = next_pipe;
            continue;
        }

        duetos::core::SpawnStdioPipeConfig stdio{};
        if (prev_read_pipe >= 0)
        {
            stdio.streams[0] =
                duetos::core::SpawnStdioPipeSlot{duetos::core::StdioPipeEnd::Read, static_cast<u32>(prev_read_pipe)};
        }
        if (next_pipe >= 0)
        {
            stdio.streams[1] =
                duetos::core::SpawnStdioPipeSlot{duetos::core::StdioPipeEnd::Write, static_cast<u32>(next_pipe)};
        }

        u64 child_pid = 0;
        duetos::core::Process* retained_child = nullptr;
        const bool ok =
            ShellSpawnExternalStage(ws->kind[s], ws->argc[s], ws->argv[s], stdio, &child_pid, &retained_child);

        // Always drop the kernel shell's parent references immediately after
        // `ShellSpawnExternalStage` so EOF and broken-pipe propagate strictly
        // between pipeline peers.
        if (prev_read_pipe >= 0)
        {
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(prev_read_pipe));
            prev_read_pipe = -1;
        }
        if (next_pipe >= 0)
        {
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(next_pipe));
        }

        if (!ok)
        {
            if (next_pipe >= 0)
                ::duetos::ipc::PipeReleaseRead(static_cast<u32>(next_pipe));
            spawn_failed = true;
            break;
        }

        stage_pids[spawned_count] = child_pid;
        stage_procs[spawned_count].Reset(retained_child);
        ++spawned_count;

        if (is_last)
            final_console_pipe = next_pipe;
        else
            prev_read_pipe = next_pipe;
    }

    if (prev_read_pipe >= 0)
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(prev_read_pipe));

    if (final_console_pipe >= 0)
    {
        (void)DrainPipeToBufferOrConsole(static_cast<u32>(final_console_pipe), nullptr, 0, nullptr,
                                         /*echo_console=*/true, stage_procs, stage_pids, spawned_count, &interrupted);
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(final_console_pipe));
    }

    i32 last_exit = spawn_failed ? 1 : ShellLastExit();
    WaitForPipelineChildren(stage_procs, stage_pids, spawned_count, interrupted,
                            (!spawn_failed && !final_was_builtin) ? &last_exit : nullptr);
    if (spawn_failed)
        ShellSetExit(1);
    else if (!final_was_builtin)
        ShellSetExit(last_exit);
}

} // namespace

i32 ShellDrainAndWaitChild(u32 read_pipe, duetos::core::ScopedProcessRef& child, u64 pid)
{
    bool interrupted = false;
    (void)DrainPipeToBufferOrConsole(read_pipe, nullptr, 0, nullptr, /*echo_console=*/true, &child, &pid, 1,
                                     &interrupted);
    ::duetos::ipc::PipeReleaseRead(read_pipe);
    i32 exit_code = 1;
    WaitForPipelineChildren(&child, &pid, 1, interrupted, &exit_code);
    return exit_code;
}

// ============================================================
// Cross-TU surface.
// ============================================================

void ShellWriteCommandUsage(const ShellCommandInfo& info)
{
    WriteCommandRow(info);
    WriteCommandDetail(info);
}

// The canonical command table (kCommandSet: name, help group, usage) lives
// in shell_command_table.h; a new command needs a row there and a branch in
// Dispatch (tools/test/test-shell-dispatch-commandset-contract.py checks the
// two agree).

namespace
{

// The crash-trace record of one dispatched command: (hash of the command
// name, argc, 0). No argument content is recorded, for any command: a
// password argument (the kShellSecretVerbs table in shell_secret_line.h)
// would otherwise sit in the trace ring as an FNV hash that is cheap to
// brute-force, and an argv hash has no consumer (tools/cleanroom/
// decode_hash.py reverses command names only). The name is hashed only
// when it is a known command (kCommandSet), so a password typed at the
// prompt by mistake ("command not found") records 0, not its hash. The
// lookup (ShellCommandFind) is a linear scan once per command: not a hot
// path.
void TraceShellCommand(u32 argc, char** argv)
{
    const bool known = ShellCommandFind(argv[0]) != nullptr;
    duetos::core::CleanroomTraceRecord("shell", "command", known ? duetos::core::CleanroomTraceHashToken(argv[0]) : 0,
                                       argc, 0);
}

// $NAME substitution - only for whole-token matches. `$PATH` becomes its
// env value; `/etc/$PATH` stays verbatim; "$PATH" (double-quoted)
// substitutes; a token that held a '...' span (bit set in `literal_mask`)
// stays literal. An undefined variable substitutes as "" (`empty`). `$?` is
// the last command's exit code, decimal-formatted into `exit_buf`.
// Substituted values are never re-split. `empty` and `exit_buf` are the
// caller's frame: argv points into them afterwards.
void SubstituteShellVars(char** argv, u32 argc, u32 literal_mask, char* empty, char (&exit_buf)[16])
{
    for (u32 i = 1; i < argc; ++i)
    {
        if (((literal_mask >> i) & 1u) != 0u)
            continue;
        if (argv[i][0] != '$' || argv[i][1] == '\0')
            continue;
        if (argv[i][1] == '?' && argv[i][2] == '\0')
        {
            FormatShellLastExit(exit_buf);
            argv[i] = exit_buf;
            continue;
        }
        EnvSlot* s = EnvFind(argv[i] + 1);
        argv[i] = (s != nullptr) ? s->value : empty;
    }
}

// Length of `s` is below `cap` (it fits a `cap`-byte slot with its NUL).
bool FitsSlot(const char* s, u32 cap)
{
    u32 n = 0;
    while (s[n] != '\0' && n < cap)
    {
        ++n;
    }
    return n < cap;
}

// Runs `echo` / `set` / `alias`, the commands whose trailing words are one
// free-text value, so they are not cut at kMaxArgs:
//   - echo WORDS.. [> PATH | >> PATH]: the words before the first UNQUOTED
//     `>` / `>>` join with single spaces (a quoted '>' is text);
//   - set NAME VALUE..: argv[2..] joins with single spaces (it is data);
//   - alias NAME CMD..: one value word is stored as is (`alias ll 'ls -l'`);
//     two or more are re-quoted (ShellJoinQuoted) so `alias g grep "a b"`
//     stores `grep 'a b'` and later runs grep with one pattern argument.
// A value that does not fit is refused, never stored or printed cut off.
// The kMaxLineTokens argv and the fold buffer live in THIS frame, not
// Dispatch's: the three handlers are leaves (they never re-enter Dispatch),
// so the buffers exist once instead of once per kMaxDispatchNesting level
// (shell_depth.h). `line` is tokenized in place. Precondition: the first
// token of `line` is one of the three (Dispatch checks with ShellFirstWordIs).
[[gnu::noinline]] void DispatchFreeText(char* line)
{
    char* argv[kMaxLineTokens] = {};
    const ShellTokens toks = ShellTokenize(line, argv, kMaxLineTokens);
    static_assert(kMaxLineTokens == 32, "the LINE HAS TOO MANY WORDS (MAX 32) message names kMaxLineTokens");
    if (toks.unterminated)
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: UNTERMINATED QUOTE, COMMAND NOT RUN");
        return;
    }
    if (toks.overflow)
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: LINE HAS TOO MANY WORDS (MAX 32), COMMAND NOT RUN");
        return;
    }
    u32 argc = toks.argc;
    char env_empty[1] = {'\0'};
    char exit_buf[16] = {'\0'};
    SubstituteShellVars(argv, argc, toks.literal_mask, env_empty, exit_buf);

    ShellSetExit(0);
    const char* cmd = argv[0];
    TraceShellCommand(argc, argv);

    // May hold a value typed for a secret-bearing variable: wiped on exit.
    char folded[kInputMax];
    duetos::crypto::ScopeWipe wipe_folded{folded, sizeof(folded)};
    const auto refuse_long = []
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: VALUE TOO LONG OR NOT QUOTABLE, COMMAND NOT RUN");
    };
    if (StrEq(cmd, "echo"))
    {
        u32 redirect = argc;
        for (u32 i = 1; i < argc; ++i)
        {
            const bool quoted = ((toks.quoted_mask >> i) & 1u) != 0u;
            if (!quoted && (StrEq(argv[i], ">") || StrEq(argv[i], ">>")))
            {
                redirect = i;
                break;
            }
        }
        const bool has_redirect = redirect < argc;
        const u32 n = ShellFoldTokens(argv, argc, 1, argc - redirect, folded, sizeof(folded));
        if (n == 0)
        {
            refuse_long();
            return;
        }
        if (n > kMaxArgs)
        {
            ShellSetExit(2);
            ConsoleWriteln("SHELL: TOO MANY ARGUMENTS (MAX 8), COMMAND NOT RUN");
            return;
        }
        // After the fold the text is argv[1] at most, so the operator sits
        // at index 1 (no text) or 2.
        CmdEcho(n, argv, has_redirect ? (redirect < 2 ? redirect : 2) : n);
        return;
    }
    if (StrEq(cmd, "set"))
    {
        argc = ShellFoldTokens(argv, argc, 2, 0, folded, sizeof(folded));
        if (argc == 0 || (argc >= 3 && !FitsSlot(argv[2], kEnvValueMax)))
        {
            refuse_long();
            return;
        }
        CmdSet(argc, argv);
        return;
    }
    if (StrEq(cmd, "alias"))
    {
        if (argc > 3)
        {
            if (!ShellJoinQuoted(argv, 2, argc, folded, sizeof(folded)))
            {
                refuse_long();
                return;
            }
            argv[2] = folded;
            argc = 3;
        }
        if (argc == 3 && !FitsSlot(argv[2], kAliasExpansionMax))
        {
            refuse_long();
            return;
        }
        CmdAlias(argc, argv);
        return;
    }
}

} // namespace

void Prompt()
{
    // Re-arm the log-line redraw suppressor so the first async klog
    // line after this prompt is allowed to re-echo the prompt+buffer.
    // One re-arm per prompt; ShellFeedChar no longer re-arms so the
    // suppressor stays active for the rest of the typed line, blocking
    // the per-keystroke prompt-prefix leakage (F-036).
    duetos::core::ShellRedrawRearm();
    // If the user sets $PS1, honour it as the prompt string.
    // Defaults to "$ " — the simplest POSIX-flavour prompt.
    // Prompt() also runs from the klog redraw hook on whichever task
    // logged, where the per-line owner filter (it takes the auth lock) is
    // unsafe and would pick the wrong line. PS1 is display-only, never
    // executed, so the task-independent lookup is used.
    const EnvSlot* s = EnvFindAnyForMasking("PS1");
    if (s != nullptr && s->value[0] != '\0')
    {
        ConsoleWrite(s->value);
        return;
    }
    ConsoleWrite("$ ");
}


// ============================================================
// Dispatcher entry point.
// ============================================================

void Dispatch(char* line)
{
    // Recursion caps (history / pipe / source) are per invocation chain:
    // Dispatch runs concurrently on several tasks (keyboard / serial /
    // terminal / OSK ShellSubmit, drsh), so a shared counter could wrap.
    // Nested calls on this task join this chain (shell_depth.h).
    DispatchChain chain;
    if (!chain.Ok())
    {
        ShellSetExit(1);
        ConsoleWriteln("SHELL: TOO MANY CONCURRENT SHELL COMMANDS");
        return;
    }
    DispatchDepths& depth = chain.Depths();
    // Wrappers (`time`, `repeat`, `watch`, `assert`, `script`, aliases of
    // them) re-dispatch with no cap of their own: `alias t=time t` would
    // recurse until the kernel stack overflowed.
    if (chain.Nesting() > kMaxDispatchNesting)
    {
        ShellSetExit(1);
        ConsoleWriteln("SHELL: COMMAND NESTING TOO DEEP");
        return;
    }

    // An open question of `install` takes the next line typed where it was
    // asked, before history, pipes or aliases can touch it.
    if (chain.Nesting() == 1u && ShellInstallTakeLine(line))
        return;

    // Dispatch never writes past the caller's NUL: callers hand in
    // buffers of every size (a script line is kScriptLineMax = 64
    // bytes, g_input is kInputMax). History recall and alias
    // expansion therefore build their result in a buffer owned by
    // this frame and dispatch / tokenize from that instead.
    //
    // !N / !! history expansion -- resolve before tokenizing so
    // the recalled text goes through the full command path as
    // if the user had typed it. Echo the recalled text first so
    // the user can see what they ran. HistoryRecallInto never
    // yields a line starting with '!', so the recalled line itself
    // cannot expand again; depth.history is the explicit cap on top
    // of that property (a recalled `source` may legitimately run a
    // script that holds its own `!` reference, hence > 1).
    if (line[0] == '!')
    {
        constexpr u32 kMaxHistoryDepth = 4;
        if (depth.history >= kMaxHistoryDepth)
        {
            ShellSetExit(1);
            ConsoleWriteln("SHELL: HISTORY RECALL TOO DEEP");
            return;
        }
        char recalled[kInputMax];
        bool recalled_serial = false;
        const HistoryRecallResult rr = HistoryRecallInto(line, recalled, sizeof(recalled), &recalled_serial);
        if (rr != HistoryRecallResult::Expanded)
        {
            ShellSetExit(1);
            ConsoleWriteln(rr == HistoryRecallResult::TooLong ? "SHELL: HISTORY ENTRY TOO LONG"
                                                              : "SHELL: NO SUCH HISTORY ENTRY");
            return;
        }
        // An entry COM1 typed runs as Serial again when recalled from a line
        // that would otherwise count as Local (security/auth.h AuthChannel);
        // a Serial / Remote binding already in place stays.
        const u64 task_id = duetos::sched::CurrentTaskId();
        bool bound_here = false;
        if (recalled_serial && duetos::core::AuthTaskChannelOr(task_id, duetos::core::AuthChannel::Local) ==
                                   duetos::core::AuthChannel::Local)
        {
            bound_here = duetos::core::AuthTaskChannelBind(task_id, duetos::core::AuthChannel::Serial);
            if (!bound_here)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: INPUT CHANNEL TABLE FULL; LINE NOT RUN");
                duetos::crypto::VolatileZero(recalled, sizeof(recalled));
                return;
            }
        }
        ShellWriteMaskedLine(recalled);
        ++depth.history;
        Dispatch(recalled);
        --depth.history;
        if (bound_here)
            duetos::core::AuthTaskChannelUnbind(task_id);
        duetos::crypto::VolatileZero(recalled, sizeof(recalled));
        return;
    }

    // An open quote would swallow a pipe or the rest of the line: refuse
    // the whole line before any half of it runs.
    if (!ShellQuotesBalanced(line))
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: UNTERMINATED QUOTE, COMMAND NOT RUN");
        return;
    }

    // Pipe dispatch — `A | B` (and multi-stage `A | B | C`)
    // routes each segment's output into the next segment as a
    // trailing path argument, via a tmpfs temp file. The first '|'
    // outside a '...' / "..." span splits (ShellFindUnquoted: the
    // same quote rules as ShellTokenize and the multi-ABI stage
    // splitter); a quoted '|' stays in its argument. A whole-
    // pipeline recursion keeps the implementation self-contained.
    {
        constexpr u32 kMaxPipeDepth = 8;
        const i32 pipe_idx = ShellFindUnquoted(line, '|');
        const bool have_pipe = pipe_idx >= 0;
        const u32 pipe_at = have_pipe ? static_cast<u32>(pipe_idx) : 0u;
        if (have_pipe)
        {
            if (depth.pipe >= kMaxPipeDepth)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: MAX PIPE DEPTH EXCEEDED");
                return;
            }
            struct PipeDepthGuard
            {
                u32& depth;
                explicit PipeDepthGuard(u32& d) : depth(d) { ++depth; }
                ~PipeDepthGuard() { --depth; }
            } pipe_guard(depth.pipe);

            // Multi-ABI process pipelines (`linuxexec` / `peexec` stages, mixed
            // optionally with builtin producers/consumers) run concurrently
            // across real kernel `KPipe` instances (`duetos::ipc::PipeAlloc` +
            // `SpawnAttachPipeStdio`) with immediate parent-end release.
            if (PipelineHasExternalStage(line))
            {
                ExecuteMultiAbiPipeline(line, chain.Index());
                return;
            }

            // Split into left / right halves at the first pipe.
            // Recursion on the right side handles multi-stage.
            char left[kInputMax];
            char right[kInputMax];
            u32 li = 0;
            for (u32 i = 0; i < pipe_at && li + 1 < sizeof(left); ++i)
            {
                left[li++] = line[i];
            }
            // Trim trailing whitespace from left so the redirect
            // we append below is tokenized correctly.
            while (li > 0 && (left[li - 1] == ' ' || left[li - 1] == '\t'))
                --li;
            left[li] = '\0';

            u32 start = pipe_at + 1;
            while (line[start] == ' ' || line[start] == '\t')
                ++start;
            u32 ri = 0;
            for (u32 i = start; line[i] != '\0' && ri + 1 < sizeof(right); ++i)
            {
                right[ri++] = line[i];
            }
            right[ri] = '\0';

            // Run the LEFT half captured, publish its output as this
            // chain's private tmpfs pipe file and run the RIGHT half with
            // that path appended (shell_pipe.h). Works for any command
            // that takes a path last: cat, grep, head, tail, wc, sort,
            // uniq, find (for find the needle is arg1 and the pipe file
            // becomes a spurious extra arg it ignores). The right half
            // recurses here when it holds another pipe.
            const PipeStageResult pr = RunBuiltinPipeStage(left, right, chain.Index(), &Dispatch);
            duetos::crypto::VolatileZero(left, sizeof(left));
            duetos::crypto::VolatileZero(right, sizeof(right));
            if (pr == PipeStageResult::LineTooLong)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: PIPE LINE TOO LONG");
            }
            else if (pr == PipeStageResult::CaptureBusy)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: PIPE CAPTURE BUSY, COMMAND NOT RUN");
            }
            else if (pr == PipeStageResult::OutputTooLarge)
            {
                ShellSetExit(1);
                static_assert(duetos::fs::kTmpFsPrivateContentMax == 262144u, "the message names the size");
                ConsoleWriteln("SHELL: PIPE OUTPUT TOO LARGE (MAX 262144 BYTES), RIGHT SIDE NOT RUN");
            }
            else if (pr == PipeStageResult::OutOfMemory)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: OUT OF MEMORY FOR PIPE, NOT RUN");
            }
            else if (pr == PipeStageResult::PublishFailed)
            {
                ShellSetExit(1);
                ConsoleWriteln("SHELL: PIPE FILE COULD NOT BE WRITTEN");
            }
            else if (pr == PipeStageResult::TooManyArgs)
            {
                ShellSetExit(2);
                ConsoleWriteln("SHELL: PIPE STAGE HAS NO ROOM FOR THE PIPE PATH (MAX 8 ARGS), NOT RUN");
            }
            return;
        }
    }

    // Alias expansion — runs before tokenize. If the first
    // whitespace-delimited token matches a registered alias,
    // substitute the alias's expansion and keep the remainder
    // of the line. One level of expansion; an alias that
    // references another alias is NOT recursively expanded,
    // matching bash's default (`shopt -u expand_aliases`
    // territory -- recursive is a footgun). The expansion lands
    // in `aliased` (this frame), never in the caller's buffer; a
    // line that would not fit is rejected, not truncated, so a
    // cut-off argument can never run as a different command.
    char aliased[kInputMax];
    // An alias may expand to a secret verb's line (`alias l=login a`).
    duetos::crypto::ScopeWipe wipe_aliased{aliased, sizeof(aliased)};
    {
        const AliasExpandResult ar = AliasExpandInto(line, aliased, sizeof(aliased));
        if (ar == AliasExpandResult::TooLong)
        {
            ShellSetExit(1);
            ConsoleWriteln("SHELL: ALIAS EXPANSION TOO LONG");
            return;
        }
        if (ar == AliasExpandResult::Expanded)
        {
            line = aliased;
        }
    }

    // echo / set / alias take the rest of the line as one value: they
    // tokenize up to kMaxLineTokens in their own leaf frame, so this frame
    // (one per nesting level, shell_depth.h) keeps a kMaxArgs argv.
    if (ShellFirstWordIs(line, "echo") || ShellFirstWordIs(line, "set") || ShellFirstWordIs(line, "alias"))
    {
        DispatchFreeText(line);
        return;
    }

    // Quote-aware split (shell_tokenize.h). An alias expansion can still
    // bring an open quote, hence the second refusal.
    char* argv[kMaxArgs] = {};
    const ShellTokens toks = ShellTokenize(line, argv, kMaxArgs);
    if (toks.unterminated)
    {
        ShellSetExit(2);
        ConsoleWriteln("SHELL: UNTERMINATED QUOTE, COMMAND NOT RUN");
        return;
    }
    if (toks.overflow)
    {
        // Running it with the extra tokens dropped would run a different
        // command (a cut-off pipe path, a lost flag).
        ShellSetExit(2);
        ConsoleWriteln("SHELL: TOO MANY ARGUMENTS (MAX 8), COMMAND NOT RUN");
        return;
    }
    const u32 argc = toks.argc;
    if (argc == 0)
    {
        return; // empty submission — no diagnostic, just re-prompt
    }

    // $NAME / $? substitution on this frame's buffers (Dispatch runs on
    // several tasks at once, so no shared scratch).
    char env_empty[1] = {'\0'};
    char exit_buf[16] = {'\0'};
    SubstituteShellVars(argv, argc, toks.literal_mask, env_empty, exit_buf);

    // Reset the exit-code slot before dispatch. Handlers that want
    // to report failure call ShellSetExit() in their failure path;
    // success is the implicit default. A handler may also report
    // a non-failure non-zero (rare) — `false` is the only current
    // builtin that does.
    ShellSetExit(0);

    const char* cmd = argv[0];
    TraceShellCommand(argc, argv);
    if (StrEq(cmd, "help"))
    {
        CmdHelp(argc, argv);
        return;
    }
    if (StrEq(cmd, "about"))
    {
        CmdAbout();
        return;
    }
    if (StrEq(cmd, "version"))
    {
        CmdVersion();
        return;
    }
    if (StrEq(cmd, "clear"))
    {
        CmdClear();
        return;
    }
    if (StrEq(cmd, "console"))
    {
        CmdConsole(argc, argv);
        return;
    }
    if (StrEq(cmd, "panic-test"))
    {
        CmdPanicTest(argc, argv);
        return;
    }
    if (StrEq(cmd, "uptime"))
    {
        CmdUptime();
        return;
    }
    if (StrEq(cmd, "date"))
    {
        CmdDate();
        return;
    }
    if (StrEq(cmd, "windows"))
    {
        CmdWindows();
        return;
    }
    if (StrEq(cmd, "theme"))
    {
        CmdTheme(argc, argv);
        return;
    }
    if (StrEq(cmd, "tactility"))
    {
        CmdTactility(argc, argv);
        return;
    }
    if (StrEq(cmd, "mode"))
    {
        CmdMode();
        return;
    }
    if (StrEq(cmd, "ls"))
    {
        CmdLs(argc, argv);
        return;
    }
    if (StrEq(cmd, "cat"))
    {
        CmdCat(argc, argv);
        return;
    }
    if (StrEq(cmd, "touch"))
    {
        CmdTouch(argc, argv);
        return;
    }
    if (StrEq(cmd, "rm"))
    {
        CmdRm(argc, argv);
        return;
    }
    if (StrEq(cmd, "dmesg"))
    {
        if (argc >= 2 && argv[1] != nullptr && (argv[1][0] == 'f' || argv[1][0] == 'F'))
        {
            if (!ShellRequireFsRead("DMESG"))
                return;
        }
        CmdDmesg(argc, argv);
        return;
    }
    if (StrEq(cmd, "stats"))
    {
        CmdStats();
        return;
    }
    if (StrEq(cmd, "mem"))
    {
        CmdMem();
        return;
    }
    if (StrEq(cmd, "history"))
    {
        CmdHistory();
        return;
    }
    if (StrEq(cmd, "cp"))
    {
        if (!ShellRequireFsRead("CP"))
            return;
        CmdCp(argc, argv);
        return;
    }
    if (StrEq(cmd, "mv"))
    {
        if (!ShellRequireFsRead("MV"))
            return;
        CmdMv(argc, argv);
        return;
    }
    if (StrEq(cmd, "wc"))
    {
        if (!ShellRequireFsReadForWc(argc, argv))
            return;
        CmdWc(argc, argv);
        return;
    }
    if (StrEq(cmd, "head"))
    {
        CmdHead(argc, argv);
        return;
    }
    if (StrEq(cmd, "tail"))
    {
        CmdTail(argc, argv);
        return;
    }
    if (StrEq(cmd, "unset"))
    {
        CmdUnset(argc, argv);
        return;
    }
    if (StrEq(cmd, "env"))
    {
        CmdEnv();
        return;
    }
    if (StrEq(cmd, "unalias"))
    {
        CmdUnalias(argc, argv);
        return;
    }
    if (StrEq(cmd, "sysinfo"))
    {
        CmdSysinfo();
        return;
    }
    if (StrEq(cmd, "source") || StrEq(cmd, "."))
    {
        if (!ShellRequireFsRead("SOURCE"))
            return;
        CmdSource(argc, argv);
        return;
    }
    if (StrEq(cmd, "man"))
    {
        CmdMan(argc, argv);
        return;
    }
    if (StrEq(cmd, "grep"))
    {
        CmdGrep(argc, argv);
        return;
    }
    if (StrEq(cmd, "find"))
    {
        CmdFind(argc, argv);
        return;
    }
    if (StrEq(cmd, "sort"))
    {
        CmdSort(argc, argv);
        return;
    }
    if (StrEq(cmd, "uniq"))
    {
        CmdUniq(argc, argv);
        return;
    }
    if (StrEq(cmd, "time"))
    {
        CmdTime(argc, argv);
        return;
    }
    if (StrEq(cmd, "which"))
    {
        CmdWhich(argc, argv);
        return;
    }
    if (StrEq(cmd, "seq"))
    {
        CmdSeq(argc, argv);
        return;
    }
    if (StrEq(cmd, "cpuid"))
    {
        CmdCpuid(argc, argv);
        return;
    }
    if (StrEq(cmd, "cr"))
    {
        if (!RequireAdmin("CR"))
            return;
        CmdCr();
        return;
    }
    if (StrEq(cmd, "rflags"))
    {
        if (!RequireAdmin("RFLAGS"))
            return;
        CmdRflags();
        return;
    }
    if (StrEq(cmd, "tsc"))
    {
        CmdTsc();
        return;
    }
    if (StrEq(cmd, "hpet"))
    {
        CmdHpet();
        return;
    }
    if (StrEq(cmd, "ticks"))
    {
        CmdTicks();
        return;
    }
    if (StrEq(cmd, "msr"))
    {
        if (!RequireAdmin("MSR"))
            return;
        CmdMsr(argc, argv);
        return;
    }
    // DANGER ZONE: raw register / port / physical-memory pokes.
    // Admin-gated here; each also demands a literal FORCE token
    // inside the handler before it touches hardware.
    if (StrEq(cmd, "wrmsr"))
    {
        if (!RequireAdmin("WRMSR"))
            return;
        CmdWrmsr(argc, argv);
        return;
    }
    if (StrEq(cmd, "io"))
    {
        if (!RequireAdmin("IO"))
            return;
        CmdIo(argc, argv);
        return;
    }
    if (StrEq(cmd, "peek"))
    {
        if (!RequireAdmin("PEEK"))
            return;
        CmdPeek(argc, argv);
        return;
    }
    if (StrEq(cmd, "poke"))
    {
        if (!RequireAdmin("POKE"))
            return;
        CmdPoke(argc, argv);
        return;
    }
    if (StrEq(cmd, "lapic"))
    {
        if (!RequireAdmin("LAPIC"))
            return;
        CmdLapic();
        return;
    }
    if (StrEq(cmd, "smp"))
    {
        CmdSmp();
        return;
    }
    if (StrEq(cmd, "lspci"))
    {
        CmdLspci();
        return;
    }
    if (StrEq(cmd, "heap"))
    {
        if (!RequireAdmin("HEAP"))
            return;
        CmdHeap(argc, argv);
        return;
    }
    if (StrEq(cmd, "leakcheck"))
    {
        if (!RequireAdmin("LEAKCHECK"))
            return;
        CmdLeakCheck(argc, argv);
        return;
    }
    if (StrEq(cmd, "paging"))
    {
        if (!RequireAdmin("PAGING"))
            return;
        CmdPaging();
        return;
    }
    if (StrEq(cmd, "vtop"))
    {
        // Leaking kernel virtual->physical layout + PTE flags is a
        // KASLR / side-channel oracle; gate behind admin like flushtlb.
        if (!RequireAdmin("VTOP"))
            return;
        CmdVtop(argc, argv);
        return;
    }
    if (StrEq(cmd, "fb"))
    {
        if (!RequireAdmin("FB"))
            return;
        CmdFb();
        return;
    }
    if (StrEq(cmd, "kbdstats"))
    {
        CmdKbdStats();
        return;
    }
    if (StrEq(cmd, "mousestats"))
    {
        CmdMouseStats();
        return;
    }
    if (StrEq(cmd, "smbios"))
    {
        CmdSmbios();
        return;
    }
    if (StrEq(cmd, "power") || StrEq(cmd, "battery"))
    {
        CmdPower();
        return;
    }
    if (StrEq(cmd, "brightness"))
    {
        CmdBrightness(argc, argv);
        return;
    }
    if (StrEq(cmd, "hwmon"))
    {
        CmdHwmon();
        return;
    }
    if (StrEq(cmd, "thermal") || StrEq(cmd, "temp"))
    {
        CmdThermal();
        return;
    }
    if (StrEq(cmd, "cpufreq"))
    {
        // The read arm is ungated, symmetric with the rest of the
        // sensor surface. The `set` arm takes kCapPowerTune INSIDE
        // CmdCpuFreq, so that showing the window costs nothing while
        // driving the hardware still needs the cap plus a
        // `cpufreq=tune` boot.
        CmdCpuFreq(argc, argv);
        return;
    }
    if (StrEq(cmd, "hw") || StrEq(cmd, "hardware"))
    {
        if (!RequireAdmin("HW"))
            return;
        CmdHw(argc, argv);
        return;
    }
    if (StrEq(cmd, "gpu") || StrEq(cmd, "lsgpu"))
    {
        if (!RequireAdmin("GPU"))
            return;
        CmdGpu();
        return;
    }
    if (StrEq(cmd, "gfx"))
    {
        // Read-only frame counters carry no address or pixel content;
        // ungated like the cpufreq read arm. COM1 is never an admin line
        // (ShellLineIsAdmin) and the gfx-clean smoke reads these from COM1.
        if (argc >= 2 && StrEq(argv[1], "stats"))
        {
            CmdGfxStats();
            return;
        }
        // Also ungated for the smoke's sake: bounded, refused at the login gate,
        // and it prints the same counters (see GfxRecompose).
        if (argc >= 2 && StrEq(argv[1], "recompose"))
        {
            CmdGfx(argc, argv);
            return;
        }
        if (!RequireAdmin("GFX"))
            return;
        CmdGfx(argc, argv);
        return;
    }
    if (StrEq(cmd, "vbe"))
    {
        if (!RequireAdmin("VBE"))
            return;
        CmdVbe(argc, argv);
        return;
    }
    if (StrEq(cmd, "dpms"))
    {
        if (!RequireAdmin("DPMS"))
            return;
        CmdDpms(argc, argv);
        return;
    }
    if (StrEq(cmd, "monitor"))
    {
        if (!RequireAdmin("MONITOR"))
            return;
        CmdMonitor(argc, argv);
        return;
    }
    if (StrEq(cmd, "fbdump"))
    {
        if (!RequireAdmin("FBDUMP"))
            return;
        CmdFbdump(argc, argv);
        return;
    }
    if (StrEq(cmd, "ping"))
    {
        CmdPing(argc, argv);
        return;
    }
    if (StrEq(cmd, "nslookup"))
    {
        CmdNslookup(argc, argv);
        return;
    }
    if (StrEq(cmd, "ntp"))
    {
        CmdNtp(argc, argv);
        return;
    }
    if (StrEq(cmd, "http"))
    {
        CmdHttp(argc, argv);
        return;
    }
    if (StrEq(cmd, "drshd"))
    {
        CmdDrshd(argc, argv);
        return;
    }
    if (StrEq(cmd, "svc"))
    {
        CmdSvc(argc, argv);
        return;
    }
    if (StrEq(cmd, "nic") || StrEq(cmd, "lsnic") || StrEq(cmd, "ip"))
    {
        CmdNic();
        return;
    }
    if (StrEq(cmd, "arp"))
    {
        CmdArp();
        return;
    }
    if (StrEq(cmd, "ipv4"))
    {
        CmdIpv4();
        return;
    }
    if (StrEq(cmd, "ipv6") || StrEq(cmd, "ndp"))
    {
        CmdIpv6(argc, argv);
        return;
    }
    if (StrEq(cmd, "nfs"))
    {
        CmdNetNfs(argc, argv);
        return;
    }
    if (StrEq(cmd, "print") || StrEq(cmd, "spooler"))
    {
        CmdNetPrint(argc, argv);
        return;
    }
    if (StrEq(cmd, "pkg"))
    {
        CmdPkg(argc, argv);
        return;
    }
    if (StrEq(cmd, "wg"))
    {
        CmdWg(argc, argv);
        return;
    }
    if (StrEq(cmd, "rdp"))
    {
        CmdRdp(argc, argv);
        return;
    }
    if (StrEq(cmd, "resolver"))
    {
        CmdResolver(argc, argv);
        return;
    }
    if (StrEq(cmd, "ifconfig") || StrEq(cmd, "netinfo"))
    {
        CmdIfconfig();
        return;
    }
    if (StrEq(cmd, "dhcp"))
    {
        // `dhcp renew` / `dhcp request` / `dhcp start` send DISCOVER
        // and reconfigure the system's IP. Read-only `dhcp` (status)
        // is inside CmdDhcp; the verbs that mutate state are gated
        // here so an unprivileged shell-redirect can't reroute the
        // box onto a hostile gateway.
        if (!RequireAdmin("DHCP"))
            return;
        CmdDhcp(argc, argv);
        return;
    }
    if (StrEq(cmd, "route"))
    {
        CmdRoute(argc, argv);
        return;
    }
    if (StrEq(cmd, "netscan"))
    {
        CmdNetscan();
        return;
    }
    if (StrEq(cmd, "wifi"))
    {
        // `wifi connect/disconnect/activate` mutates wireless
        // association — same threat class as DHCP renew.
        if (!RequireAdmin("WIFI"))
            return;
        CmdWifi(argc, argv);
        return;
    }
    if (StrEq(cmd, "firewall"))
    {
        // Firewall rules + default policy are kernel-enforced packet
        // filtering. Unprivileged mutation lets an attacker disable
        // filtering or steer traffic; gate the whole verb. kCapNetAdmin
        // is the netop role's signature cap — a non-admin netop can
        // `elevate NetAdmin` and run firewall without being root.
        if (!RequireCap(::duetos::core::kCapNetAdmin, "FIREWALL"))
            return;
        CmdFirewall(argc, argv);
        return;
    }
    if (StrEq(cmd, "fwpolicy"))
    {
        // Firmware-source policy decides whether the kernel will
        // load open-source vs vendor-signed firmware blobs. Switching
        // it without admin is a code-signing bypass. kCapNetAdmin —
        // the cap netop holds — gates this alongside firewall.
        if (!RequireCap(::duetos::core::kCapNetAdmin, "FWPOLICY"))
            return;
        CmdFwPolicy(argc, argv);
        return;
    }
    if (StrEq(cmd, "fwtrace"))
    {
        CmdFwTrace(argc, argv);
        return;
    }
    if (StrEq(cmd, "crtrace"))
    {
        if (!RequireAdmin("CRTRACE"))
            return;
        CmdCrTrace(argc, argv);
        return;
    }
    if (StrEq(cmd, "crprobe"))
    {
        if (!RequireAdmin("CRPROBE"))
            return;
        ConsoleWriteln("CRPROBE: firing wifi + fw-loader trace dispatch points");
        duetos::core::CrProbeRun();
        ConsoleWriteln("CRPROBE: done — try `crtrace show 32`");
        return;
    }
    if (StrEq(cmd, "net"))
    {
        // `net up` runs DhcpStart on iface 0 and rebinds the IP. Same
        // mutation surface as `dhcp renew` — gate it. Read-only `net`
        // subverbs (status / show) live inside CmdNet; an admin still
        // sees those once they're past this gate.
        if (!RequireAdmin("NET"))
            return;
        CmdNet(argc, argv);
        return;
    }
    if (StrEq(cmd, "bt") || StrEq(cmd, "bluetooth"))
    {
        CmdBt(argc, argv);
        return;
    }
    if (StrEq(cmd, "hdajacks"))
    {
        CmdHdaJacks();
        return;
    }
    if (StrEq(cmd, "mei") || StrEq(cmd, "heci"))
    {
        CmdMei();
        return;
    }
    if (StrEq(cmd, "mepsp") || StrEq(cmd, "vpro") || StrEq(cmd, "amt"))
    {
        CmdMePsp();
        return;
    }
    if (StrEq(cmd, "npu") || StrEq(cmd, "ml"))
    {
        CmdNpu();
        return;
    }
    if (StrEq(cmd, "autonomic") || StrEq(cmd, "auto"))
    {
        // Read-only status/mode/shields/weights/proposals queries stay
        // accessible; mutating verbs (mode <arg>, shields <arg>, weights reset)
        // enforce RequireAdmin inside CmdAutonomic.
        CmdAutonomic(argc, argv);
        return;
    }
    if (StrEq(cmd, "usbnet"))
    {
        CmdUsbNet(argc, argv);
        return;
    }
    if (StrEq(cmd, "health") || StrEq(cmd, "checkup"))
    {
        CmdHealth(argc, argv);
        return;
    }
    if (StrEq(cmd, "uuid") || StrEq(cmd, "uuidgen"))
    {
        CmdUuid(argc, argv);
        return;
    }
    if (StrEq(cmd, "attacksim") || StrEq(cmd, "redteam"))
    {
        if (!RequireAdmin("ATTACKSIM"))
            return;
        CmdAttackSim();
        return;
    }
    if (StrEq(cmd, "memdump"))
    {
        if (!RequireAdmin("MEMDUMP"))
            return;
        CmdMemDump(argc, argv);
        return;
    }
    if (StrEq(cmd, "bp") || StrEq(cmd, "breakpoint"))
    {
        if (!RequireAdmin("BP"))
            return;
        CmdBp(argc, argv);
        return;
    }
    if (StrEq(cmd, "dbg"))
    {
        if (!RequireAdmin("DBG"))
            return;
        CmdDbg(argc, argv);
        return;
    }
    if (StrEq(cmd, "probe"))
    {
        if (!RequireAdmin("PROBE"))
            return;
        CmdProbe(argc, argv);
        return;
    }
    if (StrEq(cmd, "dfix"))
    {
        // Read-only operations on the fix journal don't need admin
        // (they expose what the kernel has already chosen to make
        // visible). mark-done changes journal state but only flips
        // a per-record audited bit — no privilege escalation. Keep
        // it consistent with `probe list` (no admin required) for
        // the read paths and mark the write path symmetric.
        CmdDfix(argc, argv);
        return;
    }
    if (StrEq(cmd, "kpath"))
    {
        // Same exposure model as `dfix` — the ledger reflects what
        // the kernel has already exposed via the boot log. Flush
        // just rewrites a TSV the smoke completion path already
        // emits, so no admin gate on it either.
        CmdKpath(argc, argv);
        return;
    }
    if (StrEq(cmd, "dintro"))
    {
        // Same exposure model as `dfix` — the introspect snapshot
        // is derived from the journal the kernel has already chosen
        // to make visible, plus the prior boot's KERNEL.F0 file
        // which is FS-readable by anything with kCapFsRead anyway.
        CmdDintro(argc, argv);
        return;
    }
    if (StrEq(cmd, "selfthink"))
    {
        // Cross-subsystem self-portrait + causal-chain ring. Pure
        // read paths over counters every other observability
        // command already exposes (resmon / ps / health / dfix /
        // dintro / probe). No cap gate — symmetric with the rest
        // of the read surface.
        CmdSelfthink(argc, argv);
        return;
    }
    if (StrEq(cmd, "fault-inject"))
    {
        // Deliberate panic / kernel #PF / slab OOM trigger. Gated on
        // kCapDiag because two of the three classes halt the box —
        // a sandboxed shell session must not reach this. The kernel
        // shell pseudo-process gets kCapDiag via the broker's elevate
        // flow against the root role.
        if (!RequireCap(::duetos::core::kCapDiag, "FAULT-INJECT"))
            return;
        CmdFaultInject(argc, argv);
        return;
    }
    if (StrEq(cmd, "instr"))
    {
        // Disassembles arbitrary kernel memory. Same threat class
        // as memdump / read — gate to admin so an unprivileged
        // shell-redirect can't dump kernel code or peek at secrets
        // by walking instruction byte streams.
        if (!RequireAdmin("INSTR"))
            return;
        CmdInstr(argc, argv);
        return;
    }
    if (StrEq(cmd, "addr2sym"))
    {
        // Reverse-symbol-lookup exposes KASLR layout / kernel
        // function bases. Gate to admin so an unprivileged probe
        // can't enumerate the kernel symbol map.
        if (!RequireAdmin("ADDR2SYM"))
            return;
        CmdAddr2Sym(argc, argv);
        return;
    }
    if (StrEq(cmd, "inspect"))
    {
        if (!RequireAdmin("INSPECT"))
            return;
        CmdInspect(argc, argv);
        return;
    }
    if (StrEq(cmd, "dumpstate"))
    {
        if (!RequireAdmin("DUMPSTATE"))
            return;
        CmdDumpState();
        return;
    }
    if (StrEq(cmd, "logcolor"))
    {
        CmdLogcolor(argc, argv);
        return;
    }
    if (StrEq(cmd, "logclock"))
    {
        CmdLogclock(argc, argv);
        return;
    }
    if (StrEq(cmd, "loglevel"))
    {
        // Non-admins would be able to silence forensic logs
        // (raise threshold to Error) while mounting further
        // attacks. Admin-only keeps klog evidence intact.
        if (!RequireAdmin("LOGLEVEL"))
            return;
        CmdLoglevel(argc, argv);
        return;
    }
    if (StrEq(cmd, "logarea"))
    {
        // Same threat model as `loglevel` — disabling whole log
        // areas could silence intrusion-detection traces, so
        // gate the toggle to admin too. The READ form (no argv)
        // is harmless but stays gated for symmetry.
        if (!RequireAdmin("LOGAREA"))
            return;
        CmdLogarea(argc, argv);
        return;
    }
    if (StrEq(cmd, "tracer"))
    {
        // Event trace records carry syscall args, CR2 fault addresses, and
        // mutex pointers, and `tracer reset` wipes forensic evidence.
        if (!RequireAdmin("TRACER"))
            return;
        CmdTracer(argc, argv);
        return;
    }
    if (StrEq(cmd, "perf"))
    {
        // Sample dumps disclose kernel RIPs, resolved symbols, caller stacks,
        // CPU IDs, and PIDs (KASLR / memory-layout info leak).
        if (!RequireAdmin("PERF"))
            return;
        CmdPerf(argc, argv);
        return;
    }
    if (StrEq(cmd, "cpufeatures"))
    {
        CmdCpuFeatures();
        return;
    }
    if (StrEq(cmd, "domain"))
    {
        // Restarting a fault domain teardown+init may free
        // resources held by another task; gate to admin.
        if (!RequireAdmin("DOMAIN"))
            return;
        // Once-per-boot deprecation warning. The aliasing
        // remains until a future slice removes the verb.
        ::duetos::arch::SerialWrite(
            "[shell] `domain` is deprecated — use `module` (status/start/stop/restart/dump/dumps)\n");
        CmdDomain(argc, argv);
        return;
    }
    if (StrEq(cmd, "module"))
    {
        // Lifecycle (start/stop/restart) can free resources held
        // by other tasks and dumps go to COM1; gate to admin to
        // match `domain`.
        if (!RequireAdmin("MODULE"))
            return;
        CmdModule(argc, argv);
        return;
    }
    if (StrEq(cmd, "lockdep"))
    {
        // `lockdep panic on|off` — flip the inversion-promote-to-
        // panic knob (plan D1-followup). Read state via `inspect
        // lockdep`. Admin-gated: an unprivileged caller flipping
        // panic ON could weaponise a known existing inversion to
        // crash the box.
        if (!RequireAdmin("LOCKDEP"))
            return;
        if (argc >= 2 && StrEq(argv[1], "panic"))
        {
            CmdLockdepPanic(argc, argv);
            return;
        }
        ConsoleWriteln("LOCKDEP: USAGE: LOCKDEP PANIC ON|OFF");
        return;
    }
    if (StrEq(cmd, "cap-audit"))
    {
        // `cap-audit mode <off|sample|full>` — flip the runtime
        // verbosity for the cap-gate audit hook. Admin-gated for
        // the same reason loglevel is: a non-admin flipping the
        // mode to Off would silence forensic evidence while
        // mounting further attacks.
        if (!RequireAdmin("CAP-AUDIT"))
            return;
        if (argc >= 2 && StrEq(argv[1], "mode"))
        {
            CmdCapAuditMode(argc, argv);
            return;
        }
        ConsoleWriteln("CAP-AUDIT: USAGE: CAP-AUDIT MODE OFF|SAMPLE|FULL");
        return;
    }
    if (StrEq(cmd, "kdbg"))
    {
        // Same threat model as `loglevel` — KDBG channels can
        // surface per-syscall arg dumps and dir-walker traces,
        // useful for forensics. Gating to admin keeps malicious
        // ring-3 from quietly disabling diagnostic streams.
        if (!RequireAdmin("KDBG"))
            return;
        CmdKdbg(argc, argv);
        return;
    }
    if (StrEq(cmd, "getenv"))
    {
        CmdGetenv(argc, argv);
        return;
    }
    if (StrEq(cmd, "yield"))
    {
        CmdYield();
        return;
    }
    if (StrEq(cmd, "uname"))
    {
        CmdUname(argc, argv);
        return;
    }
    if (StrEq(cmd, "whoami"))
    {
        CmdWhoami();
        return;
    }
    if (StrEq(cmd, "users") || StrEq(cmd, "who"))
    {
        CmdUsers();
        return;
    }
    if (StrEq(cmd, "useradd"))
    {
        CmdUseradd(argc, argv);
        return;
    }
    if (StrEq(cmd, "userdel"))
    {
        CmdUserdel(argc, argv);
        return;
    }
    if (StrEq(cmd, "unlock"))
    {
        CmdUnlock(argc, argv);
        return;
    }
    if (StrEq(cmd, "passwd"))
    {
        CmdPasswd(argc, argv);
        return;
    }
    if (StrEq(cmd, "logout"))
    {
        CmdLogout();
        return;
    }
    if (StrEq(cmd, "su"))
    {
        CmdSu(argc, argv);
        return;
    }
    if (StrEq(cmd, "elevate"))
    {
        CmdElevate(argc, argv);
        return;
    }
    if (StrEq(cmd, "roles"))
    {
        CmdRoles(argc, argv);
        return;
    }
    if (StrEq(cmd, "roleadd"))
    {
        CmdRoleAdd(argc, argv);
        return;
    }
    if (StrEq(cmd, "roledel"))
    {
        CmdRoleDel(argc, argv);
        return;
    }
    if (StrEq(cmd, "elevations"))
    {
        CmdElevations();
        return;
    }
    if (StrEq(cmd, "login"))
    {
        CmdLoginCmd(argc, argv);
        return;
    }
    if (StrEq(cmd, "idlelock"))
    {
        CmdIdleLock(argc, argv);
        return;
    }
    if (StrEq(cmd, "hostname"))
    {
        CmdHostname();
        return;
    }
    if (StrEq(cmd, "pwd"))
    {
        CmdPwd();
        return;
    }
    if (StrEq(cmd, "true"))
    {
        CmdTrue();
        return;
    }
    if (StrEq(cmd, "false"))
    {
        CmdFalse();
        return;
    }
    if (StrEq(cmd, "mount"))
    {
        if (!RequireAdmin("MOUNT"))
            return;
        if (argc > 1)
            CmdMountAttach(argc, argv);
        else
            CmdMount();
        return;
    }
    if (StrEq(cmd, "quota"))
    {
        CmdQuota(argc, argv);
        return;
    }
    if (StrEq(cmd, "lsmod"))
    {
        CmdLsmod();
        return;
    }
    if (StrEq(cmd, "lsblk"))
    {
        CmdLsblk();
        return;
    }
    if (StrEq(cmd, "lsgpt"))
    {
        CmdLsgpt();
        return;
    }
    if (StrEq(cmd, "mkfs"))
    {
        CmdMkfs(argc, argv);
        return;
    }
    if (StrEq(cmd, "fstrim"))
    {
        CmdFstrim(argc, argv);
        return;
    }
    if (StrEq(cmd, "mkfs.duetfs"))
    {
        CmdMkfsDuetfs(argc, argv);
        return;
    }
    if (StrEq(cmd, "install"))
    {
        CmdInstall(argc, argv);
        return;
    }
    if (StrEq(cmd, "lastdump"))
    {
        CmdLastdump();
        return;
    }
    if (StrEq(cmd, "metrics"))
    {
        CmdMetrics();
        return;
    }
    if (StrEq(cmd, "trace"))
    {
        if (!RequireAdmin("TRACE"))
            return;
        CmdTrace(argc, argv);
        return;
    }
    if (StrEq(cmd, "read"))
    {
        // Raw block-device read: returns arbitrary sectors from
        // NVMe / AHCI / xHCI MSC. Readable bytes may include
        // filesystem metadata or another user's data, so gate
        // on admin.
        if (!RequireAdmin("READ"))
            return;
        CmdRead(argc, argv);
        return;
    }
    if (StrEq(cmd, "guard"))
    {
        CmdGuard(argc, argv);
        return;
    }
    if (StrEq(cmd, "secevents") || StrEq(cmd, "events"))
    {
        CmdSecEvents(argc, argv);
        return;
    }
    if (StrEq(cmd, "policy"))
    {
        CmdPolicy(argc, argv);
        return;
    }
    if (StrEq(cmd, "purple") || StrEq(cmd, "purpleteam"))
    {
        CmdPurple();
        return;
    }
    if (StrEq(cmd, "exploit-selftest"))
    {
        if (!RequireAdmin("EXPLOIT-SELFTEST"))
            return;
        CmdExploitSelftest();
        return;
    }
    if (StrEq(cmd, "top"))
    {
        CmdTop();
        return;
    }
    if (StrEq(cmd, "resmon"))
    {
        CmdResmon();
        return;
    }
    if (StrEq(cmd, "fatls"))
    {
        CmdFatls(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatcat"))
    {
        CmdFatcat(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatwrite"))
    {
        if (!RequireAdmin("FATWRITE"))
            return;
        CmdFatwrite(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatappend"))
    {
        if (!RequireAdmin("FATAPPEND"))
            return;
        CmdFatappend(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatnew"))
    {
        if (!RequireAdmin("FATNEW"))
            return;
        CmdFatnew(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatrm"))
    {
        if (!RequireAdmin("FATRM"))
            return;
        CmdFatrm(argc, argv);
        return;
    }
    if (StrEq(cmd, "fattrunc"))
    {
        if (!RequireAdmin("FATTRUNC"))
            return;
        CmdFattrunc(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatmkdir"))
    {
        if (!RequireAdmin("FATMKDIR"))
            return;
        CmdFatmkdir(argc, argv);
        return;
    }
    if (StrEq(cmd, "fatrmdir"))
    {
        if (!RequireAdmin("FATRMDIR"))
            return;
        CmdFatrmdir(argc, argv);
        return;
    }
    if (StrEq(cmd, "slotinfo"))
    {
        CmdSlotinfo();
        return;
    }
    if (StrEq(cmd, "bootslot"))
    {
        // bootslot's internal RequireAdmin gate sits per-subcommand
        // so `bootslot` with no args (or with `--help` if added)
        // can print usage without forcing a login. The state-
        // changing subcommands gate themselves.
        CmdBootslot(argc, argv);
        return;
    }
    if (StrEq(cmd, "update"))
    {
        // `update status` is read-only; mutating / selftest subcommands
        // enforce RequireAdmin inside CmdUpdate.
        CmdUpdate(argc, argv);
        return;
    }
    if (StrEq(cmd, "tpm"))
    {
        // RequireAdmin + local-console check live inside CmdTpm.
        CmdTpm(argc, argv);
        return;
    }
    if (StrEq(cmd, "translate"))
    {
        CmdTranslate();
        return;
    }
    if (StrEq(cmd, "linuxexec"))
    {
        // Spawns an ELF as a ring-3 task with arbitrary code.
        // Untrusted users must not be able to start new processes
        // from arbitrary bytes.
        if (!RequireAdmin("LINUXEXEC"))
            return;
        CmdLinuxexec(argc, argv);
        return;
    }
    if (StrEq(cmd, "peexec"))
    {
        // Spawns a Windows PE/.exe from FAT32 as a ring-3 Win32
        // process. Same arbitrary-code concern as LINUXEXEC.
        if (!RequireAdmin("PEEXEC"))
            return;
        CmdPeexec(argc, argv);
        return;
    }
    if (StrEq(cmd, "free"))
    {
        CmdFree();
        return;
    }
    if (StrEq(cmd, "ps"))
    {
        CmdPs();
        return;
    }
    if (StrEq(cmd, "spawn"))
    {
        if (!RequireAdmin("SPAWN"))
            return;
        CmdSpawn(argc, argv);
        return;
    }
    if (StrEq(cmd, "kill") || StrEq(cmd, "terminate"))
    {
        if (!RequireAdmin("KILL"))
            return;
        CmdKill(argc, argv);
        return;
    }
    if (StrEq(cmd, "suspend"))
    {
        // Parking an arbitrary task indefinitely is a denial-of-
        // service primitive against another principal's threads.
        if (!RequireAdmin("SUSPEND"))
            return;
        CmdSuspend(argc, argv);
        return;
    }
    if (StrEq(cmd, "resume"))
    {
        if (!RequireAdmin("RESUME"))
            return;
        CmdResume(argc, argv);
        return;
    }
    if (StrEq(cmd, "affinity"))
    {
        // Pinning another task's wake onto a chosen CPU is a
        // scheduling-side influence a logged-in guest shouldn't have.
        if (!RequireAdmin("AFFINITY"))
            return;
        CmdAffinity(argc, argv);
        return;
    }
    if (StrEq(cmd, "readelf"))
    {
        if (!ShellRequireFsRead("READELF"))
            return;
        CmdReadelf(argc, argv);
        return;
    }
    if (StrEq(cmd, "exec"))
    {
        if (!RequireAdmin("EXEC"))
            return;
        CmdExec(argc, argv);
        return;
    }
    if (StrEq(cmd, "unzip"))
    {
        if (!RequireAdmin("UNZIP"))
            return;
        CmdUnzip(argc, argv);
        return;
    }
    if (StrEq(cmd, "wget") || StrEq(cmd, "curl"))
    {
        // Same handler for both — `curl` is a Unix-friendly
        // alias. Caps gate (kCapNet implicit) is enforced by
        // the central SyscallGate when SocketSendStream et al
        // are eventually called; the shell-side RequireAdmin
        // is the operator-facing gate.
        if (!RequireAdmin("WGET"))
            return;
        CmdWget(argc, argv);
        return;
    }
    if (StrEq(cmd, "sha256sum") || StrEq(cmd, "shasum"))
    {
        // Read-only; streams a file of any size from any mount.
        if (!ShellRequireFsReadForSinglePath("SHA256SUM", argc, argv, 1u))
            return;
        CmdSha256Sum(argc, argv);
        return;
    }
    if (StrEq(cmd, "base64"))
    {
        if (!ShellBase64Authorize(argc, argv))
            return;
        CmdBase64(argc, argv);
        return;
    }
    if (StrEq(cmd, "xxd"))
    {
        if (!ShellRequireFsReadForSinglePath("XXD", argc, argv, 1u))
            return;
        CmdXxd(argc, argv);
        return;
    }
    if (StrEq(cmd, "tr"))
    {
        if (!ShellRequireFsReadForSinglePath("TR", argc, argv, 3u))
            return;
        CmdTr(argc, argv);
        return;
    }
    if (StrEq(cmd, "dd"))
    {
        CmdDd(argc, argv);
        return;
    }
    if (StrEq(cmd, "crc32"))
    {
        if (!ShellRequireFsReadForSinglePath("CRC32", argc, argv, 1u))
            return;
        CmdCrc32(argc, argv);
        return;
    }
    if (StrEq(cmd, "cmp"))
    {
        if (!ShellRequireFsRead("CMP"))
            return;
        CmdCmp(argc, argv);
        return;
    }
    if (StrEq(cmd, "tee"))
    {
        CmdTee(argc, argv);
        return;
    }
    if (StrEq(cmd, "pe-triage"))
    {
        CmdPeTriage(argc, argv);
        return;
    }
    if (StrEq(cmd, "live-update"))
    {
        if (!RequireAdmin("LIVE-UPDATE"))
            return;
        CmdLiveUpdate(argc, argv);
        return;
    }
    if (StrEq(cmd, "checkpoint"))
    {
        CmdCheckpoint(argc, argv);
        return;
    }
    if (StrEq(cmd, "livepatch"))
    {
        CmdLivepatch(argc, argv);
        return;
    }
    if (StrEq(cmd, "caplog"))
    {
        CmdCaplog(argc, argv);
        return;
    }
    if (StrEq(cmd, "hexdump"))
    {
        if (!ShellRequireFsReadForSinglePath("HEXDUMP", argc, argv, 1u))
            return;
        CmdHexdump(argc, argv);
        return;
    }
    if (StrEq(cmd, "stat"))
    {
        if (!ShellRequireFsRead("STAT"))
            return;
        CmdStat(argc, argv);
        return;
    }
    if (StrEq(cmd, "basename"))
    {
        CmdBasename(argc, argv);
        return;
    }
    if (StrEq(cmd, "dirname"))
    {
        CmdDirname(argc, argv);
        return;
    }
    if (StrEq(cmd, "cal"))
    {
        CmdCal();
        return;
    }
    if (StrEq(cmd, "sleep"))
    {
        CmdSleep(argc, argv);
        return;
    }
    if (StrEq(cmd, "reset"))
    {
        CmdReset();
        return;
    }
    if (StrEq(cmd, "tac"))
    {
        if (!ShellRequireFsReadForSinglePath("TAC", argc, argv, 1u))
            return;
        CmdTac(argc, argv);
        return;
    }
    if (StrEq(cmd, "nl"))
    {
        if (!ShellRequireFsReadForSinglePath("NL", argc, argv, 1u))
            return;
        CmdNl(argc, argv);
        return;
    }
    if (StrEq(cmd, "rev"))
    {
        if (!ShellRequireFsReadForSinglePath("REV", argc, argv, 1u))
            return;
        CmdRev(argc, argv);
        return;
    }
    if (StrEq(cmd, "expr"))
    {
        CmdExpr(argc, argv);
        return;
    }
    if (StrEq(cmd, "color"))
    {
        CmdColor(argc, argv);
        return;
    }
    if (StrEq(cmd, "rand"))
    {
        CmdRand(argc, argv);
        return;
    }
    if (StrEq(cmd, "flushtlb") || StrEq(cmd, "flush-tlb"))
    {
        // Forcing a global TLB flush on every CPU is a real
        // performance hit + occasional side-channel probe; not
        // something a logged-in guest should control.
        if (!RequireAdmin("FLUSHTLB"))
            return;
        CmdFlushTlb();
        return;
    }
    if (StrEq(cmd, "checksum"))
    {
        if (!ShellRequireFsReadForSinglePath("CHECKSUM", argc, argv, 1u))
            return;
        CmdChecksum(argc, argv);
        return;
    }
    if (StrEq(cmd, "repeat"))
    {
        CmdRepeat(argc, argv);
        return;
    }
    if (StrEq(cmd, "reboot"))
    {
        if (!RequirePowerRight("REBOOT"))
            return;
        CmdRebootNow();
        // unreachable
    }
    if (StrEq(cmd, "halt"))
    {
        if (!RequireAdmin("HALT"))
            return;
        CmdHaltNow();
        // unreachable
    }
    if (StrEq(cmd, "shutdown") || StrEq(cmd, "poweroff"))
    {
        if (!RequirePowerRight("SHUTDOWN"))
            return;
        CmdShutdownNow();
        // unreachable
    }
    if (StrEq(cmd, "beep"))
    {
        CmdBeep(argc, argv);
        return;
    }
    if (StrEq(cmd, "narrator"))
    {
        CmdNarrator(argc, argv);
        return;
    }
    if (StrEq(cmd, "mkdir"))
    {
        CmdMkdir(argc, argv);
        return;
    }
    if (StrEq(cmd, "rmdir"))
    {
        CmdRmdir(argc, argv);
        return;
    }
    if (StrEq(cmd, "truncate"))
    {
        CmdTruncate(argc, argv);
        return;
    }
    if (StrEq(cmd, "realpath"))
    {
        CmdRealpath(argc, argv);
        return;
    }
    if (StrEq(cmd, "id"))
    {
        CmdId();
        return;
    }
    if (StrEq(cmd, "groups"))
    {
        CmdGroups();
        return;
    }
    if (StrEq(cmd, "nproc"))
    {
        CmdNproc();
        return;
    }
    if (StrEq(cmd, "arch"))
    {
        CmdArch();
        return;
    }
    if (StrEq(cmd, "tty"))
    {
        CmdTty();
        return;
    }
    if (StrEq(cmd, "type"))
    {
        CmdType(argc, argv);
        return;
    }
    if (StrEq(cmd, "printenv"))
    {
        CmdPrintenv(argc, argv);
        return;
    }
    if (StrEq(cmd, "df"))
    {
        CmdDf();
        return;
    }
    if (StrEq(cmd, "du"))
    {
        if (!ShellRequireFsRead("DU"))
            return;
        CmdDu(argc, argv);
        return;
    }
    if (StrEq(cmd, "loadavg"))
    {
        CmdLoadavg();
        return;
    }
    if (StrEq(cmd, "clearhist"))
    {
        CmdClearhist();
        return;
    }
    if (StrEq(cmd, "pause"))
    {
        CmdPause();
        return;
    }
    if (StrEq(cmd, "yes"))
    {
        CmdYes(argc, argv);
        return;
    }
    if (StrEq(cmd, "sync"))
    {
        CmdSync();
        return;
    }
    if (StrEq(cmd, "port"))
    {
        // Raw I/O port write can mask the PIC, kick the keyboard
        // controller into a reset, or scribble CMOS shutdown bytes.
        // Reads aren't free either (some controllers latch state on
        // read). Gate the whole verb to admin.
        if (!RequireAdmin("PORT"))
            return;
        CmdPort(argc, argv);
        return;
    }
    if (StrEq(cmd, "assert"))
    {
        CmdAssert(argc, argv);
        return;
    }
    if (StrEq(cmd, "watch"))
    {
        CmdWatch(argc, argv);
        return;
    }
    if (StrEq(cmd, "script"))
    {
        CmdScript(argc, argv);
        return;
    }
    if (StrEq(cmd, "exit"))
    {
        CmdExit(argc, argv);
        return;
    }
    if (StrEq(cmd, "loadtest") || StrEq(cmd, "stress"))
    {
        CmdLoadTest(argc, argv);
        return;
    }
    if (StrEq(cmd, "bench"))
    {
        CmdBench(argc, argv);
        return;
    }
    ShellSetExit(127);
    ConsoleWrite("COMMAND NOT FOUND: ");
    ConsoleWriteln(cmd);
    if (const ShellHelpGroupInfo* group = ShellHelpGroupFind(cmd); group != nullptr)
    {
        // `help` lists groups by name, so people type the name on its own.
        ConsoleWrite("THAT IS A HELP GROUP. TYPE: help ");
        ConsoleWriteln(group->name);
        return;
    }
    ConsoleWriteln("TYPE HELP FOR A LIST OF COMMANDS.");
}

} // namespace duetos::core::shell::internal
