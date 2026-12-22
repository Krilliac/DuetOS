/*
 * DuetOS — kernel shell: trivial banner / status commands.
 *
 * Sibling TU of shell.cpp. Houses the five smallest commands —
 * about / version / clear / uptime / date. Each fits in <30 lines
 * and depends only on the console driver, the RTC, and the
 * scheduler's tick counter.
 *
 * Larger "core"-flavoured commands (help, theme, dmesg, stats,
 * env, alias, source, man, history, sysinfo, time, set, unset,
 * getenv, seq, which) stay in shell.cpp until a follow-up slice
 * promotes their shared helpers (env table, alias table, history
 * ring) into shell_internal.h.
 */

#include "shell/shell_internal.h"

#include "arch/x86_64/rtc.h"
#include "core/panic.h"
#include "drivers/video/console.h"
#include "drivers/video/widget.h"
#include "sched/loadavg.h"
#include "sched/sched.h"

#include "security/auth.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

void WriteUptimeDuration(u64 secs)
{
    const u64 days = secs / 86400;
    secs %= 86400;
    const u64 hours = secs / 3600;
    secs %= 3600;
    const u64 minutes = secs / 60;

    if (days > 0)
    {
        WriteU64Dec(days);
        ConsoleWrite(days == 1 ? " day, " : " days, ");
    }
    WriteU64Dec(hours);
    ConsoleWriteChar(':');
    WriteU8TwoDigits(static_cast<u8>(minutes));
}

void WriteLoadAverages()
{
    u32 one = 0;
    u32 five = 0;
    u32 fifteen = 0;
    duetos::sched::LoadavgSnapshot(&one, &five, &fifteen);

    char buf[16];
    duetos::sched::LoadavgFormat(buf, sizeof(buf), one);
    ConsoleWrite(buf);
    ConsoleWrite(", ");
    duetos::sched::LoadavgFormat(buf, sizeof(buf), five);
    ConsoleWrite(buf);
    ConsoleWrite(", ");
    duetos::sched::LoadavgFormat(buf, sizeof(buf), fifteen);
    ConsoleWrite(buf);
}

} // namespace

void CmdAbout()
{
    ConsoleWriteln("DUETOS — A FROM-SCRATCH x86_64 KERNEL WITH A");
    ConsoleWriteln("NATIVE WINDOWED DESKTOP AND A FIRST-CLASS WIN32");
    ConsoleWriteln("SUBSYSTEM PLANNED. BOOT: MULTIBOOT2.  SHELL: YOU.");
}

void CmdVersion()
{
    ConsoleWriteln("DUETOS v0 (WINDOWED DESKTOP SHELL)");
}

void CmdClear()
{
    duetos::drivers::video::ConsoleClear();
}

void CmdConsole(u32 argc, char** argv)
{
    // `console`         — toggle paint state
    // `console show`    — force visible
    // `console hide`    — force hidden
    bool target_state;
    if (argc <= 1)
    {
        target_state = !duetos::drivers::video::ConsoleIsPaintEnabled();
    }
    else
    {
        const char* a = argv[1];
        const bool is_show = (a[0] == 's' && a[1] == 'h' && a[2] == 'o' && a[3] == 'w' && a[4] == '\0') ||
                             (a[0] == 'S' && a[1] == 'H' && a[2] == 'O' && a[3] == 'W' && a[4] == '\0');
        const bool is_hide = (a[0] == 'h' && a[1] == 'i' && a[2] == 'd' && a[3] == 'e' && a[4] == '\0') ||
                             (a[0] == 'H' && a[1] == 'I' && a[2] == 'D' && a[3] == 'E' && a[4] == '\0');
        if (is_show)
            target_state = true;
        else if (is_hide)
            target_state = false;
        else
        {
            ConsoleWriteln("usage: console [show|hide]");
            return;
        }
    }
    duetos::drivers::video::ConsoleSetPaintEnabled(target_state);
    // Text mode always shows the console: there it is the desktop's setting.
    const bool text_mode = duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty;
    ConsoleWrite(text_mode ? "console paint on the desktop -> " : "console paint -> ");
    ConsoleWriteln(target_state ? "visible" : "hidden");
}

void CmdPanicTest(u32 argc, char** argv)
{
    if (!RequireAdmin("PANIC-TEST"))
        return;
    // Deliberate panic so the operator can verify the BSOD UI
    // works as designed. Accepts an optional message argument;
    // empty / unspecified uses a fixed default.
    const char* msg =
        (argc > 1 && argv[1] != nullptr && argv[1][0] != '\0') ? argv[1] : "deliberate panic-test from shell";
    duetos::core::Panic("shell/panic-test", msg);
}

void CmdUptime()
{
    // Match the operator-facing shape users expect from Unix-like
    // systems: current wall time, human-readable duration, session
    // count, and the scheduler's 1/5/15-minute load averages. DuetOS
    // has one interactive shell session today, so the user count is
    // a conservative 0/1 derived from the auth session rather than a
    // fake utmp-style login table.
    const u64 secs = duetos::sched::SchedNowTicks() / 100;
    duetos::arch::RtcTime t{};
    duetos::arch::RtcRead(&t);

    WriteU8TwoDigits(t.hour);
    ConsoleWriteChar(':');
    WriteU8TwoDigits(t.minute);
    ConsoleWriteChar(':');
    WriteU8TwoDigits(t.second);
    ConsoleWrite(" up ");
    WriteUptimeDuration(secs);

    const bool logged_in = AuthCurrentUserName()[0] != '\0';
    ConsoleWrite(logged_in ? ", 1 user, load average: " : ", 0 users, load average: ");
    WriteLoadAverages();
    ConsoleWriteChar('\n');
}

void CmdDate()
{
    duetos::arch::RtcTime t{};
    duetos::arch::RtcRead(&t);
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
}

void CmdYield()
{
    // Voluntary yield from the shell thread — useful for testing
    // cooperative scheduling behaviour by hand. No output.
    duetos::sched::SchedYield();
}

void CmdUname(u32 argc, char** argv)
{
    // uname default: kernel name. -a prints everything.
    const bool all = (argc >= 2 && argv[1][0] == '-' && argv[1][1] == 'a');
    if (all)
    {
        ConsoleWrite("DuetOS duetos v0 x86_64  (tick ");
        WriteU64Dec(duetos::sched::SchedNowTicks());
        ConsoleWriteln(")");
    }
    else
    {
        ConsoleWriteln("DuetOS");
    }
}

void CmdWhoami()
{
    const char* name = AuthCurrentUserName();
    if (name[0] == '\0')
    {
        ConsoleWriteln("(no session)");
    }
    else
    {
        ConsoleWriteln(name);
    }
}

void CmdPwd()
{
    // No per-process CWD yet; every path in the shell is
    // absolute against the trusted ramfs root. `pwd` prints
    // "/" so scripts that consult it don't break.
    ConsoleWriteln("/");
}

void CmdTrue()
{
    // Explicit success — `$?` after this is 0. Dispatcher's
    // pre-dispatch reset already sets it, but call it for clarity
    // so readers don't wonder if `true` is special-cased somewhere.
    ShellSetExit(0);
}

void CmdFalse()
{
    // Explicit failure — `$?` after this is 1. Same shape as
    // /bin/false in POSIX.
    ShellSetExit(1);
}

void CmdHostname()
{
    const EnvSlot* s = EnvFind("HOSTNAME");
    ConsoleWriteln((s != nullptr) ? s->value : "duetos");
}

// ---------------------------------------------------------------
// Env / alias commands. Thin wrappers over the hoisted env-table
// and alias-table machinery in shell_state.cpp.
// ---------------------------------------------------------------

void CmdSet(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("SET: USAGE: SET NAME VALUE");
        return;
    }
    if (!ShellConfigMayMutate())
    {
        ShellSetExit(1);
        ConsoleWriteln("SET: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    if (!ShellNameValid(argv[1]))
    {
        ShellSetExit(2);
        ConsoleWriteln("SET: NAME CANNOT HOLD A QUOTE, A BLANK OR |");
        return;
    }
    if (!EnvSet(argv[1], argv[2]))
    {
        ShellSetExit(1);
        ConsoleWriteln("SET: ENV TABLE FULL");
    }
}

void CmdUnset(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("UNSET: MISSING NAME");
        return;
    }
    if (!ShellConfigMayMutate())
    {
        ShellSetExit(1);
        ConsoleWriteln("UNSET: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    if (!EnvUnset(argv[1]))
    {
        ConsoleWrite("UNSET: NO SUCH VAR: ");
        ConsoleWriteln(argv[1]);
    }
}

void CmdGetenv(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("GETENV: USAGE: GETENV NAME");
        return;
    }
    const EnvSlot* s = EnvFind(argv[1]);
    if (s == nullptr)
    {
        ConsoleWriteln("(UNSET)");
        return;
    }
    ConsoleWriteln(s->value);
}

void CmdEnv()
{
    bool any = false;
    for (u32 i = 0; i < kEnvSlotCount; ++i)
    {
        if (!EnvSlotVisibleNow(g_env[i]))
            continue;
        any = true;
        ConsoleWrite("  ");
        ConsoleWrite(g_env[i].name);
        ConsoleWriteChar('=');
        ConsoleWriteln(g_env[i].value);
    }
    if (!any)
    {
        ConsoleWriteln("(NO VARIABLES SET)");
    }
}

void CmdAlias(u32 argc, char** argv)
{
    if (argc == 1)
    {
        // List all.
        bool any = false;
        for (u32 i = 0; i < kAliasSlotCount; ++i)
        {
            if (!AliasSlotVisibleNow(g_aliases[i]))
                continue;
            any = true;
            ConsoleWrite("  ");
            ConsoleWrite(g_aliases[i].name);
            ConsoleWrite("  = ");
            ConsoleWriteln(g_aliases[i].expansion);
        }
        if (!any)
        {
            ConsoleWriteln("(NO ALIASES)");
        }
        return;
    }
    if (argc == 2)
    {
        const AliasSlot* s = AliasFind(argv[1]);
        if (s == nullptr)
        {
            ConsoleWrite("ALIAS: NO SUCH ALIAS: ");
            ConsoleWriteln(argv[1]);
            return;
        }
        ConsoleWrite(argv[1]);
        ConsoleWrite(" = ");
        ConsoleWriteln(s->expansion);
        return;
    }
    if (!ShellAliasNameValid(argv[1]))
    {
        ShellSetExit(2);
        ConsoleWriteln("ALIAS: NAME CANNOT HOLD A QUOTE, A BLANK OR |, OR START WITH $");
        return;
    }
    // 3+ args — join args[2..argc] with single spaces into the
    // expansion, matching how the user typed it.
    if (!ShellConfigMayMutate())
    {
        ShellSetExit(1);
        ConsoleWriteln("ALIAS: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    char buf[kAliasExpansionMax];
    u32 out = 0;
    for (u32 i = 2; i < argc; ++i)
    {
        if (i > 2 && out + 1 < sizeof(buf))
            buf[out++] = ' ';
        for (u32 j = 0; argv[i][j] != '\0' && out + 1 < sizeof(buf); ++j)
            buf[out++] = argv[i][j];
    }
    buf[out] = '\0';
    if (!AliasSet(argv[1], buf))
    {
        ConsoleWriteln("ALIAS: TABLE FULL");
    }
}

void CmdUnalias(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("UNALIAS: MISSING NAME");
        return;
    }
    if (!ShellConfigMayMutate())
    {
        ShellSetExit(1);
        ConsoleWriteln("UNALIAS: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)");
        return;
    }
    if (!AliasUnset(argv[1]))
    {
        ConsoleWrite("UNALIAS: NO SUCH ALIAS: ");
        ConsoleWriteln(argv[1]);
    }
}

} // namespace duetos::core::shell::internal
