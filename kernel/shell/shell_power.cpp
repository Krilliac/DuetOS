/*
 * DuetOS — kernel shell: power / backlight commands (`brightness`).
 *
 * Non-privileged user-session display comfort surface matching audio master
 * volume (`settings_sound.cpp`) and desktop theme (`CmdTheme`). All requested
 * percentages are validated (`0..100`), snapped strictly to firmware-advertised
 * ACPI `_BCL` levels, and honestly report unavailability when `_BCL` is absent.
 */

#include "drivers/power/backlight.h"
#include "drivers/video/console.h"
#include "shell/shell_internal.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::power::BacklightFormatActionMessage;
using duetos::drivers::power::BacklightGetPercent;
using duetos::drivers::power::BacklightOpResult;
using duetos::drivers::power::BacklightSetPercent;
using duetos::drivers::power::BacklightSnapshot;
using duetos::drivers::power::BacklightSnapshotRead;
using duetos::drivers::power::BacklightStatus;
using duetos::drivers::power::BacklightStepDown;
using duetos::drivers::power::BacklightStepUp;
using duetos::drivers::power::kBacklightLevelUnknown;
using duetos::drivers::power::kBacklightMaxPercent;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

bool ParsePercentStrict(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0' || out == nullptr)
        return false;
    u32 val = 0u;
    for (u32 i = 0u; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        val = val * 10u + static_cast<u32>(s[i] - '0');
        if (val > static_cast<u32>(kBacklightMaxPercent))
            return false;
    }
    *out = val;
    return true;
}

void PrintUsage()
{
    ConsoleWriteln("USAGE: brightness [get|set <0..100>|up|down|levels]");
}

void PrintActionOutcome(BacklightOpResult res, u8 applied)
{
    char msg[64];
    BacklightFormatActionMessage(res, applied, msg, sizeof(msg));
    ConsoleWriteln(msg);
    if (res != BacklightOpResult::Ok)
        ShellSetExit(1);
}

} // namespace

void CmdBrightness(u32 argc, char** argv)
{
    if (argc < 2 || StrEq(argv[1], "get") || StrEq(argv[1], "GET"))
    {
        u8 live_pct = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightGetPercent(&live_pct);
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (snap.status == BacklightStatus::Unavailable)
        {
            ConsoleWriteln("backlight: unavailable (no ACPI _BCL)");
            return;
        }
        ConsoleWrite("BACKLIGHT: ");
        if (res == BacklightOpResult::Ok && live_pct <= kBacklightMaxPercent)
        {
            WriteU64Dec(live_pct);
            ConsoleWrite("%");
        }
        else if (snap.level_valid && snap.level_pct <= kBacklightMaxPercent)
        {
            WriteU64Dec(snap.level_pct);
            ConsoleWrite("%");
        }
        else
        {
            ConsoleWrite("unknown");
        }
        ConsoleWrite(" (source=ACPI _BCL, levels=");
        WriteU64Dec(snap.table.count);
        ConsoleWriteln(")");
        return;
    }

    if (StrEq(argv[1], "levels") || StrEq(argv[1], "LEVELS"))
    {
        u8 dummy = kBacklightLevelUnknown;
        (void)BacklightGetPercent(&dummy);
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (snap.status == BacklightStatus::Unavailable || snap.table.count == 0u)
        {
            ConsoleWriteln("backlight: unavailable (no ACPI _BCL)");
            return;
        }
        ConsoleWrite("BACKLIGHT LEVELS (ACPI _BCL, ");
        WriteU64Dec(snap.table.count);
        ConsoleWrite("):");
        for (u32 i = 0u; i < snap.table.count; ++i)
        {
            ConsoleWriteChar(' ');
            WriteU64Dec(snap.table.levels[i]);
        }
        ConsoleWriteChar('\n');
        return;
    }

    if (StrEq(argv[1], "up") || StrEq(argv[1], "UP"))
    {
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightStepUp(&applied);
        PrintActionOutcome(res, applied);
        return;
    }

    if (StrEq(argv[1], "down") || StrEq(argv[1], "DOWN"))
    {
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightStepDown(&applied);
        PrintActionOutcome(res, applied);
        return;
    }

    if (StrEq(argv[1], "set") || StrEq(argv[1], "SET"))
    {
        if (argc < 3)
        {
            PrintUsage();
            ShellSetExit(2);
            return;
        }
        u32 want = 0u;
        if (!ParsePercentStrict(argv[2], &want))
        {
            ConsoleWriteln("brightness: level must be an integer in 0..100");
            ShellSetExit(2);
            return;
        }
        u8 applied = kBacklightLevelUnknown;
        const BacklightOpResult res = BacklightSetPercent(static_cast<i32>(want), &applied);
        if (res != BacklightOpResult::Ok)
        {
            PrintActionOutcome(res, applied);
            return;
        }
        ConsoleWrite("brightness: ");
        WriteU64Dec(applied);
        ConsoleWrite("%");
        if (applied != want)
        {
            ConsoleWrite(" (snapped from ");
            WriteU64Dec(want);
            ConsoleWrite("%)");
        }
        ConsoleWriteChar('\n');
        return;
    }

    PrintUsage();
    ShellSetExit(2);
}

} // namespace duetos::core::shell::internal
