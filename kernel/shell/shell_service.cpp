#include "core/service.h"
#include "core/service_boot_report.h"
#include "core/service_bootstrap_live.h"
#include "drivers/video/console.h"
#include "shell/shell_internal.h"
#include "util/string.h"
#include "util/types.h"

/*
 * Shell command — `svc` (service manager front-end).
 *
 * Sub-verbs:
 *   svc                       — list all services + live state (alias: list/status)
 *   svc start   <name>        — spawn a stopped/exited/failed service (admin)
 *   svc stop    <name>        — kill a running service, keep it down (admin)
 *   svc restart <name>        — stop (if up) then start (admin)
 *
 * Read-only listing is open to any logged-in user; mutating verbs are
 * admin-gated, mirroring `drshd`.
 *
 * Exit status (`$?`): 0 on success, 1 when a mutating verb is denied
 * (RequireAdmin) or refused / names no service, 2 on a usage error.
 *
 * The listing has two tables: the compatibility manager's programs (STATE
 * is process liveness only), then the authenticated boot services with
 * their readiness (DP-23): `ready` means serving, `dormant` means healthy
 * but intentionally not serving, `blocked` means never started because a
 * dependency failed, never declared readiness, or was itself not started.
 * REASON says why.
 */

namespace duetos::core::shell::internal
{

using duetos::core::ServiceCount;
using duetos::core::ServiceRestart; // control function (stop+start)
using duetos::core::ServiceRestartPolicy;
using duetos::core::ServiceStart;
using duetos::core::ServiceState;
using duetos::core::ServiceStatusAt;
using duetos::core::ServiceStatusView;
using duetos::core::ServiceStop;
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteln;

namespace
{

const char* StateStr(ServiceState s)
{
    switch (s)
    {
    case ServiceState::Stopped:
        return "stopped";
    case ServiceState::Running:
        return "running";
    case ServiceState::Exited:
        return "exited";
    case ServiceState::Failed:
        return "failed";
    }
    return "?";
}

void PrintList()
{
    const u32 n = ServiceCount();
    ConsoleWriteln("NAME           STATE     POLICY  PID       RESTARTS");
    for (u32 i = 0; i < n; ++i)
    {
        ServiceStatusView v{};
        if (!ServiceStatusAt(i, &v))
            continue;
        ConsoleWrite(v.name);
        // pad name to ~15 cols for legibility.
        for (u32 p = StrLen(v.name); p < 15; ++p)
            ConsoleWrite(" ");
        ConsoleWrite(StateStr(v.state));
        for (u32 p = StrLen(StateStr(v.state)); p < 10; ++p)
            ConsoleWrite(" ");
        ConsoleWrite(v.restart == ServiceRestartPolicy::Always ? "always  " : "never   ");
        WriteU64Dec(v.pid);
        ConsoleWrite("        ");
        WriteU64Dec(static_cast<u64>(v.restarts));
        ConsoleWriteln("");
    }
}

void PadTo(u32 written, u32 column)
{
    for (u32 p = written; p < column; ++p)
        ConsoleWrite(" ");
}

void PrintBootServices()
{
    duetos::core::ServiceBootReportRow row{};
    if (!duetos::core::ServiceBootstrapLiveReportRowAtV1(0, &row))
    {
        ConsoleWriteln("BOOT SERVICES: activation pass has not run");
        return;
    }
    ConsoleWriteln("BOOT SERVICE   STATE     REASON");
    for (u32 index = 0; duetos::core::ServiceBootstrapLiveReportRowAtV1(index, &row); ++index)
    {
        // Manifest names are length-delimited bytes; copy into a bounded,
        // NUL-terminated buffer before handing them to the console.
        constexpr u32 kNameMax = 32;
        char name[kNameMax + 1] = {};
        const u32 length = row.name_length < kNameMax ? row.name_length : kNameMax;
        for (u32 c = 0; c < length; ++c)
            name[c] = row.name[c];
        ConsoleWrite(name);
        PadTo(length, 15);
        const char* state = duetos::core::ServiceBootOutcomeName(duetos::core::ServiceBootOutcomeFor(row));
        ConsoleWrite(state);
        PadTo(static_cast<u32>(StrLen(state)), 10);
        ConsoleWriteln(duetos::core::ServiceBootReasonText(row));
    }
}

} // namespace

void CmdSvc(u32 argc, char** argv)
{
    if (argc < 2 || StrEqual(argv[1], "list") || StrEqual(argv[1], "status"))
    {
        PrintList();
        PrintBootServices();
        return;
    }

    const bool is_start = StrEqual(argv[1], "start");
    const bool is_stop = StrEqual(argv[1], "stop");
    const bool is_restart = StrEqual(argv[1], "restart");
    if (is_start || is_stop || is_restart)
    {
        if (!RequireAdmin("SVC"))
            return;
        if (argc < 3)
        {
            ShellSetExit(2);
            ConsoleWriteln("SVC: usage: svc <start|stop|restart> <name>");
            return;
        }
        bool ok = false;
        if (is_start)
            ok = ServiceStart(argv[2]);
        else if (is_stop)
            ok = ServiceStop(argv[2]);
        else
            ok = ServiceRestart(argv[2]);
        if (!ok)
        {
            ShellSetExit(1);
            ConsoleWriteln("SVC: no such service (or action refused)");
            return;
        }
        ConsoleWrite("SVC: ");
        ConsoleWrite(argv[1]);
        ConsoleWrite(" ");
        ConsoleWriteln(argv[2]);
        return;
    }

    ShellSetExit(2);
    ConsoleWriteln("SVC: usage: svc [list|start <name>|stop <name>|restart <name>]");
}

} // namespace duetos::core::shell::internal
