#pragma once

/*
 * DuetOS -- per-DLL and per-import success lines.
 *
 * One launch binds dozens of imports in about forty DLLs. At serial speed those
 * lines cost more than the work, so a normal boot prints only the [launch]
 * summary. The boot smoke scripts match the lines, so a smoke profile turns them
 * on, and so does launch-trace=1 for a person debugging a loader problem.
 * Failure lines do not test it: they are always printed. Test it once around a
 * whole line, SerialLineGuard included, so a quiet launch never takes the
 * serial lock.
 */

namespace duetos::core
{

/// Written once by ConfigureLaunchFromCmdline, before any launch.
inline constinit bool g_loader_trace = false;

} // namespace duetos::core
