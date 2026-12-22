#pragma once

#include "util/types.h"

/*
 * Runs the embedded /bin/duet-pkg for the kernel shell's `pkg install` and
 * `pkg verify-file`.
 *
 * The caller has already passed the package-mutation gate (admin line plus
 * kCapPkgInstall, shell_pkg_rdp.cpp); this file does not check authority. It
 * limits it: the child gets console, file read and, only when it installs,
 * file write, as both its live set and its ceiling. The image is the one
 * compiled into the kernel, never a file read from a disk.
 */

namespace duetos::core::shell::internal
{

/// Start the tool with `argv` (argv[0] = "duet-pkg"), copy its output to the
/// console, wait for it (Ctrl+C kills it) and return its exit code; 1 when it
/// cannot be started, 130 after Ctrl+C. Shell task context, may sleep; hold
/// no lock.
i32 ShellRunDuetPkg(u32 argc, const char* const* argv, bool writes_files);

} // namespace duetos::core::shell::internal
