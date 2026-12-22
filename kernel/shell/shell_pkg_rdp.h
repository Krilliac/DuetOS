#pragma once

#include "net/rdp_listener.h"
#include "util/types.h"

/*
 * DuetOS — Kernel Shell Package Manager (`pkg`) & Remote Desktop (`rdp`)
 * Service Management Commands (Wave 22).
 *
 * Commands:
 *   pkg list
 *   pkg info <name>
 *   pkg verify <name>
 *   pkg pin <name>
 *   pkg unpin <name>
 *   pkg remove <name> [--cascade]
 *   pkg install <src> <sha256> <dest>   run /bin/duet-pkg (shell_pkg_tool.h)
 *   pkg verify-file <path> <sha256>     run /bin/duet-pkg, without fs write
 *   pkg demo-seed
 *
 *   rdp status
 *   rdp init <w> <h>
 *   rdp bind <sid>
 *   rdp lock
 *   rdp unlock [sid]
 *   rdp close
 *
 * Security model:
 *   - Read-only commands (`pkg list`, `pkg info`, `pkg verify`, `rdp status`)
 *     never mutate state.
 *   - Mutating `pkg` commands fail closed unless BOTH `ShellLineIsAdmin()`
 *     (an admin session on the calling line's own console) AND the active
 *     kernel session holds `kCapPkgInstall`. `pkg verify-file` takes the same
 *     gate: it reads any file by path.
 *   - Mutating `rdp` commands fail closed unless `ShellLineIsAdmin()` holds, and
 *     `rdp init` / `rdp bind` enforce unlocked `Active` session state and
 *     `kCapRemoteDesktop` via `RdpServerSession` + `SessionManager`.
 */

namespace duetos::core::shell::internal
{

/// Primary `pkg` command entry point accepting the whitespace-separated
/// argument string (e.g. `"list"`, `"info duet-base"`, `"remove duet-base --cascade"`).
void CmdPkg(const char* args);

/// Convenience `(argc, argv)` overload for `shell_dispatch.cpp` where
/// `argv[0]` is `"pkg"` and `argv[1..argc-1]` are the arguments.
void CmdPkg(u32 argc, char** argv);

/// Primary `rdp` command entry point accepting the whitespace-separated
/// argument string (e.g. `"status"`, `"init 1280 720"`, `"bind 1"`, `"lock"`,
/// `"unlock [sid]"`, `"close"`).
void CmdRdp(const char* args);

/// Convenience `(argc, argv)` overload for `shell_dispatch.cpp` where
/// `argv[0]` is `"rdp"` and `argv[1..argc-1]` are the arguments.
void CmdRdp(u32 argc, char** argv);

/// The TCP listener's operations as `rdp status` / `rdp listen` see them. Registered at boot by
/// net/rdp_listener_platform.cpp (host tests register fakes); while none is registered the
/// listener verbs report that the listener is unavailable and `rdp status` says so.
struct RdpListenerShellOps
{
    duetos::net::rdp::listener::ListenerStatus (*status)();
    duetos::net::rdp::listener::StartResult (*start)(u16 port, bool allow_external,
                                                     u8 out_key[duetos::net::rdp::listener::kAccessKeyBytes]);
    void (*stop)();
};

/// `ops` must outlive every later shell command (static storage). nullptr unregisters.
void SetShellRdpListenerOps(const RdpListenerShellOps* ops);

#if defined(DUETOS_HOST_TEST)
/// Host-test hooks replacing kernel `ShellLineIsAdmin()`, console output, and
/// `ShellSetExit()` so `CmdPkg` and `CmdRdp` can be tested deterministically
/// under CTest without linking framebuffer/auth globals.
void SetShellPkgRdpHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                             i32* last_exit_out);
#endif

} // namespace duetos::core::shell::internal
