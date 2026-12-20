#pragma once

#include "util/types.h"

/*
 * DuetOS - kernel shell `wg` command (WireGuard tunnel control).
 *
 *   wg status
 *   wg new PORT
 *   wg peer IF PUBKEY64HEX ENDPOINT_IPV4 PORT ALLOWED_CIDR
 *   wg up IF [L2IFACE]
 *   wg down
 *   wg unblock
 *   wg del IF
 *
 * Security model:
 *   - `wg status` is the only verb open to a non-admin line, and for it the interface public key
 *     (the secret input to a handshake's mac1) and the peer endpoints are redacted.
 *   - Every other verb fails closed unless ShellLineIsAdmin() holds for the calling line.
 *   - The private key is generated in-kernel (`wg new`) and never printed or typed.
 *   - The UDP transport is off until `wg up`. `wg down` / `wg del` leave the interface's IPv4
 *     AllowedIPs blocked (dropped, never cleartext) until `wg unblock` or the next `wg up`.
 *
 * Thread affinity: shell task context only.
 */

namespace duetos::core::shell::internal
{

void CmdWg(u32 argc, char** argv);

#if defined(DUETOS_HOST_TEST)
/// Host-test hooks replacing ShellLineIsAdmin(), console output and ShellSetExit() so CmdWg runs
/// under CTest against the real engine and transport without the console/auth globals.
void SetShellWgHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                         i32* last_exit_out);

/// Host-test fault seam: make the next `wg peer` see its AllowedIPs insert refused, so the
/// peer-rollback path runs.
void SetShellWgHostFailNextAllowedIp(bool fail);
#endif

} // namespace duetos::core::shell::internal
