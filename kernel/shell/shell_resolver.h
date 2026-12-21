#pragma once

#include "util/types.h"

/*
 * DuetOS - kernel shell `resolver` command (system name-resolution policy, net/name_resolver.h).
 *
 *   resolver status
 *   resolver lookup NAME
 *   resolver mdns on|off
 *   resolver mdns respond on [LABEL] | off
 *   resolver doh on IPV4 HOST [PORT] [fallback]
 *   resolver doh off
 *   resolver doq on IPV4 HOST [PORT] [fallback]
 *   resolver doq off
 *
 * Security model: `status` and `lookup` are open to any line (a lookup is what `nslookup` already
 * does). Every policy change, and starting the mDNS responder (a new UDP 5353 listener that
 * announces the host name on the link), fails closed unless ShellLineIsAdmin() holds.
 *
 * Thread affinity: shell task context only; `lookup` sleeps while it waits for the answer.
 */

namespace duetos::core::shell::internal
{

void CmdResolver(u32 argc, char** argv);

#if defined(DUETOS_HOST_TEST)
void SetShellResolverHostHooks(bool (*is_admin_fn)(), void (*out_fn)(const char* text, void* ctx), void* out_ctx,
                               i32* last_exit_out);
#endif

} // namespace duetos::core::shell::internal
