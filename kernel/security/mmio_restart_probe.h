#pragma once

/*
 * DuetOS -- MMIO arena growth probe for driver fault-domain restarts.
 *
 * WHAT
 *   With `mmio-restart-probe=1` on the boot command line, restarts every
 *   BAR-owning driver fault domain once and checks that the MMIO arena
 *   cursor did not move. The arena is a bump allocator that never reclaims
 *   VA (mm/paging.h), so an init path that maps its BAR again on every
 *   restart eventually exhausts it for every driver.
 *
 * OUTPUT (COM1, one line per domain plus a verdict; CI sentinels)
 *   [mmio-restart-probe] domain=<name> restart=ok|err|absent grown=<hex>
 *       first=<hex> leak=no|yes        (one line; `first` = growth across
 *       the first restart, `grown` = across the last one measured)
 *   [mmio-restart-probe] PASS (restarted=<n>)
 *   [mmio-restart-probe] FAIL (restarted=<n> leaked=<m>)
 *
 * Never set on a production command line: it tears down and re-binds
 * storage, network, audio, USB and display drivers mid-boot.
 *
 * Context: scheduler task, at the end of device bring-up (every driver
 * domain is registered and its first init has run; restarted drivers take
 * sleeping mutexes). Not re-entrant.
 */

namespace duetos::security
{

/// No-op unless `mmio-restart-probe=1` is on the boot command line.
void MmioRestartProbe();

} // namespace duetos::security
