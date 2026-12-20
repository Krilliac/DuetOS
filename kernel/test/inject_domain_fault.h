#pragma once

/*
 * DuetOS - synthetic fault-domain injection smoke (smoke=domain-fault).
 *
 * Context: kernel task only (the smoke-profile boot task). Never call
 * from a trap handler or with IRQs disabled: it sleeps while it waits
 * for the heartbeat to drain the domain restart.
 */

namespace duetos::test
{

/// Register fault domain "selftest.inject", fault inside its extable-
/// bound region, and wait (bounded) for the heartbeat to restart it.
/// Emits exactly one `[inject-domain] PASS|FAIL (...)` line. In a kernel
/// built without DUETOS_INJECT_DOMAIN_FAULT it emits FAIL and returns
/// false without faulting.
bool InjectDomainFaultSmoke();

} // namespace duetos::test
