#pragma once

/*
 * DuetOS -- env-monitor's laptop power event actions.
 *
 * Turns ACPI device Notify() events and embedded-controller queries for the
 * battery, charger, lid and control-method power button into a fresh power
 * sample and something the user can see: a notification, a locked and dark
 * screen, or an orderly shutdown. The decisions are the pure table in
 * drivers/power/power_events.h; this TU carries them out.
 *
 * Context: every function runs on the env-monitor task, no lock held.
 */

namespace duetos::env
{

/// Subscribe to EC `_Qxx` queries, to device Notify() and to sleep
/// transitions. Call once, before the first event drain.
void PowerActionsInstall();

/// The one way from a power button to a power-off, for the fixed PM1 button
/// and the `PNP0C0C` one. No session is asked for: whoever can reach the
/// button may use it (Design-Decisions.md, 2026-12-22). Returns only when the
/// press belongs to a wake: during a sleep transition, and for
/// kPowerButtonWakeGraceNs from env-monitor's first pass after it. A press
/// that was waiting when the sleep ended is dropped there.
void PowerButtonPressed(bool control_method);

/// One pass, after the event queues were drained. `poll_due`: the monitor's
/// poll period elapsed without an event. Samples the power state when an
/// event asks for it or a sample is due, then acts on what changed. Does not
/// return when the power button asked for a shutdown.
void PowerActionsRun(bool poll_due);

} // namespace duetos::env
