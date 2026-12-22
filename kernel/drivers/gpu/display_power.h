#pragma once

#include "drivers/gpu/dpms.h"

/*
 * DuetOS — DPMS backend dispatcher.
 *
 * `dpms.{h,cpp}` is a pure state-machine bookkeeper: it tracks the
 * requested DPMS state and offers a single-hook integration seam
 * (`DpmsRegisterHook`) that drivers can wire into. This TU is the
 * canonical hook implementation that actually drives the host-side
 * display controllers — Bochs VBE (QEMU `-vga std`), virtio-gpu
 * (QEMU `-vga virtio`) and VMware SVGA II (`-vga vmware`) — through
 * power transitions.
 *
 * On `DpmsSetState(target)` the registered hook:
 *
 *   - If target == On  : re-bind every active backend.
 *     * Bochs VBE     : set ENABLE.ENABLED = 1
 *     * virtio-gpu    : SET_SCANOUT(scanout=0, resource_id=1, rect)
 *                       + push a full-resource flush so the host
 *                       sees current content
 *     * SVGA II       : program the mode again, SVGA_REG_ENABLE = 1,
 *                       and send the whole screen
 *   - else (Standby / Suspend / Off) : detach every active backend.
 *     * Bochs VBE     : set ENABLE.ENABLED = 0
 *     * virtio-gpu    : SET_SCANOUT(scanout=0, resource_id=0, rect)
 *     * SVGA II       : black VGA palette, then SVGA_REG_ENABLE = 0
 *
 *   The three low-power targets all collapse to "detach" because
 *   no emulated backend models the spec's H-sync / V-sync power-
 *   level distinction. A future real-hardware driver (Intel DDI,
 *   AMD DCN, panel-power-pin) can register a richer hook that uses
 *   the `from` / `to` arguments to walk the spec ladder.
 *
 * Each backend reports Absent / Applied / Failed. An absent
 * controller is not a reason to leave the bookkeeper out of sync with
 * the operator's request, so with NO live backend the hook is a
 * successful no-op (the "always-commit" behaviour `dpms.cpp` has with
 * no hook registered). A live controller that refuses or times out the
 * toggle VETOES the transition (hook returns false, `DpmsSetState`
 * returns false, `DpmsGet()` keeps the state the screen is really in);
 * any other backend that already switched is rolled back to the `from`
 * state, best effort.
 *
 * Context: kernel. The hook itself runs in the calling task's
 * context (typically the shell's, when the operator types `dpms
 * off`), so it's safe to issue MMIO + controlq commands inline.
 */

namespace duetos::drivers::gpu
{

/// Register the canonical backend hook. Idempotent. Called from
/// the gpu module's `Drivers`-phase initcall after `GpuInit` so
/// the discovered-display cache is already populated; not strictly
/// required since the hook re-checks each backend's live state on
/// every transition, but it keeps the boot-log ordering tidy.
void DpmsRegisterBackendHook();

/// Panic path only (BsodRender): if DPMS holds the screen dark, wake every
/// backend so the crash screen can be seen.
void DisplayLightForPanic();

/// Self-test: drive a quick On→Off→On cycle through the registered
/// hook. Validates that the dispatcher commits its transitions and
/// returns the bookkeeper to On so the boot-time state matches the
/// post-self-test live state. Emits one structural sentinel line —
/// `[gpu/display-power] selftest PASS (...)` or `selftest FAIL` —
/// that CI greps for. Safe to call before any backend is brought
/// up; with no backends the hook is a no-op and we still verify
/// that the bookkeeper records the transitions.
void DisplayPowerSelfTest();

} // namespace duetos::drivers::gpu
