/*
 * DuetOS — DPMS backend dispatcher: implementation.
 *
 * See `display_power.h` for the rationale + hook contract.
 */

#include "drivers/gpu/display_power.h"

#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "debug/probes.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "log/klog.h"

namespace duetos::drivers::gpu
{

namespace
{

bool g_hook_registered = false;

// Outcome of driving one backend through a transition. "Absent" (no
// such controller on this boot) is not a failure; "Failed" (the
// controller is live but refused or timed out the toggle) is, and must
// not be committed as if the screen had changed state.
enum class BackendResult : u8
{
    Absent,
    Applied,
    Failed,
};

BackendResult ApplyVbe(bool enable)
{
    // VbeQuery does its own non-destructive presence probe. If the
    // controller isn't a BGA-family device the call returns
    // `present == false` and we skip the toggle.
    const VbeCaps c = VbeQuery();
    if (!c.present)
        return BackendResult::Absent;
    return VbeSetEnabled(enable) ? BackendResult::Applied : BackendResult::Failed;
}

BackendResult ApplyVirtio(bool enable)
{
    VirtioScanoutInfo sc{};
    if (!VirtioGpuScanoutSnapshot(&sc))
        return BackendResult::Failed; // domain busy past budget: never report Absent
    // Distinguish absent hardware from an abandoned primary with live bound
    // mirrors or uncertain primary host state (B2): any remaining live/uncertain
    // binding must go through VirtioGpuSetScanoutEnabled (which detaches or vetoes).
    if (!sc.ready && VirtioGpuBoundMirrorMask() == 0u && !VirtioGpuScanoutUncertain())
        return BackendResult::Absent;
    return VirtioGpuSetScanoutEnabled(enable) ? BackendResult::Applied : BackendResult::Failed;
}

BackendResult ApplySvga2(bool enable)
{
    if (!Svga2Ready())
        return BackendResult::Absent;
    return Svga2SetEnabled(enable) ? BackendResult::Applied : BackendResult::Failed;
}

bool BackendHook(DpmsState from, DpmsState to, void* ctx)
{
    (void)ctx;

    // virtio-gpu has only an enabled/disabled axis; Bochs VBE
    // ditto. Every low-power DPMS target maps to "off"; only the
    // explicit On state re-enables. A future driver with finer
    // power control (Intel/AMD/NVIDIA real-hardware paths) can
    // register a richer hook that walks the VESA H-sync / V-sync
    // ladder.
    const bool enable = (to == DpmsState::On);
    const bool was_enabled = (from == DpmsState::On);

    // Drive every backend that's actually live. We don't short-
    // circuit on the first one — a host can have both Bochs VBE
    // and virtio-gpu in the same boot in theory (it's QEMU's
    // -device line that wires them); driving each in turn is
    // cheap and keeps the dispatcher's behaviour orthogonal to
    // PCI enumeration order.
    const BackendResult vbe = ApplyVbe(enable);
    const BackendResult virtio = ApplyVirtio(enable);
    // QEMU's SVGA II adapter answers the Bochs ports too, for its VGA half.
    // Both go off: with the VBE mode left on, that half shows the desktop.
    const BackendResult svga2 = ApplySvga2(enable);

    if (vbe == BackendResult::Failed || virtio == BackendResult::Failed || svga2 == BackendResult::Failed)
    {
        // Primary SET_SCANOUT(enable) transport failure leaves the virtio-gpu
        // scanout in an uncertain (possibly illuminated) state on a faulted
        // controlq that cannot be rolled back to Off. Commit On so DpmsGet()
        // never reports confirmed Off over a potentially lit display (which
        // would make a subsequent DpmsSetState(Off) an idempotent no-op), and
        // keep any already-awakened VBE backend On to match.
        if (enable && virtio == BackendResult::Failed && VirtioGpuScanoutUncertain())
        {
            KLOG_WARN("drivers/gpu/display-power",
                      "virtio-gpu wake hit transport failure (scanout uncertain); committing On to avoid confirmed "
                      "Off over a potentially lit display");
            return true;
        }
        // A live controller refused the toggle: veto, so the
        // bookkeeper keeps reporting the state the screen is really
        // in. Put any backend that did switch back where it was so
        // the displays stay consistent with that state. If waking
        // (Off -> On) and a lit backend refuses rollback back to Off,
        // commit On so DpmsGet() never reports Off over an illuminated
        // screen (making a future Off request an idempotent no-op).
        bool rollback_failed = false;
        if (enable != was_enabled)
        {
            if (vbe == BackendResult::Applied && !VbeSetEnabled(was_enabled))
            {
                KLOG_WARN("drivers/gpu/display-power", "Bochs VBE rollback after a vetoed transition failed");
                rollback_failed = true;
            }
            if (virtio == BackendResult::Applied && !VirtioGpuSetScanoutEnabled(was_enabled))
            {
                KLOG_WARN("drivers/gpu/display-power", "virtio-gpu rollback after a vetoed transition failed");
                rollback_failed = true;
            }
            if (svga2 == BackendResult::Applied && !Svga2SetEnabled(was_enabled))
            {
                KLOG_WARN("drivers/gpu/display-power", "SVGA II rollback after a vetoed transition failed");
                rollback_failed = true;
            }
        }
        if (enable && rollback_failed)
        {
            KLOG_WARN("drivers/gpu/display-power",
                      "display remained illuminated after failed wake rollback; committing On to match hardware");
            return true;
        }
        KLOG_WARN_S("drivers/gpu/display-power", "display backend refused DPMS transition; state kept", "target",
                    DpmsStateName(to));
        return false;
    }

    // No live backend at all (headless serial-only run): still
    // commit, so shell commands and the settings app that surface
    // `DpmsGet()` track the operator's request.
    if (vbe == BackendResult::Absent && virtio == BackendResult::Absent && svga2 == BackendResult::Absent)
    {
        // Debug-gated breadcrumb so a headless boot doesn't litter
        // the log with "no backend" warnings on every transition.
        KLOG_DEBUG_S("drivers/gpu/display-power", "transition with no live backend; bookkeeper-only commit", "target",
                     DpmsStateName(to));
    }
    return true;
}

} // namespace

void DpmsRegisterBackendHook()
{
    if (g_hook_registered)
        return;
    DpmsRegisterHook(BackendHook, nullptr);
    g_hook_registered = true;
    arch::SerialWrite("[gpu/display-power] DPMS backend hook registered (Bochs VBE + virtio-gpu + SVGA II)\n");
}

void DisplayLightForPanic()
{
    if (DpmsGet() == DpmsState::On)
        return;
    // Not through DpmsSetState: it holds the domain across the backend hook,
    // and a panic acquire refuses even its own owner, so every backend would
    // fail. One at a time each takes and drops the lock. If someone else
    // holds it, that backend stays as it is.
    (void)ApplyVbe(true);
    (void)ApplyVirtio(true);
    (void)ApplySvga2(true);
}

void DisplayPowerSelfTest()
{
    // Snapshot pre-test state so we can restore the bookkeeper to
    // a known-good state regardless of what runtime requests have
    // already moved it through.
    const DpmsState entry = DpmsGet();
    const u64 entry_count = DpmsTransitionCount();

    // Force the hook through one Off → On cycle. Both transitions
    // land when every live backend accepts the toggle (or none is
    // present); a backend that refuses vetoes the transition, which
    // this self-test reports as FAIL. We verify by sampling DpmsGet()
    // and the transition counter after each.
    bool ok = true;

    if (!DpmsSetState(DpmsState::Off))
        ok = false;
    if (DpmsGet() != DpmsState::Off)
        ok = false;

    // Restart / modeset model: both re-create the virtio scanout enabled
    // while the bookkeeper still reports Off. DpmsReapply must switch the
    // live backend back off through the hook and leave the state alone.
    // Observed on the scanout itself, so the leg fails when the backend
    // hook is not registered or the reapply does not drive it.
    VirtioScanoutInfo sc_off{};
    if (VirtioGpuScanoutSnapshot(&sc_off) && sc_off.ready && DpmsGet() == DpmsState::Off)
    {
        if (VirtioGpuScanoutEnabled())
            ok = false; // the Off transition never reached the backend
        const u64 before_reapply = DpmsTransitionCount();
        if (!VirtioGpuSetScanoutEnabled(true) || !VirtioGpuScanoutEnabled())
            ok = false;
        if (!DpmsReapply() || DpmsGet() != DpmsState::Off || DpmsTransitionCount() != before_reapply ||
            VirtioGpuScanoutEnabled())
            ok = false;
    }

    if (!DpmsSetState(DpmsState::On))
        ok = false;
    if (DpmsGet() != DpmsState::On)
        ok = false;
    VirtioScanoutInfo sc_on{};
    if (VirtioGpuScanoutSnapshot(&sc_on) && sc_on.ready && !VirtioGpuScanoutEnabled())
        ok = false; // On must leave the scanout bound

    // The counter should have bumped twice (Off, On) iff both
    // states differ from entry. If entry was already On, only the
    // Off→On leg bumps; either way we should see >= 1.
    const u64 expected_min_bumps = (entry == DpmsState::On) ? 2u : 1u;
    if (DpmsTransitionCount() < entry_count + expected_min_bumps)
        ok = false;

    // Restore the entry state if it wasn't On — the bookkeeper
    // should look the same after the self-test as before it.
    if (entry != DpmsState::On)
        (void)DpmsSetState(entry);

    if (ok)
    {
        arch::SerialWrite(
            "[gpu/display-power] selftest PASS (hook commits On/Off, reapply re-detaches, bookkeeper bumped)\n");
        return;
    }

    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, /*sub-check tag*/ 0xD7Au);
    arch::SerialWrite("[gpu/display-power] selftest FAIL (transition did not commit)\n");
}

namespace
{

::duetos::core::Result<void> RegisterDpmsHookInitcall()
{
    DpmsRegisterBackendHook();
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/gpu.dpms-hook", RegisterDpmsHookInitcall)

} // namespace duetos::drivers::gpu
