# Graphics Drivers

> **Audience:** Driver authors, compositor authors
>
> **Execution context:** Kernel — IRQ + process; pixel ops in compositor pass
>
> **Maturity:** virtio-gpu v0 scanout; the Intel and AMD ring paths are
> written but have never run on a real GPU. Intel bring-up verifies its
> ring itself (store, batch, 2D fill) and keeps it only for a verified
> fill; AMD has a boot self-test. Under QEMU both are skipped. Real Intel
> or AMD graphics use the firmware framebuffer with CPU drawing; NVIDIA
> Turing+ diagnostic probe + GSP firmware staging only (PFIFO submission
> is gated on GSP boot); Vulkan ICD v1 (CPU-side lifecycle, command tape
> replay, scanout-backed clears, CPU triangle rasterizer, AND
> SPIR-V interpreter wired into `vkCmdDraw` via the shader hook).

## Overview

The DuetOS graphics stack:

```
[ App pixel ops ]                  user32/gdi32 -> SYS_WIN_*/SYS_GDI_*
        |
[ Kernel compositor + WM ]         kernel/drivers/video/
        |
[ Framebuffer / scanout ]
        |
[ GPU driver ]                     kernel/drivers/gpu/{virtio-gpu, intel, amd, nvidia}/
```

The compositor is in-kernel for hot-path latency. Userland reaches it
through `SYS_WIN_*` (window lifecycle) and `SYS_GDI_*` (pixel
primitives). See [Compositor and Window Manager](../subsystems/Compositor.md).

## virtio-gpu v0

`kernel/drivers/gpu/virtio_gpu.{h,cpp}` (referenced from
`kernel/drivers/video/`).

- Establishes the virtio device, maps the framebuffer scanout
  resource. Bring-up (`VirtioGpuBringUp`) requires and accepts
  `VIRTIO_F_VERSION_1` (feature bit 32, mandatory on the modern PCI
  transport, like every other DuetOS virtio driver) and accepts
  `VIRTIO_GPU_F_EDID` when the device offers it (no VIRGL). The controlq size is the
  largest power of two <= min(device cap, 32); a device whose cap is
  below 2 is refused, because every command is a desc 0 -> desc 1
  chain, and the driver wraps its ring indices at the size it
  programmed (it used to wrap at 32 even when the device capped the
  ring lower).
- 2D scanout cycle: write pixels, request a `RESOURCE_FLUSH`, present.
- The probe ignores a capability window shorter than its structure
  (common_cfg below 0x38 bytes, notify below the 2-byte doorbell), the
  same floor the generic virtio transport applies, and uses the first
  usable instance of each type. A re-probe reuses identical MMIO
  windows instead of growing the non-reclaiming MMIO arena.
- **Driver-domain restart** (`domain restart drivers/gpu`): `GpuShutdown`
  calls `VirtioGpuShutdown`, which resets the device and, once the
  reset reads back complete, drops the controlq and scanout state (the
  five controlq pages are kept and re-zeroed by the next bring-up). The
  scanout backing the CPU framebuffer maps at the scanout's geometry is
  preserved, and the restarted `GpuInit` re-creates the scanout on it
  (`VirtioGpuRestoreScanout`): same geometry, same pixels, nothing
  allocated or freed, and the framebuffer is not rebound, so its
  compose shadow stays sized right and no compose blit can be copying
  into freed memory. A backing the framebuffer does not map is retired
  and freed on a later scanout call. A fresh scanout is refused while a
  preserved backing awaits its restore, and a failed restore leaves the
  framebuffer drawing into it. The probe's own
  reset does the same, so a re-probe can never leave `BringUp` or
  `SetupScanout` reporting a configuration the device forgot. A restart
  also recovers a faulted controlq, and the driver asks for it itself: a
  command may take 500 ms (50 ms while the kernel panics); past that, or on
  a malformed reply, the queue is poisoned and `MarkControlqFaulted` marks
  the `drivers/gpu` domain. The heartbeat restarts it within about 5 s and
  parks it after 5 restarts in 60 s, after which `domain restart
  drivers/gpu` is manual again. A device that never completes its
  reset fails the teardown (`Timeout`, domain stays Stopped) and keeps
  every buffer it may still own. A restart leaves Intel / AMD / NVIDIA
  ring state as it is (their Bringup is once per boot).
- **Restart serialisation (drivers/gpu domain lock).** One recursive,
  owner-tracked lock (`kernel/drivers/gpu/gpu_domain.{h,cpp}`, core in
  `gpu_domain_lock.h`) covers the whole domain. `GpuShutdown` and
  `GpuInit` hold it for the entire restart; every public virtio-gpu
  entry point, `DisplaySetMode`, `DpmsSetState` / `DpmsReapply` and
  `GpuSnapshot` take it too, and `SubmitControlq` refuses a command from
  a non-holder. Every acquire is bounded: a restart and `DisplaySetMode`
  wait up to 1 s (`kGpuDomainRestartBudgetNs`) and then fail visibly
  (`Busy` / `false`); flush, DPMS and `GpuSnapshot` wait up to 250 ms
  (`kGpuDomainWaitBudgetNs`) and then fail visibly (a dropped flush queues
  one full redraw for the next flush, a DPMS request is vetoed). Nothing waits without a bound, so a restart
  and the compositor cannot deadlock. Lock order is `CompositorLock` ->
  domain lock. In a kernel panic the acquire is one non-recursive
  attempt, so the BSOD present never re-enters a command the panicking
  CPU interrupted. Record readers use `GpuSnapshot(index, &copy)`
  instead of `GpuCount()` + `Gpu(i)`, which could assert when a restart
  dropped the table in between; `Gpu()` asserts the lock is held.
  Proofs: `gpu_domain_lock` and `virtio_gpu_scanout_lifetime` host
  tests, the boot `[gpu-domain-selftest]`, and
  `tools/test/gpu-restart-stress-smoke.sh` (cmdline
  `gpu-restart-stress=1`: 16 restarts against a flush task and a
  modeset/DPMS task).
- **DPMS survives a restart and a modeset.** Both re-create the scanout
  enabled; the domain init and `DisplaySetMode` then call `DpmsReapply()`,
  which pushes the bookkeeper's low-power state back into the backends
  (see [DPMS](#dpms-display-power-management)).
- **`GpuInit` never resizes a live framebuffer.** The boot desktop
  composes before `GpuInit` runs, and the compose shadow
  (`framebuffer.cpp`) is sized at the first compose and dropped only by
  `DisplaySetMode` under `CompositorLock`. A fresh virtio-gpu scanout is
  therefore created at the live framebuffer's geometry (the device's
  `GET_DISPLAY_INFO` size, capped at 1024x768, is used only when no
  framebuffer is live), and the rebind refuses a geometry change.
  Before this a restart after a modeset to 800x600 rebound the
  framebuffer at the device's size and the compositor wrote past the
  shadow.
- **One device per driver.** `GpuInit` probes every virtio-gpu
  function, but the driver state describes one. A probe of a second
  function while the bound one has a live or poisoned controlq resets
  only the new function and leaves the driver, its layout and the
  display on the bound one; the probe reports it as `left_unused` and
  `GpuInit` neither brings it up nor binds it (it used to, and a restart
  painted the boot test pattern over the live desktop:
  `virtio_gpu_second_function` host test). A function whose controlq never
  came up is taken over. A re-probe of the bound function that finds no usable
  common_cfg resets nothing and changes nothing.
- **Multi-head** — see [virtio-gpu multi-head](#virtio-gpu-multi-head).
- Not the default smoke GPU: `tools/qemu/run.sh` boots QEMU's standard
  VGA (Bochs VBE). Exercise this driver with
  `tools/qemu/run.sh <iso> -vga none -device virtio-vga`.

The compositor presents through this scanout: `WindowCompose`
collects per-window dirty rectangles, paints them into the
framebuffer-backed back buffer, and a `RESOURCE_FLUSH` IOCTL marks
the rectangle as the current scanout image. EDID parsing, CVT
timing, and CEA-861 extension blocks are decoded; mode-set
negotiation against a vendor-specific (Intel/AMD/NVIDIA) GPU driver
is roadmap work, but **runtime resolution change** works on virtio-gpu
(2026-06-08, F-029), on Bochs VBE, QEMU's default VGA (2026-12), and on
VMware SVGA II (2026-12) —
see [Runtime modeset](#runtime-modeset-virtio-gpu-vmware-svga-ii-and-bochs-vbe-f-029).

### virtio-gpu multi-head

`kernel/drivers/gpu/virtio_gpu_heads.{h,cpp}` feeds the display-connector
topology (`display_connector.cpp`, `modeset.h`) from the device:

- Each scanout in `virtio_gpu_config.num_scanouts` (at most 4, the
  topology's capacity) gets one `Virtual` connector, registered once and
  kept across driver restarts. Head 0 adopts the connector `modeset.cpp`
  synthesises for a live scanout, so that display is never listed twice.
- Hot-plug: the ui-ticker polls `events_read` in its 1 Hz pass (one MMIO
  read) and acks `VIRTIO_GPU_EVENT_DISPLAY` through `events_clear`. On an
  event, or after a driver restart, it re-reads `GET_DISPLAY_INFO`, diffs
  the enabled heads and calls `DisplayHandleHotplugEvent` for each change
  with the head's `GET_EDID` bytes (CVT fallback when the host has none).
- Secondary heads **mirror** the primary: `SET_SCANOUT` binds them to the
  scanout-0 resource, and each `RESOURCE_FLUSH` presents to all of them.
  Mirrors follow DPMS, are re-bound when a modeset re-creates the
  resource, and are dropped by a completed device reset (the next sync
  re-binds them). An extended desktop is not implemented (GAP: needs
  per-head compositor outputs).
- Threading: the topology has no lock, so every topology change runs in
  `VirtioGpuHeadsPoll` on the ui-ticker under `CompositorLock`; `GpuInit`
  and `GpuShutdown` only raise a resync request.
- Sentinel: `[display] heads=N connected=M primary=virtio-K mirror=0x..`
  on the first sync and on every change (N and M come from the topology).
- Settings -> Display lists the heads ("Display 2: 1280 x 800").
- Proofs: `virtio_gpu_heads` (real bridge + topology, fake device) and
  `virtio_gpu_scanout_lifetime` (driver primitives, fake controlq) host
  tests; `tools/test/virtio-gpu-multihead-smoke.sh` boots
  `-device virtio-vga,max_outputs=2` and expects `heads=2 connected=1`
  (a headless QEMU enables one output; a live second head needs a QEMU UI).

### Runtime modeset (virtio-gpu, VMware SVGA II and Bochs VBE, F-029)

**Boot default.** The ISO and installed disks boot at **1280x800x32**,
falling back to 1280x720x32 and then 1024x768x32, on BIOS and UEFI
alike. GRUB's `multiboot2` command copies the kernel's Multiboot2
framebuffer request (`boot.S`, 1024x768x32) into `gfxpayload` as
`1024x768x32,1024x768,auto`, replacing anything grub.cfg set before it,
so the list is assigned again after every `multiboot2` line, in the
`duetos_heap_headroom` function each entry already calls there
(`boot/grub/grub.cfg`; `kernel/fs/boot_slot.cpp` writes the same for
installed disks). The assigned list is
`1280x800x32,1280x720x32,1024x768x32,1024x768,auto`: the two better
modes in front of GRUB's own value. The generic tail is required, not
decoration. At `boot` a PC-BIOS GRUB sets `<gfxpayload>;text` (UEFI:
`;auto`), so a list of 32-bpp modes only drops a VBE without them to VGA
text and the kernel logs `[video/fb] unsupported framebuffer type=0x2`;
QEMU `-vga cirrus` (24 bpp at most) did exactly that until the tail was
restored, and now comes up at 1024x768 with `bpp=0x18` as it does from
the bare `boot.S` request. That request stays at 1024x768 as the
fallback for every other grub.cfg (the generated ones in `tools/`, which
is why the smokes still run at 1024x768).
`tests/host/test_grub_video_mode.cpp` models the statement order for the
ISO file and for the real generator's output, compares the two, and
models GRUB's choice per firmware and adapter (32-bpp VGA, a 24-bpp-only
VBE, a panel with none of the named sizes); the boot log line is
`[video/fb] online ... 0x500x0x320`.

**virtio-gpu.** `VirtioGpuResetScanout(w, h)`
(`kernel/drivers/gpu/virtio_gpu.cpp`)
changes resolution at runtime by tearing the live scanout down and
rebuilding it: `SET_SCANOUT(resource=0)` (detach) → `RESOURCE_UNREF`
→ the canonical `RESOURCE_CREATE_2D` / `ATTACH_BACKING` /
`SET_SCANOUT` sequence at the new size. The old backing is retired,
not freed: it is released only once `FramebufferGet()` has moved off
it. It feasibility-probes the new contiguous backing **before**
touching the live resource, so an allocation failure leaves the old
mode on screen.

A failed teardown command never leaves `ready` set over a dark
scanout. A refused detach leaves the old mode bound. If the detach
was ACKed but `RESOURCE_UNREF` was refused, the old resource is
re-bound (`SET_SCANOUT(rebind)`) and the old mode stays live. If that
re-bind also fails, or either command times out (controlq faulted),
the scanout is marked down: `ready = false`, the resource's UNREF is
queued for the next setup, and the old backing stays allocated
because the CPU framebuffer still maps it.

**VMware SVGA II** (PCI `15AD:0405`): see
[VMware SVGA II](#vmware-svga-ii) below.

**Bochs VBE** (QEMU `-vga std`, PCI `1234:1111`;
`kernel/drivers/gpu/modeset_bochs.h`). The mode is programmed through
the VBE ports and the framebuffer is re-bound to the same linear
aperture at the new geometry, with PAT write-combining re-enabled.
- It is offered only when the live framebuffer starts inside that
  device's BAR0 and the mode fits in the BAR from there. With a second
  GPU owning the firmware framebuffer the ports would reprogram one card
  while the other card's aperture was re-bound, so that case is refused,
  as are a BAR of unknown size, safe mode and `nomodeset`.
- The probe result is cached, except "the GPU table is busy" (a
  driver-domain restart in progress), which is retried on the next call
  instead of disabling modeset for the whole boot.
- A refused mode write or a failed re-bind puts the controller back on
  the previous mode (`kRecoveredPrior`). If that fails as well the result
  is `kFailedFrameLost` (all backends): the device was touched and the
  picture is gone, so the caller owes a frame. Plain `kFailed` means
  nothing was touched.
- The header is device-free (templates over a small backend), so
  `tests/host/test_modeset_bochs.cpp` runs the real probe, refusals,
  apply sequence and both rollbacks against a fake controller.
- A restart of the `framebuffer` driver domain brings back the boot-time
  geometry while the controller stays in the mode it was last programmed
  to. `DisplayResyncFramebufferAfterRestart()` reads that mode back from
  the controller and binds the framebuffer to it. It reads the
  registers, not the coordinator's cache: a cached 1920x1080 bound over
  a scanout that something else left at 1024x768 fills the screen with
  garbage. The cache is only the fallback for registers that read
  0 x 0, and a controller that is not at 32 bpp is left alone.
- The domain's init hook is the whole restart cycle
  (`FramebufferTeardown` + `FramebufferReinit` + resync under one
  `CompositorLock` hold; the teardown hook is a no-op, like `pci`), so
  no compose is in flight when the surface goes away.
- `FramebufferReinit` binds from a copy of the boot surface taken by the
  first `FramebufferInit`. The Multiboot2 info is only readable through
  the low identity map, which SMP bring-up locks down, and re-reading it
  made a runtime `domain restart framebuffer` page-fault the kernel.

A restart frees the compose shadow and the presented snapshot
(`FramebufferTeardown` calls `FramebufferDropComposeBuffers` when no
compose is in flight); until 2026-12-22 each restart forgot both, about
8 MiB of contiguous frames at 1280x800
(`tests/host/test_fb_restart_frames.cpp`).

GAP (virtio-gpu, not Bochs): every `framebuffer` domain restart freezes
the picture until the `drivers/gpu` domain is restarted too. The
teardown clears the present hook, the re-init binds the firmware
surface, and `DisplayResyncFramebufferAfterRestart` returns early while
a virtio scanout is ready; only the GPU init path binds the scanout and
installs the hook again. After a runtime modeset the framebuffer is also
left on the boot geometry (`BindFramebufferToScanout` refuses a geometry
change) — revisit with the GPU-domain restart work.

**Coordinator.** `DisplaySetMode(w, h)`
(`kernel/drivers/gpu/modeset.{h,cpp}`) picks the backend, re-binds the
framebuffer and calls `FramebufferDropComposeBuffers` (free the
old-sized compose shadow + presented-snapshot so `BeginCompose`
re-allocates at the new geometry). Selectable modes
(`kDisplayStandardModes`): 800x600 / 1024x768 / 1280x720 / 1280x800 /
1440x900 / 1600x900 / 1920x1080.

**One way in, with the relayout.** The coordinator does not move
windows, and nothing calls it directly. `DesktopSetResolution(w, h,
&geometry_changed)` (`kernel/drivers/video/widget.cpp`) is the single
entry point: it calls `DisplaySetModeDetailed` and, when the live
geometry is no longer what it was on entry, `DesktopRelayoutAfterModeChange(old_w,
old_h)`. Its callers are Settings (apply, the auto-revert, the
saved-mode restore) and the admin shell command `vbe W H`, each under
`CompositorLock` and outside a compose pass.
`tools/test/test-modeset-single-path-contract.py` keeps `VbeSetMode`,
`FramebufferRebind*` and `DisplaySetMode*` from growing a second caller
(the only others are the GPU driver-domain self-test and its opt-in
stress rig).

The relayout moves windows that would be off screen or have their title
bar outside the work area (and shrinks one larger than the work area),
makes maximized windows fill the new work area, keeps a snapped window's
share of it, fits restore bounds, lands running tweens first, re-anchors
the taskbar, dismisses what was anchored at old-screen coordinates (an
open menu, the snap popover, both tooltips, the calendar, the network
panel, the volume flyout, the tray flyout and the Control Center) and
pulls the pointer back on screen. The start menus, the quick launcher
and the Alt-Tab HUD place themselves from the live screen on every paint
and stay open. A Win32
`TrackPopupMenu` popup that is closed this way is answered with
"cancel": the menu itself reports a close that was not a pick to its
opener (`MenuSetCancelNotify`, `kernel/drivers/video/menu.h`), so no
closer can leave the waiting call hung. A border resize in progress ends
(`DesktopRelayoutTakeHappened`): the rectangle it latched at its press is
for the old screen. Gadgets and desktop icons place themselves from the
framebuffer on every paint. The geometry rules are pure (`window_refit.h`,
`tests/host/test_window_refit.cpp`); `DesktopRelayoutSelfTest` runs the
whole function at boot on three scratch windows (normal with a running
tween, maximized, snapped) and prints `[desktop-relayout-selftest] PASS`.

**Shell `vbe`.** `vbe` prints the controller's current and maximum
mode. `vbe W H` sets W x H x 32 through `DesktopSetResolution`, so it
behaves like a Settings apply without the confirm timer: windows are
re-laid out, safe mode and `nomodeset` refuse it, and the mode is not
saved across reboots. Other depths are refused (the runtime path
describes 32-bpp surfaces). Until 2026-12 it programmed the controller
and re-bound the framebuffer itself, without the compositor lock or a
relayout.

**Settings ▸ Display.** `,`/`.` select, `M` apply, `K` keep; with the
mouse, click a row to select it, click the selected row (or the action
line) to apply. A mandatory **revert-timeout** auto-reverts an applied
mode after 10 s unless confirmed. The return runs from
`SettingsDisplayTrialTick()` on the win-timer task (compositor lock
only; it sleeps until `SettingsDisplayTrialNextDue()` or an earlier
deadline of its own, and Apply wakes it), outside the compose pass (rebinding the FB mid-compose would
corrupt the frame), and that task repaints whatever owns the screen
(desktop, login panel or console) on the pass the screen lost its
picture. The
1 Hz `UiTickerTask` calls the same check after its disk work (log flush,
session save, drive walk) and is no longer the only caller: a stalled
disk must not keep an unreadable mode on screen.
- **The windows come back with the mode.** Apply takes a layout hold
  (`DesktopLayoutHoldBegin`, rule in `window_refit.h`): the relayout that
  lands back on the old geometry gives every window its old rectangle
  and restore bounds, unless the user moved or resized it during the
  trial. Keep drops the hold. While it is active a session save still
  writes the theme and every setting (the last save runs at power-off),
  but each window where it was before the trial
  (`DesktopLayoutHoldBounds`), so the trial layout never reaches
  `SESSION.CFG`. The save runs without the compositor lock;
  `DesktopLayoutHoldEpoch` is odd while a hold begins or ends, and a save
  that saw an odd or a changed epoch is thrown away. A second Apply during the 10 s keeps the first mode as
  the one to return to.
- **A double click does not confirm.** The action line turns into
  "Keep it?" under the pointer; a click there counts only
  once the double-click time or one second, whichever is longer, has
  passed since Apply, and until then the line is muted and states
  "Checking the new resolution (N s)" instead of asking. `K` is not held
  back, and it keeps the trial from every Settings panel
  (`SettingsDisplayKeepTrial`, called by `SettingsFeedChar`): the trial
  does not end when the panel changes. "Apply selected" offers `K` only
  while there is something to keep.
- **The trial asks for its frames.** The keep line shows the seconds
  left, and nothing composes while the pointer rests.
  `SettingsDisplayTrialFrameDue` says when the line would read
  differently (a whole second less, or the click guard ran out), and
  `SettingsDisplayTrialNextDue` when that is next; the win-timer task
  sleeps until then and composes the desktop when the desktop owns the
  screen. At most eleven frames a trial. The toast that names the key
  lives as long as the trial (10 s, by time), on every Settings panel.
  A pointer that goes to another row, or onto or off the action line,
  asks through the same call, so the highlight appears with its packet.
- **A switch leaves a black surface.** The Bochs mode set lets the
  adapter clear the video memory (`NOCLEARMEM` is left out of that one
  enable write; DPMS and the capability query keep it), so the old frame
  never stands at the new pitch. The moment before, with the controller
  off, is black as well (see [DPMS](#dpms-display-power-management)).
  Other backends have no such clear:
  `DesktopSetResolution` fills and presents black before it
  returns; Settings notes that it owes a frame, and the mouse reader asks
  for it at the end of the packet that applied (a mouse packet composes
  only for changes it knows of).
- **The keep line is read on every theme.** Its text takes the surface's
  warning colour only where that reaches 4.5:1 on the fill it is drawn
  on (the body, or the hover band), otherwise the body ink; a 3 px bar in
  the warning colour on the leading edge marks it everywhere
  (`contrast.h`). The hover band changes the fill and never the ink.
- **The action line is one 24 px control.** Without a trial it is a
  button as wide as its label and its key (`ModeActionWidth`); during one
  it is the whole row. Shape and hit rectangle are the same
  (`HitModeList`), with a 4 px gap above and below. High Contrast has no
  fills: a 1 px outline, 2 px under the pointer. A pointer that rests on
  the line while the layout or the scroll offset moves is hit-tested
  again (`RehitModeHover`), so the highlight never claims a click that
  would land elsewhere. `Draw` compares the scroll offset with the one it
  drew last: a wheel packet composes before the panel sees the pointer.
  A muted ink that does not reach 4.5:1 (the key on Amber) becomes the
  ink of the text beside it, never a stronger one.
- **The return says why.** The toast of the automatic return is a
  warning and stays three times the default; on the bitmap-font themes a
  toast keeps the theme's ink only where it reaches 4.5:1 on its panel
  (`PickReadableInk`, `contrast.h`: High Contrast drew white on yellow,
  Duet Classic white on teal at 1.86:1). The hover Settings latched is
  forgotten when the windows move.
- The whole path (apply, keep, return, relayout, popup, autosave,
  double click, the task that carries the return) runs on the host over
  the kernel's own functions: `tests/host/test_display_trial_return.cpp`.
- A row acts on a click: the press latches the row and the release must
  land on the same row. Settings takes pointer input only while it is
  the visible, topmost window under the cursor (`SettingsMouseInput`); a
  closed Settings window is only hidden and keeps its client rectangle,
  so without that gate a double-click on the desktop where a row used to
  be switched the display mode.
- **The kept mode survives a reboot.** `K` records the mode and the 1 Hz
  session autosave writes `display.mode=WxH` to `SESSION.CFG`; an
  applied but unconfirmed mode is never written. On the next boot the
  ui-ticker applies it once, when the desktop owns the screen, if the
  mode list offers it and a modeset backend exists. A value the list
  does not offer is dropped; a mode that fails to apply is forgotten so
  it cannot fail on every boot; with no backend on this boot the key is
  kept for a boot that has one. The rules are pure
  (`kernel/apps/settings_saved_mode.h`,
  `tests/host/test_settings_saved_mode.cpp`); the boot self-tests click
  Keep for real and round-trip the key through `FormatPayload` /
  `ApplyOne`.
- **So does the window layout.** `win.*` rectangles are saved on the
  kept screen, but session restore runs while the boot mode is still
  live and can only place windows clamped to it. While the saved mode is
  still owed, the rectangles from the file are held
  (`SessionRestoreApplyHeldWindows`, `kernel/core/session_restore.cpp`):
  saves keep writing them instead of the clamped live ones, and the
  ui-ticker applies them, size first, on the tick the saved mode went
  live or was given up for this boot.
A backend that cannot switch reports `DisplayModesetAvailable() == false`
and the panel falls back to the read-only info it always showed. See
[Design Decisions](../reference/Design-Decisions.md) (F-029 entry and
"Default video mode is set after `multiboot2`").

## VMware SVGA II

`kernel/drivers/gpu/svga2.{h,cpp}` drives PCI `15AD:0405`: the display of
VMware Workstation / Fusion / ESXi, VirtualBox with the VMSVGA
controller, and QEMU `-vga vmware`. Written from VMware's public SVGA
Device Developer Kit.

- **Takeover.** `GpuInit` negotiates `SVGA_ID_2`, maps the command FIFO
  (BAR2) and programs the live framebuffer's own size, so nothing
  resizes at boot. Every size and offset the device reports is checked
  against its BARs. If the live framebuffer is not in this adapter's
  memory or a check fails, the registers go back (a locked scanline
  length included) and the firmware framebuffer stays in use. Safe mode and `nomodeset` skip it.
- **Drawing.** The CPU draws into the linear framebuffer (BAR1). The
  present hook queues one `SVGA_CMD_UPDATE` per dirty rectangle. The
  driver keeps its own write position and validates the read position
  the device publishes. A FIFO the host stops reading costs one bounded
  wait; updates are then dropped until there is room, and the next one
  covers the whole screen.
- **Mode setting.** `DisplaySetMode` goes through `Svga2ApplyMode`,
  limited by the device's maximum size and its video memory; a refused
  mode puts the previous one back. If that fails too, a screen DPMS had
  switched off stays off.
- **DPMS.** Off clears `SVGA_REG_ENABLE`, which hands the screen to the
  adapter's VGA half; that half's palette is set to black first, or it
  would decode the desktop's pixels as VGA memory. On programs the mode
  again and sends the whole screen. A guard prompt that holds the screen
  learns at once that its pixels are gone (`FramebufferPixelsLost`, before
  DPMS reports On); the next `Svga2Poll` has the
  compositor blit every pixel again: the VGA half owned the video memory
  in between, and an idle desktop has no damage of its own. A driver
  restart in between keeps that request. QEMU's adapter
  answers the Bochs VBE ports too, for its VGA half, and
  `display_power.cpp` drives both; the Bochs path asks for the same
  repaint, so only the host test shows whether this one works.
- **Busy domain.** A present that cannot get the drivers/gpu domain lock
  within its budget is dropped with one WARN. The next present or
  `Svga2Poll` sends the whole screen.
- **Panic.** `BsodRender` calls `DisplayLightForPanic()` before it draws,
  so a screen DPMS holds dark is woken on all three backends. A backend
  whose lock another owner holds stays as it is. No tick runs after this,
  so the SVGA II panic present waits, bounded, for one host refresh and
  sends the whole screen again. Proven by the host test only.
- **After a mode write** QEMU drops the updates it read before its first
  refresh. The driver sends the whole screen once more when the host has
  refreshed, from the next present or from `Svga2Poll` on the ui-ticker.
- **Evidence.** Boot log: `[svga2] online mode=... first-update=done`
  (the host consumed the first command). `gpu` in the shell prints the
  mode, the updates queued and lost, and the bytes the host has not read
  yet. A QEMU `screendump` reads video memory directly and does not
  prove that updates arrive.
- **Proofs.** `tests/host/test_svga2_display.cpp` runs the driver
  against a device model, with and without the extended FIFO;
  `tools/test/svga2-smoke.sh` runs the restart stress under
  `-vga vmware`.
- **Not verified:** VMware and VirtualBox themselves.
- **GAP:** no hardware pointer (`SVGA_CMD_DEFINE_ALPHA_CURSOR`).
  `cursor.cpp` has no backend hook and QEMU does not implement the
  command, so the pointer is drawn in software.

## GPU Discovery

`kernel/drivers/gpu/` walks the PCI device list at boot:

- Identifies Intel iGPU (Gen9+ recognised), AMD Radeon (GFX9+
  recognised), NVIDIA (Turing+ recognised).
- Maps BAR0, reads vendor ID registers and, unless `nomodeset` or
  `hw-safe=1` is set, attempts vendor bring-up.

## Discrete GPU driver scaffolds

Each tier-1 vendor now has a dedicated driver TU under
`kernel/drivers/gpu/`:

- `intel_gpu.{h,cpp}` — Gen9..Gen13 register map and **live RCS
  bring-up** at MMIO 0x2000. `Bringup` allocates a 4 KiB DMA-
  coherent ring, maps it into the GGTT (no mapping: `Unsupported`, and
  no ring register is written), programs
  `RCS_CTL=0 → RCS_TAIL=0 → RCS_HEAD=0 → RCS_START=ring GGTT address →
  RCS_CTL=length|enable`, walks `RCS_TAIL` past 64 `MI_NOOP`
  instructions, then bounded-polls `RCS_HEAD` (100 ms wall-clock
  OR 1 Mi iterations, whichever first) until head catches tail.
  When it does, `[gpu/intel/rcs] ring online …` is emitted. On
  timeout the ring is disabled (CTL←0), a `kGpuRingBringupFail`
  probe fires with the last-seen `RCS_HEAD`, the buffer is freed
  (quarantined if the engine does not confirm it is idle),
  and one `KLOG_WARN` summarises the failure.
  A live ring is verified at once, still inside `Bringup` and so in
  release builds too: a store, a batch, an offscreen 2D fill. The
  compositor's fills are the ring's only user, so **the ring is kept
  only if the fill was verified**. Otherwise, and when a later
  submission times out, the ring is stopped and stays given up for the
  boot: after a `drivers/gpu` restart `Bringup` returns `Unsupported`
  before any register write. Every path that gives the ring up releases
  render and GT forcewake, so the GT can enter RC6.
  `RCS_HEAD` carries a wrap count in bits 31:21, so every comparison with
  `RCS_TAIL` goes through `RingHeadReached`. The
  `intel_ring_live` host test drives all of this against a fake GT;
  no real Intel GPU has run it.
  **`IntelRcsStoreImmProbe`** then appends one `MI_STORE_DWORD_IMM`
  packet (`opcode=0x20 << 23 | GGTT bit 22 | length=2`, address bits 31:0,
  address bits 63:32, data) to the ring, bumps `RCS_TAIL` past
  it, polls `RCS_HEAD` again, and reads back the 32-bit value
  the engine was told to store into a DMA-coherent scratch
  dword. On real Intel silicon a successful read-back is concrete
  proof that the engine is executing the opcode stream — not
  merely advancing past `MI_NOOP`s, which a wedged engine could
  do without honouring real work.
  `IntelRcsRingSelfTest`, hooked to `DUETOS_BOOT_SELFTEST`, submits
  nothing: it reports what `Bringup` read back, as a structural
  sentinel — `[gpu/intel/rcs] selftest PASS (ring
  online, MI_STORE_DWORD_IMM verified, scratch=0xC0DEFACE)`,
  `selftest FAIL …`, or `no Intel device — skipped` — that CI
  greps for. QEMU's emulated `-vga std` / `-vga virtio` boots
  take the "skipped" path (vendor IDs 0x1234 / 0x1AF4, not
  Intel's 0x8086).
  `IntelBltColorFillProbe` then verifies an offscreen `XY_COLOR_BLT`
  read-back. Once that capability is true, `FramebufferFillRect` may
  submit solid fills into the compositor's physically-contiguous compose
  shadow through a cached GGTT mapping and serialized ring owner.
  Geometry/format validation and the existing CPU loop remain the fallback.
  The firmware scanout aperture is not touched, and `FramebufferBlit`
  stays on CPU until its GDI source pool has an equivalent physical-surface
  descriptor.
- `amd_gpu.{h,cpp}` — GFX9+ driver that opportunistically maps
  BAR5 (the register file lives there, not at BAR0 like Intel),
  reads `mmGRBM_STATUS` / `mmRLC_GPM_STAT`, probes the
  firmware-loader for the six standard AMD GFX microcode blobs
  (`gfx_pfp.bin` / `gfx_me.bin` / `gfx_ce.bin` / `gfx_mec.bin` /
  `gfx_rlc.bin` / `sdma.bin` under the open-firmware path
  policy), and on `Bringup` allocates a 4 KiB DMA-coherent CP
  ring buffer (Zone::Dma32) + programs `mmCP_RB0_BASE` /
  `mmCP_RB0_BASE_HI` / `mmCP_RB0_CNTL` (encoded as
  `log2(ring_dwords)-1` | `block-size`; the CP owns RPTR). Each
  register is read back; a readback mismatch fires
  `kGpuRingBringupFail` (carrying a packed which-register-
  mismatched bitmap as `value`), drops a `KLOG_WARN`, frees the
  buffer, and disables the ring. On success the ring buffer is
  retained for the lifetime of the boot. On GFX9, `Bringup`
  streams PFP/CE/ME firmware when all the required blobs are present and
  writes no CP or RLC register on a partial set. GFX10/GFX10.3 fetch their
  CP images from memory (`CP_*_IC_BASE`), which is not implemented, so
  their ring stays inert. After a complete direct
  upload, `AmdCpWriteDataProbe` emits a PM4 `PACKET3(WRITE_DATA)` cookie
  to a Zone::Dma32 scratch page, polls RPTR with a bounded timeout,
  and verifies the read-back. GFX11+ remains PSP-gated.
  `AmdCpRingSelfTest` hooked to `DUETOS_BOOT_SELFTEST` emits one of seven
  exact sentinels (`AmdCpRingSelfTest` in `kernel/drivers/gpu/amd_gpu.cpp`):
  `[gpu/amd/cp] no AMD device — skipped` (QEMU `-vga std` / `-vga virtio`
  boots), `[gpu/amd/cp] selftest PASS (safe-mode active; CP bringup skipped)`,
  `[gpu/amd/cp] selftest PASS (<family> safety-gated; read-only GOP fallback)`
  (GFX11/GFX12/pre-GFX9/unknown),
  `[gpu/amd/cp] selftest PASS (registers programmed, firmware-pending)`,
  `[gpu/amd/cp] selftest PASS (ring online, PM4 WRITE_DATA verified, scratch=0xC0DEC0DE)`,
  or one of two FAIL sentinels (`kBootSelftestFail`):
  `[gpu/amd/cp] selftest FAIL (PM4 WRITE_DATA readback=<hex>)` vs
  `[gpu/amd/cp] selftest FAIL (AMD device present, CP not programmed)`.
- `nvidia_gpu.{h,cpp}` — Turing+ scaffold. `Probe` reads
  `PMC_BOOT_0` / `PMC_BOOT_42` / `PMC_BOOT_8` (chip /
  SKU / stepping), `PMC_INTR_EN_0` / `PFIFO_INTR` /
  `PBUS_INTR_0` (engine + bus liveness), and `PFB_PRI_RD`
  (memory-subsystem decode), then walks the firmware-loader for
  the GSP blobs under the open-firmware path policy: the chip's own
  `gsp_tu10x.bin` / `gsp_ga10x.bin` / `gsp_ad10x.bin` /
  `gsp_gb20x.bin`, then `gsp_rm.bin` (the fallback), `gsp_log.bin` and
  `bootloader.bin`. Pure
  observation — not a single register is written, because
  unlike Intel (no firmware needed for `MI_NOOP`) and AMD (a few
  configuration writes are safe without microcode) NVIDIA
  Turing+ requires the GSP RPC ring alive before any host-side
  write to a PFIFO / PGRAPH register is safe. `Bringup` stays
  scaffold/`Unsupported` for the same reason — the smallest
  meaningful bring-up step is the GSP firmware push + RPC
  channel. The boot sequence and RPC schema are published in NVIDIA's
  `open-gpu-kernel-modules` and nouveau's GSP-RM code. The firmware
  container parser, WPR layout and message queues exist as software
  models; FWSEC, Booter, the RISC-V kick, the sequencer and INIT_DONE
  are not implemented, so GSP never boots (see
  [GPU Implementation Notes](../reference/GPU-Implementation-Notes.md)). `gpu.cpp` calls `Bringup` after `Probe`
  when the BAR0 decode is live and safe mode is off (the same gate
  as Intel/AMD), so a real NVIDIA boot logs the firmware validation,
  the WPR layout against the probed VRAM/BAR1 and the RPC ring
  allocation before it returns `Unsupported`. NVIDIA is therefore
  discovery + GSP staging only: no GPU register is written.
  `NvidiaGspSelfTest` hooked to
  `DUETOS_BOOT_SELFTEST` emits the structural sentinel CI greps
  for — `selftest PASS (device present, GSP RPC gated)`,
  `selftest FAIL (BAR0 decode failed)`, or `no NVIDIA device —
  skipped`. QEMU's emulated `-vga std` / `-vga virtio` boots
  take the "skipped" path.

Each driver exposes:

- `Probe(GpuInfo&)` — pure observation: register reads stored in
  the per-controller `GpuInfo` record. Called by
  `gpu::RunVendorProbe` after BAR0 is mapped.
- `Bringup(GpuInfo&)` — vendor-specific:
  * **Intel** walks `MI_NOOP`s through the Render Command Streamer
    and waits for HEAD to catch TAIL (the engine executes natively
    without firmware — see the `intel_gpu` bullet above).
  * **AMD** programs `CP_RB0_BASE` / `_BASE_HI` / `_CNTL` and
    read-back-verifies the writes (see the `amd_gpu` bullet
    above). On GFX9 it then uploads PFP/CE/ME microcode, which
    is implemented but unproven on silicon. Open: MEC firmware, the
    GFX10 upload through memory (`CP_*_IC_BASE`), and the
    PSP-gated GFX11/GFX12 (RX 7000 and 9000), which DuetOS leaves on the
    firmware framebuffer.
  * **NVIDIA** validates the staged GSP firmware, lays out the WPR,
    allocates and frees the RPC rings, and returns `Unsupported`
    without writing a GPU register (`// STUB:` at its phase-4 stop):
    the GSP boot needs a signed SEC2/FWSEC booter.
- `IsBroughtUp()` — diagnostic accessor.

`gpu.cpp` no longer hosts vendor-specific register pokes; it
dispatches into the per-vendor TUs and only retains
`NvidiaArchName` (used by the cross-vendor diagnostic line).

### Intel GSC firmware-image parser

`intel_gsc_fw.{h,cpp}` is a freestanding, clean-room parser for
the Intel Graphics System Controller (GSC) firmware-image
format used by Intel discrete GPUs (DG2 / Arc / Alchemist /
Battlemage) and recent integrated parts (Meteor Lake / Lunar
Lake). The format is the publicly-documented Flash Partition
Table (FPT) layout — a 32-byte `$FPT` header followed by an
array of 32-byte partition entries — that
[`intel/igsc`](https://github.com/intel/igsc) consumes when
pushing firmware updates to the GSC over MEI.

DuetOS's MEI driver (`kernel/drivers/mei/`) is a PCI scaffold with no
HECI protocol, so we cannot push an update. The parser is wired into `intel::Probe()` purely as a
diagnostic: if the operator drops a firmware image at
`/lib/firmware/duetos/open/intel-gsc/gsc.bin` (preferred) or
`/lib/firmware/intel-gsc/gsc.bin` (vendor namespace), the boot
log records:

- which partitions the image declares (`FTPR` / `OPRO` /
  `OPRC` / `IAFW` / `MDMV` / `GLUT` / `MFTP` / `DLMP` /
  `FPFS` / `PMCP`)
- the FITC version dwords
- whether a 16-byte ROM-bypass prelude precedes the marker
  (older Intel ME images) or not (modern GSC)
- a manufacturing-flag bitset that warns if `MFTP` / `DLMP`
  is present (test-only partitions; should not deploy)

The parser is fully covered by `IntelGscFwSelfTest`, which
runs at boot alongside the iwlwifi / Realtek / Broadcom
firmware-format self-tests. Bad-marker, oversized
`num_entries`, entry-array-overflow, single-bogus-span, and
manufacturing-flag-detection cases are all asserted.

When the HECI protocol lands, this parser becomes the
front-end of the GSC update path: per-partition manifest
validation (CPD/SHA-256 hash chain) plugs in at the same call
site, then the updater walks each partition payload over the
MEI HECI channel.

The PCI-side scaffold has landed in
`kernel/drivers/mei/mei.{h,cpp}`. It probes every Intel device
matching `(class=0x07 / subclass=0x80)` at boot, classifies the
device-ID into CSME / GSC / TXE / SPS roles, and maps BAR0 as
MMIO so a future driver can reach H_CSR / ME_CSR without
re-running the size probe. The `mei` shell command surfaces the
inventory. What's still needed to flip the GSC update path on:
the HECI bus protocol (H2M/M2H handshake, version negotiation,
per-client multiplexing).

`intel::Probe()` also looks up `guc.bin` and `huc.bin` under the
firmware loader's open-firmware path policy. The driver submits on
the bare render ring and needs no firmware for it. `guc.bin` and
`huc.bin` are only looked up and logged (they feed the existing
`fwtrace show` ring); GuC upload is not implemented.

## Compositor Primitives

The compositor exposes:

- `FramebufferPutPixel`, `FramebufferFillRect`, `FillRgba`
- `DrawLine`, `DrawCircle`, `DrawRoundRectOutline`,
  `DrawDropShadow`
- Window-chrome primitives (titlebar gradient, X-glyph close,
  taskbar gradient)

The DirectX DLLs (`d3d9` / `d3d11` / `d3d12` / `dxgi`) do not call
these. They are userland DLLs that draw in user mode (or, for D3D11,
through `SYS_VK_CALL`) and present with `SYS_GDI_BITBLT`.

See [DirectX v0 Path](../subsystems/DirectX.md).

## Damage tracking + present pipeline

`kernel/drivers/video/framebuffer.{h,cpp}` accumulates a
**single-bbox damage union** as primitives write pixels — every
pixel-write routes through `MarkDamage` which calls
`DamageRect::Extend` (the union math is shared with the host unit
test in `tests/host/test_damage_rect.cpp` via `constexpr`). The
compose-end blit copies only that union from the shadow surface to
the live framebuffer.

**At present time the union is promoted to a disjoint-rect list
when spatially-separated changes are detected.** `FramebufferEndCompose`
runs the content diff over the union; when it finds that the actual
changed pixels split into spatially-separated regions, it populates
the band list (count → `g_damage_rect_count`). `FramebufferPresent`
then takes the banded path: when `g_damage_rect_count > 0` it walks
the list and fires the registered present hook once per disjoint
rect; when the count is 0 it falls back to firing the hook once with
the bbox union. A frame with nothing painted (`damage.valid == false`)
short-circuits the hook entirely.

The band slicing / compaction / union math lives on **`DamageBandSet`
in `framebuffer.h`** — header-only `constexpr` state with no kernel
dependencies, the same arrangement `DamageRect::Extend` uses, so
`tests/host/test_damage_bands.cpp` exercises the code the kernel runs.
`Reset(height)` re-arms the band count from the current geometry each
frame; `Add(x, y, w, h)` slices the rect at band boundaries so a tall
rect never inflates the bands it only partially crosses; `Compact()`
moves the dirty bands to the front (idempotent) and returns the count.
`overflow` (a rect past the array on a surface taller than
`kDamageMaxRects * kDamageBandHeight`) and `> kDamageCoalesceBands`
dirty bands both route the consumer to a single bbox flush.

- **Direct backends** (firmware passthrough, Bochs VBE) — present
  hook is null; pixels are already on screen as soon as the shadow
  blit copies them. The damage rect still bounds the blit, so a
  cursor-blink frame on a 1920×1080 surface costs ~256 px instead
  of 2 megapixels.
- **virtio-gpu** — present hook calls `VirtioGpuFlushScanout(x, y,
  w, h)` with the damage rect, which runs `TRANSFER_TO_HOST_2D` +
  `RESOURCE_FLUSH` on just that subrect. The banded path is what
  removed the "D1 flicker": before it landed, a caret blink + clock
  tick on opposite ends of the taskbar coalesced into one fullscreen
  union and re-uploaded the entire scanout every frame; now each
  small region transfers independently.

After every `FramebufferPresent` call the damage union AND the
banded rect list are reset. Callers that paint straight into the
framebuffer behind the primitive API (rare: virtio-gpu's boot test
pattern is the only one today) can call `FramebufferAddDamage(x, y,
w, h)` to cover their writes for the next present.

`FramebufferReadDamage()` snapshots the current bbox union without
clearing it — used by tests + diagnostics. The banded-rect list is
internal and not exposed via a stable accessor today.

### Content-diff frame elision

The primitive-accumulated damage rect bounds where pixels *could*
have changed, but the desktop compositor (`DesktopCompose`)
unconditionally repaints the whole scene every pass — gradient,
wallpaper, console, windows, chrome — so its primitive damage is
always full-screen. That defeats the partial pipeline: the 1 Hz
ui-ticker recompose used to flush the entire surface every second,
which on virtio-gpu (VirtualBox) is the visible flicker and the
compositor-lock contention that made the mouse feel slow.

`FramebufferBeginCompose` allocates a second framebuffer-sized
buffer — the **presented-frame snapshot** — alongside the shadow.
`FramebufferEndCompose` compares the freshly-composed shadow
against the snapshot *within* the primitive-damage bound and
derives the **exact** changed bounding box, then blits / syncs /
presents only that. A recompose that lands pixel-identical output
(an idle desktop: same gradient, same clock minute, no caret
phase change) produces an empty diff — the blit and the
virtio-gpu round-trip are both skipped, and the snapshot already
mirrors the screen.

The ui-ticker composes only when something changed, and lifting the
pointer around its compose leaves a forced rect, so its own frames are
rarely `clean`. To check the elision, `gfx recompose [N]` composes the
unchanged desktop N times under one lock hold: all but the first should be
`clean`. The default theme's live CPU / FPS / task readouts change while a
slow (TCG) burst runs, so `tools/test/gfx-frames-clean-smoke.sh` boots
`theme=classic`, which has none.

The decision is **content-derived**, so it cannot freeze: a
paint path can never "forget" to mark itself dirty, because a
pixel that genuinely changed is found by the compare and one that
did not is correctly skipped. `DesktopCompose` is unchanged — the
elision lives entirely in the framebuffer compose path. (This is
why the earlier hand-set-dirty-bit gate, which froze PE apps that
repaint via the periodic tick, was reverted: PR #286 → #288.) The
first frame after (re)alloc syncs the whole surface into the
snapshot and presents in full so the "snapshot == live screen"
invariant holds unconditionally thereafter; if the snapshot
allocation fails the compositor degrades gracefully to a full
present every frame.

### Forced invalidation — direct-to-live writers

The content diff is blind to any writer that bypasses the compose
shadow. The cursor sprite is the main one: `MouseReaderTask` drives
`RestoreAt` / `DrawAt` **outside** a compose pass, so those pixels go
straight to the live framebuffer. `WindowRaise` is the other: on a
z-order change it posts a full-surface rect as a repaint guard.

Such writers declare their regions with
`FramebufferInvalidateSnapshot(x, y, w, h)`. The next `EndCompose`
force-blits shadow→live at each rect (erasing the writer's pixels with
the freshly-composed content) and re-syncs the snapshot there.

**The forced rects are then folded back into the published damage.**
That fold is load-bearing, not belt-and-braces: the snapshot re-sync is
precisely what makes the content diff report those pixels as
*unchanged*, so without the fold the forced blit lands on the guest's
live surface and never reaches a present-hook backend. On virtio-gpu
that was two visible bugs — a cursor move whose only damage was the two
sprite rects presented nothing (old sprite stranded on the host), and
`WindowRaise`'s z-order guard was a complete no-op. A frame whose only
change is a forced rect therefore counts as `partial`, not `clean`.

The corollary is a call-site contract: **invalidate only for writes
that actually landed on the live surface** (`FramebufferComposeActive()`
false). `CursorOverlayInCompose` paints into the shadow, so it does not
invalidate — doing so would ask for a forced blit + snapshot re-sync +
backend upload of the cursor rect on every single compose and destroy
the idle-frame elision.

**The writer also presents its own pixels.** Between composes nothing
else tells a present-hook backend about them, so on virtio-gpu and
SVGA II the pointer used to move on the host screen only when something
else on the desktop changed, and the boot splash was not shown at all.
`FramebufferPresentRect(x, y, w, h)`
hands one live rectangle to the hook; it does nothing without a hook or
during a compose. `cursor.cpp` calls it once the sprite is complete (one
rectangle for a normal move, two for a jump, none from `CursorHide`),
the splash calls `FramebufferPresent`. Tests: `test_cursor_present`,
`test_direct_draw_present`.

**The image guard's prompt is not a direct writer.** It is a composed
frame that then holds the screen (`FramebufferHoldScreen`): until it
closes, the primitives, composes and invalidations of everyone else do
nothing. Its paint drops the snapshot first, because the queued rects of
earlier direct writes are the only record that the live surface differs
from it. A driver whose video memory was lost calls
`FramebufferPixelsLost`, which also reaches the holder; the prompt is then
painted again and does not count as shown until it is. Test:
`test_desktop_compose_screen`.

The list holds 8 rects between composes (overflow merges into the
nearest existing rect), is drained by every `EndCompose`, and is
cleared by `FramebufferTeardown` / `FramebufferDropComposeBuffers` —
a pending rect there names the old geometry.

## Render statistics

`kernel/drivers/video/render_stats.{h,cpp}` accumulates per-frame
counters that the `gfx` shell command surfaces:

- `frames_composed` / `frames_presented` — totals.
- `ui_ticker_passes` — 1 Hz ui-ticker passes, composed or not; the sign
  that the ticker still runs on a desktop where nothing changes.
- `frames_clean` — present passes that skipped the flush because
  the compositor wrote nothing **or** the content-diff found the
  recompose pixel-identical to the presented frame. An idle desktop
  need not climb it: the ui-ticker composes only on a change (see
  "Content-diff frame elision").
- `frames_full` / `frames_partial` — split by ≥95% surface
  coverage. Heavy chrome frames (full window redraw) land in
  "full"; cursor / clock / hover frames in "partial". The split
  uses the TRUE dirty count, not the bbox area, so a banded
  present with two small spatially-separated rects is correctly
  classified `partial` even when its bbox would qualify as `full`.
- `dirty_pixels_total` — sum of per-rect dirty pixels (true area
  the GPU actually uploaded). For a banded present this is
  `sum(rects[i].w * rects[i].h)`; for a coalesced (single-rect)
  present it equals the bbox area. The earlier v0 path charged
  the bbox area unconditionally, which overstated by `bbox -
  sum(rects)` for spatially-separated changes.
- `bbox_pixels_total` — sum of union-bbox areas. The ratio
  `dirty_pixels_total / bbox_pixels_total` is the fraction of
  the bbox a backend without the banded path would have
  uploaded; the gap is what the banded path saves.
- `surface_pixels_total` — denominator for the "avg dirty
  fraction" per-mille the `gfx` command prints.
- `presents_banded` / `presents_coalesced` — split of presents
  by path. Excludes clean frames. `presents_coalesced > 0` +
  `presents_banded == 0` means the content-diff never produced
  a spatially-separated change set in the run (typical for a
  single-app workload).
- `max_band_count` — high-water mark of disjoint rects in any
  single present. Caps at `kDamageCoalesceBands` (6) before the
  framebuffer falls back to a single bbox.
- `last_damage_*` + `last_rect_count` — the most recently
  presented damage bbox and the rect count behind it, for
  diagnosis. `last_rect_count == 0` is a clean frame; `1` is
  coalesced; `>1` is banded.

Counter regressions are pinned by
`tests/host/test_render_stats.cpp` — clean / coalesced /
banded classification, full-vs-partial threshold under both
paths, `max_band_count` as a high-water mark, and
`RenderStatsReset` zeroing every field.

Only the compose-end and present-end paths bump counters, never
the per-pixel inner loops, so the per-frame cost is constant.

## Display info aggregator

`kernel/drivers/video/display_info.{h,cpp}` exposes a single
`Query()` that bundles framebuffer geometry, owning GPU
identification (vendor / family / tier / arch / BAR0), and
present-backend classification (`direct` / `virtio-gpu` /
`svga2` / `none`) into one struct. Used by the `gfx` shell command and
by the Vulkan ICD's `vkGetPhysicalDeviceProperties` /
`vkGetPhysicalDeviceMemoryProperties` queries (it's the
source of truth for vendorID, deviceName, framebuffer-sized
DEVICE_LOCAL heap, and `maxFramebuffer*` limits).

## Vulkan ICD (v0)

`kernel/subsystems/graphics/{graphics.h, graphics.cpp,
graphics_vk.cpp}` implements a CPU-side Vulkan 1.3 ICD subset.
Lifecycle calls succeed (no more `ErrorIncompatibleDriver`
sentinels); per-kind handle pools track live counts; the boot
self-test (`GraphicsIcdSelfTest`) drives the canonical
Instance → Device → Pipeline → CommandBuffer → Submit → Destroy
flow and asserts every pool returns to zero.

Implemented:

- Instance / PhysicalDevice / Device / Queue lifecycle.
- `vkGetPhysicalDeviceProperties` / `Features` /
  `MemoryProperties` / `QueueFamilyProperties` — properties
  sourced from `display_info::Query()` (vendor ID from PCI
  vendor name, device name composed as
  `DuetOS-vk-<vendor>-<family>`, framebuffer-sized
  DEVICE_LOCAL heap, 16 MiB HOST_VISIBLE+COHERENT heap).
- Instance / Device extension + layer enumeration (zero count
  — no extensions yet).
- `vkAllocateMemory` / `vkFreeMemory`, `vkCreateBuffer` /
  `vkBindBufferMemory`, `vkCreateImage` / `vkBindImageMemory`,
  `vkCreateImageView`. Host-visible memory is backed by
  kheap so `vkMapMemory` returns a real pointer the caller
  can read/write; `vkFlushMappedMemoryRanges` and
  `vkInvalidateMappedMemoryRanges` are no-ops because memory
  type 1 advertises HOST_COHERENT.
- `vkCreateRenderPass` / `vkCreateFramebuffer`.
- `vkCreateShaderModule` validates the SPIR-V magic word
  `0x07230203` (LE) and rejects with `ErrorInvalidShaderNV`.
  A v1 header walker then runs across every accepted blob and
  aggregates entry-point / capability / execution-mode /
  decoration counts; the result hangs off `VkGetShaderModuleInfoDuet`
  (DuetOS-only diagnostic accessor — non-spec).  The bytecode is
  run by the SPIR-V subset interpreter when a pipeline binds the
  module (see Known Limits below and [Vulkan ICD](../subsystems/Vulkan-ICD.md)).
- `vkCreatePipelineLayout`, `vkCreateGraphicsPipeline`,
  `vkCreateComputePipeline`.
- `vkCreateCommandPool`, `vkAllocateCommandBuffers`,
  `vkBeginCommandBuffer` / `vkEndCommandBuffer` /
  `vkResetCommandBuffer`.
- `vkCmdDraw` and `vkCmdDrawIndexed` against a scanout-backed
  render target run a CPU edge-function triangle rasterizer.
  Vertex buffers bound at binding 0 are interpreted in one of
  two DuetOS fixed formats (8-byte v0 default; 12-byte v1 with
  i16 Z when `vkCmdSetVertexFormatDuet(cb, 1)` is in effect —
  see [Vulkan ICD](../subsystems/Vulkan-ICD.md)). The rasterizer
  supports TriangleList / TriangleStrip / TriangleFan
  topologies, UINT16 / UINT32 indices, Gouraud-shaded
  per-vertex colour interpolation, per-pixel src-over alpha,
  scissor-rect clipping, and a software 16-bit depth buffer
  (lazy-allocated to the live framebuffer extent, cleared by
  `vkCmdClearDepthStencilImage`, gated by every Vulkan
  VkCompareOp).
  `vk_triangles_drawn` ticks per dispatched triangle whether or
  not pixels actually reach the framebuffer, so non-scanout test
  draws still exercise the dispatch chain.
- Recording: `vkCmdBeginRenderPass`, `vkCmdEndRenderPass`,
  `vkCmdBindPipeline`, `vkCmdClearColorImage`, `vkCmdDraw`,
  `vkCmdDrawIndexed`, `vkCmdSetViewport`, `vkCmdSetScissor`,
  `vkCmdBindVertexBuffers`, `vkCmdBindIndexBuffer`,
  `vkCmdCopyBuffer`, `vkCmdFillBuffer`, `vkCmdPipelineBarrier`,
  `vkCmdPushConstants`, `vkCmdDispatch`,
  `vkCmdCopyBufferToImage`, `vkCmdSetEvent`,
  `vkCmdResetEvent`, `vkCmdWaitEvents`, `vkCmdBeginQuery`,
  `vkCmdEndQuery`, `vkCmdResetQueryPool`,
  `vkCmdWriteTimestamp`, `vkCmdBindDescriptorSets`. Each
  opcode is appended to the command buffer's tape, which starts
  at 32 ops and grows to 1024; past that, recording returns
  `ErrorOutOfHostMemory`. `vkResetCommandPool` resets every cb in the pool back
  to Initial.
- `vkQueueSubmit` walks the tape:
  * `vkCmdClearColorImage` and `vkCmdBeginRenderPass` clears
    against scanout-backed images forward to
    `FramebufferFillRect` + `FramebufferAddDamage`.
  * `vkCmdCopyBuffer` / `vkCmdFillBuffer` move bytes between
    host-visible buffer-bound memory ranges (real
    propagation, asserted by the self-test).
  * `vkCmdCopyBufferToImage` against a scanout-backed image
    runs through `FramebufferBlit` — a real texture-upload
    path that turns a host-visible buffer of pixels into
    framebuffer pixels.
  * `vkCmdSetEvent` / `vkCmdResetEvent` flip the device-
    visible event bit.
  * `vkCmdWriteTimestamp` writes the kernel monotonic clock
    (ns) into the query pool slot.
  * `vkCmdEndQuery` writes a monotonic counter into the
    query pool slot (occlusion queries get ordering, not
    pixel counts).
  Other opcodes are recorded for stats and produce no
  visible output.
- `vkCreateFence` / `vkResetFences` / `vkGetFenceStatus` /
  `vkWaitForFences` — real `FenceRecord` backing. The create-info
  signalled bit is honoured; `VkQueueSubmit` flips the fence to
  signalled (synchronous v0 submits complete inline); `VkResetFences`
  clears it. `VkWaitForFences(dev, n, fences, timeout_ns, wait_all)`
  really waits: it polls the fences under the ICD lock and yields
  between polls until they are signalled or the timeout passes
  (`Success` / `Timeout`; `timeout 0` is a pure poll; wait-any is
  honoured). The syscall waits in 10 ms slices and returns "slice
  expired" so `vulkan-1.dll` re-issues it, which keeps a ring-3 wait
  killable; the DLL maps a timeout to `VK_TIMEOUT`. GAP: the wait is
  polled, not event-driven (no KEvent / timeline primitive yet).
  `vkCreateSemaphore` carries real
  `SemaphoreRecord` state too — `VkAcquireNextImageKHR` flips the
  bit when the image becomes available (immediate in v0; a real-GPU
  backend would defer the signal to the page-flip completion event).
- Descriptor sets: `vkCreateDescriptorSetLayout`,
  `vkCreateDescriptorPool` (with `max_sets` budget enforcement),
  `vkAllocateDescriptorSets`, `vkUpdateDescriptorSet` (DuetOS
  one-binding-at-a-time variant of `vkUpdateDescriptorSets`),
  `vkCmdBindDescriptorSets`, `vkFreeDescriptorSets`,
  `vkResetDescriptorPool`, plus the array-form
  `vkUpdateDescriptorSets`.  Bound sets feed the SPIR-V interpreter
  (see [Vulkan ICD](../subsystems/Vulkan-ICD.md) for which descriptor
  types it consumes).
- Loader plumbing: `vkEnumerateInstanceVersion`,
  `vkGetInstanceProcAddr`, `vkGetDeviceProcAddr` (returns
  opaque token, 0 for unknown / instance-only-from-device).
- Vulkan 1.1 / 1.2 -shaped `Properties2` / `Features2` /
  `MemoryProperties2` accept a pNext chain (ignored — no
  extensions advertised) so a hosted SDK caller's setup runs.
- `vkGetBufferMemoryRequirements` /
  `vkGetImageMemoryRequirements` /
  `vkGetDeviceMemoryCommitment` /
  `vkGetBufferDeviceAddress` (returns the kheap pointer).
- VK_KHR_dynamic_rendering: `vkCmdBeginRendering` /
  `vkCmdEndRendering` — same scanout-clear path as
  `vkCmdBeginRenderPass` for the attachment image.
- Dynamic state setters: `vkCmdSetLineWidth`,
  `vkCmdSetDepthBias`, `vkCmdSetBlendConstants`,
  `vkCmdSetDepthBounds`, `vkCmdSetStencil{Compare,Write}Mask`,
  `vkCmdSetStencilReference` — recorded only.
- VK_EXT_debug_utils: `vkSetDebugUtilsObjectNameEXT` attaches
  a label to any handle; `VkGetDebugUtilsObjectNameDuet`
  reads it back.  Small fixed-size table (16 most recent).
- Format introspection: `vkGetPhysicalDeviceFormatProperties` /
  `vkGetPhysicalDeviceImageFormatProperties` (recognise
  `B8G8R8A8_UNORM`, `R8G8B8A8_UNORM`, `R8_UNORM`, `R8G8_UNORM`,
  `R16_UNORM`, `R32G32B32A32_SFLOAT`, `R8G8B8_UNORM`,
  `B8G8R8_UNORM`, `R8G8B8A8_SRGB` and `R5G6B5_UNORM_PACK16`; anything
  else reports zero features / `ErrorFormatNotSupported`).
- Push descriptors: `vkCmdPushDescriptorSetKHR` records each
  write as a tape op for stats.
- Secondary command buffers: `VkAllocateCommandBuffers2`
  (level=Secondary), `vkCmdExecuteCommands` recurses into the
  secondary's tape during replay so its ops actually run.
  Primary cbs passed to ExecuteCommands are rejected at record
  time.
- VK_EXT_debug_utils command-stream labels:
  `vkCmdBeginDebugUtilsLabelEXT` / `End` / `Insert` (string
  payload reuses the per-op push-constants slot).
- Vulkan 1.1 array-form bind: `vkBindBufferMemory2` /
  `vkBindImageMemory2`.
- Image transfer suite: `vkCmdCopyImage`, `vkCmdBlitImage`,
  `vkCmdCopyImageToBuffer`, `vkCmdResolveImage`,
  `vkCmdUpdateBuffer` (real bytes when buffer host-visible),
  `vkCmdClearAttachments`, `vkCmdClearDepthStencilImage`.
- Sampler / Event / PipelineCache / QueryPool: full
  create/destroy + supporting entry points. Pipeline cache
  hands back a 32-byte VkPipelineCacheHeaderVersionOne-shaped
  blob via `vkGetPipelineCacheData` so a caller's "round-trip
  the cache to disk" path works. Query pools support
  occlusion + timestamp; `vkCmdWriteTimestamp` writes the
  kernel monotonic clock; `vkGetQueryPoolResults` returns
  `NotReady` for slots that haven't been written.
- WSI: `VkCreateDuetSurfaceKHR` (single platform-agnostic
  surface bound to the kernel framebuffer),
  `VkGetPhysicalDeviceSurfaceCapabilitiesKHR` /
  `SurfaceFormatsKHR` / `SurfacePresentModesKHR`,
  `vkCreateSwapchainKHR` (allocates 2-4 scanout-backed
  images), `vkGetSwapchainImagesKHR`,
  `vkAcquireNextImageKHR` (rotates the cursor),
  `vkQueuePresentKHR` (validates the index and calls
  `FramebufferPresent` so the compositor flushes the damage
  rect).  Only `Fifo` present mode + `B8G8R8A8_UNORM`
  format are advertised.

Out of scope — deferred:

- Real GPU command-ring submission (blocks on per-vendor
  driver bring-up: Intel GuC/HuC, AMD MEC/RLC, NVIDIA GSP).
- DXBC -> SPIR-V shader translation for D3D11/D3D12 (see
  [GPU Implementation Notes](../reference/GPU-Implementation-Notes.md));
  DXIL (SM6+) is out of scope.
- Event-driven sync: fences and semaphores are bits polled by
  `VkWaitForFences`; there is no timeline semaphore and no blocking
  `vkAcquireNextImageKHR`.
- Multi-queue, multi-device.
- Present modes other than `Fifo`, surface formats other than
  `B8G8R8A8_UNORM`, per-head swapchains.

The current next-gate list is the
[open gates index](../reference/GPU-Implementation-Notes.md#open-gates-index).

The `gfx` shell command surfaces every per-kind `*_live`
counter plus submit / record / replay totals plus the SPIR-V
validator's rejection count.

## DPMS (Display Power Management)

`kernel/drivers/gpu/dpms.{h,cpp}` is the VESA Display Power
Management state-machine bookkeeper — four states (On / Standby /
Suspend / Off) plus a single-hook integration seam that drivers
register against.

`kernel/drivers/gpu/display_power.{h,cpp}` is the canonical hook
implementation that drives the emulated backends DuetOS ships
today (the third, VMware SVGA II, is described
[above](#vmware-svga-ii)):

- **Bochs VBE** — `VbeSetEnabled(bool)` toggles the `ENABLE.ENABLED`
  bit via the legacy port pair (0x1CE / 0x1CF). Other ENABLE flags
  (LFB aperture, NO_CLEAR_MEM, 8BIT_DAC) are preserved across the
  toggle so the framebuffer survives the blank. A controller that is off
  does not stop the scanout: the adapter falls back to its legacy VGA
  decode of the same memory, one byte a pixel, which showed the desktop
  as coloured stripes for as long as the display was "off". The 256-entry
  palette of that decode is set to black before `ENABLE` goes to 0, in
  `VbeSetMode` too; a 32-bpp mode never reads it. `VbeQuery`, which every
  transition asks first, leaves a live controller on
  (`tests/host/test_bochs_vbe_clear.cpp`).
- **virtio-gpu** — `VirtioGpuSetScanoutEnabled(bool)` issues
  `SET_SCANOUT(scanout=0, resource_id=0, rect)` to detach; per
  virtio-gpu 1.0 §5.7.6.7.5 a zero `resource_id` makes the host
  stop compositing the framebuffer into the display surface. The
  guest backing keeps its pixels. Re-enable re-binds the original
  resource and pushes one full-resource flush so the display
  catches up. `VirtioGpuFlushScanout` silently no-ops while
  detached so the compositor doesn't pump round-trips at a host
  that isn't displaying.

Each backend reports Absent / Applied / Failed. With no live
backend (headless) the hook still commits, so `DpmsGet()` tracks the
operator's request. A live backend that refuses or times out the
toggle **vetoes** the transition: `DpmsSetState` returns false,
`DpmsGet()` keeps the state the screen is really in, and any other
backend that already switched is rolled back to the `from` state
(best effort). It used to commit regardless, so a failed virtio-gpu
detach left `DpmsGet()` reporting Off with the screen on
(`test_display_power_veto`).

The hook collapses Standby / Suspend / Off to "scanout off"
because neither emulated backend models the spec's separate
H-sync / V-sync power levels. A future real-hardware driver
(Intel DDI, AMD DCN, panel-power-pin) can register a richer hook
that walks the VESA H-sync / V-sync ladder using the `from` /
`to` arguments.

Wiring: `display_power.cpp` self-registers via
`KERNEL_INITCALL(Drivers, "drivers/gpu.dpms-hook", …)`, so the
hook is live by the time the kernel shell, the settings app, or
the screensaver issues `DpmsSetState`. `DisplayPowerSelfTest`
runs as a Drivers-phase boot self-test (after `RunPhase(Drivers)`)
and drives one Off→On cycle through the hook, emitting the
structural sentinel CI greps for —
`[gpu/display-power] selftest PASS (hook commits On/Off, reapply
re-detaches, bookkeeper bumped)` — on success and
`[gpu/display-power] selftest FAIL` on regression.

**Replay after a restart or a modeset.** A drivers/gpu domain restart
and a virtio-gpu modeset both re-create the scanout enabled, while the
bookkeeper may say Off; and because `DpmsSetState` treats a request for
the current state as done, the next Off would never reach a backend.
`DpmsReapply()` closes that: the domain init (after `GpuInit`) and
`DisplaySetMode` call it, and it drives the hook from On to the current
state without moving the state or the counter (and `BindVirtioGpuDisplay`
restores blanked scanouts without attaching or flushing pixels while DPMS
is Off). If the domain lock stays busy past its budget, `DpmsReapply()`
returns `false` leaving state and counters unchanged; only when a live
backend refuses the low-power transition (and the hook rolls the others
back on) does the bookkeeper move to On, count the transition, and log it.
`DpmsSetState` and `DpmsReapply` run under the drivers/gpu domain lock,
so a transition and a restart's replay cannot interleave. `DpmsSelfTest`
runs after the backend hook is registered and used to leave the hook
unregistered for the rest of the boot (its `DpmsInit` calls dropped
it); it now saves and restores the live hook. Proofs:
`display_power_veto` host test (replay through the production hook),
and the boot `[gpu-domain-selftest]` DPMS leg on the live scanout.

## Themes

`kernel/drivers/video/theme.cpp` is a flat token table. Painters that
call `ThemeCurrent()` while drawing follow a theme switch by themselves;
the window registry, taskbar, menus, buttons, console, and cursor backing
keep their own copy of the colours, which only `ThemeApplyToAll()`
refreshes (see [Compositor > Themes](../subsystems/Compositor.md#themes)).
Twelve themes ship (`ThemeId` in `theme.h`): Classic, Slate10, Amber,
Duet, DuetLight, DuetBlue, DuetViolet, DuetGreen, DuetClassic,
HighContrast, DuetAero and DuetAeroLight. The four oldest:

- **Classic** — teal / slate-blue (the original)
- **Slate10** — Win10 x Unreal Slate hybrid
- **Amber** — single-hue retro-CRT tribute
- **Duet** — slate-charcoal with two accents (teal for native
  DuetOS, amber for Win32 PE / document apps)

`Ctrl+Alt+Y` cycles themes. See
[Duet Theme Spec](../specifications/Duet-Theme-Spec.md).

## Known Limits / GAPs

- **GPU driver-domain restart: residuals.** The restart is serialised
  by the drivers/gpu domain lock (see virtio-gpu above). What is left:
  `VirtioGpuScanoutInfo()` and the cached display info are returned by
  reference without the lock, so a reader of several fields can see a
  torn snapshot (every action re-validates under the lock); a BSOD
  whose panic lands while another CPU holds the domain skips the host
  present (serial output is unaffected); the lock is hand-rolled and
  invisible to lockdep; a `domain restart drivers/gpu` issued before
  the boot's own `GpuInit` uses up that init (GpuInit is once per
  start).
- **Intel ring paths are unproven.** The render ring, the
  `MI_STORE_DWORD_IMM` probe, forcewake, GGTT, batch dispatch and the
  blitter colour fill are in tree but have never run on a real GPU.
  Under QEMU `-vga std` / `-vga virtio` (vendor IDs 0x1234 / 0x1AF4)
  `IntelRcsRingSelfTest` prints "no Intel device — skipped". Ring, store
  target and batch are GGTT addresses, and `Bringup` runs the three
  probes in every build; the `intel_ring_live` host test covers them
  against a fake GT. The fill is queued on the render ring, which a real
  part may refuse; the ring is then stopped and fills stay on the CPU.
  Open: real-hardware proof, copy blits, GDI wiring and display modeset.
  GuC/HuC upload is not implemented (the files are only looked up).
- **AMD CP execution is firmware-gated and real-hardware-only.** GFX9+
  hardware has `mmCP_RB0_BASE` / `_BASE_HI` / `_CNTL` programmed and
  read-back checked by the driver (never run on a real GPU). For GFX9,
  `amd::Bringup` streams the
  required PFP/CE/ME images through the UCODE_DATA registers, and
  writes nothing if any required image is missing. GFX10 needs the
  `CP_*_IC_BASE` memory path and is refused. A complete
  direct upload enables the PM4 `WRITE_DATA` cookie probe, which polls
  RPTR and reads the cookie back from Zone::Dma32 scratch. GFX11+
  remains PSP-gated; QEMU has no AMD model, so the proof is not
  exercised by the normal boot smoke path.
- **NVIDIA Turing+ is observation-only.** The driver now reads
  a wider diagnostic register set (PMC_BOOT_0 / _42 / _8 +
  PMC_INTR_EN_0 + PFIFO_INTR + PBUS_INTR_0 + PFB_PRI_RD) and
  probes the firmware loader for the per-chip GSP blob, then
  `gsp_rm.bin` / `gsp_log.bin` / `bootloader.bin`, but writes nothing —
  every PFIFO-side effect on Turing+ goes through the GSP RPC ring and
  there is no smaller intermediate gate to land first. GSP firmware
  push + RPC channel stays the next gate. The boot sequence and RPC
  schema are published in NVIDIA's `open-gpu-kernel-modules` and
  nouveau's GSP-RM code. The firmware container parser, WPR layout and
  message queues exist as software models; FWSEC, Booter, the RISC-V
  kick, the sequencer and INIT_DONE are not implemented, so GSP never
  boots (see
  [GPU Implementation Notes](../reference/GPU-Implementation-Notes.md)).
- **No GPU command queue exposed to userland.** Submission is
  kernel-side direct register writes (virtio-gpu's tiny command
  set; Intel's NOOP submitter). The Vulkan ICD is still CPU-only
  and does not route through the Intel ring yet.
- **Vulkan ICD now executes a SPIR-V subset.** SPIR-V blobs are
  validated, parsed into a typed Program, AND executed via the
  shader-rasterizer hook when `vkCmdDraw` runs against a pipeline
  with parseable VS + FS modules. The interpreter handles
  arithmetic (int + Sf32 float), vector/composite ops, memory
  (Load/Store/AccessChain), control flow (Branch / Phi /
  Return), the GLSL.std.450 subset (Sqrt, FMin/Max/Clamp/Mix,
  Step, Length, Normalize, Cross). The fixed-function CPU
  rasterizer (DuetOS v0/v1 vertex format, Gouraud-shaded,
  TriangleList/Strip/Fan + Z-test) remains the path for any
  pipeline that doesn't supply parseable SPIR-V or uses a
  topology other than TriangleList. Wave 24 added perspective-correct
  (`1/w`) varying interpolation (up to 8 `vec4` `Location` outputs),
  multi-set descriptor-set UBO reads, nearest/bilinear 2D texture
  sampling (`OpImageSampleImplicitLod`/`ExplicitLod` with wrap modes),
  and `R8G8B8A8_SRGB`/`R5G6B5_UNORM_PACK16` format support
  (`test_vulkan_varying_tex_wave24`); see [Vulkan ICD](../subsystems/Vulkan-ICD.md).
- **Damage tracking promotes to a disjoint-rect list at present
  time.** `FramebufferAddDamage` accumulates a single union bbox
  per the existing `DamageRect::Extend` math, but `FramebufferPresent`
  has a banded path: when `g_damage_rect_count > 0` it walks
  the `DamageBandSet` band list and fires the registered present hook once per
  disjoint rect (see `framebuffer.cpp` `FramebufferPresent`). The
  content diff in `FramebufferEndCompose` is what populates the
  rect list when it finds spatially-separated changes, so a frame
  with a caret blink + clock tick on opposite ends flushes two
  small rects instead of one near-fullscreen rect. The "D1 flicker"
  was the prior collapse this path fixes.

## Wave 23 GPU Safety Gate, IP Discovery, & Intel Gen9–Xe2 Depth

- **AMD `amd::Bringup` P0 Safety Gate (`amd_gpu.{h,cpp}`, `amd_ip_discovery.h`):** Permits `mmCP_RB0_*` ring programming ONLY on verified `Gfx9`, `Gfx10`, and `Gfx10_3` when not in `SafeMode`. `Gfx11` (RDNA 3), `Gfx12` (RDNA 4 incl. RX 9060 XT / RX 9070), `PreGfx9`, `Unknown`, and `hw-safe=1`/`nomodeset` fail closed immediately (`ErrorCode::Unsupported`, zero `mmCP_RB0_*` writes, zero DMA allocations), keeping the UEFI GOP framebuffer usable. `ProbeIpDiscovery` maps only a temporary 4 KiB window at VRAM top (`BAR0 + BAR0_size - 64 KiB`) so >4 GiB BARs never exhaust the MMIO arena.
- **Intel iGPU (`intel_display`, `intel_forcewake`, `intel_ggtt`, `intel_gpu*`) & NVIDIA (`nvidia_gpu`, `nvidia_gsp_fw`):** Extended Gen9–Xe2 / Meteor/Arrow/Lunar Lake forcewake/GGTT/display/power coverage and bounded NVIDIA MMIO/GSP staging + read-only `gpu_telemetry.{h,cpp}` contracts (`test_gpu_safety_wave23`, `test_gpu_fw_telemetry_wave23`, `test_intel_igpu_power_wave23`; unproven on physical GPU silicon).

## Wave 24 GPU Queue/RPC Encoders, Display Modeset & Vulkan/D3D11/OpenGL32 Depth

- **AMD IP Discovery Offset Resolution & PM4/SDMA Ring Encoders (`amd_ip_discovery.h`, `amd_gpu*.{h,cpp}`):** Adds overflow/bounds-checked `ResolveIpRegisterByteOffset` & `ResolveAmdIpBases` (GC/SDMA0..3/DCN/PSP/NBIO/SMUIO) with read-only `[hw-probe] amd_ip` logging, plus full PM4 Type-3 (`NOP`/`IB`/`RELEASE_MEM`/`ACQUIRE_MEM`/`WAIT_REG_MEM`/`COPY_DATA`/`SET_*_REG`) and SDMA v5/v6 ring encoders (`test_amd_ip_pm4_sdma_wave24`). `amd::Bringup` remains strictly fail-closed on GFX11/GFX12 until physical silicon recon.
- **NVIDIA GSP RPC Multi-Page `cmdq`/`msgq` & WPR2/Radix-3/LibOS (`nvidia_gsp_rpc.{h,cpp}`, `nvidia_gpu.{h,cpp}`):** Adds 4 KiB page-wrapping multi-page `GspMsgQueue`/`GspDualQueue` framing with 64-bit XOR checksums, Turing–Blackwell GB203 (>4 GiB VRAM) `GspWpr2Meta` + 3-level `GspRadix3Builder` + `GspLibosBootArgs`, and 8 typed RPC codecs (`test_nvidia_gsp_rpc_wave24`). `nvidia::Probe` stays strictly observation-only on physical hardware.
- **Intel Gen12+/Xe2 GuC CTB/LRC & DP/HDMI Modeset/HPD (`intel_guc.{h,cpp}`, `display_connector.{h,cpp}`, `intel_gpu_cmds.{h,cpp}`, `intel_display.{h,cpp}`, `modeset.{h,cpp}`):** Adds `XY_FAST_COPY_BLT`, `MI_FLUSH_DW`/`MI_SEMAPHORE_WAIT`/`MI_ARB_CHECK`, GuC H2G/G2H CTB ring & ADS/LRC validators across Gen12–Xe2 Battlemage, DPCD CR+EQ link-training state machine, Pipe/Transcoder/HDMI AVI InfoFrame planners, and 4-connector HPD failover (`test_intel_guc_modeset_wave24`; software-verified only, physical GPU silicon unproven).

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Compositor and Window Manager](../subsystems/Compositor.md)
- [DirectX v0 Path](../subsystems/DirectX.md)
- [Duet Theme Spec](../specifications/Duet-Theme-Spec.md)
- [GPU Implementation Notes](../reference/GPU-Implementation-Notes.md) —
  cross-vendor prior-art and the concrete next gates per driver
