# Audio

> **Audience:** Driver authors
>
> **Execution context:** Kernel — IRQ + softirq for buffer completions
>
> **Maturity:** HDA playback and capture through `hda_pcm` and the in-kernel mixer; not validated on real hardware

## Overview

`kernel/drivers/audio/` houses the audio drivers, mainly Intel HDA
(High Definition Audio). HDA playback and capture run through
`hda_pcm` and the in-kernel mixer (`kernel/subsystems/audio/`), reached
by `SYS_AUDIO_WRITE` / `SYS_AUDIO_READ`. The syscalls take 48 kHz S16LE stereo; the Win32
audio DLLs convert and resample in user mode.

## Intel HDA driver

PCI discovery + classification lives in `kernel/drivers/audio/audio.{h,cpp}`;
HDA-specific bring-up + codec walking + stream programming lives in
`kernel/drivers/audio/hda.{h,cpp}` (split out of `audio.cpp` once the
HDA code grew past the bloat threshold). `AudioInit` calls
`hda::BringUp(controller)` for the first HDA controller it finds.

**DMA isolation (DP-20).** `BringUp` attaches the controller to its own IOMMU
domain (`mm::DmaDeviceAttach(..., "hda")`) before it sets Bus Master Enable; a
failed attach means the controller is not brought up. The CORB / RIRB /
position-buffer page and every stream's BDL and PCM ring (playback and capture
in the audio backend, `hda_pcm`) are allocated with `AllocDmaCoherent` against
`hda::ControllerDmaDevice()`, so under `iommu=strict` the controller reaches
only those buffers; the backend refuses to arm a stream while the controller
has no DMA identity. `Teardown` frees the scratch page and then detaches,
which unmaps any ring a stream layer still holds and leaves the controller
blocked.

The HDA driver:

- Programs CORB / RIRB rings against a single 4 KiB DMA-coherent
  page (CORB at offset 0, RIRB at offset 1 KiB).
- Walks every codec slot reported by `STATESTS` and records
  per-codec DAC / ADC / pin counts, amp-widget counts, and
  connection-list totals.
- Reads ISS / OSS from `GCAP` so the stream-arming helper knows
  the SD index range.
- Provides `hda::IssueVerbAndPoll(...)` so future codec
  configuration code (`SET_PIN_WIDGET_CONTROL`,
  `SET_AMP_GAIN_MUTE`) doesn't re-marshal CORB writes. The wait for
  the answer always ends at its deadline, also while unsolicited
  responses keep arriving.
- Provides `hda::StreamArm(controller, dir, fmt, bdl_phys,
  buffer_bytes, lvi)` to program a free SD slot's BDL pointer,
  CBL, LVI, FORMAT, and stream tag. `StreamArm` does **not** set
  `RUN`; the caller starts the stream with `StreamRun` once the BDL
  points at real buffer pages.
- Provides `hda::FindFirstOutputPath()` as the v0 routing
  heuristic: prefer Speaker, then Headphone Out, then Line Out
  from the jack inventory, and pair the selected pin with the
  first DAC node walked on that codec. This is intentionally a
  bootstrap selector, not a full codec-topology solver.

`winmm!waveOutWrite` now routes the WAVEHDR's PCM through the
`SYS_AUDIO_WRITE` (210) syscall into the in-kernel audio backend,
which bounded-copies it into the DMA ring and flips RUN. The
backend's `Init` keeps the stream armed + active even when codec
routing is unavailable (`codec_routed=false`), so the controller
DMA byte path (`hda::StreamPosition` / SD_LPIB) is exercised and
verified by the boot self-test; the QEMU smoke adds
`-device intel-hda -device hda-output`. The codec walk + audible
routing now work end to end on QEMU (DAC → line-out pin, LPIB
advancing) via the Immediate-Command-Interface fallback — see the
codec-walk note below.

## Audio Routing

Slice 2 of the ToaruOS clean-room port landed the in-kernel
backend layer.

```
[ Producer ]                       winmm / xaudio2 / mmdevapi / dsound engines, native apps
        |
[ Audio backend ]                  kernel/subsystems/audio/audio_backend.{h,cpp}
        |   (Init / Start / Stop / WritePcm* / WriteSine / AudioOnOutputDeviceChange)
        |
[ HDA PCM layer ]                  kernel/drivers/audio/hda_pcm.{h,cpp}
        |   (HdaPcmOpen / Start / Stop / Close / WithRingLocked / StreamPos)
        |
[ HDA driver ]                     kernel/drivers/audio/hda.{h,cpp}
        |   (StreamArm / StreamFillBdl / StreamRun / ConfigureOutputPath / HDMI hotplug)
        |
[ Audio codec ]
```

DuetOS's compositor and toolkit are in-kernel rather than userland
(see [Subsystem Isolation](../kernel/Subsystem-Isolation.md)), so
the "audio server" in this stack is also an in-kernel subsystem
(`kernel/subsystems/audio/`) rather than a separate IPC-isolated
process. In-kernel producers call its API directly; ring-3 callers
(the Win32 audio DLLs) play through `SYS_AUDIO_WRITE` (210) and ask
`SYS_AUDIO_DEVICE_INFO` (198) how much is still queued.

The backend's ring format is fixed at S16LE / 48 kHz / stereo,
HDA's consumer default. Producers convert to that shape before
calling `WritePcmS16Stereo`. A kernel-side converting entrypoint
(`AudioWritePcmConverted`) exists but has no kernel caller yet.

### Software master gain (F-030)

The backend applies a software **master volume** (`AudioSetMasterVolume`
/ `AudioGetMasterVolume`, 0..100%, default 100 = identity) plus a
**mute** flag (`AudioSetMuted` / `AudioIsMuted`) as a per-sample scale
inside the `WritePcm*` producer paths (`ApplyMasterGain`:
`sample * pct / 100`, saturating; mute forces the applied gain to 0
while the stored level is retained so un-mute restores it). It is the
single software output volume — both the taskbar volume flyout and the
Settings ▸ Sound panel drive the same backend state. The level + mute
persist across reboot via `SESSION.CFG` (`sound.volume` / `sound.muted`,
round-tripped by `kernel/core/session_restore.cpp`). A boot self-test
(`[audio-selftest] gain PASS`) verifies the unity / half / mute /
level-kept math deterministically (runs even with no HDA controller).
**GAP:** the gain is applied at *write* time — the HDA DMA reads the
ring directly with no kernel hook, so a level change affects samples
written after it (correct for streaming producers like waveOutWrite).
A future HDA codec amp-gain path would move the control downstream;
the audible result is unverified (DuetOS audio is QEMU-smoke-only).

### Per-producer write-cursor table & software mixer

`kernel/subsystems/audio/audio_backend.{h,cpp}` owns a lock-safe
(`g_mixer_lock`), LPIB-anchored per-producer write-cursor table
(`AudioCursorTable`, `kMaxAudioProducers = 32`,
`kDefaultLeadFrames = 128` ≈ 2.67 ms at 48 kHz):

- **Streams of a process**: `SYS_AUDIO_WRITE` takes a stream id 0..7 in its
  third argument (`kMaxStreamsPerOwner`). Every process and stream has a slot
  of its own (`WritePcmForOwner`), so they are all mixed;
  `SYS_AUDIO_DEVICE_INFO` op 10 reports what one of the caller's streams has
  queued (`QueuedFramesForOwner`). The user's mixer still shows one entry and
  one volume per process.
- **USB output**: the same slots carry a second cursor for the primary USB
  device's ring (`UsbAudioPrimaryMixPcmS16Stereo`). Writers are summed there
  too, and a full ring takes less instead of dropping queued sound. Only the
  kernel's own tones (`WritePcmS16Stereo`) still append and overwrite.

- **Producer lifecycle**: `AcquireProducer(owner_tag)` allocates a slot,
  `WritePcmProducer(producer_id, samples, frame_count)` mixes frames at
  that producer's moving cursor, `ResetProducerCursor(producer_id)`
  re-anchors on the next write without counting an underrun,
  `GetProducerCursorInfo(producer_id, &info)` snapshots cursor progress,
  and `ReleaseProducer(producer_id)` frees the slot.
- **LPIB anchoring & underrun catch-up**: on a producer's first write
  (or whenever HDA `SD_LPIB` + `lead_frames` overtakes the producer's
  unwrapped cursor), the cursor snaps to
  `play_abs_frame + lead_frames` (incrementing `underrun_count` on an
  overtake). Sequential writes from the same producer advance its
  cursor rather than colliding at offset 0.
- **Stale-horizon zeroing & saturating-add mixing**: the table tracks
  a monotonic `clear_abs_frame` horizon across cyclic ring wraps so
  newly entered ring slots are zeroed before mixing, while concurrent
  producers writing into overlapping live windows compose via
  `SatAddS16` (clamped to `[-32768, +32767]`) after `ApplyGainS16`.
- **The end of a sound**: the task `audio-service` runs
  `AudioServicePlayback` every 20 ms while the stream runs. It turns the
  frames that were played into silence, so the ring never repeats them, and
  stops the stream after one second (`kIdleStopFrames`) in which no producer
  had anything queued. The next write starts it again; the lifecycle mutex
  and `g_mixer_lock` order that start against the stop, so a sound that comes
  in that moment is not lost. While nothing plays the task is parked.
- **Legacy explicit-offset entrypoints**: `WritePcmS16Stereo` (additive
  at caller-supplied `frame_offset`) and `WritePcmS16StereoOverwrite`
  (replace at `frame_offset`, used by `WriteSine`) remain available and
  serialized under `g_mixer_lock`.

### User-mode engine of the Win32 audio DLLs

`winmm`, `winmm_32`, `xaudio2_8`, `mmdevapi` and `dsound` include
`userland/libs/common/duet_audio_engine.h`. One thread per DLL and process
starts with the first stream and is joined when the last one goes. Each DLL
plays as a kernel stream of its own (`DUET_AE_STREAM_*`), so a program that
uses DirectSound for music and waveOut for the rest hears both, and neither
engine waits for the other. Every 10 ms an engine asks the kernel how much of
its stream is still queued
(`SYS_AUDIO_DEVICE_INFO` op 10: 1 + frames, 0 without an active output),
mixes 10 ms blocks until 50 ms (2400 frames) are queued, keeps what a short
write did not take, and reports what has been heard. A missing device, one
whose DMA stands still for 250 ms, or one that takes no frame for that long
(HDMI reported active without an open stream) drops the sound at the speed of
the clock, so a program that waits for "buffer done" goes on.

- A stream's resampler keeps its phase and last frame between blocks
  (`duet_audio_stream_mix`), so 44.1 kHz sound is continuous.

## Known Limits / GAPs

- **HDA codec walk — FIXED (was: 0 function groups on QEMU).**
  Root cause: QEMU's intel-hda runs the CORB DMA engine exactly
  once (CORBRP freezes at 1 while CORBWP advances and CORBCTL.RUN
  stays set), so every verb after the first timed out and the
  walker read `SubordinateNodeCount == 0`. Fix: `DispatchVerb`
  now falls back from CORB/RIRB to the **Immediate Command
  Interface** (ICOI/ICII/ICS) on a timeout and latches a sticky
  `use_ici` — the real-hardware-valid path equivalent to Linux's
  `single_cmd`; the fixed `pause` bound was also replaced with a
  20 ms monotonic deadline. A second bug (the codec self-test
  reset the shared jack inventory after the real walk filled it)
  was fixed by snapshotting/restoring the inventory in
  `HdaJackInventorySelfTest`. The walk now finds the function
  group, DAC and line-out pin; `ConfigureOutputPath` succeeds and
  the boot self-test confirms `DMA LPIB advanced (routed, audible
  path)`.
- **HdaPcm backing & IOC-enabled BDL.** `audio_backend.{h,cpp}` now
  opens both its playback and capture DMA rings through `hda_pcm.{h,cpp}`
  (`HdaPcmOpen` with a 4-period IOC=1 BDL, IOMMU-scoped DMA, and
  lifecycle-serialized `HdaPcmClose`), and registers an HDMI hotplug
  callback (`hda::HdaSetHdmiHotplugCallback` -> `AudioOnOutputDeviceChange`
  -> `AudioSetOutputBackend`). Legacy PCI INTx via ACPI `_PRT` remains a
  documented GAP until an `_PRT` evaluator lands in `kernel/acpi/`.
- **Capture front-end: one read cursor per recording process.**
  `SYS_AUDIO_READ` reads the shared HDA capture ring through the calling
  process's own cursor (`kernel/subsystems/audio/audio_capture_readers.h`,
  `ReadCapturePcmS16Stereo(owner_pid, ...)`). A cursor is acquired on the
  process's first read at the current write position (no backlog from
  before it asked), so concurrent recorders each receive the whole stream
  and one cannot drain another. Process teardown
  (`ReleaseProducersForOwner` -> `ReleaseCaptureReaderForOwner`) frees the
  cursor and stops the input stream when the last recorder exits. GAP: 8
  concurrent recorders, no eviction (a ninth reads 0 frames until one
  exits); a recorder that stops reading but stays alive keeps the
  microphone running until it exits, because there is no capture-close
  syscall yet.
- **Capture is cap-gated.** `SYS_AUDIO_READ` and the capture ops of
  `SYS_AUDIO_DEVICE_INFO` require `kCapAudioCapture` (cap 14,
  `kernel/syscall/audio_syscall.cpp`). `kCapInput` does not grant
  recording. No built-in role except `root` holds it; grant it
  explicitly (`elevate AudioCapture`). The trusted set
  (`CapSetTrusted()`) holds every cap, this one included. Without it the
  caller sees no capture device and the microphone is never started. The refusal is not
  counted as a sandbox denial, so a polling capless app is not killed.
  Playback is ungated by design: it is an output, each process mixes only
  through its own producer cursors (it cannot read, overwrite or silence
  another producer), and the per-process mixer volume / mute lets the user
  silence any process. See [Capabilities](../security/Capabilities.md).
- **No kernel-side format or sample-rate conversion on the syscall
  path.** `SYS_AUDIO_WRITE` takes S16LE / 48 kHz / stereo; the Win32
  audio DLLs convert and resample before they call it
  (`userland/libs/common/duet_audio_mix.h`).

## Wave 23 HDA Codec Quirks (`hda_codec_quirks.h`)

- `kernel/drivers/audio/hda_codec_quirks.h` adds per-vendor codec quirk classification (`HdaControllerClass`, Realtek analog `kHdaRealtekAnalogFlags` for EAPD/HP-amp/Mic-VREF80/D0/jack-sense/unmute, and GPU HDMI/DP digital flags) wired into `hda.{h,cpp}` and `hda_jack*.{h,cpp}` (`test_hda_thermal_wave23`; physical analog/HDMI silicon output remains unverified).

## Wave 24 HDMI/DP HDA Audio, PCM Resampler & UAC 2.0 Isochronous Clock/Pacing

- `kernel/drivers/audio/hda_hdmi.{h,cpp}` & `hda.{h,cpp}` add fail-closed ELD v2 parsing (CEA-861 SADs, speaker allocation, monitor name, HDMI/DP port ID), Digital Converter (`DIG1/2/3`) & CEA-861 Audio InfoFrame (`0x84`) checksummed packet builders, 2.0/5.1/7.1 channel slot mapping, unsolicited `PD`/`ELDV` pin-sense handling, and a fixed-point PCM format converter (`S16`/`S24_3LE`/`S32`), ITU-R BS.775 5.1/7.1-to-stereo downmixer, and Linear/Cubic-Hermite resampler (`44.1kHz <-> 48kHz/96kHz`).
- `kernel/drivers/usb/usb_audio.{h,cpp}` adds UAC 2.0 `CS_SAM_FREQ_CONTROL` (`CUR`/`RANGE`), `CS_CLOCK_VALID_CONTROL`, Feature Unit Q8.8 volume/mute codecs, and `UsbAudioIsochPacer` (`10.14` FS / `16.16` HS feedback drift tracking) (`test_hda_hdmi_uac2_wave24`).

## Headphone Jack Switching

- Opening the analog playback stream turns on unsolicited events for every
  headphone, line-out and speaker pin that reports presence detect
  (`HdaEnableJackEvents`, tag = pin node id). The controller forwards them
  only with `GCTL.UNSOL` set: `BringUp` sets it once CORB/RIRB run, and it is
  cleared again when verbs fall back to the immediate command registers.
- `HdaPcmJackService` drains the events, re-reads the jacks on an event and
  every 2 s (for codecs that send none), waits 200 ms for the contact to
  settle, programs the route to the better pin and then mutes and switches
  off the old one. If a verb times out the old route is put back and the
  switch is tried again after 10 s.
- The `audio-jack` task in `audio_backend.cpp` calls it every 250 ms while
  sound plays or a switch waits to settle, otherwise once a second
  (`HdaPcmJackPollMs`), and shows a notification. It starts only when the codec has such jacks, and it leaves
  HDMI and USB output alone.
- Proven with a scripted ALC887 in `tests/host/test_hda_audible_path.cpp`.
  QEMU's codec has no presence detect, so the switch is unproven on a PC.

## USB Audio Isochronous Playback (`usb_audio_isoch.{h,cpp}`)

- `kernel/drivers/usb/usb_audio_isoch.{h,cpp}` drives the primary USB Audio device's isochronous OUT endpoint over xHCI (`xhci_isoch.cpp`) using three 10 ms batches filled from `UsbAudioIsochFillPacket` (backed by `UsbAudioIsochPacer` for 44.1 / 48 / 96 kHz cadence, emitting zero-padded silence on PCM ring underrun).
- `UsbAudioHasActiveOutput()` is gated on `isoch_drain_online`, which flips true only after hardware completes its first isochronous OUT batch and flips false on detach, overdue completion (>100 ms), or fatal transfer error so `audio_backend` falls back cleanly to HDA.
- The device's PCM ring holds 4096 frames (85 ms at 48 kHz). A backend write takes only the frames that fit and returns that number, as on HD Audio, so a producer can pace itself; it no longer throws away sound that was already accepted (`test_speech_usb_output`). Every program and the narrator have their own cursor in the ring, so their sounds are mixed (`test_gwa_usb_mix`). GAP: a device that completes nothing for 100 ms is taken offline until it is plugged in again; an overloaded QEMU host is enough to cause that.
- Verified on QEMU `-device usb-audio` via `tools/test/usb-audio-isoch-smoke.sh` (both `[usb-audio-isoch] drain online` and `[usb-audio-isoch] drain progress` with advancing packet counts) and host tests `test_usb_audio_isoch_gate`, `test_xhci_isoch`, and `test_xhci_lifecycle_w3sc2`; physical bare-metal UAC1/UAC2 silicon audible output and USB Audio capture (isochronous IN) remain unverified / GAP.

## Related Pages

- [Driver Overview](Driver-Overview.md)
- [Win32 DLLs](../subsystems/Win32-DLLs.md) — `winmm` is part of the
  Win32 surface
- [PCIe Enumeration](PCIe-Enumeration.md)
