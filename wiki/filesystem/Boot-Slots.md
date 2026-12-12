# A/B Kernel Boot Slots

> **Audience:** Installer / updater authors, anyone touching the
> ESP layout
>
> **Execution context:** Kernel — parsing / serialisation are pure
> functions; in-RAM state setter runs at boot
>
> **Maturity:** v1 — state-file format + parser + transition
> helpers + grub.cfg generator + installer wiring (stage inactive
> slot, validate, `BeginInstall`, persist) + heartbeat
> mark-healthy persistence are all live

## Overview

[`kernel/fs/boot_slot.{h,cpp}`](../../kernel/fs/boot_slot.h)
implements the kernel-side primitives behind a two-slot redundant
kernel layout on the ESP. The installer writes a new kernel image
into the **inactive** slot, validates the on-disk artifact, then
atomically flips the active-slot marker. If the next boot fails to
mark itself healthy within a watchdog window, the bootloader rolls
back to the other slot — so a botched kernel update never bricks
the box.

This is the analogue of ChromeOS's autoupdate slots or Android's
A/B partition design. It is the only sane way to ship rolling
kernel updates on a system whose boot path you cannot mutate
atomically.

## When to Read This Page

- Wiring the installer's write side ("land the new kernel on the
  inactive slot, update the state file").
- Wiring the watchdog hook ("mark the running slot healthy once
  boot completes").
- Reviewing a slice that touches the grub.cfg generator or the
  state-file path conventions.
- Investigating a boot-rollback event after a bad update.

## ESP Layout

```
/boot/duetos-kernel-a.elf       kernel image, slot A
/boot/duetos-kernel-b.elf       kernel image, slot B
/boot/duetos-slot.cfg           slot-state file (≤ 256 bytes, UTF-8, LF)
/boot/grub/grub.cfg             two menuentries, default per state file
```

The state file is plain text so any tool — including the firmware
shell or a recovery USB — can inspect and edit it. The
machine-readable format keeps the parser hand-checkable.

## State File Format

```
# duetos boot-slot state v1
active=a
pending=b
tries_remaining=3
last_healthy=a
```

| Field             | Meaning                                                                                                              |
|-------------------|----------------------------------------------------------------------------------------------------------------------|
| `active`          | Slot the next boot tries first.                                                                                      |
| `pending`         | Slot just installed; if it boots healthy, becomes the new `active`. `invalid` when no install is in flight.          |
| `tries_remaining` | Attempts left for `pending`. The kernel charges one early in each boot; at 0 GRUB boots `active` and that boot rolls back to `last_healthy`. |
| `last_healthy`    | Most recent slot that completed a boot and called `BootSlotMarkHealthy`.                                             |

## State Transitions

```
                       BeginInstall(target)
   ┌──────────────────────────────────────────────────────────┐
   │                                                          │
   ▼                                                          │
Default(A)          ──BeginInstall(B)──►         (A active,     │
(A active, no                                    B pending,     │
 pending)                                        tries=3)       │
                                                                │
                                                                │ MarkHealthy(B)
                                                                │ (B boots OK)
                                                                ▼
                                                (B active, last_healthy=B)
                                                                │
                                                                │ Rollback
                                                                │ (tries=0 without
                                                                │  MarkHealthy)
                                                                ▼
                                                (A active again)
```

The transition helpers are pure functions over `State`:

| Helper                          | Effect                                                                  |
|---------------------------------|-------------------------------------------------------------------------|
| `Default()`                     | `active=A`, `pending=invalid`, `last_healthy=A`, `tries=3`.             |
| `BeginInstall(state, target)`   | Set `pending=target`, refill `tries=3`; preserve `last_healthy`.        |
| `MarkHealthy(state, running)`   | Promote `pending` if it matches `running`; refill `tries`.              |
| `Rollback(state)`               | Reset `active` to `last_healthy`; clear `pending`.                      |
| `BeginBootAttempt(state, running)` | Charge one boot attempt (see [Boot-Path Accounting](#boot-path-accounting)). |

The caller is responsible for serialising the new state and
writing it back to the ESP. The helpers don't touch I/O.

## In-RAM Current State

`boot_slot` also keeps an in-RAM `State`. It starts as `Default()`;
`kernel/core/boot_bringup.cpp` overrides `active` from the `slot=`
cmdline arg, and the heartbeat's boot-path accounting then replaces it
with the persisted ESP record reconciled against the running slot. The
ESP record is authoritative: the in-RAM copy is never persisted without
loading the record first.

| Reader                                | Purpose                                                          |
|---------------------------------------|------------------------------------------------------------------|
| `slotinfo` shell command              | One-screen status read.                                          |
| `updater::ResolveCurrentStateForEsp`  | Fallback when the ESP has no state file (fresh / dev volume).    |
| Installer "safe to flip?" check       | Refuses to start an install while a slot is still `pending`.     |

## Boot-Path Accounting

Two calls in `kernel/fs/updater.cpp` run every boot, both through
`kernel/diag/heartbeat.cpp`:

1. **`UpdaterBeginBootAttempt`** — as soon as storage is mounted:
   `BootBringupDevices` calls `core::BootSlotChargeEarly()` right
   after the FAT32 probe. That is before the security state, the
   registry, the desktop and the heartbeat thread, so a pending kernel
   that panics or hangs later in boot has already spent a try. The
   heartbeat only finishes a charge the boot thread could not complete:
   a busy volume, or a persist failure, which it retries by
   re-persisting the charged record and never by charging again. Boot
   before storage is not covered: PCI, GPU, USB, audio and the storage
   drivers themselves run before the probe. A GRUB-side `grubenv`
   counter would close that gap; it is not built yet (see the `// GAP:`
   in `boot_slot.cpp`). The step loads `/boot/duetos-slot.cfg`, resolves
   the running slot and applies `BeginBootAttempt`:
   - booted `pending` with tries left: `tries_remaining - 1`;
   - booted the other slot while an install is pending (GRUB fallback
     after a load failure, a spent budget, or a manual pick):
     `Rollback` when tries <= 1, else `tries_remaining - 1`;
   - otherwise unchanged.
   The record is persisted when it changed, or when
   `/boot/grub/grub.cfg` differs from what the record generates
   (`installer::BootSlotGrubCfgCurrent`). The second case covers a crash
   between the state-file commit and the grub.cfg regenerate. Once the
   budget hits 0, GRUB stops selecting the pending slot.
2. **`UpdaterConfirmBootHealthy`** — after the first heartbeat delay
   (the boot path reached steady state). Re-loads the record and applies
   `MarkHealthy(record, running)`: a healthy pending boot is promoted
   with its `pending_epoch` and a full budget; a steady-state boot
   refreshes `last_healthy`. Always persisted.

**Running slot.** The running slot is the cmdline `slot=`, accepted only
when it names the record's `active` or `pending` slot. Otherwise it is
unknown. A boot without `slot=` (the legacy entry, or a hand-edited
one) or with an unexpected slot charges nothing and confirms or
promotes nothing (`UpdateStatus::RunningSlotUnknown`, WARN when an
install is pending). The kernel cannot measure which image it is: no
multiboot2 tag names the loaded file, both slot kernels sit on the same
ESP partition, and the image carries no per-build identity. A `slot=`
edited at the GRUB prompt to name the pending slot is therefore still
believed (a `// GAP:` in `ResolveRunningSlot`).

Both steps take the FAT32 best-effort lock and retry on the next beat
if it is contended, so the hung-task watchdog never blocks on the
filesystem; the confirm step never runs before the attempt was charged.
With no volume that has the ESP `/boot` layout (dev boots) or a
read-only ESP, the transition is applied in RAM only; the no-layout
case is logged once at INFO. A write failure is retried on up to three
beats (WARN each), then given up. Host test: `tests/host/test_w2k_boot_slot_accounting.cpp`
(epoch survives a healthy boot, pending promotion carries its epoch,
three hung pending boots fall back and roll back).

## Callback-Based Persistence

The state file lives on the ESP (FAT32) today and on the future
DuetFS install tomorrow, and should be loadable from a kernel-side
ramfs blob for tests. To avoid coupling `boot_slot` to any one of
those, persistence is callback-driven:

```
using LoadFn = i64  (*)(void* ctx, u8* buf, u64 cap);
using SaveFn = bool (*)(void* ctx, const u8* buf, u64 len);

bool LoadVia(LoadFn fn, void* ctx, State* out);
bool SaveVia(SaveFn fn, void* ctx, const State& state);
```

The caller owns FAT32 read/write, ramfs lookups, or VFS path
resolution. `boot_slot` only knows the byte-level format.

The single FAT32 bridge every persist site shares is
`installer::PersistSlotState(vol, state)`
([`kernel/fs/installer.cpp`](../../kernel/fs/installer.h)): it
writes the state file through `SaveVia` (staged at
`duetos-slot.cfg.tmp`, verified, then replaced), then
**regenerates `/boot/grub/grub.cfg` from the same state** when the
volume carries a `/boot/grub` directory, and flushes the volume.
Its callers: the installer at install time, the updater (including
the heartbeat's boot-path accounting), and the `bootslot` shell
subcommands.
`installer::FindBootSlotVolume()` picks the volume that already
holds the state file (the ESP), falling back to volume 0 only when
it has a `/boot` directory. Otherwise it returns `nullptr`, and
`PersistSlotState` likewise skips a volume without `/boot` (INFO once,
not a write-failure WARN).

## grub.cfg Generation

`GrubCfgGenerate(state, buf, cap)` emits the full installed-disk
grub.cfg as a **pure function of the state** — GRUB never parses
the state file (GRUB script can't tokenise key=value text); instead
the cfg is regenerated on every persist:

```
set timeout=3
set default=1            # entry of pending (install in flight) else active
set fallback="0 2"       # the other slot, then the legacy entry
menuentry "DuetOS (slot a)" {        # entry 0
    ... multiboot2 /boot/duetos-kernel-a.elf slot=a
}
menuentry "DuetOS (slot b)" {        # entry 1
    ... multiboot2 /boot/duetos-kernel-b.elf slot=b
}
menuentry "DuetOS (legacy single-kernel, system partition)" {  # entry 2
    ... multiboot2 /boot/duetos-kernel.elf
}
```

`set default` points at `pending` while an install with
`tries_remaining > 0` is in flight, otherwise `active`. The
`slot=a` / `slot=b` cmdline arg tells the boot-path accounting
which slot the kernel actually booted from, so only that slot is
charged an attempt or promoted.

## Installer Integration

`installer::Install` (the shell's `install <handle> INSTALL`)
stages the embedded kernel ELF (when
`DUETOS_INSTALLER_KERNEL_EMBED=ON`) into
`SlotKernelPath(Other(active))` on the fresh ESP, validates it by
byte-for-byte read-back, then `BeginInstall` + `PersistSlotState`
— so the first boot of the installed disk tries the staged slot
with the legacy system-partition kernel as the GRUB fallback
chain's last resort. A failed stage/validate is non-fatal: the
state stays `Default()` so GRUB never defaults to an empty slot.

## Boot Self-Test

`SelfTest` runs at kernel init:

1. `Default()` produces the canonical zero state.
2. `BeginInstall(B)` puts B in `pending`.
3. `MarkHealthy(B)` promotes B and refills `tries`.
4. `BeginInstall(A)` re-arms A.
5. `Rollback` rolls back to `last_healthy`.
6. Serialise / Parse round-trips every state.
7. `GrubCfgGenerate` invariants: `set default` follows
   pending-else-active (including the exhausted-tries shape), both
   slot entries carry their `slot=` cmdline, invalid states and
   undersized buffers are refused.
8. `BeginBootAttempt`: three pending boots spend the budget and GRUB
   defaults back to `active`; the next active boot rolls back; a
   steady-state record is untouched.

Any invariant violation panics. Adding a new transition? Add its
case to the self-test.

## Known Limits / GAPs

- **Attempts are charged at heartbeat-thread start, not by GRUB.**
  The cfg is a static artifact regenerated at persist time. A pending
  kernel that hangs before the heartbeat thread starts (early boot,
  before the scheduler and FAT32 are up) is not charged and needs a
  manual menu pick of the other slot; charging earlier needs a call
  right after the FAT32 probe in `kernel/core/boot_bringup.cpp`.
- **Root hints default to `(hd0,gpt1)` / `(hd0,gpt2)`.** `PersistSlotState`
  emits them with a `search --no-floppy --file` sentinel fallback
  (`GrubCfgGenerateWithRoot`); `--fs-uuid` search is used only when a
  caller supplies the volume UUIDs.
- **Single state file.** No redundancy. A corrupted state file
  forces a manual recovery boot. The bootloader could verify a
  checksum line, but that's a v1 detail.

## Related Pages

- [Install Flow](../tooling/Install-Flow.md) — third-party app
  install context (different problem, similar
  active/pending/rollback discipline).
- [Live Updates](../tooling/Live-Updates.md) — kernel-update
  workflow that this subsystem backs.
- [VFS](VFS.md) — the path-resolution surface the state-file path
  consts (`kSlotStateFilePath`) reach through.
- [UEFI Loader](../kernel/UEFI-Loader.md) — boot-time hand-off
  that calls `SetCurrentState`.
