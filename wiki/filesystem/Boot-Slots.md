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
kernel layout on the ESP. `update apply` stages a new kernel into the
**inactive** slot; the installer writes both slots on a fresh ESP. Each
validates the on-disk artifact and then makes the new slot **pending**.
It becomes active only after a healthy boot.

Rollback is counted in boot attempts, not time. A new slot gets 3
tries. A kernel that hangs or panics stays stopped until someone resets
or power-cycles the machine (a key press on the panic screen also
reboots), and each such boot costs a try. When none are left GRUB boots
the old slot and that kernel records the rollback. No watchdog resets
the machine yet.

This is the analogue of ChromeOS's autoupdate slots or Android's
A/B partition design. It is the only sane way to ship rolling
kernel updates on a system whose boot path you cannot mutate
atomically.

## When to Read This Page

- Wiring the installer's write side ("land the new kernel on the
  inactive slot, update the state file").
- Wiring the mark-healthy hook ("mark the running slot healthy once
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
/boot/grub/grubenv              GRUB env block (1024 B): pending try counter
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
| `last_healthy`    | Most recent slot confirmed healthy (`UpdaterConfirmBootHealthy`, which applies `boot_slot::MarkHealthy`).            |
| `epoch`           | Anti-rollback epoch of the installed kernel; omitted when 0.                                                         |
| `pending_epoch`   | Epoch of the pending install, carried into `epoch` when it is confirmed healthy; omitted when 0.                     |

Keep `epoch` and `pending_epoch` when you edit the file by hand:
dropping them lowers the ESP-side anti-rollback floor.

## State Transitions

```
                  BeginInstall(B)                MarkHealthy(B)
  (A active,     ─────────────────►  (A active,  ───────────────►  (B active,
   no pending)                        B pending,                    last_healthy=B)
       ▲                              tries=3)
       │                                 │
       └───────── Rollback ──────────────┘
             (tries=0 without MarkHealthy)
```

A promoted update cannot be reverted with `update rollback` or
`bootslot rollback`, because `Rollback` returns to `last_healthy`, which
is now the new slot. `update apply` does not take the old bundle back
either: it refuses a bundle whose epoch is not higher than the floor,
and the newer update raised the floor. If the other slot still holds the
superseded kernel, `bootslot install <a|b> <path>` makes that slot
pending again without copying anything (`<path>` is only printed).
Otherwise a bundle with a higher epoch is needed.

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
loading the record first (the shell's `bootslot install / rollback /
force-fail` transition the loaded record too).

The in-RAM copy is guarded by a private leaf IRQ-saving spinlock inside
`boot_slot.cpp` (`g_current_lock`): `CurrentState()` / `SetCurrentState()`
each take it once, so a snapshot is always one whole `State`, never one torn
between the boot, heartbeat and shell threads (the 24-byte struct used to be
copied unlocked). It does not make `CurrentState -> modify -> SetCurrentState`
atomic (only the boot-thread cmdline hand-off does that, before the heartbeat
and shell run) and it does not serialise load / modify / persist of the ESP
record. Test: `TestCurrentStateNeverTorn` (two writers, one reader; the TSan
lane is the deterministic RED).

The same cmdline parse latches the **running slot**
(`boot_slot::BootRunningSlot()`, one atomic byte), kept apart from the
record's `active`: while an install is pending they differ. The
heartbeat's accounting, `update commit` and `slotinfo` all read it, so
the cmdline is parsed once.

| Reader                                | Purpose                                                          |
|---------------------------------------|------------------------------------------------------------------|
| `slotinfo` shell command              | One-screen status read.                                          |
| `updater::ResolveCurrentStateForEsp`  | Fallback when the ESP has no state file (fresh / dev volume).    |

`update apply` refuses (`InvalidSlotState`) while the ESP record has a
pending slot. `bootslot install` does not check: it replaces a pending
install.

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
   before storage (PCI, GPU, USB, audio, the storage drivers themselves)
   is counted by GRUB instead; see "GRUB-side try counter" below. The
   step loads `/boot/duetos-slot.cfg`, resolves the running slot and
   applies `BeginBootAttemptWithLoaderTries`, which is
   `BeginBootAttempt`:
   - booted `pending` with tries left: `tries_remaining - 1`;
   - booted the other slot while an install is pending (GRUB fallback
     after a load failure, a spent budget, or a manual pick):
     `Rollback` when tries <= 1, else `tries_remaining - 1`;
   - otherwise unchanged;

   followed by a fold of GRUB's `duetos_tries` from
   `/boot/grub/grubenv`: the tries become min(that result, GRUB's
   count). A GRUB count of 0 seen by a kernel running the other known
   slot rolls the install back.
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

**GRUB-side try counter.** The kernel can only charge once the ESP is
mounted, so GRUB counts attempts too, in `/boot/grub/grubenv` (the
1024-byte GRUB environment block, `duetos_tries=N`). While an install is
pending with tries left, the generated `grub.cfg`:

- sets the static `default` to the **active** slot, captures the device
  grub.cfg was read from (`set duetos_env="(${root})/boot/grub/grubenv"`)
  and runs `load_env -f "${duetos_env}" duetos_tries`; only a value of
  1..budget (budget = `min(tries_remaining, kGrubEnvTriesMax)`, 3)
  switches `default` to the pending slot. Anything else, including no or
  an unreadable grubenv, boots the active slot (fail safe: that boot's
  charge re-persists the counter, and the pending slot boots next);
- sets the static `fallback` to the legacy entry only (`"2"`); the
  counter branch that grants the pending slot a try sets it to the
  active slot, then legacy. If the active entry fails inside GRUB (no
  kernel file, bad ELF) with no try granted, GRUB therefore boots the
  legacy entry, never the pending slot uncharged: the pending slot boots
  at most budget times. With no install in flight the static fallback
  is legacy too: the other slot then holds either the image a rollback
  rejected or the one a promotion superseded (below `installed_epoch`),
  the record cannot tell which, and the kernel would treat that boot as
  an unknown running slot (nothing charged or confirmed);
- in the pending entry only, before `multiboot2`, decrements the value
  with one `if` per step (GRUB script has no arithmetic; ascending order
  so exactly one fires) and `save_env -f "${duetos_env}"`s it. Both
  commands name the same file: the entry's `set root` / `search` cannot
  move the save onto another device.

**One source of truth.** The record stays authoritative. grubenv is a
mirror: `installer::PersistSlotStateWithRoot` rewrites it, after
`grub.cfg` and under the same `SystemFileWriteScope`, on every
slot-state persist: set to the budget on install, cleared on confirm or
rollback, and re-synced after each charge. Every crash window of that
record → grub.cfg → grubenv sequence boots safely: a pending grub.cfg
with the old, counter-free grubenv boots the active slot (above), and
after a confirm or rollback the boot reconcile
(`BootSlotGrubCfgCurrent`) also rewrites a stale grubenv whenever the
record has no live counter. The host test drives each window.

That fallback costs a try the pending slot never used: the active boot
in the window is charged against the install (the fold charges any
reaching-storage boot while an install is pending). This is the safe
direction (the install ends early, it never boots extra times). With a
budget of 1 a boot in that window ends the install without the pending
slot being tried; the update has to be staged again.

**Design limit: an externally damaged grubenv.** If grubenv is deleted or
corrupted by something other than the persist path while an install is
pending, GRUB reads no counter and boots the active slot; that boot's
charge rewrites grubenv from the record's `tries_remaining`, which never
saw the pre-storage deaths GRUB had counted. The rebuilt counter can
therefore grant up to budget−1 extra pending boots. grubenv carries no
MAC (GRUB rewrites it), so this cannot be closed without a loader-side
integrity check.

GRUB may only lower it
between persists, and the charge folds that lower count back in with
min(), so a boot both counters saw is charged once and a pre-storage
death GRUB counted shows up in the record at the next boot that reaches
storage. grubenv is rewritten by GRUB, so it cannot carry the kernel MAC
that `grub.cfg` is due to get: its only authority is the try budget. It
only picks between the two slots the record names, and the fold only
lowers, so a forged value can end an install early but never select a
slot outside the record or extend its budget.

GRUB's `save_env` works only on a plain disk (no LVM/RAID), a
non-checksumming filesystem and firmware (BIOS/EFI) disk access, and
rewrites the existing file in place without resizing it (GRUB manual,
"Environment block"; `grub-core/commands/loadenv.c`). The DuetOS ESP is
plain-GPT FAT; GRUB accepts several disjoint extents, so the file does
not need to be contiguous. The installer stages GRUB as the ESP's
`/EFI/BOOT/BOOTX64.EFI` (see "Installer Integration"), so this runs on
every UEFI-installed disk. Runtime proof with the real GRUB:
`tools/test/bootslot-grubenv-smoke.sh` (the counter) and
`tools/test/installer-uefi-boot-smoke.sh` (install, reboot from the disk).

**No ESP selected.** The kernel charges only the ESP the system-volume
selection picked (`installer::FindBootSlotVolume` →
`fat32::Fat32EspVolume`). With none picked, the heartbeat asks
`installer::BootSlotLayoutPresent` whether any FAT32 volume still carries
`/boot/duetos-slot.cfg`. No: a dev / ISO boot, state in RAM, done. Yes
(selection ambiguous, no match, a legacy ESP without the record at
migration, a late device not yet re-selected): one WARN plus the
`fs.boot_slot_esp_unselected` probe, the record is left untouched and the
attempt is neither charged nor confirmed; the heartbeat retries each beat
and the next boot starts over.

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
if it is contended; the confirm step never runs before the attempt was
charged. The reads made under that lock can still wedge (USB mass storage
has no timeout on its session lock), so the hung-task detector does not
run on the heartbeat: it has its own task (`khungtask`).
With no volume that has the ESP `/boot` layout (dev boots) or a
read-only ESP, the transition is applied in RAM only; the no-layout
case is logged once at INFO. A write failure is retried on up to three
beats (WARN each), then given up. Host test: `tests/host/test_w2k_boot_slot_accounting.cpp`
(epoch survives a healthy boot, pending promotion carries its epoch,
three hung pending boots fall back and roll back).

**Operator commit.** `update commit` (`UpdaterConfirmHealthy(vol,
BootRunningSlot())`) promotes only the slot this kernel booted. With a
pending install it succeeds only when running == pending; on the old
slot it fails `PendingNotRunning` and writes nothing (it used to promote
the never-booted pending image and advance the anti-rollback epoch to
it). An unknown running slot fails `RunningSlotUnknown`. Host test:
`TestCommitRefusesUnbootedPendingSlot` in
`tests/host/test_updater_wave14.cpp`.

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
`installer::FindBootSlotVolume()` returns the ESP the system-volume
selection latched from the install record (`fat32::Fat32EspVolume()`,
see [FAT32](FAT32.md) / `fs/system_volume.h`; a legacy install without
records is adopted once), so the boot-slot writers and the
system-reserved gate use the same ESP. The installer writes those
records (`SystemVolumeRecordInstall`) right after staging the boot
artifacts; a failed record write fails the install. With no selected,
writable ESP it returns `nullptr` and slot state stays in RAM;
`PersistSlotState` likewise skips a volume without `/boot` (INFO once,
not a write-failure WARN).

## grub.cfg Generation

`GrubCfgGenerate(state, buf, cap)` emits the full installed-disk
grub.cfg as a **pure function of the state** — GRUB never parses
the state file (GRUB script can't tokenise key=value text); instead
the cfg is regenerated on every persist:

```
insmod all_video         # video setup, the same statements as boot/grub/grub.cfg
set gfxmode=1280x800x32,1280x720x32,1024x768x32,1024x768,auto
function duetos_heap_headroom { ... }   # after multiboot2: set gfxpayload=<the same list>,
                                        # then the GRUB 2.12 EFI 1 MiB heap pad
set timeout=3
set default=0            # active slot (pending only via the grubenv counter)
set fallback="2"         # legacy only; the counter branch puts a granted
                         # pending slot first: default=<pending>, fallback="<active> 2"
menuentry "DuetOS (slot a)" {        # entry 0
    ... multiboot2 /boot/duetos-kernel-a.elf slot=a
    duetos_heap_headroom
    boot
}
menuentry "DuetOS (slot b)" {        # entry 1
    ... multiboot2 /boot/duetos-kernel-b.elf slot=b
    duetos_heap_headroom
    boot
}
menuentry "DuetOS (legacy single-kernel, system partition)" {  # entry 2
    ... multiboot2 /boot/duetos-kernel.elf
    duetos_heap_headroom
    boot
}
```

**GRUB 2.12 EFI heap headroom.** The generated cfg defines
`duetos_heap_headroom` once (the same 1 MiB build-and-free string as
`boot/grub/grub.cfg`) and calls it between `multiboot2` and `boot` in every
entry. Without it GRUB x86_64-efi can call through the NULL
`SystemTable->BootServices` after `ExitBootServices` (OVMF `#UD` at RIP
~0x2129, no kernel banner), depending on the kernel image's size; the ISO
config already carried the fix, the installed disk's generator did not.
The same function assigns the default video mode list to `gfxpayload`
(1280x800x32, 1280x720x32, then GRUB's own `1024x768x32,1024x768,auto`,
whose generic tail keeps a framebuffer on a BIOS VBE without 32-bpp
modes): GRUB's `multiboot2` command
overwrites `gfxpayload` with the kernel's 1024x768 framebuffer request, so
an assignment anywhere before it has no effect
(`tests/host/test_grub_video_mode.cpp` runs the generator's output and the
ISO config through the same model of that order and compares them).
`kGrubVideoSetup` loads the video drivers and names the list as `gfxmode`.
Single source of truth:
`kGrubHeapHeadroomFn`, `kGrubVideoSetup` and `kGrubEntryTail` in
`boot_slot.cpp`; `tools/test/test-grub-heap-headroom-contract.py` decodes them
against the ISO config's pad and refuses a second kernel generator, and
`boot_slot::SelfTest` fails the boot if the generated cfg drops the call.
A disk whose current grub.cfg still boots is rewritten on its next boot
(`BootSlotGrubCfgCurrent` sees the mismatch); a disk that already dies in GRUB
before the banner cannot run that rewrite and must be repaired from the ISO
(boot it and re-run the installer or `bootslot` persist).
GAP: what OVMF does after the `#UD` (reset into the A/B fallback, or hang) is
not established here.

`set default` is the active slot; while an install with
`tries_remaining > 0` is in flight, the counter script below switches it
(and `fallback`) to the pending slot for each try GRUB has left. The
`slot=a` / `slot=b` cmdline arg tells the boot-path accounting
which slot the kernel actually booted from, so only that slot is
charged an attempt or promoted. While an install is pending with tries
left, the cfg also carries the grubenv try-counter script (top-level
`load_env` + default override, and the decrement + `save_env` in the
pending entry); see "GRUB-side try counter" above.

## Installer Integration

`installer::Install` (the shell's `install`) stages the embedded kernel ELF
into both slots of the fresh ESP, validates each copy by byte-for-byte
read-back, then runs `BeginInstall` + `PersistSlotState`, so the first boot of
the installed disk tries slot B with slot A and the system-partition kernel as
fallbacks. Every `x86_64-release*` preset embeds the kernel
(`DUETOS_INSTALLER_KERNEL_EMBED=ON`); a debug build does not.
Any copy that fails fails the install: the boot loader, either slot, the boot
menu files (`EspGrubCfgWriteFailed`), and the fallback kernel or the install note
on the system partition (`SystemFilesFailed`, FAT32 and DuetFS alike). A disk that
drops a file after the retries is not one to call installed. The slot record is
written after both kernels, so no failure leaves an `active` slot without one; a
caller that brings a kernel for slot B only gets B as the active slot. The
partitions, volumes and allow-list row of a failed install are taken back.
`layout_only` allows a build that carries no kernel or loader, and then lays out a
disk that does not start; it does not excuse a failed copy of what the build has.
Without a kernel its slot record still names slot A as active, which is where the
developer's own kernel goes.

**The files that say "installed" come last**: slot record and boot menu, then the
install note (`/boot/.duetos-installed`, on DuetFS `/etc/installed`), then the
install records (`SYSVOL.DAT`), system volume before ESP. A failure after the slot
record deletes them again while the volumes are still open
(`InstallEvidenceRollback`). On a second disk any of them would make the
computer's own install ambiguous at its next boot, which then selects no system
volume ([FAT32](FAT32.md), "System-volume selection"). This is best effort: a disk
that is pulled out, or a power cut, in these last writes can leave some of them.
Unplug or reinstall that disk then.

**After a failure** the disk carries DuetOS partitions that no system was started
from. `Install` keeps the block generation of each disk it began to erase
(`g_unfinished_generation`) until an install on it finishes, and `DescribeTarget`
does not count such a disk as the running system's, so "Run install again" works
from an installed DuetOS too. A stick that was unplugged in between has a new
generation and is judged like any other disk, and so is every disk after a restart:
its DuetOS partitions then count as a possible running system. Install to it from
the ISO.

**Refusals come before the first write.** `Install` returns without touching
the disk when the build carries no kernel or no GRUB image (`NoKernelImage`,
`NoBootLoader`; `layout_only` opts out), or when
`CheckTarget` (`fs/installer_plan.h`) rejects the disk: a partition or RAM
disk, read-only, not 512-byte sectors, too small, too large (1 PiB), in use (`--replace`
detaches the volumes instead) or DuetOS install media (`--replace-media`). In
use means a mounted volume, or an open FAT32 volume without a mount point: a
second install in one session moves `/esp` and `/system` to its own disk and
leaves the volumes of the first one open. Two
refusals have no override: a disk this system may have been started from, and
one whose first sectors or ISO descriptor cannot be read (`DiskUnreadable`),
since nobody can say what would be erased. A disk "looks blank" when its first
and last 128 KiB are all zero.

`mount -t` accepts `/esp` and `/system` too. When something other than an
install of this session is mounted there, `Install` refuses
(`MountPointInUse`); detach it with `mount -u`.

The kernel cannot tell which disk GRUB loaded it from: the legacy menu entry
names no slot, and two installs leave the system volume undecided. So the ISO's
menu says it instead, with `install-media=1` on every entry. A boot without that
word counts as one from an installed disk, and `DescribeTarget` then refuses
every disk that could hold the running system: the selected system volume or
ESP, DuetOS boot files on a FAT32 volume, a DuetOS partition type; and while no
system volume is selected, also any FAT32 or EFI system partition and any
content that no partition table describes. To install over an old DuetOS, start
from the ISO. Media written by `tools/image/build-removable-media.sh` does not
carry the word, so it can install on other disks but not over a DuetOS.

Install media is recognised by the ISO's volume id (`DUETOS_INSTALL`, set in
`kernel/CMakeLists.txt`). Side ISOs that the `tools/` scripts build have
another id and are listed as ordinary data.

**The command** (`kernel/shell/shell_install.cpp`). `install` lists the disks
with size and contents and a reason for each one that is not available
(partitions and memory disks have no row; named directly, they get their reason), asks
for a name, then for the line `ERASE <name>`. Both answers count only from the
input line, console and login session that asked, within two minutes; anything
else cancels. The disk's block generation is pinned, so a stick swapped in
between is refused (`DiskChanged`). `install DISK INSTALL` skips the questions
for scripts. The work runs on a kernel task named `installer`. The formatter
calls back after every write (up to 64 KiB of zeros at a time), a file copy
after every chunk: 16 to 256 KiB, the largest that the disk takes in under three
seconds. Up to three failed transfers per file are tried again; the byte-for-byte
read-back decides. A failed append can leave clusters linked behind the end of
the file, so its retry succeeds only when `Fat32AppendAtPath` reuses them. `ProgressPacer` turns the calls into a
line every 2 s and a short sleep every 40 ms, so the console stays usable and
the soft-lockup / runaway-cpu / irq-storm checks stay quiet. Progress and the
result also go to COM1 as `[install] ...` lines, which release builds print
too. The storage-pass mutex is held for the whole install, so `sysvol-settle`,
which waits for it, logs a `hung-task` warning about once a minute while a slow
disk is being installed.

**Partition rollback.** `Install` creates the ESP, system and crash-dump
partition block devices, then probes FAT32 volumes and mounts `/esp` and
`/system`. `InstallPartitionRollback` (`fs/installer_rollback.h`) is armed right
after the creates and undoes whatever exists on every later failure: `VfsUmount`
the mounts, `Fat32ForgetVolume` the volumes, then `BlockDeviceUnregister` the
devices in reverse order, all before the owned-region guard rolls the
allow-list back. The target disk goes on that list only after the last check of
disk, mount points and session, and the rollback removes the regions registered
for that disk since then, also one that took a freed slot. `Commit()` releases it when the install is whole. The
partition views own no heap cookie (a view's cookie is an encoded value), so
the unregisters free everything. The
guard itself is host-tested (`test_installer_partition_rollback_l02`); that
`Install` arms and commits it is pinned by a source-shape scan, since the full
function needs the GPT / auth / scheduler stack.

**The install grant.** The Production block write guard refuses writes to
the protective MBR and GPT primary header of every whole disk, and the disk
health checker reads any change there as a bootkit. `installer::Install` does
not lower the policy: it holds a `BlockInstallGrant`
(drivers/storage/install_grant.h) across `GptInitDiskForGeneration` only, bound to the
target block handle and the slot generation the install validated, after
re-checking that the calling shell line is an admin session on the console
that owns it (not Remote). While held, only that disk's LBA 0 / 1 writes pass
the guard; every other disk, every non-boot-sector rule and discards stay
refused. A write that succeeds under the grant records the hash of the exact
sector; a health scan inside the grant scope re-baselines a sector only when
the on-disk hash equals that record, and releasing the grant drops every
record, so a later out-of-band change is reported. `Fat32Format` sizes each
FAT per Microsoft fatgen103 for FAT32 (the `TmpVal2 / 2` step,
`fat32::ComputeFat32SizeSectors`), so mtools accepts the ESP.

**The ESP boot file is GRUB.** `/EFI/BOOT/BOOTX64.EFI` (the firmware's
removable-media path) is a GRUB x86_64-efi image the kernel build makes
with `grub-mkimage -O x86_64-efi -p /boot/grub` (`kernel/CMakeLists.txt`,
`DUETOS_GRUB_EFI`) and embeds as `kBinBootX64EfiBytes`; the installer
writes it next to the generated `/boot/grub/grub.cfg` and `grubenv`. The
modules the generated cfg needs are built in (part_gpt, fat, normal,
configfile, loadenv, test, echo, search*, multiboot2, boot, all_video,
gfxterm), so GRUB needs no module directory on the ESP. Until 2026-12-12
the build embedded `boot/uefi/BOOTX64.EFI`, the experimental direct
loader. Before 2026-12-05 it validated the kernel ELF header and halted;
from then on it loads `\boot\duetos-kernel.elf` straight from the ESP and
hands off to the kernel without reading `grub.cfg` or `grubenv`. Either
way a UEFI-installed disk never reached GRUB or honoured the slot
selection. `tools/test/bootslot-grubenv-smoke.sh`
boots that same image under OVMF from an NVMe ESP with the generated
grub.cfg. `tools/test/installer-uefi-boot-smoke.sh` drives the whole flow
(install from a GRUB ISO onto a blank NVMe disk, remove the ISO, boot the
disk to its login gate) on the published `x86_64-release` shape.

## Power-Cut Recovery

The record, grub.cfg and grubenv are replaced through
`installer::WriteFileReplacing` (stage `<name>.tmp`, verify, then
`Fat32ReplaceAtPathPreservingOld`, which retires the final name before it
re-creates it). A power cut in that window leaves the final name absent (or cut
short) beside a complete `.tmp`. `installer::RecoverBootSlotFiles`
(`UpdaterBeginBootAttempt` and every other updater entry via
`ResolveCurrentStateForEsp`, as a kernel system-file writer) repairs it before
the record is loaded:

- the record, grub.cfg and grubenv are each promoted from a complete staging
  copy when the final is missing or fails its completeness check (record:
  parses and ends in LF; grub.cfg: `GrubCfgLooksComplete`; grubenv: 1024 B with
  the header). The promotion is the same replace, which resumes from a matching
  staging copy;
- a staging copy that fails the check with the final absent holds nothing
  recoverable and is deleted, otherwise the replace refuses every later write
  of that name;
- slot kernels are **never** promoted: their size is unknown, so a partial
  stage cannot be told from a whole one. An orphan staging copy for a slot the
  record does not use is dropped; one for the active or pending slot is kept
  and reported.

**A lost record fails closed.** When no record loads although the ESP shows one
existed (the record file, its staging copy or a slot kernel is present),
`ResolveCurrentStateForEsp` reports it lost. `UpdaterBeginBootAttempt`,
`UpdaterConfirmBootHealthy`, `UpdaterConfirmHealthy`, `UpdaterApplyBundle*` and
the shell's `bootslot install` / `force-fail` return `InvalidSlotState` and
write nothing; the heartbeat treats it as terminal for the boot (no retry).
Rebuilding it from `Default()` would reset `installed_epoch`, the anti-rollback
floor. `update rollback` / `bootslot rollback` is the explicit operator
re-seed (the epoch restarts, WARN). A fresh ESP with no slot files is not
"lost" and still seeds `Default()`.

Test: `TestBootSlotCrashPointRecovery` (test_system_reserved_w2r) cuts the
power after every write of a persist on the real FAT32 driver and asserts the
record equals the old or new one, grub.cfg a whole generated config, grubenv a
full block, and that the next persist succeeds; `TestLostRecordNeverReseeded`
(w2k) and `TestLostRecordRefusesApply` (wave14) cover the refusals.

GAP: the replace itself is still delete + create (two windows), so GRUB can
still find no grub.cfg for the boot that follows the cut; only the next
DuetOS boot repairs it.

## Boot Self-Test

`SelfTest` runs at kernel init:

1. `Default()` produces the canonical zero state.
2. `BeginInstall(B)` puts B in `pending`.
3. `MarkHealthy(B)` promotes B and refills `tries`.
4. `BeginInstall(A)` re-arms A.
5. `Rollback` rolls back to `last_healthy`.
6. Serialise / Parse round-trips every state.
7. `GrubCfgGenerate` invariants: the static `set default` is the active
   slot, and the counter script moves to the pending slot while tries are
   left (including the exhausted-tries shape), both
   slot entries carry their `slot=` cmdline, invalid states and
   undersized buffers are refused.
8. `BeginBootAttempt`: three pending boots spend the budget and GRUB
   defaults back to `active`; the next active boot rolls back; a
   steady-state record is untouched.

Any invariant violation panics. Adding a new transition? Add its
case to the self-test.

## Known Limits / GAPs

- **UEFI only; GRUB tooling needed at build time.** The installer stages
  a GRUB x86_64-efi image; no BIOS core image is installed, so an
  installed disk boots only under UEFI. A build host without
  `grub-mkimage` + `/usr/lib/grub/x86_64-efi` embeds no loader: the
  install then refuses with `NoBootLoader`.
- **The ESP is 512 MiB.** Two debug-build slot kernels (~80 MiB each) plus
  GRUB fit with room to grow; the installer refuses disks under
  `kMinInstallSectors` (~550 MiB: ESP + 34 MiB system + 4 MiB crash dump).
- **Root hints default to `(hd0,gpt1)` / `(hd0,gpt2)`.** `PersistSlotState`
  emits them with a `search --no-floppy --file` sentinel fallback
  (`GrubCfgGenerateWithRoot`); `--fs-uuid` search is used only when a
  caller supplies the volume UUIDs.
- **Signed bundle apply and the release key (L19, 2026-12-19).**
  `update apply <esp-path>` (admin) reads a DUPK bundle from the ESP and
  calls `UpdaterApplyBundleFromReleaseKeys`. Trust anchors are compiled in:
  `cmake/gen-release-keys.cmake` turns the file named by
  `-DDUETOS_RELEASE_KEYS_FILE=<path>` into `release_keys_generated.inc`
  (`security/release_keys.{h,cpp}`, one table per trust domain:
  `SystemUpdate`, `Package`). Release builds with no key file have an
  empty table, so `update apply` answers `NoReleaseKey` (fail closed);
  RFC 8032 test keys are skipped. Lab builds (`DUETOS_LAB_BUILD`) also
  trust `tools/release/dev-release-keys.txt`, a **published DEV key**
  (seed derived from a public phrase, not a secret). Never use it for a
  release. Make a real key with `tools/release/gen-signing-key.sh <seed
  file outside the repo>` (it refuses repo paths and prints the public
  key line), sign with `tools/release/make-dupk.py build --seed-file F
  --key-id ID --epoch N --kernel K -o out.dupk`.
- **Anti-rollback floor (L19).** The ESP record (`duetos-slot.cfg`) is
  writable by anyone with the disk, so deleting it used to reset the
  epoch floor. `UPDFLOOR.DAT` (56 bytes: floor, counter value, HMAC under a
  key derived from the sealed-store auth key) plus the TPM NV counter
  `0x018D0E04` form a durable floor (`security/update_floor`,
  `seal_update_floor`). A bundle is checked against the maximum of the ESP
  epoch and this floor BEFORE any ESP write; an unreadable or tampered
  floor refuses (`EpochFloorUnavailable`, zero writes). The floor is
  raised after signature verification and before the ESP write (a failed
  raise refuses the apply), at STAGE time, not
  at commit: a staged update that later rolls back still keeps the floor
  raised. The store is registered on every boot path. With a TPM it fails
  closed: a locked, downgraded or missing seal store (no MAC key) while the
  NV counter is defined or unverifiable reads as an error, so an attacker
  cannot keep the store locked for one boot to fall back to the ESP record.
  Without a TPM the floor is `UPDFLOOR.DAT` MAC'd by the sealed-store
  subkey, with no counter. GAP: rollback or deletion of that file is not
  detected without a TPM. With a locked store (no key) and no TPM the floor
  reads Absent (only the ESP record guards), and the raise then fails, so
  `update apply` is refused (`EpochFloorRaiseFailed`) until the store is
  unlocked: fail closed for availability, not a silent unguarded apply. GAP: the TPM owner auth is empty, so another OS can undefine NV
  `0x018D0E04` (or `0x018D0E02` for the measured-boot baseline epoch) and
  delete the file; the floor then reads Absent. Concurrent applies (local
  and drsh) serialise on a bounded wait in the floor store. Repair after a
  tamper/rollback report: `update floor-reset confirm [epoch]` (admin session
  on a local line, the admin password typed again on the hardware keyboard, no
  drsh desktop channel open); it never resets below the floor of an older
  authentic record that was put back.
- **Single state file.** A corrupt record does not stop the machine
  booting, because GRUB uses `grub.cfg`. The kernel first tries the
  staged `.tmp` copy; if that fails it refuses slot updates until an admin
  runs `update rollback` or `bootslot rollback`, which re-seeds the record
  and restarts the ESP epoch.

## Related Pages

- [Install Flow](../tooling/Install-Flow.md) — third-party app
  install context (different problem, similar
  active/pending/rollback discipline).
- [Live Updates](../tooling/Live-Updates.md) — kernel-update
  workflow that this subsystem backs.
- [VFS](VFS.md) — the path-resolution surface the state-file path
  consts (`kSlotStateFilePath`) reach through.
- Boot hand-off: the generated `grub.cfg` passes `slot=a|b`;
  `kernel/core/boot_bringup.cpp` latches it.
