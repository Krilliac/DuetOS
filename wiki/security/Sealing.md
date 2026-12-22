# Sealed Auth Store

> **Audience:** Security reviewers, operators installing DuetOS on a disk
>
> **Execution context:** Kernel - boot task (`BootBringupDevices`) for the
> attach and the boot passphrase prompt; auth's persist mutex for every
> later save / load
>
> **Maturity:** v1 - TPM PolicyPCR seal or Argon2id boot passphrase;
> TPM NV counter rollback protection anchored on TPM NV state;
> host-tested (TPM path against a fake TPM only), passphrase path
> live-smoked (QEMU has no TPM)

## Overview

> The RAM-only store the kernel keeps before the sealed volume attaches is sealed under a per-boot CSPRNG key
> (fails closed while the RNG is unseeded), never `kAuthDefaultBootSealKey`. That literal remains only as a
> legacy read key: on a fresh boot it adopts a store written by an older image, and the adopted table is treated
> as forgeable (admins must change their password at migration). A failed save of the account table is recorded
> (`AuthLastSaveFailed`) and shown by `useradd`, `userdel` and `passwd`. Deleting the logged-in account runs the
> session wipe hook (shell history, line buffers, console output rings), like a logout.

Before this slice the account table was persisted under a key every
DuetOS image knows (`kAuthDefaultBootSealKey`), so anyone with the disk
could forge accounts. Sealing slice 4 moves it to `AUTH.DUE` on the
installed system volume, encrypted under a key that only this install can
recover (TPM unseal under its PCR policy, or the boot passphrase). That
protects the confidentiality of the accounts; how far it protects their
authenticity against someone who can write the disk depends on the TPM
anchor below and its [known limits](#known-limits):

- `kernel/security/seal_key.{h,cpp}` - the install root key (IRK) file
  `SEALKEY.DAT`, key derivation, passphrase prompt loop.
- `kernel/security/seal_store.cpp` - the `AUTH.DUE` envelope and the
  epoch / counter rules.
- `kernel/security/seal_boot.{h,cpp}` - kernel glue: system-volume file
  I/O, TPM calls, provisioning and re-provision, the boot attach.
- `kernel/security/seal_console.{h,cpp}` - the COM1 / PS/2 console
  prompts (passphrase, new passphrase, re-provision confirmation); a
  missing UART never counts as input.
- `kernel/fs/system_volume.cpp` (`SystemVolumeLookupRootFile`) - the
  strict tri-state root-directory lookup every seal file read uses.
- `kernel/security/auth.cpp` - `AuthAttachSealedStore` /
  `AuthSealedStoreUnavailable`: once attached, the sealed store is auth's
  only save / load target.

The seal core (`seal_key.cpp`, `seal_store.cpp`) reaches the platform only
through a `SealPlatform` ops table, which is what the host tests fake.

## Key hierarchy

```
IRK (32 B, CSPRNG)
 |-- TPM mode:        TPM2 seal under PolicyPCR {0,2,4,7,10}
 |-- passphrase mode: ChaCha20-Poly1305 wrap, KEK = Argon2id(passphrase,
 |                    salt 16 B, 64 MiB / 16 MiB floor, t=3, p=1), AD = SEALKEY.DAT[0,112)
 |
 |-- K_meta = HKDF-SHA256(salt = install_id, IKM = IRK, "duetos/seal/v1/meta")
 |            HMAC-SHA256 over SEALKEY.DAT[0,936)
 |-- K_auth = HKDF-SHA256(salt = install_id, IKM = IRK, "duetos/seal/v1/auth")
 |            ChaCha20-Poly1305 key of AUTH.DUE
 `-- K_rbac = HKDF-SHA256(salt = install_id, IKM = IRK, "duetos/seal/v1/rbac")
              ChaCha20-Poly1305 key of RBAC.DUE
```

`SEALKEY.DAT` (968 bytes, magic `DUETSEAL`, v1) carries the mode, the
`counter_bound` flag, the NV counter base, the KDF parameters, the TPM
sealed blob or the passphrase wrap, and the **binding**: the system
volume's identity (kind + id) and the install id from `SYSVOL.DAT`. All of
it is authenticated (HMAC in both modes; in passphrase mode the binding
is also AEAD associated data). A key file copied to another volume, or a
volume whose record was rewritten, fails with `WrongVolume`; any edited
byte fails with `Tampered` / `Malformed`.

All crypto is the in-tree set: `crypto/hkdf`, `crypto/hmac`,
`security/argon2id`, `security/chacha20_poly1305`, `crypto::VolatileZero`.
Key material and passphrase buffers are wiped on every exit path.

## AUTH.DUE and rollback protection

`AUTH.DUE` = `DUETAUTH` | version 3 | flags | u64 epoch | 12-byte nonce |
u32 length | ciphertext | tag; the 40-byte header is the associated data.
`RBAC.DUE` (W4-2 / W4-2b) shares the parameterised `StoreLoadImpl` /
`StoreSaveImpl` implementation and the exact same 40-byte header +
ChaCha20-Poly1305 envelope with magic `DUETRBAC`, key `K_rbac`,
system-reserved paths `/RBAC.DUE` / `/RBAC.DUE.tmp`, and its own TPM NV
monotonic counter `kNvIndexRbacRollbackCounter` (`0x018D0E03`) so `AUTH.DUE`
and `RBAC.DUE` saves never desynchronise each other's rollback epoch.
`SealKeyProvision` defines the RBAC counter alongside the auth counter and
records its authenticated base (`rbac_counter_base`, `kFlagRbacCounterBound`)
in `SEALKEY.DAT`, so an uncommitted first save never locks out the next boot
while deletion of a committed `RBAC.DUE` still reads `RolledBack`. On an
upgraded install that still carries an older `SEALKEY.DAT` (without
`kFlagRbacCounterBound`), `SEALKEY.DAT` and `AUTH.DUE` unlock normally while
`RBAC.DUE` runs without rollback protection and logs a boot `WARN` on every
boot. Because `sealkey=reprovision` only runs when `SEALKEY.DAT` is missing
(`NoKeyFile`) or refused (`Downgraded`), it does nothing while that older key
file still unlocks: to upgrade an install to RBAC rollback protection, the
operator must remove `SEALKEY.DAT` from outside first, then boot once with
`sealkey=reprovision` and type `REPROVISION` on the local PS/2 keyboard (which
probes/ensures both the auth and RBAC NV counters before deleting any store
files, then discards the previous accounts/RBAC store and provisions a fresh
`SEALKEY.DAT` bound to both counters). If the RBAC NV counter later appears on
the TPM while `SEALKEY.DAT` still lacks `kFlagRbacCounterBound`, unlock refuses
with `Downgraded` until re-provisioned. When no
installed system volume is attached, RBAC stays RAM-only under a per-boot
CSPRNG random key (no constant key, wiped on attach/unavailable). Because the
pre-change constant-key RBAC store only ever lived on RamVol
(`/system/secrets/rbac.duet`), there was never a durable constant-key store
to migrate: on `NoStore`, `RbacAttachSealedStore` seals the live table only,
and `/RBAC.DUET` stays system-reserved and is never read. If `SEALKEY.DAT`
fails to unlock or `RBAC.DUE` fails authentication / rollback checks, RBAC
stays strictly RAM-only (`RbacSealedStoreUnavailable` /
`RbacPersistenceBlocked`), keeping `RBAC.DUE` untouched. Operator
re-provision (`sealkey=reprovision` confirmed on the local PS/2 keyboard)
removes `RBAC.DUE.tmp` and `RBAC.DUE` alongside `AUTH.DUE.tmp`, `AUTH.DUE`,
and `SEALKEY.DAT`, and records the new live RBAC counter base in the fresh
`SEALKEY.DAT`.

When the store is `counter_bound`, the epoch must equal the TPM NV
monotonic counter (`kNvIndexRollbackCounter`, see [TPM](TPM.md#nv-monotonic-counters)):

| Boot finds | Verdict |
|---|---|
| `AUTH.DUE` valid, epoch == counter | use it |
| `AUTH.DUE.tmp` valid, epoch == counter | commit it (a save crashed after the increment) |
| `AUTH.DUE` present otherwise | RolledBack (valid, old epoch) / Unreadable |
| nothing, counter == base | first save not done yet (NoStore) |
| nothing, counter moved | RolledBack (deletion) |
| counter read fails | CounterError |

Only `epoch == counter` is accepted - never `counter - 1`. A save writes
`AUTH.DUE.tmp` with `counter + 1`, increments the counter (and requires
the new value to be exactly `counter + 1`), then renames over `AUTH.DUE`.
A crash at any point leaves either the old file (counter not moved) or a
staged file the next boot commits. Any counter error, or a failed rename
after the increment, stops every further save this boot.

RolledBack / Unreadable / CounterError keep the files untouched and leave
the accounts RAM-only with auth's persistence block set. An admin on the
local console can then replace the store (`unlock --auth-store`,
`AuthReplaceUnreadableStore`), which commits `counter + 1` over it.

`counter_bound` is fixed at provisioning and authenticated. The only later
rewrite of `SEALKEY.DAT` during unlock is the passphrase re-wrap to a higher
KDF cost, which keeps it unchanged. If the TPM refuses `NV_DefineSpace`
(auth failure or NV space exhausted) the install proceeds unbound and
every boot prints `[seal] WARNING: auth store has NO rollback protection`.
Other TPM errors (busy, lockout, transport) provision nothing and retry
next boot.

## TPM anchor

The metadata MAC key `K_meta` comes from the IRK that the same file
delivers, so the MAC proves only that a key file is self-consistent:
someone with raw disk write access can build a complete new `SEALKEY.DAT`
(passphrase mode, his own IRK, the binding read in clear from
`SYSVOL.DAT`) plus an `AUTH.DUE` holding his accounts. What he cannot
forge is the TPM's NV state, so the boot anchors on it. Once the DuetOS
rollback counter exists on this TPM:

| Boot finds | Result |
|---|---|
| an unbound key file (passphrase mode, or TPM mode without the flag) | refused before any unseal or prompt: `Downgraded`, RAM-only, files kept |
| an unbound key file and the counter state unreadable | `AnchorUnknown`, RAM-only (fail closed) |
| no `SEALKEY.DAT` | `CounterExists`: RAM-only, nothing provisioned, WARN |
| no `AUTH.DUE`, counter past `counter_base` | RolledBack (above) |

`NotDefined` from the counter read is the only answer that lets an unbound
key file through, which is what a TPM that refused `NV_DefineSpace` at
install (or a TPM-less install whose machine later gained a TPM) returns.

Starting over on purpose (the key file really was lost, a `Downgraded`
key file is to be discarded, or the disk is being reinstalled on the same
machine) needs the operator twice: boot once with `sealkey=reprovision` on
the kernel command line, then type `REPROVISION` on the machine's own
(PS/2) keyboard at the prompt `[seal] type REPROVISION to start a new auth
store: `. Local means every byte of the line, Enter included, came from the
i8042 (PS/2) scancode ring - the only Local source. A confirmation with any
byte from COM1 (a BMC / IPMI serial-over-LAN console looks like this) or
from a remote console is
refused with a WARN and `[seal] re-provision refused: confirm on the local
keyboard`, and nothing is deleted. A confirmed re-provision runs in three
steps — **probe -> delete -> provision**: first it verifies seeded entropy and
probes/ensures both the auth (`kNvIndexRollbackCounter`) and RBAC
(`kNvIndexRbacRollbackCounter`) TPM NV counters so a TPM error aborts before
any file is touched; next it removes `RBAC.DUE.tmp`, `RBAC.DUE`,
`AUTH.DUE.tmp`, `AUTH.DUE` and any `SEALKEY.DAT` (none of them can be opened
on this TPM any more); finally it provisions a fresh key bound to both live
counters (`counter_base` / `rbac_counter_base` = their current values) and
creates new stores from the current tables in the same boot. Removing before
provisioning means a crash midway
leaves the `CounterExists` state (re-provision again), never a new key next
to an old store. A failure anywhere in a confirmed re-provision is RAM-only,
never the public-key store. The boot logs the re-provision as a WARN.
Neither a disk edit nor a boot-menu edit alone can trigger it; both
together with the local keyboard can (Known limits).

Ways out of a locked key file:

- `Downgraded` (an unbound file while this TPM holds the counter): the
  operator re-provision above discards it and its accounts. Clearing the
  TPM in firmware setup instead removes the counter, after which the
  unbound file unlocks again with its accounts (but clearing the TPM also
  destroys every other TPM key on the machine).
- `AnchorUnknown` (the counter could not be read): a TPM fault, not a file
  problem. Reboot; if it persists, the TPM needs attention in firmware
  setup. Nothing in the OS can tell whether the counter exists, so it fails
  closed.

## Boot flow

`SealBootAttach` runs once, in `BootBringupDevices` right after the
system volume is selected and `GuardLoadDiskExceptions`:

1. No disk writes (`BootNoDiskWrite`), or no installed system volume:
   nothing is attached; accounts live in RamVol as before.
2. The volume has no valid own install record, or the selection was
   revoked: `AuthSealedStoreUnavailable` (RAM-only, never the
   public-key store).
3. `SEALKEY.DAT` present: the TPM anchor check, then unlock (TPM unseal,
   or up to 5 passphrase attempts). Any failure: locked this boot,
   RAM-only, files kept; a `Downgraded` file only goes away through the
   operator re-provision (above).
4. `SEALKEY.DAT` absent: provision. With a TPM this is silent on a first
   boot (no rollback counter yet); if the counter already exists it is
   `CounterExists` and RAM-only unless the operator re-provisions (above).
   Without a TPM it happens only when the cmdline has `sealpass=set`
   (choose + repeat on the console); otherwise a WARN and RAM-only, so
   unattended boots never block on a prompt.
5. Attach: restore from `AUTH.DUE`, or migrate the current table into a
   new `AUTH.DUE`. A table that came from the public-key store has every
   admin flagged must-change (anyone could have written it).

Every seal file read goes through `fs::SystemVolumeLookupRootFile`, which
walks the root directory itself and keeps three answers apart: found,
absent, and could-not-tell. Absent means the walk reached a real 0x00
end-of-directory slot or a real on-disk end-of-chain marker. A failed
cluster or FAT-sector read, a free, bad or out-of-range chain link, and a
root chain longer than 64 clusters (`kRootChainMaxClusters`, at most
256 KiB at the 4 KiB maximum cluster size) are all errors (locked or
RAM-only), never "no key file" (which would provision over the real one) or
"no store" (which would migrate the default accounts over an unbound store).
The generic FAT32 walker (`WalkDirChain`) is bounded at the 2 MiB FAT
directory limit and fails past it (until 2026-12 it stopped silently at 64
clusters, and before the FAT32 read-error fix it read a failed FAT read as
the end of the directory), but its single `false` and `Fat32LookupPath`'s
`false` both cover a miss and a failed walk alike. The seal lookup uses
neither: it needs a separate Error / Absent answer, and it keeps the tighter
64-cluster cap. This matters in practice: a
small system volume has 1 sector (16 slots) per cluster, and the staged
long names (`AUTH.DUE.tmp`) are recreated on every save, so the seal
entries often sit past the first root cluster.

Durability: a device with no flush command (`Fat32SyncResult::NoBarrier`)
is accepted as flushed, with one WARN per boot. Refusing would leave such
machines with no durable accounts at all; the cost is confined to
counter-bound stores, where a power cut that loses the unflushed
`AUTH.DUE.tmp` after the increment leaves the next boot RolledBack (fail
closed, RAM-only until an admin replace), never on an older store.

Entropy: the install root key, the passphrase salt and wrap nonce, and every
`AUTH.DUE` nonce come only from a kernel pool that is seeded
(`core::RandomIsSeeded`: CPU RDSEED/RDRAND, TPM2 GetRandom, virtio-rng or
the health-tested TSC-jitter collector;
the TSC-seeded DRBG alone is modelable). `SealPlatform::random` returns
false otherwise and the core refuses with `NoEntropy`, the same rule as
`PersistenceEncode`. Provisioning draws everything before the TPM counter
is defined, so a refusal writes nothing and leaves the TPM untouched (the
next seeded boot provisions, never `CounterExists`); a confirmed
re-provision checks the pool before it removes the old store; an ordinary
attached save refusal stages nothing, leaves the counter and `AUTH.DUE`
alone, keeps the epoch intact, and arms the deferred-seal marker
(`PersistenceArmDeferredSeal`) so a save (or deferred-seal flush via
`PersistenceFlushDeferredSeals`) after the pool is seeded later in the boot
commits. By contrast, if the refused save is the initial `NoStore`
migration during `AuthAttachSealedStore` (`MigrationFailed`), `auth.cpp`
latches `g_persist_blocked = true` until the next seeded boot (or an admin
replace). Each refusal is a WARN and the accounts stay RAM-only; serial
sentinel
`[seal] auth store not sealed: no hardware RNG seeded the entropy pool;
RAM-only`.

The passphrase prompt reads COM1 and the PS/2 keyboard directly (the
serial input pump and keyboard reader start after Devices), one byte from
each per pass so neither starves the other, never echoes, waits 60 s per
attempt, and ends on an empty line or Ctrl-C. A COM1 line-status register
that reads 0xFF (no UART at 0x3F8, the floating bus) is never data, so a
machine without COM1 still answers on the keyboard. The COM1 read is
`arch::SerialReadByteNonblocking` (with the 0xFF test in `SerialLsrRxReady`),
shared with the image guard prompt. It passes through the same receive ring as
the serial-input pump's read; a ring slot is wiped when its byte is taken.
Keys buffered before the prompt are flushed until the PS/2 ring is empty
(`Ps2KeyboardRawPending`), so a key release in the queue does not stop
the flush and leave later keys to leak into the passphrase.
Serial sentinels: `[seal] boot passphrase: `, `[seal] new boot
passphrase: `, `[seal] repeat boot passphrase: `, `[seal] auth store
unlocked and restored`, `[seal] auth store created from the current
accounts`, `[seal] auth store locked: <reason>` (rollback-counter paths) and
`[seal] auth/RBAC stores locked: <reason>; accounts and RBAC RAM-only this
boot`.

## Known limits

- GAP: a system disk that registers after the boot pass is not attached
  until the next boot (no late attach).
- GAP: a machine with no RDRAND/RDSEED, no TPM and no virtio-rng falls
  back to `RandomCollectJitter()` (`kernel/util/random_jitter.cpp`); if
  its TSC jitter fails the SP 800-90B health tests (coarse or virtualized
  TSC), it stays unseeded and accounts stay RAM-only until a boot-loader
  RNG handoff lands. The collector runs ahead of `AuthInit` (so the
  first-boot password draws on it), before the timer and scheduler are up;
  if that run is refused it is retried once before the deferred seals. The
  password drawn after a refused run stays flagged weak.
- GAP: only a PS/2 (or i8042-emulated) keyboard or COM1 can answer the
  passphrase prompt, and only that keyboard can confirm a re-provision: USB
  HID is not up at this boot stage. A USB-only TPM-less machine times out to
  RAM-only; a USB-only TPM machine that loses `SEALKEY.DAT` cannot start
  over in-OS (it needs a PS/2 keyboard, or firmware that emulates one).
- No TPM (or the TPM disabled in firmware setup): nothing anchors the
  files. Someone with raw disk write access can substitute a passphrase-mode
  key file and store of his own, or delete both and boot with
  `sealpass=set`; the store then holds his accounts. The boot only shows
  the no-rollback-protection warning. Owner decision 1 accepts this for
  TPM-less machines.
- TPM with an empty owner password (typical when no other OS took
  ownership; another OS booted on the machine can use it): that user can
  `TPM2_NV_UndefineSpace` the counter (the anchor reads `NotDefined`), or
  `TPM2_Create` an object under the same PolicyPCR digest, read the counter
  (AUTHREAD, empty authValue) and forge a counter-bound key file plus an
  `AUTH.DUE` whose epoch equals the counter. TPM sealing keeps the existing
  IRK secret; it does not make a replaced key file authentic against this
  attacker. Closing it needs an owner-authorised or policy-bound NV index
  and a key-file signature rooted in the TPM (a later sealing slice).
- The re-provision gate is two factors, neither authenticated: the
  command line is not in the seal PCR set (PCR 8, 9 and 11 are excluded)
  and the keyboard needs only physical presence. Someone with disk write
  access AND the machine's keyboard can delete `SEALKEY.DAT`, re-provision,
  and end with a counter-bound store of his own accounts. The only trace is
  the WARN on that boot; later boots look normal. Decided by the owner
  (2026-12-12): accepted as the recovery path for a lost key file and the
  discard path for a `Downgraded` one, but only from the Local channel (the
  i8042 / PS/2 scancode ring); COM1 and remote confirmations are refused, so
  a serial-over-LAN console cannot start a store. The code cannot tell a
  physical PS/2 keyboard from a BMC or KVM that emulates an i8042 one. Revisit if the command line
  joins the measured PCR set.
- A device with no flush command counts as flushed, with one WARN per boot
  (Durability, above). Decided by the owner (2026-12-12): kept.
- The FAT32 write paths the seal glue calls (`Fat32CreateAtPath`,
  `Fat32DeleteAtPath`, `Fat32RenameAtPathOverwrite`) read chain links
  through `ReadFatLink` and probe names with `WalkDirOnDisk`: a failed FAT
  read or a bad link aborts the write with an I/O error instead of reading
  as end-of-chain (see [FAT32](../filesystem/FAT32.md)).
- With the anchor in place, deleting `SEALKEY.DAT` and `AUTH.DUE` on a
  machine whose TPM holds the counter locks the store (RAM-only) instead
  of seeding default accounts. That also means a crash during the very
  first provisioning (counter defined, key file not yet renamed) needs the
  operator re-provision once.
- GAP: one rollback counter per TPM - a second DuetOS install on the same
  machine (internal disk + USB stick) needs an explicit re-provision, and
  the two installs then share the counter, so each one's saves read as a
  rollback on the other (RAM-only, fail closed) - revisit with a
  per-install NV index derived from the install id.
- Passphrase KDF (Owner Decision #7): new provisions and unlock-time
  re-wraps use Argon2id at 64 MiB (`kPassKdfMemoryKib = 65536`, t=3, p=1)
  via the page-backed frame matrix in `argon2id.cpp`, with a 16 MiB floor
  (`kPassKdfFloorMemoryKib = 16384`) under boot-self-test hypervisor builds
  or low RAM (< 128 MiB free). Legacy 1 MiB (`1024 KiB`) files still
  unlock and are best-effort re-wrapped on unlock with fresh salt/nonce.
- GAP: the TPM path (PolicyPCR seal / unseal, the `PermissionDenied` ->
  policy-mismatch mapping, NV counter ordering) has only run against the
  host-test fake; the swtpm two-boot QEMU test the design calls for has
  not run (swtpm missing on the dev host) - run it before relying on a
  TPM install.
- GAP: PCR 10 holds the kernel's own build identity (git hash and branch),
  reported by the kernel itself. An update to another commit fails the
  unseal until the update path re-seals; the boot then runs RAM-only with
  the store kept. It does not hash the kernel file, so a modified kernel
  that reports the same identity still unseals.
- The 60 s prompt busy-waits on the boot task; the soft-lockup watchdog
  may WARN while it waits.
- The unbound-install warning is printed at every boot by the kernel,
  not by the installer.

## Testing it

- `tests/host/test_seal_key_s4.cpp` - RFC 5869 / 8439 / 9106 vectors, the
  derived-key and envelope goldens, tamper of every field, the epoch /
  counter matrix, crash windows (increment lost, reply lost, torn rename,
  failed staging, first save), the TPM anchor (substituted passphrase and
  unbound TPM key files refused before any prompt, deletion not silently
  re-provisioned, explicit re-provision bound to the live counter),
  passphrase attempt limits and timeouts, wipe of keys and scratch, and
  `NoEntropy` (a refused IRK, salt or nonce draw writes nothing, defines no
  counter; a refused store nonce stages nothing and a later save commits).
- `tests/host/test_seal_lookup_s4.cpp` - the tri-state root-file lookup
  over the real FAT32 driver: with every device read failing, all three
  seal names are errors, never absent; a root directory over several
  1-sector clusters with only the FAT-sector reads failing gives errors for
  every name past the first cluster; a root chain past the 64-cluster cap
  and a free link mid-chain are errors; entries in the 64th cluster are
  found.
- `tests/host/test_auth_sealed_s4.cpp` - auth over the real seal core:
  migration with must-change admins, restore across a reboot, the counter
  advancing per save, replay blocking until an admin replaces, a locked
  store refusing every write, the lock contract.
- `tests/host/test_seal_boot_s4.cpp` - executes `seal_boot.cpp` over the
  real seal core, a fake TPM and a fake system volume: a confirmed Local
  re-provision removes `AUTH.DUE.tmp` then `AUTH.DUE` (and a `Downgraded`
  `SEALKEY.DAT`), provisions, creates a new store the same boot and
  restores it on the next; no `sealkey=reprovision`, no `REPROVISION`, or a
  COM1 / remote confirmation deletes nothing and ends RAM-only; a failed
  delete, lookup, flush, TPM seal or key-file write midway ends RAM-only
  (`AuthSealedStoreUnavailable`), never the public-key store; a foreign key
  file is never a re-provision target; a flush-less device warns and
  completes; an unseeded entropy pool (`core::RandomIsSeeded` false) makes
  no TPM or passphrase root key, no salt and no `AUTH.DUE`, defines no
  counter, deletes nothing on a confirmed re-provision, and the next seeded
  boot provisions. Twelve single-decision mutations of `seal_boot.cpp` each
  fail it.
- `tools/test/test-seal-boot-contract.py` - boot ordering, fail-closed
  routing, exact epoch rule, no secret on serial / klog, in-tree crypto,
  tri-state file reads (no `Fat32LookupPath` in the glue), the anchor
  running before unseal / prompt / counter define, the operator-gated
  re-provision (Local channel only, also for a `Downgraded` file, old store
  removed first, never a fallback), the root lookup never using `WalkDirChain` /
  `ReadFatEntry`, the account table fitting the sealed payload, every seal
  random draw checked and gated on `core::RandomIsSeeded`.
- `tests/host/test_seal_console_sc.cpp` - compiles `seal_console.cpp`
  over faked port I/O and a faked PS/2 ring: an all-PS/2 line is Local, any
  COM1 byte (all of it, the Enter alone, one letter, a NUL) makes it Serial,
  COM1 bytes typed before the prompt are flushed, no UART (LSR reads 0xFF)
  still reads the keyboard, a timeout / empty line / Ctrl-C wipes the
  buffer, over-long input stays inside the buffer.
- `tools/test/seal-passphrase-smoke.sh [BUILD_DIR]` - four QEMU boots on
  one disk: provision with `sealpass=set`, unlock after a wrong attempt,
  lock (files unchanged) when nobody answers, and unlock with the
  passphrase typed on the emulated PS/2 keyboard (QEMU monitor `sendkey`)
  while COM1 stays idle. The TPM path needs
  swtpm and is covered by the host tests only.
