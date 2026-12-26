# TPM 2.0 — the sealing half, and only the sealing half

DuetOS talks to a TPM 2.0 over the FIFO/TIS interface. It implements
sealing, PCR measurement and the hardware RNG. It does not implement,
and will not implement, endorsement-key export, attestation identity
keys, or quote signing.

That is a deliberate product decision, not a gap in the driver. This
page records what was built, how the refusal is enforced, and the one
condition under which the rule would be reopened.

## The rule

> **DuetOS implements the SEALING half of TPM and never the IDENTITY
> half.**

| In scope | Out of scope, permanently |
|---|---|
| Seal / unseal of local secrets, bound to a PCR policy | Endorsement key (EK) export, EK certificate reads |
| PCR extend + read | Attestation identity keys (AIKs) |
| Hardware RNG | `TPM2_Quote` and every other signed assertion |
| Non-exportable key storage, monotonic counters | Any remote attestation protocol |

The out-of-scope column is not an arbitrary line. Those commands, and
only those commands, turn a TPM into a stable, remote-visible hardware
identity. They are the mechanism behind device fingerprinting and
"only approved configurations get service" lock-out. Everything in the
left column is useful to the machine's owner and useless to a remote
party trying to identify them.

A TPM is a passive coprocessor with no network path of its own. It
cannot leak anything the OS does not choose to send. So the defence is
not to filter what the chip says — it is to never build the sender.

### The condition that would void the rule

Nothing about a hardware generation, a vendor, a certification
programme, or a piece of software that "requires attestation to run"
is sufficient. The rule would be reopened only if DuetOS itself grew a
use for a signed assertion that never leaves the machine **and** the
project could demonstrate that the same signed structure could not be
replayed to a remote verifier. Absent a proof of that second half the
answer is no — "an application wants it" is precisely the demand the
rule exists to refuse.

## How the refusal is enforced

By capability and by construction, not by a policy check that a future
edit could quietly invert. Four independent layers:

1. **There is no raw passthrough.** `kernel/drivers/tpm/tpm.h` exposes
   typed operations (`TpmGetRandom`, `TpmPcrRead`, `TpmPcrExtend`,
   `TpmSeal`, `TpmUnseal`, `TpmNvCounterEnsure` / `Read` / `Increment`)
   that build their own commands. There is
   deliberately no "submit these bytes to the TPM" entrypoint, because
   one would let any caller hand-marshal `TPM2_Quote` and walk around
   every other layer. This is the most important of the four.
2. **The transport holds an allow-list.** `wire::CommandAllowed()` in
   `kernel/drivers/tpm/tpm_wire.h` enumerates the sealing-half opcodes;
   `TpmTisTransact` refuses anything else before a byte reaches the
   FIFO. It is an allow-list, so an opcode nobody has considered yet is
   refused by default. Both transports (TIS and CRB) call
   `wire::CommandBytesAllowed()`, which adds a handle check for the NV
   commands: `NV_DefineSpace` / `NV_ReadPublic` / `NV_Read` /
   `NV_Increment` must name an NV Index in the TCG Owner range
   (`01 80 00 00`..`01 BF FF FF`). Opcode-only gating would let a future
   builder point `TPM2_NV_Read` at an EK certificate (`01 C0 00 02`),
   which is the identity half. `TPM2_NV_Certify` is a named refusal.
3. **The refused opcodes are named.** `kCcQuote`, `kCcCertify`,
   `kCcActivateCredential`, `kCcGetTime` and the rest are written down
   as constants next to the allow-list, so a reader who greps for them
   finds an explicit refusal rather than an absence they might read as
   an oversight — and so that adding one to the allow-list is a visible
   diff under the comment explaining why it must not be.
4. **Tests fail if someone adds attestation.**
   `tests/host/test_tpm_wire.cpp` asserts each identity-half opcode is
   refused, and the boot self-test re-asserts it on every machine,
   with or without a TPM.

There is no ring-3 syscall in this slice: no guest binary can reach the
TPM at all, by any path. When a guest-facing seal API lands it will be
cap-gated and its key material derived per-application and salted per
install, so two applications cannot correlate on a shared identifier
even locally.

## What is implemented

| Piece | State | Notes |
|---|---|---|
| TIS/FIFO transport | REAL | Locality handshake, burst-count flow control, `tpmGo`, response read |
| Presence detection | REAL | Distinguishes absent, present-but-unstartable, and working |
| ACPI TPM2 table | REAL | Read for the Start Method (and the CRB control area); FIFO (2, 6) and CRB MMIO (7) accepted, ACPI-start CRB variants (8, 11) and anything else stand down |
| `TPM2_Startup` | REAL | Handles the already-started-by-firmware case |
| `TPM2_Shutdown` | REAL | `CLEAR` only: the transport refuses `TPM_SU_STATE` and every other argument. Sent once on a reboot or power-off, by a `ControllerOff` hook that runs after the disks (`TpmShutdownPrepare`), on its own thread; the hook waits at most 1 s, then the power-off goes on. No other command reaches the chip after it succeeds. Boot prints `[tpm] last shutdown orderly=yes` or `=no` from `TPMA_STARTUP_CLEAR` |
| `TPM2_GetRandom` | REAL | Mixed into the kernel entropy pool at boot |
| `TPM2_PCR_Read` | REAL | One PCR per call, SHA-256 bank |
| `TPM2_PCR_Extend` | REAL | Password auth area |
| Measured-boot tripwire | REAL | See below |
| Seal / unseal | REAL | Big-endian marshalling + response validation (`CreatePrimary`, `Create`, `Load`, `Unseal`, `StartAuthSession`, `PolicyPCR`, `PolicyGetDigest`) in `tpm_wire.h`, software PCR policy digest builder in `tpm_seal.h`, and `TpmSeal` / `TpmUnseal` in `tpm.cpp` (`kObjUserWithAuth` cleared so password auth cannot bypass PCR policy) |
| CRB interface | REAL | Start method 7 (AMD fTPM / Intel PTT): `TpmCrbTransactHardened` in `tpm.cpp` (locality, Ready/Idle, bounded `CTRL_START` polling with cancel) over the `tpm_crb` register model; same allow-list gate as TIS |
| NV monotonic counters | REAL | `NV_DefineSpace` / `NV_ReadPublic` / `NV_Increment` / `NV_Read` in `tpm_nv.{h,cpp}`; kernel API `TpmNvCounterEnsure` / `TpmNvCounterRead` / `TpmNvCounterReadAnchored` (also reports whether `NV_ReadPublic` proved the counter when the value read fails) / `TpmNvCounterIncrement` in `tpm.h`. Consumed by the auth-store and RBAC-store rollback epochs (`security/seal_boot.cpp`), the update floor (`security/seal_update_floor.cpp`) and the sealed-baseline epoch (`tpm_baseline_boot.cpp`). See "NV monotonic counters" below |

Registers are at the architectural window `0xFED40000`. That covers a
discrete LPC/SPI chip and an fTPM in AMD PSP or Intel PTT identically —
from the OS side they are the same register file, which is why there is
one driver and not three.

### Absence is never faked

A machine with no TPM reads all-ones from the unbacked window and
reports `present=no (no TIS responder at 0xFED40000)`. A chip that
answers the bus but fails `TPM2_Startup` reports `present=no` with a
*different* reason. Those are distinct observable states and the boot
log distinguishes them. No path substitutes a zero, an empty digest, or
a fabricated success for hardware that is not there.

## Measured boot as a local tripwire

`kernel/drivers/tpm/tpm_measure.cpp` answers one question, on this
machine, for this machine's owner: **has the boot chain changed since I
last looked?**

Detection without reporting. Nothing signs a PCR set and nothing sends
one anywhere. The composite digest is a function of the firmware and the
kernel configuration, not of the chip's endorsement key — two machines
with identical firmware and an identical boot command line produce an
identical digest, so it could not single out a machine even if it did
leak. That property is load-bearing, not incidental.

A mismatch **warns**; it does not refuse to boot. Refusing to boot on a
PCR mismatch is exactly the lock-out behaviour this design set out to
avoid. The tripwire's job is to tell the owner, not to decide for them.

What is measured:

| PCR | Contents |
|---|---|
| 0-7 | Firmware's own measurements (not ours) |
| 8, 9 | GRUB's — **excluded from the composite**, see below |
| 10 | Kernel build identity (git hash + branch) |
| 11 | Kernel command line, minus the `tpm.baseline=` token |

The composite is SHA-256 over PCR 0-7, 10 and 11, each **read back from
the chip** rather than computed locally — that is what makes anything
else that extended a PCR visible.

PCR 10 is reported by the kernel itself. It does not hash the kernel file,
so a modified kernel that reports the same git hash and branch gives the
same value.

Two exclusions are deliberate and were both found by running the thing:

- **PCR 8 and 9 are GRUB's.** Its TPM module measures its own commands
  into 8 and the files it loads into 9, and those commands include the
  raw kernel command line — the pinned baseline included. Folding them
  in made the digest depend on the baseline, so pinning it changed it
  and no boot could report a match. Observed directly: two boots
  differing only in the baseline value produced different digests.
- **The `tpm.baseline=` token is stripped before PCR 11.** Same
  self-reference, one level up.

### Arming it

Boot once, read the digest from the `[tpm-measure]` line, and pin it:

```
tpm.baseline=<64 hex characters>
```

`// GAP:` this only holds where editing the boot configuration leaves
the boot **image** byte-identical, because PCR 4 measures that image.
A conventional install, whose boot config is a file the loader reads,
is fine. Under `tools/qemu/run.sh`, `DUETOS_EXTRA_CMDLINE` rebuilds the
ISO with the config embedded in the EFI image, so PCR 4 moves with the
baseline and no pinned boot in that harness can report `match`.

The deeper limitation is that the baseline shares storage with the thing
it measures, so someone who can edit the boot configuration can add a
token *and* re-pin. The isolated alternative is the **sealed baseline**
(`tpm_baseline_store.h`, `tpm_baseline_boot.cpp`): `tpm.baseline=seal`
writes `TPMBASE.DAT` (a MAC'd manifest plus a key `TpmSeal`ed to PCRs
0-7, 10, 11) to the DuetOS system volume, and later boots
(`tpm.baseline=require`) unseal and verify it.

**Rollback anchor.** Each provisioning defines (first time) and increments
the NV counter `nv::kNvIndexBaselineCounter` and seals the new value into
the manifest's `policy_epoch`; every check reads the counter (read-only)
and requires `policy_epoch >= counter`. An older `TPMBASE.DAT` restored
together with its older OS image reproduces the old PCRs, so the TPM
still unseals its key and the MAC still verifies; only the epoch floor
catches it (`RollbackRejected` -> `MISMATCH`, boot integrity CHANGED).
A counter proven to exist with no store reads as `STORE-MISSING` even
without `require`. Proven means the value was read, or `NV_ReadPublic`
matched our written counter template and Name and only the `NV_Read`
after it failed (`nv::NvCounterReadAnchored`, `anchor_proven` in the
report). An undefined counter next to a store is `MISMATCH` (no floor-0
fallback). An unreadable counter next to a store, or a provisioning
whose counter cannot advance (owner password set, NV full, index taken),
is `error` and writes nothing. No store and no proven counter is
`no-store` (verdict stays UNPINNED). The boot line shows
`nv-epoch=<value>` or the `TpmNvError` name.

Operational consequences:

- **Counter existence unknown on a never-provisioned machine.** No
  `TPMBASE.DAT` and a counter that is undefined, never incremented,
  replaced by a foreign index (other owner software; DuetOS provisioning
  refuses such an index, so it was never our anchor), or whose
  `NV_ReadPublic` itself fails (a transport fault, `NvBusy` that outlasts
  the retries, a TPM error) is `no-store`: boot integrity stays UNPINNED,
  not CHANGED (owner decision 2026-12-13: a machine never provisioned
  must not read as tampered). The boot line keeps the cause
  (`nv-epoch=<TpmNvError>`) and the WARN "epoch counter foreign or
  unverifiable and no TPMBASE.DAT" fires. Consequence: a provisioned
  machine whose store is deleted while `NV_ReadPublic` fails is
  `no-store` too, so provisioned machines should still boot with
  `tpm.baseline=require`, which makes it `STORE-MISSING`. Treating
  *unknown* existence as `no-store` is a fail-open choice the decision
  text does not spell out; it is the lane's reading and awaits the
  owner's confirmation.
- **Counter proven, value unreadable.** When `NV_ReadPublic` proves our
  written counter and the `NV_Read` that follows fails (busy past the
  retries, transport, malformed response, auth, or a code that
  contradicts `NV_ReadPublic`), a missing store is `STORE-MISSING`
  (WARN "sealed baseline store MISSING: the TPM NV epoch counter exists")
  and a present store is `error`. Proof from any retry attempt counts. A
  transient `NvBusy` (`TPM_RC_RETRY` / `NV_RATE` / ...) is retried up to
  5 times, 2 ticks apart, before it counts.
- **Failure after the counter advanced.** Provisioning advances the
  counter before it writes `TPMBASE.DAT`; if sealing the manifest or the
  FAT32 save fails after that, the counter stays moved and the next
  ordinary boot reports `STORE-MISSING`. A cmdline `seal` is refused there
  (see "Re-provisioning" below); recover with `tpm baseline reseal confirm`.
- **Upgrading a store sealed before the anchor existed.** Such a store
  (`policy_epoch` 1, counter undefined) is indistinguishable from a store
  whose anchor was removed, so it reports `MISMATCH` (boot integrity
  CHANGED) with the WARN "sealed baseline has no TPM NV anchor" on every
  boot. Recovery: `tpm baseline reseal confirm` (see below).

**Re-provisioning (owner decision 2026-12-19).** `tpm.baseline=seal` on the
cmdline provisions only a TPM that was never provisioned (counter undefined
or never written). With the counter proven to exist and `TPMBASE.DAT`
deleted it is refused before any seal, NV increment or store write:
outcome `STORE-MISSING`, WARN "tpm.baseline=seal REFUSED", serial sentinel
`[tpm-baseline] reseal=REFUSED nv-counter=present-or-unverifiable
owner-authorisation-required`. A counter whose existence cannot be checked
is refused as `ERROR`. The only way over an existing counter is the shell
command `tpm baseline reseal confirm`: it needs an admin session (the admin
password was entered at login) on the LOCAL console (the machine's own
keyboard, physical presence; a COM1 or drsh line is refused even when it
carries an admin session, and keys arriving over the virtio-console are
tagged remote like drsh keys, so a host-side console stream cannot confirm). It deletes `TPMBASE.DAT`, seals this boot's PCRs,
advances the counter and writes the new store (`TpmReprovisionSealedBaseline`).
A failed seal leaves no store, so the next boot reports `STORE-MISSING`
(fail closed). No owner-controlled NV index is needed.

`// GAP:` this narrows rollback, it does not close it. An attacker with
the local admin password and the console, or an image built before this
gate, can still re-provision; an owner who undefines the counter AND
deletes the store reads as never provisioned (`NO-STORE`) unless booted
with `require`. None of this has
run against a physical TPM or swtpm yet: in particular, whether a real
TPM's `NV_ReadPublic` on an undefined index classifies as `NotDefined`
only changes the logged `nv-epoch=` cause when no store is present
(both report `no-store` then), but a misclassification next to a store
decides `MISMATCH` (anchor missing) versus `error`.
`tests/host/test_tpm_sealed_baseline_wave26.cpp` covers the decision
logic and, in `TestEpochRealReadPath`, the kernel's real read path
(`ReadEpoch` + `RetryNvBusy` compiled verbatim, `NvCounterReadAnchored`)
against a wire-level fake TPM; `tests/host/test_tpm_nv_w2t.cpp` covers
`NvCounterReadAnchored` itself.

## NV monotonic counters

A TPM NV counter only ever increases; it is what lets a sealed store
notice that an older copy of itself was put back (rollback).

**Indices.** All five live in the Owner range of the TCG *Registry of
Reserved TPM 2.0 Handles and Localities* v1.1 rev 1.00, Table 2
(`01 80 00 00`..`01 BF FF FF`, "OS or application specific usages" per
Table 3). The registry assigns nothing inside that range, so a value
there can collide with other owner software; a collision is detected and
refused, never adopted.

| Index | Use |
|---|---|
| `0x018D0E00` (`nv::kNvIndexRollbackCounter`) | Auth-store rollback epoch. Defined at key provisioning, incremented once per sealed auth-store save (`security/seal_store.cpp`) |
| `0x018D0E01` (`nv::kNvIndexSelfTestCounter`) | Boot self-test only, so the self-test's per-boot increment never moves the rollback epoch |
| `0x018D0E02` (`nv::kNvIndexBaselineCounter`) | Sealed measured-boot baseline epoch. Incremented only by a `tpm.baseline=seal` provisioning (the first one also defines it and spends one increment initialising it); read on every boot check |
| `0x018D0E03` (`nv::kNvIndexRbacRollbackCounter`) | RBAC-store (`RBAC.DUE`) rollback epoch (`security/seal_store.cpp`) |
| `0x018D0E04` (`nv::kNvIndexUpdateFloorCounter`) | Update anti-rollback floor (`security/seal_update_floor.cpp`) |

**Attributes** (`nv::kCounterAttributes` = `0x02040014`):
`TPM_NT_COUNTER | AUTHWRITE | AUTHREAD | NO_DA`, SHA-256 nameAlg, empty
authValue, empty authPolicy, dataSize 8.

- AUTHWRITE/AUTHREAD with an empty authValue: owner auth (assumed empty,
  as for the storage primary) is needed once, to define the Index. An
  owner password set later by another OS does not break increments.
  Anyone with TPM access can increment, which is only a denial of
  service (the store reads as rolled back and the system boots RAM-only,
  per the owner decision). Nobody can decrement.
- NO_DA: the authValue is empty and public, so there is nothing to
  guess. Without it, a TPM put into dictionary-attack lockout by other
  software would also block our increments (Part 1 §19.8).
- Not ORDERLY: an orderly counter is advanced on a disorderly reset,
  which would read as an epoch mismatch after every crash. Not
  POLICY_DELETE, no lock attributes, not PLATFORMCREATE.

**Adoption.** Every operation starts with `TPM2_NV_ReadPublic`. An
existing Index is used only if its `TPMS_NV_PUBLIC` is byte-equal to the
template (`TPMA_NV_WRITTEN` may differ) and its Name equals
`000B || SHA-256(template)`. Anything else is `TpmNvError::IndexMismatch`
and no further command is sent. Undefining and redefining the Index
identically cannot roll it back. The first increment of a counter starts
above any value a counter with the same Name ever had (Part 1 §37.2.6.3).
The reference implementation keeps one TPM-wide maxCount that every
deleted written counter folds into, and starts a new counter at
maxCount + 1. A redefinition therefore shows up as a forward jump in
value. It has the same Name, so the Name check does not catch it.

**Errors** (`TpmNvError`): `NoDevice`, `InvalidIndex`, `NotDefined`,
`IndexMismatch`, `NvSpaceExhausted`, `AuthFailed` (owner password set or
owner hierarchy disabled), `Lockout`, `NvBusy`, `Uninitialized`,
`Corrupt`, `Transport`, `TpmError`. The kernel wrappers log failures at
DEBUG; the caller decides how loud to be.

GAP: commands use a clear password session, like the rest of this tier,
so a bus interposer could forge responses. Revisit with salted HMAC
sessions bound to the Index Name.

## Testing it

QEMU emulates a TPM, so this is testable on a dev box without hardware:

```bash
sudo apt-get install -y swtpm swtpm-tools
DUETOS_TPM=1 tools/qemu/run.sh
```

`run.sh` starts a per-run `swtpm` and attaches it as `-device tpm-tis`.
It fails loudly if `swtpm` is missing rather than booting without a TPM,
because a silent fallback would make an absent-TPM run masquerade as a
TPM run and turn the self-test into a false green.

From 0.8 swtpm sends `TPM2_Shutdown` itself when it stops. `run.sh` turns that
off, so the orderly bit shows what the kernel did.

`tools/test/tpm-shutdown-smoke.sh` boots three times on one TPM state: a
power-off, a boot that must read `orderly=yes` and is then cut off, and a boot
that must read `orderly=no`. It passes with swtpm 0.7.3 (2026-12-24); no
physical TPM has run it. On a host without swtpm,
`tpm-shutdown-smoke.sh standin` does the same with `tools/test/tpm-standin.py`.
That checks the kernel's side only. It adds a chip that never answers
`TPM2_Shutdown`: the power-off must go on.

Expected on a good boot:

```
[tpm] present=yes
[tpm-tis-selftest] PASS
[tpm-selftest] PASS (live: rng + pcr read)
[tpm-nv-selftest] PASS (index=0x...018d0e01 before=0x...N after=0x...N+1)
[tpm-measure] boot-integrity=unpinned digest=<64 hex>
```

The NV self-test runs only in builds with boot self-tests (debug by
default), only with a TPM present, and only when the cmdline carries
`tpm_nv_selftest=1`. Without that token it prints `[tpm-nv-selftest]
self-test SKIP (opt-in: tpm_nv_selftest=1)` and sends no NV command. It
is opt-in because the first run permanently defines an owner NV Index,
and every run writes NV, on a TPM the machine may share with other OSes.
With the token it defines the self-test Index on first boot and
increments it once per boot:

```bash
DUETOS_TPM=1 DUETOS_TPM_STATE_DIR=<dir> DUETOS_EXTRA_CMDLINE=tpm_nv_selftest=1 tools/qemu/run.sh
```

Keeping the same state dir across boots shows persistence: the second
boot's `before` equals the first boot's `after`. A TPM refusal that is
about the machine rather than DuetOS (owner password set, NV full or
busy, DA lockout, Index taken) prints `[tpm-nv-selftest] self-test SKIP
(<reason>)` plus a WARN; any other failure prints `FAIL`, a WARN, and
fires `kBootSelftestFail` with value `0x4E5600 | step`.

Hosted tests: `tpm_wire` (marshalling and the allow-list),
`power_shutdown` (the time limit on `TPM2_Shutdown`, with a chip that never
answers), `tpm_seal_marshal`
(seal/unseal wire encodings, bounds/overflow rejection, software PCR
policy digest derivation, and permanent identity-op refusal),
`tpm_nv_w2t` (NV golden command bytes, counter Name, truncated /
oversized / inconsistent replies, response-code classification, the
Owner-range submission gate, and Ensure/Read/Increment against a fake
TPM), and
`cmdline` (token parsing and the strict hex decoder the baseline depends
on).

## Notes for the next person

Two things cost real time during bring-up and are worth knowing:

- **`TPM_STS` bits are not packed upward from bit 0.** `stsValid` is
  bit 7 and `commandReady` bit 6 (TCG PC Client PTP §6.5.2.5). The
  intuitive guess yields a driver that reads a perfectly plausible
  status byte and then waits forever on a bit that means something
  else. A self-test now pins the whole layout.
- **ACPI Start Method 6 is FIFO, not CRB.** 6 is the TPM 2.0
  FIFO-over-MMIO interface and is what QEMU's `tpm-tis` reports; only
  7, 8 and 11 are the Command Response Buffer. Refusing 6 makes the
  driver stand down on hardware it can actually drive.

The per-PCR values are logged at DEBUG during the composite fold, so an
unexpected `CHANGED` can be narrowed to a single PCR in one boot rather
than by bisection.
