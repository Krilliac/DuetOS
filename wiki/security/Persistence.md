# Persistence — secrets at rest

> **Audience:** RBAC + auth implementers, installer authors, TPM driver authors
>
> **Execution context:** Kernel
>
> **Maturity:** v1 — accounts and roles are sealed to disk on an installed
> system volume; the TPM path is tested against a fake TPM on the host only

Accounts and roles are saved only on an installed system volume, and only
when the root key is protected by a TPM or by a boot passphrase chosen with
`sealpass=set`. A live ISO, or an install without either, keeps them in RAM
and loses them at reboot. Booting with `no-disk-write` also keeps them in
RAM.

## What problem this solves

Without persistence every reboot wipes the account and role tables. The
secrets-at-rest layer keeps them across reboots without storing them in the
clear. A fresh store gets an admin with a random one-time password and a
disabled guest (see
[Auth-and-Login](Auth-and-Login.md#first-boot-credentials)). Every account
or role change is saved automatically, and a store that cannot be verified
at boot is refused, never replaced by a weaker one.

## Threat model

Adversaries we're defending against:

1. **Offline attacker holding the disk image.** The most common
   compromise vector. Mitigation: the stores are encrypted under keys
   derived from a random root key. That key is sealed to the TPM, or
   wrapped under a boot passphrase. In passphrase mode the protection is
   only as strong as the passphrase.
2. **Untrusted local user with read access to a system partition.**
   Defense: the same encryption; the files are useless without the root
   key.
3. **Online attacker who has compromised a user-space process.**
   Defense: kernel-mediated capability gating
   (`wiki/security/Capabilities.md`); user-space cannot read raw
   secrets even with stdio/fs access.

Out of scope:
- Defense against a kernel-mode adversary. Once they're in the
  kernel they hold every cap; secrets at rest are moot.
- Defense against a hardware adversary with cold-boot DRAM
  capture. We can't beat that without ARM TrustZone or AMD SEV-SNP.

## On-disk layout

The durable files are at the root of the system volume named by the install
record:

| File | Content |
|------|---------|
| `SEALKEY.DAT` | the random install root key, TPM-sealed or wrapped under the boot passphrase, plus authenticated metadata |
| `AUTH.DUE` | the account table |
| `RBAC.DUE` | roles and memberships |

Each store is encrypted with ChaCha20-Poly1305 under its own subkey,
derived by HKDF from the root key. Formats, rollback rules and the
re-provision steps are in [Sealed Auth Store](Sealing.md).

`/system/secrets/auth.duet` and `/system/secrets/rbac.duet` are a
different thing: a store on the RAM volume, encrypted under a random
per-boot key. It does not survive a reboot.

The RAM store and other small secrets use the `DSEC` envelope
(`kernel/security/persistence.h`):

```
struct DuetSecretsFile {
    u8 magic[4];            // 'D','S','E','C'
    u32 format_version;     // = 1 today (the envelope; the auth
                            //   payload inside carries its own
                            //   version, DAUT v2: see Auth-and-Login)
    u32 record_count;
    u32 record_size;        // bytes per record (locked at write time)
    u8 kdf_salt[16];        // Argon2id salt (not secret)
    u32 kdf_memory_kib;     // Argon2id parameters of this envelope
    u32 kdf_time_cost;
    u32 kdf_parallelism;
    u32 reserved;           // zero
    u8 nonce[12];           // ChaCha20-Poly1305 nonce
    u8 ciphertext[record_count * record_size];
    u8 mac[16];             // Poly1305 tag over header + ciphertext
};
```

## Key derivation

**Root key.** A random 32-byte install root key is TPM-sealed to PCRs 0, 2,
4, 7 and 10. Without a TPM it is wrapped under
Argon2id(boot passphrase), and only when the operator chose one with
`sealpass=set`. HKDF subkeys of the root key encrypt `AUTH.DUE` and
`RBAC.DUE`.

| Protection | TPM mode | Passphrase mode |
|------------|----------|-----------------|
| Disk read elsewhere | yes | yes, as strong as the passphrase |
| Disk moved to another machine | the unseal fails | unlocks with the passphrase |
| Old store copied back (rollback) | refused through a TPM NV counter, when the TPM let DuetOS define it | not detected; every boot prints a warning |

After a failed unseal the boot runs with the accounts RAM-only and the
store kept, and an admin can replace it. The seal does not cover the kernel
file itself: PCR 10 holds the build identity the kernel reports about
itself (see [Sealing](Sealing.md#known-limits)). DuetOS implements the
sealing half of TPM only: sealing a key is in scope, remote attestation of
the result never will be.

**Argon2id cost.** Password records and the passphrase wrap use 64 MiB,
t=3, p=1 (page-backed 4 KiB frames in `argon2id.cpp`). Under a
boot-self-test hypervisor build or low RAM (< 128 MiB free) the floor is
16 MiB, never lower. The `DSEC` envelope is separate: it accepts at most
512 KiB (`kPersistenceMaxMemKib`), so a forged header cannot force a large
allocation.

## Record format V2 (in-kernel)

```c
struct PasswordHashRecordV2 {
    u32 version;      // = 2
    u32 algorithm;    // 1 = PBKDF2-HMAC-SHA256, 2 = Argon2id
    u8 salt[16];
    u8 hash[32];      // tag
    union {
        struct { u32 iterations; u32 reserved[3]; } pbkdf2;
        struct { u32 memory_kib; u32 time_cost; u32 parallelism; u32 reserved; } argon2id;
    } params;
};
// total: 72 bytes
```

V1 records (56 bytes, PBKDF2 only) round up to V2 on the next
successful verify — see *Lazy migration* below.

## Lazy migration

`AuthVerify` reads the record's algorithm tag and runs the matching
KDF (V2 records are algorithm-tagged; see
`security/password_hash.h::PasswordHashRecordV2`). On a successful
verify of a record that is *below the current KDF defaults*
(`PasswordHashBelowDefaults`: PBKDF2, or Argon2id with memory or time
cost below `PasswordArgon2idDefaults()`), `VerifyImpl` re-hashes the
plaintext password with the current defaults and installs the fresh
record. The user notices nothing; the in-memory record gets stronger
silently, and the next snapshot export carries the upgraded form. A
re-hash that fell back to PBKDF2 (heap pressure) is never installed
over an Argon2id record; the next login retries.

The floor KDF profile (16 MiB / t=2 Argon2id, 1000 PBKDF2 iterations)
applies only to a boot-self-test build running under a hypervisor
(`PasswordKdfCheapProfile`) or when free physical RAM is under 128 MiB
(never below the 16 MiB floor, Owner Decision #7). A production image on
normal RAM gets 64 MiB / t=3 whether it runs on bare metal or in a VM.

Coverage: `kernel/security/auth.cpp::AuthLazyMigrationSelfTest`
injects a PBKDF2 V2 record into a probe account, drives one
`AuthVerify`, then asserts the stored algorithm tag flipped to
`Argon2id`. Wired into the boot self-test list.

Both code paths run a full derivation regardless of which kind
wins, so the verify wall-clock is uniform across "user not found
/ user found, wrong password / user found, right password" and
also uniform across "old V1 record / new V2 record." Unknown-user,
locked-account and no-password verifies run against a decoy record
built by `PasswordHashCreateDecoyV2` at `AuthInit`, with the same
algorithm (Argon2id) and cost parameters `PasswordHashCreateV2` stamps
on new accounts, so refusal timing does not reveal whether a name
exists or is locked. Known limit: accounts holding a legacy PBKDF2
record, a PBKDF2 record from the heap-pressure fallback (both
re-hashed only on the next successful login) or Argon2id params sealed
under an older profile verify at a different cost (`// GAP:` in
`auth.cpp`).

## System-reserved files are kernel-write-only

The persisted trust files on the system volume are `GUARD.DAT`,
`TPMBASE.DAT`, `SEALKEY.DAT`, `AUTH.DUE` and `RBAC.DUE`. The
same protection covers the boot chain under `/boot` and `/EFI`. These are
system-reserved on every writable FAT32 volume: every mutator refuses them
unless the caller holds
`fs::SystemFileWriteScope`. The rule and its mechanism are documented in
[FAT32](../filesystem/FAT32.md#system-reserved-paths-enforced-inside-the-mutators).

A process with `kCapFsWrite` can therefore no longer rewrite the guard
allowlist, the TPM baseline, or the A/B slot record and `grub.cfg`.

The persistence-drop detector (`security/canary.cpp`) watches the same set
on every volume, plus the autostart paths. Its default mode is Advisory: it
logs an event and refuses nothing. The Production and Forensic policies set
Deny. It checks create, truncate, delete, rename, link and mode changes,
but not an in-place overwrite of an existing file. The FAT32 gate above is
separate and does refuse such writes.

Guard and the TPM baseline read and write these files only on the system
volume chosen from the install record (`SYSVOL.DAT`; see
[FAT32](../filesystem/FAT32.md#system-volume-selection-install-record)),
never on another marker-carrying volume, whatever the probe order.
`GUARD.DAT` and `TPMBASE.DAT` carry no MAC yet. Sealing slice 4 binds the
selected volume's identity and install id into the authenticated metadata
of `SEALKEY.DAT`, so a volume whose record was forged or swapped cannot
unlock the auth store (`WrongVolume`, accounts RAM-only).

## What's wired up today

| Surface                              | State                                                                  |
|--------------------------------------|------------------------------------------------------------------------|
| Blake2b primitive                    | REAL — `kernel/security/blake2b.{h,cpp}`, KAT-verified                 |
| Argon2id                             | REAL — `kernel/security/argon2id.{h,cpp}`, RFC 9106 §5.3 KAT-verified  |
| `PasswordHashRecordV2`               | REAL — Argon2id is now the V2 default; PBKDF2 retained for migration   |
| ChaCha20-Poly1305 AEAD               | REAL — `security/chacha20_poly1305.{h,cpp}` is a `[[nodiscard]] bool` adapter over `crypto/chacha20_poly1305` (one AEAD core, RFC 8439 §2.8.2 KAT); Encrypt zeroes the tag on invalid arguments and every sealing caller checks it |
| `DuetSecretsFile` envelope           | REAL — `kernel/security/persistence.{h,cpp}`, round-trip + tamper KATs |
| `AuthExportSnapshot` / Import        | REAL — `kernel/security/auth.{h,cpp}`, boot self-test pins the path    |
| `RbacExportSnapshot` / Import        | REAL — `kernel/security/rbac.{h,cpp}`, boot self-test pins the path    |
| Lazy V1→V2 (PBKDF2→Argon2id) upgrade | REAL — fires on `AuthVerify` success; boot self-test pins behaviour    |
| Durable auth and RBAC stores         | REAL — `SEALKEY.DAT` + `AUTH.DUE` + `RBAC.DUE`, see [Sealed Auth Store](Sealing.md) |
| TPM mode on real hardware            | UNVERIFIED — host tests with a fake TPM only                           |
| Entropy-readiness gate               | REAL — `PersistenceEncode` fails closed until `core::RandomIsSeeded()` |

AEAD failures are not silent: `EncodeWithMaterial`, `StoreEncodeWithMagic`, and the `SEALKEY.DAT` wrap wipe their partial output and fail. KEKs in `persistence.cpp` are wiped with `crypto::ScopeWipe`. Host tests: `chacha_aead_result`, `aead_caller_contract`.

**Entropy readiness.** `PersistenceEncode` draws a fresh 16-byte salt
and 12-byte nonce for every envelope. On a CPU without RDRAND/RDSEED
(QEMU `-cpu qemu64`, pre-Ivy-Bridge) the kernel pool starts from a
TSC-only seed, which makes both modelable, and a repeated
(salt, nonce) pair under one password reuses the ChaCha20 keystream.
So the encoder refuses (returns false, one `persistence` WARN per boot)
until `core::RandomIsSeeded()` is true: at least 32 bytes of hardware
RNG output (CPU RDSEED/RDRAND at init, or TPM2 GetRandom / virtio-rng
through `RandomMix`) or of the health-tested TSC-jitter collector
(`RandomCollectJitter`) have been hashed into the DRBG. Decode is not
gated: it uses the salt and nonce stored in the envelope.

On a machine without RDRAND/RDSEED this rests on the jitter run that
`BootBringupDesktop` makes right before `AuthInit`. If it is credited, the
pool is seeded and the boot-time seals below work. If its health tests
refuse it, boot order leaves the pool unseeded at first: `AuthInit` and
the three seal self-tests run in `BootBringupDesktop`, the RamVol auth
flush in `BootBringupKernelServices` before `TpmInit`, and virtio-rng is
probed in `BootBringupDevices`. On such a boot the boot-time seals are
refused, `PersistenceSelfTest` asserts the refusal and round-trips a
fixed test salt/nonce instead, and `AuthPersistSelfTest`,
`AuthSnapshotSelfTest` and `RbacSnapshotSelfTest` print
`SKIP (entropy pool not seeded; sealing fails closed)`: their seal
round-trip coverage on such a boot comes only from the host tests (CI
smoke boots `-cpu max`, which has RDRAND). A refused seal arms a
one-shot flag; `PersistenceTakeDeferredSeal()` returns true once the
pool is seeded. Boot registers a deferred-seal handler
(`PersistenceSetDeferredSealHandler`) that re-seals the boot-time auth
and rbac stores (`KLOG_INFO` `persistence : entropy pool seeded after
refused seals; re-sealing auth + rbac stores`; on-demand
`PersistenceEncode` callers such as `assistant_remote.cpp`'s
`AssistantSealApiKey` propagate the refusal directly to their caller and
are not re-sealed by the handler). If either `AuthSyncPersisted()` or
`RbacSyncPersisted()` returns false, the handler logs a WARN and returns
false so `PersistenceFlushDeferredSeals()` re-arms the deferred-seal
marker for retry. Boot calls `PersistenceFlushDeferredSeals()` right
after `VirtioInit` in `BootBringupDevices`, so TPM or virtio-rng credit
brings the on-disk stores up to date in the same boot. The only `RandomMix` callers are `SeedKernelEntropy` (from `TpmInit`, called once
in `BootBringupKernelServices`), `PullEntropy` (from `VirtioRngProbe`
in `VirtioInit`), and `RandomCollectJitter` (called in
`BootBringupDesktop` before `AuthInit`, and once more after `VirtioInit`
in `BootBringupDevices` if that run was refused). `VirtioInit` has two call sites: `BootBringupDevices`
and the `drivers/virtio` fault-domain restart callback in
`kernel/drivers/virtio/virtio.cpp`; both call
`PersistenceFlushDeferredSeals()`, so if the boot-time virtio-rng pull
timed out or lost its credit to the health check, a later
`drivers/virtio` domain restart that seeds the pool still flushes the
refused seals. An
encoder arms the flag before its deciding seeded check, so a refusal
can never land after a `Take` that already saw the pool seeded (an
encode that sees the pool seed between its two checks seals normally
and leaves one redundant re-seal pending). The re-seal goes through
the normal save paths: `AuthSavePersisted` still keeps an unreadable
auth store (`AuthPersistenceBlocked`) and never writes past a locked
sealed store, and `RbacSavePersisted` writes the live roles, which is
what `RbacInit` itself already does when the rbac store fails to load
(it reseeds defaults and saves them; the refused save is the only
difference on a boot that is still unseeded there). `SealBootAttach` runs later in
`BootBringupDevices` and supersedes the public-key auth store exactly
as it does after any earlier mutation. `PersistenceSelfTest`'s
unseeded leg also arms the flag through the public encoder; on such a
boot `AuthInit` has already refused, so it changes nothing. The
first-boot admin password is flagged weak on the same predicate
(`RandomIsSeeded()`, not the CPU tier).

Known limit, operator-visible: with no hardware RNG at all (no
RDRAND, no TPM, no virtio-rng), and when the jitter source also fails its
health test, the pool never seeds, auth and rbac
re-seal attempts on every mutation are refused and discarded, and
password changes, user removals and role changes stay RAM-only. The
next boot reloads the older sealed store if one is on disk, which can
bring back a credential revoked during that boot. The single per-boot
WARN reads `encode refused: entropy pool not seeded (no CPU RNG, no
jitter, no TPM/virtio-rng credit yet); secret-store changes stay RAM-only
until a credited entropy source seeds the pool and the stores are re-sealed`.
Host tests: `tests/host/test_entropy_seed_w3s_a7.cpp` (real `random.cpp`
+ `persistence.cpp`, plus the `entropy_seed_hw_w3s_a7` CPU-RNG leg) and
the unseeded, weak-flag, deferred re-seal and Take/refuse
interleaving legs of `tests/host/test_auth_persist_wave22.cpp`. See
[Util — Randomness](../kernel/Util.md#randomness) for the credit rules.

The boot self-tests of these layers run only in self-test builds
(`DUETOS_BOOT_SELFTESTS=ON`). The host tests cover them in CI.

## Related pages

- [Sealing](Sealing.md)
- [RBAC and Elevation](RBAC-and-Elevation.md)
- [Capabilities](Capabilities.md)
- [VFS](../filesystem/VFS.md)
