# Persistence — secrets at rest

> **Audience:** RBAC + auth implementers, installer authors, TPM driver authors
>
> **Execution context:** Kernel (read/write) + boot installer (write-only first-boot path)
>
> **Maturity:** v1 — sealed ChaCha20-Poly1305 + Argon2id envelopes are
> live for both RBAC (`/system/secrets/rbac.duet`, Wave 10) and accounts
> (`/system/secrets/auth.duet`, Wave 22, `[auth-persist-selftest] PASS`),
> with custom persistence backends and fail-closed reload; TPM NV-sealed
> wrap keys remain pending.

## What problem this solves

Historically the kernel seeded two hardcoded accounts (`admin / admin`,
`guest / ""`) on every `AuthInit()` and rebuilt role/membership tables on
every `RbacInit()`. Since deep-pass A-S3 (2026-12-12) neither exists: a
fresh store gets an admin with a random one-time password and a disabled
guest (see [Auth-and-Login](Auth-and-Login.md#first-boot-credentials)). RBAC (`rbac.cpp`, Wave 10) and account records
(`auth.cpp`, Wave 22) now persist sealed snapshots automatically on
mutations and reload fail-closed at boot; TPM-sealed hardware KEK wrapping
remains a follow-on. Without persistence:

- The first-time-user UX is "log in as `admin / admin`" — which is
  the canonical default-credential vulnerability every threat model
  treats as game over.
- Operators can't add real accounts. Every reboot wipes the table.
- There's no plausible deployment story past "demo VM."

This page documents the design for the secrets-at-rest layer that
fixes all of that.

## Threat model

Adversaries we're defending against:

1. **Offline attacker holding the disk image.** The most common
   compromise vector. Mitigation: every credential record is
   stored under an Argon2id-derived KEK; the KEK is wrapped by a
   TPM-sealed key.
2. **Untrusted local user with read access to a system partition.**
   Defense: same KEK protection + filesystem ACLs that deny
   non-root read of `/system/secrets`.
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

```
/system/secrets/
    accounts.duet      — encrypted account table (auth.cpp records)
    roles.duet         — encrypted role table (rbac.cpp records)
    memberships.duet   — encrypted user→role bindings
    kek.sealed         — TPM-sealed KEK wrap (only when TPM driver lands)
    header.duet        — format version + KDF params + wrap algorithm
```

Each `*.duet` file has the same envelope:

```
struct DuetSecretsFile {
    u8 magic[4];            // 'D','S','E','C'
    u32 format_version;     // = 1 today (the envelope; the auth
                            //   payload inside carries its own
                            //   version, DAUT v2: see Auth-and-Login)
    u32 record_count;
    u32 record_size;        // bytes per record (locked at write time)
    u8 nonce[12];           // ChaCha20-Poly1305 nonce
    u8 ciphertext[record_count * record_size];
    u8 mac[16];             // Poly1305 tag over header + ciphertext
};
```

ChaCha20-Poly1305 (RFC 8439) is the AEAD. The kernel already has
SHA-256 and HMAC; ChaCha20-Poly1305 is the natural next primitive
to land for at-rest encryption.

## KEK derivation

```
KEK = Argon2id(
    password=user_password,
    salt=16_byte_per_install_salt,
    memory=64_MiB,             # default (65536 KiB); 16 MiB floor under hypervisor/low RAM
    time_cost=3,
    parallelism=1,
    output=32_bytes
)
```

The salt is generated once at first-boot install, stored in
`header.duet` (in cleartext — salts are not secret). Default memory is
64 MiB (`kArgon2idMaxMemKib = 65536`, page-backed 4 KiB frames in
`argon2id.cpp`); under a boot-self-test hypervisor build or low RAM
(< 128 MiB free) the floor is 16 MiB (`16384 KiB`), never lower (Owner
Decision #7). The envelope decoder retains `kPersistenceMaxMemKib = 512`
as its untrusted-header DoS cap.

TPM sealing has landed for the account table (sealing slice 4, see
[Sealed Auth Store](Sealing.md)): a random 32-byte install root key is
TPM-sealed to PCRs 0, 2, 4, 7 and 10 (or, without a TPM, wrapped under an
Argon2id boot passphrase) in `SEALKEY.DAT`, and HKDF subkeys encrypt
`AUTH.DUE` with a TPM NV counter as the rollback epoch. DuetOS implements
the sealing half of TPM only: sealing a key is in scope, remote
attestation of the result never will be. A disk moved to another machine
(or a changed boot chain) fails the unseal; the boot then runs with the
accounts RAM-only and the store kept, and an admin can replace it.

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

## First-boot installer

When `/system/secrets/header.duet` doesn't exist, the kernel
boots into installer mode:

1. Prompt for an admin username + password (kernel-trusted prompt,
   same path as the elevation broker).
2. Generate the per-install salt and the random session key.
3. Argon2id-derive the KEK from the password + salt.
4. Wrap the session key under the KEK; write `header.duet` + the
   empty account/role/membership files.
5. Seed the `root` membership for the admin account.
6. Reboot into normal mode.

The wizard runs in user-mode (`userland/init/installer`) and uses
the same kernel APIs (`AuthAddUser`, `RbacAddMembership`) the
shell uses today.

## System-reserved files are kernel-write-only

The persisted trust files on the system volume are `GUARD.DAT`,
`TPMBASE.DAT`, and later `SEALKEY.DAT` and `AUTH.DUE` / `AUTH.DUET`. The
same protection covers the boot chain under `/boot` and `/EFI`. These are
system-reserved on every writable FAT32 volume: every mutator refuses them
unless the caller holds
`fs::SystemFileWriteScope`. The rule and its mechanism are documented in
[FAT32](../filesystem/FAT32.md#system-reserved-paths-enforced-inside-the-mutators).

A process with `kCapFsWrite` can therefore no longer rewrite the guard
allowlist, the TPM baseline, or the A/B slot record and `grub.cfg`. The
persistence-drop detector (`security/canary.cpp`) flags the same set through
the same predicate. In Deny mode it also refuses them on any volume.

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
| `/system/secrets/` layout (on FS)    | MISSING — no writable system FS yet (next dependent slice)             |
| Installer flow                       | MISSING — needs the writable FS                                        |
| TPM sealing (auth store)             | REAL — `SEALKEY.DAT` + `AUTH.DUE`, see [Sealed Auth Store](Sealing.md) |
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
through `RandomMix`) have been hashed into the DRBG. Decode is not
gated: it uses the salt and nonce stored in the envelope.

Boot order makes this every boot of every non-RDRAND machine at first:
`AuthInit` and the three seal self-tests run in `BootBringupDesktop`,
the RamVol auth flush in `BootBringupKernelServices` before `TpmInit`,
and virtio-rng is probed in `BootBringupDevices`. So the boot-time seals
are refused, `PersistenceSelfTest` asserts the refusal and round-trips a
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
difference on a non-RDRAND boot). `SealBootAttach` runs later in
`BootBringupDevices` and supersedes the public-key auth store exactly
as it does after any earlier mutation. `PersistenceSelfTest`'s
unseeded leg also arms the flag through the public encoder; on such a
boot `AuthInit` has already refused, so it changes nothing. The
first-boot admin password is flagged weak on the same predicate
(`RandomIsSeeded()`, not the CPU tier).

Known limit, operator-visible: with no hardware RNG at all (no
RDRAND, no TPM, no virtio-rng) the pool never seeds, auth and rbac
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

The cryptographic + serialisation layers are complete and exercised
at every boot via the security self-test sequence. The remaining
work is plumbing — pointing the existing `Auth{Export,Import}Snapshot`
calls at a writable `/system/secrets/accounts.duet` instead of a
caller-supplied buffer. That requires the writable-FS slice landing
first; the API contract is already pinned and will not change shape.

## Dependency order

```
1. Argon2id  (Blake2b foundation already shipping)        — DONE
2. PasswordHashRecordV2 + Argon2id default                — DONE
3. ChaCha20-Poly1305 (AEAD for the on-disk envelope)      — DONE
4. DuetSecretsFile envelope + Auth snapshot API           — DONE
5. Writable system FS partition + /system/secrets/ mount  — pending
6. First-boot installer flow                              — pending
7. TPM driver + install-root-key sealing (auth store)     — DONE (Sealing.md)
```

Steps 1–4 land in this slice. The remaining steps depend on the
writable-FS work being scheduled before the secrets directory can
have a physical home.

## Related pages

- [RBAC and Elevation](RBAC-and-Elevation.md)
- [Capabilities](Capabilities.md)
- [VFS](../filesystem/VFS.md)
