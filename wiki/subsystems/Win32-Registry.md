# Win32 Registry

> **Audience:** Win32 ABI authors, PE compatibility maintainers, ops
>
> **Execution context:** Kernel — registry syscall handlers; hive
> persistence runs synchronously in the calling task
>
> **Maturity:** v0 — static well-known keys + 64 app-created keys +
> bounded growable 512-slot mutable sidecar, all persisted to FAT32

## Overview

DuetOS implements the Windows registry as a **kernel-resident,
read-mostly tree** with a small **mutable sidecar** for runtime
SetValue / DeleteValue calls. The sidecar is persisted to a FAT32
hive file so per-user settings survive reboots; the read-side
well-known keys are baked into the kernel image so PE binaries
that probe them at startup don't have to wait for I/O.

```
   PE binary (advapi32.dll RegOpenKeyExW → RegQueryValueExW → ...)
                |
                v
       kernel/subsystems/win32/registry.{h,cpp}    <-- per-call dispatch
                |
        +-------+---------+
        |                 |
   static well-known      mutable sidecar store (32 inline + KMalloc
   keys (in-image)        chunks up to 512 slots, 128/spawn-tree quota)
                                  |
                                  v
                       FAT32 /REGISTRY.HIV       <-- persistence
```

Sources:

- [`registry.h`](../../kernel/subsystems/win32/registry.h) — public
  syscall handler + helpers
- [`registry.cpp`](../../kernel/subsystems/win32/registry.cpp) —
  dispatcher + sidecar table
- [`registry_hive.cpp`](../../kernel/subsystems/win32/registry_hive.cpp) —
  on-disk format + load/save

## Why a Registry at All

Most non-trivial PE binaries open the registry within the first dozen
syscalls — typically to read the OS version, the user name, the
product key, environment-shaped values. If we stub those calls out,
the PE either falls back to "use default" (best case) or refuses to
run (worst case). The registry exists to make the best case the
default.

We intentionally **do not** implement registry transactions (`KTM`) or
per-key security descriptors. Dynamic subkey creation/deletion and
one-shot key/subtree change notifications (`RegNotifyChangeKeyValue` /
`NtNotifyChangeKey`) are implemented in-kernel; remaining limits stay
explicit in the GAPs list below.

## Static Well-Known Keys

The kernel image bakes in the values the common CRTs and PE
loaders probe at startup. The paths and values are stable enough that
treating them as code is cheaper than building a persistent tree:

- `HKLM\Software\Microsoft\Windows NT\CurrentVersion`
  - `ProductName` — `"DuetOS"` posing as `"Windows 10 Pro"` (the
    string the userland CRTs check)
  - `CurrentVersion` — `"10.0"`
  - `CurrentBuild` — `"19041"`
  - `BuildLab` — DuetOS build commit hash
  - `InstallationType` — `"Client"`
- `HKLM\Hardware\Description\System\CentralProcessor\0`
  - `ProcessorNameString` — the CPU brand string from `CPUID 0x80000002..4`
- `HKCU\Volatile Environment`
  - `USERNAME` — current logged-in account from
    [Auth](../security/Auth-and-Login.md)
  - `USERDOMAIN` — hostname

There is one DuetOS-specific key that PE binaries can probe to detect
they are running on the project:

- `HKLM\Software\DuetOS\Runtime`
  - `Version` — DuetOS version
  - `Build` — commit hash

Use cases:

- PE binaries that read `ProductName` to decide which compat path to
  pick (legacy game launchers).
- Userland CRTs that read `USERNAME` to populate `getenv("USER")`.
- Debuggers that probe `CurrentBuild` to format symbols.

## Mutable Sidecar Store

Runtime `RegSetValueExW` / `RegDeleteValueW` writes land in a
**bounded, growable 512-slot kernel-owned store** (`kSidecarPoolSize = 512`).
The store starts with one static inline **32-slot chunk** (zero heap
allocations during early boot and small workloads) and grows on demand in
32-slot `KMalloc` chunks (`kSidecarChunkSize = 32`, up to `kSidecarMaxChunks
= 16`) allocated and freed strictly outside `g_sidecar_lock`. Across the
`registry.cpp` / `registry_hive.cpp` boundary, each slot is represented as a
`HiveSnapshot`:

```cpp
struct HiveSnapshot {
    bool   active;
    bool   tombstone;
    HKEY   root;             // HKLM, HKCU, ...
    u32    type;             // REG_SZ, REG_DWORD, REG_BINARY, ...
    u32    size;             // payload bytes
    char   path[128];        // sub-key path
    char   name[64];         // value name
    u8     data[256];        // payload
};
```

The store's full state lives in kernel RAM. Writes and lookups stay
kernel-owned under `g_sidecar_lock`, and `SidecarReset()` scrubs and frees
dynamically allocated chunks outside the spinlock back to the 32-slot inline
chunk. Tombstones mark deletions so a subsequent read returns
`ERROR_FILE_NOT_FOUND` rather than the static fallback.

- **Per-spawn-tree value quota.** One spawn tree may hold at most **128 of
  the 512 slots** (`kSidecarValuesPerProcess = kSidecarPoolSize / 4`),
  charged to the creator's `ResourceDomain` (`RegistryQuotaOwner`, falling
  back to pid when no valid domain is set) so spawning children does not buy
  a fresh share. Both new values and new static-value tombstones count
  against the quota. Overwriting an existing `(key, name)` value updates in
  place without consuming a new slot, and deleting a non-static value (or
  deleting its dynamic parent key) returns its slot to its creator's share,
  whoever deletes it. Values restored from `REGISTRY.HIV` at boot carry a
  persisted durable owner tag (`uh:<hex>`, `p:<proc>`, `anon`, or `legacy`)
  so cross-boot quotas stay enforced (`cl-sec 6b`).
- **Bounded exhaustion.** Reaching the per-spawn-tree quota, the 512-slot
  global cap, or a `KMalloc` chunk-allocation failure returns
  `STATUS_INSUFFICIENT_RESOURCES` (`ERROR_NOT_ENOUGH_MEMORY`); nothing is
  evicted and no partial state is left.

A sidecar entry whose name matches a built-in value **shadows** it: a
tombstone hides it, an override replaces it. Enumeration
(`RegEnumValue`) and `RegQueryInfoKey` counts list an overridden
built-in value once, with the override's type and size.

## App-Created Keys

`RegCreateKeyEx` adds a dynamic key (64 slots, 128-byte paths) and any
missing parents, all or nothing: a full pool, an exhausted quota or an
oversized path leaves no orphan parent keys behind, and a create whose
handle cannot be handed out (the 8-entry per-process handle table is
full, or the out pointer faults) rolls back the keys it claimed. A key
another thread gave a subkey or a value in that window is kept (it is
now someone else's data) and its watchers are signalled. The rollback
re-saves the hive whether it kept or freed the keys: any save another
thread made in the window already persisted them. Rules for the key set:

- **Per-spawn-tree quota.** One spawn tree may hold at most 16 of the
  64 slots (a quarter; auto-created parents count against it), so one
  writer cannot fill the persisted pool for everyone else; past it
  `NtCreateKey` returns `STATUS_INSUFFICIENT_RESOURCES`
  (`ERROR_NOT_ENOUGH_MEMORY`). The share is charged to the creator's
  `ResourceDomain`, which every child inherits, so spawning children
  does not buy a fresh share (a process without a valid domain falls
  back to its pid). Processes the kernel starts each get their own
  domain; a launcher's children share the launcher's 16. Deleting a key
  returns its slot to its creator's share, whoever deletes it.
- **Paths are canonical.** Create, open and delete collapse runs of
  backslashes and drop leading / trailing ones (`A\\B\` names
  `A\B`), and the pool refuses any other spelling, hive records
  included, so every key is a direct child of its parent and delete's
  subkey check sees all of them.

- **Delete refuses a key with subkeys** (`STATUS_CANNOT_DELETE`, which
  advapi32 maps to `ERROR_ACCESS_DENIED`, the Windows answer), so a
  child can never be orphaned. `RegDeleteTreeW` deletes children first.
  Built-in keys cannot be deleted (`ERROR_ACCESS_DENIED`).
- **Handles carry a slot generation.** Each dynamic slot's generation is
  bumped when it is freed and every handle records the generation it was
  opened at, so an operation through a handle whose key was deleted
  fails with `STATUS_KEY_DELETED` (`ERROR_KEY_DELETED`) instead of
  reaching a later key that reuses the slot. Mutators re-check the
  generation under the lock that applies the change, including the
  parent handle of a create or a delete by subkey path.
- Keys are persisted (next section), empty ones included. The Win32
  class string and last-write time stay boot-session only.

## On-Disk Hive Format

`REGISTRY.HIV` lives at the root of the hive store. The store is FAT32
volume 0 when it is mounted (existing installs keep their hive there);
otherwise it is the DuetFS system volume, the one mounted on-disk DuetFS
volume (`/disks/duetfs<N>`) that carries the installer sentinel
`/etc/installed` (owner decision OD-15). Two installed DuetFS volumes
are ambiguous and give no store. The kernel registers the DuetFS
backend (`registry_hive_sysvol.cpp`) through
`RegistryHiveSetSystemStore` before the boot self-test and load; the
seam and its replace protocol are in `registry_hive_store.h`. The store
kind is latched at load, the DuetFS system-volume backend additionally
latches the resolved volume's `(mount_handle, BlockDeviceGeneration)` on
first resolution, and the volume is re-resolved and generation-checked on
every load, save, and I/O operation: a store that vanishes or is replaced
by a different device incarnation mid-boot makes saves report `NoVolume`
and refuses I/O substitution, and saves never switch to another backend. A store that
first appears after load is adopted only while it holds neither
`REGISTRY.HIV` nor `REGISTRY.TMP`; otherwise persistence is blocked for
the boot, so a hive this boot never applied is not overwritten. With no
store at all the registry is volatile: load logs one WARN and
`RegFlushKey` fails.

Each file is a 16-byte header
(magic `DHIV`, u32 version 1, u32 payload length, u32 CRC-32 of the
payload, little-endian) followed by the payload, so a torn or corrupt
file is detected instead of applied. Headerless files from earlier
builds fail the check. The payload is **line-oriented ASCII**, still
human-readable after the header so an operator can inspect it on
another OS.

```
k|80000001|Software\MyApp|u:alice
k|80000001|Software\MyApp\Settings|u:alice
v|80000001|Software\MyApp\Settings|Theme|1|6461726b00|u:alice
v|80000001|Volatile Environment|USERNAME|1|616c69636500|u:alice
t|80000002|Software\Foo|Bar|u:alice
```

Each line:

- `k` (app-created key), `v` (value) or `t` (tombstone)
- Root sentinel as 8-digit hex (`80000002` = HKLM, `80000001` = HKCU, …)
- Path
- For `v` / `t`: name; for `v`: `type|data_hex`
- Optional trailing `|<owner>` durable quota owner tag (`u:<username>` when an
  authenticated session is active, `p:<proc_name>` or `anon` when unauthenticated;
  older v1 records omitting the field load as `legacy`). Restored entries retain
  their durable owner so the 16-key and 128-value per-owner shares continue to
  be enforced across reboots.

`k` records come first, so load re-creates every app-created key
(empty ones included) before its values. A `v` record whose key is
missing re-creates the key too (hives written before `k` records
existed), and a `t` record applies only to a built-in key.

Path and name must not contain `|` or `\n`. The persister enforces
this on write; the loader rejects malformed lines. Load applies every
record it can and logs one WARN with the count of rejected records
(malformed, unknown record type, refused root, full pool); the next
save rewrites the file from the live registry, so those are dropped.
Load replaces the whole mutable state: it clears the sidecar and the
app-created keys (bumping slot generations) before applying the file.

## Persistence and Crash Safety

`RegistryHiveSave()` runs synchronously from the success leg of every
value set / delete, key create and key delete, so each mutation reaches
the disk before the syscall returns. It returns a `HiveSaveResult`
(`Saved`, `Unchanged`, `NoVolume`, `Blocked`, `Failed`). Mutations
ignore it (the in-RAM change stands, as on Windows); `NtFlushKey` /
`RegFlushKey` (op 6, the real export in both advapi32.dll and
advapi32_32.dll) validate the handle (open key or predefined root),
then — only for a caller holding `kCapFsWrite`, like every other path
into the save — re-run the save, which retries one that failed earlier,
and return `STATUS_REGISTRY_IO_FAILED` for `NoVolume` (volatile
registry: nothing durable to flush to), `Blocked` and `Failed`
(`HiveFlushReportsSuccess` in `registry_hive_store.h`). Without
the cap a valid handle gets `STATUS_ACCESS_DENIED` and nothing is
written. Two rules keep the
save cheap and safe:

- **Throttle.** The pool is serialised into a candidate buffer and
  byte-compared against the last successfully written payload; an
  identical payload skips the FAT32 write entirely.
- **Never delete before the replacement is durable.** The new payload
  is written to `REGISTRY.TMP`, read back byte-for-byte and flushed
  before `REGISTRY.HIV` is touched
  (`fat32::Fat32ReplaceAtPathPreservingOld`, the same primitive
  `SESSION.CFG` uses). A failed create or a power cut at any step leaves
  either the previous hive or the verified staging copy. On failure the
  in-RAM value change stands (Windows flushes hives lazily too) and the
  last-written buffer is left alone, so the next mutation retries.

`RegistryHiveLoad()` checks the header of each candidate.
`REGISTRY.HIV` is used whenever it verifies, and a `REGISTRY.TMP` beside
it is then deleted as stale. `REGISTRY.TMP` is used only when
`REGISTRY.HIV` is missing or fails the check. It is applied and then
promoted back to `REGISTRY.HIV`, and the replace primitive drops it only
after the new `REGISTRY.HIV` verifies. When neither file verifies, both
are kept and a WARN is logged. A read error on `REGISTRY.HIV` (a short
read after retries, as opposed to a failed check) never falls back to
`REGISTRY.TMP`. It disables saves for that boot, so a possibly good hive
is never overwritten from a partly loaded pool.

The replace primitive refuses a non-matching staging file, so a save
first clears `REGISTRY.TMP`. It is deleted when `REGISTRY.HIV`
verifies. If only `REGISTRY.TMP` verifies (for example after a
`RecoveryStaged` save left `REGISTRY.HIV` absent), it is promoted first.
If neither verifies, the live pool supersedes both.

Host tests: `tests/host/test_w2k_registry_hive_atomic.cpp` (create
failures on either name, staging recovery, stale staging cleanup,
torn and corrupt HIV/TMP combinations, headerless files, short reads,
saves after `RecoveryStaged`, save result codes) and
`tests/host/test_w3b_registry_key_lifecycle.cpp` (real `registry.cpp` +
`registry_hive.cpp` through `DoRegistry`: delete refuses a key with
subkeys, stale handle after delete and slot reuse, overridden value
enumerated once, all-or-nothing create, app-created keys and empty keys
surviving a reload, `FlushKey` handle check and I/O-failure status),
and `tests/host/test_fureg_registry_security.cpp` (`FlushKey` cap gate,
create rollback on a full handle table and a faulting out pointer, the
keep-what-others-built rule with its save and watcher signal, the
re-save after a rollback that freed every claimed key, parent-generation
re-check on delete by subkey, canonical paths at create / open / hive
load, the per-spawn-tree quota (a child shares its parent's domain
share), and a threaded create / set / delete stress over the real lock
discipline), and `tests/host/test_registry_sidecar_growth_w4.cpp` (dynamic
chunk growth past 32 slots up to 512, >32-value hive round-trip,
per-spawn-tree 128-value quota across parent/child domains, tombstone quota
enforcement, global exhaustion + `KMalloc` OOM refusal without partial
state, preserved 16-key per-process share and `kCapFsWrite` gate, and
multi-threaded growth verifying `KMalloc`/`KFree` never run under
`g_sidecar_lock`).

## Capability Gates

Registry read paths are open to any process. Every path that mutates
the registry or writes the hive — set / delete value, create / delete
key, and `FlushKey` — is gated in the kernel handler on `kCapFsWrite`,
since the hive ultimately reaches the disk (`kCapRegistryWrite` is
proposed, not implemented). See
[Capabilities](../security/Capabilities.md). The settings app
elevates through the broker on first write.

## Boot Self-Test

`RegistrySelfTest()` runs at boot and verifies:

- Static keys read back the expected hard-coded values
- A round-trip Set → Query → Delete on a test key behaves correctly
- Hive load survives a corrupted line at end-of-file
- The throttle path's byte-compare correctly suppresses redundant writes

A failure fires `kBootSelftestFail` with the sub-check index.

## Syscall Surface

The kernel registers a single `SYS_REGISTRY` opcode with an
operation sub-selector. Operations:

| Op | Maps to |
|----|---------|
| `OpenKey` | `RegOpenKeyExW` |
| `CloseKey` | `RegCloseKey` |
| `QueryValue` | `RegQueryValueExW` |
| `EnumerateKey` | `RegEnumKeyExW` |
| `EnumerateValue` | `RegEnumValueW` |
| `QueryKey` | `RegQueryInfoKeyW` |
| `SetValue` | `RegSetValueExW` |
| `DeleteValue` | `RegDeleteValueW` |
| `FlushKey` (`6`) | `RegFlushKey` / `NtFlushKey` |
| `CreateKey` | `RegCreateKeyExW` |
| `DeleteKey` | `RegDeleteKeyW` |
| `NotifyChangeKey` (`12`) | `RegNotifyChangeKeyValue` / `NtNotifyChangeKey` (async `KEvent` signal or sync wait; subtree + `NAME`/`ATTRIBUTES`/`LAST_SET`/`SECURITY` filters; auto-cancelled & signalled on key close or process exit) |

The dispatcher lives in `registry.cpp`'s `DoRegistry(TrapFrame*)`. The
Win32 thunks ([`userland/libs/advapi32/`](../../userland/libs/advapi32/))
issue this syscall.

## Threading and Locking

- A single spinlock guards the pool. Writes happen under it; reads
  too (the table is small enough that a per-slot read lock isn't
  worth the complexity).
- The hive save formats the payload by snapshotting each slot under the
  spinlock, then writes to FAT32 outside it (serialised by the hive
  mutex), so I/O doesn't block readers.
- Static keys are immutable after boot — no lock needed to read them.

## Known Limits / GAPs

- **Watch table cap** — 32 concurrent `RegNotifyChangeKeyValue` /
  `NtNotifyChangeKey` watches across the system (per-process cap of 8
  to prevent cross-process DoS; `ERROR_NOT_ENOUGH_MEMORY` when full);
  one-shot delivery per Win32 contract.
- **Per-key security descriptors** not modelled. Win32 always sees
  "anyone can read."
- **Transactions** (`KTM`) not modelled.
- **Hive size cap** — 512 sidecar value slots (128 per spawn tree) and 64
  app-created keys (16 per spawn tree); refusal with
  `STATUS_INSUFFICIENT_RESOURCES` once full.
- **Path length cap** — 128 chars. Names — 64. Payload — 256 bytes.
- **Cross-boot durable owner quotas (`cl-sec 6b`).** `k|`, `v|`, and `t|`
  hive records carry an optional trailing durable owner tag (`uh:<hex>` for
  authenticated users, `p:<proc>` / `anon` for unauthenticated callers, or
  `legacy` for legacy ownerless v1 records) so restored keys and values
  continue counting against their owner across reboots.
- **No persistence schema migration.** Format changes need a manual
  hive rewrite tool.
- **No FAT32 root volume** — the registry is boot-volatile and
  `FlushKey` returns success with nothing written (`// GAP:` in
  `DoFlushKey`).

## Related Pages

- [Win32 PE Subsystem](Win32-PE-Subsystem.md) — broader Win32 story
- [Win32 DLLs](Win32-DLLs.md) — advapi32 is the registry's user-mode face
- [Capabilities](../security/Capabilities.md) — write gate
- [Auth and Login](../security/Auth-and-Login.md) — USERNAME source
- [Win32 Surface Status](../reference/Win32-Surface-Status.md) — per-export
  REAL / STUB / MISSING inventory for advapi32
- [FAT32](../filesystem/FAT32.md) — persistence target
