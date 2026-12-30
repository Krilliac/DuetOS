#pragma once

/*
 * DuetOS — kernel-side Win32 registry (static tree + persisted mutable keys/values).
 *
 * Backs the SYS_REGISTRY syscall surface that ntdll.dll's
 * NtOpenKey / NtQueryValueKey / NtClose entry points reach
 * directly, bypassing advapi32. The data tree mirrors the
 * well-known keys advapi32.dll already exposes via Reg*Ex —
 * the duplication is intentional in v0: advapi32 is a
 * standalone freestanding userland DLL that doesn't include
 * kernel headers, and unifying the two sources of truth is a
 * separate refactor.
 *
 * What works:
 *   - NtOpenKey on HKLM\Software\Microsoft\Windows NT\CurrentVersion,
 *     HKLM\Software\Microsoft\Windows\CurrentVersion,
 *     HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings,
 *     HKCU\Volatile Environment.
 *   - NtQueryValueKey for ProductName / CurrentVersion /
 *     CurrentBuild* / BuildLab / EditionID / ProxyEnable /
 *     USERNAME / USERDOMAIN — the values MSVC CRTs and Windows
 *     telemetry probes hit during startup.
 *   - NtClose on a registry handle returns the slot to the pool.
 *
 * What works for change notification:
 *   - NtNotifyChangeKey / RegNotifyChangeKeyValue (SYS_REGISTRY op=12)
 *     registers one-shot sync or async (KEvent-signaled) watches on
 *     open keys or predefined hive roots, firing on key/value mutations,
 *     key-handle close, and process exit.
 *
 * What works for enumeration:
 *   - NtEnumerateKey walks the static tree's prefix + terminal
 *     entries to list the direct children of an open key. Each
 *     index produces a unique child component name; the caller
 *     loops until STATUS_NO_MORE_ENTRIES.
 *   - NtEnumerateValueKey walks values of an open terminal key.
 *   - NtQueryKey reports both subkey_count (children walked from
 *     the static tree) and value_count (static + matching
 *     sidecar entries).
 */

#include "arch/x86_64/traps.h"
#include "util/types.h"

namespace duetos::subsystems::win32::registry
{

/// Predefined HKEY sentinels — match the Win32 API's UINT_PTR
/// values. Real Windows passes these directly to NtOpenKey;
/// the kernel-side Open op normalises them into the static tree.
inline constexpr u64 kHkeyClassesRoot = 0x80000000ULL;
inline constexpr u64 kHkeyCurrentUser = 0x80000001ULL;
inline constexpr u64 kHkeyLocalMachine = 0x80000002ULL;
inline constexpr u64 kHkeyUsers = 0x80000003ULL;
inline constexpr u64 kHkeyCurrentConfig = 0x80000005ULL;

/// Registry value types — Win32 REG_*. Matches advapi32.c on the
/// userland side and is part of the on-the-wire shape returned by
/// SYS_REGISTRY op=QueryValue.
inline constexpr u32 kRegNone = 0;
inline constexpr u32 kRegSz = 1;
inline constexpr u32 kRegExpandSz = 2;
inline constexpr u32 kRegBinary = 3;
inline constexpr u32 kRegDword = 4;

/// Op codes for SYS_REGISTRY's first arg (rdi). Stable ABI — once
/// a userland DLL ships with one of these, the value is locked.
inline constexpr u64 kOpOpenKey = 1;
inline constexpr u64 kOpClose = 2;
inline constexpr u64 kOpQueryValue = 3;
inline constexpr u64 kOpSetValue = 4;
inline constexpr u64 kOpDeleteValue = 5;
inline constexpr u64 kOpFlushKey = 6;
inline constexpr u64 kOpEnumerateValue = 7;
inline constexpr u64 kOpQueryKey = 8;
inline constexpr u64 kOpEnumerateKey = 9;
inline constexpr u64 kOpCreateKey = 10;
inline constexpr u64 kOpDeleteKey = 11;
inline constexpr u64 kOpNotifyChangeKey = 12;
/// NtQueryKey(KeyFullInformation) superset: kOpQueryKey's five counters
/// plus last-write FILETIME and the key class string (128-byte record,
/// layout in registry.cpp DoQueryKeyInfoEx). rsi = handle, rdx = buf,
/// r10 = cap (>= 128).
inline constexpr u64 kOpQueryKeyInfoEx = 13;
/// Set the Win32 class string of a dynamic key (RegCreateKeyEx
/// lpClass). rsi = handle, rdx = ASCII string (< 64 bytes). Requires
/// kCapFsWrite; static keys refuse.
inline constexpr u64 kOpSetKeyClass = 14;

/// SYS_REGISTRY entry point. Routes by op selector to the matching
/// handler. Returns NTSTATUS through frame->rax. Per-op argument
/// layouts live in the matching helper below — keep them in sync
/// with userland/libs/ntdll/ntdll.c (NtOpenKey / NtQueryValueKey /
/// NtClose).
void DoRegistry(arch::TrapFrame* frame);

/// Free the per-Process registry slot for `handle`, if any. Called
/// from DoFileClose's range dispatch when a CloseHandle / NtClose
/// hits the registry handle range. Returns true on a real release
/// (slot was in use), false otherwise.
bool ReleaseHandleForCurrentProcess(u64 handle);

/// Cancel and signal any registry change-notification watches owned by `pid`
/// and release their held KEvent references. Called from ProcessRelease.
void ReleaseWatchesForProcess(u64 pid);

/// Compile-time consistency probes for the static tree —
/// well-known keys can be looked up, value lookups produce the
/// expected types/sizes, predefined-HKEY normalisation works.
/// Panics on any failure. Called from kernel_main self-test
/// gauntlet alongside ProcessSelfTest.
void RegistrySelfTest();

/// Read REGISTRY.HIV from the FAT32 root volume and rebuild the
/// sidecar mutable-value pool from it. No-op when FAT32 isn't
/// mounted or the file doesn't exist (first boot path). Run once
/// after the FAT32 probe and after RegistrySelfTest, so the
/// reload doesn't trample the boot consistency probes.
void RegistryHiveLoad();

/// Outcome of RegistryHiveSave. `Saved` and `Unchanged` mean the
/// on-disk hive matches the live registry; `NoVolume` means there is
/// no FAT32 root to persist to (the registry is boot-volatile);
/// `Blocked` means load could not read the existing hive, so saves are
/// refused for this boot; `Failed` means the write did not commit (the
/// previous hive, or its verified staging copy, is still on disk).
enum class HiveSaveResult : u8
{
    Saved,
    Unchanged,
    NoVolume,
    Blocked,
    Failed,
};

/// Serialize the dynamic keys and the sidecar values to REGISTRY.HIV.
/// Called by the lazy writer for the changes it was told about, by
/// FlushKey, which reports the result, and before shutdown and sleep.
/// Throttled internally — a payload identical
/// to the last successful write is skipped (`Unchanged`).
HiveSaveResult RegistryHiveSave();

/// The live registry changed. With a lazy writer (below) the change is saved
/// later; without one, at once. Task context, no registry lock held.
void RegistryHiveChanged();

/// From here on `wake` is called after each change, and somebody runs
/// RegistryHiveLazyStep after it (registry_hive_writer.cpp). Null ends that.
void RegistryHiveSetLazyWriter(void (*wake)());

inline constexpr u64 kHiveLazyDelayMs = 2000;    // from the first unsaved change to its save
inline constexpr u64 kHiveLazyIntervalMs = 5000; // between two saves
inline constexpr u64 kHiveLazyRetryMs = 30000;   // after a save that failed
inline constexpr u64 kHiveLazyIdle = ~0ULL;

/// Save the hive if that is due at `now_ms` (any monotonic clock). Returns the
/// milliseconds until the next call has something to do, kHiveLazyIdle for
/// "not before the next change". One caller at a time.
u64 RegistryHiveLazyStep(u64 now_ms);

/// Start the task that calls it (kernel only). Once, after RegistryHiveLoad.
void RegistryHiveStartLazyWriter();

/// Boot self-test: round-trips a synthetic value through
/// snapshot/restore (no FAT32 write) so the encode + decode
/// path is exercised without touching the operator's hive.
/// Prints PASS / FAIL / SKIP to COM1.
void RegistryHiveSelfTest();

/// Post-heap boot self-test for the registry change-notification
/// watch pool (requires KHeap + ipc::KEventCreate). Exercises exact,
/// subtree, prefix-collision rejection, close-handle cancellation,
/// and process-exit teardown without leaking KObject refs.
void RegistryWatchSelfTest();

/// Read-only introspection accessor for the debug `monitor`
/// surface (kernel/diag/gdb_monitor). Renders the static key at
/// (`root`, `path`) — its values and immediate child key names —
/// as human-readable text into `out` (NUL-terminated, bounded by
/// `out_cap`). `root` is a kHkey* sentinel; `path` is the
/// backslash-separated subkey path with no leading root (pass ""
/// for a root-level prefix key). Returns false if the key is not
/// in the static tree. No internal pointers escape the subsystem —
/// rendered text only, one source of truth for the registry tree.
bool RegistryQuery(u64 root, const char* path, char* out, u32 out_cap);

namespace detail
{

/// Max length (including NUL) of a persisted durable owner tag carried
/// on `k|`, `v|`, and `t|` hive records (`uh:<up-to-62-hex-chars>` for
/// reversible 31-byte authenticated usernames, legacy `u:<name>`,
/// `p:<proc>`, `anon`, or `legacy`).
inline constexpr u32 kDurableOwnerMax = 68;

/// Strict grammar validator for persisted durable owner tags (shared by
/// registry.cpp and registry_hive.cpp):
///   - "anon" or "legacy"
///   - "uh:<2..62 even lowercase hex chars decoding to printable 0x21..0x7E>"
///   - "u:<1..31 [A-Za-z0-9_.-]>" (legacy v1 user tag; normalized to uh: on load)
///   - "p:<1..65 [A-Za-z0-9_.-]>" (unauthenticated process name)
inline bool IsValidDurableOwnerTag(const char* s, u64 len)
{
    if (s == nullptr || len == 0 || len >= kDurableOwnerMax)
        return false;
    auto is_safe_ident = [](char c) -> bool
    {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' ||
               c == '-';
    };
    auto hex_nibble = [](char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return 10 + (c - 'a');
        return -1;
    };
    if (len == 4 && s[0] == 'a' && s[1] == 'n' && s[2] == 'o' && s[3] == 'n')
        return true;
    if (len == 6 && s[0] == 'l' && s[1] == 'e' && s[2] == 'g' && s[3] == 'a' && s[4] == 'c' && s[5] == 'y')
        return true;
    if (len >= 5 && s[0] == 'u' && s[1] == 'h' && s[2] == ':')
    {
        const u64 hex_len = len - 3;
        if ((hex_len & 1ULL) != 0ULL || hex_len > 62ULL)
            return false;
        for (u64 i = 3; i < len; i += 2)
        {
            const int hi = hex_nibble(s[i]);
            const int lo = hex_nibble(s[i + 1]);
            if (hi < 0 || lo < 0)
                return false;
            const u32 byte = static_cast<u32>((hi << 4) | lo);
            if (byte < 0x21u || byte > 0x7Eu)
                return false;
        }
        return true;
    }
    if (len >= 3 && s[0] == 'u' && s[1] == ':')
    {
        if (len - 2 > 31ULL)
            return false;
        for (u64 i = 2; i < len; ++i)
        {
            if (!is_safe_ident(s[i]))
                return false;
        }
        return true;
    }
    if (len >= 3 && s[0] == 'p' && s[1] == ':')
    {
        for (u64 i = 2; i < len; ++i)
        {
            if (!is_safe_ident(s[i]))
                return false;
        }
        return true;
    }
    return false;
}

/// Largest value payload. Text is stored as UTF-8 (registry_hive_text.h): 768
/// holds every string that fitted in the 256 bytes of before, in any encoding. The DLLs stage values
/// in buffers of this size (DUET_REG_STORE_MAX in duet_reg_text.h).
inline constexpr u32 kSidecarDataMax = 768;

/// Public POD for the boundary between registry.cpp (which owns
/// the sidecar internals) and registry_hive.cpp (which owns the
/// FAT32 file format). One HiveSnapshot is small enough for stack
/// use; pool-sized arrays must live in static storage or the heap.
struct HiveSnapshot
{
    bool active;    // false => empty slot
    bool tombstone; // true => explicit deletion shadowing a static value
    u8 _pad[2];
    u64 root;       // kHkey* sentinel
    u32 type;       // REG_*
    u32 size;       // bytes valid in `data`
    char path[128]; // matches a kRegKeys[] entry; NUL-terminated
    char name[64];  // sidecar value name; NUL-terminated
    char durable_owner[kDurableOwnerMax];
    u8 data[kSidecarDataMax]; // value payload
};

/// Chunk size and maximum sidecar pool capacity (== kSidecarValueCap
/// inside registry.cpp). Starts with one inline chunk (32 slots) and
/// grows on demand in 32-slot kernel-heap chunks up to kSidecarPoolSize.
inline constexpr u32 kSidecarChunkSize = 32;
inline constexpr u32 kSidecarPoolSize = 512;
/// Per-spawn-tree value quota (one quarter of kSidecarPoolSize).
inline constexpr u32 kSidecarValuesPerProcess = kSidecarPoolSize / 4;

/// Currently allocated sidecar slot capacity (multiple of
/// kSidecarChunkSize, in [kSidecarChunkSize, kSidecarPoolSize]).
u32 SidecarAllocatedCapacity();

/// Read slot `idx`. `out->active` reports occupancy. Pure read —
/// no mutation, safe to call without holding any registry lock.
bool SidecarSnapshotAt(u32 idx, HiveSnapshot* out);

/// Apply one snapshot back into the sidecar. The (root, path)
/// pair is looked up among static and dynamic keys. A value whose
/// key is missing re-creates it as a dynamic key (hives written
/// before `k|` records existed carry values of app-created keys
/// only); a tombstone applies only to a static key. Returns false
/// when the value could not be applied (bad root, tombstone on a
/// non-static key, full key or value pool). Caller is expected to
/// SidecarReset() first when doing a full Load.
bool SidecarRestoreOne(const HiveSnapshot* in);

/// Wipe the entire sidecar pool. Used by RegistryHiveLoad before
/// re-applying snapshots so a stale entry not in the file gets
/// dropped.
void SidecarReset();

/// One app-created (dynamic) key, as persisted in the hive's `k|`
/// records. Keys are saved independently of their values so an empty
/// key created by RegCreateKeyEx survives a reboot.
struct HiveKeySnapshot
{
    bool active; // false => empty slot
    u8 _pad[7];
    u64 root;       // kHkey* sentinel
    char path[128]; // full subkey path; NUL-terminated
    char durable_owner[kDurableOwnerMax];
};

/// Dynamic key pool capacity (== kDynKeyCap inside registry.cpp).
inline constexpr u32 kDynKeyPoolSize = 64;

/// Read dynamic key slot `idx`. Returns false only for an
/// out-of-range index; `out->active` reports occupancy.
bool DynKeySnapshotAt(u32 idx, HiveKeySnapshot* out);

/// Re-create one dynamic key (and any missing parents) from a hive
/// record. Returns true when the key exists afterwards (a static key
/// of the same path counts); false on a non-predefined root, an empty,
/// oversized or non-canonical path (a leading / trailing backslash or an
/// empty component such as "A\\\\B"), or a full key pool. Restored keys
/// retain `in->durable_owner` (or "legacy" when omitted by older v1 hives)
/// so cross-boot per-owner quotas continue to apply after reboot.
bool DynKeyRestore(const HiveKeySnapshot* in);

/// Drop every dynamic key and every sidecar value attached to one.
/// Bumps each slot's generation so a registry handle still naming a
/// dropped key fails instead of aliasing a later key in the same
/// slot. Used by RegistryHiveLoad before re-applying a hive.
void DynKeysReset();

} // namespace detail

} // namespace duetos::subsystems::win32::registry
