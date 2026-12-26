/*
 * DuetOS — kernel-side Win32 registry: implementation.
 *
 * See registry.h for the public contract + the v0 scope statement
 * (static well-known keys, app-created keys, a mutable value sidecar,
 * REGISTRY.HIV persistence). The static tree mirrors the
 * one in userland/libs/advapi32/advapi32.c on purpose — until the
 * advapi32 build can include kernel headers, sharing one C source
 * isn't possible without disturbing the freestanding userland
 * build invariant. Drift between the two trees is bounded by a
 * comment in each: changes here MUST be mirrored to advapi32.c
 * in the same commit (and vice versa).
 */

#include "subsystems/win32/registry.h"
#include "subsystems/win32/registry_hive_store.h"
#include "subsystems/win32/registry_watch.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "proc/resource_domain.h"
#include "security/auth.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::win32::registry
{

namespace
{

// Mirrors advapi32.c::RegValue. Sized to the smallest natural
// kernel layout — `data` borrows the ROM constants below, neve
// owns. `dword_imm` is the storage backing REG_DWORD/REG_QWORD
// payloads.
struct RegValue
{
    const char* name;
    u32 type;
    u32 size;
    const void* data;
    u32 dword_imm;
};

struct RegKey
{
    u64 root;         // predefined HKEY sentinel (kHkey*) the key hangs off
    const char* path; // backslash-separated subkey path (case-insensitive at lookup)
    const RegValue* values;
    u32 value_count;
};

// DWORD-immediate storage — values of REG_DWORD point at these.
constexpr u32 kProxyEnableDword = 0;
constexpr u32 kVersionMajorDword = 10;
constexpr u32 kSteamRunningAppIdDword = 0;
constexpr u32 kSteamActivePidDword = 1;
constexpr u32 kSteamActiveUserDword = 1;

// HKLM\Software\Microsoft\Windows NT\CurrentVersion mirror. The
// values here MUST match advapi32.c's k_hklm_winnt_values. Adding
// a value here without doing the same in advapi32.c means PEs
// going through Reg* see one answer and PEs going through Nt*
// see another — silent inconsistency.
constexpr RegValue kHklmWinNtValues[] = {
    {"ProductName", kRegSz, 7, "DuetOS\0", 0},
    {"CurrentVersion", kRegSz, 5, "10.0\0", 0},
    {"CurrentBuild", kRegSz, 6, "19041\0", 0},
    {"CurrentBuildNumber", kRegSz, 6, "19041\0", 0},
    {"BuildLab", kRegSz, 13, "19041.duetos\0", 0},
    {"InstallationType", kRegSz, 7, "Client\0", 0},
    {"ReleaseId", kRegSz, 5, "2004\0", 0},
    {"EditionID", kRegSz, 13, "Professional\0", 0},
    {"CurrentMajorVersionNumber", kRegDword, 4, &kVersionMajorDword, 10},
};

constexpr RegValue kHkcuInternetValues[] = {
    {"ProxyEnable", kRegDword, 4, &kProxyEnableDword, 0},
};

constexpr RegValue kHkcuVolatileEnvValues[] = {
    {"USERNAME", kRegSz, 5, "user\0", 0},
    {"USERDOMAIN", kRegSz, 7, "DUETOS\0", 0},
};

// Clean-room offline Steamworks registry seed. Real Steamworks games and
// Unity/Unreal plugins probe HKCU\Software\Valve\Steam (SteamPath) and
// HKCU\Software\Valve\Steam\ActiveProcess (pid / ActiveUser / Universe)
// during SteamAPI_Init.
constexpr RegValue kHkcuValveSteamValues[] = {
    {"SteamPath", kRegSz, 9, "X:\\Steam\0", 0},
    {"SteamExe", kRegSz, 19, "X:\\Steam\\steam.exe\0", 0},
    {"AutoLoginUser", kRegSz, 7, "duetos\0", 0},
    {"Language", kRegSz, 8, "english\0", 0},
    {"RunningAppID", kRegDword, 4, &kSteamRunningAppIdDword, 0},
};

constexpr RegValue kHkcuValveSteamActiveProcessValues[] = {
    {"pid", kRegDword, 4, &kSteamActivePidDword, 1},
    {"ActiveUser", kRegDword, 4, &kSteamActiveUserDword, 1},
    {"Universe", kRegSz, 7, "Public\0", 0},
    {"SteamClientDll", kRegSz, 25, "X:\\Steam\\steamclient.dll\0", 0},
    {"SteamClientDll64", kRegSz, 27, "X:\\Steam\\steamclient64.dll\0", 0},
};

// HKCR COM CLSID InProcServer32 entries. Each terminal key
// carries a default ("") REG_SZ value naming the DLL that
// exports DllGetClassObject for this CLSID. ole32.c's v0 uses
// its own static table, but registry-aware code (and future
// registry-backed resolution) reads these.
constexpr RegValue kHkcrComTestInProcValues[] = {
    {"", kRegSz, 12, "comtest.dll\0", 0},
};
constexpr RegValue kHkcrShellLinkInProcValues[] = {
    {"", kRegSz, 11, "shell32.dll\0", 0},
};
constexpr RegValue kHkcrMMDevEnumInProcValues[] = {
    {"", kRegSz, 12, "mmdevapi.dll\0", 0},
};

// Static tree. Two tiers:
//
//   - Terminal keys carry `values` + `value_count` and back the
//     well-known well-formed paths v0 callers actually read.
//   - Prefix keys (`values=nullptr, value_count=0`) exist solely
//     so a caller can walk into the tree one component at a time
//     — `RegOpenKey(HKLM, "Software", &h)` then
//     `RegOpenKey(h, "Microsoft\\Windows NT\\CurrentVersion", &h2)`
//     resolves both steps. Without the prefix entries the second
//     call would have to be `RegOpenKey(h, "...full path...", ...)`
//     with parent = HKLM, which forced every caller to know the
//     full path up-front.
//
// Mirror constraint: advapi32.c's k_reg_keys[] tracks the same
// shape. Adding an entry here means adding the matching entry
// there in the same commit.
constexpr RegKey kRegKeys[] = {
    {kHkeyLocalMachine, "Software\\Microsoft\\Windows NT\\CurrentVersion", kHklmWinNtValues,
     static_cast<u32>(sizeof(kHklmWinNtValues) / sizeof(kHklmWinNtValues[0]))},
    {kHkeyLocalMachine, "Software\\Microsoft\\Windows\\CurrentVersion", kHklmWinNtValues,
     static_cast<u32>(sizeof(kHklmWinNtValues) / sizeof(kHklmWinNtValues[0]))},
    {kHkeyCurrentUser, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", kHkcuInternetValues,
     static_cast<u32>(sizeof(kHkcuInternetValues) / sizeof(kHkcuInternetValues[0]))},
    {kHkeyCurrentUser, "Volatile Environment", kHkcuVolatileEnvValues,
     static_cast<u32>(sizeof(kHkcuVolatileEnvValues) / sizeof(kHkcuVolatileEnvValues[0]))},
    // Prefix keys — all distinct proper prefixes of the terminal
    // paths above. Same root + path pair returns the same entry,
    // so HKLM and HKCU each get their own prefix chain.
    {kHkeyLocalMachine, "Software", nullptr, 0},
    {kHkeyLocalMachine, "Software\\Microsoft", nullptr, 0},
    {kHkeyLocalMachine, "Software\\Microsoft\\Windows", nullptr, 0},
    {kHkeyLocalMachine, "Software\\Microsoft\\Windows NT", nullptr, 0},
    {kHkeyCurrentUser, "Software", nullptr, 0},
    {kHkeyCurrentUser, "Software\\Microsoft", nullptr, 0},
    {kHkeyCurrentUser, "Software\\Microsoft\\Windows", nullptr, 0},
    {kHkeyCurrentUser, "Software\\Microsoft\\Windows\\CurrentVersion", nullptr, 0},
    // Clean-room Valve/Steam HKCU keys for Steamworks discovery.
    {kHkeyCurrentUser, "Software\\Valve", nullptr, 0},
    {kHkeyCurrentUser, "Software\\Valve\\Steam", kHkcuValveSteamValues,
     static_cast<u32>(sizeof(kHkcuValveSteamValues) / sizeof(kHkcuValveSteamValues[0]))},
    {kHkeyCurrentUser, "Software\\Valve\\Steam\\ActiveProcess", kHkcuValveSteamActiveProcessValues,
     static_cast<u32>(sizeof(kHkcuValveSteamActiveProcessValues) / sizeof(kHkcuValveSteamActiveProcessValues[0]))},
    // HKCR COM CLSID entries — InProcServer32 terminal keys plus
    // their prefix chain. Mirror constraint: advapi32.c tracks
    // these as well.
    {kHkeyClassesRoot, "CLSID", nullptr, 0},
    {kHkeyClassesRoot, "CLSID\\{1234abcd-0001-0001-0001-000000000001}", nullptr, 0},
    {kHkeyClassesRoot, "CLSID\\{1234abcd-0001-0001-0001-000000000001}\\InProcServer32", kHkcrComTestInProcValues,
     static_cast<u32>(sizeof(kHkcrComTestInProcValues) / sizeof(kHkcrComTestInProcValues[0]))},
    {kHkeyClassesRoot, "CLSID\\{00021401-0000-0000-c000-000000000046}", nullptr, 0},
    {kHkeyClassesRoot, "CLSID\\{00021401-0000-0000-c000-000000000046}\\InProcServer32", kHkcrShellLinkInProcValues,
     static_cast<u32>(sizeof(kHkcrShellLinkInProcValues) / sizeof(kHkcrShellLinkInProcValues[0]))},
    {kHkeyClassesRoot, "CLSID\\{bcde0395-e52f-467c-8e3d-c4579291692e}", nullptr, 0},
    {kHkeyClassesRoot, "CLSID\\{bcde0395-e52f-467c-8e3d-c4579291692e}\\InProcServer32", kHkcrMMDevEnumInProcValues,
     static_cast<u32>(sizeof(kHkcrMMDevEnumInProcValues) / sizeof(kHkcrMMDevEnumInProcValues[0]))},
};

constexpr u64 kRegKeyCount = sizeof(kRegKeys) / sizeof(kRegKeys[0]);

// Win32 NTSTATUS values used by the registry surface. Spelled out
// here so registry.cpp stays decoupled from any "NTSTATUS table"
// elsewhere — the set the registry returns is small and stable.
constexpr i64 kNtStatusSuccess = 0x00000000;
constexpr i64 kNtStatusObjectNameNotFound = static_cast<i64>(static_cast<u32>(0xC0000034));
constexpr i64 kNtStatusInvalidHandle = static_cast<i64>(static_cast<u32>(0xC0000008));
constexpr i64 kNtStatusInvalidParameter = static_cast<i64>(static_cast<u32>(0xC000000D));
constexpr i64 kNtStatusBufferTooSmall = static_cast<i64>(static_cast<u32>(0xC0000023));
constexpr i64 kNtStatusInsufficientResources = static_cast<i64>(static_cast<u32>(0xC000009A));
constexpr i64 kNtStatusCancelled = static_cast<i64>(static_cast<u32>(0xC0000120));
constexpr i64 kNtStatusAccessDenied = static_cast<i64>(static_cast<u32>(0xC0000022));
// NtDeleteKey on a key that still has subkeys (advapi32: ERROR_ACCESS_DENIED).
constexpr i64 kNtStatusCannotDelete = static_cast<i64>(static_cast<u32>(0xC0000121));
// A handle whose key was deleted after it was opened (ERROR_KEY_DELETED).
constexpr i64 kNtStatusKeyDeleted = static_cast<i64>(static_cast<u32>(0xC000017C));
// NtFlushKey could not write the hive (ERROR_REGISTRY_IO_FAILED).
constexpr i64 kNtStatusRegistryIoFailed = static_cast<i64>(static_cast<u32>(0xC000014D));

// Sidecar mutable-value pool. The static tree is constexpr;
// NtSetValueKey / NtDeleteValueKey land their writes into the
// sidecar instead of mutating the static blob (which is in
// .rodata and would fault on write).
//
// Lookup precedence: NtQueryValueKey checks the sidecar first
// for an entry tagged with `key == this`, then falls back to
// the static `key->values[]` table. This means a SetValue with
// the same name as a static value shadows it for as long as the
// sidecar entry lives.
//
// Cap: bounded growable sidecar store up to 512 entries shared across
// every key, every process. The store starts with one static inline
// 32-slot chunk (zero heap use during early boot and small workloads)
// and grows on demand in 32-slot KMalloc chunks strictly outside
// g_sidecar_lock up to kSidecarMaxChunks * kSidecarChunkSize = 512.
// A per-spawn-tree quota (kSidecarValuesPerProcess = 128, one quarter
// of the global cap, charged to RegistryQuotaOwner) prevents a single
// writer or its children from starving other processes; both per-process
// quota exhaustion, global cap exhaustion, and KMalloc OOM fail the
// write or shadowing delete with STATUS_INSUFFICIENT_RESOURCES (no
// silent drop, no partial state).
// GAP: sidecar payloads stay capped at 768 bytes; revisit larger payloads
// in a future binary hive format version. Cross-boot quota ownership is
// persisted in the trailing `|<owner>` field of `k|`, `v|`, and `t|` records.
constexpr u32 kSidecarChunkSize = detail::kSidecarChunkSize;
constexpr u32 kSidecarMaxChunks = 16;
constexpr u32 kSidecarValueCap = kSidecarChunkSize * kSidecarMaxChunks;
constexpr u32 kSidecarValuesPerProcess = kSidecarValueCap / 4;
constexpr u32 kSidecarNameMax = 64;
constexpr u32 kSidecarDataMax = detail::kSidecarDataMax;
constexpr u32 kDynKeyCap = 64;
constexpr u32 kDynPathMax = 128;
constexpr u32 kDurableOwnerMax = detail::kDurableOwnerMax;
// Per-owner share of the dynamic key pool. The pool is global and its
// contents persist in REGISTRY.HIV, so without a share one writer holding
// kCapFsWrite could claim all kDynKeyCap slots and starve every other writer.
// A quarter of the pool leaves room for at least three other owners. Auto-
// created parent keys count against the creating owner too. Within a boot,
// the share is charged to the creator's spawn-tree ResourceDomain
// (`RegistryQuotaOwner`), not its pid. Across reboots, keys and values also
// persist a durable owner tag (`uh:<hex>`, `p:<proc>`, `anon`, or `legacy`)
// in REGISTRY.HIV so restored entries keep counting against their owner (or
// against unauthenticated writers for restored non-user/legacy entries).
constexpr u32 kDynKeysPerProcess = kDynKeyCap / 4;
static_assert(kDynKeysPerProcess == 16, "W4-5 invariant: keep 16-key per-process share");
constexpr u32 kMaxRegWatches = 32;
constexpr u32 kMaxRegWatchesPerProcess = 8;

struct RegWatch
{
    bool in_use;
    bool watch_subtree;
    bool is_sync;
    u8 _pad;
    u32 notify_filter;
    u64 owner_pid;
    u64 key_handle; // open registry handle, or 0 for predefined HKEY_* sentinel
    u64 root;       // normalized kHkey* sentinel
    char path[kDynPathMax];
    ipc::KObject* event_obj; // owned KObject* ref to KEvent
};

struct SidecarValue
{
    bool in_use;
    bool tombstone; // true -> this name is "deleted" and shadows any same-named static value
    u8 _pad[2];
    u64 quota_owner;   // RegistryQuotaOwner of the creator this boot; 0 = restored from the hive
    const RegKey* key; // pointer into kRegKeys[] or g_dyn_keys[].key; unique per (root, path)
    u32 type;          // REG_*
    u32 size;          // bytes valid in data[]
    char name[kSidecarNameMax];
    char durable_owner[kDurableOwnerMax];
    u8 data[kSidecarDataMax];
};

struct SidecarChunk
{
    SidecarValue slots[kSidecarChunkSize];
};

// One app-created key. `generation` is bumped every time the slot is
// freed, and every registry handle records the generation it was opened
// at: a handle that outlives its key's deletion then fails with
// STATUS_KEY_DELETED instead of aliasing whatever key reuses the slot.
struct DynRegKey
{
    bool in_use;
    u8 _pad[3];
    u32 generation;
    u64 quota_owner; // RegistryQuotaOwner of the creator this boot; 0 = restored from the hive
    char durable_owner[kDurableOwnerMax];
    char path_buf[kDynPathMax];
    RegKey key;
};

constinit sync::SpinLock g_sidecar_lock{};
constinit sync::SpinLock g_watch_lock{};
constexpr u64 kRegHandleLockShards = 16;
constinit sync::SpinLock g_reg_handle_locks[kRegHandleLockShards] = {};
SidecarChunk g_sidecar_inline_chunk{};
SidecarChunk* g_sidecar_chunks[kSidecarMaxChunks] = {&g_sidecar_inline_chunk};
u32 g_sidecar_chunk_count = 1;
DynRegKey g_dyn_keys[kDynKeyCap];
RegWatch g_watches[kMaxRegWatches] = {};

// Caller holds g_sidecar_lock.
u32 SidecarAllocatedSlotsLocked()
{
    return g_sidecar_chunk_count * kSidecarChunkSize;
}

// Caller holds g_sidecar_lock; `idx < SidecarAllocatedSlotsLocked()`.
SidecarValue& SidecarSlotLocked(u32 idx)
{
    return g_sidecar_chunks[idx / kSidecarChunkSize]->slots[idx % kSidecarChunkSize];
}

void ZeroRegBytes(void* dst, u64 bytes);

// Wipe a sidecar slot and release its quota charge. Caller holds g_sidecar_lock.
void ClearSidecarSlotLocked(SidecarValue& sv)
{
    sv.in_use = false;
    sv.tombstone = false;
    sv.quota_owner = 0;
    sv.key = nullptr;
    ZeroRegBytes(sv.name, kSidecarNameMax);
    ZeroRegBytes(sv.durable_owner, kDurableOwnerMax);
    sv.type = 0;
    sv.size = 0;
    ZeroRegBytes(sv.data, kSidecarDataMax);
}

// Per-key metadata: Win32 key class string (RegCreateKeyEx lpClass) and
// last-write FILETIME. Indexed [0, kRegKeyCount) for static keys and
// kRegKeyCount + slot for g_dyn_keys[slot]. Guarded by g_sidecar_lock
// (the lock that already serialises the key set). last_write == 0 means
// "not written this boot": queries then report the registry's
// boot-stable default time. Boot-session scoped (REGISTRY.HIV persists
// values only).
constexpr u32 kRegClassMax = 64; // bytes incl. NUL
struct RegKeyMeta
{
    u64 last_write;
    u32 class_len;
    char cls[kRegClassMax];
};
constexpr u32 kKeyMetaCount = static_cast<u32>(kRegKeyCount) + kDynKeyCap;
RegKeyMeta g_key_meta[kKeyMetaCount] = {};

// Index of `key` in g_key_meta, or kKeyMetaCount when it is not a live
// key. Caller holds g_sidecar_lock.
u32 KeyMetaIndexLocked(const RegKey* key)
{
    if (key == nullptr)
        return kKeyMetaCount;
    if (key >= &kRegKeys[0] && key < &kRegKeys[kRegKeyCount])
        return static_cast<u32>(key - &kRegKeys[0]);
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (g_dyn_keys[i].in_use && &g_dyn_keys[i].key == key)
            return static_cast<u32>(kRegKeyCount) + i;
    }
    return kKeyMetaCount;
}

// Boot-stable stand-in for "never written": the wall clock at the first
// query. A racing first caller may store a marginally different sample;
// every later caller sees the winner.
u64 RegistryDefaultFiletime()
{
    static constinit u64 s_default = 0;
    u64 v = __atomic_load_n(&s_default, __ATOMIC_ACQUIRE);
    if (v != 0)
        return v;
    u64 expected = 0;
    const u64 now = time::RealtimeFiletime();
    if (__atomic_compare_exchange_n(&s_default, &expected, now, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return now;
    return expected;
}

u64 EffectiveLastWriteLocked(u32 meta_index)
{
    if (meta_index >= kKeyMetaCount || g_key_meta[meta_index].last_write == 0)
        return RegistryDefaultFiletime();
    return g_key_meta[meta_index].last_write;
}

// Stamp `key`'s last-write time. Samples the RTC before taking the
// lock (CMOS reads are slow); the caller must NOT hold g_sidecar_lock.
void TouchKeyLastWrite(const RegKey* key)
{
    const u64 now = time::RealtimeFiletime();
    sync::SpinLockGuard guard(g_sidecar_lock);
    const u32 idx = KeyMetaIndexLocked(key);
    if (idx < kKeyMetaCount)
        g_key_meta[idx].last_write = now;
}

void CopyRegPathCapped(char* dst, u32 cap, const char* src)
{
    if (cap == 0u)
        return;
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < cap && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

void ClearWatchSlotLocked(RegWatch& w)
{
    w.in_use = false;
    w.watch_subtree = false;
    w.is_sync = false;
    w._pad = 0;
    w.notify_filter = 0;
    w.owner_pid = 0;
    w.key_handle = 0;
    w.root = 0;
    w.path[0] = '\0';
    w.event_obj = nullptr;
}

void SignalAndReleaseWatchEvents(ipc::KObject** events, u32 count)
{
    for (u32 i = 0u; i < count; ++i)
    {
        if (events[i] != nullptr)
        {
            ipc::KEventSet(reinterpret_cast<ipc::KEvent*>(events[i]));
            ipc::KObjectRelease(events[i]);
        }
    }
}

bool RegisterWatchSlot(u64 owner_pid, u64 key_handle, u64 root, const char* path, bool watch_subtree, u32 notify_filter,
                       bool is_sync, ipc::KObject* event_obj, u32* out_slot)
{
    sync::SpinLockGuard guard(g_watch_lock);
    u32 owned_count = 0u;
    u32 free_idx = kMaxRegWatches;
    for (u32 i = 0u; i < kMaxRegWatches; ++i)
    {
        if (g_watches[i].in_use)
        {
            if (g_watches[i].owner_pid == owner_pid)
                ++owned_count;
        }
        else if (free_idx == kMaxRegWatches)
        {
            free_idx = i;
        }
    }
    if (owned_count >= kMaxRegWatchesPerProcess || free_idx == kMaxRegWatches)
        return false;

    g_watches[free_idx].in_use = true;
    g_watches[free_idx].watch_subtree = watch_subtree;
    g_watches[free_idx].is_sync = is_sync;
    g_watches[free_idx]._pad = 0;
    g_watches[free_idx].notify_filter = notify_filter;
    g_watches[free_idx].owner_pid = owner_pid;
    g_watches[free_idx].key_handle = key_handle;
    g_watches[free_idx].root = root;
    CopyRegPathCapped(g_watches[free_idx].path, sizeof(g_watches[free_idx].path), path);
    g_watches[free_idx].event_obj = event_obj;
    if (out_slot != nullptr)
        *out_slot = free_idx;
    return true;
}

void NotifyWatches(u64 event_root, const char* event_path, u32 event_mask)
{
    ipc::KObject* to_signal[kMaxRegWatches] = {};
    u32 count = 0u;
    {
        sync::SpinLockGuard guard(g_watch_lock);
        for (u32 i = 0u; i < kMaxRegWatches; ++i)
        {
            if (!g_watches[i].in_use)
                continue;
            if (!RegistryWatchMatches(g_watches[i].root, g_watches[i].path, g_watches[i].watch_subtree,
                                      g_watches[i].notify_filter, event_root, event_path, event_mask))
            {
                continue;
            }
            to_signal[count++] = g_watches[i].event_obj;
            ClearWatchSlotLocked(g_watches[i]);
        }
    }
    SignalAndReleaseWatchEvents(to_signal, count);
}

void NotifyWatchesForKeyTreeMutation(u64 event_root, const char* full_path)
{
    NotifyWatches(event_root, full_path, kRegNotifyChangeName);
    if (full_path == nullptr || full_path[0] == '\0')
        return;

    // Also notify direct-parent non-subtree watches (Win32 REG_NOTIFY_CHANGE_NAME
    // fires on the parent key when a direct subkey is added or deleted).
    u32 len = 0u;
    while (full_path[len] != '\0')
        ++len;
    while (len > 0u && full_path[len - 1u] == '\\')
        --len;
    if (len == 0u)
        return;

    u32 last_sep = len;
    for (u32 i = 0u; i < len; ++i)
    {
        if (full_path[i] == '\\')
            last_sep = i;
    }

    char parent_path[kDynPathMax] = {};
    if (last_sep < len)
    {
        const u32 copy_len = (last_sep < kDynPathMax - 1u) ? last_sep : (kDynPathMax - 1u);
        for (u32 i = 0u; i < copy_len; ++i)
            parent_path[i] = full_path[i];
        parent_path[copy_len] = '\0';
    }
    NotifyWatches(event_root, parent_path, kRegNotifyChangeName);
}

void CancelWatchesForHandle(u64 pid, u64 handle)
{
    if (handle == 0u)
        return;
    ipc::KObject* to_signal[kMaxRegWatches] = {};
    u32 count = 0u;
    {
        sync::SpinLockGuard guard(g_watch_lock);
        for (u32 i = 0u; i < kMaxRegWatches; ++i)
        {
            if (g_watches[i].in_use && g_watches[i].owner_pid == pid && g_watches[i].key_handle == handle)
            {
                to_signal[count++] = g_watches[i].event_obj;
                ClearWatchSlotLocked(g_watches[i]);
            }
        }
    }
    SignalAndReleaseWatchEvents(to_signal, count);
}

bool SnapshotKeyRootPathLocked(const RegKey* key, u64* out_root, char* out_path, u32 cap)
{
    if (key == nullptr)
        return false;
    if (key >= &kRegKeys[0] && key < &kRegKeys[kRegKeyCount])
    {
        *out_root = key->root;
        CopyRegPathCapped(out_path, cap, key->path);
        return true;
    }
    for (u32 i = 0u; i < kDynKeyCap; ++i)
    {
        if (g_dyn_keys[i].in_use && &g_dyn_keys[i].key == key)
        {
            *out_root = g_dyn_keys[i].key.root;
            CopyRegPathCapped(out_path, cap, g_dyn_keys[i].path_buf);
            return true;
        }
    }
    return false;
}

bool SnapshotKeyRootPath(const RegKey* key, u64* out_root, char* out_path, u32 cap)
{
    if (key == nullptr)
        return false;
    if (key >= &kRegKeys[0] && key < &kRegKeys[kRegKeyCount])
    {
        *out_root = key->root;
        CopyRegPathCapped(out_path, cap, key->path);
        return true;
    }
    sync::SpinLockGuard guard(g_sidecar_lock);
    return SnapshotKeyRootPathLocked(key, out_root, out_path, cap);
}

inline sync::SpinLock& RegHandleLock(const core::Process* proc)
{
    return g_reg_handle_locks[proc->pid % kRegHandleLockShards];
}

void ZeroRegBytes(void* dst, u64 bytes)
{
    auto* p = static_cast<u8*>(dst);
    for (u64 i = 0; i < bytes; ++i)
        p[i] = 0;
}

inline char AsciiToLower(char c)
{
    if (c >= 'A' && c <= 'Z')
    {
        return static_cast<char>(c + ('a' - 'A'));
    }
    return c;
}

bool PathEqualCi(const char* a, const char* b)
{
    while (*a != 0 && *b != 0)
    {
        if (AsciiToLower(*a) != AsciiToLower(*b))
        {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

const RegKey* LookupStaticKey(u64 root, const char* path)
{
    for (u64 i = 0; i < kRegKeyCount; ++i)
    {
        if (kRegKeys[i].root != root)
        {
            continue;
        }
        if (PathEqualCi(kRegKeys[i].path, path))
        {
            return &kRegKeys[i];
        }
    }
    return nullptr;
}

const RegKey* LookupDynKeyLocked(u64 root, const char* path)
{
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (!g_dyn_keys[i].in_use)
            continue;
        if (g_dyn_keys[i].key.root != root)
            continue;
        if (PathEqualCi(g_dyn_keys[i].path_buf, path))
            return &g_dyn_keys[i].key;
    }
    return nullptr;
}

bool IsStaticKey(const RegKey* key)
{
    return key >= &kRegKeys[0] && key < &kRegKeys[kRegKeyCount];
}

// Index of the dynamic slot whose `key` member is `key`, or kDynKeyCap.
// Caller holds g_sidecar_lock.
u32 DynSlotIndexLocked(const RegKey* key)
{
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (&g_dyn_keys[i].key == key)
            return i;
    }
    return kDynKeyCap;
}

// Generation a new handle on `key` records: 0 for a static key (static
// keys are never deleted), the dynamic slot's current generation
// otherwise. Caller holds g_sidecar_lock.
u32 KeyGenerationLocked(const RegKey* key)
{
    if (key == nullptr || IsStaticKey(key))
        return 0;
    const u32 slot = DynSlotIndexLocked(key);
    return slot < kDynKeyCap ? g_dyn_keys[slot].generation : 0;
}

// True iff a handle opened on `key` at generation `gen` still names that
// key: always for a static key; for a dynamic key only while the slot is
// in use at the same generation. Caller holds g_sidecar_lock.
bool KeyHandleLiveLocked(const RegKey* key, u32 gen)
{
    if (key == nullptr)
        return false;
    if (IsStaticKey(key))
        return true;
    const u32 slot = DynSlotIndexLocked(key);
    return slot < kDynKeyCap && g_dyn_keys[slot].in_use && g_dyn_keys[slot].generation == gen;
}

// Look up (root, path) among static then dynamic keys. `gen_out`, when
// non-null, receives the generation a handle on the result must record,
// sampled under the same lock hold as the lookup.
const RegKey* LookupKey(u64 root, const char* path, u32* gen_out = nullptr)
{
    if (const RegKey* sk = LookupStaticKey(root, path); sk != nullptr)
    {
        if (gen_out != nullptr)
            *gen_out = 0;
        return sk;
    }
    sync::SpinLockGuard guard(g_sidecar_lock);
    const RegKey* dk = LookupDynKeyLocked(root, path);
    if (gen_out != nullptr)
        *gen_out = KeyGenerationLocked(dk);
    return dk;
}

u64 NormalizePredefinedRoot(u64 parent)
{
    if ((parent >> 32) == 0xFFFFFFFFULL)
        return parent & 0xFFFFFFFFULL;
    return parent;
}

bool IsPredefinedRoot(u64 root)
{
    return root == kHkeyClassesRoot || root == kHkeyCurrentUser || root == kHkeyLocalMachine || root == kHkeyUsers ||
           root == kHkeyCurrentConfig;
}

// Quota owner that a key create or sidecar value allocation by `proc` is
// charged to: its spawn-tree ResourceDomain, which every child inherits (so a
// process cannot reset its share by spawning children), or its pid when it has
// no valid domain. Domain owners carry bit 63 and pids never do, so the two
// spaces cannot collide; 0 is reserved for "no owner" (hive restore).
u64 RegistryQuotaOwner(const core::Process* proc)
{
    static_assert(core::kResourceDomainCapacity <= 64u, "domain slot packs into bits 0..5");
    static_assert(core::kResourceDomainGenerationMaximum < (1ULL << 57), "generation packs into bits 6..62");
    const core::ResourceDomainKey domain = proc->resource_domain;
    if (core::ResourceDomainKeyIsValid(domain))
        return (1ULL << 63) | (domain.generation << 6) | static_cast<u64>(domain.slot);
    return proc->pid;
}

bool IsDurableProcIdentChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' ||
           c == '-';
}

bool IsUserDurableOwner(const char* owner)
{
    return owner != nullptr && owner[0] == 'u' && owner[1] == 'h' && owner[2] == ':' && owner[3] != '\0';
}

bool DurableOwnerEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    for (u32 i = 0; i < kDurableOwnerMax; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return false;
}

void CopyLiteralOwnerTag(char dst[kDurableOwnerMax], const char* src, u64 len)
{
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i < len && i + 1 < kDurableOwnerMax; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
    for (u32 z = i + 1; z < kDurableOwnerMax; ++z)
        dst[z] = '\0';
}

void EncodeHexUserOwner(const char* username, char dst[kDurableOwnerMax])
{
    static constexpr char kHex[] = "0123456789abcdef";
    dst[0] = 'u';
    dst[1] = 'h';
    dst[2] = ':';
    u32 pos = 3;
    if (username != nullptr)
    {
        for (u32 i = 0; username[i] != '\0' && i + 1 < core::kAuthNameMax && pos + 2 < kDurableOwnerMax; ++i)
        {
            const u8 b = static_cast<u8>(username[i]);
            dst[pos++] = kHex[(b >> 4) & 0x0Fu];
            dst[pos++] = kHex[b & 0x0Fu];
        }
    }
    if (pos == 3)
    {
        CopyLiteralOwnerTag(dst, "anon", 4);
        return;
    }
    dst[pos] = '\0';
    for (u32 z = pos + 1; z < kDurableOwnerMax; ++z)
        dst[z] = '\0';
}

void CopyDurableOwnerTag(char dst[kDurableOwnerMax], const char* src)
{
    u64 len = 0;
    if (src != nullptr)
    {
        while (len < kDurableOwnerMax && src[len] != '\0')
            ++len;
    }
    if (detail::IsValidDurableOwnerTag(src, len))
    {
        if (len >= 3 && src[0] == 'u' && src[1] == ':')
        {
            EncodeHexUserOwner(src + 2, dst);
            return;
        }
        CopyLiteralOwnerTag(dst, src, len);
        return;
    }
    CopyLiteralOwnerTag(dst, "legacy", 6);
}

void CopyNormalizedRestoredOwner(char dst[kDurableOwnerMax], const char* src)
{
    CopyDurableOwnerTag(dst, src);
}

// Derive the durable cross-boot owner tag for `proc`. Must be called OUTSIDE
// g_sidecar_lock because AuthCurrentSessionUser acquires the auth lock.
//   - Authenticated session active -> "uh:<lowercase-hex>" (lossless for all
//     31-byte printable ASCII usernames so "a+b" and "a_b" never collide)
//   - Unauthenticated named proc   -> "p:<sanitized_proc_name>"
//   - Unauthenticated unnamed proc -> "anon"
void RegistryDurableOwner(const core::Process* proc, char out[kDurableOwnerMax])
{
    char user_buf[core::kAuthNameMax] = {};
    const core::AuthSessionSnapshot session = core::AuthCurrentSessionUser(user_buf, sizeof(user_buf));
    if (session.active && user_buf[0] != '\0')
    {
        EncodeHexUserOwner(user_buf, out);
        return;
    }
    if (proc != nullptr && proc->name != nullptr && proc->name[0] != '\0')
    {
        out[0] = 'p';
        out[1] = ':';
        u32 pos = 2;
        for (u32 i = 0; proc->name[i] != '\0' && pos + 1 < kDurableOwnerMax; ++i)
            out[pos++] = IsDurableProcIdentChar(proc->name[i]) ? proc->name[i] : '_';
        out[pos] = '\0';
        for (u32 z = pos + 1; z < kDurableOwnerMax; ++z)
            out[z] = '\0';
        return;
    }
    CopyLiteralOwnerTag(out, "anon", 4);
}

// Whether an occupied key/value slot counts against a live creator's quota:
//   - Same live spawn-tree (`slot_quota_owner == caller_quota_owner`): always.
//   - Authenticated caller ("uh:<hex>"): also every live or hive-restored slot
//     carrying the same durable user tag, blocking cross-boot & cross-spawn-tree
//     starvation by that user while leaving other users unaffected.
//   - Unauthenticated caller ("p:*" / "anon"): also every hive-restored
//     non-user/legacy slot (`slot_quota_owner == 0 && !IsUserDurableOwner`),
//     blocking cross-boot stuffing even across renamed binaries while keeping
//     distinct in-boot spawn trees independent on a fresh boot.
bool QuotaSlotCountsAgainstCallerLocked(u64 slot_quota_owner, const char* slot_durable_owner, u64 caller_quota_owner,
                                        const char* caller_durable_owner)
{
    if (caller_quota_owner == 0)
        return false;
    if (slot_quota_owner == caller_quota_owner)
        return true;
    if (IsUserDurableOwner(caller_durable_owner))
        return DurableOwnerEqual(slot_durable_owner, caller_durable_owner);
    return slot_quota_owner == 0 && !IsUserDurableOwner(slot_durable_owner);
}

// Claim a free dynamic slot for (root, path[0..len)) charged to
// `(quota_owner, durable_owner)`. Returns the slot index, or kDynKeyCap when
// none is free. Caller has checked that a slot is free and len < kDynPathMax;
// holds g_sidecar_lock.
u32 ClaimDynSlotLocked(u64 root, const char* path, u32 len, u64 quota_owner, const char* durable_owner)
{
    for (u32 s = 0; s < kDynKeyCap; ++s)
    {
        if (g_dyn_keys[s].in_use)
            continue;
        for (u32 j = 0; j < len; ++j)
            g_dyn_keys[s].path_buf[j] = path[j];
        g_dyn_keys[s].path_buf[len] = '\0';
        g_dyn_keys[s].in_use = true;
        g_dyn_keys[s].quota_owner = quota_owner;
        if (quota_owner == 0)
            CopyNormalizedRestoredOwner(g_dyn_keys[s].durable_owner, durable_owner);
        else
            CopyDurableOwnerTag(g_dyn_keys[s].durable_owner, durable_owner);
        g_dyn_keys[s].key.root = root;
        g_dyn_keys[s].key.path = g_dyn_keys[s].path_buf;
        g_dyn_keys[s].key.values = nullptr;
        g_dyn_keys[s].key.value_count = 0;
        return s;
    }
    return kDynKeyCap;
}

// Free dynamic slot `i` and every sidecar value attached to its key. The
// generation bump makes every open handle on the key fail with
// STATUS_KEY_DELETED. Caller holds g_sidecar_lock.
void FreeDynSlotLocked(u32 i)
{
    const RegKey* key = &g_dyn_keys[i].key;
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 s = 0; s < cap; ++s)
    {
        SidecarValue& sv = SidecarSlotLocked(s);
        if (sv.in_use && sv.key == key)
        {
            ClearSidecarSlotLocked(sv);
        }
    }
    g_dyn_keys[i].in_use = false;
    ++g_dyn_keys[i].generation;
    g_dyn_keys[i].quota_owner = 0;
    ZeroRegBytes(g_dyn_keys[i].durable_owner, kDurableOwnerMax);
    ZeroRegBytes(g_dyn_keys[i].path_buf, kDynPathMax);
    g_dyn_keys[i].key.root = 0;
    g_dyn_keys[i].key.path = "";
    g_key_meta[kRegKeyCount + i] = RegKeyMeta{};
}

// True iff `path` has no empty component: no leading or trailing '\\' and
// no "\\\\". Every stored dynamic key path is canonical, which is what lets
// IsDirectChild find all of a key's children by one-component prefix match.
bool IsCanonicalRegPath(const char* path, u32 len)
{
    if (len == 0 || path[0] == '\\' || path[len - 1] == '\\')
        return false;
    for (u32 i = 1; i < len; ++i)
    {
        if (path[i] == '\\' && path[i - 1] == '\\')
            return false;
    }
    return true;
}

// True iff the first `len` chars of `path` name an existing key.
// Caller holds g_sidecar_lock.
bool PrefixKeyExistsLocked(u64 root, const char* path, u32 len)
{
    char prefix[kDynPathMax];
    for (u32 j = 0; j < len; ++j)
        prefix[j] = path[j];
    prefix[len] = '\0';
    return LookupStaticKey(root, prefix) != nullptr || LookupDynKeyLocked(root, prefix) != nullptr;
}

enum class DynCreateStatus : u8
{
    Ok,        // key found or created
    BadPath,   // empty, non-canonical (empty component) or longer than kDynPathMax
    PoolFull,  // not enough free slots for the key and its missing parents
    OverQuota, // the creator's quota owner would exceed kDynKeysPerProcess
};

// Outcome of CreateDynKeyLocked. `slots[0..count)` are the slots this call
// claimed, shallowest parent first and the requested key last, each with
// the generation it was claimed at; RollbackCreatedKeysLocked uses them to
// undo a create whose handle could not be handed out.
struct DynCreateResult
{
    const RegKey* key;
    DynCreateStatus status;
    u32 count;
    u8 slots[kDynKeyCap];
    u32 gens[kDynKeyCap];
};
static_assert(kDynKeyCap <= 255, "DynCreateResult::slots stores slot indices as u8");

// Find or create (root, path), creating missing intermediate parents so
// EnumerateKey walks cleanly. All-or-nothing: the path, the number of free
// slots and the owner's quota are checked before any slot is claimed, so a
// refused create never leaves orphan parent keys behind. `quota_owner` is the
// creator's RegistryQuotaOwner (its kDynKeysPerProcess share is enforced) or 0
// for a hive restore (no quota). Caller holds g_sidecar_lock; `out` must not be
// null.
void CreateDynKeyLocked(u64 root, const char* path, u64 quota_owner, const char* durable_owner, DynCreateResult* out)
{
    out->key = nullptr;
    out->status = DynCreateStatus::Ok;
    out->count = 0;
    if (const RegKey* sk = LookupStaticKey(root, path); sk != nullptr)
    {
        out->key = sk;
        return;
    }
    if (const RegKey* dk = LookupDynKeyLocked(root, path); dk != nullptr)
    {
        if (quota_owner == 0 && durable_owner != nullptr && durable_owner[0] != '\0')
        {
            // Explicit hive k| record restores a parent key's true durable
            // owner even when an out-of-order child k| record auto-created the
            // parent slot earlier during RegistryHiveLoad.
            for (u32 s = 0; s < kDynKeyCap; ++s)
            {
                if (g_dyn_keys[s].in_use && &g_dyn_keys[s].key == dk)
                {
                    CopyNormalizedRestoredOwner(g_dyn_keys[s].durable_owner, durable_owner);
                    break;
                }
            }
        }
        out->key = dk;
        return;
    }
    u32 len = 0;
    while (path[len] != '\0')
    {
        if (len + 1 >= kDynPathMax)
        {
            out->status = DynCreateStatus::BadPath; // path exceeds kDynPathMax
            return;
        }
        ++len;
    }
    if (!IsCanonicalRegPath(path, len))
    {
        out->status = DynCreateStatus::BadPath;
        return;
    }
    u32 needed = 1;
    for (u32 i = 1; i < len; ++i)
    {
        if (path[i] == '\\' && !PrefixKeyExistsLocked(root, path, i))
            ++needed;
    }
    u32 free_slots = 0;
    u32 owned = 0;
    for (u32 s = 0; s < kDynKeyCap; ++s)
    {
        if (!g_dyn_keys[s].in_use)
            ++free_slots;
        else if (QuotaSlotCountsAgainstCallerLocked(g_dyn_keys[s].quota_owner, g_dyn_keys[s].durable_owner, quota_owner,
                                                    durable_owner))
            ++owned;
    }
    if (free_slots < needed)
    {
        out->status = DynCreateStatus::PoolFull;
        return;
    }
    if (quota_owner != 0 && owned + needed > kDynKeysPerProcess)
    {
        out->status = DynCreateStatus::OverQuota;
        return;
    }
    for (u32 i = 1; i <= len; ++i)
    {
        if (i < len && (path[i] != '\\' || PrefixKeyExistsLocked(root, path, i)))
            continue;
        const u32 s = ClaimDynSlotLocked(root, path, i, quota_owner, durable_owner);
        out->slots[out->count] = static_cast<u8>(s);
        out->gens[out->count] = g_dyn_keys[s].generation;
        ++out->count;
        if (i == len)
            out->key = &g_dyn_keys[s].key;
    }
}

// Copy a NUL-terminated ASCII string out of user space into a
// fixed kernel buffer. Returns false on copy fault or if the
// caller's string exceeds the buffer (security: no truncation
// — a too-long path means the caller is doing something
// unexpected, return -EINVAL rather than silently look up a
// truncated prefix).
bool CopyUserAsciiPath(u64 user_va, char* out, u64 cap)
{
    if (user_va == 0 || cap == 0)
    {
        return false;
    }
    for (u64 i = 0; i < cap; ++i)
    {
        char c = 0;
        if (!duetos::mm::CopyFromUser(&c, reinterpret_cast<const void*>(user_va + i), 1))
        {
            return false;
        }
        out[i] = c;
        if (c == 0)
        {
            return true;
        }
    }
    return false; // ran out of buffer before NUL
}

// `gen` is the key's generation sampled under the lookup's
// g_sidecar_lock hold (KeyGenerationLocked).
i64 OpAllocateSlot(core::Process* proc, const RegKey* key, u32 gen)
{
    bool full = false;
    {
        sync::SpinLockGuard guard(RegHandleLock(proc));
        for (u64 i = 0; i < core::Process::kWin32RegistryCap; ++i)
        {
            if (!proc->win32_reg_handles[i].in_use)
            {
                proc->win32_reg_handles[i].in_use = true;
                proc->win32_reg_handles[i].generation = gen;
                proc->win32_reg_handles[i].reg_key = key;
                return static_cast<i64>(core::Process::kWin32RegistryBase + i);
            }
        }
        full = true;
    }
    // Emit KLOG strictly outside RegHandleLock to satisfy lock ordering.
    if (full)
        KLOG_ONCE_WARN("subsystems/win32/registry", "per-process registry handle table full");
    return -1; // table full
}

void ReleaseAllocatedSlot(core::Process* proc, i64 handle, const RegKey* key)
{
    if (proc == nullptr || handle < 0)
        return;
    const u64 raw = static_cast<u64>(handle);
    if (raw < core::Process::kWin32RegistryBase ||
        raw >= core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
        return;
    const u64 idx = raw - core::Process::kWin32RegistryBase;
    sync::SpinLockGuard guard(RegHandleLock(proc));
    if (proc->win32_reg_handles[idx].in_use && proc->win32_reg_handles[idx].reg_key == key)
    {
        proc->win32_reg_handles[idx].in_use = false;
        proc->win32_reg_handles[idx].generation = 0;
        proc->win32_reg_handles[idx].reg_key = nullptr;
    }
}

// Resolve a registry handle to its key. Returns nullptr with
// `*fail_status` = STATUS_INVALID_HANDLE for a handle that is not open,
// or STATUS_KEY_DELETED when the key was deleted after the open (the
// slot may since hold another key). `gen_out` receives the handle's
// generation so a mutator can re-check liveness with
// KeyHandleLiveLocked under the g_sidecar_lock hold that applies its
// change. RegHandleLock and g_sidecar_lock are taken one after the
// other, never nested.
const RegKey* SlotForHandle(core::Process* proc, u64 handle, i64* fail_status = nullptr, u32* gen_out = nullptr)
{
    if (fail_status != nullptr)
        *fail_status = kNtStatusInvalidHandle;
    if (handle < core::Process::kWin32RegistryBase ||
        handle >= core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
    {
        return nullptr;
    }
    const u64 idx = handle - core::Process::kWin32RegistryBase;
    const RegKey* key = nullptr;
    u32 gen = 0;
    {
        sync::SpinLockGuard guard(RegHandleLock(proc));
        if (!proc->win32_reg_handles[idx].in_use)
        {
            return nullptr;
        }
        key = static_cast<const RegKey*>(proc->win32_reg_handles[idx].reg_key);
        gen = proc->win32_reg_handles[idx].generation;
    }
    bool live = false;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        live = KeyHandleLiveLocked(key, gen);
    }
    if (!live)
    {
        if (fail_status != nullptr)
            *fail_status = kNtStatusKeyDeleted;
        return nullptr;
    }
    if (gen_out != nullptr)
        *gen_out = gen;
    return key;
}

// ---- Sidecar helpers ----

SidecarValue* SidecarFindLocked(const RegKey* key, const char* name)
{
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 i = 0; i < cap; ++i)
    {
        SidecarValue& sv = SidecarSlotLocked(i);
        if (!sv.in_use)
            continue;
        if (sv.key != key)
            continue;
        if (PathEqualCi(sv.name, name))
            return &sv;
    }
    return nullptr;
}

SidecarValue* SidecarFindFreeLocked()
{
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 i = 0; i < cap; ++i)
    {
        SidecarValue& sv = SidecarSlotLocked(i);
        if (!sv.in_use)
            return &sv;
    }
    return nullptr;
}

u32 SidecarCountOwnedLocked(u64 quota_owner, const char* durable_owner)
{
    if (quota_owner == 0)
        return 0;
    u32 owned = 0;
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 i = 0; i < cap; ++i)
    {
        const SidecarValue& sv = SidecarSlotLocked(i);
        if (sv.in_use &&
            QuotaSlotCountsAgainstCallerLocked(sv.quota_owner, sv.durable_owner, quota_owner, durable_owner))
            ++owned;
    }
    return owned;
}

// Grow the sidecar store by one 32-slot chunk on demand.
// Lock-order rule: KMalloc and KFree run strictly OUTSIDE g_sidecar_lock.
// Returns true if a free slot is now present (either from installing our fresh
// chunk or because a peer grew/freed concurrently), false if the hard cap is
// reached or KMalloc failed.
bool TryGrowSidecarChunkUnlocked()
{
    auto* fresh = static_cast<SidecarChunk*>(duetos::mm::KMalloc(sizeof(SidecarChunk)));
    if (fresh == nullptr)
        return false;
    ZeroRegBytes(fresh, sizeof(SidecarChunk));

    SidecarChunk* to_free = nullptr;
    bool have_room = false;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        if (SidecarFindFreeLocked() != nullptr)
        {
            to_free = fresh;
            have_room = true;
        }
        else if (g_sidecar_chunk_count < kSidecarMaxChunks)
        {
            g_sidecar_chunks[g_sidecar_chunk_count++] = fresh;
            have_room = true;
        }
        else
        {
            to_free = fresh;
            have_room = false;
        }
    }
    if (to_free != nullptr)
        duetos::mm::KFree(to_free);
    return have_room;
}

// ---- Op handlers ----

// Concatenate a parent key's path with a subkey path into `out`, in
// canonical form: no leading or trailing backslash and no run of
// backslashes (an empty path component). Real Windows is forgiving about
// stray separators; match that, and keep every key path that reaches the
// pool canonical so "A\\\\B" cannot create keys "A\\" and "A\\\\B" that
// IsDirectChild never counts as children of "A". Returns false on
// overflow (caller treats as ObjectNameNotFound — a path that overflows
// can't possibly resolve in our small tree).
bool ConcatRegPath(const char* parent_path, const char* sub, char* out, u64 cap)
{
    if (cap == 0)
        return false;
    u64 i = 0;
    const char* const parts[2] = {parent_path, sub};
    for (u32 p = 0; p < 2; ++p)
    {
        const char* part = parts[p];
        if (part == nullptr)
            continue;
        for (; *part != '\0'; ++part)
        {
            const char c = *part;
            // A separator is kept only between two non-empty components:
            // never first, never after another separator. A trailing one is
            // dropped below.
            if (c == '\\' && (i == 0 || out[i - 1] == '\\'))
                continue;
            if (i + 1 >= cap)
                return false;
            out[i++] = c;
        }
        // Component boundary between the parent and the subkey.
        if (p == 0 && i > 0 && out[i - 1] != '\\')
        {
            if (i + 1 >= cap)
                return false;
            out[i++] = '\\';
        }
    }
    if (i > 0 && out[i - 1] == '\\')
        --i;
    out[i] = '\0';
    return true;
}

i64 DoOpen(arch::TrapFrame* frame)
{
    // rsi = parent HKEY — predefined sentinel (kHkey*) OR a
    //       previously-opened kernel handle in the
    //       Process::kWin32RegistryBase range. Both forms walk
    //       the static tree.
    // rdx = user VA of NUL-terminated ASCII subkey path. May be
    //       empty when the caller is reopening the parent.
    // r10 = user VA of u64 slot to receive the kernel handle on
    //       success (left untouched on failure).
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return kNtStatusInvalidParameter;
    }
    const u64 parent = NormalizePredefinedRoot(frame->rsi);
    const u64 path_va = frame->rdx;
    const u64 out_va = frame->r10;
    if (out_va == 0)
    {
        return kNtStatusInvalidParameter;
    }

    char path_buf[256];
    if (!CopyUserAsciiPath(path_va, path_buf, sizeof(path_buf)))
    {
        return kNtStatusInvalidParameter;
    }

    // Resolve `parent` to a (root, path) pair so the rest of the
    // function only deals with the static-tree lookup.
    u64 root_sentinel = 0;
    const char* parent_path = "";
    char concat_buf[256];
    // Explicit set, not a [kHkeyClassesRoot, kHkeyCurrentConfig]
    // range: 0x80000004 (HKEY_PERFORMANCE_DATA) falls inside that
    // range but has no mapping in the static tree, so a range test
    // would wrongly accept it as a valid predefined root.
    if (IsPredefinedRoot(parent))
    {
        // Predefined HKEY: the subkey path (canonicalised the same way
        // DoCreateKey canonicalises it) is the lookup path, root is the
        // sentinel.
        root_sentinel = parent;
        if (!ConcatRegPath("", path_buf, concat_buf, sizeof(concat_buf)))
            return kNtStatusObjectNameNotFound;
        parent_path = concat_buf;
    }
    else if (parent >= core::Process::kWin32RegistryBase &&
             parent < core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
    {
        // Previously-opened kernel handle: synthesise the lookup
        // path by concatenating the parent's static path with the
        // caller's subkey, and lookup against the parent's root
        // sentinel.
        i64 slot_status = kNtStatusInvalidHandle;
        const RegKey* parent_key = SlotForHandle(proc, parent, &slot_status);
        if (parent_key == nullptr)
            return slot_status;
        // Copy the parent's path under the key lock: a concurrent delete
        // rewrites a dynamic slot's path buffer.
        char parent_snapshot[kDynPathMax];
        if (!SnapshotKeyRootPath(parent_key, &root_sentinel, parent_snapshot, sizeof(parent_snapshot)))
            return kNtStatusKeyDeleted;
        if (!ConcatRegPath(parent_snapshot, path_buf, concat_buf, sizeof(concat_buf)))
            return kNtStatusObjectNameNotFound;
        parent_path = concat_buf;
    }
    else
    {
        return kNtStatusInvalidHandle;
    }

    const char* lookup_path = (parent_path[0] != '\0') ? parent_path : path_buf;
    u32 key_gen = 0;
    const RegKey* key = LookupKey(root_sentinel, lookup_path, &key_gen);
    if (key == nullptr)
    {
        return kNtStatusObjectNameNotFound;
    }

    const i64 handle = OpAllocateSlot(proc, key, key_gen);
    if (handle < 0)
    {
        return kNtStatusInvalidParameter; // table full — closest STATUS_*
    }
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(out_va), &handle, sizeof(handle)))
    {
        ReleaseAllocatedSlot(proc, handle, key);
        return kNtStatusInvalidParameter;
    }
    return kNtStatusSuccess;
}

i64 DoClose(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return kNtStatusInvalidParameter;
    }
    const u64 handle = frame->rsi;
    if (!ReleaseHandleForCurrentProcess(handle))
    {
        return kNtStatusInvalidHandle;
    }
    (void)proc;
    return kNtStatusSuccess;
}

i64 DoQueryValue(arch::TrapFrame* frame)
{
    // rsi = handle (kernel reg handle)
    // rdx = user VA of NUL-terminated ASCII value name
    // r10 = user VA of buffer to receive value bytes (may be 0
    //       for size-only query)
    // r8  = byte capacity of the buffer (ignored if r10 == 0)
    // r9  = user VA of u64 [type, size_needed] out slot — type
    //       in low 32, required size in high 32. Always written
    //       on STATUS_SUCCESS or STATUS_BUFFER_TOO_SMALL.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return kNtStatusInvalidParameter;
    }
    const u64 handle = frame->rsi;
    const u64 name_va = frame->rdx;
    const u64 buf_va = frame->r10;
    const u64 buf_cap = frame->r8;
    const u64 out_va = frame->r9;

    i64 slot_status = kNtStatusInvalidHandle;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status);
    if (key == nullptr)
    {
        return slot_status;
    }

    char name_buf[64];
    if (!CopyUserAsciiPath(name_va, name_buf, sizeof(name_buf)))
    {
        return kNtStatusInvalidParameter;
    }

    bool sc_found = false;
    bool sc_tombstone = false;
    u32 sc_type = 0;
    u32 sc_size = 0;
    u8 sc_data[kSidecarDataMax] = {};
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        if (const SidecarValue* sv = SidecarFindLocked(key, name_buf); sv != nullptr)
        {
            sc_found = true;
            sc_tombstone = sv->tombstone;
            sc_type = sv->type;
            sc_size = (sv->size <= kSidecarDataMax) ? sv->size : kSidecarDataMax;
            if (!sc_tombstone && sc_size > 0)
            {
                for (u32 i = 0; i < sc_size; ++i)
                    sc_data[i] = sv->data[i];
            }
        }
    }
    if (sc_found)
    {
        if (sc_tombstone)
            return kNtStatusObjectNameNotFound;
        const u32 want = sc_size;
        if (out_va != 0)
        {
            const u64 packed = (static_cast<u64>(want) << 32) | static_cast<u64>(sc_type);
            if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(out_va), &packed, sizeof(packed)))
            {
                ZeroRegBytes(sc_data, sizeof(sc_data));
                return kNtStatusInvalidParameter;
            }
        }
        if (buf_va == 0)
        {
            ZeroRegBytes(sc_data, sizeof(sc_data));
            return kNtStatusSuccess;
        }
        if (buf_cap < want)
        {
            ZeroRegBytes(sc_data, sizeof(sc_data));
            return kNtStatusBufferTooSmall;
        }
        const bool copied = (want == 0) || duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va), sc_data, want);
        ZeroRegBytes(sc_data, sizeof(sc_data));
        if (!copied)
            return kNtStatusInvalidParameter;
        return kNtStatusSuccess;
    }

    for (u32 i = 0; i < key->value_count; ++i)
    {
        const RegValue& v = key->values[i];
        if (!PathEqualCi(v.name, name_buf))
        {
            continue;
        }
        const u32 want = v.size;

        if (out_va != 0)
        {
            const u64 packed = (static_cast<u64>(want) << 32) | static_cast<u64>(v.type);
            if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(out_va), &packed, sizeof(packed)))
            {
                return kNtStatusInvalidParameter;
            }
        }

        if (buf_va == 0)
        {
            return kNtStatusSuccess; // size-only query
        }
        if (buf_cap < want)
        {
            return kNtStatusBufferTooSmall;
        }
        if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va), v.data, want))
        {
            return kNtStatusInvalidParameter;
        }
        return kNtStatusSuccess;
    }
    return kNtStatusObjectNameNotFound;
}

i64 DoSetValue(arch::TrapFrame* frame)
{
    // rsi = handle (must be a previously-opened key)
    // rdx = user VA of NUL-terminated value name
    // r10 = user VA of value data (may be 0 iff size == 0)
    // r8  = data size in bytes
    // r9  = REG_* type
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    // Subsystem isolation: registry mutation is a kernel-state
    // change. Cap-gate on kCapFsWrite — same gate that protects
    // FAT32 writes — so a sandboxed PE can't alter the shared
    // kernel-side hive without explicit clearance. See
    // wiki/kernel/Subsystem-Isolation.md.
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return static_cast<i64>(static_cast<u32>(0xC0000022)); // STATUS_ACCESS_DENIED
    }
    const u64 handle = frame->rsi;
    const u64 name_va = frame->rdx;
    const u64 data_va = frame->r10;
    const u64 size = frame->r8;
    const u32 type = static_cast<u32>(frame->r9);

    i64 slot_status = kNtStatusInvalidHandle;
    u32 key_gen = 0;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status, &key_gen);
    if (key == nullptr)
        return slot_status;
    if (size > kSidecarDataMax)
        return kNtStatusInsufficientResources;

    char name_buf[kSidecarNameMax];
    if (!CopyUserAsciiPath(name_va, name_buf, sizeof(name_buf)))
        return kNtStatusInvalidParameter;

    // Stage user payload BEFORE acquiring g_sidecar_lock so a CopyFromUser fault
    // neither holds a spinlock nor corrupts an existing sidecar entry.
    u8 staged[kSidecarDataMax] = {};
    if (size > 0)
    {
        if (data_va == 0 || !duetos::mm::CopyFromUser(staged, reinterpret_cast<const void*>(data_va), size))
        {
            ZeroRegBytes(staged, sizeof(staged));
            return kNtStatusInvalidParameter;
        }
    }

    const u64 quota_owner = RegistryQuotaOwner(proc);
    char durable_owner[kDurableOwnerMax] = {};
    RegistryDurableOwner(proc, durable_owner);
    u64 event_root = 0u;
    char event_path[kDynPathMax] = {};
    bool have_event_key = false;
    bool committed = false;
    bool over_quota = false;
    for (;;)
    {
        bool need_grow = false;
        {
            sync::SpinLockGuard guard(g_sidecar_lock);
            // Re-check under the lock that applies the write: a delete since
            // SlotForHandle (or during a KMalloc chunk growth) must not leave a
            // value attached to a freed slot.
            if (!KeyHandleLiveLocked(key, key_gen))
            {
                ZeroRegBytes(staged, sizeof(staged));
                return kNtStatusKeyDeleted;
            }
            SidecarValue* sv = SidecarFindLocked(key, name_buf);
            if (sv == nullptr)
            {
                if (quota_owner != 0 && SidecarCountOwnedLocked(quota_owner, durable_owner) >= kSidecarValuesPerProcess)
                {
                    over_quota = true;
                    break;
                }
                sv = SidecarFindFreeLocked();
                if (sv == nullptr)
                {
                    if (g_sidecar_chunk_count < kSidecarMaxChunks)
                    {
                        need_grow = true;
                    }
                    else
                    {
                        break;
                    }
                }
                else
                {
                    u32 i = 0;
                    for (; i + 1 < kSidecarNameMax && name_buf[i] != '\0'; ++i)
                        sv->name[i] = name_buf[i];
                    sv->name[i] = '\0';
                    sv->key = key;
                    sv->quota_owner = quota_owner;
                    CopyDurableOwnerTag(sv->durable_owner, durable_owner);
                    sv->in_use = true;
                }
            }
            if (!need_grow)
            {
                sv->tombstone = false;
                sv->type = type;
                sv->size = static_cast<u32>(size);
                for (u32 i = 0; i < size; ++i)
                    sv->data[i] = staged[i];
                ZeroRegBytes(sv->data + size, kSidecarDataMax - size);
                have_event_key = SnapshotKeyRootPathLocked(key, &event_root, event_path, sizeof(event_path));
                committed = true;
                break;
            }
        }
        if (!TryGrowSidecarChunkUnlocked())
            break;
    }
    ZeroRegBytes(staged, sizeof(staged));
    if (!committed)
    {
        if (over_quota)
            KLOG_DEBUG("subsystems/win32/registry", "per-process sidecar value quota reached");
        return kNtStatusInsufficientResources;
    }
    TouchKeyLastWrite(key);
    RegistryHiveChanged();
    if (have_event_key)
        NotifyWatches(event_root, event_path, kRegNotifyChangeLastSet);
    return kNtStatusSuccess;
}

i64 DoDeleteValue(arch::TrapFrame* frame)
{
    // rsi = handle, rdx = user VA of value name.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    // Subsystem isolation: same cap gate as DoSetValue (registry
    // mutation requires kCapFsWrite).
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return static_cast<i64>(static_cast<u32>(0xC0000022));
    }
    const u64 handle = frame->rsi;
    const u64 name_va = frame->rdx;
    i64 slot_status = kNtStatusInvalidHandle;
    u32 key_gen = 0;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status, &key_gen);
    if (key == nullptr)
        return slot_status;
    char name_buf[kSidecarNameMax];
    if (!CopyUserAsciiPath(name_va, name_buf, sizeof(name_buf)))
        return kNtStatusInvalidParameter;

    bool shadows_static = false;
    for (u32 i = 0; i < key->value_count; ++i)
    {
        if (PathEqualCi(key->values[i].name, name_buf))
        {
            shadows_static = true;
            break;
        }
    }

    const u64 quota_owner = RegistryQuotaOwner(proc);
    char durable_owner[kDurableOwnerMax] = {};
    RegistryDurableOwner(proc, durable_owner);
    bool mutated = false;
    bool exhausted = false;
    bool over_quota = false;
    u64 event_root = 0u;
    char event_path[kDynPathMax] = {};
    bool have_event_key = false;
    for (;;)
    {
        bool need_grow = false;
        {
            sync::SpinLockGuard guard(g_sidecar_lock);
            if (!KeyHandleLiveLocked(key, key_gen))
                return kNtStatusKeyDeleted;
            SidecarValue* sv = SidecarFindLocked(key, name_buf);
            if (sv != nullptr)
            {
                if (shadows_static)
                {
                    sv->tombstone = true;
                    sv->type = 0;
                    sv->size = 0;
                    ZeroRegBytes(sv->data, kSidecarDataMax);
                }
                else
                {
                    ClearSidecarSlotLocked(*sv);
                }
                mutated = true;
            }
            else if (shadows_static)
            {
                if (quota_owner != 0 && SidecarCountOwnedLocked(quota_owner, durable_owner) >= kSidecarValuesPerProcess)
                {
                    over_quota = true;
                    exhausted = true;
                    break;
                }
                SidecarValue* tomb = SidecarFindFreeLocked();
                if (tomb == nullptr)
                {
                    if (g_sidecar_chunk_count < kSidecarMaxChunks)
                    {
                        need_grow = true;
                    }
                    else
                    {
                        exhausted = true;
                        break;
                    }
                }
                else
                {
                    u32 i = 0;
                    for (; i + 1 < kSidecarNameMax && name_buf[i] != '\0'; ++i)
                        tomb->name[i] = name_buf[i];
                    tomb->name[i] = '\0';
                    tomb->key = key;
                    tomb->quota_owner = quota_owner;
                    CopyDurableOwnerTag(tomb->durable_owner, durable_owner);
                    tomb->in_use = true;
                    tomb->tombstone = true;
                    tomb->type = 0;
                    tomb->size = 0;
                    ZeroRegBytes(tomb->data, kSidecarDataMax);
                    mutated = true;
                }
            }
            if (!need_grow)
            {
                if (mutated)
                    have_event_key = SnapshotKeyRootPathLocked(key, &event_root, event_path, sizeof(event_path));
                break;
            }
        }
        if (!TryGrowSidecarChunkUnlocked())
        {
            exhausted = true;
            break;
        }
    }
    if (exhausted)
    {
        if (over_quota)
            KLOG_DEBUG("subsystems/win32/registry", "per-process sidecar value quota reached");
        return kNtStatusInsufficientResources;
    }
    if (mutated)
    {
        TouchKeyLastWrite(key);
        RegistryHiveChanged();
        if (have_event_key)
            NotifyWatches(event_root, event_path, kRegNotifyChangeLastSet);
        return kNtStatusSuccess;
    }
    return kNtStatusObjectNameNotFound;
}

// NtFlushKey / RegFlushKey: rsi = open registry handle or predefined
// HKEY. Changes are saved some seconds later, so a flush runs the (throttled)
// save now and reports whether the disk copy matches the live registry; a save
// that failed earlier is retried here. The save writes
// REGISTRY.HIV / REGISTRY.TMP on the root volume, so it carries the same
// kCapFsWrite gate as every other path into RegistryHiveSave (subsystem
// isolation rule 1); the handle is validated first so a bad handle reports
// STATUS_INVALID_HANDLE / STATUS_KEY_DELETED whatever the caller's caps.
i64 DoFlushKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    const u64 key_arg = NormalizePredefinedRoot(frame->rsi);
    if (!IsPredefinedRoot(key_arg))
    {
        i64 slot_status = kNtStatusInvalidHandle;
        if (SlotForHandle(proc, key_arg, &slot_status) == nullptr)
            return slot_status;
    }
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return kNtStatusAccessDenied;
    }
    // Success only for a durable save. With neither FAT32 volume 0 nor a
    // DuetFS system volume the registry is volatile this boot, and the flush
    // fails rather than claiming durability (owner decision OD-15).
    const HiveSaveResult saved = RegistryHiveSave();
    if (HiveFlushReportsSuccess(saved))
        return kNtStatusSuccess;
    if (saved == HiveSaveResult::NoVolume)
        KLOG_DEBUG("subsystems/win32/registry", "flush: no hive store; registry is volatile this boot");
    return kNtStatusRegistryIoFailed;
}

// True iff a sidecar entry for (`key`, `name`) shadows the static value
// of that name: a tombstone hides it, and a live override replaces it
// (the override is reported from the sidecar walk, so the static row must
// not be reported as well). Caller holds `g_sidecar_lock`.
bool StaticValueShadowedLocked(const RegKey* key, const char* name)
{
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 i = 0; i < cap; ++i)
    {
        const SidecarValue& sv = SidecarSlotLocked(i);
        if (!sv.in_use || sv.key != key)
            continue;
        if (PathEqualCi(sv.name, name))
            return true;
    }
    return false;
}

// Walk the values of an opened key and return the one at
// `index`. Static values come first (skipping any whose name
// has a sidecar tombstone or override), then live sidecar entries
// with matching RegKey (skipping tombstones themselves), so an
// overridden static value is listed once, with its override's data. Out shape (32-byte
// header + name body):
//   [0..4)   index (u32)
//   [4..8)   type  (u32, REG_*)
//   [8..12)  data_size (u32, bytes)
//   [12..16) name_chars (u32, ASCII char count, no NUL)
//   [16..32) reserved (zero)
//   [32..)   name body (ASCII, NUL-terminated, fits buf_cap)
i64 DoEnumerateValue(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    const u64 handle = frame->rsi;
    const u32 index = static_cast<u32>(frame->rdx);
    const u64 buf_va = frame->r10;
    const u64 buf_cap = frame->r8;
    i64 slot_status = kNtStatusInvalidHandle;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status);
    if (key == nullptr)
        return slot_status;
    if (buf_va == 0 || buf_cap < 32)
        return kNtStatusInvalidParameter;

    bool found = false;
    u32 hit_type = 0;
    u32 hit_size = 0;
    u32 name_chars = 0;
    char hit_name[kSidecarNameMax] = {};
    // Walk the unified list under a single g_sidecar_lock hold so tombstone checks
    // and sidecar rows observe one consistent state, then CopyToUser after unlock.
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        u32 visible = 0;
        for (u32 i = 0; i < key->value_count; ++i)
        {
            const RegValue& v = key->values[i];
            if (StaticValueShadowedLocked(key, v.name))
                continue;
            if (visible == index)
            {
                while (v.name[name_chars] != '\0' && name_chars + 1 < kSidecarNameMax)
                {
                    hit_name[name_chars] = v.name[name_chars];
                    ++name_chars;
                }
                hit_name[name_chars] = '\0';
                hit_type = v.type;
                hit_size = v.size;
                found = true;
                break;
            }
            ++visible;
        }
        if (!found)
        {
            const u32 cap = SidecarAllocatedSlotsLocked();
            for (u32 i = 0; i < cap; ++i)
            {
                const SidecarValue& sv = SidecarSlotLocked(i);
                if (!sv.in_use || sv.key != key)
                    continue;
                if (sv.tombstone)
                    continue;
                if (visible == index)
                {
                    while (sv.name[name_chars] != '\0' && name_chars + 1 < kSidecarNameMax)
                    {
                        hit_name[name_chars] = sv.name[name_chars];
                        ++name_chars;
                    }
                    hit_name[name_chars] = '\0';
                    hit_type = sv.type;
                    hit_size = sv.size;
                    found = true;
                    break;
                }
                ++visible;
            }
        }
    }
    if (!found)
        return static_cast<i64>(static_cast<u32>(0x8000001A)); // STATUS_NO_MORE_ENTRIES
    const u64 hdr = 32;
    if (buf_cap < hdr + name_chars + 1)
        return kNtStatusBufferTooSmall;
    u64 packed[4] = {0, 0, 0, 0};
    packed[0] = (static_cast<u64>(hit_type) << 32) | static_cast<u64>(index);
    packed[1] = (static_cast<u64>(name_chars) << 32) | static_cast<u64>(hit_size);
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va), packed, sizeof(packed)))
        return kNtStatusInvalidParameter;
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va + hdr), hit_name, name_chars + 1))
        return kNtStatusInvalidParameter;
    return kNtStatusSuccess;
}

// Stamp the parent of (`root`, `path`) -- the key one '\' component up,
// when it exists as a static or dynamic key. Caller must NOT hold
// g_sidecar_lock.
void TouchParentLastWrite(u64 root, const char* path)
{
    char parent[kDynPathMax];
    u32 last_sep = 0;
    bool have_sep = false;
    for (u32 n = 0; path[n] != '\0' && n + 1 < kDynPathMax; ++n)
    {
        parent[n] = path[n];
        if (path[n] == '\\')
        {
            last_sep = n;
            have_sep = true;
        }
    }
    if (!have_sep)
        return; // a root-level key's parent is the predefined HKEY itself
    parent[last_sep] = '\0';
    const u64 now = time::RealtimeFiletime();
    sync::SpinLockGuard guard(g_sidecar_lock);
    const RegKey* key = LookupStaticKey(root, parent);
    if (key == nullptr)
        key = LookupDynKeyLocked(root, parent);
    const u32 idx = KeyMetaIndexLocked(key);
    if (idx < kKeyMetaCount)
        g_key_meta[idx].last_write = now;
}

bool IsDirectChild(const char* parent_path, const char* candidate, const char** child_offset);
i64 DoQueryKey(arch::TrapFrame* frame);

// SYS_REGISTRY op 13 (kOpQueryKeyInfoEx): NtQueryKey(KeyFullInformation)
// plus the metadata kOpQueryKey cannot carry.
//   rsi = handle, rdx = user buffer, r10 = capacity (>= kQueryKeyExBytes)
// Out layout (128 bytes, little-endian):
//   [0..40)   the five kOpQueryKey counters (u64 each)
//   [40..48)  last-write FILETIME
//   [48..52)  class length in chars (no NUL)
//   [52..56)  longest class length among direct subkeys
//   [56..64)  reserved, zero
//   [64..128) class string, ASCII, NUL-terminated
constexpr u64 kQueryKeyExBytes = 128;
static_assert(kQueryKeyExBytes == 64 + kRegClassMax, "QueryKeyEx layout");

i64 DoQueryKeyInfoEx(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    i64 slot_status = kNtStatusInvalidHandle;
    const RegKey* key = SlotForHandle(proc, frame->rsi, &slot_status);
    if (key == nullptr)
        return slot_status;
    const u64 buf_va = frame->rdx;
    if (buf_va == 0 || frame->r10 < kQueryKeyExBytes)
        return kNtStatusInvalidParameter;
    // Counters through the existing op (same snapshot rules) into the
    // head of the caller's buffer.
    arch::TrapFrame sub = *frame;
    sub.r10 = 40;
    const i64 counters = DoQueryKey(&sub);
    if (counters != kNtStatusSuccess)
        return counters;
    u8 tail[kQueryKeyExBytes - 40] = {};
    u64 last_write = 0;
    u32 class_len = 0;
    u32 max_child_class = 0;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        const u32 idx = KeyMetaIndexLocked(key);
        last_write = EffectiveLastWriteLocked(idx);
        if (idx < kKeyMetaCount)
        {
            class_len = g_key_meta[idx].class_len;
            for (u32 i = 0; i < class_len; ++i)
                tail[24 + i] = static_cast<u8>(g_key_meta[idx].cls[i]);
        }
        for (u32 i = 0; i < kDynKeyCap; ++i)
        {
            const char* child = nullptr;
            if (!g_dyn_keys[i].in_use || g_dyn_keys[i].key.root != key->root ||
                !IsDirectChild(key->path, g_dyn_keys[i].path_buf, &child))
                continue;
            const u32 len = g_key_meta[kRegKeyCount + i].class_len;
            if (len > max_child_class)
                max_child_class = len;
        }
    }
    for (u32 b = 0; b < 8; ++b)
        tail[b] = static_cast<u8>(last_write >> (8 * b));
    for (u32 b = 0; b < 4; ++b)
    {
        tail[8 + b] = static_cast<u8>(class_len >> (8 * b));
        tail[12 + b] = static_cast<u8>(max_child_class >> (8 * b));
    }
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va + 40), tail, sizeof(tail)))
        return kNtStatusInvalidParameter;
    return kNtStatusSuccess;
}

// SYS_REGISTRY op 14 (kOpSetKeyClass): record the Win32 class string of a
// key created this boot (RegCreateKeyEx lpClass).
//   rsi = handle, rdx = user ASCII class string (NUL-terminated, fewer
//         than kRegClassMax bytes; empty clears it)
// Requires kCapFsWrite. Static keys carry no class and refuse with
// STATUS_ACCESS_DENIED.
i64 DoSetKeyClass(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return static_cast<i64>(static_cast<u32>(0xC0000022));
    }
    i64 slot_status = kNtStatusInvalidHandle;
    u32 key_gen = 0;
    const RegKey* key = SlotForHandle(proc, frame->rsi, &slot_status, &key_gen);
    if (key == nullptr)
        return slot_status;
    char cls[kRegClassMax] = {};
    if (frame->rdx == 0 ||
        !duetos::mm::CopyUserCString(cls, sizeof(cls), reinterpret_cast<const void*>(frame->rdx)).ok())
        return kNtStatusInvalidParameter;
    u32 len = 0;
    while (len < kRegClassMax && cls[len] != '\0')
        ++len;
    sync::SpinLockGuard guard(g_sidecar_lock);
    if (!KeyHandleLiveLocked(key, key_gen))
        return kNtStatusKeyDeleted;
    const u32 idx = KeyMetaIndexLocked(key);
    if (idx < kRegKeyCount || idx >= kKeyMetaCount)
        return static_cast<i64>(static_cast<u32>(0xC0000022)); // static key: no class storage
    for (u32 i = 0; i < kRegClassMax; ++i)
        g_key_meta[idx].cls[i] = (i < len) ? cls[i] : '\0';
    g_key_meta[idx].class_len = len;
    return kNtStatusSuccess;
}

// True iff `candidate` is a direct child path of `parent_path`
// (one path component below). Out parameter `child_offset`
// points at the start of the child component within `candidate`
// when the function returns true.
bool IsDirectChild(const char* parent_path, const char* candidate, const char** child_offset)
{
    // Compare parent_path against candidate's prefix, case-insensitive.
    u64 i = 0;
    while (parent_path[i] != '\0')
    {
        if (AsciiToLower(parent_path[i]) != AsciiToLower(candidate[i]))
            return false;
        ++i;
    }
    // Parent must be followed by '\\' on candidate, then a non-empty
    // single-component remainder (no further '\\').
    if (candidate[i] != '\\')
        return false;
    const char* rest = candidate + i + 1;
    if (rest[0] == '\0')
        return false;
    for (u64 j = 0; rest[j] != '\0'; ++j)
    {
        if (rest[j] == '\\')
            return false;
    }
    *child_offset = rest;
    return true;
}

// Count children of `key` across static + live dynamic keys.
// Caller holds g_sidecar_lock.
u32 CountSubkeysLocked(const RegKey* key)
{
    u32 n = 0;
    for (u64 i = 0; i < kRegKeyCount; ++i)
    {
        if (kRegKeys[i].root != key->root)
            continue;
        const char* unused = nullptr;
        if (IsDirectChild(key->path, kRegKeys[i].path, &unused))
            ++n;
    }
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (!g_dyn_keys[i].in_use || g_dyn_keys[i].key.root != key->root)
            continue;
        const char* unused = nullptr;
        if (IsDirectChild(key->path, g_dyn_keys[i].path_buf, &unused))
            ++n;
    }
    return n;
}

u32 CountSubkeys(const RegKey* key)
{
    sync::SpinLockGuard guard(g_sidecar_lock);
    return CountSubkeysLocked(key);
}

u32 StrLenAscii(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

// Longest direct-child name (chars) under `key` across static + dynamic keys.
// Caller holds g_sidecar_lock.
u32 MaxSubkeyNameCharsLocked(const RegKey* key)
{
    u32 best = 0;
    for (u64 i = 0; i < kRegKeyCount; ++i)
    {
        if (kRegKeys[i].root != key->root)
            continue;
        const char* child = nullptr;
        if (!IsDirectChild(key->path, kRegKeys[i].path, &child))
            continue;
        const u32 len = StrLenAscii(child);
        if (len > best)
            best = len;
    }
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (!g_dyn_keys[i].in_use || g_dyn_keys[i].key.root != key->root)
            continue;
        const char* child = nullptr;
        if (!IsDirectChild(key->path, g_dyn_keys[i].path_buf, &child))
            continue;
        const u32 len = StrLenAscii(child);
        if (len > best)
            best = len;
    }
    return best;
}

u32 MaxSubkeyNameChars(const RegKey* key)
{
    sync::SpinLockGuard guard(g_sidecar_lock);
    return MaxSubkeyNameCharsLocked(key);
}

// Longest value-name + value-data lengths across both the static
// table and any matching sidecar entries. Caller holds g_sidecar_lock.
void MaxValueLensLocked(const RegKey* key, u32* max_name_chars, u32* max_data_bytes)
{
    u32 best_name = 0;
    u32 best_data = 0;
    for (u32 i = 0; i < key->value_count; ++i)
    {
        if (StaticValueShadowedLocked(key, key->values[i].name))
            continue;
        const u32 nl = StrLenAscii(key->values[i].name);
        if (nl > best_name)
            best_name = nl;
        if (key->values[i].size > best_data)
            best_data = key->values[i].size;
    }
    const u32 cap = SidecarAllocatedSlotsLocked();
    for (u32 i = 0; i < cap; ++i)
    {
        const SidecarValue& sv = SidecarSlotLocked(i);
        if (!sv.in_use || sv.key != key)
            continue;
        if (sv.tombstone)
            continue;
        const u32 nl = StrLenAscii(sv.name);
        if (nl > best_name)
            best_name = nl;
        if (sv.size > best_data)
            best_data = sv.size;
    }
    *max_name_chars = best_name;
    *max_data_bytes = best_data;
}

void MaxValueLens(const RegKey* key, u32* max_name_chars, u32* max_data_bytes)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_sidecar_lock);
    MaxValueLensLocked(key, max_name_chars, max_data_bytes);
    sync::SpinLockRelease(g_sidecar_lock, flags);
}

// Report subkey_count + value_count + max-name / max-value
// lengths. Output layout (40 bytes when buf_cap permits, else
// truncated to 16 for backwards-compatibility):
//
//   [0..8)   subkey_count (u64) — direct children in static tree
//   [8..16)  value_count  (u64) — static + matching sideca
//   [16..24) max_subkey_name_chars (u64)
//   [24..32) max_value_name_chars  (u64) — across static + sideca
//   [32..40) max_value_data_bytes  (u64) — across static + sideca
//
// User-side ntdll thunk maps these onto KEY_FULL_INFORMATION's
// SubKeys / Values / MaxNameLen / MaxValueNameLen / MaxValueDataLen.
i64 DoQueryKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    const u64 handle = frame->rsi;
    const u64 buf_va = frame->rdx;
    const u64 buf_cap = frame->r10;
    i64 slot_status = kNtStatusInvalidHandle;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status);
    if (key == nullptr)
        return slot_status;
    if (buf_va == 0 || buf_cap < 16)
        return kNtStatusInvalidParameter;
    // Snapshot visible counts + max lengths under one lock hold.
    u32 sidecar_count = 0;
    u32 visible_static = 0;
    u32 max_value_name_chars = 0;
    u32 max_value_data_bytes = 0;
    u32 subkey_count = 0;
    u32 max_subkey_chars = 0;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        subkey_count = CountSubkeysLocked(key);
        max_subkey_chars = MaxSubkeyNameCharsLocked(key);
        // Same visibility rule as DoEnumerateValue: a static value counts
        // unless a sidecar entry shadows it; every non-tombstone sidecar
        // entry counts once.
        for (u32 i = 0; i < key->value_count; ++i)
        {
            if (!StaticValueShadowedLocked(key, key->values[i].name))
                ++visible_static;
        }
        const u32 cap = SidecarAllocatedSlotsLocked();
        for (u32 i = 0; i < cap; ++i)
        {
            const SidecarValue& sv = SidecarSlotLocked(i);
            if (sv.in_use && sv.key == key && !sv.tombstone)
                ++sidecar_count;
        }
        MaxValueLensLocked(key, &max_value_name_chars, &max_value_data_bytes);
    }

    u64 packed[5];
    packed[0] = static_cast<u64>(subkey_count);
    packed[1] = static_cast<u64>(visible_static + sidecar_count);
    packed[2] = static_cast<u64>(max_subkey_chars);
    packed[3] = static_cast<u64>(max_value_name_chars);
    packed[4] = static_cast<u64>(max_value_data_bytes);

    const u64 to_copy = (buf_cap >= sizeof(packed)) ? sizeof(packed) : 16;
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va), packed, to_copy))
        return kNtStatusInvalidParameter;
    return kNtStatusSuccess;
}

// Walk direct children of an opened key. Out shape mirrors
// kOpEnumerateValue's 32-byte header + name body so the user-side
// thunk can use the same staging-buffer pattern:
//
//   [0..4)   index (u32)
//   [4..8)   reserved (u32, zero)
//   [8..16)  last-write FILETIME of the child key (u64)
//   [16..20) name_chars (u32, ASCII char count, no NUL)
//   [20..24) class_chars (u32; 0 = no class, or class did not fit)
//   [24..32) reserved (zero)
//   [32..)   ASCII name body, NUL-terminated, then (when class_chars
//            != 0) the ASCII class body, NUL-terminated
//
// Returns STATUS_NO_MORE_ENTRIES (0x8000001A) when `index` is past
// the children count so a caller's enumeration loop terminates
// cleanly.
i64 DoEnumerateKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    const u64 handle = frame->rsi;
    const u32 index = static_cast<u32>(frame->rdx);
    const u64 buf_va = frame->r10;
    const u64 buf_cap = frame->r8;
    i64 slot_status = kNtStatusInvalidHandle;
    const RegKey* key = SlotForHandle(proc, handle, &slot_status);
    if (key == nullptr)
        return slot_status;
    if (buf_va == 0 || buf_cap < 32)
        return kNtStatusInvalidParameter;

    bool found = false;
    u32 name_chars = 0;
    char hit_name[kDynPathMax] = {};
    const RegKey* hit_key = nullptr;
    u64 hit_last_write = 0;
    u32 hit_class_len = 0;
    char hit_class[kRegClassMax] = {};
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        u32 hits = 0;
        for (u64 i = 0; i < kRegKeyCount; ++i)
        {
            if (kRegKeys[i].root != key->root)
                continue;
            const char* child_name = nullptr;
            if (!IsDirectChild(key->path, kRegKeys[i].path, &child_name))
                continue;
            if (hits == index)
            {
                while (child_name[name_chars] != '\0' && name_chars + 1 < kDynPathMax)
                {
                    hit_name[name_chars] = child_name[name_chars];
                    ++name_chars;
                }
                hit_name[name_chars] = '\0';
                hit_key = &kRegKeys[i];
                found = true;
                break;
            }
            ++hits;
        }
        if (!found)
        {
            for (u32 i = 0; i < kDynKeyCap; ++i)
            {
                if (!g_dyn_keys[i].in_use || g_dyn_keys[i].key.root != key->root)
                    continue;
                const char* child_name = nullptr;
                if (!IsDirectChild(key->path, g_dyn_keys[i].path_buf, &child_name))
                    continue;
                if (hits == index)
                {
                    while (child_name[name_chars] != '\0' && name_chars + 1 < kDynPathMax)
                    {
                        hit_name[name_chars] = child_name[name_chars];
                        ++name_chars;
                    }
                    hit_name[name_chars] = '\0';
                    hit_key = &g_dyn_keys[i].key;
                    found = true;
                    break;
                }
                ++hits;
            }
        }
        if (found)
        {
            const u32 idx = KeyMetaIndexLocked(hit_key);
            hit_last_write = EffectiveLastWriteLocked(idx);
            if (idx < kKeyMetaCount)
            {
                hit_class_len = g_key_meta[idx].class_len;
                for (u32 c = 0; c < hit_class_len; ++c)
                    hit_class[c] = g_key_meta[idx].cls[c];
            }
        }
    }
    if (!found)
        return static_cast<i64>(static_cast<u32>(0x8000001A));
    const u64 hdr = 32;
    if (buf_cap < hdr + name_chars + 1)
        return kNtStatusBufferTooSmall;
    // The class body follows the name's NUL only when it fits; a caller
    // with a short buffer still gets the name (class_chars then reads 0).
    const bool class_fits = hit_class_len != 0 && buf_cap >= hdr + name_chars + 1 + hit_class_len + 1;
    u64 packed[4] = {0, 0, 0, 0};
    packed[0] = static_cast<u64>(index);
    packed[1] = hit_last_write;
    // [16..20) name_chars (what every consumer reads), [20..24) class_chars.
    packed[2] = static_cast<u64>(name_chars) | (static_cast<u64>(class_fits ? hit_class_len : 0) << 32);
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va), packed, sizeof(packed)))
        return kNtStatusInvalidParameter;
    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va + hdr), hit_name, name_chars + 1))
        return kNtStatusInvalidParameter;
    if (class_fits &&
        !duetos::mm::CopyToUser(reinterpret_cast<void*>(buf_va + hdr + name_chars + 1), hit_class, hit_class_len + 1))
        return kNtStatusInvalidParameter;
    return kNtStatusSuccess;
}

// Undo the slots a CreateDynKeyLocked call claimed, deepest first, after
// its handle could not be handed out. The lock was dropped in between
// (OpAllocateSlot takes RegHandleLock, which never nests with
// g_sidecar_lock), so another thread may have touched the new keys: a slot
// already freed or reused (generation moved on) is skipped, and a key that
// gained a subkey or a value is kept, because it is now someone else's
// data. Returns true iff any claimed key was kept, in which case the
// caller still owes the change notification (it re-saves the hive either
// way). Caller holds g_sidecar_lock.
bool RollbackCreatedKeysLocked(const DynCreateResult& created)
{
    bool kept = false;
    for (u32 k = created.count; k-- > 0;)
    {
        const u32 s = created.slots[k];
        if (!g_dyn_keys[s].in_use || g_dyn_keys[s].generation != created.gens[k])
            continue;
        const RegKey* key = &g_dyn_keys[s].key;
        bool has_values = false;
        const u32 cap = SidecarAllocatedSlotsLocked();
        for (u32 v = 0; v < cap && !has_values; ++v)
        {
            const SidecarValue& sv = SidecarSlotLocked(v);
            has_values = sv.in_use && sv.key == key;
        }
        if (has_values || CountSubkeysLocked(key) != 0)
        {
            kept = true;
            continue;
        }
        FreeDynSlotLocked(s);
    }
    return kept;
}

// Create-or-open a mutable key in the kernel registry.
//   rsi = parent HKEY (predefined sentinel or open kernel reg handle)
//   rdx = user VA of NUL-terminated ASCII subkey path
//   r10 = user VA of u64 out_handle
//   r8  = optional user VA of u32 disposition (1=created, 2=opened; may be 0)
i64 DoCreateKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return static_cast<i64>(static_cast<u32>(0xC0000022));
    }
    const u64 parent = NormalizePredefinedRoot(frame->rsi);
    const u64 path_va = frame->rdx;
    const u64 out_va = frame->r10;
    const u64 disp_va = frame->r8;
    if (out_va == 0)
        return kNtStatusInvalidParameter;

    char path_buf[256];
    if (!CopyUserAsciiPath(path_va, path_buf, sizeof(path_buf)))
        return kNtStatusInvalidParameter;

    u64 root_sentinel = 0;
    char full_buf[256];
    const char* full_path = path_buf;
    const RegKey* parent_key = nullptr;
    u32 parent_gen = 0;
    if (IsPredefinedRoot(parent))
    {
        root_sentinel = parent;
        if (!ConcatRegPath("", path_buf, full_buf, sizeof(full_buf)))
            return kNtStatusInvalidParameter;
        full_path = full_buf;
    }
    else if (parent >= core::Process::kWin32RegistryBase &&
             parent < core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
    {
        i64 slot_status = kNtStatusInvalidHandle;
        parent_key = SlotForHandle(proc, parent, &slot_status, &parent_gen);
        if (parent_key == nullptr)
            return slot_status;
        char parent_snapshot[kDynPathMax];
        if (!SnapshotKeyRootPath(parent_key, &root_sentinel, parent_snapshot, sizeof(parent_snapshot)))
            return kNtStatusKeyDeleted;
        if (!ConcatRegPath(parent_snapshot, path_buf, full_buf, sizeof(full_buf)))
            return kNtStatusInvalidParameter;
        full_path = full_buf;
    }
    else
    {
        return kNtStatusInvalidHandle;
    }
    if (full_path[0] == '\0')
        return kNtStatusInvalidParameter;

    const u64 quota_owner = RegistryQuotaOwner(proc);
    char durable_owner[kDurableOwnerMax] = {};
    RegistryDurableOwner(proc, durable_owner);
    DynCreateResult created{};
    u32 key_gen = 0;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        // A parent deleted since SlotForHandle must not get a child.
        if (parent_key != nullptr && !KeyHandleLiveLocked(parent_key, parent_gen))
            return kNtStatusKeyDeleted;
        CreateDynKeyLocked(root_sentinel, full_path, quota_owner, durable_owner, &created);
        key_gen = KeyGenerationLocked(created.key);
    }
    const RegKey* key = created.key;
    if (key == nullptr)
    {
        // ConcatRegPath already produced a canonical, non-empty path, so
        // BadPath here means "longer than kDynPathMax"; it, a full pool and
        // an exhausted quota all report STATUS_INSUFFICIENT_RESOURCES
        // (advapi32 maps it to ERROR_NOT_ENOUGH_MEMORY).
        if (created.status == DynCreateStatus::OverQuota)
            KLOG_ONCE_WARN("subsystems/win32/registry", "per-process dynamic key quota reached");
        return kNtStatusInsufficientResources;
    }
    const bool created_new = created.count != 0;

    // From here a failure must not leave the keys this call claimed in the
    // pool: they would hold global (and, after the next save, persisted)
    // slots for a create that reported failure.
    i64 fail_status = kNtStatusSuccess;
    const i64 handle = OpAllocateSlot(proc, key, key_gen);
    if (handle < 0)
    {
        fail_status = kNtStatusInsufficientResources;
    }
    else if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(out_va), &handle, sizeof(handle)))
    {
        ReleaseAllocatedSlot(proc, handle, key);
        fail_status = kNtStatusInvalidParameter;
    }
    if (fail_status != kNtStatusSuccess)
    {
        if (!created_new)
            return fail_status;
        bool kept = false;
        {
            sync::SpinLockGuard guard(g_sidecar_lock);
            kept = RollbackCreatedKeysLocked(created);
        }
        // Re-save whether the claimed keys were kept or freed: a save by
        // another thread while they sat in the pool (any create / set /
        // delete in the window) may already have persisted them, so the
        // hive cannot be assumed unchanged and is rewritten from the pool
        // as it now stands.
        RegistryHiveChanged();
        if (kept)
        {
            // Another thread built on a key this call created; it stays,
            // so tell the watchers like any other create.
            NotifyWatchesForKeyTreeMutation(root_sentinel, full_path);
        }
        return fail_status;
    }
    if (disp_va != 0)
    {
        const u32 disp = created_new ? 1u : 2u; // REG_CREATED_NEW_KEY / REG_OPENED_EXISTING_KEY
        (void)duetos::mm::CopyToUser(reinterpret_cast<void*>(disp_va), &disp, sizeof(disp));
    }
    if (created_new)
    {
        // A new subkey is a write to both the key and its parent. The
        // hive records keys as well as values, so an empty new key is
        // persisted too.
        TouchKeyLastWrite(key);
        TouchParentLastWrite(root_sentinel, full_path);
        RegistryHiveChanged();
        NotifyWatchesForKeyTreeMutation(root_sentinel, full_path);
    }
    return kNtStatusSuccess;
}

// Delete a dynamic key (static keys cannot be deleted).
//   rsi = handle (opened reg handle if rdx == 0, or parent HKEY if rdx != 0)
//   rdx = optional user VA of ASCII subkey path (0 => delete key identified by rsi)
i64 DoDeleteKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return static_cast<i64>(static_cast<u32>(0xC0000022));
    }
    const u64 parent = NormalizePredefinedRoot(frame->rsi);
    const u64 sub_va = frame->rdx;

    const RegKey* target_key = nullptr;
    u32 target_gen = 0;
    const RegKey* parent_key = nullptr; // set only for the parent-handle + subkey form
    u32 parent_gen = 0;
    u64 target_root = 0;
    char full_buf[256] = {};
    if (sub_va == 0)
    {
        i64 slot_status = kNtStatusInvalidHandle;
        target_key = SlotForHandle(proc, parent, &slot_status, &target_gen);
        if (target_key == nullptr)
            return slot_status;
    }
    else
    {
        char sub_buf[256];
        if (!CopyUserAsciiPath(sub_va, sub_buf, sizeof(sub_buf)))
            return kNtStatusInvalidParameter;
        if (IsPredefinedRoot(parent))
        {
            target_root = parent;
            if (!ConcatRegPath("", sub_buf, full_buf, sizeof(full_buf)))
                return kNtStatusObjectNameNotFound;
        }
        else if (parent >= core::Process::kWin32RegistryBase &&
                 parent < core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
        {
            i64 slot_status = kNtStatusInvalidHandle;
            parent_key = SlotForHandle(proc, parent, &slot_status, &parent_gen);
            if (parent_key == nullptr)
                return slot_status;
            char parent_snapshot[kDynPathMax];
            if (!SnapshotKeyRootPath(parent_key, &target_root, parent_snapshot, sizeof(parent_snapshot)))
                return kNtStatusKeyDeleted;
            if (!ConcatRegPath(parent_snapshot, sub_buf, full_buf, sizeof(full_buf)))
                return kNtStatusObjectNameNotFound;
        }
        else
        {
            return kNtStatusInvalidHandle;
        }
    }

    bool deleted = false;
    bool hit_static = false;
    bool has_children = false;
    u64 del_root = 0u;
    char del_path[kDynPathMax] = {};
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        // The subkey path was built from the parent's path snapshot: if the
        // parent was deleted (and perhaps re-created) since SlotForHandle,
        // that path names a key under a different parent. Same re-check as
        // DoCreateKey / DoSetValue.
        if (parent_key != nullptr && !KeyHandleLiveLocked(parent_key, parent_gen))
            return kNtStatusKeyDeleted;
        if (target_key == nullptr)
        {
            if (LookupStaticKey(target_root, full_buf) != nullptr)
                hit_static = true;
            else
                target_key = LookupDynKeyLocked(target_root, full_buf);
        }
        else if (IsStaticKey(target_key))
        {
            hit_static = true;
        }
        else if (!KeyHandleLiveLocked(target_key, target_gen))
        {
            return kNtStatusKeyDeleted;
        }
        // NtDeleteKey refuses a key that still has subkeys: deleting it
        // would orphan them (unreachable by enumeration, still in the pool).
        if (!hit_static && target_key != nullptr && CountSubkeysLocked(target_key) != 0)
            has_children = true;
        if (!hit_static && !has_children && target_key != nullptr)
        {
            for (u32 i = 0; i < kDynKeyCap; ++i)
            {
                if (g_dyn_keys[i].in_use && &g_dyn_keys[i].key == target_key)
                {
                    del_root = g_dyn_keys[i].key.root;
                    CopyRegPathCapped(del_path, sizeof(del_path), g_dyn_keys[i].path_buf);
                    FreeDynSlotLocked(i); // open handles on it now fail
                    deleted = true;
                    break;
                }
            }
        }
    }
    if (hit_static)
        return kNtStatusAccessDenied;
    if (has_children)
        return kNtStatusCannotDelete;
    if (!deleted)
        return kNtStatusObjectNameNotFound;
    TouchParentLastWrite(del_root, del_path);
    RegistryHiveChanged();
    NotifyWatchesForKeyTreeMutation(del_root, del_path);
    return kNtStatusSuccess;
}

// Register a one-shot registry change watch (sync or async).
//   rsi = hKey (open registry handle OR predefined HKEY_* sentinel)
//   rdx = flags (bit 0 = watch_subtree, bit 1 = asynchronous)
//   r10 = notify_filter (REG_NOTIFY_CHANGE_* bitmask, 0x1..0xF)
//   r8  = hEvent (Win32 event handle for async mode; ignored in sync mode)
i64 DoNotifyChangeKey(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return kNtStatusInvalidParameter;

    const u64 raw_key = frame->rsi;
    const u64 flags = frame->rdx;
    const u64 raw_filter = frame->r10;
    const u64 event_handle = frame->r8;

    if (!RegistryNotifyFlagsValid(flags) || raw_filter > 0xFFFFFFFFULL ||
        !RegistryNotifyFilterValid(static_cast<u32>(raw_filter)))
    {
        return kNtStatusInvalidParameter;
    }

    const bool watch_subtree = (flags & kRegNotifyFlagWatchSubtree) != 0u;
    const bool asynchronous = (flags & kRegNotifyFlagAsync) != 0u;
    const u32 notify_filter = static_cast<u32>(raw_filter);

    u64 watch_root = 0u;
    u64 watch_key_handle = 0u;
    char watch_path[kDynPathMax] = {};
    const u64 norm_key = NormalizePredefinedRoot(raw_key);
    if (IsPredefinedRoot(norm_key))
    {
        watch_root = norm_key;
        watch_path[0] = '\0';
        watch_key_handle = 0u;
    }
    else
    {
        i64 slot_status = kNtStatusInvalidHandle;
        const RegKey* key = SlotForHandle(proc, raw_key, &slot_status);
        if (key == nullptr)
            return slot_status;
        if (!SnapshotKeyRootPath(key, &watch_root, watch_path, sizeof(watch_path)))
            return kNtStatusInvalidHandle;
        watch_key_handle = raw_key;
    }

    if (asynchronous)
    {
        if (event_handle == 0u)
            return kNtStatusInvalidParameter;
        ipc::Handle ipc_h = ipc::kHandleInvalid;
        if (!ipc::HandleDecodeTagged(event_handle, static_cast<u32>(core::Process::kWin32EventBase), &ipc_h))
            return kNtStatusInvalidHandle;
        ipc::KObject* event_obj =
            ipc::HandleTableLookupRef(proc->kobj_handles, ipc_h, ipc::KObjectType::Event, ipc::kHandleRightSignal);
        if (event_obj == nullptr)
            return kNtStatusInvalidHandle;

        u32 slot_idx = 0u;
        if (!RegisterWatchSlot(proc->pid, watch_key_handle, watch_root, watch_path, watch_subtree, notify_filter,
                               /*is_sync=*/false, event_obj, &slot_idx))
        {
            ipc::KObjectRelease(event_obj);
            return kNtStatusInsufficientResources;
        }
        // Close SMP race where the key handle was closed right before registration.
        if (watch_key_handle != 0u && SlotForHandle(proc, watch_key_handle) == nullptr)
            CancelWatchesForHandle(proc->pid, watch_key_handle);
        return kNtStatusSuccess;
    }

    auto ev_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
    if (!ev_r.has_value())
        return kNtStatusInsufficientResources;
    ipc::KEvent* ev = ev_r.value();
    if (!ipc::KObjectAcquire(&ev->base))
    {
        ipc::KObjectRelease(&ev->base);
        return kNtStatusInsufficientResources;
    }

    u32 slot_idx = 0u;
    if (!RegisterWatchSlot(proc->pid, watch_key_handle, watch_root, watch_path, watch_subtree, notify_filter,
                           /*is_sync=*/true, &ev->base, &slot_idx))
    {
        ipc::KObjectRelease(&ev->base);
        ipc::KObjectRelease(&ev->base);
        return kNtStatusInsufficientResources;
    }
    if (watch_key_handle != 0u && SlotForHandle(proc, watch_key_handle) == nullptr)
        CancelWatchesForHandle(proc->pid, watch_key_handle);

    const ipc::KEventWaitResult wr = ipc::KEventWait(ev);

    ipc::KObject* leftover = nullptr;
    {
        sync::SpinLockGuard guard(g_watch_lock);
        if (g_watches[slot_idx].in_use && g_watches[slot_idx].is_sync && g_watches[slot_idx].event_obj == &ev->base)
        {
            leftover = g_watches[slot_idx].event_obj;
            ClearWatchSlotLocked(g_watches[slot_idx]);
        }
    }
    if (leftover != nullptr)
        ipc::KObjectRelease(leftover);
    ipc::KObjectRelease(&ev->base);

    return (wr == ipc::KEventWaitResult::Signaled) ? kNtStatusSuccess : kNtStatusCancelled;
}

} // namespace

bool RegistryQuery(u64 root, const char* path, char* out, u32 out_cap)
{
    if (out == nullptr || out_cap == 0)
    {
        return false;
    }
    out[0] = '\0';

    const RegKey* key = LookupKey(root, (path == nullptr) ? "" : path);
    if (key == nullptr)
    {
        return false;
    }

    u32 pos = 0;
    auto put = [&](const char* s)
    {
        if (s == nullptr)
        {
            return;
        }
        for (u32 i = 0; s[i] != '\0' && pos + 1 < out_cap; ++i)
        {
            out[pos++] = s[i];
        }
    };
    auto put_u32 = [&](u32 v)
    {
        char tmp[12];
        u32 n = 0;
        if (v == 0)
        {
            tmp[n++] = '0';
        }
        while (v != 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (n != 0 && pos + 1 < out_cap)
        {
            out[pos++] = tmp[--n];
        }
    };

    for (u32 i = 0; i < key->value_count; ++i)
    {
        const RegValue& v = key->values[i];
        put("  ");
        put(v.name);
        put(" = ");
        if (v.type == kRegSz || v.type == kRegExpandSz)
        {
            put(static_cast<const char*>(v.data));
        }
        else if (v.type == kRegDword)
        {
            put_u32(v.dword_imm);
        }
        else
        {
            put("(binary)");
        }
        put("\n");
    }

    for (u64 i = 0; i < kRegKeyCount; ++i)
    {
        if (kRegKeys[i].root != key->root)
        {
            continue;
        }
        const char* child = nullptr;
        if (IsDirectChild(key->path, kRegKeys[i].path, &child))
        {
            put("  [");
            put(child);
            put("]\n");
        }
    }

    if (pos == 0)
    {
        put("  (empty key)\n");
    }
    out[(pos < out_cap) ? pos : (out_cap - 1)] = '\0';
    return true;
}

bool ReleaseHandleForCurrentProcess(u64 handle)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        return false;
    }
    if (handle < core::Process::kWin32RegistryBase ||
        handle >= core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
    {
        return false;
    }
    const u64 idx = handle - core::Process::kWin32RegistryBase;
    {
        sync::SpinLockGuard guard(RegHandleLock(proc));
        if (!proc->win32_reg_handles[idx].in_use)
        {
            return false;
        }
        proc->win32_reg_handles[idx].in_use = false;
        proc->win32_reg_handles[idx].reg_key = nullptr;
    }
    CancelWatchesForHandle(proc->pid, handle);
    return true;
}

void ReleaseWatchesForProcess(u64 pid)
{
    ipc::KObject* to_signal[kMaxRegWatches] = {};
    u32 count = 0u;
    {
        sync::SpinLockGuard guard(g_watch_lock);
        for (u32 i = 0u; i < kMaxRegWatches; ++i)
        {
            if (g_watches[i].in_use && g_watches[i].owner_pid == pid)
            {
                to_signal[count++] = g_watches[i].event_obj;
                ClearWatchSlotLocked(g_watches[i]);
            }
        }
    }
    SignalAndReleaseWatchEvents(to_signal, count);
}

void DoRegistry(arch::TrapFrame* frame)
{
    const u64 op = frame->rdi;
    i64 status = kNtStatusInvalidParameter;
    switch (op)
    {
    case kOpOpenKey:
        status = DoOpen(frame);
        break;
    case kOpClose:
        status = DoClose(frame);
        break;
    case kOpQueryValue:
        status = DoQueryValue(frame);
        break;
    case kOpSetValue:
        status = DoSetValue(frame);
        break;
    case kOpDeleteValue:
        status = DoDeleteValue(frame);
        break;
    case kOpFlushKey:
        status = DoFlushKey(frame);
        break;
    case kOpEnumerateValue:
        status = DoEnumerateValue(frame);
        break;
    case kOpQueryKey:
        status = DoQueryKey(frame);
        break;
    case kOpEnumerateKey:
        status = DoEnumerateKey(frame);
        break;
    case kOpCreateKey:
        status = DoCreateKey(frame);
        break;
    case kOpDeleteKey:
        status = DoDeleteKey(frame);
        break;
    case kOpNotifyChangeKey:
        status = DoNotifyChangeKey(frame);
        break;
    case kOpQueryKeyInfoEx:
        status = DoQueryKeyInfoEx(frame);
        break;
    case kOpSetKeyClass:
        status = DoSetKeyClass(frame);
        break;
    default:
        // Unknown / unsupported op. Every op a userland DLL ships
        // with today is routed above; falling through here means a
        // malformed thunk or a future op the caller probed without
        // first checking the kernel's op table.
        status = kNtStatusInvalidParameter;
        break;
    }
    frame->rax = static_cast<u64>(status);
}

void RegistrySelfTest()
{
    KLOG_TRACE_SCOPE("subsystems/win32/registry", "RegistrySelfTest");

    auto fail = [](const char* what) { core::Panic("subsystems/win32/registry", what); };

    // Lookup of a known key against its predefined-HKEY root.
    if (LookupKey(kHkeyLocalMachine, "Software\\Microsoft\\Windows NT\\CurrentVersion") == nullptr)
    {
        fail("HKLM\\Software\\...\\Windows NT\\CurrentVersion not found");
    }
    if (LookupKey(kHkeyCurrentUser, "Volatile Environment") == nullptr)
    {
        fail("HKCU\\Volatile Environment not found");
    }
    // Case-insensitive match works as Win32 expects.
    if (LookupKey(kHkeyLocalMachine, "SOFTWARE\\microsoft\\WINDOWS NT\\CURRENTVERSION") == nullptr)
    {
        fail("case-insensitive path lookup failed");
    }
    // Bogus paths return nullptr.
    if (LookupKey(kHkeyLocalMachine, "Nope\\Nope") != nullptr)
    {
        fail("non-existent key returned non-null");
    }
    // Wrong root.
    if (LookupKey(kHkeyCurrentUser, "Software\\Microsoft\\Windows NT\\CurrentVersion") != nullptr)
    {
        fail("HKCU returned an HKLM-only path");
    }
    // ProductName is a REG_SZ "DuetOS\\0" of size 7.
    const RegKey* hklm = LookupKey(kHkeyLocalMachine, "Software\\Microsoft\\Windows NT\\CurrentVersion");
    bool found_product = false;
    for (u32 i = 0; i < hklm->value_count; ++i)
    {
        if (PathEqualCi(hklm->values[i].name, "ProductName"))
        {
            if (hklm->values[i].type != kRegSz || hklm->values[i].size != 7)
            {
                fail("ProductName has unexpected type/size");
            }
            found_product = true;
            break;
        }
    }
    if (!found_product)
    {
        fail("ProductName value missing from HKLM\\...\\CurrentVersion");
    }

    // Prefix entries — the proper prefixes of every terminal path
    // resolve to value-less RegKey rows so RegOpenKey can walk
    // the tree one component at a time.
    if (LookupKey(kHkeyLocalMachine, "Software") == nullptr)
        fail("HKLM\\Software prefix entry missing");
    if (LookupKey(kHkeyLocalMachine, "Software\\Microsoft\\Windows NT") == nullptr)
        fail("HKLM\\Software\\Microsoft\\Windows NT prefix entry missing");
    if (LookupKey(kHkeyCurrentUser, "Software\\Microsoft\\Windows\\CurrentVersion") == nullptr)
        fail("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion prefix entry missing");
    const RegKey* prefix = LookupKey(kHkeyLocalMachine, "Software");
    if (prefix == nullptr || prefix->value_count != 0 || prefix->values != nullptr)
        fail("prefix entry malformed");

    // Path concatenation rules: trailing backslash on parent and
    // leading backslash on subkey are tolerated, empty subkey
    // returns the parent path verbatim.
    char buf[64];
    if (!ConcatRegPath("Software", "Microsoft", buf, sizeof(buf)) || !PathEqualCi(buf, "Software\\Microsoft"))
        fail("ConcatRegPath: simple join failed");
    if (!ConcatRegPath("Software\\", "\\Microsoft", buf, sizeof(buf)) || !PathEqualCi(buf, "Software\\Microsoft"))
        fail("ConcatRegPath: edge-backslash trim failed");
    if (!ConcatRegPath("Software", "", buf, sizeof(buf)) || !PathEqualCi(buf, "Software"))
        fail("ConcatRegPath: empty subkey didn't return parent");
    if (!ConcatRegPath("", "Software", buf, sizeof(buf)) || !PathEqualCi(buf, "Software"))
        fail("ConcatRegPath: empty parent didn't return subkey");

    // Children walker: counts + names match the static tree.
    const RegKey* sw_hklm = LookupKey(kHkeyLocalMachine, "Software");
    if (sw_hklm == nullptr || CountSubkeys(sw_hklm) != 1)
        fail("HKLM\\Software should have exactly 1 child (Microsoft)");
    const RegKey* ms_hklm = LookupKey(kHkeyLocalMachine, "Software\\Microsoft");
    if (ms_hklm == nullptr || CountSubkeys(ms_hklm) != 2)
        fail("HKLM\\Software\\Microsoft should have 2 children (Windows + Windows NT)");
    const RegKey* terminal = LookupKey(kHkeyLocalMachine, "Software\\Microsoft\\Windows\\CurrentVersion");
    if (terminal == nullptr || CountSubkeys(terminal) != 0)
        fail("terminal HKLM CurrentVersion key should have no children");

    // Direct-child predicate: positive + negative + grandchild rejection.
    const char* child = nullptr;
    if (!IsDirectChild("Software", "Software\\Microsoft", &child) || !PathEqualCi(child, "Microsoft"))
        fail("IsDirectChild: positive case failed");
    if (IsDirectChild("Software", "Software\\Microsoft\\Windows", &child))
        fail("IsDirectChild: grandchild incorrectly flagged as direct child");
    if (IsDirectChild("Software", "SoftwareElse\\Foo", &child))
        fail("IsDirectChild: prefix-without-separator incorrectly matched");
    if (IsDirectChild("Software", "Software", &child))
        fail("IsDirectChild: same path incorrectly flagged as direct child");

    // Max-name walkers — used by KEY_FULL_INFORMATION.MaxNameLen +
    // MaxValueNameLen + MaxValueDataLen so callers can size thei
    // RegEnumKey / RegEnumValue buffers without a probe pass.
    if (MaxSubkeyNameChars(ms_hklm) != 10 /* "Windows NT" */)
        fail("MaxSubkeyNameChars under HKLM\\Software\\Microsoft should be 10");
    u32 mn = 0, md = 0;
    MaxValueLens(hklm, &mn, &md);
    if (mn != 25 /* "CurrentMajorVersionNumber" */)
        fail("MaxValueLens name should be 25 for HKLM CurrentVersion");
    if (md != 13 /* "19041.duetos\\0" / "Professional\\0" */)
        fail("MaxValueLens data should be 13 for HKLM CurrentVersion");

    // HKCR COM CLSID entries — InProcServer32 terminals resolve and
    // carry the expected DLL-name default value.
    const RegKey* hkcr_clsid = LookupKey(kHkeyClassesRoot, "CLSID");
    if (hkcr_clsid == nullptr)
        fail("HKCR\\CLSID prefix entry missing");
    const RegKey* comtest_ips =
        LookupKey(kHkeyClassesRoot, "CLSID\\{1234abcd-0001-0001-0001-000000000001}\\InProcServer32");
    if (comtest_ips == nullptr || comtest_ips->value_count != 1)
        fail("HKCR ComTest InProcServer32 missing or empty");
    if (comtest_ips->values[0].type != kRegSz)
        fail("HKCR ComTest InProcServer32 default value not REG_SZ");

    arch::SerialWrite("[registry-selftest] PASS (4 terminal + 8 prefix + 8 HKCR keys, ci-lookup, concat-path, "
                      "child walker, max-lens)\n");
}

void RegistryWatchSelfTest()
{
    KLOG_TRACE_SCOPE("subsystems/win32/registry", "RegistryWatchSelfTest");
    auto fail = [](const char* what) { core::Panic("subsystems/win32/registry", what); };

    // Registry change-notification watch table self-test (runs post-KHeapInit):
    //   1. Non-subtree watch ignores child mutations, fires once on exact match.
    //   2. Subtree watch ignores prefix collision ("Software2"), fires on descendant.
    //   3. Closing a watched handle cancels and signals pending watch without leaking refs.
    //   4. Process exit cancels and signals remaining watches without leaking refs.
    auto ev1_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
    auto ev2_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
    auto ev3_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
    auto ev4_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
    if (!ev1_r.has_value() || !ev2_r.has_value() || !ev3_r.has_value() || !ev4_r.has_value())
        fail("watch selftest: KEventCreate failed");

    ipc::KEvent* ev1 = ev1_r.value();
    ipc::KEvent* ev2 = ev2_r.value();
    ipc::KEvent* ev3 = ev3_r.value();
    ipc::KEvent* ev4 = ev4_r.value();

    if (!ipc::KObjectAcquire(&ev1->base) || !ipc::KObjectAcquire(&ev2->base) || !ipc::KObjectAcquire(&ev3->base) ||
        !ipc::KObjectAcquire(&ev4->base))
        fail("watch selftest: KObjectAcquire failed");

    constexpr u64 kTestPidA = 0xFFFF0001ULL;
    constexpr u64 kTestPidB = 0xFFFF0002ULL;
    constexpr u64 kTestHandle = 0x5555ULL;

    if (!RegisterWatchSlot(kTestPidA, 0u, kHkeyLocalMachine, "Software", /*watch_subtree=*/false,
                           kRegNotifyChangeLastSet, /*is_sync=*/false, &ev1->base, nullptr))
        fail("watch selftest: register non-subtree watch failed");
    if (!RegisterWatchSlot(kTestPidA, 0u, kHkeyLocalMachine, "Software", /*watch_subtree=*/true, kRegNotifyChangeName,
                           /*is_sync=*/false, &ev2->base, nullptr))
        fail("watch selftest: register subtree watch failed");
    if (!RegisterWatchSlot(kTestPidA, kTestHandle, kHkeyCurrentUser, "Volatile Environment", /*watch_subtree=*/false,
                           kRegNotifyChangeLastSet, /*is_sync=*/false, &ev3->base, nullptr))
        fail("watch selftest: register handle-cancel watch failed");
    if (!RegisterWatchSlot(kTestPidB, 0u, kHkeyCurrentUser, "", /*watch_subtree=*/true, kRegNotifyChangeLastSet,
                           /*is_sync=*/false, &ev4->base, nullptr))
        fail("watch selftest: register process-exit watch failed");

    // Child mutation must NOT wake non-subtree watch; prefix collision must NOT wake subtree watch.
    NotifyWatches(kHkeyLocalMachine, "Software\\Microsoft", kRegNotifyChangeLastSet);
    NotifyWatches(kHkeyLocalMachine, "Software2\\Evil", kRegNotifyChangeName);
    if (ipc::KEventIsSignaled(ev1))
        fail("watch selftest: non-subtree watch falsely fired on child");
    if (ipc::KEventIsSignaled(ev2))
        fail("watch selftest: subtree watch falsely fired on Software2 prefix");

    // Exact match wakes ev1 (one-shot); descendant wakes ev2 (one-shot).
    NotifyWatches(kHkeyLocalMachine, "SOFTWARE", kRegNotifyChangeLastSet);
    NotifyWatches(kHkeyLocalMachine, "Software\\Microsoft\\Sub", kRegNotifyChangeName);
    if (!ipc::KEventIsSignaled(ev1) || ipc::KObjectRefcount(&ev1->base) != 1u)
        fail("watch selftest: non-subtree watch did not fire/release cleanly");
    if (!ipc::KEventIsSignaled(ev2) || ipc::KObjectRefcount(&ev2->base) != 1u)
        fail("watch selftest: subtree watch did not fire/release cleanly");

    // Close-handle cancellation signals ev3 and releases slot ref.
    CancelWatchesForHandle(kTestPidA, kTestHandle);
    if (!ipc::KEventIsSignaled(ev3) || ipc::KObjectRefcount(&ev3->base) != 1u)
        fail("watch selftest: close-handle cancel did not signal/release cleanly");

    // Process-exit teardown signals ev4 and releases slot ref.
    ReleaseWatchesForProcess(kTestPidB);
    if (!ipc::KEventIsSignaled(ev4) || ipc::KObjectRefcount(&ev4->base) != 1u)
        fail("watch selftest: process-exit release did not signal/release cleanly");

    // 5. Per-PID quota isolation: one PID cannot hold more than
    //    kMaxRegWatchesPerProcess slots, and hitting its quota must not starve
    //    a distinct PID from registering a watch.
    {
        auto qev_a_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
        auto qev_b_r = ipc::KEventCreate(/*manual_reset=*/true, /*initially_signaled=*/false);
        if (!qev_a_r.has_value() || !qev_b_r.has_value())
            fail("watch selftest: quota KEventCreate failed");
        ipc::KEvent* qev_a = qev_a_r.value();
        ipc::KEvent* qev_b = qev_b_r.value();

        constexpr u64 kQuotaPidA = 0xFFFF0011ULL;
        constexpr u64 kQuotaPidB = 0xFFFF0012ULL;
        for (u32 i = 0u; i < kMaxRegWatchesPerProcess; ++i)
        {
            if (!ipc::KObjectAcquire(&qev_a->base))
                fail("watch selftest: quota KObjectAcquire failed");
            if (!RegisterWatchSlot(kQuotaPidA, 0u, kHkeyLocalMachine, "Software", /*watch_subtree=*/true,
                                   kRegNotifyChangeLastSet, /*is_sync=*/false, &qev_a->base, nullptr))
                fail("watch selftest: quota registration within limit failed");
        }
        if (RegisterWatchSlot(kQuotaPidA, 0u, kHkeyLocalMachine, "Software", /*watch_subtree=*/true,
                              kRegNotifyChangeLastSet, /*is_sync=*/false, &qev_a->base, nullptr))
            fail("watch selftest: per-PID watch quota failed to reject excess watch");

        if (!ipc::KObjectAcquire(&qev_b->base))
            fail("watch selftest: peer KObjectAcquire failed");
        if (!RegisterWatchSlot(kQuotaPidB, 0u, kHkeyCurrentUser, "Volatile Environment", /*watch_subtree=*/false,
                               kRegNotifyChangeLastSet, /*is_sync=*/false, &qev_b->base, nullptr))
            fail("watch selftest: peer PID starved by another PID's watch quota");

        ReleaseWatchesForProcess(kQuotaPidA);
        ReleaseWatchesForProcess(kQuotaPidB);
        if (ipc::KObjectRefcount(&qev_a->base) != 1u || ipc::KObjectRefcount(&qev_b->base) != 1u)
            fail("watch selftest: quota cleanup leaked KEvent ref");
        ipc::KObjectRelease(&qev_a->base);
        ipc::KObjectRelease(&qev_b->base);
    }

    ipc::KObjectRelease(&ev1->base);
    ipc::KObjectRelease(&ev2->base);
    ipc::KObjectRelease(&ev3->base);
    ipc::KObjectRelease(&ev4->base);

    arch::SerialWrite("[registry-watch-selftest] PASS (exact + subtree + close-cancel + process-exit + "
                      "per-pid-quota)\n");
}

namespace detail
{

namespace
{

// Public-POD ↔ internal helper. Both sidecar storage caps are
// guaranteed to fit the HiveSnapshot's path/name/data fields
// (the public POD's cap is set to match registry.cpp's private
// constants — see kSidecarPoolSize / sizes in registry.h).
static_assert(kSidecarPoolSize == kSidecarValueCap, "registry.h kSidecarPoolSize must track kSidecarValueCap");
static_assert(kSidecarValuesPerProcess == ::duetos::subsystems::win32::registry::kSidecarValuesPerProcess,
              "registry.h kSidecarValuesPerProcess must track registry.cpp");
static_assert(kDynKeyPoolSize == kDynKeyCap, "registry.h kDynKeyPoolSize must track kDynKeyCap");
static_assert(sizeof(HiveKeySnapshot{}.path) == kDynPathMax, "HiveKeySnapshot.path must hold a dynamic key path");

void CopyAscii(char* dst, u32 cap, const char* src)
{
    if (cap == 0)
    {
        return;
    }
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < cap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

} // namespace

u32 SidecarAllocatedCapacity()
{
    sync::SpinLockGuard guard(g_sidecar_lock);
    return SidecarAllocatedSlotsLocked();
}

bool SidecarSnapshotAt(u32 idx, HiveSnapshot* out)
{
    if (out == nullptr || idx >= kSidecarValueCap)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sidecar_lock);
    if (idx >= SidecarAllocatedSlotsLocked())
    {
        *out = HiveSnapshot{};
        return true;
    }
    const SidecarValue& sv = SidecarSlotLocked(idx);
    out->active = sv.in_use;
    out->tombstone = sv.tombstone;
    out->root = (sv.key != nullptr) ? sv.key->root : 0ULL;
    out->type = sv.type;
    out->size = (sv.size <= sizeof(out->data)) ? sv.size : static_cast<u32>(sizeof(out->data));
    CopyAscii(out->path, sizeof(out->path), (sv.key != nullptr) ? sv.key->path : "");
    CopyAscii(out->name, sizeof(out->name), sv.name);
    CopyAscii(out->durable_owner, sizeof(out->durable_owner), sv.durable_owner);
    const u32 dlen = out->size;
    for (u32 i = 0; i < dlen; ++i)
    {
        out->data[i] = sv.data[i];
    }
    for (u32 i = dlen; i < sizeof(out->data); ++i)
    {
        out->data[i] = 0;
    }
    return true;
}

bool SidecarRestoreOne(const HiveSnapshot* in)
{
    if (in == nullptr || !in->active)
    {
        return false;
    }
    if (!IsPredefinedRoot(in->root))
    {
        return false;
    }
    for (;;)
    {
        bool need_grow = false;
        {
            sync::SpinLockGuard guard(g_sidecar_lock);
            const RegKey* key = LookupStaticKey(in->root, in->path);
            if (key == nullptr)
            {
                key = LookupDynKeyLocked(in->root, in->path);
            }
            if (key == nullptr)
            {
                // A tombstone only hides a built-in value; on any other key it
                // means nothing. A value whose key is missing re-creates the key:
                // `k|` records restore app-created keys first, but hives written
                // before those records existed carry values only. Ensure a
                // sidecar slot exists (or grow first) before claiming a dynamic
                // key so OOM / full sidecar never leaves an orphan key behind.
                if (in->tombstone)
                {
                    return false;
                }
                if (SidecarFindFreeLocked() == nullptr)
                {
                    if (g_sidecar_chunk_count < kSidecarMaxChunks)
                    {
                        need_grow = true;
                    }
                    else
                    {
                        return false;
                    }
                }
                else
                {
                    DynCreateResult created{};
                    CreateDynKeyLocked(in->root, in->path, 0, in->durable_owner, &created);
                    key = created.key;
                    if (key == nullptr)
                    {
                        return false;
                    }
                }
            }
            if (!need_grow)
            {
                SidecarValue* sv = SidecarFindLocked(key, in->name);
                if (sv == nullptr)
                {
                    sv = SidecarFindFreeLocked();
                    if (sv == nullptr)
                    {
                        if (g_sidecar_chunk_count < kSidecarMaxChunks)
                        {
                            need_grow = true;
                        }
                        else
                        {
                            return false;
                        }
                    }
                }
                if (!need_grow)
                {
                    const u32 dlen = (in->size <= kSidecarDataMax) ? in->size : kSidecarDataMax;
                    sv->in_use = true;
                    sv->tombstone = in->tombstone;
                    sv->quota_owner = 0; // restored from hive; durable_owner enforces cross-boot quota
                    CopyNormalizedRestoredOwner(sv->durable_owner, in->durable_owner);
                    sv->key = key;
                    sv->type = in->type;
                    sv->size = in->tombstone ? 0 : dlen;
                    u32 i = 0;
                    for (; i + 1 < kSidecarNameMax && in->name[i] != '\0'; ++i)
                    {
                        sv->name[i] = in->name[i];
                    }
                    sv->name[i] = '\0';
                    for (u32 k = 0; k < sv->size; ++k)
                    {
                        sv->data[k] = in->data[k];
                    }
                    ZeroRegBytes(sv->data + sv->size, kSidecarDataMax - sv->size);
                    return true;
                }
            }
        }
        if (!TryGrowSidecarChunkUnlocked())
        {
            return false;
        }
    }
}

void SidecarReset()
{
    SidecarChunk* detached[kSidecarMaxChunks] = {};
    u32 detached_count = 0;
    {
        sync::SpinLockGuard guard(g_sidecar_lock);
        const u32 cap = SidecarAllocatedSlotsLocked();
        for (u32 i = 0; i < cap; ++i)
        {
            ClearSidecarSlotLocked(SidecarSlotLocked(i));
        }
        for (u32 c = 1; c < g_sidecar_chunk_count; ++c)
        {
            detached[detached_count++] = g_sidecar_chunks[c];
            g_sidecar_chunks[c] = nullptr;
        }
        g_sidecar_chunk_count = 1;
    }
    for (u32 c = 0; c < detached_count; ++c)
    {
        if (detached[c] != nullptr)
        {
            duetos::mm::KFree(detached[c]);
        }
    }
}

bool DynKeySnapshotAt(u32 idx, HiveKeySnapshot* out)
{
    if (out == nullptr || idx >= kDynKeyCap)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_sidecar_lock);
    out->active = g_dyn_keys[idx].in_use;
    out->root = g_dyn_keys[idx].in_use ? g_dyn_keys[idx].key.root : 0ULL;
    CopyAscii(out->path, sizeof(out->path), g_dyn_keys[idx].in_use ? g_dyn_keys[idx].path_buf : "");
    CopyAscii(out->durable_owner, sizeof(out->durable_owner),
              g_dyn_keys[idx].in_use ? g_dyn_keys[idx].durable_owner : "");
    return true;
}

bool DynKeyRestore(const HiveKeySnapshot* in)
{
    if (in == nullptr || !in->active || !IsPredefinedRoot(in->root) || in->path[0] == '\0')
    {
        return false;
    }
    DynCreateResult created{};
    sync::SpinLockGuard guard(g_sidecar_lock);
    CreateDynKeyLocked(in->root, in->path, 0, in->durable_owner, &created);
    return created.key != nullptr;
}

void DynKeysReset()
{
    sync::SpinLockGuard guard(g_sidecar_lock);
    for (u32 i = 0; i < kDynKeyCap; ++i)
    {
        if (g_dyn_keys[i].in_use)
        {
            FreeDynSlotLocked(i);
        }
    }
}

} // namespace detail

} // namespace duetos::subsystems::win32::registry
