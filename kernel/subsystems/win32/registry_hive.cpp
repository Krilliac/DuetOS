#include "subsystems/win32/registry.h"
#include "subsystems/win32/registry_hive_store.h"
#include "subsystems/win32/registry_hive_text.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "util/crc32.h"

/*
 * Registry hive persistence — REGISTRY.HIV on the FAT32 root.
 *
 * The kernel-side sidecar mutable-value pool (registry.cpp's
 * g_sidecar) was RAM-only. SetValueKey / DeleteValueKey writes
 * disappeared on every reboot. This file mirrors the live pool
 * to a text file so values survive across boots while the
 * static .rodata-backed key tree stays the source of truth fo
 * built-in defaults.
 *
 * On-disk frame: a 16-byte header -- magic "DHIV", u32 version (2), u32
 * payload length, u32 CRC-32 (IEEE) of the payload, all little-endian --
 * followed by the payload. Load accepts a file only if the magic, version,
 * length (== file size - 16) and CRC all check out, so a torn or corrupt
 * file is never applied.
 *
 * Version 1 differs in one point: its text values may be UTF-16 (written by a
 * 64-bit program) or Windows-1252. Load turns both into the UTF-8 that version
 * 2 holds (registry_hive_text.h). Which one it was is a judgement, so the save
 * that writes version 2 first keeps the old file as REGISTRY.V1 (or .V1B to
 * .V1D when that name holds something else); without that copy it does not save.
 *
 * Payload (line-oriented ASCII; comment lines start `#`):
 *   k|<root_hex>|<path>
 *   v|<root_hex>|<path>|<name>|<type_dec>|<data_hex>
 *   t|<root_hex>|<path>|<name>
 *
 * `k` records list every app-created (dynamic) key, empty ones included,
 * and are written before any value so load re-creates the keys first. A
 * `v` record whose key is missing re-creates it as well (hives written
 * before `k` records existed); a `t` (tombstone) applies only to a
 * built-in key.
 *
 * Field separator is `|`. Constraints:
 *   - <root_hex>  : 8 hex chars (kHkey* sentinel)
 *   - <path>      : verbatim from kRegKeys[].path; must NOT contain
 *                   `|` or `\n`. The static tree's paths satisfy
 *                   this by inspection (only ASCII identifier chars
 *                   plus `\` and ` `).
 *   - <name>      : sidecar value name. Same constraints. Names
 *                   that violate them are skipped on save with a
 *                   serial warning — a future slice can switch to
 *                   length-prefixed binary if a real PE wants
 *                   exotic names.
 *   - <type_dec>  : decimal REG_* code (1..4)
 *   - <data_hex>  : 0..2*kSidecarDataMax hex chars, two per byte.
 *
 * When: changes are saved by the lazy writer (registry_hive_writer.cpp), 2 s
 * after the first unsaved one; RegFlushKey, shutdown, restart and sleep save at
 * once. A power cut or a kernel panic can lose the last seconds of changes,
 * never the hive.
 *
 * Throttle: RegistryHiveSave formats the payload, byte-compares
 * against the last successful write, and skips the FAT32 op when
 * the payload is identical. Mirrors core::SessionRestoreSave's
 * approach.
 *
 * Durability: a save writes, reads back and flushes REGISTRY.TMP before
 * REGISTRY.HIV is replaced (Fat32ReplaceAtPathPreservingOld), so a failed
 * create or power loss never leaves the volume without a hive. Load uses
 * REGISTRY.HIV when it verifies and falls back to REGISTRY.TMP only when
 * REGISTRY.HIV is missing or fails verification (never on a read error).
 * REGISTRY.TMP is deleted only once a verified REGISTRY.HIV exists; when
 * neither verifies both are kept and a WARN is logged.
 *
 * Store: FAT32 volume 0 when mounted, else the DuetFS system volume through
 * the HiveFileOps table registered with RegistryHiveSetSystemStore (owner
 * decision OD-15; see registry_hive_store.h). Only the store kind is
 * latched at load; the volume is re-resolved per load/save. A store that
 * first appears after load is adopted only while it holds no hive file.
 * With no store the registry is volatile and RegFlushKey fails.
 *
 * Context: kernel. RegistryHiveLoad must run AFTER FAT32 is mounted
 * AND AFTER RegistrySelfTest, so the consistency probes don't
 * observe a half-applied hive.
 */

namespace duetos::subsystems::win32::registry
{

namespace
{

namespace fat = duetos::fs::fat32;

constexpr const char kHivePath[] = "REGISTRY.HIV";
// Verified staging copy written before REGISTRY.HIV is replaced (8.3 name,
// same shape as SESSION.CFG / SESSION.TMP in core/session_restore.cpp).
constexpr const char kHiveStagingPath[] = "REGISTRY.TMP";
// Where the last version 1 hive is kept, and the staging name for the copy.
constexpr const char* kLegacyCopyPaths[] = {"REGISTRY.V1", "REGISTRY.V1B", "REGISTRY.V1C", "REGISTRY.V1D"};
constexpr const char kLegacyCopyStagingPath[] = "REGISTRY.V1T";

// Worst case per value entry:
//   "v|XXXXXXXX|<path:127>|<name:63>|<type:10>|<data: 2*768>|<owner:67>\n"
// Round up to 1856 bytes per entry (512 entries -> 928 KiB).
// Worst case per key record: "k|XXXXXXXX|<path:127>|<owner:67>\n" = 207 bytes;
// round up to 256; 64 keys -> 16 KiB. Header comment lines -> 1 KiB.
constexpr u64 kValueLinesCap = u64{detail::kSidecarPoolSize} * 1856;
static_assert(2 + 8 + 1 + 127 + 1 + 63 + 1 + 10 + 1 + 2 * detail::kSidecarDataMax + 1 + 67 + 1 <= 1856);
constexpr u64 kKeyLinesCap = u64{detail::kDynKeyPoolSize} * 256;
constexpr u64 kPayloadCap = kValueLinesCap + kKeyLinesCap + 1024;

// File frame (see the top comment): magic, version, length, CRC-32.
constexpr u64 kHiveHeaderBytes = 16;
constexpr u32 kHiveMagic = 0x56494844u; // "DHIV" little-endian
constexpr u32 kHiveVersion = 2;
constexpr u32 kHiveVersionLegacyText = 1;
constexpr u64 kHiveFileCap = kHiveHeaderBytes + kPayloadCap;
// A read error is retried this many times before the file counts as
// unreadable (distinct from "fails verification").
constexpr u32 kHiveReadAttempts = 3;

constinit char g_last_payload[kPayloadCap] = {};
constinit u64 g_last_len = 0;
// Shared hive I/O scratch buffers, both guarded by g_hive_mutex so
// RegistryHiveLoad and RegistryHiveSave never allocate large buffers on the
// kernel stack or duplicate ~535 KiB BSS buffers per function.
constinit char g_hive_io_buf[kHiveFileCap] = {};
constinit char g_hive_disk_buf[kHiveFileCap] = {};
// Set when load could not read REGISTRY.HIV (I/O error, not corruption):
// the live pool may be missing its contents, so saves must not replace it.
constinit bool g_persist_blocked = false;
// Set while the store may still hold a version 1 hive (guarded by g_hive_mutex).
constinit bool g_disk_is_legacy = false;

// Mutex serializing concurrent hive saves / loads / selftest against the shared
// static scratch buffers (`g_last_payload` / `buf`) and FAT32 hive persistence.
// A simple non-blocking re-entrancy guard prevents self-deadlock if FAT32/klog
// ever recursed back into a registry mutation on the same task.
constinit sched::Mutex g_hive_mutex = {.owner = nullptr, .waiters = {}, .class_id = sync::kLockClassUnclassified};

struct HiveMutexGuard
{
    bool locked;
    HiveMutexGuard() : locked(sched::CurrentTask() != nullptr && sched::CurrentTask() != g_hive_mutex.owner)
    {
        if (locked)
            sched::MutexLock(&g_hive_mutex);
    }
    ~HiveMutexGuard()
    {
        if (locked)
            sched::MutexUnlock(&g_hive_mutex);
    }
    HiveMutexGuard(const HiveMutexGuard&) = delete;
    HiveMutexGuard& operator=(const HiveMutexGuard&) = delete;
};

bool ContainsForbidden(const char* s)
{
    if (s == nullptr)
    {
        return false;
    }
    for (const char* p = s; *p != '\0'; ++p)
    {
        if (*p == '|' || *p == '\n' || *p == '\r')
        {
            return true;
        }
    }
    return false;
}

void AppendStr(char* dst, u64* pos, u64 cap, const char* s)
{
    while (*s != '\0' && *pos + 1 < cap)
    {
        dst[(*pos)++] = *s++;
    }
}

void AppendChar(char* dst, u64* pos, u64 cap, char c)
{
    if (*pos + 1 < cap)
    {
        dst[(*pos)++] = c;
    }
}

constexpr char kHexUpper[] = "0123456789ABCDEF";

void AppendHex32(char* dst, u64* pos, u64 cap, u32 v)
{
    for (i32 i = 7; i >= 0; --i)
    {
        AppendChar(dst, pos, cap, kHexUpper[(v >> (i * 4)) & 0xF]);
    }
}

void AppendU32Dec(char* dst, u64* pos, u64 cap, u32 v)
{
    char tmp[12];
    u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    while (v != 0)
    {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    while (n > 0)
    {
        AppendChar(dst, pos, cap, tmp[--n]);
    }
}

void AppendBytesHex(char* dst, u64* pos, u64 cap, const u8* bytes, u32 len)
{
    for (u32 i = 0; i < len; ++i)
    {
        AppendChar(dst, pos, cap, kHexUpper[(bytes[i] >> 4) & 0xF]);
        AppendChar(dst, pos, cap, kHexUpper[bytes[i] & 0xF]);
    }
}

bool HexNibble(char c, u8* out)
{
    if (c >= '0' && c <= '9')
    {
        *out = static_cast<u8>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f')
    {
        *out = static_cast<u8>(10 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F')
    {
        *out = static_cast<u8>(10 + (c - 'A'));
        return true;
    }
    return false;
}

bool ParseHex32(const char* s, u32 len, u32* out)
{
    if (len == 0 || len > 8)
    {
        return false;
    }
    u32 v = 0;
    for (u32 i = 0; i < len; ++i)
    {
        u8 nib = 0;
        if (!HexNibble(s[i], &nib))
        {
            return false;
        }
        v = (v << 4) | nib;
    }
    *out = v;
    return true;
}

bool ParseU32Dec(const char* s, u32 len, u32* out)
{
    if (len == 0)
    {
        return false;
    }
    u32 v = 0;
    for (u32 i = 0; i < len; ++i)
    {
        const char c = s[i];
        if (c < '0' || c > '9')
        {
            return false;
        }
        const u32 n = v * 10 + static_cast<u32>(c - '0');
        if (n < v)
        {
            return false;
        }
        v = n;
    }
    *out = v;
    return true;
}

bool ParseBytesHex(const char* s, u32 len, u8* out, u32 cap, u32* size_out)
{
    if ((len & 1) != 0)
    {
        return false;
    }
    const u32 nbytes = len / 2;
    if (nbytes > cap)
    {
        return false;
    }
    for (u32 i = 0; i < nbytes; ++i)
    {
        u8 hi = 0;
        u8 lo = 0;
        if (!HexNibble(s[i * 2], &hi) || !HexNibble(s[i * 2 + 1], &lo))
        {
            return false;
        }
        out[i] = static_cast<u8>((hi << 4) | lo);
    }
    *size_out = nbytes;
    return true;
}

bool BytewiseEqual(const char* a, u64 la, const char* b, u64 lb)
{
    if (la != lb)
    {
        return false;
    }
    for (u64 i = 0; i < la; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

bool ParseDurableOwnerField(const char* s, u64 len, char out[detail::kDurableOwnerMax])
{
    if (!detail::IsValidDurableOwnerTag(s, len))
        return false;
    for (u64 i = 0; i < len; ++i)
        out[i] = s[i];
    out[len] = '\0';
    return true;
}

bool HasValidDurableOwner(const char* s)
{
    if (s == nullptr)
        return false;
    u64 n = 0;
    while (n < detail::kDurableOwnerMax && s[n] != '\0')
        ++n;
    return detail::IsValidDurableOwnerTag(s, n);
}

void SetLegacyOwner(char out[detail::kDurableOwnerMax])
{
    static constexpr char kLegacy[] = "legacy";
    for (u64 i = 0; i < sizeof(kLegacy); ++i)
        out[i] = kLegacy[i];
}

u8 KeyPathDepth(const char* path)
{
    u8 depth = 0;
    if (path == nullptr)
        return 0;
    for (u32 i = 0; path[i] != '\0'; ++i)
    {
        if (path[i] == '\\' && depth < 255u)
            ++depth;
    }
    return depth;
}

// Format the live sidecar pool into `dst[..cap)`. Returns the
// number of bytes written. Skips entries whose path/name would
// break the file format (ContainsForbidden) — those entries
// stay in RAM but don't make it to disk.
u64 FormatPayload(char* dst, u64 cap)
{
    u64 pos = 0;
    AppendStr(dst, &pos, cap, "# DuetOS registry sidecar v1\n");
    AppendStr(dst, &pos, cap, "# k|root|path[|owner]\n");
    AppendStr(dst, &pos, cap, "# v|root|path|name|type|hex-data[|owner]\n");
    AppendStr(dst, &pos, cap, "# t|root|path|name[|owner]\n");
    // Keys first, sorted parent-first by path depth so reload creates every
    // parent with its own durable owner before any child key.
    struct KeyEmitOrder
    {
        u8 slot;
        u8 depth;
    };
    KeyEmitOrder order[detail::kDynKeyPoolSize]{};
    u32 order_count = 0;
    for (u32 i = 0; i < detail::kDynKeyPoolSize; ++i)
    {
        detail::HiveKeySnapshot k{};
        if (!detail::DynKeySnapshotAt(i, &k) || !k.active)
            continue;
        order[order_count++] = KeyEmitOrder{static_cast<u8>(i), KeyPathDepth(k.path)};
    }
    for (u32 i = 1; i < order_count; ++i)
    {
        const KeyEmitOrder cur = order[i];
        u32 j = i;
        while (j > 0 &&
               (order[j - 1].depth > cur.depth || (order[j - 1].depth == cur.depth && order[j - 1].slot > cur.slot)))
        {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = cur;
    }
    for (u32 oi = 0; oi < order_count; ++oi)
    {
        detail::HiveKeySnapshot k{};
        if (!detail::DynKeySnapshotAt(order[oi].slot, &k) || !k.active)
        {
            continue;
        }
        if (ContainsForbidden(k.path))
        {
            arch::SerialWrite("[reg-hive] skipping key with reserved chars in path\n");
            continue;
        }
        AppendStr(dst, &pos, cap, "k|");
        AppendHex32(dst, &pos, cap, static_cast<u32>(k.root));
        AppendChar(dst, &pos, cap, '|');
        AppendStr(dst, &pos, cap, k.path);
        if (HasValidDurableOwner(k.durable_owner))
        {
            AppendChar(dst, &pos, cap, '|');
            AppendStr(dst, &pos, cap, k.durable_owner);
        }
        AppendChar(dst, &pos, cap, '\n');
    }
    for (u32 i = 0; i < detail::kSidecarPoolSize; ++i)
    {
        detail::HiveSnapshot s{};
        if (!detail::SidecarSnapshotAt(i, &s) || !s.active)
        {
            continue;
        }
        if (ContainsForbidden(s.path) || ContainsForbidden(s.name))
        {
            arch::SerialWrite("[reg-hive] skipping entry with reserved chars in path/name\n");
            continue;
        }
        AppendChar(dst, &pos, cap, s.tombstone ? 't' : 'v');
        AppendChar(dst, &pos, cap, '|');
        AppendHex32(dst, &pos, cap, static_cast<u32>(s.root));
        AppendChar(dst, &pos, cap, '|');
        AppendStr(dst, &pos, cap, s.path);
        AppendChar(dst, &pos, cap, '|');
        AppendStr(dst, &pos, cap, s.name);
        if (!s.tombstone)
        {
            AppendChar(dst, &pos, cap, '|');
            AppendU32Dec(dst, &pos, cap, s.type);
            AppendChar(dst, &pos, cap, '|');
            AppendBytesHex(dst, &pos, cap, s.data, s.size);
        }
        if (HasValidDurableOwner(s.durable_owner))
        {
            AppendChar(dst, &pos, cap, '|');
            AppendStr(dst, &pos, cap, s.durable_owner);
        }
        AppendChar(dst, &pos, cap, '\n');
    }
    return pos;
}

// Apply one `k|root|path[|owner]` record (fields start at line[2]).
bool ApplyKeyLine(const char* line, u64 len)
{
    u64 sep = 2;
    while (sep < len && line[sep] != '|')
    {
        ++sep;
    }
    if (sep >= len)
    {
        return false;
    }
    u32 root32 = 0;
    if (!ParseHex32(line + 2, static_cast<u32>(sep - 2), &root32))
    {
        return false;
    }
    u64 owner_sep = sep + 1;
    while (owner_sep < len && line[owner_sep] != '|')
    {
        ++owner_sep;
    }
    detail::HiveKeySnapshot k{};
    k.active = true;
    k.root = static_cast<u64>(root32);
    const u64 path_len = owner_sep - (sep + 1);
    if (path_len == 0 || path_len >= sizeof(k.path))
    {
        return false;
    }
    for (u64 i = 0; i < path_len; ++i)
    {
        k.path[i] = line[sep + 1 + i];
    }
    k.path[path_len] = '\0';
    if (owner_sep < len)
    {
        if (!ParseDurableOwnerField(line + owner_sep + 1, len - (owner_sep + 1), k.durable_owner))
            return false;
    }
    else
    {
        SetLegacyOwner(k.durable_owner);
    }
    return detail::DynKeyRestore(&k);
}

// Walk one already-trimmed line. Comments and blank lines are no-ops
// (true). A `k|`, `v|` or `t|` record returns whether it was applied:
// false for a malformed record and for one the registry refused (bad
// root, full key or value pool, tombstone on a non-built-in key), so
// the loader can report what a later save would drop. `legacy_text`: the
// record comes from a version 1 hive.
bool ApplyLine(const char* line, u64 len, bool legacy_text)
{
    if (len == 0 || line[0] == '#')
    {
        return true;
    }
    if (len < 2 || line[1] != '|')
    {
        return false;
    }
    if (line[0] == 'k')
    {
        return ApplyKeyLine(line, len);
    }
    if (line[0] != 'v' && line[0] != 't')
    {
        return false;
    }
    detail::HiveSnapshot s{};
    s.active = true;
    s.tombstone = (line[0] == 't');

    // Walk fields separated by '|'. We accept 3 or 4 fields after `t|`
    // (`root|path|name[|owner]`) and 5 or 6 fields after `v|`
    // (`root|path|name|type|hex[|owner]`).
    u64 starts[7] = {0};
    u32 lens[7] = {0};
    u32 nfields = 0;
    u64 cur = 2;
    starts[0] = cur;
    while (cur < len)
    {
        if (line[cur] == '|')
        {
            lens[nfields] = static_cast<u32>(cur - starts[nfields]);
            ++nfields;
            if (nfields >= 7)
            {
                return false; // too many fields
            }
            starts[nfields] = cur + 1;
        }
        ++cur;
    }
    lens[nfields] = static_cast<u32>(cur - starts[nfields]);
    ++nfields;

    const u32 base_fields = s.tombstone ? 3u : 5u;
    if (nfields != base_fields && nfields != base_fields + 1u)
    {
        return false;
    }
    u32 root32 = 0;
    if (!ParseHex32(line + starts[0], lens[0], &root32))
    {
        return false;
    }
    s.root = static_cast<u64>(root32);

    if (lens[1] >= sizeof(s.path))
    {
        return false;
    }
    for (u32 i = 0; i < lens[1]; ++i)
    {
        s.path[i] = line[starts[1] + i];
    }
    s.path[lens[1]] = '\0';

    if (lens[2] >= sizeof(s.name))
    {
        return false;
    }
    for (u32 i = 0; i < lens[2]; ++i)
    {
        s.name[i] = line[starts[2] + i];
    }
    s.name[lens[2]] = '\0';

    if (!s.tombstone)
    {
        u32 type32 = 0;
        if (!ParseU32Dec(line + starts[3], lens[3], &type32))
        {
            return false;
        }
        s.type = type32;
        u32 size32 = 0;
        if (!ParseBytesHex(line + starts[4], lens[4], s.data, sizeof(s.data), &size32))
        {
            return false;
        }
        s.size = size32;
        if (legacy_text && detail::RegTypeIsText(s.type))
        {
            // A version 1 value has at most 256 bytes and always fits, but the
            // file is only CRC-checked: a longer one is refused, not cut.
            u8 scratch[sizeof(s.data)];
            s.size = detail::LegacyTextToStore(s.type, s.data, s.size, sizeof(s.data), scratch);
            if (s.size > sizeof(s.data))
            {
                return false;
            }
        }
    }

    if (nfields == base_fields + 1u)
    {
        if (!ParseDurableOwnerField(line + starts[base_fields], lens[base_fields], s.durable_owner))
        {
            return false;
        }
    }
    else
    {
        SetLegacyOwner(s.durable_owner);
    }

    return detail::SidecarRestoreOne(&s);
}

// Apply every line; returns how many records were rejected.
u32 ApplyPayload(const char* buf, u64 len, bool legacy_text)
{
    u32 rejected = 0;
    u64 i = 0;
    while (i < len)
    {
        const u64 line_start = i;
        while (i < len && buf[i] != '\n' && buf[i] != '\r')
        {
            ++i;
        }
        if (!ApplyLine(buf + line_start, i - line_start, legacy_text))
        {
            ++rejected;
        }
        // Skip the line terminator(s).
        while (i < len && (buf[i] == '\n' || buf[i] == '\r'))
        {
            ++i;
        }
    }
    return rejected;
}

void PutU32(char* dst, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        dst[i] = static_cast<char>((v >> (8 * i)) & 0xFFu);
}

u32 GetU32(const char* src)
{
    u32 v = 0;
    for (u32 i = 0; i < 4; ++i)
        v |= static_cast<u32>(static_cast<u8>(src[i])) << (8 * i);
    return v;
}

// Fill the header in front of `payload_len` bytes already at
// file[kHiveHeaderBytes..). Returns the whole file length.
u64 SealHive(char* file, u64 payload_len)
{
    PutU32(file, kHiveMagic);
    PutU32(file + 4, kHiveVersion);
    PutU32(file + 8, static_cast<u32>(payload_len));
    PutU32(file + 12, util::Crc32(reinterpret_cast<const u8*>(file + kHiveHeaderBytes), payload_len));
    return kHiveHeaderBytes + payload_len;
}

// True when `file[0..file_len)` is a complete, intact hive frame.
bool VerifyHive(const char* file, u64 file_len)
{
    if (file_len < kHiveHeaderBytes || GetU32(file) != kHiveMagic)
        return false;
    const u32 version = GetU32(file + 4);
    if (version != kHiveVersion && version != kHiveVersionLegacyText)
        return false;
    const u64 payload_len = GetU32(file + 8);
    if (payload_len != file_len - kHiveHeaderBytes || payload_len > kPayloadCap)
        return false;
    return GetU32(file + 12) == util::Crc32(reinterpret_cast<const u8*>(file + kHiveHeaderBytes), payload_len);
}

enum class HiveRead : u8
{
    Missing,    // no regular file at the path
    Invalid,    // read in full but fails the frame check (torn / corrupt)
    Unreadable, // read error after retries: contents unknown
    Valid,      // verified; `buf[0..*len)` holds the frame
};

// Where the hive lives this boot. FAT32 volume 0 first (existing installs
// keep REGISTRY.HIV there), else the DuetFS system volume through the
// registered HiveFileOps (owner decision OD-15). Only the kind is latched;
// the volume is re-resolved on every load and save, so an unmounted volume
// is never dereferenced and a vanished store is never swapped for another.
enum class StoreKind : u8
{
    None,
    Fat32,
    SystemVolume,
};

struct Store
{
    StoreKind kind = StoreKind::None;
    const fat::Volume* fat = nullptr; // kind == Fat32
    HiveFileOps ops{};                // kind == SystemVolume
};

// All guarded by g_hive_mutex.
constinit HiveSystemStoreResolver g_sysvol_resolve = nullptr;
constinit StoreKind g_store_kind = StoreKind::None;
constinit bool g_volatile_warned = false;
// Verify scratch for HiveReplaceViaFileOps (one frame).
constinit char g_hive_verify_buf[kHiveFileCap] = {};

// `want` == None selects (FAT32 first); otherwise only that kind is
// accepted, and a vanished store resolves to None.
Store ResolveStore(StoreKind want)
{
    Store s;
    if (want == StoreKind::None || want == StoreKind::Fat32)
    {
        s.fat = fat::Fat32Volume(0);
        if (s.fat != nullptr)
        {
            s.kind = StoreKind::Fat32;
            return s;
        }
    }
    if ((want == StoreKind::None || want == StoreKind::SystemVolume) && g_sysvol_resolve != nullptr &&
        g_sysvol_resolve(&s.ops) && s.ops.read != nullptr && s.ops.probe != nullptr && s.ops.write_whole != nullptr &&
        s.ops.unlink != nullptr && s.ops.rename != nullptr && s.ops.sync != nullptr)
    {
        s.kind = StoreKind::SystemVolume;
        return s;
    }
    return Store{};
}

HiveRead ReadHiveFile(const Store& s, const char* path, char* buf, u64* len)
{
    if (s.kind == StoreKind::Fat32)
    {
        fat::DirEntry e;
        if (!fat::Fat32LookupPath(s.fat, path, &e) || (e.attributes & 0x10) != 0)
            return HiveRead::Missing;
        if (e.size_bytes < kHiveHeaderBytes || e.size_bytes > kHiveFileCap)
            return HiveRead::Invalid;
        for (u32 attempt = 0; attempt < kHiveReadAttempts; ++attempt)
        {
            if (fat::Fat32ReadAt(s.fat, &e, 0, buf, e.size_bytes) == static_cast<i64>(e.size_bytes))
            {
                *len = e.size_bytes;
                return VerifyHive(buf, e.size_bytes) ? HiveRead::Valid : HiveRead::Invalid;
            }
        }
        return HiveRead::Unreadable;
    }
    if (s.kind != StoreKind::SystemVolume)
        return HiveRead::Missing;
    for (u32 attempt = 0; attempt < kHiveReadAttempts; ++attempt)
    {
        u64 got = 0;
        switch (s.ops.read(s.ops.ctx, path, buf, kHiveFileCap, &got))
        {
        case HiveFileRead::Missing:
            return HiveRead::Missing;
        case HiveFileRead::TooLarge:
            return HiveRead::Invalid;
        case HiveFileRead::Read:
            *len = got;
            return VerifyHive(buf, got) ? HiveRead::Valid : HiveRead::Invalid;
        case HiveFileRead::Unreadable:
            break;
        }
    }
    return HiveRead::Unreadable;
}

// True when a regular file may exist at `path` (a probe error counts as
// "may exist", so callers go on to read it and see Unreadable).
bool StoreHasFile(const Store& s, const char* path)
{
    if (s.kind == StoreKind::Fat32)
    {
        fat::DirEntry e;
        return fat::Fat32LookupPath(s.fat, path, &e) && (e.attributes & 0x10) == 0;
    }
    if (s.kind == StoreKind::SystemVolume)
        return s.ops.probe(s.ops.ctx, path) != HiveFileProbe::Absent;
    return false;
}

bool StoreRemove(const Store& s, const char* path)
{
    if (s.kind == StoreKind::Fat32)
        return fat::Fat32DeleteAtPath(s.fat, path);
    if (s.kind == StoreKind::SystemVolume)
        return s.ops.unlink(s.ops.ctx, path) != HiveUnlink::Failed;
    return false;
}

HiveReplace StoreReplace(const Store& s, const char* final_path, const char* staging_path, const char* bytes, u64 len)
{
    if (s.kind == StoreKind::Fat32)
    {
        switch (fat::Fat32ReplaceAtPathPreservingOld(s.fat, final_path, staging_path, bytes, len))
        {
        case fat::Fat32ReplaceStatus::Committed:
            return HiveReplace::Committed;
        case fat::Fat32ReplaceStatus::CommittedStagingRetained:
            return HiveReplace::CommittedStagingRetained;
        case fat::Fat32ReplaceStatus::OldPreserved:
            return HiveReplace::OldPreserved;
        case fat::Fat32ReplaceStatus::RecoveryStaged:
            return HiveReplace::RecoveryStaged;
        case fat::Fat32ReplaceStatus::Invalid:
            break;
        }
        return HiveReplace::Rejected;
    }
    if (s.kind == StoreKind::SystemVolume)
    {
        return HiveReplaceViaFileOps(s.ops, final_path, staging_path, bytes, len, g_hive_verify_buf,
                                     sizeof(g_hive_verify_buf));
    }
    return HiveReplace::Rejected;
}

bool ReplaceCommitted(HiveReplace r)
{
    return r == HiveReplace::Committed || r == HiveReplace::CommittedStagingRetained;
}

// Before the first version 2 save: copy a version 1 REGISTRY.HIV to a name of
// its own. True when that copy is on the disk, or there is no such file. Never
// touches a file that already has one of the names. Uses g_hive_disk_buf.
bool KeepLegacyHive(const Store& store)
{
    char* const old = g_hive_disk_buf;
    u64 len = 0;
    const HiveRead hive = ReadHiveFile(store, kHivePath, old, &len);
    if (hive == HiveRead::Unreadable)
        return false;
    if (hive != HiveRead::Valid || GetU32(old + 4) != kHiveVersionLegacyText)
        return true; // already replaced by a save that was cut off
    // Only this function writes the staging name, and REGISTRY.HIV still has all of it.
    if (StoreHasFile(store, kLegacyCopyStagingPath) && !StoreRemove(store, kLegacyCopyStagingPath))
        return false;
    for (const char* path : kLegacyCopyPaths)
    {
        if (!StoreHasFile(store, path))
            return ReplaceCommitted(StoreReplace(store, path, kLegacyCopyStagingPath, old, len));
        u64 kept_len = 0;
        if (ReadHiveFile(store, path, g_hive_verify_buf, &kept_len) == HiveRead::Valid &&
            BytewiseEqual(g_hive_verify_buf, kept_len, old, len))
            return true;
    }
    return false;
}

void WarnVolatileOnce()
{
    if (!g_volatile_warned)
    {
        g_volatile_warned = true;
        KLOG_WARN("win32/reg-hive", "no hive backing volume; registry is volatile this boot");
    }
}

} // namespace

void RegistryHiveLoad()
{
    if (sched::CurrentTask() != nullptr && sched::CurrentTask() == g_hive_mutex.owner)
    {
        return;
    }
    HiveMutexGuard guard;
    const Store store = ResolveStore(StoreKind::None);
    g_store_kind = store.kind;
    if (store.kind == StoreKind::None)
    {
        // A store that mounts later is adopted by RegistryHiveSave only
        // while it holds no hive (never overwritten blind).
        WarnVolatileOnce();
        return;
    }
    char* const buf = g_hive_io_buf;
    u64 n = 0;
    // REGISTRY.HIV is authoritative while it verifies: both names present
    // means a save stopped before its delete-old commit point (or only the
    // staging cleanup failed). REGISTRY.TMP is the recovery source only when
    // REGISTRY.HIV is missing or fails verification -- never when it merely
    // could not be read, since replacing it would destroy a possibly good
    // hive.
    const HiveRead hive = ReadHiveFile(store, kHivePath, buf, &n);
    if (hive == HiveRead::Unreadable)
    {
        g_persist_blocked = true;
        KLOG_WARN("win32/reg-hive", "REGISTRY.HIV unreadable; registry persistence disabled this boot");
        return;
    }
    bool from_staging = false;
    if (hive == HiveRead::Valid)
    {
        if (StoreHasFile(store, kHiveStagingPath) && !StoreRemove(store, kHiveStagingPath))
        {
            KLOG_WARN("win32/reg-hive", "REGISTRY.TMP stale cleanup deferred");
        }
    }
    else
    {
        const HiveRead staging = ReadHiveFile(store, kHiveStagingPath, buf, &n);
        if (staging == HiveRead::Unreadable)
        {
            // REGISTRY.TMP may be the only verified copy and its contents were
            // not applied: a later save would promote it and then overwrite
            // it with a pool that never saw them. Same rule as an unreadable
            // REGISTRY.HIV.
            g_persist_blocked = true;
            KLOG_WARN("win32/reg-hive", "REGISTRY.TMP unreadable; registry persistence disabled this boot");
            return;
        }
        if (staging != HiveRead::Valid)
        {
            // Keep both files: neither is verified, and deleting either could
            // destroy the only recoverable bytes. The next save supersedes
            // them with the live pool.
            if (hive == HiveRead::Invalid || staging != HiveRead::Missing)
                KLOG_WARN("win32/reg-hive", "no hive file passed verification; keeping REGISTRY.HIV/TMP");
            return; // first boot when both are missing
        }
        from_staging = true;
    }
    const char* payload = buf + kHiveHeaderBytes;
    const u64 payload_len = n - kHiveHeaderBytes;
    detail::SidecarReset();
    detail::DynKeysReset();
    const bool legacy_text = GetU32(buf + 4) == kHiveVersionLegacyText;
    const u32 rejected = ApplyPayload(payload, payload_len, legacy_text);
    if (rejected != 0)
    {
        // The rest of the hive is applied; the next save rewrites the file
        // from the live registry, so these records will not survive it.
        KLOG_WARN_V("win32/reg-hive", "hive records rejected at load (dropped at next save)", rejected);
    }
    // Seed g_last_payload so the first SetValueKey-driven save
    // doesn't write a no-op file. Recompute from the live pool —
    // round-tripping through FormatPayload normalises whitespace.
    // Not after a version 1 hive: the next save is to write version 2.
    g_disk_is_legacy = legacy_text;
    g_last_len = legacy_text ? 0 : FormatPayload(g_last_payload, kPayloadCap);
    if (from_staging)
    {
        // The staging bytes match REGISTRY.TMP exactly, so the replace
        // resumes that promotion: REGISTRY.HIV is rewritten and verified
        // before REGISTRY.TMP is dropped.
        if (!ReplaceCommitted(StoreReplace(store, kHivePath, kHiveStagingPath, buf, n)))
        {
            KLOG_WARN("win32/reg-hive", "applied REGISTRY.TMP recovery; promotion deferred");
        }
        arch::SerialWrite("[reg-hive] REGISTRY.TMP recovery applied\n");
        return;
    }
    arch::SerialWrite("[reg-hive] REGISTRY.HIV applied\n");
}

HiveSaveResult RegistryHiveSave()
{
    if (sched::CurrentTask() != nullptr && sched::CurrentTask() == g_hive_mutex.owner)
    {
        return HiveSaveResult::Failed; // re-entered from inside a save/load
    }
    HiveMutexGuard guard;
    if (g_persist_blocked)
    {
        return HiveSaveResult::Blocked; // load could not read REGISTRY.HIV; never overwrite it blind
    }
    const Store store = ResolveStore(g_store_kind);
    if (store.kind == StoreKind::None)
    {
        // No store this boot, or the latched one went away (never switch
        // backends mid-boot): the registry is volatile.
        return HiveSaveResult::NoVolume;
    }
    if (g_store_kind == StoreKind::None)
    {
        // A store that appeared after RegistryHiveLoad ran. Its hive (if
        // any) was never applied to the live pool, so writing would destroy
        // it: adopt the store only while it holds neither REGISTRY.HIV nor
        // REGISTRY.TMP, otherwise refuse persistence for this boot.
        g_store_kind = store.kind;
        u64 probe_len = 0;
        if (ReadHiveFile(store, kHivePath, g_hive_disk_buf, &probe_len) != HiveRead::Missing ||
            ReadHiveFile(store, kHiveStagingPath, g_hive_disk_buf, &probe_len) != HiveRead::Missing)
        {
            g_persist_blocked = true;
            KLOG_WARN("win32/reg-hive", "hive store mounted after load holds a hive; persistence disabled this boot");
            return HiveSaveResult::Blocked;
        }
    }
    char* const buf = g_hive_io_buf;
    const u64 payload_len = FormatPayload(buf + kHiveHeaderBytes, kPayloadCap);
    if (payload_len == 0)
    {
        return HiveSaveResult::Failed;
    }
    if (BytewiseEqual(buf + kHiveHeaderBytes, payload_len, g_last_payload, g_last_len))
    {
        return HiveSaveResult::Unchanged;
    }
    const u64 len = SealHive(buf, payload_len);
    // Never delete the live hive before its replacement is durable: the new
    // frame is created, read back and flushed at REGISTRY.TMP first, and
    // REGISTRY.HIV is only touched after that verified copy exists. A failed
    // create or a power cut at any step leaves either the old hive or the
    // verified staging copy, which RegistryHiveLoad recovers.
    //
    // The replace refuses a REGISTRY.TMP whose bytes differ from the new
    // frame (it may be the only durable copy), so clear the staging name
    // first without ever dropping the last verified copy:
    //   - REGISTRY.HIV verifies: REGISTRY.TMP is a stale leftover; delete it.
    //   - else REGISTRY.TMP verifies (REGISTRY.HIV missing or corrupt, e.g.
    //     after RecoveryStaged): promote it to REGISTRY.HIV first.
    //   - else neither verifies: nothing durable to protect; the live pool
    //     supersedes both.
    if (StoreHasFile(store, kHiveStagingPath))
    {
        char* const disk = g_hive_disk_buf;
        u64 disk_len = 0;
        const HiveRead hive = ReadHiveFile(store, kHivePath, disk, &disk_len);
        const HiveRead staging =
            hive == HiveRead::Valid ? HiveRead::Missing : ReadHiveFile(store, kHiveStagingPath, disk, &disk_len);
        if (hive == HiveRead::Unreadable || staging == HiveRead::Unreadable)
        {
            KLOG_WARN("win32/reg-hive", "REGISTRY.HIV save deferred; hive file unreadable");
            return HiveSaveResult::Failed;
        }
        if (staging == HiveRead::Valid)
        {
            if (!ReplaceCommitted(StoreReplace(store, kHivePath, kHiveStagingPath, disk, disk_len)))
            {
                KLOG_WARN("win32/reg-hive", "REGISTRY.HIV save deferred; REGISTRY.TMP promotion failed");
                return HiveSaveResult::Failed;
            }
        }
        else if (hive != HiveRead::Valid)
        {
            KLOG_WARN("win32/reg-hive", "superseding unverified REGISTRY.HIV/TMP with the live registry");
        }
        (void)StoreRemove(store, kHiveStagingPath);
    }
    if (g_disk_is_legacy && !KeepLegacyHive(store))
    {
        KLOG_WARN("win32/reg-hive", "REGISTRY.HIV not saved: cannot keep the version 1 file as REGISTRY.V1");
        return HiveSaveResult::Failed;
    }
    const HiveReplace replace = StoreReplace(store, kHivePath, kHiveStagingPath, buf, len);
    if (!ReplaceCommitted(replace))
    {
        // g_last_payload is left alone so the next mutation retries the
        // write. The in-RAM value change stands (Windows registry writes are
        // lazily flushed too); the disk copy is still the previous hive.
        if (replace == HiveReplace::OldPreserved)
            KLOG_WARN("win32/reg-hive", "REGISTRY.HIV save not staged; previous hive preserved");
        else if (replace == HiveReplace::RecoveryStaged)
            KLOG_WARN("win32/reg-hive", "REGISTRY.HIV commit failed; REGISTRY.TMP recovery retained");
        else
            KLOG_WARN("win32/reg-hive", "REGISTRY.HIV replacement rejected");
        return HiveSaveResult::Failed;
    }
    if (replace == HiveReplace::CommittedStagingRetained)
        KLOG_WARN("win32/reg-hive", "REGISTRY.HIV committed; REGISTRY.TMP cleanup deferred");
    for (u64 i = 0; i < payload_len; ++i)
    {
        g_last_payload[i] = buf[kHiveHeaderBytes + i];
    }
    g_last_len = payload_len;
    g_disk_is_legacy = false;
    return HiveSaveResult::Saved;
}

namespace
{

using WakeFn = void (*)();
constinit WakeFn g_lazy_wake = nullptr; // atomic
constinit u64 g_change_seq = 0;         // atomic; moves after each change is in the pool

// RegistryHiveLazyStep's own: only its one caller touches them.
constinit u64 g_lazy_saved_seq = 0;
constinit u64 g_lazy_due_ms = 0;
constinit u64 g_lazy_next_ms = 0; // no save before this
constinit bool g_lazy_pending = false;

} // namespace

void RegistryHiveSetLazyWriter(void (*wake)())
{
    __atomic_store_n(&g_lazy_wake, wake, __ATOMIC_RELEASE);
}

void RegistryHiveChanged()
{
    const WakeFn wake = __atomic_load_n(&g_lazy_wake, __ATOMIC_ACQUIRE);
    if (wake == nullptr)
    {
        (void)RegistryHiveSave();
        return;
    }
    __atomic_add_fetch(&g_change_seq, 1u, __ATOMIC_RELEASE);
    wake();
}

u64 RegistryHiveLazyStep(u64 now_ms)
{
    if (!g_lazy_pending)
    {
        if (__atomic_load_n(&g_change_seq, __ATOMIC_ACQUIRE) == g_lazy_saved_seq)
            return kHiveLazyIdle;
        g_lazy_pending = true;
        g_lazy_due_ms = now_ms + kHiveLazyDelayMs;
        if (g_lazy_due_ms < g_lazy_next_ms)
            g_lazy_due_ms = g_lazy_next_ms;
    }
    if (now_ms < g_lazy_due_ms)
        return g_lazy_due_ms - now_ms;

    // Read before the save: a change that comes while it runs may have missed it.
    const u64 seq = __atomic_load_n(&g_change_seq, __ATOMIC_ACQUIRE);
    if (RegistryHiveSave() == HiveSaveResult::Failed)
    {
        g_lazy_due_ms = now_ms + kHiveLazyRetryMs;
        return kHiveLazyRetryMs;
    }
    // Saved, or there is no store to save to in this boot.
    g_lazy_saved_seq = seq;
    g_lazy_next_ms = now_ms + kHiveLazyIntervalMs;
    g_lazy_pending = false;
    return __atomic_load_n(&g_change_seq, __ATOMIC_ACQUIRE) == seq ? kHiveLazyIdle : 0u;
}

void RegistryHiveSelfTest()
{
    using arch::SerialWrite;
    HiveMutexGuard guard;
    const Store store = ResolveStore(StoreKind::None);
    if (store.kind == StoreKind::None)
    {
        SerialWrite("[reg-hive] self-test SKIP: no hive store (FAT32 volume 0 or DuetFS system volume)\n");
        return;
    }

    // Round-trip a synthetic snapshot through FormatPayload +
    // ApplyPayload entirely in memory. Doesn't touch the on-disk
    // hive — the operator's saved values are preserved.

    // Snapshot the current pool into static storage (guarded by g_hive_mutex,
    // never on the kernel stack) so we can restore it after the round-trip.
    static detail::HiveSnapshot saved[detail::kSidecarPoolSize];
    for (u32 i = 0; i < detail::kSidecarPoolSize; ++i)
    {
        detail::SidecarSnapshotAt(i, &saved[i]);
    }
    detail::SidecarReset();

    // Plant a known probe — a REG_DWORD (type=4, 4 bytes) unde
    // the always-present HKLM CurrentVersion key. The data is a
    // distinctive bit pattern so a memcmp gap stands out in
    // failure mode logs.
    detail::HiveSnapshot probe{};
    probe.active = true;
    probe.tombstone = false;
    probe.root = kHkeyLocalMachine;
    {
        const char* p = "Software\\Microsoft\\Windows NT\\CurrentVersion";
        u32 i = 0;
        for (; p[i] != '\0' && i + 1 < sizeof(probe.path); ++i)
        {
            probe.path[i] = p[i];
        }
        probe.path[i] = '\0';
    }
    {
        const char* n = "DuetOSHiveProbe";
        u32 i = 0;
        for (; n[i] != '\0' && i + 1 < sizeof(probe.name); ++i)
        {
            probe.name[i] = n[i];
        }
        probe.name[i] = '\0';
    }
    probe.type = kRegDword;
    probe.size = 4;
    probe.data[0] = 0xDE;
    probe.data[1] = 0xAD;
    probe.data[2] = 0xBE;
    probe.data[3] = 0xEF;
    const bool restored = detail::SidecarRestoreOne(&probe);

    bool ok = restored;
    if (!ok)
    {
        SerialWrite("[reg-hive] self-test FAILED: SidecarRestoreOne refused probe\n");
    }

    char scratch[2048];
    const u64 fmt_len = FormatPayload(scratch, sizeof(scratch));
    if (fmt_len == 0)
    {
        ok = false;
        SerialWrite("[reg-hive] self-test FAILED: FormatPayload empty\n");
    }

    // Wipe the pool again, then re-apply the payload — the probe
    // slot should come back identically.
    detail::SidecarReset();
    ApplyPayload(scratch, fmt_len, false);

    detail::HiveSnapshot back{};
    bool found_probe = false;
    for (u32 i = 0; i < detail::kSidecarPoolSize; ++i)
    {
        detail::HiveSnapshot s{};
        if (!detail::SidecarSnapshotAt(i, &s) || !s.active)
        {
            continue;
        }
        if (s.root != kHkeyLocalMachine)
        {
            continue;
        }
        // Match by name only — there's just one probe.
        bool name_match = true;
        for (u32 k = 0; k < sizeof(probe.name); ++k)
        {
            if (s.name[k] != probe.name[k])
            {
                name_match = false;
                break;
            }
            if (probe.name[k] == '\0')
            {
                break;
            }
        }
        if (!name_match)
        {
            continue;
        }
        back = s;
        found_probe = true;
        break;
    }
    if (!found_probe)
    {
        ok = false;
        SerialWrite("[reg-hive] self-test FAILED: probe missing after round-trip\n");
    }
    else if (back.type != probe.type || back.size != probe.size || back.data[0] != 0xDE || back.data[1] != 0xAD ||
             back.data[2] != 0xBE || back.data[3] != 0xEF)
    {
        ok = false;
        SerialWrite("[reg-hive] self-test FAILED: probe payload mismatch after round-trip\n");
    }

    // Restore the original pool.
    detail::SidecarReset();
    for (u32 i = 0; i < detail::kSidecarPoolSize; ++i)
    {
        if (saved[i].active)
        {
            detail::SidecarRestoreOne(&saved[i]);
        }
    }

    // DuetFS system-volume backend: one verified replace on scratch names
    // (never the operator's REGISTRY.HIV/TMP), read back, then removed.
    if (ok && store.kind == StoreKind::SystemVolume)
    {
        constexpr const char kTestHive[] = "REGTEST.HIV";
        constexpr const char kTestStaging[] = "REGTEST.TMP";
        constexpr const char kTestPayload[] = "# reg-hive store self-test\n";
        char* const frame = g_hive_disk_buf;
        const u64 payload_len = sizeof(kTestPayload) - 1;
        for (u64 i = 0; i < payload_len; ++i)
            frame[kHiveHeaderBytes + i] = kTestPayload[i];
        const u64 frame_len = SealHive(frame, payload_len);
        (void)StoreRemove(store, kTestStaging); // a leftover from an interrupted self-test
        u64 back_len = 0;
        if (!ReplaceCommitted(StoreReplace(store, kTestHive, kTestStaging, frame, frame_len)) ||
            ReadHiveFile(store, kTestHive, g_hive_io_buf, &back_len) != HiveRead::Valid || back_len != frame_len)
        {
            ok = false;
            SerialWrite("[reg-hive] self-test FAILED: DuetFS system-volume store round-trip\n");
        }
        (void)StoreRemove(store, kTestHive);
        (void)StoreRemove(store, kTestStaging);
        if (ok)
            SerialWrite("[reg-hive] self-test OK (DuetFS system-volume store round-trip)\n");
    }

    SerialWrite(ok ? "[reg-hive] self-test OK (sidecar round-trip via REGISTRY.HIV format)\n"
                   : "[reg-hive] self-test FAILED\n");
}

void RegistryHiveSetSystemStore(HiveSystemStoreResolver resolve)
{
    HiveMutexGuard guard;
    g_sysvol_resolve = resolve;
}

} // namespace duetos::subsystems::win32::registry
