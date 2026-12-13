/*
 * DuetOS — file-canary self-defense: implementation.
 *
 * See canary.h for the threat-model rationale and the public
 * API. This TU owns:
 *
 *   - The static canary registry (`kCanaryPaths`,
 *     `kCanarySuspiciousExtensions`).
 *   - The case-insensitive ASCII matchers used by the syscall
 *     hooks.
 *   - The Trip path that bumps the global stats, the
 *     `CanaryFileTouched` health counter, and flags the current
 *     task for kill.
 */

#include "security/canary.h"

#include "arch/x86_64/serial.h"
#include "diag/runtime_checker.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/event_ring.h"
#include "security/ir_runbook.h"
#include "util/random.h"

#if defined(_MSC_VER)
#include <atomic>
#endif

namespace duetos::security
{

namespace
{

// Canary path / leaf-name registry. v0 list is a mix of:
//   - High-value-looking filenames a ransomware enumerator is
//     likely to prioritise ("wallet.dat", "passwords.txt").
//   - DuetOS-native sentinel paths nothing legitimate ever
//     touches ("/canary/", "DUETOS_CANARY.DAT").
//   - System-ish names that any ransomware blindly walking
//     directories would hit before getting deep into user data
//     ("DO_NOT_DELETE.txt", "boot.ini.bak", etc).
//
// Match rules: a string matches if (a) it equals a full-path
// entry verbatim, (b) its basename equals a leaf entry, or
// (c) it begins with a prefix entry. Each entry's role is
// recorded in the comment column below; the matcher itself
// doesn't care, it tries all three rules against every entry.
//
// Keeping the list small (≤ 32 entries) so the per-syscall
// O(N) walk stays cheap. A future v1 can grow this to a
// hash-set if the registry expands materially.
constexpr const char* kCanaryPaths[] = {
    // Boot-process canaries (DuetOS-native sentinels)
    "/canary/",
    "DUETOS_CANARY.DAT",
    "DO_NOT_DELETE.TXT",
    // Common ransomware-bait names — short enough to fit FAT32
    // 8.3 plus a few longer-form duplicates.
    "WALLET.DAT",
    "PASSWORDS.TXT",
    "PASSWORD.TXT",
    "BACKUP.ZIP",
    "ID_RSA",
    "PAYROLL.XLS",
    "INVOICES.PDF",
    "SECRET.TXT",
    // ~/Documents/IMPORTANT.* style
    "IMPORTANT.DOC",
    "IMPORTANT.DOCX",
    "IMPORTANT.TXT",
    // Sentinel-only: a path nothing legitimate writes to.
    "DUETOS_HONEY",
};

constexpr u32 kCanaryPathCount = sizeof(kCanaryPaths) / sizeof(kCanaryPaths[0]);

// Suspicious extensions — the trailing `.<ext>` substring of a
// path the canary wall treats as "this is a ransomware encrypt-
// output file". List sourced from observed real-world
// ransomware families (Locky, WannaCry, Crysis, Maze, ...) —
// the common pattern is a non-standard extension that
// legitimate apps never emit.
//
// Lower-case (matcher is case-insensitive). Each entry includes
// the leading dot so a full-path match against "boot.ini" never
// trips ".ini" by accident — only the explicit suffix forms.
constexpr const char* kCanarySuspiciousExtensions[] = {
    ".locked", ".encrypted", ".crypto", ".crypt", ".crypted", ".enc", ".encrypt", ".lock",    ".ransom",
    ".wcry",   ".wncry",     ".cerber", ".thor",  ".aes",     ".rsa", ".pay",     ".paymrts", ".doxxed",
};

constexpr u32 kCanaryExtCount = sizeof(kCanarySuspiciousExtensions) / sizeof(kCanarySuspiciousExtensions[0]);

constinit CanaryStats g_stats = {};

void AtomicIncRelaxed(u64* counter)
{
#if defined(_MSC_VER)
    std::atomic_ref<u64>(*counter).fetch_add(1ULL, std::memory_order_relaxed);
#else
    __atomic_fetch_add(counter, 1ULL, __ATOMIC_RELAXED);
#endif
}

// ---- ASCII helpers (kernel TU; <cctype> is user-land). ----
constexpr char AsciiToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

constexpr bool AsciiEqIcase(char a, char b)
{
    return AsciiToLower(a) == AsciiToLower(b);
}

// Length of a NUL-terminated C string, capped to avoid runaway
// walks on a corrupt path. 4 KiB is well above any legitimate
// file path the kernel sees.
u64 BoundedStrlen(const char* s)
{
    constexpr u64 kCap = 4096;
    if (s == nullptr)
        return 0;
    u64 n = 0;
    while (n < kCap && s[n] != '\0')
        ++n;
    return n;
}

// True if `s` equals `t` case-insensitively over their full
// length. Both must be NUL-terminated. nullptrs / empty strings
// never match.
bool StrEqIcase(const char* s, const char* t)
{
    if (s == nullptr || t == nullptr)
        return false;
    while (*s != '\0' && *t != '\0')
    {
        if (!AsciiEqIcase(*s, *t))
            return false;
        ++s;
        ++t;
    }
    return *s == '\0' && *t == '\0';
}

// True if `s` begins with `prefix` case-insensitively. Empty
// prefix matches anything (including empty string); the matcher
// guards against that at registry-level — entries are never
// empty.
bool StartsWithIcase(const char* s, const char* prefix)
{
    if (s == nullptr || prefix == nullptr)
        return false;
    while (*prefix != '\0')
    {
        if (*s == '\0' || !AsciiEqIcase(*s, *prefix))
            return false;
        ++s;
        ++prefix;
    }
    return true;
}

// True if `s` ends with `suffix` case-insensitively. Both must
// be NUL-terminated. Empty suffix returns true (consistent with
// std::string::ends_with on an empty arg); registry never
// supplies empty suffixes, so the corner case is safe.
bool EndsWithIcase(const char* s, const char* suffix)
{
    if (s == nullptr || suffix == nullptr)
        return false;
    const u64 sl = BoundedStrlen(s);
    const u64 sx = BoundedStrlen(suffix);
    if (sx > sl)
        return false;
    const char* tail = s + (sl - sx);
    return StrEqIcase(tail, suffix);
}

// Normalize path for canary/persistence matching:
// - Map '\\' to '/'
// - Collapse repeated '/' runs to a single '/'
// - Strip redundant '/.' segments
// Bounded to `cap` bytes (never overflows caller buffer). Returns output length.
u64 NormalizeMatchPath(const char* raw, char* out, u64 cap)
{
    if (raw == nullptr || out == nullptr || cap == 0)
        return 0;
    constexpr u64 kRawScanCap = 4096;
    u64 wi = 0;
    u64 ri = 0;
    while (ri < kRawScanCap && raw[ri] != '\0' && wi + 1 < cap)
    {
        char c = raw[ri++];
        if (c == '\\')
            c = '/';
        if (c == '/')
        {
            // Skip repeated slashes.
            while (ri < kRawScanCap && (raw[ri] == '/' || raw[ri] == '\\'))
                ++ri;
            // Collapse "/./" or trailing "/." segments cleanly.
            while (ri < kRawScanCap && raw[ri] == '.' &&
                   (ri + 1 >= kRawScanCap || raw[ri + 1] == '\0' || raw[ri + 1] == '/' || raw[ri + 1] == '\\'))
            {
                ++ri;
                while (ri < kRawScanCap && (raw[ri] == '/' || raw[ri] == '\\'))
                    ++ri;
            }
            if (wi == 0 || out[wi - 1] != '/')
                out[wi++] = '/';
            continue;
        }
        // Collapse leading "./" on relative paths as well.
        if (wi == 0 && c == '.' && (raw[ri] == '/' || raw[ri] == '\\'))
        {
            while (ri < kRawScanCap && (raw[ri] == '/' || raw[ri] == '\\'))
                ++ri;
            continue;
        }
        out[wi++] = c;
    }
    out[wi] = '\0';
    return wi;
}

// Return a pointer to the basename inside `path` — skipping trailing
// '/' or '\\' so "/disk/0/wallet.dat/" still resolves to "wallet.dat".
const char* PathBasenameNoTrailingSlash(const char* path, char* scratch, u64 scratch_cap)
{
    if (path == nullptr || scratch == nullptr || scratch_cap == 0)
        return "";
    const u64 len = BoundedStrlen(path);
    u64 end = len;
    while (end > 0 && (path[end - 1] == '/' || path[end - 1] == '\\'))
        --end;
    u64 start = end;
    while (start > 0 && path[start - 1] != '/' && path[start - 1] != '\\')
        --start;
    u64 take = end - start;
    if (take >= scratch_cap)
        take = scratch_cap - 1;
    for (u64 i = 0; i < take; ++i)
        scratch[i] = path[start + i];
    scratch[take] = '\0';
    return scratch;
}

// ===================================================================
// Per-boot dynamic canary names.
// ===================================================================
//
// 4 slots × 32 bytes/slot = 128 bytes of mutable storage. Each
// slot holds a string of the form "DUETOS_HONEY_<8 hex chars>.DAT"
// where the hex bytes come from the kernel entropy pool. Slot
// strings are populated by `CanaryInit`; before that they are
// empty (matchers walk past them harmlessly).
//
// Why four slots: enough to make the attacker's pre-compute
// strategy impractical (4 × 32-bit = 128 bits of canary entropy
// per boot) while keeping the per-syscall match O(1) walks
// short.
constexpr u32 kDynamicCanarySlots = 4;
constexpr u32 kDynamicCanaryNameCap = 32;
constinit char g_dynamic_canary_names[kDynamicCanarySlots][kDynamicCanaryNameCap] = {};
constinit bool g_canary_init_run = false;

void RenderHexNibble(char* out, u8 nibble)
{
    if (nibble < 10)
        *out = static_cast<char>('0' + nibble);
    else
        *out = static_cast<char>('A' + (nibble - 10));
}

void RenderDynamicCanaryName(char* out, u32 cap, u32 slot_random_low)
{
    constexpr const char kPrefix[] = "DUETOS_HONEY_";
    constexpr const char kSuffix[] = ".DAT";
    constexpr u32 kPrefixLen = sizeof(kPrefix) - 1; // 13
    constexpr u32 kHexLen = 8;
    constexpr u32 kSuffixLen = sizeof(kSuffix) - 1; // 4
    if (cap < kPrefixLen + kHexLen + kSuffixLen + 1)
    {
        if (cap > 0)
            out[0] = '\0';
        return;
    }
    u32 oi = 0;
    for (u32 i = 0; i < kPrefixLen; ++i)
        out[oi++] = kPrefix[i];
    for (i32 nb = 7; nb >= 0; --nb)
    {
        const u8 nibble = static_cast<u8>((slot_random_low >> (nb * 4)) & 0x0F);
        RenderHexNibble(&out[oi++], nibble);
    }
    for (u32 i = 0; i < kSuffixLen; ++i)
        out[oi++] = kSuffix[i];
    out[oi] = '\0';
}

// ===================================================================
// Persistence-drop detector state.
// ===================================================================
//
// Persistence-equivalent paths a typical malware survival shim
// drops files into. Format mirrors the canary list — exact path
// or prefix entry, leaf-or-full-path matching. The set covers:
//   - Linux init / systemd lookalikes.
//   - DuetOS native autostart conventions.
//   - Win32 registry "Run" key paths (the registry surface is
//     a path namespace inside DuetOS — see kernel/subsystems/
//     win32/registry.cpp).
//   - Boot-config files that survive reboot. The DuetOS boot chain and
//     trust files (/boot/**, GUARD.DAT, TPMBASE.DAT, ...) are not listed
//     here: PersistenceMatchesPath matches them through
//     fs::PathIsSystemReservedShape, the predicate the FAT32 gate uses.
constexpr const char* kPersistencePaths[] = {
    "/etc/init.d/",
    "/etc/rc.d/",
    "/etc/systemd/",
    "/.duetos/autostart/",
    "/.duetos/services/",
    "/init.cfg",
    "/boot.ini",
    "BOOT.INI",
    "/duetos/run/",
    // Win32 registry-equivalent paths the registry subsystem
    // exposes through the canonical "/registry/<HIVE>/..." VFS
    // overlay. Standard "Run" autostart locations.
    "/registry/HKLM/Software/Microsoft/Windows/CurrentVersion/Run",
    "/registry/HKCU/Software/Microsoft/Windows/CurrentVersion/Run",
    "/registry/HKLM/System/CurrentControlSet/Services/",
    // Sentinel name nothing legitimate writes to.
    "DUETOS_AUTOSTART",
};

constexpr u32 kPersistencePathCount = sizeof(kPersistencePaths) / sizeof(kPersistencePaths[0]);

// Written by PersistenceSetMode (policy profile apply / restore, attack-sim
// and purple-team save/restore) on one CPU while file-write paths on other
// CPUs read it in PersistenceNote. Every access goes through the relaxed
// atomic helpers below: the mode is a standalone flag, publishes no other
// data, so no ordering beyond atomicity is needed.
// Stored as the enum's u8 underlying type because the GCC/Clang __atomic
// builtins accept only integer and pointer operands, not scoped enums.
constinit u8 g_persistence_mode = static_cast<u8>(PersistenceMode::Advisory);
constinit PersistenceStats g_persistence_stats = {};

PersistenceMode LoadPersistenceModeRelaxed()
{
#if defined(_MSC_VER)
    return static_cast<PersistenceMode>(std::atomic_ref<u8>(g_persistence_mode).load(std::memory_order_relaxed));
#else
    return static_cast<PersistenceMode>(__atomic_load_n(&g_persistence_mode, __ATOMIC_RELAXED));
#endif
}

void StorePersistenceModeRelaxed(PersistenceMode m)
{
#if defined(_MSC_VER)
    std::atomic_ref<u8>(g_persistence_mode).store(static_cast<u8>(m), std::memory_order_relaxed);
#else
    __atomic_store_n(&g_persistence_mode, static_cast<u8>(m), __ATOMIC_RELAXED);
#endif
}

} // namespace

bool CanaryMatchesPath(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    char norm[1024];
    const u64 norm_len = NormalizeMatchPath(path, norm, sizeof(norm));
    if (norm_len == 0)
        return false;
    char leaf_buf[256];
    const char* leaf = PathBasenameNoTrailingSlash(norm, leaf_buf, sizeof(leaf_buf));
    // Static registry first.
    for (u32 i = 0; i < kCanaryPathCount; ++i)
    {
        const char* entry = kCanaryPaths[i];
        if (entry == nullptr || entry[0] == '\0')
            continue;
        // Whole-path / whole-leaf compare (covers absolute
        // canaries like "/canary/" used as full path AND short
        // 8.3 leaf forms like "WALLET.DAT").
        if (StrEqIcase(norm, entry) || (leaf[0] != '\0' && StrEqIcase(leaf, entry)))
            return true;
        // Prefix compare (e.g. "/canary/" prefix matches
        // "/canary/anything-here.txt").
        if (StartsWithIcase(norm, entry))
            return true;
    }
    // Per-boot dynamic registry. Only meaningful after CanaryInit
    // has run; before that the slots are empty strings and the
    // StrEqIcase guards short-circuit.
    for (u32 i = 0; i < kDynamicCanarySlots; ++i)
    {
        const char* entry = g_dynamic_canary_names[i];
        if (entry[0] == '\0')
            continue;
        if (StrEqIcase(norm, entry) || (leaf[0] != '\0' && StrEqIcase(leaf, entry)))
            return true;
    }
    return false;
}

bool CanaryMatchesSuspiciousExtension(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    char norm[1024];
    if (NormalizeMatchPath(path, norm, sizeof(norm)) == 0)
        return false;
    char leaf_buf[256];
    const char* leaf = PathBasenameNoTrailingSlash(norm, leaf_buf, sizeof(leaf_buf));
    for (u32 i = 0; i < kCanaryExtCount; ++i)
    {
        const char* ext = kCanarySuspiciousExtensions[i];
        if (ext == nullptr || ext[0] == '\0')
            continue;
        if (EndsWithIcase(norm, ext) || (leaf[0] != '\0' && EndsWithIcase(leaf, ext)))
            return true;
    }
    return false;
}

void CanaryTrip(const char* path, const char* op)
{
    AtomicIncRelaxed(&g_stats.trips_total);
    arch::SerialWrite("[canary] TRIP op=");
    arch::SerialWrite(op != nullptr ? op : "?");
    arch::SerialWrite(" path=\"");
    arch::SerialWrite(path != nullptr ? path : "<null>");
    arch::SerialWrite("\" — terminating caller (canary file touched)\n");
    // Route through the runtime-checker note so the
    // CanaryFileTouched per-issue counter, last-issue tracking
    // and standard log line stay consistent with the periodic-
    // scan detectors. The Report-side log line is at Warn level
    // and includes the HealthIssueName.
    ::duetos::core::RuntimeCheckerNoteCanaryFileTouched();
    ::duetos::core::Process* p = ::duetos::core::CurrentProcess();
    const u32 pid = (p != nullptr) ? static_cast<u32>(p->pid) : 0u;
    EventRingPublishKind(EventKind::CanaryTouch, pid, 0, 0, op != nullptr ? op : "?");
    IrRunbookEmit(EventKind::CanaryTouch, pid);
    sched::FlagCurrentForKill(sched::KillReason::CanaryFileTouched);
}

bool CanaryCheck(const char* path, const char* op)
{
    if (CanaryMatchesPath(path))
    {
        AtomicIncRelaxed(&g_stats.trips_path);
        CanaryTrip(path, op);
        return true;
    }
    if (CanaryMatchesSuspiciousExtension(path))
    {
        AtomicIncRelaxed(&g_stats.trips_suspicious);
        CanaryTrip(path, op);
        return true;
    }
    return false;
}

const CanaryStats& CanaryStatsRead()
{
    return g_stats;
}

void CanaryInit()
{
    if (g_canary_init_run)
        return;
    // Pull entropy and render it as ASCII into the four dynamic
    // canary slots. We use the LOW 32 bits of two RandomU64
    // draws (one draw per two slots) to keep the entropy
    // budget reasonable. Even if RandomU64 falls back to
    // splitmix64 (no RDRAND/RDSEED) the slot names aren't
    // pre-computable from the kernel binary alone — splitmix64
    // is seeded from TSC / HPET at RandomInit and an attacker
    // doesn't see those values.
    const u64 r0 = ::duetos::core::RandomU64();
    const u64 r1 = ::duetos::core::RandomU64();
    const u32 lows[kDynamicCanarySlots] = {
        static_cast<u32>(r0 & 0xFFFFFFFFu),
        static_cast<u32>((r0 >> 32) & 0xFFFFFFFFu),
        static_cast<u32>(r1 & 0xFFFFFFFFu),
        static_cast<u32>((r1 >> 32) & 0xFFFFFFFFu),
    };
    for (u32 i = 0; i < kDynamicCanarySlots; ++i)
    {
        RenderDynamicCanaryName(g_dynamic_canary_names[i], kDynamicCanaryNameCap, lows[i]);
    }
    g_canary_init_run = true;
    arch::SerialWrite("[canary] CanaryInit: ");
    arch::SerialWriteHex(static_cast<u64>(kDynamicCanarySlots));
    arch::SerialWrite(" dynamic canaries seeded — names withheld from log\n");
}

// ===================================================================
// Persistence-drop detector — implementation.
// ===================================================================

bool PersistenceMatchesPath(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    // The system-reserved set (/boot/**, GUARD.DAT, TPMBASE.DAT, SEALKEY.DAT,
    // AUTH.DUE and their temp names) is the most durable persistence target
    // there is. Matched by the same predicate the FAT32 mutators enforce
    // (fs/system_reserved.h), so the two lists cannot drift; the detector is
    // volume-agnostic, the FAT32 gate refuses on the system volume.
    if (fs::PathIsSystemReservedShape(path))
        return true;
    char norm[1024];
    if (NormalizeMatchPath(path, norm, sizeof(norm)) == 0)
        return false;
    char leaf_buf[256];
    const char* leaf = PathBasenameNoTrailingSlash(norm, leaf_buf, sizeof(leaf_buf));
    for (u32 i = 0; i < kPersistencePathCount; ++i)
    {
        const char* entry = kPersistencePaths[i];
        if (entry == nullptr || entry[0] == '\0')
            continue;
        if (StrEqIcase(norm, entry) || (leaf[0] != '\0' && StrEqIcase(leaf, entry)))
            return true;
        if (StartsWithIcase(norm, entry))
            return true;
    }
    return false;
}

bool PersistenceNote(const char* path, const char* op)
{
    AtomicIncRelaxed(&g_persistence_stats.notes_total);
    // One snapshot drives the log line, the event payload and the verdict, so
    // a concurrent mode flip cannot log DENY and then let the write through.
    const bool deny = LoadPersistenceModeRelaxed() == PersistenceMode::Deny;
    arch::SerialWrite("[persistence] ");
    arch::SerialWrite(deny ? "DENY" : "ADVISORY");
    arch::SerialWrite(" op=");
    arch::SerialWrite(op != nullptr ? op : "?");
    arch::SerialWrite(" path=\"");
    arch::SerialWrite(path != nullptr ? path : "<null>");
    arch::SerialWrite("\"\n");
    ::duetos::core::RuntimeCheckerNotePersistenceDrop();
    ::duetos::core::Process* p = ::duetos::core::CurrentProcess();
    const u32 pid = (p != nullptr) ? static_cast<u32>(p->pid) : 0u;
    EventRingPublishKind(EventKind::PersistenceDrop, pid, static_cast<u64>(deny ? 1u : 0u), 0,
                         op != nullptr ? op : "?");
    IrRunbookEmit(EventKind::PersistenceDrop, pid);
    if (deny)
    {
        AtomicIncRelaxed(&g_persistence_stats.notes_denied);
        sched::FlagCurrentForKill(sched::KillReason::PersistenceDrop);
        return true;
    }
    AtomicIncRelaxed(&g_persistence_stats.notes_advisory);
    return false;
}

bool PersistenceCheck(const char* path, const char* op)
{
    if (!PersistenceMatchesPath(path))
        return false;
    return PersistenceNote(path, op);
}

PersistenceMode PersistenceModeRead()
{
    return LoadPersistenceModeRelaxed();
}

void PersistenceSetMode(PersistenceMode m)
{
    if (LoadPersistenceModeRelaxed() == m)
        return;
    arch::SerialWrite("[persistence] mode -> ");
    arch::SerialWrite(m == PersistenceMode::Deny ? "Deny" : "Advisory");
    arch::SerialWrite("\n");
    StorePersistenceModeRelaxed(m);
}

const PersistenceStats& PersistenceStatsRead()
{
    return g_persistence_stats;
}

} // namespace duetos::security
