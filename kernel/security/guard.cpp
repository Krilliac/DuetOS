/*
 * DuetOS — security guard: implementation.
 *
 * Companion to guard.h — see there for the guard mode enum
 * (Off / Audit / Enforce), the policy update API, and the
 * subsystem hooks (image-load gate, sensitive-LBA write
 * gate).
 *
 * WHAT
 *   Centralised security policy point. Every PE / ELF load
 *   passes through `GuardCheckImageLoad`; every block-layer
 *   write to a "sensitive" LBA range (boot sector, GPT, NVMe
 *   IDENTIFY mirror) passes through `GuardCheckBlockWrite`.
 *   Each gate either allows, audit-logs, or denies based on
 *   the current mode + the AttackSim escalation state.
 *
 * HOW
 *   Mode is a single atomic enum, mutable from the shell
 *   `guard` command. AttackSim runs flip the mode to Enforce
 *   (image guard) and Deny (block-write guard) so subsequent
 *   adversarial probes hit the same denial path real attacks
 *   would.
 *
 *   Sensitive-LBA table is built at boot from the GPT parser
 *   + a hand-coded list of NVMe/AHCI metadata regions.
 */

#include "security/guard.h"
#include "security/guard_boot_policy.h"
#include "security/guard_exploit_load.h"
#include "security/guard_image_digest.h"
#include "security/guard_pe_imports.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/traps.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/event_ring.h"
#include "security/exception_id.h"
#include "security/guard_preauth.h"
#include "security/guard_prompt_screen.h"
#include "security/ir_runbook.h"
#include "core/boot_cmdline.h"
#include "debug/probes.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "time/tick.h"
#include "crypto/sha256.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "util/types.h"
#include "drivers/input/hid_console.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "security/auth.h"
#include "security/login.h"
#include "drivers/video/framebuffer.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "fs/tmpfs.h"

// Bounds of the kernel's read-only image (kernel/arch/x86_64/linker.ld).
// Bytes inside [_rodata_start, _rodata_end) were compiled into the kernel
// and are mapped read-only; see guard_boot_policy.h for how the gate uses
// that provenance.
extern "C" const duetos::u8 _rodata_start[];
extern "C" const duetos::u8 _rodata_end[];

namespace duetos::security
{

namespace
{

// ---------------------------------------------------------------
// Mutable state. Single-threaded access is the common case (load
// chain runs serially inside a spawner); minor counter races are
// tolerated — the numbers are a human-readable status indicator,
// not a policy input.
// ---------------------------------------------------------------

// Enforce until GuardInit resolves the boot mode (A-S8): a gate that runs
// before init must not fall back to "log and allow".
constinit u8 g_mode_raw = static_cast<u8>(Mode::Enforce);
// How GuardInit chose the boot mode; read by the default-mode self-test.
constinit GuardBootModeSource g_boot_mode_source = GuardBootModeSource::Default;
constinit u64 g_scan_count = 0;
constinit u64 g_allow_count = 0;
constinit u64 g_warn_count = 0;
constinit u64 g_deny_count = 0;
constinit Report g_last_report = {};
constinit bool g_init_done = false;

// True while `PromptUser` is blocked on a user decision. Read by
// `GuardPromptActive()` (public), lock-free. Claimed with an atomic exchange
// (one prompt at a time) and released by the owning PromptUser's RAII guard.
// What is on the screen meanwhile is guard_prompt_screen.h's business.
constinit bool g_prompt_active = false;
// Other kernel prompts that read the keyboard now, or wait for this one to end
// (GuardPromptHoldOffBegin, GuardPromptHoldOffRaise).
constinit u32 g_prompt_hold_offs = 0;
// Until this tick no program raises a prompt (kProgramPromptQuietTicks).
// Written by the prompt that is up, read by the next one: g_prompt_active
// orders the two.
constinit u64 g_program_prompts_quiet_until = 0;

// Operator exception list, keyed by SHA-256 image digest. A digest
// that landed here — because the user answered "always" at a
// prompt, or because the operator seeded it on the boot cmdline —
// short-circuits Inspect -> Allow.
//
// Scoped to the digest, never the path: `/UNITYPLA.DLL` is a label
// an attacker can reuse by dropping a different file at that path,
// whereas the digest names the exact bytes the operator saw. See
// `security/exception_id.h` and wiki/security/Security-Exceptions.md.
//
// Capacity is static so the list works without kmalloc.
// 256 entries * 32 bytes = 8 KiB BSS.
constexpr u32 kMaxAllowed = kMaxGuardAllowedDigests;
constinit GuardAllowlist g_allowlist = {};
constinit sync::SpinLock g_allowlist_lock = {};
constinit sync::AdaptiveMutex g_persist_mutex = {};

// Per-Image Exploit Guard mitigation policy table (static capacity, no kmalloc).
constinit ImageMitigationTable g_mitigation_table = {};
constinit sync::SpinLock g_mitigation_lock = {};

// Wave 25: Deep Per-Image Exploit Guard policy table (SHA-256 / basename keyed).
constinit ExploitGuardTable g_exploit_table = {};
constinit sync::SpinLock g_exploit_lock = {};
// Private table for the self-test's Exploit Guard legs, so a runtime
// `guard test` never installs rules in, or counts hits against, the live
// table. g_exploit_selftest_lock is held for the whole time it is in use.
constinit ExploitGuardTable g_exploit_selftest_table = {};
constinit sync::SpinLock g_exploit_selftest_lock = {};

// True once a cmdline-seeded exception is in force. `guard status`
// and the boot log surface this so an operator can never mistake a
// pre-authorised boot for a clean one.
constinit u32 g_cmdline_seeded = 0;

// In-memory backing store: RamVol, not the legacy flat tmpfs tier.
//
// tmpfs slots cap at kTmpFsContentMax (512 bytes) — seven 65-byte
// digest lines — while this table holds 256. The previous code
// handed `TmpFsWrite` a 16 KiB buffer and let it truncate, which
// silently dropped every entry past the seventh AND cut the last
// surviving line mid-digest, so the reload skipped it too. RamVol
// is the project's designated un-capped writable RAM tier (see the
// RamVol block in `fs/tmpfs.h`, which says in as many words that
// the legacy cap can never grow and RamVol is the path instead),
// it is quota'd, and `RamVolInit` runs long before `GuardInit`.
//
// Cross-reboot persistence: `GUARD.DAT` on the DuetOS-owned FAT32
// volume (see `SaveDiskExceptions` / `LoadDiskExceptions` below).
// The disk file is loaded by `GuardLoadDiskExceptions()` after FAT32
// is probed, and updated on every `GuardRememberAllow` /
// `GuardForgetException`.
constexpr const char* kAllowlistPath = "/run/guard-allowed";

// On-disk exception file. Simple flat format: raw 32-byte SHA-256
// digests concatenated. No header, no padding — the file size is
// always a multiple of 32. Stored on the first DuetOS-owned FAT32
// volume (kDuetOsVolumeId + "DUETOS" label).
constexpr const char* kDiskAllowlistFile = "GUARD.DAT";

// True once the on-disk file has been loaded. Prevents a second
// load from doubling every entry.
constinit bool g_disk_loaded = false;

// Boot cmdline token that pre-authorises images without a human at
// the console. Repeatable, and each occurrence takes a comma-
// separated list of 64-char hex SHA-256 digests:
//
//   guard-allow=<hex64>[,<hex64>...]
//
// Deliberately NOT a blanket "allow everything" switch: every
// digest names one exact image, unknown images still hit the
// normal heuristics, and a Warn image with no matching digest is
// still default-denied on prompt timeout.
// (kCmdlineAllowKey is defined in security/guard_preauth.h.)

// Prompt deadline, in scheduler ticks. Ten seconds at kTickHz is the
// operator-facing value and the only value production ever uses.
// `GuardSelfTest` passes a call-scoped timeout override through
// `GateOptions` instead of mutating any global, so concurrent threads
// always observe the full operator prompt window.
constexpr u64 kPromptTimeoutSecs = 10;

// ---------------------------------------------------------------
// Policy tables.
// ---------------------------------------------------------------

// Name-based deny list — e.g. known-bad filenames from past
// incidents. Static + small + grep-obvious so a code reviewer
// can see the policy. Add entries by editing this array; hot
// reload from tmpfs is a follow-up slice.
constexpr const char* kDeniedNames[] = {
    // (empty seed — populate with real entries as incidents land)
    nullptr,
};

// SHA-256 hash denylist. Each entry pairs a 32-byte digest with
// a human-readable label rendered to the boot log when the hash
// matches. Seed table starts empty — add entries when an actual
// incident gives us a fingerprint to block. The denylist is
// matched after the cheap name-deny pass and before the
// heuristic checks, so a known-bad hash short-circuits the
// rest of Inspect.
constexpr DeniedDigest kDeniedHashes[] = {
    // (empty seed — sentinel marks end of list)
    {{0}, nullptr},
};

// Suspicious Windows API names. Presence of the ASCII substring
// in the image bytes is the heuristic — we don't reparse the PE
// import table (the PE loader already does that; we stay
// independent so we can also scan stripped/obfuscated PEs that
// trip the loader's validators).
constexpr const char* kSuspiciousApis[] = {
    "CreateRemoteThread", "NtCreateThreadEx", "ZwCreateThreadEx", "WriteProcessMemory", "ReadProcessMemory",
    "VirtualAllocEx",     "VirtualProtectEx", "SetWindowsHookEx", "SetThreadContext",   "QueueUserAPC",
};
constexpr bool IsApi(const char* have, const char* want)
{
    while (*have != '\0' && *have == *want)
    {
        ++have;
        ++want;
    }
    return *have == *want;
}
// Indexes of the pair that is refused, not only warned about.
constexpr u32 kApiCreateRemoteThread = 0;
constexpr u32 kApiWriteProcessMemory = 3;
constexpr u32 kSuspiciousApiCount = sizeof(kSuspiciousApis) / sizeof(kSuspiciousApis[0]);
static_assert(kSuspiciousApiCount <= 32, "one bit each in PeImportSummary::api_mask");
static_assert(IsApi(kSuspiciousApis[kApiCreateRemoteThread], "CreateRemoteThread"));
static_assert(IsApi(kSuspiciousApis[kApiWriteProcessMemory], "WriteProcessMemory"));

// ---------------------------------------------------------------
// String + hash helpers (no libc in kernel).
// ---------------------------------------------------------------

using duetos::core::StrEqual;
using duetos::core::StrLen;

// Volatile byte-zero. Prevents clang from lowering a plain loop
// into memset, which the freestanding kernel does not link.
void VZero(void* p, u64 n)
{
    auto* b = reinterpret_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

// Volatile byte-copy. Same reasoning.
[[maybe_unused]] void VCopy(void* dst, const void* src, u64 n)
{
    auto* d = reinterpret_cast<volatile u8*>(dst);
    const auto* s = reinterpret_cast<const u8*>(src);
    for (u64 i = 0; i < n; ++i)
        d[i] = s[i];
}

// Copy a Report, field-by-field, without inviting a struct-level
// memcpy lowering.
void CopyReport(Report& dst, const Report& src)
{
    dst.verdict = src.verdict;
    dst.finding_count = src.finding_count;
    for (u32 i = 0; i < kMaxFindings; ++i)
    {
        dst.findings[i].code = src.findings[i].code;
        dst.findings[i].detail = src.findings[i].detail;
    }
}


// Naive strstr equivalent for ASCII needles in a byte buffer.
// The O(n*m) cost is bounded: needles are 15..25 chars, buffers
// are at most a few hundred KiB per image. Rolling into something
// fancier (Boyer-Moore) is dead weight at this scale.
bool BytesContain(const u8* hay, u64 hay_len, const char* needle)
{
    const u64 nlen = StrLen(needle);
    if (nlen == 0 || nlen > hay_len)
        return false;
    for (u64 i = 0; i + nlen <= hay_len; ++i)
    {
        u64 k = 0;
        while (k < nlen && hay[i + k] == static_cast<u8>(needle[k]))
            ++k;
        if (k == nlen)
            return true;
    }
    return false;
}

// SHA-256 over the whole image. Deterministic, collision-
// resistant, and shares the same hash primitive as the WPA
// stack and the rest of the kernel — one cryptographic hash
// implementation. The caller passes a 32-byte output buffer;
// we zero it on len==0 so an empty image still hashes to a
// well-defined sentinel rather than reading stale stack bytes.
void HashImage(const u8* data, u64 len, u8 out[32])
{
    if (len > 0 && len > 0xFFFFFFFFull)
    {
        // Sha256Update takes u32 length; clamp absurdly-large
        // sizes by hashing the prefix only. Real images never
        // come anywhere near 4 GiB so this is purely defensive.
        len = 0xFFFFFFFFull;
    }
    crypto::Sha256Hash(data != nullptr ? data : reinterpret_cast<const u8*>(""), static_cast<u32>(len), out);
}

// Digest compare lives in exception_id.h so the hosted tests cover
// the same code the kernel runs. Not constant-time, and it does not
// need to be — see the header for why an allowlist has no secret to
// leak.
using duetos::security::DigestEqual;

// ---------------------------------------------------------------
// Heuristic implementations. Each appends at most one finding
// and returns the strongest Verdict it produced, so the Inspect
// driver can combine them with max().
// ---------------------------------------------------------------

void AppendFinding(Report& r, FindingCode code, const char* detail)
{
    if (r.finding_count < kMaxFindings)
    {
        r.findings[r.finding_count].code = static_cast<u32>(code);
        r.findings[r.finding_count].detail = detail;
        ++r.finding_count;
    }
}

Verdict CheckNameDeny(const ImageDescriptor& desc, Report& r)
{
    for (u32 i = 0; kDeniedNames[i] != nullptr; ++i)
    {
        if (StrEqual(desc.name, kDeniedNames[i]))
        {
            AppendFinding(r, kFindingNameDeny, kDeniedNames[i]);
            return Verdict::Deny;
        }
    }
    return Verdict::Allow;
}

// Digest of the whole image behind `desc`: the caller-supplied full-file digest
// when `bytes` is only a prefix, else a hash of `bytes`. False when there is
// nothing to digest (a thread gate).
bool DescriptorDigest(const ImageDescriptor& desc, u8 (&out)[32])
{
    return ResolveImageDigest(desc.bytes, desc.size, desc.full_sha256, HashImage, out);
}

// The hash deny list keys on the same whole-file digest as the allowlist: a
// streamed image's header prefix must never stand in for the image.
Verdict CheckHashDeny(const ImageDescriptor& desc, Report& r)
{
    u8 h[32];
    if (!DescriptorDigest(desc, h))
        return Verdict::Allow;
    const char* const label = FindDeniedDigest(kDeniedHashes, h);
    if (label == nullptr)
        return Verdict::Allow;
    AppendFinding(r, kFindingHashDeny, label);
    return Verdict::Deny;
}

// PE (Windows) imports heuristic.
// - If BOTH CreateRemoteThread and WriteProcessMemory appear ==> Deny
//   (the classic CreateRemoteThread-based process injection combo).
// - Else if >= 2 of the suspicious-API list appear ==> Warn.
// - Else if the import directory cannot be read or is empty ==> Warn
//   (likely packed / self-contained loader — worth a prompt).
//
// "Appear" is a text search of the bytes in memory, which also finds names a
// program hands to GetProcAddress, plus the import tables of a streamed image.
// GAP: a streamed image's names outside its import tables are not seen -
// revisit if the guard ever scans the whole file while it is hashed.
Verdict CheckPeImports(const ImageDescriptor& desc, Report& r)
{
    if (desc.kind != ImageKind::WindowsPE)
        return Verdict::Allow;
    if (desc.bytes == nullptr || desc.size < 64)
        return Verdict::Allow;
    // Cheap "is-PE" sniff: MZ at 0, PE\0\0 at the e_lfanew offset.
    // We don't reparse the NT header here; the scanner treats the
    // image as a byte blob to stay independent of the loader path.
    if (desc.bytes[0] != 'M' || desc.bytes[1] != 'Z')
        return Verdict::Allow;

    PeImportSummary imports{};
    if (desc.pe_imports != nullptr)
    {
        imports = *desc.pe_imports;
    }
    else
    {
        // Whole image: the text search below covers the names, count only.
        const PeImportSource whole{desc.bytes, desc.size, desc.size, nullptr, nullptr, nullptr, 0};
        imports = PeSummarizeImports(whole, nullptr, 0);
    }

    u32 seen = imports.api_mask;
    for (u32 i = 0; i < kSuspiciousApiCount; ++i)
    {
        if (BytesContain(desc.bytes, desc.size, kSuspiciousApis[i]))
            seen |= 1u << i;
    }
    constexpr u32 kPair = (1u << kApiCreateRemoteThread) | (1u << kApiWriteProcessMemory);
    if ((seen & kPair) == kPair)
    {
        AppendFinding(r, kFindingPeInjection, "CreateRemoteThread + WriteProcessMemory");
        return Verdict::Deny;
    }

    u32 hits = 0;
    for (u32 i = 0; i < kSuspiciousApiCount; ++i)
    {
        if ((seen & (1u << i)) != 0)
            ++hits;
    }
    if (hits >= 2)
    {
        AppendFinding(r, kFindingPeSuspicious, "2+ injection-family APIs");
        return Verdict::Warn;
    }

    // Import data the walk cannot follow is not evidence of anything
    // harmless: never Allow on it.
    if (!imports.readable)
    {
        AppendFinding(r, kFindingPeNoImports, "import directory unreadable");
        return Verdict::Warn;
    }
    // No imports: a loader / packer or a stripped binary. A DLL without
    // imports is ordinary (resources, leaf code), so one that names a DLL
    // somewhere, usually itself in its export directory, passes.
    if (imports.descriptor_count == 0 && !(imports.is_dll && BytesContain(desc.bytes, desc.size, ".dll")))
    {
        AppendFinding(r, kFindingPeNoImports, "empty import directory");
        return Verdict::Warn;
    }
    return Verdict::Allow;
}

// ELF W+X check. Walks program headers directly off the raw bytes
// so we don't need to include elf_loader.h and create a build-time
// cycle. Uses the same offsets elf_loader.cpp does (well-tested).
Verdict CheckElfWx(const ImageDescriptor& desc, Report& r)
{
    if (desc.kind != ImageKind::NativeElf)
        return Verdict::Allow;
    if (desc.bytes == nullptr || desc.size < 64)
        return Verdict::Allow;
    // ELF magic + 64-bit class + little-endian + version 1.
    if (desc.bytes[0] != 0x7F || desc.bytes[1] != 'E' || desc.bytes[2] != 'L' || desc.bytes[3] != 'F')
        return Verdict::Allow;
    if (desc.bytes[4] != 2 /* ELFCLASS64 */)
        return Verdict::Allow;

    auto le16 = [&](u64 off) -> u16 { return desc.bytes[off] | (u16(desc.bytes[off + 1]) << 8); };
    auto le64 = [&](u64 off) -> u64
    {
        u64 v = 0;
        for (int i = 0; i < 8; ++i)
            v |= u64(desc.bytes[off + i]) << (8 * i);
        return v;
    };
    auto le32 = [&](u64 off) -> u32
    {
        u32 v = 0;
        for (int i = 0; i < 4; ++i)
            v |= u32(desc.bytes[off + i]) << (8 * i);
        return v;
    };

    const u64 e_phoff = le64(32);
    const u16 e_phentsize = le16(54);
    const u16 e_phnum = le16(56);
    if (e_phoff == 0 || e_phnum == 0)
        return Verdict::Allow;
    if (e_phoff >= desc.size)
        return Verdict::Allow;

    constexpr u32 kPtLoad = 1;
    constexpr u32 kPfX = 0x1;
    constexpr u32 kPfW = 0x2;

    if (e_phentsize < 8)
        return Verdict::Allow;

    for (u16 i = 0; i < e_phnum; ++i)
    {
        const u64 off = e_phoff + u64(i) * e_phentsize;
        if (off + 8 > desc.size)
            break;
        const u32 p_type = le32(off);
        const u32 p_flags = le32(off + 4);
        if (p_type == kPtLoad && (p_flags & kPfW) && (p_flags & kPfX))
        {
            AppendFinding(r, kFindingElfWx, "ELF segment both W and X");
            return Verdict::Warn;
        }
    }
    return Verdict::Allow;
}

Verdict Worse(Verdict a, Verdict b)
{
    return (static_cast<u8>(a) > static_cast<u8>(b)) ? a : b;
}

// ---------------------------------------------------------------
// Logging helpers.
// ---------------------------------------------------------------

const char* KindName(ImageKind k)
{
    switch (k)
    {
    case ImageKind::NativeElf:
        return "elf";
    case ImageKind::WindowsPE:
        return "pe";
    case ImageKind::KernelThread:
        return "kthread";
    case ImageKind::UserThread:
        return "uthread";
    default:
        return "?";
    }
}

const char* VerdictName(Verdict v)
{
    switch (v)
    {
    case Verdict::Allow:
        return "ALLOW";
    case Verdict::Warn:
        return "WARN";
    case Verdict::Deny:
        return "DENY";
    default:
        return "?";
    }
}

const char* FindingName(u32 code)
{
    switch (static_cast<FindingCode>(code))
    {
    case kFindingHashDeny:
        return "HASH_DENY";
    case kFindingNameDeny:
        return "NAME_DENY";
    case kFindingPeInjection:
        return "PE_INJECTION";
    case kFindingPeSuspicious:
        return "PE_SUSPICIOUS";
    case kFindingElfWx:
        return "ELF_WX";
    case kFindingHighEntropy:
        return "HIGH_ENTROPY";
    case kFindingPeNoImports:
        return "PE_NO_IMPORTS";
    case kFindingMitigationViolation:
        return "MITIGATION_VIOLATION";
    default:
        return "NONE";
    }
}

// The name is the program's own file name (or null): it must not end its log
// line or forge another one.
void WriteImageName(const ImageDescriptor& desc)
{
    arch::SerialWriteUntrusted(desc.name != nullptr ? desc.name : "<unnamed>");
}

void LogReport(const ImageDescriptor& desc, const Report& r)
{
    using arch::SerialWrite;
    {
        arch::SerialLineGuard line;
        SerialWrite("[guard] ");
        SerialWrite(VerdictName(r.verdict));
        SerialWrite(" kind=");
        SerialWrite(KindName(desc.kind));
        SerialWrite(" name=\"");
        WriteImageName(desc);
        SerialWrite("\" findings=");
        arch::SerialWriteHex(r.finding_count);
        SerialWrite("\n");
    }
    for (u32 i = 0; i < r.finding_count; ++i)
    {
        arch::SerialLineGuard line;
        SerialWrite("[guard]   - ");
        SerialWrite(FindingName(r.findings[i].code));
        SerialWrite(": ");
        SerialWrite(r.findings[i].detail ? r.findings[i].detail : "(no detail)");
        SerialWrite("\n");
    }
}

// HpetTicksToMs lived here until the VBox/HPET-absent compat fix
// moved the guard-prompt timeout off HPET onto TimerTicks. The
// commented-out reference in the call site (search "HpetTicksToMs")
// documents why HPET was abandoned for this path; the function
// itself is dead.

// ---------------------------------------------------------------
// Operator exception list (RamVol-backed; see kAllowlistPath).
// ---------------------------------------------------------------

bool IsHashAllowed(const u8 h[32])
{
    sync::SpinLockGuard guard(g_allowlist_lock);
    return g_allowlist.Contains(h);
}

bool AppendAllowedHash(const u8 h[32])
{
    bool appended = false;
    {
        sync::SpinLockGuard guard(g_allowlist_lock);
        appended = g_allowlist.Append(h);
    }
    if (!appended)
    {
        // Code-image allowlist saturated — subsequent additions are
        // dropped, which means newly-baked binaries won't load
        // until something is removed. Route through klog (once)
        // so the saturation appears in dmesg + the panic dump
        // replay, not just the boot-only serial line.
        KLOG_ONCE_WARN_V("security/guard", "allowlist full — dropping new entry (cap)", kMaxAllowed);
        return false;
    }
    return true;
}

bool RemoveAllowedHash(const u8 h[32])
{
    sync::SpinLockGuard guard(g_allowlist_lock);
    for (u32 i = 0; i < g_allowlist.count; ++i)
    {
        if (DigestEqual(g_allowlist.digests[i], h))
        {
            return g_allowlist.RemoveAt(i);
        }
    }
    return false;
}

// ---------------------------------------------------------------
// On-disk persistence (DuetOS-owned FAT32 volume).
//
// File format: raw concatenated 32-byte SHA-256 digests, no header.
// File size is always a multiple of 32. This is the simplest
// format that round-trips without parsing overhead — the hex-text
// form in RamVol is human-readable but costs 2x the bytes and
// needs line-by-line parsing; on disk the binary form is better
// because GUARD.DAT is not meant to be hand-edited (operators use
// the shell `guard except` surface or the interactive prompt).
// ---------------------------------------------------------------

/// The volume that holds the DuetOS system files: the install-recorded
/// system volume (fat32.h Fat32SystemVolume, fs/system_volume.h), or
/// nullptr before selection, when no unique recorded volume exists, or
/// after it was forgotten. Asked every time (the answer can become
/// nullptr; it never moves to another volume).
const fs::fat32::Volume* FindDuetOsVolume()
{
    return fs::fat32::Fat32SystemVolume();
}

// Digests LoadDiskExceptions added from GUARD.DAT this boot (not ones the
// RamVol / cmdline path already held), so a later system-volume revoke can
// take back what the no-longer-trusted volume supplied. Guarded by
// g_persist_mutex. 8 KiB BSS.
constinit u8 g_disk_added[kMaxAllowed][kImageDigestBytes] = {};
constinit u32 g_disk_added_count = 0;

/// Load exceptions from GUARD.DAT on the DuetOS-owned FAT32 volume.
/// Merges into the in-memory table without duplicating entries that
/// the RamVol or cmdline path already installed.
void LoadDiskExceptions()
{
    sync::AdaptiveMutexLock(g_persist_mutex);
    const auto* vol = FindDuetOsVolume();
    if (vol == nullptr)
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        if (fs::SystemVolumeUnavailable())
        {
            // DuetOS volumes exist but none can be trusted (ambiguous /
            // revoked selection): say so, never "no exceptions".
            KLOG_WARN("security/guard", "system volume UNAVAILABLE (undecided: several DuetOS installs present, or "
                                        "revoked: possible tampering): disk exceptions not loaded");
            return;
        }
        arch::SerialWrite("[guard] no DuetOS-owned FAT32 volume — disk exceptions not loaded\n");
        return;
    }
    fs::fat32::DirEntry entry;
    if (!fs::fat32::Fat32LookupPath(vol, kDiskAllowlistFile, &entry))
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        arch::SerialWrite("[guard] GUARD.DAT not found on DuetOS volume — no disk exceptions\n");
        return;
    }
    if (entry.size_bytes == 0)
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        arch::SerialWrite("[guard] GUARD.DAT is empty — no disk exceptions\n");
        return;
    }
    // Validate file size is a multiple of 32.
    if (entry.size_bytes % kImageDigestBytes != 0)
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        KLOG_WARN_V("security/guard", "GUARD.DAT size not a multiple of 32 — skipping disk load", entry.size_bytes);
        return;
    }
    const u32 count = entry.size_bytes / kImageDigestBytes;
    if (count > kMaxAllowed)
    {
        KLOG_WARN_V("security/guard", "GUARD.DAT has more entries than kMaxAllowed — capping", count);
    }
    // Read the file. Cap at the table capacity.
    const u32 to_read = (count > kMaxAllowed) ? kMaxAllowed : count;
    static u8 disk_buf[kMaxAllowed * kImageDigestBytes];
    const i64 got = fs::fat32::Fat32ReadFile(vol, &entry, disk_buf, to_read * kImageDigestBytes);
    if (got < 0 || static_cast<u64>(got) < to_read * kImageDigestBytes)
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        KLOG_WARN("security/guard", "GUARD.DAT read failed or short — disk exceptions not loaded");
        return;
    }
    u32 loaded = 0;
    for (u32 i = 0; i < to_read; ++i)
    {
        const u8* h = disk_buf + i * kImageDigestBytes;
        if (!IsHashAllowed(h) && AppendAllowedHash(h))
        {
            for (u32 k = 0; k < kImageDigestBytes; ++k)
                g_disk_added[g_disk_added_count][k] = h[k];
            ++g_disk_added_count; // <= to_read <= kMaxAllowed
            ++loaded;
        }
    }
    sync::AdaptiveMutexUnlock(g_persist_mutex);
    arch::SerialWrite("[guard] loaded ");
    arch::SerialWriteHex(loaded);
    arch::SerialWrite(" disk exceptions from GUARD.DAT (");
    arch::SerialWriteHex(to_read);
    arch::SerialWrite(" on disk, ");
    arch::SerialWriteHex(to_read - loaded);
    arch::SerialWrite(" already known)\n");
}

/// Persist the full in-memory exception list to GUARD.DAT on the
/// DuetOS-owned FAT32 volume. Overwrites the file atomically (delete
/// + create) so a shorter list doesn't leave stale entries. No-op
/// if no DuetOS volume exists — the RamVol copy is still the live
/// authority for the current boot.
void SaveDiskExceptions()
{
    const auto* vol = FindDuetOsVolume();
    if (vol == nullptr)
        return; // no volume — can't persist; RamVol is the fallback
    u32 snap_count = 0;
    {
        sync::SpinLockGuard guard(g_allowlist_lock);
        snap_count = g_allowlist.count;
    }
    if (snap_count == 0)
    {
        // Empty list: delete the file if it exists so a reboot doesn't
        // reload stale entries. GUARD.DAT is system-reserved: only a
        // SystemFileWriteScope may change it.
        fs::SystemFileWriteScope system_scope(vol);
        (void)fs::fat32::Fat32DeleteInRoot(vol, kDiskAllowlistFile);
        return;
    }
    // Build the binary blob: kImageDigestBytes per entry under allowlist lock.
    static u8 disk_buf[kMaxAllowed * kImageDigestBytes];
    u32 bytes = 0;
    {
        sync::SpinLockGuard guard(g_allowlist_lock);
        snap_count = g_allowlist.count;
        bytes = snap_count * kImageDigestBytes;
        for (u32 i = 0; i < snap_count; ++i)
        {
            for (u32 k = 0; k < kImageDigestBytes; ++k)
                disk_buf[i * kImageDigestBytes + k] = g_allowlist.digests[i][k];
        }
    }
    // Delete + create rather than in-place overwrite: the file size
    // may have changed (entries added or removed), and
    // Fat32WriteInPlace rejects writes past the existing size.
    // GUARD.DAT is system-reserved (fs/system_reserved.h); the scope
    // also holds the volume lock across delete + create + sync.
    fs::SystemFileWriteScope system_scope(vol);
    (void)fs::fat32::Fat32DeleteInRoot(vol, kDiskAllowlistFile);
    const i64 created = fs::fat32::Fat32CreateInRoot(vol, kDiskAllowlistFile, disk_buf, bytes);
    if (created < 0 || static_cast<u64>(created) != bytes)
    {
        KLOG_WARN("security/guard", "GUARD.DAT write failed — exceptions stored in RamVol only this boot");
    }
    else
    {
        (void)fs::fat32::Fat32Sync(vol);
    }
}

// ---------------------------------------------------------------
// RamVol persistence (in-memory, survives for the boot but not
// across reboots).
// ---------------------------------------------------------------

// One stored line: 64 hex chars + '\n'.
constexpr u32 kAllowlistLineBytes = kImageDigestHexChars + 1;

void LoadAllowlist()
{
    sync::AdaptiveMutexLock(g_persist_mutex);
    // Read the whole file. Sized for the full table so a saturated
    // list round-trips intact — the old tmpfs path silently truncated
    // at 512 bytes, dropping every entry past the seventh.
    static char buf[kMaxAllowed * kAllowlistLineBytes];
    const i64 got = duetos::fs::RamVolRead(kAllowlistPath, 0, buf, sizeof(buf));
    if (got <= 0)
    {
        sync::AdaptiveMutexUnlock(g_persist_mutex);
        arch::SerialWrite("[guard] no stored exception list (first boot or cleared)\n");
        return;
    }
    const u32 len = static_cast<u32>(got);

    u32 malformed = 0;
    u32 i = 0;
    while (i < len)
    {
        u32 j = i;
        while (j < len && buf[j] != '\n')
            ++j;
        u8 h[kImageDigestBytes];
        u32 line_len = j - i;
        if (line_len > 0 && buf[i + line_len - 1] == '\r')
            --line_len;
        if (ParseExactHexDigest(buf + i, line_len, h))
        {
            if (!IsHashAllowed(h))
                (void)AppendAllowedHash(h);
        }
        else if (line_len > 0)
        {
            // A line that is not a bare 64-char digest: a truncated
            // write from an older build, or hand-editing. Skipping is
            // the fail-closed choice — a half-parsed digest would
            // vouch for an image nobody approved.
            ++malformed;
        }
        i = j + 1;
    }
    const u32 total_loaded = GuardExceptionCount();
    sync::AdaptiveMutexUnlock(g_persist_mutex);
    arch::SerialWrite("[guard] loaded exception list: ");
    arch::SerialWriteHex(total_loaded);
    arch::SerialWrite(" entries");
    if (malformed > 0)
    {
        arch::SerialWrite(" (");
        arch::SerialWriteHex(malformed);
        arch::SerialWrite(" malformed lines skipped)");
    }
    arch::SerialWrite("\n");
}

void SaveAllowlist()
{
    sync::AdaptiveMutexLock(g_persist_mutex);
    // Rewrite the whole list; RamVol writes are cheap and diff
    // tracking would buy nothing at this size.
    static char buf[kMaxAllowed * kAllowlistLineBytes];
    u32 w = 0;
    {
        sync::SpinLockGuard guard(g_allowlist_lock);
        for (u32 i = 0; i < g_allowlist.count; ++i)
        {
            FormatHexDigest(g_allowlist.digests[i], buf + w);
            w += kImageDigestHexChars;
            buf[w++] = '\n';
        }
    }
    duetos::fs::RamVolCreate(kAllowlistPath);
    // No page-cache note: /run/guard-allowed is kernel-private (fs::routing::IsKernelPrivateRamVolPath), never mmapped.
    // Truncate first: a shorter list must not leave a stale tail
    // behind, which would resurrect a revoked exception on reload.
    duetos::fs::RamVolTruncate(kAllowlistPath, 0);
    const i64 wrote = duetos::fs::RamVolWrite(kAllowlistPath, 0, buf, w);
    if (wrote != static_cast<i64>(w))
    {
        // Quota exhaustion or a sealed file. The in-memory list is
        // still authoritative for this boot; say so loudly rather
        // than letting the operator believe it was stored.
        KLOG_WARN("security/guard", "exception list not fully stored (quota or sealed) — in-memory only");
    }

    // Persist to disk so exceptions survive reboot. Best-effort:
    // if no DuetOS volume is mounted yet (early boot) or the write
    // fails, the RamVol copy is still authoritative for this boot.
    if (g_disk_loaded)
    {
        SaveDiskExceptions();
    }
    sync::AdaptiveMutexUnlock(g_persist_mutex);
}

// What the operator chose at the prompt.
//
// `AllowOnce` and `AllowAlways` are deliberately separate keys. The
// old prompt had only "allow", and it silently added a permanent
// exception — so an operator who just wanted to get past one load
// left a standing exception behind without ever being asked. Making
// "add an exception" its own keystroke means the durable grant is
// always something the operator typed on purpose.
enum class PromptChoice : u8
{
    Deny,
    AllowOnce,
    AllowAlways,
};

struct GateOptions
{
    bool override_mode = false;
    Mode mode = Mode::Enforce;    // read only when override_mode is set
    u64 prompt_timeout_ticks = 0; // 0 => production kPromptTimeoutSecs * kTickHz
    // Set when the admin answers "always", in place of storing the exception:
    // the caller has not asked its last question about the image yet.
    bool* always_out = nullptr;
};

// Quiet period (no key at all) required before a lone `y`/`a` can arm the
// allow, counted from the prompt appearing and from every key since, so a
// keystroke the user was already typing (or one a malicious launcher timed)
// cannot approve an image. 1 s at kTickHz=100.
constexpr u64 kPromptIdleTicks = 100;

// A prompt takes the whole console: the screen, the keys and Ctrl+Alt+Del. A
// program can gate one image after another, so when one that a program raised
// ends without an allow, no program gets the next for 30 s; its images are
// refused unseen. For all programs together: a new process or another file is
// no way around it. What the user starts from the desktop or the kernel shell
// is gated on a kernel task and always gets its prompt.
constexpr u64 kProgramPromptQuietTicks = 30 * ::duetos::time::kTickHz;

// How long the decision stays readable before the prompt gives the screen back.
constexpr u64 kPromptDecisionTicks = 40;

// Drain both prompt channels. Bounded so a stuck RX line cannot wedge us.
// The PS/2 half asks the ring whether a byte is left rather than trusting
// Ps2KeyboardTryReadChar's 0, which a release or modifier byte also returns:
// stopping there would leave a key typed after it queued for the prompt.
void FlushPromptInput()
{
    for (u32 i = 0; i < 512; ++i)
    {
        bool any = false;
        if (arch::SerialReadByteNonblocking() >= 0)
        {
            any = true;
        }
        if (duetos::drivers::input::Ps2KeyboardRawPending())
        {
            (void)duetos::drivers::input::Ps2KeyboardTryReadChar();
            any = true;
        }
        if (duetos::drivers::input::HidConsolePending())
        {
            (void)duetos::drivers::input::HidConsoleTryReadChar();
            any = true;
        }
        if (!any)
        {
            return;
        }
    }
}

// Show the decision for a moment. The login gate does not wait for it.
void ShowPromptDecision(const char* what, u32 rgb)
{
    if (!GuardPromptScreenShown())
        return;
    GuardPromptScreenDecide(what, rgb);
    const u64 start = arch::TimerTicks();
    while (arch::TimerTicks() - start < kPromptDecisionTicks && !duetos::core::LoginIsActive())
    {
        (void)GuardPromptScreenPump();
        asm volatile("pause" ::: "memory");
    }
}

// With interrupts off: may this context turn them on? Yes in a system call,
// which only entered that way (int 0x80, SYSCALL) and may sleep; no with a
// spinlock held, in a critical section or in an interrupt or NMI frame.
bool PromptMayEnableInterrupts()
{
    if (!cpu::BspInstalled() || sched::CurrentTask() == nullptr || cpu::CriticalNesting() != 0 ||
        arch::HardIrqNestDepth() != 0 || arch::NmiIstNestDepth() != 0)
    {
        return false;
    }
    const cpu::PerCpu* self = cpu::CurrentCpu();
    return self != nullptr && self->held_locks_count == 0;
}

PromptChoice PromptUser(const ImageDescriptor& desc, const Report& r, u64 timeout_ticks_override)
{
    // Unified prompt: draws the modal dialog (if framebuffer is
    // live) AND emits the serial text. Only the console that owns
    // the admin session may answer (see below). 10s default-deny.
    using arch::SerialWrite;

    // Only an authenticated admin with the login gate / lock screen down
    // may answer. Everyone else (no session, a non-admin session, the
    // login gate, early boot) gets a default-deny without a prompt: the
    // prompt reads the raw console keys, so otherwise anyone at the console,
    // or a process timing a spawn while the user types, could approve.
    // Role and console come from ONE auth snapshot, so they name one
    // session. The prompt reads only local keyboards and COM1, so a drsh (Remote)
    // session cannot answer it and gets no prompt: otherwise a network
    // admin session would let whoever is at the local keyboard approve.
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSession();
    const bool session_admin_at_console =
        session.role == duetos::core::AuthRole::Admin && session.channel != duetos::core::AuthChannel::Remote;
    if (!GuardPromptAuthorized(session.active, session_admin_at_console, duetos::core::LoginIsActive()))
    {
        SerialWrite("[guard] prompt suppressed for ");
        WriteImageName(desc);
        SerialWrite(": no admin session at the console - default-deny\n");
        return PromptChoice::Deny;
    }

    // The console that may answer has to show the prompt. A COM1 session
    // reads it there; with a display in the machine it has to be up as well,
    // so that nobody at the desk misses what is being decided.
    const bool session_on_serial = session.channel == duetos::core::AuthChannel::Serial;
    const bool needs_screen = !session_on_serial || duetos::drivers::video::FramebufferAvailable();
    if (needs_screen && !duetos::drivers::video::FramebufferAvailable())
    {
        SerialWrite("[guard] prompt suppressed for ");
        WriteImageName(desc);
        SerialWrite(": no display to show it on - default-deny\n");
        return PromptChoice::Deny;
    }

    // The prompt waits on the tick counter, which the boot CPU's timer
    // interrupt advances. A program's spawn or DLL load gets here from a
    // system call with interrupts off: on that CPU the wait would never end.
    constexpr u64 kRflagsIf = 1ULL << 9;
    const bool interrupts_off = (arch::ReadRflags() & kRflagsIf) == 0;
    if (interrupts_off && !PromptMayEnableInterrupts())
    {
        SerialWrite("[guard] prompt suppressed for ");
        WriteImageName(desc);
        SerialWrite(": interrupts are off, the prompt could not time out - default-deny\n");
        return PromptChoice::Deny;
    }
    struct InterruptsOnGuard
    {
        const bool enabled_here;
        explicit InterruptsOnGuard(bool enable) : enabled_here(enable)
        {
            if (enabled_here)
                arch::Sti();
        }
        ~InterruptsOnGuard()
        {
            if (enabled_here)
                arch::Cli();
        }
    } interrupts_on_guard(interrupts_off); // outlives the prompt's screen, whose close waits on the tick too
    // From here on the time is the user's: a program whose CPU budget is as
    // long as the prompt's window must not be killed for it.
    const duetos::sched::ScopedPromptWait prompt_wait;

    // One prompt at a time: two concurrent prompts would paint the same modal
    // rectangle and read the same keyboard, so the key typed for the image on
    // screen could approve the other one, and the first prompt to finish would
    // clear the flag under the still-live second. The second gate default-denies
    // (fail-safe: the loader reports a refusal).
    if (__atomic_exchange_n(&g_prompt_active, true, __ATOMIC_SEQ_CST))
    {
        SerialWrite("[guard] prompt already up for another image - default-deny for ");
        WriteImageName(desc);
        SerialWrite("\n");
        return PromptChoice::Deny;
    }
    // The same for the broker's password prompt and the Ctrl+Alt+Del screen:
    // this one would hide them while they still read the keyboard. Each side
    // raises its own mark before it looks at the other's.
    if (__atomic_load_n(&g_prompt_hold_offs, __ATOMIC_SEQ_CST) != 0)
    {
        __atomic_store_n(&g_prompt_active, false, __ATOMIC_RELEASE);
        SerialWrite("[guard] another kernel prompt has the keyboard - default-deny for ");
        WriteImageName(desc);
        SerialWrite("\n");
        return PromptChoice::Deny;
    }
    const bool program_asks = duetos::core::CurrentProcess() != nullptr;
    if (program_asks && arch::TimerTicks() < g_program_prompts_quiet_until)
    {
        __atomic_store_n(&g_prompt_active, false, __ATOMIC_RELEASE);
        SerialWrite("[guard] a program's image was refused a moment ago, no new prompt yet - default-deny for ");
        WriteImageName(desc);
        SerialWrite("\n");
        return PromptChoice::Deny;
    }
    struct PromptActiveGuard
    {
        const bool program_asks;
        bool allowed = false;
        ~PromptActiveGuard()
        {
            GuardPromptScreenClose();
            duetos::drivers::input::PointerCaptureEnd(); // the desktop is visible again
            if (program_asks && !allowed)
                g_program_prompts_quiet_until = arch::TimerTicks() + kProgramPromptQuietTicks;
            __atomic_store_n(&g_prompt_active, false, __ATOMIC_RELEASE);
        }
    } prompt_active_guard{program_asks};
    // The prompt is answered with keys only. The desktop below it cannot be
    // seen, so the pointer does not work it.
    duetos::drivers::input::PointerCaptureBegin();
    // Divert the local keyboards (PS/2, USB, Bluetooth, virtio) to the prompt for its lifetime: the keys reach
    // it through the two TryReadChar calls below and never the shell or a
    // window. The keyboard reader is another task when a program loads the image.
    struct KeyCaptureGuard
    {
        KeyCaptureGuard()
        {
            duetos::drivers::input::Ps2KeyboardCaptureBegin();
            duetos::drivers::input::HidConsoleCaptureBegin();
        }
        ~KeyCaptureGuard()
        {
            duetos::drivers::input::HidConsoleCaptureEnd();
            duetos::drivers::input::Ps2KeyboardCaptureEnd();
        }
    } key_capture_guard;
    // Same for COM1. The shell pump may be this very task (a line typed on COM1
    // runs on it) or run beside it; either way it gets no byte until the end.
    struct SerialCaptureGuard
    {
        SerialCaptureGuard() { arch::SerialRxCaptureBegin(); }
        ~SerialCaptureGuard() { arch::SerialRxCaptureEnd(); }
    } serial_capture_guard;
    SerialWrite("\n[guard] ========================================\n");
    SerialWrite("[guard]  SECURITY GUARD PROMPT\n");
    SerialWrite("[guard]    image  : ");
    WriteImageName(desc);
    SerialWrite("\n[guard]    kind   : ");
    SerialWrite(KindName(desc.kind));
    SerialWrite("\n[guard]    verdict: ");
    SerialWrite(VerdictName(r.verdict));
    SerialWrite("\n[guard]    findings:\n");
    for (u32 i = 0; i < r.finding_count; ++i)
    {
        SerialWrite("[guard]      - ");
        SerialWrite(FindingName(r.findings[i].code));
        SerialWrite("\n");
    }
    SerialWrite("[guard]  Wait 1s, then: Allow once [y, Enter] / Always - add exception [a, Enter] / Deny [n] - "
                "10s default-deny. > ");

    // Never honour a keystroke buffered before the prompt existed.
    FlushPromptInput();
    GuardPromptView view{};
    GuardPromptSetImage(view, desc.name);
    view.kind = KindName(desc.kind);
    view.verdict = VerdictName(r.verdict);
    for (u32 i = 0; i < r.finding_count && i < GuardPromptView::kMaxFindings; ++i)
        view.findings[view.finding_count++] = FindingName(r.findings[i].code);
    GuardPromptScreenOpen(view);

    // Timeout source: arch::TimerTicks() (scheduler-tick counter),
    // NOT HpetReadCounter(). HPET is OPTIONAL hardware — VirtualBox
    // omits it by default, and on absent-HPET systems
    // HpetReadCounter() returns 0 forever, leaving the previous
    // `HpetTicksToMs(now - start) >= 10'000` predicate false on
    // every iteration and trapping kboot in this loop indefinitely
    // (observed 2026-05-21: 66+ seconds of `[soft-lockup] task stuck
    // tid=0x4 name="kboot"` because the guard prompt never timed
    // out). TimerTicks is always advancing — driven by either LAPIC
    // timer or the PIT fallback — so the deadline math works on
    // every platform regardless of HPET presence. At kTickHz = 100,
    // 10s == 1000 ticks.
    const u64 start_ticks = arch::TimerTicks();
    const u64 window =
        (timeout_ticks_override != 0) ? timeout_ticks_override : (kPromptTimeoutSecs * ::duetos::time::kTickHz);
    const u64 deadline_ticks = start_ticks + window;
    GuardPromptKeys keys{start_ticks, kPromptIdleTicks};
    // Only the console that owns the admin session may answer (a COM1 gate
    // login answers on COM1, everything else on the local keyboard). The
    // other channel is drained and ignored.
    u64 last_try = start_ticks - 1;
    // The showing (GuardPromptScreenEpoch) that `keys` counts for. An answer
    // belongs to one uninterrupted showing, so each new one starts it over:
    // also when the display went off and on while this task did not look.
    constexpr u64 kNotShown = ~0ULL;
    u64 keys_epoch = kNotShown;
    for (;;)
    {
        // The login gate or the lock screen came up: the screen is its, and
        // nobody is signed in to answer.
        if (duetos::core::LoginIsActive())
        {
            SerialWrite("\n[guard] admin session gone during prompt: default-deny\n");
            return PromptChoice::Deny;
        }
        // Read before the look at the screen: a wake after it is seen next time.
        const u64 epoch = GuardPromptScreenEpoch();
        if (needs_screen && (!GuardPromptScreenShown() || epoch != keys_epoch))
        {
            // Not on the screen (yet, or not any more: the display changed
            // its mode or was dark). Nothing typed until now is an answer to
            // it. One try per tick; the time to answer keeps running, so a
            // prompt that never gets on the screen ends in the default deny.
            keys_epoch = kNotShown;
            const u64 now = arch::TimerTicks();
            const bool shown = now != last_try && GuardPromptScreenPump();
            last_try = now;
            FlushPromptInput();
            if (!shown)
            {
                if (now >= deadline_ticks)
                {
                    SerialWrite("\n[guard] prompt could not be shown on the display: default-deny\n");
                    return PromptChoice::Deny;
                }
                asm volatile("pause" ::: "memory");
                continue;
            }
            keys = GuardPromptKeys{arch::TimerTicks(), kPromptIdleTicks};
            keys_epoch = epoch;
        }

        // Both channels feed the same decision table. `channel` only
        // colours the log line; the mapping from key to choice is
        // identical either way. Every pass takes one byte from each
        // source, so a busy COM1 never starves the keyboard and the
        // other console's input is drained rather than left queued.
        // SerialReadByteNonblocking reports no byte when no UART answers
        // at 0x3F8 (LSR reads 0xFF), so a machine without COM1 never
        // yields a phantom serial key.
        const i32 serial = arch::SerialReadByteNonblocking();
        // PS/2 and the other keyboards (USB, Bluetooth, virtio) are both the local console keyboard channel.
        char keyboard = duetos::drivers::input::Ps2KeyboardTryReadChar();
        if (keyboard == 0)
            keyboard = duetos::drivers::input::HidConsoleTryReadChar();
        char key = 0;
        const char* channel = "";
        // GuardPromptAcceptsChannel admits exactly one channel per
        // session, so at most one of these two takes the pass's key.
        if (serial >= 0 && GuardPromptAcceptsChannel(session_on_serial, true))
        {
            key = static_cast<char>(serial);
            channel = " (serial)\n";
        }
        else if (keyboard != 0 && GuardPromptAcceptsChannel(session_on_serial, false))
        {
            key = keyboard;
            channel = " (keyboard)\n";
        }

        const PromptKeyResult step = keys.Feed(key, arch::TimerTicks());
        if (step == PromptKeyResult::AllowOnce || step == PromptKeyResult::AllowAlways)
        {
            // Re-check authority at decision time: the session may have
            // ended or been locked while the prompt was up. The answering
            // session must be the one the prompt was shown for, in the same
            // state: an unchanged session generation rules out a logout, a
            // new login on either console, a COM1 re-mark and a role change.
            if (duetos::core::AuthCurrentSession().generation != session.generation || duetos::core::LoginIsActive())
            {
                SerialWrite("\n[guard] admin session gone during prompt: default-deny\n");
                ShowPromptDecision("*** DENIED: NO ADMIN SESSION ***", 0xEE6666);
                return PromptChoice::Deny;
            }
            // The same for the screen: it went dark since the look at it above.
            if (needs_screen && (!GuardPromptScreenShown() || GuardPromptScreenEpoch() != keys_epoch))
            {
                keys_epoch = kNotShown;
                continue;
            }
            prompt_active_guard.allowed = true;
        }
        if (step == PromptKeyResult::AllowOnce)
        {
            SerialWrite("y");
            SerialWrite(channel);
            SerialWrite("[guard] admin ALLOWED once (no exception stored)\n");
            ShowPromptDecision("*** ALLOWED ONCE ***", 0x66EE66);
            return PromptChoice::AllowOnce;
        }
        if (step == PromptKeyResult::AllowAlways)
        {
            SerialWrite("a");
            SerialWrite(channel);
            if (desc.pe_imports != nullptr)
            {
                // A streamed image: GateBoundPeImports stores the exception.
                SerialWrite("[guard] admin ALLOWED always (stored once the imports are bound)\n");
                ShowPromptDecision("*** ALLOWED ***", 0x66EE66);
                return PromptChoice::AllowAlways;
            }
            SerialWrite("[guard] admin ALLOWED and added a persistent exception\n");
            ShowPromptDecision("*** ALLOWED - EXCEPTION ADDED ***", 0x66EE66);
            return PromptChoice::AllowAlways;
        }
        if (step == PromptKeyResult::Deny)
        {
            SerialWrite("n");
            SerialWrite(channel);
            SerialWrite("[guard] user DENIED\n");
            ShowPromptDecision("*** DENIED BY USER ***", 0xEE6666);
            return PromptChoice::Deny;
        }
        if (arch::TimerTicks() >= deadline_ticks)
        {
            // Default-deny on timeout is the whole point of the
            // feature: an unattended boot must not inherit an
            // approval nobody gave. Pre-authorisation is explicit
            // (`guard-allow=`), never implicit.
            SerialWrite("\n[guard] prompt timeout: default-deny\n");
            ShowPromptDecision("*** TIMEOUT: DEFAULT-DENY ***", 0xEE6666);
            return PromptChoice::Deny;
        }
        // `pause` not SchedYield: this loop runs in kboot context
        // (during early image-load gates), and kboot must NEVER
        // voluntarily yield — its `.bss.boot` low-VA stack becomes
        // unreachable the moment Schedule() flips CR3 to a
        // per-process AS (PML4[0..255] zeroed). The timer IRQ still
        // preempts us, which is what advances TimerTicks() above.
        asm volatile("pause" ::: "memory");
    }
}

// Run the prompt and apply the operator's choice. Shared by the
// Warn and Deny legs so the two can never drift apart on what
// "allow" stores.
bool PromptAndApply(const ImageDescriptor& desc, const Report& r, const GateOptions& opts)
{
    const PromptChoice choice = PromptUser(desc, r, opts.prompt_timeout_ticks);
    if (choice == PromptChoice::Deny)
        return false;

    if (choice == PromptChoice::AllowAlways && opts.always_out != nullptr)
    {
        *opts.always_out = true;
    }
    else if (choice == PromptChoice::AllowAlways)
    {
        u8 h[kImageDigestBytes];
        if (DescriptorDigest(desc, h))
        {
            GuardRememberAllow(h);
        }
        else
        {
            // A thread gate has no image bytes, so there is no
            // digest to key an exception on. Allow this one load
            // and say why nothing was stored, rather than silently
            // discarding the operator's "always".
            arch::SerialWrite("[guard] no image bytes to hash — allowed once, no exception stored\n");
        }
    }
    return true;
}

// Echo every seeded digest. An operator reading the boot log must be
// able to see exactly which images were pre-authorised — an exception
// that is in force but invisible is indistinguishable from a disabled
// gate.
void LogCmdlineSeededDigest(const u8 h[kImageDigestBytes], void*)
{
    char hex[kImageDigestHexChars + 1];
    FormatHexDigest(h, hex);
    hex[kImageDigestHexChars] = '\0';
    arch::SerialWrite("[guard] cmdline exception seeded: sha256=");
    arch::SerialWrite(hex);
    arch::SerialWrite("\n");
}

// Seed exceptions from `guard-allow=` cmdline tokens. Returns the
// number of digests installed.
u32 SeedFromCmdline(const char* cmdline)
{
    const CmdlineSeedStats stats = SeedAllowlistFromCmdline(cmdline, g_allowlist, LogCmdlineSeededDigest, nullptr);

    if (stats.rejected > 0)
    {
        // A malformed digest is an operator typo, and a typo means an
        // image they meant to pre-authorise will be denied instead.
        // Warn rather than pass over it.
        KLOG_WARN_V("security/guard", "guard-allow= entries rejected as malformed", stats.rejected);
    }
    if (stats.dropped_full > 0)
    {
        KLOG_ONCE_WARN_V("security/guard", "allowlist full — dropping new entry (cap)", kMaxAllowed);
        KLOG_WARN_V("security/guard", "guard-allow= entries dropped (allowlist cap reached)", stats.dropped_full);
    }
    return stats.installed;
}

// Fill `pe` with a synthetic PE whose bytes trip the injection-combo
// heuristic (Deny), made unique by `tag` so two calls produce two
// different SHA-256 digests.
void MakeSuspiciousPe(u8* pe, u32 len, u8 tag)
{
    VZero(pe, len);
    pe[0] = 'M';
    pe[1] = 'Z';
    pe[2] = tag; // the only differing byte: distinct digest, same verdict
    const char* crt = "CreateRemoteThread";
    const char* wpm = "WriteProcessMemory";
    for (u32 i = 0; crt[i] != 0; ++i)
        pe[64 + i] = static_cast<u8>(crt[i]);
    for (u32 i = 0; wpm[i] != 0; ++i)
        pe[128 + i] = static_cast<u8>(wpm[i]);
}

Mode EffectiveMode(const GateOptions& opts)
{
    return opts.override_mode ? opts.mode : static_cast<Mode>(__atomic_load_n(&g_mode_raw, __ATOMIC_ACQUIRE));
}

// True when the image loads without being looked at: the guard is off, or
// there is an exception for this very file.
bool AdmittedUnseen(const ImageDescriptor& desc, Mode effective_mode)
{
    if (effective_mode == Mode::Off)
    {
        ++g_allow_count;
        return true;
    }

    // Persistent-allowlist short-circuit. A hash the user previously
    // said "yes" to skips heuristics entirely. Saves the prompt on
    // every subsequent boot for apps the user has already vouched for.
    // Known-bad hashes on kDeniedHashes are never short-circuited.
    u8 h[32];
    if (DescriptorDigest(desc, h))
    {
        const bool hash_denied = FindDeniedDigest(kDeniedHashes, h) != nullptr;
        bool allowed = false;
        {
            sync::SpinLockGuard guard(g_allowlist_lock);
            allowed = GuardPreauthAllows(g_allowlist, h, true, hash_denied);
        }
        if (allowed)
        {
            ++g_allow_count;
            arch::SerialWrite("[guard] allowlist hit (pre-approved): ");
            WriteImageName(desc);
            arch::SerialWrite("\n");
            return true;
        }
    }
    return false;
}

// Inspect the image, report what was found and decide. Exceptions are not
// looked at here (AdmittedUnseen).
bool JudgeImage(const ImageDescriptor& desc, const GateOptions& opts, Mode effective_mode)
{
    const Report r = Inspect(desc);
    CopyReport(g_last_report, r);
    LogReport(desc, r);

    // Publish a structured event for Warn / Deny verdicts so the
    // event ring carries the loader-side signal (the canary +
    // persistence walls publish their own when they fire later
    // in the image's lifetime).
    if (r.verdict == Verdict::Warn)
    {
        EventRingPublishKind(EventKind::ImageWarned, 0, static_cast<u64>(r.finding_count), 0,
                             desc.name != nullptr ? desc.name : "<unnamed>");
        IrRunbookEmit(EventKind::ImageWarned, 0);
    }
    else if (r.verdict == Verdict::Deny)
    {
        EventRingPublishKind(EventKind::ImageRejected, 0, static_cast<u64>(r.finding_count), 0,
                             desc.name != nullptr ? desc.name : "<unnamed>");
        IrRunbookEmit(EventKind::ImageRejected, 0);
    }

    if (r.verdict == Verdict::Allow)
        ++g_allow_count;
    else if (r.verdict == Verdict::Warn)
        ++g_warn_count;
    else if (r.verdict == Verdict::Deny)
        ++g_deny_count;

    // Decision table lives in guard_boot_policy.h so the host tests run it.
    const bool kernel_image_bytes = GuardBytesWithin(desc.bytes, desc.size, _rodata_start, _rodata_end);
    switch (GuardGateDecision(r.verdict, effective_mode, kernel_image_bytes))
    {
    case GateAction::Allow:
        if (r.verdict == Verdict::Warn && kernel_image_bytes)
            arch::SerialWrite("[guard] warn on kernel-embedded image: allowed without prompt (kernel provenance)\n");
        return true;

    case GateAction::AllowAdvisory:
        // Only reachable when the operator chose Advisory (guard=advisory
        // on the cmdline, shell `guard advisory`, or the Lab profile).
        arch::SerialWrite("[guard] advisory: would DENY (mode=Advisory, operator choice, allowing)\n");
        return true;

    case GateAction::Prompt:
        return PromptAndApply(desc, r, opts);

    case GateAction::Deny:
    default:
        // Fail closed on any unexpected verdict or mode value.
        return false;
    }
}

bool GateWithOptions(const ImageDescriptor& desc, const GateOptions& opts)
{
    ++g_scan_count;
    const Mode effective_mode = EffectiveMode(opts);
    return AdmittedUnseen(desc, effective_mode) || JudgeImage(desc, opts, effective_mode);
}

// Fill `out` for a PE of which only the first `prefix_len` bytes are in
// memory; `read_at` reads the rest. When the import data cannot be read (or
// there is no memory for the read buffer) the summary says so and
// CheckPeImports does not allow the image on it.
void SummarizePeImports(const u8* prefix, u64 prefix_len, u64 file_len, PeImportReadFn read_at, void* ctx,
                        PeImportSummary* out)
{
    constexpr u64 kScratchBytes = 64 * 1024;
    *out = PeImportSummary{};
    auto* scratch = static_cast<u8*>(mm::KMalloc(kScratchBytes));
    if (scratch == nullptr)
        return;
    const PeImportSource src{prefix, prefix_len, file_len, read_at, ctx, scratch, kScratchBytes};
    *out = PeSummarizeImports(src, kSuspiciousApis, kSuspiciousApiCount);
    mm::KFree(scratch);
}

// A-S13 load-time Exploit Guard body over `table` (defined after the public
// GuardCheck* wrappers). `lock` guards `table`, or is nullptr when the caller
// already holds the table's lock. The boot self-test calls it on a private
// table with report=false.
bool AdmitExploitLoadOn(ExploitGuardTable& table, sync::SpinLock* lock, Mode mode, const ExploitGuardHostId& host_id,
                        const char* image_label, const u8* bytes, u64 size, bool is_dll, bool report);

// A-S8 regression: the mode the guard boots in must refuse a Deny
// verdict. Gates a Deny fixture through the LIVE global mode (no
// override) with a short prompt timeout, so the default-deny-on-timeout
// path is what decides. Under the old Advisory boot default this image
// loaded.
void DefaultModeSelfTest()
{
    using arch::SerialWrite;
    if (GuardResolveBootMode("").mode != Mode::Enforce || GuardResolveBootMode(nullptr).mode != Mode::Enforce)
    {
        SerialWrite("[guard-default-mode-selftest] FAIL: boot default resolves to a non-enforcing mode\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 20);
        return;
    }
    const Mode live = GuardMode();
    if (live != Mode::Enforce)
    {
        if (g_boot_mode_source == GuardBootModeSource::OperatorCmdline)
        {
            SerialWrite("[guard-default-mode-selftest] SKIP (operator chose guard=advisory on the cmdline)\n");
            return;
        }
        SerialWrite("[guard-default-mode-selftest] FAIL: guard booted in a non-enforcing mode without an operator "
                    "override\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 21);
        return;
    }
    static u8 pe_deny[512];
    MakeSuspiciousPe(pe_deny, sizeof(pe_deny), 0xC3);
    const ImageDescriptor d{ImageKind::WindowsPE, "test-default-mode-deny-pe", pe_deny, sizeof(pe_deny)};
    const GateOptions live_mode_opts{/*override_mode=*/false, Mode::Enforce, ::duetos::time::kTickHz / 5};
    if (GateWithOptions(d, live_mode_opts))
    {
        SerialWrite("[guard-default-mode-selftest] FAIL: Deny verdict loaded under the boot default mode\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 22);
        return;
    }
    SerialWrite("[guard] DENY enforced (boot default mode=enforce)\n");
    SerialWrite("[guard-default-mode-selftest] PASS (Deny fixture refused under the boot default mode)\n");
}

// Prove BOTH directions of the exception mechanism through `GateWithOptions()`
// in call-scoped Enforce mode, without ever mutating global `g_mode` or the
// production prompt timeout.
//
// A test that only shows the excepted image loading cannot tell a
// working exception apart from a disabled gate — so the excepted
// image and a NON-excepted one of the same verdict are gated on the
// same boot, in the same scoped mode, and the second must still be denied.
// That second half is also the regression test for the constraint
// that matters most: an unattended boot default-denies on timeout.
void ExceptionSelfTest()
{
    using arch::SerialWrite;

    // `static` so these land in bss rather than inviting a memset
    // lowering on a 512-byte stack array (same reasoning as the
    // injection-combo buffer above).
    static u8 pe_excepted[512];
    static u8 pe_control[512];
    MakeSuspiciousPe(pe_excepted, sizeof(pe_excepted), 0xA1);
    MakeSuspiciousPe(pe_control, sizeof(pe_control), 0xB2);

    const ImageDescriptor excepted{ImageKind::WindowsPE, "test-excepted-pe", pe_excepted, sizeof(pe_excepted)};
    const ImageDescriptor control{ImageKind::WindowsPE, "test-control-pe", pe_control, sizeof(pe_control)};

    // Both must be Deny on the merits, or the comparison proves
    // nothing about the exception.
    if (Inspect(excepted).verdict != Verdict::Deny || Inspect(control).verdict != Verdict::Deny)
    {
        SerialWrite("[guard-exception-selftest] FAIL: fixtures are not both Deny\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 1);
        return;
    }

    // Call-scoped Enforce + 200 ms timeout: global `g_mode` is untouched so
    // any concurrent image loader on another thread still observes the real
    // configured mode and full operator prompt timeout.
    const Mode mode_before = GuardMode();
    const GateOptions selftest_opts{/*override_mode=*/true, Mode::Enforce, ::duetos::time::kTickHz / 5};

    u8 h[kImageDigestBytes];
    HashImage(pe_excepted, sizeof(pe_excepted), h);
    const bool added = !IsHashAllowed(h) && AppendAllowedHash(h); // in-memory only: do not disturb the stored list

    const bool excepted_allowed = GateWithOptions(excepted, selftest_opts);
    const bool control_allowed = GateWithOptions(control, selftest_opts);
    const Mode mode_after = GuardMode();

    if (added)
        (void)RemoveAllowedHash(h);

    if (mode_after != mode_before)
    {
        SerialWrite("[guard-exception-selftest] FAIL: global guard mode mutated during scoped self-test\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 4);
        return;
    }
    if (!excepted_allowed)
    {
        SerialWrite("[guard-exception-selftest] FAIL: excepted image was denied\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 2);
        return;
    }
    if (control_allowed)
    {
        // The dangerous failure: the gate let a Warn/Deny image with
        // NO exception through. That is indistinguishable from the
        // guard being off, and it is exactly what must never regress.
        SerialWrite("[guard-exception-selftest] FAIL: non-excepted image was ALLOWED (gate is not enforcing)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 3);
        return;
    }

    // Explicit PASS line: the absence of a FAIL is not proof the
    // self-test ran. This one sentence is the grep-able evidence that
    // both directions held on this boot.
    SerialWrite("[guard-exception-selftest] PASS (excepted image allowed; non-excepted image still default-denied)\n");
}

void WriteLe16At(u8* buf, u32 off, u16 v)
{
    buf[off + 0] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32At(u8* buf, u32 off, u32 v)
{
    buf[off + 0] = static_cast<u8>(v & 0xFFu);
    buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
    buf[off + 2] = static_cast<u8>((v >> 16u) & 0xFFu);
    buf[off + 3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

// Build a synthetic 1024-byte PE32+ image in `pe` with configurable
// DllCharacteristics, ExDllCharacteristics, section characteristics, and
// Authenticode certificate directory.
void MakeSyntheticPe64ForMitigation(u8 pe[1024], u16 dll_chars, u32 ex_dll_chars, bool wx_section, bool signed_dir)
{
    VZero(pe, 1024);
    pe[0] = 'M';
    pe[1] = 'Z';
    constexpr u32 kPeOff = 0x40u;
    WriteLe32At(pe, 0x3Cu, kPeOff);

    // "PE\0\0" + COFF FileHeader (20 bytes)
    pe[kPeOff + 0] = 'P';
    pe[kPeOff + 1] = 'E';
    WriteLe16At(pe, kPeOff + 4u + 2u, 1u);    // NumberOfSections = 1
    WriteLe16At(pe, kPeOff + 4u + 16u, 240u); // SizeOfOptionalHeader = 240 (PE32+ standard)

    // Optional Header (PE32+, magic 0x020B) at kPeOff + 24 = 0x58
    constexpr u32 kOptOff = kPeOff + 24u;
    WriteLe16At(pe, kOptOff + 0u, kPeOptHdr64Magic);
    WriteLe32At(pe, kOptOff + 60u, 0x200u); // SizeOfHeaders
    WriteLe16At(pe, kOptOff + 70u, dll_chars);
    WriteLe32At(pe, kOptOff + 108u, 16u); // NumberOfRvaAndSizes

    // Security Directory (index 4 -> opt + 112 + 32)
    if (signed_dir)
    {
        WriteLe32At(pe, kOptOff + 112u + 4u * 8u + 0u, 0x380u); // file offset
        WriteLe32At(pe, kOptOff + 112u + 4u * 8u + 4u, 0x20u);  // size
    }

    // Debug Directory (index 6 -> opt + 112 + 48) mapped inside .text section (RVA 0x1000 -> file 0x200)
    if (ex_dll_chars != 0u)
    {
        WriteLe32At(pe, kOptOff + 112u + 6u * 8u + 0u, 0x1000u); // RVA
        WriteLe32At(pe, kOptOff + 112u + 6u * 8u + 4u, 28u);     // 1 debug entry
        // IMAGE_DEBUG_DIRECTORY at file offset 0x200
        WriteLe32At(pe, 0x200u + 12u, kImageDebugTypeExDllCharacteristics);
        WriteLe32At(pe, 0x200u + 16u, 4u);      // SizeOfData
        WriteLe32At(pe, 0x200u + 20u, 0x1040u); // AddressOfRawData
        WriteLe32At(pe, 0x200u + 24u, 0x240u);  // PointerToRawData
        WriteLe32At(pe, 0x240u, ex_dll_chars);
    }

    // Section Header 0 at kOptOff + 240 = 0x148
    constexpr u32 kSecOff = kOptOff + 240u;
    pe[kSecOff + 0] = '.';
    pe[kSecOff + 1] = 't';
    pe[kSecOff + 2] = 'e';
    pe[kSecOff + 3] = 'x';
    pe[kSecOff + 4] = 't';
    WriteLe32At(pe, kSecOff + 8u, 0x200u);   // VirtualSize
    WriteLe32At(pe, kSecOff + 12u, 0x1000u); // VirtualAddress
    WriteLe32At(pe, kSecOff + 16u, 0x180u);  // SizeOfRawData
    WriteLe32At(pe, kSecOff + 20u, 0x200u);  // PointerToRawData
    const u32 scn_chars = wx_section ? (kPeScnMemExecute | kPeScnMemWrite) : kPeScnMemExecute;
    WriteLe32At(pe, kSecOff + 36u, scn_chars);
}

void MitigationSelfTest()
{
    using arch::SerialWrite;
    const Mode mode_before = GuardMode();

    static u8 pe_hardened[1024];
    static u8 pe_weak[1024];
    MakeSyntheticPe64ForMitigation(
        pe_hardened,
        static_cast<u16>(kImageDllCharacteristicsDynamicBase | kImageDllCharacteristicsNxCompat |
                         kImageDllCharacteristicsGuardCf | kImageDllCharacteristicsHighEntropyVa),
        kImageDllCharacteristicsExCetCompat | kImageDllCharacteristicsExForwardCfiCompat, /*wx_section=*/false,
        /*signed_dir=*/true);
    MakeSyntheticPe64ForMitigation(pe_weak, 0u, 0u, /*wx_section=*/true, /*signed_dir=*/false);

    const char* const kTestName = "selftest-mitig-pe.exe";
    const char* const kSigTestName = "selftest-mitig-sig.exe";
    const char* const kWeakTestName = "selftest-mitig-weak.exe";
    const ImageMitigationPolicy prev_default = GuardGetDefaultMitigationPolicy();
    // Hardened fixture: every Strict requirement except the signature.
    // block_unsigned fails closed until an Authenticode verifier exists,
    // so Strict itself can never pass (checked separately below).
    ImageMitigationPolicy strict_no_sig = ImageMitigationPolicy::Strict();
    strict_no_sig.block_unsigned = false;
    const bool had_rule = GuardSetImageMitigationPolicy(kTestName, strict_no_sig);
    ImageMitigationPolicy sig_only = ImageMitigationPolicy::Permissive();
    sig_only.block_unsigned = true;
    const bool had_sig_rule = GuardSetImageMitigationPolicy(kSigTestName, sig_only);
    const bool had_weak_rule = GuardSetImageMitigationPolicy(kWeakTestName, ImageMitigationPolicy::Strict());

    const ImageDescriptor d_ok{ImageKind::WindowsPE, kTestName, pe_hardened, sizeof(pe_hardened)};
    const ImageDescriptor d_bad{ImageKind::WindowsPE, kWeakTestName, pe_weak, sizeof(pe_weak)};
    // pe_hardened carries an in-bounds certificate table of junk bytes.
    const ImageDescriptor d_sig{ImageKind::WindowsPE, kSigTestName, pe_hardened, sizeof(pe_hardened)};
    const MitigationEvalResult r_ok = GuardCheckImageMitigations(d_ok);
    Report bad_rep{};
    VZero(&bad_rep, sizeof(bad_rep));
    const MitigationEvalResult r_bad = GuardCheckImageMitigations(d_bad, &bad_rep);
    const MitigationEvalResult r_sig = GuardCheckImageMitigations(d_sig);

    (void)GuardRemoveImageMitigationPolicy(kTestName);
    (void)GuardRemoveImageMitigationPolicy(kSigTestName);
    (void)GuardRemoveImageMitigationPolicy(kWeakTestName);
    GuardSetDefaultMitigationPolicy(prev_default);

    const Mode mode_after = GuardMode();
    if (mode_after != mode_before)
    {
        SerialWrite("[guard-mitigation-selftest] FAIL: global guard mode mutated\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 10);
        return;
    }
    if (!had_rule || !r_ok.compliant || r_ok.violation_mask != kViolationNone)
    {
        SerialWrite("[guard-mitigation-selftest] FAIL: hardened PE rejected\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 11);
        return;
    }
    const u32 expected_bad_mask = kViolationNx | kViolationAslr | kViolationHighEntropyVa | kViolationCfg |
                                  kViolationCetSs | kViolationCetIbt | kViolationStrictWx | kViolationUnsigned;
    if (!had_weak_rule || r_bad.compliant || r_bad.violation_mask != expected_bad_mask || bad_rep.finding_count == 0u ||
        bad_rep.findings[0].code != kFindingMitigationViolation)
    {
        SerialWrite("[guard-mitigation-selftest] FAIL: weak PE mitigation violations mismatch\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 12);
        return;
    }
    if (!had_sig_rule || r_sig.compliant || r_sig.violation_mask != kViolationUnsigned)
    {
        // A-S9: a present-but-unverified certificate table must not
        // satisfy block_unsigned.
        SerialWrite("[guard-mitigation-selftest] FAIL: unverified certificate table satisfied block_unsigned\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 14);
        return;
    }

    // The Exploit Guard legs below run on a private table, not the live one:
    // GuardSelfTest is reachable at runtime (`guard test` in the shell), so
    // throw-away rules in the live table would apply to real spawns (and
    // trip the unidentified-host fail-closed branch) and the legs' hits
    // would land in the live audit counters. The private table and the CFG
    // bitmap fixture are shared between concurrent runs, so
    // g_exploit_selftest_lock is held while they are in use; nothing below
    // sleeps or logs under it. The live guard mode is read once up front.
    const Mode live_mode = GuardMode();
    bool bmp_ok = false;
    bool eg_set = false;
    ExploitGuardQueryResult r_dll{};
    ExploitGuardQueryResult r_cfg_ok{};
    ExploitGuardQueryResult r_cfg_bad{};
    ExploitGuardQueryResult r_sp_ok{};
    ExploitGuardQueryResult r_sp_bad{};
    bool load_rule_set = false;
    bool host_ok = false;
    bool disk_dll_ok = false;
    bool tagged_dll_ok = false;
    bool embedded_ok = false;
    bool norule_ok = false;
    u64 load_denies = 0;
    bool hash_rule_set = false;
    bool renamed_dll_ok = false;
    bool unhashed_ok = false;
    bool other_hash_ok = false;
    u64 hash_denies = 0;
    {
        sync::SpinLockGuard selftest_guard(g_exploit_selftest_lock);
        ExploitGuardTable& eg = g_exploit_selftest_table;
        eg.Clear();

        // Wave 25: Deep ExploitGuard policy check (CFG target table, stack-pivot, unsigned DLL).
        static const u32 kCfgRvas[] = {0x100u, 0x200u};
        static CfgTargetTable cfg_tbl;
        constexpr u64 kImgBase = 0x0000000140000000ULL;
        bmp_ok = cfg_tbl.Init(kImgBase, 0x4000ULL, kCfgRvas, 2u) && cfg_tbl.IsValidTarget(kImgBase + 0x200ULL) &&
                 !cfg_tbl.IsValidTarget(kImgBase + 0x120ULL) && !cfg_tbl.Covers(kImgBase + 0x4000ULL);
        const char* const kEgName = "selftest-eg-app.exe";
        eg_set = eg.SetPolicy(kEgName, nullptr, ExploitGuardPolicy::Strict());

        ExploitGuardImageQuery q_dll{};
        q_dll.image_name = kEgName;
        q_dll.is_dll = true;
        q_dll.is_signed = false;
        q_dll.requests_wx_or_dynamic_code = true;
        r_dll = eg.CheckImagePolicy(q_dll);
        r_cfg_ok = eg.ValidateIndirectCallTarget(kEgName, nullptr, &cfg_tbl, kImgBase + 0x100ULL);
        r_cfg_bad = eg.ValidateIndirectCallTarget(kEgName, nullptr, &cfg_tbl, kImgBase + 0x120ULL);

        ThreadStackBounds sb{};
        sb.stack_limit = 0x00007FF000000000ULL;
        sb.stack_base = 0x00007FF000010000ULL;
        sb.guard_size = 0x1000ULL;
        ShadowStackCheckState ss{};
        ss.expected_return_va = kImgBase + 0x100ULL;
        ss.actual_return_va = kImgBase + 0x100ULL;
        ss.ssp_limit = 0x00007FF100000000ULL;
        ss.ssp_base = 0x00007FF100004000ULL;
        ss.ssp = 0x00007FF100003FF0ULL;
        ss.cet_active = true;
        // The private table has no ROP hook registered, so CheckStackPivot
        // runs no foreign code under the lock.
        r_sp_ok = eg.CheckStackPivot(kEgName, nullptr, 0x00007FF00000F000ULL, sb, &ss);
        r_sp_bad = eg.CheckStackPivot(kEgName, nullptr, 0x0000000000400000ULL, sb, &ss);

        // A-S13: the load-time body the PE loader's entry points run. A host
        // with a block_unsigned_dll rule must refuse a disk-provenance DLL
        // (counted as a deny, refused under Enforce) also when it is named
        // by a launcher-tagged label, accept a kernel-embedded one, and a
        // host with no rule must accept either.
        eg.Clear();
        static u8 disk_dll[64] = {'M', 'Z'};
        static const u8 kEmbeddedDll[64] = {'M', 'Z'};
        const char* const kLoadHost = "selftest-eg-load.exe";
        const char* const kTaggedHost = "fat32-launch:SELFTEST-EG-LOAD.EXE";
        ExploitGuardPolicy unsigned_block{};
        unsigned_block.block_unsigned_dll = true;
        load_rule_set = eg.SetPolicy(kLoadHost, nullptr, unsigned_block);
        host_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {kLoadHost, nullptr}, kLoadHost, disk_dll,
                                     sizeof(disk_dll), false, false);
        disk_dll_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {kLoadHost, nullptr}, "selftest-disk.dll", disk_dll,
                                         sizeof(disk_dll), true, false);
        tagged_dll_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {kTaggedHost, nullptr}, "selftest-disk.dll",
                                           disk_dll, sizeof(disk_dll), true, false);
        embedded_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {kLoadHost, nullptr}, "selftest-embedded.dll",
                                         kEmbeddedDll, sizeof(kEmbeddedDll), true, false);
        load_denies = eg.AuditCounters().image_policy_denies;
        (void)eg.RemovePolicyByBasename(kLoadHost);
        norule_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {"selftest-eg-norule.exe", nullptr}, "selftest-disk.dll",
                                       disk_dll, sizeof(disk_dll), true, false);

        // A digest-keyed rule is the same bytes under any name: a renamed host
        // carrying the digest meets the rule, a load with no digest is refused
        // (fail closed) while the rule is installed, and a different digest is
        // not caught by it.
        eg.Clear();
        static const u8 kHostSha[kExploitGuardSha256Bytes] = {0xD0, 0xE7, 0x05, 0x13};
        static const u8 kOtherSha[kExploitGuardSha256Bytes] = {0x11, 0x22};
        hash_rule_set = eg.SetPolicy(nullptr, kHostSha, unsigned_block);
        renamed_dll_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {"renamed-host.exe", kHostSha}, "selftest-disk.dll",
                                            disk_dll, sizeof(disk_dll), true, false);
        unhashed_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {"renamed-host.exe", nullptr}, "selftest-disk.dll",
                                         disk_dll, sizeof(disk_dll), true, false);
        other_hash_ok = AdmitExploitLoadOn(eg, nullptr, live_mode, {"selftest-eg-load.exe", kOtherSha},
                                           "selftest-disk.dll", disk_dll, sizeof(disk_dll), true, false);
        hash_denies = eg.AuditCounters().image_policy_denies;
        eg.Clear();
    }

    if (!bmp_ok || !eg_set || r_dll.allowed ||
        (r_dll.violation_mask & (kEgViolationDynamicCode | kEgViolationUnsignedDll)) !=
            (kEgViolationDynamicCode | kEgViolationUnsignedDll) ||
        !r_cfg_ok.allowed || r_cfg_bad.allowed || (r_cfg_bad.violation_mask & kEgViolationCfgInvalidTarget) == 0u ||
        !r_sp_ok.allowed || r_sp_bad.allowed || (r_sp_bad.violation_mask & kEgViolationStackPivot) == 0u)
    {
        SerialWrite("[guard-mitigation-selftest] FAIL: Wave 25 ExploitGuard policy check failed\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 13);
        return;
    }

    const bool expect_disk_ok = live_mode != Mode::Enforce;
    if (!load_rule_set || !host_ok || disk_dll_ok != expect_disk_ok || tagged_dll_ok != expect_disk_ok ||
        !embedded_ok || load_denies != 2u || !norule_ok)
    {
        SerialWrite("[guard-mitigation-selftest] FAIL: load-time exploit-guard unsigned-DLL block\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 15);
        return;
    }

    if (!hash_rule_set || renamed_dll_ok != expect_disk_ok || unhashed_ok != expect_disk_ok || !other_hash_ok ||
        hash_denies != 2u)
    {
        SerialWrite(
            "[guard-mitigation-selftest] FAIL: hash-keyed exploit-guard rule bypassed by rename or missing digest\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 16);
        return;
    }

    SerialWrite("[guard-mitigation-selftest] PASS (PE32+ hardened compliant; weak PE caught 8/8 violations; "
                "cert table without verified signature is unsigned; ExploitGuard CFG/stack-pivot/DLL verified; "
                "load-time unsigned-DLL block enforced; hash-keyed rule survives rename)\n");
}

} // namespace

// ---------------------------------------------------------------
// Public API.
// ---------------------------------------------------------------

u32 GuardInjectionApis(const char* function_name)
{
    return PeImportNameMask(function_name, detail::kPeImportNameBytes, kSuspiciousApis, kSuspiciousApiCount);
}

Report Inspect(const ImageDescriptor& desc)
{
    Report r;
    VZero(&r, sizeof(r));
    r.verdict = Verdict::Allow;
    r.finding_count = 0;

    r.verdict = Worse(r.verdict, CheckNameDeny(desc, r));
    r.verdict = Worse(r.verdict, CheckHashDeny(desc, r));
    r.verdict = Worse(r.verdict, CheckPeImports(desc, r));
    r.verdict = Worse(r.verdict, CheckElfWx(desc, r));
    const MitigationEvalResult mit = GuardCheckImageMitigations(desc, &r);
    if (!mit.compliant)
    {
        r.verdict = Worse(r.verdict, Verdict::Deny);
    }
    return r;
}

bool GuardSetImageMitigationPolicy(const char* image_name, const ImageMitigationPolicy& policy)
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    return g_mitigation_table.SetRule(image_name, policy);
}

bool GuardRemoveImageMitigationPolicy(const char* image_name)
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    return g_mitigation_table.RemoveRule(image_name);
}

ImageMitigationPolicy GuardGetImageMitigationPolicy(const char* image_name)
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    return g_mitigation_table.ResolvePolicy(image_name);
}

void GuardSetDefaultMitigationPolicy(const ImageMitigationPolicy& policy)
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    g_mitigation_table.SetDefaultPolicy(policy);
}

ImageMitigationPolicy GuardGetDefaultMitigationPolicy()
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    return g_mitigation_table.DefaultPolicy();
}

u32 GuardMitigationRuleCount()
{
    sync::SpinLockGuard guard(g_mitigation_lock);
    return g_mitigation_table.Count();
}

MitigationEvalResult GuardCheckImageMitigations(const ImageDescriptor& desc, Report* report_out)
{
    const ImageMitigationPolicy policy = GuardGetImageMitigationPolicy(desc.name);
    MitigationEvalResult res{};
    res.applied_policy = policy;
    if (!policy.AnyRequired())
    {
        res.compliant = true;
        return res;
    }

    if (desc.kind == ImageKind::WindowsPE)
    {
        const PeMitigationInfo pe_info = ExtractPeMitigationInfo(desc.bytes, desc.size);
        res = EvaluatePeMitigations(pe_info, policy);
    }
    else if (desc.kind == ImageKind::NativeElf)
    {
        const ElfMitigationInfo elf_info = ExtractElfMitigationInfo(desc.bytes, desc.size);
        res = EvaluateElfMitigations(elf_info, policy);
    }
    else
    {
        // KernelThread / UserThread have no image bytes; mitigation flags apply to binaries.
        res.compliant = true;
        return res;
    }

    if (!res.compliant && report_out != nullptr)
    {
        AppendFinding(*report_out, kFindingMitigationViolation, "image failed exploit mitigation policy");
    }
    return res;
}

bool GuardSetExploitPolicy(const char* image_name, const u8* image_sha256, const ExploitGuardPolicy& policy)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.SetPolicy(image_name, image_sha256, policy);
}

bool GuardRemoveExploitPolicyBySha256(const u8 image_sha256[kExploitGuardSha256Bytes])
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.RemovePolicyBySha256(image_sha256);
}

bool GuardRemoveExploitPolicyByBasename(const char* image_name)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.RemovePolicyByBasename(image_name);
}

void GuardSetDefaultExploitPolicy(const ExploitGuardPolicy& policy)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    g_exploit_table.SetDefaultPolicy(policy);
}

ExploitGuardPolicy GuardGetDefaultExploitPolicy()
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.DefaultPolicy();
}

ExploitGuardPolicy GuardGetExploitPolicy(const char* image_name, const u8* image_sha256)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.ResolvePolicy(image_name, image_sha256);
}

u32 GuardExploitPolicyCount()
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.Count();
}

void GuardRegisterRopShadowStackHook(RopShadowStackHook hook, void* ctx)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    g_exploit_table.RegisterRopShadowStackHook(hook, ctx);
}

ExploitGuardAuditCounters GuardExploitAuditCounters()
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.AuditCounters();
}

void GuardResetExploitAuditCounters()
{
    sync::SpinLockGuard guard(g_exploit_lock);
    g_exploit_table.ResetAuditCounters();
}

ExploitGuardQueryResult GuardCheckImagePolicy(const ExploitGuardImageQuery& query)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.CheckImagePolicy(query);
}

ExploitGuardQueryResult GuardValidateIndirectCallTarget(const char* image_name, const u8* image_sha256,
                                                        const CfgTargetTable* table, u64 target_va)
{
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.ValidateIndirectCallTarget(image_name, image_sha256, table, target_va);
}

ExploitGuardQueryResult GuardCheckStackPivot(const char* image_name, const u8* image_sha256, u64 current_rsp,
                                             const ThreadStackBounds& bounds, const ShadowStackCheckState* shadow_state)
{
    // Phase 1 under the lock; the registered ROP hook is foreign code, so it
    // runs on a snapshot with g_exploit_lock released, then phase 2 re-takes
    // the lock to fold its verdict into the counters. A hook (and its ctx)
    // unregistered concurrently may still be invoked once from the snapshot:
    // registrants must keep both valid until no check can be in flight.
    StackPivotPrecheck pre{};
    {
        sync::SpinLockGuard guard(g_exploit_lock);
        pre = g_exploit_table.StackPivotPrecheckFor(image_name, image_sha256, current_rsp, bounds, shadow_state);
        if (!pre.hook_pending)
            return pre.result;
    }
    const bool hook_ok = pre.hook(pre.shadow_snapshot, pre.hook_ctx);
    sync::SpinLockGuard guard(g_exploit_lock);
    return g_exploit_table.ApplyRopHookOutcome(pre, hook_ok);
}

ExploitGuardQueryResult GuardCheckSyscallStackPivot(const ExploitGuardHostId& host, u64 user_rsp,
                                                    const ThreadStackBounds& bounds, bool system_default)
{
    // No shadow-stack leg here (no CET source), so no hook and one lock take.
    sync::SpinLockGuard guard(g_exploit_lock);
    if (system_default && !g_exploit_table.HasExplicitRule(host.name, host.sha256))
        return ExploitGuardTable::SystemImageStackPivotCheck(user_rsp, bounds);
    return g_exploit_table.StackPivotPrecheckFor(host.name, host.sha256, user_rsp, bounds, nullptr, false).result;
}

namespace
{

// A-S13: shared body of the load-time Exploit Guard entry points. The
// decision is guard_exploit_load.h's EvaluateExploitLoad (host-tested);
// this wrapper supplies the lock, the kernel .rodata provenance test, the
// mode and the reporting. It takes the table lock exactly once.
bool AdmitExploitLoadOn(ExploitGuardTable& table, sync::SpinLock* lock, Mode mode, const ExploitGuardHostId& host_id,
                        const char* image_label, const u8* bytes, u64 size, bool is_dll, bool report)
{
    const bool kernel_provenance = GuardBytesWithin(bytes, size, _rodata_start, _rodata_end);
    auto with_table = [&table, lock](auto&& fn)
    {
        if (lock == nullptr)
        {
            fn(table);
            return;
        }
        sync::SpinLockGuard guard(*lock);
        fn(table);
    };
    const ExploitLoadVerdict v = EvaluateExploitLoad(with_table, host_id, bytes, size, is_dll, kernel_provenance, mode);

    const char* host = host_id.name != nullptr ? host_id.name : "<unnamed>";
    const char* label = image_label != nullptr ? image_label : host;
    switch (v.action)
    {
    case ExploitLoadAction::Allow:
        return true;
    case ExploitLoadAction::AllowAdvisory:
        if (report)
            KLOG_WARN_S("security/guard", "exploit-guard advisory: would DENY load (mode=Advisory)", "image", label);
        return true;
    case ExploitLoadAction::Deny:
    default:
        // The boot self-test drives a deliberate deny; it must not log or
        // publish an ImageRejected event on every clean boot.
        if (!report)
            return false;
        KLOG_WARN_2V("security/guard", "exploit-guard DENY load", "violation_mask", v.result.violation_mask, "is_dll",
                     is_dll ? 1u : 0u);
        KLOG_WARN_S("security/guard", "exploit-guard DENY host", "host", host);
        KLOG_WARN_S("security/guard", "exploit-guard DENY image", "image", label);
        EventRingPublishKind(EventKind::ImageRejected, 0, static_cast<u64>(v.result.violation_mask), 0, label);
        return false;
    }
}

} // namespace

// GAP: name-keyed rules still match by leaf only, so a renamed copy escapes a NAME rule (SHA-256 rules do not) -
// revisit if per-path rules are wanted
bool GuardIsSystemHostImage(const u8* bytes, u64 size, const char* name, const u8* sha256)
{
    if (!GuardBytesWithin(bytes, size, _rodata_start, _rodata_end))
        return false;
    sync::SpinLockGuard guard(g_exploit_lock);
    return !g_exploit_table.HasExplicitRule(ExploitGuardHostIdentity(name), sha256);
}

bool GuardAdmitHostImage(const ExploitGuardHostId& host, const u8* bytes, u64 size)
{
    return AdmitExploitLoadOn(g_exploit_table, &g_exploit_lock, GuardMode(), host, host.name, bytes, size,
                              /*is_dll=*/false, /*report=*/true);
}

bool GuardAdmitDllImage(const ExploitGuardHostId& host, const char* dll_name, const u8* bytes, u64 size)
{
    return AdmitExploitLoadOn(g_exploit_table, &g_exploit_lock, GuardMode(), host, dll_name, bytes, size,
                              /*is_dll=*/true, /*report=*/true);
}

bool Gate(const ImageDescriptor& desc)
{
    return GateWithOptions(desc, GateOptions{});
}

bool GateStreamedPe(ImageDescriptor& desc, u64 file_len, PeImportReadFn read_at, void* ctx, StreamedPeJudgement& j)
{
    j = StreamedPeJudgement{};
    ++g_scan_count;
    GateOptions opts{};
    opts.always_out = &j.remember;
    const Mode mode = EffectiveMode(opts);
    j.unseen = AdmittedUnseen(desc, mode);
    if (j.unseen)
        return true;
    SummarizePeImports(desc.bytes, desc.size, file_len, read_at, ctx, &j.imports);
    desc.pe_imports = &j.imports;
    return JudgeImage(desc, opts, mode);
}

bool GateBoundPeImports(const ImageDescriptor& desc, u32 bound_apis, StreamedPeJudgement& j)
{
    // GAP: an exception covers whatever the file binds, also names that depend on the load address and were not on the
    // screen when it was given - revisit if the judged api_mask is stored with the exception.
    if (j.unseen)
        return true;
    if ((bound_apis & ~j.imports.api_mask) != 0)
    {
        arch::SerialWrite("[guard] bound import names differ from the ones in the file: judging the image again\n");
        j.imports.api_mask |= bound_apis;
        ImageDescriptor bound = desc;
        bound.pe_imports = &j.imports;
        // Only this answer counts now: it was given with the real names on the
        // screen. An exception is not looked up, one stored since the first
        // question was given without them.
        j.remember = false;
        ++g_scan_count;
        GateOptions opts{};
        opts.always_out = &j.remember;
        if (!JudgeImage(bound, opts, EffectiveMode(opts)))
            return false;
    }
    u8 h[kImageDigestBytes];
    if (j.remember && DescriptorDigest(desc, h))
        GuardRememberAllow(h);
    j.remember = false;
    return true;
}

bool GateThread(ImageKind kind, const char* name)
{
    // Kernel-internal threads (idle-bsp, reaper, smp-apN, future
    // kworkers) are spawned by code we trust as axiomatically as
    // the rest of the kernel. They have no image bytes to inspect
    // and no attacker-controlled provenance — gating them serves
    // no defensive purpose but CAN brick the boot if an operator
    // misconfigures NAME_DENY (e.g. adds "reaper" by mistake,
    // kernel then refuses to spawn its own reaper thread).
    //
    // Give kernel threads an unconditional pass. User threads
    // (spawned by PE/ELF loaders for ring-3 tasks) still run
    // through Inspect's name-deny path — that's the only thread
    // class with attacker-controlled name input.
    if (kind == ImageKind::KernelThread)
    {
        return true;
    }
    ImageDescriptor d{kind, name != nullptr ? name : "(thread)", nullptr, 0};
    return Gate(d);
}

void GuardLoadAllowlist()
{
    LoadAllowlist();
}

void GuardRememberAllow(const u8 hash[32])
{
    if (IsHashAllowed(hash))
        return;
    if (!AppendAllowedHash(hash))
        return;
    SaveAllowlist();

    char hex[kImageDigestHexChars + 1];
    FormatHexDigest(hash, hex);
    hex[kImageDigestHexChars] = '\0';
    arch::SerialWrite("[guard] exception added: sha256=");
    arch::SerialWrite(hex);
    arch::SerialWrite("\n");
    // Also on klog so the addition lands in dmesg and the panic-dump
    // replay, not only on the boot-time serial stream.
    KLOG_WARN_S("security/guard", "operator added an image exception", "sha256", hex);
}

void GuardSeedExceptionsFromCmdline(const char* cmdline)
{
    const u32 n = SeedFromCmdline(cmdline);
    g_cmdline_seeded = n;
    if (n == 0)
        return;

    // Loud on purpose. This is the one path that grants an exception
    // with nobody at the console, so it must be impossible to read a
    // boot log and miss that it happened.
    arch::SerialWrite("[guard] NOTICE: boot cmdline pre-authorised images — guard exceptions ARE in force\n");
    KLOG_WARN_V("security/guard", "cmdline-seeded image exceptions in force (guard-allow=)", n);
}

u32 GuardExceptionCount()
{
    sync::SpinLockGuard guard(g_allowlist_lock);
    return g_allowlist.count;
}

u32 GuardCmdlineSeededCount()
{
    return g_cmdline_seeded;
}

bool GuardExceptionGet(u32 index, u8 out[32])
{
    if (out == nullptr)
        return false;
    sync::SpinLockGuard guard(g_allowlist_lock);
    if (index >= g_allowlist.count)
        return false;
    for (u32 i = 0; i < kImageDigestBytes; ++i)
        out[i] = g_allowlist.digests[index][i];
    return true;
}

bool GuardForgetException(u32 index)
{
    bool removed = false;
    {
        sync::SpinLockGuard guard(g_allowlist_lock);
        removed = g_allowlist.RemoveAt(index);
    }
    if (!removed)
        return false;
    SaveAllowlist();
    KLOG_WARN_V("security/guard", "operator removed an image exception (index)", index);
    return true;
}

Mode GuardMode()
{
    return static_cast<Mode>(__atomic_load_n(&g_mode_raw, __ATOMIC_ACQUIRE));
}

void SetGuardMode(Mode m)
{
    const Mode old = static_cast<Mode>(__atomic_exchange_n(&g_mode_raw, static_cast<u8>(m), __ATOMIC_ACQ_REL));
    arch::SerialWrite("[guard] mode changed: ");
    arch::SerialWrite(GuardModeName(old));
    arch::SerialWrite(" -> ");
    arch::SerialWrite(GuardModeName(m));
    arch::SerialWrite("\n");
}

const char* GuardModeName(Mode m)
{
    switch (m)
    {
    case Mode::Off:
        return "off";
    case Mode::Advisory:
        return "advisory";
    case Mode::Enforce:
        return "enforce";
    default:
        return "?";
    }
}

u64 GuardScanCount()
{
    return g_scan_count;
}
u64 GuardAllowCount()
{
    return g_allow_count;
}
u64 GuardWarnCount()
{
    return g_warn_count;
}
u64 GuardDenyCount()
{
    return g_deny_count;
}

const Report* GuardLastReport()
{
    return &g_last_report;
}

bool GuardPromptActive()
{
    // SEQ_CST: after GuardPromptHoldOffRaise a false means that no prompt opens.
    return __atomic_load_n(&g_prompt_active, __ATOMIC_SEQ_CST);
}

void GuardPromptHoldOffRaise()
{
    __atomic_add_fetch(&g_prompt_hold_offs, 1, __ATOMIC_SEQ_CST);
}

bool GuardPromptHoldOffBegin()
{
    GuardPromptHoldOffRaise();
    if (!GuardPromptActive())
        return true;
    GuardPromptHoldOffEnd();
    return false;
}

void GuardPromptHoldOffEnd()
{
    __atomic_sub_fetch(&g_prompt_hold_offs, 1, __ATOMIC_SEQ_CST);
}

namespace
{

// The system volume GUARD.DAT came from was revoked (fs/system_volume.h
// SystemVolumeOnRevoke): withdraw the exceptions it supplied. An operator
// approval of the same digest made since is withdrawn too (fail closed: it
// asks again). GUARD.DAT is not rewritten (a revoked selection has no
// volume); the RamVol copy (/run/guard-allowed) is, so a reload this boot
// cannot bring the withdrawn digests back.
void OnSystemVolumeRevoked()
{
    sync::AdaptiveMutexLock(g_persist_mutex);
    u32 removed = 0;
    for (u32 i = 0; i < g_disk_added_count; ++i)
    {
        if (RemoveAllowedHash(g_disk_added[i]))
            ++removed;
    }
    g_disk_added_count = 0;
    sync::AdaptiveMutexUnlock(g_persist_mutex);
    if (removed != 0)
        SaveAllowlist(); // takes g_persist_mutex itself
    KLOG_WARN_V("security/guard", "system volume revoked (possible tampering): GUARD.DAT exceptions withdrawn",
                removed);
}

} // namespace

void GuardLoadDiskExceptions()
{
    if (g_disk_loaded)
    {
        arch::SerialWrite("[guard] disk exceptions already loaded (ignored)\n");
        return;
    }
    g_disk_loaded = true;
    // Before loading: a revoke during or after the load withdraws them.
    if (!fs::SystemVolumeOnRevoke(&OnSystemVolumeRevoked))
        KLOG_WARN("security/guard", "no system-volume revoke hook slot; a later revoke keeps GUARD.DAT exceptions");
    LoadDiskExceptions();

    // Now that the disk path is live, persist whatever the RamVol /
    // cmdline path already installed so a first-boot cmdline seed
    // survives into the on-disk file without the operator having to
    // re-approve on the next reboot.
    if (GuardExceptionCount() > 0)
    {
        sync::AdaptiveMutexLock(g_persist_mutex);
        SaveDiskExceptions();
        sync::AdaptiveMutexUnlock(g_persist_mutex);
    }
}

void GuardInit()
{
    if (g_init_done)
    {
        core::Log(core::LogLevel::Warn, "security/guard", "GuardInit called twice (ignored)");
        return;
    }
    g_init_done = true;
    // A-S8: boot enforcing unless the operator explicitly chose Advisory
    // on the cmdline. FindBootCmdline(0) reads the early-boot cache.
    const GuardBootModeResolution boot_mode = GuardResolveBootMode(duetos::core::FindBootCmdline(0));
    g_boot_mode_source = boot_mode.source;
    __atomic_store_n(&g_mode_raw, static_cast<u8>(boot_mode.mode), __ATOMIC_RELEASE);
    g_scan_count = 0;
    g_allow_count = 0;
    g_warn_count = 0;
    g_deny_count = 0;
    VZero(&g_last_report, sizeof(g_last_report));
    g_allowlist.Clear();
    {
        sync::SpinLockGuard guard(g_mitigation_lock);
        g_mitigation_table.Clear();
    }
    {
        sync::SpinLockGuard guard(g_exploit_lock);
        g_exploit_table.Clear();
    }
    g_cmdline_seeded = 0;
    arch::SerialWrite("[guard] init (mode=");
    arch::SerialWrite(GuardModeName(boot_mode.mode));
    if (boot_mode.source == GuardBootModeSource::OperatorCmdline)
    {
        arch::SerialWrite(", source=operator cmdline)\n");
        if (boot_mode.mode != Mode::Enforce)
            KLOG_WARN("security/guard", "operator booted the image guard in advisory mode (guard=advisory)");
    }
    else if (boot_mode.source == GuardBootModeSource::RejectedCmdline)
    {
        arch::SerialWrite(", source=default; unrecognised guard= value ignored)\n");
        KLOG_WARN("security/guard", "unrecognised guard= cmdline value ignored; booting in enforce");
    }
    else
    {
        arch::SerialWrite(", source=default)\n");
    }
    LoadAllowlist();
    // Cmdline seeding runs after the stored list so a `guard-allow=`
    // digest that is already stored is a no-op rather than a
    // duplicate. FindBootCmdline(0) reads the cache populated in
    // early boot — the low Multiboot mapping is long gone by now.
    GuardSeedExceptionsFromCmdline(duetos::core::FindBootCmdline(0));

    // A-S13: the operator's per-image Exploit Guard rules
    // (`guard-exploit=<image>:<profile>` or `guard-exploit=sha256=<hex64>:<profile>`), enforced at PE load by
    // GuardAdmitHostImage / GuardAdmitDllImage.
    auto install = [](const char* name, const u8* sha, const ExploitGuardPolicy& policy)
    { return GuardSetExploitPolicy(name, sha, policy); };
    const ExploitGuardSeedStats eg = SeedExploitGuardFromCmdline(duetos::core::FindBootCmdline(0), install);
    if (eg.installed != 0)
        KLOG_INFO_V("security/guard", "cmdline-seeded exploit-guard rules in force (guard-exploit=)", eg.installed);
    if (eg.rejected != 0)
        KLOG_WARN_V("security/guard", "malformed or unknown guard-exploit= rules ignored", eg.rejected);
}

void GuardSelfTest()
{
    using arch::SerialWrite;
    // Fake clean ELF header — 0x7F 'E' 'L' 'F', class=2, otherwise zeroed.
    u8 clean_elf[64];
    VZero(clean_elf, sizeof(clean_elf));
    clean_elf[0] = 0x7F;
    clean_elf[1] = 'E';
    clean_elf[2] = 'L';
    clean_elf[3] = 'F';
    clean_elf[4] = 2;
    ImageDescriptor d1{ImageKind::NativeElf, "test-clean-elf", clean_elf, sizeof(clean_elf)};
    Report r1 = Inspect(d1);
    if (r1.verdict != Verdict::Allow)
    {
        SerialWrite("[guard] self-test FAILED: clean ELF flagged\n");
        return;
    }

    // Fake PE with both CRT + WPM substrings embedded -> expect Deny.
    // `static` so the array lives in bss (zero-initialized by the boot
    // loader) rather than on the stack (which would invite memset).
    static u8 pe[512];
    VZero(pe, sizeof(pe));
    pe[0] = 'M';
    pe[1] = 'Z';
    const char* crt = "CreateRemoteThread";
    const char* wpm = "WriteProcessMemory";
    for (u32 i = 0; crt[i] != 0; ++i)
        pe[64 + i] = static_cast<u8>(crt[i]);
    for (u32 i = 0; wpm[i] != 0; ++i)
        pe[128 + i] = static_cast<u8>(wpm[i]);
    ImageDescriptor d2{ImageKind::WindowsPE, "test-inject-pe", pe, sizeof(pe)};
    Report r2 = Inspect(d2);
    if (r2.verdict != Verdict::Deny)
    {
        SerialWrite("[guard] self-test FAILED: PE injection combo not denied\n");
        return;
    }
    SerialWrite("[guard] self-test OK (clean-elf allowed; injection-pe denied)\n");

    ExceptionSelfTest();
    MitigationSelfTest();
    DefaultModeSelfTest();
}

} // namespace duetos::security
