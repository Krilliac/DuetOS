#pragma once

#include "security/guard_mitigations.h"
#include "security/guard_pe_imports.h"
#include "util/types.h"

/*
 * DuetOS security guard — v0 (advisory mode).
 *
 * Every loadable image — native ELF, Windows PE, kernel thread,
 * user thread — passes through `Gate()` before it gets to run.
 * The guard applies a small, explicit set of heuristics, produces
 * a Verdict, and (in Enforce mode) prompts the user to allow once,
 * allow always (adding a persistent exception), or deny if the
 * result is Warn or Deny. Images matching an existing exception
 * skip the heuristics entirely.
 *
 * Not a signature-verification / code-signing subsystem yet —
 * the hash denylist is a hook for the future "known-bad SHA-256"
 * catalogue. The heuristics are what a user-mode AV would call
 * "static analysis": W+X segments, suspicious import names,
 * entropy-based packer detection, name-based policy.
 *
 * Modes:
 *   Off        guard disabled; Gate() always returns Allow.
 *   Advisory   scan every image, log findings, always allow.
 *              Operator choice only: `guard=advisory` on the kernel
 *              cmdline, shell `guard advisory`, or the Lab profile.
 *   Enforce    scan every image, prompt on Warn/Deny, default-deny
 *              on timeout or closed prompt channel. DEFAULT at boot.
 *
 * Enforce is the boot default (deep-pass A-S8): under the old
 * Advisory default a Deny verdict was logged and the image loaded
 * anyway. A Warn on bytes compiled into the kernel's read-only image
 * is allowed without a prompt; see security/guard_boot_policy.h.
 *
 * Context: kernel. Gate() may block for an admin answer on COM1 or the
 * local PS/2 / USB HID keyboard (one prompt at a time; a second
 * concurrent prompt default-denies). Do NOT call from IRQ / softirq
 * context; task-context only.
 */

namespace duetos::security
{

enum class ImageKind : u8
{
    NativeElf,    // our own ELF binary
    WindowsPE,    // PE/COFF executable or DLL
    KernelThread, // scheduler-created in-kernel task
    UserThread,   // user-mode task (entry in user AddressSpace)
};

enum class Verdict : u8
{
    Allow, // nothing found, or only benign findings
    Warn,  // suspicious — Enforce mode prompts user
    Deny,  // outright block — Enforce mode refuses unless overridden
};

enum class Mode : u8
{
    Off,
    Advisory,
    Enforce,
};

/// Compact, stable finding codes. Shell / log lines reference them
/// so operators can grep for a specific heuristic fire.
enum FindingCode : u32
{
    kFindingNone = 0,
    kFindingHashDeny = 1,            // SHA-256 match against the deny list
    kFindingNameDeny = 2,            // filename match against the deny list
    kFindingPeInjection = 3,         // PE imports BOTH CreateRemoteThread + WriteProcessMemory
    kFindingPeSuspicious = 4,        // PE imports 2+ from the suspicious-API family
    kFindingElfWx = 5,               // ELF has a PT_LOAD segment that is both W and X
    kFindingHighEntropy = 6,         // image contains a region with Shannon entropy > 7.0
    kFindingPeNoImports = 7,         // PE whose import directory is empty (packer) or unreadable
    kFindingMitigationViolation = 8, // image violates its Per-Image Exploit Guard mitigation policy
};

inline constexpr u32 kMaxFindings = 8;

struct Finding
{
    u32 code;           // FindingCode
    const char* detail; // string literal lifetime — safe to store
};

struct Report
{
    Verdict verdict;
    u32 finding_count;
    Finding findings[kMaxFindings];
};

struct ImageDescriptor
{
    ImageKind kind;
    const char* name; // never null; caller uses "(unnamed)" when the path is unknown
    const u8* bytes;  // may be null for KernelThread / UserThread; a header prefix when streamed
    u64 size;
    // SHA-256 of the WHOLE image file when `bytes` is only a prefix (a streamed
    // PE); nullptr means `bytes`/`size` is the whole image and Gate hashes it.
    // Allowlist hits, the hash deny list and "always" exceptions key on it, so
    // a header prefix never stands in for the image.
    const u8* full_sha256 = nullptr;
    // What the whole PE file imports, set by GateStreamedPe when `bytes` is
    // only a prefix; nullptr means `bytes`/`size` is the whole image.
    const PeImportSummary* pe_imports = nullptr;
};

/// What the guard keeps between its two questions about one streamed PE load.
/// Lives on the loading task's stack; not shared.
struct StreamedPeJudgement
{
    PeImportSummary imports{}; ///< the names judged so far
    bool unseen = false;       ///< guard off, or the file had an exception before this load
    bool remember = false;     ///< the admin answered "always"; not stored yet
};

/// The injection-family APIs an imported function's name stands for: the same
/// bits as PeImportSummary::api_mask. Pure.
u32 GuardInjectionApis(const char* function_name);

/// Scan an image and produce a Report. Pure function — no side
/// effects, no prompts, no state changes. Always safe to call
/// regardless of mode (Inspect runs even in Off mode if callers
/// want to know what the guard WOULD flag).
Report Inspect(const ImageDescriptor& desc);

/// Full gate: runs Inspect, logs findings, and (in Enforce mode
/// on Warn/Deny) prompts the user. Returns true to let the caller
/// proceed, false to block.
///
/// In Advisory mode (an explicit operator choice), always returns
/// true even on Deny — findings are logged so operators can see
/// what the guard would have done.
bool Gate(const ImageDescriptor& desc);

/// Gate for a PE of which only a header prefix is in memory (`desc.bytes`, with
/// `desc.full_sha256` set). Reads the import tables through `read_at`, unless
/// the guard is off or has an exception for the file. `desc.pe_imports` then
/// points into `j`, which must outlive it. An "always" answer is held in `j`:
/// the exception is stored by GateBoundPeImports, so a load that ends before
/// that stores none. Task context: reads the file, may prompt.
bool GateStreamedPe(ImageDescriptor& desc, u64 file_len, PeImportReadFn read_at, void* ctx, StreamedPeJudgement& j);

/// Second half of GateStreamedPe, for the same `desc` and `j`: call it after
/// the imports are bound and before any code of the image runs. The guard
/// judged the names in the file; the binder reads them from the mapped image,
/// after relocation and with the addresses of earlier imports already written,
/// so a crafted file can swap a name in between. No linker makes such a file.
/// When `bound_apis` (GuardInjectionApis bits) holds one the guard has not seen,
/// the image is judged and reported again, whatever was answered before. False:
/// refuse the load.
bool GateBoundPeImports(const ImageDescriptor& desc, u32 bound_apis, StreamedPeJudgement& j);

/// Mode control. `SetGuardMode` logs the transition.
Mode GuardMode();
void SetGuardMode(Mode m);
const char* GuardModeName(Mode m);

/// Counters + last-report accessor for the shell `guard` command.
/// Thread-unsafe read (values can tear), but Good Enough for a
/// status line — no-one makes policy decisions off these.
u64 GuardScanCount();
u64 GuardAllowCount();
u64 GuardWarnCount();
u64 GuardDenyCount();
const Report* GuardLastReport();

/// Quick-path gate for thread creation. Bytes/size are null (a
/// thread is a function pointer, not an image), so only the
/// name-based deny list applies. Separate entry so callers don't
/// have to construct an ImageDescriptor.
bool GateThread(ImageKind kind, const char* name);

// -------------------------------------------------------------
// Operator exceptions.
//
// An exception is scoped to the SHA-256 digest of the image, never
// to its path — see `security/exception_id.h` for why, and
// `wiki/security/Security-Exceptions.md` for the operator-facing
// story. Three ways in, all of them explicit:
//
//   1. Answer `a` ("always") at an Enforce-mode prompt.
//   2. `guard except add <sha256>` from the kernel shell (root /
//      kCapSecurity — a guest PE has no route to either).
//   3. `guard-allow=<sha256>[,<sha256>...]` on the boot cmdline,
//      for unattended boots and CI. Repeatable. NOT a blanket
//      allow: unknown images still hit the full heuristic path,
//      and an unmatched Warn image is still denied on timeout.
//
// Storage: RamVol (`/run/guard-allowed`) is the immediate in-memory
// backing store, live for the duration of the boot.  Persistent
// storage across reboots uses `GUARD.DAT` on the DuetOS-owned FAT32
// volume (identified by `Fat32VolumeIsDuetOsOwned`).  The disk file
// is loaded by `GuardLoadDiskExceptions()` (called after FAT32 is
// probed) and updated on every `GuardRememberAllow` /
// `GuardForgetException`.  The boot cmdline (`guard-allow=`) remains
// the override channel for CI / unattended boots.
// -------------------------------------------------------------

/// Load the stored exception list (one 64-char hex SHA-256 digest
/// per line). Called from GuardInit. Safe if the file is absent —
/// that just means no exceptions. Lines that are not exactly a
/// 64-char digest are skipped rather than partially parsed.
void GuardLoadAllowlist();

/// Add a digest (SHA-256, 32 raw bytes) to the exception list and
/// store it. Called when the operator answers "always" at a prompt
/// and by the shell's `guard except add`. Idempotent.
void GuardRememberAllow(const u8 hash[32]);

/// Parse `guard-allow=` tokens out of `cmdline` and install them.
/// Called from GuardInit with the cached boot cmdline. A nullptr
/// cmdline installs nothing. Logs loudly when anything is seeded.
void GuardSeedExceptionsFromCmdline(const char* cmdline);

/// Exception-list accessors for the shell `guard except` surface.
/// `GuardCmdlineSeededCount` is how many of them came from the boot
/// cmdline — non-zero means this boot ran pre-authorised.
u32 GuardExceptionCount();
u32 GuardCmdlineSeededCount();
bool GuardExceptionGet(u32 index, u8 out[32]);

/// Drop the exception at `index` and rewrite the store. Returns
/// false if the index is out of range.
bool GuardForgetException(u32 index);

/// Load exceptions from the DuetOS-owned FAT32 volume's GUARD.DAT
/// file. Called from boot_bringup AFTER FAT32 volumes are probed
/// and mounted — GuardInit runs before FAT32 is available, so this
/// is a deferred second pass. Idempotent: digests already in the
/// in-memory list (from RamVol or cmdline) are not duplicated.
/// Safe if no DuetOS volume exists or the file is absent.
void GuardLoadDiskExceptions();

/// Boot-time init: zero counters, seed the allow/deny tables,
/// load the stored exception list, apply `guard-allow=` cmdline
/// seeds, resolve the boot mode (Enforce unless the cmdline carries
/// `guard=advisory`). Safe to call twice; second call
/// is a no-op with a Warn log.
void GuardInit();

// -------------------------------------------------------------
// Per-Image Exploit Guard Mitigation Matrix.
// -------------------------------------------------------------

/// Install or update an exploit mitigation policy rule for `image_name`
/// (case-insensitive exact or basename match; `"*"` updates the default policy).
bool GuardSetImageMitigationPolicy(const char* image_name, const ImageMitigationPolicy& policy);

/// Remove an explicit per-image mitigation policy rule.
bool GuardRemoveImageMitigationPolicy(const char* image_name);

/// Resolve the effective mitigation policy for `image_name` (explicit rule or
/// default policy).
ImageMitigationPolicy GuardGetImageMitigationPolicy(const char* image_name);

/// Get/set the fallback mitigation policy applied to images with no explicit rule.
void GuardSetDefaultMitigationPolicy(const ImageMitigationPolicy& policy);
ImageMitigationPolicy GuardGetDefaultMitigationPolicy();

/// Number of explicit per-image mitigation rules currently installed.
u32 GuardMitigationRuleCount();

/// Evaluate `desc` against its resolved Per-Image Exploit Guard policy.
/// Pure policy lookup + bounds-safe PE32/PE32+/ELF64 inspection; does not
/// mutate global guard mode. If `report_out` is non-null and a violation
/// occurs, appends `kFindingMitigationViolation` to `*report_out`.
MitigationEvalResult GuardCheckImageMitigations(const ImageDescriptor& desc, Report* report_out = nullptr);

// -------------------------------------------------------------
// Wave 25: Deep Per-Image Exploit Guard Policy Engine (keyed by
// SHA-256 / normalized basename) with CFG bitmap, stack-pivot,
// unsigned-DLL block, ROP/shadow-stack hook & live audit counters.
// -------------------------------------------------------------

bool GuardSetExploitPolicy(const char* image_name, const u8* image_sha256, const ExploitGuardPolicy& policy);
bool GuardRemoveExploitPolicyBySha256(const u8 image_sha256[kExploitGuardSha256Bytes]);
bool GuardRemoveExploitPolicyByBasename(const char* image_name);
void GuardSetDefaultExploitPolicy(const ExploitGuardPolicy& policy);
ExploitGuardPolicy GuardGetDefaultExploitPolicy();
ExploitGuardPolicy GuardGetExploitPolicy(const char* image_name, const u8* image_sha256 = nullptr);
u32 GuardExploitPolicyCount();
void GuardRegisterRopShadowStackHook(RopShadowStackHook hook, void* ctx = nullptr);
ExploitGuardAuditCounters GuardExploitAuditCounters();
void GuardResetExploitAuditCounters();

/// Fail-closed per-image Exploit Guard query (strict W^X / dynamic-code forbid,
/// unsigned-DLL block, and static mitigation compliance).
ExploitGuardQueryResult GuardCheckImagePolicy(const ExploitGuardImageQuery& query);

/// Fail-closed CFG indirect-call target validation against an image's GuardCF target table.
ExploitGuardQueryResult GuardValidateIndirectCallTarget(const char* image_name, const u8* image_sha256,
                                                        const CfgTargetTable* table, u64 target_va);

/// Fail-closed stack-pivot check against thread stack bounds plus optional
/// ROP / CET shadow-stack verification hook.
ExploitGuardQueryResult GuardCheckStackPivot(const char* image_name, const u8* image_sha256, u64 current_rsp,
                                             const ThreadStackBounds& bounds,
                                             const ShadowStackCheckState* shadow_state = nullptr);

/// Stack-pivot check at syscall entry: `user_rsp` against the task's recorded user stack range
/// (`bounds`). Skips the shadow-stack / CET leg (no source on this path), so a Strict rule does
/// not deny every syscall. Context: task context (takes g_exploit_lock).
/// `system_default` is the Process's spawn-time flag for a kernel-embedded host with no
/// explicit rule (owner decision 10): unless a rule has since been installed for the host, the
/// bounds are enforced as `ExploitGuardPolicy::SystemImageDefault()` says.
ExploitGuardQueryResult GuardCheckSyscallStackPivot(const ExploitGuardHostId& host, u64 user_rsp,
                                                    const ThreadStackBounds& bounds, bool system_default = false);

/// True when `bytes` lie wholly inside the kernel's read-only image (a system image: the only
/// provenance that counts as signed) and no explicit Exploit Guard rule names the host
/// (`name`, `sha256`; either may be null). Such a host gets the system-image default policy.
/// Context: task context (takes g_exploit_lock).
bool GuardIsSystemHostImage(const u8* bytes, u64 size, const char* name, const u8* sha256);

/// Load-time Exploit Guard check for a process's main PE image (A-S13).
/// `host.name` is the spawn's Exploit Guard host name
/// (`ExploitGuardHostName`: the image's origin path when it has one, else
/// the spawner's label); a name rule is looked up by its leaf after the last
/// '/', '\\' or ':' (see `ExploitGuardHostIdentity`). `host.sha256` is the
/// SHA-256 of the whole host image file, or nullptr when it was not hashed;
/// a digest rule outranks a name rule, so a renamed or copied .exe still
/// meets the rule written for its bytes. Evaluates strict W^X and
/// the rule's static mitigations and applies the live guard mode (Off and
/// Advisory allow, Enforce refuses). With any rule installed, a host whose
/// leaf cannot be normalized (and whose digest names no rule) is refused;
/// with any digest rule installed, a nullptr digest is refused. Returns
/// false when the load must be refused.
/// Context: task context (takes g_exploit_lock, a spinlock; may log).
bool GuardAdmitHostImage(const ExploitGuardHostId& host, const u8* bytes, u64 size);

/// Load-time Exploit Guard check for one DLL about to join the process whose
/// main image is `host` (same identity rule as `GuardAdmitHostImage`; a
/// runtime LoadLibrary passes `Process::exploit_guard_host` and, when valid,
/// `Process::exploit_guard_host_sha256`, recorded by the spawner):
/// unsigned-DLL block (only kernel-embedded bytes count as signed), strict
/// W^X, static mitigations. `dll_name` only labels log lines. Same mode
/// handling and context as `GuardAdmitHostImage`. Returns false when the
/// load must be refused.
bool GuardAdmitDllImage(const ExploitGuardHostId& host, const char* dll_name, const u8* bytes, u64 size);

/// Boot-time self-test: synthesise a few fake images (clean ELF,
/// packed-PE-mimic, suspect-name) and verify the Inspect verdicts.
/// Prints PASS/FAIL to COM1.
void GuardSelfTest();

/// True iff a `PromptUser` modal is currently up. The screen side of the
/// prompt, which DesktopCompose asks first, is guard_prompt_screen.h.
///
/// Safe to call from any context - single-byte read, no locks.
bool GuardPromptActive();

/// One kernel prompt at a time. The broker's password prompt and the
/// Ctrl+Alt+Del screen read the same keyboard as the guard's prompt, so while
/// either has it no guard prompt opens: an image that would need one is
/// refused. Begin returns false, and holds nothing off, while a guard prompt
/// is up; each Begin that returned true needs one End. Counts, so the two may
/// nest. Any task, no locks.
bool GuardPromptHoldOffBegin();
/// The same for a caller that waits: from here to End no guard prompt opens,
/// and the one that may be up now is the last (GuardPromptActive turns false
/// when it ends).
void GuardPromptHoldOffRaise();
void GuardPromptHoldOffEnd();

} // namespace duetos::security
