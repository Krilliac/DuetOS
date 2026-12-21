#pragma once

#include "util/types.h"

#define DUETOS_BOOT_SLOT_HAS_AUTH_MAC 1

/*
 * DuetOS — A/B kernel boot slots.
 *
 * Two-slot redundant kernel layout on the ESP. The installer
 * writes a new kernel image into the INACTIVE slot, validates
 * the on-disk artifact (size + magic + checksum), then atomically
 * flips the active-slot marker. If the next boot fails to mark
 * itself "healthy" within a watchdog window, the boot loader
 * (grub.cfg) falls back to the other slot — so a botched kernel
 * update never bricks the box.
 *
 * ESP layout (post-install):
 *
 *   /boot/duetos-kernel-a.elf      kernel image, slot A
 *   /boot/duetos-kernel-b.elf      kernel image, slot B
 *   /boot/duetos-slot.cfg          slot-state file (see below)
 *   /boot/grub/grub.cfg            two menuentries, default per state file
 *
 * Slot-state file format (UTF-8, LF line endings, ≤256 B total):
 *
 *   # duetos boot-slot state v1
 *   active=a
 *   pending=b
 *   tries_remaining=3
 *   last_healthy=a
 *
 *   - active           — slot the next boot will try first.
 *   - pending          — slot just installed; if it boots
 *                        healthy, becomes active.
 *   - tries_remaining  — boot attempts left for `pending`.
 *                        GRUB spends one from its mirror in
 *                        /boot/grub/grubenv before booting
 *                        `pending`; the running kernel charges
 *                        the record once storage mounts and
 *                        folds GRUB's lower count back in
 *                        (`BeginBootAttemptWithLoaderTries`).
 *                        At 0 GRUB stops selecting `pending`
 *                        and the next boot rolls back to
 *                        `last_healthy`.
 *   - last_healthy     — most recent slot that completed a
 *                        boot and called `BootSlotMarkHealthy`.
 *
 * The parser, writer, state-transition helpers, the grub.cfg
 * generator (`GrubCfgGenerate`), and the installer integration
 * (stage the inactive slot, BeginInstall, persist) are all live.
 * The grub.cfg is regenerated from the state on every persist, so
 * `set default` always tracks the slot the state machine wants
 * booted next.
 */

namespace duetos::fs::boot_slot
{

enum class Slot : u8
{
    kInvalid = 0,
    kA = 1,
    kB = 2,
};

struct State
{
    Slot active;
    Slot pending; // kInvalid if no install is mid-flight.
    Slot last_healthy;
    u8 tries_remaining; // 0..255; 3 is the default at install time.
    bool valid;         // false after a failed parse.
    u8 _pad[3];
    u64 installed_epoch; // monotonic anti-rollback epoch of active/confirmed image (0 = unset).
    u64 pending_epoch;   // monotonic anti-rollback epoch of pending image (0 = none).
};

/// Return the canonical default state — used when no state file
/// is present on the ESP yet (fresh install). `active = A`,
/// `pending = invalid`, `last_healthy = A`, `tries_remaining = 3`.
State Default();

/// Parse a state file from an in-memory buffer. Returns true on
/// success; on failure writes `Default()` and sets `valid=false`
/// so the caller can choose to refuse boot or to fall back.
bool Parse(const u8* buf, u64 buf_len, State* out);

/// Serialise `state` into the buffer in the format above. Returns
/// the number of bytes written, or 0 on overflow / invalid input.
/// `buf_cap` ≥ 256 is sufficient for any state value.
u64 Serialise(const State& state, u8* buf, u64 buf_cap);

/// Identify the slot OPPOSITE `s`. Returns `kInvalid` if `s` is
/// itself invalid. Used by the installer to pick the write
/// target.
Slot Other(Slot s);

/// Human-readable single-character slot name ("a" / "b" / "?").
const char* Name(Slot s);

/// State transition: a fresh install has just landed on
/// `target`. Update the state so the next boot tries `target`,
/// with the previous active preserved as `last_healthy`. Returns
/// the updated state — caller serialises + writes.
State BeginInstall(const State& cur, Slot target);

/// Like `BeginInstall`, additionally recording the monotonic
/// anti-rollback `target_epoch` in `pending_epoch` so `MarkHealthy`
/// advances `installed_epoch` once the new slot boots clean and
/// `Rollback` discards it on failure.
State BeginInstallWithEpoch(const State& cur, Slot target, u64 target_epoch);

/// State transition: the running kernel completed boot
/// successfully and is calling in to confirm itself healthy.
/// Promotes `pending` if it matches, refills `tries_remaining`.
State MarkHealthy(const State& cur, Slot running);

/// State transition: the boot loader observed `tries_remaining=0`
/// for `pending`. Roll back to `last_healthy` and clear pending.
State Rollback(const State& cur);

/// State transition: a kernel booted from `running` and is about to
/// run its boot path (called once per boot, BEFORE `MarkHealthy`).
/// Charges one attempt against an in-flight install:
///   - `running == pending`, tries > 0: tries_remaining - 1. At 0
///     GrubCfgGenerate stops selecting `pending`, so a pending kernel
///     that hangs before confirming itself cannot boot forever.
///   - `running != pending` (GRUB fallback after a load failure, an
///     exhausted budget, or a manual pick): the pending image did not
///     come up this boot. tries <= 1 -> `Rollback`, else tries - 1.
///   - no pending install, or `running` invalid: unchanged.
State BeginBootAttempt(const State& cur, Slot running);

/// `BeginBootAttempt` with GRUB's own try counter folded in.
/// `loader_tries` is `duetos_tries` from /boot/grub/grubenv (GRUB spends
/// one in the pending entry before it boots it, so it also counts the
/// attempts that died before storage mounted); negative = no usable
/// grubenv. The record stays the authority: the result's tries are
/// min(BeginBootAttempt's, loader_tries), so one attempt is never charged
/// twice and the unauthenticated grubenv can only lower the budget. A
/// loader count of 0 seen by a kernel running the other known slot rolls
/// the install back (GRUB already stopped selecting it).
State BeginBootAttemptWithLoaderTries(const State& cur, Slot running, i32 loader_tries);

/// Boot-time self-test. Drives a Default → BeginInstall(B) →
/// MarkHealthy(B) → BeginInstall(A) → Rollback → loops through
/// Serialise/Parse round-trip. Panics on any invariant violation.
/// Called from kernel_main alongside other diag self-tests.
void SelfTest();

// ---------------------------------------------------------------
// In-RAM "current state". Initialised to Default() at kernel
// start; the cmdline hand-off (`slot=`) overrides `active` early in
// boot, and the heartbeat's boot-slot accounting
// (updater::UpdaterBeginBootAttempt / UpdaterConfirmBootHealthy)
// replaces it with the persisted ESP record reconciled against the
// running slot. The ESP record, not this copy, is authoritative:
// never persist this state without loading the record first.
//
// Consumers: `slotinfo` shell command, the updater's fallback when
// the ESP has no state file, the installer.
//
// Locking: the in-RAM copy is guarded by a private leaf IRQ-saving
// spinlock inside boot_slot.cpp, so CurrentState / SetCurrentState never
// observe or publish a torn State. CurrentState -> modify ->
// SetCurrentState is NOT atomic (only the boot-thread cmdline hand-off
// does that, before the heartbeat and shell run), and the lock does not
// serialise load/modify/persist of the ESP record; see updater.cpp.
// ---------------------------------------------------------------

/// Snapshot of the current boot-slot state. Cheap (struct copy).
/// Takes a leaf spinlock; safe from any non-NMI kernel context.
State CurrentState();

/// Replace the in-RAM current state. Called by the boot-loader
/// hand-off path once it has parsed cmdline / loaded the on-disk
/// state file. Idempotent on the same value.
void SetCurrentState(const State& state);

/// The slot the bootloader says it booted (`slot=a|b` on the kernel
/// cmdline), latched once by the boot path before the heartbeat, the
/// shell or the updater run; `kInvalid` when the cmdline names none
/// (legacy entry, dev boot). Kept apart from `CurrentState().active`,
/// which is the record's next-boot choice: the running slot and the
/// saved active slot differ while an install is pending. Lock-free
/// (one atomic byte); safe from any context.
Slot BootRunningSlot();

/// Latch the running slot from the cmdline hand-off. Boot thread only.
void SetBootRunningSlot(Slot running);

/// Canonical on-disk paths the installer + bootloader integrate
/// against. The kernel does NOT consume them directly — they
/// exist here so the integration slices have a single source of
/// truth for the filename convention.
inline constexpr const char* kSlotStateFilePath = "/boot/duetos-slot.cfg";

/// ESP-relative path of the generated GRUB configuration.
inline constexpr const char* kGrubCfgPath = "/boot/grub/grub.cfg";

/// ESP-relative path of the GRUB environment block that carries the
/// loader-side try budget (`duetos_tries`) for a pending slot.
inline constexpr const char* kGrubEnvPath = "/boot/grub/grubenv";

/// A GRUB environment block is a fixed-size file: GRUB's save_env edits it
/// in place and never changes its size; grub-editenv creates it at 1024 B.
inline constexpr u64 kGrubEnvBytes = 1024;

/// Largest loader-side budget the generated grub.cfg counts down from
/// (GRUB script has no arithmetic, so each value is one `if`). Equal to the
/// install default; a larger hand-edited record is clamped to it.
inline constexpr u8 kGrubEnvTriesMax = 3;

/// `GrubCfgGenerate` never needs more than this many bytes of
/// output buffer (video setup, the GRUB EFI heap-headroom function,
/// three static menuentries, header comments and the grubenv
/// try-budget script).
inline constexpr u64 kGrubCfgCapacity = 3072;

/// `GrubCfgGenerateWithRoot` never needs more than this many bytes of
/// output buffer (video setup, heap-headroom function, three menuentries
/// with `search --no-floppy` + UUIDs/hints and the grubenv try-budget
/// script).
inline constexpr u64 kGrubCfgWithRootCapacity = 4096;

/// Optional GRUB root-device / UUID search configuration for
/// `GrubCfgGenerateWithRoot`. Eliminates the hardcoded `(hd0,gptN)`
/// single-disk assumption on multi-disk installations while keeping
/// deterministic device hints as fallback.
struct GrubRootConfig
{
    const char* esp_root_hint;    // fallback GRUB device hint (default "(hd0,gpt1)")
    const char* system_root_hint; // fallback system partition hint (default "(hd0,gpt2)")
    const char* esp_fs_uuid;      // optional FAT/FS UUID for `--fs-uuid` search on ESP
    const char* system_fs_uuid;   // optional FS UUID for `--fs-uuid` search on system part
    bool use_search_fallback;     // emit `search --no-floppy --set=root` (--fs-uuid or --file)
};

/// Return the ESP-relative path for a given slot's kernel image.
/// nullptr for invalid slots.
const char* SlotKernelPath(Slot s);

/// Generate the full /boot/grub/grub.cfg payload for `state`: a top-level
/// video setup and the `duetos_heap_headroom` function (GRUB 2.12 EFI heap
/// pad, same text as boot/grub/grub.cfg), then
/// one menuentry per slot (entry 0 = slot A, entry 1 = slot B)
/// plus a legacy single-kernel entry (entry 2, system partition). Every
/// entry calls `duetos_heap_headroom` between `multiboot2` and `boot`.
/// `set default` points at the slot the state machine wants booted
/// next — `pending` while an install is in flight with tries left,
/// otherwise `active`. `set fallback` lists the opposite slot and
/// then the legacy entry, so a missing/corrupt slot image degrades
/// instead of stranding the operator at a GRUB error.
///
/// Returns the number of bytes written (no NUL terminator), or 0
/// when the state is invalid or `buf_cap` is too small. A buffer
/// of `kGrubCfgCapacity` always suffices.
u64 GrubCfgGenerate(const State& state, u8* buf, u64 buf_cap);

/// Configurable variant of `GrubCfgGenerate` supporting explicit GRUB
/// root device hints and `search --no-floppy --set=root` (`--fs-uuid`
/// when a UUID is provided, or `--file` sentinel search when
/// `use_search_fallback` is true). Rejects unsafe characters in hints
/// or UUIDs fail-closed (returns 0). Passing `root_cfg == nullptr`
/// produces the exact same output as `GrubCfgGenerate`.
u64 GrubCfgGenerateWithRoot(const State& state, const GrubRootConfig* root_cfg, u8* buf, u64 buf_cap);

/// True when `buf[0..len)` is a whole generated grub.cfg: the generator's
/// header, all three menuentries and the last entry's tail. Used to tell a
/// torn / cut-off copy from a complete one when recovering a half-promoted
/// boot file (`installer::RecoverBootSlotFiles`).
bool GrubCfgLooksComplete(const u8* buf, u64 len);

/// Generate /boot/grub/grubenv for `state`: exactly `kGrubEnvBytes` bytes
/// in GRUB's environment-block format (the "# GRUB Environment Block"
/// header line, `name=value` lines, '#' padding). While an install is
/// pending it carries `duetos_tries=<min(tries_remaining,
/// kGrubEnvTriesMax)>`; otherwise no variable (counter cleared). Returns
/// `kGrubEnvBytes`, or 0 when `buf_cap` is too small.
u64 GrubEnvGenerate(const State& state, u8* buf, u64 buf_cap);

/// `duetos_tries` from a GRUB environment block (0..255), or -1 when the
/// block has no valid header or no well-formed `duetos_tries` line.
i32 GrubEnvLoaderTries(const u8* buf, u64 buf_len);

// ---------------------------------------------------------------
// Callback-based persistence. The state-file lives on the ESP
// (FAT32) AND on the future native DuetFS install, AND should
// be loadable from a kernel-side ramfs blob for tests. Rather
// than couple `boot_slot` to any one of those, the persistence
// helpers below take caller-supplied I/O callbacks. The caller
// owns FAT32Read/Write, ramfs lookups, or VFS path resolution;
// `boot_slot` only knows the byte-level format.
//
// `LoadFn` reads up to `cap` bytes into `buf` and returns the
// byte count written, or a negative value on failure.
// `SaveFn` writes `len` bytes from `buf` and returns true on
// success.
// ---------------------------------------------------------------
using LoadFn = i64 (*)(void* ctx, u8* buf, u64 cap);
using SaveFn = bool (*)(void* ctx, const u8* buf, u64 len);

/// Buffer capacity sufficient for an authenticated boot-slot record
/// (canonical state fields + `mac=<64-hex>\n`).
inline constexpr u64 kAuthRecordCapacity = 384;

/// Minimum HMAC-SHA256 authentication key size in bytes (256-bit key).
inline constexpr u64 kAuthKeyBytes = 32;

/// HMAC-SHA256 tag size in bytes.
inline constexpr u64 kAuthMacBytes = 32;

/// Serialise `state` with a domain-separated HMAC-SHA256 `mac=<64-hex>` footer
/// keyed by `key[0..key_len)` (`key_len >= kAuthKeyBytes`). Returns bytes
/// written, or 0 on invalid arguments / invalid `state.active` / overflow.
/// Note: caller wiring into `updater.cpp` / `installer.cpp` and TPM-backed
/// monotonic storage (preventing offline replay/deletion on TPM-less systems)
/// live outside `boot_slot.{h,cpp}`.
u64 SerialiseAuthenticated(const State& state, const u8* key, u64 key_len, u8* buf, u64 buf_cap);

/// Verify the `mac=<64-hex>` footer over `buf[0..buf_len)` in constant time
/// using `key[0..key_len)` (`key_len >= kAuthKeyBytes`) and parse the verified
/// body into `*out`. Rejects unsigned, truncated, trailing-garbage, or
/// tampered records fail-closed (`*out = Default()`, `out->valid = false`).
bool ParseAuthenticated(const u8* buf, u64 buf_len, const u8* key, u64 key_len, State* out);

/// Authenticated callback-based persistence helpers matching `LoadVia`/`SaveVia`.
bool LoadAuthenticatedVia(LoadFn fn, void* ctx, const u8* key, u64 key_len, State* out);
bool SaveAuthenticatedVia(SaveFn fn, void* ctx, const u8* key, u64 key_len, const State& state);

/// Read + parse the state file through `fn`. On success writes
/// the parsed state into `*out` and returns true. On any error
/// (load returned <= 0, parse rejected) writes `Default()` into
/// `*out` with `valid=false` and returns false.
bool LoadVia(LoadFn fn, void* ctx, State* out);

/// Serialise `state` and write it via `fn`. Returns true if both
/// serialise + write succeed. The buffer is bounded at 256 B
/// (the format's hard cap).
bool SaveVia(SaveFn fn, void* ctx, const State& state);

} // namespace duetos::fs::boot_slot
