#pragma once

#include "core/livepatch.h"
#include "core/livepatch_elf.h"
#include "crypto/ed25519.h"
#include "proc/checkpoint.h"
#include "proc/checkpoint_io.h"
#include "security/kcfi.h"
#include "syscall/error.h"
#include "util/types.h"

/*
 * DuetOS — Kernel Admin Syscalls `SYS_CHECKPOINT_OP` (238) &
 * `SYS_LIVEPATCH_OP` (239).
 *
 * Layered strictly over:
 *   - `duetos::proc::checkpoint` (`kernel/proc/checkpoint_io.h`)
 *   - `duetos::core::livepatch`  (`kernel/core/livepatch_elf.h`)
 *   - `duetos::security::kcfi`   (`kernel/security/kcfi.h`)
 *
 * Calling convention (int 0x80):
 *   - `SYS_CHECKPOINT_OP` (238):
 *       rdi = CheckpointOp (high 32 bits must be 0, else -ENOSYS)
 *       rsi = user pointer to `CheckpointOpRequest`
 *       rdx = sizeof(CheckpointOpRequest) (exact size validated)
 *       rax = 0 on success, negative `kSysErrno*` on failure
 *   - `SYS_LIVEPATCH_OP` (239):
 *       rdi = LivepatchOp (high 32 bits must be 0, else -ENOSYS)
 *       rsi = user pointer to `LivepatchOpRequest`
 *       rdx = sizeof(LivepatchOpRequest) (exact size validated)
 *       rax = 0 on success, negative `kSysErrno*` on failure
 *
 * Security invariants (fail-closed):
 *   1. `SYS_CHECKPOINT_OP`:
 *      - Mutating ops (`CreateSession`, `SaveAndCommitSnapshot`, `RemoveSession`)
 *        require `kCapFsWrite || kCapServiceControl`.
 *      - Read/info ops (`RestoreAndVerifySnapshot`, `GetSessionInfo`) require
 *        `kCapFsRead || kCapServiceControl`.
 *      - Root-jailed / chroot processes (`root_jailed`) are denied (`-EACCES`)
 *        unless they hold `kCapServiceControl`.
 *      - Self-PID session ops are permitted for the owning process (`caller_pid
 *        == session.pid`); cross-PID and system (`pid == 0`) ops require
 *        `kCapServiceControl`. Foreign handles queried without
 *        `kCapServiceControl` return `-ENOENT` identically to nonexistent
 *        handles (no cross-PID handle existence oracle).
 *      - Paths must be absolute, strictly normalized (no repeated `//`, no
 *        trailing `/`, no `.` or `..` components), and never target
 *        kernel-private RamVol paths (`/run/guard-allowed` or its subtree).
 *      - Backing I/O uses RamVol (`fs::RamVol*`) unconditionally in kernel
 *        builds (with isolated selftest contexts so runtime self-tests never
 *        mutate live global I/O or registry pointers), and static BSS work
 *        buffers protected by a spinlock reservation token (never on stack,
 *        never holding a spinlock across `CopyFromUser` / `CopyToUser`).
 *      - `CheckpointReapByOwner(owner_pid)` reclaims all sessions and unlinks
 *        backing `.s0`/`.s1` files on process teardown.
 *   2. `SYS_LIVEPATCH_OP`:
 *      - Strictly cap-gated on BOTH `kCapDiag` AND `kCapServiceControl`
 *        (`ProcessHasCap(proc, kCapDiag) && ProcessHasCap(proc, kCapServiceControl)`).
 *        Missing either capability fails closed with `-EACCES` and calls
 *        `RecordSandboxDenial` for the missing capability.
 *      - `StageAndCommit` always verifies Ed25519 + SHA-256 against the
 *        kernel-pinned trusted public key (never a ring-3-supplied key),
 *        requires kernel-sampled quiescence (never trusting empty or unverified
 *        ring-3 RIP arrays), enforces KCFI, and stages into a static BSS
 *        `KpatchCodeArena` with W^X transitions.
 *      - Bundle scratch buffer (`16 KiB`), code arena (`4 KiB`),
 *        `LivePatchLedger`, and `KcfiRegistry` live strictly in static BSS.
 *
 * Context: freestanding C++23 (kernel + hosted CTest).
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::core
{

inline constexpr u64 kSysCheckpointOpNumber = 238ULL;
inline constexpr u64 kSysLivepatchOpNumber = 239ULL;

// Stable ABI capability IDs mirrored from `kernel/proc/process.h` (verified via
// static_assert in non-host builds).
inline constexpr u32 kCapIdFsRead = 2u;
inline constexpr u32 kCapIdFsWrite = 4u;
inline constexpr u32 kCapIdDiag = 9u;
inline constexpr u32 kCapIdServiceControl = 12u;

// ---------------------------------------------------------------------------
// Shared caller security & user-copy adapters (enables full host testing)
// ---------------------------------------------------------------------------

struct SyscallCallerAuth
{
    u64 caller_pid = 0ULL;
    bool has_cap_service_control = false;
    bool has_cap_diag = false;
    bool has_cap_jit_code = false;
    bool has_cap_fs_read = false;
    bool has_cap_fs_write = false;
    bool root_jailed = false;
    u8 reserved = 0u;
    // Populated with the missing `Cap` enum value on `-EACCES` denial.
    u32 denied_cap = 0u;
};

struct UserMemCopyOps
{
    bool (*copy_from_user)(void* kernel_dst, u64 user_src, u64 len) = nullptr;
    bool (*copy_to_user)(u64 user_dst, const void* kernel_src, u64 len) = nullptr;
};

// ---------------------------------------------------------------------------
// SYS_CHECKPOINT_OP (238) ABI
// ---------------------------------------------------------------------------

inline constexpr usize kCheckpointSysWorkBufBytes = 4096u;
inline constexpr u32 kCheckpointSysMaxPayloadBytes = 1024u;
inline constexpr u32 kCheckpointMaxSessionsPerUnprivPid = 2u;

inline constexpr u32 kCheckpointOpFlagNone = 0u;
inline constexpr u32 kCheckpointOpFlagVerifyExpected = 1u << 0u;
inline constexpr u32 kCheckpointOpFlagValidMask = kCheckpointOpFlagVerifyExpected;

enum class CheckpointOp : u32
{
    CreateSession = 1u,
    SaveAndCommitSnapshot = 2u,
    RestoreAndVerifySnapshot = 3u,
    GetSessionInfo = 4u,
    RemoveSession = 5u,
};

struct CheckpointOpRequest
{
    u32 status = 0u;       // out: CheckpointIoStatus as u32
    u32 codec_status = 0u; // out: CheckpointStatus as u32
    u32 target_pid = 0u;   // in/out: 0 = self PID on CreateSession
    u32 flags = 0u;        // in: kCheckpointOpFlag*
    u32 slot = proc::checkpoint::kInvalidSessionSlot;
    u32 generation = 0u;
    u32 session_state = 0u; // out: CheckpointSessionState as u32
    u8 active_slot = proc::checkpoint::kInvalidSlotId;
    u8 staging_slot = proc::checkpoint::kInvalidSlotId;
    u8 reserved0[2] = {};
    u32 commit_count = 0u;
    u32 header_crc32 = 0u;
    u32 payload_crc32 = 0u;
    u32 diff_index = 0u;
    u64 committed_bytes = 0ULL;
    u64 snap_rip = 0ULL;
    u64 snap_rsp = 0ULL;
    u64 snap_rbp = 0ULL;
    u64 snap_rflags = 0ULL;
    u64 snap_rax = 0ULL;
    u64 snap_rbx = 0ULL;
    u64 payload_user_ptr = 0ULL; // optional user pointer for chunk payload
    u32 payload_len = 0u;        // in/out: bytes (<= kCheckpointSysMaxPayloadBytes)
    u32 reserved1 = 0u;
    char base_path[proc::checkpoint::kCheckpointPathCap] = {};
};

static_assert(sizeof(CheckpointOpRequest) == 216u, "CheckpointOpRequest ABI size must remain 216 bytes");

/// Shell/diagnostic snapshot view for a single checkpoint registry slot.
struct CheckpointSessionSlotView
{
    bool live = false;
    u8 active_slot = proc::checkpoint::kInvalidSlotId;
    u8 staging_slot = proc::checkpoint::kInvalidSlotId;
    u8 reserved = 0u;
    u32 slot = proc::checkpoint::kInvalidSessionSlot;
    u32 generation = 0u;
    u32 pid = 0u;
    proc::checkpoint::CheckpointSessionState state = proc::checkpoint::CheckpointSessionState::Free;
    u32 commit_count = 0u;
    u64 committed_bytes = 0ULL;
    u32 committed_header_crc32 = 0u;
    u32 committed_payload_crc32 = 0u;
    char base_path[proc::checkpoint::kCheckpointPathCap] = {};
};

/// Shell/diagnostic summary counters from the checkpoint session registry.
struct CheckpointRegistrySummary
{
    u32 live_count = 0u;
    u32 max_sessions = proc::checkpoint::kMaxCheckpointSessions;
    u64 total_commits = 0ULL;
    u64 total_restores = 0ULL;
    u64 total_rollbacks = 0ULL;
    u64 total_removals = 0ULL;
};

// ---------------------------------------------------------------------------
// SYS_LIVEPATCH_OP (239) ABI
// ---------------------------------------------------------------------------

inline constexpr u32 kLivepatchSysMaxBundleBytes = 16384u; // 16 KiB static BSS scratch
inline constexpr u32 kLivepatchSysArenaBytes = 4096u;      // 4 KiB static BSS code arena
inline constexpr u32 kLivepatchSysMaxActiveRips = 32u;
inline constexpr u64 kLivepatchSysDefaultArenaVa = 0xFFFFFFFF80310000ULL;

inline constexpr u32 kLivepatchOpFlagNone = 0u;
// Permitted ONLY on read-only `VerifyBundle`; rejected fail-closed on `StageAndCommit`.
inline constexpr u32 kLivepatchOpFlagCustomPubkeyVerifyOnly = 1u << 0u;
inline constexpr u32 kLivepatchOpFlagValidMask = kLivepatchOpFlagCustomPubkeyVerifyOnly;

enum class LivepatchOp : u32
{
    QueryStatus = 1u,
    VerifyBundle = 2u,
    StageAndCommit = 3u,
    RevertLast = 4u,
};

struct LivepatchOpRequest
{
    u32 status = 0u;             // out: KpatchStatus as u32
    u32 ledger_status = 0u;      // out: LivePatchStatus as u32
    u32 flags = 0u;              // in: kLivepatchOpFlag*
    u32 active_patch_count = 0u; // out: patches active in committed tx
    u32 tx_count = 0u;           // out: total committed transactions
    u32 revert_count = 0u;       // out: total reverted transactions
    u32 ledger_state = 0u;       // out: LivePatchState as u32
    u32 arena_prot = 0u;         // out: KpatchArenaProt as u32
    u32 arena_used_bytes = 0u;   // out: bytes staged in arena
    u32 applied_reloc_count = 0u;
    u32 bundle_patch_count = 0u;
    u32 active_rip_count = 0u;  // in: count of u64 RIPs at active_rips_user_ptr (<= 32)
    u64 bundle_user_ptr = 0ULL; // in: user VA of `.kpatch` bundle
    u64 bundle_len = 0ULL;      // in: byte length (<= kLivepatchSysMaxBundleBytes)
    u64 active_rips_user_ptr = 0ULL;
    u8 pubkey[crypto::kEd25519PublicKeyBytes] = {};
};

static_assert(sizeof(LivepatchOpRequest) == 104u, "LivepatchOpRequest ABI size must remain 104 bytes");

/// Kernel-sampled quiescence RIP snapshot callback. Populates `out_rips[0..cap)`
/// with all active kernel/CPU execution RIPs and sets `*out_count`. Returning
/// `false` fails closed (`KpatchStatus::ActiveFrameCollision`, `-EBUSY`).
using LivepatchQuiescenceSamplerFn = bool (*)(void* ctx, u64* out_rips, u32 cap, u32* out_count);

/// Kernel-internal / host-test configuration binding for the livepatch syscall
/// engine (pinned Ed25519 public key, arena VA/prot callback, target backings,
/// symbol resolver, KCFI exec window, and kernel quiescence sampler).
struct LivepatchSysConfig
{
    const u8* trusted_pubkey = nullptr;
    u64 arena_base_va = kLivepatchSysDefaultArenaVa;
    bool (*arena_set_prot)(void* ctx, u64 base_va, u64 size, livepatch::KpatchArenaProt prot) = nullptr;
    void* arena_prot_ctx = nullptr;
    const livepatch::LivePatchMemoryOps* mem_ops = nullptr;
    u8* const* target_backings = nullptr;
    u32 target_backing_count = 0u;
    livepatch::KpatchSymbolResolver symbol_resolver{};
    u32 kcfi_module_id = livepatch::kKpatchDefaultKcfiModuleId;
    u64 kcfi_exec_window_base = 0ULL;
    u64 kcfi_exec_window_size = 0ULL;
    LivepatchQuiescenceSamplerFn quiescence_sampler = nullptr;
    void* quiescence_ctx = nullptr;
    /// Trampoline verifier for StageAndCommit. Null (production) selects the
    /// KCFI validator on the engine's registry, whose kernel `.text` bounds
    /// are re-pinned from the boot-time global bounds on every apply; a
    /// non-null hook exists only for self-tests whose fixtures are not real
    /// kernel `.text`.
    livepatch::KpatchTrampolineVerifier trampoline_verifier{};
};

/// Read-only status snapshot for shell `livepatch status` and diagnostics.
struct LivepatchStatusSnapshot
{
    u32 active_patch_count = 0u;
    u32 tx_count = 0u;
    u32 revert_count = 0u;
    u32 arena_used_bytes = 0u;
    u32 arena_capacity = kLivepatchSysArenaBytes;
    u32 applied_reloc_count = 0u;
    u32 ledger_entry_count = 0u;
    u32 kcfi_registered_targets = 0u;
    livepatch::LivePatchState ledger_state = livepatch::LivePatchState::Empty;
    livepatch::LivePatchStatus last_ledger_error = livepatch::LivePatchStatus::Ok;
    livepatch::KpatchArenaProt arena_prot = livepatch::KpatchArenaProt::Unmapped;
    security::kcfi::KcfiMode kcfi_mode = security::kcfi::KcfiMode::Enforce;
    bool trusted_pubkey_configured = false;
    bool quiescence_sampler_configured = false;
    u8 reserved[2] = {};
};

// ---------------------------------------------------------------------------
// Kernel syscall trap-frame handlers (wired in kernel/syscall/syscall.cpp)
// ---------------------------------------------------------------------------

void DoCheckpointOp(arch::TrapFrame* frame);
void DoLivepatchOp(arch::TrapFrame* frame);

// ---------------------------------------------------------------------------
// Process teardown hook (wired in kernel/proc/process.cpp)
// ---------------------------------------------------------------------------

/// Remove every checkpoint session owned by `owner_pid` and unlink its backing
/// `.s0`/`.s1` files outside any spinlock. Safe to call when no sessions exist.
void CheckpointReapByOwner(u64 owner_pid);

// ---------------------------------------------------------------------------
// Core dispatchers & configuration / shell helpers (host-testable)
// ---------------------------------------------------------------------------

/// Validate a checkpoint base path (absolute, bounded, no repeated `//`, no
/// trailing `/`, no `.` or `..` components, not a kernel-private RamVol path).
bool CheckpointPathAllowed(const char* path);

/// Return the active `CheckpointIoOps` (RamVol unconditionally in kernel
/// builds; pluggable override in `DUETOS_HOST_TEST` builds).
const proc::checkpoint::CheckpointIoOps* CheckpointActiveIoOps();

#if defined(DUETOS_HOST_TEST)
/// Install or clear host-test override `CheckpointIoOps` (host tests only;
/// kernel builds always use RamVol and never mutate global I/O pointers).
void CheckpointSetOverrideIoOps(const proc::checkpoint::CheckpointIoOps* ops);

/// Install or clear host-test override `CheckpointSessionRegistry` (host tests
/// only; kernel builds always use `CheckpointDefaultSessionRegistry()`).
void CheckpointSetOverrideRegistry(proc::checkpoint::CheckpointSessionRegistry* reg);
#endif

/// Execute one `SYS_CHECKPOINT_OP` request against kernel-space buffers.
/// Returns `0` on success or a negative `kSysErrno*` code on failure.
i64 SysCheckpointOpExecute(CheckpointOp op, SyscallCallerAuth* auth, CheckpointOpRequest* req,
                           const UserMemCopyOps* user_copy = nullptr);

/// Inspect one checkpoint session slot (safe for shell `checkpoint list|verify|remove`).
bool CheckpointLookupSlot(u32 slot_id, CheckpointSessionSlotView* out_view);

/// Snapshot aggregate registry counters (safe for shell `checkpoint list`).
void CheckpointGetRegistrySummary(CheckpointRegistrySummary* out_summary);

/// Reset and configure the kernel livepatch syscall engine (static BSS
/// `KpatchCodeArena`, `LivePatchLedger`, `KcfiRegistry`, and pinned pubkey).
/// Returns `true` if reset completed, or `false` if the engine is busy.
bool LivepatchSysReset(const LivepatchSysConfig* cfg = nullptr);

/// Register a valid KCFI target in the livepatch syscall engine's `KcfiRegistry`.
bool LivepatchSysRegisterKcfiTarget(u64 target_va, u32 type_hash, u32 module_id = 1u, bool executable = true);

/// Snapshot current livepatch syscall engine status (used by shell `livepatch status`).
void LivepatchSysGetStatus(LivepatchStatusSnapshot* out_status);

/// Accessors for kernel/host-test inspection of the static BSS livepatch engine.
security::kcfi::KcfiRegistry* LivepatchSysKcfiRegistry();
livepatch::LivePatchLedger* LivepatchSysLedger();
livepatch::KpatchCodeArena* LivepatchSysArena();

/// Execute one `SYS_LIVEPATCH_OP` request against kernel-space buffers.
/// Enforces `auth->has_cap_diag && auth->has_cap_service_control` fail-closed.
/// Returns `0` on success or a negative `kSysErrno*` code on failure.
i64 SysLivepatchOpExecute(LivepatchOp op, SyscallCallerAuth* auth, LivepatchOpRequest* req,
                          const UserMemCopyOps* user_copy = nullptr);

/// Human-readable name for a `KpatchArenaProt` value.
const char* KpatchArenaProtName(livepatch::KpatchArenaProt prot) noexcept;

/// Boot-time / host self-test covering `SYS_CHECKPOINT_OP` (self-PID vs
/// cross-PID capability gating, FS cap + chroot jail gating, isolated mock
/// save+restore+remove) and `SYS_LIVEPATCH_OP` (dual-cap gating, Ed25519 +
/// SHA-256 verification, fail-closed quiescence, rollback, atomic commit, and
/// full revert) on completely isolated selftest contexts (never mutating live
/// production globals).
///
/// Emits `[chkpt-livepatch-sys-selftest] PASS (...)\n` on success, or
/// `[chkpt-livepatch-sys-selftest] FAIL (...)\n` +
/// `KBP_PROBE_V(ProbeId::kBootSelftestFail, 0x2206u)` on failure.
void CheckpointLivepatchSyscallSelfTest();

} // namespace duetos::core
