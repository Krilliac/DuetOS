#pragma once

#include "util/types.h"

/*
 * DuetOS tmpfs — v0.
 *
 * A flat, in-memory, writable file tier exposed at /tmp/. Sits
 * alongside the read-only ramfs tree: paths under /tmp/ are
 * served from this module; every other path still resolves
 * through VfsLookup against RamfsTrustedRoot().
 *
 * Shape:
 *   - 16 named slots, each with a 32-byte name and a 512-byte
 *     content buffer in .bss. A private (pipe) file instead owns a
 *     KMalloc'd body of its exact length, up to
 *     kTmpFsPrivateContentMax, wiped and freed when it is
 *     overwritten or unlinked.
 *   - No nested directories. /tmp is one flat namespace.
 *   - No reference counts, no mtime / ctime, no permissions.
 *
 * Design choice: keep the shape deliberately primitive so the
 * first writable tier works end-to-end before a proper VFS
 * write-path abstraction lands. Every later tier (on-disk FS,
 * network mount) will plug into the VFS instead of the shell's
 * direct dispatch.
 *
 * Context: kernel, any task, any IRQ state. One irqsave leaf
 * spinlock (tmpfs.cpp g_flat_lock) guards the slot table: shells on
 * several tasks (console, drsh, scripts) and the klog boot.log sink
 * use it concurrently. TmpFsRead's content pointer is NOT covered
 * once the call returns (see there); TmpFsEnumerate calls back
 * outside the lock with snapshot names. A re-entry on a CPU that
 * already holds the lock (an NMI that logs) fails the operation
 * instead of deadlocking.
 */

namespace duetos::fs
{

constexpr u32 kTmpFsNameMax = 32;
constexpr u32 kTmpFsContentMax = 512;
/// Body limit of a private file (TmpFsWritePrivate); also the shell's default
/// file maximum (kShellFileMax).
constexpr u32 kTmpFsPrivateContentMax = 256u * 1024u;
constexpr u32 kTmpFsSlotCount = 16;

/// Private files: names starting with kTmpFsPrivatePrefix exist only as
/// files private to the caller key that created them (TmpFsWritePrivate).
/// Every other caller sees no such file: read, list, write, append,
/// unlink and rename all miss it, and the public API refuses to create or
/// rename anything into the prefix, so the name cannot be squatted. The
/// kernel shell's pipe stage hands one stage's output to the next this
/// way (kernel/shell/shell_pipe.h).
inline constexpr char kTmpFsPrivatePrefix[] = "__pipe";

/// Caller identity for private files: a non-zero key per caller (the
/// shell registers its per-task chain key at init). Unset, every caller
/// is key 0 and TmpFsWritePrivate refuses. Callable from any context.
using TmpFsCallerKeyFn = u64 (*)();
void TmpFsSetCallerKeyFn(TmpFsCallerKeyFn fn);

/// Create or overwrite the private file `name` (must start with
/// kTmpFsPrivatePrefix) of the calling key. The body is copied into a heap
/// block the file owns; the block it replaces is wiped and freed. Fails,
/// leaving any existing file as it was, when `len` exceeds
/// kTmpFsPrivateContentMax (never cut), there is no caller key or no memory,
/// the name is another key's private file, or the table is full. Task
/// context (allocates).
bool TmpFsWritePrivate(const char* name, const char* bytes, u32 len);

/// Create an empty file with `name` if no file of that name
/// exists. If it already exists, does nothing. Returns true on
/// success (created or already present), false if the slot
/// table is full or the name is invalid.
bool TmpFsTouch(const char* name);

/// Overwrite the named file with `len` bytes from `bytes`.
/// Truncates if len > kTmpFsContentMax. Creates the file if
/// it doesn't already exist. Returns true on success.
bool TmpFsWrite(const char* name, const char* bytes, u32 len);

/// Append `len` bytes to the named file. Creates it if absent.
/// If the existing size + len exceeds kTmpFsContentMax, fills
/// to the cap and drops the rest — matches the "write until
/// the device fills" semantic of a real fs under ENOSPC.
/// Returns true if at least one byte landed.
bool TmpFsAppend(const char* name, const char* bytes, u32 len);

/// Look up a file by name. On success, writes a pointer to the
/// content + its length to the out params and returns true.
/// Returns false if the file doesn't exist. The flat API is locked
/// (any task, any IRQ state), but the content pointer outlives the
/// lock: another task can rewrite or unlink the file while the
/// caller reads through it. Use it for existence / length only and
/// TmpFsReadCopy for content.
bool TmpFsRead(const char* name, const char** bytes_out, u32* len_out);

/// Copy up to `out_cap` bytes of the named file into `out` under the
/// lock (a consistent snapshot) and store the count copied in
/// `*len_out`. kTmpFsContentMax bytes always suffice for a public file;
/// a private one can be longer (pass a cap one above what you accept to
/// tell, or read it with TmpFsReadAt). `out_cap` bounds the lock hold, so
/// keep it small. Returns false if the file doesn't exist.
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out);

/// Piecewise read: copy up to min(out_cap, kTmpFsContentMax) bytes from
/// `offset` into `out` under the lock; `*len_out` 0 means end of file.
/// Set `*generation` to 0 before the first piece and pass it back
/// unchanged: it pins the body being read. Returns false if the file
/// doesn't exist (first piece) or was rewritten, appended to or removed
/// since (later pieces), so two bodies are never mixed silently.
bool TmpFsReadAt(const char* name, u32 offset, char* out, u32 out_cap, u32* len_out, u64* generation);

/// Remove a file by name (zeroing its slot; a private body is wiped and
/// freed). Returns true if it was present.
bool TmpFsUnlink(const char* name);

/// Rename a file from `src` to `dst`. v0 semantics:
///   - `src` must exist; otherwise returns false.
///   - `dst` must NOT exist (no implicit overwrite); otherwise
///     returns false.
///   - Both names must pass the same validation TmpFsTouch
///     uses (length, charset).
/// Atomic with respect to other tmpfs callers: the dst check and
/// the name stamp are one critical section. Returns true on success.
bool TmpFsRename(const char* src, const char* dst);

/// Enumerate the live slots in allocation order. The callback
/// is invoked for each slot that currently holds a file,
/// receiving (name, length, cookie). Names are guaranteed NUL-
/// terminated inside the 32-byte slot.
using TmpFsEnumCb = void (*)(const char* name, u32 len, void* cookie);
void TmpFsEnumerate(TmpFsEnumCb cb, void* cookie);

/// One-shot self-test: exercises Touch / Write / Append / Read
/// / Unlink / Enumerate, the name-validation rules, append
/// truncation at kTmpFsContentMax, and slot-table exhaustion.
/// Runs on fresh state (intended to be called at boot before
/// any other tmpfs user) and cleans up its own files before
/// returning. Prints one PASS/FAIL line to COM1.
void TmpFsSelfTest();

// ---------------------------------------------------------------------------
// RamVol — frame-backed, hierarchical, quota'd, sealable RAM volume.
//
// This is the writable RAM disk for file-based system services /
// apps that benefit from direct-RAM I/O. It is ADDITIVE to (and
// lives in the same module as) the legacy flat tmpfs above, whose
// API + constants + behaviour are intentionally frozen byte-for-
// byte: shell call sites do `char buf[kTmpFsContentMax]` on
// the stack, so the legacy cap can never grow without overflowing
// the kernel stack. RamVol is the un-capped path instead.
//
// Storage: file bytes live in whole 4 KiB physical frames from the
// (now SMP-safe) frame allocator; directory/file metadata is
// KMalloc'd. A global byte quota (default 64 MiB, override via the
// `ramfs-mib=<N>` boot cmdline token, clamped at init to <= 25% of
// free physical RAM) bounds total usage so a runaway service can
// never exhaust kernel memory.
//
// Per-file SEAL: a one-way transition to immutable. A sealed file
// rejects write / truncate / unlink — the "Static" purpose (drop a
// service's working set in once, freeze it, read it fast + tamper-
// safe). Unsealed files are normal mutable scratch ("Dynamic").
//
// Concurrency: every public op takes one reentrant SpinLock
// (SMP-safe — APs are online; the reentrant guard lets the public
// ops legitimately call one another without self-deadlock).
//
// This slice is the store + API + seal + quota + self-test only.
// Mounting it into the VFS at /run and teaching `cat` / file_route
// to read it is the agreed immediately-following slice.
// ---------------------------------------------------------------------------

constexpr u32 kRamVolNameMax = 64; // per-component name cap (incl. NUL)
constexpr u64 kRamVolDefaultQuotaMib = 64;
constexpr u64 kRamVolFrameBytes = 4096ULL;
// Hard ceiling on per-file frame count so u32 capacity doubling in
// RamEnsureFrames can never wrap 0x80000000u -> 0 and u64 -> u32 frame
// counts can never truncate. 0x40000000u frames == 4 TiB per file.
constexpr u32 kRamVolMaxFrames = 0x40000000u;
// Per-node quota charge (covers RamNode + heap metadata overhead) and hard
// bounds preventing unbounded empty-file kheap exhaustion / linear dir scans.
constexpr u64 kRamVolNodeQuotaBytes = 256ULL;
constexpr u32 kRamVolMaxNodes = 4096u;
constexpr u32 kRamVolMaxDirChildren = 1024u;

/// Pure path-component validator shared by RamVol and host tests.
/// Rejects null/empty/over-cap names, embedded '/' or NUL, and the
/// traversal pseudo-names "." and "..".
inline bool RamVolNameValid(const char* s, u64 n)
{
    if (s == nullptr || n == 0 || n >= kRamVolNameMax)
    {
        return false;
    }
    if ((n == 1 && s[0] == '.') || (n == 2 && s[0] == '.' && s[1] == '.'))
    {
        return false;
    }
    for (u64 i = 0; i < n; ++i)
    {
        const char c = s[i];
        if (c == '/' || c == '\0')
        {
            return false;
        }
    }
    return true;
}

/// Overflow-safe write/truncate frame-count computation against
/// `quota_bytes`. Rejects `offset + len` wraparound, any end past
/// `quota_bytes`, and any frame count exceeding `kRamVolMaxFrames`
/// BEFORE narrowing to `u32`.
inline bool RamVolCheckedWriteRange(u64 offset, u64 len, u64 quota_bytes, u32* out_need, u64* out_end)
{
    if (out_need == nullptr || out_end == nullptr)
    {
        return false;
    }
    if (len > (~u64(0)) - offset)
    {
        return false;
    }
    const u64 end = offset + len;
    if (end > quota_bytes)
    {
        return false;
    }
    const u64 frames64 = (end == 0) ? 0ULL : (((end - 1ULL) / kRamVolFrameBytes) + 1ULL);
    if (frames64 > static_cast<u64>(kRamVolMaxFrames))
    {
        return false;
    }
    *out_need = static_cast<u32>(frames64);
    *out_end = end;
    return true;
}

/// Overflow-safe frame-array capacity growth. Guarantees termination
/// with zero u32 wraparound for every `need_frames <= max_frames`.
inline bool RamVolCheckedNextCap(u32 current_cap, u32 need_frames, u32 max_frames, u32* out_cap)
{
    if (out_cap == nullptr || max_frames == 0 || need_frames > max_frames)
    {
        return false;
    }
    u32 cap = (current_cap == 0) ? 8u : current_cap;
    if (cap > max_frames)
    {
        cap = max_frames;
    }
    while (cap < need_frames)
    {
        if (cap > max_frames / 2u)
        {
            cap = need_frames;
            break;
        }
        cap *= 2u;
    }
    *out_cap = cap;
    return true;
}

/// Initialise the volume: parse `ramfs-mib=`, clamp the quota to
/// <= 25% of free RAM, create the root and the /run, /run/lock,
/// /tmp directory skeleton. `mb_info_phys` is the Multiboot2 info
/// pointer (for the cmdline). Idempotent; safe to call once at
/// boot after the heap + frame allocator are up.
void RamVolInit(uptr mb_info_phys);

/// Create a directory (parents must already exist). Returns false
/// if the path exists, a parent is missing, or the name is bad.
bool RamVolMkdir(const char* path);

/// Create an empty regular file (parent must exist). Idempotent if
/// the file already exists and is not a directory. `node_out` (optional):
/// receives the file's node id under the same lock hold (0 on failure).
bool RamVolCreate(const char* path, u64* node_out = nullptr);

enum class RamVolCreateStatus : u8
{
    Created,  ///< a new empty regular file now holds the name
    Exists,   ///< the name was taken (file, directory, symlink or the root); nothing changed
    NotFound, ///< bad path or name, or a parent is missing or not a directory
    NoMemory, ///< node allocation failed; nothing changed
};

/// Exclusive create (Linux O_CREAT|O_EXCL, Win32 CREATE_NEW): the
/// existence check and the create are one hold of the volume lock, so of
/// two racing callers exactly one gets Created and the other Exists; a
/// file this call did not create is never adopted. `node_out` (optional):
/// the new file's node id (RamVolNodeIdOf) on Created, else 0 -- the
/// identity a rollback must check before unlinking.
RamVolCreateStatus RamVolCreateExclusive(const char* path, u64* node_out);

/// Permission bits (st_mode & 07777) every RamVol node stores.
constexpr u32 kRamVolModePermMask = 07777;

/// Permission bits a new node starts with: 0644 regular file, 0755
/// directory, 0777 symlink (the values Linux stat reports for RamVol).
constexpr u16 RamVolDefaultMode(bool is_dir, bool is_symlink)
{
    return is_symlink ? u16{0777} : (is_dir ? u16{0755} : u16{0644});
}

/// chmod: store `mode & kRamVolModePermMask` on the file or directory at
/// `path`. False if missing, a symlink (Linux: symlink modes are fixed) or
/// sealed (immutable). RamVol stores the bits only; access is gated by
/// capabilities, never by mode bits.
bool RamVolChmod(const char* path, u32 mode);

/// The stored permission bits of the node at `path` (any kind). False if
/// missing. `mode_out` may be null (existence probe).
bool RamVolMode(const char* path, u32* mode_out);

/// Positioned write; grows the file (allocating frames against the
/// quota) as needed. Creates the file if absent. Returns bytes
/// written, or -1 on bad path / sealed file / quota exhaustion.
/// `node_out` (optional): on success, the node id (RamVolNodeIdOf) of the
/// file the bytes reached, read under the same lock hold as the write --
/// the identity a page-cache write note must carry (a lookup by path after
/// the call could already name another file).
i64 RamVolWrite(const char* path, u64 offset, const void* buf, u64 len, u64* node_out = nullptr);

/// Append to end of file (creates if absent). Returns bytes
/// written or -1 (sealed / quota / bad path).
i64 RamVolAppend(const char* path, const void* buf, u64 len);

/// Positioned read. Returns bytes read (0 at/after EOF), or -1 on
/// bad path / not-a-file.
i64 RamVolRead(const char* path, u64 offset, void* buf, u64 len);

// Feature-test macro: RamVol regular files carry a node id (below). Host
// tests key on it to build against both this API and the earlier
// path-only one.
#define DUETOS_RAMVOL_NODE_IDS 1
// ...and RamVolWrite / RamVolTruncate report the node id they reached;
// mappings hold node references (RamVolNodeAcquireById / RamVolNodeRelease).
#define DUETOS_RAMVOL_NODE_REFS 1

/// Node id of the regular file at `path`, 0 if there is none (missing,
/// directory, symlink). Every RamVol node gets an id at creation, under
/// the volume lock, from a 64-bit counter that never repeats: the id
/// names one file incarnation. A rename or RENAME_EXCHANGE moves the node
/// and keeps its id (it is still the same file). An unlink, or a rename
/// that replaces the node, removes the name; the id is retired when the
/// node is freed -- at once, or at the last RamVolNodeRelease of a mapped
/// file -- and never handed out again, so a file created later under the
/// same name never matches it. The page cache keys RamVol files by this id
/// (fs/page_cache_identity.h).
u64 RamVolNodeIdOf(const char* path);

/// Reference on the regular file with node id `node_id`, wherever it is now
/// (renamed, or an orphan something else still holds). While referenced, an
/// unlinked (or replaced) node stays alive as an orphan -- out of the
/// namespace, frames still charged to the quota -- so its data can still be
/// read and written (POSIX). False when the id is retired: no reference is
/// taken. Each successful acquire needs exactly one RamVolNodeRelease.
/// A Linux open file description holds one for its whole life, and Linux mmap
/// (subsystems/linux/linux_file_mmap.cpp) one per page-cache context, dropped
/// in the context's destroy callback. By id only: a path may name another
/// file by now.
bool RamVolNodeAcquireById(u64 node_id);

/// Drop a RamVolNodeAcquireById reference; the last one frees an orphan.
void RamVolNodeRelease(u64 node_id);

/// errno-style results of the node-addressed I/O below.
inline constexpr i64 kRamVolNodeGone = -2;    // ENOENT: the node id names no live regular file
inline constexpr i64 kRamVolNodeSealed = -30; // EROFS: the file is sealed (write only)

/// Write `len` bytes at `offset` into the regular file whose node id is
/// `node_id`, in place: never creates the file and never extends it past
/// its live size (the tail beyond it is a short write). The node is found
/// by id (an id -> node index), wherever it is now: renamed, or unlinked
/// but still mapped. `path_hint` is diagnostic context only. The id check
/// and the write happen under the volume lock, so a file whose id was
/// retired -- even one whose name was reused a moment ago -- never
/// receives these bytes, and neither does the file holding its old name.
/// Returns bytes written, kRamVolNodeGone, kRamVolNodeSealed or -1 (bad
/// arguments). Page-cache writeback entry (subsystems/linux/
/// linux_file_mmap.cpp).
i64 RamVolWriteNode(const char* path_hint, u64 node_id, u64 offset, const void* buf, u64 len);

/// Read counterpart of RamVolWriteNode: bytes read (0 at/after EOF),
/// kRamVolNodeGone or -1.
i64 RamVolReadNode(const char* path_hint, u64 node_id, u64 offset, void* buf, u64 len);

/// Extending / append counterpart of RamVolWriteNode for open file
/// descriptors: addresses the live regular file `node_id` directly under
/// g_ram_lock (never resolves a path, never creates a file). When `append`
/// is true, writes at the file's live size atomically under g_ram_lock
/// (ignoring `offset`). When `end_out` is non-null, writes the post-write
/// end offset (`write_off + written`) on success. When `old_size_out` is
/// non-null, writes the pre-write `f->size` captured under g_ram_lock.
/// Returns bytes written, kRamVolNodeGone, kRamVolNodeSealed, or -1
/// (bad args / overflow / quota).
i64 RamVolWriteFileNode(u64 node_id, u64 offset, const void* buf, u64 len, bool append = false, u64* end_out = nullptr,
                        u64* old_size_out = nullptr);

/// Node-addressed counterpart of RamVolTruncate. Never resolves a path.
/// On failure with `err_out != nullptr`, writes kRamVolNodeGone,
/// kRamVolNodeSealed, or -1 (overflow / quota / OOM). When `old_size_out`
/// is non-null, writes the pre-truncate `f->size` captured under g_ram_lock.
bool RamVolTruncateNode(u64 node_id, u64 new_size, i64* err_out = nullptr, u64* old_size_out = nullptr);

/// Node-addressed counterpart of RamVolStat / RamVolMode for an open regular
/// file descriptor (false when the node id is retired or not a regular file).
bool RamVolStatNode(u64 node_id, u64* size_out, bool* is_dir_out, bool* sealed_out, u32* mode_out = nullptr);

/// Node-addressed counterpart of RamVolChmod for an open regular file
/// descriptor. On failure with `err_out != nullptr`, writes kRamVolNodeGone
/// or kRamVolNodeSealed.
bool RamVolChmodNode(u64 node_id, u32 mode, i64* err_out = nullptr);

/// Shrink/grow a file to `new_size` (frees frames on shrink, zero-
/// fills on grow). Returns false if sealed / missing / a dir.
/// `node_out` (optional): on success, the node id of the file truncated
/// (see RamVolWrite).
bool RamVolTruncate(const char* path, u64 new_size, u64* node_out = nullptr);

/// Remove a regular file (frees its frames). False if sealed,
/// missing, or a directory.
bool RamVolUnlink(const char* path);

/// Remove an empty directory. False if missing, not a dir, or
/// non-empty.
bool RamVolRmdir(const char* path);

/// Atomically rename/move a RamVol node from `src_path` to `dst_path`.
/// If `dst_path` already exists:
///   - refuses if `src` or `dst` is sealed, or if one is a directory and the
///     other is not, or if `dst` is a non-empty directory.
///   - otherwise atomically replaces `dst` under `g_ram_lock` (POSIX rename
///     overwrite semantics).
/// Returns true on success.
bool RamVolRename(const char* src_path, const char* dst_path);

/// How RamVolRenameEx treats an existing destination (Linux renameat2).
enum class RamVolRenameMode : u8
{
    Replace,   ///< rename(2): replace it (RamVolRename semantics)
    NoReplace, ///< RENAME_NOREPLACE: fail with Exists if it exists at all
    Exchange,  ///< RENAME_EXCHANGE: atomically swap the two names
};

enum class RamVolRenameStatus : u8
{
    Ok,
    NotFound, ///< source missing; destination parent missing; Exchange: destination missing
    Exists,   ///< NoReplace and the destination exists
    Invalid,  ///< directory into its own subtree; Exchange of a directory with its own descendant
    NotEmpty, ///< directory over a non-empty directory
    IsDir,    ///< non-directory over a directory
    NotDir,   ///< directory over a non-directory
    Busy,     ///< the RamVol root (its mount point) as source or destination
    Sealed,   ///< a sealed (immutable) node as source or destination
    NoSpace,  ///< destination directory reached kRamVolMaxDirChildren
};

/// RamVolRename with an explicit mode. The existence check and the
/// relink are one hold of g_ram_lock, so NoReplace never overwrites a
/// destination created concurrently and Exchange never exposes a state
/// where either name is missing.
RamVolRenameStatus RamVolRenameEx(const char* src_path, const char* dst_path, RamVolRenameMode mode);

/// Create a symbolic link at `path` pointing at `target` (stored verbatim).
/// Fails if `path` already exists, parent is missing/not a directory, or
/// `target` is empty / > 1023 bytes.
bool RamVolSymlink(const char* path, const char* target);

/// Read a RamVol symlink target into `out` (NUL-terminated; truncated to
/// `out_cap - 1`). Returns byte length copied (excluding NUL) on success,
/// or -1 if missing / not a symlink / bad arguments.
i64 RamVolReadlink(const char* path, char* out, u64 out_cap);

/// True iff `path` exists in RamVol and is a symbolic link.
bool RamVolIsSymlink(const char* path);

/// One-way seal: the file becomes permanently immutable (the
/// "Static" mode). False if missing or a directory. Idempotent.
bool RamVolSeal(const char* path);

/// Stat. Any out-param may be null. Returns false if missing.
bool RamVolStat(const char* path, u64* size_out, bool* is_dir_out, bool* sealed_out);

/// Single-lock stat returning the regular file's node id in `*node_out`
/// (0 for directories / symlinks / miss) under the same g_ram_lock hold.
bool RamVolStatWithNode(const char* path, u64* size_out, bool* is_dir_out, bool* sealed_out, u64* node_out);

/// What lstat(2) reports about any kind of node, under one lock hold. Unlike
/// `RamVolStatWithNode`, `id` is set for directories and symlinks too; it is
/// for telling nodes apart, not for the node-addressed calls (regular files).
struct RamVolNodeInfo
{
    u64 id;
    u64 size; // a symlink's target length
    u32 mode; // permission bits
    bool is_dir;
    bool is_symlink;
};
bool RamVolLstat(const char* path, RamVolNodeInfo* out);

using RamVolEnumCb = void (*)(const char* name, u64 size, bool is_dir, bool sealed, void* cookie);
/// Enumerate the immediate children of a directory.
void RamVolReaddir(const char* path, RamVolEnumCb cb, void* cookie);

/// Volume accounting (bytes). Either out-param may be null.
void RamVolStats(u64* used_bytes_out, u64* quota_bytes_out);

/// One-shot self-test: mkdir/create/write/append/read/truncate,
/// seal immutability, unlink/rmdir, and quota rejection. Cleans up
/// after itself. Emits one `[ramvol] self-test: PASS|FAIL` line.
void RamVolSelfTest();

} // namespace duetos::fs
