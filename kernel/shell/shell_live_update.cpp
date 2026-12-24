/*
 * DuetOS — kernel shell: live-update command.
 *
 * `live-update <subcommand>` — in-kernel half of the hot-reload
 * workflow that pairs with `tools/dev/live-update.sh` on the host.
 *
 * Subcommands:
 *
 *   live-update status
 *       Print the live-app slot table (name → last_pid → reload
 *       count) plus the canonical list of surfaces that are NOT
 *       hot-reloadable from this build (kernel core, scheduler,
 *       paging, IDT/GDT, in-kernel drivers, baked-in PE/ELF
 *       blobs). Use this to see what the running kernel will
 *       accept a reload for.
 *
 *   live-update reload <path>
 *       Re-spawn the userland image at `<path>` (tmpfs or ramfs).
 *       If a previous reload registered a pid for this slot, every
 *       task of that process is signalled for kill via
 *       SchedKillProcessByPid once the new image has validated and
 *       before the new spawn runs (the slot records a process PID,
 *       which is NOT a task TID). A reload that fails to resolve or
 *       validate leaves the old process running and claims no slot;
 *       a new name is bound to a slot only after its spawn succeeds.
 *       The new pid is recorded so the next reload retires it cleanly. ELF
 *       and PE/COFF images are both accepted; the dispatcher picks
 *       by header magic.
 *
 *       Trust follows the image's ORIGIN. Only bytes from an
 *       immutable constinit ramfs node (e.g. /bin/...) spawn with
 *       CapSetTrusted(). Bytes from a writable store (tmpfs
 *       /tmp/<leaf>, or a dynamic ramfs /scratch file) can be
 *       planted by any shell user, so they spawn with
 *       CapSetUserLaunch() + RamfsSandboxRoot() instead.
 *
 *   live-update reload-all
 *       Re-run `reload` for every live slot from the exact source
 *       path that slot was last loaded from. It never substitutes
 *       a different path (an earlier version rebuilt every slot as
 *       /tmp/<basename>, which let a guest-planted tmpfs file be
 *       respawned as trusted).
 *
 *   live-update restart-required [reason]
 *       Emit the canonical "[live-update] RESTART REQUIRED" line
 *       at WARN level so the host-side script (or CI grep) can
 *       confirm the operator was told. `reason` is appended for
 *       the operator's benefit; it has no semantic meaning.
 *
 * Why an explicit per-name slot table instead of "scan ps for a
 * task with this name": the slot tracks pids we OURSELVES spawned
 * through the reload primitive. A user task that happens to share
 * a name (e.g. a smoke spawn) doesn't get killed by an unrelated
 * `live-update reload`. The slot table is the source of truth for
 * "the last live-update spawn we own for this image".
 *
 * Slot table is TU-local — there is no kernel-wide consumer; the
 * only entry point is the dispatch case in shell_dispatch.cpp.
 */

#include "shell/shell_internal.h"

#include "util/build_config.h"

#include "core/livepatch_elf.h"
#include "core/sys_checkpoint_livepatch.h"
#include "debug/hot_patch.h"
#include "drivers/video/console.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "loader/elf_loader.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "proc/checkpoint_io.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/kcfi.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// Live-app registry. Small fixed table — the workflow only needs
// a handful of slots in flight at once, and a static array keeps
// the entire surface allocation-free + boot-deterministic. Slot
// names are sized to match kTmpFsNameMax so paths like
// "/tmp/<32-byte-leaf>" round-trip without truncation.
constexpr u32 kLiveSlotCount = 8;
constexpr u32 kLiveSlotNameMax = duetos::fs::kTmpFsNameMax;

// Longest source path a slot remembers for reload-all. Matches the
// VfsLookup depth bound ResolveImage uses for ramfs paths; a longer
// path is still reloadable explicitly but is not recorded.
constexpr u32 kLiveSlotSourceMax = 128;

// Frame budget for an untrusted (writable-origin) respawn. Matches the
// SEC-008 user-launch paths (apps/files.cpp kUserLaunchFrames,
// core/menu_dispatch.cpp kAppsLaunchFrames); there is no shared constant.
constexpr u64 kLiveUserLaunchFrames = 16384;

struct LiveSlot
{
    bool in_use;
    char name[kLiveSlotNameMax];          // basename of the most recent reload path
    char source_path[kLiveSlotSourceMax]; // exact path of the last successful spawn; "" if none
    u64 last_pid;                         // process PID (not a TID); 0 if none or already retired
    u64 reload_count;                     // monotonic - for ops to confirm the slot has been touched
};

LiveSlot g_live[kLiveSlotCount];

// Copy at most `cap-1` chars from `src` to `dst`, NUL-terminate.
// Used to populate slot name + sanitize tmpfs leaf names.
void CopyName(char* dst, const char* src, u32 cap)
{
    u32 i = 0;
    for (; i + 1 < cap && src[i] != '\0'; ++i)
    {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

bool NamesEqual(const char* a, const char* b)
{
    for (u32 i = 0; i < kLiveSlotNameMax; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return true;
}

// Return the basename of `path` (chars after the last '/'). Used
// as the slot key so "/tmp/hello.elf" and "hello.elf" route to
// the same live-app slot.
const char* Basename(const char* path)
{
    const char* leaf = path;
    for (const char* p = path; *p != '\0'; ++p)
    {
        if (*p == '/')
            leaf = p + 1;
    }
    return leaf;
}

// Find the slot owning `name`, or nullptr if no slot is bound to
// it yet. Linear scan — kLiveSlotCount is 8.
LiveSlot* FindSlot(const char* name)
{
    for (u32 i = 0; i < kLiveSlotCount; ++i)
    {
        if (g_live[i].in_use && NamesEqual(g_live[i].name, name))
            return &g_live[i];
    }
    return nullptr;
}

// Find or allocate a slot for `name`. Returns nullptr only if
// the table is full AND no slot already owns `name` — at that
// point the operator either needs to retire a slot (kill the
// pid + clear) or rebuild + reboot to drop everything.
LiveSlot* GetOrAllocSlot(const char* name)
{
    LiveSlot* existing = FindSlot(name);
    if (existing != nullptr)
        return existing;
    for (u32 i = 0; i < kLiveSlotCount; ++i)
    {
        if (!g_live[i].in_use)
        {
            g_live[i].in_use = true;
            CopyName(g_live[i].name, name, kLiveSlotNameMax);
            g_live[i].source_path[0] = '\0';
            g_live[i].last_pid = 0;
            g_live[i].reload_count = 0;
            return &g_live[i];
        }
    }
    return nullptr;
}

// Best-effort kill of the slot's prior process. Doesn't block -
// the scheduler retires the tasks asynchronously. `last_pid` is the
// PROCESS pid SpawnElfFile/SpawnPeFile returned; process PIDs and
// task TIDs are independent counters, so this must go through the
// process-kill API (SchedKillByTid takes a TID and would signal an
// unrelated task that happens to share the number). Prints how many
// tasks accepted the request; 0 means the process already exited.
void RetirePriorPid(LiveSlot* slot)
{
    if (slot->last_pid == 0)
        return;
    const u64 tasks = duetos::sched::SchedKillProcessByPid(slot->last_pid);
    ConsoleWrite("[live-update] retire prior pid=");
    WriteU64Dec(slot->last_pid);
    ConsoleWrite(" -> tasks signalled=");
    WriteU64Dec(tasks);
    ConsoleWriteChar('\n');
    slot->last_pid = 0;
}

// Read the source bytes for a reload. tmpfs and ramfs both feed
// SpawnElf/Pe with a flat (ptr, len) — but tmpfs forces a copy
// (slot data is mutable) while ramfs we can hand directly. The
// caller picks the buffer it owns; we return the live (ptr, len)
// the spawn path will see.
//
// `*immutable_out` is true only for an embedded /bin image
// (RamfsIsEmbeddedBinFile), whose bytes are baked into the kernel
// image and never change. Everything else is untrusted: tmpfs and
// dynamic ramfs (/scratch) files are writable by ungated shell
// commands, and /proc + /sys snapshot nodes are republished at
// runtime (partly from guest-influenced klog). The caller must not
// grant those trusted caps. Every non-embedded ramfs file is copied
// out via RamfsCopyFileBytes, which holds the ramfs mutation lock
// for /scratch nodes and the snapshot lock for snapshot nodes, so
// validation and spawn both see one stable copy (no torn read and
// no validate-then-spawn TOCTOU). The legacy tmpfs file is copied into
// the same scratch buffer under the tmpfs lock (TmpFsReadCopy), so it
// too is one consistent snapshot before validation.
//
// Returns false if the path doesn't resolve.
bool ResolveImage(const char* path, char* tmp_scratch, u32 tmp_cap, const u8** bytes_out, u64* len_out,
                  bool* immutable_out)
{
    *bytes_out = nullptr;
    *len_out = 0;
    *immutable_out = false;
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr && *tmp_leaf != '\0')
    {
        u32 n = 0;
        if (!duetos::fs::TmpFsReadCopy(tmp_leaf, tmp_scratch, tmp_cap, &n))
            return false;
        // A pipe file can be longer than the scratch: refuse, never a prefix.
        u32 size = 0;
        if (!duetos::fs::TmpFsRead(tmp_leaf, nullptr, &size) || size > n)
            return false;
        *bytes_out = reinterpret_cast<const u8*>(tmp_scratch);
        *len_out = n;
        return true;
    }
    const auto* root = duetos::fs::RamfsTrustedRoot();
    const auto* node = duetos::fs::VfsLookup(root, path, 128);
    if (node == nullptr || node->type != duetos::fs::RamfsNodeType::kFile)
        return false;
    if (!duetos::fs::RamfsIsEmbeddedBinFile(node))
    {
        const u64 n = duetos::fs::RamfsCopyFileBytes(node, 0, tmp_scratch, tmp_cap);
        *bytes_out = reinterpret_cast<const u8*>(tmp_scratch);
        *len_out = n;
        return true;
    }
    *bytes_out = node->file_bytes;
    *len_out = node->file_size;
    *immutable_out = true;
    return true;
}

// Returns true if `bytes` starts with the ELF64 magic.
bool LooksLikeElf64(const u8* bytes, u64 len)
{
    return len >= 5 && bytes[0] == 0x7F && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F' && bytes[4] == 2;
}

// Returns true if `bytes` starts with the MZ DOS stub. (Strict
// PE/COFF validation runs inside PeValidate after we route here.)
bool LooksLikePe(const u8* bytes, u64 len)
{
    return len >= 2 && bytes[0] == 'M' && bytes[1] == 'Z';
}

void SubcmdStatus()
{
    ConsoleWriteln("[live-update] in-kernel hot-reload status");
    ConsoleWriteln("[live-update] hot-reloadable: tmpfs (/tmp/<leaf>) and ramfs paths via");
    ConsoleWriteln("              `live-update reload <path>` — see `man live-update`");
    ConsoleWriteln("[live-update] NOT hot-reloadable in this build (rebuild + reboot QEMU):");
    ConsoleWriteln("              * kernel core (sched / mm / paging / IDT / GDT / APIC)");
    ConsoleWriteln("              * in-kernel drivers and subsystem dispatchers");
    ConsoleWriteln("              * boot loader and trap frames");
    ConsoleWriteln("              * userland binaries baked into the kernel image via");
    ConsoleWriteln("                `duetos_embed_blob` — change source then rebuild");
    ConsoleWriteln("[live-update] active slots:");
    u32 active = 0;
    for (u32 i = 0; i < kLiveSlotCount; ++i)
    {
        if (!g_live[i].in_use)
            continue;
        ++active;
        ConsoleWrite("              [");
        WriteU64Dec(i);
        ConsoleWrite("] ");
        ConsoleWrite(g_live[i].name);
        ConsoleWrite("  last_pid=");
        WriteU64Dec(g_live[i].last_pid);
        ConsoleWrite("  reloads=");
        WriteU64Dec(g_live[i].reload_count);
        ConsoleWriteChar('\n');
    }
    if (active == 0)
    {
        ConsoleWriteln("              (none — `live-update reload <path>` to populate)");
    }
}

void SubcmdReload(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("[live-update] USAGE: live-update reload <path>");
        ConsoleWriteln("              <path> is /tmp/<leaf> or a ramfs path");
        return;
    }
    const char* path = argv[2];
    const char* leaf = Basename(path);
    if (leaf[0] == '\0')
    {
        ConsoleWriteln("[live-update] BAD PATH (empty basename)");
        return;
    }
    // Look the slot up but do not claim one yet: a reload that fails
    // to resolve, validate or spawn must leave the table exactly as it
    // found it (B61). A new name only needs a free slot to exist; it is
    // bound after the spawn succeeds.
    LiveSlot* slot = FindSlot(leaf);
    if (slot == nullptr)
    {
        bool have_free = false;
        for (u32 i = 0; i < kLiveSlotCount; ++i)
        {
            if (!g_live[i].in_use)
            {
                have_free = true;
                break;
            }
        }
        if (!have_free)
        {
            ConsoleWrite("[live-update] slot table full (");
            WriteU64Dec(kLiveSlotCount);
            ConsoleWriteln(" in use) — operator must retire a slot first");
            return;
        }
    }

    // tmpfs source copies into a stack scratch so the spawn path
    // sees a stable buffer for the duration of the parse. Sized
    // to the writable tmpfs ceiling. Only an embedded /bin image
    // bypasses the copy; ResolveImage hands back its node pointer.
    char scratch[duetos::fs::kTmpFsContentMax];
    const u8* bytes = nullptr;
    u64 len = 0;
    bool immutable_origin = false;
    if (!ResolveImage(path, scratch, sizeof(scratch), &bytes, &len, &immutable_origin))
    {
        ConsoleWrite("[live-update] no such path: ");
        ConsoleWriteln(path);
        return;
    }
    if (len == 0)
    {
        ConsoleWriteln("[live-update] empty image — refusing to spawn");
        return;
    }

    // Trust follows the image's origin. Embedded /bin (constinit ramfs)
    // images keep the historical trusted profile. Bytes from a
    // writable store get the SEC-008 user-launch profile PEEXEC,
    // Files and the Start menu use: no kCapDebug / kCapDiag /
    // kCapFsWrite / kCapNet*, and the sandbox ramfs root.
    const duetos::core::CapSet caps =
        immutable_origin ? duetos::core::CapSetTrusted() : duetos::core::CapSetUserLaunch();
    const duetos::fs::RamfsNode* root =
        immutable_origin ? duetos::fs::RamfsTrustedRoot() : duetos::fs::RamfsSandboxRoot();
    const u64 frames = immutable_origin ? duetos::mm::kFrameBudgetTrusted : kLiveUserLaunchFrames;
    if (!immutable_origin)
    {
        ConsoleWrite("[live-update] writable source, spawning untrusted (user-launch caps): ");
        ConsoleWriteln(path);
    }

    // Validate before touching the running generation: a bad image must
    // leave the prior process alive (B61).
    const bool is_elf = LooksLikeElf64(bytes, len);
    if (is_elf)
    {
        const auto st = duetos::core::ElfValidate(bytes, len);
        if (st != duetos::core::ElfStatus::Ok)
        {
            ConsoleWrite("[live-update] invalid ELF: ");
            ConsoleWriteln(duetos::core::ElfStatusName(st));
            return;
        }
    }
    else if (LooksLikePe(bytes, len))
    {
        const auto st = duetos::core::PeValidate(bytes, len);
        if (st != duetos::core::PeStatus::Ok)
        {
            ConsoleWrite("[live-update] invalid PE: ");
            ConsoleWriteln(duetos::core::PeStatusName(st));
            return;
        }
    }
    else
    {
        ConsoleWrite("[live-update] unrecognised image (not ELF64 or PE/COFF): ");
        ConsoleWriteln(path);
        return;
    }

    // Retire the prior spawn BEFORE the new one queues, so two
    // generations of the same image don't run together. Kill is
    // async; the scheduler reaps on next slot.
    if (slot != nullptr)
        RetirePriorPid(slot);

    u64 turn = ShellDesktopTurn();
    const u64 new_pid =
        is_elf ? duetos::core::SpawnElfFile(leaf, bytes, len, caps, root, frames, duetos::core::kTickBudgetTrusted,
                                            caps, &duetos::core::DesktopTurnPrepareChild, &turn)
               : duetos::core::SpawnPeFile(leaf, bytes, len, caps, root, frames, duetos::core::kTickBudgetTrusted, caps,
                                           /*origin_volume=*/0, /*origin_path=*/nullptr, /*origin_incarnation=*/0,
                                           &duetos::core::DesktopTurnPrepareChild, &turn);
    if (new_pid == 0)
    {
        // An existing slot stays bound to its name with last_pid 0 (its
        // prior pid was retired above); a new name never got a slot.
        ConsoleWriteln("[live-update] SPAWN FAILED (OOM or bad image layout); no new pid recorded");
        return;
    }
    if (slot == nullptr)
    {
        // Claim the slot only now that a process exists to record. The
        // slot table has no lock (GAP: two shells running live-update at
        // once can race on it, as they could before this ordering); if
        // another reload took the last free slot meanwhile, say so
        // rather than drop the pid silently.
        slot = GetOrAllocSlot(leaf);
        if (slot == nullptr)
        {
            ConsoleWrite("[live-update] slot table filled during reload; pid=");
            WriteU64Dec(new_pid);
            ConsoleWriteln(" runs untracked");
            return;
        }
    }
    slot->last_pid = new_pid;
    slot->reload_count = slot->reload_count + 1;
    // Remember the exact source so reload-all respawns from it and
    // never from a substitute path. A path too long to record leaves
    // the slot without a reload-all source rather than truncating it
    // into a different path.
    u32 path_len = 0;
    while (path_len < kLiveSlotSourceMax && path[path_len] != '\0')
        ++path_len;
    if (path_len < kLiveSlotSourceMax)
        CopyName(slot->source_path, path, kLiveSlotSourceMax);
    else
        slot->source_path[0] = '\0';
    ConsoleWrite("[live-update] reloaded ");
    ConsoleWrite(leaf);
    ConsoleWrite("  pid=");
    WriteU64Dec(new_pid);
    ConsoleWrite("  reloads=");
    WriteU64Dec(slot->reload_count);
    ConsoleWriteChar('\n');
    KLOG_INFO_S("live-update", "reload spawned", "image", leaf);
}

void SubcmdRestartRequired(u32 argc, char** argv)
{
    // The exact wording matters: the host-side script greps for
    // "[live-update] RESTART REQUIRED" on the serial log to flag
    // a kernel-image change that the running QEMU cannot reflect.
    // Don't reword without updating tools/dev/live-update.sh.
    ConsoleWrite("[live-update] RESTART REQUIRED");
    if (argc >= 3)
    {
        ConsoleWrite(" — ");
        for (u32 i = 2; i < argc; ++i)
        {
            if (i > 2)
                ConsoleWriteChar(' ');
            ConsoleWrite(argv[i]);
        }
    }
    ConsoleWriteChar('\n');
    KLOG_WARN_S("live-update", "operator-flagged restart required", "reason", (argc >= 3) ? argv[2] : "(unspecified)");
}

// Parse a base-10 u32. Returns false if the string isn't pure
// digits or overflows. Used by the kernel-revert path to take a
// patch handle from the operator.
bool ParseU32(const char* s, u32* out)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    u64 v = 0;
    for (u32 i = 0; s[i] != '\0'; ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10 + static_cast<u64>(s[i] - '0');
        if (v > 0xFFFFFFFFULL)
            return false;
    }
    *out = static_cast<u32>(v);
    return true;
}

void SubcmdKernelPatch(u32 argc, char** argv)
{
    if (argc < 4)
    {
        ConsoleWriteln("[live-update] USAGE: live-update kernel-patch <target> <replacement>");
        ConsoleWriteln("              both args are fully-qualified kernel symbol names,");
        ConsoleWriteln("              e.g. duetos::debug::HotPatchTestTargetReturns7()");
        return;
    }
    duetos::debug::HotPatchHandle h{};
    const auto st = duetos::debug::HotPatchInstallByName(argv[2], argv[3], &h);
    if (st != duetos::debug::HotPatchStatus::Ok)
    {
        ConsoleWrite("[live-update] kernel-patch FAILED: ");
        ConsoleWriteln(duetos::debug::HotPatchStatusName(st));
        return;
    }
    ConsoleWrite("[live-update] kernel-patch OK  handle=");
    WriteU64Dec(h.id);
    ConsoleWrite("  ");
    ConsoleWrite(argv[2]);
    ConsoleWrite(" -> ");
    ConsoleWriteln(argv[3]);
}

void SubcmdKernelRevert(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("[live-update] USAGE: live-update kernel-revert <handle>");
        ConsoleWriteln("              `live-update kernel-patches` lists live handles");
        return;
    }
    u32 id = 0;
    if (!ParseU32(argv[2], &id) || id == 0)
    {
        ConsoleWriteln("[live-update] kernel-revert: bad handle");
        return;
    }
    duetos::debug::HotPatchHandle h{id};
    const auto st = duetos::debug::HotPatchRevert(h);
    if (st != duetos::debug::HotPatchStatus::Ok)
    {
        ConsoleWrite("[live-update] kernel-revert FAILED: ");
        ConsoleWriteln(duetos::debug::HotPatchStatusName(st));
        return;
    }
    ConsoleWrite("[live-update] kernel-revert OK  handle=");
    WriteU64Dec(id);
    ConsoleWriteChar('\n');
}

// Build-time identity of the currently-running kernel: BuildGitHash,
// BuildGitSubject, BuildGitBranch, BuildGitAuthorDate, BuildDate.
// Declared in `util/build_config.h`; without git the hash is "unknown"
// and the other strings are "(unknown)".

// One-line build identity. Cheap enough to print in front of every
// bulk operation; an operator who runs `kernel-auto-patch` on the
// wrong kernel can see immediately which build they hit.
void WriteBuildIdentityLine()
{
    ConsoleWrite("[live-update] running kernel  hash=");
    ConsoleWrite(BuildGitHash());
    ConsoleWrite("  branch=");
    ConsoleWrite(BuildGitBranch());
    ConsoleWriteChar('\n');
}

// Full multi-line build identity. Used by `live-update version`.
void WriteBuildIdentityBlock()
{
    ConsoleWrite("[live-update] running kernel build info:\n");
    ConsoleWrite("              hash        : ");
    ConsoleWriteln(BuildGitHash());
    ConsoleWrite("              branch      : ");
    ConsoleWriteln(BuildGitBranch());
    ConsoleWrite("              subject     : ");
    ConsoleWriteln(BuildGitSubject());
    ConsoleWrite("              author date : ");
    ConsoleWriteln(BuildGitAuthorDate());
    ConsoleWrite("              built       : ");
    ConsoleWriteln(BuildDate());
    ConsoleWriteln("              (git strings: configure-time capture — a trailing '+' on hash means");
    ConsoleWriteln("               the working tree had uncommitted edits at CMake configure)");
}

void SubcmdVersion()
{
    WriteBuildIdentityBlock();
    KLOG_INFO_S("live-update", "version queried", "hash", BuildGitHash());
}

void SubcmdKernelPatches()
{
    duetos::debug::HotPatchRecord rows[duetos::debug::kMaxLivePatches];
    const u32 n = duetos::debug::HotPatchEnumerate(rows, duetos::debug::kMaxLivePatches);
    ConsoleWrite("[live-update] live kernel patches: ");
    WriteU64Dec(n);
    ConsoleWriteChar('\n');
    if (n == 0)
    {
        ConsoleWriteln("              (none — `live-update kernel-patch <target> <replacement>` to install)");
        return;
    }
    for (u32 i = 0; i < n; ++i)
    {
        const auto& r = rows[i];
        ConsoleWrite("              handle=");
        WriteU64Dec(r.id);
        ConsoleWrite("  target=");
        ConsoleWrite(r.target_name != nullptr ? r.target_name : "??");
        ConsoleWrite("  ->  ");
        ConsoleWriteln(r.replacement_name != nullptr ? r.replacement_name : "??");
    }
}

void SubcmdKernelAutoPatch()
{
    WriteBuildIdentityLine();
    const auto r = duetos::debug::HotPatchApplyAll();
    ConsoleWrite("[live-update] kernel-auto-patch  considered=");
    WriteU64Dec(r.considered);
    ConsoleWrite("  installed=");
    WriteU64Dec(r.installed);
    ConsoleWrite("  already_patched=");
    WriteU64Dec(r.already_patched);
    ConsoleWrite("  failed=");
    WriteU64Dec(r.failed);
    ConsoleWriteChar('\n');
    if (r.installed > 0)
        KLOG_INFO_V("live-update", "kernel-auto-patch installed", r.installed);
    if (r.failed > 0)
        KLOG_WARN_V("live-update", "kernel-auto-patch failed pairs", r.failed);
}

void SubcmdKernelAutoRevert()
{
    WriteBuildIdentityLine();
    const auto r = duetos::debug::HotPatchRevertAll();
    ConsoleWrite("[live-update] kernel-auto-revert  considered=");
    WriteU64Dec(r.considered);
    ConsoleWrite("  reverted=");
    WriteU64Dec(r.reverted);
    ConsoleWrite("  failed=");
    WriteU64Dec(r.failed);
    ConsoleWriteChar('\n');
    if (r.reverted > 0)
        KLOG_INFO_V("live-update", "kernel-auto-revert reverted", r.reverted);
    if (r.failed > 0)
        KLOG_WARN_V("live-update", "kernel-auto-revert failed reverts", r.failed);
}

void SubcmdReloadAll()
{
    u32 attempted = 0;
    u32 succeeded = 0;
    u32 failed = 0;
    for (u32 i = 0; i < kLiveSlotCount; ++i)
    {
        if (!g_live[i].in_use)
            continue;
        ++attempted;
        // Reload strictly from the path this slot was last spawned
        // from. Never synthesise /tmp/<basename>: tmpfs is writable
        // by ungated shell commands, so a substitute path would let a
        // guest choose the bytes an admin's reload-all respawns.
        // SubcmdReload re-derives trust from the origin each time.
        if (g_live[i].source_path[0] == '\0')
        {
            ConsoleWrite("[live-update] reload-all: slot ");
            ConsoleWrite(g_live[i].name);
            ConsoleWriteln(" has no recorded source; use `live-update reload <path>`");
            ++failed;
            continue;
        }
        char path_scratch[kLiveSlotSourceMax];
        CopyName(path_scratch, g_live[i].source_path, kLiveSlotSourceMax);

        const u64 prev_pid = g_live[i].last_pid;
        char* argv2[3] = {const_cast<char*>("live-update"), const_cast<char*>("reload"), path_scratch};
        SubcmdReload(3, argv2);
        if (g_live[i].last_pid != prev_pid && g_live[i].last_pid != 0)
            ++succeeded;
        else
            ++failed;
    }
    ConsoleWrite("[live-update] reload-all  slots=");
    WriteU64Dec(attempted);
    ConsoleWrite("  succeeded=");
    WriteU64Dec(succeeded);
    ConsoleWrite("  failed=");
    WriteU64Dec(failed);
    ConsoleWriteChar('\n');
    if (attempted == 0)
        ConsoleWriteln("              (no live slots — use `reload <path>` first)");
}

void SubcmdHelp()
{
    ConsoleWriteln("live-update — in-kernel hot-reload + hot-patch primitive");
    ConsoleWriteln("usage:");
    ConsoleWriteln("  live-update version                           running kernel hash + commit subject");
    ConsoleWriteln("  live-update status                            slot table + classes");
    ConsoleWriteln("  live-update reload <path>                     respawn a userland image");
    ConsoleWriteln("  live-update reload-all                        respawn every live slot from its source");
    ConsoleWriteln("  live-update restart-required [reason]         emit canonical RESTART REQUIRED");
    ConsoleWriteln("  live-update kernel-patch <target> <repl>      JMP rel32 redirect (kernel .text)");
    ConsoleWriteln("  live-update kernel-revert <handle>            restore prior bytes for a patch");
    ConsoleWriteln("  live-update kernel-patches                    list live kernel patches");
    ConsoleWriteln("  live-update kernel-auto-patch                 install every registered patch pair");
    ConsoleWriteln("  live-update kernel-auto-revert                revert every live kernel patch");
    ConsoleWriteln("paths (for reload):");
    ConsoleWriteln("  /tmp/<leaf>     writable tmpfs slot (small images only — 512B cap)");
    ConsoleWriteln("  <ramfs-path>    read-only ramfs (any size; respawns the embedded image)");
    ConsoleWriteln("kernel patching:");
    ConsoleWriteln("  target must be declared KHOTPATCH_PATCHABLE in source;");
    ConsoleWriteln("  symbols are looked up in the embedded kernel symbol table.");
    ConsoleWriteln("  kernel-auto-patch walks the .duetos_hotpatch_pairs link-time registry");
    ConsoleWriteln("  (entries land via KHOTPATCH_REGISTER_PAIR in source).");
    ConsoleWriteln("see also: tools/dev/live-update.sh (host-side companion).");
}

} // namespace

void CmdLiveUpdate(u32 argc, char** argv)
{
    if (argc < 2)
    {
        SubcmdHelp();
        return;
    }
    const char* sub = argv[1];
    if (StrEq(sub, "status"))
    {
        SubcmdStatus();
        return;
    }
    if (StrEq(sub, "reload"))
    {
        SubcmdReload(argc, argv);
        return;
    }
    if (StrEq(sub, "restart-required"))
    {
        SubcmdRestartRequired(argc, argv);
        return;
    }
    if (StrEq(sub, "kernel-patch"))
    {
        SubcmdKernelPatch(argc, argv);
        return;
    }
    if (StrEq(sub, "kernel-revert"))
    {
        SubcmdKernelRevert(argc, argv);
        return;
    }
    if (StrEq(sub, "kernel-patches"))
    {
        SubcmdKernelPatches();
        return;
    }
    if (StrEq(sub, "version"))
    {
        SubcmdVersion();
        return;
    }
    if (StrEq(sub, "kernel-auto-patch"))
    {
        SubcmdKernelAutoPatch();
        return;
    }
    if (StrEq(sub, "kernel-auto-revert"))
    {
        SubcmdKernelAutoRevert();
        return;
    }
    if (StrEq(sub, "reload-all"))
    {
        SubcmdReloadAll();
        return;
    }
    if (StrEq(sub, "help") || StrEq(sub, "-h") || StrEq(sub, "--help"))
    {
        SubcmdHelp();
        return;
    }
    ConsoleWrite("[live-update] unknown subcommand: ");
    ConsoleWriteln(sub);
    SubcmdHelp();
}

// =========================================================================
// Kernel shell: `checkpoint` & `livepatch` commands (Wave 22).
// =========================================================================

namespace
{

constexpr u32 kCmdMaxTokens = 8u;
constexpr u32 kCmdLineScratchCap = 192u;

u32 TokenizeArgsString(const char* cmd_name, const char* args, char* scratch, u32 scratch_cap, char** argv_out,
                       u32 max_tokens)
{
    if (argv_out == nullptr || max_tokens == 0u)
    {
        return 0u;
    }
    argv_out[0] = const_cast<char*>(cmd_name);
    u32 argc = 1u;
    if (args == nullptr || scratch == nullptr || scratch_cap < 2u)
    {
        return argc;
    }

    u32 n = 0u;
    while (n + 1u < scratch_cap && args[n] != '\0')
    {
        scratch[n] = args[n];
        ++n;
    }
    scratch[n] = '\0';

    u32 pos = 0u;
    while (pos < n && argc < max_tokens)
    {
        while (pos < n && (scratch[pos] == ' ' || scratch[pos] == '\t'))
        {
            ++pos;
        }
        if (pos >= n)
        {
            break;
        }
        argv_out[argc++] = &scratch[pos];
        while (pos < n && scratch[pos] != ' ' && scratch[pos] != '\t')
        {
            ++pos;
        }
        if (pos < n)
        {
            scratch[pos++] = '\0';
        }
    }
    return argc;
}

const char* CheckpointStateName(duetos::proc::checkpoint::CheckpointSessionState st)
{
    switch (st)
    {
    case duetos::proc::checkpoint::CheckpointSessionState::Free:
        return "Free";
    case duetos::proc::checkpoint::CheckpointSessionState::Created:
        return "Created";
    case duetos::proc::checkpoint::CheckpointSessionState::Staging:
        return "Staging";
    case duetos::proc::checkpoint::CheckpointSessionState::Committed:
        return "Committed";
    case duetos::proc::checkpoint::CheckpointSessionState::Removing:
        return "Removing";
    }
    return "Unknown";
}

void SubcmdCheckpointHelp()
{
    ConsoleWriteln("checkpoint — process checkpoint session administration");
    ConsoleWriteln("usage:");
    ConsoleWriteln("  checkpoint list                      list live checkpoint sessions (admin)");
    ConsoleWriteln("  checkpoint save <pid> <path>         create & commit snapshot (admin)");
    ConsoleWriteln("  checkpoint verify <slot_id>          verify committed slot CRC32 & decode (admin)");
    ConsoleWriteln("  checkpoint remove <slot_id>          delete session & backing slots (admin)");
}

void SubcmdCheckpointList()
{
    // Admin only, like save/remove: the listing names every session's
    // target pid, base path and CRCs, whoever owns the checkpointed process.
    if (!RequireAdmin("CHECKPOINT"))
    {
        return;
    }
    duetos::core::CheckpointRegistrySummary summary{};
    duetos::core::CheckpointGetRegistrySummary(&summary);
    ConsoleWrite("[checkpoint] sessions: live=");
    WriteU64Dec(summary.live_count);
    ConsoleWrite("/");
    WriteU64Dec(summary.max_sessions);
    ConsoleWrite("  commits=");
    WriteU64Dec(summary.total_commits);
    ConsoleWrite("  restores=");
    WriteU64Dec(summary.total_restores);
    ConsoleWrite("  rollbacks=");
    WriteU64Dec(summary.total_rollbacks);
    ConsoleWrite("  removals=");
    WriteU64Dec(summary.total_removals);
    ConsoleWriteChar('\n');

    u32 shown = 0u;
    for (u32 i = 0u; i < duetos::proc::checkpoint::kMaxCheckpointSessions; ++i)
    {
        duetos::core::CheckpointSessionSlotView view{};
        if (!duetos::core::CheckpointLookupSlot(i, &view) || !view.live)
        {
            continue;
        }
        ++shown;
        ConsoleWrite("  [");
        WriteU64Dec(view.slot);
        ConsoleWrite("] gen=");
        WriteU64Dec(view.generation);
        ConsoleWrite("  pid=");
        WriteU64Dec(view.pid);
        ConsoleWrite("  state=");
        ConsoleWrite(CheckpointStateName(view.state));
        ConsoleWrite("  active=");
        if (view.active_slot < 2u)
        {
            WriteU64Dec(view.active_slot);
        }
        else
        {
            ConsoleWrite("none");
        }
        ConsoleWrite("  commits=");
        WriteU64Dec(view.commit_count);
        ConsoleWrite("  bytes=");
        WriteU64Dec(view.committed_bytes);
        ConsoleWrite("  crc=0x");
        WriteU64Hex(view.committed_header_crc32, 8);
        ConsoleWrite("/0x");
        WriteU64Hex(view.committed_payload_crc32, 8);
        ConsoleWrite("  path=");
        ConsoleWriteln(view.base_path);
    }
    if (shown == 0u)
    {
        ConsoleWriteln("  (none — `checkpoint save <pid> <path>` to create a session)");
    }
}

void SubcmdCheckpointSave(u32 argc, char** argv)
{
    if (!RequireAdmin("CHECKPOINT"))
    {
        return;
    }
    if (argc < 4u)
    {
        ConsoleWriteln("[checkpoint] USAGE: checkpoint save <pid> <path>");
        ShellSetExit(2);
        return;
    }
    u32 pid = 0u;
    if (!ParseU32(argv[2], &pid) || pid == 0u)
    {
        ConsoleWriteln("[checkpoint] save FAILED: invalid pid");
        ShellSetExit(1);
        return;
    }
    const char* path = argv[3];
    if (path == nullptr || path[0] == '\0')
    {
        ConsoleWriteln("[checkpoint] save FAILED: empty path");
        ShellSetExit(1);
        return;
    }

    duetos::core::Process* target_proc = duetos::sched::SchedFindProcessByPidRetained(static_cast<u64>(pid));
    if (target_proc == nullptr)
    {
        ConsoleWrite("[checkpoint] save FAILED: pid ");
        WriteU64Dec(pid);
        ConsoleWriteln(" not found");
        ShellSetExit(1);
        return;
    }
    duetos::core::ProcessRelease(target_proc);

    duetos::core::SyscallCallerAuth auth{};
    auth.caller_pid = static_cast<u64>(pid);
    auth.has_cap_service_control = true;
    auth.has_cap_fs_read = true;
    auth.has_cap_fs_write = true;
    auth.root_jailed = false;

    duetos::core::CheckpointOpRequest req{};
    req.target_pid = pid;
    CopyName(req.base_path, path, duetos::proc::checkpoint::kCheckpointPathCap);
    const i64 crc = duetos::core::SysCheckpointOpExecute(duetos::core::CheckpointOp::CreateSession, &auth, &req);
    if (crc != 0)
    {
        ConsoleWrite("[checkpoint] create FAILED: ");
        ConsoleWriteln(duetos::proc::checkpoint::CheckpointIoStatusName(
            static_cast<duetos::proc::checkpoint::CheckpointIoStatus>(req.status)));
        ShellSetExit(1);
        return;
    }

    const u32 created_slot = req.slot;
    const u32 created_gen = req.generation;
    req = duetos::core::CheckpointOpRequest{};
    req.slot = created_slot;
    req.generation = created_gen;
    req.target_pid = pid;
    const i64 src =
        duetos::core::SysCheckpointOpExecute(duetos::core::CheckpointOp::SaveAndCommitSnapshot, &auth, &req);
    if (src != 0)
    {
        const u32 failed_status = req.status;
        req = duetos::core::CheckpointOpRequest{};
        req.slot = created_slot;
        req.generation = created_gen;
        (void)duetos::core::SysCheckpointOpExecute(duetos::core::CheckpointOp::RemoveSession, &auth, &req);
        ConsoleWrite("[checkpoint] save FAILED: ");
        ConsoleWriteln(duetos::proc::checkpoint::CheckpointIoStatusName(
            static_cast<duetos::proc::checkpoint::CheckpointIoStatus>(failed_status)));
        ShellSetExit(1);
        return;
    }

    ConsoleWrite("[checkpoint] saved slot=");
    WriteU64Dec(req.slot);
    ConsoleWrite("  gen=");
    WriteU64Dec(req.generation);
    ConsoleWrite("  pid=");
    WriteU64Dec(req.target_pid);
    ConsoleWrite("  bytes=");
    WriteU64Dec(req.committed_bytes);
    ConsoleWrite("  hdr_crc=0x");
    WriteU64Hex(req.header_crc32, 8);
    ConsoleWrite("  payload_crc=0x");
    WriteU64Hex(req.payload_crc32, 8);
    ConsoleWrite("  path=");
    ConsoleWriteln(path);
    KLOG_INFO_V("checkpoint", "snapshot saved", req.slot);
}

void SubcmdCheckpointVerify(u32 argc, char** argv)
{
    // Admin only: verify acts as the session's own pid with service-control
    // authority (the auth below), which skips the syscall's cross-pid
    // NOT-FOUND masking. Only an admin may run any session's restore check.
    if (!RequireAdmin("CHECKPOINT"))
    {
        return;
    }
    if (argc < 3u)
    {
        ConsoleWriteln("[checkpoint] USAGE: checkpoint verify <slot_id>");
        ShellSetExit(2);
        return;
    }
    u32 slot_id = 0u;
    if (!ParseU32(argv[2], &slot_id) || slot_id >= duetos::proc::checkpoint::kMaxCheckpointSessions)
    {
        ConsoleWriteln("[checkpoint] verify FAILED: invalid slot_id");
        ShellSetExit(1);
        return;
    }
    duetos::core::CheckpointSessionSlotView view{};
    if (!duetos::core::CheckpointLookupSlot(slot_id, &view) || !view.live)
    {
        ConsoleWrite("[checkpoint] verify FAILED: slot ");
        WriteU64Dec(slot_id);
        ConsoleWriteln(" is not active");
        ShellSetExit(1);
        return;
    }

    duetos::core::SyscallCallerAuth auth{};
    auth.caller_pid = static_cast<u64>(view.pid);
    auth.has_cap_service_control = true;
    auth.has_cap_fs_read = true;
    auth.root_jailed = false;

    duetos::core::CheckpointOpRequest req{};
    req.slot = view.slot;
    req.generation = view.generation;
    const i64 rc =
        duetos::core::SysCheckpointOpExecute(duetos::core::CheckpointOp::RestoreAndVerifySnapshot, &auth, &req);
    if (rc != 0)
    {
        ConsoleWrite("[checkpoint] verify FAILED slot=");
        WriteU64Dec(slot_id);
        ConsoleWrite("  status=");
        ConsoleWriteln(duetos::proc::checkpoint::CheckpointIoStatusName(
            static_cast<duetos::proc::checkpoint::CheckpointIoStatus>(req.status)));
        ShellSetExit(1);
        return;
    }

    ConsoleWrite("[checkpoint] verify OK slot=");
    WriteU64Dec(view.slot);
    ConsoleWrite("  gen=");
    WriteU64Dec(view.generation);
    ConsoleWrite("  pid=");
    WriteU64Dec(req.target_pid);
    ConsoleWrite("  bytes=");
    WriteU64Dec(req.committed_bytes);
    ConsoleWrite("  hdr_crc=0x");
    WriteU64Hex(req.header_crc32, 8);
    ConsoleWrite("  payload_crc=0x");
    WriteU64Hex(req.payload_crc32, 8);
    ConsoleWriteChar('\n');
}

void SubcmdCheckpointRemove(u32 argc, char** argv)
{
    if (!RequireAdmin("CHECKPOINT"))
    {
        return;
    }
    if (argc < 3u)
    {
        ConsoleWriteln("[checkpoint] USAGE: checkpoint remove <slot_id>");
        ShellSetExit(2);
        return;
    }
    u32 slot_id = 0u;
    if (!ParseU32(argv[2], &slot_id) || slot_id >= duetos::proc::checkpoint::kMaxCheckpointSessions)
    {
        ConsoleWriteln("[checkpoint] remove FAILED: invalid slot_id");
        ShellSetExit(1);
        return;
    }
    duetos::core::CheckpointSessionSlotView view{};
    if (!duetos::core::CheckpointLookupSlot(slot_id, &view) || !view.live)
    {
        ConsoleWrite("[checkpoint] remove FAILED: slot ");
        WriteU64Dec(slot_id);
        ConsoleWriteln(" is not active");
        ShellSetExit(1);
        return;
    }

    duetos::core::SyscallCallerAuth auth{};
    auth.caller_pid = static_cast<u64>(view.pid);
    auth.has_cap_service_control = true;
    auth.has_cap_fs_write = true;
    auth.root_jailed = false;

    duetos::core::CheckpointOpRequest req{};
    req.slot = view.slot;
    req.generation = view.generation;
    const i64 rc = duetos::core::SysCheckpointOpExecute(duetos::core::CheckpointOp::RemoveSession, &auth, &req);
    if (rc != 0)
    {
        ConsoleWrite("[checkpoint] remove FAILED: ");
        ConsoleWriteln(duetos::proc::checkpoint::CheckpointIoStatusName(
            static_cast<duetos::proc::checkpoint::CheckpointIoStatus>(req.status)));
        ShellSetExit(1);
        return;
    }

    ConsoleWrite("[checkpoint] removed slot=");
    WriteU64Dec(view.slot);
    ConsoleWrite("  gen=");
    WriteU64Dec(view.generation);
    ConsoleWriteChar('\n');
    KLOG_INFO_V("checkpoint", "session removed", view.slot);
}

void SubcmdLivepatchHelp()
{
    ConsoleWriteln("livepatch — signed ELF64 .kpatch kernel live-patch administration");
    ConsoleWriteln("usage:");
    ConsoleWriteln("  livepatch status                     show ledger, arena, and KCFI status");
    ConsoleWriteln("  livepatch selftest                   run ELF + syscall livepatch self-tests (admin)");
}

void SubcmdLivepatchStatus()
{
    duetos::core::LivepatchStatusSnapshot st{};
    duetos::core::LivepatchSysGetStatus(&st);
    ConsoleWriteln("[livepatch] signed .kpatch engine status:");
    ConsoleWrite("  ledger_state    : ");
    ConsoleWriteln(duetos::core::livepatch::LivePatchStateName(st.ledger_state));
    ConsoleWrite("  active_patches  : ");
    WriteU64Dec(st.active_patch_count);
    ConsoleWriteChar('\n');
    ConsoleWrite("  total_commits   : ");
    WriteU64Dec(st.tx_count);
    ConsoleWrite("  total_reverts=");
    WriteU64Dec(st.revert_count);
    ConsoleWriteChar('\n');
    ConsoleWrite("  arena_prot      : ");
    ConsoleWrite(duetos::core::KpatchArenaProtName(st.arena_prot));
    ConsoleWrite("  used=");
    WriteU64Dec(st.arena_used_bytes);
    ConsoleWrite("/");
    WriteU64Dec(st.arena_capacity);
    ConsoleWriteln(" B");
    ConsoleWrite("  kcfi_mode       : ");
    ConsoleWrite(duetos::security::kcfi::KcfiModeName(st.kcfi_mode));
    ConsoleWrite("  targets=");
    WriteU64Dec(st.kcfi_registered_targets);
    ConsoleWriteChar('\n');
    ConsoleWrite("  trusted_pubkey  : ");
    ConsoleWriteln(st.trusted_pubkey_configured ? "configured" : "unconfigured (fail-closed)");
    ConsoleWrite("  quiescence      : ");
    ConsoleWriteln(st.quiescence_sampler_configured ? "kernel-sampled" : "unconfigured (fail-closed)");
}

void SubcmdLivepatchSelftest()
{
    if (!RequireAdmin("LIVEPATCH"))
    {
        return;
    }
    ConsoleWriteln("[livepatch] running livepatch-elf + chkpt-livepatch-sys self-tests...");
    duetos::core::livepatch::LivepatchElfSelfTest();
    duetos::core::CheckpointLivepatchSyscallSelfTest();
    ConsoleWriteln("[livepatch] selftest complete (see serial log for PASS/FAIL markers)");
}

} // namespace

void CmdCheckpoint(u32 argc, char** argv)
{
    if (argc < 2u)
    {
        SubcmdCheckpointHelp();
        return;
    }
    const char* sub = argv[1];
    if (StrEq(sub, "list"))
    {
        SubcmdCheckpointList();
        return;
    }
    if (StrEq(sub, "save"))
    {
        SubcmdCheckpointSave(argc, argv);
        return;
    }
    if (StrEq(sub, "verify"))
    {
        SubcmdCheckpointVerify(argc, argv);
        return;
    }
    if (StrEq(sub, "remove"))
    {
        SubcmdCheckpointRemove(argc, argv);
        return;
    }
    if (StrEq(sub, "help") || StrEq(sub, "-h") || StrEq(sub, "--help"))
    {
        SubcmdCheckpointHelp();
        return;
    }
    ConsoleWrite("[checkpoint] unknown subcommand: ");
    ConsoleWriteln(sub);
    SubcmdCheckpointHelp();
    ShellSetExit(2);
}

void CmdCheckpoint(const char* args)
{
    char scratch[kCmdLineScratchCap] = {};
    char* argv[kCmdMaxTokens] = {};
    const u32 argc = TokenizeArgsString("checkpoint", args, scratch, kCmdLineScratchCap, argv, kCmdMaxTokens);
    CmdCheckpoint(argc, argv);
}

void CmdLivepatch(u32 argc, char** argv)
{
    if (argc < 2u)
    {
        SubcmdLivepatchHelp();
        return;
    }
    const char* sub = argv[1];
    if (StrEq(sub, "status"))
    {
        SubcmdLivepatchStatus();
        return;
    }
    if (StrEq(sub, "selftest"))
    {
        SubcmdLivepatchSelftest();
        return;
    }
    if (StrEq(sub, "help") || StrEq(sub, "-h") || StrEq(sub, "--help"))
    {
        SubcmdLivepatchHelp();
        return;
    }
    ConsoleWrite("[livepatch] unknown subcommand: ");
    ConsoleWriteln(sub);
    SubcmdLivepatchHelp();
    ShellSetExit(2);
}

void CmdLivepatch(const char* args)
{
    char scratch[kCmdLineScratchCap] = {};
    char* argv[kCmdMaxTokens] = {};
    const u32 argc = TokenizeArgsString("livepatch", args, scratch, kCmdLineScratchCap, argv, kCmdMaxTokens);
    CmdLivepatch(argc, argv);
}

} // namespace duetos::core::shell::internal
