// Deep-pass wave 2, lane w2b (E-S5, E-S5b, E-S3).
//
// Covers, compiled verbatim from the kernel sources via
// host_kernel_function():
//   kernel/apps/taskman.cpp          OnKillConfirm
//   kernel/shell/shell_live_update.cpp RetirePriorPid, ResolveImage,
//                                      SubcmdReload, SubcmdReloadAll
//                                      (+ the small slot helpers)
//
// E-S5 / E-S5b: Task Manager and live-update both hold a PROCESS pid
// (Row::owner_pid, SpawnElfFile's return value). Process PIDs and task
// TIDs are independent counters, so handing that number to
// SchedKillByTid (which resolves a TID) signals whichever unrelated task
// carries the same number while the intended process survives. The
// scheduler model below gives a pid and an unrelated tid the same value
// and checks the right tasks die.
//
// E-S3: reload-all used to rebuild every slot's source as /tmp/<basename>
// and SubcmdReload spawned whatever bytes it found with CapSetTrusted().
// tmpfs is writable by ungated shell commands, so a guest could plant
// /tmp/<name> and have an admin's reload-all run it fully trusted. The
// fixture checks reload-all respawns the slot's recorded source, and that
// bytes from a writable store never spawn with trusted caps.
#include "host_test_helper.h"
#include "util/types.h"

#include <cstring>
#include <vector>

#define KLOG_INFO_S(...) ((void)0)

namespace duetos::sched
{
enum class KillResult : u8
{
    Signaled = 0,
    NotFound = 1,
    Protected = 2,
    AlreadyDead = 3,
    Blocked = 4,
};

const char* KillResultName(KillResult r)
{
    return r == KillResult::Signaled ? "Signaled" : "other";
}

// Scheduler model: kernel tasks have pid 0 (process == nullptr) and are
// Protected, exactly as SignalTaskLocked treats them.
struct ModelTask
{
    u64 tid;
    u64 pid;
    bool killed;
};
std::vector<ModelTask> g_tasks;
u32 g_tid_kill_calls = 0;
u32 g_pid_kill_calls = 0;

KillResult SchedKillByTid(u64 tid, u32 = 1)
{
    ++g_tid_kill_calls;
    for (auto& t : g_tasks)
    {
        if (t.tid != tid)
            continue;
        if (t.pid == 0)
            return KillResult::Protected;
        if (t.killed)
            return KillResult::AlreadyDead;
        t.killed = true;
        return KillResult::Signaled;
    }
    return KillResult::NotFound;
}

u64 SchedKillProcessByPid(u64 process_pid, u32 = 1)
{
    ++g_pid_kill_calls;
    if (process_pid == 0)
        return 0;
    u64 n = 0;
    for (auto& t : g_tasks)
    {
        if (t.pid == process_pid && !t.killed)
        {
            t.killed = true;
            ++n;
        }
    }
    return n;
}

bool Killed(u64 tid)
{
    for (const auto& t : g_tasks)
        if (t.tid == tid)
            return t.killed;
    return false;
}

void ResetModel()
{
    g_tasks.clear();
    g_tid_kill_calls = 0;
    g_pid_kill_calls = 0;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
enum class DialogResult : u8
{
    Ok = 0,
    Cancel = 1,
};
void CompositorLock() {}
void CompositorUnlock() {}
const char* g_last_notify = nullptr;
void NotifyShow(const char* text)
{
    g_last_notify = text;
}
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
void ConsoleWriteChar(char) {}
} // namespace duetos::drivers::video

// Auth model (lane w2g): Task Manager's End task needs an admin session,
// the same rule as the shell's RequireAdmin-gated `kill`; it is a desktop
// action, so the session must be a Local one (AuthLocalConsoleIsAdmin).
namespace duetos::core
{
bool g_auth_is_admin = true;
bool AuthLocalConsoleIsAdmin()
{
    return g_auth_is_admin;
}
} // namespace duetos::core

namespace duetos::apps::taskman
{
duetos::u64 g_kill_target_pid = 0;
#include "w2b_taskman_on_kill_confirm.inc"
} // namespace duetos::apps::taskman

// ---------------------------------------------------------------
// live-update fakes
// ---------------------------------------------------------------
namespace duetos::fs
{
constexpr u32 kTmpFsNameMax = 32;
constexpr u32 kTmpFsContentMax = 512;

enum class RamfsNodeType : u8
{
    kDir = 0,
    kFile = 1,
};
struct RamfsNode
{
    const char* name;
    RamfsNodeType type;
    const RamfsNode* const* children;
    const u8* file_bytes;
    u64 file_size;
};

// Image bytes: ELF64 magic + a one-byte origin tag at [5].
//   'R' constinit ramfs (/bin/app), 'T' tmpfs (/tmp/app),
//   'S' dynamic ramfs (/scratch/app), 'P' a /proc snapshot node
//   (constinit node, but its bytes are republished at runtime, so
//   RamfsIsNodeMutable is false for it exactly as in ramfs.cpp).
const u8 kRamfsImage[8] = {0x7F, 'E', 'L', 'F', 2, 'R', 0, 0};
const u8 kScratchImage[8] = {0x7F, 'E', 'L', 'F', 2, 'S', 0, 0};
const u8 kProcImage[8] = {0x7F, 'E', 'L', 'F', 2, 'P', 0, 0};
const char kTmpImage[8] = {0x7F, 'E', 'L', 'F', 2, 'T', 0, 0};

const RamfsNode g_trusted_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};
const RamfsNode g_sandbox_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};
const RamfsNode g_bin_app{"app", RamfsNodeType::kFile, nullptr, kRamfsImage, sizeof(kRamfsImage)};
const RamfsNode g_scratch_app{"app", RamfsNodeType::kFile, nullptr, kScratchImage, sizeof(kScratchImage)};
const RamfsNode g_proc_app{"app", RamfsNodeType::kFile, nullptr, kProcImage, sizeof(kProcImage)};
u32 g_snapshot_copies = 0;

bool g_tmp_planted = false;

const RamfsNode* RamfsTrustedRoot()
{
    return &g_trusted_root;
}
const RamfsNode* RamfsSandboxRoot()
{
    return &g_sandbox_root;
}
const RamfsNode* VfsLookup(const RamfsNode* root, const char* path, u64)
{
    EXPECT_TRUE(root == &g_trusted_root);
    if (std::strcmp(path, "/bin/app") == 0)
        return &g_bin_app;
    if (std::strcmp(path, "/scratch/app") == 0)
        return &g_scratch_app;
    if (std::strcmp(path, "/proc/app") == 0)
        return &g_proc_app;
    // A resolvable path of 128+ chars: "/bin/" + padding + "/app".
    if (std::strlen(path) >= 128 && std::strncmp(path, "/bin/", 5) == 0)
        return &g_bin_app;
    return nullptr;
}
bool RamfsIsNodeMutable(const RamfsNode* n)
{
    return n == &g_scratch_app;
}
bool RamfsIsEmbeddedBinFile(const RamfsNode* n)
{
    return n == &g_bin_app;
}
u64 RamfsCopyFileBytes(const RamfsNode* n, u64 offset, void* dst, u64 len)
{
    if (offset >= n->file_size)
        return 0;
    const u64 avail = n->file_size - offset;
    const u64 c = len < avail ? len : avail;
    if (n == &g_proc_app)
        ++g_snapshot_copies; // real code copies under g_snapshot_lock
    std::memcpy(dst, n->file_bytes + offset, c);
    return c;
}
bool TmpFsRead(const char*, const char**, u32* len_out)
{
    *len_out = 0; // no file here is longer than the caller's scratch
    return true;
}
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    if (!g_tmp_planted || std::strcmp(name, "app") != 0)
        return false;
    const u32 n = sizeof(kTmpImage) < out_cap ? static_cast<u32>(sizeof(kTmpImage)) : out_cap;
    std::memcpy(out, kTmpImage, n);
    *len_out = n;
    return true;
}
} // namespace duetos::fs

namespace duetos::mm
{
constexpr u64 kFrameBudgetTrusted = 4096;
} // namespace duetos::mm

namespace duetos::core
{
struct CapSet
{
    u64 bits;
};
constexpr CapSet CapSetTrusted()
{
    return CapSet{0xFFFEull};
}
constexpr CapSet CapSetUserLaunch()
{
    return CapSet{0x0016ull};
}
constexpr u64 kTickBudgetTrusted = 1ull << 40;

enum class ElfStatus : u8
{
    Ok = 0,
};
ElfStatus ElfValidate(const u8*, u64)
{
    return ElfStatus::Ok;
}
const char* ElfStatusName(ElfStatus)
{
    return "Ok";
}
enum class PeStatus : u8
{
    Ok = 0,
};
PeStatus PeValidate(const u8*, u64)
{
    return PeStatus::Ok;
}
const char* PeStatusName(PeStatus)
{
    return "Ok";
}

struct SpawnRecord
{
    u8 origin_tag;
    u64 caps;
    const duetos::fs::RamfsNode* root;
    u64 frames;
    bool bytes_are_live_node; // spawn read the node's live buffer, not a copy
};
std::vector<SpawnRecord> g_spawns;
u64 g_next_pid = 7;

struct Process;
using SpawnPrepareCallback = bool (*)(Process*, void*);
bool DesktopTurnPrepareChild(Process*, void*)
{
    return true;
}
// The new program belongs to the turn at the desktop of the line that asked.
void ExpectTurn(SpawnPrepareCallback prepare, void* context)
{
    EXPECT_TRUE(prepare == &DesktopTurnPrepareChild);
    EXPECT_TRUE(context != nullptr && *static_cast<u64*>(context) == 77);
}
// Every spawned process gets one task whose TID is the pid + 100, so a
// pid never equals its own task's tid. Unrelated tasks are seeded by
// the test with tid == a live process's pid.
u64 SpawnElfFile(const char*, const u8* bytes, u64 len, CapSet caps, const duetos::fs::RamfsNode* root, u64 frames, u64,
                 CapSet, SpawnPrepareCallback prepare, void* context)
{
    ExpectTurn(prepare, context);
    EXPECT_TRUE(len >= 6);
    g_spawns.push_back(SpawnRecord{bytes[5], caps.bits, root, frames, bytes == duetos::fs::kProcImage});
    const u64 pid = g_next_pid++;
    duetos::sched::g_tasks.push_back(duetos::sched::ModelTask{pid + 100, pid, false});
    return pid;
}
u64 SpawnPeFile(const char*, const u8*, u64, CapSet, const duetos::fs::RamfsNode*, u64, u64, CapSet, u32, const char*,
                u64, SpawnPrepareCallback, void*, const char* = nullptr, u64* = nullptr)
{
    EXPECT_TRUE(false);
    return 0;
}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;
u64 ShellDesktopTurn()
{
    return 77;
}

const char* TmpLeaf(const char* path)
{
    if (std::strncmp(path, "/tmp/", 5) == 0)
        return path + 5;
    return nullptr;
}
void WriteU64Dec(u64) {}

// Mirror of the TU-local LiveSlot / constants in shell_live_update.cpp.
// The extracted functions only compile if every field they touch exists
// here, so a production layout change shows up as a build break.
constexpr u32 kLiveSlotCount = 8;
constexpr u32 kLiveSlotNameMax = duetos::fs::kTmpFsNameMax;
constexpr u32 kLiveSlotSourceMax = 128;
[[maybe_unused]] constexpr u64 kLiveUserLaunchFrames = 16384; // apps/files.cpp, core/menu_dispatch.cpp
struct LiveSlot
{
    bool in_use;
    char name[kLiveSlotNameMax];
    char source_path[kLiveSlotSourceMax];
    u64 last_pid;
    u64 reload_count;
};
LiveSlot g_live[kLiveSlotCount];

#include "w2b_lu_copy_name.inc"
#include "w2b_lu_names_equal.inc"
#include "w2b_lu_basename.inc"
#include "w2b_lu_find_slot.inc"
#include "w2b_lu_get_or_alloc_slot.inc"
#include "w2b_lu_retire_prior_pid.inc"
#include "w2b_lu_resolve_image.inc"
#include "w2b_lu_looks_like_elf64.inc"
#include "w2b_lu_looks_like_pe.inc"
#include "w2b_lu_subcmd_reload.inc"
#include "w2b_lu_subcmd_reload_all.inc"

void Reload(const char* path)
{
    char* argv[3] = {const_cast<char*>("live-update"), const_cast<char*>("reload"), const_cast<char*>(path)};
    SubcmdReload(3, argv);
}
} // namespace duetos::core::shell::internal

namespace
{
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace sched = duetos::sched;
namespace core = duetos::core;

bool SpawnedTrusted(const core::SpawnRecord& s)
{
    return s.caps == core::CapSetTrusted().bits || s.root == duetos::fs::RamfsTrustedRoot();
}

// E-S5: Task Manager. Process 7 owns task 107. An unrelated user process
// 3 owns task tid 7. "End task" on process 7 must kill task 107 and leave
// task 7 alone.
void TestTaskmanKillsSelectedProcess()
{
    using duetos::drivers::video::DialogResult;
    sched::ResetModel();
    sched::g_tasks.push_back({7, 3, false});   // unrelated process 3, tid 7
    sched::g_tasks.push_back({107, 7, false}); // target process 7
    sched::g_tasks.push_back({108, 7, false}); // second thread of process 7
    sched::g_tasks.push_back({1, 0, false});   // kernel worker

    duetos::apps::taskman::g_kill_target_pid = 7;
    duetos::apps::taskman::OnKillConfirm(DialogResult::Ok, nullptr, nullptr);
    EXPECT_FALSE(sched::Killed(7));
    EXPECT_TRUE(sched::Killed(107));
    EXPECT_TRUE(sched::Killed(108));
    EXPECT_FALSE(sched::Killed(1));
    EXPECT_EQ(sched::g_tid_kill_calls, 0u);
    EXPECT_EQ(duetos::apps::taskman::g_kill_target_pid, 0ull);
    // The count includes deferred (Blocked) cancellations, so the toast
    // must not claim the process is already dead.
    EXPECT_TRUE(duetos::drivers::video::g_last_notify != nullptr &&
                std::strcmp(duetos::drivers::video::g_last_notify, "taskman: kill requested") == 0);

    // Cancel drops the request without touching anything.
    sched::ResetModel();
    sched::g_tasks.push_back({7, 3, false});
    sched::g_tasks.push_back({107, 7, false});
    duetos::apps::taskman::g_kill_target_pid = 7;
    duetos::apps::taskman::OnKillConfirm(DialogResult::Cancel, nullptr, nullptr);
    EXPECT_FALSE(sched::Killed(7));
    EXPECT_FALSE(sched::Killed(107));
    EXPECT_EQ(sched::g_tid_kill_calls + sched::g_pid_kill_calls, 0u);
    EXPECT_EQ(duetos::apps::taskman::g_kill_target_pid, 0ull);
}

// Lane w2g (E-S5 authority half): a non-admin session confirming the
// dialog must not end anything; an admin session still can.
void TestTaskmanKillNeedsAdmin()
{
    using duetos::drivers::video::DialogResult;
    sched::ResetModel();
    sched::g_tasks.push_back({107, 7, false});
    sched::g_tasks.push_back({1, 0, false});
    duetos::drivers::video::g_last_notify = nullptr;

    core::g_auth_is_admin = false;
    duetos::apps::taskman::g_kill_target_pid = 7;
    duetos::apps::taskman::OnKillConfirm(DialogResult::Ok, nullptr, nullptr);
    EXPECT_FALSE(sched::Killed(107));
    EXPECT_EQ(sched::g_tid_kill_calls + sched::g_pid_kill_calls, 0u);
    EXPECT_EQ(duetos::apps::taskman::g_kill_target_pid, 0ull);
    EXPECT_TRUE(duetos::drivers::video::g_last_notify != nullptr &&
                std::strcmp(duetos::drivers::video::g_last_notify, "taskman: ending a process requires admin") == 0);

    core::g_auth_is_admin = true;
    duetos::apps::taskman::g_kill_target_pid = 7;
    duetos::apps::taskman::OnKillConfirm(DialogResult::Ok, nullptr, nullptr);
    EXPECT_TRUE(sched::Killed(107));
    EXPECT_FALSE(sched::Killed(1));
    EXPECT_EQ(sched::g_pid_kill_calls, 1u);

    // Protected tasks (pid 0/1) are refused at confirm time too, even for admin.
    sched::ResetModel();
    sched::g_tasks.push_back({1, 1, false});
    duetos::drivers::video::g_last_notify = nullptr;
    duetos::apps::taskman::g_kill_target_pid = 1;
    duetos::apps::taskman::OnKillConfirm(DialogResult::Ok, nullptr, nullptr);
    EXPECT_FALSE(sched::Killed(1));
    EXPECT_EQ(sched::g_tid_kill_calls + sched::g_pid_kill_calls, 0u);
    EXPECT_TRUE(duetos::drivers::video::g_last_notify != nullptr &&
                std::strcmp(duetos::drivers::video::g_last_notify, "taskman: protected task") == 0);
}

// E-S5b + E-S3: live-update.
void TestLiveUpdate()
{
    namespace sh = duetos::core::shell::internal;
    sched::ResetModel();
    core::g_spawns.clear();
    core::g_next_pid = 7;
    duetos::fs::g_tmp_planted = false;
    std::memset(sh::g_live, 0, sizeof(sh::g_live));

    // Admin loads the trusted image from immutable ramfs.
    sh::Reload("/bin/app");
    EXPECT_EQ(core::g_spawns.size(), size_t{1});
    EXPECT_EQ(core::g_spawns[0].origin_tag, u8{'R'});
    EXPECT_EQ(core::g_spawns[0].caps, core::CapSetTrusted().bits);
    EXPECT_TRUE(core::g_spawns[0].root == duetos::fs::RamfsTrustedRoot());
    // pid 7 now owns tid 107. Seed an unrelated user task with tid 7.
    sched::g_tasks.push_back({7, 3, false});

    // Guest plants /tmp/app, then the admin runs reload-all.
    duetos::fs::g_tmp_planted = true;
    sh::SubcmdReloadAll();
    EXPECT_EQ(core::g_spawns.size(), size_t{2});
    if (core::g_spawns.size() >= 2)
    {
        // E-S3: the slot's recorded ramfs source is respawned, not /tmp.
        EXPECT_EQ(core::g_spawns[1].origin_tag, u8{'R'});
    }
    // E-S5b: retiring pid 7 kills process 7's task, not tid 7.
    EXPECT_TRUE(sched::Killed(107));
    EXPECT_FALSE(sched::Killed(7));
    EXPECT_EQ(sched::g_tid_kill_calls, 0u);

    // Explicit reload of the tmpfs file: allowed, but never trusted.
    sh::Reload("/tmp/app");
    // reload-all now follows the tmpfs source, still untrusted.
    sh::SubcmdReloadAll();
    // A dynamic ramfs (/scratch) file is writable too.
    sh::Reload("/scratch/app");
    // A /proc snapshot node is constinit but republished at runtime:
    // untrusted, and its bytes must be copied (under the snapshot lock).
    duetos::fs::g_snapshot_copies = 0;
    sh::Reload("/proc/app");
    EXPECT_EQ(duetos::fs::g_snapshot_copies, 1u);

    u32 writable = 0;
    for (const auto& s : core::g_spawns)
    {
        if (s.origin_tag == 'T' || s.origin_tag == 'S' || s.origin_tag == 'P')
        {
            ++writable;
            EXPECT_FALSE(SpawnedTrusted(s));
            EXPECT_EQ(s.caps, core::CapSetUserLaunch().bits);
            EXPECT_TRUE(s.root == duetos::fs::RamfsSandboxRoot());
            EXPECT_EQ(s.frames, u64{16384}); // SEC-008 user-launch budget
            EXPECT_FALSE(s.bytes_are_live_node);
        }
        else
        {
            EXPECT_TRUE(SpawnedTrusted(s));
            EXPECT_EQ(s.frames, duetos::mm::kFrameBudgetTrusted);
        }
    }
    EXPECT_EQ(writable, 4u);
    EXPECT_EQ(sched::g_tid_kill_calls, 0u);

    // A slot with no recorded source is skipped by reload-all, not
    // redirected to /tmp/<name>.
    std::memset(sh::g_live, 0, sizeof(sh::g_live));
    sh::g_live[0].in_use = true;
    std::memcpy(sh::g_live[0].name, "app", 4);
    const size_t before = core::g_spawns.size();
    sh::SubcmdReloadAll();
    EXPECT_EQ(core::g_spawns.size(), before);

    // A source path of 128+ chars spawns but is not recorded (it would
    // otherwise be truncated into a different path for reload-all).
    std::memset(sh::g_live, 0, sizeof(sh::g_live));
    char long_path[160];
    std::memset(long_path, 'a', sizeof(long_path));
    std::memcpy(long_path, "/bin/", 5);
    std::memcpy(long_path + 150, "/app", 5); // NUL at [154], length 154
    const size_t before_long = core::g_spawns.size();
    sh::Reload(long_path);
    EXPECT_EQ(core::g_spawns.size(), before_long + 1);
    sh::LiveSlot* long_slot = sh::FindSlot("app");
    EXPECT_TRUE(long_slot != nullptr);
    if (long_slot != nullptr)
    {
        EXPECT_EQ(long_slot->source_path[0], '\0');
        EXPECT_TRUE(long_slot->last_pid != 0);
    }
    sh::SubcmdReloadAll();
    EXPECT_EQ(core::g_spawns.size(), before_long + 1);
}
} // namespace

int main()
{
    TestTaskmanKillsSelectedProcess();
    TestTaskmanKillNeedsAdmin();
    TestLiveUpdate();
    return duetos_host_test::finish_main("w2b_kill_and_live_update");
}
