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
// SchedKillByPid (which resolves a TID) signals whichever unrelated task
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

KillResult SchedKillByPid(u64 tid, u32 = 1)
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
//   'S' dynamic ramfs (/scratch/app).
const u8 kRamfsImage[8] = {0x7F, 'E', 'L', 'F', 2, 'R', 0, 0};
const u8 kScratchImage[8] = {0x7F, 'E', 'L', 'F', 2, 'S', 0, 0};
const char kTmpImage[8] = {0x7F, 'E', 'L', 'F', 2, 'T', 0, 0};

const RamfsNode g_trusted_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};
const RamfsNode g_sandbox_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};
const RamfsNode g_bin_app{"app", RamfsNodeType::kFile, nullptr, kRamfsImage, sizeof(kRamfsImage)};
const RamfsNode g_scratch_app{"app", RamfsNodeType::kFile, nullptr, kScratchImage, sizeof(kScratchImage)};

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
    return nullptr;
}
bool RamfsIsNodeMutable(const RamfsNode* n)
{
    return n == &g_scratch_app;
}
u64 RamfsCopyFileBytes(const RamfsNode* n, u64 offset, void* dst, u64 len)
{
    if (offset >= n->file_size)
        return 0;
    const u64 avail = n->file_size - offset;
    const u64 c = len < avail ? len : avail;
    std::memcpy(dst, n->file_bytes + offset, c);
    return c;
}
bool TmpFsRead(const char* name, const char** bytes_out, u32* len_out)
{
    if (!g_tmp_planted || std::strcmp(name, "app") != 0)
        return false;
    *bytes_out = kTmpImage;
    *len_out = sizeof(kTmpImage);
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
};
std::vector<SpawnRecord> g_spawns;
u64 g_next_pid = 7;

// Every spawned process gets one task whose TID is the pid + 100, so a
// pid never equals its own task's tid. Unrelated tasks are seeded by
// the test with tid == a live process's pid.
u64 SpawnElfFile(const char*, const u8* bytes, u64 len, CapSet caps, const duetos::fs::RamfsNode* root, u64, u64)
{
    EXPECT_TRUE(len >= 6);
    g_spawns.push_back(SpawnRecord{bytes[5], caps.bits, root});
    const u64 pid = g_next_pid++;
    duetos::sched::g_tasks.push_back(duetos::sched::ModelTask{pid + 100, pid, false});
    return pid;
}
u64 SpawnPeFile(const char*, const u8*, u64, CapSet, const duetos::fs::RamfsNode*, u64, u64)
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

    u32 writable = 0;
    for (const auto& s : core::g_spawns)
    {
        if (s.origin_tag == 'T' || s.origin_tag == 'S')
        {
            ++writable;
            EXPECT_FALSE(SpawnedTrusted(s));
            EXPECT_EQ(s.caps, core::CapSetUserLaunch().bits);
            EXPECT_TRUE(s.root == duetos::fs::RamfsSandboxRoot());
        }
        else
        {
            EXPECT_TRUE(SpawnedTrusted(s));
        }
    }
    EXPECT_EQ(writable, 3u);
    EXPECT_EQ(sched::g_tid_kill_calls, 0u);

    // A slot with no recorded source is skipped by reload-all, not
    // redirected to /tmp/<name>.
    std::memset(sh::g_live, 0, sizeof(sh::g_live));
    sh::g_live[0].in_use = true;
    std::memcpy(sh::g_live[0].name, "app", 4);
    const size_t before = core::g_spawns.size();
    sh::SubcmdReloadAll();
    EXPECT_EQ(core::g_spawns.size(), before);
}
} // namespace

int main()
{
    TestTaskmanKillsSelectedProcess();
    TestLiveUpdate();
    return duetos_host_test::finish_main("w2b_kill_and_live_update");
}
