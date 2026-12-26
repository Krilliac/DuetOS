// Fleet 2026-12-19, lane LG-shell-commands (E-B61).
//
// kernel/shell/shell_live_update.cpp SubcmdReload (+ its slot helpers)
// compiled verbatim via host_kernel_function() against recording fakes.
//
// E-B61: SubcmdReload claimed a slot (GetOrAllocSlot sets in_use) before
// the image resolved or validated, and every early return left it bound;
// eight failed reloads of distinct names filled the 8-slot table for the
// rest of the boot. It also retired (killed) the prior process before
// ElfValidate/PeValidate ran, so a bad image took the working one down.
#include "host_test_helper.h"
#include "util/types.h"

#include <cstring>
#include <set>
#include <string>
#include <vector>

#define KLOG_INFO_S(...) ((void)0)

namespace duetos::sched
{
std::vector<u64> g_killed_pids;
u64 SchedKillProcessByPid(u64 process_pid, u32 = 1)
{
    g_killed_pids.push_back(process_pid);
    return 1;
}
} // namespace duetos::sched

namespace duetos::drivers::video
{
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
void ConsoleWriteChar(char) {}
} // namespace duetos::drivers::video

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

const RamfsNode g_trusted_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};
const RamfsNode g_sandbox_root{"", RamfsNodeType::kDir, nullptr, nullptr, 0};

// tmpfs model: /tmp/<leaf> files by name. Byte [5] of an ELF image is a
// tag the validator fake reads: 'G' good, 'B' fails ElfValidate.
std::set<std::string> g_tmp_good;
std::set<std::string> g_tmp_bad_elf;
std::set<std::string> g_tmp_garbage;

const RamfsNode* RamfsTrustedRoot()
{
    return &g_trusted_root;
}
const RamfsNode* RamfsSandboxRoot()
{
    return &g_sandbox_root;
}
const RamfsNode* VfsLookup(const RamfsNode*, const char*, u64)
{
    return nullptr; // only /tmp sources in this fixture
}
bool RamfsIsEmbeddedBinFile(const RamfsNode*)
{
    return false;
}
u64 RamfsCopyFileBytes(const RamfsNode*, u64, void*, u64)
{
    return 0;
}
bool TmpFsRead(const char*, const char**, u32* len_out)
{
    *len_out = 0; // no file here is longer than the caller's scratch
    return true;
}
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    const char good[8] = {0x7F, 'E', 'L', 'F', 2, 'G', 0, 0};
    const char bad[8] = {0x7F, 'E', 'L', 'F', 2, 'B', 0, 0};
    const char junk[8] = {'j', 'u', 'n', 'k', 0, 0, 0, 0};
    const char* src = nullptr;
    if (g_tmp_good.count(name) != 0)
        src = good;
    else if (g_tmp_bad_elf.count(name) != 0)
        src = bad;
    else if (g_tmp_garbage.count(name) != 0)
        src = junk;
    if (src == nullptr || out_cap < 8)
        return false;
    std::memcpy(out, src, 8);
    *len_out = 8;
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
    BadHeader = 1,
};
ElfStatus ElfValidate(const u8* bytes, u64 len)
{
    return (len >= 6 && bytes[5] == 'B') ? ElfStatus::BadHeader : ElfStatus::Ok;
}
const char* ElfStatusName(ElfStatus)
{
    return "status";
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

u64 g_next_pid = 100;
bool g_spawn_fails = false;
u32 g_spawns = 0;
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
u64 SpawnElfFile(const char*, const u8*, u64, CapSet, const duetos::fs::RamfsNode*, u64, u64, CapSet,
                 SpawnPrepareCallback prepare, void* context)
{
    ExpectTurn(prepare, context);
    if (g_spawn_fails)
        return 0;
    ++g_spawns;
    return g_next_pid++;
}
u64 SpawnPeFile(const char*, const u8*, u64, CapSet, const duetos::fs::RamfsNode*, u64, u64, CapSet, u32, const char*,
                u64, SpawnPrepareCallback, void*, const char* = nullptr, u64* = nullptr)
{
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
[[maybe_unused]] constexpr u64 kLiveUserLaunchFrames = 16384;
struct LiveSlot
{
    bool in_use;
    char name[kLiveSlotNameMax];
    char source_path[kLiveSlotSourceMax];
    u64 last_pid;
    u64 reload_count;
};
LiveSlot g_live[kLiveSlotCount];

#include "lg_lu_copy_name.inc"
#include "lg_lu_names_equal.inc"
#include "lg_lu_basename.inc"
#include "lg_lu_find_slot.inc"
#include "lg_lu_get_or_alloc_slot.inc"
#include "lg_lu_retire_prior_pid.inc"
#include "lg_lu_resolve_image.inc"
#include "lg_lu_looks_like_elf64.inc"
#include "lg_lu_looks_like_pe.inc"
#include "lg_lu_subcmd_reload.inc"

void Reload(const char* path)
{
    char* argv[3] = {const_cast<char*>("live-update"), const_cast<char*>("reload"), const_cast<char*>(path)};
    SubcmdReload(3, argv);
}

u32 SlotsInUse()
{
    u32 n = 0;
    for (const LiveSlot& s : g_live)
        n += s.in_use ? 1u : 0u;
    return n;
}
} // namespace duetos::core::shell::internal

namespace
{
namespace sh = duetos::core::shell::internal;
namespace core = duetos::core;
namespace fs = duetos::fs;
using duetos::u32;
using duetos::u64;

void Reset()
{
    std::memset(sh::g_live, 0, sizeof(sh::g_live));
    fs::g_tmp_good.clear();
    fs::g_tmp_bad_elf.clear();
    fs::g_tmp_garbage.clear();
    duetos::sched::g_killed_pids.clear();
    core::g_spawn_fails = false;
    core::g_spawns = 0;
    core::g_next_pid = 100;
}

// Nine reloads that fail (missing path, bad ELF, unrecognised bytes,
// spawn failure) for nine distinct names, then a valid one: no slot may
// be consumed by a failure, and the valid reload must still bind.
void TestFailedReloadsClaimNoSlot()
{
    Reset();
    for (u32 i = 0; i < 9; ++i)
    {
        const std::string leaf = "fail" + std::to_string(i);
        const std::string path = "/tmp/" + leaf;
        switch (i % 4)
        {
        case 0:
            break; // missing: TmpFsReadCopy fails
        case 1:
            fs::g_tmp_bad_elf.insert(leaf);
            break;
        case 2:
            fs::g_tmp_garbage.insert(leaf);
            break;
        default:
            fs::g_tmp_good.insert(leaf);
            core::g_spawn_fails = true;
            break;
        }
        sh::Reload(path.c_str());
        core::g_spawn_fails = false;
    }
    EXPECT_EQ(sh::SlotsInUse(), 0u);
    EXPECT_EQ(core::g_spawns, 0u);

    fs::g_tmp_good.insert("app");
    sh::Reload("/tmp/app");
    EXPECT_EQ(core::g_spawns, 1u);
    sh::LiveSlot* slot = sh::FindSlot("app");
    EXPECT_TRUE(slot != nullptr);
    if (slot != nullptr)
    {
        EXPECT_EQ(slot->last_pid, u64{100});
        EXPECT_EQ(slot->reload_count, u64{1});
        EXPECT_TRUE(std::strcmp(slot->source_path, "/tmp/app") == 0);
    }
    EXPECT_EQ(sh::SlotsInUse(), 1u);
}

// A reload of an existing slot with an image that fails validation must
// leave the running generation alone (no kill, pid still recorded).
void TestInvalidImageKeepsPriorProcess()
{
    Reset();
    fs::g_tmp_good.insert("app");
    sh::Reload("/tmp/app");
    sh::LiveSlot* slot = sh::FindSlot("app");
    EXPECT_TRUE(slot != nullptr);
    if (slot == nullptr)
        return;
    EXPECT_EQ(slot->last_pid, u64{100});

    fs::g_tmp_good.erase("app");
    fs::g_tmp_bad_elf.insert("app");
    sh::Reload("/tmp/app");
    EXPECT_TRUE(duetos::sched::g_killed_pids.empty());
    EXPECT_EQ(slot->last_pid, u64{100});
    EXPECT_EQ(slot->reload_count, u64{1});

    // Unrecognised bytes: same.
    fs::g_tmp_bad_elf.erase("app");
    fs::g_tmp_garbage.insert("app");
    sh::Reload("/tmp/app");
    EXPECT_TRUE(duetos::sched::g_killed_pids.empty());
    EXPECT_EQ(slot->last_pid, u64{100});

    // A valid image retires the old pid and records the new one.
    fs::g_tmp_garbage.erase("app");
    fs::g_tmp_good.insert("app");
    sh::Reload("/tmp/app");
    EXPECT_EQ(duetos::sched::g_killed_pids.size(), size_t{1});
    if (!duetos::sched::g_killed_pids.empty())
        EXPECT_EQ(duetos::sched::g_killed_pids[0], u64{100});
    EXPECT_EQ(slot->last_pid, u64{101});
    EXPECT_EQ(slot->reload_count, u64{2});
    EXPECT_EQ(sh::SlotsInUse(), 1u);
}

// A full table still refuses a ninth name, without spawning it.
void TestFullTableRefusesNewName()
{
    Reset();
    for (u32 i = 0; i < 8; ++i)
    {
        const std::string leaf = "app" + std::to_string(i);
        fs::g_tmp_good.insert(leaf);
        sh::Reload(("/tmp/" + leaf).c_str());
    }
    EXPECT_EQ(sh::SlotsInUse(), 8u);
    EXPECT_EQ(core::g_spawns, 8u);
    fs::g_tmp_good.insert("extra");
    sh::Reload("/tmp/extra");
    EXPECT_EQ(core::g_spawns, 8u);
    EXPECT_TRUE(sh::FindSlot("extra") == nullptr);
    // An existing name still reloads when the table is full.
    sh::Reload("/tmp/app3");
    EXPECT_EQ(core::g_spawns, 9u);
}
} // namespace

int main()
{
    TestFailedReloadsClaimNoSlot();
    TestInvalidImageKeepsPriorProcess();
    TestFullTableRefusesNewName();
    return duetos_host_test::finish_main("lg_shell_live_update_rollback");
}
