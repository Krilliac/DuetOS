// Hosted ASan/TSan test for the DuetFS node-generation policy of the
// tracked unlink / rename wrappers (kernel/fs/duetfs.cpp, compiled verbatim
// via host_kernel_function against a fake crate with hard links). A node id
// becomes reusable only when its LAST hard link goes, so only then may its
// generation move: unlinking one of two links, or renaming over one of two
// links, must leave the node -- and every fd of it through its other
// names -- untouched. fchmod by node id (DuetFsSetModeTracked) checks the
// fd's generation and stores the mode in one hold of the lock every
// retirement takes, and never touches a retired id.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "fs/duetfs/include/duetfs.h"
#include "fs/object_generation.h"
#include "mm/kheap.h"
#include "sched/sched.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

using namespace duetos;

namespace
{
// The fake crate: names -> node ids, node id -> hard-link count.
struct FakeCrate
{
    std::map<std::string, u32> names;
    std::map<u32, u32> links;
    u32 link_count_calls = 0;
    bool fail_ops = false;    // unlink / rename fail with kStatusIo, changing nothing
    std::map<u32, u32> modes; // duetfs_set_mode stores
    u32 set_mode_calls = 0;
    u32 set_mode_unlocked = 0; // set_mode calls made with no kernel mutex held
};
FakeCrate g_crate;
u32 g_mutexes_held = 0; // sched::Mutex holds, across every mutex

std::string PathOf(const u8* p, usize max)
{
    std::string s;
    for (usize i = 0; i < max && p[i] != 0; ++i)
        s.push_back(static_cast<char>(p[i]));
    return s;
}

void DropName(const std::string& name)
{
    auto it = g_crate.names.find(name);
    if (it == g_crate.names.end())
        return;
    const u32 id = it->second;
    g_crate.names.erase(it);
    if (--g_crate.links[id] == 0)
        g_crate.links.erase(id); // freed: the id is reusable
}
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::calloc(1, static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex*)
{
    ++g_mutexes_held;
}
void MutexUnlock(Mutex*)
{
    --g_mutexes_held;
}
} // namespace duetos::sched

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_lookup(const Device*, const u8* path, usize path_max, LookupResult* out)
{
    *out = LookupResult{kKindMiss, 0, 0, 0, 0};
    auto it = g_crate.names.find(PathOf(path, path_max));
    if (it != g_crate.names.end())
        *out = LookupResult{kKindFile, it->second, 0, 0, 0644};
    return kStatusOk;
}
extern "C" u32 duetfs_unlink_path(const Device*, const u8* path, usize path_max)
{
    if (g_crate.fail_ops)
        return kStatusIo;
    const std::string name = PathOf(path, path_max);
    if (g_crate.names.count(name) == 0)
        return kStatusNotFound;
    DropName(name);
    return kStatusOk;
}
extern "C" u32 duetfs_rename(const Device*, const u8* old_path, usize old_max, const u8* new_path, usize new_max)
{
    if (g_crate.fail_ops)
        return kStatusIo;
    const std::string from = PathOf(old_path, old_max);
    const std::string to = PathOf(new_path, new_max);
    auto it = g_crate.names.find(from);
    if (it == g_crate.names.end())
        return kStatusNotFound;
    const u32 id = it->second;
    auto victim = g_crate.names.find(to);
    if (victim != g_crate.names.end() && victim->second == id)
        return kStatusOk; // both names link the same node: nothing to do
    DropName(to);
    g_crate.names.erase(from);
    g_crate.names[to] = id;
    return kStatusOk;
}
extern "C" u32 duetfs_set_mode(const Device*, u32 node_id, u32 mode)
{
    ++g_crate.set_mode_calls;
    if (g_mutexes_held == 0)
        ++g_crate.set_mode_unlocked;
    if (g_crate.links.count(node_id) == 0)
        return kStatusNotFound;
    g_crate.modes[node_id] = mode;
    return kStatusOk;
}
// Only defined by the fixed crate ABI; the earlier wrappers never call it.
extern "C" [[maybe_unused]] u32 duetfs_node_link_count(const Device*, u32 node_id, u32* out_link_count)
{
    ++g_crate.link_count_calls;
    auto it = g_crate.links.find(node_id);
    *out_link_count = (it == g_crate.links.end()) ? 0u : it->second;
    return kStatusOk;
}

namespace
{
constinit ObjectGenerationMap g_node_gens{};
constinit sched::Mutex g_node_gens_lock{};
[[maybe_unused]] constinit sched::Mutex g_tracked_unlink_lock{};

#include "dfs_node_generation_key.inc"
#include "dfs_retire_node.inc"
#include "dfs_lookup_node_no_follow.inc"
#include "dfs_retire_if_last_link.inc"
#include "dfs_reserve_node_generation.inc"
#include "dfs_prepare_retire_if_last_link.inc"
} // namespace

#include "dfs_node_generation.inc"
#include "dfs_unlink_path_tracked.inc"
#include "dfs_rename_tracked.inc"
#include "dfs_set_mode_tracked.inc"

} // namespace duetos::fs::duetfs

namespace
{
using namespace duetos::fs::duetfs;

constexpr u32 kMount = 3;
const Device kDev{};

u32 Unlink(const char* path)
{
    return DuetFsUnlinkPathTracked(&kDev, kMount, reinterpret_cast<const u8*>(path), std::strlen(path) + 1);
}

u32 Rename(const char* from, const char* to)
{
    return DuetFsRenameTracked(&kDev, kMount, reinterpret_cast<const u8*>(from), std::strlen(from) + 1,
                               reinterpret_cast<const u8*>(to), std::strlen(to) + 1);
}

void Link(const char* name, u32 id)
{
    g_crate.names[name] = id;
    ++g_crate.links[id];
}

void TestUnlinkOneOfTwoLinksKeepsTheNode()
{
    g_crate = FakeCrate{};
    Link("/a", 5);
    Link("/b", 5);
    const u64 gen_at_open = DuetFsNodeGeneration(kMount, 5); // an fd opened via /b
    EXPECT_EQ(Unlink("/a"), kStatusOk);
    EXPECT_EQ(g_crate.names.count("/b"), 1u);
    // The fd opened through /b is still current: no EIO, same file.
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 5), gen_at_open);
    // Removing the last name frees the id: now (and only now) it retires.
    EXPECT_EQ(Unlink("/b"), kStatusOk);
    EXPECT_TRUE(DuetFsNodeGeneration(kMount, 5) != gen_at_open);
}

void TestRenameOverOneOfTwoLinksKeepsTheNode()
{
    g_crate = FakeCrate{};
    Link("/x", 7);
    Link("/y", 7);
    Link("/src", 8);
    const u64 victim_gen = DuetFsNodeGeneration(kMount, 7);
    const u64 src_gen = DuetFsNodeGeneration(kMount, 8);
    EXPECT_EQ(Rename("/src", "/x"), kStatusOk); // /x replaced, /y still links 7
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 7), victim_gen);
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 8), src_gen); // the moved node never changes
    // Renaming over the last link of node 7 frees it: it retires.
    Link("/src2", 9);
    EXPECT_EQ(Rename("/src2", "/y"), kStatusOk);
    EXPECT_TRUE(DuetFsNodeGeneration(kMount, 7) != victim_gen);
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 9), u64{0});
}

void TestRenameOntoAnotherLinkOfTheSameNode()
{
    g_crate = FakeCrate{};
    Link("/p", 11);
    Link("/q", 11);
    const u64 gen = DuetFsNodeGeneration(kMount, 11);
    EXPECT_EQ(Rename("/p", "/q"), kStatusOk);
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 11), gen);
}

// Cycle-3 F4: a node is retired only after the unlink / rename that frees
// it succeeded. Regression: the wrappers retired first, so a failed unlink
// still invalidated every open fd / mapping of a file that kept its name.
void TestFailedUnlinkOrRenameDoesNotRetire()
{
    g_crate = FakeCrate{};
    Link("/f", 21);
    Link("/g", 22);
    Link("/h", 23);
    const u64 gen_f = DuetFsNodeGeneration(kMount, 21);
    const u64 gen_h = DuetFsNodeGeneration(kMount, 23);
    g_crate.fail_ops = true;
    EXPECT_EQ(Unlink("/f"), kStatusIo);
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 21), gen_f);
    EXPECT_EQ(Rename("/g", "/h"), kStatusIo); // would replace /h's last link
    EXPECT_EQ(DuetFsNodeGeneration(kMount, 23), gen_h);
    g_crate.fail_ops = false;
    // Successful operations still retire the freed node.
    EXPECT_EQ(Unlink("/f"), kStatusOk);
    EXPECT_TRUE(DuetFsNodeGeneration(kMount, 21) != gen_f);
    EXPECT_EQ(Rename("/g", "/h"), kStatusOk);
    EXPECT_TRUE(DuetFsNodeGeneration(kMount, 23) != gen_h);
}

// fchmod of an fd: the store happens only while the fd's generation is
// current, under the retirement lock; a retired id is kStatusIo, untouched.
void TestSetModeTrackedChecksGenerationUnderTheLock()
{
    g_crate = FakeCrate{};
    Link("/m", 31);
    const u64 gen_at_open = DuetFsNodeGeneration(kMount, 31);
    EXPECT_EQ(DuetFsSetModeTracked(&kDev, kMount, 31, gen_at_open, 0750), kStatusOk);
    EXPECT_EQ(g_crate.modes[31], 0750u);
    EXPECT_EQ(g_crate.set_mode_calls, 1u);
    EXPECT_EQ(g_crate.set_mode_unlocked, 0u); // check and store in one hold
    EXPECT_EQ(g_mutexes_held, 0u);
    // The last name goes: the id retires, and the stale fd never reaches it,
    // even after the id is linked again (reused by another file).
    EXPECT_EQ(Unlink("/m"), kStatusOk);
    Link("/other", 31);
    EXPECT_EQ(DuetFsSetModeTracked(&kDev, kMount, 31, gen_at_open, 0700), kStatusIo);
    EXPECT_EQ(g_crate.set_mode_calls, 1u);
    EXPECT_EQ(g_crate.modes[31], 0750u);
    EXPECT_EQ(g_mutexes_held, 0u);
}

} // namespace

int main()
{
    TestUnlinkOneOfTwoLinksKeepsTheNode();
    TestRenameOverOneOfTwoLinksKeepsTheNode();
    TestRenameOntoAnotherLinkOfTheSameNode();
    TestFailedUnlinkOrRenameDoesNotRetire();
    TestSetModeTrackedChecksGenerationUnderTheLock();
    return duetos_host_test::finish_main("fs_duetfs_link_generation_wave26");
}
