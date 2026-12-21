// Hosted concurrency + validation test for gm:s25:01 against verbatim
// ConsiderVisibleMount and VfsMountResolveVisibleCopy extracted from
// kernel/fs/vfs.cpp.
//
// Proves under ASan+UBSan and TSan:
//   1. Under concurrent VfsUmount / remount churn on the same mount slot
//      (synchronized by g_mount_table_lock, mirroring mount.cpp:416-480),
//      VfsMountResolveVisibleCopy always returns a coherent value snapshot
//      (never zeroed, never mixed backend/read_only/block_handle/mount_seq).
//   2. ConsiderVisibleMount skips entries with !in_use or malformed mount_point
//      without leading '/'.
//   3. Sandbox root visibility skips hidden mounts cleanly.

#include "host_test_helper.h"

#include "fs/mount.h"
#include "fs/vfs.h"

#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>

namespace duetos::fs
{

namespace
{

RamfsNode g_trusted_root{};
RamfsNode g_sandbox_root{};
std::mutex g_mount_table_lock;
MountEntry g_mounts[kMaxMounts]{};

u32 CStrLen(const char* s)
{
    u32 n = 0;
    while (s != nullptr && s[n] != '\0')
        ++n;
    return n;
}

bool CStrLenBounded(const char* s, u64 max_len, u32* out_len)
{
    if (s == nullptr || out_len == nullptr || max_len == 0)
        return false;
    u64 n = 0;
    while (n < max_len && s[n] != '\0')
        ++n;
    if (n == max_len)
        return false;
    *out_len = static_cast<u32>(n);
    return true;
}

bool MountPrefixMatch(const char* path, u32 path_len, const char* mount_point, u32 mount_len)
{
    if (mount_len == 0 || path_len < mount_len)
        return false;
    if (std::memcmp(path, mount_point, mount_len) != 0)
        return false;
    if (mount_len == 1 && mount_point[0] == '/')
        return true;
    return path_len == mount_len || path[mount_len] == '/';
}

struct VisibleMountResolveState
{
    const RamfsNode* root;
    const char* path;
    u32 path_len;
    MountEntry best_copy;
    MountId best_id;
    bool has_best;
    u32 best_len;
};

} // namespace

bool VfsMountVisibleFromRoot(const RamfsNode* root, const char* mount_point)
{
    if (root == nullptr || mount_point == nullptr || mount_point[0] != '/')
        return false;
    return root == &g_trusted_root;
}

void VfsMountEnumerate(VfsMountEnumCb cb, void* cookie)
{
    if (cb == nullptr)
        return;
    MountEntry snap[kMaxMounts]{};
    MountId ids[kMaxMounts]{};
    u32 count = 0;
    {
        std::lock_guard<std::mutex> guard(g_mount_table_lock);
        for (u32 i = 0; i < kMaxMounts; ++i)
        {
            if (g_mounts[i].in_use)
            {
                snap[count] = g_mounts[i];
                ids[count] = i;
                ++count;
            }
        }
    }
    for (u32 k = 0; k < count; ++k)
    {
        if (!cb(snap[k], ids[k], cookie))
            break;
    }
}

namespace
{
#include "w8_vfs_consider_visible_mount.inc"
} // namespace

#include "w8_vfs_resolve_visible_copy.inc"

} // namespace duetos::fs

namespace
{

using namespace duetos;
using namespace duetos::fs;

MountEntry MakeEntry(const char* mp, FsType type, u32 handle, u32 seq, bool ro, u32 blk_gen, u64 inc, bool in_use)
{
    MountEntry e{};
    std::strncpy(e.mount_point, mp, sizeof(e.mount_point) - 1u);
    e.fs_type = type;
    e.block_handle = handle;
    e.mount_seq = seq;
    e.in_use = in_use;
    e.read_only = ro;
    e.expected_block_generation = blk_gen;
    e.expected_mount_incarnation = inc;
    return e;
}

void TestConsiderVisibleMountRejectsInactiveOrMalformed()
{
    VisibleMountResolveState st{};
    st.root = &g_trusted_root;
    st.path = "/disk/0/file.txt";
    st.path_len = static_cast<u32>(std::strlen(st.path));
    st.best_id = kInvalidMountId;

    // Inactive entry must be ignored even if mount_point matches.
    const MountEntry inactive = MakeEntry("/disk/0", FsType::Fat32, 7u, 1u, true, 1u, 1u, /*in_use=*/false);
    EXPECT_TRUE(ConsiderVisibleMount(inactive, 0u, &st));
    EXPECT_FALSE(st.has_best);

    // Malformed entry without leading '/' must be ignored.
    const MountEntry bad_mp = MakeEntry("disk/0", FsType::Fat32, 7u, 2u, true, 1u, 1u, /*in_use=*/true);
    EXPECT_TRUE(ConsiderVisibleMount(bad_mp, 1u, &st));
    EXPECT_FALSE(st.has_best);

    // Valid active entry matches and copies by value.
    const MountEntry good = MakeEntry("/disk/0", FsType::Fat32, 7u, 3u, true, 9u, 42u, /*in_use=*/true);
    EXPECT_TRUE(ConsiderVisibleMount(good, 2u, &st));
    EXPECT_TRUE(st.has_best);
    EXPECT_EQ(st.best_id, 2u);
    EXPECT_EQ(st.best_copy.block_handle, 7u);
    EXPECT_TRUE(st.best_copy.read_only);
    EXPECT_EQ(st.best_copy.expected_block_generation, 9u);
}

void TestConcurrentMountUmountSnapshotNeverTorn()
{
    {
        std::lock_guard<std::mutex> guard(g_mount_table_lock);
        for (u32 i = 0; i < kMaxMounts; ++i)
            g_mounts[i] = MountEntry{};
        g_mounts[0] = MakeEntry("/disk/0", FsType::Fat32, 0x1111u, 1u, /*ro=*/true, 10u, 100u, true);
    }

    std::atomic<u32> readers_ready{0u};
    std::atomic<bool> go{false};
    std::atomic<bool> stop{false};
    std::atomic<u64> hits[2]{0u, 0u};
    std::atomic<u64> misses{0u};
    std::atomic<u64> torn{0u};

    auto reader_fn = [&](u32 slot)
    {
        readers_ready.fetch_add(1u, std::memory_order_release);
        while (!go.load(std::memory_order_acquire))
            std::this_thread::yield();

        while (!stop.load(std::memory_order_acquire))
        {
            MountEntry me{};
            const char* sub = nullptr;
            if (!VfsMountResolveVisibleCopy(&g_trusted_root, "/disk/0/sub/file.txt", 64u, &me, &sub))
            {
                misses.fetch_add(1u, std::memory_order_relaxed);
                continue;
            }
            hits[slot].fetch_add(1u, std::memory_order_release);
            const bool is_a = (me.fs_type == FsType::Fat32 && me.block_handle == 0x1111u && me.read_only &&
                               me.expected_block_generation == 10u && me.expected_mount_incarnation == 100u &&
                               (me.mount_seq & 1u) == 1u);
            const bool is_b = (me.fs_type == FsType::DuetFs && me.block_handle == 0x2222u && !me.read_only &&
                               me.expected_block_generation == 20u && me.expected_mount_incarnation == 0u &&
                               (me.mount_seq & 1u) == 0u);
            const bool sub_ok = (sub != nullptr && std::strcmp(sub, "/sub/file.txt") == 0);
            if ((!is_a && !is_b) || !me.in_use || !sub_ok)
                torn.fetch_add(1u, std::memory_order_relaxed);

            // Sandbox root must never see the global mount.
            MountEntry hidden{};
            const char* hsub = nullptr;
            if (VfsMountResolveVisibleCopy(&g_sandbox_root, "/disk/0/sub/file.txt", 64u, &hidden, &hsub))
                torn.fetch_add(1u, std::memory_order_relaxed);
        }
    };

    std::thread r0(reader_fn, 0u);
    std::thread r1(reader_fn, 1u);
    while (readers_ready.load(std::memory_order_acquire) < 2u)
        std::this_thread::yield();
    go.store(true, std::memory_order_release);

    for (u32 iter = 1u; iter <= 8000u; ++iter)
    {
        {
            std::lock_guard<std::mutex> guard(g_mount_table_lock);
            g_mounts[0] = MountEntry{};
        }
        if ((iter & 0xFFu) == 0u)
            std::this_thread::yield();
        {
            std::lock_guard<std::mutex> guard(g_mount_table_lock);
            if ((iter & 1u) != 0u)
            {
                g_mounts[0] =
                    MakeEntry("/disk/0", FsType::Fat32, 0x1111u, iter * 2u + 1u, /*ro=*/true, 10u, 100u, true);
            }
            else
            {
                g_mounts[0] = MakeEntry("/disk/0", FsType::DuetFs, 0x2222u, iter * 2u, /*ro=*/false, 20u, 0u, true);
            }
        }
    }

    while (hits[0].load(std::memory_order_acquire) == 0u || hits[1].load(std::memory_order_acquire) == 0u)
        std::this_thread::yield();

    stop.store(true, std::memory_order_release);
    r0.join();
    r1.join();

    EXPECT_EQ(torn.load(), 0u);
    EXPECT_TRUE(hits[0].load() > 0u);
    EXPECT_TRUE(hits[1].load() > 0u);
}

} // namespace

int main()
{
    TestConsiderVisibleMountRejectsInactiveOrMalformed();
    TestConcurrentMountUmountSnapshotNeverTorn();
    return ::duetos_host_test::finish_main("w8_vfs_mount_snapshot");
}
