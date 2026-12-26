/*
 * Hosted test: how often the kernel asks DuetFS for a page of a directory.
 *
 * Every duetfs_readdir call checks the whole directory before it returns a
 * page, so the cost of a listing is the number of calls times the size of the
 * directory. The snapshot behind an open directory (kernel/fs/dir_snapshot.cpp),
 * the name search of a process confined to a folder (kernel/fs/mount.cpp) and
 * the shell's `ls` and `find` (kernel/shell/shell_filesystem.cpp) therefore
 * have to fetch large pages. All are lifted from the kernel source and run over
 * a fake directory that counts the calls. The drive index of the search has its
 * own test (test_drive_index_refresh.cpp).
 */

#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "fs/dir_snapshot_core.h"
#include "fs/duetfs.h"
#include "fs/duetfs_dir_page.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "host_test_helper.h"
#include "mm/kheap.h"
#include "shell/shell_internal.h"
#include "util/string.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>

namespace
{
using namespace duetos;

u32 g_entries = 0;             // entries of directory node 5
u32 g_readdir_calls = 0;       // calls made for them
u32 g_fail_alloc_at = 0;       // the n-th KMalloc from now fails (0 = none)
u64 g_largest_alloc = ~u64{0}; // the heap has no larger block than this
std::string g_console;
i32 g_exit = 0;
u32 g_stop_after = 0;   // Ctrl+C is seen at the n-th look (0 = never)
std::set<void*> g_live; // blocks not freed yet

constexpr u32 kDirNode = 5;
constexpr u32 kParentNode = 6; // holds one entry: the directory kDirNode, "sub"
constexpr u32 kMaxCalls = 32;

std::string NameOf(u32 i)
{
    char name[32];
    std::snprintf(name, sizeof(name), "entry-%05u", i);
    return name;
}
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (g_fail_alloc_at != 0 && --g_fail_alloc_at == 0)
        return nullptr;
    if (bytes > g_largest_alloc)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    g_live.insert(p);
    return p;
}
void KFree(void* p)
{
    EXPECT_EQ(g_live.erase(p), 1u);
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::fs::duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    Device d{};
    d.read = [](void*, u32, u8*) -> i32 { return 0; };
    return d;
}
extern "C" u32 duetfs_lookup(const Device*, const u8*, usize, LookupResult*)
{
    return kStatusNotFound;
}
extern "C" u32 duetfs_readdir(const Device*, u32 dir, u32 start, DirEntry* out, usize max, usize* got)
{
    *got = 0;
    if (dir == kParentNode)
    {
        if (start != 0)
            return kStatusOk;
        out[0] = DirEntry{};
        out[0].node_id = kDirNode;
        out[0].kind = kKindDir;
        out[0].name_len = 3;
        std::memcpy(out[0].name, "sub", 3);
        *got = 1;
        return kStatusOk;
    }
    ++g_readdir_calls;
    if (dir != kDirNode)
        return kStatusNotADir;
    // As the crate: at most BLOCK_SIZE / 4 entries per call.
    const usize page = (max < kBlockSize / 4u) ? max : kBlockSize / 4u;
    for (usize i = 0; i < page && start + i < g_entries; ++i)
    {
        DirEntry& e = out[i];
        std::memset(&e, 0, sizeof(e));
        const std::string name = NameOf(start + static_cast<u32>(i));
        e.node_id = 7;
        e.kind = kKindFile;
        e.size_bytes = start + static_cast<u32>(i);
        e.name_len = static_cast<u32>(name.size());
        std::memcpy(e.name, name.data(), name.size());
        ++*got;
    }
    return kStatusOk;
}
} // namespace duetos::fs::duetfs

namespace duetos::fs
{
namespace
{
using core::StrLen;
#include "dlc_snapshot_duetfs.inc"
#include "dlc_str_copy.inc"
#include "dlc_copy_bounded.inc"
#include "dlc_duetfs_lookup_from_node.inc"
} // namespace
} // namespace duetos::fs

namespace duetos::fs
{
void RamVolReaddir(const char*, RamVolEnumCb, void*) {}
namespace fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
} // namespace fat32
} // namespace duetos::fs

namespace duetos::drivers::video
{
void ConsoleWriteChar(char c)
{
    g_console += c;
}
void ConsoleWrite(const char* s)
{
    g_console += s;
}
void ConsoleWriteln(const char* s)
{
    g_console += s;
    g_console += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::core::shell::internal
{
using drivers::video::ConsoleWrite;
using drivers::video::ConsoleWriteChar;
using drivers::video::ConsoleWriteln;
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
void ShellSetExit(i32 code)
{
    g_exit = code;
}
bool ShellStopRequested()
{
    return g_stop_after != 0 && --g_stop_after == 0;
}
namespace
{
bool ListFat32Dir(const fs::fat32::Volume*, u64, u32, fs::fat32::DirEntry*, u32, u32*)
{
    return false;
}
constexpr u32 kFindMaxDepth = 8;
#include "dlc_substring_present.inc"
#include "dlc_vfs_ls_dir.inc"
#include "dlc_find_duetfs.inc"
} // namespace
} // namespace duetos::core::shell::internal

namespace
{
using namespace duetos::fs;

i64 List(u32 entries, fat32::DirEntry** out, u32* count)
{
    g_entries = entries;
    g_readdir_calls = 0;
    return DirSnapshotCollect([](u32 cap, fat32::DirEntry*& e, u32& n)
                              { return SnapshotDuetFs(0, 1, kDirNode, cap, e, n); },
                              [](fat32::DirEntry* e)
                              {
                                  if (e != nullptr)
                                      mm::KFree(e);
                              },
                              *out, *count);
}

void TestSnapshot()
{
    for (const u32 entries : {0u, 1u, 16u, 255u, 256u, 257u, 1023u, 1024u, 1025u, 4000u, 4095u, 4096u})
    {
        fat32::DirEntry* list = nullptr;
        u32 count = 0;
        EXPECT_EQ(List(entries, &list, &count), kDirSnapshotOk);
        EXPECT_EQ(count, entries);
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        for (u32 i = 0; i < count; ++i)
        {
            EXPECT_TRUE(NameOf(i) == list[i].name);
            EXPECT_EQ(list[i].size_bytes, i);
        }
        if (list != nullptr)
            mm::KFree(list);
        EXPECT_TRUE(g_live.empty());
    }
    // Too large to list: refused after a few calls, not after hundreds.
    for (const u32 entries : {4097u, 4098u, 29008u})
    {
        fat32::DirEntry* list = nullptr;
        u32 count = 0;
        EXPECT_EQ(List(entries, &list, &count), kDirSnapshotOverflow);
        EXPECT_TRUE(list == nullptr);
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        EXPECT_TRUE(g_live.empty());
    }
    // Every allocation can fail.
    for (u32 nth = 1; nth <= 4; ++nth)
    {
        fat32::DirEntry* list = nullptr;
        u32 count = 0;
        g_fail_alloc_at = nth;
        const i64 rc = List(400, &list, &count);
        EXPECT_TRUE(rc == kDirSnapshotOk || rc == kDirSnapshotFailed);
        g_fail_alloc_at = 0;
        if (list != nullptr)
            mm::KFree(list);
        EXPECT_TRUE(g_live.empty());
    }
}

void TestConfinedLookup()
{
    VfsNode root{};
    root.backend = VfsBackend::DuetFs;
    root.duetfs_node_id = kDirNode;
    root.duetfs_kind = duetfs::kKindDir;
    root.expected_block_generation = 1;
    std::strcpy(root.backend_path, "/jail");
    // 29,008 is the most entries a DuetFS directory holds.
    for (const u32 entries : {1u, 8u, 1024u, 4096u, 4097u, 29008u})
    {
        g_entries = entries;
        VfsNode out{};
        g_readdir_calls = 0;
        const std::string last = NameOf(entries - 1);
        EXPECT_TRUE(DuetFsLookupFromNode(&root, last.c_str(), 64, &out));
        EXPECT_EQ(out.duetfs_node_id, 7u);
        EXPECT_EQ(out.duetfs_size_bytes, entries - 1);
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        g_readdir_calls = 0;
        EXPECT_FALSE(DuetFsLookupFromNode(&root, "missing", 64, &out));
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        EXPECT_FALSE(DuetFsLookupFromNode(&root, (last + "/below").c_str(), 64, &out)); // a file has no children
        EXPECT_TRUE(g_live.empty());
    }
    // A file that exists is found although the heap has no block for a full
    // page: "not found" would be a wrong answer.
    g_entries = 1500;
    for (const u64 largest : {u64{81919}, u64{81920}, u64{40000}, u64{4096}})
    {
        g_largest_alloc = largest;
        VfsNode out{};
        EXPECT_TRUE(DuetFsLookupFromNode(&root, NameOf(1499).c_str(), 64, &out));
        EXPECT_EQ(out.duetfs_size_bytes, 1499u);
        EXPECT_FALSE(DuetFsLookupFromNode(&root, "missing", 64, &out));
        EXPECT_TRUE(g_live.empty());
    }
    // With no memory at all it fails, and that is all.
    g_largest_alloc = 0;
    VfsNode out{};
    EXPECT_FALSE(DuetFsLookupFromNode(&root, NameOf(2).c_str(), 64, &out));
    g_largest_alloc = ~u64{0};
    EXPECT_TRUE(g_live.empty());
}

u32 Lines()
{
    u32 n = 0;
    for (const char c : g_console)
        n += (c == '\n') ? 1u : 0u;
    return n;
}

void ResetShell(u32 entries)
{
    g_entries = entries;
    g_readdir_calls = 0;
    g_console.clear();
    g_exit = 0;
}

void TestShellLs()
{
    VfsNode dir{};
    dir.backend = VfsBackend::DuetFs;
    dir.duetfs_node_id = kDirNode;
    dir.duetfs_kind = duetfs::kKindDir;
    for (const u32 entries : {0u, 1u, 16u, 17u, 1023u, 1024u, 1025u, 29008u})
    {
        ResetShell(entries);
        core::shell::internal::VfsLsDir(dir);
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        EXPECT_EQ(g_exit, 0);
        EXPECT_EQ(Lines(), entries == 0u ? 1u : entries); // "(EMPTY DIRECTORY)"
        if (entries != 0)
            EXPECT_TRUE(g_console.find("  " + NameOf(entries - 1) + "   " + std::to_string(entries - 1) + " BYTES\n") !=
                        std::string::npos);
        EXPECT_TRUE(g_live.empty());
    }
    // Ctrl+C, a directory that cannot be read, and no memory.
    ResetShell(3000);
    g_stop_after = 2;
    core::shell::internal::VfsLsDir(dir);
    g_stop_after = 0;
    EXPECT_TRUE(Lines() < 3000u);
    EXPECT_TRUE(g_live.empty());
    ResetShell(3);
    dir.duetfs_node_id = kDirNode + 100u;
    core::shell::internal::VfsLsDir(dir);
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(Lines(), 1u);
    ResetShell(3);
    dir.duetfs_node_id = kDirNode;
    g_largest_alloc = 0;
    core::shell::internal::VfsLsDir(dir);
    g_largest_alloc = ~u64{0};
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(Lines(), 1u);
}

bool RunFind(u32 node, const char* needle)
{
    char path[192] = "/duetfs";
    const duetfs::Device dev = duetfs::DeviceForMountHandleForGeneration(0, 0);
    return core::shell::internal::FindDuetFs(dev, node, needle, path, 7, sizeof(path), 0);
}

void TestShellFind()
{
    for (const u32 entries : {0u, 1u, 8u, 9u, 1024u, 1025u, 29008u})
    {
        ResetShell(entries);
        EXPECT_TRUE(RunFind(kParentNode, "entry-"));
        EXPECT_TRUE(g_readdir_calls <= kMaxCalls);
        EXPECT_EQ(Lines(), entries);
        EXPECT_EQ(g_exit, 0);
        if (entries != 0)
            EXPECT_TRUE(g_console.find("/duetfs/sub/" + NameOf(entries - 1) + "\n") != std::string::npos);
        EXPECT_TRUE(g_live.empty());
    }
    ResetShell(3000);
    g_stop_after = 3; // in the second page of the inner directory
    EXPECT_FALSE(RunFind(kParentNode, "entry-"));
    g_stop_after = 0;
    EXPECT_TRUE(Lines() < 3000u);
    EXPECT_TRUE(g_live.empty());
    // A folder it could not search is reported, not passed over in silence.
    ResetShell(3);
    EXPECT_TRUE(RunFind(kDirNode + 100u, "entry-"));
    EXPECT_EQ(g_exit, 1);
    ResetShell(3);
    g_largest_alloc = 0;
    EXPECT_TRUE(RunFind(kDirNode, "entry-"));
    g_largest_alloc = ~u64{0};
    EXPECT_EQ(g_exit, 1);
}
} // namespace

int main()
{
    TestSnapshot();
    TestConfinedLookup();
    TestShellLs();
    TestShellFind();
    return duetos_host_test::finish_main("duetfs_listing_calls");
}
