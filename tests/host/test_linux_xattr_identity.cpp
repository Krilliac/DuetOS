// Extended attributes belong to a file, not to a spelling of its path.
// Compiles kernel/subsystems/linux/syscall_xattr.cpp verbatim.
//
// They lived in one 64-entry kernel table keyed by the string the program
// passed: nobody checked that the file exists, 64 made-up names used the table
// up for the whole system, two sandboxes with different roots read each
// other's values, and a new file inherited those of a deleted one.
//
// The canonicaliser, stat, the mount map and the DuetFS volumes are fakes.
// Volume 5 is /duet of the trusted process; the two jailed processes have
// volume 7 and volume 8 as their root.

#include "host_test_helper.h"

#include "fs/duetfs.h"
#include "fs/fs_watch.h"
#include "fs/vfs.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "security/canary.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <iterator>
#include <map>
#include <string>

namespace duet = duetos::fs::duetfs;
namespace li = duetos::subsystems::linux::internal;
using namespace duetos;

namespace
{
struct Node
{
    u32 kind = duet::kKindFile;
    std::string link; // symlink target, in the namespace of its owner
    std::map<std::string, std::string> xattrs;
};

struct Volume
{
    std::map<std::string, u32> names;
    std::map<u32, Node> nodes;
    bool read_only = false;
};

core::Process g_procs[3] = {};
core::Process* g_current = nullptr;
bool g_caps = true;
std::map<u32, Volume> g_volumes;
std::map<std::pair<u32, u32>, u64> g_generations;
core::Process::LinuxFd g_fd{}; // descriptor 3
u32 g_attrib_events = 0;
u32 g_block_gen = 1; // generation of the disk every volume is mounted on
int g_locked = 0;
bool g_unlink_f_on_lock = false; // another program deletes /f in between

// A new file takes the lowest free node id, as the DuetFS crate does.
u32 Add(u32 volume, const std::string& path, u32 kind = duet::kKindFile, const std::string& link = "")
{
    Volume& v = g_volumes[volume];
    u32 id = 1;
    while (v.nodes.contains(id))
        ++id;
    v.names[path] = id;
    v.nodes[id] = Node{kind, link, {}};
    return id;
}

void Unlink(u32 volume, const std::string& path)
{
    Volume& v = g_volumes[volume];
    const u32 id = v.names[path];
    v.names.erase(path);
    v.nodes.erase(id);
    ++g_generations[{volume, id}];
}

void Reset()
{
    g_volumes.clear();
    g_generations.clear();
    g_fd = {};
    g_caps = true;
    g_attrib_events = 0;
    g_block_gen = 1;
    g_current = &g_procs[0];
    for (const u32 volume : {5u, 7u, 8u})
        Add(volume, "/", duet::kKindDir);
}

// Volume and volume path of `path` for process `p`; false = not on DuetFS.
bool OnDuet(const core::Process* p, const std::string& path, u32* volume, std::string* sub)
{
    if (p == &g_procs[1] || p == &g_procs[2])
    {
        *volume = p == &g_procs[1] ? 7u : 8u;
        *sub = path;
        return true;
    }
    if (path != "/duet" && path.rfind("/duet/", 0) != 0)
        return false;
    *volume = 5;
    *sub = path == "/duet" ? "/" : path.substr(5);
    return true;
}

Node* Find(u32 volume, const std::string& sub, u32* id = nullptr)
{
    Volume& v = g_volumes[volume];
    const auto it = v.names.find(sub);
    if (it == v.names.end())
        return nullptr;
    if (id != nullptr)
        *id = it->second;
    return &v.nodes[it->second];
}

// The working directory is /duet for the trusted process and / in a jail.
std::string Canonical(const std::string& raw)
{
    std::string text = raw[0] == '/' ? raw : (g_current == &g_procs[0] ? "/duet/" : "/") + raw;
    std::string out;
    std::size_t at = 0;
    while (at < text.size())
    {
        std::size_t end = text.find('/', at);
        if (end == std::string::npos)
            end = text.size();
        const std::string part = text.substr(at, end - at);
        at = end + 1;
        if (part == "..")
            out.erase(out.empty() ? 0 : out.rfind('/'));
        else if (!part.empty() && part != ".")
            out += "/" + part;
    }
    return out.empty() ? "/" : out;
}

std::string Text(const u8* bytes, usize len)
{
    return {reinterpret_cast<const char*>(bytes), len};
}

Node* FromDevice(const duet::Device* dev, const u8* path, u32* id = nullptr)
{
    return Find(static_cast<u32>(reinterpret_cast<usize>(dev->cookie)), reinterpret_cast<const char*>(path), id);
}

u64 U(const void* p)
{
    return reinterpret_cast<u64>(p);
}

i64 Set(const char* path, const char* name, const std::string& value, u64 flags = 0)
{
    return li::DoSetxattr(U(path), U(name), U(value.data()), value.size(), flags);
}

// The value, or "errno N".
std::string Get(const char* path, const char* name)
{
    char buf[2048] = {};
    const i64 n = li::DoGetxattr(U(path), U(name), U(buf), sizeof(buf));
    return n < 0 ? "errno " + std::to_string(-n) : std::string(buf, static_cast<usize>(n));
}

constexpr i64 kNoData = -61;
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessHasCap(const Process*, Cap)
{
    return g_caps;
}
u64 RecordSandboxDenial(Cap)
{
    return 1;
}
bool LinuxFdAcquire(Process*, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    if (fd != 3 || g_fd.state == 0 || (expected_state != 0 && g_fd.state != expected_state))
        return false;
    acquired->snapshot = g_fd;
    return true;
}
void LinuxFdAcquiredRelease(LinuxFdAcquired*) {}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* p)
{
    std::free(p);
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (src == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
UserStringCopyResult CopyUserCString(char* dst, u64 cap, const void* src)
{
    UserStringCopyResult r{};
    const u64 n = std::strlen(static_cast<const char*>(src));
    r.status = n < cap ? UserStringCopyStatus::Ok : UserStringCopyStatus::NoTerminator;
    if (n < cap)
        std::memcpy(dst, src, n + 1);
    r.length = n;
    return r;
}
} // namespace duetos::mm

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
void MutexLock(Mutex*)
{
    EXPECT_EQ(g_locked++, 0);
    if (g_unlink_f_on_lock)
        Unlink(5, "/f");
    g_unlink_f_on_lock = false;
}
void MutexUnlock(Mutex*)
{
    EXPECT_EQ(--g_locked, 0);
}
} // namespace duetos::sched

namespace duetos::security
{
bool CanaryCheck(const char*, const char*)
{
    return false;
}
bool PersistenceCheck(const char*, const char*)
{
    return false;
}
} // namespace duetos::security

namespace duetos::fs
{
void FsWatchPublishOnVolume(FsWatchVolume, const char*, u32 mask)
{
    g_attrib_events += mask == FsWatchMask::kAttrib ? 1 : 0;
}
bool VfsMapPathForProcess(const core::Process* p, const char* path, u64, VfsBackendTarget* out)
{
    *out = {};
    std::string sub;
    u32 volume = 0;
    if (OnDuet(p, path, &volume, &sub))
    {
        out->backend = VfsBackend::DuetFs;
        out->handle = volume;
        out->expected_block_generation = g_block_gen;
        out->read_only = g_volumes[volume].read_only;
    }
    else
    {
        out->backend = VfsBackend::RamVol;
        sub = path;
    }
    std::strcpy(out->backend_path, sub.c_str());
    return true;
}
} // namespace duetos::fs

namespace duetos::fs::duetfs
{
Device DeviceForMountHandleForGeneration(u32 handle, u32 generation)
{
    Device dev{};
    if (generation != g_block_gen)
        return dev;
    dev.cookie = reinterpret_cast<void*>(static_cast<usize>(handle));
    dev.read = [](void*, u32, u8*) -> i32 { return 0; };
    return dev;
}
u64 DuetFsNodeGeneration(u32 handle, u32 node_id)
{
    return g_generations[{handle, node_id}];
}
extern "C"
{
    u32 duetfs_lookup(const Device* dev, const u8* path, usize, LookupResult* out)
    {
        *out = {};
        out->kind = kKindMiss;
        const Node* node = FromDevice(dev, path, &out->node_id);
        if (node == nullptr)
            return kStatusNotFound;
        out->kind = node->kind;
        return kStatusOk;
    }
    u32 duetfs_xattr_set(const Device* dev, const u8* path, usize, const u8* name, usize name_len, const u8* value,
                         usize value_len)
    {
        EXPECT_EQ(g_locked, 1);
        if (name_len > kXattrNameMax || value_len > kXattrValueMax)
            return kStatusInvalid;
        Node* node = FromDevice(dev, path);
        if (node == nullptr)
            return kStatusNotFound;
        node->xattrs[Text(name, name_len)] = Text(value, value_len);
        return kStatusOk;
    }
    u32 duetfs_xattr_get(const Device* dev, const u8* path, usize, const u8* name, usize name_len, u8* dst,
                         usize dst_max, usize* out_len)
    {
        const Node* node = FromDevice(dev, path);
        const auto it = node == nullptr ? std::map<std::string, std::string>::const_iterator{}
                                        : node->xattrs.find(Text(name, name_len));
        if (node == nullptr || it == node->xattrs.end())
            return kStatusNotFound;
        std::memcpy(dst, it->second.data(), it->second.size() < dst_max ? it->second.size() : dst_max);
        *out_len = it->second.size();
        return kStatusOk;
    }
    u32 duetfs_xattr_list(const Device* dev, const u8* path, usize, u8* dst, usize dst_max, usize* out_len)
    {
        const Node* node = FromDevice(dev, path);
        if (node == nullptr)
            return kStatusNotFound;
        std::string all;
        for (const auto& [name, value] : node->xattrs)
            all += name + '\0';
        EXPECT_TRUE(all.size() <= dst_max);
        std::memcpy(dst, all.data(), all.size());
        *out_len = all.size();
        return kStatusOk;
    }
    u32 duetfs_xattr_remove(const Device* dev, const u8* path, usize, const u8* name, usize name_len)
    {
        Node* node = FromDevice(dev, path);
        return node != nullptr && node->xattrs.erase(Text(name, name_len)) == 1 ? kStatusOk : kStatusNotFound;
    }
}
} // namespace duetos::fs::duetfs

namespace duetos::subsystems::linux::internal
{
i64 CopyAndCanonicalizeLinuxPath(core::Process* p, u64 user_path, char (&out)[256], bool follow_final_symlink)
{
    std::string path = Canonical(reinterpret_cast<const char*>(user_path));
    u32 volume = 0;
    std::string sub;
    const Node* node = OnDuet(p, path, &volume, &sub) ? Find(volume, sub) : nullptr;
    if (follow_final_symlink && node != nullptr && node->kind == duet::kKindSymlink)
        path = node->link;
    std::strcpy(out, path.c_str());
    return 0;
}
// Only what the attribute code reads: st_dev (5 = DuetFS, 3 = RamVol), st_ino.
i64 LinuxStatCanonicalPath(core::Process* p, const char* canon, bool, u8* st)
{
    std::memset(st, 0, 144);
    u32 volume = 0;
    std::string sub;
    u64 dev = 3;
    u64 ino = 1;
    if (OnDuet(p, canon, &volume, &sub))
    {
        u32 id = 0;
        if (Find(volume, sub, &id) == nullptr)
            return kENOENT;
        dev = 5;
        ino = id;
    }
    else if (std::strcmp(canon, "/tmp/file") != 0)
        return kENOENT;
    std::memcpy(st, &dev, 8);
    std::memcpy(st + 8, &ino, 8);
    return 0;
}
} // namespace duetos::subsystems::linux::internal

namespace
{
// Runs late: on the old table the 64 made-up names left no room for anyone.
void TestMissingFilesTakeNoSpace()
{
    Reset();
    Add(5, "/real");
    int refused = 0;
    for (int i = 0; i < 65; ++i)
        refused += Set(("/duet/none" + std::to_string(i)).c_str(), "user.a", "x") == -2 ? 1 : 0;
    EXPECT_EQ(refused, 65);
    EXPECT_EQ(Set("/duet/real", "user.a", "value"), 0);
    EXPECT_TRUE(Get("/duet/real", "user.a") == "value");
    EXPECT_TRUE(Get("/duet/none0", "user.a") == "errno 2");
}

void TestSandboxesDoNotShare()
{
    Reset();
    Add(7, "/config");
    Add(8, "/config");
    g_current = &g_procs[1];
    EXPECT_EQ(Set("config", "user.secret", "one"), 0);
    g_current = &g_procs[2];
    EXPECT_TRUE(Get("config", "user.secret") == "errno 61");
    EXPECT_EQ(Set("config", "user.secret", "two"), 0);
    EXPECT_TRUE(Get("config", "user.secret") == "two");
    g_current = &g_procs[1];
    EXPECT_TRUE(Get("config", "user.secret") == "one");
}

void TestOneFileManySpellings()
{
    Reset();
    Add(5, "/dir", duet::kKindDir);
    Add(5, "/dir/file");
    Add(5, "/link", duet::kKindSymlink, "/duet/dir/file");
    EXPECT_EQ(Set("/duet/dir/file", "user.a", "v"), 0);
    EXPECT_TRUE(Get("dir/file", "user.a") == "v");
    EXPECT_TRUE(Get("/duet//dir/../dir/./file", "user.a") == "v");
    EXPECT_TRUE(Get("/duet/link", "user.a") == "v");
    // The l forms name the link itself, which cannot carry user attributes.
    char buf[8];
    EXPECT_EQ(li::DoLgetxattr(U("/duet/link"), U("user.a"), U(buf), 8), kNoData);
    EXPECT_EQ(li::DoLsetxattr(U("/duet/link"), U("user.a"), U("x"), 1, 0), -1);
    EXPECT_EQ(li::DoLremovexattr(U("/duet/link"), U("user.a")), -1);
}

void TestANewFileStartsClean()
{
    Reset();
    const u32 old_id = Add(5, "/f");
    EXPECT_EQ(Set("/duet/f", "user.a", "old"), 0);
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fd.vfs_volume = 5;
    g_fd.vfs_block_gen = 1;
    g_fd.first_cluster = old_id;
    std::strcpy(g_fd.path, "/duet/f");
    char buf[8] = {};
    EXPECT_EQ(li::DoFgetxattr(3, U("user.a"), U(buf), 8), 3);
    EXPECT_EQ(li::DoFsetxattr(3, U("user.a"), U("new"), 3, 2), 0);
    EXPECT_EQ(li::DoFlistxattr(3, U(buf), 8), 7);
    EXPECT_EQ(li::DoFremovexattr(3, U("user.a")), 0);
    EXPECT_EQ(Set("/duet/f", "user.a", "old"), 0);

    Unlink(5, "/f");
    EXPECT_EQ(Add(5, "/f"), old_id); // same name, same node id, another file
    EXPECT_TRUE(Get("/duet/f", "user.a") == "errno 61");
    // The descriptor of the deleted file must not reach the new one.
    EXPECT_TRUE(li::DoFsetxattr(3, U("user.b"), U("x"), 1, 0) < 0);
    EXPECT_TRUE(Get("/duet/f", "user.b") == "errno 61");
    EXPECT_EQ(li::DoFgetxattr(4, U("user.a"), U(buf), 8), -9);
}

// The disk under the path was replaced: same block handle, same path, same node
// id and a node generation that never moved. Only the block generation differs.
void TestAReplacedDiskIsNotReached()
{
    Reset();
    const u32 id = Add(5, "/f");
    g_fd.state = 2;
    g_fd.vfs_backing = core::Process::kLinuxFdBackingDuetFs;
    g_fd.vfs_volume = 5;
    g_fd.vfs_block_gen = 1;
    g_fd.first_cluster = id;
    std::strcpy(g_fd.path, "/duet/f");

    g_block_gen = 2;
    Find(5, "/f")->xattrs["user.a"] = "other disk";
    constexpr i64 kIo = -5;
    char buf[64] = {};
    EXPECT_EQ(li::DoFgetxattr(3, U("user.a"), U(buf), sizeof(buf)), kIo);
    EXPECT_EQ(li::DoFsetxattr(3, U("user.b"), U("x"), 1, 0), kIo);
    EXPECT_EQ(li::DoFlistxattr(3, U(buf), sizeof(buf)), kIo);
    EXPECT_EQ(li::DoFremovexattr(3, U("user.a")), kIo);
    EXPECT_TRUE(Get("/duet/f", "user.a") == "other disk");
    EXPECT_TRUE(Get("/duet/f", "user.b") == "errno 61");
    // Also when the other disk has no file under that name.
    Unlink(5, "/f");
    EXPECT_EQ(li::DoFsetxattr(3, U("user.b"), U("x"), 1, 0), kIo);
}

// A name the program may not use is judged after the file is found, so that
// errno still tells "no such file or descriptor" from "no such attribute".
void TestAMissingFileIsReportedBeforeTheName()
{
    Reset();
    char buf[8] = {};
    for (const char* name : {"security.capability", "trusted.x", "system.posix_acl_access", "user.", "bogus"})
    {
        EXPECT_EQ(li::DoFgetxattr(4, U(name), U(buf), sizeof(buf)), -9);
        EXPECT_EQ(li::DoFsetxattr(4, U(name), U("x"), 1, 0), -9);
        EXPECT_EQ(li::DoFremovexattr(4, U(name)), -9);
        EXPECT_EQ(li::DoGetxattr(U("/duet/none"), U(name), U(buf), sizeof(buf)), -2);
        EXPECT_EQ(Set("/duet/none", name, "x"), -2);
        EXPECT_EQ(li::DoRemovexattr(U("/duet/none"), U(name)), -2);
    }
    // A name that cannot be copied in is still refused before the lookup.
    EXPECT_EQ(li::DoFgetxattr(4, U(""), U(buf), sizeof(buf)), -34);
    EXPECT_EQ(li::DoFgetxattr(4, 0, U(buf), sizeof(buf)), -14);
    // And the verdicts themselves stand for a file that exists.
    Add(5, "/f");
    EXPECT_TRUE(Get("/duet/f", "security.capability") == "errno 61");
    EXPECT_TRUE(Get("/duet/f", "system.posix_acl_access") == "errno 95");
    EXPECT_TRUE(Get("/duet/f", "user.") == "errno 22");
    EXPECT_EQ(Set("/duet/f", "user.", "x"), -22);
    EXPECT_EQ(li::DoRemovexattr(U("/duet/f"), U("trusted.x")), -1);
    EXPECT_EQ(li::DoRemovexattr(U("/duet/f"), U("bogus")), -95);
}

void TestFlagsSizesAndErrors()
{
    Reset();
    Add(5, "/f");
    EXPECT_EQ(Set("/duet/f", "user.a", "x", 2), kNoData); // XATTR_REPLACE
    EXPECT_EQ(Set("/duet/f", "user.a", "abc", 1), 0);     // XATTR_CREATE
    EXPECT_EQ(Set("/duet/f", "user.a", "x", 1), -17);
    EXPECT_EQ(Set("/duet/f", "user.a", "x", 4), -22);
    EXPECT_EQ(g_attrib_events, 1u);
    char buf[64] = {};
    EXPECT_EQ(li::DoGetxattr(U("/duet/f"), U("user.a"), 0, 0), 3);
    EXPECT_EQ(li::DoGetxattr(U("/duet/f"), U("user.a"), U(buf), 2), -34);
    EXPECT_EQ(Set("/duet/f", "user.big", std::string(1024, 'v')), 0);
    EXPECT_EQ(Set("/duet/f", "user.big", std::string(1025, 'v')), -28);
    EXPECT_EQ(Set("/duet/f", "user.big", std::string(65537, 'v')), -7);
    EXPECT_EQ(Set("/duet/f", "", "x"), -34);
    EXPECT_EQ(Set("/duet/f", std::string(300, 'n').c_str(), "x"), -34);

    // Names a program may not write, also not when the disk brought them.
    EXPECT_EQ(Set("/duet/f", "system.posix_acl_access", "x"), -95);
    EXPECT_EQ(Set("/duet/f", "security.capability", "x"), -1);
    EXPECT_EQ(Set("/duet/f", "trusted.x", "x"), -1);
    Find(5, "/f")->xattrs["trusted.x"] = "hidden";
    EXPECT_TRUE(Get("/duet/f", "trusted.x") == "errno 61");
    EXPECT_EQ(li::DoListxattr(U("/duet/f"), 0, 0), 16);
    EXPECT_EQ(li::DoListxattr(U("/duet/f"), U(buf), 15), -34);
    EXPECT_EQ(li::DoListxattr(U("/duet/f"), U(buf), sizeof(buf)), 16);
    EXPECT_EQ(std::memcmp(buf, "user.a\0user.big\0", 16), 0);
    EXPECT_EQ(li::DoRemovexattr(U("/duet/f"), U("user.a")), 0);
    EXPECT_EQ(li::DoRemovexattr(U("/duet/f"), U("user.a")), kNoData);

    // Deleted while the call ran: the file is missing, not the attribute.
    g_volumes[5].names["/keep"] = g_volumes[5].names["/f"];
    g_volumes[5].names.erase("/f");
    Add(5, "/f");
    g_unlink_f_on_lock = true;
    EXPECT_EQ(Set("/duet/f", "user.a", "x"), -2);
    g_volumes[5].names["/f"] = g_volumes[5].names["/keep"];

    // A file system that cannot store them says so.
    EXPECT_EQ(Set("/tmp/file", "user.a", "x"), -95);
    EXPECT_TRUE(Get("/tmp/file", "user.a") == "errno 95");
    EXPECT_EQ(li::DoListxattr(U("/tmp/file"), 0, 0), 0);
    EXPECT_EQ(li::DoRemovexattr(U("/tmp/file"), U("user.a")), -95);
    EXPECT_EQ(Set("/tmp/none", "user.a", "x"), -2);

    g_volumes[5].read_only = true;
    EXPECT_EQ(Set("/duet/f", "user.big", "x"), -30);
    EXPECT_EQ(li::DoRemovexattr(U("/duet/f"), U("user.big")), -30);
    g_caps = false;
    EXPECT_EQ(Set("/duet/f", "user.big", "x"), -13);
    EXPECT_TRUE(Get("/duet/f", "user.big") == "errno 13");
    EXPECT_EQ(li::DoListxattr(U("/duet/f"), 0, 0), -13);
}
} // namespace

int main()
{
    TestSandboxesDoNotShare();
    TestOneFileManySpellings();
    TestANewFileStartsClean();
    TestAReplacedDiskIsNotReached();
    TestAMissingFileIsReportedBeforeTheName();
    TestMissingFilesTakeNoSpace();
    TestFlagsSizesAndErrors();
    return duetos_host_test::finish_main("linux_xattr_identity");
}
