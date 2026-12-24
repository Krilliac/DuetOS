// tests/host/test_native_fs_path_syscalls.cpp
//
// The SYS_READ and SYS_STAT cases of kernel/syscall/syscall.cpp, compiled
// verbatim around a small file world.
//
//   - cve-reaudit sys-read-skips-diag-capability-for-proc-files: the four
//     /proc nodes that hold kernel log text and trap frames
//     (RamfsNodeRequiresDiagCap) are served only to a holder of kCapDiag, as
//     on the open path and the Linux paths. Ramfs bytes are read with
//     RamfsCopyFileBytes, which takes the node's lock, never through the
//     node's own pointer.
//   - cve-reaudit keyring-desc-forges-kernel-log, the native half: the path a
//     program passes is written to the log through SerialWriteUntrusted, so it
//     cannot start a log line of its own.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "syscall/syscall.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

namespace
{

core::Process g_proc{};
core::CapSet g_caps{};
std::map<std::string, fs::VfsNode> g_world;
std::string g_log;
u64 g_denials = 0;
core::Cap g_last_denied = core::kCapNone;
u64 g_ramfs_locked_copies = 0;
const fs::RamfsNode* g_diag_node = nullptr;
const void* g_fault_user_dst = nullptr;
bool g_fail_kmalloc = false;
i64 g_kmalloc_balance = 0;

// A file that loses bytes after the handler read its size.
const fs::RamfsNode* g_shrinking_node = nullptr;
u64 g_shrunk_size = 0;

fs::VfsNode RamfsVnode(const fs::RamfsNode* node)
{
    fs::VfsNode v{};
    v.backend = fs::VfsBackend::Ramfs;
    v.ramfs = node;
    return v;
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* text)
{
    g_log += text;
}
void SerialWriteHex(u64)
{
    g_log += "<hex>";
}
} // namespace duetos::arch

namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    if (kernel_dst == nullptr || user_src == nullptr || dst_cap == 0)
        return {UserStringCopyStatus::BadArgument, 0};
    const char* src = static_cast<const char*>(user_src);
    const u64 len = std::strlen(src);
    if (len >= dst_cap)
        return {UserStringCopyStatus::NoTerminator, dst_cap - 1};
    std::memcpy(kernel_dst, src, len + 1);
    return {UserStringCopyStatus::Ok, len};
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr || user_dst == g_fault_user_dst)
        return false;
    std::memcpy(user_dst, kernel_src, len);
    return true;
}
void* KMalloc(u64 bytes)
{
    if (g_fail_kmalloc)
        return nullptr;
    ++g_kmalloc_balance;
    return std::malloc(bytes);
}
void KFree(void* p)
{
    if (p != nullptr)
        --g_kmalloc_balance;
    std::free(p);
}
} // namespace duetos::mm

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
bool ProcessHasCap(const Process*, Cap cap)
{
    return CapSetHas(g_caps, cap);
}
u64 RecordSandboxDenial(Cap cap)
{
    g_last_denied = cap;
    return ++g_denials;
}
} // namespace duetos::core

namespace duetos::fs
{
VfsNode VfsResolveForProcess(const core::Process*, const char* path, u64)
{
    const auto it = g_world.find(path);
    return it == g_world.end() ? VfsNode{} : it->second;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}
bool VfsNodeIsFile(const VfsNode& n)
{
    return n.backend == VfsBackend::Ramfs && n.ramfs != nullptr && n.ramfs->type == RamfsNodeType::kFile;
}
u64 VfsNodeSize(const VfsNode& n)
{
    return VfsNodeIsFile(n) ? n.ramfs->file_size : 0;
}
bool RamfsNodeRequiresDiagCap(const RamfsNode* n)
{
    return n != nullptr && n == g_diag_node;
}
// Like the kernel's: a bounded copy at an offset, under the node's lock.
u64 RamfsCopyFileBytes(const RamfsNode* n, u64 offset, void* dst, u64 len)
{
    ++g_ramfs_locked_copies;
    if (n == nullptr || dst == nullptr || n->type != RamfsNodeType::kFile)
        return 0;
    const u64 size = n == g_shrinking_node ? g_shrunk_size : n->file_size;
    if (offset >= size)
        return 0;
    const u64 take = len < size - offset ? len : size - offset;
    std::memcpy(dst, n->file_bytes + offset, take);
    return take;
}
i64 RamVolRead(const char*, u64, void*, u64)
{
    return -1;
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    return Device{};
}
extern "C" u32 duetfs_read_file(const Device*, u32, u32, void*, usize, usize*)
{
    return 1;
}
} // namespace duetos::fs::duetfs

namespace duetos::core
{
struct PathFrame
{
    u64 rax, rdi, rsi, rdx;
};
void SysRead(PathFrame* frame)
{
#include "nfp_sys_read.inc"
}
void SysStat(PathFrame* frame)
{
#include "nfp_sys_stat.inc"
}
} // namespace duetos::core

namespace
{

constexpr u64 kFail = ~0ull;

std::vector<u8> g_plain_bytes;
std::vector<u8> g_diag_bytes;
fs::RamfsNode g_plain{};
fs::RamfsNode g_diag{};
fs::RamfsNode g_dir{};

void Reset(u64 plain_size)
{
    g_proc = core::Process{};
    g_proc.pid = 7;
    g_caps = core::CapSetEmpty();
    core::CapSetAdd(g_caps, core::kCapFsRead);
    g_log.clear();
    g_denials = 0;
    g_last_denied = core::kCapNone;
    g_ramfs_locked_copies = 0;
    g_fault_user_dst = nullptr;
    g_fail_kmalloc = false;
    g_kmalloc_balance = 0;
    g_shrinking_node = nullptr;
    g_shrunk_size = 0;

    g_plain_bytes.resize(plain_size);
    for (u64 i = 0; i < plain_size; ++i)
        g_plain_bytes[i] = static_cast<u8>(i * 131u + 7u);
    const char* dump = "[panic] rip=ffffffff80123456 rsp=ffffffff80fff000";
    g_diag_bytes.assign(dump, dump + std::strlen(dump));

    g_plain = fs::RamfsNode{"hello.txt", fs::RamfsNodeType::kFile, nullptr, g_plain_bytes.data(), plain_size};
    g_diag = fs::RamfsNode{"boottrace", fs::RamfsNodeType::kFile, nullptr, g_diag_bytes.data(), g_diag_bytes.size()};
    g_dir = fs::RamfsNode{"proc", fs::RamfsNodeType::kDir, nullptr, nullptr, 0};
    g_diag_node = &g_diag;

    g_world.clear();
    g_world["/etc/hello.txt"] = RamfsVnode(&g_plain);
    g_world["/proc/boottrace"] = RamfsVnode(&g_diag);
    g_world["/proc"] = RamfsVnode(&g_dir);
}

u64 Read(const char* path, void* buf, u64 cap)
{
    core::PathFrame frame{0x1234, reinterpret_cast<u64>(path), reinterpret_cast<u64>(buf), cap};
    core::SysRead(&frame);
    return frame.rax;
}

u64 Stat(const char* path, u64* size_out)
{
    core::PathFrame frame{0x1234, reinterpret_cast<u64>(path), reinterpret_cast<u64>(size_out), 0};
    core::SysStat(&frame);
    return frame.rax;
}

bool AllBytesAre(const std::vector<u8>& buf, u8 value)
{
    for (const u8 b : buf)
    {
        if (b != value)
            return false;
    }
    return true;
}

void TestDiagNodesNeedDiagCap()
{
    Reset(11);
    std::vector<u8> buf(64, 0xA5);

    // kCapFsRead alone: refused, counted, nothing copied.
    EXPECT_EQ(Read("/proc/boottrace", buf.data(), buf.size()), kFail);
    EXPECT_TRUE(AllBytesAre(buf, 0xA5));
    EXPECT_EQ(g_denials, 1u);
    EXPECT_TRUE(g_last_denied == core::kCapDiag);
    // Not with a one-byte or an empty buffer either: the answer must not say
    // whether the file has content.
    EXPECT_EQ(Read("/proc/boottrace", buf.data(), 1), kFail);
    EXPECT_EQ(Read("/proc/boottrace", buf.data(), 0), kFail);
    EXPECT_TRUE(AllBytesAre(buf, 0xA5));
    // Its size is withheld the same way.
    u64 size = 0x5A5A;
    EXPECT_EQ(Stat("/proc/boottrace", &size), kFail);
    EXPECT_EQ(size, 0x5A5Au);
    EXPECT_EQ(g_denials, 4u);

    // With kCapDiag the same calls return the file.
    core::CapSetAdd(g_caps, core::kCapDiag);
    EXPECT_EQ(Read("/proc/boottrace", buf.data(), buf.size()), g_diag_bytes.size());
    EXPECT_EQ(std::memcmp(buf.data(), g_diag_bytes.data(), g_diag_bytes.size()), 0);
    EXPECT_EQ(buf[g_diag_bytes.size()], 0xA5u);
    EXPECT_EQ(Stat("/proc/boottrace", &size), 0u);
    EXPECT_EQ(size, g_diag_bytes.size());
    EXPECT_EQ(g_denials, 4u);

    // kCapDiag without kCapFsRead never reaches the handler (SyscallGate), and
    // an ordinary file needs no kCapDiag.
    Reset(11);
    std::vector<u8> small(64, 0xA5);
    EXPECT_EQ(Read("/etc/hello.txt", small.data(), small.size()), 11u);
    EXPECT_EQ(std::memcmp(small.data(), g_plain_bytes.data(), 11), 0);
    EXPECT_EQ(Stat("/etc/hello.txt", &size), 0u);
    EXPECT_EQ(size, 11u);
    EXPECT_EQ(Stat("/proc", &size), 0u);
    EXPECT_EQ(size, 0u);
    EXPECT_EQ(g_denials, 0u);
}

// Sizes around the copy buffer and the caller's capacity; every ramfs byte
// goes through the locked copy.
void TestRamfsReadSizes()
{
    for (const u64 file_size : {0ull, 1ull, 11ull, 4095ull, 4096ull, 4097ull, 65535ull, 65536ull, 65537ull, 200001ull})
    {
        for (const u64 cap : {0ull, 1ull, file_size, file_size + 1, file_size > 0 ? file_size - 1 : 0ull})
        {
            Reset(file_size);
            std::vector<u8> buf(cap + 16, 0xA5);
            const u64 want = cap < file_size ? cap : file_size;
            EXPECT_EQ(Read("/etc/hello.txt", buf.data(), cap), want);
            EXPECT_EQ(std::memcmp(buf.data(), g_plain_bytes.data(), want), 0);
            for (u64 i = want; i < buf.size(); ++i)
                EXPECT_EQ(buf[i], 0xA5u); // nothing past what was asked for
            if (want != 0)
                EXPECT_TRUE(g_ramfs_locked_copies != 0);
            EXPECT_EQ(g_kmalloc_balance, 0);
        }
    }
}

void TestRamfsReadFailures()
{
    // A directory, a missing file, an over-long path.
    Reset(11);
    std::vector<u8> buf(64, 0xA5);
    EXPECT_EQ(Read("/proc", buf.data(), buf.size()), kFail);
    EXPECT_EQ(Read("/nope", buf.data(), buf.size()), kFail);
    const std::string too_long(core::kSyscallPathMax, 'a');
    EXPECT_EQ(Read(too_long.c_str(), buf.data(), buf.size()), kFail);
    EXPECT_TRUE(AllBytesAre(buf, 0xA5));

    // The caller's buffer faults; no memory for the kernel copy.
    g_fault_user_dst = buf.data();
    EXPECT_EQ(Read("/etc/hello.txt", buf.data(), buf.size()), kFail);
    g_fault_user_dst = nullptr;
    EXPECT_EQ(g_kmalloc_balance, 0);
    g_fail_kmalloc = true;
    EXPECT_EQ(Read("/etc/hello.txt", buf.data(), buf.size()), kFail);
    EXPECT_TRUE(AllBytesAre(buf, 0xA5));
    g_fail_kmalloc = false;

    // The file shrinks after its size was read: a short read of what is
    // there, never bytes from past its new end.
    Reset(100000);
    std::vector<u8> big(100000, 0xA5);
    g_shrinking_node = &g_plain;
    g_shrunk_size = 70000;
    EXPECT_EQ(Read("/etc/hello.txt", big.data(), big.size()), 70000u);
    EXPECT_EQ(std::memcmp(big.data(), g_plain_bytes.data(), 70000), 0);
    EXPECT_EQ(big[70000], 0xA5u);
    g_shrunk_size = 0;
    std::fill(big.begin(), big.end(), static_cast<u8>(0xA5));
    EXPECT_EQ(Read("/etc/hello.txt", big.data(), big.size()), 0u);
    EXPECT_TRUE(AllBytesAre(big, 0xA5));
    EXPECT_EQ(g_kmalloc_balance, 0);
}

// The path comes from the program. In the log it stays inside its quotes and
// on its line.
void TestPathCannotForgeLogLines()
{
    Reset(11);
    std::vector<u8> buf(64, 0xA5);
    u64 size = 0;
    const char* forged = "/nope\"\n[E] kernel: forged\x1b[2J";
    g_world[forged] = RamfsVnode(&g_plain); // a hit ...
    const char* forged_miss = "/gone\"\n[E] kernel: forged\x1b[2J";
    const char* forged_dir = "/dir\n[E] kernel: forged";
    g_world[forged_dir] = RamfsVnode(&g_dir);

    EXPECT_EQ(Read(forged, buf.data(), buf.size()), 11u);        // read ok
    EXPECT_EQ(Read(forged_miss, buf.data(), buf.size()), kFail); // read miss
    EXPECT_EQ(Read(forged_dir, buf.data(), buf.size()), kFail);  // read not-file
    EXPECT_EQ(Stat(forged, &size), 0u);                          // stat ok
    EXPECT_EQ(Stat(forged_miss, &size), kFail);                  // stat miss

    EXPECT_TRUE(g_log.find("forged") != std::string::npos); // the lines were written
    EXPECT_TRUE(g_log.find("\n[E]") == std::string::npos);
    EXPECT_TRUE(g_log.find('\x1b') == std::string::npos);
    EXPECT_TRUE(g_log.find("nope\"") == std::string::npos);
    // Five calls, five lines.
    u64 lines = 0;
    for (const char c : g_log)
        lines += c == '\n';
    EXPECT_EQ(lines, 5u);
}

} // namespace

int main()
{
    TestDiagNodesNeedDiagCap();
    TestRamfsReadSizes();
    TestRamfsReadFailures();
    TestPathCannotForgeLogLines();
    return duetos_host_test::finish_main("native_fs_path_syscalls");
}
