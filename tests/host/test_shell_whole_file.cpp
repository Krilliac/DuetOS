// SPDX-License-Identifier: MIT
//
// Hosted ASan + UBSan test (FL-1222-shell-512): no shell command acts on part
// of a file without saying so. Before, every path FAT32 volume 0 did not know
// went through ReadFileToBuf with a 512-byte buffer, so `sha256sum
// /disk/0/BIG.TXT` printed the digest of the first 512 bytes and exited 0.
//
// The commands are the kernel's own bodies, extracted verbatim, over a fake
// mount table. Expected digests are computed outside the kernel code (Python
// hashlib / zlib over the same body).

#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/ntfs.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "core/panic.h"
#include "fs/vfs.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "shell/shell_depth.h"
#include "shell/shell_internal.h"
#include "util/crc32.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

namespace
{
enum class Where
{
    Disk0, // FAT32 through the mount table (/disk/0/..)
    Bare,  // FAT32 volume 0 by bare path
    Ext4,
    Ramfs,
    RamVol,
};

struct File
{
    std::string body;
    Where where;
    u64 fail_at = ~u64{0}; // reads at or past this offset fail
    u64 claim = 0;         // size the metadata claims (0: the body's)
    fs::RamfsNode ramfs{};
    bool is_directory = false;
};

std::vector<File*> g_files;
std::map<std::string, u32> g_paths;
std::string g_console;
u64 g_served = 0;       // file bytes the drivers handed out
u32 g_polls = 0;        // Ctrl+C checks made
u32 g_interrupt_at = 0; // the check that finds Ctrl+C (0 = never pressed)
i32 g_exit = 0;
u32 g_script_lines = 0; // lines `source` handed to the interpreter
bool g_capture_full = false;
int g_alloc_fail_after = -1; // KMalloc calls that still succeed (-1: all)
bool g_no_fat = false;
bool g_create_fails = false;
bool g_append_fails = false;
bool g_append_short = false;
u32 g_replace_calls = 0;
std::string g_created; // what the last Fat32CreateAtPath wrote
fs::ext4::Volume g_ext4{};
fs::fat32::Volume g_fat{};

void Reset()
{
    for (File* f : g_files)
        delete f;
    g_files.clear();
    g_paths.clear();
    g_console.clear();
    g_served = 0;
    g_polls = 0;
    g_interrupt_at = 0;
    g_exit = 0;
    g_script_lines = 0;
    g_capture_full = false;
    g_alloc_fail_after = -1;
    g_no_fat = false;
    g_create_fails = false;
    g_append_fails = false;
    g_append_short = false;
    g_replace_calls = 0;
    g_created.clear();
}

File& Add(const char* path, const std::string& body, Where where)
{
    File* f = new File{body, where};
    f->ramfs.type = fs::RamfsNodeType::kFile;
    f->ramfs.file_bytes = reinterpret_cast<const u8*>(f->body.data());
    f->ramfs.file_size = f->body.size();
    g_paths[path] = static_cast<u32>(g_files.size());
    g_files.push_back(f);
    return *f;
}

File* Find(const char* path)
{
    const auto it = g_paths.find(path);
    return it == g_paths.end() ? nullptr : g_files[it->second];
}

i64 Serve(const File& f, u64 offset, void* out, u64 len)
{
    if (offset >= f.fail_at)
        return -1;
    if (offset >= f.body.size())
        return 0;
    u64 take = len < f.body.size() - offset ? len : f.body.size() - offset;
    take = take < f.fail_at - offset ? take : f.fail_at - offset;
    std::memcpy(out, f.body.data() + offset, static_cast<std::size_t>(take));
    g_served += take;
    return static_cast<i64>(take);
}

// The 250000-byte body the expected digests were computed over.
std::string Big()
{
    std::string b;
    for (u32 i = 0; i < 250000u; ++i)
        b.push_back(i % 50u == 49u ? '\n' : static_cast<char>('a' + (i * 7u + i / 251u) % 26u));
    return b;
}
constexpr const char* kBigSha256 = "c87b6b3d4b858637fb28a0bbcdf68306bcb2a567059d28cab8d2b4297f206bb9";
constexpr const char* kBigCrc32 = "85ab2454";
constexpr const char* kBigFnv = "0A8BD9AA";

std::string Lines(u32 n)
{
    std::string b;
    for (u32 i = 0; i < n; ++i)
        b += "x\n";
    return b;
}
} // namespace

namespace duetos::drivers::video
{
void ConsoleWriteChar(char c)
{
    g_console.push_back(c);
}
void ConsoleWrite(const char* text)
{
    g_console += text;
}
void ConsoleWriteln(const char* text)
{
    g_console += text;
    g_console += '\n';
}
bool ConsoleCaptureFull()
{
    return g_capture_full;
}
} // namespace duetos::drivers::video

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (g_alloc_fail_after == 0)
        return nullptr;
    if (g_alloc_fail_after > 0)
        --g_alloc_fail_after;
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
// Every device here holds 1 MiB.
u32 BlockDeviceSectorSize(u32)
{
    return 512;
}
u64 BlockDeviceSectorCount(u32)
{
    return 2048;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::exfat
{
bool ExfatVolumeInfo(u32, u64, VolumeInfo*)
{
    return false;
}
} // namespace duetos::fs::exfat

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "panic: %s: %s\n", subsystem, message);
    std::abort();
}
} // namespace duetos::core

namespace duetos::fs
{
const RamfsNode* RamfsTrustedRoot()
{
    return nullptr;
}
VfsNode VfsResolve(const RamfsNode*, const char* path, u64)
{
    VfsNode n{};
    n.backend = VfsBackend::Ramfs;
    n.ramfs = nullptr;
    const auto it = g_paths.find(path);
    if (it == g_paths.end() || g_files[it->second]->where == Where::Bare)
        return n;
    File& f = *g_files[it->second];
    switch (f.where)
    {
    case Where::Disk0:
    case Where::Bare:
        n.backend = VfsBackend::Fat32;
        n.fat32_entry.first_cluster = it->second + 2u;
        n.fat32_entry.size_bytes = static_cast<u32>(f.claim != 0 ? f.claim : f.body.size());
        break;
    case Where::Ext4:
        n.backend = VfsBackend::Ext4;
        n.ext4_block_handle = 1u;
        n.ext4_inode = it->second;
        n.expected_block_generation = g_ext4.block_generation;
        break;
    case Where::Ramfs:
        n.ramfs = &f.ramfs;
        break;
    case Where::RamVol:
        n.backend = VfsBackend::RamVol;
        std::snprintf(n.ramvol_path, sizeof(n.ramvol_path), "%s", path);
        break;
    }
    return n;
}
bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Ramfs || n.ramfs != nullptr;
}
bool VfsNodeIsFile(const VfsNode& n)
{
    return n.backend != VfsBackend::Ramfs || n.ramfs->type == RamfsNodeType::kFile;
}
i64 RamVolRead(const char* path, u64 offset, void* out, u64 len)
{
    const File* f = Find(path);
    return f == nullptr ? -1 : Serve(*f, offset, out, len);
}
// The piecewise reader. g_swf_replace_after makes the file "replaced" (a new
// generation) after that many pieces.
int g_swf_replace_after = -1;
bool TmpFsReadAt(const char* name, u32 offset, char* out, u32 out_cap, u32* len_out, u64* generation)
{
    const File* f = Find((std::string("/tmp/") + name).c_str());
    if (f == nullptr)
        return false;
    u64 now = 1;
    if (g_swf_replace_after == 0)
        now = 2;
    else if (g_swf_replace_after > 0)
        --g_swf_replace_after;
    if (*generation != 0 && *generation != now)
        return false;
    *generation = now;
    const u32 size = static_cast<u32>(f->body.size());
    const u32 left = offset < size ? size - offset : 0;
    const u32 n = left < out_cap ? left : out_cap;
    if (n != 0)
        std::memcpy(out, f->body.data() + offset, n);
    *len_out = n;
    return true;
}
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    const File* f = Find((std::string("/tmp/") + name).c_str());
    if (f == nullptr)
        return false;
    const u32 cap = out_cap < kTmpFsContentMax ? out_cap : kTmpFsContentMax;
    const u32 n = f->body.size() < cap ? static_cast<u32>(f->body.size()) : cap;
    std::memcpy(out, f->body.data(), n);
    *len_out = n;
    return true;
}
namespace fat32
{
const Volume* Fat32Volume(u32 index)
{
    return index == 0u && !g_no_fat ? &g_fat : nullptr;
}
i64 Fat32CreateAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    ++g_replace_calls;
    if (g_create_fails)
        return -1;
    g_created.assign(static_cast<const char*>(buf), static_cast<size_t>(len));
    File* target = Find(path);
    if (target != nullptr)
        target->body = g_created;
    else
        Add(path, g_created, Where::Bare);
    return static_cast<i64>(len);
}
Fat32CreateStatus Fat32CreateEmptyAtPath(const Volume*, const char* path, DirEntry* out)
{
    if (out == nullptr || g_create_fails)
        return Fat32CreateStatus::Io;
    *out = DirEntry{};
    const File* existing = Find(path);
    if (existing != nullptr)
    {
        out->attributes = existing->is_directory ? 0x10 : 0x20;
        return Fat32CreateStatus::Exists;
    }
    Add(path, "", Where::Bare);
    out->attributes = 0x20;
    return Fat32CreateStatus::Created;
}
i64 Fat32AppendAtPath(const Volume*, const char* path, const void* buf, u64 len)
{
    File* target = Find(path);
    if (target == nullptr || g_append_fails || (target->is_directory && len != 0))
        return -1;
    const u64 wrote = g_append_short && len != 0 ? len - 1 : len;
    target->body.append(static_cast<const char*>(buf), static_cast<size_t>(wrote));
    return static_cast<i64>(wrote);
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_paths.find(path);
    if (it == g_paths.end() || g_files[it->second]->where != Where::Bare)
        return false;
    *out = DirEntry{};
    out->first_cluster = it->second + 2u;
    out->size_bytes = static_cast<u32>(g_files[it->second]->body.size());
    return true;
}
bool Fat32ReadFileStream(const Volume*, const DirEntry* e, ReadChunkCb cb, void* ctx)
{
    static u8 cluster[4096];
    const File& f = *g_files[e->first_cluster - 2u];
    for (u64 off = 0;;)
    {
        const i64 got = Serve(f, off, cluster, sizeof(cluster));
        if (got < 0)
            return false;
        if (got == 0 || !cb(cluster, static_cast<u64>(got), ctx))
            return true;
        off += static_cast<u64>(got);
    }
}
i64 Fat32ReadFile(const Volume*, const DirEntry* e, void* out, u64 len)
{
    return Serve(*g_files[e->first_cluster - 2u], 0, out, len);
}
} // namespace fat32
namespace duetfs
{
Device DeviceForMountHandleForGeneration(u32, u32)
{
    return Device{};
}
} // namespace duetfs
namespace exfat
{
i64 ExfatReadAtPinned(u32, u64, const DirEntry*, u64, void*, u64)
{
    return -1;
}
} // namespace exfat
namespace ext4
{
u32 g_inode = 0; // the fake InodeInfo: the inode read last
const Volume* Ext4VolumeByHandle(u32 handle)
{
    return handle == 1u ? &g_ext4 : nullptr;
}
core::Result<void> Ext4ReadInode(const Volume&, u32 inode, InodeInfo* out)
{
    g_inode = inode;
    out->size_bytes = g_files[inode]->claim != 0 ? g_files[inode]->claim : g_files[inode]->body.size();
    return {};
}
core::Result<void> Ext4ReadFile(const Volume&, const InodeInfo&, u64 offset, void* out, u64 len, u64* out_read)
{
    const i64 got = Serve(*g_files[g_inode], offset, out, len);
    if (got < 0)
        return core::Err{core::ErrorCode::IoError};
    *out_read = static_cast<u64>(got);
    return {};
}
} // namespace ext4
namespace ntfs
{
const Volume* NtfsVolumeByHandle(u32)
{
    return nullptr;
}
core::Result<void> NtfsReadByReference(const Volume&, u64, u32, u64, void*, u64, u64*, u64*)
{
    return core::Err{core::ErrorCode::IoError};
}
} // namespace ntfs
} // namespace duetos::fs

extern "C" u32 duetfs_read_file(const fs::duetfs::Device*, u32, u32, void*, usize, usize*)
{
    return fs::duetfs::kStatusIo;
}

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

u64 ShellChainKey()
{
    return 1;
}
bool ShellStopRequested()
{
    if (g_interrupt_at == 0 || ++g_polls < g_interrupt_at)
        return false;
    ConsoleWriteln("^C");
    g_exit = 130;
    return true;
}
void ShellSetExit(i32 code)
{
    g_exit = code;
}
i32 ShellLastExit()
{
    return g_exit;
}
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
void WriteU64Hex(u64 v, u32 digits)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%0*llX", static_cast<int>(digits), static_cast<unsigned long long>(v));
    g_console += buf;
}
bool ShellRequireFsReadForSinglePath(const char*, u32, char**, u32)
{
    return true;
}
bool ShellRequireFsReadForHeadTail(const char*, u32, char**)
{
    return true;
}
void ScriptExecute(char (*)[kScriptLineMax], u32 body_n, u32&)
{
    g_script_lines = body_n;
}
bool RequireAdmin(const char*)
{
    return true;
}
void MkdirParents(const duetos::fs::fat32::Volume*, const char*) {}
void ShellWriteCommandUsage(const ShellCommandInfo&) {}
bool ParseKeyEq(const char* arg, const char* key, const char** v)
{
    const size_t n = std::strlen(key);
    if (std::strncmp(arg, key, n) != 0 || arg[n] != '=')
        return false;
    *v = arg + n + 1;
    return true;
}
bool ParseU64Dec(const char* s, u64* out)
{
    char* end = nullptr;
    *out = std::strtoull(s, &end, 10);
    return end != s && *end == '\0';
}

#include "swf_script_split.inc"

// --- shell_fsio.cpp ---
#include "swf_read_file_to_buf.inc"
#include "swf_stream_fat32.inc"
#include "swf_slice_lines.inc"
#include "swf_stream_fat32_file.inc"
#include "swf_stream_file.inc"
#include "swf_report_read.inc"
#include "swf_body_dtor.inc"
#include "swf_body_append.inc"
#include "swf_body_load.inc"
#include "swf_print_bytes.inc"
#include "swf_table_dtor.inc"
#include "swf_table_build.inc"

// --- shell_filesystem.cpp ---
#include "swf_stream_node.inc"
#include "swf_line_count.inc"
#include "swf_substring.inc"
#include "swf_line_compare.inc"
#include "swf_head_ctx.inc"
#include "swf_head_cb.inc"
#include "swf_cmd_head.inc"
#include "swf_cmd_sort.inc"
#include "swf_cmd_uniq.inc"
#include "swf_grep_ctx.inc"
#include "swf_grep_flush.inc"
#include "swf_grep_cb.inc"
#include "swf_cmd_grep.inc"

// --- shell_utilities.cpp / shell_dispatch.cpp ---
#include "swf_fnv.inc"
#include "swf_checksum_cb.inc"
#include "swf_cmd_checksum.inc"
#include "swf_cmd_tac.inc"
#include "swf_cmd_source.inc"

// --- shell_wget.cpp ---
#include "swf_hex_lower.inc"
#include "swf_sha_ctx.inc"
#include "swf_sha_cb.inc"
#include "swf_cmd_sha.inc"
#include "swf_wc_ctx.inc"
#include "swf_wc_accumulate.inc"
#include "swf_wc_cb.inc"
#include "swf_cmd_wc.inc"
#include "swf_read_any.inc"
#include "swf_crc_ctx.inc"
#include "swf_crc_cb.inc"
#include "swf_cmd_crc.inc"
#include "swf_cmd_cmp.inc"
#include "swf_cmd_tail.inc"
#include "swf_nl_ctx.inc"
#include "swf_nl_number.inc"
#include "swf_nl_cb.inc"
#include "swf_cmd_nl.inc"
#include "swf_cmd_rev.inc"
#include "swf_cmd_hexdump.inc"
#include "swf_cmd_man.inc"
#include "swf_cmd_du.inc"
#include "swf_b64_alphabet.inc"
#include "swf_b64_char.inc"
#include "swf_b64_encode.inc"
#include "swf_b64_decode.inc"
#include "swf_cmd_base64.inc"
#include "swf_hex2.inc"
#include "swf_hex8.inc"
#include "swf_xxd_row.inc"
#include "swf_xxd_ctx.inc"
#include "swf_xxd_cb.inc"
#include "swf_cmd_xxd.inc"
#include "swf_contains_byte.inc"
#include "swf_index_of_byte.inc"
#include "swf_cmd_tr.inc"
#include "swf_cmd_dd.inc"
#include "swf_cmd_tee.inc"
} // namespace duetos::core::shell::internal

namespace
{
namespace sh = duetos::core::shell::internal;

void Run(void (*cmd)(u32, char**), std::vector<std::string> args)
{
    g_console.clear();
    g_exit = 0;
    g_polls = 0;
    std::vector<char*> argv;
    for (auto& a : args)
        argv.push_back(a.data());
    cmd(static_cast<u32>(argv.size()), argv.data());
}

bool Has(const std::string& needle)
{
    return g_console.find(needle) != std::string::npos;
}

void CheckDigests()
{
    for (const auto& [where, path] : std::vector<std::pair<Where, std::string>>{{Where::Disk0, "/disk/0/BIG.TXT"},
                                                                                {Where::Bare, "/BIG.TXT"},
                                                                                {Where::Ext4, "/mnt/e/BIG.TXT"},
                                                                                {Where::Ramfs, "/etc/big"},
                                                                                {Where::RamVol, "/run/big"}})
    {
        std::printf("  digests: %s\n", path.c_str());
        Reset();
        Add(path.c_str(), Big(), where);
        Run(sh::CmdSha256Sum, {"sha256sum", path});
        EXPECT_TRUE(g_console == std::string(kBigSha256) + "  " + path + "\n");
        EXPECT_EQ(g_exit, 0);
        Run(sh::CmdCrc32, {"crc32", path});
        EXPECT_TRUE(g_console == std::string(kBigCrc32) + "  250000  " + path + "\n");
        Run(sh::CmdWc, {"wc", path});
        EXPECT_TRUE(g_console == "5000 5000 250000 " + path + "\n");
        Run(sh::CmdChecksum, {"checksum", path});
        // checksum, like source and head, has never looked on FAT32 volume 0 for a bare path.
        EXPECT_TRUE(g_console == (where == Where::Bare ? "CHECKSUM: NO SUCH FILE: " + path + "\n"
                                                       : std::string("FNV1A32 ") + kBigFnv + " " + path + "\n"));
    }
}

void CheckErrors()
{
    std::printf("  read error, short chain, Ctrl+C, missing file\n");
    for (const auto& [where, path] : std::vector<std::pair<Where, std::string>>{
             {Where::Disk0, "/disk/0/BAD"}, {Where::Bare, "/BAD"}, {Where::Ext4, "/mnt/e/BAD"}})
    {
        Reset();
        Add(path.c_str(), Big(), where).fail_at = 8192;
        Add("/etc/ok", "abc", Where::Ramfs);
        for (auto cmd : {sh::CmdSha256Sum, sh::CmdCrc32, sh::CmdWc})
        {
            Run(cmd, {"x", path});
            EXPECT_TRUE(Has("I/O ERROR: " + path));
            EXPECT_EQ(g_console.find('\n'), g_console.size() - 1u); // the error and no result
            EXPECT_EQ(g_exit, 1);
        }
        // The other files of the command line are still processed.
        Run(sh::CmdSha256Sum, {"sha256sum", path, "/etc/ok"});
        EXPECT_TRUE(Has("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  /etc/ok\n"));
        EXPECT_EQ(g_exit, 1);

        g_interrupt_at = 2; // at the second piece, ahead of the failing one
        Run(sh::CmdSha256Sum, {"sha256sum", path});
        EXPECT_TRUE(g_console == "^C\n");
        EXPECT_EQ(g_exit, 130);
    }
    // A RamVol read that fails is not the end of the file.
    Reset();
    Add("/run/bad", Big(), Where::RamVol).fail_at = 1024;
    Run(sh::CmdSha256Sum, {"sha256sum", "/run/bad"});
    EXPECT_TRUE(g_console == "SHA256SUM: I/O ERROR: /run/bad\n");
    EXPECT_EQ(g_exit, 1);
    for (auto cmd : {sh::CmdSha256Sum, sh::CmdCrc32, sh::CmdWc, sh::CmdChecksum})
    {
        Run(cmd, {"x", "/disk/0/NONE"});
        EXPECT_TRUE(Has("NO SUCH FILE: /disk/0/NONE\n"));
        EXPECT_EQ(g_exit, 1);
    }
}

void CheckCmp()
{
    std::printf("  cmp\n");
    Reset();
    const std::string big = Big();
    std::string other = big;
    other[200000] ^= 1;
    Add("/disk/0/A", big, Where::Disk0);
    Add("/mnt/e/SAME", big, Where::Ext4);
    Add("/disk/0/B", other, Where::Disk0);
    Run(sh::CmdCmp, {"cmp", "/disk/0/A", "/mnt/e/SAME"});
    EXPECT_TRUE(g_console == "CMP: files match (250000 bytes)\n");
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdCmp, {"cmp", "/disk/0/A", "/disk/0/B"});
    EXPECT_TRUE(Has("differ at byte 200001"));
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdCmp, {"cmp", "-s", "/disk/0/A", "/disk/0/B"});
    EXPECT_TRUE(g_console.empty());
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdCmp, {"cmp", "-s", "/disk/0/A", "/mnt/e/SAME"});
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdCmp, {"cmp", "/disk/0/A", "/disk/0/NONE"});
    EXPECT_TRUE(Has("CMP: NO SUCH FILE: /disk/0/NONE\n"));
    EXPECT_EQ(g_exit, 2);
    Run(sh::CmdCmp, {"cmp", "/disk/0/A"});
    EXPECT_EQ(g_exit, 2);
    Add("/disk/0/HUGE", std::string(4u * 1024u * 1024u + 1u, 'h'), Where::Disk0);
    Run(sh::CmdCmp, {"cmp", "/disk/0/HUGE", "/disk/0/HUGE"});
    EXPECT_TRUE(g_console == "CMP: FILE TOO LARGE (MAX 4194304 BYTES): /disk/0/HUGE\n");
    EXPECT_EQ(g_exit, 2);
}

void CheckLoader()
{
    std::printf("  whole-file loader\n");
    Reset();
    constexpr std::size_t kMax = 256u * 1024u;
    Add("/disk/0/MAX", std::string(kMax, 'a'), Where::Disk0);
    Add("/disk/0/OVER", std::string(kMax + 1u, 'a'), Where::Disk0);
    Add("/disk/0/EMPTY", "", Where::Disk0);
    Add("/disk/0/BAD", Big(), Where::Disk0).fail_at = 8192;
    Run(sh::CmdUniq, {"uniq", "/disk/0/MAX"});
    EXPECT_TRUE(g_console == std::string(kMax, 'a') + "\n");
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdUniq, {"uniq", "/disk/0/OVER"});
    EXPECT_TRUE(g_console == "UNIQ: FILE TOO LARGE (MAX 262144 BYTES): /disk/0/OVER\n");
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdUniq, {"uniq", "/disk/0/EMPTY"});
    EXPECT_TRUE(g_console == "\n");
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdUniq, {"uniq", "/disk/0/BAD"});
    EXPECT_TRUE(g_console == "UNIQ: I/O ERROR: /disk/0/BAD\n");
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdUniq, {"uniq", "/disk/0/NONE"});
    EXPECT_TRUE(g_console == "UNIQ: NO SUCH FILE: /disk/0/NONE\n");
    g_interrupt_at = 3;
    Run(sh::CmdUniq, {"uniq", "/disk/0/MAX"});
    EXPECT_TRUE(g_console == "^C\n");
    EXPECT_EQ(g_exit, 130);
}

void CheckStreamingLines()
{
    std::printf("  head, grep\n");
    Reset();
    Add("/disk/0/LOG", "first\nsecond\n" + std::string(1u << 20, 'z') + "\nneedle at the end\n", Where::Disk0);
    Run(sh::CmdHead, {"head", "-2", "/disk/0/LOG"});
    EXPECT_TRUE(g_console == "first\nsecond\n");
    EXPECT_TRUE(g_served <= 8192u); // it stopped reading
    Add("/mnt/e/G", Big() + "needle at the end\n", Where::Ext4);
    Run(sh::CmdGrep, {"grep", "needle", "/mnt/e/G"});
    EXPECT_TRUE(g_console == "needle at the end\n");
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdGrep, {"grep", "absent", "/mnt/e/G"});
    EXPECT_TRUE(g_console.empty());
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdGrep, {"grep", "needle", "/disk/0/LOG"});
    EXPECT_TRUE(Has("GREP: LINE TOO LONG (MAX 262144 BYTES): /disk/0/LOG\n"));
    EXPECT_EQ(g_exit, 1);
}

void CheckLineLimit()
{
    std::printf("  line limit\n");
    Reset();
    Add("/disk/0/FITS", Lines(4096), Where::Disk0);
    Add("/disk/0/MANY", Lines(4097), Where::Disk0);
    for (const auto& [cmd, name] :
         std::vector<std::pair<void (*)(u32, char**), std::string>>{{sh::CmdSort, "SORT"}, {sh::CmdTac, "TAC"}})
    {
        Run(cmd, {"x", "/disk/0/FITS"});
        EXPECT_EQ(g_console.size(), 4096u * 2u + 1u);
        EXPECT_EQ(g_exit, 0);
        Run(cmd, {"x", "/disk/0/MANY"});
        EXPECT_TRUE(g_console == name + ": TOO MANY LINES (MAX 4096): /disk/0/MANY\n");
        EXPECT_EQ(g_exit, 1);
    }
    Run(sh::CmdSource, {"source", "/disk/0/FITS"});
    EXPECT_EQ(g_script_lines, 4096u);
    g_script_lines = 0;
    Run(sh::CmdSource, {"source", "/disk/0/MANY"});
    EXPECT_TRUE(g_console == "SOURCE: TOO MANY LINES (MAX 4096): /disk/0/MANY\n");
    EXPECT_EQ(g_script_lines, 0u);
    EXPECT_EQ(g_exit, 1);
    // A command line the interpreter would cut runs nothing; a long comment
    // is nothing to run.
    Add("/disk/0/WIDE", "echo ok\necho " + std::string(80, 'w') + "\n", Where::Disk0);
    Run(sh::CmdSource, {"source", "/disk/0/WIDE"});
    EXPECT_TRUE(g_console == "SOURCE: LINE 2 TOO LONG (MAX 63 CHARS): /disk/0/WIDE\n");
    EXPECT_EQ(g_script_lines, 0u);
    EXPECT_EQ(g_exit, 1);
    Add("/disk/0/CMT", "  # " + std::string(80, 'c') + "\necho ok   \r\n", Where::Disk0);
    Run(sh::CmdSource, {"source", "/disk/0/CMT"});
    EXPECT_EQ(g_script_lines, 2u);
}
} // namespace

// A pipe file is larger than 512 bytes: it is read in pieces, whole, and a file
// replaced between two pieces is an error, never a mix of two bodies.
void CheckPipeFilePieces()
{
    std::printf("  large pipe file, replaced mid-read\n");
    const std::string path = "/tmp/__pipe00__";
    Reset();
    Add(path.c_str(), Big(), Where::RamVol);
    Run(sh::CmdSha256Sum, {"sha256sum", path});
    EXPECT_TRUE(g_console == std::string(kBigSha256) + "  " + path + "\n");
    Run(sh::CmdWc, {"wc", path});
    EXPECT_TRUE(g_console == "5000 5000 250000 " + path + "\n");

    Reset();
    Add(path.c_str(), Big(), Where::RamVol);
    duetos::fs::g_swf_replace_after = 1;
    Run(sh::CmdSha256Sum, {"sha256sum", path});
    duetos::fs::g_swf_replace_after = -1;
    EXPECT_TRUE(!Has(kBigSha256));
    EXPECT_TRUE(g_exit != 0);
}

bool EndsWith(const std::string& tail)
{
    return g_console.size() >= tail.size() && g_console.compare(g_console.size() - tail.size(), tail.size(), tail) == 0;
}

// Every command that takes the whole file or streams it, on 30000 bytes.
void CheckEveryReaderPast512()
{
    std::printf("  nl tail rev hexdump tr dd tee base64 xxd man du past 512 bytes\n");
    Reset();
    std::string body;
    for (u32 i = 0; i < 3000; ++i)
        body += "abcdefgh" + std::string(1, static_cast<char>('0' + i % 10)) + "\n";
    Add("/etc/r", body, Where::Ramfs);
    Add("/etc/man/long", body, Where::Ramfs);
    Run(sh::CmdNl, {"nl", "/etc/r"});
    EXPECT_TRUE(Has(" 3000  abcdefgh9"));
    Run(sh::CmdTail, {"tail", "-2", "/etc/r"});
    EXPECT_TRUE(g_console == "abcdefgh8\nabcdefgh9\n");
    Run(sh::CmdRev, {"rev", "/etc/r"});
    EXPECT_TRUE(Has("9hgfedcba\n"));
    Run(sh::CmdHexdump, {"hexdump", "/etc/r"});
    EXPECT_TRUE(Has("\n00007520  "));
    Run(sh::CmdXxd, {"xxd", "/etc/r"});
    EXPECT_TRUE(Has("\n00007520: "));
    Run(sh::CmdTr, {"tr", "a", "A", "/etc/r"});
    EXPECT_TRUE(g_console.size() >= body.size() && EndsWith("Abcdefgh9\n"));
    Run(sh::CmdDd, {"dd", "if=/etc/r", "of=OUT"});
    EXPECT_TRUE(g_created == body);
    Run(sh::CmdTee, {"tee", "/etc/r", "OUT2"});
    EXPECT_TRUE(g_created == body);
    Run(sh::CmdBase64, {"base64", "/etc/r", "B64"});
    EXPECT_EQ(g_created.size(), static_cast<size_t>((body.size() + 2) / 3 * 4));
    Add("/etc/b64", g_created, Where::Ramfs);
    Run(sh::CmdBase64, {"base64", "-d", "/etc/b64", "BACK"});
    EXPECT_TRUE(g_created == body);
    Run(sh::CmdMan, {"man", "long"});
    EXPECT_TRUE(g_console == body);
    Run(sh::CmdDu, {"du", "/etc/r"});
    EXPECT_TRUE(g_console == "30000\t/etc/r\n");
    EXPECT_EQ(g_exit, 0);
    // xxd offsets past 4 GiB: more digits, never a wrap to 0.
    g_console.clear();
    const u8 row[1] = {0};
    sh::DumpXxdRow(0x100000010ull, row, 1);
    EXPECT_TRUE(g_console.rfind("100000010: ", 0) == 0);
}

void CheckTeeAppend()
{
    std::printf("  tee append: existing, absent, empty, replacement, write failures\n");
    Reset();
    Add("/etc/suffix", "suffix\n", Where::Ramfs);
    File& target = Add("nested/out.txt", "prefix\n", Where::Bare);
    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/out.txt"});
    EXPECT_TRUE(target.body == "prefix\nsuffix\n");
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_console == "suffix\nTEE: wrote 7 bytes to nested/out.txt\n");
    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/out.txt"});
    EXPECT_TRUE(target.body == "prefix\nsuffix\nsuffix\n");
    EXPECT_EQ(g_replace_calls, 0u);

    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/new.txt"});
    EXPECT_TRUE(Find("nested/new.txt") != nullptr);
    EXPECT_TRUE(Find("nested/new.txt")->body == "suffix\n");
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_replace_calls, 0u);

    Add("/etc/empty", "", Where::Ramfs);
    Run(sh::CmdTee, {"tee", "-a", "/etc/empty", "nested/out.txt"});
    EXPECT_TRUE(target.body == "prefix\nsuffix\nsuffix\n");
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdTee, {"tee", "-a", "/etc/empty", "nested/empty.txt"});
    EXPECT_TRUE(Find("nested/empty.txt") != nullptr);
    EXPECT_TRUE(Find("nested/empty.txt")->body.empty());
    EXPECT_EQ(g_exit, 0);

    File& directory = Add("nested/directory", "", Where::Bare);
    directory.is_directory = true;
    for (const char* input : {"/etc/empty", "/etc/suffix"})
    {
        Run(sh::CmdTee, {"tee", "-a", input, "nested/directory"});
        EXPECT_TRUE(Has("APPEND FAIL nested/directory"));
        EXPECT_EQ(g_exit, 1);
        EXPECT_TRUE(directory.body.empty());
    }

    Run(sh::CmdTee, {"tee", "/etc/suffix", "nested/out.txt"});
    EXPECT_TRUE(target.body == "suffix\n");
    EXPECT_EQ(g_exit, 0);
    EXPECT_EQ(g_replace_calls, 1u);

    g_append_fails = true;
    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/out.txt"});
    EXPECT_TRUE(target.body == "suffix\n");
    EXPECT_TRUE(Has("APPEND FAIL nested/out.txt"));
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_replace_calls, 1u);
    g_append_fails = false;
    g_append_short = true;
    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/out.txt"});
    EXPECT_TRUE(target.body == "suffix\nsuffix");
    EXPECT_TRUE(Has("APPEND FAIL nested/out.txt"));
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_replace_calls, 1u);
    g_append_short = false;
    g_create_fails = true;
    Run(sh::CmdTee, {"tee", "-a", "/etc/suffix", "nested/refused.txt"});
    EXPECT_TRUE(Find("nested/refused.txt") == nullptr);
    EXPECT_TRUE(Has("APPEND FAIL nested/refused.txt"));
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_replace_calls, 1u);
}

void CheckWriteErrors()
{
    std::printf("  base64 / dd / tee errors set the status\n");
    for (const char* bad : {"QUJDQQ=", "QQ==QUJD", "QQ= =QUJD", "QQ===", "Q", "QU=D", "!!!!"})
    {
        std::printf("    base64 -d %s\n", bad);
        Reset();
        Add("/etc/in", bad, Where::Ramfs);
        Run(sh::CmdBase64, {"base64", "-d", "/etc/in"});
        EXPECT_TRUE(Has("BASE64: malformed input"));
        EXPECT_EQ(g_exit, 1);
    }
    for (const char* blank : {"", " \r\n\t\n"})
    {
        Reset();
        Add("/etc/in", blank, Where::Ramfs);
        Run(sh::CmdBase64, {"base64", "-d", "/etc/in"});
        EXPECT_TRUE(g_console.empty());
        EXPECT_EQ(g_exit, 0);
    }
    Reset();
    Add("/etc/in", "QUJD\nQQ== \r\n", Where::Ramfs);
    Run(sh::CmdBase64, {"base64", "-d", "/etc/in"});
    EXPECT_TRUE(g_console == "ABCA\n");
    EXPECT_EQ(g_exit, 0);
    const std::vector<std::pair<void (*)(u32, char**), std::vector<std::string>>> writers = {
        {sh::CmdBase64, {"base64", "/etc/in", "OUT"}},
        {sh::CmdDd, {"dd", "if=/etc/in", "of=OUT"}},
        {sh::CmdTee, {"tee", "/etc/in", "OUT"}}};
    for (const auto& [cmd, args] : writers)
    {
        Reset();
        Add("/etc/in", "data\n", Where::Ramfs);
        g_create_fails = true;
        Run(cmd, args);
        EXPECT_TRUE(Has("CREATE FAIL"));
        EXPECT_EQ(g_exit, 1);
        g_create_fails = false;
        g_no_fat = true;
        Run(cmd, args);
        EXPECT_TRUE(Has("NO FAT32 VOLUME"));
        EXPECT_EQ(g_exit, 1);
    }
}

void CheckAllocFailures()
{
    std::printf("  no memory: body, line table, script\n");
    Reset();
    Add("/etc/s", "b\na\n", Where::Ramfs);
    g_alloc_fail_after = 0;
    Run(sh::CmdSort, {"sort", "/etc/s"});
    EXPECT_TRUE(g_console == "SORT: OUT OF MEMORY: /etc/s\n");
    EXPECT_EQ(g_exit, 1);
    g_alloc_fail_after = 1;
    Run(sh::CmdSort, {"sort", "/etc/s"});
    EXPECT_TRUE(g_console == "SORT: OUT OF MEMORY: /etc/s\n");
    EXPECT_EQ(g_exit, 1);
    g_alloc_fail_after = 2;
    Run(sh::CmdSource, {"source", "/etc/s"});
    EXPECT_TRUE(g_console == "SOURCE: OUT OF MEMORY: /etc/s\n");
    EXPECT_EQ(g_script_lines, 0u);
    EXPECT_EQ(g_exit, 1);
}

void CheckShortChain()
{
    std::printf("  FAT32 entry larger than its chain\n");
    Reset();
    Add("/disk/0/SHORT", "only this much\n", Where::Disk0).claim = 90000;
    for (auto cmd : {sh::CmdSha256Sum, sh::CmdWc, sh::CmdTail})
    {
        Run(cmd, {"x", "/disk/0/SHORT"});
        EXPECT_TRUE(Has("I/O ERROR: /disk/0/SHORT"));
        EXPECT_EQ(g_exit, 1);
    }
}

// A full capture ends grep only once a line has matched: `$?` still says
// whether the rest of the file holds one.
void CheckGrepFullCapture()
{
    std::printf("  grep into a full capture\n");
    Reset();
    Add("/disk/0/G", Big() + "needle at the end\n", Where::Disk0);
    g_capture_full = true;
    Run(sh::CmdGrep, {"grep", "needle", "/disk/0/G"});
    EXPECT_EQ(g_exit, 0);
    Run(sh::CmdGrep, {"grep", "absent", "/disk/0/G"});
    EXPECT_EQ(g_exit, 1);
}

// A foreign volume's metadata can claim any size; more than the device holds
// is refused before a byte is read.
void CheckClaimedSize()
{
    std::printf("  claimed size above the device\n");
    Reset();
    Add("/mnt/e/FITS", "abc", Where::Ext4).claim = 2048 * 512;
    Add("/mnt/e/HUGE", "abc", Where::Ext4).claim = 2048 * 512 + 1;
    Add("/mnt/e/WILD", "abc", Where::Ext4).claim = 1ull << 62;
    for (auto cmd : {sh::CmdSha256Sum, sh::CmdCrc32, sh::CmdWc, sh::CmdChecksum})
    {
        for (const char* path : {"/mnt/e/HUGE", "/mnt/e/WILD"})
        {
            g_served = 0;
            Run(cmd, {"x", path});
            EXPECT_TRUE(Has(std::string("FILE CLAIMS MORE THAN ITS DEVICE HOLDS: ") + path));
            EXPECT_EQ(g_exit, 1);
            EXPECT_EQ(g_served, 0u);
        }
    }
    Run(sh::CmdDu, {"du", "/mnt/e/WILD"});
    EXPECT_TRUE(Has("FILE CLAIMS MORE THAN ITS DEVICE HOLDS"));
    Run(sh::CmdWc, {"wc", "/mnt/e/FITS"});
    EXPECT_EQ(g_exit, 0);
}

int main()
{
    g_ext4.block_handle = 1u;
    g_ext4.block_generation = 3u;
    CheckDigests();
    CheckErrors();
    CheckCmp();
    CheckLoader();
    CheckStreamingLines();
    CheckLineLimit();
    CheckPipeFilePieces();
    CheckEveryReaderPast512();
    CheckTeeAppend();
    CheckWriteErrors();
    CheckAllocFailures();
    CheckShortChain();
    CheckGrepFullCapture();
    CheckClaimedSize();
    Reset();
    return ::duetos_host_test::finish_main("shell_whole_file");
}
