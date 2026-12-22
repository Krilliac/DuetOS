// Hosted ASan + UBSan test, lane b1-exfat-duetfs (review): DuetFS keeps the
// mount state of a volume between calls, so code that lays another filesystem
// or a partition table over a block device must tell it to forget.
//
//   1. The shell's `mkfs <handle> ERASE` (CmdMkfs, extracted verbatim from
//      kernel/shell/shell_storage.cpp) forgets after the format wrote, whether
//      the format succeeded or not, and not when it refused to start.
//   2. InstallWithArtifacts does so after the GPT write and after each FAT32
//      format, before the first return that follows (a source-shape scan: the
//      function needs the whole GPT / auth / scheduler stack).
//
// What forgetting does is tested in kernel/fs/duetfs/src/mount_cache_tests.rs.

#include "host_test_helper.h"

#include "util/types.h"

#include <fstream>
#include <iterator>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must be defined by tests/host/CMakeLists.txt"
#endif

namespace
{
std::string g_events;
bool g_format_ok = true;
} // namespace

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 4;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle != 1;
}
const char* BlockDeviceName(u32)
{
    return "disk";
}
u64 BlockDeviceSectorCount(u32)
{
    return 200000;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::fat32
{
bool Fat32Format(u32, u64)
{
    g_events += "format ";
    return g_format_ok;
}
bool Fat32Probe(u32, u32* out_index)
{
    g_events += "probe ";
    *out_index = 0;
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_forget_mounts()
{
    g_events += "forget ";
    return 0;
}
} // namespace duetos::fs::duetfs

namespace duetos::core::shell::internal
{
bool RequireAdmin(const char*)
{
    return true;
}
void ConsoleWrite(const char*) {}
void ConsoleWriteln(const char*) {}
void WriteHexCol(u64, u32) {}
bool ParseU64Str(const char* s, u64* out)
{
    *out = static_cast<u64>(s[0] - '0');
    return true;
}
#include "b1_cmd_mkfs.inc"
} // namespace duetos::core::shell::internal

namespace
{
std::string Mkfs(const char* handle, const char* token, bool format_ok)
{
    std::string name = "mkfs";
    std::string arg1 = handle;
    std::string arg2 = token;
    char* argv[] = {name.data(), arg1.data(), arg2.data()};
    g_events.clear();
    g_format_ok = format_ok;
    duetos::core::shell::internal::CmdMkfs(3, argv);
    return g_events;
}

// Every `call` in `body` is followed by the forget call before the next return.
void ExpectForgetAfterEach(const std::string& body, const std::string& call, unsigned want)
{
    unsigned found = 0;
    for (std::size_t at = body.find(call); at != std::string::npos; at = body.find(call, at + 1))
    {
        ++found;
        const std::size_t forget = body.find("duetfs_forget_mounts()", at);
        const std::size_t leaves = body.find("return Status::", at);
        EXPECT_TRUE(forget != std::string::npos && forget < leaves);
    }
    EXPECT_EQ(found, want);
}
} // namespace

int main()
{
    EXPECT_TRUE(Mkfs("2", "ERASE", true) == "format forget probe ");
    // A failed format may have replaced the superblock already.
    EXPECT_TRUE(Mkfs("2", "ERASE", false) == "format forget ");
    // Nothing written: nothing to forget.
    EXPECT_TRUE(Mkfs("2", "erase", true).empty());
    EXPECT_TRUE(Mkfs("1", "ERASE", true).empty());

    std::ifstream file(DUETOS_SOURCE_DIR "/kernel/fs/installer.cpp", std::ios::binary);
    const std::string source((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    const std::size_t start = source.find("\nStatus InstallWithArtifacts(");
    EXPECT_TRUE(start != std::string::npos);
    if (start != std::string::npos)
    {
        const std::string body = source.substr(start, source.find("\n}", start) - start);
        ExpectForgetAfterEach(body, "gpt::GptInitDiskForGeneration(", 1);
        ExpectForgetAfterEach(body, "fat32::Fat32FormatForGeneration(", 2);
    }
    return duetos_host_test::finish_main("duetfs_foreign_format");
}
