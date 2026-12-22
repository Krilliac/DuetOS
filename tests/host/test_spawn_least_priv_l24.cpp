// tests/host/test_spawn_least_priv_l24.cpp
//
// Regression test for Deep Pass db:s66:00: SYS_PROCESS_SPAWN[_EX] with
// kProcessSpawnFlagLeastPriv (used by userland/shell/shell.c for every
// external command) must restrict capabilities and grant ceiling to
// CapSetUserLaunch() (withholding kCapFsWrite, kCapDebug, kCapDiag, kCapNet,
// etc.) and bind the child's namespace root to fs::RamfsSandboxRoot().
//
// Verbatim helpers are extracted from kernel/subsystems/win32/spawn_syscall.cpp
// via host_kernel_function.

#include "host_test_helper.h"

#include "fs/ramfs.h"
#include "proc/process.h"
#include "subsystems/win32/spawn_syscall.h"

#include <fstream>
#include <sstream>
#include <string>

namespace duetos::fs
{

namespace
{

RamfsNode g_fake_trusted_root{};
RamfsNode g_fake_sandbox_root{};

} // namespace

const RamfsNode* RamfsTrustedRoot()
{
    return &g_fake_trusted_root;
}

const RamfsNode* RamfsSandboxRoot()
{
    return &g_fake_sandbox_root;
}

} // namespace duetos::fs

namespace duetos::subsystems::win32
{

namespace
{

// Models pre-fix cc8265ff7 behavior (passing caller->root unchanged) when
// SelectLeastPrivilegeChildRoot does not exist in spawn_syscall.cpp yet.
// A non-template definition emitted by `host_kernel_function_optional` wins
// overload resolution whenever present.
template <typename FlagsT>
inline const fs::RamfsNode* SelectLeastPrivilegeChildRoot(FlagsT, const fs::RamfsNode* caller_root)
{
    return caller_root;
}

#include "l24_apply_least_priv.inc"
#include "l24_select_child_root.inc"

} // namespace

} // namespace duetos::subsystems::win32

namespace duetos::fs::routing
{

namespace
{

#include "l24_file_write_cap_kind.inc"

} // namespace

} // namespace duetos::fs::routing

namespace
{

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream in(full, std::ios::binary);
    EXPECT_TRUE(in.is_open());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void TestLeastPrivCapsMatchCapSetUserLaunch()
{
    using namespace duetos::core;
    using namespace duetos::subsystems::win32;

    CapSet caps = CapSetTrusted();
    CapSet ceiling = CapSetTrusted();
    ApplyLeastPrivilegeIfRequested(kProcessSpawnFlagLeastPriv, &caps, &ceiling);

    EXPECT_EQ(caps.bits, CapSetUserLaunch().bits);
    EXPECT_EQ(ceiling.bits, CapSetUserLaunch().bits);
    EXPECT_FALSE(CapSetHas(caps, kCapFsWrite));
    EXPECT_FALSE(CapSetHas(ceiling, kCapFsWrite));
    EXPECT_FALSE(CapSetHas(caps, kCapDebug));
    EXPECT_FALSE(CapSetHas(caps, kCapDiag));
    EXPECT_FALSE(CapSetHas(caps, kCapNet));
    EXPECT_FALSE(CapSetHas(caps, kCapServiceControl));
    EXPECT_TRUE(CapSetHas(caps, kCapSerialConsole));
    EXPECT_TRUE(CapSetHas(caps, kCapFsRead));
    EXPECT_TRUE(CapSetHas(caps, kCapSpawnThread));

    // Intersecting with a narrower caller never grants caps the caller lacked.
    CapSet narrow = CapSetEmpty();
    CapSetAdd(narrow, kCapSerialConsole);
    CapSet narrow_ceiling = narrow;
    ApplyLeastPrivilegeIfRequested(kProcessSpawnFlagLeastPriv, &narrow, &narrow_ceiling);
    EXPECT_EQ(narrow.bits, 1ULL << static_cast<duetos::u32>(kCapSerialConsole));
    EXPECT_FALSE(CapSetHas(narrow, kCapFsRead));
    EXPECT_FALSE(CapSetHas(narrow, kCapFsWrite));

    // Without the least-priv flag, caller caps and ceiling are preserved.
    CapSet full = CapSetTrusted();
    CapSet full_ceiling = CapSetTrusted();
    ApplyLeastPrivilegeIfRequested(kProcessSpawnFlagHasCmdline, &full, &full_ceiling);
    EXPECT_EQ(full.bits, CapSetTrusted().bits);
    EXPECT_EQ(full_ceiling.bits, CapSetTrusted().bits);
}

void TestLeastPrivRootIsSandboxed()
{
    using namespace duetos::fs;
    using namespace duetos::subsystems::win32;

    const RamfsNode* trusted = RamfsTrustedRoot();
    const RamfsNode* sandbox = RamfsSandboxRoot();
    EXPECT_NE(trusted, sandbox);

    EXPECT_EQ(SelectLeastPrivilegeChildRoot(kProcessSpawnFlagLeastPriv, trusted), sandbox);
    EXPECT_EQ(SelectLeastPrivilegeChildRoot(kProcessSpawnFlagLeastPriv | kProcessSpawnFlagLinuxAbi, trusted), sandbox);
    EXPECT_EQ(SelectLeastPrivilegeChildRoot(0ULL, trusted), trusted);
    EXPECT_EQ(SelectLeastPrivilegeChildRoot(kProcessSpawnFlagHasCmdline, trusted), trusted);
}

void TestSpawnSyscallWiresChildRoot()
{
    const std::string src = ReadRepoFile("kernel/subsystems/win32/spawn_syscall.cpp");
    EXPECT_TRUE(src.find("SelectLeastPrivilegeChildRoot(flags, caller->root)") != std::string::npos);
    // Neither SpawnPeFromFat32 nor SpawnDetectedExecutable should receive raw caller->root.
    EXPECT_TRUE(src.find("SpawnPeFromFat32(name, origin_vol, origin_rest, child_caps, caller->root") ==
                std::string::npos);
    EXPECT_TRUE(src.find("SpawnDetectedExecutable(name, path, bytes, file_len, fmt, flags, child_caps, child_ceiling, "
                         "caller->root") == std::string::npos);
}

void TestSysFileWriteDynamicCapPolicy()
{
    using Kind = duetos::core::Process::FsBackingKind;
    using duetos::fs::routing::FileWriteKindRequiresFsWriteCap;

    // Inherited IPC/terminal streams allow SYS_FILE_WRITE without kCapFsWrite
    // (authorized by handle possession + granted_access).
    EXPECT_FALSE(FileWriteKindRequiresFsWriteCap(Kind::Pipe));
    EXPECT_FALSE(FileWriteKindRequiresFsWriteCap(Kind::DevPts));

    // Every filesystem backing (and invalid/reserved slots) requires kCapFsWrite.
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::None));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::Reserved));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::Ramfs));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::Fat32));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::DuetFs));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::Ntfs));
    EXPECT_TRUE(FileWriteKindRequiresFsWriteCap(Kind::RamVol));

    // Verify syscall handler and routing implementation wire the dynamic check.
    const std::string file_sys = ReadRepoFile("kernel/subsystems/win32/file_syscall.cpp");
    EXPECT_TRUE(file_sys.find("fs::routing::WriteForProcessSyscall(proc, handle, stage, cap_bytes, start)") !=
                std::string::npos);
    const std::string route = ReadRepoFile("kernel/fs/file_route.cpp");
    EXPECT_TRUE(route.find("FileWriteKindRequiresFsWriteCap(h.kind)") != std::string::npos);
    EXPECT_TRUE(route.find("RecordSandboxDenial(::duetos::core::kCapFsWrite)") != std::string::npos);
}

} // namespace

int main()
{
    TestLeastPrivCapsMatchCapSetUserLaunch();
    TestLeastPrivRootIsSandboxed();
    TestSpawnSyscallWiresChildRoot();
    TestSysFileWriteDynamicCapPolicy();
    return duetos_host_test::finish_main("spawn_least_priv_l24");
}
