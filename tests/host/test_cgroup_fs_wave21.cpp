// tests/host/test_cgroup_fs_wave21.cpp
//
// Wave 21 Track 5 host regression test suite covering:
//   1. `/sys/fs/cgroup` pseudo-filesystem control-file engine
//      (`kernel/proc/cgroup_fs.{h,cpp}`):
//      - Directory hierarchy (`CgroupFsMkdir`, `CgroupFsRmdir`, `CgroupFsStat`,
//        `CgroupFsListDir`, `CgroupFsResolvePath`)
//      - Path traversal (`".."`, `"."`), double-slash, trailing-garbage,
//        overlong-component, control-file-shadow, and unknown-cgroup rejection
//      - All 12 control files: `cgroup.procs`, `cgroup.subtree_control`,
//        `cgroup.controllers`, `cgroup.stat`, `cpu.max`, `cpu.weight`,
//        `cpu.stat`, `memory.max`, `memory.high`, `memory.current`,
//        `pids.max`, `pids.current`
//      - Strict bounded integer parsing (negative, overflow, embedded NUL,
//        trailing junk) and read-only enforcement (`-EACCES`)
//      - PID attach & cross-cgroup migration via `cgroup.procs`
//      - Default kernel table (`table == nullptr`) lock-protected facade
//   2. Linux RT Scheduler Syscall Policy Adapter (`RtPolicyAdapter` +
//      `LinuxSched*` over `duetos::sched::rt::RtRunqueueState`):
//      - Priority min/max bounds, `1..99` RT enforcement, `SCHED_OTHER` prio 0
//      - Capability gating (`caller_has_nice_cap` -> `-EPERM` when unprivileged)
//      - Unprivileged lowering back to `SCHED_OTHER` -> `RtDequeue`
//      - `SCHED_FIFO`/`SCHED_RR` transitions, `SetParam`/`GetParam`, and
//        `LinuxSchedRrGetInterval`
//   3. `CgroupFsSelfTest()` emitting PASS in `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "proc/cgroup_fs.h"

#include <cstring>
#include <memory>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::proc::cgroup;
using namespace duetos::sched::rt;

std::string ReadAllStr(CgroupTable* table, const char* path, i64* out_rc = nullptr)
{
    char buf[512];
    const i64 n = CgroupFsRead(table, path, 0u, buf, sizeof(buf));
    if (out_rc != nullptr)
    {
        *out_rc = n;
    }
    if (n <= 0)
    {
        return std::string();
    }
    return std::string(buf, static_cast<std::size_t>(n));
}

void ExpectReadStr(CgroupTable* table, const char* path, const char* expected)
{
    const std::string actual = ReadAllStr(table, path);
    EXPECT_STREQ(actual.c_str(), expected);
}

i64 WriteStr(CgroupTable* table, const char* path, const char* text)
{
    return CgroupFsWrite(table, path, text, static_cast<usize>(std::strlen(text)));
}

// ===========================================================================
// 1. Directory Hierarchy: Mkdir, Rmdir, Stat, ListDir, & cgroup.stat
// ===========================================================================
void TestHierarchyMkdirRmdirAndListDir()
{
    auto table = std::make_unique<CgroupTable>();
    CgroupTableInit(table.get());
    CgroupFsResetMetadata(table.get());

    // Root resolution via both "" and "/".
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "", &res), 0);
    EXPECT_EQ(res.type, CgroupFsNodeType::Directory);
    EXPECT_EQ(res.cgroup_id, kCgroupRootId);

    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/", &res), 0);
    EXPECT_EQ(res.type, CgroupFsNodeType::Directory);
    EXPECT_EQ(res.cgroup_id, kCgroupRootId);

    CgroupFsStatInfo st{};
    EXPECT_EQ(CgroupFsStat(table.get(), "/", &st), 0);
    EXPECT_EQ(st.type, CgroupFsNodeType::Directory);
    EXPECT_EQ(st.mode, kCgroupFsModeDir);
    EXPECT_EQ(st.size, kCgroupFsControlFileCount);
    EXPECT_TRUE(st.writable);

    // Build nested hierarchy.
    u32 team_id = kCgroupInvalidId;
    u32 svc_a_id = kCgroupInvalidId;
    u32 svc_b_id = kCgroupInvalidId;
    u32 leaf_id = kCgroupInvalidId;
    u32 svc_c_id = kCgroupInvalidId;
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team", &team_id), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-a", &svc_a_id), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-b", &svc_b_id), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-a/leaf", &leaf_id), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-c/", &svc_c_id), 0);

    // Duplicate, root, missing parent, control-file shadow, and non-dir parent rejections.
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team", nullptr), kCgroupFsErrExist);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/", nullptr), kCgroupFsErrExist);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "", nullptr), kCgroupFsErrExist);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/missing/sub", nullptr), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/cpu.max", nullptr), kCgroupFsErrExist);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/cpu.max/sub", nullptr), kCgroupFsErrNotDir);

    // Verify hierarchical nr_descendants in cgroup.stat.
    ExpectReadStr(table.get(), "/cgroup.stat", "nr_descendants 5\nnr_dying_descendants 0\n");
    ExpectReadStr(table.get(), "/team/cgroup.stat", "nr_descendants 4\nnr_dying_descendants 0\n");
    ExpectReadStr(table.get(), "/team/svc-a/cgroup.stat", "nr_descendants 1\nnr_dying_descendants 0\n");
    ExpectReadStr(table.get(), "/team/svc-b/cgroup.stat", "nr_descendants 0\nnr_dying_descendants 0\n");

    // ListDir on /team: 12 control files + 3 direct children.
    CgroupFsDirEntry entries[kCgroupFsMaxDirEntries];
    u32 total = 0u;
    const i64 n_listed = CgroupFsListDir(table.get(), "/team", entries, kCgroupFsMaxDirEntries, &total);
    EXPECT_EQ(n_listed, static_cast<i64>(kCgroupFsControlFileCount + 3u));
    EXPECT_EQ(total, kCgroupFsControlFileCount + 3u);

    u32 dir_count = 0u;
    u32 file_count = 0u;
    bool saw_svc_a = false;
    bool saw_cpu_max = false;
    bool saw_mem_cur_ro = false;
    for (u32 i = 0u; i < static_cast<u32>(n_listed); ++i)
    {
        if (entries[i].type == CgroupFsNodeType::Directory)
        {
            ++dir_count;
            EXPECT_EQ(entries[i].mode, kCgroupFsModeDir);
            if (std::strcmp(entries[i].name, "svc-a") == 0)
            {
                saw_svc_a = true;
                EXPECT_EQ(entries[i].cgroup_id, svc_a_id);
            }
        }
        else if (entries[i].type == CgroupFsNodeType::File)
        {
            ++file_count;
            if (std::strcmp(entries[i].name, "cpu.max") == 0)
            {
                saw_cpu_max = true;
                EXPECT_EQ(entries[i].mode, kCgroupFsModeRwFile);
            }
            if (std::strcmp(entries[i].name, "memory.current") == 0)
            {
                saw_mem_cur_ro = true;
                EXPECT_EQ(entries[i].mode, kCgroupFsModeRoFile);
            }
        }
    }
    EXPECT_EQ(dir_count, 3u);
    EXPECT_EQ(file_count, kCgroupFsControlFileCount);
    EXPECT_TRUE(saw_svc_a);
    EXPECT_TRUE(saw_cpu_max);
    EXPECT_TRUE(saw_mem_cur_ro);

    // Bounded ListDir with small caller buffer still reports full `out_total`.
    CgroupFsDirEntry small_buf[4];
    u32 partial_total = 0u;
    EXPECT_EQ(CgroupFsListDir(table.get(), "/team", small_buf, 4u, &partial_total), 4);
    EXPECT_EQ(partial_total, kCgroupFsControlFileCount + 3u);

    // Rmdir error cases and bottom-up teardown.
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/"), kCgroupFsErrBusy);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team"), kCgroupFsErrNotEmpty);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/cpu.max"), kCgroupFsErrNotDir);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/nonexistent"), kCgroupFsErrNoEnt);

    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/svc-a/leaf"), 0);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/svc-a"), 0);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/svc-b"), 0);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team/svc-c"), 0);
    EXPECT_EQ(CgroupFsRmdir(table.get(), "/team"), 0);
    ExpectReadStr(table.get(), "/cgroup.stat", "nr_descendants 0\nnr_dying_descendants 0\n");
}

// ===========================================================================
// 2. Traversal (".."), Trailing Garbage, & Malformed Path Rejection
// ===========================================================================
void TestPathTraversalAndMalformedPaths()
{
    auto table = std::make_unique<CgroupTable>();
    CgroupTableInit(table.get());
    CgroupFsResetMetadata(table.get());
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/grp", nullptr), 0);

    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(table.get(), nullptr, &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "..", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/..", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/..", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/../grp", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/ghost/..", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/cpu.max/..", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), ".", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/.", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "//", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp//cpu.max", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp\\cpu.max", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp ", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/cpu.max ", &res), kCgroupFsErrInval);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/\x07", &res), kCgroupFsErrInval);

    // Trailing slash or extra path segments past a control file -> -ENOTDIR.
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/cpu.max/", &res), kCgroupFsErrNotDir);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/cpu.max/extra", &res), kCgroupFsErrNotDir);

    // Unknown cgroup / unknown file -> -ENOENT.
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/unknown", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/unknown/cpu.max", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/grp/bogus.ctrl", &res), kCgroupFsErrNoEnt);

    // Component >= kCgroupNameMax (32) and total path >= kCgroupFsMaxPath (256).
    const std::string long_seg(kCgroupNameMax, 'a');
    EXPECT_EQ(CgroupFsResolvePath(table.get(), long_seg.c_str(), &res), kCgroupFsErrNameTooLong);
    std::string long_path;
    for (int i = 0; i < 40; ++i)
    {
        long_path += "/abcdefg";
    }
    EXPECT_EQ(CgroupFsResolvePath(table.get(), long_path.c_str(), &res), kCgroupFsErrNameTooLong);

    // Directory read/write -> -EISDIR; control-file listdir -> -ENOTDIR.
    char buf[32];
    EXPECT_EQ(CgroupFsRead(table.get(), "/grp", 0u, buf, sizeof(buf)), kCgroupFsErrIsDir);
    EXPECT_EQ(WriteStr(table.get(), "/grp", "123\n"), kCgroupFsErrIsDir);
    CgroupFsDirEntry dir_ent[2];
    EXPECT_EQ(CgroupFsListDir(table.get(), "/grp/cpu.max", dir_ent, 2u), kCgroupFsErrNotDir);
}

// ===========================================================================
// 3. All 12 Control Files: Read/Write, Strict Parsing, & RO Enforcement
// ===========================================================================
void TestControlFilesReadWriteAndStrictParsing()
{
    auto table = std::make_unique<CgroupTable>();
    CgroupTableInit(table.get());
    CgroupFsResetMetadata(table.get());

    u32 grp_id = kCgroupInvalidId;
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/grp", &grp_id), 0);

    // cgroup.controllers (RO)
    ExpectReadStr(table.get(), "/grp/cgroup.controllers", "cpu memory pids\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.controllers", "+cpu\n"), kCgroupFsErrAcces);

    // cgroup.subtree_control (RW, atomic token validation)
    ExpectReadStr(table.get(), "/grp/cgroup.subtree_control", "\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.subtree_control", "+cpu +pids\n"), 11);
    ExpectReadStr(table.get(), "/grp/cgroup.subtree_control", "cpu pids\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.subtree_control", "+memory -cpu\n"), 13);
    ExpectReadStr(table.get(), "/grp/cgroup.subtree_control", "memory pids\n");
    // Atomic rollback on invalid second token: +cpu must NOT apply.
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.subtree_control", "+cpu +bogus\n"), kCgroupFsErrInval);
    ExpectReadStr(table.get(), "/grp/cgroup.subtree_control", "memory pids\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.subtree_control", "cpu\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cgroup.subtree_control", "   \n"), kCgroupFsErrInval);

    // cpu.max (RW)
    ExpectReadStr(table.get(), "/grp/cpu.max", "max 100000\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000 100000\n"), 13);
    ExpectReadStr(table.get(), "/grp/cpu.max", "50000 100000\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "25000\n"), 6);
    ExpectReadStr(table.get(), "/grp/cpu.max", "25000 100000\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "max 200000\n"), 11);
    ExpectReadStr(table.get(), "/grp/cpu.max", "max 200000\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "max\n"), 4);
    ExpectReadStr(table.get(), "/grp/cpu.max", "max 200000\n");

    // cpu.max strict parse rejections
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "-5 100000\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000 -100\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000 0\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000 100000 junk\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000x 100000\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "18446744073709551615 100000\n"), kCgroupFsErrRange);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "18446744073709551616 100000\n"), kCgroupFsErrRange);
    const char embedded_nul[] = {'5', '0', '0', '\0', '1', '\n'};
    EXPECT_EQ(CgroupFsWrite(table.get(), "/grp/cpu.max", embedded_nul, sizeof(embedded_nul)), kCgroupFsErrInval);

    // cpu.weight (RW, 1..10000)
    ExpectReadStr(table.get(), "/grp/cpu.weight", "100\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "1\n"), 2);
    ExpectReadStr(table.get(), "/grp/cpu.weight", "1\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "10000\n"), 6);
    ExpectReadStr(table.get(), "/grp/cpu.weight", "10000\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "0\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "10001\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "-1\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "max\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "100 extra\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.weight", "999999999999999999999\n"), kCgroupFsErrRange);

    // cpu.stat (RO) reflecting live CPU charges & throttling
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "10000 100000\n"), 13);
    EXPECT_EQ(CgroupTableChargeCpu(table.get(), grp_id, 10000u, 0u), CgroupStatus::CpuThrottled);
    EXPECT_TRUE(CgroupTableReplenishCpu(table.get(), grp_id, 100000u));
    ExpectReadStr(table.get(), "/grp/cpu.stat", "usage_usec 10000\nnr_periods 1\nnr_throttled 1\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.stat", "0\n"), kCgroupFsErrAcces);

    // memory.max, memory.high (RW), & memory.current (RO)
    ExpectReadStr(table.get(), "/grp/memory.max", "max\n");
    ExpectReadStr(table.get(), "/grp/memory.high", "max\n");
    ExpectReadStr(table.get(), "/grp/memory.current", "0\n");

    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.high", "4096\n"), 5);
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.max", "8192\n"), 5);
    ExpectReadStr(table.get(), "/grp/memory.high", "4096\n");
    ExpectReadStr(table.get(), "/grp/memory.max", "8192\n");

    bool high_pressure = false;
    EXPECT_EQ(CgroupTableChargeMemory(table.get(), grp_id, 6144u, &high_pressure), CgroupStatus::Ok);
    EXPECT_TRUE(high_pressure);
    ExpectReadStr(table.get(), "/grp/memory.current", "6144\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.current", "0\n"), kCgroupFsErrAcces);
    EXPECT_EQ(CgroupTableUnchargeMemory(table.get(), grp_id, 6144u), CgroupStatus::Ok);

    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.max", "max\n"), 4);
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.high", "max\n"), 4);
    ExpectReadStr(table.get(), "/grp/memory.max", "max\n");
    ExpectReadStr(table.get(), "/grp/memory.high", "max\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.max", "-4096\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.max", "4096 bytes\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/memory.max", "18446744073709551615\n"), kCgroupFsErrRange);

    // pids.max (RW) & pids.current (RO)
    ExpectReadStr(table.get(), "/grp/pids.max", "max\n");
    ExpectReadStr(table.get(), "/grp/pids.current", "0\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "16\n"), 3);
    ExpectReadStr(table.get(), "/grp/pids.max", "16\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "max\n"), 4);
    ExpectReadStr(table.get(), "/grp/pids.max", "max\n");
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "-1\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "4294967295\n"), kCgroupFsErrRange);
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "4294967296\n"), kCgroupFsErrRange);
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.max", "4 extra\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/grp/pids.current", "1\n"), kCgroupFsErrAcces);

    // Offset partial reads & EOF + Stat size match.
    EXPECT_EQ(WriteStr(table.get(), "/grp/cpu.max", "50000 100000\n"), 13);
    CgroupFsStatInfo file_stat{};
    EXPECT_EQ(CgroupFsStat(table.get(), "/grp/cpu.max", &file_stat), 0);
    EXPECT_EQ(file_stat.type, CgroupFsNodeType::File);
    EXPECT_EQ(file_stat.control_file, CgroupFsControlFile::CpuMax);
    EXPECT_EQ(file_stat.mode, kCgroupFsModeRwFile);
    EXPECT_EQ(file_stat.size, 13u);
    EXPECT_TRUE(file_stat.writable);

    char chunk[16] = {};
    EXPECT_EQ(CgroupFsRead(table.get(), "/grp/cpu.max", 0u, chunk, 5u), 5);
    const std::string p1(chunk, 5u);
    EXPECT_STREQ(p1.c_str(), "50000");
    EXPECT_EQ(CgroupFsRead(table.get(), "/grp/cpu.max", 5u, chunk, sizeof(chunk)), 8);
    const std::string p2(chunk, 8u);
    EXPECT_STREQ(p2.c_str(), " 100000\n");
    EXPECT_EQ(CgroupFsRead(table.get(), "/grp/cpu.max", 13u, chunk, sizeof(chunk)), 0);
    EXPECT_EQ(CgroupFsRead(table.get(), "/grp/cpu.max", 999u, chunk, sizeof(chunk)), 0);
}

// ===========================================================================
// 4. cgroup.procs PID Attach, Sorted Serialization, Migration, & Limits
// ===========================================================================
void TestCgroupProcsAttachMigrateAndLimits()
{
    auto table = std::make_unique<CgroupTable>();
    CgroupTableInit(table.get());
    CgroupFsResetMetadata(table.get());

    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team", nullptr), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-a", nullptr), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/team/svc-b", nullptr), 0);
    EXPECT_EQ(WriteStr(table.get(), "/team/cgroup.subtree_control", "+memory +pids\n"), 14);

    // Attach 3 PIDs out of order -> serialized strictly ascending.
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "300\n"), 4);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "100\n"), 4);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "200\n"), 4);
    ExpectReadStr(table.get(), "/team/svc-a/cgroup.procs", "100\n200\n300\n");
    ExpectReadStr(table.get(), "/team/pids.current", "3\n");
    ExpectReadStr(table.get(), "/team/svc-a/pids.current", "3\n");

    // Charge 4096 bytes to PID 200, cap team pids.max=3 (full!), then migrate
    // PID 200 to sibling svc-b via cgroup.procs (LCA-aware migration succeeds).
    EXPECT_EQ(CgroupTableChargePidMemory(table.get(), 200u, 4096u), CgroupStatus::Ok);
    EXPECT_EQ(WriteStr(table.get(), "/team/pids.max", "3\n"), 2);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-b/cgroup.procs", "400\n"), kCgroupFsErrAgain);

    EXPECT_EQ(WriteStr(table.get(), "/team/svc-b/cgroup.procs", "200\n"), 4);
    ExpectReadStr(table.get(), "/team/svc-a/cgroup.procs", "100\n300\n");
    ExpectReadStr(table.get(), "/team/svc-b/cgroup.procs", "200\n");
    ExpectReadStr(table.get(), "/team/svc-a/memory.current", "0\n");
    ExpectReadStr(table.get(), "/team/svc-b/memory.current", "4096\n");
    ExpectReadStr(table.get(), "/team/pids.current", "3\n");

    // Memory limit rejection on migration: cap svc-a memory.max=2048, then try
    // moving PID 200 (4096 bytes) back to svc-a -> -ENOMEM.
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/memory.max", "2048\n"), 5);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "200\n"), kCgroupFsErrNoMem);
    ExpectReadStr(table.get(), "/team/svc-b/cgroup.procs", "200\n");

    // Invalid PID syntax rejections.
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "0\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "-5\n"), kCgroupFsErrInval);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "4294967296\n"), kCgroupFsErrRange);
    EXPECT_EQ(WriteStr(table.get(), "/team/svc-a/cgroup.procs", "100 200\n"), kCgroupFsErrInval);
}

// ===========================================================================
// 5. Default Lock-Protected Kernel Table Facade (`table == nullptr`)
// ===========================================================================
void TestDefaultKernelTableFacade()
{
    CgroupFsInit();
    EXPECT_EQ(CgroupFsMkdir(nullptr, "/default_smoke", nullptr), 0);
    EXPECT_EQ(WriteStr(nullptr, "/default_smoke/cpu.weight", "400\n"), 4);
    ExpectReadStr(nullptr, "/default_smoke/cpu.weight", "400\n");

    CgroupFsStatInfo st{};
    EXPECT_EQ(CgroupFsStat(nullptr, "/default_smoke/cpu.weight", &st), 0);
    EXPECT_EQ(st.type, CgroupFsNodeType::File);
    EXPECT_EQ(st.size, 4u);

    EXPECT_EQ(CgroupFsRmdir(nullptr, "/default_smoke"), 0);
}

// ===========================================================================
// 6. Linux RT Scheduler Syscall Policy Adapter (`sched_*`)
// ===========================================================================
void TestLinuxRtSchedulerAdapter()
{
    auto rq = std::make_unique<RtRunqueueState>();
    RtRunqueueInit(rq.get(), 0u);

    // Min/max static priority queries.
    EXPECT_EQ(LinuxSchedGetPriorityMin(kLinuxSchedOther), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMax(kLinuxSchedOther), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMin(kLinuxSchedBatch), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMax(kLinuxSchedBatch), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMin(kLinuxSchedIdle), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMax(kLinuxSchedIdle), 0);
    EXPECT_EQ(LinuxSchedGetPriorityMin(kLinuxSchedFifo), 1);
    EXPECT_EQ(LinuxSchedGetPriorityMax(kLinuxSchedFifo), 99);
    EXPECT_EQ(LinuxSchedGetPriorityMin(kLinuxSchedRr), 1);
    EXPECT_EQ(LinuxSchedGetPriorityMax(kLinuxSchedRr), 99);
    EXPECT_EQ(LinuxSchedGetPriorityMin(42), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedGetPriorityMax(-1), kCgroupFsErrInval);

    // Default task state is SCHED_OTHER with prio 0 and default 100ms RR interval.
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 101u), kLinuxSchedOther);
    i32 prio = -1;
    EXPECT_EQ(LinuxSchedGetParam(rq.get(), 101u, &prio), 0);
    EXPECT_EQ(prio, 0);
    u64 interval_ns = 0u;
    EXPECT_EQ(LinuxSchedRrGetInterval(rq.get(), 101u, &interval_ns), 0);
    EXPECT_EQ(interval_ns, static_cast<u64>(kRtDefaultRrQuantumTicks) * kLinuxDefaultTickNs);

    // Capability gating: unprivileged caller cannot raise to RT.
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedFifo, 50, false), kCgroupFsErrPerm);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedRr, 25, false), kCgroupFsErrPerm);
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 101u), kLinuxSchedOther);
    EXPECT_EQ(rq->queued_count, 0u);

    // Priority bounds & invalid parameter rejections.
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedFifo, 0, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedFifo, -5, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedFifo, 100, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedRr, 0, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedRr, 100, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedRr, 50, true, 0u), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedOther, 1, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, 99, 0, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 0u, kLinuxSchedFifo, 10, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetScheduler(nullptr, 101u, kLinuxSchedFifo, 10, true), kCgroupFsErrInval);

    // Privileged raise to SCHED_FIFO (prio 1 and 99) -> enqueued into RtRunqueueState.
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedFifo, 1, true), 0);
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 101u), kLinuxSchedFifo);
    EXPECT_EQ(LinuxSchedGetParam(rq.get(), 101u, &prio), 0);
    EXPECT_EQ(prio, 1);
    EXPECT_EQ(LinuxSchedRrGetInterval(rq.get(), 101u, &interval_ns), 0);
    EXPECT_EQ(interval_ns, 0ULL); // FIFO has no RR timeslice

    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 102u, kLinuxSchedFifo, 99, true), 0);
    const RtPickResult p_hi = RtPickNext(rq.get(), 0u);
    EXPECT_EQ(p_hi.status, RtStatus::Ok);
    EXPECT_EQ(p_hi.task_id, 102u);
    EXPECT_EQ(p_hi.priority, 99u);

    // Transition 101 from SCHED_FIFO -> SCHED_RR prio 40 with custom 4-tick quantum.
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 101u, kLinuxSchedRr, 40, true, 4u), 0);
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 101u), kLinuxSchedRr);
    EXPECT_EQ(LinuxSchedGetParam(rq.get(), 101u, &prio), 0);
    EXPECT_EQ(prio, 40);
    EXPECT_EQ(rq->queued_count, 2u);
    EXPECT_EQ(LinuxSchedRrGetInterval(rq.get(), 101u, &interval_ns), 0);
    EXPECT_EQ(interval_ns, 4ULL * kLinuxDefaultTickNs);

    // SetParam preserves policy & quantum, enforces capability & bounds.
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 101u, 60, false), kCgroupFsErrPerm);
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 101u, 0, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 101u, 100, true), kCgroupFsErrInval);
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 101u, 75, true), 0);
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 101u), kLinuxSchedRr);
    EXPECT_EQ(LinuxSchedGetParam(rq.get(), 101u, &prio), 0);
    EXPECT_EQ(prio, 75);
    EXPECT_EQ(LinuxSchedRrGetInterval(rq.get(), 101u, &interval_ns), 0);
    EXPECT_EQ(interval_ns, 4ULL * kLinuxDefaultTickNs);

    // Unprivileged lowering back to SCHED_OTHER -> RtDequeue.
    EXPECT_EQ(LinuxSchedSetScheduler(rq.get(), 102u, kLinuxSchedOther, 0, false), 0);
    EXPECT_EQ(LinuxSchedGetScheduler(rq.get(), 102u), kLinuxSchedOther);
    EXPECT_EQ(LinuxSchedGetParam(rq.get(), 102u, &prio), 0);
    EXPECT_EQ(prio, 0);
    EXPECT_EQ(rq->queued_count, 1u);

    const RtPickResult p_next = RtPickNext(rq.get(), 0u);
    EXPECT_EQ(p_next.status, RtStatus::Ok);
    EXPECT_EQ(p_next.task_id, 101u);
    EXPECT_EQ(p_next.priority, 75u);

    // SetParam on SCHED_OTHER accepts only 0 without cap.
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 102u, 0, false), 0);
    EXPECT_EQ(LinuxSchedSetParam(rq.get(), 102u, 5, false), kCgroupFsErrInval);

    // Stateful RtPolicyAdapter wrapper with custom 1 ms tick.
    const RtPolicyAdapter adapter(rq.get(), 1000000ULL);
    EXPECT_EQ(adapter.Runqueue(), rq.get());
    EXPECT_EQ(adapter.TickNs(), 1000000ULL);
    EXPECT_EQ(adapter.SetScheduler(200u, kLinuxSchedRr, 33, true, 7u), 0);
    EXPECT_EQ(adapter.GetScheduler(200u), kLinuxSchedRr);
    EXPECT_EQ(adapter.GetParam(200u, &prio), 0);
    EXPECT_EQ(prio, 33);
    EXPECT_EQ(adapter.RrGetInterval(200u, &interval_ns), 0);
    EXPECT_EQ(interval_ns, 7000000ULL);
    EXPECT_EQ(adapter.SetScheduler(200u, kLinuxSchedOther, 0, false), 0);
    EXPECT_EQ(adapter.GetScheduler(200u), kLinuxSchedOther);
}

// ===========================================================================
// 7. CgroupFsSelfTest() emits PASS in g_crypto_serial
// ===========================================================================
void TestCgroupFsSelfTestPasses()
{
    g_crypto_serial.clear();
    CgroupFsSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[cgroup-fs-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

// ===========================================================================
// 8. cgroup.subtree_control delegation enforcement (U23)
// ===========================================================================
void TestSubtreeControlDelegationEnforcement()
{
    auto table = std::make_unique<CgroupTable>();
    CgroupTableInit(table.get());
    CgroupFsResetMetadata(table.get());

    // Root delegates cpu, memory, and pids by default (depth-1 compatibility);
    // non-root nodes default empty and enforce availability on descendants.
    ExpectReadStr(table.get(), "/cgroup.controllers", "cpu memory pids\n");
    ExpectReadStr(table.get(), "/cgroup.subtree_control", "cpu memory pids\n");

    EXPECT_EQ(CgroupFsMkdir(table.get(), "/parent", nullptr), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/parent/child", nullptr), 0);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/parent/child/grand", nullptr), 0);

    ExpectReadStr(table.get(), "/parent/cgroup.controllers", "cpu memory pids\n");
    ExpectReadStr(table.get(), "/parent/cgroup.subtree_control", "\n");

    ExpectReadStr(table.get(), "/parent/child/cgroup.controllers", "\n");
    CgroupFsResolvedPath res{};
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/cpu.max", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/memory.max", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/pids.max", &res), kCgroupFsErrNoEnt);
    char buf[64];
    EXPECT_EQ(CgroupFsRead(table.get(), "/parent/child/cpu.stat", 0u, buf, sizeof(buf)), kCgroupFsErrNoEnt);
    EXPECT_EQ(WriteStr(table.get(), "/parent/child/cpu.max", "50000 100000\n"), kCgroupFsErrNoEnt);
    CgroupFsStatInfo st{};
    EXPECT_EQ(CgroupFsStat(table.get(), "/parent/child/memory.current", &st), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsStat(table.get(), "/parent/child", &st), 0);
    EXPECT_EQ(st.size, 4u + 1u);
    CgroupFsDirEntry entries[kCgroupFsMaxDirEntries];
    u32 total = 0u;
    EXPECT_EQ(CgroupFsListDir(table.get(), "/parent/child", entries, kCgroupFsMaxDirEntries, &total), 5);
    EXPECT_EQ(total, 5u);
    EXPECT_EQ(CgroupFsMkdir(table.get(), "/parent/child/cpu.max", nullptr), kCgroupFsErrExist);
    EXPECT_EQ(WriteStr(table.get(), "/parent/child/cgroup.subtree_control", "+cpu\n"), kCgroupFsErrNoEnt);
    ExpectReadStr(table.get(), "/parent/child/cgroup.subtree_control", "\n");
    EXPECT_EQ(WriteStr(table.get(), "/parent/child/cgroup.subtree_control", "-cpu\n"), 5);

    EXPECT_EQ(WriteStr(table.get(), "/parent/cgroup.subtree_control", "+cpu +pids\n"), 11);
    ExpectReadStr(table.get(), "/parent/child/cgroup.controllers", "cpu pids\n");
    EXPECT_EQ(WriteStr(table.get(), "/parent/child/cpu.max", "25000 100000\n"), 13);
    ExpectReadStr(table.get(), "/parent/child/cpu.max", "25000 100000\n");
    EXPECT_EQ(WriteStr(table.get(), "/parent/child/pids.max", "4\n"), 2);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/memory.max", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsStat(table.get(), "/parent/child", &st), 0);
    EXPECT_EQ(st.size, 4u + 3u + 2u + 1u);
    EXPECT_EQ(CgroupFsListDir(table.get(), "/parent/child", entries, kCgroupFsMaxDirEntries, &total), 10);
    EXPECT_EQ(total, 10u);

    EXPECT_EQ(WriteStr(table.get(), "/parent/child/cgroup.subtree_control", "+cpu\n"), 5);
    ExpectReadStr(table.get(), "/parent/child/grand/cgroup.controllers", "cpu\n");
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/grand/cpu.max", &res), 0);
    EXPECT_EQ(WriteStr(table.get(), "/parent/cgroup.subtree_control", "-cpu\n"), 5);
    ExpectReadStr(table.get(), "/parent/child/cgroup.controllers", "pids\n");
    ExpectReadStr(table.get(), "/parent/child/cgroup.subtree_control", "\n");
    ExpectReadStr(table.get(), "/parent/child/grand/cgroup.controllers", "\n");
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/cpu.max", &res), kCgroupFsErrNoEnt);
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/child/grand/cpu.max", &res), kCgroupFsErrNoEnt);

    EXPECT_EQ(WriteStr(table.get(), "/parent/cgroup.subtree_control", "+cpu\n"), 5);
    ExpectReadStr(table.get(), "/parent/child/cgroup.subtree_control", "\n");
    ExpectReadStr(table.get(), "/parent/child/grand/cgroup.controllers", "\n");

    EXPECT_EQ(WriteStr(table.get(), "/cgroup.subtree_control", "-cpu\n"), 5);
    ExpectReadStr(table.get(), "/cgroup.controllers", "cpu memory pids\n");
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/cpu.max", &res), 0);
    ExpectReadStr(table.get(), "/parent/cgroup.controllers", "memory pids\n");
    EXPECT_EQ(CgroupFsResolvePath(table.get(), "/parent/cpu.max", &res), kCgroupFsErrNoEnt);
    ExpectReadStr(table.get(), "/parent/cgroup.subtree_control", "pids\n");
}

} // namespace

int main()
{
    TestHierarchyMkdirRmdirAndListDir();
    TestPathTraversalAndMalformedPaths();
    TestControlFilesReadWriteAndStrictParsing();
    TestCgroupProcsAttachMigrateAndLimits();
    TestDefaultKernelTableFacade();
    TestLinuxRtSchedulerAdapter();
    TestCgroupFsSelfTestPasses();
    TestSubtreeControlDelegationEnforcement();
    return duetos_host_test::finish_main("cgroup_fs_wave21");
}
