// Fleet 2026-12-19, lane LG-shell-commands: kernel shell command bugs.
//
// Production functions compiled verbatim via host_kernel_function() /
// lg_shell_kernel_line(), against recording fakes:
//   kernel/shell/shell_filesystem.cpp  CmdCp, CmdMv         (E-B60, E-B25)
//   kernel/shell/shell_pathutil.cpp    TmpLeaf
//   kernel/shell/shell_service.cpp     CmdSvc               (E-U22)
//   kernel/shell/shell_diag.cpp        kSnapshotCap, ParseU32Dec,
//                                      ParseDetectorName, DoShow,
//                                      DoStats, DoFlush     (E-B66, E-U33, E-U34)
//   kernel/diag/fix_journal.cpp        FixDetectorName
//
// E-B60: cp read the source into a kTmpFsContentMax (512) buffer;
//        ReadFileToBuf clamps silently, so a 600-byte source was written
//        as 512 bytes and cp reported success.
// E-B25: `mv /tmp/a /tmp/a` wrote the file over itself, then unlinked
//        the source: the only copy was lost.
// E-U22: svc usage errors and refused actions left `$?` at 0.
// E-B66: `dfix flush` printed FLUSH OK whether or not KERNEL.FIX landed.
// E-U33: the detector-name parser and the stats tally stopped at id 7;
//        TrapCapture (8) .. InferredGap (12) were unreachable.
// E-U34: `dfix show` searched a 64-record snapshot while `dfix list`
//        prints up to 256, so a listed seq was "not found".

#include "host_test_helper.h"

#include "diag/fix_journal.h"
#include "fs/tmpfs.h"
#include "shell/shell_internal.h"
#include "util/symbols.h"

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{
std::string g_out;
duetos::i32 g_exit = 0;
} // namespace

// ---------------------------------------------------------------
// Console + shell helper fakes
// ---------------------------------------------------------------
namespace duetos::drivers::video
{
void ConsoleWrite(const char* s)
{
    g_out += s;
}
void ConsoleWriteln(const char* s)
{
    g_out += s;
    g_out += '\n';
}
void ConsoleWriteChar(char c)
{
    g_out += c;
}
} // namespace duetos::drivers::video

namespace duetos::core
{
bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}
void WriteResolvedAddress(const SymbolResolution&) {}
} // namespace duetos::core

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

void ShellSetExit(i32 code)
{
    g_exit = code;
}
void WriteU64Dec(u64 v)
{
    g_out += std::to_string(v);
}
void WriteU64Hex(u64 v, u32)
{
    g_out += std::to_string(v);
}
void WritePadLeft(const char* s, u64)
{
    g_out += s;
    g_out += ' ';
}
} // namespace duetos::core::shell::internal

// ---------------------------------------------------------------
// tmpfs + ReadFileToBuf fakes (documented semantics: TmpFsWrite
// truncates at kTmpFsContentMax and overwrites; ReadFileToBuf clamps
// to `cap` silently and returns u32(-1) on a miss).
// ---------------------------------------------------------------
namespace
{
std::map<std::string, std::string> g_tmp;
std::map<std::string, std::string> g_disk; // non-tmp sources for cp
duetos::u32 g_tmp_writes = 0;
} // namespace

namespace duetos::fs
{
bool TmpFsWrite(const char* name, const char* bytes, u32 len)
{
    ++g_tmp_writes;
    const u32 n = len > kTmpFsContentMax ? kTmpFsContentMax : len;
    g_tmp[name] = std::string(bytes, n);
    return true;
}
bool TmpFsReadCopy(const char* name, char* out, u32 out_cap, u32* len_out)
{
    auto it = g_tmp.find(name);
    if (it == g_tmp.end())
        return false;
    const u32 n = static_cast<u32>(it->second.size()) < out_cap ? static_cast<u32>(it->second.size()) : out_cap;
    std::memcpy(out, it->second.data(), n);
    *len_out = n;
    return true;
}
bool TmpFsUnlink(const char* name)
{
    return g_tmp.erase(name) != 0;
}
} // namespace duetos::fs

namespace duetos::core::shell::internal
{
#include "lg_sc_tmp_leaf.inc"

u32 ReadFileToBuf(const char* path, char* buf, u32 cap)
{
    if (const char* leaf = TmpLeaf(path); leaf != nullptr && *leaf != '\0')
    {
        u32 n = 0;
        return duetos::fs::TmpFsReadCopy(leaf, buf, cap, &n) ? n : static_cast<u32>(-1);
    }
    auto it = g_disk.find(path);
    if (it == g_disk.end())
        return static_cast<u32>(-1);
    const u32 n = static_cast<u32>(it->second.size()) < cap ? static_cast<u32>(it->second.size()) : cap;
    std::memcpy(buf, it->second.data(), n);
    return n;
}

#include "lg_sc_cmd_cp.inc"
#include "lg_sc_cmd_mv.inc"
} // namespace duetos::core::shell::internal

// ---------------------------------------------------------------
// svc fakes. The production TU pulls ServiceStart/Stop/Restart in
// with using-declarations and has file-local PrintList /
// PrintBootServices; the fakes stand in for both.
// ---------------------------------------------------------------
namespace
{
bool g_admin = true;
bool g_service_ok = true;
duetos::u32 g_service_calls = 0;
} // namespace

namespace duetos::core::shell::internal
{
bool RequireAdmin(const char*)
{
    if (g_admin)
        return true;
    ShellSetExit(1); // same as shell_security.cpp RequireAdmin
    return false;
}
bool ServiceStart(const char*)
{
    ++g_service_calls;
    return g_service_ok;
}
bool ServiceStop(const char*)
{
    ++g_service_calls;
    return g_service_ok;
}
bool ServiceRestart(const char*)
{
    ++g_service_calls;
    return g_service_ok;
}
void PrintList()
{
    g_out += "<list>";
}
void PrintBootServices()
{
    g_out += "<boot>";
}

#include "lg_sc_cmd_svc.inc"
} // namespace duetos::core::shell::internal

// ---------------------------------------------------------------
// fix journal fakes
// ---------------------------------------------------------------
namespace
{
std::vector<duetos::diag::FixRecord> g_ring; // oldest first
bool g_sink_installed = true;
bool g_flush_ok = true;
duetos::u32 g_flush_calls = 0;
} // namespace

namespace duetos::diag
{
#include "lg_sc_fix_detector_name.inc"

u64 FixJournalSnapshot(FixRecord* out, u64 cap)
{
    // Most-recent-first, like the real ring.
    u64 n = 0;
    for (auto it = g_ring.rbegin(); it != g_ring.rend() && n < cap; ++it)
        out[n++] = *it;
    return n;
}
FixJournalStats FixJournalGetStats()
{
    return FixJournalStats{};
}
bool FixJournalPersistInstalled()
{
    return g_sink_installed;
}
// The pre-fix header declared this void; the fake returns bool so the
// same test compiles against both (the pre-fix DoFlush ignores it).
bool FixJournalPersistFlush()
{
    ++g_flush_calls;
    return g_sink_installed && g_flush_ok;
}
} // namespace duetos::diag

namespace duetos::core::shell::internal
{
#include "lg_sc_snapshot_cap.inc"
#include "lg_sc_parse_u32_dec.inc"
#include "lg_sc_parse_detector_name.inc"
#include "lg_sc_do_show.inc"
#include "lg_sc_do_stats.inc"
#include "lg_sc_do_flush.inc"
} // namespace duetos::core::shell::internal

namespace
{
namespace sh = duetos::core::shell::internal;
namespace diag = duetos::diag;
using duetos::u32;
using duetos::u8;

// Run one command line the way the dispatcher does: `$?` reset to 0
// before the handler runs, output captured fresh.
template <typename Fn> void Run(Fn fn, std::vector<const char*> args)
{
    g_out.clear();
    g_exit = 0;
    std::vector<char*> argv;
    for (const char* a : args)
        argv.push_back(const_cast<char*>(a));
    fn(static_cast<u32>(argv.size()), argv.data());
}

bool OutHas(const char* needle)
{
    return g_out.find(needle) != std::string::npos;
}

// E-B60
void TestCpRefusesTruncation()
{
    g_tmp.clear();
    g_disk.clear();
    g_disk["/disk/0/big.txt"] = std::string(600, 'x');
    g_disk["/disk/0/edge.txt"] = std::string(duetos::fs::kTmpFsContentMax, 'e');
    g_disk["/disk/0/over.txt"] = std::string(duetos::fs::kTmpFsContentMax + 1, 'o');

    g_tmp_writes = 0;
    Run(sh::CmdCp, {"cp", "/disk/0/big.txt", "/tmp/big"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_tmp_writes, 0u);
    EXPECT_TRUE(g_tmp.find("big") == g_tmp.end());
    EXPECT_TRUE(OutHas("TOO LARGE"));

    Run(sh::CmdCp, {"cp", "/disk/0/over.txt", "/tmp/over"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_TRUE(g_tmp.find("over") == g_tmp.end());

    // Exactly the tmpfs ceiling still copies, byte for byte.
    Run(sh::CmdCp, {"cp", "/disk/0/edge.txt", "/tmp/edge"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_tmp["edge"] == g_disk["/disk/0/edge.txt"]);

    // Missing source and non-/tmp destination keep their codes.
    Run(sh::CmdCp, {"cp", "/disk/0/none", "/tmp/x"});
    EXPECT_EQ(g_exit, 1);
    Run(sh::CmdCp, {"cp", "/disk/0/edge.txt", "/disk/0/y"});
    EXPECT_EQ(g_exit, 1);
}

// E-B25
void TestMvSameFileKeepsFile()
{
    g_tmp.clear();
    g_tmp["a"] = "hello";
    Run(sh::CmdMv, {"mv", "/tmp/a", "/tmp/a"});
    EXPECT_TRUE(g_tmp.find("a") != g_tmp.end());
    if (g_tmp.find("a") != g_tmp.end())
        EXPECT_TRUE(g_tmp["a"] == "hello");
    EXPECT_EQ(g_exit, 1);

    // A real rename still moves the bytes and removes the source.
    Run(sh::CmdMv, {"mv", "/tmp/a", "/tmp/b"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(g_tmp.find("a") == g_tmp.end());
    EXPECT_TRUE(g_tmp["b"] == "hello");
}

// E-U22
void TestSvcExitCodes()
{
    g_admin = true;
    g_service_ok = true;
    Run(sh::CmdSvc, {"svc"});
    EXPECT_EQ(g_exit, 0);
    EXPECT_TRUE(OutHas("<list>"));

    Run(sh::CmdSvc, {"svc", "start"});
    EXPECT_EQ(g_exit, 2);

    Run(sh::CmdSvc, {"svc", "frobnicate"});
    EXPECT_EQ(g_exit, 2);

    g_service_ok = false;
    for (const char* verb : {"start", "stop", "restart"})
    {
        Run(sh::CmdSvc, {"svc", verb, "nope"});
        EXPECT_EQ(g_exit, 1);
    }

    g_service_ok = true;
    Run(sh::CmdSvc, {"svc", "restart", "netd"});
    EXPECT_EQ(g_exit, 0);

    g_admin = false;
    g_service_calls = 0;
    Run(sh::CmdSvc, {"svc", "stop", "netd"});
    EXPECT_EQ(g_exit, 1);
    EXPECT_EQ(g_service_calls, 0u);
    g_admin = true;
}

diag::FixRecord MakeRecord(u32 seq, diag::FixDetector det)
{
    diag::FixRecord r{};
    r.magic = diag::kFixRecordMagic;
    r.seq = seq;
    r.repeat_count = 1;
    r.detector = static_cast<u8>(det);
    std::snprintf(r.source_pin, sizeof(r.source_pin), "pin.%u", seq);
    return r;
}

// E-U33
void TestDetectorParserCoversEnum()
{
    EXPECT_TRUE(sh::ParseDetectorName("cap_denial") == diag::FixDetector::CapDenial);
    EXPECT_TRUE(sh::ParseDetectorName("trap_capture") == diag::FixDetector::TrapCapture);
    EXPECT_TRUE(sh::ParseDetectorName("user_fault") == diag::FixDetector::UserFault);
    EXPECT_TRUE(sh::ParseDetectorName("kassert_fail") == diag::FixDetector::KassertFail);
    EXPECT_TRUE(sh::ParseDetectorName("autonomic_proposal") == diag::FixDetector::AutonomicProposal);
    EXPECT_TRUE(sh::ParseDetectorName("inferred_gap") == diag::FixDetector::InferredGap);
    EXPECT_TRUE(sh::ParseDetectorName("bogus") == diag::FixDetector::None);
    EXPECT_TRUE(sh::ParseDetectorName("none") == diag::FixDetector::None);

    g_ring.clear();
    g_ring.push_back(MakeRecord(1, diag::FixDetector::StubMarker));
    g_ring.push_back(MakeRecord(2, diag::FixDetector::TrapCapture));
    g_ring.push_back(MakeRecord(3, diag::FixDetector::InferredGap));
    g_ring.push_back(MakeRecord(4, diag::FixDetector::InferredGap));
    g_out.clear();
    sh::DoStats();
    EXPECT_TRUE(OutHas("stub 1"));
    EXPECT_TRUE(OutHas("trap_capture 1"));
    EXPECT_TRUE(OutHas("inferred_gap 2"));
}

// E-U34: every seq `dfix list` can print (up to 256 records) is
// reachable by `dfix show`.
void TestShowCoversListWindow()
{
    g_ring.clear();
    for (u32 seq = 1; seq <= 300; ++seq)
        g_ring.push_back(MakeRecord(seq, diag::FixDetector::GapMarker));
    // The oldest seq a full 256-record listing shows is 45.
    Run(sh::DoShow, {"dfix", "show", "45"});
    EXPECT_TRUE(OutHas("DFIX SEQ=45"));
    EXPECT_FALSE(OutHas("NOT FOUND"));
    Run(sh::DoShow, {"dfix", "show", "200"});
    EXPECT_TRUE(OutHas("DFIX SEQ=200"));
    Run(sh::DoShow, {"dfix", "show", "300"});
    EXPECT_TRUE(OutHas("DFIX SEQ=300"));
}

// E-B66
void TestFlushReportsOutcome()
{
    g_sink_installed = false;
    g_flush_ok = true;
    g_flush_calls = 0;
    Run([](u32, char**) { sh::DoFlush(); }, {"dfix", "flush"});
    EXPECT_EQ(g_flush_calls, 1u);
    EXPECT_FALSE(OutHas("FLUSH OK"));
    EXPECT_TRUE(OutHas("OFFLINE"));
    EXPECT_EQ(g_exit, 1);

    g_sink_installed = true;
    g_flush_ok = false;
    Run([](u32, char**) { sh::DoFlush(); }, {"dfix", "flush"});
    EXPECT_FALSE(OutHas("FLUSH OK"));
    EXPECT_TRUE(OutHas("WRITE ERROR"));
    EXPECT_EQ(g_exit, 1);

    g_flush_ok = true;
    Run([](u32, char**) { sh::DoFlush(); }, {"dfix", "flush"});
    EXPECT_TRUE(OutHas("FLUSH OK"));
    EXPECT_EQ(g_exit, 0);
}
} // namespace

int main()
{
    TestCpRefusesTruncation();
    TestMvSameFileKeepsFile();
    TestSvcExitCodes();
    TestDetectorParserCoversEnum();
    TestShowCoversListWindow();
    TestFlushReportsOutcome();
    return duetos_host_test::finish_main("lg_shell_commands");
}
