// Admin shell commands that keep a typed number in a narrower type: an overlong
// or non-numeric one is refused (a `show` count is capped), never turned into 0
// or into its low 32 bits. The commands are cut from kernel/shell/ by
// tests/host/CMakeLists.txt; the parsers are the linked shell_pathutil.cpp.

#include "host_test_helper.h"

#define DUETOS_HOST_TEST 1
#include "apps/dbg_core.h"
#include "arch/x86_64/traps.h"
#include "debug/breakpoints.h"
#include "debug/tripwire.h"
#include "debug/watch.h"
#include "diag/cleanroom_trace.h"
#include "diag/hexdump.h"
#include "diag/kdbg.h"
#include "drivers/video/console.h"
#include "loader/firmware_loader.h"
#include "net/firewall.h"
#include "net/ipv4_parse.h"
#include "security/exception_id.h"
#include "shell/shell_internal.h"
#include "util/result.h"
#include "util/string.h"

#include <initializer_list>
#include <string>
#include <vector>

namespace
{
std::string g_out;
std::vector<duetos::u64> g_calls; // the number each kernel API was given

void Record(duetos::u64 v)
{
    g_calls.push_back(v);
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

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
bool ConsoleMuxIsSessionOpen(ConsoleSessionId)
{
    return false;
}
bool ConsoleMuxSetActiveSession(ConsoleSessionId)
{
    return false;
}
ConsoleMuxSession* ConsoleMuxGetSession(ConsoleSessionId)
{
    return nullptr;
}
} // namespace duetos::drivers::video

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
u8 Inb(u16)
{
    return 0;
}
u16 Inw(u16)
{
    return 0;
}
void Outb(u16, u8 v)
{
    Record(v);
}
void Outw(u16, u16 v)
{
    Record(v);
}
} // namespace duetos::arch

namespace duetos::core
{
void IdleLockSetThresholdSeconds(u32 seconds)
{
    Record(seconds);
}
u32 IdleLockThresholdSeconds()
{
    return 0;
}
u64 InputLastActivityTicks()
{
    return 0;
}

const char* ErrorCodeName(ErrorCode)
{
    return "";
}
u32 FwTraceCount()
{
    return 5;
}
bool FwTraceRead(u32, FwTraceEntry*)
{
    return false;
}
void FwTraceClear() {}

void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}
u32 CleanroomTraceCount()
{
    return 5;
}
u32 CleanroomTraceBootCount()
{
    return 0;
}
u32 CleanroomTraceRollingCount()
{
    return 0;
}
bool CleanroomTraceRead(u32, CleanroomTraceEntry*)
{
    return false;
}
void CleanroomTraceClear() {}
void CleanroomTraceWriteDecoded(const CleanroomTraceEntry&) {}

void DumpInstructionBytes(const char*, u64, u32 len)
{
    Record(len);
}
void DumpHexRegionSafe(const char*, u64, u32 len, u64)
{
    Record(len);
}

void DbgSet(u32 mask)
{
    Record(mask);
}
void DbgEnable(u32) {}
void DbgDisable(u32) {}
void DbgListChannels() {}
DbgChannel DbgChannelByName(const char*)
{
    return DbgChannel::None;
}
} // namespace duetos::core

namespace duetos::security
{
void GuardRememberAllow(const u8[32]) {}
bool GuardForgetException(u32 index)
{
    Record(index);
    return true;
}
u32 GuardExceptionCount()
{
    return 0;
}
u32 GuardCmdlineSeededCount()
{
    return 0;
}
bool GuardExceptionGet(u32, u8[32])
{
    return false;
}
} // namespace duetos::security

namespace duetos::net::firewall
{
void FwInit() {}
void FwSetDefaultPolicy(Direction, Action) {}
u32 FwAdd(const Rule&)
{
    Record(0);
    return 0;
}
void FwRemove(u32 index)
{
    Record(index);
}
void FwToggle(u32 index)
{
    Record(index);
}
u32 FwSnapshot(Rule*, u32)
{
    return 0;
}
u32 FwExceptionCount()
{
    return 0;
}
u32 FwCmdlineSeededCount()
{
    return 0;
}
bool FwExceptionAdd(const char*, u32, u32*)
{
    return false;
}
bool FwExceptionFromDenial(u64, u32*)
{
    return false;
}
} // namespace duetos::net::firewall

// The debugger's own API: every id-taking entry records the id it was given.
namespace duetos::debug
{
BreakpointId BpInstallSoftware(u64, bool, BpError*, BpHitCallback, BpInstallFlags)
{
    return {0};
}
BreakpointId BpInstallHardware(u64, BpKind, BpLen, u64, bool, BpError*, BpHitCallback, BpInstallFlags)
{
    return {0};
}
BpError BpRemove(BreakpointId id, u64)
{
    Record(id.value);
    return BpError::None;
}
BpError BpResume(BreakpointId id)
{
    Record(id.value);
    return BpError::None;
}
BpError BpStep(BreakpointId id)
{
    Record(id.value);
    return BpError::None;
}
bool BpReadRegs(BreakpointId id, arch::TrapFrame*)
{
    Record(id.value);
    return false;
}
u64 BpReadMem(BreakpointId id, u64, u8*, u64)
{
    Record(id.value);
    return 0;
}
usize BpList(BpInfo*, usize)
{
    return 0;
}
usize BpUnsafeRangesList(BpUnsafeRange*, usize)
{
    return 0;
}
bool BpSelfTest()
{
    return true;
}
bool Tripwire(const char*, const void*, u64, TripwireAction)
{
    return false;
}
bool TripwireRemove(const char*)
{
    return false;
}
bool TripwireRefresh(const char*)
{
    return false;
}
usize TripwireVerify()
{
    return 0;
}
usize TripwireList(TripwireInfo*, usize)
{
    return 0;
}
bool TripwireSelfTest()
{
    return true;
}
bool Watch(const char*, const void*, u8, WatchAction)
{
    return false;
}
bool WatchRemove(const char*)
{
    return false;
}
usize WatchList(WatchInfo*, usize)
{
    return 0;
}
bool WatchSelfTest()
{
    return true;
}
} // namespace duetos::debug

namespace duetos::apps::dbg::core
{
debug::BreakpointId InstallBp(u64, debug::BpKind, debug::BpLen, u64, bool, debug::BpError*, debug::BpInstallFlags)
{
    return {0};
}
debug::BpError RemoveBp(debug::BreakpointId id, u64)
{
    Record(id.value);
    return debug::BpError::None;
}
debug::BpError ResumeBp(debug::BreakpointId id)
{
    Record(id.value);
    return debug::BpError::None;
}
debug::BpError StepBp(debug::BreakpointId id)
{
    Record(id.value);
    return debug::BpError::None;
}
usize ListBp(debug::BpInfo*, usize)
{
    return 0;
}
bool RegsRead(debug::BreakpointId id, arch::TrapFrame*)
{
    Record(id.value);
    return false;
}
u32 WatchAdd(u64, u64, u8, WatchType, const char*)
{
    return 0xFFFFFFFFu;
}
bool WatchRemove(u32 slot)
{
    Record(slot);
    return true;
}
void WatchRefresh() {}
const WatchEntry* WatchSlot(u32)
{
    return nullptr;
}
} // namespace duetos::apps::dbg::core

namespace duetos::core::shell::internal
{
using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;
namespace dc = duetos::apps::dbg::core;

void WriteU64Dec(u64 v)
{
    g_out += std::to_string(v);
}
void WriteU64Hex(u64 v, u32)
{
    g_out += std::to_string(v);
}
bool RequireAdmin(const char*)
{
    return true;
}

// The parts of the cut commands this test never looks at.
void FirewallList() {}
void FirewallStats() {}
void FirewallLog() {}
void FirewallConntrack() {}
void FirewallUsage() {}
const char* DirectionLabel(duetos::net::firewall::Direction)
{
    return "";
}
void WriteFwPrefix(const duetos::net::firewall::Ipv4Prefix&) {}
void PrintBpRegs(const duetos::arch::TrapFrame&) {}
dc::WatchType ParseWatchType(const char*)
{
    return dc::WatchType::U32;
}

// The helpers first: the commands call them.
#include "shadm_parse_ipv4.inc"
#include "shadm_bp_err_name.inc"
#include "shadm_bp_kind_name.inc"
#include "shadm_danger_confirmed.inc"
#include "shadm_parse_bare_hex.inc"
#include "shadm_parse_fw_action.inc"
#include "shadm_parse_fw_direction.inc"
#include "shadm_parse_fw_port_range.inc"
#include "shadm_parse_fw_prefix.inc"
#include "shadm_parse_fw_proto.inc"
#include "shadm_parse_kind.inc"
#include "shadm_parse_pid_arg.inc"
#include "shadm_take_suspend_flag.inc"
#include "shadm_cmd_bp.inc"
#include "shadm_cmd_crtrace.inc"
#include "shadm_cmd_firewall.inc"
#include "shadm_cmd_fwtrace.inc"
#include "shadm_cmd_guard_except.inc"
#include "shadm_cmd_idlelock.inc"
#include "shadm_cmd_instr.inc"
#include "shadm_cmd_io.inc"
#include "shadm_cmd_kdbg.inc"
#include "shadm_cmd_memdump.inc"
#include "shadm_do_bp.inc"
#include "shadm_do_regs.inc"
#include "shadm_do_watch.inc"
} // namespace duetos::core::shell::internal

using namespace duetos;
namespace sh = duetos::core::shell::internal;
namespace fw = duetos::net::firewall;

namespace
{

constexpr const char* kOverlong = "99999999999999999999"; // past u64
constexpr const char* kU32PlusOne = "4294967297";         // low 32 bits: 1

// Runs one command line and returns the numbers it handed to the kernel.
std::vector<u64> Run(void (*command)(u32, char**), std::initializer_list<const char*> words)
{
    std::vector<std::string> text(words.begin(), words.end());
    std::vector<char*> argv;
    for (std::string& word : text)
        argv.push_back(word.data());
    g_out.clear();
    g_calls.clear();
    command(static_cast<u32>(argv.size()), argv.data());
    return g_calls;
}

bool Printed(const char* text)
{
    return g_out.find(text) != std::string::npos;
}

void IdleLockSetRefusesWhatIsNoSecondCount()
{
    for (const char* bad : {kOverlong, "4294967296", "86401", "abc", "-5", "12x", ""})
    {
        EXPECT_TRUE(Run(sh::CmdIdleLock, {"idlelock", "set", bad}).empty());
        EXPECT_TRUE(Printed("out of range"));
    }
    EXPECT_TRUE(Run(sh::CmdIdleLock, {"idlelock", "set", "0"}) == std::vector<u64>{0});
    EXPECT_TRUE(Run(sh::CmdIdleLock, {"idlelock", "set", "86400"}) == std::vector<u64>{86400});
}

void FirewallDelAndToggleRefuseWhatIsNoIndex()
{
    for (const char* verb : {"del", "toggle"})
    {
        for (const char* bad : {kOverlong, "4294967296", "32", "abc", "-1", ""})
        {
            EXPECT_TRUE(Run(sh::CmdFirewall, {"firewall", verb, bad}).empty());
            EXPECT_TRUE(Printed("index out of range"));
        }
        EXPECT_TRUE(Run(sh::CmdFirewall, {"firewall", verb, "0"}) == std::vector<u64>{0});
        EXPECT_TRUE(Run(sh::CmdFirewall, {"firewall", verb, "31"}) == std::vector<u64>{31});
    }
}

void FirewallPrefixMaskMustBeANumber()
{
    fw::Ipv4Prefix prefix{};
    for (const char* bad : {"10.0.0.0/99999999999999999999", "10.0.0.0/4294967296", "10.0.0.0/33", "10.0.0.0/abc",
                            "10.0.0.0/", "10.0.0.0/-1"})
        EXPECT_FALSE(sh::ParseFwPrefix(bad, &prefix));
    EXPECT_TRUE(sh::ParseFwPrefix("10.0.0.0/0", &prefix) && prefix.mask_bits == 0);
    EXPECT_TRUE(sh::ParseFwPrefix("10.0.0.0/32", &prefix) && prefix.mask_bits == 32);
    EXPECT_TRUE(sh::ParseFwPrefix("10.0.0.1", &prefix) && prefix.mask_bits == 32);

    // As typed: no rule is stored.
    EXPECT_TRUE(Run(sh::CmdFirewall,
                    {"firewall", "add", "in", "tcp", "10.0.0.0/99999999999999999999", "10.0.0.1", "any", "80", "allow"})
                    .empty());
    EXPECT_TRUE(Printed("bad src prefix"));
}

void FirewallPortRangeMustBeNumbers()
{
    fw::PortRange range{};
    // The last one is longer than the parser's own buffer: it used to read as 1-9.
    for (const char* bad :
         {kOverlong, "65536", "abc", "", "-80", "0-", "80-abc", "80-65536", "90-80", "00000000000000199"})
        EXPECT_FALSE(sh::ParseFwPortRange(bad, &range));
    EXPECT_TRUE(sh::ParseFwPortRange("0", &range) && range.lo == 0 && range.hi == 0);
    EXPECT_TRUE(sh::ParseFwPortRange("1-65535", &range) && range.lo == 1 && range.hi == 65535);
    EXPECT_TRUE(sh::ParseFwPortRange("any", &range) && range.lo == 0 && range.hi == 65535);
}

void GuardExceptDelRefusesAnIndexPastU32()
{
    for (const char* bad : {"4294967296", kU32PlusOne, kOverlong, "abc"})
    {
        EXPECT_TRUE(Run(sh::CmdGuardExcept, {"guard", "except", "del", bad}).empty());
        EXPECT_TRUE(Printed("NO SUCH INDEX"));
    }
    EXPECT_TRUE(Run(sh::CmdGuardExcept, {"guard", "except", "del", "0"}) == std::vector<u64>{0});
}

void BreakpointAndWatchIdsPastU32ReachNothing()
{
    const std::vector<u64> one{1};
    for (const char* verb : {"rm", "resume", "step"})
    {
        EXPECT_TRUE(Run(sh::DoBp, {"dbg", "bp", verb, kU32PlusOne}).empty());
        EXPECT_TRUE(Run(sh::DoBp, {"dbg", "bp", verb, "1"}) == one);
    }
    EXPECT_TRUE(Run(sh::DoRegs, {"dbg", "regs", kU32PlusOne}).empty());
    EXPECT_TRUE(Run(sh::DoRegs, {"dbg", "regs", "1"}) == one);
    EXPECT_TRUE(Run(sh::DoWatch, {"dbg", "watch", "rm", kU32PlusOne}).empty());
    EXPECT_TRUE(Run(sh::DoWatch, {"dbg", "watch", "rm", "1"}) == one);

    for (const char* verb : {"clear", "regs", "resume", "step"})
    {
        EXPECT_TRUE(Run(sh::CmdBp, {"bp", verb, kU32PlusOne}).empty());
        EXPECT_TRUE(Printed("BAD ID"));
        EXPECT_TRUE(Run(sh::CmdBp, {"bp", verb, "1"}) == one);
    }
    EXPECT_TRUE(Run(sh::CmdBp, {"bp", "mem", kU32PlusOne, "0x1000"}).empty());
    EXPECT_TRUE(Run(sh::CmdBp, {"bp", "mem", "1", "0x1000"}) == one);
}

void DumpLengthsAndDebugMaskPastU32AreRefused()
{
    for (auto* command : {&sh::CmdMemDump, &sh::CmdInstr})
    {
        EXPECT_TRUE(Run(command, {"dump", "0x1000", "4294967296"}).empty());
        EXPECT_TRUE(Printed("BAD LENGTH"));
        EXPECT_TRUE(Run(command, {"dump", "0x1000", "16"}) == std::vector<u64>{16});
    }
    EXPECT_TRUE(Run(sh::CmdKdbg, {"kdbg", "mask", "0x100000001"}).empty());
    EXPECT_TRUE(Printed("BAD HEX"));
    EXPECT_TRUE(Run(sh::CmdKdbg, {"kdbg", "mask", "0xFFFFFFFF"}) == std::vector<u64>{0xFFFFFFFFull});
}

void PortWritesRefuseAValueWiderThanThePort()
{
    EXPECT_TRUE(Run(sh::CmdIo, {"io", "outb", "80", "100", "FORCE"}).empty());
    EXPECT_TRUE(Printed("BAD VALUE"));
    EXPECT_TRUE(Run(sh::CmdIo, {"io", "outw", "80", "10000", "FORCE"}).empty());
    EXPECT_TRUE(Run(sh::CmdIo, {"io", "outb", "80", "ff", "FORCE"}) == std::vector<u64>{0xFF});
    EXPECT_TRUE(Run(sh::CmdIo, {"io", "outw", "80", "ffff", "FORCE"}) == std::vector<u64>{0xFFFF});
}

// `show N`: past the ring means everything, as does a count that is no number.
void TraceShowCountIsCapped()
{
    for (auto* command : {&sh::CmdFwTrace, &sh::CmdCrTrace})
    {
        for (const char* all : {"4294967296", "4294967298", kOverlong, "0", "abc"})
        {
            Run(command, {"trace", "show", all});
            EXPECT_TRUE(Printed("showing 5 of 5"));
        }
        Run(command, {"trace", "show", "2"});
        EXPECT_TRUE(Printed("showing 2 of 5"));
    }
}

} // namespace

int main()
{
    IdleLockSetRefusesWhatIsNoSecondCount();
    FirewallDelAndToggleRefuseWhatIsNoIndex();
    FirewallPrefixMaskMustBeANumber();
    FirewallPortRangeMustBeNumbers();
    GuardExceptDelRefusesAnIndexPastU32();
    BreakpointAndWatchIdsPastU32ReachNothing();
    DumpLengthsAndDebugMaskPastU32AreRefused();
    PortWritesRefuseAValueWiderThanThePort();
    TraceShowCountIsCapped();
    return duetos_host_test::finish_main("shell_admin_numbers");
}
