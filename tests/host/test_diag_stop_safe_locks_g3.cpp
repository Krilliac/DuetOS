// SPDX-License-Identifier: MIT
//
// Hosted regression tests for three lock fixes of lane w3e-g3, each compiled
// verbatim from the kernel source (host_kernel_function) against fakes:
//
//   B23 (kernel/diag/gdb_monitor.cpp): inside the GDB stop loop a frozen peer
//       may hold any spinlock, so `monitor duet reg` (the registry lookup
//       takes the registry sidecar spinlock, with no try API) is refused at a
//       stop, like `win`, `watch`, `trip` and `dump`. GdbMonitorDispatch,
//       Tokenize, RestAfter, Eq, ParseU64 and StopUnavailable are real; the
//       verbs are recording fakes.
//   B42 (kernel/apps/sysmon.cpp): the UI ticker pushes sysmon samples outside
//       the compositor lock while the render walks the ring under it;
//       SysmonTick now takes the compositor lock around the push.
//   B47 (kernel/diag/runtime_checker.cpp): whole scans are serialised by
//       g_scan_lock (a sleeping mutex). A forced scan waits; the heartbeat
//       tick tries once and skips the beat while a forced scan runs, and its
//       g_scan_from_heartbeat bracket is set only under the lock.
//       ScanLockScope, RuntimeCheckerScan and RuntimeCheckerTick are real.
// (B48, the fix-journal flush mutex, is covered in diag_fix_journal_trap_g3.)

#include "host_test_helper.h"

#include "diag/gdb_monitor.h"
#include "diag/runtime_checker.h"
#include "util/string.h"
#include "util/types.h"

#include <cstring>
#include <string>

namespace
{
std::string g_called; // the monitor verbs dispatched, space separated
int g_comp_depth = 0;
int g_pushes = 0;
int g_pushes_unlocked = 0;
bool g_task_present = true;
int g_mutex_lock_calls = 0;
int g_scans = 0;
int g_scans_unlocked = 0;
bool g_last_scan_from_heartbeat = false;

void Called(const char* verb)
{
    g_called += verb;
    g_called += ' ';
}
} // namespace

// ---- B23: the monitor dispatcher --------------------------------------------
namespace duetos::diag
{
MonitorWriter::MonitorWriter(char* buf, u32 cap) : m_buf(buf), m_cap(cap)
{
    if (m_cap != 0)
        m_buf[0] = '\0';
}

void MonitorWriter::Char(char c)
{
    if (m_pos + 1 >= m_cap)
    {
        m_truncated = true;
        return;
    }
    m_buf[m_pos++] = c;
    m_buf[m_pos] = '\0';
}

void MonitorWriter::Str(const char* s)
{
    for (; s != nullptr && *s != '\0'; ++s)
        Char(*s);
}

void MonitorWriter::U64(u64 v)
{
    Str(std::to_string(v).c_str());
}

void MonitorWriter::Hex(u64 v, u32)
{
    static const char kDigits[] = "0123456789abcdef";
    char tmp[17] = {};
    int i = 16;
    do
    {
        tmp[--i] = kDigits[v & 0xF];
        v >>= 4;
    } while (v != 0 && i > 0);
    Str(&tmp[i]);
}

void MonitorWriter::Line()
{
    Char('\n');
}

namespace mon_internal
{
void CmdPs(MonitorWriter&)
{
    Called("ps");
}
void CmdCaps(u64, MonitorWriter&)
{
    Called("caps");
}
void CmdThreads(MonitorWriter&)
{
    Called("threads");
}
void CmdHandles(u64, MonitorWriter&)
{
    Called("handles");
}
void CmdVm(u64, MonitorWriter&)
{
    Called("vm");
}
void CmdMods(u64, MonitorWriter&)
{
    Called("mods");
}
void CmdWin(MonitorWriter&)
{
    Called("win");
}
void CmdWin32(u64, MonitorWriter&)
{
    Called("win32");
}
void CmdReg(const char* args, MonitorWriter&)
{
    Called("reg");
    Called(args);
}
} // namespace mon_internal

namespace
{
constexpr u32 kMaxArgs = 8;

#include "w3eg3_mon_tokenize.inc"
#include "w3eg3_mon_rest_after.inc"
#include "w3eg3_mon_eq.inc"
#include "w3eg3_mon_parse_u64.inc"

void Usage(MonitorWriter&)
{
    Called("usage");
}

#include "w3eg3_mon_stop_unavailable.inc"

void CmdProbe(u32, const char**, MonitorWriter&)
{
    Called("probe");
}
void CmdKdbg(u32, const char**, MonitorWriter&)
{
    Called("kdbg");
}
void CmdWatch(u32, const char**, MonitorWriter&)
{
    Called("watch");
}
void CmdTrip(u32, const char**, MonitorWriter&)
{
    Called("trip");
}
void CmdDump(MonitorWriter&)
{
    Called("dump");
}
} // namespace

#include "w3eg3_mon_dispatch.inc"
} // namespace duetos::diag

// ---- B42: sysmon sample push ------------------------------------------------
namespace duetos::drivers::video
{
void CompositorLock()
{
    ++g_comp_depth;
}
void CompositorUnlock()
{
    --g_comp_depth;
}
} // namespace duetos::drivers::video

namespace duetos::apps::sysmon
{
void SysmonTick();

namespace
{
// Mirror of the one State field SysmonTick reads.
struct State
{
    bool initted;
};
State g_state{};

// The ring push the render walks under the compositor lock.
void PushNewSample()
{
    ++g_pushes;
    if (g_comp_depth != 1)
        ++g_pushes_unlocked;
}
} // namespace

#include "w3eg3_sysmon_tick.inc"
} // namespace duetos::apps::sysmon

// ---- B47: runtime-checker scan serialisation --------------------------------
namespace duetos::sched
{
struct Task;
struct Mutex
{
    int held;
};
Task* CurrentTask()
{
    static int dummy = 0;
    return g_task_present ? reinterpret_cast<Task*>(&dummy) : nullptr;
}
void MutexLock(Mutex* m)
{
    ++g_mutex_lock_calls;
    ++m->held;
}
bool MutexTryLock(Mutex* m)
{
    if (m->held != 0)
        return false;
    ++m->held;
    return true;
}
void MutexUnlock(Mutex* m)
{
    --m->held;
}
} // namespace duetos::sched

namespace duetos::core
{
namespace
{
constinit bool g_scan_from_heartbeat = false;
constinit sched::Mutex g_scan_lock{};

#include "w3eg3_rc_scan_lock_scope.inc"

// One scan pass. Under the scheduler it must run holding g_scan_lock.
u64 RuntimeCheckerScanLocked()
{
    ++g_scans;
    g_last_scan_from_heartbeat = g_scan_from_heartbeat;
    if (g_task_present && g_scan_lock.held != 1)
        ++g_scans_unlocked;
    return 0;
}
} // namespace

#include "w3eg3_rc_scan.inc"
#include "w3eg3_rc_tick.inc"
} // namespace duetos::core

namespace
{
using namespace duetos;

struct Reply
{
    bool recognised;
    std::string text;
};

Reply Dispatch(const char* cmd, const diag::GdbMonitorStopContext* ctx)
{
    g_called.clear();
    static char buf[512];
    diag::MonitorWriter out(buf, sizeof(buf));
    const bool ok = diag::GdbMonitorDispatch(cmd, static_cast<u32>(std::strlen(cmd)), out, ctx);
    return {ok, std::string(out.Data())};
}

bool Has(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

// B23: at a complete stop the registry verb is refused, never dispatched.
void TestRegRefusedAtStop()
{
    const diag::GdbMonitorStopContext stop{1, 0x3, 0x3, true};
    const Reply at_stop = Dispatch("duet reg HKLM\\Software", &stop);
    EXPECT_TRUE(at_stop.recognised);
    EXPECT_EQ(g_called, std::string());
    EXPECT_TRUE(Has(at_stop.text, "reg: unavailable at stop (registry lookup takes a spinlock"));

    // Outside a stop (the boot self-test path) the lookup runs with its args.
    const Reply boot = Dispatch("duet reg HKLM\\Software", nullptr);
    EXPECT_TRUE(boot.recognised);
    EXPECT_EQ(g_called, std::string("reg HKLM\\Software "));
}

// The other verbs with no no-wait API stay refused at a stop; the
// stop-safe ones still run.
void TestStopGateTable()
{
    const diag::GdbMonitorStopContext stop{1, 0x3, 0x3, true};
    for (const char* verb : {"win", "watch", "trip", "dump"})
    {
        const std::string cmd = std::string("duet ") + verb;
        const Reply r = Dispatch(cmd.c_str(), &stop);
        EXPECT_EQ(g_called, std::string());
        EXPECT_TRUE(Has(r.text, ": unavailable at stop ("));
    }
    (void)Dispatch("duet ps", &stop);
    EXPECT_EQ(g_called, std::string("ps "));
    (void)Dispatch("duet caps 7", &stop);
    EXPECT_EQ(g_called, std::string("caps "));

    // An incomplete rendezvous refuses everything but help, naming the
    // missing CPUs.
    const diag::GdbMonitorStopContext partial{2, 0x7, 0x3, false};
    const Reply r = Dispatch("duet ps", &partial);
    EXPECT_EQ(g_called, std::string());
    EXPECT_TRUE(Has(r.text, "ps: unavailable at stop (rendezvous incomplete; missing=0x4)"));
    EXPECT_FALSE(Dispatch("info registers", &stop).recognised);
}

// B42: the ticker's sample push runs under the compositor lock.
void TestSysmonTickTakesCompositorLock()
{
    g_pushes = 0;
    g_pushes_unlocked = 0;
    apps::sysmon::g_state.initted = false;
    apps::sysmon::SysmonTick();
    EXPECT_EQ(g_pushes, 0);
    EXPECT_EQ(g_comp_depth, 0);
    apps::sysmon::g_state.initted = true;
    apps::sysmon::SysmonTick();
    apps::sysmon::SysmonTick();
    EXPECT_EQ(g_pushes, 2);
    EXPECT_EQ(g_pushes_unlocked, 0);
    EXPECT_EQ(g_comp_depth, 0);
}

void ResetScan()
{
    g_task_present = true;
    g_mutex_lock_calls = 0;
    g_scans = 0;
    g_scans_unlocked = 0;
    g_last_scan_from_heartbeat = false;
    core::g_scan_lock.held = 0;
    core::g_scan_from_heartbeat = false;
}

// B47: a forced scan waits for the lock; the heartbeat skips a beat while
// one runs, and brackets its own scan only under the lock.
void TestScanSerialisation()
{
    ResetScan();
    (void)core::RuntimeCheckerScan();
    EXPECT_EQ(g_mutex_lock_calls, 1);
    EXPECT_EQ(g_scans, 1);
    EXPECT_FALSE(g_last_scan_from_heartbeat);
    EXPECT_EQ(core::g_scan_lock.held, 0);

    core::g_scan_lock.held = 1; // a forced scan on another task holds it
    core::RuntimeCheckerTick();
    EXPECT_EQ(g_scans, 1); // beat skipped, not stalled
    EXPECT_EQ(g_mutex_lock_calls, 1);
    EXPECT_FALSE(core::g_scan_from_heartbeat);
    EXPECT_EQ(core::g_scan_lock.held, 1);

    core::g_scan_lock.held = 0;
    core::RuntimeCheckerTick();
    EXPECT_EQ(g_scans, 2);
    EXPECT_TRUE(g_last_scan_from_heartbeat);
    EXPECT_FALSE(core::g_scan_from_heartbeat);
    EXPECT_EQ(core::g_scan_lock.held, 0);
    EXPECT_EQ(g_scans_unlocked, 0);
}

// Before the scheduler has a current task nothing can race: both entry
// points scan without touching the mutex.
void TestScanBeforeScheduler()
{
    ResetScan();
    g_task_present = false;
    (void)core::RuntimeCheckerScan();
    core::RuntimeCheckerTick();
    EXPECT_EQ(g_scans, 2);
    EXPECT_EQ(g_mutex_lock_calls, 0);
    EXPECT_EQ(core::g_scan_lock.held, 0);
}

} // namespace

int main()
{
    TestRegRefusedAtStop();
    TestStopGateTable();
    TestSysmonTickTakesCompositorLock();
    TestScanSerialisation();
    TestScanBeforeScheduler();
    return duetos_host_test::finish_main("diag_stop_safe_locks_g3");
}
