// Policy engine (kernel/security/policy.cpp) against modes that other code
// changes behind its back: `guard off`, the Control Center toggle and the
// runtime checker set a subsystem's mode directly. `policy set production`
// must still produce the Production modes, and PolicyCurrent must report the
// modes in force. The real policy.cpp runs; the four subsystems are doubles.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "security/event_ring.h"
#include "security/policy.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <string>

using duetos::u32;
using duetos::u64;
using duetos::drivers::storage::WriteGuardMode;
using duetos::security::Mode;
using duetos::security::PersistenceMode;
using duetos::security::PolicyProfile;
using duetos::security::PolicySnapshot;

namespace
{
Mode g_guard = Mode::Enforce;
PersistenceMode g_persistence = PersistenceMode::Advisory;
WriteGuardMode g_block = WriteGuardMode::Deny;
WriteGuardMode g_owned = WriteGuardMode::Advisory;
int g_guard_sets = 0;
int g_lock_depth = 0;
int g_calls_under_lock = 0;
bool g_guard_refuses = false;
std::string g_serial;

void NoteCall()
{
    if (g_lock_depth != 0)
        ++g_calls_under_lock;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    NoteCall();
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_lock_depth;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_lock_depth;
}
} // namespace duetos::sync

namespace duetos::time
{
u64 MonotonicNs()
{
    return 5;
}
} // namespace duetos::time

namespace duetos::drivers::storage
{
WriteGuardMode BlockWriteGuardMode()
{
    return g_block;
}
void BlockWriteGuardSetMode(WriteGuardMode m)
{
    NoteCall();
    g_block = m;
}
WriteGuardMode BlockOwnedWriteMode()
{
    return g_owned;
}
void BlockOwnedWriteSetMode(WriteGuardMode m)
{
    NoteCall();
    g_owned = m;
}
} // namespace duetos::drivers::storage

namespace duetos::security
{
Mode GuardMode()
{
    return g_guard;
}
void SetGuardMode(Mode m)
{
    NoteCall();
    ++g_guard_sets;
    if (!g_guard_refuses)
        g_guard = m;
}
const char* GuardModeName(Mode)
{
    return "mode";
}
PersistenceMode PersistenceModeRead()
{
    return g_persistence;
}
void PersistenceSetMode(PersistenceMode m)
{
    NoteCall();
    g_persistence = m;
}
void EventRingPublishKind(EventKind, u32, u64, u64, const char*)
{
    NoteCall();
}
} // namespace duetos::security

// The `policy` command itself, verbatim from shell_security.cpp.
namespace duetos::core::shell::internal
{
std::string g_console;
int g_exit = 0;
bool StrEq(const char* a, const char* b)
{
    return std::string(a) == b;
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
void ShellSetExit(int code)
{
    g_exit = code;
}
bool RequireAdmin(const char*)
{
    return true;
}
#include "plm_cmd_policy.inc"
} // namespace duetos::core::shell::internal

namespace
{
using namespace duetos::security;

void Boot()
{
    g_guard = Mode::Enforce;
    g_persistence = PersistenceMode::Advisory;
    g_block = WriteGuardMode::Deny;
    g_owned = WriteGuardMode::Advisory;
    g_guard_refuses = false;
    PolicyInit();
}

void ExpectProduction()
{
    EXPECT_TRUE(g_guard == Mode::Enforce);
    EXPECT_TRUE(g_persistence == PersistenceMode::Deny);
    EXPECT_TRUE(g_block == WriteGuardMode::Deny);
    EXPECT_TRUE(g_owned == WriteGuardMode::Deny);
}

void TestSetProductionAfterADirectChange()
{
    Boot();
    SetGuardMode(Mode::Off); // `guard off`
    PolicySet(PolicyProfile::Production, 0);
    ExpectProduction();

    // Again with Production already the profile, for every subsystem.
    g_guard = Mode::Advisory;
    g_persistence = PersistenceMode::Advisory;
    g_block = WriteGuardMode::Off;
    g_owned = WriteGuardMode::Off;
    PolicySet(PolicyProfile::Production, 0);
    ExpectProduction();
}

void TestCurrentReportsLiveModes()
{
    Boot();
    PolicySet(PolicyProfile::Production, 9);
    SetGuardMode(Mode::Off);
    g_block = WriteGuardMode::Advisory;
    const PolicySnapshot s = PolicyCurrent();
    EXPECT_TRUE(s.guard_mode == Mode::Off);
    EXPECT_TRUE(s.write_guard_mode == WriteGuardMode::Advisory);
    // Who chose the profile, and which, is still the stored record.
    EXPECT_TRUE(s.profile == PolicyProfile::Production);
    EXPECT_EQ(s.applied_by_pid, 9u);
    EXPECT_EQ(s.applied_at_uptime_ns, u64{5});
}

// No setter runs for a mode that is already right.
void TestUnchangedModeIsNotSetAgain()
{
    Boot();
    PolicySet(PolicyProfile::Production, 0);
    const int sets = g_guard_sets;
    PolicySet(PolicyProfile::Forensic, 0);
    EXPECT_EQ(g_guard_sets, sets);
}

void TestSelfTestStillRestores()
{
    Boot();
    g_guard = Mode::Advisory;
    g_serial.clear();
    PolicySelfTest();
    EXPECT_TRUE(g_serial.find("[policy] self-test PASS") != std::string::npos);
    EXPECT_TRUE(g_guard == Mode::Advisory);
    EXPECT_TRUE(g_persistence == PersistenceMode::Advisory);
    EXPECT_TRUE(g_block == WriteGuardMode::Deny);
    EXPECT_TRUE(g_owned == WriteGuardMode::Advisory);
    EXPECT_TRUE(PolicyCurrent().profile == PolicyProfile::Default);
}

std::string RunPolicy(const char* sub, const char* arg)
{
    namespace shell = duetos::core::shell::internal;
    char cmd[] = "policy";
    std::string s = sub;
    std::string a = arg;
    char* argv[] = {cmd, s.data(), a.data()};
    shell::g_console.clear();
    shell::g_exit = 0;
    shell::CmdPolicy(a.empty() ? 2 : 3, argv);
    return shell::g_console;
}

// What the user is told: the modes in force, that they are not the profile's
// any more, and a failure when a subsystem did not take its mode.
void TestPolicyCommand()
{
    Boot();
    EXPECT_TRUE(RunPolicy("set", "production").find("POLICY SET TO Production") != std::string::npos);
    EXPECT_TRUE(RunPolicy("show", "").find("Production\n") != std::string::npos);
    g_block = WriteGuardMode::Off;
    const std::string shown = RunPolicy("show", "");
    EXPECT_TRUE(shown.find("Production (modified)") != std::string::npos);
    EXPECT_TRUE(shown.find("BLOCKGUARD     : OFF") != std::string::npos);

    SetGuardMode(Mode::Off);
    g_guard_refuses = true;
    const std::string failed = RunPolicy("set", "production");
    EXPECT_TRUE(failed.find("POLICY SET TO") == std::string::npos);
    EXPECT_TRUE(failed.find("FAILED") != std::string::npos);
    EXPECT_EQ(duetos::core::shell::internal::g_exit, 1);
    g_guard_refuses = false;
}
} // namespace

int main()
{
    TestPolicyCommand();
    TestSetProductionAfterADirectChange();
    TestCurrentReportsLiveModes();
    TestUnchangedModeIsNotSetAgain();
    TestSelfTestStillRestores();
    EXPECT_EQ(g_calls_under_lock, 0);
    return ::duetos_host_test::finish_main("policy_live_modes");
}
