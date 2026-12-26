// `secevents`: the dump of the security event ring (kernel/security/
// event_ring.cpp, compiled as it is). Serial output is slow (about 87 us a
// character at 115200 baud), so no byte may go out while the ring's spinlock,
// which every publisher takes, is held with interrupts off.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "security/auth.h"
#include "security/cap_audit.h"
#include "security/event_ring.h"
#include "shell/shell_internal.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::security::EventKind;

namespace
{
int g_lock_depth = 0;
u64 g_writes_under_lock = 0;
u64 g_acquires = 0;
std::string g_serial;
std::function<void()> g_on_write; // runs after a serial write outside the lock

void Out(const std::string& s)
{
    g_serial += s;
    if (g_lock_depth != 0)
    {
        ++g_writes_under_lock;
        return;
    }
    if (g_on_write)
        g_on_write();
}

std::size_t CountOf(const std::string& text, const std::string& what)
{
    std::size_t n = 0;
    for (std::size_t at = text.find(what); at != std::string::npos; at = text.find(what, at + 1))
        ++n;
    return n;
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    Out(s);
}
void SerialWriteHex(u64 v)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    Out(buf);
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    if (g_lock_depth != 0)
    {
        std::fprintf(stderr, "FAIL: the ring lock was taken twice\n");
        std::exit(1);
    }
    ++g_lock_depth;
    ++g_acquires;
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
    return 77;
}
} // namespace duetos::time

// What the cap-denial ring holds for `caplog`.
namespace duetos::security
{
std::vector<CapAuditDenialRecord> g_denials;
u64 g_denial_copies = 0;
u64 CapAuditCopyRecentDenials(CapAuditDenialRecord* out, u64 out_cap)
{
    ++g_denial_copies;
    u64 n = 0;
    for (; n < out_cap && n < g_denials.size(); ++n)
        out[n] = g_denials[n];
    return n;
}
u64 CapAuditCallCount()
{
    return 4242;
}
u64 CapAuditDenyCount()
{
    return g_denials.size();
}
u64 CapAuditDenialDropCount()
{
    return 0;
}
} // namespace duetos::security
namespace duetos::core
{
const char* CapName(Cap)
{
    return "FsWrite";
}
} // namespace duetos::core

// The `secevents` command itself, verbatim from shell_security.cpp.
namespace duetos::core
{
AuthChannel g_line = AuthChannel::Local;
bool g_admin = true;
} // namespace duetos::core
namespace duetos::core::shell::internal
{
std::string g_console;
int g_exit = 0;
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
    return g_admin;
}
AuthChannel ShellLineChannel()
{
    return g_line;
}
void WriteU64Dec(u64 v)
{
    g_console += std::to_string(v);
}
#include "sed_cmd_caplog.inc"
#include "sed_cmd_secevents.inc"
} // namespace duetos::core::shell::internal

namespace
{
using namespace duetos::security;

void Fill(u32 count)
{
    EventRingInit();
    for (u32 i = 0; i < count; ++i)
    {
        char tag[16];
        std::snprintf(tag, sizeof(tag), "ev%u", i + 1);
        EventRingPublishKind(i % 4 == 0 ? EventKind::AuthLoginFailure : EventKind::ImageWarned, i, 0, 0, tag);
    }
    g_serial.clear();
    g_writes_under_lock = 0;
}

void TestNoSerialOutputUnderTheLock()
{
    Fill(256);
    EventRingDumpRecent(256);
    EXPECT_EQ(g_writes_under_lock, u64{0});
    EXPECT_EQ(CountOf(g_serial, " tag=\"ev"), std::size_t{256});
    EXPECT_TRUE(g_serial.find("tag=\"ev1\"") < g_serial.find("tag=\"ev256\""));

    // Only the newest N, also once the ring has wrapped.
    Fill(300);
    EventRingDumpRecent(3);
    EXPECT_EQ(g_writes_under_lock, u64{0});
    EXPECT_EQ(CountOf(g_serial, " tag=\"ev"), std::size_t{3});
    EXPECT_TRUE(g_serial.find("tag=\"ev298\"") != std::string::npos);
    EXPECT_TRUE(g_serial.find("tag=\"ev300\"") != std::string::npos);

    // An empty ring prints its header and nothing else.
    Fill(0);
    EventRingDumpRecent(32);
    EXPECT_EQ(CountOf(g_serial, " tag=\""), std::size_t{0});
}

// The batched copy. Written against a dependent name, so this file also
// compiles (and fails) against a kernel that has no such function.
template <typename Kind> void TestBatchedCopy(Kind kind)
{
    if constexpr (requires(Event* out) { EventRingCopyRecent(u64{1}, kind, out, 8u); })
    {
        Fill(256);
        Event out[8] = {};
        u64 from = 0;
        u32 total = 0;
        for (;;)
        {
            const auto got = EventRingCopyRecent(from, kind, out, 8u);
            EXPECT_EQ(got.lost, u64{0});
            if (got.copied == 0)
                break;
            for (u32 i = 0; i < got.copied; ++i)
            {
                EXPECT_TRUE(out[i].kind == EventKind::AuthLoginFailure);
                EXPECT_TRUE(out[i].seq >= from);
            }
            EXPECT_TRUE(got.next_seq > from);
            total += got.copied;
            from = got.next_seq;
        }
        EXPECT_EQ(total, 64u);

        // Overwritten between two batches: counted, not repeated.
        Fill(256);
        const auto first = EventRingCopyRecent(1, static_cast<Kind>(EventKind::Count), out, 8u);
        EXPECT_EQ(first.copied, 8u);
        EXPECT_EQ(first.next_seq, u64{9});
        for (u32 i = 0; i < 20; ++i) // overwrites seq 1..20
            EventRingPublishKind(EventKind::ImageWarned, 0, 0, 0, "new");
        const auto second = EventRingCopyRecent(first.next_seq, static_cast<Kind>(EventKind::Count), out, 8u);
        EXPECT_EQ(second.lost, u64{12}); // seq 9..20
        EXPECT_EQ(out[0].seq, u64{21});
    }
    else
    {
        std::fprintf(stderr, "EventRingCopyRecent does not exist\n");
        EXPECT_TRUE(false);
    }
}

// Events arrive while the dump prints: the lines it could not copy any more
// are reported, none is printed twice, and the dump ends.
void TestPublishDuringTheDump()
{
    Fill(256);
    int budget = 5000;
    g_on_write = [&budget]
    {
        // Faster than the dump, so it is overtaken.
        for (int i = 0; i < 3 && budget > 0; ++i, --budget)
            EventRingPublishKind(EventKind::ImageWarned, 0, 0, 0, "late");
    };
    EventRingDumpRecent(256);
    g_on_write = nullptr;
    EXPECT_EQ(g_writes_under_lock, u64{0});
    for (u32 i = 1; i <= 256; ++i)
    {
        const std::string tag = "tag=\"ev" + std::to_string(i) + "\"";
        EXPECT_TRUE(CountOf(g_serial, tag) <= 1);
    }
    // One write per line: at most 256 lines plus header and trailer, so the
    // late events cannot extend the dump.
    EXPECT_TRUE(CountOf(g_serial, " tag=\"") <= 256);
    EXPECT_TRUE(CountOf(g_serial, " tag=\"ev") < 256);
    EXPECT_TRUE(g_serial.find("overwritten") != std::string::npos);
    EXPECT_TRUE(g_serial.find("any kind") == std::string::npos);
    EXPECT_EQ(CountOf(g_serial, "late"), std::size_t{0});

    // With a filter the overwritten events may all be of other kinds, and the
    // line says so.
    Fill(256);
    budget = 5000;
    g_on_write = [&budget]
    {
        for (int i = 0; i < 10 && budget > 0; ++i, --budget)
            EventRingPublishKind(EventKind::ImageWarned, 0, 0, 0, "late");
    };
    EventRingDumpRecent(0, EventKind::AuthLoginFailure);
    g_on_write = nullptr;
    EXPECT_TRUE(g_serial.find("overwritten") != std::string::npos);
    EXPECT_TRUE(g_serial.find("any kind") != std::string::npos);
}

// kind= on the command line.
template <typename Kind> void TestKindByName(Kind)
{
    if constexpr (requires(Kind* out) { EventKindFromName("AuthLoginFailure", out); })
    {
        for (u32 i = 1; i < static_cast<u32>(EventKind::Count); ++i)
        {
            Kind kind = EventKind::None;
            EXPECT_TRUE(EventKindFromName(EventKindName(static_cast<EventKind>(i)), &kind));
            EXPECT_TRUE(kind == static_cast<EventKind>(i));
        }
        Kind kind = EventKind::None;
        EXPECT_TRUE(EventKindFromName("authloginfailure", &kind)); // typed at a shell
        EXPECT_FALSE(EventKindFromName("AuthLogin", &kind));
        EXPECT_FALSE(EventKindFromName("", &kind));
    }
    else
    {
        std::fprintf(stderr, "EventKindFromName does not exist\n");
        EXPECT_TRUE(false);
    }
}

std::string RunCommand(std::vector<std::string> args)
{
    namespace shell = duetos::core::shell::internal;
    args.insert(args.begin(), "secevents");
    std::vector<char*> argv;
    for (std::string& a : args)
        argv.push_back(a.data());
    shell::g_console.clear();
    shell::g_exit = 0;
    g_serial.clear();
    shell::CmdSecEvents(static_cast<u32>(argv.size()), argv.data());
    return shell::g_console;
}

void TestCommand()
{
    using duetos::core::AuthChannel;
    namespace shell = duetos::core::shell::internal;
    Fill(256); // 64 of them AuthLoginFailure
    EXPECT_EQ(CountOf(RunCommand({}), " tag=\"ev"), std::size_t{32});
    EXPECT_EQ(CountOf(g_serial, " tag=\"ev"), std::size_t{32});
    EXPECT_EQ(CountOf(RunCommand({"kind=AuthLoginFailure", "5"}), " kind=AuthLoginFailure "), std::size_t{5});
    EXPECT_EQ(CountOf(shell::g_console, " tag=\"ev"), std::size_t{5});
    EXPECT_EQ(CountOf(RunCommand({"0", "kind=AuthLoginFailure"}), " tag=\"ev"), std::size_t{64});

    // On a COM1 shell the console is COM1: one copy.
    duetos::core::g_line = AuthChannel::Serial;
    EXPECT_EQ(CountOf(RunCommand({"3"}), " tag=\"ev"), std::size_t{3});
    EXPECT_TRUE(g_serial.empty());
    duetos::core::g_line = AuthChannel::Local;

    // Mistakes are errors, not a default dump.
    EXPECT_TRUE(RunCommand({"kind=Nope"}).find("  AuthLoginFailure\n") != std::string::npos);
    EXPECT_EQ(shell::g_exit, 1);
    for (const char* bad : {"5x", "", "AuthLoginFailure", "99999999999999999999999"})
    {
        EXPECT_TRUE(RunCommand({bad}).find("USAGE") != std::string::npos);
        EXPECT_EQ(shell::g_exit, 1);
    }

    // The lines name accounts.
    duetos::core::g_admin = false;
    EXPECT_TRUE(RunCommand({"3"}).empty());
    EXPECT_TRUE(g_serial.empty());
    duetos::core::g_admin = true;

    // A tag cannot carry terminal control bytes.
    Fill(0);
    EventRingPublishKind(EventKind::CanaryTouch, 0, 0, 0, "a\x1b[2J\nb");
    EXPECT_TRUE(RunCommand({}).find("tag=\"a?[2J?b\"") != std::string::npos);
}

// `caplog` lists which process was refused which capability in which
// syscall, for every process on the machine: an admin's view, like
// `cap-audit` and `secevents`.
std::string RunCaplog(std::vector<std::string> args)
{
    namespace shell = duetos::core::shell::internal;
    args.insert(args.begin(), "caplog");
    std::vector<char*> argv;
    for (std::string& a : args)
        argv.push_back(a.data());
    shell::g_console.clear();
    shell::g_exit = 0;
    shell::CmdCaplog(static_cast<u32>(argv.size()), argv.data());
    return shell::g_console;
}

void TestCaplogIsAnAdminCommand()
{
    namespace sec = duetos::security;
    sec::g_denials.clear();
    for (u64 i = 0; i < 300; ++i)
    {
        sec::CapAuditDenialRecord r{};
        r.sequence = 9000 + i;
        r.proc_id = 31337;
        r.syscall_number = 77;
        sec::g_denials.push_back(r);
    }

    // No admin session on this line: nothing of the ring, not even its
    // counters, and the ring is not read. With every argument shape.
    duetos::core::g_admin = false;
    for (const std::vector<std::string>& args :
         {std::vector<std::string>{}, {"1"}, {"256"}, {"18446744073709551615"}, {"x"}, {""}})
    {
        sec::g_denial_copies = 0;
        const std::string out = RunCaplog(args);
        EXPECT_TRUE(out.find("31337") == std::string::npos);
        EXPECT_TRUE(out.find("9000") == std::string::npos);
        EXPECT_TRUE(out.find("4242") == std::string::npos);
        EXPECT_TRUE(out.find("FsWrite") == std::string::npos);
        EXPECT_EQ(sec::g_denial_copies, 0u);
    }

    // An admin line gets the table: default 32 rows, at most 256.
    duetos::core::g_admin = true;
    EXPECT_EQ(CountOf(RunCaplog({}), "  31337  77  FsWrite\n"), std::size_t{32});
    EXPECT_EQ(CountOf(RunCaplog({"1"}), "  31337  "), std::size_t{1});
    EXPECT_EQ(CountOf(RunCaplog({"256"}), "  31337  "), std::size_t{256});
    EXPECT_EQ(CountOf(RunCaplog({"257"}), "  31337  "), std::size_t{256});
    EXPECT_EQ(CountOf(RunCaplog({"18446744073709551616"}), "  31337  "), std::size_t{256});
    EXPECT_TRUE(RunCaplog({"0"}).find("NO DENIALS") != std::string::npos);
    EXPECT_TRUE(RunCaplog({"7x"}).find("USAGE") != std::string::npos);
    EXPECT_TRUE(RunCaplog({"4"}).find("calls=4242") != std::string::npos);
    sec::g_denials.clear();
    EXPECT_TRUE(RunCaplog({}).find("NO DENIALS") != std::string::npos);
}
} // namespace

int main()
{
    TestCommand();
    TestCaplogIsAnAdminCommand();
    TestNoSerialOutputUnderTheLock();
    TestBatchedCopy(EventKind::AuthLoginFailure);
    TestPublishDuringTheDump();
    TestKindByName(EventKind::None);
    return ::duetos_host_test::finish_main("security_event_dump");
}
