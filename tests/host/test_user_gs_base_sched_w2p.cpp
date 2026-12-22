// w2p (dp21 follow-up): the REAL sched.cpp users of the user GS-base ceiling,
// compiled from kernel/sched/sched.cpp against arch/x86_64/user_gs_base.h:
//   - SchedSetUserGsOverride stores an allowed base and refuses (stores
//     nothing, reports) a kernel-half or non-canonical one;
//   - SchedSanitizeEntryGsBase (the EnterUserMode* hook) clamps the same way;
//   - RestoreResumedUserSegmentBases, the resume half of the context switch,
//     loads the task's FS base and its resolved user GS base into the MSRs
//     of the CPU that runs it (pinned across a preempt + migrate at every
//     interrupt window), never loads a refused value, and reports a refusal
//     only after the pin is dropped and both MSRs are written. For a PE32
//     process it also loads the 32-bit user data selectors on that CPU, and
//     does so before FS_BASE, because loading FS clears the base.
#include "host_test_helper.h"

#include "arch/x86_64/user_gs_base.h"
#include "util/types.h"

#include <cstdio>

namespace duetos
{
namespace core
{
struct Process
{
    u64 user_gs_base;
    bool user_is_pe32 = false;
};
} // namespace core

namespace sched
{
struct Task
{
    u64 id;
    core::Process* process;
    u64 fs_base;
    u64 user_gs_base_override;
};
} // namespace sched

namespace cpu
{
struct PerCpu
{
    u32 cpu_id;
    sched::Task* current_task;
    u64 msr_fs_base;
    u64 msr_kernel_gs_base;
    bool pe32_segments = false;
};
} // namespace cpu

namespace debug
{
enum class ProbeId
{
    kUserGsBaseRefused,
};
} // namespace debug

namespace sim
{
bool g_if = true;
u32 g_running_cpu = 0;
cpu::PerCpu g_cpus[2] = {};
sched::Task* g_actual = nullptr;
sched::Task* g_switch_in = nullptr;
int g_fire_at = -1;
int g_windows = 0;
int g_migrations = 0;
int g_foreign_msr_writes = 0;

// Reports observed by the test: count, value, and the state at report time.
int g_reports = 0;
u64 g_reported_value = 0;
bool g_report_if = false;
bool g_report_after_msrs = false;
int g_msr_writes_since_reset = 0;
int g_segment_loads = 0;

void IrqWindow()
{
    if (!g_if)
    {
        return;
    }
    const int index = g_windows++;
    if (index != g_fire_at)
    {
        return;
    }
    // Real switch-ins rewrite both MSRs for the incoming task; modelled by
    // the test only through the task identity (the MSR values written by the
    // code under test are what is checked).
    const u32 dst = 1u - g_running_cpu;
    g_cpus[g_running_cpu].current_task = g_switch_in;
    g_cpus[dst].current_task = g_actual;
    g_running_cpu = dst;
    ++g_migrations;
}
} // namespace sim

namespace cpu
{
PerCpu* CurrentCpu()
{
    PerCpu* p = &sim::g_cpus[sim::g_running_cpu];
    sim::IrqWindow();
    return p;
}

class CurrentCpuPinned
{
  public:
    CurrentCpuPinned() : m_restore_if(sim::g_if)
    {
        sim::g_if = false;
        m_cpu = CurrentCpu();
    }
    ~CurrentCpuPinned()
    {
        if (m_restore_if)
        {
            sim::g_if = true;
            sim::IrqWindow();
        }
    }
    CurrentCpuPinned(const CurrentCpuPinned&) = delete;
    CurrentCpuPinned& operator=(const CurrentCpuPinned&) = delete;
    PerCpu* operator->() const { return m_cpu; }

  private:
    bool m_restore_if;
    PerCpu* m_cpu = nullptr;
};
} // namespace cpu

namespace arch
{
void WriteMsr(u32 msr, u64 value)
{
    cpu::PerCpu& self = sim::g_cpus[sim::g_running_cpu];
    if (self.current_task != sim::g_actual)
    {
        ++sim::g_foreign_msr_writes;
    }
    if (msr == 0xC0000100u)
    {
        self.msr_fs_base = value;
    }
    else if (msr == 0xC0000102u)
    {
        self.msr_kernel_gs_base = value;
    }
    ++sim::g_msr_writes_since_reset;
}

void LoadPe32DataSegments()
{
    cpu::PerCpu& self = sim::g_cpus[sim::g_running_cpu];
    self.pe32_segments = true;
    self.msr_fs_base = 0; // what a selector load does to the hidden base
    ++sim::g_segment_loads;
}
} // namespace arch
} // namespace duetos

#define KLOG_WARN_S(subsys, msg, label, str)                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(label);                                                                                                 \
        (void)(str);                                                                                                   \
    } while (0)
#define KLOG_WARN_V(subsys, msg, val)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)
#define KBP_PROBE_V(id, val)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(id);                                                                                                    \
        ++::duetos::sim::g_reports;                                                                                    \
        ::duetos::sim::g_reported_value = (val);                                                                       \
        ::duetos::sim::g_report_if = ::duetos::sim::g_if;                                                              \
        ::duetos::sim::g_report_after_msrs = ::duetos::sim::g_msr_writes_since_reset == 2;                             \
    } while (0)

namespace duetos::sched
{
constinit bool g_user_gs_refused_warned = false;
#include "w2p_gs_report.inc"
#include "w2p_gs_set_override.inc"
#include "w2p_gs_sanitize_entry.inc"
#include "w2p_gs_restore.inc"
} // namespace duetos::sched

namespace
{
using duetos::u64;
using duetos::core::Process;
using duetos::sched::Task;
namespace sim = duetos::sim;

constexpr u64 kTeb = 0x000000007FFDE000ULL;
constexpr u64 kThreadTeb = 0x0000000068A00000ULL;
constexpr u64 kKernelPerCpu = 0xFFFFFFFF8697D590ULL;
constexpr u64 kNonCanonical = 0x0000800000000000ULL;

void CheckSetter()
{
    Task t{5, nullptr, 0, 0};
    sim::g_reports = 0;
    EXPECT_TRUE(duetos::sched::SchedSetUserGsOverride(&t, kThreadTeb));
    EXPECT_EQ(t.user_gs_base_override, kThreadTeb);
    EXPECT_EQ(sim::g_reports, 0);

    EXPECT_FALSE(duetos::sched::SchedSetUserGsOverride(&t, kKernelPerCpu));
    EXPECT_EQ(t.user_gs_base_override, kThreadTeb); // nothing stored on refusal
    EXPECT_EQ(sim::g_reports, 1);
    EXPECT_EQ(sim::g_reported_value, kKernelPerCpu);

    EXPECT_FALSE(duetos::sched::SchedSetUserGsOverride(&t, kNonCanonical));
    EXPECT_EQ(t.user_gs_base_override, kThreadTeb);
    EXPECT_FALSE(duetos::sched::SchedSetUserGsOverride(nullptr, kThreadTeb));

    EXPECT_TRUE(duetos::sched::SchedSetUserGsOverride(&t, 0)); // 0 restores the process default
    EXPECT_EQ(t.user_gs_base_override, 0u);

    EXPECT_EQ(duetos::sched::SchedSanitizeEntryGsBase(kTeb), kTeb);
    EXPECT_EQ(duetos::sched::SchedSanitizeEntryGsBase(0), 0u);
    EXPECT_EQ(duetos::sched::SchedSanitizeEntryGsBase(kKernelPerCpu), 0u);
}

struct RestoreCase
{
    const char* name;
    u64 override_gs;
    u64 process_gs;
    bool has_process;
    u64 want_gs;
    bool want_report;
    bool pe32 = false;
};

void CheckRestoreCase(const RestoreCase& c)
{
    Process self_proc{c.process_gs, c.pe32};
    Process other_proc{0x7000};
    Task self{7, c.has_process ? &self_proc : nullptr, 0x1234000, c.override_gs};
    Task other{11, &other_proc, 0x9999000, 0x6000};
    Task idle{1, nullptr, 0, 0};

    int fired = 0;
    for (int fire = -1; fire < 16; ++fire)
    {
        sim::g_if = true;
        sim::g_running_cpu = 0;
        sim::g_cpus[0] = duetos::cpu::PerCpu{0, &self, 0, 0};
        sim::g_cpus[1] = duetos::cpu::PerCpu{1, &idle, 0, 0};
        sim::g_actual = &self;
        sim::g_switch_in = &other;
        sim::g_fire_at = fire;
        sim::g_windows = 0;
        sim::g_migrations = 0;
        sim::g_foreign_msr_writes = 0;
        sim::g_reports = 0;
        sim::g_msr_writes_since_reset = 0;
        sim::g_segment_loads = 0;

        duetos::sched::RestoreResumedUserSegmentBases();

        // The MSRs written by this call are on the CPU that executed the
        // writes, which is the CPU running `self` at that time.
        EXPECT_EQ(sim::g_foreign_msr_writes, 0);
        EXPECT_EQ(sim::g_msr_writes_since_reset, 2);
        bool found = false;
        for (const auto& cpu : sim::g_cpus)
        {
            if (cpu.msr_fs_base == self.fs_base)
            {
                found = true;
                EXPECT_EQ(cpu.msr_kernel_gs_base, c.want_gs);
                // The CPU may never have run a PE32 task before this one.
                EXPECT_EQ(cpu.pe32_segments, c.pe32);
            }
        }
        EXPECT_TRUE(found);
        EXPECT_EQ(sim::g_segment_loads, c.pe32 ? 1 : 0);
        EXPECT_EQ(sim::g_reports, c.want_report ? 1 : 0);
        if (c.want_report)
        {
            EXPECT_TRUE(sim::g_report_if);         // pin dropped before reporting
            EXPECT_TRUE(sim::g_report_after_msrs); // restore finished first
        }
        EXPECT_TRUE(sim::g_if);
        if (fire >= 0 && sim::g_migrations == 0)
        {
            break;
        }
        if (sim::g_migrations != 0)
        {
            ++fired;
        }
    }
    std::printf("%s: %d migration window(s) exercised\n", c.name, fired);
    EXPECT_TRUE(fired >= 1);
}

void CheckRestore()
{
    CheckRestoreCase({"thread override", kThreadTeb, kTeb, true, kThreadTeb, false});
    CheckRestoreCase({"process TEB", 0, kTeb, true, kTeb, false});
    CheckRestoreCase({"PE32 process", kThreadTeb, kTeb, true, kThreadTeb, false, true});
    CheckRestoreCase({"kernel task", 0, 0, false, 0, false});
    CheckRestoreCase({"refused override", kKernelPerCpu, kTeb, true, 0, true});
    CheckRestoreCase({"refused process base", 0, kNonCanonical, true, 0, true});
}
} // namespace

int main()
{
    CheckSetter();
    CheckRestore();
    return duetos_host_test::finish_main("user_gs_base_sched_w2p");
}
