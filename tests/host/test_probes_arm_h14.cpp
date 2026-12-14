// tests/host/test_probes_arm_h14.cpp
//
// Regression test for deep-pass triage H14 / U29 in
// `kernel/debug/probes.cpp`: `ProbeSetArm` accepted `ProbeArm::ArmedSuspend`
// (and the shell's `probe arm <name> --suspend` set it), but a static probe
// has no trap frame to park the task from, so the fire path only logged a
// "not implemented" warning. ProbeSetArm now refuses every state other than
// Disarmed / ArmedLog and leaves the probe unchanged.

#include "host_test_helper.h"

#include "debug/probes.h"
#include "log/klog.h"
#include "time/tick.h"

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::time
{
u64 TickCount()
{
    return 1u;
}
} // namespace duetos::time

namespace
{

namespace dbg = duetos::debug;
using duetos::u64;

dbg::ProbeInfo InfoFor(dbg::ProbeId id)
{
    dbg::ProbeInfo infos[static_cast<u64>(dbg::ProbeId::kCount)] = {};
    const u64 n = dbg::ProbeList(infos, static_cast<u64>(dbg::ProbeId::kCount));
    EXPECT_EQ(n, static_cast<u64>(dbg::ProbeId::kCount));
    return infos[static_cast<u64>(id)];
}

void TestArmedSuspendIsRefused()
{
    dbg::ProbeInit();
    const dbg::ProbeId id = dbg::ProbeId::kPanicEnter; // defaults to ArmedLog
    EXPECT_EQ(InfoFor(id).arm, dbg::ProbeArm::ArmedLog);

    // Refused, and the probe keeps its previous state.
    EXPECT_FALSE(dbg::ProbeSetArm(id, dbg::ProbeArm::ArmedSuspend));
    EXPECT_EQ(InfoFor(id).arm, dbg::ProbeArm::ArmedLog);

    EXPECT_TRUE(dbg::ProbeSetArm(id, dbg::ProbeArm::Disarmed));
    EXPECT_EQ(InfoFor(id).arm, dbg::ProbeArm::Disarmed);
    EXPECT_FALSE(dbg::ProbeSetArm(id, dbg::ProbeArm::ArmedSuspend));
    EXPECT_EQ(InfoFor(id).arm, dbg::ProbeArm::Disarmed);

    // Out-of-range arm values and ids are refused too.
    EXPECT_FALSE(dbg::ProbeSetArm(id, static_cast<dbg::ProbeArm>(7)));
    EXPECT_FALSE(dbg::ProbeSetArm(dbg::ProbeId::kCount, dbg::ProbeArm::ArmedLog));

    // The supported states still work and a fire is counted.
    EXPECT_TRUE(dbg::ProbeSetArm(id, dbg::ProbeArm::ArmedLog));
    const u64 fires_before = InfoFor(id).fire_count;
    dbg::ProbeFire(id, 0x1234u, 0u);
    EXPECT_EQ(InfoFor(id).fire_count, fires_before + 1u);
}

} // namespace

int main()
{
    TestArmedSuspendIsRefused();
    return duetos_host_test::finish_main("test_probes_arm_h14");
}
