// The list of unresolved imports that kernel/loader/pe_loader.cpp keeps from
// the import binder to the spawner. Two CPUs may load two programs at once:
// each program must get the slots and names of its own imports, all of them,
// and nothing may be written past the list. DUETOS_IAT_MISS_PER_LOAD is set by
// CMake when the loader keeps the list per load; without it the test drives
// the shared list in the order two overlapping loads would.
#include "host_test_helper.h"

#include "loader/pe_loader.h"
#include "log/klog.h"
#include "proc/process.h"

#include <cstring>
#include <memory>
#include <string>
#include <thread>

namespace
{
duetos::u64 g_dropped_reported = 0;
}

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64 value, const char*, u32)
{
    g_dropped_reported = value;
}

#ifdef DUETOS_IAT_MISS_PER_LOAD
namespace
{
#include "pim_append.inc"
} // namespace
#include "pim_drain.inc"
struct Load
{
    std::unique_ptr<PeIatMissTable> table = std::make_unique<PeIatMissTable>();
    void Miss(u64 slot, const char* name) { StagedMissAppend(table.get(), slot, name); }
    void Drain(Process* p) { PeLoadDrainIatMisses(p, table.get()); }
};
#else
namespace
{
#include "pim_shared_list.inc"
#include "pim_append.inc"
} // namespace
#include "pim_drain.inc"
struct Load
{
    Load() { StagedMissReset(); }
    void Miss(u64 slot, const char* name) { StagedMissAppend(slot, name); }
    void Drain(Process* p) { PeLoadDrainIatMisses(p); }
};
#endif
} // namespace duetos::core

namespace
{
using namespace duetos;
using core::Process;

std::unique_ptr<Process> Program()
{
    auto p = std::make_unique<Process>();
    std::memset(static_cast<void*>(p.get()), 0, sizeof(Process));
    return p;
}

void TestTwoLoadsAtOnce()
{
    const auto a = Program();
    const auto b = Program();
    core::Load load_a;
    load_a.Miss(0x1000, "FromA");
    core::Load load_b;
    load_b.Miss(0x2000, "FromB");
    load_a.Drain(a.get());
    load_b.Drain(b.get());
    EXPECT_EQ(a->win32_iat_miss_count, 1u);
    EXPECT_EQ(a->win32_iat_misses[0].slot_va, 0x1000u);
    EXPECT_TRUE(std::strcmp(a->win32_iat_misses[0].name, "FromA") == 0);
    EXPECT_EQ(b->win32_iat_miss_count, 1u);
    EXPECT_EQ(b->win32_iat_misses[0].slot_va, 0x2000u);
    EXPECT_TRUE(std::strcmp(b->win32_iat_misses[0].name, "FromB") == 0);
}

#ifdef DUETOS_IAT_MISS_PER_LOAD
// Two threads fill their lists to the brim at the same time.
void TestTwoCpus()
{
    const auto run = [](u64 base)
    {
        const auto p = Program();
        core::Load load;
        for (u64 i = 0; i < Process::kWin32IatMissCap; ++i)
            load.Miss(base + i * 8, "Import");
        load.Drain(p.get());
        bool own = p->win32_iat_miss_count == Process::kWin32IatMissCap;
        for (u64 i = 0; i < p->win32_iat_miss_count; ++i)
            own = own && p->win32_iat_misses[i].slot_va == base + i * 8;
        return own;
    };
    bool one = false;
    std::thread other([&] { one = run(0x10000); });
    const bool two = run(0x90000);
    other.join();
    EXPECT_TRUE(one && two);
}

void TestEdges()
{
    for (const u64 misses : {u64{0}, u64{1}, u64{127}, u64{128}, u64{129}, u64{500}})
    {
        const auto p = Program();
        core::Load load;
        for (u64 i = 0; i < misses; ++i)
            load.Miss(i + 1, "f");
        g_dropped_reported = 0;
        load.Drain(p.get());
        const u64 kept = misses < 128 ? misses : 128;
        EXPECT_EQ(p->win32_iat_miss_count, kept);
        EXPECT_EQ(g_dropped_reported, misses - kept);
        if (kept != 0)
            EXPECT_EQ(p->win32_iat_misses[kept - 1].slot_va, kept);
        // Handed over once.
        load.Drain(p.get());
        EXPECT_EQ(p->win32_iat_miss_count, 0u);
    }
    const auto p = Program();
    core::Load load;
    load.Miss(1, nullptr);
    load.Miss(2, std::string(47, 'n').c_str());
    load.Miss(3, std::string(48, 'n').c_str());
    load.Drain(p.get());
    EXPECT_EQ(std::strlen(p->win32_iat_misses[0].name), 0u);
    EXPECT_EQ(std::strlen(p->win32_iat_misses[1].name), 47u);
    EXPECT_EQ(std::strlen(p->win32_iat_misses[2].name), 47u);
    // A load that could not get a list, and a spawn that has no process.
    core::StagedMissAppend(nullptr, 1, "f");
    core::PeLoadDrainIatMisses(p.get(), nullptr);
    EXPECT_EQ(p->win32_iat_miss_count, 0u);
    core::PeLoadDrainIatMisses(nullptr, load.table.get());
}
#endif

} // namespace

int main()
{
    TestTwoLoadsAtOnce();
#ifdef DUETOS_IAT_MISS_PER_LOAD
    TestTwoCpus();
    TestEdges();
#endif
    return duetos_host_test::finish_main("pe_iat_miss_owner");
}
