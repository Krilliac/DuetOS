// Hosted ASan/TSan test for the per-process IOCP extended-ring budget
// (subsystems/win32/iocp_syscall.cpp IocpCreateForProcess, compiled verbatim
// via host_kernel_function against fakes). The admission check sums the
// rings already in the process's handle table and the new port only becomes
// visible there after creation + insert, so check and charge must be one
// critical section: otherwise two threads of one process can both pass the
// check against the same table and pin more than kIocpProcessRingBudget
// packets of kernel heap.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "ipc/iocp.h"

#include <atomic>
#include <chrono>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

using namespace duetos;

namespace duetos::core
{
// The extracted body names `::duetos::core::kCapSpawnThread`; the real enum
// lives in proc/process.h, which this fixture does not include.
enum TestCap : u32
{
    kCapSpawnThread = 5,
};
} // namespace duetos::core

namespace
{
constexpr u32 kPortsMax = 64;

struct FakeProcessState
{
    std::mutex table_lock; // the handle table's own (leaf) lock
    u32 ring_entries[kPortsMax] = {};
    u32 live = 0;
    std::atomic<u32> created{0};
};
FakeProcessState g_state;
ipc::IocpPort g_ports[kPortsMax];
std::atomic<u32> g_next_port{0};
} // namespace

#define KLOG_WARN_AV(...) ((void)0)
#define KLOG_INFO_AV(...) ((void)0)

namespace duetos::subsystems::win32
{
namespace
{
// Names as seen by the extracted bodies.
namespace sched
{
struct Mutex
{
    std::mutex m;
};
[[maybe_unused]] inline void MutexLock(Mutex* m)
{
    m->m.lock();
}
[[maybe_unused]] inline void MutexUnlock(Mutex* m)
{
    m->m.unlock();
}
} // namespace sched

namespace core
{
struct CapSet
{
};
struct Process
{
    static constexpr u64 kWin32IocpBase = 0x400;
    u64 pid = 7;
    int kobj_handles = 0;
    sched::Mutex iocp_ring_lock;
};
inline bool ProcessHasCap(const Process*, ::duetos::core::TestCap)
{
    return true;
}
inline void RecordSandboxDenial(::duetos::core::TestCap) {}
inline CapSet ProcessCapsSnapshot(const Process*)
{
    return {};
}
} // namespace core

namespace ipc
{
using ::duetos::ipc::IocpPort;
using ::duetos::ipc::IocpProcessRingAllowed;
using ::duetos::ipc::IocpRingChargeFor;
using ::duetos::ipc::kIocpProcessRingBudget;
using ::duetos::ipc::KObject;
using ::duetos::ipc::KObjectType;
using Handle = u32;

inline std::optional<IocpPort*> IocpCreateWithCapacity(u32 capacity)
{
    const u32 i = g_next_port.fetch_add(1);
    if (i >= kPortsMax)
        return std::nullopt;
    g_ports[i].capacity = capacity;
    // Allocation takes time; widen the window a racing creator can use.
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    return &g_ports[i];
}
inline u64 HandleRightsForProcess(KObjectType, const core::CapSet&)
{
    return 0;
}
inline std::optional<Handle> HandleTableInsert(int&, KObject* obj, u64)
{
    std::lock_guard<std::mutex> g(g_state.table_lock);
    if (g_state.live >= kPortsMax)
        return std::nullopt;
    const IocpPort* port = reinterpret_cast<const IocpPort*>(obj);
    g_state.ring_entries[g_state.live++] = IocpRingChargeFor(port->capacity);
    return g_state.live;
}
inline bool HandleEncodeTagged(Handle h, u32 base, u64* out)
{
    *out = (static_cast<u64>(h) << 12) | base;
    return true;
}
inline int HandleTableRemove(int&, Handle)
{
    return 0;
}
inline void KObjectRelease(KObject*) {}
} // namespace ipc

// Rings the process holds (the real one snapshots kobj_handles).
u64 ProcessIocpRingEntries(core::Process*)
{
    std::lock_guard<std::mutex> g(g_state.table_lock);
    u64 total = 0;
    for (u32 i = 0; i < g_state.live; ++i)
        total += g_state.ring_entries[i];
    return total;
}

#include "w32_iocp_create_locked.inc"
#include "w32_iocp_create_for_process.inc"

} // namespace

void RunRace()
{
    using ::duetos::ipc::IocpPort;
    // Every creator asks for a max-size ring; the budget admits exactly
    // kIocpProcessRingBudget / kMaxCapacity of them.
    const u64 admit = ::duetos::ipc::kIocpProcessRingBudget / IocpPort::kMaxCapacity;
    const u32 threads = static_cast<u32>(admit * 3);
    core::Process proc;
    std::atomic<bool> go{false};
    std::atomic<u32> ok{0};
    std::vector<std::thread> pool;
    for (u32 t = 0; t < threads; ++t)
    {
        pool.emplace_back(
            [&]()
            {
                while (!go.load())
                    std::this_thread::yield();
                if (IocpCreateForProcess(&proc, IocpPort::kMaxCapacity) > 0)
                    ok.fetch_add(1);
            });
    }
    go.store(true);
    for (auto& th : pool)
        th.join();
    EXPECT_EQ(static_cast<u64>(ok.load()), admit);
    EXPECT_TRUE(ProcessIocpRingEntries(&proc) <= ::duetos::ipc::kIocpProcessRingBudget);
    // Inline rings are never charged and never refused by the budget.
    EXPECT_TRUE(IocpCreateForProcess(&proc, 0) > 0);
}

} // namespace duetos::subsystems::win32

int main()
{
    duetos::subsystems::win32::RunRace();
    return duetos_host_test::finish_main("win32_iocp_ring_admission_race_wave26");
}
