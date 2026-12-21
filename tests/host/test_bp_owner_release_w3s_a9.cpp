// SPDX-License-Identifier: MIT
//
// Hosted regression test for hardware-breakpoint release at process exit
// (kernel/debug/breakpoints.cpp + kernel/proc/process.cpp, triage finding
// A-S15).
//
// SYS_BP_INSTALL (kCapDebug) arms a hardware watch tagged with the caller's
// pid. There are only four debug-register slots, and before the fix no
// process-exit path removed owned entries: a debug-capable process that
// exited with four watches installed made every later install fail with
// NoHwSlot for the rest of the boot, and a later process that reused the
// pid could remove (or inherit hits from) them.
//
// Compiled verbatim from the kernel (host_kernel_function): FindHwBySlot,
// AllocHwSlot, DropHwEntry and BpRemoveAllForOwner. The production wiring
// (TeardownProcessRuntimeResources calls BpRemoveAllForOwner) is checked
// against the kernel source.

#include "host_test_helper.h"

#include "debug/breakpoints.h"

#include <fstream>
#include <sstream>
#include <string>

namespace
{
int g_woken = 0;
int g_dr_cleared_unlocked = 0;
duetos::u32 g_dr_cleared_mask = 0;
} // namespace

#define KLOG_DEBUG_V(subsys, msg, v) ((void)(v))

namespace duetos::sync
{
struct SpinLock
{
    int held;
};
class SpinLockGuard
{
  public:
    explicit SpinLockGuard(SpinLock& lock) : m_lock(lock) { ++m_lock.held; }
    ~SpinLockGuard() { --m_lock.held; }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

  private:
    SpinLock& m_lock;
};
} // namespace duetos::sync

namespace duetos::mm
{
struct AddressSpace;
} // namespace duetos::mm

namespace duetos::sched
{
struct WaitQueue
{
    int waiters;
};
void WaitQueueWakeAll(WaitQueue*)
{
    ++g_woken;
}
} // namespace duetos::sched

namespace duetos::debug
{
namespace
{
constexpr usize kMaxHwSlots = 4;

// Mirror of the file-local BpEntry in breakpoints.cpp.
struct BpEntry
{
    u32 id;
    BpKind kind;
    BpLen len;
    u8 hw_slot;
    bool suspend_on_hit;
    u64 address;
    u64 hit_count;
    u64 owner_pid;
    u8 orig_byte;
    sched::WaitQueue wq;
    u64 stopped_task_id;
    arch::TrapFrame* stopped_frame;
    mm::AddressSpace* stopped_as;
    BpHitCallback on_hit;
};

sync::SpinLock g_lock{};
BpEntry g_hw_table[kMaxHwSlots]{};

void ClearDrSlot(u8 slot)
{
    if (g_lock.held == 0)
        ++g_dr_cleared_unlocked;
    g_dr_cleared_mask |= 1u << slot;
}

void PublishHwDrSnapshotLocked() {}

#include "w3sa9_bp_find_hw_by_slot.inc"
#include "w3sa9_bp_alloc_hw_slot.inc"
#include "w3sa9_bp_drop_hw_entry.inc"
} // namespace

#include "w3sa9_bp_remove_all_for_owner.inc"
} // namespace duetos::debug

namespace
{
using namespace duetos;
using namespace duetos::debug;

constexpr u64 kPidA = 7;
constexpr u64 kPidB = 9;

void Reset()
{
    for (auto& e : g_hw_table)
        e = {};
    g_lock.held = 0;
    g_woken = 0;
    g_dr_cleared_unlocked = 0;
    g_dr_cleared_mask = 0;
}

// The SYS_BP_INSTALL table effect: take a slot, tag it with the owner.
bool Install(u64 owner, u32 id)
{
    const int slot = AllocHwSlot();
    if (slot < 0)
        return false;
    for (auto& e : g_hw_table)
    {
        if (e.id == 0)
        {
            e = {};
            e.id = id;
            e.kind = BpKind::HwWrite;
            e.hw_slot = static_cast<u8>(slot);
            e.owner_pid = owner;
            e.address = 0x10000 + id;
            return true;
        }
    }
    return false;
}

// A process fills all four slots and exits: teardown frees them and the
// next process can install again.
void TestExitFreesAllSlots()
{
    Reset();
    for (u32 i = 0; i < 4; ++i)
        EXPECT_TRUE(Install(kPidA, 10 + i));
    EXPECT_FALSE(Install(kPidB, 20));
    EXPECT_EQ(BpRemoveAllForOwner(kPidA), 4u);
    EXPECT_EQ(g_dr_cleared_mask, 0xFu);
    EXPECT_EQ(g_dr_cleared_unlocked, 0);
    EXPECT_EQ(g_lock.held, 0);
    for (const auto& e : g_hw_table)
        EXPECT_EQ(e.id, 0u);
    EXPECT_TRUE(Install(kPidB, 20));
}

// Only the exiting owner's entries go: another process's and the kernel's
// stay armed in their slots.
void TestOtherOwnersUntouched()
{
    Reset();
    EXPECT_TRUE(Install(kPidA, 1));
    EXPECT_TRUE(Install(0, 2)); // kernel-owned (shell / self-test)
    EXPECT_TRUE(Install(kPidB, 3));
    EXPECT_TRUE(Install(kPidA, 4));
    EXPECT_EQ(BpRemoveAllForOwner(kPidA), 2u);
    EXPECT_EQ(g_dr_cleared_mask, (1u << 0) | (1u << 3));
    EXPECT_EQ(g_hw_table[1].id, 2u);
    EXPECT_EQ(g_hw_table[2].id, 3u);
    EXPECT_EQ(BpRemoveAllForOwner(kPidA), 0u);
}

// pid 0 means kernel-owned: never released by a process exit.
void TestKernelOwnerIsNoOp()
{
    Reset();
    EXPECT_TRUE(Install(0, 1));
    EXPECT_EQ(BpRemoveAllForOwner(0), 0u);
    EXPECT_EQ(g_hw_table[0].id, 1u);
    EXPECT_EQ(g_dr_cleared_mask, 0u);
}

// A task parked on an owned BP is woken, and its stop state cleared, so it
// never strands on a freed row.
void TestParkedTaskWoken()
{
    Reset();
    EXPECT_TRUE(Install(kPidA, 1));
    g_hw_table[0].stopped_task_id = 42;
    EXPECT_EQ(BpRemoveAllForOwner(kPidA), 1u);
    EXPECT_EQ(g_woken, 1);
    EXPECT_EQ(g_hw_table[0].stopped_task_id, 0u);
    EXPECT_TRUE(g_hw_table[0].stopped_frame == nullptr);
}

std::string ReadKernelSource(const char* rel)
{
    std::ifstream in(std::string(W3SA9_KERNEL_DIR) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Process runtime teardown releases the exiting pid's breakpoints.
void TestTeardownWiring()
{
    const std::string proc = ReadKernelSource("proc/process.cpp");
    EXPECT_FALSE(proc.empty());
    const std::string::size_type body = proc.find("\nvoid TeardownProcessRuntimeResources(");
    const std::string::size_type body_end = body == std::string::npos ? body : proc.find("\n}", body);
    const std::string::size_type call = proc.find("debug::BpRemoveAllForOwner(p->pid);");
    EXPECT_TRUE(body != std::string::npos && call != std::string::npos);
    EXPECT_TRUE(body < call && call < body_end);
}

} // namespace

int main()
{
    TestExitFreesAllSlots();
    TestOtherOwnersUntouched();
    TestKernelOwnerIsNoOp();
    TestParkedTaskWoken();
    TestTeardownWiring();
    return duetos_host_test::finish_main("bp_owner_release_w3s_a9");
}
