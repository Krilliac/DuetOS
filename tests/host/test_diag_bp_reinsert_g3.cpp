// SPDX-License-Identifier: MIT
//
// Hosted regression test for the software-breakpoint reinsert step
// (kernel/debug/breakpoints.cpp + kernel/diag/gdb_server.cpp).
//
// A SW breakpoint hit restores the original byte, sets RFLAGS.TF and takes a
// reinsert slot; the #DB after the original instruction re-patches 0xCC. The
// slot is owned by the context that takes the step, and records whether a
// debugger asked for that step too. Covered here:
//   - a bare GDB `c` after `z0` (B55): no stray 0xCC, the #DB is claimed;
//   - GDB's step-over (z0, s, stop, Z0, c): the step's #DB reaches the GDB
//     stub as a SingleStep stop after the re-patch, and the BP hits again;
//   - `bp del` / another context removing the BP while the step is pending;
//   - interleavings: a foreign BS #DB, a nested hit from another task, the
//     same task nesting, two contexts at one address, a re-hit with a stale
//     TF, recursion inside the handler path, slot exhaustion, per-CPU depth.
//
// Compiled verbatim from the kernel (host_kernel_function): the table helpers,
// the reinsert-slot helpers, BpHandleBreakpoint, BpHandleDebug, BpRemove,
// BpInstallSoftware and BpNoteDebuggerResume from breakpoints.cpp; and
// ContinueRflags, OnGdbBpHit and HandleDebugException from gdb_server.cpp.
// The fake RouteToStopLoop is a scripted stop loop: each stop records its
// StopReason and runs the packets queued for it (`z0` -> BpRemove, `Z0` ->
// BpInstallSoftware with OnGdbBpHit, `c` -> ContinueRflags, `s` -> TF), then
// the end-of-session hand-off GdbServerEnterAndWait performs
// (debug::BpNoteDebuggerResume, checked against the source below).
// DeliverDebugTrap mirrors the traps.cpp #DB order (also checked below).
// PokeByte writes a fake .text byte and counts writes made without g_lock.
//
// L21b (core-diag-util:poke-byte-no-shootdown): software breakpoints are a
// single-CPU facility. BpRetireSoftwareForSmp (verbatim) restores every
// original byte before the first AP starts and latches the refusal; the real
// PokeByte (verbatim, in namespace `real` with fake SetPteFlags4K and a
// throwing PanicWithValue) fails closed with a peer CPU online; the AP start
// paths in smp.cpp call the hook before their INIT IPI (source check).

#include "host_test_helper.h"

#include "arch/x86_64/user_rflags.h"
#include "debug/breakpoints.h"
#include "diag/gdb_server.h"

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace
{
int g_poke_unlocked = 0;
int g_self_deadlocks = 0;
int g_maybe_suspend_calls = 0;
bool g_trylock_fails = false;
duetos::u64 g_fake_dr6 = 0;
duetos::u64 g_fake_task = 1;
duetos::u32 g_fake_cpu = 0;
duetos::u8 g_text[32] = {};
// w3s-a9: CurrentTaskId calls made while g_lock is not held. Points at
// debug::g_lock.held once Reset() runs (the lock is declared further down).
const int* g_lock_held_watch = nullptr;
int g_task_id_unlocked = 0;
// L21b: online-CPU count seen by SmpCpusOnline, task wake-ups, real-PokeByte
// PTE flips and fail-closed panics.
duetos::u64 g_fake_cpus_online = 1;
int g_wake_all_calls = 0;
int g_pte_flips = 0;
int g_panics = 0;
struct FakePanic
{
};
} // namespace

#define KLOG_WARN(subsys, msg) ((void)0)
#define KLOG_WARN_V(subsys, msg, v) ((void)(msg), (void)(v))
#define KLOG_INFO_V(subsys, msg, v) ((void)(v))
#define KLOG_INFO_2V(subsys, msg, la, a, lb, b) ((void)(a), (void)(b))
#define KLOG_DEBUG_V(subsys, msg, v) ((void)(v))

namespace duetos::sync
{
inline constexpr u32 kSpinTryDefaultSpins = 4096;
struct SpinLock
{
    int held;
};
// One modelled CPU: a blocking acquire of a lock already held would
// self-deadlock in the kernel; count it instead.
class SpinLockGuard
{
  public:
    explicit SpinLockGuard(SpinLock& lock) : m_lock(lock)
    {
        if (m_lock.held != 0)
            ++g_self_deadlocks;
        ++m_lock.held;
    }
    ~SpinLockGuard() { --m_lock.held; }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;

  private:
    SpinLock& m_lock;
};
// Acquires unless this (modelled) CPU already holds the lock.
class SpinLockRecursiveGuard
{
  public:
    explicit SpinLockRecursiveGuard(SpinLock& lock) : m_lock(lock), m_owned(lock.held == 0)
    {
        if (m_owned)
            ++m_lock.held;
    }
    ~SpinLockRecursiveGuard()
    {
        if (m_owned)
            --m_lock.held;
    }
    SpinLockRecursiveGuard(const SpinLockRecursiveGuard&) = delete;
    SpinLockRecursiveGuard& operator=(const SpinLockRecursiveGuard&) = delete;

  private:
    SpinLock& m_lock;
    bool m_owned;
};
// Bounded try-acquire: fails (Deadlock / Timeout in the kernel) while
// g_trylock_fails is set.
class SpinLockTryGuard
{
  public:
    SpinLockTryGuard(SpinLock& lock, u32) : m_lock(lock), m_held(!g_trylock_fails)
    {
        if (m_held)
            ++m_lock.held;
    }
    ~SpinLockTryGuard()
    {
        if (m_held)
            --m_lock.held;
    }
    SpinLockTryGuard(const SpinLockTryGuard&) = delete;
    SpinLockTryGuard& operator=(const SpinLockTryGuard&) = delete;
    bool held() const { return m_held; }

  private:
    SpinLock& m_lock;
    bool m_held;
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
    ++g_wake_all_calls;
}
u64 CurrentTaskId()
{
    if (g_lock_held_watch != nullptr && *g_lock_held_watch == 0)
        ++g_task_id_unlocked;
    return g_fake_task;
}
} // namespace duetos::sched

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return g_fake_cpu;
}
} // namespace duetos::cpu

namespace duetos::arch
{
u64 SmpCpusOnline()
{
    return g_fake_cpus_online;
}
} // namespace duetos::arch

namespace duetos::mm
{
inline constexpr u64 kPagePresent = 1ULL << 0;
inline constexpr u64 kPageWritable = 1ULL << 1;
void SetPteFlags4K(u64, u64)
{
    ++g_pte_flips;
}
} // namespace duetos::mm

namespace duetos::core
{
struct Process
{
    u64 pid = 0;
};
Process* CurrentProcess()
{
    return nullptr;
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    ++g_panics;
    throw FakePanic{};
}
} // namespace duetos::core

namespace duetos::debug
{
namespace dr
{
inline constexpr u64 kDr6Bn = 0xFULL;
inline constexpr u64 kDr6Bs = 1ULL << 14;
inline constexpr u64 kDr6InitValue = 0xFFFF0FF0ULL;
inline constexpr u64 kDr7RwExecute = 0;
inline constexpr u64 kDr7RwWrite = 1;
inline constexpr u64 kDr7RwReadWrite = 3;
inline constexpr u64 kDr7Len1 = 0;
inline constexpr u64 kDr7Len2 = 1;
inline constexpr u64 kDr7Len4 = 3;
inline constexpr u64 kDr7Len8 = 2;
inline u64 Dr7SlotEnableBit(u8 slot)
{
    return 1ULL << (slot * 2u);
}
inline u64 Dr7SlotMask(u8 slot)
{
    return 0xFULL << (16u + slot * 4u);
}
inline u64 MakeDr7SlotBits(u8 slot, u64 rw, u64 len)
{
    return ((rw & 3ULL) | ((len & 3ULL) << 2u)) << (16u + slot * 4u);
}
u64 ReadDr6()
{
    return g_fake_dr6;
}
void WriteDr6(u64 v)
{
    g_fake_dr6 = v;
}
u64 ReadDr7();
} // namespace dr

namespace
{
constexpr usize kMaxSwSlots = 16;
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
BpEntry g_sw_table[kMaxSwSlots]{};
BpEntry g_hw_table[kMaxHwSlots]{};
u32 g_next_id = 1;

// Mirror of the file-local reinsert / depth state in breakpoints.cpp.
constexpr usize kMaxReinsertSlots = 8;
constexpr usize kMaxBpCpus = 32;
constexpr u64 kNoTask = ~0ULL;
struct ReinsertSlot
{
    bool pending;
    bool debugger_step;
    u32 owner_cpu;
    u64 owner_task;
    u64 addr;
    u64 seq;
};
ReinsertSlot g_reinsert[kMaxReinsertSlots]{};
u64 g_reinsert_seq = 0;
u32 g_handler_depth[kMaxBpCpus]{};
bool g_sw_retired_for_smp = false;

struct SteppingSlot
{
    u64 task_id;
    u32 bp_id;
};
SteppingSlot g_stepping{};

bool IsInKernelText(u64)
{
    return true;
}

bool InUnsafeRange(u64)
{
    return false;
}

u8 PeekByte(u64 va)
{
    return *reinterpret_cast<u8*>(va);
}

void PokeByte(u64 va, u8 byte)
{
    if (g_lock.held == 0)
        ++g_poke_unlocked;
    *reinterpret_cast<u8*>(va) = byte;
}

void ClearDrSlot(u8) {}

u64 KindToRw(BpKind k)
{
    switch (k)
    {
    case BpKind::HwWrite:
        return dr::kDr7RwWrite;
    case BpKind::HwReadWrite:
        return dr::kDr7RwReadWrite;
    default:
        return dr::kDr7RwExecute;
    }
}

u64 LenToDr7(BpLen l)
{
    switch (l)
    {
    case BpLen::Two:
        return dr::kDr7Len2;
    case BpLen::Four:
        return dr::kDr7Len4;
    case BpLen::Eight:
        return dr::kDr7Len8;
    default:
        return dr::kDr7Len1;
    }
}

u64 ReadDrNumber(u8 slot)
{
    for (const auto& e : g_hw_table)
    {
        if (e.id != 0 && e.hw_slot == slot)
            return e.address;
    }
    return 0;
}

} // namespace

namespace dr
{
u64 ReadDr7()
{
    u64 v = 1ULL << 10;
    for (const auto& e : g_hw_table)
    {
        if (e.id != 0)
            v |= Dr7SlotEnableBit(e.hw_slot) | MakeDr7SlotBits(e.hw_slot, KindToRw(e.kind), LenToDr7(e.len));
    }
    return v;
}
} // namespace dr

namespace
{

#include "w3eg3_bp_find_sw_by_addr.inc"
#include "w3eg3_bp_find_sw_by_id.inc"
#include "w3eg3_bp_find_hw_by_slot.inc"
#include "w3eg3_bp_find_hw_by_id.inc"
#include "w3eg3_bp_alloc_sw_slot.inc"
#include "w3eg3_bp_reinsert_owned_by.inc"
#include "w3eg3_bp_find_reinsert_for_current.inc"
#include "w3eg3_bp_claim_reinsert_slot.inc"
#include "w3eg3_bp_drop_sw_entry.inc"

// Test-side views of the mirrored state.
usize PendingSlots()
{
    usize n = 0;
    for (const auto& s : g_reinsert)
        n += s.pending ? 1 : 0;
    return n;
}

const ReinsertSlot* PendingSlotOf(u64 task)
{
    for (const auto& s : g_reinsert)
    {
        if (s.pending && s.owner_task == task)
            return &s;
    }
    return nullptr;
}

void ResetMirror()
{
    for (auto& s : g_reinsert)
        s = {};
    g_reinsert_seq = 0;
    for (auto& d : g_handler_depth)
        d = 0;
}

void PublishHwDrSnapshotLocked() {}

} // namespace

void MaybeSuspend(u32, arch::TrapFrame*)
{
    ++g_maybe_suspend_calls;
}

#include "w3eg3_bp_handle_breakpoint.inc"
#include "w3eg3_bp_handle_debug.inc"
namespace
{
#include "w3sa9_g3_drop_hw_entry.inc"
} // namespace
#include "w3eg3_bp_remove.inc"
#include "w3eg3_bp_install_software.inc"
#include "w3eg3_bp_note_debugger_resume.inc"
#include "l21b_bp_retire_software_for_smp.inc"
#include "l21b_bp_software_retired_for_smp.inc"

// The production PokeByte, kept apart from the harness's fake one above.
namespace real
{
#include "l21b_bp_poke_byte.inc"
} // namespace real

} // namespace duetos::debug

namespace duetos::diag::gdb
{
static void OnGdbBpHit(debug::BreakpointId id, arch::TrapFrame* frame);

namespace
{
constexpr u64 kRflagsTf = 1ULL << 8;
u64 g_resume_keep_rflags = 0;

struct GdbOwnedBp
{
    bool in_use;
    u64 addr;
    u8 type;
    debug::BreakpointId id;
};
constexpr u32 kMaxGdbBps = 32;
GdbOwnedBp g_breakpoints[kMaxGdbBps]{};

#include "w3eg3_gdb_continue_rflags.inc"

// One GDB packet the scripted stop loop applies to a stop.
enum class Pkt : u8
{
    RemoveBp, // `z0,addr,1` for g_breakpoints[0]
    InsertBp, // `Z0,addr,1` at g_breakpoints[0].addr
    Continue, // `c` / `vCont;c`
    Step,     // `s` / `vCont;s`
};

std::vector<StopReason> g_stops;
std::vector<std::vector<Pkt>> g_sessions; // packets per stop, in stop order; default `c`
usize g_next_session = 0;

// The stop loop for one stop, as HandlePacket + GdbServerEnterAndWait
// apply it to the running CPU's registers.
bool RouteToStopLoop(arch::TrapFrame* frame, StopReason reason, bool, bool keep_tf_on_continue)
{
    g_stops.push_back(reason);
    g_resume_keep_rflags = keep_tf_on_continue ? kRflagsTf : 0; // GdbServerEnterAndWait
    std::vector<Pkt> packets{Pkt::Continue};
    if (g_next_session < g_sessions.size())
        packets = g_sessions[g_next_session];
    ++g_next_session;
    for (Pkt p : packets)
    {
        switch (p)
        {
        case Pkt::RemoveBp:
            EXPECT_TRUE(debug::BpRemove(g_breakpoints[0].id, 0) == debug::BpError::None);
            g_breakpoints[0].in_use = false;
            break;
        case Pkt::InsertBp:
        {
            debug::BpError err = debug::BpError::None;
            const debug::BreakpointId id =
                debug::BpInstallSoftware(g_breakpoints[0].addr, /*suspend_on_hit=*/false, &err, &OnGdbBpHit);
            EXPECT_TRUE(err == debug::BpError::None);
            g_breakpoints[0].in_use = true;
            g_breakpoints[0].id = id;
            break;
        }
        case Pkt::Continue:
            frame->rflags = ContinueRflags(frame->rflags);
            debug::BpNoteDebuggerResume(false);
            break;
        case Pkt::Step:
            frame->rflags |= kRflagsTf;
            debug::BpNoteDebuggerResume(true);
            break;
        }
    }
    g_resume_keep_rflags = 0; // end of the stop session
    return true;
}
} // namespace

#include "w3eg3_gdb_on_bp_hit.inc"
#include "w3eg3_gdb_handle_debug_exception.inc"

} // namespace duetos::diag::gdb

namespace
{
using namespace duetos;
using diag::gdb::Pkt;
using diag::gdb::StopReason;

constexpr u8 kOrigA = 0x55;
constexpr u8 kOrigB = 0x66;
constexpr u8 kNop = 0x90;
constexpr u64 kTf = 1ULL << 8;
constexpr u32 kIdA = 7;
constexpr u32 kIdB = 9;

u64 AddrA()
{
    return reinterpret_cast<u64>(&g_text[4]);
}

u64 AddrB()
{
    return reinterpret_cast<u64>(&g_text[20]);
}

// A Z0-installed software breakpoint, as BpInstallSoftware leaves it.
void InstallSw(usize row, u32 id, u64 addr, u8 orig)
{
    debug::BpEntry& e = debug::g_sw_table[row];
    e = {};
    e.id = id;
    e.kind = debug::BpKind::Software;
    e.hw_slot = 0xFF;
    e.address = addr;
    e.orig_byte = orig;
    e.on_hit = &diag::gdb::OnGdbBpHit;
    *reinterpret_cast<u8*>(addr) = 0xCC;
    diag::gdb::g_breakpoints[row] = {true, addr, 0, {id}};
}

// Breakpoint A installed by GDB, nothing pending, task 1 on CPU 0.
void Reset()
{
    using namespace duetos::debug;
    for (auto& e : g_sw_table)
        e = {};
    for (auto& e : g_hw_table)
        e = {};
    for (auto& b : diag::gdb::g_breakpoints)
        b = {};
    ResetMirror();
    g_stepping = {};
    g_next_id = 100;
    g_lock.held = 0;
    g_poke_unlocked = 0;
    g_self_deadlocks = 0;
    g_maybe_suspend_calls = 0;
    g_trylock_fails = false;
    g_lock_held_watch = &g_lock.held;
    g_task_id_unlocked = 0;
    g_fake_task = 1;
    g_fake_cpu = 0;
    g_fake_dr6 = dr::kDr6InitValue;
    g_fake_cpus_online = 1;
    g_sw_retired_for_smp = false;
    g_wake_all_calls = 0;
    g_pte_flips = 0;
    g_panics = 0;
    diag::gdb::g_stops.clear();
    diag::gdb::g_sessions.clear();
    diag::gdb::g_next_session = 0;
    for (auto& b : g_text)
        b = kNop;
    InstallSw(0, kIdA, AddrA(), kOrigA);
}

// int3 at `addr`: RIP is past the 0xCC (int3 is a trap).
arch::TrapFrame Hit(u64 addr, u64 rflags = 0x202)
{
    arch::TrapFrame f{};
    f.rip = addr + 1;
    f.rflags = rflags;
    EXPECT_TRUE(debug::BpHandleBreakpoint(&f));
    EXPECT_EQ(g_self_deadlocks, 0);
    return f;
}

// The traps.cpp #DB order: the BP subsystem first, then the GDB stub.
// Returns true iff the BP subsystem claimed the trap.
bool DeliverDebugTrap(arch::TrapFrame* f, u64 dr6 = debug::dr::kDr6Bs)
{
    g_fake_dr6 = dr6;
    const bool claimed = debug::BpHandleDebug(f);
    if (!claimed)
        (void)diag::gdb::HandleDebugException(f);
    EXPECT_EQ(g_self_deadlocks, 0);
    return claimed;
}

usize StopCount(StopReason reason)
{
    usize n = 0;
    for (StopReason r : diag::gdb::g_stops)
        n += (r == reason) ? 1 : 0;
    return n;
}

void ExpectTextUntouchedExcept(u64 a, u64 b)
{
    for (auto& byte : g_text)
    {
        const u64 va = reinterpret_cast<u64>(&byte);
        if (va != a && va != b)
            EXPECT_EQ(byte, kNop);
    }
}

// GDB continues from a breakpoint by stepping over it: z0, s, stop, Z0, c.
// The step's #DB must reach the stub (T05) so GDB re-inserts the BP.
void TestGdbStepOverRearms()
{
    Reset();
    diag::gdb::g_sessions = {{Pkt::RemoveBp, Pkt::Step}, {Pkt::InsertBp, Pkt::Continue}, {Pkt::Continue}};
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(f.rip, AddrA());
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE((f.rflags & kTf) != 0);

    EXPECT_FALSE(DeliverDebugTrap(&f)); // GDB's step, not the reinsert's
    EXPECT_EQ(diag::gdb::g_stops.size(), 2u);
    EXPECT_TRUE(diag::gdb::g_stops.size() >= 2 && diag::gdb::g_stops[0] == StopReason::SoftBreak);
    EXPECT_TRUE(diag::gdb::g_stops.size() >= 2 && diag::gdb::g_stops[1] == StopReason::SingleStep);
    EXPECT_TRUE((f.rflags & kTf) == 0); // session 2 continued
    EXPECT_EQ(g_text[4], u8{0xCC});     // re-inserted by Z0
    const debug::BpEntry* e = debug::FindSwByAddr(AddrA());
    EXPECT_TRUE(e != nullptr);
    EXPECT_EQ(e != nullptr ? e->orig_byte : u8{0}, kOrigA);
    EXPECT_EQ(debug::PendingSlots(), 0u);

    // The next pass hits the re-inserted breakpoint.
    arch::TrapFrame again = Hit(AddrA());
    EXPECT_EQ(again.rip, AddrA());
    EXPECT_EQ(StopCount(StopReason::SoftBreak), 2u);
    EXPECT_EQ(e != nullptr ? e->hit_count : 0u, 1u); // Z0 made a new entry
    EXPECT_TRUE(DeliverDebugTrap(&again));           // `c`: the reinsert's step
    EXPECT_EQ(g_text[4], u8{0xCC});
    ExpectTextUntouchedExcept(AddrA(), AddrA());
    EXPECT_EQ(g_poke_unlocked, 0);
}

// `s` from a breakpoint stop without `z0`: re-armed, then the step stop.
void TestStepWithoutRemoveRearmsAndStops()
{
    Reset();
    diag::gdb::g_sessions = {{Pkt::Step}, {Pkt::Continue}};
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_FALSE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(StopCount(StopReason::SingleStep), 1u);
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// A bare `c` keeps the reinsert TF; the #DB re-arms and the BP hits again.
void TestContinueRearmsBreakpoint()
{
    Reset();
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_TRUE((f.rflags & kTf) != 0); // `c` kept the reinsert TF (B55)
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    (void)Hit(AddrA());
    EXPECT_EQ(diag::gdb::g_stops.size(), 2u);
    EXPECT_EQ(debug::g_sw_table[0].hit_count, 2u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// `c` after `z0` (B55): the step is claimed, nothing is written to .text.
void TestContinueAfterRemoveLeavesNoStrayInt3()
{
    Reset();
    diag::gdb::g_sessions = {{Pkt::RemoveBp, Pkt::Continue}};
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_TRUE(debug::FindSwByAddr(AddrA()) == nullptr);
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(diag::gdb::g_stops.size(), 1u);
    ExpectTextUntouchedExcept(AddrA(), AddrA());
    EXPECT_EQ(g_poke_unlocked, 0);
}

// Shell `bp del` from another task on another CPU while the step is pending.
void TestRemoveFromOtherContextWhilePending()
{
    Reset();
    arch::TrapFrame f = Hit(AddrA());
    g_fake_task = 2;
    g_fake_cpu = 1;
    EXPECT_TRUE(debug::BpRemove({kIdA}, 0) == debug::BpError::None);
    g_fake_task = 1;
    g_fake_cpu = 0;
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// A BS #DB from a task that owns no slot (another task's GDB step, after an
// IRQ preempted task 1 between its hit and its step) leaves task 1's slot.
void TestForeignStepLeavesSlotAlone()
{
    Reset();
    arch::TrapFrame f1 = Hit(AddrA());
    g_fake_task = 2;
    arch::TrapFrame f2{};
    f2.rip = reinterpret_cast<u64>(&g_text[12]);
    f2.rflags = 0x202 | kTf;
    EXPECT_FALSE(DeliverDebugTrap(&f2)); // not ours: the GDB stub reports it
    EXPECT_EQ(StopCount(StopReason::SingleStep), 1u);
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE(debug::PendingSlotOf(1) != nullptr);
    g_fake_task = 1;
    EXPECT_TRUE(DeliverDebugTrap(&f1));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// Task 2 hits B while task 1's step at A is pending: B gets its own slot and
// resumes on its instruction, never one byte into it.
void TestNestedHitFromOtherTask()
{
    Reset();
    InstallSw(1, kIdB, AddrB(), kOrigB);
    arch::TrapFrame f1 = Hit(AddrA());
    g_fake_task = 2;
    arch::TrapFrame f2 = Hit(AddrB());
    EXPECT_EQ(f2.rip, AddrB());
    EXPECT_EQ(g_text[20], kOrigB);
    EXPECT_TRUE((f2.rflags & kTf) != 0);
    EXPECT_EQ(debug::PendingSlots(), 2u);
    EXPECT_TRUE(DeliverDebugTrap(&f2));
    EXPECT_EQ(g_text[20], u8{0xCC});
    EXPECT_EQ(g_text[4], kOrigA); // task 1's step is still pending
    g_fake_task = 1;
    EXPECT_TRUE(DeliverDebugTrap(&f1));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// One task nests hits (A, then B inside A's step window): the newest slot
// is consumed first.
void TestSameTaskNesting()
{
    Reset();
    InstallSw(1, kIdB, AddrB(), kOrigB);
    arch::TrapFrame fa = Hit(AddrA());
    arch::TrapFrame fb = Hit(AddrB());
    EXPECT_EQ(fb.rip, AddrB());
    EXPECT_TRUE(DeliverDebugTrap(&fb));
    EXPECT_EQ(g_text[20], u8{0xCC});
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE(DeliverDebugTrap(&fa));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// Two contexts hit A before either steps: both resume on A and each step
// re-arms.
void TestTwoContextsSameAddress()
{
    Reset();
    arch::TrapFrame f1 = Hit(AddrA());
    g_fake_task = 2;
    g_fake_cpu = 1;
    arch::TrapFrame f2 = Hit(AddrA());
    EXPECT_EQ(f1.rip, AddrA());
    EXPECT_EQ(f2.rip, AddrA());
    EXPECT_EQ(debug::PendingSlots(), 2u);
    EXPECT_TRUE(DeliverDebugTrap(&f2));
    EXPECT_EQ(g_text[4], u8{0xCC});
    g_fake_task = 1;
    g_fake_cpu = 0;
    EXPECT_TRUE(DeliverDebugTrap(&f1));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(debug::g_sw_table[0].hit_count, 2u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// GDB re-inserts at PC during the stop (z0, Z0, c), so the next fetch is the
// new int3 with the old reinsert TF still set.
void TestRehitWithStaleTf()
{
    Reset();
    diag::gdb::g_sessions = {{Pkt::RemoveBp, Pkt::InsertBp, Pkt::Continue}, {Pkt::Continue}};
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(g_text[4], u8{0xCC}); // Z0 re-patched
    EXPECT_TRUE((f.rflags & kTf) != 0);
    arch::TrapFrame again = Hit(AddrA(), f.rflags);
    EXPECT_EQ(again.rip, AddrA());
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(debug::PendingSlots(), 1u);
    EXPECT_EQ(StopCount(StopReason::SoftBreak), 2u);
    EXPECT_TRUE(DeliverDebugTrap(&again));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_TRUE((again.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// A SW BP firing inside the BP handler path on this CPU: the BP is taken out
// of service and the trap resumes on the original instruction.
// `peer_holds_lock`: a bounded try-lock would time out (another CPU holds
// g_lock). w3s-a9 (A-S16 remainder): the restore must still happen under
// the lock, never as an unlocked PokeByte racing the holder.
void TestRecursionRemovesBreakpoint(bool peer_holds_lock)
{
    Reset();
    debug::g_handler_depth[0] = 1;
    g_trylock_fails = peer_holds_lock;
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(f.rip, AddrA());
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE(debug::FindSwByAddr(AddrA()) == nullptr);
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(diag::gdb::g_stops.size(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
    EXPECT_EQ(debug::g_lock.held, 0);
}

// The recursion exit on the CPU whose outer handler already holds g_lock:
// it works inside that critical section without self-deadlocking.
void TestRecursionWhileThisCpuHoldsLock()
{
    Reset();
    debug::g_handler_depth[0] = 1;
    debug::g_lock.held = 1;
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(f.rip, AddrA());
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE(debug::FindSwByAddr(AddrA()) == nullptr);
    EXPECT_EQ(g_self_deadlocks, 0);
    EXPECT_EQ(g_poke_unlocked, 0);
    EXPECT_EQ(debug::g_lock.held, 1);
    debug::g_lock.held = 0;
}

// Another CPU inside a handler is not recursion on this CPU.
void TestDepthIsPerCpu()
{
    Reset();
    g_fake_cpu = 1;
    arch::TrapFrame f = Hit(AddrA());
    debug::g_handler_depth[0] = 1;
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// Every reinsert slot busy: the new hit cannot be stepped, so the BP is
// removed and the trap resumes on the original instruction without TF.
void TestSlotExhaustionRemovesBreakpoint()
{
    Reset();
    for (usize i = 0; i < debug::kMaxReinsertSlots; ++i)
    {
        g_fake_task = 10 + i;
        g_fake_cpu = 0;
        InstallSw(1, kIdB, AddrB(), kOrigB);
        (void)Hit(AddrB());
        debug::g_sw_table[1] = {}; // leave the slot pending, free the row
        diag::gdb::g_breakpoints[1] = {};
    }
    EXPECT_EQ(debug::PendingSlots(), debug::kMaxReinsertSlots);
    g_fake_task = 1;
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(f.rip, AddrA());
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_TRUE(debug::FindSwByAddr(AddrA()) == nullptr);
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_TRUE(debug::PendingSlotOf(1) == nullptr);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// Shell `bp step` through a reinsert: re-armed first, then re-parked.
void TestShellStepThroughReinsert()
{
    Reset();
    arch::TrapFrame f = Hit(AddrA());
    debug::g_stepping = {1, kIdA};
    g_maybe_suspend_calls = 0;
    g_task_id_unlocked = 0;
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_TRUE((f.rflags & kTf) == 0);
    EXPECT_EQ(g_maybe_suspend_calls, 1);
    EXPECT_EQ(debug::g_stepping.task_id, 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
    // w3s-a9 (A-S16): the stepping session is matched and consumed under
    // g_lock (BpStep writes it under the lock from another CPU).
    EXPECT_EQ(g_task_id_unlocked, 0);
}

// A debugger step whose #DB also matches a hardware BP with a callback: the
// callback's stop is the only stop.
void TestDebuggerStepPlusHardwareHit()
{
    Reset();
    diag::gdb::g_sessions = {{Pkt::Step}, {Pkt::Continue}};
    arch::TrapFrame f = Hit(AddrA());
    debug::BpEntry& hw = debug::g_hw_table[0];
    hw.id = kIdB;
    hw.kind = debug::BpKind::HwExecute;
    hw.hw_slot = 0;
    hw.address = AddrB();
    hw.on_hit = &diag::gdb::OnGdbBpHit;
    diag::gdb::g_breakpoints[1] = {true, AddrB(), 1, {kIdB}};
    EXPECT_TRUE(DeliverDebugTrap(&f, debug::dr::kDr6Bs | 0x1));
    EXPECT_EQ(diag::gdb::g_stops.size(), 2u);
    EXPECT_EQ(StopCount(StopReason::SingleStep), 0u);
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(hw.hit_count, 1u);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// A debugger step through code that holds g_lock on this CPU (no reinsert
// can be pending there): the #DB goes to the stub without a self-deadlock.
void TestStepWhileHoldingLock()
{
    Reset();
    debug::g_lock.held = 1;
    arch::TrapFrame f{};
    f.rip = reinterpret_cast<u64>(&g_text[12]);
    f.rflags = 0x202 | kTf;
    EXPECT_FALSE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_self_deadlocks, 0);
    EXPECT_EQ(StopCount(StopReason::SingleStep), 1u);
    EXPECT_EQ(debug::g_lock.held, 1);
    debug::g_lock.held = 0;
}

// The stop-loop hand-off never blocks: with g_lock unavailable it changes
// nothing and returns.
void TestNoteResumeTryLockFailure()
{
    Reset();
    arch::TrapFrame f = Hit(AddrA());
    const debug::ReinsertSlot* slot = debug::PendingSlotOf(1);
    EXPECT_TRUE(slot != nullptr);
    g_trylock_fails = true;
    debug::BpNoteDebuggerResume(true);
    EXPECT_FALSE(slot != nullptr && slot->debugger_step);
    EXPECT_EQ(debug::g_lock.held, 0);
    g_trylock_fails = false;
    EXPECT_TRUE(DeliverDebugTrap(&f)); // still the reinsert's step
    EXPECT_EQ(g_text[4], u8{0xCC});
    EXPECT_EQ(g_poke_unlocked, 0);
}

std::string ReadKernelSource(const char* rel)
{
    std::ifstream in(std::string(W3EG3_KERNEL_DIR) + "/" + rel);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

usize CountOf(const std::string& hay, const char* needle)
{
    usize n = 0;
    for (usize pos = hay.find(needle); pos != std::string::npos; pos = hay.find(needle, pos + 1))
        ++n;
    return n;
}

// L21b: the retire hook restores the original byte, frees the row, wakes a
// parked task and latches the refusal: an install with peers online is
// refused, and so is one after the online count drops back to 1 (S3 park /
// CPU offline). A second call is a no-op.
void TestRetireBeforeApStartRestoresAndLatches()
{
    Reset();
    debug::g_sw_table[0].stopped_task_id = 42; // a task parked on breakpoint A
    EXPECT_EQ(g_text[4], 0xCC);
    debug::BpRetireSoftwareForSmp();
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(debug::g_sw_table[0].id, 0u);
    EXPECT_EQ(g_wake_all_calls, 1);
    EXPECT_EQ(debug::g_sw_table[0].stopped_task_id, 0u);
    EXPECT_TRUE(debug::g_sw_retired_for_smp);
    EXPECT_EQ(g_poke_unlocked, 0);
    EXPECT_EQ(g_self_deadlocks, 0);

    g_fake_cpus_online = 4;
    debug::BpError err = debug::BpError::None;
    EXPECT_EQ(debug::BpInstallSoftware(AddrA(), false, &err).value, debug::kBpIdNone.value);
    EXPECT_TRUE(err == debug::BpError::SmpUnsupported);

    g_fake_cpus_online = 1; // APs parked for S3 / offlined: the window stays closed

    // The latch debug/hot_patch shares stays set after the dip.
    EXPECT_TRUE(debug::BpSoftwareRetiredForSmp());
    err = debug::BpError::None;
    EXPECT_EQ(debug::BpInstallSoftware(AddrB(), false, &err).value, debug::kBpIdNone.value);
    EXPECT_TRUE(err == debug::BpError::SmpUnsupported);
    EXPECT_EQ(g_text[20], kNop);

    debug::BpRetireSoftwareForSmp(); // idempotent
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(g_wake_all_calls, 1);
    ExpectTextUntouchedExcept(AddrA(), AddrA());
}

// L21b: a hit leaves a reinsert pending (TF in the frame); the APs start
// before the step's #DB. The #DB must not write 0xCC back with peers online,
// and the slot is freed.
void TestRetireWithPendingReinsertSkipsRepatch()
{
    Reset();
    arch::TrapFrame f = Hit(AddrA());
    EXPECT_EQ(debug::PendingSlots(), 1u);
    EXPECT_EQ(g_text[4], kOrigA);
    debug::BpRetireSoftwareForSmp();
    g_fake_cpus_online = 2;
    f.rip = AddrA() + 1; // the original instruction ran
    EXPECT_TRUE(DeliverDebugTrap(&f));
    EXPECT_EQ(g_text[4], kOrigA);
    EXPECT_EQ(debug::PendingSlots(), 0u);
    EXPECT_EQ(g_poke_unlocked, 0);
}

// L21b: the production PokeByte fails closed with a peer CPU online (no PTE
// flip, no byte written) and patches normally on one CPU.
void TestPokeByteFailsClosedWithPeersOnline()
{
    Reset();
    g_fake_cpus_online = 2;
    bool panicked = false;
    try
    {
        debug::real::PokeByte(AddrB(), 0xCC);
    }
    catch (const FakePanic&)
    {
        panicked = true;
    }
    EXPECT_TRUE(panicked);
    EXPECT_EQ(g_panics, 1);
    EXPECT_EQ(g_pte_flips, 0);
    EXPECT_EQ(g_text[20], kNop);

    g_fake_cpus_online = 1;
    debug::real::PokeByte(AddrB(), 0xCC);
    EXPECT_EQ(g_text[20], 0xCC);
    EXPECT_EQ(g_pte_flips, 2); // writable, then back to R+X
    EXPECT_EQ(g_panics, 1);
}

// Body of the function whose definition line starts with `signature(`, or "".
std::string FunctionBody(const std::string& src, const char* signature)
{
    const usize at = src.find(std::string("\n") + signature + "(");
    if (at == std::string::npos)
        return {};
    const usize open = src.find("\n{", at);
    const usize close = open == std::string::npos ? open : src.find("\n}", open);
    if (close == std::string::npos)
        return {};
    return src.substr(open, close - open);
}

// L21b: every AP start path retires software breakpoints before its INIT IPI.
void TestApStartRetiresSoftwareBreakpoints()
{
    const std::string smp = ReadKernelSource("arch/x86_64/smp.cpp");
    EXPECT_FALSE(smp.empty());
    usize init_sends = 0;
    for (const char* fn : {"u64 SmpStartAps", "u32 SmpResumeApsAfterS3"})
    {
        const std::string body = FunctionBody(smp, fn);
        const usize init = body.find("kIcrDeliveryInit");
        if (init == std::string::npos)
            continue;
        ++init_sends;
        const usize retire = body.find("::duetos::debug::BpRetireSoftwareForSmp();");
        EXPECT_TRUE(retire != std::string::npos && retire < init);
    }
    // Both INIT senders (boot bring-up, S3 resume) were found and checked.
    EXPECT_EQ(init_sends, 2u);
    EXPECT_EQ(CountOf(smp, "kIcrDeliveryInit | kIcrLevelAssert"), 2u);

    // The GDB stub never answers a refused Z0 with an empty packet (GDB would
    // then write 0xCC itself through `M`): it falls back to a DR slot, and
    // `M` refuses kernel .text.
    const std::string gdb = ReadKernelSource("diag/gdb_server.cpp");
    EXPECT_EQ(CountOf(gdb, "if (berr == debug::BpError::SmpUnsupported)"), 1u);
    EXPECT_EQ(CountOf(gdb, "BpInstallHardware("), 2u); // Z1..Z4 and the Z0 fallback
    EXPECT_EQ(CountOf(gdb, "if (len != 0 && addr < text_hi && (addr >= text_lo || len > text_lo - addr))"), 1u);

    // The other .text patcher (debug/hot_patch) refuses with peers online and,
    // through the shared latch, after a dip back to one CPU.
    const std::string hp = ReadKernelSource("debug/hot_patch.cpp");
    EXPECT_EQ(CountOf(hp, "if (HotPatchRefusedForSmp())\n        return HotPatchStatus::SmpUnsupported;"), 2u);
    const std::string refuse = FunctionBody(hp, "bool HotPatchRefusedForSmp");
    EXPECT_TRUE(refuse.find("arch::SmpCpusOnline() > 1") != std::string::npos);
    EXPECT_TRUE(refuse.find("BpSoftwareRetiredForSmp()") != std::string::npos);
}

// The production wiring the fakes above stand in for.
void TestProductionWiring()
{
    const std::string gdb = ReadKernelSource("diag/gdb_server.cpp");
    EXPECT_FALSE(gdb.empty());
    // HandlePacket's `c` and vCont-continue branches both use ContinueRflags,
    // and the keep-TF mask is applied nowhere else.
    EXPECT_EQ(CountOf(gdb, "g_trap_snapshot.rflags = ContinueRflags(g_trap_snapshot.rflags);"), 2u);
    EXPECT_EQ(CountOf(gdb, "| g_resume_keep_rflags"), 1u);
    // GdbServerEnterAndWait hands the resume decision to the BP subsystem
    // once, after the stop loop has picked it.
    const char* kHandOff = "debug::BpNoteDebuggerResume(g_resume_pending == ResumeAction::Step);";
    EXPECT_EQ(CountOf(gdb, kHandOff), 1u);
    const usize body = gdb.find("\nbool GdbServerEnterAndWait(");
    const usize body_end = body == std::string::npos ? body : gdb.find("\n}", body);
    const usize picked = body == std::string::npos ? body : gdb.find("g_last_resume = g_resume_pending;", body);
    const usize hand_off = gdb.find(kHandOff);
    EXPECT_TRUE(body != std::string::npos && picked != std::string::npos && hand_off != std::string::npos);
    EXPECT_TRUE(picked < hand_off && hand_off < body_end);
    EXPECT_EQ(CountOf(gdb, "GAP: stepping from a software-breakpoint stop"), 0u);

    // traps.cpp offers #DB to the BP subsystem before the GDB stub.
    const std::string traps = ReadKernelSource("arch/x86_64/traps.cpp");
    const usize bp = traps.find("debug::BpHandleDebug(frame)");
    const usize stub = traps.find("gdb::HandleDebugException(frame)");
    EXPECT_TRUE(bp != std::string::npos && stub != std::string::npos);
    EXPECT_TRUE(bp < stub);
}

} // namespace

int main()
{
    TestGdbStepOverRearms();
    TestStepWithoutRemoveRearmsAndStops();
    TestContinueRearmsBreakpoint();
    TestContinueAfterRemoveLeavesNoStrayInt3();
    TestRemoveFromOtherContextWhilePending();
    TestForeignStepLeavesSlotAlone();
    TestNestedHitFromOtherTask();
    TestSameTaskNesting();
    TestTwoContextsSameAddress();
    TestRehitWithStaleTf();
    TestRecursionRemovesBreakpoint(/*peer_holds_lock=*/false);
    TestRecursionRemovesBreakpoint(/*peer_holds_lock=*/true);
    TestRecursionWhileThisCpuHoldsLock();
    TestDepthIsPerCpu();
    TestSlotExhaustionRemovesBreakpoint();
    TestShellStepThroughReinsert();
    TestDebuggerStepPlusHardwareHit();
    TestNoteResumeTryLockFailure();
    TestStepWhileHoldingLock();
    TestRetireBeforeApStartRestoresAndLatches();
    TestRetireWithPendingReinsertSkipsRepatch();
    TestPokeByteFailsClosedWithPeersOnline();
    TestApStartRetiresSoftwareBreakpoints();
    TestProductionWiring();
    return duetos_host_test::finish_main("diag_bp_reinsert_g3");
}
