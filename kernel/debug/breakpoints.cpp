/*
 * DuetOS — kernel breakpoint subsystem: implementation.
 *
 * Companion to breakpoints.h — see there for the phased v0
 * roadmap (per-task DR state, suspend/inspect/resume/step,
 * static KBP_PROBE macros, kCapDebug gating).
 *
 * WHAT
 *   Hardware-DR-backed breakpoints exposed both as a kernel-
 *   internal probe API (`KBP_PROBE` macros — code-armed traps
 *   that take a struct dump on hit) and as a syscall surface
 *   (SYS_BP_*). Per-task DR state stays with each Task and is
 *   reloaded on context switch.
 *
 * HOW
 *   `BpArm` writes DR0..DR3 + DR7 enable bits for the calling
 *   task. On #DB, the trap dispatcher (traps.cpp) calls into
 *   here to look up which probe fired and run its callback
 *   (suspend / log / step) without leaving ring 0.
 *
 *   Static probes use the KBP_PROBE_* macros: at compile time
 *   they emit a row in a `.kbp_probes` section the linker
 *   gathers; at boot, `BpScanStaticProbes` walks the section
 *   and arms each enabled probe. Disabled probes cost only
 *   that section row (a few bytes).
 */

#include "debug/breakpoints.h"

#include "acpi/acpi.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/user_rflags.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "log/klog.h"
#include "proc/process.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "debug/dr.h"
#include "util/symbols.h"

// Embedded kernel symbol table — see util/symbols.cpp for the
// public ResolveAddress path. We reach the externs directly only
// for the bulk walk that seeds g_unsafe at boot. Declared here
// at file scope (above the `namespace duetos::debug` opening) so
// the qualified `duetos::core::g_duetos_symtab_*` names resolve
// against the global root, not against the enclosing debug
// namespace.
namespace duetos::core
{
extern "C" const SymbolEntry g_duetos_symtab_entries[];
extern "C" const u64 g_duetos_symtab_count;
} // namespace duetos::core

namespace duetos::debug
{

namespace
{

constexpr usize kMaxSwSlots = 16;
constexpr usize kMaxHwSlots = 4; // DR0..DR3

// Linker-provided kernel .text bounds — used to reject a software
// BP request that would land outside the executable image.
extern "C" u8 _text_start[];
extern "C" u8 _text_end[];

struct BpEntry
{
    u32 id; // 0 = slot free
    BpKind kind;
    BpLen len;
    u8 hw_slot; // 0..3 for hardware, 0xFF for software
    bool suspend_on_hit;
    u64 address;
    u64 hit_count;
    u64 owner_pid; // 0 = kernel-owned (shell / panic / self-test)
    u8 orig_byte;  // software BPs: the byte we overwrote with 0xCC

    // Phase 3: suspend-on-hit state. When a task hits this BP
    // (and suspend_on_hit is true + the hit is from ring 3), we
    // block it on `wq`, stash its task id + trap-frame pointer
    // + AddressSpace here, and the scheduler carries on with
    // other ready tasks. The shell's `bp regs / mem / resume /
    // step` commands read through these fields.
    // `stopped_task_id == 0` means no task is currently parked
    // on this BP. The AS pointer captures the target's user
    // pages for `bp mem` to read through without needing a
    // public task-by-id lookup in the scheduler.
    sched::WaitQueue wq;
    u64 stopped_task_id;
    arch::TrapFrame* stopped_frame;
    mm::AddressSpace* stopped_as;

    // Optional trap-context callback fired on hit (after the
    // reinsert / accounting). Used by the GDB stub to enter the
    // stop loop on a hit; nullptr for normal kernel-installed
    // BPs. Stored as a plain function pointer (no captures) to
    // keep the hot path branch-free when unused.
    BpHitCallback on_hit;
};

// Ring-3 kCapDebug callers may occupy at most 2 of the 4 x86 hardware DR
// slots so at least 2 slots always remain available for kernel watches,
// GDB, and self-tests (gm:s09:00).
constexpr u32 kMaxRing3HwSlotsTotal = 2;

// Lock-free seqlock snapshot of g_hw_table published under g_lock so
// Schedule() can synchronize DR0..DR3 + DR7 per context switch without
// acquiring g_lock underneath g_sched_lock (gm:s09:00).
struct HwDrSlotSnap
{
    u64 address;
    u64 owner_pid;
    u64 rw;
    u64 len;
    u8 active;
};
u64 g_hw_dr_seq = 0; // even = consistent, odd = write in progress
u8 g_hw_active_mask = 0;
HwDrSlotSnap g_hw_dr_snap[kMaxHwSlots]{};

// Tagged with `kLockClassBreakpoints` for lockdep.
sync::SpinLock g_lock{
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassBreakpoints};
BpEntry g_sw_table[kMaxSwSlots]{};
BpEntry g_hw_table[kMaxHwSlots]{};
u32 g_next_id = 1;
bool g_inited = false;
// Set by BpRetireSoftwareForSmp immediately before the first AP starts.
// Once set, software breakpoints stay refused until reboot: an S3 park or a
// CPU-offline dip that brings SmpCpusOnline() back to 1 must not reopen the
// single-CPU patch window. Stored under g_lock; read with __atomic loads (the
// retire hook's early-out reads it without the lock).
bool g_sw_retired_for_smp = false;

// Single-step reinsertion state. A SW BP hit restores the original byte,
// sets RFLAGS.TF and records a slot here; the #DB that TF raises after the
// original instruction re-patches 0xCC and frees the slot.
//
// A slot is owned by the context that will take the step (task id; CPU id
// only before the scheduler has a current task). Ownership matters on SMP,
// and on UP too: iretq with TF+IF set can take an IRQ, and the kernel
// preempts from IRQ, before the stepped instruction runs, so a different
// task can hit another BP (or take an unrelated BS #DB) while this step is
// still pending. Only the owner's #DB consumes its slot. A context nesting
// hits (BP inside a BP's step window) holds several slots; its newest one
// (highest `seq`) is the innermost pending step.
//
// `debugger_step` records that a debugger also asked for this step (GDB
// `s` / `vCont;s` from the breakpoint stop, via BpNoteDebuggerResume, or
// TF already set by someone else when the BP fired). After the re-patch
// the #DB is then the debugger's stop, so BpHandleDebug leaves it
// unclaimed for gdb::HandleDebugException.
constexpr usize kMaxReinsertSlots = 8;
constexpr usize kMaxBpCpus = acpi::kMaxCpus;
constexpr u64 kNoTask = ~0ULL; // sched::CurrentTaskId() "no current task"
struct ReinsertSlot
{
    bool pending;
    bool debugger_step; // a debugger owns this step too: after the re-patch the #DB is its stop
    u32 owner_cpu;      // compared only while owner_task == kNoTask (pre-scheduler boot)
    u64 owner_task;
    u64 addr;
    u64 seq; // hit order; a context's newest slot is its innermost pending step
};
ReinsertSlot g_reinsert[kMaxReinsertSlots]{};
u64 g_reinsert_seq = 0;

// Phase 3 stepping state. Set by BpStep when the operator wants
// to advance one instruction and re-suspend; consumed by the #DB
// handler on the following single-step trap. Single slot matches
// the single-CPU assumption; the scheduler can still run unrelated
// tasks while this one is stopped (they just won't be stepping).
struct SteppingSlot
{
    u64 task_id; // 0 = no stepping session active
    u32 bp_id;
};
SteppingSlot g_stepping{};

// Re-entrancy depth for the trap-handler entry points, per CPU. A non-zero
// value means a BP fired while this CPU was already inside one of the
// handlers — the cause is almost always a BP attached to a function the
// handler itself reaches (klog, the symbol resolver, the allocator). The
// unsafe-zone install gate catches this at install time for the common
// cases; the counter is the backstop for paths the gate doesn't know about
// (HW write watches, AllowUnsafe overrides). Indexed by the trapping CPU's
// id: #BP and #DB enter through interrupt gates (IF=0), so the id is stable
// for the handler's lifetime, and cpu ids are bounded by acpi::kMaxCpus.
// One global counter made a second CPU's unrelated hit look like recursion.
u32 g_handler_depth[kMaxBpCpus]{};

bool IsInKernelText(u64 va)
{
    const u64 lo = reinterpret_cast<u64>(_text_start);
    const u64 hi = reinterpret_cast<u64>(_text_end);
    return va >= lo && va < hi;
}

// Patch a single byte in kernel .text. Flips the containing 4 KiB
// page writable, writes the byte, flips it back to R+X. Caller
// MUST hold g_lock.
//
// Single-CPU only: SetPteFlags4K invlpg's this CPU alone and nothing
// serialises other CPUs' instruction fetch. Software breakpoints therefore
// exist only while no AP has ever run: BpRetireSoftwareForSmp restores every
// original byte before the first AP's INIT IPI, and BpInstallSoftware refuses
// afterwards (latched, so an S3 / offline dip back to one CPU stays closed).
// A freshly started AP loads CR3 with no stale TLB entry for the page.
// GAP: no software breakpoints on SMP (use hardware breakpoints, DR0-DR3);
// revisit with an IPI rendezvous (park peers, patch, invlpg + serialise on
// every CPU).
void PokeByte(u64 va, u8 byte)
{
    if (arch::SmpCpusOnline() > 1)
    {
        // Unreachable while the retire-before-AP invariant holds. A
        // cross-modifying write with peers running could leave a peer
        // executing a stale int3 or caching a writable .text PTE: fail closed.
        core::PanicWithValue("debug/bp", "PokeByte with peer CPUs online", va);
    }
    const u64 page = va & ~0xFFFULL;
    mm::SetPteFlags4K(page, mm::kPagePresent | mm::kPageWritable);
    *reinterpret_cast<volatile u8*>(va) = byte;
    // Serialise so a subsequent instruction fetch on this CPU
    // picks up the new byte. iretq at the end of the trap
    // handler is itself a serialising instruction, but add mfence
    // defensively — the window between PokeByte and iretq could
    // otherwise include speculative fetches of the old line.
    asm volatile("mfence" ::: "memory");
    mm::SetPteFlags4K(page, mm::kPagePresent);
}

u8 PeekByte(u64 va)
{
    return *reinterpret_cast<volatile u8*>(va);
}

// True iff `s` is a pending reinsert owned by the context (task, cpu_id).
// The CPU id only identifies a context while there is no current task
// (pre-scheduler boot, where the BP self-test runs). Caller holds g_lock.
bool ReinsertOwnedBy(const ReinsertSlot& s, u64 task, u32 cpu_id)
{
    return s.pending && s.owner_task == task && (task != kNoTask || s.owner_cpu == cpu_id);
}

// The current context's innermost pending reinsert (its newest slot), or
// nullptr. Trap / stop-loop context (IF=0); caller holds g_lock.
ReinsertSlot* FindReinsertForCurrent()
{
    const u64 task = sched::CurrentTaskId();
    const u32 cpu_id = cpu::CurrentCpuIdOrBsp();
    ReinsertSlot* newest = nullptr;
    for (auto& s : g_reinsert)
    {
        if (ReinsertOwnedBy(s, task, cpu_id) && (newest == nullptr || s.seq > newest->seq))
            newest = &s;
    }
    return newest;
}

// Record a pending reinsert at `addr` for the current context. Reuses the
// context's own slot for the same address (a BP re-installed at PC while
// its step was pending, then hit again), else takes the first free slot.
// Returns nullptr when every slot is busy. Trap context (IF=0); caller
// holds g_lock.
ReinsertSlot* ClaimReinsertSlot(u64 addr, bool debugger_step)
{
    const u64 task = sched::CurrentTaskId();
    const u32 cpu_id = cpu::CurrentCpuIdOrBsp();
    ReinsertSlot* slot = nullptr;
    for (auto& s : g_reinsert)
    {
        if (ReinsertOwnedBy(s, task, cpu_id) && s.addr == addr)
        {
            slot = &s;
            break;
        }
    }
    if (slot == nullptr)
    {
        for (auto& s : g_reinsert)
        {
            if (!s.pending)
            {
                slot = &s;
                break;
            }
        }
    }
    if (slot == nullptr)
        return nullptr;
    slot->pending = true;
    slot->debugger_step = debugger_step;
    slot->owner_cpu = cpu_id;
    slot->owner_task = task;
    slot->addr = addr;
    slot->seq = ++g_reinsert_seq;
    return slot;
}

// Take a software BP out of service: wake any task parked on it, put the
// original byte back, free the table row. A reinsert still pending for
// the address stays pending (its TF is already in a trap frame); the #DB
// sees the entry is gone and skips the 0xCC write. Caller holds g_lock
// (the recursion exit in BpHandleBreakpoint may run on the CPU that already
// holds it, inside the outer handler's critical section; see there).
void DropSwEntry(BpEntry& e)
{
    if (e.stopped_task_id != 0)
    {
        sched::WaitQueueWakeAll(&e.wq);
        e.stopped_task_id = 0;
        e.stopped_frame = nullptr;
        e.stopped_as = nullptr;
    }
    PokeByte(e.address, e.orig_byte);
    e.id = 0;
}

BpEntry* FindSwByAddr(u64 va)
{
    for (auto& e : g_sw_table)
    {
        if (e.id != 0 && e.address == va)
            return &e;
    }
    return nullptr;
}

BpEntry* FindSwById(u32 id)
{
    for (auto& e : g_sw_table)
    {
        if (e.id == id)
            return &e;
    }
    return nullptr;
}

BpEntry* FindHwBySlot(u8 slot)
{
    for (auto& e : g_hw_table)
    {
        if (e.id != 0 && e.hw_slot == slot)
            return &e;
    }
    return nullptr;
}

BpEntry* FindHwById(u32 id)
{
    for (auto& e : g_hw_table)
    {
        if (e.id == id)
            return &e;
    }
    return nullptr;
}

BpEntry* AllocSwSlot()
{
    for (auto& e : g_sw_table)
    {
        if (e.id == 0)
            return &e;
    }
    return nullptr;
}

// Returns an empty slot id 0..3, or -1 if all four DRs are taken.
int AllocHwSlot()
{
    for (u8 s = 0; s < kMaxHwSlots; ++s)
    {
        if (FindHwBySlot(s) == nullptr)
            return int(s);
    }
    return -1;
}

void WriteDrNumber(u8 slot, u64 addr)
{
    switch (slot)
    {
    case 0:
        dr::WriteDr0(addr);
        break;
    case 1:
        dr::WriteDr1(addr);
        break;
    case 2:
        dr::WriteDr2(addr);
        break;
    case 3:
        dr::WriteDr3(addr);
        break;
    default:
        // Hardware has DR0..DR3 only -- slot >= 4 is a caller bug.
        KLOG_ONCE_WARN("debug/bp", "WriteDrNumber called with slot >= 4 (no DR register exists)");
        break;
    }
}

u64 ReadDrNumber(u8 slot)
{
    switch (slot)
    {
    case 0:
        return dr::ReadDr0();
    case 1:
        return dr::ReadDr1();
    case 2:
        return dr::ReadDr2();
    case 3:
        return dr::ReadDr3();
    default:
        return 0;
    }
}

u64 KindToRw(BpKind k)
{
    switch (k)
    {
    case BpKind::HwWrite:
        return dr::kDr7RwWrite;
    case BpKind::HwReadWrite:
        return dr::kDr7RwReadWrite;
    case BpKind::HwExecute:
    case BpKind::Software:
    default:
        return dr::kDr7RwExecute;
    }
}

u64 LenToDr7(BpLen l)
{
    switch (l)
    {
    case BpLen::One:
        return dr::kDr7Len1;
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

void PublishHwDrSnapshotLocked()
{
    const u64 seq = __atomic_load_n(&g_hw_dr_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&g_hw_dr_seq, seq + 1u, __ATOMIC_RELEASE);
    u8 mask = 0;
    for (u8 s = 0; s < kMaxHwSlots; ++s)
    {
        BpEntry* e = FindHwBySlot(s);
        if (e != nullptr)
        {
            g_hw_dr_snap[s].address = e->address;
            g_hw_dr_snap[s].owner_pid = e->owner_pid;
            g_hw_dr_snap[s].rw = KindToRw(e->kind);
            g_hw_dr_snap[s].len = LenToDr7(e->len);
            g_hw_dr_snap[s].active = 1u;
            mask |= static_cast<u8>(1u << s);
        }
        else
        {
            g_hw_dr_snap[s].address = 0;
            g_hw_dr_snap[s].owner_pid = 0;
            g_hw_dr_snap[s].rw = 0;
            g_hw_dr_snap[s].len = 0;
            g_hw_dr_snap[s].active = 0u;
        }
    }
    __atomic_store_n(&g_hw_active_mask, mask, __ATOMIC_RELEASE);
    __atomic_store_n(&g_hw_dr_seq, seq + 2u, __ATOMIC_RELEASE);
}

void ApplyDrSlot(u8 slot, u64 addr, u64 rw, u64 len)
{
    WriteDrNumber(slot, addr);
    u64 dr7 = dr::ReadDr7();
    // Clear the slot's R/W + LEN nibble, then OR the new bits.
    dr7 &= ~dr::Dr7SlotMask(slot);
    dr7 |= dr::MakeDr7SlotBits(slot, rw, len);
    // Enable the slot (Local-enable) and set the reserved MBS bit.
    dr7 |= dr::Dr7SlotEnableBit(slot) | dr::kDr7Mbs;
    dr::WriteDr7(dr7);
}

void ClearDrSlot(u8 slot)
{
    WriteDrNumber(slot, 0);
    u64 dr7 = dr::ReadDr7();
    dr7 &= ~dr::Dr7SlotMask(slot);
    dr7 &= ~dr::Dr7SlotEnableBit(slot);
    dr::WriteDr7(dr7);
}

// Take a hardware BP out of service: wake any task parked on it, disarm
// its debug-register slot, free the table row. Caller holds g_lock.
void DropHwEntry(BpEntry& e)
{
    if (e.stopped_task_id != 0)
    {
        sched::WaitQueueWakeAll(&e.wq);
        e.stopped_task_id = 0;
        e.stopped_frame = nullptr;
        e.stopped_as = nullptr;
    }
    ClearDrSlot(e.hw_slot);
    e.id = 0;
    PublishHwDrSnapshotLocked();
}

// ------------------ Safety: unsafe-zone blocklist ------------
//
// A BP fired inside the trap dispatcher / klog / heap / scheduler
// / panic / spinlock primitives recurses into its own handler
// (logging, suspension, stack-frame inspection — all of those
// reach the very paths the BP is attached to). The result is
// triple-fault on UP, SMP-wide deadlock on multi-CPU, or a klog
// flood drowning the serial console. To cut that off at install
// time we resolve a curated list of demangled symbol-name
// substrings against the embedded `.symtab` at BpInit and cache
// each match's [addr, addr+size) range. Operators who knowingly
// want to BP a critical path pass `BpInstallFlags::AllowUnsafe`.
//
// The list is a compromise:
//   * Aggressive enough to catch the common footguns (the
//     dispatcher, the panic path, the symbol resolver, the
//     allocator, the scheduler core, the serial writer).
//   * Conservative on substring matches — exact `BpHandle...`
//     and unique tokens like `Schedule(` / `Panic(` only.
//     Vague tokens (`Init`, `Read`) would over-block.
//
// Phase-2 work: graduate to a build-script-emitted list (cheap to
// extend, no name fragility), add operator-extensible runtime
// `dbg bp unsafe-add <addr> <name>` for site-specific lockouts.

// The curated substrings match about 150-165 sized symbols in the x86_64
// debug kernel (nm -C -S count, 2026-12); 128 filled up and left the rest
// unprotected at install time. 256 x 24 B of BSS keeps headroom.
constexpr usize kMaxUnsafeRanges = 256;

struct UnsafeRangeSlot
{
    u64 lo;
    u64 hi;
    const char* name;
};

UnsafeRangeSlot g_unsafe[kMaxUnsafeRanges]{};
usize g_unsafe_count = 0;

bool SubstringMatch(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr)
        return false;
    for (u32 i = 0; hay[i] != 0; ++i)
    {
        u32 j = 0;
        while (needle[j] != 0 && hay[i + j] == needle[j])
            ++j;
        if (needle[j] == 0)
            return true;
    }
    return false;
}

// Curated list of demangled-name substrings that mark a function
// the BP handler itself reaches. Order matters only for the log
// readability — we record every match. Substrings must be
// distinctive enough not to over-match common helpers.
const char* const kUnsafeSubstrings[] = {
    // The breakpoint subsystem itself — fires on every BP.
    "BpHandleBreakpoint",
    "BpHandleDebug",
    "BpReadRegs",
    "BpReadMem",
    "BpResume",
    "BpStep",

    // Symbol resolution — used by the BP-hit log line and the
    // panic dump.
    "ResolveAddress",
    "WriteResolvedAddress",
    "WriteAddressWithSymbol",

    // Logging primitives — every diagnostic the BP handler emits
    // routes through these.
    "SerialWrite",
    "SerialWriteByte",
    "KlogEmit",
    "KlogWrite",

    // Panic + trap dispatch — recursion here means we can't
    // even report the recursion.
    "TrapDispatch",
    "Panic",
    "isr_common",
    "PageFaultHandler",

    // Scheduler / context switch / lock primitives — suspend-on-
    // hit while holding sched/lock state deadlocks the box.
    "Schedule(",
    "ContextSwitch",
    "SpinLockAcquire",
    "SpinLockRelease",

    // Memory allocators — BP handler may log + allocate.
    "KMalloc",
    "KFree",
    "AllocateFrame",
};

// Walk the embedded symbol table, populate `g_unsafe` with every
// row whose demangled name contains any of the curated tokens.
// Called from BpInit (after the lock is held). Idempotent —
// safe to call multiple times; subsequent calls reset the table.
// Returns true when symbols were present and sets *out_count so the
// caller can emit KLOG lines after releasing g_lock.
bool PopulateUnsafeRanges(usize* out_count)
{
    g_unsafe_count = 0;
    const u64 total = core::SymbolTableSize();
    if (total == 0)
        return false; // stage-1 build with no embedded symbols
    constexpr u32 kSubstringCount = sizeof(kUnsafeSubstrings) / sizeof(kUnsafeSubstrings[0]);

    const auto* entries = core::g_duetos_symtab_entries;
    const u64 count = core::g_duetos_symtab_count;
    for (u64 i = 0; i < count && g_unsafe_count < kMaxUnsafeRanges; ++i)
    {
        const auto& e = entries[i];
        if (e.size == 0)
            continue;
        for (u32 k = 0; k < kSubstringCount; ++k)
        {
            if (SubstringMatch(e.name, kUnsafeSubstrings[k]))
            {
                g_unsafe[g_unsafe_count].lo = e.addr;
                g_unsafe[g_unsafe_count].hi = e.addr + e.size;
                g_unsafe[g_unsafe_count].name = e.name;
                ++g_unsafe_count;
                break;
            }
        }
    }
    if (out_count != nullptr)
        *out_count = g_unsafe_count;
    return true;
}

bool InUnsafeRange(u64 va) /* MUST hold g_lock */
{
    for (usize i = 0; i < g_unsafe_count; ++i)
    {
        if (va >= g_unsafe[i].lo && va < g_unsafe[i].hi)
            return true;
    }
    return false;
}

} // namespace

void BpInit()
{
    bool populated_unsafe = false;
    usize unsafe_count = 0;
    {
        sync::SpinLockGuard g(g_lock);
        if (g_inited)
            return;
        for (auto& e : g_sw_table)
        {
            e.id = 0;
            e.wq = sched::WaitQueue{};
            e.stopped_task_id = 0;
            e.stopped_frame = nullptr;
            e.stopped_as = nullptr;
        }
        for (auto& e : g_hw_table)
        {
            e.id = 0;
            e.wq = sched::WaitQueue{};
            e.stopped_task_id = 0;
            e.stopped_frame = nullptr;
            e.stopped_as = nullptr;
        }
        g_next_id = 1;
        for (auto& r : g_reinsert)
            r.pending = false;
        g_stepping.task_id = 0;
        g_stepping.bp_id = 0;
        // Clear the DR state to a known baseline. All slots disabled,
        // MBS bit set (required by the architecture), DR6 reset to
        // its power-on value so stale status bits don't surface as
        // phantom hits.
        dr::WriteDr7(dr::kDr7Mbs);
        dr::WriteDr0(0);
        dr::WriteDr1(0);
        dr::WriteDr2(0);
        dr::WriteDr3(0);
        dr::WriteDr6(dr::kDr6InitValue);
        populated_unsafe = PopulateUnsafeRanges(&unsafe_count);
        g_inited = true;
    }
    if (populated_unsafe)
    {
        KLOG_INFO_V("debug/bp", "unsafe-zone ranges populated: count=", unsafe_count);
        if (unsafe_count == kMaxUnsafeRanges)
        {
            // Hitting the cap means the curated substring list matched
            // more symbols than the table can hold; some critical paths
            // are unprotected at install time. The re-entrancy guard
            // still backstops them; raise kMaxUnsafeRanges.
            KLOG_WARN("debug/bp", "unsafe-zone table FULL — some critical paths unprotected at install time");
        }
    }
    KLOG_INFO("debug/bp", "breakpoint subsystem online");
}

bool BpAddressInUnsafeZone(u64 va)
{
    sync::SpinLockGuard g(g_lock);
    return InUnsafeRange(va);
}

usize BpUnsafeRangesList(BpUnsafeRange* out, usize cap)
{
    if (out == nullptr || cap == 0)
        return 0;
    sync::SpinLockGuard g(g_lock);
    const usize n = (g_unsafe_count < cap) ? g_unsafe_count : cap;
    for (usize i = 0; i < n; ++i)
    {
        out[i].lo = g_unsafe[i].lo;
        out[i].hi = g_unsafe[i].hi;
        out[i].name = g_unsafe[i].name;
    }
    return n;
}

void BpTeardown()
{
    {
        sync::SpinLockGuard g(g_lock);
        if (!g_inited)
            return;
        // Disarm all hardware breakpoint slots — DR7 to MBS-only with
        // every L0..L3 / G0..G3 enable bit cleared, then zero each
        // address register so a stale virtual address can't survive an
        // accidental DR7 re-enable. Mirrors the BpInit baseline.
        dr::WriteDr7(dr::kDr7Mbs);
        dr::WriteDr0(0);
        dr::WriteDr1(0);
        dr::WriteDr2(0);
        dr::WriteDr3(0);
        // Drop every software / hardware table entry. Software
        // breakpoints leave behind int3 patches in the .text bytes
        // they targeted; the table loses the original-byte record
        // here, so a later BpInit + new install at the same VA would
        // observe an int3 in place of the original instruction. v0
        // accepts that — restartable breakpoints are a debugger-only
        // surface and the operator is expected to manually
        // unregister the old IDs first via BpRemove. Real Linux's
        // perf_event subsystem has the same caveat.
        for (auto& e : g_sw_table)
        {
            e.id = 0;
            e.wq = sched::WaitQueue{};
            e.stopped_task_id = 0;
            e.stopped_frame = nullptr;
            e.stopped_as = nullptr;
        }
        for (auto& e : g_hw_table)
        {
            e.id = 0;
            e.wq = sched::WaitQueue{};
            e.stopped_task_id = 0;
            e.stopped_frame = nullptr;
            e.stopped_as = nullptr;
        }
        g_next_id = 1;
        for (auto& r : g_reinsert)
            r.pending = false;
        g_stepping.task_id = 0;
        g_stepping.bp_id = 0;
        PublishHwDrSnapshotLocked();
        g_inited = false;
    }
    KLOG_INFO("debug/bp", "breakpoint subsystem offline");
}

BreakpointId BpInstallSoftware(u64 kernel_va, bool suspend_on_hit, BpError* err, BpHitCallback on_hit,
                               BpInstallFlags flags)
{
    auto set_err = [&](BpError e)
    {
        if (err)
            *err = e;
    };
    if (!IsInKernelText(kernel_va))
    {
        set_err(BpError::InvalidAddress);
        return kBpIdNone;
    }
    if (arch::SmpCpusOnline() != 1)
    {
        set_err(BpError::SmpUnsupported);
        return kBpIdNone;
    }
    bool unsafe_refused = false;
    u32 installed_id = 0;
    BpError outcome = BpError::None;
    {
        sync::SpinLockGuard g(g_lock);
        const bool allow_unsafe = (static_cast<u8>(flags) & static_cast<u8>(BpInstallFlags::AllowUnsafe)) != 0;
        if (__atomic_load_n(&g_sw_retired_for_smp, __ATOMIC_ACQUIRE))
        {
            // An AP has started since boot (see PokeByte): the single-CPU
            // patch window is closed for good, even if only one CPU is
            // online again after an S3 park or an offline dip.
            outcome = BpError::SmpUnsupported;
        }
        else if (!allow_unsafe && InUnsafeRange(kernel_va))
        {
            unsafe_refused = true;
            outcome = BpError::UnsafeZone;
        }
        else if (FindSwByAddr(kernel_va) != nullptr)
        {
            outcome = BpError::InvalidAddress; // already installed
        }
        else
        {
            BpEntry* slot = AllocSwSlot();
            if (slot == nullptr)
            {
                outcome = BpError::TableFull;
            }
            else
            {
                slot->id = g_next_id++;
                slot->kind = BpKind::Software;
                slot->len = BpLen::One;
                slot->hw_slot = 0xFF;
                slot->suspend_on_hit = suspend_on_hit;
                slot->address = kernel_va;
                slot->owner_pid = 0; // SW BPs are kernel-scope only in phase 2a
                slot->orig_byte = PeekByte(kernel_va);
                slot->hit_count = 0;
                slot->wq = sched::WaitQueue{};
                slot->stopped_task_id = 0;
                slot->stopped_frame = nullptr;
                slot->stopped_as = nullptr;
                slot->on_hit = on_hit;
                PokeByte(kernel_va, 0xCC);
                installed_id = slot->id;
            }
        }
    }
    if (unsafe_refused)
    {
        KLOG_WARN_V("debug/bp", "SW BP refused (unsafe zone) addr=", kernel_va);
        set_err(BpError::UnsafeZone);
        return kBpIdNone;
    }
    if (outcome != BpError::None)
    {
        set_err(outcome);
        return kBpIdNone;
    }
    KLOG_INFO_2V("debug/bp", "SW BP installed", "addr", kernel_va, "id", installed_id);
    set_err(BpError::None);
    return {installed_id};
}

void BpRetireSoftwareForSmp()
{
    if (__atomic_load_n(&g_sw_retired_for_smp, __ATOMIC_ACQUIRE))
        return; // already retired; nothing can have been installed since
    u32 retired = 0;
    {
        sync::SpinLockGuard g(g_lock);
        __atomic_store_n(&g_sw_retired_for_smp, true, __ATOMIC_RELEASE);
        for (auto& e : g_sw_table)
        {
            if (e.id != 0)
            {
                // Still single-CPU: the caller runs before the AP's INIT
                // IPI, so PokeByte's local invlpg is the whole shootdown.
                // A pending reinsert for this address sees the entry gone
                // and skips the 0xCC write.
                DropSwEntry(e);
                ++retired;
            }
        }
    }
    if (retired != 0)
    {
        KLOG_WARN_V("debug/bp", "software breakpoints retired before AP start; use hardware breakpoints on SMP",
                    retired);
    }
}

bool BpSoftwareRetiredForSmp()
{
    return __atomic_load_n(&g_sw_retired_for_smp, __ATOMIC_ACQUIRE);
}

BreakpointId BpInstallHardware(u64 va, BpKind kind, BpLen len, u64 owner_pid, bool suspend_on_hit, BpError* err,
                               BpHitCallback on_hit, BpInstallFlags flags)
{
    auto set_err = [&](BpError e)
    {
        if (err)
            *err = e;
    };
    if (kind == BpKind::Software)
    {
        set_err(BpError::BadKind);
        return kBpIdNone;
    }
    if (kind == BpKind::HwExecute && len != BpLen::One)
    {
        set_err(BpError::BadKind);
        return kBpIdNone;
    }
    bool unsafe_refused = false;
    u32 installed_id = 0;
    BpError outcome = BpError::None;
    {
        // Phase 2: HW breakpoints ride per-task DR state through
        // context switches, so SMP is safe without an IPI shootdown —
        // each CPU re-loads the running task's DRs on every switch-in.
        sync::SpinLockGuard g(g_lock);
        // ML-05: the unsafe-zone gate applies to ALL hardware-BP kinds.
        // The unsafe ranges are the .text of critical functions (the BP
        // handler itself, KMalloc, AllocateFrame, …); a Hw-write /
        // Hw-read-write watch landing inside one of those code ranges arms
        // a DR that fires a #DB while that very code runs — the same
        // recursion class an exec BP would. Kernel callers that knowingly
        // need a watch there pass BpInstallFlags::AllowUnsafe.
        const bool allow_unsafe = (static_cast<u8>(flags) & static_cast<u8>(BpInstallFlags::AllowUnsafe)) != 0;
        if (!allow_unsafe && InUnsafeRange(va))
        {
            unsafe_refused = true;
            outcome = BpError::UnsafeZone;
        }
        else
        {
            // Reserve at least (kMaxHwSlots - kMaxRing3HwSlotsTotal) hardware
            // slots for kernel-owned watches so ring-3 kCapDebug callers cannot
            // starve kernel debugging or GDB watches (gm:s09:00).
            u32 ring3_used = 0;
            if (owner_pid != 0)
            {
                for (const auto& entry : g_hw_table)
                {
                    if (entry.id != 0 && entry.owner_pid != 0)
                        ++ring3_used;
                }
            }
            if (owner_pid != 0 && ring3_used >= kMaxRing3HwSlotsTotal)
            {
                outcome = BpError::NoHwSlot;
            }
            else
            {
                int s = AllocHwSlot();
                if (s < 0)
                {
                    outcome = BpError::NoHwSlot;
                }
                else
                {
                    BpEntry* e = nullptr;
                    for (auto& entry : g_hw_table)
                    {
                        if (entry.id == 0)
                        {
                            e = &entry;
                            break;
                        }
                    }
                    if (e == nullptr)
                    {
                        outcome = BpError::TableFull;
                    }
                    else
                    {
                        e->id = g_next_id++;
                        e->kind = kind;
                        e->len = len;
                        e->hw_slot = u8(s);
                        e->suspend_on_hit = suspend_on_hit;
                        e->address = va;
                        e->owner_pid = owner_pid;
                        e->hit_count = 0;
                        e->wq = sched::WaitQueue{};
                        e->stopped_task_id = 0;
                        e->stopped_frame = nullptr;
                        e->stopped_as = nullptr;
                        e->on_hit = on_hit;
                        PublishHwDrSnapshotLocked();
                        const core::Process* cur_proc = core::CurrentProcess();
                        const u64 cur_pid = (cur_proc != nullptr) ? cur_proc->pid : 0ULL;
                        if (owner_pid == 0 || cur_pid == owner_pid)
                            ApplyDrSlot(u8(s), va, KindToRw(kind), LenToDr7(len));
                        installed_id = e->id;
                    }
                }
            }
        }
    }
    if (unsafe_refused)
    {
        KLOG_WARN_V("debug/bp", "HW BP refused (unsafe zone) addr=", va);
        set_err(BpError::UnsafeZone);
        return kBpIdNone;
    }
    if (outcome != BpError::None)
    {
        set_err(outcome);
        return kBpIdNone;
    }
    KLOG_INFO_2V("debug/bp", "HW BP installed", "addr", va, "id", installed_id);
    set_err(BpError::None);
    return {installed_id};
}

BpError BpRemove(BreakpointId id, u64 requester_pid)
{
    if (id.value == 0)
        return BpError::NotInstalled;
    enum class RemovedKind : u8
    {
        None,
        Software,
        Hardware,
    };
    RemovedKind removed_kind = RemovedKind::None;
    u32 removed_id = 0;
    {
        sync::SpinLockGuard g(g_lock);
        BpEntry* sw = FindSwById(id.value);
        if (sw != nullptr)
        {
            // Cross-owner guard: a ring-3 caller (requester_pid != 0)
            // cannot remove a BP it doesn't own. Kernel-scope removal
            // (requester_pid == 0) is always allowed — that's the
            // shell, the self-test, and process-exit cleanup.
            if (requester_pid != 0 && sw->owner_pid != requester_pid)
                return BpError::NotInstalled;
            // DropSwEntry auto-wakes any task parked on this BP so it
            // doesn't strand on a dead queue. A reinsert still pending for
            // this address stays pending on purpose: the hit already set TF,
            // so the coming #DB must still be consumed by its owner (and TF
            // cleared). BpHandleDebug sees the entry is gone and skips the
            // 0xCC write.
            removed_kind = RemovedKind::Software;
            removed_id = sw->id;
            DropSwEntry(*sw);
        }
        else
        {
            BpEntry* hw = FindHwById(id.value);
            if (hw != nullptr)
            {
                if (requester_pid != 0 && hw->owner_pid != requester_pid)
                    return BpError::NotInstalled;
                removed_kind = RemovedKind::Hardware;
                removed_id = hw->id;
                DropHwEntry(*hw);
            }
        }
    }
    if (removed_kind == RemovedKind::Software)
    {
        KLOG_INFO_V("debug/bp", "SW BP removed id", removed_id);
        return BpError::None;
    }
    if (removed_kind == RemovedKind::Hardware)
    {
        KLOG_INFO_V("debug/bp", "HW BP removed id", removed_id);
        return BpError::None;
    }
    return BpError::NotInstalled;
}

u32 BpRemoveAllForOwner(u64 owner_pid)
{
    // Kernel-owned BPs (shell, self-test, GDB stub) are never tied to a
    // process lifetime.
    if (owner_pid == 0)
        return 0;
    u32 removed = 0;
    {
        sync::SpinLockGuard g(g_lock);
        // Only HW entries carry a non-zero owner: SYS_BP_INSTALL arms HW
        // watches, and software BPs are kernel-scope (owner_pid = 0).
        for (auto& hw : g_hw_table)
        {
            if (hw.id != 0 && hw.owner_pid == owner_pid)
            {
                DropHwEntry(hw);
                ++removed;
            }
        }
    }
    if (removed != 0)
        KLOG_DEBUG_V("debug/bp", "HW BPs released at owner exit, count=", removed);
    return removed;
}

// ------------------ Phase 3: resume + step + inspect --------

// Forward decls — definitions lower in the file, after the public
// API. FindById and MaybeSuspend are namespace-scope helpers (not
// anon) because the public API and trap handlers both use them.
BpEntry* FindById(u32 id);
void MaybeSuspend(u32 bp_id, arch::TrapFrame* frame);

bool BpReadRegs(BreakpointId id, arch::TrapFrame* out)
{
    if (id.value == 0 || out == nullptr)
        return false;
    sync::SpinLockGuard g(g_lock);
    BpEntry* e = FindById(id.value);
    if (e == nullptr || e->stopped_frame == nullptr)
        return false;
    // Byte-copy the frame. No memcpy to avoid pulling in a
    // freestanding dependency.
    const u8* src = reinterpret_cast<const u8*>(e->stopped_frame);
    u8* dst = reinterpret_cast<u8*>(out);
    for (usize i = 0; i < sizeof(arch::TrapFrame); ++i)
        dst[i] = src[i];
    return true;
}

BpError BpWriteRegs(BreakpointId id, const arch::TrapFrame* in)
{
    if (id.value == 0 || in == nullptr)
        return BpError::NotInstalled;
    sync::SpinLockGuard g(g_lock);
    BpEntry* e = FindById(id.value);
    if (e == nullptr || e->stopped_frame == nullptr || e->stopped_task_id == 0)
        return BpError::NotInstalled;
    // The edited frame is iretq'd to ring 3 (CS forced to the 64-bit user
    // selector below), so RIP and RSP must lie in the canonical user half,
    // the predicate every return stub's gate enforces (mm/uaccess_bounds.h).
    // Refuse before touching the frame: a non-canonical RIP would otherwise
    // reach the gate's slow path and cost the debuggee its life.
    if (!mm::IsCanonicalUserReturnRip(in->rip) || !mm::IsCanonicalUserReturnRip(in->rsp))
        return BpError::InvalidAddress;
    arch::TrapFrame* tf = e->stopped_frame;

    // GPRs transfer verbatim.
    // Captured before the copy: whether the operator moved RIP decides
    // whether the stopped frame's RF still applies (below).
    const u64 stopped_rip = tf->rip;
    tf->rax = in->rax;
    tf->rbx = in->rbx;
    tf->rcx = in->rcx;
    tf->rdx = in->rdx;
    tf->rsi = in->rsi;
    tf->rdi = in->rdi;
    tf->rbp = in->rbp;
    tf->r8 = in->r8;
    tf->r9 = in->r9;
    tf->r10 = in->r10;
    tf->r11 = in->r11;
    tf->r12 = in->r12;
    tf->r13 = in->r13;
    tf->r14 = in->r14;
    tf->r15 = in->r15;
    tf->rip = in->rip;
    tf->rsp = in->rsp;

    // RFLAGS: the shared ring-3 allow-list (arch/x86_64/user_rflags.h),
    // same as SYS_THREAD_SET_CONTEXT and rt_sigreturn. Operator-chosen
    // arithmetic flags, DF and RF pass through; IF and reserved bit 1 are
    // forced; IOPL, NT, TF, VM, AC and ID are cleared. RF is decided by
    // RIP: left unchanged, the stopped frame's RF is carried over (the
    // execute-breakpoint path set it so the resume does not re-fire the
    // same breakpoint, and an edit that omits RF must not undo that);
    // moved, RF is cleared so an execute breakpoint at the new RIP fires.
    const u64 carried_rf = (tf->rip == stopped_rip) ? (tf->rflags & arch::kRflagsRf) : 0;
    const u64 requested = (tf->rip == stopped_rip) ? in->rflags : (in->rflags & ~arch::kRflagsRf);
    tf->rflags = arch::SanitizeUserRflags(requested | carried_rf);

    // Force ring-3 selectors. A malicious operator (or a buggy
    // GUI binding edit-fields to wide ints) passing kernel
    // selectors would otherwise iretq into ring 0 on resume.
    tf->cs = 0x2B; // kUserCodeSelector — matches syscall.cpp
    tf->ss = 0x33; // kUserDataSelector

    return BpError::None;
}

u64 BpReadMem(BreakpointId id, u64 user_va, u8* out, u64 len)
{
    if (id.value == 0 || out == nullptr || len == 0)
        return 0;

    // stopped_as is owned transitively by the parked Task's Process. Pin it
    // while the entry is stable under g_lock, then drop the IRQ-safe debugger
    // lock before entering the scheduler-backed VM mutation transaction.
    // A concurrent resume may clear the entry after this snapshot, but it
    // cannot destroy the retained AddressSpace or recycle a frame while an
    // AddressSpaceReadUserMemory transaction is copying from it.
    mm::AddressSpace* stopped_as = nullptr;
    {
        sync::SpinLockGuard g(g_lock);
        BpEntry* e = FindById(id.value);
        if (e == nullptr || e->stopped_task_id == 0 || e->stopped_as == nullptr)
            return 0;
        stopped_as = e->stopped_as;
        mm::AddressSpaceRetain(stopped_as);
    }

    u64 copied = 0;
    while (copied < len)
    {
        if (user_va > ~u64{0} - copied)
            break;
        const u64 current_va = user_va + copied;
        // Copy up to the end of the current 4 KiB page in one mutation
        // transaction. A peer may change a later page between iterations;
        // that is reported as the existing partial-read contract rather than
        // exposing an unpinned direct-map pointer.
        const u64 page_off = current_va & 0xFFFULL;
        const u64 page_room = 0x1000 - page_off;
        u64 chunk = len - copied;
        if (chunk > page_room)
            chunk = page_room;
        if (!mm::AddressSpaceReadUserMemory(stopped_as, current_va, out + copied, chunk))
            break;
        copied += chunk;
    }
    mm::AddressSpaceRelease(stopped_as);
    return copied;
}

BpError BpResume(BreakpointId id)
{
    if (id.value == 0)
        return BpError::NotInstalled;
    sync::SpinLockGuard g(g_lock);
    BpEntry* e = FindById(id.value);
    if (e == nullptr || e->stopped_task_id == 0)
        return BpError::NotInstalled;
    // WaitQueueWakeOne returns the Task* that was woken; we don't
    // need it here. The stopped_task_id field is cleared by the
    // resuming task itself when it returns from MaybeSuspend.
    sched::WaitQueueWakeOne(&e->wq);
    return BpError::None;
}

BpError BpStep(BreakpointId id)
{
    if (id.value == 0)
        return BpError::NotInstalled;
    sync::SpinLockGuard g(g_lock);
    BpEntry* e = FindById(id.value);
    if (e == nullptr || e->stopped_task_id == 0 || e->stopped_frame == nullptr)
        return BpError::NotInstalled;
    // Arm single-step on the resumed task's frame. Also record
    // the stepping session so the next #DB re-suspends on this
    // same BP instead of falling through to IsolateTask.
    e->stopped_frame->rflags |= 0x100ULL;
    g_stepping.task_id = e->stopped_task_id;
    g_stepping.bp_id = id.value;
    sched::WaitQueueWakeOne(&e->wq);
    return BpError::None;
}

usize BpList(BpInfo* out, usize cap)
{
    if (out == nullptr || cap == 0)
        return 0;
    sync::SpinLockGuard g(g_lock);
    usize written = 0;
    auto emit = [&](const BpEntry& e)
    {
        if (e.id == 0 || written >= cap)
            return;
        BpInfo& info = out[written++];
        info.id = {e.id};
        info.kind = e.kind;
        info.len = e.len;
        info.address = e.address;
        info.hit_count = e.hit_count;
        info.owner_pid = e.owner_pid;
        info.stopped_task_id = e.stopped_task_id;
        info.hw_slot = e.hw_slot;
        info.suspend_on_hit = e.suspend_on_hit;
        info.is_stopped = (e.stopped_task_id != 0);
        // _pad[7] intentionally left uninitialised — callers don't
        // read it. Explicit zero-fill would compile to a memset
        // call in freestanding mode; we have no kernel-side memset.
    };
    for (auto& e : g_sw_table)
        emit(e);
    for (auto& e : g_hw_table)
        emit(e);
    return written;
}

// Look up a BP entry by id in either the SW or HW table. Caller
// MUST hold g_lock. Returns nullptr if the id doesn't match any
// live slot.
BpEntry* FindById(u32 id) /* MUST hold g_lock */
{
    BpEntry* e = FindSwById(id);
    if (e != nullptr)
        return e;
    return FindHwById(id);
}

// Park the currently-running task on this BP's wait-queue. Must
// NOT be called with g_lock held — we acquire it briefly to set
// stopped_task_id / stopped_frame, release across the block, then
// re-acquire to clear. Returns when some other task calls
// WaitQueueWakeOne (via BpResume / BpStep / BpRemove).
//
// Phase 3 safety: only ring-3 hits suspend. A kernel-mode hit with
// suspend_on_hit set logs a "rejected" warning and resumes — we
// can't safely park a kernel-mode task without knowing it isn't
// holding a spinlock / mid-IRQ. The IrqNestDepthRaw telemetry that
// gates this is now live (traps.cpp), so Phase 4 — relaxing the
// kernel-mode suspend when depth == 0 and no locks are held — is
// unblocked; this site still takes the conservative resume until
// that relaxation is wired.
void MaybeSuspend(u32 bp_id, arch::TrapFrame* frame)
{
    if ((frame->cs & 3) != 3)
    {
        // Still might be a user BP hit vs. a suspend-on-hit request
        // for a kernel-installed BP; the flag check is below,
        // inside the lock.
    }
    sched::WaitQueue* wq = nullptr;
    u64 tid = 0;
    bool rejected_kernel = false;
    {
        sync::SpinLockGuard g(g_lock);
        BpEntry* e = FindById(bp_id);
        if (e == nullptr || !e->suspend_on_hit)
            return;
        if ((frame->cs & 3) != 3)
        {
            rejected_kernel = true;
        }
        else
        {
            tid = sched::CurrentTaskId();
            e->stopped_task_id = tid;
            e->stopped_frame = frame;
            e->stopped_as = core::CurrentProcess() != nullptr ? core::CurrentProcess()->as : nullptr;
            wq = &e->wq;
        }
    }
    if (rejected_kernel)
    {
        KLOG_WARN_V("debug/bp", "suspend-on-hit rejected: kernel-mode hit, id", bp_id);
        return;
    }
    KLOG_INFO_2V("debug/bp", "task suspended on BP", "bp_id", bp_id, "task_id", tid);
    // Interrupts are disabled at trap entry, so the check-then-
    // block pair required by WaitQueueBlock is already atomic.
    sched::WaitQueueBlock(wq);
    // Resumed — we were woken by BpResume / BpStep / BpRemove.
    {
        sync::SpinLockGuard g(g_lock);
        BpEntry* e = FindById(bp_id);
        if (e != nullptr)
        {
            e->stopped_task_id = 0;
            e->stopped_frame = nullptr;
            e->stopped_as = nullptr;
        }
    }
    KLOG_INFO_V("debug/bp", "task resumed from BP id", bp_id);
}

bool BpHandleBreakpoint(arch::TrapFrame* frame)
{
    // int3 (0xCC) pushes rip pointing to the byte AFTER the 0xCC,
    // so the patched address is rip - 1.
    const u64 bp_addr = frame->rip - 1;
    // #BP enters through an interrupt gate (IF=0): the id is stable for the
    // whole handler and indexes this CPU's recursion-depth slot.
    const u32 cpu_id = cpu::CurrentCpuIdOrBsp();

    // Cross-handler re-entrancy: a BP firing while this CPU is already
    // executing a BP handler means the BP is attached to a path the
    // handler itself reaches. Don't recurse. A SW BP of ours is taken out
    // of service and the trap resumes ON the original instruction (its
    // byte restored); resuming at bp+1 would land one byte into it. A
    // bare int3 that isn't ours resumes after itself, as before.
    if (g_handler_depth[cpu_id] > 0)
    {
        bool removed = false;
        {
            // This CPU already holding g_lock (the outer handler is inside
            // its critical section, working on a different entry): go on
            // without re-taking it; no other CPU can be in the table. Any
            // other holder is a peer CPU in a short IRQ-off section: wait
            // for it, so DropSwEntry's PokeByte and the row free never race
            // that holder's table walk or patch.
            sync::SpinLockRecursiveGuard g(g_lock);
            BpEntry* e = FindSwByAddr(bp_addr);
            if (e != nullptr)
            {
                frame->rip = bp_addr; // resume ON the instruction, never one byte into it
                DropSwEntry(*e);
                removed = true;
            }
        }
        KLOG_WARN_V("debug/bp",
                    removed ? "RECURSION: SW BP inside the BP handler path removed, addr="
                            : "RECURSION: nested handler entry at addr=",
                    bp_addr);
        return true;
    }
    ++g_handler_depth[cpu_id];

    u32 hit_id = 0;
    u64 hit_count = 0;
    bool no_slot = false;
    BpHitCallback hit_callback = nullptr;
    {
        sync::SpinLockGuard g(g_lock);
        BpEntry* e = FindSwByAddr(bp_addr);
        if (e == nullptr)
        {
            --g_handler_depth[cpu_id];
            return false; // spurious int3 — not one of ours
        }
        // TF already set in the frame: someone else's step was armed
        // (a debugger's, or this context's own stale reinsert step for a
        // BP re-installed at PC). The #DB after the re-patch then belongs
        // to the debugger unless a stop session says otherwise
        // (BpNoteDebuggerResume).
        const bool foreign_tf = (frame->rflags & 0x100ULL) != 0;
        frame->rip = bp_addr;
        ++e->hit_count;
        hit_id = e->id;
        hit_count = e->hit_count;
        hit_callback = e->on_hit;
        if (ClaimReinsertSlot(bp_addr, foreign_tf) != nullptr)
        {
            PokeByte(bp_addr, e->orig_byte);
            frame->rflags |= 0x100ULL; // RFLAGS.TF → single-step next insn
        }
        else
        {
            // Every slot busy: this hit cannot be stepped, so take the BP
            // out of service and resume on the original instruction.
            DropSwEntry(*e);
            no_slot = true;
        }
    }
    if (no_slot)
        KLOG_WARN_V("debug/bp", "SW BP removed: no free reinsert slot, addr=", bp_addr);
    KLOG_INFO_2V("debug/bp", "SW BP hit", "addr", bp_addr, "hits", hit_count);
    // Drop g_lock before invoking the on-hit callback OR the
    // potential block — both can re-enter through APIs that
    // need the lock (the inspector for MaybeSuspend; the GDB
    // stop loop for the callback). Drop the recursion-depth
    // guard here too: the synchronous danger window (klog +
    // PokeByte under g_lock) is over; a peer task that fires
    // a BP while we're parked in MaybeSuspend should be
    // handled normally, not skipped.
    --g_handler_depth[cpu_id];
    if (hit_callback != nullptr)
    {
        hit_callback({hit_id}, frame);
    }
    MaybeSuspend(hit_id, frame);
    return true;
}

bool BpHandleDebug(arch::TrapFrame* frame)
{
    // Cross-handler re-entrancy: see BpHandleBreakpoint above.
    // For #DB the recursive case is a HW write/read-write watch
    // installed on a kernel data slot the handler itself touches
    // (g_reinsert, g_stepping, the slot tables). Skip + log so
    // the trap iretqs without stacking into the same handler.
    // #DB enters through an interrupt gate (IF=0); see BpHandleBreakpoint.
    const u32 cpu_id = cpu::CurrentCpuIdOrBsp();
    if (g_handler_depth[cpu_id] > 0)
    {
        KLOG_WARN("debug/bp", "RECURSION: nested #DB handler entry");
        return true;
    }
    ++g_handler_depth[cpu_id];

    const u64 dr6 = dr::ReadDr6();
    bool claimed = false;
    u32 suspend_id = 0; // BP to park the caller on after DR6 clear

    // Single-step reinsert path. The CPU pushed rflags WITH TF
    // still set (auto-clear only applies to the live RFLAGS
    // while the handler runs — NOT to the saved image on the
    // stack). We must clear TF in the trap frame ourselves so
    // iretq resumes without stepping further.
    //
    // Only the current context's own pending reinsert is consumed: a BS
    // #DB from another task (preempted between its hit and its step, or
    // on another CPU) leaves this slot alone.
    //
    // Re-patch only while a SW BP is still registered at the address.
    // BpRemove (shell `bp del`, GDB `z0` from the stop loop, which GDB
    // sends on every stop) can run between the hit and this #DB; writing
    // 0xCC then would leave an int3 no entry claims, routed as a bare
    // SoftBreak with no RIP rollback, so execution would resume one byte
    // into the instruction. A BP re-installed at the same address
    // meanwhile already wrote its own 0xCC; writing it again is harmless.
    //
    // The step is ours to claim only when no debugger asked for it too.
    // GDB continues from a breakpoint by stepping over it (z0, vCont;s,
    // stop, Z0, c): that step's #DB is GDB's stop, so it is left unclaimed
    // and traps.cpp hands it to gdb::HandleDebugException, which sends
    // the T05. TF is cleared either way (the stub's own `s` re-sets it).
    //
    // Every BS #DB (any debugger single-step) looks here, so the guard is
    // the recursive one: a step through code that holds g_lock on this CPU
    // must not self-deadlock. That context can own no pending reinsert (the
    // step window is the one instruction at a BP address, entered with
    // g_lock released), so the lookup simply finds nothing.
    bool deliver_to_debugger = false;
    if ((dr6 & dr::kDr6Bs) != 0)
    {
        sync::SpinLockRecursiveGuard g(g_lock);
        ReinsertSlot* slot = FindReinsertForCurrent();
        if (slot != nullptr)
        {
            if (FindSwByAddr(slot->addr) != nullptr)
                PokeByte(slot->addr, 0xCC);
            deliver_to_debugger = slot->debugger_step;
            slot->pending = false;
            frame->rflags &= ~0x100ULL; // clear RFLAGS.TF
            if (!deliver_to_debugger)
                claimed = true;
        }

        // Stepping-session path. BpStep set g_stepping.{task_id,bp_id}
        // and woke a task whose BP had suspend_on_hit. The task ran one
        // instruction (the CPU single-stepped via TF) and now we're in
        // #DB with BS=1 — re-suspend it on the same BP. Must run AFTER
        // the reinsert block so a SW-BP step first re-patches 0xCC,
        // then re-parks. Read and consumed under g_lock: BpStep writes
        // the pair under it from another CPU, and an unlocked
        // read-then-clear could pair one session's task with another's
        // bp_id or wipe a session armed in between. CurrentTaskId() is
        // safe pre-scheduler (it returns ~0 before per-CPU install).
        if (g_stepping.task_id != 0 && g_stepping.task_id == sched::CurrentTaskId())
        {
            suspend_id = g_stepping.bp_id;
            g_stepping.task_id = 0;
            g_stepping.bp_id = 0;
            frame->rflags &= ~0x100ULL; // cancel TF before re-parking
            claimed = true;
        }
    }

    // Hardware-breakpoint hits. B0..B3 map to DR0..DR3; sticky
    // until software clears them by writing DR6.
    BpHitCallback hit_callback = nullptr;
    u32 hit_callback_id = 0;
    struct HwHitLog
    {
        u64 address;
        u64 hit_count;
        bool kernel_owned;
    };
    HwHitLog hw_logs[kMaxHwSlots] = {};
    u8 hw_log_count = 0;
    if ((dr6 & dr::kDr6Bn) != 0)
    {
        {
            sync::SpinLockGuard g(g_lock);
            const core::Process* cur_proc = core::CurrentProcess();
            const u64 cur_pid = (cur_proc != nullptr) ? cur_proc->pid : 0ULL;
            const u64 live_dr7 = dr::ReadDr7();
            bool any_exec = false;
            for (u8 slot = 0; slot < kMaxHwSlots; ++slot)
            {
                if ((dr6 & (1ULL << slot)) == 0)
                    continue;
                BpEntry* e = FindHwBySlot(slot);
                if (e == nullptr)
                {
                    ClearDrSlot(slot);
                    continue; // slot fired but no manager entry -- stale / racy
                }
                // Cross-process isolation & live-DR verification (gm:s09:00):
                // never attribute a stale or foreign CPU DR match to an
                // unrelated process or a kernel watch that now occupies the slot.
                if (e->owner_pid != 0 && e->owner_pid != cur_pid)
                {
                    ClearDrSlot(slot);
                    continue;
                }
                const u64 live_addr = ReadDrNumber(slot);
                const u64 expected_bits = dr::MakeDr7SlotBits(slot, KindToRw(e->kind), LenToDr7(e->len));
                const bool dr_matches = (live_addr == e->address) && ((live_dr7 & dr::Dr7SlotEnableBit(slot)) != 0) &&
                                        ((live_dr7 & dr::Dr7SlotMask(slot)) == expected_bits);
                if (!dr_matches)
                {
                    ClearDrSlot(slot);
                    continue;
                }
                ++e->hit_count;
                if (e->kind == BpKind::HwExecute)
                    any_exec = true;
                hw_logs[hw_log_count++] = HwHitLog{e->address, e->hit_count, e->owner_pid == 0};
                claimed = true;
                if (e->suspend_on_hit && suspend_id == 0)
                    suspend_id = e->id;
                if (e->on_hit != nullptr && hit_callback == nullptr)
                {
                    hit_callback = e->on_hit;
                    hit_callback_id = e->id;
                }
            }
            // For instruction (execute) breakpoints the Intel SDM says
            // the CPU sets RFLAGS.RF (Resume Flag) in the pushed image
            // so that iretq resumes without re-triggering the match on
            // the same fetch. TCG doesn't reliably propagate that bit,
            // so set it explicitly here — write breakpoints (trap-after
            // semantics) don't need it.
            if (any_exec)
                frame->rflags |= arch::kRflagsRf;
        }
        // ML-05: only the kernel-owned (owner_pid == 0) hit logs the
        // raw watched address at INFO. A ring-3-owned watch is now
        // confined to its own user half (SYS_BP_INSTALL gate), but we
        // still keep its address out of the default-level log so the
        // hit line never leaks an address-space layout detail.
        for (u8 i = 0; i < hw_log_count; ++i)
        {
            if (hw_logs[i].kernel_owned)
                KLOG_INFO_2V("debug/bp", "HW BP hit", "addr", hw_logs[i].address, "hits", hw_logs[i].hit_count);
            else
                KLOG_DEBUG_V("debug/bp", "HW BP hit (ring-3) hits=", hw_logs[i].hit_count);
        }
    }

    // Always clear DR6 on exit. Sticky B0..B3 / BS bits that the
    // CPU set survive iretq and would surface as a phantom hit
    // on the next unrelated #DB.
    dr::WriteDr6(dr::kDr6InitValue);

    // Drop the recursion-depth guard: synchronous danger window
    // (DR access + log emission) is over. Callback / suspend run
    // outside the guard so a peer task firing a BP isn't skipped
    // while we're parked in MaybeSuspend.
    --g_handler_depth[cpu_id];

    // GDB-style on-hit callback runs AFTER DR6 clear (so a
    // GDB session can read DR6 and see the cleared state if it
    // wants to) and BEFORE MaybeSuspend (the wait-queue path
    // would compete for the trap-context).
    if (hit_callback != nullptr)
    {
        hit_callback({hit_callback_id}, frame);
    }

    // Suspend-on-hit runs AFTER DR6 clear so the task resumes with
    // a clean status register next time it runs an instruction.
    if (suspend_id != 0)
        MaybeSuspend(suspend_id, frame);

    // A step the debugger asked for is the debugger's stop. Unclaimed,
    // traps.cpp hands the #DB to gdb::HandleDebugException. If an on-hit
    // callback already ran a stop for this trap, do not raise a second one.
    if (deliver_to_debugger && hit_callback == nullptr)
        return false;
    return claimed;
}

void BpNoteDebuggerResume(bool step)
{
    // Bounded: a peer frozen by the stop NMI may hold g_lock, and the stop
    // loop must not hang on it. On failure the flag keeps its hit-time value
    // and at worst one step stop is lost (the reinsert claims the #DB).
    sync::SpinLockTryGuard g(g_lock, sync::kSpinTryDefaultSpins);
    if (!g.held())
        return;
    ReinsertSlot* slot = FindReinsertForCurrent();
    if (slot != nullptr)
        slot->debugger_step = step;
}

// Sentinel used by BpSelfTest. `noinline + used` keeps it at a
// stable address and prevents LTO from inlining it into the test.
// The function intentionally does real work (a `nop`) so the SW-BP
// patch lands on an instruction byte with no special semantics.
__attribute__((noinline, used)) static void BpSelfTestTarget()
{
    asm volatile("nop");
}

void BpSyncCurrentCpuDrs(u64 owner_pid)
{
    // Fast path: when no HW breakpoints exist globally, skip DR writes unless
    // this CPU still has any local/global enable bit armed in DR7.
    if (__atomic_load_n(&g_hw_active_mask, __ATOMIC_ACQUIRE) == 0u)
    {
        if ((dr::ReadDr7() & 0xFFULL) != 0ULL)
        {
            dr::WriteDr7(dr::kDr7Mbs);
            dr::WriteDr0(0);
            dr::WriteDr1(0);
            dr::WriteDr2(0);
            dr::WriteDr3(0);
        }
        return;
    }

    HwDrSlotSnap local_snap[kMaxHwSlots]{};
    bool stable = false;
    for (u32 attempt = 0; attempt < 8u; ++attempt)
    {
        const u64 s1 = __atomic_load_n(&g_hw_dr_seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1ULL) != 0ULL)
            continue;
        for (u8 s = 0; s < kMaxHwSlots; ++s)
            local_snap[s] = g_hw_dr_snap[s];
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        const u64 s2 = __atomic_load_n(&g_hw_dr_seq, __ATOMIC_ACQUIRE);
        if (s1 == s2)
        {
            stable = true;
            break;
        }
    }

    u64 new_dr7 = dr::kDr7Mbs;
    u64 new_addr[kMaxHwSlots] = {};
    if (stable)
    {
        for (u8 s = 0; s < kMaxHwSlots; ++s)
        {
            if (local_snap[s].active != 0u &&
                (local_snap[s].owner_pid == 0ULL || (owner_pid != 0ULL && local_snap[s].owner_pid == owner_pid)))
            {
                new_addr[s] = local_snap[s].address;
                new_dr7 |= dr::Dr7SlotEnableBit(s) | dr::MakeDr7SlotBits(s, local_snap[s].rw, local_snap[s].len);
            }
        }
    }

    // Disarm DR7 before updating DR0..DR3 so no transient address/config
    // mismatch can fire while loading the next process's watchpoints.
    dr::WriteDr7(dr::kDr7Mbs);
    dr::WriteDr0(new_addr[0]);
    dr::WriteDr1(new_addr[1]);
    dr::WriteDr2(new_addr[2]);
    dr::WriteDr3(new_addr[3]);
    dr::WriteDr7(new_dr7);
}

bool BpSelfTest()
{
    const u64 target = reinterpret_cast<u64>(&BpSelfTestTarget);

    // --- SW BP round-trip -------------------------------------
    BpError err = BpError::None;
    BreakpointId sw_id = BpInstallSoftware(target, /*suspend_on_hit=*/false, &err);
    if (err != BpError::None)
    {
        KLOG_WARN_V("debug/bp", "self-test: SW install failed, err", static_cast<u64>(err));
        return false;
    }
    BpSelfTestTarget();
    BpInfo infos[kMaxSwSlots + kMaxHwSlots];
    usize n = BpList(infos, kMaxSwSlots + kMaxHwSlots);
    u64 sw_hits = 0;
    for (usize i = 0; i < n; ++i)
    {
        if (infos[i].id.value == sw_id.value)
            sw_hits = infos[i].hit_count;
    }
    BpRemove(sw_id, /*requester_pid=*/0);
    if (sw_hits == 0)
    {
        KLOG_WARN("debug/bp", "self-test: SW BP never fired");
        return false;
    }

    // --- HW execute BP round-trip -----------------------------
    // owner_pid = 0 → kernel-owned (self-test). Normal ring-3
    // callers pass their own pid via the SYS_BP_INSTALL path.
    BreakpointId hw_id =
        BpInstallHardware(target, BpKind::HwExecute, BpLen::One, /*owner_pid=*/0, /*suspend_on_hit=*/false, &err);
    if (err != BpError::None)
    {
        KLOG_WARN_V("debug/bp", "self-test: HW install failed, err", static_cast<u64>(err));
        return false;
    }
    BpSelfTestTarget();
    n = BpList(infos, kMaxSwSlots + kMaxHwSlots);
    u64 hw_hits = 0;
    for (usize i = 0; i < n; ++i)
    {
        if (infos[i].id.value == hw_id.value)
            hw_hits = infos[i].hit_count;
    }
    BpRemove(hw_id, /*requester_pid=*/0);
    if (hw_hits == 0)
    {
        KLOG_WARN("debug/bp", "self-test: HW BP never fired");
        return false;
    }

    KLOG_INFO_2V("debug/bp", "self-test OK", "sw_hits", sw_hits, "hw_hits", hw_hits);
    return true;
}

} // namespace duetos::debug
