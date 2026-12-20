#include "arch/aarch64/hw/user.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/fpsimd.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/hw_pure.h"
#include "arch/aarch64/hw/kheap.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/aarch64/hw/traps.h"
#include "arch/aarch64/hw/kstack.h"
#include "arch/aarch64/hw/mmu.h"
#include "arch/aarch64/hw/vfs.h"
#include "arch/aarch64/mmu_arm64.h"
#include "arch/arch_serial.h"
#include "core/panic.h"
#include "mm/frame_allocator.h"
#include "time/tick.h"

/*
 * DuetOS - AArch64 EL0 processes (see user.h).
 */

extern "C"
{
    // hw/user/el0_init.S (in .rodata).
    extern const duetos::u8 __el0_image_start[];
    extern const duetos::u8 __el0_image_end[];
    // <build>/kernel/arch/aarch64/el0_init_elf.S: the embedded EL0 ELF
    // programs (.incbin): /init, /bin/proctest, /bin/child.
    extern const duetos::u8 __el0_init_elf_start[];
    extern const duetos::u8 __el0_init_elf_end[];
    extern const duetos::u8 __el0_proctest_elf_start[];
    extern const duetos::u8 __el0_proctest_elf_end[];
    extern const duetos::u8 __el0_child_elf_start[];
    extern const duetos::u8 __el0_child_elf_end[];
    // hw/user_entry.S
    [[noreturn]] void Aarch64EnterUser(duetos::arch::aarch64::Arm64TrapFrame* frame);
}

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kMaxAsFrames = 256; // tables + every user page (ELF, stack, heap, mmap)

constexpr u64 kSysWrite = 0;
constexpr u64 kSysYield = 1;
constexpr u64 kSysExit = 2;
constexpr u64 kSysGetpid = 3;
constexpr u64 kSysOpen = 4;
constexpr u64 kSysRead = 5;
constexpr u64 kSysClose = 6;
constexpr u64 kSysMmap = 7;
constexpr u64 kSysBrk = 8;
constexpr u64 kSysNanosleep = 9;
constexpr u64 kSysExitGroup = 10;
constexpr u64 kSysClockGettime = 11;
constexpr u64 kSysDup = 12;
constexpr u64 kSysFork = 13;
constexpr u64 kSysExecve = 14;
constexpr u64 kSysWait4 = 15;
constexpr u64 kSysThreadCreate = 16;
constexpr u64 kSysThreadJoin = 17;
constexpr u64 kSysGettid = 18;
constexpr u64 kSysGetcpu = 19;
constexpr u64 kSysGetppid = 20;

constexpr u64 Err(u64 e)
{
    return static_cast<u64>(-static_cast<i64>(e));
}
constexpr u64 kErrNoent = Err(2);
constexpr u64 kErrSrch = Err(3);
constexpr u64 kErrIntr = Err(4);
constexpr u64 kErr2Big = Err(7);
constexpr u64 kErrNoexec = Err(8);
constexpr u64 kErrBadf = Err(9);
constexpr u64 kErrChild = Err(10);
constexpr u64 kErrAgain = Err(11);
constexpr u64 kErrNomem = Err(12);
constexpr u64 kErrFault = Err(14);
constexpr u64 kErrBusy = Err(16);
constexpr u64 kErrInval = Err(22);
constexpr u64 kErrMfile = Err(24);
constexpr u64 kErrDeadlk = Err(35);
constexpr u64 kErrNoSys = Err(38);

constexpr u64 kMaxIoBytes = 4096;
constexpr u64 kUserMinVa = 0x10000ULL;
constexpr u64 kUserMmapBase = 0x10000000ULL; // ELF segments must end below; mmap grows up from here
constexpr u64 kUserMmapLimit = 0x40000000ULL;
constexpr u64 kMaxMmapPages = 64;
constexpr u64 kBrkMaxBytes = 1ULL << 20;
constexpr u32 kMaxFds = 16;
constexpr u32 kMaxThreads = 8; // EL0 threads per process
constexpr u32 kMaxArgs = 8;
constexpr u32 kMaxArgBytes = 64;     // per execve argument, NUL included
constexpr u64 kIoChunk = 256;        // kernel bounce buffer for file I/O
constexpr i64 kWaitKilledStatus = 9; // wait4 status of a killed process (SIGKILL)
constexpr u32 kMaxPhdrs = 16;

constexpr u64 kProtRead = 1;
constexpr u64 kProtWrite = 2;
constexpr u64 kProtExec = 4;
constexpr u64 kMapPrivate = 0x02;
constexpr u64 kMapAnonymous = 0x20;

// ---- ASIDs: 8 bits + generation (see user.h) ---------------------------

constexpr u32 kAsidBits = 8;
constexpr u64 kAsidMask = (1ULL << kAsidBits) - 1;
constexpr u64 kAsidGenInc = 1ULL << kAsidBits;
constexpr u32 kAsidCount = 1u << kAsidBits;

IrqSpinLock g_asid_lock;
u64 g_asid_gen = kAsidGenInc;          // generation 1; read lock-free on the fast path
u64 g_asid_map[kAsidCount / 64] = {1}; // numbers used in this generation (0 = kernel)
u64 g_active_asid[kMaxCpus] = {};      // ctx live on each CPU; 0 = must take the slow path
u64 g_reserved_asid[kMaxCpus] = {};    // ctx each CPU was running at the last rollover
u32 g_flush_pending = 0;               // CPUs that owe a local TLBI VMALLE1
u32 g_rollovers = 0;
u32 g_next_pid = 1; // pids and tids share one number space (a main thread's tid is its pid)
u32 g_forks = 0;
u32 g_execs = 0;
u32 g_reaped = 0;
u32 g_exec_exited_siblings = 0; // exited sibling threads execve found in the thread table
u32 g_exec_sibling_waits = 0;   // ...of which were still switching out (execve blocked on them)
u32 g_exec_ttbr0_stale = 0;     // ...of which published their exit with the old root in TTBR0 (must stay 0)
u32 g_fork_copy_windows = 0;    // interrupt windows opened by fork copies
u32 g_fork_copy_restarts = 0;   // fork copies restarted after a sibling changed the mappings

bool AsidUsed(u64 asid)
{
    return (g_asid_map[asid / 64] >> (asid % 64) & 1u) != 0;
}

void AsidMark(u64 asid)
{
    g_asid_map[asid / 64] |= 1ULL << (asid % 64);
}

// g_asid_lock held. New generation: keep each CPU's running ASID, drop the
// rest; every CPU flushes its TLB before it next installs a user TTBR0.
void AsidRolloverLocked()
{
    const u64 gen = __atomic_load_n(&g_asid_gen, __ATOMIC_RELAXED) + kAsidGenInc;
    for (auto& w : g_asid_map)
    {
        w = 0;
    }
    AsidMark(0);
    const u32 n = CpuCountConfigured();
    for (u32 i = 0; i < n; ++i)
    {
        u64 a = __atomic_exchange_n(&g_active_asid[i], 0ULL, __ATOMIC_ACQ_REL);
        if (a == 0)
        {
            a = g_reserved_asid[i]; // that CPU has not switched since the previous rollover
        }
        if (a != 0)
        {
            AsidMark(a & kAsidMask);
        }
        g_reserved_asid[i] = a;
    }
    __atomic_store_n(&g_flush_pending, (n >= 32) ? ~0u : ((1u << n) - 1u), __ATOMIC_RELAXED);
    __atomic_store_n(&g_asid_gen, gen, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_rollovers, 1u, __ATOMIC_RELAXED);
}

// g_asid_lock held. A context for an address space whose ctx is 0 or from
// an older generation.
u64 AsidNewContextLocked(u64 old_ctx)
{
    u64 gen = __atomic_load_n(&g_asid_gen, __ATOMIC_RELAXED);
    if (old_ctx != 0)
    {
        const u64 asid = old_ctx & kAsidMask;
        // Running somewhere at the last rollover: it kept its number.
        bool reserved = false;
        const u32 n = CpuCountConfigured();
        for (u32 i = 0; i < n; ++i)
        {
            if (g_reserved_asid[i] == old_ctx)
            {
                g_reserved_asid[i] = gen | asid;
                reserved = true;
            }
        }
        if (reserved)
        {
            return gen | asid;
        }
        if (!AsidUsed(asid))
        {
            AsidMark(asid);
            return gen | asid;
        }
    }
    for (int pass = 0; pass < 2; ++pass)
    {
        for (u64 a = 1; a < kAsidCount; ++a)
        {
            if (!AsidUsed(a))
            {
                AsidMark(a);
                return gen | a;
            }
        }
        AsidRolloverLocked();
        gen = __atomic_load_n(&g_asid_gen, __ATOMIC_RELAXED);
    }
    core::Panic("arch/aarch64/user", "ASID space exhausted right after a rollover");
}

// ---- address spaces -----------------------------------------------------

struct AddressSpace
{
    u64 root_pa;
    u64 asid_ctx; // generation << 8 | asid; 0 until the first switch-in
    u32 frame_count;
    u64 frames[kMaxAsFrames]; // every frame owned: tables, ELF pages, stack, heap, mmap
};

PageAttrs UserText()
{
    PageAttrs a{};
    a.attr_idx = MairIndex::kNormalWbWa;
    a.shareability = TcrShareability::kInnerShareable;
    a.ap = AccessPerm::kEl1RoEl0Ro;
    a.non_global = true;
    a.pxn = true;
    a.uxn = false;
    return a;
}

PageAttrs UserRo()
{
    PageAttrs a = UserText();
    a.uxn = true;
    return a;
}

PageAttrs UserData()
{
    PageAttrs a = UserText();
    a.ap = AccessPerm::kEl1RwEl0Rw;
    a.uxn = true;
    return a;
}

u64* TableVa(u64 pa)
{
    return static_cast<u64*>(PhysToVirt(pa));
}

bool AsNewFrame(AddressSpace* as, u64* out_pa)
{
    if (as->frame_count >= kMaxAsFrames)
    {
        return false;
    }
    auto f = mm::AllocateFrame();
    if (!f.has_value())
    {
        return false;
    }
    u64* v = TableVa(f.value());
    for (u32 i = 0; i < kArm64EntriesPerTable; ++i)
    {
        v[i] = 0;
    }
    as->frames[as->frame_count++] = f.value();
    *out_pa = f.value();
    return true;
}

// Install the leaf descriptor `desc` for `va` (tables created on demand);
// fails if `va` is already mapped.
bool AsMapDesc(AddressSpace* as, u64 va, u64 desc)
{
    if ((va >> 48) != 0 || (va & kArm64PageMask) != 0)
    {
        return false;
    }
    u64 table = as->root_pa;
    for (u32 level = 0; level < 3; ++level)
    {
        const u32 shift = 39u - 9u * level;
        u64& e = TableVa(table)[(va >> shift) & 0x1FFu];
        if ((e & kDescTypeMask) == kDescInvalid)
        {
            u64 next = 0;
            u64 tdesc = 0;
            if (!AsNewFrame(as, &next) || MakeTableDesc(next, &tdesc) != MmuStatus::kOk)
            {
                return false;
            }
            e = tdesc;
        }
        else if ((e & kDescTypeMask) != kDescTable)
        {
            return false;
        }
        table = e & kArm64TableOaMask;
    }
    u64& leaf = TableVa(table)[VaL3Index(va)];
    if ((leaf & kDescTypeMask) != kDescInvalid)
    {
        return false;
    }
    leaf = desc;
    return true;
}

bool AsMap(AddressSpace* as, u64 va, u64 pa, const PageAttrs& attrs)
{
    u64 desc = 0;
    return MakePageDesc4K(pa, attrs, &desc) == MmuStatus::kOk && AsMapDesc(as, va, desc);
}

// Fresh zeroed frame mapped at `va`; returns its PA (0 on failure).
u64 AsMapNewPage(AddressSpace* as, u64 va, const PageAttrs& attrs)
{
    u64 pa = 0;
    if (!AsNewFrame(as, &pa) || !AsMap(as, va, pa, attrs))
    {
        return 0;
    }
    return pa;
}

// Software walk with EL0 permissions: is `va` readable (writable when
// `write`) by EL0 in this address space? Returns the PA.
bool AsTranslateEl0(const AddressSpace& as, u64 va, bool write, u64* out_pa)
{
    if ((va >> 48) != 0)
    {
        return false;
    }
    u64 table = as.root_pa;
    for (u32 level = 0; level < 3; ++level)
    {
        const u64 e = TableVa(table)[(va >> (39u - 9u * level)) & 0x1FFu];
        if ((e & kDescTypeMask) != kDescTable)
        {
            return false;
        }
        table = e & kArm64TableOaMask;
    }
    const u64 leaf = TableVa(table)[VaL3Index(va)];
    if ((leaf & kDescTypeMask) != kDescPage)
    {
        return false;
    }
    const u64 ap = (leaf >> kDescApShift) & 0x3u;
    const bool el0_read = (ap & 0x1u) != 0;
    const bool el0_write = ap == static_cast<u64>(AccessPerm::kEl1RwEl0Rw);
    if (!el0_read || (write && !el0_write))
    {
        return false;
    }
    *out_pa = (leaf & kArm64TableOaMask) | (va & kArm64PageMask);
    return true;
}

// Copy between kernel memory and EL0 memory through the direct map, page
// by page, after an EL0-permission walk of every page touched.
bool CopyFromUser(const AddressSpace& as, void* dst, u64 uva, u64 len)
{
    auto* d = static_cast<u8*>(dst);
    u64 done = 0;
    while (done < len)
    {
        u64 pa = 0;
        if (uva + done < uva || !AsTranslateEl0(as, uva + done, false, &pa))
        {
            return false;
        }
        const u64 chunk = kPageSize - ((uva + done) & (kPageSize - 1));
        const u64 n = (len - done < chunk) ? len - done : chunk;
        const auto* s = static_cast<const volatile u8*>(PhysToVirt(pa));
        for (u64 i = 0; i < n; ++i)
        {
            d[done + i] = s[i];
        }
        done += n;
    }
    return true;
}

bool CopyToUser(const AddressSpace& as, u64 uva, const void* src, u64 len)
{
    const auto* s = static_cast<const u8*>(src);
    u64 done = 0;
    while (done < len)
    {
        u64 pa = 0;
        if (uva + done < uva || !AsTranslateEl0(as, uva + done, true, &pa))
        {
            return false;
        }
        const u64 chunk = kPageSize - ((uva + done) & (kPageSize - 1));
        const u64 n = (len - done < chunk) ? len - done : chunk;
        auto* d = static_cast<volatile u8*>(PhysToVirt(pa));
        for (u64 i = 0; i < n; ++i)
        {
            d[i] = s[done + i];
        }
        done += n;
    }
    return true;
}

void AsDestroy(AddressSpace* as, bool ran)
{
    const u64 ctx = __atomic_load_n(&as->asid_ctx, __ATOMIC_ACQUIRE);
    if (ran && ctx != 0)
    {
        // No CPU runs with this TTBR0 any more (the thread is dead): drop
        // every translation tagged with the ASID on all CPUs so the frames
        // can be reused. The number itself is not recycled before the next
        // generation.
        const u64 op = (ctx & kAsidMask) << 48;
        asm volatile("dsb ishst\n\ttlbi aside1is, %0\n\tdsb ish\n\tisb" ::"r"(op) : "memory");
    }
    for (u32 i = 0; i < as->frame_count; ++i)
    {
        mm::FreeFrame(as->frames[i]);
    }
    as->frame_count = 0;
}

void CopyStr(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; src != nullptr && src[i] != '\0' && i + 1 < cap; ++i)
    {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

u64 PageUp(u64 v)
{
    return (v + kPageSize - 1) & ~(kPageSize - 1);
}

} // namespace

struct UThread
{
    Process* proc;
    Thread* t;    // set under proc->lock once created
    u32 tid;      // the main thread's tid is the pid
    bool exited;  // ExitThread bookkeeping done (proc->lock)
    bool claimed; // a thread_join owns this slot (proc->lock)
    i64 exit_code;
    u64 ttbr0_at_exit;    // this CPU's TTBR0_EL1 when the exit was published (proc->lock); see ExitThread
    Thread* join_waiter;  // thread blocked in thread_join on this one (proc->lock)
    Arm64TrapFrame start; // copied into the kernel-stack trap frame slot at first entry
};

struct Process
{
    u32 pid;
    u32 cpu; // CPU the first thread was created on
    AddressSpace as;
    IrqSpinLock lock;    // threads[], live, zombie, exit state, children, waiters, fds[], output
    IrqSpinLock mm_lock; // the page tables of `as`, brk_*, mmap_next, mm_seq
    Process* parent;
    Process* children; // unreaped children, linked through `sibling` (lock)
    Process* sibling;
    UThread* threads[kMaxThreads];
    u32 live;             // threads not yet exited, reserved slots included
    u32 threads_total;    // threads ever created, the main one included
    bool zombie;          // every thread exited: written under lock, read atomically
    bool group_exit;      // exit_group / fatal fault: every thread leaves at its next kernel exit
    Thread* child_waiter; // thread of this process blocked in wait4
    Thread* exit_waiter;  // kernel thread blocked in ProcessWait / a reaper
    OpenFile* fds[kMaxFds];
    u64 entry_pc;
    u64 entry_sp;
    u64 entry_x0;
    u64 entry_x1;
    u64 brk_start;  // page aligned, just above the highest PT_LOAD
    u64 brk_cur;    // current break (exact)
    u64 brk_mapped; // pages are mapped up to here
    u64 mmap_next;
    u32 mm_seq; // bumped under mm_lock by every change to the mappings (fork's copy restarts on it)
    i64 exit_code;
    bool killed;
    bool started;
    u32 syscalls;
    u32 yields;
    u64 bytes_written;
    u32 rollovers_at_create;
    u32 rollovers_at_exit;
    u32 out_len;
    char output[160];
    char kill_reason[48];
    u64 fault_far;
    u32 cpu_mask;    // CPUs that switched a thread of this process in
    u64 preemptions; // involuntary switch-outs of the exited threads
    u32 execs;
};

namespace
{

struct EmbeddedImage
{
    const char* path;
    const u8* start;
    const u8* end;
};

const EmbeddedImage kImages[] = {
    {"/init", __el0_init_elf_start, __el0_init_elf_end},
    {"/bin/proctest", __el0_proctest_elf_start, __el0_proctest_elf_end},
    {"/bin/child", __el0_child_elf_start, __el0_child_elf_end},
};

const EmbeddedImage* FindImage(const char* path)
{
    for (const auto& img : kImages)
    {
        u32 i = 0;
        for (; img.path[i] != '\0' && img.path[i] == path[i]; ++i)
        {
        }
        if (img.path[i] == path[i])
        {
            return &img;
        }
    }
    return nullptr;
}

void ZeroBytes(void* dst, u64 n)
{
    auto* d = static_cast<u8*>(dst);
    for (u64 i = 0; i < n; ++i)
    {
        d[i] = 0;
    }
}

[[noreturn]] void ExitThread(Process* p, i64 code);

void UserThreadEntry(void* arg)
{
    auto* ut = static_cast<UThread*>(arg);
    Thread* me = CurrentThread();
    auto* frame = reinterpret_cast<Arm64TrapFrame*>(me->stack_base + kSchedStackBytes - sizeof(Arm64TrapFrame));
    *frame = ut->start;
    IrqMaskForEret(); // PSTATE.I until the ERET; EL0 always runs with the PMR open
    if (__atomic_load_n(&ut->proc->group_exit, __ATOMIC_ACQUIRE))
    {
        ExitThread(ut->proc, kExitKilled); // the process died before this thread first ran
    }
    Aarch64EnterUser(frame);
}

// The calling EL0 thread is done. Last thread out makes the process a
// zombie and wakes whoever waits for it (kernel waiter, parent in wait4).
// Every Wake happens under the lock that also guards the waiter's
// registration, so the woken thread cannot have been freed in between.
//
// TTBR0 retirement. Once `live` drops, a sibling's execve (live == 1) or
// the reaper may TLBI the process's ASID and free its page tables. This
// CPU must not walk them after that, speculatively or not (TCR_EL1.EPD0 is
// clear), and must not refill the TLB under the ASID from them. So, before
// the decrement is published, this CPU switches to the kernel TTBR0 (the
// empty root, ASID 0) and synchronises:
//   - MSR TTBR0_EL1 + ISB: every later instruction on this CPU, including
//     the store of `live` and the store-release that unlocks p->lock,
//     executes with the new root; stores are never made visible to other
//     observers before they execute, so a CPU that reads the decremented
//     `live` (acquire, under p->lock) knows this CPU already left the old
//     root.
//   - Walks of the old root that were still in flight from before the
//     ISB, and TLB entries this CPU holds under the ASID, are removed by
//     the remover's broadcast TLBI ASIDE1IS + DSB ISH, which it issues
//     after reading `live` and before freeing a frame (the same rule
//     AsDestroy relies on for ReapProcess).
// The kernel never reaches user memory through TTBR0 (CopyFromUser and
// CopyToUser walk the tables in software and use the direct map), so no
// explicit access is left behind on the old root.
// IRQs stay masked from here to the final switch-out: a preemption in
// between would switch this thread back in through UserSwitchTtbr0 and
// reinstall the process's (possibly about to be freed) root.
[[noreturn]] void ExitThread(Process* p, i64 code)
{
    Thread* me = CurrentThread();
    auto* ut = static_cast<UThread*>(me->arg);
    (void)IrqSaveDisable(); // never restored: ThreadExit does not return
    const u64 daif = p->lock.LockIrqSave();
    ut->exit_code = code;
    ut->exited = true;
    p->preemptions += me->preempted;
    Wake(ut->join_waiter);
    DUETOS_A64_WRITE_SYSREG(ttbr0_el1, MmuKernelTtbr0());
    Isb();
    // Read back after the ISB: what execve checks (g_exec_ttbr0_stale).
    ut->ttbr0_at_exit = DUETOS_A64_READ_SYSREG(ttbr0_el1);
    const bool last = --p->live == 0;
    if (last)
    {
        if (!p->group_exit)
        {
            p->exit_code = code;
        }
        p->rollovers_at_exit = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED);
        __atomic_store_n(&p->zombie, true, __ATOMIC_RELEASE);
        Wake(p->exit_waiter);
    }
    // The parent outlives this thread: reaping the parent reaps (joins)
    // its children first.
    Process* parent = last ? p->parent : nullptr;
    p->lock.UnlockIrqRestore(daif);
    if (parent != nullptr)
    {
        const u64 pd = parent->lock.LockIrqSave();
        Wake(parent->child_waiter);
        parent->lock.UnlockIrqRestore(pd);
    }
    ThreadExit();
}

// exit_group / fatal fault: record the process's fate once and wake every
// other thread so a blocked one returns to its syscall exit, where it
// leaves (UserReturnToEl0Check / the end of UserSyncException). Threads
// running at EL0 leave at their next IRQ (the timer tick at the latest).
void BeginGroupExit(Process* p, i64 code, bool killed, const char* reason, u64 far)
{
    Thread* me = CurrentThread();
    const u64 daif = p->lock.LockIrqSave();
    if (!p->group_exit)
    {
        p->exit_code = code;
        p->killed = killed;
        p->fault_far = far;
        if (reason != nullptr)
        {
            CopyStr(p->kill_reason, sizeof(p->kill_reason), reason);
        }
        __atomic_store_n(&p->group_exit, true, __ATOMIC_RELEASE);
    }
    for (UThread* ut : p->threads)
    {
        if (ut != nullptr && ut->t != nullptr && !ut->exited && ut->t != me)
        {
            Wake(ut->t);
        }
    }
    p->lock.UnlockIrqRestore(daif);
}

Process* NewProcess()
{
    auto* p = static_cast<Process*>(HeapAlloc(sizeof(Process)));
    if (p == nullptr)
    {
        return nullptr;
    }
    // Process is an aggregate of plain data and zero-valid ticket locks:
    // all-zero bytes are its empty state.
    ZeroBytes(p, sizeof(Process));
    p->pid = __atomic_fetch_add(&g_next_pid, 1u, __ATOMIC_RELAXED);
    p->mmap_next = kUserMmapBase;
    p->rollovers_at_create = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED);
    if (!AsNewFrame(&p->as, &p->as.root_pa))
    {
        HeapFree(p);
        return nullptr;
    }
    return p;
}

// fds 0, 1, 2: one console description, three references (a tty).
bool InstallConsoleFds(Process* p)
{
    OpenFile* con = VfsOpenConsole();
    if (con == nullptr)
    {
        return false;
    }
    VfsRef(con);
    VfsRef(con);
    p->fds[0] = con;
    p->fds[1] = con;
    p->fds[2] = con;
    return true;
}

void ReleaseFds(Process* p)
{
    for (auto& f : p->fds)
    {
        if (f != nullptr)
        {
            VfsUnref(f);
            f = nullptr;
        }
    }
}

// A process none of whose threads ever started (creation failure).
void DiscardProcess(Process* p)
{
    for (auto& ut : p->threads)
    {
        if (ut != nullptr)
        {
            if (ut->t != nullptr)
            {
                ThreadDiscard(ut->t);
            }
            HeapFree(ut);
            ut = nullptr;
        }
    }
    ReleaseFds(p);
    AsDestroy(&p->as, false);
    HeapFree(p);
}

// A new EL0 thread of `p` on `cpu`, entering EL0 with `start` (not
// started: ThreadStart(ut->t)). `tid` 0 allocates one. The slot is
// reserved and counted live before the kernel thread exists, so the
// process cannot turn zombie under a thread being created. nullptr when
// the table is full or on OOM.
UThread* NewUserThread(Process* p, u32 cpu, const Arm64TrapFrame& start, u32 tid, bool migratable)
{
    auto* ut = static_cast<UThread*>(HeapAlloc(sizeof(UThread)));
    if (ut == nullptr)
    {
        return nullptr;
    }
    *ut = UThread{};
    ut->proc = p;
    ut->start = start;
    ut->tid = (tid != 0) ? tid : __atomic_fetch_add(&g_next_pid, 1u, __ATOMIC_RELAXED);
    u32 slot = kMaxThreads;
    {
        IrqSpinGuard guard(p->lock);
        for (u32 i = 0; i < kMaxThreads; ++i)
        {
            if (p->threads[i] == nullptr)
            {
                slot = i;
                break;
            }
        }
        if (slot != kMaxThreads)
        {
            p->threads[slot] = ut;
            ++p->live;
            ++p->threads_total;
        }
    }
    if (slot == kMaxThreads)
    {
        HeapFree(ut);
        return nullptr;
    }
    // Table/leaf stores and freshly copied code must reach the walker and
    // the I-side before the first switch-in.
    DsbIshSt();
    asm volatile("ic ialluis\n\tdsb ish\n\tisb" ::: "memory");
    Thread* t = ThreadCreate("el0", &UserThreadEntry, ut, cpu);
    if (t == nullptr)
    {
        {
            IrqSpinGuard guard(p->lock);
            p->threads[slot] = nullptr;
            --p->live;
            --p->threads_total;
        }
        HeapFree(ut);
        return nullptr;
    }
    t->proc = p;
    t->ttbr0 = 0; // per switch-in: UserSwitchTtbr0
    // Reserve the trap-frame slot at the top of the kernel stack (see
    // user_entry.S): the thread's C frames start below it.
    t->ctx.sp -= sizeof(Arm64TrapFrame);
    ThreadSetMigratable(t, migratable);
    IrqSpinGuard guard(p->lock);
    ut->t = t;
    return ut;
}

// The first thread of a fresh process (pinned to `cpu`).
bool AttachMainThread(Process* p, u32 cpu)
{
    Arm64TrapFrame f{};
    f.x[0] = p->entry_x0;
    f.x[1] = p->entry_x1;
    f.sp_el0 = p->entry_sp;
    f.elr_el1 = p->entry_pc;
    f.spsr_el1 = 0; // EL0t, DAIF clear: IRQs enabled at EL0
    UThread* ut = NewUserThread(p, cpu, f, p->pid, false);
    if (ut == nullptr)
    {
        return false;
    }
    p->cpu = ut->t->cpu;
    return true;
}

// Kernel-side wait until `p` is a zombie.
void WaitZombie(Process* p)
{
    Thread* me = CurrentThread();
    for (;;)
    {
        const u64 daif = p->lock.LockIrqSave();
        if (p->zombie)
        {
            if (p->exit_waiter == me)
            {
                p->exit_waiter = nullptr;
            }
            p->lock.UnlockIrqRestore(daif);
            return;
        }
        p->exit_waiter = me;
        p->lock.UnlockIrqRestore(daif);
        Block();
    }
}

// `p` is a zombie nobody else references: join its threads (each is past
// its exit bookkeeping, so Join only waits for the last switch-out), reap
// its children (waiting for each to exit), drop its descriptors and its
// address space (no CPU runs its TTBR0 any more), free it.
void ReapProcess(Process* p)
{
    for (auto& ut : p->threads)
    {
        if (ut != nullptr)
        {
            (void)Join(ut->t);
            HeapFree(ut);
            ut = nullptr;
        }
    }
    for (;;)
    {
        Process* c = nullptr;
        {
            IrqSpinGuard guard(p->lock);
            c = p->children;
            if (c != nullptr)
            {
                p->children = c->sibling;
            }
        }
        if (c == nullptr)
        {
            break;
        }
        WaitZombie(c);
        ReapProcess(c);
    }
    ReleaseFds(p);
    AsDestroy(&p->as, p->started);
    __atomic_fetch_add(&g_reaped, 1u, __ATOMIC_RELAXED);
    HeapFree(p);
}

bool MapStack(AddressSpace* as)
{
    for (u64 i = 0; i < kUserStackPages; ++i)
    {
        if (AsMapNewPage(as, kUserStackTop - (i + 1) * kPageSize, UserData()) == 0)
        {
            return false;
        }
    }
    return true;
}

// ---- ELF64 loader --------------------------------------------------------

struct Elf64Ehdr
{
    u8 ident[16];
    u16 type;
    u16 machine;
    u32 version;
    u64 entry;
    u64 phoff;
    u64 shoff;
    u32 flags;
    u16 ehsize;
    u16 phentsize;
    u16 phnum;
    u16 shentsize;
    u16 shnum;
    u16 shstrndx;
};
static_assert(sizeof(Elf64Ehdr) == 64, "ELF64 header is 64 bytes");

struct Elf64Phdr
{
    u32 type;
    u32 flags;
    u64 offset;
    u64 vaddr;
    u64 paddr;
    u64 filesz;
    u64 memsz;
    u64 align;
};
static_assert(sizeof(Elf64Phdr) == 56, "ELF64 program header is 56 bytes");

constexpr u16 kEtExec = 2;
constexpr u16 kEmAarch64 = 183;
constexpr u32 kPtLoad = 1;
constexpr u32 kPfX = 1;
constexpr u32 kPfW = 2;

void CopyBytes(void* dst, const u8* src, u64 n)
{
    auto* d = static_cast<u8*>(dst);
    for (u64 i = 0; i < n; ++i)
    {
        d[i] = src[i];
    }
}

// Validate, then map every PT_LOAD of `elf` into `as`. Returns the entry
// point and the page-aligned top of the image (the initial break).
bool LoadElf(AddressSpace* as, const u8* elf, u64 size, u64* out_entry, u64* out_top)
{
    if (size < sizeof(Elf64Ehdr))
    {
        return false;
    }
    Elf64Ehdr eh{};
    CopyBytes(&eh, elf, sizeof(eh));
    const bool ident_ok = eh.ident[0] == 0x7F && eh.ident[1] == 'E' && eh.ident[2] == 'L' && eh.ident[3] == 'F' &&
                          eh.ident[4] == 2 /* ELFCLASS64 */ && eh.ident[5] == 1 /* little endian */ &&
                          eh.ident[6] == 1 /* EV_CURRENT */;
    if (!ident_ok || eh.type != kEtExec || eh.machine != kEmAarch64 || eh.version != 1 ||
        eh.phentsize != sizeof(Elf64Phdr) || eh.phnum == 0 || eh.phnum > kMaxPhdrs || eh.phoff > size ||
        static_cast<u64>(eh.phnum) * sizeof(Elf64Phdr) > size - eh.phoff)
    {
        return false;
    }
    Elf64Phdr ph[kMaxPhdrs] = {};
    for (u32 i = 0; i < eh.phnum; ++i)
    {
        CopyBytes(&ph[i], elf + eh.phoff + i * sizeof(Elf64Phdr), sizeof(Elf64Phdr));
    }
    // Pass 1: every PT_LOAD in the user window, inside the file, W^X, no
    // two segments sharing a page; the entry point in an X segment.
    bool entry_ok = false;
    u64 top = 0;
    for (u32 i = 0; i < eh.phnum; ++i)
    {
        const Elf64Phdr& s = ph[i];
        if (s.type != kPtLoad || s.memsz == 0)
        {
            continue;
        }
        const u64 end = s.vaddr + s.memsz;
        if ((s.flags & kPfW) != 0 && (s.flags & kPfX) != 0)
        {
            return false; // W+X
        }
        if (s.filesz > s.memsz || s.offset > size || s.filesz > size - s.offset || end < s.vaddr ||
            s.vaddr < kUserMinVa || end > kUserMmapBase)
        {
            return false;
        }
        const u64 lo = s.vaddr & ~(kPageSize - 1);
        const u64 hi = PageUp(end);
        for (u32 j = 0; j < i; ++j)
        {
            const Elf64Phdr& o = ph[j];
            if (o.type != kPtLoad || o.memsz == 0)
            {
                continue;
            }
            if (lo < PageUp(o.vaddr + o.memsz) && (o.vaddr & ~(kPageSize - 1)) < hi)
            {
                return false; // shares a page with another segment
            }
        }
        if ((s.flags & kPfX) != 0 && eh.entry >= s.vaddr && eh.entry < end)
        {
            entry_ok = true;
        }
        top = (hi > top) ? hi : top;
    }
    if (!entry_ok)
    {
        return false;
    }
    // Pass 2: fresh zeroed pages, file bytes copied in, mapped with the
    // segment's own permissions.
    for (u32 i = 0; i < eh.phnum; ++i)
    {
        const Elf64Phdr& s = ph[i];
        if (s.type != kPtLoad || s.memsz == 0)
        {
            continue;
        }
        const PageAttrs attrs = (s.flags & kPfX) != 0 ? UserText() : ((s.flags & kPfW) != 0 ? UserData() : UserRo());
        const u64 file_end = s.vaddr + s.filesz;
        for (u64 va = s.vaddr & ~(kPageSize - 1); va < s.vaddr + s.memsz; va += kPageSize)
        {
            const u64 pa = AsMapNewPage(as, va, attrs);
            if (pa == 0)
            {
                return false;
            }
            auto* dst = static_cast<u8*>(PhysToVirt(pa));
            const u64 from = (va > s.vaddr) ? va : s.vaddr;
            const u64 to = (va + kPageSize < file_end) ? va + kPageSize : file_end;
            for (u64 a = from; a < to; ++a)
            {
                dst[a - va] = elf[s.offset + (a - s.vaddr)];
            }
            if ((s.flags & kPfX) != 0)
            {
                DcacheCleanRange(dst, kPageSize); // EL0 fetches what the D-side wrote
            }
        }
    }
    *out_entry = eh.entry;
    *out_top = top;
    return true;
}

// SysV initial stack: strings at the top, then (16-byte aligned) argc,
// argv[], NULL, envp NULL, auxv {AT_NULL, 0}.
bool BuildArgStack(const AddressSpace& as, const char* const* argv, u32 argc, u64* out_sp, u64* out_argv)
{
    if (argc > kMaxArgs)
    {
        return false;
    }
    u64 cursor = kUserStackTop;
    u64 str_va[kMaxArgs] = {};
    for (u32 i = 0; i < argc; ++i)
    {
        u64 len = 0;
        while (argv[i][len] != '\0' && len < 256)
        {
            ++len;
        }
        cursor -= len + 1;
        if (!CopyToUser(as, cursor, argv[i], len + 1))
        {
            return false;
        }
        str_va[i] = cursor;
    }
    cursor &= ~15ULL;
    u64 vec[1 + kMaxArgs + 1 + 1 + 2] = {};
    u32 n = 0;
    vec[n++] = argc;
    for (u32 i = 0; i < argc; ++i)
    {
        vec[n++] = str_va[i];
    }
    vec[n++] = 0; // argv terminator
    vec[n++] = 0; // envp terminator
    vec[n++] = 0; // AT_NULL
    vec[n++] = 0;
    cursor = (cursor - n * sizeof(u64)) & ~15ULL;
    if (!CopyToUser(as, cursor, vec, n * sizeof(u64)))
    {
        return false;
    }
    *out_sp = cursor;
    *out_argv = cursor + sizeof(u64);
    return true;
}

// ---- syscalls ------------------------------------------------------------

// NUL-terminated string from EL0 into `dst` (capacity `cap`). Returns its
// length, -1 on a bad pointer, or `cap` if no NUL fits (dst then holds a
// truncated, terminated prefix).
i64 CopyUserString(const AddressSpace& as, char* dst, u64 cap, u64 uva)
{
    for (u64 i = 0; i < cap; ++i)
    {
        if (!CopyFromUser(as, &dst[i], uva + i, 1))
        {
            dst[0] = '\0';
            return -1;
        }
        if (dst[i] == '\0')
        {
            return static_cast<i64>(i);
        }
    }
    dst[cap - 1] = '\0';
    return static_cast<i64>(cap);
}

bool UserRangeOk(const AddressSpace& as, u64 va, u64 len, bool write)
{
    for (u64 off = 0; off < len;)
    {
        u64 pa = 0;
        if (va + off < va || !AsTranslateEl0(as, va + off, write, &pa))
        {
            return false;
        }
        off += kPageSize - ((va + off) & (kPageSize - 1));
    }
    return true;
}

// A reference to the description behind `fd` (nullptr: not open). The
// caller drops it with VfsUnref, so a concurrent close cannot free the
// description under it.
OpenFile* FdGet(Process* p, u64 fd)
{
    if (fd >= kMaxFds)
    {
        return nullptr;
    }
    IrqSpinGuard guard(p->lock);
    OpenFile* f = p->fds[fd];
    if (f != nullptr)
    {
        VfsRef(f);
    }
    return f;
}

// Console write of an already validated EL0 range, one line prefixed with
// the pid; the first bytes are kept in p->output for the self-tests.
void ConsoleWriteUser(Process* p, u64 buf, u64 len)
{
    arch::SerialLineGuard line;
    ConsoleWrite("[el0 pid ");
    ConsoleWriteDec(p->pid);
    ConsoleWrite("] ");
    char last = '\n';
    for (u64 off = 0; off < len; ++off)
    {
        u64 pa = 0;
        (void)AsTranslateEl0(p->as, buf + off, false, &pa);
        const char c = *static_cast<const volatile char*>(PhysToVirt(pa));
        ConsolePutc(c);
        last = c;
        IrqSpinGuard guard(p->lock); // console lock -> process lock
        if (p->out_len + 1 < sizeof(p->output))
        {
            p->output[p->out_len++] = c;
            p->output[p->out_len] = '\0';
        }
    }
    if (last != '\n')
    {
        ConsolePutc('\n');
    }
}

u64 SysWrite(Process* p, u64 fd, u64 buf, u64 len)
{
    if (len > kMaxIoBytes)
    {
        return kErrInval;
    }
    OpenFile* f = FdGet(p, fd);
    if (f == nullptr)
    {
        return kErrBadf;
    }
    u64 ret = 0;
    // Validate the whole range first: nothing is written for a bad buffer.
    if (!VfsWritable(f))
    {
        ret = kErrBadf;
    }
    else if (!UserRangeOk(p->as, buf, len, false))
    {
        ret = kErrFault;
    }
    else if (VfsKind(f) == FileKind::kConsole)
    {
        ConsoleWriteUser(p, buf, len);
        ret = len;
    }
    else
    {
        u8 chunk[kIoChunk];
        while (ret < len)
        {
            const u64 n = (len - ret < kIoChunk) ? len - ret : kIoChunk;
            (void)CopyFromUser(p->as, chunk, buf + ret, n);
            const i64 w = VfsWrite(f, chunk, n);
            if (w < 0)
            {
                ret = (ret == 0) ? static_cast<u64>(w) : ret;
                break;
            }
            ret += static_cast<u64>(w);
            if (static_cast<u64>(w) < n)
            {
                break;
            }
        }
    }
    if (static_cast<i64>(ret) > 0)
    {
        __atomic_fetch_add(&p->bytes_written, ret, __ATOMIC_RELAXED);
    }
    VfsUnref(f);
    return ret;
}

u64 SysRead(Process* p, u64 fd, u64 buf, u64 len)
{
    if (len > kMaxIoBytes)
    {
        len = kMaxIoBytes;
    }
    OpenFile* f = FdGet(p, fd);
    if (f == nullptr)
    {
        return kErrBadf;
    }
    u64 ret = 0;
    if (!VfsReadable(f))
    {
        ret = kErrBadf;
    }
    else if (!UserRangeOk(p->as, buf, len, true))
    {
        ret = kErrFault;
    }
    else
    {
        u8 chunk[kIoChunk];
        while (ret < len)
        {
            const u64 n = (len - ret < kIoChunk) ? len - ret : kIoChunk;
            const i64 r = VfsRead(f, chunk, n);
            if (r <= 0)
            {
                ret = (r < 0 && ret == 0) ? static_cast<u64>(r) : ret;
                break;
            }
            (void)CopyToUser(p->as, buf + ret, chunk, static_cast<u64>(r));
            ret += static_cast<u64>(r);
            if (static_cast<u64>(r) < n)
            {
                break;
            }
        }
    }
    VfsUnref(f);
    return ret;
}

u64 SysOpen(Process* p, u64 upath, u64 flags)
{
    char path[kVfsNameMax] = {};
    const i64 n = CopyUserString(p->as, path, sizeof(path), upath);
    if (n < 0)
    {
        return kErrFault;
    }
    if (n >= static_cast<i64>(sizeof(path)) || (flags >> 32) != 0)
    {
        return kErrInval;
    }
    OpenFile* f = nullptr;
    const i64 r = VfsOpen(path, static_cast<u32>(flags), &f);
    if (r < 0)
    {
        return static_cast<u64>(r);
    }
    IrqSpinGuard guard(p->lock); // process lock -> VFS lock
    for (u32 fd = 0; fd < kMaxFds; ++fd)
    {
        if (p->fds[fd] == nullptr)
        {
            p->fds[fd] = f;
            return fd;
        }
    }
    VfsUnref(f);
    return kErrMfile;
}

u64 SysClose(Process* p, u64 fd)
{
    if (fd >= kMaxFds)
    {
        return kErrBadf;
    }
    OpenFile* f = nullptr;
    {
        IrqSpinGuard guard(p->lock);
        f = p->fds[fd];
        p->fds[fd] = nullptr;
    }
    if (f == nullptr)
    {
        return kErrBadf;
    }
    VfsUnref(f);
    return 0;
}

u64 SysDup(Process* p, u64 fd)
{
    if (fd >= kMaxFds)
    {
        return kErrBadf;
    }
    IrqSpinGuard guard(p->lock);
    OpenFile* f = p->fds[fd];
    if (f == nullptr)
    {
        return kErrBadf;
    }
    for (u32 nfd = 0; nfd < kMaxFds; ++nfd)
    {
        if (p->fds[nfd] == nullptr)
        {
            VfsRef(f);
            p->fds[nfd] = f;
            return nfd;
        }
    }
    return kErrMfile;
}

u64 SysMmap(Process* p, u64 /*hint*/, u64 len, u64 prot, u64 flags)
{
    if (len == 0 || (flags & (kMapPrivate | kMapAnonymous)) != (kMapPrivate | kMapAnonymous) ||
        (prot & kProtExec) != 0 || (prot & kProtRead) == 0)
    {
        return kErrInval; // anonymous RW / R only; no executable anonymous memory (W^X)
    }
    const u64 pages = MmapPageCount(len, kMaxMmapPages);
    if (pages == 0)
    {
        return kErrNomem; // longer than the per-call cap (PageUp(len) must never wrap to 0)
    }
    const PageAttrs attrs = (prot & kProtWrite) != 0 ? UserData() : UserRo();
    IrqSpinGuard guard(p->mm_lock);
    if (p->mmap_next + pages * kPageSize > kUserMmapLimit)
    {
        return kErrNomem;
    }
    const u64 va = p->mmap_next;
    ++p->mm_seq;
    for (u64 i = 0; i < pages; ++i)
    {
        if (AsMapNewPage(&p->as, va + i * kPageSize, attrs) == 0)
        {
            // Pages mapped so far stay owned by the address space (no unmap
            // primitive): step the cursor past them so the next mmap does not
            // collide with them and fail forever.
            // GAP: no AArch64 unmap primitive, so partially mapped pages stay mapped and charged until
            // exit - revisit when AsUnmap lands
            p->mmap_next = MmapCursorAfterFailure(va, i);
            return kErrNomem;
        }
    }
    p->mmap_next = va + pages * kPageSize;
    DsbIshSt();
    Isb();
    return va;
}

u64 SysBrk(Process* p, u64 addr)
{
    IrqSpinGuard guard(p->mm_lock);
    if (addr <= p->brk_start || addr > p->brk_start + kBrkMaxBytes)
    {
        return p->brk_cur;
    }
    const u64 want = PageUp(addr);
    if (p->brk_mapped < want)
    {
        ++p->mm_seq;
    }
    while (p->brk_mapped < want)
    {
        if (AsMapNewPage(&p->as, p->brk_mapped, UserData()) == 0)
        {
            return p->brk_cur;
        }
        p->brk_mapped += kPageSize;
    }
    DsbIshSt();
    Isb();
    p->brk_cur = addr; // shrinking keeps the pages mapped
    return addr;
}

struct Timespec
{
    i64 sec;
    i64 nsec;
};

u64 SysNanosleep(Process* p, u64 ureq)
{
    Timespec req{};
    if (!CopyFromUser(p->as, &req, ureq, sizeof(req)))
    {
        return kErrFault;
    }
    if (req.sec < 0 || req.nsec < 0 || req.nsec >= 1000000000)
    {
        return kErrInval;
    }
    const u64 ticks = NanosleepTicks(static_cast<u64>(req.sec), static_cast<u64>(req.nsec), time::kTickHz);
    if (ticks == 0)
    {
        SleepTicks(0); // a zero-length sleep is a yield
        return 0;
    }
    // +1: the current tick is already partly over. Loop to the deadline: a
    // stale wake_pending makes one SleepTicks return at once. Only a group
    // exit ends the sleep early (the thread then leaves at its syscall exit).
    const u64 deadline = TimerTicks() + ticks + 1;
    (void)SleepUntilDeadline(
        deadline, [] { return TimerTicks(); }, [](u64 n) { SleepTicks(n); },
        [p] { return __atomic_load_n(&p->group_exit, __ATOMIC_ACQUIRE); });
    return 0;
}

u64 SysClockGettime(Process* p, u64 clk, u64 uts)
{
    if (clk > 1)
    {
        return kErrInval;
    }
    const u64 ns = TimerNowNs();
    const Timespec ts{static_cast<i64>(ns / 1000000000ULL), static_cast<i64>(ns % 1000000000ULL)};
    return CopyToUser(p->as, uts, &ts, sizeof(ts)) ? 0 : kErrFault;
}

// thread_create(entry, stack_top, arg): a new thread of the calling
// process enters EL0 at `entry` with SP = stack_top (16-byte aligned) and
// x0 = arg. It must leave through exit (returning from `entry` jumps to
// LR = 0 and faults the process). Migratable; spread over the CPUs by tid.
u64 SysThreadCreate(Process* p, u64 entry, u64 stack_top, u64 arg)
{
    if (entry == 0 || stack_top == 0 || (stack_top & 15) != 0 || (entry >> 48) != 0 || (stack_top >> 48) != 0)
    {
        return kErrInval;
    }
    Arm64TrapFrame f{};
    f.elr_el1 = entry;
    f.sp_el0 = stack_top;
    f.x[0] = arg;
    f.spsr_el1 = 0;
    const u32 tid = __atomic_fetch_add(&g_next_pid, 1u, __ATOMIC_RELAXED);
    UThread* ut = NewUserThread(p, tid % CpuCountOnline(), f, tid, true);
    if (ut == nullptr)
    {
        return kErrAgain;
    }
    ThreadStart(ut->t);
    return tid;
}

// thread_join(tid) -> the thread's exit code; frees its kernel thread,
// kernel stack and slot. -ESRCH: no such (unjoined) thread; -EDEADLK:
// self; -EINVAL: someone else is joining it; -EINTR: the process is
// exiting.
u64 SysThreadJoin(Process* p, u64 tid)
{
    Thread* me = CurrentThread();
    if (tid == static_cast<UThread*>(me->arg)->tid)
    {
        return kErrDeadlk;
    }
    UThread* target = nullptr;
    u32 slot = 0;
    for (;;)
    {
        const u64 daif = p->lock.LockIrqSave();
        target = nullptr;
        for (u32 i = 0; i < kMaxThreads; ++i)
        {
            if (p->threads[i] != nullptr && p->threads[i]->tid == tid)
            {
                target = p->threads[i];
                slot = i;
            }
        }
        u64 err = 0;
        if (target == nullptr || target->claimed)
        {
            err = kErrSrch;
        }
        else if (target->join_waiter != nullptr && target->join_waiter != me)
        {
            err = kErrInval;
        }
        else if (target->exited)
        {
            target->claimed = true;
            target->join_waiter = nullptr;
            p->lock.UnlockIrqRestore(daif);
            break;
        }
        else if (p->group_exit)
        {
            target->join_waiter = nullptr;
            err = kErrIntr;
        }
        if (err != 0)
        {
            p->lock.UnlockIrqRestore(daif);
            return err;
        }
        target->join_waiter = me;
        p->lock.UnlockIrqRestore(daif);
        Block();
    }
    const i64 code = target->exit_code;
    (void)Join(target->t);
    {
        IrqSpinGuard guard(p->lock);
        p->threads[slot] = nullptr;
    }
    HeapFree(target);
    return static_cast<u64>(code);
}

// Pages copied between two interrupt windows of fork's address-space copy.
constexpr u32 kForkCopyWindowPages = 16;
// Windowed copy attempts before the last one holds mm_lock throughout.
constexpr u32 kForkCopyAttempts = 4;

enum class CopyStatus : u8
{
    kOk,
    kNoMem,
    kRaced, // a sibling changed the mappings during an interrupt window
};

// Syscalls run with normal IRQs masked: let pending interrupts in (and the
// scheduler preempt this thread) for a moment. No lock may be held.
void SyscallIrqWindow()
{
    const u64 flags = IrqSaveDisable();
    IrqEnable();
    Isb(); // context synchronisation: a pending, now unmasked IRQ is taken by here
    IrqRestore(flags);
}

// Eager fork copy into `dst` (a fresh root only): every EL0 page of
// `src` gets a fresh frame in `dst` with the same contents and the same
// descriptor (attributes, AP, nG, PXN/UXN). The caller holds the source's
// mm_lock (`*daif` from its LockIrqSave). With `windows`, every
// kForkCopyWindowPages pages the lock is dropped for an interrupt window
// (SyscallIrqWindow) and retaken; if the mappings changed meanwhile
// (mm_seq != `seq`) the copy stops with kRaced and the caller starts again
// on a fresh `dst`, so the child always gets one consistent snapshot. The
// table pointers held across a window stay valid even then: tables are
// only ever added while the process lives (there is no munmap) and freed
// by execve (needs live == 1, and the forking thread is a live one that is
// busy here) or by the reaper (after every thread exited). The lock is
// held again on every return.
CopyStatus AsCopy(AddressSpace* dst, Process* src_proc, u32 seq, bool windows, u64* daif)
{
    const AddressSpace& src = src_proc->as;
    u32 since_window = 0;
    const u64* l0 = TableVa(src.root_pa);
    for (u64 i0 = 0; i0 < kArm64EntriesPerTable; ++i0)
    {
        if ((l0[i0] & kDescTypeMask) != kDescTable)
        {
            continue;
        }
        const u64* l1 = TableVa(l0[i0] & kArm64TableOaMask);
        for (u64 i1 = 0; i1 < kArm64EntriesPerTable; ++i1)
        {
            if ((l1[i1] & kDescTypeMask) != kDescTable)
            {
                continue;
            }
            const u64* l2 = TableVa(l1[i1] & kArm64TableOaMask);
            for (u64 i2 = 0; i2 < kArm64EntriesPerTable; ++i2)
            {
                if ((l2[i2] & kDescTypeMask) != kDescTable)
                {
                    continue;
                }
                const u64* l3 = TableVa(l2[i2] & kArm64TableOaMask);
                for (u64 i3 = 0; i3 < kArm64EntriesPerTable; ++i3)
                {
                    const u64 leaf = l3[i3];
                    if ((leaf & kDescTypeMask) != kDescPage)
                    {
                        continue;
                    }
                    const u64 va = (i0 << 39) | (i1 << 30) | (i2 << 21) | (i3 << 12);
                    u64 pa = 0;
                    if (!AsNewFrame(dst, &pa))
                    {
                        return CopyStatus::kNoMem;
                    }
                    const auto* s = static_cast<const u64*>(PhysToVirt(leaf & kArm64TableOaMask));
                    auto* d = static_cast<u64*>(PhysToVirt(pa));
                    for (u32 w = 0; w < kPageSize / sizeof(u64); ++w)
                    {
                        d[w] = s[w];
                    }
                    if ((leaf & kDescUxnBit) == 0)
                    {
                        DcacheCleanRange(d, kPageSize); // EL0 fetches the copy
                    }
                    if (!AsMapDesc(dst, va, (leaf & ~kArm64TableOaMask) | pa))
                    {
                        return CopyStatus::kNoMem;
                    }
                    if (windows && ++since_window == kForkCopyWindowPages)
                    {
                        since_window = 0;
                        src_proc->mm_lock.UnlockIrqRestore(*daif);
                        SyscallIrqWindow();
                        __atomic_fetch_add(&g_fork_copy_windows, 1u, __ATOMIC_RELAXED);
                        *daif = src_proc->mm_lock.LockIrqSave();
                        if (src_proc->mm_seq != seq)
                        {
                            return CopyStatus::kRaced;
                        }
                    }
                }
            }
        }
    }
    return CopyStatus::kOk;
}

// The child's address space and memory cursors: a consistent snapshot of
// the parent's. Up to kForkCopyAttempts - 1 windowed copies (each restarted
// from a fresh root when a sibling's mmap/brk raced it), then one copy
// under a single mm_lock hold. False on OOM (the caller discards `c`).
bool ForkCopyAs(Process* c, Process* p)
{
    for (u32 attempt = 0; attempt < kForkCopyAttempts; ++attempt)
    {
        u64 daif = p->mm_lock.LockIrqSave();
        const u32 seq = p->mm_seq;
        const CopyStatus st = AsCopy(&c->as, p, seq, attempt + 1 < kForkCopyAttempts, &daif);
        if (st == CopyStatus::kOk)
        {
            c->brk_start = p->brk_start;
            c->brk_cur = p->brk_cur;
            c->brk_mapped = p->brk_mapped;
            c->mmap_next = p->mmap_next;
            c->entry_pc = p->entry_pc;
        }
        p->mm_lock.UnlockIrqRestore(daif);
        if (st != CopyStatus::kRaced)
        {
            return st == CopyStatus::kOk;
        }
        __atomic_fetch_add(&g_fork_copy_restarts, 1u, __ATOMIC_RELAXED);
        // The child never ran: no TLB entries to drop.
        AsDestroy(&c->as, false);
        if (!AsNewFrame(&c->as, &c->as.root_pa))
        {
            return false;
        }
    }
    return false; // not reached: the last attempt has no windows, so it cannot race
}

// fork(): a child process with an eager copy of the address space, the
// descriptor table (shared descriptions, one more reference each), the
// brk/mmap cursors and the FP/SIMD state, whose one thread resumes from
// the parent's trap frame with x0 = 0. Only the calling thread is copied.
u64 SysFork(Process* p, const Arm64TrapFrame* frame)
{
    Thread* me = CurrentThread();
    Process* c = NewProcess();
    if (c == nullptr)
    {
        return kErrNomem;
    }
    c->parent = p;
    bool ok = ForkCopyAs(c, p);
    if (ok)
    {
        IrqSpinGuard guard(p->lock);
        for (u32 fd = 0; fd < kMaxFds; ++fd)
        {
            if (p->fds[fd] != nullptr)
            {
                VfsRef(p->fds[fd]);
                c->fds[fd] = p->fds[fd];
            }
        }
    }
    UThread* ut = nullptr;
    if (ok)
    {
        Arm64TrapFrame f = *frame;
        f.x[0] = 0;
        ut = NewUserThread(c, c->pid % CpuCountOnline(), f, c->pid, true);
        ok = ut != nullptr && FpCopyForFork(me, ut->t);
    }
    if (!ok)
    {
        DiscardProcess(c);
        return kErrNomem;
    }
    c->cpu = ut->t->cpu;
    c->started = true;
    {
        IrqSpinGuard guard(p->lock);
        c->sibling = p->children;
        p->children = c;
    }
    __atomic_fetch_add(&g_forks, 1u, __ATOMIC_RELAXED);
    ThreadStart(ut->t);
    return c->pid;
}

// Exchange the page tables and frame lists of two address spaces; each
// keeps its own ASID context.
void SwapAsTables(AddressSpace* a, AddressSpace* b)
{
    const u64 root = a->root_pa;
    a->root_pa = b->root_pa;
    b->root_pa = root;
    const u32 n = (a->frame_count > b->frame_count) ? a->frame_count : b->frame_count;
    for (u32 i = 0; i < n; ++i)
    {
        const u64 f = a->frames[i];
        a->frames[i] = b->frames[i];
        b->frames[i] = f;
    }
    const u32 cnt = a->frame_count;
    a->frame_count = b->frame_count;
    b->frame_count = cnt;
}

// execve(path, argv, envp): replace the calling (single-threaded)
// process's image with an embedded ELF. Everything that can fail happens
// before the old address space is touched; descriptors are kept (no
// close-on-exec), FP/SIMD state is dropped. -EBUSY while other threads
// exist (no implicit kill of the siblings in this tier).
u64 SysExecve(Process* p, Arm64TrapFrame* frame, u64 upath, u64 uargv)
{
    char path[kMaxArgBytes] = {};
    const i64 plen = CopyUserString(p->as, path, sizeof(path), upath);
    if (plen < 0)
    {
        return kErrFault;
    }
    const EmbeddedImage* img = (plen < static_cast<i64>(sizeof(path))) ? FindImage(path) : nullptr;
    if (img == nullptr)
    {
        return kErrNoent;
    }
    char args[kMaxArgs][kMaxArgBytes] = {};
    const char* argv[kMaxArgs] = {};
    u32 argc = 0;
    for (; uargv != 0; ++argc)
    {
        u64 uptr = 0;
        if (!CopyFromUser(p->as, &uptr, uargv + argc * sizeof(u64), sizeof(u64)))
        {
            return kErrFault;
        }
        if (uptr == 0)
        {
            break;
        }
        if (argc == kMaxArgs)
        {
            return kErr2Big;
        }
        const i64 n = CopyUserString(p->as, args[argc], kMaxArgBytes, uptr);
        if (n < 0)
        {
            return kErrFault;
        }
        if (n >= static_cast<i64>(kMaxArgBytes))
        {
            return kErr2Big;
        }
        argv[argc] = args[argc];
    }
    // Only this thread may be live. Exited siblings may still be switching
    // out on other CPUs: each published its exit only after leaving this
    // process's TTBR0 (ExitThread), which is checked here, and execve also
    // waits until each is off its CPU before the old tables go (below).
    // Their Thread objects stay valid: only thread_join (from a live
    // thread: this one) and the reaper (after this thread exits) free them.
    Thread* exited[kMaxThreads] = {};
    u32 n_exited = 0;
    {
        IrqSpinGuard guard(p->lock);
        if (p->live != 1)
        {
            return kErrBusy;
        }
        for (UThread* sib : p->threads)
        {
            if (sib != nullptr && sib->exited && sib->t != nullptr)
            {
                exited[n_exited++] = sib->t;
                if ((sib->ttbr0_at_exit & kArm64TableOaMask) == p->as.root_pa)
                {
                    __atomic_fetch_add(&g_exec_ttbr0_stale, 1u, __ATOMIC_RELAXED);
                }
            }
        }
    }
    for (u32 i = 0; i < n_exited; ++i)
    {
        __atomic_fetch_add(&g_exec_exited_siblings, 1u, __ATOMIC_RELAXED);
        if (ThreadWaitDead(exited[i]) != 0)
        {
            __atomic_fetch_add(&g_exec_sibling_waits, 1u, __ATOMIC_RELAXED);
        }
    }
    auto* nas = static_cast<AddressSpace*>(HeapAlloc(sizeof(AddressSpace)));
    if (nas == nullptr)
    {
        return kErrNomem;
    }
    ZeroBytes(nas, sizeof(AddressSpace));
    u64 entry = 0;
    u64 top = 0;
    u64 sp = 0;
    u64 new_argv = 0;
    if (!AsNewFrame(nas, &nas->root_pa) ||
        !LoadElf(nas, img->start, static_cast<u64>(img->end - img->start), &entry, &top) || !MapStack(nas) ||
        !BuildArgStack(*nas, argv, argc, &sp, &new_argv))
    {
        AsDestroy(nas, false);
        HeapFree(nas);
        return kErrNoexec;
    }
    // Point of no return. IRQs stay masked (syscall context) so the TTBR0
    // write and the TLBI happen on this CPU, in this order.
    const u64 daif = IrqSaveDisable();
    {
        IrqSpinGuard guard(p->mm_lock);
        SwapAsTables(&p->as, nas); // nas now holds the old image's tables
        ++p->mm_seq;
        p->brk_start = top;
        p->brk_cur = top;
        p->brk_mapped = top;
        p->mmap_next = kUserMmapBase;
        p->entry_pc = entry;
    }
    const u64 old_ctx = __atomic_load_n(&p->as.asid_ctx, __ATOMIC_ACQUIRE);
    DsbIshSt();
    asm volatile("ic ialluis\n\tdsb ish\n\tisb" ::: "memory");
    // New root first, then drop every translation the old tables left
    // under this ASID (on all CPUs), so no walk can refill from them.
    DUETOS_A64_WRITE_SYSREG(ttbr0_el1, UserSwitchTtbr0(p, ThisCpu()->index));
    Isb();
    if (old_ctx != 0)
    {
        const u64 op = (old_ctx & kAsidMask) << 48;
        asm volatile("dsb ishst\n\ttlbi aside1is, %0\n\tdsb ish\n\tisb" ::"r"(op) : "memory");
    }
    AsDestroy(nas, false); // asid_ctx 0: the TLBI above already ran
    HeapFree(nas);
    FpResetForExec(CurrentThread());
    IrqRestore(daif);
    *frame = Arm64TrapFrame{};
    frame->elr_el1 = entry;
    frame->sp_el0 = sp;
    frame->x[1] = new_argv;
    frame->spsr_el1 = 0;
    __atomic_fetch_add(&p->execs, 1u, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_execs, 1u, __ATOMIC_RELAXED);
    return argc; // lands in x0
}

// wait4(pid, int* status): reap a zombie child (pid -1: any). Status is
// the Linux encoding: exit code << 8, or 9 (SIGKILL) for a killed child.
// -ECHILD: no matching child; -EAGAIN: another thread of this process is
// already waiting; -EINTR: this process is exiting. Reaping also reaps the
// child's own children (waiting for them to exit).
u64 SysWait4(Process* p, u64 upid, u64 ustatus)
{
    const i64 want = static_cast<i64>(upid);
    if (want == 0 || want < -1)
    {
        return kErrInval;
    }
    Thread* me = CurrentThread();
    Process* z = nullptr;
    for (;;)
    {
        const u64 daif = p->lock.LockIrqSave();
        bool any = false;
        Process** link = &p->children;
        while (*link != nullptr)
        {
            Process* c = *link;
            if (want == -1 || c->pid == static_cast<u64>(want))
            {
                any = true;
                if (__atomic_load_n(&c->zombie, __ATOMIC_ACQUIRE))
                {
                    *link = c->sibling;
                    c->sibling = nullptr;
                    z = c;
                    break;
                }
            }
            link = &c->sibling;
        }
        u64 err = 0;
        if (z == nullptr && !any)
        {
            err = kErrChild;
        }
        else if (z == nullptr && p->group_exit)
        {
            err = kErrIntr;
        }
        else if (z == nullptr && p->child_waiter != nullptr && p->child_waiter != me)
        {
            err = kErrAgain;
        }
        if (z != nullptr || err != 0)
        {
            if (p->child_waiter == me)
            {
                p->child_waiter = nullptr;
            }
            p->lock.UnlockIrqRestore(daif);
            if (z != nullptr)
            {
                break;
            }
            return err;
        }
        p->child_waiter = me;
        p->lock.UnlockIrqRestore(daif);
        Block();
    }
    const u32 status = z->killed ? static_cast<u32>(kWaitKilledStatus) : static_cast<u32>((z->exit_code & 0xFF) << 8);
    const u32 pid = z->pid;
    ReapProcess(z);
    if (ustatus != 0 && !CopyToUser(p->as, ustatus, &status, sizeof(status)))
    {
        return kErrFault;
    }
    return pid;
}

// Write a u64 into a live process's memory (test control word).
bool PokeUser(Process* p, u64 va, u64 value)
{
    const bool ok = CopyToUser(p->as, va, &value, sizeof(value));
    DsbIsh();
    return ok;
}

u64 Dispatch(Process* p, Arm64TrapFrame* frame)
{
    const u64 a0 = frame->x[0];
    const u64 a1 = frame->x[1];
    const u64 a2 = frame->x[2];
    const u64 a3 = frame->x[3];
    switch (frame->x[8])
    {
    case kSysWrite:
        return SysWrite(p, a0, a1, a2);
    case kSysYield:
        __atomic_fetch_add(&p->yields, 1u, __ATOMIC_RELAXED);
        Yield();
        return 0;
    case kSysExit:
        ExitThread(p, static_cast<i64>(a0));
    case kSysExitGroup:
        BeginGroupExit(p, static_cast<i64>(a0), false, nullptr, 0);
        ExitThread(p, static_cast<i64>(a0));
    case kSysGetpid:
        return p->pid;
    case kSysOpen:
        return SysOpen(p, a0, a1);
    case kSysRead:
        return SysRead(p, a0, a1, a2);
    case kSysClose:
        return SysClose(p, a0);
    case kSysMmap:
        return SysMmap(p, a0, a1, a2, a3);
    case kSysBrk:
        return SysBrk(p, a0);
    case kSysNanosleep:
        return SysNanosleep(p, a0);
    case kSysClockGettime:
        return SysClockGettime(p, a0, a1);
    case kSysDup:
        return SysDup(p, a0);
    case kSysFork:
        return SysFork(p, frame);
    case kSysExecve:
        return SysExecve(p, frame, a0, a1);
    case kSysWait4:
        return SysWait4(p, a0, a1);
    case kSysThreadCreate:
        return SysThreadCreate(p, a0, a1, a2);
    case kSysThreadJoin:
        return SysThreadJoin(p, a0);
    case kSysGettid:
        return static_cast<UThread*>(CurrentThread()->arg)->tid;
    case kSysGetcpu:
        return ThisCpu()->index; // syscalls run with IRQs masked: no migration here
    case kSysGetppid:
        return (p->parent != nullptr) ? p->parent->pid : 0;
    default:
        return kErrNoSys;
    }
}

} // namespace

Process* ProcessCreate(const u8* image, u64 image_bytes, u64 arg0, u32 cpu)
{
    if (image == nullptr || image_bytes == 0 || image_bytes > kPageSize)
    {
        return nullptr;
    }
    Process* p = NewProcess();
    if (p == nullptr)
    {
        return nullptr;
    }
    const u64 text = AsMapNewPage(&p->as, kUserTextVa, UserText());
    bool ok = text != 0;
    if (ok)
    {
        auto* dst = static_cast<u8*>(PhysToVirt(text));
        for (u64 i = 0; i < image_bytes; ++i)
        {
            dst[i] = image[i];
        }
        // Code written through the D-side direct map is fetched by EL0.
        DcacheCleanRange(dst, kPageSize);
    }
    ok = ok && MapStack(&p->as) && InstallConsoleFds(p);
    p->entry_pc = kUserTextVa;
    p->entry_sp = kUserStackTop;
    p->entry_x0 = arg0;
    p->entry_x1 = p->pid;
    p->brk_start = p->brk_cur = p->brk_mapped = kUserTextVa + kPageSize;
    if (!ok || !AttachMainThread(p, cpu))
    {
        DiscardProcess(p);
        return nullptr;
    }
    return p;
}

Process* ProcessCreateElf(const u8* elf, u64 elf_bytes, const char* const* argv, u32 argc, u32 cpu)
{
    if (elf == nullptr || argv == nullptr)
    {
        return nullptr;
    }
    Process* p = NewProcess();
    if (p == nullptr)
    {
        return nullptr;
    }
    u64 entry = 0;
    u64 top = 0;
    u64 sp = 0;
    u64 uargv = 0;
    if (!LoadElf(&p->as, elf, elf_bytes, &entry, &top) || !MapStack(&p->as) ||
        !BuildArgStack(p->as, argv, argc, &sp, &uargv) || !InstallConsoleFds(p))
    {
        DiscardProcess(p);
        return nullptr;
    }
    p->brk_start = top;
    p->brk_cur = top;
    p->brk_mapped = top;
    p->entry_pc = entry;
    p->entry_sp = sp;
    p->entry_x0 = argc;
    p->entry_x1 = uargv;
    if (!AttachMainThread(p, cpu))
    {
        DiscardProcess(p);
        return nullptr;
    }
    return p;
}

void ProcessStart(Process* p)
{
    p->started = true;
    ThreadStart(p->threads[0]->t);
}

void ProcessStartPair(Process* a, Process* b)
{
    a->started = true;
    b->started = true;
    ThreadStartPair(a->threads[0]->t, b->threads[0]->t);
}

void ProcessWait(Process* p, ProcessResult* out)
{
    WaitZombie(p);
    *out = ProcessResult{};
    out->pid = p->pid;
    out->asid_ctx = __atomic_load_n(&p->as.asid_ctx, __ATOMIC_ACQUIRE);
    out->asid = static_cast<u16>(out->asid_ctx & kAsidMask);
    out->cpu = p->cpu;
    out->exit_code = p->exit_code;
    out->killed = p->killed;
    out->syscalls = p->syscalls;
    out->yields = p->yields;
    out->bytes_written = p->bytes_written;
    out->rollovers_while_alive = p->rollovers_at_exit - p->rollovers_at_create;
    CopyStr(out->output, sizeof(out->output), p->output);
    CopyStr(out->kill_reason, sizeof(out->kill_reason), p->kill_reason);
    out->fault_far = p->fault_far;
    out->threads = p->threads_total;
    out->cpu_mask = __atomic_load_n(&p->cpu_mask, __ATOMIC_RELAXED);
    out->preemptions = p->preemptions;
    out->execs = p->execs;
    ReapProcess(p);
}

u64 UserSwitchTtbr0(Process* p, u32 cpu)
{
    const u32 cpu_bit = 1u << cpu;
    if ((__atomic_load_n(&p->cpu_mask, __ATOMIC_RELAXED) & cpu_bit) == 0)
    {
        __atomic_fetch_or(&p->cpu_mask, cpu_bit, __ATOMIC_RELAXED);
    }
    AddressSpace& as = p->as;
    u64 ctx = __atomic_load_n(&as.asid_ctx, __ATOMIC_RELAXED);
    u64 old_active = __atomic_load_n(&g_active_asid[cpu], __ATOMIC_RELAXED);
    // Fast path: current generation, and no rollover has reset this CPU's
    // slot in between (the CAS fails if one did).
    if (ctx != 0 && old_active != 0 && ((ctx ^ __atomic_load_n(&g_asid_gen, __ATOMIC_ACQUIRE)) >> kAsidBits) == 0 &&
        __atomic_compare_exchange_n(&g_active_asid[cpu], &old_active, ctx, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    {
        return as.root_pa | ((ctx & kAsidMask) << 48);
    }
    const u64 daif = g_asid_lock.LockIrqSave();
    ctx = as.asid_ctx;
    if (ctx == 0 || ((ctx ^ g_asid_gen) >> kAsidBits) != 0)
    {
        ctx = AsidNewContextLocked(ctx);
        __atomic_store_n(&as.asid_ctx, ctx, __ATOMIC_RELEASE);
    }
    const u32 bit = 1u << cpu;
    if ((g_flush_pending & bit) != 0)
    {
        __atomic_fetch_and(&g_flush_pending, ~bit, __ATOMIC_RELAXED);
        asm volatile("dsb ishst\n\ttlbi vmalle1\n\tdsb nsh\n\tisb" ::: "memory");
    }
    __atomic_store_n(&g_active_asid[cpu], ctx, __ATOMIC_RELEASE);
    g_asid_lock.UnlockIrqRestore(daif);
    return as.root_pa | ((ctx & kAsidMask) << 48);
}

void UserKillCurrentThread(const char* reason, u64 far)
{
    Process* p = CurrentThread()->proc;
    BeginGroupExit(p, kExitKilled, true, reason, far);
    ExitThread(p, kExitKilled);
}

void UserReturnToEl0Check()
{
    Process* p = CurrentThread()->proc;
    if (p != nullptr && __atomic_load_n(&p->group_exit, __ATOMIC_ACQUIRE))
    {
        ExitThread(p, kExitKilled);
    }
}

void UserSyncException(Arm64TrapFrame* frame)
{
    Thread* me = CurrentThread();
    Process* p = me->proc;
    if (p == nullptr)
    {
        TrapPrintSyndrome("EL0 sync on a kernel thread", frame);
        core::PanicWithValue("arch/aarch64/user", "EL0 exception without an owning process", frame->esr_el1);
    }
    const EsrEl1 esr{frame->esr_el1};
    if (esr.Ec() == ExceptionClass::kSvc64)
    {
        __atomic_fetch_add(&p->syscalls, 1u, __ATOMIC_RELAXED);
        frame->x[0] = Dispatch(p, frame);
        UserReturnToEl0Check(); // exit_group / a fatal fault in a sibling
        return;
    }
    if (esr.Ec() == ExceptionClass::kFpSimdAccess && FpTrapEl0(me))
    {
        return; // lazy FP: state restored, re-execute the instruction
    }
    // Anything else from EL0 is fatal for the process only.
    TrapPrintSyndrome("EL0 sync (process killed)", frame);
    BeginGroupExit(p, kExitKilled, true, ExceptionClassName(esr.Ec()), frame->far_el1);
    ExitThread(p, kExitKilled);
}

bool UserSelfTest()
{
    const u64 frames0 = mm::FreeFramesCount();
    const u64 image_bytes = static_cast<u64>(__el0_image_end - __el0_image_start);
    const u32 ncpu = CpuCountOnline();
    Process* good = ProcessCreate(__el0_image_start, image_bytes, 0, (ncpu > 1) ? 1 : 0);
    Process* bad = ProcessCreate(__el0_image_start, image_bytes, 1, (ncpu > 2) ? 2 : 0);
    if (good == nullptr || bad == nullptr)
    {
        ConsoleWrite("[el0] FAIL: process creation\n");
        return false;
    }
    ProcessStart(good);
    ProcessStart(bad);
    ProcessResult rg{};
    ProcessResult rb{};
    ProcessWait(good, &rg);
    ProcessWait(bad, &rb);

    static constexpr char kWant[] = "hello from EL0 via SVC write";
    bool text_ok = true;
    for (u32 i = 0; i < sizeof(kWant); ++i)
    {
        text_ok = text_ok && rg.output[i] == kWant[i];
    }
    const bool good_ok = text_ok && !rg.killed && rg.exit_code == 0 && rg.yields == 3 && rg.syscalls == 6;
    const bool bad_ok = rb.killed && rb.exit_code == kExitKilled && rb.fault_far == kKernelVBase && rb.asid != rg.asid;
    const bool freed = mm::FreeFramesCount() == frames0;

    {
        arch::SerialLineGuard line;
        ConsoleWrite(good_ok ? "[el0] user program printed \"" : "[el0] FAIL: user program printed \"");
        ConsoleWrite(rg.output);
        ConsoleWrite("\" and exited ");
        ConsoleWriteDec(static_cast<u64>(rg.exit_code));
        ConsoleWrite(" (pid ");
        ConsoleWriteDec(rg.pid);
        ConsoleWrite(", ASID ");
        ConsoleWriteDec(rg.asid);
        ConsoleWrite(", CPU ");
        ConsoleWriteDec(rg.cpu);
        ConsoleWrite(", ");
        ConsoleWriteDec(rg.syscalls);
        ConsoleWrite(" SVCs: getpid matched, write ");
        ConsoleWriteDec(rg.bytes_written);
        ConsoleWrite(" bytes, ");
        ConsoleWriteDec(rg.yields);
        ConsoleWrite(" yields, exit)\n");
    }

    {
        arch::SerialLineGuard line;
        ConsoleWrite(bad_ok ? "[el0] pid " : "[el0] FAIL: pid ");
        ConsoleWriteDec(rb.pid);
        ConsoleWrite(" (ASID ");
        ConsoleWriteDec(rb.asid);
        ConsoleWrite(", CPU ");
        ConsoleWriteDec(rb.cpu);
        ConsoleWrite(") killed on ");
        ConsoleWrite(rb.kill_reason);
        ConsoleWrite(" reading FAR=");
        ConsoleWriteHex(rb.fault_far);
        ConsoleWrite("; kernel survived\n");
    }

    ConsoleWrite(freed ? "[el0] address spaces torn down (TLBI ASIDE1IS), frames back to baseline "
                       : "[el0] FAIL: frames leaked, free count ");
    ConsoleWriteDec(mm::FreeFramesCount());
    ConsoleWrite("\n");
    return good_ok && bad_ok && freed;
}

bool UserElfSelfTest()
{
    const u64 frames0 = mm::FreeFramesCount();
    const u64 elf_bytes = static_cast<u64>(__el0_init_elf_end - __el0_init_elf_start);
    static const char* const kArgv[] = {"/init", "hello"};
    const u32 ncpu = CpuCountOnline();
    Process* p = ProcessCreateElf(__el0_init_elf_start, elf_bytes, kArgv, 2, (ncpu > 2) ? 2 : 0);
    // A malformed image (here: ELFCLASS32) must be refused outright.
    static u8 bad_elf[256];
    CopyBytes(bad_elf, __el0_init_elf_start, sizeof(bad_elf));
    bad_elf[4] = 1; // ELFCLASS32
    Process* bad = ProcessCreateElf(bad_elf, sizeof(bad_elf), kArgv, 2, 0);
    if (p == nullptr || bad != nullptr)
    {
        ConsoleWrite("[el0] ELF FAIL: /init did not load (or a malformed image did)\n");
        if (bad != nullptr)
        {
            ProcessResult rb{};
            ProcessStart(bad);
            ProcessWait(bad, &rb);
        }
        return false;
    }
    const u64 entry = p->entry_pc;
    const u64 brk0 = p->brk_start;
    ProcessStart(p);
    ProcessResult r{};
    ProcessWait(p, &r);
    static constexpr char kPrefix[] = "init: argc=2 argv[1]=hello motd=51B";
    bool prefix_ok = true;
    for (u32 i = 0; i + 1 < sizeof(kPrefix); ++i)
    {
        prefix_ok = prefix_ok && r.output[i] == kPrefix[i];
    }
    const bool ok = !r.killed && r.exit_code == 0 && prefix_ok && mm::FreeFramesCount() == frames0;
    // The program's own line ends in '\n'.
    u32 len = 0;
    while (r.output[len] != '\0' && r.output[len] != '\n')
    {
        ++len;
    }
    r.output[len] = '\0';
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[el0] ELF /init ran: \"" : "[el0] ELF FAIL: /init printed \"");
        ConsoleWrite(r.output);
        ConsoleWrite("\" exit_group(");
        ConsoleWriteDec(static_cast<u64>(r.exit_code));
        ConsoleWrite(") pid ");
        ConsoleWriteDec(r.pid);
        ConsoleWrite(" ASID ");
        ConsoleWriteDec(r.asid);
        ConsoleWrite(" CPU ");
        ConsoleWriteDec(r.cpu);
        ConsoleWrite(", ");
        ConsoleWriteDec(r.syscalls);
        ConsoleWrite(" SVCs, entry ");
        ConsoleWriteHex(entry);
        ConsoleWrite(", brk start ");
        ConsoleWriteHex(brk0);
        ConsoleWrite(" (");
        ConsoleWriteDec(elf_bytes);
        ConsoleWrite("-byte ELF, PT_LOAD W^X; ELFCLASS32 image refused)\n");
    }
    return ok;
}

bool UserAsidRolloverSelfTest()
{
    const u64 frames0 = mm::FreeFramesCount();
    const u64 image_bytes = static_cast<u64>(__el0_image_end - __el0_image_start);
    const u32 ncpu = CpuCountOnline();
    const u32 long_cpu = (ncpu > 1) ? 1 : 0;
    const u64 gen0 = __atomic_load_n(&g_asid_gen, __ATOMIC_ACQUIRE) >> kAsidBits;
    const u32 roll0 = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED);
    Process* lp = ProcessCreate(__el0_image_start, image_bytes, 3, long_cpu);
    if (lp == nullptr)
    {
        ConsoleWrite("[el0] ASID rollover FAIL: long-lived process creation\n");
        return false;
    }
    ProcessStart(lp);
    // Filler: short-lived processes, a batch at a time on every CPU, until
    // the generation turns over, then one more batch in the new one.
    constexpr u32 kBatch = 8;
    constexpr u32 kMaxFillers = 2 * kAsidCount;
    u32 fillers = 0;
    u32 filler_fail = 0;
    u32 extra_batches = 1;
    while (fillers < kMaxFillers)
    {
        Process* batch[kBatch] = {};
        for (u32 i = 0; i < kBatch; ++i)
        {
            batch[i] = ProcessCreate(__el0_image_start, image_bytes, 2, i % ncpu);
            if (batch[i] != nullptr)
            {
                ProcessStart(batch[i]);
            }
        }
        for (u32 i = 0; i < kBatch; ++i)
        {
            if (batch[i] == nullptr)
            {
                ++filler_fail;
                continue;
            }
            ProcessResult r{};
            ProcessWait(batch[i], &r);
            filler_fail += (r.killed || r.exit_code != 0) ? 1u : 0u;
            ++fillers;
        }
        if (__atomic_load_n(&g_rollovers, __ATOMIC_RELAXED) != roll0)
        {
            if (extra_batches-- == 0)
            {
                break;
            }
        }
    }
    const u32 rolled = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED) - roll0;
    const u64 lp_ctx_before_stop = __atomic_load_n(&lp->as.asid_ctx, __ATOMIC_ACQUIRE);
    // Tell the long-lived process to finish (stop word at SP-24).
    const bool poked = PokeUser(lp, kUserStackTop - 24, 1);
    ProcessResult rl{};
    ProcessWait(lp, &rl);
    const u64 gen1 = __atomic_load_n(&g_asid_gen, __ATOMIC_ACQUIRE) >> kAsidBits;
    const bool ok = rolled >= 1 && filler_fail == 0 && poked && !rl.killed && rl.exit_code == 0 &&
                    rl.rollovers_while_alive >= 1 && (rl.asid_ctx >> kAsidBits) == gen1 &&
                    mm::FreeFramesCount() == frames0;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[el0] ASID rollover PASS: generation " : "[el0] ASID rollover FAIL: generation ");
        ConsoleWriteDec(gen0);
        ConsoleWrite(" -> ");
        ConsoleWriteDec(gen1);
        ConsoleWrite(" after ");
        ConsoleWriteDec(fillers);
        ConsoleWrite(" short-lived address spaces (");
        ConsoleWriteDec(filler_fail);
        ConsoleWrite(" failed); long-lived pid ");
        ConsoleWriteDec(rl.pid);
        ConsoleWrite(" (ASID ");
        ConsoleWriteDec(lp_ctx_before_stop & kAsidMask);
        ConsoleWrite(" -> ");
        ConsoleWriteDec(rl.asid);
        ConsoleWrite(") ran across ");
        ConsoleWriteDec(rl.rollovers_while_alive);
        ConsoleWrite(" rollover(s) with its stack word intact, exit ");
        ConsoleWriteDec(static_cast<u64>(rl.exit_code));
        ConsoleWrite("\n");
    }
    return ok;
}

bool UserProcSelfTest()
{
    const u64 frames0 = mm::FreeFramesCount();
    const u32 stacks0 = KstackInUse();
    const u32 open0 = VfsOpenCount();
    const u32 forks0 = __atomic_load_n(&g_forks, __ATOMIC_RELAXED);
    const u32 execs0 = __atomic_load_n(&g_execs, __ATOMIC_RELAXED);
    const u32 reaped0 = __atomic_load_n(&g_reaped, __ATOMIC_RELAXED);
    const u32 ncpu = CpuCountOnline();
    static const char* const kArgv[] = {"/bin/proctest"};
    const u64 bytes = static_cast<u64>(__el0_proctest_elf_end - __el0_proctest_elf_start);
    Process* p = ProcessCreateElf(__el0_proctest_elf_start, bytes, kArgv, 1, 0);
    if (p == nullptr)
    {
        ConsoleWrite("[el0] multithreaded FAIL: /bin/proctest did not load\n");
        return false;
    }
    ThreadSetMigratable(p->threads[0]->t, true);
    ProcessStart(p);
    ProcessResult r{};
    ProcessWait(p, &r);
    const u32 forks = __atomic_load_n(&g_forks, __ATOMIC_RELAXED) - forks0;
    const u32 execs = __atomic_load_n(&g_execs, __ATOMIC_RELAXED) - execs0;
    const u32 reaped = __atomic_load_n(&g_reaped, __ATOMIC_RELAXED) - reaped0;
    const u32 cpus = static_cast<u32>(__builtin_popcount(r.cpu_mask));
    const bool exit_ok = !r.killed && r.exit_code == 0;
    // 1 main thread + 4 thread_create; >= 2 CPUs whenever 2 are online;
    // 5 CPU-bound threads cannot all run without a timer preemption.
    const bool mt_ok = exit_ok && r.threads == 5 && cpus >= (ncpu > 1 ? 2u : 1u) && r.preemptions >= 1;
    // fork x3 (exec child, exit_group child, killed child), one execve,
    // the three children reaped by wait4 plus proctest itself.
    const bool fx_ok = exit_ok && forks == 3 && execs == 1 && reaped == 4;
    const u64 frames1 = mm::FreeFramesCount();
    const u32 stacks1 = KstackInUse();
    const u32 open1 = VfsOpenCount();
    const bool clean = frames1 == frames0 && stacks1 == stacks0 && open1 == open0;

    {
        arch::SerialLineGuard line;
        ConsoleWrite(mt_ok ? "[el0] multithreaded PASS: /bin/proctest pid "
                           : "[el0] multithreaded FAIL: /bin/proctest pid ");
        ConsoleWriteDec(r.pid);
        ConsoleWrite(" ran ");
        ConsoleWriteDec(r.threads);
        ConsoleWrite(" EL0 threads (4 via thread_create, each with its own kernel stack + trap frame) on ");
        ConsoleWriteDec(cpus);
        ConsoleWrite(" CPU(s) (mask ");
        ConsoleWriteHex(r.cpu_mask);
        ConsoleWrite(", ");
        ConsoleWriteDec(ncpu);
        ConsoleWrite(" online), ");
        ConsoleWriteDec(r.preemptions);
        ConsoleWrite(" timer preemption(s), exit ");
        ConsoleWriteDec(static_cast<u64>(r.exit_code));
        ConsoleWrite("\n");
    }

    {
        arch::SerialLineGuard line;
        ConsoleWrite(fx_ok ? "[el0] fork/exec/wait PASS: " : "[el0] fork/exec/wait FAIL: ");
        ConsoleWriteDec(forks);
        ConsoleWrite(" fork(s) (eager page-table copy), ");
        ConsoleWriteDec(execs);
        ConsoleWrite(" execve of an embedded ELF, ");
        ConsoleWriteDec(reaped);
        ConsoleWrite(" process(es) reaped (3 by wait4); fork copies since boot: ");
        ConsoleWriteDec(__atomic_load_n(&g_fork_copy_windows, __ATOMIC_RELAXED));
        ConsoleWrite(" interrupt window(s), ");
        ConsoleWriteDec(__atomic_load_n(&g_fork_copy_restarts, __ATOMIC_RELAXED));
        ConsoleWrite(" restart(s) after a racing mmap/brk");
        ConsoleWrite("\n");
    }

    {
        arch::SerialLineGuard line;
        ConsoleWrite(clean ? "[el0] process teardown PASS: " : "[el0] process teardown FAIL: ");
        ConsoleWrite("frames ");
        ConsoleWriteDec(frames1);
        ConsoleWrite("/");
        ConsoleWriteDec(frames0);
        ConsoleWrite(", kernel stacks ");
        ConsoleWriteDec(stacks1);
        ConsoleWrite("/");
        ConsoleWriteDec(stacks0);
        ConsoleWrite(", open file descriptions ");
        ConsoleWriteDec(open1);
        ConsoleWrite("/");
        ConsoleWriteDec(open0);
        ConsoleWrite(" (now/before)\n");
    }
    return mt_ok && fx_ok && clean;
}

bool UserExecRaceSelfTest()
{
    // Keep in sync with kRaceRounds / kRacers in hw/user/proctest/proctest.c.
    constexpr u32 kExecRaceRounds = 24;
    constexpr u32 kExecRaceRacers = 2;
    const u64 frames0 = mm::FreeFramesCount();
    const u32 stacks0 = KstackInUse();
    const u32 open0 = VfsOpenCount();
    const u32 forks0 = __atomic_load_n(&g_forks, __ATOMIC_RELAXED);
    const u32 execs0 = __atomic_load_n(&g_execs, __ATOMIC_RELAXED);
    const u32 reaped0 = __atomic_load_n(&g_reaped, __ATOMIC_RELAXED);
    const u32 exited0 = __atomic_load_n(&g_exec_exited_siblings, __ATOMIC_RELAXED);
    const u32 waits0 = __atomic_load_n(&g_exec_sibling_waits, __ATOMIC_RELAXED);
    const u32 stale0 = __atomic_load_n(&g_exec_ttbr0_stale, __ATOMIC_RELAXED);
    const u32 ncpu = CpuCountOnline();
    static const char* const kArgv[] = {"/bin/proctest", "exec-race"};
    const u64 bytes = static_cast<u64>(__el0_proctest_elf_end - __el0_proctest_elf_start);
    Process* p = ProcessCreateElf(__el0_proctest_elf_start, bytes, kArgv, 2, 0);
    if (p == nullptr)
    {
        ConsoleWrite("[el0] exec vs exiting sibling FAIL: /bin/proctest did not load\n");
        return false;
    }
    ThreadSetMigratable(p->threads[0]->t, true);
    ProcessStart(p);
    ProcessResult r{};
    ProcessWait(p, &r);
    const u32 forks = __atomic_load_n(&g_forks, __ATOMIC_RELAXED) - forks0;
    const u32 execs = __atomic_load_n(&g_execs, __ATOMIC_RELAXED) - execs0;
    const u32 reaped = __atomic_load_n(&g_reaped, __ATOMIC_RELAXED) - reaped0;
    const u32 exited = __atomic_load_n(&g_exec_exited_siblings, __ATOMIC_RELAXED) - exited0;
    const u32 waits = __atomic_load_n(&g_exec_sibling_waits, __ATOMIC_RELAXED) - waits0;
    const u32 stale = __atomic_load_n(&g_exec_ttbr0_stale, __ATOMIC_RELAXED) - stale0;
    const bool clean = mm::FreeFramesCount() == frames0 && KstackInUse() == stacks0 && VfsOpenCount() == open0;
    // Every round: one fork, one execve that saw both racers exited, the
    // child reaped by wait4 (+ proctest itself); no exiting CPU still had
    // the old root in TTBR0 when it published its exit.
    const bool ok = !r.killed && r.exit_code == 0 && forks == kExecRaceRounds && execs == kExecRaceRounds &&
                    reaped == kExecRaceRounds + 1 && exited == kExecRaceRounds * kExecRaceRacers && stale == 0 && clean;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[el0] exec vs exiting sibling PASS: " : "[el0] exec vs exiting sibling FAIL: ");
        ConsoleWriteDec(execs);
        ConsoleWrite(" execve(s) right after ");
        ConsoleWriteDec(exited);
        ConsoleWrite(" sibling thread exit(s), ");
        ConsoleWriteDec(stale);
        ConsoleWrite(" exit(s) published with the old root still in TTBR0; execve waited for ");
        ConsoleWriteDec(waits);
        ConsoleWrite(" sibling(s) still switching out on ");
        ConsoleWriteDec(ncpu);
        ConsoleWrite(" CPU(s); exit ");
        ConsoleWriteDec(static_cast<u64>(r.exit_code));
        ConsoleWrite(clean ? ", frames/kernel stacks/open files back to baseline\n"
                           : ", frames/kernel stacks/open files LEAKED\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw
