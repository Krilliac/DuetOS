#include "arch/aarch64/hw/user.h"

#include "arch/aarch64/cache.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/fpsimd.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/kheap.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/aarch64/hw/traps.h"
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
    // <build>/kernel/arch/aarch64/el0_init_elf.S: the /init ELF (.incbin).
    extern const duetos::u8 __el0_init_elf_start[];
    extern const duetos::u8 __el0_init_elf_end[];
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

constexpr u64 Err(u64 e)
{
    return static_cast<u64>(-static_cast<i64>(e));
}
constexpr u64 kErrNoent = Err(2);
constexpr u64 kErrBadf = Err(9);
constexpr u64 kErrNomem = Err(12);
constexpr u64 kErrFault = Err(14);
constexpr u64 kErrInval = Err(22);
constexpr u64 kErrMfile = Err(24);
constexpr u64 kErrNoSys = Err(38);

constexpr u64 kMaxIoBytes = 4096;
constexpr u64 kUserMinVa = 0x10000ULL;
constexpr u64 kUserMmapBase = 0x10000000ULL; // ELF segments must end below; mmap grows up from here
constexpr u64 kUserMmapLimit = 0x40000000ULL;
constexpr u64 kMaxMmapPages = 64;
constexpr u64 kBrkMaxBytes = 1ULL << 20;
constexpr u32 kMaxFds = 8;
constexpr u32 kFirstFd = 3;
constexpr u32 kMaxArgs = 8;
constexpr u32 kMaxPhdrs = 16;

constexpr u64 kProtRead = 1;
constexpr u64 kProtWrite = 2;
constexpr u64 kProtExec = 4;
constexpr u64 kMapPrivate = 0x02;
constexpr u64 kMapAnonymous = 0x20;

constexpr char kMotdPath[] = "/etc/motd";
constexpr char kMotd[] = "Welcome to DuetOS on aarch64 (in-memory /etc/motd)\n";
constexpr u64 kMotdBytes = sizeof(kMotd) - 1;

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
u32 g_next_pid = 1;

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

bool AsMap(AddressSpace* as, u64 va, u64 pa, const PageAttrs& attrs)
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
            u64 desc = 0;
            if (!AsNewFrame(as, &next) || MakeTableDesc(next, &desc) != MmuStatus::kOk)
            {
                return false;
            }
            e = desc;
        }
        else if ((e & kDescTypeMask) != kDescTable)
        {
            return false;
        }
        table = e & kArm64TableOaMask;
    }
    u64& leaf = TableVa(table)[VaL3Index(va)];
    u64 desc = 0;
    if ((leaf & kDescTypeMask) != kDescInvalid || MakePageDesc4K(pa, attrs, &desc) != MmuStatus::kOk)
    {
        return false;
    }
    leaf = desc;
    return true;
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

struct Process
{
    u32 pid;
    u32 cpu;
    AddressSpace as;
    Thread* thread;
    u64 entry_pc;
    u64 entry_sp;
    u64 entry_x0;
    u64 entry_x1;
    u64 brk_start;  // page aligned, just above the highest PT_LOAD
    u64 brk_cur;    // current break (exact)
    u64 brk_mapped; // pages are mapped up to here
    u64 mmap_next;
    bool fd_open[kMaxFds];
    u64 fd_off[kMaxFds];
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
};

namespace
{

void UserThreadEntry(void* arg)
{
    auto* p = static_cast<Process*>(arg);
    Thread* me = CurrentThread();
    auto* frame = reinterpret_cast<Arm64TrapFrame*>(me->stack_base + kSchedStackBytes - sizeof(Arm64TrapFrame));
    *frame = Arm64TrapFrame{};
    frame->x[0] = p->entry_x0;
    frame->x[1] = p->entry_x1;
    frame->sp_el0 = p->entry_sp;
    frame->elr_el1 = p->entry_pc;
    frame->spsr_el1 = 0; // EL0t, DAIF clear: IRQs enabled at EL0
    (void)IrqSaveDisable();
    Aarch64EnterUser(frame);
}

[[noreturn]] void ExitCurrent(Process* p, i64 code, bool killed)
{
    p->exit_code = code;
    p->killed = killed;
    p->rollovers_at_exit = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED);
    ThreadExit();
}

Process* NewProcess()
{
    auto* p = static_cast<Process*>(HeapAlloc(sizeof(Process)));
    if (p == nullptr)
    {
        return nullptr;
    }
    *p = Process{};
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

void DiscardProcess(Process* p)
{
    AsDestroy(&p->as, false);
    HeapFree(p);
}

// Create the process's thread (not started).
bool AttachThread(Process* p, u32 cpu)
{
    // Table/leaf stores and freshly copied code must reach the walker and
    // the I-side before the first switch-in.
    DsbIshSt();
    asm volatile("ic ialluis\n\tdsb ish\n\tisb" ::: "memory");
    Thread* t = ThreadCreate("el0", &UserThreadEntry, p, cpu);
    if (t == nullptr)
    {
        return false;
    }
    t->proc = p;
    t->ttbr0 = 0; // per switch-in: UserSwitchTtbr0
    // Reserve the trap-frame slot at the top of the kernel stack (see
    // user_entry.S): the thread's C frames start below it.
    t->ctx.sp -= sizeof(Arm64TrapFrame);
    p->thread = t;
    p->cpu = t->cpu;
    return true;
}

bool MapStack(Process* p)
{
    for (u64 i = 0; i < kUserStackPages; ++i)
    {
        if (AsMapNewPage(&p->as, kUserStackTop - (i + 1) * kPageSize, UserData()) == 0)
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

// Validate, then map every PT_LOAD of `elf` into `p`. Sets entry and the
// initial break.
bool LoadElf(Process* p, const u8* elf, u64 size, u64* out_entry)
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
            const u64 pa = AsMapNewPage(&p->as, va, attrs);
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
    p->brk_start = top;
    p->brk_cur = top;
    p->brk_mapped = top;
    return true;
}

// SysV initial stack: strings at the top, then (16-byte aligned) argc,
// argv[], NULL, envp NULL, auxv {AT_NULL, 0}.
bool BuildArgStack(Process* p, const char* const* argv, u32 argc, u64* out_sp, u64* out_argv)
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
        if (!CopyToUser(p->as, cursor, argv[i], len + 1))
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
    if (!CopyToUser(p->as, cursor, vec, n * sizeof(u64)))
    {
        return false;
    }
    *out_sp = cursor;
    *out_argv = cursor + sizeof(u64);
    return true;
}

// ---- syscalls ------------------------------------------------------------

u64 SysWrite(Process* p, u64 fd, u64 buf, u64 len)
{
    if (fd != 1 && fd != 2)
    {
        return kErrBadf;
    }
    if (len > kMaxIoBytes)
    {
        return kErrInval;
    }
    // Validate the whole range first: nothing is printed for a bad buffer.
    for (u64 off = 0; off < len;)
    {
        u64 pa = 0;
        if (!AsTranslateEl0(p->as, buf + off, false, &pa))
        {
            return kErrFault;
        }
        off += kPageSize - ((buf + off) & (kPageSize - 1));
    }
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
    p->bytes_written += len;
    return len;
}

u64 SysOpen(Process* p, u64 upath, u64 flags)
{
    char path[64] = {};
    u64 len = 0;
    for (; len < sizeof(path) - 1; ++len)
    {
        if (!CopyFromUser(p->as, &path[len], upath + len, 1))
        {
            return kErrFault;
        }
        if (path[len] == '\0')
        {
            break;
        }
    }
    if (flags != 0)
    {
        return kErrInval; // read-only file system
    }
    for (u64 i = 0; i < sizeof(kMotdPath); ++i)
    {
        if (path[i] != kMotdPath[i])
        {
            return kErrNoent;
        }
    }
    for (u32 fd = 0; fd < kMaxFds; ++fd)
    {
        if (!p->fd_open[fd])
        {
            p->fd_open[fd] = true;
            p->fd_off[fd] = 0;
            return kFirstFd + fd;
        }
    }
    return kErrMfile;
}

bool FdSlot(const Process* p, u64 fd, u32* out)
{
    if (fd < kFirstFd || fd >= kFirstFd + kMaxFds || !p->fd_open[fd - kFirstFd])
    {
        return false;
    }
    *out = static_cast<u32>(fd - kFirstFd);
    return true;
}

u64 SysRead(Process* p, u64 fd, u64 buf, u64 len)
{
    u32 slot = 0;
    if (!FdSlot(p, fd, &slot))
    {
        return kErrBadf;
    }
    if (len > kMaxIoBytes)
    {
        len = kMaxIoBytes;
    }
    const u64 off = p->fd_off[slot];
    const u64 n = (off >= kMotdBytes) ? 0 : ((kMotdBytes - off < len) ? kMotdBytes - off : len);
    if (n != 0 && !CopyToUser(p->as, buf, kMotd + off, n))
    {
        return kErrFault;
    }
    p->fd_off[slot] = off + n;
    return n;
}

u64 SysClose(Process* p, u64 fd)
{
    u32 slot = 0;
    if (!FdSlot(p, fd, &slot))
    {
        return kErrBadf;
    }
    p->fd_open[slot] = false;
    return 0;
}

u64 SysMmap(Process* p, u64 /*hint*/, u64 len, u64 prot, u64 flags)
{
    if (len == 0 || (flags & (kMapPrivate | kMapAnonymous)) != (kMapPrivate | kMapAnonymous) ||
        (prot & kProtExec) != 0 || (prot & kProtRead) == 0)
    {
        return kErrInval; // anonymous RW / R only; no executable anonymous memory (W^X)
    }
    const u64 pages = PageUp(len) / kPageSize;
    if (pages > kMaxMmapPages || p->mmap_next + pages * kPageSize > kUserMmapLimit)
    {
        return kErrNomem;
    }
    const PageAttrs attrs = (prot & kProtWrite) != 0 ? UserData() : UserRo();
    const u64 va = p->mmap_next;
    for (u64 i = 0; i < pages; ++i)
    {
        if (AsMapNewPage(&p->as, va + i * kPageSize, attrs) == 0)
        {
            return kErrNomem; // pages mapped so far stay owned by the address space
        }
    }
    p->mmap_next = va + pages * kPageSize;
    DsbIshSt();
    Isb();
    return va;
}

u64 SysBrk(Process* p, u64 addr)
{
    if (addr <= p->brk_start || addr > p->brk_start + kBrkMaxBytes)
    {
        return p->brk_cur;
    }
    const u64 want = PageUp(addr);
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
    const u64 ns = static_cast<u64>(req.sec) * 1000000000ULL + static_cast<u64>(req.nsec);
    const u64 tick_ns = 1000000000ULL / time::kTickHz;
    const u64 ticks = (ns + tick_ns - 1) / tick_ns;
    // +1: the current tick is already partly over.
    SleepTicks(ticks == 0 ? 0 : ticks + 1);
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

// Write a u64 into a live process's memory (test control word).
bool PokeUser(Process* p, u64 va, u64 value)
{
    const bool ok = CopyToUser(p->as, va, &value, sizeof(value));
    DsbIsh();
    return ok;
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
    ok = ok && MapStack(p);
    p->entry_pc = kUserTextVa;
    p->entry_sp = kUserStackTop;
    p->entry_x0 = arg0;
    p->entry_x1 = p->pid;
    p->brk_start = p->brk_cur = p->brk_mapped = kUserTextVa + kPageSize;
    if (!ok || !AttachThread(p, cpu))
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
    u64 sp = 0;
    u64 uargv = 0;
    if (!LoadElf(p, elf, elf_bytes, &entry) || !MapStack(p) || !BuildArgStack(p, argv, argc, &sp, &uargv))
    {
        DiscardProcess(p);
        return nullptr;
    }
    p->entry_pc = entry;
    p->entry_sp = sp;
    p->entry_x0 = argc;
    p->entry_x1 = uargv;
    if (!AttachThread(p, cpu))
    {
        DiscardProcess(p);
        return nullptr;
    }
    return p;
}

void ProcessStart(Process* p)
{
    p->started = true;
    ThreadStart(p->thread);
}

void ProcessWait(Process* p, ProcessResult* out)
{
    (void)Join(p->thread);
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
    AsDestroy(&p->as, p->started);
    HeapFree(p);
}

u64 UserSwitchTtbr0(Process* p, u32 cpu)
{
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

void UserMarkKilled(Process* p, const char* reason, u64 far)
{
    p->exit_code = kExitKilled;
    p->killed = true;
    p->fault_far = far;
    p->rollovers_at_exit = __atomic_load_n(&g_rollovers, __ATOMIC_RELAXED);
    CopyStr(p->kill_reason, sizeof(p->kill_reason), reason);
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
        ++p->syscalls;
        u64& ret = frame->x[0];
        const u64 a0 = frame->x[0];
        const u64 a1 = frame->x[1];
        const u64 a2 = frame->x[2];
        const u64 a3 = frame->x[3];
        switch (frame->x[8])
        {
        case kSysWrite:
            ret = SysWrite(p, a0, a1, a2);
            return;
        case kSysYield:
            ++p->yields;
            Yield();
            ret = 0;
            return;
        case kSysExit:
        case kSysExitGroup:
            ExitCurrent(p, static_cast<i64>(a0), false);
        case kSysGetpid:
            ret = p->pid;
            return;
        case kSysOpen:
            ret = SysOpen(p, a0, a1);
            return;
        case kSysRead:
            ret = SysRead(p, a0, a1, a2);
            return;
        case kSysClose:
            ret = SysClose(p, a0);
            return;
        case kSysMmap:
            ret = SysMmap(p, a0, a1, a2, a3);
            return;
        case kSysBrk:
            ret = SysBrk(p, a0);
            return;
        case kSysNanosleep:
            ret = SysNanosleep(p, a0);
            return;
        case kSysClockGettime:
            ret = SysClockGettime(p, a0, a1);
            return;
        default:
            ret = kErrNoSys;
            return;
        }
    }
    if (esr.Ec() == ExceptionClass::kFpSimdAccess && FpTrapEl0(me))
    {
        return; // lazy FP: state restored, re-execute the instruction
    }
    // Anything else from EL0 is fatal for the process only.
    TrapPrintSyndrome("EL0 sync (process killed)", frame);
    CopyStr(p->kill_reason, sizeof(p->kill_reason), ExceptionClassName(esr.Ec()));
    p->fault_far = frame->far_el1;
    ExitCurrent(p, kExitKilled, true);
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
    return ok;
}

} // namespace duetos::arch::aarch64::hw
