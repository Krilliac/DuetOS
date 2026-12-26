#include "subsystems/win32/thread_syscall.h"

#include "subsystems/win32/custom.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/user_gs_base.h"
#include "arch/x86_64/usermode.h"
#include "cpu/critical.h"
#include "log/klog.h"
#include "core/panic.h"
#include "proc/process.h"
#include "syscall/syscall.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "sched/sched.h"
#include "subsystems/win32/thunks.h"
#include "util/nospec.h"

namespace duetos::subsystems::win32
{

namespace
{

// Compat-mode 32-bit TEB field offsets (matching pe_loader.cpp).
constexpr u64 kTeb32OffExceptionList = 0x00;
constexpr u64 kTeb32OffStackBase = 0x04;
constexpr u64 kTeb32OffStackLimit = 0x08;
constexpr u64 kTeb32OffSelf = 0x18;
constexpr u64 kTeb32OffPid = 0x20;
constexpr u64 kTeb32OffTid = 0x24;
constexpr u64 kTeb32OffTlsPtr = 0x2C;
constexpr u64 kTeb32OffPeb = 0x30;
constexpr u64 kPeb32OffInTeb = 0x800;
constexpr u32 kTeb32SehSentinel = 0xFFFFFFFFu;

// Handed from DoThreadCreate to Ring3ThreadEntry via the Task's
// `arg`. Kernel-heap allocated; the entry function reads and
// frees it before iretq. Frees on the same path on any early-
// return too (the Task is then flagged dead).
struct ThreadDesc
{
    u64 start_va;     // ring-3 RIP (x64) or EIP (i386)
    u64 param;        // goes into rcx (x64); already at [esp+4] (i386)
    u64 user_rsp;     // ring-3 RSP (x64) or ESP (i386)
    u64 user_gs_base; // private TEB (GSBASE on x64, FSBASE on i386), or 0
    bool is_pe32;     // true => EnterUserMode32 (CS=0x3B, FSBASE)
};

struct ThreadPrepareContext
{
    core::Process* process;
    u64 slot;
    u64 generation;
    core::UserStackRange user_stack;
    mm::AddressSpaceReservationToken stack_reservation;
    u64 user_gs_base;
    u64 stack_slot_lo;
    u64 tid;
    bool is_pe32;
    bool start_suspended;
};

void PrepareWin32ThreadTask(sched::Task* task, void* raw_context)
{
    auto* context = static_cast<ThreadPrepareContext*>(raw_context);
    KASSERT(task != nullptr && context != nullptr && context->process != nullptr, "win32/thread",
            "invalid prepared-task context");

    // Stack ownership must exist before scheduler publication: the new
    // Task may fault, exit and reach the reaper on another CPU as soon as
    // this callback returns.
    sched::SchedPrepareOwnedUserStack(task, context->user_stack, context->stack_reservation);

    if (context->start_suspended)
        sched::SchedPrepareInitialSuspend(task);

    if (context->user_gs_base != 0)
    {
        // DoThreadCreate refuses a GS base outside the user ceiling before
        // any Task exists, so the setter's refusal is unreachable here; a
        // refusal would leave a published thread entering ring 3 on the
        // process TEB instead of its own.
        const bool gs_installed = sched::SchedSetUserGsOverride(task, context->user_gs_base);
        KASSERT(gs_installed, "win32/thread", "per-thread GS base refused after the create-time ceiling check");
    }

    core::Process* process = context->process;
    context->tid = sched::TaskId(task);
    KASSERT(context->tid != 0, "win32/thread", "prepared task has invalid TID");
    // Stamp TEB32 ClientId.UniqueThread (+0x24) before task publication while
    // holding only Process::vm_transaction_lock (no spinlock held).
    if (context->is_pe32 && context->user_gs_base != 0)
    {
        const u32 tid32 = static_cast<u32>(context->tid);
        (void)mm::AddressSpaceWriteUserMemory(process->as, context->user_gs_base + kTeb32OffTid, &tid32, sizeof(tid32));
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->win32_thread_lock);
    auto& row = process->win32_threads[context->slot];
    KASSERT(row.in_use && row.creating && row.generation == context->generation && row.tid == 0, "win32/thread",
            "prepared task lost reserved handle slot");
    row.tid = context->tid;
    row.user_stack_va = context->user_stack.reserve_lo;
    row.stack_slot_lo = context->stack_slot_lo;
    sync::SpinLockRelease(process->win32_thread_lock, flags);
}

} // namespace

[[noreturn]] void Ring3ThreadEntry(void* arg)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;

    // TSS.RSP0 + PerCpu::kernel_rsp, published with IRQs masked across the
    // read and both stores (this runs with IF=1). See sched.h.
    const u64 kstack_top = sched::SchedPublishCurrentKernelStackTop();
    if (kstack_top == 0)
    {
        // Debug: panic — kernel-stack bookkeeping is broken before
        // we even get to ring 3. Release: terminate just this
        // task. The SchedExit/KFree below is dead code in debug
        // (Panic is [[noreturn]]); in release it cleans up the
        // descriptor heap allocation and routes to the reaper.
        ::duetos::core::DebugPanicOrWarn("win32/thread", "SchedPublishCurrentKernelStackTop returned 0");
        if (arg != nullptr)
        {
            mm::KFree(arg);
        }
        sched::SchedExit();
    }

    if (arg == nullptr)
    {
        // Same shape as above: in release, exit this task instead
        // of the whole kernel. Nothing to free — arg is already
        // null.
        ::duetos::core::DebugPanicOrWarn("win32/thread", "Ring3ThreadEntry called with null desc");
        sched::SchedExit();
    }

    // Copy onto the stack then free the heap allocation — the
    // iretq below doesn't return, so deferring the free to the
    // task's teardown would leak.
    ThreadDesc d;
    d.start_va = static_cast<ThreadDesc*>(arg)->start_va;
    d.param = static_cast<ThreadDesc*>(arg)->param;
    d.user_rsp = static_cast<ThreadDesc*>(arg)->user_rsp;
    d.user_gs_base = static_cast<ThreadDesc*>(arg)->user_gs_base;
    d.is_pe32 = static_cast<ThreadDesc*>(arg)->is_pe32;
    mm::KFree(arg);

    SerialWrite("[thread] task pid=");
    SerialWriteHex(sched::CurrentTaskId());
    SerialWrite(d.is_pe32 ? " entering ring 3 (pe32) eip=" : " entering ring 3 rip=");
    SerialWriteHex(d.start_va);
    SerialWrite(d.is_pe32 ? " esp=" : " rsp=");
    SerialWriteHex(d.user_rsp);
    SerialWrite(d.is_pe32 ? " param=" : " param(rcx)=");
    SerialWriteHex(d.param);
    if (d.user_gs_base != 0)
    {
        SerialWrite(d.is_pe32 ? " fs_base=" : " gs_base=");
        SerialWriteHex(d.user_gs_base);
    }
    SerialWrite("\n");

    if (d.is_pe32)
    {
        // Compat-mode i386 entry: CS=0x3B, SS=0x43, MSR_FS_BASE=TEB32,
        // and __stdcall initial stack [esp+0]=exit_stub, [esp+4]=param.
        arch::EnterUserMode32(d.start_va, d.user_rsp, d.user_gs_base);
    }

    // Hand off to the 4-arg asm entry that preserves rcx through
    // the iretq (SYS_THREAD_CREATE contract: thread proc sees the
    // caller-supplied param in rcx per Win32 x64 ABI).
    arch::EnterUserModeThread(d.start_va, d.user_rsp, d.user_gs_base, d.param);
}

namespace
{

// Per-thread static-TLS region (T6-01 + multi-module DLL TLS). Each
// win32 thread slot gets a private 5 MiB window shared via Process
// constants — well clear of the thread-stack arena (0x68000000), the
// main-thread TEB/TLS fixed VAs (0x70-0x73xxxxxx), and the main stack.
constexpr u64 kPerThreadTlsBase = core::Process::kPerThreadTlsBase;
constexpr u64 kPerThreadTlsStride = core::Process::kPerThreadTlsStride;
constexpr u64 kPerThreadTebOff = core::Process::kPerThreadTebOff;
constexpr u64 kPerThreadArrOff = core::Process::kPerThreadArrOff;
constexpr u64 kPerThreadBlkOff = core::Process::kPerThreadBlkOff;
constexpr u64 kPerThreadTrampOff = core::Process::kPerThreadTrampOff;
constexpr u64 kPerThreadExitStub32Off = core::Process::kPerThreadExitStub32Off;
constexpr u64 kPerThreadBlkMaxPages = core::Process::kPerThreadBlkMaxPages;
constexpr u64 kPerThreadModuleStride = core::Process::kPerThreadModuleStride;
// TEB + array + trampoline + PE32 exit stub + up to 512 TLS block pages (2 MiB across modules).
constexpr u64 kPerThreadSetupPagesCap = 516;
constexpr u32 kDllThreadAttach = 2;
constexpr u64 kTebOffStackBase = 0x08;
constexpr u64 kTebOffStackLimit = 0x10;
constexpr u64 kTebOffSelf = 0x30;
constexpr u64 kTebOffTlsPtr = 0x58;

// Demand-grown secondary stacks occupy disjoint guarded slots inside
// [0x68000000, 0x6FFFC000) below the main TEB at 0x70000000. Each slot begins
// with an unmapped inter-slot safety gap (`kUserStackSlotGapPages`) below
// `[guard_lo, top)`, keeping sibling stacks isolated even after a one-shot
// SEH guard commit (`guard_taken`).
constexpr u64 kThreadStackInitialCommitBytes = core::kUserStackCommitMinPages * mm::kPageSize;

constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;

bool UserRangeIsValid(u64 user_va, u64 len)
{
    return len == 0 || (user_va < kUserMaxExclusive && len <= kUserMaxExclusive - user_va);
}

// Copy an arbitrary bounded user range a page at a time. Each individual
// transaction pins the resolved mapping against concurrent unmap/remap and
// never lets a physical-frame receipt or direct-map pointer escape.
bool ReadUserRange(mm::AddressSpace* as, u64 user_va, void* kernel_dst, u64 len)
{
    if (len == 0)
        return true;
    if (as == nullptr || kernel_dst == nullptr || !UserRangeIsValid(user_va, len))
        return false;

    auto* destination = static_cast<u8*>(kernel_dst);
    while (len != 0)
    {
        u64 chunk = mm::kPageSize - (user_va & (mm::kPageSize - 1));
        if (chunk > len)
            chunk = len;
        if (!mm::AddressSpaceReadUserMemory(as, user_va, destination, chunk))
            return false;
        user_va += chunk;
        destination += chunk;
        len -= chunk;
    }
    return true;
}

// Return an owned frame receipt whose direct-map alias is used only before
// the frame can become visible in an AddressSpace. The caller must either
// transfer the frame to a successful map transaction or FreeFrame it.
mm::PhysAddr AllocateInitializedFrame(const u8* initial, u64 initial_len)
{
    if (initial_len > mm::kPageSize || (initial_len != 0 && initial == nullptr))
        return mm::kNullFrame;

    const mm::PhysAddr frame = mm::AllocateUserFrame().value_or(mm::kNullFrame);
    if (frame == mm::kNullFrame)
        return mm::kNullFrame;
    {
        auto* private_page = static_cast<u8*>(mm::PhysToVirt(frame));
        for (u64 index = 0; index < mm::kPageSize; ++index)
            private_page[index] = 0;
        for (u64 index = 0; index < initial_len; ++index)
            private_page[index] = initial[index];
    }
    return frame;
}

// ConfirmedUserTlbShootdown requires IF=1 so peer CPUs running sibling
// threads in the same AddressSpace can drain IPI-call mailboxes without
// deadlocking. int 0x80 enters SyscallDispatch with IF=0, so unlocked
// unmap paths temporarily enable interrupts and restore incoming IF.
struct ScopedIrqEnableForUnmap
{
    bool was_enabled;
    ScopedIrqEnableForUnmap() : was_enabled((arch::ReadRflags() & (1ULL << 9)) != 0)
    {
        if (!was_enabled && cpu::CriticalNesting() == 0)
            arch::Sti();
    }
    ~ScopedIrqEnableForUnmap()
    {
        if (!was_enabled)
            arch::Cli();
    }
};

// Pages installed for this slot before its task is published. Record only
// successful transfers so a failed create can unwind a partial TLS setup.
struct ThreadSetupPages
{
    u64 vas[kPerThreadSetupPagesCap]; // TEB, array, block pages, trampoline
    u64 count;

    // Unmap the pages recorded after `mark`, newest first.
    void UnmapTo(mm::AddressSpace* as, u64 mark)
    {
        ScopedIrqEnableForUnmap irq_enable;
        while (count > mark)
            (void)mm::AddressSpaceUnmapUserPage(as, vas[--count]);
    }

    void Unmap(mm::AddressSpace* as) { UnmapTo(as, 0); }
};

// Replace one subsystem-owned TLS page without ever retaining an AS frame
// snapshot. The old per-slot page belongs to a completed thread;
// borrowed/colliding mappings are not detached and make the new map fail
// closed. Once mapping succeeds, ownership transfers to the AddressSpace.
bool ReplaceOwnedUserPageFromKernel(mm::AddressSpace* as, u64 user_va, u64 flags, const u8* initial, u64 initial_len,
                                    ThreadSetupPages& pages)
{
    if (as == nullptr || (user_va & (mm::kPageSize - 1)) != 0 || pages.count >= kPerThreadSetupPagesCap)
        return false;

    const mm::PhysAddr frame = AllocateInitializedFrame(initial, initial_len);
    if (frame == mm::kNullFrame)
        return false;

    // Slots are recycled only after task death. Removing an old owned page
    // is therefore safe; a borrowed or absent page simply remains untouched.
    {
        ScopedIrqEnableForUnmap irq_enable;
        (void)mm::AddressSpaceUnmapUserPage(as, user_va);
    }
    if (!mm::AddressSpaceMapUserPage(as, user_va, frame, flags))
    {
        mm::FreeFrame(frame);
        return false;
    }
    pages.vas[pages.count++] = user_va;
    return true;
}

void ZeroPage(u8* page)
{
    for (u64 index = 0; index < mm::kPageSize; ++index)
        page[index] = 0;
}

/// Clone the process main TEB page into `slot`'s private TEB VA and update
/// NT_TIB StackBase/StackLimit/Self (plus optional TLS slot-array pointer).
bool SetupPerThreadTebPage(core::Process* proc, u32 slot, const core::UserStackRange& user_stack, u64 optional_arr_va,
                           u8 (&page_image)[mm::kPageSize], ThreadSetupPages& pages, u64* out_teb_va)
{
    if (proc == nullptr || proc->as == nullptr || proc->user_gs_base == 0 || out_teb_va == nullptr)
        return false;

    const u64 region = kPerThreadTlsBase + static_cast<u64>(slot) * kPerThreadTlsStride;
    const u64 teb_va = region + kPerThreadTebOff;
    constexpr u64 rw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
    if (!ReadUserRange(proc->as, proc->user_gs_base, page_image, mm::kPageSize))
    {
        arch::SerialWrite("[thread-tls] FAIL main-TEB read\n");
        return false;
    }
    auto write_u64 = [&](u64 off, u64 val)
    {
        for (u64 b = 0; b < 8; ++b)
            page_image[off + b] = static_cast<u8>((val >> (b * 8)) & 0xFF);
    };
    write_u64(kTebOffStackBase, user_stack.top);
    write_u64(kTebOffStackLimit, user_stack.commit_lo);
    write_u64(kTebOffSelf, teb_va);
    // Always write TEB.ThreadLocalStoragePointer (0 when no active TLS modules)
    // so cloning the main TEB never aliases the main thread's TLS array after a
    // rolled-back runtime static-TLS load.
    write_u64(kTebOffTlsPtr, optional_arr_va);

    if (!ReplaceOwnedUserPageFromKernel(proc->as, teb_va, rw, page_image, sizeof(page_image), pages))
        return false;
    *out_teb_va = teb_va;
    return true;
}

// Acquire-load of `proc->tls_present` paired with the release stores in
// PeSetupRuntimeDllTls / PeRollbackRuntimeDllTls.
bool LoadTlsPresent(core::Process* proc)
{
#if defined(_MSC_VER) // hosted tests build this on MSVC
    return std::atomic_ref<bool>(proc->tls_present).load(std::memory_order_acquire);
#else
    return __atomic_load_n(&proc->tls_present, __ATOMIC_ACQUIRE);
#endif
}

// Snapshot the process's published multi-module static-TLS descriptors under
// `static_tls_lock` so concurrent runtime LoadLibrary cannot tear an entry.
u32 SnapshotTlsModules(core::Process* proc, core::TlsModuleDesc (&out_modules)[core::Process::kTlsMaxModules])
{
    sync::SpinLockGuard guard(proc->static_tls_lock);
    u32 count = proc->tls_module_count;
    if (count > core::Process::kTlsMaxModules)
        count = static_cast<u32>(core::Process::kTlsMaxModules);
    for (u32 m = 0; m < count; ++m)
        out_modules[m] = proc->tls_modules[m];
    return count;
}

bool HasActiveTlsModule(const core::TlsModuleDesc* modules, u32 mod_count)
{
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (modules[m].active != 0)
            return true;
    }
    return false;
}

void FillTlsSlotPointers(u8 (&page_image)[mm::kPageSize], u64 blk_va, const core::TlsModuleDesc* modules, u32 mod_count)
{
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (modules[m].active == 0)
            continue;
        const u64 mod_blk_va = blk_va + static_cast<u64>(m) * kPerThreadModuleStride;
        for (u64 b = 0; b < 8; ++b)
            page_image[static_cast<u64>(m) * 8 + b] = static_cast<u8>((mod_blk_va >> (b * 8)) & 0xFF);
    }
}

bool SetupPerThreadTlsBlocks(core::Process* proc, u64 blk_va, const core::TlsModuleDesc* modules, u32 mod_count,
                             u8 (&page_image)[mm::kPageSize], ThreadSetupPages& pages)
{
    constexpr u64 kTlsTemplateMaxBytes = kPerThreadBlkMaxPages * mm::kPageSize;
    constexpr u64 rw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        const core::TlsModuleDesc& mod = modules[m];
        if (mod.active == 0)
            continue;
        if (mod.tmpl_raw > kTlsTemplateMaxBytes || mod.tmpl_zerofill > kTlsTemplateMaxBytes - mod.tmpl_raw ||
            !UserRangeIsValid(mod.tmpl_src_va, mod.tmpl_raw))
        {
            arch::SerialWrite("[thread-tls] FAIL module template too large\n");
            return false;
        }
        const u64 total = mod.tmpl_raw + mod.tmpl_zerofill;
        const u64 npages = total == 0 ? 1 : ((total + mm::kPageSize - 1) / mm::kPageSize);
        const u64 mod_blk_va = blk_va + static_cast<u64>(m) * kPerThreadModuleStride;
        for (u64 p = 0; p < npages; ++p)
        {
            ZeroPage(page_image);
            const u64 page_offset = p * mm::kPageSize;
            u64 raw_on_page = 0;
            if (page_offset < mod.tmpl_raw)
            {
                raw_on_page = mod.tmpl_raw - page_offset;
                if (raw_on_page > mm::kPageSize)
                    raw_on_page = mm::kPageSize;
            }
            if (raw_on_page != 0 && !ReadUserRange(proc->as, mod.tmpl_src_va + page_offset, page_image, raw_on_page))
            {
                arch::SerialWrite("[thread-tls] FAIL module template read\n");
                return false;
            }
            if (!ReplaceOwnedUserPageFromKernel(proc->as, mod_blk_va + page_offset, rw, page_image, sizeof(page_image),
                                                pages))
            {
                return false;
            }
        }
    }
    return true;
}

bool HasAnyTlsCallbacks(const core::TlsModuleDesc* modules, u32 mod_count)
{
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (modules[m].active != 0 && modules[m].cb_count != 0)
            return true;
    }
    return false;
}

// Give thread `slot` its own TEB + static-TLS block (a fresh copy
// of each active module's template) and, if any active module
// registers TLS callbacks, an R-X trampoline that invokes each with
// DLL_THREAD_ATTACH before jumping to the real thread proc.
// All slot metadata is snapshotted once under `static_tls_lock` so
// concurrent runtime LoadLibrary/rollback cannot race on `proc`.
// out_teb_va  -> the thread's GSBASE (TEB.ThreadLocalStoragePointer
//                at +0x58 points at its private TLS slot array).
// out_entry_va -> trampoline (callbacks) or real_start (none).
bool SetupPerThreadTls(core::Process* proc, u32 slot, const core::UserStackRange& user_stack, u64 real_start_va,
                       ThreadSetupPages& pages, u64* out_teb_va, u64* out_entry_va)
{
    if (proc == nullptr || proc->as == nullptr || out_teb_va == nullptr || out_entry_va == nullptr)
        return false;

    const u64 region = kPerThreadTlsBase + static_cast<u64>(slot) * kPerThreadTlsStride;
    const u64 arr_va = region + kPerThreadArrOff;
    u8 page_image[mm::kPageSize];
    core::TlsModuleDesc tls_modules[core::Process::kTlsMaxModules];
    const u32 mod_count = SnapshotTlsModules(proc, tls_modules);
    if (!HasActiveTlsModule(tls_modules, mod_count))
    {
        *out_entry_va = real_start_va;
        return SetupPerThreadTebPage(proc, slot, user_stack, 0, page_image, pages, out_teb_va);
    }
    const u64 blk_va = region + kPerThreadBlkOff;
    const u64 tr_va = region + kPerThreadTrampOff;
    constexpr u64 rw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;

    // 1. TEB: clone the main-thread TEB page (inherits the PEB /
    //    PEB_LDR scaffold a CRT thread-attach may walk), then
    //    repoint NT_TIB StackBase/StackLimit/Self and TLS pointer.
    u64 teb_va = 0;
    if (!SetupPerThreadTebPage(proc, slot, user_stack, arr_va, page_image, pages, &teb_va))
        return false;

    // 2. Per-thread TLS slot array: populate only active module slots;
    //    inactive holes remain zero so unloaded modules never receive blocks.
    ZeroPage(page_image);
    FillTlsSlotPointers(page_image, blk_va, tls_modules, mod_count);
    if (!ReplaceOwnedUserPageFromKernel(proc->as, arr_va, rw, page_image, sizeof(page_image), pages))
        return false;

    // 3. Per-thread TLS data blocks for every active static-TLS module (slots 0..N-1).
    if (!SetupPerThreadTlsBlocks(proc, blk_va, tls_modules, mod_count, page_image, pages))
        return false;

    *out_teb_va = teb_va;

    // 4. No callbacks across any active module -> run the real thread proc directly.
    if (!HasAnyTlsCallbacks(tls_modules, mod_count))
    {
        *out_entry_va = real_start_va;
        return true;
    }

    // 5. DLL_THREAD_ATTACH trampoline. Entry state (per
    //    EnterUserModeThread + DoThreadCreate stack setup):
    //    rcx=param, rsp%16==8, [rsp]=thread-exit trampoline.
    ZeroPage(page_image);
    u64 n = 0;
    bool emit_ok = true;
    auto emit = [&](u8 b)
    {
        if (n >= sizeof(page_image))
        {
            emit_ok = false;
            return;
        }
        page_image[n++] = b;
    };
    auto emit_u64 = [&](u64 v)
    {
        for (int i = 0; i < 8; ++i)
            emit(static_cast<u8>((v >> (i * 8)) & 0xFF));
    };
    emit(0x49);
    emit(0x89);
    emit(0xCF); // mov r15, rcx  (save thread param; r15 nonvolatile)
    emit(0x48);
    emit(0x83);
    emit(0xEC);
    emit(0x28); // sub rsp,0x28  (align for the Win64 calls)
    u32 total_cbs = 0;
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (tls_modules[m].active == 0)
            continue;
        const u64 hinst =
            (m == 0 && tls_modules[0].module_base == 0) ? proc->pe_image_base : tls_modules[m].module_base;
        for (u32 i = 0; i < tls_modules[m].cb_count && i < core::Process::kTlsMaxCallbacks; ++i)
        {
            emit(0x48);
            emit(0xB9);
            emit_u64(hinst); // mov rcx, hinstDLL
            emit(0x31);
            emit(0xD2); // xor edx,edx
            emit(0xB2);
            emit(static_cast<u8>(kDllThreadAttach)); // mov dl,2
            emit(0x45);
            emit(0x31);
            emit(0xC0); // xor r8d,r8d
            emit(0x48);
            emit(0xB8);
            emit_u64(tls_modules[m].callbacks[i]); // mov rax, cb
            emit(0xFF);
            emit(0xD0); // call rax
            ++total_cbs;
        }
    }
    emit(0x48);
    emit(0x83);
    emit(0xC4);
    emit(0x28); // add rsp,0x28  (restore rsp; [rsp]=exit-tramp intact)
    emit(0x4C);
    emit(0x89);
    emit(0xF9); // mov rcx, r15  (restore thread param)
    emit(0x48);
    emit(0xB8);
    emit_u64(real_start_va); // mov rax, real thread proc
    emit(0xFF);
    emit(0xE0); // jmp rax
    if (!emit_ok ||
        !ReplaceOwnedUserPageFromKernel(proc->as, tr_va, mm::kPagePresent | mm::kPageUser, page_image, n, pages))
    {
        return false;
    }
    *out_entry_va = tr_va;
    arch::SerialWrite("[thread-tls] per-thread TLS armed slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite(" teb=");
    arch::SerialWriteHex(teb_va);
    arch::SerialWrite(" cbs=");
    arch::SerialWriteHex(total_cbs);
    arch::SerialWrite("\n");
    return true;
}

// Build `slot`'s TEB / TLS array / blocks / trampoline (SetupPerThreadTls)
// from a snapshot that is current with respect to the process's static-TLS
// layout gate (proc/tls_layout_gate.h), then record the commit under
// static_tls_lock as `claim_generation`. A runtime LoadLibrary install or
// rollback in flight (gate busy) or finished since the snapshot (gen moved)
// discards the build: the pages it installed are unmapped and the setup
// re-runs. No lock is held while yielding or mapping. Caller holds no lock
// (DoThreadCreate, before SchedCreateUserPrepared takes vm_transaction_lock,
// which the loader may hold while its gate is busy).
bool SetupPerThreadTlsCommitted(core::Process* proc, u32 slot, u64 claim_generation,
                                const core::UserStackRange& user_stack, u64 real_start_va, ThreadSetupPages& pages,
                                u64* out_teb_va, u64* out_entry_va)
{
    // Each layout change is a bounded in-kernel step under dll_load_lock, so
    // the gate settles quickly; the bound only turns a wedged loader into a
    // refused CreateThread instead of a livelocked creator.
    constexpr u32 kTlsCommitMaxAttempts = 1u << 20;
    const u64 mark = pages.count;
    for (u32 attempt = 0; attempt < kTlsCommitMaxAttempts; ++attempt)
    {
        bool allowed = false;
        u64 snapshot_gen = 0;
        {
            sync::SpinLockGuard guard(proc->static_tls_lock);
            allowed = core::TlsLayoutSnapshotAllowed(proc->tls_layout);
            snapshot_gen = proc->tls_layout.gen;
        }
        if (!allowed)
        {
            sched::SchedYield();
            continue;
        }
        const bool built = SetupPerThreadTls(proc, slot, user_stack, real_start_va, pages, out_teb_va, out_entry_va);
        bool committed = false;
        {
            sync::SpinLockGuard guard(proc->static_tls_lock);
            if (core::TlsLayoutCanCommit(proc->tls_layout, snapshot_gen))
            {
                if (built)
                    proc->win32_thread_tls_commit_gen[slot] = claim_generation;
                committed = true;
            }
        }
        if (committed)
        {
            if (!built)
                pages.UnmapTo(proc->as, mark);
            return built;
        }
        // The layout moved under the build (the snapshot is stale or raced a
        // runtime install/rollback): discard the mapped pages and rebuild.
        KLOG_DEBUG_V("win32/thread", "TLS build raced a static-TLS layout change; rebuilding slot", slot);
        pages.UnmapTo(proc->as, mark);
        sched::SchedYield();
    }
    KLOG_WARN_V("win32/thread", "static-TLS layout gate never settled; thread create refused slot", slot);
    return false;
}

/// Map a 1-page RX 32-bit compat exit stub for `slot` (`mov ebx, eax; xor eax, eax; int 0x80; ud2`).
/// In `duet32_syscall.h`, arg1 travels in EBX and the syscall number (SYS_EXIT = 0) in EAX.
bool SetupPerThreadExitStub32(core::Process* proc, u32 slot, ThreadSetupPages& pages, u64* out_exit_stub_va)
{
    if (proc == nullptr || proc->as == nullptr || out_exit_stub_va == nullptr)
        return false;

    constexpr u8 kExitStub32[] = {
        0x89, 0xC3, // mov ebx, eax (arg1 = thread exit code)
        0x31, 0xC0, // xor eax, eax (SYS_EXIT = 0)
        0xCD, 0x80, // int 0x80
        0x0F, 0x0B, // ud2
    };
    const u64 region = kPerThreadTlsBase + static_cast<u64>(slot) * kPerThreadTlsStride;
    const u64 exit_stub_va = region + kPerThreadExitStub32Off;
    if (!ReplaceOwnedUserPageFromKernel(proc->as, exit_stub_va, mm::kPagePresent | mm::kPageUser, kExitStub32,
                                        sizeof(kExitStub32), pages))
    {
        return false;
    }
    *out_exit_stub_va = exit_stub_va;
    return true;
}

/// Build a private compat-mode 32-bit TEB page for `slot` using AllocateInitializedFrame +
/// ReplaceOwnedUserPageFromKernel. Populates NT_TIB32 (+0x00=-1, +0x04=top, +0x08=commit_lo,
/// +0x18=teb_va), ClientId (+0x20=pid, +0x24=0 until PrepareWin32ThreadTask stamps tid),
/// TLS array (+0x2C), and PEB32 (+0x30).
bool SetupPerThreadTeb32Page(core::Process* proc, u32 slot, const core::UserStackRange& user_stack, u64 optional_arr_va,
                             u8 (&page_image)[mm::kPageSize], ThreadSetupPages& pages, u64* out_teb_va)
{
    if (proc == nullptr || proc->as == nullptr || out_teb_va == nullptr)
        return false;

    const u64 region = kPerThreadTlsBase + static_cast<u64>(slot) * kPerThreadTlsStride;
    const u64 teb_va = region + kPerThreadTebOff;
    constexpr u64 rw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;

    auto read_u32 = [&](u64 off) -> u32
    {
        return static_cast<u32>(page_image[off]) | (static_cast<u32>(page_image[off + 1]) << 8) |
               (static_cast<u32>(page_image[off + 2]) << 16) | (static_cast<u32>(page_image[off + 3]) << 24);
    };
    auto write_u32 = [&](u64 off, u32 val)
    {
        for (u64 b = 0; b < 4; ++b)
            page_image[off + b] = static_cast<u8>((val >> (b * 8)) & 0xFF);
    };

    u32 peb32_va = 0;
    if (proc->user_gs_base != 0)
    {
        if (!ReadUserRange(proc->as, proc->user_gs_base, page_image, mm::kPageSize))
        {
            arch::SerialWrite("[thread-tls] FAIL main-TEB32 read\n");
            return false;
        }
        peb32_va = read_u32(kTeb32OffPeb);
        if (peb32_va == 0)
            peb32_va = static_cast<u32>(proc->user_gs_base + kPeb32OffInTeb);
    }
    else
    {
        ZeroPage(page_image);
        peb32_va = static_cast<u32>(teb_va + kPeb32OffInTeb);
    }

    write_u32(kTeb32OffExceptionList, kTeb32SehSentinel);
    write_u32(kTeb32OffStackBase, static_cast<u32>(user_stack.top));
    write_u32(kTeb32OffStackLimit, static_cast<u32>(user_stack.commit_lo));
    write_u32(kTeb32OffSelf, static_cast<u32>(teb_va));
    write_u32(kTeb32OffPid, static_cast<u32>(proc->pid));
    write_u32(kTeb32OffTid, 0u);
    write_u32(kTeb32OffTlsPtr, static_cast<u32>(optional_arr_va));
    write_u32(kTeb32OffPeb, peb32_va);

    if (!ReplaceOwnedUserPageFromKernel(proc->as, teb_va, rw, page_image, sizeof(page_image), pages))
        return false;
    *out_teb_va = teb_va;
    return true;
}

/// Compat-mode PE32 counterpart to SetupPerThreadTls: allocates a private TEB32
/// (loaded into MSR_FS_BASE by EnterUserMode32), 32-bit static-TLS slot array and
/// template blocks when present, and an optional 32-bit __stdcall DLL_THREAD_ATTACH
/// trampoline preserving the initial [esp+0]=exit_stub, [esp+4]=param frame.
bool SetupPerThreadTls32(core::Process* proc, u32 slot, const core::UserStackRange& user_stack, u64 real_start_va,
                         ThreadSetupPages& pages, u64* out_teb_va, u64* out_entry_va)
{
    if (proc == nullptr || proc->as == nullptr || out_teb_va == nullptr || out_entry_va == nullptr)
        return false;

    const u64 region = kPerThreadTlsBase + static_cast<u64>(slot) * kPerThreadTlsStride;
    const u64 arr_va = region + kPerThreadArrOff;
    u8 page_image[mm::kPageSize];
    core::TlsModuleDesc tls_modules[core::Process::kTlsMaxModules];
    const u32 mod_count = SnapshotTlsModules(proc, tls_modules);
    if (!HasActiveTlsModule(tls_modules, mod_count))
    {
        *out_entry_va = real_start_va;
        return SetupPerThreadTeb32Page(proc, slot, user_stack, 0, page_image, pages, out_teb_va);
    }

    const u64 blk_va = region + kPerThreadBlkOff;
    const u64 tr_va = region + kPerThreadTrampOff;
    constexpr u64 rw = mm::kPagePresent | mm::kPageUser | mm::kPageWritable | mm::kPageNoExecute;

    u64 teb_va = 0;
    if (!SetupPerThreadTeb32Page(proc, slot, user_stack, arr_va, page_image, pages, &teb_va))
        return false;

    // 32-bit TLS slot array: 4-byte pointers for active modules only.
    ZeroPage(page_image);
    auto write_arr_u32 = [&](u32 idx, u32 val)
    {
        for (u64 b = 0; b < 4; ++b)
            page_image[static_cast<u64>(idx) * 4 + b] = static_cast<u8>((val >> (b * 8)) & 0xFF);
    };
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (tls_modules[m].active != 0)
            write_arr_u32(m, static_cast<u32>(blk_va + static_cast<u64>(m) * kPerThreadModuleStride));
    }
    if (!ReplaceOwnedUserPageFromKernel(proc->as, arr_va, rw, page_image, sizeof(page_image), pages))
        return false;

    if (!SetupPerThreadTlsBlocks(proc, blk_va, tls_modules, mod_count, page_image, pages))
        return false;

    *out_teb_va = teb_va;

    if (!HasAnyTlsCallbacks(tls_modules, mod_count))
    {
        *out_entry_va = real_start_va;
        return true;
    }

    // 32-bit __stdcall DLL_THREAD_ATTACH trampoline: each callback takes
    // (hinstDLL, DLL_THREAD_ATTACH=2, Reserved=0) and cleans its 12 bytes,
    // leaving [esp+0]=exit_stub and [esp+4]=param intact for the real start.
    ZeroPage(page_image);
    u64 n = 0;
    bool emit_ok = true;
    auto emit = [&](u8 b)
    {
        if (n >= sizeof(page_image))
        {
            emit_ok = false;
            return;
        }
        page_image[n++] = b;
    };
    auto emit_u32 = [&](u32 v)
    {
        for (int i = 0; i < 4; ++i)
            emit(static_cast<u8>((v >> (i * 8)) & 0xFF));
    };
    auto emit_cb32 = [&](u32 hinst32, u32 cb32)
    {
        emit(0x6A);
        emit(0x00); // push 0 (Reserved)
        emit(0x6A);
        emit(static_cast<u8>(kDllThreadAttach)); // push 2 (DLL_THREAD_ATTACH)
        emit(0x68);
        emit_u32(hinst32); // push hinstDLL
        emit(0xB8);
        emit_u32(cb32); // mov eax, cb32
        emit(0xFF);
        emit(0xD0); // call eax
    };
    for (u32 m = 0; m < mod_count && m < core::Process::kTlsMaxModules; ++m)
    {
        if (tls_modules[m].active == 0)
            continue;
        const u64 hinst =
            (m == 0 && tls_modules[0].module_base == 0) ? proc->pe_image_base : tls_modules[m].module_base;
        for (u32 i = 0; i < tls_modules[m].cb_count && i < core::Process::kTlsMaxCallbacks; ++i)
            emit_cb32(static_cast<u32>(hinst), static_cast<u32>(tls_modules[m].callbacks[i]));
    }
    emit(0xB8);
    emit_u32(static_cast<u32>(real_start_va)); // mov eax, real_start_va
    emit(0xFF);
    emit(0xE0); // jmp eax

    if (!emit_ok ||
        !ReplaceOwnedUserPageFromKernel(proc->as, tr_va, mm::kPagePresent | mm::kPageUser, page_image, n, pages))
    {
        return false;
    }
    *out_entry_va = tr_va;
    return true;
}

} // namespace

void DoThreadCreate(arch::TrapFrame* frame, u64 requested_stack_bytes)
{
    using arch::SerialWrite;
    using arch::SerialWriteHex;
    using ::duetos::core::Process;

    // kCapSpawnThread is gated centrally by `SyscallGate`
    // (cap_table.def) — a process missing the cap never reaches
    // this handler.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const bool start_suspended = (requested_stack_bytes >> 31) == 1;
    if (start_suspended)
        requested_stack_bytes &= ~kThreadCreateSuspended;

    const bool is_pe32 = proc->user_is_pe32;
    const u64 start_va = frame->rdi;
    const u64 param = frame->rsi;

    // Basic input validation. start_va must be non-zero and wholly inside
    // the caller's valid user address range (< 2 GiB for PE32 compat).
    if (start_va == 0 || !mm::IsUserAddressRangeForMode(start_va, 1, is_pe32))
    {
        SerialWrite("[thread] create FAIL invalid rip pid=");
        SerialWriteHex(proc->pid);
        SerialWrite(" rip=");
        SerialWriteHex(start_va);
        SerialWrite("\n");
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Find and CLAIM a free thread-table slot. The scan + claim must
    // be a single process-wide critical section: KMalloc /
    // AllocateFrame / SchedCreateUser further down can sleep or
    // yield, and a concurrent SYS_THREAD_CREATE on another CPU must
    // not pick the same slot. Disabling local interrupts alone does
    // not serialize that peer.
    // The handle metadata (tid, user_stack_va, stack_slot_lo) gets filled in
    // further down once SchedCreateUser succeeds.
    u32 slot = Process::kWin32ThreadCap;
    u64 claim_generation = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        for (u32 i = 0; i < Process::kWin32ThreadCap; ++i)
        {
            if (!proc->win32_threads[i].in_use)
            {
                slot = i;
                proc->win32_threads[i].in_use = true;
                proc->win32_threads[i].creating = true;
                proc->win32_threads[i].handle_open = false;
                proc->win32_threads[i].exited = false;
                proc->win32_threads[i].exit_code = 0x103; // STILL_ACTIVE for this generation
                ++proc->win32_threads[i].generation;
                if (proc->win32_threads[i].generation == 0)
                    ++proc->win32_threads[i].generation;
                claim_generation = proc->win32_threads[i].generation;
                proc->win32_threads[i].tid = 0;
                proc->win32_threads[i].user_stack_va = 0;
                proc->win32_threads[i].stack_slot_lo = 0;
                break;
            }
        }
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    }
    if (slot == Process::kWin32ThreadCap)
    {
        SerialWrite("[thread] create out-of-handles pid=");
        SerialWriteHex(proc->pid);
        SerialWrite("\n");
        frame->rax = static_cast<u64>(-1);
        return;
    }
    auto release_claimed_slot = [&]()
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        auto& th = proc->win32_threads[slot];
        if (th.in_use && th.creating && th.generation == claim_generation)
        {
            th.in_use = false;
            th.creating = false;
            th.handle_open = false;
            th.exited = false;
            th.exit_code = 0x103;
            th.tid = 0;
            th.user_stack_va = 0;
            th.stack_slot_lo = 0;
        }
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    };

    // Claim a stack slot via UserStackArena under win32_thread_lock, then
    // drop the spinlock before acquiring AddressSpace's mutation mutex.
    // Exited threads may still have pending ReaperMain reservations in AS;
    // any probe collision aborts back to Reclaimable and skips past cand_lo.
    u64 stack_slot_lo = 0;
    core::UserStackRange user_stack{};
    mm::AddressSpaceReservationToken stack_reservation{};
    bool stack_reserved = false;
    u64 min_lo = 0;
    for (;;)
    {
        u64 cand_lo = 0;
        u64 cand_span_hi = 0;
        core::UserStackRange cand_stack{};
        bool has_cand = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
            if (proc->thread_stack_arena.base == 0 && proc->thread_stack_arena.limit == 0)
            {
                proc->thread_stack_arena.Init();
            }
            has_cand = proc->thread_stack_arena.BeginReclaimProbe(requested_stack_bytes, kThreadStackInitialCommitBytes,
                                                                  min_lo, &cand_lo, &cand_span_hi, &cand_stack);
            sync::SpinLockRelease(proc->win32_thread_lock, flags);
        }
        if (!has_cand)
        {
            break;
        }
        if (mm::AddressSpaceReserveUserRange(proc->as, cand_stack.guard_lo, cand_stack.top, &stack_reservation))
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
            const bool committed =
                proc->thread_stack_arena.FinishReclaimProbeSuccess(cand_lo, cand_stack.top, cand_span_hi);
            sync::SpinLockRelease(proc->win32_thread_lock, flags);
            KASSERT(committed, "win32/thread", "stack arena probe commit failed");
            stack_slot_lo = cand_lo;
            user_stack = cand_stack;
            stack_reserved = true;
            break;
        }
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
            (void)proc->thread_stack_arena.AbortReclaimProbe(cand_lo, cand_span_hi);
            sync::SpinLockRelease(proc->win32_thread_lock, flags);
        }
        min_lo = cand_lo + mm::kPageSize;
    }

    if (!stack_reserved)
    {
        u64 bump_lo = 0;
        core::UserStackRange bump_stack{};
        bool bumped = false;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
            if (proc->thread_stack_arena.base == 0 && proc->thread_stack_arena.limit == 0)
            {
                proc->thread_stack_arena.Init();
            }
            bumped = proc->thread_stack_arena.BumpAllocate(requested_stack_bytes, kThreadStackInitialCommitBytes,
                                                           &bump_lo, &bump_stack);
            sync::SpinLockRelease(proc->win32_thread_lock, flags);
        }
        if (bumped)
        {
            if (mm::AddressSpaceReserveUserRange(proc->as, bump_stack.guard_lo, bump_stack.top, &stack_reservation))
            {
                stack_slot_lo = bump_lo;
                user_stack = bump_stack;
                stack_reserved = true;
            }
            else
            {
                const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
                (void)proc->thread_stack_arena.ReleaseUnusedAllocated(bump_lo);
                sync::SpinLockRelease(proc->win32_thread_lock, flags);
            }
        }
    }

    if (!stack_reserved)
    {
        SerialWrite("[thread] create FAIL stack-arena reservation pid=");
        SerialWriteHex(proc->pid);
        SerialWrite("\n");
        release_claimed_slot();
        frame->rax = static_cast<u64>(-1);
        return;
    }
    auto unwind_stack = [&]()
    {
        {
            ScopedIrqEnableForUnmap irq_enable;
            core::UserStackReleaseOwnedMappings(proc->as, user_stack, stack_reservation);
        }
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        (void)proc->thread_stack_arena.ReleaseUnusedAllocated(stack_slot_lo);
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    };

    // Commit only the bounded initial top pages as RW + user + NX;
    // page faults grow the current Task's descriptor downward.
    const u64 stack_pages = (user_stack.top - user_stack.commit_lo) / mm::kPageSize;
    for (u64 p = 0; p < stack_pages; ++p)
    {
        const mm::PhysAddr frame_phys = AllocateInitializedFrame(nullptr, 0);
        if (frame_phys == mm::kNullFrame)
        {
            SerialWrite("[thread] create FAIL stack frame alloc pid=");
            SerialWriteHex(proc->pid);
            SerialWrite(" idx=");
            SerialWriteHex(p);
            SerialWrite("/");
            SerialWriteHex(stack_pages);
            SerialWrite("\n");
            unwind_stack();
            // Release the slot we claimed above; no task ever attaches.
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 page_va = user_stack.commit_lo + p * mm::kPageSize;
        if (!mm::AddressSpaceMapReservedUserPage(proc->as, stack_reservation, page_va, frame_phys,
                                                 mm::kPagePresent | mm::kPageUser | mm::kPageWritable |
                                                     mm::kPageNoExecute))
        {
            mm::FreeFrame(frame_phys);
            unwind_stack();
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }
    const u64 stack_top = user_stack.top;
    ThreadSetupPages pages{};
    u64 user_rsp = 0;
    if (is_pe32)
    {
        // Compat-mode PE32 thread: map a 1-page RX 32-bit exit stub for this
        // slot and plant the i386 __stdcall entry frame [esp+0]=exit_stub,
        // [esp+4]=param with esp % 16 == 12 (16-byte aligned arg slot).
        u64 exit_stub_va = 0;
        if (!SetupPerThreadExitStub32(proc, slot, pages, &exit_stub_va))
        {
            SerialWrite("[thread] create FAIL pe32 exit stub pid=");
            SerialWriteHex(proc->pid);
            SerialWrite("\n");
            pages.Unmap(proc->as);
            unwind_stack();
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
        constexpr u64 kPe32StackReserve = 0x14;
        user_rsp = stack_top - kPe32StackReserve;
        const u32 init_frame32[2] = {static_cast<u32>(exit_stub_va), static_cast<u32>(param)};
        if (!mm::AddressSpaceWriteUserMemory(proc->as, user_rsp, init_frame32, sizeof(init_frame32)))
        {
            SerialWrite("[thread] create FAIL pe32 stack frame write pid=");
            SerialWriteHex(proc->pid);
            SerialWrite("\n");
            pages.Unmap(proc->as);
            unwind_stack();
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }
    else
    {
        // Microsoft x64 ABI at function entry:
        //   rsp % 16 == 8                — `call` pushed 8 bytes
        //   [rsp]                         — return address
        //   [rsp+8..rsp+0x28)             — 32-byte shadow space the
        //                                   callee may freely spill
        //                                   register args into
        // If we set rsp = stack_top - 8 the shadow space spans
        // [stack_top..stack_top+0x20) — entirely OUTSIDE the mapped
        // stack page. The very first prolog instruction that touches
        // a shadow slot (`mov [rsp+8], rcx`, etc.) takes a #PF and the
        // task is killed before it can run, leaving the matching
        // win32_threads slot's exit_code stuck at STILL_ACTIVE forever.
        //
        // Bias rsp down by 0x28 so the shadow space lands at
        // [stack_top-0x20..stack_top), well inside the mapped page.
        // 0x28 mod 16 == 8, so the 16n+8 alignment requirement still
        // holds. The matching trampoline VA is planted at the new
        // [rsp] location (page offset 0x1000-0x28 = 0xfd8) instead of
        // the old page-end - 8 slot.
        constexpr u64 kShadowReserve = 0x28;
        user_rsp = stack_top - kShadowReserve;

        const u64 thread_exit_va = ::duetos::win32::kWin32ThreadExitTrampVa;
        if (!mm::AddressSpaceWriteUserMemory(proc->as, user_rsp, &thread_exit_va, sizeof(thread_exit_va)))
        {
            SerialWrite("[thread] create FAIL stack return-address write pid=");
            SerialWriteHex(proc->pid);
            SerialWrite("\n");
            unwind_stack();
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }

    // Build the kernel-heap ThreadDesc that Ring3ThreadEntry
    // will consume. Heap-allocated so the ring-0 stack frame
    // for this syscall can be freed before the new Task runs.
    auto* desc = static_cast<ThreadDesc*>(mm::KMalloc(sizeof(ThreadDesc)));
    if (desc == nullptr)
    {
        SerialWrite("[thread] create FAIL heap alloc for ThreadDesc\n");
        pages.Unmap(proc->as);
        unwind_stack();
        release_claimed_slot();
        frame->rax = static_cast<u64>(-1);
        return;
    }
    desc->start_va = start_va;
    desc->param = param;
    desc->user_rsp = user_rsp;
    desc->user_gs_base = 0;
    desc->is_pe32 = is_pe32;
    if (is_pe32)
    {
        if (!SetupPerThreadTls32(proc, slot, user_stack, start_va, pages, &desc->user_gs_base, &desc->start_va))
        {
            SerialWrite("[thread] create FAIL private PE32 TEB/TLS setup\n");
            pages.Unmap(proc->as);
            mm::KFree(desc);
            unwind_stack();
            release_claimed_slot();
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }
    // PE32 needs no gate: PeSetupRuntimeDllTls never installs a runtime
    // static-TLS slot in a PE32 process, so its layout never changes.
    else if ((proc->user_gs_base != 0 || LoadTlsPresent(proc)) &&
             !SetupPerThreadTlsCommitted(proc, slot, claim_generation, user_stack, start_va, pages, &desc->user_gs_base,
                                         &desc->start_va))
    {
        SerialWrite("[thread] create FAIL private TEB/TLS setup\n");
        pages.Unmap(proc->as);
        mm::KFree(desc);
        unwind_stack();
        release_claimed_slot();
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // The per-thread TEB becomes the Task's user GS override. A value at or
    // above the user ceiling would defeat the CPL0 swapgs gate, and the
    // setter refuses it (arch/x86_64/user_gs_base.h). Check here, before any
    // Task or process reference exists, so a refusal unwinds like every other
    // create failure instead of leaving a published, half-configured thread.
    if (desc->user_gs_base != 0 && !arch::UserGsBaseAllowed(desc->user_gs_base))
    {
        SerialWrite("[thread] create FAIL per-thread GS base above the user ceiling\n");
        pages.Unmap(proc->as);
        mm::KFree(desc);
        unwind_stack();
        release_claimed_slot();
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Retain the process so the new Task can share it. The
    // scheduler Task will release on death via the reaper — same
    // contract as SchedCreateUser's documented caller discipline.
    core::ProcessRetain(proc);

    // Name: short thread label. Pin to the process's pid + slot
    // for debugging; a real Win32 caller would pass a name via
    // SetThreadDescription, which is a future syscall.
    char thread_name[32] = {};
    // Open-coded "thread-<pid>-<slot>" — avoid dragging a
    // full sprintf in just for this.
    u32 nlen = 0;
    const char* prefix = "thread-";
    for (u32 i = 0; prefix[i] != '\0' && nlen < sizeof(thread_name) - 1; ++i, ++nlen)
        thread_name[nlen] = prefix[i];
    // lowercase hex digits for pid + slot, 2 hex each — the
    // debugger + logs only need to disambiguate small counts.
    auto hexd = [&](u8 v)
    {
        const char table[] = "0123456789abcdef";
        if (nlen < sizeof(thread_name) - 1)
            thread_name[nlen++] = table[(v >> 4) & 0xF];
        if (nlen < sizeof(thread_name) - 1)
            thread_name[nlen++] = table[v & 0xF];
    };
    hexd(static_cast<u8>(proc->pid & 0xFF));
    if (nlen < sizeof(thread_name) - 1)
        thread_name[nlen++] = '-';
    hexd(static_cast<u8>(slot));
    thread_name[nlen] = '\0';

    ThreadPrepareContext prepare_context{
        proc,          slot, claim_generation, user_stack,     stack_reservation, desc->user_gs_base,
        stack_slot_lo, 0,    is_pe32,          start_suspended};
    const sched::TaskCreateResult result = sched::SchedCreateUserPrepared(&Ring3ThreadEntry, desc, thread_name, proc,
                                                                          &PrepareWin32ThreadTask, &prepare_context);
    if (!result.created)
    {
        SerialWrite("[thread] create FAIL SchedCreateUser\n");
        // GAP: a TLS block the loader backfilled into this committed but
        // never-started slot is not in `pages`; it stays mapped until the
        // slot is reused (ReplaceOwnedUserPageFromKernel) or the process
        // exits. Revisit if per-slot TLS region teardown gets a helper.
        pages.Unmap(proc->as);
        unwind_stack();
        mm::KFree(desc);
        // ProcessRetain was consumed by SchedCreateUser's
        // gate-denial branch (ProcessRelease there) on nullptr
        // return. No manual release here — see sched.cpp.
        release_claimed_slot();
        frame->rax = static_cast<u64>(-1);
        return;
    }
    KASSERT(result.tid == prepare_context.tid, "win32/thread", "Task receipt disagrees with prepared handle TID");

    const u64 handle = Process::kWin32ThreadBase + slot;
    SerialWrite("[thread] create ok pid=");
    SerialWriteHex(proc->pid);
    SerialWrite(" slot=");
    SerialWriteHex(slot);
    SerialWrite(" handle=");
    SerialWriteHex(handle);
    SerialWrite(" start=");
    SerialWriteHex(start_va);
    SerialWrite(" stack=[");
    SerialWriteHex(user_stack.reserve_lo);
    SerialWrite("..");
    SerialWriteHex(user_stack.top);
    SerialWrite(") guard=");
    SerialWriteHex(user_stack.guard_lo);
    SerialWrite("\n");
    custom::OnHandleAlloc(proc, handle, static_cast<u32>(core::SYS_THREAD_CREATE), frame->rip);
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        auto& th = proc->win32_threads[slot];
        KASSERT(th.in_use && th.creating && th.generation == claim_generation && th.tid == prepare_context.tid &&
                    th.tid != 0,
                "win32/thread", "published task lost reserved handle slot");
        th.handle_open = true;
        th.creating = false;
        frame->rax = handle;
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    }
}

namespace
{

constexpr u64 kThreadWaitObject0 = 0;
constexpr u64 kThreadWaitTimeout = 0x102;
constexpr u64 kThreadWaitInfiniteMs = 0xFFFFFFFFULL;
constexpr u64 kThreadWaitMsPerTick = 10;

struct ThreadWaitSnapshot
{
    bool exited;
    u64 generation;
    u64 tid;
    u64 event_sequence;
};

bool SnapshotThreadWait(core::Process* process, u64 slot, u64 expected_generation, u64 expected_tid,
                        ThreadWaitSnapshot* snapshot)
{
    KASSERT(process != nullptr && snapshot != nullptr && slot < core::Process::kWin32ThreadCap, "win32/thread",
            "invalid thread wait snapshot request");

    bool valid = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->win32_thread_lock);
    const auto& row = process->win32_threads[slot];
    if (row.in_use && row.handle_open && !row.creating && row.generation != 0 && row.tid != 0 &&
        (expected_generation == 0 || (row.generation == expected_generation && row.tid == expected_tid)))
    {
        snapshot->exited = row.exited;
        snapshot->generation = row.generation;
        snapshot->tid = row.tid;
        snapshot->event_sequence = __atomic_load_n(&row.event_sequence, __ATOMIC_ACQUIRE);
        valid = true;
    }
    sync::SpinLockRelease(process->win32_thread_lock, flags);
    return valid;
}

u64 ThreadWaitDeadlineFromNow(u64 now, u64 ticks)
{
    return ticks > (~u64{0} - now) ? ~u64{0} : now + ticks;
}

bool ThreadWaitDeadlineReached(u64 now, u64 deadline)
{
    return static_cast<i64>(now - deadline) >= 0;
}

} // namespace

void DoThreadWait(arch::TrapFrame* frame)
{
    core::Process* process = core::CurrentProcess();
    const u64 handle = frame->rdi;
    if (process == nullptr || handle < core::Process::kWin32ThreadBase ||
        handle >= core::Process::kWin32ThreadBase + core::Process::kWin32ThreadCap)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u64 slot = util::MaskedIndex(handle - core::Process::kWin32ThreadBase, core::Process::kWin32ThreadCap);
    const u64 timeout_ms = frame->rsi & 0xFFFFFFFFULL;
    const bool infinite = timeout_ms == kThreadWaitInfiniteMs;
    const u64 timeout_ticks = infinite ? 0 : (timeout_ms + (kThreadWaitMsPerTick - 1)) / kThreadWaitMsPerTick;
    const u64 deadline = infinite ? 0 : ThreadWaitDeadlineFromNow(sched::SchedNowTicks(), timeout_ticks);
    u64 expected_generation = 0;
    u64 expected_tid = 0;

    for (;;)
    {
        ThreadWaitSnapshot snapshot{};
        if (!SnapshotThreadWait(process, slot, expected_generation, expected_tid, &snapshot))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (expected_generation == 0)
        {
            expected_generation = snapshot.generation;
            expected_tid = snapshot.tid;
        }
        if (snapshot.exited)
        {
            frame->rax = kThreadWaitObject0;
            return;
        }

        u64 remaining_ticks = 0;
        if (!infinite)
        {
            const u64 now = sched::SchedNowTicks();
            if (ThreadWaitDeadlineReached(now, deadline))
            {
                frame->rax = kThreadWaitTimeout;
                return;
            }
            remaining_ticks = deadline - now;
        }

        sched::WaitQueueBlockResult block_result;
        auto* waiters = &process->win32_threads[slot].waiters;
        const auto* sequence = &process->win32_threads[slot].event_sequence;
        if (snapshot.event_sequence == ~u64{0})
        {
            // A stable sequence never wraps onto an old observation. Once it
            // saturates, bounded cancellable waits guarantee a rescan even if
            // an exit wake races just before enqueue.
            const u64 fallback_ticks = infinite || remaining_ticks > 1 ? 1 : remaining_ticks;
            block_result = sched::WaitQueueBlockTimeoutCancellable(waiters, fallback_ticks);
        }
        else if (infinite)
        {
            block_result =
                sched::WaitQueueBlockIfSequenceUnchangedCancellable(waiters, sequence, snapshot.event_sequence);
        }
        else
        {
            block_result = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                waiters, sequence, snapshot.event_sequence, remaining_ticks);
        }

        if (block_result == sched::WaitQueueBlockResult::Cancelled)
        {
            // Internal unwind sentinel only. The syscall dispatcher's outer
            // cancellation guard exits the task before ring 3 observes it.
            frame->rax = static_cast<u64>(-1);
            return;
        }
        // Woken, SequenceChanged, and TimedOut all rescan exact generation,
        // TID, and terminal state before selecting the public wait result.
    }
}

} // namespace duetos::subsystems::win32
