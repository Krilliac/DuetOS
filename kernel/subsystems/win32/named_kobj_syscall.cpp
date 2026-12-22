/*
 * SYS_NAMED_KOBJ_OPEN_OR_CREATE — kernel-resident named-object
 * dispatcher. Backs Win32 Create{Mutex,Event,Semaphore} when a
 * name is provided and Open{Mutex,Event,Semaphore} on the
 * open-only path. See named_kobj_syscall.h + the syscall.h
 * ABI block for the contract.
 */

#include "subsystems/win32/named_kobj_syscall.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/kobject.h"
#include "ipc/ksemaphore.h"
#include "ipc/named_kobjects.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kBadHandle = static_cast<u64>(-1);
constexpr u64 kNamedKObjReportExisting = 0x100; // flag in rdi
constexpr u64 kNamedKObjExisted = 0x80000000;   // flag in the returned handle

u64 HandleBaseFor(::duetos::ipc::KObjectType type)
{
    switch (type)
    {
    case ::duetos::ipc::KObjectType::Mutex:
        return ::duetos::core::Process::kWin32MutexBase;
    case ::duetos::ipc::KObjectType::Event:
        return ::duetos::core::Process::kWin32EventBase;
    case ::duetos::ipc::KObjectType::Semaphore:
        return ::duetos::core::Process::kWin32SemaphoreBase;
    default:
        return 0; // unreachable for caller-validated types
    }
}

bool EncodePublicHandle(::duetos::ipc::KObjectType type, ::duetos::ipc::Handle handle, u64* out)
{
    return ::duetos::ipc::HandleEncodeTagged(handle, static_cast<u32>(HandleBaseFor(type)), out);
}

// Allocate a fresh kobject of the requested type using the
// type-specific Create function. `init_state_or_owner` carries
// the per-type init bits — see syscall.h for the encoding.
::duetos::ipc::KObject* CreateKObjectByType(::duetos::ipc::KObjectType type, u64 init_state_or_owner)
{
    using namespace ::duetos::ipc;
    switch (type)
    {
    case KObjectType::Mutex:
    {
        auto r = KMutexCreate();
        if (!r.has_value())
            return nullptr;
        KMutex* m = r.value();
        // Initial-owner semantics: rdi == 1 means caller owns the
        // new mutex with recursion = 1.
        if (init_state_or_owner != 0)
            KMutexAcquire(m);
        return &m->base;
    }
    case KObjectType::Event:
    {
        const bool manual_reset = (init_state_or_owner & 0x1) != 0;
        const bool initial_state = (init_state_or_owner & 0x2) != 0;
        auto r = KEventCreate(manual_reset, initial_state);
        if (!r.has_value())
            return nullptr;
        KEvent* e = r.value();
        return &e->base;
    }
    case KObjectType::Semaphore:
    {
        const u32 initial = static_cast<u32>(init_state_or_owner & 0xFFFFFFFFu);
        const u32 maximum = static_cast<u32>(init_state_or_owner >> 32);
        auto r = KSemaphoreCreate(initial, maximum);
        if (!r.has_value())
            return nullptr;
        KSemaphore* s = r.value();
        return &s->base;
    }
    default:
        return nullptr;
    }
}

// Give back what a failed or superseded create owns: the initial mutex
// ownership, the handle count (which also ends the name if it was the last
// one) and the reference.
void ReleaseFreshAfterFailure(::duetos::ipc::KObjectType type, ::duetos::ipc::KObject* object, u64 init_state_or_owner)
{
    using namespace ::duetos::ipc;
    if (type == KObjectType::Mutex && init_state_or_owner != 0)
        KMutexRelease(reinterpret_cast<KMutex*>(object));
    KObjectDropHandle(object);
    KObjectRelease(object);
}

} // namespace

void DoNamedKObjOpenOrCreate(arch::TrapFrame* frame)
{
    using namespace ::duetos::ipc;

    ::duetos::core::Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kBadHandle;
        return;
    }

    // Validate type. Type 3 is the split-count semaphore encoding for
    // callers whose r10 cannot carry a 64-bit value (PE32 `int $0x80`
    // zero-extends every argument register): r10 = initial count, r9 =
    // maximum count. It normalises to type 2's packed init word below.
    KObjectType type;
    // Callers that ask with this flag learn from bit 31 of the handle that the
    // object was already there; public handles never use that bit.
    const bool report_existing = (frame->rdi & kNamedKObjReportExisting) != 0;
    const u64 kind = frame->rdi & ~kNamedKObjReportExisting;
    u64 split_sem_init = 0;
    bool split_sem = false;
    if (kind == 3)
    {
        const u64 initial = frame->r10;
        const u64 maximum = frame->r9;
        if (initial > 0xFFFFFFFFu || maximum > 0xFFFFFFFFu || maximum == 0 || initial > maximum)
        {
            frame->rax = kBadHandle;
            return;
        }
        split_sem_init = initial | (maximum << 32);
        split_sem = true;
    }
    switch (split_sem ? 2 : kind)
    {
    case 0:
        type = KObjectType::Mutex;
        break;
    case 1:
        type = KObjectType::Event;
        break;
    case 2:
        type = KObjectType::Semaphore;
        break;
    default:
        frame->rax = kBadHandle;
        return;
    }

    // Copy the name into a kernel-side buffer. The user-supplied
    // length cap is bounded by the table's max name length so a
    // malicious caller can't drag the kernel into reading past
    // the user's buffer.
    char name[kNamedKObjectMaxNameLen] = {};
    const u64 user_len_cap = frame->rdx;
    const u64 cap =
        (user_len_cap == 0 || user_len_cap >= kNamedKObjectMaxNameLen) ? kNamedKObjectMaxNameLen : user_len_cap;
    const auto name_copy = ::duetos::mm::CopyUserCString(name, cap, reinterpret_cast<const void*>(frame->rsi));
    if (!name_copy.ok())
    {
        frame->rax = kBadHandle;
        return;
    }
    if (name[0] == '\0')
    {
        frame->rax = kBadHandle;
        return;
    }

    const u64 init_state_or_owner = split_sem ? split_sem_init : frame->r10;
    const bool open_only = (frame->r8 != 0);

    // Enforce capability and namespace-scope isolation before touching
    // the shared named-kobject table:
    //   - Unprefixed and Local\ names live inside the caller's spawn-tree
    //     ResourceDomain (with process_identity fallback).
    //   - Global\ names require kCapDebug so sandboxed / zero-cap processes
    //     cannot hijack or exhaust cross-domain global names.
    //   - CreateMutex(..., bInitialOwner != 0) requires kCapSpawnThread
    //     (matching HandleRightsForProcess's kHandleRightSignal gate).
    const ::duetos::core::CapSet caps = ::duetos::core::ProcessCapsSnapshot(proc);
    const bool has_global_cap = ::duetos::core::CapSetHas(caps, ::duetos::core::kCapDebug);
    const bool has_signal_cap = ::duetos::core::CapSetHas(caps, ::duetos::core::kCapSpawnThread);
    const NamedKObjectScope caller_scope =
        ::duetos::core::ResourceDomainKeyIsValid(proc->resource_domain)
            ? MakeDomainNamedScope(proc->resource_domain.slot, proc->resource_domain.generation)
            : MakeProcessFallbackNamedScope(proc->process_identity);
    const NamedKObjectAuthDecision auth =
        ParseAndAuthorizeNamedKObject(name, caller_scope, type == KObjectType::Mutex, open_only,
                                      init_state_or_owner != 0, has_global_cap, has_signal_cap);
    if (auth.status == NamedKObjectAuthStatus::DeniedGlobalCap)
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::kCapDebug);
        frame->rax = kBadHandle;
        return;
    }
    if (auth.status == NamedKObjectAuthStatus::DeniedInitialOwnerCap)
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::kCapSpawnThread);
        frame->rax = kBadHandle;
        return;
    }
    if (auth.status != NamedKObjectAuthStatus::Allowed)
    {
        frame->rax = kBadHandle;
        return;
    }

    // `object` always carries a reference and a handle count that belong to
    // this call, so its name cannot end before the handle is in the table.
    KObject* object = NamedKObjectFind(auth.effective_scope, type, auth.canonical_name);
    bool created = false;
    if (object == nullptr)
    {
        if (open_only)
        {
            frame->rax = kBadHandle;
            return;
        }
        KObject* fresh = CreateKObjectByType(type, init_state_or_owner);
        if (fresh == nullptr)
        {
            frame->rax = kBadHandle;
            return;
        }
        KObjectAcquireHandle(fresh);
        // A concurrent creator may have taken the name first; then Register
        // hands out that object. nullptr: no room for another name.
        object = NamedKObjectRegister(auth.effective_scope, type, auth.canonical_name, fresh);
        created = object == fresh;
        if (!created)
            ReleaseFreshAfterFailure(type, fresh, init_state_or_owner);
        if (object == nullptr)
        {
            KLOG_DEBUG_S("win32/named-kobj", "name refused: quota or table full", "name", auth.canonical_name);
            frame->rax = kBadHandle;
            return;
        }
    }

    // Insert adopts the reference and the handle count on success. Initial
    // ownership belongs to a newly created mutex only.
    auto insert_r = HandleTableInsertHeld(proc->kobj_handles, object, HandleRightsForProcess(type, caps));
    if (!insert_r.has_value())
    {
        ReleaseFreshAfterFailure(type, object, created ? init_state_or_owner : 0);
        frame->rax = kBadHandle;
        return;
    }
    u64 public_handle = 0;
    if (!EncodePublicHandle(type, insert_r.value(), &public_handle))
    {
        if (created && type == KObjectType::Mutex && init_state_or_owner != 0)
            KMutexRelease(reinterpret_cast<KMutex*>(object));
        (void)HandleTableRemove(proc->kobj_handles, insert_r.value());
        frame->rax = kBadHandle;
        return;
    }
    frame->rax = public_handle | (report_existing && !created ? kNamedKObjExisted : 0);
}

} // namespace duetos::subsystems::win32
