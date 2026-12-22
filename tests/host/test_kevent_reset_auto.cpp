// test_kevent_reset_auto.cpp — w3a-h10 / B28: Win32 ResetEvent clears an
// auto-reset event too.
//
// KEventReset used to clear `signaled` only for manual-reset events, so
// SetEvent(auto); ResetEvent(auto); WaitForSingleObject(auto, 0) returned
// WAIT_OBJECT_0 instead of WAIT_TIMEOUT. The test links the shipping
// kernel/ipc/kevent.cpp against single-threaded shims for the scheduler,
// kheap and KObject layers and drives only the un-contended fast paths, so
// no shim ever has to block.

#include "host_test_helper.h"

#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"

#include <cstdlib>

namespace
{
int g_mutex_depth = 0;
} // namespace

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "Panic: %s: %s\n", subsystem, message);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "Panic: %s: %s (%llx)\n", subsystem, message, static_cast<unsigned long long>(value));
    std::abort();
}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex*)
{
    ++g_mutex_depth;
}
void MutexUnlock(Mutex*)
{
    --g_mutex_depth;
}
void CondvarSignal(Condvar*) {}
u64 CondvarBroadcast(Condvar*)
{
    return 0;
}
WaitQueueBlockResult CondvarWaitCancellable(Condvar*, Mutex*)
{
    // Single-threaded: a blocking wait would never be woken.
    core::Panic("test", "CondvarWaitCancellable reached in a fast-path test");
}
WaitQueueBlockResult CondvarWaitTimeoutCancellable(Condvar*, Mutex*, u64)
{
    return WaitQueueBlockResult::TimedOut;
}
u64 SchedNowTicks()
{
    return 1000;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    core::Panic("test", "WaitQueueWakeAll reached without a multi-object waiter");
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::ipc
{
void KObjectInit(KObject* obj, KObjectType type, KObjectDestroyFn destroy)
{
    obj->type = type;
    obj->refcount = 1;
    obj->handle_count = 0;
    obj->destroy = destroy;
}
bool KObjectAcquire(KObject* obj)
{
    if (obj->refcount == 0)
        return false;
    ++obj->refcount;
    return true;
}
void KObjectRelease(KObject* obj)
{
    if (--obj->refcount == 0 && obj->destroy != nullptr)
        obj->destroy(obj);
}
// KEventSelfTest (same TU) references the handle-table API; this test never
// calls the self-test, so reaching any of these is a test bug.
u64 TypeAllowedRights(KObjectType)
{
    core::Panic("test", "TypeAllowedRights unexpected");
}
::duetos::core::Result<Handle> HandleTableInsert(HandleTable&, KObject*, u64)
{
    core::Panic("test", "HandleTableInsert unexpected");
}
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    core::Panic("test", "HandleTableLookupRef unexpected");
}
::duetos::core::Result<void> HandleTableRemove(HandleTable&, Handle)
{
    core::Panic("test", "HandleTableRemove unexpected");
}
u32 HandleTableLiveCount(HandleTable&)
{
    core::Panic("test", "HandleTableLiveCount unexpected");
}
} // namespace duetos::ipc

namespace
{
using namespace duetos::ipc;

KEvent* MakeEvent(bool manual_reset, bool signaled)
{
    auto r = KEventCreate(manual_reset, signaled);
    if (!r.has_value())
    {
        std::fprintf(stderr, "KEventCreate failed\n");
        std::abort();
    }
    return r.value();
}

void TestAutoResetEventResetClears()
{
    KEvent* e = MakeEvent(/*manual_reset=*/false, /*signaled=*/true);
    KEventReset(e);
    EXPECT_FALSE(e->signaled);
    // WaitForSingleObject(h, 0) after ResetEvent must report WAIT_TIMEOUT.
    EXPECT_TRUE(KEventWaitTimed(e, 0) == KEventWaitResult::TimedOut);

    // Set after Reset re-arms the event for exactly one waiter.
    KEventSet(e);
    EXPECT_TRUE(KEventWaitTimed(e, 0) == KEventWaitResult::Signaled);
    EXPECT_TRUE(KEventWaitTimed(e, 0) == KEventWaitResult::TimedOut);

    // Reset of an already-clear auto event stays clear.
    KEventReset(e);
    EXPECT_FALSE(e->signaled);
    KObjectRelease(&e->base);
}

void TestManualResetEventStillResets()
{
    KEvent* e = MakeEvent(/*manual_reset=*/true, /*signaled=*/true);
    EXPECT_TRUE(KEventWaitTimed(e, 0) == KEventWaitResult::Signaled);
    EXPECT_TRUE(e->signaled); // manual events stay signaled across waits
    KEventReset(e);
    EXPECT_FALSE(e->signaled);
    EXPECT_TRUE(KEventWaitTimed(e, 0) == KEventWaitResult::TimedOut);
    KObjectRelease(&e->base);
}
} // namespace

int main()
{
    TestAutoResetEventResetClears();
    TestManualResetEventStillResets();
    EXPECT_TRUE(g_mutex_depth == 0);
    return duetos_host_test::finish_main("kevent_reset_auto");
}
