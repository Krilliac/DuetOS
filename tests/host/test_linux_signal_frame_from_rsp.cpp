// Host test for signal frames that do not return in order. The whole
// subsystems/linux/signal_deliver.cpp is included and runs on a model user
// stack, so the frame it writes is the frame rt_sigreturn reads back.
//
// Reproduced faults: the kernel kept the addresses of live frames in eight
// rows per process. A handler left by siglongjmp never gave its row back, so
// the ninth signal was never delivered; a fork inside a handler gave the child
// no rows, so the child was killed when its handler returned.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "subsystems/linux/signal_deliver.cpp"
#include "subsystems/linux/syscall_internal.h"

#include <array>
#include <cstring>
#include <map>
#include <memory>

namespace
{
using namespace duetos;
namespace li = subsystems::linux::internal;

constexpr u64 kStackBase = 0x7FFE00000000;
constexpr u64 kStackBytes = 256 * 1024;
constexpr u64 kHandler = 0x401000;
constexpr u64 kRestorer = 0x402000;
constexpr u32 kUsr1 = 10;

std::map<const core::Process*, std::array<u8, kStackBytes>> g_memory;
core::Process* g_proc = nullptr;
u64 g_tid = 500;
u64 g_blocked = 0;
u64 g_pending = 0;
bool g_sibling_first = false;   // another thread takes the signal just before the next claim
bool g_receive_timeout = false; // the socket of the call has SO_RCVTIMEO
u32 g_forced = 0;               // signals the kernel raised by itself

// The wait and timer half of the file is linked but not under test.
[[noreturn]] void NotModelled(const char* name)
{
    std::fprintf(stderr, "not modelled: %s\n", name);
    std::abort();
}

u8* UserAt(u64 va, u64 len)
{
    if (va < kStackBase || len > kStackBytes || va - kStackBase > kStackBytes - len)
        return nullptr;
    return g_memory[g_proc].data() + (va - kStackBase);
}
} // namespace

namespace duetos::mm
{
bool CopyToUser(void* dst, const void* src, u64 len)
{
    u8* p = UserAt(reinterpret_cast<u64>(dst), len);
    if (p != nullptr)
        std::memcpy(p, src, len);
    return p != nullptr;
}
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    const u8* p = UserAt(reinterpret_cast<u64>(src), len);
    if (p != nullptr)
        std::memcpy(dst, p, len);
    return p != nullptr;
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
bool FpuHasXsave()
{
    return false;
}
u64 FpuXFeatureMask()
{
    return 0;
}
u32 FpuSaveAreaSize()
{
    return 512;
}
} // namespace duetos::arch

extern "C" void FpuSaveXState(void* area, duetos::u64)
{
    std::memset(area, 0, 512);
    const duetos::u32 mxcsr = 0x1F80, mxcsr_mask = 0xFFFF;
    std::memcpy(static_cast<duetos::u8*>(area) + 24, &mxcsr, 4);
    std::memcpy(static_cast<duetos::u8*>(area) + 28, &mxcsr_mask, 4);
}
extern "C" void FpuRestoreXState(const void*, duetos::u64) {}

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return {};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
u64 CurrentTaskId()
{
    return g_tid;
}
u64 SchedLinuxSigBlocked(const Task*)
{
    return g_blocked;
}
void SchedLinuxSigBlockedStore(Task*, u64 mask)
{
    g_blocked = mask;
}
u64 SchedLinuxSigSavedBlocked(const Task*)
{
    return 0;
}
void SchedLinuxSigSavedBlockedStore(Task*, u64) {}
bool SchedLinuxSigSavedActive(const Task*)
{
    return false;
}
void SchedLinuxSigSavedActiveStore(Task*, bool) {}
u64 SchedKillByProcess(core::Process*, u32)
{
    NotModelled(__func__);
}
u32 SchedCurrentTaskTakeUserWork()
{
    NotModelled(__func__);
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    NotModelled(__func__);
}
} // namespace duetos::sched

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_proc;
}
u64 ProcessLinuxThreadSignalPendingSnapshot(const Process*, u64)
{
    return 0;
}
u64 ProcessLinuxSignalPendingSnapshot(const Process*)
{
    return g_pending;
}
bool ProcessLinuxSignalClaimPending(Process*, u32 sig)
{
    const u64 bit = ProcessLinuxSignalBit(sig);
    if (g_sibling_first)
    {
        g_sibling_first = false;
        g_pending &= ~bit;
    }
    const bool had = (g_pending & bit) != 0;
    g_pending &= ~bit;
    return had;
}
bool ProcessLinuxSignalTakeInfo(Process*, u32, LinuxSigInfo*, bool*)
{
    return false;
}
bool ProcessLinuxThreadSignalClaim(Process*, u64, u32, LinuxSigInfo*, bool*)
{
    return false;
}
void ProcessLinuxSignalUnclaim(Process*, u64, u32 sig, const LinuxSigInfo*)
{
    g_pending |= ProcessLinuxSignalBit(sig);
}
void ProcessLinuxSignalRestorePending(Process*, u64) {}
void ProcessLinuxSignalNotifyWaiters(Process*) {}
void ProcessLinuxSignalWaitRegister(Process*, Process::LinuxSignalWait*)
{
    NotModelled(__func__);
}
void ProcessLinuxSignalWaitUnregister(Process*, Process::LinuxSignalWait*)
{
    NotModelled(__func__);
}
u64 ProcessLinuxSignalEventSequenceSnapshot(const Process*)
{
    NotModelled(__func__);
}
i64 ProcessLinuxSignalSend(Process*, const LinuxSigInfo&, u64, bool, bool*, bool*)
{
    NotModelled(__func__);
}
bool ProcessLinuxPublishGroupExit(Process*, bool, u8, u32)
{
    NotModelled(__func__);
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
i64 LinuxSignalDeliverInfo(core::Process*, const core::LinuxSigInfo&, u64, bool, bool*)
{
    ++g_forced;
    return 0;
}
bool LinuxSignalIsFatalDefault(u32)
{
    return true;
}
void LinuxPollEventWake() {}
void LinuxAlarmCheckAndRaise(core::Process*) {}
u64 LinuxWaitClampTicks(const core::Process*, u64, u64)
{
    NotModelled(__func__);
}
bool LinuxRealTimerDue(const core::Process*)
{
    NotModelled(__func__);
}
u32 LinuxTimerSignalDequeued(core::Process*, i32)
{
    NotModelled(__func__);
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::subsystems::linux::internal
{
namespace
{
enum : u64
{
    kSysRead = 0,
    kSysReadv = 19,
    kSysAccept = 43,
    kSysRecvfrom = 45,
    kSysRecvmsg = 47,
    kSysWait4 = 61,
    kSysSemop = 65,
    kSysMsgsnd = 69,
    kSysMsgrcv = 70,
    kSysFutex = 202,
    kSysSemtimedop = 220,
    kSysMqTimedsend = 242,
    kSysMqTimedreceive = 243,
    kSysWaitid = 247,
    kSysAccept4 = 288,
};
bool SocketFdHasReceiveTimeout(core::Process*, u64)
{
    return g_receive_timeout;
}
#include "lsf_restart_rule.inc"
// The end of LinuxSyscallDispatch, from the result to the signal delivery.
void FinishSyscall(arch::TrapFrame* frame, u64 nr, i64 rv)
{
    const core::Process* proc = g_proc;
    frame->rax = static_cast<u64>(rv);
#include "lsf_finish_syscall.inc"
}
} // namespace
} // namespace duetos::subsystems::linux::internal

namespace
{
std::unique_ptr<core::Process> NewProcess(u64 pid)
{
    auto p = std::make_unique<core::Process>();
    p->pid = pid;
    p->abi_flavor = core::kAbiLinux;
    p->linux_sigactions[kUsr1].handler_va = kHandler;
    p->linux_sigactions[kUsr1].restorer_va = kRestorer;
    p->linux_sigactions[kUsr1].flags = 0x04000000; // SA_RESTORER
    return p;
}

arch::TrapFrame Interrupted(u64 rsp, u64 rip)
{
    arch::TrapFrame f{};
    f.cs = 0x2B;
    f.ss = 0x23;
    f.rip = rip;
    f.rsp = rsp;
    f.rbx = 0xB0B;
    f.rflags = 0x202;
    return f;
}

// One signal, delivered into the handler. The caller's mask is what
// siglongjmp or sigreturn left.
bool Deliver(arch::TrapFrame& f)
{
    g_pending |= core::ProcessLinuxSignalBit(kUsr1);
    const bool delivered = li::LinuxSignalCheckAndDeliver(&f);
    EXPECT_EQ(delivered, f.rip == kHandler);
    return delivered;
}

// The handler's `ret` pops the restorer address, then the restorer enters the
// kernel with rsp just above that slot.
bool Return(arch::TrapFrame& f)
{
    f.rsp += 8;
    f.rip = kRestorer;
    f.rbx = 0;
    return li::LinuxSignalRestoreFrame(&f);
}

void HandlersLeftByLongjmp()
{
    auto p = NewProcess(1);
    g_proc = p.get();
    for (u32 round = 0; round < 10; ++round)
    {
        g_blocked = 0; // sigsetjmp saved the mask, siglongjmp puts it back
        arch::TrapFrame f = Interrupted(kStackBase + kStackBytes - 4096, 0x400500 + round);
        EXPECT_TRUE(Deliver(f));
    }
    // The last handler returns normally, to its own interruption point.
    g_blocked = 0;
    arch::TrapFrame f = Interrupted(kStackBase + kStackBytes - 4096, 0x400777);
    EXPECT_TRUE(Deliver(f));
    EXPECT_TRUE(Return(f));
    EXPECT_EQ(f.rip, u64{0x400777});
    EXPECT_EQ(f.rsp, kStackBase + kStackBytes - 4096);
    EXPECT_EQ(f.rbx, u64{0xB0B});
    EXPECT_EQ(g_blocked, u64{0});
}

void ForkInsideAHandler()
{
    auto parent = NewProcess(2);
    g_proc = parent.get();
    g_blocked = 0;
    g_pending = 0;
    arch::TrapFrame f = Interrupted(kStackBase + 65536, 0x400600);
    EXPECT_TRUE(Deliver(f));

    auto child = NewProcess(3);
    g_memory[child.get()] = g_memory[parent.get()];
    arch::TrapFrame child_frame = f;
    g_proc = child.get();
    g_tid = 501;
    EXPECT_TRUE(Return(child_frame));
    EXPECT_EQ(child_frame.rip, u64{0x400600});

    g_proc = parent.get();
    g_tid = 500;
    EXPECT_TRUE(Return(f));
    EXPECT_EQ(f.rip, u64{0x400600});
}

void NestedHandlersReturnInOrder()
{
    auto p = NewProcess(4);
    p->linux_sigactions[kUsr1].flags |= 0x40000000; // SA_NODEFER
    g_proc = p.get();
    g_blocked = 0;
    g_pending = 0;
    arch::TrapFrame f = Interrupted(kStackBase + 65536, 0x400700);
    EXPECT_TRUE(Deliver(f));
    arch::TrapFrame inner = f;
    inner.rip = 0x401010; // inside the outer handler
    EXPECT_TRUE(Deliver(inner));
    EXPECT_TRUE(Return(inner));
    EXPECT_EQ(inner.rip, u64{0x401010});
    EXPECT_TRUE(Return(f));
    EXPECT_EQ(f.rip, u64{0x400700});
}

enum class After
{
    Failed,         // -EINTR, no handler
    Restarts,       // the call runs again, no handler
    HandlerFails,   // the handler runs, then the call returns -EINTR
    HandlerRestarts // the handler runs, then the call runs again
};

// What the program sees when call `nr` was ended by a signal.
After EndOfCall(u64 nr, u64 r10 = 0, u64 rsi = 0)
{
    constexpr u64 kAfterCall = 0x400A02;
    arch::TrapFrame f = Interrupted(kStackBase + 65536, kAfterCall);
    f.r10 = r10;
    f.rsi = rsi;
    g_blocked = 0;
    li::FinishSyscall(&f, nr, -4);
    const bool handler = f.rip == kHandler;
    if (handler)
        EXPECT_TRUE(Return(f));
    const bool again = f.rip == kAfterCall - 2 && f.rax == nr;
    if (!again)
    {
        EXPECT_EQ(f.rip, kAfterCall);
        EXPECT_EQ(f.rax, static_cast<u64>(-4));
    }
    return handler ? (again ? After::HandlerRestarts : After::HandlerFails) : (again ? After::Restarts : After::Failed);
}

// A signal for the process ends the waits of two threads; one runs the handler.
// The other call goes on, whatever the handler's flags.
void OneSignalForTwoWaiters()
{
    auto p = NewProcess(7);
    g_proc = p.get();
    const u64 pending = core::ProcessLinuxSignalBit(kUsr1);
    const u64 restartable[] = {li::kSysRead,   li::kSysReadv,       li::kSysRecvfrom,       li::kSysRecvmsg,
                               li::kSysAccept, li::kSysAccept4,     li::kSysWait4,          li::kSysWaitid,
                               li::kSysFutex,  li::kSysMqTimedsend, li::kSysMqTimedreceive, li::kSysSemop,
                               li::kSysMsgsnd, li::kSysMsgrcv};
    for (const bool sa_restart : {false, true})
    {
        if (sa_restart)
            p->linux_sigactions[kUsr1].flags |= 0x10000000;
        for (const u64 nr : restartable)
        {
            const bool after_handler =
                sa_restart && nr != li::kSysSemop && nr != li::kSysMsgsnd && nr != li::kSysMsgrcv;
            const u64 other = nr == li::kSysWait4 ? li::kSysFutex : li::kSysWait4;
            g_pending = pending;
            EXPECT_TRUE(EndOfCall(nr) == (after_handler ? After::HandlerRestarts : After::HandlerFails));
            EXPECT_TRUE(EndOfCall(other) == After::Restarts); // the signal is gone
            EXPECT_EQ(g_pending, u64{0});

            g_pending = pending;
            EXPECT_TRUE(EndOfCall(other) == (sa_restart ? After::HandlerRestarts : After::HandlerFails));
            EXPECT_TRUE(EndOfCall(nr) == After::Restarts);

            // The other thread claims it when this one has already seen it.
            g_pending = pending;
            g_sibling_first = true;
            EXPECT_TRUE(EndOfCall(nr) == After::Restarts);
            EXPECT_FALSE(g_sibling_first);
        }
        // poll, pause, semtimedop, and a futex wait or receive with a relative timeout.
        for (const u64 nr : {u64{7}, u64{34}, u64{li::kSysSemtimedop}})
        {
            EXPECT_TRUE(EndOfCall(nr) == After::Failed);
            g_pending = pending;
            EXPECT_TRUE(EndOfCall(nr) == After::HandlerFails);
        }
        EXPECT_TRUE(EndOfCall(li::kSysFutex, 0x1000) == After::Failed);
        // FUTEX_WAIT_BITSET, plain and private: its timeout is a point in time.
        for (const u64 op : {u64{9}, u64{9 | 128 | 256}})
        {
            EXPECT_TRUE(EndOfCall(li::kSysFutex, 0x1000, op) == After::Restarts);
            g_pending = pending;
            EXPECT_TRUE(EndOfCall(li::kSysFutex, 0x1000, op) == After::HandlerFails);
        }
        g_receive_timeout = true;
        EXPECT_TRUE(EndOfCall(li::kSysRecvfrom) == After::Failed);
        EXPECT_TRUE(EndOfCall(li::kSysAccept) == After::Failed);
        EXPECT_TRUE(EndOfCall(li::kSysWait4) == After::Restarts); // its first argument is no socket
        g_receive_timeout = false;
    }
    // A frame that cannot be written: the signal stays due and the call fails,
    // instead of running into the same signal for ever.
    g_pending = pending;
    arch::TrapFrame f = Interrupted(0x1000, 0x400A02);
    li::FinishSyscall(&f, li::kSysWait4, -4);
    EXPECT_EQ(f.rip, u64{0x400A02});
    EXPECT_EQ(f.rax, static_cast<u64>(-4));
    EXPECT_EQ(g_pending, pending);
    // Any other result is never restarted.
    g_pending = 0;
    f = Interrupted(kStackBase + 65536, 0x400A02);
    li::FinishSyscall(&f, li::kSysWait4, 42);
    EXPECT_EQ(f.rip, u64{0x400A02});
    EXPECT_EQ(f.rax, u64{42});
}

// rt_sigreturn without a frame under rsp restores nothing.
void ForgedReturns()
{
    auto p = NewProcess(5);
    g_proc = p.get();
    g_blocked = 0;
    g_pending = 0;
    arch::TrapFrame good = Interrupted(kStackBase + 65536, 0x400800);
    EXPECT_TRUE(Deliver(good));
    const u64 frame_va = good.rsp + 8;
    const u64 bad_rsp[] = {frame_va + 8,        frame_va - 8,
                           frame_va + 1,        u64{0x00007FFFFFFFFFF0},
                           u64{0x800000000000}, u64{0xFFFF800000000000},
                           ~u64{0} - 15,        0};
    for (const u64 rsp : bad_rsp)
    {
        arch::TrapFrame f = Interrupted(rsp, 0x400900);
        EXPECT_FALSE(li::LinuxSignalRestoreFrame(&f));
        EXPECT_EQ(f.rip, u64{0x400900});
        EXPECT_EQ(f.rsp, rsp);
    }

    // Aligned and mapped, but the magic is gone.
    u64 magic = 0;
    EXPECT_TRUE(mm::CopyFromUser(&magic, reinterpret_cast<void*>(frame_va), 8));
    const u64 wrong = magic ^ 1;
    EXPECT_TRUE(mm::CopyToUser(reinterpret_cast<void*>(frame_va), &wrong, 8));
    arch::TrapFrame f = good;
    EXPECT_FALSE(Return(f));
    EXPECT_EQ(f.rip, kRestorer);

    // A frame edited to return into the kernel half stays refused.
    EXPECT_TRUE(mm::CopyToUser(reinterpret_cast<void*>(frame_va), &magic, 8));
    li::LinuxSignalFrame stage{};
    EXPECT_TRUE(mm::CopyFromUser(&stage, reinterpret_cast<void*>(frame_va), sizeof(stage)));
    stage.saved_rip = 0xFFFFFFFF80000000ULL;
    EXPECT_TRUE(mm::CopyToUser(reinterpret_cast<void*>(frame_va), &stage, sizeof(stage)));
    f = good;
    EXPECT_FALSE(Return(f));
    EXPECT_EQ(f.rip, kRestorer);
}
} // namespace

int main()
{
    HandlersLeftByLongjmp();
    ForkInsideAHandler();
    NestedHandlersReturnInOrder();
    OneSignalForTwoWaiters();
    ForgedReturns();
    return ::duetos_host_test::finish_main("linux_signal_frame_from_rsp");
}
