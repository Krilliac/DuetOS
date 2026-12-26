#pragma once
// Rig for host tests of kernel/subsystems/linux/syscall_socket.cpp: the whole
// production TU is included, so its file-local handlers are callable, and it
// runs on the real net/socket.cpp, ipc/pipe_pool.cpp and ipc/kfile.cpp. The
// refcount core (ipc/kobject.cpp) and the descriptor receipts (export, acquire,
// release; proc/process.cpp) are the real functions, extracted verbatim; only the fd table that
// hands them out is a 16-row model. User pointers are plain host pointers.
//
// Include exactly once, from the test's own .cpp.

#include "subsystems/linux/syscall_socket.cpp"

#include "core/panic.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "net/tcp.h"
#include "subsystems/linux/devpts_linux.h"

#include "util/saturating.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <thread>

namespace linux_socket_rig
{
using namespace duetos;

inline core::Process g_proc;
inline u32 g_ofd_refs[65]; // 1-based model of the 64-row OFD pool

struct FdRow
{
    ipc::KObject* object;
    u16 ofd;
    u32 status_flags;
    u32 sock;
};
inline FdRow g_fds[16];

inline u16 OfdAlloc()
{
    for (u16 i = 1; i <= 64; ++i)
    {
        if (g_ofd_refs[i] == 0)
        {
            g_ofd_refs[i] = 1;
            return i;
        }
    }
    return 0;
}

inline u32 OfdsInUse()
{
    u32 n = 0;
    for (u32 i = 1; i <= 64; ++i)
        n += g_ofd_refs[i] != 0 ? 1 : 0;
    return n;
}

inline u32 g_ofd_status[65];
inline std::atomic<bool> g_signal_pending; // a caught signal waits for the calling thread
inline std::atomic<bool> g_killed;         // the calling thread is being killed: its waits are cancelled
inline std::atomic<bool> g_wake_only;      // a timed wait ends only by its event; one that never comes fails after 2 s
inline std::atomic<u32> g_parked;          // timed waits running now
inline std::atomic<u64> g_refcount_reads;  // KObjectRefcount calls: the search for unreachable queues makes them
inline void (*g_on_poll_wake)() = nullptr; // runs once at the next poll wake, that is after the payload of a send
} // namespace linux_socket_rig

namespace duetos::subsystems::linux
{
bool LinuxDevPtsIsFd(const core::Process::LinuxFd&)
{
    return false;
}
void LinuxDevPtsOnFdClose(const core::Process::LinuxFd&) {}
} // namespace duetos::subsystems::linux

namespace duetos::core
{
inline void DebugPanicOrWarn(const char* where, const char* what)
{
    std::fprintf(stderr, "%s: %s\n", where, what);
    std::abort();
}
} // namespace duetos::core

namespace duetos::ipc
{
namespace
{
sync::SpinLock g_kobject_lock{};
}
#include "lsr_kobject_acquire.inc"
#include "lsr_kobject_init.inc"
#define KObjectRefcount KObjectRefcountUncounted
#include "lsr_kobject_refcount.inc"
#undef KObjectRefcount
u32 KObjectRefcount(const KObject* obj)
{
    ++linux_socket_rig::g_refcount_reads;
    return KObjectRefcountUncounted(obj);
}
#include "lsr_kobject_release.inc"

// Only kfile.cpp's boot self-test calls these; no test here runs it.
u64 TypeAllowedRights(KObjectType)
{
    std::abort();
}
core::Result<Handle> HandleTableInsert(HandleTable&, KObject*, u64)
{
    std::abort();
}
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    std::abort();
}
core::Result<void> HandleTableRemove(HandleTable&, Handle)
{
    std::abort();
}
u32 HandleTableLiveCount(HandleTable&)
{
    std::abort();
}
} // namespace duetos::ipc

namespace duetos::core
{
Process* CurrentProcess()
{
    return &linux_socket_rig::g_proc;
}
void ProcessRelease(Process*) {}
void ProcessRetain(Process*) {}

namespace
{
constexpr u32 kLinuxFdHardCap = 16;
void LinuxFdClearSnapshot(Process::LinuxFd* snapshot)
{
    std::memset(static_cast<void*>(snapshot), 0, sizeof(*snapshot));
    snapshot->kf_handle = ::duetos::ipc::kHandleInvalid;
}
void LinuxFdReleaseOfd(u16 ofd, const Process::LinuxFd* = nullptr, const Process* = nullptr)
{
    if (ofd != 0)
        --linux_socket_rig::g_ofd_refs[ofd];
}
#include "lsr_consume_transfer.inc"
} // namespace

bool LinuxFdAcquire(Process*, u32 fd, u8 expected_state, LinuxFdAcquired* acquired)
{
    if (fd >= 16 || linux_socket_rig::g_fds[fd].object == nullptr || (expected_state != 0 && expected_state != 6))
        return false;
    linux_socket_rig::FdRow& row = linux_socket_rig::g_fds[fd];
    *acquired = {};
    LinuxFdClearSnapshot(&acquired->snapshot);
    if (!ipc::KObjectAcquire(row.object))
        return false;
    ++linux_socket_rig::g_ofd_refs[row.ofd];
    acquired->snapshot.state = 6;
    acquired->snapshot.generation = 1;
    acquired->snapshot.first_cluster = row.sock;
    acquired->snapshot.ofd = row.ofd;
    acquired->kfile_ref = row.object;
    acquired->owns_ofd_ref = true;
    return true;
}

#include "lsr_acquired_release.inc"
#include "lsr_detached_release.inc"
#include "lsr_export.inc"
#include "lsr_transfer_release.inc"

bool LinuxFdPrepare(LinuxFdPrepared* prepared, const Process::LinuxFd& payload, ipc::KObject* kfile, u32 status_flags)
{
    const u16 ofd = linux_socket_rig::OfdAlloc();
    if (ofd == 0)
        return false;
    linux_socket_rig::g_ofd_status[ofd] = status_flags;
    prepared->snapshot = payload;
    prepared->snapshot.ofd = ofd;
    prepared->kfile_ref = kfile;
    prepared->owns_ofd_ref = true;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared* prepared)
{
    ipc::KObjectRelease(prepared->kfile_ref);
    LinuxFdReleaseOfd(prepared->snapshot.ofd);
    *prepared = {};
}
i32 LinuxFdBindLowest(Process* p, u32 lo, LinuxFdPrepared* prepared, bool, LinuxFdAcquired* acquired_out)
{
    for (u32 fd = lo; fd < 16; ++fd)
    {
        linux_socket_rig::FdRow& row = linux_socket_rig::g_fds[fd];
        if (row.object != nullptr)
            continue;
        row.object = prepared->kfile_ref;
        row.ofd = prepared->snapshot.ofd;
        row.sock = prepared->snapshot.first_cluster;
        *prepared = {};
        if (acquired_out != nullptr)
            (void)LinuxFdAcquire(p, fd, 6, acquired_out);
        return static_cast<i32>(fd);
    }
    return -1;
}
bool LinuxFdBindPairLowest(Process* p, u32 lo, LinuxFdPrepared* first, LinuxFdPrepared* second, u32* first_fd,
                           u32* second_fd, LinuxFdAcquired* first_acquired, LinuxFdAcquired* second_acquired)
{
    u32 free_rows = 0;
    for (u32 fd = lo; fd < 16; ++fd)
        free_rows += linux_socket_rig::g_fds[fd].object == nullptr ? 1 : 0;
    if (free_rows < 2)
        return false;
    *first_fd = static_cast<u32>(LinuxFdBindLowest(p, lo, first, false, first_acquired));
    *second_fd = static_cast<u32>(LinuxFdBindLowest(p, lo, second, false, second_acquired));
    return true;
}
i32 LinuxFdImportLowest(Process*, u32 lo, LinuxFdTransfer* transfer, bool)
{
    for (u32 fd = lo; fd < 16; ++fd)
    {
        linux_socket_rig::FdRow& row = linux_socket_rig::g_fds[fd];
        if (row.object != nullptr)
            continue;
        row.object = transfer->kfile_ref;
        row.ofd = transfer->snapshot.ofd;
        row.sock = transfer->snapshot.first_cluster;
        LinuxFdConsumeTransfer(transfer);
        return static_cast<i32>(fd);
    }
    return -1;
}
bool LinuxFdUnbindAcquired(Process*, u32, const LinuxFdAcquired*, LinuxFdDetached*)
{
    return false;
}
bool LinuxFdSetCloexecAcquired(Process*, u32, const LinuxFdAcquired*, bool)
{
    return true;
}
bool LinuxFdIoGuardEnter(const LinuxFdAcquired* acquired, LinuxFdIoGuard* guard)
{
    guard->ofd = acquired->snapshot.ofd;
    guard->held = true;
    return true;
}
void LinuxFdIoGuardExit(LinuxFdIoGuard* guard)
{
    *guard = {};
}
bool LinuxFdIoGuardGetStatusFlags(const LinuxFdIoGuard* guard, u32* flags_out)
{
    *flags_out = linux_socket_rig::g_ofd_status[guard->ofd];
    return true;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
inline sched::WaitQueue g_poll_wq;
inline u64 g_poll_sequence = 0;
void LinuxPollEventWake()
{
    __atomic_fetch_add(&g_poll_sequence, 1, __ATOMIC_RELEASE);
    if (auto* hook = linux_socket_rig::g_on_poll_wake; hook != nullptr)
    {
        linux_socket_rig::g_on_poll_wake = nullptr;
        hook();
    }
}
u64 LinuxPollEventSequenceSnapshot()
{
    return __atomic_load_n(&g_poll_sequence, __ATOMIC_ACQUIRE);
}
const u64* LinuxPollEventSequenceAddress()
{
    return &g_poll_sequence;
}
sched::WaitQueue* LinuxPollEventWq()
{
    return &g_poll_wq;
}
u64 LinuxWaitClampTicks(const core::Process*, u64 deadline_tick, u64 max_step)
{
    const u64 now = sched::SchedNowTicks();
    if (now >= deadline_tick)
        return 0;
    return deadline_tick - now < max_step ? deadline_tick - now : max_step;
}
bool LinuxWaitInterrupted(::duetos::core::Process*)
{
    return linux_socket_rig::g_signal_pending;
}
void PosixMqClearNotifyForFd(u64, u32, u32) {}
} // namespace duetos::subsystems::linux::internal

namespace duetos::sched
{
// One tick of the model lasts a millisecond.
u64 SchedNowTicks()
{
    return static_cast<u64>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64 ticks)
{
    if (linux_socket_rig::g_killed)
        return WaitQueueBlockResult::Cancelled;
    const bool wake_only = linux_socket_rig::g_wake_only;
    const u64 end = SchedNowTicks() + (wake_only ? 2000 : ticks);
    auto result = WaitQueueBlockResult::TimedOut;
    ++linux_socket_rig::g_parked;
    while (SchedNowTicks() < end)
    {
        if (__atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed)
        {
            result = WaitQueueBlockResult::SequenceChanged;
            break;
        }
        std::this_thread::yield();
    }
    --linux_socket_rig::g_parked;
    if (wake_only && result == WaitQueueBlockResult::TimedOut)
    {
        std::fprintf(stderr, "a parked receive was not woken by its event\n");
        std::abort();
    }
    return result;
}
} // namespace duetos::sched

namespace duetos::mm
{
bool CopyFromUser(void* dst, const void* src, u64 len)
{
    if (src == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
bool CopyToUser(void* dst, const void* src, u64 len)
{
    if (dst == nullptr)
        return false;
    std::memcpy(dst, src, len);
    return true;
}
} // namespace duetos::mm

namespace linux_socket_rig
{
namespace li = ::duetos::subsystems::linux::internal;

inline void Close(i32 fd)
{
    FdRow& row = g_fds[fd];
    core::LinuxFdDetached detached{};
    detached.source_fd = static_cast<u32>(fd);
    detached.owner_pid = g_proc.pid;
    detached.snapshot.state = 6;
    detached.snapshot.first_cluster = row.sock;
    detached.snapshot.ofd = row.ofd;
    detached.snapshot.kf_handle = ipc::kHandleInvalid;
    detached.kfile_ref = row.object;
    detached.owns_ofd_ref = true;
    row = {};
    core::LinuxFdDetachedRelease(&detached);
}

inline bool Pair(u16 type, i32 (&sv)[2])
{
    return li::DoSocketpair(1, type, 0, reinterpret_cast<u64>(sv)) == 0;
}

struct ScmMsg
{
    li::LinuxMsghdr mh;
    li::LinuxIovec iov;
    char byte;
    alignas(8) u8 control[32];
};

// sendmsg() of one byte plus `count` descriptors.
inline i64 SendFds(i32 via, const i32* fds, u32 count)
{
    ScmMsg m{};
    m.byte = 'x';
    m.iov = {reinterpret_cast<u64>(&m.byte), 1};
    m.mh.msg_iov = reinterpret_cast<u64>(&m.iov);
    m.mh.msg_iovlen = 1;
    li::LinuxCmsghdr ch{sizeof(li::LinuxCmsghdr) + count * sizeof(i32), 1, 1};
    std::memcpy(m.control, &ch, sizeof(ch));
    std::memcpy(m.control + sizeof(ch), fds, count * sizeof(i32));
    m.mh.msg_control = reinterpret_cast<u64>(m.control);
    m.mh.msg_controllen = ch.cmsg_len;
    return li::DoSendmsg(static_cast<u64>(via), reinterpret_cast<u64>(&m), 0x40 /*MSG_DONTWAIT*/);
}

// recvmsg() of one byte and up to four descriptors; returns how many arrived.
inline i32 RecvFds(i32 from, i32 (&out)[4])
{
    ScmMsg m{};
    m.iov = {reinterpret_cast<u64>(&m.byte), 1};
    m.mh.msg_iov = reinterpret_cast<u64>(&m.iov);
    m.mh.msg_iovlen = 1;
    m.mh.msg_control = reinterpret_cast<u64>(m.control);
    m.mh.msg_controllen = sizeof(m.control);
    const i64 rc = li::DoRecvmsg(static_cast<u64>(from), reinterpret_cast<u64>(&m), 0x40 /*MSG_DONTWAIT*/);
    if (rc < 0)
        return static_cast<i32>(rc);
    li::LinuxCmsghdr ch{};
    std::memcpy(&ch, m.control, sizeof(ch));
    if (m.mh.msg_controllen < sizeof(ch) || ch.cmsg_len < sizeof(ch))
        return 0;
    const u32 n = static_cast<u32>((ch.cmsg_len - sizeof(ch)) / sizeof(i32));
    std::memcpy(out, m.control + sizeof(ch), n * sizeof(i32));
    return static_cast<i32>(n);
}

inline u32 LiveSockets()
{
    u32 n = 0;
    for (u32 i = 0; i < net::kSocketPoolCap; ++i)
        n += net::SocketAlive(i) ? 1 : 0;
    return n;
}
} // namespace linux_socket_rig
