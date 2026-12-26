/*
 * Linux BSD socket family.
 *
 * Single LinuxFd state value lands here (state 6 = socket → first_cluster =
 * socket pool index). Pool + dispatch live in net/socket.{h,cpp}; this TU
 * owns user-pointer marshaling (sockaddr_in, sockaddr_un, iovecs, msghdr,
 * SCM_RIGHTS cmsghdr), O_NONBLOCK / MSG_DONTWAIT, socket options, and
 * syscall-level error mapping.
 *
 * Supported:
 *   - AF_INET + SOCK_DGRAM (UDP + 127.x.x.x loopback short-circuit)
 *   - AF_INET + SOCK_STREAM (wire TCP + 127.x.x.x loopback short-circuit)
 *   - AF_INET6 + SOCK_DGRAM / SOCK_STREAM (dual-stack ::1 / ::ffff:a.b.c.d / wire UDP)
 *   - AF_UNIX + SOCK_STREAM / SOCK_DGRAM (bind/listen/accept/connect,
 *     socketpair, filesystem & abstract namespace paths, SCM_RIGHTS FD passing)
 */

#include "subsystems/linux/linux_exit_work.h"
#include "subsystems/linux/scm_rights_queue.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_socket.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "ipc/kfile.h"
#include "mm/paging.h"
#include "net/dgram_stage.h"
#include "net/socket.h"
#include "net/stack.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

// Defined in pidfd_splice.cpp.
u64 LinuxPollEventSequenceSnapshot();
const u64* LinuxPollEventSequenceAddress();
sched::WaitQueue* LinuxPollEventWq();

namespace
{

constexpr i64 kEAfNoSupport = -97;
constexpr i64 kEProtoNoSupport = -93;
constexpr i64 kEAddrInUse = -98;
constexpr i64 kENotConn = -107;
constexpr i64 kENetDown = -100;
constexpr i64 kETooManyRefs = -109;

constexpr u64 kSockNonBlock = 0x800;
constexpr u64 kSockCloExec = 0x80000;
constexpr u64 kSockTypeMask = 0xFFFFFFFFu & ~(kSockNonBlock | kSockCloExec);

constexpr u64 kMsgOob = 0x1;
constexpr u64 kMsgPeek = 0x2;
constexpr u64 kMsgCtrunc = 0x8;
constexpr u64 kMsgTrunc = 0x20;
constexpr u64 kMsgDontwait = 0x40;
constexpr u64 kMsgWaitall = 0x100;
constexpr u64 kMsgErrqueue = 0x2000;
constexpr u64 kMsgCmsgCloexec = 0x40000000;
// Linux's MAX_RW_COUNT: the most one receive call transfers.
constexpr u64 kRecvMaxBytes = 0x7FFFF000;

constexpr u16 kAfUnix = 1;
constexpr u16 kAfInet = 2;
constexpr u16 kAfInet6 = 10;

constexpr u64 kSolSocket = 1;
constexpr u64 kIpprotoTcp = 6;
constexpr u64 kIpprotoIpv6 = 41;
constexpr u64 kSoReuseAddr = 2;
constexpr u64 kSoType = 3;
constexpr u64 kSoError = 4;
constexpr u64 kSoSndbuf = 7;
constexpr u64 kSoRcvbuf = 8;
constexpr u64 kSoKeepAlive = 9;
constexpr u64 kSoRcvtimeo = 20;
constexpr u64 kTcpNodelay = 1;
constexpr u64 kIpv6V6Only = 26;

constexpr i32 kScmRights = 1;
constexpr u32 kScmMaxFdsPerMsg = 4;
// Linux's MAX_RECURSION_LEVEL: a socket with more levels of queued sockets
// below it cannot be sent.
constexpr u32 kScmMaxNesting = 4;

struct LinuxSockaddrIn
{
    u16 sin_family;
    u16 sin_port_be;
    u8 sin_addr[4];
    u8 sin_zero[8];
};

struct LinuxSockaddrIn6
{
    u16 sin6_family;
    u16 sin6_port_be;
    u32 sin6_flowinfo;
    u8 sin6_addr[16];
    u32 sin6_scope_id;
};
static_assert(sizeof(LinuxSockaddrIn6) == 28, "Linux sockaddr_in6 must be 28 bytes");

struct LinuxSockaddrUn
{
    u16 sun_family;
    char sun_path[108];
};

struct LinuxIovec
{
    u64 base;
    u64 len;
};

struct LinuxMsghdr
{
    u64 msg_name;
    u32 msg_namelen;
    u32 _pad;
    u64 msg_iov;
    u64 msg_iovlen;
    u64 msg_control;
    u64 msg_controllen;
    u32 msg_flags;
    u32 _pad2;
};

struct LinuxCmsghdr
{
    u64 cmsg_len;
    i32 cmsg_level;
    i32 cmsg_type;
};

// In-flight SCM_RIGHTS descriptors, keyed by target socket incarnation
// (slot + generation) so a transfer can never land in a closed target or in
// a recycled slot's new socket. See scm_rights_queue.h. Zero-initialized
// static storage (trivial type): no dynamic initializer.
struct ScmCarriedSocket
{
    static u32 SocketOf(const core::LinuxFdTransfer& t)
    {
        return t.snapshot.state == 6 && t.kfile_ref != nullptr ? t.snapshot.first_cluster : ~u32{0};
    }
};
using ScmRightsQueue =
    ScmRightsTable<core::LinuxFdTransfer, ::duetos::net::kSocketPoolCap, kScmMaxFdsPerMsg, ScmCarriedSocket>;
ScmRightsQueue g_scm_rights;
constinit sync::SpinLock g_scm_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

void EnsureSocketPollWakeRegistered()
{
    ::duetos::net::SocketRegisterPollWakeCallback(&LinuxPollEventWake);
}

// Socket releases in progress, one per task; guarded by g_scm_lock.
using ScmRelease = ScmReleaseScope<::duetos::net::kSocketPoolCap>;
ScmRelease* g_scm_releases = nullptr;

// g_scm_lock held. The KObject and socket pool locks taken inside are leaves:
// neither is ever held while entering this file.
u32 FindUnreachableScmQueueLocked()
{
    return g_scm_rights.FindUnreachable(
        [](const core::LinuxFdTransfer& t) { return ::duetos::ipc::KObjectRefcount(t.kfile_ref); },
        [](u32 idx, u64 generation) { return ::duetos::net::SocketRefIsLive({idx, generation}); },
        [](u32 idx) { return ::duetos::net::SocketPendingAcceptOf(idx); });
}

// Release the pool reference of every socket in this task's scope, then every
// queue nobody can reach any more, until there is nothing left. Releasing a
// transfer can destroy another socket's KFile; its SocketFdRelease finds the
// scope and only adds to it, so the stack depth does not depend on how the
// sockets were nested.
void RunScmReleases(u32 first_idx)
{
    ScmRelease scope{};
    scope.task = sched::CurrentTask();
    if (first_idx < ::duetos::net::kSocketPoolCap)
        scope.pending.Add(first_idx);
    {
        sync::SpinLockGuard guard(g_scm_lock);
        scope.Link(&g_scm_releases);
    }
    for (;;)
    {
        core::LinuxFdTransfer dropped[kScmMaxFdsPerMsg]{};
        u32 count = 0;
        u32 closing = ScmRightsQueue::kNoSlot;
        {
            sync::SpinLockGuard guard(g_scm_lock);
            closing = scope.pending.Pop();
            if (closing != ScmRightsQueue::kNoSlot)
            {
                // Marking the incarnation closed and draining it is one
                // transaction, so an EnqueueScmRights that resolved this
                // target before blocking in its send is refused afterwards.
                const ::duetos::net::SocketRef ref = ::duetos::net::SocketRefOf(closing);
                if (::duetos::net::SocketRefIsValid(ref))
                    count = g_scm_rights.Close(ref.idx, ref.generation, dropped);
            }
            else
            {
                const u32 unreachable = FindUnreachableScmQueueLocked();
                if (unreachable == ScmRightsQueue::kNoSlot)
                {
                    scope.Unlink(&g_scm_releases);
                    return;
                }
                count = g_scm_rights.TakeAll(unreachable, dropped);
            }
        }
        for (u32 i = 0; i < count; ++i)
            core::LinuxFdTransferRelease(&dropped[i]);
        if (closing != ScmRightsQueue::kNoSlot)
            ::duetos::net::SocketRelease(closing);
    }
}

// Release what nobody can receive any more, if there is anything.
void CollectUnreachableScm()
{
    {
        sync::SpinLockGuard guard(g_scm_lock);
        if (ScmRelease::Find(g_scm_releases, sched::CurrentTask()) != nullptr ||
            FindUnreachableScmQueueLocked() == ScmRightsQueue::kNoSlot)
            return;
    }
    RunScmReleases(ScmRightsQueue::kNoSlot);
}

// Would sending these descriptors nest sockets too deeply?
bool ScmNestingTooDeep(const core::LinuxFdTransfer* transfers, u32 count)
{
    sync::SpinLockGuard guard(g_scm_lock);
    for (u32 i = 0; i < count; ++i)
    {
        if (g_scm_rights.NestedDeeperThan(ScmCarriedSocket::SocketOf(transfers[i]), kScmMaxNesting))
            return true;
    }
    return false;
}

// Queue `transfers` for the exact target incarnation `target` captured before
// the (possibly blocking) send. Returns false when the target closed or its
// slot was reused meanwhile; every transfer not queued is released.
bool EnqueueScmRights(::duetos::net::SocketRef target, core::LinuxFdTransfer* transfers, u32 count)
{
    if (transfers == nullptr || count == 0)
        return false;
    if (count > kScmMaxFdsPerMsg)
        count = kScmMaxFdsPerMsg;
    core::LinuxFdTransfer refused[ScmRightsQueue::kRefusedCap]{};
    u32 refused_count = 0;
    bool queued = false;
    bool sends_socket = false;
    for (u32 i = 0; i < count; ++i)
        sends_socket |= ScmCarriedSocket::SocketOf(transfers[i]) != ScmRightsQueue::kNoSlot;
    {
        sync::SpinLockGuard guard(g_scm_lock);
        const u32 before = g_scm_rights.QueuedFor(target.idx, target.generation);
        refused_count = ::duetos::net::SocketRefIsValid(target)
                            ? g_scm_rights.Enqueue(target.idx, target.generation, transfers, count, refused)
                            : 0;
        queued = g_scm_rights.QueuedFor(target.idx, target.generation) > before;
    }
    for (u32 i = 0; i < refused_count; ++i)
        core::LinuxFdTransferRelease(&refused[i]);
    if (!::duetos::net::SocketRefIsValid(target))
    {
        for (u32 i = 0; i < count; ++i)
            core::LinuxFdTransferRelease(&transfers[i]);
    }
    // The last descriptor of a socket sent here may have been closed after it
    // was exported and before it was queued. That close saw nothing in flight.
    if (queued && sends_socket)
        CollectUnreachableScm();
    return queued;
}

u32 DequeueScmRights(::duetos::net::SocketRef self, core::LinuxFdTransfer* out, u32 max_count)
{
    if (!::duetos::net::SocketRefIsValid(self) || out == nullptr || max_count == 0)
        return 0;
    core::LinuxFdTransfer stale[kScmMaxFdsPerMsg]{};
    u32 stale_count = 0;
    u32 n = 0;
    {
        sync::SpinLockGuard guard(g_scm_lock);
        n = g_scm_rights.Dequeue(self.idx, self.generation, out, max_count, stale, &stale_count);
    }
    for (u32 i = 0; i < stale_count; ++i)
        core::LinuxFdTransferRelease(&stale[i]);
    return n;
}

bool SnapshotSocketNonblocking(const core::LinuxFdAcquired& acquired)
{
    core::LinuxFdIoGuard guard{};
    if (!core::LinuxFdIoGuardEnter(&acquired, &guard))
        return false;
    u32 status_flags = 0;
    const bool valid = core::LinuxFdIoGuardGetStatusFlags(&guard, &status_flags);
    core::LinuxFdIoGuardExit(&guard);
    return valid && (status_flags & kSockNonBlock) != 0;
}

bool ReadSockaddrIn(u64 user_addr, u64 addrlen, ::duetos::net::Ipv4Address& out_ip, u16& out_port)
{
    if (addrlen < sizeof(LinuxSockaddrIn))
        return false;
    LinuxSockaddrIn sa;
    if (!mm::CopyFromUser(&sa, reinterpret_cast<const void*>(user_addr), sizeof(sa)))
        return false;
    if (sa.sin_family != kAfInet)
        return false;
    out_port = (u16(sa.sin_port_be & 0xFF) << 8) | u16(sa.sin_port_be >> 8);
    for (u32 i = 0; i < 4; ++i)
        out_ip.octets[i] = sa.sin_addr[i];
    return true;
}

bool WriteSockaddrIn(u64 user_addr, u64 user_addrlen_ptr, ::duetos::net::Ipv4Address ip, u16 port)
{
    if (user_addr == 0)
        return true;
    u32 cap = 0;
    if (!mm::CopyFromUser(&cap, reinterpret_cast<const void*>(user_addrlen_ptr), sizeof(cap)))
        return false;
    LinuxSockaddrIn sa = {};
    sa.sin_family = kAfInet;
    sa.sin_port_be = u16(((port & 0xFF) << 8) | (port >> 8));
    for (u32 i = 0; i < 4; ++i)
        sa.sin_addr[i] = ip.octets[i];
    const u32 to_write = (cap < sizeof(sa)) ? cap : sizeof(sa);
    if (to_write > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_addr), &sa, to_write))
        return false;
    const u32 truth = sizeof(sa);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_addrlen_ptr), &truth, sizeof(truth)))
        return false;
    return true;
}

bool ReadSockaddrIn6(u64 user_addr, u64 addrlen, ::duetos::net::Ipv6Address& out_ip6, u16& out_port)
{
    if (addrlen < sizeof(LinuxSockaddrIn6))
        return false;
    LinuxSockaddrIn6 sa{};
    if (!mm::CopyFromUser(&sa, reinterpret_cast<const void*>(user_addr), sizeof(sa)))
        return false;
    if (sa.sin6_family != kAfInet6)
        return false;
    out_port =
        static_cast<u16>((static_cast<u16>(sa.sin6_port_be & 0xFFu) << 8) | static_cast<u16>(sa.sin6_port_be >> 8));
    for (u32 i = 0; i < 16; ++i)
        out_ip6.octets[i] = sa.sin6_addr[i];
    return true;
}

bool WriteSockaddrIn6(u64 user_addr, u64 user_addrlen_ptr, const ::duetos::net::Ipv6Address& ip6, u16 port)
{
    if (user_addr == 0)
        return true;
    u32 cap = 0;
    if (!mm::CopyFromUser(&cap, reinterpret_cast<const void*>(user_addrlen_ptr), sizeof(cap)))
        return false;
    LinuxSockaddrIn6 sa{};
    sa.sin6_family = kAfInet6;
    sa.sin6_port_be = static_cast<u16>((static_cast<u16>(port & 0xFFu) << 8) | static_cast<u16>(port >> 8));
    for (u32 i = 0; i < 16; ++i)
        sa.sin6_addr[i] = ip6.octets[i];
    const u32 to_write = (cap < sizeof(sa)) ? cap : static_cast<u32>(sizeof(sa));
    if (to_write > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_addr), &sa, to_write))
        return false;
    const u32 truth = static_cast<u32>(sizeof(sa));
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_addrlen_ptr), &truth, sizeof(truth)))
        return false;
    return true;
}

bool ReadSockaddrUn(u64 user_addr, u64 addrlen, char* out_path, u32* out_len)
{
    if (user_addr == 0 || addrlen <= 2 || out_path == nullptr || out_len == nullptr)
        return false;
    LinuxSockaddrUn sa{};
    const u64 to_read = (addrlen < sizeof(sa)) ? addrlen : sizeof(sa);
    if (!mm::CopyFromUser(&sa, reinterpret_cast<const void*>(user_addr), to_read))
        return false;
    if (sa.sun_family != kAfUnix)
        return false;
    const u32 raw_path_bytes = static_cast<u32>(to_read - 2);
    if (raw_path_bytes == 0)
        return false;
    u32 len = 0;
    if (sa.sun_path[0] == '\0')
    {
        // Linux abstract namespace: leading NUL + exact byte length.
        len = raw_path_bytes;
        if (len > ::duetos::net::kSocketUnixPathCap)
            len = ::duetos::net::kSocketUnixPathCap;
        for (u32 i = 0; i < len; ++i)
            out_path[i] = sa.sun_path[i];
    }
    else
    {
        while (len < raw_path_bytes && len < ::duetos::net::kSocketUnixPathCap && sa.sun_path[len] != '\0')
        {
            out_path[len] = sa.sun_path[len];
            ++len;
        }
        if (len == 0)
            return false;
    }
    *out_len = len;
    return true;
}

bool WriteSockaddrUn(u64 user_addr, u64 user_addrlen_ptr, const char* path, u32 path_len)
{
    if (user_addr == 0)
        return true;
    u32 cap = 0;
    if (!mm::CopyFromUser(&cap, reinterpret_cast<const void*>(user_addrlen_ptr), sizeof(cap)))
        return false;
    LinuxSockaddrUn sa{};
    sa.sun_family = kAfUnix;
    u32 n = (path_len < sizeof(sa.sun_path)) ? path_len : static_cast<u32>(sizeof(sa.sun_path));
    for (u32 i = 0; i < n; ++i)
        sa.sun_path[i] = path[i];
    const u32 truth =
        (n == 0) ? 2u : (sa.sun_path[0] == '\0' ? (2u + n) : (2u + n + (n < sizeof(sa.sun_path) ? 1u : 0u)));
    const u32 to_write = (cap < truth) ? cap : truth;
    if (to_write > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_addr), &sa, to_write))
        return false;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_addrlen_ptr), &truth, sizeof(truth)))
        return false;
    return true;
}

// The socket layer says -110 when SO_SNDTIMEO runs out, which Winsock reports
// as WSAETIMEDOUT; for send(2) it is EAGAIN. A connection that died is -107
// there, so no other timeout is hidden. Receives time out in ReceiveOrSleep.
i64 SocketTimeoutToEagain(i64 result)
{
    return result == -110 ? kEAGAIN : result;
}

i64 BindSocket(::duetos::core::Process* p, u32 sock_idx, u64 socket_flags,
               ::duetos::core::LinuxFdAcquired* acquired_out = nullptr)
{
    if (p == nullptr)
        return kEPERM;
    auto kfile_result =
        ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Socket, sock_idx, &SocketFdRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        SocketFdRelease(sock_idx);
        return kENOMEM;
    }

    ::duetos::core::Process::LinuxFd payload{};
    payload.state = 6;
    payload.first_cluster = sock_idx;
    ::duetos::core::LinuxFdPrepared prepared{};
    constexpr u32 kOReadWrite = 2;
    const u32 status_flags = kOReadWrite | static_cast<u32>(socket_flags & kSockNonBlock);
    if (!::duetos::core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, status_flags))
    {
        ::duetos::ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = ::duetos::core::LinuxFdBindLowest(p, 3, &prepared, (socket_flags & kSockCloExec) != 0, acquired_out);
    if (fd < 0)
    {
        ::duetos::core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    return fd;
}

bool FdAcquireSocket(::duetos::core::Process* p, u64 fd, ::duetos::core::LinuxFdAcquired* acquired, u32& out_idx)
{
    if (p == nullptr || acquired == nullptr || fd >= 16)
        return false;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = ::duetos::util::MaskedIndex(fd, 16);
    if (!::duetos::core::LinuxFdAcquire(p, static_cast<u32>(fd), 6, acquired))
        return false;
    out_idx = acquired->snapshot.first_cluster;
    if (::duetos::net::SocketAlive(out_idx))
        return true;
    ::duetos::core::LinuxFdAcquiredRelease(acquired);
    return false;
}

} // namespace

i64 DoSocket(u64 domain, u64 type, u64 protocol)
{
    (void)protocol;
    EnsureSocketPollWakeRegistered();
    if (domain != kAfInet && domain != kAfInet6 && domain != kAfUnix)
        return kEAfNoSupport;
    const u64 base_type = type & kSockTypeMask;
    if (base_type != ::duetos::net::kSocketTypeStream && base_type != ::duetos::net::kSocketTypeDgram)
        return kEProtoNoSupport;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    const i32 sock = ::duetos::net::SocketAllocForOwner(static_cast<u16>(domain), static_cast<u16>(base_type), p->pid);
    if (sock < 0)
        return sock == ::duetos::net::kSocketAllocOwnerLimit ? kEMFILE : kENFILE;
    // No SocketSetOwner: the creation reference belongs to the KFile that
    // BindSocket wraps it in, and is released only when the last fd holder
    // (including a fork-inherited child's) closes it — never by a process
    // exit sweep keyed on the creating PID.
    const i64 fd = BindSocket(p, static_cast<u32>(sock), type);
    if (fd < 0)
        return fd;
    arch::SerialWrite("[linux/socket] fd=");
    arch::SerialWriteHex(static_cast<u64>(fd));
    arch::SerialWrite(" pool=");
    arch::SerialWriteHex(static_cast<u64>(sock));
    arch::SerialWrite(" domain=");
    arch::SerialWriteHex(domain);
    arch::SerialWrite(" type=");
    arch::SerialWriteHex(base_type);
    arch::SerialWrite("\n");
    return fd;
}

i64 DoBind(u64 fd, u64 user_addr, u64 addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    i64 result = kEINVAL;
    if (family == kAfUnix)
    {
        char upath[::duetos::net::kSocketUnixPathCap];
        u32 ulen = 0;
        if (ReadSockaddrUn(user_addr, addrlen, upath, &ulen))
            result = ::duetos::net::SocketBindUnix(idx, upath, ulen) ? 0 : kEAddrInUse;
    }
    else if (family == kAfInet6)
    {
        ::duetos::net::Ipv6Address ip6{};
        u16 port = 0;
        if (ReadSockaddrIn6(user_addr, addrlen, ip6, port))
            result = ::duetos::net::SocketBindV6(idx, ip6, port) ? 0 : kEAddrInUse;
    }
    else
    {
        ::duetos::net::Ipv4Address ip;
        u16 port;
        if (ReadSockaddrIn(user_addr, addrlen, ip, port))
            result = ::duetos::net::SocketBind(idx, ip, port) ? 0 : kEAddrInUse;
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

i64 DoListen(u64 fd, u64 backlog)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const i64 result = ::duetos::net::SocketListen(idx, static_cast<u32>(backlog)) ? 0 : kEINVAL;
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

// Run `try_receive` (a non-blocking receive or accept on socket `idx`) until it gives
// something other than -EAGAIN. A caught signal or a kill ends the wait with
// -EINTR, SO_RCVTIMEO with -EAGAIN. Sleeps on the poll queue, which socket
// activity and sent signals both wake. An arriving TCP segment does not wake
// that queue, so a socket on the wire sleeps on its connection instead and
// looks for signals every tick; a listener is not `may_be_on_wire`, its new
// connections do wake the queue. No lock or socket pin is held meanwhile, and
// the caller's descriptor reference keeps the socket.
template <typename TryReceive>
static i64 ReceiveOrSleep(core::Process* p, u32 idx, TryReceive try_receive, bool may_be_on_wire = true)
{
    constexpr u64 kFallbackTicks = 10; // as poll() does
    const u64 timeout = ::duetos::net::SocketGetRecvTimeout(idx);
    const u64 now = sched::SchedNowTicks();
    const u64 deadline = (timeout == 0 || timeout > ~u64{0} - now) ? ~u64{0} : now + timeout;
    while (true)
    {
        ::duetos::net::tcp::StreamWait wire{};
        const bool on_wire =
            may_be_on_wire && ::duetos::net::tcp::RecvWaitSnapshot(::duetos::net::SocketTcbOf(idx), &wire);
        const u64 observed = LinuxPollEventSequenceSnapshot();
        const i64 got = try_receive();
        if (got != kEAGAIN)
            return got;
        if (LinuxWaitInterrupted(p))
            return kEINTR;
        const u64 step = LinuxWaitClampTicks(p, deadline, on_wire ? 1 : kFallbackTicks);
        if (step == 0)
            return kEAGAIN;
        const auto woken = on_wire ? ::duetos::net::tcp::StreamWaitPark(wire, step)
                                   : sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                                         LinuxPollEventWq(), LinuxPollEventSequenceAddress(), observed, step);
        if (woken == sched::WaitQueueBlockResult::Cancelled)
            return kEINTR;
    }
}

i64 DoAccept(u64 fd, u64 user_addr, u64 user_addrlen)
{
    return DoAccept4(fd, user_addr, user_addrlen, 0);
}

i64 DoAccept4(u64 fd, u64 user_addr, u64 user_addrlen, u64 flags)
{
    if ((flags & ~(kSockNonBlock | kSockCloExec)) != 0)
        return kEINVAL;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired listener{};
    u32 listen_idx;
    if (!FdAcquireSocket(p, fd, &listener, listen_idx))
        return kEBADF;
    if (!::duetos::net::SocketIsListening(listen_idx))
    {
        ::duetos::core::LinuxFdAcquiredRelease(&listener);
        return kEINVAL;
    }
    const u16 family = ::duetos::net::SocketFamilyOf(listen_idx);
    const bool nonblocking = SnapshotSocketNonblocking(listener);
    ::duetos::net::Ipv4Address peer_ip = {};
    ::duetos::net::Ipv6Address peer_ip6 = {};
    u16 peer_port = 0;
    const auto try_accept = [&]() -> i64
    {
        return family == kAfInet6 ? ::duetos::net::SocketAcceptNonblockingV6(listen_idx, &peer_ip6, &peer_port)
                                  : ::duetos::net::SocketAcceptNonblocking(listen_idx, &peer_ip, &peer_port);
    };
    const i64 new_sock =
        nonblocking ? try_accept() : ReceiveOrSleep(p, listen_idx, try_accept, /*may_be_on_wire=*/false);
    ::duetos::core::LinuxFdAcquiredRelease(&listener);
    if (new_sock == kEAGAIN || new_sock == kEINTR)
        return new_sock;
    if (new_sock < 0)
        return kEINVAL;
    // Held by the KFile BindSocket creates (see DoSocket); no native owner.
    ::duetos::core::LinuxFdAcquired accepted{};
    const i64 new_fd = BindSocket(p, static_cast<u32>(new_sock), flags, &accepted);
    if (new_fd < 0)
        return new_fd;
    bool copy_ok = true;
    if (user_addr != 0 && user_addrlen != 0)
    {
        if (family == kAfUnix)
        {
            char upath[::duetos::net::kSocketUnixPathCap];
            u32 ulen = 0;
            ::duetos::net::SocketGetUnixPeer(static_cast<u32>(new_sock), upath, sizeof(upath), &ulen);
            copy_ok = WriteSockaddrUn(user_addr, user_addrlen, upath, ulen);
        }
        else if (family == kAfInet6)
        {
            copy_ok = WriteSockaddrIn6(user_addr, user_addrlen, peer_ip6, peer_port);
        }
        else
        {
            copy_ok = WriteSockaddrIn(user_addr, user_addrlen, peer_ip, peer_port);
        }
    }
    if (!copy_ok)
    {
        ::duetos::core::LinuxFdDetached detached{};
        if (::duetos::core::LinuxFdUnbindAcquired(p, static_cast<u32>(new_fd), &accepted, &detached))
            ::duetos::core::LinuxFdDetachedRelease(&detached);
        ::duetos::core::LinuxFdAcquiredRelease(&accepted);
        return kEFAULT;
    }
    ::duetos::core::LinuxFdAcquiredRelease(&accepted);
    return new_fd;
}

i64 DoConnect(u64 fd, u64 user_addr, u64 addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    i64 result = kEINVAL;
    if (family == kAfUnix)
    {
        char upath[::duetos::net::kSocketUnixPathCap];
        u32 ulen = 0;
        if (ReadSockaddrUn(user_addr, addrlen, upath, &ulen))
            result = ::duetos::net::SocketConnectUnix(idx, upath, ulen) ? 0 : kECONNREFUSED;
    }
    else if (family == kAfInet6)
    {
        ::duetos::net::Ipv6Address ip6{};
        u16 port = 0;
        if (ReadSockaddrIn6(user_addr, addrlen, ip6, port))
        {
            const bool is_lb = ::duetos::net::Ipv6AddressIsLoopback(ip6) ||
                               (::duetos::net::Ipv6AddressIsV4Mapped(ip6) &&
                                ::duetos::net::Ipv6AddressExtractV4Mapped(ip6).octets[0] == 127);
            result = ::duetos::net::SocketConnectV6(idx, ip6, port) ? 0 : (is_lb ? kECONNREFUSED : kENetDown);
        }
    }
    else
    {
        ::duetos::net::Ipv4Address ip;
        u16 port;
        if (ReadSockaddrIn(user_addr, addrlen, ip, port))
            result =
                ::duetos::net::SocketConnect(idx, ip, port) ? 0 : (ip.octets[0] == 127 ? kECONNREFUSED : kENetDown);
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

static i64 SendBufferToSocket(u32 idx, const u8* stage, u32 len, u64 flags, u64 user_dest_addr, u64 addrlen,
                              bool fd_nonblocking)
{
    const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    if (socket_type == 0)
        return kEBADF;
    const bool nonblocking = fd_nonblocking || (flags & kMsgDontwait) != 0;
    if (family == kAfUnix && socket_type == ::duetos::net::kSocketTypeDgram)
    {
        char upath[::duetos::net::kSocketUnixPathCap];
        u32 ulen = 0;
        if (user_dest_addr != 0 && addrlen > 0)
        {
            if (!ReadSockaddrUn(user_dest_addr, addrlen, upath, &ulen))
                return kEINVAL;
        }
        return ::duetos::net::SocketSendUnixDgram(idx, ulen > 0 ? upath : nullptr, ulen, stage, len);
    }
    if (socket_type == ::duetos::net::kSocketTypeDgram)
    {
        if (family == kAfInet6)
        {
            ::duetos::net::Ipv6Address dst_ip6{};
            u16 dst_port = 0;
            if (user_dest_addr != 0)
            {
                if (!ReadSockaddrIn6(user_dest_addr, addrlen, dst_ip6, dst_port))
                    return kEINVAL;
            }
            return ::duetos::net::SocketSendtoV6(idx, dst_ip6, dst_port, stage, len);
        }
        ::duetos::net::Ipv4Address dst_ip = {};
        u16 dst_port = 0;
        if (user_dest_addr != 0)
        {
            if (!ReadSockaddrIn(user_dest_addr, addrlen, dst_ip, dst_port))
                return kEINVAL;
        }
        return ::duetos::net::SocketSendDgram(idx, dst_ip, dst_port, stage, len);
    }
    return nonblocking ? ::duetos::net::SocketSendStreamNonblocking(idx, stage, len)
                       : SocketTimeoutToEagain(::duetos::net::SocketSendStream(idx, stage, len));
}

i64 SocketFdSendKernel(u32 idx, const u8* data, u64 len, bool nonblocking)
{
    u64 sent = 0;
    do
    {
        const i64 took =
            SendBufferToSocket(idx, data + sent, static_cast<u32>(len - sent), 0, 0, 0, /*fd_nonblocking=*/nonblocking);
        if (took < 0)
            return sent > 0 ? static_cast<i64>(sent) : took;
        if (took == 0)
            break;
        sent += static_cast<u64>(took);
    } while (!nonblocking && sent < len);
    return static_cast<i64>(sent);
}

static i64 SendToSocket(u32 idx, u64 user_buf, u64 len, u64 flags, u64 user_dest_addr, u64 addrlen, bool fd_nonblocking)
{
    // An IP datagram socket may send more than one frame's payload (the stack fragments it); everything
    // else (streams, AF_UNIX) keeps the 1500-byte staging clamp.
    const bool ip_dgram = ::duetos::net::SocketTypeOf(idx) == ::duetos::net::kSocketTypeDgram &&
                          ::duetos::net::SocketFamilyOf(idx) != kAfUnix;
    if (ip_dgram && len > ::duetos::net::kIpv6UdpMaxPayload)
        return -90; // -EMSGSIZE
    ::duetos::net::DgramStage staging;
    const u64 stage_cap = ip_dgram ? ::duetos::net::kIpv6UdpMaxPayload : ::duetos::net::kDgramStageInline;
    if (len > stage_cap)
        len = stage_cap;
    u8* stage = staging.Acquire(len);
    if (stage == nullptr)
        return kENOMEM;
    if (len > 0 && !mm::CopyFromUser(stage, reinterpret_cast<const void*>(user_buf), len))
        return kEFAULT;
    return SendBufferToSocket(idx, stage, static_cast<u32>(len), flags, user_dest_addr, addrlen, fd_nonblocking);
}

i64 DoSendto(u64 fd, u64 user_buf, u64 len, u64 flags, u64 user_dest_addr, u64 addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);
    const i64 result = SendToSocket(idx, user_buf, len, flags, user_dest_addr, addrlen, nonblocking);
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

// Who sent a datagram; which fields are set depends on the socket's family.
struct RecvSource
{
    ::duetos::net::Ipv4Address ip;
    ::duetos::net::Ipv6Address ip6;
    u16 port;
    u32 unix_path_len;
    char unix_path[::duetos::net::kSocketUnixPathCap];
};

static bool WriteRecvSource(u16 family, const RecvSource& src, u64 user_addr, u64 user_addrlen_ptr)
{
    if (family == kAfUnix)
        return WriteSockaddrUn(user_addr, user_addrlen_ptr, src.unix_path, src.unix_path_len);
    if (family == kAfInet6)
        return WriteSockaddrIn6(user_addr, user_addrlen_ptr, src.ip6, src.port);
    return WriteSockaddrIn(user_addr, user_addrlen_ptr, src.ip, src.port);
}

// Copy `len` bytes to the user vector, starting `offset` bytes into it.
static bool ScatterToUser(const LinuxIovec* iovs, u64 iov_count, u64 offset, const u8* src, u64 len)
{
    for (u64 i = 0; i < iov_count && len > 0; ++i)
    {
        if (offset >= iovs[i].len)
        {
            offset -= iovs[i].len;
            continue;
        }
        const u64 room = iovs[i].len - offset;
        const u64 chunk = (len < room) ? len : room;
        if (!mm::CopyToUser(reinterpret_cast<void*>(iovs[i].base + offset), src, chunk))
            return false;
        src += chunk;
        len -= chunk;
        offset = 0;
    }
    return true;
}

static i64 ReceiveDgram(core::Process* p, u32 idx, u16 family, u8* out, u32 cap, u32* truth, RecvSource* src,
                        bool nonblocking, bool peek)
{
    const auto try_receive = [&]
    {
        return (family == kAfInet6)
                   ? ::duetos::net::SocketRecvDgramExV6(idx, out, cap, truth, &src->ip6, &src->port, true, peek)
                   : ::duetos::net::SocketRecvDgramEx(idx, out, cap, truth, &src->ip, &src->port, src->unix_path,
                                                      &src->unix_path_len, true, peek);
    };
    return nonblocking ? try_receive() : ReceiveOrSleep(p, idx, try_receive);
}

static i64 ReceiveStream(core::Process* p, u32 idx, u8* out, u32 cap, i32 peek_at, bool nonblocking)
{
    const auto try_receive = [&] { return ::duetos::net::SocketRecvStreamNonblocking(idx, out, cap, peek_at); };
    return nonblocking ? try_receive() : ReceiveOrSleep(p, idx, try_receive);
}

static i64 RecvDgramToUser(core::Process* p, u32 idx, u16 family, const LinuxIovec* iovs, u64 iov_count, u64 len,
                           u64 flags, bool nonblocking, RecvSource* src, u64* msg_flags)
{
    u8 stage[::duetos::net::kSocketDgramPayloadCap];
    const u32 cap = static_cast<u32>((len < sizeof(stage)) ? len : sizeof(stage));
    u32 truth = 0;
    const i64 got = ReceiveDgram(p, idx, family, stage, cap, &truth, src, nonblocking, (flags & kMsgPeek) != 0);
    if (got < 0)
        return got;
    if (!ScatterToUser(iovs, iov_count, 0, stage, static_cast<u64>(got)))
        return kEFAULT;
    if (truth > static_cast<u64>(got))
        *msg_flags |= kMsgTrunc;
    return ((flags & kMsgTrunc) != 0) ? static_cast<i64>(truth) : got;
}

// One staging buffer per round. A plain receive is one round, so it may return
// less than is queued; MSG_WAITALL goes on until `len` bytes, end of stream, an
// error or a signal, and MSG_PEEK until everything queued has been copied.
// Whatever ends the call after the first byte, the bytes so far are the result.
// GAP: MSG_WAITALL with MSG_PEEK does not wait for more than what is queued (the
// receive buffer may be smaller than the request) - revisit with SO_RCVLOWAT.
// GAP: SO_RCVTIMEO bounds each wait of a MSG_WAITALL receive, not the whole call
// - revisit when a caller needs a hard deadline from a trickling peer.
static i64 RecvStreamToUser(core::Process* p, u32 idx, u16 family, const LinuxIovec* iovs, u64 iov_count, u64 len,
                            u64 flags, bool nonblocking)
{
    u8 stage[1500];
    const bool peek = (flags & kMsgPeek) != 0;
    const bool until_full = peek || (flags & kMsgWaitall) != 0;
    // tcp(7): MSG_TRUNC discards the received bytes instead of storing them.
    const bool discard = (flags & kMsgTrunc) != 0 && family != kAfUnix;
    u64 done = 0;
    while (true)
    {
        const u64 left = len - done;
        const u32 cap = static_cast<u32>((left < sizeof(stage)) ? left : sizeof(stage));
        const i32 peek_at = peek ? static_cast<i32>(done) : ::duetos::net::tcp::kRecvTake;
        const bool try_only = nonblocking || (peek && done != 0);
        const i64 got = ReceiveStream(p, idx, stage, cap, peek_at, try_only);
        if (got <= 0)
            return (done != 0) ? static_cast<i64>(done) : got;
        if (!discard && !ScatterToUser(iovs, iov_count, done, stage, static_cast<u64>(got)))
            return (done != 0) ? static_cast<i64>(done) : kEFAULT;
        done += static_cast<u64>(got);
        if (!until_full || done >= len || LinuxWaitInterrupted(p))
            return static_cast<i64>(done);
    }
}

// Shared body of recvfrom and recvmsg. Sets MSG_TRUNC in `*msg_flags` for a
// datagram that did not fit. Flags without a case here are safe to ignore.
static i64 RecvToUser(core::Process* p, u32 idx, const LinuxIovec* iovs, u64 iov_count, u64 len, u64 flags,
                      bool fd_nonblocking, RecvSource* src, u64* msg_flags)
{
    const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    if (socket_type == 0)
        return kEBADF;
    // GAP: no urgent (out-of-band) data, received URG bytes stay in the stream - revisit if a program needs SIGURG.
    if ((flags & kMsgOob) != 0)
        return kEOPNOTSUPP;
    // Nothing is ever put on a socket's error queue, so it reads as empty.
    if ((flags & kMsgErrqueue) != 0)
        return kEAGAIN;
    const bool nonblocking = fd_nonblocking || (flags & kMsgDontwait) != 0;
    if (len > kRecvMaxBytes)
        len = kRecvMaxBytes;
    if (socket_type == ::duetos::net::kSocketTypeDgram)
        return RecvDgramToUser(p, idx, family, iovs, iov_count, len, flags, nonblocking, src, msg_flags);
    return RecvStreamToUser(p, idx, family, iovs, iov_count, len, flags, nonblocking);
}

static i64 RecvFromSocket(core::Process* p, u32 idx, u64 user_buf, u64 len, u64 flags, u64 user_src_addr,
                          u64 user_addrlen, bool fd_nonblocking)
{
    const LinuxIovec iov{user_buf, len};
    RecvSource src{};
    u64 msg_flags = 0;
    const i64 got = RecvToUser(p, idx, &iov, 1, len, flags, fd_nonblocking, &src, &msg_flags);
    if (got < 0)
        return got;
    // A stream has no per-message source; its peer is getpeername's business.
    if (user_src_addr != 0 && user_addrlen != 0 &&
        ::duetos::net::SocketTypeOf(idx) == ::duetos::net::kSocketTypeDgram &&
        !WriteRecvSource(::duetos::net::SocketFamilyOf(idx), src, user_src_addr, user_addrlen))
        return kEFAULT;
    return got;
}

i64 DoRecvfrom(u64 fd, u64 user_buf, u64 len, u64 flags, u64 user_src_addr, u64 user_addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);
    const i64 result = RecvFromSocket(p, idx, user_buf, len, flags, user_src_addr, user_addrlen, nonblocking);
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

static i64 SendMsgSocket(core::Process* p, u32 idx, u64 user_msg, u64 flags, bool fd_nonblocking)
{
    LinuxMsghdr mh = {};
    if (!mm::CopyFromUser(&mh, reinterpret_cast<const void*>(user_msg), sizeof(mh)))
        return kEFAULT;
    if (mh.msg_iovlen > 16)
        return kEINVAL;

    // Gather up to stage_cap bytes across msg_iov[0..msg_iovlen). An IP datagram socket may carry more than one
    // frame's payload (the stack fragments it), so its cap is the whole iov total (<= the IPv6 datagram maximum);
    // streams and AF_UNIX keep the 1500-byte clamp.
    const bool ip_dgram = ::duetos::net::SocketTypeOf(idx) == ::duetos::net::kSocketTypeDgram &&
                          ::duetos::net::SocketFamilyOf(idx) != kAfUnix;
    u64 stage_cap = ::duetos::net::kDgramStageInline;
    if (ip_dgram && mh.msg_iovlen > 0 && mh.msg_iov != 0)
    {
        u64 iov_total = 0;
        for (u64 i = 0; i < mh.msg_iovlen; ++i)
        {
            LinuxIovec iov{};
            if (!mm::CopyFromUser(&iov, reinterpret_cast<const void*>(mh.msg_iov + i * sizeof(LinuxIovec)),
                                  sizeof(iov)))
                return kEFAULT;
            if (iov.len > ::duetos::net::kIpv6UdpMaxPayload - iov_total)
                return -90; // -EMSGSIZE
            iov_total += iov.len;
        }
        if (iov_total > stage_cap)
            stage_cap = iov_total;
    }
    ::duetos::net::DgramStage staging;
    u8* stage = staging.Acquire(stage_cap);
    if (stage == nullptr)
        return kENOMEM;
    u32 total = 0;
    if (mh.msg_iovlen > 0 && mh.msg_iov != 0)
    {
        for (u64 i = 0; i < mh.msg_iovlen && total < stage_cap; ++i)
        {
            LinuxIovec iov{};
            if (!mm::CopyFromUser(&iov, reinterpret_cast<const void*>(mh.msg_iov + i * sizeof(LinuxIovec)),
                                  sizeof(iov)))
                return kEFAULT;
            if (iov.len == 0)
                continue;
            u64 take = iov.len;
            if (take > stage_cap - total)
                take = stage_cap - total;
            if (!mm::CopyFromUser(stage + total, reinterpret_cast<const void*>(iov.base), take))
                return kEFAULT;
            total += static_cast<u32>(take);
        }
    }

    // Parse optional SCM_RIGHTS ancillary FDs on AF_UNIX sockets.
    core::LinuxFdTransfer scm_transfers[kScmMaxFdsPerMsg]{};
    u32 scm_count = 0;
    // Target incarnation, captured with its generation in one pool-lock
    // transaction before the send below (which can block).
    ::duetos::net::SocketRef scm_target = ::duetos::net::kInvalidSocketRef;
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    if (family == kAfUnix && mh.msg_control != 0 && mh.msg_controllen >= sizeof(LinuxCmsghdr))
    {
        LinuxCmsghdr ch{};
        if (!mm::CopyFromUser(&ch, reinterpret_cast<const void*>(mh.msg_control), sizeof(ch)))
            return kEFAULT;
        if (ch.cmsg_level == static_cast<i32>(kSolSocket) && ch.cmsg_type == kScmRights &&
            ch.cmsg_len > sizeof(LinuxCmsghdr) && ch.cmsg_len <= mh.msg_controllen)
        {
            const u64 fd_bytes = ch.cmsg_len - sizeof(LinuxCmsghdr);
            u32 nfds = static_cast<u32>(fd_bytes / sizeof(i32));
            if (nfds > kScmMaxFdsPerMsg)
                nfds = kScmMaxFdsPerMsg;
            i32 raw_fds[kScmMaxFdsPerMsg]{};
            if (nfds > 0 &&
                !mm::CopyFromUser(raw_fds, reinterpret_cast<const void*>(mh.msg_control + sizeof(LinuxCmsghdr)),
                                  nfds * sizeof(i32)))
                return kEFAULT;
            for (u32 i = 0; i < nfds; ++i)
            {
                if (raw_fds[i] < 0 || raw_fds[i] >= 16 ||
                    !core::LinuxFdExport(p, static_cast<u32>(raw_fds[i]), &scm_transfers[scm_count]))
                {
                    for (u32 j = 0; j < scm_count; ++j)
                        core::LinuxFdTransferRelease(&scm_transfers[j]);
                    return kEBADF;
                }
                ++scm_count;
                // A directory's snapshot belongs to this process; the receiver
                // could never use it. Refuse before anything is sent.
                if (::duetos::ipc::KFileIsOwnerBound(scm_transfers[scm_count - 1].kfile_ref))
                {
                    for (u32 j = 0; j < scm_count; ++j)
                        core::LinuxFdTransferRelease(&scm_transfers[j]);
                    return kEINVAL;
                }
            }
            if (ScmNestingTooDeep(scm_transfers, scm_count))
            {
                for (u32 j = 0; j < scm_count; ++j)
                    core::LinuxFdTransferRelease(&scm_transfers[j]);
                return kETooManyRefs;
            }
            if (mh.msg_name != 0 && mh.msg_namelen > 0)
            {
                char upath[::duetos::net::kSocketUnixPathCap];
                u32 ulen = 0;
                if (ReadSockaddrUn(mh.msg_name, mh.msg_namelen, upath, &ulen))
                    scm_target = ::duetos::net::SocketFindUnixBoundRef(upath, ulen, ::duetos::net::SocketTypeOf(idx));
            }
            else
            {
                scm_target = ::duetos::net::SocketUnixPeerRef(idx);
            }
        }
    }

    const i64 sent = SendBufferToSocket(idx, stage, total, flags, mh.msg_name, mh.msg_namelen, fd_nonblocking);
    if (sent < 0)
    {
        for (u32 j = 0; j < scm_count; ++j)
            core::LinuxFdTransferRelease(&scm_transfers[j]);
        return sent;
    }
    if (scm_count > 0)
    {
        // A target that closed (or whose slot was reused) while the send
        // blocked refuses the transfers; EnqueueScmRights releases them.
        // The payload is already gone with the dead receiver either way.
        (void)EnqueueScmRights(scm_target, scm_transfers, scm_count);
    }
    return sent;
}

static i64 RecvMsgSocket(core::Process* p, u32 idx, u64 user_msg, u64 flags, bool fd_nonblocking)
{
    LinuxMsghdr mh = {};
    if (!mm::CopyFromUser(&mh, reinterpret_cast<const void*>(user_msg), sizeof(mh)))
        return kEFAULT;
    if (mh.msg_iovlen > 16)
        return kEINVAL;

    LinuxIovec iovs[16]{};
    u64 total_cap = 0;
    if (mh.msg_iovlen > 0 && mh.msg_iov != 0)
    {
        if (!mm::CopyFromUser(iovs, reinterpret_cast<const void*>(mh.msg_iov), mh.msg_iovlen * sizeof(LinuxIovec)))
            return kEFAULT;
        for (u64 i = 0; i < mh.msg_iovlen; ++i)
            total_cap += (iovs[i].len < kRecvMaxBytes - total_cap) ? iovs[i].len : kRecvMaxBytes - total_cap;
    }

    RecvSource src{};
    u64 out_flags = flags & kMsgCmsgCloexec; // echoed, as on Linux
    const i64 got = RecvToUser(p, idx, iovs, mh.msg_iovlen, total_cap, flags, fd_nonblocking, &src, &out_flags);
    if (got < 0)
        return got;

    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    if (mh.msg_name != 0)
    {
        if (user_msg > (~u64(0) - 8))
            return kEFAULT;
        const u64 addrlen_user = user_msg + 8;
        if (!WriteRecvSource(family, src, mh.msg_name, addrlen_user))
            return kEFAULT;
    }

    // Deliver any queued SCM_RIGHTS FDs on AF_UNIX sockets.
    // GAP: MSG_PEEK leaves queued descriptors out of the result (Linux duplicates them); they arrive with the
    // consuming receive - revisit if a program reads descriptors from a peek.
    u64 cmsg_written = 0;
    if (family == kAfUnix && (flags & kMsgPeek) == 0)
    {
        core::LinuxFdTransfer transfers[kScmMaxFdsPerMsg]{};
        // The caller's fd holds this socket, so its incarnation is stable.
        const u32 nfds = DequeueScmRights(::duetos::net::SocketRefOf(idx), transfers, kScmMaxFdsPerMsg);
        if (nfds > 0)
        {
            // As many as the control buffer holds; the rest are closed and reported with MSG_CTRUNC.
            const u64 room = (mh.msg_control != 0 && mh.msg_controllen > sizeof(LinuxCmsghdr))
                                 ? (mh.msg_controllen - sizeof(LinuxCmsghdr)) / sizeof(i32)
                                 : 0;
            i32 imported[kScmMaxFdsPerMsg]{};
            u32 imported_count = 0;
            const bool cloexec = (flags & kMsgCmsgCloexec) != 0;
            for (u32 i = 0; i < nfds; ++i)
            {
                const i32 new_fd = (i < room) ? core::LinuxFdImportLowest(p, 3, &transfers[i], cloexec) : -1;
                if (new_fd >= 0)
                {
                    imported[imported_count++] = new_fd;
                    continue;
                }
                core::LinuxFdTransferRelease(&transfers[i]);
                out_flags |= kMsgCtrunc;
            }
            if (imported_count > 0)
            {
                LinuxCmsghdr ch{};
                ch.cmsg_len = sizeof(LinuxCmsghdr) + imported_count * sizeof(i32);
                ch.cmsg_level = static_cast<i32>(kSolSocket);
                ch.cmsg_type = kScmRights;
                const u64 aligned_len = (ch.cmsg_len + 7ull) & ~7ull;
                if (mm::CopyToUser(reinterpret_cast<void*>(mh.msg_control), &ch, sizeof(ch)) &&
                    mm::CopyToUser(reinterpret_cast<void*>(mh.msg_control + sizeof(ch)), imported,
                                   imported_count * sizeof(i32)))
                {
                    cmsg_written = (aligned_len <= mh.msg_controllen) ? aligned_len : ch.cmsg_len;
                }
            }
        }
    }
    // msg_controllen (offset 40) and msg_flags (offset 48) are results.
    const u32 flags_word = static_cast<u32>(out_flags);
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_msg + 40), &cmsg_written, sizeof(cmsg_written)) ||
        !mm::CopyToUser(reinterpret_cast<void*>(user_msg + 48), &flags_word, sizeof(flags_word)))
        return kEFAULT;
    return got;
}

i64 DoSendmsg(u64 fd, u64 user_msg, u64 flags)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);
    const i64 result = SendMsgSocket(p, idx, user_msg, flags, nonblocking);
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

i64 DoRecvmsg(u64 fd, u64 user_msg, u64 flags)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);
    const i64 result = RecvMsgSocket(p, idx, user_msg, flags, nonblocking);
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return result;
}

i64 DoShutdown(u64 fd, u64 how)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    if (how > 2)
    {
        ::duetos::core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    const bool shut_down = ::duetos::net::SocketShutdown(idx, static_cast<u32>(how));
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    if (!shut_down)
        return kEINVAL;
    return 0;
}

i64 DoGetsockname(u64 fd, u64 user_addr, u64 user_addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    bool ok = false;
    const u16 fam = ::duetos::net::SocketFamilyOf(idx);
    if (fam == kAfUnix)
    {
        char upath[::duetos::net::kSocketUnixPathCap];
        u32 ulen = 0;
        ::duetos::net::SocketGetUnixLocal(idx, upath, sizeof(upath), &ulen);
        ok = WriteSockaddrUn(user_addr, user_addrlen, upath, ulen);
    }
    else if (fam == kAfInet6)
    {
        ::duetos::net::Ipv6Address ip6{};
        u16 port = 0;
        ::duetos::net::SocketGetSockNameV6(idx, &ip6, &port);
        ok = WriteSockaddrIn6(user_addr, user_addrlen, ip6, port);
    }
    else
    {
        ::duetos::net::Ipv4Address ip;
        u16 port;
        ::duetos::net::SocketGetLocal(idx, &ip, &port);
        ok = WriteSockaddrIn(user_addr, user_addrlen, ip, port);
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return ok ? 0 : kEFAULT;
}

i64 DoGetpeername(u64 fd, u64 user_addr, u64 user_addrlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    if (::duetos::net::SocketTypeOf(idx) == 0)
    {
        ::duetos::core::LinuxFdAcquiredRelease(&acquired);
        return kEBADF;
    }
    if (!::duetos::net::SocketIsConnected(idx))
    {
        ::duetos::core::LinuxFdAcquiredRelease(&acquired);
        return kENotConn;
    }
    bool ok = false;
    const u16 fam = ::duetos::net::SocketFamilyOf(idx);
    if (fam == kAfUnix)
    {
        char upath[::duetos::net::kSocketUnixPathCap];
        u32 ulen = 0;
        ::duetos::net::SocketGetUnixPeer(idx, upath, sizeof(upath), &ulen);
        ok = WriteSockaddrUn(user_addr, user_addrlen, upath, ulen);
    }
    else if (fam == kAfInet6)
    {
        ::duetos::net::Ipv6Address ip6{};
        u16 port = 0;
        ::duetos::net::SocketGetPeerNameV6(idx, &ip6, &port);
        ok = WriteSockaddrIn6(user_addr, user_addrlen, ip6, port);
    }
    else
    {
        ::duetos::net::Ipv4Address ip;
        u16 port;
        ::duetos::net::SocketGetPeer(idx, &ip, &port);
        ok = WriteSockaddrIn(user_addr, user_addrlen, ip, port);
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return ok ? 0 : kEFAULT;
}

i64 DoSetsockopt(u64 fd, u64 level, u64 optname, u64 user_optval, u64 optlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    i64 rc = 0;
    if (level == kSolSocket && user_optval != 0)
    {
        if (optname == kSoReuseAddr && optlen >= sizeof(i32))
        {
            i32 val = 0;
            if (!mm::CopyFromUser(&val, reinterpret_cast<const void*>(user_optval), sizeof(val)))
                rc = kEFAULT;
            else
                ::duetos::net::SocketSetReuseAddr(idx, val != 0);
        }
        else if ((optname == kSoSndbuf || optname == kSoRcvbuf) && optlen >= sizeof(i32))
        {
            i32 val = 0;
            if (!mm::CopyFromUser(&val, reinterpret_cast<const void*>(user_optval), sizeof(val)))
                rc = kEFAULT;
            else if (val > 0)
                ::duetos::net::SocketSetBufSizes(idx, optname == kSoSndbuf, static_cast<u32>(val));
        }
        else if (optname == kSoRcvtimeo && optlen >= 16)
        {
            struct Timeval
            {
                i64 tv_sec;
                i64 tv_usec;
            } tv{};
            if (!mm::CopyFromUser(&tv, reinterpret_cast<const void*>(user_optval), sizeof(tv)))
                rc = kEFAULT;
            else if (tv.tv_sec >= 0 && tv.tv_usec >= 0)
            {
                // 100 Hz tick = 10 ms/tick.
                const u64 ms = static_cast<u64>(tv.tv_sec) * 1000ull + static_cast<u64>(tv.tv_usec) / 1000ull;
                const u64 ticks = (ms == 0 && tv.tv_usec > 0) ? 1ull : ((ms + 9ull) / 10ull);
                ::duetos::net::SocketSetRecvTimeout(idx, ticks);
            }
        }
        else if (optname == kSoKeepAlive && optlen >= sizeof(i32))
        {
            i32 val = 0;
            if (!mm::CopyFromUser(&val, reinterpret_cast<const void*>(user_optval), sizeof(val)))
                rc = kEFAULT;
            else
                ::duetos::net::SocketSetKeepAlive(idx, val != 0);
        }
        // GAP: SOL_SOCKET options other than SO_REUSEADDR / SO_KEEPALIVE / SO_SNDBUF / SO_RCVBUF / SO_RCVTIMEO
        // (SO_LINGER, SO_SNDTIMEO, SO_BROADCAST, ...) are accepted and dropped with rc 0 - revisit per option as a
        // ported binary depends on one.
    }
    // GAP: TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT are accepted and dropped (fixed RFC 1122 defaults) - revisit
    // with per-TCB keepalive tuning.
    else if (level == kIpprotoTcp && optname == kTcpNodelay && user_optval != 0 && optlen >= sizeof(i32))
    {
        i32 val = 0;
        if (!mm::CopyFromUser(&val, reinterpret_cast<const void*>(user_optval), sizeof(val)))
            rc = kEFAULT;
        else
            ::duetos::net::SocketSetTcpNodelay(idx, val != 0);
    }
    else if (level == kIpprotoIpv6 && optname == kIpv6V6Only && user_optval != 0 && optlen >= sizeof(i32))
    {
        i32 val = 0;
        if (!mm::CopyFromUser(&val, reinterpret_cast<const void*>(user_optval), sizeof(val)))
            rc = kEFAULT;
        else
            ::duetos::net::SocketSetIpv6V6Only(idx, val != 0);
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

i64 DoGetsockopt(u64 fd, u64 level, u64 optname, u64 user_optval, u64 user_optlen)
{
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;

    i32 val = 0;
    if (level == kSolSocket)
    {
        if (optname == kSoReuseAddr)
            val = ::duetos::net::SocketGetReuseAddr(idx) ? 1 : 0;
        else if (optname == kSoType)
            val = static_cast<i32>(::duetos::net::SocketTypeOf(idx));
        else if (optname == kSoError)
            val = ::duetos::net::SocketConsumeError(idx);
        else if (optname == kSoSndbuf)
            val = static_cast<i32>(::duetos::net::SocketGetBufSizes(idx, true));
        else if (optname == kSoRcvbuf)
            val = static_cast<i32>(::duetos::net::SocketGetBufSizes(idx, false));
        else if (optname == kSoKeepAlive)
            val = ::duetos::net::SocketGetKeepAlive(idx) ? 1 : 0;
    }
    else if (level == kIpprotoTcp && optname == kTcpNodelay)
    {
        val = ::duetos::net::SocketGetTcpNodelay(idx) ? 1 : 0;
    }
    else if (level == kIpprotoIpv6 && optname == kIpv6V6Only)
    {
        val = ::duetos::net::SocketGetIpv6V6Only(idx) ? 1 : 0;
    }

    i64 rc = 0;
    if (user_optlen != 0)
    {
        u32 cap = 0;
        if (!mm::CopyFromUser(&cap, reinterpret_cast<const void*>(user_optlen), sizeof(cap)))
        {
            rc = kEFAULT;
        }
        else
        {
            const u32 n = (cap < sizeof(val)) ? cap : static_cast<u32>(sizeof(val));
            if (user_optval != 0 && n > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_optval), &val, n))
                rc = kEFAULT;
            else if (!mm::CopyToUser(reinterpret_cast<void*>(user_optlen), &n, sizeof(n)))
                rc = kEFAULT;
        }
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return rc;
}

i64 DoSocketpair(u64 domain, u64 type, u64 protocol, u64 user_sv)
{
    (void)protocol;
    EnsureSocketPollWakeRegistered();
    if (domain != kAfUnix)
        return kEAfNoSupport;
    const u64 base_type = type & kSockTypeMask;
    if (base_type != ::duetos::net::kSocketTypeStream && base_type != ::duetos::net::kSocketTypeDgram)
        return kEProtoNoSupport;
    if (user_sv == 0)
        return kEFAULT;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;

    i32 sock_a = -1;
    i32 sock_b = -1;
    i32 why = ::duetos::net::kSocketAllocFailed;
    if (!::duetos::net::SocketPairUnix(static_cast<u16>(base_type), &sock_a, &sock_b, p->pid, &why))
        return why == ::duetos::net::kSocketAllocOwnerLimit ? kEMFILE : kENFILE;
    // Both ends are held by their KFiles (see DoSocket); no native owner.

    auto kf_a = ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Socket, static_cast<u32>(sock_a), &SocketFdRelease,
                                           nullptr, 0);
    if (!kf_a.has_value())
    {
        SocketFdRelease(static_cast<u32>(sock_a));
        SocketFdRelease(static_cast<u32>(sock_b));
        return kENOMEM;
    }
    auto kf_b = ::duetos::ipc::KFileCreate(::duetos::ipc::KFileKind::Socket, static_cast<u32>(sock_b), &SocketFdRelease,
                                           nullptr, 0);
    if (!kf_b.has_value())
    {
        ::duetos::ipc::KObjectRelease(&kf_a.value()->base);
        SocketFdRelease(static_cast<u32>(sock_b));
        return kENOMEM;
    }

    constexpr u32 kOReadWrite = 2;
    const u32 status_flags = kOReadWrite | static_cast<u32>(type & kSockNonBlock);
    ::duetos::core::Process::LinuxFd pay_a{};
    pay_a.state = 6;
    pay_a.first_cluster = static_cast<u32>(sock_a);
    ::duetos::core::Process::LinuxFd pay_b{};
    pay_b.state = 6;
    pay_b.first_cluster = static_cast<u32>(sock_b);

    ::duetos::core::LinuxFdPrepared prep_a{};
    if (!::duetos::core::LinuxFdPrepare(&prep_a, pay_a, &kf_a.value()->base, status_flags))
    {
        ::duetos::ipc::KObjectRelease(&kf_a.value()->base);
        ::duetos::ipc::KObjectRelease(&kf_b.value()->base);
        return kENFILE;
    }
    ::duetos::core::LinuxFdPrepared prep_b{};
    if (!::duetos::core::LinuxFdPrepare(&prep_b, pay_b, &kf_b.value()->base, status_flags))
    {
        ::duetos::core::LinuxFdPreparedRelease(&prep_a);
        ::duetos::ipc::KObjectRelease(&kf_b.value()->base);
        return kENFILE;
    }

    u32 fd_a = 0;
    u32 fd_b = 0;
    ::duetos::core::LinuxFdAcquired acq_a{};
    ::duetos::core::LinuxFdAcquired acq_b{};
    if (!::duetos::core::LinuxFdBindPairLowest(p, 3, &prep_a, &prep_b, &fd_a, &fd_b, &acq_a, &acq_b))
    {
        ::duetos::core::LinuxFdPreparedRelease(&prep_a);
        ::duetos::core::LinuxFdPreparedRelease(&prep_b);
        return kEMFILE;
    }
    if ((type & kSockCloExec) != 0)
    {
        (void)::duetos::core::LinuxFdSetCloexecAcquired(p, fd_a, &acq_a, true);
        (void)::duetos::core::LinuxFdSetCloexecAcquired(p, fd_b, &acq_b, true);
    }

    i32 sv[2] = {static_cast<i32>(fd_a), static_cast<i32>(fd_b)};
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_sv), sv, sizeof(sv)))
    {
        ::duetos::core::LinuxFdDetached det_a{};
        if (::duetos::core::LinuxFdUnbindAcquired(p, fd_a, &acq_a, &det_a))
            ::duetos::core::LinuxFdDetachedRelease(&det_a);
        ::duetos::core::LinuxFdDetached det_b{};
        if (::duetos::core::LinuxFdUnbindAcquired(p, fd_b, &acq_b, &det_b))
            ::duetos::core::LinuxFdDetachedRelease(&det_b);
        ::duetos::core::LinuxFdAcquiredRelease(&acq_a);
        ::duetos::core::LinuxFdAcquiredRelease(&acq_b);
        return kEFAULT;
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acq_a);
    ::duetos::core::LinuxFdAcquiredRelease(&acq_b);
    return 0;
}

// ============================================================
// LinuxFd dispatch arms — called from syscall_io / syscall_file.
// ============================================================

i64 SocketFdRead(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
    if (socket_type == 0)
        return kEBADF;
    constexpr u64 kStageCap = 1500;
    if (len > kStageCap)
        len = kStageCap;
    u8 stage[kStageCap];
    core::Process* p = core::CurrentProcess();
    if (socket_type == ::duetos::net::kSocketTypeDgram)
    {
        u32 truth = 0;
        RecvSource src{};
        const i64 got = ReceiveDgram(p, idx, ::duetos::net::SocketFamilyOf(idx), stage, static_cast<u32>(len), &truth,
                                     &src, nonblocking, /*peek=*/false);
        if (got < 0)
            return got;
        if (got > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_dst), stage, static_cast<u64>(got)))
            return kEFAULT;
        return got;
    }
    const i64 got = ReceiveStream(p, idx, stage, static_cast<u32>(len), ::duetos::net::tcp::kRecvTake, nonblocking);
    if (got > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_dst), stage, static_cast<u64>(got)))
        return kEFAULT;
    return got;
}

bool SocketFdHasReceiveTimeout(core::Process* p, u64 fd)
{
    core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return false;
    const bool has_timeout = ::duetos::net::SocketGetRecvTimeout(idx) != 0;
    core::LinuxFdAcquiredRelease(&acquired);
    return has_timeout;
}

i64 SocketFdWrite(u32 idx, u64 user_src, u64 len, bool nonblocking)
{
    const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
    const u16 family = ::duetos::net::SocketFamilyOf(idx);
    if (socket_type == 0)
        return kEBADF;
    // A write() on a connected IP datagram socket is one datagram: it is staged whole (the stack fragments it) or
    // refused with EMSGSIZE, never truncated. Streams and AF_UNIX keep the 1500-byte staging clamp.
    const bool ip_dgram = socket_type == ::duetos::net::kSocketTypeDgram && family != kAfUnix;
    if (ip_dgram && len > ::duetos::net::kIpv6UdpMaxPayload)
        return -90; // -EMSGSIZE
    ::duetos::net::DgramStage staging;
    const u64 stage_cap = ip_dgram ? ::duetos::net::kIpv6UdpMaxPayload : ::duetos::net::kDgramStageInline;
    if (len > stage_cap)
        len = stage_cap;
    u8* stage = staging.Acquire(len);
    if (stage == nullptr)
        return kENOMEM;
    if (len > 0 && !mm::CopyFromUser(stage, reinterpret_cast<const void*>(user_src), len))
        return kEFAULT;
    if (family == kAfUnix && socket_type == ::duetos::net::kSocketTypeDgram)
        return ::duetos::net::SocketSendUnixDgram(idx, nullptr, 0, stage, static_cast<u32>(len));
    if (family == kAfInet6 && socket_type == ::duetos::net::kSocketTypeDgram)
        return ::duetos::net::SocketSendtoV6(idx, {}, 0, stage, static_cast<u32>(len));
    if (socket_type == ::duetos::net::kSocketTypeDgram)
        return ::duetos::net::SocketSendDgram(idx, {}, 0, stage, static_cast<u32>(len));
    return nonblocking ? ::duetos::net::SocketSendStreamNonblocking(idx, stage, static_cast<u32>(len))
                       : SocketTimeoutToEagain(::duetos::net::SocketSendStream(idx, stage, static_cast<u32>(len)));
}

void SocketFdRelease(u32 idx)
{
    if (idx >= ::duetos::net::kSocketPoolCap)
        return;
    {
        sync::SpinLockGuard guard(g_scm_lock);
        if (ScmRelease* outer = ScmRelease::Find(g_scm_releases, sched::CurrentTask()); outer != nullptr)
        {
            // One KFile per socket reference: a slot cannot be pending twice.
            KASSERT(!outer->pending.Has(idx), "linux/socket", "socket released twice");
            outer->pending.Add(idx);
            return;
        }
    }
    RunScmReleases(idx);
}

void SocketFdHolderDropped(u32 idx)
{
    // A queue becomes unreachable when a socket that is itself in a queue
    // loses its last holder, so no other socket has to look. A send that
    // queues this one right now checks for itself (EnqueueScmRights).
    if (g_scm_rights.IsCarried(idx))
        CollectUnreachableScm();
}

bool SocketFdReadReady(u32 idx)
{
    return ::duetos::net::SocketStreamReadReady(idx);
}

bool SocketFdWriteReady(u32 idx)
{
    return ::duetos::net::SocketStreamWriteReady(idx);
}

bool SocketFdHangup(u32 idx)
{
    return ::duetos::net::SocketPeerClosed(idx);
}

void SocketFdPollTokens(u32 idx, u64* in, u64* out)
{
    ::duetos::net::SocketPollState state{};
    (void)::duetos::net::SocketPollStateRead(idx, &state);
    *in = state.in;
    *out = state.out;
}

bool SocketFdPeerFinished(u32 idx)
{
    ::duetos::net::SocketPollState state{};
    return !::duetos::net::SocketPollStateRead(idx, &state) || state.peer_finished;
}

// =============================================================
// recvmmsg / sendmmsg — vector forms over the scalar helpers.
// =============================================================

namespace
{

constexpr u64 kMmsghdrSize = 64;
constexpr u32 kVlenMax = 16;

} // namespace

i64 DoRecvmmsg(u64 fd, u64 user_mmsgvec, u64 vlen, u64 flags, u64 user_timeout)
{
    (void)user_timeout;
    if (vlen == 0)
        return 0;
    if (vlen > kVlenMax)
        vlen = kVlenMax;
    if (user_mmsgvec > (~u64(0) - vlen * kMmsghdrSize))
        return kEFAULT;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);

    u32 received = 0;
    for (u32 i = 0; i < vlen; ++i)
    {
        const u64 mmsg_addr = user_mmsgvec + i * kMmsghdrSize;
        const u64 hdr_addr = mmsg_addr;
        const u64 len_addr = mmsg_addr + 56;
        const u64 call_flags = (i == 0) ? flags : (flags | kMsgDontwait);
        const i64 rc = RecvMsgSocket(p, idx, hdr_addr, call_flags, nonblocking);
        if (rc < 0)
        {
            if (received > 0)
            {
                ::duetos::core::LinuxFdAcquiredRelease(&acquired);
                return static_cast<i64>(received);
            }
            ::duetos::core::LinuxFdAcquiredRelease(&acquired);
            return rc;
        }
        const u32 msg_len = static_cast<u32>(rc);
        if (!mm::CopyToUser(reinterpret_cast<void*>(len_addr), &msg_len, sizeof(msg_len)))
        {
            ::duetos::core::LinuxFdAcquiredRelease(&acquired);
            return received > 0 ? static_cast<i64>(received) : kEFAULT;
        }
        ++received;
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return static_cast<i64>(received);
}

i64 DoSendmmsg(u64 fd, u64 user_mmsgvec, u64 vlen, u64 flags)
{
    if (vlen == 0)
        return 0;
    if (vlen > kVlenMax)
        vlen = kVlenMax;
    if (user_mmsgvec > (~u64(0) - vlen * kMmsghdrSize))
        return kEFAULT;
    auto* p = ::duetos::core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    ::duetos::core::LinuxFdAcquired acquired{};
    u32 idx;
    if (!FdAcquireSocket(p, fd, &acquired, idx))
        return kEBADF;
    const bool nonblocking = SnapshotSocketNonblocking(acquired);

    u32 sent = 0;
    for (u32 i = 0; i < vlen; ++i)
    {
        const u64 mmsg_addr = user_mmsgvec + i * kMmsghdrSize;
        const u64 hdr_addr = mmsg_addr;
        const u64 len_addr = mmsg_addr + 56;
        const i64 rc = SendMsgSocket(p, idx, hdr_addr, flags, nonblocking);
        if (rc < 0)
        {
            if (sent > 0)
            {
                ::duetos::core::LinuxFdAcquiredRelease(&acquired);
                return static_cast<i64>(sent);
            }
            ::duetos::core::LinuxFdAcquiredRelease(&acquired);
            return rc;
        }
        const u32 msg_len = static_cast<u32>(rc);
        if (!mm::CopyToUser(reinterpret_cast<void*>(len_addr), &msg_len, sizeof(msg_len)))
        {
            ::duetos::core::LinuxFdAcquiredRelease(&acquired);
            return sent > 0 ? static_cast<i64>(sent) : kEFAULT;
        }
        ++sent;
    }
    ::duetos::core::LinuxFdAcquiredRelease(&acquired);
    return static_cast<i64>(sent);
}

} // namespace duetos::subsystems::linux::internal
