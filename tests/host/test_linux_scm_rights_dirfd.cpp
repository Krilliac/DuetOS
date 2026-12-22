// sendmsg(SCM_RIGHTS) refuses a directory descriptor, whose snapshot belongs
// to the sending process, before it sends or queues anything. The real
// syscall_socket.cpp on a fake socket pair.

#include "dirfd_owner_rig.h"

#include "subsystems/linux/syscall_socket.cpp"

using namespace dirfd_rig;
namespace li = ::duetos::subsystems::linux::internal;

namespace
{
constexpr u32 kSender = 1;
constexpr u32 kReceiver = 2;
constexpr ::duetos::net::SocketRef kReceiverRef{kReceiver, 7};
u32 g_sends = 0;
} // namespace

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr; // one thread
}
} // namespace duetos::sched

namespace duetos::net
{
u16 SocketTypeOf(u32)
{
    return kSocketTypeStream;
}
u16 SocketFamilyOf(u32)
{
    return 1; // AF_UNIX
}
SocketRef SocketUnixPeerRef(u32)
{
    return kReceiverRef;
}
SocketRef SocketFindUnixBoundRef(const char*, u32, u16)
{
    return kInvalidSocketRef;
}
SocketRef SocketRefOf(u32 idx)
{
    return idx == kReceiver ? kReceiverRef : kInvalidSocketRef;
}
bool SocketRefIsLive(SocketRef ref)
{
    return ref.idx == kReceiver && ref.generation == kReceiverRef.generation;
}
u32 SocketPendingAcceptOf(u32)
{
    return ~u32{0};
}
void SocketRelease(u32) {}
i64 SocketSendStream(u32, const u8*, u32 len)
{
    ++g_sends;
    return len;
}
i64 SocketSendStreamNonblocking(u32 idx, const u8* data, u32 len)
{
    return SocketSendStream(idx, data, len);
}
i64 SocketSendUnixDgram(u32 idx, const char*, u32, const u8* data, u32 len)
{
    return SocketSendStream(idx, data, len);
}
i64 SocketSendDgram(u32 idx, Ipv4Address, u16, const u8* data, u32 len)
{
    return SocketSendStream(idx, data, len);
}
i64 SocketSendtoV6(u32 idx, const Ipv6Address&, u16, const u8* data, u32 len)
{
    return SocketSendStream(idx, data, len);
}
} // namespace duetos::net

namespace duetos::core
{
bool LinuxFdExport(Process* source, u32 source_fd, LinuxFdTransfer* transfer)
{
    *transfer = LinuxFdTransfer{};
    LinuxFdAcquired acquired{};
    if (!LinuxFdAcquire(source, source_fd, 0, &acquired))
        return false;
    transfer->source_fd = source_fd;
    transfer->snapshot = acquired.snapshot;
    transfer->kfile_ref = acquired.kfile_ref;
    return true;
}
void LinuxFdTransferRelease(LinuxFdTransfer* transfer)
{
    ipc::KObject* file = transfer->kfile_ref;
    *transfer = LinuxFdTransfer{};
    ipc::KObjectRelease(file);
}
} // namespace duetos::core

namespace
{
i64 SendFds(TestProcess& sender, const i32* fds, u32 count)
{
    char byte = 'x';
    li::LinuxIovec iov{reinterpret_cast<u64>(&byte), 1};
    struct
    {
        li::LinuxCmsghdr header;
        i32 fds[4];
    } control{};
    control.header.cmsg_len = sizeof(li::LinuxCmsghdr) + count * sizeof(i32);
    control.header.cmsg_level = 1; // SOL_SOCKET
    control.header.cmsg_type = 1;  // SCM_RIGHTS
    for (u32 i = 0; i < count; ++i)
        control.fds[i] = fds[i];
    li::LinuxMsghdr message{};
    message.msg_iov = reinterpret_cast<u64>(&iov);
    message.msg_iovlen = 1;
    message.msg_control = reinterpret_cast<u64>(&control);
    message.msg_controllen = control.header.cmsg_len;
    g_current = sender.Get();
    return li::SendMsgSocket(sender.Get(), kSender, reinterpret_cast<u64>(&message), 0, false);
}

u32 Queued()
{
    return li::g_scm_rights.QueuedFor(kReceiverRef.idx, kReceiverRef.generation);
}

void TestDirectoryIsRefused()
{
    Reset();
    g_sends = 0;
    TestProcess sender;
    g_processes[0] = &sender;
    ipc::KObject* dir = OpenDirectory(sender, 3);
    const i32 fds[] = {3};
    EXPECT_EQ(SendFds(sender, fds, 1), i64{-22});
    EXPECT_EQ(g_sends, 0u);
    EXPECT_EQ(Queued(), 0u);
    EXPECT_EQ(ipc::KObjectRefcount(dir), 1u);

    // The receiver's side ends after the sender, in the order that matters.
    Exit(sender);
    li::SocketFdRelease(kReceiver); // the last descriptor of the receiver closes
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_EQ(g_snapshot_closes_on_dead, 0u);
    li::g_scm_rights = {};
}

void TestOneDirectoryRefusesTheWholeMessage()
{
    Reset();
    g_sends = 0;
    TestProcess sender;
    g_processes[0] = &sender;
    ipc::KObject* event = OpenEventfd(sender, 3);
    ipc::KObject* dir = OpenDirectory(sender, 4);
    const i32 fds[] = {3, 4, 3};
    EXPECT_EQ(SendFds(sender, fds, 3), i64{-22});
    EXPECT_EQ(g_sends, 0u);
    EXPECT_EQ(Queued(), 0u);
    EXPECT_EQ(ipc::KObjectRefcount(event), 1u);
    EXPECT_EQ(ipc::KObjectRefcount(dir), 1u);
    li::SocketFdRelease(kReceiver); // the last descriptor of the receiver closes
    li::g_scm_rights = {};
    Exit(sender);
}

void TestEventfdStillPasses()
{
    Reset();
    g_sends = 0;
    TestProcess sender;
    g_processes[0] = &sender;
    ipc::KObject* event = OpenEventfd(sender, 3);
    const i32 fds[] = {3};
    EXPECT_EQ(SendFds(sender, fds, 1), i64{1});
    EXPECT_EQ(g_sends, 1u);
    EXPECT_EQ(Queued(), 1u);
    EXPECT_EQ(ipc::KObjectRefcount(event), 2u);
    Exit(sender);
    EXPECT_EQ(g_pool_releases, 0u);
    li::SocketFdRelease(kReceiver); // the last descriptor of the receiver closes
    EXPECT_EQ(g_pool_releases, 1u);
    li::g_scm_rights = {};
}
} // namespace

int main()
{
    TestDirectoryIsRefused();
    TestOneDirectoryRefusesTheWholeMessage();
    TestEventfdStillPasses();
    return ::duetos_host_test::finish_main("test_linux_scm_rights_dirfd");
}
