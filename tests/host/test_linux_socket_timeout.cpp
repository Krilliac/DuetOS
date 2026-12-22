// Host test (m-usb-input): what a Linux program reads when SO_RCVTIMEO runs
// out. The socket layer says -110 to every caller (Winsock turns it into
// WSAETIMEDOUT); recv(2) and send(2) say EAGAIN. The bodies of read, write,
// recvfrom, recvmsg and the shared send are compiled verbatim from
// syscall_socket.cpp.

#include "host_test_helper.h"

#include "net/dgram_stage.h"
#include "net/socket.h"
#include "net/stack.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"

#include <cstring>
#include <initializer_list>

namespace
{
duetos::u16 g_type = 0;
duetos::u16 g_family = 0;
duetos::i64 g_result = 0;
} // namespace

namespace duetos::mm
{
bool CopyToUser(void*, const void*, u64)
{
    return true;
}
bool CopyFromUser(void* to, const void* from, u64 len)
{
    std::memcpy(to, from, len);
    return true;
}
void* KMalloc(u64)
{
    return nullptr;
}
void KFree(void*) {}
} // namespace duetos::mm

namespace duetos::net
{
u16 SocketTypeOf(u32)
{
    return g_type;
}
u16 SocketFamilyOf(u32)
{
    return g_family;
}
SocketRef SocketRefOf(u32)
{
    return kInvalidSocketRef;
}
i64 SocketRecvDgramExV6(u32, u8*, u32, u32*, Ipv6Address*, u16*, bool)
{
    return g_result;
}
i64 SocketSendDgram(u32, Ipv4Address, u16, const u8*, u32)
{
    return g_result;
}
i64 SocketSendtoV6(u32, const Ipv6Address&, u16, const u8*, u32)
{
    return g_result;
}
i64 SocketSendUnixDgram(u32, const char*, u32, const u8*, u32)
{
    return g_result;
}
i64 SocketSendStream(u32, const u8*, u32)
{
    return g_result;
}
i64 SocketSendStreamNonblocking(u32, const u8*, u32)
{
    return g_result;
}
i64 SocketRecvDgramEx(u32, u8*, u32, u32*, Ipv4Address*, u16*, char*, u32*, bool)
{
    return g_result;
}
i64 SocketRecvStream(u32, u8*, u32)
{
    return g_result;
}
i64 SocketRecvStreamNonblocking(u32, u8*, u32)
{
    return g_result;
}
} // namespace duetos::net

namespace duetos::core
{
void LinuxFdTransferRelease(LinuxFdTransfer*) {}
i32 LinuxFdImportLowest(Process*, u32, LinuxFdTransfer*, bool)
{
    return -1;
}
} // namespace duetos::core

namespace duetos::subsystems::linux::internal
{
namespace
{
#include "lst_types.inc"
bool ReadSockaddrIn(u64, u64, ::duetos::net::Ipv4Address&, u16&)
{
    return true;
}
bool WriteSockaddrIn(u64, u64, ::duetos::net::Ipv4Address, u16)
{
    return true;
}
bool ReadSockaddrIn6(u64, u64, ::duetos::net::Ipv6Address&, u16&)
{
    return true;
}
bool WriteSockaddrIn6(u64, u64, const ::duetos::net::Ipv6Address&, u16)
{
    return true;
}
bool ReadSockaddrUn(u64, u64, char*, u32*)
{
    return true;
}
bool WriteSockaddrUn(u64, u64, const char*, u32)
{
    return true;
}
u32 DequeueScmRights(::duetos::net::SocketRef, core::LinuxFdTransfer*, u32)
{
    return 0;
}
#include "lst_result.inc"
} // namespace
#include "lst_fd_read.inc"
#include "lst_fd_write.inc"
#include "lst_recv_from.inc"
#include "lst_recv_msg.inc"
#include "lst_send_buffer.inc"

namespace
{
i64 RecvMsg()
{
    LinuxMsghdr header{};
    return RecvMsgSocket(nullptr, 1, reinterpret_cast<u64>(&header), 0, false);
}
i64 Send()
{
    const u8 data[4] = {};
    return SendBufferToSocket(1, data, sizeof(data), 0, 0, 0, false);
}
i64 Write()
{
    const u8 data[4] = {};
    return SocketFdWrite(1, reinterpret_cast<u64>(data), sizeof(data), false);
}

// Every call that can wait, for one kind of socket.
void Check(u16 type, u16 family)
{
    g_type = type;
    g_family = family;
    for (const i64 result : {-110, -11, -107, 0, 4})
    {
        g_result = result;
        const i64 want = result == -110 ? -11 : result;
        EXPECT_EQ(SocketFdRead(1, 0x1000, 64, false), want);
        EXPECT_EQ(RecvFromSocket(1, 0x1000, 64, 0, 0, 0, false), want);
        EXPECT_EQ(RecvMsg(), want);
        // Only a stream send waits for the other side.
        if (type == ::duetos::net::kSocketTypeStream)
        {
            EXPECT_EQ(Send(), want);
            EXPECT_EQ(Write(), want);
        }
    }
}
} // namespace

void CheckAll()
{
    using namespace ::duetos::net;
    for (const u16 family : {kAfInet, kAfInet6, kAfUnix})
    {
        Check(static_cast<u16>(kSocketTypeDgram), family);
        Check(static_cast<u16>(kSocketTypeStream), family);
    }
}
} // namespace duetos::subsystems::linux::internal

int main()
{
    duetos::subsystems::linux::internal::CheckAll();
    return duetos_host_test::finish_main("linux_socket_timeout");
}
