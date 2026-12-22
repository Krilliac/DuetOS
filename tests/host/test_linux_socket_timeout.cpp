// Host test (m-usb-input): what a Linux program reads when SO_RCVTIMEO runs
// out. The socket layer says -110 to every caller (Winsock turns it into
// WSAETIMEDOUT); recv(2) says EAGAIN. SocketFdRead, the read(2) handler of a
// socket, is compiled verbatim from syscall_socket.cpp.

#include "host_test_helper.h"

#include "net/socket.h"
#include "subsystems/linux/syscall_internal.h"

#include <initializer_list>

namespace
{
duetos::u16 g_type = 0;
duetos::i64 g_result = 0;
} // namespace

namespace duetos::mm
{
bool CopyToUser(void*, const void*, u64)
{
    return true;
}
} // namespace duetos::mm

namespace duetos::net
{
u16 SocketTypeOf(u32)
{
    return g_type;
}
u16 SocketFamilyOf(u32)
{
    return kSocketDomainInet;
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

namespace duetos::subsystems::linux::internal
{
#include "lst_result.inc"
#include "lst_fd_read.inc"
} // namespace duetos::subsystems::linux::internal

int main()
{
    using duetos::subsystems::linux::internal::SocketFdRead;
    for (const duetos::u32 type : {duetos::net::kSocketTypeDgram, duetos::net::kSocketTypeStream})
    {
        g_type = static_cast<duetos::u16>(type);
        g_result = -110;
        EXPECT_EQ(SocketFdRead(1, 0x1000, 64, false), duetos::i64(-11));
        for (const duetos::i64 other : {-11, -107, 0, 5})
        {
            g_result = other;
            EXPECT_EQ(SocketFdRead(1, 0x1000, 64, false), other);
        }
    }
    return duetos_host_test::finish_main("linux_socket_timeout");
}
