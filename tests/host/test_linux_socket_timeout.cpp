// Host test (m-usb-input): what a Linux program reads when SO_SNDTIMEO runs
// out. The socket layer says -110 to every caller (Winsock turns it into
// WSAETIMEDOUT); send(2) says EAGAIN. The bodies of write and the shared send
// are compiled verbatim from syscall_socket.cpp. The receive side, where
// SO_RCVTIMEO ends read, recvfrom and recvmsg the same way, runs on the whole
// file in test_linux_recv_flags.

#include "host_test_helper.h"

#include "net/dgram_stage.h"
#include "net/socket.h"
#include "net/stack.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"
#include "subsystems/linux/syscall_socket.h"

#include <cstring>
#include <initializer_list>
#include <vector>

namespace
{
duetos::u16 g_type = 0;
duetos::u16 g_family = 0;
duetos::i64 g_result = 0;
duetos::u32 g_send_cap = 0; // CheckKernelSend
duetos::u32 g_sends_left = 0;
std::vector<duetos::u8> g_stream;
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
i64 SocketSendStream(u32, const u8* data, u32 len)
{
    if (g_send_cap != 0)
    {
        // Takes `g_send_cap` bytes a call and then answers g_result.
        if (g_sends_left == 0)
            return g_result;
        --g_sends_left;
        const u32 taken = len < g_send_cap ? len : g_send_cap;
        g_stream.insert(g_stream.end(), data, data + taken);
        return taken;
    }
    return g_result;
}
i64 SocketSendStreamNonblocking(u32, const u8*, u32)
{
    return g_result;
}
} // namespace duetos::net

namespace duetos::subsystems::linux::internal
{
namespace
{
#include "lst_types.inc"
bool ReadSockaddrIn(u64, u64, ::duetos::net::Ipv4Address&, u16&)
{
    return true;
}
bool ReadSockaddrIn6(u64, u64, ::duetos::net::Ipv6Address&, u16&)
{
    return true;
}
bool ReadSockaddrUn(u64, u64, char*, u32*)
{
    return true;
}
#include "lst_result.inc"
} // namespace
#include "lst_fd_write.inc"
#include "lst_send_buffer.inc"
#include "lst_send_kernel.inc"

namespace
{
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

// Only a stream send waits for the other side.
void Check(u16 family)
{
    g_type = static_cast<u16>(::duetos::net::kSocketTypeStream);
    g_family = family;
    for (const i64 result : {-110, -11, -107, 0, 4})
    {
        g_result = result;
        const i64 want = result == -110 ? -11 : result;
        EXPECT_EQ(Send(), want);
        EXPECT_EQ(Write(), want);
    }
}
} // namespace

// sendfile hands over a kernel buffer; a blocking send goes on until it is gone.
void CheckKernelSend()
{
    const u8 data[7] = {1, 2, 3, 4, 5, 6, 7};
    const auto send = [&](u32 calls, i64 result)
    {
        g_type = static_cast<u16>(::duetos::net::kSocketTypeStream);
        g_send_cap = 3;
        g_sends_left = calls;
        g_result = result;
        g_stream.clear();
        const i64 sent = SocketFdSendKernel(1, data, sizeof(data), false);
        g_send_cap = 0;
        return sent;
    };
    EXPECT_EQ(send(9, -32), 7);
    EXPECT_TRUE(g_stream == std::vector<u8>(data, data + 7));
    EXPECT_EQ(send(2, -32), 6);
    EXPECT_EQ(send(2, 0), 6);
    EXPECT_EQ(send(0, -32), -32);
    EXPECT_EQ(send(0, -110), -11);
    g_result = 5; // a non-blocking send is asked once
    EXPECT_EQ(SocketFdSendKernel(1, data, sizeof(data), true), 5);
}

void CheckAll()
{
    CheckKernelSend();
    using namespace ::duetos::net;
    for (const u16 family : {kAfInet, kAfInet6, kAfUnix})
        Check(family);
}
} // namespace duetos::subsystems::linux::internal

int main()
{
    duetos::subsystems::linux::internal::CheckAll();
    return duetos_host_test::finish_main("linux_socket_timeout");
}
