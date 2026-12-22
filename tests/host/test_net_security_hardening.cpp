// Covers:
//   - kernel/net/tcp_segment.cpp, kernel/net/tcp_cubic.cpp (C1, H4, M3)
//   - kernel/net/tls.cpp, kernel/net/tls_socket.cpp (C2, M4)
//   - kernel/net/ipv6.cpp (C3, L1)
//   - kernel/net/firewall.cpp (H1)
//   - kernel/net/cookies.cpp (H2)
//   - kernel/net/http.cpp (H3)
//   - kernel/net/socket.cpp (H4, H5)
//   - kernel/net/stack.cpp, kernel/net/parsers_rust/src/lib.rs (H5, M1, M2, L1)
//   - kernel/net/wireless/{beacon,eapol,fourway,gcmp,mlme,wdev,wnetif}.cpp (H6, L1)

#include "core/boot_cmdline.h"
#include "crypto/aes.h"
#include "crypto/aes_keywrap.h"
#include "debug/probes.h"
#include "drivers/net/net.h"
#include "drivers/video/notify.h"
#include "parsers_rust.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "ipc/pipe_pool.h"
#include "net/cookies.h"
#include "net/firewall.h"
#include "net/http.h"
#include "net/ipv6.h"
#include "net/socket.h"
#include "net/stack.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "net/tls.h"
#include "net/tls_socket.h"
#include "net/wifi.h"
#include "net/wireless/beacon.h"
#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/gcmp.h"
#include "net/wireless/mlme.h"
#include "net/wireless/test/fake_ap.h"
#include "net/wireless/wdev.h"
#include "net/wireless/wnetif.h"
#include "sched/sched.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>

// -----------------------------------------------------------------
// Hosted kernel stubs (stateful 16-slot pipe pool + mock FAT32 file
// + probe counter + deterministic-but-advancing CSPRNG).
// -----------------------------------------------------------------
namespace
{

constexpr duetos::u32 kMockPipeCap = 16;

struct MockPipe
{
    bool in_use = false;
    bool read_open = false;
    bool write_open = false;
};

MockPipe g_mock_pipes[kMockPipeCap] = {};

duetos::u32 MockPipeActiveCount()
{
    duetos::u32 count = 0;
    for (duetos::u32 i = 0; i < kMockPipeCap; ++i)
    {
        if (g_mock_pipes[i].in_use)
            ++count;
    }
    return count;
}

void MockPipeReset()
{
    for (duetos::u32 i = 0; i < kMockPipeCap; ++i)
        g_mock_pipes[i] = {};
}

// In-memory COOKIES.TXT backing for CookieJarLoad / CookieJarSave tests.
char g_mock_cookie_file[8192] = {};
duetos::u64 g_mock_cookie_len = 0;
bool g_mock_cookie_exists = false;
duetos::fs::fat32::Volume g_mock_fat_vol = {};

std::atomic<duetos::u32> g_selftest_probe_fails{0};

duetos::u8 TestNonZeroRandByte()
{
    return 0x5Au;
}

} // namespace

namespace duetos::drivers::net
{
u64 NicCount()
{
    return 0;
}
bool NicSnapshot(u64, NicInfo*)
{
    return false;
}
} // namespace duetos::drivers::net

namespace duetos::net
{
void WifiInit() {}
} // namespace duetos::net

namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
void SchedYield() {}
void WaitQueueBlock(WaitQueue*) {}
bool WaitQueueBlockTimeout(WaitQueue*, u64)
{
    return false;
}
Task* WaitQueueWakeOne(WaitQueue*)
{
    return nullptr;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 observed,
                                                                         u64)
{
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE) != observed ? WaitQueueBlockResult::SequenceChanged
                                                                   : WaitQueueBlockResult::TimedOut;
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
} // namespace duetos::sched

namespace duetos::ipc
{
i32 PipeAlloc()
{
    for (u32 i = 0; i < kMockPipeCap; ++i)
    {
        if (!g_mock_pipes[i].in_use)
        {
            g_mock_pipes[i].in_use = true;
            g_mock_pipes[i].read_open = true;
            g_mock_pipes[i].write_open = true;
            return static_cast<i32>(i);
        }
    }
    return -1;
}
i64 PipeRead(u32, u64, u64)
{
    return -1;
}
i64 PipeWrite(u32, u64, u64)
{
    return -1;
}
i64 PipeReadKernel(u32, u8*, u64)
{
    return -1;
}
i64 PipeWriteKernel(u32, const u8*, u64)
{
    return -1;
}
// Non-blocking loopback stream send/recv: an idle mock ring would block.
i64 PipeTryReadKernel(u32, u8*, u64)
{
    return kPipeErrWouldBlock;
}
i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    std::abort(); // nothing here uses MSG_PEEK
}
i64 PipeTryWriteKernel(u32, const u8*, u64)
{
    return kPipeErrWouldBlock;
}
void PipeReleaseRead(u32 idx)
{
    if (idx >= kMockPipeCap || !g_mock_pipes[idx].in_use)
        return;
    g_mock_pipes[idx].read_open = false;
    if (!g_mock_pipes[idx].read_open && !g_mock_pipes[idx].write_open)
        g_mock_pipes[idx].in_use = false;
}
void PipeReleaseWrite(u32 idx)
{
    if (idx >= kMockPipeCap || !g_mock_pipes[idx].in_use)
        return;
    g_mock_pipes[idx].write_open = false;
    if (!g_mock_pipes[idx].read_open && !g_mock_pipes[idx].write_open)
        g_mock_pipes[idx].in_use = false;
}
bool PipeReadReady(u32)
{
    return false;
}
bool PipeWriteReady(u32)
{
    return false;
}
void PipePollTokens(u32, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
}
bool PipeWritersGone(u32)
{
    return true;
}
} // namespace duetos::ipc

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kBootSelftestFail)
        g_selftest_probe_fails.fetch_add(1, std::memory_order_relaxed);
}
} // namespace duetos::debug

namespace duetos::core
{
u64 RandomU64()
{
    static u64 s = 0x9E3779B97F4A7C15ull;
    s = s * 6364136223846793005ull + 1442695040888963407ull;
    return s;
}
void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr || len == 0u)
        return;
    auto* p = static_cast<u8*>(buf);
    u64 i = 0;
    while (i < len)
    {
        const u64 r = RandomU64();
        for (u32 b = 0; b < 8u && i < len; ++b, ++i)
            p[i] = static_cast<u8>((r >> (b * 8u)) & 0xFFu);
    }
}
// false: the boot-clock-only pool that key consumers must refuse.
static bool g_pool_seeded = true;
// The pool becomes seeded right after the next question about it.
static bool g_seed_after_next_ask = false;
bool RandomIsSeeded()
{
    const bool now = g_pool_seeded;
    g_pool_seeded = g_pool_seeded || g_seed_after_next_ask;
    g_seed_after_next_ask = false;
    return now;
}
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
} // namespace duetos::core

namespace duetos::drivers::video
{
void NotifyShowKind(const char*, NotifyKind) {}
} // namespace duetos::drivers::video

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return (index == 0) ? &g_mock_fat_vol : nullptr;
}
bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v == nullptr || path == nullptr || !g_mock_cookie_exists)
        return false;
    if (std::strcmp(path, "COOKIES.TXT") != 0)
        return false;
    if (out != nullptr)
    {
        *out = {};
        out->size_bytes = static_cast<u32>(g_mock_cookie_len);
    }
    return true;
}
i64 Fat32ReadFile(const Volume* v, const DirEntry*, void* out, u64 max)
{
    if (v == nullptr || out == nullptr || !g_mock_cookie_exists)
        return -1;
    const u64 n = (g_mock_cookie_len < max) ? g_mock_cookie_len : max;
    std::memcpy(out, g_mock_cookie_file, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}
bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr || std::strcmp(path, "COOKIES.TXT") != 0)
        return false;
    g_mock_cookie_exists = false;
    g_mock_cookie_len = 0;
    return true;
}
i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (v == nullptr || path == nullptr || buf == nullptr || std::strcmp(path, "COOKIES.TXT") != 0)
        return -1;
    if (len > sizeof(g_mock_cookie_file))
        return -1;
    std::memcpy(g_mock_cookie_file, buf, static_cast<std::size_t>(len));
    g_mock_cookie_len = len;
    g_mock_cookie_exists = true;
    return static_cast<i64>(len);
}
// CookieJarSave's staged replace (w3u-d5 BS36): commits straight to the mock.
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char*,
                                                   const void* buf, u64 len)
{
    if (v == nullptr || final_path == nullptr || std::strcmp(final_path, "COOKIES.TXT") != 0 ||
        (buf == nullptr && len != 0) || len > sizeof(g_mock_cookie_file))
        return Fat32ReplaceStatus::Invalid;
    if (len != 0)
        std::memcpy(g_mock_cookie_file, buf, static_cast<std::size_t>(len));
    g_mock_cookie_len = len;
    g_mock_cookie_exists = true;
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace
{

using namespace duetos;
using namespace duetos::net;

constexpr MacAddress kHostMac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}};
constexpr MacAddress kPeerMac{{0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC}};
constexpr Ipv4Address kHostIp{{10, 0, 2, 15}};
constexpr Ipv4Address kPeerIp{{10, 0, 2, 2}};

struct TxRecorder
{
    u32 total = 0;
    u32 tcp_count = 0;
    u32 tcp_rst_count = 0;
    u32 icmp_reply_count = 0;
    u32 ipv6_tx_count = 0;
    u32 dhcp_tx_count = 0;
    u32 max_tcp_hdr_len = 0;
    u32 last_tcp_seq = 0;
    u32 last_tcp_ack = 0;
    u8 last_tcp_flags = 0;
    u32 dhcp_xids[4] = {};
    u8 last_tcp_opts[40] = {};
    u32 last_tcp_opt_len = 0;
};

TxRecorder g_tx{};

bool RecordTx(void* raw, u32, const void* frame, u64 len)
{
    auto* r = static_cast<TxRecorder*>(raw);
    const auto* b = static_cast<const u8*>(frame);
    ++r->total;
    if (b == nullptr || len < 14)
        return true;

    const u16 ethertype = static_cast<u16>((static_cast<u16>(b[12]) << 8) | b[13]);
    if (ethertype == 0x86DDu)
    {
        ++r->ipv6_tx_count;
        return true;
    }
    if (ethertype != 0x0800u || len < 34)
        return true;

    const u32 ihl = static_cast<u32>(b[14] & 0x0Fu) * 4u;
    const u8 proto = b[23];
    if (ihl < 20 || len < 14 + ihl)
        return true;

    if (proto == 1 && len >= 14 + ihl + 8 && b[14 + ihl] == 0)
    {
        ++r->icmp_reply_count;
    }
    else if (proto == 17 && len >= 14 + ihl + 8)
    {
        const u16 dst_port = static_cast<u16>((static_cast<u16>(b[14 + ihl + 2]) << 8) | b[14 + ihl + 3]);
        if (dst_port == 67 && len >= 14 + ihl + 8 + 8)
        {
            const u32 off = 14 + ihl + 8 + 4;
            const u32 xid = (static_cast<u32>(b[off]) << 24) | (static_cast<u32>(b[off + 1]) << 16) |
                            (static_cast<u32>(b[off + 2]) << 8) | static_cast<u32>(b[off + 3]);
            if (r->dhcp_tx_count < 4)
                r->dhcp_xids[r->dhcp_tx_count] = xid;
            ++r->dhcp_tx_count;
        }
    }
    else if (proto == 6 && len >= 14 + ihl + 20)
    {
        const u32 off = 14 + ihl;
        const u32 doff = static_cast<u32>(b[off + 12] >> 4) * 4u;
        ++r->tcp_count;
        if (doff > r->max_tcp_hdr_len)
            r->max_tcp_hdr_len = doff;
        r->last_tcp_seq = (static_cast<u32>(b[off + 4]) << 24) | (static_cast<u32>(b[off + 5]) << 16) |
                          (static_cast<u32>(b[off + 6]) << 8) | static_cast<u32>(b[off + 7]);
        r->last_tcp_ack = (static_cast<u32>(b[off + 8]) << 24) | (static_cast<u32>(b[off + 9]) << 16) |
                          (static_cast<u32>(b[off + 10]) << 8) | static_cast<u32>(b[off + 11]);
        r->last_tcp_flags = b[off + 13];
        if ((r->last_tcp_flags & 0x04u) != 0)
            ++r->tcp_rst_count;
        if (doff > 20 && doff <= 60 && len >= off + doff)
        {
            r->last_tcp_opt_len = doff - 20;
            std::memcpy(r->last_tcp_opts, b + off + 20, r->last_tcp_opt_len);
        }
        else
        {
            r->last_tcp_opt_len = 0;
        }
    }
    return true;
}

u16 ComputeL4Checksum(Ipv4Address src_ip, Ipv4Address dst_ip, u8 proto, const u8* l4, u32 l4_len)
{
    u32 sum = 0;
    sum += (static_cast<u32>(src_ip.octets[0]) << 8) | src_ip.octets[1];
    sum += (static_cast<u32>(src_ip.octets[2]) << 8) | src_ip.octets[3];
    sum += (static_cast<u32>(dst_ip.octets[0]) << 8) | dst_ip.octets[1];
    sum += (static_cast<u32>(dst_ip.octets[2]) << 8) | dst_ip.octets[3];
    sum += proto;
    sum += l4_len;
    for (u32 i = 0; i + 1 < l4_len; i += 2)
        sum += (static_cast<u32>(l4[i]) << 8) | l4[i + 1];
    if ((l4_len & 1u) != 0)
        sum += static_cast<u32>(l4[l4_len - 1]) << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    const u16 res = static_cast<u16>(~sum & 0xFFFFu);
    return (proto == 17 && res == 0) ? 0xFFFFu : res;
}

u64 BuildTcpFrame(u8* frame, u64 cap, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port, u32 seq,
                  u32 ack, u8 flags, const u8* opts, u32 opt_len, const u8* payload, u32 payload_len,
                  u16 override_cksum = 0, bool use_override = false)
{
    const u32 tcp_len = 20 + opt_len + payload_len;
    const u64 total = 14 + 20 + tcp_len;
    if (cap < total)
        return 0;
    std::memset(frame, 0, static_cast<std::size_t>(total));
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, kPeerMac.octets, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    u8* ip = frame + 14;
    ip[0] = 0x45;
    const u16 ip_len = static_cast<u16>(20 + tcp_len);
    ip[2] = static_cast<u8>(ip_len >> 8);
    ip[3] = static_cast<u8>(ip_len & 0xFF);
    ip[8] = 64;
    ip[9] = 6;
    std::memcpy(ip + 12, src_ip.octets, 4);
    std::memcpy(ip + 16, dst_ip.octets, 4);
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = static_cast<u8>(ip_ck >> 8);
    ip[11] = static_cast<u8>(ip_ck & 0xFF);

    u8* tcp = ip + 20;
    tcp[0] = static_cast<u8>(src_port >> 8);
    tcp[1] = static_cast<u8>(src_port & 0xFF);
    tcp[2] = static_cast<u8>(dst_port >> 8);
    tcp[3] = static_cast<u8>(dst_port & 0xFF);
    tcp[4] = static_cast<u8>(seq >> 24);
    tcp[5] = static_cast<u8>(seq >> 16);
    tcp[6] = static_cast<u8>(seq >> 8);
    tcp[7] = static_cast<u8>(seq & 0xFF);
    tcp[8] = static_cast<u8>(ack >> 24);
    tcp[9] = static_cast<u8>(ack >> 16);
    tcp[10] = static_cast<u8>(ack >> 8);
    tcp[11] = static_cast<u8>(ack & 0xFF);
    tcp[12] = static_cast<u8>(((20 + opt_len) / 4) << 4);
    tcp[13] = flags;
    tcp[14] = 0x7F;
    tcp[15] = 0xFF;
    if (opts != nullptr && opt_len > 0)
        std::memcpy(tcp + 20, opts, opt_len);
    if (payload != nullptr && payload_len > 0)
        std::memcpy(tcp + 20 + opt_len, payload, payload_len);

    const u16 ck = use_override ? override_cksum : ComputeL4Checksum(src_ip, dst_ip, 6, tcp, tcp_len);
    tcp[16] = static_cast<u8>(ck >> 8);
    tcp[17] = static_cast<u8>(ck & 0xFF);
    return total;
}

u64 BuildUdpFrame(u8* frame, u64 cap, Ipv4Address src_ip, Ipv4Address dst_ip, u16 src_port, u16 dst_port,
                  const u8* payload, u32 payload_len, u16 frag_field = 0, u16 override_cksum = 0,
                  bool use_override = false)
{
    const u32 udp_len = 8 + payload_len;
    const u64 total = 14 + 20 + udp_len;
    if (cap < total)
        return 0;
    std::memset(frame, 0, static_cast<std::size_t>(total));
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, kPeerMac.octets, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    u8* ip = frame + 14;
    ip[0] = 0x45;
    const u16 ip_len = static_cast<u16>(20 + udp_len);
    ip[2] = static_cast<u8>(ip_len >> 8);
    ip[3] = static_cast<u8>(ip_len & 0xFF);
    ip[6] = static_cast<u8>(frag_field >> 8);
    ip[7] = static_cast<u8>(frag_field & 0xFF);
    ip[8] = 64;
    ip[9] = 17;
    std::memcpy(ip + 12, src_ip.octets, 4);
    std::memcpy(ip + 16, dst_ip.octets, 4);
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = static_cast<u8>(ip_ck >> 8);
    ip[11] = static_cast<u8>(ip_ck & 0xFF);

    u8* udp = ip + 20;
    udp[0] = static_cast<u8>(src_port >> 8);
    udp[1] = static_cast<u8>(src_port & 0xFF);
    udp[2] = static_cast<u8>(dst_port >> 8);
    udp[3] = static_cast<u8>(dst_port & 0xFF);
    udp[4] = static_cast<u8>(udp_len >> 8);
    udp[5] = static_cast<u8>(udp_len & 0xFF);
    if (payload != nullptr && payload_len > 0)
        std::memcpy(udp + 8, payload, payload_len);
    const u16 ck = use_override ? override_cksum : ComputeL4Checksum(src_ip, dst_ip, 17, udp, udp_len);
    udp[6] = static_cast<u8>(ck >> 8);
    udp[7] = static_cast<u8>(ck & 0xFF);
    return total;
}

u64 BuildIcmpEchoFrame(u8* frame, u64 cap, Ipv4Address src_ip, Ipv4Address dst_ip, u16 id, u16 seq,
                       bool corrupt_cksum = false)
{
    constexpr u32 kIcmpLen = 12;
    const u64 total = 14 + 20 + kIcmpLen;
    if (cap < total)
        return 0;
    std::memset(frame, 0, static_cast<std::size_t>(total));
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, kPeerMac.octets, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    u8* ip = frame + 14;
    ip[0] = 0x45;
    ip[2] = 0;
    ip[3] = static_cast<u8>(20 + kIcmpLen);
    ip[8] = 64;
    ip[9] = 1;
    std::memcpy(ip + 12, src_ip.octets, 4);
    std::memcpy(ip + 16, dst_ip.octets, 4);
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = static_cast<u8>(ip_ck >> 8);
    ip[11] = static_cast<u8>(ip_ck & 0xFF);

    u8* icmp = ip + 20;
    icmp[0] = 8; // Echo Request
    icmp[1] = 0;
    icmp[4] = static_cast<u8>(id >> 8);
    icmp[5] = static_cast<u8>(id & 0xFF);
    icmp[6] = static_cast<u8>(seq >> 8);
    icmp[7] = static_cast<u8>(seq & 0xFF);
    icmp[8] = 'P';
    icmp[9] = 'I';
    icmp[10] = 'N';
    icmp[11] = 'G';
    u16 ck = Ipv4HeaderChecksum(icmp, kIcmpLen);
    if (corrupt_cksum)
        ck ^= 0x00FFu;
    icmp[2] = static_cast<u8>(ck >> 8);
    icmp[3] = static_cast<u8>(ck & 0xFF);
    return total;
}

u64 BuildArpFrame(u8* frame, u64 cap, u16 opcode, MacAddress sha, Ipv4Address spa, MacAddress tha, Ipv4Address tpa)
{
    constexpr u64 kTotal = 14 + 28;
    if (cap < kTotal)
        return 0;
    std::memset(frame, 0, kTotal);
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, sha.octets, 6);
    frame[12] = 0x08;
    frame[13] = 0x06;
    u8* a = frame + 14;
    a[0] = 0x00;
    a[1] = 0x01; // Ethernet
    a[2] = 0x08;
    a[3] = 0x00; // IPv4
    a[4] = 6;
    a[5] = 4;
    a[6] = static_cast<u8>(opcode >> 8);
    a[7] = static_cast<u8>(opcode & 0xFF);
    std::memcpy(a + 8, sha.octets, 6);
    std::memcpy(a + 14, spa.octets, 4);
    std::memcpy(a + 18, tha.octets, 6);
    std::memcpy(a + 24, tpa.octets, 4);
    return kTotal;
}

NetInterfaceBinding g_binding{};
bool g_stack_inited = false;

void ResetNetStackForTest()
{
    if (g_binding.generation != 0)
    {
        (void)NetStackUnbindInterface(g_binding, 100);
        g_binding = {};
    }
    if (!g_stack_inited)
    {
        NetStackInit();
        g_stack_inited = true;
    }
    g_tx = {};
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, kHostIp, RecordTx, &g_tx, &g_binding));
    ArpInsert(0, kPeerIp, kPeerMac);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    firewall::ConntrackReset();
}

// -----------------------------------------------------------------
// C1: TCP BuildOptions stack overflow when Timestamps + 4 SACK blocks
// -----------------------------------------------------------------
void TestC1TcpOptionsSackOverflow()
{
    // Direct unit check on BuildOptions into a 40-byte stack buffer (ASan catches any byte > 40).
    tcp::internal::Tcb t{};
    t.peer_supports_timestamps = true;
    t.peer_supports_sack = true;
    t.ts_recent = 0x12345678u;
    for (u32 i = 0; i < 4; ++i)
    {
        t.oo_ranges[i] = {1000u + i * 200u, 1100u + i * 200u};
    }
    t.oo_count = 4;
    u8 opts[40] = {};
    const u32 opt_len = tcp::internal::BuildOptions(t, 0x10u /*ACK*/, opts);
    EXPECT_TRUE(opt_len <= 40u);
    EXPECT_EQ(opt_len % 4u, 0u);
    // 12B TS + 2B NOP + 26B SACK (3 blocks) = 40 bytes.
    EXPECT_EQ(opt_len, 40u);
    EXPECT_EQ(opts[14], 5u);  // SACK kind
    EXPECT_EQ(opts[15], 26u); // 2 + 3*8 = 26 (never 34)

    // Wire-level regression: SYN with TS + SACK-Permitted, complete handshake,
    // inject 4 disjoint OOO segments, verify every emitted TCP header <= 60B.
    ResetNetStackForTest();
    const tcp::TcbId lid = tcp::Listen(0, kHostIp, 44100, 4);
    EXPECT_NE(lid, 0u);

    const u8 syn_opts[20] = {
        2, 4,  0x05, 0xB4,                                  // MSS = 1460
        4, 2,                                               // SACK-Permitted
        1, 1,                                               // NOPs
        8, 10, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0, // Timestamps
        1, 1,                                               // Padding
    };
    u8 frame[256];
    u64 flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 51100, 44100, 1000, 0, 0x02u, syn_opts,
                             sizeof(syn_opts), nullptr, 0);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_tx.last_tcp_flags & 0x12u, 0x12u); // SYN|ACK
    const u32 srv_seq = g_tx.last_tcp_seq;

    flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 51100, 44100, 1001, srv_seq + 1, 0x10u, nullptr, 0,
                         nullptr, 0);
    NetStackInjectRx(0, frame, flen);

    const u8 payload[16] = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P'};
    for (u32 i = 0; i < 4; ++i)
    {
        const u32 ooo_seq = 1001u + 100u + i * 100u;
        flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 51100, 44100, ooo_seq, srv_seq + 1, 0x10u, nullptr,
                             0, payload, sizeof(payload));
        NetStackInjectRx(0, frame, flen);
    }
    EXPECT_TRUE(g_tx.max_tcp_hdr_len <= 60u);
    EXPECT_EQ(g_tx.last_tcp_opt_len, 40u);
    tcp::Close(lid);
}

// -----------------------------------------------------------------
// C2: TLS Certificate substitution & handshake state-machine order
// M4: TLS ConnectionDecryptApp tamper is fatal (State::Failed)
// -----------------------------------------------------------------
constexpr u8 kTestCertDer[] = {
    0x30, 0x82, 0x01, 0x76, 0x30, 0x82, 0x01, 0x20, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x1b, 0x48, 0x64, 0xbd,
    0x57, 0xc1, 0x2e, 0xc5, 0x74, 0x7b, 0x19, 0xe7, 0x15, 0x7b, 0x8b, 0xcd, 0x8e, 0xea, 0xd8, 0x28, 0x30, 0x0d, 0x06,
    0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x74, 0x6c, 0x73, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b, 0x2e,
    0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x36,
    0x30, 0x31, 0x31, 0x32, 0x30, 0x36, 0x31, 0x34, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30, 0x35, 0x32, 0x39, 0x31, 0x32,
    0x30, 0x36, 0x31, 0x34, 0x5a, 0x30, 0x23, 0x31, 0x21, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x18, 0x74,
    0x6c, 0x73, 0x2d, 0x6c, 0x6f, 0x6f, 0x70, 0x62, 0x61, 0x63, 0x6b, 0x2e, 0x64, 0x75, 0x65, 0x74, 0x6f, 0x73, 0x2e,
    0x74, 0x65, 0x73, 0x74, 0x30, 0x5c, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00, 0x03, 0x4b, 0x00, 0x30, 0x48, 0x02, 0x41, 0x00, 0xd3, 0x1d, 0x5f, 0x09, 0x6c, 0x6c, 0xd0, 0xe7, 0x37,
    0x5a, 0x4b, 0x4b, 0x19, 0xad, 0x05, 0x98, 0xa9, 0x6d, 0xa8, 0x59, 0xec, 0x71, 0x40, 0x8e, 0x93, 0xa6, 0x6d, 0x64,
    0xfa, 0xf3, 0xa7, 0xd2, 0xfb, 0x7e, 0x6b, 0xb0, 0x8c, 0x90, 0x7e, 0xf7, 0x7e, 0xdc, 0xd3, 0x2d, 0x1b, 0xec, 0xc9,
    0xcd, 0x82, 0x1a, 0xce, 0x40, 0xc2, 0xcc, 0xfc, 0x21, 0x6f, 0xe2, 0x24, 0xbb, 0xa5, 0x92, 0x5b, 0x13, 0x02, 0x03,
    0x01, 0x00, 0x01, 0xa3, 0x2c, 0x30, 0x2a, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30,
    0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x02, 0x5f, 0x61, 0x8b, 0x4b, 0xb2, 0x3c, 0xc3, 0x48,
    0x16, 0x8d, 0xc0, 0xef, 0xab, 0x53, 0x1e, 0x9a, 0xa2, 0x54, 0x9a, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x41, 0x00, 0x6a, 0x8d, 0xca, 0xb2, 0x1f, 0x42, 0xb2, 0x41, 0x58,
    0x12, 0xd4, 0xde, 0xe3, 0xbf, 0x36, 0xe5, 0xb5, 0x0b, 0xff, 0x9a, 0xfe, 0xd1, 0xcf, 0x31, 0x4d, 0x2a, 0x1b, 0xff,
    0xf5, 0x2d, 0x62, 0xa0, 0xde, 0x65, 0x18, 0x09, 0xfe, 0x2b, 0xcd, 0x8c, 0xce, 0x3b, 0xef, 0x68, 0x31, 0xb0, 0x44,
    0x6d, 0x64, 0x66, 0x4c, 0x6e, 0xf1, 0x02, 0x85, 0x2c, 0xfb, 0x2b, 0xb2, 0xf6, 0xd7, 0x46, 0xc2, 0x3a};

u32 AppendTlsHs(u8* out, u32 cap, u8 hs_type, const u8* body, u32 body_len)
{
    if (cap < 4 + body_len)
        return 0;
    out[0] = hs_type;
    out[1] = static_cast<u8>((body_len >> 16) & 0xFF);
    out[2] = static_cast<u8>((body_len >> 8) & 0xFF);
    out[3] = static_cast<u8>(body_len & 0xFF);
    if (body != nullptr && body_len > 0)
        std::memcpy(out + 4, body, body_len);
    return 4 + body_len;
}

u32 BuildServerHelloBody(u8* body, u32 cap)
{
    if (cap < 38)
        return 0;
    u32 o = 0;
    body[o++] = 0x03;
    body[o++] = 0x03; // TLS 1.2
    for (u32 i = 0; i < 32; ++i)
        body[o++] = static_cast<u8>(0xB0u + i);
    body[o++] = 0x00; // session_id_len = 0
    body[o++] = 0x00;
    body[o++] = 0x9C; // TLS_RSA_WITH_AES_128_GCM_SHA256
    body[o++] = 0x00; // compression = null
    return o;
}

u32 BuildCertMsgBody(u8* body, u32 cap, const u8* cert, u32 cert_len)
{
    const u32 list_len = 3 + cert_len;
    if (cap < 3 + list_len)
        return 0;
    body[0] = static_cast<u8>((list_len >> 16) & 0xFF);
    body[1] = static_cast<u8>((list_len >> 8) & 0xFF);
    body[2] = static_cast<u8>(list_len & 0xFF);
    body[3] = static_cast<u8>((cert_len >> 16) & 0xFF);
    body[4] = static_cast<u8>((cert_len >> 8) & 0xFF);
    body[5] = static_cast<u8>(cert_len & 0xFF);
    std::memcpy(body + 6, cert, cert_len);
    return 3 + list_len;
}

struct DupCertMockServer
{
    u8 flight_out[2048] = {};
    u32 flight_len = 0;
    u32 consumed = 0;
    u32 writes_seen = 0;
};

i64 DupCertWrite(void* ctx, const u8*, u32 len)
{
    auto* s = static_cast<DupCertMockServer*>(ctx);
    ++s->writes_seen;
    return static_cast<i64>(len);
}

i64 DupCertRead(void* ctx, u8* buf, u32 len)
{
    auto* s = static_cast<DupCertMockServer*>(ctx);
    const u32 avail = s->flight_len - s->consumed;
    if (avail == 0)
        return 0;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, s->flight_out + s->consumed, take);
    s->consumed += take;
    return static_cast<i64>(take);
}

bool AcceptAllCerts(const u8*, u32, const u8* const*, const u32*, u32, const char*, void* ctx)
{
    auto* calls = static_cast<u32*>(ctx);
    if (calls != nullptr)
        ++(*calls);
    return true;
}

bool RejectAllCerts(const u8*, u32, const u8* const*, const u32*, u32, const char*, void*)
{
    return false;
}

void TestC2AndM4TlsHardening()
{
    // 1. Run built-in loopback TLS socket self-test (verifies valid path works with sync verifier).
    const u32 fails_before = g_selftest_probe_fails.load();
    tls::TlsSocketSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), fails_before);

    // Build reusable ServerHello + Certificate + ServerHelloDone messages.
    u8 sh_body[64];
    const u32 sh_body_len = BuildServerHelloBody(sh_body, sizeof(sh_body));
    u8 cert_body[512];
    const u32 cert_body_len = BuildCertMsgBody(cert_body, sizeof(cert_body), kTestCertDer, sizeof(kTestCertDer));

    // 2. Duplicate Certificate attack against TlsSocketHandshake:
    //    Server sends ServerHello -> Certificate #1 -> Certificate #2 -> ServerHelloDone.
    //    Even with an accept-all verifier, the second Certificate MUST be rejected
    //    before ClientKeyExchange is ever written (writes_seen == 1 = ClientHello only).
    {
        DupCertMockServer srv{};
        u8 hs[1200];
        u32 hs_len = 0;
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeServerHello, sh_body, sh_body_len);
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeCertificate, cert_body, cert_body_len);
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeCertificate, cert_body, cert_body_len);
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeServerHelloDone, nullptr, 0);
        srv.flight_len = tls::TlsWrapRecord(tls::kContentHandshake, hs, hs_len, srv.flight_out, sizeof(srv.flight_out));
        EXPECT_TRUE(srv.flight_len > 0u);

        u32 verify_calls = 0;
        tls::TlsSocketSetVerifier(AcceptAllCerts, &verify_calls);
        tls::TlsSocketState sock{};
        tls::TlsTransport tr{DupCertRead, DupCertWrite, &srv};
        u8 cr[tls::kClientRandomBytes] = {};
        u8 pms[tls::kPreMasterSecretBytes] = {0x03, 0x03};
        EXPECT_FALSE(tls::TlsSocketHandshake(&sock, tr, "tls-loopback.duetos.test", cr, pms));
        EXPECT_EQ(sock.conn.state, tls::State::Failed);
        EXPECT_EQ(srv.writes_seen, 1u); // ClientHello only; NEVER sent ClientKeyExchange!
        EXPECT_EQ(verify_calls, 1u);    // Verifier ran on Cert #1, rejected on duplicate Cert #2
        tls::TlsSocketSetVerifier(nullptr, nullptr);
    }

    // 3. Verifier rejection inside TlsSocketHandshake prevents committing server_rsa.
    {
        DupCertMockServer srv{};
        u8 hs[700];
        u32 hs_len = 0;
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeServerHello, sh_body, sh_body_len);
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeCertificate, cert_body, cert_body_len);
        hs_len += AppendTlsHs(hs + hs_len, sizeof(hs) - hs_len, tls::kHandshakeServerHelloDone, nullptr, 0);
        srv.flight_len = tls::TlsWrapRecord(tls::kContentHandshake, hs, hs_len, srv.flight_out, sizeof(srv.flight_out));

        tls::TlsSocketSetVerifier(RejectAllCerts, nullptr);
        tls::TlsSocketState sock{};
        tls::TlsTransport tr{DupCertRead, DupCertWrite, &srv};
        u8 cr[tls::kClientRandomBytes] = {};
        u8 pms[tls::kPreMasterSecretBytes] = {0x03, 0x03};
        EXPECT_FALSE(tls::TlsSocketHandshake(&sock, tr, "tls-loopback.duetos.test", cr, pms));
        EXPECT_EQ(sock.conn.state, tls::State::Failed);
        EXPECT_FALSE(sock.conn.server_cert_seen);
        EXPECT_EQ(srv.writes_seen, 1u);
        tls::TlsSocketSetVerifier(nullptr, nullptr);
    }

    // 4. Out-of-order handshake messages (Certificate before ServerHello).
    {
        tls::Connection c{};
        u8 cr[tls::kClientRandomBytes] = {};
        u8 pms[tls::kPreMasterSecretBytes] = {0x03, 0x03};
        u8 ch[256];
        const u32 ch_len = tls::ConnectionStart(&c, cr, pms, "example.com", ch, sizeof(ch));
        EXPECT_TRUE(ch_len > 0u);
        u8 hs[512];
        const u32 hs_len = AppendTlsHs(hs, sizeof(hs), tls::kHandshakeCertificate, cert_body, cert_body_len);
        u8 rec[600];
        const u32 rec_len = tls::TlsWrapRecord(tls::kContentHandshake, hs, hs_len, rec, sizeof(rec));
        u8 out[64];
        const u32 out_len = tls::ConnectionFeed(&c, rec, rec_len, out, sizeof(out), TestNonZeroRandByte);
        EXPECT_EQ(out_len, 0u);
        EXPECT_EQ(c.state, tls::State::Failed);
    }

    // 5. M4: Tampered ApplicationData record transitions Connection to State::Failed
    //    and rejects subsequent valid records.
    {
        tls::Connection c{};
        c.state = tls::State::Established;
        for (u32 i = 0; i < tls::kAesGcmKeyBytes; ++i)
            c.server_write_key[i] = static_cast<u8>(0x30u + i);
        for (u32 i = 0; i < tls::kAesGcmFixedIvBytes; ++i)
            c.server_iv_salt[i] = static_cast<u8>(0x90u + i);
        c.server_seq = 0;

        const u8 msg1[5] = {'H', 'E', 'L', 'L', 'O'};
        const u8 msg2[5] = {'W', 'O', 'R', 'L', 'D'};
        u8 rec1[128];
        u8 rec2[128];
        const u32 r1_len = tls::TlsEncryptRecord(c.server_write_key, c.server_iv_salt, 0, tls::kContentApplicationData,
                                                 msg1, sizeof(msg1), rec1, sizeof(rec1));
        const u32 r2_len = tls::TlsEncryptRecord(c.server_write_key, c.server_iv_salt, 1, tls::kContentApplicationData,
                                                 msg2, sizeof(msg2), rec2, sizeof(rec2));
        EXPECT_TRUE(r1_len > 0u);
        EXPECT_TRUE(r2_len > 0u);

        // Tamper tag byte of rec1.
        rec1[r1_len - 1] ^= 0x01u;
        u8 pt[64];
        u32 pt_len = 0;
        EXPECT_FALSE(tls::ConnectionDecryptApp(&c, rec1, r1_len, pt, sizeof(pt), &pt_len));
        EXPECT_EQ(c.state, tls::State::Failed);
        // Subsequent valid record must ALSO be rejected because state is now Failed.
        EXPECT_FALSE(tls::ConnectionDecryptApp(&c, rec2, r2_len, pt, sizeof(pt), &pt_len));
    }
}

// -----------------------------------------------------------------
// C3: IPv6 UDP/TCP must fail closed and never bypass IPv4 firewall
// -----------------------------------------------------------------
u32 g_ipv6_udp_hits = 0;
void OnIpv6TestUdp(u32, Ipv4Address, u16, u16, const void*, u64)
{
    ++g_ipv6_udp_hits;
}

void TestC3Ipv6L4FirewallBypass()
{
    ResetNetStackForTest();
    g_ipv6_udp_hits = 0;
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);

    EXPECT_TRUE(NetUdpBindRx(45123, OnIpv6TestUdp));
    const tcp::TcbId lid = tcp::Listen(0, kHostIp, 45124, 4);
    EXPECT_NE(lid, 0u);

    const Ipv6Address src6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
    const Ipv6Address dst6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};

    // Inject Ethernet + IPv6 + UDP to port 45123.
    {
        u8 frame[128] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 udp[12] = {};
        udp[0] = 0xC0;
        udp[1] = 0x01;
        udp[2] = static_cast<u8>(45123u >> 8);
        udp[3] = static_cast<u8>(45123u & 0xFFu);
        udp[4] = 0;
        udp[5] = 12;
        udp[8] = 'B';
        udp[9] = 'Y';
        udp[10] = 'P';
        udp[11] = '!';
        const u16 ck = Ipv6PseudoChecksum(src6, dst6, 17, udp, sizeof(udp));
        udp[6] = static_cast<u8>(ck >> 8);
        udp[7] = static_cast<u8>(ck & 0xFF);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, src6, dst6, 17, sizeof(udp), 64);
        std::memcpy(frame + 14 + hlen, udp, sizeof(udp));
        NetStackInjectRx(0, frame, 14 + hlen + sizeof(udp));
        EXPECT_EQ(g_ipv6_udp_hits, 0u);
    }

    // Inject Ethernet + IPv6 + TCP SYN to port 45124.
    {
        u8 frame[128] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 tcp[20] = {};
        tcp[0] = 0xC0;
        tcp[1] = 0x02;
        tcp[2] = static_cast<u8>(45124u >> 8);
        tcp[3] = static_cast<u8>(45124u & 0xFFu);
        tcp[12] = 0x50;
        tcp[13] = 0x02; // SYN
        const u16 ck = Ipv6PseudoChecksum(src6, dst6, 6, tcp, sizeof(tcp));
        tcp[16] = static_cast<u8>(ck >> 8);
        tcp[17] = static_cast<u8>(ck & 0xFF);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, src6, dst6, 6, sizeof(tcp), 64);
        std::memcpy(frame + 14 + hlen, tcp, sizeof(tcp));
        const u32 tcp_before = g_tx.tcp_count;
        NetStackInjectRx(0, frame, 14 + hlen + sizeof(tcp));
        EXPECT_EQ(g_tx.tcp_count, tcp_before);
    }

    NetUdpBindRx(45123, nullptr);
    tcp::Close(lid);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
}

// -----------------------------------------------------------------
// H1: Firewall denied egress must NOT insert a conntrack pinhole
// -----------------------------------------------------------------
void TestH1FirewallNoPinholeOnDeniedEgress()
{
    firewall::FwInit();
    firewall::ConntrackReset();
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Deny);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);

    const Ipv4Address remote{{1, 2, 3, 4}};
    // Denied egress must NOT open a reverse ingress pinhole.
    EXPECT_EQ(
        firewall::FwEvaluate(firewall::Direction::Egress, firewall::Proto::Udp, kHostIp, remote, 50000, 53, 0, nullptr),
        firewall::Action::Deny);
    EXPECT_EQ(firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp, remote, kHostIp, 53, 50000, 0,
                                   nullptr),
              firewall::Action::Deny);

    // Explicit egress Allow rule MUST open reverse conntrack pinhole.
    firewall::Rule allow_dns{};
    allow_dns.active = true;
    allow_dns.dir = firewall::Direction::Egress;
    allow_dns.action = firewall::Action::Allow;
    allow_dns.proto = firewall::Proto::Udp;
    allow_dns.src = {{0, 0, 0, 0}, 0};
    allow_dns.dst = {remote, 32};
    allow_dns.src_port = {0, 0xFFFFu};
    allow_dns.dst_port = {53, 53};
    const u32 idx = firewall::FwAdd(allow_dns);
    EXPECT_NE(idx, 0xFFFFFFFFu);

    EXPECT_EQ(
        firewall::FwEvaluate(firewall::Direction::Egress, firewall::Proto::Udp, kHostIp, remote, 50001, 53, 0, nullptr),
        firewall::Action::Allow);
    EXPECT_EQ(firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp, remote, kHostIp, 53, 50001, 0,
                                   nullptr),
              firewall::Action::Allow);

    firewall::FwRemove(idx);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::ConntrackReset();
}

// -----------------------------------------------------------------
// H2: Cookie parser DoS, tab/CRLF injection, TLD supercookie, Secure
//     origin protection, and COOKIES.TXT field count validation
// -----------------------------------------------------------------
void TestH2CookieHardening()
{
    const u32 fails_before = g_selftest_probe_fails.load();
    CookieSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), fails_before);

    constexpr i64 kNow = 1776000000ll;
    char hdr[256] = {};
    CookieJarClear();

    // 1. Huge year in Expires must return immediately (O(1)) without DoS loop
    //    (RFC 6265 treats unparseable Expires as a session cookie).
    CookieSetFromHeader("example.com", "/", "dos=1; Expires=Mon, 01 Jan 999999999999 00:00:00 GMT", kNow, true);
    CookieJarClear();

    // 2. Tab / CRLF in cookie name/value rejected.
    CookieSetFromHeader("example.com", "/", "bad=val\twith\ttabs", kNow, true);
    CookieSetFromHeader("example.com", "/", "bad2=val\r\nX-Injected: 1", kNow, true);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // 3. Single-label TLD Domain attribute rejected.
    CookieSetFromHeader("example.com", "/", "super=1; Domain=com", kNow, true);
    CookieSetFromHeader("example.com", "/", "super2=1; Domain=.com", kNow, true);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // 4. RFC 6265bis: insecure origin cannot create, overwrite, or delete Secure cookie.
    CookieSetFromHeader("example.com", "/", "sec=1; Secure", kNow, /*is_secure=*/false);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    CookieSetFromHeader("example.com", "/", "sec=good; Secure", kNow, /*is_secure=*/true);
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)) > 0u);

    CookieSetFromHeader("example.com", "/", "sec=evil", kNow, /*is_secure=*/false);
    CookieSetFromHeader("example.com", "/", "sec=gone; Max-Age=0", kNow, /*is_secure=*/false);
    const u32 hlen = CookieBuildHeader("example.com", "/", /*secure=*/true, kNow, hdr, sizeof(hdr));
    EXPECT_TRUE(hlen > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "sec=good") == 0);

    // 5. COOKIES.TXT load (name, value, domain, path, expiry, secure, host_only, http_only)
    //    rejects lines with >8 tab fields and TLD domains, and accepts valid 8-field lines.
    CookieJarClear();
    const char* raw_file = "# test\n"
                           "good\tok\texample.com\t/\t-1\t1\t1\t0\n"
                           "evil\tval\textra_tab\texample.com\t/\t-1\t1\t1\t0\n"
                           "tld\tbad\tcom\t/\t-1\t1\t0\t0\n";
    g_mock_cookie_len = std::strlen(raw_file);
    std::memcpy(g_mock_cookie_file, raw_file, static_cast<std::size_t>(g_mock_cookie_len));
    g_mock_cookie_exists = true;
    CookieJarLoad();
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "good=ok") == 0);
    g_mock_cookie_exists = false;
    CookieJarClear();
}

// -----------------------------------------------------------------
// H3: HTTP cross-origin redirect stripping, https->http downgrade,
//     CRLF header/URL injection, and chunk trailer cap
// -----------------------------------------------------------------
struct CannedHttpPeer
{
    const char* responses[4] = {};
    u32 hop = 0;
    u32 read_off = 0;
    char captured_req[4][1024] = {};
    u32 captured_len[4] = {};
    u32 connects = 0;
};

i64 CannedHttpWrite(void* ctx, const u8* buf, u32 len)
{
    auto* p = static_cast<CannedHttpPeer*>(ctx);
    const u32 h = p->hop;
    if (h < 4)
    {
        const u32 rem = sizeof(p->captured_req[h]) - 1 - p->captured_len[h];
        const u32 take = (len < rem) ? len : rem;
        std::memcpy(p->captured_req[h] + p->captured_len[h], buf, take);
        p->captured_len[h] += take;
        p->captured_req[h][p->captured_len[h]] = '\0';
    }
    return static_cast<i64>(len);
}

i64 CannedHttpRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedHttpPeer*>(ctx);
    const char* resp = (p->hop < 4) ? p->responses[p->hop] : nullptr;
    if (resp == nullptr)
        return 0;
    const u32 total = static_cast<u32>(std::strlen(resp));
    if (p->read_off >= total)
        return 0;
    const u32 avail = total - p->read_off;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, resp + p->read_off, take);
    p->read_off += take;
    return static_cast<i64>(take);
}

bool CannedHttpConnect(bool, const char*, u16, http::HttpTransport* out, void* ctx)
{
    auto* p = static_cast<CannedHttpPeer*>(ctx);
    ++p->connects;
    ++p->hop;
    p->read_off = 0;
    out->read = CannedHttpRead;
    out->write = CannedHttpWrite;
    out->ctx = p;
    return true;
}

void CountSetCookie(const char*, void* ctx)
{
    auto* c = static_cast<u32*>(ctx);
    ++(*c);
}

void TestH3HttpHardening()
{
    const u32 fails_before = g_selftest_probe_fails.load();
    http::HttpSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), fails_before);

    // 1. CRLF injection rejected in ParseUrl, ResolveLocation, and header values.
    {
        bool https = false;
        char host[64] = {};
        u16 port = 0;
        char path[128] = {};
        EXPECT_FALSE(http::ParseUrl("http://example.com/ok\r\nX-Injected: 1", &https, host, sizeof(host), &port, path,
                                    sizeof(path)));
        char resolved[256] = {};
        EXPECT_FALSE(
            http::ResolveLocation(false, "example.com", 80, "/", "/next\r\nEvil: 1", resolved, sizeof(resolved)));

        CannedHttpPeer peer{};
        peer.responses[0] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        http::HttpTransport tr{CannedHttpRead, CannedHttpWrite, &peer};
        http::HttpRequestSpec spec{};
        std::strcpy(spec.url, "http://example.com/a");
        spec.cookie_header = "sid=1\r\nX-Evil: 2";
        http::HttpResult res{};
        EXPECT_FALSE(http::HttpRequest(spec, &tr, &res));
        EXPECT_EQ(res.error, http::HttpError::BadUrl);
        EXPECT_EQ(peer.captured_len[0], 0u);
    }

    // 2. Cross-origin 302 strips Cookie:, clears on_set_cookie, and downgrades POST -> GET with empty body.
    {
        CannedHttpPeer peer{};
        peer.responses[0] = "HTTP/1.1 302 Found\r\nLocation: http://evil.test/dest\r\nContent-Length: 0\r\n\r\n";
        peer.responses[1] = "HTTP/1.1 200 OK\r\nSet-Cookie: poison=1\r\nContent-Length: 2\r\n\r\nOK";
        http::HttpTransport tr{CannedHttpRead, CannedHttpWrite, &peer};
        http::HttpRequestSpec spec{};
        spec.method = http::HttpMethod::Post;
        std::strcpy(spec.url, "http://good.test/submit");
        spec.cookie_header = "sid=topsecret";
        spec.content_type = "text/plain";
        const u8 post_body[6] = {'S', 'E', 'C', 'R', 'E', 'T'};
        spec.body = post_body;
        spec.body_len = sizeof(post_body);
        spec.on_connect = CannedHttpConnect;
        spec.connect_ctx = &peer;
        u32 set_cookie_calls = 0;
        spec.on_set_cookie = CountSetCookie;
        spec.cookie_ctx = &set_cookie_calls;
        u8 body_out[32] = {};
        spec.body_buf = body_out;
        spec.body_cap = sizeof(body_out);
        http::HttpResult res{};
        EXPECT_TRUE(http::HttpRequest(spec, &tr, &res));
        EXPECT_EQ(res.status_code, 200u);
        // Hop 1 (cross-origin) must be GET, no Cookie header, no POST body, no Set-Cookie callback!
        EXPECT_TRUE(std::strncmp(peer.captured_req[1], "GET /dest HTTP/1.1\r\n", 20) == 0);
        EXPECT_TRUE(std::strstr(peer.captured_req[1], "Cookie:") == nullptr);
        EXPECT_TRUE(std::strstr(peer.captured_req[1], "SECRET") == nullptr);
        EXPECT_EQ(set_cookie_calls, 0u);
    }

    // 3. Cross-origin 307 POST redirect refused (prevents leaking POST body cross-origin).
    {
        CannedHttpPeer peer{};
        peer.responses[0] =
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://other.test/steal\r\nContent-Length: 0\r\n\r\n";
        http::HttpTransport tr{CannedHttpRead, CannedHttpWrite, &peer};
        http::HttpRequestSpec spec{};
        spec.method = http::HttpMethod::Post;
        std::strcpy(spec.url, "http://good.test/submit");
        const u8 post_body[4] = {'D', 'A', 'T', 'A'};
        spec.body = post_body;
        spec.body_len = sizeof(post_body);
        spec.on_connect = CannedHttpConnect;
        spec.connect_ctx = &peer;
        http::HttpResult res{};
        EXPECT_FALSE(http::HttpRequest(spec, &tr, &res));
        EXPECT_EQ(res.error, http::HttpError::BadRedirect);
        EXPECT_EQ(peer.connects, 0u);
    }

    // 4. HTTPS -> HTTP redirect downgrade refused.
    {
        CannedHttpPeer peer{};
        peer.responses[0] = "HTTP/1.1 302 Found\r\nLocation: http://good.test/plain\r\nContent-Length: 0\r\n\r\n";
        http::HttpTransport tr{CannedHttpRead, CannedHttpWrite, &peer};
        http::HttpRequestSpec spec{};
        std::strcpy(spec.url, "https://good.test/secure");
        spec.on_connect = CannedHttpConnect;
        spec.connect_ctx = &peer;
        http::HttpResult res{};
        EXPECT_FALSE(http::HttpRequest(spec, &tr, &res));
        EXPECT_EQ(res.error, http::HttpError::BadRedirect);
        EXPECT_EQ(peer.connects, 0u);
    }

    // 5. >64 chunk trailers rejected with HttpError::BadChunk (prevents infinite trailer DoS).
    {
        static char chunk_resp[2048];
        std::strcpy(chunk_resp, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n");
        for (u32 i = 0; i < 70; ++i)
            std::strcat(chunk_resp, "X-T: 1\r\n");
        std::strcat(chunk_resp, "\r\n");

        CannedHttpPeer peer{};
        peer.responses[0] = chunk_resp;
        http::HttpTransport tr{CannedHttpRead, CannedHttpWrite, &peer};
        http::HttpRequestSpec spec{};
        std::strcpy(spec.url, "http://good.test/chunk");
        u8 body_out[32] = {};
        spec.body_buf = body_out;
        spec.body_cap = sizeof(body_out);
        http::HttpResult res{};
        EXPECT_FALSE(http::HttpRequest(spec, &tr, &res));
        EXPECT_EQ(res.error, http::HttpError::BadChunk);
    }
}

// -----------------------------------------------------------------
// H4: Loopback unaccepted peer pipe reclamation & TCP listener child
//     teardown (half-open SynRcvd + queued Established)
// -----------------------------------------------------------------
void TestH4ListenerCloseReclamation()
{
    ResetNetStackForTest();
    MockPipeReset();

    // 1. Loopback listener closed before accept() MUST release accepted_idx + both pipes.
    //    24 iterations > 8 iterations that previously exhausted the 16-slot pipe pool.
    for (u32 iter = 0; iter < 24; ++iter)
    {
        const i32 srv = SocketAlloc(kSocketDomainInet, static_cast<u16>(kSocketTypeStream));
        EXPECT_TRUE(srv >= 0);
        const u16 port = static_cast<u16>(46000u + iter);
        EXPECT_TRUE(SocketBind(static_cast<u32>(srv), Ipv4Address{{127, 0, 0, 1}}, port));
        EXPECT_TRUE(SocketListen(static_cast<u32>(srv), 4));

        const i32 cli = SocketAlloc(kSocketDomainInet, static_cast<u16>(kSocketTypeStream));
        EXPECT_TRUE(cli >= 0);
        EXPECT_TRUE(SocketConnect(static_cast<u32>(cli), Ipv4Address{{127, 0, 0, 1}}, port));
        EXPECT_EQ(MockPipeActiveCount(), 2u);

        // Close both without calling SocketAccept.
        SocketRelease(static_cast<u32>(cli));
        SocketRelease(static_cast<u32>(srv));
        EXPECT_EQ(MockPipeActiveCount(), 0u);
    }

    // 2. TCP listener closed with 1 half-open SynRcvd child + 1 queued Established child
    //    MUST send RST for both children and release their TCB slots cleanly.
    {
        const tcp::TcbId lid = tcp::Listen(0, kHostIp, 46100, 4);
        EXPECT_NE(lid, 0u);
        u8 frame[128];

        // Child 1: stays half-open in SynRcvd.
        u64 flen =
            BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 52001, 46100, 2000, 0, 0x02u, nullptr, 0, nullptr, 0);
        NetStackInjectRx(0, frame, flen);

        // Child 2: completes 3WHS into listener backlog_ring.
        flen =
            BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 52002, 46100, 3000, 0, 0x02u, nullptr, 0, nullptr, 0);
        NetStackInjectRx(0, frame, flen);
        const u32 c2_seq = g_tx.last_tcp_seq;
        flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 52002, 46100, 3001, c2_seq + 1, 0x10u, nullptr, 0,
                             nullptr, 0);
        NetStackInjectRx(0, frame, flen);

        const u32 rsts_before = g_tx.tcp_rst_count;
        tcp::Close(lid);
        EXPECT_TRUE(g_tx.tcp_rst_count >= rsts_before + 2u);
    }
}

// -----------------------------------------------------------------
// H5: Privileged UDP/TCP ports (<1024) and kernel UDP port protection
// -----------------------------------------------------------------
u32 g_kernel_udp_hits = 0;
void OnKernelUdpTest(u32, Ipv4Address, u16, u16, const void*, u64)
{
    ++g_kernel_udp_hits;
}

void TestH5PrivilegedAndKernelPortProtection()
{
    ResetNetStackForTest();
    g_kernel_udp_hits = 0;

    const i32 s_udp = SocketAlloc(kSocketDomainInet, static_cast<u16>(kSocketTypeDgram));
    EXPECT_TRUE(s_udp >= 0);
    // Privileged ports (< 1024), incl. DHCP :68 and DNS :53, rejected.
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 68));
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 53));
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 1023));
    // NTP client reserved port :32123 rejected.
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 32123));

    // Active kernel NetUdpBindRx port rejected for SocketBind and protected in NetUdpDispatch.
    EXPECT_TRUE(NetUdpBindRx(47001, OnKernelUdpTest));
    EXPECT_TRUE(NetUdpPortBoundByKernel(47001));
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 47001));

    const u8 msg[4] = {'K', 'E', 'R', 'N'};
    u8 frame[128];
    const u64 flen = BuildUdpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 53000, 47001, msg, sizeof(msg));
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_kernel_udp_hits, 1u);

    // After kernel unbinds, userland SocketBind succeeds.
    NetUdpBindRx(47001, nullptr);
    EXPECT_FALSE(NetUdpPortBoundByKernel(47001));
    EXPECT_TRUE(SocketBind(static_cast<u32>(s_udp), Ipv4Address{{0, 0, 0, 0}}, 47001));
    SocketRelease(static_cast<u32>(s_udp));

    // Privileged TCP bind also rejected.
    const i32 s_tcp = SocketAlloc(kSocketDomainInet, static_cast<u16>(kSocketTypeStream));
    EXPECT_TRUE(s_tcp >= 0);
    EXPECT_FALSE(SocketBind(static_cast<u32>(s_tcp), Ipv4Address{{0, 0, 0, 0}}, 80));
    SocketRelease(static_cast<u32>(s_tcp));
}

// -----------------------------------------------------------------
// H6 & L1-wireless: Beacon SSID clamp, MLME evil-twin refusal +
// connected_bssid, EAPOL full-frame MIC, FourWay CSPRNG SNonce +
// replay=0 + ANonce + encrypted M3 + GTK length, GCMP/WNetif bounds
// -----------------------------------------------------------------
void TestH6AndL1WirelessHardening()
{
    using namespace duetos::net::wireless;

    // 1. Built-in wireless self-tests (EAPOL header tamper, FourWay encrypted M3 + plaintext/IV reject, GCMP).
    EapolSelfTest();
    FourWaySelfTest();
    GcmpSelfTest();

    // 2. BeaconParse clamps ssid_length <= kSsidMaxBytes (32) when IE length is 40.
    {
        u8 beacon[128] = {};
        beacon[0] = 0x80; // Management / Beacon
        // BSSID at offset 16..21
        beacon[16] = 0x02;
        beacon[17] = 0xAA;
        beacon[18] = 0xBB;
        beacon[19] = 0xCC;
        beacon[20] = 0xDD;
        beacon[21] = 0xEE;
        // Fixed 12-byte beacon body at 24..35; IEs start at 36.
        u32 off = 36;
        beacon[off++] = kIeSsid;
        beacon[off++] = 40; // oversized (> 32)
        for (u32 i = 0; i < 40; ++i)
            beacon[off++] = 'X';
        BeaconParsed parsed{};
        auto br = BeaconParse(beacon, off, &parsed);
        EXPECT_TRUE(br.has_value());
        EXPECT_EQ(parsed.ssid_length, kSsidMaxBytes);
    }

    // 3. MLME: ssid_len > 32 rejected; Open evil-twin refused when passphrase supplied;
    //    legit WPA2 skips Open evil-twin and populates wdev->connected_bssid.
    {
        WirelessDevice wdev{};
        wdev.mac[0] = 0x02;
        wdev.mac[1] = 0x11;
        wdev.mac[2] = 0x22;
        wdev.mac[3] = 0x33;
        wdev.mac[4] = 0x44;
        wdev.mac[5] = 0x55;

        // Oversized ssid_len rejected.
        MlmeConnectRequest bad_req{};
        bad_req.ssid_len = 40;
        EXPECT_FALSE(MlmeConnect(&wdev, bad_req).has_value());

        // Only Open evil-twin present + passphrase supplied -> PermissionDenied.
        wdev.scan_result_count = 1;
        std::strcpy(wdev.scan_results[0].ssid, "CorpWifi");
        wdev.scan_results[0].ssid_length = 8;
        wdev.scan_results[0].security = WirelessSecurity::Open;
        wdev.scan_results[0].bssid[0] = 0x02;
        wdev.scan_results[0].bssid[5] = 0x01;

        MlmeConnectRequest req{};
        std::strcpy(req.ssid, "CorpWifi");
        req.ssid_len = 8;
        std::strcpy(req.passphrase, "StrongPassphrase");
        auto er = MlmeConnect(&wdev, req);
        EXPECT_FALSE(er.has_value());
        EXPECT_EQ(er.error(), core::ErrorCode::PermissionDenied);

        // Add legitimate WPA2 BSS after evil-twin -> MLME skips Open, picks WPA2, populates connected_bssid.
        wdev.scan_result_count = 2;
        std::strcpy(wdev.scan_results[1].ssid, "CorpWifi");
        wdev.scan_results[1].ssid_length = 8;
        wdev.scan_results[1].security = WirelessSecurity::Wpa2;
        const u8 legit_bssid[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
        std::memcpy(wdev.scan_results[1].bssid, legit_bssid, 6);

        auto ok_r = MlmeConnect(&wdev, req);
        EXPECT_TRUE(ok_r.has_value());
        EXPECT_EQ(std::memcmp(wdev.connected_bssid, legit_bssid, 6), 0);
        EXPECT_EQ(wdev.connected_security, WirelessSecurity::Wpa2);
    }

    // 4. FourWay hardening: random SNonce, replay=0 repeat blocked, M3 ANonce checked,
    //    0-byte GTK KDE rejected, and FakeAp end-to-end encrypted-M3 handshake passes.
    {
        u8 pmk[32];
        std::memset(pmk, 0x5Au, sizeof(pmk));
        const u8 spa[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        const u8 aa[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};

        EapolKeyFrame m1{};
        m1.version = 2;
        m1.packet_type = kEapolPacketTypeKey;
        m1.descriptor_type = kEapolKeyDescriptorRsn;
        m1.key_info = kKiKeyType | kKiAck | kKdvHmacSha1;
        m1.key_length = 16;
        for (u32 i = 0; i < 32; ++i)
            m1.key_nonce[i] = static_cast<u8>(0x30u + i);
        // Replay counter all-zero!
        u8 m1_buf[256];
        u32 m1_len = 0;
        EXPECT_TRUE(EapolKeyBuild(m1, m1_buf, sizeof(m1_buf), &m1_len).has_value());

        // Random SNonce: two handshakes on identical M1 produce distinct SNonces.
        FourWayContext c1{};
        FourWayContext c2{};
        FourWayInit(c1, pmk, spa, aa, false, false);
        FourWayInit(c2, pmk, spa, aa, false, false);
        EXPECT_TRUE(FourWayProcessIncoming(c1, m1_buf, m1_len).has_value());
        EXPECT_TRUE(FourWayProcessIncoming(c2, m1_buf, m1_len).has_value());
        EXPECT_NE(std::memcmp(c1.snonce, c2.snonce, 32), 0);

        // Replay-counter=0 repeat rejected!
        EXPECT_FALSE(FourWayProcessIncoming(c1, m1_buf, m1_len).has_value());
        EXPECT_EQ(c1.retries_seen, 1u);

        // M3 with mismatched ANonce (valid MIC, encrypted, replay=1) rejected.
        {
            EapolKeyFrame m3_bad_anonce{};
            m3_bad_anonce.version = 2;
            m3_bad_anonce.packet_type = kEapolPacketTypeKey;
            m3_bad_anonce.descriptor_type = kEapolKeyDescriptorRsn;
            m3_bad_anonce.key_info =
                kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKiEncrypted | kKdvHmacSha1;
            m3_bad_anonce.key_length = 16;
            m3_bad_anonce.replay_counter[7] = 1;
            std::memcpy(m3_bad_anonce.key_nonce, m1.key_nonce, 32);
            m3_bad_anonce.key_nonce[0] ^= 0xFFu; // mismatch!
            u8 buf[256];
            u32 len = 0;
            EXPECT_TRUE(EapolKeyBuild(m3_bad_anonce, buf, sizeof(buf), &len).has_value());
            EXPECT_TRUE(EapolMicPatch(buf, len, FourWayKck(c1), kKckBytes, kKdvHmacSha1).has_value());
            EXPECT_FALSE(FourWayProcessIncoming(c1, buf, len).has_value());
            EXPECT_EQ(c1.state, FourWayState::Failed);
        }

        // M3 with 0-byte GTK KDE (len=6) inside valid AES-KW rejected.
        {
            u8 plain[16] = {0xDD, 6, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00, 0xDD, 0, 0, 0, 0, 0, 0, 0};
            u8 wrapped[24];
            crypto::AesCtx kw{};
            crypto::AesKeyExpand128(kw, FourWayKek(c2));
            EXPECT_TRUE(crypto::AesKeyWrap(kw, plain, sizeof(plain), wrapped));

            EapolKeyFrame m3_zero_gtk{};
            m3_zero_gtk.version = 2;
            m3_zero_gtk.packet_type = kEapolPacketTypeKey;
            m3_zero_gtk.descriptor_type = kEapolKeyDescriptorRsn;
            m3_zero_gtk.key_info = kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKiEncrypted | kKdvHmacSha1;
            m3_zero_gtk.key_length = 16;
            m3_zero_gtk.replay_counter[7] = 1;
            std::memcpy(m3_zero_gtk.key_nonce, m1.key_nonce, 32);
            m3_zero_gtk.key_data = wrapped;
            m3_zero_gtk.key_data_len = sizeof(wrapped);
            u8 buf[256];
            u32 len = 0;
            EXPECT_TRUE(EapolKeyBuild(m3_zero_gtk, buf, sizeof(buf), &len).has_value());
            EXPECT_TRUE(EapolMicPatch(buf, len, FourWayKck(c2), kKckBytes, kKdvHmacSha1).has_value());
            EXPECT_FALSE(FourWayProcessIncoming(c2, buf, len).has_value());
            EXPECT_EQ(c2.state, FourWayState::Failed);
        }

        // FakeAp + FourWay full encrypted-M3 handshake round-trip.
        {
            test::FakeAp ap{};
            EXPECT_TRUE(test::FakeApInit(&ap, "TestSSID", "TestPassword123", aa, 6).has_value());
            FourWayContext sta{};
            FourWayInit(sta, ap.pmk, spa, aa, false, false);

            u8 buf1[256];
            auto r1 = test::FakeApBuildM1(&ap, spa, buf1, sizeof(buf1));
            EXPECT_TRUE(r1.has_value());
            EXPECT_TRUE(FourWayProcessIncoming(sta, buf1, r1.value()).has_value());

            u8 buf2[256];
            u32 len2 = 0;
            EXPECT_TRUE(FourWayBuildOutgoing(sta, nullptr, 0, buf2, sizeof(buf2), &len2).has_value());

            u8 buf3[256];
            auto r3 = test::FakeApProcessM2BuildM3(&ap, buf2, len2, buf3, sizeof(buf3));
            EXPECT_TRUE(r3.has_value());
            EXPECT_TRUE(FourWayProcessIncoming(sta, buf3, r3.value()).has_value());
            EXPECT_EQ(std::memcmp(FourWayTk(sta), test::FakeApInstalledTk(&ap), kTkBytes), 0);
            EXPECT_TRUE(sta.gtk_valid && sta.gtk_len == 16u);
            EXPECT_EQ(std::memcmp(sta.gtk, test::FakeApInstalledGtk(&ap), 16), 0);

            u8 buf4[256];
            u32 len4 = 0;
            EXPECT_TRUE(FourWayBuildOutgoing(sta, nullptr, 0, buf4, sizeof(buf4), &len4).has_value());
            EXPECT_TRUE(test::FakeApProcessM4(&ap, buf4, len4).has_value());
        }
    }

    // 5. L1: GcmpProtect / WNetifEncap u32 wraparound guards.
    {
        const u8 tk[16] = {};
        const u8 mac[6] = {0x02, 1, 2, 3, 4, 5};
        const u8 dummy[32] = {};
        u8 out[64] = {};
        u32 out_len = 0;
        auto gr = GcmpProtect(tk, mac, 1, dummy, 24, dummy, 0xFFFFFFF0u, out, sizeof(out), &out_len);
        EXPECT_FALSE(gr.has_value());
        EXPECT_EQ(gr.error(), core::ErrorCode::BufferTooSmall);

        auto wr =
            WNetifEncap(tk, WNetifCipher::Ccmp128, mac, mac, false, 1, dummy, 0xFFFFFFFEu, out, sizeof(out), &out_len);
        EXPECT_FALSE(wr.has_value());
        EXPECT_EQ(wr.error(), core::ErrorCode::Overflow);
    }
}

// -----------------------------------------------------------------
// M1: IPv4 fragment drop, total_len < ihl*4 reject, L4 checksums
// -----------------------------------------------------------------
u32 g_m1_udp_hits = 0;
void OnM1Udp(u32, Ipv4Address, u16, u16, const void*, u64)
{
    ++g_m1_udp_hits;
}

void TestM1Ipv4FragmentAndChecksums()
{
    ResetNetStackForTest();
    g_m1_udp_hits = 0;
    EXPECT_TRUE(NetUdpBindRx(48001, OnM1Udp));

    // 1. Rust + C++ ipv4_header_valid rejects total_len < ihl*4.
    {
        u8 hdr[20] = {};
        hdr[0] = 0x45; // ihl = 20
        hdr[2] = 0;
        hdr[3] = 16; // total_len = 16 < 20!
        const u16 ck = Ipv4HeaderChecksum(hdr, 20);
        hdr[10] = static_cast<u8>(ck >> 8);
        hdr[11] = static_cast<u8>(ck & 0xFF);
        EXPECT_FALSE(parsers::duetos_parsers_ipv4_header_valid(hdr, sizeof(hdr)));
        EXPECT_FALSE(Ipv4HeaderValid(hdr, sizeof(hdr)));
    }

    const u8 payload[4] = {'T', 'E', 'S', 'T'};
    u8 frame[128];

    // 2. IPv4 fragment (MF=1 or offset!=0) dropped before UDP dispatch.
    u64 flen = BuildUdpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54000, 48001, payload, sizeof(payload), 0x2000u);
    NetStackInjectRx(0, frame, flen);
    flen = BuildUdpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54000, 48001, payload, sizeof(payload), 0x0001u);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_m1_udp_hits, 0u);

    // 3. Bad non-zero UDP checksum dropped; good checksum delivered.
    flen =
        BuildUdpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54000, 48001, payload, sizeof(payload), 0, 0xDEADu, true);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_m1_udp_hits, 0u);

    flen = BuildUdpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54000, 48001, payload, sizeof(payload));
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_m1_udp_hits, 1u);

    // 4. Bad non-zero TCP checksum dropped; good checksum gets SYN-ACK.
    const tcp::TcbId lid = tcp::Listen(0, kHostIp, 48002, 4);
    EXPECT_NE(lid, 0u);
    const u32 tcp_before = g_tx.tcp_count;
    flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54001, 48002, 100, 0, 0x02u, nullptr, 0, nullptr, 0,
                         0xDEADu, true);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_tx.tcp_count, tcp_before);

    flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 54001, 48002, 100, 0, 0x02u, nullptr, 0, nullptr, 0);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_tx.tcp_count, tcp_before + 1u);

    // 5. Bad ICMP checksum dropped; good ICMP checksum gets Echo Reply.
    const u32 icmp_before = g_tx.icmp_reply_count;
    flen = BuildIcmpEchoFrame(frame, sizeof(frame), kPeerIp, kHostIp, 1, 1, /*corrupt_cksum=*/true);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_tx.icmp_reply_count, icmp_before);

    flen = BuildIcmpEchoFrame(frame, sizeof(frame), kPeerIp, kHostIp, 1, 2, /*corrupt_cksum=*/false);
    NetStackInjectRx(0, frame, flen);
    EXPECT_EQ(g_tx.icmp_reply_count, icmp_before + 1u);

    NetUdpBindRx(48001, nullptr);
    tcp::Close(lid);
}

// -----------------------------------------------------------------
// M2: ARP cache poisoning & unsolicited/invalid ARP validation
// -----------------------------------------------------------------
void TestM2ArpPoisoningHardening()
{
    ResetNetStackForTest();

    ArpEntry e{};
    const MacAddress zero_mac{{0, 0, 0, 0, 0, 0}};
    const MacAddress bcast_mac{{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}};
    const MacAddress mcast_mac{{0x01, 0x00, 0x5E, 0x00, 0x00, 0x01}};
    const MacAddress valid_mac{{0x02, 0x10, 0x20, 0x30, 0x40, 0x50}};

    // Invalid MACs rejected.
    ArpInsert(0, Ipv4Address{{10, 0, 2, 50}}, zero_mac);
    ArpInsert(0, Ipv4Address{{10, 0, 2, 51}}, bcast_mac);
    ArpInsert(0, Ipv4Address{{10, 0, 2, 52}}, mcast_mac);
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{10, 0, 2, 50}}, &e));
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{10, 0, 2, 51}}, &e));
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{10, 0, 2, 52}}, &e));

    // Invalid IPs (0.0.0.0, loopback, multicast, self-IP) rejected.
    ArpInsert(0, Ipv4Address{{0, 0, 0, 0}}, valid_mac);
    ArpInsert(0, Ipv4Address{{127, 0, 0, 1}}, valid_mac);
    ArpInsert(0, Ipv4Address{{224, 0, 0, 1}}, valid_mac);
    ArpInsert(0, kHostIp, valid_mac);
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{0, 0, 0, 0}}, &e));
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{127, 0, 0, 1}}, &e));
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{224, 0, 0, 1}}, &e));
    EXPECT_FALSE(ArpLookup(0, kHostIp, &e));

    // ARP reply not addressed to our IP (tpa != kHostIp) rejected.
    u8 frame[64];
    u64 flen = BuildArpFrame(frame, sizeof(frame), 2, valid_mac, Ipv4Address{{10, 0, 2, 60}}, kHostMac,
                             Ipv4Address{{10, 0, 2, 99}});
    NetStackInjectRx(0, frame, flen);
    EXPECT_FALSE(ArpLookup(0, Ipv4Address{{10, 0, 2, 60}}, &e));

    // Valid ARP reply addressed to our IP accepted.
    flen = BuildArpFrame(frame, sizeof(frame), 2, valid_mac, Ipv4Address{{10, 0, 2, 61}}, kHostMac, kHostIp);
    NetStackInjectRx(0, frame, flen);
    EXPECT_TRUE(ArpLookup(0, Ipv4Address{{10, 0, 2, 61}}, &e));
}

// -----------------------------------------------------------------
// M3: Peer MSS floor (536) & CUBIC idle-epoch saturation
// -----------------------------------------------------------------
void TestM3TcpMssAndCubicSaturation()
{
    // 1. CUBIC target saturates cleanly at huge idle elapsed time (no u64/u32 wraparound).
    const u32 target = tcp::internal::CubicTarget(100, 1000, 100'000'000ull);
    EXPECT_EQ(target, 0xFFFFFFFFu);

    // 2. Peer MSS=1 on passive open is clamped to >= 536.
    ResetNetStackForTest();
    const tcp::TcbId lid = tcp::Listen(0, kHostIp, 49001, 4);
    EXPECT_NE(lid, 0u);
    const u8 tiny_mss[4] = {2, 4, 0x00, 0x01}; // MSS = 1!
    u8 frame[128];
    u64 flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 55001, 49001, 5000, 0, 0x02u, tiny_mss,
                             sizeof(tiny_mss), nullptr, 0);
    NetStackInjectRx(0, frame, flen);
    const u32 srv_seq = g_tx.last_tcp_seq;
    flen = BuildTcpFrame(frame, sizeof(frame), kPeerIp, kHostIp, 55001, 49001, 5001, srv_seq + 1, 0x10u, nullptr, 0,
                         nullptr, 0);
    NetStackInjectRx(0, frame, flen);

    // Verify accepted child TCB clamped mss_send >= 536.
    bool found_child = false;
    for (u32 i = 0; i < tcp::kTcbCap; ++i)
    {
        if (tcp::internal::g_tcbs[i].in_use && !tcp::internal::g_tcbs[i].is_listener &&
            tcp::internal::g_tcbs[i].local_port == 49001 && tcp::internal::g_tcbs[i].peer_port == 55001)
        {
            EXPECT_TRUE(tcp::internal::g_tcbs[i].mss_send >= 536u);
            found_child = true;
            break;
        }
    }
    EXPECT_TRUE(found_child);
    tcp::Close(lid);
}

// -----------------------------------------------------------------
// L1: ICMPv6 hop_limit!=255 & multicast/unspecified src rejection +
//     DHCP XID randomization
// -----------------------------------------------------------------
void TestL1Icmpv6AndDhcpXid()
{
    ResetNetStackForTest();

    // 1. ICMPv6 Neighbor Solicitation with hop_limit = 64 (!= 255) -> ZERO NA sent.
    const Ipv6Address src6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
    const Ipv6Address dst6{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    {
        u8 frame[128] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 ns[24] = {};
        ns[0] = 135; // Neighbor Solicitation
        ns[1] = 0;
        std::memcpy(ns + 8, dst6.octets, 16);
        const u16 ck = Ipv6PseudoChecksum(src6, dst6, 58, ns, sizeof(ns));
        ns[2] = static_cast<u8>(ck >> 8);
        ns[3] = static_cast<u8>(ck & 0xFF);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, src6, dst6, 58, sizeof(ns), /*hop_limit=*/64);
        std::memcpy(frame + 14 + hlen, ns, sizeof(ns));
        const u32 v6_before = g_tx.ipv6_tx_count;
        NetStackInjectRx(0, frame, 14 + hlen + sizeof(ns));
        EXPECT_EQ(g_tx.ipv6_tx_count, v6_before);
    }

    // 2. ICMPv6 Echo Request with multicast src (ff02::1) -> ZERO Echo Reply sent.
    {
        const Ipv6Address mcast_src{{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
        u8 frame[128] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 echo[8] = {128, 0, 0, 0, 0, 1, 0, 1};
        const u16 ck = Ipv6PseudoChecksum(mcast_src, dst6, 58, echo, sizeof(echo));
        echo[2] = static_cast<u8>(ck >> 8);
        echo[3] = static_cast<u8>(ck & 0xFF);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, mcast_src, dst6, 58, sizeof(echo), 64);
        std::memcpy(frame + 14 + hlen, echo, sizeof(echo));
        const u32 v6_before = g_tx.ipv6_tx_count;
        NetStackInjectRx(0, frame, 14 + hlen + sizeof(echo));
        EXPECT_EQ(g_tx.ipv6_tx_count, v6_before);
    }

    // 3. DHCP XIDs are randomized (two independent starts produce distinct XIDs).
    EXPECT_TRUE(DhcpStart(0));
    EXPECT_TRUE(g_tx.dhcp_tx_count >= 1u);
    const u32 xid0 = g_tx.dhcp_xids[0];
    ResetNetStackForTest();
    EXPECT_TRUE(DhcpStart(0));
    EXPECT_TRUE(g_tx.dhcp_tx_count >= 1u);
    const u32 xid1 = g_tx.dhcp_xids[0];
    EXPECT_NE(xid0, xid1);
}

// -----------------------------------------------------------------
// DHCP ACK ARP seeding + broadcast/wrong-XID spoof rejection (#305)
// -----------------------------------------------------------------
void TestDhcpAckArpSeedingAndSpoofRejection()
{
    if (g_binding.generation != 0)
    {
        (void)NetStackUnbindInterface(g_binding, 100);
        g_binding = {};
    }
    if (!g_stack_inited)
    {
        NetStackInit();
        g_stack_inited = true;
    }
    g_tx = {};
    const Ipv4Address zero_ip{{0, 0, 0, 0}};
    const Ipv4Address bcast_ip{{255, 255, 255, 255}};
    const Ipv4Address spoof_ip{{10, 7, 0, 99}};
    const Ipv4Address gw_ip{{10, 7, 0, 1}};
    const Ipv4Address lease_ip{{10, 7, 0, 55}};
    const MacAddress spoof_mac{{0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01}};
    const MacAddress gw_mac{{0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01}};

    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, zero_ip, RecordTx, &g_tx, &g_binding));
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);

    EXPECT_TRUE(DhcpStart(0));
    EXPECT_TRUE(g_tx.dhcp_tx_count >= 1u);
    const u32 xid = g_tx.dhcp_xids[0];

    auto build_dhcp_reply = [&](u8* frame, u64 cap, u8 msg_type, u32 reply_xid, Ipv4Address src_ip, MacAddress src_mac)
    {
        u8 dhcp[304] = {};
        dhcp[0] = 2; // BOOTREPLY
        dhcp[1] = 1; // Ethernet
        dhcp[2] = 6; // MAC len
        dhcp[4] = static_cast<u8>(reply_xid >> 24);
        dhcp[5] = static_cast<u8>(reply_xid >> 16);
        dhcp[6] = static_cast<u8>(reply_xid >> 8);
        dhcp[7] = static_cast<u8>(reply_xid & 0xFFu);
        std::memcpy(dhcp + 16, lease_ip.octets, 4); // yiadd
        std::memcpy(dhcp + 20, src_ip.octets, 4);   // siadd
        std::memcpy(dhcp + 28, kHostMac.octets, 6); // chadd
        dhcp[236] = 0x63;
        dhcp[237] = 0x82;
        dhcp[238] = 0x53;
        dhcp[239] = 0x63;
        u32 o = 240;
        auto put = [&](u8 code, u8 len, const u8* val)
        {
            dhcp[o++] = code;
            dhcp[o++] = len;
            for (u8 i = 0; i < len; ++i)
                dhcp[o++] = val[i];
        };
        const u8 mt[1] = {msg_type};
        const u8 mask[4] = {255, 255, 255, 0};
        const u8 lease_secs[4] = {0, 0, 0x0E, 0x10};
        put(53, 1, mt);
        put(54, 4, src_ip.octets);
        put(1, 4, mask);
        put(3, 4, src_ip.octets);
        put(6, 4, src_ip.octets);
        put(51, 4, lease_secs);
        dhcp[o++] = 255;

        const u64 flen = BuildUdpFrame(frame, cap, src_ip, bcast_ip, 67, 68, dhcp, sizeof(dhcp));
        std::memcpy(frame + 6, src_mac.octets, 6);
        return flen;
    };

    // 1. Unsolicited broadcast UDP packet never poisons ARP.
    u8 frame[512] = {};
    const u8 noise[8] = {'N', 'O', 'I', 'S', 'E', '!', '!', '!'};
    u64 flen = BuildUdpFrame(frame, sizeof(frame), spoof_ip, bcast_ip, 9999, 9999, noise, sizeof(noise));
    std::memcpy(frame + 6, spoof_mac.octets, 6);
    NetStackInjectRx(0, frame, flen);
    ArpEntry entry{};
    EXPECT_FALSE(ArpLookup(0, spoof_ip, &entry));

    // 2. Broadcast DHCP ACK with wrong XID never binds IP or poisons ARP.
    flen = build_dhcp_reply(frame, sizeof(frame), /*ACK*/ 5, xid ^ 0x12345678u, spoof_ip, spoof_mac);
    NetStackInjectRx(0, frame, flen);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    EXPECT_FALSE(ArpLookup(0, spoof_ip, &entry));

    // 3. Valid OFFER advances to Requesting without seeding ARP prematurely.
    flen = build_dhcp_reply(frame, sizeof(frame), /*OFFER*/ 2, xid, gw_ip, gw_mac);
    NetStackInjectRx(0, frame, flen);
    EXPECT_FALSE(DhcpLeaseRead(0).valid);
    EXPECT_FALSE(ArpLookup(0, gw_ip, &entry));

    // 4. Valid random-XID broadcast DHCP ACK binds lease IP AND seeds gateway MAC in ARP.
    flen = build_dhcp_reply(frame, sizeof(frame), /*ACK*/ 5, xid, gw_ip, gw_mac);
    NetStackInjectRx(0, frame, flen);
    const DhcpLease lease = DhcpLeaseRead(0);
    EXPECT_TRUE(lease.valid);
    EXPECT_EQ(lease.ip.octets[0], 10u);
    EXPECT_EQ(lease.ip.octets[3], 55u);
    EXPECT_TRUE(ArpLookup(0, gw_ip, &entry));
    EXPECT_EQ(std::memcmp(entry.mac.octets, gw_mac.octets, 6), 0);
}

// -----------------------------------------------------------------
// Wave 10 IPv6 Security: 128-bit conntrack isolation & [::1] wire guard
// -----------------------------------------------------------------
void TestWave10Ipv6ConntrackAndLoopbackIsolation()
{
    ResetNetStackForTest();
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);

    const Ipv6Address our_ll = Ipv6InterfaceLinkLocal(0);
    EXPECT_FALSE(Ipv6AddressIsZero(our_ll));
    const Ipv6Address peer_a{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}};
    const Ipv6Address peer_b{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3}};

    auto inject_v6_udp = [&](const Ipv6Address& src, const Ipv6Address& dst, u16 sport, u16 dport, const char* msg)
    {
        const u32 mlen = static_cast<u32>(std::strlen(msg));
        const u32 ulen = 8u + mlen;
        u8 frame[160] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 udp[64] = {};
        udp[0] = static_cast<u8>(sport >> 8);
        udp[1] = static_cast<u8>(sport & 0xFFu);
        udp[2] = static_cast<u8>(dport >> 8);
        udp[3] = static_cast<u8>(dport & 0xFFu);
        udp[4] = static_cast<u8>(ulen >> 8);
        udp[5] = static_cast<u8>(ulen & 0xFFu);
        std::memcpy(udp + 8, msg, mlen);
        u16 ck = Ipv6PseudoChecksum(src, dst, 17, udp, ulen);
        if (ck == 0)
            ck = 0xFFFFu;
        udp[6] = static_cast<u8>(ck >> 8);
        udp[7] = static_cast<u8>(ck & 0xFFu);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, src, dst, 17, static_cast<u16>(ulen), 64);
        std::memcpy(frame + 14 + hlen, udp, ulen);
        NetStackInjectRx(0, frame, 14 + hlen + ulen);
    };

    // 1. Egress IPv6 UDP to peer_a installs a 128-bit conntrack entry that allows
    //    return traffic ONLY from peer_a — rejecting off-path peer_b and IPv4 0.0.0.0.
    const i32 wild_sock = SocketAlloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(wild_sock >= 0);
    if (wild_sock < 0)
        return;
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(wild_sock), Ipv6Address{}, 46100u));

    const u8 req[3] = {'r', 'e', 'q'};
    EXPECT_TRUE(Ipv6SendUdp(0, kPeerMac, peer_a, 5353u, our_ll, 46100u, req, sizeof(req)));

    // Off-path peer_b must be denied under Ingress=Deny.
    inject_v6_udp(peer_b, our_ll, 5353u, 46100u, "evil");
    u8 rx[32] = {};
    u32 rx_len = 0;
    Ipv6Address rx_src{};
    u16 rx_port = 0;
    EXPECT_EQ(SocketRecvDgramExV6(static_cast<u32>(wild_sock), rx, sizeof(rx), &rx_len, &rx_src, &rx_port, true), -11);

    // Crafted IPv4 0.0.0.0 packet must NOT match the native IPv6 conntrack entry.
    EXPECT_EQ(firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp, Ipv4Address{}, Ipv4Address{},
                                   5353u, 46100u, 0, nullptr),
              firewall::Action::Deny);

    // Legitimate reply from peer_a -> our_ll hits exact 128-bit reverse conntrack.
    inject_v6_udp(peer_a, our_ll, 5353u, 46100u, "ok!");
    EXPECT_EQ(SocketRecvDgramExV6(static_cast<u32>(wild_sock), rx, sizeof(rx), &rx_len, &rx_src, &rx_port, true), 3);
    EXPECT_TRUE(Ipv6AddressEqual(rx_src, peer_a));
    EXPECT_EQ(rx_port, 5353u);
    EXPECT_EQ(std::memcmp(rx, "ok!", 3), 0);

    // 2. External wire IPv6 UDP cannot reach [::1]-bound sockets (even with Ingress=Allow),
    //    and wire frames with loopback source ::1 are dropped before delivery.
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    const i32 lb_sock = SocketAlloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(lb_sock >= 0);
    if (lb_sock < 0)
    {
        SocketRelease(static_cast<u32>(wild_sock));
        return;
    }
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(lb_sock), Ipv6AddressLoopback(), 46101u));

    // Wire packet destined directly to ::1 -> dropped by Ipv6HandleIncoming.
    inject_v6_udp(peer_a, Ipv6AddressLoopback(), 5353u, 46101u, "lb1");
    EXPECT_EQ(SocketRecvDgramExV6(static_cast<u32>(lb_sock), rx, sizeof(rx), &rx_len, &rx_src, &rx_port, true), -11);

    // Wire packet destined to interface link-local on same port -> must not hit [::1]-bound socket.
    inject_v6_udp(peer_a, our_ll, 5353u, 46101u, "lb2");
    EXPECT_EQ(SocketRecvDgramExV6(static_cast<u32>(lb_sock), rx, sizeof(rx), &rx_len, &rx_src, &rx_port, true), -11);

    // Spoofed loopback source ::1 on wire -> dropped even for wildcard :: socket.
    inject_v6_udp(Ipv6AddressLoopback(), our_ll, 5353u, 46100u, "spf");
    EXPECT_EQ(SocketRecvDgramExV6(static_cast<u32>(wild_sock), rx, sizeof(rx), &rx_len, &rx_src, &rx_port, true), -11);

    SocketRelease(static_cast<u32>(lb_sock));
    SocketRelease(static_cast<u32>(wild_sock));

    // 3. IPv4 127.0.0.1 SocketConnect must NOT connect to a [::1]-only AF_INET6 listener,
    //    while IPv6 ::1 SocketConnectV6 succeeds.
    const i32 l6 = SocketAlloc(kSocketDomainInet6, kSocketTypeStream);
    const i32 c4 = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    const i32 c6 = SocketAlloc(kSocketDomainInet6, kSocketTypeStream);
    EXPECT_TRUE(l6 >= 0 && c4 >= 0 && c6 >= 0);
    if (l6 < 0 || c4 < 0 || c6 < 0)
    {
        if (c6 >= 0)
            SocketRelease(static_cast<u32>(c6));
        if (c4 >= 0)
            SocketRelease(static_cast<u32>(c4));
        if (l6 >= 0)
            SocketRelease(static_cast<u32>(l6));
        return;
    }
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(l6), Ipv6AddressLoopback(), 46102u));
    EXPECT_TRUE(SocketListen(static_cast<u32>(l6), 4u));
    EXPECT_FALSE(SocketConnect(static_cast<u32>(c4), Ipv4Address{{127, 0, 0, 1}}, 46102u));
    EXPECT_TRUE(SocketConnectV6(static_cast<u32>(c6), Ipv6AddressLoopback(), 46102u));
    Ipv6Address acc_peer{};
    u16 acc_port = 0;
    const i32 acc = SocketAcceptNonblockingV6(static_cast<u32>(l6), &acc_peer, &acc_port);
    EXPECT_TRUE(acc >= 0);
    EXPECT_TRUE(Ipv6AddressIsLoopback(acc_peer));
    if (acc >= 0)
        SocketRelease(static_cast<u32>(acc));
    SocketRelease(static_cast<u32>(c6));
    SocketRelease(static_cast<u32>(c4));
    SocketRelease(static_cast<u32>(l6));
}

// -----------------------------------------------------------------
// Wave 11: Explicit IPv6 CIDR/Prefix Firewall Rules (FwAddRuleV6)
// -----------------------------------------------------------------
void TestWave11Ipv6PrefixFirewallRules()
{
    firewall::FwInit();
    firewall::ConntrackReset();
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);
    firewall::FwSetDefaultPolicy(firewall::Direction::Egress, firewall::Action::Allow);

    const Ipv6Address prefix64{{0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0}};
    const Ipv6Address host_a{{0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0x01}};
    const Ipv6Address host_b{{0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0x02}};
    const Ipv6Address other64{{0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x79, 0, 0, 0, 0, 0, 0, 0, 0x01}};
    const Ipv6Address local6{{0xfd, 0x00, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x10}};

    // 1. Invalid prefix > 128 rejected cleanly.
    {
        firewall::FwRuleV6 bad_src{};
        bad_src.dir = firewall::Direction::Ingress;
        bad_src.proto = firewall::Proto::Tcp;
        bad_src.src_ip6 = host_a;
        bad_src.src_prefix6 = 129;
        bad_src.dst_ip6 = Ipv6Address{};
        bad_src.dst_prefix6 = 0;
        bad_src.src_port = {0, 0xFFFFu};
        bad_src.dst_port = {443, 443};
        bad_src.action = firewall::Action::Allow;
        EXPECT_EQ(firewall::FwAddRuleV6(bad_src), firewall::kFwMaxRules);

        firewall::FwRuleV6 bad_dst = bad_src;
        bad_dst.src_prefix6 = 64;
        bad_dst.dst_prefix6 = 255;
        EXPECT_EQ(firewall::FwAddRuleV6(bad_dst), firewall::kFwMaxRules);

        EXPECT_FALSE(firewall::Ipv6PrefixMatch(host_a, 129, host_a));
    }

    // 2. First-match-wins Allow/Deny priority: /128 Deny for host_a BEFORE /64 Allow for prefix64.
    firewall::FwRuleV6 deny_host_a{};
    deny_host_a.dir = firewall::Direction::Ingress;
    deny_host_a.proto = firewall::Proto::Tcp;
    deny_host_a.src_ip6 = host_a;
    deny_host_a.src_prefix6 = 128;
    deny_host_a.dst_ip6 = local6;
    deny_host_a.dst_prefix6 = 128;
    deny_host_a.src_port = {0, 0xFFFFu};
    deny_host_a.dst_port = {443, 443};
    deny_host_a.action = firewall::Action::Deny;
    const u32 idx_deny_a = firewall::FwAddRuleV6(deny_host_a);
    EXPECT_TRUE(idx_deny_a < firewall::kFwMaxRules);

    firewall::FwRuleV6 allow_sub64{};
    allow_sub64.dir = firewall::Direction::Ingress;
    allow_sub64.proto = firewall::Proto::Tcp;
    allow_sub64.src_ip6 = prefix64;
    allow_sub64.src_prefix6 = 64;
    allow_sub64.dst_ip6 = local6;
    allow_sub64.dst_prefix6 = 64;
    allow_sub64.src_port = {0, 0xFFFFu};
    allow_sub64.dst_port = {443, 443};
    allow_sub64.action = firewall::Action::Allow;
    const u32 idx_allow64 = firewall::FwAddRuleV6(allow_sub64);
    EXPECT_TRUE(idx_allow64 < firewall::kFwMaxRules);

    u32 matched = firewall::kFwMaxRules;
    // host_a hits the earlier /128 Deny rule.
    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Tcp, host_a, local6, 51000, 443, 0,
                                     &matched),
              firewall::Action::Deny);
    EXPECT_EQ(matched, idx_deny_a);

    // host_b in same /64 misses /128 Deny and hits /64 Allow.
    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Tcp, host_b, local6, 51000, 443, 0,
                                     &matched),
              firewall::Action::Allow);
    EXPECT_EQ(matched, idx_allow64);

    // other64 outside /64 misses both rules and hits default Deny.
    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Tcp, other64, local6, 51000, 443, 0,
                                     &matched),
              firewall::Action::Deny);
    EXPECT_EQ(matched, firewall::kFwMaxRules);

    // 3. /0 wildcard IPv6 rule matches any IPv6 peer, and NEVER aliases IPv4 FwEvaluate.
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);
    firewall::FwRuleV6 deny_all_v6{};
    deny_all_v6.dir = firewall::Direction::Ingress;
    deny_all_v6.proto = firewall::Proto::Udp;
    deny_all_v6.src_ip6 = Ipv6Address{};
    deny_all_v6.src_prefix6 = 0;
    deny_all_v6.dst_ip6 = Ipv6Address{};
    deny_all_v6.dst_prefix6 = 0;
    deny_all_v6.src_port = {0, 0xFFFFu};
    deny_all_v6.dst_port = {5353, 5353};
    deny_all_v6.action = firewall::Action::Deny;
    const u32 idx_v6_any = firewall::FwAddRuleV6(deny_all_v6);
    EXPECT_TRUE(idx_v6_any < firewall::kFwMaxRules);

    // IPv6 UDP :5353 denied by ::/0 rule.
    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Udp, other64, local6, 40000, 5353,
                                     0, &matched),
              firewall::Action::Deny);
    EXPECT_EQ(matched, idx_v6_any);

    // IPv4 UDP :5353 (even 0.0.0.0 -> 0.0.0.0) MUST NOT match the IPv6 ::/0 rule.
    EXPECT_EQ(firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp, Ipv4Address{{0, 0, 0, 0}},
                                   Ipv4Address{{0, 0, 0, 0}}, 40000, 5353, 0, &matched),
              firewall::Action::Allow);
    EXPECT_EQ(matched, firewall::kFwMaxRules);

    // 4. IPv4 CIDR rule NEVER aliases IPv6 FwEvaluateV6, and FwClearRulesV6 preserves IPv4 rules.
    firewall::Rule deny_v4_cidr{};
    deny_v4_cidr.active = true;
    deny_v4_cidr.dir = firewall::Direction::Ingress;
    deny_v4_cidr.proto = firewall::Proto::Udp;
    deny_v4_cidr.src = {Ipv4Address{{10, 0, 0, 0}}, 8};
    deny_v4_cidr.dst = {Ipv4Address{{0, 0, 0, 0}}, 0};
    deny_v4_cidr.src_port = {0, 0xFFFFu};
    deny_v4_cidr.dst_port = {8080, 8080};
    deny_v4_cidr.action = firewall::Action::Deny;
    const u32 idx_v4 = firewall::FwAdd(deny_v4_cidr);
    EXPECT_TRUE(idx_v4 < firewall::kFwMaxRules);

    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Udp, other64, local6, 40000, 8080,
                                     0, &matched),
              firewall::Action::Allow);
    EXPECT_EQ(matched, firewall::kFwMaxRules);

    // FwClearRulesV6 removes IPv6 rules while keeping IPv4 rules active.
    firewall::FwClearRulesV6();
    EXPECT_EQ(firewall::FwEvaluateV6(firewall::Direction::Ingress, firewall::Proto::Udp, other64, local6, 40000, 5353,
                                     0, &matched),
              firewall::Action::Allow);
    EXPECT_EQ(firewall::FwEvaluate(firewall::Direction::Ingress, firewall::Proto::Udp, Ipv4Address{{10, 1, 2, 3}},
                                   kHostIp, 40000, 8080, 0, &matched),
              firewall::Action::Deny);
    EXPECT_EQ(matched, idx_v4);

    firewall::FwInit();
}

// -----------------------------------------------------------------
// S9: ICMPv6 ingress and egress go through the firewall (LG-net-dns-firewall)
// -----------------------------------------------------------------
void TestS9Icmpv6FirewallCoverage()
{
    ResetNetStackForTest();
    firewall::FwInit();
    firewall::ConntrackReset();

    // Modified EUI-64 link-local address of kHostMac (RFC 4291 appendix A).
    const Ipv6Address our_ll{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, static_cast<u8>(kHostMac.octets[0] ^ 0x02),
                              kHostMac.octets[1], kHostMac.octets[2], 0xFF, 0xFE, kHostMac.octets[3],
                              kHostMac.octets[4], kHostMac.octets[5]}};
    const Ipv6Address peer_ll{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xFF, 0xFE, 0xAA, 0xBB, 0xCC}};
    const Ipv6Address all_nodes{{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};

    // Build and inject one ICMPv6 message (`body` follows the 4-byte header).
    auto inject =
        [&](const Ipv6Address& src, const Ipv6Address& dst, u8 type, const u8* body, u32 body_len, u8 hop_limit)
    {
        u8 frame[160] = {};
        std::memcpy(frame, kHostMac.octets, 6);
        std::memcpy(frame + 6, kPeerMac.octets, 6);
        frame[12] = 0x86;
        frame[13] = 0xDD;
        u8 msg[96] = {};
        msg[0] = type;
        std::memcpy(msg + 4, body, body_len);
        const u32 msg_len = 4u + body_len;
        const u16 ck = Ipv6PseudoChecksum(src, dst, 58, msg, msg_len);
        msg[2] = static_cast<u8>(ck >> 8);
        msg[3] = static_cast<u8>(ck & 0xFF);
        const u64 hlen = Ipv6HeaderBuild(frame + 14, src, dst, 58, static_cast<u16>(msg_len), hop_limit);
        std::memcpy(frame + 14 + hlen, msg, msg_len);
        NetStackInjectRx(0, frame, 14 + hlen + msg_len);
    };
    const u8 echo_body[8] = {0, 1, 0, 1, 'p', 'i', 'n', 'g'};
    u8 ns_body[20] = {};
    std::memcpy(ns_body + 4, our_ll.octets, 16);
    const u8 ra_body[12] = {64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0};

    auto deny_icmp = [&](firewall::Direction dir)
    {
        firewall::FwRuleV6 r{};
        r.dir = dir;
        r.proto = firewall::Proto::Icmp;
        r.src_port = {0, 0xFFFFu};
        r.dst_port = {0, 0xFFFFu};
        r.action = firewall::Action::Deny;
        return firewall::FwAddRuleV6(r);
    };

    // 0. Baseline with no rules: an echo request is answered.
    {
        const u32 tx0 = g_tx.ipv6_tx_count;
        inject(peer_ll, our_ll, 128, echo_body, sizeof(echo_body), 64);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
    }

    // 1. Ingress deny ICMP: echo request and Router Advertisement are dropped
    //    before HandleIcmpv6 (rx_icmpv6 does not move); a Neighbor
    //    Solicitation (hop 255) still reaches ND and is answered.
    const u32 deny_in = deny_icmp(firewall::Direction::Ingress);
    EXPECT_TRUE(deny_in != firewall::kFwMaxRules);
    {
        const u32 tx0 = g_tx.ipv6_tx_count;
        const u64 rx0 = Ipv6StatsRead().rx_icmpv6;
        const u64 denied0 = firewall::FwStatsRead().ingress_denied;
        inject(peer_ll, our_ll, 128, echo_body, sizeof(echo_body), 64);
        inject(peer_ll, all_nodes, 134, ra_body, sizeof(ra_body), 255);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0);
        EXPECT_EQ(Ipv6StatsRead().rx_icmpv6, rx0);
        EXPECT_EQ(firewall::FwStatsRead().ingress_denied, denied0 + 2u);

        const u64 ns0 = Ipv6StatsRead().nd_solicit_rx;
        inject(peer_ll, our_ll, 135, ns_body, sizeof(ns_body), 255);
        EXPECT_EQ(Ipv6StatsRead().nd_solicit_rx, ns0 + 1u);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
    }
    firewall::FwRemove(deny_in);

    // 2. Egress deny ICMP: the echo reply and the Router Solicitation are
    //    refused; the Neighbor Advertisement answering a NS still goes out.
    const u32 deny_out = deny_icmp(firewall::Direction::Egress);
    EXPECT_TRUE(deny_out != firewall::kFwMaxRules);
    {
        const u32 tx0 = g_tx.ipv6_tx_count;
        inject(peer_ll, our_ll, 128, echo_body, sizeof(echo_body), 64);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0);
        EXPECT_FALSE(Ipv6SendRouterSolicitation(0));
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0);
        inject(peer_ll, our_ll, 135, ns_body, sizeof(ns_body), 255);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
    }
    firewall::FwRemove(deny_out);

    // 3. Default-deny ingress must not break neighbour discovery: the NS is
    //    answered, an echo request is dropped.
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Deny);
    {
        const u32 tx0 = g_tx.ipv6_tx_count;
        inject(peer_ll, our_ll, 135, ns_body, sizeof(ns_body), 255);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
        inject(peer_ll, our_ll, 128, echo_body, sizeof(echo_body), 64);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
    }
    firewall::FwSetDefaultPolicy(firewall::Direction::Ingress, firewall::Action::Allow);

    // 4. With the rules gone everything flows again.
    {
        const u32 tx0 = g_tx.ipv6_tx_count;
        inject(peer_ll, our_ll, 128, echo_body, sizeof(echo_body), 64);
        EXPECT_EQ(g_tx.ipv6_tx_count, tx0 + 1u);
        EXPECT_TRUE(Ipv6SendRouterSolicitation(0));
    }
    firewall::FwInit();
}

} // namespace

// unseeded-pool-key-consumers: with no credited entropy the ephemeral keys, the
// pre-master secret and the SNonce would come from clock readings.
void TestUnseededPoolRefusesKeys()
{
    using namespace duetos::net::wireless;
    core::g_pool_seeded = false;
    {
        DupCertMockServer srv{};
        tls::TlsSocketState sock{};
        tls::TlsTransport tr{DupCertRead, DupCertWrite, &srv};
        u8 cr[tls::kClientRandomBytes] = {};
        u8 pms[tls::kPreMasterSecretBytes] = {0x03, 0x03};
        EXPECT_FALSE(tls::TlsSocketHandshake(&sock, tr, "tls-loopback.duetos.test", cr, pms));
        EXPECT_EQ(srv.writes_seen, 0u); // no ClientHello
        EXPECT_EQ(sock.conn.state, tls::State::Failed);
        EXPECT_TRUE(sock.conn.err != nullptr && std::strcmp(sock.conn.err, "no secure random source") == 0);
    }
    u8 pmk[32];
    std::memset(pmk, 0x5Au, sizeof(pmk));
    const u8 spa[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 aa[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    EapolKeyFrame m1{};
    m1.version = 2;
    m1.packet_type = kEapolPacketTypeKey;
    m1.descriptor_type = kEapolKeyDescriptorRsn;
    m1.key_info = kKiKeyType | kKiAck | kKdvHmacSha1;
    m1.key_length = 16;
    u8 m1_buf[256];
    u32 m1_len = 0;
    EXPECT_TRUE(EapolKeyBuild(m1, m1_buf, sizeof(m1_buf), &m1_len).has_value());
    FourWayContext ctx{};
    FourWayInit(ctx, pmk, spa, aa, false, false);
    EXPECT_FALSE(FourWayProcessIncoming(ctx, m1_buf, m1_len).has_value());
    EXPECT_FALSE(ctx.ptk_valid);
    core::g_pool_seeded = true;
    // The access point repeats M1; the refusal must not have used it up.
    EXPECT_TRUE(FourWayProcessIncoming(ctx, m1_buf, m1_len).has_value());
    EXPECT_TRUE(ctx.ptk_valid);
}

// The pre-master secret is drawn before the handshake asks about the pool, so the
// pool may be seeded by then. The secret's own draw has to be the one that asks.
void TestUnseededPreMasterSecretIsNotUsed()
{
    core::g_pool_seeded = false;
    core::g_seed_after_next_ask = true;
    tls::TlsSocketState sock{};
    EXPECT_EQ(tls::TlsSocketConnect(&sock, "tls-loopback.duetos.test", 0x0100007Fu, 443), -1);
    EXPECT_FALSE(core::g_seed_after_next_ask); // it asked before it connected
    EXPECT_EQ(sock.conn.state, tls::State::Failed);
    EXPECT_TRUE(sock.conn.err != nullptr && std::strcmp(sock.conn.err, "no secure random source") == 0);
    core::g_seed_after_next_ask = false;
    core::g_pool_seeded = true;
}

int main()
{
    TestC1TcpOptionsSackOverflow();
    TestC2AndM4TlsHardening();
    TestC3Ipv6L4FirewallBypass();
    TestH1FirewallNoPinholeOnDeniedEgress();
    TestH2CookieHardening();
    TestH3HttpHardening();
    TestH4ListenerCloseReclamation();
    TestH5PrivilegedAndKernelPortProtection();
    TestH6AndL1WirelessHardening();
    TestM1Ipv4FragmentAndChecksums();
    TestM2ArpPoisoningHardening();
    TestM3TcpMssAndCubicSaturation();
    TestL1Icmpv6AndDhcpXid();
    TestDhcpAckArpSeedingAndSpoofRejection();
    TestWave10Ipv6ConntrackAndLoopbackIsolation();
    TestWave11Ipv6PrefixFirewallRules();
    TestS9Icmpv6FirewallCoverage();
    TestUnseededPoolRefusesKeys();
    TestUnseededPreMasterSecretIsNotUsed();
    return duetos_host_test::finish_main("net_security_hardening");
}
