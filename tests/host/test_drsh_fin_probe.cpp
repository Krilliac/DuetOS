/*
 * Hosted test for FL-1223-drsh-fin: a drsh client that closes sends the same
 * FIN as one that only half-closes and still reads. While a command runs the
 * shell channel must tell them apart: the closed one ends the command (its
 * system answers data with a reset, a loopback pair with a broken pipe), the
 * half-closed one gets its result.
 *
 * Real code: drsh_shell.cpp (channel loop and stop hook), drsh_transport.cpp,
 * drsh_crypto.cpp, drsh_auth.cpp (keys) and shell_depth.cpp. The socket layer,
 * the console capture and Dispatch are models below. The client end checks
 * every frame the server sent with the real RecvFrame, so a frame that was
 * lost, repeated or sent out of order fails its MAC.
 */

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/video/console.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "net/drsh/drsh.h"
#include "net/drsh/drsh_internal.h"
#include "net/socket.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "shell/shell_depth.h"
#include "time/timekeeper.h"
#include "util/random.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::net::drsh;
using namespace duetos::net::drsh::internal;

namespace
{

enum class Peer
{
    Open,       // sent no FIN
    HalfClosed, // FIN, still reads
    Closed,     // FIN, answers the next data with a reset
    LoopClosed, // loopback pair whose other end was released: broken pipe
};

struct MockSocket
{
    std::vector<u8> c2s; // what the client sent before its FIN
    std::size_t c2s_off = 0;
    std::vector<u8> s2c; // what the server's socket took
    Peer peer = Peer::Open;
    bool gone = false; // SocketConnectionGone
    // Send window, in turn: an entry is that many bytes (over any number of
    // calls), 0 is one refused call. The last entry repeats. Empty = no limit.
    std::vector<u32> room;
    std::size_t room_at = 0;
    u32 room_left = 0;
    bool room_loaded = false;
    volatile bool* stop = nullptr;
    u32 sends_while_command = 0;
};

MockSocket g_sock;

// The client acts (FIN, close) once the server has read all it sent: it got
// the greeting, sent its command and left.
bool ClientDone()
{
    return g_sock.peer != Peer::Open && g_sock.c2s_off == g_sock.c2s.size();
}
u64 g_now_ns = 5'000'000'000ULL;
bool g_in_command = false;

// The command Dispatch models.
bool g_cmd_stopped = false;
u32 g_cmd_polls = 0;
char* g_capture_buf = nullptr;
u32 g_capture_cap = 0;
u32* g_capture_len = nullptr;

constexpr u64 kPollNs = 10'000'000ULL; // one stop poll every 10 ms

} // namespace

namespace duetos::core
{
bool RandomIsSeeded()
{
    return true;
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0x5A, static_cast<std::size_t>(len));
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
bool AuthTaskChannelBind(u64, AuthChannel)
{
    return true;
}
void AuthTaskChannelUnbind(u64) {}

namespace shell::internal
{
u64 ShellChainKey()
{
    return 42;
}

// `pause` never ends on its own (here: 30 s); `work` takes 5 s and prints.
// Both poll the stop hook as kernel commands do.
void Dispatch(char* line)
{
    const std::string cmd(line);
    const u32 polls = (cmd == "pause") ? 3000u : (cmd == "work") ? 500u : 0u;
    g_in_command = true;
    g_cmd_stopped = false;
    g_cmd_polls = 0;
    for (u32 i = 0; i < polls && !g_cmd_stopped; ++i)
    {
        g_now_ns += kPollNs;
        ++g_cmd_polls;
        g_cmd_stopped = ShellChainStopRequested();
    }
    g_in_command = false;
    if (!g_cmd_stopped && cmd == "work" && g_capture_buf != nullptr && g_capture_cap >= 5)
    {
        std::memcpy(g_capture_buf, "done\n", 5);
        *g_capture_len = 5;
    }
}
} // namespace shell::internal
} // namespace duetos::core

namespace duetos::drivers::video
{
bool ConsoleBeginCapture(char* buf, u32 cap, u32* len_out)
{
    g_capture_buf = buf;
    g_capture_cap = cap;
    g_capture_len = len_out;
    return true;
}
void ConsoleEndCapture()
{
    g_capture_buf = nullptr;
}
} // namespace duetos::drivers::video

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void SchedYield() {}
void SchedSleepTicks(u64 ticks)
{
    g_now_ns += ticks * 10'000'000ULL;
}
u64 CurrentTaskId()
{
    return 42;
}
} // namespace duetos::sched

namespace duetos::time
{
u64 MonotonicNs()
{
    return g_now_ns;
}
} // namespace duetos::time

namespace duetos::net
{
i64 SocketSendStream(u32, const u8*, u32)
{
    return -32; // drsh never makes the blocking call
}
bool SocketConnectionGone(u32)
{
    return g_sock.gone;
}
bool SocketPollStateRead(u32, SocketPollState* out)
{
    *out = {};
    out->peer_finished = ClientDone();
    return true;
}
i64 SocketSendStreamNonblocking(u32, const u8* data, u32 len)
{
    if (g_sock.gone)
        return -107;
    if (g_sock.peer == Peer::LoopClosed && ClientDone())
        return -32;
    u32 take = len;
    if (!g_sock.room.empty())
    {
        if (!g_sock.room_loaded)
        {
            g_sock.room_left = g_sock.room[g_sock.room_at];
            g_sock.room_loaded = true;
        }
        take = (len < g_sock.room_left) ? len : g_sock.room_left;
        g_sock.room_left -= take;
        if (g_sock.room_left == 0)
        {
            if (g_sock.room_at + 1 < g_sock.room.size())
                ++g_sock.room_at;
            g_sock.room_loaded = false;
        }
    }
    if (take == 0)
        return -11;
    g_sock.s2c.insert(g_sock.s2c.end(), data, data + take);
    g_sock.sends_while_command += g_in_command ? 1u : 0u;
    // A system whose program closed the socket answers data with a reset.
    if (g_sock.peer == Peer::Closed && ClientDone())
        g_sock.gone = true;
    return take;
}
i64 SocketRecvStream(u32, u8* buf, u32 cap)
{
    if (g_sock.gone)
        return -104;
    const std::size_t left = g_sock.c2s.size() - g_sock.c2s_off;
    if (left == 0)
    {
        if (g_sock.peer != Peer::Open)
            return 0;        // the FIN
        *g_sock.stop = true; // an open client that sends no more: end the test
        return -110;
    }
    const std::size_t n = (cap < left) ? cap : left;
    std::memcpy(buf, g_sock.c2s.data() + g_sock.c2s_off, n);
    g_sock.c2s_off += n;
    return static_cast<i64>(n);
}
void SocketSetRecvTimeout(u32, u64) {}
bool SocketShutdown(u32, u32)
{
    return true;
}
} // namespace duetos::net

namespace
{

struct ClientEnd
{
    std::vector<u8>* out;
    const std::vector<u8>* in;
    std::size_t in_off;
};

bool ClientRead(void* ctx, u8* buf, u32 len)
{
    auto* e = static_cast<ClientEnd*>(ctx);
    if (e->in_off + len > e->in->size())
        return false;
    std::memcpy(buf, e->in->data() + e->in_off, len);
    e->in_off += len;
    return true;
}

bool ClientWrite(void* ctx, const u8* buf, u32 len)
{
    auto* e = static_cast<ClientEnd*>(ctx);
    e->out->insert(e->out->end(), buf, buf + len);
    return true;
}

struct Run
{
    bool service_ok = false;
    bool cmd_stopped = false;
    u32 cmd_polls = 0;
    u32 sends_while_command = 0;
    std::vector<std::string> frames; // payloads of the ChannelData frames, in order
    bool all_frames_valid = true;    // each one passed the client's MAC check
    std::size_t tail_bytes = 0;      // bytes behind the last whole frame
};

// The client sends one command line and then does what `peer` says. Runs the
// real channel loop over the real socket transport.
Run RunCommand(const char* line, Peer peer, std::vector<u32> room = {})
{
    DrshSession srv{};
    DrshSession cli{};
    const u8 pmk[kDrshPmkBytes] = {9, 8, 7, 6, 5, 4, 3, 2, 1};
    const u8 ns[kDrshNonceBytes] = {0x10, 0x20, 0x30};
    const u8 nc[kDrshNonceBytes] = {0x40, 0x50, 0x60};
    DeriveSessionKeys(pmk, ns, nc, DrshRole::Server, srv);
    DeriveSessionKeys(pmk, ns, nc, DrshRole::Client, cli);
    srv.authenticated = true;
    cli.authenticated = true;

    volatile bool stop = false;
    g_sock = MockSocket{};
    g_sock.peer = peer;
    g_sock.room = room;
    g_sock.stop = &stop;

    ClientEnd end{&g_sock.c2s, &g_sock.s2c, 0};
    DrshTransport ct{};
    ct.ctx = &end;
    ct.ReadExact = &ClientRead;
    ct.WriteAll = &ClientWrite;
    EXPECT_TRUE(SendFrame(ct, cli, kDrshFrameChannelData, kDrshChannelShell, reinterpret_cast<const u8*>(line),
                          static_cast<u32>(std::strlen(line))));

    DrshTransport st{};
    EXPECT_TRUE(MakeSocketTransport(0, &stop, st));
    TransportMarkAuthenticated(st);
    Run r;
    r.service_ok = ShellChannelService(st, srv, kDrshChannelShell, &stop);
    st.Close(st.ctx);
    r.cmd_stopped = g_cmd_stopped;
    r.cmd_polls = g_cmd_polls;
    r.sends_while_command = g_sock.sends_while_command;

    for (;;)
    {
        const std::size_t before = end.in_off;
        u8 type = 0;
        u8 chan = 0;
        u8 payload[kDrshMaxPayload];
        u32 len = 0;
        if (!RecvFrame(ct, cli, &type, &chan, payload, &len))
        {
            // Out of bytes is the normal end; a whole frame that fails is not.
            r.tail_bytes = g_sock.s2c.size() - before;
            if (r.tail_bytes >= kDrshFrameHdrBytes + kDrshHmacTagBytes && end.in_off != before)
                r.all_frames_valid = false;
            break;
        }
        if (type != kDrshFrameChannelData || chan != kDrshChannelShell)
            r.all_frames_valid = false;
        r.frames.emplace_back(reinterpret_cast<const char*>(payload), len);
    }
    return r;
}

u32 CountEmpty(const Run& r)
{
    u32 n = 0;
    for (const std::string& f : r.frames)
        n += f.empty() ? 1u : 0u;
    return n;
}

std::vector<std::string> WithoutEmpty(const Run& r)
{
    std::vector<std::string> out;
    for (const std::string& f : r.frames)
        if (!f.empty())
            out.push_back(f);
    return out;
}

const std::string kPrompt = "drsh$ ";

// A client that closed: `pause` ends within about a probe interval instead of
// holding the channel until `drshd stop`.
void ClosedPeerEndsTheCommand()
{
    const Run tcp = RunCommand("pause", Peer::Closed);
    EXPECT_TRUE(tcp.cmd_stopped);
    EXPECT_TRUE(tcp.cmd_polls <= 250u); // 2.5 s of its 30 s
    EXPECT_FALSE(tcp.service_ok);       // the session goes with the link

    const Run loop = RunCommand("pause", Peer::LoopClosed);
    EXPECT_TRUE(loop.cmd_stopped);
    EXPECT_TRUE(loop.cmd_polls <= 250u);
    EXPECT_FALSE(loop.service_ok);
}

// A client that only half-closed still gets the result of a slow command,
// and every frame on the way authenticates in order.
void HalfClosedPeerGetsTheResult()
{
    const Run r = RunCommand("work", Peer::HalfClosed);
    EXPECT_FALSE(r.cmd_stopped);
    EXPECT_EQ(r.cmd_polls, 500u);
    EXPECT_TRUE(r.all_frames_valid);
    EXPECT_EQ(r.tail_bytes, 0u);
    const std::vector<std::string> text = WithoutEmpty(r);
    EXPECT_EQ(text.size(), 3u);
    if (text.size() == 3)
    {
        EXPECT_TRUE(text[0] == kPrompt);
        EXPECT_TRUE(text[1] == "done\n");
        EXPECT_TRUE(text[2] == kPrompt);
    }
    // 5 s of work: about one probe a second, not one per poll.
    const u32 probes = CountEmpty(r);
    EXPECT_TRUE(probes >= 4u && probes <= 6u);
    // Probes are empty frames behind the first prompt and before the result.
    EXPECT_TRUE(!r.frames.empty() && r.frames.front() == kPrompt);
    EXPECT_TRUE(r.frames.size() >= 2 && r.frames[r.frames.size() - 2] == "done\n");
}

// No FIN, no probe: an interactive client sees nothing new.
void OpenPeerSeesNoProbe()
{
    const Run r = RunCommand("work", Peer::Open);
    EXPECT_FALSE(r.cmd_stopped);
    EXPECT_EQ(r.sends_while_command, 0u);
    EXPECT_EQ(CountEmpty(r), 0u);
    EXPECT_TRUE(r.all_frames_valid);
    EXPECT_EQ(WithoutEmpty(r).size(), 3u);
}

// The socket takes a probe in pieces, or not at all for a while: the stream
// stays whole (no frame torn, repeated or out of sequence) and the command
// is not ended for it.
void SlowReaderKeepsTheStreamWhole()
{
    // The greeting (26 bytes) passes, then 3 bytes, two refusals, 1 byte, ...
    const Run pieces = RunCommand("work", Peer::HalfClosed, {26, 3, 0, 0, 1, 0, 7, 0, 2, 5, 0, 4096});
    EXPECT_FALSE(pieces.cmd_stopped);
    EXPECT_TRUE(pieces.all_frames_valid);
    EXPECT_EQ(pieces.tail_bytes, 0u);
    const std::vector<std::string> text = WithoutEmpty(pieces);
    EXPECT_EQ(text.size(), 3u);
    EXPECT_TRUE(text.size() == 3 && text[1] == "done\n");
    EXPECT_TRUE(CountEmpty(pieces) >= 1u);

    // One byte per call.
    const Run bytes = RunCommand("work", Peer::HalfClosed, {26, 1});
    EXPECT_FALSE(bytes.cmd_stopped);
    EXPECT_TRUE(bytes.all_frames_valid);
    EXPECT_EQ(bytes.tail_bytes, 0u);
    EXPECT_EQ(WithoutEmpty(bytes).size(), 3u);

    // A reader that takes nothing more: the command still runs to its end (the
    // write of the result then gives up after the stall limit, as before).
    const Run stuck = RunCommand("work", Peer::HalfClosed, {26, 0});
    EXPECT_FALSE(stuck.cmd_stopped);
    EXPECT_EQ(stuck.cmd_polls, 500u);
    EXPECT_TRUE(stuck.all_frames_valid);
    EXPECT_EQ(stuck.tail_bytes, 0u);
    EXPECT_EQ(stuck.frames.size(), 1u); // the greeting only
}

} // namespace

int main()
{
    ClosedPeerEndsTheCommand();
    HalfClosedPeerGetsTheResult();
    OpenPeerSeesNoProbe();
    SlowReaderKeepsTheStreamWhole();
    return ::duetos_host_test::finish_main("drsh_fin_probe");
}
