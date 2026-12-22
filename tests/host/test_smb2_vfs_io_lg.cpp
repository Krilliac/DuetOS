// tests/host/test_smb2_vfs_io_lg.cpp
//
// LG-netfs host regressions for the SMB2 VFS-facing helpers (kernel/net/smb2.cpp):
//   BS7  Smb2WriteFile / Smb2ReadFile report the bytes that landed when a later
//        chunk fails, instead of -1 (vfs.cpp then commits the real size to quota).
//   BS8  Each mount has its own wire buffer, and calls on one mount are serialized:
//        a VFS call on another mount cannot overwrite a reply that is still being
//        parsed, and a second call on the same mount waits for the first.
//   BS27 Smb2ListDirStream keeps paging past 64 QUERY_DIRECTORY responses.
//   d-rofs A server that never ends a listing cannot hold the mount ("." for
//        ever, one new name per nearly-timed-out reply); an unregister stops a
//        running listing after the RPC in flight; the directory is closed.
//   Mount handles carry a generation: a handle kept past Smb2UnregisterMount
//   (an open fd's VfsNode) never reaches a later mount that reuses the slot.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/smb2.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::smb2;

constexpr u32 kStatusDiskFullLocal = 0xC000007Fu;      // STATUS_DISK_FULL
constexpr u32 kStatusIoDeviceErrorLocal = 0xC0000185u; // STATUS_IO_DEVICE_ERROR

void PutLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void PutLe32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4u; ++i)
    {
        p[i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
    }
}

void PutLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
    {
        p[i] = static_cast<u8>((v >> (8u * i)) & 0xFFu);
    }
}

// The transport's clock is new with the listing time limit; the RED build has none.
template <typename Transport> void SetClock(Transport& t, u64 (*fn)(void*))
{
    if constexpr (requires { t.monotonic_ticks; })
    {
        t.monotonic_ticks = fn;
    }
    else
    {
        (void)fn;
    }
}

// Sequential canned-response transport: replies are queued up front in
// message-id order; requests are recorded and otherwise ignored.
struct CannedTransport
{
    std::vector<u8> rx;
    usize rx_pos = 0u;
    u64 next_msg_id = 0u;

    void Queue(u16 command, u32 status, const std::vector<u8>& body)
    {
        Smb2Header hdr{};
        hdr.command = command;
        hdr.flags = kSmb2FlagServerToRedir;
        hdr.status = status;
        hdr.message_id = next_msg_id++;
        const usize pkt_len = kSmb2HeaderBytes + body.size();
        u8 nb[4] = {};
        EXPECT_TRUE(Smb2EncodeNetbiosHeader(static_cast<u32>(pkt_len), nb));
        rx.insert(rx.end(), nb, nb + 4u);
        std::vector<u8> pkt(pkt_len, 0u);
        EXPECT_TRUE(Smb2EncodeHeader(hdr, pkt.data(), pkt.size()));
        if (!body.empty())
        {
            std::memcpy(pkt.data() + kSmb2HeaderBytes, body.data(), body.size());
        }
        rx.insert(rx.end(), pkt.begin(), pkt.end());
    }

    void QueueCreate()
    {
        std::vector<u8> b(88u, 0u);
        PutLe16(b.data(), 89u);
        PutLe64(b.data() + 64u, 0x1111u); // FileId.Persistent
        PutLe64(b.data() + 72u, 0x2222u); // FileId.Volatile
        Queue(kCmdCreate, kStatusSuccess, b);
    }

    void QueueClose()
    {
        std::vector<u8> b(60u, 0u);
        PutLe16(b.data(), 60u);
        Queue(kCmdClose, kStatusSuccess, b);
    }

    void QueueError(u16 command, u32 status)
    {
        std::vector<u8> b(9u, 0u);
        PutLe16(b.data(), 9u);
        Queue(command, status, b);
    }

    void QueueWriteOk(u32 count)
    {
        std::vector<u8> b(16u, 0u);
        PutLe16(b.data(), 17u);
        PutLe32(b.data() + 4u, count);
        Queue(kCmdWrite, kStatusSuccess, b);
    }

    void QueueReadOk(const u8* data, u32 len)
    {
        // StructureSize 17, DataOffset 80 (header 64 + 16), DataLength.
        std::vector<u8> b(16u + len, 0u);
        PutLe16(b.data(), 17u);
        b[2] = 80u;
        PutLe32(b.data() + 4u, len);
        std::memcpy(b.data() + 16u, data, len);
        Queue(kCmdRead, kStatusSuccess, b);
    }

    void QueueDirPage(const char* name)
    {
        // One FILE_ID_BOTH_DIR_INFORMATION entry (104 fixed bytes + UTF-16LE name).
        const usize name_chars = std::strlen(name);
        std::vector<u8> entry(104u + name_chars * 2u, 0u);
        PutLe32(entry.data(), 0u);                                     // NextEntryOffset
        PutLe64(entry.data() + 40u, 7u);                               // EndOfFile
        PutLe32(entry.data() + 56u, 0x80u);                            // FILE_ATTRIBUTE_NORMAL
        PutLe32(entry.data() + 60u, static_cast<u32>(name_chars * 2)); // FileNameLength
        for (usize i = 0; i < name_chars; ++i)
        {
            entry[104u + i * 2u] = static_cast<u8>(name[i]);
        }
        std::vector<u8> b(8u, 0u);
        PutLe16(b.data(), 9u);
        PutLe16(b.data() + 2u, static_cast<u16>(kSmb2HeaderBytes + 8u));
        PutLe32(b.data() + 4u, static_cast<u32>(entry.size()));
        b.insert(b.end(), entry.begin(), entry.end());
        Queue(kCmdQueryDirectory, kStatusSuccess, b);
    }

    Smb2Transport Make()
    {
        return Smb2Transport{
            [](void* ctx, u8* buf, u32 len) -> i64
            {
                auto* self = static_cast<CannedTransport*>(ctx);
                if (self->rx_pos >= self->rx.size())
                {
                    return 0;
                }
                const usize avail = self->rx.size() - self->rx_pos;
                const usize take = (len < avail) ? len : avail;
                std::memcpy(buf, self->rx.data() + self->rx_pos, take);
                self->rx_pos += take;
                return static_cast<i64>(take);
            },
            [](void*, const u8*, u32 len) -> i64 { return static_cast<i64>(len); },
            this,
        };
    }
};

// A connected-looking client over a canned transport (signing off), registered
// as a writable mount.
u32 RegisterCannedMount(CannedTransport* ct, const char* name, const char* mount_point)
{
    Smb2Client cli{};
    Smb2ClientInit(&cli, ct->Make());
    cli.negotiated = true;
    cli.authenticated = true;
    cli.tree_connected = true;
    cli.session_id = 1u;
    cli.tree_id = 1u;
    return Smb2RegisterMount(name, mount_point, "srv", "share", cli, false);
}

// ---------------------------------------------------------------------------
// BS7: partial progress is reported, not discarded.
// ---------------------------------------------------------------------------
void TestPartialWriteReportsLandedBytes()
{
    Smb2ResetMounts();
    auto ct = std::make_unique<CannedTransport>();
    ct->QueueCreate();
    ct->QueueWriteOk(32768u);                        // first 32 KiB chunk lands
    ct->QueueError(kCmdWrite, kStatusDiskFullLocal); // second chunk refused
    ct->QueueClose();
    const u32 mh = RegisterCannedMount(ct.get(), "bs7w", "/smb/bs7w");
    EXPECT_TRUE(mh != kSmb2InvalidHandle);

    std::vector<u8> data(65536u, 0x5Au);
    const i64 rc = Smb2WriteFile(mh, "/big.bin", 0u, data.data(), data.size(), true);
    EXPECT_EQ(rc, static_cast<i64>(32768));
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

void TestWriteFailingFirstChunkStillFails()
{
    Smb2ResetMounts();
    auto ct = std::make_unique<CannedTransport>();
    ct->QueueCreate();
    ct->QueueError(kCmdWrite, kStatusDiskFullLocal);
    ct->QueueClose();
    const u32 mh = RegisterCannedMount(ct.get(), "bs7w0", "/smb/bs7w0");
    EXPECT_TRUE(mh != kSmb2InvalidHandle);
    const u8 data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    EXPECT_EQ(Smb2WriteFile(mh, "/f.bin", 0u, data, sizeof(data), true), static_cast<i64>(-1));
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

void TestPartialReadReportsLandedBytes()
{
    Smb2ResetMounts();
    std::vector<u8> first(32768u);
    for (usize i = 0; i < first.size(); ++i)
    {
        first[i] = static_cast<u8>(i * 7u);
    }
    auto ct = std::make_unique<CannedTransport>();
    ct->QueueCreate();
    ct->QueueReadOk(first.data(), static_cast<u32>(first.size()));
    ct->QueueError(kCmdRead, kStatusIoDeviceErrorLocal);
    ct->QueueClose();
    const u32 mh = RegisterCannedMount(ct.get(), "bs7r", "/smb/bs7r");
    EXPECT_TRUE(mh != kSmb2InvalidHandle);

    std::vector<u8> out(65536u, 0u);
    const i64 rc = Smb2ReadFile(mh, "/big.bin", 0u, out.data(), out.size());
    EXPECT_EQ(rc, static_cast<i64>(32768));
    EXPECT_TRUE(std::memcmp(out.data(), first.data(), first.size()) == 0);
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

// ---------------------------------------------------------------------------
// BS27: listing does not stop silently after 64 pages.
// ---------------------------------------------------------------------------
void TestListDirPagesPast64()
{
    Smb2ResetMounts();
    constexpr u32 kPages = 100u;
    auto ct = std::make_unique<CannedTransport>();
    ct->QueueCreate();
    for (u32 i = 0; i < kPages; ++i)
    {
        char name[16] = {};
        std::snprintf(name, sizeof(name), "f%03u.txt", i);
        ct->QueueDirPage(name);
    }
    ct->QueueError(kCmdQueryDirectory, kStatusNoMoreFiles);
    ct->QueueClose();
    const u32 mh = RegisterCannedMount(ct.get(), "bs27", "/smb/bs27");
    EXPECT_TRUE(mh != kSmb2InvalidHandle);

    u32 seen = 0u;
    auto count_cb = [](const Smb2DirEntry&, void* c) -> bool
    {
        ++(*static_cast<u32*>(c));
        return true;
    };
    const i32 rc = Smb2ListDirStream(mh, "/", count_cb, &seen);
    EXPECT_EQ(rc, static_cast<i32>(kPages));
    EXPECT_EQ(seen, kPages);
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

// ---------------------------------------------------------------------------
// d-rofs: a listing always ends.
// ---------------------------------------------------------------------------

// Answers each CREATE / QUERY_DIRECTORY / CLOSE as it is sent; the directory
// never ends.
struct EndlessDirServer
{
    CannedTransport ct;
    bool only_dots = false;
    u32 end_after = 0u;       // NO_MORE_FILES at this query (0 = never)
    u64 ticks_per_reply = 0u; // clock advance per QUERY_DIRECTORY reply
    u64 now = 1000u;
    u32 park_on_query = 0u; // 1-based query that waits for `released` (0 = never)
    std::atomic<bool> parked{false};
    std::atomic<bool> released{false};
    u32 queries = 0u;
    u32 closes = 0u;

    static i64 Write(void* ctx, const u8* buf, u32 len)
    {
        auto* self = static_cast<EndlessDirServer*>(ctx);
        const u8* h = (len >= 4u && buf[0] == 0u) ? buf + 4u : buf; // skip the NetBIOS length
        if (static_cast<usize>(buf + len - h) < kSmb2HeaderBytes || h[0] != 0xFEu)
        {
            return static_cast<i64>(len);
        }
        const u16 command = static_cast<u16>(h[12] | (h[13] << 8u));
        if (command == kCmdCreate)
        {
            self->ct.QueueCreate();
        }
        else if (command == kCmdClose)
        {
            ++self->closes;
            self->ct.QueueClose();
        }
        else if (command == kCmdQueryDirectory)
        {
            self->Query();
        }
        return static_cast<i64>(len);
    }

    void Query()
    {
        ++queries;
        now += ticks_per_reply;
        if (queries == park_on_query)
        {
            parked = true;
            while (!released)
            {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }
        if (end_after != 0u && queries >= end_after)
        {
            ct.QueueError(kCmdQueryDirectory, kStatusNoMoreFiles);
            return;
        }
        char name[16] = {};
        std::snprintf(name, sizeof(name), "f%05u", queries);
        ct.QueueDirPage(only_dots ? "." : name);
    }

    u32 Register(const char* name, const char* mount_point)
    {
        Smb2Client cli{};
        Smb2Transport t{[](void* ctx, u8* buf, u32 len) -> i64
                        {
                            const Smb2Transport inner = static_cast<EndlessDirServer*>(ctx)->ct.Make();
                            return inner.read(inner.ctx, buf, len);
                        },
                        &EndlessDirServer::Write, this};
        SetClock(t, [](void* ctx) -> u64 { return static_cast<EndlessDirServer*>(ctx)->now; });
        Smb2ClientInit(&cli, t);
        cli.negotiated = true;
        cli.authenticated = true;
        cli.tree_connected = true;
        cli.session_id = 1u;
        cli.tree_id = 1u;
        return Smb2RegisterMount(name, mount_point, "srv", "share", cli, false);
    }
};

bool AcceptEntry(const Smb2DirEntry&, void*)
{
    return true;
}

void TestListDirWithoutProgressStops()
{
    Smb2ResetMounts();
    auto srv = std::make_unique<EndlessDirServer>();
    srv->only_dots = true;
    srv->end_after = 2000u; // keeps the run on unfixed code short
    const u32 mh = srv->Register("dots", "/smb/dots");
    EXPECT_EQ(Smb2ListDirStream(mh, "/", &AcceptEntry, nullptr), -1);
    std::printf("d-rofs smb2 endless dots: %u requests (want <= 16)\n", srv->queries);
    EXPECT_TRUE(srv->queries <= 16u);
    EXPECT_EQ(srv->closes, 1u);
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

// One new name per reply, each just inside the 1000-tick receive timeout.
void TestListDirHasAnOverallTimeLimit()
{
    Smb2ResetMounts();
    auto srv = std::make_unique<EndlessDirServer>();
    srv->ticks_per_reply = 999u;
    srv->end_after = 2000u;
    const u32 mh = srv->Register("slow", "/smb/slow");
    EXPECT_EQ(Smb2ListDirStream(mh, "/", &AcceptEntry, nullptr), -1);
    std::printf("d-rofs smb2 slow server: %u requests (want <= 16)\n", srv->queries);
    EXPECT_TRUE(srv->queries <= 16u);
    EXPECT_EQ(srv->closes, 1u);
    EXPECT_TRUE(Smb2UnregisterMount(mh));
}

void TestUnregisterStopsARunningListing()
{
    Smb2ResetMounts();
    auto srv = std::make_unique<EndlessDirServer>();
    srv->park_on_query = 5u;
    srv->end_after = 2000u;
    const u32 mh = srv->Register("detach", "/smb/detach");
    std::atomic<i32> rc{-2};
    std::thread lister([&] { rc = Smb2ListDirStream(mh, "/", &AcceptEntry, nullptr); });
    while (!srv->parked)
    {
        std::this_thread::yield();
    }
    std::atomic<bool> unregistered{false};
    std::thread detacher([&] { unregistered = Smb2UnregisterMount(mh); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    srv->released = true;
    detacher.join();
    lister.join();
    std::printf("d-rofs smb2 detach: unregistered=%d after %u requests, list rc=%d\n", unregistered.load() ? 1 : 0,
                srv->queries, rc.load());
    EXPECT_TRUE(unregistered.load());
    EXPECT_EQ(rc.load(), -1);
    EXPECT_EQ(srv->queries, 5u);
    EXPECT_EQ(srv->closes, 1u);

    // The slot is usable again.
    auto next = std::make_unique<EndlessDirServer>();
    next->end_after = 4u;
    const u32 mh2 = next->Register("detach2", "/smb/detach2");
    EXPECT_TRUE(mh2 != kSmb2InvalidHandle);
    EXPECT_EQ(Smb2ListDirStream(mh2, "/", &AcceptEntry, nullptr), 3);
    EXPECT_TRUE(Smb2UnregisterMount(mh2));
}

// ---------------------------------------------------------------------------
// BS8: per-mount wire buffers + per-mount serialization.
// ---------------------------------------------------------------------------

// Wraps a loopback server transport. When armed, the read that drains the
// N-th complete server reply parks (after copying the bytes into the
// client's buffer, before returning) until the test releases it.
struct GatedLoopback
{
    Smb2LoopbackServer* srv = nullptr;
    Smb2Transport inner{};
    std::mutex m;
    std::condition_variable cv;
    bool armed = false;
    u32 park_on_reply = 0u;
    u32 replies_drained = 0u;
    bool parked = false;
    bool released = false;

    static i64 Read(void* ctx, u8* buf, u32 len)
    {
        auto* self = static_cast<GatedLoopback*>(ctx);
        const i64 n = self->inner.read(self->inner.ctx, buf, len);
        if (n > 0 && self->srv->tx_pos >= self->srv->tx_len)
        {
            std::unique_lock<std::mutex> lk(self->m);
            ++self->replies_drained;
            if (self->armed && self->replies_drained == self->park_on_reply)
            {
                self->parked = true;
                self->cv.notify_all();
                (void)self->cv.wait_for(lk, std::chrono::seconds(10), [self] { return self->released; });
            }
        }
        return n;
    }

    static i64 Write(void* ctx, const u8* buf, u32 len)
    {
        auto* self = static_cast<GatedLoopback*>(ctx);
        return self->inner.write(self->inner.ctx, buf, len);
    }

    Smb2Transport Make()
    {
        inner = Smb2LoopbackTransport(srv);
        return Smb2Transport{&GatedLoopback::Read, &GatedLoopback::Write, this};
    }

    void Arm(u32 nth_reply_from_now)
    {
        std::lock_guard<std::mutex> lk(m);
        armed = true;
        park_on_reply = replies_drained + nth_reply_from_now;
        parked = false;
        released = false;
    }

    bool WaitParked()
    {
        std::unique_lock<std::mutex> lk(m);
        return cv.wait_for(lk, std::chrono::seconds(10), [this] { return parked; });
    }

    void Release()
    {
        std::lock_guard<std::mutex> lk(m);
        released = true;
        armed = false;
        cv.notify_all();
    }
};

void ConnectLoopback(Smb2Client* c, GatedLoopback* gate)
{
    Smb2ClientInit(c, gate->Make());
    EXPECT_TRUE(Smb2Negotiate(c));
    Smb2Credentials creds{};
    creds.username = "Bob";
    creds.domain = "WORKGROUP";
    creds.password = "Pass123";
    EXPECT_TRUE(Smb2SessionSetupNtlmv2(c, creds));
    EXPECT_TRUE(Smb2TreeConnect(c, "\\\\nas\\media"));
}

std::unique_ptr<Smb2LoopbackServer> MakeServer(const u8* body, u32 len)
{
    auto srv = std::make_unique<Smb2LoopbackServer>();
    Smb2LoopbackInit(srv.get(), kDialectSmb311, "Bob", "WORKGROUP", "Pass123", "\\\\nas\\media");
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "data.txt", body, len));
    return srv;
}

// A is parked between "its READ reply is in the wire buffer" and "the reply
// is parsed"; B runs a whole read on a DIFFERENT mount. With one shared
// global buffer, B's traffic overwrites A's reply.
void TestDifferentMountsDoNotShareWireBuffer()
{
    Smb2ResetMounts();
    static constexpr u8 kBodyA[] = "mount-A payload: alpha alpha alpha";
    static constexpr u8 kBodyB[] = "mount-B payload: bravo";
    auto srv_a = MakeServer(kBodyA, sizeof(kBodyA) - 1u);
    auto srv_b = MakeServer(kBodyB, sizeof(kBodyB) - 1u);
    auto gate_a = std::make_unique<GatedLoopback>();
    auto gate_b = std::make_unique<GatedLoopback>();
    gate_a->srv = srv_a.get();
    gate_b->srv = srv_b.get();

    Smb2Client ca{};
    Smb2Client cb{};
    ConnectLoopback(&ca, gate_a.get());
    ConnectLoopback(&cb, gate_b.get());
    const u32 ha = Smb2RegisterMount("bs8a", "/smb/bs8a", "nas", "media", ca, false);
    const u32 hb = Smb2RegisterMount("bs8b", "/smb/bs8b", "nas", "media", cb, false);
    EXPECT_TRUE(ha != kSmb2InvalidHandle && hb != kSmb2InvalidHandle);

    // Smb2ReadFile replies: CREATE (1), READ (2), READ->EOF (3), CLOSE (4).
    gate_a->Arm(2u);
    u8 out_a[128] = {};
    i64 rc_a = -2;
    std::thread ta([&] { rc_a = Smb2ReadFile(ha, "/data.txt", 0u, out_a, sizeof(out_a)); });
    EXPECT_TRUE(gate_a->WaitParked());

    u8 out_b[128] = {};
    std::atomic<i64> rc_b{-2};
    std::atomic<bool> b_done{false};
    std::thread tb(
        [&]
        {
            rc_b = Smb2ReadFile(hb, "/data.txt", 0u, out_b, sizeof(out_b));
            b_done = true;
        });
    // Different mounts are independent: B finishes while A is still parked.
    for (int i = 0; i < 500 && !b_done.load(); ++i)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_TRUE(b_done.load());
    gate_a->Release();
    ta.join();
    tb.join();

    EXPECT_EQ(rc_a, static_cast<i64>(sizeof(kBodyA) - 1u));
    EXPECT_TRUE(std::memcmp(out_a, kBodyA, sizeof(kBodyA) - 1u) == 0);
    EXPECT_EQ(rc_b.load(), static_cast<i64>(sizeof(kBodyB) - 1u));
    EXPECT_TRUE(std::memcmp(out_b, kBodyB, sizeof(kBodyB) - 1u) == 0);
    EXPECT_TRUE(Smb2UnregisterMount(ha));
    EXPECT_TRUE(Smb2UnregisterMount(hb));
}

// Two callers on the SAME mount: the second must wait for the first instead of
// interleaving on the shared session (message ids, wire buffer).
void TestSameMountCallsAreSerialized()
{
    Smb2ResetMounts();
    static constexpr u8 kBody[] = "same-mount payload 0123456789";
    auto srv = MakeServer(kBody, sizeof(kBody) - 1u);
    auto gate = std::make_unique<GatedLoopback>();
    gate->srv = srv.get();
    Smb2Client c{};
    ConnectLoopback(&c, gate.get());
    const u32 h = Smb2RegisterMount("bs8s", "/smb/bs8s", "nas", "media", c, false);
    EXPECT_TRUE(h != kSmb2InvalidHandle);

    gate->Arm(2u);
    u8 out_a[128] = {};
    i64 rc_a = -2;
    std::thread ta([&] { rc_a = Smb2ReadFile(h, "/data.txt", 0u, out_a, sizeof(out_a)); });
    EXPECT_TRUE(gate->WaitParked());

    u8 out_b[128] = {};
    std::atomic<i64> rc_b{-2};
    std::atomic<bool> b_done{false};
    std::thread tb(
        [&]
        {
            rc_b = Smb2ReadFile(h, "/data.txt", 0u, out_b, sizeof(out_b));
            b_done = true;
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    // B must still be waiting for A's call to finish.
    EXPECT_FALSE(b_done.load());
    gate->Release();
    ta.join();
    tb.join();

    EXPECT_EQ(rc_a, static_cast<i64>(sizeof(kBody) - 1u));
    EXPECT_TRUE(std::memcmp(out_a, kBody, sizeof(kBody) - 1u) == 0);
    EXPECT_EQ(rc_b.load(), static_cast<i64>(sizeof(kBody) - 1u));
    EXPECT_TRUE(std::memcmp(out_b, kBody, sizeof(kBody) - 1u) == 0);
    EXPECT_TRUE(Smb2UnregisterMount(h));
}

// ---------------------------------------------------------------------------
// Generation-tagged handles: `mount -u` then a new mount in the same slot.
// ---------------------------------------------------------------------------
void TestStaleHandleDoesNotReachReusedSlot()
{
    Smb2ResetMounts();
    auto ca = std::make_unique<CannedTransport>();
    const u32 ha = RegisterCannedMount(ca.get(), "gena", "/smb/gena");
    EXPECT_TRUE(ha != kSmb2InvalidHandle);
    EXPECT_TRUE(Smb2UnregisterMount(ha));

    static constexpr u8 kBody[] = "second share";
    auto cb = std::make_unique<CannedTransport>();
    cb->QueueCreate();
    cb->QueueReadOk(kBody, sizeof(kBody) - 1u);
    cb->QueueClose();
    const u32 hb = RegisterCannedMount(cb.get(), "genb", "/smb/genb");
    EXPECT_TRUE(hb != kSmb2InvalidHandle);
    EXPECT_NE(ha, hb); // same slot, new generation

    // The stale handle resolves to nothing and moves no bytes on B's session.
    EXPECT_TRUE(Smb2GetMount(ha) == nullptr);
    EXPECT_TRUE(Smb2GetMountMut(ha) == nullptr);
    u8 out[64] = {};
    EXPECT_EQ(Smb2ReadFile(ha, "/f.txt", 0u, out, sizeof(out)), static_cast<i64>(-1));
    Smb2DirEntry st{};
    EXPECT_FALSE(Smb2StatPath(ha, "/", &st));
    bool ro = true;
    EXPECT_FALSE(Smb2MountReadOnly(ha, &ro));
    EXPECT_EQ(cb->rx_pos, static_cast<usize>(0u));
    EXPECT_FALSE(Smb2UnregisterMount(ha));
    EXPECT_EQ(Smb2MountCount(), 1u);

    // The live handle still works.
    EXPECT_TRUE(Smb2GetMount(hb) != nullptr);
    EXPECT_TRUE(Smb2MountReadOnly(hb, &ro));
    EXPECT_FALSE(ro);
    EXPECT_EQ(Smb2ReadFile(hb, "/f.txt", 0u, out, sizeof(kBody) - 1u), static_cast<i64>(sizeof(kBody) - 1u));
    EXPECT_TRUE(std::memcmp(out, kBody, sizeof(kBody) - 1u) == 0);
    EXPECT_TRUE(Smb2UnregisterMount(hb));
    EXPECT_TRUE(Smb2GetMount(hb) == nullptr);
}

} // namespace

int main()
{
    TestPartialWriteReportsLandedBytes();
    TestWriteFailingFirstChunkStillFails();
    TestPartialReadReportsLandedBytes();
    TestListDirPagesPast64();
    TestListDirWithoutProgressStops();
    TestListDirHasAnOverallTimeLimit();
    TestUnregisterStopsARunningListing();
    TestDifferentMountsDoNotShareWireBuffer();
    TestSameMountCallsAreSerialized();
    TestStaleHandleDoesNotReachReusedSlot();
    return duetos_host_test::finish_main("smb2_vfs_io_lg");
}
