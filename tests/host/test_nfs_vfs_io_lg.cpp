// tests/host/test_nfs_vfs_io_lg.cpp
//
// LG-netfs host regressions for the NFSv3 VFS-facing helpers (kernel/net/nfs.cpp):
//   BS7  NfsWriteFile / NfsReadFile report the bytes that landed when a later
//        chunk fails, instead of -1.
//   BS25 A second call on a busy mount waits for the first instead of failing.
//   BS26 NfsWriteFile does not count a chunk the server only committed UNSTABLE
//        (the client asks FILE_SYNC; RFC 1813 3.3.7 requires FILE_SYNC back).
//   BS27 NfsListDirStream keeps paging past 64 READDIRPLUS replies.
//   d-rofs A server that never ends a listing cannot hold the mount: "." for
//        ever, a cookie cycle, one new name per nearly-timed-out reply; and an
//        unregister stops a running listing after the RPC in flight.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/nfs.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::nfs;

NfsFileHandle MakeFh(const char tag[9])
{
    NfsFileHandle fh{};
    fh.len = 8u;
    std::memcpy(fh.data, tag, 8u);
    return fh;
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

// Scripted NFSv3 server speaking unframed ONC-RPC (one request per write,
// one reply per read). Serves one file for LOOKUP/READ/WRITE and a synthetic
// directory with one READDIRPLUS entry per reply.
struct FakeNfsServer
{
    // Knobs.
    u32 fail_write_call = 0u;     // 1-based WRITE call that fails (0 = never)
    u32 unstable_write_call = 0u; // 1-based WRITE call answered committed=UNSTABLE (0 = never)
    u32 fail_read_call = 0u;      // 1-based READ call that fails (0 = never)
    u32 dir_entries = 0u;         // entries in the synthetic directory, one per page
    bool dots_first = false;      // the first two entries are "." and ".."
    u32 cookie_cycle = 0u;        // cookies repeat with this period and eof never comes (0 = off)
    bool only_dots = false;       // with cookie_cycle: every entry is "."
    u64 ticks_per_reply = 0u;     // clock advance per READDIRPLUS reply
    u64 now = 1000u;              // the clock
    u32 park_on_readdir = 0u;     // 1-based READDIRPLUS call that waits for `released` (0 = never)
    std::atomic<bool> parked{false};
    std::atomic<bool> released{false};
    std::atomic<bool> finish{false}; // end the listing at the next reply
    std::vector<u8> file_data;       // READ source
    // Observed.
    u32 write_calls = 0u;
    u32 read_calls = 0u;
    u32 readdir_calls = 0u;
    std::vector<u8> reply;

    static i64 Write(void* ctx, const u8* buf, u32 len)
    {
        auto* self = static_cast<FakeNfsServer*>(ctx);
        self->Handle(buf, len);
        return static_cast<i64>(len);
    }

    static i64 Read(void* ctx, u8* buf, u32 len)
    {
        auto* self = static_cast<FakeNfsServer*>(ctx);
        if (self->reply.empty() || self->reply.size() > len)
        {
            return 0;
        }
        std::memcpy(buf, self->reply.data(), self->reply.size());
        const i64 n = static_cast<i64>(self->reply.size());
        self->reply.clear();
        return n;
    }

    NfsTransport Make()
    {
        NfsTransport t{&FakeNfsServer::Read, &FakeNfsServer::Write, this};
        SetClock(t, [](void* ctx) -> u64 { return static_cast<FakeNfsServer*>(ctx)->now; });
        return t;
    }

    void Handle(const u8* buf, u32 len)
    {
        reply.assign(kRpcMaxRecordBytes, 0u);
        XdrReader r{};
        XdrReaderInit(&r, buf, len);
        u32 xid = 0u, mtype = 0u, rpcvers = 0u, prog = 0u, vers = 0u, proc = 0u;
        RpcOpaqueAuthView cred{};
        RpcOpaqueAuthView verf{};
        if (!XdrDecodeU32(&r, &xid) || !XdrDecodeU32(&r, &mtype) || !XdrDecodeU32(&r, &rpcvers) ||
            !XdrDecodeU32(&r, &prog) || !XdrDecodeU32(&r, &vers) || !XdrDecodeU32(&r, &proc) ||
            !RpcDecodeOpaqueAuth(&r, &cred) || !RpcDecodeOpaqueAuth(&r, &verf))
        {
            reply.clear();
            return;
        }
        XdrWriter w{};
        XdrWriterInit(&w, reply.data(), reply.size());
        bool ok = XdrEncodeU32(&w, xid) && XdrEncodeU32(&w, kRpcMsgReply) && XdrEncodeU32(&w, kRpcReplyAccepted) &&
                  RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u) && XdrEncodeU32(&w, kRpcAcceptSuccess);
        NfsFileHandle fh{};
        ok = ok && NfsDecodeFileHandle(&r, &fh);
        if (ok && proc == kNfsProcLookup)
        {
            char name[256] = {};
            ok = XdrDecodeString(&r, name, sizeof(name), 255u) && XdrEncodeU32(&w, kNfs3Ok) &&
                 NfsEncodeFileHandle(&w, MakeFh("FILEFH01")) && XdrEncodeBool(&w, false) && XdrEncodeBool(&w, false);
        }
        else if (ok && proc == kNfsProcWrite)
        {
            u64 offset = 0u;
            u32 count = 0u, stable = 0u, data_len = 0u;
            const u8* data = nullptr;
            ok = XdrDecodeU64(&r, &offset) && XdrDecodeU32(&r, &count) && XdrDecodeU32(&r, &stable) &&
                 XdrDecodeOpaqueView(&r, kRpcMaxRecordBytes, &data, &data_len);
            ++write_calls;
            if (ok && write_calls == fail_write_call)
            {
                ok = XdrEncodeU32(&w, kNfs3ErrNoSpc) && XdrEncodeBool(&w, false) && XdrEncodeBool(&w, false);
            }
            else if (ok)
            {
                const u32 committed = (write_calls == unstable_write_call) ? 0u : stable;
                const u8 wverf[8] = {'W', 'V', 'E', 'R', 'F', '0', '0', '1'};
                ok = XdrEncodeU32(&w, kNfs3Ok) && XdrEncodeBool(&w, false) && XdrEncodeBool(&w, false) &&
                     XdrEncodeU32(&w, data_len) && XdrEncodeU32(&w, committed) &&
                     XdrEncodeFixedOpaque(&w, wverf, sizeof(wverf));
            }
        }
        else if (ok && proc == kNfsProcRead)
        {
            u64 offset = 0u;
            u32 count = 0u;
            ok = XdrDecodeU64(&r, &offset) && XdrDecodeU32(&r, &count);
            ++read_calls;
            if (ok && read_calls == fail_read_call)
            {
                ok = XdrEncodeU32(&w, kNfs3ErrIo) && XdrEncodeBool(&w, false);
            }
            else if (ok)
            {
                const u64 size = file_data.size();
                const u64 start = (offset < size) ? offset : size;
                const u32 n = static_cast<u32>((size - start < count) ? (size - start) : count);
                ok = XdrEncodeU32(&w, kNfs3Ok) && XdrEncodeBool(&w, false) && XdrEncodeU32(&w, n) &&
                     XdrEncodeBool(&w, start + n >= size) &&
                     XdrEncodeOpaque(&w, file_data.data() + start, n, kRpcMaxRecordBytes);
            }
        }
        else if (ok && proc == kNfsProcReadDirPlus)
        {
            u64 cookie = 0u;
            u8 cverf[kNfsCookieVerfBytes] = {};
            u32 dircount = 0u, maxcount = 0u;
            ok = XdrDecodeU64(&r, &cookie) && XdrDecodeFixedOpaque(&r, cverf, sizeof(cverf)) &&
                 XdrDecodeU32(&r, &dircount) && XdrDecodeU32(&r, &maxcount);
            ++readdir_calls;
            now += ticks_per_reply;
            if (readdir_calls == park_on_readdir)
            {
                parked = true;
                while (!released)
                {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            const u8 dverf[kNfsCookieVerfBytes] = {'D', 'V', 'E', 'R', 'F', '0', '0', '1'};
            ok = ok && XdrEncodeU32(&w, kNfs3Ok) && XdrEncodeBool(&w, false) &&
                 XdrEncodeFixedOpaque(&w, dverf, sizeof(dverf));
            if (ok && cookie < dir_entries)
            {
                char name[16] = {};
                std::snprintf(name, sizeof(name), "e%05u", static_cast<unsigned>(cookie));
                if (only_dots || (dots_first && cookie < 2u))
                {
                    std::snprintf(name, sizeof(name), "%s", (dots_first && cookie == 1u) ? ".." : ".");
                }
                const u64 next = (cookie_cycle == 0u) ? cookie + 1u : (cookie % cookie_cycle) + 1u;
                ok = XdrEncodeBool(&w, true) && XdrEncodeU64(&w, 100u + cookie) && XdrEncodeString(&w, name, 255u) &&
                     XdrEncodeU64(&w, next) && XdrEncodeBool(&w, false) && XdrEncodeBool(&w, false);
            }
            const bool eof = finish || (cookie_cycle == 0u && cookie + 1u >= dir_entries);
            ok = ok && XdrEncodeBool(&w, false) && XdrEncodeBool(&w, eof);
        }
        else
        {
            ok = false;
        }
        if (!ok)
        {
            reply.clear();
            return;
        }
        reply.resize(w.pos);
    }
};

u32 RegisterFakeMount(FakeNfsServer* srv, const char* name, const char* mount_point)
{
    NfsClient cli{};
    NfsClientInit(&cli, srv->Make(), false);
    cli.mounted = true;
    cli.root_fh = MakeFh("ROOTFH01");
    return NfsRegisterMount(name, mount_point, "fake", "/export/fake", cli, false);
}

// ---------------------------------------------------------------------------
// BS7
// ---------------------------------------------------------------------------
void TestPartialWriteReportsLandedBytes()
{
    NfsResetMounts();
    auto srv = std::make_unique<FakeNfsServer>();
    srv->fail_write_call = 2u;
    const u32 mh = RegisterFakeMount(srv.get(), "bs7w", "/nfs/bs7w");
    EXPECT_NE(mh, kNfsInvalidHandle);
    std::vector<u8> data(65536u, 0xA5u);
    const i64 rc = NfsWriteFile(mh, "/big.bin", 0u, data.data(), data.size(), false);
    std::printf("bs7 nfs partial write rc=%lld (want 32768)\n", static_cast<long long>(rc));
    EXPECT_EQ(rc, static_cast<i64>(32768));
    EXPECT_EQ(srv->write_calls, 2u);
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

void TestWriteFailingFirstChunkStillFails()
{
    NfsResetMounts();
    auto srv = std::make_unique<FakeNfsServer>();
    srv->fail_write_call = 1u;
    const u32 mh = RegisterFakeMount(srv.get(), "bs7w0", "/nfs/bs7w0");
    const u8 data[4] = {1, 2, 3, 4};
    EXPECT_EQ(NfsWriteFile(mh, "/f.bin", 0u, data, sizeof(data), false), static_cast<i64>(-1));
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

void TestPartialReadReportsLandedBytes()
{
    NfsResetMounts();
    auto srv = std::make_unique<FakeNfsServer>();
    srv->file_data.resize(65536u);
    for (usize i = 0; i < srv->file_data.size(); ++i)
    {
        srv->file_data[i] = static_cast<u8>(i * 13u);
    }
    srv->fail_read_call = 2u;
    const u32 mh = RegisterFakeMount(srv.get(), "bs7r", "/nfs/bs7r");
    std::vector<u8> out(65536u, 0u);
    const i64 rc = NfsReadFile(mh, "/big.bin", 0u, out.data(), out.size());
    std::printf("bs7 nfs partial read rc=%lld (want 32768)\n", static_cast<long long>(rc));
    EXPECT_EQ(rc, static_cast<i64>(32768));
    EXPECT_TRUE(std::memcmp(out.data(), srv->file_data.data(), 32768u) == 0);
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

// ---------------------------------------------------------------------------
// BS26
// ---------------------------------------------------------------------------
void TestUnstableCommitIsNotCountedDurable()
{
    NfsResetMounts();
    {
        auto srv = std::make_unique<FakeNfsServer>();
        srv->unstable_write_call = 2u; // chunk 1 FILE_SYNC, chunk 2 only UNSTABLE
        const u32 mh = RegisterFakeMount(srv.get(), "bs26a", "/nfs/bs26a");
        std::vector<u8> data(65536u, 0x3Cu);
        const i64 rc = NfsWriteFile(mh, "/big.bin", 0u, data.data(), data.size(), false);
        std::printf("bs26 nfs unstable 2nd chunk rc=%lld (want 32768)\n", static_cast<long long>(rc));
        EXPECT_EQ(rc, static_cast<i64>(32768));
        EXPECT_TRUE(NfsUnregisterMount(mh));
    }
    {
        auto srv = std::make_unique<FakeNfsServer>();
        srv->unstable_write_call = 1u;
        const u32 mh = RegisterFakeMount(srv.get(), "bs26b", "/nfs/bs26b");
        const u8 data[16] = {};
        const i64 rc = NfsWriteFile(mh, "/small.bin", 0u, data, sizeof(data), false);
        std::printf("bs26 nfs unstable only chunk rc=%lld (want -1)\n", static_cast<long long>(rc));
        EXPECT_EQ(rc, static_cast<i64>(-1));
        EXPECT_TRUE(NfsUnregisterMount(mh));
    }
}

// ---------------------------------------------------------------------------
// BS27
// ---------------------------------------------------------------------------
void TestListDirPagesPast64()
{
    NfsResetMounts();
    auto srv = std::make_unique<FakeNfsServer>();
    srv->dir_entries = 100u;
    const u32 mh = RegisterFakeMount(srv.get(), "bs27", "/nfs/bs27");
    u32 seen = 0u;
    auto count_cb = [](const NfsDirEntry&, void* c) -> bool
    {
        ++(*static_cast<u32*>(c));
        return true;
    };
    const i32 rc = NfsListDirStream(mh, "/", count_cb, &seen);
    std::printf("bs27 nfs list rc=%d seen=%u pages=%u (want 100)\n", rc, seen, srv->readdir_calls);
    EXPECT_EQ(rc, 100);
    EXPECT_EQ(seen, 100u);
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

// ---------------------------------------------------------------------------
// d-rofs: a listing always ends.
// ---------------------------------------------------------------------------
bool CountEntry(const NfsDirEntry&, void* c)
{
    ++(*static_cast<std::atomic<u32>*>(c));
    return true;
}

void TestListDirWithoutProgressStops()
{
    // "." in every reply, the cookie alternating between 1 and 2.
    NfsResetMounts();
    auto dots = std::make_unique<FakeNfsServer>();
    dots->dir_entries = 1000u;
    dots->cookie_cycle = 2u;
    dots->only_dots = true;
    u32 mh = RegisterFakeMount(dots.get(), "dots", "/nfs/dots");
    std::atomic<u32> seen{0u};
    EXPECT_EQ(NfsListDirStream(mh, "/", &CountEntry, &seen), -1);
    std::printf("d-rofs nfs endless dots: %u requests (want <= 16)\n", dots->readdir_calls);
    EXPECT_TRUE(dots->readdir_calls <= 16u);
    EXPECT_TRUE(NfsUnregisterMount(mh));

    // Real names, but the cookies run in a circle of three.
    auto cycle = std::make_unique<FakeNfsServer>();
    cycle->dir_entries = 1000u;
    cycle->cookie_cycle = 3u;
    mh = RegisterFakeMount(cycle.get(), "cycle", "/nfs/cycle");
    EXPECT_EQ(NfsListDirStream(mh, "/", &CountEntry, &seen), -1);
    std::printf("d-rofs nfs cookie cycle: %u requests (want <= 16)\n", cycle->readdir_calls);
    EXPECT_TRUE(cycle->readdir_calls <= 16u);
    EXPECT_TRUE(NfsUnregisterMount(mh));

    // An honest server may send "." and ".." in replies of their own.
    auto honest = std::make_unique<FakeNfsServer>();
    honest->dir_entries = 5u;
    honest->dots_first = true;
    mh = RegisterFakeMount(honest.get(), "honest", "/nfs/honest");
    seen = 0u;
    EXPECT_EQ(NfsListDirStream(mh, "/", &CountEntry, &seen), 3);
    EXPECT_EQ(seen.load(), 3u);
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

// One new name per reply, each reply just inside the 200-tick RPC timeout.
void TestListDirHasAnOverallTimeLimit()
{
    NfsResetMounts();
    auto slow = std::make_unique<FakeNfsServer>();
    slow->dir_entries = 1000u;
    slow->ticks_per_reply = 199u;
    u32 mh = RegisterFakeMount(slow.get(), "slow", "/nfs/slow");
    std::atomic<u32> seen{0u};
    EXPECT_EQ(NfsListDirStream(mh, "/", &CountEntry, &seen), -1);
    std::printf("d-rofs nfs slow server: %u requests (want <= 40)\n", slow->readdir_calls);
    EXPECT_TRUE(slow->readdir_calls <= 40u);
    EXPECT_TRUE(NfsUnregisterMount(mh));
}

void TestUnregisterStopsARunningListing()
{
    NfsResetMounts();
    auto srv = std::make_unique<FakeNfsServer>();
    srv->dir_entries = 1000u;
    srv->park_on_readdir = 5u;
    const u32 mh = RegisterFakeMount(srv.get(), "detach", "/nfs/detach");
    std::atomic<u32> seen{0u};
    std::atomic<i32> rc{-2};
    std::thread lister([&] { rc = NfsListDirStream(mh, "/", &CountEntry, &seen); });
    while (!srv->parked)
    {
        std::this_thread::yield();
    }
    std::atomic<bool> unregistered{false};
    std::thread detacher([&] { unregistered = NfsUnregisterMount(mh); });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    srv->released = true;
    detacher.join();
    lister.join();
    std::printf("d-rofs nfs detach: unregistered=%d after %u requests, list rc=%d\n", unregistered.load() ? 1 : 0,
                srv->readdir_calls, rc.load());
    EXPECT_TRUE(unregistered.load());
    EXPECT_EQ(rc.load(), -1);
    EXPECT_EQ(srv->readdir_calls, 5u);
    EXPECT_EQ(NfsMountCount(), 0u);

    // The slot is usable again.
    auto next = std::make_unique<FakeNfsServer>();
    next->dir_entries = 3u;
    const u32 mh2 = RegisterFakeMount(next.get(), "detach2", "/nfs/detach2");
    EXPECT_NE(mh2, kNfsInvalidHandle);
    EXPECT_EQ(NfsListDirStream(mh2, "/", &CountEntry, &seen), 3);
    EXPECT_TRUE(NfsUnregisterMount(mh2));
}

// ---------------------------------------------------------------------------
// BS25: same-mount callers wait instead of failing.
// ---------------------------------------------------------------------------
struct GatedNfsLoopback
{
    NfsLoopbackServer* srv = nullptr;
    NfsTransport inner{};
    std::mutex m;
    std::condition_variable cv;
    bool armed = false;
    u32 park_on_reply = 0u;
    u32 replies_drained = 0u;
    bool parked = false;
    bool released = false;

    static i64 Read(void* ctx, u8* buf, u32 len)
    {
        auto* self = static_cast<GatedNfsLoopback*>(ctx);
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
        auto* self = static_cast<GatedNfsLoopback*>(ctx);
        return self->inner.write(self->inner.ctx, buf, len);
    }

    NfsTransport Make()
    {
        inner = NfsLoopbackTransport(srv);
        return NfsTransport{&GatedNfsLoopback::Read, &GatedNfsLoopback::Write, this};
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

void TestBusyMountCallerWaits()
{
    NfsResetMounts();
    auto srv = std::make_unique<NfsLoopbackServer>();
    NfsLoopbackInit(srv.get(), "/export/bs25", true);
    static constexpr u8 kA[] = "first file on the busy mount";
    static constexpr u8 kB[] = "second file";
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "a.txt", kA, static_cast<u32>(sizeof(kA) - 1u)));
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "b.txt", kB, static_cast<u32>(sizeof(kB) - 1u)));
    auto gate = std::make_unique<GatedNfsLoopback>();
    gate->srv = srv.get();

    NfsClient cli{};
    NfsClientInit(&cli, gate->Make(), true);
    EXPECT_TRUE(NfsMountExport(&cli, "/export/bs25"));
    const u32 mh = NfsRegisterMount("bs25", "/nfs/bs25", "loop", "/export/bs25", cli, false);
    EXPECT_NE(mh, kNfsInvalidHandle);

    // NfsReadFile replies: LOOKUP (1), READ (2). Park A after its LOOKUP reply.
    gate->Arm(1u);
    u8 out_a[64] = {};
    i64 rc_a = -2;
    std::thread ta([&] { rc_a = NfsReadFile(mh, "/a.txt", 0u, out_a, sizeof(out_a)); });
    EXPECT_TRUE(gate->WaitParked());

    u8 out_b[64] = {};
    std::atomic<i64> rc_b{-2};
    std::atomic<bool> b_done{false};
    std::thread tb(
        [&]
        {
            rc_b = NfsReadFile(mh, "/b.txt", 0u, out_b, sizeof(out_b));
            b_done = true;
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const bool b_finished_early = b_done.load();
    std::printf("bs25 nfs busy mount: B finished while A busy=%d rc_b_then=%lld\n", b_finished_early ? 1 : 0,
                static_cast<long long>(rc_b.load()));
    EXPECT_FALSE(b_finished_early); // B must wait, not fail fast
    gate->Release();
    ta.join();
    tb.join();

    EXPECT_EQ(rc_a, static_cast<i64>(sizeof(kA) - 1u));
    EXPECT_TRUE(std::memcmp(out_a, kA, sizeof(kA) - 1u) == 0);
    EXPECT_EQ(rc_b.load(), static_cast<i64>(sizeof(kB) - 1u));
    EXPECT_TRUE(std::memcmp(out_b, kB, sizeof(kB) - 1u) == 0);

    // A waiter on a mount that is gone still fails.
    EXPECT_TRUE(NfsUnregisterMount(mh));
    EXPECT_EQ(NfsReadFile(mh, "/a.txt", 0u, out_a, sizeof(out_a)), static_cast<i64>(-1));
}

// ---------------------------------------------------------------------------
// Generation-tagged handles: `mount -u` then a new mount in the same slot.
// ---------------------------------------------------------------------------
void TestStaleHandleDoesNotReachReusedSlot()
{
    NfsResetMounts();
    auto sa = std::make_unique<FakeNfsServer>();
    const u32 ha = RegisterFakeMount(sa.get(), "gena", "/nfs/gena");
    EXPECT_NE(ha, kNfsInvalidHandle);
    EXPECT_TRUE(NfsUnregisterMount(ha));

    auto sb = std::make_unique<FakeNfsServer>();
    static constexpr u8 kBody[] = "second export";
    sb->file_data.assign(kBody, kBody + sizeof(kBody) - 1u);
    const u32 hb = RegisterFakeMount(sb.get(), "genb", "/nfs/genb");
    EXPECT_NE(hb, kNfsInvalidHandle);
    EXPECT_NE(ha, hb); // same slot, new generation

    // The stale handle resolves to nothing and sends nothing to B's server.
    EXPECT_TRUE(NfsGetMount(ha) == nullptr);
    EXPECT_TRUE(NfsGetMountMut(ha) == nullptr);
    u8 out[64] = {};
    EXPECT_EQ(NfsReadFile(ha, "/f.txt", 0u, out, sizeof(out)), static_cast<i64>(-1));
    NfsDirEntry st{};
    EXPECT_FALSE(NfsStatPath(ha, "/", &st));
    EXPECT_EQ(sb->read_calls, 0u);
    EXPECT_FALSE(NfsUnregisterMount(ha));
    EXPECT_EQ(NfsMountCount(), 1u);

    // The live handle still works; garbage handles stay rejected.
    EXPECT_TRUE(NfsGetMount(hb) != nullptr);
    EXPECT_EQ(NfsReadFile(hb, "/f.txt", 0u, out, sizeof(out)), static_cast<i64>(sizeof(kBody) - 1u));
    EXPECT_TRUE(std::memcmp(out, kBody, sizeof(kBody) - 1u) == 0);
    EXPECT_TRUE(NfsGetMount(kNfsInvalidHandle) == nullptr);
    EXPECT_TRUE(NfsGetMount(0xFFFFFFFFu) == nullptr);
    EXPECT_TRUE(NfsGetMount((hb & ~7u) | 7u) == nullptr);
    EXPECT_EQ(NfsMountHandleAt(0u), hb);
    EXPECT_EQ(NfsMountHandleAt(1u), kNfsInvalidHandle);
    EXPECT_EQ(NfsMountHandleAt(kNfsMaxMounts), kNfsInvalidHandle);
    EXPECT_TRUE(NfsUnregisterMount(hb));
    EXPECT_TRUE(NfsGetMount(hb) == nullptr);
}

} // namespace

int main()
{
    TestPartialWriteReportsLandedBytes();
    TestWriteFailingFirstChunkStillFails();
    TestPartialReadReportsLandedBytes();
    TestUnstableCommitIsNotCountedDurable();
    TestListDirPagesPast64();
    TestListDirWithoutProgressStops();
    TestListDirHasAnOverallTimeLimit();
    TestUnregisterStopsARunningListing();
    TestBusyMountCallerWaits();
    TestStaleHandleDoesNotReachReusedSlot();
    return duetos_host_test::finish_main("nfs_vfs_io_lg");
}
