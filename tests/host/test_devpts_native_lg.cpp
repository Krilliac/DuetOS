// tests/host/test_devpts_native_lg.cpp
//
// Native-ABI bridge onto devpts (kernel/drivers/tty/devpts_native.cpp), the
// layer behind SYS_FILE_OPEN("/dev/ptmx" | "/dev/pts/<N>"), SYS_FILE_READ /
// SYS_FILE_WRITE on a DevPts handle row, and SYS_PTY_IOCTL:
//   - path classification is exact (no directory, no loose numbers);
//   - open keeps the Linux ptmx contract (locked slave, per-PID quota, slave
//     owner check);
//   - read / write never block and stay in the "byte count or u64(-1)" domain
//     (0 = end of file on read, 0 = retry on write);
//   - ioctl argument sizes are exact and the readiness query reports
//     readable / writable / hangup;
//   - an inherited row (Dup) keeps the endpoint alive until its own close.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/tty/devpts.h"
#include "drivers/tty/devpts_native.h"
#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::tty;
namespace video = duetos::drivers::video;

constexpr u64 kBad = ~0ull;
constexpr u32 kPidTerm = 41u;
constexpr u32 kPidOther = 42u;

void ResetAll()
{
    DevPtsResetAll();
    PtyResetAll();
    video::ConsoleMuxReset();
}

u64 Write(DevPtsHandle h, const std::string& s)
{
    return DevPtsNativeWrite(h, reinterpret_cast<const u8*>(s.data()), s.size());
}

std::string Read(DevPtsHandle h, u64* out_rc, u64 cap = 256u)
{
    u8 buf[4096] = {};
    const u64 rc = DevPtsNativeRead(h, buf, cap < sizeof(buf) ? cap : sizeof(buf));
    *out_rc = rc;
    if (rc == kBad || rc == 0u)
    {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(rc));
}

u32 Poll(DevPtsHandle h)
{
    u32 mask = 0xFFFFFFFFu;
    EXPECT_EQ(DevPtsNativeIoctl(h, kIoctlDuetPtyPoll, &mask, sizeof(mask)), kDevPtsOk);
    return mask;
}

// Open a pair as `kPidTerm`: unlocked, raw mode when asked. Returns the slave
// path index through `*out_idx`.
void OpenPair(DevPtsHandle* master, DevPtsHandle* slave, u32* out_idx, bool raw)
{
    EXPECT_EQ(DevPtsNativeOpen("/dev/ptmx", kPidTerm, master), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(DevPtsNativeIoctl(*master, kIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    u32 idx = 0xFFFFu;
    EXPECT_EQ(DevPtsNativeIoctl(*master, kIoctlTiocgptn, &idx, sizeof(idx)), kDevPtsOk);
    *out_idx = idx;
    const std::string path = "/dev/pts/" + std::to_string(idx);
    EXPECT_EQ(DevPtsNativeOpen(path.c_str(), kPidTerm, slave), kDevPtsOk);
    if (raw)
    {
        PtyTermios t = PtyMakeRawTermios();
        t.oflag = kPtyOnlcr;
        EXPECT_EQ(DevPtsNativeIoctl(*slave, kIoctlTcsets, &t, sizeof(t)), kDevPtsOk);
    }
}

void TestPathClassification()
{
    u32 idx = 99u;
    EXPECT_TRUE(DevPtsNativeMatchPath("/dev/ptmx", &idx) == DevPtsNativePathKind::Ptmx);
    EXPECT_TRUE(DevPtsNativeMatchPath("/dev/pts/0", &idx) == DevPtsNativePathKind::Pts);
    EXPECT_EQ(idx, 0u);
    EXPECT_TRUE(DevPtsNativeMatchPath("/dev/pts/15", &idx) == DevPtsNativePathKind::Pts);
    EXPECT_EQ(idx, 15u);
    EXPECT_TRUE(DevPtsNativeMatchPath("/dev/pts/7", nullptr) == DevPtsNativePathKind::Pts);

    const char* const rejected[] = {
        "",
        "/",
        "/dev",
        "/dev/",
        "/dev/pts",
        "/dev/pts/",
        "/dev/ptmx/",
        "/dev/ptmxx",
        "/dev/ptm",
        "/dev/pts/01",
        "/dev/pts/-1",
        "/dev/pts/+1",
        "/dev/pts/a",
        "/dev/pts/1/",
        "/dev/pts/..",
        "/dev/pts//1",
        "dev/ptmx",
        "/DEV/PTMX",
        "/dev/pts/1x",
        "/bin/ptmx",
        "/dev/pts/4294967296",
    };
    for (const char* path : rejected)
    {
        EXPECT_TRUE(DevPtsNativeMatchPath(path, &idx) == DevPtsNativePathKind::None);
    }
    EXPECT_TRUE(DevPtsNativeMatchPath(nullptr, &idx) == DevPtsNativePathKind::None);
}

void TestOpenContract()
{
    ResetAll();
    DevPtsHandle h = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsNativeOpen("/dev/ptmx", kPidTerm, nullptr), kDevPtsErrInval);
    EXPECT_EQ(DevPtsNativeOpen("/dev/tty", kPidTerm, &h), kDevPtsErrNoent);
    EXPECT_FALSE(h.IsValid());
    EXPECT_EQ(DevPtsNativeOpen("/dev/pts/3", kPidTerm, &h), kDevPtsErrNoent);

    DevPtsHandle master = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsNativeOpen("/dev/ptmx", kPidTerm, &master), kDevPtsOk);
    EXPECT_TRUE(master.IsValid());
    u32 idx = 0xFFFFu;
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocgptn, &idx, sizeof(idx)), kDevPtsOk);
    const std::string path = "/dev/pts/" + std::to_string(idx);

    // Locked until the master unlocks it.
    EXPECT_EQ(DevPtsNativeOpen(path.c_str(), kPidTerm, &h), kDevPtsErrAcces);
    u32 unlock = 0u;
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);

    // Another process may not open this pair's slave by path.
    EXPECT_EQ(DevPtsNativeOpen(path.c_str(), kPidOther, &h), kDevPtsErrAcces);
    EXPECT_FALSE(h.IsValid());

    DevPtsHandle slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsNativeOpen(path.c_str(), kPidTerm, &slave), kDevPtsOk);
    DevPtsHandleInfo info{};
    EXPECT_TRUE(DevPtsGetHandleInfo(slave, &info));
    EXPECT_TRUE(info.kind == DevPtsHandleKind::Slave);
    EXPECT_EQ(info.owner_pid, kPidTerm);

    // Per-PID quota: kMaxPtysPerPid masters, then -ENFILE. No pair leaks.
    DevPtsHandle extra[kMaxPtysPerPid] = {};
    for (u32 i = 1u; i < kMaxPtysPerPid; ++i)
    {
        EXPECT_EQ(DevPtsNativeOpen("/dev/ptmx", kPidTerm, &extra[i]), kDevPtsOk);
    }
    const u32 pairs_at_quota = PtyActiveCount();
    EXPECT_EQ(DevPtsNativeOpen("/dev/ptmx", kPidTerm, &h), kDevPtsErrNfile);
    EXPECT_EQ(PtyActiveCount(), pairs_at_quota);
    for (u32 i = 1u; i < kMaxPtysPerPid; ++i)
    {
        DevPtsNativeClose(extra[i]);
    }

    DevPtsNativeClose(slave);
    DevPtsNativeClose(master);
    EXPECT_EQ(PtyActiveCount(), 0u);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
}

void TestNonBlockingByteIo()
{
    ResetAll();
    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    u32 idx = 0u;
    OpenPair(&master, &slave, &idx, /*raw=*/true);

    u64 rc = 0u;
    // Nothing buffered either way: u64(-1), not 0 (0 would read as EOF).
    (void)Read(slave, &rc);
    EXPECT_EQ(rc, kBad);
    (void)Read(master, &rc);
    EXPECT_EQ(rc, kBad);
    EXPECT_EQ(Poll(slave) & kDevPtsPollIn, 0u);
    EXPECT_EQ(Poll(master) & kDevPtsPollIn, 0u);
    EXPECT_TRUE((Poll(master) & kDevPtsPollOut) != 0u);
    EXPECT_TRUE((Poll(slave) & kDevPtsPollOut) != 0u);

    // Keyboard direction: master -> slave, raw, byte exact.
    EXPECT_EQ(Write(master, "ls\r"), 3u);
    EXPECT_TRUE((Poll(slave) & kDevPtsPollIn) != 0u);
    EXPECT_TRUE(Read(slave, &rc) == "ls\r");
    EXPECT_EQ(rc, 3u);

    // Screen direction: slave -> master with ONLCR.
    EXPECT_EQ(Write(slave, "a\nb"), 3u);
    EXPECT_TRUE((Poll(master) & kDevPtsPollIn) != 0u);
    EXPECT_TRUE(Read(master, &rc) == "a\r\nb");

    // Argument validation stays in the u64(-1) domain.
    u8 one = 0u;
    EXPECT_EQ(DevPtsNativeRead(master, nullptr, 8u), kBad);
    EXPECT_EQ(DevPtsNativeRead(master, &one, 0u), kBad);
    EXPECT_EQ(DevPtsNativeWrite(master, nullptr, 8u), kBad);
    EXPECT_EQ(DevPtsNativeWrite(master, &one, 0u), kBad);
    EXPECT_EQ(DevPtsNativeRead(kInvalidDevPtsHandle, &one, 1u), kBad);
    EXPECT_EQ(DevPtsNativeWrite(kInvalidDevPtsHandle, &one, 1u), kBad);

    // A full master-read ring: the slave write goes short, then reports 0
    // ("retry"), never an error and never a silent drop.
    const std::string chunk(512, 'x');
    u64 total = 0u;
    for (u32 i = 0u; i < 16u; ++i)
    {
        const u64 w = Write(slave, chunk);
        EXPECT_TRUE(w != kBad);
        if (w == 0u)
        {
            break;
        }
        total += w;
    }
    EXPECT_EQ(total, static_cast<u64>(kPtyRingCapacity));
    EXPECT_EQ(Write(slave, "y"), 0u);
    EXPECT_EQ(Poll(slave) & kDevPtsPollOut, 0u);
    u64 drained = 0u;
    for (;;)
    {
        const std::string got = Read(master, &rc, 4096u);
        if (rc == kBad)
        {
            break;
        }
        drained += got.size();
    }
    EXPECT_EQ(drained, total);
    EXPECT_EQ(Write(slave, "y"), 1u);
    EXPECT_TRUE(Read(master, &rc) == "y");

    DevPtsNativeClose(slave);
    DevPtsNativeClose(master);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

void TestEofAndHangup()
{
    ResetAll();
    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    u32 idx = 0u;
    OpenPair(&master, &slave, &idx, /*raw=*/false);

    // Canonical mode: a VEOF on an empty line is a zero-byte record, which is
    // what a native read() reports as end of file. Poll says "readable".
    u64 rc = 77u;
    EXPECT_EQ(Write(master, "\x04"), 1u);
    EXPECT_TRUE((Poll(slave) & kDevPtsPollIn) != 0u);
    (void)Read(slave, &rc);
    EXPECT_EQ(rc, 0u);
    (void)Read(slave, &rc);
    EXPECT_EQ(rc, kBad);

    // One line per read.
    EXPECT_EQ(Write(master, "one\ntwo\n"), 8u);
    EXPECT_TRUE(Read(slave, &rc) == "one\n");
    EXPECT_TRUE(Read(slave, &rc) == "two\n");

    // Last slave reference gone: the master drains, then reads end of file,
    // and the readiness query reports hangup.
    EXPECT_EQ(Write(slave, "bye"), 3u);
    DevPtsNativeClose(slave);
    EXPECT_TRUE((Poll(master) & kDevPtsPollHup) != 0u);
    EXPECT_TRUE((Poll(master) & kDevPtsPollIn) != 0u);
    // ECHO put the typed bytes on the master ring too; drain everything.
    std::string tail;
    for (;;)
    {
        const std::string got = Read(master, &rc);
        if (rc == 0u || rc == kBad)
        {
            break;
        }
        tail += got;
    }
    EXPECT_EQ(rc, 0u);
    EXPECT_TRUE(tail.size() >= 3u && tail.compare(tail.size() - 3u, 3u, "bye") == 0);
    EXPECT_EQ(Write(master, "x"), kBad);
    DevPtsNativeClose(master);
    EXPECT_EQ(PtyActiveCount(), 0u);

    // Master closed first: the slave sees hangup, write fails, read is EOF.
    OpenPair(&master, &slave, &idx, /*raw=*/true);
    DevPtsNativeClose(master);
    EXPECT_TRUE((Poll(slave) & kDevPtsPollHup) != 0u);
    EXPECT_EQ(Write(slave, "x"), kBad);
    (void)Read(slave, &rc);
    EXPECT_EQ(rc, 0u);
    DevPtsNativeClose(slave);
    EXPECT_EQ(PtyActiveCount(), 0u);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
}

void TestIoctlContract()
{
    ResetAll();
    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    u32 idx = 0u;
    OpenPair(&master, &slave, &idx, /*raw=*/false);

    // Size table: exact sizes, direction flags, unknown requests are 0.
    bool in = true;
    bool out = true;
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTiocgptn, &in, &out), sizeof(u32));
    EXPECT_TRUE(!in && out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTiocsptlck, &in, &out), sizeof(u32));
    EXPECT_TRUE(in && !out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTiocgwinsz, &in, &out), sizeof(DevPtsWinsize));
    EXPECT_TRUE(!in && out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTiocswinsz, &in, &out), sizeof(DevPtsWinsize));
    EXPECT_TRUE(in && !out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTcgets, &in, &out), sizeof(PtyTermios));
    EXPECT_TRUE(!in && out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlTcsetsf, &in, &out), sizeof(PtyTermios));
    EXPECT_TRUE(in && !out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlFionread, nullptr, nullptr), sizeof(u32));
    EXPECT_EQ(DevPtsNativeIoctlArgSize(kIoctlDuetPtyPoll, &in, &out), sizeof(u32));
    EXPECT_TRUE(!in && out);
    EXPECT_EQ(DevPtsNativeIoctlArgSize(0x5405u, &in, &out), 0u);
    EXPECT_TRUE(!in && !out);
    // The userland mirror (userland/libc/include/duet/pty.h) hard-codes these.
    EXPECT_EQ(sizeof(PtyTermios), 20u);
    EXPECT_EQ(sizeof(DevPtsWinsize), 8u);
    EXPECT_TRUE(sizeof(PtyTermios) <= kDevPtsNativeIoctlArgMax);

    u8 big[kDevPtsNativeIoctlArgMax] = {};
    EXPECT_EQ(DevPtsNativeIoctl(master, 0x5405u, big, 4u), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocgptn, big, 8u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocgptn, nullptr, 4u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocgwinsz, big, 4u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlDuetPtyPoll, big, 8u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsNativeIoctl(kInvalidDevPtsHandle, kIoctlDuetPtyPoll, big, 4u), kDevPtsErrBadf);
    // Master-only requests are refused on the slave end.
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlTiocgptn, big, 4u), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlTiocsptlck, big, 4u), kDevPtsErrNotty);

    // Window size set on the master is what the slave reads back.
    DevPtsWinsize ws{};
    ws.ws_row = 40u;
    ws.ws_col = 132u;
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocswinsz, &ws, sizeof(ws)), kDevPtsOk);
    DevPtsWinsize got{};
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlTiocgwinsz, &got, sizeof(got)), kDevPtsOk);
    EXPECT_EQ(got.ws_row, static_cast<u16>(40u));
    EXPECT_EQ(got.ws_col, static_cast<u16>(132u));
    ws.ws_row = 0u;
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTiocswinsz, &ws, sizeof(ws)), kDevPtsErrInval);

    // Termios round trip, and FIONREAD.
    PtyTermios t{};
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlTcgets, &t, sizeof(t)), kDevPtsOk);
    EXPECT_TRUE((t.lflag & kPtyIcanon) != 0u);
    t.lflag = 0u;
    t.iflag = 0u;
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlTcsets, &t, sizeof(t)), kDevPtsOk);
    PtyTermios back{};
    EXPECT_EQ(DevPtsNativeIoctl(master, kIoctlTcgets, &back, sizeof(back)), kDevPtsOk);
    EXPECT_EQ(back.lflag, 0u);
    EXPECT_EQ(Write(master, "abc"), 3u);
    u32 avail = 0u;
    EXPECT_EQ(DevPtsNativeIoctl(slave, kIoctlFionread, &avail, sizeof(avail)), kDevPtsOk);
    EXPECT_EQ(avail, 3u);

    DevPtsNativeClose(slave);
    DevPtsNativeClose(master);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

void TestInheritedRowKeepsEndpointAlive()
{
    ResetAll();
    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    u32 idx = 0u;
    OpenPair(&master, &slave, &idx, /*raw=*/true);

    // The spawn path: three child rows (stdin, stdout, stderr) each take a
    // reference, then the terminal closes its own slave handle.
    EXPECT_TRUE(DevPtsNativeDup(slave));
    EXPECT_TRUE(DevPtsNativeDup(slave));
    EXPECT_TRUE(DevPtsNativeDup(slave));
    DevPtsNativeClose(slave); // the terminal's copy
    EXPECT_EQ(Poll(master) & kDevPtsPollHup, 0u);

    u64 rc = 0u;
    EXPECT_EQ(Write(slave, "child> "), 7u);
    EXPECT_TRUE(Read(master, &rc) == "child> ");
    EXPECT_EQ(Write(master, "q"), 1u);
    EXPECT_TRUE(Read(slave, &rc) == "q");

    // The child exits: its three rows close. Only the last one hangs up.
    DevPtsNativeClose(slave);
    DevPtsNativeClose(slave);
    EXPECT_EQ(Poll(master) & kDevPtsPollHup, 0u);
    DevPtsNativeClose(slave);
    EXPECT_TRUE((Poll(master) & kDevPtsPollHup) != 0u);
    (void)Read(master, &rc);
    EXPECT_EQ(rc, 0u);

    // A stale handle cannot be revived or used.
    EXPECT_FALSE(DevPtsNativeDup(slave));
    EXPECT_EQ(Write(slave, "x"), kBad);
    DevPtsNativeClose(slave); // no-op on a dead handle
    DevPtsNativeClose(master);
    EXPECT_EQ(PtyActiveCount(), 0u);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
}

} // namespace

int main()
{
    TestPathClassification();
    TestOpenContract();
    TestNonBlockingByteIo();
    TestEofAndHangup();
    TestIoctlContract();
    TestInheritedRowKeepsEndpointAlive();
    return duetos_host_test::finish_main("devpts_native_lg");
}
