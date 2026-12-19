// tests/host/test_pty_line_discipline_lg.cpp
//
// PTY line-discipline regressions (triage-C B36 / B37 / B44 / B45) against the
// real `kernel/drivers/tty/pty.cpp`, `devpts.cpp` and the Linux adapter
// `kernel/subsystems/linux/devpts_linux.cpp`:
//   B36  A canonical delimiter on a full slave ring must not drop the line:
//        every byte a master write reports consumed reaches the slave.
//   B37  A canonical slave read returns one record: it stops after the first
//        line end, and a VEOF marker keeps its place between lines.
//   B44  TCSETSF discards all unread input: committed lines, the partial
//        canonical line and every pending VEOF.
//   B45  More signal characters than the deferred-callback list holds are left
//        unconsumed (short write) instead of being counted with no callback.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/tty/devpts.h"
#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"
#include "subsystems/linux/devpts_linux.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::tty;
using namespace duetos::subsystems::linux;
namespace video = duetos::drivers::video;

constexpr u64 kTestORdwr = 0x2ull;
constexpr u64 kTestTiocgptn = 0x80045430ull;
constexpr u64 kTestTiocsptlck = 0x40045431ull;

void ResetAllSubsystems()
{
    DevPtsResetAll();
    PtyResetAll();
    video::ConsoleMuxReset();
}

i64 WriteMaster(PtyId id, const std::string& s)
{
    return PtyMasterWrite(id, reinterpret_cast<const u8*>(s.data()), s.size());
}

// One slave read of at most `cap` bytes. `*out_rc` receives the raw result.
std::string ReadSlave(PtyId id, usize cap, i64* out_rc)
{
    u8 buf[4096] = {};
    const i64 rc = PtySlaveRead(id, buf, cap < sizeof(buf) ? cap : sizeof(buf));
    *out_rc = rc;
    if (rc <= 0)
    {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(rc));
}

// Drain every committed byte from the slave (stops at -EAGAIN; zero-byte EOF
// reads are skipped).
std::string DrainSlave(PtyId id)
{
    std::string all;
    for (u32 guard = 0u; guard < 10000u; ++guard)
    {
        i64 rc = 0;
        const std::string part = ReadSlave(id, 4096u, &rc);
        if (rc < 0)
        {
            break;
        }
        all += part;
    }
    return all;
}

// Open a pair with ECHO off so the master-read ring never matters.
PtyId OpenQuietPty()
{
    PtyId id = kInvalidPtyId;
    EXPECT_TRUE(PtyOpen(&id));
    PtyTermios t{};
    EXPECT_TRUE(PtyGetTermios(id, &t));
    t.lflag &= ~(kPtyEcho | kPtyEchoe);
    EXPECT_TRUE(PtySetTermios(id, t));
    return id;
}

void ClosePty(PtyId id)
{
    while (PtySlaveOpenCount(id) > 0u)
    {
        EXPECT_TRUE(PtyCloseSlave(id));
    }
    EXPECT_TRUE(PtyCloseMaster(id));
}

std::string MakeLine(char fill, usize data_len)
{
    std::string line(data_len, fill);
    line.push_back('\n');
    return line;
}

// ===========================================================================
// B36: canonical flush on a full ring loses nothing.
// ===========================================================================
void TestCanonicalFlushFullRing()
{
    ResetAllSubsystems();
    const PtyId id = OpenQuietPty();

    // Eight 256-byte lines fill the 2048-byte slave ring exactly.
    std::string expected;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const std::string line = MakeLine(static_cast<char>('a' + i), 255u);
        EXPECT_EQ(WriteMaster(id, line), static_cast<i64>(line.size()));
        expected += line;
    }
    EXPECT_EQ(PtySlaveReadableBytes(id), static_cast<usize>(kPtyRingCapacity));

    // No room: a further line must not be reported consumed.
    const std::string extra = "z\n";
    const i64 full_rc = WriteMaster(id, extra);
    EXPECT_EQ(full_rc, kPtyErrAgain);

    // A VEOF needs a ring slot too, so it also waits.
    const u8 veof[] = {kPtyCtrlEof};
    EXPECT_EQ(PtyMasterWrite(id, veof, sizeof(veof)), kPtyErrAgain);

    // Everything written so far is intact.
    EXPECT_TRUE(DrainSlave(id) == expected);

    ClosePty(id);

    // A ring with only a little room: whatever the write accepts must arrive.
    ResetAllSubsystems();
    const PtyId id2 = OpenQuietPty();
    std::string sent;
    for (u32 i = 0u; i < 4u; ++i)
    {
        const std::string line = MakeLine(static_cast<char>('A' + i), 500u);
        EXPECT_EQ(WriteMaster(id2, line), static_cast<i64>(line.size()));
        sent += line;
    }
    // 2004 bytes committed, 44 free. A 101-byte line cannot fit.
    const std::string tail = MakeLine('y', 100u);
    usize offset = 0u;
    std::string received;
    for (u32 guard = 0u; guard < 16u && offset < tail.size(); ++guard)
    {
        const i64 rc = PtyMasterWrite(id2, reinterpret_cast<const u8*>(tail.data()) + offset, tail.size() - offset);
        if (rc > 0)
        {
            offset += static_cast<usize>(rc);
        }
        if (guard == 0u)
        {
            // The first attempt cannot take the whole line.
            EXPECT_TRUE(rc < static_cast<i64>(tail.size()));
        }
        received += DrainSlave(id2);
    }
    EXPECT_EQ(offset, tail.size());
    received += DrainSlave(id2);
    EXPECT_TRUE(received == sent + tail);

    ClosePty(id2);
}

// ===========================================================================
// B37: one canonical read returns one record; VEOF keeps its place.
// ===========================================================================
void TestSlaveReadRecordBoundaries()
{
    ResetAllSubsystems();
    const PtyId id = OpenQuietPty();
    i64 rc = 0;

    // Two lines in the ring: a large read returns only the first.
    EXPECT_EQ(WriteMaster(id, "a\nb\n"), 4);
    EXPECT_EQ(PtySlaveReadableBytes(id), static_cast<usize>(4));
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "a\n");
    EXPECT_EQ(rc, 2);
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "b\n");
    EXPECT_EQ(rc, 2);
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // A short buffer splits a line without crossing into the next one.
    EXPECT_EQ(WriteMaster(id, "hello\nx\n"), 8);
    EXPECT_TRUE(ReadSlave(id, 3u, &rc) == "hel");
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "lo\n");
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "x\n");
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // VEOF on an empty line sits between the lines it was typed between.
    const std::string eof_between = std::string("a\n") + static_cast<char>(kPtyCtrlEof) + "b\n";
    EXPECT_EQ(WriteMaster(id, eof_between), static_cast<i64>(eof_between.size()));
    EXPECT_EQ(PtySlaveReadableBytes(id), static_cast<usize>(4));
    PtyStats st{};
    EXPECT_TRUE(PtyGetStats(id, &st));
    EXPECT_EQ(st.eof_pending, 1u);
    EXPECT_EQ(st.slave_rx_avail, 4u);
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "a\n");
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, 0);
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "b\n");
    EXPECT_EQ(rc, 2);
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // VEOF after a partial line ends that record; it is not a second, empty one.
    const std::string partial_eof = std::string("hi") + static_cast<char>(kPtyCtrlEof) + "yo\n";
    EXPECT_EQ(WriteMaster(id, partial_eof), static_cast<i64>(partial_eof.size()));
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "hi");
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "yo\n");
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // A buffer of exactly the partial line's size still consumes its VEOF.
    const std::string exact_eof = std::string("hi") + static_cast<char>(kPtyCtrlEof);
    EXPECT_EQ(WriteMaster(id, exact_eof), static_cast<i64>(exact_eof.size()));
    EXPECT_TRUE(ReadSlave(id, 2u, &rc) == "hi");
    (void)ReadSlave(id, 64u, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // Raw mode has no records: one read returns everything.
    PtyTermios cooked{};
    EXPECT_TRUE(PtyGetTermios(id, &cooked));
    EXPECT_TRUE(PtySetTermios(id, PtyMakeRawTermios()));
    EXPECT_EQ(WriteMaster(id, "a\nb\n"), 4);
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "a\nb\n");

    // Raw bytes still buffered when ICANON turns on become one record, ahead
    // of the next canonical line.
    EXPECT_EQ(WriteMaster(id, "ab"), 2);
    EXPECT_TRUE(PtySetTermios(id, cooked));
    EXPECT_EQ(WriteMaster(id, "c\n"), 2);
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "ab");
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == "c\n");

    // Leaving ICANON drops the record marks; a pending VEOF becomes the
    // literal control byte and the partial line is committed after it.
    const std::string before_raw = std::string("a\n") + static_cast<char>(kPtyCtrlEof) + "p";
    EXPECT_EQ(WriteMaster(id, before_raw), static_cast<i64>(before_raw.size()));
    EXPECT_TRUE(PtySetTermios(id, PtyMakeRawTermios()));
    EXPECT_TRUE(ReadSlave(id, 64u, &rc) == before_raw);
    EXPECT_TRUE(PtyGetStats(id, &st));
    EXPECT_EQ(st.eof_pending, 0u);
    EXPECT_EQ(st.slave_rx_avail, 0u);

    ClosePty(id);
}

// ===========================================================================
// B37 (Linux adapter): a slave read(2) is one line-discipline read.
// ===========================================================================
void TestLinuxAdapterRecordBoundaries()
{
    ResetAllSubsystems();

    u8 m_sk = 0u;
    u8 s_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(900u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kTestTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    u32 pts_id = 99u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kTestTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    EXPECT_EQ(pts_id, 0u);
    EXPECT_EQ(LinuxDevPtsOpenRaw(900u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsOk);

    PtyTermios t{};
    EXPECT_TRUE(PtyGetTermios(pts_id, &t));
    t.lflag &= ~(kPtyEcho | kPtyEchoe);
    EXPECT_TRUE(PtySetTermios(pts_id, t));

    // A line of exactly the adapter's 512-byte chunk, then a short line, then
    // VEOF: three separate reads.
    const std::string long_line = MakeLine('L', 511u);
    const std::string next_line = "next\n";
    const u8 veof[] = {kPtyCtrlEof};
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, reinterpret_cast<const u8*>(long_line.data()), long_line.size()),
              static_cast<i64>(long_line.size()));
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, reinterpret_cast<const u8*>(next_line.data()), next_line.size()),
              static_cast<i64>(next_line.size()));
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, veof, sizeof(veof)), 1);

    u8 buf[4096] = {};
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, buf, sizeof(buf)), static_cast<i64>(long_line.size()));
    EXPECT_EQ(std::memcmp(buf, long_line.data(), long_line.size()), 0);
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, buf, sizeof(buf)), static_cast<i64>(next_line.size()));
    EXPECT_EQ(std::memcmp(buf, next_line.data(), next_line.size()), 0);
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, buf, sizeof(buf)), 0);
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, buf, sizeof(buf)), kDevPtsErrAgain);

    // The master side is a byte stream: a large read still returns it all.
    std::string out(1500u, 'o');
    EXPECT_TRUE(PtySetTermios(pts_id, PtyMakeRawTermios()));
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, s_h, reinterpret_cast<const u8*>(out.data()), out.size()),
              static_cast<i64>(out.size()));
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, buf, sizeof(buf)), static_cast<i64>(out.size()));

    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// B44: TCSETSF discards every pending VEOF, line and partial line.
// ===========================================================================
void TestTcsetsfFlushesAllInput()
{
    ResetAllSubsystems();

    DevPtsHandle master = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(950u, &master), kDevPtsOk);
    u32 pts_id = 99u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    DevPtsHandle slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 950u, &slave), kDevPtsOk);

    // A line, two VEOFs on empty lines, and an uncommitted partial line.
    const u8 input[] = {'x', '\n', kPtyCtrlEof, kPtyCtrlEof, 'p', 'a', 'r', 't'};
    EXPECT_EQ(DevPtsWrite(master, input, sizeof(input)), static_cast<i64>(sizeof(input)));
    PtyStats st{};
    EXPECT_TRUE(PtyGetStats(pts_id, &st));
    EXPECT_EQ(st.eof_pending, 2u);
    EXPECT_EQ(st.canon_pending, 4u);

    PtyTermios cur{};
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTcgets, &cur, sizeof(cur)), kDevPtsOk);
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTcsetsf, &cur, sizeof(cur)), kDevPtsOk);

    EXPECT_TRUE(PtyGetStats(pts_id, &st));
    EXPECT_EQ(st.eof_pending, 0u);
    EXPECT_EQ(st.canon_pending, 0u);
    EXPECT_EQ(st.slave_rx_avail, 0u);
    u8 buf[64] = {};
    EXPECT_EQ(DevPtsRead(slave, buf, sizeof(buf)), kPtyErrAgain);
    EXPECT_EQ(DevPtsPollEvents(slave) & kDevPtsPollIn, 0u);

    // The termios itself was applied and new input flows normally.
    PtyTermios after{};
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTcgets, &after, sizeof(after)), kDevPtsOk);
    EXPECT_EQ(after.lflag, cur.lflag);
    const u8 fresh[] = {'o', 'k', '\n'};
    EXPECT_EQ(DevPtsWrite(master, fresh, sizeof(fresh)), 3);
    EXPECT_EQ(DevPtsRead(slave, buf, sizeof(buf)), 3);
    EXPECT_EQ(std::memcmp(buf, "ok\n", 3u), 0);

    EXPECT_EQ(DevPtsCloseHandle(slave), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// B45: signal characters beyond the deferred-callback list are not consumed.
// ===========================================================================
struct SignalTally
{
    u32 sigint = 0u;
    u32 sigquit = 0u;
};

void CountSignal(PtyId, PtySignalEvent ev, void* ctx)
{
    auto* tally = static_cast<SignalTally*>(ctx);
    if (ev == PtySignalEvent::SigInt)
    {
        ++tally->sigint;
    }
    else if (ev == PtySignalEvent::SigQuit)
    {
        ++tally->sigquit;
    }
}

void TestSignalBurstShortWrite()
{
    ResetAllSubsystems();
    const PtyId id = OpenQuietPty();

    // No callback registered: nothing can be dropped, so all 20 are consumed.
    u8 burst[20];
    std::memset(burst, kPtyCtrlIntr, sizeof(burst));
    EXPECT_EQ(PtyMasterWrite(id, burst, sizeof(burst)), static_cast<i64>(sizeof(burst)));
    PtyStats st{};
    EXPECT_TRUE(PtyGetStats(id, &st));
    EXPECT_EQ(st.sigint_count, static_cast<u64>(20));

    SignalTally tally{};
    EXPECT_TRUE(PtyRegisterSignalCallback(id, CountSignal, &tally));

    // 20 signal characters in one write: every consumed one gets its callback.
    i64 rc = PtyMasterWrite(id, burst, sizeof(burst));
    EXPECT_EQ(rc, static_cast<i64>(16));
    EXPECT_EQ(tally.sigint, 16u);
    EXPECT_TRUE(PtyGetStats(id, &st));
    EXPECT_EQ(st.sigint_count, static_cast<u64>(36));

    // The caller retries the remainder and nothing is lost.
    rc = PtyMasterWrite(id, burst + 16, sizeof(burst) - 16u);
    EXPECT_EQ(rc, static_cast<i64>(4));
    EXPECT_EQ(tally.sigint, 20u);
    EXPECT_TRUE(PtyGetStats(id, &st));
    EXPECT_EQ(st.sigint_count, static_cast<u64>(40));

    // Ordinary bytes after a full list are still accepted, up to the next
    // signal character.
    u8 mixed[20];
    std::memset(mixed, kPtyCtrlQuit, 16u);
    mixed[16] = 'o';
    mixed[17] = 'k';
    mixed[18] = '\n';
    mixed[19] = kPtyCtrlQuit;
    rc = PtyMasterWrite(id, mixed, sizeof(mixed));
    EXPECT_EQ(rc, static_cast<i64>(19));
    EXPECT_EQ(tally.sigquit, 16u);
    i64 read_rc = 0;
    EXPECT_TRUE(ReadSlave(id, 64u, &read_rc) == "ok\n");
    EXPECT_EQ(PtyMasterWrite(id, mixed + 19, 1u), static_cast<i64>(1));
    EXPECT_EQ(tally.sigquit, 17u);

    ClosePty(id);
}

// ===========================================================================
// The boot self-tests still pass against the reworked line discipline.
// ===========================================================================
void TestSelfTestsStillPass()
{
    ResetAllSubsystems();
    g_crypto_serial.clear();
    PtySelfTest();
    DevPtsSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[pty-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("[devpts-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

} // namespace

int main()
{
    TestCanonicalFlushFullRing();
    TestSlaveReadRecordBoundaries();
    TestLinuxAdapterRecordBoundaries();
    TestTcsetsfFlushesAllInput();
    TestSignalBurstShortWrite();
    TestSelfTestsStillPass();
    return duetos_host_test::finish_main("pty_line_discipline_lg");
}
