// tests/host/test_pty_terminal_wave20.cpp
//
// Wave 20 Track 14 host regression test suite covering the freestanding POSIX
// PTY master/slave pair subsystem (`kernel/drivers/tty/pty.{h,cpp}`):
//   1. Bounded PTY pair pool (`kMaxPtyPairs = 16`), `/dev/pts/<id>` naming,
//      multi-slave refcounting, drained-ring EOF on master read, and master
//      close hangup (`SIGHUP` + `-EIO` + slave EOF).
//   2. `PtyTermios` canonical line editing: `ICRNL`, `VERASE` (`0x7F` & `\b`),
//      `VKILL` (`Ctrl-U`), `VEOF` (`Ctrl-D` line flush + zero-byte wake),
//      `ECHO` / `ECHOE`, and `ISIG` (`Ctrl-C`/`Ctrl-\`/`Ctrl-Z`) with
//      lock-free re-entrant callback verification.
//   3. Raw mode (`!ICANON`) immediate pass-through and canonical->raw flush.
//   4. Slave -> Master `ONLCR` output transform and bounded ring overflow
//      protection without splitting `\r\n` pairs.
//   5. `PtyWinsize` (`TIOCSWINSZ`/`TIOCGWINSZ`) validation and change-gated
//      `SIGWINCH` callback dispatch.
//   6. `ConsoleMux` session write bridge (`PtyBindConsoleMuxSession` /
//      `PtyPumpToConsoleMux`, single and multi-chunk).
//   7. `PtySelfTest()` PASS line in `g_crypto_serial` with zero state leakage.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/tty/pty.h"
#include "drivers/video/console_mux.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::tty;
namespace video = duetos::drivers::video;

i64 WriteMasterStr(PtyId id, const char* s)
{
    return PtyMasterWrite(id, reinterpret_cast<const u8*>(s), std::strlen(s));
}

i64 WriteSlaveStr(PtyId id, const char* s)
{
    return PtySlaveWrite(id, reinterpret_cast<const u8*>(s), std::strlen(s));
}

std::string ReadMasterStr(PtyId id, i64* out_rc = nullptr)
{
    u8 buf[256] = {};
    const i64 rc = PtyMasterRead(id, buf, sizeof(buf));
    if (out_rc != nullptr)
    {
        *out_rc = rc;
    }
    if (rc <= 0)
    {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(rc));
}

std::string ReadSlaveStr(PtyId id, i64* out_rc = nullptr)
{
    u8 buf[256] = {};
    const i64 rc = PtySlaveRead(id, buf, sizeof(buf));
    if (out_rc != nullptr)
    {
        *out_rc = rc;
    }
    if (rc <= 0)
    {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(rc));
}

// ===========================================================================
// 1. Pool Lifecycle, /dev/pts/<id> Formatting, Close-EOF, & Hangup
// ===========================================================================
void TestPoolLifecyclePtsNameEofHangup()
{
    PtyResetAll();
    EXPECT_EQ(PtyActiveCount(), 0u);
    EXPECT_FALSE(PtyOpen(nullptr));

    // Allocate all kMaxPtyPairs slots and verify saturation.
    PtyId ids[kMaxPtyPairs] = {};
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        EXPECT_TRUE(PtyOpen(&ids[i]));
        EXPECT_EQ(ids[i], i);
        EXPECT_TRUE(PtyIsOpen(ids[i]));
        EXPECT_TRUE(PtyIsMasterOpen(ids[i]));
        EXPECT_EQ(PtySlaveOpenCount(ids[i]), 1u);
        EXPECT_FALSE(PtyIsHangup(ids[i]));
    }
    EXPECT_EQ(PtyActiveCount(), kMaxPtyPairs);

    PtyId overflow_id = 0u;
    EXPECT_FALSE(PtyOpen(&overflow_id));
    EXPECT_EQ(overflow_id, kInvalidPtyId);

    // /dev/pts/<id> formatting and bounds checks.
    char pts_buf[32] = {};
    EXPECT_TRUE(PtyPtsName(0u, pts_buf, sizeof(pts_buf)));
    EXPECT_STREQ(pts_buf, "/dev/pts/0");
    EXPECT_TRUE(PtyPtsName(9u, pts_buf, sizeof(pts_buf)));
    EXPECT_STREQ(pts_buf, "/dev/pts/9");
    EXPECT_TRUE(PtyPtsName(15u, pts_buf, sizeof(pts_buf)));
    EXPECT_STREQ(pts_buf, "/dev/pts/15");

    // Exact boundary capacity vs 1 byte short.
    EXPECT_TRUE(PtyPtsName(0u, pts_buf, 11u));
    EXPECT_STREQ(pts_buf, "/dev/pts/0");
    EXPECT_FALSE(PtyPtsName(0u, pts_buf, 10u));
    EXPECT_TRUE(PtyPtsName(15u, pts_buf, 12u));
    EXPECT_STREQ(pts_buf, "/dev/pts/15");
    EXPECT_FALSE(PtyPtsName(15u, pts_buf, 11u));
    EXPECT_FALSE(PtyPtsName(0u, nullptr, sizeof(pts_buf)));
    EXPECT_FALSE(PtyPtsName(kMaxPtyPairs, pts_buf, sizeof(pts_buf)));

    // Multi-slave refcount + drained-ring EOF on master read.
    EXPECT_TRUE(PtyOpenSlave(ids[0]));
    EXPECT_EQ(PtySlaveOpenCount(ids[0]), 2u);
    EXPECT_EQ(WriteSlaveStr(ids[0], "first"), static_cast<i64>(5));
    EXPECT_TRUE(PtyCloseSlave(ids[0]));
    EXPECT_EQ(PtySlaveOpenCount(ids[0]), 1u);

    i64 rc = 0;
    EXPECT_TRUE(ReadMasterStr(ids[0], &rc) == "first");
    EXPECT_EQ(rc, static_cast<i64>(5));
    // One slave still open -> empty read returns -EAGAIN, not EOF.
    EXPECT_TRUE(ReadMasterStr(ids[0], &rc).empty());
    EXPECT_EQ(rc, kPtyErrAgain);

    // Write tail bytes, close last slave -> master drains tail, then reads EOF (0).
    EXPECT_EQ(WriteSlaveStr(ids[0], "tail-out"), static_cast<i64>(8));
    EXPECT_TRUE(PtyCloseSlave(ids[0]));
    EXPECT_EQ(PtySlaveOpenCount(ids[0]), 0u);
    EXPECT_FALSE(PtyCloseSlave(ids[0])); // already at 0

    EXPECT_TRUE(ReadMasterStr(ids[0], &rc) == "tail-out");
    EXPECT_EQ(rc, static_cast<i64>(8));
    EXPECT_TRUE(ReadMasterStr(ids[0], &rc).empty());
    EXPECT_EQ(rc, static_cast<i64>(0)); // EOF
    // Master write with no slave peer returns -EIO.
    EXPECT_EQ(WriteMasterStr(ids[0], "x"), kPtyErrIo);
    // Closed slave read/write returns -EBADF.
    EXPECT_EQ(WriteSlaveStr(ids[0], "y"), kPtyErrBadf);
    (void)ReadSlaveStr(ids[0], &rc);
    EXPECT_EQ(rc, kPtyErrBadf);

    // Closing master releases slot 0 for reuse.
    EXPECT_TRUE(PtyCloseMaster(ids[0]));
    EXPECT_FALSE(PtyIsOpen(ids[0]));
    EXPECT_EQ(PtyActiveCount(), kMaxPtyPairs - 1u);
    PtyId reused_id = kInvalidPtyId;
    EXPECT_TRUE(PtyOpen(&reused_id));
    EXPECT_EQ(reused_id, 0u);

    // Master close triggers SIGHUP, slave write -EIO, and drained slave read EOF.
    struct HupCtx
    {
        u32 hup_hits;
        PtyId last_id;
    };
    HupCtx hup_ctx{0u, kInvalidPtyId};
    auto hup_cb = [](PtyId pid, PtySignalEvent ev, void* ctx)
    {
        auto* hc = static_cast<HupCtx*>(ctx);
        hc->last_id = pid;
        if (ev == PtySignalEvent::SigHup)
        {
            ++hc->hup_hits;
        }
    };
    EXPECT_TRUE(PtyRegisterSignalCallback(ids[1], hup_cb, &hup_ctx));
    EXPECT_EQ(WriteMasterStr(ids[1], "queued\n"), static_cast<i64>(7));
    EXPECT_TRUE(PtyCloseMaster(ids[1]));
    EXPECT_EQ(hup_ctx.hup_hits, 1u);
    EXPECT_EQ(hup_ctx.last_id, ids[1]);
    EXPECT_TRUE(PtyIsHangup(ids[1]));
    EXPECT_FALSE(PtyIsMasterOpen(ids[1]));
    EXPECT_EQ(PtySlaveOpenCount(ids[1]), 1u);

    PtyStats st{};
    EXPECT_TRUE(PtyGetStats(ids[1], &st));
    EXPECT_TRUE(st.hangup);
    EXPECT_EQ(st.sighup_count, 1ULL);

    // Slave write fails with -EIO; slave read drains "queued\n" then hits EOF (0).
    EXPECT_EQ(WriteSlaveStr(ids[1], "nope"), kPtyErrIo);
    EXPECT_TRUE(ReadSlaveStr(ids[1], &rc) == "queued\n");
    EXPECT_EQ(rc, static_cast<i64>(7));
    EXPECT_TRUE(ReadSlaveStr(ids[1], &rc).empty());
    EXPECT_EQ(rc, static_cast<i64>(0));

    // Master ops on closed master fail with -EBADF.
    EXPECT_EQ(WriteMasterStr(ids[1], "z"), kPtyErrBadf);
    (void)ReadMasterStr(ids[1], &rc);
    EXPECT_EQ(rc, kPtyErrBadf);

    // Closing last slave frees slot 1.
    EXPECT_TRUE(PtyCloseSlave(ids[1]));
    EXPECT_FALSE(PtyIsOpen(ids[1]));

    // Close all remaining pairs cleanly.
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        if (PtyIsOpen(i))
        {
            while (PtySlaveOpenCount(i) > 0u)
            {
                EXPECT_TRUE(PtyCloseSlave(i));
            }
            if (PtyIsMasterOpen(i))
            {
                EXPECT_TRUE(PtyCloseMaster(i));
            }
        }
    }
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 2. Canonical Line Editing, Backspace, VKILL, Ctrl-D VEOF, & Ctrl-C ISIG
// ===========================================================================
void TestCanonicalLineDisciplineAndIsig()
{
    PtyResetAll();
    PtyId id = kInvalidPtyId;
    const bool opened = PtyOpen(&id);
    EXPECT_TRUE(opened);
    if (!opened)
    {
        return;
    }

    // Verify default cooked termios.
    PtyTermios t{};
    EXPECT_TRUE(PtyGetTermios(id, &t));
    EXPECT_EQ(t.iflag, kPtyIcrnl);
    EXPECT_EQ(t.oflag, kPtyOnlcr);
    EXPECT_EQ(t.lflag, kPtyIcanon | kPtyEcho | kPtyEchoe | kPtyIsig);
    EXPECT_EQ(t.verase, kPtyCtrlErase);
    EXPECT_EQ(t.veof, kPtyCtrlEof);
    EXPECT_EQ(t.vintr, kPtyCtrlIntr);
    EXPECT_EQ(t.vkill, kPtyCtrlKill);

    // Partial input stays buffered in canonical line buffer until NL or VEOF.
    EXPECT_EQ(WriteMasterStr(id, "hel"), static_cast<i64>(3));
    i64 rc = 0;
    EXPECT_TRUE(ReadSlaveStr(id, &rc).empty());
    EXPECT_EQ(rc, kPtyErrAgain);
    EXPECT_TRUE(ReadMasterStr(id, &rc) == "hel");

    // Mix DEL (0x7F), BS ('\b'), and ICRNL ('\r' -> '\n').
    const u8 edit_seq[] = {0x7Fu, 'l', 'o', '\b', '!', ' ', 0x7Fu, 0x7Fu, '!', '\r'};
    EXPECT_EQ(PtyMasterWrite(id, edit_seq, sizeof(edit_seq)), static_cast<i64>(sizeof(edit_seq)));
    EXPECT_TRUE(ReadSlaveStr(id, &rc) == "hel!\n");
    EXPECT_EQ(rc, static_cast<i64>(5));

    const std::string echo_out = ReadMasterStr(id, &rc);
    EXPECT_TRUE(rc > 0);
    EXPECT_TRUE(echo_out.find("\b \b") != std::string::npos);
    EXPECT_TRUE(echo_out.find("\r\n") != std::string::npos);

    // Backspace on empty canonical buffer is a silent no-op.
    const u8 empty_bs[] = {0x7Fu, '\b'};
    EXPECT_EQ(PtyMasterWrite(id, empty_bs, sizeof(empty_bs)), static_cast<i64>(2));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(0));

    // VKILL (Ctrl-U, 0x15) erases the entire pending line.
    const u8 kill_seq[] = {'w', 'r', 'o', 'n', 'g', kPtyCtrlKill, 'o', 'k', '\n'};
    EXPECT_EQ(PtyMasterWrite(id, kill_seq, sizeof(kill_seq)), static_cast<i64>(sizeof(kill_seq)));
    EXPECT_TRUE(ReadSlaveStr(id, &rc) == "ok\n");
    EXPECT_EQ(rc, static_cast<i64>(3));
    const std::string kill_echo = ReadMasterStr(id, &rc);
    EXPECT_TRUE(kill_echo.find("\b \b") != std::string::npos);
    EXPECT_TRUE(kill_echo.find("ok\r\n") != std::string::npos);

    // VEOF (Ctrl-D, 0x04): flushes partial line without appending 0x04;
    // on an empty line delivers a zero-byte wake (0) to next PtySlaveRead.
    const u8 veof_partial[] = {'p', 'a', 'r', 't', kPtyCtrlEof};
    EXPECT_EQ(PtyMasterWrite(id, veof_partial, sizeof(veof_partial)), static_cast<i64>(sizeof(veof_partial)));
    EXPECT_TRUE(ReadSlaveStr(id, &rc) == "part");
    EXPECT_EQ(rc, static_cast<i64>(4));
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    const u8 veof_empty[] = {kPtyCtrlEof};
    EXPECT_EQ(PtyMasterWrite(id, veof_empty, sizeof(veof_empty)), static_cast<i64>(1));
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, static_cast<i64>(0)); // zero-byte EOF wake
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    // Drain any prior echo before ISIG tests.
    (void)ReadMasterStr(id, &rc);

    // ISIG: Ctrl-C (SigInt), Ctrl-\ (SigQuit), Ctrl-Z (SigTstp).
    // Callback queries PtyGetStats() to prove the spinlock is released before dispatch.
    struct SigLog
    {
        u32 int_hits;
        u32 quit_hits;
        u32 tstp_hits;
        bool stats_reentrant_ok;
    };
    SigLog sig_log{0u, 0u, 0u, true};
    auto sig_cb = [](PtyId pid, PtySignalEvent ev, void* ctx)
    {
        auto* sl = static_cast<SigLog*>(ctx);
        PtyStats snap{};
        if (!PtyGetStats(pid, &snap))
        {
            sl->stats_reentrant_ok = false;
        }
        if (ev == PtySignalEvent::SigInt)
        {
            ++sl->int_hits;
        }
        else if (ev == PtySignalEvent::SigQuit)
        {
            ++sl->quit_hits;
        }
        else if (ev == PtySignalEvent::SigTstp)
        {
            ++sl->tstp_hits;
        }
    };
    EXPECT_TRUE(PtyRegisterSignalCallback(id, sig_cb, &sig_log));

    const u8 intr_seq[] = {'d', 'r', 'o', 'p', kPtyCtrlIntr};
    EXPECT_EQ(PtyMasterWrite(id, intr_seq, sizeof(intr_seq)), static_cast<i64>(sizeof(intr_seq)));
    EXPECT_EQ(sig_log.int_hits, 1u);
    EXPECT_TRUE(sig_log.stats_reentrant_ok);
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, kPtyErrAgain); // line flushed
    const std::string intr_echo = ReadMasterStr(id, &rc);
    EXPECT_TRUE(intr_echo.find("^C\r\n") != std::string::npos);

    const u8 quit_susp_seq[] = {'x', kPtyCtrlQuit, 'y', kPtyCtrlSusp};
    EXPECT_EQ(PtyMasterWrite(id, quit_susp_seq, sizeof(quit_susp_seq)), static_cast<i64>(sizeof(quit_susp_seq)));
    EXPECT_EQ(sig_log.quit_hits, 1u);
    EXPECT_EQ(sig_log.tstp_hits, 1u);
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);
    const std::string qs_echo = ReadMasterStr(id, &rc);
    EXPECT_TRUE(qs_echo.find("^\\\r\n") != std::string::npos);
    EXPECT_TRUE(qs_echo.find("^Z\r\n") != std::string::npos);

    PtyStats stats{};
    EXPECT_TRUE(PtyGetStats(id, &stats));
    EXPECT_EQ(stats.sigint_count, 1ULL);
    EXPECT_EQ(stats.sigquit_count, 1ULL);
    EXPECT_EQ(stats.sigtstp_count, 1ULL);
    EXPECT_EQ(stats.canon_pending, 0u);

    EXPECT_TRUE(PtyCloseSlave(id));
    EXPECT_TRUE(PtyCloseMaster(id));
}

// ===========================================================================
// 3. Raw Mode (!ICANON) Pass-Through & Canonical->Raw Transition Flush
// ===========================================================================
void TestRawModePassThrough()
{
    PtyResetAll();
    PtyId id = kInvalidPtyId;
    const bool opened = PtyOpen(&id);
    EXPECT_TRUE(opened);
    if (!opened)
    {
        return;
    }

    u32 sig_hits = 0u;
    auto sig_cb = [](PtyId, PtySignalEvent, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    EXPECT_TRUE(PtyRegisterSignalCallback(id, sig_cb, &sig_hits));

    // Buffer partial canonical text, then switch to raw -> pending bytes flush immediately.
    EXPECT_EQ(WriteMasterStr(id, "pend"), static_cast<i64>(4));
    i64 rc = 0;
    (void)ReadSlaveStr(id, &rc);
    EXPECT_EQ(rc, kPtyErrAgain);

    EXPECT_TRUE(PtySetTermios(id, PtyMakeRawTermios()));
    EXPECT_TRUE(ReadSlaveStr(id, &rc) == "pend");
    EXPECT_EQ(rc, static_cast<i64>(4));
    (void)ReadMasterStr(id, &rc); // clear prior echo

    // Raw payload containing control chars, CR, LF, DEL, and NUL passes untouched.
    const u8 raw_payload[] = {'A', '\r', '\n', kPtyCtrlIntr, kPtyCtrlEof, kPtyCtrlKill, 0x7Fu, 0x00u, 'Z'};
    EXPECT_EQ(PtyMasterWrite(id, raw_payload, sizeof(raw_payload)), static_cast<i64>(sizeof(raw_payload)));
    EXPECT_EQ(sig_hits, 0u);
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(0)); // no echo in raw mode

    u8 raw_out[32] = {};
    const i64 n_raw = PtySlaveRead(id, raw_out, sizeof(raw_out));
    EXPECT_EQ(n_raw, static_cast<i64>(sizeof(raw_payload)));
    EXPECT_EQ(std::memcmp(raw_out, raw_payload, sizeof(raw_payload)), 0);

    // Bounded raw ring never overflows; full ring returns -EAGAIN.
    u8 chunk[64] = {};
    std::memset(chunk, 'Q', sizeof(chunk));
    usize total_written = 0u;
    while (total_written < kPtyRingCapacity)
    {
        const i64 wr = PtyMasterWrite(id, chunk, sizeof(chunk));
        EXPECT_TRUE(wr > 0);
        total_written += static_cast<usize>(wr);
    }
    EXPECT_EQ(total_written, static_cast<usize>(kPtyRingCapacity));
    EXPECT_EQ(PtySlaveReadableBytes(id), static_cast<usize>(kPtyRingCapacity));
    EXPECT_EQ(PtyMasterWrite(id, chunk, 1u), kPtyErrAgain);

    EXPECT_TRUE(PtyCloseSlave(id));
    EXPECT_TRUE(PtyCloseMaster(id));
}

// ===========================================================================
// 4. Slave -> Master ONLCR Transform & Non-Overflowing Ring Semantics
// ===========================================================================
void TestOnlcrOutputTransform()
{
    PtyResetAll();
    PtyId id = kInvalidPtyId;
    const bool opened = PtyOpen(&id);
    EXPECT_TRUE(opened);
    if (!opened)
    {
        return;
    }

    // Default ONLCR translates every '\n' to "\r\n".
    EXPECT_EQ(WriteSlaveStr(id, "line1\nline2\n\nend"), static_cast<i64>(16));
    i64 rc = 0;
    EXPECT_TRUE(ReadMasterStr(id, &rc) == "line1\r\nline2\r\n\r\nend");
    EXPECT_EQ(rc, static_cast<i64>(19));

    // Disabling ONLCR passes '\n' verbatim.
    PtyTermios t{};
    EXPECT_TRUE(PtyGetTermios(id, &t));
    t.oflag = 0u;
    EXPECT_TRUE(PtySetTermios(id, t));
    EXPECT_EQ(WriteSlaveStr(id, "raw\nln\n"), static_cast<i64>(7));
    EXPECT_TRUE(ReadMasterStr(id, &rc) == "raw\nln\n");
    EXPECT_EQ(rc, static_cast<i64>(7));

    // Re-enable ONLCR and verify atomic "\r\n" reservation at ring capacity - 1.
    t.oflag = kPtyOnlcr;
    EXPECT_TRUE(PtySetTermios(id, t));
    u8 fill[64] = {};
    std::memset(fill, 'X', sizeof(fill));
    usize filled = 0u;
    while (filled + 1u < kPtyRingCapacity)
    {
        const usize step =
            ((kPtyRingCapacity - 1u) - filled < sizeof(fill)) ? ((kPtyRingCapacity - 1u) - filled) : sizeof(fill);
        const i64 wr = PtySlaveWrite(id, fill, step);
        EXPECT_EQ(wr, static_cast<i64>(step));
        filled += step;
    }
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(kPtyRingCapacity - 1u));

    // Only 1 byte free: writing '\n' under ONLCR needs 2 bytes, so it returns -EAGAIN without splitting.
    EXPECT_EQ(WriteSlaveStr(id, "\n"), kPtyErrAgain);
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(kPtyRingCapacity - 1u));

    // Pop 1 byte so 2 bytes are free -> '\n' now succeeds cleanly as "\r\n".
    u8 one = 0u;
    EXPECT_EQ(PtyMasterRead(id, &one, 1u), static_cast<i64>(1));
    EXPECT_EQ(one, static_cast<u8>('X'));
    EXPECT_EQ(WriteSlaveStr(id, "\n"), static_cast<i64>(1));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(kPtyRingCapacity));

    // Drain ring and confirm trailing bytes are "\r\n".
    u8 drain_buf[64] = {};
    u8 last_two[2] = {};
    usize total_drained = 0u;
    while (total_drained < kPtyRingCapacity)
    {
        const i64 got = PtyMasterRead(id, drain_buf, sizeof(drain_buf));
        EXPECT_TRUE(got > 0);
        for (i64 i = 0; i < got; ++i)
        {
            last_two[0] = last_two[1];
            last_two[1] = drain_buf[static_cast<usize>(i)];
        }
        total_drained += static_cast<usize>(got);
    }
    EXPECT_EQ(last_two[0], static_cast<u8>('\r'));
    EXPECT_EQ(last_two[1], static_cast<u8>('\n'));

    EXPECT_TRUE(PtyCloseSlave(id));
    EXPECT_TRUE(PtyCloseMaster(id));
}

// ===========================================================================
// 5. Window Size (TIOCSWINSZ / TIOCGWINSZ) & Change-Gated SIGWINCH Callback
// ===========================================================================
void TestWinsizeAndSigwinch()
{
    PtyResetAll();
    PtyId id = kInvalidPtyId;
    const bool opened = PtyOpen(&id);
    EXPECT_TRUE(opened);
    if (!opened)
    {
        return;
    }

    PtyWinsize ws{};
    EXPECT_TRUE(PtyGetWinsize(id, &ws));
    EXPECT_EQ(ws.rows, static_cast<u16>(24u));
    EXPECT_EQ(ws.cols, static_cast<u16>(80u));
    EXPECT_EQ(ws.xpixel, static_cast<u16>(0u));
    EXPECT_EQ(ws.ypixel, static_cast<u16>(0u));

    struct WinchLog
    {
        u32 hits;
        PtyWinsize last;
        bool reentrant_get_ok;
    };
    WinchLog wlog{0u, PtyWinsize{0u, 0u, 0u, 0u}, true};
    auto winch_cb = [](PtyId pid, const PtyWinsize& next_ws, void* ctx)
    {
        auto* wl = static_cast<WinchLog*>(ctx);
        ++wl->hits;
        wl->last = next_ws;
        PtyWinsize queried{};
        if (!PtyGetWinsize(pid, &queried) || queried.rows != next_ws.rows || queried.cols != next_ws.cols)
        {
            wl->reentrant_get_ok = false;
        }
    };
    EXPECT_TRUE(PtyRegisterWinchCallback(id, winch_cb, &wlog));

    // Setting identical dimensions returns true but does NOT trigger SIGWINCH.
    EXPECT_TRUE(PtySetWinsize(id, PtyWinsize{24u, 80u, 0u, 0u}));
    EXPECT_EQ(wlog.hits, 0u);

    // Zero rows or cols are rejected and do NOT trigger SIGWINCH.
    EXPECT_FALSE(PtySetWinsize(id, PtyWinsize{0u, 80u, 0u, 0u}));
    EXPECT_FALSE(PtySetWinsize(id, PtyWinsize{24u, 0u, 0u, 0u}));
    EXPECT_EQ(wlog.hits, 0u);

    // Real resize triggers SIGWINCH once and updates TIOCGWINSZ.
    const PtyWinsize resized{50u, 132u, 1056u, 800u};
    EXPECT_TRUE(PtySetWinsize(id, resized));
    EXPECT_EQ(wlog.hits, 1u);
    EXPECT_TRUE(wlog.reentrant_get_ok);
    EXPECT_EQ(wlog.last.rows, static_cast<u16>(50u));
    EXPECT_EQ(wlog.last.cols, static_cast<u16>(132u));
    EXPECT_EQ(wlog.last.xpixel, static_cast<u16>(1056u));
    EXPECT_EQ(wlog.last.ypixel, static_cast<u16>(800u));

    // Repeating same resize does NOT fire again.
    EXPECT_TRUE(PtySetWinsize(id, resized));
    EXPECT_EQ(wlog.hits, 1u);

    // Changing dimensions again fires a second SIGWINCH.
    EXPECT_TRUE(PtySetWinsize(id, PtyWinsize{40u, 120u, 960u, 640u}));
    EXPECT_EQ(wlog.hits, 2u);
    EXPECT_TRUE(PtyGetWinsize(id, &ws));
    EXPECT_EQ(ws.rows, static_cast<u16>(40u));
    EXPECT_EQ(ws.cols, static_cast<u16>(120u));

    PtyStats stats{};
    EXPECT_TRUE(PtyGetStats(id, &stats));
    EXPECT_EQ(stats.winch_count, 2ULL);

    EXPECT_TRUE(PtyCloseSlave(id));
    EXPECT_TRUE(PtyCloseMaster(id));
}

// ===========================================================================
// 6. ConsoleMux Session Write Bridge
// ===========================================================================
void TestConsoleMuxBridge()
{
    PtyResetAll();
    video::ConsoleMuxReset();

    const video::ConsoleSessionId sid = video::ConsoleMuxCreateSession("pty-tab");
    EXPECT_NE(sid, video::kConsoleSessionInvalid);
    if (sid == video::kConsoleSessionInvalid)
    {
        return;
    }

    std::string sink_captured;
    auto sink_fn = [](video::ConsoleSessionId, const char* data, u32 len, void* ctx)
    {
        auto* out = static_cast<std::string*>(ctx);
        out->append(data, static_cast<std::size_t>(len));
    };
    EXPECT_TRUE(video::ConsoleMuxRegisterSink(sid, sink_fn, &sink_captured));

    PtyId id = kInvalidPtyId;
    const bool opened = PtyOpen(&id);
    EXPECT_TRUE(opened);
    if (!opened)
    {
        return;
    }

    // Invalid session binding rejected.
    EXPECT_FALSE(PtyBindConsoleMuxSession(id, 99u));
    EXPECT_EQ(PtyGetConsoleMuxSession(id), video::kConsoleSessionInvalid);

    // Bind open session and pump ONLCR-translated slave output.
    EXPECT_TRUE(PtyBindConsoleMuxSession(id, sid));
    EXPECT_EQ(PtyGetConsoleMuxSession(id), sid);

    EXPECT_EQ(WriteSlaveStr(id, "hello\nworld\n"), static_cast<i64>(12));
    EXPECT_EQ(PtyPumpToConsoleMux(id), static_cast<usize>(14));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(0));
    EXPECT_TRUE(sink_captured == "hello\r\nworld\r\n");

    char hist[64] = {};
    EXPECT_EQ(video::ConsoleMuxReadHistory(sid, hist, sizeof(hist)), 14u);
    EXPECT_STREQ(hist, "hello\r\nworld\r\n");

    // Multi-chunk pump (> 256 bytes) drains cleanly across multiple iterations.
    sink_captured.clear();
    EXPECT_TRUE(video::ConsoleMuxClearOutput(sid));
    std::string big_msg(600u, 'M');
    EXPECT_EQ(PtySlaveWrite(id, reinterpret_cast<const u8*>(big_msg.data()), static_cast<usize>(big_msg.size())),
              static_cast<i64>(big_msg.size()));
    EXPECT_EQ(PtyPumpToConsoleMux(id), static_cast<usize>(big_msg.size()));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(0));
    EXPECT_TRUE(sink_captured == big_msg);

    // Unbinding stops pumping without losing queued master_rx bytes.
    EXPECT_TRUE(PtyBindConsoleMuxSession(id, video::kConsoleSessionInvalid));
    EXPECT_EQ(WriteSlaveStr(id, "keep"), static_cast<i64>(4));
    EXPECT_EQ(PtyPumpToConsoleMux(id), static_cast<usize>(0));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(4));

    // Re-binding and closing the ConsoleMux session externally safely no-ops without dropping bytes.
    EXPECT_TRUE(PtyBindConsoleMuxSession(id, sid));
    EXPECT_TRUE(video::ConsoleMuxCloseSession(sid));
    EXPECT_EQ(PtyPumpToConsoleMux(id), static_cast<usize>(0));
    EXPECT_EQ(PtyMasterReadableBytes(id), static_cast<usize>(4));
    EXPECT_TRUE(ReadMasterStr(id) == "keep");

    EXPECT_TRUE(PtyCloseSlave(id));
    EXPECT_TRUE(PtyCloseMaster(id));
}

// ===========================================================================
// 7. Boot Self-Test `PtySelfTest()` Verification
// ===========================================================================
void TestPtySelfTest()
{
    PtyResetAll();
    video::ConsoleMuxReset();
    g_crypto_serial.clear();

    const u32 pty_before = PtyActiveCount();
    const u32 mux_before = video::ConsoleMuxSessionCount();

    PtySelfTest();

    EXPECT_EQ(PtyActiveCount(), pty_before);
    EXPECT_EQ(video::ConsoleMuxSessionCount(), mux_before);
    EXPECT_TRUE(g_crypto_serial.find("[pty-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestPoolLifecyclePtsNameEofHangup();
    TestCanonicalLineDisciplineAndIsig();
    TestRawModePassThrough();
    TestOnlcrOutputTransform();
    TestWinsizeAndSigwinch();
    TestConsoleMuxBridge();
    TestPtySelfTest();
    return duetos_host_test::finish_main("pty_terminal_wave20");
}
