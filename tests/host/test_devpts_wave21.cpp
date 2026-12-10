// tests/host/test_devpts_wave21.cpp
//
// Wave 21 Track 14 host regression test suite covering the `/dev/ptmx` +
// `/dev/pts/<N>` VFS/FD/Ioctl bridge and windowed-terminal connector
// (`kernel/drivers/tty/devpts.{h,cpp}`):
//   1. Strict `/dev/pts` and `/dev/pts/<N>` path parsing (leading zeros,
//      signs, traversal, extra slashes, non-digits, `u32` overflow) and
//      `/dev/pts` directory listing.
//   2. `/dev/ptmx` open -> default locked `/dev/pts/<N>` rejected (`-EACCES`)
//      -> `TIOCSPTLCK(0)` unlock -> `TIOCGPTN` -> `/dev/pts/<N>` open/re-lock.
//   3. Master/slave read & write, `FIONREAD`, `TCGETS`/`TCSETS` (raw & cooked),
//      `TIOCSWINSZ`/`TIOCGWINSZ` with `SIGWINCH`, and invalid/wrong-kind ioctl
//      error matrix.
//   4. `DevPtsDupHandle` refcounting, drained-ring EOF on final slave close,
//      master-close hangup (`SIGHUP` + `-EIO` + slave EOF), stale-generation
//      ABA handle rejection, and pool/handle saturation bounds.
//   5. Windowed-Terminal `ConsoleMux` connector (`DevPtsCreateTerminalSession`,
//      `DevPtsPumpSessionOutput`, `DevPtsDestroyTerminalSession`, and
//      auto-teardown on master close).
//   6. `DevPtsSelfTest()` PASS line in `g_crypto_serial` with zero leaks.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/tty/devpts.h"
#include "drivers/video/console_mux.h"

#include <cstring>
#include <string>

namespace
{

using namespace duetos;
using namespace duetos::drivers::tty;
namespace video = duetos::drivers::video;

void ResetAllSubsystems()
{
    DevPtsResetAll();
    PtyResetAll();
    video::ConsoleMuxReset();
}

i64 WriteHandleStr(DevPtsHandle h, const char* s)
{
    return DevPtsWrite(h, reinterpret_cast<const u8*>(s), static_cast<usize>(std::strlen(s)));
}

std::string ReadHandleStr(DevPtsHandle h, i64* out_rc = nullptr)
{
    u8 buf[256] = {};
    const i64 rc = DevPtsRead(h, buf, sizeof(buf));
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
// 1. Strict Path Parsing & Directory Listing
// ===========================================================================
void TestPathParsingAndDirListing()
{
    ResetAllSubsystems();

    bool is_dir = false;
    u32 idx = 0u;

    // Valid directory paths.
    EXPECT_TRUE(DevPtsParsePath("/dev/pts", &is_dir, &idx));
    EXPECT_TRUE(is_dir);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(DevPtsParsePath("/dev/pts/", &is_dir, &idx));
    EXPECT_TRUE(is_dir);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(DevPtsParsePath("", &is_dir, &idx));
    EXPECT_TRUE(is_dir);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(DevPtsParsePath("/", &is_dir, &idx));
    EXPECT_TRUE(is_dir);
    EXPECT_EQ(idx, kInvalidPtyId);

    // Valid slave index paths.
    EXPECT_TRUE(DevPtsParsePath("/dev/pts/0", &is_dir, &idx));
    EXPECT_FALSE(is_dir);
    EXPECT_EQ(idx, 0u);

    EXPECT_TRUE(DevPtsParsePath("/dev/pts/15", &is_dir, &idx));
    EXPECT_FALSE(is_dir);
    EXPECT_EQ(idx, 15u);

    EXPECT_TRUE(DevPtsParsePath("0", &is_dir, &idx));
    EXPECT_FALSE(is_dir);
    EXPECT_EQ(idx, 0u);

    EXPECT_TRUE(DevPtsParsePath("/7", &is_dir, &idx));
    EXPECT_FALSE(is_dir);
    EXPECT_EQ(idx, 7u);

    EXPECT_TRUE(DevPtsParsePath("/dev/pts/4294967295", &is_dir, &idx));
    EXPECT_FALSE(is_dir);
    EXPECT_EQ(idx, 0xFFFFFFFFu);

    // Invalid paths: leading zeros, signs, traversal, slashes, non-digits, overflow.
    const char* const bad_paths[] = {
        "00",
        "01",
        "/01",
        "/dev/pts/00",
        "/dev/pts/01",
        "/dev/pts/012",
        "-0",
        "-1",
        "+0",
        "+1",
        "/dev/pts/-1",
        "/dev/pts/+1",
        ".",
        "..",
        "../0",
        "/dev/pts/.",
        "/dev/pts/..",
        "/dev/pts/0/..",
        "/dev/pts/0/",
        "0/",
        "//",
        "//0",
        "/dev/pts//",
        "/dev/pts//0",
        "/dev/pts/1a",
        "/dev/pts/a1",
        "/dev/pts/ 0",
        "/dev/pts/0 ",
        "/dev/ptsx",
        "/dev/ptmx",
        "/dev/pts/4294967296",
        "4294967296",
        "99999999999999999999",
    };
    for (const char* p : bad_paths)
    {
        is_dir = true;
        idx = 77u;
        EXPECT_FALSE(DevPtsParsePath(p, &is_dir, &idx));
        EXPECT_FALSE(is_dir);
        EXPECT_EQ(idx, kInvalidPtyId);
    }
    EXPECT_FALSE(DevPtsParsePath(nullptr, &is_dir, &idx));
    EXPECT_FALSE(DevPtsParsePath("/dev/pts/0", nullptr, &idx));
    EXPECT_FALSE(DevPtsParsePath("/dev/pts/0", &is_dir, nullptr));

    // Directory listing: empty -> populated -> truncated -> count-only -> after close.
    u32 list_ids[kMaxPtyPairs] = {};
    u32 count = 99u;
    EXPECT_EQ(DevPtsListDir(list_ids, kMaxPtyPairs, &count), kDevPtsOk);
    EXPECT_EQ(count, 0u);
    EXPECT_EQ(DevPtsListDir(nullptr, 1u, &count), kDevPtsErrInval);
    EXPECT_EQ(DevPtsListDir(list_ids, kMaxPtyPairs, nullptr), kDevPtsErrInval);

    DevPtsHandle m0 = kInvalidDevPtsHandle;
    DevPtsHandle m1 = kInvalidDevPtsHandle;
    DevPtsHandle m2 = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(10u, &m0), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPtmx(11u, &m1), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPtmx(12u, &m2), kDevPtsOk);

    // Count-only query.
    EXPECT_EQ(DevPtsListDir(nullptr, 0u, &count), kDevPtsOk);
    EXPECT_EQ(count, 3u);

    // Truncated capacity.
    u32 small_ids[2] = {99u, 99u};
    EXPECT_EQ(DevPtsListDir(small_ids, 2u, &count), kDevPtsOk);
    EXPECT_EQ(count, 2u);
    EXPECT_EQ(small_ids[0], 0u);
    EXPECT_EQ(small_ids[1], 1u);

    // Close middle master (pts 1) and verify ascending listing contains {0, 2}.
    EXPECT_EQ(DevPtsCloseHandle(m1), kDevPtsOk);
    EXPECT_EQ(DevPtsListDir(list_ids, kMaxPtyPairs, &count), kDevPtsOk);
    EXPECT_EQ(count, 2u);
    EXPECT_EQ(list_ids[0], 0u);
    EXPECT_EQ(list_ids[1], 2u);

    EXPECT_EQ(DevPtsCloseHandle(m0), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(m2), kDevPtsOk);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 2. /dev/ptmx Open, Default Lock (-EACCES), TIOCSPTLCK, & TIOCGPTN
// ===========================================================================
void TestPtmxLockUnlockAndTiocgptn()
{
    ResetAllSubsystems();

    EXPECT_EQ(DevPtsOpenPtmx(100u, nullptr), kDevPtsErrInval);
    EXPECT_EQ(DevPtsOpenPts(0u, 100u, nullptr), kDevPtsErrInval);

    DevPtsHandle dummy_slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(0u, 100u, &dummy_slave), kDevPtsErrNoent);
    EXPECT_EQ(DevPtsOpenPts(kMaxPtyPairs, 100u, &dummy_slave), kDevPtsErrNoent);

    DevPtsHandle master = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(200u, &master), kDevPtsOk);
    EXPECT_TRUE(master.IsValid());

    u32 pts_id = kInvalidPtyId;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    EXPECT_EQ(pts_id, 0u);
    EXPECT_TRUE(DevPtsIsLocked(pts_id));
    EXPECT_EQ(PtySlaveOpenCount(pts_id), 0u);

    // Slave open MUST fail with -EACCES until TIOCSPTLCK(0) unlocks it.
    DevPtsHandle slave1 = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 201u, &slave1), kDevPtsErrAcces);
    EXPECT_FALSE(slave1.IsValid());

    // Unlock via TIOCSPTLCK(0).
    u32 lock_bit = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &lock_bit, sizeof(lock_bit)), kDevPtsOk);
    EXPECT_FALSE(DevPtsIsLocked(pts_id));

    // Slave open now succeeds (same owner or privileged).
    EXPECT_EQ(DevPtsOpenPts(pts_id, 200u, &slave1), kDevPtsOk);
    EXPECT_TRUE(slave1.IsValid());
    EXPECT_EQ(PtySlaveOpenCount(pts_id), 1u);

    // Re-locking blocks new opens while existing slave stays open.
    lock_bit = 1u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &lock_bit, sizeof(lock_bit)), kDevPtsOk);
    EXPECT_TRUE(DevPtsIsLocked(pts_id));

    DevPtsHandle slave2 = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 202u, &slave2), kDevPtsErrAcces);

    // Unlock again and open second independent slave handle.
    lock_bit = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &lock_bit, sizeof(lock_bit)), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(pts_id, 202u, &slave2, /*privileged=*/true), kDevPtsOk);
    EXPECT_EQ(PtySlaveOpenCount(pts_id), 2u);

    DevPtsHandleInfo info{};
    EXPECT_TRUE(DevPtsGetHandleInfo(master, &info));
    EXPECT_EQ(info.kind, DevPtsHandleKind::Master);
    EXPECT_EQ(info.pty_id, pts_id);
    EXPECT_EQ(info.owner_pid, 200u);
    EXPECT_EQ(info.refcount, 1u);
    EXPECT_FALSE(info.pts_locked);
    EXPECT_FALSE(info.hangup);

    EXPECT_EQ(DevPtsCloseHandle(slave2), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(slave1), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 3. I/O, FIONREAD, TCGETS/TCSETS, TIOCSWINSZ/TIOCGWINSZ, & Ioctl Validation
// ===========================================================================
void TestIoAndIoctlBridge()
{
    ResetAllSubsystems();

    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(300u, &master), kDevPtsOk);
    u32 pts_id = kInvalidPtyId;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    u32 unlock_val = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &unlock_val, sizeof(unlock_val)), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(pts_id, 300u, &slave), kDevPtsOk);

    // Canonical master -> slave write + echo + FIONREAD on both sides.
    const u8 in_seq[] = {'h', 'e', 'x', 0x7Fu, 'l', 'o', '\r'};
    EXPECT_EQ(DevPtsWrite(master, in_seq, sizeof(in_seq)), static_cast<i64>(sizeof(in_seq)));

    u32 slave_avail = 0u;
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlFionread, &slave_avail, sizeof(slave_avail)), kDevPtsOk);
    EXPECT_EQ(slave_avail, 5u); // "helo\n"

    u32 master_avail = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlFionread, &master_avail, sizeof(master_avail)), kDevPtsOk);
    EXPECT_TRUE(master_avail > 0u);

    EXPECT_TRUE(ReadHandleStr(slave) == "helo\n");
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlFionread, &slave_avail, sizeof(slave_avail)), kDevPtsOk);
    EXPECT_EQ(slave_avail, 0u);

    const std::string echo_out = ReadHandleStr(master);
    EXPECT_TRUE(echo_out.find("\b \b") != std::string::npos);
    EXPECT_TRUE(echo_out.find("\r\n") != std::string::npos);

    // Slave -> master write with ONLCR + FIONREAD.
    EXPECT_EQ(WriteHandleStr(slave, "out\n"), 4);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlFionread, &master_avail, sizeof(master_avail)), kDevPtsOk);
    EXPECT_EQ(master_avail, 5u); // "out\r\n"
    EXPECT_TRUE(ReadHandleStr(master) == "out\r\n");

    // TCGETS / TCSETS: switch to raw mode and verify immediate non-line-buffered read.
    PtyTermios orig_t{};
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTcgets, &orig_t, sizeof(orig_t)), kDevPtsOk);
    EXPECT_TRUE((orig_t.lflag & kPtyIcanon) != 0u);

    PtyTermios raw_t = PtyMakeRawTermios();
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTcsets, &raw_t, sizeof(raw_t)), kDevPtsOk);

    PtyTermios got_t{};
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcgets, &got_t, sizeof(got_t)), kDevPtsOk);
    EXPECT_EQ(got_t.iflag, 0u);
    EXPECT_EQ(got_t.oflag, 0u);
    EXPECT_EQ(got_t.lflag, 0u);

    EXPECT_EQ(WriteHandleStr(master, "XY"), 2);
    EXPECT_TRUE(ReadHandleStr(slave) == "XY");

    // Restore cooked termios.
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcsets, &orig_t, sizeof(orig_t)), kDevPtsOk);

    // TIOCGWINSZ / TIOCSWINSZ + change-gated SIGWINCH callback.
    struct WinchRec
    {
        u32 hits;
        u16 last_rows;
        u16 last_cols;
    };
    WinchRec wrec{0u, 0u, 0u};
    auto winch_cb = [](PtyId, const PtyWinsize& ws, void* ctx)
    {
        auto* rec = static_cast<WinchRec*>(ctx);
        ++rec->hits;
        rec->last_rows = ws.rows;
        rec->last_cols = ws.cols;
    };
    EXPECT_TRUE(PtyRegisterWinchCallback(pts_id, winch_cb, &wrec));

    DevPtsWinsize ws_get{};
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTiocgwinsz, &ws_get, sizeof(ws_get)), kDevPtsOk);
    EXPECT_EQ(ws_get.ws_row, static_cast<u16>(24u));
    EXPECT_EQ(ws_get.ws_col, static_cast<u16>(80u));

    DevPtsWinsize ws_new{50u, 160u, 1280u, 800u};
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, &ws_new, sizeof(ws_new)), kDevPtsOk);
    EXPECT_EQ(wrec.hits, 1u);
    EXPECT_EQ(wrec.last_rows, static_cast<u16>(50u));
    EXPECT_EQ(wrec.last_cols, static_cast<u16>(160u));

    // Re-applying identical winsize must NOT refire SIGWINCH.
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, &ws_new, sizeof(ws_new)), kDevPtsOk);
    EXPECT_EQ(wrec.hits, 1u);

    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTiocgwinsz, &ws_get, sizeof(ws_get)), kDevPtsOk);
    EXPECT_EQ(ws_get.ws_row, static_cast<u16>(50u));
    EXPECT_EQ(ws_get.ws_col, static_cast<u16>(160u));
    EXPECT_EQ(ws_get.ws_xpixel, static_cast<u16>(1280u));
    EXPECT_EQ(ws_get.ws_ypixel, static_cast<u16>(800u));

    // Zero rows or cols must be rejected with -EINVAL.
    DevPtsWinsize ws_bad_row{0u, 80u, 0u, 0u};
    DevPtsWinsize ws_bad_col{24u, 0u, 0u, 0u};
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, &ws_bad_row, sizeof(ws_bad_row)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, &ws_bad_col, sizeof(ws_bad_col)), kDevPtsErrInval);

    // Ioctl validation matrix: wrong handle kind, null/undersized arg, unknown request.
    u32 u32_arg = 0u;
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTiocgptn, &u32_arg, sizeof(u32_arg)), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsIoctl(slave, kIoctlTiocsptlck, &u32_arg, sizeof(u32_arg)), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsIoctl(master, 0xDEADBEEFu, &u32_arg, sizeof(u32_arg)), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsIoctl(slave, 0x12345678u, nullptr, 0u), kDevPtsErrNotty);

    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, nullptr, sizeof(u32)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &u32_arg, sizeof(u32) - 1u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, nullptr, sizeof(u32)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &u32_arg, 2u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgwinsz, nullptr, sizeof(DevPtsWinsize)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgwinsz, &ws_get, sizeof(DevPtsWinsize) - 1u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, nullptr, sizeof(DevPtsWinsize)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocswinsz, &ws_new, sizeof(DevPtsWinsize) - 1u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcgets, nullptr, sizeof(PtyTermios)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcgets, &got_t, sizeof(PtyTermios) - 1u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcsets, nullptr, sizeof(PtyTermios)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTcsets, &orig_t, sizeof(PtyTermios) - 1u), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlFionread, nullptr, sizeof(u32)), kDevPtsErrInval);
    EXPECT_EQ(DevPtsIoctl(master, kIoctlFionread, &u32_arg, 3u), kDevPtsErrInval);

    EXPECT_EQ(DevPtsCloseHandle(slave), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
}

// ===========================================================================
// 4. Dup/Close EOF, Master Hangup, Stale-Generation ABA, & Pool Bounds
// ===========================================================================
void TestDupEofHangupAbaAndBounds()
{
    ResetAllSubsystems();

    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(400u, &master), kDevPtsOk);
    u32 pts_id = kInvalidPtyId;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    u32 unlock_val = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &unlock_val, sizeof(unlock_val)), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(pts_id, 400u, &slave), kDevPtsOk);

    // Dup slave handle: refcount 1 -> 2.
    DevPtsHandle slave_dup = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsDupHandle(slave, &slave_dup), kDevPtsOk);
    EXPECT_EQ(slave_dup, slave);

    DevPtsHandleInfo info{};
    EXPECT_TRUE(DevPtsGetHandleInfo(slave, &info));
    EXPECT_EQ(info.refcount, 2u);

    // First close drops refcount 2 -> 1; slave remains open (master reads EAGAIN, not EOF).
    EXPECT_EQ(DevPtsCloseHandle(slave), kDevPtsOk);
    EXPECT_TRUE(DevPtsGetHandleInfo(slave_dup, &info));
    EXPECT_EQ(info.refcount, 1u);
    i64 rc = 0;
    (void)ReadHandleStr(master, &rc);
    EXPECT_EQ(rc, kDevPtsErrAgain);

    // Write tail bytes, then drop final slave ref -> master drains bytes then sees EOF (0).
    EXPECT_EQ(WriteHandleStr(slave_dup, "TAIL"), 4);
    const DevPtsHandle stale_slave = slave_dup;
    EXPECT_EQ(DevPtsCloseHandle(slave_dup), kDevPtsOk);

    EXPECT_TRUE(ReadHandleStr(master, &rc) == "TAIL");
    EXPECT_EQ(rc, 4);
    EXPECT_TRUE(ReadHandleStr(master, &rc).empty());
    EXPECT_EQ(rc, 0); // EOF
    EXPECT_EQ(WriteHandleStr(master, "x"), kDevPtsErrIo);

    // Stale-generation ABA test: reopen slave so the exact same handle slot is
    // reused with generation + 1; stale handle MUST still fail with -EBADF.
    DevPtsHandle fresh_slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 400u, &fresh_slave), kDevPtsOk);
    EXPECT_EQ(fresh_slave.slot, stale_slave.slot);
    EXPECT_NE(fresh_slave.generation, stale_slave.generation);

    u8 tmp_buf[8] = {};
    u32 fion = 0u;
    EXPECT_EQ(DevPtsRead(stale_slave, tmp_buf, sizeof(tmp_buf)), kDevPtsErrBadf);
    EXPECT_EQ(DevPtsWrite(stale_slave, tmp_buf, 1u), kDevPtsErrBadf);
    EXPECT_EQ(DevPtsIoctl(stale_slave, kIoctlFionread, &fion, sizeof(fion)), kDevPtsErrBadf);
    EXPECT_EQ(DevPtsDupHandle(stale_slave), kDevPtsErrBadf);
    EXPECT_EQ(DevPtsCloseHandle(stale_slave), kDevPtsErrBadf);
    EXPECT_FALSE(DevPtsGetHandleInfo(stale_slave, &info));

    // Fresh handle in the reused slot works normally.
    EXPECT_EQ(WriteHandleStr(fresh_slave, "OK"), 2);
    EXPECT_TRUE(ReadHandleStr(master) == "OK");

    // Master close hangup: fires SIGHUP, rejects new slave opens with -EIO,
    // omits pair from /dev/pts listing, slave write returns -EIO, slave read
    // drains remaining data then returns 0 (EOF).
    u32 sighup_hits = 0u;
    auto sig_cb = [](PtyId, PtySignalEvent ev, void* ctx)
    {
        if (ev == PtySignalEvent::SigHup)
        {
            ++(*static_cast<u32*>(ctx));
        }
    };
    EXPECT_TRUE(PtyRegisterSignalCallback(pts_id, sig_cb, &sighup_hits));

    // Buffer one canonical line for slave to drain after master hangs up.
    EXPECT_EQ(WriteHandleStr(master, "bye\r"), 4);

    // Dup master once to verify hangup only fires on final master ref drop.
    EXPECT_EQ(DevPtsDupHandle(master), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
    EXPECT_EQ(sighup_hits, 0u);
    EXPECT_FALSE(PtyIsHangup(pts_id));

    const DevPtsHandle stale_master = master;
    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
    EXPECT_EQ(sighup_hits, 1u);
    EXPECT_TRUE(PtyIsHangup(pts_id));
    EXPECT_EQ(DevPtsCloseHandle(stale_master), kDevPtsErrBadf);

    // Hungup pair is unlisted and rejects new slave opens with -EIO.
    u32 dir_count = 99u;
    EXPECT_EQ(DevPtsListDir(nullptr, 0u, &dir_count), kDevPtsOk);
    EXPECT_EQ(dir_count, 0u);

    DevPtsHandle denied_slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(pts_id, 400u, &denied_slave), kDevPtsErrIo);

    // Slave drains buffered line, then sees EOF (0); slave write returns -EIO.
    EXPECT_TRUE(ReadHandleStr(fresh_slave, &rc) == "bye\n");
    EXPECT_EQ(rc, 4);
    EXPECT_TRUE(ReadHandleStr(fresh_slave, &rc).empty());
    EXPECT_EQ(rc, 0);
    EXPECT_EQ(WriteHandleStr(fresh_slave, "nope"), kDevPtsErrIo);

    // Closing the final slave releases the PTY pair completely -> now -ENOENT.
    EXPECT_EQ(DevPtsCloseHandle(fresh_slave), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(pts_id, 404u, &denied_slave), kDevPtsErrNoent);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);

    // Pool saturation: kMaxPtyPairs (16) masters succeed, 17th returns -ENOSPC.
    DevPtsHandle masters[kMaxPtyPairs] = {};
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        EXPECT_EQ(DevPtsOpenPtmx(500u + i, &masters[i]), kDevPtsOk);
    }
    DevPtsHandle extra_master = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(599u, &extra_master), kDevPtsErrNospc);

    // Handle table saturation: fill remaining (kMaxDevPtsHandles - kMaxPtyPairs)
    // slots with slave opens on pts 0, then verify next open returns -ENFILE.
    u32 zero = 0u;
    EXPECT_EQ(DevPtsIoctl(masters[0], kIoctlTiocsptlck, &zero, sizeof(zero)), kDevPtsOk);
    constexpr u32 kRemainingHandles = kMaxDevPtsHandles - kMaxPtyPairs;
    DevPtsHandle slaves[kRemainingHandles] = {};
    for (u32 i = 0u; i < kRemainingHandles; ++i)
    {
        EXPECT_EQ(DevPtsOpenPts(0u, 600u + i, &slaves[i], /*privileged=*/true), kDevPtsOk);
    }
    EXPECT_EQ(DevPtsActiveHandleCount(), kMaxDevPtsHandles);

    DevPtsHandle overflow_slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(0u, 700u, &overflow_slave, /*privileged=*/true), kDevPtsErrNfile);

    for (u32 i = 0u; i < kRemainingHandles; ++i)
    {
        EXPECT_EQ(DevPtsCloseHandle(slaves[i]), kDevPtsOk);
    }
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        EXPECT_EQ(DevPtsCloseHandle(masters[i]), kDevPtsOk);
    }
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 5. Windowed-Terminal ConsoleMux Connector
// ===========================================================================
void TestConsoleMuxTerminalConnector()
{
    ResetAllSubsystems();

    DevPtsHandle master = kInvalidDevPtsHandle;
    DevPtsHandle slave = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPtmx(800u, &master), kDevPtsOk);
    u32 pts_id = kInvalidPtyId;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    u32 unlock_val = 0u;
    EXPECT_EQ(DevPtsIoctl(master, kIoctlTiocsptlck, &unlock_val, sizeof(unlock_val)), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(pts_id, 800u, &slave), kDevPtsOk);

    // Invalid / wrong-kind calls before attaching.
    video::ConsoleSessionId sid = video::kConsoleSessionInvalid;
    EXPECT_EQ(DevPtsCreateTerminalSession(master, "bad", nullptr), kDevPtsErrInval);
    EXPECT_EQ(DevPtsCreateTerminalSession(slave, "bad", &sid), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsCreateTerminalSession(kInvalidDevPtsHandle, "bad", &sid), kDevPtsErrBadf);
    EXPECT_EQ(DevPtsPumpSessionOutput(master), kDevPtsErrInval);
    EXPECT_EQ(DevPtsPumpSessionOutput(slave), kDevPtsErrNotty);
    EXPECT_EQ(DevPtsDestroyTerminalSession(master), kDevPtsErrNoent);
    EXPECT_EQ(DevPtsDestroyTerminalSession(slave), kDevPtsErrNotty);

    // Attach ConsoleMux terminal session.
    EXPECT_EQ(DevPtsCreateTerminalSession(master, "term-pts0", &sid), kDevPtsOk);
    EXPECT_NE(sid, video::kConsoleSessionInvalid);
    EXPECT_TRUE(video::ConsoleMuxIsSessionOpen(sid));
    EXPECT_EQ(PtyGetConsoleMuxSession(pts_id), sid);

    // Double attach must return -EBUSY without leaking a second session.
    const u32 sessions_before = video::ConsoleMuxSessionCount();
    video::ConsoleSessionId sid2 = video::kConsoleSessionInvalid;
    EXPECT_EQ(DevPtsCreateTerminalSession(master, "dup", &sid2), kDevPtsErrBusy);
    EXPECT_EQ(video::ConsoleMuxSessionCount(), sessions_before);

    // Register a sink to observe pumped output synchronously.
    std::string sink_capture;
    auto sink_fn = [](video::ConsoleSessionId, const char* data, u32 len, void* ctx)
    { static_cast<std::string*>(ctx)->append(data, static_cast<std::size_t>(len)); };
    EXPECT_TRUE(video::ConsoleMuxRegisterSink(sid, sink_fn, &sink_capture));

    // Slave writes multi-line text -> pump into ConsoleMux.
    EXPECT_EQ(WriteHandleStr(slave, "hello\nterm\n"), 11);
    EXPECT_EQ(DevPtsPumpSessionOutput(master), 13); // "hello\r\nterm\r\n"
    EXPECT_EQ(DevPtsPumpSessionOutput(master), 0);  // Already drained

    char hist[64] = {};
    const u32 hist_len = video::ConsoleMuxReadHistory(sid, hist, sizeof(hist));
    EXPECT_EQ(hist_len, 13u);
    EXPECT_STREQ(hist, "hello\r\nterm\r\n");
    EXPECT_TRUE(sink_capture == "hello\r\nterm\r\n");

    // Explicit destroy unbinds and closes the ConsoleMux session.
    EXPECT_EQ(DevPtsDestroyTerminalSession(master), kDevPtsOk);
    EXPECT_FALSE(video::ConsoleMuxIsSessionOpen(sid));
    EXPECT_EQ(PtyGetConsoleMuxSession(pts_id), video::kConsoleSessionInvalid);
    EXPECT_EQ(DevPtsDestroyTerminalSession(master), kDevPtsErrNoent);

    // Re-create session and verify closing master auto-destroys the owned session.
    video::ConsoleSessionId auto_sid = video::kConsoleSessionInvalid;
    EXPECT_EQ(DevPtsCreateTerminalSession(master, "auto-close", &auto_sid), kDevPtsOk);
    EXPECT_TRUE(video::ConsoleMuxIsSessionOpen(auto_sid));

    EXPECT_EQ(DevPtsCloseHandle(master), kDevPtsOk);
    EXPECT_FALSE(video::ConsoleMuxIsSessionOpen(auto_sid));
    EXPECT_EQ(DevPtsCloseHandle(slave), kDevPtsOk);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 6. Boot Self-Test `DevPtsSelfTest()` Verification
// ===========================================================================
void TestDevPtsSelfTest()
{
    ResetAllSubsystems();
    g_crypto_serial.clear();

    const u32 handles_before = DevPtsActiveHandleCount();
    const u32 ptys_before = PtyActiveCount();
    const u32 mux_before = video::ConsoleMuxSessionCount();

    DevPtsSelfTest();

    EXPECT_EQ(DevPtsActiveHandleCount(), handles_before);
    EXPECT_EQ(PtyActiveCount(), ptys_before);
    EXPECT_EQ(video::ConsoleMuxSessionCount(), mux_before);
    EXPECT_TRUE(g_crypto_serial.find("[devpts-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestPathParsingAndDirListing();
    TestPtmxLockUnlockAndTiocgptn();
    TestIoAndIoctlBridge();
    TestDupEofHangupAbaAndBounds();
    TestConsoleMuxTerminalConnector();
    TestDevPtsSelfTest();
    return duetos_host_test::finish_main("devpts_wave21");
}
