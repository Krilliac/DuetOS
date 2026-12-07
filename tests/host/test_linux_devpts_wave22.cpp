// tests/host/test_linux_devpts_wave22.cpp
//
// Wave 22 host regression test suite covering the Linux `/dev/ptmx` &
// `/dev/pts/<N>` VFS/FD/Ioctl bridge (`kernel/subsystems/linux/devpts_linux.{h,cpp}`):
//   1. Strict canonical path matching & classification (`/dev/ptmx`, `/dev/pts`,
//      `/dev/pts/`, `/dev/pts/<N>` vs non-devpts and malformed paths).
//   2. Linux x86_64 36-byte `struct termios` & 8-byte `struct winsize` ABI
//      layout and bidirectional translation (cooked, raw, OPOST+ONLCR gating).
//   3. `LinuxFd` field encode/decode round-trip and `O_DIRECTORY`/`O_WRONLY`
//      open-flag enforcement.
//   4. Master/slave open, default lock (`-EACCES`), `TIOCSPTLCK`, `TIOCGPTN`
//      (including sign-extended 64-bit ioctl codes), canonical/raw I/O,
//      `FIONREAD`, `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF`, `TIOCGWINSZ`/`TIOCSWINSZ`.
//   5. Linux 144-byte `stat` / `fstat` (mode, nlink, major/minor `st_rdev`) and
//      `getdents64` pagination (`.`, `..`, active `/dev/pts/<N>`, alignment, EOF).
//   6. `LinuxDevPtsOnFdDupRaw` / `LinuxDevPtsOnFdCloseRaw` refcounting, EOF,
//      master hangup, and stale-generation ABA rejection.
//   7. `DevPtsLinuxSelfTest()` PASS line in `g_crypto_serial` with zero leaks.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/tty/devpts.h"
#include "drivers/video/console_mux.h"
#include "subsystems/linux/devpts_linux.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::drivers::tty;
using namespace duetos::subsystems::linux;
namespace video = duetos::drivers::video;

constexpr u64 kTestORdonly = 0x0ull;
constexpr u64 kTestOWronly = 0x1ull;
constexpr u64 kTestORdwr = 0x2ull;
constexpr u64 kTestOAccmode = 0x3ull;
constexpr u64 kTestOCreat = 0x40ull;
constexpr u64 kTestOExcl = 0x80ull;
constexpr u64 kTestODirectory = 0x10000ull;

constexpr i64 kTestErrFault = -14;
constexpr i64 kTestErrExist = -17;
constexpr i64 kTestErrNotdir = -20;
constexpr i64 kTestErrIsdir = -21;

void ResetAllSubsystems()
{
    DevPtsResetAll();
    PtyResetAll();
    video::ConsoleMuxReset();
}

u64 ReadLe64(const u8* buf, usize off)
{
    u64 v = 0ull;
    for (usize i = 0u; i < 8u; ++i)
    {
        v |= static_cast<u64>(buf[off + i]) << (i * 8u);
    }
    return v;
}

u32 ReadLe32(const u8* buf, usize off)
{
    u32 v = 0u;
    for (usize i = 0u; i < 4u; ++i)
    {
        v |= static_cast<u32>(buf[off + i]) << (i * 8u);
    }
    return v;
}

u16 ReadLe16(const u8* buf, usize off)
{
    return static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
}

struct ParsedDirent
{
    u64 d_ino;
    i64 d_off;
    u16 d_reclen;
    u8 d_type;
    std::string name;
};

std::vector<ParsedDirent> ParseDirents(const u8* buf, usize len)
{
    std::vector<ParsedDirent> out;
    usize off = 0u;
    while (off < len)
    {
        EXPECT_TRUE(off + 19u <= len);
        const u64 ino = ReadLe64(buf, off + 0u);
        const i64 d_off = static_cast<i64>(ReadLe64(buf, off + 8u));
        const u16 reclen = ReadLe16(buf, off + 16u);
        const u8 dtype = buf[off + 18u];
        EXPECT_TRUE(reclen >= 24u);
        EXPECT_EQ(reclen % 8u, 0u);
        EXPECT_TRUE(off + reclen <= len);
        const char* name_ptr = reinterpret_cast<const char*>(buf + off + 19u);
        out.push_back(ParsedDirent{ino, d_off, reclen, dtype, std::string(name_ptr)});
        off += reclen;
    }
    return out;
}

// ===========================================================================
// 1. Canonical Path Matching & Classification
// ===========================================================================
void TestPathClassificationAndGuards()
{
    ResetAllSubsystems();

    u32 idx = 99u;
    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/ptmx"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/ptmx", &idx), LinuxDevPtsPathKind::Ptmx);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/pts"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/pts", &idx), LinuxDevPtsPathKind::PtsDir);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/pts/"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/pts/", &idx), LinuxDevPtsPathKind::PtsDir);
    EXPECT_EQ(idx, kInvalidPtyId);

    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/pts/0"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/pts/0", &idx), LinuxDevPtsPathKind::PtsSlave);
    EXPECT_EQ(idx, 0u);

    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/pts/15"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/pts/15", &idx), LinuxDevPtsPathKind::PtsSlave);
    EXPECT_EQ(idx, 15u);

    EXPECT_TRUE(LinuxDevPtsIsPath("/dev/pts/4294967295"));
    EXPECT_EQ(LinuxDevPtsClassifyPath("/dev/pts/4294967295", &idx), LinuxDevPtsPathKind::PtsSlave);
    EXPECT_EQ(idx, 0xFFFFFFFFu);

    // Must NOT match mount-relative strings, unrelated /dev nodes, or malformed indices.
    const char* const non_devpts[] = {
        nullptr,       "",
        "/",           "/0",
        "0",           "15",
        "/dev",        "/dev/tty",
        "/dev/null",   "/dev/ptmx/",
        "/dev/ptmx/0", "/dev/ptsx",
        "/dev/pts/00", "/dev/pts/01",
        "/dev/pts/-1", "/dev/pts/+1",
        "/dev/pts/.",  "/dev/pts/..",
        "/dev/pts/0/", "/dev/pts//0",
        "/dev/pts/1a", "/dev/pts/4294967296",
        "/tmp/pts/0",
    };
    for (const char* p : non_devpts)
    {
        idx = 77u;
        EXPECT_FALSE(LinuxDevPtsIsPath(p));
        EXPECT_EQ(LinuxDevPtsClassifyPath(p, &idx), LinuxDevPtsPathKind::None);
        EXPECT_EQ(idx, kInvalidPtyId);
    }
}

// ===========================================================================
// 2. Linux x86_64 36-Byte Termios ABI Translation
// ===========================================================================
void TestTermiosAbiTranslation()
{
    static_assert(sizeof(LinuxTermiosAbi) == 36u);
    static_assert(sizeof(LinuxWinsizeAbi) == 8u);

    // Default cooked PtyTermios -> LinuxTermiosAbi.
    const PtyTermios cooked{};
    LinuxTermiosAbi lt{};
    LinuxDevPtsTermiosFromPty(cooked, &lt);

    EXPECT_EQ(lt.c_iflag, kLinuxIcrnl);
    EXPECT_EQ(lt.c_oflag, kLinuxOpost | kLinuxOnlcr);
    EXPECT_EQ(lt.c_cflag, kLinuxDefaultCflag);
    EXPECT_EQ(lt.c_lflag, kLinuxIsig | kLinuxIcanon | kLinuxEcho | kLinuxEchoe);
    EXPECT_EQ(lt.c_line, 0u);
    EXPECT_EQ(lt.c_cc[kLinuxCcVintr], kPtyCtrlIntr);
    EXPECT_EQ(lt.c_cc[kLinuxCcVquit], kPtyCtrlQuit);
    EXPECT_EQ(lt.c_cc[kLinuxCcVerase], kPtyCtrlErase);
    EXPECT_EQ(lt.c_cc[kLinuxCcVkill], kPtyCtrlKill);
    EXPECT_EQ(lt.c_cc[kLinuxCcVeof], kPtyCtrlEof);
    EXPECT_EQ(lt.c_cc[kLinuxCcVsusp], kPtyCtrlSusp);
    EXPECT_EQ(lt.c_cc[kLinuxCcVmin], 1u);
    EXPECT_EQ(lt.c_cc[kLinuxCcVtime], 0u);

    // Round-trip back to PtyTermios.
    PtyTermios back{};
    LinuxDevPtsTermiosToPty(lt, &back);
    EXPECT_EQ(back.iflag, cooked.iflag);
    EXPECT_EQ(back.oflag, cooked.oflag);
    EXPECT_EQ(back.lflag, cooked.lflag);
    EXPECT_EQ(back.vintr, cooked.vintr);
    EXPECT_EQ(back.vquit, cooked.vquit);
    EXPECT_EQ(back.verase, cooked.verase);
    EXPECT_EQ(back.vkill, cooked.vkill);
    EXPECT_EQ(back.veof, cooked.veof);
    EXPECT_EQ(back.vsusp, cooked.vsusp);

    // OPOST gating: ONLCR without OPOST disables ONLCR (POSIX cfmakeraw contract).
    LinuxTermiosAbi no_opost = lt;
    no_opost.c_oflag = kLinuxOnlcr; // OPOST cleared
    PtyTermios no_opost_pty{};
    LinuxDevPtsTermiosToPty(no_opost, &no_opost_pty);
    EXPECT_EQ(no_opost_pty.oflag, 0u);

    // Custom input/local flags + custom control characters.
    LinuxTermiosAbi custom{};
    custom.c_iflag = kLinuxIgncr | kLinuxInlcr;
    custom.c_oflag = kLinuxOpost | kLinuxOnlcr;
    custom.c_lflag = kLinuxIcanon | kLinuxEchok;
    custom.c_cc[kLinuxCcVintr] = 0x07u;
    custom.c_cc[kLinuxCcVerase] = 0x08u;
    custom.c_cc[kLinuxCcVsusp] = 0x19u;

    PtyTermios custom_pty{};
    LinuxDevPtsTermiosToPty(custom, &custom_pty);
    EXPECT_EQ(custom_pty.iflag, kPtyIgncr | kPtyInlcr);
    EXPECT_EQ(custom_pty.oflag, kPtyOnlcr);
    EXPECT_EQ(custom_pty.lflag, kPtyIcanon | kPtyEchok);
    EXPECT_EQ(custom_pty.vintr, 0x07u);
    EXPECT_EQ(custom_pty.verase, 0x08u);
    EXPECT_EQ(custom_pty.vsusp, 0x19u);

    // Raw mode round-trip.
    const PtyTermios raw = PtyMakeRawTermios();
    LinuxTermiosAbi raw_lt{};
    LinuxDevPtsTermiosFromPty(raw, &raw_lt);
    EXPECT_EQ(raw_lt.c_iflag, 0u);
    EXPECT_EQ(raw_lt.c_oflag, 0u);
    EXPECT_EQ(raw_lt.c_lflag, 0u);
}

// ===========================================================================
// 3. FD Encoding / Decoding & Open-Flag Enforcement
// ===========================================================================
void TestFdEncodeDecodeAndOpenFlags()
{
    ResetAllSubsystems();

    // Non-devpts or invalid state/subkind rejected.
    EXPECT_FALSE(LinuxDevPtsIsFdRaw(1u, kLinuxFdBackingDevPts, kDevPtsSubkindMaster));
    EXPECT_FALSE(LinuxDevPtsIsFdRaw(2u, 4u, kDevPtsSubkindMaster));
    EXPECT_FALSE(LinuxDevPtsIsFdRaw(2u, kLinuxFdBackingDevPts, 0u));
    EXPECT_FALSE(LinuxDevPtsIsFdRaw(2u, kLinuxFdBackingDevPts, 4u));
    EXPECT_TRUE(LinuxDevPtsIsFdRaw(2u, kLinuxFdBackingDevPts, kDevPtsSubkindMaster));
    EXPECT_TRUE(LinuxDevPtsIsFdRaw(2u, kLinuxFdBackingDevPts, kDevPtsSubkindSlave));
    EXPECT_TRUE(LinuxDevPtsIsFdRaw(2u, kLinuxFdBackingDevPts, kDevPtsSubkindDir));

    u8 st = 0u;
    u8 backing = 0u;
    u8 sk = 0u;
    u32 fc = 0u;
    u32 vol = 0u;
    const DevPtsHandle sample_h{7u, 42u};
    LinuxDevPtsEncodeHandleRaw(kDevPtsSubkindMaster, sample_h, &st, &backing, &sk, &fc, &vol);
    EXPECT_EQ(st, 2u);
    EXPECT_EQ(backing, kLinuxFdBackingDevPts);
    EXPECT_EQ(sk, kDevPtsSubkindMaster);
    EXPECT_EQ(fc, 7u);
    EXPECT_EQ(vol, 42u);
    EXPECT_EQ(LinuxDevPtsDecodeHandleRaw(st, backing, sk, fc, vol), sample_h);

    LinuxDevPtsEncodeHandleRaw(kDevPtsSubkindDir, sample_h, &st, &backing, &sk, &fc, &vol);
    EXPECT_EQ(fc, 0u);
    EXPECT_EQ(vol, 0u);
    EXPECT_EQ(LinuxDevPtsDecodeHandleRaw(st, backing, sk, fc, vol), kInvalidDevPtsHandle);

    // Open-flag checks.
    u8 out_sk = 0u;
    DevPtsHandle out_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts", kTestORdonly, &out_sk, &out_h), kDevPtsOk);
    EXPECT_EQ(out_sk, kDevPtsSubkindDir);
    EXPECT_FALSE(out_h.IsValid());

    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts/", kTestORdonly | kTestODirectory, &out_sk, &out_h), kDevPtsOk);
    EXPECT_EQ(out_sk, kDevPtsSubkindDir);

    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts", kTestOWronly, &out_sk, &out_h), kTestErrIsdir);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts", kTestORdwr, &out_sk, &out_h), kTestErrIsdir);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/ptmx", kTestODirectory, &out_sk, &out_h), kTestErrNotdir);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts/0", kTestODirectory, &out_sk, &out_h), kTestErrNotdir);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts/0", kTestORdwr, &out_sk, &out_h), kDevPtsErrNoent);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/tty", kTestORdwr, &out_sk, &out_h), kDevPtsErrNoent);
    // O_ACCMODE == 3 rejected with -EINVAL; O_CREAT | O_EXCL rejected with -EEXIST.
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/ptmx", kTestOAccmode, &out_sk, &out_h), kDevPtsErrInval);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts", kTestOAccmode, &out_sk, &out_h), kDevPtsErrInval);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts/0", kTestOAccmode, &out_sk, &out_h), kDevPtsErrInval);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/ptmx", kTestORdwr | kTestOCreat | kTestOExcl, &out_sk, &out_h),
              kTestErrExist);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts", kTestORdonly | kTestOCreat | kTestOExcl, &out_sk, &out_h),
              kTestErrExist);
    EXPECT_EQ(LinuxDevPtsOpenRaw(10u, "/dev/pts/0", kTestORdwr | kTestOCreat | kTestOExcl, &out_sk, &out_h),
              kTestErrExist);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
}

// ===========================================================================
// 4. Master/Slave Unlock, I/O, & Linux Ioctl Bridge
// ===========================================================================
void TestMasterSlaveUnlockIoAndIoctlBridge()
{
    ResetAllSubsystems();

    u8 m_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(100u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h), kDevPtsOk);
    EXPECT_EQ(m_sk, kDevPtsSubkindMaster);
    EXPECT_TRUE(m_h.IsValid());

    // Query TIOCGPTN including sign-extended 64-bit request encoding.
    u32 pts_id = kInvalidPtyId;
    const u64 sign_ext_tiocgptn = 0xFFFFFFFF00000000ull | static_cast<u64>(kLinuxIoctlTiocgptn);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, sign_ext_tiocgptn, &pts_id, sizeof(pts_id)), kDevPtsOk);
    EXPECT_EQ(pts_id, 0u);

    // Slave starts locked -> -EACCES.
    u8 s_sk = 0u;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(100u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsErrAcces);
    EXPECT_FALSE(s_h.IsValid());

    // Unlock via TIOCSPTLCK(0) and open slave as owning PID.
    u32 lock_val = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &lock_val, sizeof(lock_val)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(100u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsOk);
    EXPECT_EQ(s_sk, kDevPtsSubkindSlave);
    EXPECT_TRUE(s_h.IsValid());

    // Re-lock blocks new opens while existing slave stays live.
    lock_val = 1u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &lock_val, sizeof(lock_val)), kDevPtsOk);
    u8 s2_sk = 0u;
    DevPtsHandle s2_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(100u, "/dev/pts/0", kTestORdwr, &s2_sk, &s2_h), kDevPtsErrAcces);

    // Master -> slave canonical write + backspace + CR, then FIONREAD + read.
    const u8 in_seq[] = {'a', 'b', 'x', 0x7Fu, 'c', '\r'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, in_seq, sizeof(in_seq)), static_cast<i64>(sizeof(in_seq)));

    u32 slave_avail = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlFionread, &slave_avail, sizeof(slave_avail)), kDevPtsOk);
    EXPECT_EQ(slave_avail, 4u); // "abc\n"

    u8 rx[64] = {};
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, rx, sizeof(rx)), 4);
    EXPECT_EQ(std::memcmp(rx, "abc\n", 4u), 0);

    // Drain echo from master.
    EXPECT_TRUE(LinuxDevPtsReadRaw(m_sk, m_h, rx, sizeof(rx)) > 0);

    // Slave -> master write with ONLCR.
    const u8 out_seq[] = {'h', 'i', '\n'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, s_h, out_seq, sizeof(out_seq)), 3);
    u32 master_avail = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlFionread, &master_avail, sizeof(master_avail)), kDevPtsOk);
    EXPECT_EQ(master_avail, 4u); // "hi\r\n"
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, rx, sizeof(rx)), 4);
    EXPECT_EQ(std::memcmp(rx, "hi\r\n", 4u), 0);

    // TCGETS / TCSETS / TCSETSW / TCSETSF: toggle raw mode and verify immediate read.
    LinuxTermiosAbi orig_t{};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTcgets, &orig_t, sizeof(orig_t)), kDevPtsOk);
    EXPECT_TRUE((orig_t.c_lflag & kLinuxIcanon) != 0u);

    LinuxTermiosAbi raw_t{};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTcsetsw, &raw_t, sizeof(raw_t)), kDevPtsOk);

    LinuxTermiosAbi check_t{};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTcgets, &check_t, sizeof(check_t)), kDevPtsOk);
    EXPECT_EQ(check_t.c_lflag, 0u);
    EXPECT_EQ(check_t.c_oflag, 0u);

    const u8 raw_in[] = {'Z', 'Q'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, raw_in, sizeof(raw_in)), 2);
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, s_h, rx, sizeof(rx)), 2);
    EXPECT_EQ(std::memcmp(rx, "ZQ", 2u), 0);

    // Restore cooked via TCSETSF.
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTcsetsf, &orig_t, sizeof(orig_t)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTcgets, &check_t, sizeof(check_t)), kDevPtsOk);
    EXPECT_TRUE((check_t.c_lflag & kLinuxIcanon) != 0u);

    // TIOCGWINSZ / TIOCSWINSZ + SIGWINCH callback.
    u32 winch_hits = 0u;
    auto winch_cb = [](PtyId, const PtyWinsize&, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    EXPECT_TRUE(PtyRegisterWinchCallback(pts_id, winch_cb, &winch_hits));

    LinuxWinsizeAbi ws_set{48u, 132u, 1024u, 768u};
    LinuxWinsizeAbi ws_get{};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocswinsz, &ws_set, sizeof(ws_set)), kDevPtsOk);
    EXPECT_EQ(winch_hits, 1u);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTiocgwinsz, &ws_get, sizeof(ws_get)), kDevPtsOk);
    EXPECT_EQ(ws_get.ws_row, static_cast<u16>(48u));
    EXPECT_EQ(ws_get.ws_col, static_cast<u16>(132u));
    EXPECT_EQ(ws_get.ws_xpixel, static_cast<u16>(1024u));
    EXPECT_EQ(ws_get.ws_ypixel, static_cast<u16>(768u));

    LinuxWinsizeAbi ws_zero{0u, 80u, 0u, 0u};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocswinsz, &ws_zero, sizeof(ws_zero)), kDevPtsErrInval);
    (void)PtyRegisterWinchCallback(pts_id, nullptr, nullptr);

    // Error matrix: wrong-kind, dir, bad 64-bit cmd, null/short buffers.
    u32 tmp_u32 = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTiocgptn, &tmp_u32, sizeof(tmp_u32)), kDevPtsErrNotty);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTiocsptlck, &tmp_u32, sizeof(tmp_u32)), kDevPtsErrNotty);
    EXPECT_EQ(
        LinuxDevPtsIoctlRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle, kLinuxIoctlTcgets, &check_t, sizeof(check_t)),
        kDevPtsErrNotty);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, 0x123400005401ull, &check_t, sizeof(check_t)), kDevPtsErrNotty);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTcgets, &check_t, sizeof(check_t) - 1u), kDevPtsErrInval);
    EXPECT_EQ(LinuxDevPtsReadRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle, rx, sizeof(rx)), kTestErrIsdir);
    EXPECT_EQ(LinuxDevPtsWriteRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle, out_seq, sizeof(out_seq)), kTestErrIsdir);
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, nullptr, 8u), kTestErrFault);
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, nullptr, 8u), kTestErrFault);

    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 5. Stat, Fstat, & Getdents64
// ===========================================================================
void TestStatFstatAndGetdents64()
{
    ResetAllSubsystems();

    u8 sb[144] = {};
    // /dev/ptmx stat: S_IFCHR | 0666, rdev = makedev(5, 2).
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/ptmx", sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x21B6u);
    EXPECT_EQ(ReadLe64(sb, 40u), (5ull << 8u) | 2ull);

    // /dev/pts stat: S_IFDIR | 0755, nlink = 2.
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts", sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x41EDu);
    EXPECT_EQ(ReadLe64(sb, 16u), 2ull);

    // Inactive slave -> -ENOENT.
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/0", sb), kDevPtsErrNoent);
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/99", sb), kDevPtsErrNoent);

    // Open 3 masters, close middle one (active: 0, 2).
    u8 m0_sk = 0u;
    u8 m1_sk = 0u;
    u8 m2_sk = 0u;
    DevPtsHandle m0 = kInvalidDevPtsHandle;
    DevPtsHandle m1 = kInvalidDevPtsHandle;
    DevPtsHandle m2 = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(200u, "/dev/ptmx", kTestORdwr, &m0_sk, &m0), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(201u, "/dev/ptmx", kTestORdwr, &m1_sk, &m1), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(202u, "/dev/ptmx", kTestORdwr, &m2_sk, &m2), kDevPtsOk);
    LinuxDevPtsOnFdCloseRaw(m1_sk, m1);

    // Stat active slaves 0 and 2, verify closed slave 1 -> -ENOENT.
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/0", sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x2190u);
    EXPECT_EQ(ReadLe64(sb, 40u), (136ull << 8u) | 0ull);
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/1", sb), kDevPtsErrNoent);
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/2", sb), kDevPtsOk);
    EXPECT_EQ(ReadLe64(sb, 40u), (136ull << 8u) | 2ull);

    // Fstat on dir, master, and unlocked slave.
    EXPECT_EQ(LinuxDevPtsFstatRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle, sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x41EDu);

    EXPECT_EQ(LinuxDevPtsFstatRaw(m0_sk, m0, sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x21B6u);
    EXPECT_EQ(ReadLe64(sb, 40u), (5ull << 8u) | 2ull);

    u32 unlock = 0u;
    u8 s2_sk = 0u;
    DevPtsHandle s2 = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m2_sk, m2, kLinuxIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(202u, "/dev/pts/2", kTestORdwr, &s2_sk, &s2), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsFstatRaw(s2_sk, s2, sb), kDevPtsOk);
    EXPECT_EQ(ReadLe32(sb, 24u), 0x2190u);
    EXPECT_EQ(ReadLe64(sb, 40u), (136ull << 8u) | 2ull);

    // getdents64 single-call read: expects ".", "..", "0", "2".
    u8 dents[256] = {};
    u64 cursor = 0ull;
    const i64 nbytes = LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, dents, sizeof(dents), &cursor);
    EXPECT_TRUE(nbytes > 0);
    EXPECT_EQ(cursor, 4ull);
    const std::vector<ParsedDirent> parsed = ParseDirents(dents, static_cast<usize>(nbytes));
    EXPECT_EQ(parsed.size(), 4u);
    EXPECT_TRUE(parsed[0].name == ".");
    EXPECT_EQ(parsed[0].d_type, 4u);
    EXPECT_TRUE(parsed[1].name == "..");
    EXPECT_EQ(parsed[1].d_type, 4u);
    EXPECT_TRUE(parsed[2].name == "0");
    EXPECT_EQ(parsed[2].d_type, 2u);
    EXPECT_EQ(parsed[2].d_ino, 3ull);
    EXPECT_TRUE(parsed[3].name == "2");
    EXPECT_EQ(parsed[3].d_type, 2u);
    EXPECT_EQ(parsed[3].d_ino, 5ull);

    // Subsequent call at EOF returns 0.
    EXPECT_EQ(LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, dents, sizeof(dents), &cursor), 0);

    // Paginated getdents64 with 24-byte buffer (one entry per call).
    u64 page_cursor = 0ull;
    std::vector<std::string> names;
    for (;;)
    {
        u8 small_buf[24] = {};
        const i64 got = LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, small_buf, sizeof(small_buf), &page_cursor);
        if (got == 0)
        {
            break;
        }
        EXPECT_EQ(got, 24);
        const auto recs = ParseDirents(small_buf, static_cast<usize>(got));
        EXPECT_EQ(recs.size(), 1u);
        names.push_back(recs[0].name);
    }
    EXPECT_EQ(names.size(), 4u);
    EXPECT_TRUE(names[0] == "." && names[1] == ".." && names[2] == "0" && names[3] == "2");

    // Undersized buffer returns -EINVAL and leaves cursor unchanged.
    u64 tiny_cursor = 0ull;
    u8 tiny_buf[8] = {};
    EXPECT_EQ(LinuxDevPtsGetdents64Raw(kDevPtsSubkindDir, tiny_buf, sizeof(tiny_buf), &tiny_cursor), kDevPtsErrInval);
    EXPECT_EQ(tiny_cursor, 0ull);

    // Non-dir FD returns -ENOTDIR.
    EXPECT_EQ(LinuxDevPtsGetdents64Raw(m0_sk, dents, sizeof(dents), &tiny_cursor), kTestErrNotdir);

    LinuxDevPtsOnFdCloseRaw(s2_sk, s2);
    LinuxDevPtsOnFdCloseRaw(m0_sk, m0);
    LinuxDevPtsOnFdCloseRaw(m2_sk, m2);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 6. Dup/Close Lifecycle, Master Hangup, & Stale-Generation ABA
// ===========================================================================
void TestDupCloseHangupAndAba()
{
    ResetAllSubsystems();

    u8 m_sk = 0u;
    u8 s_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(300u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(300u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsOk);

    // Dir dup/close are benign no-ops.
    EXPECT_TRUE(LinuxDevPtsOnFdDupRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle));
    LinuxDevPtsOnFdCloseRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle);

    // Dup slave: refcount 1 -> 2.
    EXPECT_TRUE(LinuxDevPtsOnFdDupRaw(s_sk, s_h));
    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);

    // One slave ref remains: master read returns -EAGAIN (not EOF).
    u8 rx[32] = {};
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, rx, sizeof(rx)), kDevPtsErrAgain);

    // Write tail then close final slave ref -> master drains then sees EOF (0).
    const u8 tail[] = {'E', 'N', 'D'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, s_h, tail, sizeof(tail)), 3);
    const DevPtsHandle stale_slave = s_h;
    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);

    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, rx, sizeof(rx)), 3);
    EXPECT_EQ(std::memcmp(rx, "END", 3u), 0);
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, rx, sizeof(rx)), 0);

    // Reopen slave in the same slot -> generation bumps; stale handle rejected everywhere.
    u8 fresh_sk = 0u;
    DevPtsHandle fresh_s = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(300u, "/dev/pts/0", kTestORdwr, &fresh_sk, &fresh_s), kDevPtsOk);
    EXPECT_EQ(fresh_s.slot, stale_slave.slot);
    EXPECT_NE(fresh_s.generation, stale_slave.generation);

    u8 sb[144] = {};
    u32 avail = 0u;
    EXPECT_EQ(LinuxDevPtsReadRaw(s_sk, stale_slave, rx, sizeof(rx)), kDevPtsErrBadf);
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, stale_slave, tail, sizeof(tail)), kDevPtsErrBadf);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, stale_slave, kLinuxIoctlFionread, &avail, sizeof(avail)), kDevPtsErrBadf);
    EXPECT_EQ(LinuxDevPtsFstatRaw(s_sk, stale_slave, sb), kDevPtsErrBadf);
    EXPECT_FALSE(LinuxDevPtsOnFdDupRaw(s_sk, stale_slave));

    // Close master -> hangup: /dev/pts/0 unlisted, slave write -> -EIO, new slave open -> -EIO.
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);
    EXPECT_EQ(LinuxDevPtsStatRaw("/dev/pts/0", sb), kDevPtsErrNoent);
    EXPECT_EQ(LinuxDevPtsWriteRaw(fresh_sk, fresh_s, tail, sizeof(tail)), kDevPtsErrIo);
    u8 denied_sk = 0u;
    DevPtsHandle denied_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(300u, "/dev/pts/0", kTestORdwr, &denied_sk, &denied_h), kDevPtsErrIo);

    // Closing final slave releases pair completely -> now -ENOENT.
    LinuxDevPtsOnFdCloseRaw(fresh_sk, fresh_s);
    EXPECT_EQ(LinuxDevPtsOpenRaw(300u, "/dev/pts/0", kTestORdwr, &denied_sk, &denied_h), kDevPtsErrNoent);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 7. DevPtsAddRef/ReleaseRef (SCM_RIGHTS Survival & No pty_id Recycling)
// ===========================================================================
void TestAddRefReleaseRefAndPinnedNoRecycle()
{
    ResetAllSubsystems();

    u8 m_sk = 0u;
    u8 s_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(400u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(400u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsOk);

    // Simulate SCM_RIGHTS / in-flight syscall pin on slave: sender closes its FD,
    // pinned reference keeps slave alive until DevPtsReleaseRef drops it.
    EXPECT_TRUE(DevPtsAddRef(s_h));
    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);

    u8 buf[32] = {};
    const u8 ping[] = {'P', 'I', 'N', '\n'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, s_h, ping, sizeof(ping)), 4);
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, buf, sizeof(buf)), 5);
    EXPECT_EQ(std::memcmp(buf, "PIN\r\n", 5u), 0);
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, buf, sizeof(buf)), kDevPtsErrAgain);

    // Releasing the final pinned ref closes the slave and delivers EOF on master.
    DevPtsReleaseRef(s_h);
    EXPECT_EQ(LinuxDevPtsReadRaw(m_sk, m_h, buf, sizeof(buf)), 0);
    EXPECT_FALSE(DevPtsAddRef(s_h)); // Stale generation rejected.

    // Pin master across sender close: pty_id 0 MUST NOT be recycled while pinned.
    EXPECT_TRUE(DevPtsAddRef(m_h));
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);

    u8 m2_sk = 0u;
    DevPtsHandle m2_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(401u, "/dev/ptmx", kTestORdwr, &m2_sk, &m2_h), kDevPtsOk);
    u32 pts2 = kInvalidPtyId;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m2_sk, m2_h, kLinuxIoctlTiocgptn, &pts2, sizeof(pts2)), kDevPtsOk);
    EXPECT_NE(pts2, 0u); // Slot 0 stayed pinned and could not be recycled!

    // Release master pin -> pty 0 tears down cleanly, leaving only m2.
    DevPtsReleaseRef(m_h);
    EXPECT_FALSE(DevPtsAddRef(m_h));
    LinuxDevPtsOnFdCloseRaw(m2_sk, m2_h);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 8. Cross-PID Access Control & Per-PID /dev/ptmx Quota
// ===========================================================================
void TestCrossPidAccessControlAndPerPidQuota()
{
    ResetAllSubsystems();

    u8 m_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(500u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h, false), kDevPtsOk);
    u32 unlock = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);

    // Unprivileged foreign PID 501 MUST be denied with -EACCES even after unlock.
    u8 s_sk = 0u;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(DevPtsOpenPts(0u, 501u, &s_h, false), kDevPtsErrAcces);
    EXPECT_EQ(LinuxDevPtsOpenRaw(501u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h, false), kDevPtsErrAcces);
    EXPECT_FALSE(s_h.IsValid());

    // Privileged foreign PID 501 overrides ownership check.
    EXPECT_EQ(LinuxDevPtsOpenRaw(501u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h, true), kDevPtsOk);
    EXPECT_TRUE(s_h.IsValid());
    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);

    // Owning PID 500 succeeds unprivileged.
    EXPECT_EQ(LinuxDevPtsOpenRaw(500u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h, false), kDevPtsOk);
    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);

    // Kernel-owned pair (owner_pid == 0) permits any unprivileged caller once unlocked.
    EXPECT_EQ(DevPtsOpenPtmx(0u, &m_h, false), kDevPtsOk);
    EXPECT_EQ(DevPtsIoctl(m_h, kIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    EXPECT_EQ(DevPtsOpenPts(0u, 555u, &s_h, false), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(s_h), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(m_h), kDevPtsOk);

    // Per-PID quota (kMaxPtysPerPid == 4) for unprivileged PID 600.
    DevPtsHandle owned[kMaxPtysPerPid] = {};
    for (u32 i = 0u; i < kMaxPtysPerPid; ++i)
    {
        u8 tmp_sk = 0u;
        EXPECT_EQ(LinuxDevPtsOpenRaw(600u, "/dev/ptmx", kTestORdwr, &tmp_sk, &owned[i], false), kDevPtsOk);
    }
    u8 extra_sk = 0u;
    DevPtsHandle extra_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(600u, "/dev/ptmx", kTestORdwr, &extra_sk, &extra_h, false), kDevPtsErrNfile);
    EXPECT_FALSE(extra_h.IsValid());

    // Independent unprivileged PID 601 still has its own quota.
    DevPtsHandle other_pid_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(601u, "/dev/ptmx", kTestORdwr, &extra_sk, &other_pid_h, false), kDevPtsOk);

    // Privileged PID 600 bypasses per-PID cap.
    DevPtsHandle priv_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(600u, "/dev/ptmx", kTestORdwr, &extra_sk, &priv_h, true), kDevPtsOk);

    // Closing one of PID 600's 4 masters frees a slot for unprivileged allocation again.
    EXPECT_EQ(DevPtsCloseHandle(priv_h), kDevPtsOk);
    EXPECT_EQ(DevPtsCloseHandle(owned[0]), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(600u, "/dev/ptmx", kTestORdwr, &extra_sk, &owned[0], false), kDevPtsOk);

    EXPECT_EQ(DevPtsCloseHandle(other_pid_h), kDevPtsOk);
    for (u32 i = 0u; i < kMaxPtysPerPid; ++i)
    {
        EXPECT_EQ(DevPtsCloseHandle(owned[i]), kDevPtsOk);
    }
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 9. DevPtsPollEvents (IN/OUT/HUP) & TCSETSF Input Flush
// ===========================================================================
void TestPollEventsAndTcsetsfFlush()
{
    ResetAllSubsystems();

    // Directory FD always reports POLLIN.
    EXPECT_EQ(LinuxDevPtsPollMaskRaw(kDevPtsSubkindDir, kInvalidDevPtsHandle), kDevPtsPollIn);

    u8 m_sk = 0u;
    u8 s_sk = 0u;
    DevPtsHandle m_h = kInvalidDevPtsHandle;
    DevPtsHandle s_h = kInvalidDevPtsHandle;
    EXPECT_EQ(LinuxDevPtsOpenRaw(700u, "/dev/ptmx", kTestORdwr, &m_sk, &m_h), kDevPtsOk);

    // Master with 0 open slaves reports POLLHUP (not writable).
    const u32 pre_slave_mask = DevPtsPollEvents(m_h);
    EXPECT_TRUE((pre_slave_mask & kDevPtsPollHup) != 0u);
    EXPECT_EQ(pre_slave_mask & kDevPtsPollOut, 0u);

    u32 unlock = 0u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(m_sk, m_h, kLinuxIoctlTiocsptlck, &unlock, sizeof(unlock)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsOpenRaw(700u, "/dev/pts/0", kTestORdwr, &s_sk, &s_h), kDevPtsOk);

    // Both endpoints ready for write, no input pending, no hangup.
    EXPECT_EQ(LinuxDevPtsPollMaskRaw(m_sk, m_h), kDevPtsPollOut);
    EXPECT_EQ(LinuxDevPtsPollMaskRaw(s_sk, s_h), kDevPtsPollOut);

    // Slave write makes master POLLIN | POLLOUT.
    const u8 s_out[] = {'O', 'K', '\n'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(s_sk, s_h, s_out, sizeof(s_out)), 3);
    EXPECT_EQ(DevPtsPollEvents(m_h), kDevPtsPollIn | kDevPtsPollOut);

    // Master write (committed line + partial canonical line) makes slave POLLIN | POLLOUT.
    const u8 m_out[] = {'f', 'l', 'u', 's', 'h', '\r', 'p', 'a', 'r', 't'};
    EXPECT_EQ(LinuxDevPtsWriteRaw(m_sk, m_h, m_out, sizeof(m_out)), static_cast<i64>(sizeof(m_out)));
    EXPECT_EQ(DevPtsPollEvents(s_h), kDevPtsPollIn | kDevPtsPollOut);

    // TCSETSF must discard both committed and uncommitted unread input!
    LinuxTermiosAbi cur_t{};
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTcgets, &cur_t, sizeof(cur_t)), kDevPtsOk);
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlTcsetsf, &cur_t, sizeof(cur_t)), kDevPtsOk);
    u32 slave_avail = 99u;
    EXPECT_EQ(LinuxDevPtsIoctlRaw(s_sk, s_h, kLinuxIoctlFionread, &slave_avail, sizeof(slave_avail)), kDevPtsOk);
    EXPECT_EQ(slave_avail, 0u);
    EXPECT_EQ(DevPtsPollEvents(s_h), kDevPtsPollOut);

    // Master close triggers POLLHUP on slave; stale master reports POLLERR|POLLHUP.
    const DevPtsHandle stale_m = m_h;
    LinuxDevPtsOnFdCloseRaw(m_sk, m_h);
    EXPECT_EQ(DevPtsPollEvents(s_h), kDevPtsPollHup);
    EXPECT_EQ(DevPtsPollEvents(stale_m), kDevPtsPollErr | kDevPtsPollHup);

    LinuxDevPtsOnFdCloseRaw(s_sk, s_h);
    EXPECT_EQ(DevPtsActiveHandleCount(), 0u);
    EXPECT_EQ(PtyActiveCount(), 0u);
}

// ===========================================================================
// 10. Boot Self-Test Verification
// ===========================================================================
void TestDevPtsLinuxSelfTest()
{
    ResetAllSubsystems();
    g_crypto_serial.clear();

    const u32 handles_before = DevPtsActiveHandleCount();
    const u32 ptys_before = PtyActiveCount();

    DevPtsLinuxSelfTest();

    EXPECT_EQ(DevPtsActiveHandleCount(), handles_before);
    EXPECT_EQ(PtyActiveCount(), ptys_before);
    EXPECT_TRUE(g_crypto_serial.find("[devpts-linux-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestPathClassificationAndGuards();
    TestTermiosAbiTranslation();
    TestFdEncodeDecodeAndOpenFlags();
    TestMasterSlaveUnlockIoAndIoctlBridge();
    TestStatFstatAndGetdents64();
    TestDupCloseHangupAndAba();
    TestAddRefReleaseRefAndPinnedNoRecycle();
    TestCrossPidAccessControlAndPerPidQuota();
    TestPollEventsAndTcsetsfFlush();
    TestDevPtsLinuxSelfTest();
    return duetos_host_test::finish_main("linux_devpts_wave22");
}
