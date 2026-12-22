#include "security/gui_fuzz.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "diag/boot_observe.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "security/exploit_regression.h"
#include "security/login.h"
#include "util/compiler.h"
#include "util/random.h"

namespace duetos::security
{

namespace
{

using duetos::arch::SerialWrite;
using duetos::core::LoginIsActive;
using duetos::drivers::input::KeyboardInjectEvent;
using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::kKeyModAlt;
using duetos::drivers::input::kKeyModCtrl;
using duetos::drivers::input::kKeyModShift;
using duetos::drivers::input::kMouseButtonLeft;
using duetos::drivers::input::kMouseButtonMiddle;
using duetos::drivers::input::kMouseButtonRight;
using duetos::drivers::input::MouseInjectPacket;
using duetos::drivers::input::MousePacket;

struct Config
{
    bool armed = false;
    duetos::u32 secs = 20;
    duetos::u64 seed = 0x9E3779B97F4A7C15ULL;
};

Config g_cfg = {};

// xorshift64* — deterministic so a crashing run reproduces from
// the logged seed.
duetos::u64 g_rng = 0;
DUETOS_NO_SANITIZE_WRAP duetos::u64 Rng()
{
    duetos::u64 x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}
duetos::u32 RngMod(duetos::u32 m)
{
    return m == 0 ? 0 : static_cast<duetos::u32>(Rng() % m);
}
duetos::i32 RngRange(duetos::i32 lo, duetos::i32 hi)
{
    return lo + static_cast<duetos::i32>(RngMod(static_cast<duetos::u32>(hi - lo + 1)));
}

void SerialU64(duetos::u64 v)
{
    char buf[24];
    duetos::u32 n = 0;
    if (v == 0)
    {
        buf[n++] = '0';
    }
    else
    {
        char tmp[24];
        duetos::u32 t = 0;
        while (v != 0)
        {
            tmp[t++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (t > 0)
        {
            buf[n++] = tmp[--t];
        }
    }
    buf[n] = '\0';
    SerialWrite(buf);
}

void InjectKey(duetos::u16 code, duetos::u8 mods)
{
    KeyEvent ev{};
    ev.code = code;
    ev.modifiers = mods;
    ev.is_release = false;
    KeyboardInjectEvent(ev);
    ev.is_release = true;
    KeyboardInjectEvent(ev);
}

void InjectMouse(duetos::i32 dx, duetos::i32 dy, duetos::i32 dz, duetos::u8 buttons)
{
    MousePacket p{};
    p.dx = dx;
    p.dy = dy;
    p.dz = dz;
    p.buttons = buttons;
    MouseInjectPacket(p);
}

// Key pool. kKeyArrow* / kKeyF* are the 0x100+ codes; the rest
// are printable ASCII the dispatch treats as text or hotkey
// letters. 'k' is deliberately absent: Ctrl+Alt+K locks the
// screen and would re-arm the login gate for the rest of the run,
// collapsing desktop coverage. Every other hotkey letter is in.
const duetos::u16 kKeyPool[] = {
    'a',
    'b',
    'c',
    'd',
    'e',
    'l',
    'm',
    'p',
    't',
    'y',
    'q',
    'w',
    's',
    'z',
    'x',
    'n',
    'o',
    '1',
    '2',
    '3',
    '4',
    '5',
    '6',
    '7',
    '8',
    '9',
    '0',
    ' ',
    ',',
    '.',
    '/',
    '-',
    duetos::drivers::input::kKeyEsc,
    duetos::drivers::input::kKeyEnter,
    duetos::drivers::input::kKeyTab,
    duetos::drivers::input::kKeyBackspace,
    duetos::drivers::input::kKeyArrowUp,
    duetos::drivers::input::kKeyArrowDown,
    duetos::drivers::input::kKeyArrowLeft,
    duetos::drivers::input::kKeyArrowRight,
    duetos::drivers::input::kKeyHome,
    duetos::drivers::input::kKeyEnd,
    duetos::drivers::input::kKeyPageUp,
    duetos::drivers::input::kKeyPageDown,
    duetos::drivers::input::kKeyInsert,
    duetos::drivers::input::kKeyDelete,
    duetos::drivers::input::kKeyF1,
    duetos::drivers::input::kKeyF2,
    duetos::drivers::input::kKeyF3,
    duetos::drivers::input::kKeyF4,
    duetos::drivers::input::kKeyF5,
    duetos::drivers::input::kKeyF6,
    duetos::drivers::input::kKeyF9,
    duetos::drivers::input::kKeyF10,
    duetos::drivers::input::kKeyF11,
    duetos::drivers::input::kKeyF12,
};
constexpr duetos::u32 kKeyPoolN = sizeof(kKeyPool) / sizeof(kKeyPool[0]);

// Walk the cursor toward an absolute target with a few injected
// relative packets, exercising the move path along the way. Distributes
// any integer-division remainder on the final step so short moves
// (`|dx| < 4`) are not silently truncated to zero.
void MoveToward(duetos::u32 tx, duetos::u32 ty)
{
    duetos::u32 cx = 0, cy = 0;
    duetos::drivers::video::CursorPosition(&cx, &cy);
    const duetos::i32 dx = static_cast<duetos::i32>(tx) - static_cast<duetos::i32>(cx);
    const duetos::i32 dy = static_cast<duetos::i32>(ty) - static_cast<duetos::i32>(cy);
    const duetos::i32 qx = dx / 4;
    const duetos::i32 qy = dy / 4;
    const duetos::i32 rx = dx - qx * 4;
    const duetos::i32 ry = dy - qy * 4;
    for (duetos::u32 step = 0; step < 4; ++step)
    {
        const duetos::i32 sx = qx + ((step == 3) ? rx : 0);
        const duetos::i32 sy = qy + ((step == 3) ? ry : 0);
        if (sx != 0 || sy != 0)
        {
            InjectMouse(sx, sy, 0, 0);
        }
    }
}

// Clear both login fields before attempting re-login so stray fuzz
// keystrokes left in username/password cannot wedge the login gate.
// Pace injections every 8 keys so the 32-slot kbd injection ring never
// overflows while draining.
void ClearLoginFieldsPaced()
{
    InjectKey(duetos::drivers::input::kKeyEsc, 0);
    duetos::sched::SchedSleepTicks(1);
    for (duetos::u32 field = 0; field < 2; ++field)
    {
        for (duetos::u32 i = 0; i < 64; ++i)
        {
            InjectKey(duetos::drivers::input::kKeyBackspace, 0);
            if (((i + 1) & 0x7u) == 0)
            {
                duetos::sched::SchedSleepTicks(1);
            }
        }
        InjectKey(duetos::drivers::input::kKeyTab, 0);
        duetos::sched::SchedSleepTicks(1);
    }
}

[[noreturn]] void FailClosed(const char* msg)
{
    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[gui-fuzz] FAIL — ");
        SerialWrite(msg);
        SerialWrite("\n");
    }
    duetos::arch::TestExit(
        duetos::diag::EncodeExit(duetos::diag::BootExitCode::PhaseInitFail, duetos::diag::BootPhaseCurrent()));
}

[[noreturn]] void Runner(void*)
{
    using duetos::drivers::video::DisplayMode;

    g_rng = g_cfg.seed != 0 ? g_cfg.seed : 0x9E3779B97F4A7C15ULL;

    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[gui-fuzz] start secs=");
        SerialU64(g_cfg.secs);
        SerialWrite(" seed=");
        SerialU64(g_cfg.seed);
        SerialWrite("\n");
    }

    // Whoever is signed in at the machine may restart it or shut it down;
    // random clicks and keys must not.
    duetos::core::AuthRestrictPowerToAdmin();

    // Wait for the login session to open. Pair with autologin=1 so
    // this resolves in the first second; bail loud after ~30s (safe
    // under slow TCG + selftests) with a non-PASS exit code so CI
    // never misreads a login-gate wedge as green.
    for (duetos::u32 waited = 0; waited < 3000; ++waited)
    {
        if (!LoginIsActive())
        {
            break;
        }
        duetos::sched::SchedSleepTicks(1);
    }
    if (LoginIsActive())
    {
        FailClosed("login session never opened (need autologin=1)");
    }

    const auto fb = duetos::drivers::video::FramebufferGet();
    if (!duetos::drivers::video::FramebufferAvailable() || fb.width == 0 || fb.height == 0)
    {
        FailClosed("no framebuffer attached (missing GRUB gfxmode/gfxpayload)");
    }
    const duetos::u32 w = fb.width;
    const duetos::u32 h = fb.height;
    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[gui-fuzz] desktop up fb=");
        SerialU64(w);
        SerialWrite("x");
        SerialU64(h);
        SerialWrite("\n");
    }

    // Preflight: run the full shared + live kernel exploit-regression and
    // boundary suite before GUI fuzzing, plus extreme cursor clamping checks.
    const ExploitRegressionSummary exploit_summary = ExploitRegressionRunAll();
    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[gui-fuzz] exploit_regression total=");
        SerialU64(exploit_summary.total);
        SerialWrite(" passed=");
        SerialU64(exploit_summary.passed);
        SerialWrite(" failed=");
        SerialU64(exploit_summary.failed);
        SerialWrite(" skipped=");
        SerialU64(exploit_summary.skipped);
        SerialWrite("\n");
    }
    if (exploit_summary.failed != 0u)
    {
        FailClosed("exploit-regression suite detected failure");
    }

    constexpr duetos::i32 kExtremeI32Max = 2147483647;
    constexpr duetos::i32 kExtremeI32Min = -2147483647 - 1;
    const duetos::i32 kExtremeDeltas[] = {kExtremeI32Max, kExtremeI32Min, 0x7FFF, -0x8000};
    for (duetos::u32 i = 0; i < 4; ++i)
    {
        InjectMouse(kExtremeDeltas[i], kExtremeDeltas[3u - i], kExtremeDeltas[i], 0);
        duetos::sched::SchedSleepTicks(1);
        duetos::u32 cx = 0;
        duetos::u32 cy = 0;
        duetos::drivers::video::CursorPosition(&cx, &cy);
        if (cx >= w || cy >= h)
        {
            FailClosed("extreme mouse packet escaped framebuffer bounds");
        }
    }

    // There is no well-known default credential (deep-pass A-S3), and the
    // admin one-time password cannot open a session (forced change). The
    // login-gate recovery below logs in as a dedicated non-admin fuzz
    // account with a random password minted for this run instead.
    static constexpr const char* kFuzzUser = "guifuzz";
    static char fuzz_pw[17] = {};
    {
        constexpr char kAlphabet[] = "abcdefghijkmnopqrstuvwxyz2345679";
        duetos::u8 raw[16] = {};
        duetos::core::RandomFillBytes(raw, sizeof(raw));
        for (duetos::u32 i = 0; i < 16; ++i)
        {
            fuzz_pw[i] = kAlphabet[raw[i] & 31u];
        }
        fuzz_pw[16] = '\0';
        for (duetos::u32 i = 0; i < sizeof(raw); ++i)
        {
            static_cast<volatile duetos::u8*>(raw)[i] = 0;
        }
        if (!duetos::core::AuthAddUser(kFuzzUser, fuzz_pw, duetos::core::AuthRole::User))
        {
            SerialWrite("[gui-fuzz] WARN: could not create the fuzz login account; gate recovery disabled\n");
            fuzz_pw[0] = '\0';
        }
    }

    const duetos::u64 start = duetos::arch::TimerTicks();
    const duetos::u64 deadline = start + static_cast<duetos::u64>(g_cfg.secs) * 100ULL;
    duetos::u64 iters = 0;
    duetos::u64 broker_iters = 0;
    duetos::u64 broker_failures = 0;
    duetos::u64 next_progress = start + 200; // ~2 s

    while (duetos::arch::TimerTicks() < deadline)
    {
        const duetos::u32 roll = RngMod(100);
        if (roll < 38)
        {
            // Random-walk motion; 1-in-8 a long warp to a screen corner or edge,
            // and 1-in-16 an extreme mouse-delta boundary jump.
            const duetos::u32 motion_pick = RngMod(16);
            if (motion_pick == 0 || motion_pick == 1)
            {
                duetos::u32 tx, ty;
                switch (RngMod(6))
                {
                case 0:
                    tx = 0;
                    ty = 0;
                    break;
                case 1:
                    tx = w - 1;
                    ty = 0;
                    break;
                case 2:
                    tx = 0;
                    ty = h - 1;
                    break;
                case 3:
                    tx = w - 1;
                    ty = h - 1;
                    break;
                case 4:
                    tx = 0;
                    ty = h - 12;
                    break; // start button band
                default:
                    tx = RngMod(w);
                    ty = RngMod(h);
                    break;
                }
                MoveToward(tx, ty);
            }
            else if (motion_pick == 2)
            {
                const duetos::i32 dx = (RngMod(2) == 0) ? kExtremeI32Max : kExtremeI32Min;
                const duetos::i32 dy = (RngMod(2) == 0) ? kExtremeI32Min : kExtremeI32Max;
                InjectMouse(dx, dy, 0, 0);
            }
            else
            {
                InjectMouse(RngRange(-34, 34), RngRange(-34, 34), 0, 0);
            }
        }
        else if (roll < 56)
        {
            // Click: press, jiggle, release. ~1-in-5 doubled.
            duetos::u8 b = kMouseButtonLeft;
            const duetos::u32 bsel = RngMod(10);
            if (bsel == 8)
            {
                b = kMouseButtonRight;
            }
            else if (bsel == 9)
            {
                b = kMouseButtonMiddle;
            }
            const duetos::u32 clicks = (RngMod(5) == 0) ? 2 : 1;
            for (duetos::u32 c = 0; c < clicks; ++c)
            {
                InjectMouse(RngRange(-2, 2), RngRange(-2, 2), 0, b);
                InjectMouse(0, 0, 0, 0);
            }
        }
        else if (roll < 68)
        {
            // Drag: hold left, several motion frames, release.
            const duetos::u32 frames = 5 + RngMod(12);
            for (duetos::u32 f = 0; f < frames; ++f)
            {
                InjectMouse(RngRange(-26, 26), RngRange(-26, 26), 0, kMouseButtonLeft);
            }
            InjectMouse(0, 0, 0, 0);
        }
        else if (roll < 72)
        {
            // Wheel ticks (including extreme overflow/clamp boundary values).
            const duetos::i32 dz =
                (RngMod(8) == 0) ? ((RngMod(2) == 0) ? kExtremeI32Max : kExtremeI32Min) : RngRange(-3, 3);
            InjectMouse(0, 0, dz, 0);
        }
        else if (roll < 82)
        {
            // Seeded GUI broker protocol, UIPI policy, message queue, and GDI/backdrop boundary fuzz.
            const duetos::u32 fails = ExploitRegressionRunGuiBrokerFuzzStep(Rng(), static_cast<duetos::u32>(iters));
            broker_failures += fails;
            ++broker_iters;
            if (fails != 0u)
            {
                FailClosed("gui-broker fuzz step detected invariant breach");
            }
        }
        else
        {
            // Key event. Modifiers: mostly bare, sometimes Shift,
            // and a healthy share of Ctrl+Alt so the whole hotkey
            // matrix in boot_tasks.cpp gets hammered.
            const duetos::u16 code = kKeyPool[RngMod(kKeyPoolN)];
            duetos::u8 mods = 0;
            switch (RngMod(8))
            {
            case 0:
            case 1:
                mods = kKeyModCtrl | kKeyModAlt;
                break;
            case 2:
                mods = kKeyModShift;
                break;
            case 3:
                mods = kKeyModAlt;
                break;
            case 4:
                mods = kKeyModCtrl;
                break;
            default:
                mods = 0;
                break;
            }
            InjectKey(code, mods);
        }

        ++iters;

        // Yield every few events so the kbd/mouse readers actually
        // drain (the injection rings are intentionally tiny — a
        // tight unbroken loop just overflows them and starves the
        // dispatch we want to exercise).
        if ((iters & 0x7) == 0)
        {
            duetos::sched::SchedSleepTicks(1);
        }

        // If a hotkey flipped us into TTY, flip back: TTY mode logs
        // every mouse packet to serial (boot_tasks.cpp:1882), which
        // would bury the log, and desktop is the surface under
        // test. The toggle path itself still got exercised.
        if (duetos::drivers::video::GetDisplayMode() == DisplayMode::Tty)
        {
            InjectKey('t', kKeyModCtrl | kKeyModAlt);
            duetos::sched::SchedSleepTicks(2);
        }

        // Re-entered the login gate (a Ctrl+Alt path or screensaver
        // armed it)? Clear any stray fuzz characters from both fields
        // first, then type the fuzz account's credential to climb back
        // to the desktop instead of wedging on the login gate.
        if (LoginIsActive() && fuzz_pw[0] != '\0')
        {
            ClearLoginFieldsPaced();
            const char* u = kFuzzUser;
            for (duetos::u32 i = 0; u[i] != '\0'; ++i)
            {
                InjectKey(static_cast<duetos::u16>(u[i]), 0);
            }
            InjectKey(duetos::drivers::input::kKeyTab, 0);
            duetos::sched::SchedSleepTicks(1);
            for (duetos::u32 i = 0; fuzz_pw[i] != '\0'; ++i)
            {
                InjectKey(static_cast<duetos::u16>(fuzz_pw[i]), 0);
            }
            InjectKey(duetos::drivers::input::kKeyEnter, 0);
            duetos::sched::SchedSleepTicks(20);
        }

        if (duetos::arch::TimerTicks() >= next_progress)
        {
            duetos::u32 cx = 0, cy = 0;
            duetos::drivers::video::CursorPosition(&cx, &cy);
            const auto heap = duetos::mm::KernelHeapStatsRead();
            {
                duetos::arch::SerialLineGuard guard;
                SerialWrite("[gui-fuzz] t=");
                SerialU64((duetos::arch::TimerTicks() - start) / 100);
                SerialWrite("s iters=");
                SerialU64(iters);
                SerialWrite(" broker=");
                SerialU64(broker_iters);
                SerialWrite(" cursor=");
                SerialU64(cx);
                SerialWrite(",");
                SerialU64(cy);
                SerialWrite(" heap_KiB=");
                SerialU64(heap.used_bytes / 1024);
                SerialWrite("\n");
            }
            next_progress += 200;
        }
    }

    const auto heap = duetos::mm::KernelHeapStatsRead();
    {
        duetos::arch::SerialLineGuard guard;
        SerialWrite("[gui-fuzz] broker_fuzz iters=");
        SerialU64(broker_iters);
        SerialWrite(" failures=");
        SerialU64(broker_failures);
        SerialWrite(" exploit_passed=");
        SerialU64(exploit_summary.passed);
        SerialWrite(" exploit_skipped=");
        SerialU64(exploit_summary.skipped);
        SerialWrite("\n");
        SerialWrite("[gui-fuzz] complete iters=");
        SerialU64(iters);
        SerialWrite(" heap_KiB=");
        SerialU64(heap.used_bytes / 1024);
        SerialWrite("\n");
    }

    // Retire the run's credential: wipe the password and delete the fuzz
    // account (it also drops a session the gate recovery opened), so the
    // sealed store never keeps a login whose password sat in kernel memory.
    for (duetos::u32 i = 0; i < sizeof(fuzz_pw); ++i)
    {
        static_cast<volatile char*>(fuzz_pw)[i] = '\0';
    }
    (void)duetos::core::AuthDeleteUser(kFuzzUser);

    // Deterministic teardown so a headless run terminates instead
    // of idling to the outer wallclock cap. kGuiFuzzExitPass (0x10)
    // = the CI "sentinel reached cleanly" status (QEMU exit 0x21).
    duetos::arch::TestExit(kGuiFuzzExitPass);
}

} // namespace

void GuiFuzzArm(const char* cmdline)
{
    if (g_cfg.armed)
    {
        return;
    }

    char value[24] = {};
    if (!GuiFuzzCmdlineGet(cmdline, "gui-fuzz", value, sizeof(value)))
    {
        return;
    }
    if (value[0] != '\0')
    {
        duetos::u32 secs = g_cfg.secs;
        if (GuiFuzzParseU32Dec(value, &secs) && secs != 0)
        {
            g_cfg.secs = secs;
        }
    }

    char seed[32] = {};
    if (GuiFuzzCmdlineGet(cmdline, "gui-fuzz-seed", seed, sizeof(seed)))
    {
        duetos::u64 s = g_cfg.seed;
        if (GuiFuzzParseSeed(seed, &s) && s != 0)
        {
            g_cfg.seed = s;
        }
    }

    g_cfg.armed = true;
    SerialWrite("[gui-fuzz] arming runner\n");
    const duetos::sched::TaskCreateResult result = duetos::sched::SchedCreate(&Runner, nullptr, "gui-fuzz");
    if (!result.created)
    {
        KLOG_ERROR("security/gui-fuzz", "SchedCreate failed — fuzzer not started");
        g_cfg.armed = false;
    }
}

} // namespace duetos::security
