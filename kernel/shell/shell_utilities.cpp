/*
 * DuetOS — kernel shell: utility commands.
 *
 * Sibling TU of shell.cpp. Houses the lightweight commands that
 * touch one or two subsystems and don't pull a heavy chain of
 * TU-private helpers still living in shell.cpp.
 *
 *   basename / dirname  pure string
 *   flushtlb            CR3 reload
 *   mem                 frame-allocator totals
 *   mode                display-mode query
 *   history             reads the hoisted history ring
 *   sleep               scheduler tick block
 *   shutdown            storage flush + ACPI S5 + halt fallback (KernelHalt)
 *   color               ConsoleSetColours
 *   rand                kernel entropy pool
 *   uuid                UuidV4 / UuidFormat
 *   checksum            FNV1a32 over a file body
 *   reset               console clear + /etc/motd reprint
 *   tac / nl / rev      line-wise file transformations
 *   expr                small integer calculator
 *   hexdump             classic 16-byte dump
 *   stat                tmpfs/ramfs metadata
 *   cal                 month grid via RTC
 *   beep                PC speaker
 *
 * Anything heavier (Repeat, which recurses through Dispatch;
 * Source, which recurses too; AttackSim, which is security-
 * specific) stays in shell.cpp until its caller moves with it.
 */

#include "shell/shell_internal.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/speech_output.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "drivers/audio/pcspk.h"
#include "drivers/video/console.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "i18n/live_ui_hooks.h"
#include "log/klog.h"
#include "log/klog_persist.h"
#include "mm/frame_allocator.h"
#include "power/reboot.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/compiler.h"
#include "util/random.h"

#include "shell/shell.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

} // namespace

void CmdBasename(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("BASENAME: USAGE: BASENAME PATH");
        return;
    }
    const char* p = argv[1];
    u32 last_slash = 0;
    bool have = false;
    for (u32 i = 0; p[i] != '\0'; ++i)
    {
        if (p[i] == '/')
        {
            last_slash = i;
            have = true;
        }
    }
    if (!have)
    {
        ConsoleWriteln(p);
        return;
    }
    // Everything after the last '/'. Empty (trailing slash) →
    // print the original path minus slashes, matching coreutils.
    const char* tail = p + last_slash + 1;
    if (*tail == '\0')
    {
        ConsoleWriteln(p);
    }
    else
    {
        ConsoleWriteln(tail);
    }
}

void CmdDirname(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("DIRNAME: USAGE: DIRNAME PATH");
        return;
    }
    const char* p = argv[1];
    u32 last_slash = 0;
    bool have = false;
    for (u32 i = 0; p[i] != '\0'; ++i)
    {
        if (p[i] == '/')
        {
            last_slash = i;
            have = true;
        }
    }
    if (!have)
    {
        ConsoleWriteln(".");
        return;
    }
    if (last_slash == 0)
    {
        ConsoleWriteln("/");
        return;
    }
    for (u32 i = 0; i < last_slash; ++i)
    {
        ConsoleWriteChar(p[i]);
    }
    ConsoleWriteChar('\n');
}

void CmdFlushTlb()
{
    // Reload CR3 with its current value — the classic x86_64
    // "flush every non-global TLB entry" primitive. Global
    // pages survive (they're typically kernel direct-map);
    // anything else is cold on next access.
    const u64 cr3 = duetos::arch::ReadCr3();
    asm volatile("mov %0, %%cr3" : : "r"(cr3) : "memory");
    ConsoleWriteln("TLB FLUSHED (CR3 RELOAD).");
}

void CmdMem()
{
    const u64 total = duetos::mm::TotalFrames();
    const u64 free_frames = duetos::mm::FreeFramesCount();
    const u64 used = total - free_frames;
    constexpr u64 kPageKiB = 4;
    ConsoleWrite("TOTAL  ");
    WriteU64Dec(total);
    ConsoleWrite(" FRAMES (");
    WriteU64Dec(total * kPageKiB);
    ConsoleWriteln(" KIB)");
    // Firmware ranges and alignment always cost a few MiB. Only a larger gap
    // means that RAM is out of the kernel's reach.
    constexpr u64 kUsualGapDivisor = 64;
    const u64 installed = duetos::mm::InstalledFrames();
    if (installed > total && installed - total > installed / kUsualGapDivisor)
    {
        ConsoleWrite("FITTED ");
        WriteU64Dec(installed);
        ConsoleWrite(" FRAMES (");
        WriteU64Dec(installed * kPageKiB);
        ConsoleWriteln(" KIB), ONLY TOTAL IS USABLE");
    }
    ConsoleWrite("USED   ");
    WriteU64Dec(used);
    ConsoleWrite(" FRAMES (");
    WriteU64Dec(used * kPageKiB);
    ConsoleWriteln(" KIB)");
    ConsoleWrite("FREE   ");
    WriteU64Dec(free_frames);
    ConsoleWrite(" FRAMES (");
    WriteU64Dec(free_frames * kPageKiB);
    ConsoleWriteln(" KIB)");
}

void CmdMode()
{
    const auto mode = duetos::drivers::video::GetDisplayMode();
    ConsoleWrite("CURRENT MODE: ");
    ConsoleWriteln(mode == duetos::drivers::video::DisplayMode::Tty ? "TTY (FULLSCREEN CONSOLE)"
                                                                    : "DESKTOP (WINDOWED SHELL)");
    ConsoleWriteln("PRESS CTRL+ALT+T TO TOGGLE.");
}

void CmdHistory()
{
    u32 count = 0;
    {
        duetos::sync::SpinLockGuard guard(g_history_lock);
        count = g_history_count;
    }
    if (count == 0)
    {
        ConsoleWriteln("(NO HISTORY)");
        return;
    }
    // Display oldest-first so the numbers count in typing order —
    // readers intuit "1 is the first thing I ran" even though
    // internally `HistoryAt(1)` is the newest entry. Copy each slot
    // out under g_history_lock so ConsoleWrite never runs under the
    // spinlock and a concurrent ShellHistorySecureWipe cannot race.
    char line[kInputMax];
    for (u32 display_num = 1; display_num <= count; ++display_num)
    {
        bool have = false;
        {
            duetos::sync::SpinLockGuard guard(g_history_lock);
            if (display_num <= g_history_count)
            {
                const u32 inv = g_history_count - display_num + 1;
                const char* src = HistoryAt(inv);
                if (src != nullptr)
                {
                    EnvCopy(line, src, sizeof(line));
                    have = true;
                }
            }
        }
        if (!have)
        {
            break;
        }
        ConsoleWrite("  ");
        WriteU64Dec(display_num);
        ConsoleWrite("  ");
        ConsoleWriteln(line);
    }
    duetos::crypto::VolatileZero(line, sizeof(line));
}

void CmdSleep(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("SLEEP: USAGE: SLEEP SECONDS");
        return;
    }
    u32 secs = 0;
    for (u32 i = 0; argv[1][i] != '\0'; ++i)
    {
        if (argv[1][i] < '0' || argv[1][i] > '9')
        {
            ConsoleWriteln("SLEEP: BAD NUMBER");
            return;
        }
        u64 wide = secs;
        if (!AccumulateDigit(&wide, 10, static_cast<u64>(argv[1][i] - '0'), 0xFFFFFFFFull))
        {
            ConsoleWriteln("SLEEP: BAD NUMBER");
            return;
        }
        secs = static_cast<u32>(wide);
    }
    // 100 Hz scheduler tick → 100 ticks per second. Sleep via
    // the scheduler's block-on-tick primitive so the CPU
    // genuinely yields to other tasks, rather than spin-waiting.
    // Poll the interrupt flag in 1-second increments so Ctrl+C
    // can abort a long sleep.
    for (u32 s = 0; s < secs; ++s)
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("^C");
            return;
        }
        duetos::sched::SchedSleepTicks(100);
    }
}

[[noreturn]] void CmdShutdownNow()
{
    ConsoleWriteln("SHUTDOWN: flushing storage, then evaluating AML \\_S5 + writing PM1a...");
    duetos::arch::SerialWrite("[shell] user invoked shutdown\n");
    // KernelHalt flushes storage (power/shutdown.h) before the S5
    // write, then falls back to the QEMU PM ports and finally parks
    // the CPU if the firmware does not honour S5.
    duetos::core::KernelHalt();
}

void CmdColor(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("COLOR: USAGE: COLOR FG_HEX [BG_HEX]");
        ConsoleWriteln("  EXAMPLES: COLOR 00FFFF          (cyan on current bg)");
        ConsoleWriteln("            COLOR A0C8FF 101828  (light blue on dark navy)");
        ConsoleWriteln("  SHELL DEFAULTS: COLOR 80F088 181028");
        return;
    }
    u32 fg = 0, bg = 0;
    if (!ParseHex32(argv[1], &fg))
    {
        ConsoleWriteln("COLOR: BAD FG HEX");
        return;
    }
    // Default bg to whatever the shell console is using — we
    // don't expose a getter, so just read a sane fallback:
    // the existing shell bg (dark navy-ish). Users can pass
    // their own.
    bg = 0x00181028;
    if (argc >= 3)
    {
        if (!ParseHex32(argv[2], &bg))
        {
            ConsoleWriteln("COLOR: BAD BG HEX");
            return;
        }
    }
    duetos::drivers::video::ConsoleSetColours(fg, bg);
    ConsoleWriteln("COLOR: UPDATED. NEXT REDRAW USES THE NEW PALETTE.");
}

void CmdRand(u32 argc, char** argv)
{
    // Modes:
    //   rand           - one u64 from the kernel entropy pool
    //   rand N         - N u64s (cap 100)
    //   rand -s        - show entropy-pool stats + current tier
    //   rand -hex N    - N hex bytes (cap 512) on a single line
    // The pool is seeded once at boot by RandomInit; each `rand`
    // call drains fresh bytes (RDSEED/RDRAND/splitmix per tier).
    if (argc >= 2 && argv[1][0] == '-' && argv[1][1] == 's' && argv[1][2] == '\0')
    {
        const auto s = duetos::core::RandomStatsRead();
        const auto t = duetos::core::RandomCurrentTier();
        ConsoleWrite("TIER:          ");
        switch (t)
        {
        case duetos::core::EntropyTier::Rdseed:
            ConsoleWriteln("RDSEED (NIST TRNG)");
            break;
        case duetos::core::EntropyTier::Rdrand:
            ConsoleWriteln("RDRAND (NIST DRBG)");
            break;
        default:
            ConsoleWriteln("splitmix64 (NOT cryptographic)");
            break;
        }
        ConsoleWrite("RDSEED CALLS:  ");
        WriteU64Dec(s.rdseed_calls);
        ConsoleWriteChar('\n');
        ConsoleWrite("RDSEED OKS:    ");
        WriteU64Dec(s.rdseed_successes);
        ConsoleWriteChar('\n');
        ConsoleWrite("RDRAND CALLS:  ");
        WriteU64Dec(s.rdrand_calls);
        ConsoleWriteChar('\n');
        ConsoleWrite("RDRAND OKS:    ");
        WriteU64Dec(s.rdrand_successes);
        ConsoleWriteChar('\n');
        ConsoleWrite("SPLITMIX:      ");
        WriteU64Dec(s.splitmix_calls);
        ConsoleWriteChar('\n');
        ConsoleWrite("BYTES OUT:     ");
        WriteU64Dec(s.bytes_produced);
        ConsoleWriteChar('\n');
        return;
    }
    if (argc >= 3 && argv[1][0] == '-' && argv[1][1] == 'h' && argv[1][2] == 'e' && argv[1][3] == 'x' &&
        argv[1][4] == '\0')
    {
        u32 bytes = 0;
        for (u32 i = 0; argv[2][i] != '\0'; ++i)
        {
            if (argv[2][i] < '0' || argv[2][i] > '9')
            {
                ConsoleWriteln("RAND: BAD COUNT");
                return;
            }
            if (bytes <= 512) // past the cap below already
                bytes = bytes * 10 + u32(argv[2][i] - '0');
        }
        if (bytes > 512)
            bytes = 512;
        u8 buf[512];
        duetos::core::RandomFillBytes(buf, bytes);
        for (u32 i = 0; i < bytes; ++i)
            WriteU64Hex(buf[i], 2);
        ConsoleWriteChar('\n');
        return;
    }
    u32 n = 1;
    if (argc >= 2)
    {
        n = 0;
        for (u32 i = 0; argv[1][i] != '\0'; ++i)
        {
            if (argv[1][i] < '0' || argv[1][i] > '9')
            {
                ConsoleWriteln("RAND: BAD COUNT");
                return;
            }
            if (n <= 100) // past the cap below already
                n = n * 10 + static_cast<u32>(argv[1][i] - '0');
        }
    }
    if (n > 100)
    {
        n = 100;
    }
    for (u32 i = 0; i < n; ++i)
    {
        WriteU64Hex(duetos::core::RandomU64());
        ConsoleWriteChar('\n');
    }
}

void CmdUuid(u32 argc, char** argv)
{
    // Default: one UUID. `uuid N` prints N (cap 20).
    u32 n = 1;
    if (argc >= 2)
    {
        n = 0;
        for (u32 i = 0; argv[1][i] != '\0'; ++i)
        {
            if (argv[1][i] < '0' || argv[1][i] > '9')
            {
                ConsoleWriteln("UUID: BAD COUNT");
                return;
            }
            if (n <= 20) // past the cap below already
                n = n * 10 + u32(argv[1][i] - '0');
        }
    }
    if (n > 20)
        n = 20;
    char buf[37];
    for (u32 i = 0; i < n; ++i)
    {
        const auto u = duetos::core::UuidV4();
        duetos::core::UuidFormat(u, buf);
        ConsoleWriteln(buf);
    }
}

// FNV-1a 32-bit. Fast, no allocation, good enough for shell-level "did this
// file change" sanity. The multiply wraps by design; only this helper is
// exempt from the integer sanitizer, not CmdChecksum.
DUETOS_NO_SANITIZE_UWRAP static u32 Fnv1a32(const char* data, u32 n, u32 h)
{
    for (u32 i = 0; i < n; ++i)
    {
        h ^= static_cast<u8>(data[i]);
        h *= 0x01000193u;
    }
    return h;
}

namespace
{

bool ChecksumChunkCb(const u8* data, u64 len, void* ctx)
{
    auto* h = static_cast<u32*>(ctx);
    *h = Fnv1a32(reinterpret_cast<const char*>(data), static_cast<u32>(len), *h);
    return true;
}

} // namespace

void CmdChecksum(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("CHECKSUM: USAGE: CHECKSUM PATH");
        return;
    }
    u32 h = 0x811c9dc5u; // FNV-1a offset basis
    const ShellReadStatus status = ShellStreamFile(argv[1], &ChecksumChunkCb, &h, ShellLookup::MountTable);
    if (status != ShellReadStatus::Ok)
    {
        ShellReportRead("CHECKSUM", argv[1], status);
        return;
    }
    ConsoleWrite("FNV1A32 ");
    WriteU64Hex(h, 8);
    ConsoleWriteChar(' ');
    ConsoleWriteln(argv[1]);
}

void CmdReset()
{
    // Wipe the console + reprint the boot banner. Same content
    // ShellInit emits; useful when the scrollback is cluttered
    // or the user just switched terminals.
    duetos::drivers::video::ConsoleClear();
    char scratch[duetos::fs::kTmpFsContentMax];
    const u32 n = ReadFileToBuf("/etc/motd", scratch, sizeof(scratch));
    if (n != static_cast<u32>(-1))
    {
        for (u32 i = 0; i < n; ++i)
        {
            ConsoleWriteChar(scratch[i]);
        }
    }
}

void CmdTac(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("TAC: USAGE: TAC PATH");
        return;
    }
    ShellFileBody body;
    ShellLineTable table;
    if (!body.Load("TAC", argv[1], kShellFileMax, ShellLookup::MountTable) ||
        !table.Build("TAC", argv[1], body.Text(), body.Size()))
    {
        return;
    }
    // Print lines in reverse order, each a range inside the body.
    for (u32 i = table.Count(); i > 0; --i)
    {
        if (!ShellPrintBytes(body.Text() + table.Offset(i - 1), table.Length(i - 1)))
        {
            return;
        }
        ConsoleWriteChar('\n');
    }
}

namespace
{

struct NlCtx
{
    u32 line_num;
    bool pending; // the next line's number is not printed yet
};

// Right-align the line number in a 5-col field to match standard `nl` output.
void NlNumber(NlCtx& nl)
{
    char num[10];
    u32 nn = 0;
    u32 v = nl.line_num;
    do
    {
        num[nn++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v > 0);
    for (u32 pad = nn; pad < 5; ++pad)
    {
        ConsoleWriteChar(' ');
    }
    for (u32 k = nn; k > 0; --k)
    {
        ConsoleWriteChar(num[k - 1]);
    }
    ConsoleWrite("  ");
    nl.pending = false;
}

bool NlChunkCb(const u8* data, u64 len, void* ctx)
{
    auto* nl = static_cast<NlCtx*>(ctx);
    for (u64 i = 0; i < len; ++i)
    {
        if (nl->pending)
        {
            NlNumber(*nl);
        }
        ConsoleWriteChar(static_cast<char>(data[i]));
        if (data[i] == '\n')
        {
            ++nl->line_num;
            nl->pending = true;
        }
    }
    return !duetos::drivers::video::ConsoleCaptureFull();
}

} // namespace

void CmdNl(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("NL: USAGE: NL PATH");
        return;
    }
    NlCtx nl{1, true};
    const ShellReadStatus status = ShellStreamFile(argv[1], &NlChunkCb, &nl, ShellLookup::MountTable);
    if (status != ShellReadStatus::Ok)
    {
        ShellReportRead("NL", argv[1], status);
        return;
    }
    if (nl.pending)
    {
        NlNumber(nl);
    }
    ConsoleWriteChar('\n');
}

void CmdRev(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("REV: USAGE: REV PATH");
        return;
    }
    ShellFileBody body;
    if (!body.Load("REV", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const char* scratch = body.Text();
    const u32 n = body.Size();
    u32 start = 0;
    for (u32 i = 0; i <= n; ++i)
    {
        const bool at_end = (i == n);
        if (at_end || scratch[i] == '\n')
        {
            const u32 len = i - start;
            for (u32 k = len; k > 0; --k)
            {
                if ((len - k) % 512 == 0 && ShellStopRequested())
                {
                    return;
                }
                ConsoleWriteChar(scratch[start + k - 1]);
            }
            ConsoleWriteChar('\n');
            start = i + 1;
        }
    }
}

void CmdExpr(u32 argc, char** argv)
{
    if (argc < 4)
    {
        ShellSetExit(2);
        ConsoleWriteln("EXPR: USAGE: EXPR A OP B   (OP = + - * / %)");
        return;
    }
    i64 a = 0, b = 0;
    if (!ParseI64(argv[1], &a) || !ParseI64(argv[3], &b))
    {
        ShellSetExit(2);
        ConsoleWriteln("EXPR: BAD NUMBER");
        return;
    }
    const char* op = argv[2];
    if (op[1] != '\0')
    {
        ShellSetExit(2);
        ConsoleWriteln("EXPR: BAD OPERATOR");
        return;
    }
    i64 r = 0;
    bool overflow = false;
    switch (op[0])
    {
    case '+':
        overflow = __builtin_add_overflow(a, b, &r);
        break;
    case '-':
        overflow = __builtin_sub_overflow(a, b, &r);
        break;
    case '*':
        overflow = __builtin_mul_overflow(a, b, &r);
        break;
    case '/':
        if (b == 0)
        {
            ShellSetExit(2);
            ConsoleWriteln("EXPR: DIVIDE BY ZERO");
            return;
        }
        // INT64_MIN / -1 raises #DE on x86 (signed-overflow) and would
        // panic the kernel — refuse the call instead.
        if (a == static_cast<i64>(0x8000000000000000ULL) && b == -1)
        {
            ShellSetExit(2);
            ConsoleWriteln("EXPR: OVERFLOW");
            return;
        }
        r = a / b;
        break;
    case '%':
        if (b == 0)
        {
            ShellSetExit(2);
            ConsoleWriteln("EXPR: DIVIDE BY ZERO");
            return;
        }
        if (a == static_cast<i64>(0x8000000000000000ULL) && b == -1)
        {
            ShellSetExit(2);
            ConsoleWriteln("EXPR: OVERFLOW");
            return;
        }
        r = a % b;
        break;
    default:
        ShellSetExit(2);
        ConsoleWriteln("EXPR: BAD OPERATOR");
        return;
    }
    if (overflow)
    {
        ShellSetExit(2);
        ConsoleWriteln("EXPR: OVERFLOW");
        return;
    }
    WriteI64Dec(r);
    ConsoleWriteChar('\n');
}

void CmdHexdump(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("HEXDUMP: USAGE: HEXDUMP PATH");
        return;
    }
    ShellFileBody body;
    if (!body.Load("HEXDUMP", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const char* scratch = body.Text();
    const u32 n = body.Size();
    // Classic 16-byte row: "OFFSET  HH HH HH ... HH  |ascii...|".
    for (u32 row = 0; row < n; row += 16)
    {
        if (row % 512 == 0 && ShellStopRequested())
        {
            return;
        }
        WriteU64Hex(row, 8);
        ConsoleWrite("  ");
        for (u32 i = 0; i < 16; ++i)
        {
            if (row + i < n)
            {
                WriteU64Hex(static_cast<u8>(scratch[row + i]), 2);
            }
            else
            {
                ConsoleWrite("  ");
            }
            ConsoleWriteChar(' ');
            if (i == 7)
            {
                ConsoleWriteChar(' ');
            }
        }
        ConsoleWrite(" |");
        for (u32 i = 0; i < 16 && row + i < n; ++i)
        {
            const char c = scratch[row + i];
            ConsoleWriteChar((c >= 0x20 && c <= 0x7E) ? c : '.');
        }
        ConsoleWriteln("|");
    }
}

void CmdStat(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("STAT: USAGE: STAT PATH");
        return;
    }
    const char* path = argv[1];
    // tmpfs first (flat namespace).
    if (const char* tmp_leaf = TmpLeaf(path); tmp_leaf != nullptr && *tmp_leaf != '\0')
    {
        u32 len = 0;
        if (!duetos::fs::TmpFsRead(tmp_leaf, nullptr, &len))
        {
            ConsoleWrite("STAT: NO SUCH FILE: ");
            ConsoleWriteln(path);
            return;
        }
        ConsoleWrite("  PATH:    ");
        ConsoleWriteln(path);
        ConsoleWrite("  TYPE:    FILE (tmpfs, writable)\n");
        ConsoleWrite("  SIZE:    ");
        WriteU64Dec(len);
        ConsoleWriteln(" bytes");
        return;
    }
    const auto* root = duetos::fs::RamfsTrustedRoot();
    const auto* node = duetos::fs::VfsLookup(root, path, 128);
    if (node == nullptr)
    {
        ConsoleWrite("STAT: NO SUCH PATH: ");
        ConsoleWriteln(path);
        return;
    }
    ConsoleWrite("  PATH:    ");
    ConsoleWriteln(path);
    ConsoleWrite("  NAME:    ");
    ConsoleWriteln(node->name[0] != '\0' ? node->name : "/");
    if (node->type == duetos::fs::RamfsNodeType::kDir)
    {
        ConsoleWrite("  TYPE:    DIRECTORY (ramfs, read-only)\n");
        u32 count = 0;
        if (node->children != nullptr)
        {
            while (node->children[count] != nullptr)
                ++count;
        }
        ConsoleWrite("  ENTRIES: ");
        WriteU64Dec(count);
        ConsoleWriteChar('\n');
    }
    else
    {
        ConsoleWrite("  TYPE:    FILE (ramfs, read-only)\n");
        ConsoleWrite("  SIZE:    ");
        WriteU64Dec(node->file_size);
        ConsoleWriteln(" bytes");
    }
}

void CmdCal()
{
    // Print the current month's calendar using RTC for today's
    // date. Simple: build the weekday of the 1st via Zeller,
    // emit a 7-column grid.
    duetos::arch::RtcTime t{};
    duetos::arch::RtcRead(&t);
    static const u8 kDaysPerMonth[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = ((t.year % 4 == 0) && (t.year % 100 != 0)) || (t.year % 400 == 0);
    u32 mlen = kDaysPerMonth[(t.month - 1) % 12];
    if (t.month == 2 && leap)
        mlen = 29;

    // Zeller's congruence gives day-of-week for year/month/day.
    // Classic Gregorian form: h = (q + 13(m+1)/5 + K + K/4 + J/4 + 5J) mod 7
    // where for Jan/Feb treat as month 13/14 of previous year.
    u32 y = t.year, m = t.month;
    if (m < 3)
    {
        m += 12;
        --y;
    }
    const u32 K = y % 100;
    const u32 J = y / 100;
    const u32 h = (1 + (13 * (m + 1)) / 5 + K + K / 4 + J / 4 + 5 * J) % 7;
    // h: 0=Sat, 1=Sun, 2=Mon, ..., 6=Fri — remap to Sun=0.
    const u32 dow_first = (h + 6) % 7;

    static const char* const kMonths[] = {"January", "February", "March",     "April",   "May",      "June",
                                          "July",    "August",   "September", "October", "November", "December"};
    ConsoleWrite("        ");
    ConsoleWrite(kMonths[(t.month - 1) % 12]);
    ConsoleWriteChar(' ');
    WriteU64Dec(t.year);
    ConsoleWriteChar('\n');
    ConsoleWriteln("Su Mo Tu We Th Fr Sa");
    for (u32 i = 0; i < dow_first; ++i)
    {
        ConsoleWrite("   ");
    }
    for (u32 day = 1; day <= mlen; ++day)
    {
        if (day == t.day)
        {
            ConsoleWriteChar('*');
        }
        else
        {
            ConsoleWriteChar(day < 10 ? ' ' : static_cast<char>('0' + day / 10));
        }
        if (day < 10)
        {
            ConsoleWriteChar(static_cast<char>('0' + day));
        }
        else
        {
            ConsoleWriteChar(day == t.day ? static_cast<char>('0' + day % 10) : static_cast<char>('0' + day % 10));
        }
        if (((day + dow_first) % 7) == 0)
        {
            ConsoleWriteChar('\n');
        }
        else
        {
            ConsoleWriteChar(' ');
        }
    }
    ConsoleWriteChar('\n');
}

void CmdBeep(u32 argc, char** argv)
{
    u32 freq = 1000; // default 1 kHz
    u32 ms = 200;    // default 200 ms
    if (argc >= 2)
    {
        u16 f = 0;
        if (!ParseU16Decimal(argv[1], &f))
        {
            ConsoleWriteln("BEEP: frequency must be decimal");
            return;
        }
        freq = f;
    }
    if (argc >= 3)
    {
        u16 d = 0;
        if (!ParseU16Decimal(argv[2], &d))
        {
            ConsoleWriteln("BEEP: duration must be decimal ms");
            return;
        }
        ms = d;
    }
    if (!duetos::drivers::audio::PcSpeakerBeep(freq, ms))
    {
        ConsoleWriteln("BEEP: frequency out of PIT divider range (20..1193181)");
        return;
    }
    ConsoleWrite("BEEP: ");
    WriteU64Dec(freq);
    ConsoleWrite(" Hz for ");
    WriteU64Dec(ms);
    ConsoleWriteln(" ms");
}

/// The narrator without the Settings window: on / off, how fast and how loud
/// it speaks, and a sentence to hear the result.
void CmdNarrator(u32 argc, char** argv)
{
    namespace speech = duetos::accessibility::speech;
    const char* sub = argc >= 2 ? argv[1] : "";
    u16 value = 0;
    bool usage = false;
    if (StrEq(sub, "on"))
    {
        // Same two switches as the Settings toggle: the utterance queue and
        // the narrator's output.
        duetos::accessibility::GlobalA11yCompositor().SetScreenReaderEnabled(true);
        duetos::i18n::UiSetNarratorOutputEnabled(true);
    }
    else if (StrEq(sub, "off"))
    {
        duetos::i18n::UiSetNarratorOutputEnabled(false);
    }
    else if (StrEq(sub, "test"))
    {
        if (!duetos::i18n::UiNarratorOutputEnabled())
        {
            ConsoleWriteln("NARRATOR: OFF (TURN IT ON WITH: narrator on)");
            return;
        }
        (void)duetos::accessibility::GlobalA11yCompositor().Announce("This is the DuetOS narrator, version 1.",
                                                                     duetos::accessibility::LivePoliteness::Polite);
        (void)duetos::i18n::UiDrainNarrationsToCue(true);
    }
    else if (StrEq(sub, "rate") && argc >= 3 && ParseU16Decimal(argv[2], &value))
    {
        usage = value < speech::kSpeechRateMinPct || value > speech::kSpeechRateMaxPct;
        if (!usage)
        {
            speech::SpeechSetRate(value);
        }
    }
    else if (StrEq(sub, "volume") && argc >= 3 && ParseU16Decimal(argv[2], &value))
    {
        usage = value > 100u;
        if (!usage)
        {
            speech::SpeechSetVolume(value);
        }
    }
    else
    {
        usage = argc >= 2;
    }
    if (usage)
    {
        ConsoleWriteln("USAGE: narrator [on|off|test|rate 50..300|volume 0..100]");
        return;
    }
    ConsoleWrite("NARRATOR: ");
    ConsoleWrite(duetos::i18n::UiNarratorOutputEnabled() ? "ON" : "OFF");
    ConsoleWrite("  RATE ");
    WriteU64Dec(speech::SpeechRate());
    ConsoleWrite("%  VOLUME ");
    WriteU64Dec(speech::SpeechVolume());
    ConsoleWriteln("%");
}

void CmdSeq(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("SEQ: USAGE: SEQ N");
        return;
    }
    u32 n = 0;
    for (u32 i = 0; argv[1][i] != '\0'; ++i)
    {
        if (argv[1][i] < '0' || argv[1][i] > '9')
        {
            ConsoleWriteln("SEQ: BAD NUMBER");
            return;
        }
        u64 wide = n;
        if (!AccumulateDigit(&wide, 10, static_cast<u64>(argv[1][i] - '0'), 0xFFFFFFFFull))
        {
            ConsoleWriteln("SEQ: BAD NUMBER");
            return;
        }
        n = static_cast<u32>(wide);
    }
    // Uncapped; check the Ctrl+C flag every iteration. The interrupt
    // latch is cleared on consume, so a second command after ^C
    // runs normally.
    for (u64 i = 1; i <= n; ++i) // u64: n may be the largest u32
    {
        if (ShellInterruptRequested())
        {
            ConsoleWriteln("^C");
            return;
        }
        WriteU64Dec(i);
        ConsoleWriteChar('\n');
    }
}

void CmdDmesg(u32 argc, char** argv)
{
    // Optional first arg picks the minimum severity. Matches the
    // single-letter `loglevel` command ("t" / "d" / "i" / "w" / "e").
    // Default (no arg) shows every entry. Special: `dmesg c` clears
    // the ring.
    duetos::core::LogLevel min_level = duetos::core::LogLevel::Trace;
    const char* banner_suffix = "";
    if (argc >= 2 && argv[1] != nullptr && argv[1][0] != 0)
    {
        const char c = argv[1][0];
        if (c == 'c' || c == 'C')
        {
            duetos::core::ClearLogRing();
            ConsoleWriteln("-- KERNEL LOG RING CLEARED --");
            return;
        }
        if (c == 'f' || c == 'F')
        {
            // File mode: stream the on-disk KERNEL.LOG instead
            // of the in-memory ring. KERNEL.LOG is now the
            // catch-all aggregate for lines whose subsystem
            // didn't map to a specific area; per-subsystem
            // chatter (NET.LOG, USB.LOG, FS.LOG, …) lives in
            // its own file and is best inspected with
            // `cat <AREA>.LOG`.
            namespace fat = duetos::fs::fat32;
            duetos::core::KlogPersistFlush();
            const fat::Volume* v = fat::Fat32Volume(0);
            if (v == nullptr)
            {
                ConsoleWriteln("DMESG: FAT32 NOT MOUNTED");
                return;
            }
            fat::DirEntry e;
            if (!fat::Fat32LookupPath(v, "KERNEL.LOG", &e))
            {
                ConsoleWriteln("DMESG: KERNEL.LOG NOT FOUND (per-area logs may still exist; try CAT <AREA>.LOG)");
                return;
            }
            ConsoleWriteln("-- KERNEL.LOG (FAT32, general bucket; per-area logs in <AREA>.LOG) --");
            bool stopped = false;
            (void)ShellStreamFat32(
                v, &e,
                [](const u8* data, u64 len, void*)
                {
                    for (u64 i = 0; i < len; ++i)
                    {
                        ConsoleWriteChar(static_cast<char>(data[i]));
                    }
                    return !duetos::drivers::video::ConsoleCaptureFull();
                },
                nullptr, &stopped);
            return;
        }
        switch (c)
        {
        case 't':
        case 'T':
            min_level = duetos::core::LogLevel::Trace;
            banner_suffix = " [FILTER: T+]";
            break;
        case 'd':
        case 'D':
            min_level = duetos::core::LogLevel::Debug;
            banner_suffix = " [FILTER: D+]";
            break;
        case 'i':
        case 'I':
            min_level = duetos::core::LogLevel::Info;
            banner_suffix = " [FILTER: I+]";
            break;
        case 'w':
        case 'W':
            min_level = duetos::core::LogLevel::Warn;
            banner_suffix = " [FILTER: W+]";
            break;
        case 'e':
        case 'E':
            min_level = duetos::core::LogLevel::Error;
            banner_suffix = " [FILTER: E ONLY]";
            break;
        default:
            ConsoleWriteln("DMESG: USE [T|D|I|W|E] (severity) OR [C] (clear ring)");
            return;
        }
    }
    ConsoleWrite("-- KERNEL LOG RING (OLDEST FIRST)");
    ConsoleWriteln(banner_suffix);
    duetos::core::DumpLogRingToFiltered([](const char* s) { ConsoleWrite(s); }, min_level);
}

void CmdStats()
{
    const auto s = duetos::sched::SchedStatsRead();
    ConsoleWrite("CONTEXT SWITCHES ");
    WriteU64Dec(s.context_switches);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS LIVE       ");
    WriteU64Dec(s.tasks_live);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS SLEEPING   ");
    WriteU64Dec(s.tasks_sleeping);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS BLOCKED    ");
    WriteU64Dec(s.tasks_blocked);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS CREATED    ");
    WriteU64Dec(s.tasks_created);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS EXITED     ");
    WriteU64Dec(s.tasks_exited);
    ConsoleWriteChar('\n');
    ConsoleWrite("TASKS REAPED     ");
    WriteU64Dec(s.tasks_reaped);
    ConsoleWriteChar('\n');
}

// man NAME: the long page /etc/man/NAME when one exists, else the command
// table's usage row for NAME (so every dispatched command answers `man`).
// $? = 2 with no name, 1 for a name that is neither a page nor a command.
// NAME is a leaf: one holding '/' or a leading '.', or too long for the
// path buffer, is refused instead of being cut short and read as some
// other file.
void CmdMan(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ShellSetExit(2);
        ConsoleWriteln("MAN: MISSING COMMAND NAME");
        ConsoleWriteln("MAN: TRY `help` FOR THE COMMAND GROUPS");
        return;
    }
    const char* name = argv[1];

    char path[64];
    const char prefix[] = "/etc/man/";
    u32 o = 0;
    for (; prefix[o] != '\0'; ++o)
    {
        path[o] = prefix[o];
    }
    bool leaf_ok = name[0] != '\0' && name[0] != '.';
    for (u32 i = 0; leaf_ok && name[i] != '\0'; ++i)
    {
        if (name[i] == '/' || o + 1 >= sizeof(path))
        {
            leaf_ok = false;
            break;
        }
        path[o++] = name[i];
    }
    path[o] = '\0';
    // "." is the one command whose name starts with a dot; it has no page.
    const ShellCommandInfo* info = ShellCommandFind(name);

    if (leaf_ok)
    {
        u8 last = 0;
        const ShellReadStatus status = ShellStreamFile(
            path,
            [](const u8* data, u64 len, void* cx) -> bool
            {
                for (u64 i = 0; i < len; ++i)
                {
                    ConsoleWriteChar(static_cast<char>(data[i]));
                }
                if (len > 0)
                {
                    *static_cast<u8*>(cx) = data[len - 1];
                }
                return !duetos::drivers::video::ConsoleCaptureFull();
            },
            &last, ShellLookup::MountTable);
        if (status == ShellReadStatus::Ok)
        {
            if (last != '\n')
            {
                ConsoleWriteChar('\n');
            }
            return;
        }
        // No page: the usage line below. A page that cannot be read says so.
        if (status != ShellReadStatus::NotFound)
        {
            ShellReportRead("MAN", path, status);
            return;
        }
    }
    if (info != nullptr)
    {
        ShellWriteCommandUsage(*info);
        return;
    }
    ShellSetExit(1);
    if (leaf_ok)
    {
        ConsoleWrite("MAN: NO PAGE FOR: ");
        ConsoleWriteln(name);
    }
    else
    {
        ConsoleWriteln("MAN: NOT A COMMAND NAME");
    }
    ConsoleWriteln("MAN: TRY `help` FOR THE COMMAND GROUPS, `help -k WORD` TO SEARCH");
    ConsoleWriteln("MAN: OR `ls /etc/man` FOR THE LONG PAGES");
}

} // namespace duetos::core::shell::internal
