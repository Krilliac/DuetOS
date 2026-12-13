#include "apps/dbg_internal.h"

#include "apps/dbg_core.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "debug/breakpoints.h"
#include "debug/disasm.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/widget_group.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "security/auth.h"
#include "util/types.h"

/*
 * DuetOS — debugger paint code.
 *
 * Receives the client-area rect from the compositor's content-
 * draw callback, walks the active tab's data via dbg_core, and
 * blits into the framebuffer with FramebufferDrawString +
 * FramebufferFillRect. Read-only — every state read goes through
 * `internal::g_state` (declared in `dbg_internal.h`).
 */

namespace duetos::apps::dbg::render
{

namespace
{

using duetos::drivers::video::ChromeTextRole;
using duetos::drivers::video::ChromeTextWeight;
using duetos::drivers::video::ThemeCurrent;
using duetos::drivers::video::app_widgets::AppLabel;
using duetos::drivers::video::app_widgets::Compose;
using duetos::drivers::video::app_widgets::MakeWidgetGroup;
using duetos::drivers::video::app_widgets::Rect;

// 8x8 glyphs. The framebuffer renderer scales 1x by default.
constexpr u32 kRowPx = internal::kDbgRowPx;
constexpr u32 kTabBarH = internal::kDbgTabBarH;
constexpr u32 kStatusBarH = internal::kDbgStatusBarH;
constexpr u32 kDbgChromeHeaderH = internal::kDbgChromeHeaderH;

// ---------------------------------------------------------------
// Pass D chrome: DEBUGGER window. Header (Title Bold) label.
// The carve-outs that STAY RAW are deliberate: a debugger has
// to keep working when half the kernel is wedged, so the
// existing TabBar (RenderTabBar), the StatusBar
// (RenderStatusBar), and every per-tab content renderer
// (RenderProcesses / RenderMemory / RenderRegs /
// RenderBreakpoints / RenderWatch / RenderScan / RenderDisasm /
// RenderSystem / RenderSymbols / RenderThreads) all stay raw
// FramebufferDrawString + FramebufferFillRect calls — those
// surfaces have to be paintable when a slab is corrupt, when
// the heap is mid-rebalance, when AppLabel's compositor wiring
// has tripped. The chrome label is purely additive: a header
// strip above the tab bar that names the app so it's
// recognisable at a glance + smoke-proves the AppLabel stack
// can paint into the debugger's window without crashing.

constinit char g_dbg_header[16] = "DBG";

constinit auto g_dbg_chrome = MakeWidgetGroup(AppLabel{});

constinit bool g_dbg_chrome_bound = false;
constinit bool g_dbg_render_self_test_passed = false;

AppLabel& DbgHeader()
{
    return g_dbg_chrome.chain.head;
}

void BindDbgChromeOnce()
{
    if (g_dbg_chrome_bound)
        return;
    g_dbg_chrome_bound = true;

    // Match the existing raw paint palette so a clean theme
    // doesn't suddenly recolour just the header strip. kBgClient
    // is the debugger's near-black ground; kFgAccent is the cyan
    // tab-active ink already used by the per-tab headings.
    AppLabel& h = DbgHeader();
    h.text = g_dbg_header;
    h.role = ChromeTextRole::Title;
    h.weight = ChromeTextWeight::Bold;
    h.fg_rgb = 0x60E0FFU; // kFgAccent
    h.bg_rgb = 0x101418U; // kBgClient
    h.align_left = true;
}

void RebindDbgChromeBounds(u32 cx, u32 cy, u32 cw)
{
    DbgHeader().bounds = Rect{cx, cy, cw, kDbgChromeHeaderH};
}

// Theme palette — picked to match DuetOS' Slate-10 default.
constexpr u32 kBgClient = 0x101418;
constexpr u32 kBgTab = 0x202830;
constexpr u32 kBgTabActive = 0x405060;
constexpr u32 kFgText = 0xC0C8D0;
constexpr u32 kFgAccent = 0x60E0FF;
constexpr u32 kFgWarn = 0xFFA060;

void DrawHexU64(u32 x, u32 y, u64 v, u32 fg, u32 bg)
{
    static const char kHex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = kHex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = 0;
    duetos::drivers::video::FramebufferDrawString(x, y, buf, fg, bg);
}

void DrawDecU64(u32 x, u32 y, u64 v, u32 fg, u32 bg)
{
    char buf[24];
    if (v == 0)
    {
        buf[0] = '0';
        buf[1] = 0;
    }
    else
    {
        char tmp[24];
        u32 n = 0;
        while (v != 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        u32 w = 0;
        while (n > 0 && w + 1 < sizeof(buf))
            buf[w++] = tmp[--n];
        buf[w] = 0;
    }
    duetos::drivers::video::FramebufferDrawString(x, y, buf, fg, bg);
}

void RenderTabBar(u32 x, u32 y, u32 w, Tab active)
{
    duetos::drivers::video::FramebufferFillRect(x, y, w, kTabBarH, kBgTab);
    static const char* const kLabels[] = {
        "1Proc", "2Mem", "3Regs", "4BP", "5Watch", "6Scan", "7Disas", "8Sys", "9Sym", "0Thrd",
    };
    constexpr u32 kTabCount = static_cast<u32>(Tab::Count);
    const u32 tab_w = w / kTabCount;
    if (tab_w <= 1)
        return;
    const u32 max_chars = (tab_w > 4) ? ((tab_w - 4) / 8u) : 0u;
    for (u32 i = 0; i < kTabCount; ++i)
    {
        const u32 tx = x + i * tab_w;
        const u32 bg = (i == static_cast<u32>(active)) ? kBgTabActive : kBgTab;
        duetos::drivers::video::FramebufferFillRect(tx, y, tab_w - 1, kTabBarH, bg);
        if (max_chars > 0)
        {
            char clipped[12];
            u32 len = 0;
            const char* src = kLabels[i];
            while (len < max_chars && len + 1 < sizeof(clipped) && src[len] != '\0')
            {
                clipped[len] = src[len];
                ++len;
            }
            clipped[len] = '\0';
            duetos::drivers::video::FramebufferDrawString(tx + 2, y + 5, clipped, kFgText, bg);
        }
    }
}

void RenderStatusBar(u32 x, u32 y, u32 w)
{
    duetos::drivers::video::FramebufferFillRect(x, y, w, kStatusBarH, kBgTab);
    duetos::drivers::video::FramebufferDrawString(x + 4, y + 2, "TAB:nav  ESC:release  j/k:scroll  Enter:pick", kFgText,
                                                  kBgTab);
}

void RenderProcesses(u32 x, u32 y, u32 w, u32 h)
{
    duetos::drivers::video::FramebufferDrawString(x, y, "PID  STATE  TICKS       NAME", kFgAccent, kBgClient);
    core::ProcInfo rows[64];
    const u64 n = core::EnumerateProcesses(rows, 64);
    const u32 max_visible = (h - kRowPx) / kRowPx;
    const u32 sel = internal::g_state.proc_scroll_rows;

    // Row 0 is always the <kernel> pseudo-target — selecting it via
    // Enter sets `current_pid = kKernelPid`, which makes Memory /
    // Disasm / Scan read kernel addresses directly.
    {
        const u32 ry = y + kRowPx;
        const u32 bg = (sel == 0) ? kBgTabActive : kBgClient;
        duetos::drivers::video::FramebufferFillRect(x, ry, w, kRowPx, bg);
        duetos::drivers::video::FramebufferDrawString(x, ry, "<k>  KRNL   <static>    <kernel>", kFgAccent, bg);
    }

    for (u32 i = 0; i < n && (i + 1) < max_visible; ++i)
    {
        const u32 ry = y + (i + 2) * kRowPx;
        const u32 bg = ((i + 1) == sel) ? kBgTabActive : kBgClient;
        duetos::drivers::video::FramebufferFillRect(x, ry, w, kRowPx, bg);
        DrawDecU64(x, ry, rows[i].pid, kFgText, bg);
        const char* st = "?";
        switch (rows[i].state)
        {
        case 0:
            st = "run ";
            break;
        case 3:
            st = "zomb";
            break;
        }
        duetos::drivers::video::FramebufferDrawString(x + 40, ry, st, kFgText, bg);
        DrawDecU64(x + 88, ry, rows[i].ticks_used, kFgText, bg);
        duetos::drivers::video::FramebufferDrawString(x + 200, ry, rows[i].name, kFgText, bg);
    }
}

void RenderMemory(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "ADDRESS           BYTES", kFgAccent, kBgClient);
    if (internal::g_state.current_pid == 0 && internal::g_state.mem_cursor_va == 0)
    {
        duetos::drivers::video::FramebufferDrawString(
            x, y + kRowPx * 2, "Pick a target in Procs (1): <kernel> or a process row.", kFgWarn, kBgClient);
        return;
    }
    const u64 base = internal::g_state.mem_cursor_va;
    const u32 max_visible = (h - kRowPx) / kRowPx;
    u8 buf[16];
    for (u32 i = 0; i < max_visible; ++i)
    {
        const u64 row_va = base + static_cast<u64>(i) * 16;
        const u32 ry = y + (i + 1) * kRowPx;
        DrawHexU64(x, ry, row_va, kFgText, kBgClient);
        const u64 got = core::ReadMem(internal::g_state.current_pid, row_va, buf, 16);
        if (got == 0)
        {
            duetos::drivers::video::FramebufferDrawString(x + 156, ry, "<unmapped>", kFgWarn, kBgClient);
            continue;
        }
        char hex_text[64] = {0};
        u32 hp = 0;
        static const char kHex[] = "0123456789abcdef";
        for (u64 b = 0; b < got && hp + 4 < sizeof(hex_text); ++b)
        {
            hex_text[hp++] = kHex[(buf[b] >> 4) & 0xF];
            hex_text[hp++] = kHex[buf[b] & 0xF];
            hex_text[hp++] = ' ';
        }
        hex_text[hp] = 0;
        duetos::drivers::video::FramebufferDrawString(x + 156, ry, hex_text, kFgText, kBgClient);
    }
}

void RenderRegs(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "TRAP FRAME (suspended task)", kFgAccent, kBgClient);
    debug::BreakpointId bp_id = internal::g_state.active_bp;
    arch::TrapFrame f{};
    bool have_frame = (bp_id.value != 0) && core::RegsRead(bp_id, &f);
    if (!have_frame)
    {
        // Auto-select the first suspended breakpoint so the Regs tab works
        // immediately whenever any breakpoint has parked a task.
        debug::BpInfo infos[16];
        const usize n = core::ListBp(infos, 16);
        for (usize i = 0; i < n; ++i)
        {
            if (infos[i].is_stopped && core::RegsRead(infos[i].id, &f))
            {
                bp_id = infos[i].id;
                have_frame = true;
                break;
            }
        }
    }
    if (!have_frame)
    {
        duetos::drivers::video::FramebufferDrawString(x, y + kRowPx * 2,
                                                      bp_id.value == 0
                                                          ? "No breakpoint suspended a task. Set one in the BP tab."
                                                          : "Active BP has no parked task.",
                                                      kFgWarn, kBgClient);
        return;
    }
    struct R
    {
        const char* n;
        u64 v;
    };
    const R rs[] = {{"rax", f.rax}, {"rbx", f.rbx}, {"rcx", f.rcx}, {"rdx", f.rdx}, {"rsi", f.rsi}, {"rdi", f.rdi},
                    {"rbp", f.rbp}, {"rsp", f.rsp}, {"r8 ", f.r8},  {"r9 ", f.r9},  {"r10", f.r10}, {"r11", f.r11},
                    {"r12", f.r12}, {"r13", f.r13}, {"r14", f.r14}, {"r15", f.r15}, {"rip", f.rip}, {"flg", f.rflags}};
    const u32 max_rows = (h > kRowPx) ? (h - kRowPx) / kRowPx : 0;
    for (u32 i = 0; i < sizeof(rs) / sizeof(rs[0]); ++i)
    {
        const u32 col = i & 1;
        const u32 row = i / 2;
        if (row >= max_rows)
            break;
        const u32 cx = x + col * 240;
        const u32 cy = y + (row + 1) * kRowPx;
        duetos::drivers::video::FramebufferDrawString(cx, cy, rs[i].n, kFgAccent, kBgClient);
        DrawHexU64(cx + 32, cy, rs[i].v, kFgText, kBgClient);
    }
}

void RenderBreakpoints(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "ID   KIND   ADDRESS           HITS  STATE", kFgAccent,
                                                  kBgClient);
    debug::BpInfo infos[16];
    const u64 n = core::ListBp(infos, 16);
    const u32 max_visible = (h - kRowPx) / kRowPx;
    if (n == 0)
    {
        duetos::drivers::video::FramebufferDrawString(
            x, y + kRowPx * 2, "No breakpoints. Use 'dbg bp add ...' from the shell.", kFgText, kBgClient);
        return;
    }
    for (u32 i = 0; i < n && i < max_visible; ++i)
    {
        const u32 ry = y + (i + 1) * kRowPx;
        DrawDecU64(x, ry, infos[i].id.value, kFgText, kBgClient);
        const char* kind = "?";
        switch (infos[i].kind)
        {
        case debug::BpKind::Software:
            kind = "sw";
            break;
        case debug::BpKind::HwExecute:
            kind = "hwx";
            break;
        case debug::BpKind::HwWrite:
            kind = "hww";
            break;
        case debug::BpKind::HwReadWrite:
            kind = "hwrw";
            break;
        }
        duetos::drivers::video::FramebufferDrawString(x + 36, ry, kind, kFgText, kBgClient);
        DrawHexU64(x + 80, ry, infos[i].address, kFgText, kBgClient);
        DrawDecU64(x + 240, ry, infos[i].hit_count, kFgText, kBgClient);
        const char* state = infos[i].is_stopped ? "STOP" : "live";
        duetos::drivers::video::FramebufferDrawString(x + 304, ry, state, infos[i].is_stopped ? kFgWarn : kFgText,
                                                      kBgClient);
    }
}

void RenderWatch(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "NAME              VALUE", kFgAccent, kBgClient);
    const u32 max_visible = (h > kRowPx) ? (h - kRowPx) / kRowPx : 0;
    u32 visible = 0;
    for (u32 i = 0; i < core::kWatchMax && visible < max_visible; ++i)
    {
        core::WatchEntry e{};
        if (!core::WatchSnapshot(i, &e))
            continue;
        const u32 ry = y + (visible + 1) * kRowPx;
        duetos::drivers::video::FramebufferDrawString(x, ry, e.name, kFgText, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 144, ry, e.value, kFgAccent, kBgClient);
        ++visible;
    }
    if (visible == 0)
    {
        duetos::drivers::video::FramebufferDrawString(
            x, y + kRowPx * 2, "No watches. 'dbg watch add <pid> <addr> <type> <name>'", kFgText, kBgClient);
    }
}

void RenderScan(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    (void)h;
    duetos::drivers::video::FramebufferDrawString(x, y, "BYTE-PATTERN SCAN", kFgAccent, kBgClient);
    duetos::drivers::video::FramebufferDrawString(
        x, y + kRowPx * 2, "Run from the kernel shell: 'dbg scan <pid> <hexbytes>'.", kFgText, kBgClient);
    duetos::drivers::video::FramebufferDrawString(
        x, y + kRowPx * 3, "Result table is rendered there; this tab is a stub for v0.", kFgText, kBgClient);
}

void RenderDisasm(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "DISASSEMBLY", kFgAccent, kBgClient);
    debug::disasm::DecodedInsn rows[32];
    const u64 n = core::DisasmRows(internal::g_state.current_pid, internal::g_state.mem_cursor_va, rows, 32);
    const u32 max_visible = (h - kRowPx) / kRowPx;
    if (n == 0)
    {
        duetos::drivers::video::FramebufferDrawString(
            x, y + kRowPx * 2, "<unmapped — pick a target in Procs (1) and set a cursor>", kFgWarn, kBgClient);
        return;
    }
    for (u32 i = 0; i < n && i < max_visible; ++i)
    {
        const u32 ry = y + (i + 1) * kRowPx;
        DrawHexU64(x, ry, rows[i].addr, kFgText, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 156, ry, rows[i].bytes_text, kFgText, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 348, ry, rows[i].mnemonic, kFgAccent, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 412, ry, rows[i].operands, kFgText, kBgClient);
    }
}

void RenderSystem(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "SYSTEM OVERVIEW", kFgAccent, kBgClient);
    core::KernelOverview kov{};
    core::GetKernelOverview(&kov);

    struct Row
    {
        const char* label;
        u64 value;
        bool hex;
    };
    const Row rows[] = {
        {"heap.pool   ", kov.heap_pool_bytes, true},
        {"heap.used   ", kov.heap_used_bytes, true},
        {"heap.free   ", kov.heap_free_bytes, true},
        {"heap.allocs ", kov.heap_alloc_count, false},
        {"heap.frees  ", kov.heap_free_count, false},
        {"heap.maxrun ", kov.heap_largest_free_run, true},
        {"sched.cswch ", kov.sched_context_switches, false},
        {"sched.live  ", kov.sched_tasks_live, false},
        {"sched.sleep ", kov.sched_tasks_sleeping, false},
        {"sched.block ", kov.sched_tasks_blocked, false},
        {"sched.crted ", kov.sched_tasks_created, false},
        {"sched.exit  ", kov.sched_tasks_exited, false},
        {"sched.reap  ", kov.sched_tasks_reaped, false},
        {"sched.ticks ", kov.sched_total_ticks, false},
        {"sched.idle  ", kov.sched_idle_ticks, false},
        {"sym.count   ", kov.symbol_count, false},
        {"text.start  ", kov.text_start, true},
        {"text.end    ", kov.text_end, true},
    };
    const u32 max_rows = (h > kRowPx) ? (h - kRowPx) / kRowPx : 0;
    for (u32 i = 0; i < sizeof(rows) / sizeof(rows[0]) && i < max_rows; ++i)
    {
        const u32 ry = y + (i + 1) * kRowPx;
        duetos::drivers::video::FramebufferDrawString(x, ry, rows[i].label, kFgAccent, kBgClient);
        if (rows[i].hex)
        {
            DrawHexU64(x + 96, ry, rows[i].value, kFgText, kBgClient);
        }
        else
        {
            DrawDecU64(x + 96, ry, rows[i].value, kFgText, kBgClient);
        }
    }
}

void RenderSymbols(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "ADDRESS           SIZE   NAME", kFgAccent, kBgClient);
    const u32 max_visible = (h - kRowPx) / kRowPx;
    core::SymbolRow rows[64];
    const u32 cap = max_visible < 64 ? max_visible : 64;
    const u64 n = core::EnumerateSymbols(rows, cap, internal::g_state.disasm_scroll_rows, nullptr);
    if (n == 0)
    {
        duetos::drivers::video::FramebufferDrawString(
            x, y + kRowPx * 2,
            "Symbol table empty — stage-1 build, or filter excluded everything. "
            "Use 'dbg syms <substring>' to filter.",
            kFgWarn, kBgClient);
        return;
    }
    for (u32 i = 0; i < n; ++i)
    {
        const u32 ry = y + (i + 1) * kRowPx;
        DrawHexU64(x, ry, rows[i].addr, kFgText, kBgClient);
        DrawDecU64(x + 156, ry, rows[i].size, kFgText, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 220, ry, rows[i].name, kFgAccent, kBgClient);
    }
}

void RenderThreads(u32 x, u32 y, u32 w, u32 h)
{
    (void)w;
    duetos::drivers::video::FramebufferDrawString(x, y, "TID  STATE   PRI  TICKS         RUN  NAME", kFgAccent,
                                                  kBgClient);
    core::ThreadInfo rows[64];
    const u64 n = core::EnumerateThreads(rows, 64);
    const u32 max_visible = (h - kRowPx) / kRowPx;
    if (n == 0)
    {
        duetos::drivers::video::FramebufferDrawString(x, y + kRowPx * 2, "No threads — early boot?", kFgWarn,
                                                      kBgClient);
        return;
    }
    for (u32 i = 0; i < n && i < max_visible; ++i)
    {
        const u32 ry = y + (i + 1) * kRowPx;
        DrawDecU64(x, ry, rows[i].tid, kFgText, kBgClient);
        const char* st = "?";
        switch (rows[i].state)
        {
        case 0:
            st = "ready ";
            break;
        case 1:
            st = "RUN   ";
            break;
        case 2:
            st = "sleep ";
            break;
        case 3:
            st = "block ";
            break;
        case 4:
            st = "DEAD  ";
            break;
        }
        duetos::drivers::video::FramebufferDrawString(x + 40, ry, st, rows[i].is_running ? kFgAccent : kFgText,
                                                      kBgClient);
        DrawDecU64(x + 100, ry, rows[i].priority, kFgText, kBgClient);
        DrawDecU64(x + 140, ry, rows[i].ticks_run, kFgText, kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 240, ry, rows[i].is_running ? "*" : " ", kFgAccent,
                                                      kBgClient);
        duetos::drivers::video::FramebufferDrawString(x + 264, ry, rows[i].name, kFgText, kBgClient);
    }
}

} // namespace

void Paint(u32 x, u32 y, u32 w, u32 h, void* cookie)
{
    (void)cookie;
    if (w < 80 || h < (kDbgChromeHeaderH + kTabBarH + kStatusBarH + kRowPx * 4))
        return;
    duetos::drivers::video::FramebufferFillRect(x, y, w, h, kBgClient);

    // Defense-in-depth RBAC gate: never render KASLR bases, kernel .symtab,
    // process/thread tables, or memory contents for a non-admin GUI session.
    if (!duetos::core::AuthLocalConsoleIsAdmin())
    {
        duetos::drivers::video::FramebufferDrawString(x + 8, y + 16, "ACCESS DENIED", kFgWarn, kBgClient);
        duetos::drivers::video::FramebufferDrawString(
            x + 8, y + 32, "DuetOS Debugger requires administrator privileges.", kFgText, kBgClient);
        return;
    }

    // Pass D chrome: header strip above the tab bar. Carve-out
    // anchors below (tab bar, status bar, per-tab content all
    // shift down by kDbgChromeHeaderH so they stay non-
    // overlapping with the chrome label band).
    BindDbgChromeOnce();
    RebindDbgChromeBounds(x + 4U, y, (w > 4U) ? w - 4U : w);
    {
        Compose ctx{};
        g_dbg_chrome.PaintAll(ctx);
    }

    RenderTabBar(x, y + kDbgChromeHeaderH, w, internal::g_state.current_tab);

    const u32 cy = y + kDbgChromeHeaderH + kTabBarH + 2;
    const u32 ch = h - kDbgChromeHeaderH - kTabBarH - kStatusBarH - 4;
    switch (internal::g_state.current_tab)
    {
    case Tab::Processes:
        RenderProcesses(x + 4, cy, w - 8, ch);
        break;
    case Tab::Memory:
        RenderMemory(x + 4, cy, w - 8, ch);
        break;
    case Tab::Regs:
        RenderRegs(x + 4, cy, w - 8, ch);
        break;
    case Tab::Breakpoints:
        RenderBreakpoints(x + 4, cy, w - 8, ch);
        break;
    case Tab::Watch:
        RenderWatch(x + 4, cy, w - 8, ch);
        break;
    case Tab::Scan:
        RenderScan(x + 4, cy, w - 8, ch);
        break;
    case Tab::Disasm:
        RenderDisasm(x + 4, cy, w - 8, ch);
        break;
    case Tab::System:
        RenderSystem(x + 4, cy, w - 8, ch);
        break;
    case Tab::Symbols:
        RenderSymbols(x + 4, cy, w - 8, ch);
        break;
    case Tab::Threads:
        RenderThreads(x + 4, cy, w - 8, ch);
        break;
    default:
        break;
    }

    RenderStatusBar(x, y + h - kStatusBarH, w);
}

void DbgRenderSelfTest()
{
    using duetos::arch::SerialWrite;
    bool ok = true;

    // Pass D chrome — bind + paint the header AppLabel on a
    // synthetic (700x500) client rect (matches the live
    // debugger window size DbgInit registers) and confirm the
    // buffer is non-empty + the label.text pointer is bound.
    // Bind + rebind only — NOT PaintAll. Under TTF themes (duet*)
    // AppLabel::PaintSelf routes into TtfDrawString ->
    // CompositeCoverage -> FramebufferBlendFill at the synthetic
    // (0,0) origin and races the compositor lock before the WM is
    // online (silent boot halt). The carve-outs (tab bar + status
    // bar + per-tab content renderers) are raw paint and are
    // exercised by the live debugger window every compose, not by
    // this self-test — debug surfaces need to keep working when
    // half the kernel is wedged and a self-test that depended on
    // slab / heap / theme state would defeat that contract.
    BindDbgChromeOnce();
    RebindDbgChromeBounds(0U, 0U, 700U);
    if (g_dbg_header[0] == '\0')
        ok = false;
    if (DbgHeader().text == nullptr)
        ok = false;

    g_dbg_render_self_test_passed = ok;
    SerialWrite(ok ? "[dbg-render-selftest] PASS\n" : "[dbg-render-selftest] FAIL\n");
}

bool DbgRenderSelfTestPassed()
{
    return g_dbg_render_self_test_passed;
}

} // namespace duetos::apps::dbg::render
