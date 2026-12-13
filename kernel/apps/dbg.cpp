#include "apps/dbg.h"

#include "apps/dbg_core.h"
#include "apps/dbg_internal.h"
#include "debug/disasm.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "security/auth.h"
#include "util/types.h"

namespace duetos::apps::dbg::internal
{
DbgState g_state{};
} // namespace duetos::apps::dbg::internal

namespace duetos::apps::dbg
{

using internal::g_state;

void DbgInit()
{
    if (g_state.inited)
        return;

    using duetos::drivers::video::WindowChrome;
    WindowChrome chrome{};
    chrome.x = 80;
    chrome.y = 60;
    chrome.w = 700;
    chrome.h = 500;
    chrome.title_height = 0; // Follow active theme titlebar height (30 px on Duet/Aurora, 22 px on flat)
    // Slate-10-friendly chrome — the theme module overrides these
    // on first DesktopCompose if the active theme isn't Classic.
    chrome.colour_border = 0x202830;
    chrome.colour_title = 0x303A4A;
    chrome.colour_client = 0x101418;
    chrome.colour_close_btn = 0x803030;

    g_state.window = duetos::drivers::video::WindowRegister(chrome, "DuetOS Debugger");
    g_state.current_tab = Tab::Processes;
    g_state.current_pid = 0;
    g_state.mem_cursor_va = 0;
    g_state.active_bp = debug::kBpIdNone;
    g_state.mem_scroll_rows = 0;
    g_state.proc_scroll_rows = 0;
    g_state.disasm_scroll_rows = 0;
    g_state.inited = true;

    if (g_state.window == duetos::drivers::video::kWindowInvalid)
    {
        KLOG_WARN("dbg", "DbgInit: WindowRegister returned kWindowInvalid (table full?)");
        return;
    }
    duetos::drivers::video::WindowSetContentDraw(g_state.window, &render::Paint, nullptr);
    // Hidden by default. The debugger is a power-user surface; it
    // doesn't belong on a fresh boot's desktop. Raised on demand
    // via the Start menu's SYSTEM ▸ DEBUGGER entry / the F11 chord.
    duetos::drivers::video::WindowSetVisible(g_state.window, false);
    KLOG_INFO_V("dbg", "DbgInit: window=", g_state.window);
}

duetos::drivers::video::WindowHandle DbgWindow()
{
    return g_state.window;
}

namespace
{

// Cycle the current tab. dir = +1 for next, -1 for prev.
void TabAdvance(int dir)
{
    int t = static_cast<int>(g_state.current_tab) + dir;
    const int n = static_cast<int>(Tab::Count);
    if (t < 0)
        t += n;
    if (t >= n)
        t -= n;
    g_state.current_tab = static_cast<Tab>(t);
}

// Promote the currently-highlighted Procs-tab row to current_pid.
// Row 0 is the <kernel> pseudo-target; rows 1..N+1 are the live
// processes returned by EnumerateProcesses.
void PickCurrentProcess()
{
    if (g_state.proc_scroll_rows == 0)
    {
        g_state.current_pid = core::kKernelPid;
        if (g_state.mem_cursor_va == 0)
        {
            core::KernelOverview kov{};
            core::GetKernelOverview(&kov);
            g_state.mem_cursor_va = kov.text_start;
        }
        KLOG_INFO("dbg", "selected target=<kernel>");
        return;
    }
    core::ProcInfo rows[64];
    const usize n = core::EnumerateProcesses(rows, 64);
    if (n == 0)
        return;
    u32 idx = g_state.proc_scroll_rows - 1; // skip the <kernel> row
    if (idx >= n)
        idx = static_cast<u32>(n - 1);
    g_state.current_pid = rows[idx].pid;
    KLOG_INFO_V("dbg", "selected pid=", g_state.current_pid);
}

} // namespace

bool DbgFeedChar(char c)
{
    if (!g_state.inited || g_state.window == duetos::drivers::video::kWindowInvalid)
        return false;

    if (c == 27 /* ESC */)
    {
        // Release focus by cycling the active window forward (always permitted).
        duetos::drivers::video::WindowCycleActive();
        return true;
    }
    if (!duetos::core::AuthLocalConsoleIsAdmin())
        return false;

    // Cross-tab keys.
    if (c == '\t')
    {
        TabAdvance(+1);
        return true;
    }
    if (c >= '1' && c <= '9')
    {
        // Quick-jump to tab 1..9.
        const u8 idx = static_cast<u8>(c - '1');
        if (idx < static_cast<u8>(Tab::Count))
            g_state.current_tab = static_cast<Tab>(idx);
        return true;
    }
    if (c == '0')
    {
        // '0' jumps to the 10th tab (Threads).
        const u8 idx = 9;
        if (idx < static_cast<u8>(Tab::Count))
            g_state.current_tab = static_cast<Tab>(idx);
        return true;
    }

    // Tab-specific keys.
    switch (g_state.current_tab)
    {
    case Tab::Processes:
        if (c == 'j' || c == 'J')
        {
            core::ProcInfo rows[64];
            const usize n = core::EnumerateProcesses(rows, 64);
            if (g_state.proc_scroll_rows < static_cast<u32>(n))
                ++g_state.proc_scroll_rows;
            return true;
        }
        if ((c == 'k' || c == 'K') && g_state.proc_scroll_rows > 0)
        {
            --g_state.proc_scroll_rows;
            return true;
        }
        if (c == '\r' || c == '\n')
        {
            PickCurrentProcess();
            return true;
        }
        return false;

    case Tab::Symbols:
        if (c == 'j' || c == 'J')
        {
            ++g_state.disasm_scroll_rows;
            return true;
        }
        if ((c == 'k' || c == 'K') && g_state.disasm_scroll_rows > 0)
        {
            --g_state.disasm_scroll_rows;
            return true;
        }
        return false;

    case Tab::Memory:
        if (c == 'j' || c == 'J')
        {
            ++g_state.mem_scroll_rows;
            g_state.mem_cursor_va += 16;
            return true;
        }
        if (c == 'k' || c == 'K')
        {
            if (g_state.mem_scroll_rows > 0)
                --g_state.mem_scroll_rows;
            if (g_state.mem_cursor_va >= 16)
                g_state.mem_cursor_va -= 16;
            return true;
        }
        return false;

    case Tab::Disasm:
        if (c == 'j' || c == 'J')
        {
            // Advance one decoded instruction. The actual length
            // is known to the renderer; we approximate by 1 byte
            // so the next paint resyncs at the correct boundary.
            g_state.mem_cursor_va += 1;
            return true;
        }
        if ((c == 'k' || c == 'K') && g_state.mem_cursor_va > 0)
        {
            --g_state.mem_cursor_va;
            return true;
        }
        return false;

    default:
        return false;
    }
}

bool DbgOnWidgetEvent(u32 id)
{
    if (id < kIdBase || id >= kIdBase + kIdCount)
        return false;
    if (!duetos::core::AuthLocalConsoleIsAdmin())
        return false;
    // Tab-bar widgets occupy ids kIdBase..kIdBase+(Tab::Count-1).
    const u32 rel = id - kIdBase;
    if (rel < static_cast<u32>(Tab::Count))
    {
        g_state.current_tab = static_cast<Tab>(rel);
        return true;
    }
    return true; // claimed but no-op for now
}

bool DbgMouseInput(u32 sx, u32 sy, bool pressed)
{
    if (!pressed || !g_state.inited || g_state.window == duetos::drivers::video::kWindowInvalid)
        return false;
    if (!duetos::core::AuthLocalConsoleIsAdmin())
        return false;

    u32 cx = 0, cy = 0, cw = 0, ch = 0;
    if (!duetos::drivers::video::WindowGetClientRect(g_state.window, &cx, &cy, &cw, &ch))
        return false;
    if (sx < cx || sx >= cx + cw || sy < cy || sy >= cy + ch)
        return false;

    const u32 tab_top = cy + internal::kDbgChromeHeaderH;
    const u32 tab_bot = tab_top + internal::kDbgTabBarH;
    constexpr u32 kTabCount = static_cast<u32>(Tab::Count);
    if (sy >= tab_top && sy < tab_bot && cw >= kTabCount)
    {
        const u32 tab_w = cw / kTabCount;
        if (tab_w > 0)
        {
            const u32 idx = (sx - cx) / tab_w;
            if (idx < kTabCount)
            {
                g_state.current_tab = static_cast<Tab>(idx);
                return true;
            }
        }
        return false;
    }

    const u32 content_top = tab_bot + 2u;
    if (sy < content_top + internal::kDbgRowPx)
        return false;
    const u32 clicked_row = (sy - (content_top + internal::kDbgRowPx)) / internal::kDbgRowPx;

    if (g_state.current_tab == Tab::Processes)
    {
        core::ProcInfo rows[64];
        const usize n = core::EnumerateProcesses(rows, 64);
        if (clicked_row <= static_cast<u32>(n))
        {
            g_state.proc_scroll_rows = clicked_row;
            PickCurrentProcess();
            return true;
        }
        return false;
    }
    if (g_state.current_tab == Tab::Breakpoints)
    {
        debug::BpInfo infos[16];
        const usize n = core::ListBp(infos, 16);
        if (clicked_row < n)
        {
            g_state.active_bp = infos[clicked_row].id;
            return true;
        }
        return false;
    }
    return false;
}

void DbgTick()
{
    if (!g_state.inited)
        return;
    core::WatchRefresh();
    // Renderer paints lazily — actual repaint happens when the
    // compositor recomposes after a click / keystroke. This tick
    // exists to keep watch values fresh; the WatchRefresh above
    // updates the strings, the next compose picks them up.
}

void DbgSelfTest()
{
    // Stage 1 — disassembler self-test. Delegated entirely to the
    // module so a single FAIL line points at the decoder. Already
    // emits its own structural log line; we just gate on its rv.
    if (!debug::disasm::SelfTest())
    {
        KLOG_WARN("dbg", "[smoke] dbg=FAIL stage=disasm");
        return;
    }

    // Stage 2 — process enumeration. SelfTest runs early, before
    // any ring-3 processes have spawned and before the boot task
    // has been registered through the public Process model that
    // SchedFindProcessByPid walks. A zero-row enumeration is fine
    // here — we're testing that the call returns cleanly, not that
    // there's anything to enumerate.
    core::ProcInfo rows[8];
    const usize np = core::EnumerateProcesses(rows, 8);

    // Stage 3 — watchlist add + refresh + remove round-trip.
    // We watch a stable kernel symbol (pid=0, the boot task's AS
    // is a kernel-only AS, so reads will likely fail — that's
    // fine, we're testing the bookkeeping, not the value).
    const u32 slot = core::WatchAdd(0, 0xFFFFFFFF80000000ULL, 4, core::WatchType::U32, "selftest");
    if (slot == 0xFFFFFFFFu)
    {
        KLOG_WARN("dbg", "[smoke] dbg=FAIL stage=watch_add");
        return;
    }
    core::WatchRefresh();
    if (!core::WatchRemove(slot))
    {
        KLOG_WARN("dbg", "[smoke] dbg=FAIL stage=watch_remove");
        return;
    }

    // Stage 4 — window registration.
    if (g_state.window == duetos::drivers::video::kWindowInvalid)
    {
        KLOG_WARN("dbg", "[smoke] dbg=FAIL stage=window");
        return;
    }

    KLOG_INFO_V("dbg", "[smoke] dbg=ok rows=", np);
}

} // namespace duetos::apps::dbg
