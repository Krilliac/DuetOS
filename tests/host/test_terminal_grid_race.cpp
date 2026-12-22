// Terminal cell grid versus a concurrent resize. The keyboard thread submits a
// shell line without the compositor lock, so shell output runs through the
// session's VT parser while a compose resizes the same grid. Checked with the
// real terminal.cpp: a resize cannot land inside a feed, neither a console
// resize nor the one a compose does, and a cell address outside the grid never
// leaves the array.
#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "sync/spinlock.h"

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

#include "apps/terminal.cpp"

#include <atomic>
#include <chrono>
#include <thread>

using namespace duetos;
using namespace duetos::apps::terminal;

namespace
{

std::atomic<int> g_stage{0}; // 1 = inside a feed, 2 = the resize returned
u32 g_rows_before = 0;
u32 g_rows_after = 0;
void (*g_real_print)(void*, u32) = nullptr;

// Stands in for "the parser is half way through a buffer".
void PausingPrint(void* cookie, u32 cp)
{
    SessionState& s = StateFromCookie(cookie);
    if (g_stage.load() == 0)
    {
        g_rows_before = s.rows;
        g_stage.store(1);
        for (int i = 0; i < 300 && g_stage.load() != 2; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        g_rows_after = s.rows;
    }
    g_real_print(cookie, cp);
}

// The paint path is compiled out of host builds; its sizing function is not
// tied to the framebuffer, so the real one is checked here.
constexpr u32 kCellW = 8;
constexpr u32 kCellH = 10;
constexpr u32 kPad = 4;
#include "tgr_recompute_grid_size.inc"

// One paint of a window whose client area is cw x ch. A tree without the
// parameter cannot tell a tween frame from a resize.
template <class... None> void PaintUntold(SessionState& s, u32 cw, u32 ch, None... none)
{
    RecomputeGridSize(s, cw, ch, none...);
}
template <class Bool> void Paint(SessionState& s, u32 cw, u32 ch, Bool tweening)
{
    if constexpr (requires { RecomputeGridSize(s, cw, ch, tweening); })
        RecomputeGridSize(s, cw, ch, tweening);
    else
        PaintUntold<>(s, cw, ch);
}

// Calls `resize` while a feed is half way through its buffer. The feed must see
// one row count from start to end.
template <class Resize> void ResizeDuringAFeed(SessionState& s, const char* who, Resize resize)
{
    g_stage.store(0);
    g_real_print = s.parser.cb.print;
    s.parser.cb.print = &PausingPrint;
    std::thread feeder([] { TerminalFeedBytes(reinterpret_cast<const u8*>("x"), 1); });
    while (g_stage.load() == 0)
        std::this_thread::yield();
    resize();
    g_stage.store(2);
    feeder.join();
    s.parser.cb.print = g_real_print;
    std::printf("%s: rows seen by one feed: %u then %u\n", who, g_rows_before, g_rows_after);
}

bool InGrid(const SessionState& s, const Cell& c)
{
    const auto at = reinterpret_cast<uintptr_t>(&c);
    const auto lo = reinterpret_cast<uintptr_t>(&s.grid[0]);
    return at >= lo && at < lo + sizeof(s.grid);
}

} // namespace

int main()
{
    TerminalInit(0u);
    SessionState& s = Active();
    const auto sid = s.session_id;
    EXPECT_TRUE(TerminalResizeSession(sid, 80, 30, 0, 0));

    // A resize that arrives during a feed waits for the feed.
    ResizeDuringAFeed(s, "console resize", [&] { EXPECT_TRUE(TerminalResizeSession(sid, 10, 2, 0, 0)); });
    EXPECT_TRUE(g_rows_before == 30);
    EXPECT_TRUE(g_rows_after == 30);
    EXPECT_TRUE(s.rows == 2);

    // The same for a compose that finds the window too small for one cell,
    // which empties the grid without going through TerminalResizeSession.
    EXPECT_TRUE(TerminalResizeSession(sid, 80, 30, 0, 0));
    ResizeDuringAFeed(s, "compose resize", [&] { Paint(s, 4, 4, false); });
    EXPECT_TRUE(g_rows_before == 30);
    EXPECT_TRUE(g_rows_after == 30);
    EXPECT_TRUE(s.cols == 0 && s.rows == 0);

    // The frames of a minimise tween are not resizes: the cursor and the size a
    // program was told stay put, and the next real size counts again.
    Paint(s, 2 * kPad + 80 * kCellW, 2 * kPad + 30 * kCellH, false);
    EXPECT_TRUE(s.cols == 80 && s.rows == 30);
    s.cur_x = 7;
    s.cur_y = 20;
    Paint(s, 2 * kPad + 9 * kCellW, 2 * kPad + 2 * kCellH, true);
    Paint(s, 4, 4, true);
    EXPECT_TRUE(s.cols == 80 && s.rows == 30);
    EXPECT_TRUE(s.cur_x == 7 && s.cur_y == 20);
    Paint(s, 2 * kPad + 40 * kCellW, 2 * kPad + 10 * kCellH, false);
    EXPECT_TRUE(s.cols == 40 && s.rows == 10 && s.cur_y == 9);

    // A window that gets shorter keeps the cursor's line: the lines above it go
    // to the scrollback, and the prompt is not moved onto older text.
    for (const bool paint : {true, false})
    {
        EXPECT_TRUE(TerminalResizeSession(sid, 80, 30, 0, 0));
        for (u32 y = 0; y < 30; ++y)
            At(s, 0, y).cp = 'A' + y;
        s.cur_x = 1;
        s.cur_y = 25;
        const u32 retired = s.scrollback_count;
        if (paint)
            Paint(s, 2 * kPad + 80 * kCellW, 2 * kPad + 10 * kCellH, false);
        else
            EXPECT_TRUE(TerminalResizeSession(sid, 80, 10, 0, 0));
        EXPECT_TRUE(s.rows == 10 && s.cur_y == 9);
        EXPECT_TRUE(At(s, 0, 9).cp == 'A' + 25);
        EXPECT_TRUE(At(s, 0, 0).cp == 'A' + 16);
        EXPECT_TRUE(s.scrollback_count == retired + 16);
        EXPECT_TRUE(ScrollbackRow(s, 0) != nullptr && ScrollbackRow(s, 0)[0].cp == 'A' + 15);
    }


    // rows - 1 with rows == 0 is the address the race produced.
    EXPECT_TRUE(InGrid(s, At(s, 0, 0)));
    EXPECT_TRUE(InGrid(s, At(s, kMaxCols - 1, kMaxRows - 1)));
    EXPECT_FALSE(InGrid(s, At(s, 0, 0xFFFFFFFFu)));
    EXPECT_FALSE(InGrid(s, At(s, kMaxCols, 0)));

    // Output and resizes from two threads keep the cursor inside the grid.
    std::atomic<bool> stop{false};
    std::thread writer(
        [&]
        {
            const char text[] = "line of shell output that wraps\r\n\x1b[2;5Hmoved\x1b[K\n";
            while (!stop.load())
                TerminalFeedBytes(reinterpret_cast<const u8*>(text), sizeof(text) - 1);
        });
    // Console and compose resizes in turn; the last one leaves a 3 x 1 grid.
    for (u32 i = 0; i < 4000; ++i)
    {
        switch (i % 4)
        {
        case 0:
            Paint(s, 2 * kPad + kMaxCols * kCellW, 2 * kPad + kMaxRows * kCellH, false);
            break;
        case 1:
            Paint(s, 4, 4, false);
            break;
        case 2:
            EXPECT_TRUE(TerminalResizeSession(sid, kMaxCols, kMaxRows, 0, 0));
            break;
        default:
            EXPECT_TRUE(TerminalResizeSession(sid, 3, 1, 0, 0));
            break;
        }
    }
    stop.store(true);
    writer.join();
    EXPECT_TRUE(s.cur_x < s.cols && s.cur_y < s.rows);

    return duetos_host_test::finish_main("test_terminal_grid_race");
}
