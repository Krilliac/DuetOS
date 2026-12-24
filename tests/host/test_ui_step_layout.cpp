/*
 * Host-side unit tests: a shell layout that holds text follows the UI metrics
 * step.
 *
 * From 1600 px wide the caption is 12 px instead of 11 (ui_metrics.h). The
 * island dock's right-hand reserve was sized for the 11 px widths only (a
 * fixed 330 px), so the wider stats pill slid over the last app button. The
 * gadget cards are checked in test_gadget_glass_path.cpp.
 */

#include "drivers/video/taskbar_start.h"

#include <cstdio>

namespace
{

int g_failures = 0;

void Check(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL [test_ui_step_layout.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using duetos::u32;
using namespace duetos::drivers::video;

// What the island's right-hand cluster is made of (taskbar.cpp): the
// show-desktop rail and its gap, the clock block (its text plus 12), a gap
// and three 22 px tray cells with their gaps, and the stats pill (its text
// plus the 52 px sparkline, an 8 px gap and 12 px of padding on each side).
u32 ClusterWidth(u32 pill_text_w, u32 date_text_w)
{
    const u32 rail = 4U + 4U;
    const u32 clock = date_text_w + 12U;
    const u32 tray = 4U + 3U * (22U + 4U);
    const u32 pill = pill_text_w + 8U + 52U + 2U * 12U;
    return rail + clock + tray + pill;
}

void TestDockReserveHoldsTheCluster()
{
    // The widths the fixed 330 px was tuned for (11 px captions with
    // truncated advances): the dock is exactly as wide as it was.
    CHECK(TaskbarIslandRightReserve(92U, 52U) == 330U);

    // Wider text (whole advances at 11 px, then the 12 px caption of step 1,
    // then a much wider font): the reserve always holds the cluster.
    const u32 widths[][2] = {{92U, 52U}, {100U, 56U}, {107U, 60U}, {140U, 80U}};
    for (const auto& w : widths)
    {
        CHECK(TaskbarIslandRightReserve(w[0], w[1]) >= ClusterWidth(w[0], w[1]));
    }

    // It grows by what the text grew, no more: the dock stays content-wide.
    CHECK(TaskbarIslandRightReserve(107U, 60U) - TaskbarIslandRightReserve(92U, 52U) == 23U);
}

} // namespace

int main()
{
    TestDockReserveHoldsTheCluster();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_ui_step_layout: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_ui_step_layout: all checks passed\n");
    return 0;
}
