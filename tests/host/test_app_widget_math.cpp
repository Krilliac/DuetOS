/*
 * Host-side unit tests for `kernel/drivers/video/app_widgets/app_widget_math.h` —
 * `AppScrollbar` thumb clamping / click offset math and `AppInput` caret
 * movement / editing key handler.
 */

#include "drivers/video/app_widgets/app_widget_math.h"

#include <cstdio>
#include <cstring>

namespace
{

int g_failures = 0;

void Check(bool cond, const char* expr, int line)
{
    if (!cond)
    {
        std::fprintf(stderr, "FAIL [test_app_widget_math.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using duetos::u16;
using duetos::u32;
using duetos::drivers::video::app_widgets::AppInputStepKey;
using duetos::drivers::video::app_widgets::AppScrollbarMetrics;
using duetos::drivers::video::app_widgets::ComputeAppScrollbarClickOffset;
using duetos::drivers::video::app_widgets::ComputeAppScrollbarMetrics;
using duetos::drivers::video::app_widgets::kAppInputKeyArrowLeft;
using duetos::drivers::video::app_widgets::kAppInputKeyArrowRight;
using duetos::drivers::video::app_widgets::kAppInputKeyBackspace;
using duetos::drivers::video::app_widgets::kAppInputKeyDelete;
using duetos::drivers::video::app_widgets::kAppInputKeyEnd;
using duetos::drivers::video::app_widgets::kAppInputKeyHome;
using duetos::drivers::video::app_widgets::kAppScrollbarMinThumbExtent;

void TestScrollbarThumbAndClickClamping()
{
    // 1. Degenerate or non-scrollable content hides the thumb and clamps click offset to 0.
    {
        const AppScrollbarMetrics m0 = ComputeAppScrollbarMetrics(0, 500, 100, 50);
        CHECK(!m0.thumb_visible);
        const AppScrollbarMetrics m1 = ComputeAppScrollbarMetrics(100, 0, 100, 0);
        CHECK(!m1.thumb_visible);
        const AppScrollbarMetrics m2 = ComputeAppScrollbarMetrics(100, 80, 100, 20);
        CHECK(!m2.thumb_visible);
        CHECK(m2.max_scroll_offset == 0u);
        CHECK(ComputeAppScrollbarClickOffset(50, 100, 80, 100) == 0u);
        CHECK(ComputeAppScrollbarClickOffset(50, 0, 500, 100) == 0u);
    }

    // 2. Massive content_size never collapses thumb_extent to 0 px — enforces kAppScrollbarMinThumbExtent (8 px).
    {
        const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(100, 100000, 10, 0);
        CHECK(m.thumb_visible);
        CHECK(m.thumb_extent == kAppScrollbarMinThumbExtent);
        CHECK(m.thumb_offset == 0u);
        CHECK(m.max_scroll_offset == 99990u);
    }

    // 3. Tiny track smaller than kAppScrollbarMinThumbExtent clamps thumb_extent to track_extent.
    {
        const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(5, 200, 50, 150);
        CHECK(m.thumb_visible);
        CHECK(m.thumb_extent == 5u);
        CHECK(m.thumb_offset == 0u);
        CHECK(m.thumb_offset + m.thumb_extent <= 5u);
    }

    // 4. Out-of-range scroll_offset never pushes thumb_offset + thumb_extent past track_extent.
    {
        const AppScrollbarMetrics m = ComputeAppScrollbarMetrics(120, 400, 100, 9999);
        CHECK(m.thumb_visible);
        CHECK(m.max_scroll_offset == 300u);
        CHECK(m.thumb_extent == 30u);
        CHECK(m.thumb_offset == 90u);
        CHECK(m.thumb_offset + m.thumb_extent == 120u);
    }

    // 5. Clicking near or at the bottom of the track clamps to max_scroll_offset (content_size - viewport_size).
    {
        CHECK(ComputeAppScrollbarClickOffset(0, 100, 400, 100) == 0u);
        CHECK(ComputeAppScrollbarClickOffset(50, 100, 400, 100) == 200u);
        CHECK(ComputeAppScrollbarClickOffset(99, 100, 400, 100) == 300u);
        CHECK(ComputeAppScrollbarClickOffset(100, 100, 400, 100) == 300u);
    }
}

void TestAppInputCaretAndEditing()
{
    char buf[8] = {};
    u32 len = 0;
    u32 caret = 0;
    bool changed = false;

    // 1. Typing "AC", moving Left, inserting 'B' -> "ABC" with caret at 2.
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, static_cast<u16>('A'), &changed) && changed);
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, static_cast<u16>('C'), &changed) && changed);
    CHECK(len == 2u && caret == 2u && std::strcmp(buf, "AC") == 0);

    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyArrowLeft, &changed) && !changed);
    CHECK(caret == 1u);

    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, static_cast<u16>('B'), &changed) && changed);
    CHECK(len == 3u && caret == 2u && std::strcmp(buf, "ABC") == 0);

    // 2. Home moves caret to 0; Backspace at 0 is a consumed no-op; Delete at 0 removes 'A' -> "BC".
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyHome, &changed) && !changed);
    CHECK(caret == 0u);
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyBackspace, &changed) && !changed);
    CHECK(len == 3u && caret == 0u);

    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyDelete, &changed) && changed);
    CHECK(len == 2u && caret == 0u && std::strcmp(buf, "BC") == 0);

    // 3. End moves caret to 2; Backspace at end removes 'C' -> "B".
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyEnd, &changed) && !changed);
    CHECK(caret == 2u);
    CHECK(AppInputStepKey(buf, sizeof(buf), &len, &caret, kAppInputKeyBackspace, &changed) && changed);
    CHECK(len == 1u && caret == 1u && std::strcmp(buf, "B") == 0);

    // 4. Capacity clamp: buf_cap is 8, so max string length is 7.
    for (int i = 0; i < 10; ++i)
    {
        (void)AppInputStepKey(buf, sizeof(buf), &len, &caret, static_cast<u16>('0' + i), &changed);
    }
    CHECK(len == 7u);
    CHECK(caret == 7u);
    CHECK(buf[7] == '\0');
    CHECK(std::strcmp(buf, "B012345") == 0);
}

} // namespace

int main()
{
    TestScrollbarThumbAndClickClamping();
    TestAppInputCaretAndEditing();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_app_widget_math: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_app_widget_math: all checks passed\n");
    return 0;
}
