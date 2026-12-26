// Text-field body and focus ring agree on their corners (review item VAA-2).
//
// WindowPaintFocusGlow strokes a ring rounded with the theme's window
// radius. A field that fills a square body first and then asks for that
// ring leaves its four square corners sticking out past the ring. The
// test records framebuffer operations from the production AppInput and
// Aurora dialog frame painters to check their corner pixels and radii.

#include "host_test_helper.h"

#include "drivers/video/app_widgets/app_input.h"
#include "drivers/video/app_widgets/app_palette.h"
#include "drivers/video/chrome_text.h"
#include "drivers/video/dialog.h"
#include "drivers/video/field_frame.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"

#include <vector>

namespace
{

enum class Kind
{
    FillRect,
    FillRoundRect,
    DrawRect,
    DrawRoundRect,
    FocusGlow,
};

struct Op
{
    Kind kind;
    duetos::u32 x;
    duetos::u32 y;
    duetos::u32 w;
    duetos::u32 h;
    duetos::u32 radius;    // round variants
    duetos::u32 thickness; // DrawRect
    duetos::u32 rgb;
};

std::vector<Op> g_ops;
duetos::drivers::video::Theme g_theme{};
bool g_tactility = true;
duetos::u32 g_text_draws = 0;
duetos::u32 g_text_bg = 0;

} // namespace

namespace duetos::drivers::video
{

const Theme& ThemeCurrent()
{
    return g_theme;
}

bool ThemeTactilityEffective()
{
    return g_tactility;
}

void FramebufferFillRect(u32 x, u32 y, u32 w, u32 h, u32 rgb)
{
    g_ops.push_back(Op{Kind::FillRect, x, y, w, h, 0u, 0u, rgb});
}

void FramebufferFillRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb)
{
    g_ops.push_back(Op{Kind::FillRoundRect, x, y, w, h, radius, 0u, rgb});
}

void FramebufferDrawRect(u32 x, u32 y, u32 w, u32 h, u32 rgb, u32 thickness)
{
    g_ops.push_back(Op{Kind::DrawRect, x, y, w, h, 0u, thickness, rgb});
}

void FramebufferDrawRoundRect(u32 x, u32 y, u32 w, u32 h, u32 radius, u32 rgb)
{
    g_ops.push_back(Op{Kind::DrawRoundRect, x, y, w, h, radius, 0u, rgb});
}

// The real one strokes a ring with ThemeCurrent().window_radius.
void WindowPaintFocusGlow(u32 x, u32 y, u32 w, u32 h, bool /*is_pe_window*/)
{
    g_ops.push_back(Op{Kind::FocusGlow, x, y, w, h, g_theme.window_radius, 0u, g_theme.focus_glow_colour});
}

void ChromeTextDraw(ChromeTextRole /*role*/, u32 /*x*/, u32 /*y*/, const char* /*text*/, u32 /*fg*/, u32 bg,
                    ChromeTextWeight /*weight*/)
{
    ++g_text_draws;
    g_text_bg = bg;
}

u32 ChromeTextMeasure(ChromeTextRole /*role*/, const char* /*text*/, ChromeTextWeight /*weight*/)
{
    return 24u;
}

u32 ChromeTextRoleHeight(ChromeTextRole /*role*/)
{
    return 13u;
}

namespace app_widgets
{

AppPalette AppPaletteFor(u32 body_rgb)
{
    return AppPaletteMake(body_rgb, 0x0038D6C4u, 0u, /*aurora=*/false);
}

} // namespace app_widgets

} // namespace duetos::drivers::video

namespace
{

using namespace duetos;
using namespace duetos::drivers::video;
using namespace duetos::drivers::video::app_widgets;

constexpr Rect kBounds{100u, 200u, 240u, 28u};

// True when `op` puts ink on the field's top-left corner pixel. A rounded
// primitive with a radius of 4 or more leaves that pixel alone.
bool PaintsCorner(const Op& op)
{
    if (op.kind == Kind::FocusGlow)
    {
        return false; // the ring, not the body
    }
    const bool inside = kBounds.x >= op.x && kBounds.y >= op.y && kBounds.x < op.x + op.w && kBounds.y < op.y + op.h;
    if (!inside)
    {
        return false;
    }
    if (op.kind == Kind::FillRoundRect || op.kind == Kind::DrawRoundRect)
    {
        const bool at_op_corner = (kBounds.x == op.x && kBounds.y == op.y);
        return !(at_op_corner && op.radius >= 4u);
    }
    return true;
}

u32 CountKind(Kind kind)
{
    u32 n = 0;
    for (const Op& op : g_ops)
    {
        if (op.kind == kind)
        {
            ++n;
        }
    }
    return n;
}

const Op* FirstOfKind(Kind kind)
{
    for (const Op& op : g_ops)
    {
        if (op.kind == kind)
        {
            return &op;
        }
    }
    return nullptr;
}

bool AnyOpPaintsCorner()
{
    for (const Op& op : g_ops)
    {
        if (PaintsCorner(op))
        {
            return true;
        }
    }
    return false;
}

void PaintField(bool focused)
{
    static char text[16] = "abc";
    AppInput input;
    input.bounds = kBounds;
    input.buf = text;
    input.buf_cap = 16u;
    input.buf_len = 3u;
    input.caret = 3u;
    if (focused)
    {
        input.state.flags = WidgetStateFlags::Focused;
    }
    g_ops.clear();
    g_text_draws = 0;
    Compose compose;
    input.Paint(compose);
}

void CheckDialogFrame(const DialogRect& rect, bool highlighted, u32 expected_radius)
{
    constexpr u32 fill = 0x00102030u;
    constexpr u32 border = 0x00304050u;
    g_ops.clear();
    DialogControlFramePaint(rect, fill, border, highlighted);
    const bool glow = highlighted && g_tactility && g_theme.focus_glow_colour != 0u;
    const auto expected_count = glow ? 3u : 2u;
    EXPECT_EQ(g_ops.size(), expected_count);
    if (g_ops.size() != expected_count)
    {
        return;
    }
    if (glow)
    {
        EXPECT_TRUE(g_ops.front().kind == Kind::FocusGlow);
    }
    const Op& body = g_ops[g_ops.size() - 2u];
    EXPECT_TRUE(body.kind == Kind::FillRoundRect);
    EXPECT_EQ(body.rgb, fill);
    EXPECT_TRUE(g_ops.back().kind == Kind::DrawRoundRect);
    EXPECT_EQ(g_ops.back().rgb, border);
    for (const Op& op : g_ops)
    {
        EXPECT_EQ(op.radius, expected_radius);
        EXPECT_EQ(op.x, rect.x);
        EXPECT_EQ(op.y, rect.y);
        EXPECT_EQ(op.w, rect.w);
        EXPECT_EQ(op.h, rect.h);
    }
}

} // namespace

int main()
{
    g_theme.window_radius = 8u;
    g_theme.focus_glow_colour = 0x0038D6C4u;
    g_theme.window_border = 0x00405060u;
    g_theme.role_client[0] = 0x00101820u;
    g_theme.role_title[0] = 0x00203040u;

    // ---- Focused, ring available: the body is rounded like the ring -----
    {
        g_tactility = true;
        PaintField(/*focused=*/true);
        EXPECT_EQ(CountKind(Kind::FocusGlow), 1u);
        EXPECT_TRUE(!AnyOpPaintsCorner());
        const Op* body = FirstOfKind(Kind::FillRoundRect);
        EXPECT_TRUE(body != nullptr);
        if (body != nullptr)
        {
            EXPECT_EQ(body->radius, g_theme.window_radius);
            EXPECT_EQ(body->x, kBounds.x);
            EXPECT_EQ(body->y, kBounds.y);
            EXPECT_EQ(body->w, kBounds.w);
            EXPECT_EQ(body->h, kBounds.h);
            EXPECT_EQ(g_text_bg, body->rgb);
        }
        // The body is painted before the ring, and the text after both.
        EXPECT_TRUE(!g_ops.empty() && g_ops.front().kind == Kind::FillRoundRect);
        EXPECT_EQ(g_text_draws, 1u);
    }

    // ---- Unfocused: same shape, so the field does not change outline ----
    {
        g_tactility = true;
        PaintField(/*focused=*/false);
        EXPECT_EQ(CountKind(Kind::FocusGlow), 0u);
        EXPECT_TRUE(!AnyOpPaintsCorner());
        const Op* body = FirstOfKind(Kind::FillRoundRect);
        const Op* border = FirstOfKind(Kind::DrawRoundRect);
        EXPECT_TRUE(body != nullptr);
        EXPECT_TRUE(border != nullptr);
        if (body != nullptr && border != nullptr)
        {
            EXPECT_EQ(body->radius, g_theme.window_radius);
            EXPECT_EQ(border->radius, g_theme.window_radius);
            EXPECT_EQ(border->rgb, g_theme.window_border);
        }
    }

    // ---- No ring on this theme: a square field with a square border -----
    {
        g_tactility = false;
        PaintField(/*focused=*/true);
        EXPECT_EQ(CountKind(Kind::FocusGlow), 0u);
        EXPECT_EQ(CountKind(Kind::FillRoundRect), 0u);
        EXPECT_EQ(CountKind(Kind::DrawRoundRect), 0u);
        const Op* border = FirstOfKind(Kind::DrawRect);
        EXPECT_TRUE(border != nullptr);
        if (border != nullptr)
        {
            EXPECT_EQ(border->thickness, 2u);
            EXPECT_EQ(border->rgb, g_theme.role_title[0]);
        }
        EXPECT_TRUE(AnyOpPaintsCorner());

        PaintField(/*focused=*/false);
        border = FirstOfKind(Kind::DrawRect);
        EXPECT_TRUE(border != nullptr);
        if (border != nullptr)
        {
            EXPECT_EQ(border->thickness, 1u);
        }

        // A theme with tactility on but no glow colour is square too.
        g_tactility = true;
        g_theme.focus_glow_colour = 0u;
        PaintField(/*focused=*/true);
        EXPECT_EQ(CountKind(Kind::FocusGlow), 0u);
        EXPECT_EQ(CountKind(Kind::FillRoundRect), 0u);
        g_theme.focus_glow_colour = 0x0038D6C4u;
    }

    // Aurora controls keep the same corners at rest, on hover and on focus.
    {
        constexpr auto layout = DialogComputeLayout(1024u, 768u);
        CheckDialogFrame(layout.input_box, true, g_theme.window_radius);
        CheckDialogFrame(layout.ok_btn, true, g_theme.window_radius);
        CheckDialogFrame(layout.cancel_btn, false, g_theme.window_radius);
        g_theme.window_radius = 0u;
        CheckDialogFrame(layout.ok_btn, true, 0u);
        g_theme.window_radius = 10u;
        CheckDialogFrame(layout.input_box, true, 10u);
        g_tactility = false;
        CheckDialogFrame(layout.input_box, true, 6u);
        g_tactility = true;
        g_theme.focus_glow_colour = 0u;
        CheckDialogFrame(layout.ok_btn, true, 6u);
        CheckDialogFrame(layout.cancel_btn, false, 6u);
    }

    // ---- Nothing is painted for an empty field --------------------------
    {
        AppInput input;
        input.bounds = Rect{10u, 10u, 0u, 28u};
        g_ops.clear();
        Compose compose;
        input.Paint(compose);
        EXPECT_TRUE(g_ops.empty());
    }

    return ::duetos_host_test::finish_main(__FILE__);
}
