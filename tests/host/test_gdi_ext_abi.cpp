// tests/host/test_gdi_ext_abi.cpp
//
// Pins the userland C mirror of the SYS_GDI_EXT argument blocks
// (userland/libs/gdi32/gdi_ext_abi.h) against the kernel's definition
// (kernel/subsystems/win32/gdi_ext_abi.h): op numbers, constants,
// struct sizes and every field offset. The i386 gdi32.dll and the
// x86_64 kernel exchange these blocks byte for byte, so a drift here
// is a silent mis-parse at run time.

#include "host_test_helper.h"

#include <cstddef>

#include "drivers/video/win_gdi_raster.h"
#include "subsystems/win32/gdi_ext_abi.h"

extern "C"
{
#include "../../userland/libs/gdi32/gdi_ext_abi.h"
}

namespace k = duetos::subsystems::win32;
namespace r = duetos::drivers::video::gdiraster;

#define SAME_FIELD(KT, UT, f)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        EXPECT_EQ(offsetof(k::KT, f), offsetof(UT, f));                                                                \
        EXPECT_EQ(sizeof(k::KT::f), sizeof(UT::f));                                                                    \
    } while (0)

int main()
{
    EXPECT_EQ(k::kGdiExtOpSetClip, static_cast<duetos::u64>(DUET_GDI_EXT_OP_SET_CLIP));
    EXPECT_EQ(k::kGdiExtOpFillShape, static_cast<duetos::u64>(DUET_GDI_EXT_OP_FILL_SHAPE));
    EXPECT_EQ(k::kGdiExtOpStroke, static_cast<duetos::u64>(DUET_GDI_EXT_OP_STROKE));
    EXPECT_EQ(k::kGdiExtOpBlitRop, static_cast<duetos::u64>(DUET_GDI_EXT_OP_BLIT_ROP));
    EXPECT_EQ(k::kGdiExtOpText, static_cast<duetos::u64>(DUET_GDI_EXT_OP_TEXT));
    EXPECT_EQ(k::kGdiExtOpGetPixel, static_cast<duetos::u64>(DUET_GDI_EXT_OP_GET_PIXEL));

    EXPECT_EQ(static_cast<unsigned>(r::kCapRound), DUET_GDI_EXT_CAP_ROUND);
    EXPECT_EQ(static_cast<unsigned>(r::kCapSquare), DUET_GDI_EXT_CAP_SQUARE);
    EXPECT_EQ(static_cast<unsigned>(r::kCapFlat), DUET_GDI_EXT_CAP_FLAT);
    EXPECT_EQ(static_cast<unsigned>(r::kJoinRound), DUET_GDI_EXT_JOIN_ROUND);
    EXPECT_EQ(static_cast<unsigned>(r::kJoinBevel), DUET_GDI_EXT_JOIN_BEVEL);
    EXPECT_EQ(static_cast<unsigned>(r::kJoinMiter), DUET_GDI_EXT_JOIN_MITER);
    EXPECT_EQ(static_cast<unsigned>(r::kMaxDashRuns), static_cast<unsigned>(DUET_GDI_EXT_MAX_DASH_RUNS));
    EXPECT_EQ(static_cast<long long>(r::kCoordLimit), static_cast<long long>(DUET_GDI_EXT_COORD_LIMIT));
    EXPECT_EQ(static_cast<unsigned>(r::kPatSkipMask), static_cast<unsigned>(DUET_GDI_EXT_PAT_SKIP));
    EXPECT_EQ(static_cast<unsigned>(k::kGdiExtTextMaxLen), static_cast<unsigned>(DUET_GDI_EXT_TEXT_MAX_LEN));
    EXPECT_EQ(static_cast<unsigned>(k::kGdiExtTextOpaque), DUET_GDI_EXT_TEXT_OPAQUE);
    EXPECT_EQ(static_cast<unsigned>(k::kGdiExtTextUnderline), DUET_GDI_EXT_TEXT_UNDERLINE);
    EXPECT_EQ(static_cast<unsigned>(k::kGdiExtTextStrikeout), DUET_GDI_EXT_TEXT_STRIKEOUT);

    EXPECT_EQ(sizeof(r::GdiClipRect), sizeof(DuetGdiExtRect));
    EXPECT_EQ(sizeof(r::GdiPoint), sizeof(DuetGdiExtPoint));

    EXPECT_EQ(sizeof(k::GdiExtSetClip), sizeof(DuetGdiExtSetClip));
    SAME_FIELD(GdiExtSetClip, DuetGdiExtSetClip, rects);
    SAME_FIELD(GdiExtSetClip, DuetGdiExtSetClip, count);
    SAME_FIELD(GdiExtSetClip, DuetGdiExtSetClip, enabled);

    EXPECT_EQ(sizeof(k::GdiExtFillShape), sizeof(DuetGdiExtFillShape));
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, pts);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, counts);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, pattern);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, shape);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, rop2);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, fill_mode);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, x);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, y);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, w);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, h);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, colorref);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, pat_w);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, pat_h);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, org_x);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, org_y);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, ncontours);
    SAME_FIELD(GdiExtFillShape, DuetGdiExtFillShape, npts);

    EXPECT_EQ(sizeof(k::GdiExtStroke), sizeof(DuetGdiExtStroke));
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, pts);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, shape);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, rop2);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, inside);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, x);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, y);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, w);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, h);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, colorref);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, width);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, cap);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, join);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, gap_colorref);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, gap_opaque);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, phase);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, dash_count);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, dash);
    SAME_FIELD(GdiExtStroke, DuetGdiExtStroke, npts);

    EXPECT_EQ(sizeof(k::GdiExtBlitRop), sizeof(DuetGdiExtBlitRop));
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, pixels);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, pattern);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, x);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, y);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, w);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, h);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, rop3);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, colorref);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, pat_w);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, pat_h);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, org_x);
    SAME_FIELD(GdiExtBlitRop, DuetGdiExtBlitRop, org_y);

    EXPECT_EQ(sizeof(k::GdiExtText), sizeof(DuetGdiExtText));
    SAME_FIELD(GdiExtText, DuetGdiExtText, text);
    SAME_FIELD(GdiExtText, DuetGdiExtText, hfont);
    SAME_FIELD(GdiExtText, DuetGdiExtText, x);
    SAME_FIELD(GdiExtText, DuetGdiExtText, y);
    SAME_FIELD(GdiExtText, DuetGdiExtText, len);
    SAME_FIELD(GdiExtText, DuetGdiExtText, colorref);
    SAME_FIELD(GdiExtText, DuetGdiExtText, bk_colorref);
    SAME_FIELD(GdiExtText, DuetGdiExtText, flags);
    SAME_FIELD(GdiExtText, DuetGdiExtText, cell_w);
    SAME_FIELD(GdiExtText, DuetGdiExtText, cell_h);
    SAME_FIELD(GdiExtText, DuetGdiExtText, escapement);
    SAME_FIELD(GdiExtText, DuetGdiExtText, rop2);

    EXPECT_EQ(sizeof(k::GdiExtGetPixel), sizeof(DuetGdiExtGetPixel));
    SAME_FIELD(GdiExtGetPixel, DuetGdiExtGetPixel, x);
    SAME_FIELD(GdiExtGetPixel, DuetGdiExtGetPixel, y);

    return duetos_host_test::finish_main("gdi_ext_abi");
}
