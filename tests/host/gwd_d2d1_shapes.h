/* g-win-draw: curved shapes of d2d1.dll against their exact form, pixel by pixel.
 * Included by test_gwd_d2d1.c, which provides the target (800 x 600) and at(). */
#pragma once

/* left, top, right, bottom, corner radii; in the coordinates of the drawing call. */
typedef struct
{
    double v[6];
} GwdRound;

static GwdRound gwd_ellipse(double cx, double cy, double rx, double ry)
{
    const GwdRound s = {{cx - rx, cy - ry, cx + rx, cy + ry, rx, ry}};
    return s;
}

/* Is the point inside the shape after its edge moved outwards by `grow`? */
static int gwd_inside(const GwdRound* s, double x, double y, double grow)
{
    const double hx = (s->v[2] - s->v[0]) / 2, hy = (s->v[3] - s->v[1]) / 2;
    double dx = x - (s->v[0] + hx), dy = y - (s->v[1] + hy);
    dx = dx < 0 ? -dx : dx;
    dy = dy < 0 ? -dy : dy;
    if (dx > hx + grow || dy > hy + grow)
        return 0;
    const double qx = dx - (hx - s->v[4]), qy = dy - (hy - s->v[5]);
    if (qx <= 0 || qy <= 0)
        return 1;
    const double a = s->v[4] + grow, b = s->v[5] + grow;
    return (qx / a) * (qx / a) + (qy / b) * (qy / b) <= 1;
}

static double gwd_ink_at(const D2dRtImpl* rt, int x, int y)
{
    return (255.0 - (double)((at(rt, x, y) >> 8) & 0xFFu)) / 255.0;
}

/* Pixels that are not what they must be: red a little inside the shape (or the
 * stroke, if > 0), white a little outside. (c, s, tx, ty) is the turn and the
 * shift from the shape to the target. *area is the sum of all red. */
static int gwd_wrong(const D2dRtImpl* rt, const GwdRound* shape, double stroke, const float* m, double* area)
{
    const double half = stroke / 2, slack = 1.25;
    int wrong = 0;
    *area = 0;
    for (int y = 0; y < (int)rt->bb->height; ++y)
        for (int x = 0; x < (int)rt->bb->width; ++x)
        {
            const double px = x + 0.5 - m[4], py = y + 0.5 - m[5];
            const double lx = m[0] * px + m[1] * py,
                         ly = m[2] * px + m[3] * py; /* a turn: the inverse is the transpose */
            const int in = gwd_inside(shape, lx, ly, half - slack);
            const int out = !gwd_inside(shape, lx, ly, half + slack);
            const int full = stroke > 0 ? half > slack && in && !gwd_inside(shape, lx, ly, slack - half) : in;
            const int clear = stroke > 0 ? out || gwd_inside(shape, lx, ly, -half - slack) : out;
            const double ink = gwd_ink_at(rt, x, y);
            wrong += (full && ink < 0.99) || (clear && ink > 0.01);
            *area += ink;
        }
    return wrong;
}

enum
{
    GWD_FILL,
    GWD_DRAW
};
static const float kGwdNoTurn[6] = {1, 0, 0, 1, 0, 0};

/* Draws the shape on white; an ellipse through the ellipse methods. */
static void gwd_draw(D2dRtImpl* rt, D2dBrushImpl* brush, const GwdRound* s, int how, double stroke, const float* m)
{
    const float white[4] = {1, 1, 1, 1};
    const double w = s->v[2] - s->v[0], h = s->v[3] - s->v[1];
    const int ellipse = 2 * s->v[4] == w && 2 * s->v[5] == h;
    const float e[4] = {(float)(s->v[0] + w / 2), (float)(s->v[1] + h / 2), (float)s->v[4], (float)s->v[5]};
    float r[6];
    for (int i = 0; i < 6; ++i)
        r[i] = (float)s->v[i];
    rt_BeginDraw(rt);
    rt_Clear(rt, white);
    rt_SetTransform(rt, m);
    if (how == GWD_FILL && ellipse)
        rt_FillEllipse(rt, e, brush);
    else if (how == GWD_FILL)
        rt_FillRoundedRectangle(rt, r, brush);
    else if (ellipse)
        rt_DrawEllipse(rt, e, brush, (float)stroke, NULL);
    else
        rt_DrawRoundedRectangle(rt, r, brush, (float)stroke, NULL);
    rt_SetTransform(rt, kGwdNoTurn);
    W2A_EXPECT(rt_EndDraw(rt, NULL, NULL) == DX_S_OK);
}

static double gwd_check(D2dRtImpl* rt, D2dBrushImpl* brush, GwdRound s, int how, double stroke)
{
    double area = 0;
    gwd_draw(rt, brush, &s, how, stroke, kGwdNoTurn);
    const int wrong = gwd_wrong(rt, &s, how == GWD_DRAW ? stroke : 0, kGwdNoTurn, &area);
    if (wrong != 0)
        printf("%s (%.0f %.0f %.0f %.0f) r %.0f %.0f stroke %.1f: FAIL: %d wrong pixels\n",
               how == GWD_DRAW ? "draw" : "fill", s.v[0], s.v[1], s.v[2], s.v[3], s.v[4], s.v[5], stroke, wrong);
    W2A_EXPECT(wrong == 0);
    return area;
}

/* A shape that the target cuts keeps the form of the part that is left. */
static void test_cut_shapes(D2dRtImpl* rt, D2dBrushImpl* brush, int how, double stroke)
{
    static const double kEllipses[][4] = {
        {400, 300, 200, 200},    {-200, 300, 300, 300},       {400, 800, 300, 300},  {400, -150, 250, 250},
        {-50, 300, 100, 100},    {850, 300, 100, 100},        {0, 0, 300, 300},      {800, 600, 500, 500},
        {-900, 300, 1000, 1000}, {-15700, 300, 16000, 16000}, {-100, 300, 300, 150}, {400, 700, 400, 200},
    };
    static const GwdRound kFar[] = {
        {{-100000, -100000, 400, 300, 40, 40}},   {{400, 300, 100000, 100000, 40, 40}},
        {{-60000, 100, 10, 500, 200, 150}},       {{200, -60000, 700, 20, 250, 250}},
        {{-60000, -60000, 400, 300, 9000, 9000}}, {{-100000, 100, 100000, 100000, 60, 60}},
    };
    for (unsigned i = 0; i < sizeof(kEllipses) / sizeof(kEllipses[0]); ++i)
        (void)gwd_check(rt, brush, gwd_ellipse(kEllipses[i][0], kEllipses[i][1], kEllipses[i][2], kEllipses[i][3]), how,
                        stroke);
    for (unsigned i = 0; i < sizeof(kFar) / sizeof(kFar[0]); ++i)
        (void)gwd_check(rt, brush, kFar[i], how, stroke);
    /* A 300 x 200 panel slides out over each edge; `left` of it stays in view. */
    static const double kLeft[] = {200, 68, 40, 15, 10, 1};
    for (unsigned i = 0; i < sizeof(kLeft) / sizeof(kLeft[0]); ++i)
    {
        const double k = kLeft[i];
        const GwdRound panel[4] = {{{k - 300, 200, k, 400, 40, 40}},
                                   {{800 - k, 200, 1100 - k, 400, 40, 40}},
                                   {{250, k - 200, 550, k, 40, 40}},
                                   {{250, 600 - k, 550, 800 - k, 40, 40}}};
        for (int edge = 0; edge < 4; ++edge)
            (void)gwd_check(rt, brush, panel[edge], how, stroke);
    }
}

static void test_outlines_of_shapes(D2dRtImpl* rt, D2dBrushImpl* brush)
{
    static const double kPi = 3.14159265358979;
    /* The ring has the area its radius and its width give it, thin or thick. */
    static const double kWidth[] = {0.5, 1, 2, 5, 40};
    for (unsigned i = 0; i < sizeof(kWidth) / sizeof(kWidth[0]); ++i)
    {
        const double area = gwd_check(rt, brush, gwd_ellipse(400, 300, 200, 200), GWD_DRAW, kWidth[i]);
        W2A_EXPECT(near(area, 2 * kPi * 200 * kWidth[i], 0.02 * area));
    }
    (void)gwd_check(rt, brush, gwd_ellipse(400, 300, 3, 3), GWD_DRAW, 1);
    (void)gwd_check(rt, brush, gwd_ellipse(400, 300, 10, 10), GWD_DRAW, 40); /* a disc: the hole is closed */
    (void)gwd_check(rt, brush, gwd_ellipse(400, 300, 350, 180), GWD_DRAW, 6);
    const GwdRound flat = {{100, 100, 500, 400, 60, 30}}, button = {{100, 100, 220, 140, 20, 20}},
                   around = {{-50, -50, 850, 650, 40, 40}};
    (void)gwd_check(rt, brush, flat, GWD_DRAW, 4);
    (void)gwd_check(rt, brush, button, GWD_DRAW, 3);
    W2A_EXPECT(gwd_check(rt, brush, around, GWD_DRAW, 4) == 0);

    /* Half transparent: each pixel of an outline is blended once. */
    const float half_red[4] = {1, 0, 0, 0.5f};
    void* glass = NULL;
    rt_CreateSolidColorBrush(rt, half_red, NULL, &glass);
    const GwdRound glassy[2] = {gwd_ellipse(400, 300, 200, 200), flat};
    for (int i = 0; i < 2; ++i)
    {
        double most = 0;
        gwd_draw(rt, (D2dBrushImpl*)glass, &glassy[i], GWD_DRAW, 12, kGwdNoTurn);
        for (int y = 0; y < 600; ++y)
            for (int x = 0; x < 800; ++x)
                most = gwd_ink_at(rt, x, y) > most ? gwd_ink_at(rt, x, y) : most;
        W2A_EXPECT(near(most, 0.5, 0.01));
    }
    brush_Release((D2dBrushImpl*)glass);
}

/* The stroke of a flat ellipse has its width along the normal, so a wide one has
 * a hole that ends early at the tips. Compared with the distance to 2000 points. */
static void test_flat_ellipses(D2dRtImpl* rt, D2dBrushImpl* brush)
{
    static const double kFlat[][3] = {{350, 30, 4}, {350, 100, 30}, {20, 250, 4}, {350, 60, 10}, {300, 200, 90}};
    for (unsigned i = 0; i < sizeof(kFlat) / sizeof(kFlat[0]); ++i)
    {
        const double rx = kFlat[i][0], ry = kFlat[i][1], half = kFlat[i][2] / 2;
        const GwdRound s = gwd_ellipse(400, 300, rx, ry);
        int wrong = 0;
        gwd_draw(rt, brush, &s, GWD_DRAW, 2 * half, kGwdNoTurn);
        for (int y = 2; y < 600; y += 5)
            for (int x = 2; x < 800; x += 5)
            {
                double least = 1e12, c = 1, n = 0;
                for (int k = 0; k < 2000; ++k)
                {
                    const double dx = 400 + rx * c - (x + 0.5), dy = 300 + ry * n - (y + 0.5);
                    const double turned = c * 0.99999506520185817 - n * 0.0031415874858795635; /* 360 / 2000 degrees */
                    n = n * 0.99999506520185817 + c * 0.0031415874858795635;
                    c = turned;
                    least = dx * dx + dy * dy < least ? dx * dx + dy * dy : least;
                }
                const double ink = gwd_ink_at(rt, x, y), in = half - 1.5, out = half + 1.5;
                wrong += (in > 0 && least < in * in && ink < 0.99) || (least > out * out && ink > 0.01);
            }
        if (wrong != 0)
            printf("flat ellipse %.0f x %.0f stroke %.0f: FAIL: %d wrong pixels\n", rx, ry, 2 * half, wrong);
        W2A_EXPECT(wrong == 0);
    }
}

/* SetTransform: corners grow with the shape, a mirrored shape is a shape, and a turned outline turns. */
static void test_transformed_shapes(D2dRtImpl* rt, D2dBrushImpl* brush)
{
    static const float kTwice[6] = {2, 0, 0, 2, 0, 0}, kMirror[6] = {-1, 0, 0, 1, 800, 0};
    static const float kTurn[6] = {0.8f, 0.6f, -0.6f, 0.8f, 400, 300};
    const GwdRound small[2] = {gwd_ellipse(200, 150, 90, 60), {{50, 50, 250, 200, 30, 20}}};
    const GwdRound large[2] = {gwd_ellipse(400, 300, 180, 120), {{100, 100, 500, 400, 60, 40}}};
    const GwdRound mirrored[2] = {gwd_ellipse(600, 150, 90, 60), {{550, 50, 750, 200, 30, 20}}};
    const GwdRound centred[2] = {gwd_ellipse(0, 0, 240, 130), {{-200, -100, 200, 100, 60, 40}}};
    double area = 0;
    for (int i = 0; i < 2; ++i)
    {
        for (int how = GWD_FILL; how <= GWD_DRAW; ++how)
        {
            const double stroke = how == GWD_DRAW ? 4 : 0;
            gwd_draw(rt, brush, &small[i], how, stroke, kTwice);
            W2A_EXPECT(gwd_wrong(rt, &large[i], stroke, kGwdNoTurn, &area) == 0);
            gwd_draw(rt, brush, &small[i], how, stroke, kMirror);
            W2A_EXPECT(gwd_wrong(rt, &mirrored[i], stroke, kGwdNoTurn, &area) == 0);
        }
        gwd_draw(rt, brush, &centred[i], GWD_DRAW, 4, kTurn);
        W2A_EXPECT(gwd_wrong(rt, &centred[i], 4, kTurn, &area) == 0);
    }
}
