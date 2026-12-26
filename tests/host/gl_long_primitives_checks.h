/* tests/host/gl_long_primitives_checks.h -- the checks shared by
 * test_gl_long_primitives64.c and test_gl_long_primitives32.c: a primitive of
 * more vertices than the DLL's vertex buffer holds is drawn whole.
 *
 * The includer brings the DLL source and:
 *   GL_TEST_NAME    the test's name
 *   GL_TEST_BUFFER  vertices the DLL buffers before it draws (1024, 256)
 *   GL_TEST_PRODUCTS  matrix products done so far, where the DLL counts them
 *
 * Every long primitive here is flat almost everywhere: all its vertices sit in
 * two or three corners of the target, so that exactly one pair of triangles (or
 * one line) has an area, and that pair covers the whole 8x8 target. Where in
 * the vertex list the pair sits is chosen: at the start, across the place
 * where the buffer fills, at the end. A cut primitive, a dropped or repeated
 * vertex and a piece that faces the other way all show as black pixels.
 * Numbers are the published GL enum values. */
enum
{
    kPoints = 0,
    kLines = 1,
    kLineLoop = 2,
    kLineStrip = 3,
    kTriangles = 4,
    kTriStrip = 5,
    kTriFan = 6,
    kQuads = 7,
    kQuadStrip = 8,
    kPolygon = 9,
    kCullFace = 0x0B44,
    kFront = 0x0404,
    kBack = 0x0405,
    kRgba = 0x1908,
    kUbyte = 0x1401,
    kSide = 8,
};

static unsigned char g_px[kSide * kSide * 4];

static void clear_target(void)
{
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(0x4000 /* GL_COLOR_BUFFER_BIT */);
}

static int is_white(int x, int y)
{
    const unsigned char* p = &g_px[(y * kSide + x) * 4];
    return p[0] == 0xFF && p[1] == 0xFF && p[2] == 0xFF;
}

static int white_pixels(void)
{
    int n = 0;
    glReadPixels(0, 0, kSide, kSide, kRgba, kUbyte, g_px);
    for (int y = 0; y < kSide; ++y)
        for (int x = 0; x < kSide; ++x)
            n += is_white(x, y);
    return n;
}

/* Where vertex `i` of a primitive of `n` vertices is, when its one pair of real
 * triangles starts at vertex `at`. Writes x and y in clip space. */
typedef void (*Layout)(int i, int n, int at, float* x, float* y);

/* Strips: pairs (top, bottom) at the left edge up to the pair that holds `at`,
 * at the right edge after it. Counter-clockwise, so front-facing. */
static void strip_layout(int i, int n, int at, float* x, float* y)
{
    (void)n;
    *x = (i / 2 <= at / 2) ? -1.0f : 1.0f;
    *y = (i & 1) ? -1.0f : 1.0f;
}

/* Fans: the hub bottom-left, then the rim: bottom-right up to `at`, top-right
 * for one vertex, top-left from there on. Counter-clockwise. */
static void fan_layout(int i, int n, int at, float* x, float* y)
{
    (void)n;
    if (i == 0)
    {
        *x = -1.0f;
        *y = -1.0f;
    }
    else if (i <= at)
    {
        *x = 1.0f;
        *y = -1.0f;
    }
    else if (i == at + 1)
    {
        *x = 1.0f;
        *y = 1.0f;
    }
    else
    {
        *x = -1.0f;
        *y = 1.0f;
    }
}

/* Lists of triangles: all in the bottom-left corner but the two that start at
 * vertex `at` (a multiple of 3). */
static void triangles_layout(int i, int n, int at, float* x, float* y)
{
    static const float quad[6][2] = {{-1, -1}, {1, -1}, {1, 1}, {-1, -1}, {1, 1}, {-1, 1}};
    (void)n;
    *x = -1.0f;
    *y = -1.0f;
    if (i >= at && i < at + 6)
    {
        *x = quad[i - at][0];
        *y = quad[i - at][1];
    }
}

/* Lists of quads: all in the bottom-left corner but the one at vertex `at` (a
 * multiple of 4). */
static void quads_layout(int i, int n, int at, float* x, float* y)
{
    static const float quad[4][2] = {{-1, -1}, {1, -1}, {1, 1}, {-1, 1}};
    (void)n;
    *x = -1.0f;
    *y = -1.0f;
    if (i >= at && i < at + 4)
    {
        *x = quad[i - at][0];
        *y = quad[i - at][1];
    }
}

static void emit(unsigned mode, int n, int at, Layout layout)
{
    glBegin(mode);
    for (int i = 0; i < n; ++i)
    {
        float x, y;
        layout(i, n, at, &x, &y);
        glVertex2f(x, y);
    }
    glEnd();
}

/* Draw with glBegin/glEnd and return the number of white pixels. */
static int drawn(unsigned mode, int n, int at, Layout layout)
{
    clear_target();
    emit(mode, n, at, layout);
    return white_pixels();
}

static void expect_full(const char* what, unsigned mode, int n, int at, Layout layout)
{
    const int got = drawn(mode, n, at, layout);
    if (got != kSide * kSide)
    {
        printf("%s: %d vertices, real triangles at vertex %d: %d of %d pixels\n", what, n, at, got, kSide * kSide);
        ++g_w2a_failures;
    }
}

static void check_immediate(void)
{
    const int B = GL_TEST_BUFFER;
    const int sizes[] = {B - 2,     B - 1, B,         B + 1,     B + 2,     B + 4,
                         2 * B - 2, 2 * B, 2 * B + 2, 3 * B - 4, 3 * B + 2, 12 * B};
    glColor3f(1.0f, 1.0f, 1.0f);
    for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); ++s)
    {
        const int n = sizes[s];
        /* The real pair at the start, across each buffer fill, and at the end. */
        const int at_list[] = {0, B - 4, B - 2, B, B + 2, 2 * B - 4, 2 * B - 2, n - 4};
        for (unsigned a = 0; a < sizeof(at_list) / sizeof(at_list[0]); ++a)
        {
            const int at = at_list[a] & ~1;
            if (at < 0 || at + 4 > (n & ~1))
                continue;
            expect_full("triangle strip", kTriStrip, n, at, strip_layout);
            expect_full("quad strip", kQuadStrip, n, at, strip_layout);
            if (at >= 1 && at + 3 <= n)
            {
                expect_full("triangle fan", kTriFan, n, at, fan_layout);
                expect_full("polygon", kPolygon, n, at, fan_layout);
            }
            if (at + 6 <= n)
                expect_full("triangles", kTriangles, n, at - at % 3, triangles_layout);
            if (at + 4 <= n)
                expect_full("quads", kQuads, n, at - at % 4, quads_layout);
        }
    }
    /* Every piece of a long strip or fan faces the way the first one does. */
    glEnable(kCullFace);
    for (int at = 0; at + 4 <= 6 * B; at += B / 2 - 2)
    {
        glCullFace(kBack);
        expect_full("culled triangle strip", kTriStrip, 6 * B, at & ~1, strip_layout);
        if (at >= 1)
            expect_full("culled triangle fan", kTriFan, 6 * B, at, fan_layout);
        glCullFace(kFront);
        W2A_EXPECT(drawn(kTriStrip, 6 * B, at & ~1, strip_layout) == 0);
        if (at >= 1)
            W2A_EXPECT(drawn(kTriFan, 6 * B, at, fan_layout) == 0);
    }
    glCullFace(kBack);
    glDisable(kCullFace);
    /* Too few vertices for a primitive, and nothing carried into the next one:
     * after a long strip, a short one draws only itself. */
    for (int n = 0; n < 3; ++n)
    {
        W2A_EXPECT(drawn(kTriStrip, n, 0, strip_layout) == 0);
        W2A_EXPECT(drawn(kTriFan, n, 1, fan_layout) == 0);
        W2A_EXPECT(drawn(kTriangles, n, 0, triangles_layout) == 0);
    }
    expect_full("triangle strip", kTriStrip, 5 * B, 0, strip_layout);
    clear_target();
    glBegin(kTriStrip); /* the left half */
    glVertex2f(-1.0f, 1.0f);
    glVertex2f(-1.0f, -1.0f);
    glVertex2f(0.0f, 1.0f);
    glVertex2f(0.0f, -1.0f);
    glEnd();
    W2A_EXPECT(white_pixels() == kSide * kSide / 2);
    W2A_EXPECT(is_white(0, 0) && is_white(3, 7) && !is_white(4, 0) && !is_white(7, 7));
    W2A_EXPECT(glGetError() == 0u);
}

/* Lines: a strip that runs along the bottom, then up the right side; the loop
 * closes along the diagonal. */
static void line_layout(int i, int n, int at, float* x, float* y)
{
    *x = (i <= at) ? -0.9f : 0.9f;
    *y = (i == n - 1) ? 0.9f : -0.9f;
}

static void check_long_lines(void)
{
    const int B = GL_TEST_BUFFER;
    /* glBegin lines. The strip's one long segment is the bottom row. */
    for (int at = 0; at + 3 <= 3 * B; at += B / 2 - 1)
    {
        (void)drawn(kLineStrip, 3 * B, at, line_layout);
        if (!is_white(4, 0) || !is_white(7, 4))
        {
            printf("line strip, segment at vertex %d: bottom %d, right %d\n", at, is_white(4, 0), is_white(7, 4));
            ++g_w2a_failures;
        }
        W2A_EXPECT(!is_white(3, 3) && !is_white(4, 4));
        /* The loop also returns from its last vertex to its first. */
        (void)drawn(kLineLoop, 3 * B, at, line_layout);
        if (!is_white(4, 0) || !is_white(7, 4) ||
            !(is_white(3, 3) || is_white(4, 4) || is_white(3, 4) || is_white(4, 3)))
        {
            printf("line loop, segment at vertex %d: not closed\n", at);
            ++g_w2a_failures;
        }
    }
}

/* The row and column that a one-pixel-wide figure covers, and nothing else. */
static int only_row(int y, int x0, int x1)
{
    int ok = white_pixels() == x1 - x0 + 1;
    for (int x = x0; x <= x1; ++x)
        ok = ok && is_white(x, y);
    return ok;
}

/* A line and a point land on the pixels that contain them: pixel p covers window
 * coordinates p to p + 1, whether the program aims at its middle (the usual
 * advice) or at its lower border. */
static void check_line_pixels(void)
{
    static const float offs[] = {0.0f, 0.25f, 0.5f, 0.9f};
    glMatrixMode(0x1701 /* GL_PROJECTION */);
    glLoadIdentity();
    glOrtho(0.0, kSide, 0.0, kSide, -1.0, 1.0);
    for (unsigned o = 0; o < sizeof(offs) / sizeof(offs[0]); ++o)
    {
        for (int y = 0; y < kSide; ++y)
        {
            clear_target();
            glBegin(kLines);
            glVertex2f(offs[o], (float)y + offs[o]);
            glVertex2f(7.0f + offs[o], (float)y + offs[o]);
            glEnd();
            const int line_ok = only_row(y, 0, 7);
            clear_target();
            glBegin(kPoints);
            glVertex2f((float)y + offs[o], (float)y + offs[o]);
            glEnd();
            const int point_ok = only_row(y, y, y);
            if (!line_ok || !point_ok)
            {
                printf("pixel %d + %.2f: line %d, point %d\n", y, (double)offs[o], line_ok, point_ok);
                ++g_w2a_failures;
            }
        }
    }
    glLoadIdentity();
    glMatrixMode(0x1700 /* GL_MODELVIEW */);
}

static float g_verts[12 * GL_TEST_BUFFER * 2 + 8];
static unsigned short g_idx16[12 * GL_TEST_BUFFER + 4];
static unsigned char g_idx8[256];
static unsigned int g_idx32[12 * GL_TEST_BUFFER + 4];

static void fill_arrays(int n, int at, Layout layout)
{
    for (int i = 0; i < n; ++i)
    {
        layout(i, n, at, &g_verts[2 * i], &g_verts[2 * i + 1]);
        g_idx16[i] = (unsigned short)i;
        g_idx32[i] = (unsigned)i;
    }
}

static void check_arrays(void)
{
    const int B = GL_TEST_BUFFER;
    /* Vertex arrays, direct and indexed, with a first vertex that is not 0. */
    glEnableClientState(0x8074 /* GL_VERTEX_ARRAY */);
    const int sizes[] = {B - 2, B, B + 2, 2 * B + 2, 3 * B - 4, 12 * B};
    for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); ++s)
    {
        const int n = sizes[s];
        const int at_list[] = {0, B - 2, B, 2 * B - 2, n - 4};
        for (unsigned a = 0; a < sizeof(at_list) / sizeof(at_list[0]); ++a)
        {
            const int at = at_list[a] & ~1;
            if (at < 0 || at + 4 > n)
                continue;
            fill_arrays(n, at, strip_layout);
            glVertexPointer(2, 0x1406 /* GL_FLOAT */, 0, g_verts);
            clear_target();
            glDrawArrays(kTriStrip, 0, n);
            W2A_EXPECT(white_pixels() == kSide * kSide);
            clear_target();
            glDrawElements(kTriStrip, n, 0x1403 /* GL_UNSIGNED_SHORT */, g_idx16);
            W2A_EXPECT(white_pixels() == kSide * kSide);
            clear_target();
            glDrawElements(kQuadStrip, n, 0x1405 /* GL_UNSIGNED_INT */, g_idx32);
            W2A_EXPECT(white_pixels() == kSide * kSide);
            if (at >= 2)
            {
                /* Two vertices later: the same strip, two vertices shorter. */
                clear_target();
                glDrawArrays(kTriStrip, 2, n - 2);
                W2A_EXPECT(white_pixels() == kSide * kSide);
            }
            if (at >= 1)
            {
                fill_arrays(n, at, fan_layout);
                clear_target();
                glDrawArrays(kTriFan, 0, n);
                W2A_EXPECT(white_pixels() == kSide * kSide);
                clear_target();
                glDrawElements(kTriFan, n, 0x1405, g_idx32);
                W2A_EXPECT(white_pixels() == kSide * kSide);
            }
        }
    }
    /* Lists, indexed by bytes as well: a full buffer's worth and one past it. */
    for (int i = 0; i < 256; ++i)
        g_idx8[i] = (unsigned char)i;
    fill_arrays(256, 252, quads_layout);
    clear_target();
    glDrawElements(kQuads, 256, kUbyte, g_idx8);
    W2A_EXPECT(white_pixels() == kSide * kSide);
    fill_arrays(3 * B, 2 * B - (2 * B) % 4, quads_layout);
    clear_target();
    glDrawArrays(kQuads, 0, 3 * B);
    W2A_EXPECT(white_pixels() == kSide * kSide);
    fill_arrays(3 * B, B - B % 3, triangles_layout);
    clear_target();
    glDrawElements(kTriangles, 3 * B, 0x1403, g_idx16);
    W2A_EXPECT(white_pixels() == kSide * kSide);
#ifdef GL_TEST_PRODUCTS
    /* The combined matrix is worked out per draw, not per vertex. */
    fill_arrays(999, 0, triangles_layout);
    glVertexPointer(2, 0x1406, 0, g_verts);
    clear_target();
    const unsigned long long before = GL_TEST_PRODUCTS;
    glDrawArrays(kTriangles, 0, 999);
    const unsigned long long products = GL_TEST_PRODUCTS - before;
    if (products > 2u)
        printf("999 vertices: %llu matrix products\n", products);
    W2A_EXPECT(products <= 2u);
    W2A_EXPECT(white_pixels() == kSide * kSide);
#endif
    W2A_EXPECT(glGetError() == 0u);
}

int main(void)
{
    HDC dc = (HDC)(size_t)0x10;
    HGLRC rc = wglCreateContext(dc);
    W2A_EXPECT(wglMakeCurrent(dc, rc) == 1);
    glViewport(0, 0, kSide, kSide);
    check_immediate();
    check_arrays();
    check_long_lines();
    check_line_pixels();
    (void)wglMakeCurrent(dc, (HGLRC)0);
    (void)wglDeleteContext(rc);
    return w2a_finish(GL_TEST_NAME);
}
