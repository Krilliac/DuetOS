/* tests/host/gl_display_lists_checks.h -- the checks shared by
 * test_gl_display_lists64.c and test_gl_display_lists32.c: display lists, and
 * the OpenGL 1.1 calls that only take another argument type.
 *
 * The includer brings the DLL source, gl_host_threads.h and:
 *   GL_TEST_NAME      the test's name
 *   g_fail_alloc_at   > 0: that allocation from now on fails, once
 *   g_live_allocs     allocations not freed yet
 * Numbers are the published GL enum values. */
#include <pthread.h>

enum
{
    kSide = 8,
    kPoints = 0,
    kTriangles = 4,
    kTriStrip = 5,
    kQuads = 7,
    kCompile = 0x1300,
    kCompileAndExecute = 0x1301,
    kInvalidEnum = 0x0500,
    kInvalidValue = 0x0501,
    kInvalidOperation = 0x0502,
    kOutOfMemory = 0x0505,
    kTexture2d = 0x0DE1,
    kAlphaTest = 0x0BC0,
    kRgba = 0x1908,
    kUbyte = 0x1401,
    kUshort = 0x1403,
    kFloat = 0x1406,
};

static unsigned char g_px[kSide * kSide * 4];

static void clear_target(void)
{
    glClearColor(0.0f, 0.0f, 0.0f, 1.0f);
    glClear(0x4000 /* GL_COLOR_BUFFER_BIT */);
}

/* Pixels of colour r, g, b in the target. */
static int count_of(int r, int g, int b)
{
    int n = 0;
    glReadPixels(0, 0, kSide, kSide, kRgba, kUbyte, g_px);
    for (int i = 0; i < kSide * kSide; ++i)
        n += g_px[4 * i] == r && g_px[4 * i + 1] == g && g_px[4 * i + 2] == b;
    return n;
}

static int is_at(int x, int y, int r, int g, int b)
{
    const unsigned char* p = &g_px[(y * kSide + x) * 4];
    return p[0] == r && p[1] == g && p[2] == b;
}

enum
{
    kAll = kSide * kSide,
};

/* A quad over x0..x1, y0..y1 of clip space. */
static void quad(float x0, float y0, float x1, float y1)
{
    glBegin(kQuads);
    glVertex2f(x0, y0);
    glVertex2f(x1, y0);
    glVertex2f(x1, y1);
    glVertex2f(x0, y1);
    glEnd();
}

static void check_record_and_play(void)
{
    /* Recorded is not drawn; called is. */
    const unsigned red = glGenLists(1);
    W2A_EXPECT(red != 0u && glIsList(red));
    clear_target();
    glNewList(red, kCompile);
    glColor3f(1.0f, 0.0f, 0.0f);
    glBegin(kTriangles);
    glVertex3f(-1.0f, -1.0f, 0.0f);
    glVertex3f(3.0f, -1.0f, 0.0f);
    glVertex3f(-1.0f, 3.0f, 0.0f);
    glEnd();
    glEndList();
    W2A_EXPECT(count_of(0, 0, 0) == kAll);
    glCallList(red);
    W2A_EXPECT(count_of(255, 0, 0) == kAll);
    /* What a list sets stays set, as with the calls themselves. */
    clear_target();
    glColor3f(0.0f, 0.0f, 1.0f);
    glCallList(red);
    quad(-1.0f, -1.0f, 0.0f, 1.0f);
    W2A_EXPECT(count_of(255, 0, 0) == kAll);
    /* Drawn while recorded, and again when called. */
    clear_target();
    glNewList(7u, kCompileAndExecute);
    glColor3f(0.0f, 1.0f, 0.0f);
    quad(-1.0f, -1.0f, 1.0f, 1.0f);
    glEndList();
    W2A_EXPECT(glIsList(7u));
    W2A_EXPECT(count_of(0, 255, 0) == kAll);
    clear_target();
    glCallList(7u);
    W2A_EXPECT(count_of(0, 255, 0) == kAll);
    /* Transforms, and a list in a list: four quarter squares. */
    const unsigned at = glGenLists(3);
    glNewList(at, kCompile);
    quad(0.0f, 0.0f, 0.5f, 0.5f);
    glEndList();
    glNewList(at + 1u, kCompile);
    glPushMatrix();
    glTranslatef(-1.0f, -1.0f, 0.0f);
    glCallList(at);
    glTranslated(1.0, 1.0, 0.0);
    glScalef(2.0f, 2.0f, 1.0f);
    glCallList(at);
    glPopMatrix();
    glEndList();
    clear_target();
    glColor3f(1.0f, 1.0f, 1.0f);
    glCallList(at + 1u);
    W2A_EXPECT(count_of(255, 255, 255) == 4 + 16);
    W2A_EXPECT(is_at(0, 0, 255, 255, 255) && is_at(1, 1, 255, 255, 255) && !is_at(2, 0, 255, 255, 255));
    W2A_EXPECT(is_at(4, 4, 255, 255, 255) && is_at(7, 7, 255, 255, 255) && !is_at(3, 4, 255, 255, 255));
    /* The matrix is what it was. */
    clear_target();
    glCallList(at);
    W2A_EXPECT(count_of(255, 255, 255) == 4);
    W2A_EXPECT(is_at(4, 4, 255, 255, 255));
    /* The inner list is looked up when it is played. */
    glNewList(at, kCompile);
    glEndList();
    clear_target();
    glCallList(at + 1u);
    W2A_EXPECT(count_of(0, 0, 0) == kAll);
    /* Vertices of a list between a glBegin and a glEnd outside it. */
    glNewList(at + 2u, kCompile);
    glVertex2i(1, -1);
    glVertex2d(1.0, 1.0);
    glEndList();
    clear_target();
    glBegin(kQuads);
    glVertex2s(-1, -1);
    glCallList(at + 2u);
    glVertex2f(-1.0f, 1.0f);
    glEnd();
    W2A_EXPECT(count_of(255, 255, 255) == kAll);
    /* Matrices that are recorded in full, and state. */
    glNewList(at, kCompile);
    glMatrixMode(0x1701 /* GL_PROJECTION */);
    glPushMatrix();
    glLoadIdentity();
    glOrtho(0.0, kSide, 0.0, kSide, -1.0, 1.0);
    glClearColor(0.0f, 0.0f, 1.0f, 1.0f);
    glEnable(0x0C11 /* GL_SCISSOR_TEST */);
    glScissor(0, 0, 2, kSide);
    glRecti(0, 0, kSide, kSide);
    glDisable(0x0C11);
    glPopMatrix();
    glMatrixMode(0x1700 /* GL_MODELVIEW */);
    glEndList();
    clear_target();
    glCallList(at);
    W2A_EXPECT(count_of(255, 255, 255) == 2 * kSide);
    glClear(0x4000);
    W2A_EXPECT(count_of(0, 0, 255) == kAll);
    glDeleteLists(at, 3);
    glDeleteLists(red, 1);
    glDeleteLists(7u, 1);
    W2A_EXPECT(!glIsList(at) && !glIsList(at + 2u) && !glIsList(red) && !glIsList(7u));
    clear_target();
    glCallList(red); /* no such list: nothing, and no error */
    W2A_EXPECT(count_of(0, 0, 0) == kAll);
    W2A_EXPECT(glGetError() == 0u);
}

static int get_int(unsigned pname)
{
    int v = -1;
    glGetIntegerv(pname, &v);
    return v;
}

static void check_names_and_errors(void)
{
    W2A_EXPECT(glGenLists(0) == 0u && glGetError() == 0u);
    W2A_EXPECT(glGenLists(-1) == 0u && glGetError() == kInvalidValue);
    W2A_EXPECT(glGenLists(0x7FFFFFFF) == 0u && glGetError() == kOutOfMemory);
    glDeleteLists(1u, -1);
    W2A_EXPECT(glGetError() == kInvalidValue);
    glEndList();
    W2A_EXPECT(glGetError() == kInvalidOperation);
    glNewList(0u, kCompile);
    W2A_EXPECT(glGetError() == kInvalidValue && get_int(0x0B33 /* GL_LIST_INDEX */) == 0);
    glNewList(1u, 0x1302);
    W2A_EXPECT(glGetError() == kInvalidEnum && get_int(0x0B33) == 0);
    glNewList(3u, kCompile);
    W2A_EXPECT(get_int(0x0B33) == 3 && get_int(0x0B30 /* GL_LIST_MODE */) == kCompile);
    glNewList(4u, kCompile);
    W2A_EXPECT(glGetError() == kInvalidOperation && get_int(0x0B33) == 3);
    W2A_EXPECT(!glIsList(3u)); /* not before glEndList */
    glEndList();
    W2A_EXPECT(glIsList(3u) && !glIsList(4u));
    glBegin(kTriangles);
    glNewList(4u, kCompile);
    W2A_EXPECT(glGenLists(1) == 0u);
    glEnd();
    W2A_EXPECT(glGetError() == kInvalidOperation && get_int(0x0B33) == 0);
    /* Ranges are in a row and do not touch what exists. */
    const unsigned a = glGenLists(5);
    const unsigned b = glGenLists(3);
    W2A_EXPECT(a > 3u && b >= a + 5u);
    glDeleteLists(a + 1u, 2);
    W2A_EXPECT(glIsList(a) && !glIsList(a + 1u) && !glIsList(a + 2u) && glIsList(a + 3u));
    /* The last name there is, and a range that has to go before it. */
    glNewList(0xFFFFFFFFu, kCompile);
    glEndList();
    W2A_EXPECT(glIsList(0xFFFFFFFFu));
    const unsigned c = glGenLists(2);
    W2A_EXPECT(c != 0u && c + 1u != 0u && c + 1u != 0xFFFFFFFFu);
    W2A_EXPECT(glIsList(c) && glIsList(c + 1u) && glIsList(a) && glIsList(b + 2u) && glIsList(3u));
    const unsigned d = glGenLists(1000);
    W2A_EXPECT(d != 0u && glIsList(d + 999u) && glIsList(0xFFFFFFFFu));
    glDeleteLists(0u, 0x7FFFFFFF);
    glDeleteLists(0x7FFFFFFFu, 0x7FFFFFFF);
    glDeleteLists(0xFFFFFFFEu, 5);
    W2A_EXPECT(!glIsList(d) && !glIsList(3u) && !glIsList(0xFFFFFFFFu));
    W2A_EXPECT(glGetError() == 0u);
}

static void check_call_lists(void)
{
    /* List base + n draws column n in white. */
    const unsigned base = glGenLists(256);
    W2A_EXPECT(base != 0u);
    glMatrixMode(0x1701);
    glLoadIdentity();
    glOrtho(0.0, kSide, 0.0, kSide, -1.0, 1.0);
    glColor3f(1.0f, 1.0f, 1.0f);
    for (int i = 0; i < kSide; ++i)
    {
        glNewList(base + (unsigned)i, kCompile);
        glRectf((float)i, 0.0f, (float)i + 1.0f, (float)kSide);
        glEndList();
    }
    static const unsigned char ub[3] = {1, 3, 7};
    static const signed char sb[3] = {1, 3, 7};
    static const unsigned short us[3] = {1, 3, 7};
    static const short ss[3] = {1, 3, 7};
    static const unsigned ui[3] = {1, 3, 7};
    static const float fl[3] = {1.0f, 3.9f, 7.0f};
    static const unsigned char b2[6] = {0, 1, 0, 3, 0, 7};
    static const unsigned char b3[9] = {0, 0, 1, 0, 0, 3, 0, 0, 7};
    static const unsigned char b4[12] = {0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 7};
    const struct
    {
        unsigned type;
        const void* names;
    } kinds[] = {{0x1400, sb}, {0x1401, ub}, {0x1402, ss}, {0x1403, us}, {0x1404, ui},
                 {0x1405, ui}, {0x1406, fl}, {0x1407, b2}, {0x1408, b3}, {0x1409, b4}};
    glListBase(base);
    W2A_EXPECT(get_int(0x0B32 /* GL_LIST_BASE */) == (int)base);
    for (unsigned k = 0; k < sizeof(kinds) / sizeof(kinds[0]); ++k)
    {
        clear_target();
        glCallLists(3, kinds[k].type, kinds[k].names);
        const int ok = count_of(255, 255, 255) == 3 * kSide && is_at(1, 0, 255, 255, 255) &&
                       is_at(3, 4, 255, 255, 255) && is_at(7, 7, 255, 255, 255);
        if (!ok)
        {
            printf("glCallLists with names of type %#x drew the wrong lists\n", kinds[k].type);
            ++g_w2a_failures;
        }
    }
    clear_target();
    glCallLists(-1, kUbyte, ub);
    W2A_EXPECT(glGetError() == kInvalidValue);
    glCallLists(3, 0x140A, ub);
    W2A_EXPECT(glGetError() == kInvalidEnum);
    glCallLists(0, kUbyte, ub);
    /* A negative name goes below the base. */
    static const signed char below[1] = {-2};
    glListBase(base + 4u);
    glCallLists(1, 0x1400, below);
    W2A_EXPECT(count_of(255, 255, 255) == kSide && is_at(2, 0, 255, 255, 255));
    /* In a list: the names are kept, the base is that of the call. */
    unsigned char text[3] = {0, 1, 2};
    glNewList(base + 100u, kCompile);
    glCallLists(3, kUbyte, text);
    glEndList();
    text[0] = text[1] = text[2] = 77;
    glListBase(base + 5u);
    clear_target();
    glCallList(base + 100u);
    W2A_EXPECT(count_of(255, 255, 255) == 3 * kSide && is_at(5, 0, 255, 255, 255) && is_at(7, 0, 255, 255, 255));
    glListBase(0u);
    glDeleteLists(base, 256);
    glMatrixMode(0x1701);
    glLoadIdentity();
    glMatrixMode(0x1700);
    W2A_EXPECT(glGetError() == 0u);
}

static void check_what_a_list_keeps(void)
{
    /* Client arrays: the elements of the time of recording. */
    float pos[8] = {-1, 1, -1, -1, 1, 1, 1, -1};
    float col[16] = {0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1};
    const unsigned short idx[4] = {0, 1, 2, 3};
    glEnableClientState(0x8074 /* GL_VERTEX_ARRAY */);
    glEnableClientState(0x8076 /* GL_COLOR_ARRAY */);
    glVertexPointer(2, kFloat, 0, pos);
    glColorPointer(4, kFloat, 0, col);
    glNewList(1u, kCompile);
    glDrawArrays(kTriStrip, 0, 4);
    glEndList();
    glNewList(2u, kCompile);
    glDrawElements(kTriStrip, 4, kUshort, idx);
    glEndList();
    for (int i = 0; i < 8; ++i)
        pos[i] = 9.0f;
    glDisableClientState(0x8074);
    glDisableClientState(0x8076);
    glVertexPointer(2, kFloat, 0, NULL);
    for (unsigned l = 1; l <= 2; ++l)
    {
        clear_target();
        W2A_EXPECT(count_of(0, 0, 0) == kAll);
        glCallList(l);
        W2A_EXPECT(count_of(0, 255, 0) == kAll);
    }
    /* Drawn while recorded too, from an element that is not the first. */
    float line[6] = {5.0f, 5.0f, -0.9f, -0.9f, 0.9f, -0.9f};
    glEnableClientState(0x8074);
    glVertexPointer(2, kFloat, 0, line);
    glColor3f(1.0f, 1.0f, 1.0f);
    clear_target();
    glNewList(1u, kCompileAndExecute);
    glDrawArrays(1 /* GL_LINES */, 1, 2);
    glEndList();
    W2A_EXPECT(count_of(255, 255, 255) == kSide && is_at(0, 0, 255, 255, 255) && is_at(7, 0, 255, 255, 255));
    glDisableClientState(0x8074);
    clear_target();
    glCallList(1u);
    W2A_EXPECT(count_of(255, 255, 255) == kSide);
    /* Texels: copied, whatever the row alignment is then and later. */
    unsigned tex = 0;
    glGenTextures(1, &tex);
    unsigned char texels[3 * 8] = {0};
    for (int row = 0; row < 3; ++row)
        for (int x = 0; x < 2; ++x)
        {
            texels[row * 8 + 3 * x] = 255;
            texels[row * 8 + 3 * x + 2] = 255;
        }
    glNewList(3u, kCompile);
    glBindTexture(kTexture2d, tex);
    glTexParameteri(kTexture2d, 0x2801 /* GL_TEXTURE_MIN_FILTER */, 0x2600 /* GL_NEAREST */);
    glTexImage2D(kTexture2d, 0, 0x1907, 2, 3, 0, 0x1907 /* GL_RGB */, kUbyte, texels);
    glEndList();
    memset(texels, 0, sizeof(texels));
    unsigned char green[4] = {0, 255, 0, 255};
    glNewList(4u, kCompile);
    glTexSubImage2D(kTexture2d, 0, 1, 2, 1, 1, kRgba, kUbyte, green);
    glEndList();
    memset(green, 0, sizeof(green));
    int side = -1;
    glGetTexLevelParameteriv(kTexture2d, 0, 0x1000 /* GL_TEXTURE_WIDTH */, &side);
    W2A_EXPECT(side == 0);
    glPixelStorei(0x0CF5 /* GL_UNPACK_ALIGNMENT */, 8);
    glCallList(3u);
    glCallList(4u);
    W2A_EXPECT(get_int(0x0CF5) == 8);
    glPixelStorei(0x0CF5, 4);
    glGetTexLevelParameteriv(kTexture2d, 0, 0x1000, &side);
    W2A_EXPECT(side == 2);
    glGetTexLevelParameteriv(kTexture2d, 0, 0x1001 /* GL_TEXTURE_HEIGHT */, &side);
    W2A_EXPECT(side == 3);
    unsigned char back[2 * 3 * 4];
    memset(back, 0x5A, sizeof(back));
    glGetTexImage(kTexture2d, 0, kRgba, kUbyte, back);
    int wrong = 0;
    for (int i = 0; i < 6; ++i)
        wrong += i == 5 ? (back[20] != 0 || back[21] != 255 || back[22] != 0)
                        : (back[4 * i] != 255 || back[4 * i + 1] != 0 || back[4 * i + 2] != 255);
    W2A_EXPECT(wrong == 0);
    glDeleteTextures(1, &tex);
    /* A list that calls itself ends. */
    glNewList(5u, kCompile);
    quad(-1.0f, -1.0f, 1.0f, 1.0f);
    glCallList(5u);
    glEndList();
    clear_target();
    glColor3f(1.0f, 1.0f, 1.0f);
    glCallList(5u);
    W2A_EXPECT(count_of(255, 255, 255) == kAll);
    /* A long one. */
    glNewList(6u, kCompile);
    for (int i = 0; i < 5000; ++i)
        quad(-2.0f, -2.0f, -1.5f, -1.5f);
    quad(-1.0f, -1.0f, 1.0f, 1.0f);
    glEndList();
    clear_target();
    glCallList(6u);
    W2A_EXPECT(count_of(255, 255, 255) == kAll);
    /* No memory: the old list stays, and the next one is fine. */
    clear_target();
    glNewList(6u, kCompile);
    g_fail_alloc_at = 1;
    glColor3f(0.0f, 0.0f, 1.0f);
    g_fail_alloc_at = 0;
    glColor3f(0.0f, 0.0f, 1.0f);
    glEndList();
    W2A_EXPECT(glGetError() == kOutOfMemory);
    glCallList(6u);
    W2A_EXPECT(count_of(255, 255, 255) == kAll);
    glNewList(6u, kCompile);
    glColor3f(0.0f, 0.0f, 1.0f);
    glEndList();
    W2A_EXPECT(glGetError() == 0u);
    glDeleteLists(1u, 6);
}

/* --- The same call in another type --- */

static void colour_is(const char* what, int r, int g, int b)
{
    clear_target();
    quad(-1.0f, -1.0f, 1.0f, 1.0f);
    if (count_of(r, g, b) != kAll)
    {
        printf("%s: %d %d %d, not %d %d %d\n", what, g_px[0], g_px[1], g_px[2], r, g, b);
        ++g_w2a_failures;
    }
}

static void check_variants(void)
{
    static const signed char cb[4] = {127, -128, 127, 127};
    static const short cs[4] = {32767, -32768, 0, 32767};
    static const int ci[4] = {2147483647, (-2147483647 - 1), 0, 2147483647};
    static const unsigned char cub[4] = {255, 51, 0, 255};
    static const unsigned short cus[4] = {65535, 13107, 0, 65535};
    static const unsigned cui[4] = {4294967295u, 858993459u, 0, 4294967295u};
    static const double cd[4] = {1.0, 0.2, 0.0, 1.0};
    glColor3bv(cb);
    colour_is("glColor3bv", 255, 0, 255);
    glColor3sv(cs);
    colour_is("glColor3sv", 255, 0, 0);
    glColor4iv(ci);
    colour_is("glColor4iv", 255, 0, 0);
    glColor3ubv(cub);
    colour_is("glColor3ubv", 255, 51, 0);
    glColor3us(65535, 13107, 0);
    colour_is("glColor3us", 255, 51, 0);
    glColor4usv(cus);
    colour_is("glColor4usv", 255, 51, 0);
    glColor3uiv(cui);
    colour_is("glColor3uiv", 255, 51, 0);
    glColor4dv(cd);
    colour_is("glColor4dv", 255, 51, 0);
    glColor3d(0.0, 1.0, 0.0);
    colour_is("glColor3d", 0, 255, 0);
    /* Every glVertex form draws the same square. */
    static const float vf[4][4] = {{-1, -1, 0, 1}, {1, -1, 0, 1}, {1, 1, 0, 1}, {-1, 1, 0, 1}};
    for (int form = 0; form < 12; ++form)
    {
        clear_target();
        glBegin(kQuads);
        for (int i = 0; i < 4; ++i)
        {
            const float* f = vf[i];
            const double d[4] = {f[0], f[1], f[2], f[3]};
            const int n[4] = {(int)f[0], (int)f[1], (int)f[2], (int)f[3]};
            const short s[4] = {(short)f[0], (short)f[1], (short)f[2], (short)f[3]};
            switch (form)
            {
            case 0:
                glVertex2fv(f);
                break;
            case 1:
                glVertex3fv(f);
                break;
            case 2:
                glVertex4fv(f);
                break;
            case 3:
                glVertex2dv(d);
                break;
            case 4:
                glVertex3dv(d);
                break;
            case 5:
                glVertex4dv(d);
                break;
            case 6:
                glVertex2iv(n);
                break;
            case 7:
                glVertex3iv(n);
                break;
            case 8:
                glVertex4iv(n);
                break;
            case 9:
                glVertex2sv(s);
                break;
            case 10:
                glVertex3s(s[0], s[1], s[2]);
                break;
            default:
                glVertex4d(2.0 * d[0], 2.0 * d[1], 0.0, 2.0); /* w divides */
                break;
            }
        }
        glEnd();
        if (count_of(0, 255, 0) != kAll)
        {
            printf("glVertex form %d draws %d pixels\n", form, count_of(0, 255, 0));
            ++g_w2a_failures;
        }
    }
    glVertex3fv(NULL);
    glColor3fv(NULL);
    glLoadMatrixd(NULL);
    static const short r0[2] = {-1, -1};
    static const short r1[2] = {1, 1};
    clear_target();
    glRectsv(r0, r1);
    W2A_EXPECT(count_of(0, 255, 0) == kAll);
    static const double half[16] = {0.5, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, -0.5, 0, 0, 1};
    glPushMatrix();
    glLoadMatrixd(half);
    clear_target();
    glRectd(-1.0, -1.0, 1.0, 1.0);
    W2A_EXPECT(count_of(0, 255, 0) == kAll / 2);
    glPopMatrix();
    /* The matrices can be read back whole, as gluProject does. */
    double modelview[17];
    float projection[17];
    for (int i = 0; i < 17; ++i)
    {
        modelview[i] = 77.0;
        projection[i] = 77.0f;
    }
    glPushMatrix();
    glTranslated(3.0, 4.0, 5.0);
    glGetDoublev(0x0BA6 /* GL_MODELVIEW_MATRIX */, modelview);
    glPopMatrix();
    glGetFloatv(0x0BA7 /* GL_PROJECTION_MATRIX */, projection);
    W2A_EXPECT(modelview[12] == 3.0 && modelview[13] == 4.0 && modelview[14] == 5.0 && modelview[15] == 1.0);
    W2A_EXPECT(projection[0] == 1.0f && projection[1] == 0.0f && projection[15] == 1.0f);
    W2A_EXPECT(modelview[16] == 77.0 && projection[16] == 77.0f);
    /* glInterleavedArrays: GL_C4UB_V2F and GL_T2F_C3F_V3F. */
    struct
    {
        unsigned char c[4];
        float v[2];
    } cv[4] = {{{0, 0, 255, 255}, {-1, 1}},
               {{0, 0, 255, 255}, {-1, -1}},
               {{0, 0, 255, 255}, {1, 1}},
               {{0, 0, 255, 255}, {1, -1}}};
    glInterleavedArrays(0x2A22, 0, cv);
    clear_target();
    glDrawArrays(kTriStrip, 0, 4);
    W2A_EXPECT(count_of(0, 0, 255) == kAll);
    float tcv[4][8] = {
        {0, 0, 1, 0, 0, -1, 1, 0}, {0, 0, 1, 0, 0, -1, -1, 0}, {0, 0, 1, 0, 0, 1, 1, 0}, {0, 0, 1, 0, 0, 1, -1, 0}};
    glInterleavedArrays(0x2A2A, 0, tcv);
    clear_target();
    glBegin(kTriStrip);
    for (int i = 0; i < 4; ++i)
        glArrayElement(i);
    glEnd();
    W2A_EXPECT(count_of(255, 0, 0) == kAll);
    glInterleavedArrays(0x2A2E, 0, tcv);
    W2A_EXPECT(glGetError() == kInvalidEnum);
    glInterleavedArrays(0x2A2A, -1, tcv);
    W2A_EXPECT(glGetError() == kInvalidValue);
    glDisableClientState(0x8074);
    glDisableClientState(0x8076);
    glDisableClientState(0x8078);
    /* The alpha test drops pixels, and glCopyTexImage2D reads the target. */
    glEnable(kAlphaTest);
    W2A_EXPECT(glIsEnabled(kAlphaTest));
    glAlphaFunc(0x0204 /* GL_GREATER */, 0.5f);
    clear_target();
    glColor4f(1.0f, 1.0f, 1.0f, 0.5f);
    glRectf(-1.0f, -1.0f, 0.0f, 1.0f);
    glColor4f(1.0f, 1.0f, 1.0f, 0.6f);
    glRectf(0.0f, -1.0f, 1.0f, 1.0f);
    glDisable(kAlphaTest);
    W2A_EXPECT(!glIsEnabled(kAlphaTest));
    W2A_EXPECT(count_of(255, 255, 255) == kAll / 2 && is_at(4, 0, 255, 255, 255));
    unsigned tex = 0;
    glGenTextures(1, &tex);
    glBindTexture(kTexture2d, tex);
    glCopyTexImage2D(kTexture2d, 0, kRgba, 0, 0, kSide, kSide, 0);
    unsigned char back[kSide * kSide * 4];
    memset(back, 0x5A, sizeof(back));
    glGetTexImage(kTexture2d, 0, kRgba, kUbyte, back);
    W2A_EXPECT(memcmp(back, g_px, 4) == 0 && back[0] == 0 && back[4 * 4] == 255 && back[4 * 63] == 255);
    int filter = 0;
    glGetTexParameteriv(kTexture2d, 0x2802 /* GL_TEXTURE_WRAP_S */, &filter);
    W2A_EXPECT(filter == 0x2901 /* GL_REPEAT */);
    glDeleteTextures(1, &tex);
    W2A_EXPECT(glGetError() == 0u);
}

/* --- Lists that two threads use --- */

typedef struct
{
    HGLRC rc;
    unsigned list;
} Editor;

static void* edit_lists(void* arg)
{
    Editor* e = (Editor*)arg;
    gl_host_thread_enter(1);
    W2A_EXPECT(wglMakeCurrent((HDC)(size_t)0x11, e->rc) == 1);
    for (int i = 0; i < 200; ++i)
    {
        const unsigned extra = glGenLists(3);
        glNewList(e->list, kCompile);
        for (int k = 0; k <= (i & 3); ++k)
            quad(-1.0f, -1.0f, 1.0f, 1.0f);
        glEndList();
        glDeleteLists(extra, 3);
    }
    (void)wglMakeCurrent(NULL, NULL);
    gl_host_thread_leave();
    return NULL;
}

static void check_two_threads(HGLRC mine)
{
    Editor e = {wglCreateContext((HDC)(size_t)0x11), 0u};
    W2A_EXPECT(e.rc != NULL && wglShareLists(mine, e.rc) == 1);
    e.list = glGenLists(1);
    glNewList(e.list, kCompile);
    quad(-1.0f, -1.0f, 1.0f, 1.0f);
    glEndList();
    glColor3f(1.0f, 1.0f, 1.0f);
    pthread_t t;
    W2A_EXPECT(pthread_create(&t, NULL, edit_lists, &e) == 0);
    int whole = 0;
    for (int i = 0; i < 200; ++i)
    {
        clear_target();
        glCallList(e.list);
        whole += count_of(255, 255, 255) == kAll;
    }
    pthread_join(t, NULL);
    W2A_EXPECT(whole == 200);
    glDeleteLists(e.list, 1);
    /* A context that goes away while it records. */
    W2A_EXPECT(wglMakeCurrent((HDC)(size_t)0x11, e.rc) == 1);
    glNewList(9u, kCompile);
    glColor3f(1.0f, 0.0f, 0.0f);
    W2A_EXPECT(wglDeleteContext(e.rc) == 1);
    W2A_EXPECT(wglMakeCurrent((HDC)(size_t)0x10, mine) == 1);
    W2A_EXPECT(!glIsList(9u));
}

/* --- Which contexts see a list --- */

/* List `name` of the current context: a square of side `n` in the corner. */
static void corner_list(unsigned name, int n)
{
    glNewList(name, kCompile);
    glColor3f(1.0f, 1.0f, 1.0f);
    quad(-1.0f, -1.0f, -1.0f + 2.0f * (float)n / kSide, -1.0f + 2.0f * (float)n / kSide);
    glEndList();
}

static int drawn_by_list(unsigned name)
{
    clear_target();
    glCallList(name);
    return count_of(255, 255, 255);
}

static void use(HGLRC rc)
{
    W2A_EXPECT(rc != NULL && wglMakeCurrent((HDC)(size_t)0x10, rc) == 1);
    glViewport(0, 0, kSide, kSide);
}

static void check_share_groups(HGLRC mine)
{
    HDC dc = (HDC)(size_t)0x10;
    const int live = g_live_allocs;
    HGLRC a = wglCreateContext(dc);
    HGLRC b = wglCreateContext(dc);
    HGLRC c = wglCreateContext(dc);
    /* Two contexts that share nothing may both have a list 1. */
    use(a);
    corner_list(1u, 2);
    corner_list(5u, 3);
    use(b);
    W2A_EXPECT(!glIsList(1u) && !glIsList(5u));
    corner_list(1u, 4);
    W2A_EXPECT(drawn_by_list(1u) == 16 && drawn_by_list(5u) == 0);
    use(a);
    W2A_EXPECT(drawn_by_list(1u) == 4);
    use(b);
    glDeleteLists(1u, 5);
    corner_list(2u, 1);
    use(a);
    W2A_EXPECT(glIsList(1u) && glIsList(5u) && !glIsList(2u));
    /* Sharing is refused to a context that has lists, or shares already. */
    W2A_EXPECT(wglShareLists(a, b) == 0);
    W2A_EXPECT(wglShareLists(a, a) == 1);
    W2A_EXPECT(wglShareLists(a, c) == 1 && wglShareLists(a, c) == 1);
    W2A_EXPECT(wglShareLists(b, c) == 0);
    use(c);
    W2A_EXPECT(drawn_by_list(1u) == 4);
    corner_list(6u, 5);
    use(a);
    W2A_EXPECT(drawn_by_list(6u) == 25);
    /* The lists live as long as one context of their group. */
    W2A_EXPECT(wglDeleteContext(a) == 1);
    HGLRC d = wglCreateContextAttribsARB_impl(dc, c, NULL);
    use(d);
    W2A_EXPECT(drawn_by_list(5u) == 9);
    W2A_EXPECT(wglDeleteContext(d) == 1);
    use(c);
    W2A_EXPECT(drawn_by_list(5u) == 9);
    W2A_EXPECT(wglCreateContextAttribsARB_impl(dc, a, NULL) == NULL);
    W2A_EXPECT(wglDeleteContext(c) == 1);
    use(b);
    W2A_EXPECT(drawn_by_list(2u) == 1);
    W2A_EXPECT(wglDeleteContext(b) == 1);
    W2A_EXPECT(g_live_allocs == live);
    /* No memory for one of the parts of a context. */
    for (int n = 1; n <= 8; ++n)
    {
        g_fail_alloc_at = n;
        HGLRC rc = wglCreateContext(dc);
        g_fail_alloc_at = 0;
        if (rc != NULL)
            W2A_EXPECT(wglDeleteContext(rc) == 1);
        W2A_EXPECT(g_live_allocs == live);
    }
    use(mine);
}

int main(void)
{
    HDC dc = (HDC)(size_t)0x10;
    W2A_EXPECT(glGenLists(1) == 0u); /* without a context */
    HGLRC rc = wglCreateContext(dc);
    W2A_EXPECT(wglMakeCurrent(dc, rc) == 1);
    glViewport(0, 0, kSide, kSide);
    check_record_and_play();
    check_names_and_errors();
    check_call_lists();
    check_what_a_list_keeps();
    check_variants();
    check_two_threads(rc);
    check_share_groups(rc);
    (void)wglMakeCurrent(NULL, NULL);
    W2A_EXPECT(wglDeleteContext(rc) == 1);
    W2A_EXPECT(g_live_allocs == 0);
    return w2a_finish(GL_TEST_NAME);
}
