/* tests/host/gl_pixel_formats_checks.h -- the checks shared by
 * test_gl_pixel_formats32.c and test_gl_pixel_formats64.c. The includer brings
 * the DLL source, GL_TEST_NAME and GL_TEST_TEXELS() (the 0xAARRGGBB store of
 * texture 1). Numbers are the published GL enum values. */
enum
{
    kGlRed = 0x1903,
    kGlDepth = 0x1902,
    kGlAlpha = 0x1906,
    kGlRgb = 0x1907,
    kGlRgba = 0x1908,
    kGlLum = 0x1909,
    kGlLumAlpha = 0x190A,
    kGlBgr = 0x80E0,
    kGlBgra = 0x80E1,
    kGlUbyte = 0x1401,
    kGlFloat = 0x1406,
    kGl565 = 0x8363,
    kGl4444 = 0x8033,
    kGl5551 = 0x8034,
    kGl8888Rev = 0x8367,
    kGlPackAlign = 0x0D05,
    kGlUnpackAlign = 0x0CF5,
    kGlBadEnum = 0x0500,
    kGlBadValue = 0x0501,
    kGlBadOp = 0x0502,
    kGuard = 64,
};

static unsigned char g_buf[1024];

/* Read into g_buf and return how many bytes past `want` bytes changed. */
static int read_and_count_overrun(int w, int h, unsigned format, unsigned type, int want)
{
    memset(g_buf, 0xA5, sizeof(g_buf));
    glReadPixels(0, 0, w, h, format, type, g_buf);
    int over = 0;
    for (int i = want; i < want + kGuard; ++i)
        over += g_buf[i] != 0xA5;
    return over;
}

static void check_read(void)
{
    /* Clear colour: r 1.0, g 0.6, b 0.2, a 0.4 = FF 99 33 66. */
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgb, kGlUbyte, 48) == 0);
    W2A_EXPECT(g_buf[0] == 0xFF && g_buf[1] == 0x99 && g_buf[2] == 0x33 && g_buf[45] == 0xFF && g_buf[47] == 0x33);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlBgr, kGlUbyte, 48) == 0);
    W2A_EXPECT(g_buf[0] == 0x33 && g_buf[2] == 0xFF);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgba, kGlUbyte, 64) == 0);
    W2A_EXPECT(g_buf[60] == 0xFF && g_buf[61] == 0x99 && g_buf[62] == 0x33 && g_buf[63] == 0x66);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlBgra, kGl8888Rev, 64) == 0);
    W2A_EXPECT(g_buf[60] == 0x33 && g_buf[61] == 0x99 && g_buf[62] == 0xFF && g_buf[63] == 0x66);

    glPixelStorei(kGlPackAlign, 1);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlLum, kGlUbyte, 16) == 0);
    W2A_EXPECT(g_buf[0] == 0xFF && g_buf[15] == 0xFF); /* L = R + G + B, clamped */
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRed, kGlUbyte, 16) == 0);
    W2A_EXPECT(g_buf[15] == 0xFF);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlAlpha, kGlUbyte, 16) == 0);
    W2A_EXPECT(g_buf[0] == 0x66 && g_buf[15] == 0x66);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlLumAlpha, kGlUbyte, 32) == 0);
    W2A_EXPECT(g_buf[30] == 0xFF && g_buf[31] == 0x66);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgb, kGl565, 32) == 0);
    unsigned short texel;
    memcpy(&texel, g_buf + 30, 2);
    W2A_EXPECT(texel == ((31u << 11) | (38u << 5) | 6u)); /* 0.6 * 63, 0.2 * 31 */
    W2A_EXPECT(read_and_count_overrun(2, 2, kGlRgba, kGlFloat, 64) == 0);
    float f[4];
    memcpy(f, g_buf + 48, sizeof(f));
    W2A_EXPECT(f[0] == 1.0f && f[1] > 0.59f && f[1] < 0.61f && f[3] > 0.39f && f[3] < 0.41f);

    /* Depth reads the depth buffer (still at its initial 1.0), not the colour. */
    W2A_EXPECT(read_and_count_overrun(2, 2, kGlDepth, kGlFloat, 16) == 0);
    memcpy(f, g_buf + 12, 4);
    W2A_EXPECT(f[0] == 1.0f);

    /* The alignment pads every row but the last. */
    W2A_EXPECT(read_and_count_overrun(3, 2, kGlRgb, kGlUbyte, 18) == 0);
    W2A_EXPECT(g_buf[9] == 0xFF);
    glPixelStorei(kGlPackAlign, 4);
    W2A_EXPECT(read_and_count_overrun(3, 2, kGlRgb, kGlUbyte, 21) == 0);
    W2A_EXPECT(g_buf[9] == 0xA5 && g_buf[11] == 0xA5 && g_buf[12] == 0xFF);
}

static void check_errors(void)
{
    while (glGetError() != 0)
    {
    }
    W2A_EXPECT(read_and_count_overrun(4, 4, 0x1234, kGlUbyte, 0) == 0);
    W2A_EXPECT(glGetError() == kGlBadEnum);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgb, 0x1234, 0) == 0);
    W2A_EXPECT(glGetError() == kGlBadEnum);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgba, kGl565, 0) == 0);
    W2A_EXPECT(glGetError() == kGlBadOp);
    W2A_EXPECT(read_and_count_overrun(4, 4, kGlRgb, kGl4444, 0) == 0);
    W2A_EXPECT(glGetError() == kGlBadOp);
    glPixelStorei(kGlPackAlign, 3);
    W2A_EXPECT(glGetError() == kGlBadValue);
}

static void check_upload(void)
{
    /* Two 3-texel GL_RGB rows, padded to 12 bytes by the default alignment. */
    static const unsigned char kRows[24] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0, 11, 12, 13, 14, 15, 16, 17, 18, 19};
    glTexImage2D(0x0DE1, 0, kGlRgba, 3, 2, 0, kGlRgb, kGlUbyte, kRows);
    W2A_EXPECT(GL_TEST_TEXELS()[2] == 0xFF070809u);
    W2A_EXPECT(GL_TEST_TEXELS()[3] == 0xFF0B0C0Du);

    static const unsigned short kPacked[2] = {0xF00Fu, 0x0F08u}; /* 4444: r, g, b, a */
    glTexSubImage2D(0x0DE1, 0, 0, 0, 2, 1, kGlRgba, kGl4444, kPacked);
    W2A_EXPECT(GL_TEST_TEXELS()[0] == 0xFFFF0000u);
    W2A_EXPECT(GL_TEST_TEXELS()[1] == 0x8800FF00u);

    /* A refused pair leaves the texture alone. */
    while (glGetError() != 0)
    {
    }
    glTexSubImage2D(0x0DE1, 0, 0, 0, 2, 1, kGlRgba, kGl565, kPacked);
    W2A_EXPECT(glGetError() == kGlBadOp);
    W2A_EXPECT(GL_TEST_TEXELS()[0] == 0xFFFF0000u);

    /* 4 x 4 at 2 bytes: exactly 32 bytes, so 3 bytes per texel trips ASan. */
    unsigned short* exact = (unsigned short*)malloc(32);
    for (int i = 0; i < 16; ++i)
        exact[i] = 0xF800u; /* red */
    exact[15] = 0x07E0u;    /* green */
    glTexImage2D(0x0DE1, 0, kGlRgb, 4, 4, 0, kGlRgb, kGl565, exact);
    W2A_EXPECT(GL_TEST_TEXELS()[0] == 0xFFFF0000u);
    W2A_EXPECT(GL_TEST_TEXELS()[15] == 0xFF00FF00u);
    free(exact);
}

int main(void)
{
    HDC dc = (HDC)(size_t)0x10;
    HGLRC rc = wglCreateContext(dc);
    W2A_EXPECT(wglMakeCurrent(dc, rc) == 1);
    glViewport(0, 0, 8, 8);
    glClearColor(1.0f, 0.6f, 0.2f, 0.4f);
    glClear(0x4000 /* GL_COLOR_BUFFER_BIT */);
    GLuint tex = 0;
    glGenTextures(1, &tex);
    W2A_EXPECT(tex == 1u);
    glBindTexture(0x0DE1, tex);

    check_read();
    check_errors();
    printf("before upload: %d failure(s)\n", g_w2a_failures);
    fflush(stdout);
    check_upload();

    glDeleteTextures(1, &tex);
    (void)wglMakeCurrent(dc, (HGLRC)0);
    (void)wglDeleteContext(rc);
    return w2a_finish(GL_TEST_NAME);
}
