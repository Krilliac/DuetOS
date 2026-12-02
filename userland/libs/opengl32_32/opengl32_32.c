/*
 * userland/libs/opengl32_32/opengl32_32.c
 *
 * Freestanding DuetOS opengl32.dll (i386 / PE32 companion) — WGL
 * context management + software OpenGL 1.1..3.3 state/clear/present.
 */

#include "../common/duet32_syscall.h"

int _fltused = 0;

typedef unsigned char GLboolean;
typedef unsigned char GLubyte;
typedef unsigned int GLenum;
typedef unsigned int GLbitfield;
typedef unsigned int GLuint;
typedef int GLint;
typedef int GLsizei;
typedef float GLfloat;
typedef float GLclampf;
typedef double GLdouble;
typedef double GLclampd;
typedef void* HDC;
typedef void* HGLRC;
typedef int BOOL;
typedef unsigned int DWORD;

#define DUET32_HEAP_VA 0x50000000u

typedef struct _GL32Context
{
    int in_use;
    HDC hdc;
    GLclampf clear_r;
    GLclampf clear_g;
    GLclampf clear_b;
    GLclampf clear_a;
    GLint vp_x;
    GLint vp_y;
    GLsizei vp_w;
    GLsizei vp_h;
    GLenum matrix_mode;
    GLenum last_error;
    GLuint next_tex;
    GLuint bound_tex;
    DWORD* backbuf;
    GLsizei fb_w;
    GLsizei fb_h;
} GL32Context;

static GL32Context g_gl_ctx[4];
static GL32Context* g_cur_ctx = (GL32Context*)0;

static void gl32_ensure_fb(GL32Context* c, GLsizei w, GLsizei h)
{
    if (!c || w <= 0 || h <= 0)
        return;
    if (w > 1920)
        w = 1920;
    if (h > 1080)
        h = 1080;
    if (c->backbuf && c->fb_w == w && c->fb_h == h)
        return;
    if (c->backbuf)
    {
        duet_syscall2(195 /* SYS_HEAPEX_FREE */, DUET32_HEAP_VA, (unsigned)c->backbuf);
        c->backbuf = (DWORD*)0;
    }
    unsigned bytes = (unsigned)w * (unsigned)h * 4u;
    c->backbuf = (DWORD*)(unsigned)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, DUET32_HEAP_VA, bytes);
    if (c->backbuf)
    {
        c->fb_w = w;
        c->fb_h = h;
    }
}

static DWORD gl32_pack_rgba(GLclampf r, GLclampf g, GLclampf b, GLclampf a)
{
    int ir = (int)(r * 255.0f + 0.5f);
    int ig = (int)(g * 255.0f + 0.5f);
    int ib = (int)(b * 255.0f + 0.5f);
    int ia = (int)(a * 255.0f + 0.5f);
    if (ir < 0)
        ir = 0;
    else if (ir > 255)
        ir = 255;
    if (ig < 0)
        ig = 0;
    else if (ig > 255)
        ig = 255;
    if (ib < 0)
        ib = 0;
    else if (ib > 255)
        ib = 255;
    if (ia < 0)
        ia = 0;
    else if (ia > 255)
        ia = 255;
    return ((DWORD)ia << 24) | ((DWORD)ir << 16) | ((DWORD)ig << 8) | (DWORD)ib;
}

__declspec(dllexport) HGLRC __stdcall wglCreateContext(HDC hdc)
{
    for (int i = 0; i < 4; ++i)
    {
        if (!g_gl_ctx[i].in_use)
        {
            GL32Context* c = &g_gl_ctx[i];
            c->in_use = 1;
            c->hdc = hdc;
            c->clear_r = 0.0f;
            c->clear_g = 0.0f;
            c->clear_b = 0.0f;
            c->clear_a = 1.0f;
            c->vp_x = 0;
            c->vp_y = 0;
            c->vp_w = 640;
            c->vp_h = 480;
            c->matrix_mode = 0x1700u; /* GL_MODELVIEW */
            c->last_error = 0u;
            c->next_tex = 1u;
            c->bound_tex = 0u;
            c->backbuf = (DWORD*)0;
            c->fb_w = 0;
            c->fb_h = 0;
            return (HGLRC)c;
        }
    }
    return (HGLRC)0;
}

__declspec(dllexport) BOOL __stdcall wglDeleteContext(HGLRC hglrc)
{
    GL32Context* c = (GL32Context*)hglrc;
    if (!c)
        return 0;
    if (g_cur_ctx == c)
        g_cur_ctx = (GL32Context*)0;
    if (c->backbuf)
    {
        duet_syscall2(195 /* SYS_HEAPEX_FREE */, DUET32_HEAP_VA, (unsigned)c->backbuf);
        c->backbuf = (DWORD*)0;
    }
    c->in_use = 0;
    return 1;
}

__declspec(dllexport) BOOL __stdcall wglMakeCurrent(HDC hdc, HGLRC hglrc)
{
    if (hglrc == (HGLRC)0)
    {
        g_cur_ctx = (GL32Context*)0;
        return 1;
    }
    GL32Context* c = (GL32Context*)hglrc;
    c->hdc = hdc;
    g_cur_ctx = c;
    return 1;
}

__declspec(dllexport) HGLRC __stdcall wglGetCurrentContext(void)
{
    return (HGLRC)g_cur_ctx;
}

__declspec(dllexport) HDC __stdcall wglGetCurrentDC(void)
{
    return g_cur_ctx ? g_cur_ctx->hdc : (HDC)0;
}

__declspec(dllexport) BOOL __stdcall wglShareLists(HGLRC h1, HGLRC h2)
{
    (void)h1;
    (void)h2;
    return 1;
}

__declspec(dllexport) BOOL __stdcall wglSwapBuffers(HDC hdc)
{
    (void)hdc;
    return 1;
}

static int gl32_streq(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

static BOOL __stdcall wglSwapIntervalEXT_impl(int interval)
{
    (void)interval;
    return 1;
}

static HGLRC __stdcall wglCreateContextAttribsARB_impl(HDC hdc, HGLRC share, const int* attribs)
{
    (void)share;
    (void)attribs;
    return wglCreateContext(hdc);
}

__declspec(dllexport) void* __stdcall wglGetProcAddress(const char* name)
{
    if (!name)
        return (void*)0;
    if (gl32_streq(name, "wglSwapIntervalEXT"))
        return (void*)wglSwapIntervalEXT_impl;
    if (gl32_streq(name, "wglCreateContextAttribsARB"))
        return (void*)wglCreateContextAttribsARB_impl;
    return (void*)0;
}

__declspec(dllexport) void __stdcall glClearColor(GLclampf r, GLclampf g, GLclampf b, GLclampf a)
{
    if (!g_cur_ctx)
        return;
    g_cur_ctx->clear_r = r;
    g_cur_ctx->clear_g = g;
    g_cur_ctx->clear_b = b;
    g_cur_ctx->clear_a = a;
}

__declspec(dllexport) void __stdcall glClear(GLbitfield mask)
{
    if (!g_cur_ctx)
        return;
    if ((mask & 0x4000u /* GL_COLOR_BUFFER_BIT */) != 0)
    {
        gl32_ensure_fb(g_cur_ctx, g_cur_ctx->vp_w, g_cur_ctx->vp_h);
        if (g_cur_ctx->backbuf)
        {
            DWORD px = gl32_pack_rgba(g_cur_ctx->clear_r, g_cur_ctx->clear_g, g_cur_ctx->clear_b, g_cur_ctx->clear_a);
            unsigned count = (unsigned)g_cur_ctx->fb_w * (unsigned)g_cur_ctx->fb_h;
            for (unsigned i = 0; i < count; ++i)
                g_cur_ctx->backbuf[i] = px;
        }
    }
}

__declspec(dllexport) void __stdcall glViewport(GLint x, GLint y, GLsizei w, GLsizei h)
{
    if (!g_cur_ctx)
        return;
    g_cur_ctx->vp_x = x;
    g_cur_ctx->vp_y = y;
    g_cur_ctx->vp_w = w;
    g_cur_ctx->vp_h = h;
}

__declspec(dllexport) void __stdcall glScissor(GLint x, GLint y, GLsizei w, GLsizei h)
{
    (void)x;
    (void)y;
    (void)w;
    (void)h;
}

__declspec(dllexport) void __stdcall glEnable(GLenum cap)
{
    (void)cap;
}

__declspec(dllexport) void __stdcall glDisable(GLenum cap)
{
    (void)cap;
}

__declspec(dllexport) void __stdcall glBegin(GLenum mode)
{
    (void)mode;
}

__declspec(dllexport) void __stdcall glEnd(void) {}

__declspec(dllexport) void __stdcall glVertex2f(GLfloat x, GLfloat y)
{
    (void)x;
    (void)y;
}

__declspec(dllexport) void __stdcall glVertex3f(GLfloat x, GLfloat y, GLfloat z)
{
    (void)x;
    (void)y;
    (void)z;
}

__declspec(dllexport) void __stdcall glColor3f(GLfloat r, GLfloat g, GLfloat b)
{
    (void)r;
    (void)g;
    (void)b;
}

__declspec(dllexport) void __stdcall glColor4f(GLfloat r, GLfloat g, GLfloat b, GLfloat a)
{
    (void)r;
    (void)g;
    (void)b;
    (void)a;
}

__declspec(dllexport) void __stdcall glTexCoord2f(GLfloat s, GLfloat t)
{
    (void)s;
    (void)t;
}

__declspec(dllexport) void __stdcall glDrawArrays(GLenum mode, GLint first, GLsizei count)
{
    (void)mode;
    (void)first;
    (void)count;
}

__declspec(dllexport) void __stdcall glGenTextures(GLsizei n, GLuint* textures)
{
    if (!textures || n <= 0)
        return;
    GLuint next = g_cur_ctx ? g_cur_ctx->next_tex : 1u;
    for (GLsizei i = 0; i < n; ++i)
        textures[i] = next++;
    if (g_cur_ctx)
        g_cur_ctx->next_tex = next;
}

__declspec(dllexport) void __stdcall glBindTexture(GLenum target, GLuint tex)
{
    (void)target;
    if (g_cur_ctx)
        g_cur_ctx->bound_tex = tex;
}

__declspec(dllexport) void __stdcall glDeleteTextures(GLsizei n, const GLuint* textures)
{
    (void)n;
    (void)textures;
}

__declspec(dllexport) void __stdcall glTexImage2D(GLenum target, GLint level, GLint internalformat, GLsizei w,
                                                  GLsizei h, GLint border, GLenum format, GLenum type,
                                                  const void* pixels)
{
    (void)target;
    (void)level;
    (void)internalformat;
    (void)w;
    (void)h;
    (void)border;
    (void)format;
    (void)type;
    (void)pixels;
}

__declspec(dllexport) void __stdcall glTexParameteri(GLenum target, GLenum pname, GLint param)
{
    (void)target;
    (void)pname;
    (void)param;
}

__declspec(dllexport) const GLubyte* __stdcall glGetString(GLenum name)
{
    switch (name)
    {
    case 0x1F00u: /* GL_VENDOR */
        return (const GLubyte*)"DuetOS";
    case 0x1F01u: /* GL_RENDERER */
        return (const GLubyte*)"DuetOS Software OpenGL (i386)";
    case 0x1F02u: /* GL_VERSION */
        return (const GLubyte*)"3.3.0 DuetOS Software GL";
    case 0x1F03u: /* GL_EXTENSIONS */
        return (const GLubyte*)"GL_ARB_framebuffer_object GL_ARB_vertex_array_object";
    case 0x8B8Cu: /* GL_SHADING_LANGUAGE_VERSION */
        return (const GLubyte*)"3.30 DuetOS";
    default:
        return (const GLubyte*)"";
    }
}

__declspec(dllexport) GLenum __stdcall glGetError(void)
{
    if (!g_cur_ctx)
        return 0u;
    GLenum e = g_cur_ctx->last_error;
    g_cur_ctx->last_error = 0u;
    return e;
}

__declspec(dllexport) void __stdcall glGetIntegerv(GLenum pname, GLint* params)
{
    if (!params)
        return;
    switch (pname)
    {
    case 0x0BA2u: /* GL_VIEWPORT */
        params[0] = g_cur_ctx ? g_cur_ctx->vp_x : 0;
        params[1] = g_cur_ctx ? g_cur_ctx->vp_y : 0;
        params[2] = g_cur_ctx ? g_cur_ctx->vp_w : 640;
        params[3] = g_cur_ctx ? g_cur_ctx->vp_h : 480;
        break;
    case 0x0D33u: /* GL_MAX_TEXTURE_SIZE */
        *params = 4096;
        break;
    case 0x821Bu: /* GL_MAJOR_VERSION */
        *params = 3;
        break;
    case 0x821Cu: /* GL_MINOR_VERSION */
        *params = 3;
        break;
    default:
        *params = 0;
        break;
    }
}

__declspec(dllexport) void __stdcall glGetFloatv(GLenum pname, GLfloat* params)
{
    (void)pname;
    if (params)
        *params = 0.0f;
}

__declspec(dllexport) void __stdcall glGetBooleanv(GLenum pname, GLboolean* params)
{
    (void)pname;
    if (params)
        *params = 0;
}

__declspec(dllexport) void __stdcall glFlush(void) {}
__declspec(dllexport) void __stdcall glFinish(void) {}

__declspec(dllexport) void __stdcall glMatrixMode(GLenum mode)
{
    if (g_cur_ctx)
        g_cur_ctx->matrix_mode = mode;
}

__declspec(dllexport) void __stdcall glLoadIdentity(void) {}
__declspec(dllexport) void __stdcall glPushMatrix(void) {}
__declspec(dllexport) void __stdcall glPopMatrix(void) {}

__declspec(dllexport) void __stdcall glOrtho(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    (void)l;
    (void)r;
    (void)b;
    (void)t;
    (void)n;
    (void)f;
}

__declspec(dllexport) void __stdcall glFrustum(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    (void)l;
    (void)r;
    (void)b;
    (void)t;
    (void)n;
    (void)f;
}

__declspec(dllexport) void __stdcall glTranslatef(GLfloat x, GLfloat y, GLfloat z)
{
    (void)x;
    (void)y;
    (void)z;
}

__declspec(dllexport) void __stdcall glScalef(GLfloat x, GLfloat y, GLfloat z)
{
    (void)x;
    (void)y;
    (void)z;
}

__declspec(dllexport) void __stdcall glRotatef(GLfloat angle, GLfloat x, GLfloat y, GLfloat z)
{
    (void)angle;
    (void)x;
    (void)y;
    (void)z;
}

__declspec(dllexport) void __stdcall glBlendFunc(GLenum s, GLenum d)
{
    (void)s;
    (void)d;
}

__declspec(dllexport) void __stdcall glDepthFunc(GLenum f)
{
    (void)f;
}

__declspec(dllexport) void __stdcall glCullFace(GLenum mode)
{
    (void)mode;
}

__declspec(dllexport) void __stdcall glFrontFace(GLenum mode)
{
    (void)mode;
}

__declspec(dllexport) void __stdcall glPixelStorei(GLenum pname, GLint param)
{
    (void)pname;
    (void)param;
}

__declspec(dllexport) void __stdcall glReadPixels(GLint x, GLint y, GLsizei w, GLsizei h, GLenum format, GLenum type,
                                                  void* data)
{
    (void)x;
    (void)y;
    (void)format;
    (void)type;
    if (!data || w <= 0 || h <= 0)
        return;
    DWORD* out = (DWORD*)data;
    DWORD fill = g_cur_ctx
                     ? gl32_pack_rgba(g_cur_ctx->clear_r, g_cur_ctx->clear_g, g_cur_ctx->clear_b, g_cur_ctx->clear_a)
                     : 0xFF000000u;
    unsigned count = (unsigned)w * (unsigned)h;
    for (unsigned i = 0; i < count; ++i)
        out[i] = fill;
}
