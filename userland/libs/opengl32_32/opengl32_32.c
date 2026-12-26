/*
 * userland/libs/opengl32_32/opengl32_32.c
 *
 * Freestanding DuetOS opengl32.dll (i386 / PE32 companion) — WGL
 * context management, real fixed-function GL 1.1 matrix stacks,
 * immediate-mode & vertex-array Z-buffered / textured / alpha-blended
 * 3D software rasterizer, and compositor presentation via
 * SYS_GDI_BITBLT (102).
 *
 * All large buffers (color backbuffer, depth buffer, vertex staging,
 * 2D texture objects) are heap-allocated via SYS_HEAPEX_ALLOC so PE32
 * SizeOfImage stays compact within the 0x10230000..0x1025FFFF VA slot.
 */

#ifndef DUETOS_OPENGL32_32_HOST_SHIM
#include "../common/duet32_syscall.h"

int _fltused = 0;

#define GL32_NOINLINE __attribute__((noinline))
#else
#define GL32_NOINLINE
#endif

#include "../common/duet_gl_pixels.h"

typedef unsigned char GLboolean;
typedef unsigned char GLubyte;
typedef unsigned short GLushort;
typedef signed char GLbyte;
typedef short GLshort;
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
#define GL32_GDI_TAG 0x47440000u
#define GL32_GDI_TAG_MASK 0xFFFF0000u
#define GL32_MAT_STACK 16
#define GL32_IMM_MAX 256
#define GL32_MAX_TEX 64
#define GL32_MAX_CONTEXTS 4

#ifndef DUETOS_OPENGL32_32_HOST_SHIM
static void* gl32_heap_alloc(unsigned bytes);
static void gl32_heap_free(void* p);
#endif
#define DUET_GL_ALLOC(bytes) gl32_heap_alloc((unsigned)(bytes))
#define DUET_GL_FREE(ptr) gl32_heap_free(ptr)
#define DUET_GL_CALL __stdcall
#include "../common/duet_gl_lists.h"

typedef struct
{
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} Gl32Vert;

typedef struct
{
    GLuint id;
    int in_use;
    GLsizei w;
    GLsizei h;
    DWORD* bgra;
    GLenum min_filter;
    GLenum mag_filter;
    GLenum wrap_s;
    GLenum wrap_t;
} Gl32Tex;

/* The objects that contexts can share (wglShareLists), guarded by the lock of
 * duet_gl_thread.h: held exclusively to make, replace and delete, shared to
 * draw. */
typedef struct
{
    int contexts; /* that use this group */
    GLuint next_tex;
    Gl32Tex textures[GL32_MAX_TEX];
    DuetGlListTable lists;
} Gl32Share;

typedef struct _GL32Context
{
    DuetGlOwner owner; /* first: wglCreateContext clears all that follows */
    HDC hdc;
    GLclampf clear_r, clear_g, clear_b, clear_a;
    GLclampf clear_depth;
    GLint vp_x, vp_y;
    GLsizei vp_w, vp_h;
    int scissor_test;
    GLint sc_x, sc_y;
    GLsizei sc_w, sc_h;
    GLenum matrix_mode;
    GLenum last_error;
    GLuint bound_tex;
    int texture_2d;
    GLenum tex_env_mode;
    int depth_test;
    int depth_mask;
    GLenum depth_func;
    float depth_near;
    float depth_far;
    int blend_enable;
    GLenum blend_src;
    GLenum blend_dst;
    int alpha_test;
    GLenum alpha_func;
    float alpha_ref;
    int color_mask;
    int cull_face;
    GLenum cull_mode;
    GLenum front_face;
    DWORD* backbuf;
    float* depthbuf;
    GLsizei fb_w;
    GLsizei fb_h;
    int pack_align; /* GL_PACK_ALIGNMENT / GL_UNPACK_ALIGNMENT: 1, 2, 4 or 8 */
    int unpack_align;

    Gl32Share* share; /* heap-allocated, never null in a live context */

    /* Matrix stacks (column-major OpenGL 4x4) */
    float mv_stack[GL32_MAT_STACK][16];
    int mv_top;
    float proj_stack[GL32_MAT_STACK][16];
    int proj_top;

    /* Current vertex attributes + immediate mode buffer */
    float cur_r, cur_g, cur_b, cur_a;
    float cur_u, cur_v;
    int in_begin;
    GLenum begin_mode;
    Gl32Vert* imm_verts; /* heap-allocated GL32_IMM_MAX entries */
    int imm_count;
    int imm_pieces;     /* full buffers of this glBegin shape drawn already */
    Gl32Vert imm_first; /* its first vertex: a line loop ends there */

    DuetGlListState lists; /* the display list being made, and the list base */

    /* Client-side vertex arrays */
    int va_pos_en, va_col_en, va_uv_en, va_norm_en;
    const void* va_pos_ptr;
    GLint va_pos_size;
    GLenum va_pos_type;
    GLsizei va_pos_stride;
    const void* va_col_ptr;
    GLint va_col_size;
    GLenum va_col_type;
    GLsizei va_col_stride;
    const void* va_uv_ptr;
    GLint va_uv_size;
    GLenum va_uv_type;
    GLsizei va_uv_stride;
} GL32Context;

static GL32Context g_gl_ctx[GL32_MAX_CONTEXTS];

/* The context a handle names, or null: a handle is a program's to pass. */
static GL32Context* gl32_ctx_from_hglrc(HGLRC h)
{
    for (int i = 0; i < GL32_MAX_CONTEXTS; ++i)
    {
        if (h == (HGLRC)&g_gl_ctx[i])
            return DuetGlCtxLive(&g_gl_ctx[i].owner) ? &g_gl_ctx[i] : (GL32Context*)0;
    }
    return (GL32Context*)0;
}

/* The calling thread's current context, or null. The thread's slot can hold what
 * another thread, or an earlier one in the same block, left there: it counts only
 * for the context that names this thread as its owner. */
static GL32Context* gl32_current(void)
{
    GL32Context* c = gl32_ctx_from_hglrc((HGLRC)*DuetGlSlot());
    return (c && DuetGlCtxOwned(&c->owner)) ? c : (GL32Context*)0;
}

/* Put a call into the display list being made, if any. 1: that was all. */
static int DuetGlRecordCall(uint32_t op, const uint32_t* args, uint32_t n)
{
    GL32Context* c = gl32_current();
    return c && DuetGlListRecord(&c->lists, op, args, n);
}

/* From duet_gl11.h, at the end of this file. */
typedef GL32Context DuetGlCtx;
static int DuetGlRecordDraw(DuetGlCtx* ctx, GLenum mode, GLint first, GLsizei count, GLenum type, const void* indices);
static int DuetGlRecordTexels(DuetGlCtx* ctx, uint32_t op, const uint32_t (*head)[6], GLsizei w, GLsizei h,
                              const DuetGlLayout* layout, const void* pixels);
static int DuetGlGetListValue(DuetGlCtx* ctx, GLenum pname, GLint* params);

#ifndef DUETOS_OPENGL32_32_HOST_SHIM
static void* gl32_heap_alloc(unsigned bytes)
{
    return (void*)(unsigned)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, DUET32_HEAP_VA, bytes ? bytes : 4u);
}

static void gl32_heap_free(void* p)
{
    if (!p)
        return;
    (void)duet_syscall2(195 /* SYS_HEAPEX_FREE */, DUET32_HEAP_VA, (unsigned)(unsigned long)p);
}

static GL32_NOINLINE int gl32_bitblt(HDC target_dc, int w, int h, const void* px)
{
    unsigned raw = (unsigned)(unsigned long)target_dc;
    unsigned hwnd_u32 = ((raw & GL32_GDI_TAG_MASK) == GL32_GDI_TAG) ? (raw & ~GL32_GDI_TAG_MASK) : raw;
    if (hwnd_u32 == 0u)
        return 0;
    return duet_syscall6(102 /* SYS_GDI_BITBLT */, hwnd_u32, 0u, 0u, (unsigned)w, (unsigned)h,
                         (unsigned)(unsigned long)px);
}
#endif

static void gl32_memzero(void* p, unsigned n)
{
    unsigned char* d = (unsigned char*)p;
    for (unsigned i = 0u; i < n; ++i)
        d[i] = 0u;
}

static float gl32_clamp01(float x)
{
    if (x != x || x < 0.0f)
        return 0.0f;
    if (x > 1.0f)
        return 1.0f;
    return x;
}

static float gl32_floorf(float x)
{
    if (x != x)
        return 0.0f;
    float ax = (x < 0.0f) ? -x : x;
    if (ax >= 8388608.0f)
        return x;
    int i = (int)x;
    float f = (float)i;
    return (x < f) ? (f - 1.0f) : f;
}

static void gl32_mat_ident(float m[16])
{
    for (int i = 0; i < 16; ++i)
        m[i] = 0.0f;
    m[0] = m[5] = m[10] = m[15] = 1.0f;
}

static void gl32_mat_mul(float out[16], const float a[16], const float b[16])
{
    float r[16];
    for (int col = 0; col < 4; ++col)
    {
        for (int row = 0; row < 4; ++row)
        {
            r[col * 4 + row] = a[0 * 4 + row] * b[col * 4 + 0] + a[1 * 4 + row] * b[col * 4 + 1] +
                               a[2 * 4 + row] * b[col * 4 + 2] + a[3 * 4 + row] * b[col * 4 + 3];
        }
    }
    for (int i = 0; i < 16; ++i)
        out[i] = r[i];
}

static float* gl32_cur_mat(GL32Context* c)
{
    if (c->matrix_mode == 0x1701u /* GL_PROJECTION */)
        return c->proj_stack[c->proj_top];
    return c->mv_stack[c->mv_top];
}

static int gl32_isfinite(float x)
{
    return (x == x) && ((x - x) == 0.0f);
}

static float gl32_sinf(float x)
{
    if (!gl32_isfinite(x))
        return 0.0f;
    if (x > 16777216.0f || x < -16777216.0f)
        return 0.0f;
    const float pi = 3.14159265f;
    const float two_pi = 6.28318530f;
    if (x > pi || x < -pi)
    {
        float k = gl32_floorf((x + pi) * (1.0f / two_pi));
        x -= k * two_pi;
        if (x > pi)
            x -= two_pi;
        else if (x < -pi)
            x += two_pi;
    }
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}

static float gl32_cosf(float x)
{
    return gl32_sinf(x + 1.57079632f);
}

static float gl32_rsqrt(float x)
{
    if (x <= 1e-12f)
        return 1.0f;
    union
    {
        float f;
        unsigned u;
    } u;
    u.f = x;
    u.u = 0x5f3759dfu - (u.u >> 1);
    float y = u.f;
    y = y * (1.5f - 0.5f * x * y * y);
    y = y * (1.5f - 0.5f * x * y * y);
    return y;
}

static void gl32_ensure_fb(GL32Context* c, GLsizei w, GLsizei h)
{
    if (!c || w <= 0 || h <= 0)
        return;
    if (w > 1280)
        w = 1280;
    if (h > 1024)
        h = 1024;
    if (c->backbuf && c->depthbuf && c->fb_w == w && c->fb_h == h)
        return;
    /* Another thread may be presenting the old one: take it away first. */
    DWORD* color = c->backbuf;
    float* depth = c->depthbuf;
    DuetGlLock();
    c->backbuf = (DWORD*)0;
    c->depthbuf = (float*)0;
    c->fb_w = 0;
    c->fb_h = 0;
    DuetGlUnlock();
    gl32_heap_free(color);
    gl32_heap_free(depth);
    unsigned count = (unsigned)w * (unsigned)h;
    color = (DWORD*)gl32_heap_alloc(count * 4u);
    depth = (float*)gl32_heap_alloc(count * 4u);
    if (!color || !depth)
    {
        gl32_heap_free(color);
        gl32_heap_free(depth);
        return;
    }
    for (unsigned i = 0u; i < count; ++i)
    {
        color[i] = 0xFF000000u;
        depth[i] = 1.0f;
    }
    DuetGlLock();
    c->backbuf = color;
    c->depthbuf = depth;
    c->fb_w = w;
    c->fb_h = h;
    DuetGlUnlock();
}

static DWORD gl32_pack_rgba(GLclampf r, GLclampf g, GLclampf b, GLclampf a)
{
    int ir = (int)(gl32_clamp01(r) * 255.0f + 0.5f);
    int ig = (int)(gl32_clamp01(g) * 255.0f + 0.5f);
    int ib = (int)(gl32_clamp01(b) * 255.0f + 0.5f);
    int ia = (int)(gl32_clamp01(a) * 255.0f + 0.5f);
    return ((DWORD)ia << 24) | ((DWORD)ir << 16) | ((DWORD)ig << 8) | (DWORD)ib;
}

/* With the lock held, exclusively to create. */
static Gl32Tex* gl32_find_tex(GL32Context* c, GLuint id, int create)
{
    if (!c || id == 0u)
        return (Gl32Tex*)0;
    int free_idx = -1;
    for (int i = 0; i < GL32_MAX_TEX; ++i)
    {
        if (c->share->textures[i].in_use && c->share->textures[i].id == id)
            return &c->share->textures[i];
        if (!c->share->textures[i].in_use && free_idx < 0)
            free_idx = i;
    }
    if (!create || free_idx < 0)
        return (Gl32Tex*)0;
    Gl32Tex* t = &c->share->textures[free_idx];
    gl32_memzero(t, (unsigned)sizeof(*t));
    t->id = id;
    t->in_use = 1;
    t->min_filter = 0x2600u; /* GL_NEAREST */
    t->mag_filter = 0x2600u;
    t->wrap_s = 0x2901u; /* GL_REPEAT */
    t->wrap_t = 0x2901u;
    return t;
}

static int gl32_tex_wrap(int idx, int dim, GLenum mode)
{
    if (dim <= 1)
        return 0;
    if (mode == 0x2900u /* GL_CLAMP */ || mode == 0x812Fu /* GL_CLAMP_TO_EDGE */)
    {
        if (idx < 0)
            return 0;
        if (idx >= dim)
            return dim - 1;
        return idx;
    }
    int m = idx % dim;
    if (m < 0)
        m += dim;
    return m;
}

static void gl32_sample_tex(const Gl32Tex* t, float u, float v, float out_rgba[4])
{
    if (!t || !t->bgra || t->w <= 0 || t->h <= 0)
    {
        out_rgba[0] = out_rgba[1] = out_rgba[2] = out_rgba[3] = 1.0f;
        return;
    }
    const float inv255 = 1.0f / 255.0f;
    int w = t->w;
    int h = t->h;
    if (t->mag_filter == 0x2601u /* GL_LINEAR */ || t->min_filter == 0x2601u)
    {
        float fu = u * (float)w - 0.5f;
        float fv = v * (float)h - 0.5f;
        float flu = gl32_floorf(fu);
        float flv = gl32_floorf(fv);
        float frac_u = fu - flu;
        float frac_v = fv - flv;
        if (flu < -1048576.0f)
            flu = -1048576.0f;
        else if (flu > 1048576.0f)
            flu = 1048576.0f;
        if (flv < -1048576.0f)
            flv = -1048576.0f;
        else if (flv > 1048576.0f)
            flv = 1048576.0f;
        int x0 = gl32_tex_wrap((int)flu, w, t->wrap_s);
        int x1 = gl32_tex_wrap((int)flu + 1, w, t->wrap_s);
        int y0 = gl32_tex_wrap((int)flv, h, t->wrap_t);
        int y1 = gl32_tex_wrap((int)flv + 1, h, t->wrap_t);
        DWORD c00 = t->bgra[(unsigned)y0 * (unsigned)w + (unsigned)x0];
        DWORD c10 = t->bgra[(unsigned)y0 * (unsigned)w + (unsigned)x1];
        DWORD c01 = t->bgra[(unsigned)y1 * (unsigned)w + (unsigned)x0];
        DWORD c11 = t->bgra[(unsigned)y1 * (unsigned)w + (unsigned)x1];
        float omu = 1.0f - frac_u;
        float omv = 1.0f - frac_v;
        const int shifts[4] = {16, 8, 0, 24};
        for (int k = 0; k < 4; ++k)
        {
            int sh = shifts[k];
            float v00 = (float)((c00 >> sh) & 0xFFu) * inv255;
            float v10 = (float)((c10 >> sh) & 0xFFu) * inv255;
            float v01 = (float)((c01 >> sh) & 0xFFu) * inv255;
            float v11 = (float)((c11 >> sh) & 0xFFu) * inv255;
            float top = v00 * omu + v10 * frac_u;
            float bot = v01 * omu + v11 * frac_u;
            out_rgba[k] = top * omv + bot * frac_v;
        }
        return;
    }
    float su = gl32_floorf(u * (float)w);
    float sv = gl32_floorf(v * (float)h);
    if (su < -1048576.0f)
        su = -1048576.0f;
    else if (su > 1048576.0f)
        su = 1048576.0f;
    if (sv < -1048576.0f)
        sv = -1048576.0f;
    else if (sv > 1048576.0f)
        sv = 1048576.0f;
    int ix = gl32_tex_wrap((int)su, w, t->wrap_s);
    int iy = gl32_tex_wrap((int)sv, h, t->wrap_t);
    DWORD px = t->bgra[(unsigned)iy * (unsigned)w + (unsigned)ix];
    out_rgba[0] = (float)((px >> 16) & 0xFFu) * inv255;
    out_rgba[1] = (float)((px >> 8) & 0xFFu) * inv255;
    out_rgba[2] = (float)(px & 0xFFu) * inv255;
    out_rgba[3] = (float)((px >> 24) & 0xFFu) * inv255;
}

static int gl32_compare_func(GLenum func, float val, float ref)
{
    switch (func)
    {
    case 0x0200u: /* GL_NEVER */
        return 0;
    case 0x0201u: /* GL_LESS */
        return val < ref;
    case 0x0202u: /* GL_EQUAL */
        return val == ref;
    case 0x0203u: /* GL_LEQUAL */
        return val <= ref;
    case 0x0204u: /* GL_GREATER */
        return val > ref;
    case 0x0205u: /* GL_NOTEQUAL */
        return val != ref;
    case 0x0206u: /* GL_GEQUAL */
        return val >= ref;
    case 0x0207u: /* GL_ALWAYS */
        return 1;
    default:
        return val <= ref;
    }
}

static float gl32_blend_factor(GLenum f, float sc, float sa, float dc, float da)
{
    switch (f)
    {
    case 0u: /* GL_ZERO */
        return 0.0f;
    case 1u: /* GL_ONE */
        return 1.0f;
    case 0x0300u: /* GL_SRC_COLOR */
        return sc;
    case 0x0301u: /* GL_ONE_MINUS_SRC_COLOR */
        return 1.0f - sc;
    case 0x0302u: /* GL_SRC_ALPHA */
        return sa;
    case 0x0303u: /* GL_ONE_MINUS_SRC_ALPHA */
        return 1.0f - sa;
    case 0x0304u: /* GL_DST_ALPHA */
        return da;
    case 0x0305u: /* GL_ONE_MINUS_DST_ALPHA */
        return 1.0f - da;
    case 0x0306u: /* GL_DST_COLOR */
        return dc;
    case 0x0307u: /* GL_ONE_MINUS_DST_COLOR */
        return 1.0f - dc;
    default:
        return 1.0f;
    }
}

static void gl32_xform_vert(const GL32Context* c, const Gl32Vert* in, Gl32Vert* out)
{
    const float* mv = c->mv_stack[c->mv_top];
    const float* pr = c->proj_stack[c->proj_top];
    float ex = mv[0] * in->x + mv[4] * in->y + mv[8] * in->z + mv[12] * in->w;
    float ey = mv[1] * in->x + mv[5] * in->y + mv[9] * in->z + mv[13] * in->w;
    float ez = mv[2] * in->x + mv[6] * in->y + mv[10] * in->z + mv[14] * in->w;
    float ew = mv[3] * in->x + mv[7] * in->y + mv[11] * in->z + mv[15] * in->w;
    out->x = pr[0] * ex + pr[4] * ey + pr[8] * ez + pr[12] * ew;
    out->y = pr[1] * ex + pr[5] * ey + pr[9] * ez + pr[13] * ew;
    out->z = pr[2] * ex + pr[6] * ey + pr[10] * ez + pr[14] * ew;
    out->w = pr[3] * ex + pr[7] * ey + pr[11] * ez + pr[15] * ew;
    out->r = in->r;
    out->g = in->g;
    out->b = in->b;
    out->a = in->a;
    out->u = in->u;
    out->v = in->v;
}

/* A fragment that passed the scissor and the depth test: texture, alpha test,
 * depth write, blending, colour. `idx` counts pixels from the top left. */
static void gl32_shade(GL32Context* c, const Gl32Tex* tex, unsigned idx, float z, float rr, float gg, float bb,
                       float aa, float u, float v)
{
    if (tex && tex->bgra)
    {
        float tc[4];
        gl32_sample_tex(tex, u, v, tc);
        if (c->tex_env_mode == 0x1E01u /* GL_REPLACE */)
        {
            rr = tc[0];
            gg = tc[1];
            bb = tc[2];
            aa = tc[3];
        }
        else if (c->tex_env_mode == 0x2101u /* GL_DECAL */)
        {
            rr = rr * (1.0f - tc[3]) + tc[0] * tc[3];
            gg = gg * (1.0f - tc[3]) + tc[1] * tc[3];
            bb = bb * (1.0f - tc[3]) + tc[2] * tc[3];
        }
        else
        {
            /* GL_MODULATE */
            rr *= tc[0];
            gg *= tc[1];
            bb *= tc[2];
            aa *= tc[3];
        }
    }

    if (c->alpha_test && !gl32_compare_func(c->alpha_func, aa, c->alpha_ref))
        return;

    if (c->depth_test && c->depthbuf && c->depth_mask)
        c->depthbuf[idx] = z;

    if (c->blend_enable)
    {
        const float inv255 = 1.0f / 255.0f;
        DWORD dst = c->backbuf[idx];
        float da = (float)((dst >> 24) & 0xFFu) * inv255;
        float dr = (float)((dst >> 16) & 0xFFu) * inv255;
        float dg = (float)((dst >> 8) & 0xFFu) * inv255;
        float db = (float)(dst & 0xFFu) * inv255;
        rr =
            rr * gl32_blend_factor(c->blend_src, rr, aa, dr, da) + dr * gl32_blend_factor(c->blend_dst, rr, aa, dr, da);
        gg =
            gg * gl32_blend_factor(c->blend_src, gg, aa, dg, da) + dg * gl32_blend_factor(c->blend_dst, gg, aa, dg, da);
        bb =
            bb * gl32_blend_factor(c->blend_src, bb, aa, db, da) + db * gl32_blend_factor(c->blend_dst, bb, aa, db, da);
        aa =
            aa * gl32_blend_factor(c->blend_src, aa, aa, da, da) + da * gl32_blend_factor(c->blend_dst, aa, aa, da, da);
    }
    c->backbuf[idx] = gl32_pack_rgba(rr, gg, bb, aa);
}

static int gl32_depth_ok(const GL32Context* c, unsigned idx, float z)
{
    return !c->depth_test || !c->depthbuf ||
           (z >= 0.0f && z <= 1.0f && gl32_compare_func(c->depth_func, z, c->depthbuf[idx]));
}

static void gl32_raster_tri_clipped(GL32Context* c, const Gl32Vert* a, const Gl32Vert* b, const Gl32Vert* d)
{
    if (!c || !c->backbuf || !c->color_mask)
        return;
    if (a->w <= 0.001f || b->w <= 0.001f || d->w <= 0.001f)
        return;
    float ia = 1.0f / a->w, ib = 1.0f / b->w, id = 1.0f / d->w;
    float vx = (float)c->vp_x, vy = (float)c->vp_y, vw = (float)c->vp_w, vh = (float)c->vp_h;
    float x0 = vx + (a->x * ia * 0.5f + 0.5f) * vw;
    float y0 = vy + (1.0f - (a->y * ia * 0.5f + 0.5f)) * vh;
    float z0 = c->depth_near + (a->z * ia * 0.5f + 0.5f) * (c->depth_far - c->depth_near);
    float x1 = vx + (b->x * ib * 0.5f + 0.5f) * vw;
    float y1 = vy + (1.0f - (b->y * ib * 0.5f + 0.5f)) * vh;
    float z1 = c->depth_near + (b->z * ib * 0.5f + 0.5f) * (c->depth_far - c->depth_near);
    float x2 = vx + (d->x * id * 0.5f + 0.5f) * vw;
    float y2 = vy + (1.0f - (d->y * id * 0.5f + 0.5f)) * vh;
    float z2 = c->depth_near + (d->z * id * 0.5f + 0.5f) * (c->depth_far - c->depth_near);

    float area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area > -0.25f && area < 0.25f)
        return;

    /* In top-down framebuffer space, CCW in GL NDC maps to negative area. */
    if (c->cull_face)
    {
        int is_ccw = (area < 0.0f);
        int is_front = (c->front_face == 0x0900u /* GL_CW */) ? !is_ccw : is_ccw;
        if (c->cull_mode == 0x0408u /* GL_FRONT_AND_BACK */)
            return;
        if (c->cull_mode == 0x0404u /* GL_FRONT */ && is_front)
            return;
        if (c->cull_mode == 0x0405u /* GL_BACK */ && !is_front)
            return;
    }

    if (area < 0.0f)
    {
        float tx = x1;
        x1 = x2;
        x2 = tx;
        float ty = y1;
        y1 = y2;
        y2 = ty;
        float tz = z1;
        z1 = z2;
        z2 = tz;
        float ti = ib;
        ib = id;
        id = ti;
        const Gl32Vert* tv = b;
        b = d;
        d = tv;
        area = -area;
    }

    if (!gl32_isfinite(x0) || !gl32_isfinite(y0) || !gl32_isfinite(x1) || !gl32_isfinite(y1) || !gl32_isfinite(x2) ||
        !gl32_isfinite(y2))
        return;

    float fmin_x = x0 < x1 ? (x0 < x2 ? x0 : x2) : (x1 < x2 ? x1 : x2);
    float fmin_y = y0 < y1 ? (y0 < y2 ? y0 : y2) : (y1 < y2 ? y1 : y2);
    float fmax_x = x0 > x1 ? (x0 > x2 ? x0 : x2) : (x1 > x2 ? x1 : x2);
    float fmax_y = y0 > y1 ? (y0 > y2 ? y0 : y2) : (y1 > y2 ? y1 : y2);
    const float fw = (float)c->fb_w;
    const float fh = (float)c->fb_h;
    if (fmax_x < 0.0f || fmax_y < 0.0f || fmin_x >= fw || fmin_y >= fh)
        return;
    if (fmin_x < 0.0f)
        fmin_x = 0.0f;
    if (fmin_y < 0.0f)
        fmin_y = 0.0f;
    if (fmax_x > fw)
        fmax_x = fw;
    if (fmax_y > fh)
        fmax_y = fh;

    int min_x = (int)gl32_floorf(fmin_x);
    int min_y = (int)gl32_floorf(fmin_y);
    int max_x = (int)gl32_floorf(fmax_x) + 1;
    int max_y = (int)gl32_floorf(fmax_y) + 1;

    int clip_min_x = 0, clip_min_y = 0, clip_max_x = c->fb_w - 1, clip_max_y = c->fb_h - 1;
    if (c->scissor_test)
    {
        int sx0 = c->sc_x;
        int sx1 = c->sc_x + c->sc_w - 1;
        int sy0 = c->fb_h - (c->sc_y + c->sc_h);
        int sy1 = c->fb_h - 1 - c->sc_y;
        if (sx0 > clip_min_x)
            clip_min_x = sx0;
        if (sy0 > clip_min_y)
            clip_min_y = sy0;
        if (sx1 < clip_max_x)
            clip_max_x = sx1;
        if (sy1 < clip_max_y)
            clip_max_y = sy1;
    }

    if (min_x < clip_min_x)
        min_x = clip_min_x;
    if (min_y < clip_min_y)
        min_y = clip_min_y;
    if (max_x > clip_max_x)
        max_x = clip_max_x;
    if (max_y > clip_max_y)
        max_y = clip_max_y;
    if (min_x > max_x || min_y > max_y)
        return;

    const Gl32Tex* tex = (c->texture_2d && c->bound_tex) ? gl32_find_tex(c, c->bound_tex, 0) : (const Gl32Tex*)0;
    float inv_area = 1.0f / area;

    for (int y = min_y; y <= max_y; ++y)
    {
        float py = (float)y + 0.5f;
        for (int x = min_x; x <= max_x; ++x)
        {
            float px = (float)x + 0.5f;
            float w0 = (x1 - px) * (y2 - py) - (y1 - py) * (x2 - px);
            float w1 = (x2 - px) * (y0 - py) - (y2 - py) * (x0 - px);
            float w2 = (x0 - px) * (y1 - py) - (y0 - py) * (x1 - px);
            if (w0 < 0.0f || w1 < 0.0f || w2 < 0.0f)
                continue;
            w0 *= inv_area;
            w1 *= inv_area;
            w2 *= inv_area;

            unsigned idx = (unsigned)y * (unsigned)c->fb_w + (unsigned)x;
            float z = w0 * z0 + w1 * z1 + w2 * z2;
            if (!gl32_depth_ok(c, idx, z))
                continue;

            float pw0 = w0 * ia;
            float pw1 = w1 * ib;
            float pw2 = w2 * id;
            float pw_sum = pw0 + pw1 + pw2;
            float inv_pw = (pw_sum > 1e-12f) ? (1.0f / pw_sum) : 1.0f;

            float rr = (pw0 * a->r + pw1 * b->r + pw2 * d->r) * inv_pw;
            float gg = (pw0 * a->g + pw1 * b->g + pw2 * d->g) * inv_pw;
            float bb = (pw0 * a->b + pw1 * b->b + pw2 * d->b) * inv_pw;
            float aa = (pw0 * a->a + pw1 * b->a + pw2 * d->a) * inv_pw;

            float u = (pw0 * a->u + pw1 * b->u + pw2 * d->u) * inv_pw;
            float v = (pw0 * a->v + pw1 * b->v + pw2 * d->v) * inv_pw;
            gl32_shade(c, tex, idx, z, rr, gg, bb, aa, u, v);
        }
    }
}

static void gl32_raster_tri(GL32Context* c, const Gl32Vert* a, const Gl32Vert* b, const Gl32Vert* d)
{
    if (a->w > 0.001f && b->w > 0.001f && d->w > 0.001f)
    {
        gl32_raster_tri_clipped(c, a, b, d);
        return;
    }
    /* Near-plane clip against w = 0.001f */
    const Gl32Vert* in_v[3] = {a, b, d};
    Gl32Vert out_v[4];
    int out_n = 0;
    const Gl32Vert* prev = in_v[2];
    float prev_d = prev->w - 0.001f;
    for (int i = 0; i < 3; ++i)
    {
        const Gl32Vert* cur = in_v[i];
        float cur_d = cur->w - 0.001f;
        int prev_in = (prev_d >= 0.0f);
        int cur_in = (cur_d >= 0.0f);
        if (prev_in != cur_in && out_n < 4)
        {
            float t = gl32_clamp01(prev_d / (prev_d - cur_d));
            Gl32Vert iv;
            iv.x = prev->x + t * (cur->x - prev->x);
            iv.y = prev->y + t * (cur->y - prev->y);
            iv.z = prev->z + t * (cur->z - prev->z);
            iv.w = prev->w + t * (cur->w - prev->w);
            iv.r = prev->r + t * (cur->r - prev->r);
            iv.g = prev->g + t * (cur->g - prev->g);
            iv.b = prev->b + t * (cur->b - prev->b);
            iv.a = prev->a + t * (cur->a - prev->a);
            iv.u = prev->u + t * (cur->u - prev->u);
            iv.v = prev->v + t * (cur->v - prev->v);
            out_v[out_n++] = iv;
        }
        if (cur_in && out_n < 4)
            out_v[out_n++] = *cur;
        prev = cur;
        prev_d = cur_d;
    }
    for (int i = 1; i + 1 < out_n; ++i)
        gl32_raster_tri_clipped(c, &out_v[0], &out_v[i], &out_v[i + 1]);
}

/* --- Lines and points: one pixel wide --- */

/* The pixel that holds window coordinate `v`: pixel p covers [p, p + 1). The
 * coordinate is snapped to 1/256 pixel first, so that a position a program put
 * on a pixel border does not fall below it by the rounding of the transform. */
static int gl32_pixel_of(float v)
{
    return (int)gl32_floorf(v + 1.0f / 512.0f);
}

/* Draw the point `v`, whose x and y are window coordinates counted from the
 * bottom left and whose z is a depth. */
static void gl32_raster_point(GL32Context* c, const Gl32Tex* tex, const Gl32Vert* v)
{
    const int x = gl32_pixel_of(v->x);
    const int y = 2 * c->vp_y + c->vp_h - 1 - gl32_pixel_of(v->y); /* row from the top, as triangles count it */
    if (x < 0 || x >= c->fb_w || y < 0 || y >= c->fb_h)
        return;
    if (c->scissor_test)
    {
        const int up = c->fb_h - 1 - y;
        if (x < c->sc_x || x - c->sc_x >= c->sc_w || up < c->sc_y || up - c->sc_y >= c->sc_h)
            return;
    }
    const unsigned idx = (unsigned)y * (unsigned)c->fb_w + (unsigned)x;
    if (gl32_depth_ok(c, idx, v->z))
        gl32_shade(c, tex, idx, v->z, v->r, v->g, v->b, v->a, v->u, v->v);
}

static void gl32_lerp_vert(const Gl32Vert* a, const Gl32Vert* b, float t, Gl32Vert* out)
{
    out->x = a->x + (b->x - a->x) * t;
    out->y = a->y + (b->y - a->y) * t;
    out->z = a->z + (b->z - a->z) * t;
    out->w = a->w + (b->w - a->w) * t;
    out->r = a->r + (b->r - a->r) * t;
    out->g = a->g + (b->g - a->g) * t;
    out->b = a->b + (b->b - a->b) * t;
    out->a = a->a + (b->a - a->a) * t;
    out->u = a->u + (b->u - a->u) * t;
    out->v = a->v + (b->v - a->v) * t;
}

/* Clip space to window coordinates; 0 when the result is no usable position. */
static int gl32_to_window(const GL32Context* c, const Gl32Vert* in, Gl32Vert* out)
{
    const float iw = 1.0f / in->w;
    *out = *in;
    out->x = (float)c->vp_x + (in->x * iw * 0.5f + 0.5f) * (float)c->vp_w;
    out->y = (float)c->vp_y + (in->y * iw * 0.5f + 0.5f) * (float)c->vp_h;
    out->z = c->depth_near + (in->z * iw * 0.5f + 0.5f) * (c->depth_far - c->depth_near);
    return out->x >= -16384.0f && out->x <= 16384.0f && out->y >= -16384.0f && out->y <= 16384.0f;
}

static void gl32_raster_line(GL32Context* c, const Gl32Tex* tex, const Gl32Vert* v0, const Gl32Vert* v1)
{
    const float near_w = 0.001f;
    Gl32Vert a = *v0;
    Gl32Vert b = *v1;
    if (!(a.w >= near_w) && !(b.w >= near_w))
        return;
    if (!(a.w >= near_w))
        gl32_lerp_vert(v0, v1, (near_w - v0->w) / (v1->w - v0->w), &a);
    else if (!(b.w >= near_w))
        gl32_lerp_vert(v0, v1, (near_w - v0->w) / (v1->w - v0->w), &b);
    a.w = a.w < near_w ? near_w : a.w;
    b.w = b.w < near_w ? near_w : b.w;
    if (!gl32_to_window(c, &a, &a) || !gl32_to_window(c, &b, &b))
        return;
    int dx = gl32_pixel_of(b.x) - gl32_pixel_of(a.x);
    int dy = gl32_pixel_of(b.y) - gl32_pixel_of(a.y);
    dx = dx < 0 ? -dx : dx;
    dy = dy < 0 ? -dy : dy;
    const int steps = dx > dy ? dx : dy;
    for (int i = 0; i <= steps; ++i)
    {
        Gl32Vert at;
        gl32_lerp_vert(&a, &b, steps ? (float)i / (float)steps : 0.0f, &at);
        gl32_raster_point(c, tex, &at);
    }
}

/* --- WGL --- */

/* Leave a share group; the last context frees the objects in it. */
static void gl32_share_drop(Gl32Share* sh)
{
    if (!sh)
        return;
    DuetGlLock();
    const int left = --sh->contexts;
    DuetGlUnlock();
    if (left > 0)
        return;
    for (int i = 0; i < GL32_MAX_TEX; ++i)
        gl32_heap_free(sh->textures[i].bgra);
    DuetGlTableFree(&sh->lists);
    gl32_heap_free(sh);
}

/* Free what a context holds, and its place in the table. Nobody finds it any
 * more, or nobody has found it yet. */
static void gl32_free_context(GL32Context* c)
{
    gl32_share_drop(c->share);
    gl32_heap_free(c->backbuf);
    gl32_heap_free(c->depthbuf);
    gl32_heap_free(c->imm_verts);
    DuetGlListDiscard(&c->lists);
    c->share = (Gl32Share*)0;
    c->backbuf = (DWORD*)0;
    c->depthbuf = (float*)0;
    c->imm_verts = (Gl32Vert*)0;
    DuetGlCtxAbandon(&c->owner);
}

__declspec(dllexport) HGLRC __stdcall wglCreateContext(HDC hdc)
{
    for (int i = 0; i < GL32_MAX_CONTEXTS; ++i)
    {
        if (DuetGlCtxReserve(&g_gl_ctx[i].owner))
        {
            GL32Context* c = &g_gl_ctx[i];
            gl32_memzero(&c->owner + 1, (unsigned)(sizeof(*c) - sizeof(c->owner)));
            c->hdc = hdc;
            c->clear_a = 1.0f;
            c->clear_depth = 1.0f;
            c->vp_w = 800;
            c->vp_h = 600;
            c->sc_w = 800;
            c->sc_h = 600;
            c->matrix_mode = 0x1700u;  /* GL_MODELVIEW */
            c->tex_env_mode = 0x2100u; /* GL_MODULATE */
            c->depth_mask = 1;
            c->depth_func = 0x0201u; /* GL_LESS */
            c->depth_near = 0.0f;
            c->depth_far = 1.0f;
            c->blend_src = 1u;       /* GL_ONE */
            c->blend_dst = 0u;       /* GL_ZERO */
            c->alpha_func = 0x0207u; /* GL_ALWAYS */
            c->color_mask = 1;
            c->cull_mode = 0x0405u;  /* GL_BACK */
            c->front_face = 0x0901u; /* GL_CCW */
            c->pack_align = 4;
            c->unpack_align = 4;
            gl32_mat_ident(c->mv_stack[0]);
            gl32_mat_ident(c->proj_stack[0]);
            c->cur_r = 1.0f;
            c->cur_g = 1.0f;
            c->cur_b = 1.0f;
            c->cur_a = 1.0f;
            c->imm_verts = (Gl32Vert*)gl32_heap_alloc((unsigned)sizeof(Gl32Vert) * GL32_IMM_MAX);
            c->share = (Gl32Share*)gl32_heap_alloc((unsigned)sizeof(Gl32Share));
            if (c->share)
            {
                gl32_memzero(c->share, (unsigned)sizeof(Gl32Share));
                c->share->contexts = 1;
                c->share->next_tex = 1u;
            }
            if (!c->imm_verts || !c->share || !DuetGlCtxPublish(&c->owner))
            {
                gl32_free_context(c);
                return (HGLRC)0;
            }
            return (HGLRC)c;
        }
    }
    return (HGLRC)0;
}

/* The current context of another thread cannot be deleted: that thread may be
 * drawing into it right now. */
__declspec(dllexport) BOOL __stdcall wglDeleteContext(HGLRC hglrc)
{
    GL32Context* c = gl32_ctx_from_hglrc(hglrc);
    if (!c)
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    if (gl32_current() == c)
        *DuetGlSlot() = (void*)0;
    else if (!DuetGlCtxTake(&c->owner))
        return 0;
    DuetGlCtxWithdraw(&c->owner);
    gl32_free_context(c);
    return 1;
}

/* On failure the thread keeps the context it had. */
__declspec(dllexport) BOOL __stdcall wglMakeCurrent(HDC hdc, HGLRC hglrc)
{
    GL32Context* old = gl32_current();
    GL32Context* c = (GL32Context*)0;
    if (hglrc)
    {
        c = gl32_ctx_from_hglrc(hglrc);
        if (!c)
        {
            DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
            return 0;
        }
        if (c != old && !DuetGlCtxTake(&c->owner))
            return 0;
    }
    *DuetGlSlot() = hglrc;
    if (old && old != c)
        DuetGlCtxGive(&old->owner);
    if (c)
    {
        DuetGlLock();
        c->hdc = hdc;
        DuetGlUnlock();
    }
    return 1;
}

__declspec(dllexport) HGLRC __stdcall wglGetCurrentContext(void)
{
    return (HGLRC)gl32_current();
}

__declspec(dllexport) HDC __stdcall wglGetCurrentDC(void)
{
    const GL32Context* c = gl32_current();
    return c ? c->hdc : (HDC)0;
}

static int gl32_share_has_objects(const Gl32Share* sh)
{
    for (int i = 0; i < GL32_MAX_TEX; ++i)
    {
        if (sh->textures[i].in_use)
            return 1;
    }
    return sh->lists.count != 0u;
}

/* From here on h2 uses the objects of h1. As on Windows h2 must not have any of
 * its own yet, nor share already. */
__declspec(dllexport) BOOL __stdcall wglShareLists(HGLRC h1, HGLRC h2)
{
    GL32Context* from = gl32_ctx_from_hglrc(h1);
    GL32Context* to = gl32_ctx_from_hglrc(h2);
    if (!from || !to)
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    Gl32Share* unused = (Gl32Share*)0;
    int ok = 1;
    DuetGlLock();
    if (!DuetGlCtxLive(&from->owner) || !DuetGlCtxLive(&to->owner))
        ok = 0;
    else if (from->share != to->share)
    {
        ok = to->share->contexts == 1 && !gl32_share_has_objects(to->share);
        if (ok)
        {
            unused = to->share;
            to->share = from->share;
            ++to->share->contexts;
        }
    }
    DuetGlUnlock();
    if (!ok)
        DuetGlSetLastError(DUET_GL_ERROR_BUSY);
    gl32_share_drop(unused);
    return ok;
}

__declspec(dllexport) BOOL __stdcall wglSwapBuffers(HDC hdc)
{
    GL32Context* c = gl32_current();
    /* The window may be drawn by a context that another thread has: the lock
     * keeps that context and its frame buffer from going away. */
    DuetGlLockShared();
    for (int i = 0; i < GL32_MAX_CONTEXTS && !c; ++i)
    {
        if (DuetGlCtxLive(&g_gl_ctx[i].owner) && g_gl_ctx[i].hdc == hdc)
            c = &g_gl_ctx[i];
    }
    if (c && c->backbuf && c->fb_w > 0 && c->fb_h > 0)
        (void)gl32_bitblt(hdc ? hdc : c->hdc, c->fb_w, c->fb_h, c->backbuf);
    DuetGlUnlockShared();
    return 1;
}

__declspec(dllexport) BOOL __stdcall wglSwapLayerBuffers(HDC hdc, unsigned int planes)
{
    (void)planes;
    return wglSwapBuffers(hdc);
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
    (void)attribs;
    /* Before the new context, which can take the place of a deleted one. */
    if (share && !gl32_ctx_from_hglrc(share))
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return (HGLRC)0;
    }
    HGLRC rc = wglCreateContext(hdc);
    if (rc && share && !wglShareLists(share, rc))
    {
        (void)wglDeleteContext(rc);
        return (HGLRC)0;
    }
    return rc;
}

static void __stdcall gl32_ext_nop(void) {}

__declspec(dllexport) void* __stdcall wglGetProcAddress(const char* name)
{
    if (!name)
        return (void*)0;
    if (gl32_streq(name, "wglSwapIntervalEXT"))
        return (void*)wglSwapIntervalEXT_impl;
    if (gl32_streq(name, "wglCreateContextAttribsARB"))
        return (void*)wglCreateContextAttribsARB_impl;
    if (gl32_streq(name, "glActiveTextureARB") || gl32_streq(name, "glActiveTexture") ||
        gl32_streq(name, "glClientActiveTextureARB") || gl32_streq(name, "glClientActiveTexture") ||
        gl32_streq(name, "glMultiTexCoord2fARB") || gl32_streq(name, "glLockArraysEXT") ||
        gl32_streq(name, "glUnlockArraysEXT"))
        return (void*)gl32_ext_nop;
    return (void*)0;
}

/* --- Core GL 1.1 state & rendering --- */

__declspec(dllexport) void __stdcall glClearColor(GLclampf r, GLclampf g, GLclampf b, GLclampf a)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_COLOR, DuetGlWordOf(r), DuetGlWordOf(g), DuetGlWordOf(b), DuetGlWordOf(a));
    if (!gl32_current())
        return;
    gl32_current()->clear_r = r;
    gl32_current()->clear_g = g;
    gl32_current()->clear_b = b;
    gl32_current()->clear_a = a;
}

__declspec(dllexport) void __stdcall glClear(GLbitfield mask)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR, mask);
    if (!gl32_current())
        return;
    gl32_ensure_fb(gl32_current(), gl32_current()->vp_w, gl32_current()->vp_h);
    unsigned count = (unsigned)gl32_current()->fb_w * (unsigned)gl32_current()->fb_h;
    if ((mask & 0x4000u /* GL_COLOR_BUFFER_BIT */) != 0u && gl32_current()->backbuf)
    {
        DWORD px = gl32_pack_rgba(gl32_current()->clear_r, gl32_current()->clear_g, gl32_current()->clear_b,
                                  gl32_current()->clear_a);
        for (unsigned i = 0u; i < count; ++i)
            gl32_current()->backbuf[i] = px;
    }
    if ((mask & 0x0100u /* GL_DEPTH_BUFFER_BIT */) != 0u && gl32_current()->depthbuf)
    {
        float dz = gl32_current()->clear_depth;
        for (unsigned i = 0u; i < count; ++i)
            gl32_current()->depthbuf[i] = dz;
    }
}

__declspec(dllexport) void __stdcall glViewport(GLint x, GLint y, GLsizei w, GLsizei h)
{
    DUET_GL_RECORD(DUET_GL_OP_VIEWPORT, (uint32_t)x, (uint32_t)y, (uint32_t)w, (uint32_t)h);
    if (!gl32_current())
        return;
    gl32_current()->vp_x = x;
    gl32_current()->vp_y = y;
    gl32_current()->vp_w = w;
    gl32_current()->vp_h = h;
}

__declspec(dllexport) void __stdcall glScissor(GLint x, GLint y, GLsizei w, GLsizei h)
{
    DUET_GL_RECORD(DUET_GL_OP_SCISSOR, (uint32_t)x, (uint32_t)y, (uint32_t)w, (uint32_t)h);
    if (!gl32_current())
        return;
    gl32_current()->sc_x = x;
    gl32_current()->sc_y = y;
    gl32_current()->sc_w = w;
    gl32_current()->sc_h = h;
}

__declspec(dllexport) void __stdcall glEnable(GLenum cap)
{
    DUET_GL_RECORD(DUET_GL_OP_ENABLE, cap);
    if (!gl32_current())
        return;
    if (cap == 0x0B71u /* GL_DEPTH_TEST */)
        gl32_current()->depth_test = 1;
    else if (cap == 0x0B44u /* GL_CULL_FACE */)
        gl32_current()->cull_face = 1;
    else if (cap == 0x0DE1u /* GL_TEXTURE_2D */)
        gl32_current()->texture_2d = 1;
    else if (cap == 0x0BE2u /* GL_BLEND */)
        gl32_current()->blend_enable = 1;
    else if (cap == 0x0BC0u /* GL_ALPHA_TEST */)
        gl32_current()->alpha_test = 1;
    else if (cap == 0x0C11u /* GL_SCISSOR_TEST */)
        gl32_current()->scissor_test = 1;
}

__declspec(dllexport) void __stdcall glDisable(GLenum cap)
{
    DUET_GL_RECORD(DUET_GL_OP_DISABLE, cap);
    if (!gl32_current())
        return;
    if (cap == 0x0B71u)
        gl32_current()->depth_test = 0;
    else if (cap == 0x0B44u)
        gl32_current()->cull_face = 0;
    else if (cap == 0x0DE1u)
        gl32_current()->texture_2d = 0;
    else if (cap == 0x0BE2u)
        gl32_current()->blend_enable = 0;
    else if (cap == 0x0BC0u)
        gl32_current()->alpha_test = 0;
    else if (cap == 0x0C11u)
        gl32_current()->scissor_test = 0;
}

__declspec(dllexport) GLboolean __stdcall glIsEnabled(GLenum cap)
{
    const GL32Context* c = gl32_current();
    if (!c)
        return 0;
    switch (cap)
    {
    case 0x0B71u: /* GL_DEPTH_TEST */
        return (GLboolean)c->depth_test;
    case 0x0B44u: /* GL_CULL_FACE */
        return (GLboolean)c->cull_face;
    case 0x0DE1u: /* GL_TEXTURE_2D */
        return (GLboolean)c->texture_2d;
    case 0x0BE2u: /* GL_BLEND */
        return (GLboolean)c->blend_enable;
    case 0x0BC0u: /* GL_ALPHA_TEST */
        return (GLboolean)c->alpha_test;
    case 0x0C11u: /* GL_SCISSOR_TEST */
        return (GLboolean)c->scissor_test;
    case 0x8074u: /* GL_VERTEX_ARRAY */
        return (GLboolean)c->va_pos_en;
    case 0x8075u: /* GL_NORMAL_ARRAY */
        return (GLboolean)c->va_norm_en;
    case 0x8076u: /* GL_COLOR_ARRAY */
        return (GLboolean)c->va_col_en;
    case 0x8078u: /* GL_TEXTURE_COORD_ARRAY */
        return (GLboolean)c->va_uv_en;
    default:
        return 0;
    }
}

__declspec(dllexport) void __stdcall glClearDepth(GLclampd depth)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_DEPTH, DuetGlWordOf((float)depth));
    if (gl32_current())
        gl32_current()->clear_depth = gl32_clamp01((float)depth);
}

// STUB: no stencil buffer
__declspec(dllexport) void __stdcall glClearStencil(GLint s)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_STENCIL, (uint32_t)s);
    (void)s;
}

// STUB: no stencil buffer
__declspec(dllexport) void __stdcall glStencilFunc(GLenum func, GLint ref, GLuint mask)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_FUNC, func, (uint32_t)ref, mask);
    (void)func;
    (void)ref;
    (void)mask;
}

// STUB: no stencil buffer
__declspec(dllexport) void __stdcall glStencilOp(GLenum fail, GLenum zfail, GLenum zpass)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_OP, fail, zfail, zpass);
    (void)fail;
    (void)zfail;
    (void)zpass;
}

// STUB: no stencil buffer
__declspec(dllexport) void __stdcall glStencilMask(GLuint mask)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_MASK, mask);
    (void)mask;
}

__declspec(dllexport) void __stdcall glBegin(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_BEGIN, mode);
    if (!gl32_current())
        return;
    gl32_current()->in_begin = 1;
    gl32_current()->begin_mode = mode;
    gl32_current()->imm_count = 0;
    gl32_current()->imm_pieces = 0;
}

static void gl32_draw_prim_verts(GL32Context* c, GLenum mode, const Gl32Vert* verts, int count)
{
    if (!c || !verts || count <= 0)
        return;
    gl32_ensure_fb(c, c->vp_w, c->vp_h);
    if (!c->backbuf || !c->color_mask)
        return;
    DuetGlLockShared();
    const Gl32Tex* tex = (c->texture_2d && c->bound_tex) ? gl32_find_tex(c, c->bound_tex, 0) : (const Gl32Tex*)0;
    if (mode == 0x0000u /* GL_POINTS */)
    {
        for (int i = 0; i < count; ++i)
        {
            Gl32Vert w;
            if (verts[i].w >= 0.001f && gl32_to_window(c, &verts[i], &w))
                gl32_raster_point(c, tex, &w);
        }
    }
    else if (mode == 0x0001u /* GL_LINES */)
    {
        for (int i = 0; i + 1 < count; i += 2)
            gl32_raster_line(c, tex, &verts[i], &verts[i + 1]);
    }
    else if (mode == 0x0002u /* GL_LINE_LOOP */ || mode == 0x0003u /* GL_LINE_STRIP */)
    {
        for (int i = 0; i + 1 < count; ++i)
            gl32_raster_line(c, tex, &verts[i], &verts[i + 1]);
        if (mode == 0x0002u && count >= 2)
            gl32_raster_line(c, tex, &verts[count - 1], &verts[0]);
    }
    else if (mode == 0x0004u /* GL_TRIANGLES */)
    {
        for (int i = 0; i + 2 < count; i += 3)
            gl32_raster_tri(c, &verts[i], &verts[i + 1], &verts[i + 2]);
    }
    else if (mode == 0x0005u /* GL_TRIANGLE_STRIP */)
    {
        for (int i = 0; i + 2 < count; ++i)
        {
            if (i & 1)
                gl32_raster_tri(c, &verts[i], &verts[i + 2], &verts[i + 1]);
            else
                gl32_raster_tri(c, &verts[i], &verts[i + 1], &verts[i + 2]);
        }
    }
    else if (mode == 0x0006u /* GL_TRIANGLE_FAN */ || mode == 0x0009u /* GL_POLYGON */)
    {
        for (int i = 1; i + 1 < count; ++i)
            gl32_raster_tri(c, &verts[0], &verts[i], &verts[i + 1]);
    }
    else if (mode == 0x0007u /* GL_QUADS */)
    {
        for (int i = 0; i + 3 < count; i += 4)
        {
            gl32_raster_tri(c, &verts[i], &verts[i + 1], &verts[i + 2]);
            gl32_raster_tri(c, &verts[i], &verts[i + 2], &verts[i + 3]);
        }
    }
    else if (mode == 0x0008u /* GL_QUAD_STRIP */)
    {
        for (int i = 0; i + 3 < count; i += 2)
        {
            gl32_raster_tri(c, &verts[i], &verts[i + 1], &verts[i + 3]);
            gl32_raster_tri(c, &verts[i], &verts[i + 3], &verts[i + 2]);
        }
    }
    DuetGlUnlockShared();
}

/* A primitive may have any number of vertices; imm_verts holds GL32_IMM_MAX. A
 * full buffer is drawn as one piece and the vertices a strip or fan goes on
 * with are moved to its front. Lists get pieces of a whole number of lines,
 * triangles and quads; the others even ones, so that every piece of a strip starts on an
 * even vertex and keeps its winding. */
static int gl32_piece_size(GLenum mode)
{
    if (mode == 0x0000u /* GL_POINTS */ || mode == 0x0001u /* GL_LINES */ || mode == 0x0004u /* GL_TRIANGLES */ ||
        mode == 0x0007u /* GL_QUADS */)
        return GL32_IMM_MAX - GL32_IMM_MAX % 12;
    return GL32_IMM_MAX & ~1;
}

/* Draws the `n` vertices of a full buffer and returns how many of them the next
 * piece starts with. */
static int gl32_draw_piece(GL32Context* c, GLenum mode, int n)
{
    Gl32Vert* v = c->imm_verts;
    /* A loop is a strip until its last vertex is known. */
    gl32_draw_prim_verts(c, mode == 0x0002u /* GL_LINE_LOOP */ ? 0x0003u : mode, v, n);
    if (mode == 0x0002u || mode == 0x0003u /* GL_LINE_STRIP */)
    {
        v[0] = v[n - 1];
        return 1;
    }
    if (mode == 0x0005u /* GL_TRIANGLE_STRIP */ || mode == 0x0008u /* GL_QUAD_STRIP */)
    {
        v[0] = v[n - 2];
        v[1] = v[n - 1];
        return 2;
    }
    if (mode == 0x0006u /* GL_TRIANGLE_FAN */ || mode == 0x0009u /* GL_POLYGON */)
    {
        v[1] = v[n - 1]; /* v[0] stays the centre */
        return 2;
    }
    return 0;
}

/* The last piece. `first` is the first vertex of the whole primitive: a line
 * loop that was drawn in `pieces` pieces returns to it here. */
static void gl32_draw_last_piece(GL32Context* c, GLenum mode, int n, int pieces, const Gl32Vert* first)
{
    if (mode == 0x0002u /* GL_LINE_LOOP */ && pieces > 0 && n > 0)
    {
        const Gl32Vert closing[2] = {c->imm_verts[n - 1], *first};
        gl32_draw_prim_verts(c, 0x0003u /* GL_LINE_STRIP */, c->imm_verts, n);
        gl32_draw_prim_verts(c, 0x0001u /* GL_LINES */, closing, 2);
        return;
    }
    gl32_draw_prim_verts(c, mode, c->imm_verts, n);
}

__declspec(dllexport) void __stdcall glEnd(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_END);
    GL32Context* c = gl32_current();
    if (!c || !c->in_begin)
        return;
    c->in_begin = 0;
    gl32_draw_last_piece(c, c->begin_mode, c->imm_count, c->imm_pieces, &c->imm_first);
    c->imm_count = 0;
}

__declspec(dllexport) void __stdcall glVertex4f(GLfloat x, GLfloat y, GLfloat z, GLfloat w)
{
    DUET_GL_RECORD(DUET_GL_OP_VERTEX4F, DuetGlWordOf(x), DuetGlWordOf(y), DuetGlWordOf(z), DuetGlWordOf(w));
    GL32Context* c = gl32_current();
    if (!c || !c->in_begin)
        return;
    if (c->imm_count >= gl32_piece_size(c->begin_mode))
    {
        c->imm_count = gl32_draw_piece(c, c->begin_mode, c->imm_count);
        ++c->imm_pieces;
    }
    const int is_first = c->imm_count == 0 && c->imm_pieces == 0;
    const Gl32Vert raw = {x, y, z, w, c->cur_r, c->cur_g, c->cur_b, c->cur_a, c->cur_u, c->cur_v};
    Gl32Vert* v = &c->imm_verts[c->imm_count++];
    gl32_xform_vert(c, &raw, v);
    if (is_first)
        c->imm_first = *v;
}

__declspec(dllexport) void __stdcall glColor4f(GLfloat r, GLfloat g, GLfloat b, GLfloat a)
{
    DUET_GL_RECORD(DUET_GL_OP_COLOR4F, DuetGlWordOf(r), DuetGlWordOf(g), DuetGlWordOf(b), DuetGlWordOf(a));
    if (!gl32_current())
        return;
    gl32_current()->cur_r = r;
    gl32_current()->cur_g = g;
    gl32_current()->cur_b = b;
    gl32_current()->cur_a = a;
}

__declspec(dllexport) void __stdcall glTexCoord2f(GLfloat s, GLfloat t)
{
    DUET_GL_RECORD(DUET_GL_OP_TEXCOORD2F, DuetGlWordOf(s), DuetGlWordOf(t));
    if (!gl32_current())
        return;
    gl32_current()->cur_u = s;
    gl32_current()->cur_v = t;
}

/* Element `idx` of the enabled client arrays, not transformed. */
static Gl32Vert gl32_fetch_va(const GL32Context* c, GLuint idx)
{
    Gl32Vert raw = {0.0f, 0.0f, 0.0f, 1.0f, c->cur_r, c->cur_g, c->cur_b, c->cur_a, c->cur_u, c->cur_v};
    if (c->va_pos_en && c->va_pos_ptr && c->va_pos_type == 0x1406u /* GL_FLOAT */)
    {
        unsigned stride = c->va_pos_stride ? (unsigned)c->va_pos_stride : (unsigned)c->va_pos_size * 4u;
        const float* p = (const float*)((const unsigned char*)c->va_pos_ptr + idx * stride);
        if (c->va_pos_size >= 2)
        {
            raw.x = p[0];
            raw.y = p[1];
        }
        if (c->va_pos_size >= 3)
            raw.z = p[2];
        if (c->va_pos_size >= 4)
            raw.w = p[3];
    }
    if (c->va_col_en && c->va_col_ptr)
    {
        if (c->va_col_type == 0x1401u /* GL_UNSIGNED_BYTE */)
        {
            unsigned stride = c->va_col_stride ? (unsigned)c->va_col_stride : (unsigned)c->va_col_size;
            const unsigned char* cp = (const unsigned char*)c->va_col_ptr + idx * stride;
            raw.r = (float)cp[0] * (1.0f / 255.0f);
            raw.g = (float)cp[1] * (1.0f / 255.0f);
            raw.b = (float)cp[2] * (1.0f / 255.0f);
            raw.a = (c->va_col_size >= 4) ? ((float)cp[3] * (1.0f / 255.0f)) : 1.0f;
        }
        else if (c->va_col_type == 0x1406u)
        {
            unsigned stride = c->va_col_stride ? (unsigned)c->va_col_stride : (unsigned)c->va_col_size * 4u;
            const float* cp = (const float*)((const unsigned char*)c->va_col_ptr + idx * stride);
            raw.r = cp[0];
            raw.g = cp[1];
            raw.b = cp[2];
            raw.a = (c->va_col_size >= 4) ? cp[3] : 1.0f;
        }
    }
    if (c->va_uv_en && c->va_uv_ptr && c->va_uv_type == 0x1406u)
    {
        unsigned stride = c->va_uv_stride ? (unsigned)c->va_uv_stride : (unsigned)c->va_uv_size * 4u;
        const float* uv = (const float*)((const unsigned char*)c->va_uv_ptr + idx * stride);
        if (c->va_uv_size >= 1)
            raw.u = uv[0];
        if (c->va_uv_size >= 2)
            raw.v = uv[1];
    }
    return raw;
}

static GLuint gl32_read_idx(GLenum type, const void* indices, GLsizei i)
{
    if (type == 0x1403u /* GL_UNSIGNED_SHORT */)
        return ((const GLushort*)indices)[i];
    if (type == 0x1405u /* GL_UNSIGNED_INT */)
        return ((const GLuint*)indices)[i];
    return ((const GLubyte*)indices)[i];
}

/* Both array draws: `indices` is null for glDrawArrays, whose vertices are
 * first, first + 1, ... */
static void gl32_draw_vertex_arrays(GLenum mode, GLint first, GLsizei count, GLenum type, const void* indices)
{
    GL32Context* c = gl32_current();
    if (!c || !c->va_pos_en || !c->va_pos_ptr || count <= 0)
        return;
    if (DuetGlRecordDraw(c, mode, first, count, type, indices))
        return;
    const int piece = gl32_piece_size(mode);
    Gl32Vert first_vert = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    int n = 0;
    int pieces = 0;
    for (GLsizei i = 0; i < count; ++i)
    {
        if (n >= piece)
        {
            n = gl32_draw_piece(c, mode, n);
            ++pieces;
        }
        const Gl32Vert raw = gl32_fetch_va(c, indices ? gl32_read_idx(type, indices, i) : (GLuint)first + (GLuint)i);
        gl32_xform_vert(c, &raw, &c->imm_verts[n]);
        if (i == 0)
            first_vert = c->imm_verts[0];
        ++n;
    }
    gl32_draw_last_piece(c, mode, n, pieces, &first_vert);
}

__declspec(dllexport) void __stdcall glDrawArrays(GLenum mode, GLint first, GLsizei count)
{
    gl32_draw_vertex_arrays(mode, first, count, 0u, (const void*)0);
}

__declspec(dllexport) void __stdcall glDrawElements(GLenum mode, GLsizei count, GLenum type, const void* indices)
{
    if (indices)
        gl32_draw_vertex_arrays(mode, 0, count, type, indices);
}

/* --- 2D Textures --- */

/* Layout of client pixels, or raise the GL error and return 0: the caller must
 * not touch the client buffer then. */
static int gl32_pixel_layout(GLenum format, GLenum type, DuetGlLayout* out)
{
    const GLenum err = DuetGlPixelLayout(format, type, out);
    if (err != DUET_GL_NO_ERROR)
        gl32_current()->last_error = err;
    return err == DUET_GL_NO_ERROR;
}

/* The same for texture data. GAP: depth texels cannot be uploaded, textures are
 * 8-bit colour -- revisit with depth textures. */
static int gl32_upload_layout(GLenum format, GLenum type, DuetGlLayout* out)
{
    if (!gl32_pixel_layout(format, type, out))
        return 0;
    if (out->chan[0] != DUET_GL_CH_DEPTH)
        return 1;
    gl32_current()->last_error = DUET_GL_INVALID_OPERATION;
    return 0;
}

/* Bytes from one client row to the next. align is 1, 2, 4 or 8. */
static unsigned gl32_row_stride(GLsizei width, const DuetGlLayout* layout, int align)
{
    const unsigned a = (unsigned)align;
    return ((unsigned)width * layout->texel_size + a - 1u) & ~(a - 1u);
}

static void gl32_upload_rows(Gl32Tex* t, GLint xoff, GLint yoff, GLsizei w, GLsizei h, const DuetGlLayout* layout,
                             const void* pixels)
{
    const unsigned row_bytes = gl32_row_stride(w, layout, gl32_current()->unpack_align);
    for (GLsizei y = 0; y < h; ++y)
    {
        const unsigned char* src = (const unsigned char*)pixels + (unsigned)y * row_bytes;
        const GLint dy = yoff + y;
        if (dy < 0 || dy >= t->h)
            continue;
        for (GLsizei x = 0; x < w; ++x)
        {
            const GLint dx = xoff + x;
            if (dx >= 0 && dx < t->w)
                t->bgra[(unsigned)dy * (unsigned)t->w + (unsigned)dx] =
                    DuetGlLoadTexel(src + (unsigned)x * layout->texel_size, layout);
        }
    }
}

__declspec(dllexport) void __stdcall glGenTextures(GLsizei n, GLuint* textures)
{
    if (!textures || n <= 0)
        return;
    GL32Context* c = gl32_current();
    if (!c)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        /* Skip the names a program chose itself. */
        while (c->share->next_tex == 0u || gl32_find_tex(c, c->share->next_tex, 0))
            ++c->share->next_tex;
        textures[i] = c->share->next_tex++;
    }
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glBindTexture(GLenum target, GLuint tex)
{
    DUET_GL_RECORD(DUET_GL_OP_BIND_TEXTURE, target, tex);
    (void)target;
    if (!gl32_current())
        return;
    gl32_current()->bound_tex = tex;
    DuetGlLock();
    (void)gl32_find_tex(gl32_current(), tex, 1);
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glDeleteTextures(GLsizei n, const GLuint* textures)
{
    if (!gl32_current() || !textures || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        GLuint id = textures[i];
        if (id == 0u)
            continue;
        Gl32Tex* t = gl32_find_tex(gl32_current(), id, 0);
        if (t)
        {
            if (t->bgra)
                gl32_heap_free(t->bgra);
            gl32_memzero(t, (unsigned)sizeof(*t));
        }
        if (gl32_current()->bound_tex == id)
            gl32_current()->bound_tex = 0u;
    }
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glTexImage2D(GLenum target, GLint level, GLint internalformat, GLsizei w,
                                                  GLsizei h, GLint border, GLenum format, GLenum type,
                                                  const void* pixels)
{
    (void)target;
    (void)internalformat;
    (void)border;
    if (!gl32_current() || level != 0 || w <= 0 || h <= 0 || w > 1024 || h > 1024)
        return;
    /* Without data the pair describes nothing we store, so any is accepted. */
    DuetGlLayout layout;
    if (pixels && !gl32_upload_layout(format, type, &layout))
        return;
    const uint32_t head[6] = {target,      (uint32_t)level, (uint32_t)internalformat,
                              (uint32_t)w, (uint32_t)h,     (uint32_t)border};
    if (DuetGlRecordTexels(gl32_current(), DUET_GL_OP_TEX_IMAGE, &head, w, h, pixels ? &layout : (DuetGlLayout*)0,
                           pixels))
        return;
    if (gl32_current()->bound_tex == 0u)
        return;
    /* The new image is made first and swapped in under the lock: another thread
     * may be drawing with the old one. */
    Gl32Tex image;
    gl32_memzero(&image, (unsigned)sizeof(image));
    unsigned count = (unsigned)w * (unsigned)h;
    image.w = w;
    image.h = h;
    image.bgra = (DWORD*)gl32_heap_alloc(count * 4u);
    if (!image.bgra)
    {
        gl32_current()->last_error = 0x0505u; /* GL_OUT_OF_MEMORY */
        return;
    }
    if (pixels)
    {
        gl32_upload_rows(&image, 0, 0, w, h, &layout, pixels);
    }
    else
    {
        for (unsigned i = 0u; i < count; ++i)
            image.bgra[i] = 0xFFFFFFFFu;
    }
    DWORD* old = image.bgra; /* freed as is when the texture table is full */
    DuetGlLock();
    Gl32Tex* t = gl32_find_tex(gl32_current(), gl32_current()->bound_tex, 1);
    if (t)
    {
        old = t->bgra;
        t->bgra = image.bgra;
        t->w = w;
        t->h = h;
    }
    DuetGlUnlock();
    if (!t)
        gl32_current()->last_error = 0x0505u; /* GL_OUT_OF_MEMORY */
    gl32_heap_free(old);
}

__declspec(dllexport) void __stdcall glTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset,
                                                     GLsizei width, GLsizei height, GLenum format, GLenum type,
                                                     const void* pixels)
{
    (void)target;
    if (!gl32_current() || level != 0 || !pixels || width <= 0 || height <= 0 || xoffset < 0 || yoffset < 0)
        return;
    DuetGlLayout layout;
    if (!gl32_upload_layout(format, type, &layout))
        return;
    if (width > 1024 || height > 1024) /* GL_MAX_TEXTURE_SIZE: larger than any texture */
    {
        gl32_current()->last_error = 0x0501u; /* GL_INVALID_VALUE */
        return;
    }
    const uint32_t head[6] = {target,          (uint32_t)level, (uint32_t)xoffset, (uint32_t)yoffset,
                              (uint32_t)width, (uint32_t)height};
    if (DuetGlRecordTexels(gl32_current(), DUET_GL_OP_TEX_SUB_IMAGE, &head, width, height, &layout, pixels))
        return;
    DuetGlLock();
    Gl32Tex* t = gl32_find_tex(gl32_current(), gl32_current()->bound_tex, 0);
    if (t && t->bgra)
        gl32_upload_rows(t, xoffset, yoffset, width, height, &layout, pixels);
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glCopyTexSubImage2D(GLenum target, GLint level, GLint xoffset, GLint yoffset,
                                                         GLint x, GLint y, GLsizei width, GLsizei height)
{
    DUET_GL_RECORD(DUET_GL_OP_COPY_TEX_SUB_IMAGE, target, (uint32_t)level, (uint32_t)xoffset, (uint32_t)yoffset,
                   (uint32_t)x, (uint32_t)y, (uint32_t)width, (uint32_t)height);
    GL32Context* c = gl32_current();
    if (!c || target != 0x0DE1u /* GL_TEXTURE_2D */ || level != 0 || !c->backbuf || width <= 0 || height <= 0)
        return;
    DuetGlLock();
    Gl32Tex* t = gl32_find_tex(c, c->bound_tex, 0);
    if (!t || !t->bgra)
        c->last_error = 0x0502u; /* GL_INVALID_OPERATION */
    else if (xoffset < 0 || yoffset < 0 || width > t->w - xoffset || height > t->h - yoffset)
        c->last_error = 0x0501u; /* GL_INVALID_VALUE */
    else
    {
        for (GLsizei row = 0; row < height; ++row)
        {
            const long long up = (long long)y + row;
            if (up < 0 || up >= c->fb_h)
                continue;
            const DWORD* src = c->backbuf + (unsigned)(c->fb_h - 1 - (int)up) * (unsigned)c->fb_w;
            DWORD* dst = t->bgra + (unsigned)(yoffset + row) * (unsigned)t->w + (unsigned)xoffset;
            for (GLsizei col = 0; col < width; ++col)
            {
                const long long fx = (long long)x + col;
                if (fx >= 0 && fx < c->fb_w)
                    dst[col] = src[fx];
            }
        }
    }
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glTexParameteri(GLenum target, GLenum pname, GLint param)
{
    DUET_GL_RECORD(DUET_GL_OP_TEX_PARAMETERI, target, pname, (uint32_t)param);
    (void)target;
    if (!gl32_current() || gl32_current()->bound_tex == 0u)
        return;
    DuetGlLock();
    Gl32Tex* t = gl32_find_tex(gl32_current(), gl32_current()->bound_tex, 1);
    if (!t)
    {
        /* The table is full: there is nothing to set. */
    }
    else if (pname == 0x2801u /* GL_TEXTURE_MIN_FILTER */)
        t->min_filter = (GLenum)param;
    else if (pname == 0x2800u /* GL_TEXTURE_MAG_FILTER */)
        t->mag_filter = (GLenum)param;
    else if (pname == 0x2802u /* GL_TEXTURE_WRAP_S */)
        t->wrap_s = (GLenum)param;
    else if (pname == 0x2803u /* GL_TEXTURE_WRAP_T */)
        t->wrap_t = (GLenum)param;
    DuetGlUnlock();
}

__declspec(dllexport) void __stdcall glTexParameterf(GLenum target, GLenum pname, GLfloat param)
{
    glTexParameteri(target, pname, (GLint)param);
}

__declspec(dllexport) void __stdcall glTexParameterfv(GLenum target, GLenum pname, const GLfloat* params)
{
    if (params)
        glTexParameteri(target, pname, (GLint)params[0]);
}

__declspec(dllexport) void __stdcall glTexParameteriv(GLenum target, GLenum pname, const GLint* params)
{
    if (params)
        glTexParameteri(target, pname, params[0]);
}

__declspec(dllexport) GLboolean __stdcall glIsTexture(GLuint texture)
{
    GL32Context* c = gl32_current();
    if (!c)
        return 0;
    DuetGlLockShared();
    const int found = gl32_find_tex(c, texture, 0) != (Gl32Tex*)0;
    DuetGlUnlockShared();
    return (GLboolean)found;
}

__declspec(dllexport) const GLubyte* __stdcall glGetString(GLenum name)
{
    switch (name)
    {
    case 0x1F00u:
        return (const GLubyte*)"DuetOS";
    case 0x1F01u:
        return (const GLubyte*)"DuetOS Software OpenGL (i386)";
    case 0x1F02u:
        return (const GLubyte*)"1.4.0 DuetOS Software GL";
    case 0x1F03u:
        return (const GLubyte*)"GL_ARB_multitexture GL_EXT_compiled_vertex_array GL_ARB_texture_env_combine";
    case 0x8B8Cu:
        return (const GLubyte*)"1.20 DuetOS";
    default:
        return (const GLubyte*)"";
    }
}

__declspec(dllexport) GLenum __stdcall glGetError(void)
{
    if (!gl32_current())
        return 0u;
    GLenum e = gl32_current()->last_error;
    gl32_current()->last_error = 0u;
    return e;
}

__declspec(dllexport) void __stdcall glGetIntegerv(GLenum pname, GLint* params)
{
    if (!params || DuetGlGetListValue(gl32_current(), pname, params))
        return;
    switch (pname)
    {
    case 0x0BA2u: /* GL_VIEWPORT */
        params[0] = gl32_current() ? gl32_current()->vp_x : 0;
        params[1] = gl32_current() ? gl32_current()->vp_y : 0;
        params[2] = gl32_current() ? gl32_current()->vp_w : 800;
        params[3] = gl32_current() ? gl32_current()->vp_h : 600;
        break;
    case 0x0D05u: /* GL_PACK_ALIGNMENT */
        *params = gl32_current() ? gl32_current()->pack_align : 4;
        break;
    case 0x0CF5u: /* GL_UNPACK_ALIGNMENT */
        *params = gl32_current() ? gl32_current()->unpack_align : 4;
        break;
    case 0x0D33u:
        *params = 1024;
        break;
    case 0x84E2u:
        *params = 4;
        break;
    case 0x0D31u:
        *params = 8;
        break;
    case 0x0D32u:
        *params = 6;
        break;
    case 0x821Bu:
        *params = 1;
        break;
    case 0x821Cu:
        *params = 4;
        break;
    default:
        *params = 0;
        break;
    }
}

/* How many values glGet* returns for `pname`. */
static int gl32_get_count(GLenum pname)
{
    switch (pname)
    {
    case 0x0BA6u: /* GL_MODELVIEW_MATRIX */
    case 0x0BA7u: /* GL_PROJECTION_MATRIX */
        return 16;
    case 0x0BA2u: /* GL_VIEWPORT */
    case 0x0C22u: /* GL_COLOR_CLEAR_VALUE */
    case 0x0B00u: /* GL_CURRENT_COLOR */
        return 4;
    default:
        return 1;
    }
}

__declspec(dllexport) void __stdcall glGetFloatv(GLenum pname, GLfloat* params)
{
    if (!params)
        return;
    const GL32Context* c = gl32_current();
    const float* from = (const float*)0;
    float color[4];
    if (c && (pname == 0x0C22u || pname == 0x0B00u))
    {
        color[0] = pname == 0x0C22u ? c->clear_r : c->cur_r;
        color[1] = pname == 0x0C22u ? c->clear_g : c->cur_g;
        color[2] = pname == 0x0C22u ? c->clear_b : c->cur_b;
        color[3] = pname == 0x0C22u ? c->clear_a : c->cur_a;
        from = color;
    }
    else if (c && pname == 0x0BA6u)
        from = c->mv_stack[c->mv_top];
    else if (c && pname == 0x0BA7u)
        from = c->proj_stack[c->proj_top];
    GLint iv[4] = {0, 0, 0, 0};
    if (!from)
        glGetIntegerv(pname, iv);
    for (int i = 0; i < gl32_get_count(pname); ++i)
        params[i] = from ? from[i] : (i < 4 ? (GLfloat)iv[i] : 0.0f);
}

__declspec(dllexport) void __stdcall glGetDoublev(GLenum pname, GLdouble* params)
{
    if (!params)
        return;
    GLfloat fv[16];
    gl32_memzero(fv, (unsigned)sizeof(fv));
    glGetFloatv(pname, fv);
    for (int i = 0; i < gl32_get_count(pname); ++i)
        params[i] = (GLdouble)fv[i];
}

__declspec(dllexport) void __stdcall glGetBooleanv(GLenum pname, GLboolean* params)
{
    GLfloat fv[16];
    if (!params)
        return;
    gl32_memzero(fv, (unsigned)sizeof(fv));
    glGetFloatv(pname, fv);
    for (int i = 0; i < gl32_get_count(pname); ++i)
        params[i] = (GLboolean)(fv[i] != 0.0f);
}

__declspec(dllexport) void __stdcall glFlush(void) {}
__declspec(dllexport) void __stdcall glFinish(void) {}

__declspec(dllexport) void __stdcall glMatrixMode(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_MATRIX_MODE, mode);
    if (gl32_current())
        gl32_current()->matrix_mode = mode;
}

__declspec(dllexport) void __stdcall glLoadMatrixf(const GLfloat* m)
{
    if (!gl32_current() || !m || DuetGlRecordCall(DUET_GL_OP_LOAD_MATRIXF, (const uint32_t*)m, 16u))
        return;
    float* dst = gl32_cur_mat(gl32_current());
    for (int i = 0; i < 16; ++i)
        dst[i] = m[i];
}

__declspec(dllexport) void __stdcall glLoadIdentity(void)
{
    float m[16];
    gl32_mat_ident(m);
    glLoadMatrixf(m);
}

/* The transforms below end here, so this one call is what a list records. */
__declspec(dllexport) void __stdcall glMultMatrixf(const GLfloat* m)
{
    if (!gl32_current() || !m || DuetGlRecordCall(DUET_GL_OP_MULT_MATRIXF, (const uint32_t*)m, 16u))
        return;
    float* dst = gl32_cur_mat(gl32_current());
    gl32_mat_mul(dst, dst, m);
}

__declspec(dllexport) void __stdcall glPushMatrix(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_PUSH_MATRIX);
    if (!gl32_current())
        return;
    if (gl32_current()->matrix_mode == 0x1701u)
    {
        if (gl32_current()->proj_top + 1 < GL32_MAT_STACK)
        {
            for (int i = 0; i < 16; ++i)
                gl32_current()->proj_stack[gl32_current()->proj_top + 1][i] =
                    gl32_current()->proj_stack[gl32_current()->proj_top][i];
            ++gl32_current()->proj_top;
        }
    }
    else if (gl32_current()->mv_top + 1 < GL32_MAT_STACK)
    {
        for (int i = 0; i < 16; ++i)
            gl32_current()->mv_stack[gl32_current()->mv_top + 1][i] =
                gl32_current()->mv_stack[gl32_current()->mv_top][i];
        ++gl32_current()->mv_top;
    }
}

__declspec(dllexport) void __stdcall glPopMatrix(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_POP_MATRIX);
    if (!gl32_current())
        return;
    if (gl32_current()->matrix_mode == 0x1701u)
    {
        if (gl32_current()->proj_top > 0)
            --gl32_current()->proj_top;
    }
    else if (gl32_current()->mv_top > 0)
    {
        --gl32_current()->mv_top;
    }
}

__declspec(dllexport) void __stdcall glOrtho(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    if (!gl32_current() || r == l || t == b || f == n)
        return;
    float m[16];
    gl32_mat_ident(m);
    m[0] = (float)(2.0 / (r - l));
    m[5] = (float)(2.0 / (t - b));
    m[10] = (float)(-2.0 / (f - n));
    m[12] = (float)(-(r + l) / (r - l));
    m[13] = (float)(-(t + b) / (t - b));
    m[14] = (float)(-(f + n) / (f - n));
    glMultMatrixf(m);
}

__declspec(dllexport) void __stdcall glFrustum(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    if (!gl32_current() || r == l || t == b || f == n || n <= 0.0)
        return;
    float m[16];
    for (int i = 0; i < 16; ++i)
        m[i] = 0.0f;
    m[0] = (float)(2.0 * n / (r - l));
    m[5] = (float)(2.0 * n / (t - b));
    m[8] = (float)((r + l) / (r - l));
    m[9] = (float)((t + b) / (t - b));
    m[10] = (float)(-(f + n) / (f - n));
    m[11] = -1.0f;
    m[14] = (float)(-2.0 * f * n / (f - n));
    glMultMatrixf(m);
}

__declspec(dllexport) void __stdcall glTranslatef(GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl32_current())
        return;
    float m[16];
    gl32_mat_ident(m);
    m[12] = x;
    m[13] = y;
    m[14] = z;
    glMultMatrixf(m);
}

__declspec(dllexport) void __stdcall glScalef(GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl32_current())
        return;
    float m[16];
    gl32_mat_ident(m);
    m[0] = x;
    m[5] = y;
    m[10] = z;
    glMultMatrixf(m);
}

__declspec(dllexport) void __stdcall glRotatef(GLfloat angle, GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl32_current())
        return;
    float len2 = x * x + y * y + z * z;
    if (len2 <= 1e-12f)
        return;
    float inv = gl32_rsqrt(len2);
    x *= inv;
    y *= inv;
    z *= inv;
    float rad = angle * 0.0174532925f;
    float s = gl32_sinf(rad);
    float c = gl32_cosf(rad);
    float t = 1.0f - c;
    float m[16];
    gl32_mat_ident(m);
    m[0] = x * x * t + c;
    m[1] = y * x * t + z * s;
    m[2] = x * z * t - y * s;
    m[4] = x * y * t - z * s;
    m[5] = y * y * t + c;
    m[6] = y * z * t + x * s;
    m[8] = x * z * t + y * s;
    m[9] = y * z * t - x * s;
    m[10] = z * z * t + c;
    glMultMatrixf(m);
}

__declspec(dllexport) void __stdcall glBlendFunc(GLenum s, GLenum d)
{
    DUET_GL_RECORD(DUET_GL_OP_BLEND_FUNC, s, d);
    if (!gl32_current())
        return;
    gl32_current()->blend_src = s;
    gl32_current()->blend_dst = d;
}

__declspec(dllexport) void __stdcall glDepthFunc(GLenum f)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_FUNC, f);
    if (gl32_current())
        gl32_current()->depth_func = f;
}

__declspec(dllexport) void __stdcall glDepthMask(GLboolean flag)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_MASK, flag);
    if (gl32_current())
        gl32_current()->depth_mask = flag ? 1 : 0;
}

__declspec(dllexport) void __stdcall glDepthRange(GLclampd near_val, GLclampd far_val)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_RANGE, DuetGlWordOf((float)near_val), DuetGlWordOf((float)far_val));
    if (!gl32_current())
        return;
    gl32_current()->depth_near = gl32_clamp01((float)near_val);
    gl32_current()->depth_far = gl32_clamp01((float)far_val);
}

__declspec(dllexport) void __stdcall glColorMask(GLboolean r, GLboolean g, GLboolean b, GLboolean a)
{
    DUET_GL_RECORD(DUET_GL_OP_COLOR_MASK, r, g, b, a);
    if (gl32_current())
        gl32_current()->color_mask = (r || g || b || a) ? 1 : 0;
}

__declspec(dllexport) void __stdcall glCullFace(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_CULL_FACE, mode);
    if (gl32_current())
        gl32_current()->cull_mode = mode;
}

__declspec(dllexport) void __stdcall glFrontFace(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_FRONT_FACE, mode);
    if (gl32_current())
        gl32_current()->front_face = mode;
}

/* GAP: GL_*_ROW_LENGTH and GL_*_SKIP_* are accepted and ignored -- revisit with
 * a program that uploads part of a larger image. */
__declspec(dllexport) void __stdcall glPixelStorei(GLenum pname, GLint param)
{
    const int pack = pname == 0x0D05u /* GL_PACK_ALIGNMENT */;
    if (!gl32_current() || (!pack && pname != 0x0CF5u /* GL_UNPACK_ALIGNMENT */))
        return;
    if (param != 1 && param != 2 && param != 4 && param != 8)
        gl32_current()->last_error = 0x0501u; /* GL_INVALID_VALUE */
    else if (pack)
        gl32_current()->pack_align = param;
    else
        gl32_current()->unpack_align = param;
}

__declspec(dllexport) void __stdcall glReadPixels(GLint x, GLint y, GLsizei w, GLsizei h, GLenum format, GLenum type,
                                                  void* data)
{
    const GL32Context* c = gl32_current();
    if (!c || !data || w <= 0 || h <= 0)
        return;
    DuetGlLayout layout;
    if (!gl32_pixel_layout(format, type, &layout))
        return;
    const unsigned row_bytes = gl32_row_stride(w, &layout, c->pack_align);
    for (GLsizei row = 0; row < h; ++row)
    {
        unsigned char* out = (unsigned char*)data + (unsigned)row * row_bytes;
        for (GLsizei col = 0; col < w; ++col)
        {
            const GLint fx = x + col;
            const GLint fy = c->fb_h - 1 - (y + row);
            DWORD bgra = 0xFF000000u;
            float depth = 1.0f;
            if (c->backbuf && fx >= 0 && fx < c->fb_w && fy >= 0 && fy < c->fb_h)
            {
                const unsigned at = (unsigned)fy * (unsigned)c->fb_w + (unsigned)fx;
                bgra = c->backbuf[at];
                if (c->depthbuf)
                    depth = c->depthbuf[at];
            }
            DuetGlStoreTexel(out + (unsigned)col * layout.texel_size, &layout, bgra, depth);
        }
    }
}

/* --- Fixed-function vertex array & state exports --- */

__declspec(dllexport) void __stdcall glVertexPointer(GLint size, GLenum type, GLsizei stride, const void* ptr)
{
    if (!gl32_current())
        return;
    gl32_current()->va_pos_size = size;
    gl32_current()->va_pos_type = type;
    gl32_current()->va_pos_stride = stride;
    gl32_current()->va_pos_ptr = ptr;
}

__declspec(dllexport) void __stdcall glColorPointer(GLint size, GLenum type, GLsizei stride, const void* ptr)
{
    if (!gl32_current())
        return;
    gl32_current()->va_col_size = size;
    gl32_current()->va_col_type = type;
    gl32_current()->va_col_stride = stride;
    gl32_current()->va_col_ptr = ptr;
}

__declspec(dllexport) void __stdcall glTexCoordPointer(GLint size, GLenum type, GLsizei stride, const void* ptr)
{
    if (!gl32_current())
        return;
    gl32_current()->va_uv_size = size;
    gl32_current()->va_uv_type = type;
    gl32_current()->va_uv_stride = stride;
    gl32_current()->va_uv_ptr = ptr;
}

__declspec(dllexport) void __stdcall glNormalPointer(GLenum type, GLsizei stride, const void* ptr)
{
    (void)type;
    (void)stride;
    (void)ptr;
}

__declspec(dllexport) void __stdcall glEnableClientState(GLenum cap)
{
    if (!gl32_current())
        return;
    if (cap == 0x8074u)
        gl32_current()->va_pos_en = 1;
    else if (cap == 0x8076u)
        gl32_current()->va_col_en = 1;
    else if (cap == 0x8078u)
        gl32_current()->va_uv_en = 1;
    else if (cap == 0x8075u)
        gl32_current()->va_norm_en = 1;
}

__declspec(dllexport) void __stdcall glDisableClientState(GLenum cap)
{
    if (!gl32_current())
        return;
    if (cap == 0x8074u)
        gl32_current()->va_pos_en = 0;
    else if (cap == 0x8076u)
        gl32_current()->va_col_en = 0;
    else if (cap == 0x8078u)
        gl32_current()->va_uv_en = 0;
    else if (cap == 0x8075u)
        gl32_current()->va_norm_en = 0;
}

__declspec(dllexport) void __stdcall glAlphaFunc(GLenum func, GLclampf ref)
{
    DUET_GL_RECORD(DUET_GL_OP_ALPHA_FUNC, func, DuetGlWordOf(ref));
    if (!gl32_current())
        return;
    gl32_current()->alpha_func = func;
    gl32_current()->alpha_ref = ref;
}

__declspec(dllexport) void __stdcall glTexEnvi(GLenum target, GLenum pname, GLint param)
{
    DUET_GL_RECORD(DUET_GL_OP_TEX_ENVI, target, pname, (uint32_t)param);
    if (gl32_current() && target == 0x2300u /* GL_TEXTURE_ENV */ && pname == 0x2200u /* GL_TEXTURE_ENV_MODE */)
        gl32_current()->tex_env_mode = (GLenum)param;
}

__declspec(dllexport) void __stdcall glTexEnvf(GLenum target, GLenum pname, GLfloat param)
{
    glTexEnvi(target, pname, (GLint)param);
}
__declspec(dllexport) void __stdcall glTexEnvfv(GLenum target, GLenum pname, const GLfloat* params)
{
    if (params)
        glTexEnvi(target, pname, (GLint)params[0]);
}

__declspec(dllexport) void __stdcall glTexEnviv(GLenum target, GLenum pname, const GLint* params)
{
    if (params)
        glTexEnvi(target, pname, params[0]);
}

/* --- WGL calls for layer planes and fonts --- */

__declspec(dllexport) HGLRC __stdcall wglCreateLayerContext(HDC hdc, int plane)
{
    return plane == 0 ? wglCreateContext(hdc) : (HGLRC)0; /* there is the main plane only */
}

// STUB: nothing is copied
__declspec(dllexport) BOOL __stdcall wglCopyContext(HGLRC from, HGLRC to, unsigned int mask)
{
    (void)from;
    (void)to;
    (void)mask;
    return 0;
}

// STUB: no glyph lists are made
__declspec(dllexport) BOOL __stdcall wglUseFontBitmapsA(HDC hdc, DWORD first, DWORD count, DWORD list_base)
{
    (void)hdc;
    (void)first;
    (void)count;
    (void)list_base;
    return 0;
}

// STUB: no glyph lists are made
__declspec(dllexport) BOOL __stdcall wglUseFontBitmapsW(HDC hdc, DWORD first, DWORD count, DWORD list_base)
{
    return wglUseFontBitmapsA(hdc, first, count, list_base);
}

/* --- The rest of OpenGL 1.1, shared with the 64-bit DLL --- */

static DuetGlCtx* DuetGlCurrent(void)
{
    return gl32_current();
}

static void DuetGlError(DuetGlCtx* ctx, GLenum code)
{
    ctx->last_error = code;
}

static int DuetGlInBegin(const DuetGlCtx* ctx)
{
    return ctx->in_begin;
}

static DuetGlListState* DuetGlLists(DuetGlCtx* ctx)
{
    return &ctx->lists;
}

static DuetGlListTable* DuetGlTable(DuetGlCtx* ctx)
{
    return &ctx->share->lists;
}

static int* DuetGlUnpackAlign(DuetGlCtx* ctx)
{
    return &ctx->unpack_align;
}

static int DuetGlBoundTexture(DuetGlCtx* ctx, DuetGlTextureView* view)
{
    const Gl32Tex* t = gl32_find_tex(ctx, ctx->bound_tex, 0);
    if (!t)
        return 0;
    view->width = t->w;
    view->height = t->h;
    view->texels = t->bgra;
    view->min_filter = t->min_filter;
    view->mag_filter = t->mag_filter;
    view->wrap_s = t->wrap_s;
    view->wrap_t = t->wrap_t;
    return 1;
}

static void DuetGlEmitElement(DuetGlCtx* ctx, GLint i)
{
    const Gl32Vert v = gl32_fetch_va(ctx, (GLuint)i);
    if (ctx->va_uv_en)
        glTexCoord2f(v.u, v.v);
    if (ctx->va_col_en)
        glColor4f(v.r, v.g, v.b, v.a);
    if (ctx->va_pos_en)
        glVertex4f(v.x, v.y, v.z, v.w);
}

#include "../common/duet_gl11.h"
