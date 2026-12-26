/*
 * userland/libs/opengl32/opengl32.c — DuetOS OpenGL 3.3 / WGL software ICD.
 *
 * Freestanding Win32 PE64 DLL providing WGL context management, pixel-format
 * ARB extensions, OpenGL 1.1..3.3 state + software rasterizer (immediate mode,
 * vertex arrays, VAO/VBO, 2D textures, depth test, alpha blend, matrix stacks,
 * stateful shader/program/FBO objects), and live window presentation via
 * SYS_VK_CALL (VkOp_PresentClient = 82).
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10340000, 128 KiB reserved).
 */

#ifndef DUETOS_OPENGL32_HOST_SHIM
__attribute__((used)) int _fltused = 0;
#endif

#include "../common/duet_gl_pixels.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int INT;
typedef int BOOL;
typedef unsigned long long SIZE_T;
typedef void* HANDLE;
typedef void* HDC;
typedef void* HGLRC;
typedef void* PROC;
typedef unsigned short wchar_t16;

typedef unsigned int GLenum;
typedef unsigned char GLboolean;
typedef unsigned int GLbitfield;
typedef signed char GLbyte;
typedef short GLshort;
typedef int GLint;
typedef int GLsizei;
typedef unsigned char GLubyte;
typedef unsigned short GLushort;
typedef unsigned int GLuint;
typedef float GLfloat;
typedef float GLclampf;
typedef double GLdouble;
typedef double GLclampd;
typedef void GLvoid;
typedef char GLchar;
typedef long long GLintptr;
typedef long long GLsizeiptr;
typedef long long GLint64;
typedef unsigned long long GLuint64;
typedef void* GLsync;

#ifndef NULL
#define NULL ((void*)0)
#endif

#ifndef DUETOS_OPENGL32_HOST_SHIM
#define GL_NO_BUILTIN __attribute__((no_builtin("memset", "memcpy", "memcmp", "memmove")))

/* --- DuetOS syscalls --- */
#define SYS_WIN_GET_RECT 70
#define SYS_VIRTUAL_ALLOC 199
#define SYS_VIRTUAL_FREE 200
#define SYS_VK_CALL 211

#define GL_MEM_COMMIT 0x1000u
#define GL_MEM_RESERVE 0x2000u
#define GL_MEM_RELEASE 0x8000u
#define GL_PAGE_READWRITE 0x04u
#define GL_GDI_TAG 0xDC00000000ULL

enum
{
    VkOp_PresentClient = 82,
};

static GL_NO_BUILTIN inline long long gl_syscall3(long n, long long a, long long b, long long c)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a), "S"(b), "d"(c) : "memory");
    return rv;
}

static GL_NO_BUILTIN inline long long gl_syscall4(long n, long long a, long long b, long long c, long long d)
{
    long long rv;
    register long long r10 __asm__("r10") = d;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)n), "D"(a), "S"(b), "d"(c), "r"(r10) : "memory");
    return rv;
}

static GL_NO_BUILTIN inline long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4,
                                                  long long a5)
{
    long long rv;
    register long long r10 __asm__("r10") = a3;
    register long long r8 __asm__("r8") = a4;
    register long long r9 __asm__("r9") = a5;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)SYS_VK_CALL), "D"(op), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "memory");
    return rv;
}

static void* gl_valloc(SIZE_T bytes)
{
    if (bytes == 0)
        return NULL;
    long long p = gl_syscall4(SYS_VIRTUAL_ALLOC, (long long)bytes, (long long)(GL_MEM_RESERVE | GL_MEM_COMMIT),
                              (long long)GL_PAGE_READWRITE, 0);
    return (void*)(unsigned long long)p;
}

static void gl_vfree(void* p)
{
    if (!p)
        return;
    (void)gl_syscall3(SYS_VIRTUAL_FREE, (long long)(unsigned long long)p, 0, (long long)GL_MEM_RELEASE);
}

static int gl_get_client_size(HANDLE hwnd, int* out_w, int* out_h)
{
    int rect[4] = {0, 0, 0, 0};
    if (!hwnd)
        return 0;
    long long ok =
        gl_syscall3(SYS_WIN_GET_RECT, (long long)(unsigned long long)hwnd, 1, (long long)(unsigned long long)rect);
    if (!ok)
        return 0;
    int w = rect[2] - rect[0];
    int h = rect[3] - rect[1];
    if (w <= 0 || h <= 0)
        return 0;
    if (w > 1920)
        w = 1920;
    if (h > 1200)
        h = 1200;
    *out_w = w;
    *out_h = h;
    return 1;
}

static void gl_present_client(HANDLE target, int w, int h, const DWORD* pixels)
{
    (void)vk_syscall5(VkOp_PresentClient, 0, (long long)(unsigned long long)target, (long long)w, (long long)h,
                      (long long)(unsigned long long)pixels);
}
#else
#define GL_NO_BUILTIN
#define GL_GDI_TAG 0xDC00000000ULL
#endif

static HANDLE gl_hwnd_from_hdc(HDC dc)
{
    unsigned long long v = (unsigned long long)dc;
    if (!v)
        return NULL;
    if ((v & GL_GDI_TAG) == GL_GDI_TAG)
        return (HANDLE)(v & ~GL_GDI_TAG);
    return (HANDLE)dc;
}

/* --- Freestanding memory / string / math helpers --- */

static GL_NO_BUILTIN void gl_memzero(void* dst, SIZE_T n)
{
    volatile BYTE* p = (volatile BYTE*)dst;
    for (SIZE_T i = 0; i < n; ++i)
        p[i] = 0;
}

static GL_NO_BUILTIN void gl_memcpy(void* dst, const void* src, SIZE_T n)
{
    volatile BYTE* d = (volatile BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = s[i];
}

static int gl_streq(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        if (*a != *b)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int gl_streq_ci(const char* a, const char* b)
{
    if (!a || !b)
        return 0;
    while (*a && *b)
    {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return 0;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int gl_isfinite(float x)
{
    return (x == x) && ((x - x) == 0.0f);
}

static float gl_clamp01(float v)
{
    if (v != v || v < 0.0f)
        return 0.0f;
    if (v > 1.0f)
        return 1.0f;
    return v;
}

static float gl_fabsf(float x)
{
    return (x < 0.0f) ? -x : x;
}

static float gl_floorf(float x)
{
    if (!gl_isfinite(x))
        return 0.0f;
    float ax = gl_fabsf(x);
    if (ax >= 8388608.0f)
        return x;
    int i = (int)x;
    float f = (float)i;
    return (x < f) ? (f - 1.0f) : f;
}

static float gl_sqrtf(float x)
{
    if (!gl_isfinite(x) || x <= 0.0f)
        return 0.0f;
    float g = x;
    if (g < 1.0f)
        g = 1.0f;
    for (int i = 0; i < 10; ++i)
        g = 0.5f * (g + x / g);
    return g;
}

static void gl_sincos_deg(float deg, float* out_s, float* out_c)
{
    const float kPi = 3.14159265358979323846f;
    const float kTwoPi = 6.28318530717958647692f;
    if (!gl_isfinite(deg) || deg > 16777216.0f || deg < -16777216.0f)
    {
        *out_s = 0.0f;
        *out_c = 1.0f;
        return;
    }
    float rad = deg * (kPi / 180.0f);
    if (rad > kPi || rad < -kPi)
    {
        float k = gl_floorf((rad + kPi) * (1.0f / kTwoPi));
        rad -= k * kTwoPi;
        if (rad > kPi)
            rad -= kTwoPi;
        else if (rad < -kPi)
            rad += kTwoPi;
    }
    int flip_cos = 0;
    if (rad > kPi * 0.5f)
    {
        rad = kPi - rad;
        flip_cos = 1;
    }
    else if (rad < -kPi * 0.5f)
    {
        rad = -kPi - rad;
        flip_cos = 1;
    }
    float r2 = rad * rad;
    float s = rad * (1.0f - r2 * (1.0f / 6.0f - r2 * (1.0f / 120.0f - r2 * (1.0f / 5040.0f))));
    float c = 1.0f - r2 * (0.5f - r2 * (1.0f / 24.0f - r2 * (1.0f / 720.0f)));
    if (flip_cos)
        c = -c;
    *out_s = s;
    *out_c = c;
}

/* --- OpenGL constants --- */
#define GL_FALSE 0u
#define GL_TRUE 1u
#define GL_NO_ERROR 0u
#define GL_INVALID_ENUM 0x0500u
#define GL_INVALID_VALUE 0x0501u
#define GL_INVALID_OPERATION 0x0502u
#define GL_OUT_OF_MEMORY 0x0505u

#define GL_POINTS 0x0000u
#define GL_LINES 0x0001u
#define GL_LINE_LOOP 0x0002u
#define GL_LINE_STRIP 0x0003u
#define GL_TRIANGLES 0x0004u
#define GL_TRIANGLE_STRIP 0x0005u
#define GL_TRIANGLE_FAN 0x0006u
#define GL_QUADS 0x0007u
#define GL_QUAD_STRIP 0x0008u
#define GL_POLYGON 0x0009u

#define GL_DEPTH_BUFFER_BIT 0x00000100u
#define GL_STENCIL_BUFFER_BIT 0x00000400u
#define GL_COLOR_BUFFER_BIT 0x00004000u

#define GL_BYTE 0x1400u
#define GL_UNSIGNED_BYTE 0x1401u
#define GL_SHORT 0x1402u
#define GL_UNSIGNED_SHORT 0x1403u
#define GL_INT 0x1404u
#define GL_UNSIGNED_INT 0x1405u
#define GL_FLOAT 0x1406u
#define GL_DOUBLE 0x140Au

#define GL_NEVER 0x0200u
#define GL_LESS 0x0201u
#define GL_EQUAL 0x0202u
#define GL_LEQUAL 0x0203u
#define GL_GREATER 0x0204u
#define GL_NOTEQUAL 0x0205u
#define GL_GEQUAL 0x0206u
#define GL_ALWAYS 0x0207u

#define GL_ZERO 0u
#define GL_ONE 1u
#define GL_SRC_COLOR 0x0300u
#define GL_ONE_MINUS_SRC_COLOR 0x0301u
#define GL_SRC_ALPHA 0x0302u
#define GL_ONE_MINUS_SRC_ALPHA 0x0303u
#define GL_DST_ALPHA 0x0304u
#define GL_ONE_MINUS_DST_ALPHA 0x0305u
#define GL_DST_COLOR 0x0306u
#define GL_ONE_MINUS_DST_COLOR 0x0307u

#define GL_FUNC_ADD 0x8006u
#define GL_MIN 0x8007u
#define GL_MAX 0x8008u
#define GL_FUNC_SUBTRACT 0x800Au
#define GL_FUNC_REVERSE_SUBTRACT 0x800Bu

#define GL_NEAREST 0x2600u
#define GL_LINEAR 0x2601u
#define GL_NEAREST_MIPMAP_NEAREST 0x2700u
#define GL_LINEAR_MIPMAP_NEAREST 0x2701u
#define GL_NEAREST_MIPMAP_LINEAR 0x2702u
#define GL_LINEAR_MIPMAP_LINEAR 0x2703u
#define GL_TEXTURE_MAG_FILTER 0x2800u
#define GL_TEXTURE_MIN_FILTER 0x2801u
#define GL_TEXTURE_WRAP_S 0x2802u
#define GL_TEXTURE_WRAP_T 0x2803u
#define GL_CLAMP 0x2900u
#define GL_REPEAT 0x2901u
#define GL_CLAMP_TO_EDGE 0x812Fu
#define GL_MIRRORED_REPEAT 0x8370u
#define GL_TEXTURE_ENV 0x2300u
#define GL_TEXTURE_ENV_MODE 0x2200u
#define GL_MODULATE 0x2100u
#define GL_DECAL 0x2101u
#define GL_REPLACE 0x1E01u
#define GL_ADD 0x0104u
#define GL_KEEP 0x1E00u
#define GL_INCR 0x1E02u
#define GL_DECR 0x1E03u
#define GL_INVERT 0x150Au
#define GL_INCR_WRAP 0x8507u
#define GL_DECR_WRAP 0x8508u

#define GL_CULL_FACE 0x0B44u
#define GL_DEPTH_TEST 0x0B71u
#define GL_ALPHA_TEST 0x0BC0u
#define GL_STENCIL_TEST 0x0B90u
#define GL_BLEND 0x0BE2u
#define GL_SCISSOR_TEST 0x0C11u
#define GL_TEXTURE_2D 0x0DE1u
#define GL_MULTISAMPLE 0x809Du
#define GL_FRAMEBUFFER_SRGB 0x8DB9u

#define GL_CW 0x0900u
#define GL_CCW 0x0901u
#define GL_FRONT 0x0404u
#define GL_BACK 0x0405u
#define GL_FRONT_AND_BACK 0x0408u

#define GL_MODELVIEW 0x1700u
#define GL_PROJECTION 0x1701u
#define GL_TEXTURE 0x1702u

#define GL_RGB 0x1907u
#define GL_RGBA 0x1908u
#define GL_BGR 0x80E0u
#define GL_BGRA 0x80E1u
#define GL_RED 0x1903u
#define GL_ALPHA 0x1906u
#define GL_RG 0x8227u
#define GL_LUMINANCE 0x1909u
#define GL_LUMINANCE_ALPHA 0x190Au

#define GL_VENDOR 0x1F00u
#define GL_RENDERER 0x1F01u
#define GL_VERSION 0x1F02u
#define GL_EXTENSIONS 0x1F03u
#define GL_SHADING_LANGUAGE_VERSION 0x8B8Cu

#define GL_VIEWPORT 0x0BA2u
#define GL_SCISSOR_BOX 0x0C10u
#define GL_MAX_TEXTURE_SIZE 0x0D33u
#define GL_MAX_VIEWPORT_DIMS 0x0D3Au
#define GL_COLOR_CLEAR_VALUE 0x0C22u
#define GL_CURRENT_COLOR 0x0B00u
#define GL_MODELVIEW_MATRIX 0x0BA6u
#define GL_PROJECTION_MATRIX 0x0BA7u
#define GL_TEXTURE_MATRIX 0x0BA8u
#define GL_DEPTH_CLEAR_VALUE 0x0B73u
#define GL_DEPTH_FUNC 0x0B74u
#define GL_DEPTH_WRITEMASK 0x0B72u
#define GL_STENCIL_CLEAR_VALUE 0x0B91u
#define GL_STENCIL_FUNC 0x0B92u
#define GL_STENCIL_VALUE_MASK 0x0B93u
#define GL_STENCIL_FAIL 0x0B94u
#define GL_STENCIL_PASS_DEPTH_FAIL 0x0B95u
#define GL_STENCIL_PASS_DEPTH_PASS 0x0B96u
#define GL_STENCIL_REF 0x0B97u
#define GL_STENCIL_WRITEMASK 0x0B98u
#define GL_COLOR_WRITEMASK 0x0C23u
#define GL_PACK_ALIGNMENT 0x0D05u
#define GL_UNPACK_ALIGNMENT 0x0CF5u
#define GL_MAJOR_VERSION 0x821Bu
#define GL_MINOR_VERSION 0x821Cu
#define GL_NUM_EXTENSIONS 0x821Du
#define GL_CONTEXT_FLAGS 0x821Eu
#define GL_CONTEXT_PROFILE_MASK 0x9126u
#define GL_MAX_VERTEX_ATTRIBS 0x8869u
#define GL_MAX_TEXTURE_IMAGE_UNITS 0x8872u
#define GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS 0x8B4Du
#define GL_MAX_VERTEX_UNIFORM_COMPONENTS 0x8B4Au
#define GL_MAX_FRAGMENT_UNIFORM_COMPONENTS 0x8B49u
#define GL_MAX_COLOR_ATTACHMENTS 0x8CDFu
#define GL_MAX_DRAW_BUFFERS 0x8824u
#define GL_MAX_RENDERBUFFER_SIZE 0x84E8u
#define GL_MAX_UNIFORM_BUFFER_BINDINGS 0x8A2Fu
#define GL_MAX_UNIFORM_BLOCK_SIZE 0x8A30u
#define GL_MAX_SAMPLES 0x8D57u
#define GL_MAX_ELEMENTS_VERTICES 0x80E8u
#define GL_MAX_ELEMENTS_INDICES 0x80E9u
#define GL_MAX_TEXTURE_UNITS 0x84E2u
#define GL_ACTIVE_TEXTURE 0x84E0u
#define GL_TEXTURE0 0x84C0u
#define GL_TEXTURE_BINDING_2D 0x8069u
#define GL_ARRAY_BUFFER 0x8892u
#define GL_ELEMENT_ARRAY_BUFFER 0x8893u
#define GL_ARRAY_BUFFER_BINDING 0x8894u
#define GL_ELEMENT_ARRAY_BUFFER_BINDING 0x8895u
#define GL_CURRENT_PROGRAM 0x8B8Du
#define GL_FRAMEBUFFER_BINDING 0x8CA6u
#define GL_VERTEX_ARRAY_BINDING 0x85B5u

#define GL_VERTEX_ARRAY 0x8074u
#define GL_NORMAL_ARRAY 0x8075u
#define GL_COLOR_ARRAY 0x8076u
#define GL_TEXTURE_COORD_ARRAY 0x8078u

#define GL_COMPILE_STATUS 0x8B81u
#define GL_LINK_STATUS 0x8B82u
#define GL_VALIDATE_STATUS 0x8B83u
#define GL_INFO_LOG_LENGTH 0x8B84u
#define GL_ATTACHED_SHADERS 0x8B85u
#define GL_ACTIVE_UNIFORMS 0x8B86u
#define GL_ACTIVE_UNIFORM_MAX_LENGTH 0x8B87u
#define GL_SHADER_SOURCE_LENGTH 0x8B88u
#define GL_ACTIVE_ATTRIBUTES 0x8B89u
#define GL_ACTIVE_ATTRIBUTE_MAX_LENGTH 0x8B8Au
#define GL_DELETE_STATUS 0x8B80u
#define GL_SHADER_TYPE 0x8B4Fu
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5u
#define GL_ALREADY_SIGNALED 0x911Au

static void* gl_valloc(SIZE_T bytes);
static void gl_vfree(void* p);
#define DUET_GL_ALLOC(bytes) gl_valloc(bytes)
#define DUET_GL_FREE(ptr) gl_vfree(ptr)
#define DUET_GL_CALL
#include "../common/duet_gl_lists.h"

/* --- Software GL resource pools --- */
#define GL_MAX_CONTEXTS 8
#define GL_MAX_TEXTURES 128
#define GL_MAX_BUFFERS 128
#define GL_MAX_VAOS 64
#define GL_MAX_SHADERS 128
#define GL_MAX_PROGRAMS 64
#define GL_MAX_FBOS 32
#define GL_MAX_ATTRIBS 16
#define GL_MAX_IMM_VERTS 1024
#define GL_MAX_TEX_UNITS 16
#define GL_HGLRC_BASE 0x474C0000ULL

typedef struct
{
    int in_use;
    int width;
    int height;
    DWORD* rgba; /* BGRA8888 in memory as 0xAARRGGBB */
    GLenum min_filter;
    GLenum mag_filter;
    GLenum wrap_s;
    GLenum wrap_t;
} GlTexture;

typedef struct
{
    int in_use;
    SIZE_T size;
    BYTE* data;
} GlBuffer;

typedef struct
{
    int enabled;
    GLint size;
    GLenum type;
    GLboolean normalized;
    GLsizei stride;
    unsigned long long offset_or_ptr;
    GLuint buffer;
} GlAttribState;

typedef struct
{
    int in_use;
    GLuint element_buffer;
    GlAttribState attribs[GL_MAX_ATTRIBS];
} GlVao;

typedef struct
{
    int in_use;
    GLenum type;
    int compiled;
} GlShader;

typedef struct
{
    float m[16]; /* column-major 4x4 */
} GlMat4;

typedef struct
{
    int in_use;
    int linked;
    int uniform_count;
    char uniform_names[64][32];
    /* Core-profile shader uniform state (Raylib / WorldForge / Godot). */
    int has_mvp;
    GlMat4 mvp;
    int has_proj;
    GlMat4 proj;
    int has_view;
    GlMat4 view;
    int has_model;
    GlMat4 model;
    int has_col_diffuse;
    float col_diffuse[4];
    int tex0_unit;
    /* Semantic attribute locations (-1 = default). */
    int pos_loc;
    int uv_loc;
    int norm_loc;
    int col_loc;
    int bound_attrib_count;
    int bound_attrib_idx[16];
    char bound_attrib_names[16][32];
} GlProgram;

typedef struct
{
    float x, y, z, w;
    float r, g, b, a;
    float u, v;
} GlVert;

/* What wglShareLists connects, guarded by the lock of duet_gl_thread.h. */
typedef struct
{
    int contexts; /* that use this group */
    DuetGlListTable lists;
} GlShare;

typedef struct
{
    DuetGlOwner owner; /* first: wglCreateContext clears all that follows */
    HDC hdc;
    HANDLE hwnd;
    int buf_w;
    int buf_h;
    DWORD* color_buf; /* BGRA8888 (0xAARRGGBB) top-down for VkOp_PresentClient */
    float* depth_buf;
    BYTE* stencil_buf;
    float clear_r, clear_g, clear_b, clear_a;
    double clear_depth;
    int clear_stencil;
    int vp_x, vp_y, vp_w, vp_h;
    int sc_x, sc_y, sc_w, sc_h;
    int depth_test;
    int depth_mask;
    GLenum depth_func;
    float depth_near;
    float depth_far;
    int blend;
    GLenum blend_src_rgb, blend_dst_rgb;
    GLenum blend_src_a, blend_dst_a;
    GLenum blend_eq_rgb, blend_eq_a;
    int cull_face;
    GLenum front_face;
    GLenum cull_mode;
    int scissor_test;
    int alpha_test;
    GLenum alpha_func;
    float alpha_ref;
    int texture_2d;
    GLenum tex_env_mode;
    int stencil_test;
    GLenum stencil_func;
    GLint stencil_ref;
    GLuint stencil_value_mask;
    GLuint stencil_write_mask;
    GLenum stencil_sfail;
    GLenum stencil_dpfail;
    GLenum stencil_dppass;
    GLenum stencil_back_func;
    GLint stencil_back_ref;
    GLuint stencil_back_value_mask;
    GLuint stencil_back_write_mask;
    GLenum stencil_back_sfail;
    GLenum stencil_back_dpfail;
    GLenum stencil_back_dppass;
    int multisample;
    int framebuffer_srgb;
    int color_mask[4];
    GLenum error_code;
    int pack_align;
    int unpack_align;
    int active_tex_unit;
    GLuint bound_tex2d[GL_MAX_TEX_UNITS];
    GLuint bound_array_buf;
    GLuint bound_elem_buf;
    GLuint bound_vao;
    GLuint bound_fbo;
    GLuint bound_rbo;
    GLuint current_program;
    /* Matrix stacks */
    GLenum matrix_mode;
    GlMat4 mv_stack[16];
    int mv_top;
    GlMat4 proj_stack[8];
    int proj_top;
    GlMat4 tex_stack[4];
    int tex_top;
    /* Immediate mode */
    int in_begin;
    GLenum begin_mode;
    float cur_r, cur_g, cur_b, cur_a;
    float cur_u, cur_v;
    GlVert* imm_verts; /* GL_MAX_IMM_VERTS entries: what the draw calls gather */
    int imm_count;
    int imm_pieces;   /* full buffers of this glBegin shape drawn already */
    GlVert imm_first; /* its first vertex: a line loop ends there */
    /* Legacy client-state vertex arrays */
    GlAttribState legacy_pos;
    GlAttribState legacy_col;
    GlAttribState legacy_tex;
    GlShare* share;        /* heap-allocated, never null in a live context */
    DuetGlListState lists; /* the display list being made, and the list base */
    /* Default VAO (when bound_vao == 0) */
    GlVao default_vao;
    /* Generic constant vertex attribute values (glVertexAttrib4f/fv). */
    float default_attrib[GL_MAX_ATTRIBS][4];
} GlContext;

static GlContext g_ctxs[GL_MAX_CONTEXTS];
static int g_swap_interval = 1;

/* GAP: textures, buffers, shaders and programs are one pool for all contexts of
 * the process, shared or not; only display lists follow wglShareLists -- when a
 * program relies on two contexts having different objects under one name.
 * Guarded by the lock of duet_gl_thread.h: held exclusively to make, replace and
 * delete, shared to draw. */
static GlTexture g_textures[GL_MAX_TEXTURES];
static GlBuffer g_buffers[GL_MAX_BUFFERS];
static GlVao g_vaos[GL_MAX_VAOS];
static GlShader g_shaders[GL_MAX_SHADERS];
static GlProgram g_programs[GL_MAX_PROGRAMS];
static unsigned int g_fbo_used[GL_MAX_FBOS];
static unsigned int g_next_rbo = 1;
static unsigned int g_next_sampler = 1;
static unsigned int g_next_query = 1;

static const char* const kGlExtensions[] = {
    "GL_ARB_vertex_buffer_object",
    "GL_ARB_vertex_array_object",
    "GL_ARB_framebuffer_object",
    "GL_ARB_shader_objects",
    "GL_ARB_vertex_shader",
    "GL_ARB_fragment_shader",
    "GL_ARB_multitexture",
    "GL_ARB_texture_non_power_of_two",
    "GL_ARB_uniform_buffer_object",
    "GL_ARB_sampler_objects",
    "GL_ARB_sync",
    "GL_ARB_pixel_buffer_object",
    "GL_ARB_draw_instanced",
    "GL_ARB_texture_storage",
    "GL_EXT_framebuffer_object",
    "GL_EXT_framebuffer_blit",
    "GL_EXT_blend_func_separate",
    "GL_EXT_swap_control",
    "WGL_ARB_create_context",
    "WGL_ARB_create_context_profile",
    "WGL_ARB_pixel_format",
    "WGL_ARB_extensions_string",
    "WGL_EXT_swap_control",
};

#define GL_NUM_EXT_LIST ((int)(sizeof(kGlExtensions) / sizeof(kGlExtensions[0])))

static const char kGlExtensionsStr[] =
    "GL_ARB_vertex_buffer_object GL_ARB_vertex_array_object GL_ARB_framebuffer_object "
    "GL_ARB_shader_objects GL_ARB_vertex_shader GL_ARB_fragment_shader GL_ARB_multitexture "
    "GL_ARB_texture_non_power_of_two GL_ARB_uniform_buffer_object GL_ARB_sampler_objects "
    "GL_ARB_sync GL_ARB_pixel_buffer_object GL_ARB_draw_instanced GL_ARB_texture_storage "
    "GL_EXT_framebuffer_object GL_EXT_framebuffer_blit GL_EXT_blend_func_separate "
    "GL_EXT_swap_control WGL_ARB_create_context WGL_ARB_create_context_profile "
    "WGL_ARB_pixel_format WGL_ARB_extensions_string WGL_EXT_swap_control";

static const char kWglExtensionsStr[] =
    "WGL_ARB_create_context WGL_ARB_create_context_profile WGL_ARB_pixel_format "
    "WGL_ARB_extensions_string WGL_EXT_swap_control WGL_ARB_multisample WGL_ARB_framebuffer_sRGB";

/* --- Matrix math (column-major OpenGL convention) --- */

static void gl_mat_identity(GlMat4* m)
{
    gl_memzero(m, sizeof(*m));
    m->m[0] = 1.0f;
    m->m[5] = 1.0f;
    m->m[10] = 1.0f;
    m->m[15] = 1.0f;
}

#ifdef DUETOS_OPENGL32_HOST_SHIM
static GL_HOST_TLS unsigned long long g_gl_mat_mul_calls; /* read by tests/host/test_gl_long_primitives64.c */
#endif

static void gl_mat_mul(GlMat4* out, const GlMat4* a, const GlMat4* b)
{
#ifdef DUETOS_OPENGL32_HOST_SHIM
    ++g_gl_mat_mul_calls;
#endif
    GlMat4 r;
    for (int col = 0; col < 4; ++col)
    {
        for (int row = 0; row < 4; ++row)
        {
            r.m[col * 4 + row] = a->m[0 * 4 + row] * b->m[col * 4 + 0] + a->m[1 * 4 + row] * b->m[col * 4 + 1] +
                                 a->m[2 * 4 + row] * b->m[col * 4 + 2] + a->m[3 * 4 + row] * b->m[col * 4 + 3];
        }
    }
    *out = r;
}

static void gl_mat_mul_vec4(const GlMat4* m, float x, float y, float z, float w, float out[4])
{
    out[0] = m->m[0] * x + m->m[4] * y + m->m[8] * z + m->m[12] * w;
    out[1] = m->m[1] * x + m->m[5] * y + m->m[9] * z + m->m[13] * w;
    out[2] = m->m[2] * x + m->m[6] * y + m->m[10] * z + m->m[14] * w;
    out[3] = m->m[3] * x + m->m[7] * y + m->m[11] * z + m->m[15] * w;
}

static GlMat4* gl_cur_mat(GlContext* ctx)
{
    if (ctx->matrix_mode == GL_PROJECTION)
        return &ctx->proj_stack[ctx->proj_top];
    if (ctx->matrix_mode == GL_TEXTURE)
        return &ctx->tex_stack[ctx->tex_top];
    return &ctx->mv_stack[ctx->mv_top];
}

/* --- Context backbuffer allocation / resize --- */

static int gl_ensure_buffers(GlContext* ctx, int w, int h)
{
    if (!ctx)
        return 0;
    if (w <= 0)
        w = 640;
    if (h <= 0)
        h = 480;
    if (w > 1920)
        w = 1920;
    if (h > 1200)
        h = 1200;
    if (ctx->color_buf && ctx->depth_buf && ctx->stencil_buf && ctx->buf_w == w && ctx->buf_h == h)
        return 1;
    /* Another thread may be presenting the old ones: take them away first. */
    DWORD* color = ctx->color_buf;
    float* depth = ctx->depth_buf;
    BYTE* stencil = ctx->stencil_buf;
    DuetGlLock();
    ctx->color_buf = NULL;
    ctx->depth_buf = NULL;
    ctx->stencil_buf = NULL;
    ctx->buf_w = 0;
    ctx->buf_h = 0;
    DuetGlUnlock();
    gl_vfree(color);
    gl_vfree(depth);
    gl_vfree(stencil);
    SIZE_T npx = (SIZE_T)w * (SIZE_T)h;
    color = (DWORD*)gl_valloc(npx * sizeof(DWORD));
    depth = (float*)gl_valloc(npx * sizeof(float));
    stencil = (BYTE*)gl_valloc(npx * sizeof(BYTE));
    if (!color || !depth || !stencil)
    {
        gl_vfree(color);
        gl_vfree(depth);
        gl_vfree(stencil);
        return 0;
    }
    for (SIZE_T i = 0; i < npx; ++i)
    {
        color[i] = 0xFF000000u;
        depth[i] = 1.0f;
        stencil[i] = 0u;
    }
    DuetGlLock();
    ctx->color_buf = color;
    ctx->depth_buf = depth;
    ctx->stencil_buf = stencil;
    ctx->buf_w = w;
    ctx->buf_h = h;
    DuetGlUnlock();
    return 1;
}

static GlContext* gl_ctx_from_hglrc(HGLRC h)
{
    unsigned long long raw = (unsigned long long)h;
    if (raw <= GL_HGLRC_BASE || raw > GL_HGLRC_BASE + GL_MAX_CONTEXTS)
        return NULL;
    GlContext* c = &g_ctxs[raw - GL_HGLRC_BASE - 1];
    return DuetGlCtxLive(&c->owner) ? c : NULL;
}

static HGLRC gl_hglrc_of(const GlContext* ctx)
{
    return (HGLRC)(unsigned long long)(GL_HGLRC_BASE + (unsigned long long)(ctx - g_ctxs) + 1ULL);
}

/* The calling thread's current context, or NULL. The thread's slot can hold what
 * another thread, or an earlier one in the same block, left there: it counts only
 * for the context that names this thread as its owner. */
static GlContext* gl_current(void)
{
    GlContext* ctx = gl_ctx_from_hglrc((HGLRC)*DuetGlSlot());
    return (ctx && DuetGlCtxOwned(&ctx->owner)) ? ctx : NULL;
}

/* Put a call into the display list being made, if any. 1: that was all. */
static int DuetGlRecordCall(uint32_t op, const uint32_t* args, uint32_t n)
{
    GlContext* ctx = gl_current();
    return ctx && DuetGlListRecord(&ctx->lists, op, args, n);
}

/* From duet_gl11.h, at the end of this file. */
typedef GlContext DuetGlCtx;
static int DuetGlRecordDraw(DuetGlCtx* ctx, GLenum mode, GLint first, GLsizei count, GLenum type, const void* indices);
static int DuetGlRecordTexels(DuetGlCtx* ctx, uint32_t op, const uint32_t (*head)[6], GLsizei w, GLsizei h,
                              const DuetGlLayout* layout, const void* pixels);
static int DuetGlGetListValue(DuetGlCtx* ctx, GLenum pname, GLint* params);

/* --- Software rasterizer --- */

static DWORD gl_pack_bgra(float r, float g, float b, float a)
{
    BYTE br = (BYTE)(gl_clamp01(r) * 255.0f + 0.5f);
    BYTE bg = (BYTE)(gl_clamp01(g) * 255.0f + 0.5f);
    BYTE bb = (BYTE)(gl_clamp01(b) * 255.0f + 0.5f);
    BYTE ba = (BYTE)(gl_clamp01(a) * 255.0f + 0.5f);
    return ((DWORD)ba << 24) | ((DWORD)br << 16) | ((DWORD)bg << 8) | (DWORD)bb;
}

static GlProgram* gl_active_program(const GlContext* ctx)
{
    if (!ctx || ctx->current_program == 0 || ctx->current_program > GL_MAX_PROGRAMS)
        return NULL;
    GlProgram* p = &g_programs[ctx->current_program - 1];
    return p->in_use ? p : NULL;
}

static void gl_tex_init_defaults(GlTexture* tex)
{
    tex->min_filter = GL_NEAREST;
    tex->mag_filter = GL_NEAREST;
    tex->wrap_s = GL_REPEAT;
    tex->wrap_t = GL_REPEAT;
}

static int gl_wrap_coord(int idx, int dim, GLenum mode)
{
    if (dim <= 1)
        return 0;
    if (mode == GL_CLAMP_TO_EDGE || mode == GL_CLAMP)
    {
        if (idx < 0)
            return 0;
        if (idx >= dim)
            return dim - 1;
        return idx;
    }
    if (mode == GL_MIRRORED_REPEAT)
    {
        int period = dim * 2;
        int m = idx % period;
        if (m < 0)
            m += period;
        return (m < dim) ? m : (period - 1 - m);
    }
    int m = idx % dim;
    if (m < 0)
        m += dim;
    return m;
}

static int gl_tex_use_linear(const GlTexture* tex)
{
    return tex->mag_filter == GL_LINEAR || tex->min_filter == GL_LINEAR ||
           tex->min_filter == GL_LINEAR_MIPMAP_NEAREST || tex->min_filter == GL_LINEAR_MIPMAP_LINEAR;
}

static void gl_sample_tex2d(const GlContext* ctx, int unit, float u, float v, float* r, float* g, float* b, float* a)
{
    if (unit < 0 || unit >= GL_MAX_TEX_UNITS)
        unit = 0;
    GLuint tid = ctx->bound_tex2d[unit];
    if (tid == 0 || tid > GL_MAX_TEXTURES)
        return;
    const GlTexture* tex = &g_textures[tid - 1];
    if (!tex->in_use || !tex->rgba || tex->width <= 0 || tex->height <= 0)
        return;
    if (!gl_isfinite(u))
        u = 0.0f;
    if (!gl_isfinite(v))
        v = 0.0f;

    const float inv255 = 1.0f / 255.0f;
    int w = tex->width;
    int h = tex->height;
    GLenum ws = tex->wrap_s ? tex->wrap_s : GL_REPEAT;
    GLenum wt = tex->wrap_t ? tex->wrap_t : GL_REPEAT;
    float tr = 1.0f, tg = 1.0f, tb = 1.0f, ta = 1.0f;

    if (gl_tex_use_linear(tex))
    {
        float fu = u * (float)w - 0.5f;
        float fv = v * (float)h - 0.5f;
        float flu = gl_floorf(fu);
        float flv = gl_floorf(fv);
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
        int x0 = gl_wrap_coord((int)flu, w, ws);
        int x1 = gl_wrap_coord((int)flu + 1, w, ws);
        int y0 = gl_wrap_coord((int)flv, h, wt);
        int y1 = gl_wrap_coord((int)flv + 1, h, wt);
        DWORD c00 = tex->rgba[(SIZE_T)y0 * (SIZE_T)w + (SIZE_T)x0];
        DWORD c10 = tex->rgba[(SIZE_T)y0 * (SIZE_T)w + (SIZE_T)x1];
        DWORD c01 = tex->rgba[(SIZE_T)y1 * (SIZE_T)w + (SIZE_T)x0];
        DWORD c11 = tex->rgba[(SIZE_T)y1 * (SIZE_T)w + (SIZE_T)x1];
        float omu = 1.0f - frac_u;
        float omv = 1.0f - frac_v;
        float ch[4];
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
            ch[k] = top * omv + bot * frac_v;
        }
        tr = ch[0];
        tg = ch[1];
        tb = ch[2];
        ta = ch[3];
    }
    else
    {
        float su = gl_floorf(u * (float)w);
        float sv = gl_floorf(v * (float)h);
        if (su < -1048576.0f)
            su = -1048576.0f;
        else if (su > 1048576.0f)
            su = 1048576.0f;
        if (sv < -1048576.0f)
            sv = -1048576.0f;
        else if (sv > 1048576.0f)
            sv = 1048576.0f;
        int tx = gl_wrap_coord((int)su, w, ws);
        int ty = gl_wrap_coord((int)sv, h, wt);
        DWORD px = tex->rgba[(SIZE_T)ty * (SIZE_T)w + (SIZE_T)tx];
        tr = (float)((px >> 16) & 0xFFu) * inv255;
        tg = (float)((px >> 8) & 0xFFu) * inv255;
        tb = (float)(px & 0xFFu) * inv255;
        ta = (float)((px >> 24) & 0xFFu) * inv255;
    }

    GLenum env = ctx->tex_env_mode ? ctx->tex_env_mode : GL_MODULATE;
    if (env == GL_REPLACE)
    {
        *r = tr;
        *g = tg;
        *b = tb;
        *a = ta;
    }
    else if (env == GL_DECAL)
    {
        *r = *r * (1.0f - ta) + tr * ta;
        *g = *g * (1.0f - ta) + tg * ta;
        *b = *b * (1.0f - ta) + tb * ta;
    }
    else if (env == GL_ADD)
    {
        *r = gl_clamp01(*r + tr);
        *g = gl_clamp01(*g + tg);
        *b = gl_clamp01(*b + tb);
        *a *= ta;
    }
    else
    {
        *r *= tr;
        *g *= tg;
        *b *= tb;
        *a *= ta;
    }
}

static float gl_blend_factor(GLenum f, float sc, float sa, float dc, float da)
{
    switch (f)
    {
    case GL_ZERO:
        return 0.0f;
    case GL_ONE:
        return 1.0f;
    case GL_SRC_COLOR:
        return sc;
    case GL_ONE_MINUS_SRC_COLOR:
        return 1.0f - sc;
    case GL_SRC_ALPHA:
        return sa;
    case GL_ONE_MINUS_SRC_ALPHA:
        return 1.0f - sa;
    case GL_DST_ALPHA:
        return da;
    case GL_ONE_MINUS_DST_ALPHA:
        return 1.0f - da;
    case GL_DST_COLOR:
        return dc;
    case GL_ONE_MINUS_DST_COLOR:
        return 1.0f - dc;
    default:
        return 1.0f;
    }
}

static float gl_blend_combine(GLenum eq, float s, float d)
{
    switch (eq)
    {
    case GL_FUNC_SUBTRACT:
        return s - d;
    case GL_FUNC_REVERSE_SUBTRACT:
        return d - s;
    case GL_MIN:
        return s < d ? s : d;
    case GL_MAX:
        return s > d ? s : d;
    case GL_FUNC_ADD:
    default:
        return s + d;
    }
}

static int gl_depth_pass(GLenum func, float z, float cur_z)
{
    switch (func)
    {
    case GL_NEVER:
        return 0;
    case GL_LESS:
        return z < cur_z;
    case GL_EQUAL:
        return z == cur_z;
    case GL_LEQUAL:
        return z <= cur_z;
    case GL_GREATER:
        return z > cur_z;
    case GL_NOTEQUAL:
        return z != cur_z;
    case GL_GEQUAL:
        return z >= cur_z;
    case GL_ALWAYS:
    default:
        return 1;
    }
}

static int gl_is_valid_cmp_func(GLenum func)
{
    return func >= GL_NEVER && func <= GL_ALWAYS;
}

static int gl_is_valid_stencil_op(GLenum op)
{
    return op == GL_KEEP || op == GL_ZERO || op == GL_REPLACE || op == GL_INCR || op == GL_DECR || op == GL_INVERT ||
           op == GL_INCR_WRAP || op == GL_DECR_WRAP;
}

static BYTE gl_clamp_stencil_ref(GLint ref)
{
    if (ref < 0)
        return 0u;
    if (ref > 255)
        return 255u;
    return (BYTE)ref;
}

static int gl_stencil_pass(GLenum func, GLint ref, BYTE buf_val, GLuint mask)
{
    BYTE m = (BYTE)(mask & 0xFFu);
    UINT a = (UINT)(gl_clamp_stencil_ref(ref) & m);
    UINT b = (UINT)(buf_val & m);
    switch (func)
    {
    case GL_NEVER:
        return 0;
    case GL_LESS:
        return a < b;
    case GL_EQUAL:
        return a == b;
    case GL_LEQUAL:
        return a <= b;
    case GL_GREATER:
        return a > b;
    case GL_NOTEQUAL:
        return a != b;
    case GL_GEQUAL:
        return a >= b;
    case GL_ALWAYS:
    default:
        return 1;
    }
}

static BYTE gl_stencil_apply(BYTE cur, GLint ref, GLenum op, GLuint write_mask)
{
    BYTE next = cur;
    BYTE cref = gl_clamp_stencil_ref(ref);
    switch (op)
    {
    case GL_ZERO:
        next = 0u;
        break;
    case GL_REPLACE:
        next = cref;
        break;
    case GL_INCR:
        next = (cur < 255u) ? (BYTE)(cur + 1u) : (BYTE)255u;
        break;
    case GL_DECR:
        next = (cur > 0u) ? (BYTE)(cur - 1u) : (BYTE)0u;
        break;
    case GL_INVERT:
        next = (BYTE)(~cur);
        break;
    case GL_INCR_WRAP:
        next = (BYTE)((cur + 1u) & 0xFFu);
        break;
    case GL_DECR_WRAP:
        next = (BYTE)((cur - 1u) & 0xFFu);
        break;
    case GL_KEEP:
    default:
        next = cur;
        break;
    }
    BYTE wm = (BYTE)(write_mask & 0xFFu);
    return (BYTE)((cur & (BYTE)(~wm)) | (next & wm));
}

static void gl_write_pixel_face(GlContext* ctx, int x, int y_gl, float z, float r, float g, float b, float a,
                                int is_front)
{
    if (x < 0 || x >= ctx->buf_w || y_gl < 0 || y_gl >= ctx->buf_h)
        return;
    if (ctx->scissor_test)
    {
        if (x < ctx->sc_x || x >= ctx->sc_x + ctx->sc_w || y_gl < ctx->sc_y || y_gl >= ctx->sc_y + ctx->sc_h)
            return;
    }
    if (ctx->alpha_test && !gl_depth_pass(ctx->alpha_func, gl_clamp01(a), ctx->alpha_ref))
        return;
    int py = ctx->buf_h - 1 - y_gl;
    SIZE_T idx = (SIZE_T)py * (SIZE_T)ctx->buf_w + (SIZE_T)x;
    int use_stencil = (ctx->stencil_test && ctx->stencil_buf) ? 1 : 0;
    GLenum s_func = is_front ? ctx->stencil_func : ctx->stencil_back_func;
    GLint s_ref = is_front ? ctx->stencil_ref : ctx->stencil_back_ref;
    GLuint s_vmask = is_front ? ctx->stencil_value_mask : ctx->stencil_back_value_mask;
    GLuint s_wmask = is_front ? ctx->stencil_write_mask : ctx->stencil_back_write_mask;
    GLenum s_sfail = is_front ? ctx->stencil_sfail : ctx->stencil_back_sfail;
    GLenum s_dpfail = is_front ? ctx->stencil_dpfail : ctx->stencil_back_dpfail;
    GLenum s_dppass = is_front ? ctx->stencil_dppass : ctx->stencil_back_dppass;

    if (use_stencil)
    {
        if (!gl_stencil_pass(s_func, s_ref, ctx->stencil_buf[idx], s_vmask))
        {
            ctx->stencil_buf[idx] = gl_stencil_apply(ctx->stencil_buf[idx], s_ref, s_sfail, s_wmask);
            return;
        }
    }
    if (ctx->depth_test)
    {
        if (!gl_depth_pass(ctx->depth_func, z, ctx->depth_buf[idx]))
        {
            if (use_stencil)
                ctx->stencil_buf[idx] = gl_stencil_apply(ctx->stencil_buf[idx], s_ref, s_dpfail, s_wmask);
            return;
        }
        if (ctx->depth_mask)
            ctx->depth_buf[idx] = z;
    }
    if (use_stencil)
        ctx->stencil_buf[idx] = gl_stencil_apply(ctx->stencil_buf[idx], s_ref, s_dppass, s_wmask);
    r = gl_clamp01(r);
    g = gl_clamp01(g);
    b = gl_clamp01(b);
    a = gl_clamp01(a);
    DWORD dst = ctx->color_buf[idx];
    if (ctx->blend)
    {
        const float inv255 = 1.0f / 255.0f;
        float dr = (float)((dst >> 16) & 0xFFu) * inv255;
        float dg = (float)((dst >> 8) & 0xFFu) * inv255;
        float db = (float)(dst & 0xFFu) * inv255;
        float da = (float)((dst >> 24) & 0xFFu) * inv255;
        float sr = r, sg = g, sb = b, sa = a;
        GLenum srgb = ctx->blend_src_rgb;
        GLenum drgb = ctx->blend_dst_rgb;
        GLenum sa_f = ctx->blend_src_a;
        GLenum da_f = ctx->blend_dst_a;
        GLenum eq_rgb = ctx->blend_eq_rgb ? ctx->blend_eq_rgb : GL_FUNC_ADD;
        GLenum eq_a = ctx->blend_eq_a ? ctx->blend_eq_a : GL_FUNC_ADD;
        if (eq_rgb == GL_MIN || eq_rgb == GL_MAX)
        {
            r = gl_clamp01(gl_blend_combine(eq_rgb, sr, dr));
            g = gl_clamp01(gl_blend_combine(eq_rgb, sg, dg));
            b = gl_clamp01(gl_blend_combine(eq_rgb, sb, db));
        }
        else
        {
            r = gl_clamp01(gl_blend_combine(eq_rgb, sr * gl_blend_factor(srgb, sr, sa, dr, da),
                                            dr * gl_blend_factor(drgb, sr, sa, dr, da)));
            g = gl_clamp01(gl_blend_combine(eq_rgb, sg * gl_blend_factor(srgb, sg, sa, dg, da),
                                            dg * gl_blend_factor(drgb, sg, sa, dg, da)));
            b = gl_clamp01(gl_blend_combine(eq_rgb, sb * gl_blend_factor(srgb, sb, sa, db, da),
                                            db * gl_blend_factor(drgb, sb, sa, db, da)));
        }
        if (eq_a == GL_MIN || eq_a == GL_MAX)
        {
            a = gl_clamp01(gl_blend_combine(eq_a, sa, da));
        }
        else
        {
            a = gl_clamp01(gl_blend_combine(eq_a, sa * gl_blend_factor(sa_f, sa, sa, da, da),
                                            da * gl_blend_factor(da_f, sa, sa, da, da)));
        }
    }
    BYTE nr = ctx->color_mask[0] ? (BYTE)(r * 255.0f + 0.5f) : (BYTE)((dst >> 16) & 0xFFu);
    BYTE ng = ctx->color_mask[1] ? (BYTE)(g * 255.0f + 0.5f) : (BYTE)((dst >> 8) & 0xFFu);
    BYTE nb = ctx->color_mask[2] ? (BYTE)(b * 255.0f + 0.5f) : (BYTE)(dst & 0xFFu);
    BYTE na = ctx->color_mask[3] ? (BYTE)(a * 255.0f + 0.5f) : (BYTE)((dst >> 24) & 0xFFu);
    ctx->color_buf[idx] = ((DWORD)na << 24) | ((DWORD)nr << 16) | ((DWORD)ng << 8) | (DWORD)nb;
}

static void gl_write_pixel(GlContext* ctx, int x, int y_gl, float z, float r, float g, float b, float a)
{
    gl_write_pixel_face(ctx, x, y_gl, z, r, g, b, a, 1);
}

/* The object-to-clip transform of one draw, combined once: the matrix stacks, or
 * a program's uniforms, do not change between the vertices of a draw. */
typedef struct
{
    int has_mvp; /* 0: positions are clip space already */
    GlMat4 mvp;
} GlXform;

static void gl_xform_prepare(const GlContext* ctx, int use_matrices, GlXform* xf)
{
    xf->has_mvp = 1;
    if (use_matrices)
    {
        gl_mat_mul(&xf->mvp, &ctx->proj_stack[ctx->proj_top], &ctx->mv_stack[ctx->mv_top]);
        return;
    }
    const GlProgram* prog = gl_active_program(ctx);
    if (prog && prog->has_mvp)
    {
        gl_memcpy(&xf->mvp, &prog->mvp, sizeof(xf->mvp));
    }
    else if (prog && (prog->has_proj || prog->has_view || prog->has_model))
    {
        GlMat4 pv;
        gl_mat_mul(&pv, &prog->proj, &prog->view);
        gl_mat_mul(&xf->mvp, &pv, &prog->model);
    }
    else
    {
        xf->has_mvp = 0;
    }
}

static void gl_xform_to_clip(const GlXform* xf, const GlVert* in, GlVert* out)
{
    *out = *in;
    float clip[4];
    float iw = (in->w != 0.0f) ? in->w : 1.0f;
    if (xf->has_mvp)
    {
        gl_mat_mul_vec4(&xf->mvp, in->x, in->y, in->z, iw, clip);
    }
    else
    {
        clip[0] = in->x;
        clip[1] = in->y;
        clip[2] = in->z;
        clip[3] = iw;
    }
    out->x = clip[0];
    out->y = clip[1];
    out->z = clip[2];
    out->w = clip[3];
}

static void gl_project_clip(const GlContext* ctx, const GlVert* clip, GlVert* out)
{
    *out = *clip;
    float inv_w = (gl_fabsf(clip->w) > 1e-6f) ? (1.0f / clip->w) : 1.0f;
    float ndc_x = clip->x * inv_w;
    float ndc_y = clip->y * inv_w;
    float ndc_z = clip->z * inv_w;
    out->x = (float)ctx->vp_x + (ndc_x * 0.5f + 0.5f) * (float)ctx->vp_w;
    out->y = (float)ctx->vp_y + (ndc_y * 0.5f + 0.5f) * (float)ctx->vp_h;
    out->z = ctx->depth_near + (ndc_z * 0.5f + 0.5f) * (ctx->depth_far - ctx->depth_near);
    out->w = clip->w;
}

static void gl_lerp_vert(const GlVert* a, const GlVert* b, float t, GlVert* out)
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

static float gl_edge(float ax, float ay, float bx, float by, float cx, float cy)
{
    return (cx - ax) * (by - ay) - (cy - ay) * (bx - ax);
}

static void gl_raster_tri(GlContext* ctx, const GlVert* v0, const GlVert* v1, const GlVert* v2)
{
    if (!ctx || !ctx->color_buf)
        return;
    if (!gl_isfinite(v0->x) || !gl_isfinite(v0->y) || !gl_isfinite(v1->x) || !gl_isfinite(v1->y) ||
        !gl_isfinite(v2->x) || !gl_isfinite(v2->y))
        return;
    float area = gl_edge(v0->x, v0->y, v1->x, v1->y, v2->x, v2->y);
    if (!gl_isfinite(area) || gl_fabsf(area) < 1e-5f)
        return;
    /* Area > 0 is CW in GL screen space (Y up), area < 0 is CCW. */
    int is_front = (ctx->front_face == GL_CCW) ? (area < 0.0f) : (area > 0.0f);
    if (ctx->cull_face)
    {
        if (ctx->cull_mode == GL_FRONT_AND_BACK)
            return;
        if (ctx->cull_mode == GL_FRONT && is_front)
            return;
        if (ctx->cull_mode == GL_BACK && !is_front)
            return;
    }
    float fminx = v0->x;
    if (v1->x < fminx)
        fminx = v1->x;
    if (v2->x < fminx)
        fminx = v2->x;
    float fmaxx = v0->x;
    if (v1->x > fmaxx)
        fmaxx = v1->x;
    if (v2->x > fmaxx)
        fmaxx = v2->x;
    float fminy = v0->y;
    if (v1->y < fminy)
        fminy = v1->y;
    if (v2->y < fminy)
        fminy = v2->y;
    float fmaxy = v0->y;
    if (v1->y > fmaxy)
        fmaxy = v1->y;
    if (v2->y > fmaxy)
        fmaxy = v2->y;
    const float fw = (float)ctx->buf_w;
    const float fh = (float)ctx->buf_h;
    if (fmaxx < 0.0f || fmaxy < 0.0f || fminx >= fw || fminy >= fh)
        return;
    if (fminx < 0.0f)
        fminx = 0.0f;
    if (fminy < 0.0f)
        fminy = 0.0f;
    if (fmaxx > fw)
        fmaxx = fw;
    if (fmaxy > fh)
        fmaxy = fh;
    int minx = (int)gl_floorf(fminx);
    int maxx = (int)gl_floorf(fmaxx) + 1;
    int miny = (int)gl_floorf(fminy);
    int maxy = (int)gl_floorf(fmaxy) + 1;
    if (minx < 0)
        minx = 0;
    if (miny < 0)
        miny = 0;
    if (maxx >= ctx->buf_w)
        maxx = ctx->buf_w - 1;
    if (maxy >= ctx->buf_h)
        maxy = ctx->buf_h - 1;
    if (ctx->scissor_test)
    {
        if (ctx->sc_x > minx)
            minx = ctx->sc_x;
        if (ctx->sc_y > miny)
            miny = ctx->sc_y;
        if (ctx->sc_x + ctx->sc_w - 1 < maxx)
            maxx = ctx->sc_x + ctx->sc_w - 1;
        if (ctx->sc_y + ctx->sc_h - 1 < maxy)
            maxy = ctx->sc_y + ctx->sc_h - 1;
    }
    if (minx > maxx || miny > maxy)
        return;
    float inv_area = 1.0f / area;
    float iw0 = (gl_fabsf(v0->w) > 1e-6f) ? (1.0f / v0->w) : 1.0f;
    float iw1 = (gl_fabsf(v1->w) > 1e-6f) ? (1.0f / v1->w) : 1.0f;
    float iw2 = (gl_fabsf(v2->w) > 1e-6f) ? (1.0f / v2->w) : 1.0f;
    const GlProgram* prog = gl_active_program(ctx);
    int tex_unit = prog ? prog->tex0_unit : ctx->active_tex_unit;
    if (tex_unit < 0 || tex_unit >= GL_MAX_TEX_UNITS)
        tex_unit = 0;
    /* In OpenGL 3.3 Core (current_program != 0), GL_TEXTURE_2D is never enabled via glEnable. */
    int sample_tex = ((ctx->texture_2d || prog != NULL) && ctx->bound_tex2d[tex_unit] != 0);
    for (int y = miny; y <= maxy; ++y)
    {
        float py = (float)y + 0.5f;
        for (int x = minx; x <= maxx; ++x)
        {
            float px = (float)x + 0.5f;
            float w0 = gl_edge(v1->x, v1->y, v2->x, v2->y, px, py) * inv_area;
            float w1 = gl_edge(v2->x, v2->y, v0->x, v0->y, px, py) * inv_area;
            float w2 = 1.0f - w0 - w1;
            if (w0 < 0.0f || w1 < 0.0f || w2 < 0.0f)
                continue;
            float z = w0 * v0->z + w1 * v1->z + w2 * v2->z;
            if (z < 0.0f || z > 1.0f)
                continue;
            /* Perspective-correct attribute interpolation via 1/w weights. */
            float pw0 = w0 * iw0;
            float pw1 = w1 * iw1;
            float pw2 = w2 * iw2;
            float pw_sum = pw0 + pw1 + pw2;
            float inv_pw = (gl_fabsf(pw_sum) > 1e-12f) ? (1.0f / pw_sum) : 1.0f;
            float r = (pw0 * v0->r + pw1 * v1->r + pw2 * v2->r) * inv_pw;
            float g = (pw0 * v0->g + pw1 * v1->g + pw2 * v2->g) * inv_pw;
            float b = (pw0 * v0->b + pw1 * v1->b + pw2 * v2->b) * inv_pw;
            float a = (pw0 * v0->a + pw1 * v1->a + pw2 * v2->a) * inv_pw;
            if (sample_tex)
            {
                float u = (pw0 * v0->u + pw1 * v1->u + pw2 * v2->u) * inv_pw;
                float tv = (pw0 * v0->v + pw1 * v1->v + pw2 * v2->v) * inv_pw;
                gl_sample_tex2d(ctx, tex_unit, u, tv, &r, &g, &b, &a);
            }
            gl_write_pixel_face(ctx, x, y, z, r, g, b, a, is_front);
        }
    }
}

/* The pixel that holds window coordinate `v`: pixel p covers [p, p + 1). The
 * coordinate is snapped to 1/256 pixel first, so that a position a program put
 * on a pixel border does not fall below it by the rounding of the transform. */
static int gl_pixel_of(float v)
{
    return (int)gl_floorf(v + 1.0f / 512.0f);
}

static void gl_raster_line(GlContext* ctx, const GlVert* a, const GlVert* b)
{
    if (!gl_isfinite(a->x) || !gl_isfinite(a->y) || !gl_isfinite(b->x) || !gl_isfinite(b->y))
        return;
    if (a->x < -16384.0f || a->x > 16384.0f || a->y < -16384.0f || a->y > 16384.0f || b->x < -16384.0f ||
        b->x > 16384.0f || b->y < -16384.0f || b->y > 16384.0f)
        return;
    int x0 = gl_pixel_of(a->x);
    int y0 = gl_pixel_of(a->y);
    int x1 = gl_pixel_of(b->x);
    int y1 = gl_pixel_of(b->y);
    int dx = x1 - x0;
    int dy = y1 - y0;
    int steps = (dx < 0 ? -dx : dx);
    int ady = (dy < 0 ? -dy : dy);
    if (ady > steps)
        steps = ady;
    if (steps <= 0)
    {
        gl_write_pixel(ctx, x0, y0, a->z, a->r, a->g, a->b, a->a);
        return;
    }
    if (steps > 4096)
        steps = 4096;
    float inv = 1.0f / (float)steps;
    for (int i = 0; i <= steps; ++i)
    {
        float t = (float)i * inv;
        int x = gl_pixel_of(a->x + (b->x - a->x) * t);
        int y = gl_pixel_of(a->y + (b->y - a->y) * t);
        gl_write_pixel(ctx, x, y, a->z + (b->z - a->z) * t, a->r + (b->r - a->r) * t, a->g + (b->g - a->g) * t,
                       a->b + (b->b - a->b) * t, a->a + (b->a - a->a) * t);
    }
}

/* Clip a clip-space line segment against the near plane w >= kNearW and rasterize. */
static void gl_clip_and_raster_line(GlContext* ctx, const GlVert* c0, const GlVert* c1)
{
    const float kNearW = 0.001f;
    int in0 = (c0->w >= kNearW);
    int in1 = (c1->w >= kNearW);
    if (!in0 && !in1)
        return;
    GlVert a = *c0;
    GlVert b = *c1;
    if (!in0)
    {
        float t = (kNearW - c0->w) / (c1->w - c0->w);
        gl_lerp_vert(c0, c1, t, &a);
    }
    else if (!in1)
    {
        float t = (kNearW - c0->w) / (c1->w - c0->w);
        gl_lerp_vert(c0, c1, t, &b);
    }
    GlVert s0, s1;
    gl_project_clip(ctx, &a, &s0);
    gl_project_clip(ctx, &b, &s1);
    gl_raster_line(ctx, &s0, &s1);
}

/* Clip a clip-space triangle against w >= kNearW (producing 0, 1, or 2 triangles) and rasterize. */
static void gl_clip_and_raster_tri(GlContext* ctx, const GlVert* c0, const GlVert* c1, const GlVert* c2)
{
    const float kNearW = 0.001f;
    const GlVert* in_v[3] = {c0, c1, c2};
    GlVert out_v[4];
    int out_n = 0;
    for (int i = 0; i < 3; ++i)
    {
        const GlVert* a = in_v[i];
        const GlVert* b = in_v[(i + 1) % 3];
        int ina = (a->w >= kNearW);
        int inb = (b->w >= kNearW);
        if (ina)
            out_v[out_n++] = *a;
        if (ina != inb)
        {
            float t = (kNearW - a->w) / (b->w - a->w);
            gl_lerp_vert(a, b, t, &out_v[out_n++]);
        }
    }
    if (out_n < 3)
        return;
    GlVert p0, p1, p2;
    gl_project_clip(ctx, &out_v[0], &p0);
    gl_project_clip(ctx, &out_v[1], &p1);
    gl_project_clip(ctx, &out_v[2], &p2);
    gl_raster_tri(ctx, &p0, &p1, &p2);
    if (out_n == 4)
    {
        GlVert p3;
        gl_project_clip(ctx, &out_v[3], &p3);
        gl_raster_tri(ctx, &p0, &p2, &p3);
    }
}

static void gl_draw_prim_list(GlContext* ctx, GLenum mode, const GlVert* verts, int count, int use_matrices)
{
    if (!ctx || !ctx->color_buf || count <= 0)
        return;
    GlXform xf;
    gl_xform_prepare(ctx, use_matrices, &xf);
    if (mode == GL_POINTS)
    {
        for (int i = 0; i < count; ++i)
        {
            GlVert c, v;
            gl_xform_to_clip(&xf, &verts[i], &c);
            if (c.w < 0.001f)
                continue;
            gl_project_clip(ctx, &c, &v);
            if (gl_isfinite(v.x) && gl_isfinite(v.y) && v.x >= -16384.0f && v.x <= 16384.0f && v.y >= -16384.0f &&
                v.y <= 16384.0f)
                gl_write_pixel(ctx, gl_pixel_of(v.x), gl_pixel_of(v.y), v.z, v.r, v.g, v.b, v.a);
        }
    }
    else if (mode == GL_LINES)
    {
        for (int i = 0; i + 1 < count; i += 2)
        {
            GlVert c0, c1;
            gl_xform_to_clip(&xf, &verts[i], &c0);
            gl_xform_to_clip(&xf, &verts[i + 1], &c1);
            gl_clip_and_raster_line(ctx, &c0, &c1);
        }
    }
    else if (mode == GL_LINE_STRIP || mode == GL_LINE_LOOP)
    {
        for (int i = 0; i + 1 < count; ++i)
        {
            GlVert c0, c1;
            gl_xform_to_clip(&xf, &verts[i], &c0);
            gl_xform_to_clip(&xf, &verts[i + 1], &c1);
            gl_clip_and_raster_line(ctx, &c0, &c1);
        }
        if (mode == GL_LINE_LOOP && count >= 2)
        {
            GlVert c0, c1;
            gl_xform_to_clip(&xf, &verts[count - 1], &c0);
            gl_xform_to_clip(&xf, &verts[0], &c1);
            gl_clip_and_raster_line(ctx, &c0, &c1);
        }
    }
    else if (mode == GL_TRIANGLES)
    {
        for (int i = 0; i + 2 < count; i += 3)
        {
            GlVert c0, c1, c2;
            gl_xform_to_clip(&xf, &verts[i], &c0);
            gl_xform_to_clip(&xf, &verts[i + 1], &c1);
            gl_xform_to_clip(&xf, &verts[i + 2], &c2);
            gl_clip_and_raster_tri(ctx, &c0, &c1, &c2);
        }
    }
    else if (mode == GL_TRIANGLE_STRIP)
    {
        for (int i = 0; i + 2 < count; ++i)
        {
            GlVert c0, c1, c2;
            if ((i & 1) == 0)
            {
                gl_xform_to_clip(&xf, &verts[i], &c0);
                gl_xform_to_clip(&xf, &verts[i + 1], &c1);
                gl_xform_to_clip(&xf, &verts[i + 2], &c2);
            }
            else
            {
                gl_xform_to_clip(&xf, &verts[i + 1], &c0);
                gl_xform_to_clip(&xf, &verts[i], &c1);
                gl_xform_to_clip(&xf, &verts[i + 2], &c2);
            }
            gl_clip_and_raster_tri(ctx, &c0, &c1, &c2);
        }
    }
    else if (mode == GL_TRIANGLE_FAN || mode == GL_POLYGON)
    {
        if (count >= 3)
        {
            GlVert c0;
            gl_xform_to_clip(&xf, &verts[0], &c0);
            for (int i = 1; i + 1 < count; ++i)
            {
                GlVert c1, c2;
                gl_xform_to_clip(&xf, &verts[i], &c1);
                gl_xform_to_clip(&xf, &verts[i + 1], &c2);
                gl_clip_and_raster_tri(ctx, &c0, &c1, &c2);
            }
        }
    }
    else if (mode == GL_QUADS)
    {
        for (int i = 0; i + 3 < count; i += 4)
        {
            GlVert c0, c1, c2, c3;
            gl_xform_to_clip(&xf, &verts[i], &c0);
            gl_xform_to_clip(&xf, &verts[i + 1], &c1);
            gl_xform_to_clip(&xf, &verts[i + 2], &c2);
            gl_xform_to_clip(&xf, &verts[i + 3], &c3);
            gl_clip_and_raster_tri(ctx, &c0, &c1, &c2);
            gl_clip_and_raster_tri(ctx, &c0, &c2, &c3);
        }
    }
    else if (mode == GL_QUAD_STRIP)
    {
        for (int i = 0; i + 3 < count; i += 2)
        {
            GlVert c0, c1, c2, c3;
            gl_xform_to_clip(&xf, &verts[i], &c0);
            gl_xform_to_clip(&xf, &verts[i + 1], &c1);
            gl_xform_to_clip(&xf, &verts[i + 3], &c2);
            gl_xform_to_clip(&xf, &verts[i + 2], &c3);
            gl_clip_and_raster_tri(ctx, &c0, &c1, &c2);
            gl_clip_and_raster_tri(ctx, &c0, &c2, &c3);
        }
    }
}

static GlVao* gl_active_vao(GlContext* ctx)
{
    if (ctx->bound_vao > 0 && ctx->bound_vao <= GL_MAX_VAOS && g_vaos[ctx->bound_vao - 1].in_use)
        return &g_vaos[ctx->bound_vao - 1];
    return &ctx->default_vao;
}

static int gl_read_attrib_f(const GlAttribState* a, int idx, float out[4], float d0, float d1, float d2, float d3)
{
    out[0] = d0;
    out[1] = d1;
    out[2] = d2;
    out[3] = d3;
    if (!a || !a->enabled || a->size <= 0 || a->size > 4)
        return 0;
    int elem_sz = 4;
    if (a->type == GL_UNSIGNED_BYTE || a->type == GL_BYTE)
        elem_sz = 1;
    else if (a->type == GL_UNSIGNED_SHORT || a->type == GL_SHORT)
        elem_sz = 2;
    else if (a->type == GL_DOUBLE)
        elem_sz = 8;
    int stride = (a->stride > 0) ? a->stride : (a->size * elem_sz);
    const BYTE* base = NULL;
    SIZE_T limit = 0;
    if (a->buffer != 0)
    {
        if (a->buffer > GL_MAX_BUFFERS || !g_buffers[a->buffer - 1].in_use || !g_buffers[a->buffer - 1].data)
            return 0;
        base = g_buffers[a->buffer - 1].data;
        limit = g_buffers[a->buffer - 1].size;
        SIZE_T off = (SIZE_T)a->offset_or_ptr + (SIZE_T)idx * (SIZE_T)stride;
        if (off + (SIZE_T)(a->size * elem_sz) > limit)
            return 0;
        base += off;
    }
    else
    {
        if (a->offset_or_ptr == 0)
            return 0;
        base = (const BYTE*)a->offset_or_ptr + (SIZE_T)idx * (SIZE_T)stride;
    }
    for (int c = 0; c < a->size; ++c)
    {
        const BYTE* p = base + c * elem_sz;
        if (a->type == GL_FLOAT)
        {
            float v;
            gl_memcpy(&v, p, 4);
            out[c] = v;
        }
        else if (a->type == GL_UNSIGNED_BYTE)
        {
            out[c] = a->normalized ? ((float)p[0] * (1.0f / 255.0f)) : (float)p[0];
        }
        else if (a->type == GL_BYTE)
        {
            signed char v = (signed char)p[0];
            out[c] = a->normalized ? ((float)v * (1.0f / 127.0f)) : (float)v;
        }
        else if (a->type == GL_UNSIGNED_SHORT)
        {
            unsigned short v;
            gl_memcpy(&v, p, 2);
            out[c] = a->normalized ? ((float)v * (1.0f / 65535.0f)) : (float)v;
        }
        else if (a->type == GL_SHORT)
        {
            short v;
            gl_memcpy(&v, p, 2);
            out[c] = a->normalized ? ((float)v * (1.0f / 32767.0f)) : (float)v;
        }
        else if (a->type == GL_UNSIGNED_INT)
        {
            unsigned int v;
            gl_memcpy(&v, p, 4);
            out[c] = (float)v;
        }
        else if (a->type == GL_INT)
        {
            int v;
            gl_memcpy(&v, p, 4);
            out[c] = (float)v;
        }
        else if (a->type == GL_DOUBLE)
        {
            double v;
            gl_memcpy(&v, p, 8);
            out[c] = (float)v;
        }
    }
    return 1;
}

/* --- WGL core functions --- */

/* Leave a share group; the last context frees the display lists in it. */
static void gl_share_drop(GlShare* sh)
{
    if (!sh)
        return;
    DuetGlLock();
    const int left = --sh->contexts;
    DuetGlUnlock();
    if (left > 0)
        return;
    DuetGlTableFree(&sh->lists);
    gl_vfree(sh);
}

/* Free what a context holds, and its place in the table. Nobody finds it any
 * more, or nobody has found it yet. */
static void gl_free_context(GlContext* ctx)
{
    gl_share_drop(ctx->share);
    gl_vfree(ctx->color_buf);
    gl_vfree(ctx->depth_buf);
    gl_vfree(ctx->stencil_buf);
    gl_vfree(ctx->imm_verts);
    DuetGlListDiscard(&ctx->lists);
    ctx->share = NULL;
    ctx->color_buf = NULL;
    ctx->depth_buf = NULL;
    ctx->stencil_buf = NULL;
    ctx->imm_verts = NULL;
    DuetGlCtxAbandon(&ctx->owner);
}

__declspec(dllexport) HGLRC wglCreateContext(HDC hdc)
{
    GlContext* ctx = NULL;
    for (int i = 0; i < GL_MAX_CONTEXTS && !ctx; ++i)
    {
        if (DuetGlCtxReserve(&g_ctxs[i].owner))
            ctx = &g_ctxs[i];
    }
    if (!ctx)
        return NULL;
    gl_memzero(&ctx->owner + 1, sizeof(*ctx) - sizeof(ctx->owner));
    ctx->imm_verts = (GlVert*)gl_valloc(sizeof(GlVert) * GL_MAX_IMM_VERTS);
    ctx->share = (GlShare*)gl_valloc(sizeof(GlShare));
    if (ctx->share)
    {
        gl_memzero(ctx->share, sizeof(GlShare));
        ctx->share->contexts = 1;
    }
    if (!ctx->imm_verts || !ctx->share)
    {
        gl_free_context(ctx);
        return NULL;
    }
    ctx->hdc = hdc;
    ctx->hwnd = gl_hwnd_from_hdc(hdc);
    int w = 640, h = 480;
    (void)gl_get_client_size(ctx->hwnd, &w, &h);
    (void)gl_ensure_buffers(ctx, w, h);
    ctx->clear_depth = 1.0;
    ctx->vp_w = ctx->buf_w > 0 ? ctx->buf_w : w;
    ctx->vp_h = ctx->buf_h > 0 ? ctx->buf_h : h;
    ctx->sc_w = ctx->vp_w;
    ctx->sc_h = ctx->vp_h;
    ctx->depth_mask = 1;
    ctx->depth_func = GL_LESS;
    ctx->depth_near = 0.0f;
    ctx->depth_far = 1.0f;
    ctx->stencil_func = GL_ALWAYS;
    ctx->stencil_ref = 0;
    ctx->stencil_value_mask = 0xFFu;
    ctx->stencil_write_mask = 0xFFu;
    ctx->stencil_sfail = GL_KEEP;
    ctx->stencil_dpfail = GL_KEEP;
    ctx->stencil_dppass = GL_KEEP;
    ctx->stencil_back_func = GL_ALWAYS;
    ctx->stencil_back_ref = 0;
    ctx->stencil_back_value_mask = 0xFFu;
    ctx->stencil_back_write_mask = 0xFFu;
    ctx->stencil_back_sfail = GL_KEEP;
    ctx->stencil_back_dpfail = GL_KEEP;
    ctx->stencil_back_dppass = GL_KEEP;
    ctx->blend_src_rgb = GL_ONE;
    ctx->blend_dst_rgb = GL_ZERO;
    ctx->blend_src_a = GL_ONE;
    ctx->blend_dst_a = GL_ZERO;
    ctx->blend_eq_rgb = GL_FUNC_ADD;
    ctx->blend_eq_a = GL_FUNC_ADD;
    ctx->tex_env_mode = GL_MODULATE;
    ctx->alpha_func = GL_ALWAYS;
    ctx->front_face = GL_CCW;
    ctx->cull_mode = GL_BACK;
    ctx->color_mask[0] = 1;
    ctx->color_mask[1] = 1;
    ctx->color_mask[2] = 1;
    ctx->color_mask[3] = 1;
    ctx->pack_align = 4;
    ctx->unpack_align = 4;
    ctx->matrix_mode = GL_MODELVIEW;
    gl_mat_identity(&ctx->mv_stack[0]);
    gl_mat_identity(&ctx->proj_stack[0]);
    gl_mat_identity(&ctx->tex_stack[0]);
    ctx->cur_r = 1.0f;
    ctx->cur_g = 1.0f;
    ctx->cur_b = 1.0f;
    ctx->cur_a = 1.0f;
    for (int a = 0; a < GL_MAX_ATTRIBS; ++a)
    {
        ctx->default_attrib[a][0] = 1.0f;
        ctx->default_attrib[a][1] = 1.0f;
        ctx->default_attrib[a][2] = 1.0f;
        ctx->default_attrib[a][3] = 1.0f;
    }
    if (!DuetGlCtxPublish(&ctx->owner))
    {
        gl_free_context(ctx);
        return NULL;
    }
    return gl_hglrc_of(ctx);
}

/* The current context of another thread cannot be deleted: that thread may be
 * drawing into it right now. */
__declspec(dllexport) BOOL wglDeleteContext(HGLRC hglrc)
{
    GlContext* ctx = gl_ctx_from_hglrc(hglrc);
    if (!ctx)
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    if (gl_current() == ctx)
        *DuetGlSlot() = NULL;
    else if (!DuetGlCtxTake(&ctx->owner))
        return 0;
    DuetGlCtxWithdraw(&ctx->owner);
    gl_free_context(ctx);
    return 1;
}

/* On failure the thread keeps the context it had. */
__declspec(dllexport) BOOL wglMakeCurrent(HDC hdc, HGLRC hglrc)
{
    GlContext* old = gl_current();
    GlContext* ctx = NULL;
    if (hglrc)
    {
        ctx = gl_ctx_from_hglrc(hglrc);
        if (!ctx)
        {
            DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
            return 0;
        }
        if (ctx != old && !DuetGlCtxTake(&ctx->owner))
            return 0;
    }
    *DuetGlSlot() = hglrc;
    if (old && old != ctx)
        DuetGlCtxGive(&old->owner);
    if (!ctx)
        return 1;
    DuetGlLock();
    ctx->hdc = hdc;
    ctx->hwnd = gl_hwnd_from_hdc(hdc);
    DuetGlUnlock();
    int w = 0, h = 0;
    if (gl_get_client_size(ctx->hwnd, &w, &h) && (w != ctx->buf_w || h != ctx->buf_h))
    {
        if (gl_ensure_buffers(ctx, w, h))
        {
            ctx->vp_w = w;
            ctx->vp_h = h;
            ctx->sc_w = w;
            ctx->sc_h = h;
        }
    }
    return 1;
}

__declspec(dllexport) HGLRC wglGetCurrentContext(void)
{
    const GlContext* ctx = gl_current();
    return ctx ? gl_hglrc_of(ctx) : NULL;
}

__declspec(dllexport) HDC wglGetCurrentDC(void)
{
    const GlContext* ctx = gl_current();
    return ctx ? ctx->hdc : NULL;
}

/* From here on b uses the display lists of a. As on Windows b must not have any
 * of its own yet, nor share already. */
__declspec(dllexport) BOOL wglShareLists(HGLRC a, HGLRC b)
{
    GlContext* from = gl_ctx_from_hglrc(a);
    GlContext* to = gl_ctx_from_hglrc(b);
    if (!from || !to)
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    GlShare* unused = NULL;
    int ok = 1;
    DuetGlLock();
    if (!DuetGlCtxLive(&from->owner) || !DuetGlCtxLive(&to->owner))
        ok = 0;
    else if (from->share != to->share)
    {
        ok = to->share->contexts == 1 && to->share->lists.count == 0u;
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
    gl_share_drop(unused);
    return ok;
}

// STUB: nothing is copied
__declspec(dllexport) BOOL wglCopyContext(HGLRC src, HGLRC dst, UINT mask)
{
    (void)src;
    (void)dst;
    (void)mask;
    return 1;
}

__declspec(dllexport) BOOL wglSwapBuffers(HDC hdc)
{
    GlContext* own = gl_current();
    GlContext* ctx = own;
    HANDLE hwnd = gl_hwnd_from_hdc(hdc);
    /* The window may be drawn by a context that another thread has: the lock
     * keeps that context and its frame buffer from going away. */
    DuetGlLockShared();
    if (!ctx || (hwnd && ctx->hwnd != hwnd))
    {
        for (int i = 0; i < GL_MAX_CONTEXTS; ++i)
        {
            if (DuetGlCtxLive(&g_ctxs[i].owner) && (g_ctxs[i].hdc == hdc || (hwnd && g_ctxs[i].hwnd == hwnd)))
            {
                ctx = &g_ctxs[i];
                break;
            }
        }
    }
    if (ctx && ctx->color_buf && ctx->buf_w > 0 && ctx->buf_h > 0)
    {
        HANDLE target = hwnd ? hwnd : ctx->hwnd;
        if (target)
            gl_present_client(target, ctx->buf_w, ctx->buf_h, ctx->color_buf);
    }
    DuetGlUnlockShared();
    return 1;
}

// STUB: no glyph lists are made
__declspec(dllexport) BOOL wglUseFontBitmapsA(HDC dc, DWORD first, DWORD count, DWORD list_base)
{
    (void)dc;
    (void)first;
    (void)count;
    (void)list_base;
    return 1;
}

// STUB: no glyph lists are made
__declspec(dllexport) BOOL wglUseFontBitmapsW(HDC dc, DWORD first, DWORD count, DWORD list_base)
{
    (void)dc;
    (void)first;
    (void)count;
    (void)list_base;
    return 1;
}

__declspec(dllexport) HGLRC wglCreateLayerContext(HDC dc, INT plane)
{
    (void)plane;
    return wglCreateContext(dc);
}

__declspec(dllexport) BOOL wglDescribeLayerPlane(HDC dc, INT pf, INT plane, UINT bytes, void* lpd)
{
    (void)dc;
    (void)pf;
    (void)plane;
    (void)bytes;
    (void)lpd;
    return 0;
}

__declspec(dllexport) INT wglGetLayerPaletteEntries(HDC dc, INT plane, INT start, INT entries, void* cr)
{
    (void)dc;
    (void)plane;
    (void)start;
    (void)entries;
    (void)cr;
    return 0;
}

__declspec(dllexport) INT wglSetLayerPaletteEntries(HDC dc, INT plane, INT start, INT entries, const void* cr)
{
    (void)dc;
    (void)plane;
    (void)start;
    (void)entries;
    (void)cr;
    return 0;
}

__declspec(dllexport) BOOL wglRealizeLayerPalette(HDC dc, INT plane, BOOL realize)
{
    (void)dc;
    (void)plane;
    (void)realize;
    return 1;
}

__declspec(dllexport) BOOL wglSwapLayerBuffers(HDC dc, UINT planes)
{
    (void)planes;
    return wglSwapBuffers(dc);
}

/* --- WGL ARB/EXT extension implementations (resolved via wglGetProcAddress) --- */

static HGLRC wglCreateContextAttribsARB_impl(HDC hdc, HGLRC share, const int* attribs)
{
    (void)attribs;
    if (share && !gl_ctx_from_hglrc(share))
    {
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return NULL;
    }
    HGLRC rc = wglCreateContext(hdc);
    if (rc && share && !wglShareLists(share, rc))
    {
        (void)wglDeleteContext(rc);
        return NULL;
    }
    return rc;
}

static BOOL wglChoosePixelFormatARB_impl(HDC hdc, const int* piAttribIList, const float* pfAttribFList,
                                         UINT nMaxFormats, int* piFormats, UINT* nNumFormats)
{
    (void)hdc;
    (void)piAttribIList;
    (void)pfAttribFList;
    if (nNumFormats)
        *nNumFormats = 0;
    if (nMaxFormats == 0 || !piFormats || !nNumFormats)
        return 0;
    piFormats[0] = 1;
    *nNumFormats = 1;
    return 1;
}

static int wgl_query_pf_attr(int attr)
{
    switch (attr)
    {
    case 0x2000: /* WGL_NUMBER_PIXEL_FORMATS_ARB */
        return 2;
    case 0x2001: /* WGL_DRAW_TO_WINDOW_ARB */
    case 0x2010: /* WGL_SUPPORT_OPENGL_ARB */
    case 0x2011: /* WGL_DOUBLE_BUFFER_ARB */
    case 0x20A9: /* WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB */
        return 1;
    case 0x2003:       /* WGL_ACCELERATION_ARB */
        return 0x2027; /* WGL_FULL_ACCELERATION_ARB */
    case 0x2013:       /* WGL_PIXEL_TYPE_ARB */
        return 0x202B; /* WGL_TYPE_RGBA_ARB */
    case 0x2014:       /* WGL_COLOR_BITS_ARB */
        return 32;
    case 0x2015: /* WGL_RED_BITS_ARB */
    case 0x2017: /* WGL_GREEN_BITS_ARB */
    case 0x2019: /* WGL_BLUE_BITS_ARB */
    case 0x201B: /* WGL_ALPHA_BITS_ARB */
    case 0x2023: /* WGL_STENCIL_BITS_ARB */
        return 8;
    case 0x2016: /* WGL_RED_SHIFT_ARB */
        return 16;
    case 0x2018: /* WGL_GREEN_SHIFT_ARB */
        return 8;
    case 0x201A: /* WGL_BLUE_SHIFT_ARB */
        return 0;
    case 0x201C: /* WGL_ALPHA_SHIFT_ARB */
        return 24;
    case 0x2022: /* WGL_DEPTH_BITS_ARB */
        return 24;
    case 0x2007:       /* WGL_SWAP_METHOD_ARB */
        return 0x2028; /* WGL_SWAP_EXCHANGE_ARB */
    default:
        return 0;
    }
}

static BOOL wglGetPixelFormatAttribivARB_impl(HDC hdc, int iPixelFormat, int iLayerPlane, UINT nAttributes,
                                              const int* piAttributes, int* piValues)
{
    (void)hdc;
    (void)iPixelFormat;
    (void)iLayerPlane;
    if (!piAttributes || !piValues)
        return 0;
    for (UINT i = 0; i < nAttributes; ++i)
        piValues[i] = wgl_query_pf_attr(piAttributes[i]);
    return 1;
}

static BOOL wglGetPixelFormatAttribfvARB_impl(HDC hdc, int iPixelFormat, int iLayerPlane, UINT nAttributes,
                                              const int* piAttributes, float* pfValues)
{
    (void)hdc;
    (void)iPixelFormat;
    (void)iLayerPlane;
    if (!piAttributes || !pfValues)
        return 0;
    for (UINT i = 0; i < nAttributes; ++i)
        pfValues[i] = (float)wgl_query_pf_attr(piAttributes[i]);
    return 1;
}

static const char* wglGetExtensionsStringARB_impl(HDC hdc)
{
    (void)hdc;
    return kWglExtensionsStr;
}

static const char* wglGetExtensionsStringEXT_impl(void)
{
    return kWglExtensionsStr;
}

static BOOL wglSwapIntervalEXT_impl(int interval)
{
    g_swap_interval = interval;
    return 1;
}

static int wglGetSwapIntervalEXT_impl(void)
{
    return g_swap_interval;
}

/* --- Core OpenGL 1.1..3.3 state, clearing, viewport, matrices --- */

__declspec(dllexport) void glClearColor(GLclampf r, GLclampf g, GLclampf b, GLclampf a)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_COLOR, DuetGlWordOf(r), DuetGlWordOf(g), DuetGlWordOf(b), DuetGlWordOf(a));
    if (!gl_current())
        return;
    gl_current()->clear_r = r;
    gl_current()->clear_g = g;
    gl_current()->clear_b = b;
    gl_current()->clear_a = a;
}

__declspec(dllexport) void glClearDepth(GLclampd d)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_DEPTH, DuetGlWordOf((float)d));
    if (gl_current())
        gl_current()->clear_depth = d;
}

__declspec(dllexport) void glClearStencil(GLint s)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR_STENCIL, (uint32_t)s);
    if (gl_current())
        gl_current()->clear_stencil = s;
}

__declspec(dllexport) void glClear(GLbitfield mask)
{
    DUET_GL_RECORD(DUET_GL_OP_CLEAR, mask);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    if (!ctx->color_buf)
        (void)gl_ensure_buffers(ctx, ctx->vp_w > 0 ? ctx->vp_w : 640, ctx->vp_h > 0 ? ctx->vp_h : 480);
    if (!ctx->color_buf)
        return;
    int x0 = 0, y0 = 0, x1 = ctx->buf_w, y1 = ctx->buf_h;
    if (ctx->scissor_test)
    {
        x0 = ctx->sc_x;
        y0 = ctx->sc_y;
        x1 = ctx->sc_x + ctx->sc_w;
        y1 = ctx->sc_y + ctx->sc_h;
        if (x0 < 0)
            x0 = 0;
        if (y0 < 0)
            y0 = 0;
        if (x1 > ctx->buf_w)
            x1 = ctx->buf_w;
        if (y1 > ctx->buf_h)
            y1 = ctx->buf_h;
    }
    if ((mask & GL_COLOR_BUFFER_BIT) != 0u)
    {
        DWORD packed = gl_pack_bgra(ctx->clear_r, ctx->clear_g, ctx->clear_b, ctx->clear_a);
        for (int yg = y0; yg < y1; ++yg)
        {
            int py = ctx->buf_h - 1 - yg;
            DWORD* row = ctx->color_buf + (SIZE_T)py * (SIZE_T)ctx->buf_w;
            for (int x = x0; x < x1; ++x)
                row[x] = packed;
        }
    }
    if ((mask & GL_DEPTH_BUFFER_BIT) != 0u && ctx->depth_buf && ctx->depth_mask)
    {
        float dz = gl_clamp01((float)ctx->clear_depth);
        for (int yg = y0; yg < y1; ++yg)
        {
            int py = ctx->buf_h - 1 - yg;
            float* row = ctx->depth_buf + (SIZE_T)py * (SIZE_T)ctx->buf_w;
            for (int x = x0; x < x1; ++x)
                row[x] = dz;
        }
    }
    if ((mask & GL_STENCIL_BUFFER_BIT) != 0u && ctx->stencil_buf)
    {
        BYTE cv = (BYTE)(ctx->clear_stencil & 0xFF);
        BYTE wm = (BYTE)(ctx->stencil_write_mask & 0xFFu);
        for (int yg = y0; yg < y1; ++yg)
        {
            int py = ctx->buf_h - 1 - yg;
            BYTE* row = ctx->stencil_buf + (SIZE_T)py * (SIZE_T)ctx->buf_w;
            for (int x = x0; x < x1; ++x)
                row[x] = (BYTE)((row[x] & (BYTE)(~wm)) | (cv & wm));
        }
    }
}

__declspec(dllexport) void glViewport(GLint x, GLint y, GLsizei w, GLsizei h)
{
    DUET_GL_RECORD(DUET_GL_OP_VIEWPORT, (uint32_t)x, (uint32_t)y, (uint32_t)w, (uint32_t)h);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    if (w < 0 || h < 0)
    {
        ctx->error_code = GL_INVALID_VALUE;
        return;
    }
    ctx->vp_x = x;
    ctx->vp_y = y;
    ctx->vp_w = w;
    ctx->vp_h = h;
    if (w > 0 && h > 0 && x == 0 && y == 0 && (w != ctx->buf_w || h != ctx->buf_h))
        (void)gl_ensure_buffers(ctx, w, h);
}

__declspec(dllexport) void glScissor(GLint x, GLint y, GLsizei w, GLsizei h)
{
    DUET_GL_RECORD(DUET_GL_OP_SCISSOR, (uint32_t)x, (uint32_t)y, (uint32_t)w, (uint32_t)h);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    if (w < 0 || h < 0)
    {
        ctx->error_code = GL_INVALID_VALUE;
        return;
    }
    ctx->sc_x = x;
    ctx->sc_y = y;
    ctx->sc_w = w;
    ctx->sc_h = h;
}

static void gl_set_cap(GLenum cap, int val)
{
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    switch (cap)
    {
    case GL_DEPTH_TEST:
        ctx->depth_test = val;
        break;
    case GL_BLEND:
        ctx->blend = val;
        break;
    case GL_CULL_FACE:
        ctx->cull_face = val;
        break;
    case GL_SCISSOR_TEST:
        ctx->scissor_test = val;
        break;
    case GL_ALPHA_TEST:
        ctx->alpha_test = val;
        break;
    case GL_TEXTURE_2D:
        ctx->texture_2d = val;
        break;
    case GL_STENCIL_TEST:
        ctx->stencil_test = val;
        break;
    case GL_MULTISAMPLE:
        ctx->multisample = val;
        break;
    case GL_FRAMEBUFFER_SRGB:
        ctx->framebuffer_srgb = val;
        break;
    default:
        break;
    }
}

__declspec(dllexport) void glEnable(GLenum cap)
{
    DUET_GL_RECORD(DUET_GL_OP_ENABLE, cap);
    gl_set_cap(cap, 1);
}

__declspec(dllexport) void glDisable(GLenum cap)
{
    DUET_GL_RECORD(DUET_GL_OP_DISABLE, cap);
    gl_set_cap(cap, 0);
}

__declspec(dllexport) GLboolean glIsEnabled(GLenum cap)
{
    GlContext* ctx = gl_current();
    if (!ctx)
        return GL_FALSE;
    switch (cap)
    {
    case GL_DEPTH_TEST:
        return (GLboolean)(ctx->depth_test != 0);
    case GL_BLEND:
        return (GLboolean)(ctx->blend != 0);
    case GL_CULL_FACE:
        return (GLboolean)(ctx->cull_face != 0);
    case GL_SCISSOR_TEST:
        return (GLboolean)(ctx->scissor_test != 0);
    case GL_ALPHA_TEST:
        return (GLboolean)(ctx->alpha_test != 0);
    case GL_TEXTURE_2D:
        return (GLboolean)(ctx->texture_2d != 0);
    case GL_STENCIL_TEST:
        return (GLboolean)(ctx->stencil_test != 0);
    case GL_MULTISAMPLE:
        return (GLboolean)(ctx->multisample != 0);
    case GL_FRAMEBUFFER_SRGB:
        return (GLboolean)(ctx->framebuffer_srgb != 0);
    default:
        return GL_FALSE;
    }
}

__declspec(dllexport) GLenum glGetError(void)
{
    if (!gl_current())
        return GL_NO_ERROR;
    GLenum e = gl_current()->error_code;
    gl_current()->error_code = GL_NO_ERROR;
    return e;
}

__declspec(dllexport) const GLubyte* glGetString(GLenum name)
{
    switch (name)
    {
    case GL_VENDOR:
        return (const GLubyte*)"DuetOS";
    case GL_RENDERER:
        return (const GLubyte*)"DuetOS Software OpenGL";
    case GL_VERSION:
        return (const GLubyte*)"3.3.0 DuetOS Software GL";
    case GL_SHADING_LANGUAGE_VERSION:
        return (const GLubyte*)"3.30 DuetOS";
    case GL_EXTENSIONS:
        return (const GLubyte*)kGlExtensionsStr;
    default:
        return NULL;
    }
}

__declspec(dllexport) const GLubyte* glGetStringi(GLenum name, GLuint index)
{
    if (name == GL_EXTENSIONS && (int)index < GL_NUM_EXT_LIST)
        return (const GLubyte*)kGlExtensions[index];
    return NULL;
}

__declspec(dllexport) void glGetIntegerv(GLenum pname, GLint* params)
{
    if (!params)
        return;
    GlContext* ctx = gl_current();
    if (DuetGlGetListValue(ctx, pname, params))
        return;
    switch (pname)
    {
    case GL_MAJOR_VERSION:
        params[0] = 3;
        break;
    case GL_MINOR_VERSION:
        params[0] = 3;
        break;
    case GL_NUM_EXTENSIONS:
        params[0] = GL_NUM_EXT_LIST;
        break;
    case GL_CONTEXT_FLAGS:
        params[0] = 0;
        break;
    case GL_CONTEXT_PROFILE_MASK:
        params[0] = 2; /* GL_CONTEXT_COMPATIBILITY_PROFILE_BIT */
        break;
    case GL_MAX_TEXTURE_SIZE:
    case GL_MAX_RENDERBUFFER_SIZE:
    case 0x851Cu: /* GL_MAX_CUBE_MAP_TEXTURE_SIZE */
        params[0] = 2048;
        break;
    case 0x8073u: /* GL_MAX_3D_TEXTURE_SIZE */
    case 0x88FFu: /* GL_MAX_ARRAY_TEXTURE_LAYERS */
    case 0x8A34u: /* GL_UNIFORM_BUFFER_OFFSET_ALIGNMENT */
    case 0x8DFBu: /* GL_MAX_VERTEX_UNIFORM_VECTORS */
    case 0x8DFDu: /* GL_MAX_FRAGMENT_UNIFORM_VECTORS */
        params[0] = 256;
        break;
    case 0x8A2Bu: /* GL_MAX_VERTEX_UNIFORM_BLOCKS */
    case 0x8A2Du: /* GL_MAX_FRAGMENT_UNIFORM_BLOCKS */
        params[0] = 12;
        break;
    case 0x8A2Eu: /* GL_MAX_COMBINED_UNIFORM_BLOCKS */
        params[0] = 24;
        break;
    case 0x8B4Bu: /* GL_MAX_VARYING_COMPONENTS */
    case 0x8C8Au: /* GL_MAX_TRANSFORM_FEEDBACK_INTERLEAVED_COMPONENTS */
        params[0] = 64;
        break;
    case 0x8DFCu: /* GL_MAX_VARYING_VECTORS */
    case 0x8B4Cu: /* GL_MAX_VERTEX_TEXTURE_IMAGE_UNITS */
        params[0] = 16;
        break;
    case 0x8C8Bu: /* GL_MAX_TRANSFORM_FEEDBACK_SEPARATE_ATTRIBS */
    case 0x8C80u: /* GL_MAX_TRANSFORM_FEEDBACK_SEPARATE_COMPONENTS */
        params[0] = 4;
        break;
    case GL_MAX_VIEWPORT_DIMS:
        params[0] = 2048;
        params[1] = 2048;
        break;
    case GL_MAX_VERTEX_ATTRIBS:
    case GL_MAX_TEXTURE_IMAGE_UNITS:
    case GL_MAX_UNIFORM_BUFFER_BINDINGS:
    case GL_MAX_TEXTURE_UNITS:
        params[0] = 16;
        break;
    case GL_MAX_COMBINED_TEXTURE_IMAGE_UNITS:
        params[0] = 32;
        break;
    case GL_MAX_VERTEX_UNIFORM_COMPONENTS:
    case GL_MAX_FRAGMENT_UNIFORM_COMPONENTS:
        params[0] = 1024;
        break;
    case GL_MAX_UNIFORM_BLOCK_SIZE:
        params[0] = 16384;
        break;
    case GL_MAX_COLOR_ATTACHMENTS:
    case GL_MAX_DRAW_BUFFERS:
    case GL_MAX_SAMPLES:
        params[0] = 4;
        break;
    case GL_MAX_ELEMENTS_VERTICES:
    case GL_MAX_ELEMENTS_INDICES:
        params[0] = 65536;
        break;
    case GL_VIEWPORT:
        params[0] = ctx ? ctx->vp_x : 0;
        params[1] = ctx ? ctx->vp_y : 0;
        params[2] = ctx ? ctx->vp_w : 640;
        params[3] = ctx ? ctx->vp_h : 480;
        break;
    case GL_SCISSOR_BOX:
        params[0] = ctx ? ctx->sc_x : 0;
        params[1] = ctx ? ctx->sc_y : 0;
        params[2] = ctx ? ctx->sc_w : 640;
        params[3] = ctx ? ctx->sc_h : 480;
        break;
    case GL_PACK_ALIGNMENT:
        params[0] = ctx ? ctx->pack_align : 4;
        break;
    case GL_UNPACK_ALIGNMENT:
        params[0] = ctx ? ctx->unpack_align : 4;
        break;
    case GL_ACTIVE_TEXTURE:
        params[0] = (GLint)(GL_TEXTURE0 + (ctx ? (GLuint)ctx->active_tex_unit : 0u));
        break;
    case GL_TEXTURE_BINDING_2D:
        params[0] = ctx ? (GLint)ctx->bound_tex2d[ctx->active_tex_unit] : 0;
        break;
    case GL_ARRAY_BUFFER_BINDING:
        params[0] = ctx ? (GLint)ctx->bound_array_buf : 0;
        break;
    case GL_ELEMENT_ARRAY_BUFFER_BINDING:
        params[0] = ctx ? (GLint)ctx->bound_elem_buf : 0;
        break;
    case GL_CURRENT_PROGRAM:
        params[0] = ctx ? (GLint)ctx->current_program : 0;
        break;
    case GL_FRAMEBUFFER_BINDING:
        params[0] = ctx ? (GLint)ctx->bound_fbo : 0;
        break;
    case GL_VERTEX_ARRAY_BINDING:
        params[0] = ctx ? (GLint)ctx->bound_vao : 0;
        break;
    case GL_DEPTH_FUNC:
        params[0] = ctx ? (GLint)ctx->depth_func : (GLint)GL_LESS;
        break;
    case GL_STENCIL_CLEAR_VALUE:
        params[0] = ctx ? (GLint)ctx->clear_stencil : 0;
        break;
    case GL_STENCIL_FUNC:
        params[0] = ctx ? (GLint)ctx->stencil_func : (GLint)GL_ALWAYS;
        break;
    case GL_STENCIL_VALUE_MASK:
        params[0] = ctx ? (GLint)ctx->stencil_value_mask : 0xFF;
        break;
    case GL_STENCIL_FAIL:
        params[0] = ctx ? (GLint)ctx->stencil_sfail : (GLint)GL_KEEP;
        break;
    case GL_STENCIL_PASS_DEPTH_FAIL:
        params[0] = ctx ? (GLint)ctx->stencil_dpfail : (GLint)GL_KEEP;
        break;
    case GL_STENCIL_PASS_DEPTH_PASS:
        params[0] = ctx ? (GLint)ctx->stencil_dppass : (GLint)GL_KEEP;
        break;
    case GL_STENCIL_REF:
        params[0] = ctx ? ctx->stencil_ref : 0;
        break;
    case GL_STENCIL_WRITEMASK:
        params[0] = ctx ? (GLint)ctx->stencil_write_mask : 0xFF;
        break;
    default:
        params[0] = 0;
        break;
    }
}

/* How many values glGet* returns for `pname`. */
static int gl_get_count(GLenum pname)
{
    switch (pname)
    {
    case GL_MODELVIEW_MATRIX:
    case GL_PROJECTION_MATRIX:
    case GL_TEXTURE_MATRIX:
        return 16;
    case GL_VIEWPORT:
    case GL_SCISSOR_BOX:
    case GL_COLOR_CLEAR_VALUE:
    case GL_CURRENT_COLOR:
        return 4;
    case GL_MAX_VIEWPORT_DIMS:
        return 2;
    default:
        return 1;
    }
}

__declspec(dllexport) void glGetFloatv(GLenum pname, GLfloat* params)
{
    if (!params)
        return;
    GlContext* ctx = gl_current();
    const float* from = NULL;
    float color[4];
    if (ctx && pname == GL_COLOR_CLEAR_VALUE)
    {
        color[0] = ctx->clear_r;
        color[1] = ctx->clear_g;
        color[2] = ctx->clear_b;
        color[3] = ctx->clear_a;
        from = color;
    }
    else if (ctx && pname == GL_CURRENT_COLOR)
    {
        color[0] = ctx->cur_r;
        color[1] = ctx->cur_g;
        color[2] = ctx->cur_b;
        color[3] = ctx->cur_a;
        from = color;
    }
    else if (ctx && pname == GL_MODELVIEW_MATRIX)
        from = ctx->mv_stack[ctx->mv_top].m;
    else if (ctx && pname == GL_PROJECTION_MATRIX)
        from = ctx->proj_stack[ctx->proj_top].m;
    else if (ctx && pname == GL_TEXTURE_MATRIX)
        from = ctx->tex_stack[ctx->tex_top].m;
    if (from)
    {
        for (int i = 0; i < gl_get_count(pname); ++i)
            params[i] = from[i];
        return;
    }
    if (pname == GL_DEPTH_CLEAR_VALUE && ctx)
    {
        params[0] = (GLfloat)ctx->clear_depth;
        return;
    }
    GLint iv[4] = {0, 0, 0, 0};
    glGetIntegerv(pname, iv);
    for (int i = 0; i < gl_get_count(pname) && i < 4; ++i)
        params[i] = (GLfloat)iv[i];
}

__declspec(dllexport) void glGetDoublev(GLenum pname, GLdouble* params)
{
    if (!params)
        return;
    GLfloat fv[16];
    gl_memzero(fv, sizeof(fv));
    glGetFloatv(pname, fv);
    for (int i = 0; i < gl_get_count(pname); ++i)
        params[i] = (GLdouble)fv[i];
}

__declspec(dllexport) void glGetBooleanv(GLenum pname, GLboolean* params)
{
    if (!params)
        return;
    GlContext* ctx = gl_current();
    if (pname == GL_COLOR_WRITEMASK && ctx)
    {
        params[0] = (GLboolean)(ctx->color_mask[0] != 0);
        params[1] = (GLboolean)(ctx->color_mask[1] != 0);
        params[2] = (GLboolean)(ctx->color_mask[2] != 0);
        params[3] = (GLboolean)(ctx->color_mask[3] != 0);
        return;
    }
    if (pname == GL_DEPTH_WRITEMASK && ctx)
    {
        params[0] = (GLboolean)(ctx->depth_mask != 0);
        return;
    }
    GLint iv[4] = {0, 0, 0, 0};
    glGetIntegerv(pname, iv);
    params[0] = (GLboolean)(iv[0] != 0);
}

__declspec(dllexport) void glFlush(void) {}

__declspec(dllexport) void glFinish(void) {}

__declspec(dllexport) void glFrontFace(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_FRONT_FACE, mode);
    if (gl_current() && (mode == GL_CW || mode == GL_CCW))
        gl_current()->front_face = mode;
}

__declspec(dllexport) void glCullFace(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_CULL_FACE, mode);
    if (gl_current())
        gl_current()->cull_mode = mode;
}

__declspec(dllexport) void glDepthFunc(GLenum func)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_FUNC, func);
    if (!gl_current())
        return;
    if (!gl_is_valid_cmp_func(func))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    gl_current()->depth_func = func;
}

__declspec(dllexport) void glDepthMask(GLboolean flag)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_MASK, flag);
    if (gl_current())
        gl_current()->depth_mask = flag ? 1 : 0;
}

__declspec(dllexport) void glDepthRange(GLclampd near_v, GLclampd far_v)
{
    DUET_GL_RECORD(DUET_GL_OP_DEPTH_RANGE, DuetGlWordOf((float)near_v), DuetGlWordOf((float)far_v));
    if (!gl_current())
        return;
    gl_current()->depth_near = gl_clamp01((float)near_v);
    gl_current()->depth_far = gl_clamp01((float)far_v);
}

__declspec(dllexport) void glColorMask(GLboolean r, GLboolean g, GLboolean b, GLboolean a)
{
    DUET_GL_RECORD(DUET_GL_OP_COLOR_MASK, r, g, b, a);
    if (!gl_current())
        return;
    gl_current()->color_mask[0] = r ? 1 : 0;
    gl_current()->color_mask[1] = g ? 1 : 0;
    gl_current()->color_mask[2] = b ? 1 : 0;
    gl_current()->color_mask[3] = a ? 1 : 0;
}

__declspec(dllexport) void glBlendFunc(GLenum sfactor, GLenum dfactor)
{
    DUET_GL_RECORD(DUET_GL_OP_BLEND_FUNC, sfactor, dfactor);
    if (!gl_current())
        return;
    gl_current()->blend_src_rgb = sfactor;
    gl_current()->blend_dst_rgb = dfactor;
    gl_current()->blend_src_a = sfactor;
    gl_current()->blend_dst_a = dfactor;
}

__declspec(dllexport) void glAlphaFunc(GLenum func, GLclampf ref)
{
    DUET_GL_RECORD(DUET_GL_OP_ALPHA_FUNC, func, DuetGlWordOf(ref));
    if (!gl_current())
        return;
    if (!gl_is_valid_cmp_func(func))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    gl_current()->alpha_func = func;
    gl_current()->alpha_ref = gl_clamp01(ref);
}

__declspec(dllexport) void glStencilFunc(GLenum func, GLint ref, GLuint mask)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_FUNC, func, (uint32_t)ref, mask);
    if (!gl_current())
        return;
    if (!gl_is_valid_cmp_func(func))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    gl_current()->stencil_func = func;
    gl_current()->stencil_ref = ref;
    gl_current()->stencil_value_mask = mask;
    gl_current()->stencil_back_func = func;
    gl_current()->stencil_back_ref = ref;
    gl_current()->stencil_back_value_mask = mask;
}

__declspec(dllexport) void glStencilOp(GLenum sfail, GLenum dpfail, GLenum dppass)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_OP, sfail, dpfail, dppass);
    if (!gl_current())
        return;
    if (!gl_is_valid_stencil_op(sfail) || !gl_is_valid_stencil_op(dpfail) || !gl_is_valid_stencil_op(dppass))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    gl_current()->stencil_sfail = sfail;
    gl_current()->stencil_dpfail = dpfail;
    gl_current()->stencil_dppass = dppass;
    gl_current()->stencil_back_sfail = sfail;
    gl_current()->stencil_back_dpfail = dpfail;
    gl_current()->stencil_back_dppass = dppass;
}

__declspec(dllexport) void glStencilMask(GLuint mask)
{
    DUET_GL_RECORD(DUET_GL_OP_STENCIL_MASK, mask);
    if (!gl_current())
        return;
    gl_current()->stencil_write_mask = mask;
    gl_current()->stencil_back_write_mask = mask;
}

static void glStencilFuncSeparate_impl(GLenum face, GLenum func, GLint ref, GLuint mask)
{
    if (!gl_current())
        return;
    if (!gl_is_valid_cmp_func(func) || (face != GL_FRONT && face != GL_BACK && face != GL_FRONT_AND_BACK))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    if (face == GL_FRONT || face == GL_FRONT_AND_BACK)
    {
        gl_current()->stencil_func = func;
        gl_current()->stencil_ref = ref;
        gl_current()->stencil_value_mask = mask;
    }
    if (face == GL_BACK || face == GL_FRONT_AND_BACK)
    {
        gl_current()->stencil_back_func = func;
        gl_current()->stencil_back_ref = ref;
        gl_current()->stencil_back_value_mask = mask;
    }
}

static void glStencilOpSeparate_impl(GLenum face, GLenum sfail, GLenum dpfail, GLenum dppass)
{
    if (!gl_current())
        return;
    if (!gl_is_valid_stencil_op(sfail) || !gl_is_valid_stencil_op(dpfail) || !gl_is_valid_stencil_op(dppass) ||
        (face != GL_FRONT && face != GL_BACK && face != GL_FRONT_AND_BACK))
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    if (face == GL_FRONT || face == GL_FRONT_AND_BACK)
    {
        gl_current()->stencil_sfail = sfail;
        gl_current()->stencil_dpfail = dpfail;
        gl_current()->stencil_dppass = dppass;
    }
    if (face == GL_BACK || face == GL_FRONT_AND_BACK)
    {
        gl_current()->stencil_back_sfail = sfail;
        gl_current()->stencil_back_dpfail = dpfail;
        gl_current()->stencil_back_dppass = dppass;
    }
}

static void glStencilMaskSeparate_impl(GLenum face, GLuint mask)
{
    if (!gl_current())
        return;
    if (face != GL_FRONT && face != GL_BACK && face != GL_FRONT_AND_BACK)
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    if (face == GL_FRONT || face == GL_FRONT_AND_BACK)
        gl_current()->stencil_write_mask = mask;
    if (face == GL_BACK || face == GL_FRONT_AND_BACK)
        gl_current()->stencil_back_write_mask = mask;
}

/* GAP: GL_*_ROW_LENGTH and GL_*_SKIP_* are accepted and ignored -- revisit with
 * a program that uploads part of a larger image. */
__declspec(dllexport) void glPixelStorei(GLenum pname, GLint param)
{
    if (!gl_current() || (pname != GL_PACK_ALIGNMENT && pname != GL_UNPACK_ALIGNMENT))
        return;
    if (param != 1 && param != 2 && param != 4 && param != 8)
        gl_current()->error_code = GL_INVALID_VALUE;
    else if (pname == GL_PACK_ALIGNMENT)
        gl_current()->pack_align = param;
    else
        gl_current()->unpack_align = param;
}

/* --- Matrix stack API --- */

__declspec(dllexport) void glMatrixMode(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_MATRIX_MODE, mode);
    if (gl_current() && (mode == GL_MODELVIEW || mode == GL_PROJECTION || mode == GL_TEXTURE))
        gl_current()->matrix_mode = mode;
}

__declspec(dllexport) void glLoadMatrixf(const GLfloat* m)
{
    if (!gl_current() || !m || DuetGlRecordCall(DUET_GL_OP_LOAD_MATRIXF, (const uint32_t*)m, 16u))
        return;
    gl_memcpy(gl_cur_mat(gl_current())->m, m, 16 * sizeof(float));
}

__declspec(dllexport) void glLoadIdentity(void)
{
    GlMat4 one;
    gl_mat_identity(&one);
    glLoadMatrixf(one.m);
}

/* The transforms below end here, so this one call is what a list records. */
__declspec(dllexport) void glMultMatrixf(const GLfloat* m)
{
    if (!gl_current() || !m || DuetGlRecordCall(DUET_GL_OP_MULT_MATRIXF, (const uint32_t*)m, 16u))
        return;
    GlMat4 rhs;
    gl_memcpy(rhs.m, m, 16 * sizeof(float));
    GlMat4* cur = gl_cur_mat(gl_current());
    gl_mat_mul(cur, cur, &rhs);
}

__declspec(dllexport) void glOrtho(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    if (!gl_current() || r == l || t == b || f == n)
        return;
    GlMat4 o;
    gl_memzero(&o, sizeof(o));
    o.m[0] = (float)(2.0 / (r - l));
    o.m[5] = (float)(2.0 / (t - b));
    o.m[10] = (float)(-2.0 / (f - n));
    o.m[12] = (float)(-(r + l) / (r - l));
    o.m[13] = (float)(-(t + b) / (t - b));
    o.m[14] = (float)(-(f + n) / (f - n));
    o.m[15] = 1.0f;
    glMultMatrixf(o.m);
}

__declspec(dllexport) void glFrustum(GLdouble l, GLdouble r, GLdouble b, GLdouble t, GLdouble n, GLdouble f)
{
    if (!gl_current() || r == l || t == b || f == n || n <= 0.0 || f <= 0.0)
        return;
    GlMat4 fr;
    gl_memzero(&fr, sizeof(fr));
    fr.m[0] = (float)((2.0 * n) / (r - l));
    fr.m[5] = (float)((2.0 * n) / (t - b));
    fr.m[8] = (float)((r + l) / (r - l));
    fr.m[9] = (float)((t + b) / (t - b));
    fr.m[10] = (float)(-(f + n) / (f - n));
    fr.m[11] = -1.0f;
    fr.m[14] = (float)(-(2.0 * f * n) / (f - n));
    glMultMatrixf(fr.m);
}

__declspec(dllexport) void glPushMatrix(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_PUSH_MATRIX);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    if (ctx->matrix_mode == GL_PROJECTION && ctx->proj_top + 1 < 8)
    {
        ctx->proj_stack[ctx->proj_top + 1] = ctx->proj_stack[ctx->proj_top];
        ++ctx->proj_top;
    }
    else if (ctx->matrix_mode == GL_TEXTURE && ctx->tex_top + 1 < 4)
    {
        ctx->tex_stack[ctx->tex_top + 1] = ctx->tex_stack[ctx->tex_top];
        ++ctx->tex_top;
    }
    else if (ctx->matrix_mode == GL_MODELVIEW && ctx->mv_top + 1 < 16)
    {
        ctx->mv_stack[ctx->mv_top + 1] = ctx->mv_stack[ctx->mv_top];
        ++ctx->mv_top;
    }
}

__declspec(dllexport) void glPopMatrix(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_POP_MATRIX);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    if (ctx->matrix_mode == GL_PROJECTION && ctx->proj_top > 0)
        --ctx->proj_top;
    else if (ctx->matrix_mode == GL_TEXTURE && ctx->tex_top > 0)
        --ctx->tex_top;
    else if (ctx->matrix_mode == GL_MODELVIEW && ctx->mv_top > 0)
        --ctx->mv_top;
}

__declspec(dllexport) void glTranslatef(GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl_current())
        return;
    GlMat4 t;
    gl_mat_identity(&t);
    t.m[12] = x;
    t.m[13] = y;
    t.m[14] = z;
    glMultMatrixf(t.m);
}

__declspec(dllexport) void glScalef(GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl_current())
        return;
    GlMat4 s;
    gl_mat_identity(&s);
    s.m[0] = x;
    s.m[5] = y;
    s.m[10] = z;
    glMultMatrixf(s.m);
}

__declspec(dllexport) void glRotatef(GLfloat angle, GLfloat x, GLfloat y, GLfloat z)
{
    if (!gl_current())
        return;
    float len = gl_sqrtf(x * x + y * y + z * z);
    if (len < 1e-6f)
        return;
    x /= len;
    y /= len;
    z /= len;
    float s = 0.0f, c = 1.0f;
    gl_sincos_deg(angle, &s, &c);
    float ic = 1.0f - c;
    GlMat4 r;
    gl_mat_identity(&r);
    r.m[0] = x * x * ic + c;
    r.m[1] = y * x * ic + z * s;
    r.m[2] = x * z * ic - y * s;
    r.m[4] = x * y * ic - z * s;
    r.m[5] = y * y * ic + c;
    r.m[6] = y * z * ic + x * s;
    r.m[8] = x * z * ic + y * s;
    r.m[9] = y * z * ic - x * s;
    r.m[10] = z * z * ic + c;
    glMultMatrixf(r.m);
}

/* --- Primitives longer than the vertex buffer ---
 * ctx->imm_verts holds GL_MAX_IMM_VERTS vertices; a primitive may have any number.
 * It is drawn in pieces that share the vertices a strip, fan or loop goes on
 * with, so that the pieces together are the primitive the program asked for. */

/* Vertices of one piece. Lists: a whole number of points, lines, triangles and
 * quads. The rest: even, so that every piece of a strip starts on an even
 * vertex and its triangles keep their winding. */
static int gl_piece_size(GLenum mode)
{
    if (mode == GL_POINTS || mode == GL_LINES || mode == GL_TRIANGLES || mode == GL_QUADS)
        return GL_MAX_IMM_VERTS - GL_MAX_IMM_VERTS % 12;
    return GL_MAX_IMM_VERTS & ~1;
}

/* The buffer holds a full piece of `n` vertices and more follow: draw it, and
 * move the vertices the next piece starts with to the front. Returns how many. */
static int gl_draw_piece(GlContext* ctx, GLenum mode, int n, int use_mat)
{
    /* A loop is a strip until its last vertex is known. */
    gl_draw_prim_list(ctx, (mode == GL_LINE_LOOP) ? GL_LINE_STRIP : mode, ctx->imm_verts, n, use_mat);
    switch (mode)
    {
    case GL_LINE_STRIP:
    case GL_LINE_LOOP:
        ctx->imm_verts[0] = ctx->imm_verts[n - 1];
        return 1;
    case GL_TRIANGLE_STRIP:
    case GL_QUAD_STRIP:
        ctx->imm_verts[0] = ctx->imm_verts[n - 2];
        ctx->imm_verts[1] = ctx->imm_verts[n - 1];
        return 2;
    case GL_TRIANGLE_FAN:
    case GL_POLYGON:
        ctx->imm_verts[1] = ctx->imm_verts[n - 1]; /* [0] stays the centre */
        return 2;
    default:
        return 0;
    }
}

/* The last piece. `first` is the first vertex of the whole primitive: a line
 * loop that was drawn in `pieces` pieces returns to it here. */
static void gl_draw_last_piece(GlContext* ctx, GLenum mode, int n, int pieces, const GlVert* first, int use_mat)
{
    if (mode == GL_LINE_LOOP && pieces > 0 && n > 0)
    {
        GlVert closing[2];
        closing[0] = ctx->imm_verts[n - 1];
        closing[1] = *first;
        gl_draw_prim_list(ctx, GL_LINE_STRIP, ctx->imm_verts, n, use_mat);
        gl_draw_prim_list(ctx, GL_LINES, closing, 2, use_mat);
        return;
    }
    gl_draw_prim_list(ctx, mode, ctx->imm_verts, n, use_mat);
}

/* --- Immediate-mode geometry --- */

__declspec(dllexport) void glBegin(GLenum mode)
{
    DUET_GL_RECORD(DUET_GL_OP_BEGIN, mode);
    if (!gl_current())
        return;
    gl_current()->in_begin = 1;
    gl_current()->begin_mode = mode;
    gl_current()->imm_count = 0;
    gl_current()->imm_pieces = 0;
}

__declspec(dllexport) void glEnd(void)
{
    DUET_GL_RECORD0(DUET_GL_OP_END);
    GlContext* ctx = gl_current();
    if (!ctx || !ctx->in_begin)
        return;
    ctx->in_begin = 0;
    DuetGlLockShared();
    gl_draw_last_piece(ctx, ctx->begin_mode, ctx->imm_count, ctx->imm_pieces, &ctx->imm_first, 1);
    DuetGlUnlockShared();
    ctx->imm_count = 0;
    ctx->imm_pieces = 0;
}

__declspec(dllexport) void glVertex4f(GLfloat x, GLfloat y, GLfloat z, GLfloat w)
{
    DUET_GL_RECORD(DUET_GL_OP_VERTEX4F, DuetGlWordOf(x), DuetGlWordOf(y), DuetGlWordOf(z), DuetGlWordOf(w));
    GlContext* ctx = gl_current();
    if (!ctx || !ctx->in_begin)
        return;
    /* The buffer is full and the shape goes on: draw what is there. */
    if (ctx->imm_count >= gl_piece_size(ctx->begin_mode))
    {
        DuetGlLockShared();
        ctx->imm_count = gl_draw_piece(ctx, ctx->begin_mode, ctx->imm_count, 1);
        DuetGlUnlockShared();
        ++ctx->imm_pieces;
    }
    const int is_first = (ctx->imm_count == 0 && ctx->imm_pieces == 0);
    GlVert* v = &ctx->imm_verts[ctx->imm_count++];
    v->x = x;
    v->y = y;
    v->z = z;
    v->w = w;
    v->r = ctx->cur_r;
    v->g = ctx->cur_g;
    v->b = ctx->cur_b;
    v->a = ctx->cur_a;
    v->u = ctx->cur_u;
    v->v = ctx->cur_v;
    if (is_first)
        ctx->imm_first = *v;
}

__declspec(dllexport) void glColor4f(GLfloat r, GLfloat g, GLfloat b, GLfloat a)
{
    DUET_GL_RECORD(DUET_GL_OP_COLOR4F, DuetGlWordOf(r), DuetGlWordOf(g), DuetGlWordOf(b), DuetGlWordOf(a));
    if (!gl_current())
        return;
    gl_current()->cur_r = r;
    gl_current()->cur_g = g;
    gl_current()->cur_b = b;
    gl_current()->cur_a = a;
}

__declspec(dllexport) void glTexCoord2f(GLfloat s, GLfloat t)
{
    DUET_GL_RECORD(DUET_GL_OP_TEXCOORD2F, DuetGlWordOf(s), DuetGlWordOf(t));
    if (!gl_current())
        return;
    gl_current()->cur_u = s;
    gl_current()->cur_v = t;
}

/* --- Legacy client-state arrays + glDrawArrays / glDrawElements --- */

__declspec(dllexport) void glVertexPointer(GLint size, GLenum type, GLsizei stride, const GLvoid* ptr)
{
    if (!gl_current())
        return;
    gl_current()->legacy_pos.size = size;
    gl_current()->legacy_pos.type = type;
    gl_current()->legacy_pos.normalized = GL_FALSE;
    gl_current()->legacy_pos.stride = stride;
    gl_current()->legacy_pos.offset_or_ptr = (unsigned long long)ptr;
    gl_current()->legacy_pos.buffer = gl_current()->bound_array_buf;
}

__declspec(dllexport) void glColorPointer(GLint size, GLenum type, GLsizei stride, const GLvoid* ptr)
{
    if (!gl_current())
        return;
    gl_current()->legacy_col.size = size;
    gl_current()->legacy_col.type = type;
    gl_current()->legacy_col.normalized = GL_TRUE;
    gl_current()->legacy_col.stride = stride;
    gl_current()->legacy_col.offset_or_ptr = (unsigned long long)ptr;
    gl_current()->legacy_col.buffer = gl_current()->bound_array_buf;
}

__declspec(dllexport) void glTexCoordPointer(GLint size, GLenum type, GLsizei stride, const GLvoid* ptr)
{
    if (!gl_current())
        return;
    gl_current()->legacy_tex.size = size;
    gl_current()->legacy_tex.type = type;
    gl_current()->legacy_tex.normalized = GL_FALSE;
    gl_current()->legacy_tex.stride = stride;
    gl_current()->legacy_tex.offset_or_ptr = (unsigned long long)ptr;
    gl_current()->legacy_tex.buffer = gl_current()->bound_array_buf;
}

__declspec(dllexport) void glNormalPointer(GLenum type, GLsizei stride, const GLvoid* ptr)
{
    (void)type;
    (void)stride;
    (void)ptr;
}

__declspec(dllexport) void glEnableClientState(GLenum arr)
{
    if (!gl_current())
        return;
    if (arr == GL_VERTEX_ARRAY)
        gl_current()->legacy_pos.enabled = 1;
    else if (arr == GL_COLOR_ARRAY)
        gl_current()->legacy_col.enabled = 1;
    else if (arr == GL_TEXTURE_COORD_ARRAY)
        gl_current()->legacy_tex.enabled = 1;
}

__declspec(dllexport) void glDisableClientState(GLenum arr)
{
    if (!gl_current())
        return;
    if (arr == GL_VERTEX_ARRAY)
        gl_current()->legacy_pos.enabled = 0;
    else if (arr == GL_COLOR_ARRAY)
        gl_current()->legacy_col.enabled = 0;
    else if (arr == GL_TEXTURE_COORD_ARRAY)
        gl_current()->legacy_tex.enabled = 0;
}

static void gl_fetch_vertex(GlContext* ctx, int vidx, GlVert* out)
{
    GlVao* vao = gl_active_vao(ctx);
    const GlProgram* prog = gl_active_program(ctx);
    float pos[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    float col[4] = {ctx->cur_r, ctx->cur_g, ctx->cur_b, ctx->cur_a};
    float uv[4] = {ctx->cur_u, ctx->cur_v, 0.0f, 0.0f};
    if (prog)
    {
        int p_idx = (prog->pos_loc >= 0 && prog->pos_loc < GL_MAX_ATTRIBS) ? prog->pos_loc : 0;
        int uv_idx = (prog->uv_loc >= 0 && prog->uv_loc < GL_MAX_ATTRIBS) ? prog->uv_loc : 1;
        int c_idx = (prog->col_loc >= 0 && prog->col_loc < GL_MAX_ATTRIBS) ? prog->col_loc : 3;
        if (vao->attribs[p_idx].enabled)
            (void)gl_read_attrib_f(&vao->attribs[p_idx], vidx, pos, 0.0f, 0.0f, 0.0f, 1.0f);
        else if (vao->attribs[0].enabled)
            (void)gl_read_attrib_f(&vao->attribs[0], vidx, pos, 0.0f, 0.0f, 0.0f, 1.0f);
        if (vao->attribs[c_idx].enabled)
        {
            (void)gl_read_attrib_f(&vao->attribs[c_idx], vidx, col, 1.0f, 1.0f, 1.0f, 1.0f);
        }
        else
        {
            col[0] = ctx->default_attrib[c_idx][0];
            col[1] = ctx->default_attrib[c_idx][1];
            col[2] = ctx->default_attrib[c_idx][2];
            col[3] = ctx->default_attrib[c_idx][3];
        }
        if (prog->has_col_diffuse)
        {
            col[0] *= prog->col_diffuse[0];
            col[1] *= prog->col_diffuse[1];
            col[2] *= prog->col_diffuse[2];
            col[3] *= prog->col_diffuse[3];
        }
        if (vao->attribs[uv_idx].enabled)
            (void)gl_read_attrib_f(&vao->attribs[uv_idx], vidx, uv, 0.0f, 0.0f, 0.0f, 0.0f);
    }
    else if (vao->attribs[0].enabled)
    {
        (void)gl_read_attrib_f(&vao->attribs[0], vidx, pos, 0.0f, 0.0f, 0.0f, 1.0f);
        if (vao->attribs[1].enabled)
            (void)gl_read_attrib_f(&vao->attribs[1], vidx, col, 1.0f, 1.0f, 1.0f, 1.0f);
        if (vao->attribs[2].enabled)
            (void)gl_read_attrib_f(&vao->attribs[2], vidx, uv, 0.0f, 0.0f, 0.0f, 0.0f);
    }
    else if (ctx->legacy_pos.enabled)
    {
        (void)gl_read_attrib_f(&ctx->legacy_pos, vidx, pos, 0.0f, 0.0f, 0.0f, 1.0f);
        if (ctx->legacy_col.enabled)
            (void)gl_read_attrib_f(&ctx->legacy_col, vidx, col, 1.0f, 1.0f, 1.0f, 1.0f);
        if (ctx->legacy_tex.enabled)
            (void)gl_read_attrib_f(&ctx->legacy_tex, vidx, uv, 0.0f, 0.0f, 0.0f, 0.0f);
    }
    out->x = pos[0];
    out->y = pos[1];
    out->z = pos[2];
    out->w = pos[3];
    out->r = col[0];
    out->g = col[1];
    out->b = col[2];
    out->a = col[3];
    out->u = uv[0];
    out->v = uv[1];
}

/* The two array draws, with the lock held shared. */
static void gl_draw_arrays_locked(GlContext* ctx, GLenum mode, GLint first, GLsizei count)
{
    GlVao* vao = gl_active_vao(ctx);
    const GlProgram* prog = gl_active_program(ctx);
    int p_idx = (prog && prog->pos_loc >= 0 && prog->pos_loc < GL_MAX_ATTRIBS) ? prog->pos_loc : 0;
    if (!vao->attribs[p_idx].enabled && !vao->attribs[0].enabled && !ctx->legacy_pos.enabled)
        return;
    int use_mat = (ctx->current_program == 0) ? 1 : 0;
    const int piece = gl_piece_size(mode);
    GlVert first_vert;
    gl_memzero(&first_vert, sizeof(first_vert));
    int n = 0;
    int pieces = 0;
    for (int i = 0; i < count; ++i)
    {
        if (n >= piece)
        {
            n = gl_draw_piece(ctx, mode, n, use_mat);
            ++pieces;
        }
        /* first + i as unsigned: any pair of ints is the program's to pass. */
        gl_fetch_vertex(ctx, (int)((unsigned)first + (unsigned)i), &ctx->imm_verts[n]);
        if (i == 0)
            first_vert = ctx->imm_verts[0];
        ++n;
    }
    gl_draw_last_piece(ctx, mode, n, pieces, &first_vert, use_mat);
}

static void gl_draw_elements_locked(GlContext* ctx, GLenum mode, GLsizei count, GLenum type, const GLvoid* indices,
                                    GLint basevertex)
{
    GlVao* vao = gl_active_vao(ctx);
    const GlProgram* prog = gl_active_program(ctx);
    int p_idx = (prog && prog->pos_loc >= 0 && prog->pos_loc < GL_MAX_ATTRIBS) ? prog->pos_loc : 0;
    if (!vao->attribs[p_idx].enabled && !vao->attribs[0].enabled && !ctx->legacy_pos.enabled)
        return;
    GLuint ebo = vao->element_buffer ? vao->element_buffer : ctx->bound_elem_buf;
    const BYTE* idx_base = NULL;
    SIZE_T idx_limit = 0;
    if (ebo != 0)
    {
        if (ebo > GL_MAX_BUFFERS || !g_buffers[ebo - 1].in_use || !g_buffers[ebo - 1].data)
            return;
        SIZE_T off = (SIZE_T)(unsigned long long)indices;
        if (off >= g_buffers[ebo - 1].size)
            return;
        idx_base = g_buffers[ebo - 1].data + off;
        idx_limit = g_buffers[ebo - 1].size - off;
    }
    else
    {
        if (!indices)
            return;
        idx_base = (const BYTE*)indices;
        idx_limit = (SIZE_T)count * 4u;
    }
    int elem_sz = (type == GL_UNSIGNED_BYTE) ? 1 : ((type == GL_UNSIGNED_SHORT) ? 2 : 4);
    int use_mat = (ctx->current_program == 0) ? 1 : 0;
    const int piece = gl_piece_size(mode);
    GlVert first_vert;
    gl_memzero(&first_vert, sizeof(first_vert));
    int n = 0;
    int pieces = 0;
    for (int i = 0; i < count; ++i)
    {
        SIZE_T elem_i = (SIZE_T)i;
        if ((elem_i + 1) * (SIZE_T)elem_sz > idx_limit)
            break; /* the index buffer ends here: draw what it named */
        int vidx = 0;
        const BYTE* p = idx_base + elem_i * (SIZE_T)elem_sz;
        if (elem_sz == 1)
            vidx = (int)p[0];
        else if (elem_sz == 2)
        {
            unsigned short u16;
            gl_memcpy(&u16, p, 2);
            vidx = (int)u16;
        }
        else
        {
            unsigned int u32;
            gl_memcpy(&u32, p, 4);
            vidx = (int)u32;
        }
        vidx = (int)((unsigned)vidx + (unsigned)basevertex);
        if (vidx < 0)
            vidx = 0;
        if (n >= piece)
        {
            n = gl_draw_piece(ctx, mode, n, use_mat);
            ++pieces;
        }
        gl_fetch_vertex(ctx, vidx, &ctx->imm_verts[n]);
        if (i == 0)
            first_vert = ctx->imm_verts[0];
        ++n;
    }
    gl_draw_last_piece(ctx, mode, n, pieces, &first_vert, use_mat);
}

__declspec(dllexport) void glDrawArrays(GLenum mode, GLint first, GLsizei count)
{
    GlContext* ctx = gl_current();
    if (!ctx || count <= 0 || DuetGlRecordDraw(ctx, mode, first, count, 0u, NULL))
        return;
    DuetGlLockShared();
    gl_draw_arrays_locked(ctx, mode, first, count);
    DuetGlUnlockShared();
}

static void gl_draw_elements_common(GLenum mode, GLsizei count, GLenum type, const GLvoid* indices, GLint basevertex)
{
    GlContext* ctx = gl_current();
    if (!ctx || count <= 0)
        return;
    DuetGlLockShared();
    gl_draw_elements_locked(ctx, mode, count, type, indices, basevertex);
    DuetGlUnlockShared();
}

__declspec(dllexport) void glDrawElements(GLenum mode, GLsizei count, GLenum type, const GLvoid* indices)
{
    GlContext* ctx = gl_current();
    /* GAP: with an index buffer bound the call is carried out at once and not
     * recorded -- revisit with a program that mixes buffers and lists. */
    if (ctx && indices && !ctx->bound_elem_buf && DuetGlRecordDraw(ctx, mode, 0, count, type, indices))
        return;
    gl_draw_elements_common(mode, count, type, indices, 0);
}

/* --- Texture API --- */

__declspec(dllexport) void glGenTextures(GLsizei n, GLuint* textures)
{
    if (!textures || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        textures[i] = 0;
        for (int s = 0; s < GL_MAX_TEXTURES; ++s)
        {
            if (!g_textures[s].in_use)
            {
                gl_memzero(&g_textures[s], sizeof(g_textures[s]));
                g_textures[s].in_use = 1;
                gl_tex_init_defaults(&g_textures[s]);
                textures[i] = (GLuint)(s + 1);
                break;
            }
        }
    }
    DuetGlUnlock();
}

__declspec(dllexport) void glDeleteTextures(GLsizei n, const GLuint* textures)
{
    if (!textures || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        GLuint id = textures[i];
        if (id > 0 && id <= GL_MAX_TEXTURES && g_textures[id - 1].in_use)
        {
            gl_vfree(g_textures[id - 1].rgba);
            gl_memzero(&g_textures[id - 1], sizeof(g_textures[id - 1]));
        }
    }
    DuetGlUnlock();
}

__declspec(dllexport) GLboolean glIsTexture(GLuint texture)
{
    if (texture > 0 && texture <= GL_MAX_TEXTURES && g_textures[texture - 1].in_use)
        return GL_TRUE;
    return GL_FALSE;
}

__declspec(dllexport) void glBindTexture(GLenum target, GLuint texture)
{
    DUET_GL_RECORD(DUET_GL_OP_BIND_TEXTURE, target, texture);
    (void)target;
    if (!gl_current())
        return;
    if (texture > 0 && texture <= GL_MAX_TEXTURES)
    {
        DuetGlLock();
        if (!g_textures[texture - 1].in_use)
        {
            gl_memzero(&g_textures[texture - 1], sizeof(g_textures[texture - 1]));
            g_textures[texture - 1].in_use = 1;
            gl_tex_init_defaults(&g_textures[texture - 1]);
        }
        DuetGlUnlock();
    }
    gl_current()->bound_tex2d[gl_current()->active_tex_unit] = texture;
}

/* Layout of client pixels, or raise the GL error and return 0: the caller must
 * not touch the client buffer then. */
static int gl_pixel_layout(GLenum format, GLenum type, DuetGlLayout* out)
{
    const GLenum err = DuetGlPixelLayout(format, type, out);
    if (err != DUET_GL_NO_ERROR)
        gl_current()->error_code = err;
    return err == DUET_GL_NO_ERROR;
}

/* The same for texture data. GAP: depth texels cannot be uploaded, textures are
 * 8-bit colour -- revisit with depth textures. */
static int gl_upload_layout(GLenum format, GLenum type, DuetGlLayout* out)
{
    if (!gl_pixel_layout(format, type, out))
        return 0;
    if (out->chan[0] != DUET_GL_CH_DEPTH)
        return 1;
    gl_current()->error_code = GL_INVALID_OPERATION;
    return 0;
}

/* Bytes from one client row to the next. align is 1, 2, 4 or 8. */
static SIZE_T gl_row_stride(int width, const DuetGlLayout* layout, int align)
{
    const SIZE_T a = (SIZE_T)align;
    return ((SIZE_T)width * layout->texel_size + a - 1u) & ~(a - 1u);
}

static void gl_upload_tex_rows(GlTexture* tex, int xoff, int yoff, int w, int h, const DuetGlLayout* layout,
                               const BYTE* src, int align)
{
    const SIZE_T row_bytes = gl_row_stride(w, layout, align);
    for (int y = 0; y < h; ++y)
    {
        int dy = yoff + y;
        if (dy < 0 || dy >= tex->height)
            continue;
        const BYTE* srow = src + (SIZE_T)y * row_bytes;
        DWORD* drow = tex->rgba + (SIZE_T)dy * (SIZE_T)tex->width;
        for (int x = 0; x < w; ++x)
        {
            int dx = xoff + x;
            if (dx < 0 || dx >= tex->width)
                continue;
            drow[dx] = DuetGlLoadTexel(srow + (SIZE_T)x * layout->texel_size, layout);
        }
    }
}

__declspec(dllexport) void glTexImage2D(GLenum target, GLint level, GLint internalformat, GLsizei width, GLsizei height,
                                        GLint border, GLenum format, GLenum type, const GLvoid* pixels)
{
    (void)target;
    (void)internalformat;
    (void)border;
    GlContext* ctx = gl_current();
    if (!ctx || level != 0 || width <= 0 || height <= 0 || width > 2048 || height > 2048)
        return;
    /* Without data the pair describes nothing we store, so any is accepted. */
    DuetGlLayout layout;
    if (pixels && !gl_upload_layout(format, type, &layout))
        return;
    const uint32_t head[6] = {target,          (uint32_t)level,  (uint32_t)internalformat,
                              (uint32_t)width, (uint32_t)height, (uint32_t)border};
    if (DuetGlRecordTexels(ctx, DUET_GL_OP_TEX_IMAGE, &head, width, height, pixels ? &layout : NULL, pixels))
        return;
    GLuint tid = ctx->bound_tex2d[ctx->active_tex_unit];
    if (tid == 0 || tid > GL_MAX_TEXTURES)
        return;
    /* The new image is made first and swapped in under the lock: another thread
     * may be drawing with the old one. */
    GlTexture image;
    gl_memzero(&image, sizeof(image));
    SIZE_T npx = (SIZE_T)width * (SIZE_T)height;
    image.rgba = (DWORD*)gl_valloc(npx * sizeof(DWORD));
    if (!image.rgba)
    {
        ctx->error_code = GL_OUT_OF_MEMORY;
        return;
    }
    image.width = width;
    image.height = height;
    if (pixels)
    {
        gl_upload_tex_rows(&image, 0, 0, width, height, &layout, (const BYTE*)pixels, ctx->unpack_align);
    }
    else
    {
        for (SIZE_T i = 0; i < npx; ++i)
            image.rgba[i] = 0xFFFFFFFFu;
    }
    GlTexture* tex = &g_textures[tid - 1];
    DuetGlLock();
    DWORD* old = tex->rgba;
    tex->in_use = 1;
    tex->rgba = image.rgba;
    tex->width = width;
    tex->height = height;
    DuetGlUnlock();
    gl_vfree(old);
}

__declspec(dllexport) void glTexSubImage2D(GLenum target, GLint level, GLint xoff, GLint yoff, GLsizei width,
                                           GLsizei height, GLenum format, GLenum type, const GLvoid* pixels)
{
    (void)target;
    GlContext* ctx = gl_current();
    if (!ctx || level != 0 || !pixels || width <= 0 || height <= 0)
        return;
    if (width > 2048 || height > 2048) /* GL_MAX_TEXTURE_SIZE: larger than any texture */
    {
        ctx->error_code = GL_INVALID_VALUE;
        return;
    }
    DuetGlLayout layout;
    if (!gl_upload_layout(format, type, &layout))
        return;
    const uint32_t head[6] = {target,         (uint32_t)level, (uint32_t)xoff,
                              (uint32_t)yoff, (uint32_t)width, (uint32_t)height};
    if (DuetGlRecordTexels(ctx, DUET_GL_OP_TEX_SUB_IMAGE, &head, width, height, &layout, pixels))
        return;
    GLuint tid = ctx->bound_tex2d[ctx->active_tex_unit];
    if (tid == 0 || tid > GL_MAX_TEXTURES)
        return;
    GlTexture* tex = &g_textures[tid - 1];
    DuetGlLock();
    if (tex->in_use && tex->rgba)
        gl_upload_tex_rows(tex, xoff, yoff, width, height, &layout, (const BYTE*)pixels, ctx->unpack_align);
    DuetGlUnlock();
}

static GlTexture* gl_bound_tex2d(void)
{
    GlContext* ctx = gl_current();
    if (!ctx)
        return NULL;
    GLuint tid = ctx->bound_tex2d[ctx->active_tex_unit];
    if (tid == 0 || tid > GL_MAX_TEXTURES || !g_textures[tid - 1].in_use)
        return NULL;
    return &g_textures[tid - 1];
}

/* With the lock held exclusively. */
static void gl_copy_tex_sub_locked(GlContext* ctx, GLenum target, GLint level, GLint xoff, GLint yoff, GLint x, GLint y,
                                   GLsizei w, GLsizei h)
{
    if (target != GL_TEXTURE_2D)
    {
        ctx->error_code = GL_INVALID_ENUM;
        return;
    }
    if (level < 0 || xoff < 0 || yoff < 0 || w < 0 || h < 0)
    {
        ctx->error_code = GL_INVALID_VALUE;
        return;
    }
    if (level != 0 || w == 0 || h == 0 || !ctx->color_buf)
        return;
    GlTexture* tex = gl_bound_tex2d();
    if (!tex || !tex->rgba)
    {
        ctx->error_code = GL_INVALID_OPERATION;
        return;
    }
    if (w > tex->width || h > tex->height || xoff > tex->width - w || yoff > tex->height - h)
    {
        ctx->error_code = GL_INVALID_VALUE;
        return;
    }
    for (int ry = 0; ry < h; ++ry)
    {
        long long yg = (long long)y + (long long)ry;
        if (yg < 0 || yg >= (long long)ctx->buf_h)
            continue;
        int py = ctx->buf_h - 1 - (int)yg;
        const DWORD* srow = ctx->color_buf + (SIZE_T)py * (SIZE_T)ctx->buf_w;
        DWORD* drow = tex->rgba + (SIZE_T)(yoff + ry) * (SIZE_T)tex->width;
        for (int rx = 0; rx < w; ++rx)
        {
            long long xg = (long long)x + (long long)rx;
            if (xg < 0 || xg >= (long long)ctx->buf_w)
                continue;
            drow[xoff + rx] = srow[(int)xg];
        }
    }
}

__declspec(dllexport) void glCopyTexSubImage2D(GLenum target, GLint level, GLint xoff, GLint yoff, GLint x, GLint y,
                                               GLsizei w, GLsizei h)
{
    DUET_GL_RECORD(DUET_GL_OP_COPY_TEX_SUB_IMAGE, target, (uint32_t)level, (uint32_t)xoff, (uint32_t)yoff, (uint32_t)x,
                   (uint32_t)y, (uint32_t)w, (uint32_t)h);
    GlContext* ctx = gl_current();
    if (!ctx)
        return;
    DuetGlLock();
    gl_copy_tex_sub_locked(ctx, target, level, xoff, yoff, x, y, w, h);
    DuetGlUnlock();
}

__declspec(dllexport) void glTexParameteri(GLenum target, GLenum pname, GLint param)
{
    DUET_GL_RECORD(DUET_GL_OP_TEX_PARAMETERI, target, pname, (uint32_t)param);
    if (!gl_current())
        return;
    if (target != GL_TEXTURE_2D)
    {
        gl_current()->error_code = GL_INVALID_ENUM;
        return;
    }
    GlTexture* tex = gl_bound_tex2d();
    if (!tex)
        return;
    GLenum v = (GLenum)param;
    if (pname == GL_TEXTURE_MIN_FILTER)
    {
        if (v == GL_NEAREST || v == GL_LINEAR || v == GL_NEAREST_MIPMAP_NEAREST || v == GL_LINEAR_MIPMAP_NEAREST ||
            v == GL_NEAREST_MIPMAP_LINEAR || v == GL_LINEAR_MIPMAP_LINEAR)
            tex->min_filter = v;
        else
            gl_current()->error_code = GL_INVALID_ENUM;
    }
    else if (pname == GL_TEXTURE_MAG_FILTER)
    {
        if (v == GL_NEAREST || v == GL_LINEAR)
            tex->mag_filter = v;
        else
            gl_current()->error_code = GL_INVALID_ENUM;
    }
    else if (pname == GL_TEXTURE_WRAP_S)
    {
        if (v == GL_REPEAT || v == GL_CLAMP_TO_EDGE || v == GL_CLAMP || v == GL_MIRRORED_REPEAT)
            tex->wrap_s = v;
        else
            gl_current()->error_code = GL_INVALID_ENUM;
    }
    else if (pname == GL_TEXTURE_WRAP_T)
    {
        if (v == GL_REPEAT || v == GL_CLAMP_TO_EDGE || v == GL_CLAMP || v == GL_MIRRORED_REPEAT)
            tex->wrap_t = v;
        else
            gl_current()->error_code = GL_INVALID_ENUM;
    }
}

__declspec(dllexport) void glTexParameteriv(GLenum target, GLenum pname, const GLint* params)
{
    if (params)
        glTexParameteri(target, pname, params[0]);
}

__declspec(dllexport) void glTexParameterf(GLenum target, GLenum pname, GLfloat param)
{
    if (gl_isfinite(param) && param >= 0.0f && param <= 1048576.0f)
        glTexParameteri(target, pname, (GLint)param);
}

__declspec(dllexport) void glTexParameterfv(GLenum target, GLenum pname, const GLfloat* params)
{
    if (params)
        glTexParameterf(target, pname, params[0]);
}

__declspec(dllexport) void glTexEnvi(GLenum target, GLenum pname, GLint param)
{
    DUET_GL_RECORD(DUET_GL_OP_TEX_ENVI, target, pname, (uint32_t)param);
    if (!gl_current() || target != GL_TEXTURE_ENV || pname != GL_TEXTURE_ENV_MODE)
        return;
    GLenum m = (GLenum)param;
    if (m == GL_MODULATE || m == GL_REPLACE || m == GL_DECAL || m == GL_ADD)
        gl_current()->tex_env_mode = m;
}

__declspec(dllexport) void glTexEnviv(GLenum target, GLenum pname, const GLint* params)
{
    if (params)
        glTexEnvi(target, pname, params[0]);
}

__declspec(dllexport) void glTexEnvf(GLenum target, GLenum pname, GLfloat param)
{
    if (gl_isfinite(param) && param >= 0.0f && param <= 1048576.0f)
        glTexEnvi(target, pname, (GLint)param);
}

__declspec(dllexport) void glTexEnvfv(GLenum target, GLenum pname, const GLfloat* params)
{
    if (params)
        glTexEnvf(target, pname, params[0]);
}

__declspec(dllexport) void glReadPixels(GLint x, GLint y, GLsizei width, GLsizei height, GLenum format, GLenum type,
                                        GLvoid* data)
{
    GlContext* ctx = gl_current();
    if (!ctx || !ctx->color_buf || !data || width <= 0 || height <= 0)
        return;
    DuetGlLayout layout;
    if (!gl_pixel_layout(format, type, &layout))
        return;
    const SIZE_T row_bytes = gl_row_stride(width, &layout, ctx->pack_align);
    for (int ry = 0; ry < height; ++ry)
    {
        int yg = y + ry;
        BYTE* drow = (BYTE*)data + (SIZE_T)ry * row_bytes;
        for (int rx = 0; rx < width; ++rx)
        {
            int xg = x + rx;
            DWORD px = 0xFF000000u;
            float depth = 1.0f;
            if (xg >= 0 && xg < ctx->buf_w && yg >= 0 && yg < ctx->buf_h)
            {
                const SIZE_T at = (SIZE_T)(ctx->buf_h - 1 - yg) * (SIZE_T)ctx->buf_w + (SIZE_T)xg;
                px = ctx->color_buf[at];
                if (ctx->depth_buf)
                    depth = ctx->depth_buf[at];
            }
            DuetGlStoreTexel(drow + (SIZE_T)rx * layout.texel_size, &layout, px, depth);
        }
    }
}

/* --- The rest of OpenGL 1.1, shared with the 32-bit DLL --- */

static DuetGlCtx* DuetGlCurrent(void)
{
    return gl_current();
}

static void DuetGlError(DuetGlCtx* ctx, GLenum code)
{
    ctx->error_code = code;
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
    (void)ctx;
    const GlTexture* tex = gl_bound_tex2d();
    if (!tex)
        return 0;
    view->width = tex->width;
    view->height = tex->height;
    view->texels = tex->rgba;
    view->min_filter = tex->min_filter;
    view->mag_filter = tex->mag_filter;
    view->wrap_s = tex->wrap_s;
    view->wrap_t = tex->wrap_t;
    return 1;
}

static void DuetGlEmitElement(DuetGlCtx* ctx, GLint i)
{
    float pos[4], col[4], uv[4];
    DuetGlLockShared();
    const int has_uv = gl_read_attrib_f(&ctx->legacy_tex, i, uv, 0.0f, 0.0f, 0.0f, 1.0f);
    const int has_col = gl_read_attrib_f(&ctx->legacy_col, i, col, 0.0f, 0.0f, 0.0f, 1.0f);
    const int has_pos = gl_read_attrib_f(&ctx->legacy_pos, i, pos, 0.0f, 0.0f, 0.0f, 1.0f);
    DuetGlUnlockShared();
    if (has_uv)
        glTexCoord2f(uv[0], uv[1]);
    if (has_col)
        glColor4f(col[0], col[1], col[2], col[3]);
    if (has_pos)
        glVertex4f(pos[0], pos[1], pos[2], pos[3]);
}

#include "../common/duet_gl11.h"

/* --- Modern GL 1.3..3.3+ functions (exposed via wglGetProcAddress) --- */

static void glActiveTexture_impl(GLenum texture)
{
    if (!gl_current())
        return;
    int unit = (int)(texture - GL_TEXTURE0);
    if (unit >= 0 && unit < GL_MAX_TEX_UNITS)
        gl_current()->active_tex_unit = unit;
}

static void glGenVertexArrays_impl(GLsizei n, GLuint* arrays)
{
    if (!arrays || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        arrays[i] = 0;
        for (int s = 0; s < GL_MAX_VAOS; ++s)
        {
            if (!g_vaos[s].in_use)
            {
                gl_memzero(&g_vaos[s], sizeof(g_vaos[s]));
                g_vaos[s].in_use = 1;
                arrays[i] = (GLuint)(s + 1);
                break;
            }
        }
    }
    DuetGlUnlock();
}

static void glDeleteVertexArrays_impl(GLsizei n, const GLuint* arrays)
{
    if (!arrays || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        GLuint id = arrays[i];
        if (id > 0 && id <= GL_MAX_VAOS)
            gl_memzero(&g_vaos[id - 1], sizeof(g_vaos[id - 1]));
    }
    DuetGlUnlock();
}

static void glBindVertexArray_impl(GLuint array)
{
    if (!gl_current())
        return;
    gl_current()->bound_vao = array;
    if (array > 0 && array <= GL_MAX_VAOS && g_vaos[array - 1].in_use)
        gl_current()->bound_elem_buf = g_vaos[array - 1].element_buffer;
}

static void glGenBuffers_impl(GLsizei n, GLuint* buffers)
{
    if (!buffers || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        buffers[i] = 0;
        for (int s = 0; s < GL_MAX_BUFFERS; ++s)
        {
            if (!g_buffers[s].in_use)
            {
                gl_memzero(&g_buffers[s], sizeof(g_buffers[s]));
                g_buffers[s].in_use = 1;
                buffers[i] = (GLuint)(s + 1);
                break;
            }
        }
    }
    DuetGlUnlock();
}

static void glDeleteBuffers_impl(GLsizei n, const GLuint* buffers)
{
    if (!buffers || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        GLuint id = buffers[i];
        if (id > 0 && id <= GL_MAX_BUFFERS && g_buffers[id - 1].in_use)
        {
            gl_vfree(g_buffers[id - 1].data);
            gl_memzero(&g_buffers[id - 1], sizeof(g_buffers[id - 1]));
        }
    }
    DuetGlUnlock();
}

static void glBindBuffer_impl(GLenum target, GLuint buffer)
{
    if (!gl_current())
        return;
    if (buffer > 0 && buffer <= GL_MAX_BUFFERS)
    {
        DuetGlLock();
        if (!g_buffers[buffer - 1].in_use)
        {
            gl_memzero(&g_buffers[buffer - 1], sizeof(g_buffers[buffer - 1]));
            g_buffers[buffer - 1].in_use = 1;
        }
        DuetGlUnlock();
    }
    if (target == GL_ARRAY_BUFFER)
        gl_current()->bound_array_buf = buffer;
    else if (target == GL_ELEMENT_ARRAY_BUFFER)
    {
        gl_current()->bound_elem_buf = buffer;
        gl_active_vao(gl_current())->element_buffer = buffer;
    }
}

static GlBuffer* gl_target_buffer(GLenum target)
{
    if (!gl_current())
        return NULL;
    GLuint id = (target == GL_ELEMENT_ARRAY_BUFFER) ? gl_current()->bound_elem_buf : gl_current()->bound_array_buf;
    if (id == 0 || id > GL_MAX_BUFFERS || !g_buffers[id - 1].in_use)
        return NULL;
    return &g_buffers[id - 1];
}

static void glBufferData_impl(GLenum target, GLsizeiptr size, const GLvoid* data, GLenum usage)
{
    (void)usage;
    GlBuffer* buf = gl_target_buffer(target);
    if (!buf || size < 0 || size > 16 * 1024 * 1024)
        return;
    BYTE* store = NULL;
    if (size != 0)
    {
        store = (BYTE*)gl_valloc((SIZE_T)size);
        if (!store)
        {
            gl_current()->error_code = GL_OUT_OF_MEMORY;
            return;
        }
        if (data)
            gl_memcpy(store, data, (SIZE_T)size);
        else
            gl_memzero(store, (SIZE_T)size);
    }
    DuetGlLock();
    BYTE* old = buf->data;
    buf->data = store;
    buf->size = (SIZE_T)size;
    DuetGlUnlock();
    gl_vfree(old);
}

static void glBufferSubData_impl(GLenum target, GLintptr offset, GLsizeiptr size, const GLvoid* data)
{
    GlBuffer* buf = gl_target_buffer(target);
    if (!buf || !data || offset < 0 || size <= 0)
        return;
    DuetGlLock();
    if (buf->data && (SIZE_T)offset + (SIZE_T)size <= buf->size)
        gl_memcpy(buf->data + (SIZE_T)offset, data, (SIZE_T)size);
    DuetGlUnlock();
}

static void* glMapBuffer_impl(GLenum target, GLenum access)
{
    (void)access;
    GlBuffer* buf = gl_target_buffer(target);
    return buf ? (void*)buf->data : NULL;
}

static void* glMapBufferRange_impl(GLenum target, GLintptr offset, GLsizeiptr length, GLbitfield access)
{
    (void)access;
    GlBuffer* buf = gl_target_buffer(target);
    if (!buf || !buf->data || offset < 0 || length < 0 || (SIZE_T)offset + (SIZE_T)length > buf->size)
        return NULL;
    return (void*)(buf->data + (SIZE_T)offset);
}

static GLboolean glUnmapBuffer_impl(GLenum target)
{
    (void)target;
    return GL_TRUE;
}

static void glVertexAttribPointer_impl(GLuint index, GLint size, GLenum type, GLboolean normalized, GLsizei stride,
                                       const GLvoid* pointer)
{
    if (!gl_current() || index >= GL_MAX_ATTRIBS)
        return;
    GlVao* vao = gl_active_vao(gl_current());
    vao->attribs[index].size = size;
    vao->attribs[index].type = type;
    vao->attribs[index].normalized = normalized;
    vao->attribs[index].stride = stride;
    vao->attribs[index].offset_or_ptr = (unsigned long long)pointer;
    vao->attribs[index].buffer = gl_current()->bound_array_buf;
}

static void glVertexAttribIPointer_impl(GLuint index, GLint size, GLenum type, GLsizei stride, const GLvoid* pointer)
{
    glVertexAttribPointer_impl(index, size, type, GL_FALSE, stride, pointer);
}

static void glEnableVertexAttribArray_impl(GLuint index)
{
    if (!gl_current() || index >= GL_MAX_ATTRIBS)
        return;
    gl_active_vao(gl_current())->attribs[index].enabled = 1;
}

static void glDisableVertexAttribArray_impl(GLuint index)
{
    if (!gl_current() || index >= GL_MAX_ATTRIBS)
        return;
    gl_active_vao(gl_current())->attribs[index].enabled = 0;
}

static void glVertexAttribDivisor_impl(GLuint index, GLuint divisor)
{
    (void)index;
    (void)divisor;
}

static GLuint glCreateShader_impl(GLenum type)
{
    GLuint name = 0;
    DuetGlLock();
    for (int i = 0; i < GL_MAX_SHADERS && name == 0; ++i)
    {
        if (!g_shaders[i].in_use)
        {
            g_shaders[i].in_use = 1;
            g_shaders[i].type = type;
            g_shaders[i].compiled = 0;
            name = (GLuint)(i + 1);
        }
    }
    DuetGlUnlock();
    return name;
}

static void glDeleteShader_impl(GLuint shader)
{
    if (shader == 0 || shader > GL_MAX_SHADERS)
        return;
    DuetGlLock();
    gl_memzero(&g_shaders[shader - 1], sizeof(g_shaders[shader - 1]));
    DuetGlUnlock();
}

static void glShaderSource_impl(GLuint shader, GLsizei count, const GLchar* const* string, const GLint* length)
{
    (void)shader;
    (void)count;
    (void)string;
    (void)length;
}

static void glCompileShader_impl(GLuint shader)
{
    if (shader > 0 && shader <= GL_MAX_SHADERS && g_shaders[shader - 1].in_use)
        g_shaders[shader - 1].compiled = 1;
}

static void glGetShaderiv_impl(GLuint shader, GLenum pname, GLint* params)
{
    if (!params)
        return;
    if (shader == 0 || shader > GL_MAX_SHADERS || !g_shaders[shader - 1].in_use)
    {
        params[0] = 0;
        return;
    }
    if (pname == GL_COMPILE_STATUS)
        params[0] = g_shaders[shader - 1].compiled ? 1 : 0;
    else if (pname == GL_SHADER_TYPE)
        params[0] = (GLint)g_shaders[shader - 1].type;
    else if (pname == GL_INFO_LOG_LENGTH)
        params[0] = 1;
    else
        params[0] = 0;
}

static void glGetShaderInfoLog_impl(GLuint shader, GLsizei max_len, GLsizei* length, GLchar* info_log)
{
    (void)shader;
    if (length)
        *length = 0;
    if (info_log && max_len > 0)
        info_log[0] = '\0';
}

static void glVertexAttrib4f_impl(GLuint index, GLfloat x, GLfloat y, GLfloat z, GLfloat w)
{
    if (!gl_current() || index >= GL_MAX_ATTRIBS)
        return;
    gl_current()->default_attrib[index][0] = x;
    gl_current()->default_attrib[index][1] = y;
    gl_current()->default_attrib[index][2] = z;
    gl_current()->default_attrib[index][3] = w;
}

static void glVertexAttrib4fv_impl(GLuint index, const GLfloat* v)
{
    if (v)
        glVertexAttrib4f_impl(index, v[0], v[1], v[2], v[3]);
}

static GLuint glCreateProgram_impl(void)
{
    GLuint name = 0;
    DuetGlLock();
    for (int i = 0; i < GL_MAX_PROGRAMS && name == 0; ++i)
    {
        if (!g_programs[i].in_use)
        {
            GlProgram* p = &g_programs[i];
            gl_memzero(p, sizeof(*p));
            p->in_use = 1;
            gl_mat_identity(&p->mvp);
            gl_mat_identity(&p->proj);
            gl_mat_identity(&p->view);
            gl_mat_identity(&p->model);
            p->col_diffuse[0] = 1.0f;
            p->col_diffuse[1] = 1.0f;
            p->col_diffuse[2] = 1.0f;
            p->col_diffuse[3] = 1.0f;
            p->pos_loc = 0;
            p->uv_loc = -1;
            p->norm_loc = -1;
            p->col_loc = -1;
            name = (GLuint)(i + 1);
        }
    }
    DuetGlUnlock();
    return name;
}

static void glDeleteProgram_impl(GLuint program)
{
    if (program == 0 || program > GL_MAX_PROGRAMS)
        return;
    DuetGlLock();
    gl_memzero(&g_programs[program - 1], sizeof(g_programs[program - 1]));
    DuetGlUnlock();
}

static void glAttachShader_impl(GLuint program, GLuint shader)
{
    (void)program;
    (void)shader;
}

static void glDetachShader_impl(GLuint program, GLuint shader)
{
    (void)program;
    (void)shader;
}

static void glLinkProgram_impl(GLuint program)
{
    if (program > 0 && program <= GL_MAX_PROGRAMS && g_programs[program - 1].in_use)
        g_programs[program - 1].linked = 1;
}

static void glValidateProgram_impl(GLuint program)
{
    (void)program;
}

static void glGetProgramiv_impl(GLuint program, GLenum pname, GLint* params)
{
    if (!params)
        return;
    if (program == 0 || program > GL_MAX_PROGRAMS || !g_programs[program - 1].in_use)
    {
        params[0] = 0;
        return;
    }
    if (pname == GL_LINK_STATUS || pname == GL_VALIDATE_STATUS)
        params[0] = 1;
    else if (pname == GL_INFO_LOG_LENGTH)
        params[0] = 1;
    else if (pname == GL_ACTIVE_UNIFORMS)
        params[0] = g_programs[program - 1].uniform_count;
    else
        params[0] = 0;
}

static void glGetProgramInfoLog_impl(GLuint program, GLsizei max_len, GLsizei* length, GLchar* info_log)
{
    (void)program;
    if (length)
        *length = 0;
    if (info_log && max_len > 0)
        info_log[0] = '\0';
}

static void glUseProgram_impl(GLuint program)
{
    if (gl_current())
        gl_current()->current_program = program;
}

/* The two functions that add a name to a program, with the lock held: two
 * threads must not get the same free entry, nor one past the last. */
static GLint gl_uniform_location_locked(GLuint program, const GLchar* name)
{
    if (!name || program == 0 || program > GL_MAX_PROGRAMS || !g_programs[program - 1].in_use)
        return -1;
    GlProgram* p = &g_programs[program - 1];
    for (int i = 0; i < p->uniform_count; ++i)
    {
        if (gl_streq(p->uniform_names[i], name))
            return i;
    }
    if (p->uniform_count >= 64)
        return 0;
    int idx = p->uniform_count++;
    int j = 0;
    while (name[j] != '\0' && j < 31)
    {
        p->uniform_names[idx][j] = name[j];
        ++j;
    }
    p->uniform_names[idx][j] = '\0';
    return idx;
}

static GLint glGetUniformLocation_impl(GLuint program, const GLchar* name)
{
    DuetGlLock();
    const GLint loc = gl_uniform_location_locked(program, name);
    DuetGlUnlock();
    return loc;
}

static void gl_classify_attrib(GlProgram* p, const char* name, int idx)
{
    if (!p || !name || idx < 0 || idx >= GL_MAX_ATTRIBS)
        return;
    if (gl_streq_ci(name, "vertexPosition") || gl_streq_ci(name, "aPos") || gl_streq_ci(name, "aPosition") ||
        gl_streq_ci(name, "pos") || gl_streq_ci(name, "position") || gl_streq_ci(name, "in_pos") ||
        gl_streq_ci(name, "inPosition") || gl_streq_ci(name, "vPos"))
        p->pos_loc = idx;
    else if (gl_streq_ci(name, "vertexTexCoord") || gl_streq_ci(name, "aTexCoord") || gl_streq_ci(name, "aUV") ||
             gl_streq_ci(name, "texcoord") || gl_streq_ci(name, "uv") || gl_streq_ci(name, "in_uv") ||
             gl_streq_ci(name, "vTexCoord"))
        p->uv_loc = idx;
    else if (gl_streq_ci(name, "vertexNormal") || gl_streq_ci(name, "aNormal") || gl_streq_ci(name, "normal") ||
             gl_streq_ci(name, "in_normal") || gl_streq_ci(name, "vNormal"))
        p->norm_loc = idx;
    else if (gl_streq_ci(name, "vertexColor") || gl_streq_ci(name, "aColor") || gl_streq_ci(name, "color") ||
             gl_streq_ci(name, "in_color") || gl_streq_ci(name, "vColor"))
        p->col_loc = idx;
}

static GLint glGetAttribLocation_impl(GLuint program, const GLchar* name)
{
    if (!name)
        return -1;
    GlProgram* p =
        (program > 0 && program <= GL_MAX_PROGRAMS && g_programs[program - 1].in_use) ? &g_programs[program - 1] : NULL;
    if (p)
    {
        for (int i = 0; i < p->bound_attrib_count; ++i)
        {
            if (gl_streq(p->bound_attrib_names[i], name))
                return p->bound_attrib_idx[i];
        }
    }
    if (gl_streq_ci(name, "vertexPosition") || gl_streq_ci(name, "aPos") || gl_streq_ci(name, "aPosition") ||
        gl_streq_ci(name, "pos") || gl_streq_ci(name, "position") || gl_streq_ci(name, "in_pos") ||
        gl_streq_ci(name, "inPosition") || gl_streq_ci(name, "vPos"))
    {
        if (p)
            p->pos_loc = 0;
        return 0;
    }
    if (gl_streq_ci(name, "vertexTexCoord") || gl_streq_ci(name, "aTexCoord") || gl_streq_ci(name, "aUV") ||
        gl_streq_ci(name, "texcoord") || gl_streq_ci(name, "uv") || gl_streq_ci(name, "in_uv") ||
        gl_streq_ci(name, "vTexCoord"))
    {
        if (p)
            p->uv_loc = 1;
        return 1;
    }
    if (gl_streq_ci(name, "vertexNormal") || gl_streq_ci(name, "aNormal") || gl_streq_ci(name, "normal") ||
        gl_streq_ci(name, "in_normal") || gl_streq_ci(name, "vNormal"))
    {
        if (p)
            p->norm_loc = 2;
        return 2;
    }
    if (gl_streq_ci(name, "vertexColor") || gl_streq_ci(name, "aColor") || gl_streq_ci(name, "color") ||
        gl_streq_ci(name, "in_color") || gl_streq_ci(name, "vColor"))
    {
        if (p)
            p->col_loc = 3;
        return 3;
    }
    return -1;
}

static void gl_bind_attrib_locked(GLuint program, GLuint index, const GLchar* name)
{
    if (!name || program == 0 || program > GL_MAX_PROGRAMS || !g_programs[program - 1].in_use)
        return;
    GlProgram* p = &g_programs[program - 1];
    gl_classify_attrib(p, name, (int)index);
    for (int i = 0; i < p->bound_attrib_count; ++i)
    {
        if (gl_streq(p->bound_attrib_names[i], name))
        {
            p->bound_attrib_idx[i] = (int)index;
            return;
        }
    }
    if (p->bound_attrib_count < 16)
    {
        int slot = p->bound_attrib_count++;
        p->bound_attrib_idx[slot] = (int)index;
        int j = 0;
        while (name[j] != '\0' && j < 31)
        {
            p->bound_attrib_names[slot][j] = name[j];
            ++j;
        }
        p->bound_attrib_names[slot][j] = '\0';
    }
}

static void glBindAttribLocation_impl(GLuint program, GLuint index, const GLchar* name)
{
    DuetGlLock();
    gl_bind_attrib_locked(program, index, name);
    DuetGlUnlock();
}

static const char* gl_uniform_name_for_loc(GlProgram* p, GLint loc)
{
    if (!p || loc < 0 || loc >= p->uniform_count)
        return NULL;
    return p->uniform_names[loc];
}

static void glUniformMatrix4fv_impl(GLint loc, GLsizei count, GLboolean transpose, const GLfloat* value)
{
    GlProgram* p = gl_active_program(gl_current());
    const char* name = gl_uniform_name_for_loc(p, loc);
    if (!p || !name || !value || count <= 0)
        return;
    GlMat4 m;
    if (transpose)
    {
        for (int c = 0; c < 4; ++c)
            for (int r = 0; r < 4; ++r)
                m.m[c * 4 + r] = value[r * 4 + c];
    }
    else
    {
        gl_memcpy(m.m, value, 16 * sizeof(float));
    }
    if (gl_streq_ci(name, "mvp") || gl_streq_ci(name, "u_mvp") || gl_streq_ci(name, "uMVP") ||
        gl_streq_ci(name, "matMVP") || gl_streq_ci(name, "modelViewProjection") ||
        gl_streq_ci(name, "u_modelViewProjection") || gl_streq_ci(name, "worldViewProj"))
    {
        p->mvp = m;
        p->has_mvp = 1;
    }
    else if (gl_streq_ci(name, "matProjection") || gl_streq_ci(name, "projection") ||
             gl_streq_ci(name, "u_projection") || gl_streq_ci(name, "uProjection") || gl_streq_ci(name, "uProj") ||
             gl_streq_ci(name, "u_proj") || gl_streq_ci(name, "proj") || gl_streq_ci(name, "ProjMtx") ||
             gl_streq_ci(name, "uViewProj") || gl_streq_ci(name, "viewProj") || gl_streq_ci(name, "u_viewProj"))
    {
        p->proj = m;
        p->has_proj = 1;
    }
    else if (gl_streq_ci(name, "matView") || gl_streq_ci(name, "view") || gl_streq_ci(name, "u_view") ||
             gl_streq_ci(name, "uView"))
    {
        p->view = m;
        p->has_view = 1;
    }
    else if (gl_streq_ci(name, "matModel") || gl_streq_ci(name, "model") || gl_streq_ci(name, "u_model") ||
             gl_streq_ci(name, "uModel") || gl_streq_ci(name, "world") || gl_streq_ci(name, "modelView") ||
             gl_streq_ci(name, "u_modelView"))
    {
        p->model = m;
        p->has_model = 1;
    }
}

static void glUniform4f_impl(GLint loc, GLfloat v0, GLfloat v1, GLfloat v2, GLfloat v3)
{
    GlProgram* p = gl_active_program(gl_current());
    const char* name = gl_uniform_name_for_loc(p, loc);
    if (!p || !name)
        return;
    if (gl_streq_ci(name, "colDiffuse") || gl_streq_ci(name, "u_color") || gl_streq_ci(name, "uColor") ||
        gl_streq_ci(name, "color") || gl_streq_ci(name, "diffuseColor") || gl_streq_ci(name, "tint"))
    {
        p->col_diffuse[0] = v0;
        p->col_diffuse[1] = v1;
        p->col_diffuse[2] = v2;
        p->col_diffuse[3] = v3;
        p->has_col_diffuse = 1;
    }
}

static void glUniform4fv_impl(GLint loc, GLsizei count, const GLfloat* value)
{
    if (count > 0 && value)
        glUniform4f_impl(loc, value[0], value[1], value[2], value[3]);
}

static void glUniform3f_impl(GLint loc, GLfloat v0, GLfloat v1, GLfloat v2)
{
    glUniform4f_impl(loc, v0, v1, v2, 1.0f);
}

static void glUniform3fv_impl(GLint loc, GLsizei count, const GLfloat* value)
{
    if (count > 0 && value)
        glUniform4f_impl(loc, value[0], value[1], value[2], 1.0f);
}

static void glUniform1i_impl(GLint loc, GLint v0)
{
    GlProgram* p = gl_active_program(gl_current());
    const char* name = gl_uniform_name_for_loc(p, loc);
    if (!p || !name)
        return;
    if (gl_streq_ci(name, "texture0") || gl_streq_ci(name, "Texture") || gl_streq_ci(name, "u_texture") ||
        gl_streq_ci(name, "uTex") || gl_streq_ci(name, "tex") || gl_streq_ci(name, "albedoMap") ||
        gl_streq_ci(name, "diffuseMap"))
    {
        if (v0 >= 0 && v0 < GL_MAX_TEX_UNITS)
            p->tex0_unit = v0;
    }
}

static void glUniform1iv_impl(GLint loc, GLsizei count, const GLint* value)
{
    if (count > 0 && value)
        glUniform1i_impl(loc, value[0]);
}

static void glUniform_nop(GLint loc)
{
    (void)loc;
}

static void glGenFramebuffers_impl(GLsizei n, GLuint* fbs)
{
    if (!fbs || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        fbs[i] = 0;
        for (int s = 0; s < GL_MAX_FBOS; ++s)
        {
            if (!g_fbo_used[s])
            {
                g_fbo_used[s] = 1;
                fbs[i] = (GLuint)(s + 1);
                break;
            }
        }
    }
    DuetGlUnlock();
}

static void glDeleteFramebuffers_impl(GLsizei n, const GLuint* fbs)
{
    if (!fbs || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
    {
        if (fbs[i] > 0 && fbs[i] <= GL_MAX_FBOS)
            g_fbo_used[fbs[i] - 1] = 0;
    }
    DuetGlUnlock();
}

static void glBindFramebuffer_impl(GLenum target, GLuint fb)
{
    (void)target;
    if (gl_current())
        gl_current()->bound_fbo = fb;
}

static GLenum glCheckFramebufferStatus_impl(GLenum target)
{
    (void)target;
    return GL_FRAMEBUFFER_COMPLETE;
}

static void glFramebufferTexture2D_impl(GLenum target, GLenum att, GLenum textarget, GLuint tex, GLint level)
{
    (void)target;
    (void)att;
    (void)textarget;
    (void)tex;
    (void)level;
}

static void glFramebufferRenderbuffer_impl(GLenum target, GLenum att, GLenum rbotarget, GLuint rbo)
{
    (void)target;
    (void)att;
    (void)rbotarget;
    (void)rbo;
}

static void glBlitFramebuffer_impl(GLint sx0, GLint sy0, GLint sx1, GLint sy1, GLint dx0, GLint dy0, GLint dx1,
                                   GLint dy1, GLbitfield mask, GLenum filter)
{
    (void)sx0;
    (void)sy0;
    (void)sx1;
    (void)sy1;
    (void)dx0;
    (void)dy0;
    (void)dx1;
    (void)dy1;
    (void)mask;
    (void)filter;
}

static void glDrawBuffers_impl(GLsizei n, const GLenum* bufs)
{
    (void)n;
    (void)bufs;
}

static void glGenRenderbuffers_impl(GLsizei n, GLuint* rbs)
{
    if (!rbs || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
        rbs[i] = g_next_rbo++;
    DuetGlUnlock();
}

static void glDeleteRenderbuffers_impl(GLsizei n, const GLuint* rbs)
{
    (void)n;
    (void)rbs;
}

static void glBindRenderbuffer_impl(GLenum target, GLuint rb)
{
    (void)target;
    if (gl_current())
        gl_current()->bound_rbo = rb;
}

static void glRenderbufferStorage_impl(GLenum target, GLenum fmt, GLsizei w, GLsizei h)
{
    (void)target;
    (void)fmt;
    (void)w;
    (void)h;
}

static void glGenSamplers_impl(GLsizei n, GLuint* samplers)
{
    if (!samplers || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
        samplers[i] = g_next_sampler++;
    DuetGlUnlock();
}

static void glGenQueries_impl(GLsizei n, GLuint* ids)
{
    if (!ids || n <= 0)
        return;
    DuetGlLock();
    for (GLsizei i = 0; i < n; ++i)
        ids[i] = g_next_query++;
    DuetGlUnlock();
}

static void glGetQueryObjectuiv_impl(GLuint id, GLenum pname, GLuint* params)
{
    (void)id;
    (void)pname;
    if (params)
        *params = 1;
}

static void glGetQueryObjectiv_impl(GLuint id, GLenum pname, GLint* params)
{
    (void)id;
    (void)pname;
    if (params)
        *params = 1;
}

static GLsync glFenceSync_impl(GLenum condition, GLbitfield flags)
{
    (void)condition;
    (void)flags;
    return (GLsync)0x594E4301ULL;
}

static GLenum glClientWaitSync_impl(GLsync sync, GLbitfield flags, GLuint64 timeout)
{
    (void)sync;
    (void)flags;
    (void)timeout;
    return GL_ALREADY_SIGNALED;
}

static void glBlendFuncSeparate_impl(GLenum srgb, GLenum drgb, GLenum sa, GLenum da)
{
    if (!gl_current())
        return;
    gl_current()->blend_src_rgb = srgb;
    gl_current()->blend_dst_rgb = drgb;
    gl_current()->blend_src_a = sa;
    gl_current()->blend_dst_a = da;
}

static void glBlendEquation_impl(GLenum mode)
{
    if (!gl_current())
        return;
    gl_current()->blend_eq_rgb = mode;
    gl_current()->blend_eq_a = mode;
}

static void glBlendEquationSeparate_impl(GLenum mode_rgb, GLenum mode_a)
{
    if (!gl_current())
        return;
    gl_current()->blend_eq_rgb = mode_rgb;
    gl_current()->blend_eq_a = mode_a;
}

static void glDrawArraysInstanced_impl(GLenum mode, GLint first, GLsizei count, GLsizei primcount)
{
    if (primcount > 0)
        glDrawArrays(mode, first, count);
}

static void glDrawElementsInstanced_impl(GLenum mode, GLsizei count, GLenum type, const GLvoid* indices,
                                         GLsizei primcount)
{
    if (primcount > 0)
        glDrawElements(mode, count, type, indices);
}

static void glDrawElementsBaseVertex_impl(GLenum mode, GLsizei count, GLenum type, const GLvoid* indices,
                                          GLint basevertex)
{
    gl_draw_elements_common(mode, count, type, indices, basevertex);
}

static void glClearBufferfv_impl(GLenum buffer, GLint drawbuffer, const GLfloat* value)
{
    (void)drawbuffer;
    if (!value)
        return;
    if (buffer == 0x1800u /* GL_COLOR */)
    {
        glClearColor(value[0], value[1], value[2], value[3]);
        glClear(GL_COLOR_BUFFER_BIT);
    }
    else if (buffer == 0x1801u /* GL_DEPTH */)
    {
        glClearDepth((GLclampd)value[0]);
        glClear(GL_DEPTH_BUFFER_BIT);
    }
}

static GLuint glGetUniformBlockIndex_impl(GLuint program, const GLchar* name)
{
    (void)program;
    (void)name;
    return 0;
}

static void glGetIntegeri_v_impl(GLenum target, GLuint index, GLint* data)
{
    (void)index;
    glGetIntegerv(target, data);
}

static void glGetInteger64v_impl(GLenum pname, GLint64* data)
{
    if (!data)
        return;
    GLint tmp[4] = {0, 0, 0, 0};
    glGetIntegerv(pname, tmp);
    *data = (GLint64)tmp[0];
}

static void glGetInteger64i_v_impl(GLenum target, GLuint index, GLint64* data)
{
    (void)index;
    glGetInteger64v_impl(target, data);
}

static void glGetSynciv_impl(GLsync sync, GLenum pname, GLsizei count, GLsizei* length, GLint* values)
{
    (void)sync;
    if (length)
        *length = (count > 0) ? 1 : 0;
    if (values && count > 0)
        values[0] = (pname == 0x9114u /* GL_SYNC_STATUS */) ? 0x9119 /* GL_SIGNALED */ : 0;
}

static void glGetQueryObjecti64v_impl(GLuint id, GLenum pname, GLint64* params)
{
    (void)id;
    (void)pname;
    if (params)
        *params = 1;
}

static void glGetQueryObjectui64v_impl(GLuint id, GLenum pname, GLuint64* params)
{
    (void)id;
    (void)pname;
    if (params)
        *params = 1;
}

static void glGetQueryiv_impl(GLenum target, GLenum pname, GLint* params)
{
    (void)target;
    (void)pname;
    if (params)
        *params = 32;
}

static void glGetBufferParameteriv_impl(GLenum target, GLenum pname, GLint* params)
{
    (void)target;
    (void)pname;
    if (params)
        *params = 0;
}

static void glGetFramebufferAttachmentParameteriv_impl(GLenum target, GLenum att, GLenum pname, GLint* params)
{
    (void)target;
    (void)att;
    (void)pname;
    if (params)
        *params = 0;
}

static void glGetRenderbufferParameteriv_impl(GLenum target, GLenum pname, GLint* params)
{
    (void)target;
    (void)pname;
    if (params)
        *params = 0;
}

static void glGetActiveUniformBlockiv_impl(GLuint program, GLuint idx, GLenum pname, GLint* params)
{
    (void)program;
    (void)idx;
    if (!params)
        return;
    if (pname == 0x8A40u /* GL_UNIFORM_BLOCK_DATA_SIZE */)
        *params = 256;
    else
        *params = 0;
}

static void glGetActiveUniformBlockName_impl(GLuint program, GLuint idx, GLsizei bufSize, GLsizei* length,
                                             GLchar* uniformBlockName)
{
    (void)program;
    (void)idx;
    if (length)
        *length = 0;
    if (uniformBlockName && bufSize > 0)
        uniformBlockName[0] = '\0';
}

static void glGetActiveUniformsiv_impl(GLuint program, GLsizei count, const GLuint* indices, GLenum pname,
                                       GLint* params)
{
    (void)program;
    (void)indices;
    (void)pname;
    if (!params)
        return;
    for (GLsizei i = 0; i < count; ++i)
        params[i] = 0;
}

static void glGetUniformIndices_impl(GLuint program, GLsizei count, const GLchar* const* names, GLuint* indices)
{
    (void)program;
    (void)names;
    if (!indices)
        return;
    for (GLsizei i = 0; i < count; ++i)
        indices[i] = 0xFFFFFFFFu; /* GL_INVALID_INDEX */
}

static GLint glGetFragDataLocation_impl(GLuint program, const GLchar* name)
{
    (void)program;
    (void)name;
    return 0;
}

static void glGetProgramBinary_impl(GLuint program, GLsizei bufSize, GLsizei* length, GLenum* binaryFormat,
                                    void* binary)
{
    (void)program;
    (void)bufSize;
    (void)binary;
    if (length)
        *length = 0;
    if (binaryFormat)
        *binaryFormat = 0;
}

static void glGetAttachedShaders_impl(GLuint program, GLsizei maxCount, GLsizei* count, GLuint* shaders)
{
    (void)program;
    (void)maxCount;
    (void)shaders;
    if (count)
        *count = 0;
}

static void glGetShaderSource_impl(GLuint shader, GLsizei bufSize, GLsizei* length, GLchar* source)
{
    (void)shader;
    if (length)
        *length = 0;
    if (source && bufSize > 0)
        source[0] = '\0';
}

static void glGetUniform_zero(GLuint program, GLint location, GLint* params)
{
    (void)program;
    (void)location;
    if (params)
        *params = 0;
}

static void gl_void_nop(void) {}

static GLboolean gl_bool_true(void)
{
    return GL_TRUE;
}

/* --- wglGetProcAddress lookup table --- */

typedef struct
{
    const char* name;
    PROC fn;
} WglProcEntry;

static const WglProcEntry kWglProcs[] = {
    /* WGL extensions */
    {"wglCreateContextAttribsARB", (PROC)wglCreateContextAttribsARB_impl},
    {"wglChoosePixelFormatARB", (PROC)wglChoosePixelFormatARB_impl},
    {"wglGetPixelFormatAttribivARB", (PROC)wglGetPixelFormatAttribivARB_impl},
    {"wglGetPixelFormatAttribfvARB", (PROC)wglGetPixelFormatAttribfvARB_impl},
    {"wglGetExtensionsStringARB", (PROC)wglGetExtensionsStringARB_impl},
    {"wglGetExtensionsStringEXT", (PROC)wglGetExtensionsStringEXT_impl},
    {"wglSwapIntervalEXT", (PROC)wglSwapIntervalEXT_impl},
    {"wglGetSwapIntervalEXT", (PROC)wglGetSwapIntervalEXT_impl},
    /* VAO / VBO */
    {"glGenVertexArrays", (PROC)glGenVertexArrays_impl},
    {"glGenVertexArraysARB", (PROC)glGenVertexArrays_impl},
    {"glDeleteVertexArrays", (PROC)glDeleteVertexArrays_impl},
    {"glDeleteVertexArraysARB", (PROC)glDeleteVertexArrays_impl},
    {"glBindVertexArray", (PROC)glBindVertexArray_impl},
    {"glBindVertexArrayARB", (PROC)glBindVertexArray_impl},
    {"glIsVertexArray", (PROC)gl_bool_true},
    {"glGenBuffers", (PROC)glGenBuffers_impl},
    {"glGenBuffersARB", (PROC)glGenBuffers_impl},
    {"glDeleteBuffers", (PROC)glDeleteBuffers_impl},
    {"glDeleteBuffersARB", (PROC)glDeleteBuffers_impl},
    {"glBindBuffer", (PROC)glBindBuffer_impl},
    {"glBindBufferARB", (PROC)glBindBuffer_impl},
    {"glBufferData", (PROC)glBufferData_impl},
    {"glBufferDataARB", (PROC)glBufferData_impl},
    {"glBufferSubData", (PROC)glBufferSubData_impl},
    {"glBufferSubDataARB", (PROC)glBufferSubData_impl},
    {"glMapBuffer", (PROC)glMapBuffer_impl},
    {"glMapBufferARB", (PROC)glMapBuffer_impl},
    {"glMapBufferRange", (PROC)glMapBufferRange_impl},
    {"glUnmapBuffer", (PROC)glUnmapBuffer_impl},
    {"glUnmapBufferARB", (PROC)glUnmapBuffer_impl},
    {"glBindBufferBase", (PROC)gl_void_nop},
    {"glBindBufferRange", (PROC)gl_void_nop},
    {"glCopyBufferSubData", (PROC)gl_void_nop},
    /* Vertex attributes */
    {"glVertexAttribPointer", (PROC)glVertexAttribPointer_impl},
    {"glVertexAttribPointerARB", (PROC)glVertexAttribPointer_impl},
    {"glVertexAttribIPointer", (PROC)glVertexAttribIPointer_impl},
    {"glEnableVertexAttribArray", (PROC)glEnableVertexAttribArray_impl},
    {"glEnableVertexAttribArrayARB", (PROC)glEnableVertexAttribArray_impl},
    {"glDisableVertexAttribArray", (PROC)glDisableVertexAttribArray_impl},
    {"glDisableVertexAttribArrayARB", (PROC)glDisableVertexAttribArray_impl},
    {"glVertexAttribDivisor", (PROC)glVertexAttribDivisor_impl},
    {"glVertexAttribDivisorARB", (PROC)glVertexAttribDivisor_impl},
    {"glVertexAttrib4f", (PROC)glVertexAttrib4f_impl},
    {"glVertexAttrib4fv", (PROC)glVertexAttrib4fv_impl},
    /* Shaders & programs */
    {"glCreateShader", (PROC)glCreateShader_impl},
    {"glDeleteShader", (PROC)glDeleteShader_impl},
    {"glShaderSource", (PROC)glShaderSource_impl},
    {"glCompileShader", (PROC)glCompileShader_impl},
    {"glGetShaderiv", (PROC)glGetShaderiv_impl},
    {"glGetShaderInfoLog", (PROC)glGetShaderInfoLog_impl},
    {"glCreateProgram", (PROC)glCreateProgram_impl},
    {"glDeleteProgram", (PROC)glDeleteProgram_impl},
    {"glAttachShader", (PROC)glAttachShader_impl},
    {"glDetachShader", (PROC)glDetachShader_impl},
    {"glLinkProgram", (PROC)glLinkProgram_impl},
    {"glValidateProgram", (PROC)glValidateProgram_impl},
    {"glGetProgramiv", (PROC)glGetProgramiv_impl},
    {"glGetProgramInfoLog", (PROC)glGetProgramInfoLog_impl},
    {"glUseProgram", (PROC)glUseProgram_impl},
    {"glGetUniformLocation", (PROC)glGetUniformLocation_impl},
    {"glGetAttribLocation", (PROC)glGetAttribLocation_impl},
    {"glBindAttribLocation", (PROC)glBindAttribLocation_impl},
    {"glGetUniformBlockIndex", (PROC)glGetUniformBlockIndex_impl},
    {"glUniformBlockBinding", (PROC)gl_void_nop},
    {"glGetActiveUniform", (PROC)gl_void_nop},
    {"glGetActiveAttrib", (PROC)gl_void_nop},
    {"glBindFragDataLocation", (PROC)gl_void_nop},
    /* Uniforms */
    {"glUniform1i", (PROC)glUniform1i_impl},
    {"glUniform2i", (PROC)glUniform_nop},
    {"glUniform3i", (PROC)glUniform_nop},
    {"glUniform4i", (PROC)glUniform_nop},
    {"glUniform1ui", (PROC)glUniform_nop},
    {"glUniform1f", (PROC)glUniform_nop},
    {"glUniform2f", (PROC)glUniform_nop},
    {"glUniform3f", (PROC)glUniform3f_impl},
    {"glUniform4f", (PROC)glUniform4f_impl},
    {"glUniform1iv", (PROC)glUniform1iv_impl},
    {"glUniform2iv", (PROC)glUniform_nop},
    {"glUniform3iv", (PROC)glUniform_nop},
    {"glUniform4iv", (PROC)glUniform_nop},
    {"glUniform1fv", (PROC)glUniform_nop},
    {"glUniform2fv", (PROC)glUniform_nop},
    {"glUniform3fv", (PROC)glUniform3fv_impl},
    {"glUniform4fv", (PROC)glUniform4fv_impl},
    {"glUniformMatrix2fv", (PROC)glUniform_nop},
    {"glUniformMatrix3fv", (PROC)glUniform_nop},
    {"glUniformMatrix4fv", (PROC)glUniformMatrix4fv_impl},
    {"glTexParameteriv", (PROC)glTexParameteriv},
    /* Textures / Samplers */
    {"glActiveTexture", (PROC)glActiveTexture_impl},
    {"glActiveTextureARB", (PROC)glActiveTexture_impl},
    {"glGenerateMipmap", (PROC)gl_void_nop},
    {"glGenerateMipmapEXT", (PROC)gl_void_nop},
    {"glCompressedTexImage2D", (PROC)gl_void_nop},
    {"glCompressedTexSubImage2D", (PROC)gl_void_nop},
    {"glTexImage3D", (PROC)gl_void_nop},
    {"glTexSubImage3D", (PROC)gl_void_nop},
    {"glTexStorage2D", (PROC)gl_void_nop},
    {"glTexStorage3D", (PROC)gl_void_nop},
    {"glTexBuffer", (PROC)gl_void_nop},
    {"glGenSamplers", (PROC)glGenSamplers_impl},
    {"glDeleteSamplers", (PROC)gl_void_nop},
    {"glBindSampler", (PROC)gl_void_nop},
    {"glSamplerParameteri", (PROC)gl_void_nop},
    {"glSamplerParameterf", (PROC)gl_void_nop},
    {"glSamplerParameterfv", (PROC)gl_void_nop},
    /* Framebuffers / Renderbuffers */
    {"glGenFramebuffers", (PROC)glGenFramebuffers_impl},
    {"glGenFramebuffersEXT", (PROC)glGenFramebuffers_impl},
    {"glDeleteFramebuffers", (PROC)glDeleteFramebuffers_impl},
    {"glDeleteFramebuffersEXT", (PROC)glDeleteFramebuffers_impl},
    {"glBindFramebuffer", (PROC)glBindFramebuffer_impl},
    {"glBindFramebufferEXT", (PROC)glBindFramebuffer_impl},
    {"glFramebufferTexture2D", (PROC)glFramebufferTexture2D_impl},
    {"glFramebufferTexture2DEXT", (PROC)glFramebufferTexture2D_impl},
    {"glFramebufferTexture", (PROC)gl_void_nop},
    {"glFramebufferTextureLayer", (PROC)gl_void_nop},
    {"glFramebufferRenderbuffer", (PROC)glFramebufferRenderbuffer_impl},
    {"glFramebufferRenderbufferEXT", (PROC)glFramebufferRenderbuffer_impl},
    {"glCheckFramebufferStatus", (PROC)glCheckFramebufferStatus_impl},
    {"glCheckFramebufferStatusEXT", (PROC)glCheckFramebufferStatus_impl},
    {"glBlitFramebuffer", (PROC)glBlitFramebuffer_impl},
    {"glBlitFramebufferEXT", (PROC)glBlitFramebuffer_impl},
    {"glDrawBuffers", (PROC)glDrawBuffers_impl},
    {"glDrawBuffersARB", (PROC)glDrawBuffers_impl},
    {"glGenRenderbuffers", (PROC)glGenRenderbuffers_impl},
    {"glGenRenderbuffersEXT", (PROC)glGenRenderbuffers_impl},
    {"glDeleteRenderbuffers", (PROC)glDeleteRenderbuffers_impl},
    {"glDeleteRenderbuffersEXT", (PROC)glDeleteRenderbuffers_impl},
    {"glBindRenderbuffer", (PROC)glBindRenderbuffer_impl},
    {"glBindRenderbufferEXT", (PROC)glBindRenderbuffer_impl},
    {"glRenderbufferStorage", (PROC)glRenderbufferStorage_impl},
    {"glRenderbufferStorageEXT", (PROC)glRenderbufferStorage_impl},
    {"glRenderbufferStorageMultisample", (PROC)gl_void_nop},
    /* Blending, Instanced draws, Queries, Sync, Debug */
    {"glBlendFuncSeparate", (PROC)glBlendFuncSeparate_impl},
    {"glBlendFuncSeparateEXT", (PROC)glBlendFuncSeparate_impl},
    {"glBlendEquation", (PROC)glBlendEquation_impl},
    {"glBlendEquationSeparate", (PROC)glBlendEquationSeparate_impl},
    {"glBlendColor", (PROC)gl_void_nop},
    {"glDrawArraysInstanced", (PROC)glDrawArraysInstanced_impl},
    {"glDrawElementsInstanced", (PROC)glDrawElementsInstanced_impl},
    {"glDrawElementsBaseVertex", (PROC)glDrawElementsBaseVertex_impl},
    {"glDrawRangeElements", (PROC)gl_void_nop},
    {"glGenQueries", (PROC)glGenQueries_impl},
    {"glDeleteQueries", (PROC)gl_void_nop},
    {"glBeginQuery", (PROC)gl_void_nop},
    {"glEndQuery", (PROC)gl_void_nop},
    {"glGetQueryObjectuiv", (PROC)glGetQueryObjectuiv_impl},
    {"glGetQueryObjectiv", (PROC)glGetQueryObjectiv_impl},
    {"glFenceSync", (PROC)glFenceSync_impl},
    {"glDeleteSync", (PROC)gl_void_nop},
    {"glClientWaitSync", (PROC)glClientWaitSync_impl},
    {"glWaitSync", (PROC)gl_void_nop},
    {"glClearBufferfv", (PROC)glClearBufferfv_impl},
    {"glClearBufferiv", (PROC)gl_void_nop},
    {"glClearBufferuiv", (PROC)gl_void_nop},
    {"glClearBufferfi", (PROC)gl_void_nop},
    {"glGetStringi", (PROC)glGetStringi},
    {"glGetIntegeri_v", (PROC)glGetIntegeri_v_impl},
    {"glGetInternalformativ", (PROC)gl_void_nop},
    {"glDebugMessageCallback", (PROC)gl_void_nop},
    {"glDebugMessageCallbackARB", (PROC)gl_void_nop},
    {"glDebugMessageControl", (PROC)gl_void_nop},
    {"glObjectLabel", (PROC)gl_void_nop},
    {"glPushDebugGroup", (PROC)gl_void_nop},
    {"glPopDebugGroup", (PROC)gl_void_nop},
    /* OpenGL 3.3 Core completeness (Godot 4 GLES3 / GLAD) */
    {"glBeginTransformFeedback", (PROC)gl_void_nop},
    {"glEndTransformFeedback", (PROC)gl_void_nop},
    {"glTransformFeedbackVaryings", (PROC)gl_void_nop},
    {"glCompressedTexImage3D", (PROC)gl_void_nop},
    {"glCompressedTexSubImage3D", (PROC)gl_void_nop},
    {"glCopyTexImage2D", (PROC)gl_void_nop},
    {"glCopyTexSubImage2D", (PROC)glCopyTexSubImage2D},
    {"glCopyTexSubImage3D", (PROC)gl_void_nop},
    {"glTexImage2DMultisample", (PROC)gl_void_nop},
    {"glInvalidateFramebuffer", (PROC)gl_void_nop},
    {"glSampleCoverage", (PROC)gl_void_nop},
    {"glSamplerParameteriv", (PROC)gl_void_nop},
    {"glStencilFuncSeparate", (PROC)glStencilFuncSeparate_impl},
    {"glStencilMaskSeparate", (PROC)glStencilMaskSeparate_impl},
    {"glStencilOpSeparate", (PROC)glStencilOpSeparate_impl},
    {"glQueryCounter", (PROC)gl_void_nop},
    {"glProgramBinary", (PROC)gl_void_nop},
    {"glProgramParameteri", (PROC)gl_void_nop},
    {"glGetProgramBinary", (PROC)glGetProgramBinary_impl},
    {"glGetInteger64v", (PROC)glGetInteger64v_impl},
    {"glGetInteger64i_v", (PROC)glGetInteger64i_v_impl},
    {"glGetSynciv", (PROC)glGetSynciv_impl},
    {"glGetQueryObjecti64v", (PROC)glGetQueryObjecti64v_impl},
    {"glGetQueryObjectui64v", (PROC)glGetQueryObjectui64v_impl},
    {"glGetQueryiv", (PROC)glGetQueryiv_impl},
    {"glGetBufferParameteriv", (PROC)glGetBufferParameteriv_impl},
    {"glGetFramebufferAttachmentParameteriv", (PROC)glGetFramebufferAttachmentParameteriv_impl},
    {"glGetRenderbufferParameteriv", (PROC)glGetRenderbufferParameteriv_impl},
    {"glGetActiveUniformBlockiv", (PROC)glGetActiveUniformBlockiv_impl},
    {"glGetActiveUniformBlockName", (PROC)glGetActiveUniformBlockName_impl},
    {"glGetActiveUniformsiv", (PROC)glGetActiveUniformsiv_impl},
    {"glGetUniformIndices", (PROC)glGetUniformIndices_impl},
    {"glGetFragDataLocation", (PROC)glGetFragDataLocation_impl},
    {"glGetAttachedShaders", (PROC)glGetAttachedShaders_impl},
    {"glGetShaderSource", (PROC)glGetShaderSource_impl},
    {"glGetTexImage", (PROC)gl_void_nop},
    {"glGetTexLevelParameteriv", (PROC)glGetTexLevelParameteriv},
    {"glGetTexParameterfv", (PROC)glGetTexParameterfv},
    {"glGetTexParameteriv", (PROC)glGetTexParameteriv},
    {"glGetUniformfv", (PROC)glGetUniform_zero},
    {"glGetUniformiv", (PROC)glGetUniform_zero},
    {"glGetUniformuiv", (PROC)glGetUniform_zero},
    {"glIsBuffer", (PROC)gl_bool_true},
    {"glIsFramebuffer", (PROC)gl_bool_true},
    {"glIsProgram", (PROC)gl_bool_true},
    {"glIsQuery", (PROC)gl_bool_true},
    {"glIsRenderbuffer", (PROC)gl_bool_true},
    {"glIsSampler", (PROC)gl_bool_true},
    {"glIsShader", (PROC)gl_bool_true},
    {"glIsSync", (PROC)gl_bool_true},
    {"glUniform1uiv", (PROC)glUniform_nop},
    {"glUniform2ui", (PROC)glUniform_nop},
    {"glUniform2uiv", (PROC)glUniform_nop},
    {"glUniform3ui", (PROC)glUniform_nop},
    {"glUniform3uiv", (PROC)glUniform_nop},
    {"glUniform4ui", (PROC)glUniform_nop},
    {"glUniform4uiv", (PROC)glUniform_nop},
    {"glUniformMatrix2x3fv", (PROC)glUniform_nop},
    {"glUniformMatrix2x4fv", (PROC)glUniform_nop},
    {"glUniformMatrix3x2fv", (PROC)glUniform_nop},
    {"glUniformMatrix3x4fv", (PROC)glUniform_nop},
    {"glUniformMatrix4x2fv", (PROC)glUniform_nop},
    {"glUniformMatrix4x3fv", (PROC)glUniform_nop},
    {"glVertexAttrib1f", (PROC)gl_void_nop},
    {"glVertexAttrib2f", (PROC)gl_void_nop},
    {"glVertexAttrib3f", (PROC)gl_void_nop},
    {"glVertexAttribI4i", (PROC)gl_void_nop},
    {"glVertexAttribI4ui", (PROC)gl_void_nop},
    /* Core GL 1.1 fallbacks (some loaders ask wglGetProcAddress for core funcs too) */
    {"glClear", (PROC)glClear},
    {"glClearColor", (PROC)glClearColor},
    {"glClearDepth", (PROC)glClearDepth},
    {"glViewport", (PROC)glViewport},
    {"glScissor", (PROC)glScissor},
    {"glEnable", (PROC)glEnable},
    {"glDisable", (PROC)glDisable},
    {"glIsEnabled", (PROC)glIsEnabled},
    {"glGetError", (PROC)glGetError},
    {"glGetString", (PROC)glGetString},
    {"glGetIntegerv", (PROC)glGetIntegerv},
    {"glGetFloatv", (PROC)glGetFloatv},
    {"glGetBooleanv", (PROC)glGetBooleanv},
    {"glFlush", (PROC)glFlush},
    {"glFinish", (PROC)glFinish},
    {"glDrawArrays", (PROC)glDrawArrays},
    {"glDrawElements", (PROC)glDrawElements},
    {"glGenTextures", (PROC)glGenTextures},
    {"glDeleteTextures", (PROC)glDeleteTextures},
    {"glBindTexture", (PROC)glBindTexture},
    {"glTexImage2D", (PROC)glTexImage2D},
    {"glTexSubImage2D", (PROC)glTexSubImage2D},
    {"glTexParameteri", (PROC)glTexParameteri},
    {"glReadPixels", (PROC)glReadPixels},
    {"glPixelStorei", (PROC)glPixelStorei},
    {"glFrontFace", (PROC)glFrontFace},
    {"glCullFace", (PROC)glCullFace},
    {"glDepthFunc", (PROC)glDepthFunc},
    {"glDepthMask", (PROC)glDepthMask},
    {"glStencilFunc", (PROC)glStencilFunc},
    {"glStencilOp", (PROC)glStencilOp},
    {"glStencilMask", (PROC)glStencilMask},
    {"glClearStencil", (PROC)glClearStencil},
    {"glColorMask", (PROC)glColorMask},
    {"glBlendFunc", (PROC)glBlendFunc},
};

__declspec(dllexport) PROC wglGetProcAddress(const char* name)
{
    if (!name || !name[0])
        return NULL;
    const int n = (int)(sizeof(kWglProcs) / sizeof(kWglProcs[0]));
    for (int i = 0; i < n; ++i)
    {
        if (gl_streq(kWglProcs[i].name, name))
            return kWglProcs[i].fn;
    }
    return NULL;
}
