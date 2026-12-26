/*
 * userland/libs/dx_raster.h
 *
 * Header-only software rasterizer shared between the four DirectX
 * DLLs (d3d9, d3d11, d3d12, d3d2d). Sits beside dx_shared.h; each
 * DLL that needs to draw includes both:
 *
 *   #include "../dx_shared.h"
 *   #include "../dx_raster.h"
 *
 * Capabilities (all pure software, all targeting the BGRA8 row-major
 * DxBackBuffer that dx_shared.h owns):
 *
 *   - 2D triangle fill via the Pineda edge-function rasterizer with
 *     the top-left fill rule (matches what D3D11 / D3D12 specify so
 *     adjacent triangles don't double-shade their shared edge).
 *   - 2D line via Bresenham (with stroke-width via plot_stamp).
 *   - 3D vertex transform with a 4x4 row-major matrix, perspective
 *     divide, viewport mapping. No clipping in homogeneous space —
 *     vertices that go behind the near plane (w <= 0) drop the
 *     triangle.
 *   - Solid colour fill (one BGRA per triangle). Per-vertex colour
 *     interpolation (Gouraud) for the cases where the caller hands
 *     us 3 RGBA values.
 *   - 4x4 row-major matrix helpers (identity, multiply, perspective,
 *     orthographic) used by D3D9's SetTransform path and the D3D11
 *     constant-buffer view matrix.
 *
 * Deliberately NOT included:
 *   - Z-buffer (depth write/test). Adds a width*height*4 buffer per
 *     swap chain; v0 doesn't carry it. Triangles paint in submission
 *     order — fine for the single-mesh test apps, broken for any
 *     scene that relies on depth.
 *   - Texture sampling. The shared BGRA8 buffer is the only texture
 *     unit; samplers / SRVs are gated below the v0 cut-line.
 *   - Sub-pixel precision / anti-aliasing. Edge function works in
 *     integer pixel space, top-left rule rounds toward zero — good
 *     enough for the shaded-cube / textured-quad smoke tests.
 *
 * No dynamic allocation. Everything operates on caller-owned memory.
 */

#ifndef DUETOS_DX_RASTER_H
#define DUETOS_DX_RASTER_H

#include "dx_shared.h"
#include "dx_dxbc_vm.h"

#if defined(__clang__)
#define DXR_COLD __attribute__((noinline, minsize))
#define DXR_MAYBE_UNUSED __attribute__((unused))
#elif defined(__GNUC__)
#define DXR_COLD __attribute__((noinline))
#define DXR_MAYBE_UNUSED __attribute__((unused))
#else
#define DXR_COLD inline
#define DXR_MAYBE_UNUSED
#endif
#define DXR_HOT DXBC_HOT /* runs for every vertex or pixel: compiled for speed */

/* ---------------------------------------------------------------- *
 * Pixel write helpers                                              *
 * ---------------------------------------------------------------- */

static DX_NO_BUILTIN inline void dxr_plot(DxBackBuffer* bb, int x, int y, DWORD packed)
{
    if (!bb || !bb->pixels)
        return;
    if (x < 0 || y < 0 || x >= (int)bb->width || y >= (int)bb->height)
        return;
    ((DWORD*)bb->pixels)[y * (int)bb->width + x] = packed;
}

/* Pack a normalised (0..1) RGBA quad into BGRA8 for the back buffer. */
/* A colour component in 0..1 as one of 256 steps. Direct3D rounds to the
 * nearest and allows 0.6 of a step: the half is taken at 0.51, so that a value
 * which is a step, or half way between two, comes out the same whichever side
 * of it interpolation left the last bit on. Cutting instead made a flat 255
 * come out as 254 in some pixels. dx_bb_clear_rgba rounds the same way. */
static DX_NO_BUILTIN inline BYTE dxr_unorm8(float v)
{
    return (BYTE)(v * 255.f + 0.49f);
}

static DX_NO_BUILTIN inline DWORD dxr_pack_rgba(float r, float g, float b, float a)
{
    if (!(r > 0.f)) /* NaN too */
        r = 0.f;
    else if (r > 1.f)
        r = 1.f;
    if (!(g > 0.f))
        g = 0.f;
    else if (g > 1.f)
        g = 1.f;
    if (!(b > 0.f))
        b = 0.f;
    else if (b > 1.f)
        b = 1.f;
    if (!(a > 0.f))
        a = 0.f;
    else if (a > 1.f)
        a = 1.f;
    BYTE br = dxr_unorm8(r);
    BYTE bg = dxr_unorm8(g);
    BYTE bb_ = dxr_unorm8(b);
    BYTE ba = dxr_unorm8(a);
    return ((DWORD)ba << 24) | ((DWORD)br << 16) | ((DWORD)bg << 8) | (DWORD)bb_;
}

/* D3DCOLOR (0xAARRGGBB) → BGRA8 packed. Used by D3D9 + DDraw. */
static DX_NO_BUILTIN inline DWORD dxr_pack_d3dcolor(DWORD argb)
{
    BYTE a = (BYTE)((argb >> 24) & 0xFF);
    BYTE r = (BYTE)((argb >> 16) & 0xFF);
    BYTE g = (BYTE)((argb >> 8) & 0xFF);
    BYTE b = (BYTE)(argb & 0xFF);
    return ((DWORD)a << 24) | ((DWORD)r << 16) | ((DWORD)g << 8) | (DWORD)b;
}

/* ---------------------------------------------------------------- *
 * Lines (Bresenham + plot_stamp for stroke width)                  *
 * ---------------------------------------------------------------- */

static DX_NO_BUILTIN inline void dxr_stamp(DxBackBuffer* bb, int x, int y, int hw, DWORD packed)
{
    if (hw <= 0)
    {
        dxr_plot(bb, x, y, packed);
        return;
    }
    for (int dy = -hw; dy <= hw; ++dy)
        for (int dx_ = -hw; dx_ <= hw; ++dx_)
            dxr_plot(bb, x + dx_, y + dy, packed);
}

static DX_NO_BUILTIN inline void dxr_line(DxBackBuffer* bb, int x0, int y0, int x1, int y1, DWORD packed)
{
    int dx_ = x1 - x0, dy_ = y1 - y0;
    int sx = dx_ > 0 ? 1 : -1, sy = dy_ > 0 ? 1 : -1;
    if (dx_ < 0)
        dx_ = -dx_;
    if (dy_ < 0)
        dy_ = -dy_;
    int err = dx_ - dy_;
    int x = x0, y = y0, guard = 0;
    while (1)
    {
        dxr_plot(bb, x, y, packed);
        if (x == x1 && y == y1)
            break;
        if (++guard > 65536)
            break;
        int e2 = 2 * err;
        if (e2 > -dy_)
        {
            err -= dy_;
            x += sx;
        }
        if (e2 < dx_)
        {
            err += dx_;
            y += sy;
        }
    }
}

/* ---------------------------------------------------------------- *
 * Triangle rasterizer (Pineda edge function, top-left rule)        *
 *                                                                  *
 * D3D / OGL fill rule: a pixel is inside a triangle if all three   *
 * edge functions are >= 0 with strict inequality on edges that are *
 * neither top nor left. "Top edge" = horizontal edge above the     *
 * triangle. "Left edge" = goes "down" in screen-space (dy > 0).    *
 * ---------------------------------------------------------------- */

static DX_NO_BUILTIN inline long long dxr_edge(int ax, int ay, int bx, int by, int cx, int cy)
{
    return (long long)(bx - ax) * (long long)(cy - ay) - (long long)(by - ay) * (long long)(cx - ax);
}

/* True if the directed edge (a -> b) is a "top-left" edge under the
 * D3D fill rule. dy = b.y - a.y, dx = b.x - a.x. Top: dy == 0 and
 * dx < 0. Left: dy > 0. */
static DX_NO_BUILTIN inline int dxr_edge_is_top_left(int ax, int ay, int bx, int by)
{
    int dy = by - ay;
    int dx_ = bx - ax;
    if (dy == 0 && dx_ < 0)
        return 1;
    if (dy > 0)
        return 1;
    return 0;
}

/* Solid-color triangle fill into bb. Vertices are integer pixel
 * coords (post-viewport-mapped). Backface culling: a triangle whose
 * signed area is <= 0 in the framebuffer's top-down screen space is
 * dropped — which matches the default D3D cull mode (CCW front-face
 * with the typical camera). Apps that want CW front-faces should
 * swap the order of v1/v2 before calling. */
static DX_NO_BUILTIN inline void dxr_fill_tri(DxBackBuffer* bb, int x0, int y0, int x1, int y1, int x2, int y2,
                                              DWORD packed)
{
    if (!bb || !bb->pixels)
        return;
    /* Bounding box clipped to viewport. */
    int min_x = x0;
    if (x1 < min_x)
        min_x = x1;
    if (x2 < min_x)
        min_x = x2;
    int min_y = y0;
    if (y1 < min_y)
        min_y = y1;
    if (y2 < min_y)
        min_y = y2;
    int max_x = x0;
    if (x1 > max_x)
        max_x = x1;
    if (x2 > max_x)
        max_x = x2;
    int max_y = y0;
    if (y1 > max_y)
        max_y = y1;
    if (y2 > max_y)
        max_y = y2;
    if (min_x < 0)
        min_x = 0;
    if (min_y < 0)
        min_y = 0;
    if (max_x >= (int)bb->width)
        max_x = (int)bb->width - 1;
    if (max_y >= (int)bb->height)
        max_y = (int)bb->height - 1;
    if (min_x > max_x || min_y > max_y)
        return;

    /* Signed area of the triangle. <= 0 means back-facing or
     * degenerate; cull either way. */
    long long area = dxr_edge(x0, y0, x1, y1, x2, y2);
    if (area <= 0)
        return;

    /* Top-left fill bias: subtract 1 from the edge function on edges
     * that are neither top nor left, so the strict inequality "edge >
     * 0" matches D3D's spec without ever double-shading. */
    int bias0 = dxr_edge_is_top_left(x1, y1, x2, y2) ? 0 : -1;
    int bias1 = dxr_edge_is_top_left(x2, y2, x0, y0) ? 0 : -1;
    int bias2 = dxr_edge_is_top_left(x0, y0, x1, y1) ? 0 : -1;

    DWORD* px = (DWORD*)bb->pixels;
    UINT pitch = bb->width;

    for (int y = min_y; y <= max_y; ++y)
    {
        for (int x = min_x; x <= max_x; ++x)
        {
            long long w0 = dxr_edge(x1, y1, x2, y2, x, y) + bias0;
            long long w1 = dxr_edge(x2, y2, x0, y0, x, y) + bias1;
            long long w2 = dxr_edge(x0, y0, x1, y1, x, y) + bias2;
            if (w0 >= 0 && w1 >= 0 && w2 >= 0)
                px[y * pitch + x] = packed;
        }
    }
}

/* Gouraud-shaded triangle: per-vertex BGRA colours interpolated
 * across the triangle via barycentric weights. Same fill rule as
 * dxr_fill_tri. */
static DX_NO_BUILTIN inline void dxr_shade_tri(DxBackBuffer* bb, int x0, int y0, int x1, int y1, int x2, int y2,
                                               DWORD c0, DWORD c1, DWORD c2)
{
    if (!bb || !bb->pixels)
        return;
    int min_x = x0;
    if (x1 < min_x)
        min_x = x1;
    if (x2 < min_x)
        min_x = x2;
    int min_y = y0;
    if (y1 < min_y)
        min_y = y1;
    if (y2 < min_y)
        min_y = y2;
    int max_x = x0;
    if (x1 > max_x)
        max_x = x1;
    if (x2 > max_x)
        max_x = x2;
    int max_y = y0;
    if (y1 > max_y)
        max_y = y1;
    if (y2 > max_y)
        max_y = y2;
    if (min_x < 0)
        min_x = 0;
    if (min_y < 0)
        min_y = 0;
    if (max_x >= (int)bb->width)
        max_x = (int)bb->width - 1;
    if (max_y >= (int)bb->height)
        max_y = (int)bb->height - 1;
    if (min_x > max_x || min_y > max_y)
        return;

    long long area = dxr_edge(x0, y0, x1, y1, x2, y2);
    if (area <= 0)
        return;

    int bias0 = dxr_edge_is_top_left(x1, y1, x2, y2) ? 0 : -1;
    int bias1 = dxr_edge_is_top_left(x2, y2, x0, y0) ? 0 : -1;
    int bias2 = dxr_edge_is_top_left(x0, y0, x1, y1) ? 0 : -1;

    DWORD* px = (DWORD*)bb->pixels;
    UINT pitch = bb->width;

    BYTE a0 = (BYTE)((c0 >> 24) & 0xFF), r0 = (BYTE)((c0 >> 16) & 0xFF);
    BYTE g0 = (BYTE)((c0 >> 8) & 0xFF), b0 = (BYTE)(c0 & 0xFF);
    BYTE a1 = (BYTE)((c1 >> 24) & 0xFF), r1 = (BYTE)((c1 >> 16) & 0xFF);
    BYTE g1 = (BYTE)((c1 >> 8) & 0xFF), b1 = (BYTE)(c1 & 0xFF);
    BYTE a2 = (BYTE)((c2 >> 24) & 0xFF), r2 = (BYTE)((c2 >> 16) & 0xFF);
    BYTE g2 = (BYTE)((c2 >> 8) & 0xFF), b2 = (BYTE)(c2 & 0xFF);

    for (int y = min_y; y <= max_y; ++y)
    {
        for (int x = min_x; x <= max_x; ++x)
        {
            long long w0 = dxr_edge(x1, y1, x2, y2, x, y) + bias0;
            long long w1 = dxr_edge(x2, y2, x0, y0, x, y) + bias1;
            long long w2 = dxr_edge(x0, y0, x1, y1, x, y) + bias2;
            if (w0 < 0 || w1 < 0 || w2 < 0)
                continue;
            /* Normalise by the biased weight sum, not the raw area: the
             * top-left fill bias lowers a weight by 1 on non-top-left edges,
             * so dividing by `area` made every flat-coloured interior pixel
             * one step dark (0xFF -> 0xFE) and no exact-colour readback could
             * match. The sum is > 0 for any covered pixel (all weights >= 0
             * and at least one of them is positive when area > bias count). */
            long long inv = w0 + w1 + w2;
            if (inv <= 0)
                continue;
            long long rr = (w0 * r0 + w1 * r1 + w2 * r2) / inv;
            long long gg = (w0 * g0 + w1 * g1 + w2 * g2) / inv;
            long long bb_ = (w0 * b0 + w1 * b1 + w2 * b2) / inv;
            long long aa = (w0 * a0 + w1 * a1 + w2 * a2) / inv;
            DWORD packed =
                ((DWORD)(BYTE)aa << 24) | ((DWORD)(BYTE)rr << 16) | ((DWORD)(BYTE)gg << 8) | (DWORD)(BYTE)bb_;
            px[y * pitch + x] = packed;
        }
    }
}

/* Z-buffered Gouraud-shaded triangle for 3D rendering. Supports optional
 * backface culling (when cull_backface == 0, CW and CCW faces both render).
 * Uses bb->depth (allocated lazily via dx_bb_ensure_depth) for <= depth test. */
static DX_NO_BUILTIN inline void dxr_shade_tri_z(DxBackBuffer* bb, int x0, int y0, float z0, int x1, int y1, float z1,
                                                 int x2, int y2, float z2, DWORD c0, DWORD c1, DWORD c2,
                                                 int cull_backface)
{
    if (!bb || !bb->pixels)
        return;
    long long area = dxr_edge(x0, y0, x1, y1, x2, y2);
    if (area == 0)
        return;
    if (area < 0)
    {
        if (cull_backface)
            return;
        int tx = x1;
        x1 = x2;
        x2 = tx;
        int ty = y1;
        y1 = y2;
        y2 = ty;
        float tz = z1;
        z1 = z2;
        z2 = tz;
        DWORD tc = c1;
        c1 = c2;
        c2 = tc;
        area = -area;
    }

    int min_x = x0;
    if (x1 < min_x)
        min_x = x1;
    if (x2 < min_x)
        min_x = x2;
    int min_y = y0;
    if (y1 < min_y)
        min_y = y1;
    if (y2 < min_y)
        min_y = y2;
    int max_x = x0;
    if (x1 > max_x)
        max_x = x1;
    if (x2 > max_x)
        max_x = x2;
    int max_y = y0;
    if (y1 > max_y)
        max_y = y1;
    if (y2 > max_y)
        max_y = y2;
    if (min_x < 0)
        min_x = 0;
    if (min_y < 0)
        min_y = 0;
    if (max_x >= (int)bb->width)
        max_x = (int)bb->width - 1;
    if (max_y >= (int)bb->height)
        max_y = (int)bb->height - 1;
    if (min_x > max_x || min_y > max_y)
        return;

    int bias0 = dxr_edge_is_top_left(x1, y1, x2, y2) ? 0 : -1;
    int bias1 = dxr_edge_is_top_left(x2, y2, x0, y0) ? 0 : -1;
    int bias2 = dxr_edge_is_top_left(x0, y0, x1, y1) ? 0 : -1;

    DWORD* px = (DWORD*)bb->pixels;
    float* zbuf = bb->depth;
    UINT pitch = bb->width;
    float inv_area = 1.0f / (float)area;

    BYTE a0 = (BYTE)((c0 >> 24) & 0xFF), r0 = (BYTE)((c0 >> 16) & 0xFF);
    BYTE g0 = (BYTE)((c0 >> 8) & 0xFF), b0 = (BYTE)(c0 & 0xFF);
    BYTE a1 = (BYTE)((c1 >> 24) & 0xFF), r1 = (BYTE)((c1 >> 16) & 0xFF);
    BYTE g1 = (BYTE)((c1 >> 8) & 0xFF), b1 = (BYTE)(c1 & 0xFF);
    BYTE a2 = (BYTE)((c2 >> 24) & 0xFF), r2 = (BYTE)((c2 >> 16) & 0xFF);
    BYTE g2 = (BYTE)((c2 >> 8) & 0xFF), b2 = (BYTE)(c2 & 0xFF);

    for (int y = min_y; y <= max_y; ++y)
    {
        for (int x = min_x; x <= max_x; ++x)
        {
            long long w0 = dxr_edge(x1, y1, x2, y2, x, y) + bias0;
            long long w1 = dxr_edge(x2, y2, x0, y0, x, y) + bias1;
            long long w2 = dxr_edge(x0, y0, x1, y1, x, y) + bias2;
            if (w0 < 0 || w1 < 0 || w2 < 0)
                continue;
            UINT idx = (UINT)y * pitch + (UINT)x;
            if (zbuf)
            {
                float z = ((float)w0 * z0 + (float)w1 * z1 + (float)w2 * z2) * inv_area;
                if (z < 0.0f || z > 1.0f || z > zbuf[idx])
                    continue;
                zbuf[idx] = z;
            }
            long long rr = (w0 * r0 + w1 * r1 + w2 * r2) / area;
            long long gg = (w0 * g0 + w1 * g1 + w2 * g2) / area;
            long long bb_ = (w0 * b0 + w1 * b1 + w2 * b2) / area;
            long long aa = (w0 * a0 + w1 * a1 + w2 * a2) / area;
            DWORD packed =
                ((DWORD)(BYTE)aa << 24) | ((DWORD)(BYTE)rr << 16) | ((DWORD)(BYTE)gg << 8) | (DWORD)(BYTE)bb_;
            px[idx] = packed;
        }
    }
}

/* ---------------------------------------------------------------- *
 * 4x4 matrix math (row-major, D3D convention)                      *
 *                                                                  *
 * D3D row-major: position is a row vector, transformed by post-    *
 * multiplication: out = in * M. M[row][col] addressed as m[row*4+col].*
 * ---------------------------------------------------------------- */

typedef struct DxMat4
{
    float m[16];
} DxMat4;

typedef struct DxVec4
{
    float x, y, z, w;
} DxVec4;

static DX_NO_BUILTIN inline DxMat4 dxr_mat_identity(void)
{
    DxMat4 r;
    for (int i = 0; i < 16; ++i)
        r.m[i] = 0.f;
    r.m[0] = r.m[5] = r.m[10] = r.m[15] = 1.f;
    return r;
}

static DX_NO_BUILTIN inline DxMat4 dxr_mat_mul(const DxMat4* a, const DxMat4* b)
{
    DxMat4 r;
    for (int i = 0; i < 4; ++i)
    {
        for (int j = 0; j < 4; ++j)
        {
            float s = 0.f;
            for (int k = 0; k < 4; ++k)
                s += a->m[i * 4 + k] * b->m[k * 4 + j];
            r.m[i * 4 + j] = s;
        }
    }
    return r;
}

static DX_NO_BUILTIN inline DxVec4 dxr_vec_mul_mat(const DxVec4* v, const DxMat4* m)
{
    DxVec4 r;
    r.x = v->x * m->m[0] + v->y * m->m[4] + v->z * m->m[8] + v->w * m->m[12];
    r.y = v->x * m->m[1] + v->y * m->m[5] + v->z * m->m[9] + v->w * m->m[13];
    r.z = v->x * m->m[2] + v->y * m->m[6] + v->z * m->m[10] + v->w * m->m[14];
    r.w = v->x * m->m[3] + v->y * m->m[7] + v->z * m->m[11] + v->w * m->m[15];
    return r;
}

/* Column-major / DirectXMath-transposed multiply: out = M_col * v (dot of each row with v). */
static DX_NO_BUILTIN inline DxVec4 dxr_vec_mul_mat_col(const DxVec4* v, const DxMat4* m)
{
    DxVec4 r;
    r.x = m->m[0] * v->x + m->m[1] * v->y + m->m[2] * v->z + m->m[3] * v->w;
    r.y = m->m[4] * v->x + m->m[5] * v->y + m->m[6] * v->z + m->m[7] * v->w;
    r.z = m->m[8] * v->x + m->m[9] * v->y + m->m[10] * v->z + m->m[11] * v->w;
    r.w = m->m[12] * v->x + m->m[13] * v->y + m->m[14] * v->z + m->m[15] * v->w;
    return r;
}

/* Apply perspective divide + viewport mapping. Returns 0 if the
 * vertex is behind the near plane (w <= 0); the caller drops the
 * triangle. NDC is [-1, 1] in x/y; viewport maps that to the back
 * buffer's pixel grid (top-down screen space — y is flipped). */
static DX_NO_BUILTIN inline int dxr_project(const DxVec4* clip, int vp_x, int vp_y, int vp_w, int vp_h, int* out_x,
                                            int* out_y)
{
    if (clip->w <= 0.0001f && clip->w >= -0.0001f)
        return 0;
    float inv_w = 1.0f / clip->w;
    float ndc_x = clip->x * inv_w;
    float ndc_y = clip->y * inv_w;
    if (out_x)
        *out_x = vp_x + (int)((ndc_x * 0.5f + 0.5f) * (float)vp_w);
    if (out_y)
        *out_y = vp_y + (int)((1.0f - (ndc_y * 0.5f + 0.5f)) * (float)vp_h);
    return 1;
}

/* 3D perspective divide + viewport mapping with NDC depth [0, 1]. Drops w <= 0.0001. */
static DX_NO_BUILTIN inline int dxr_project_z(const DxVec4* clip, int vp_x, int vp_y, int vp_w, int vp_h, int* out_x,
                                              int* out_y, float* out_z)
{
    if (clip->w <= 0.0001f)
        return 0;
    float inv_w = 1.0f / clip->w;
    float ndc_x = clip->x * inv_w;
    float ndc_y = clip->y * inv_w;
    float ndc_z = clip->z * inv_w;
    if (ndc_x < -8.0f || ndc_x > 8.0f || ndc_y < -8.0f || ndc_y > 8.0f)
        return 0;
    if (out_x)
        *out_x = vp_x + (int)((ndc_x * 0.5f + 0.5f) * (float)vp_w);
    if (out_y)
        *out_y = vp_y + (int)((1.0f - (ndc_y * 0.5f + 0.5f)) * (float)vp_h);
    if (out_z)
        *out_z = ndc_z;
    return 1;
}

/* ---------------------------------------------------------------- *
 * Common vertex-input shapes                                       *
 *                                                                  *
 * D3D9 FVF / D3D11 input layouts come in many flavours. The two we *
 * cover are the ones every test app uses:                          *
 *   - position only (3 floats)                                     *
 *   - position + colour (3 floats + 4 floats RGBA)                 *
 *   - position + D3DCOLOR (3 floats + 1 DWORD ARGB)                *
 * dxr_read_pos_xyz reads 3 floats from a stride-bytes-apart array. *
 * ---------------------------------------------------------------- */

static DX_NO_BUILTIN inline void dxr_read_pos_xyz(const void* buf, UINT stride, UINT idx, float* out_xyz)
{
    const BYTE* p = (const BYTE*)buf + (SIZE_T)idx * stride;
    dx_memcpy(out_xyz, p, 12);
}

static DX_NO_BUILTIN inline DWORD dxr_read_color_d3d(const void* buf, UINT stride, UINT idx, UINT colour_offset)
{
    const BYTE* p = (const BYTE*)buf + (SIZE_T)idx * stride + colour_offset;
    DWORD argb;
    dx_memcpy(&argb, p, 4);
    return dxr_pack_d3dcolor(argb);
}

static DX_NO_BUILTIN inline DWORD dxr_read_color_rgba_f(const void* buf, UINT stride, UINT idx, UINT colour_offset)
{
    const BYTE* p = (const BYTE*)buf + (SIZE_T)idx * stride + colour_offset;
    float c[4];
    dx_memcpy(c, p, 16);
    return dxr_pack_rgba(c[0], c[1], c[2], c[3]);
}

/* ---------------------------------------------------------------- *
 * Wave 16 Programmable Pipeline Rasterizer                         *
 *                                                                  *
 * Perspective-correct barycentric interpolation, 32-bit float      *
 * Z-buffer with all 8 D3D11_COMPARISON_* modes + write mask,       *
 * configurable alpha blending, 2D texture sampling (SRV + Sampler),*
 * and real VS + PS dx_dxbc_vm execution.                           *
 * ---------------------------------------------------------------- */

#define DXR_CMP_NEVER 1u
#define DXR_CMP_LESS 2u
#define DXR_CMP_EQUAL 3u
#define DXR_CMP_LESS_EQUAL 4u
#define DXR_CMP_GREATER 5u
#define DXR_CMP_NOT_EQUAL 6u
#define DXR_CMP_GREATER_EQUAL 7u
#define DXR_CMP_ALWAYS 8u

#define DXR_BLEND_ZERO 1u
#define DXR_BLEND_ONE 2u
#define DXR_BLEND_SRC_COLOR 3u
#define DXR_BLEND_INV_SRC_COLOR 4u
#define DXR_BLEND_SRC_ALPHA 5u
#define DXR_BLEND_INV_SRC_ALPHA 6u
#define DXR_BLEND_DEST_ALPHA 7u
#define DXR_BLEND_INV_DEST_ALPHA 8u
#define DXR_BLEND_DEST_COLOR 9u
#define DXR_BLEND_INV_DEST_COLOR 10u
#define DXR_BLEND_SRC_ALPHA_SAT 11u
#define DXR_BLEND_BLEND_FACTOR 14u
#define DXR_BLEND_INV_BLEND_FACTOR 15u

#define DXR_BLEND_OP_ADD 1u
#define DXR_BLEND_OP_SUBTRACT 2u
#define DXR_BLEND_OP_REV_SUBTRACT 3u
#define DXR_BLEND_OP_MIN 4u
#define DXR_BLEND_OP_MAX 5u

#define DXR_STENCIL_OP_KEEP 1u
#define DXR_STENCIL_OP_ZERO 2u
#define DXR_STENCIL_OP_REPLACE 3u
#define DXR_STENCIL_OP_INCR_SAT 4u
#define DXR_STENCIL_OP_DECR_SAT 5u
#define DXR_STENCIL_OP_INVERT 6u
#define DXR_STENCIL_OP_INCR 7u
#define DXR_STENCIL_OP_DECR 8u

#define DXR_MAX_ATTRS 7u

typedef struct DxrDepthState
{
    BOOL enable;
    BOOL write_enable;
    UINT func; /* DXR_CMP_* (1..8; 0 defaults to DXR_CMP_LESS) */
} DxrDepthState;

typedef struct DxrStencilFaceOp
{
    UINT fail_op;       /* DXR_STENCIL_OP_* (0 defaults to KEEP) */
    UINT depth_fail_op; /* DXR_STENCIL_OP_* (0 defaults to KEEP) */
    UINT pass_op;       /* DXR_STENCIL_OP_* (0 defaults to KEEP) */
    UINT func;          /* DXR_CMP_* (0 defaults to ALWAYS) */
} DxrStencilFaceOp;

typedef struct DxrStencilState
{
    BOOL enable;
    BYTE read_mask;
    BYTE write_mask;
    BYTE ref;
    DxrStencilFaceOp front;
    DxrStencilFaceOp back;
} DxrStencilState;

typedef struct DxrBlendState
{
    BOOL enable;
    UINT src_blend;
    UINT dst_blend;
    UINT blend_op;
    UINT src_blend_alpha;
    UINT dst_blend_alpha;
    UINT blend_op_alpha;
    float blend_factor[4];
    BYTE write_mask;          /* 0 defaults to 0x0Fu (RGBA) unless write_mask_explicit */
    BYTE write_mask_explicit; /* nonzero: write_mask is honoured as-is, so 0 = no color writes */
} DxrBlendState;

typedef struct DxrPipelineState
{
    const DxbcProgram* vs;
    const DxbcProgram* ps;
    DxbcConstBuf vs_cb[DXBC_MAX_CB_SLOTS];
    DxbcConstBuf ps_cb[DXBC_MAX_CB_SLOTS];
    DxbcTexture2D ps_tex[DXBC_MAX_TEXTURES];
    DxbcSampler ps_samp[DXBC_MAX_SAMPLERS];
    DxrDepthState depth;
    DxrBlendState blend;
    int vp_x;
    int vp_y;
    int vp_w;
    int vp_h;
    BOOL vp_z_range; /* depth 0..1 is mapped to vp_min_z..vp_max_z, both in 0..1; off = left alone */
    float vp_min_z;
    float vp_max_z;
    int cull_mode; /* 0 = none, 1 = back, 2 = front */
    DxrStencilState stencil;
    BYTE* stencil_buf;
    UINT stencil_count;
    BOOL front_ccw;
    BOOL scissor_enable;
    int scissor_left;
    int scissor_top;
    int scissor_right;
    int scissor_bottom;
} DxrPipelineState;

/* One shaded vertex. The attributes are the output registers in order without
 * the position's own: a vertex shader may write SV_Position to any register, and
 * a pixel shader reads the register that the vertex shader wrote. */
typedef struct DxrShaderVert
{
    DxbcVec4 pos; /* clip-space SV_Position */
    DxbcVec4 attr[DXR_MAX_ATTRS];
    UINT attr_count;
    UINT pos_reg; /* the register `pos` came from */
} DxrShaderVert;

static DXR_MAYBE_UNUSED inline int dxr_depth_compare(float z, float ref, UINT func)
{
    if (func == 0u)
        func = DXR_CMP_LESS;
    switch (func)
    {
    case DXR_CMP_NEVER:
        return 0;
    case DXR_CMP_LESS:
        return z < ref;
    case DXR_CMP_EQUAL:
        return z == ref;
    case DXR_CMP_LESS_EQUAL:
        return z <= ref;
    case DXR_CMP_GREATER:
        return z > ref;
    case DXR_CMP_NOT_EQUAL:
        return z != ref;
    case DXR_CMP_GREATER_EQUAL:
        return z >= ref;
    case DXR_CMP_ALWAYS:
        return 1;
    default:
        return z <= ref;
    }
}

static DXR_MAYBE_UNUSED inline int dxr_stencil_compare(BYTE ref, BYTE buf_val, BYTE read_mask, UINT func)
{
    if (func == 0u)
        func = DXR_CMP_ALWAYS;
    UINT a = (UINT)(ref & read_mask);
    UINT b = (UINT)(buf_val & read_mask);
    switch (func)
    {
    case DXR_CMP_NEVER:
        return 0;
    case DXR_CMP_LESS:
        return a < b;
    case DXR_CMP_EQUAL:
        return a == b;
    case DXR_CMP_LESS_EQUAL:
        return a <= b;
    case DXR_CMP_GREATER:
        return a > b;
    case DXR_CMP_NOT_EQUAL:
        return a != b;
    case DXR_CMP_GREATER_EQUAL:
        return a >= b;
    case DXR_CMP_ALWAYS:
    default:
        return 1;
    }
}

static DXR_MAYBE_UNUSED inline BYTE dxr_stencil_apply_op(BYTE cur, BYTE ref, UINT op, BYTE write_mask)
{
    BYTE next = cur;
    switch (op)
    {
    case DXR_STENCIL_OP_ZERO:
        next = 0u;
        break;
    case DXR_STENCIL_OP_REPLACE:
        next = ref;
        break;
    case DXR_STENCIL_OP_INCR_SAT:
        next = (cur < 255u) ? (BYTE)(cur + 1u) : (BYTE)255u;
        break;
    case DXR_STENCIL_OP_DECR_SAT:
        next = (cur > 0u) ? (BYTE)(cur - 1u) : (BYTE)0u;
        break;
    case DXR_STENCIL_OP_INVERT:
        next = (BYTE)(~cur);
        break;
    case DXR_STENCIL_OP_INCR:
        next = (BYTE)((cur + 1u) & 0xFFu);
        break;
    case DXR_STENCIL_OP_DECR:
        next = (BYTE)((cur - 1u) & 0xFFu);
        break;
    case DXR_STENCIL_OP_KEEP:
    default:
        next = cur;
        break;
    }
    return (BYTE)((cur & (BYTE)(~write_mask)) | (next & write_mask));
}

static DXR_MAYBE_UNUSED inline DxbcVec4 dxr_sample_2d(const DxbcTexture2D* tex, const DxbcSampler* samp, float u,
                                                      float v)
{
    return dxbc_sample_2d(tex, samp, u, v);
}

static DXR_HOT DXR_MAYBE_UNUSED float dxr_blend_factor(UINT factor, float sc, float sa, float dc, float da, float bfc)
{
    switch (factor)
    {
    case DXR_BLEND_ZERO:
        return 0.0f;
    case DXR_BLEND_ONE:
        return 1.0f;
    case DXR_BLEND_SRC_COLOR:
        return sc;
    case DXR_BLEND_INV_SRC_COLOR:
        return 1.0f - sc;
    case DXR_BLEND_SRC_ALPHA:
        return sa;
    case DXR_BLEND_INV_SRC_ALPHA:
        return 1.0f - sa;
    case DXR_BLEND_DEST_ALPHA:
        return da;
    case DXR_BLEND_INV_DEST_ALPHA:
        return 1.0f - da;
    case DXR_BLEND_DEST_COLOR:
        return dc;
    case DXR_BLEND_INV_DEST_COLOR:
        return 1.0f - dc;
    case DXR_BLEND_SRC_ALPHA_SAT:
    {
        float inv_da = 1.0f - da;
        return (sa < inv_da) ? sa : inv_da;
    }
    case DXR_BLEND_BLEND_FACTOR:
        return dxbc_clamp01(bfc);
    case DXR_BLEND_INV_BLEND_FACTOR:
        return 1.0f - dxbc_clamp01(bfc);
    default:
        return 1.0f;
    }
}

static DXR_HOT DXR_MAYBE_UNUSED float dxr_blend_combine(UINT op, float a, float b)
{
    switch (op)
    {
    case DXR_BLEND_OP_SUBTRACT:
        return a - b;
    case DXR_BLEND_OP_REV_SUBTRACT:
        return b - a;
    case DXR_BLEND_OP_MIN:
        return a < b ? a : b;
    case DXR_BLEND_OP_MAX:
        return a > b ? a : b;
    case DXR_BLEND_OP_ADD:
    default:
        return a + b;
    }
}

static DXR_HOT DXR_MAYBE_UNUSED DWORD dxr_blend_rgba(const DxbcVec4* src, DWORD dst_bgra, const DxrBlendState* bs)
{
    float sr = dxbc_clamp01(src->c[0]);
    float sg = dxbc_clamp01(src->c[1]);
    float sb = dxbc_clamp01(src->c[2]);
    float sa = dxbc_clamp01(src->c[3]);
    BYTE wmask = (BYTE)0x0Fu;
    if (bs && (bs->write_mask_explicit || bs->write_mask != 0u))
        wmask = bs->write_mask;
    DWORD out_px;
    if (!bs || !bs->enable)
    {
        out_px = dxr_pack_rgba(sr, sg, sb, sa);
    }
    else
    {
        const float inv255 = 1.0f / 255.0f;
        float da = (float)((dst_bgra >> 24) & 0xFFu) * inv255;
        float dr = (float)((dst_bgra >> 16) & 0xFFu) * inv255;
        float dg = (float)((dst_bgra >> 8) & 0xFFu) * inv255;
        float db = (float)(dst_bgra & 0xFFu) * inv255;

        UINT sbf = bs->src_blend ? bs->src_blend : DXR_BLEND_SRC_ALPHA;
        UINT dbf = bs->dst_blend ? bs->dst_blend : DXR_BLEND_INV_SRC_ALPHA;
        UINT bop = bs->blend_op ? bs->blend_op : DXR_BLEND_OP_ADD;
        UINT sbfa = bs->src_blend_alpha ? bs->src_blend_alpha : DXR_BLEND_ONE;
        UINT dbfa = bs->dst_blend_alpha ? bs->dst_blend_alpha : DXR_BLEND_INV_SRC_ALPHA;
        UINT bopa = bs->blend_op_alpha ? bs->blend_op_alpha : DXR_BLEND_OP_ADD;

        float rr, rg, rb, ra;
        if (bop == DXR_BLEND_OP_MIN || bop == DXR_BLEND_OP_MAX)
        {
            /* D3D11 spec: MIN / MAX blend ops ignore blend factors. */
            rr = dxr_blend_combine(bop, sr, dr);
            rg = dxr_blend_combine(bop, sg, dg);
            rb = dxr_blend_combine(bop, sb, db);
        }
        else
        {
            rr = dxr_blend_combine(bop, sr * dxr_blend_factor(sbf, sr, sa, dr, da, bs->blend_factor[0]),
                                   dr * dxr_blend_factor(dbf, sr, sa, dr, da, bs->blend_factor[0]));
            rg = dxr_blend_combine(bop, sg * dxr_blend_factor(sbf, sg, sa, dg, da, bs->blend_factor[1]),
                                   dg * dxr_blend_factor(dbf, sg, sa, dg, da, bs->blend_factor[1]));
            rb = dxr_blend_combine(bop, sb * dxr_blend_factor(sbf, sb, sa, db, da, bs->blend_factor[2]),
                                   db * dxr_blend_factor(dbf, sb, sa, db, da, bs->blend_factor[2]));
        }
        if (bopa == DXR_BLEND_OP_MIN || bopa == DXR_BLEND_OP_MAX)
        {
            ra = dxr_blend_combine(bopa, sa, da);
        }
        else
        {
            ra = dxr_blend_combine(bopa, sa * dxr_blend_factor(sbfa, sa, sa, da, da, bs->blend_factor[3]),
                                   da * dxr_blend_factor(dbfa, sa, sa, da, da, bs->blend_factor[3]));
        }
        out_px = dxr_pack_rgba(rr, rg, rb, ra);
    }

    if ((wmask & 0x0Fu) != 0x0Fu)
    {
        DWORD keep = 0u;
        if ((wmask & 0x01u) == 0u)
            keep |= 0x00FF0000u; /* R */
        if ((wmask & 0x02u) == 0u)
            keep |= 0x0000FF00u; /* G */
        if ((wmask & 0x04u) == 0u)
            keep |= 0x000000FFu; /* B */
        if ((wmask & 0x08u) == 0u)
            keep |= 0xFF000000u; /* A */
        out_px = (dst_bgra & keep) | (out_px & ~keep);
    }
    return out_px;
}

static DXR_HOT DXR_MAYBE_UNUSED int dxr_run_vs(const DxrPipelineState* pipe, const DxbcVec4* inputs, UINT input_count,
                                               DxrShaderVert* out_v)
{
    if (!pipe || !out_v)
        return 0;
    dx_memzero(out_v, sizeof(*out_v));
    if (pipe->vs && pipe->vs->valid)
    {
        DxbcState st;
        dx_memzero(&st, sizeof(st));
        UINT n = input_count < DXBC_MAX_INPUTS ? input_count : DXBC_MAX_INPUTS;
        for (UINT i = 0u; i < n; ++i)
            st.v[i] = inputs[i];
        for (UINT i = 0u; i < DXBC_MAX_CB_SLOTS; ++i)
            st.cb[i] = pipe->vs_cb[i];
        DXBC_COUNT(g_dxbc_vs_runs);
        if (dxbc_exec(pipe->vs, &st) != DXBC_EXEC_OK)
            return 0;
        const UINT pos_reg = pipe->vs->position_out;
        if (pos_reg >= DXBC_MAX_OUTPUTS)
            return 0; // GAP: a position past output register 7 draws nothing — revisit with a larger register file.
        out_v->pos = st.o[pos_reg];
        out_v->pos_reg = pos_reg;
        UINT ac = pipe->vs->output_regs > 1u ? (pipe->vs->output_regs - 1u) : 2u;
        if (ac > DXR_MAX_ATTRS)
            ac = DXR_MAX_ATTRS;
        out_v->attr_count = ac;
        for (UINT i = 0u; i < ac; ++i)
            out_v->attr[i] = st.o[i < pos_reg ? i : i + 1u];
        return 1;
    }
    /* Pass-through when no VS bytecode is bound */
    if (input_count > 0u)
        out_v->pos = inputs[0];
    else
        out_v->pos.c[3] = 1.0f;
    UINT ac = input_count > 1u ? (input_count - 1u) : 0u;
    if (ac > DXR_MAX_ATTRS)
        ac = DXR_MAX_ATTRS;
    out_v->attr_count = ac;
    for (UINT i = 0u; i < ac; ++i)
        out_v->attr[i] = inputs[i + 1u];
    return 1;
}

static DXR_MAYBE_UNUSED inline float dxr_clip_dist(const DxrShaderVert* v, int plane)
{
    switch (plane)
    {
    case 0:
        return v->pos.c[3] - 0.001f;
    case 1:
        return v->pos.c[2];
    case 2:
        return v->pos.c[3] - v->pos.c[2];
    case 3:
        return v->pos.c[3] + v->pos.c[0];
    case 4:
        return v->pos.c[3] - v->pos.c[0];
    case 5:
        return v->pos.c[3] + v->pos.c[1];
    default:
        return v->pos.c[3] - v->pos.c[1];
    }
}

static DXR_COLD DXR_MAYBE_UNUSED int dxr_clip_shader_poly(const DxrShaderVert* in_v, int in_n, DxrShaderVert* out_v,
                                                          int plane)
{
    if (in_n <= 0)
        return 0;
    int out_n = 0;
    const DxrShaderVert* prev = &in_v[in_n - 1];
    float prev_d = dxr_clip_dist(prev, plane);
    for (int i = 0; i < in_n; ++i)
    {
        const DxrShaderVert* cur = &in_v[i];
        float cur_d = dxr_clip_dist(cur, plane);
        int prev_in = (prev_d >= 0.0f);
        int cur_in = (cur_d >= 0.0f);
        if (prev_in != cur_in && out_n < 12)
        {
            float denom = prev_d - cur_d;
            float t = (dxbc_fabsf(denom) > 1e-8f) ? dxbc_clamp01(prev_d / denom) : 0.0f;
            DxrShaderVert* iv = &out_v[out_n++];
            iv->attr_count = prev->attr_count;
            iv->pos_reg = prev->pos_reg;
            for (int k = 0; k < 4; ++k)
                iv->pos.c[k] = prev->pos.c[k] + t * (cur->pos.c[k] - prev->pos.c[k]);
            for (UINT a = 0u; a < prev->attr_count && a < DXR_MAX_ATTRS; ++a)
                for (int k = 0; k < 4; ++k)
                    iv->attr[a].c[k] = prev->attr[a].c[k] + t * (cur->attr[a].c[k] - prev->attr[a].c[k]);
        }
        if (cur_in && out_n < 12)
            dx_memcpy(&out_v[out_n++], cur, sizeof(DxrShaderVert));
        prev = cur;
        prev_d = cur_d;
    }
    return out_n;
}

static DXR_HOT DXR_MAYBE_UNUSED void dxr_raster_clipped_shader_tri(DxBackBuffer* bb, const DxrPipelineState* pipe,
                                                                   const DxrShaderVert* v0, const DxrShaderVert* v1,
                                                                   const DxrShaderVert* v2)
{
    if (!bb || !bb->pixels || !pipe)
        return;
    if (v0->pos.c[3] <= 0.0001f || v1->pos.c[3] <= 0.0001f || v2->pos.c[3] <= 0.0001f)
        return;

    float iw0 = 1.0f / v0->pos.c[3];
    float iw1 = 1.0f / v1->pos.c[3];
    float iw2 = 1.0f / v2->pos.c[3];

    float sx0 = (float)pipe->vp_x + (v0->pos.c[0] * iw0 * 0.5f + 0.5f) * (float)pipe->vp_w;
    float sy0 = (float)pipe->vp_y + (1.0f - (v0->pos.c[1] * iw0 * 0.5f + 0.5f)) * (float)pipe->vp_h;
    float sz0 = dxbc_clamp01(v0->pos.c[2] * iw0);

    float sx1 = (float)pipe->vp_x + (v1->pos.c[0] * iw1 * 0.5f + 0.5f) * (float)pipe->vp_w;
    float sy1 = (float)pipe->vp_y + (1.0f - (v1->pos.c[1] * iw1 * 0.5f + 0.5f)) * (float)pipe->vp_h;
    float sz1 = dxbc_clamp01(v1->pos.c[2] * iw1);

    float sx2 = (float)pipe->vp_x + (v2->pos.c[0] * iw2 * 0.5f + 0.5f) * (float)pipe->vp_w;
    float sy2 = (float)pipe->vp_y + (1.0f - (v2->pos.c[1] * iw2 * 0.5f + 0.5f)) * (float)pipe->vp_h;
    float sz2 = dxbc_clamp01(v2->pos.c[2] * iw2);
    if (pipe->vp_z_range)
    {
        const float span = pipe->vp_max_z - pipe->vp_min_z; /* negative turns the order round */
        sz0 = pipe->vp_min_z + sz0 * span;
        sz1 = pipe->vp_min_z + sz1 * span;
        sz2 = pipe->vp_min_z + sz2 * span;
    }

    const DxrShaderVert* pv0 = v0;
    const DxrShaderVert* pv1 = v1;
    const DxrShaderVert* pv2 = v2;

    float area = (sx1 - sx0) * (sy2 - sy0) - (sy1 - sy0) * (sx2 - sx0);
    if (area > -1e-4f && area < 1e-4f)
        return;
    int is_front = pipe->front_ccw ? (area < 0.0f) : (area > 0.0f);
    if (area < 0.0f)
    {
        if (pipe->cull_mode == 1)
            return;
        float tx = sx1;
        sx1 = sx2;
        sx2 = tx;
        float ty = sy1;
        sy1 = sy2;
        sy2 = ty;
        float tz = sz1;
        sz1 = sz2;
        sz2 = tz;
        float tiw = iw1;
        iw1 = iw2;
        iw2 = tiw;
        const DxrShaderVert* tp = pv1;
        pv1 = pv2;
        pv2 = tp;
        area = -area;
    }
    else if (pipe->cull_mode == 2)
    {
        return;
    }

    int min_x = (int)dxbc_floorf(sx0 < sx1 ? (sx0 < sx2 ? sx0 : sx2) : (sx1 < sx2 ? sx1 : sx2));
    int min_y = (int)dxbc_floorf(sy0 < sy1 ? (sy0 < sy2 ? sy0 : sy2) : (sy1 < sy2 ? sy1 : sy2));
    int max_x = (int)dxbc_ceilf(sx0 > sx1 ? (sx0 > sx2 ? sx0 : sx2) : (sx1 > sx2 ? sx1 : sx2));
    int max_y = (int)dxbc_ceilf(sy0 > sy1 ? (sy0 > sy2 ? sy0 : sy2) : (sy1 > sy2 ? sy1 : sy2));

    if (min_x < 0)
        min_x = 0;
    if (min_y < 0)
        min_y = 0;
    if (max_x >= (int)bb->width)
        max_x = (int)bb->width - 1;
    if (max_y >= (int)bb->height)
        max_y = (int)bb->height - 1;
    if (pipe->scissor_enable)
    {
        if (pipe->scissor_left > min_x)
            min_x = pipe->scissor_left;
        if (pipe->scissor_top > min_y)
            min_y = pipe->scissor_top;
        if (pipe->scissor_right - 1 < max_x)
            max_x = pipe->scissor_right - 1;
        if (pipe->scissor_bottom - 1 < max_y)
            max_y = pipe->scissor_bottom - 1;
    }
    if (min_x > max_x || min_y > max_y)
        return;

    float inv_area = 1.0f / area;
    DWORD* px = (DWORD*)bb->pixels;
    float* zbuf = pipe->depth.enable ? bb->depth : NULL;
    BYTE* sbuf = (pipe->stencil.enable && pipe->stencil_buf) ? pipe->stencil_buf : NULL;
    UINT sbuf_count = sbuf ? pipe->stencil_count : 0u;
    const DxrStencilFaceOp* sop = is_front ? &pipe->stencil.front : &pipe->stencil.back;
    UINT pitch = bb->width;
    UINT ac = pv0->attr_count;
    if (ac > DXR_MAX_ATTRS)
        ac = DXR_MAX_ATTRS;

    DxbcState ps_st;
    int has_ps = (pipe->ps && pipe->ps->valid) ? 1 : 0;
    /* Inputs are linked by register. The pixel's position goes where the pixel
     * shader's signature has it, else into the register the vertex shader used
     * for it, which nothing else fills. */
    const UINT pos_reg = pv0->pos_reg;
    const UINT ps_pos_reg = (has_ps && pipe->ps->position_in != DXBC_NO_REG) ? pipe->ps->position_in : pos_reg;
    if (has_ps)
    {
        dx_memzero(&ps_st, sizeof(ps_st));
        for (UINT i = 0u; i < DXBC_MAX_CB_SLOTS; ++i)
            ps_st.cb[i] = pipe->ps_cb[i];
        for (UINT i = 0u; i < DXBC_MAX_TEXTURES; ++i)
            ps_st.tex[i] = pipe->ps_tex[i];
        for (UINT i = 0u; i < DXBC_MAX_SAMPLERS; ++i)
            ps_st.samp[i] = pipe->ps_samp[i];
    }

    /* Direct3D top-left fill rule (area > 0 = CW in Y-down screen space):
     * include boundary pixels (e == 0) only on top (dy == 0 && dx > 0) or
     * left (dy < 0) edges so shared quad diagonals are never double-blended. */
    const int tl0 = ((sy2 < sy1) || (sy2 == sy1 && sx2 > sx1)) ? 1 : 0;
    const int tl1 = ((sy0 < sy2) || (sy0 == sy2 && sx0 > sx2)) ? 1 : 0;
    const int tl2 = ((sy1 < sy0) || (sy1 == sy0 && sx1 > sx0)) ? 1 : 0;

    for (int y = min_y; y <= max_y; ++y)
    {
        float py = (float)y + 0.5f;
        UINT row_idx = (UINT)y * pitch;
        for (int x = min_x; x <= max_x; ++x)
        {
            float px_f = (float)x + 0.5f;
            float e0 = (sx1 - px_f) * (sy2 - py) - (sy1 - py) * (sx2 - px_f);
            float e1 = (sx2 - px_f) * (sy0 - py) - (sy2 - py) * (sx0 - px_f);
            float e2 = (sx0 - px_f) * (sy1 - py) - (sy0 - py) * (sx1 - px_f);
            if (e0 < 0.0f || e1 < 0.0f || e2 < 0.0f)
                continue;
            if ((e0 == 0.0f && !tl0) || (e1 == 0.0f && !tl1) || (e2 == 0.0f && !tl2))
                continue;

            float b0 = e0 * inv_area;
            float b1 = e1 * inv_area;
            float b2 = e2 * inv_area;
            float z = b0 * sz0 + b1 * sz1 + b2 * sz2;

            UINT idx = row_idx + (UINT)x;
            int has_s = (sbuf && idx < sbuf_count) ? 1 : 0;
            if (has_s)
            {
                if (!dxr_stencil_compare(pipe->stencil.ref, sbuf[idx], pipe->stencil.read_mask, sop->func))
                {
                    sbuf[idx] =
                        dxr_stencil_apply_op(sbuf[idx], pipe->stencil.ref, sop->fail_op, pipe->stencil.write_mask);
                    continue;
                }
            }
            if (zbuf && !dxr_depth_compare(z, zbuf[idx], pipe->depth.func))
            {
                if (has_s)
                {
                    sbuf[idx] = dxr_stencil_apply_op(sbuf[idx], pipe->stencil.ref, sop->depth_fail_op,
                                                     pipe->stencil.write_mask);
                }
                continue;
            }

            float pw0 = b0 * iw0;
            float pw1 = b1 * iw1;
            float pw2 = b2 * iw2;
            float pw_sum = pw0 + pw1 + pw2;
            float inv_pw = (pw_sum > 1e-12f) ? (1.0f / pw_sum) : 1.0f;

            DxbcVec4 out_col = {{1.0f, 1.0f, 1.0f, 1.0f}};
            if (has_ps)
            {
                for (UINT a = 0u; a < ac; ++a)
                {
                    DxbcVec4* in = &ps_st.v[a < pos_reg ? a : a + 1u];
                    for (int k = 0; k < 4; ++k)
                        in->c[k] =
                            (pw0 * pv0->attr[a].c[k] + pw1 * pv1->attr[a].c[k] + pw2 * pv2->attr[a].c[k]) * inv_pw;
                }
                ps_st.v[ps_pos_reg].c[0] = px_f;
                ps_st.v[ps_pos_reg].c[1] = py;
                ps_st.v[ps_pos_reg].c[2] = z;
                ps_st.v[ps_pos_reg].c[3] = pw_sum;
                if (dxbc_exec(pipe->ps, &ps_st) != DXBC_EXEC_OK || ps_st.discarded)
                    continue;
                out_col = ps_st.o[0];
            }
            else
            {
                if (ac > 0u)
                {
                    for (int k = 0; k < 4; ++k)
                        out_col.c[k] =
                            (pw0 * pv0->attr[0].c[k] + pw1 * pv1->attr[0].c[k] + pw2 * pv2->attr[0].c[k]) * inv_pw;
                }
                if (pipe->ps_tex[0].pixels && ac > 1u)
                {
                    float u = (pw0 * pv0->attr[1].c[0] + pw1 * pv1->attr[1].c[0] + pw2 * pv2->attr[1].c[0]) * inv_pw;
                    float v = (pw0 * pv0->attr[1].c[1] + pw1 * pv1->attr[1].c[1] + pw2 * pv2->attr[1].c[1]) * inv_pw;
                    DxbcVec4 tc = dxbc_sample_2d(&pipe->ps_tex[0], &pipe->ps_samp[0], u, v);
                    for (int k = 0; k < 4; ++k)
                        out_col.c[k] *= tc.c[k];
                }
            }

            if (has_s)
            {
                sbuf[idx] = dxr_stencil_apply_op(sbuf[idx], pipe->stencil.ref, sop->pass_op, pipe->stencil.write_mask);
            }
            if (zbuf && pipe->depth.write_enable)
                zbuf[idx] = z;
            px[idx] = dxr_blend_rgba(&out_col, px[idx], &pipe->blend);
        }
    }
}

static DXR_COLD DXR_MAYBE_UNUSED void dxr_raster_shader_tri(DxBackBuffer* bb, const DxrPipelineState* pipe,
                                                            const DxrShaderVert* a, const DxrShaderVert* b,
                                                            const DxrShaderVert* c)
{
    if (!bb || !bb->pixels || !pipe || !a || !b || !c)
        return;
    /* A position that is no number has no place on the target, and the
     * conversions to pixel rows below are not defined for one. */
    for (int k = 0; k < 4; ++k)
    {
        if (!dxbc_isfinite(a->pos.c[k]) || !dxbc_isfinite(b->pos.c[k]) || !dxbc_isfinite(c->pos.c[k]))
            return;
    }
    /* Trivial frustum reject */
    if ((a->pos.c[3] <= 0.001f && b->pos.c[3] <= 0.001f && c->pos.c[3] <= 0.001f) ||
        (a->pos.c[2] < 0.0f && b->pos.c[2] < 0.0f && c->pos.c[2] < 0.0f) ||
        (a->pos.c[2] > a->pos.c[3] && b->pos.c[2] > b->pos.c[3] && c->pos.c[2] > c->pos.c[3]))
        return;

    int inside = (a->pos.c[3] > 0.001f && b->pos.c[3] > 0.001f && c->pos.c[3] > 0.001f && a->pos.c[2] >= 0.0f &&
                  b->pos.c[2] >= 0.0f && c->pos.c[2] >= 0.0f && a->pos.c[2] <= a->pos.c[3] &&
                  b->pos.c[2] <= b->pos.c[3] && c->pos.c[2] <= c->pos.c[3] && a->pos.c[0] >= -a->pos.c[3] &&
                  b->pos.c[0] >= -b->pos.c[3] && c->pos.c[0] >= -c->pos.c[3] && a->pos.c[0] <= a->pos.c[3] &&
                  b->pos.c[0] <= b->pos.c[3] && c->pos.c[0] <= c->pos.c[3] && a->pos.c[1] >= -a->pos.c[3] &&
                  b->pos.c[1] >= -b->pos.c[3] && c->pos.c[1] >= -c->pos.c[3] && a->pos.c[1] <= a->pos.c[3] &&
                  b->pos.c[1] <= b->pos.c[3] && c->pos.c[1] <= c->pos.c[3]);
    if (inside)
    {
        dxr_raster_clipped_shader_tri(bb, pipe, a, b, c);
        return;
    }

    DxrShaderVert buf_a[12];
    DxrShaderVert buf_b[12];
    dx_memcpy(&buf_a[0], a, sizeof(DxrShaderVert));
    dx_memcpy(&buf_a[1], b, sizeof(DxrShaderVert));
    dx_memcpy(&buf_a[2], c, sizeof(DxrShaderVert));
    int n = 3;
    const DxrShaderVert* src = buf_a;
    DxrShaderVert* dst = buf_b;
    for (int p = 0; p < 7 && n >= 3; ++p)
    {
        n = dxr_clip_shader_poly(src, n, dst, p);
        const DxrShaderVert* tmp_s = dst;
        dst = (dst == buf_b) ? buf_a : buf_b;
        src = tmp_s;
    }
    for (int i = 1; i + 1 < n; ++i)
        dxr_raster_clipped_shader_tri(bb, pipe, &src[0], &src[i], &src[i + 1]);
}

#endif /* DUETOS_DX_RASTER_H */
