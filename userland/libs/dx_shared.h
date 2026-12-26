/*
 * userland/libs/dx_shared.h
 *
 * Freestanding shared header for the four DirectX DLLs that
 * make up DuetOS's DirectX v0 (d3d9, d3d11, d3d12, dxgi).
 *
 * Each DLL is built independently by tools/build/build-stub-dll.sh
 * with no include path; this header lives one directory up so
 * a `#include "../dx_shared.h"` in each .c file picks it up.
 *
 * Contents:
 *   - Win32 type aliases (DWORD, HRESULT, ...)
 *   - HRESULT codes
 *   - GUID type + comparison helper
 *   - Heap / window / blit syscall wrappers (int 0x80)
 *   - Byte-loop memcpy / memset / memcmp (no-builtin) helpers
 *   - "ok" stub trio (HRESULT/UINT/void) used to fill cold
 *     vtable slots that we don't (yet) implement
 *   - The shared back-buffer descriptor that swap chains in
 *     all four DLLs use, so Present always BitBlts the same
 *     pixel layout (BGRA8, row-major, no padding)
 */

#ifndef DUETOS_DX_SHARED_H
#define DUETOS_DX_SHARED_H

/* MSVC PE link-time marker: any TU that uses floating-point ops
 * has to define `_fltused`. Each DX DLL is a single .c file that
 * includes this header exactly once, so putting the definition
 * here keeps all four DLLs one symbol per image. */
__attribute__((used)) int _fltused = 0;

/* ---------------------------------------------------------------- *
 * Type aliases                                                     *
 * ---------------------------------------------------------------- */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef unsigned long long UINT64;
typedef unsigned int UINT;
typedef unsigned long ULONG;
typedef long LONG;
typedef int INT;
typedef int BOOL;
typedef int HRESULT_; /* internal use; HRESULT below */
typedef unsigned long HRESULT;
typedef unsigned long long SIZE_T;
typedef long long SSIZE_T;
typedef void* HWND;
typedef void* HANDLE;
typedef void* HMODULE;
typedef unsigned long long ULONGLONG;
typedef long long LONGLONG;
typedef unsigned int UINT32;
typedef unsigned long long UINT64_T;

#ifndef NULL
#define NULL ((void*)0)
#endif

/* ---------------------------------------------------------------- *
 * HRESULT codes                                                    *
 * ---------------------------------------------------------------- */

#define DX_S_OK ((HRESULT)0x00000000UL)
#define DX_S_FALSE ((HRESULT)0x00000001UL)
#define DX_E_FAIL ((HRESULT)0x80004005UL)
#define DX_E_NOTIMPL ((HRESULT)0x80004001UL)
#define DX_E_NOINTERFACE ((HRESULT)0x80004002UL)
#define DX_E_POINTER ((HRESULT)0x80004003UL)
#define DX_E_INVALIDARG ((HRESULT)0x80070057UL)
#define DX_E_OUTOFMEMORY ((HRESULT)0x8007000EUL)
#define DXGI_ERROR_NOT_FOUND ((HRESULT)0x887A0002UL)
#define DXGI_ERROR_INVALID_CALL ((HRESULT)0x887A0001UL)

/* ---------------------------------------------------------------- *
 * GUIDs                                                            *
 * ---------------------------------------------------------------- */

typedef struct DxGuid
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} DxGuid;

typedef const DxGuid* REFIID;

// Keep the byte loops below from being turned back into memset/memcpy calls
// (the DLLs link no libc). Clang spells this no_builtin; GCC (the host-test
// compiler) ignores that attribute with a -Werror=attributes warning, so it
// gets the equivalent loop-pattern switch instead.
#if defined(__clang__)
#define DX_NO_BUILTIN __attribute__((no_builtin("memset", "memcpy", "memcmp", "memmove")))
#elif defined(__GNUC__)
#define DX_NO_BUILTIN __attribute__((optimize("no-tree-loop-distribute-patterns")))
#else
#define DX_NO_BUILTIN
#endif

static DX_NO_BUILTIN inline void dx_memzero(void* p, SIZE_T n)
{
    BYTE* d = (BYTE*)p;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = 0;
}

static DX_NO_BUILTIN inline void dx_memset(void* p, int v, SIZE_T n)
{
    BYTE* d = (BYTE*)p;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = (BYTE)v;
}

static DX_NO_BUILTIN inline void dx_memcpy(void* dst, const void* src, SIZE_T n)
{
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    for (SIZE_T i = 0; i < n; ++i)
        d[i] = s[i];
}

static DX_NO_BUILTIN inline int dx_guid_eq(const DxGuid* a, const DxGuid* b)
{
    if (!a || !b)
        return 0;
    const BYTE* x = (const BYTE*)a;
    const BYTE* y = (const BYTE*)b;
    for (int i = 0; i < 16; ++i)
        if (x[i] != y[i])
            return 0;
    return 1;
}

/* IUnknown's IID — every COM interface must respond to this in
 * QueryInterface. Value: {00000000-0000-0000-C000-000000000046}. */
static const DxGuid kIID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

/* ---------------------------------------------------------------- *
 * Native syscall wrappers                                          *
 *                                                                  *
 * DuetOS native syscall ABI:                                       *
 *   int 0x80                                                       *
 *   rax = number, rdi/rsi/rdx/r10/r8/r9 = args                     *
 *   rax = return                                                   *
 *                                                                  *
 * MSVC x64 calling convention (this DLL's ABI) → translation       *
 * happens in the inline asm constraint string.                     *
 * ---------------------------------------------------------------- */

/* Window client geometry, as SYS_WIN_GET_RECT fills it. */
typedef struct DxRect
{
    LONG left, top, right, bottom;
} DxRect;

#ifdef DUETOS_DX_HOST_SYSCALLS
/* A host test runs the real DLL code and supplies the kernel side itself
 * (tests/host/dx_host_env.h). Never defined in a DLL build. */
static void* dx_heap_alloc(SIZE_T n);
static void dx_heap_free(void* p);
static void* dx_valloc(SIZE_T n);
static void dx_vfree(void* p);
static void dx_dbg(const char* s);
static void dx_gfx_trace(int kind);
static int dx_event_set(HANDLE h);
static void dx_sleep_ms(DWORD ms);
static int dx_win_get_rect(HWND hwnd, DxRect* out);
static int dx_gdi_bitblt(HWND hwnd, int dst_x, int dst_y, int w, int h, const void* px);
#else

/* SYS_HEAP_ALLOC = 11 */
static inline void* dx_heap_alloc(SIZE_T n)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)n) : "memory");
    return (void*)rv;
}

/* SYS_HEAP_FREE = 12 */
static inline void dx_heap_free(void* p)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)(unsigned long long)p)
                     : "memory");
    (void)discard;
}

/* SYS_VIRTUAL_ALLOC = 199: rdi=size, rsi=MEM_RESERVE|MEM_COMMIT (0x3000),
 * rdx=PAGE_READWRITE (0x04), r10=hint (0). Keeps multi-MiB back buffers and
 * depth buffers off the 64 MiB default Win32 heap and returns pages cleanly
 * on SYS_VIRTUAL_FREE. */
static inline void* dx_valloc(SIZE_T n)
{
    register long long r10_hint __asm__("r10") = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)199) /* SYS_VIRTUAL_ALLOC */, "D"((long long)n), "S"((long long)0x3000),
                       "d"((long long)0x04), "r"(r10_hint)
                     : "memory");
    return (void*)rv;
}

/* SYS_VIRTUAL_FREE = 200: rdi=base_va, rsi=0, rdx=MEM_RELEASE (0x8000). */
static inline void dx_vfree(void* p)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)200) /* SYS_VIRTUAL_FREE */, "D"((long long)(unsigned long long)p),
                       "S"((long long)0), "d"((long long)0x8000)
                     : "memory");
    (void)discard;
}

/* SYS_DEBUG_PRINT = 46 — short trace string. */
static inline void dx_dbg(const char* s)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)46) /* SYS_DEBUG_PRINT */, "D"((long long)(unsigned long long)s)
                     : "memory");
    (void)discard;
}

/* SYS_GFX_D3D_STUB = 101 — bumps the graphics ICD's per-API
 * counter so the `gfx` shell command can see how many times this
 * DLL was entered. kind: 1=D3D11, 2=D3D12, 3=DXGI, 4=D3D9. */
static inline void dx_gfx_trace(int kind)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)101) /* SYS_GFX_D3D_STUB */, "D"((long long)kind)
                     : "memory");
    (void)discard;
}

/* SYS_EVENT_SET = 31 — signal a kernel event handle (the syscall behind
 * kernel32!SetEvent; rdi = handle, rax = 0 on success). Used by D3D12
 * ID3D12Fence::SetEventOnCompletion. */
static inline int dx_event_set(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)h) : "memory");
    return rv == 0;
}

/* SYS_SLEEP_MS = 19 — block the calling thread for `ms` milliseconds. */
static inline void dx_sleep_ms(DWORD ms)
{
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)ms)
                     : "memory");
    (void)discard;
}

/* SYS_WIN_GET_RECT = 70 — read window client geometry into a user RECT
 * { i32 left, top, right, bottom }. rdi = hwnd, rsi = selector (1 = client
 * rect), rdx = user RECT*. Returns 1 on success. */
static inline int dx_win_get_rect(HWND hwnd, DxRect* out)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)70) /* SYS_WIN_GET_RECT */, "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)1), "d"((long long)(unsigned long long)out)
                     : "memory");
    return (int)rv;
}

/* SYS_GDI_BITBLT = 102 — push BGRA8 pixel buffer onto a window's
 * compositor display list. Pixels are copied in immediately. */
static inline int dx_gdi_bitblt(HWND hwnd, int dst_x, int dst_y, int w, int h, const void* px)
{
    register long long r10 __asm__("r10") = (long long)w;
    register long long r8 __asm__("r8") = (long long)h;
    register long long r9 __asm__("r9") = (long long)(unsigned long long)px;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)102) /* SYS_GDI_BITBLT */, "D"((long long)(unsigned long long)hwnd),
                       "S"((long long)dst_x), "d"((long long)dst_y), "r"(r10), "r"(r8), "r"(r9)
                     : "memory");
    return (int)rv;
}

#endif /* DUETOS_DX_HOST_SYSCALLS */

/* ---------------------------------------------------------------- *
 * Cold-vtable stubs                                                *
 *                                                                  *
 * COM vtables are dense arrays of function pointers. Many real DX  *
 * methods we don't yet implement still need a slot filled — apps  *
 * crash if they call into a NULL slot. These three stubs cover    *
 * every return type in the DX surface: HRESULT, UINT, void.       *
 *                                                                  *
 * The MSVC x64 ABI puts `this` in rcx and ignores extra slots, so *
 * a `(void* self)` stub safely binds to any vtable slot of its    *
 * return type (caller args land in rdx/r8/r9 and on the stack and *
 * are simply unread).                                             *
 * ---------------------------------------------------------------- */

/* Generic vtable-slot stubs. v0 contracts:
 *
 * - dx_stub_hresult: returns DX_S_OK. Bound to every COM vtable
 *   slot in d3d9/d3d11/d3d12/dxgi/d2d1/dwrite where v0 doesn't
 *   yet implement the method. Returning S_OK rather than the
 *   historical E_NOTIMPL keeps callers' `if (FAILED(hr)) bail;`
 *   paths inactive — they proceed believing the call succeeded.
 *   Methods that mutate out-pointer state through additional
 *   args (rdx onwards) don't write anything; callers that
 *   initialise their out** to NULL before the call see a clean
 *   "success but no object" return and either work (the result
 *   is optional) or NULL-check-and-bail.
 * - dx_stub_uint: returns 0 — refcount queries, slot counts,
 *   feature-level bitmaps where "none" is the v0 answer.
 * - dx_stub_void: returns nothing — pure void slots
 *   (SetSomething / OMSetRenderTargets-style sinks).
 *
 * Specific methods with real semantics replace the stub binding
 * with a typed function; the catch-all is the safety net.
 */
__attribute__((used)) static HRESULT dx_stub_hresult(void* self)
{
    (void)self;
    return DX_S_OK;
}

__attribute__((used)) static unsigned int dx_stub_uint(void* self)
{
    (void)self;
    return 0;
}

__attribute__((used)) static void dx_stub_void(void* self)
{
    (void)self;
}

/* Cast helpers — keep the vtable initializers compact. */
#define DX_HSTUB ((void*)dx_stub_hresult)
#define DX_USTUB ((void*)dx_stub_uint)
#define DX_VSTUB ((void*)dx_stub_void)

/* ---------------------------------------------------------------- *
 * Shared back-buffer descriptor                                    *
 *                                                                  *
 * Allocated by every swap chain (across all four DLLs). The owner *
 * passes this struct around internally and Present BitBlts the    *
 * BGRA8 pixels to the owning HWND.                                *
 * ---------------------------------------------------------------- */

#define DX_BB_MAGIC 0x44584242u           /* 'DXBB' */
#define DX_TEX2D_BRIDGE_MAGIC 0x44585432u /* 'DXT2' */
#define DX_BB_VALLOC_THRESHOLD 16384u     /* >= 16 KiB surfaces use SYS_VIRTUAL_ALLOC */

typedef struct DxBackBuffer
{
    UINT width;
    UINT height;
    UINT pitch_bytes;  /* width * 4 */
    UINT buffer_bytes; /* width * height * 4 */
    BYTE* pixels;      /* BGRA8 row-major */
    HWND hwnd;         /* present target; may be NULL for offscreen */
    DWORD magic;       /* DX_BB_MAGIC */
    UINT depth_count;  /* width * height when depth != NULL */
    float* depth;      /* lazily allocated Z-buffer (1.0f = far) */
    BYTE pixels_valloc;
    BYTE depth_valloc;
} DxBackBuffer;

/* Cross-DLL ID3D11Texture2D wrapper handed out by dxgi.dll::SwapChain::GetBuffer
 * when riid == IID_ID3D11Texture2D / IID_ID3D11Resource so d3d11.dll can accept
 * back buffers from a DXGI-created swap chain (CreateDXGIFactory -> CreateSwapChain). */
typedef struct DxTex2DBridge
{
    const void* lpVtbl;
    ULONG refcount;
    DWORD magic;      /* DX_TEX2D_BRIDGE_MAGIC */
    UINT format;      /* DXGI_FORMAT (default 87 = B8G8R8A8_UNORM) */
    DxBackBuffer* bb; /* borrowed from owning IDXGISwapChain */
    void* owner_sc;   /* owning swap chain (AddRef'd on create, Released on dtor) */
} DxTex2DBridge;

static inline DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    if (w == 0 || h == 0 || (SIZE_T)w * (SIZE_T)h > 0x10000000ULL)
        return NULL;
    DxBackBuffer* bb = (DxBackBuffer*)dx_heap_alloc(sizeof(DxBackBuffer));
    if (!bb)
        return NULL;
    bb->width = w;
    bb->height = h;
    bb->pitch_bytes = w * 4;
    bb->buffer_bytes = w * h * 4;
    if (bb->buffer_bytes >= DX_BB_VALLOC_THRESHOLD)
    {
        bb->pixels = (BYTE*)dx_valloc(bb->buffer_bytes);
        bb->pixels_valloc = 1;
    }
    else
    {
        bb->pixels = (BYTE*)dx_heap_alloc(bb->buffer_bytes);
        bb->pixels_valloc = 0;
    }
    if (!bb->pixels)
    {
        dx_heap_free(bb);
        return NULL;
    }
    if (!bb->pixels_valloc)
    {
        BYTE* dst = bb->pixels;
        SIZE_T n = bb->buffer_bytes;
        while (n--)
            *dst++ = 0;
    }
    bb->hwnd = hwnd;
    bb->magic = DX_BB_MAGIC;
    bb->depth_count = 0;
    bb->depth = NULL;
    bb->depth_valloc = 0;
    return bb;
}

static inline int dx_bb_ensure_depth(DxBackBuffer* bb)
{
    if (!bb || bb->width == 0 || bb->height == 0)
        return 0;
    UINT count = bb->width * bb->height;
    if (bb->depth && bb->depth_count == count)
        return 1;
    if (bb->depth)
    {
        if (bb->depth_valloc)
            dx_vfree(bb->depth);
        else
            dx_heap_free(bb->depth);
        bb->depth = NULL;
        bb->depth_count = 0;
        bb->depth_valloc = 0;
    }
    SIZE_T depth_bytes = (SIZE_T)count * sizeof(float);
    if (depth_bytes >= DX_BB_VALLOC_THRESHOLD)
    {
        bb->depth = (float*)dx_valloc(depth_bytes);
        bb->depth_valloc = 1;
    }
    else
    {
        bb->depth = (float*)dx_heap_alloc(depth_bytes);
        bb->depth_valloc = 0;
    }
    if (!bb->depth)
    {
        bb->depth_valloc = 0;
        return 0;
    }
    bb->depth_count = count;
    for (UINT i = 0; i < count; ++i)
        bb->depth[i] = 1.0f;
    return 1;
}

static inline void dx_bb_clear_depth(DxBackBuffer* bb, float z)
{
    if (!dx_bb_ensure_depth(bb))
        return;
    for (UINT i = 0; i < bb->depth_count; ++i)
        bb->depth[i] = z;
}

static inline void dx_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    if (bb->depth)
    {
        if (bb->depth_valloc)
            dx_vfree(bb->depth);
        else
            dx_heap_free(bb->depth);
    }
    if (bb->pixels)
    {
        if (bb->pixels_valloc)
            dx_vfree(bb->pixels);
        else
            dx_heap_free(bb->pixels);
    }
    bb->magic = 0;
    dx_heap_free(bb);
}

/* Fill the entire back buffer with a 32-bit BGRA colour. */
static inline void dx_bb_clear_rgba(DxBackBuffer* bb, float r, float g, float b, float a)
{
    if (!bb || !bb->pixels)
        return;
    /* clamp + 0..255 quantize */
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
    /* The rounding of dxr_unorm8 in dx_raster.h, so that a clear and a draw of
     * one colour agree. */
    BYTE br = (BYTE)(r * 255.f + 0.49f);
    BYTE bg = (BYTE)(g * 255.f + 0.49f);
    BYTE bb_ = (BYTE)(b * 255.f + 0.49f);
    BYTE ba = (BYTE)(a * 255.f + 0.49f);
    DWORD packed = ((DWORD)ba << 24) | ((DWORD)br << 16) | ((DWORD)bg << 8) | (DWORD)bb_;
    DWORD* p = (DWORD*)bb->pixels;
    UINT count = bb->width * bb->height;
    for (UINT i = 0; i < count; ++i)
        p[i] = packed;
}

/* How much of a back buffer goes to a window with a client area of this height.
 * The kernel reads tightly packed rows, so the width stays that of the buffer;
 * the compositor cuts what lies beyond the client area. */
static inline void dx_present_size(const DxBackBuffer* bb, int client_h, int* w, int* h)
{
    *w = (int)bb->width;
    *h = (client_h > 0 && client_h < (int)bb->height) ? client_h : (int)bb->height;
}

/* Push back buffer to its owning HWND. Returns 1 on success.
 * No-op (returns 1) when hwnd is NULL — offscreen Present is a
 * legitimate use-case (compute-only D3D12 jobs, etc.). */
static inline int dx_bb_present(const DxBackBuffer* bb)
{
    if (!bb || !bb->pixels)
        return 0;
    if (!bb->hwnd)
        return 1;
    /* SYS_GDI_BITBLT reads w * h contiguous pixels: it takes no stride, so the
     * width must stay the width of our rows. The compositor clips to the client
     * rectangle. Dropping whole rows at the bottom is safe and saves the copy. */
    DxRect r;
    dx_memzero(&r, sizeof(r));
    int w = 0, h = 0;
    if (!dx_win_get_rect(bb->hwnd, &r))
        dx_memzero(&r, sizeof(r));
    dx_present_size(bb, r.bottom - r.top, &w, &h);
    return dx_gdi_bitblt(bb->hwnd, 0, 0, w, h, bb->pixels);
}

#endif /* DUETOS_DX_SHARED_H */
