/* tests/host/dx_host_env.h -- host environment for the freestanding DirectX
 * DLL sources. Includes the real dx_shared.h and dx_vk.h with their int 0x80
 * wrappers replaced (DUETOS_DX_HOST_SYSCALLS), so back-buffer creation, present
 * and the d3d11 Vulkan recording code run as shipped. A test includes this file,
 * then the DLL source, and provides dx_host_vk().
 *
 * Every allocation comes from malloc at its exact size: AddressSanitizer sees
 * the same bounds the DLL asked for. Single-threaded, file-static state. */
#ifndef DUETOS_DX_HOST_ENV_H
#define DUETOS_DX_HOST_ENV_H

#include "w2a_c_check.h"

#include <stdlib.h>

#define DUETOS_DX_HOST_SYSCALLS 1
/* dx_vk.h leaves these to us; its ABI check (tools/test/vulkan-vk-abi.py) wants
 * the first mention there to be the real wrapper. */
static long long vk_syscall2(long long op, long long a1, long long a2);
static long long vk_syscall3(long long op, long long a1, long long a2, long long a3);
static long long vk_syscall4(long long op, long long a1, long long a2, long long a3, long long a4);
static long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5);
#include "../../userland/libs/dx_vk.h" /* and dx_shared.h; before any pragma d3d11.c pushes */

/* A heap that is nearly full: blocks above the limit are refused. */
static SIZE_T g_host_heap_limit = ~(SIZE_T)0;
static SIZE_T g_host_heap_taken = 0;          /* bytes handed out so far */
static SIZE_T g_host_heap_total = ~(SIZE_T)0; /* a block that would take it past this is refused */
static void* dx_heap_alloc(SIZE_T n)
{
    if (n > g_host_heap_limit || n > g_host_heap_total - g_host_heap_taken)
        return NULL;
    g_host_heap_taken += n;
    return malloc(n ? (size_t)n : 1u);
}
static void dx_heap_free(void* p)
{
    free(p);
}
static void* dx_valloc(SIZE_T n)
{
    return calloc(1u, n ? (size_t)n : 1u); /* fresh pages are zero */
}
static void dx_vfree(void* p)
{
    free(p);
}
static void dx_dbg(const char* s)
{
    (void)s;
}
static void dx_gfx_trace(int kind)
{
    (void)kind;
}
static int dx_event_set(HANDLE h)
{
    (void)h;
    return 1;
}
static void dx_sleep_ms(DWORD ms)
{
    (void)ms;
}

/* The client rectangle the fake window reports; 0 x 0 = no such window. */
static LONG g_host_client_w = 0;
static LONG g_host_client_h = 0;
static int dx_win_get_rect(HWND hwnd, DxRect* out)
{
    (void)hwnd;
    if (g_host_client_w <= 0 || g_host_client_h <= 0)
        return 0;
    out->left = 0;
    out->top = 0;
    out->right = g_host_client_w;
    out->bottom = g_host_client_h;
    return 1;
}

/* SYS_GDI_BITBLT takes w * h contiguous pixels: there is no stride argument. */
static int g_host_blit_w = 0;
static int g_host_blit_h = 0;
static DWORD g_host_blit_px[64 * 64];
static int dx_gdi_bitblt(HWND hwnd, int dst_x, int dst_y, int w, int h, const void* px)
{
    (void)hwnd;
    (void)dst_x;
    (void)dst_y;
    g_host_blit_w = w;
    g_host_blit_h = h;
    if (w > 0 && h > 0 && w * h <= 64 * 64)
        memcpy(g_host_blit_px, px, (size_t)w * (size_t)h * 4u);
    return 1;
}

/* SYS_VK_CALL: args[0..3] are rdx, r10, r8, r9 (rsi carries nothing). */
static long long dx_host_vk(long long op, const long long args[4]);
static long long vk_syscall2(long long op, long long a1, long long a2)
{
    const long long args[4] = {a2, 0, 0, 0};
    (void)a1;
    return dx_host_vk(op, args);
}
static long long vk_syscall3(long long op, long long a1, long long a2, long long a3)
{
    const long long args[4] = {a2, a3, 0, 0};
    (void)a1;
    return dx_host_vk(op, args);
}
static long long vk_syscall4(long long op, long long a1, long long a2, long long a3, long long a4)
{
    const long long args[4] = {a2, a3, a4, 0};
    (void)a1;
    return dx_host_vk(op, args);
}
static long long vk_syscall5(long long op, long long a1, long long a2, long long a3, long long a4, long long a5)
{
    const long long args[4] = {a2, a3, a4, a5};
    (void)a1;
    return dx_host_vk(op, args);
}

#endif /* DUETOS_DX_HOST_ENV_H */
