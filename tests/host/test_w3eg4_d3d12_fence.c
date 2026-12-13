/* w3e-g4 E-B63: ID3D12Fence::SetEventOnCompletion must signal the event --
 * at once when the fence already reached the value, otherwise from the
 * Signal (CPU ID3D12Fence::Signal or ID3D12CommandQueue::Signal) that gets
 * there. The v0 fence returned S_OK and never signalled, so a frame loop
 * waiting on the event hung forever. Includes the shipping d3d12.c verbatim
 * with the heap, back-buffer, event and sleep syscalls replaced by mocks. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#define dx_event_set dxreal_event_set
#define dx_sleep_ms dxreal_sleep_ms
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy
#undef dx_event_set
#undef dx_sleep_ms

static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}
static DxBackBuffer* dx_bb_create(HWND hwnd, UINT w, UINT h)
{
    DxBackBuffer* bb = (DxBackBuffer*)calloc(1, sizeof(*bb));
    bb->width = w;
    bb->height = h;
    bb->hwnd = hwnd;
    bb->pixels = (BYTE*)calloc((size_t)w * h, 4);
    return bb;
}
static void dx_bb_destroy(DxBackBuffer* bb)
{
    if (!bb)
        return;
    free(bb->pixels);
    free(bb);
}

/* Event mock: records every SYS_EVENT_SET in order. */
#define MAX_SETS 32
static HANDLE g_sets[MAX_SETS];
static int g_set_count = 0;
static int dx_event_set(HANDLE h)
{
    if (g_set_count < MAX_SETS)
        g_sets[g_set_count] = h;
    ++g_set_count;
    return 1;
}
static void dx_sleep_ms(DWORD ms)
{
    (void)ms;
}

#define __declspec(x)
#include "../../userland/libs/d3d12/d3d12.c"
#undef __declspec

#ifndef D12_FENCE_MAX_WAITERS /* lets the RED build compile against the pre-fix DLL */
#define D12_FENCE_MAX_WAITERS 16
#endif

static int was_set(HANDLE h)
{
    for (int i = 0; i < g_set_count && i < MAX_SETS; ++i)
        if (g_sets[i] == h)
            return 1;
    return 0;
}

int main(void)
{
    HANDLE ev1 = (HANDLE)(size_t)0x101;
    HANDLE ev2 = (HANDLE)(size_t)0x102;
    HANDLE ev3 = (HANDLE)(size_t)0x103;

    D12FenceImpl* f = fence_alloc(5);
    W2A_EXPECT(f != NULL);

    /* Already complete: signalled immediately. */
    g_set_count = 0;
    W2A_EXPECT(fence_SetEventOnCompletion(f, 5, ev1) == DX_S_OK);
    W2A_EXPECT(g_set_count == 1 && was_set(ev1));

    /* Pending: not signalled until a Signal reaches it. */
    g_set_count = 0;
    W2A_EXPECT(fence_SetEventOnCompletion(f, 7, ev2) == DX_S_OK);
    W2A_EXPECT(fence_SetEventOnCompletion(f, 9, ev3) == DX_S_OK);
    W2A_EXPECT(g_set_count == 0);
    W2A_EXPECT(fence_Signal(f, 6) == DX_S_OK);
    W2A_EXPECT(g_set_count == 0);
    W2A_EXPECT(fence_Signal(f, 7) == DX_S_OK);
    W2A_EXPECT(g_set_count == 1 && was_set(ev2) && !was_set(ev3));
    W2A_EXPECT(fence_GetCompletedValue(f) == 7);

    /* The queue-side Signal fires the remaining waiter, exactly once. */
    D12QueueImpl q;
    memset(&q, 0, sizeof(q));
    W2A_EXPECT(q_Signal(&q, f, 9) == DX_S_OK);
    W2A_EXPECT(g_set_count == 2 && was_set(ev3));
    W2A_EXPECT(fence_Signal(f, 20) == DX_S_OK);
    W2A_EXPECT(g_set_count == 2);

    /* NULL event with the value reached returns without waiting. */
    W2A_EXPECT(fence_SetEventOnCompletion(f, 20, NULL) == DX_S_OK);

    /* The waiter table is bounded: the 17th armed event is refused. */
    for (int i = 0; i < D12_FENCE_MAX_WAITERS; ++i)
        W2A_EXPECT(fence_SetEventOnCompletion(f, 100 + (UINT64)i, (HANDLE)(size_t)(0x200 + i)) == DX_S_OK);
    W2A_EXPECT(fence_SetEventOnCompletion(f, 500, (HANDLE)(size_t)0x300) == DX_E_OUTOFMEMORY);
    g_set_count = 0;
    W2A_EXPECT(fence_Signal(f, 1000) == DX_S_OK);
    W2A_EXPECT(g_set_count == D12_FENCE_MAX_WAITERS);

    W2A_EXPECT(fence_Release(f) == 0);
    return w2a_finish("w3eg4_d3d12_fence");
}
