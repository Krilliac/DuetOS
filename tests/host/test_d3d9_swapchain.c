/* d3d9 GetSwapChain / GetBackBuffer: real objects with their own function
 * tables. Both used to return the device itself, so a program that locked the
 * back buffer called an unrelated device method. */
#include "w2a_c_check.h"

#include <stdlib.h>

/* Route the int-0x80 wrappers in dx_shared.h to unused names, then define
 * host mocks under the real names before the DLL source is compiled. */
#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_bb_create dxreal_bb_create
#define dx_bb_destroy dxreal_bb_destroy
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_bb_create
#undef dx_bb_destroy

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
    bb->pitch_bytes = w * 4;
    bb->buffer_bytes = w * h * 4;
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

#define __declspec(x)
#include "../../userland/libs/d3d9/d3d9.c"
#undef __declspec

#include "../../userland/libs/dx_sdk_layout.h"

static const DxGuid kSwapChain9 = {0x794950f2, 0xadfc, 0x458a, {0x90, 0x5e, 0x10, 0xa1, 0x0b, 0x0b, 0x50, 0x3b}};
static const DxGuid kSurface9 = {0x0cfbaf3a, 0x9ff6, 0x429a, {0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b}};
static const DxGuid kUnknownIid = {0x12345678, 1, 2, {3, 4, 5, 6, 7, 8, 9, 10}};

typedef HRESULT (*PfnQi)(void*, const DxGuid*, void**);
typedef ULONG (*PfnRef)(void*);
typedef HRESULT (*PfnOut)(void*, void**);
typedef HRESULT (*PfnBack)(void*, UINT, UINT, void**);
typedef HRESULT (*PfnPtr)(void*, void*);
typedef HRESULT (*PfnLock)(void*, SdkD3DLockedRect*, const void*, DWORD);
typedef HRESULT (*PfnHr)(void*);
typedef UINT (*PfnType)(void*);
#define VT(o) (*(void***)(o))

int main(void)
{
    SdkD3DPresentParameters pp;
    void* dev = NULL;
    void* swap = NULL;
    void* surf = NULL;
    void* other = NULL;
    memset(&pp, 0, sizeof(pp));
    pp.BackBufferWidth = 32;
    pp.BackBufferHeight = 16;
    pp.BackBufferCount = 1;
    pp.SwapEffect = 1;
    pp.Windowed = 1;
    W2A_EXPECT(d9_CreateDevice(NULL, 0, 1, NULL, 0x40, &pp, (D9DeviceImpl**)&dev) == DX_S_OK && dev);

    W2A_EXPECT(((HRESULT(*)(void*, UINT, void**))VT(dev)[14])(dev, 0, &swap) == DX_S_OK && swap);
    W2A_EXPECT(((HRESULT(*)(void*, UINT, UINT, UINT, void**))VT(dev)[18])(dev, 0, 0, 0, &surf) == DX_S_OK && surf);
    W2A_EXPECT(swap != dev && surf != dev && swap != surf);
    if (swap == dev || surf == dev || !swap || !surf)
        return w2a_finish("d3d9_swapchain"); /* the calls below would hit device methods */

    /* Out of range: an error and no object. */
    other = &pp;
    W2A_EXPECT(((HRESULT(*)(void*, UINT, void**))VT(dev)[14])(dev, 1, &other) != DX_S_OK && other == NULL);

    /* Surface: identity, type, size, pixels. */
    W2A_EXPECT(((PfnQi)VT(surf)[0])(surf, &kSurface9, &other) == DX_S_OK && other == surf);
    ((PfnRef)VT(surf)[2])(surf);
    W2A_EXPECT(((PfnQi)VT(surf)[0])(surf, &kUnknownIid, &other) == DX_E_NOINTERFACE && other == NULL);
    W2A_EXPECT(((PfnType)VT(surf)[10])(surf) == 1); /* D3DRTYPE_SURFACE */
    SdkD3DSurfaceDesc sd;
    memset(&sd, 0xCC, sizeof(sd));
    W2A_EXPECT(((PfnPtr)VT(surf)[12])(surf, &sd) == DX_S_OK);
    W2A_EXPECT(sd.Width == 32 && sd.Height == 16 && sd.Type == 1 && sd.Format == 22);
    SdkD3DLockedRect lr = {0, NULL};
    W2A_EXPECT(((PfnLock)VT(surf)[13])(surf, &lr, NULL, 0) == DX_S_OK);
    W2A_EXPECT(lr.Pitch == 32 * 4 && lr.pBits == ((D9DeviceImpl*)dev)->bb->pixels);
    const int rect[4] = {4, 2, 8, 6};
    W2A_EXPECT(((PfnLock)VT(surf)[13])(surf, &lr, rect, 0) == DX_S_OK);
    W2A_EXPECT((BYTE*)lr.pBits == ((D9DeviceImpl*)dev)->bb->pixels + 2 * 32 * 4 + 4 * 4);
    const int outside[4] = {4, 2, 33, 6};
    W2A_EXPECT(((PfnLock)VT(surf)[13])(surf, &lr, outside, 0) != DX_S_OK);
    W2A_EXPECT(((PfnHr)VT(surf)[14])(surf) == DX_S_OK);

    /* Everything leads back to the same device and swap chain. */
    W2A_EXPECT(((PfnOut)VT(surf)[3])(surf, &other) == DX_S_OK && other == dev);
    d9d_Release((D9DeviceImpl*)dev);
    W2A_EXPECT(((PfnOut)VT(swap)[8])(swap, &other) == DX_S_OK && other == dev);
    d9d_Release((D9DeviceImpl*)dev);
    W2A_EXPECT(((PfnQi)VT(surf)[11])(surf, &kSwapChain9, &other) == DX_S_OK && other == swap);
    ((PfnRef)VT(swap)[2])(swap);
    W2A_EXPECT(((PfnBack)VT(swap)[5])(swap, 0, 0, &other) == DX_S_OK && other == surf);
    ((PfnRef)VT(surf)[2])(surf);
    SdkD3DPresentParameters got;
    memset(&got, 0xCC, sizeof(got));
    W2A_EXPECT(((PfnPtr)VT(swap)[9])(swap, &got) == DX_S_OK);
    W2A_EXPECT(got.BackBufferWidth == 32 && got.BackBufferHeight == 16 && got.BackBufferCount == 1 &&
               got.SwapEffect == 1 && got.Windowed == 1 && got.BackBufferFormat == 22);

    /* A held surface keeps the device alive; its last release frees it. */
    W2A_EXPECT(((PfnRef)VT(swap)[2])(swap) == 0);
    W2A_EXPECT(d9d_Release((D9DeviceImpl*)dev) == 1);
    W2A_EXPECT(((PfnPtr)VT(surf)[12])(surf, &sd) == DX_S_OK && sd.Width == 32);
    W2A_EXPECT(((PfnRef)VT(surf)[2])(surf) == 0);
    return w2a_finish("d3d9_swapchain");
}
