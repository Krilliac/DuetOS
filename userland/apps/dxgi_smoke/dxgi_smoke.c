/*
 * dxgi_smoke — DXGI factory creation.
 *
 *   CreateDXGIFactory / CreateDXGIFactory1 must succeed and hand back a
 *   non-NULL IDXGIFactory that releases cleanly. Adapter enumeration and
 *   swap chains are covered by the d3d11 / dx_demo smokes.
 */
#include "smoke_common.h"

extern long __stdcall CreateDXGIFactory(const void* iid, void** factory);
extern long __stdcall CreateDXGIFactory1(const void* iid, void** factory);

static const GUID kIidDxgiFactory = {0x7b7166ec, 0x21c7, 0x44ae, {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}};

static void ReleaseUnknown(void* obj)
{
    if (obj != NULL)
        ((IUnknown*)obj)->lpVtbl->Release((IUnknown*)obj);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dxgi_smoke] starting\r\n");

    void* factory = NULL;
    long hr = CreateDXGIFactory(&kIidDxgiFactory, &factory);
    SmokeOut("[dxgi_smoke] CreateDXGIFactory      = ");
    SmokeExpect(hr >= 0 && factory != NULL, "PASS\r\n", "FAIL\r\n");
    ReleaseUnknown(factory);

    factory = NULL;
    long hr2 = CreateDXGIFactory1(&kIidDxgiFactory, &factory);
    SmokeOut("[dxgi_smoke] CreateDXGIFactory1     = ");
    SmokeExpect(hr2 >= 0 && factory != NULL, "PASS\r\n", "FAIL\r\n");
    ReleaseUnknown(factory);

    SmokeOut("[dxgi_smoke] done\r\n");
    SmokeFinish("ring3-dxgi-smoke");
}
