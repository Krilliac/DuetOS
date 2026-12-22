/* The dsound.dll of the process in test_gwa_two_dlls.c. */
#include "w2a_c_check.h"

#define FAD_SHARED
#define FAD_CLIENT
#include "duet_audio_fake_device.h"
#include "test_gwa_two_dlls.h"

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#define dx_gfx_trace dxreal_gfx_trace
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
#undef dx_gfx_trace
static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}
static void dx_gfx_trace(int kind)
{
    (void)kind;
}
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
#include "../../userland/libs/dsound/dsound.c"
#pragma pop_macro("__declspec")

void* two_dlls_ds_play(unsigned ms, short value, int looping)
{
    static const unsigned char fmt[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};
    const unsigned bytes = ms * 192u;
    unsigned char desc[40] = {40};
    const void* pf = fmt;
    memcpy(desc + 8, &bytes, 4);
    memcpy(desc + 16, &pf, sizeof(pf));
    DsImpl* ds = NULL;
    DsBufferImpl* b = NULL;
    void* p = NULL;
    DWORD n = 0;
    if (DirectSoundCreate(NULL, (void**)&ds, NULL) != DX_S_OK || !ds ||
        ds_CreateSoundBuffer(ds, desc, (void**)&b, NULL) != DX_S_OK || !b ||
        dsb_Lock(b, 0, bytes, &p, &n, NULL, NULL, 0) != DX_S_OK || n != bytes)
    {
        printf("FAIL: no DirectSound buffer\n");
        exit(1);
    }
    for (DWORD i = 0; i < n / 2u; ++i)
        ((short*)p)[i] = value;
    (void)dsb_Unlock(b, p, n, NULL, 0);
    (void)dsb_Play(b, 0, 0, looping ? DSBPLAY_LOOPING : 0u);
    ds_Release(ds);
    return b;
}
int two_dlls_ds_playing(void* buffer)
{
    DWORD st = 0u;
    (void)dsb_GetStatus((DsBufferImpl*)buffer, &st);
    return (st & DSBSTATUS_PLAYING) != 0u;
}
void two_dlls_ds_free(void* buffer)
{
    dsb_Release((DsBufferImpl*)buffer);
}
