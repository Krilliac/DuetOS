/* g-win-audio dsound-status-and-looping: Play() handed the buffer over once
 * and dropped what did not fit, a finished sound stayed DSBSTATUS_PLAYING for
 * ever, looping played once, Lock() did not wrap, and the play cursor counted
 * bytes of the 48 kHz ring. Includes the shipping dsound.c. */
#include "w2a_c_check.h"

#include "duet_audio_fake_device.h"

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

static DsBufferImpl* new_buffer(DsImpl* ds, unsigned rate, unsigned channels, unsigned bytes)
{
    unsigned char fmt[18] = {1};
    const unsigned align = channels * 2u, avg = rate * align;
    fmt[2] = (unsigned char)channels;
    memcpy(fmt + 4, &rate, 4);
    memcpy(fmt + 8, &avg, 4);
    fmt[12] = (unsigned char)align;
    fmt[14] = 16;
    unsigned char desc[40] = {40};
    const void* pf = fmt;
    memcpy(desc + 8, &bytes, 4);
    memcpy(desc + 16, &pf, sizeof(pf));
    DsBufferImpl* b = NULL;
    W2A_EXPECT(ds_CreateSoundBuffer(ds, desc, (void**)&b, NULL) == DX_S_OK);
    return b;
}
/* Fill the whole buffer with a counter and return its first sample. */
static void fill(DsBufferImpl* b, short first)
{
    void* p = NULL;
    DWORD n = 0;
    W2A_EXPECT(dsb_Lock(b, 0, b->bytes, &p, &n, NULL, NULL, 0) == DX_S_OK && n == b->bytes);
    for (DWORD i = 0; i < n / 2u; ++i)
        ((short*)p)[i] = (short)(first + (int)i);
    W2A_EXPECT(dsb_Unlock(b, p, n, NULL, 0) == DX_S_OK);
}
static DWORD status_of(DsBufferImpl* b)
{
    DWORD st = 0xFFu;
    W2A_EXPECT(dsb_GetStatus(b, &st) == DX_S_OK);
    return st;
}

static void check_one_shot(DsImpl* ds)
{
    /* 100 ms, then 1 s: longer than the kernel's ring. */
    for (unsigned ms = 100; ms <= 1000; ms += 900)
    {
        DsBufferImpl* b = new_buffer(ds, 48000, 2, ms * 192u);
        fill(b, 1);
        fad_forget();
        W2A_EXPECT(dsb_Play(b, 0, 0, 0) == DX_S_OK);
        W2A_EXPECT(status_of(b) == 1u);
        fad_advance(ms / 2u);
        W2A_EXPECT(status_of(b) == 1u);
        fad_advance(ms / 2u + 100u);
        printf("%u ms sound: status %u, %u frames arrived\n", ms, (unsigned)status_of(b), g_fad.rec_frames);
        W2A_EXPECT(status_of(b) == 0u);
        W2A_EXPECT(g_fad.rec_frames == ms * 48u);
        W2A_EXPECT(g_fad.rec_frames == ms * 48u && memcmp(g_fad.rec, b->mem, ms * 192u) == 0);
        /* It can be played again, from the start. */
        fad_forget();
        W2A_EXPECT(dsb_Play(b, 0, 0, 0) == DX_S_OK && status_of(b) == 1u);
        fad_advance(ms + 100u);
        W2A_EXPECT(g_fad.rec_frames == ms * 48u && status_of(b) == 0u);
        W2A_EXPECT(dsb_Release(b) == 0u);
    }
}

static void check_looping(DsImpl* ds)
{
    DsBufferImpl* b = new_buffer(ds, 48000, 2, 4800u * 4u); /* 100 ms */
    fill(b, 7);
    fad_forget();
    W2A_EXPECT(dsb_Play(b, 0, 0, 1 /* DSBPLAY_LOOPING */) == DX_S_OK);
    fad_advance(1000);
    printf("looping: status %u, %u frames\n", (unsigned)status_of(b), g_fad.rec_frames);
    W2A_EXPECT(status_of(b) == 5u); /* PLAYING | LOOPING */
    W2A_EXPECT(g_fad.rec_frames >= 47000u && g_fad.rec_frames <= 52000u);
    int wrong = 0;
    for (unsigned i = 0; i < g_fad.rec_frames * 2u; ++i)
        wrong += g_fad.rec[i] != (short)(7 + (int)(i % 9600u));
    W2A_EXPECT(wrong == 0);
    W2A_EXPECT(dsb_Stop(b) == DX_S_OK && status_of(b) == 0u);
    fad_advance(100);
    fad_forget();
    fad_advance(100);
    W2A_EXPECT(g_fad.rec_frames == 0u);
    W2A_EXPECT(dsb_Release(b) == 0u);
}

static void check_lock(DsImpl* ds)
{
    DsBufferImpl* b = new_buffer(ds, 48000, 2, 4000u);
    void *p1 = NULL, *p2 = NULL;
    DWORD n1 = 0, n2 = 0;
    W2A_EXPECT(dsb_Lock(b, 3900, 200, &p1, &n1, &p2, &n2, 0) == DX_S_OK);
    printf("Lock(size - 100, 200): %u + %u\n", (unsigned)n1, (unsigned)n2);
    W2A_EXPECT(n1 == 100u && n2 == 100u && p1 == b->mem + 3900 && p2 == b->mem);
    W2A_EXPECT(dsb_Lock(b, 12, 1, &p1, &n1, &p2, &n2, 2 /* DSBLOCK_ENTIREBUFFER */) == DX_S_OK);
    W2A_EXPECT(n1 == 3988u && n2 == 12u && p1 == b->mem + 12 && p2 == b->mem);
    W2A_EXPECT(dsb_SetCurrentPosition(b, 400) == DX_S_OK);
    W2A_EXPECT(dsb_Lock(b, 0, 100, &p1, &n1, &p2, &n2, 1 /* DSBLOCK_FROMWRITECURSOR */) == DX_S_OK);
    W2A_EXPECT(p1 == b->mem + 400 && n1 == 100u && p2 == NULL && n2 == 0u);
    W2A_EXPECT(dsb_Lock(b, 4000, 100, &p1, &n1, &p2, &n2, 0) == DX_E_INVALIDARG);
    W2A_EXPECT(dsb_Lock(b, 0, 4001, &p1, &n1, &p2, &n2, 0) == DX_E_INVALIDARG);
    W2A_EXPECT(dsb_Release(b) == 0u);
}

static void check_cursor(DsImpl* ds)
{
    /* One second of 22.05 kHz mono; asking for the cursor does not move it. */
    DsBufferImpl* b = new_buffer(ds, 22050, 1, 44100);
    DWORD play = 1, write = 1;
    fad_forget();
    W2A_EXPECT(dsb_Play(b, 0, 0, 1) == DX_S_OK);
    fad_advance(500);
    for (int i = 0; i < 100; ++i)
        W2A_EXPECT(dsb_GetCurrentPosition(b, &play, &write) == DX_S_OK);
    printf("22.05 kHz mono after 500 ms: play %u, write %u of 44100\n", (unsigned)play, (unsigned)write);
    W2A_EXPECT(play >= 20500u && play <= 22100u && (play & 1u) == 0u);
    W2A_EXPECT(write > play && write <= play + 4000u);
    fad_advance(750);
    W2A_EXPECT(dsb_GetCurrentPosition(b, &play, NULL) == DX_S_OK && play >= 9400u && play <= 11100u);
    W2A_EXPECT(dsb_Release(b) == 0u); /* while it plays */
}

int main(void)
{
    DsImpl* ds = NULL;
    W2A_EXPECT(DirectSoundCreate(NULL, (void**)&ds, NULL) == DX_S_OK);
    check_one_shot(ds);
    check_looping(ds);
    check_lock(ds);
    check_cursor(ds);

    /* Two sounds together. */
    DsBufferImpl* a = new_buffer(ds, 48000, 2, 1920);
    DsBufferImpl* b = new_buffer(ds, 48000, 2, 1920);
    for (int i = 0; i < 960; ++i)
    {
        ((short*)a->mem)[i] = 1000;
        ((short*)b->mem)[i] = 2000;
    }
    fad_advance(200);
    fad_forget();
    W2A_EXPECT(dsb_Play(a, 0, 0, 0) == DX_S_OK && dsb_Play(b, 0, 0, 0) == DX_S_OK);
    fad_advance(100);
    W2A_EXPECT(g_fad.rec_frames == 480u && g_fad.rec[0] == 3000 && g_fad.rec[959] == 3000);

    /* 5.1 sound with the voice on the front centre: both speakers get 0.7071
     * of it, and a pan to the right takes the left one away. */
    DsBufferImpl* six = new_buffer(ds, 48000, 6, 480u * 12u);
    for (int i = 0; i < 480 * 6; ++i)
        ((short*)six->mem)[i] = (short)((i % 6 == 2) ? 10000 : 0);
    for (int panned = 0; panned < 2; ++panned)
    {
        W2A_EXPECT(dsb_SetPan(six, panned ? 10000 : 0) == DX_S_OK);
        fad_advance(100);
        fad_forget();
        W2A_EXPECT(dsb_Play(six, 0, 0, 0) == DX_S_OK);
        fad_advance(100);
        const int l = g_fad.rec_frames == 480u ? g_fad.rec[200] : -1;
        const int r = g_fad.rec_frames == 480u ? g_fad.rec[201] : -1;
        printf("5.1 centre 10000, panned %d: L=%d R=%d\n", panned, l, r);
        W2A_EXPECT(panned ? l == 0 : (l >= 7060 && l <= 7080));
        W2A_EXPECT(r >= 7060 && r <= 7080);
    }
    W2A_EXPECT(dsb_Release(six) == 0u);

    static const DxGuid kBuffer8 = {0x6825a449, 0x7524, 0x4d82, {0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e}};
    void* b8 = NULL;
    W2A_EXPECT(dsb_QueryInterface(a, &kBuffer8, &b8) == DX_S_OK && b8 == a);
    if (b8)
        (void)dsb_Release(a);
    W2A_EXPECT(dsb_Release(a) == 0u && dsb_Release(b) == 0u);
    W2A_EXPECT(ds_Release(ds) == 0u);
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_dsound");
}
