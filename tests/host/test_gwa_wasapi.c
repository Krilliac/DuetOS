/* g-win-audio wasapi-event-callback-never-signalled: a client that asked for
 * AUDCLNT_STREAMFLAGS_EVENTCALLBACK got S_OK from SetEventHandle and Start but
 * its event was never set, so its render thread slept for ever. Also: the
 * documented errors, the real fill level as padding, whole buffers in order,
 * and names for the device list. Includes the shipping mmdevapi.c. */
#include "w2a_c_check.h"

#include "duet_audio_fake_device.h"

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}

static unsigned g_cap_pos = 0; /* capture DMA position, bytes; 0 = no microphone */
static int g_cap_reads = 0;
static long long mmdev_audio_info(unsigned long long op)
{
    if (op == 9)
        return g_cap_pos;
    return fad_info(op);
}
static long long mmdev_audio_write(const void* pcm, DWORD byte_len)
{
    return fad_write(pcm, byte_len);
}
static long long mmdev_audio_read(void* dst, DWORD byte_len)
{
    (void)dst;
    (void)byte_len;
    ++g_cap_reads;
    return 0;
}
static unsigned long long mmdev_now_ns(void)
{
    return (unsigned long long)g_fad.now_ms * 1000000ull;
}
static void mmdev_sleep_ms(unsigned long long ms)
{
    fad_sleep((unsigned)ms);
}
static void mmdev_event_set(void* h)
{
    fad_event((size_t)h);
}


/* the same race as dsound Play: runs once between a first start's duet_ae_acquire
 * and what follows it, where a second thread can get in. */
#define DUET_AE_STREAM DUET_AE_STREAM_WASAPI
#include "../../userland/libs/common/duet_audio_engine.h"
static void (*g_in_window)(void);
static int acquire_with_window(void)
{
    const int ok = duet_ae_acquire();
    void (*const other)(void) = g_in_window;
    if (other)
    {
        g_in_window = NULL;
        other();
    }
    return ok;
}
#define duet_ae_acquire acquire_with_window
#undef DUET_AE_STREAM

#define DUETOS_MMDEVAPI_HOST_TEST 1
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
#include "../../userland/libs/mmdevapi/mmdevapi.c"
#pragma pop_macro("__declspec")

#define EVENTCALLBACK 0x00040000u
static const unsigned char kFmt48[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};

static AudioClientImpl* new_client(MMDeviceImpl* dev)
{
    AudioClientImpl* ac = NULL;
    W2A_EXPECT(dev_Activate(dev, &kIID_IAudioClient, 1, NULL, (void**)&ac) == DX_S_OK);
    return ac;
}

static void check_events(MMDeviceImpl* dev)
{
    AudioClientImpl* ac = new_client(dev);
    W2A_EXPECT(ac_Initialize(ac, 0, EVENTCALLBACK, 0, 0, kFmt48, NULL) == DX_S_OK);
    W2A_EXPECT(ac_Start(ac) == (HRESULT)0x88890014UL); /* AUDCLNT_E_EVENTHANDLE_NOT_SET */
    W2A_EXPECT(ac_SetEventHandle(ac, (void*)0x300) == DX_S_OK);
    fad_forget();
    W2A_EXPECT(ac_Start(ac) == DX_S_OK);
    fad_advance(100);
    printf("event sets in 100 ms: %u\n", g_fad.events);
    W2A_EXPECT(g_fad.events == 10u);
    for (unsigned i = 0; i < g_fad.events; ++i)
        W2A_EXPECT(g_fad.event_h[i] == 0x300u);
    W2A_EXPECT(ac_Stop(ac) == DX_S_OK);
    fad_forget();
    fad_advance(100);
    W2A_EXPECT(g_fad.events == 0u);
    W2A_EXPECT(ac_Release(ac) == 0u);
    W2A_EXPECT(fad_threads_alive() == 0);

    ac = new_client(dev);
    W2A_EXPECT(ac_Initialize(ac, 0, 0, 0, 0, kFmt48, NULL) == DX_S_OK);
    W2A_EXPECT(ac_SetEventHandle(ac, (void*)0x300) == (HRESULT)0x88890011UL); /* ..._NOT_EXPECTED */
    ac_Release(ac);
}

/* An event-driven render loop, driven by the event log: every set, fill what
 * is free. One second must arrive complete and in order. */
static void check_event_driven_stream(MMDeviceImpl* dev, unsigned rate, unsigned want)
{
    unsigned char fmt[18];
    memcpy(fmt, kFmt48, 18);
    memcpy(fmt + 4, &rate, 4);
    static short pcm[48000 * 2];
    for (unsigned i = 0; i < 48000u; ++i)
    {
        pcm[i * 2] = (short)(i * 5u);
        pcm[i * 2 + 1] = (short)~(i * 5u);
    }
    AudioClientImpl* ac = new_client(dev);
    AudioRenderClientImpl* rc = NULL;
    AudioClockImpl* clk = NULL;
    W2A_EXPECT(ac_Initialize(ac, 0, EVENTCALLBACK, 0, 0, fmt, NULL) == DX_S_OK);
    W2A_EXPECT(ac_SetEventHandle(ac, (void*)0x300) == DX_S_OK);
    W2A_EXPECT(ac_GetService(ac, &kIID_IAudioRenderClient, (void**)&rc) == DX_S_OK);
    W2A_EXPECT(ac_GetService(ac, &kIID_IAudioClock, (void**)&clk) == DX_S_OK);
    UINT size = 0, pad = 0;
    W2A_EXPECT(ac_GetBufferSize(ac, &size) == DX_S_OK && size >= rate / 50u);
    fad_forget();
    W2A_EXPECT(ac_Start(ac) == DX_S_OK);
    unsigned at = 0, seen = 0, waits = 0;
    while (at < rate && waits < 4000u)
    {
        if (g_fad.events == seen)
        {
            fad_advance(1);
            ++waits;
            continue;
        }
        seen = g_fad.events;
        W2A_EXPECT(ac_GetCurrentPadding(ac, &pad) == DX_S_OK && pad <= size);
        unsigned n = size - pad;
        if (n > rate - at)
            n = rate - at;
        BYTE* data = NULL;
        W2A_EXPECT(arc_GetBuffer(rc, n, &data) == DX_S_OK);
        if (!data)
            break;
        memcpy(data, pcm + at * 2u, n * 4u);
        W2A_EXPECT(arc_ReleaseBuffer(rc, n, 0) == DX_S_OK);
        at += n;
    }
    fad_advance(200);
    UINT64 freq = 0, pos = 0;
    W2A_EXPECT(clk_GetFrequency(clk, &freq) == DX_S_OK && clk_GetPosition(clk, &pos, NULL) == DX_S_OK);
    printf("rate %u: %u of %u frames arrived, clock %llu/%llu\n", rate, g_fad.rec_frames, want, (unsigned long long)pos,
           (unsigned long long)freq);
    W2A_EXPECT(g_fad.rec_frames <= want + 1u && g_fad.rec_frames + 2u >= want);
    W2A_EXPECT(freq != 0 && pos == freq); /* one second has been heard */
    if (rate == 48000u)
        W2A_EXPECT(g_fad.rec_frames == 48000u && memcmp(g_fad.rec, pcm, sizeof(pcm)) == 0);
    (void)ac_Stop(ac);
    arc_Release(rc);
    clk_Release(clk);
    W2A_EXPECT(ac_Release(ac) == 0u);
}

/* Exclusive mode with events: two buffers of the period asked for, and on every
 * event the client hands over exactly one whole buffer, without looking at the
 * padding (IAudioClient::Initialize and IAudioRenderClient::GetBuffer in the
 * Windows SDK). A client written that way takes any GetBuffer error as fatal. */
static void check_exclusive_events(MMDeviceImpl* dev, unsigned rate, REFERENCE_TIME period, unsigned want_size,
                                   unsigned work_ms)
{
    unsigned char fmt[18];
    memcpy(fmt, kFmt48, 18);
    memcpy(fmt + 4, &rate, 4);
    AudioClientImpl* ac = new_client(dev);
    AudioRenderClientImpl* rc = NULL;
    UINT size = 0, pad = 0;
    BYTE* data = NULL;
    W2A_EXPECT(ac_IsFormatSupported(ac, 1, fmt, NULL) == DX_S_OK);
    /* AUDCLNT_E_BUFDURATION_PERIOD_NOT_EQUAL */
    W2A_EXPECT(ac_Initialize(ac, 1, EVENTCALLBACK, period, period * 2, fmt, NULL) == (HRESULT)0x88890013UL);
    (void)ac_Release(ac);
    ac = new_client(dev);
    W2A_EXPECT(ac_Initialize(ac, 1, EVENTCALLBACK, period, period, fmt, NULL) == DX_S_OK);
    W2A_EXPECT(ac_SetEventHandle(ac, (void*)0x300) == DX_S_OK);
    W2A_EXPECT(ac_GetService(ac, &kIID_IAudioRenderClient, (void**)&rc) == DX_S_OK);
    W2A_EXPECT(ac_GetBufferSize(ac, &size) == DX_S_OK && size == want_size);
    /* AUDCLNT_E_BUFFER_SIZE_ERROR: a packet is the buffer, no more and no less. */
    W2A_EXPECT(arc_GetBuffer(rc, size / 2u, &data) == (HRESULT)0x88890016UL);
    W2A_EXPECT(arc_GetBuffer(rc, size + 1u, &data) == (HRESULT)0x88890016UL);

    static short pcm[(48000 + 9600) * 2];
    for (unsigned i = 0; i < 48000u + 9600u; ++i)
        pcm[i * 2] = pcm[i * 2 + 1] = (short)(i * 3u + 1u);
    /* The first buffer is filled before Start. */
    W2A_EXPECT(arc_GetBuffer(rc, size, &data) == DX_S_OK && data);
    if (data)
        memcpy(data, pcm, size * 4u);
    W2A_EXPECT(arc_ReleaseBuffer(rc, size, 0) == DX_S_OK);
    fad_forget();
    W2A_EXPECT(ac_Start(ac) == DX_S_OK);
    const unsigned t0 = g_fad.now_ms;
    unsigned at = size, seen = 0, packets = 1, failed = 0;
    while (at + size <= rate && g_fad.now_ms - t0 < 1500u)
    {
        if (g_fad.events == seen)
        {
            fad_advance(1);
            continue;
        }
        seen = g_fad.events; /* an auto-reset event: sets nobody waited for count once */
        if (packets % 7u == 0u)
            fad_advance(work_ms); /* now and then the client is late with its packet */
        W2A_EXPECT(ac_GetCurrentPadding(ac, &pad) == DX_S_OK && pad <= size);
        data = NULL;
        if (arc_GetBuffer(rc, size, &data) != DX_S_OK || !data)
        {
            ++failed;
            continue;
        }
        memcpy(data, pcm + at * 2u, size * 4u);
        W2A_EXPECT(arc_ReleaseBuffer(rc, size, 0) == DX_S_OK);
        at += size;
        ++packets;
    }
    const unsigned took = g_fad.now_ms - t0;
    fad_advance(200);
    const unsigned want = (unsigned)((unsigned long long)at * 48000u / rate);
    printf("exclusive, rate %u, buffer %u: %u packets in %u ms, GetBuffer failed %u times, %u of %u frames arrived\n",
           rate, size, packets, took, failed, g_fad.rec_frames, want);
    W2A_EXPECT(failed == 0u);
    W2A_EXPECT(at + size > rate);              /* one second of sound was handed over ... */
    W2A_EXPECT(took >= 850u && took <= 1050u); /* ... at the speed of the clock */
    W2A_EXPECT(g_fad.rec_frames <= want + 1u && g_fad.rec_frames + 2u >= want);
    if (rate == 48000u)
        W2A_EXPECT(g_fad.rec_frames == at && memcmp(g_fad.rec, pcm, at * 4u) == 0);

    /* Stopped: both buffers can be filled, a third packet has no place, and no
     * call waits for a device that does not play. */
    W2A_EXPECT(ac_Stop(ac) == DX_S_OK && ac_Reset(ac) == DX_S_OK);
    const unsigned t1 = g_fad.now_ms;
    for (int i = 0; i < 2; ++i)
    {
        W2A_EXPECT(arc_GetBuffer(rc, size, &data) == DX_S_OK);
        W2A_EXPECT(arc_ReleaseBuffer(rc, size, 2) == DX_S_OK);
    }
    W2A_EXPECT(arc_GetBuffer(rc, size, &data) == (HRESULT)0x88890006UL);
    W2A_EXPECT(g_fad.now_ms == t1);
    arc_Release(rc);
    W2A_EXPECT(ac_Release(ac) == 0u);
    fad_advance(100);
}

/* Exclusive mode without events works like shared mode: any packet that fits. */
static void check_exclusive_timer(MMDeviceImpl* dev)
{
    AudioClientImpl* ac = new_client(dev);
    AudioRenderClientImpl* rc = NULL;
    UINT size = 0;
    BYTE* data = NULL;
    W2A_EXPECT(ac_Initialize(ac, 1, 0, 1000000, 100000, kFmt48, NULL) == DX_S_OK);
    W2A_EXPECT(ac_GetBufferSize(ac, &size) == DX_S_OK && size == 4800u);
    W2A_EXPECT(ac_GetService(ac, &kIID_IAudioRenderClient, (void**)&rc) == DX_S_OK);
    W2A_EXPECT(arc_GetBuffer(rc, 100, &data) == DX_S_OK);
    W2A_EXPECT(arc_ReleaseBuffer(rc, 100, 2) == DX_S_OK);
    arc_Release(rc);
    W2A_EXPECT(ac_Release(ac) == 0u);
}

static void check_states(MMDeviceImpl* dev)
{
    AudioClientImpl* ac = new_client(dev);
    AudioRenderClientImpl* rc = NULL;
    UINT size = 0, pad = 7;
    BYTE* data = NULL;
    W2A_EXPECT(ac_GetBufferSize(ac, &size) == (HRESULT)0x88890001UL); /* AUDCLNT_E_NOT_INITIALIZED */
    W2A_EXPECT(ac_Start(ac) == (HRESULT)0x88890001UL);
    /* 100 ms asked for. */
    W2A_EXPECT(ac_Initialize(ac, 0, 0, 1000000, 0, kFmt48, NULL) == DX_S_OK);
    W2A_EXPECT(ac_Initialize(ac, 0, 0, 1000000, 0, kFmt48, NULL) == (HRESULT)0x88890002UL);
    W2A_EXPECT(ac_GetBufferSize(ac, &size) == DX_S_OK && size == 4800u);
    W2A_EXPECT(ac_GetService(ac, &kIID_IAudioRenderClient, (void**)&rc) == DX_S_OK);
    /* Filled before Start: the padding is what was written, however long it waits. */
    W2A_EXPECT(arc_GetBuffer(rc, 4800, &data) == DX_S_OK);
    memset(data, 1, 4800 * 4);
    W2A_EXPECT(arc_GetBuffer(rc, 1, &data) == (HRESULT)0x88890007UL); /* AUDCLNT_E_OUT_OF_ORDER */
    W2A_EXPECT(arc_ReleaseBuffer(rc, 4800, 0) == DX_S_OK);
    const unsigned t0 = g_fad.now_ms;
    W2A_EXPECT(ac_GetCurrentPadding(ac, &pad) == DX_S_OK && pad == 4800u);
    W2A_EXPECT(arc_GetBuffer(rc, 1, &data) == (HRESULT)0x88890006UL); /* AUDCLNT_E_BUFFER_TOO_LARGE */
    W2A_EXPECT(g_fad.now_ms == t0);                                   /* none of these calls sleeps */
    fad_forget();
    W2A_EXPECT(ac_Start(ac) == DX_S_OK);
    W2A_EXPECT(ac_Start(ac) == (HRESULT)0x88890005UL); /* AUDCLNT_E_NOT_STOPPED */
    W2A_EXPECT(ac_Reset(ac) == (HRESULT)0x88890005UL);
    fad_advance(30);
    W2A_EXPECT(ac_GetCurrentPadding(ac, &pad) == DX_S_OK && pad > 0u && pad < 4800u);
    /* Silence is written, not skipped. */
    W2A_EXPECT(arc_GetBuffer(rc, 480, &data) == DX_S_OK);
    W2A_EXPECT(arc_ReleaseBuffer(rc, 480, 2 /* AUDCLNT_BUFFERFLAGS_SILENT */) == DX_S_OK);
    fad_advance(200);
    W2A_EXPECT(g_fad.rec_frames == 5280u && g_fad.rec[0] == 0x0101 && g_fad.rec[4800 * 2] == 0);
    W2A_EXPECT(ac_GetCurrentPadding(ac, &pad) == DX_S_OK && pad == 0u);
    W2A_EXPECT(ac_Stop(ac) == DX_S_OK);
    W2A_EXPECT(ac_Reset(ac) == DX_S_OK);
    arc_Release(rc);
    ac_Release(ac);

    static const unsigned char adpcm[18] = {2, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 4, 0, 0, 0};
    ac = new_client(dev);
    W2A_EXPECT(ac_Initialize(ac, 0, 0, 0, 0, adpcm, NULL) == (HRESULT)0x88890008UL); /* UNSUPPORTED_FORMAT */
    ac_Release(ac);
}

static void check_capture_events(void)
{
    MMDeviceImpl* mic = dev_alloc_flow(1u);
    AudioClientImpl* ac = new_client(mic);
    W2A_EXPECT(ac_Initialize(ac, 0, EVENTCALLBACK, 0, 0, kFmt48, NULL) == DX_S_OK);
    W2A_EXPECT(ac_SetEventHandle(ac, (void*)0x304) == DX_S_OK);
    fad_forget();
    g_cap_reads = 0;
    W2A_EXPECT(ac_Start(ac) == DX_S_OK);
    W2A_EXPECT(g_cap_reads > 0); /* the first read switches the microphone on */
    fad_advance(50);
    W2A_EXPECT(g_fad.events == 0u); /* no packet yet */
    for (int i = 0; i < 5; ++i)
    {
        g_cap_pos += 1920u;
        fad_advance(10);
    }
    W2A_EXPECT(g_fad.events == 5u);
    ac_Release(ac);
    dev_Release(mic);
    g_cap_pos = 0;
}

static void check_names(MMDeviceImpl* dev)
{
    static const unsigned char kFriendlyName[20] = {0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e, 0x80, 0x20,
                                                    0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0, 14,   0,    0,    0};
    void* store = NULL;
    W2A_EXPECT(dev_OpenPropertyStore(dev, 0, &store) == DX_S_OK && store);
    if (!store)
        return;
    unsigned long long var[3] = {~0ull, ~0ull, ~0ull};
    PropertyStoreImpl* ps = (PropertyStoreImpl*)store;
    MmPropertyKey key;
    memcpy(&key, kFriendlyName, sizeof(key));
    W2A_EXPECT(ps->lpVtbl[2] == (void*)ps_Release && ps->lpVtbl[5] == (void*)ps_GetValue);
    W2A_EXPECT(ps_GetValue(ps, &key, var) == DX_S_OK);
    W2A_EXPECT((var[0] & 0xFFFFu) == 31u); /* VT_LPWSTR */
    const wchar_t16* name = (const wchar_t16*)(size_t)var[1];
    W2A_EXPECT((var[0] & 0xFFFFu) == 31u && name[0] == 'D' && name[6] == ' ');
    if ((var[0] & 0xFFFFu) == 31u)
        free((void*)name);
    key.pid = 99u; /* a property it does not have: VT_EMPTY */
    W2A_EXPECT(ps_GetValue(ps, &key, var) == DX_S_OK && (var[0] & 0xFFFFu) == 0u);
    W2A_EXPECT(ps_Release(ps) == 0u);
}

static AudioClientImpl* g_raced;
static HRESULT g_raced_result;
static void start_raced(void)
{
    g_raced_result = ac_Start(g_raced);
}
/* Two threads start one client: one is told so, and it is linked once. */
static void check_first_start_race(MMDeviceImpl* dev)
{
    W2A_EXPECT(g_ac_started == NULL && g_duet_ae.users == 0u);
    g_raced = new_client(dev);
    W2A_EXPECT(ac_Initialize(g_raced, 0, 0, 0, 0, kFmt48, NULL) == DX_S_OK);
    g_raced_result = DX_E_POINTER;
    g_in_window = start_raced;
    const HRESULT first = ac_Start(g_raced);
    W2A_EXPECT(first == AUDCLNT_E_NOT_STOPPED && g_raced_result == DX_S_OK);
    W2A_EXPECT(g_ac_started == g_raced && g_raced->next != g_raced);
    W2A_EXPECT(g_duet_ae.users == 1u);
    if (g_ac_started == g_raced && g_raced->next == g_raced)
        exit(w2a_finish("gwa_wasapi")); /* the engine would walk that list for ever */
    fad_advance(50);
    W2A_EXPECT(ac_Stop(g_raced) == DX_S_OK && ac_Release(g_raced) == 0u);
    W2A_EXPECT(g_ac_started == NULL && g_duet_ae.users == 0u && fad_threads_alive() == 0);
}

int main(void)
{
    MMDeviceImpl* dev = dev_alloc();
    check_events(dev);
    check_event_driven_stream(dev, 48000u, 48000u);
    check_event_driven_stream(dev, 44100u, 48000u);
    check_exclusive_events(dev, 48000u, 100000, 480u, 0u);
    check_exclusive_events(dev, 48000u, 100000, 480u, 15u);
    check_exclusive_events(dev, 48000u, 30000, 144u, 0u);
    check_exclusive_events(dev, 44100u, 200000, 882u, 5u);
    check_exclusive_timer(dev);
    check_states(dev);
    check_capture_events();
    check_names(dev);
    check_first_start_race(dev);
    dev_Release(dev);
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_wasapi");
}
