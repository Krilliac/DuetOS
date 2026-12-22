/*
 * userland/libs/mmdevapi/mmdevapi.c — DuetOS WASAPI (MMDevice / IAudioClient).
 *
 * Implements COM activation via DllGetClassObject(CLSID_MMDeviceEnumerator)
 * and ActivateAudioInterfaceAsync, handing out IMMDeviceEnumerator ->
 * IMMDevice -> IAudioClient -> IAudioRenderClient. A render client owns an
 * endpoint buffer in its own format; the engine thread
 * (common/duet_audio_engine.h) empties the buffers of all started clients
 * into the kernel's playback ring and signals event-driven clients once per
 * 10 ms period. Capture reads the kernel's ring on the caller's thread.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x104F0000).
 */

#define DUET_AE_STREAM DUET_AE_STREAM_WASAPI
#include "../common/duet_audio_engine.h"
#include "../dx_shared.h"

typedef unsigned short wchar_t16;
typedef long long REFERENCE_TIME;

#ifndef DUETOS_MMDEVAPI_HOST_TEST
static long long mmdev_audio_info(unsigned long long op)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)198 /* SYS_AUDIO_DEVICE_INFO */), "D"((long long)op)
                     : "memory");
    return rv;
}

static long long mmdev_audio_read(void* dst, DWORD byte_len)
{
    if (!dst || byte_len == 0)
        return 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)235 /* SYS_AUDIO_READ */), "D"((long long)dst), "S"((long long)byte_len)
                     : "memory");
    return rv;
}

static unsigned long long mmdev_now_ns(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)18 /* SYS_NOW_NS */) : "memory");
    return (unsigned long long)rv;
}

static void mmdev_event_set(void* h)
{
    duet_ae_sys_event_set((DuetAePtr)h);
}
#endif /* !DUETOS_MMDEVAPI_HOST_TEST */

#define AUDCLNT_E_NOT_INITIALIZED ((HRESULT)0x88890001UL)
#define AUDCLNT_E_ALREADY_INITIALIZED ((HRESULT)0x88890002UL)
#define AUDCLNT_E_NOT_STOPPED ((HRESULT)0x88890005UL)
#define AUDCLNT_E_BUFFER_TOO_LARGE ((HRESULT)0x88890006UL)
#define AUDCLNT_E_OUT_OF_ORDER ((HRESULT)0x88890007UL)
#define AUDCLNT_E_UNSUPPORTED_FORMAT ((HRESULT)0x88890008UL)
#define AUDCLNT_E_INVALID_SIZE ((HRESULT)0x88890009UL)
#define AUDCLNT_E_BUFFER_OPERATION_PENDING ((HRESULT)0x8889000BUL)
#define AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED ((HRESULT)0x88890011UL)
#define AUDCLNT_E_BUFDURATION_PERIOD_NOT_EQUAL ((HRESULT)0x88890013UL)
#define AUDCLNT_E_BUFFER_SIZE_ERROR ((HRESULT)0x88890016UL)
#define AUDCLNT_E_EVENTHANDLE_NOT_SET ((HRESULT)0x88890014UL)
#define AUDCLNT_E_SERVICE_NOT_RUNNING ((HRESULT)0x88890010UL)
#define AUDCLNT_SHAREMODE_EXCLUSIVE 1u
#define AUDCLNT_STREAMFLAGS_EVENTCALLBACK 0x00040000u
#define AUDCLNT_BUFFERFLAGS_SILENT 0x2u

/* Well-known WASAPI / MMDevice GUIDs */
static const DxGuid kIID_IClassFactory = {0x00000001, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const DxGuid kCLSID_MMDeviceEnumerator = {
    0xbcde0395, 0xe52f, 0x467c, {0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e}};
static const DxGuid kIID_IMMDeviceEnumerator = {
    0xa95664d2, 0x9614, 0x4f35, {0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6}};
static const DxGuid kIID_IMMDeviceCollection = {
    0x0bd7a1be, 0x7a1a, 0x44db, {0x83, 0x97, 0xcc, 0x53, 0x92, 0x38, 0x7b, 0x5e}};
static const DxGuid kIID_IMMDevice = {0xd666063f, 0x1587, 0x4e43, {0x81, 0xf1, 0xb9, 0x48, 0xe8, 0x07, 0x36, 0x3f}};
static const DxGuid kIID_IAudioClient = {0x1cb9ad4c, 0xdbfa, 0x4c32, {0xb1, 0x78, 0xc2, 0xf5, 0x68, 0xa7, 0x03, 0xb2}};
static const DxGuid kIID_IAudioRenderClient = {
    0xf294acfc, 0x3146, 0x4483, {0xa7, 0xbf, 0xad, 0xdc, 0xa7, 0xc2, 0x60, 0xe2}};
static const DxGuid kIID_IAudioCaptureClient = {
    0xc8adbd64, 0xe71e, 0x48a0, {0xa4, 0xde, 0x18, 0x5c, 0x39, 0x5c, 0xd3, 0x17}};
static const DxGuid kIID_ISimpleAudioVolume = {
    0x87ce5498, 0x68d6, 0x44e5, {0x92, 0x15, 0x6d, 0xa4, 0x7e, 0xf8, 0x83, 0xd8}};
static const DxGuid kIID_IAudioClock = {0xcd63314f, 0x3fba, 0x4a1b, {0x81, 0x2c, 0xef, 0x96, 0x35, 0x87, 0x28, 0xe7}};

/* ---------------------------------------------------------------- *
 * IAudioRenderClient (IUnknown + GetBuffer / ReleaseBuffer)        *
 * ---------------------------------------------------------------- */

typedef struct AudioClientImpl AudioClientImpl;
static ULONG ac_AddRef(AudioClientImpl* self);
static ULONG ac_Release(AudioClientImpl* self);
static UINT64 ac_position_bytes(AudioClientImpl* ac);
static HRESULT ac_reserve(AudioClientImpl* ac, UINT num_frames);
static HRESULT ac_commit(AudioClientImpl* ac, const BYTE* data, UINT num_frames);

typedef struct AudioRenderClientImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    AudioClientImpl* client;
    UINT block_align;
    BYTE* staging; /* what GetBuffer handed out; copied to the endpoint buffer by ReleaseBuffer */
    UINT staging_bytes;
} AudioRenderClientImpl;

static HRESULT arc_QueryInterface(AudioRenderClientImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IAudioRenderClient))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG arc_AddRef(AudioRenderClientImpl* self)
{
    return ++self->refcount;
}

static ULONG arc_Release(AudioRenderClientImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->client)
            ac_Release(self->client);
        if (self->staging)
            dx_heap_free(self->staging);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT arc_GetBuffer(AudioRenderClientImpl* self, UINT num_frames, BYTE** ppData)
{
    if (!ppData)
        return DX_E_POINTER;
    *ppData = NULL;
    const HRESULT hr = ac_reserve(self->client, num_frames);
    if (hr != DX_S_OK || num_frames == 0u)
        return hr;
    const UINT need = num_frames * self->block_align; /* at most the endpoint buffer's size */
    if (self->staging_bytes < need)
    {
        if (self->staging)
            dx_heap_free(self->staging);
        self->staging = (BYTE*)dx_heap_alloc(need);
        self->staging_bytes = self->staging ? need : 0u;
        if (!self->staging)
        {
            (void)ac_commit(self->client, NULL, 0u);
            return DX_E_OUTOFMEMORY;
        }
    }
    dx_memzero(self->staging, need);
    *ppData = self->staging;
    return DX_S_OK;
}

static HRESULT arc_ReleaseBuffer(AudioRenderClientImpl* self, UINT num_frames, DWORD flags)
{
    return ac_commit(self->client, (flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0u ? NULL : self->staging, num_frames);
}

static void* const g_arc_vtbl[5] = {
    (void*)arc_QueryInterface, (void*)arc_AddRef, (void*)arc_Release, (void*)arc_GetBuffer, (void*)arc_ReleaseBuffer,
};

/* ---------------------------------------------------------------- *
 * IAudioCaptureClient (IUnknown + GetBuffer / ReleaseBuffer /      *
 *                      GetNextPacketSize)                          *
 * ---------------------------------------------------------------- */

typedef struct AudioCaptureClientImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    AudioClientImpl* client;
    UINT format_code;
    UINT channels;
    UINT block_align;
    BYTE* staging;
    UINT staging_bytes;
    UINT staged_frames;
} AudioCaptureClientImpl;

static HRESULT acc_QueryInterface(AudioCaptureClientImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IAudioCaptureClient))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG acc_AddRef(AudioCaptureClientImpl* self)
{
    return ++self->refcount;
}

static ULONG acc_Release(AudioCaptureClientImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->client)
            ac_Release(self->client);
        if (self->staging)
            dx_heap_free(self->staging);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static void acc_pull_packet(AudioCaptureClientImpl* self)
{
    if (!self || self->staged_frames > 0u)
        return;
    short raw_s16[256u * 2u];
    long long got_frames = mmdev_audio_read(raw_s16, sizeof(raw_s16));
    if (got_frames <= 0)
        return;
    UINT frames = (got_frames > 256LL) ? 256u : (UINT)got_frames;
    UINT ch = (self->channels >= 1u && self->channels <= DUET_AUDIO_MAX_CHANNELS) ? self->channels : 2u;
    UINT tight_align = ch * duet_audio_bytes_per_sample(self->format_code);
    UINT need = frames * tight_align;
    if (!self->staging || self->staging_bytes < need)
    {
        if (self->staging)
            dx_heap_free(self->staging);
        self->staging = (BYTE*)dx_heap_alloc(need);
        if (!self->staging)
        {
            self->staging_bytes = 0u;
            return;
        }
        self->staging_bytes = need;
    }
    if (self->format_code == DUET_AUDIO_FMT_S16 && ch == 2u)
        dx_memcpy(self->staging, raw_s16, (SIZE_T)frames * 4u);
    else
        (void)duet_audio_convert_from_s16_stereo(raw_s16, frames, self->staging, self->format_code, ch);
    self->staged_frames = frames;
}

static HRESULT acc_GetBuffer(AudioCaptureClientImpl* self, BYTE** ppData, UINT32* pNumFramesToRead, DWORD* pdwFlags,
                             UINT64* pu64DevicePosition, UINT64* pu64QPCPosition)
{
    if (!ppData || !pNumFramesToRead || !pdwFlags)
        return DX_E_POINTER;
    acc_pull_packet(self);
    if (self->staged_frames == 0u || !self->staging)
    {
        *ppData = NULL;
        *pNumFramesToRead = 0u;
        *pdwFlags = 2u; /* AUDCLNT_BUFFERFLAGS_SILENT */
    }
    else
    {
        *ppData = self->staging;
        *pNumFramesToRead = self->staged_frames;
        *pdwFlags = 0u;
    }
    if (pu64DevicePosition)
    {
        long long pos_bytes = mmdev_audio_info(9);
        *pu64DevicePosition = (pos_bytes > 0) ? (UINT64)(pos_bytes / 4LL) : 0ULL;
    }
    if (pu64QPCPosition)
        *pu64QPCPosition = (UINT64)(mmdev_now_ns() / 100ULL);
    return DX_S_OK;
}

static HRESULT acc_ReleaseBuffer(AudioCaptureClientImpl* self, UINT32 num_frames)
{
    if (!self)
        return DX_E_POINTER;
    if (num_frames >= self->staged_frames)
        self->staged_frames = 0u;
    else
        self->staged_frames -= num_frames;
    return DX_S_OK;
}

static HRESULT acc_GetNextPacketSize(AudioCaptureClientImpl* self, UINT32* pNumFramesInNextPacket)
{
    if (!pNumFramesInNextPacket)
        return DX_E_POINTER;
    acc_pull_packet(self);
    *pNumFramesInNextPacket = self->staged_frames;
    return DX_S_OK;
}

static void* const g_acc_vtbl[6] = {
    (void*)acc_QueryInterface, (void*)acc_AddRef,        (void*)acc_Release,
    (void*)acc_GetBuffer,      (void*)acc_ReleaseBuffer, (void*)acc_GetNextPacketSize,
};

/* ---------------------------------------------------------------- *
 * ISimpleAudioVolume (IUnknown + Set/GetMasterVolume, Set/GetMute) *
 * ---------------------------------------------------------------- */

typedef struct SimpleAudioVolumeImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    AudioClientImpl* client;
} SimpleAudioVolumeImpl;

static HRESULT sav_QueryInterface(SimpleAudioVolumeImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_ISimpleAudioVolume))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG sav_AddRef(SimpleAudioVolumeImpl* self)
{
    return ++self->refcount;
}
static ULONG sav_Release(SimpleAudioVolumeImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->client)
            ac_Release(self->client);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT sav_SetMasterVolume(SimpleAudioVolumeImpl* self, float level, REFIID ctx);
static HRESULT sav_GetMasterVolume(SimpleAudioVolumeImpl* self, float* level);
static HRESULT sav_SetMute(SimpleAudioVolumeImpl* self, BOOL mute, REFIID ctx);
static HRESULT sav_GetMute(SimpleAudioVolumeImpl* self, BOOL* mute);

static void* const g_sav_vtbl[7] = {
    (void*)sav_QueryInterface,  (void*)sav_AddRef,  (void*)sav_Release, (void*)sav_SetMasterVolume,
    (void*)sav_GetMasterVolume, (void*)sav_SetMute, (void*)sav_GetMute,
};

/* ---------------------------------------------------------------- *
 * IAudioClock (IUnknown + GetFrequency / GetPosition / GetChars)   *
 * ---------------------------------------------------------------- */

typedef struct AudioClockImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    AudioClientImpl* client;
} AudioClockImpl;

static HRESULT clk_QueryInterface(AudioClockImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IAudioClock))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG clk_AddRef(AudioClockImpl* self)
{
    return ++self->refcount;
}
static ULONG clk_Release(AudioClockImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->client)
            ac_Release(self->client);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT clk_GetFrequency(AudioClockImpl* self, UINT64* freq);
static HRESULT clk_GetPosition(AudioClockImpl* self, UINT64* pos, UINT64* qpc);
static HRESULT clk_GetCharacteristics(AudioClockImpl* self, DWORD* chars)
{
    (void)self;
    if (!chars)
        return DX_E_POINTER;
    *chars = 1u; /* AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ */
    return DX_S_OK;
}

static void* const g_clk_vtbl[6] = {
    (void*)clk_QueryInterface, (void*)clk_AddRef,      (void*)clk_Release,
    (void*)clk_GetFrequency,   (void*)clk_GetPosition, (void*)clk_GetCharacteristics,
};

/* ---------------------------------------------------------------- *
 * IAudioClient (IUnknown(3) + 12 methods)                          *
 * ---------------------------------------------------------------- */

#define AC_MIN_PERIOD 30000LL /* 3 ms, in 100 ns */
#define AC_MAX_BUFFER_MS 2000u

struct AudioClientImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    DWORD data_flow; /* 0 = eRender, 1 = eCapture */
    UINT sample_rate;
    UINT channels;
    UINT bits;
    UINT format_code;
    UINT block_align;
    UINT buffer_frames;
    float volume;
    int muted;
    int initialized;
    int started;
    DWORD stream_flags;
    void* event;
    int holds_engine; /* started once: owns one duet_ae_acquire */
    /* Render: the endpoint buffer, `fifo_frames` frames in the client's
     * format. fifo_read is the oldest frame, fifo_fill the padding. It is the
     * buffer the client knows, or two of them with whole_buffers. */
    int whole_buffers; /* exclusive and event-driven: one whole buffer per event */
    BYTE* fifo;
    UINT fifo_frames;
    UINT fifo_read;
    UINT fifo_fill;
    UINT reserved;       /* frames GetBuffer handed out, not released yet */
    DuetAeU32 signal_ms; /* when the event was set last (or Start was called) */
    DuetAudioStreamState resample;
    UINT64 frames_mixed; /* frames the engine took since the last Reset */
    DuetAeU64 end;       /* engine time at which the last of them has been heard */
    /* Capture. */
    DWORD last_dma_pos;
    unsigned long long total_dma_bytes;
    struct AudioClientImpl* next; /* g_ac_started */
};

/* Clients that were started at least once. The list and all stream state from
 * `started` on are guarded by duet_ae_lock; a client leaves the list, and the
 * engine's turn ends, before it is freed. */
static AudioClientImpl* g_ac_started = NULL;

static HRESULT sav_SetMasterVolume(SimpleAudioVolumeImpl* self, float level, REFIID ctx)
{
    (void)ctx;
    if (!self || !self->client)
        return DX_E_POINTER;
    if (level < 0.0f)
        level = 0.0f;
    if (level > 1.0f)
        level = 1.0f;
    self->client->volume = level;
    return DX_S_OK;
}
static HRESULT sav_GetMasterVolume(SimpleAudioVolumeImpl* self, float* level)
{
    if (!level)
        return DX_E_POINTER;
    *level = (self && self->client) ? self->client->volume : 1.0f;
    return DX_S_OK;
}
static HRESULT sav_SetMute(SimpleAudioVolumeImpl* self, BOOL mute, REFIID ctx)
{
    (void)ctx;
    if (!self || !self->client)
        return DX_E_POINTER;
    self->client->muted = mute ? 1 : 0;
    return DX_S_OK;
}
static HRESULT sav_GetMute(SimpleAudioVolumeImpl* self, BOOL* mute)
{
    if (!mute)
        return DX_E_POINTER;
    *mute = (self && self->client && self->client->muted) ? 1 : 0;
    return DX_S_OK;
}

static HRESULT clk_GetFrequency(AudioClockImpl* self, UINT64* freq)
{
    if (!freq)
        return DX_E_POINTER;
    UINT sr = (self && self->client && self->client->sample_rate) ? self->client->sample_rate : 48000u;
    UINT align = (self && self->client && self->client->block_align) ? self->client->block_align : 4u;
    *freq = (UINT64)sr * (UINT64)align;
    return DX_S_OK;
}
static HRESULT clk_GetPosition(AudioClockImpl* self, UINT64* pos, UINT64* qpc)
{
    if (!pos)
        return DX_E_POINTER;
    *pos = (self && self->client) ? ac_position_bytes(self->client) : 0ULL;
    if (qpc)
        *qpc = (UINT64)(mmdev_now_ns() / 100ULL);
    return DX_S_OK;
}

static UINT duet_ae_client_mix(short* block, UINT frames, DuetAeU64 start)
{
    UINT longest = 0u;
    duet_ae_lock();
    for (AudioClientImpl* ac = g_ac_started; ac; ac = ac->next)
    {
        if (!ac->started || ac->data_flow == 1u || ac->fifo_fill == 0u)
            continue;
        DuetAudioMixParams p;
        duet_audio_params_init_default(&p);
        p.src_format = ac->format_code;
        p.src_channels = ac->channels;
        p.src_sample_rate = ac->sample_rate;
        p.master_gain_q15 = ac->muted ? 0 : duet_audio_float_to_gain_q15(ac->volume);
        UINT at = 0u;
        while (at < frames && ac->fifo_fill != 0u)
        {
            UINT run = ac->fifo_frames - ac->fifo_read; /* up to the wrap */
            if (run > ac->fifo_fill)
                run = ac->fifo_fill;
            UINT used = 0u;
            at += duet_audio_stream_mix(&ac->resample, ac->fifo + (SIZE_T)ac->fifo_read * ac->block_align, run, &used,
                                        &p, block + at * 2u, frames - at, 1);
            ac->fifo_read = (ac->fifo_read + used) % ac->fifo_frames;
            ac->fifo_fill -= used;
            ac->frames_mixed += used;
        }
        if (at != 0u)
            ac->end = start + at;
        if (at > longest)
            longest = at;
    }
    duet_ae_unlock();
    return longest;
}

/* Room for the client's next packet: any frame at all, or a whole buffer. */
static int ac_has_room(const AudioClientImpl* ac)
{
    return ac->fifo_frames - ac->fifo_fill >= (ac->whole_buffers ? ac->buffer_frames : 1u);
}

/* Once per period: tell event-driven clients that there is room (or, for
 * capture, that the device has recorded more). With whole buffers the room
 * itself sets the pace: a client that lost time catches up. */
static int duet_ae_client_service(DuetAeU64 played)
{
    (void)played;
    int started = 0;
    const DuetAeU32 now = duet_ae_sys_now_ms();
    duet_ae_lock();
    for (AudioClientImpl* ac = g_ac_started; ac; ac = ac->next)
    {
        if (!ac->started)
            continue;
        started = 1;
        if (ac->event == NULL || (!ac->whole_buffers && now - ac->signal_ms < DUET_AE_PERIOD_MS))
            continue;
        if (ac->data_flow == 1u)
        {
            const DWORD pos = (DWORD)mmdev_audio_info(9ULL);
            if (pos == ac->last_dma_pos)
                continue;
            ac->total_dma_bytes += (pos - ac->last_dma_pos) & 16383u; /* 16 KiB capture ring */
            ac->last_dma_pos = pos;
        }
        else if (!ac_has_room(ac))
        {
            continue;
        }
        ac->signal_ms = now;
        mmdev_event_set(ac->event);
    }
    duet_ae_unlock();
    return started;
}

/* IAudioClock position: bytes of the client's format that have been heard
 * (for capture: recorded by the device). */
static UINT64 ac_position_bytes(AudioClientImpl* ac)
{
    UINT64 bytes;
    duet_ae_lock();
    if (ac->data_flow == 1u)
    {
        const DWORD pos = (DWORD)mmdev_audio_info(9ULL);
        ac->total_dma_bytes += (pos - ac->last_dma_pos) & 16383u;
        ac->last_dma_pos = pos;
        bytes = ac->total_dma_bytes;
    }
    else
    {
        UINT64 unheard = 0u;
        if (ac->end > g_duet_ae.played)
            unheard = (ac->end - g_duet_ae.played) * ac->sample_rate / 48000u;
        bytes = (ac->frames_mixed > unheard ? ac->frames_mixed - unheard : 0u) * ac->block_align;
    }
    duet_ae_unlock();
    return bytes;
}

/* GetBuffer: claim room for `num_frames`.
 *
 * With whole buffers a set event can be older than the packet the client has
 * just handed over: the engine cannot see whether the client took it for this
 * buffer or for the one before. Such a client does not expect a refusal, so
 * wait for the buffer that is being played. */
static HRESULT ac_reserve(AudioClientImpl* ac, UINT num_frames)
{
    if (ac->whole_buffers && num_frames != 0u && num_frames != ac->buffer_frames)
        return AUDCLNT_E_BUFFER_SIZE_ERROR;
    const DuetAeU32 since = duet_ae_sys_now_ms();
    for (;;)
    {
        HRESULT hr = DX_S_OK;
        duet_ae_lock();
        if (ac->reserved != 0u)
            hr = AUDCLNT_E_OUT_OF_ORDER;
        else if (num_frames > ac->fifo_frames - ac->fifo_fill)
            hr = AUDCLNT_E_BUFFER_TOO_LARGE;
        else
            ac->reserved = num_frames;
        const int wait = hr == AUDCLNT_E_BUFFER_TOO_LARGE && ac->whole_buffers && ac->started;
        duet_ae_unlock();
        /* The engine plays or drops a buffer in its own time, whatever the
         * device does; the limit only keeps a fault there from hanging the client. */
        if (!wait || duet_ae_sys_now_ms() - since > AC_MAX_BUFFER_MS + 1000u)
            return hr;
        duet_ae_sys_sleep_ms(1u);
    }
}

/* ReleaseBuffer: append `num_frames` frames, or silence when `data` is NULL. */
static HRESULT ac_commit(AudioClientImpl* ac, const BYTE* data, UINT num_frames)
{
    HRESULT hr = DX_S_OK;
    duet_ae_lock();
    if (num_frames != 0u && ac->reserved == 0u)
        hr = AUDCLNT_E_OUT_OF_ORDER;
    else if (num_frames > ac->reserved)
        hr = AUDCLNT_E_INVALID_SIZE;
    if (hr == DX_S_OK)
    {
        const BYTE silence = ac->format_code == DUET_AUDIO_FMT_U8 ? 0x80u : 0u;
        UINT done = 0u;
        while (done < num_frames)
        {
            const UINT at = (ac->fifo_read + ac->fifo_fill) % ac->fifo_frames;
            UINT run = ac->fifo_frames - at;
            if (run > num_frames - done)
                run = num_frames - done;
            BYTE* dst = ac->fifo + (SIZE_T)at * ac->block_align;
            const SIZE_T n = (SIZE_T)run * ac->block_align;
            if (data)
                dx_memcpy(dst, data + (SIZE_T)done * ac->block_align, n);
            else
                for (SIZE_T i = 0; i < n; ++i)
                    dst[i] = silence;
            ac->fifo_fill += run;
            done += run;
        }
        ac->reserved = 0u;
    }
    const int next = hr == DX_S_OK && num_frames != 0u && ac->whole_buffers && ac->started && ac_has_room(ac);
    duet_ae_unlock();
    if (next)
        duet_ae_kick(); /* ask for the next buffer now: one per 10 ms would never refill the queue */
    return hr;
}

static HRESULT ac_QueryInterface(AudioClientImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IAudioClient))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG ac_AddRef(AudioClientImpl* self)
{
    return ++self->refcount;
}

static ULONG ac_Release(AudioClientImpl* self)
{
    if (--self->refcount != 0)
        return self->refcount;
    duet_ae_lock();
    for (AudioClientImpl** link = &g_ac_started; *link; link = &(*link)->next)
    {
        if (*link == self)
        {
            *link = self->next;
            break;
        }
    }
    duet_ae_unlock();
    duet_ae_quiesce();
    if (self->holds_engine)
        duet_ae_release(); /* the last client ends the thread and waits for it */
    if (self->fifo)
        dx_heap_free(self->fifo);
    dx_heap_free(self);
    return 0;
}

static HRESULT ac_Initialize(AudioClientImpl* self, DWORD share_mode, DWORD stream_flags, REFERENCE_TIME buf_dur,
                             REFERENCE_TIME periodicity, const void* fmt, REFIID audio_session)
{
    (void)audio_session;
    if (self->initialized)
        return AUDCLNT_E_ALREADY_INITIALIZED;
    if (!fmt)
        return DX_E_POINTER;
    if (!duet_audio_format_ok(fmt))
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    /* Exclusive streams are mixed like shared ones, but the event-driven kind
     * has a contract of its own: two buffers of exactly the period asked for. */
    const int whole = share_mode == AUDCLNT_SHAREMODE_EXCLUSIVE && (stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK);
    if (whole && (buf_dur != periodicity || buf_dur <= 0))
        return AUDCLNT_E_BUFDURATION_PERIOD_NOT_EQUAL;
    if (whole && buf_dur > AC_MAX_BUFFER_MS * 10000LL)
        return AUDCLNT_E_BUFFER_SIZE_ERROR;
    duet_audio_parse_waveformat(fmt, &self->format_code, &self->channels, &self->sample_rate, &self->bits,
                                &self->block_align);
    /* The buffer asked for, at least two periods and a bit (22 ms, as Windows
     * gives an event-driven client), at most 2 s. */
    unsigned long long dur_ms = buf_dur > 0 ? (unsigned long long)buf_dur / 10000ULL : 0ULL;
    if (dur_ms < 22ULL)
        dur_ms = 22ULL;
    if (dur_ms > AC_MAX_BUFFER_MS)
        dur_ms = AC_MAX_BUFFER_MS;
    UINT frames = (UINT)(dur_ms * self->sample_rate / 1000ULL);
    if (whole)
    {
        const REFERENCE_TIME dur = buf_dur < AC_MIN_PERIOD ? AC_MIN_PERIOD : buf_dur;
        frames = (UINT)(((unsigned long long)dur * self->sample_rate + 5000000ULL) / 10000000ULL);
    }
    if (self->data_flow != 1u)
    {
        self->fifo_frames = whole ? frames * 2u : frames;
        self->fifo = (BYTE*)dx_heap_alloc((SIZE_T)self->fifo_frames * self->block_align);
        if (!self->fifo)
            return DX_E_OUTOFMEMORY;
        self->buffer_frames = frames;
        self->whole_buffers = whole;
    }
    self->stream_flags = stream_flags;
    self->initialized = 1;
    return DX_S_OK;
}

static HRESULT ac_GetBufferSize(AudioClientImpl* self, UINT* out_frames)
{
    if (!out_frames)
        return DX_E_POINTER;
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    *out_frames = self->buffer_frames;
    return DX_S_OK;
}

static HRESULT ac_GetStreamLatency(AudioClientImpl* self, REFERENCE_TIME* out_lat)
{
    (void)self;
    if (!out_lat)
        return DX_E_POINTER;
    *out_lat = DUET_AE_TARGET_FRAMES / 48LL * 10000LL; /* what the engine keeps queued */
    return DX_S_OK;
}

static HRESULT ac_GetCurrentPadding(AudioClientImpl* self, UINT* out_pad)
{
    if (!out_pad)
        return DX_E_POINTER;
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    duet_ae_lock();
    *out_pad = self->fifo_fill;
    if (self->whole_buffers) /* of the buffer the client fills next: 0 when it may */
        *out_pad = self->fifo_fill > self->buffer_frames ? self->fifo_fill - self->buffer_frames : 0u;
    duet_ae_unlock();
    return DX_S_OK;
}

static HRESULT ac_IsFormatSupported(AudioClientImpl* self, DWORD share_mode, const void* fmt, void** closest)
{
    (void)self;
    (void)share_mode;
    if (closest)
        *closest = NULL;
    if (!fmt)
        return DX_E_POINTER;
    /* Same question ac_Initialize asks, so the two cannot disagree. No
     * closest match is offered in either share mode. */
    return duet_audio_format_ok(fmt) ? DX_S_OK : AUDCLNT_E_UNSUPPORTED_FORMAT;
}

static HRESULT ac_GetMixFormat(AudioClientImpl* self, void** pp_fmt)
{
    if (!pp_fmt)
        return DX_E_POINTER;
    BYTE* w = (BYTE*)dx_heap_alloc(18);
    if (!w)
    {
        *pp_fmt = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(w, 18);
    WORD ch = (WORD)(self->channels ? self->channels : 2u);
    DWORD sr = self->sample_rate ? self->sample_rate : 48000u;
    WORD bps = (WORD)(self->bits ? self->bits : 16u);
    WORD align = (WORD)(ch * (bps / 8u));
    *(WORD*)(w + 0) = 1u; /* WAVE_FORMAT_PCM */
    *(WORD*)(w + 2) = ch;
    *(DWORD*)(w + 4) = sr;
    *(DWORD*)(w + 8) = sr * (DWORD)align;
    *(WORD*)(w + 12) = align;
    *(WORD*)(w + 14) = bps;
    *(WORD*)(w + 16) = 0u;
    *pp_fmt = w;
    return DX_S_OK;
}

static HRESULT ac_GetDevicePeriod(AudioClientImpl* self, REFERENCE_TIME* def_per, REFERENCE_TIME* min_per)
{
    (void)self;
    if (def_per)
        *def_per = 100000LL; /* 10 ms */
    if (min_per)
        *min_per = AC_MIN_PERIOD;
    return DX_S_OK;
}

static HRESULT ac_Start(AudioClientImpl* self)
{
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    if ((self->stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0u && self->event == NULL)
        return AUDCLNT_E_EVENTHANDLE_NOT_SET;
    duet_ae_lock();
    const int started = self->started;
    const int held = self->holds_engine;
    duet_ae_unlock();
    if (started)
        return AUDCLNT_E_NOT_STOPPED;
    if (!held)
    {
        if (!duet_ae_acquire())
            return AUDCLNT_E_SERVICE_NOT_RUNNING; /* no thread to play it */
        duet_ae_lock();
        const int raced = self->holds_engine; /* another thread's Start got here first */
        if (!raced)
        {
            self->holds_engine = 1;
            self->next = g_ac_started;
            g_ac_started = self;
        }
        duet_ae_unlock();
        if (raced)
            duet_ae_release();
    }
    if (self->data_flow == 1u)
    {
        /* The first read switches the microphone on; an event-driven client
         * reads only after its first event. */
        short frame[2];
        (void)mmdev_audio_read(frame, sizeof(frame));
    }
    duet_ae_lock();
    if (self->started)
    {
        duet_ae_unlock();
        return AUDCLNT_E_NOT_STOPPED;
    }
    self->started = 1;
    self->signal_ms = duet_ae_sys_now_ms();
    duet_ae_unlock();
    duet_ae_kick();
    return DX_S_OK;
}

static HRESULT ac_Stop(AudioClientImpl* self)
{
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    duet_ae_lock();
    const int was_started = self->started;
    self->started = 0;
    duet_ae_unlock();
    return was_started ? DX_S_OK : (HRESULT)1 /* S_FALSE */;
}

static HRESULT ac_Reset(AudioClientImpl* self)
{
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    HRESULT hr = DX_S_OK;
    duet_ae_lock();
    if (self->started)
        hr = AUDCLNT_E_NOT_STOPPED;
    else if (self->reserved != 0u)
        hr = AUDCLNT_E_BUFFER_OPERATION_PENDING;
    else
    {
        self->fifo_read = 0u;
        self->fifo_fill = 0u;
        self->frames_mixed = 0u;
        self->end = 0u;
        self->total_dma_bytes = 0u;
        duet_audio_stream_reset(&self->resample);
    }
    duet_ae_unlock();
    return hr;
}

static HRESULT ac_SetEventHandle(AudioClientImpl* self, void* h)
{
    if (!h)
        return DX_E_INVALIDARG;
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    if ((self->stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) == 0u)
        return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    duet_ae_lock();
    self->event = h;
    duet_ae_unlock();
    return DX_S_OK;
}

static HRESULT ac_GetService(AudioClientImpl* self, REFIID riid, void** ppv)
{
    if (!ppv)
        return DX_E_POINTER;
    *ppv = NULL;
    if (!self->initialized)
        return AUDCLNT_E_NOT_INITIALIZED;
    if (dx_guid_eq(riid, &kIID_IAudioRenderClient) && self->data_flow != 1u)
    {
        AudioRenderClientImpl* rc = (AudioRenderClientImpl*)dx_heap_alloc(sizeof(*rc));
        if (!rc)
        {
            *ppv = NULL;
            return DX_E_OUTOFMEMORY;
        }
        dx_memzero(rc, sizeof(*rc));
        rc->lpVtbl = g_arc_vtbl;
        rc->refcount = 1;
        rc->client = self;
        ac_AddRef(self);
        rc->block_align = self->block_align;
        *ppv = rc;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IAudioCaptureClient))
    {
        AudioCaptureClientImpl* cc = (AudioCaptureClientImpl*)dx_heap_alloc(sizeof(*cc));
        if (!cc)
        {
            *ppv = NULL;
            return DX_E_OUTOFMEMORY;
        }
        dx_memzero(cc, sizeof(*cc));
        cc->lpVtbl = g_acc_vtbl;
        cc->refcount = 1;
        cc->client = self;
        ac_AddRef(self);
        cc->format_code = self->format_code;
        cc->channels = self->channels ? self->channels : 2u;
        cc->block_align =
            self->block_align ? self->block_align : (cc->channels * ((self->bits ? self->bits : 16u) / 8u));
        *ppv = cc;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_ISimpleAudioVolume))
    {
        SimpleAudioVolumeImpl* sv = (SimpleAudioVolumeImpl*)dx_heap_alloc(sizeof(*sv));
        if (!sv)
        {
            *ppv = NULL;
            return DX_E_OUTOFMEMORY;
        }
        sv->lpVtbl = g_sav_vtbl;
        sv->refcount = 1;
        sv->client = self;
        ac_AddRef(self);
        *ppv = sv;
        return DX_S_OK;
    }
    if (dx_guid_eq(riid, &kIID_IAudioClock))
    {
        AudioClockImpl* ck = (AudioClockImpl*)dx_heap_alloc(sizeof(*ck));
        if (!ck)
        {
            *ppv = NULL;
            return DX_E_OUTOFMEMORY;
        }
        ck->lpVtbl = g_clk_vtbl;
        ck->refcount = 1;
        ck->client = self;
        ac_AddRef(self);
        *ppv = ck;
        return DX_S_OK;
    }
    *ppv = NULL;
    return DX_E_NOINTERFACE;
}

static void* const g_ac_vtbl[15] = {
    (void*)ac_QueryInterface,
    (void*)ac_AddRef,
    (void*)ac_Release,
    (void*)ac_Initialize,
    (void*)ac_GetBufferSize,
    (void*)ac_GetStreamLatency,
    (void*)ac_GetCurrentPadding,
    (void*)ac_IsFormatSupported,
    (void*)ac_GetMixFormat,
    (void*)ac_GetDevicePeriod,
    (void*)ac_Start,
    (void*)ac_Stop,
    (void*)ac_Reset,
    (void*)ac_SetEventHandle,
    (void*)ac_GetService,
};

/* ---------------------------------------------------------------- *
 * IMMDevice (IUnknown(3) + Activate/OpenPropertyStore/GetId/GetState)
 * ---------------------------------------------------------------- */

typedef struct MMDeviceImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    DWORD data_flow; /* 0 = eRender, 1 = eCapture */
} MMDeviceImpl;

static HRESULT dev_QueryInterface(MMDeviceImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IMMDevice))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG dev_AddRef(MMDeviceImpl* self)
{
    return ++self->refcount;
}

static ULONG dev_Release(MMDeviceImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT dev_Activate(MMDeviceImpl* self, REFIID iid, DWORD clsctx, void* params, void** ppv)
{
    (void)clsctx;
    (void)params;
    if (!ppv)
        return DX_E_POINTER;
    if (dx_guid_eq(iid, &kIID_IAudioClient))
    {
        AudioClientImpl* ac = (AudioClientImpl*)dx_heap_alloc(sizeof(*ac));
        if (!ac)
        {
            *ppv = NULL;
            return DX_E_OUTOFMEMORY;
        }
        dx_memzero(ac, sizeof(*ac));
        ac->lpVtbl = g_ac_vtbl;
        ac->refcount = 1;
        DWORD flow = self ? self->data_flow : 0u;
        ac->data_flow = flow;
        long long sr = mmdev_audio_info(flow == 1u ? 5ULL : 1ULL);
        long long ch = mmdev_audio_info(flow == 1u ? 6ULL : 2ULL);
        long long bps = mmdev_audio_info(flow == 1u ? 7ULL : 3ULL);
        ac->sample_rate = (sr > 0) ? (UINT)sr : 48000u;
        ac->channels = (ch > 0) ? (UINT)ch : 2u;
        ac->bits = (bps > 0) ? (UINT)bps : 16u;
        ac->format_code = DUET_AUDIO_FMT_S16;
        ac->block_align = ac->channels * (ac->bits / 8u);
        ac->buffer_frames = 4096u;
        ac->volume = 1.0f;
        ac->muted = 0;
        long long init_pos = mmdev_audio_info(flow == 1u ? 9ULL : 8ULL);
        ac->last_dma_pos = (init_pos > 0) ? (DWORD)init_pos : 0u;
        *ppv = ac;
        return DX_S_OK;
    }
    *ppv = NULL;
    return DX_E_NOINTERFACE;
}

/* IPropertyStore of an endpoint: read-only, holds its names. */
static const DxGuid kIID_IPropertyStore = {
    0x886d8eeb, 0x8cf2, 0x4446, {0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99}};

typedef struct MmPropertyKey
{
    DxGuid fmtid;
    DWORD pid;
} MmPropertyKey;

#define MMDEV_NAME_PROPS 3u
static const MmPropertyKey kNameKeys[MMDEV_NAME_PROPS] = {
    /* PKEY_Device_FriendlyName, PKEY_Device_DeviceDesc, PKEY_DeviceInterface_FriendlyName */
    {{0xa45c254e, 0xdf1c, 0x4efd, {0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0}}, 14u},
    {{0xa45c254e, 0xdf1c, 0x4efd, {0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0}}, 2u},
    {{0x026e516e, 0xb814, 0x414b, {0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22}}, 2u},
};

typedef struct PropertyStoreImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    DWORD data_flow;
} PropertyStoreImpl;

static HRESULT ps_QueryInterface(PropertyStoreImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IPropertyStore))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG ps_AddRef(PropertyStoreImpl* self)
{
    return ++self->refcount;
}

static ULONG ps_Release(PropertyStoreImpl* self)
{
    if (--self->refcount != 0)
        return self->refcount;
    dx_heap_free(self);
    return 0;
}

static HRESULT ps_GetCount(PropertyStoreImpl* self, DWORD* count)
{
    (void)self;
    if (!count)
        return DX_E_POINTER;
    *count = MMDEV_NAME_PROPS;
    return DX_S_OK;
}

static HRESULT ps_GetAt(PropertyStoreImpl* self, DWORD index, MmPropertyKey* key)
{
    (void)self;
    if (!key)
        return DX_E_POINTER;
    if (index >= MMDEV_NAME_PROPS)
        return DX_E_INVALIDARG;
    dx_memcpy(key, &kNameKeys[index], sizeof(*key));
    return DX_S_OK;
}

/* `var` is a PROPVARIANT: a 16-bit type at 0, the value at 8. A property the
 * store does not have is VT_EMPTY with S_OK, as IPropertyStore documents. */
static HRESULT ps_GetValue(PropertyStoreImpl* self, const MmPropertyKey* key, void* var)
{
    static const wchar_t16 kSpeakers[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'S', 'p', 'e', 'a', 'k', 'e', 'r', 's', 0};
    static const wchar_t16 kMicrophone[] = {'D', 'u', 'e', 't', 'O', 'S', ' ', 'M', 'i',
                                            'c', 'r', 'o', 'p', 'h', 'o', 'n', 'e', 0};
    if (!key || !var)
        return DX_E_POINTER;
    dx_memzero(var, 24u);
    UINT i = 0;
    while (i < MMDEV_NAME_PROPS && !(key->pid == kNameKeys[i].pid && dx_guid_eq(&key->fmtid, &kNameKeys[i].fmtid)))
        ++i;
    if (i == MMDEV_NAME_PROPS)
        return DX_S_OK;
    const int mic = self->data_flow == 1u;
    const SIZE_T bytes = mic ? sizeof(kMicrophone) : sizeof(kSpeakers);
    void* name = dx_heap_alloc(bytes); /* the caller frees it (CoTaskMemFree) */
    if (!name)
        return DX_E_OUTOFMEMORY;
    dx_memcpy(name, mic ? kMicrophone : kSpeakers, bytes);
    *(WORD*)var = 31u; /* VT_LPWSTR */
    *(void**)((BYTE*)var + 8) = name;
    return DX_S_OK;
}

static HRESULT ps_SetValue(PropertyStoreImpl* self, const MmPropertyKey* key, const void* var)
{
    (void)self;
    (void)key;
    (void)var;
    return (HRESULT)0x80030005UL; /* STG_E_ACCESSDENIED */
}

static HRESULT ps_Commit(PropertyStoreImpl* self)
{
    (void)self;
    return DX_S_OK;
}

static void* const g_ps_vtbl[8] = {
    (void*)ps_QueryInterface, (void*)ps_AddRef,   (void*)ps_Release,  (void*)ps_GetCount,
    (void*)ps_GetAt,          (void*)ps_GetValue, (void*)ps_SetValue, (void*)ps_Commit,
};

static HRESULT dev_OpenPropertyStore(MMDeviceImpl* self, DWORD access, void** ppProps)
{
    if (!ppProps)
        return DX_E_POINTER;
    *ppProps = NULL;
    if (access != 0u)                 /* STGM_READ */
        return (HRESULT)0x80070005UL; /* E_ACCESSDENIED */
    PropertyStoreImpl* ps = (PropertyStoreImpl*)dx_heap_alloc(sizeof(*ps));
    if (!ps)
        return DX_E_OUTOFMEMORY;
    ps->lpVtbl = g_ps_vtbl;
    ps->refcount = 1;
    ps->data_flow = self->data_flow;
    *ppProps = ps;
    return DX_S_OK;
}

static HRESULT dev_GetId(MMDeviceImpl* self, wchar_t16** ppstrId)
{
    if (!ppstrId)
        return DX_E_POINTER;
    if (self && self->data_flow == 1u)
    {
        static const wchar_t16 kCapId[] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'H', 'D',
                                           'A', '-', 'C', 'a', 'p', '-', '0', 0};
        wchar_t16* copy = (wchar_t16*)dx_heap_alloc(sizeof(kCapId));
        if (!copy)
            return DX_E_OUTOFMEMORY;
        for (unsigned i = 0; i < sizeof(kCapId) / sizeof(wchar_t16); ++i)
            copy[i] = kCapId[i];
        *ppstrId = copy;
        return DX_S_OK;
    }
    static const wchar_t16 kId[] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'H', 'D', 'A', '-', '0', 0};
    wchar_t16* copy = (wchar_t16*)dx_heap_alloc(sizeof(kId));
    if (!copy)
        return DX_E_OUTOFMEMORY;
    for (unsigned i = 0; i < sizeof(kId) / sizeof(wchar_t16); ++i)
        copy[i] = kId[i];
    *ppstrId = copy;
    return DX_S_OK;
}

static HRESULT dev_GetState(MMDeviceImpl* self, DWORD* pdwState)
{
    (void)self;
    if (!pdwState)
        return DX_E_POINTER;
    *pdwState = 1u; /* DEVICE_STATE_ACTIVE */
    return DX_S_OK;
}

static void* const g_dev_vtbl[7] = {
    (void*)dev_QueryInterface,    (void*)dev_AddRef, (void*)dev_Release,  (void*)dev_Activate,
    (void*)dev_OpenPropertyStore, (void*)dev_GetId,  (void*)dev_GetState,
};

static MMDeviceImpl* dev_alloc_flow(DWORD data_flow)
{
    MMDeviceImpl* d = (MMDeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    d->lpVtbl = g_dev_vtbl;
    d->refcount = 1;
    d->data_flow = data_flow;
    return d;
}

static MMDeviceImpl* dev_alloc(void)
{
    return dev_alloc_flow(0u);
}

/* ---------------------------------------------------------------- *
 * IMMDeviceCollection (IUnknown(3) + GetCount / Item)              *
 * ---------------------------------------------------------------- */

typedef struct MMDeviceCollectionImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT count;
    UINT render_count;
    DWORD data_flow;
} MMDeviceCollectionImpl;

static HRESULT col_QueryInterface(MMDeviceCollectionImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IMMDeviceCollection))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG col_AddRef(MMDeviceCollectionImpl* self)
{
    return ++self->refcount;
}

static ULONG col_Release(MMDeviceCollectionImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT col_GetCount(MMDeviceCollectionImpl* self, UINT* pcDevices)
{
    if (!pcDevices)
        return DX_E_POINTER;
    *pcDevices = self->count;
    return DX_S_OK;
}

static HRESULT col_Item(MMDeviceCollectionImpl* self, UINT nDevice, void** ppDevice)
{
    if (!ppDevice)
        return DX_E_POINTER;
    if (nDevice >= self->count)
    {
        *ppDevice = NULL;
        return DX_E_INVALIDARG;
    }
    DWORD flow = (self->data_flow == 1u || (self->data_flow == 2u && nDevice >= self->render_count)) ? 1u : 0u;
    MMDeviceImpl* d = dev_alloc_flow(flow);
    if (!d)
    {
        *ppDevice = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *ppDevice = d;
    return DX_S_OK;
}

static void* const g_col_vtbl[5] = {
    (void*)col_QueryInterface, (void*)col_AddRef, (void*)col_Release, (void*)col_GetCount, (void*)col_Item,
};

/* ---------------------------------------------------------------- *
 * IMMDeviceEnumerator (IUnknown(3) + 5 methods)                    *
 * ---------------------------------------------------------------- */

typedef struct MMDeviceEnumImpl
{
    void* const* lpVtbl;
    ULONG refcount;
} MMDeviceEnumImpl;

static HRESULT enum_QueryInterface(MMDeviceEnumImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IMMDeviceEnumerator))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG enum_AddRef(MMDeviceEnumImpl* self)
{
    return ++self->refcount;
}

static ULONG enum_Release(MMDeviceEnumImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT enum_EnumAudioEndpoints(MMDeviceEnumImpl* self, DWORD dataFlow, DWORD stateMask, void** ppDevices)
{
    (void)self;
    (void)stateMask;
    if (!ppDevices)
        return DX_E_POINTER;
    MMDeviceCollectionImpl* c = (MMDeviceCollectionImpl*)dx_heap_alloc(sizeof(*c));
    if (!c)
    {
        *ppDevices = NULL;
        return DX_E_OUTOFMEMORY;
    }
    c->lpVtbl = g_col_vtbl;
    c->refcount = 1;
    c->data_flow = dataFlow;
    long long n_render = mmdev_audio_info(0);
    long long n_cap = mmdev_audio_info(4);
    UINT r_cnt = (n_render > 0) ? (UINT)n_render : 1u;
    UINT c_cnt = (n_cap > 0) ? (UINT)n_cap : 0u;
    c->render_count = r_cnt;
    if (dataFlow == 1u /* eCapture */)
        c->count = c_cnt;
    else if (dataFlow == 2u /* eAll */)
        c->count = r_cnt + c_cnt;
    else
        c->count = r_cnt;
    *ppDevices = c;
    return DX_S_OK;
}

static HRESULT enum_GetDefaultAudioEndpoint(MMDeviceEnumImpl* self, DWORD dataFlow, DWORD role, void** ppEndpoint)
{
    (void)self;
    (void)role;
    if (!ppEndpoint)
        return DX_E_POINTER;
    if (dataFlow == 1u /* eCapture */)
    {
        if (mmdev_audio_info(4) <= 0)
        {
            *ppEndpoint = NULL;
            return (HRESULT)0x80070490L; /* ERROR_NOT_FOUND */
        }
        MMDeviceImpl* cap = dev_alloc_flow(1u);
        if (!cap)
        {
            *ppEndpoint = NULL;
            return DX_E_OUTOFMEMORY;
        }
        *ppEndpoint = cap;
        return DX_S_OK;
    }
    MMDeviceImpl* d = dev_alloc();
    if (!d)
    {
        *ppEndpoint = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *ppEndpoint = d;
    return DX_S_OK;
}

static HRESULT enum_GetDevice(MMDeviceEnumImpl* self, const wchar_t16* pwstrId, void** ppDevice)
{
    (void)self;
    if (!ppDevice)
        return DX_E_POINTER;
    DWORD flow = 0u;
    if (pwstrId)
    {
        static const wchar_t16 kCapId[] = {'D', 'u', 'e', 't', 'O', 'S', '-', 'H', 'D',
                                           'A', '-', 'C', 'a', 'p', '-', '0', 0};
        int match = 1;
        for (unsigned i = 0; i < sizeof(kCapId) / sizeof(wchar_t16); ++i)
        {
            if (pwstrId[i] != kCapId[i])
            {
                match = 0;
                break;
            }
        }
        if (match)
            flow = 1u;
    }
    MMDeviceImpl* d = dev_alloc_flow(flow);
    if (!d)
    {
        *ppDevice = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *ppDevice = d;
    return DX_S_OK;
}

static HRESULT enum_RegisterEndpointNotificationCallback(MMDeviceEnumImpl* self, void* client)
{
    (void)self;
    (void)client;
    return DX_S_OK;
}

static HRESULT enum_UnregisterEndpointNotificationCallback(MMDeviceEnumImpl* self, void* client)
{
    (void)self;
    (void)client;
    return DX_S_OK;
}

static void* const g_enum_vtbl[8] = {
    (void*)enum_QueryInterface,
    (void*)enum_AddRef,
    (void*)enum_Release,
    (void*)enum_EnumAudioEndpoints,
    (void*)enum_GetDefaultAudioEndpoint,
    (void*)enum_GetDevice,
    (void*)enum_RegisterEndpointNotificationCallback,
    (void*)enum_UnregisterEndpointNotificationCallback,
};

/* ---------------------------------------------------------------- *
 * IClassFactory + DLL exports                                      *
 * ---------------------------------------------------------------- */

typedef struct MMClassFactory
{
    void* const* lpVtbl;
    ULONG refcount;
} MMClassFactory;

static HRESULT cf_QueryInterface(MMClassFactory* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IClassFactory))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}

static ULONG cf_AddRef(MMClassFactory* self)
{
    return ++self->refcount;
}
static ULONG cf_Release(MMClassFactory* self)
{
    return --self->refcount;
}

static HRESULT cf_CreateInstance(MMClassFactory* self, void* pUnkOuter, REFIID riid, void** ppv)
{
    (void)self;
    if (pUnkOuter != NULL)
        return (HRESULT)0x80040110L; /* CLASS_E_NOAGGREGATION */
    if (!ppv)
        return DX_E_POINTER;
    MMDeviceEnumImpl* e = (MMDeviceEnumImpl*)dx_heap_alloc(sizeof(*e));
    if (!e)
    {
        *ppv = NULL;
        return DX_E_OUTOFMEMORY;
    }
    e->lpVtbl = g_enum_vtbl;
    e->refcount = 1;
    HRESULT hr = enum_QueryInterface(e, riid, ppv);
    enum_Release(e);
    return hr;
}

static HRESULT cf_LockServer(MMClassFactory* self, BOOL fLock)
{
    (void)self;
    (void)fLock;
    return DX_S_OK;
}

static void* const g_cf_vtbl[5] = {
    (void*)cf_QueryInterface, (void*)cf_AddRef, (void*)cf_Release, (void*)cf_CreateInstance, (void*)cf_LockServer,
};

static MMClassFactory g_mm_factory = {g_cf_vtbl, 1};

__declspec(dllexport) HRESULT DllGetClassObject(REFIID rclsid, REFIID riid, void** ppv)
{
    if (!ppv)
        return DX_E_POINTER;
    if (dx_guid_eq(rclsid, &kCLSID_MMDeviceEnumerator))
        return cf_QueryInterface(&g_mm_factory, riid, ppv);
    *ppv = NULL;
    return (HRESULT)0x80040111L; /* CLASS_E_CLASSNOTAVAILABLE */
}

__declspec(dllexport) HRESULT DllCanUnloadNow(void)
{
    return (HRESULT)1; /* S_FALSE */
}

__declspec(dllexport) HRESULT ActivateAudioInterfaceAsync(const wchar_t16* deviceInterfacePath, REFIID riid,
                                                          void* activationParams, void* completionHandler,
                                                          void** activationOperation)
{
    (void)deviceInterfacePath;
    (void)riid;
    (void)activationParams;
    (void)completionHandler;
    if (activationOperation)
        *activationOperation = NULL;
    return DX_E_NOINTERFACE;
}
