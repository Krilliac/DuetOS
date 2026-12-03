/*
 * userland/libs/mmdevapi/mmdevapi.c — DuetOS WASAPI (MMDevice / IAudioClient).
 *
 * Implements COM activation via DllGetClassObject(CLSID_MMDeviceEnumerator)
 * and ActivateAudioInterfaceAsync, handing out IMMDeviceEnumerator ->
 * IMMDevice -> IAudioClient -> IAudioRenderClient wired directly to the
 * kernel HDA audio backend via SYS_AUDIO_DEVICE_INFO (198) and
 * SYS_AUDIO_WRITE (210).
 *
 * Build: tools/build/build-stub-dll.sh (base 0x104F0000).
 */

#include "../dx_shared.h"

typedef unsigned short wchar_t16;
typedef long long REFERENCE_TIME;

static long long mmdev_audio_info(unsigned long long op)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)198 /* SYS_AUDIO_DEVICE_INFO */), "D"((long long)op)
                     : "memory");
    return rv;
}

static long long mmdev_audio_write(const void* pcm, DWORD byte_len)
{
    if (!pcm || byte_len == 0)
        return 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)210 /* SYS_AUDIO_WRITE */), "D"((long long)pcm), "S"((long long)byte_len)
                     : "memory");
    return rv;
}

static unsigned long long mmdev_now_ns(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)18 /* SYS_NOW_NS */) : "memory");
    return (unsigned long long)rv;
}

static void mmdev_sleep_ms(unsigned long long ms)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)19 /* SYS_SLEEP_MS */), "D"((long long)ms) : "memory");
    (void)rv;
}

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

/* ---------------------------------------------------------------- *
 * IAudioRenderClient (IUnknown + GetBuffer / ReleaseBuffer)        *
 * ---------------------------------------------------------------- */

typedef struct AudioClientImpl AudioClientImpl;
static ULONG ac_AddRef(AudioClientImpl* self);
static ULONG ac_Release(AudioClientImpl* self);
static void ac_advance_clock(AudioClientImpl* ac);
static void ac_record_submit(AudioClientImpl* ac, UINT num_frames);
static void ac_pace_after_submit(AudioClientImpl* ac, UINT num_frames);

typedef struct AudioRenderClientImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    AudioClientImpl* client;
    UINT block_align;
    UINT buffer_frames;
    BYTE* staging;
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
    UINT need = num_frames * (self->block_align ? self->block_align : 4u);
    if (need == 0)
        need = 4u;
    if (!self->staging || self->staging_bytes < need)
    {
        if (self->staging)
            dx_heap_free(self->staging);
        self->staging = (BYTE*)dx_heap_alloc(need);
        if (!self->staging)
        {
            self->staging_bytes = 0;
            *ppData = NULL;
            return DX_E_OUTOFMEMORY;
        }
        self->staging_bytes = need;
    }
    dx_memzero(self->staging, need);
    *ppData = self->staging;
    return DX_S_OK;
}

static HRESULT arc_ReleaseBuffer(AudioRenderClientImpl* self, UINT num_frames, DWORD flags)
{
    ac_record_submit(self->client, num_frames);
    if ((flags & 2u /* AUDCLNT_BUFFERFLAGS_SILENT */) == 0 && self->staging && num_frames > 0)
    {
        UINT bytes = num_frames * (self->block_align ? self->block_align : 4u);
        if (bytes > self->staging_bytes)
            bytes = self->staging_bytes;
        (void)mmdev_audio_write(self->staging, bytes);
    }
    ac_pace_after_submit(self->client, num_frames);
    return DX_S_OK;
}

static void* const g_arc_vtbl[5] = {
    (void*)arc_QueryInterface, (void*)arc_AddRef, (void*)arc_Release, (void*)arc_GetBuffer, (void*)arc_ReleaseBuffer,
};

/* ---------------------------------------------------------------- *
 * IAudioClient (IUnknown(3) + 12 methods)                          *
 * ---------------------------------------------------------------- */

struct AudioClientImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT sample_rate;
    UINT channels;
    UINT bits;
    UINT buffer_frames;
    int started;
    UINT queued_frames;
    unsigned long long last_ns;
};

static void ac_advance_clock(AudioClientImpl* ac)
{
    if (!ac)
        return;
    unsigned long long now = mmdev_now_ns();
    if (!ac->started || ac->last_ns == 0ULL)
    {
        ac->last_ns = now;
        return;
    }
    if (now <= ac->last_ns)
        return;
    unsigned long long dt_ns = now - ac->last_ns;
    UINT sr = ac->sample_rate ? ac->sample_rate : 48000u;
    if (dt_ns > 2000000000ULL)
    {
        ac->queued_frames = 0u;
        ac->last_ns = now;
        return;
    }
    unsigned long long drained = (dt_ns * (unsigned long long)sr) / 1000000000ULL;
    if (drained > 0ULL)
    {
        unsigned long long consumed_ns = (drained * 1000000000ULL) / (unsigned long long)sr;
        ac->last_ns += consumed_ns;
        if (drained >= (unsigned long long)ac->queued_frames)
            ac->queued_frames = 0u;
        else
            ac->queued_frames -= (UINT)drained;
    }
}

static void ac_record_submit(AudioClientImpl* ac, UINT num_frames)
{
    if (!ac)
        return;
    ac_advance_clock(ac);
    ac->queued_frames += num_frames;
    if (ac->buffer_frames > 0u && ac->queued_frames > ac->buffer_frames)
        ac->queued_frames = ac->buffer_frames;
}

static void ac_pace_after_submit(AudioClientImpl* ac, UINT num_frames)
{
    if (!ac || !ac->started || ac->buffer_frames == 0u)
        return;
    if (ac->queued_frames * 4u >= ac->buffer_frames * 3u)
    {
        UINT sr = ac->sample_rate ? ac->sample_rate : 48000u;
        unsigned long long pace_ms = ((unsigned long long)num_frames * 1000ULL) / (unsigned long long)sr;
        if (pace_ms < 5ULL)
            pace_ms = 5ULL;
        if (pace_ms > 20ULL)
            pace_ms = 20ULL;
        mmdev_sleep_ms(pace_ms);
        ac_advance_clock(ac);
    }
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
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}

static HRESULT ac_Initialize(AudioClientImpl* self, DWORD share_mode, DWORD stream_flags, REFERENCE_TIME buf_dur,
                             REFERENCE_TIME periodicity, const void* fmt, REFIID audio_session)
{
    (void)share_mode;
    (void)stream_flags;
    (void)buf_dur;
    (void)periodicity;
    (void)audio_session;
    if (fmt)
    {
        const BYTE* w = (const BYTE*)fmt;
        WORD ch = *(const WORD*)(w + 2);
        DWORD sr = *(const DWORD*)(w + 4);
        WORD bps = *(const WORD*)(w + 14);
        if (ch > 0 && ch <= 8)
            self->channels = ch;
        if (sr >= 8000 && sr <= 192000)
            self->sample_rate = sr;
        if (bps >= 8 && bps <= 32)
            self->bits = bps;
    }
    return DX_S_OK;
}

static HRESULT ac_GetBufferSize(AudioClientImpl* self, UINT* out_frames)
{
    if (!out_frames)
        return DX_E_POINTER;
    *out_frames = self->buffer_frames;
    return DX_S_OK;
}

static HRESULT ac_GetStreamLatency(AudioClientImpl* self, REFERENCE_TIME* out_lat)
{
    (void)self;
    if (!out_lat)
        return DX_E_POINTER;
    *out_lat = 100000LL; /* 10 ms */
    return DX_S_OK;
}

static HRESULT ac_GetCurrentPadding(AudioClientImpl* self, UINT* out_pad)
{
    if (!out_pad)
        return DX_E_POINTER;
    ac_advance_clock(self);
    if (self->started && self->buffer_frames > 0u && self->queued_frames * 4u >= self->buffer_frames * 3u)
    {
        mmdev_sleep_ms(5ULL);
        ac_advance_clock(self);
    }
    *out_pad = self->queued_frames;
    return DX_S_OK;
}

static HRESULT ac_IsFormatSupported(AudioClientImpl* self, DWORD share_mode, const void* fmt, void** closest)
{
    (void)self;
    (void)share_mode;
    (void)fmt;
    if (closest)
        *closest = NULL;
    return DX_S_OK;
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
        *min_per = 30000LL; /* 3 ms */
    return DX_S_OK;
}

static HRESULT ac_Start(AudioClientImpl* self)
{
    self->started = 1;
    self->last_ns = mmdev_now_ns();
    return DX_S_OK;
}

static HRESULT ac_Stop(AudioClientImpl* self)
{
    ac_advance_clock(self);
    self->started = 0;
    return DX_S_OK;
}

static HRESULT ac_Reset(AudioClientImpl* self)
{
    self->started = 0;
    self->queued_frames = 0u;
    self->last_ns = 0ULL;
    return DX_S_OK;
}

static HRESULT ac_SetEventHandle(AudioClientImpl* self, void* h)
{
    (void)self;
    (void)h;
    return DX_S_OK;
}

static HRESULT ac_GetService(AudioClientImpl* self, REFIID riid, void** ppv)
{
    if (!ppv)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IAudioRenderClient))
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
        rc->block_align = (self->channels ? self->channels : 2u) * ((self->bits ? self->bits : 16u) / 8u);
        rc->buffer_frames = self->buffer_frames;
        *ppv = rc;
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
    (void)self;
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
        long long sr = mmdev_audio_info(1);
        long long ch = mmdev_audio_info(2);
        long long bps = mmdev_audio_info(3);
        ac->sample_rate = (sr > 0) ? (UINT)sr : 48000u;
        ac->channels = (ch > 0) ? (UINT)ch : 2u;
        ac->bits = (bps > 0) ? (UINT)bps : 16u;
        ac->buffer_frames = 4096u;
        *ppv = ac;
        return DX_S_OK;
    }
    *ppv = NULL;
    return DX_E_NOINTERFACE;
}

static HRESULT dev_OpenPropertyStore(MMDeviceImpl* self, DWORD access, void** ppProps)
{
    (void)self;
    (void)access;
    if (ppProps)
        *ppProps = NULL;
    return DX_E_NOINTERFACE;
}

static HRESULT dev_GetId(MMDeviceImpl* self, wchar_t16** ppstrId)
{
    (void)self;
    if (!ppstrId)
        return DX_E_POINTER;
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

static MMDeviceImpl* dev_alloc(void)
{
    MMDeviceImpl* d = (MMDeviceImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    d->lpVtbl = g_dev_vtbl;
    d->refcount = 1;
    return d;
}

/* ---------------------------------------------------------------- *
 * IMMDeviceCollection (IUnknown(3) + GetCount / Item)              *
 * ---------------------------------------------------------------- */

typedef struct MMDeviceCollectionImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT count;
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
    MMDeviceImpl* d = dev_alloc();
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
    long long n = mmdev_audio_info(0);
    c->count = (dataFlow == 1u /* eCapture */) ? 0u : ((n > 0) ? (UINT)n : 1u);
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
        *ppEndpoint = NULL;
        return (HRESULT)0x80070490L; /* ERROR_NOT_FOUND */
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
    (void)pwstrId;
    if (!ppDevice)
        return DX_E_POINTER;
    MMDeviceImpl* d = dev_alloc();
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
