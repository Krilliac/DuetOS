/*
 * userland/libs/dsound/dsound.c — DuetOS DirectSound v0.
 *
 * Apps create an IDirectSound, then secondary buffers with audio
 * data. v0 hands out objects whose Lock/Unlock map to a heap region
 * (so apps can write into the buffer); Play succeeds but no audio
 * actually streams to the DSP — the kernel HDA mixer isn't yet
 * wired through here.
 *
 * Exports:
 *   DirectSoundCreate, DirectSoundCreate8, DirectSoundEnumerateA,
 *   DirectSoundEnumerateW, GetDeviceID
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102A0000).
 */

#include "../common/duet_audio_mix.h"
#include "../dx_shared.h"

/* IID_IDirectSound = {279afa83-4981-11ce-a521-0020af0be560} */
static const DxGuid kIID_IDirectSound = {0x279afa83, 0x4981, 0x11ce, {0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60}};
/* IID_IDirectSound8 = {c50a7e93-f395-4834-9ef6-7fa99de50966} */
static const DxGuid kIID_IDirectSound8 = {0xc50a7e93, 0xf395, 0x4834, {0x9e, 0xf6, 0x7f, 0xa9, 0x9d, 0xe5, 0x09, 0x66}};
/* IID_IDirectSoundBuffer = {279afa85-4981-11ce-a521-0020af0be560} */
static const DxGuid kIID_IDirectSoundBuffer = {
    0x279afa85, 0x4981, 0x11ce, {0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60}};

/* ---------------------------------------------------------------- *
 * IDirectSoundBuffer — IUnknown(3) + 18 methods                    *
 *   slot 3  GetCaps, 4 GetCurrentPosition, 5 GetFormat, 6 GetVolume*
 *   slot 11 Lock, 12 Play, 13 SetCurrentPosition, 14 SetFormat,    *
 *   slot 15 SetVolume, 16 SetPan, 17 SetFrequency, 18 Stop, 19 Unlock*
 * ---------------------------------------------------------------- */

#define DSB_VTBL_SLOTS 21

static long long ds_audio_info(unsigned long long op)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)198 /* SYS_AUDIO_DEVICE_INFO */), "D"((long long)op)
                     : "memory");
    return rv;
}

static long long ds_audio_write(const void* pcm, DWORD byte_len)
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

typedef struct DsBufferImpl
{
    void* const* lpVtbl;
    ULONG refcount;
    UINT bytes;
    UINT freq; /* sample rate */
    UINT channels;
    UINT bits;
    UINT format_code;
    UINT block_align;
    LONG volume_mb; /* DSBVOLUME_MIN (-10000) .. DSBVOLUME_MAX (0) */
    LONG pan_mb;    /* DSBPAN_LEFT (-10000) .. DSBPAN_RIGHT (+10000) */
    DWORD play_cursor;
    DWORD last_hw_pos;
    DWORD playing;
    BYTE* mem; /* primary mapping; Lock returns mem+offset */
} DsBufferImpl;

static void ds_submit_converted(DsBufferImpl* self, const void* data, DWORD bytes)
{
    if (!self || !data || bytes == 0u)
        return;
    UINT align = self->block_align ? self->block_align : 4u;
    UINT src_frames = bytes / align;
    if (src_frames == 0u)
        return;

    int base_gain = duet_audio_millibel_to_q15((int)self->volume_mb);
    int left_pan = (self->pan_mb > 0) ? duet_audio_millibel_to_q15(-(int)self->pan_mb) : DUET_AUDIO_Q15_UNITY;
    int right_pan = (self->pan_mb < 0) ? duet_audio_millibel_to_q15((int)self->pan_mb) : DUET_AUDIO_Q15_UNITY;
    int gain_l = duet_audio_scale_q15_i32(base_gain, left_pan);
    int gain_r = duet_audio_scale_q15_i32(base_gain, right_pan);

    if (self->format_code == DUET_AUDIO_FMT_S16 && self->channels == 2u && self->freq == 48000u &&
        gain_l == DUET_AUDIO_Q15_UNITY && gain_r == DUET_AUDIO_Q15_UNITY)
    {
        (void)ds_audio_write(data, src_frames * align);
        return;
    }

    DuetAudioMixParams mp;
    duet_audio_params_init_default(&mp);
    mp.src_format = self->format_code;
    mp.src_channels = self->channels ? self->channels : 2u;
    mp.src_sample_rate = self->freq ? self->freq : 48000u;
    mp.dst_sample_rate = 48000u;
    mp.use_matrix = 1;
    if (mp.src_channels == 1u)
    {
        mp.matrix_q15[0] = gain_l;
        mp.matrix_q15[1] = gain_r;
    }
    else
    {
        mp.matrix_q15[0] = gain_l;
        mp.matrix_q15[mp.src_channels + 1u] = gain_r;
    }

    UINT step = 128u;
    if (mp.src_sample_rate < 48000u)
    {
        step = (128u * mp.src_sample_rate) / 48000u;
        if (step == 0u)
            step = 1u;
    }
    short out_buf[256u * 2u];
    const BYTE* src = (const BYTE*)data;
    UINT off = 0u;
    while (off < src_frames)
    {
        UINT chunk = src_frames - off;
        if (chunk > step)
            chunk = step;
        UINT got = duet_audio_mix_to_s16_stereo(src + off * align, chunk, &mp, out_buf, 256u, 0);
        if (got > 0u)
            (void)ds_audio_write(out_buf, got * 4u);
        off += chunk;
    }
}

static HRESULT dsb_QueryInterface(DsBufferImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirectSoundBuffer))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG dsb_AddRef(DsBufferImpl* self)
{
    return ++self->refcount;
}
static ULONG dsb_Release(DsBufferImpl* self)
{
    if (--self->refcount == 0)
    {
        if (self->mem)
            dx_heap_free(self->mem);
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT dsb_GetCurrentPosition(DsBufferImpl* self, DWORD* play, DWORD* write)
{
    if (self->playing && self->bytes > 0u)
    {
        long long hw = ds_audio_info(8ULL);
        if (hw > 0 && (DWORD)hw != self->last_hw_pos)
        {
            DWORD cur = (DWORD)hw;
            DWORD delta = (cur >= self->last_hw_pos) ? (cur - self->last_hw_pos) : (16384u - self->last_hw_pos + cur);
            self->last_hw_pos = cur;
            self->play_cursor = (self->play_cursor + delta) % self->bytes;
        }
    }
    if (play)
        *play = self->play_cursor;
    if (write)
        *write = self->play_cursor;
    /* Advance cursor on every poll so apps that wait for it move on even when
     * hardware DMA is static on unrouted codecs. */
    self->play_cursor = (self->play_cursor + 32u) % (self->bytes ? self->bytes : 1u);
    return DX_S_OK;
}
static HRESULT dsb_Lock(DsBufferImpl* self, DWORD offset, DWORD bytes, void** ptr1, DWORD* bytes1, void** ptr2,
                        DWORD* bytes2, DWORD flags)
{
    (void)flags;
    if (!ptr1 || !bytes1 || !self->mem)
        return DX_E_POINTER;
    if (offset >= self->bytes)
        offset = 0;
    DWORD avail = self->bytes - offset;
    DWORD give = (bytes < avail) ? bytes : avail;
    *ptr1 = self->mem + offset;
    *bytes1 = give;
    if (ptr2)
        *ptr2 = NULL;
    if (bytes2)
        *bytes2 = 0;
    return DX_S_OK;
}
static HRESULT dsb_GetStatus(DsBufferImpl* self, DWORD* status)
{
    if (status)
        *status = self->playing ? 1u : 0u; /* DSBSTATUS_PLAYING */
    return DX_S_OK;
}
static HRESULT dsb_SetCurrentPosition(DsBufferImpl* self, DWORD pos)
{
    if (self->bytes > 0)
        self->play_cursor = pos % self->bytes;
    return DX_S_OK;
}
static HRESULT dsb_Unlock(DsBufferImpl* self, void* p1, DWORD n1, void* p2, DWORD n2)
{
    if (self->playing)
    {
        if (p1 && n1 > 0)
            ds_submit_converted(self, p1, n1);
        if (p2 && n2 > 0)
            ds_submit_converted(self, p2, n2);
    }
    return DX_S_OK;
}
static HRESULT dsb_Play(DsBufferImpl* self, DWORD reserved, DWORD priority, DWORD flags)
{
    (void)reserved;
    (void)priority;
    (void)flags;
    self->playing = 1;
    long long hw = ds_audio_info(8ULL);
    self->last_hw_pos = (hw > 0) ? (DWORD)hw : 0u;
    if (self->mem && self->bytes > self->play_cursor)
    {
        DWORD remain = self->bytes - self->play_cursor;
        ds_submit_converted(self, self->mem + self->play_cursor, remain);
    }
    return DX_S_OK;
}
static HRESULT dsb_Stop(DsBufferImpl* self)
{
    self->playing = 0;
    return DX_S_OK;
}
static HRESULT dsb_SetVolume(DsBufferImpl* self, LONG vol)
{
    if (!self)
        return DX_E_POINTER;
    if (vol < -10000)
        vol = -10000;
    if (vol > 0)
        vol = 0;
    self->volume_mb = vol;
    return DX_S_OK;
}
static HRESULT dsb_GetVolume(DsBufferImpl* self, LONG* vol)
{
    if (vol)
        *vol = self ? self->volume_mb : 0;
    return DX_S_OK;
}
static HRESULT dsb_SetPan(DsBufferImpl* self, LONG pan)
{
    if (!self)
        return DX_E_POINTER;
    if (pan < -10000)
        pan = -10000;
    if (pan > 10000)
        pan = 10000;
    self->pan_mb = pan;
    return DX_S_OK;
}
static HRESULT dsb_GetPan(DsBufferImpl* self, LONG* pan)
{
    if (pan)
        *pan = self ? self->pan_mb : 0;
    return DX_S_OK;
}
static HRESULT dsb_SetFrequency(DsBufferImpl* self, DWORD freq)
{
    if (!self)
        return DX_E_POINTER;
    if (freq >= 4000u && freq <= 192000u)
        self->freq = freq;
    return DX_S_OK;
}
static HRESULT dsb_GetFrequency(DsBufferImpl* self, DWORD* freq)
{
    if (freq)
        *freq = self ? self->freq : 48000u;
    return DX_S_OK;
}
static HRESULT dsb_SetFormat(DsBufferImpl* self, const void* fmt)
{
    if (!self || !fmt)
        return DX_E_POINTER;
    if (duet_audio_parse_waveformat(fmt, &self->format_code, &self->channels, &self->freq, &self->bits,
                                    &self->block_align) == DUET_AUDIO_PARSE_UNSUPPORTED)
        return (HRESULT)0x88780064UL; /* DSERR_BADFORMAT */
    return DX_S_OK;
}
/* DSBCAPS per dsound.h: five DWORDs, 20 bytes on x86 and x64. */
typedef struct DsBCapsC
{
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwUnlockTransferRate;
    DWORD dwPlayCpuOverhead;
} DsBCapsC;
_Static_assert(sizeof(DsBCapsC) == 20, "DSBCAPS size");
_Static_assert(__builtin_offsetof(DsBCapsC, dwBufferBytes) == 8, "DSBCAPS::dwBufferBytes");

/* DSCAPS per dsound.h: 24 DWORDs (dwSize .. dwReserved2), 96 bytes. */
typedef struct DsCapsC
{
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwMinSecondarySampleRate;
    DWORD dwMaxSecondarySampleRate;
    DWORD dwPrimaryBuffers;
    DWORD dwMaxHwMixingAllBuffers;
    DWORD dwMaxHwMixingStaticBuffers;
    DWORD dwMaxHwMixingStreamingBuffers;
    DWORD dwFreeHwMixingAllBuffers;
    DWORD dwFreeHwMixingStaticBuffers;
    DWORD dwFreeHwMixingStreamingBuffers;
    DWORD dwMaxHw3DAllBuffers;
    DWORD dwMaxHw3DStaticBuffers;
    DWORD dwMaxHw3DStreamingBuffers;
    DWORD dwFreeHw3DAllBuffers;
    DWORD dwFreeHw3DStaticBuffers;
    DWORD dwFreeHw3DStreamingBuffers;
    DWORD dwTotalHwMemBytes;
    DWORD dwFreeHwMemBytes;
    DWORD dwMaxContigFreeHwMemBytes;
    DWORD dwUnlockTransferRateHwBuffers;
    DWORD dwPlayCpuOverheadSwBuffers;
    DWORD dwReserved1;
    DWORD dwReserved2;
} DsCapsC;
_Static_assert(sizeof(DsCapsC) == 96, "DSCAPS size");
_Static_assert(__builtin_offsetof(DsCapsC, dwPrimaryBuffers) == 16, "DSCAPS::dwPrimaryBuffers");
_Static_assert(__builtin_offsetof(DsCapsC, dwReserved2) == 92, "DSCAPS::dwReserved2");

/* DSERR_INVALIDPARAM is E_INVALIDARG. Like DirectSound, the caller's
 * dwSize must be >= sizeof(DSBCAPS); we write exactly sizeof(DSBCAPS) bytes. */
static HRESULT dsb_GetCaps(DsBufferImpl* self, void* caps)
{
    if (!caps)
        return DX_E_INVALIDARG;
    DsBCapsC* c = (DsBCapsC*)caps;
    DWORD caller_size = c->dwSize;
    if (caller_size < sizeof(DsBCapsC))
        return DX_E_INVALIDARG;
    dx_memzero(c, sizeof(*c));
    c->dwSize = caller_size;
    c->dwFlags = 0x00000008u; /* DSBCAPS_LOCSOFTWARE */
    c->dwBufferBytes = self ? self->bytes : 0u;
    return DX_S_OK;
}
static HRESULT dsb_GetFormat(DsBufferImpl* self, void* fmt, DWORD size, DWORD* size_written)
{
    if (fmt && size >= 18)
    {
        UINT ch = (self && self->channels) ? self->channels : 2u;
        UINT sr = (self && self->freq) ? self->freq : 48000u;
        UINT bps = (self && self->bits) ? self->bits : 16u;
        UINT align = (self && self->block_align) ? self->block_align : (ch * (bps / 8u));
        BYTE* w = (BYTE*)fmt;
        dx_memzero(w, 18);
        *(WORD*)(w + 0) = (WORD)((self && self->format_code == DUET_AUDIO_FMT_F32) ? 3u : 1u);
        *(WORD*)(w + 2) = (WORD)ch;
        *(DWORD*)(w + 4) = (DWORD)sr;
        *(DWORD*)(w + 8) = (DWORD)(sr * align);
        *(WORD*)(w + 12) = (WORD)align;
        *(WORD*)(w + 14) = (WORD)bps;
    }
    if (size_written)
        *size_written = 18;
    return DX_S_OK;
}

static void* g_dsb_vtbl[DSB_VTBL_SLOTS];
static void dsb_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DSB_VTBL_SLOTS; ++i)
        g_dsb_vtbl[i] = DX_HSTUB;
    g_dsb_vtbl[0] = (void*)dsb_QueryInterface;
    g_dsb_vtbl[1] = (void*)dsb_AddRef;
    g_dsb_vtbl[2] = (void*)dsb_Release;
    g_dsb_vtbl[3] = (void*)dsb_GetCaps;
    g_dsb_vtbl[4] = (void*)dsb_GetCurrentPosition;
    g_dsb_vtbl[5] = (void*)dsb_GetFormat;
    g_dsb_vtbl[6] = (void*)dsb_GetVolume;
    g_dsb_vtbl[7] = (void*)dsb_GetPan;
    g_dsb_vtbl[8] = (void*)dsb_GetFrequency;
    g_dsb_vtbl[9] = (void*)dsb_GetStatus;
    g_dsb_vtbl[11] = (void*)dsb_Lock;
    g_dsb_vtbl[12] = (void*)dsb_Play;
    g_dsb_vtbl[13] = (void*)dsb_SetCurrentPosition;
    g_dsb_vtbl[14] = (void*)dsb_SetFormat;
    g_dsb_vtbl[15] = (void*)dsb_SetVolume;
    g_dsb_vtbl[16] = (void*)dsb_SetPan;
    g_dsb_vtbl[17] = (void*)dsb_SetFrequency;
    g_dsb_vtbl[18] = (void*)dsb_Stop;
    g_dsb_vtbl[19] = (void*)dsb_Unlock;
}

static DsBufferImpl* dsb_alloc(UINT bytes, const void* fmt)
{
    dsb_init_vtbl_once();
    DsBufferImpl* b = (DsBufferImpl*)dx_heap_alloc(sizeof(*b));
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(*b));
    b->lpVtbl = g_dsb_vtbl;
    b->refcount = 1;
    b->bytes = bytes ? bytes : 1024;
    duet_audio_parse_waveformat(fmt, &b->format_code, &b->channels, &b->freq, &b->bits, &b->block_align);
    b->volume_mb = 0;
    b->pan_mb = 0;
    b->mem = (BYTE*)dx_heap_alloc(b->bytes);
    if (!b->mem)
    {
        dx_heap_free(b);
        return NULL;
    }
    dx_memzero(b->mem, b->bytes);
    return b;
}

/* ---------------------------------------------------------------- *
 * IDirectSound — IUnknown(3) + 6 methods                           *
 *   slot 3  CreateSoundBuffer                                       *
 *   slot 4  GetCaps                                                 *
 *   slot 5  DuplicateSoundBuffer                                    *
 *   slot 6  SetCooperativeLevel                                     *
 *   slot 7  Compact                                                 *
 *   slot 8  GetSpeakerConfig                                        *
 *   slot 9  SetSpeakerConfig                                        *
 *   slot 10 Initialize (v8)                                         *
 * ---------------------------------------------------------------- */

#define DS_VTBL_SLOTS 12

typedef struct DsImpl
{
    void* const* lpVtbl;
    ULONG refcount;
} DsImpl;

static HRESULT ds_QueryInterface(DsImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirectSound) ||
        dx_guid_eq(riid, &kIID_IDirectSound8))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG ds_AddRef(DsImpl* self)
{
    return ++self->refcount;
}
static ULONG ds_Release(DsImpl* self)
{
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT ds_CreateSoundBuffer(DsImpl* self, const void* desc, void** buf, void* unk)
{
    (void)self;
    (void)unk;
    if (!buf || !desc)
        return DX_E_POINTER;
    /* DSBUFFERDESC: dwSize(0) dwFlags(4) dwBufferBytes(8) dwReserved(12)
     *               LPWAVEFORMATEX lpwfxFormat(16) ... */
    UINT bytes = *(const UINT*)((const BYTE*)desc + 8);
    const void* fmt = *(const void* const*)((const BYTE*)desc + 16);
    if (duet_audio_parse_waveformat(fmt, 0, 0, 0, 0, 0) == DUET_AUDIO_PARSE_UNSUPPORTED)
    {
        *buf = NULL;
        return (HRESULT)0x88780064UL; /* DSERR_BADFORMAT */
    }
    DsBufferImpl* b = dsb_alloc(bytes, fmt);
    if (!b)
    {
        *buf = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *buf = b;
    return DX_S_OK;
}
static HRESULT ds_SetCooperativeLevel(DsImpl* self, HWND hwnd, DWORD level)
{
    (void)self;
    (void)hwnd;
    (void)level;
    return DX_S_OK;
}
static HRESULT ds_GetCaps(DsImpl* self, void* caps)
{
    (void)self;
    if (!caps)
        return DX_E_INVALIDARG;
    DsCapsC* c = (DsCapsC*)caps;
    DWORD caller_size = c->dwSize;
    if (caller_size < sizeof(DsCapsC))
        return DX_E_INVALIDARG;
    dx_memzero(c, sizeof(*c));
    c->dwSize = caller_size;
    return DX_S_OK;
}
static HRESULT ds_Initialize(DsImpl* self, const void* guid)
{
    (void)self;
    (void)guid;
    return DX_S_OK;
}

static void* g_ds_vtbl[DS_VTBL_SLOTS];
static void ds_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < DS_VTBL_SLOTS; ++i)
        g_ds_vtbl[i] = DX_HSTUB;
    g_ds_vtbl[0] = (void*)ds_QueryInterface;
    g_ds_vtbl[1] = (void*)ds_AddRef;
    g_ds_vtbl[2] = (void*)ds_Release;
    g_ds_vtbl[3] = (void*)ds_CreateSoundBuffer;
    g_ds_vtbl[4] = (void*)ds_GetCaps;
    g_ds_vtbl[6] = (void*)ds_SetCooperativeLevel;
    g_ds_vtbl[10] = (void*)ds_Initialize;
}

static DsImpl* ds_alloc(void)
{
    ds_init_vtbl_once();
    DsImpl* d = (DsImpl*)dx_heap_alloc(sizeof(*d));
    if (!d)
        return NULL;
    dx_memzero(d, sizeof(*d));
    d->lpVtbl = g_ds_vtbl;
    d->refcount = 1;
    return d;
}

__declspec(dllexport) HRESULT DirectSoundCreate(const void* device_guid, void** out, void* unk)
{
    (void)device_guid;
    (void)unk;
    dx_gfx_trace(8);
    if (!out)
        return DX_E_POINTER;
    DsImpl* d = ds_alloc();
    if (!d)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    *out = d;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT DirectSoundCreate8(const void* device_guid, void** out, void* unk)
{
    return DirectSoundCreate(device_guid, out, unk);
}

__declspec(dllexport) HRESULT DirectSoundEnumerateA(void* cb, void* ctx)
{
    (void)cb;
    (void)ctx;
    /* No devices to enumerate — app's callback is never invoked. */
    return DX_S_OK;
}

__declspec(dllexport) HRESULT DirectSoundEnumerateW(void* cb, void* ctx)
{
    return DirectSoundEnumerateA(cb, ctx);
}

__declspec(dllexport) HRESULT GetDeviceID(const void* in, void* out)
{
    (void)in;
    if (out)
        dx_memzero(out, 16); /* GUID */
    return DX_S_OK;
}
