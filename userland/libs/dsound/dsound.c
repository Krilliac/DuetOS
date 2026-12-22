/*
 * userland/libs/dsound/dsound.c — DuetOS DirectSound v0.
 *
 * Apps create an IDirectSound, then secondary buffers with audio data. Lock
 * hands out the buffer's own memory. Every playing buffer is a voice of the
 * shared engine (common/duet_audio_engine.h), whose thread reads that memory
 * in 10 ms blocks, mixes the voices and moves the cursors.
 *
 * Exports:
 *   DirectSoundCreate, DirectSoundCreate8, DirectSoundEnumerateA,
 *   DirectSoundEnumerateW, GetDeviceID
 *
 * Build: tools/build/build-stub-dll.sh (base 0x102A0000).
 */

#define DUET_AE_STREAM DUET_AE_STREAM_DSOUND
#include "../common/duet_audio_engine.h"
#include "../dx_shared.h"

/* IID_IDirectSound = {279afa83-4981-11ce-a521-0020af0be560} */
static const DxGuid kIID_IDirectSound = {0x279afa83, 0x4981, 0x11ce, {0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60}};
/* IID_IDirectSound8 = {c50a7e93-f395-4834-9ef6-7fa99de50966} */
static const DxGuid kIID_IDirectSound8 = {0xc50a7e93, 0xf395, 0x4834, {0x9e, 0xf6, 0x7f, 0xa9, 0x9d, 0xe5, 0x09, 0x66}};
/* IID_IDirectSoundBuffer = {279afa85-4981-11ce-a521-0020af0be560} */
static const DxGuid kIID_IDirectSoundBuffer = {
    0x279afa85, 0x4981, 0x11ce, {0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60}};

/* IID_IDirectSoundBuffer8 = {6825a449-7524-4d82-920f-50e36ab3ab1e} */
static const DxGuid kIID_IDirectSoundBuffer8 = {
    0x6825a449, 0x7524, 0x4d82, {0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e}};

#define DSERR_CONTROLUNAVAIL ((HRESULT)0x8878001EUL)
#define DSERR_BADFORMAT ((HRESULT)0x88780064UL)
#define DSERR_NODRIVER ((HRESULT)0x88780078UL)
#define DSERR_OBJECTNOTFOUND ((HRESULT)0x88781161UL)
#define DSBPLAY_LOOPING 0x1u
#define DSBSTATUS_PLAYING 0x1u
#define DSBSTATUS_LOOPING 0x4u
#define DSBLOCK_FROMWRITECURSOR 0x1u
#define DSBLOCK_ENTIREBUFFER 0x2u

/* ---------------------------------------------------------------- *
 * IDirectSoundBuffer — IUnknown(3) + 18 methods                    *
 *   slot 3  GetCaps, 4 GetCurrentPosition, 5 GetFormat, 6 GetVolume*
 *   slot 11 Lock, 12 Play, 13 SetCurrentPosition, 14 SetFormat,    *
 *   slot 15 SetVolume, 16 SetPan, 17 SetFrequency, 18 Stop, 19 Unlock*
 *   IDirectSoundBuffer8: 21 SetFX, 22 AcquireResources,            *
 *   23 GetObjectInPath                                             *
 * ---------------------------------------------------------------- */

#define DSB_VTBL_SLOTS 24

/* duet_ae_lock guards the list and everything from `next` on. Volume, pan and
 * frequency are plain writes the engine picks up with its next block. */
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
    BYTE* mem;      /* Lock returns mem+offset */
    UINT frames;
    struct DsBufferImpl* next; /* g_ds_voices */
    UINT holds_engine;         /* played once: in the list, owns one duet_ae_acquire */
    UINT playing;
    UINT looping;
    UINT at_end;     /* a one-shot was mixed to its end, which is not heard yet */
    UINT read;       /* next frame to mix */
    DuetAeU64 mixed; /* frames mixed since the cursor was last set */
    DuetAeU64 end;   /* engine time at which the last of them has been heard */
    DuetAudioStreamState resample;
} DsBufferImpl;

static DsBufferImpl* g_ds_voices = NULL;

static void ds_fill_params(const DsBufferImpl* b, DuetAudioMixParams* mp)
{
    const int base_gain = duet_audio_millibel_to_q15((int)b->volume_mb);
    const int left_pan = (b->pan_mb > 0) ? duet_audio_millibel_to_q15(-(int)b->pan_mb) : DUET_AUDIO_Q15_UNITY;
    const int right_pan = (b->pan_mb < 0) ? duet_audio_millibel_to_q15((int)b->pan_mb) : DUET_AUDIO_Q15_UNITY;
    const int gain_l = duet_audio_scale_q15_i32(base_gain, left_pan);
    const int gain_r = duet_audio_scale_q15_i32(base_gain, right_pan);
    duet_audio_params_init_default(mp);
    mp->src_format = b->format_code;
    mp->src_channels = b->channels;
    mp->src_sample_rate = b->freq;
    duet_audio_params_set_lr_gain(mp, gain_l, gain_r);
}

/* Under the lock: put the cursor on `frame`. */
static void ds_seek(DsBufferImpl* b, UINT frame)
{
    b->read = frame;
    b->at_end = 0u;
    b->mixed = 0u;
    b->end = 0u;
    duet_audio_stream_reset(&b->resample);
}

static UINT duet_ae_client_mix(short* block, UINT frames, DuetAeU64 start)
{
    UINT longest = 0u;
    duet_ae_lock();
    for (DsBufferImpl* b = g_ds_voices; b; b = b->next)
    {
        if (!b->playing || b->at_end)
            continue;
        DuetAudioMixParams mp;
        ds_fill_params(b, &mp);
        UINT at = 0u;
        while (at < frames)
        {
            if (b->read >= b->frames)
            {
                b->read = 0u;
                if (!b->looping)
                {
                    b->at_end = 1u;
                    break;
                }
            }
            UINT used = 0u;
            at += duet_audio_stream_mix(&b->resample, b->mem + (SIZE_T)b->read * b->block_align, b->frames - b->read,
                                        &used, &mp, block + at * 2u, frames - at, 1);
            b->read += used;
            b->mixed += used;
        }
        if (at != 0u)
            b->end = start + at;
        if (at > longest)
            longest = at;
    }
    duet_ae_unlock();
    return longest;
}

/* A one-shot stops when its last frame has been heard. */
static int duet_ae_client_service(DuetAeU64 played)
{
    int playing = 0;
    duet_ae_lock();
    for (DsBufferImpl* b = g_ds_voices; b; b = b->next)
    {
        if (b->playing && b->at_end && played >= b->end)
        {
            b->playing = 0u;
            ds_seek(b, 0u);
        }
        playing |= b->playing != 0u;
    }
    duet_ae_unlock();
    return playing;
}

/* Under the lock: the frame that is heard now. The engine is up to 50 ms
 * ahead of it. */
static UINT ds_play_frame(const DsBufferImpl* b)
{
    DuetAeU64 unheard = 0u;
    if (b->playing && b->end > g_duet_ae.played)
        unheard = (b->end - g_duet_ae.played) * b->freq / 48000u;
    if (unheard > b->mixed)
        unheard = b->mixed;
    const UINT back = (UINT)(unheard % b->frames);
    const UINT read = b->read % b->frames;
    return read >= back ? read - back : read + b->frames - back;
}

/* Under the lock: the first frame a program may still change: one engine
 * block behind what has been read. */
static UINT ds_write_frame(const DsBufferImpl* b)
{
    return b->playing ? (b->read + b->freq / 100u) % b->frames : b->read % b->frames;
}

static HRESULT dsb_QueryInterface(DsBufferImpl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IDirectSoundBuffer) ||
        dx_guid_eq(riid, &kIID_IDirectSoundBuffer8))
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
    if (--self->refcount != 0)
        return self->refcount;
    duet_ae_lock(); /* the engine uses a voice only under the lock */
    for (DsBufferImpl** link = &g_ds_voices; *link; link = &(*link)->next)
    {
        if (*link == self)
        {
            *link = self->next;
            break;
        }
    }
    duet_ae_unlock();
    if (self->holds_engine)
        duet_ae_release(); /* the last buffer ends the thread and waits for it */
    dx_heap_free(self->mem);
    dx_heap_free(self);
    return 0;
}
static HRESULT dsb_GetCurrentPosition(DsBufferImpl* self, DWORD* play, DWORD* write)
{
    duet_ae_lock();
    if (play)
        *play = ds_play_frame(self) * self->block_align;
    if (write)
        *write = ds_write_frame(self) * self->block_align;
    duet_ae_unlock();
    return DX_S_OK;
}
static HRESULT dsb_Lock(DsBufferImpl* self, DWORD offset, DWORD bytes, void** ptr1, DWORD* bytes1, void** ptr2,
                        DWORD* bytes2, DWORD flags)
{
    if (!ptr1 || !bytes1)
        return DX_E_INVALIDARG;
    if ((flags & DSBLOCK_FROMWRITECURSOR) != 0u)
    {
        duet_ae_lock();
        offset = ds_write_frame(self) * self->block_align;
        duet_ae_unlock();
    }
    if ((flags & DSBLOCK_ENTIREBUFFER) != 0u)
        bytes = self->bytes;
    if (offset >= self->bytes || bytes == 0u || bytes > self->bytes)
        return DX_E_INVALIDARG;
    const DWORD avail = self->bytes - offset;
    const DWORD wrapped = (bytes > avail) ? bytes - avail : 0u;
    *ptr1 = self->mem + offset;
    *bytes1 = bytes - wrapped;
    /* A caller that takes no second region gets the part up to the end. */
    if (ptr2)
        *ptr2 = (wrapped != 0u && bytes2) ? self->mem : NULL;
    if (bytes2)
        *bytes2 = ptr2 ? wrapped : 0u;
    return DX_S_OK;
}
static HRESULT dsb_GetStatus(DsBufferImpl* self, DWORD* status)
{
    if (!status)
        return DX_E_INVALIDARG;
    duet_ae_lock();
    *status = self->playing ? (DSBSTATUS_PLAYING | (self->looping ? DSBSTATUS_LOOPING : 0u)) : 0u;
    duet_ae_unlock();
    return DX_S_OK;
}
static HRESULT dsb_SetCurrentPosition(DsBufferImpl* self, DWORD pos)
{
    if (pos >= self->bytes)
        return DX_E_INVALIDARG;
    duet_ae_lock();
    ds_seek(self, (pos / self->block_align) % self->frames);
    duet_ae_unlock();
    return DX_S_OK;
}
/* Nothing to do: Lock gave out the memory the engine reads. */
static HRESULT dsb_Unlock(DsBufferImpl* self, void* p1, DWORD n1, void* p2, DWORD n2)
{
    (void)self;
    (void)p1;
    (void)n1;
    (void)p2;
    (void)n2;
    return DX_S_OK;
}
static HRESULT dsb_Play(DsBufferImpl* self, DWORD reserved, DWORD priority, DWORD flags)
{
    (void)reserved;
    (void)priority;
    duet_ae_lock();
    const UINT held = self->holds_engine;
    duet_ae_unlock();
    if (!held)
    {
        if (!duet_ae_acquire())
            return DSERR_NODRIVER; /* no thread to play it */
        duet_ae_lock();
        const UINT raced = self->holds_engine; /* another thread's Play got here first */
        if (!raced)
        {
            self->holds_engine = 1u;
            self->next = g_ds_voices;
            g_ds_voices = self;
        }
        duet_ae_unlock();
        if (raced)
            duet_ae_release();
    }
    duet_ae_lock();
    if (self->at_end)
        ds_seek(self, 0u); /* played again while its tail is still heard */
    self->looping = (flags & DSBPLAY_LOOPING) != 0u;
    self->playing = 1u;
    duet_ae_unlock();
    duet_ae_kick();
    return DX_S_OK;
}
static HRESULT dsb_Stop(DsBufferImpl* self)
{
    duet_ae_lock();
    self->playing = 0u;
    if (self->at_end)
        ds_seek(self, 0u);
    duet_ae_unlock();
    return DX_S_OK;
}
/* Buffers live in ordinary memory and are never lost. */
static HRESULT dsb_Restore(DsBufferImpl* self)
{
    (void)self;
    return DX_S_OK;
}
/* SetFX and AcquireResources: no effects, so DSBCAPS_CTRLFX is never granted. */
static HRESULT dsb_NoEffects(DsBufferImpl* self, DWORD count_or_flags, void* p, DWORD* results)
{
    (void)self;
    (void)count_or_flags;
    (void)p;
    (void)results;
    return DSERR_CONTROLUNAVAIL;
}
static HRESULT dsb_GetObjectInPath(DsBufferImpl* self, REFIID object, DWORD index, REFIID iid, void** out)
{
    (void)self;
    (void)object;
    (void)index;
    (void)iid;
    if (out)
        *out = NULL;
    return DSERR_OBJECTNOTFOUND;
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
    if (!duet_audio_format_ok(fmt))
        return DSERR_BADFORMAT;
    duet_ae_lock();
    duet_audio_parse_waveformat(fmt, &self->format_code, &self->channels, &self->freq, &self->bits, &self->block_align);
    self->frames = self->bytes / self->block_align; /* bytes >= DSB_MIN_BYTES: never 0 */
    ds_seek(self, 0u);
    duet_ae_unlock();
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
    g_dsb_vtbl[20] = (void*)dsb_Restore;
    g_dsb_vtbl[21] = (void*)dsb_NoEffects;
    g_dsb_vtbl[22] = (void*)dsb_NoEffects;
    g_dsb_vtbl[23] = (void*)dsb_GetObjectInPath;
}

/* One frame of the widest format (8 channels of 32 bits). A buffer is at least
 * this long, so it has a frame in every format. */
#define DSB_MIN_BYTES (DUET_AUDIO_MAX_CHANNELS * 4u)

static DsBufferImpl* dsb_alloc(UINT bytes, const void* fmt)
{
    dsb_init_vtbl_once();
    DsBufferImpl* b = (DsBufferImpl*)dx_heap_alloc(sizeof(*b));
    if (!b)
        return NULL;
    dx_memzero(b, sizeof(*b));
    b->lpVtbl = g_dsb_vtbl;
    b->refcount = 1;
    b->bytes = bytes ? bytes : 1024u; /* a primary buffer names no size */
    if (b->bytes < DSB_MIN_BYTES)
        b->bytes = DSB_MIN_BYTES;
    duet_audio_parse_waveformat(fmt, &b->format_code, &b->channels, &b->freq, &b->bits, &b->block_align);
    b->frames = b->bytes / b->block_align;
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
    if (fmt && !duet_audio_format_ok(fmt))
    {
        *buf = NULL;
        return DSERR_BADFORMAT;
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
    // STUB: slot 5 DuplicateSoundBuffer says S_OK and returns no buffer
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
