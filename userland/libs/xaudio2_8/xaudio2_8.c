/*
 * userland/libs/xaudio2_8/xaudio2_8.c — DuetOS XAudio2 v0.
 *
 * Apps create an IXAudio2, then a mastering voice, then source
 * voices. SubmitSourceBuffer queues the caller's XAUDIO2_BUFFER (up to
 * XAUDIO2_MAX_QUEUED_BUFFERS). The engine thread (common/duet_audio_engine.h)
 * mixes all started voices in 10 ms blocks, source -> submix -> mastering
 * voice, and makes every voice and engine callback, with no lock held, so a
 * callback may submit, start, stop or flush. Start, Stop and
 * SubmitSourceBuffer only change the voice and return.
 *
 * Exports:
 *   XAudio2Create, CreateAudioReverb, CreateAudioVolumeMete
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10290000).
 */

#define DUET_AE_STREAM DUET_AE_STREAM_XAUDIO2
#include "../common/duet_audio_engine.h"
#include "../dx_shared.h"

/* IID_IXAudio2 (2.9) = {2B02E3CF-2E0B-4ec3-BE45-1B2A3FE7210D}
 * IID_IXAudio2 (2.8) = {60d8dac8-5aa1-4e8e-b597-2f5e2883d484} */
static const DxGuid kIID_IXAudio2_29 = {0x2b02e3cf, 0x2e0b, 0x4ec3, {0xbe, 0x45, 0x1b, 0x2a, 0x3f, 0xe7, 0x21, 0x0d}};
static const DxGuid kIID_IXAudio2 = {0x60d8dac8, 0x5aa1, 0x4e8e, {0xb5, 0x97, 0x2f, 0x5e, 0x28, 0x83, 0xd4, 0x84}};

/* ---------------------------------------------------------------- *
 * IXAudio2Voice (base for source / submix / mastering)              *
 * Matches Windows SDK xaudio2.h exact 19-slot base vtable (0..18):  *
 *   0  GetVoiceDetails            1  SetOutputVoices                *
 *   2  SetEffectChain             3  EnableEffect                   *
 *   4  DisableEffect              5  GetEffectState                 *
 *   6  SetEffectParameters        7  GetEffectParameters            *
 *   8  SetFilterParameters        9  GetFilterParameters            *
 *  10  SetOutputFilterParameters 11  GetOutputFilterParameters      *
 *  12  SetVolume                 13  GetVolume                      *
 *  14  SetChannelVolumes         15  GetChannelVolumes              *
 *  16  SetOutputMatrix           17  GetOutputMatrix                *
 *  18  DestroyVoice                                                 *
 * MasteringVoice adds slot 19 GetChannelMask.                       *
 * SourceVoice adds slots 19..28 (Start, Stop, SubmitSourceBuffer,   *
 * FlushSourceBuffers, Discontinuity, ExitLoop, GetState,            *
 * SetFrequencyRatio, GetFrequencyRatio, SetSourceSampleRate).       *
 * ---------------------------------------------------------------- */

#define VOICE_VTBL_SLOTS 21
#define SOURCE_VTBL_SLOTS 31
#define VOICE_MAX_CHANNELS 8
#define VOICE_MAX_MATRIX 16
#define XA2_MAX_QUEUED_BUFFERS 64 /* XAUDIO2_MAX_QUEUED_BUFFERS */
#define XA2_MAX_ENGINE_CALLBACKS 8
#define XA2_END_OF_STREAM 0x40u          /* XAUDIO2_BUFFER.Flags */
#define XA2_LOOP_INFINITE 255u           /* XAUDIO2_LOOP_INFINITE */
#define XA2_VOICE_NOSAMPLESPLAYED 0x100u /* GetState flags */
#define XA2_E_INVALID_CALL ((HRESULT)0x88960001UL)
#define XA2_E_DEVICE_INVALIDATED ((HRESULT)0x88960004UL)

/* XAudio2 structures are byte-packed in the SDK header (sizes checked
 * against the mingw-w64 xaudio2.h): XAUDIO2_BUFFER is 44 bytes with
 * pAudioData at +8 and pContext at +36; XAUDIO2_VOICE_STATE is 20 bytes
 * with BuffersQueued at +8 and SamplesPlayed at +12. */
#define XA2_BUF_FLAGS 0
#define XA2_BUF_AUDIO_BYTES 4
#define XA2_BUF_AUDIO_DATA 8
#define XA2_BUF_PLAY_BEGIN 16
#define XA2_BUF_PLAY_LENGTH 20
#define XA2_BUF_LOOP_BEGIN 24
#define XA2_BUF_LOOP_LENGTH 28
#define XA2_BUF_LOOP_COUNT 32
#define XA2_BUF_CONTEXT 36
#define XA2_VOICE_STATE_SIZE 20

/* One XAUDIO2_BUFFER waiting on a source voice: keeps the original buffer base
 * (`base`) alongside PlayBegin/PlayLength and LoopBegin/LoopLength in frames so
 * MSDN's `LoopBegin < PlayBegin` case can address frames before PlayBegin.
 * Caller memory must stay valid until OnBufferEnd, per the XAudio2 contract. */
typedef struct X2QueuedBuffer
{
    const BYTE* base;
    UINT play_begin;
    UINT play_frames;
    UINT loop_begin;
    UINT loop_frames;
    UINT loop_count;
    UINT loops_done;
    UINT looping; /* the end of the loop region is still a jump back */
    UINT pos;     /* next frame to mix, from `base` */
    UINT started;
    UINT flags;
    void* context;
} X2QueuedBuffer;

typedef struct X2Impl X2Impl;

typedef struct VoiceImpl
{
    void* const* lpVtbl;
    UINT kind; /* 0=source, 1=submix, 2=mastering */
    UINT channels;
    UINT sample_rate;
    UINT bits_per_sample;
    UINT format_code;
    UINT block_align;
    UINT playing;
    float volume;
    float freq_ratio;
    float channel_volumes[VOICE_MAX_CHANNELS];
    float output_matrix[VOICE_MAX_MATRIX];
    UINT output_matrix_len;
    UINT output_matrix_src_ch;
    UINT output_matrix_dst_ch;
    UINT output_matrix_set;
    X2Impl* engine;
    struct VoiceImpl* send_target;
    unsigned long long samples_played;
    /* Source voices only. `callback` is the IXAudio2VoiceCallback given to
     * CreateSourceVoice (no IUnknown: slots 0..6 are OnVoiceProcessingPass
     * Start/End, OnStreamEnd, OnBufferStart, OnBufferEnd, OnLoopEnd,
     * OnVoiceError). queue[queue_head .. +queue_count) is FIFO order; the
     * head stays queued while it is mixed so GetState reports it. */
    void* callback;
    X2QueuedBuffer queue[XA2_MAX_QUEUED_BUFFERS];
    UINT queue_head;
    UINT queue_count;
    DuetAudioStreamState resample;
    /* Set by ExitLoop so the active looping buffer finishes its current pass
     * and continues into any post-loop tail instead of repeating. */
    UINT exit_loop;
    UINT destroyed;
    struct VoiceImpl* next;      /* g_xa2_sources or g_xa2_targets */
    struct VoiceImpl* dead_next; /* g_xa2_dead_voices */
} VoiceImpl;

/* Threads: the app's own and the engine thread. duet_ae_lock guards the
 * lists below, every source voice's playing / queue / loop state, send_target
 * and mastering_voice, and the engine callback table. Volumes, matrices and
 * the frequency ratio are plain writes the engine picks up with its next
 * block. A voice leaves its list first and is freed only after
 * duet_ae_quiesce, so the engine may drop the lock and keep its pointer. */
struct X2Impl
{
    void* const* lpVtbl;
    ULONG refcount;
    VoiceImpl* mastering_voice;
    UINT engine_running;
    /* IXAudio2EngineCallback objects from RegisterForCallbacks (slots:
     * 0 OnProcessingPassStart, 1 OnProcessingPassEnd, 2 OnCriticalError). */
    void* engine_callbacks[XA2_MAX_ENGINE_CALLBACKS];
    UINT engine_callback_count;
    UINT holds_engine;        /* started once: owns one duet_ae_acquire */
    struct X2Impl* next;      /* g_xa2_engines */
    struct X2Impl* dead_next; /* g_xa2_dead_engines */
};

static VoiceImpl* g_xa2_sources = NULL;
static VoiceImpl* g_xa2_targets = NULL; /* submix and mastering voices */
static X2Impl* g_xa2_engines = NULL;
/* Destroyed inside a callback: freed when the engine's turn is over. */
static VoiceImpl* g_xa2_dead_voices = NULL;
static X2Impl* g_xa2_dead_engines = NULL;

static void voice_GetVoiceDetails(VoiceImpl* self, void* details)
{
    if (!details)
        return;
    /* XAUDIO2_VOICE_DETAILS = { UINT CreationFlags, UINT ActiveFlags,
     *                           UINT InputChannels, UINT InputSampleRate } */
    BYTE* d = (BYTE*)details;
    dx_memzero(d, 16);
    if (!self)
        return;
    *(UINT*)(d + 8) = self->channels ? self->channels : 2u;
    *(UINT*)(d + 12) = self->sample_rate ? self->sample_rate : 48000u;
}
static void voice_GetEffectState(VoiceImpl* self, UINT effect_idx, BOOL* enabled)
{
    (void)self;
    (void)effect_idx;
    if (enabled)
        *enabled = 0;
}
static void voice_GetFilterParameters(VoiceImpl* self, void* params)
{
    (void)self;
    if (!params)
        return;
    /* XAUDIO2_FILTER_PARAMETERS = { UINT Type(0), float Frequency(4), float OneOverQ(8) } */
    BYTE* p = (BYTE*)params;
    *(UINT*)(p + 0) = 0u; /* LowPassFilter */
    *(float*)(p + 4) = 1.0f;
    *(float*)(p + 8) = 1.0f;
}
static void voice_GetOutputFilterParameters(VoiceImpl* self, void* dst_voice, void* params)
{
    (void)dst_voice;
    voice_GetFilterParameters(self, params);
}
static HRESULT voice_SetVolume(VoiceImpl* self, float vol, UINT op)
{
    (void)op;
    if (!self)
        return DX_E_POINTER;
    self->volume = vol;
    return DX_S_OK;
}
static void voice_GetVolume(VoiceImpl* self, float* vol)
{
    if (vol)
        *vol = self ? self->volume : 1.0f;
}
static HRESULT voice_SetChannelVolumes(VoiceImpl* self, UINT channels, const float* vols, UINT op)
{
    (void)op;
    if (!self)
        return DX_E_POINTER;
    if (vols)
    {
        UINT n = channels < VOICE_MAX_CHANNELS ? channels : VOICE_MAX_CHANNELS;
        for (UINT i = 0; i < n; ++i)
            self->channel_volumes[i] = vols[i];
    }
    return DX_S_OK;
}
static void voice_GetChannelVolumes(VoiceImpl* self, UINT channels, float* vols)
{
    if (!vols)
        return;
    for (UINT i = 0; i < channels; ++i)
        vols[i] = (self && i < VOICE_MAX_CHANNELS) ? self->channel_volumes[i] : 1.0f;
}
static HRESULT voice_SetOutputVoices(VoiceImpl* self, const void* send_list)
{
    if (!self)
        return DX_E_POINTER;
    VoiceImpl* new_target = NULL;
    if (send_list)
    {
        /* XAUDIO2_VOICE_SENDS (x64): +0 UINT SendCount, +8 const XAUDIO2_SEND_DESCRIPTOR* pSends
         * XAUDIO2_SEND_DESCRIPTOR (x64): +0 UINT Flags, +8 IXAudio2Voice* pOutputVoice */
        const BYTE* sl = (const BYTE*)send_list;
        UINT count = *(const UINT*)(sl + 0);
        const BYTE* sends = *(const BYTE* const*)(sl + 8);
        if (count > 0u && sends != NULL)
        {
            VoiceImpl* target = *(VoiceImpl* const*)(sends + 8);
            if (target != NULL && target != self)
                new_target = target;
        }
    }
    duet_ae_lock();
    self->send_target = new_target;
    duet_ae_unlock();
    return DX_S_OK;
}
static HRESULT voice_SetOutputMatrix(VoiceImpl* self, void* dst_voice, UINT src_ch, UINT dst_ch, const float* matrix,
                                     UINT op)
{
    (void)dst_voice;
    (void)op;
    if (!self)
        return DX_E_POINTER;
    if (matrix && src_ch > 0 && dst_ch > 0)
    {
        UINT n = src_ch * dst_ch;
        if (n > VOICE_MAX_MATRIX)
            n = VOICE_MAX_MATRIX;
        for (UINT i = 0; i < n; ++i)
            self->output_matrix[i] = matrix[i];
        self->output_matrix_len = n;
        self->output_matrix_src_ch = src_ch;
        self->output_matrix_dst_ch = dst_ch;
        self->output_matrix_set = 1u;
    }
    return DX_S_OK;
}
static void voice_GetOutputMatrix(VoiceImpl* self, void* dst_voice, UINT src_ch, UINT dst_ch, float* matrix)
{
    (void)dst_voice;
    if (!matrix || src_ch == 0 || dst_ch == 0)
        return;
    UINT n = src_ch * dst_ch;
    for (UINT i = 0; i < n; ++i)
    {
        if (self && i < self->output_matrix_len)
            matrix[i] = self->output_matrix[i];
        else
            matrix[i] = ((i / src_ch) == (i % src_ch)) ? 1.0f : 0.0f;
    }
}
static void voice_DestroyVoice(VoiceImpl* self)
{
    if (!self)
        return;
    const int in_callback = duet_ae_on_engine_thread();
    duet_ae_lock();
    if (self->destroyed)
    {
        duet_ae_unlock();
        return;
    }
    self->destroyed = 1u;
    self->playing = 0u;
    if (self->engine && self->engine->mastering_voice == self)
        self->engine->mastering_voice = NULL;
    for (VoiceImpl** link = self->kind == 0u ? &g_xa2_sources : &g_xa2_targets; *link; link = &(*link)->next)
    {
        if (*link == self)
        {
            *link = self->next; /* self->next stays: the engine may stand on this voice */
            break;
        }
    }
    for (VoiceImpl* v = g_xa2_sources; v; v = v->next)
        if (v->send_target == self)
            v->send_target = NULL;
    for (VoiceImpl* v = g_xa2_targets; v; v = v->next)
        if (v->send_target == self)
            v->send_target = NULL;
    if (in_callback)
    {
        /* XAudio2 forbids this; the running turn still uses the voice. */
        self->dead_next = g_xa2_dead_voices;
        g_xa2_dead_voices = self;
    }
    duet_ae_unlock();
    if (in_callback)
        return;
    duet_ae_quiesce();
    dx_heap_free(self);
}

static HRESULT master_GetChannelMask(VoiceImpl* self, DWORD* channel_mask)
{
    if (!channel_mask)
        return DX_E_POINTER;
    UINT ch = self ? self->channels : 2u;
    if (ch == 1u)
        *channel_mask = 0x4u; /* SPEAKER_FRONT_CENTER */
    else if (ch == 6u)
        *channel_mask = 0x3Fu; /* SPEAKER_5POINT1 */
    else if (ch >= 8u)
        *channel_mask = 0x63Fu; /* SPEAKER_7POINT1_SURROUND */
    else
        *channel_mask = 0x3u; /* SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT */
    return DX_S_OK;
}

static void xa2_fill_voice_params(const VoiceImpl* v, UINT fmt, UINT src_ch, UINT src_rate, UINT dst_rate,
                                  DuetAudioMixParams* out)
{
    duet_audio_params_init_default(out);
    out->src_format = fmt;
    out->src_channels = (src_ch >= 1u && src_ch <= DUET_AUDIO_MAX_CHANNELS) ? src_ch : 2u;
    out->src_sample_rate = src_rate ? src_rate : 48000u;
    out->dst_sample_rate = dst_rate ? dst_rate : 48000u;
    out->master_gain_q15 = duet_audio_float_to_gain_q15(v->volume);
    for (UINT i = 0u; i < DUET_AUDIO_MAX_CHANNELS; ++i)
        out->channel_gain_q15[i] = duet_audio_float_to_gain_q15(v->channel_volumes[i]);
    if (v->output_matrix_set && v->output_matrix_dst_ch == 2u && v->output_matrix_src_ch == out->src_channels &&
        v->output_matrix_len >= 2u * out->src_channels)
    {
        out->use_matrix = 1;
        for (UINT i = 0u; i < 2u * out->src_channels; ++i)
            out->matrix_q15[i] = duet_audio_float_to_gain_q15(v->output_matrix[i]);
    }
}

/* Engine thread only. */
static short g_xa2_stage_a[DUET_AE_BLOCK_FRAMES * 2u];
static short g_xa2_stage_b[DUET_AE_BLOCK_FRAMES * 2u];

/* The rate the voice's data is read at: its own, times the frequency ratio. */
static UINT xa2_source_rate(const VoiceImpl* v)
{
    UINT rate = v->sample_rate ? v->sample_rate : 48000u;
    const int ratio_q15 = duet_audio_float_to_gain_q15(v->freq_ratio);
    if (ratio_q15 > 0 && ratio_q15 != DUET_AUDIO_Q15_UNITY)
    {
        long long scaled = ((long long)rate * (long long)ratio_q15) >> 15;
        if (scaled < 4000)
            scaled = 4000;
        if (scaled > 192000)
            scaled = 192000;
        rate = (UINT)scaled;
    }
    return rate;
}

/* Under the lock: add up to `room` output frames of `src` to `out`, through
 * the voices it is sent to. *used = source frames taken. */
static UINT xa2_mix_pcm(VoiceImpl* self, const BYTE* src, UINT src_frames, UINT* used, short* out, UINT room)
{
    VoiceImpl* submix = (self->send_target && self->send_target->kind == 1u) ? self->send_target : NULL;
    VoiceImpl* master = NULL;
    if (submix && submix->send_target && submix->send_target->kind == 2u)
        master = submix->send_target;
    else if (self->send_target && self->send_target->kind == 2u)
        master = self->send_target;
    else if (self->engine)
        master = self->engine->mastering_voice;

    DuetAudioMixParams mp;
    xa2_fill_voice_params(self, self->format_code, self->channels, xa2_source_rate(self), 48000u, &mp);
    if (!submix && !master)
        return duet_audio_stream_mix(&self->resample, src, src_frames, used, &mp, out, room, 1);

    const UINT frames = duet_audio_stream_mix(&self->resample, src, src_frames, used, &mp, g_xa2_stage_a, room, 0);
    const short* stage = g_xa2_stage_a;
    if (submix)
    {
        xa2_fill_voice_params(submix, DUET_AUDIO_FMT_S16, 2u, 48000u, 48000u, &mp);
        if (!master)
            return duet_audio_mix_to_s16_stereo(stage, frames, &mp, out, room, 1);
        (void)duet_audio_mix_to_s16_stereo(stage, frames, &mp, g_xa2_stage_b, room, 0);
        stage = g_xa2_stage_b;
    }
    xa2_fill_voice_params(master, DUET_AUDIO_FMT_S16, 2u, 48000u, 48000u, &mp);
    return duet_audio_mix_to_s16_stereo(stage, frames, &mp, out, room, 1);
}

typedef void (*PFN_X2VoiceCbVoid)(void* cb);
typedef void (*PFN_X2VoiceCbBytes)(void* cb, UINT bytes);
typedef void (*PFN_X2VoiceCbCtx)(void* cb, void* ctx);
typedef void (*PFN_X2EngineCbVoid)(void* cb);

static void xa2_voice_cb_ctx(VoiceImpl* v, int slot, void* ctx)
{
    if (v->callback)
        ((PFN_X2VoiceCbCtx)(*(void* const* const*)v->callback)[slot])(v->callback, ctx);
}
static void xa2_voice_cb_void(VoiceImpl* v, int slot)
{
    if (v->callback)
        ((PFN_X2VoiceCbVoid)(*(void* const* const*)v->callback)[slot])(v->callback);
}
static void xa2_voice_cb_bytes(VoiceImpl* v, int slot, UINT bytes)
{
    if (v->callback)
        ((PFN_X2VoiceCbBytes)(*(void* const* const*)v->callback)[slot])(v->callback, bytes);
}
/* Every registered engine callback, outside the lock. */
static void xa2_engine_cbs(int slot)
{
    duet_ae_lock();
    X2Impl* e = g_xa2_engines;
    duet_ae_unlock();
    while (e)
    {
        void* cbs[XA2_MAX_ENGINE_CALLBACKS];
        duet_ae_lock();
        const UINT n = e->engine_running ? e->engine_callback_count : 0u;
        for (UINT i = 0; i < n; ++i)
            cbs[i] = e->engine_callbacks[i];
        X2Impl* next = e->next;
        duet_ae_unlock();
        for (UINT i = 0; i < n; ++i)
            ((PFN_X2EngineCbVoid)(*(void* const* const*)cbs[i])[slot])(cbs[i]);
        e = next;
    }
}

/* Under the lock. */
static int xa2_voice_runs(const VoiceImpl* v)
{
    return v->playing && !v->destroyed && v->engine && v->engine->engine_running;
}

/* Under the lock: source bytes missing for `frames` output frames when nothing
 * more is submitted (OnVoiceProcessingPassStart's BytesRequired). */
static UINT xa2_bytes_required(const VoiceImpl* v, UINT frames)
{
    const UINT need = (UINT)(((unsigned long long)frames * xa2_source_rate(v) + 47999ull) / 48000ull);
    unsigned long long have = 0ull;
    for (UINT i = 0; i < v->queue_count && have < need; ++i)
    {
        const X2QueuedBuffer* q = &v->queue[(v->queue_head + i) % XA2_MAX_QUEUED_BUFFERS];
        have = q->looping ? need : have + (q->play_begin + q->play_frames - q->pos);
    }
    return have >= need ? 0u : (need - (UINT)have) * (v->block_align ? v->block_align : 4u);
}

/* Fill up to `frames` of the block from the voice's queue. The queue is looked
 * at afresh after every callback, so a Submit, Stop, Flush or ExitLoop from
 * inside one takes effect at once. */
static UINT xa2_voice_block(VoiceImpl* v, short* block, UINT frames)
{
    UINT at = 0u;
    duet_ae_lock();
    while (at < frames && v->queue_count > 0u && xa2_voice_runs(v))
    {
        X2QueuedBuffer* cur = &v->queue[v->queue_head];
        const UINT align = v->block_align ? v->block_align : 4u;
        void* const ctx = cur->context;
        if (!cur->started)
        {
            cur->started = 1u;
            duet_ae_unlock();
            xa2_voice_cb_ctx(v, 3, ctx); /* OnBufferStart */
            duet_ae_lock();
            continue;
        }
        const UINT end = cur->looping ? cur->loop_begin + cur->loop_frames : cur->play_begin + cur->play_frames;
        if (cur->pos < end)
        {
            UINT used = 0u;
            at += xa2_mix_pcm(v, cur->base + (SIZE_T)cur->pos * align, end - cur->pos, &used, block + at * 2u,
                              frames - at);
            cur->pos += used;
            v->samples_played += used;
            continue;
        }
        if (cur->looping)
        {
            duet_ae_unlock();
            xa2_voice_cb_ctx(v, 5, ctx); /* OnLoopEnd */
            duet_ae_lock();
            if (v->queue_count == 0u || &v->queue[v->queue_head] != cur || !cur->started)
                continue; /* flushed inside the callback */
            if (!v->exit_loop)
                cur->pos = cur->loop_begin;
            if (v->exit_loop || (cur->loop_count != XA2_LOOP_INFINITE && ++cur->loops_done >= cur->loop_count))
                cur->looping = 0u; /* on to the tail behind the loop region (after one more turn) */
            continue;
        }
        const UINT flags = cur->flags;
        v->exit_loop = 0u;
        v->queue_head = (v->queue_head + 1u) % XA2_MAX_QUEUED_BUFFERS;
        v->queue_count--;
        duet_ae_unlock();
        xa2_voice_cb_ctx(v, 4, ctx); /* OnBufferEnd */
        if ((flags & XA2_END_OF_STREAM) != 0u)
            xa2_voice_cb_void(v, 2); /* OnStreamEnd */
        duet_ae_lock();
    }
    duet_ae_unlock();
    return at;
}

/* One processing pass: 10 ms of every started voice. */
static UINT duet_ae_client_mix(short* block, UINT frames, DuetAeU64 start)
{
    (void)start;
    UINT longest = 0u;
    xa2_engine_cbs(0); /* OnProcessingPassStart */
    duet_ae_lock();
    VoiceImpl* v = g_xa2_sources;
    duet_ae_unlock();
    while (v)
    {
        duet_ae_lock();
        const int runs = xa2_voice_runs(v);
        const UINT missing = runs ? xa2_bytes_required(v, frames) : 0u;
        duet_ae_unlock();
        if (runs)
        {
            xa2_voice_cb_bytes(v, 0, missing); /* OnVoiceProcessingPassStart */
            const UINT got = xa2_voice_block(v, block, frames);
            if (got > longest)
                longest = got;
            xa2_voice_cb_void(v, 1); /* OnVoiceProcessingPassEnd */
        }
        duet_ae_lock();
        v = v->next;
        duet_ae_unlock();
    }
    xa2_engine_cbs(1); /* OnProcessingPassEnd */
    return longest;
}

static int duet_ae_client_service(DuetAeU64 played)
{
    (void)played; /* XAudio2 reports a buffer when it has been processed, not when it has been heard */
    int running = 0;
    duet_ae_lock();
    for (const VoiceImpl* v = g_xa2_sources; v; v = v->next)
        running |= xa2_voice_runs(v);
    VoiceImpl* dead_voices = g_xa2_dead_voices;
    X2Impl* dead_engines = g_xa2_dead_engines;
    g_xa2_dead_voices = NULL;
    g_xa2_dead_engines = NULL;
    duet_ae_unlock();
    while (dead_voices)
    {
        VoiceImpl* next = dead_voices->dead_next;
        dx_heap_free(dead_voices);
        dead_voices = next;
    }
    while (dead_engines)
    {
        X2Impl* next = dead_engines->dead_next;
        dx_heap_free(dead_engines);
        dead_engines = next;
    }
    return running;
}

static HRESULT source_Start(VoiceImpl* self, UINT flags, UINT op)
{
    (void)flags;
    (void)op; /* operation sets: every change commits immediately */
    if (!self)
        return DX_E_POINTER;
    X2Impl* e = self->engine;
    duet_ae_lock();
    const int first = e && !e->holds_engine;
    if (first)
        e->holds_engine = 1u;
    duet_ae_unlock();
    if (first && !duet_ae_acquire())
    {
        duet_ae_lock();
        e->holds_engine = 0u;
        duet_ae_unlock();
        return XA2_E_DEVICE_INVALIDATED; /* no thread to play it */
    }
    duet_ae_lock();
    self->playing = 1u;
    duet_ae_unlock();
    duet_ae_kick();
    return DX_S_OK;
}
static HRESULT source_Stop(VoiceImpl* self, UINT flags, UINT op)
{
    (void)flags;
    (void)op;
    if (!self)
        return DX_E_POINTER;
    /* Stop pauses playback without removing queued buffers, so a pending
     * ExitLoop must be preserved across Stop -> Start rather than cleared. */
    duet_ae_lock();
    self->playing = 0u;
    duet_ae_unlock();
    return DX_S_OK;
}

/* SubmitSourceBuffer(const XAUDIO2_BUFFER*, const XAUDIO2_BUFFER_WMA*).
 * Queues the buffer for the engine thread. */
static HRESULT source_SubmitSourceBuffer(VoiceImpl* self, const void* buffer, const void* wma)
{
    if (!self || !buffer)
        return DX_E_POINTER;
    if (wma)
        return XA2_E_INVALID_CALL; /* only PCM / IEEE-float voices exist here */
    const BYTE* b = (const BYTE*)buffer;
    UINT flags, audio_bytes, play_begin, play_length, loop_begin, loop_length, loop_count;
    const BYTE* audio_data;
    void* context;
    dx_memcpy(&flags, b + XA2_BUF_FLAGS, 4);
    dx_memcpy(&audio_bytes, b + XA2_BUF_AUDIO_BYTES, 4);
    dx_memcpy(&audio_data, b + XA2_BUF_AUDIO_DATA, sizeof(audio_data));
    dx_memcpy(&play_begin, b + XA2_BUF_PLAY_BEGIN, 4);
    dx_memcpy(&play_length, b + XA2_BUF_PLAY_LENGTH, 4);
    dx_memcpy(&loop_begin, b + XA2_BUF_LOOP_BEGIN, 4);
    dx_memcpy(&loop_length, b + XA2_BUF_LOOP_LENGTH, 4);
    dx_memcpy(&loop_count, b + XA2_BUF_LOOP_COUNT, 4);
    dx_memcpy(&context, b + XA2_BUF_CONTEXT, sizeof(context));
    if (!audio_data || audio_bytes == 0u)
        return XA2_E_INVALID_CALL;
    if (loop_count > XA2_LOOP_INFINITE)
        return XA2_E_INVALID_CALL;
    const UINT align = self->block_align ? self->block_align : 4u;
    const UINT total_frames = audio_bytes / align;
    /* AudioBytes must hold at least one whole frame and PlayBegin must lie
     * inside it; otherwise `total_frames - play_begin` below would wrap. */
    if (total_frames == 0u || play_begin >= total_frames)
        return XA2_E_INVALID_CALL;
    UINT frames = total_frames - play_begin;
    if (play_length != 0u)
    {
        if (play_length > frames)
            return XA2_E_INVALID_CALL;
        frames = play_length;
    }
    const UINT play_end = play_begin + frames;
    UINT loop_frames = 0u;
    if (loop_count == 0u)
    {
        /* MSDN XAUDIO2_BUFFER: if LoopCount is 0, LoopBegin and LoopLength must be 0. */
        if (loop_begin != 0u || loop_length != 0u)
            return XA2_E_INVALID_CALL;
    }
    else
    {
        /* MSDN XAUDIO2_BUFFER: LoopBegin may be less than PlayBegin, and must lie
         * within the sample; LoopBegin + LoopLength must be strictly greater than
         * PlayBegin and not exceed the play region (LoopLength == 0 loops from
         * LoopBegin through the end of the play region). */
        if (loop_begin >= total_frames)
            return XA2_E_INVALID_CALL;
        if (loop_length == 0u)
        {
            if (loop_begin >= play_end)
                return XA2_E_INVALID_CALL;
            loop_frames = play_end - loop_begin;
        }
        else
        {
            if (loop_length > total_frames - loop_begin)
                return XA2_E_INVALID_CALL;
            loop_frames = loop_length;
        }
        const UINT loop_end = loop_begin + loop_frames;
        if (loop_end <= play_begin || loop_end > play_end)
            return XA2_E_INVALID_CALL;
    }
    duet_ae_lock();
    if (self->queue_count >= XA2_MAX_QUEUED_BUFFERS)
    {
        duet_ae_unlock();
        return XA2_E_INVALID_CALL;
    }
    X2QueuedBuffer* q = &self->queue[(self->queue_head + self->queue_count) % XA2_MAX_QUEUED_BUFFERS];
    q->base = audio_data;
    q->play_begin = play_begin;
    q->play_frames = frames;
    q->loop_begin = loop_begin;
    q->loop_frames = loop_frames;
    q->loop_count = loop_count;
    q->loops_done = 0u;
    q->looping = loop_count != 0u;
    q->pos = play_begin;
    q->started = 0u;
    q->flags = flags;
    q->context = context;
    self->queue_count++;
    const UINT playing = self->playing;
    duet_ae_unlock();
    if (playing && !duet_ae_on_engine_thread())
        duet_ae_kick();
    return DX_S_OK;
}
/* FlushSourceBuffers: drop every pending buffer. The caller gets its memory
 * back through OnBufferEnd for each, as XAudio2 reports flushed buffers (here
 * on the calling thread, before this returns). A started voice keeps the
 * buffer it is playing; from OnBufferEnd / OnStreamEnd that buffer is already
 * gone, so everything left is flushed. */
static HRESULT source_FlushSourceBuffers(VoiceImpl* self)
{
    if (!self)
        return DX_E_POINTER;
    void* flushed[XA2_MAX_QUEUED_BUFFERS];
    UINT nflushed = 0u;
    duet_ae_lock();
    const UINT keep = (self->playing && self->queue_count > 0u && self->queue[self->queue_head].started) ? 1u : 0u;
    for (UINT i = keep; i < self->queue_count; ++i)
        flushed[nflushed++] = self->queue[(self->queue_head + i) % XA2_MAX_QUEUED_BUFFERS].context;
    self->queue_count = keep;
    if (keep == 0u)
    {
        self->exit_loop = 0u;
        duet_audio_stream_reset(&self->resample);
    }
    duet_ae_unlock();
    /* Report in queue order, after the queue is consistent, so a callback
     * that submits a fresh buffer appends to a clean queue. */
    for (UINT i = 0u; i < nflushed; ++i)
        xa2_voice_cb_ctx(self, 4, flushed[i]); /* OnBufferEnd */
    return DX_S_OK;
}
static HRESULT source_Discontinuity(VoiceImpl* self)
{
    (void)self;
    return DX_S_OK;
}
static HRESULT source_ExitLoop(VoiceImpl* self, UINT op)
{
    (void)op;
    if (!self)
        return DX_E_POINTER;
    /* Per XAudio2 spec, ExitLoop only applies to a buffer currently in flight /
     * queued; ignore when idle so it cannot poison a future submission. */
    duet_ae_lock();
    if (self->queue_count > 0u)
        self->exit_loop = 1u;
    duet_ae_unlock();
    return DX_S_OK;
}
/* GetState(XAUDIO2_VOICE_STATE*, flags): the packed 20-byte struct --
 * pCurrentBufferContext @0, BuffersQueued @8, SamplesPlayed @12. */
static void source_GetState(VoiceImpl* self, void* state, UINT flags)
{
    if (!state)
        return;
    BYTE* st = (BYTE*)state;
    duet_ae_lock();
    void* ctx = (self && self->queue_count > 0u) ? self->queue[self->queue_head].context : NULL;
    UINT queued = self ? self->queue_count : 0u;
    unsigned long long played = (self && (flags & XA2_VOICE_NOSAMPLESPLAYED) == 0u) ? self->samples_played : 0ull;
    duet_ae_unlock();
    dx_memcpy(st + 0, &ctx, sizeof(ctx));
    dx_memcpy(st + 8, &queued, 4);
    dx_memcpy(st + 12, &played, 8);
}
static HRESULT source_SetFrequencyRatio(VoiceImpl* self, float ratio, UINT op)
{
    (void)op;
    if (!self)
        return DX_E_POINTER;
    if (ratio > 0.0f)
        self->freq_ratio = ratio;
    return DX_S_OK;
}
static void source_GetFrequencyRatio(VoiceImpl* self, float* ratio)
{
    if (ratio)
        *ratio = self ? self->freq_ratio : 1.0f;
}
static HRESULT source_SetSourceSampleRate(VoiceImpl* self, UINT new_rate)
{
    if (!self)
        return DX_E_POINTER;
    if (new_rate > 0)
        self->sample_rate = new_rate;
    return DX_S_OK;
}

static void voice_fill_base_vtbl(void** vtbl, int slots)
{
    for (int i = 0; i < slots; ++i)
        vtbl[i] = DX_HSTUB;
    vtbl[0] = (void*)voice_GetVoiceDetails;
    vtbl[1] = (void*)voice_SetOutputVoices;
    vtbl[5] = (void*)voice_GetEffectState;
    vtbl[9] = (void*)voice_GetFilterParameters;
    vtbl[11] = (void*)voice_GetOutputFilterParameters;
    vtbl[12] = (void*)voice_SetVolume;
    vtbl[13] = (void*)voice_GetVolume;
    vtbl[14] = (void*)voice_SetChannelVolumes;
    vtbl[15] = (void*)voice_GetChannelVolumes;
    vtbl[16] = (void*)voice_SetOutputMatrix;
    vtbl[17] = (void*)voice_GetOutputMatrix;
    vtbl[18] = (void*)voice_DestroyVoice;
}

static void* g_source_vtbl[SOURCE_VTBL_SLOTS];
static void* g_submix_vtbl[VOICE_VTBL_SLOTS];
static void* g_master_vtbl[VOICE_VTBL_SLOTS];

static void voice_init_vtbls_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;

    voice_fill_base_vtbl(g_source_vtbl, SOURCE_VTBL_SLOTS);
    g_source_vtbl[19] = (void*)source_Start;
    g_source_vtbl[20] = (void*)source_Stop;
    g_source_vtbl[21] = (void*)source_SubmitSourceBuffer;
    g_source_vtbl[22] = (void*)source_FlushSourceBuffers;
    g_source_vtbl[23] = (void*)source_Discontinuity;
    g_source_vtbl[24] = (void*)source_ExitLoop;
    g_source_vtbl[25] = (void*)source_GetState;
    g_source_vtbl[26] = (void*)source_SetFrequencyRatio;
    g_source_vtbl[27] = (void*)source_GetFrequencyRatio;
    g_source_vtbl[28] = (void*)source_SetSourceSampleRate;

    voice_fill_base_vtbl(g_submix_vtbl, VOICE_VTBL_SLOTS);

    voice_fill_base_vtbl(g_master_vtbl, VOICE_VTBL_SLOTS);
    g_master_vtbl[19] = (void*)master_GetChannelMask;
}

static VoiceImpl* voice_alloc(UINT kind)
{
    voice_init_vtbls_once();
    VoiceImpl* v = (VoiceImpl*)dx_heap_alloc(sizeof(*v));
    if (!v)
        return NULL;
    dx_memzero(v, sizeof(*v));
    if (kind == 0u)
        v->lpVtbl = g_source_vtbl;
    else if (kind == 1u)
        v->lpVtbl = g_submix_vtbl;
    else
        v->lpVtbl = g_master_vtbl;
    v->kind = kind;
    v->channels = 2u;
    v->sample_rate = 48000u;
    v->bits_per_sample = 16u;
    v->format_code = DUET_AUDIO_FMT_S16;
    v->block_align = 4u;
    v->volume = 1.0f;
    v->freq_ratio = 1.0f;
    for (UINT i = 0; i < VOICE_MAX_CHANNELS; ++i)
        v->channel_volumes[i] = 1.0f;
    return v;
}

/* ---------------------------------------------------------------- *
 * IXAudio2 — IUnknown(3) + 10 methods (slots 0..12 in xaudio2.h)    *
 *   slot 3  RegisterForCallbacks   slot 4  UnregisterForCallbacks   *
 *   slot 5  CreateSourceVoice      slot 6  CreateSubmixVoice        *
 *   slot 7  CreateMasteringVoice   slot 8  StartEngine              *
 *   slot 9  StopEngine             slot 10 CommitChanges            *
 *   slot 11 GetPerformanceData     slot 12 SetDebugConfiguration    *
 * ---------------------------------------------------------------- */

#define X2_VTBL_SLOTS 15

static HRESULT x2_QueryInterface(X2Impl* self, REFIID riid, void** out)
{
    if (!out)
        return DX_E_POINTER;
    if (dx_guid_eq(riid, &kIID_IUnknown) || dx_guid_eq(riid, &kIID_IXAudio2_29) || dx_guid_eq(riid, &kIID_IXAudio2))
    {
        self->refcount++;
        *out = self;
        return DX_S_OK;
    }
    *out = NULL;
    return DX_E_NOINTERFACE;
}
static ULONG x2_AddRef(X2Impl* self)
{
    return ++self->refcount;
}
static ULONG x2_Release(X2Impl* self)
{
    if (--self->refcount != 0)
        return self->refcount;
    const int in_callback = duet_ae_on_engine_thread();
    duet_ae_lock();
    for (X2Impl** link = &g_xa2_engines; *link; link = &(*link)->next)
    {
        if (*link == self)
        {
            *link = self->next;
            break;
        }
    }
    /* Voices the program did not destroy end with the engine; their memory
     * stays, a late DestroyVoice may still come. */
    for (VoiceImpl** link = &g_xa2_sources; *link;)
    {
        VoiceImpl* v = *link;
        if (v->engine != self)
        {
            link = &v->next;
            continue;
        }
        v->engine = NULL;
        *link = v->next;
    }
    for (VoiceImpl* v = g_xa2_targets; v; v = v->next)
        if (v->engine == self)
            v->engine = NULL;
    const UINT holds = self->holds_engine;
    if (in_callback)
    {
        self->dead_next = g_xa2_dead_engines;
        g_xa2_dead_engines = self;
    }
    duet_ae_unlock();
    duet_ae_quiesce();
    if (holds)
        duet_ae_release();
    if (!in_callback)
        dx_heap_free(self);
    return 0;
}
static HRESULT x2_RegisterForCallbacks(X2Impl* self, void* callback)
{
    if (!self || !callback)
        return DX_E_INVALIDARG;
    HRESULT hr = DX_S_OK;
    UINT i = 0;
    duet_ae_lock();
    while (i < self->engine_callback_count && self->engine_callbacks[i] != callback)
        ++i;
    if (i >= XA2_MAX_ENGINE_CALLBACKS)
        hr = DX_E_OUTOFMEMORY;
    else if (i == self->engine_callback_count) /* else already registered */
        self->engine_callbacks[self->engine_callback_count++] = callback;
    duet_ae_unlock();
    return hr;
}
static void x2_UnregisterForCallbacks(X2Impl* self, void* callback)
{
    if (!self || !callback)
        return;
    duet_ae_lock();
    for (UINT i = 0; i < self->engine_callback_count; ++i)
    {
        if (self->engine_callbacks[i] == callback)
        {
            for (UINT j = i + 1u; j < self->engine_callback_count; ++j)
                self->engine_callbacks[j - 1u] = self->engine_callbacks[j];
            self->engine_callback_count--;
            break;
        }
    }
    duet_ae_unlock();
    duet_ae_quiesce(); /* no call to it is under way when this returns */
}
static HRESULT x2_CreateSourceVoice(X2Impl* self, void** voice, const void* fmt, UINT flags, float max_freq,
                                    void* callback, const void* sends, const void* effect_chain)
{
    (void)flags;
    (void)max_freq;
    (void)effect_chain;
    if (!voice)
        return DX_E_POINTER;
    /* GAP: MS-ADPCM source voices are refused; XAudio2 decodes them - add a
     * decoder when a title ships ADPCM banks. */
    if (duet_audio_parse_waveformat(fmt, 0, 0, 0, 0, 0) == DUET_AUDIO_PARSE_UNSUPPORTED)
    {
        *voice = NULL;
        return (HRESULT)0x88960001UL; /* XAUDIO2_E_INVALID_CALL */
    }
    VoiceImpl* v = voice_alloc(0);
    if (!v)
    {
        *voice = NULL;
        return DX_E_OUTOFMEMORY;
    }
    v->engine = self;
    v->callback = callback;
    if (fmt)
    {
        duet_audio_parse_waveformat(fmt, &v->format_code, &v->channels, &v->sample_rate, &v->bits_per_sample,
                                    &v->block_align);
    }
    if (sends)
        (void)voice_SetOutputVoices(v, sends);
    duet_ae_lock();
    v->next = g_xa2_sources;
    g_xa2_sources = v;
    duet_ae_unlock();
    *voice = v;
    return DX_S_OK;
}
static HRESULT x2_CreateSubmixVoice(X2Impl* self, void** voice, UINT input_channels, UINT input_sample_rate, UINT flags,
                                    UINT processing_stage, const void* sends, const void* effect_chain)
{
    (void)flags;
    (void)processing_stage;
    (void)effect_chain;
    if (!voice)
        return DX_E_POINTER;
    VoiceImpl* v = voice_alloc(1);
    if (!v)
    {
        *voice = NULL;
        return DX_E_OUTOFMEMORY;
    }
    v->engine = self;
    if (input_channels > 0u && input_channels <= 8u)
        v->channels = input_channels;
    if (input_sample_rate > 0u)
        v->sample_rate = input_sample_rate;
    if (sends)
        (void)voice_SetOutputVoices(v, sends);
    duet_ae_lock();
    v->next = g_xa2_targets;
    g_xa2_targets = v;
    duet_ae_unlock();
    *voice = v;
    return DX_S_OK;
}
static HRESULT x2_CreateMasteringVoice(X2Impl* self, void** voice, UINT input_channels, UINT input_sample_rate,
                                       UINT flags, const void* device_id, const void* effect_chain, UINT category)
{
    (void)flags;
    (void)device_id;
    (void)effect_chain;
    (void)category;
    if (!voice)
        return DX_E_POINTER;
    VoiceImpl* v = voice_alloc(2);
    if (!v)
    {
        *voice = NULL;
        return DX_E_OUTOFMEMORY;
    }
    v->engine = self;
    if (input_channels > 0u && input_channels <= 8u)
        v->channels = input_channels;
    if (input_sample_rate > 0u)
        v->sample_rate = input_sample_rate;
    duet_ae_lock();
    v->next = g_xa2_targets;
    g_xa2_targets = v;
    if (self)
        self->mastering_voice = v;
    duet_ae_unlock();
    *voice = v;
    return DX_S_OK;
}
static HRESULT x2_StartEngine(X2Impl* self)
{
    if (self)
    {
        __atomic_store_n(&self->engine_running, 1u, __ATOMIC_RELEASE);
        duet_ae_kick();
    }
    return DX_S_OK;
}
static void x2_StopEngine(X2Impl* self)
{
    if (self)
        __atomic_store_n(&self->engine_running, 0u, __ATOMIC_RELEASE);
}
static HRESULT x2_CommitChanges(X2Impl* self, UINT op_set)
{
    (void)self;
    (void)op_set;
    return DX_S_OK;
}
static void x2_GetPerformanceData(X2Impl* self, void* data)
{
    (void)self;
    if (data)
        dx_memzero(data, 64); /* XAUDIO2_PERFORMANCE_DATA ~64B */
}
static void x2_SetDebugConfiguration(X2Impl* self, const void* cfg, void* reserved)
{
    (void)self;
    (void)cfg;
    (void)reserved;
}

static void* g_x2_vtbl[X2_VTBL_SLOTS];
static void x2_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < X2_VTBL_SLOTS; ++i)
        g_x2_vtbl[i] = DX_HSTUB;
    g_x2_vtbl[0] = (void*)x2_QueryInterface;
    g_x2_vtbl[1] = (void*)x2_AddRef;
    g_x2_vtbl[2] = (void*)x2_Release;
    g_x2_vtbl[3] = (void*)x2_RegisterForCallbacks;
    g_x2_vtbl[4] = (void*)x2_UnregisterForCallbacks;
    g_x2_vtbl[5] = (void*)x2_CreateSourceVoice;
    g_x2_vtbl[6] = (void*)x2_CreateSubmixVoice;
    g_x2_vtbl[7] = (void*)x2_CreateMasteringVoice;
    g_x2_vtbl[8] = (void*)x2_StartEngine;
    g_x2_vtbl[9] = (void*)x2_StopEngine;
    g_x2_vtbl[10] = (void*)x2_CommitChanges;
    g_x2_vtbl[11] = (void*)x2_GetPerformanceData;
    g_x2_vtbl[12] = (void*)x2_SetDebugConfiguration;
}

__declspec(dllexport) HRESULT XAudio2Create(void** out, UINT flags, UINT processor)
{
    (void)flags;
    (void)processor;
    dx_gfx_trace(7);
    if (!out)
        return DX_E_POINTER;
    x2_init_vtbl_once();
    X2Impl* x = (X2Impl*)dx_heap_alloc(sizeof(*x));
    if (!x)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(x, sizeof(*x));
    x->lpVtbl = g_x2_vtbl;
    x->refcount = 1;
    x->engine_running = 1u;
    duet_ae_lock();
    x->next = g_xa2_engines;
    g_xa2_engines = x;
    duet_ae_unlock();
    *out = x;
    return DX_S_OK;
}

/* CreateAudioReverb / CreateAudioVolumeMeter — return a minimal
 * IUnknown-only COM object so callers that integrate the APO
 * into their effect chain see success. The object's
 * IUnknown::QueryInterface returns itself for any riid (the
 * caller's "is this an IXAPO?" probe succeeds); AddRef / Release
 * count refs; no real signal processing is performed. v0
 * matches XAudio2's "effect inserted but inert" semantics —
 * audio still plays through, the effect just doesn't modify it. */

typedef struct
{
    void** lpVtbl;
    int refcount;
} XapoImpl;

static HRESULT xapo_QueryInterface(XapoImpl* self, const void* riid, void** out)
{
    (void)riid;
    if (!out)
        return DX_E_POINTER;
    ++self->refcount;
    *out = self;
    return DX_S_OK;
}
static unsigned long xapo_AddRef(XapoImpl* self)
{
    return ++self->refcount;
}
static unsigned long xapo_Release(XapoImpl* self)
{
    int r = --self->refcount;
    if (r <= 0)
        dx_heap_free(self);
    return r > 0 ? r : 0;
}

#define XAPO_VTBL_SLOTS 12
static void* g_xapo_vtbl[XAPO_VTBL_SLOTS];
static void xapo_init_vtbl_once(void)
{
    static int g_inited = 0;
    if (g_inited)
        return;
    g_inited = 1;
    for (int i = 0; i < XAPO_VTBL_SLOTS; ++i)
        g_xapo_vtbl[i] = DX_HSTUB; /* GetRegistrationProperties / IsInputFormatSupported /
                                    * IsOutputFormatSupported / Initialize / Reset /
                                    * LockForProcess / UnlockForProcess / Process /
                                    * CalcInputFrames / CalcOutputFrames — all S_OK no-op. */
    g_xapo_vtbl[0] = (void*)xapo_QueryInterface;
    g_xapo_vtbl[1] = (void*)xapo_AddRef;
    g_xapo_vtbl[2] = (void*)xapo_Release;
}

static HRESULT create_xapo_object(void** out)
{
    if (!out)
        return DX_E_POINTER;
    xapo_init_vtbl_once();
    XapoImpl* x = (XapoImpl*)dx_heap_alloc(sizeof(*x));
    if (!x)
    {
        *out = NULL;
        return DX_E_OUTOFMEMORY;
    }
    dx_memzero(x, sizeof(*x));
    x->lpVtbl = g_xapo_vtbl;
    x->refcount = 1;
    *out = x;
    return DX_S_OK;
}

__declspec(dllexport) HRESULT CreateAudioReverb(void** out)
{
    return create_xapo_object(out);
}

__declspec(dllexport) HRESULT CreateAudioVolumeMeter(void** out)
{
    return create_xapo_object(out);
}
