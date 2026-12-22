/*
 * userland/libs/xaudio2_8/xaudio2_8.c — DuetOS XAudio2 v0.
 *
 * Apps create an IXAudio2, then a mastering voice, then source
 * voices. SubmitSourceBuffer queues the caller's XAUDIO2_BUFFER (up to
 * XAUDIO2_MAX_QUEUED_BUFFERS); a started source voice consumes its queue
 * in order, mixing each buffer through duet_audio_mix (source -> submix ->
 * mastering voice) into SYS_AUDIO_WRITE and raising the voice callback's
 * OnBufferStart / OnBufferEnd / OnStreamEnd around it. There is no engine
 * thread: consumption runs synchronously inside Start (for the queue built
 * up while stopped) and inside SubmitSourceBuffer (while playing), and the
 * kernel audio ring paces playback. A Submit or Stop issued from a voice
 * callback is honoured by the pass already running, never re-entered.
 *
 * Exports:
 *   XAudio2Create, CreateAudioReverb, CreateAudioVolumeMete
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10290000).
 */

#include "../common/duet_audio_mix.h"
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

#ifndef DUETOS_XAUDIO2_HOST_TEST
static long long xa2_audio_write(const void* pcm, UINT byte_len)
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
#endif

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
    UINT draining;
    /* 1 while the running drain pass's buffer is still at queue_head
     * (OnBufferStart and the mix); 0 once it is popped, so a Flush from
     * OnBufferEnd / OnStreamEnd does not mistake the next buffer for it. */
    UINT current_queued;
    /* Set by ExitLoop so the active looping buffer finishes its current pass
     * and continues into any post-loop tail instead of repeating. */
    UINT exit_loop;
} VoiceImpl;

/* Single-threaded like the rest of this v0: voices and the engine are
 * driven from the app's own threads with no engine thread of ours. */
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
};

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
    self->send_target = NULL;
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
                self->send_target = target;
        }
    }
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
    if (self->engine && self->engine->mastering_voice == self)
        self->engine->mastering_voice = NULL;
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

/* Mix one buffer's PCM through the voice graph into SYS_AUDIO_WRITE and
 * advance SamplesPlayed. */
static void xa2_mix_pcm(VoiceImpl* self, const BYTE* audio_data, UINT audio_bytes)
{
    if (audio_data && audio_bytes > 0)
    {
        UINT align = self->block_align ? self->block_align : 4u;
        UINT total_src_frames = audio_bytes / align;
        if (total_src_frames == 0u)
            return;

        /* Effective source rate incorporates frequency ratio (pitch shift). */
        UINT eff_src_rate = self->sample_rate ? self->sample_rate : 48000u;
        int ratio_q15 = duet_audio_float_to_gain_q15(self->freq_ratio);
        if (ratio_q15 > 0 && ratio_q15 != DUET_AUDIO_Q15_UNITY)
        {
            long long scaled = ((long long)eff_src_rate * (long long)ratio_q15) >> 15;
            if (scaled < 4000)
                scaled = 4000;
            if (scaled > 192000)
                scaled = 192000;
            eff_src_rate = (UINT)scaled;
        }

        VoiceImpl* submix = (self->send_target && self->send_target->kind == 1u) ? self->send_target : NULL;
        VoiceImpl* master = NULL;
        if (submix && submix->send_target && submix->send_target->kind == 2u)
            master = submix->send_target;
        else if (self->send_target && self->send_target->kind == 2u)
            master = self->send_target;
        else if (self->engine)
            master = self->engine->mastering_voice;

        UINT dst_rate = (master && master->sample_rate) ? master->sample_rate : 48000u;
        DuetAudioMixParams src_params;
        xa2_fill_voice_params(self, self->format_code, self->channels, eff_src_rate, dst_rate, &src_params);

        DuetAudioMixParams submix_params;
        if (submix)
            xa2_fill_voice_params(submix, DUET_AUDIO_FMT_S16, 2u, dst_rate, dst_rate, &submix_params);

        DuetAudioMixParams master_params;
        if (master)
            xa2_fill_voice_params(master, DUET_AUDIO_FMT_S16, 2u, dst_rate, 48000u, &master_params);

        /* Bound per-chunk source frames so upsampling fits inside the 256-frame
         * stack buffers without exceeding Windows ABI's 4 KiB __chkstk limit. */
        UINT step_frames = 128u;
        if (eff_src_rate < dst_rate)
        {
            step_frames = (128u * eff_src_rate) / dst_rate;
            if (step_frames == 0u)
                step_frames = 1u;
        }

        short stage_a[256u * 2u];
        short stage_b[256u * 2u];
        UINT offset_frames = 0u;
        while (offset_frames < total_src_frames)
        {
            UINT chunk = total_src_frames - offset_frames;
            if (chunk > step_frames)
                chunk = step_frames;
            UINT frames =
                duet_audio_mix_to_s16_stereo(audio_data + offset_frames * align, chunk, &src_params, stage_a, 256u, 0);
            short* active_buf = stage_a;
            if (frames > 0u && submix)
            {
                frames = duet_audio_mix_to_s16_stereo(active_buf, frames, &submix_params, stage_b, 256u, 0);
                active_buf = stage_b;
            }
            if (frames > 0u && master)
            {
                short* out_buf = (active_buf == stage_a) ? stage_b : stage_a;
                frames = duet_audio_mix_to_s16_stereo(active_buf, frames, &master_params, out_buf, 256u, 0);
                active_buf = out_buf;
            }
            if (frames > 0u)
                (void)xa2_audio_write(active_buf, frames * 4u);
            offset_frames += chunk;
        }
        self->samples_played += (unsigned long long)total_src_frames;
    }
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
static void xa2_engine_cb(X2Impl* e, int slot)
{
    if (!e)
        return;
    for (UINT i = 0; i < e->engine_callback_count; ++i)
        ((PFN_X2EngineCbVoid)(*(void* const* const*)e->engine_callbacks[i])[slot])(e->engine_callbacks[i]);
}

/* Consume the queue while the voice is playing: OnBufferStart, mix, pop,
 * OnBufferEnd, then OnStreamEnd for an XAUDIO2_END_OF_STREAM buffer. The
 * `draining` latch makes a Submit/Start from inside a callback append to
 * (or resume) this pass instead of recursing; a Stop from a callback ends
 * it after the current buffer.
 *
 * One drain is one processing pass: the engine's OnProcessingPassStart, the
 * voice's OnVoiceProcessingPassStart, the buffers, then the matching Ends.
 * BytesRequired is 0 because a pass only runs with a buffer queued (the app
 * never has to top the voice up to avoid starvation inside it). Every
 * callback runs on the thread that called Start / SubmitSourceBuffer: an
 * app holding a lock across Submit that its callback also takes deadlocks
 * here, where Windows XAudio2 would call back on its engine thread. */
static void xa2_source_drain(VoiceImpl* self)
{
    if (self->draining || !self->playing || self->queue_count == 0u)
        return;
    self->draining = 1u;
    // GAP: BytesRequired is always 0 (no starvation call when the queue runs dry) — revisit when a title feeds its voice only from OnVoiceProcessingPassStart.
    xa2_engine_cb(self->engine, 0);  /* OnProcessingPassStart */
    xa2_voice_cb_bytes(self, 0, 0u); /* OnVoiceProcessingPassStart */
    while (self->playing && self->queue_count > 0u)
    {
        X2QueuedBuffer* cur = &self->queue[self->queue_head];
        const UINT align = self->block_align ? self->block_align : 4u;
        const UINT play_end = cur->play_begin + cur->play_frames;
        void* const cur_ctx = cur->context;
        const UINT cur_flags = cur->flags;
        self->current_queued = 1u;
        if (!cur->started)
        {
            cur->started = 1u;
            xa2_voice_cb_ctx(self, 3, cur_ctx); /* OnBufferStart */
        }
        if (cur->loop_count == 0u || cur->loop_frames == 0u)
        {
            xa2_mix_pcm(self, cur->base + (SIZE_T)cur->play_begin * align, cur->play_frames * align);
        }
        else if (cur->loop_count == XA2_LOOP_INFINITE)
        {
            const UINT loop_end = cur->loop_begin + cur->loop_frames;
            /* GAP: synchronous drain has no background engine thread, so an
             * XAUDIO2_LOOP_INFINITE buffer plays at most one pass per Start /
             * SubmitSourceBuffer drain (whether or not a callback is set) and
             * stays parked at queue_head. Calling ExitLoop arms exit so the
             * parked buffer finishes one final pass (OnLoopEnd), plays any
             * post-loop tail, and completes (OnBufferEnd / OnStreamEnd) on the
             * next Start / SubmitSourceBuffer drain (or finishes the current
             * drain immediately if called from inside OnLoopEnd). Stop pauses
             * without clearing a pending ExitLoop; FlushSourceBuffers drops
             * queued buffers and clears ExitLoop when no buffer stays active. */
            if (cur->started == 1u)
            {
                cur->started = 2u;
                xa2_mix_pcm(self, cur->base + (SIZE_T)cur->play_begin * align, (loop_end - cur->play_begin) * align);
            }
            else
            {
                xa2_mix_pcm(self, cur->base + (SIZE_T)cur->loop_begin * align, cur->loop_frames * align);
            }
            xa2_voice_cb_ctx(self, 5, cur_ctx); /* OnLoopEnd */
            if (!self->exit_loop)
            {
                /* Keep buffer parked at queue_head for the next drain pass. */
                self->current_queued = 0u;
                break;
            }
            if (self->playing && loop_end < play_end)
            {
                xa2_mix_pcm(self, cur->base + (SIZE_T)loop_end * align, (play_end - loop_end) * align);
            }
        }
        else
        {
            const UINT loop_end = cur->loop_begin + cur->loop_frames;
            /* First pass plays from PlayBegin through the end of the loop region. */
            xa2_mix_pcm(self, cur->base + (SIZE_T)cur->play_begin * align, (loop_end - cur->play_begin) * align);
            const BYTE* loop_ptr = cur->base + (SIZE_T)cur->loop_begin * align;
            const UINT loop_bytes = cur->loop_frames * align;
            UINT loops_done = 0u;
            while (self->playing && !self->exit_loop && loops_done < cur->loop_count)
            {
                xa2_voice_cb_ctx(self, 5, cur_ctx); /* OnLoopEnd */
                if (!self->playing || self->exit_loop)
                    break;
                xa2_mix_pcm(self, loop_ptr, loop_bytes);
                ++loops_done;
            }
            /* Play any post-loop tail remaining inside the play region. */
            if (self->playing && loop_end < play_end)
            {
                xa2_mix_pcm(self, cur->base + (SIZE_T)loop_end * align, (play_end - loop_end) * align);
            }
        }
        self->exit_loop = 0u;
        self->queue_head = (self->queue_head + 1u) % XA2_MAX_QUEUED_BUFFERS;
        self->queue_count--;
        self->current_queued = 0u;
        xa2_voice_cb_ctx(self, 4, cur_ctx); /* OnBufferEnd */
        if ((cur_flags & XA2_END_OF_STREAM) != 0u)
            xa2_voice_cb_void(self, 2); /* OnStreamEnd */
    }
    xa2_voice_cb_void(self, 1);     /* OnVoiceProcessingPassEnd */
    xa2_engine_cb(self->engine, 1); /* OnProcessingPassEnd */
    self->draining = 0u;
}

static HRESULT source_Start(VoiceImpl* self, UINT flags, UINT op)
{
    (void)flags;
    (void)op; /* operation sets: every change commits immediately */
    if (!self)
        return DX_E_POINTER;
    self->playing = 1u;
    xa2_source_drain(self);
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
    self->playing = 0u;
    return DX_S_OK;
}

/* SubmitSourceBuffer(const XAUDIO2_BUFFER*, const XAUDIO2_BUFFER_WMA*).
 * Queues the buffer; a playing voice consumes it before returning. */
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
    if (self->queue_count >= XA2_MAX_QUEUED_BUFFERS)
        return XA2_E_INVALID_CALL;
    X2QueuedBuffer* q = &self->queue[(self->queue_head + self->queue_count) % XA2_MAX_QUEUED_BUFFERS];
    q->base = audio_data;
    q->play_begin = play_begin;
    q->play_frames = frames;
    q->loop_begin = loop_begin;
    q->loop_frames = loop_frames;
    q->loop_count = loop_count;
    q->started = 0u;
    q->flags = flags;
    q->context = context;
    self->queue_count++;
    xa2_source_drain(self);
    return DX_S_OK;
}
/* FlushSourceBuffers: drop every pending buffer. The caller gets its memory
 * back through OnBufferEnd for each, as XAudio2 reports flushed buffers. A
 * buffer still being processed (Flush from its OnBufferStart) stays: the
 * running pass finishes and pops it. From OnBufferEnd / OnStreamEnd that
 * buffer is already popped, so everything left is flushed. */
static HRESULT source_FlushSourceBuffers(VoiceImpl* self)
{
    if (!self)
        return DX_E_POINTER;
    const UINT keep = (self->draining && self->current_queued && self->queue_count > 0u) ? 1u : 0u;
    void* flushed[XA2_MAX_QUEUED_BUFFERS];
    UINT nflushed = 0u;
    for (UINT i = keep; i < self->queue_count; ++i)
        flushed[nflushed++] = self->queue[(self->queue_head + i) % XA2_MAX_QUEUED_BUFFERS].context;
    self->queue_count = keep;
    if (keep == 0u)
        self->exit_loop = 0u;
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
    if (self->queue_count > 0u)
        self->exit_loop = 1u;
    return DX_S_OK;
}
/* GetState(XAUDIO2_VOICE_STATE*, flags): the packed 20-byte struct --
 * pCurrentBufferContext @0, BuffersQueued @8, SamplesPlayed @12. */
static void source_GetState(VoiceImpl* self, void* state, UINT flags)
{
    if (!state)
        return;
    BYTE* st = (BYTE*)state;
    void* ctx = (self && self->queue_count > 0u) ? self->queue[self->queue_head].context : NULL;
    UINT queued = self ? self->queue_count : 0u;
    unsigned long long played = (self && (flags & XA2_VOICE_NOSAMPLESPLAYED) == 0u) ? self->samples_played : 0ull;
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
    if (--self->refcount == 0)
    {
        dx_heap_free(self);
        return 0;
    }
    return self->refcount;
}
static HRESULT x2_RegisterForCallbacks(X2Impl* self, void* callback)
{
    if (!self || !callback)
        return DX_E_INVALIDARG;
    for (UINT i = 0; i < self->engine_callback_count; ++i)
        if (self->engine_callbacks[i] == callback)
            return DX_S_OK; /* already registered */
    if (self->engine_callback_count >= XA2_MAX_ENGINE_CALLBACKS)
        return DX_E_OUTOFMEMORY;
    self->engine_callbacks[self->engine_callback_count++] = callback;
    return DX_S_OK;
}
static void x2_UnregisterForCallbacks(X2Impl* self, void* callback)
{
    if (!self || !callback)
        return;
    for (UINT i = 0; i < self->engine_callback_count; ++i)
    {
        if (self->engine_callbacks[i] == callback)
        {
            for (UINT j = i + 1u; j < self->engine_callback_count; ++j)
                self->engine_callbacks[j - 1u] = self->engine_callbacks[j];
            self->engine_callback_count--;
            return;
        }
    }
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
    if (self)
        self->mastering_voice = v;
    *voice = v;
    return DX_S_OK;
}
static HRESULT x2_StartEngine(X2Impl* self)
{
    if (self)
        self->engine_running = 1u;
    return DX_S_OK;
}
static void x2_StopEngine(X2Impl* self)
{
    if (self)
        self->engine_running = 0u;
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
