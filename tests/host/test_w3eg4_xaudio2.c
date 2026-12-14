/* w3e-g4 XAudio2 source-voice fixes:
 *   E-B54: SubmitSourceBuffer mixed the PCM into SYS_AUDIO_WRITE at once,
 *          ignoring Start/Stop. A buffer submitted to a stopped voice must
 *          stay queued (GetState BuffersQueued) until Start consumes it.
 *   E-U26: the IXAudio2VoiceCallback given to CreateSourceVoice was dropped;
 *          OnBufferStart / OnBufferEnd (with pContext) / OnStreamEnd now fire,
 *          and FlushSourceBuffers reports the dropped buffers.
 *   E-U27: a NULL XAUDIO2_BUFFER (the old smoke's mis-slotted call) was
 *          accepted as a no-op success; now E_POINTER.
 *   GetState wrote 24 bytes with SamplesPlayed at +16 into the byte-packed
 *          20-byte XAUDIO2_VOICE_STATE (SamplesPlayed at +12).
 * cl-misc: FlushSourceBuffers from OnBufferEnd / OnStreamEnd kept the next
 *          (unstarted) buffer, which then played; only a buffer still in its
 *          OnBufferStart may survive a Flush. OnVoiceProcessingPassStart /
 *          End now bracket every processing pass.
 * Includes the shipping xaudio2_8.c with SYS_AUDIO_WRITE replaced by a mock
 * (DUETOS_XAUDIO2_HOST_TEST) and malloc-backed allocators. */
#include "w2a_c_check.h"

#include <stdlib.h>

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

static unsigned long long g_audio_bytes = 0;
static int g_audio_writes = 0;
static long long xa2_audio_write(const void* pcm, unsigned int byte_len)
{
    (void)pcm;
    g_audio_bytes += byte_len;
    ++g_audio_writes;
    return (long long)byte_len;
}

#define DUETOS_XAUDIO2_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/xaudio2_8/xaudio2_8.c"
#undef __declspec

/* IXAudio2VoiceCallback stand-in: logs "S<ctx>", "E<ctx>", "X" (stream end). */
static char g_log[256];
static int g_pass_start = 0;
static int g_pass_end = 0;
static UINT32 g_pass_bytes = 0xFFFFFFFFu;
/* Flush hooks: the callback for this context calls FlushSourceBuffers. */
static VoiceImpl* g_flush_voice = NULL;
static void* g_flush_on_start_ctx = NULL;
static void* g_flush_on_end_ctx = NULL;
static int g_flush_on_stream_end = 0;
static void log_add(char kind, void* ctx)
{
    size_t n = strlen(g_log);
    if (n + 3 < sizeof(g_log))
    {
        g_log[n] = kind;
        g_log[n + 1] = ctx ? (char)(size_t)ctx : '-';
        g_log[n + 2] = 0;
    }
}
static void cb_pass_start(void* self, UINT32 bytes)
{
    (void)self;
    ++g_pass_start;
    g_pass_bytes = bytes;
}
static void cb_pass_end(void* self)
{
    (void)self;
    ++g_pass_end;
}
static void cb_stream_end(void* self)
{
    (void)self;
    log_add('X', NULL);
    if (g_flush_on_stream_end)
    {
        g_flush_on_stream_end = 0;
        W2A_EXPECT(source_FlushSourceBuffers(g_flush_voice) == DX_S_OK);
    }
}
static void cb_buffer_start(void* self, void* ctx)
{
    (void)self;
    log_add('S', ctx);
    if (ctx && ctx == g_flush_on_start_ctx)
    {
        g_flush_on_start_ctx = NULL;
        W2A_EXPECT(source_FlushSourceBuffers(g_flush_voice) == DX_S_OK);
    }
}
static void cb_buffer_end(void* self, void* ctx)
{
    (void)self;
    log_add('E', ctx);
    if (ctx && ctx == g_flush_on_end_ctx)
    {
        g_flush_on_end_ctx = NULL;
        W2A_EXPECT(source_FlushSourceBuffers(g_flush_voice) == DX_S_OK);
    }
}
static void cb_loop_end(void* self, void* ctx)
{
    (void)self;
    (void)ctx;
}
static void cb_error(void* self, void* ctx, HRESULT hr)
{
    (void)self;
    (void)ctx;
    (void)hr;
}
static void* g_cb_vtbl[7] = {(void*)cb_pass_start, (void*)cb_pass_end, (void*)cb_stream_end, (void*)cb_buffer_start,
                             (void*)cb_buffer_end, (void*)cb_loop_end, (void*)cb_error};
static struct
{
    void** lpVtbl;
} g_cb = {g_cb_vtbl};

/* Byte-packed 44-byte XAUDIO2_BUFFER. */
static void make_buffer(unsigned char* b, const void* data, unsigned bytes, unsigned flags, void* ctx)
{
    memset(b, 0, 44);
    memcpy(b + 0, &flags, 4);
    memcpy(b + 4, &bytes, 4);
    memcpy(b + 8, &data, 8);
    memcpy(b + 36, &ctx, 8);
}

static void get_state(VoiceImpl* v, unsigned* queued, unsigned long long* played, void** ctx)
{
    unsigned char st[20 + 16];
    memset(st, 0xA5, sizeof(st));
    source_GetState(v, st, 0);
    for (int i = 20; i < 36; ++i)
        W2A_EXPECT(st[i] == 0xA5); /* packed 20-byte struct: nothing past it */
    memcpy(ctx, st + 0, 8);
    memcpy(queued, st + 8, 4);
    memcpy(played, st + 12, 8);
}

int main(void)
{
    static short pcm[64 * 2]; /* 64 frames S16 stereo */
    X2Impl* x2 = NULL;
    W2A_EXPECT(XAudio2Create((void**)&x2, 0, 0) == DX_S_OK);
    VoiceImpl* master = NULL;
    W2A_EXPECT(x2_CreateMasteringVoice(x2, (void**)&master, 2, 48000, 0, NULL, NULL, 0) == DX_S_OK);
    VoiceImpl* src = NULL;
    W2A_EXPECT(x2_CreateSourceVoice(x2, (void**)&src, NULL, 0, 1.0f, &g_cb, NULL, NULL) == DX_S_OK);
    if (!src)
        return w2a_finish("w3eg4_xaudio2");

    /* U27: NULL buffer is an error, not a silent success. */
    W2A_EXPECT(source_SubmitSourceBuffer(src, NULL, NULL) == DX_E_POINTER);

    /* B54: stopped voice queues, writes nothing. */
    unsigned char b1[44], b2[44];
    make_buffer(b1, pcm, sizeof(pcm), 0, (void*)(size_t)'a');
    make_buffer(b2, pcm, sizeof(pcm), 0x40 /* END_OF_STREAM */, (void*)(size_t)'b');
    g_log[0] = 0;
    W2A_EXPECT(source_SubmitSourceBuffer(src, b1, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, b2, NULL) == DX_S_OK);
    W2A_EXPECT(g_audio_writes == 0);
    unsigned queued = 99;
    unsigned long long played = 99;
    void* ctx = NULL;
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 2 && played == 0 && ctx == (void*)(size_t)'a');
    W2A_EXPECT(g_log[0] == 0);

    /* Start consumes both in order, with callbacks. */
    W2A_EXPECT(source_Start(src, 0, 0) == DX_S_OK);
    W2A_EXPECT(g_audio_bytes > 0);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0 && played == 128 && ctx == NULL);
    W2A_EXPECT(strcmp(g_log, "SaEaSbEbX-") == 0);
    /* One drain = one voice processing pass, bracketed Start/End. */
    W2A_EXPECT(g_pass_start == 1 && g_pass_end == 1 && g_pass_bytes == 0u);

    /* Playing voice consumes on submit; stopped again, Flush reports. */
    g_log[0] = 0;
    W2A_EXPECT(source_SubmitSourceBuffer(src, b1, NULL) == DX_S_OK);
    W2A_EXPECT(strcmp(g_log, "SaEa") == 0);
    W2A_EXPECT(source_Stop(src, 0, 0) == DX_S_OK);
    g_log[0] = 0;
    const int writes_before = g_audio_writes;
    W2A_EXPECT(source_SubmitSourceBuffer(src, b1, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, b2, NULL) == DX_S_OK);
    W2A_EXPECT(g_audio_writes == writes_before);
    W2A_EXPECT(source_FlushSourceBuffers(src) == DX_S_OK);
    W2A_EXPECT(strcmp(g_log, "EaEb") == 0);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0);

    /* Flush from OnBufferEnd: 'f' is already popped, so 'g' and 'h' are
     * flushed (reported, never mixed). The old code kept 'g' as if it were
     * the buffer in flight, and it played. */
    unsigned char bf[44], bg[44], bh[44];
    make_buffer(bf, pcm, sizeof(pcm), 0, (void*)(size_t)'f');
    make_buffer(bg, pcm, sizeof(pcm), 0, (void*)(size_t)'g');
    make_buffer(bh, pcm, sizeof(pcm), 0, (void*)(size_t)'h');
    g_flush_voice = src;
    W2A_EXPECT(source_SubmitSourceBuffer(src, bf, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, bg, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, bh, NULL) == DX_S_OK);
    get_state(src, &queued, &played, &ctx);
    unsigned long long played_before = played;
    g_log[0] = 0;
    g_flush_on_end_ctx = (void*)(size_t)'f';
    W2A_EXPECT(source_Start(src, 0, 0) == DX_S_OK);
    W2A_EXPECT(strcmp(g_log, "SfEfEgEh") == 0);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0 && played == played_before + 64);
    W2A_EXPECT(source_Stop(src, 0, 0) == DX_S_OK);

    /* Flush from OnStreamEnd: same, the END_OF_STREAM buffer is popped. */
    make_buffer(bf, pcm, sizeof(pcm), 0x40, (void*)(size_t)'f');
    W2A_EXPECT(source_SubmitSourceBuffer(src, bf, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, bg, NULL) == DX_S_OK);
    played_before = played;
    g_log[0] = 0;
    g_flush_on_stream_end = 1;
    W2A_EXPECT(source_Start(src, 0, 0) == DX_S_OK);
    W2A_EXPECT(strcmp(g_log, "SfEfX-Eg") == 0);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0 && played == played_before + 64);
    W2A_EXPECT(source_Stop(src, 0, 0) == DX_S_OK);

    /* Flush from OnBufferStart: 'f' is still in flight and plays; only 'g'
     * is flushed. */
    make_buffer(bf, pcm, sizeof(pcm), 0, (void*)(size_t)'f');
    W2A_EXPECT(source_SubmitSourceBuffer(src, bf, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(src, bg, NULL) == DX_S_OK);
    played_before = played;
    g_log[0] = 0;
    g_flush_on_start_ctx = (void*)(size_t)'f';
    W2A_EXPECT(source_Start(src, 0, 0) == DX_S_OK);
    W2A_EXPECT(strcmp(g_log, "SfEgEf") == 0);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0 && played == played_before + 64);
    W2A_EXPECT(source_Stop(src, 0, 0) == DX_S_OK);
    W2A_EXPECT(g_pass_start == g_pass_end);

    /* A buffer shorter than one frame (block_align 4) with a PlayBegin
     * must be refused: `total_frames - play_begin` would wrap and queue a
     * ~4 GiB region over a 2-byte allocation. */
    unsigned char b3[44];
    make_buffer(b3, pcm, 2u, 0, (void*)(size_t)'c');
    const unsigned play_begin = 1u;
    memcpy(b3 + 16, &play_begin, 4);
    W2A_EXPECT(source_SubmitSourceBuffer(src, b3, NULL) == XA2_E_INVALID_CALL);
    make_buffer(b3, pcm, 2u, 0, (void*)(size_t)'c');
    W2A_EXPECT(source_SubmitSourceBuffer(src, b3, NULL) == XA2_E_INVALID_CALL);
    get_state(src, &queued, &played, &ctx);
    W2A_EXPECT(queued == 0);

    voice_DestroyVoice(src);
    voice_DestroyVoice(master);
    W2A_EXPECT(x2_Release(x2) == 0);
    return w2a_finish("w3eg4_xaudio2");
}
