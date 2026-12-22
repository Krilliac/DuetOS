/* g-win-audio xaudio2-no-pacing-or-mixing: Start() played the whole queue on
 * the caller's thread, so a voice refilled from OnBufferEnd kept it from
 * returning; short writes of the ring were ignored (all but 83 ms lost while
 * SamplesPlayed ran on); and two voices were played one after the other.
 * Includes the shipping xaudio2_8.c on the fake device. */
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
static long long xa2_audio_write(const void* pcm, unsigned int byte_len)
{
    return fad_write(pcm, byte_len);
}

#define DUETOS_XAUDIO2_HOST_TEST 1
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
#include "../../userland/libs/xaudio2_8/xaudio2_8.c"
#pragma pop_macro("__declspec")

static void make_buffer(unsigned char* b, const void* data, unsigned bytes, unsigned flags)
{
    memset(b, 0, 44);
    memcpy(b + 0, &flags, 4);
    memcpy(b + 4, &bytes, 4);
    memcpy(b + 8, &data, sizeof(data));
}
static unsigned long long played_of(VoiceImpl* v, unsigned* queued)
{
    unsigned char st[20];
    unsigned long long played;
    source_GetState(v, st, 0);
    memcpy(queued, st + 8, 4);
    memcpy(&played, st + 12, 8);
    return played;
}

/* A streaming voice: OnBufferEnd submits the next buffer. */
static VoiceImpl* g_stream = NULL;
static unsigned char g_next[44];
static int g_left = 0;
static int g_ended = 0;
static unsigned g_bytes_required = 0;
static int g_feed_on_pass = 0;
static int g_destroy_on_end = 0;
static void cb_pass_start(void* self, UINT32 bytes)
{
    (void)self;
    g_bytes_required = bytes;
    if (g_feed_on_pass && bytes != 0u && g_left > 0)
    {
        --g_left;
        W2A_EXPECT(source_SubmitSourceBuffer(g_stream, g_next, NULL) == DX_S_OK);
    }
}
static void cb_none(void* self)
{
    (void)self;
}
static void cb_ctx(void* self, void* ctx)
{
    (void)self;
    (void)ctx;
}
static void cb_buffer_end(void* self, void* ctx)
{
    (void)self;
    (void)ctx;
    ++g_ended;
    if (g_destroy_on_end)
    {
        g_destroy_on_end = 0;
        voice_DestroyVoice(g_stream);
        return;
    }
    if (!g_feed_on_pass && g_left > 0)
    {
        --g_left;
        W2A_EXPECT(source_SubmitSourceBuffer(g_stream, g_next, NULL) == DX_S_OK);
    }
}
static void cb_error(void* self, void* ctx, HRESULT hr)
{
    (void)self;
    (void)ctx;
    (void)hr;
}
static void* g_cb_vtbl[7] = {(void*)cb_pass_start, (void*)cb_none, (void*)cb_none, (void*)cb_ctx,
                             (void*)cb_buffer_end, (void*)cb_ctx,  (void*)cb_error};
static struct
{
    void** lpVtbl;
} g_cb = {g_cb_vtbl};

int main(void)
{
    X2Impl* x2 = NULL;
    VoiceImpl* master = NULL;
    W2A_EXPECT(XAudio2Create((void**)&x2, 0, 0) == DX_S_OK);
    W2A_EXPECT(x2_CreateMasteringVoice(x2, (void**)&master, 2, 48000, 0, NULL, NULL, 0) == DX_S_OK);

    /* A 5 s stream in 10 ms buffers, refilled from OnBufferEnd. */
    static short tone[480 * 2];
    for (int i = 0; i < 960; ++i)
        tone[i] = (short)(i * 31 + 1);
    make_buffer(g_next, tone, sizeof(tone), 0);
    W2A_EXPECT(x2_CreateSourceVoice(x2, (void**)&g_stream, NULL, 0, 1.0f, &g_cb, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(source_SubmitSourceBuffer(g_stream, g_next, NULL) == DX_S_OK);
    g_left = 499;
    W2A_EXPECT(source_Start(g_stream, 0, 0) == DX_S_OK);
    printf("buffers used up when Start() returned: %d\n", g_ended);
    W2A_EXPECT(g_ended <= 64);
    fad_advance(1000);
    unsigned queued = 0;
    unsigned long long played = played_of(g_stream, &queued);
    printf("after 1 s: %d buffers, %llu samples\n", g_ended, played);
    W2A_EXPECT(g_ended >= 98 && g_ended <= 108);
    W2A_EXPECT(played >= 47040u && played <= 51840u);
    fad_advance(4200);
    W2A_EXPECT(g_ended == 500);
    W2A_EXPECT(played_of(g_stream, &queued) == 240000u && queued == 0u);
    printf("%u of 240000 frames arrived\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames == 240000u);
    for (unsigned i = 0; g_fad.rec_frames == 240000u && i < 500u; ++i)
        W2A_EXPECT(memcmp(g_fad.rec + i * 960u, tone, sizeof(tone)) == 0);

    /* A voice that is fed only from OnVoiceProcessingPassStart, which has to
     * say how much is missing. */
    g_feed_on_pass = 1;
    g_left = 20;
    g_ended = 0;
    fad_forget();
    fad_advance(400);
    W2A_EXPECT(g_ended == 20 && g_fad.rec_frames == 20u * 480u);
    W2A_EXPECT(g_bytes_required == 480u * 4u);
    g_feed_on_pass = 0;
    W2A_EXPECT(source_Stop(g_stream, 0, 0) == DX_S_OK);

    /* Two voices sound together. */
    static short one[480 * 2], two[480 * 2];
    for (int i = 0; i < 960; ++i)
    {
        one[i] = 1000;
        two[i] = 2000;
    }
    VoiceImpl *a = NULL, *b = NULL;
    unsigned char ba[44], bb[44];
    make_buffer(ba, one, sizeof(one), 0);
    make_buffer(bb, two, sizeof(two), 0);
    W2A_EXPECT(x2_CreateSourceVoice(x2, (void**)&a, NULL, 0, 1.0f, NULL, NULL, NULL) == DX_S_OK);
    W2A_EXPECT(x2_CreateSourceVoice(x2, (void**)&b, NULL, 0, 1.0f, NULL, NULL, NULL) == DX_S_OK);
    fad_advance(100);
    fad_forget();
    (void)source_SubmitSourceBuffer(a, ba, NULL);
    (void)source_SubmitSourceBuffer(b, bb, NULL);
    (void)source_Start(a, 0, 0);
    (void)source_Start(b, 0, 0);
    fad_advance(50);
    printf("two voices of 480 frames: %u frames of %d\n", g_fad.rec_frames, g_fad.rec ? g_fad.rec[0] : 0);
    W2A_EXPECT(g_fad.rec_frames == 480u);
    int wrong = 0;
    for (int i = 0; g_fad.rec && i < 960; ++i)
        wrong += g_fad.rec[i] != 3000;
    W2A_EXPECT(wrong == 0);

    /* Volumes along source -> submix -> mastering voice still count. */
    VoiceImpl* sub = NULL;
    W2A_EXPECT(x2_CreateSubmixVoice(x2, (void**)&sub, 2, 48000, 0, 0, NULL, NULL) == DX_S_OK);
    struct
    {
        UINT flags;
        void* voice;
    } send = {0, sub};
    struct
    {
        UINT count;
        void* sends;
    } sends = {1, &send};
    (void)voice_SetOutputVoices(a, &sends);
    (void)voice_SetVolume(sub, 0.5f, 0);
    (void)voice_SetVolume(master, 0.5f, 0);
    fad_forget();
    (void)source_SubmitSourceBuffer(a, ba, NULL);
    fad_advance(50);
    W2A_EXPECT(g_fad.rec_frames == 480u && g_fad.rec[0] == 250 && g_fad.rec[959] == 250);
    /* Destroying a submix voice that is still a target must not leave a
     * dangling pointer behind (ASan). */
    voice_DestroyVoice(sub);
    (void)voice_SetVolume(master, 1.0f, 0);
    fad_forget();
    (void)source_SubmitSourceBuffer(a, ba, NULL);
    fad_advance(50);
    W2A_EXPECT(g_fad.rec_frames == 480u && g_fad.rec[0] == 1000);

    /* The same for a mastering voice that a submix voice names as its target. */
    VoiceImpl *sub2 = NULL, *master2 = NULL;
    W2A_EXPECT(x2_CreateMasteringVoice(x2, (void**)&master2, 2, 48000, 0, NULL, NULL, 0) == DX_S_OK);
    send.voice = master2;
    W2A_EXPECT(x2_CreateSubmixVoice(x2, (void**)&sub2, 2, 48000, 0, 0, &sends, NULL) == DX_S_OK);
    send.voice = sub2;
    (void)voice_SetOutputVoices(a, &sends);
    voice_DestroyVoice(master2);
    fad_forget();
    (void)source_SubmitSourceBuffer(a, ba, NULL);
    fad_advance(50);
    W2A_EXPECT(g_fad.rec_frames == 480u && g_fad.rec[0] == 1000);

    /* 44.1 kHz in 10 ms buffers: continuous, no extra frames. */
    static const unsigned char fmt441[18] = {1, 0, 2, 0, 0x44, 0xAC, 0, 0, 0x10, 0xB1, 2, 0, 4, 0, 16, 0, 0, 0};
    VoiceImpl* c = NULL;
    static short part[441 * 2];
    unsigned char bc[44];
    make_buffer(bc, part, sizeof(part), 0);
    W2A_EXPECT(x2_CreateSourceVoice(x2, (void**)&c, fmt441, 0, 1.0f, NULL, NULL, NULL) == DX_S_OK);
    for (int i = 0; i < 50; ++i)
        W2A_EXPECT(source_SubmitSourceBuffer(c, bc, NULL) == DX_S_OK);
    fad_forget();
    (void)source_Start(c, 0, 0);
    fad_advance(600);
    printf("half a second of 44.1 kHz: %u frames\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames >= 23998u && g_fad.rec_frames <= 24001u);

    /* Voices destroyed while they play, from outside and from a callback. */
    W2A_EXPECT(source_SubmitSourceBuffer(c, bc, NULL) == DX_S_OK);
    voice_DestroyVoice(c);
    g_left = 0;
    g_destroy_on_end = 1;
    W2A_EXPECT(source_SubmitSourceBuffer(g_stream, g_next, NULL) == DX_S_OK);
    W2A_EXPECT(source_Start(g_stream, 0, 0) == DX_S_OK);
    fad_advance(60);
    W2A_EXPECT(g_destroy_on_end == 0);
    voice_DestroyVoice(a);
    voice_DestroyVoice(b);
    voice_DestroyVoice(master);
    W2A_EXPECT(x2_Release(x2) == 0u);
    voice_DestroyVoice(sub2); /* after the engine it belonged to */
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_xaudio2");
}
