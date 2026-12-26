/* g-win-audio waveout-queue-and-callbacks: waveOut must play a whole buffer
 * however long it is, mark it done when it has been heard, and tell the
 * program. The kernel takes at most 3968 frames at once; the DLL ignored the
 * short count, set WHDR_DONE before waveOutWrite returned and dropped the
 * callback, so everything after 83 ms was lost and "wait for buffer done"
 * hung. Includes the shipping winmm.c on the fake device. */
#include "w2a_c_check.h"

#include "duet_audio_fake_device.h"

#define __stdcall
static unsigned long long winmm_now_ms(void)
{
    return g_fad.now_ms;
}
static long long winmm_thread_create(unsigned (*fn)(void*), void* arg)
{
    return fad_thread_create(fn, arg);
}
static void winmm_sleep_ms(unsigned ms)
{
    fad_sleep(ms);
}
static void winmm_wait(unsigned* addr, unsigned expected, unsigned ms)
{
    fad_park(ms, addr, expected);
}
static void winmm_wake(unsigned* addr)
{
    duet_ae_sys_wake(addr);
}
static void winmm_event_set(void* h)
{
    fad_event((size_t)h);
}
static void winmm_event_reset(void* h)
{
    (void)h;
}
static unsigned winmm_current_tid(void)
{
    return duet_ae_sys_tid();
}
static int g_capture_present; /* the fake device plays only; check_capture_open gives it a microphone */
static long long winmm_audio_device_info(long long op)
{
    if (op == 4) /* capture streams */
        return (g_capture_present && !g_fad.no_device) ? 1 : 0;
    return fad_info((unsigned long long)op);
}
static long long winmm_audio_read(void* dst, unsigned long bytes)
{
    (void)dst;
    (void)bytes;
    return 0;
}

#define DUETOS_WINMM_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/winmm/winmm.c"
#undef __declspec

#define CALLBACK_WINDOW_ 0x10000u
#define CALLBACK_THREAD_ 0x20000u
#define CALLBACK_FUNCTION_ 0x30000u
#define CALLBACK_EVENT_ 0x50000u

typedef struct Hdr
{
    char* data;
    unsigned length, recorded;
    unsigned long long user;
    unsigned flags, loops;
    struct Hdr* next;
    unsigned long long reserved;
} Hdr;

static struct
{
    unsigned msg, at_ms;
    unsigned long long instance;
    void* hdr;
} g_cb[256];
static unsigned g_cbs = 0;
static HANDLE g_refill = NULL; /* the callback writes the finished header again */
static int g_refills = 0;
static void wave_cb(size_t hwo, unsigned msg, size_t inst, size_t p1, size_t p2)
{
    HANDLE h = (HANDLE)hwo;
    (void)p2;
    if (g_cbs < 256)
    {
        g_cb[g_cbs].msg = msg;
        g_cb[g_cbs].at_ms = g_fad.now_ms;
        g_cb[g_cbs].instance = inst;
        g_cb[g_cbs++].hdr = (void*)(size_t)p1;
    }
    if (msg == 0x3BD && g_refill == h && g_refills > 0)
    {
        --g_refills;
        W2A_EXPECT(waveOutWrite(h, (void*)(size_t)p1, sizeof(Hdr)) == 0);
    }
}

static void make_fmt(unsigned char* w, unsigned tag, unsigned ch, unsigned rate, unsigned bits)
{
    const unsigned align = ch * bits / 8u;
    const unsigned bps = rate * align;
    memset(w, 0, 18);
    memcpy(w + 0, &tag, 2);
    memcpy(w + 2, &ch, 2);
    memcpy(w + 4, &rate, 4);
    memcpy(w + 8, &bps, 4);
    memcpy(w + 12, &align, 2);
    memcpy(w + 14, &bits, 2);
}
static void make_hdr(Hdr* h, void* data, unsigned bytes)
{
    memset(h, 0, sizeof(*h));
    h->data = (char*)data;
    h->length = bytes;
}
static unsigned position(HANDLE h, unsigned type)
{
    unsigned mmt[3] = {type, 0xEEEEEEEEu, 0};
    W2A_EXPECT(waveOutGetPosition(h, mmt, sizeof(mmt)) == 0);
    W2A_EXPECT(mmt[0] == type);
    return mmt[1];
}
/* The first `n` recorded frames are pcm[0..n). */
static int same(const short* pcm, unsigned n)
{
    return g_fad.rec && g_fad.rec_frames >= n && memcmp(g_fad.rec, pcm, (size_t)n * 4u) == 0;
}
static unsigned g_count_done(void)
{
    unsigned n = 0;
    for (unsigned i = 0; i < g_cbs; ++i)
        n += g_cb[i].msg == 0x3BD;
    return n;
}

static short g_pcm[48000 * 2];

static void check_one_second(void)
{
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE h = NULL;
    Hdr hdr;
    make_hdr(&hdr, g_pcm, sizeof(g_pcm));
    g_cbs = 0;
    fad_forget();
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, (void*)wave_cb, 0x1234, CALLBACK_FUNCTION_) == 0);
    W2A_EXPECT(h != NULL);
    W2A_EXPECT(g_cbs == 1 && g_cb[0].msg == 0x3BB && g_cb[0].instance == 0x1234); /* WOM_OPEN */
    W2A_EXPECT(waveOutPrepareHeader(h, &hdr, sizeof(hdr)) == 0);
    const unsigned t0 = g_fad.now_ms;
    W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0);
    W2A_EXPECT((hdr.flags & 1u) == 0u); /* not done: nothing has been heard */

    /* A question about another format leaves the stream alone. */
    unsigned char other[40];
    make_fmt(other, 1, 1, 22050, 8);
    W2A_EXPECT(waveOutOpen(NULL, 0xFFFFFFFFu, other, NULL, 0, 1 /* WAVE_FORMAT_QUERY */) == 0);
    /* So does a format the mixer cannot read, asked about or opened. */
    HANDLE refused = (HANDLE)&hdr;
    make_fmt(other, 2 /* ADPCM */, 1, 22050, 4);
    W2A_EXPECT(waveOutOpen(NULL, 0xFFFFFFFFu, other, NULL, 0, 1) == 32); /* WAVERR_BADFORMAT */
    W2A_EXPECT(waveOutOpen(&refused, 0xFFFFFFFFu, other, NULL, 0, 0) == 32 && refused == NULL);

    fad_advance(500);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    const unsigned samples = position(h, 2);
    const unsigned ms = position(h, 1);
    const unsigned bytes = position(h, 4);
    printf("after 500 ms: %u samples, %u ms, %u bytes\n", samples, ms, bytes);
    W2A_EXPECT(samples >= 23000u && samples <= 24000u);
    W2A_EXPECT(ms >= 479u && ms <= 500u);
    W2A_EXPECT(bytes == samples * 4u);

    fad_advance(490);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(60);
    W2A_EXPECT((hdr.flags & 1u) != 0u);
    W2A_EXPECT(g_count_done() == 1);
    W2A_EXPECT(g_cbs == 2 && g_cb[1].hdr == &hdr && g_cb[1].instance == 0x1234);
    if (g_cbs == 2)
        printf("WOM_DONE after %u ms\n", g_cb[1].at_ms - t0);
    W2A_EXPECT(g_cbs == 2 && g_cb[1].at_ms - t0 >= 1000u && g_cb[1].at_ms - t0 <= 1030u);
    printf("%u of 48000 frames arrived\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames == 48000u && same(g_pcm, 48000u));
    W2A_EXPECT(position(h, 2) == 48000u);

    W2A_EXPECT(waveOutUnprepareHeader(h, &hdr, sizeof(hdr)) == 0);
    W2A_EXPECT(waveOutClose(h) == 0);
    W2A_EXPECT(g_cbs == 3 && g_cb[2].msg == 0x3BC); /* WOM_CLOSE */
    W2A_EXPECT(waveOutClose(h) == 5);               /* MMSYSERR_INVALHANDLE */
}

/* Double buffering driven from the callback, the way games do it. */
static void check_refill_from_callback(void)
{
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE h = NULL;
    Hdr a, b;
    make_hdr(&a, g_pcm, 4800 * 4);
    make_hdr(&b, g_pcm + 4800 * 2, 4800 * 4);
    g_cbs = 0;
    fad_forget();
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, (void*)wave_cb, 0, CALLBACK_FUNCTION_) == 0);
    (void)waveOutPrepareHeader(h, &a, sizeof(a));
    (void)waveOutPrepareHeader(h, &b, sizeof(b));
    g_refill = h;
    g_refills = 6;
    W2A_EXPECT(waveOutWrite(h, &a, sizeof(a)) == 0);
    W2A_EXPECT(waveOutWrite(h, &b, sizeof(b)) == 0);
    fad_advance(900);
    W2A_EXPECT(g_count_done() == 8 && g_refills == 0);
    W2A_EXPECT(g_fad.rec_frames == 8u * 4800u);
    for (unsigned i = 0; g_fad.rec && i < 8u && g_fad.rec_frames == 8u * 4800u; ++i)
        W2A_EXPECT(memcmp(g_fad.rec + i * 9600u, g_pcm + (i & 1u) * 9600u, 4800u * 4u) == 0);
    g_refill = NULL;
    W2A_EXPECT(waveOutClose(h) == 0);
}

static void check_event_and_posts(void)
{
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE h = NULL;
    Hdr hdr;
    make_hdr(&hdr, g_pcm, 480 * 4);
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, (void*)0x304, 0, CALLBACK_EVENT_) == 0);
    fad_forget();
    (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
    (void)waveOutWrite(h, &hdr, sizeof(hdr));
    fad_advance(50);
    W2A_EXPECT(g_fad.events == 1 && g_fad.event_h[0] == 0x304);
    W2A_EXPECT(waveOutClose(h) == 0);

    W2A_EXPECT(waveOutOpen(&h, 0, fmt, (void*)0x77, 0, CALLBACK_WINDOW_) == 0);
    fad_forget();
    (void)waveOutWrite(h, &hdr, sizeof(hdr));
    fad_advance(50);
    W2A_EXPECT(g_fad.posts == 1 && g_fad.post[0][0] == 0x77 && g_fad.post[0][1] == 0x3BD &&
               g_fad.post[0][2] == (size_t)h && g_fad.post[0][3] == (size_t)&hdr);
    W2A_EXPECT(waveOutClose(h) == 0);

    W2A_EXPECT(waveOutOpen(&h, 0, fmt, (void*)0x21, 0, CALLBACK_THREAD_) == 0);
    fad_forget();
    W2A_EXPECT(waveOutClose(h) == 0);
    W2A_EXPECT(g_fad.posts == 1 && g_fad.post[0][0] == 0x80000021u && g_fad.post[0][1] == 0x3BC);
}

static void check_two_handles_are_mixed(void)
{
    static short one[4800 * 2], two[4800 * 2];
    for (unsigned i = 0; i < 9600; ++i)
    {
        one[i] = 1000;
        two[i] = 2000;
    }
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE ha = NULL, hb = NULL;
    Hdr a, b;
    make_hdr(&a, one, sizeof(one));
    make_hdr(&b, two, sizeof(two));
    fad_forget();
    W2A_EXPECT(waveOutOpen(&ha, 0, fmt, NULL, 0, 0) == 0);
    W2A_EXPECT(waveOutOpen(&hb, 0, fmt, NULL, 0, 0) == 0);
    W2A_EXPECT(ha != hb);
    (void)waveOutPrepareHeader(ha, &a, sizeof(a));
    (void)waveOutPrepareHeader(hb, &b, sizeof(b));
    (void)waveOutWrite(ha, &a, sizeof(a));
    (void)waveOutWrite(hb, &b, sizeof(b));
    fad_advance(150);
    W2A_EXPECT(g_fad.rec_frames == 4800u);
    for (unsigned i = 0; g_fad.rec && i < 9600 && g_fad.rec_frames == 4800u; i += 97)
        W2A_EXPECT(g_fad.rec[i] == 3000);
    W2A_EXPECT(waveOutClose(ha) == 0);
    W2A_EXPECT(waveOutClose(hb) == 0);
}

static void check_reset_and_states(void)
{
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE h = NULL;
    Hdr a, b;
    make_hdr(&a, g_pcm, 48000 * 4);
    make_hdr(&b, g_pcm, 48000 * 4);
    g_cbs = 0;
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, (void*)wave_cb, 0, CALLBACK_FUNCTION_) == 0);
    W2A_EXPECT(waveOutWrite(h, &a, sizeof(a)) == 34); /* WAVERR_UNPREPARED */
    (void)waveOutPrepareHeader(h, &a, sizeof(a));
    (void)waveOutPrepareHeader(h, &b, sizeof(b));
    W2A_EXPECT(waveOutWrite(h, &a, sizeof(a)) == 0);
    W2A_EXPECT(waveOutWrite(h, &a, sizeof(a)) == 33); /* WAVERR_STILLPLAYING */
    W2A_EXPECT(waveOutWrite(h, &b, sizeof(b)) == 0);
    fad_advance(100);
    W2A_EXPECT(waveOutClose(h) == 33);
    W2A_EXPECT(waveOutUnprepareHeader(h, &a, sizeof(a)) == 33);
    W2A_EXPECT(g_count_done() == 0);
    W2A_EXPECT(waveOutReset(h) == 0);
    W2A_EXPECT(g_count_done() == 2);
    W2A_EXPECT((a.flags & 0x11u) == 1u && (b.flags & 0x11u) == 1u);
    W2A_EXPECT(position(h, 2) == 0u);
    /* The handle plays on after a reset. */
    fad_advance(100);
    fad_forget();
    a.length = 480 * 4;
    W2A_EXPECT(waveOutWrite(h, &a, sizeof(a)) == 0);
    fad_advance(50);
    W2A_EXPECT(g_count_done() == 3 && g_fad.rec_frames == 480u && same(g_pcm, 480u));
    W2A_EXPECT(waveOutClose(h) == 0);

    /* Bad arguments. */
    make_fmt(fmt, 2 /* ADPCM */, 2, 48000, 4);
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 32); /* WAVERR_BADFORMAT */
    make_fmt(fmt, 1, 2, 48000, 16);
    W2A_EXPECT(waveOutOpen(&h, 7, fmt, NULL, 0, 0) == 2); /* MMSYSERR_BADDEVICEID */
}

static void check_44100_and_loops(void)
{
    static short sine[44100 * 2];
    for (unsigned i = 0; i < 44100; ++i)
        sine[i * 2] = sine[i * 2 + 1] = (short)((i % 441u) * 20u);
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 44100, 16);
    HANDLE h = NULL;
    Hdr part[10];
    fad_forget();
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
    for (int i = 0; i < 10; ++i)
    {
        make_hdr(&part[i], sine + i * 4410 * 2, 4410 * 4);
        (void)waveOutPrepareHeader(h, &part[i], sizeof(part[i]));
        (void)waveOutWrite(h, &part[i], sizeof(part[i]));
    }
    fad_advance(1100);
    printf("44.1 kHz second: %u frames\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames >= 47998u && g_fad.rec_frames <= 48001u);
    W2A_EXPECT((part[9].flags & 1u) != 0u);
    W2A_EXPECT(position(h, 2) == 44100u);
    W2A_EXPECT(waveOutClose(h) == 0);

    make_fmt(fmt, 1, 2, 48000, 16);
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
    fad_forget();
    make_hdr(&part[0], g_pcm, 480 * 4);
    part[0].flags = 0xCu; /* WHDR_BEGINLOOP | WHDR_ENDLOOP */
    part[0].loops = 3;
    (void)waveOutPrepareHeader(h, &part[0], sizeof(Hdr));
    (void)waveOutWrite(h, &part[0], sizeof(Hdr));
    fad_advance(100);
    W2A_EXPECT(g_fad.rec_frames == 3u * 480u && (part[0].flags & 1u) != 0u);
    W2A_EXPECT(waveOutClose(h) == 0);
}

/* 5.1 sound with the voice on the front centre: it must reach both speakers
 * (0.7071 of it, the default downmix), and the volume of each side applies. */
static void check_surround_centre(void)
{
    static short six[480 * 6];
    for (unsigned i = 0; i < 480; ++i)
        six[i * 6 + 2] = 10000;
    unsigned char fmt[40];
    make_fmt(fmt, 1, 6, 48000, 16);
    for (int left_off = 0; left_off < 2; ++left_off)
    {
        HANDLE h = NULL;
        Hdr hdr;
        fad_forget();
        W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
        W2A_EXPECT(waveOutSetVolume(h, left_off ? 0xFFFF0000u : 0xFFFFFFFFu) == 0);
        make_hdr(&hdr, six, sizeof(six));
        (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
        W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0);
        fad_advance(100);
        const int l = g_fad.rec_frames == 480u ? g_fad.rec[200] : -1;
        const int r = g_fad.rec_frames == 480u ? g_fad.rec[201] : -1;
        printf("5.1 centre 10000, left %s: L=%d R=%d\n", left_off ? "off" : "on", l, r);
        W2A_EXPECT(left_off ? l == 0 : (l >= 7060 && l <= 7080));
        W2A_EXPECT(r >= 7060 && r <= 7080);
        W2A_EXPECT(waveOutSetVolume(h, 0xFFFFFFFFu) == 0);
        W2A_EXPECT(waveOutClose(h) == 0);
        fad_advance(100);
    }
}

/* No device: refused at open. Lost or dead device: the program goes on. */
static void check_no_device(void)
{
    unsigned char fmt[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    HANDLE h = (HANDLE)1;
    g_fad.no_device = 1;
    W2A_EXPECT(waveOutGetNumDevs() == 0);
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 6 && h == NULL);
    g_fad.no_device = 0;
    for (int dead = 0; dead < 2; ++dead)
    {
        Hdr hdr;
        make_hdr(&hdr, g_pcm, sizeof(g_pcm));
        W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
        (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
        (void)waveOutWrite(h, &hdr, sizeof(hdr));
        fad_advance(200);
        *(dead ? &g_fad.stuck : &g_fad.no_device) = 1;
        fad_advance(500);
        W2A_EXPECT((hdr.flags & 1u) == 0u);
        fad_advance(800);
        W2A_EXPECT((hdr.flags & 1u) != 0u);
        g_fad.stuck = g_fad.no_device = 0;
        W2A_EXPECT(waveOutClose(h) == 0);
        fad_advance(100);
    }
    /* An output that is there but takes nothing (HDMI without an open stream):
     * the sound is dropped at the speed of the clock, and real again as soon as
     * the output takes it. */
    Hdr hdr;
    make_hdr(&hdr, g_pcm, sizeof(g_pcm));
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) == 0);
    (void)waveOutPrepareHeader(h, &hdr, sizeof(hdr));
    g_fad.refuse_writes = 1;
    (void)waveOutWrite(h, &hdr, sizeof(hdr));
    fad_advance(900);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(600);
    printf("an output that takes nothing: done after 1.5 s = %u\n", hdr.flags & 1u);
    W2A_EXPECT((hdr.flags & 1u) != 0u);
    (void)waveOutReset(h);
    (void)waveOutWrite(h, &hdr, sizeof(hdr));
    fad_advance(300);
    fad_forget();
    g_fad.refuse_writes = 0;
    fad_advance(1300);
    W2A_EXPECT((hdr.flags & 1u) != 0u);
    printf("... and %u frames once it takes them again\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames >= 30000u && g_fad.rec_frames <= 48000u);
    W2A_EXPECT(waveOutClose(h) == 0);
    fad_advance(100);
    g_fad.refuse_threads = 1;
    W2A_EXPECT(waveOutOpen(&h, 0, fmt, NULL, 0, 0) != 0 && h == NULL);
    g_fad.refuse_threads = 0;
}

/* waveInOpen: a format question opens nothing and changes nothing, and a
 * format the mixer cannot read is refused, asked about or opened (loader-2). */
static void check_capture_open(void)
{
    unsigned char fmt[40];
    unsigned char mono[40];
    unsigned char adpcm[40];
    make_fmt(fmt, 1, 2, 48000, 16);
    make_fmt(mono, 1, 1, 22050, 8);
    make_fmt(adpcm, 2 /* ADPCM */, 1, 22050, 4);
    HANDLE const untouched = (HANDLE)&fmt;
    HANDLE h = untouched;
    g_capture_present = 1;

    /* Asked while closed: yes for PCM, no for ADPCM, and still closed. */
    W2A_EXPECT(waveInOpen(&h, 0, fmt, 0, 0, 1 /* WAVE_FORMAT_QUERY */) == 0);
    W2A_EXPECT(h == untouched && g_wavein_open == 0);
    W2A_EXPECT(waveInOpen(NULL, 0, adpcm, 0, 0, 1) == 32); /* WAVERR_BADFORMAT */
    W2A_EXPECT(waveInOpen(&h, 0, adpcm, 0, 0, 0) == 32);
    W2A_EXPECT(g_wavein_open == 0);
    W2A_EXPECT(waveInStart(MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL) == 6); /* nothing was opened */

    /* A real open, started. */
    W2A_EXPECT(waveInOpen(&h, 0, fmt, 0, 0, 0) == 0 && h == MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL);
    W2A_EXPECT(g_wavein_open == 1 && g_wavein_ch == 2u && g_wavein_fmt == DUET_AUDIO_FMT_S16);
    W2A_EXPECT(waveInStart(h) == 0 && g_wavein_started == 1);

    /* Questions while it records leave its format and its state alone. */
    W2A_EXPECT(waveInOpen(NULL, 0, mono, 0, 0, 1) == 0);
    W2A_EXPECT(waveInOpen(NULL, 0, adpcm, 0, 0, 1) == 32);
    W2A_EXPECT(waveInOpen(NULL, 0, adpcm, 0, 0, 0) == 32);
    W2A_EXPECT(g_wavein_open == 1 && g_wavein_started == 1);
    W2A_EXPECT(g_wavein_ch == 2u && g_wavein_fmt == DUET_AUDIO_FMT_S16);

    /* Without a capture device the answer is "no driver", asked or opened. */
    W2A_EXPECT(waveInClose(h) == 0 && g_wavein_open == 0);
    g_fad.no_device = 1;
    h = untouched;
    W2A_EXPECT(waveInOpen(&h, 0, fmt, 0, 0, 1) == 6 && h == NULL);
    h = untouched;
    W2A_EXPECT(waveInOpen(&h, 0, fmt, 0, 0, 0) == 6 && h == NULL);
    g_fad.no_device = 0;
    W2A_EXPECT(g_wavein_open == 0);
    g_capture_present = 0;
}

int main(void)
{
    for (unsigned i = 0; i < 48000; ++i)
    {
        g_pcm[i * 2] = (short)(i * 7u);
        g_pcm[i * 2 + 1] = (short)(i ^ 0x5A5Au);
    }
    check_one_second();
    check_refill_from_callback();
    check_event_and_posts();
    check_two_handles_are_mixed();
    check_reset_and_states();
    check_44100_and_loops();
    check_surround_centre();
    check_no_device();
    check_capture_open();
    W2A_EXPECT(fad_threads_alive() == 0); /* the last close ends the thread */
    return w2a_finish("gwa_winmm");
}
