/*
 * xaudio2_smoke — exercise xaudio2_9.dll IXAudio2 + voice path.
 *   XAudio2Create
 *   IXAudio2::CreateMasteringVoice
 *   IXAudio2::CreateSourceVoice
 *   IXAudio2Voice::SetVolume / GetVolume
 *   Source::SubmitSourceBuffer / GetState / Start / Stop (SDK slots
 *     21 / 25 / 19 / 20): a buffer submitted while stopped stays queued,
 *     Start consumes it
 *   IXAudio2::StartEngine / StopEngine
 *   IXAudio2Voice::DestroyVoice
 */
#include <windows.h>

extern long XAudio2Create(void** out, UINT flags, UINT processor);

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0, len = 0;
    while (s[len])
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static int g_fails = 0;

static void Check(const char* label, int ok)
{
    Out(label);
    Out(ok ? "PASS\r\n" : "FAIL\r\n");
    if (!ok)
        ++g_fails;
}

static unsigned int ReadU32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}

void __cdecl mainCRTStartup(void)
{
    Out("[xaudio2_smoke] starting\r\n");

    void* x2 = NULL;
    long hr = XAudio2Create(&x2, 0, 0);
    Check("[xaudio2_smoke] XAudio2Create        = ", hr == 0 && x2);
    if (!x2)
    {
        Out("[ring3-xaudio2-smoke] FAIL create\r\n");
        ExitProcess(1);
    }

    void** x2_vt = *(void***)x2;

    /* slot 7 = CreateMasteringVoice */
    void* master = NULL;
    typedef long (*PFN_CMV)(void*, void**, UINT, UINT, UINT, UINT, const void*, UINT);
    hr = ((PFN_CMV)x2_vt[7])(x2, &master, 2, 48000, 0, 0, NULL, 0);
    Check("[xaudio2_smoke] CreateMasteringVoice = ", hr == 0 && master);

    /* slot 5 = CreateSourceVoice (NULL format = 48 kHz stereo S16) */
    void* src = NULL;
    typedef long (*PFN_CSV)(void*, void**, const void*, UINT, float, void*, const void*, const void*);
    hr = ((PFN_CSV)x2_vt[5])(x2, &src, NULL, 0, 1.0f, NULL, NULL, NULL);
    Check("[xaudio2_smoke] CreateSourceVoice    = ", hr == 0 && src);

    if (src)
    {
        void** src_vt = *(void***)src;

        /* slot 12 = SetVolume / 13 = GetVolume */
        typedef long (*PFN_SV)(void*, float, UINT);
        hr = ((PFN_SV)src_vt[12])(src, 0.5f, 0);
        Check("[xaudio2_smoke] Source::SetVolume    = ", hr == 0);

        float v = 0;
        typedef void (*PFN_GV)(void*, float*);
        ((PFN_GV)src_vt[13])(src, &v);
        /* roughly 0.5 — we just verify it round-tripped */
        Check("[xaudio2_smoke] Source::GetVolume    = ", v > 0.49f && v < 0.51f);

        /* slot 21 = SubmitSourceBuffer: 64 silent S16 stereo frames.
         * XAUDIO2_BUFFER is byte-packed: Flags@0, AudioBytes@4,
         * pAudioData@8, pContext@36 (44 bytes). */
        static unsigned char pcm[64 * 4];
        unsigned char xbuf[44];
        for (int i = 0; i < 44; ++i)
            xbuf[i] = 0;
        const unsigned int audio_bytes = sizeof(pcm);
        const unsigned long long data_va = (unsigned long long)pcm;
        for (int i = 0; i < 4; ++i)
            xbuf[4 + i] = (unsigned char)(audio_bytes >> (8 * i));
        for (int i = 0; i < 8; ++i)
            xbuf[8 + i] = (unsigned char)(data_va >> (8 * i));
        typedef long (*PFN_SSB)(void*, const void*, const void*);
        hr = ((PFN_SSB)src_vt[21])(src, xbuf, NULL);
        Check("[xaudio2_smoke] Source::Submit       = ", hr == 0);

        /* slot 25 = GetState: packed 20-byte XAUDIO2_VOICE_STATE,
         * BuffersQueued@8, SamplesPlayed@12. Stopped: still queued. */
        typedef void (*PFN_GS)(void*, void*, UINT);
        unsigned char st[20];
        ((PFN_GS)src_vt[25])(src, st, 0);
        Check("[xaudio2_smoke] Queued while stopped = ", ReadU32(st + 8) == 1u && ReadU32(st + 12) == 0u);

        /* slot 19 = Start (consumes the queue), 20 = Stop */
        typedef long (*PFN_SS)(void*, UINT, UINT);
        hr = ((PFN_SS)src_vt[19])(src, 0, 0);
        Check("[xaudio2_smoke] Source::Start        = ", hr == 0);
        ((PFN_GS)src_vt[25])(src, st, 0);
        Check("[xaudio2_smoke] Start consumed queue = ", ReadU32(st + 8) == 0u && ReadU32(st + 12) == 64u);
        hr = ((PFN_SS)src_vt[20])(src, 0, 0);
        Check("[xaudio2_smoke] Source::Stop         = ", hr == 0);

        /* slot 18 = DestroyVoice */
        typedef void (*PFN_DV)(void*);
        ((PFN_DV)src_vt[18])(src);
        Out("[xaudio2_smoke] Source::DestroyVoice = PASS (returned)\r\n");
    }

    /* slot 8 = StartEngine, 9 = StopEngine */
    typedef long (*PFN_SE)(void*);
    hr = ((PFN_SE)x2_vt[8])(x2);
    Check("[xaudio2_smoke] StartEngine          = ", hr == 0);
    typedef void (*PFN_StE)(void*);
    ((PFN_StE)x2_vt[9])(x2);
    Out("[xaudio2_smoke] StopEngine           = PASS (returned)\r\n");

    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)x2_vt[2])(x2);
    Out("[xaudio2_smoke] done\r\n");
    if (g_fails != 0)
    {
        Out("[ring3-xaudio2-smoke] FAIL\r\n");
        ExitProcess(1);
    }
    Out("[ring3-xaudio2-smoke] PASS\r\n");
    ExitProcess(0);
}
