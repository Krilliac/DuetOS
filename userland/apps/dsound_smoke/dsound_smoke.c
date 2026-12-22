/*
 * dsound_smoke — exercise dsound.dll IDirectSound + buffer.
 *   DirectSoundCreate8
 *   IDirectSound::SetCooperativeLevel
 *   IDirectSound::CreateSoundBuffer
 *   IDirectSoundBuffer::Lock / Unlock / Play / Stop
 *   IDirectSoundBuffer::GetCurrentPosition
 */
#include "smoke_common.h"

extern long DirectSoundCreate8(const void* guid, void** out, void* unk);

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dsound_smoke] starting\r\n");

    void* ds = NULL;
    long hr = DirectSoundCreate8(NULL, &ds, NULL);
    SmokeOut("[dsound_smoke] DirectSoundCreate8       = ");
    SmokeExpect((hr == 0 && ds), "PASS\r\n", "FAIL\r\n");
    if (!ds)
    {
        SmokeAbort("ring3-dsound-smoke", "create");
    }

    void** ds_vt = *(void***)ds;

    /* slot 6 = SetCooperativeLevel */
    typedef long (*PFN_SCL)(void*, HWND, DWORD);
    hr = ((PFN_SCL)ds_vt[6])(ds, NULL, 1 /*DSSCL_NORMAL*/);
    SmokeOut("[dsound_smoke] SetCooperativeLevel      = ");
    SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

    /* DSBUFFERDESC layout (40B):
     *   +0 dwSize, +4 dwFlags, +8 dwBufferBytes, +12 dwReserved,
     *   +16 lpwfxFormat (8B aligned), +24 guid3DAlgorithm
     * Set BufferBytes=4096 + lpwfxFormat=NULL (DLL fills 48k stereo). */
    BYTE desc[40] = {0};
    *(DWORD*)(desc + 0) = sizeof(desc);
    *(DWORD*)(desc + 8) = 4096;

    /* slot 3 = CreateSoundBuffer */
    void* buf = NULL;
    typedef long (*PFN_CSB)(void*, const void*, void**, void*);
    hr = ((PFN_CSB)ds_vt[3])(ds, desc, &buf, NULL);
    SmokeOut("[dsound_smoke] CreateSoundBuffer        = ");
    SmokeExpect((hr == 0 && buf), "PASS\r\n", "FAIL\r\n");

    if (buf)
    {
        void** b_vt = *(void***)buf;

        /* slot 11 = Lock */
        void* p1 = NULL;
        DWORD n1 = 0;
        typedef long (*PFN_Lock)(void*, DWORD, DWORD, void**, DWORD*, void**, DWORD*, DWORD);
        hr = ((PFN_Lock)b_vt[11])(buf, 0, 4096, &p1, &n1, NULL, NULL, 0);
        SmokeOut("[dsound_smoke] Buffer::Lock             = ");
        SmokeExpect((hr == 0 && p1 && n1 == 4096), "PASS\r\n", "FAIL\r\n");

        /* Write a sentinel byte so we know the pointer is real. */
        if (p1)
            *(BYTE*)p1 = 0xAA;

        /* slot 19 = Unlock */
        typedef long (*PFN_Unlock)(void*, void*, DWORD, void*, DWORD);
        hr = ((PFN_Unlock)b_vt[19])(buf, p1, n1, NULL, 0);
        SmokeOut("[dsound_smoke] Buffer::Unlock           = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        /* slot 12 = Play */
        typedef long (*PFN_Play)(void*, DWORD, DWORD, DWORD);
        hr = ((PFN_Play)b_vt[12])(buf, 0, 0, 0 /*DSBPLAY_LOOPING off*/);
        SmokeOut("[dsound_smoke] Buffer::Play             = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        /* slot 4 = GetCurrentPosition */
        DWORD play = 0, write = 0;
        typedef long (*PFN_GCP)(void*, DWORD*, DWORD*);
        hr = ((PFN_GCP)b_vt[4])(buf, &play, &write);
        SmokeOut("[dsound_smoke] Buffer::GetCurrentPos    = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        /* slot 9 = GetStatus: the 21 ms one-shot ends by itself. */
        DWORD status = 1;
        typedef long (*PFN_GS)(void*, DWORD*);
        for (int i = 0; i < 200 && status != 0; ++i) /* 2 s at most */
        {
            Sleep(10);
            hr = ((PFN_GS)b_vt[9])(buf, &status);
        }
        SmokeOut("[dsound_smoke] Buffer one-shot ends     = ");
        SmokeExpect((hr == 0 && status == 0), "PASS\r\n", "FAIL\r\n");

        /* slot 18 = Stop */
        typedef long (*PFN_Stop)(void*);
        hr = ((PFN_Stop)b_vt[18])(buf);
        SmokeOut("[dsound_smoke] Buffer::Stop             = ");
        SmokeExpect((hr == 0), "PASS\r\n", "FAIL\r\n");

        typedef unsigned long (*PFN_Rel)(void*);
        ((PFN_Rel)b_vt[2])(buf);
    }

    typedef unsigned long (*PFN_Rel)(void*);
    ((PFN_Rel)ds_vt[2])(ds);
    SmokeOut("[dsound_smoke] done\r\n");
    SmokeFinish("ring3-dsound-smoke");
}
