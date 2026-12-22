/* w2n E-B15: IDirectSoundBuffer::GetCaps must honour the caller's dwSize
 * (DSERR_INVALIDPARAM when it is not sizeof(DSBCAPS) = 20) and write only 20
 * bytes; IDirectSound::GetCaps likewise for DSCAPS (96 bytes). Includes the
 * shipping dsound.c verbatim; no syscall is executed. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define __declspec(x)
#include "../../userland/libs/dsound/dsound.c"
#undef __declspec

#define GUARD 64

/* A format the mixer cannot read is refused and the buffer keeps its own. */
static void check_bad_format(void)
{
    /* WAVEFORMATEX: ADPCM, mono, 22050 Hz, 4 bits. */
    static const unsigned char adpcm[18] = {2, 0, 1, 0, 0x22, 0x56, 0, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0};
    DsBufferImpl b;
    memset(&b, 0, sizeof(b));
    b.freq = 44100u;
    b.channels = 2u;
    W2A_EXPECT(dsb_SetFormat(&b, adpcm) == (HRESULT)0x88780064UL); /* DSERR_BADFORMAT */
    W2A_EXPECT(b.freq == 44100u && b.channels == 2u);
}

int main(void)
{
    check_bad_format();
    DsBufferImpl buf;
    memset(&buf, 0, sizeof(buf));
    buf.bytes = 4096;

    struct
    {
        unsigned char caps[20];
        unsigned char guard[GUARD];
    } s;
    memset(&s, 0xA5, sizeof(s));
    unsigned int sz = 20;
    memcpy(s.caps, &sz, 4);
    W2A_EXPECT(dsb_GetCaps(&buf, s.caps) == DX_S_OK);
    for (int i = 0; i < GUARD; ++i)
        W2A_EXPECT(s.guard[i] == 0xA5);

    unsigned char* c = (unsigned char*)malloc(20);
    memset(c, 0xCC, 20);
    memcpy(c, &sz, 4);
    W2A_EXPECT(dsb_GetCaps(&buf, c) == DX_S_OK);
    unsigned int u;
    memcpy(&u, c + 0, 4);
    W2A_EXPECT(u == 20); /* dwSize preserved */
    memcpy(&u, c + 8, 4);
    W2A_EXPECT(u == 4096); /* dwBufferBytes */
    memcpy(&u, c + 16, 4);
    W2A_EXPECT(u == 0); /* dwPlayCpuOverhead zeroed */
    free(c);

    /* Wrong dwSize: refused, and nothing is written. */
    unsigned char bad[32];
    memset(bad, 0xEE, sizeof(bad));
    unsigned int wrong = 12;
    memcpy(bad, &wrong, 4);
    W2A_EXPECT(dsb_GetCaps(&buf, bad) == DX_E_INVALIDARG);
    memcpy(&u, bad + 4, 4);
    W2A_EXPECT(u == 0xEEEEEEEEu);
    W2A_EXPECT(dsb_GetCaps(&buf, NULL) == DX_E_INVALIDARG);
    /* A larger caller dwSize is accepted; still exactly 20 bytes written. */
    unsigned char larger[32];
    memset(larger, 0xEE, sizeof(larger));
    {
        unsigned int bigsz = 32;
        memcpy(larger, &bigsz, 4);
    }
    W2A_EXPECT(dsb_GetCaps(&buf, larger) == DX_S_OK);
    for (int i = 20; i < 32; ++i)
        W2A_EXPECT(larger[i] == 0xEE);
    memcpy(&u, larger + 4, 4);
    W2A_EXPECT(u == 0x8); /* DSBCAPS_LOCSOFTWARE */

    /* IDirectSound::GetCaps / DSCAPS = 96 bytes. */
    DsImpl ds;
    memset(&ds, 0, sizeof(ds));
    struct
    {
        unsigned char caps[96];
        unsigned char guard[GUARD];
    } d;
    memset(&d, 0xA5, sizeof(d));
    unsigned int dsz = 96;
    memcpy(d.caps, &dsz, 4);
    W2A_EXPECT(ds_GetCaps(&ds, d.caps) == DX_S_OK);
    for (int i = 0; i < GUARD; ++i)
        W2A_EXPECT(d.guard[i] == 0xA5);
    memcpy(&u, d.caps, 4);
    W2A_EXPECT(u == 96);
    memcpy(&u, d.caps + 92, 4);
    W2A_EXPECT(u == 0);
    memcpy(d.caps, &sz, 4); /* 20 is not a DSCAPS size */
    W2A_EXPECT(ds_GetCaps(&ds, d.caps) == DX_E_INVALIDARG);
    return w2a_finish("w2n_dsound");
}
