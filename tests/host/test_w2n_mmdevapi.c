/* IAudioClient::IsFormatSupported and ::Initialize accept the same formats:
 * programs ask the first and are entitled to expect the second to succeed.
 * Includes the shipping mmdevapi.c verbatim; the heap is the host's and no
 * syscall is executed. */
#include "w2a_c_check.h"

#include <stdlib.h>

#define dx_heap_alloc dxreal_heap_alloc
#define dx_heap_free dxreal_heap_free
#include "../../userland/libs/dx_shared.h"
#undef dx_heap_alloc
#undef dx_heap_free
static void* dx_heap_alloc(SIZE_T n)
{
    return malloc(n ? n : 1);
}
static void dx_heap_free(void* p)
{
    free(p);
}

#define __declspec(x)
#include "../../userland/libs/mmdevapi/mmdevapi.c"
#undef __declspec

#define UNSUPPORTED ((HRESULT)0x88890008UL) /* AUDCLNT_E_UNSUPPORTED_FORMAT */

int main(void)
{
    /* WAVEFORMATEX: tag, channels, rate, byte rate, block align, bits, cbSize. */
    static const unsigned char pcm16[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};
    static const unsigned char f32[18] = {3, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xDC, 5, 0, 8, 0, 32, 0, 0, 0};
    static const unsigned char adpcm[18] = {2, 0, 1, 0, 0x22, 0x56, 0, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0};
    static const unsigned char f64[18] = {3, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xB8, 11, 0, 16, 0, 64, 0, 0, 0};
    static const struct
    {
        const unsigned char* fmt;
        HRESULT want;
    } cases[] = {{pcm16, DX_S_OK}, {f32, DX_S_OK}, {adpcm, UNSUPPORTED}, {f64, UNSUPPORTED}};

    for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        AudioClientImpl client;
        memset(&client, 0, sizeof(client));
        for (DWORD mode = 0; mode < 2; ++mode) /* shared, exclusive */
        {
            void* closest = &client;
            W2A_EXPECT(ac_IsFormatSupported(&client, mode, cases[i].fmt, &closest) == cases[i].want);
            W2A_EXPECT(closest == NULL);
        }
        W2A_EXPECT(ac_Initialize(&client, 0, 0, 0, 0, cases[i].fmt, NULL) == cases[i].want);
        free(client.fifo);
    }
    AudioClientImpl client;
    memset(&client, 0, sizeof(client));
    W2A_EXPECT(ac_IsFormatSupported(&client, 0, NULL, NULL) == DX_E_POINTER);
    W2A_EXPECT(ac_Initialize(&client, 0, 0, 0, 0, NULL, NULL) == DX_E_POINTER);
    return w2a_finish("w2n_mmdevapi");
}
