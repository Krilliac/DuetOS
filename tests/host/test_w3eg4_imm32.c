/* w3e-g4 E-U31: IMM32 setters reported success while the getters returned
 * fixed empty values (open status always FALSE, conversion status always
 * 0, composition / candidate forms always zeroed). The input context now
 * keeps what was set; the form getters fail until a form was set, and
 * ImmSetCompositionString (a request to an IME, of which there is none)
 * fails instead of pretending. Includes the shipping imm32.c verbatim (it
 * makes no syscalls). */
#include "w2a_c_check.h"

#define __declspec(x)
#include "../../userland/libs/imm32/imm32.c"
#undef __declspec

int main(void)
{
    HIMC himc = ImmGetContext((HWND)(size_t)0x55);
    W2A_EXPECT(himc != NULL);

    W2A_EXPECT(ImmGetOpenStatus(himc) == 0);
    W2A_EXPECT(ImmSetOpenStatus(himc, 1) == 1);
    W2A_EXPECT(ImmGetOpenStatus(himc) == 1);

    DWORD conv = 0, sent = 0;
    W2A_EXPECT(ImmSetConversionStatus(himc, 0x0009u, 0x0008u) == 1);
    W2A_EXPECT(ImmGetConversionStatus(himc, &conv, &sent) == 1);
    W2A_EXPECT(conv == 0x0009u && sent == 0x0008u);

    /* COMPOSITIONFORM (28 bytes): unset -> FALSE; set -> round-trips. */
    unsigned char form[28 + 8];
    memset(form, 0xEE, sizeof(form));
    W2A_EXPECT(ImmGetCompositionWindow(himc, form) == 0);
    unsigned char set_form[28];
    for (int i = 0; i < 28; ++i)
        set_form[i] = (unsigned char)(i + 1);
    W2A_EXPECT(ImmSetCompositionWindow(himc, set_form) == 1);
    W2A_EXPECT(ImmGetCompositionWindow(himc, form) == 1);
    W2A_EXPECT(memcmp(form, set_form, 28) == 0);
    for (int i = 28; i < 36; ++i)
        W2A_EXPECT(form[i] == 0xEE);

    /* CANDIDATEFORM (32 bytes), indexed by its dwIndex. */
    unsigned char cand[32];
    memset(cand, 0, sizeof(cand));
    cand[0] = 2;    /* dwIndex */
    cand[4] = 0x40; /* dwStyle = CFS_CANDIDATEPOS */
    cand[8] = 77;
    unsigned char got[32];
    W2A_EXPECT(ImmGetCandidateWindow(himc, 2, got) == 0);
    W2A_EXPECT(ImmSetCandidateWindow(himc, cand) == 1);
    W2A_EXPECT(ImmGetCandidateWindow(himc, 2, got) == 1);
    W2A_EXPECT(memcmp(got, cand, 32) == 0);
    W2A_EXPECT(ImmGetCandidateWindow(himc, 1, got) == 0);
    W2A_EXPECT(ImmGetCandidateWindow(himc, 4, got) == 0);
    cand[0] = 9;
    W2A_EXPECT(ImmSetCandidateWindow(himc, cand) == 0);

    /* No IME to carry out a composition request. */
    W2A_EXPECT(ImmSetCompositionStringW(himc, 0x0009u, NULL, 0, NULL, 0) == 0);
    return w2a_finish("w3eg4_imm32");
}
