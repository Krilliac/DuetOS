/* w3e-g4 E-B33: IDWriteTextFormat::GetFontSize is SDK slot 25 (slot 18 is
 * GetLineSpacing, which writes three out-parameters). dwrite.dll bound
 * GetFontSize at 18 and gave the format a 24-slot vtable, so a real caller's
 * GetFontSize (25), GetLocaleNameLength (26) and GetLocaleName (27) read past
 * the table (ASan global-buffer-overflow) and GetLineSpacing left its outputs
 * unwritten. The layout object (derived from the format) had the same slot.
 * Slot numbers were checked against the mingw-w64 dwrite.h vtable offsets.
 * Includes the shipping dwrite.c verbatim with malloc-backed allocators. */
#include "w2a_c_check.h"

#include <stdlib.h>
#include <string.h>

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
#include "../../userland/libs/dwrite/dwrite.c"
#undef __declspec

typedef HRESULT (*PFN_GetLineSpacing)(void*, UINT*, float*, float*);

/* Slot 25 must be the object's own GetFontSize. It is compared by identity
 * and then called through its real type (DwFormatImpl* / DwLayoutImpl*), so
 * UBSan's -fsanitize=function has no void*-thunk mismatch to report. */
static void check_object(void* obj, float want_size, int is_layout)
{
    void** vt = *(void***)obj;
    if (is_layout)
    {
        W2A_EXPECT(vt[25] == (void*)layout_GetFontSize);
        W2A_EXPECT(layout_GetFontSize((DwLayoutImpl*)obj) == want_size);
    }
    else
    {
        W2A_EXPECT(vt[25] == (void*)fmt_GetFontSize);
        W2A_EXPECT(fmt_GetFontSize((DwFormatImpl*)obj) == want_size);
    }
    UINT method = 0xAAAAAAAAu;
    float spacing = -7.0f, baseline = -7.0f;
    W2A_EXPECT(((PFN_GetLineSpacing)vt[18])(obj, &method, &spacing, &baseline) == DX_S_OK);
    W2A_EXPECT(method == 0u && spacing == 0.0f && baseline == 0.0f);
}

int main(void)
{
    static const WORD family[] = {'S', 'e', 'g', 'o', 'e', ' ', 'U', 'I', 0};
    DwFormatImpl* fmt = fmt_alloc(14.0f, 0, family);
    W2A_EXPECT(fmt != NULL);
    W2A_EXPECT(DWFMT_VTBL_SLOTS >= 28);
    if (fmt)
        check_object(fmt, 14.0f, 0);

    static const WORD text[] = {'H', 'i', 0};
    void* layout = NULL;
    W2A_EXPECT(dwf_CreateTextLayout(NULL, text, 2, fmt, 200.0f, 50.0f, &layout) == DX_S_OK);
    if (layout)
    {
        check_object(layout, 14.0f, 1);
        layout_Release((DwLayoutImpl*)layout);
    }
    /* Text is measured with the letters d2d1.dll draws: Windows-1252, '?' for the rest. */
    static const WORD accents[] = {0xE9, 0x20AC, 0x2014, 0x3B1, 'x', 0};
    layout = NULL;
    W2A_EXPECT(dwf_CreateTextLayout(NULL, accents, 5, fmt, 200.0f, 50.0f, &layout) == DX_S_OK);
    if (layout)
    {
        W2A_EXPECT(memcmp(((DwLayoutImpl*)layout)->utf8_text, "\xE9\x80\x97?x", 6) == 0);
        layout_Release((DwLayoutImpl*)layout);
    }
    if (fmt)
        fmt_Release(fmt);
    return w2a_finish("w3eg4_dwrite_slots");
}
