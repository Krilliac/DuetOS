/*
 * userland/libs/oleaut32/oleaut32.c — 5 BSTR + VARIANT stubs.
 *
 * BSTR is a length-prefixed UTF-16 string:
 *   [DWORD length_in_bytes][wchar_t chars...][u16 NUL]
 * SysAllocString returns a pointer to the CHARS (not the prefix).
 */

typedef unsigned int DWORD;
typedef unsigned long long SIZE_T;
typedef unsigned short wchar_t16;

/* On x86-64 Windows, VARIANT / PROPVARIANT is 24 bytes:
 *   [0..1]   VARTYPE vt (VT_EMPTY=0, VT_BSTR=8)
 *   [2..7]   wReserved1..3
 *   [8..23]  union payload (e.g. BSTR at offset 8). */
#define DUETOS_VARIANT_BYTES 24
#define DUETOS_VT_BSTR 8

__declspec(dllexport) void SysFreeString(wchar_t16* bstr);
__declspec(dllexport) unsigned int SysStringByteLen(const wchar_t16* bstr);
__declspec(dllexport) wchar_t16* SysAllocStringByteLen(const char* psz, unsigned int len);

__declspec(dllexport) void VariantInit(void* v)
{
    if (!v)
        return;
    unsigned char* b = (unsigned char*)v;
    for (int i = 0; i < DUETOS_VARIANT_BYTES; ++i)
        b[i] = 0;
}

__declspec(dllexport) unsigned long VariantClear(void* v)
{
    if (!v)
        return 0; /* S_OK */
    unsigned char* b = (unsigned char*)v;
    unsigned short vt = (unsigned short)((unsigned int)b[0] | ((unsigned int)b[1] << 8));
    if (vt == DUETOS_VT_BSTR)
    {
        wchar_t16* bstr = (wchar_t16*)0;
        unsigned char* bp = (unsigned char*)&bstr;
        for (int i = 0; i < 8; ++i)
            bp[i] = b[8 + i];
        if (bstr != (wchar_t16*)0)
            SysFreeString(bstr);
    }
    VariantInit(v);
    return 0; /* S_OK */
}

/* SysAllocString(str) -> BSTR. Allocate 4 + len*2 + 2 bytes on
 * the process heap; write the byte length at the start; copy
 * the chars; NUL-terminate; return pointer past the prefix. */
__declspec(dllexport) wchar_t16* SysAllocString(const wchar_t16* str)
{
    if (!str)
        return (wchar_t16*)0;
    /* Compute length. */
    SIZE_T n = 0;
    while (str[n])
        ++n;
    SIZE_T bytes = 4 + n * 2 + 2;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    if (rv == 0)
        return (wchar_t16*)0;
    unsigned char* raw = (unsigned char*)rv;
    /* Write u32 length in bytes. */
    DWORD byte_len = (DWORD)(n * 2);
    for (int i = 0; i < 4; ++i)
        raw[i] = (unsigned char)(byte_len >> (i * 8));
    wchar_t16* chars = (wchar_t16*)(raw + 4);
    for (SIZE_T i = 0; i < n; ++i)
        chars[i] = str[i];
    chars[n] = 0;
    return chars;
}

__declspec(dllexport) void SysFreeString(wchar_t16* bstr)
{
    if (!bstr)
        return;
    /* Real pointer is 4 bytes before. */
    unsigned char* raw = ((unsigned char*)bstr) - 4;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)12) /* SYS_HEAP_FREE */, "D"((long long)raw)
                     : "memory");
}

__declspec(dllexport) unsigned int SysStringLen(const wchar_t16* bstr)
{
    if (!bstr)
        return 0;
    const unsigned char* raw = ((const unsigned char*)bstr) - 4;
    unsigned int byte_len = 0;
    for (int i = 0; i < 4; ++i)
        byte_len |= ((unsigned int)raw[i]) << (i * 8);
    return byte_len / 2; /* Return wchar count, not bytes. */
}

/* SysStringByteLen: byte length stored in the prefix. */
__declspec(dllexport) unsigned int SysStringByteLen(const wchar_t16* bstr)
{
    if (!bstr)
        return 0;
    const unsigned char* raw = ((const unsigned char*)bstr) - 4;
    unsigned int byte_len = 0;
    for (int i = 0; i < 4; ++i)
        byte_len |= ((unsigned int)raw[i]) << (i * 8);
    return byte_len;
}

/* SysAllocStringLen(str, ui) — allocate a fixed-length BSTR. If
 * str is non-null, copy `ui` chars from it; else leave zeros. */
__declspec(dllexport) wchar_t16* SysAllocStringLen(const wchar_t16* str, unsigned int ui)
{
    SIZE_T bytes = 4 + (SIZE_T)ui * 2 + 2;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    if (rv == 0)
        return (wchar_t16*)0;
    unsigned char* raw = (unsigned char*)rv;
    DWORD byte_len = (DWORD)(ui * 2);
    for (int i = 0; i < 4; ++i)
        raw[i] = (unsigned char)(byte_len >> (i * 8));
    wchar_t16* chars = (wchar_t16*)(raw + 4);
    if (str)
    {
        for (unsigned int i = 0; i < ui; ++i)
            chars[i] = str[i];
    }
    else
    {
        for (unsigned int i = 0; i < ui; ++i)
            chars[i] = 0;
    }
    chars[ui] = 0;
    return chars;
}

/* SysAllocStringByteLen(psz, len) — allocate from a byte buffer.
 * Treats len as a byte count (the chars need not be UTF-16). */
__declspec(dllexport) wchar_t16* SysAllocStringByteLen(const char* psz, unsigned int len)
{
    SIZE_T bytes = 4 + (SIZE_T)len + 2;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)11) /* SYS_HEAP_ALLOC */, "D"((long long)bytes)
                     : "memory");
    if (rv == 0)
        return (wchar_t16*)0;
    unsigned char* raw = (unsigned char*)rv;
    DWORD byte_len = (DWORD)len;
    for (int i = 0; i < 4; ++i)
        raw[i] = (unsigned char)(byte_len >> (i * 8));
    unsigned char* body = raw + 4;
    if (psz)
    {
        for (unsigned int i = 0; i < len; ++i)
            body[i] = (unsigned char)psz[i];
    }
    else
    {
        for (unsigned int i = 0; i < len; ++i)
            body[i] = 0;
    }
    body[len] = 0;
    body[len + 1] = 0;
    return (wchar_t16*)body;
}

/* SysReAllocString(pbstr, str) — replace *pbstr with a fresh copy
 * of `str`. Returns 1/0 success. */
__declspec(dllexport) int SysReAllocString(wchar_t16** pbstr, const wchar_t16* str)
{
    if (!pbstr)
        return 0;
    wchar_t16* fresh = SysAllocString(str);
    if (str && !fresh)
        return 0;
    SysFreeString(*pbstr);
    *pbstr = fresh;
    return 1;
}

/* VariantCopy(dst, src) — discard dst then copy all 24 bytes of the
 * x86-64 VARIANT, deep-copying VT_BSTR so callers like 7-Zip's
 * CPropVariant never double-free or truncate high payload bytes. */
__declspec(dllexport) unsigned long VariantCopy(void* dst, const void* src)
{
    if (!dst)
        return 0x80004003UL; /* E_POINTER */
    if (dst == src)
        return 0; /* S_OK */
    if (!src)
    {
        VariantClear(dst);
        return 0;
    }
    VariantClear(dst);
    const unsigned char* sb = (const unsigned char*)src;
    unsigned char* db = (unsigned char*)dst;
    for (int i = 0; i < DUETOS_VARIANT_BYTES; ++i)
        db[i] = sb[i];
    unsigned short vt = (unsigned short)((unsigned int)sb[0] | ((unsigned int)sb[1] << 8));
    if (vt == DUETOS_VT_BSTR)
    {
        wchar_t16* src_bstr = (wchar_t16*)0;
        unsigned char* sp = (unsigned char*)&src_bstr;
        for (int i = 0; i < 8; ++i)
            sp[i] = sb[8 + i];
        if (src_bstr != (wchar_t16*)0)
        {
            unsigned int byte_len = SysStringByteLen(src_bstr);
            wchar_t16* dup = SysAllocStringByteLen((const char*)src_bstr, byte_len);
            if (!dup)
            {
                VariantInit(dst);
                return 0x8007000EUL; /* E_OUTOFMEMORY */
            }
            const unsigned char* dp = (const unsigned char*)&dup;
            for (int i = 0; i < 8; ++i)
                db[8 + i] = dp[i];
        }
    }
    return 0;
}

__declspec(dllexport) unsigned long VariantChangeType(void* pvargDest, const void* pvarSrc, unsigned short wFlags,
                                                      unsigned short vt)
{
    (void)wFlags;
    if (!pvargDest || !pvarSrc)
        return 0x80070057UL; /* E_INVALIDARG */
    unsigned short src_vt = *(const unsigned short*)pvarSrc;
    if (src_vt == vt)
        return VariantCopy(pvargDest, pvarSrc);
    return 0x80020008UL; /* DISP_E_BADVARTYPE */
}
