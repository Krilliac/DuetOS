/*
 * userland/libs/d3dcompiler_47/d3dcompiler_47.c
 *
 * Freestanding DuetOS d3dcompiler_47.dll — Windows SDK / DirectX 11/12
 * versioned HLSL shader compiler DLL. Reuses the full in-process HLSL
 * lexer/parser/DXBC emitter from userland/libs/d3dcompiler/d3dcompiler.c
 * and adds D3DCompileFromFile / D3DPreprocess / D3DStripShader /
 * D3DGetBlobPart exports expected by modern DX11/DX12 apps & games.
 *
 * Build: tools/build/build-stub-dll.sh at /base:0x104E0000.
 */

#include "../d3dcompiler/d3dcompiler.c"

__declspec(dllexport) HRESULT D3DCompileFromFile(const unsigned short* pFileName, const void* pDefines, void* pInclude,
                                                 const char* pEntrypoint, const char* pTarget, UINT Flags1, UINT Flags2,
                                                 ID3DBlobImpl** ppCode, ID3DBlobImpl** ppErrorMsgs)
{
    if (ppCode)
        *ppCode = NULL;
    if (ppErrorMsgs)
        *ppErrorMsgs = NULL;
    if (!pFileName)
        return DX_E_INVALIDARG;
    /* Read file via SYS_FILE_OPEN (20) + SYS_FILE_READ (21) + SYS_FILE_CLOSE (22). */
    char path[512];
    int pi = 0;
    while (pFileName[pi] && pi + 1 < (int)sizeof(path))
    {
        unsigned short wc = pFileName[pi];
        path[pi] = (wc == '\\') ? '/' : (char)(wc & 0xFFu);
        ++pi;
    }
    path[pi] = '\0';
    long long h = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(h)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)path), "S"((long long)pi)
                     : "memory");
    if (h < 0)
        return (HRESULT)0x80070002UL; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */

    SIZE_T cap = 65536;
    char* src = (char*)dx_heap_alloc(cap);
    if (!src)
    {
        long long dc;
        __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
        (void)dc;
        return DX_E_OUTOFMEMORY;
    }
    SIZE_T total = 0;
    while (total + 1 < cap)
    {
        long long n = 0;
        __asm__ volatile("int $0x80"
                         : "=a"(n)
                         : "a"((long long)21) /* SYS_FILE_READ */, "D"(h), "S"((long long)(src + total)),
                           "d"((long long)(cap - 1 - total))
                         : "memory");
        if (n <= 0)
            break;
        total += (SIZE_T)n;
    }
    src[total] = '\0';
    long long dc;
    __asm__ volatile("int $0x80" : "=a"(dc) : "a"((long long)22) /* SYS_FILE_CLOSE */, "D"(h) : "memory");
    (void)dc;

    HRESULT hr =
        D3DCompile(src, total, path, pDefines, pInclude, pEntrypoint, pTarget, Flags1, Flags2, ppCode, ppErrorMsgs);
    dx_heap_free(src);
    return hr;
}

__declspec(dllexport) HRESULT D3DPreprocess(const void* pSrcData, SIZE_T SrcDataSize, const char* pSourceName,
                                            const void* pDefines, void* pInclude, ID3DBlobImpl** ppCodeText,
                                            ID3DBlobImpl** ppErrorMsgs)
{
    (void)pSourceName;
    (void)pDefines;
    (void)pInclude;
    if (ppErrorMsgs)
        *ppErrorMsgs = NULL;
    if (!pSrcData || SrcDataSize == 0 || !ppCodeText)
        return DX_E_INVALIDARG;
    HRESULT hr = D3DCreateBlob(SrcDataSize, ppCodeText);
    if (hr != DX_S_OK)
        return hr;
    ID3DBlobImpl* blob = *ppCodeText;
    const BYTE* s = (const BYTE*)pSrcData;
    for (SIZE_T i = 0; i < SrcDataSize; ++i)
        blob->data[i] = s[i];
    return DX_S_OK;
}

__declspec(dllexport) HRESULT D3DStripShader(const void* pShaderBytecode, SIZE_T BytecodeLength, UINT uStripFlags,
                                             ID3DBlobImpl** ppStrippedBlob)
{
    (void)uStripFlags;
    if (!pShaderBytecode || BytecodeLength == 0 || !ppStrippedBlob)
        return DX_E_INVALIDARG;
    HRESULT hr = D3DCreateBlob(BytecodeLength, ppStrippedBlob);
    if (hr != DX_S_OK)
        return hr;
    ID3DBlobImpl* blob = *ppStrippedBlob;
    const BYTE* s = (const BYTE*)pShaderBytecode;
    for (SIZE_T i = 0; i < BytecodeLength; ++i)
        blob->data[i] = s[i];
    return DX_S_OK;
}

__declspec(dllexport) HRESULT D3DGetBlobPart(const void* pSrcData, SIZE_T SrcDataSize, UINT Part, UINT Flags,
                                             void** ppPart)
{
    (void)Part;
    (void)Flags;
    if (!pSrcData || SrcDataSize == 0 || !ppPart)
        return DX_E_INVALIDARG;
    *ppPart = NULL;
    return (HRESULT)0x80004005UL; /* E_FAIL — part not present */
}
