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

static long long d3dc_open_path(const char* path, int len)
{
    long long h = -1;
    __asm__ volatile("int $0x80"
                     : "=a"(h)
                     : "a"((long long)20) /* SYS_FILE_OPEN */, "D"((long long)path), "S"((long long)len)
                     : "memory");
    return h;
}

static int d3dc_translate_win32_path(const char* in, char* out, int cap)
{
    if (!in || !out || cap < 2)
        return 0;
    int ci = 0;
    /* Strip any repeated \\?\ or //?/ extended prefixes. */
    while ((in[ci] == '\\' || in[ci] == '/') && (in[ci + 1] == '\\' || in[ci + 1] == '/') && in[ci + 2] == '?' &&
           (in[ci + 3] == '\\' || in[ci + 3] == '/'))
        ci += 4;

    int o = 0;
    char ch = in[ci];
    if (((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) && in[ci + 1] == ':')
    {
        char up = (ch >= 'a' && ch <= 'z') ? (char)(ch - 'a' + 'A') : ch;
        int idx = (up < 'C' || up == 'X') ? 0 : (up - 'C');
        static const char kPfx[] = "/disk/";
        for (int k = 0; k < 6 && o + 1 < cap; ++k)
            out[o++] = kPfx[k];
        if (idx >= 10 && o + 1 < cap)
            out[o++] = (char)('0' + (idx / 10));
        if (o + 1 < cap)
            out[o++] = (char)('0' + (idx % 10));
        ci += 2;
        if (in[ci] != '\0' && in[ci] != '\\' && in[ci] != '/' && o + 1 < cap)
            out[o++] = '/';
    }
    while (in[ci] != '\0' && o + 1 < cap)
    {
        out[o++] = (in[ci] == '\\') ? '/' : in[ci];
        ++ci;
    }
    out[o] = '\0';
    return o;
}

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
    /* Read file via SYS_FILE_OPEN (20) + SYS_FILE_READ (21) + SYS_FILE_CLOSE (22),
     * resolving Win32 drive prefixes (X:\ / C:\) and relative paths against
     * process CWD / /disk/0/. */
    char raw[512];
    int ri = 0;
    while (pFileName[ri] && ri + 1 < (int)sizeof(raw))
    {
        unsigned short wc = pFileName[ri];
        raw[ri] = (wc <= 0x7Fu) ? (char)wc : '?';
        ++ri;
    }
    raw[ri] = '\0';

    char path[512];
    int pi = d3dc_translate_win32_path(raw, path, (int)sizeof(path));
    long long h = (pi > 0) ? d3dc_open_path(path, pi) : -1;

    /* Relative path fallback: try process launch CWD (env page +0x580) first,
     * then primary FAT32 volume root /disk/0/<rel>. */
    if (h < 0 && pi > 0 && path[0] != '/')
    {
        const char* env_cwd = (const char*)(unsigned long long)(0x65000000ULL + 0x580ULL);
        if (env_cwd[0] != '\0')
        {
            char joined[512];
            int ji = 0;
            while (env_cwd[ji] != '\0' && ji < 128 && ji + 2 < (int)sizeof(joined))
            {
                joined[ji] = env_cwd[ji];
                ++ji;
            }
            if (ji > 0 && joined[ji - 1] != '\\' && joined[ji - 1] != '/' && ji + 1 < (int)sizeof(joined))
                joined[ji++] = '/';
            for (int k = 0; raw[k] != '\0' && ji + 1 < (int)sizeof(joined); ++k)
                joined[ji++] = raw[k];
            joined[ji] = '\0';
            char cwd_kpath[512];
            int clen = d3dc_translate_win32_path(joined, cwd_kpath, (int)sizeof(cwd_kpath));
            if (clen > 0)
            {
                h = d3dc_open_path(cwd_kpath, clen);
                if (h >= 0)
                {
                    for (int k = 0; k <= clen; ++k)
                        path[k] = cwd_kpath[k];
                    pi = clen;
                }
            }
        }
        if (h < 0)
        {
            char disk_path[528];
            static const char kDisk0[] = "/disk/0/";
            int di = 0;
            for (int k = 0; k < 8; ++k)
                disk_path[di++] = kDisk0[k];
            for (int k = 0; k < pi && di + 1 < (int)sizeof(disk_path); ++k)
                disk_path[di++] = path[k];
            disk_path[di] = '\0';
            h = d3dc_open_path(disk_path, di);
            if (h >= 0)
            {
                for (int k = 0; k <= di && k < (int)sizeof(path); ++k)
                    path[k] = disk_path[k];
                path[(int)sizeof(path) - 1] = '\0';
            }
        }
    }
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
