/* mpr.dll — Multiple Provider Router (WNet*) for Win32 file managers / tools. */
typedef unsigned int DWORD;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#define MPR_NO_ERROR 0u
#define MPR_ERROR_NOT_SUPPORTED 50u
#define MPR_ERROR_NO_MORE_ITEMS 259u

__declspec(dllexport) DWORD WNetOpenEnumA(DWORD dwScope, DWORD dwType, DWORD dwUsage, void* lpNetResource,
                                          HANDLE* lphEnum)
{
    (void)dwScope;
    (void)dwType;
    (void)dwUsage;
    (void)lpNetResource;
    if (lphEnum)
        *lphEnum = (HANDLE)0x574E4554ULL;
    return MPR_NO_ERROR;
}

__declspec(dllexport) DWORD WNetOpenEnumW(DWORD dwScope, DWORD dwType, DWORD dwUsage, void* lpNetResource,
                                          HANDLE* lphEnum)
{
    return WNetOpenEnumA(dwScope, dwType, dwUsage, lpNetResource, lphEnum);
}

__declspec(dllexport) DWORD WNetEnumResourceA(HANDLE hEnum, DWORD* lpcCount, void* lpBuffer, DWORD* lpBufferSize)
{
    (void)hEnum;
    (void)lpBuffer;
    (void)lpBufferSize;
    if (lpcCount)
        *lpcCount = 0u;
    return MPR_ERROR_NO_MORE_ITEMS;
}

__declspec(dllexport) DWORD WNetEnumResourceW(HANDLE hEnum, DWORD* lpcCount, void* lpBuffer, DWORD* lpBufferSize)
{
    return WNetEnumResourceA(hEnum, lpcCount, lpBuffer, lpBufferSize);
}

__declspec(dllexport) DWORD WNetCloseEnum(HANDLE hEnum)
{
    (void)hEnum;
    return MPR_NO_ERROR;
}

__declspec(dllexport) DWORD WNetAddConnection2A(void* lpNetResource, const char* lpPassword, const char* lpUserName,
                                                DWORD dwFlags)
{
    (void)lpNetResource;
    (void)lpPassword;
    (void)lpUserName;
    (void)dwFlags;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetAddConnection2W(void* lpNetResource, const wchar_t16* lpPassword,
                                                const wchar_t16* lpUserName, DWORD dwFlags)
{
    (void)lpNetResource;
    (void)lpPassword;
    (void)lpUserName;
    (void)dwFlags;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetAddConnection3W(HANDLE hwndOwner, void* lpNetResource, const wchar_t16* lpPassword,
                                                const wchar_t16* lpUserName, DWORD dwFlags)
{
    (void)hwndOwner;
    (void)lpNetResource;
    (void)lpPassword;
    (void)lpUserName;
    (void)dwFlags;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetCancelConnection2W(const wchar_t16* lpName, DWORD dwFlags, int fForce)
{
    (void)lpName;
    (void)dwFlags;
    (void)fForce;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetConnectionW(const wchar_t16* lpLocalName, wchar_t16* lpRemoteName, DWORD* lpnLength)
{
    (void)lpLocalName;
    (void)lpRemoteName;
    if (lpnLength)
        *lpnLength = 0u;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetResourceParentA(void* lpNetResource, void* lpBuffer, DWORD* lpcbBuffer)
{
    (void)lpNetResource;
    (void)lpBuffer;
    if (lpcbBuffer)
        *lpcbBuffer = 0u;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetResourceParentW(void* lpNetResource, void* lpBuffer, DWORD* lpcbBuffer)
{
    return WNetGetResourceParentA(lpNetResource, lpBuffer, lpcbBuffer);
}

__declspec(dllexport) DWORD WNetGetResourceInformationA(void* lpNetResource, void* lpBuffer, DWORD* lpcbBuffer,
                                                        char** lplpSystem)
{
    (void)lpNetResource;
    (void)lpBuffer;
    if (lpcbBuffer)
        *lpcbBuffer = 0u;
    if (lplpSystem)
        *lplpSystem = (char*)0;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetResourceInformationW(void* lpNetResource, void* lpBuffer, DWORD* lpcbBuffer,
                                                        wchar_t16** lplpSystem)
{
    (void)lpNetResource;
    (void)lpBuffer;
    if (lpcbBuffer)
        *lpcbBuffer = 0u;
    if (lplpSystem)
        *lplpSystem = (wchar_t16*)0;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetUniversalNameW(const wchar_t16* lpLocalPath, DWORD dwInfoLevel, void* lpBuffer,
                                                  DWORD* lpBufferSize)
{
    (void)lpLocalPath;
    (void)dwInfoLevel;
    (void)lpBuffer;
    if (lpBufferSize)
        *lpBufferSize = 0u;
    return MPR_ERROR_NOT_SUPPORTED;
}

__declspec(dllexport) DWORD WNetGetLastErrorA(DWORD* lpError, char* lpErrorBuf, DWORD nErrorBufSize, char* lpNameBuf,
                                              DWORD nNameBufSize)
{
    if (lpError)
        *lpError = 0u;
    if (lpErrorBuf && nErrorBufSize > 0u)
        lpErrorBuf[0] = '\0';
    if (lpNameBuf && nNameBufSize > 0u)
        lpNameBuf[0] = '\0';
    return MPR_NO_ERROR;
}

__declspec(dllexport) DWORD WNetGetLastErrorW(DWORD* lpError, wchar_t16* lpErrorBuf, DWORD nErrorBufSize,
                                              wchar_t16* lpNameBuf, DWORD nNameBufSize)
{
    if (lpError)
        *lpError = 0u;
    if (lpErrorBuf && nErrorBufSize > 0u)
        lpErrorBuf[0] = 0;
    if (lpNameBuf && nNameBufSize > 0u)
        lpNameBuf[0] = 0;
    return MPR_NO_ERROR;
}
