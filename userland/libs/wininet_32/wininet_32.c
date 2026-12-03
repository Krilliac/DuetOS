/*
 * userland/libs/wininet_32/wininet_32.c — DuetOS wininet.dll (PE32 i386 companion).
 *
 * Offline-safe WinINet stubs for 32-bit Win32 games (Classic WoW 1.12.1
 * news/launcher/HTTP probes).
 *
 * Build: tools/build/build-stub-32-dll.sh (base 0x102E0000).
 */

typedef unsigned int DWORD;
typedef unsigned short WORD;
typedef int BOOL;
typedef void* HINTERNET;

__declspec(dllexport) HINTERNET __stdcall InternetOpenA(const char* agent, DWORD access, const char* proxy,
                                                        const char* bypass, DWORD flags)
{
    (void)agent;
    (void)access;
    (void)proxy;
    (void)bypass;
    (void)flags;
    return (HINTERNET)0x494E4554u;
}

__declspec(dllexport) HINTERNET __stdcall InternetOpenW(const unsigned short* agent, DWORD access,
                                                        const unsigned short* proxy, const unsigned short* bypass,
                                                        DWORD flags)
{
    (void)agent;
    (void)access;
    (void)proxy;
    (void)bypass;
    (void)flags;
    return (HINTERNET)0x494E4554u;
}

__declspec(dllexport) HINTERNET __stdcall InternetConnectA(HINTERNET hInet, const char* server, WORD port,
                                                           const char* user, const char* pass, DWORD service,
                                                           DWORD flags, unsigned long ctx)
{
    (void)hInet;
    (void)server;
    (void)port;
    (void)user;
    (void)pass;
    (void)service;
    (void)flags;
    (void)ctx;
    return (HINTERNET)0;
}

__declspec(dllexport) HINTERNET __stdcall InternetConnectW(HINTERNET hInet, const unsigned short* server, WORD port,
                                                           const unsigned short* user, const unsigned short* pass,
                                                           DWORD service, DWORD flags, unsigned long ctx)
{
    (void)hInet;
    (void)server;
    (void)port;
    (void)user;
    (void)pass;
    (void)service;
    (void)flags;
    (void)ctx;
    return (HINTERNET)0;
}

__declspec(dllexport) HINTERNET __stdcall HttpOpenRequestA(HINTERNET hConn, const char* verb, const char* obj,
                                                           const char* ver, const char* ref, const char** accept,
                                                           DWORD flags, unsigned long ctx)
{
    (void)hConn;
    (void)verb;
    (void)obj;
    (void)ver;
    (void)ref;
    (void)accept;
    (void)flags;
    (void)ctx;
    return (HINTERNET)0;
}

__declspec(dllexport) HINTERNET __stdcall HttpOpenRequestW(HINTERNET hConn, const unsigned short* verb,
                                                           const unsigned short* obj, const unsigned short* ver,
                                                           const unsigned short* ref, const unsigned short** accept,
                                                           DWORD flags, unsigned long ctx)
{
    (void)hConn;
    (void)verb;
    (void)obj;
    (void)ver;
    (void)ref;
    (void)accept;
    (void)flags;
    (void)ctx;
    return (HINTERNET)0;
}

__declspec(dllexport) BOOL __stdcall HttpSendRequestA(HINTERNET hReq, const char* hdrs, DWORD hdrsLen, void* opt,
                                                      DWORD optLen)
{
    (void)hReq;
    (void)hdrs;
    (void)hdrsLen;
    (void)opt;
    (void)optLen;
    return 0;
}

__declspec(dllexport) BOOL __stdcall HttpSendRequestW(HINTERNET hReq, const unsigned short* hdrs, DWORD hdrsLen,
                                                      void* opt, DWORD optLen)
{
    (void)hReq;
    (void)hdrs;
    (void)hdrsLen;
    (void)opt;
    (void)optLen;
    return 0;
}

__declspec(dllexport) BOOL __stdcall HttpQueryInfoA(HINTERNET hReq, DWORD level, void* buf, DWORD* bufLen, DWORD* idx)
{
    (void)hReq;
    (void)level;
    (void)buf;
    (void)idx;
    if (bufLen)
        *bufLen = 0u;
    return 0;
}

__declspec(dllexport) BOOL __stdcall HttpQueryInfoW(HINTERNET hReq, DWORD level, void* buf, DWORD* bufLen, DWORD* idx)
{
    (void)hReq;
    (void)level;
    (void)buf;
    (void)idx;
    if (bufLen)
        *bufLen = 0u;
    return 0;
}

__declspec(dllexport) BOOL __stdcall InternetReadFile(HINTERNET hFile, void* buf, DWORD toRead, DWORD* bytesRead)
{
    (void)hFile;
    (void)buf;
    (void)toRead;
    if (bytesRead)
        *bytesRead = 0u;
    return 0;
}

__declspec(dllexport) BOOL __stdcall InternetReadFileExA(HINTERNET hFile, void* lpBuffersOut, DWORD dwFlags,
                                                         unsigned long dwContext)
{
    (void)hFile;
    (void)lpBuffersOut;
    (void)dwFlags;
    (void)dwContext;
    return 0;
}

__declspec(dllexport) BOOL __stdcall InternetCloseHandle(HINTERNET hInet)
{
    (void)hInet;
    return 1;
}

__declspec(dllexport) BOOL __stdcall InternetCrackUrlA(const char* url, DWORD urlLen, DWORD flags, void* comps)
{
    (void)url;
    (void)urlLen;
    (void)flags;
    (void)comps;
    return 0;
}

__declspec(dllexport) void* __stdcall InternetSetStatusCallback(HINTERNET hInet, void* cb)
{
    (void)hInet;
    (void)cb;
    return (void*)0;
}

__declspec(dllexport) void* __stdcall InternetSetStatusCallbackA(HINTERNET hInet, void* cb)
{
    (void)hInet;
    (void)cb;
    return (void*)0;
}

__declspec(dllexport) BOOL __stdcall InternetSetOptionA(HINTERNET hInet, DWORD opt, void* buf, DWORD len)
{
    (void)hInet;
    (void)opt;
    (void)buf;
    (void)len;
    return 1;
}

__declspec(dllexport) BOOL __stdcall InternetGetConnectedState(DWORD* flags, DWORD reserved)
{
    (void)reserved;
    if (flags)
        *flags = 0u;
    return 0;
}

__declspec(dllexport) BOOL __stdcall InternetQueryDataAvailable(HINTERNET hFile, DWORD* avail, DWORD flags,
                                                                unsigned long ctx)
{
    (void)hFile;
    (void)flags;
    (void)ctx;
    if (avail)
        *avail = 0u;
    return 0;
}
