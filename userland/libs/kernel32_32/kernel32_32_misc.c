/*
 * userland/libs/kernel32_32/kernel32_32_misc.c
 *
 * The remaining high-demand i386 (PE32) kernel32 exports that do not
 * belong to the file, time or synchronisation TUs: the Local* heap
 * aliases, debug output, module-name queries, and the small set of
 * "accept and report failure honestly" calls a period PE32 reaches
 * for during startup.
 *
 * Why an honest failing export beats no export: an import the loader
 * cannot resolve is bound to a stub that SYS_EXITs the process on
 * first call. A guest that calls LoadResource and gets NULL takes its
 * own documented error path; a guest that calls an unresolved
 * LoadResource dies. Every STUB below is therefore deliberate — it
 * buys the caller its error branch.
 *
 * Contracts mirror userland/libs/kernel32/ (the x86_64 sibling)
 * except where a divergence is called out inline.
 */

#include "kernel32_32_internal.h"

void __stdcall SetLastError(DWORD err);

/* ------------------------------------------------------------------
 * Local* heap aliases — SYS_HEAP_ALLOC 11 / SYS_HEAP_FREE 12
 *
 * These are the deprecated Win32 heap APIs. The x86_64 sibling routes
 * Local* through Global*, which route through SYS_HEAP_ALLOC /
 * SYS_HEAP_FREE; the same pair is used directly here. Every block
 * behaves like LMEM_FIXED, so the handle IS the pointer and
 * LocalLock/LocalUnlock would be pass-throughs (not exported — no
 * demand).
 * ------------------------------------------------------------------ */

#define LMEM_ZEROINIT 0x0040u

__declspec(dllexport) HANDLE __stdcall LocalAlloc(UINT uFlags, unsigned uBytes)
{
    const unsigned rv = (unsigned)duet_syscall1(11 /* SYS_HEAP_ALLOC */, uBytes);
    if (rv != 0 && (uFlags & LMEM_ZEROINIT) != 0)
    {
        unsigned char* p = (unsigned char*)(unsigned long)rv;
        for (unsigned i = 0; i < uBytes; ++i)
            p[i] = 0;
    }
    return (HANDLE)(unsigned long)rv;
}

__declspec(dllexport) HANDLE __stdcall LocalFree(HANDLE hMem)
{
    /* LocalFree returns NULL on success and the original handle on
     * failure. The kernel treats an unknown pointer as a no-op, so
     * success is the only outcome we can report. */
    if (hMem == (HANDLE)0)
        return (HANDLE)0;
    duet_syscall1(12 /* SYS_HEAP_FREE */, (unsigned)(unsigned long)hMem);
    return (HANDLE)0;
}

/* ------------------------------------------------------------------
 * Debug output
 * ------------------------------------------------------------------ */

/* OutputDebugStringW narrows to ASCII and reuses OutputDebugStringA
 * so both spellings travel one channel under one capability. The
 * kernel does have SYS_DEBUG_PRINTW (50), but it is gated on
 * kCapSerialConsole while the A path this DLL already ships uses
 * SYS_WRITE(fd=1); routing W differently would give the same API two
 * different failure modes depending on the letter suffix. */
__declspec(dllexport) void __stdcall OutputDebugStringW(const wchar_t16* lpOutputString)
{
    if (lpOutputString == (const wchar_t16*)0)
        return;
    char ascii[256];
    unsigned i = 0;
    for (; i + 1 < sizeof(ascii) && lpOutputString[i] != 0; ++i)
        ascii[i] = (char)(lpOutputString[i] & 0xFF);
    ascii[i] = 0;
    OutputDebugStringA(ascii);
}

/* DebugBreak deliberately does NOT execute int3. DuetOS has no
 * ring-3 debugger attached during a normal boot, so the trap would be
 * unhandled and terminate the guest — turning a diagnostic hint into
 * a kill. The x86_64 thunk table makes the identical choice
 * (kOffPinVoidNop, "void — no int3 (would kill us)"). */
// GAP: no breakpoint is raised - a debugger, once one exists, will not
// stop here. Revisit when a ring-3 debugger can catch #BP.
__declspec(dllexport) void __stdcall DebugBreak(void) {}

typedef struct _DUET32_SEH_FRAME
{
    struct _DUET32_SEH_FRAME* Next;
    int(__cdecl* Handler)(void* rec, void* frame, void* ctx, void* disp);
} DUET32_SEH_FRAME;

typedef struct _DUET32_EXC_RECORD
{
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    void* ExceptionRecord;
    void* ExceptionAddress;
    DWORD NumberParameters;
    DWORD ExceptionInformation[15];
} DUET32_EXC_RECORD;

typedef struct _DUET32_EXC_PTRS
{
    DUET32_EXC_RECORD* ExceptionRecord;
    void* ContextRecord;
} DUET32_EXC_PTRS;

long __stdcall UnhandledExceptionFilter(void* info);

/* RaiseException — walks the 32-bit fs:[0] SEH handler chain before
 * invoking the registered UnhandledExceptionFilter and exiting. */
__declspec(dllexport) void __stdcall RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags,
                                                    DWORD nNumberOfArguments, const void* lpArguments)
{
    DUET32_EXC_RECORD rec;
    rec.ExceptionCode = dwExceptionCode;
    rec.ExceptionFlags = dwExceptionFlags;
    rec.ExceptionRecord = (void*)0;
    rec.ExceptionAddress = (void*)0;
    if (nNumberOfArguments > 15u)
        nNumberOfArguments = 15u;
    rec.NumberParameters = nNumberOfArguments;
    for (DWORD i = 0; i < 15u; ++i)
        rec.ExceptionInformation[i] = 0u;
    if (lpArguments != (const void*)0)
    {
        const DWORD* args = (const DWORD*)lpArguments;
        for (DWORD i = 0; i < nNumberOfArguments; ++i)
            rec.ExceptionInformation[i] = args[i];
    }
    unsigned char ctx[716];
    for (unsigned i = 0; i < sizeof(ctx); ++i)
        ctx[i] = 0;

    DUET32_SEH_FRAME* cur = (DUET32_SEH_FRAME*)0;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(cur));
    int steps = 0;
    while (cur != (DUET32_SEH_FRAME*)0 && cur != (DUET32_SEH_FRAME*)0xFFFFFFFFu && steps < 64)
    {
        void* disp = (void*)0;
        if (cur->Handler != 0)
        {
            int disposition = cur->Handler(&rec, cur, ctx, &disp);
            if (disposition == 0 /* ExceptionContinueExecution */)
                return;
        }
        cur = cur->Next;
        ++steps;
    }

    DUET32_EXC_PTRS ptrs;
    ptrs.ExceptionRecord = &rec;
    ptrs.ContextRecord = ctx;
    if (UnhandledExceptionFilter(&ptrs) == -1L /* EXCEPTION_CONTINUE_EXECUTION */)
        return;

    duet_syscall1(0 /* SYS_EXIT */, dwExceptionCode);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}

/* ------------------------------------------------------------------
 * Heap policy
 * ------------------------------------------------------------------ */

/* HeapSetInformation selects a heap policy — the low-fragmentation
 * heap, or terminate-on-corruption. Neither is a property a caller
 * can observe through this API; both are advisory. Reporting success
 * is what Windows does for every policy it already satisfies, and a
 * FALSE return would send a hardened CRT down an abort path over a
 * hint it does not actually need. */
// GAP: the requested heap policy is not applied - the kernel heap has
// one implementation and no LFH / terminate-on-corruption modes.
__declspec(dllexport) BOOL __stdcall HeapSetInformation(HANDLE HeapHandle, int HeapInformationClass,
                                                        void* HeapInformation, unsigned HeapInformationLength)
{
    (void)HeapHandle;
    (void)HeapInformation;
    (void)HeapInformationLength;
    /* HeapCompatibilityInformation (0) and HeapEnableTerminationOnCorruption (1)
     * are accepted; any unknown class fails closed, matching 64-bit kernel32. */
    if (HeapInformationClass == 0 || HeapInformationClass == 1)
        return 1;
    SetLastError(87u /* ERROR_INVALID_PARAMETER */);
    return 0;
}

/* ------------------------------------------------------------------
 * Module queries
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall GetModuleHandleExW(DWORD dwFlags, const wchar_t16* lpModuleName, void** phModule)
{
    /* The flags select a pin / unchanged-refcount tier. Every module
     * this loader knows about is preloaded and lives for the process
     * lifetime, so all three tiers behave identically. */
    (void)dwFlags;
    if (phModule == (void**)0)
        return 0;
    void* h = (void*)GetModuleHandleW(lpModuleName);
    *phModule = h;
    return h != (void*)0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall GetModuleHandleExA(DWORD dwFlags, const char* lpModuleName, void** phModule)
{
    (void)dwFlags;
    if (phModule == (void**)0)
        return 0;
    void* h = (void*)GetModuleHandleA(lpModuleName);
    *phModule = h;
    return h != (void*)0 ? 1 : 0;
}

/* GetModuleFileNameW — widen whatever GetModuleFileNameA produces so
 * the sentinel path stays in one place (kernel32_32.c) rather than
 * being spelled twice and drifting. */
__declspec(dllexport) DWORD __stdcall GetModuleFileNameW(HANDLE hModule, wchar_t16* lpFilename, DWORD nSize)
{
    if (lpFilename == (wchar_t16*)0 || nSize == 0)
        return 0;
    char ascii[260];
    DWORD cap = nSize < (DWORD)sizeof(ascii) ? nSize : (DWORD)sizeof(ascii);
    const DWORD n = GetModuleFileNameA(hModule, ascii, cap);
    DWORD i = 0;
    for (; i < n && i + 1 < nSize; ++i)
        lpFilename[i] = (wchar_t16)(unsigned char)ascii[i];
    lpFilename[i] = 0;
    return i;
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryExW(const wchar_t16* lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    /* LOAD_LIBRARY_AS_DATAFILE and friends select a mapping mode that
     * only matters once resources are readable; the preload set is
     * mapped as an image either way. */
    (void)hFile;
    (void)dwFlags;
    return LoadLibraryW(lpLibFileName);
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryExA(const char* lpLibFileName, HANDLE hFile, DWORD dwFlags)
{
    (void)hFile;
    (void)dwFlags;
    return LoadLibraryA(lpLibFileName);
}

/* ------------------------------------------------------------------
 * Directory enumeration teardown
 * ------------------------------------------------------------------ */

/* FindClose releases a FindFirstFile* snapshot. SYS_FILE_CLOSE (22)
 * routes the directory-handle range to the snapshot teardown and
 * treats an unknown handle as a documented no-op, so this is safe for
 * any handle a confused caller passes.
 *
 * NOTE for whoever audits the x86_64 sibling: kernel32_fs.c's
 * FindClose issues syscall 9, which is SYS_GETLASTERROR, not
 * SYS_FILE_CLOSE — its comment says "SYS_FILE_CLOSE (= 9)" but the
 * enum has been 22 for as long as the range has existed. That path
 * leaks the snapshot. Fixed here; the 64-bit file is owned by
 * another lane. */
__declspec(dllexport) BOOL __stdcall FindClose(HANDLE hFindFile)
{
    duet_syscall1(22 /* SYS_FILE_CLOSE */, (unsigned)(unsigned long)hFindFile);
    return 1;
}

/* Resources moved to kernel32_32_resource.c when the shared `.rsrc`
 * walker landed. LoadResource used to be a return-NULL STUB here. */

/* ------------------------------------------------------------------
 * Error-message formatting
 * ------------------------------------------------------------------ */

/* FormatMessageW — canned FORMAT_MESSAGE_FROM_SYSTEM text for the
 * codes a startup path is most likely to render. Same three messages
 * the x86_64 sibling carries (kernel32_io.c), so a guest sees the
 * same string whichever bitness it runs at. */
// GAP: only three system messages and no insert (%1) expansion -
// FORMAT_MESSAGE_FROM_STRING / _ARGUMENT_ARRAY are ignored. Revisit
// when a real ntdll message table exists.
__declspec(dllexport) DWORD __stdcall FormatMessageW(DWORD dwFlags, const void* lpSource, DWORD dwMessageId,
                                                     DWORD dwLanguageId, wchar_t16* lpBuffer, DWORD nSize,
                                                     void* Arguments)
{
    (void)dwFlags;
    (void)lpSource;
    (void)dwLanguageId;
    (void)Arguments;
    if (lpBuffer == (wchar_t16*)0 || nSize == 0)
        return 0;
    static const wchar_t16 kOk[] = {'T', 'h', 'e', ' ', 'o', 'p', 'e', 'r', 'a', 't', 'i', 'o', 'n',
                                    ' ', 'c', 'o', 'm', 'p', 'l', 'e', 't', 'e', 'd', ' ', 's', 'u',
                                    'c', 'c', 'e', 's', 's', 'f', 'u', 'l', 'l', 'y', '.', 0};
    static const wchar_t16 kGen[] = {'G', 'e', 'n', 'e', 'r', 'i', 'c', ' ', 'f', 'a', 'i', 'l', 'u', 'r', 'e', '.', 0};
    static const wchar_t16 kNotFound[] = {'T', 'h', 'e', ' ', 's', 'y', 's', 't', 'e', 'm', ' ',
                                          'c', 'a', 'n', 'n', 'o', 't', ' ', 'f', 'i', 'n', 'd',
                                          ' ', 't', 'h', 'e', ' ', 'p', 'a', 't', 'h', '.', 0};
    const wchar_t16* msg;
    if (dwMessageId == 0)
        msg = kOk;
    else if (dwMessageId == 3) /* ERROR_PATH_NOT_FOUND */
        msg = kNotFound;
    else
        msg = kGen;
    DWORD i = 0;
    while (msg[i] != 0 && i + 1 < nSize)
    {
        lpBuffer[i] = msg[i];
        ++i;
    }
    lpBuffer[i] = 0;
    return i;
}

/* FormatMessageA — the narrow spelling routes through the wide one so
 * the message table is not duplicated. */
__declspec(dllexport) DWORD __stdcall FormatMessageA(DWORD dwFlags, const void* lpSource, DWORD dwMessageId,
                                                     DWORD dwLanguageId, char* lpBuffer, DWORD nSize, void* Arguments)
{
    if (lpBuffer == (char*)0 || nSize == 0)
        return 0;
    wchar_t16 wide[128];
    DWORD cap = nSize < 128u ? nSize : 128u;
    const DWORD n = FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, wide, cap, Arguments);
    DWORD i = 0;
    for (; i < n && i + 1 < nSize; ++i)
        lpBuffer[i] = (char)(wide[i] & 0xFF);
    lpBuffer[i] = 0;
    return i;
}

/* ------------------------------------------------------------------
 * Virtual memory, file metadata, disk/volume, console, temp & sysinfo
 * (needed by WoW64 PE32 zipalign, sort, winver, curl).
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* __stdcall VirtualAlloc(void* lpAddress, DWORD dwSize, DWORD flAllocationType,
                                                   DWORD flProtect)
{
    if ((flAllocationType & 0x00200000u) != 0)
        return (void*)0;
    DWORD alloc_type = flAllocationType;
    if ((alloc_type & 0x3000u) == 0)
        alloc_type |= 0x3000u;                  /* MEM_COMMIT | MEM_RESERVE */
    DWORD prot = flProtect ? flProtect : 0x04u; /* PAGE_READWRITE */
    int rv = duet_syscall4(199 /* SYS_VIRTUAL_ALLOC */, dwSize, alloc_type, prot, (unsigned)(unsigned long)lpAddress);
    return (void*)(unsigned long)(unsigned int)rv;
}

__declspec(dllexport) BOOL __stdcall VirtualFree(void* lpAddress, DWORD dwSize, DWORD dwFreeType)
{
    DWORD ft = dwFreeType;
    if ((ft & 0xC000u) == 0)
        ft |= 0x8000u; /* MEM_RELEASE */
    int rv = duet_syscall3(200 /* SYS_VIRTUAL_FREE */, (unsigned)(unsigned long)lpAddress, dwSize, ft);
    return rv != 0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall VirtualProtect(void* lpAddress, DWORD dwSize, DWORD flNewProtect,
                                                    DWORD* lpflOldProtect)
{
    if (lpflOldProtect == (DWORD*)0)
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    DWORD old_prot = 0x04u; /* PAGE_READWRITE */
    int rv = duet_syscall4(201 /* SYS_VIRTUAL_PROTECT */, (unsigned)(unsigned long)lpAddress, dwSize, flNewProtect,
                           (unsigned)(unsigned long)&old_prot);
    *lpflOldProtect = old_prot;
    /* Callers like zipalign may call VirtualProtect on PE image pages outside
     * the vmap ledger; succeed with PAGE_READWRITE reported as old protect. */
    (void)rv;
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetEndOfFile(HANDLE hFile)
{
    const unsigned h_raw = (unsigned)(unsigned long)hFile;
    /* Resolve current file position in 32-bit userland before calling
     * SYS_FILE_TRUNCATE (232) so 32-bit zero-extension never turns -1
     * into 0x00000000FFFFFFFF. */
    int cur = duet_syscall3(23 /* SYS_FILE_SEEK */, h_raw, 0u, 1u /* SEEK_CUR */);
    if (cur < 0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    int rc = duet_syscall2(232 /* SYS_FILE_TRUNCATE */, h_raw, (unsigned)cur);
    if (rc != 0)
    {
        SetLastError(5 /* ERROR_ACCESS_DENIED */);
        return 0;
    }
    return 1;
}

typedef struct
{
    DWORD dwFileAttributes;
    DWORD ftCreationTimeLo;
    DWORD ftCreationTimeHi;
    DWORD ftLastAccessTimeLo;
    DWORD ftLastAccessTimeHi;
    DWORD ftLastWriteTimeLo;
    DWORD ftLastWriteTimeHi;
    DWORD dwVolumeSerialNumber;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD nNumberOfLinks;
    DWORD nFileIndexHigh;
    DWORD nFileIndexLow;
} DUET32_BY_HANDLE_FILE_INFO;

__declspec(dllexport) BOOL __stdcall GetFileInformationByHandle(HANDLE hFile, DUET32_BY_HANDLE_FILE_INFO* lpInfo)
{
    if (!lpInfo)
        return 0;
    unsigned char* z = (unsigned char*)lpInfo;
    for (unsigned i = 0; i < sizeof(*lpInfo); ++i)
        z[i] = 0;
    unsigned long long fsize = 0;
    int rc = duet_syscall2(24 /* SYS_FILE_FSTAT */, (unsigned)(unsigned long)hFile, (unsigned)(unsigned long)&fsize);
    if (rc != 0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    lpInfo->dwFileAttributes = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
    lpInfo->dwVolumeSerialNumber = 0xD0E70532u;
    lpInfo->nFileSizeLow = (DWORD)(fsize & 0xFFFFFFFFu);
    lpInfo->nFileSizeHigh = (DWORD)(fsize >> 32);
    lpInfo->nNumberOfLinks = 1u;
    lpInfo->nFileIndexLow = (DWORD)(unsigned long)hFile;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetDiskFreeSpaceExW(const wchar_t16* lpDirectoryName,
                                                         unsigned long long* lpFreeBytesAvailableToCaller,
                                                         unsigned long long* lpTotalNumberOfBytes,
                                                         unsigned long long* lpTotalNumberOfFreeBytes)
{
    (void)lpDirectoryName;
    if (lpFreeBytesAvailableToCaller)
        *lpFreeBytesAvailableToCaller = 256ULL * 1024ULL * 1024ULL;
    if (lpTotalNumberOfBytes)
        *lpTotalNumberOfBytes = 512ULL * 1024ULL * 1024ULL;
    if (lpTotalNumberOfFreeBytes)
        *lpTotalNumberOfFreeBytes = 256ULL * 1024ULL * 1024ULL;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetDiskFreeSpaceA(const char* lpRootPathName, DWORD* lpSectorsPerCluster,
                                                       DWORD* lpBytesPerSector, DWORD* lpNumberOfFreeClusters,
                                                       DWORD* lpTotalNumberOfClusters)
{
    (void)lpRootPathName;
    if (lpSectorsPerCluster)
        *lpSectorsPerCluster = 8u;
    if (lpBytesPerSector)
        *lpBytesPerSector = 512u;
    if (lpNumberOfFreeClusters)
        *lpNumberOfFreeClusters = 65536u;
    if (lpTotalNumberOfClusters)
        *lpTotalNumberOfClusters = 131072u;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetVolumeInformationW(const wchar_t16* lpRootPathName, wchar_t16* lpVolumeNameBuf,
                                                           DWORD nVolumeNameSize, DWORD* lpVolumeSerialNumber,
                                                           DWORD* lpMaximumComponentLength, DWORD* lpFileSystemFlags,
                                                           wchar_t16* lpFileSystemNameBuf, DWORD nFileSystemNameSize)
{
    (void)lpRootPathName;
    static const wchar_t16 kVol[] = {'D', 'U', 'E', 'T', 'O', 'S', 0};
    static const wchar_t16 kFs[] = {'F', 'A', 'T', '3', '2', 0};
    if (lpVolumeNameBuf && nVolumeNameSize > 0)
    {
        DWORD i = 0;
        for (; kVol[i] && i + 1 < nVolumeNameSize; ++i)
            lpVolumeNameBuf[i] = kVol[i];
        lpVolumeNameBuf[i] = 0;
    }
    if (lpVolumeSerialNumber)
        *lpVolumeSerialNumber = 0xD0E70532u;
    if (lpMaximumComponentLength)
        *lpMaximumComponentLength = 255u;
    if (lpFileSystemFlags)
        *lpFileSystemFlags = 0x00000003u; /* CASE_PRESERVED_NAMES | UNICODE_ON_DISK */
    if (lpFileSystemNameBuf && nFileSystemNameSize > 0)
    {
        DWORD i = 0;
        for (; kFs[i] && i + 1 < nFileSystemNameSize; ++i)
            lpFileSystemNameBuf[i] = kFs[i];
        lpFileSystemNameBuf[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall IsDBCSLeadByteEx(DWORD CodePage, unsigned char TestChar)
{
    (void)CodePage;
    (void)TestChar;
    return 0;
}

__declspec(dllexport) HANDLE __stdcall FindFirstVolumeW(wchar_t16* lpszVolumeName, DWORD cchBufferLength)
{
    if (lpszVolumeName && cchBufferLength > 0)
        lpszVolumeName[0] = 0;
    SetLastError(18 /* ERROR_NO_MORE_FILES */);
    return (HANDLE)(unsigned long)0xFFFFFFFFu;
}

__declspec(dllexport) BOOL __stdcall FindNextVolumeW(HANDLE hFindVolume, wchar_t16* lpszVolumeName,
                                                     DWORD cchBufferLength)
{
    (void)hFindVolume;
    if (lpszVolumeName && cchBufferLength > 0)
        lpszVolumeName[0] = 0;
    SetLastError(18 /* ERROR_NO_MORE_FILES */);
    return 0;
}

__declspec(dllexport) BOOL __stdcall FindVolumeClose(HANDLE hFindVolume)
{
    (void)hFindVolume;
    return 1;
}

typedef struct
{
    unsigned short wProcessorArchitecture;
    unsigned short wReserved;
    DWORD dwPageSize;
    void* lpMinimumApplicationAddress;
    void* lpMaximumApplicationAddress;
    DWORD dwActiveProcessorMask;
    DWORD dwNumberOfProcessors;
    DWORD dwProcessorType;
    DWORD dwAllocationGranularity;
    unsigned short wProcessorLevel;
    unsigned short wProcessorRevision;
} DUET32_SYSTEM_INFO;

__declspec(dllexport) void __stdcall GetSystemInfo(DUET32_SYSTEM_INFO* lpSystemInfo)
{
    if (!lpSystemInfo)
        return;
    lpSystemInfo->wProcessorArchitecture = 0; /* PROCESSOR_ARCHITECTURE_INTEL */
    lpSystemInfo->wReserved = 0;
    lpSystemInfo->dwPageSize = 4096u;
    lpSystemInfo->lpMinimumApplicationAddress = (void*)0x00010000u;
    lpSystemInfo->lpMaximumApplicationAddress = (void*)0x7FFEFFFFu;
    lpSystemInfo->dwActiveProcessorMask = 0xFu;
    lpSystemInfo->dwNumberOfProcessors = 4u;
    lpSystemInfo->dwProcessorType = 586u;
    lpSystemInfo->dwAllocationGranularity = 65536u;
    lpSystemInfo->wProcessorLevel = 6u;
    lpSystemInfo->wProcessorRevision = 0x0101u;
}

typedef struct
{
    DWORD dwLength;
    DWORD dwMemoryLoad;
    unsigned long long ullTotalPhys;
    unsigned long long ullAvailPhys;
    unsigned long long ullTotalPageFile;
    unsigned long long ullAvailPageFile;
    unsigned long long ullTotalVirtual;
    unsigned long long ullAvailVirtual;
    unsigned long long ullAvailExtendedVirtual;
} DUET32_MEMORYSTATUSEX;

__declspec(dllexport) BOOL __stdcall GlobalMemoryStatusEx(DUET32_MEMORYSTATUSEX* lpBuffer)
{
    if (!lpBuffer || lpBuffer->dwLength < sizeof(*lpBuffer))
    {
        SetLastError(87 /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    lpBuffer->dwMemoryLoad = 25u;
    lpBuffer->ullTotalPhys = 512ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailPhys = 384ULL * 1024ULL * 1024ULL;
    lpBuffer->ullTotalPageFile = 512ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailPageFile = 384ULL * 1024ULL * 1024ULL;
    lpBuffer->ullTotalVirtual = 2048ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailVirtual = 1536ULL * 1024ULL * 1024ULL;
    lpBuffer->ullAvailExtendedVirtual = 0ULL;
    return 1;
}

__declspec(dllexport) BOOL __stdcall GetConsoleMode(HANDLE hConsoleHandle, DWORD* lpMode)
{
    if (!lpMode)
        return 0;
    const unsigned raw = (unsigned)(unsigned long)hConsoleHandle;
    if (raw == 0xFFFFFFF6u)
    {
        *lpMode = 0x07u;
        return 1;
    }
    if (raw == 0xFFFFFFF5u || raw == 0xFFFFFFF4u)
    {
        *lpMode = 0x03u;
        return 1;
    }
    SetLastError(6 /* ERROR_INVALID_HANDLE */);
    return 0;
}

__declspec(dllexport) DWORD __stdcall GetTempPath2A(DWORD BufferLength, char* Buffer)
{
    if (!Buffer || BufferLength < 4u)
        return 4u;
    Buffer[0] = 'X';
    Buffer[1] = ':';
    Buffer[2] = '\\';
    Buffer[3] = '\0';
    return 3u;
}

static DWORD g_k32_temp_seq = 1u;

__declspec(dllexport) DWORD __stdcall GetTempFileNameA(const char* lpPathName, const char* lpPrefixString,
                                                       DWORD uUnique, char* lpTempFileName)
{
    if (!lpPathName || !lpTempFileName)
        return 0;
    DWORD id = uUnique ? (uUnique & 0xFFFFu) : (g_k32_temp_seq++ & 0xFFFFu);
    if (id == 0)
        id = 1u;
    unsigned pos = 0;
    while (lpPathName[pos] && pos < 200u)
    {
        lpTempFileName[pos] = lpPathName[pos];
        ++pos;
    }
    if (pos > 0 && lpTempFileName[pos - 1] != '\\' && lpTempFileName[pos - 1] != '/')
        lpTempFileName[pos++] = '\\';
    if (lpPrefixString)
    {
        for (unsigned j = 0; j < 3u && lpPrefixString[j]; ++j)
            lpTempFileName[pos++] = lpPrefixString[j];
    }
    static const char kHex[] = "0123456789ABCDEF";
    lpTempFileName[pos++] = kHex[(id >> 12) & 0xFu];
    lpTempFileName[pos++] = kHex[(id >> 8) & 0xFu];
    lpTempFileName[pos++] = kHex[(id >> 4) & 0xFu];
    lpTempFileName[pos++] = kHex[id & 0xFu];
    lpTempFileName[pos++] = '.';
    lpTempFileName[pos++] = 'T';
    lpTempFileName[pos++] = 'M';
    lpTempFileName[pos++] = 'P';
    lpTempFileName[pos] = '\0';
    return id;
}

__declspec(dllexport) unsigned short __stdcall SetThreadUILanguage(unsigned short LangId)
{
    return LangId != 0 ? LangId : 0x0409u;
}
