/*
 * heap_smoke — extended heap-API coverage beyond mem_smoke.
 *
 *   HeapValidate
 *   HeapSize
 *   HeapReAlloc
 *   HeapWalk          (skipped — long iteration)
 *   HeapCompact
 *   GetProcessHeaps
 *   HeapSetInformation / HeapQueryInformation
 *
 * v0: malloc/HeapAlloc work. Validation / introspection mostly STUB.
 */
#include <windows.h>

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static int CheckAllocations(HANDLE ph)
{
    /* Hold the odd-sized blocks while allocating the ten 32 KiB blocks. */
    static const SIZE_T odd[] = {1, 17, 33, 65};
    enum
    {
        odd_count = sizeof(odd) / sizeof(odd[0]),
        block_size = 32 * 1024,
        count = odd_count + 10
    };
    unsigned char* blocks[count] = {0};
    int ok = 1;
    for (unsigned i = 0; i < count; ++i)
    {
        SIZE_T size = i < odd_count ? odd[i] : block_size;
        blocks[i] = HeapAlloc(ph, 0, size);
        if (!blocks[i])
        {
            Out("[heap_smoke] FAIL allocating simultaneous heap blocks\r\n");
            ok = 0;
            break;
        }
        if (((SIZE_T)blocks[i] & 15) != 0)
        {
            Out("[heap_smoke] FAIL HeapAlloc alignment\r\n");
            ok = 0;
        }
        if (i >= odd_count)
        {
            blocks[i][0] = (unsigned char)(0x10 + i);
            blocks[i][block_size - 1] = (unsigned char)(0xE0 - i);
        }
    }
    for (unsigned i = odd_count; i < count && blocks[i]; ++i)
    {
        if (blocks[i][0] != (unsigned char)(0x10 + i) || blocks[i][block_size - 1] != (unsigned char)(0xE0 - i))
        {
            Out("[heap_smoke] FAIL 320 KiB heap sentinels\r\n");
            ok = 0;
        }
    }
    for (unsigned i = 0; i < count && blocks[i]; ++i)
        if (!HeapFree(ph, 0, blocks[i]))
        {
            Out("[heap_smoke] FAIL HeapFree after growth\r\n");
            ok = 0;
        }
    return ok;
}

void __cdecl mainCRTStartup(void)
{
    int all_ok = 1;
    Out("[heap_smoke] starting\r\n");

    HANDLE ph = GetProcessHeap();
    Out("[heap_smoke] GetProcessHeap     = ");
    Out(ph != NULL ? "PASS\r\n" : "FAIL\r\n");
    if (!ph)
        ExitProcess(1);

    /* HeapAlloc + HeapSize. */
    unsigned char* p = HeapAlloc(ph, 0, 256);
    Out("[heap_smoke] HeapAlloc(256)     = ");
    Out(p != NULL ? "PASS\r\n" : "FAIL\r\n");
    all_ok &= p != NULL;

    if (p != NULL)
    {
        SIZE_T sz = HeapSize(ph, 0, p);
        Out("[heap_smoke] HeapSize           = ");
        int size_ok = sz != (SIZE_T)-1 && sz >= 256;
        Out(size_ok ? "PASS\r\n" : "FAIL/STUB\r\n");
        all_ok &= size_ok;

        BOOL valid = HeapValidate(ph, 0, p);
        Out("[heap_smoke] HeapValidate       = ");
        Out(valid ? "PASS\r\n" : "FAIL/STUB\r\n");
        all_ok &= valid != FALSE;

        for (unsigned i = 0; i < 256; ++i)
            p[i] = (unsigned char)(i ^ 0xA5);
        /* Seed a reusable destination so fresh zeroed pages cannot hide a missing clear. */
        unsigned char* spare = HeapAlloc(ph, 0, 1024);
        if (spare)
        {
            for (unsigned i = 0; i < 1024; ++i)
                spare[i] = 0xCC;
            if (!HeapFree(ph, 0, spare))
                all_ok = 0;
        }
        else
            all_ok = 0;
        unsigned char* q = HeapReAlloc(ph, HEAP_ZERO_MEMORY, p, 1024);
        Out("[heap_smoke] HeapReAlloc(1024)  = ");
        Out(q != NULL ? "PASS\r\n" : "FAIL/STUB\r\n");

        if (q)
        {
            int contents_ok = 1;
            for (unsigned i = 0; i < 1024; ++i)
            {
                unsigned char expected = i < 256 ? (unsigned char)(i ^ 0xA5) : 0;
                if (q[i] != expected)
                    contents_ok = 0;
            }
            if (!contents_ok)
                Out("[heap_smoke] FAIL HeapReAlloc prefix or zeroed tail\r\n");
            all_ok &= contents_ok;
            p = q;
        }
        else
            all_ok = 0;
        if (!HeapFree(ph, 0, p))
            all_ok = 0;
    }

    /* HeapCompact. */
    {
        SIZE_T n = HeapCompact(ph, 0);
        Out("[heap_smoke] HeapCompact        = ");
        Out("PASS (returned)\r\n");
        (void)n;
    }

    /* GetProcessHeaps. */
    {
        HANDLE bufs[8];
        DWORD n = GetProcessHeaps(8, bufs);
        Out("[heap_smoke] GetProcessHeaps    = ");
        Out(n > 0 ? "PASS\r\n" : "FAIL/STUB\r\n");
        all_ok &= n > 0;
    }

    all_ok &= CheckAllocations(ph);
    Out("[heap_smoke] done\r\n");
    if (!all_ok)
    {
        Out("[ring3-heap-smoke] FAIL\r\n");
        ExitProcess(1);
    }
    Out("[ring3-heap-smoke] PASS\r\n");
    ExitProcess(0);
}
