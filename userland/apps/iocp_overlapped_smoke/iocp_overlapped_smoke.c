/*
 * iocp_overlapped_smoke — verify T7-03 file→IOCP binding +
 * OVERLAPPED-aware ReadFile/WriteFile completion routing.
 *
 *   1. Create a file, write a known byte pattern.
 *   2. Re-open the file, bind it to an IOCP via
 *      CreateIoCompletionPort(hFile, hExisting, key, ...).
 *   3. Issue a ReadFile with a non-NULL OVERLAPPED.
 *   4. Drain the IOCP via GetQueuedCompletionStatus and
 *      verify (key, OVERLAPPED*, bytes) match.
 *      Repeat with an hEvent: every event handle gets its packet,
 *      and only a handle tagged with bit 0 suppresses it.
 *   5. Exercise GetOverlappedResult / Ex success, pending,
 *      terminal-failure, and invalid-argument contracts.
 *
 * Acceptance for T7-03 ("a PE using overlapped file reads
 * receives completion through GetQueuedCompletionStatus") is
 * exactly what this smoke checks.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include "smoke_common.h"

#define TEST_STATUS_PENDING ((ULONG_PTR)0x00000103UL)
#define TEST_STATUS_UNSUCCESSFUL ((ULONG_PTR)0xC0000001UL)

#define TEST_KEY 0xCAFEBABEULL
#define TEST_PATH "/disk/0/IOCPOVL.BIN"
#define TEST_BYTES 32
#define LG_PATH "/disk/0/LGAPPEND.BIN"

/* One overlapped read that signals `event`, with bit 0 of hEvent set when
 * `tagged`. Win32: the event is signaled either way, and the completion
 * packet is posted only without the tag. */
static int ReadPostsPacket(HANDLE file, HANDLE iocp, HANDLE event, int tagged)
{
    char buf[TEST_BYTES];
    OVERLAPPED ov;
    DWORD got = 0;
    ULONG_PTR key = 0;
    OVERLAPPED* done = NULL;
    for (unsigned i = 0; i < sizeof(ov); ++i)
        ((unsigned char*)&ov)[i] = 0;
    ov.hEvent = (HANDLE)((ULONG_PTR)event | (tagged ? 1u : 0u));
    ResetEvent(event);
    if (!ReadFile(file, buf, TEST_BYTES, &got, &ov) || WaitForSingleObject(event, 0) != WAIT_OBJECT_0)
        return 0;
    const BOOL packet = GetQueuedCompletionStatus(iocp, &got, &key, &done, 50);
    return tagged ? (!packet && done == NULL) : (packet && done == &ov && key == TEST_KEY);
}

#define TEST_EVENTS 8

/* Consecutive events use consecutive handle slots, odd and even. */
static void TestEventHandles(HANDLE file, HANDLE iocp)
{
    HANDLE events[TEST_EVENTS];
    int plain = 0;
    int tagged = 0;
    for (int i = 0; i < TEST_EVENTS; ++i)
        events[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < TEST_EVENTS; ++i)
    {
        plain += ReadPostsPacket(file, iocp, events[i], 0);
        tagged += ReadPostsPacket(file, iocp, events[i], 1);
    }
    for (int i = 0; i < TEST_EVENTS; ++i)
        CloseHandle(events[i]);
    SmokeOut("[iocp_overlapped] every hEvent posts      = ");
    SmokeExpect(plain == TEST_EVENTS, "PASS\r\n", "FAIL\r\n");
    SmokeOut("[iocp_overlapped] tagged hEvent only sets = ");
    SmokeExpect(tagged == TEST_EVENTS, "PASS\r\n", "FAIL\r\n");
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[iocp_overlapped] starting\r\n");

    /* 1. Write the test file. */
    HANDLE wf = CreateFileA(TEST_PATH, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (wf == INVALID_HANDLE_VALUE)
    {
        SmokeFail("[iocp_overlapped] CreateFileA(write) FAIL\r\n");
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    CloseHandle(wf);
    wf = CreateFileA(TEST_PATH, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (wf == INVALID_HANDLE_VALUE || GetLastError() != ERROR_ALREADY_EXISTS)
    {
        SmokeFail("[iocp_overlapped] CreateFileA(replace) FAIL\r\n");
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    char payload[TEST_BYTES];
    for (int i = 0; i < TEST_BYTES; ++i)
        payload[i] = (char)('A' + (i & 0x1F));
    DWORD wrote = 0;
    BOOL wr_ok = WriteFile(wf, payload, TEST_BYTES, &wrote, NULL);
    CloseHandle(wf);
    if (!wr_ok || wrote != TEST_BYTES)
    {
        SmokeFail("[iocp_overlapped] WriteFile FAIL\r\n");
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] WriteFile               = PASS\r\n");

    /* 2. Re-open + bind to a fresh IOCP. */
    HANDLE rf = CreateFileA(TEST_PATH, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (rf == INVALID_HANDLE_VALUE)
    {
        SmokeFail("[iocp_overlapped] CreateFileA(read) FAIL\r\n");
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    HANDLE iocp = CreateIoCompletionPort(rf, NULL, TEST_KEY, 1);
    if (iocp == NULL)
    {
        SmokeFail("[iocp_overlapped] CreateIoCompletionPort FAIL\r\n");
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] CreateIoCompletionPort  = PASS\r\n");

    /* 3. ReadFile with OVERLAPPED. */
    char buf[TEST_BYTES];
    OVERLAPPED ov;
    for (unsigned i = 0; i < sizeof(ov); ++i)
        ((unsigned char*)&ov)[i] = 0;
    ov.Offset = 0;
    ov.OffsetHigh = 0;
    DWORD rd = 0;
    BOOL rd_ok = ReadFile(rf, buf, TEST_BYTES, &rd, &ov);
    if (!rd_ok || rd != TEST_BYTES)
    {
        SmokeFail("[iocp_overlapped] ReadFile(OVERLAPPED) FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] ReadFile(OVERLAPPED)    = PASS\r\n");

    /* Verify payload round-trips byte-for-byte. */
    for (int i = 0; i < TEST_BYTES; ++i)
    {
        if (buf[i] != payload[i])
        {
            SmokeFail("[iocp_overlapped] payload mismatch FAIL\r\n");
            CloseHandle(iocp);
            CloseHandle(rf);
            SmokeFinish("ring3-iocp-overlapped-smoke");
        }
    }
    SmokeOut("[iocp_overlapped] payload round-trip      = PASS\r\n");

    /* 4. Drain the IOCP. */
    DWORD got_bytes = 0;
    ULONG_PTR got_key = 0;
    OVERLAPPED* got_ov = NULL;
    BOOL drained = GetQueuedCompletionStatus(iocp, &got_bytes, &got_key, &got_ov, 1000);
    if (!drained)
    {
        SmokeFail("[iocp_overlapped] GetQueuedCompletionStatus FAIL (no completion)\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    if (got_bytes != TEST_BYTES || got_key != TEST_KEY || got_ov != &ov)
    {
        SmokeFail("[iocp_overlapped] completion content mismatch FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] completion delivery     = PASS\r\n");

    /* OVERLAPPED.Internal / InternalHigh should also have been
     * stamped by the I/O. */
    if (ov.InternalHigh != TEST_BYTES)
    {
        SmokeFail("[iocp_overlapped] OVERLAPPED.InternalHigh mismatch FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] OVERLAPPED stamping     = PASS\r\n");

    /* 5. Completed operations surface their byte count through both
     * result APIs without clobbering an unrelated prior last-error. */
    DWORD result_bytes = 0xFFFFFFFFUL;
    SetLastError(0x2468UL);
    if (!GetOverlappedResult(rf, &ov, &result_bytes, FALSE) || result_bytes != TEST_BYTES || GetLastError() != 0x2468UL)
    {
        SmokeFail("[iocp_overlapped] GetOverlappedResult success FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }

    result_bytes = 0xFFFFFFFFUL;
    SetLastError(0x1357UL);
    if (!GetOverlappedResultEx(rf, &ov, &result_bytes, 0, FALSE) || result_bytes != TEST_BYTES ||
        GetLastError() != 0x1357UL)
    {
        SmokeFail("[iocp_overlapped] GetOverlappedResultEx success FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] result success semantics = PASS\r\n");

    OVERLAPPED pending;
    for (unsigned i = 0; i < sizeof(pending); ++i)
        ((unsigned char*)&pending)[i] = 0;
    pending.Internal = TEST_STATUS_PENDING;
    pending.InternalHigh = 0x1234UL;

    result_bytes = 0xA5A5A5A5UL;
    SetLastError(ERROR_SUCCESS);
    if (GetOverlappedResult(rf, &pending, &result_bytes, FALSE) || GetLastError() != ERROR_IO_INCOMPLETE ||
        result_bytes != 0xA5A5A5A5UL)
    {
        SmokeFail("[iocp_overlapped] GetOverlappedResult pending FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }

    result_bytes = 0x5A5A5A5AUL;
    SetLastError(ERROR_SUCCESS);
    if (GetOverlappedResultEx(rf, &pending, &result_bytes, 1, TRUE) || GetLastError() != ERROR_IO_INCOMPLETE ||
        result_bytes != 0x5A5A5A5AUL)
    {
        SmokeFail("[iocp_overlapped] GetOverlappedResultEx pending FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] result pending semantics = PASS\r\n");

    OVERLAPPED failed;
    for (unsigned i = 0; i < sizeof(failed); ++i)
        ((unsigned char*)&failed)[i] = 0;
    failed.Internal = TEST_STATUS_UNSUCCESSFUL;
    failed.InternalHigh = 7;
    result_bytes = 0;
    SetLastError(ERROR_SUCCESS);
    if (GetOverlappedResult(rf, &failed, &result_bytes, FALSE) || GetLastError() != ERROR_GEN_FAILURE ||
        result_bytes != 7)
    {
        SmokeFail("[iocp_overlapped] result terminal failure FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }

    result_bytes = 0x11223344UL;
    SetLastError(ERROR_SUCCESS);
    if (GetOverlappedResult(rf, NULL, &result_bytes, FALSE) || GetLastError() != ERROR_INVALID_PARAMETER ||
        result_bytes != 0x11223344UL)
    {
        SmokeFail("[iocp_overlapped] result invalid parameter FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }

    result_bytes = 0x55667788UL;
    SetLastError(ERROR_SUCCESS);
    if (GetOverlappedResult((HANDLE)(ULONG_PTR)0x7FFF0100UL, &ov, &result_bytes, FALSE) ||
        GetLastError() != ERROR_INVALID_HANDLE || result_bytes != 0x55667788UL)
    {
        SmokeFail("[iocp_overlapped] result invalid handle FAIL\r\n");
        CloseHandle(iocp);
        CloseHandle(rf);
        SmokeFinish("ring3-iocp-overlapped-smoke");
    }
    SmokeOut("[iocp_overlapped] result failure semantics = PASS\r\n");

    TestEventHandles(rf, iocp);

    /* LG-win32-userland-libs B11: an OVERLAPPED whose Offset and OffsetHigh
     * are both 0xFFFFFFFF is FILE_WRITE_TO_END_OF_FILE: the write appends at
     * EOF instead of landing at the cursor. The cursor is rewound to 0 first,
     * so a cursor write would overwrite the head of the file. */
    {
        const DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        HANDLE af = CreateFileA(LG_PATH, GENERIC_READ | GENERIC_WRITE, share_all, NULL, CREATE_ALWAYS, 0, NULL);
        DWORD aw = 0;
        LARGE_INTEGER asz;
        asz.QuadPart = -1;
        SmokeOut("[iocp_overlapped] append open             = ");
        SmokeExpect(af != INVALID_HANDLE_VALUE, "PASS\r\n", "FAIL\r\n");
        if (af != INVALID_HANDLE_VALUE)
        {
            SmokeOut("[iocp_overlapped] append seed write       = ");
            SmokeExpect(WriteFile(af, "0123456789", 10, &aw, NULL) && aw == 10 &&
                            SetFilePointer(af, 0, NULL, FILE_BEGIN) == 0,
                        "PASS\r\n", "FAIL\r\n");
            OVERLAPPED aov;
            for (unsigned i = 0; i < sizeof(aov); ++i)
                ((unsigned char*)&aov)[i] = 0;
            aov.Offset = 0xFFFFFFFFUL;
            aov.OffsetHigh = 0xFFFFFFFFUL;
            aw = 0;
            BOOL awr = WriteFile(af, "AB", 2, &aw, &aov);
            SmokeOut("[iocp_overlapped] append at EOF           = ");
            SmokeExpect(awr && aw == 2 && GetFileSizeEx(af, &asz) && asz.QuadPart == 12, "PASS\r\n", "FAIL\r\n");

            /* LG B12: CREATE_ALWAYS on an existing file truncates it in
             * place. The first handle (opened with FILE_SHARE_DELETE) must
             * observe the truncation; an unlink + create-new would leave it
             * attached to the old, still-12-byte object. */
            HANDLE bf = CreateFileA(LG_PATH, GENERIC_WRITE, share_all, NULL, CREATE_ALWAYS, 0, NULL);
            const DWORD b_err = GetLastError();
            asz.QuadPart = -1;
            SmokeOut("[iocp_overlapped] CREATE_ALWAYS in place  = ");
            SmokeExpect(bf != INVALID_HANDLE_VALUE && b_err == ERROR_ALREADY_EXISTS && GetFileSizeEx(af, &asz) &&
                            asz.QuadPart == 0,
                        "PASS\r\n", "FAIL\r\n");
            if (bf != INVALID_HANDLE_VALUE)
            {
                DWORD bw = 0;
                asz.QuadPart = -1;
                SmokeOut("[iocp_overlapped] in-place write visible  = ");
                SmokeExpect(WriteFile(bf, "Z", 1, &bw, NULL) && bw == 1 && GetFileSizeEx(af, &asz) && asz.QuadPart == 1,
                            "PASS\r\n", "FAIL\r\n");
                CloseHandle(bf);
            }
            CloseHandle(af);
        }
        (void)DeleteFileA(LG_PATH);
    }

    CloseHandle(iocp);
    CloseHandle(rf);
    SmokeFinish("ring3-iocp-overlapped-smoke");
}
