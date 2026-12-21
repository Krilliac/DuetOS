// Host ASan+UBSan tests for kernel32!ReadDirectoryChangesW (triage-B U14).
// Drives the exact kernel32_read_directory_changes_core header used by
// userland/libs/kernel32/kernel32_io.c.

#include "host_test_helper.h"

#include "kernel32_dir_notify.h"
#include "subsystems/win32/dir_notify_match.h"

#include <cstdint>
#include <cstring>

namespace
{

struct MockNotifyState
{
    unsigned long long last_handle = 0;
    unsigned int last_filter = 0;
    int last_subtree = -1;
    void* last_buf = nullptr;
    unsigned int last_len = 0;
    long long next_rv = 24;
    int notify_calls = 0;
    unsigned long long signalled_event = 0;
    int event_set_calls = 0;
    unsigned int last_error = 0;
    int completion_calls = 0;
    unsigned int completion_err = 0xFFFFFFFFu;
    unsigned int completion_bytes = 0;
    void* completion_ov = nullptr;
};

MockNotifyState* g_completion_state = nullptr;

long long MockSysDirNotify(unsigned long long handle, unsigned int filter, int watch_subtree, void* buf,
                           unsigned int buf_len, void* ctx)
{
    auto* st = static_cast<MockNotifyState*>(ctx);
    ++st->notify_calls;
    st->last_handle = handle;
    st->last_filter = filter;
    st->last_subtree = watch_subtree;
    st->last_buf = buf;
    st->last_len = buf_len;
    if (st->next_rv >= 12 && buf != nullptr && buf_len >= 12)
    {
        unsigned int hdr[3] = {0u, 1u /* FILE_ACTION_ADDED */, 12u};
        std::memcpy(buf, hdr, sizeof(hdr));
    }
    return st->next_rv;
}

void MockSysEventSet(unsigned long long ev, void* ctx)
{
    auto* st = static_cast<MockNotifyState*>(ctx);
    ++st->event_set_calls;
    st->signalled_event = ev;
}

void MockSetLastError(unsigned int err, void* ctx)
{
    auto* st = static_cast<MockNotifyState*>(ctx);
    st->last_error = err;
}

void MockCompletionRoutine(unsigned int err, unsigned int bytes, void* ov)
{
    if (g_completion_state != nullptr)
    {
        ++g_completion_state->completion_calls;
        g_completion_state->completion_err = err;
        g_completion_state->completion_bytes = bytes;
        g_completion_state->completion_ov = ov;
    }
}

Kernel32DirNotifyOps MakeOps(MockNotifyState* st)
{
    return Kernel32DirNotifyOps{&MockSysDirNotify, &MockSysEventSet, &MockSetLastError, st};
}

void TestParameterValidation()
{
    MockNotifyState st{};
    const auto ops = MakeOps(&st);
    alignas(4) unsigned char buf[64] = {};
    unsigned int bytes = 99u;

    // Invalid handles fail closed without issuing SYS_DIR_NOTIFY.
    EXPECT_EQ(kernel32_read_directory_changes_core(0ULL, buf, sizeof(buf), 1, 0x1u, &bytes, nullptr, nullptr, &ops), 0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);
    EXPECT_EQ(kernel32_read_directory_changes_core(0xFFFFFFFFFFFFFFFFULL, buf, sizeof(buf), 1, 0x1u, &bytes, nullptr,
                                                   nullptr, &ops),
              0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);

    // Null buffer, zero filter, zero length, misaligned buffer, or neither
    // lpBytesReturned nor lpOverlapped -> ERROR_INVALID_PARAMETER.
    EXPECT_EQ(
        kernel32_read_directory_changes_core(0xA00ULL, nullptr, sizeof(buf), 0, 0x1u, &bytes, nullptr, nullptr, &ops),
        0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);
    EXPECT_EQ(kernel32_read_directory_changes_core(0xA00ULL, buf, sizeof(buf), 0, 0u, &bytes, nullptr, nullptr, &ops),
              0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);
    EXPECT_EQ(kernel32_read_directory_changes_core(0xA00ULL, buf + 1, 32u, 0, 0x1u, &bytes, nullptr, nullptr, &ops), 0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);
    EXPECT_EQ(
        kernel32_read_directory_changes_core(0xA00ULL, buf, sizeof(buf), 0, 0x1u, nullptr, nullptr, nullptr, &ops), 0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_PARAMETER);

    // Buffer smaller than minimum FILE_NOTIFY_INFORMATION (24 B) -> ERROR_INSUFFICIENT_BUFFER.
    EXPECT_EQ(kernel32_read_directory_changes_core(0xA00ULL, buf, 16u, 0, 0x1u, &bytes, nullptr, nullptr, &ops), 0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INSUFFICIENT_BUFFER);
    EXPECT_EQ(st.notify_calls, 0);
}

void TestSynchronousAndErrorPaths()
{
    MockNotifyState st{};
    st.next_rv = 28;
    const auto ops = MakeOps(&st);
    alignas(4) unsigned char buf[64] = {};
    unsigned int bytes = 0u;

    EXPECT_EQ(
        kernel32_read_directory_changes_core(0xA01ULL, buf, sizeof(buf), 1, 0x17u, &bytes, nullptr, nullptr, &ops), 1);
    EXPECT_EQ(st.notify_calls, 1);
    EXPECT_EQ(st.last_handle, 0xA01ULL);
    EXPECT_EQ(st.last_filter, 0x17u);
    EXPECT_EQ(st.last_subtree, 1);
    EXPECT_EQ(st.last_buf, buf);
    EXPECT_EQ(st.last_len, static_cast<unsigned int>(sizeof(buf)));
    EXPECT_EQ(bytes, 28u);

    // Kernel error (-1) returns FALSE with ERROR_INVALID_HANDLE and leaves
    // *lpBytesReturned untouched.
    st.next_rv = -1;
    bytes = 0x55u;
    EXPECT_EQ(kernel32_read_directory_changes_core(0xA01ULL, buf, sizeof(buf), 0, 0x1u, &bytes, nullptr, nullptr, &ops),
              0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);
    EXPECT_EQ(bytes, 0x55u);

    // Bogus kernel return > nBufferLength fails closed.
    st.next_rv = 128;
    EXPECT_EQ(kernel32_read_directory_changes_core(0xA01ULL, buf, sizeof(buf), 0, 0x1u, &bytes, nullptr, nullptr, &ops),
              0);
    EXPECT_EQ(st.last_error, KERNEL32_DIR_NOTIFY_ERR_INVALID_HANDLE);
}

void TestOverlappedEventAndCompletionRoutine()
{
    // 1. Overlapped without completion routine signals hEvent UNMASKED,
    // preserving bit 0 for odd-slot DuetOS KEvent handles (e.g. 0x1301, 0x1303).
    {
        MockNotifyState st{};
        st.next_rv = 36;
        const auto ops = MakeOps(&st);
        alignas(4) unsigned char buf[64] = {};
        alignas(8) unsigned char ov[32] = {};

        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL, 0x103ULL);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH, 0ULL);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_HEVENT, 0x1301ULL);

        EXPECT_EQ(kernel32_read_directory_changes_core(0xA02ULL, buf, sizeof(buf), 0, 0x3u, nullptr, ov, nullptr, &ops),
                  1);
        EXPECT_EQ(kernel32_dir_read_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL), 0ULL);
        EXPECT_EQ(kernel32_dir_read_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH), 36ULL);
        EXPECT_EQ(st.event_set_calls, 1);
        EXPECT_EQ(st.signalled_event, 0x1301ULL);
        EXPECT_EQ(st.completion_calls, 0);

        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_HEVENT, 0x1303ULL);
        EXPECT_EQ(kernel32_read_directory_changes_core(0xA02ULL, buf, sizeof(buf), 0, 0x3u, nullptr, ov, nullptr, &ops),
                  1);
        EXPECT_EQ(st.event_set_calls, 2);
        EXPECT_EQ(st.signalled_event, 0x1303ULL);
    }

    // 2. When lpCompletionRoutine is supplied, hEvent is caller-owned context
    // and MUST NOT be passed to SYS_EVENT_SET; only the completion routine runs.
    {
        MockNotifyState st{};
        st.next_rv = 40;
        g_completion_state = &st;
        const auto ops = MakeOps(&st);
        alignas(4) unsigned char buf[64] = {};
        alignas(8) unsigned char ov[32] = {};

        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL, 0x103ULL);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH, 0ULL);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_HEVENT, 0x1301ULL);

        EXPECT_EQ(kernel32_read_directory_changes_core(0xA02ULL, buf, sizeof(buf), 0, 0x3u, nullptr, ov,
                                                       &MockCompletionRoutine, &ops),
                  1);
        EXPECT_EQ(kernel32_dir_read_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL), 0ULL);
        EXPECT_EQ(kernel32_dir_read_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH), 40ULL);
        EXPECT_EQ(st.event_set_calls, 0);
        EXPECT_EQ(st.signalled_event, 0ULL);
        EXPECT_EQ(st.completion_calls, 1);
        EXPECT_EQ(st.completion_err, 0u);
        EXPECT_EQ(st.completion_bytes, 40u);
        EXPECT_EQ(st.completion_ov, ov);
        g_completion_state = nullptr;
    }
}

void TestDirNotifyPathMatching()
{
    using duetos::subsystems::win32::Win32DirNotifyMatchEvent;
    char rel[64] = {};

    // Non-recursive watch matches immediate children of watched directory.
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs", "/logs/new.txt", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "new.txt"), 0);

    // Trailing slash on watched path behaves identically.
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs/", "/logs/new.txt", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "new.txt"), 0);

    // Non-recursive watch rejects depth >= 2 descendants.
    EXPECT_FALSE(Win32DirNotifyMatchEvent("/logs", "/logs/sub/new.txt", false, rel, sizeof(rel)));

    // Recursive watch matches depth 1 and depth >= 2 with Win32 '\\' separators.
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs", "/logs/new.txt", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "new.txt"), 0);
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs", "/logs/sub/new.txt", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "sub\\new.txt"), 0);
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs", "/logs/a/b/c.bin", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "a\\b\\c.bin"), 0);

    // Prefix collisions are strictly rejected for both modes.
    EXPECT_FALSE(Win32DirNotifyMatchEvent("/logs", "/logs2/new.txt", false, rel, sizeof(rel)));
    EXPECT_FALSE(Win32DirNotifyMatchEvent("/logs", "/logs2/new.txt", true, rel, sizeof(rel)));

    // Root "/" watch handles immediate children vs subtree descendants.
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/", "/top.txt", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "top.txt"), 0);
    EXPECT_FALSE(Win32DirNotifyMatchEvent("/", "/dir/deep.txt", false, rel, sizeof(rel)));
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/", "/dir/deep.txt", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "dir\\deep.txt"), 0);

    // Exact self-path match remains supported.
    EXPECT_TRUE(Win32DirNotifyMatchEvent("/logs", "/logs", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "logs"), 0);

    // Real FAT32 subdirectory watches store relative watch_path without leading
    // '/' (StripDiskPrefix("/disk/0/logs") -> "logs") while FsWatch publishes
    // leading-'/' backend paths ("/logs/new.txt").
    EXPECT_TRUE(Win32DirNotifyMatchEvent("logs", "/logs/new.txt", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "new.txt"), 0);
    EXPECT_FALSE(Win32DirNotifyMatchEvent("logs", "/logs/sub/new.txt", false, rel, sizeof(rel)));
    EXPECT_TRUE(Win32DirNotifyMatchEvent("logs", "/logs/sub/new.txt", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "sub\\new.txt"), 0);
    EXPECT_TRUE(Win32DirNotifyMatchEvent("logs/sub", "/logs/sub/deep/a.txt", true, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "deep\\a.txt"), 0);
    EXPECT_FALSE(Win32DirNotifyMatchEvent("logs", "/logs2/new.txt", false, rel, sizeof(rel)));
    EXPECT_FALSE(Win32DirNotifyMatchEvent("logs", "/logs2/new.txt", true, rel, sizeof(rel)));
    EXPECT_TRUE(Win32DirNotifyMatchEvent("logs", "/logs", false, rel, sizeof(rel)));
    EXPECT_EQ(std::strcmp(rel, "logs"), 0);

    // Cross-volume isolation: FAT32 watch on volume 0 must reject FAT32 volume 1
    // and Ramfs events, while accepting volume 0 and legacy unknown-backend events.
    using duetos::subsystems::win32::Win32DirNotifyVolumeMatches;
    constexpr unsigned kFat32Backend = 2u;
    constexpr unsigned kRamfsBackend = 1u;
    EXPECT_TRUE(Win32DirNotifyVolumeMatches(true, 0u, kFat32Backend, 0u, kFat32Backend));
    EXPECT_FALSE(Win32DirNotifyVolumeMatches(true, 0u, kFat32Backend, 1u, kFat32Backend));
    EXPECT_FALSE(Win32DirNotifyVolumeMatches(true, 0u, kRamfsBackend, 0u, kFat32Backend));
    EXPECT_TRUE(Win32DirNotifyVolumeMatches(true, 0u, 0u /* unknown */, 0u, kFat32Backend));
    // Non-FAT32 (Ramfs) watch rejects FAT32 volume events and accepts Ramfs/unknown.
    EXPECT_FALSE(Win32DirNotifyVolumeMatches(false, 0u, kFat32Backend, 0u, kFat32Backend));
    EXPECT_TRUE(Win32DirNotifyVolumeMatches(false, 0u, kRamfsBackend, 0u, kFat32Backend));
    EXPECT_TRUE(Win32DirNotifyVolumeMatches(false, 0u, 0u /* unknown */, 0u, kFat32Backend));
}

void TestUnmaskOverlappedEventAndPendingWait()
{
    // Genuine DuetOS 0x300-band KEvent handles (low tag 0x301..0x33F, non-zero
    // generation in bits 12..30) must keep bit 0 intact so odd slots (1, 3, ...)
    // are never corrupted to 0x1300 or cross-routed to slot - 1 (0x1302).
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x1301ULL), 0x1301ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x1302ULL), 0x1302ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x1303ULL), 0x1303ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x233FULL), 0x233FULL);

    // Non-KEvent / synthetic handles still clear low IOCP-suppression bit 0.
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x401ULL), 0x400ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x1300ULL), 0x1300ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x1341ULL), 0x1340ULL);
    EXPECT_EQ(kernel32_unmask_overlapped_event(0x0ULL), 0x0ULL);

    // Simulate STATUS_PENDING GetOverlappedResult(hDir, &ov, &bytes, TRUE)
    // extracting OVERLAPPED::hEvent through kernel32_unmask_overlapped_event
    // before calling WaitForSingleObjectEx on odd-slot KEvents 0x1301 / 0x1303.
    const unsigned long long odd_events[2] = {0x1301ULL, 0x1303ULL};
    for (unsigned long long expected_ev : odd_events)
    {
        alignas(8) unsigned char ov[32] = {};
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL, 0x103ULL /* STATUS_PENDING */);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_INTERNAL_HIGH, 0ULL);
        kernel32_dir_write_u64(ov, KERNEL32_DIR_OV_OFF_HEVENT, expected_ev);

        const unsigned long long wait_ev =
            kernel32_unmask_overlapped_event(kernel32_dir_read_u64(ov, KERNEL32_DIR_OV_OFF_HEVENT));
        EXPECT_EQ(wait_ev, expected_ev);
        // Must stay inside DuetOS valid KEvent band (low_tag > 0x300), never 0x1300 or slot - 1.
        EXPECT_TRUE((wait_ev & 0xFFFULL) > 0x300ULL && (wait_ev & 0xFFFULL) < 0x340ULL);
    }
}

} // namespace

int main()
{
    TestParameterValidation();
    TestSynchronousAndErrorPaths();
    TestOverlappedEventAndCompletionRoutine();
    TestDirNotifyPathMatching();
    TestUnmaskOverlappedEventAndPendingWait();
    return duetos_host_test::finish_main("kernel32_read_dir_changes");
}
