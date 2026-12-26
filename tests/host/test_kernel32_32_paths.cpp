// test_kernel32_32_paths.cpp — hosted unit test for the freestanding
// path / seek-resolution core of the i386 (PE32) kernel32 companion.
//
// Covers:
//   userland/libs/kernel32_32/kernel32_32_paths.h
//     (names become kernel paths in common/duet_win32_path.h: here only
//      that it compiles as C++ and follows the drives; every form of
//      name: test_k32_names.c and dp_win32_kernel32_32;
//      Duet32WideToAscii — the UTF-16 low-byte narrowing on the W
//      paths;
//      Duet32ResolveSeekTarget — the SetFilePointer move resolution)
//
// Why Duet32ResolveSeekTarget exists at all, and why it is worth
// pinning here: the 32-bit syscall ABI ZERO-extends its arguments
// (kernel/arch/x86_64/exceptions.S remaps ebx/ecx/edx into rdi/rsi/rdx
// verbatim, and the CPU zero-extended each 32-bit register write on
// the user side). A negative distance handed straight to
// SYS_FILE_SEEK would therefore reach the kernel as a huge positive
// u64 and land at EOF instead of before it. Every backwards move must
// be resolved to an absolute forward offset in the DLL, so the
// arithmetic below is load-bearing rather than incidental.
//
// The i386 return path exposes only signed eax for syscall errors.
// Targets above INT_MAX are therefore rejected instead of being
// mistaken for negative errno values.

#include "host_test_helper.h"

#include "../../userland/libs/kernel32_32/kernel32_32_paths.h"

using namespace duetos_host_test;

namespace
{

// The kernel path of a name, or "" when it is refused.
const char* path_of(const char* name)
{
    static char out[DUET_KERNEL_PATH_CAP];
    (void)duet_resolve_process_path(name, out, nullptr);
    return out;
}

// Sentinel returned by the helpers below when the move is rejected.
// No legal resolution produces it for the inputs used here.
constexpr unsigned long long kRejected = 0xFFFFFFFFULL;

// Convenience: resolve a move and return the offset handed to
// SYS_FILE_SEEK, or kRejected.
unsigned long long resolve(long long anchor, int distance, unsigned whence)
{
    unsigned long long out = 0;
    unsigned out_whence = 0;
    if (!Duet32ResolveSeekTarget(anchor, distance, whence, &out, &out_whence))
        return kRejected;
    return out;
}

// Same, but returns the whence the DLL will actually issue: a
// backwards move must be rewritten to FILE_BEGIN, a forward one must
// keep the caller's.
unsigned resolve_whence(long long anchor, int distance, unsigned whence)
{
    unsigned long long out = 0;
    unsigned out_whence = 0xFFFFu;
    if (!Duet32ResolveSeekTarget(anchor, distance, whence, &out, &out_whence))
        return 0xFFFFu;
    return out_whence;
}

} // namespace

int main()
{
    // Drives, separators and the current directory.
    EXPECT_STREQ(path_of("C:\\Foo/bar.txt"), "/disk/0/Foo/bar.txt");
    EXPECT_STREQ(path_of("d:\\Foo\\bar.txt"), "/disk/1/Foo/bar.txt");
    EXPECT_STREQ(path_of("x:/sub\\file.bin"), "/disk/0/sub/file.bin");
    EXPECT_STREQ(path_of("data\\cfg.ini"), "/disk/0/data/cfg.ini");
    EXPECT_STREQ(path_of("/etc/version"), "/disk/0/etc/version");
    EXPECT_STREQ(path_of("\\\\?\\GLOBALROOT\\etc\\version"), "/etc/version");
    EXPECT_STREQ(path_of("ab:\\x"), "");
    EXPECT_STREQ(path_of(""), "");
    EXPECT_STREQ(path_of(nullptr), "");

    // ---------------------------------------------------------------
    // Duet32WideToAscii — low-byte narrowing, NUL-terminated,
    // bounded.
    // ---------------------------------------------------------------
    {
        const unsigned short wide[] = {'/', 'e', 't', 'c', '/', 'v', 0};
        char out[16];
        EXPECT_EQ(Duet32WideToAscii(wide, out, static_cast<int>(sizeof(out))), 6);
        EXPECT_STREQ(out, "/etc/v");

        char tiny[4];
        // Too long for the buffer: refused, not truncated.
        EXPECT_EQ(Duet32WideToAscii(wide, tiny, static_cast<int>(sizeof(tiny))), 0);
        EXPECT_STREQ(tiny, "");
        char exact[7];
        EXPECT_EQ(Duet32WideToAscii(wide, exact, static_cast<int>(sizeof(exact))), 6);
        EXPECT_STREQ(exact, "/etc/v");

        EXPECT_EQ(Duet32WideToAscii(nullptr, out, static_cast<int>(sizeof(out))), 0);
    }

    // ---------------------------------------------------------------
    // Duet32ResolveSeekTarget — every move becomes an absolute
    // FILE_BEGIN offset so success stays distinguishable from errno.
    // ---------------------------------------------------------------
    EXPECT_EQ(resolve(0, 0, DUET32_FILE_BEGIN), 0ULL);
    EXPECT_EQ(resolve(0, 64, DUET32_FILE_BEGIN), 64ULL);
    EXPECT_EQ(resolve(100, 8, DUET32_FILE_CURRENT), 108ULL);
    EXPECT_EQ(resolve(100, 8, DUET32_FILE_END), 108ULL);
    EXPECT_EQ(resolve_whence(100, 8, DUET32_FILE_CURRENT), DUET32_FILE_BEGIN);
    EXPECT_EQ(resolve_whence(100, 8, DUET32_FILE_END), DUET32_FILE_BEGIN);

    // Backwards from EOF: the case pe32_rich exercises on target.
    EXPECT_EQ(resolve(25, -4, DUET32_FILE_END), 21ULL);
    EXPECT_EQ(resolve(25, -25, DUET32_FILE_END), 0ULL);
    // Backwards from the current cursor.
    EXPECT_EQ(resolve(10, -3, DUET32_FILE_CURRENT), 7ULL);
    // Every backwards move must be re-issued as an absolute
    // FILE_BEGIN seek — a relative one would be zero-extended by the
    // syscall ABI and land at EOF.
    EXPECT_EQ(resolve_whence(25, -4, DUET32_FILE_END), DUET32_FILE_BEGIN);
    EXPECT_EQ(resolve_whence(10, -3, DUET32_FILE_CURRENT), DUET32_FILE_BEGIN);

    // Win32 rejects a resulting position before byte zero.
    EXPECT_EQ(resolve(4, -100, DUET32_FILE_END), kRejected);
    EXPECT_EQ(resolve(0, -1, DUET32_FILE_CURRENT), kRejected);

    // A negative distance from FILE_BEGIN is invalid per Win32, and
    // must be rejected rather than clamped to 0 — a caller that asks
    // to seek before the start has a bug, and silently landing at 0
    // would hide it.
    EXPECT_EQ(resolve(0, -1, DUET32_FILE_BEGIN), kRejected);
    EXPECT_EQ(resolve(500, -1, DUET32_FILE_BEGIN), kRejected);

    // An unknown whence is rejected in both directions rather than
    // forwarded to the kernel.
    EXPECT_EQ(resolve(0, 4, 7u), kRejected);
    EXPECT_EQ(resolve(0, -4, 7u), kRejected);

    // INT_MIN must not overflow the resolution arithmetic: it is
    // widened to long long before the add, so a huge backwards move
    // rejects instead of wrapping positive.
    EXPECT_EQ(resolve(1024, -2147483647 - 1, DUET32_FILE_END), kRejected);

    // The largest forward move a 32-bit distance can express stays
    // positive after the (unsigned) conversion.
    EXPECT_EQ(resolve(0, 2147483647, DUET32_FILE_BEGIN), 2147483647ULL);
    EXPECT_EQ(resolve(1, 2147483647, DUET32_FILE_CURRENT), kRejected);
    EXPECT_EQ(resolve(0xFFFFFFFFLL, -1, DUET32_FILE_END), kRejected);

    // Null out-pointers are rejected, not dereferenced.
    {
        unsigned long long off = 0;
        unsigned wh = 0;
        EXPECT_TRUE(Duet32ResolveSeekTarget(0, 0, DUET32_FILE_BEGIN, nullptr, &wh) == 0);
        EXPECT_TRUE(Duet32ResolveSeekTarget(0, 0, DUET32_FILE_BEGIN, &off, nullptr) == 0);
    }

    // Duet32ComposeMoveDistance: without a high dword the low dword is a
    // SIGNED 32-bit move; with one, low is UNSIGNED and (high:low) is one i64.
    EXPECT_EQ(Duet32ComposeMoveDistance(-1, nullptr), -1LL);
    EXPECT_EQ(Duet32ComposeMoveDistance(-2147483647 - 1, nullptr), -2147483648LL);
    EXPECT_EQ(Duet32ComposeMoveDistance(2147483647, nullptr), 2147483647LL);
    {
        const int hi0 = 0;
        EXPECT_EQ(Duet32ComposeMoveDistance(-1, &hi0), 0xFFFFFFFFLL); // low is unsigned here
        const int hi1 = 1;
        EXPECT_EQ(Duet32ComposeMoveDistance(0, &hi1), 0x100000000LL);
        EXPECT_EQ(Duet32ComposeMoveDistance(0x10, &hi1), 0x100000010LL);
        const int hi_neg = -1;
        EXPECT_EQ(Duet32ComposeMoveDistance(-1, &hi_neg), -1LL); // 0xFFFFFFFF:FFFFFFFF
        EXPECT_EQ(Duet32ComposeMoveDistance(-2, &hi_neg), -2LL);
        EXPECT_EQ(Duet32ComposeMoveDistance(0, &hi_neg), -4294967296LL);
        const int hi_max = 0x7FFFFFFF;
        EXPECT_EQ(Duet32ComposeMoveDistance(-1, &hi_max), 0x7FFFFFFFFFFFFFFFLL);
    }

    // Duet32SplitSeekResult: SetFilePointer's return split.
    {
        unsigned lo = 0xAAAAAAAAu;
        int hi = 0x55;
        EXPECT_TRUE(Duet32SplitSeekResult(0x123456789ULL, 1, &lo, &hi) == 1);
        EXPECT_EQ(lo, 0x23456789u);
        EXPECT_EQ(hi, 1);
        EXPECT_TRUE(Duet32SplitSeekResult(0xFFFFFFFFULL, 0, &lo, &hi) == 1); // fits without high
        EXPECT_EQ(lo, 0xFFFFFFFFu);
        EXPECT_EQ(hi, 0);
        lo = 0xAAAAAAAAu;
        hi = 0x55;
        EXPECT_TRUE(Duet32SplitSeekResult(0x100000000ULL, 0, &lo, &hi) == 0); // >4 GiB, no high
        EXPECT_EQ(lo, 0xAAAAAAAAu);                                           // untouched on failure
        EXPECT_EQ(hi, 0x55);
        EXPECT_TRUE(Duet32SplitSeekResult(0xFFFFFFFF00000000ULL, 1, &lo, &hi) == 1);
        EXPECT_EQ(lo, 0u);
        EXPECT_EQ(hi, -1);
        EXPECT_TRUE(Duet32SplitSeekResult(1, 1, nullptr, &hi) == 0);
        EXPECT_TRUE(Duet32SplitSeekResult(1, 1, &lo, nullptr) == 0);
        // Round trip with the composer for a >4 GiB position.
        const int high_in = 2;
        const long long d = Duet32ComposeMoveDistance(0x1000, &high_in);
        EXPECT_TRUE(Duet32SplitSeekResult(static_cast<unsigned long long>(d), 1, &lo, &hi) == 1);
        EXPECT_EQ(lo, 0x1000u);
        EXPECT_EQ(hi, 2);
    }

    return finish_main("kernel32_32_paths");
}
