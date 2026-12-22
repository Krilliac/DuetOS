// The Win32 memory-status functions report what the kernel reports (MEM-06).
// The exported functions are lifted verbatim out of the 64-bit and the 32-bit
// kernel32; only the syscall wrapper under them is supplied here. Both used to
// answer with fixed sizes (4 GiB, 512 MiB, 1 GiB, 8 GiB), so a program on a
// small machine sized its caches from memory that does not exist.

#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
#include <initializer_list>

#define __declspec(x)
#define __stdcall
#define ERROR_INVALID_PARAMETER 87u

namespace
{
using BOOL = int;
using DWORD = std::uint32_t;
using ULONGLONG = unsigned long long;

constexpr ULONGLONG kMiB = 1024ULL * 1024ULL;
constexpr ULONGLONG kGiB = 1024ULL * kMiB;

struct MemoryStatusEx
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
};
static_assert(sizeof(MemoryStatusEx) == 64);

// What the kernel answers, and what it saw.
struct FakeKernel
{
    MemoryStatusEx status{};
    ULONGLONG installed_pages = 0;
    bool fail = false;
    int calls = 0;
} g_kernel;

DWORD g_last_error = 0;
void SetLastError(DWORD e)
{
    g_last_error = e;
}

void SetMachine(ULONGLONG total, ULONGLONG avail, ULONGLONG installed)
{
    constexpr ULONGLONG kUser64 = 1ULL << 47;
    g_kernel = FakeKernel{};
    g_kernel.status.dwLength = 64;
    g_kernel.status.dwMemoryLoad = static_cast<DWORD>((total - avail) * 100 / total);
    g_kernel.status.ullTotalPhys = total;
    g_kernel.status.ullAvailPhys = avail;
    g_kernel.status.ullTotalPageFile = total;
    g_kernel.status.ullAvailPageFile = avail;
    g_kernel.status.ullTotalVirtual = kUser64;
    g_kernel.status.ullAvailVirtual = kUser64 - 10 * kMiB; // 10 MiB mapped
    g_kernel.installed_pages = installed / 4096;
    g_last_error = 0;
}

[[maybe_unused]] long long KernelMemStatus(void* out)
{
    ++g_kernel.calls;
    DWORD len = 0;
    std::memcpy(&len, out, sizeof(len));
    if (g_kernel.fail || len != 64)
    {
        return -1;
    }
    std::memcpy(out, &g_kernel.status, sizeof(g_kernel.status));
    return 0;
}

namespace k64
{
[[maybe_unused]] long long k32_sys_mem_status(void* status)
{
    return KernelMemStatus(status);
}
// The extended SystemPerformanceInfo: 104 bytes, then the installed pages.
[[maybe_unused]] long long k32_io_sys_performance_info(void* info, unsigned long long bytes)
{
    ++g_kernel.calls;
    if (g_kernel.fail || bytes != 112)
    {
        return -1;
    }
    std::memset(info, 0, 112);
    std::memcpy(static_cast<unsigned char*>(info) + 104, &g_kernel.installed_pages, 8);
    return 0;
}
#include "wms_ex64.inc"
#include "wms_installed64.inc"
} // namespace k64

namespace k32
{
using DUET32_MEMORYSTATUSEX = MemoryStatusEx;
[[maybe_unused]] int k32_32_sys_mem_status(DUET32_MEMORYSTATUSEX* status)
{
    return static_cast<int>(KernelMemStatus(status));
}
#include "wms_ex32.inc"
#include "wms_legacy32.inc"
} // namespace k32

template <typename Fn> void ExpectMatchesKernel(Fn fn)
{
    MemoryStatusEx ms{};
    ms.dwLength = 64;
    EXPECT_EQ(fn(&ms), 1);
    EXPECT_EQ(ms.dwLength, 64u);
    EXPECT_EQ(ms.dwMemoryLoad, g_kernel.status.dwMemoryLoad);
    EXPECT_EQ(ms.ullTotalPhys, g_kernel.status.ullTotalPhys);
    EXPECT_EQ(ms.ullAvailPhys, g_kernel.status.ullAvailPhys);
    EXPECT_EQ(ms.ullTotalPageFile, g_kernel.status.ullTotalPageFile);
    EXPECT_EQ(ms.ullAvailPageFile, g_kernel.status.ullAvailPageFile);
    EXPECT_EQ(ms.ullAvailExtendedVirtual, 0ULL);
}

template <typename Fn> void ExpectRejectsBadCalls(Fn fn)
{
    // Windows accepts exactly sizeof(MEMORYSTATUSEX), nothing smaller or larger.
    for (DWORD len : {0u, 32u, 63u, 65u, 128u})
    {
        MemoryStatusEx ms{};
        ms.dwLength = len;
        g_last_error = 0;
        EXPECT_EQ(fn(&ms), 0);
        EXPECT_EQ(g_last_error, 87u);
        EXPECT_EQ(ms.ullTotalPhys, 0ULL);
    }
    g_last_error = 0;
    EXPECT_EQ(fn(nullptr), 0);
    EXPECT_EQ(g_last_error, 87u);
}

void Test64()
{
    for (ULONGLONG mib : {512ULL, 1023ULL, 4095ULL, 32768ULL})
    {
        SetMachine(mib * kMiB, mib * kMiB / 2, mib * kMiB);
        ExpectMatchesKernel([](MemoryStatusEx* p) { return k64::GlobalMemoryStatusEx(p); });
    }
    ExpectRejectsBadCalls([](MemoryStatusEx* p) { return k64::GlobalMemoryStatusEx(p); });

    // Installed RAM may exceed what the kernel can use.
    SetMachine(1023 * kMiB, 700 * kMiB, 4095 * kMiB);
    unsigned long long kib = 0;
    EXPECT_EQ(k64::GetPhysicallyInstalledSystemMemory(&kib), 1);
    EXPECT_EQ(kib, 4095ULL * 1024ULL);
    EXPECT_EQ(k64::GetPhysicallyInstalledSystemMemory(nullptr), 0);
    EXPECT_EQ(g_last_error, 87u);
    g_kernel.fail = true;
    kib = 0;
    EXPECT_EQ(k64::GetPhysicallyInstalledSystemMemory(&kib), 0);
    EXPECT_EQ(kib, 0ULL);
}

void Test32()
{
    for (ULONGLONG mib : {512ULL, 1023ULL, 4095ULL, 32768ULL})
    {
        SetMachine(mib * kMiB, mib * kMiB / 2, mib * kMiB);
        ExpectMatchesKernel([](MemoryStatusEx* p) { return k32::GlobalMemoryStatusEx(p); });
        // A 32-bit program has 2 GiB of address space, whatever the kernel's
        // 64-bit figure says; the 10 MiB it has mapped still count.
        MemoryStatusEx ms{};
        ms.dwLength = 64;
        EXPECT_EQ(k32::GlobalMemoryStatusEx(&ms), 1);
        EXPECT_EQ(ms.ullTotalVirtual, 0x7FFE0000ULL);
        EXPECT_EQ(ms.ullAvailVirtual, 0x7FFE0000ULL - 10 * kMiB);
    }
    ExpectRejectsBadCalls([](MemoryStatusEx* p) { return k32::GlobalMemoryStatusEx(p); });

    // The old call has 32-bit fields: small machines exact, larger ones capped
    // at 2 GiB - 1 as Windows does for programs that are not large-address aware.
    SetMachine(512 * kMiB, 300 * kMiB, 512 * kMiB);
    DWORD old[8] = {};
    k32::GlobalMemoryStatus(old);
    EXPECT_EQ(old[0], 32u);
    EXPECT_EQ(old[1], g_kernel.status.dwMemoryLoad);
    EXPECT_EQ(old[2], static_cast<DWORD>(512 * kMiB));
    EXPECT_EQ(old[3], static_cast<DWORD>(300 * kMiB));
    EXPECT_EQ(old[4], static_cast<DWORD>(512 * kMiB));
    EXPECT_EQ(old[5], static_cast<DWORD>(300 * kMiB));
    EXPECT_EQ(old[6], 0x7FFE0000u);
    SetMachine(4 * kGiB, 3 * kGiB, 4 * kGiB);
    k32::GlobalMemoryStatus(old);
    EXPECT_EQ(old[2], 0x7FFFFFFFu);
    EXPECT_EQ(old[3], 0x7FFFFFFFu);
    k32::GlobalMemoryStatus(nullptr);
}

} // namespace

int main()
{
    Test64();
    Test32();
    return ::duetos_host_test::finish_main("win32_memory_status");
}
