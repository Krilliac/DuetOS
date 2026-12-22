// Wave 3 lane w3s-b3: memfd_create argument handling and the initial memfd
// size, compiled verbatim from kernel/subsystems/linux/extra_syscalls.cpp via
// host_kernel_function:
//   - MemfdCreateFlagsError  unknown MFD_* bits used to be accepted and passed
//                            to the OFD as O_* status flags (MFD_CLOEXEC read
//                            back as O_WRONLY from F_GETFL).
//   - MemfdCopyUserName      a 32-byte name copy failed every name of 32+
//                            characters with -ENAMETOOLONG; Linux accepts up
//                            to 249 and fails longer names with -EINVAL.
//   - MemfdAlloc             a fresh memfd published size_bytes = 4096, so
//                            fstat reported 4096 and read() returned a page of
//                            zeros nobody wrote; Linux gives st_size 0.
//
// mm (user string copy, frames, heap) and the spinlock are host fakes; the
// Memfd record and pool mirror the anonymous-namespace definitions in
// extra_syscalls.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/linux/memfd_seal_rules.h"
#include "subsystems/linux/syscall_internal.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace
{
using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

int g_failures = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr u32 kFakeFrames = 4;
constexpr duetos::mm::PhysAddr kFakeFrameBase = 0x100000;
alignas(4096) u8 g_frame_bytes[kFakeFrames][4096];
bool g_frame_used[kFakeFrames] = {};
u32 g_reap_calls = 0;
std::string g_log; // every byte sent to COM1 or to the kernel log
duetos::core::Process g_proc{};
duetos::ipc::KFile g_kfile{};
duetos::u8 g_bound_state = 0;

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_log += s;
}
void SerialWriteHex(u64)
{
    g_log += "<hex>";
}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return &g_proc;
}
void LogWith2Values(LogLevel, const char*, const char* message, const char*, u64, const char*, u64)
{
    g_log += message;
}
bool LinuxFdPrepare(LinuxFdPrepared*, const Process::LinuxFd& payload, ipc::KObject*, u32)
{
    g_bound_state = payload.state;
    return true;
}
void LinuxFdPreparedRelease(LinuxFdPrepared*) {}
i32 LinuxFdBindLowest(Process*, u32 lo, LinuxFdPrepared*, bool, LinuxFdAcquired*)
{
    return static_cast<i32>(lo);
}
} // namespace duetos::core

namespace duetos::ipc
{
core::Result<KFile*> KFileCreate(KFileKind, u32, KFilePoolRelease, void*, u32)
{
    return core::Result<KFile*>(&g_kfile);
}
void KObjectRelease(KObject*) {}
} // namespace duetos::ipc

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* kernel_dst, u64 dst_cap, const void* user_src)
{
    if (kernel_dst == nullptr || dst_cap == 0 || user_src == nullptr)
        return {UserStringCopyStatus::BadArgument, 0};
    const char* src = static_cast<const char*>(user_src);
    for (u64 i = 0; i < dst_cap; ++i)
    {
        kernel_dst[i] = src[i];
        if (src[i] == '\0')
            return {UserStringCopyStatus::Ok, i};
    }
    kernel_dst[dst_cap - 1] = '\0';
    return {UserStringCopyStatus::NoTerminator, dst_cap};
}

void* KMalloc(u64 bytes)
{
    return std::malloc(bytes);
}
void KFree(void* ptr)
{
    std::free(ptr);
}

core::Result<PhysAddr> AllocateFrame()
{
    for (u32 i = 0; i < kFakeFrames; ++i)
    {
        if (!g_frame_used[i])
        {
            g_frame_used[i] = true;
            std::memset(g_frame_bytes[i], 0xA5, sizeof(g_frame_bytes[i])); // stale contents
            return core::Result<PhysAddr>(kFakeFrameBase + PhysAddr(i) * 4096);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    g_frame_used[(frame - kFakeFrameBase) / 4096] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    return g_frame_bytes[(phys - kFakeFrameBase) / 4096];
}
} // namespace duetos::mm

namespace duetos::subsystems::linux::internal
{
namespace
{
constexpr u32 kMemfdPoolCap = 2;
constexpr u32 kMemfdMaxPages = 1024;
constexpr u64 kPage = 4096ull;

struct Memfd
{
    bool in_use;
    u8 _pad[3];
    u32 refs;
    u32 page_count;
    u32 map_count;
    u32 seals;
    u32 maywrite_maps;
    u64 size_bytes;
    mm::PhysAddr* frames;
    char name[32];
};

Memfd g_memfd_pool[kMemfdPoolCap];
sync::SpinLock g_memfd_lock{};

void MemfdReapExitedOwners()
{
    ++g_reap_calls;
}

#include "lmc_memfd_create_flags_error.inc"
#include "lmc_memfd_copy_user_name.inc"
#include "lmc_memfd_alloc.inc"
} // namespace
void MemfdRelease(u32 idx)
{
    g_memfd_pool[idx].in_use = false;
}
void MemfdAllowSealing(u32) {}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-conversion" // the hosted build is stricter than the kernel's
#endif
#include "lmc_do_memfd_create.inc"
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
} // namespace duetos::subsystems::linux::internal

namespace
{
using namespace duetos::subsystems::linux::internal;

void TestFlags()
{
    CHECK(MemfdCreateFlagsError(0) == 0);
    CHECK(MemfdCreateFlagsError(0x1) == 0);                   // MFD_CLOEXEC
    CHECK(MemfdCreateFlagsError(0x2) == 0);                   // MFD_ALLOW_SEALING
    CHECK(MemfdCreateFlagsError(0x3) == 0);                   // both
    CHECK(MemfdCreateFlagsError(0xFFFFFFFF00000001ull) == 0); // unsigned int arg: upper half ignored
    CHECK(MemfdCreateFlagsError(0x20) == kEINVAL);            // unknown bit
    CHECK(MemfdCreateFlagsError(0x80000000u) == kEINVAL);     // unknown bit
    CHECK(MemfdCreateFlagsError(0x400) == kEINVAL);           // O_APPEND is not an MFD_* flag
    CHECK(MemfdCreateFlagsError(0x18) == kEINVAL);            // MFD_EXEC | MFD_NOEXEC_SEAL
    CHECK(MemfdCreateFlagsError(0x4) == kEINVAL);             // MFD_HUGETLB: no hugetlbfs
    CHECK(MemfdCreateFlagsError(0x8) == kEINVAL);             // MFD_NOEXEC_SEAL: no exec seals
    CHECK(MemfdCreateFlagsError(0x10) == kEINVAL);            // MFD_EXEC: no exec-mode tracking
}

void TestNames()
{
    char out[32];

    std::memset(out, 'x', sizeof(out));
    CHECK(MemfdCopyUserName(0, out, sizeof(out)) == 0 && out[0] == '\0');

    CHECK(MemfdCopyUserName(reinterpret_cast<u64>("synx"), out, sizeof(out)) == 0);
    CHECK(std::strcmp(out, "synx") == 0);

    // 40 characters: valid on Linux, used to fail with -ENAMETOOLONG.
    const char* forty = "wayland-shm-buffer-0123456789abcdefghijk";
    CHECK(std::strlen(forty) == 40);
    CHECK(MemfdCopyUserName(reinterpret_cast<u64>(forty), out, sizeof(out)) == 0);
    CHECK(std::strlen(out) == 31 && std::strncmp(out, forty, 31) == 0);

    char name249[250];
    std::memset(name249, 'n', 249);
    name249[249] = '\0';
    CHECK(MemfdCopyUserName(reinterpret_cast<u64>(name249), out, sizeof(out)) == 0);
    CHECK(std::strlen(out) == 31);

    char name250[251];
    std::memset(name250, 'n', 250);
    name250[250] = '\0';
    CHECK(MemfdCopyUserName(reinterpret_cast<u64>(name250), out, sizeof(out)) == kEINVAL); // > MFD_NAME_MAX_LEN

    CHECK(MemfdCopyUserName(reinterpret_cast<u64>("a"), nullptr, 8) == kEINVAL);
}

void TestFreshMemfdIsEmpty()
{
    const i32 idx = MemfdAlloc("fresh", 1);
    CHECK(idx >= 0);
    if (idx < 0)
        return;
    const Memfd& m = g_memfd_pool[idx];
    CHECK(m.in_use && m.refs == 1);
    CHECK(m.page_count == 1 && m.frames != nullptr);
    CHECK(m.size_bytes == 0); // RED before the fix: 4096
    CHECK(std::strcmp(m.name, "fresh") == 0);
    // The backing page is zero-filled even though the frame held stale data.
    const u8* page = static_cast<const u8*>(duetos::mm::PhysToVirt(m.frames[0]));
    bool zero = true;
    for (u32 i = 0; i < 4096; ++i)
        zero = zero && page[i] == 0;
    CHECK(zero);
    CHECK(g_reap_calls == 1);
}

// The name is the caller's bytes. Printed on COM1 it let a program without
// kCapSerialConsole write its own kernel log lines (LinuxTtySerialWriteAllowed
// is the rule for every Linux path that sends guest bytes there).
void TestNameNeverReachesTheLog()
{
    CHECK(DoMemfdCreate(reinterpret_cast<u64>("x\n[E] forged"), 0) == 3);
    CHECK(g_bound_state == 14);
    CHECK(g_log.find("forged") == std::string::npos);
}

} // namespace

int main()
{
    TestFlags();
    TestNames();
    TestFreshMemfdIsEmpty();
    TestNameNeverReachesTheLog();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_linux_memfd_create_w3sb3: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_linux_memfd_create_w3sb3: all checks passed\n");
    return 0;
}
