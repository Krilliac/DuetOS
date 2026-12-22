/*
 * DuetOS - boot self-test and opt-in stress run of the kernel vector
 * sections. See kernel_simd_probe.h.
 *
 * Ownership: a stress pair owns the frame of the data page, which the user
 * address space only borrows, so that it outlives the process, and its heap
 * buffers. Both are returned once the user process and the blender are gone,
 * and leaked on a timeout, because a task may still use them.
 */

#include "arch/x86_64/kernel_simd_probe.h"

#include "acpi/acpi.h"
#include "arch/x86_64/fpu.h"
#include "arch/x86_64/kernel_simd.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "arch/x86_64/traps.h"
#include "arch/x86_64/usermode.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "cpu/critical.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "drivers/video/blend_bench.h"
#include "drivers/video/blend_math.h"
#include "fs/ramfs.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "util/string.h"

extern "C"
{
    // kernel_simd_probe_user.S (.rodata)
    extern const duetos::u8 kernel_simd_probe_user_start[];
    extern const duetos::u8 kernel_simd_probe_user_end[];
}

namespace duetos::arch
{

namespace
{

using drivers::video::BlendOver;

// Offsets in the standard XSAVE image (Intel SDM vol. 1, 13.4).
constexpr u32 kImageMxcsr = 0x18;
constexpr u32 kImageXmm = 160;
constexpr u32 kImageXstateBv = 512;
constexpr u32 kImageYmmHigh = 576;
constexpr u32 kVectorBytes = 256; // 16 registers, 16 bytes in each area

u64 VectorRow(KernelSimdLevel level, u32* dst, const u32* src, u64 count)
{
    return (level == KernelSimdLevel::Avx2) ? ::KernelSimdBlendRgbaAvx2(dst, src, count)
                                            : ::KernelSimdBlendRgbaSse2(dst, src, count);
}

const char* LevelName(KernelSimdLevel level)
{
    return (level == KernelSimdLevel::Avx2) ? "avx2" : (level == KernelSimdLevel::Sse2) ? "sse2" : "none";
}

struct alignas(64) StateImage
{
    u8 bytes[kKernelSimdSaveAreaBytes];
};

// A register image that no reset state and no other `seed` resembles. FCW
// 0x027F and MXCSR 0x3F80 differ from the reset values, so a section that
// reset the state instead of restoring it is noticed.
void BuildPattern(StateImage& image, u32 seed)
{
    const u64 mask = FpuXFeatureMask();
    const bool has_avx = (mask & (1ULL << 2)) != 0;
    memset(image.bytes, 0, sizeof(image.bytes));
    image.bytes[0] = 0x7F;
    image.bytes[1] = 0x02;
    image.bytes[kImageMxcsr] = 0x80;
    image.bytes[kImageMxcsr + 1] = 0x3F;
    if (mask != 0)
    {
        image.bytes[kImageXstateBv] = static_cast<u8>(mask & 0x7U);
    }
    for (u32 i = 0; i < kVectorBytes; ++i)
    {
        image.bytes[kImageXmm + i] = static_cast<u8>(0x11U + seed + i * 7U);
        image.bytes[kImageYmmHigh + i] = has_avx ? static_cast<u8>(0xC3U + seed + i * 13U) : u8{0};
    }
}

// First byte in which two images differ in a part the CPU saved, or -1.
i64 FirstDifference(const StateImage& a, const StateImage& b)
{
    const bool has_avx = (FpuXFeatureMask() & (1ULL << 2)) != 0;
    for (u32 i = 0; i < kVectorBytes; ++i)
    {
        if (a.bytes[kImageXmm + i] != b.bytes[kImageXmm + i])
        {
            return kImageXmm + i;
        }
        if (has_avx && a.bytes[kImageYmmHigh + i] != b.bytes[kImageYmmHigh + i])
        {
            return kImageYmmHigh + i;
        }
    }
    for (u32 i = 0; i < 2; ++i)
    {
        if (a.bytes[i] != b.bytes[i])
        {
            return i;
        }
        if (a.bytes[kImageMxcsr + i] != b.bytes[kImageMxcsr + i])
        {
            return kImageMxcsr + i;
        }
    }
    return -1;
}

// ---- boot self-test ---------------------------------------------------

constexpr u32 kSelfTestPixels = 61; // vector blocks and a tail at every level

constinit StateImage g_original = {};
constinit StateImage g_pattern = {};
constinit StateImage g_after = {};
constinit u32 g_selftest_dst[kSelfTestPixels] = {};
constinit u32 g_selftest_src[kSelfTestPixels] = {};
constinit u32 g_selftest_want[kSelfTestPixels] = {};

void SelfTestFail(const char* what, u64 value)
{
    {
        SerialLineGuard line;
        SerialWrite("[kernel-simd-selftest] FAIL ");
        SerialWrite(what);
        SerialWrite(" value=");
        SerialWriteHex(value);
        SerialWrite("\n");
    }
    KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x73640000ULL | (value & 0xFFFFULL));
}

} // namespace

void KernelSimdSelfTest()
{
    const u64 mask = FpuXFeatureMask();
    BuildPattern(g_pattern, 0);
    u64 want_dirty = 0;
    for (u32 i = 0; i < kSelfTestPixels; ++i)
    {
        g_selftest_dst[i] = (i * 0x00123457U) & 0x00FFFFFFU;
        g_selftest_src[i] = static_cast<u32>(i * 0x04A3B1C7ULL); // low half, without a u32 wrap
        const u8 a = static_cast<u8>(g_selftest_src[i] >> 24);
        g_selftest_want[i] = BlendOver(g_selftest_dst[i], g_selftest_src[i] & 0x00FFFFFFU, a);
        want_dirty += (a != 0) ? 1U : 0U;
    }

    KernelSimdLevel level = KernelSimdLevel::None;
    KernelSimdLevel nested = KernelSimdLevel::None;
    KernelSimdLevel in_irq = KernelSimdLevel::None;
    u32 nesting_inside = 0;
    u64 dirty = 0;
    {
        // The pattern stands in for a user program's registers; keep the task
        // on the CPU while its own state is parked in g_original.
        const cpu::CriticalGuard pin;
        ::FpuSaveXState(g_original.bytes, mask);
        ::FpuRestoreXState(g_pattern.bytes, mask);

        level = KernelSimdBegin();
        if (level != KernelSimdLevel::None)
        {
            nesting_inside = cpu::CriticalNesting();
            nested = KernelSimdBegin();
            dirty = VectorRow(level, g_selftest_dst, g_selftest_src, kSelfTestPixels);
            KernelSimdEnd();
        }
        ::FpuSaveXState(g_after.bytes, mask);
        ::FpuRestoreXState(g_original.bytes, mask);

        {
            const cpu::CurrentCpuPinned irqs_off;
            const u64 depth = HardIrqNestDepthRaw();
            HardIrqNestDepthSet(depth + 1);
            in_irq = KernelSimdBegin();
            HardIrqNestDepthSet(depth);
        }
    }

    if (level == KernelSimdLevel::None)
    {
        SelfTestFail("no section in task context", 0);
        return;
    }
    const i64 diff = FirstDifference(g_pattern, g_after);
    if (diff >= 0)
    {
        SelfTestFail("register state changed at image offset", static_cast<u64>(diff));
        return;
    }
    if (nested != KernelSimdLevel::None || in_irq != KernelSimdLevel::None)
    {
        SelfTestFail("section granted while nested / in an interrupt",
                     (static_cast<u64>(nested) << 8) | static_cast<u64>(in_irq));
        return;
    }
    if (nesting_inside != 2)
    {
        SelfTestFail("preemption not held off", nesting_inside);
        return;
    }
    if (dirty != want_dirty)
    {
        SelfTestFail("blended pixel count", dirty);
        return;
    }
    for (u32 i = 0; i < kSelfTestPixels; ++i)
    {
        if (g_selftest_dst[i] != g_selftest_want[i])
        {
            SelfTestFail("blended pixel differs from BlendOver at", i);
            return;
        }
    }
    SerialLineGuard line;
    SerialWrite("[kernel-simd-selftest] PASS (level=");
    SerialWrite(LevelName(level));
    SerialWrite(", registers restored, nested and irq sections refused)\n");
}

// ---- stress run ---------------------------------------------------------

namespace
{

constexpr u64 kCodeVa = 0x0000000000400000ULL;
constexpr u64 kDataVa = 0x0000000000600000ULL; // DATA_VA in the payload
constexpr u64 kFrameBudget = 16;
constexpr u64 kRunTicks = 200;      // 2 s at 100 Hz
constexpr u64 kTimeoutTicks = 1000; // 10 s
constexpr u64 kPollTicks = 5;
constexpr u32 kBlendPixels = 8192;
constexpr u32 kSectionsPerYield = 16;

// Qword indices in the shared data page; the payload has the byte offsets.
constexpr u32 kSlotStop = 0;
constexpr u32 kSlotAvx = 1;
constexpr u32 kSlotRounds = 2;
constexpr u32 kSlotErrors = 3;
constexpr u32 kSlotLastBad = 4;
constexpr u32 kPatternByteOffset = 256;

struct StressPair
{
    u32 cpu;
    mm::PhysAddr data_frame; // ours, borrowed by the user address space
    u64* data;               // its kernel alias
    u64 pid;
    u32* buffers; // dst, src, start, want: kBlendPixels each
    void* images_alloc;
    StateImage* images; // [0] what the blender keeps in its registers, [1] scratch
    u64 lost_state;     // rounds after which the registers had changed
    u64 sections;
    u64 wrong_pixels;
    bool pinned;
    bool stop;
    bool blender_done;
};

constinit StressPair g_pairs[acpi::kMaxCpus] = {};
constinit bool g_probe_started = false;

void ProbeFail(const char* what, u64 cpu, u64 value)
{
    {
        SerialLineGuard line;
        SerialWrite("[simd-probe] FAIL ");
        SerialWrite(what);
        SerialWrite(" cpu=");
        SerialWriteHex(cpu);
        SerialWrite(" value=");
        SerialWriteHex(value);
        SerialWrite("\n");
    }
    KBP_PROBE_V(debug::ProbeId::kBootSelftestFail, 0x73650000ULL | (cpu & 0xFFFFULL));
}

void PinToPairCpu(sched::Task* task, void* context)
{
    auto* pair = static_cast<StressPair*>(context);
    pair->pinned = sched::SchedSetAffinity(task, pair->cpu) && pair->pinned;
}

[[noreturn]] void UserTaskEntry(void*)
{
    if (sched::SchedPublishCurrentKernelStackTop() == 0)
    {
        core::Panic("arch/simd-probe", "probe task without a kernel stack");
    }
    EnterUserMode(kCodeVa, kDataVa + mm::kPageSize - 64);
}

// Blends the same input again and again, so any wrong pixel is either this
// CPU's vector registers changing inside a section or a broken row kernel.
// The task also keeps a pattern of its own in the registers across sections,
// interrupts and task switches: that is what a user program's registers go
// through when a system call of its task blends.
void BlenderEntry(void* arg)
{
    auto* pair = static_cast<StressPair*>(arg);
    u32* dst = pair->buffers;
    const u32* src = dst + kBlendPixels;
    const u32* start = src + kBlendPixels;
    const u32* want = start + kBlendPixels;
    const u64 mask = FpuXFeatureMask();
    ::FpuRestoreXState(pair->images[0].bytes, mask);
    while (!__atomic_load_n(&pair->stop, __ATOMIC_ACQUIRE))
    {
        for (u32 i = 0; i < kSectionsPerYield; ++i)
        {
            memcpy(dst, start, kBlendPixels * sizeof(u32));
            {
                const KernelSimdSection simd;
                if (simd.Level() == KernelSimdLevel::None)
                {
                    continue;
                }
                (void)VectorRow(simd.Level(), dst, src, kBlendPixels);
            }
            ++pair->sections;
            for (u32 p = 0; p < kBlendPixels; ++p)
            {
                pair->wrong_pixels += (dst[p] != want[p]) ? 1U : 0U;
            }
        }
        sched::SchedYield();
        ::FpuSaveXState(pair->images[1].bytes, mask);
        pair->lost_state += (FirstDifference(pair->images[0], pair->images[1]) >= 0) ? 1U : 0U;
    }
    __atomic_store_n(&pair->blender_done, true, __ATOMIC_RELEASE);
}

bool ZeroedFrame(mm::PhysAddr* out_frame, u8** out_direct)
{
    *out_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (*out_frame == mm::kNullFrame)
    {
        return false;
    }
    *out_direct = static_cast<u8*>(mm::PhysToVirt(*out_frame));
    memset(*out_direct, 0, mm::kPageSize);
    return true;
}

bool StartUserTask(StressPair& pair)
{
    const u64 code_len = static_cast<u64>(kernel_simd_probe_user_end - kernel_simd_probe_user_start);
    u8* data = nullptr;
    if (code_len > mm::kPageSize || !ZeroedFrame(&pair.data_frame, &data))
    {
        return false;
    }
    pair.data = reinterpret_cast<u64*>(data);
    auto as_r = mm::AddressSpaceCreate(kFrameBudget);
    if (!as_r.has_value())
    {
        return false;
    }
    mm::AddressSpace* as = as_r.value();
    mm::PhysAddr code_frame = mm::kNullFrame;
    u8* code = nullptr;
    if (!ZeroedFrame(&code_frame, &code))
    {
        mm::AddressSpaceRelease(as);
        return false;
    }
    memcpy(code, kernel_simd_probe_user_start, code_len);
    if (!mm::AddressSpaceMapUserPage(as, kCodeVa, code_frame, mm::kPagePresent | mm::kPageUser))
    {
        mm::FreeFrame(code_frame); // ownership stays with the caller on false
        mm::AddressSpaceRelease(as);
        return false;
    }
    if (!mm::AddressSpaceMapBorrowedPage(as, kDataVa, pair.data_frame,
                                         mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute))
    {
        mm::AddressSpaceRelease(as);
        return false;
    }
    const bool has_avx = (FpuXFeatureMask() & (1ULL << 2)) != 0;
    pair.data[kSlotAvx] = has_avx ? 1 : 0;
    for (u32 i = 0; i < 16U * 32U; ++i)
    {
        // Without AVX the upper halves stay zero in the pattern and the dump.
        const bool used = has_avx || (i % 32U) < 16U;
        data[kPatternByteOffset + i] = used ? static_cast<u8>(1U + i * 5U + pair.cpu * 17U) : u8{0};
    }

    core::Process* proc = core::ProcessCreate("simd-probe", as, core::CapSetEmpty(), fs::RamfsSandboxRoot(), kCodeVa,
                                              kDataVa, core::kTickBudgetTrusted);
    if (proc == nullptr)
    {
        return false;
    }
    proc->abi_flavor = core::kAbiLinux; // not published yet
    pair.pid = proc->pid;
    if (!sched::SchedCreateUserPrepared(&UserTaskEntry, nullptr, "simd-probe", proc, &PinToPairCpu, &pair).created)
    {
        pair.pid = 0;
        return false;
    }
    return true;
}

bool StartBlender(StressPair& pair)
{
    pair.buffers = static_cast<u32*>(mm::KMalloc(4ULL * kBlendPixels * sizeof(u32)));
    pair.images_alloc = mm::KMalloc(3 * sizeof(StateImage)); // two, plus room to align
    if (pair.buffers == nullptr || pair.images_alloc == nullptr)
    {
        return false;
    }
    pair.images = reinterpret_cast<StateImage*>((reinterpret_cast<uptr>(pair.images_alloc) + alignof(StateImage) - 1) &
                                                ~static_cast<uptr>(alignof(StateImage) - 1));
    BuildPattern(pair.images[0], 1 + pair.cpu);
    memset(pair.images[1].bytes, 0, sizeof(pair.images[1].bytes));
    u32* src = pair.buffers + kBlendPixels;
    u32* start = src + kBlendPixels;
    u32* want = start + kBlendPixels;
    for (u32 i = 0; i < kBlendPixels; ++i)
    {
        start[i] = static_cast<u32>(i * 0x9E3779B1ULL) & 0x00FFFFFFU;
        src[i] = static_cast<u32>(i * 0x85EBCA77ULL + pair.cpu);
        want[i] = BlendOver(start[i], src[i] & 0x00FFFFFFU, static_cast<u8>(src[i] >> 24));
    }
    return sched::SchedCreatePrepared(&BlenderEntry, &pair, "simd-blend", &PinToPairCpu, &pair).created;
}

void WriteDec(u64 value)
{
    char digits[21] = {};
    u32 at = sizeof(digits) - 1;
    do
    {
        digits[--at] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value != 0);
    SerialWrite(&digits[at]);
}

// Numbers for a person to read; nothing grades them.
void ReportThroughput()
{
    constexpr u64 kIters = 200;
    drivers::video::BlendBenchRow rows[drivers::video::kBlendBenchRows] = {};
    if (!drivers::video::BlendBenchRun(kIters, rows))
    {
        return;
    }
    for (const auto& row : rows)
    {
        SerialLineGuard line;
        SerialWrite("[simd-probe] ");
        SerialWrite(row.name);
        SerialWrite(" ns/1000px=");
        WriteDec(drivers::video::BlendBenchNsPer1000Px(row));
        SerialWrite(" Mpix/s=");
        WriteDec(drivers::video::BlendBenchMpixPerSec(row));
        SerialWrite("\n");
    }
}

bool WaitFor(bool (*done)(const StressPair&), const StressPair& pair)
{
    const u64 deadline = sched::SchedNowTicks() + kTimeoutTicks;
    while (!done(pair))
    {
        if (sched::SchedNowTicks() >= deadline)
        {
            return false;
        }
        sched::SchedSleepTicks(kPollTicks);
    }
    return true;
}

} // namespace

void KernelSimdProbeRunIfRequested()
{
    char value[8] = {};
    const char* cmdline = core::FindBootCmdline(0);
    if (!core::CmdlineValue(cmdline, "simd_probe", value, sizeof(value)) || !core::StrEqual(value, "1"))
    {
        return;
    }
    if (__atomic_exchange_n(&g_probe_started, true, __ATOMIC_ACQ_REL))
    {
        return;
    }
    const u64 online = SmpCpusOnline();
    const u32 cpus = static_cast<u32>(online < acpi::kMaxCpus ? online : acpi::kMaxCpus);
    {
        SerialLineGuard line;
        SerialWrite("[simd-probe] start cpus=");
        SerialWriteHex(cpus);
        SerialWrite("\n");
    }

    bool ok = true;
    bool blender_started[acpi::kMaxCpus] = {};
    for (u32 i = 0; i < cpus; ++i)
    {
        StressPair& pair = g_pairs[i];
        pair.cpu = i;
        pair.pinned = true;
        const bool user_ok = StartUserTask(pair);
        blender_started[i] = StartBlender(pair);
        if (!user_ok || !blender_started[i] || !pair.pinned)
        {
            ProbeFail("setup", i, (user_ok ? 1U : 0U) | (blender_started[i] ? 2U : 0U) | (pair.pinned ? 4U : 0U));
            ok = false;
        }
    }

    sched::SchedSleepTicks(kRunTicks);

    u64 rounds_total = 0;
    u64 sections_total = 0;
    for (u32 i = 0; i < cpus; ++i)
    {
        StressPair& pair = g_pairs[i];
        __atomic_store_n(&pair.stop, true, __ATOMIC_RELEASE);
        if (pair.data != nullptr)
        {
            __atomic_store_n(&pair.data[kSlotStop], u64{1}, __ATOMIC_RELEASE);
        }
        const bool user_gone =
            pair.pid == 0 || WaitFor([](const StressPair& p) { return !sched::SchedProcessExists(p.pid); }, pair);
        const bool blender_gone =
            !blender_started[i] ||
            WaitFor([](const StressPair& p) { return __atomic_load_n(&p.blender_done, __ATOMIC_ACQUIRE); }, pair);
        if (!user_gone || !blender_gone)
        {
            ProbeFail("task did not stop", i, (user_gone ? 1U : 0U) | (blender_gone ? 2U : 0U));
            ok = false;
            continue; // a task may still use the memory
        }
        if (pair.pid != 0)
        {
            const u64 rounds = pair.data[kSlotRounds];
            const u64 errors = pair.data[kSlotErrors];
            rounds_total += rounds;
            if (rounds < 100)
            {
                ProbeFail("user task hardly ran, rounds", i, rounds);
                ok = false;
            }
            if (errors != 0)
            {
                ProbeFail("user vector register changed, qword", i, pair.data[kSlotLastBad] - 1);
                ok = false;
            }
        }
        sections_total += pair.sections;
        if (pair.sections < 100)
        {
            ProbeFail("blender hardly ran, sections", i, pair.sections);
            ok = false;
        }
        if (pair.wrong_pixels != 0)
        {
            ProbeFail("wrong blended pixels", i, pair.wrong_pixels);
            ok = false;
        }
        if (pair.lost_state != 0)
        {
            ProbeFail("section did not restore the task's registers, rounds", i, pair.lost_state);
            ok = false;
        }
        mm::KFree(pair.buffers);
        mm::KFree(pair.images_alloc);
        pair.buffers = nullptr;
        pair.images_alloc = nullptr;
        if (pair.data != nullptr)
        {
            // No task of the process is left that could use its mapping.
            mm::FreeFrame(pair.data_frame);
            pair.data = nullptr;
        }
    }

    ReportThroughput();
    if (ok && cpus != 0)
    {
        SerialLineGuard line;
        SerialWrite("[simd-probe] PASS cpus=");
        SerialWriteHex(cpus);
        SerialWrite(" user-compares=");
        SerialWriteHex(rounds_total);
        SerialWrite(" kernel-sections=");
        SerialWriteHex(sections_total);
        SerialWrite("\n");
    }
}

} // namespace duetos::arch
