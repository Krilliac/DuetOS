// test_virtio_probe_unwind.cpp -- allocation-failure sweep over the probe-time
// unwind ladders of virtio-scsi and virtio-vsock and, built as the second
// target test_virtio_console_probe_unwind (DUETOS_L01B_CONSOLE_SWEEP),
// virtio-console.
//
// The real kernel/drivers/virtio/virtio_{scsi,vsock,console}.cpp run over a
// ledger-fake transport (the virtio_queue.cpp / virtio_pci.cpp entry points
// they call): every VirtioQueueSetup and VirtioDmaAllocPage is one numbered
// allocation and the Nth can be made to fail. For N = 1, 2, ... the probe
// runs with allocation N failing; afterwards (after Quiesce when the driver
// tolerated the failure and the probe succeeded) no queue, page or MSI-X
// vector may be live, and nothing may be released that was not live. The
// sweep ends at the first N the probe never reaches: that probe ran clean,
// succeeds, and makes exactly the pinned number of allocations.
//
// The unconfirmed-park leg (VirtioPciParkUnclaimed false) is run once per
// driver after its sweep: the driver must keep every queue, page and the
// vector live (a documented bounded leak), and free nothing.
//
// The real transport's own page accounting is covered by
// test_dma_strict_audio_other; the per-device DMA domain lifetime by
// test_dma_strict_*. Every layout here has dma_device == nullptr. This test
// pins the drivers' own ladders: drop one VirtioQueueTeardown or
// VirtioDmaFreePage from a rollback path and a live queue or page survives
// the failed probe.
//
// Single-threaded: the spinlock stand-ins are no-ops and the console RX
// worker spawn fails (a tolerated, TX-only path). No thread_local state.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/boot_cmdline.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_console_contract.h"
#include "drivers/virtio/virtio_pci.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"
#include "time/cyclic.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <set>

using namespace duetos;
using namespace duetos::drivers::virtio;

namespace
{

// ---- Allocation ledger ------------------------------------------------------

u32 g_alloc_calls = 0;   // allocations taken during the current probe
u32 g_fail_at = 0;       // 1-based allocation index that fails; 0 = none
bool g_injected = false; // the failure fired during the current probe
u32 g_bad_releases = 0;  // free / vector-free of something not live
bool g_msix_available = false;
bool g_park_confirmed = true;
u8 g_next_vector = 0x40;
u64 g_next_phys = 0x40000000ULL;
std::map<const VirtioQueue*, std::unique_ptr<VirtqDesc[]>> g_live_queues;
std::map<u64, std::unique_ptr<u8[]>> g_live_pages;
std::set<u8> g_live_vectors;
// Heads of device-readable chains the fake device completes immediately.
std::map<const VirtioQueue*, std::deque<u32>> g_completions;

bool TakeAllocation()
{
    ++g_alloc_calls;
    if (g_fail_at != 0 && g_alloc_calls == g_fail_at)
    {
        g_injected = true;
        return false;
    }
    return true;
}

} // namespace

// ---- Fake transport ---------------------------------------------------------
// Declarations: drivers/virtio/virtio_pci.h.

namespace duetos::drivers::virtio
{

bool VirtioQueueSetup(VirtioPciLayout*, VirtioQueue* q, u16 queue_index, u16 want_size)
{
    if (!TakeAllocation())
        return false;
    auto descs = std::make_unique<VirtqDesc[]>(want_size); // value-initialised (zeroed)
    *q = VirtioQueue{};
    q->desc = descs.get();
    q->queue_index = queue_index;
    q->queue_size = want_size;
    q->up = true;
    g_live_queues[q] = std::move(descs);
    return true;
}

void VirtioQueueTeardown(VirtioQueue* q)
{
    // Tearing down a never-set-up queue is legal (console's teardown sweeps
    // every port slot); only the ledger entry matters.
    g_live_queues.erase(q);
    g_completions.erase(q);
    *q = VirtioQueue{};
}

bool VirtioDmaAllocPage(const VirtioPciLayout*, u64* phys_out, void** virt_out)
{
    if (!TakeAllocation())
        return false;
    const u64 phys = g_next_phys;
    g_next_phys += 4096u;
    auto page = std::make_unique<u8[]>(4096u); // zeroed, like the real page
    *virt_out = page.get();
    *phys_out = phys;
    g_live_pages[phys] = std::move(page);
    return true;
}

void VirtioDmaFreePage(const VirtioPciLayout*, u64 phys)
{
    if (phys == mm::kNullFrame)
        return; // the rung that failed never produced a page
    if (g_live_pages.erase(phys) == 0)
        ++g_bad_releases;
}

void VirtioQueuePublish(VirtioPciLayout*, VirtioQueue* q, u16 desc_head)
{
    if (q->desc == nullptr || desc_head >= q->queue_size)
        return;
    // Device-readable (TX / control-TX) buffers complete at once; writable
    // (RX / event) buffers stay posted, as on an idle device.
    if ((q->desc[desc_head].flags & kVirtqDescWrite) == 0)
        g_completions[q].push_back(desc_head);
}

bool VirtioQueueTryPop(VirtioQueue* q, u32* out_desc_head, u32* out_used_len)
{
    auto it = g_completions.find(q);
    if (it == g_completions.end() || it->second.empty())
        return false;
    *out_desc_head = it->second.front();
    it->second.pop_front();
    *out_used_len = 0;
    return true;
}

bool VirtioNegotiate(VirtioPciLayout*, u64)
{
    return true;
}

bool VirtioPciDeviceGone(const VirtioPciLayout*)
{
    return false;
}

void VirtioMarkDriverOk(VirtioPciLayout*) {}

u8 VirtioBindQueuesMsix(VirtioPciLayout*, VirtioQueue* const*, u32, void (*)())
{
    if (!g_msix_available)
        return 0;
    const u8 vector = g_next_vector++;
    g_live_vectors.insert(vector);
    return vector;
}

bool VirtioPciParkUnclaimed(VirtioPciLayout*)
{
    return g_park_confirmed; // true: BME off + reset acknowledged
}

#if defined(DUETOS_L01B_CONSOLE_SWEEP)
// Read only by the console RX worker, which never starts here.
u32 VirtioModuleGeneration()
{
    return 1;
}
#endif

} // namespace duetos::drivers::virtio

// ---- Kernel stand-ins -------------------------------------------------------

namespace duetos::core
{
void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "Panic(%s): %s\n", subsystem, message);
    std::abort();
}
void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", subsystem, message, static_cast<unsigned long long>(value));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
// virtio-console's klog mirror (KlogMirrorInstall / KlogMirrorUninstall).
// No boot command line here, so `virtcon=off` is absent and the mirror hook
// installs; Log() above is a stand-in that never calls it.
LogMirror g_log_mirror = nullptr;
void SetLogMirror(LogMirror mirror)
{
    g_log_mirror = mirror;
}
const char* FindBootCmdline(uptr)
{
    return nullptr;
}
bool CmdlineMatches(const char*, const char*, const char*)
{
    return false;
}
} // namespace duetos::core

namespace duetos::arch
{
// The scsi / vsock self-tests print over serial; they are not run here.
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void IrqFreeVector(u8 vector)
{
    if (g_live_vectors.erase(vector) == 0)
        ++g_bad_releases;
}
} // namespace duetos::arch

namespace duetos::sync
{
// Single-threaded harness: the driver locks are bookkeeping only.
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
// virtio-scsi's exec gate (ScsiExecScope / ScsiExecTryScope). One thread, so
// a blocking Lock on a held gate could never return: that is a harness bug.
bool g_adaptive_held = false;
void AdaptiveMutexLock(AdaptiveMutex&)
{
    if (g_adaptive_held)
    {
        std::fprintf(stderr, "AdaptiveMutexLock on a held gate (single-threaded harness)\n");
        std::abort();
    }
    g_adaptive_held = true;
}
void AdaptiveMutexUnlock(AdaptiveMutex&)
{
    if (!g_adaptive_held)
    {
        std::fprintf(stderr, "AdaptiveMutexUnlock on a free gate\n");
        std::abort();
    }
    g_adaptive_held = false;
}
bool AdaptiveMutexTryLock(AdaptiveMutex&)
{
    if (g_adaptive_held)
        return false;
    g_adaptive_held = true;
    return true;
}
} // namespace duetos::sync

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::mm
{
// VirtioScsiQuiesce / VirtioVsockQuiesce reference this unconditionally.
// Every layout here has dma_device == nullptr, so reaching it is a harness bug.
void DmaDeviceDetach(DmaDevice*)
{
    std::fprintf(stderr, "unexpected DmaDeviceDetach\n");
    std::abort();
}
} // namespace duetos::mm

#if defined(DUETOS_L01B_CONSOLE_SWEEP)
namespace duetos::sched
{
// The console RX worker is never started: spawn failure is a tolerated path
// (TX-only) and keeps the harness single-threaded.
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    std::fprintf(stderr, "unexpected timed sequence wait (no worker runs here)\n");
    std::abort();
}
} // namespace duetos::sched

namespace duetos::time
{
// The klog mirror (and its doorbell) needs the RX worker, so neither is used.
CyclicId CyclicRegister(CyclicLevel, u64, CyclicFn, void*, const char*)
{
    return kInvalidCyclicId;
}
void CyclicRemove(CyclicId) {}
} // namespace duetos::time

namespace duetos::drivers::input
{
void KeyboardInjectEvent(const KeyEvent&)
{
    std::fprintf(stderr, "unexpected KeyboardInjectEvent\n");
    std::abort();
}
} // namespace duetos::drivers::input
#endif

// ---- Sweep ------------------------------------------------------------------

namespace
{

using ProbeFn = bool (*)(const VirtioPciLayout&);
using QuiesceFn = void (*)();

void Put32(u8* cfg, u32 off, u32 v)
{
    std::memcpy(cfg + off, &v, sizeof(v));
}

[[maybe_unused]] void Put16(u8* cfg, u32 off, u16 v)
{
    std::memcpy(cfg + off, &v, sizeof(v));
}

VirtioPciLayout MakeLayout(u8 device, u16 num_queues, u64 features, u8* cfg, u32 cfg_len)
{
    VirtioPciLayout layout{};
    layout.addr.bus = 0;
    layout.addr.device = device;
    layout.addr.function = 0;
    layout.num_queues = num_queues;
    layout.device_features_lo = static_cast<u32>(features);
    layout.device_features_hi = static_cast<u32>(features >> 32);
    layout.device_cfg = cfg;
    layout.device_cfg_length = cfg_len;
    layout.dma_device = nullptr; // the ledger stands in for the DMA domain
    return layout;
}

void ExpectBalanced(const char* driver, u32 fail_at)
{
    const bool balanced =
        g_live_queues.empty() && g_live_pages.empty() && g_live_vectors.empty() && g_bad_releases == 0;
    if (!balanced)
    {
        std::fprintf(stderr, "  %s fail-at=%u: live queues=%zu pages=%zu vectors=%zu bad-releases=%u\n", driver,
                     static_cast<unsigned>(fail_at), g_live_queues.size(), g_live_pages.size(), g_live_vectors.size(),
                     static_cast<unsigned>(g_bad_releases));
    }
    EXPECT_TRUE(g_live_queues.empty());
    EXPECT_TRUE(g_live_pages.empty());
    EXPECT_TRUE(g_live_vectors.empty());
    EXPECT_EQ(g_bad_releases, 0u);
}

// `clean_allocations` pins the number of rungs: if a ladder grows a new
// allocation the count changes and the author re-reads the unwind.
void Sweep(const char* driver, ProbeFn probe, QuiesceFn quiesce, const VirtioPciLayout& layout, u32 clean_allocations)
{
    g_park_confirmed = true;
    u32 failed_probes = 0;
    for (u32 n = 1; n <= 64u; ++n)
    {
        g_alloc_calls = 0;
        g_fail_at = n;
        g_injected = false;
        g_bad_releases = 0;
        const bool ok = probe(layout);
        const bool injected = g_injected;
        const u32 calls = g_alloc_calls;
        g_fail_at = 0;
        if (ok)
            quiesce(); // failure tolerated (or clean probe): tear the device down
        else
            ++failed_probes;
        ExpectBalanced(driver, n);
        if (!injected)
        {
            if (!ok || calls != clean_allocations)
            {
                std::fprintf(stderr, "  %s clean probe: ok=%d allocations=%u (want %u)\n", driver, ok ? 1 : 0,
                             static_cast<unsigned>(calls), static_cast<unsigned>(clean_allocations));
            }
            EXPECT_TRUE(ok); // the clean probe after every failed one succeeds
            EXPECT_EQ(calls, clean_allocations);
            EXPECT_TRUE(failed_probes > 0u); // at least one rung actually unwound
            return;
        }
    }
    std::fprintf(stderr, "  %s: sweep never reached a clean probe\n", driver);
    EXPECT_TRUE(false);
}

// Unconfirmed park: the device may still DMA, so Quiesce must keep every
// queue and page (and the vector) live and free nothing. The ledger is then
// cleared by hand; the driver's stale pointers are overwritten by the next
// probe's setup before any use.
void UnconfirmedParkRetains(const char* driver, ProbeFn probe, QuiesceFn quiesce, const VirtioPciLayout& layout,
                            size_t queues, size_t pages, size_t vectors)
{
    g_alloc_calls = 0;
    g_fail_at = 0;
    g_bad_releases = 0;
    g_park_confirmed = true;
    EXPECT_TRUE(probe(layout));
    g_park_confirmed = false;
    quiesce();
    g_park_confirmed = true;
    if (g_live_queues.size() != queues || g_live_pages.size() != pages || g_live_vectors.size() != vectors ||
        g_bad_releases != 0)
    {
        std::fprintf(stderr, "  %s unconfirmed park: queues=%zu pages=%zu vectors=%zu bad-releases=%u\n", driver,
                     g_live_queues.size(), g_live_pages.size(), g_live_vectors.size(),
                     static_cast<unsigned>(g_bad_releases));
    }
    EXPECT_EQ(g_live_queues.size(), queues);
    EXPECT_EQ(g_live_pages.size(), pages);
    EXPECT_EQ(g_live_vectors.size(), vectors);
    EXPECT_EQ(g_bad_releases, 0u);
    g_live_queues.clear();
    g_live_pages.clear();
    g_live_vectors.clear();
    g_completions.clear();
}

} // namespace

int main()
{
#if !defined(DUETOS_L01B_CONSOLE_SWEEP)
    // virtio-scsi: control/event/request queues + scratch and data pages.
    // QEMU defaults for the device config (virtio 1.0 5.6.4); passes
    // virtio_scsi_contract::ConfigValid.
    alignas(8) static u8 scsi_cfg[64] = {};
    Put32(scsi_cfg, 0, 1u);      // num_queues (request queues)
    Put32(scsi_cfg, 4, 126u);    // seg_max
    Put32(scsi_cfg, 8, 0xFFFFu); // max_sectors
    Put32(scsi_cfg, 12, 128u);   // cmd_per_lun
    Put32(scsi_cfg, 16, 16u);    // event_info_size
    Put32(scsi_cfg, 20, 96u);    // sense_size
    Put32(scsi_cfg, 24, 32u);    // cdb_size
    Put16(scsi_cfg, 28, 0u);     // max_channel
    Put16(scsi_cfg, 30, 255u);   // max_target
    Put32(scsi_cfg, 32, 16383u); // max_lun
    const VirtioPciLayout scsi = MakeLayout(4, 4, kFeatureVersion1, scsi_cfg, sizeof(scsi_cfg));

    // virtio-vsock: rx/tx/event queues + rx and tx pages; guest CID 3.
    alignas(8) static u8 vsock_cfg[8] = {};
    Put32(vsock_cfg, 0, 3u);
    const VirtioPciLayout vsock = MakeLayout(5, 3, kFeatureVersion1, vsock_cfg, sizeof(vsock_cfg));

    for (const bool msix : {false, true})
    {
        g_msix_available = msix;
        Sweep(msix ? "virtio-scsi msix" : "virtio-scsi polling", &VirtioScsiProbe, &VirtioScsiQuiesce, scsi, 5u);
        Sweep(msix ? "virtio-vsock msix" : "virtio-vsock polling", &VirtioVsockProbe, &VirtioVsockQuiesce, vsock, 5u);
    }
    g_msix_available = true;
    UnconfirmedParkRetains("virtio-scsi", &VirtioScsiProbe, &VirtioScsiQuiesce, scsi, 3u, 2u, 1u);
    UnconfirmedParkRetains("virtio-vsock", &VirtioVsockProbe, &VirtioVsockQuiesce, vsock, 3u, 2u, 1u);
    return ::duetos_host_test::finish_main("virtio_probe_unwind");
#else
    // virtio-console: VirtioConsoleWrite and the DEVICE_READY control send
    // reap their own TX completions by polling VirtioQueueTryPop, which the
    // fake device answers at once, so both modes complete without an IRQ.
    alignas(8) static u8 console_cfg[12] = {};
    Put32(console_cfg, 4, 2u); // max_nr_ports
    // Multiport, 2 ports: port0 tx+rx, ctrl rx+tx, port1 rx+tx, tx+rx pages.
    const VirtioPciLayout multi = MakeLayout(6, 6, kFeatureVersion1 | virtio_console_contract::kFeatureMultiport,
                                             console_cfg, sizeof(console_cfg));
    // Single port: port0 tx+rx, tx+rx pages.
    const VirtioPciLayout single = MakeLayout(6, 2, kFeatureVersion1, console_cfg, sizeof(console_cfg));

    for (const bool msix : {false, true})
    {
        g_msix_available = msix;
        Sweep(msix ? "virtio-console multiport msix" : "virtio-console multiport polling", &VirtioConsoleProbe,
              &VirtioConsoleQuiesce, multi, 8u);
        Sweep(msix ? "virtio-console single-port msix" : "virtio-console single-port polling", &VirtioConsoleProbe,
              &VirtioConsoleQuiesce, single, 4u);
    }
    // Unconfirmed park: queues and pages retained; the vector is quarantined
    // (forgotten, never freed), so it stays live in the ledger.
    g_msix_available = true;
    UnconfirmedParkRetains("virtio-console multiport", &VirtioConsoleProbe, &VirtioConsoleQuiesce, multi, 6u, 2u, 1u);
    return ::duetos_host_test::finish_main("virtio_console_probe_unwind");
#endif
}
