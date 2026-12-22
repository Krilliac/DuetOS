// Hosted tests for the virtio group-2 fixes of the 2026-12 deep pass (lane
// w3u-c2), against kernel/drivers/virtio/{virtio.cpp, virtio_pci.cpp,
// virtio_blk.cpp, virtio_input.cpp, virtio_console.cpp, virtio_scsi.cpp,
// virtio_net.cpp, virtio_vsock.cpp, virtio_balloon.cpp}:
//   C-B4   virtio-blk protocol units are 512-byte sectors whatever blk_size is
//   C-B5   VirtioBlkDetach unregisters the block handle (before the DMA domain)
//          and, after an unconfirmed park, frees no vector, ring or page
//   C-B14  a single-function detach does not bump the module generation
//   C-B20  a VIRTIO_BLK_F_RO disk is registered without a write op
//   C-B21  a virtio-blk probe failing after queue setup unwinds it
//   C-B22  a probe-time reset that never reads back 0 within a time deadline
//          fails the probe
//   C-U4   park reports quiescence only with BME read back clear and the reset
//          acknowledged; callers keep DMA and vectors otherwise (virtio-blk
//          detach waits for an in-flight quiesce first; balloon quarantines its
//          vector; vsock still resets its stream state)
//   C-U25  virtio-input name and virtio-balloon fields bounded by the config window
//   C-U28  virtio-scsi self-test reports FAIL when the live INQUIRY fails
//   C-U29  virtio-net S3 resume re-routes the RX MSI-X vector
// Real code paths: the pure region of virtio_blk.cpp (DUETOS_VIRTIO_BLK_PURE_ONLY),
// virtio_pci.h, and functions extracted verbatim (host_kernel_function) and run
// against fakes. Paths that need the live PCI device are pinned by source checks.

#include "host_test_helper.h"

#include "drivers/storage/block.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_vsock.h"

#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

// ---- Fakes shared by the extracted functions --------------------------------
namespace duetos::mm
{
using PhysAddr = u64;
inline constexpr PhysAddr kNullFrame = 0;
} // namespace duetos::mm

namespace duetos::sync
{
struct SpinLock
{
    int held;
};
using IrqFlags = u64;
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    ++lock.held;
    return 0;
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    --lock.held;
}
} // namespace duetos::sync

namespace duetos::sched
{
struct WaitQueue
{
    u32 wakes;
};
void WaitQueueWakeAll(WaitQueue* q)
{
    ++q->wakes;
}
// What another task does while this one sleeps (nullptr: nothing happens).
void (*g_block_hook)() = nullptr;
u32 g_block_calls = 0;
bool WaitQueueBlockTimeout(WaitQueue*, u64)
{
    ++g_block_calls;
    if (g_block_hook != nullptr)
        g_block_hook();
    return false;
}
void SchedYield() {}
} // namespace duetos::sched

namespace
{
// Ordered event log: every fake appends what it did.
std::vector<std::string> g_log;
void Log(const std::string& e)
{
    g_log.push_back(e);
}
int IndexOf(const char* e)
{
    for (size_t i = 0; i < g_log.size(); ++i)
        if (g_log[i] == e)
            return static_cast<int>(i);
    return -1;
}
} // namespace

namespace duetos::arch
{
u64 TimerTicks()
{
    return 1000;
}
void IrqFreeVector(u8 vector)
{
    Log("free-vector-" + std::to_string(vector));
}
} // namespace duetos::arch

// time::SpinDeadline fake: the deadline expires after a fixed number of polls,
// so a device that never acknowledges its reset ends the loop.
namespace duetos::time
{
struct SpinDeadline
{
    u64 ns;
};
u32 g_deadline_polls = 0;
u64 g_deadline_ns = 0;
constexpr u32 kFakeDeadlinePolls = 64;
SpinDeadline SpinDeadlineAfterNs(u64 ns)
{
    g_deadline_polls = 0;
    g_deadline_ns = ns;
    return SpinDeadline{ns};
}
bool SpinDeadlineExpired(const SpinDeadline&)
{
    return ++g_deadline_polls >= kFakeDeadlinePolls;
}
} // namespace duetos::time

namespace duetos::mm
{
void DmaDeviceDetach(DmaDevice*)
{
    Log("dma-detach");
}
void FreeFrame(PhysAddr)
{
    Log("free-frame");
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
u32 g_unregistered = kBlockHandleInvalid;
bool BlockDeviceUnregister(u32 handle)
{
    g_unregistered = handle;
    Log("block-unregister");
    return true;
}
} // namespace duetos::drivers::storage

// Fake PCI config space + common_cfg device_status for one function.
namespace duetos::drivers::pci
{
u16 g_cmd = 0x0006;             // memory decode + bus master
bool g_cmd_write_drops = false; // a config write that never lands
u16 PciConfigRead16(DeviceAddress, u8 offset)
{
    return offset == 0x04 ? g_cmd : 0xFFFFu;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04 && !g_cmd_write_drops)
        g_cmd = static_cast<u16>(value & 0xFFFFu);
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::virtio
{
namespace
{
int g_warns = 0;
std::string g_last_warn_msg;
#define KLOG_WARN(subsys, msg) (void)(++g_warns, g_last_warn_msg = (msg))
#define KLOG_WARN_V(subsys, msg, value) (void)(++g_warns, g_last_warn_msg = (msg))
#define KLOG_INFO_V(subsys, msg, value) ((void)0)
#define KLOG_WARN_2V(subsys, msg, la, a, lb, b) (void)(++g_warns, g_last_warn_msg = (msg))

// ---- Fake device_status register (virtio_pci.cpp RdStatus / WrStatus) ----
struct FakeStatus
{
    u8 value = 0x0F;        // ACK|DRIVER|DRIVER_OK|FEATURES_OK: a live device
    bool reset_acks = true; // writing 0 reads back 0
    u8 stuck_value = 0x03;  // what a device that ignores the reset reads as
};
FakeStatus g_status;
u8 RdStatus(const VirtioPciLayout*)
{
    return g_status.value;
}
void WrStatus(VirtioPciLayout*, u8 v)
{
    if (v == 0)
        g_status.value = g_status.reset_acks ? 0 : g_status.stuck_value;
    else
        g_status.value = v;
}
constexpr u16 kPciCmdBusMaster = 1U << 2;          // production: virtio_pci.cpp
constexpr u64 kResetAckTimeoutNs = 100'000'000ULL; // production: virtio_pci.cpp

#include "w3uc2_park_unclaimed.inc"
#include "w3uc2_reset_device.inc"

// ---- virtio-blk Detach / QuiesceDevice / UnwindFailedProbe harness ----------
// Mirrored, not linked: the file-local DeviceState of virtio_blk.cpp (only the
// fields the extracted functions touch) and its constants.
constexpr u32 kBlkSlots = 10;         // production: kBlkSlots
constexpr u64 kBlkWaitChunkTicks = 2; // production: kBlkWaitChunkTicks

struct ReqSlot
{
    volatile u8 done;
    u8 in_use;
    u64 wake_seq;
    duetos::sched::WaitQueue wait;
};

struct DeviceState
{
    bool attached;
    bool up;
    u8 irq_vector;
    u8 num_slots;
    u8 config_vector;
    bool quiesce_started;
    bool quiesced;
    bool reset_unconfirmed;
    u64 quiesce_tick;
    u32 reinit_busy;
    VirtioPciLayout layout;
    VirtioQueue q;
    mm::PhysAddr hdr_phys;
    u8* hdr_virt;
    u32 block_handle;
    ReqSlot slots[kBlkSlots];
    sync::SpinLock vq_lock;
    duetos::sched::WaitQueue cq_wait;
    duetos::sched::WaitQueue slot_free_wait;
    u64 slot_free_seq;
};
DeviceState g_blk = {};

bool g_park_ok = true; // VirtioPciParkUnclaimed result for the blk harness
} // namespace

bool VirtioPciParkUnclaimed(VirtioPciLayout*)
{
    Log("park");
    return g_park_ok;
}
void VirtioQueueTeardown(VirtioQueue*)
{
    Log("queue-teardown");
}
void VirtioDmaFreePage(const VirtioPciLayout*, u64)
{
    Log("free-page");
}

namespace
{
#include "w3uc2_park_keeping.inc"
#include "w3uc2_wake_slot_owners.inc"
#include "w3uc2_quiesce_device.inc"
#include "w3uc2_unwind_failed_probe.inc"
} // namespace

#include "w3uc2_blk_is_attached.inc"
#include "w3uc2_blk_detach.inc"

// ---- virtio-balloon / virtio-vsock quiesce harness --------------------------
// Mirrored, not linked: the file-local state of virtio_balloon.cpp and
// virtio_vsock.cpp (only the fields the extracted quiesce functions touch).
namespace
{
constexpr u32 kBalloonHeldFrames = 4; // production: kBalloonMaxInflatedFrames
struct BalloonState
{
    bool attached;
    bool up;
    u8 irq_vector;
    volatile u8 q_done;
    VirtioPciLayout layout;
    VirtioQueue inflateq;
    VirtioQueue deflateq;
    sync::SpinLock vq_lock;
    mm::PhysAddr pfn_buf_phys;
    u32* pfn_buf_virt;
    mm::DmaDevice* pfn_buf_dma;
    u32 held_count;
    u32 acked_count;
    bool reset_leak_warned;
    u32 attach_gen;
    volatile u32 reconcile_busy;
    mm::PhysAddr held_frames[kBalloonHeldFrames];
};
BalloonState g_balloon = {};

namespace contract = virtio_vsock_contract;
struct VsockState
{
    bool attached;
    bool up;
    u8 irq_vector;
    volatile u8 tx_done;
    u64 guest_cid;
    VirtioPciLayout layout;
    VirtioQueue rxq;
    VirtioQueue txq;
    VirtioQueue eventq;
    sync::SpinLock vq_lock;
    mm::PhysAddr rx_buf_phys;
    u8* rx_buf_virt;
    mm::PhysAddr tx_buf_phys;
    u8* tx_buf_virt;
    contract::StreamTable streams;
};
VsockState g_vsock = {};
} // namespace

#include "w3uc2_balloon_quiesce.inc"
#include "w3uc2_vsock_quiesce.inc"

// ---- virtio.cpp module detach / shutdown harness ---------------------------
namespace
{
u32 g_module_generation = 0;
struct
{
    bool init_done;
} g_stats = {true};
} // namespace
u32 VirtioModuleGeneration()
{
    return __atomic_load_n(&g_module_generation, __ATOMIC_ACQUIRE);
}
u32 g_class_detach_calls = 0;
bool VirtioConsoleDetach(pci::DeviceAddress)
{
    ++g_class_detach_calls;
    return false;
}
bool VirtioInputDetach(pci::DeviceAddress addr)
{
    ++g_class_detach_calls;
    return addr.device == 4; // the ejected virtio-input function
}
bool VirtioBalloonDetach(pci::DeviceAddress)
{
    return false;
}
bool VirtioRngDetach(pci::DeviceAddress)
{
    return false;
}
VirtioDetachResult VirtioScsiDetach(pci::DeviceAddress addr)
{
    // 00:07.0 is a virtio-scsi function in the middle of a command.
    return addr.device == 7 ? VirtioDetachResult::Busy : VirtioDetachResult::NotMine;
}
bool VirtioVsockDetach(pci::DeviceAddress)
{
    return false;
}
bool VirtioNetDetach(pci::DeviceAddress)
{
    return false;
}
u32 g_quiesces = 0;
void VirtioInputQuiesce()
{
    ++g_quiesces;
}
void VirtioConsoleQuiesce()
{
    ++g_quiesces;
}
struct RngState
{
    VirtioPciLayout layout;
    VirtioQueue q;
    sync::SpinLock vq_lock;
    mm::PhysAddr buf_phys;
    void* buf_virt;
    mm::DmaDevice* buf_dma;
    bool req_in_flight;
    u8 irq_vector;
    volatile u8 req_done;
    u32 completed_len;
    u64 irq_completions;
    bool entropy_pulled;
};
RngState g_rng = {};
#include "w3uc2_rng_quiesce.inc"
void VirtioScsiQuiesce() {}

#include "w3uc2_pci_detach_device.inc"
#include "w3uc2_virtio_shutdown.inc"

#undef KLOG_WARN
#undef KLOG_WARN_V
#undef KLOG_INFO_V
#undef KLOG_WARN_2V
} // namespace duetos::drivers::virtio

using namespace duetos;
using namespace duetos::drivers::virtio;

namespace
{
namespace pci = duetos::drivers::pci;

std::string ReadKernel(const char* rel)
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/" + rel, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Body of the function whose signature line starts with `signature`, up to
// the first closing brace in column 0.
std::string FunctionBody(const std::string& src, const std::string& signature)
{
    const size_t start = src.find("\n" + signature);
    if (start == std::string::npos)
        return std::string();
    const size_t end = src.find("\n}\n", start);
    if (end == std::string::npos)
        return std::string();
    return src.substr(start, end - start);
}

bool Contains(const std::string& hay, const char* needle)
{
    return hay.find(needle) != std::string::npos;
}

size_t Count(const std::string& hay, const char* needle)
{
    size_t n = 0;
    for (size_t at = hay.find(needle); at != std::string::npos; at = hay.find(needle, at + 1))
        ++n;
    return n;
}

// C-B4: capacity, header sector and discard range count 512-byte sectors.
void TestBlkProtocolUnits()
{
    EXPECT_EQ(VirtioBlkSectorsPerBlock(512u), 1u);
    EXPECT_EQ(VirtioBlkSectorsPerBlock(4096u), 8u);
    u64 sector = 0;
    EXPECT_TRUE(VirtioBlkLbaToSector(1u, 4096u, &sector));
    EXPECT_EQ(sector, 8u); // LBA 1 of a 4 KiB disk is byte 4096, not 512
    EXPECT_TRUE(VirtioBlkLbaToSector(7u, 512u, &sector));
    EXPECT_EQ(sector, 7u);
    EXPECT_TRUE(VirtioBlkLbaToSector(1000u, 2048u, &sector));
    EXPECT_EQ(sector, 4000u);
    EXPECT_FALSE(VirtioBlkLbaToSector(~u64{0} / 4u, 4096u, &sector)); // overflow refused
    EXPECT_FALSE(VirtioBlkLbaToSector(1u, 4096u, nullptr));
    // A 4 KiB-block device with 8000 + 7 protocol sectors has 1000 whole blocks.
    EXPECT_EQ(VirtioBlkCapacityToBlocks(8007u, 4096u), 1000u);
    EXPECT_EQ(VirtioBlkCapacityToBlocks(8007u, 512u), 8007u);
    EXPECT_EQ(VirtioBlkCapacityToBlocks(7u, 4096u), 0u); // no usable block
    u32 nsect = 0;
    EXPECT_TRUE(VirtioBlkDiscardSectors(100u, 4096u, &nsect));
    EXPECT_EQ(nsect, 800u);
    EXPECT_FALSE(VirtioBlkDiscardSectors(0x20000000u, 4096u, &nsect)); // > u32 sectors
    EXPECT_TRUE(VirtioBlkDiscardSectors(0x1FFFFFFFu, 4096u, &nsect));
    EXPECT_EQ(nsect, 0xFFFFFFF8u);

    // Every boundary in the driver converts: request, discard, probe, resize ISR.
    const std::string src = ReadKernel("drivers/virtio/virtio_blk.cpp");
    const std::string req = FunctionBody(src, "i32 VirtioBlkBlockRequest(");
    EXPECT_TRUE(Contains(req, "VirtioBlkLbaToSector(lba, dev->sector_size, &sub.sector)"));
    EXPECT_FALSE(Contains(req, "sub.sector = lba;"));
    const std::string disc = FunctionBody(src, "i32 VirtioBlkBlockDiscard(");
    EXPECT_TRUE(Contains(disc, "VirtioBlkDiscardSectors(count, dev->sector_size"));
    EXPECT_FALSE(Contains(disc, "discard_lba = lba"));
    const std::string probe = FunctionBody(src, "bool VirtioBlkProbe(");
    EXPECT_TRUE(Contains(probe, "VirtioBlkCapacityToBlocks(capacity_sectors, sector_size)"));
    const std::string isr = FunctionBody(src, "void VirtioBlkConfigIrqHandler(");
    EXPECT_TRUE(Contains(isr, "VirtioBlkCapacityToBlocks(reread, g_blk.sector_size)"));
    EXPECT_FALSE(Contains(isr, "BlockDeviceUpdateCapacity(handle, reread)"));
}

// C-B20: an F_RO disk registers without a write op.
void TestBlkReadOnlyOps()
{
    EXPECT_TRUE(VirtioBlkRegisterWriteOp(false));
    EXPECT_FALSE(VirtioBlkRegisterWriteOp(true));
    const std::string src = ReadKernel("drivers/virtio/virtio_blk.cpp");
    const size_t ro = src.find("kBlkOpsRO = {");
    EXPECT_TRUE(ro != std::string::npos);
    if (ro != std::string::npos)
        EXPECT_TRUE(src.compare(src.find("/*.write = */", ro), 22, "/*.write = */ nullptr,") == 0);
    const std::string probe = FunctionBody(src, "bool VirtioBlkProbe(");
    EXPECT_TRUE(Contains(probe, "VirtioBlkRegisterWriteOp(g_blk.read_only) ? &kBlkOps : &kBlkOpsRO"));
}

// Config-window bound used by every class driver (blk, net, input).
void TestDeviceCfgCovers()
{
    EXPECT_TRUE(VirtioDeviceCfgCovers(24u, 20u, 4u));
    EXPECT_FALSE(VirtioDeviceCfgCovers(20u, 20u, 4u));
    EXPECT_FALSE(VirtioDeviceCfgCovers(8u, 0u, 9u));
    EXPECT_TRUE(VirtioDeviceCfgCovers(8u, 0u, 8u));
    EXPECT_FALSE(VirtioDeviceCfgCovers(0u, 0u, 1u));
    EXPECT_FALSE(VirtioDeviceCfgCovers(16u, 0u, 0u));
    EXPECT_FALSE(VirtioDeviceCfgCovers(0xFFFFFFFFu, 0xFFFFFFF0u, 0x20u)); // no wrap
}

// C-U4: park reports quiescence only with BME read back clear and the reset
// acknowledged.
void TestParkRequiresBmeOffAndResetAck()
{
    u8 common[64] = {};
    VirtioPciLayout L = {};
    L.common_cfg = common;

    pci::g_cmd = 0x0006;
    pci::g_cmd_write_drops = false;
    g_status = FakeStatus{};
    EXPECT_TRUE(ParkUnclaimedDevice(&L));
    EXPECT_EQ(pci::g_cmd & kPciCmdBusMaster, 0u);

    // The BME-clearing config write never lands: the device can still DMA.
    pci::g_cmd = 0x0006;
    pci::g_cmd_write_drops = true;
    g_status = FakeStatus{};
    EXPECT_FALSE(ParkUnclaimedDevice(&L));
    pci::g_cmd_write_drops = false;

    // BME off but the device ignores the reset.
    pci::g_cmd = 0x0006;
    g_status = FakeStatus{};
    g_status.reset_acks = false;
    EXPECT_FALSE(ParkUnclaimedDevice(&L));

    // No reset register at all.
    pci::g_cmd = 0x0006;
    VirtioPciLayout bare = {};
    EXPECT_FALSE(ParkUnclaimedDevice(&bare));

    // Callers in this group act on the result instead of discarding it.
    const std::string input =
        FunctionBody(ReadKernel("drivers/virtio/virtio_input.cpp"), "void VirtioInputQuiesceSlot(");
    EXPECT_TRUE(Contains(input, "const bool quiescent = VirtioPciParkUnclaimed(&dev.layout);"));
    EXPECT_TRUE(Contains(input, "if (!quiescent)"));
    // ... and so does the probe's poll-worker failure path, which runs after
    // the event buffers were pre-posted to the device.
    const std::string in_probe = FunctionBody(ReadKernel("drivers/virtio/virtio_input.cpp"), "bool VirtioInputProbe(");
    const size_t sched_fail = in_probe.find("SchedCreate(VirtioInputPollEntry");
    EXPECT_TRUE(sched_fail != std::string::npos);
    if (sched_fail != std::string::npos)
    {
        const std::string fail_tail = in_probe.substr(sched_fail);
        const size_t in_check = fail_tail.find("if (!quiescent)");
        EXPECT_TRUE(Contains(fail_tail, "const bool quiescent = VirtioPciParkUnclaimed(&dev.layout);"));
        EXPECT_TRUE(in_check != std::string::npos && in_check < fail_tail.find("IrqFreeVector(") &&
                    in_check < fail_tail.find("VirtioQueueTeardown(&dev.evtq)") &&
                    in_check < fail_tail.find("FreeEvtBuf(dev)"));
        const size_t keep_return = fail_tail.find("return false;", in_check);
        EXPECT_TRUE(keep_return != std::string::npos && keep_return < fail_tail.find("IrqFreeVector("));
    }
    const std::string console =
        FunctionBody(ReadKernel("drivers/virtio/virtio_console.cpp"), "void VirtioConsoleQuiesce(");
    EXPECT_TRUE(Contains(console, "const bool quiescent = VirtioPciParkUnclaimed(&g_console.layout);"));
    EXPECT_TRUE(Contains(console, "if (!quiescent)"));
    const std::string scsi = FunctionBody(ReadKernel("drivers/virtio/virtio_scsi.cpp"), "void QuiesceHeld(");
    EXPECT_TRUE(Contains(scsi, "quiescent = VirtioPciParkUnclaimed(&parked);"));
    EXPECT_FALSE(Contains(scsi, "(void)VirtioPciParkUnclaimed"));
    const std::string vsock = FunctionBody(ReadKernel("drivers/virtio/virtio_vsock.cpp"), "void VirtioVsockQuiesce(");
    const size_t vs_check = vsock.find("if (!quiescent)");
    EXPECT_TRUE(Contains(vsock, "const bool quiescent = VirtioPciParkUnclaimed(&g_vsock.layout);"));
    EXPECT_TRUE(vs_check != std::string::npos && vs_check < vsock.find("IrqFreeVector(") &&
                vs_check < vsock.find("VirtioQueueTeardown("));
    const std::string rng = FunctionBody(ReadKernel("drivers/virtio/virtio_rng.cpp"), "void VirtioRngQuiesce(");
    EXPECT_TRUE(Contains(rng, "const bool quiescent = VirtioPciParkUnclaimed(&g_rng.layout);"));
    EXPECT_TRUE(Contains(rng, "if (!quiescent)"));
    EXPECT_TRUE(rng.find("if (quiescent)") < rng.find("IrqFreeVector(") &&
                rng.find("if (!quiescent)") < rng.find("VirtioQueueTeardown("));
}

// C-B22: a probe-time reset that never reads back 0 is a failure.
void TestProbeResetMustBeConfirmed()
{
    u8 common[64] = {};
    VirtioPciLayout L = {};
    L.common_cfg = common;

    g_status = FakeStatus{};
    EXPECT_TRUE(ResetDevice(&L));
    EXPECT_EQ(L.device_status_after_reset, 0u);

    g_status = FakeStatus{};
    g_status.reset_acks = false;
    duetos::time::g_deadline_ns = 0;
    duetos::time::g_deadline_polls = 0;
    EXPECT_FALSE(ResetDevice(&L));
    EXPECT_EQ(L.device_status_after_reset, 0x03u); // the stuck status is kept
    // The wait is a time deadline (tens of ms at least), not a pause count:
    // the loop polled until the deadline said it expired.
    EXPECT_EQ(duetos::time::g_deadline_ns, kResetAckTimeoutNs);
    EXPECT_TRUE(duetos::time::g_deadline_ns >= 10'000'000ULL);
    EXPECT_EQ(duetos::time::g_deadline_polls, duetos::time::kFakeDeadlinePolls);

    g_status = FakeStatus{};
    g_status.value = 0xFF; // function gone
    EXPECT_FALSE(ResetDevice(&L));

    const std::string probe =
        FunctionBody(ReadKernel("drivers/virtio/virtio_pci.cpp"), "VirtioPciLayout VirtioPciProbe(");
    EXPECT_TRUE(Contains(probe, "if (!ResetDevice(&L))"));
    EXPECT_TRUE(Contains(probe, "(void)ParkUnclaimedDevice(&L);"));
    // The virtio-blk re-init latches a re-probe whose own reset was not confirmed.
    const std::string reinit = FunctionBody(ReadKernel("drivers/virtio/virtio_blk.cpp"), "bool VirtioBlkTryReinit(");
    EXPECT_TRUE(Contains(reinit, "(!layout.present && layout.device_status_after_reset != 0u)"));
}

DeviceState& AttachedBlk()
{
    g_blk = DeviceState{};
    g_blk.attached = true;
    g_blk.up = true;
    g_blk.num_slots = 3;
    g_blk.irq_vector = 0x40;
    g_blk.config_vector = 0x41;
    g_blk.hdr_phys = 0x5000;
    g_blk.block_handle = 7;
    g_blk.layout.addr = pci::DeviceAddress{0, 3, 0, 0};
    g_blk.layout.present = true;
    static int dma_token;
    g_blk.layout.dma_device = reinterpret_cast<mm::DmaDevice*>(&dma_token);
    g_park_ok = true;
    g_log.clear();
    drivers::storage::g_unregistered = drivers::storage::kBlockHandleInvalid;
    return g_blk;
}

// C-B5: detach retires the block handle, before the DMA identity goes.
void TestBlkDetachUnregisters()
{
    AttachedBlk();
    EXPECT_TRUE(VirtioBlkDetach(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::Detached);
    EXPECT_EQ(drivers::storage::g_unregistered, 7u);
    EXPECT_EQ(g_blk.block_handle, drivers::storage::kBlockHandleInvalid);
    const int unreg = IndexOf("block-unregister");
    const int dma = IndexOf("dma-detach");
    EXPECT_TRUE(unreg >= 0 && dma >= 0 && unreg < dma);
    EXPECT_TRUE(IndexOf("park") >= 0 && IndexOf("park") < unreg); // device stopped first

    // A confirmed park with no slot in use frees both vectors, the rings and
    // the scratch page, all before the DMA identity goes.
    EXPECT_TRUE(IndexOf("free-vector-64") >= 0 && IndexOf("free-vector-64") < dma);
    EXPECT_TRUE(IndexOf("free-vector-65") >= 0 && IndexOf("free-vector-65") < dma);
    EXPECT_TRUE(IndexOf("queue-teardown") >= 0 && IndexOf("queue-teardown") < dma);
    EXPECT_TRUE(IndexOf("free-page") >= 0 && IndexOf("free-page") < dma);

    // A second detach (nothing attached) unregisters nothing.
    g_log.clear();
    drivers::storage::g_unregistered = drivers::storage::kBlockHandleInvalid;
    EXPECT_TRUE(VirtioBlkDetach(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::NotMine);
    EXPECT_EQ(IndexOf("block-unregister"), -1);
}

// C-U4 at detach: a park that is not confirmed keeps everything the device can
// still reach or signal; only the handle and the DMA identity go.
void TestBlkDetachUnconfirmedParkKeepsDma()
{
    AttachedBlk();
    g_park_ok = false;
    EXPECT_TRUE(VirtioBlkDetach(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::Detached);
    EXPECT_TRUE(g_blk.reset_unconfirmed);
    EXPECT_EQ(IndexOf("free-vector-64"), -1);
    EXPECT_EQ(IndexOf("free-vector-65"), -1);
    EXPECT_EQ(IndexOf("queue-teardown"), -1);
    EXPECT_EQ(IndexOf("free-page"), -1);
    EXPECT_EQ(drivers::storage::g_unregistered, 7u);
    EXPECT_TRUE(IndexOf("dma-detach") >= 0); // identity released fail-closed
    // Vector fields cleared so no later path frees them; pages still tracked.
    EXPECT_EQ(g_blk.irq_vector, 0u);
    EXPECT_EQ(g_blk.config_vector, 0u);
    EXPECT_EQ(g_blk.hdr_phys, 0x5000u);
    EXPECT_FALSE(g_blk.attached);

    // The latch from an earlier failed request's quiesce is honoured even
    // though the detach itself does not park again.
    AttachedBlk();
    g_blk.up = false;
    g_blk.quiesce_started = true;
    g_blk.quiesced = true;
    g_blk.reset_unconfirmed = true;
    EXPECT_TRUE(VirtioBlkDetach(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::Detached);
    EXPECT_EQ(IndexOf("park"), -1);
    EXPECT_EQ(IndexOf("free-vector-64"), -1);
    EXPECT_EQ(IndexOf("queue-teardown"), -1);
    EXPECT_EQ(IndexOf("free-page"), -1);
}

// A failing request won the quiesce election and finished parking unconfirmed.
void PublishUnconfirmedQuiesce()
{
    Log("concurrent-quiesce-published");
    __atomic_store_n(&g_blk.reset_unconfirmed, true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_blk.quiesced, true, __ATOMIC_RELEASE);
}

// FL-l18-virtio-blk-eject-blocks + C-U4: VirtioBlkDetach runs in UI dispatch,
// so it must NEVER sleep on WaitQueueBlockTimeout when I/O, a quiesce, or a
// re-init is in flight. Instead it returns VirtioDetachResult::Busy leaving
// the device untouched, and a retry after completion detaches cleanly while
// honouring any unconfirmed-reset latch.
void TestBlkDetachReturnsBusyWithoutSleeping()
{
    const pci::DeviceAddress blk_addr{0, 3, 0, 0};
    const pci::DeviceAddress other_addr{0, 9, 0, 0};

    // 1. In-flight quiesce (quiesce_started && !quiesced): returns Busy without
    //    sleeping for both idle and active slots, tears down nothing, and once
    //    quiesced + slots idle the retry detaches honouring reset_unconfirmed.
    for (u8 slot_in_use = 0; slot_in_use <= 1; ++slot_in_use)
    {
        AttachedBlk();
        g_blk.up = false;
        g_blk.quiesce_started = true;
        g_blk.quiesced = false;
        g_blk.slots[0].in_use = slot_in_use;
        duetos::sched::g_block_calls = 0;
        duetos::sched::g_block_hook = &PublishUnconfirmedQuiesce;
        EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Busy);
        duetos::sched::g_block_hook = nullptr;
        EXPECT_EQ(duetos::sched::g_block_calls, 0u); // never slept
        EXPECT_EQ(IndexOf("park"), -1);
        EXPECT_EQ(IndexOf("block-unregister"), -1);
        EXPECT_EQ(IndexOf("dma-detach"), -1);
        EXPECT_TRUE(g_blk.attached);
        EXPECT_EQ(g_blk.reinit_busy, 0u);
        EXPECT_EQ(g_blk.block_handle, 7u);
        EXPECT_EQ(g_blk.irq_vector, 0x40u);

        // Once the failing request finishes parking unconfirmed:
        PublishUnconfirmedQuiesce();
        if (slot_in_use != 0u)
        {
            // Slot is still owned by the unwinding waiter -> still Busy, no sleep.
            EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Busy);
            EXPECT_EQ(duetos::sched::g_block_calls, 0u);
            EXPECT_TRUE(g_blk.attached);
            g_blk.slots[0].in_use = 0u;
        }

        // Now idle and quiesced -> retry detaches without sleeping or re-parking,
        // and keeps vectors/rings/hdr page because reset_unconfirmed is set.
        EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Detached);
        EXPECT_EQ(duetos::sched::g_block_calls, 0u);
        EXPECT_EQ(IndexOf("park"), -1);
        EXPECT_EQ(IndexOf("free-vector-64"), -1);
        EXPECT_EQ(IndexOf("free-vector-65"), -1);
        EXPECT_EQ(IndexOf("queue-teardown"), -1);
        EXPECT_EQ(IndexOf("free-page"), -1);
        EXPECT_EQ(g_blk.irq_vector, 0u);
        EXPECT_EQ(g_blk.hdr_phys, 0x5000u);
        EXPECT_TRUE(IndexOf("dma-detach") >= 0);
        EXPECT_EQ(drivers::storage::g_unregistered, 7u);
        EXPECT_FALSE(g_blk.attached);
        EXPECT_EQ(g_blk.reinit_busy, 0u);
    }

    // 2. Normal in-flight I/O (up == true, slot in use): Busy with zero sleep,
    //    device stays up and attached; retry after slot release detaches cleanly.
    {
        AttachedBlk();
        g_blk.slots[1].in_use = 1u;
        duetos::sched::g_block_calls = 0;
        EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Busy);
        EXPECT_EQ(duetos::sched::g_block_calls, 0u);
        EXPECT_TRUE(g_blk.attached);
        EXPECT_TRUE(g_blk.up);
        EXPECT_EQ(g_blk.reinit_busy, 0u);
        EXPECT_EQ(IndexOf("park"), -1);
        EXPECT_EQ(IndexOf("block-unregister"), -1);

        g_blk.slots[1].in_use = 0u;
        EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Detached);
        EXPECT_EQ(duetos::sched::g_block_calls, 0u);
        EXPECT_FALSE(g_blk.attached);
        EXPECT_EQ(drivers::storage::g_unregistered, 7u);
    }

    // 3. Concurrent VirtioBlkTryReinit / detach holding reinit_busy: own BDF
    //    returns Busy without sleeping, unrelated BDF returns NotMine.
    //    Install a block hook so a regressing blocking loop terminates fast
    //    while still failing g_block_calls == 0 and reinit_busy == 1.
    {
        AttachedBlk();
        g_blk.reinit_busy = 1u;
        duetos::sched::g_block_calls = 0;
        duetos::sched::g_block_hook = []() { __atomic_store_n(&g_blk.reinit_busy, 0u, __ATOMIC_RELEASE); };
        EXPECT_TRUE(VirtioBlkDetach(blk_addr) == VirtioDetachResult::Busy);
        EXPECT_TRUE(VirtioBlkDetach(other_addr) == VirtioDetachResult::NotMine);
        duetos::sched::g_block_hook = nullptr;
        EXPECT_EQ(duetos::sched::g_block_calls, 0u);
        EXPECT_TRUE(g_blk.attached);
        EXPECT_EQ(g_blk.reinit_busy, 1u);
        EXPECT_EQ(IndexOf("park"), -1);
        g_blk.reinit_busy = 0u;
    }
}

// C-U4 in virtio-balloon: an unconfirmed stop quarantines the vector and keeps
// every frame; a confirmed one frees them.
void TestBalloonQuiesceQuarantinesVector()
{
    for (int confirmed = 0; confirmed <= 1; ++confirmed)
    {
        g_balloon = BalloonState{};
        g_balloon.attached = true;
        g_balloon.up = true;
        g_balloon.irq_vector = 0x50;
        g_balloon.inflateq.up = true;
        g_balloon.deflateq.up = true;
        g_balloon.pfn_buf_phys = 0x9000;
        g_balloon.held_count = 2;
        g_balloon.held_frames[0] = 0xA000;
        g_balloon.held_frames[1] = 0xB000;
        g_park_ok = confirmed != 0;
        g_log.clear();
        VirtioBalloonQuiesce();
        EXPECT_EQ(IndexOf("park"), 0);
        EXPECT_FALSE(g_balloon.attached);
        EXPECT_EQ(g_balloon.irq_vector, 0u); // never freed twice
        EXPECT_EQ(g_balloon.held_count, 0u);
        if (confirmed != 0)
        {
            EXPECT_TRUE(IndexOf("free-vector-80") > 0);
            EXPECT_TRUE(IndexOf("free-frame") > 0);
            EXPECT_TRUE(IndexOf("queue-teardown") > 0);
            EXPECT_TRUE(IndexOf("free-page") > 0);
        }
        else
        {
            EXPECT_EQ(IndexOf("free-vector-80"), -1);
            EXPECT_EQ(IndexOf("free-frame"), -1);
            EXPECT_EQ(IndexOf("queue-teardown"), -1);
            EXPECT_EQ(IndexOf("free-page"), -1);
        }
    }
    g_park_ok = true;
}

// C-U4 in virtio-vsock: an unconfirmed stop keeps the rings, pages and vector
// but resets the old device's stream table, CID and TX state.
void TestVsockUnconfirmedQuiesceResetsState()
{
    for (int confirmed = 0; confirmed <= 1; ++confirmed)
    {
        g_vsock = VsockState{};
        g_vsock.attached = true;
        g_vsock.up = true;
        g_vsock.irq_vector = 0x51;
        g_vsock.tx_done = 1;
        g_vsock.guest_cid = 3;
        static u8 rx_page[16];
        static u8 tx_page[16];
        static int dma_token;
        g_vsock.rx_buf_phys = 0xC000;
        g_vsock.rx_buf_virt = rx_page;
        g_vsock.tx_buf_phys = 0xD000;
        g_vsock.tx_buf_virt = tx_page;
        g_vsock.layout.dma_device = reinterpret_cast<mm::DmaDevice*>(&dma_token);
        EXPECT_TRUE(contract::OpenStream(&g_vsock.streams, 1024u, 2u, 5000u) >= 0);
        EXPECT_EQ(g_vsock.streams.active_count, 1u);
        g_park_ok = confirmed != 0;
        g_log.clear();
        VirtioVsockQuiesce();
        EXPECT_FALSE(g_vsock.attached);
        EXPECT_FALSE(g_vsock.up);
        EXPECT_EQ(g_vsock.irq_vector, 0u);
        EXPECT_EQ(g_vsock.streams.active_count, 0u);
        EXPECT_EQ(g_vsock.guest_cid, 0u);
        EXPECT_EQ(g_vsock.tx_done, 0u);
        EXPECT_TRUE(g_vsock.rx_buf_virt == nullptr && g_vsock.tx_buf_virt == nullptr);
        EXPECT_EQ(g_vsock.rx_buf_phys, mm::kNullFrame);
        EXPECT_TRUE(g_vsock.layout.dma_device == nullptr);
        EXPECT_TRUE(IndexOf("dma-detach") > IndexOf("park"));
        if (confirmed == 0)
        {
            EXPECT_EQ(IndexOf("free-vector-81"), -1);
            EXPECT_EQ(IndexOf("queue-teardown"), -1);
            EXPECT_EQ(IndexOf("free-page"), -1);
        }
        else
        {
            EXPECT_TRUE(IndexOf("free-vector-81") > 0);
            EXPECT_TRUE(IndexOf("free-page") > 0);
        }
    }
    g_park_ok = true;
}

// C-U4 in virtio-rng: an unconfirmed stop quarantines the vector and retains
// the ring and entropy DMA page while still unpublishing state so a quarantined
// ISR sees q.up == false.
void TestRngUnconfirmedQuiesceRetainsResources()
{
    for (int confirmed = 0; confirmed <= 1; ++confirmed)
    {
        g_rng = RngState{};
        static u8 entropy_page[64];
        static int dma_token;
        g_rng.q.up = true;
        g_rng.irq_vector = 0x52;
        g_rng.buf_phys = 0xE000;
        g_rng.buf_virt = entropy_page;
        g_rng.buf_dma = reinterpret_cast<mm::DmaDevice*>(&dma_token);
        g_rng.layout.dma_device = reinterpret_cast<mm::DmaDevice*>(&dma_token);
        g_rng.entropy_pulled = true;
        g_park_ok = confirmed != 0;
        g_log.clear();
        const int warns_before = g_warns;
        VirtioRngQuiesce();
        EXPECT_FALSE(g_rng.q.up);
        EXPECT_EQ(g_rng.irq_vector, 0u);
        EXPECT_EQ(g_rng.buf_phys, 0u);
        EXPECT_TRUE(g_rng.buf_virt == nullptr);
        EXPECT_FALSE(g_rng.entropy_pulled);
        if (confirmed == 0)
        {
            EXPECT_EQ(IndexOf("free-vector-82"), -1);
            EXPECT_EQ(IndexOf("queue-teardown"), -1);
            EXPECT_EQ(IndexOf("free-page"), -1);
            EXPECT_EQ(g_warns, warns_before + 1);
            EXPECT_TRUE(Contains(g_last_warn_msg, "MSI-X"));
        }
        else
        {
            EXPECT_TRUE(IndexOf("free-vector-82") > 0);
            EXPECT_TRUE(IndexOf("queue-teardown") > 0);
            EXPECT_TRUE(IndexOf("free-page") > 0);
            EXPECT_EQ(g_warns, warns_before);
        }
    }
    // Polling mode (irq_vector == 0): unconfirmed stop still retains DMA pages
    // and logs the warning.
    g_rng = RngState{};
    static u8 poll_entropy_page[64];
    static int poll_dma_token;
    g_rng.q.up = true;
    g_rng.irq_vector = 0;
    g_rng.buf_phys = 0xF000;
    g_rng.buf_virt = poll_entropy_page;
    g_rng.buf_dma = reinterpret_cast<mm::DmaDevice*>(&poll_dma_token);
    g_rng.layout.dma_device = reinterpret_cast<mm::DmaDevice*>(&poll_dma_token);
    g_rng.entropy_pulled = true;
    g_park_ok = false;
    g_log.clear();
    const int warns_before_poll = g_warns;
    VirtioRngQuiesce();
    EXPECT_FALSE(g_rng.q.up);
    EXPECT_EQ(IndexOf("queue-teardown"), -1);
    EXPECT_EQ(IndexOf("free-page"), -1);
    EXPECT_EQ(g_warns, warns_before_poll + 1);
    EXPECT_FALSE(Contains(g_last_warn_msg, "MSI-X"));
    g_park_ok = true;
}

// C-B21: a probe failing after queue setup stops the device, then frees.
void TestBlkFailedProbeUnwinds()
{
    AttachedBlk();
    EXPECT_TRUE(UnwindFailedProbe(g_blk.layout, 0x40, 0x41, 0x5000));
    const int park = IndexOf("park");
    EXPECT_TRUE(park == 0);
    EXPECT_TRUE(IndexOf("free-vector-64") > park);
    EXPECT_TRUE(IndexOf("free-vector-65") > park);
    EXPECT_TRUE(IndexOf("queue-teardown") > park);
    EXPECT_TRUE(IndexOf("free-page") > park);

    // Unconfirmed stop: nothing is freed.
    AttachedBlk();
    g_park_ok = false;
    EXPECT_FALSE(UnwindFailedProbe(g_blk.layout, 0x40, 0x41, 0x5000));
    EXPECT_EQ(g_log.size(), 1u);

    // No page / vectors yet (queue-size failure): only the queue is torn down.
    AttachedBlk();
    EXPECT_TRUE(UnwindFailedProbe(g_blk.layout, 0, 0, mm::kNullFrame));
    EXPECT_EQ(g_log.size(), 2u);

    // Every failure exit after VirtioQueueSetup in the probe unwinds.
    const std::string probe = FunctionBody(ReadKernel("drivers/virtio/virtio_blk.cpp"), "bool VirtioBlkProbe(");
    const size_t setup = probe.find("VirtioQueueSetup(&layout, &g_blk.q");
    EXPECT_TRUE(setup != std::string::npos);
    if (setup != std::string::npos)
    {
        const std::string tail = probe.substr(probe.find('}', setup)); // past the setup-failure block
        EXPECT_EQ(Count(tail, "return false;"), Count(tail, "UnwindFailedProbe("));
        EXPECT_EQ(Count(tail, "UnwindFailedProbe("), 3u);
    }
}

// C-B14: ejecting one function must not stop every other function's worker.
void TestSingleDetachKeepsModuleGeneration()
{
    __atomic_store_n(&g_module_generation, 5u, __ATOMIC_RELEASE);
    g_blk = DeviceState{}; // virtio-blk not attached
    const u32 before = VirtioModuleGeneration();
    EXPECT_TRUE(VirtioPciDetachDevice(pci::DeviceAddress{0, 4, 0, 0}) == VirtioDetachResult::Detached);
    // A second virtio-input worker sampled `before`; it must keep running.
    EXPECT_EQ(VirtioModuleGeneration(), before);
    EXPECT_TRUE(VirtioPciDetachDevice(pci::DeviceAddress{0, 9, 0, 0}) == VirtioDetachResult::NotMine);
    EXPECT_EQ(VirtioModuleGeneration(), before);
    // FL-l18-virtio-scsi-eject-blocks: a busy virtio-scsi function is
    // reported as Busy, not as "no such function" (pre-fix the dispatcher
    // had only attached / not attached).
    EXPECT_TRUE(VirtioPciDetachDevice(pci::DeviceAddress{0, 7, 0, 0}) == VirtioDetachResult::Busy);
    EXPECT_EQ(VirtioModuleGeneration(), before);

    // FL-l18-virtio-blk-eject-blocks: a busy virtio-blk function likewise
    // reports Busy through VirtioPciDetachDevice without sleeping or bumping
    // the module generation, and Device Manager surfaces EJECT BUSY.
    AttachedBlk();
    g_blk.slots[0].in_use = 1u;
    duetos::sched::g_block_calls = 0;
    EXPECT_TRUE(VirtioPciDetachDevice(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::Busy);
    EXPECT_EQ(duetos::sched::g_block_calls, 0u);
    EXPECT_EQ(VirtioModuleGeneration(), before);
    EXPECT_TRUE(g_blk.attached);
    g_blk.slots[0].in_use = 0u;
    EXPECT_TRUE(VirtioPciDetachDevice(pci::DeviceAddress{0, 3, 0, 0}) == VirtioDetachResult::Detached);
    EXPECT_EQ(VirtioModuleGeneration(), before);
    EXPECT_FALSE(g_blk.attached);

    const std::string dm = ReadKernel("apps/devicemgr.cpp");
    EXPECT_TRUE(Contains(dm, "VirtioDetachResult::Busy"));
    EXPECT_TRUE(Contains(dm, "\"EJECT BUSY \""));

    // Whole-module shutdown is the one exit signal.
    g_quiesces = 0;
    (void)VirtioShutdown();
    EXPECT_EQ(VirtioModuleGeneration(), before + 1u);
    EXPECT_EQ(g_quiesces, 2u);
    EXPECT_FALSE(g_stats.init_done);
}

// C-U25 / C-U28 / C-U29: source pins for paths that need the live device.
void TestLiveDevicePins()
{
    const std::string input = ReadKernel("drivers/virtio/virtio_input.cpp");
    const std::string probe = FunctionBody(input, "bool VirtioInputProbe(");
    EXPECT_TRUE(Contains(probe, "VirtioDeviceCfgCovers(layout.device_cfg_length, 0u, 9u)"));
    EXPECT_TRUE(Contains(probe, "const u32 window = layout.device_cfg_length - 8u;"));

    const std::string scsi = FunctionBody(ReadKernel("drivers/virtio/virtio_scsi.cpp"), "void VirtioScsiSelfTest(");
    const size_t fail = scsi.find("[virtio-scsi-selftest] FAIL (live INQUIRY)");
    const size_t pass = scsi.find("[virtio-scsi-selftest] PASS (contract + live-device)");
    EXPECT_TRUE(fail != std::string::npos && pass != std::string::npos && fail < pass);
    EXPECT_TRUE(Contains(scsi, "if (!ok)"));

    const std::string net = ReadKernel("drivers/virtio/virtio_net.cpp");
    const std::string resume = FunctionBody(net, "void VirtioNetSuspendResume(");
    const size_t route = resume.find("VirtioQueueMsixVectorSet(&g_net.layout, &g_net.rxq");
    const size_t drv_ok = resume.find("VirtioMarkDriverOk(&g_net.layout)");
    EXPECT_TRUE(route != std::string::npos && drv_ok != std::string::npos && route < drv_ok);
    EXPECT_TRUE(Contains(net, "VirtioDeviceCfgCovers(state.layout.device_cfg_length, 0u, 6u)"));

    // virtio-balloon: num_pages / actual are bounded by the config window.
    const std::string balloon = ReadKernel("drivers/virtio/virtio_balloon.cpp");
    EXPECT_TRUE(Contains(balloon, "VirtioDeviceCfgCovers(layout.device_cfg_length, 0u, 8u)"));
    EXPECT_TRUE(Contains(FunctionBody(balloon, "void WriteActualPages("),
                         "VirtioDeviceCfgCovers(g_balloon.layout.device_cfg_length, 4u, 4u)"));
    EXPECT_TRUE(Contains(FunctionBody(balloon, "u32 VirtioBalloonReconcile("),
                         "VirtioDeviceCfgCovers(g_balloon.layout.device_cfg_length, 0u, 4u)"));
}

} // namespace

int main()
{
    TestBlkProtocolUnits();
    TestBlkReadOnlyOps();
    TestDeviceCfgCovers();
    TestParkRequiresBmeOffAndResetAck();
    TestProbeResetMustBeConfirmed();
    TestBlkDetachUnregisters();
    TestBlkDetachUnconfirmedParkKeepsDma();
    TestBlkDetachReturnsBusyWithoutSleeping();
    TestBalloonQuiesceQuarantinesVector();
    TestVsockUnconfirmedQuiesceResetsState();
    TestRngUnconfirmedQuiesceRetainsResources();
    TestBlkFailedProbeUnwinds();
    TestSingleDetachKeepsModuleGeneration();
    TestLiveDevicePins();
    return ::duetos_host_test::finish_main("virtio_w3u_c2");
}
