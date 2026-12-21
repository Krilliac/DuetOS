// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio SDHCI findings:
//   - gm:s16:06: failed / timed-out ADMA2 transfers must issue
//     sw_reset::kResetCmd | sw_reset::kResetDat to abort active DMA before
//     returning, and kernel polling paths must use timekeeper deadlines.
//   - db:s16:01: when a transfer times out and the CMD/DAT abort reset fails to
//     clear (or reads 0xFF), the device must be latched unquiesced/detached and
//     subsequent SdhciPciBounceWrite / SdhciPciBounceRead calls must fail closed
//     BEFORE touching win->bounce_virt (preventing overwrite of a live DMA
//     bounce window).

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "drivers/storage/sdhci_blk.h"
#include "drivers/storage/sdhci_pci.h"

#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage::sdhci;

constexpr u64 kBouncePhys = 0x20000000ULL;
constexpr u64 kTablePhys = kBouncePhys + kSdhciPciBounceBytes;
constexpr u32 kCardSectors = 256u;

alignas(4096) u8 g_bounce[kSdhciPciBounceBytes];
alignas(4096) u8 g_table[kSdhciPciTableBytes];

// Intercepting register wrapper around SdhciSyntheticCard that can stall
// TransferComplete (timeout), inject ADMA error, and simulate either a
// clean CMD/DAT reset clear or a wedged/stuck reset register.
struct FaultingSdhciHarness
{
    SdhciSyntheticCard card{};
    SdhciRegOps base_ops{};
    bool suppress_xfer_complete = false;
    bool inject_adma_err = false;
    bool adma_phase_ready = false;
    bool wedge_cmd_dat_reset = false;
    u8 latched_sw_reset = 0u;
    u32 cmd_dat_reset_writes = 0u;
};

u8 WrapRead8(void* ctx, u32 off)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    if (off == reg::kSoftwareReset)
        return h->wedge_cmd_dat_reset ? h->latched_sw_reset : 0u;
    return h->base_ops.read8(h->base_ops.ctx, off);
}

u16 WrapRead16(void* ctx, u32 off)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    if (off == reg::kNormalIntStatus)
    {
        if (h->inject_adma_err && h->adma_phase_ready)
            return normal_int::kErrorInterrupt;
        if (h->suppress_xfer_complete)
            return static_cast<u16>(h->base_ops.read16(h->base_ops.ctx, off) & ~normal_int::kTransferComplete);
    }
    if (off == reg::kErrorIntStatus && h->inject_adma_err && h->adma_phase_ready)
        return error_int::kAdmaError;
    return h->base_ops.read16(h->base_ops.ctx, off);
}

u32 WrapRead32(void* ctx, u32 off)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    return h->base_ops.read32(h->base_ops.ctx, off);
}

void WrapWrite8(void* ctx, u32 off, u8 v)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    if (off == reg::kSoftwareReset)
    {
        if ((v & (sw_reset::kResetCmd | sw_reset::kResetDat)) == (sw_reset::kResetCmd | sw_reset::kResetDat))
            ++h->cmd_dat_reset_writes;
        if (h->wedge_cmd_dat_reset)
        {
            h->latched_sw_reset = v;
            return;
        }
        h->latched_sw_reset = 0u;
    }
    h->base_ops.write8(h->base_ops.ctx, off, v);
}

void WrapWrite16(void* ctx, u32 off, u16 v)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    // SendCommand clears stale status with 0xFFFF before issuing the command,
    // then clears only kCmdComplete on completion; arm ADMA error injection
    // strictly on the post-command kCmdComplete clear so SendCommand succeeds
    // and PollTransferComplete observes the injected ADMA error.
    if (off == reg::kNormalIntStatus && v == normal_int::kCmdComplete && h->inject_adma_err)
        h->adma_phase_ready = true;
    if (h->adma_phase_ready && off == reg::kErrorIntStatus && (v & error_int::kAdmaError) != 0u)
    {
        h->inject_adma_err = false;
        h->adma_phase_ready = false;
    }
    h->base_ops.write16(h->base_ops.ctx, off, v);
}

void WrapWrite32(void* ctx, u32 off, u32 v)
{
    auto* h = static_cast<FaultingSdhciHarness*>(ctx);
    h->base_ops.write32(h->base_ops.ctx, off, v);
}

SdhciRegOps MakeWrapRegOps(FaultingSdhciHarness* h)
{
    SdhciRegOps ops{};
    ops.ctx = h;
    ops.read8 = &WrapRead8;
    ops.read16 = &WrapRead16;
    ops.read32 = &WrapRead32;
    ops.write8 = &WrapWrite8;
    ops.write16 = &WrapWrite16;
    ops.write32 = &WrapWrite32;
    return ops;
}

void SetupMounted(FaultingSdhciHarness* h, std::vector<u8>* backing, SdhciBlockDevice* dev, SdhciPciDmaWindow* win,
                  SdhciRegOps* out_reg_ops, SdhciDmaOps* out_dma_ops)
{
    backing->assign(kCardSectors * kSdhciSectorSize, 0u);
    SdhciSyntheticCardInit(&h->card, backing->data(), kCardSectors, true, true);
    h->base_ops = SdhciSyntheticMakeRegOps(&h->card);
    h->suppress_xfer_complete = false;
    h->inject_adma_err = false;
    h->adma_phase_ready = false;
    h->wedge_cmd_dat_reset = false;
    h->latched_sw_reset = 0u;
    h->cmd_dat_reset_writes = 0u;

    *out_reg_ops = MakeWrapRegOps(h);
    *win = {};
    win->bounce_virt = g_bounce;
    win->bounce_phys = kBouncePhys;
    win->table_virt = g_table;
    win->table_phys = kTablePhys;
    win->dev = dev;

    *out_dma_ops = {};
    out_dma_ops->ctx = win;
    out_dma_ops->virt_to_phys = &SdhciPciVirtToPhys;
    out_dma_ops->get_bounce_buf = nullptr;
    out_dma_ops->complete_dma = nullptr; // real poll path

    EXPECT_EQ(MountBlockDevice(dev, out_reg_ops, out_dma_ops), SdhciBlkStatus::Ok);
}

// gm:s16:06: on TransferTimeout (and ADMA error), ExecuteSectorTransfer must
// issue sw_reset::kResetCmd | sw_reset::kResetDat to stop the ADMA2 engine.
void TestTimeoutAndAdmaErrorIssueAbortReset()
{
    auto h = std::make_unique<FaultingSdhciHarness>();
    auto dev = std::make_unique<SdhciBlockDevice>();
    std::vector<u8> backing;
    SdhciPciDmaWindow win{};
    SdhciRegOps reg_ops{};
    SdhciDmaOps dma_ops{};
    SetupMounted(h.get(), &backing, dev.get(), &win, &reg_ops, &dma_ops);

    u8 payload[kSdhciSectorSize];
    std::memset(payload, 0x42, sizeof(payload));

    // Case 1: timeout with clean reset recovery.
    h->suppress_xfer_complete = true;
    h->wedge_cmd_dat_reset = false;
    EXPECT_EQ(SdhciPciBounceWrite(dev.get(), &win, 1u, 1u, payload), -1);
    EXPECT_EQ(dev->last_blk_status, SdhciBlkStatus::TransferTimeout);
    EXPECT_TRUE(h->cmd_dat_reset_writes >= 1u);

    // Case 2: ADMA error with clean reset recovery.
    const u32 resets_before = h->cmd_dat_reset_writes;
    h->suppress_xfer_complete = false;
    h->inject_adma_err = true;
    EXPECT_EQ(SdhciPciBounceWrite(dev.get(), &win, 2u, 1u, payload), -1);
    EXPECT_EQ(dev->last_blk_status, SdhciBlkStatus::DmaError);
    EXPECT_TRUE(h->cmd_dat_reset_writes > resets_before);
}

// db:s16:01: when a transfer times out AND CMD/DAT reset fails to clear,
// the bounce window may still be owned by live ADMA2 hardware. The device must
// detach/quarantine, and a subsequent SdhciPciBounceWrite must fail closed
// BEFORE overwriting win.bounce_virt!
void TestUnquiescedTimeoutForbidsBounceWindowReuse()
{
    auto h = std::make_unique<FaultingSdhciHarness>();
    auto dev = std::make_unique<SdhciBlockDevice>();
    std::vector<u8> backing;
    SdhciPciDmaWindow win{};
    SdhciRegOps reg_ops{};
    SdhciDmaOps dma_ops{};
    SetupMounted(h.get(), &backing, dev.get(), &win, &reg_ops, &dma_ops);

    u8 first_payload[kSdhciSectorSize];
    u8 second_payload[kSdhciSectorSize];
    std::memset(first_payload, 0xA1, sizeof(first_payload));
    std::memset(second_payload, 0x5E, sizeof(second_payload));

    h->suppress_xfer_complete = true;
    h->wedge_cmd_dat_reset = true;

    EXPECT_EQ(SdhciPciBounceWrite(dev.get(), &win, 4u, 1u, first_payload), -1);
    EXPECT_TRUE(h->cmd_dat_reset_writes >= 1u);
    EXPECT_TRUE(dev->detached);
    EXPECT_FALSE(dev->mounted);
    EXPECT_EQ(std::memcmp(g_bounce, first_payload, sizeof(first_payload)), 0);

    // Second write MUST be refused BEFORE CopyBytes touches g_bounce.
    EXPECT_EQ(SdhciPciBounceWrite(dev.get(), &win, 5u, 1u, second_payload), -1);
    EXPECT_EQ(std::memcmp(g_bounce, first_payload, sizeof(first_payload)), 0);

    // Bounce read and HotReattach must also fail closed while DMA is unquiesced.
    u8 read_buf[kSdhciSectorSize] = {};
    EXPECT_EQ(SdhciPciBounceRead(dev.get(), &win, 4u, 1u, read_buf), -1);
    h->wedge_cmd_dat_reset = false;
    h->suppress_xfer_complete = false;
    EXPECT_NE(HotReattach(dev.get(), "sd0"), SdhciBlkStatus::Ok);
}

// gm:s16:06 source contract: verify kernel builds use timekeeper deadlines
// (SpinDeadlineAfterNs) instead of raw kDefaultPollCap loops in sdhci.cpp and
// sdhci_blk.cpp.
void TestKernelPollPathsUseTimekeeperDeadlines()
{
#ifdef DUETOS_SOURCE_DIR
    auto read_all = [](const std::string& path) -> std::string
    {
        std::ifstream f(path);
        return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    };
    const std::string sdhci_src = read_all(std::string(DUETOS_SOURCE_DIR) + "/kernel/drivers/storage/sdhci.cpp");
    const std::string blk_src = read_all(std::string(DUETOS_SOURCE_DIR) + "/kernel/drivers/storage/sdhci_blk.cpp");
    EXPECT_TRUE(sdhci_src.find("SpinDeadlineAfterNs") != std::string::npos);
    EXPECT_TRUE(blk_src.find("SpinDeadlineAfterNs") != std::string::npos);
#endif
}

} // namespace

int main()
{
    TestTimeoutAndAdmaErrorIssueAbortReset();
    TestUnquiescedTimeoutForbidsBounceWindowReuse();
    TestKernelPollPathsUseTimekeeperDeadlines();
    return ::duetos_host_test::finish_main("dp_sdhci_hardening");
}
