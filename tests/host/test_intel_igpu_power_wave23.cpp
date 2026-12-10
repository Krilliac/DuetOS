// Hosted ASan+UBSan unit tests for Wave 23 Track 16:
//   1. Intel iGPU Gen9–Xe2 / Battlemage ForceWake generation selection & 64-bit GGTT PTE format
//      (kernel/drivers/gpu/intel_forcewake.h, kernel/drivers/gpu/intel_ggtt.h)
//   2. DisplayPort AUX channel EDID command encoder & reply unpacker (DDI-A..E 0x64010..0x64410)
//      (kernel/drivers/gpu/intel_display.h)
//   3. Gen12+ / Xe / Arc / Xe2 XY_FAST_COLOR_BLT packet builder & device_id BLT selector
//      (kernel/drivers/gpu/intel_gpu_cmds.h)
//   4. UEFI / OVMF FACS 32-bit vs X_FIRMWARE_WAKING_VECTOR policy & low-1-MiB wake page check
//      (kernel/arch/x86_64/acpi_wakeup.h)
//   5. S0ix Modern Standby FADT bit-21 decode & PowerSuspendCheck(SuspendMode*) / PowerSuspendModeProbe()
//      (kernel/power/suspend.h, kernel/power/suspend.cpp)
//   6. Intel PCH/Gen9+ PWM backlight duty/frequency math, safe [1%, max] clamp, AMD DCN read-only
//      PWM decode, and BacklightController AvailableVendorPwm / Unavailable honesty contract
//      (kernel/drivers/power/backlight.h)
//
// Linked production kernel TU (with DUETOS_HOST_TEST=1):
//   - kernel/power/suspend.cpp

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_ggtt.h"
#include "drivers/gpu/intel_gpu_cmds.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/power/backlight.h"
#include "log/klog.h"
#include "power/suspend.h"

#include <array>
#include <cstdlib>
#include <cstring>

using namespace duetos_host_test;
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct MockPowerPlatform
{
    bool has_s3 = false;
    u64 facs_addr = 0ULL;
    u64 cpus_online = 1ULL;
    duetos::arch::AcpiWakeContext wake_ctx{};

    void Reset()
    {
        has_s3 = false;
        facs_addr = 0ULL;
        cpus_online = 1ULL;
        wake_ctx = duetos::arch::AcpiWakeContext{};
        duetos::power::PowerSuspendResetForHostTest();
    }
};

MockPowerPlatform g_plat{};

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4)) << 32u);
}

// ---------------------------------------------------------------------------
// 1. Intel ForceWake generation selection & 64-bit GGTT PTE format (Gen9-Xe2)
// ---------------------------------------------------------------------------

void TestForcewakeGenSelectionAndGgtt()
{
    using namespace duetos::drivers::gpu::intel;

    // Gen9 Skylake / Kaby Lake / Coffee Lake.
    const ForcewakeProfile skl = IntelForcewakeProfile(0x1916u);
    EXPECT_EQ(static_cast<int>(skl.gen), static_cast<int>(IntelGpuGen::Gen9));
    EXPECT_TRUE(skl.verified_gen);
    EXPECT_FALSE(skl.is_discrete);
    EXPECT_EQ(skl.render.set, 0xA278u);
    EXPECT_EQ(skl.render.ack, 0x0D84u);
    EXPECT_EQ(skl.gt.set, 0xA188u);
    EXPECT_EQ(skl.gt.ack, 0x130044u);
    EXPECT_EQ(skl.media.set, 0xA270u);
    EXPECT_FALSE(skl.has_media_vdbox);
    EXPECT_FALSE(skl.use_mtl_gt_ack);
    EXPECT_TRUE(skl.needs_fallback_wa);

    const ForcewakeProfile cfl = IntelForcewakeProfile(0x3E9Bu);
    EXPECT_EQ(static_cast<int>(cfl.gen), static_cast<int>(IntelGpuGen::Gen9));
    EXPECT_TRUE(cfl.verified_gen);

    // Gen11 Ice Lake: introduces FORCEWAKE_MEDIA_VDBOX_GEN11 (0xA540/0x0D50).
    const ForcewakeProfile icl = IntelForcewakeProfile(0x8A52u);
    EXPECT_EQ(static_cast<int>(icl.gen), static_cast<int>(IntelGpuGen::Gen11));
    EXPECT_TRUE(icl.verified_gen);
    EXPECT_TRUE(icl.has_media_vdbox);
    EXPECT_EQ(icl.media.set, 0xA540u);
    EXPECT_EQ(icl.media.ack, 0x0D50u);
    EXPECT_TRUE(icl.needs_fallback_wa);
    EXPECT_FALSE(icl.use_mtl_gt_ack);

    // Gen12 / Xe-LP: Tiger Lake, Alder Lake, Raptor Lake, DG1.
    const ForcewakeProfile tgl = IntelForcewakeProfile(0x9A49u);
    EXPECT_EQ(static_cast<int>(tgl.gen), static_cast<int>(IntelGpuGen::Gen12XeLp));
    EXPECT_TRUE(tgl.verified_gen);
    EXPECT_FALSE(tgl.is_discrete);
    EXPECT_TRUE(tgl.has_media_vdbox);
    EXPECT_EQ(tgl.media.set, 0xA540u);
    EXPECT_EQ(tgl.gt.ack, 0x130044u);
    EXPECT_FALSE(tgl.needs_fallback_wa);

    const ForcewakeProfile adl = IntelForcewakeProfile(0x4680u);
    EXPECT_EQ(static_cast<int>(adl.gen), static_cast<int>(IntelGpuGen::Gen12XeLp));
    EXPECT_TRUE(adl.verified_gen);

    const ForcewakeProfile dg1 = IntelForcewakeProfile(0x4905u);
    EXPECT_EQ(static_cast<int>(dg1.gen), static_cast<int>(IntelGpuGen::Gen12XeLp));
    EXPECT_TRUE(dg1.is_discrete);

    // Arc Alchemist (DG2 / Xe-HPG).
    const ForcewakeProfile arc = IntelForcewakeProfile(0x56A0u);
    EXPECT_EQ(static_cast<int>(arc.gen), static_cast<int>(IntelGpuGen::XeHpgAlchemist));
    EXPECT_TRUE(arc.verified_gen);
    EXPECT_TRUE(arc.is_discrete);
    EXPECT_EQ(arc.render.set, 0xA278u);
    EXPECT_EQ(arc.gt.set, 0xA188u);
    EXPECT_EQ(arc.gt.ack, 0x130044u);
    EXPECT_EQ(arc.media.set, 0xA540u);
    EXPECT_FALSE(arc.use_mtl_gt_ack);
    EXPECT_FALSE(arc.needs_fallback_wa);

    // Meteor Lake (Xe-LPG): GT ACK moves to FORCEWAKE_ACK_GT_MTL (0x0DF0).
    const ForcewakeProfile mtl = IntelForcewakeProfile(0x7D55u);
    EXPECT_EQ(static_cast<int>(mtl.gen), static_cast<int>(IntelGpuGen::XeLpgMeteorLake));
    EXPECT_TRUE(mtl.verified_gen);
    EXPECT_FALSE(mtl.is_discrete);
    EXPECT_TRUE(mtl.use_mtl_gt_ack);
    EXPECT_EQ(mtl.gt.set, 0xA188u);
    EXPECT_EQ(mtl.gt.ack, 0x0DF0u);
    EXPECT_EQ(mtl.media.set, 0xA540u);

    // Xe2: Lunar Lake (integrated) & Battlemage (discrete).
    const ForcewakeProfile lnl = IntelForcewakeProfile(0x64A0u);
    EXPECT_EQ(static_cast<int>(lnl.gen), static_cast<int>(IntelGpuGen::Xe2Battlemage));
    EXPECT_TRUE(lnl.verified_gen);
    EXPECT_FALSE(lnl.is_discrete);
    EXPECT_TRUE(lnl.use_mtl_gt_ack);
    EXPECT_EQ(lnl.gt.ack, 0x0DF0u);

    const ForcewakeProfile bmg = IntelForcewakeProfile(0xE20Bu);
    EXPECT_EQ(static_cast<int>(bmg.gen), static_cast<int>(IntelGpuGen::Xe2Battlemage));
    EXPECT_TRUE(bmg.verified_gen);
    EXPECT_TRUE(bmg.is_discrete);
    EXPECT_TRUE(bmg.use_mtl_gt_ack);
    EXPECT_EQ(bmg.render.set, 0xA278u);
    EXPECT_EQ(bmg.gt.set, 0xA188u);
    EXPECT_EQ(bmg.gt.ack, 0x0DF0u);
    EXPECT_EQ(bmg.media.set, 0xA540u);

    // Unknown device_id must fail the verified_gen hardware-safety gate.
    const ForcewakeProfile unk = IntelForcewakeProfile(0x1234u);
    EXPECT_EQ(static_cast<int>(unk.gen), static_cast<int>(IntelGpuGen::Unknown));
    EXPECT_FALSE(unk.verified_gen);

    // Masked-bit encoders.
    EXPECT_EQ(MaskedBitEnable(kFwKernelBit), 0x00010001u);
    EXPECT_EQ(MaskedBitDisable(kFwKernelBit), 0x00010000u);
    EXPECT_EQ(MaskedBitEnable(kFwFallbackBit), 0x80008000u);
    EXPECT_EQ(MaskedBitDisable(kFwFallbackBit), 0x80000000u);

    // 64-bit GGTT PTE format across Gen9–Xe2.
    EXPECT_EQ(EncodeGgttPte(0x0000000123450000ULL), 0x0000000123450001ULL);
    EXPECT_EQ(EncodeGgttPte(0xFFFF000012345000ULL), 0x0000000012345001ULL);
    EXPECT_TRUE(GgttPhysAddrSupported(0x00003FFFFFFFF000ULL, IntelGpuGen::Gen9));
    EXPECT_FALSE(GgttPhysAddrSupported(0x0000400000000000ULL, IntelGpuGen::Gen9));
    EXPECT_FALSE(GgttPhysAddrSupported(0x12345001ULL, IntelGpuGen::Gen12XeLp));
    EXPECT_TRUE(GgttPhysAddrSupported(0x0000FFFFFFFFF000ULL, IntelGpuGen::Xe2Battlemage));

    // Gen9 ignores local_mem and PAT bits; DG2 allows LM bit 1; MTL encodes PAT[1:0] in [4:3];
    // Xe2 encodes PAT[1:0] in [4:3] and PAT[2] in bit 52.
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::Gen9, 3u, true), 0x12345001ULL);
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::XeHpgAlchemist, 0u, false), 0x12345001ULL);
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::XeHpgAlchemist, 0u, true), 0x12345003ULL);
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::XeLpgMeteorLake, 2u, false), 0x12345011ULL);
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::Xe2Battlemage, 5u, false),
              (0x12345009ULL | kGgttXe2PatBit2));
    EXPECT_EQ(EncodeGgttPteForGen(0x12345000ULL, IntelGpuGen::Xe2Battlemage, 0u, false), 0x12345001ULL);
}

// ---------------------------------------------------------------------------
// 2. DisplayPort AUX channel EDID command encoding & reply unpacker
// ---------------------------------------------------------------------------

void TestDpAuxEdidEncoding()
{
    using namespace duetos::drivers::gpu::intel;

    // Register offset table: DDI-A..E = 0x64010..0x64410, DATA1..5 = +4..+20.
    EXPECT_EQ(DpAuxChCtlReg(0u), 0x64010u);
    EXPECT_EQ(DpAuxChCtlReg(1u), 0x64110u);
    EXPECT_EQ(DpAuxChCtlReg(2u), 0x64210u);
    EXPECT_EQ(DpAuxChCtlReg(3u), 0x64310u);
    EXPECT_EQ(DpAuxChCtlReg(4u), 0x64410u);
    EXPECT_EQ(DpAuxChCtlReg(5u), 0u);
    EXPECT_EQ(DpAuxChDataReg(0u, 0u), 0x64014u);
    EXPECT_EQ(DpAuxChDataReg(0u, 4u), 0x64024u);
    EXPECT_EQ(DpAuxChDataReg(4u, 0u), 0x64414u);
    EXPECT_EQ(DpAuxChDataReg(4u, 4u), 0x64424u);
    EXPECT_EQ(DpAuxChDataReg(0u, 5u), 0u);

    // Control word encoding bounds.
    EXPECT_EQ(EncodeDpAuxCtl(0u), 0u);
    EXPECT_EQ(EncodeDpAuxCtl(21u), 0u);
    EXPECT_EQ(EncodeDpAuxCtl(3u), 0xDE3003FFu);
    EXPECT_EQ(EncodeDpAuxCtl(4u), 0xDE4003FFu);
    EXPECT_EQ(EncodeDpAuxCtl(5u), 0xDE5003FFu);
    EXPECT_EQ(DpAuxRxByteCount(0x409003FFu), 9u);

    // EDID offset-set write: 1 byte (0x00) to I2C slave 0x50 with MOT=true.
    const u8 off0 = 0x00u;
    const DpAuxMessage wr0 = EncodeDpAuxI2cWrite(0x50u, &off0, 1u, /*mot=*/true);
    EXPECT_EQ(wr0.tx_bytes, 5u);
    EXPECT_EQ(wr0.ctl, 0xDE5003FFu);
    EXPECT_EQ(wr0.data[0], 0x40005000u);
    EXPECT_EQ(wr0.data[1], 0x00000000u);

    // Non-zero EDID offset write (0x80) to slave 0x50 with MOT=true.
    const u8 off128 = 0x80u;
    const DpAuxMessage wr128 = EncodeDpAuxI2cWrite(0x50u, &off128, 1u, /*mot=*/true);
    EXPECT_EQ(wr128.tx_bytes, 5u);
    EXPECT_EQ(wr128.data[0], 0x40005000u);
    EXPECT_EQ(wr128.data[1], 0x80000000u);

    // 16-byte EDID chunk read with MOT=true.
    const DpAuxMessage rd16 = EncodeDpAuxI2cRead(0x50u, 16u, /*mot=*/true);
    EXPECT_EQ(rd16.tx_bytes, 4u);
    EXPECT_EQ(rd16.ctl, 0xDE4003FFu);
    EXPECT_EQ(rd16.data[0], 0x5000500Fu);

    // Address-only I2C STOP (len=0, MOT=false).
    const DpAuxMessage stop = EncodeDpAuxI2cWrite(0x50u, nullptr, 0u, /*mot=*/false);
    EXPECT_EQ(stop.tx_bytes, 3u);
    EXPECT_EQ(stop.ctl, 0xDE3003FFu);
    EXPECT_EQ(stop.data[0], 0x00005000u);

    // Invalid oversized payload / null payload rejection.
    EXPECT_EQ(EncodeDpAuxI2cWrite(0x50u, nullptr, 1u, true).tx_bytes, 0u);
    EXPECT_EQ(EncodeDpAuxI2cWrite(0x50u, &off0, 17u, true).tx_bytes, 0u);
    EXPECT_EQ(EncodeDpAuxI2cRead(0x50u, 17u, true).tx_bytes, 0u);

    // Reply header decode & big-endian payload unpack of standard 8-byte EDID magic.
    const u32 ack_reply[kDpAuxDataWords] = {0x0000FFFFu, 0xFFFFFFFFu, 0x00AABBCCu, 0u, 0u};
    EXPECT_EQ(DpAuxReplyCode(ack_reply[0]), kDpAuxReplyAck);
    EXPECT_EQ(DpAuxReplyCode(0x80000000u), kDpAuxReplyI2cDefer);
    EXPECT_EQ(DpAuxReplyCode(0x40000000u), kDpAuxReplyI2cNack);

    u8 edid_hdr[8]{};
    EXPECT_EQ(DpAuxUnpackReplyData(ack_reply, 9u, edid_hdr, 8u), 8u);
    EXPECT_EQ(edid_hdr[0], 0x00u);
    EXPECT_EQ(edid_hdr[1], 0xFFu);
    EXPECT_EQ(edid_hdr[6], 0xFFu);
    EXPECT_EQ(edid_hdr[7], 0x00u);

    // Edge cases: rx_bytes <= 1, null output, short output cap.
    EXPECT_EQ(DpAuxUnpackReplyData(ack_reply, 1u, edid_hdr, 8u), 0u);
    EXPECT_EQ(DpAuxUnpackReplyData(ack_reply, 9u, nullptr, 8u), 0u);
    u8 short_buf[3]{};
    EXPECT_EQ(DpAuxUnpackReplyData(ack_reply, 9u, short_buf, 3u), 3u);
    EXPECT_EQ(short_buf[0], 0x00u);
    EXPECT_EQ(short_buf[1], 0xFFu);
    EXPECT_EQ(short_buf[2], 0xFFu);
}

// ---------------------------------------------------------------------------
// 3. Gen12+ / Xe XY_FAST_COLOR_BLT packet builder & device_id selector
// ---------------------------------------------------------------------------

void TestFastColorBltEncoding()
{
    using namespace duetos::drivers::gpu::intel;

    // Legacy Gen9/11 select XY_COLOR_BLT; Gen12+/Arc/MTL/Xe2 select XY_FAST_COLOR_BLT.
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x1916u)), static_cast<int>(IntelBltKind::LegacyColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x3E9Bu)), static_cast<int>(IntelBltKind::LegacyColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x8A52u)), static_cast<int>(IntelBltKind::LegacyColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x9A49u)), static_cast<int>(IntelBltKind::FastColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x4680u)), static_cast<int>(IntelBltKind::FastColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x56A0u)), static_cast<int>(IntelBltKind::FastColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x7D55u)), static_cast<int>(IntelBltKind::FastColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0x64A0u)), static_cast<int>(IntelBltKind::FastColorBlt));
    EXPECT_EQ(static_cast<int>(IntelSelectBltKind(0xE20Bu)), static_cast<int>(IntelBltKind::FastColorBlt));

    // Integrated Gen12+/Xe2 (target_sysmem=false).
    const FastColorBltPacket igpu_pkt =
        EncodeFastColorBlt(0x00000002CAFE0000ULL, 4096u, 16u, 32u, 144u, 96u, 0xFF112233u, /*target_sysmem=*/false);
    EXPECT_EQ(igpu_pkt.dw[0], 0x5110000Eu);
    EXPECT_EQ(igpu_pkt.dw[1], 4095u); // linear pitch - 1
    EXPECT_EQ(igpu_pkt.dw[2], (32u << 16u) | 16u);
    EXPECT_EQ(igpu_pkt.dw[3], (96u << 16u) | 144u);
    EXPECT_EQ(igpu_pkt.dw[4], 0xCAFE0000u);
    EXPECT_EQ(igpu_pkt.dw[5], 0x00000002u);
    EXPECT_EQ(igpu_pkt.dw[6], 0u);
    EXPECT_EQ(igpu_pkt.dw[7], 0xFF112233u);
    for (u32 i = 8u; i < kXyFastColorBltDwords; ++i)
        EXPECT_EQ(igpu_pkt.dw[i], 0u);

    // Discrete DG2/Battlemage targeting GGTT-mapped host DRAM (target_sysmem=true -> DW6 bit 31).
    const FastColorBltPacket dgpu_pkt =
        EncodeFastColorBlt(0x0000000180000000ULL, 7680u, 10u, 20u, 110u, 70u, 0xFF3366CCu, /*target_sysmem=*/true);
    EXPECT_EQ(dgpu_pkt.dw[0], 0x5110000Eu);
    EXPECT_EQ(dgpu_pkt.dw[1], 7679u);
    EXPECT_EQ(dgpu_pkt.dw[4], 0x80000000u);
    EXPECT_EQ(dgpu_pkt.dw[5], 0x00000001u);
    EXPECT_EQ(dgpu_pkt.dw[6], kXyFastColorBltTargetSysMem);
    EXPECT_EQ(dgpu_pkt.dw[7], 0xFF3366CCu);

    // Zero pitch does not underflow.
    EXPECT_EQ(EncodeFastColorBlt(0x1000ULL, 0u, 0u, 0u, 1u, 1u, 0u, false).dw[1], 0u);
}

// ---------------------------------------------------------------------------
// 4. UEFI FACS 32-bit vs X_FIRMWARE_WAKING_VECTOR policy & low-1MiB guard
// ---------------------------------------------------------------------------

void TestFacsWakingVectorPolicy()
{
    using namespace duetos::arch;

    // Low-1-MiB trampoline physical page reservation bounds.
    EXPECT_TRUE(AcpiWakePhysPageValid(kAcpiWakePhys, 0x1000ULL));
    EXPECT_TRUE(AcpiWakePhysPageValid(0x9000ULL, 0x1000ULL));
    EXPECT_TRUE(AcpiWakePhysPageValid(0xFF000ULL, 0x1000ULL));
    EXPECT_FALSE(AcpiWakePhysPageValid(0x0000ULL, 0x1000ULL));   // IVT/BDA
    EXPECT_FALSE(AcpiWakePhysPageValid(0x8000ULL, 0x1000ULL));   // AP trampoline overlap
    EXPECT_FALSE(AcpiWakePhysPageValid(0x9100ULL, 0x1000ULL));   // not 4 KiB page-aligned
    EXPECT_FALSE(AcpiWakePhysPageValid(0x100000ULL, 0x1000ULL)); // >= 1 MiB
    EXPECT_FALSE(AcpiWakePhysPageValid(0x9000ULL, 0ULL));        // empty blob
    EXPECT_FALSE(AcpiWakePhysPageValid(0x9000ULL, 0x1001ULL));   // exceeds 1 page

    // Helper to synthesize a valid 64-byte FACS buffer.
    auto make_facs = [](u8 version, u32 flags, u32 vec32, u64 xvec64, u32 ospm_flags) -> std::array<u8, 64>
    {
        std::array<u8, 64> buf{};
        buf[0] = static_cast<u8>('F');
        buf[1] = static_cast<u8>('A');
        buf[2] = static_cast<u8>('C');
        buf[3] = static_cast<u8>('S');
        WriteLe32(buf.data() + kFacsOffLength, 64u);
        WriteLe32(buf.data() + kFacsOffFirmwareWakingVector, vec32);
        WriteLe32(buf.data() + kFacsOffFlags, flags);
        WriteLe64(buf.data() + kFacsOffXFirmwareWakingVector, xvec64);
        buf[kFacsOffVersion] = version;
        WriteLe32(buf.data() + kFacsOffOspmFlags, ospm_flags);
        return buf;
    };

    // Case A: UEFI / OVMF v2 FACS with stale non-zero X_FIRMWARE_WAKING_VECTOR & 64BIT_WAKE_F.
    // Publishing 32-bit real-mode 0x9000 MUST zero offset 24 and clear OspmFlags bit 0!
    {
        auto facs = make_facs(/*version=*/2u, kFacsFlag64BitWakeSupported, 0xDEAD0000u, 0x0000000180009000ULL,
                              kFacsOspmFlag64BitWake | 0x4u);
        const FacsWakeArmResult r =
            FacsApplyRealModeWakingVector(facs.data(), static_cast<u32>(facs.size()), static_cast<u32>(kAcpiWakePhys));
        EXPECT_EQ(static_cast<int>(r.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_EQ(r.written_vector32, 0x9000u);
        EXPECT_EQ(r.written_x_vector64, 0ULL);
        EXPECT_TRUE(r.cleared_x_vector);
        EXPECT_TRUE(r.cleared_64bit_ospm_flag);
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x9000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0ULL);
        // Other OSPM flag bits are preserved while bit 0 is cleared.
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffOspmFlags), 0x4u);
    }

    // Case B: Version-0 64-byte FACS that still carried a stale 64-bit X vector must also be zeroed!
    {
        auto facs = make_facs(/*version=*/0u, 0u, 0u, 0xCAFEBABE12340000ULL, 0u);
        const FacsWakeArmResult r = FacsApplyRealModeWakingVector(facs.data(), static_cast<u32>(facs.size()), 0x9000u);
        EXPECT_EQ(static_cast<int>(r.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_EQ(ReadLe32(facs.data() + kFacsOffFirmwareWakingVector), 0x9000u);
        EXPECT_EQ(ReadLe64(facs.data() + kFacsOffXFirmwareWakingVector), 0ULL);
    }

    // Case C: Negative validation (null, bad signature, truncated length, bad vector).
    {
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(nullptr, 64u, 0x9000u).status),
                  static_cast<int>(FacsWakePolicyStatus::NullTable));

        auto bad_sig = make_facs(2u, 0u, 0u, 0ULL, 0u);
        bad_sig[0] = static_cast<u8>('X');
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(bad_sig.data(), 64u, 0x9000u).status),
                  static_cast<int>(FacsWakePolicyStatus::BadSignature));

        auto trunc = make_facs(2u, 0u, 0u, 0ULL, 0u);
        WriteLe32(trunc.data() + kFacsOffLength, 32u);
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(trunc.data(), 64u, 0x9000u).status),
                  static_cast<int>(FacsWakePolicyStatus::TruncatedLength));

        auto ok_facs = make_facs(2u, 0u, 0u, 0ULL, 0u);
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(ok_facs.data(), 64u, 0u).status),
                  static_cast<int>(FacsWakePolicyStatus::InvalidVector));
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(ok_facs.data(), 64u, 0x9008u).status),
                  static_cast<int>(FacsWakePolicyStatus::InvalidVector));
        EXPECT_EQ(static_cast<int>(FacsApplyRealModeWakingVector(ok_facs.data(), 64u, 0x100000u).status),
                  static_cast<int>(FacsWakePolicyStatus::InvalidVector));
    }

    // Case D: 64-bit waking vector counterpart (ACPI §5.2.10).
    {
        auto no64 = make_facs(/*version=*/2u, /*flags=*/0u, 0x9000u, 0ULL, 0u);
        EXPECT_EQ(static_cast<int>(FacsApply64BitWakingVector(no64.data(), 64u, 0x123400000ULL).status),
                  static_cast<int>(FacsWakePolicyStatus::Unsupported64BitWake));

        auto yes64 = make_facs(/*version=*/2u, kFacsFlag64BitWakeSupported, 0x9000u, 0ULL, 0u);
        const FacsWakeArmResult r64 = FacsApply64BitWakingVector(yes64.data(), 64u, 0x000000018000A000ULL);
        EXPECT_EQ(static_cast<int>(r64.status), static_cast<int>(FacsWakePolicyStatus::Ok));
        EXPECT_EQ(ReadLe32(yes64.data() + kFacsOffFirmwareWakingVector), 0u);
        EXPECT_EQ(ReadLe64(yes64.data() + kFacsOffXFirmwareWakingVector), 0x000000018000A000ULL);
        EXPECT_EQ(ReadLe32(yes64.data() + kFacsOffOspmFlags) & kFacsOspmFlag64BitWake, kFacsOspmFlag64BitWake);
    }
}

// ---------------------------------------------------------------------------
// 5. S0ix Modern Standby FADT bit-21 decode & PowerSuspendCheck(SuspendMode*)
// ---------------------------------------------------------------------------

void TestS0ixFadtAndSuspendMode()
{
    using namespace duetos::power;

    // Pure FADT decoder tests.
    std::array<u8, kFadtMinFlagsLength> fadt{};
    fadt[0] = static_cast<u8>('F');
    fadt[1] = static_cast<u8>('A');
    fadt[2] = static_cast<u8>('C');
    fadt[3] = static_cast<u8>('P');
    WriteLe32(fadt.data() + kFadtOffsetFlags, kFadtFlagLowPowerS0IdleCapable | kFadtFlagHwReducedAcpi);

    const FadtS0ixCapabilities caps = DecodeFadtS0ixCapabilities(fadt.data(), static_cast<u32>(fadt.size()));
    EXPECT_TRUE(caps.valid);
    EXPECT_TRUE(caps.low_power_s0_idle_capable);
    EXPECT_TRUE(caps.hw_reduced_acpi);
    EXPECT_EQ(caps.raw_flags, (1u << 21u) | (1u << 20u));

    // Bit 21 clear -> S0ix false.
    WriteLe32(fadt.data() + kFadtOffsetFlags, 1u << 10u); // RESET_REG_SUP only
    const FadtS0ixCapabilities caps_no = DecodeFadtS0ixCapabilities(fadt.data(), static_cast<u32>(fadt.size()));
    EXPECT_TRUE(caps_no.valid);
    EXPECT_FALSE(caps_no.low_power_s0_idle_capable);
    EXPECT_FALSE(caps_no.hw_reduced_acpi);

    // Invalid inputs rejected cleanly.
    EXPECT_FALSE(DecodeFadtS0ixCapabilities(nullptr, 116u).valid);
    EXPECT_FALSE(DecodeFadtS0ixCapabilities(fadt.data(), 115u).valid);
    fadt[0] = static_cast<u8>('X');
    EXPECT_FALSE(DecodeFadtS0ixCapabilities(fadt.data(), 116u).valid);

    // Pure classification matrix.
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(false, false, false)), static_cast<int>(SuspendMode::Unsupported));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(true, false, false)), static_cast<int>(SuspendMode::Unsupported));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(false, true, false)), static_cast<int>(SuspendMode::Unsupported));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(true, true, false)), static_cast<int>(SuspendMode::S3));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(true, true, true)), static_cast<int>(SuspendMode::S3));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(false, false, true)), static_cast<int>(SuspendMode::S0ixReady));
    EXPECT_EQ(static_cast<int>(ClassifySuspendMode(true, false, true)), static_cast<int>(SuspendMode::S0ixReady));
    EXPECT_STREQ(SuspendModeName(SuspendMode::S3), "s3");
    EXPECT_STREQ(SuspendModeName(SuspendMode::S0ixReady), "s0ix-ready");
    EXPECT_STREQ(SuspendModeName(SuspendMode::Unsupported), "unsupported");

    // Live kernel/power/suspend.cpp PowerSuspendCheck(SuspendMode*) & PowerSuspendModeProbe().
    // A) QEMU without S3 and without S0ix -> Unsupported / NoAcpiSleepState.
    g_plat.Reset();
    SuspendMode mode = SuspendMode::S3;
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck(&mode)), static_cast<int>(SuspendOutcome::NoAcpiSleepState));
    EXPECT_EQ(static_cast<int>(mode), static_cast<int>(SuspendMode::Unsupported));
    EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::Unsupported));

    // B) Modern Standby laptop (no \_S3, no FACS, FADT bit 21 set) -> S0ixReady.
    g_plat.Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable | kFadtFlagHwReducedAcpi, true);
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck(&mode)), static_cast<int>(SuspendOutcome::NoAcpiSleepState));
    EXPECT_EQ(static_cast<int>(mode), static_cast<int>(SuspendMode::S0ixReady));
    EXPECT_EQ(static_cast<int>(PowerSuspendModeProbe()), static_cast<int>(SuspendMode::S0ixReady));

    // C) Classic S3 platform (QEMU SeaBIOS / desktop / dual-mode laptop) -> S3 / Cycled.
    g_plat.Reset();
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck(&mode)), static_cast<int>(SuspendOutcome::Cycled));
    EXPECT_EQ(static_cast<int>(mode), static_cast<int>(SuspendMode::S3));
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::Cycled));

    // D) Veto still binds while still surfacing detected SuspendMode when requested.
    EXPECT_TRUE(PowerSuspendVeto("test-veto", "host unit test veto"));
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck(&mode)), static_cast<int>(SuspendOutcome::DeviceRefused));
    EXPECT_EQ(static_cast<int>(mode), static_cast<int>(SuspendMode::S3));
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::DeviceRefused));
    g_plat.Reset();
}

// ---------------------------------------------------------------------------
// 6. Intel PCH PWM duty math, AMD DCN read-only probe & BacklightController
// ---------------------------------------------------------------------------

struct MockIntelPwmRegs
{
    u32 ctl1 = duetos::drivers::power::kIntelBlcPwmEnableBit;
    u32 ctl2 = (0x0400u << 16u) | 0x0200u; // freq = 1024, duty = 512 (50%)
    bool inverted = false;
    u32 write_count = 0u;
};

bool MockPwmReadLevels(void*, u32* levels, u32 cap, u32* count)
{
    u32 n = 0u;
    for (u32 p = 1u; p <= 100u && n < cap; ++p)
        levels[n++] = p;
    *count = n;
    return true;
}

bool MockPwmGetLevel(void* ctx, u32* level)
{
    auto* r = static_cast<MockIntelPwmRegs*>(ctx);
    const auto st = duetos::drivers::power::IntelPchPwmDecode(r->ctl1, r->ctl2);
    if (!st.valid)
        return false;
    *level = duetos::drivers::power::IntelPchPwmDutyToPercent(st.duty, st.freq, r->inverted);
    return true;
}

bool MockPwmSetLevel(void* ctx, u32 level)
{
    auto* r = static_cast<MockIntelPwmRegs*>(ctx);
    r->ctl2 = duetos::drivers::power::IntelPchPwmUpdateCtl2DutyOnly(r->ctl2, static_cast<i32>(level), r->inverted);
    ++r->write_count;
    return true;
}

void TestVendorPwmBacklight()
{
    using namespace duetos::drivers::power;

    // Decode valid, disabled, zero-freq, and dead-bus (0xFFFFFFFF) registers.
    const IntelPchPwmState ok = IntelPchPwmDecode(kIntelBlcPwmEnableBit, (1000u << 16u) | 500u);
    EXPECT_TRUE(ok.valid);
    EXPECT_TRUE(ok.enabled);
    EXPECT_FALSE(ok.inverted);
    EXPECT_EQ(ok.freq, u16(1000));
    EXPECT_EQ(ok.duty, u16(500));
    EXPECT_EQ(IntelPchPwmDutyToPercent(ok.duty, ok.freq, false), u8(50));

    // Active-low inverted polarity decode & percentage conversion.
    const IntelPchPwmState inv =
        IntelPchPwmDecode(kIntelBlcPwmEnableBit | kIntelBlcPwmPolarityBit, (1000u << 16u) | 250u);
    EXPECT_TRUE(inv.valid);
    EXPECT_TRUE(inv.inverted);
    EXPECT_EQ(IntelPchPwmDutyToPercent(inv.duty, inv.freq, true), u8(75));

    // Invalid states: PWM disabled, freq == 0, dead MMIO decode.
    EXPECT_FALSE(IntelPchPwmDecode(0u, (1000u << 16u) | 500u).valid);
    EXPECT_FALSE(IntelPchPwmDecode(kIntelBlcPwmEnableBit, 0x00000500u).valid);
    EXPECT_FALSE(IntelPchPwmDecode(0xFFFFFFFFu, (1000u << 16u) | 500u).valid);
    EXPECT_FALSE(IntelPchPwmDecode(kIntelBlcPwmEnableBit, 0xFFFFFFFFu).valid);
    EXPECT_EQ(IntelPchPwmDutyToPercent(500u, 0u, false), kBacklightLevelUnknown);

    // Safe duty math: clamps <= 0% to 1% floor (never blanks to 0), caps >100% to freq,
    // and strictly preserves upper 16-bit frequency in BLC_PWM_PCH_CTL2!
    const u32 base_ctl2 = (0x0BB8u << 16u) | 0x05DCu; // freq = 3000, duty = 1500 (50%)
    const u32 upd_zero = IntelPchPwmUpdateCtl2DutyOnly(base_ctl2, 0, false);
    EXPECT_EQ(upd_zero & kIntelBlcPwmFreqMask, base_ctl2 & kIntelBlcPwmFreqMask); // freq preserved!
    EXPECT_EQ(upd_zero & kIntelBlcPwmDutyMask, 30u);                              // 1% of 3000 = 30 (non-zero!)

    const u32 upd_neg = IntelPchPwmUpdateCtl2DutyOnly(base_ctl2, -50, false);
    EXPECT_EQ(upd_neg & kIntelBlcPwmFreqMask, base_ctl2 & kIntelBlcPwmFreqMask);
    EXPECT_EQ(upd_neg & kIntelBlcPwmDutyMask, 30u);

    const u32 upd_max = IntelPchPwmUpdateCtl2DutyOnly(base_ctl2, 150, false);
    EXPECT_EQ(upd_max & kIntelBlcPwmFreqMask, base_ctl2 & kIntelBlcPwmFreqMask);
    EXPECT_EQ(upd_max & kIntelBlcPwmDutyMask, 3000u);

    // Inverted polarity safe update: 1% active -> duty = freq - 30 = 2970; 100% active -> duty = 0.
    const u32 upd_inv_min = IntelPchPwmUpdateCtl2DutyOnly(base_ctl2, 0, true);
    EXPECT_EQ(upd_inv_min & kIntelBlcPwmFreqMask, base_ctl2 & kIntelBlcPwmFreqMask);
    EXPECT_EQ(upd_inv_min & kIntelBlcPwmDutyMask, 2970u);
    const u32 upd_inv_max = IntelPchPwmUpdateCtl2DutyOnly(base_ctl2, 100, true);
    EXPECT_EQ(upd_inv_max & kIntelBlcPwmDutyMask, 0u);

    // Small frequency (freq = 50): ceil(1% of 50) = 1 (never 0).
    EXPECT_EQ(IntelPchPwmPercentToSafeDuty(0, 50u, false), u16(1));
    EXPECT_EQ(IntelPchPwmPercentToSafeDuty(100, 50u, false), u16(50));
    EXPECT_EQ(IntelPchPwmPercentToSafeDuty(50, 0u, false), u16(0));

    // AMD DCN read-only PWM level probe decode.
    EXPECT_FALSE(AmdDcnPwmDecodeLevel(0u).valid);
    EXPECT_FALSE(AmdDcnPwmDecodeLevel(0xFFFFFFFFu).valid);
    EXPECT_FALSE(AmdDcnPwmDecodeLevel(0x0000FFFFu).valid); // level bits [31:16] == 0
    const AmdDcnPwmProbeResult amd_half = AmdDcnPwmDecodeLevel(0x80000000u);
    EXPECT_TRUE(amd_half.valid);
    EXPECT_EQ(amd_half.raw_level, u16(0x8000u));
    EXPECT_EQ(amd_half.level_pct, u8(50));
    const AmdDcnPwmProbeResult amd_full = AmdDcnPwmDecodeLevel(0xFFFF0000u);
    EXPECT_TRUE(amd_full.valid);
    EXPECT_EQ(amd_full.level_pct, u8(100));

    // BacklightController with AvailableVendorPwm backend.
    MockIntelPwmRegs regs{};
    const BacklightOps pwm_ops{MockPwmReadLevels, MockPwmGetLevel, MockPwmSetLevel, &regs};
    BacklightController ctrl{};
    EXPECT_TRUE(ctrl.Probe(pwm_ops, BacklightStatus::AvailableVendorPwm));
    EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::AvailableVendorPwm));
    EXPECT_STREQ(BacklightStatusName(ctrl.Snapshot().status), "Vendor PWM");
    EXPECT_TRUE(ctrl.Snapshot().level_valid);
    EXPECT_EQ(ctrl.Snapshot().level_pct, u8(50));

    u8 applied = 0u;
    EXPECT_EQ(static_cast<int>(ctrl.SetPercent(0, &applied)), static_cast<int>(BacklightOpResult::Ok));
    EXPECT_EQ(applied, u8(1)); // snapped to safe [1..100] minimum
    EXPECT_EQ(regs.ctl2 & kIntelBlcPwmFreqMask, 0x04000000u);
    EXPECT_TRUE((regs.ctl2 & kIntelBlcPwmDutyMask) >= 1u);

    EXPECT_EQ(static_cast<int>(ctrl.StepUp(&applied)), static_cast<int>(BacklightOpResult::Ok));
    EXPECT_EQ(applied, u8(11));
    EXPECT_EQ(regs.write_count, 2u);

    // Reject Probe(..., BacklightStatus::Unavailable) honestly.
    EXPECT_FALSE(ctrl.Probe(pwm_ops, BacklightStatus::Unavailable));
    EXPECT_EQ(static_cast<int>(ctrl.Snapshot().status), static_cast<int>(BacklightStatus::Unavailable));
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel symbol stubs for linked kernel/power/suspend.cpp
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void LapicResume() {}
void IoApicResume() {}
void HpetResume() {}
u64 TssCurrentRsp0()
{
    return 0xFFFF800000100000ULL;
}
u64 SmpCpusOnline()
{
    return g_plat.cpus_online;
}
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_plat.wake_ctx;
}
bool AcpiWakeArm()
{
    return true;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext*, void (*)())
{
    return 0u;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::acpi
{
bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb)
{
    if (state != 3u || !g_plat.has_s3)
        return false;
    if (slp_typa != nullptr)
        *slp_typa = 5u;
    if (slp_typb != nullptr)
        *slp_typb = 5u;
    return true;
}
u64 FacsAddress()
{
    return g_plat.facs_addr;
}
u32 AcpiRunSleepPrep(u8)
{
    return 0u;
}
void AcpiSleepWriteControl(u8, u8) {}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

int main()
{
    TestForcewakeGenSelectionAndGgtt();
    TestDpAuxEdidEncoding();
    TestFastColorBltEncoding();
    TestFacsWakingVectorPolicy();
    TestS0ixFadtAndSuspendMode();
    TestVendorPwmBacklight();
    return finish_main("intel_igpu_power_wave23");
}
