/*
 * DuetOS — AMD GFX9..GFX12 PM4 & SDMA v5/v6 command encoders. See amd_gpu_cmds.h.
 *
 * Proven at COMPILE time by the static_asserts below against values
 * derived from AMD `soc15d.h` / `nvd.h` / `sdma_pkt_open.h` layouts,
 * plus runtime ring wrap/full verification in `AmdGpuCmdsSelfTest()`.
 */

#include "drivers/gpu/amd_gpu_cmds.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::drivers::gpu::amd
{

// Existing PM4 compile-time proofs (preserved verbatim).
static_assert(kPacket3Type == 0xC0000000u, "PM4 type-3 tag");
static_assert(EncodePacket3(kPacket3Nop, 0u) == 0xC0001000u, "PACKET3(NOP,0)");
static_assert(EncodePacket3(kPacket3WriteData, 3u) == 0xC0033700u, "PACKET3(WRITE_DATA,3)");
static_assert(kWriteDataControlMemMe == 0x00100500u, "WRITE_DATA control (DST_SEL=mem|WR_CONFIRM|ENGINE=ME)");
constexpr WriteDataPacket kWdTest = EncodeWriteData(0x800000ull, 0xCAFEF00Du);
static_assert(kWdTest.dw[0] == 0xC0033700u, "write_data header");
static_assert(kWdTest.dw[1] == 0x00100500u, "write_data control");
static_assert(kWdTest.dw[2] == 0x00800000u, "write_data addr lo");
static_assert(kWdTest.dw[3] == 0x00000000u, "write_data addr hi");
static_assert(kWdTest.dw[4] == 0xCAFEF00Du, "write_data value");

constexpr WriteDataPacket kPm4WdTest = EncodePm4WriteData(0x800000ull, 0xCAFEF00Du);
static_assert(kPm4WdTest.dw[0] == kWdTest.dw[0] && kPm4WdTest.dw[4] == kWdTest.dw[4], "EncodePm4WriteData parity");
static_assert(AmdIpGfxGenFromAsicGen(AmdAsicGen::Gfx9) == AmdIpGfxGen::Gfx9, "AsicGen -> IpGfxGen GFX9");
static_assert(AmdIpGfxGenFromAsicGen(AmdAsicGen::Gfx10_3) == AmdIpGfxGen::Gfx10_3, "AsicGen -> IpGfxGen GFX10.3");
static_assert(AmdIpGfxGenFromAsicGen(AmdAsicGen::Gfx12) == AmdIpGfxGen::Gfx12, "AsicGen -> IpGfxGen GFX12");
static_assert(AmdSdmaVersionForAsic(AmdAsicGen::Gfx10_3) == AmdSdmaVersion::V5, "GFX10.3 uses SDMA v5");
static_assert(AmdSdmaVersionForAsic(AmdAsicGen::Gfx11) == AmdSdmaVersion::V6, "GFX11 uses SDMA v6");
static_assert(AmdSdmaVersionForAsic(AmdAsicGen::Gfx12) == AmdSdmaVersion::V6, "GFX12 uses SDMA v6");

// Wave 24 PM4 Type-3 compile-time proofs.
static_assert(EncodePm4Nop() == 0xFFFF1000u, "PM4 single-dword NOP");
static_assert(EncodePm4NopHeader(1u) == 0xFFFF1000u, "PM4 NOP header (1 dw)");
static_assert(EncodePm4NopHeader(4u) == 0xC0021000u, "PM4 NOP header (4 dw)");

constexpr Pm4IndirectBufferPacket kIbTest =
    EncodePm4IndirectBuffer(0x0000000200100003ULL, 0x40u, 3u, /*chain=*/true, /*valid=*/true);
static_assert(kIbTest.dw[0] == 0xC0023F00u, "IB header");
static_assert(kIbTest.dw[1] == 0x00100000u, "IB addr lo (4B aligned)");
static_assert(kIbTest.dw[2] == 0x00000002u, "IB addr hi");
static_assert(kIbTest.dw[3] == 0x03900040u, "IB control (VMID=3|VALID|CHAIN|size=0x40)");

constexpr Pm4ReleaseMemPacket kRelGfx9Test =
    EncodePm4ReleaseMem(AmdIpGfxGen::Gfx9, 0x0000000120004000ULL, 0x1122334455667788ULL, true, true);
static_assert(kRelGfx9Test.dw[0] == 0xC0054900u, "RELEASE_MEM GFX9 header");
static_assert(kRelGfx9Test.dw[1] == 0x00038514u, "RELEASE_MEM GFX9 event+TC flags");
static_assert(kRelGfx9Test.dw[2] == 0x42000000u, "RELEASE_MEM 64b + EOP IRQ");
static_assert(kRelGfx9Test.dw[5] == 0x55667788u, "RELEASE_MEM data lo");
static_assert(kRelGfx9Test.dw[6] == 0x11223344u, "RELEASE_MEM data hi");

constexpr Pm4ReleaseMemPacket kRelGfx12Test =
    EncodePm4ReleaseMem(AmdIpGfxGen::Gfx12, 0x0000000120004000ULL, 0x1122334455667788ULL, true, true);
static_assert(kRelGfx12Test.dw[0] == 0xC0054900u, "RELEASE_MEM GFX12 header");
static_assert(kRelGfx12Test.dw[1] == 0x0C3C0514u, "RELEASE_MEM GFX12 event+GCR flags");

constexpr Pm4AcquireMemPacket kAcqGfx9Test = EncodePm4AcquireMem(AmdIpGfxGen::Gfx9, 0u, 0u, true, true, true, true);
static_assert(kAcqGfx9Test.dword_count == 7u, "ACQUIRE_MEM GFX9 length");
static_assert(kAcqGfx9Test.dw[0] == 0xC0055800u, "ACQUIRE_MEM GFX9 header");
static_assert(kAcqGfx9Test.dw[1] == 0x28C40000u, "ACQUIRE_MEM GFX9 coher_cntl");

constexpr Pm4AcquireMemPacket kAcqGfx12Test = EncodePm4AcquireMem(AmdIpGfxGen::Gfx12, 0u, 0u, true, true, true, true);
static_assert(kAcqGfx12Test.dword_count == 8u, "ACQUIRE_MEM GFX12 length");
static_assert(kAcqGfx12Test.dw[0] == 0xC0065800u, "ACQUIRE_MEM GFX12 header");
static_assert(kAcqGfx12Test.dw[7] == 0x0000C3C1u, "ACQUIRE_MEM GFX12 gcr_cntl");

constexpr Pm4WaitRegMemPacket kWaitTest =
    EncodePm4WaitRegMem(kPm4WaitFuncGreaterEqual, true, false, 0x0000000100002000ULL, 0x42u, 0xFFFFFFFFu, 0xAu);
static_assert(kWaitTest.dw[0] == 0xC0053C00u, "WAIT_REG_MEM header");
static_assert(kWaitTest.dw[1] == 0x00000015u, "WAIT_REG_MEM op");
static_assert(kWaitTest.dw[2] == 0x00002000u, "WAIT_REG_MEM addr lo");
static_assert(kWaitTest.dw[3] == 0x00000001u, "WAIT_REG_MEM addr hi");

constexpr Pm4CopyDataPacket kCopyTest =
    EncodePm4CopyData(kPm4CopyDataSrcMem, kPm4CopyDataDstMem, true, true, false, 0x1000ULL, 0x2000ULL);
static_assert(kCopyTest.dw[0] == 0xC0044000u, "COPY_DATA header");
static_assert(kCopyTest.dw[1] == 0x00110502u, "COPY_DATA control");

constexpr Pm4SetRegPacket kSetUcfgTest = EncodePm4SetUconfigReg(0xC020u, 0x12345678u);
static_assert(kSetUcfgTest.dw[0] == 0xC0017900u, "SET_UCONFIG_REG header");
static_assert(kSetUcfgTest.dw[1] == 0x00000020u, "SET_UCONFIG_REG relative offset");
static_assert(kSetUcfgTest.dw[2] == 0x12345678u, "SET_UCONFIG_REG value");

constexpr Pm4SetRegPacket kSetShTest = EncodePm4SetShReg(0x2C10u, 0xABCDEF01u);
static_assert(kSetShTest.dw[0] == 0xC0017600u, "SET_SH_REG header");
static_assert(kSetShTest.dw[1] == 0x00000010u, "SET_SH_REG relative offset");
static_assert(kSetShTest.dw[2] == 0xABCDEF01u, "SET_SH_REG value");

// Wave 24 SDMA v5/v6 compile-time proofs.
static_assert(EncodeSdmaNop(0u) == 0x00000000u, "SDMA single-dword NOP");
static_assert(EncodeSdmaNop(3u) == 0x00030000u, "SDMA multi-dword NOP header");
static_assert(SdmaMaxCopyBytes(AmdSdmaVersion::V5) == (1u << 22u), "SDMA v5 22-bit copy limit");
static_assert(SdmaMaxCopyBytes(AmdSdmaVersion::V6) == (1u << 30u), "SDMA v6 30-bit copy limit");

constexpr SdmaFencePacket kSdmaFenceTest = EncodeSdmaFence(0x0000000300008000ULL, 0xCAFEBABEu, 3u);
static_assert(kSdmaFenceTest.dw[0] == 0x00030005u, "SDMA FENCE header");
static_assert(kSdmaFenceTest.dw[1] == 0x00008000u, "SDMA FENCE addr lo");
static_assert(kSdmaFenceTest.dw[2] == 0x00000003u, "SDMA FENCE addr hi");
static_assert(kSdmaFenceTest.dw[3] == 0xCAFEBABEu, "SDMA FENCE seq");

constexpr SdmaTrapPacket kSdmaTrapTest = EncodeSdmaTrap(0x01234567u);
static_assert(kSdmaTrapTest.dw[0] == 0x00000006u, "SDMA TRAP header");
static_assert(kSdmaTrapTest.dw[1] == 0x01234567u, "SDMA TRAP int_ctx");

constexpr SdmaPollRegMemPacket kSdmaPollTest = EncodeSdmaPollRegMem(
    true, kPm4WaitFuncGreaterEqual, true, 0x0000000400001000ULL, 0x99u, 0xFFFFFFFFu, 0x10u, 0xFFFu);
static_assert(kSdmaPollTest.dw[0] == 0xD4000008u, "SDMA POLL_REGMEM header");
static_assert(kSdmaPollTest.dw[5] == 0x0FFF0010u, "SDMA POLL_REGMEM interval+retry");

void AmdGpuCmdsSelfTest()
{
    const WriteDataPacket wd = EncodeWriteData(0x800000ull, 0xCAFEF00Du);
    bool ok = EncodePacket3(kPacket3Nop, 0u) == 0xC0001000u && wd.dw[0] == 0xC0033700u && wd.dw[1] == 0x00100500u &&
              wd.dw[4] == 0xCAFEF00Du;

    // Exercise wrap-safe PM4 ring buffer (wrap NOP padding + ring-full rejection).
    u32 pm4_storage[16] = {};
    AmdPm4RingBuffer pm4_ring{};
    ok = ok && pm4_ring.Init(pm4_storage, 16u).has_value();
    ok = ok && pm4_ring.EmitReleaseMem(AmdIpGfxGen::Gfx12, 0x1000ULL, 1ULL, true, true).has_value();
    ok = ok && pm4_ring.EmitCopyData(kPm4CopyDataSrcMem, kPm4CopyDataDstMem, true, true, false, 0x1000ULL, 0x2000ULL)
                   .has_value();
    // 13 dwords used (free=2); another 5-dword packet must be rejected as Busy.
    const auto pm4_full = pm4_ring.EmitWriteData(0x4000ULL, 0x55u);
    ok = ok && !pm4_full.has_value() && pm4_full.error() == ::duetos::core::ErrorCode::Busy;
    // Advance rptr so tail (3 dwords) + 5-dword packet wraps cleanly with 3 NOPs.
    pm4_ring.SetRptr(10u);
    ok = ok && pm4_ring.EmitWriteData(0x4000ULL, 0x55u).has_value();
    ok = ok && pm4_ring.Wptr() == 5u && pm4_ring.WrapPadDwords() == 3u && pm4_storage[13] == kPm4NopSingleDword &&
         pm4_storage[14] == kPm4NopSingleDword && pm4_storage[15] == kPm4NopSingleDword;

    // Exercise SDMA v5 vs v6 count bounds + wrap-safe SDMA ring buffer.
    const auto v5_over = EncodeSdmaCopyLinear(AmdSdmaVersion::V5, 0x1000ULL, 0x2000ULL, kSdmaV5CopyMaxBytes + 1u);
    const auto v6_ok = EncodeSdmaCopyLinear(AmdSdmaVersion::V6, 0x1000ULL, 0x2000ULL, kSdmaV5CopyMaxBytes + 1u);
    ok = ok && !v5_over.has_value() && v5_over.error() == ::duetos::core::ErrorCode::Overflow && v6_ok.has_value();

    u32 sdma_storage[16] = {};
    AmdSdmaRingBuffer sdma_ring{};
    ok = ok && sdma_ring.Init(sdma_storage, 16u, AmdSdmaVersion::V6).has_value();
    ok = ok && sdma_ring.EmitCopyLinear(0x1000ULL, 0x2000ULL, 4096u).has_value();
    ok = ok && sdma_ring.EmitFence(0x3000ULL, 7u).has_value();
    ok = ok && sdma_ring.EmitTrap(1u).has_value();
    sdma_ring.SetRptrDwords(11u);
    ok = ok && sdma_ring.EmitConstFill(0x4000ULL, 0xDEADBEEFu, 1024u).has_value();
    ok = ok && sdma_ring.WptrDwords() == 5u && sdma_ring.WrapPadDwords() == 3u &&
         sdma_storage[13] == kSdmaNopSingleDword && sdma_storage[14] == kSdmaNopSingleDword &&
         sdma_storage[15] == kSdmaNopSingleDword;

    if (ok)
    {
        arch::SerialWrite("[gpu/amd/cmds] selftest PASS (PM4 PACKET3 + SDMA v5/v6 encoders & rings verified)\n");
        return;
    }
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4143u /* 'AC' */);
    arch::SerialWrite("[gpu/amd/cmds] selftest FAIL (PM4/SDMA encoders)\n");
}

} // namespace duetos::drivers::gpu::amd
