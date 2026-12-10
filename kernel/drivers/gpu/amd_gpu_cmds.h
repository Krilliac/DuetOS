#pragma once

#include "drivers/gpu/amd_ip_discovery.h"
#include "drivers/gpu/gpu.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — AMD GFX9..GFX12 PM4 Type-3 & SDMA v5/v6 command encoders + ring emitters.
 *
 * The CP (Command Processor) executes PM4 Type-3 packets and the SDMA engines
 * execute SDMA v5 (GFX10/GFX10.3) / v6+ (GFX11/GFX12) packets.
 *
 * All encoders and ring buffers in this header are 100% freestanding (zero heap,
 * zero C++ stdlib, zero MMIO touches) and proven at compile time via static_assert
 * in `amd_gpu_cmds.cpp` against AMD `soc15d.h` / `nvd.h` / `sdma_pkt_open.h` layouts.
 *
 * NOTE: Hardware ring submission remains strictly gated by `amd::Bringup` (GFX11/GFX12
 * fail-closed with ZERO MMIO writes). These encoders operate purely on caller-provided
 * memory buffers.
 */

namespace duetos::drivers::gpu::amd
{

// =========================================================================
// PM4 Type-3 Packet Header & Opcodes (GFX9 / GFX10 / GFX10.3 / GFX11 / GFX12)
// =========================================================================

// PM4 type-3 packet header: bits[31:30]=type(3), bits[29:16]=count,
// bits[15:8]=opcode, bits[7:0]=predicate/shadow. `count` = (total_dwords - 2)
// per the amdgpu convention (0x3FFF for a single-dword NOP).
inline constexpr u32 kPacket3Type = 3u << 30u;
inline constexpr u32 kPacket3Nop = 0x10u;
inline constexpr u32 kPacket3WriteData = 0x37u;
inline constexpr u32 kPacket3WaitRegMem = 0x3Cu;
inline constexpr u32 kPacket3IndirectBuffer = 0x3Fu;
inline constexpr u32 kPacket3CopyData = 0x40u;
inline constexpr u32 kPacket3ReleaseMem = 0x49u;
inline constexpr u32 kPacket3AcquireMem = 0x58u;
inline constexpr u32 kPacket3SetShReg = 0x76u;
inline constexpr u32 kPacket3SetUconfigReg = 0x79u;

inline constexpr u32 kPm4NopMaxTotalDwords = 0x4001u; // count = 0x3FFF -> 0x4001 total dwords
inline constexpr u32 kPm4RingMinDwords = 16u;
inline constexpr u32 kPm4RingMaxDwords = 1u << 24u;

constexpr u32 EncodePacket3(u32 opcode, u32 count)
{
    return kPacket3Type | ((count & 0x3FFFu) << 16u) | ((opcode & 0xFFu) << 8u);
}

// Single-dword PM4 NOP (`PACKET3(NOP, 0x3FFF)` = 0xFFFF1000).
inline constexpr u32 kPm4NopSingleDword = EncodePacket3(kPacket3Nop, 0x3FFFu);

// =========================================================================
// PM4 WRITE_DATA (preserved intact for CP_RB0 direct probe)
// =========================================================================

// WRITE_DATA DWORD-1 control fields (soc15d.h): DST_SEL<<8 (5=memory),
// WR_CONFIRM=1<<20, ENGINE_SEL<<30 (0=ME). For a memory write from ME
// with write-confirm.
inline constexpr u32 kWriteDataDstSelMem = 5u;
inline constexpr u32 kWriteDataWrConfirm = 1u << 20u;
inline constexpr u32 kWriteDataEngineMe = 0u;
inline constexpr u32 kWriteDataControlMemMe =
    (kWriteDataDstSelMem << 8u) | kWriteDataWrConfirm | (kWriteDataEngineMe << 30u);

// A WRITE_DATA packet writing one DWORD `value` to 64-bit GPU address
// `dst`. 5 dwords (header + control + addr_lo + addr_hi + data) ->
// count = 5 - 2 = 3.
struct WriteDataPacket
{
    u32 dw[5];
};

constexpr WriteDataPacket EncodeWriteData(u64 dst, u32 value)
{
    return {{EncodePacket3(kPacket3WriteData, 3u), kWriteDataControlMemMe, static_cast<u32>(dst & 0xFFFFFFFFu),
             static_cast<u32>((dst >> 32u) & 0xFFFFFFFFu), value}};
}

/// Alias matching the `EncodePm4*` naming convention for PM4 Type-3 WRITE_DATA.
constexpr WriteDataPacket EncodePm4WriteData(u64 dst, u32 value)
{
    return EncodeWriteData(dst, value);
}

/// Map PCI ASIC classification (`AmdAsicGen`) to the IP Discovery generation enum.
constexpr AmdIpGfxGen AmdIpGfxGenFromAsicGen(AmdAsicGen asic)
{
    switch (asic)
    {
    case AmdAsicGen::Gfx9:
        return AmdIpGfxGen::Gfx9;
    case AmdAsicGen::Gfx10:
        return AmdIpGfxGen::Gfx10;
    case AmdAsicGen::Gfx10_3:
        return AmdIpGfxGen::Gfx10_3;
    case AmdAsicGen::Gfx11:
        return AmdIpGfxGen::Gfx11;
    case AmdAsicGen::Gfx12:
        return AmdIpGfxGen::Gfx12;
    case AmdAsicGen::PreGfx9:
    case AmdAsicGen::Unknown:
    default:
        return AmdIpGfxGen::Unknown;
    }
}

// =========================================================================
// PM4 NOP
// =========================================================================

/// Return a single-dword PM4 NOP packet word (`0xFFFF1000`).
constexpr u32 EncodePm4Nop()
{
    return kPm4NopSingleDword;
}

/// Return the header dword for a PM4 NOP spanning `total_dwords` (1..0x4001).
constexpr u32 EncodePm4NopHeader(u32 total_dwords)
{
    if (total_dwords <= 1u)
        return kPm4NopSingleDword;
    const u32 count = total_dwords - 2u;
    return EncodePacket3(kPacket3Nop, count);
}

/// Encode a `total_dwords`-length PM4 NOP packet into `out_buf[0..total_dwords-1]`.
/// Returns `total_dwords` on success.
inline ::duetos::core::Result<u32> EncodePm4Nop(u32* out_buf, u32 cap_dwords, u32 total_dwords)
{
    if (out_buf == nullptr || total_dwords == 0u || total_dwords > kPm4NopMaxTotalDwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (total_dwords > cap_dwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    out_buf[0] = EncodePm4NopHeader(total_dwords);
    for (u32 i = 1u; i < total_dwords; ++i)
        out_buf[i] = 0u;
    return total_dwords;
}

// =========================================================================
// PM4 INDIRECT_BUFFER (IB1 / IB2 with VMID + chain bit)
// =========================================================================

inline constexpr u32 kPm4IbSizeMask = 0x000FFFFFu; // bits [19:0]
inline constexpr u32 kPm4IbChainBit = 1u << 20u;
inline constexpr u32 kPm4IbPreEnaBit = 1u << 21u;
inline constexpr u32 kPm4IbValidBit = 1u << 23u;
inline constexpr u32 kPm4IbVmidShift = 24u;
inline constexpr u32 kPm4IbVmidMask = 0x0Fu;

struct Pm4IndirectBufferPacket
{
    u32 dw[4];
};

/// Encode a 4-dword PM4 `PACKET3_INDIRECT_BUFFER` (IB1 or chained IB2).
/// `gpu_addr` is masked to 4-byte alignment; `vmid` occupies bits [27:24];
/// `chain` sets bit [20] (CHAIN); `valid` sets bit [23] (VALID).
constexpr Pm4IndirectBufferPacket EncodePm4IndirectBuffer(u64 gpu_addr, u32 size_dwords, u8 vmid, bool chain,
                                                          bool valid = false)
{
    const u32 ctrl = (size_dwords & kPm4IbSizeMask) | (chain ? kPm4IbChainBit : 0u) | (valid ? kPm4IbValidBit : 0u) |
                     ((static_cast<u32>(vmid) & kPm4IbVmidMask) << kPm4IbVmidShift);
    return {{EncodePacket3(kPacket3IndirectBuffer, 2u), static_cast<u32>(gpu_addr & 0xFFFFFFFCULL),
             static_cast<u32>((gpu_addr >> 32u) & 0xFFFFFFFFULL), ctrl}};
}

// =========================================================================
// PM4 RELEASE_MEM (GFX9 / GFX10 / GFX10.3 / GFX11 / GFX12 EOP fence + IRQ)
// =========================================================================

inline constexpr u32 kPm4EventCacheFlushAndInvTs = 0x14u; // 20: CACHE_FLUSH_AND_INV_TS_EVENT
inline constexpr u32 kPm4EventBottomOfPipeTs = 0x28u;     // 40: BOTTOM_OF_PIPE_TS
inline constexpr u32 kPm4EventIndexEop = 5u;

// GFX9 RELEASE_MEM dw[1] cache control bits.
inline constexpr u32 kPm4RelMemGfx9TcWb = 1u << 15u;
inline constexpr u32 kPm4RelMemGfx9Tcl1Inv = 1u << 16u;
inline constexpr u32 kPm4RelMemGfx9TcInv = 1u << 17u;

// GFX10 / GFX10.3 / GFX11 / GFX12 RELEASE_MEM dw[1] GCR cache control bits.
inline constexpr u32 kPm4RelMemGcrGlkWb = 1u << 18u;
inline constexpr u32 kPm4RelMemGcrGlkInv = 1u << 19u;
inline constexpr u32 kPm4RelMemGcrGlvInv = 1u << 20u;
inline constexpr u32 kPm4RelMemGcrGl1Inv = 1u << 21u;
inline constexpr u32 kPm4RelMemGcrGl2Inv = 1u << 26u;
inline constexpr u32 kPm4RelMemGcrGl2Wb = 1u << 27u;

// RELEASE_MEM dw[2] data/interrupt control fields.
inline constexpr u32 kPm4RelMemIntSelNone = 0u;
inline constexpr u32 kPm4RelMemIntSelAfterWriteConfirm = 2u;
inline constexpr u32 kPm4RelMemIntSelShift = 24u;
inline constexpr u32 kPm4RelMemDataSel32Bit = 1u;
inline constexpr u32 kPm4RelMemDataSel64Bit = 2u;
inline constexpr u32 kPm4RelMemDataSelShift = 29u;

struct Pm4ReleaseMemPacket
{
    u32 dw[7];
};

/// Encode a 7-dword PM4 `PACKET3_RELEASE_MEM` EOP fence write with cache
/// flush/invalidate appropriate to `gen` and optional EOP interrupt.
constexpr Pm4ReleaseMemPacket EncodePm4ReleaseMem(AmdIpGfxGen gen, u64 fence_gpu_addr, u64 fence_value, bool is_64bit,
                                                  bool send_eop_irq, u32 event_type = kPm4EventCacheFlushAndInvTs)
{
    const u32 cache_flags = (gen == AmdIpGfxGen::Gfx9)
                                ? (kPm4RelMemGfx9TcWb | kPm4RelMemGfx9Tcl1Inv | kPm4RelMemGfx9TcInv)
                                : (kPm4RelMemGcrGlkWb | kPm4RelMemGcrGlkInv | kPm4RelMemGcrGlvInv |
                                   kPm4RelMemGcrGl1Inv | kPm4RelMemGcrGl2Inv | kPm4RelMemGcrGl2Wb);
    const u32 event_cntl = (event_type & 0x3Fu) | ((kPm4EventIndexEop & 0xFu) << 8u) | cache_flags;
    const u32 data_sel = is_64bit ? kPm4RelMemDataSel64Bit : kPm4RelMemDataSel32Bit;
    const u32 int_sel = send_eop_irq ? kPm4RelMemIntSelAfterWriteConfirm : kPm4RelMemIntSelNone;
    const u32 data_cntl = (data_sel << kPm4RelMemDataSelShift) | (int_sel << kPm4RelMemIntSelShift);
    const u64 addr_mask = is_64bit ? 0xFFFFFFF8ULL : 0xFFFFFFFCULL;

    return {{EncodePacket3(kPacket3ReleaseMem, 5u), event_cntl, data_cntl, static_cast<u32>(fence_gpu_addr & addr_mask),
             static_cast<u32>((fence_gpu_addr >> 32u) & 0xFFFFFFFFULL), static_cast<u32>(fence_value & 0xFFFFFFFFULL),
             static_cast<u32>((fence_value >> 32u) & 0xFFFFFFFFULL)}};
}

// =========================================================================
// PM4 ACQUIRE_MEM (TC / GL2 cache invalidate & flush)
// =========================================================================

// GFX9 CP_COHER_CNTL bits (`dw[1]`).
inline constexpr u32 kPm4CoherGfx9TcWb = 1u << 18u;
inline constexpr u32 kPm4CoherGfx9Tcl1Action = 1u << 22u;
inline constexpr u32 kPm4CoherGfx9TcAction = 1u << 23u;
inline constexpr u32 kPm4CoherGfx9ShKcache = 1u << 27u;
inline constexpr u32 kPm4CoherGfx9ShIcache = 1u << 29u;

// GFX10 / GFX10.3 / GFX11 / GFX12 GCR_CNTL bits (`dw[7]`).
inline constexpr u32 kPm4GcrGliInvAll = 1u << 0u;
inline constexpr u32 kPm4GcrGlkWb = 1u << 6u;
inline constexpr u32 kPm4GcrGlkInv = 1u << 7u;
inline constexpr u32 kPm4GcrGlvInv = 1u << 8u;
inline constexpr u32 kPm4GcrGl1Inv = 1u << 9u;
inline constexpr u32 kPm4GcrGl2Inv = 1u << 14u;
inline constexpr u32 kPm4GcrGl2Wb = 1u << 15u;

struct Pm4AcquireMemPacket
{
    u32 dw[8];
    u32 dword_count; // 7 on GFX9, 8 on GFX10 / GFX10.3 / GFX11 / GFX12
};

/// Encode PM4 `PACKET3_ACQUIRE_MEM` for TC/GL2/L1/I$/K$ invalidation and writeback.
/// Pass `base_addr == 0 && size_bytes == 0` for a full-address-space cache flush/inv.
constexpr Pm4AcquireMemPacket EncodePm4AcquireMem(AmdIpGfxGen gen, u64 base_addr, u64 size_bytes, bool invalidate_l1,
                                                  bool invalidate_gl2, bool writeback_gl2,
                                                  bool invalidate_icache_kcache = true, u32 poll_interval = 0x0000000Au)
{
    const bool is_gfx9 = (gen == AmdIpGfxGen::Gfx9);
    const bool full_range = (base_addr == 0u && size_bytes == 0u);

    u32 size_lo = 0xFFFFFFFFu;
    u32 size_hi = is_gfx9 ? 0x000000FFu : 0x01FFFFFFu;
    u32 base_lo = 0u;
    u32 base_hi = 0u;
    if (!full_range)
    {
        const u64 size_units = (size_bytes >> 8u) + (((size_bytes & 0xFFu) != 0u) ? 1ULL : 0ULL);
        const u64 base_units = base_addr >> 8u;
        size_lo = static_cast<u32>(size_units & 0xFFFFFFFFULL);
        size_hi = static_cast<u32>((size_units >> 32u) & (is_gfx9 ? 0xFFULL : 0x01FFFFFFULL));
        base_lo = static_cast<u32>(base_units & 0xFFFFFFFFULL);
        base_hi = static_cast<u32>((base_units >> 32u) & 0x00FFFFFFULL);
    }

    if (is_gfx9)
    {
        const u32 coher_cntl = (writeback_gl2 ? kPm4CoherGfx9TcWb : 0u) |
                               (invalidate_l1 ? kPm4CoherGfx9Tcl1Action : 0u) |
                               (invalidate_gl2 ? kPm4CoherGfx9TcAction : 0u) |
                               (invalidate_icache_kcache ? (kPm4CoherGfx9ShKcache | kPm4CoherGfx9ShIcache) : 0u);
        return {{EncodePacket3(kPacket3AcquireMem, 5u), coher_cntl, size_lo, size_hi, base_lo, base_hi,
                 poll_interval & 0xFFFFu, 0u},
                7u};
    }

    const u32 gcr_cntl = (invalidate_icache_kcache ? (kPm4GcrGliInvAll | kPm4GcrGlkWb | kPm4GcrGlkInv) : 0u) |
                         (invalidate_l1 ? (kPm4GcrGlvInv | kPm4GcrGl1Inv) : 0u) |
                         (invalidate_gl2 ? kPm4GcrGl2Inv : 0u) | (writeback_gl2 ? kPm4GcrGl2Wb : 0u);
    return {{EncodePacket3(kPacket3AcquireMem, 6u), 0u, size_lo, size_hi, base_lo, base_hi, poll_interval & 0xFFFFu,
             gcr_cntl},
            8u};
}

// =========================================================================
// PM4 WAIT_REG_MEM
// =========================================================================

inline constexpr u32 kPm4WaitFuncAlways = 0u;
inline constexpr u32 kPm4WaitFuncLess = 1u;
inline constexpr u32 kPm4WaitFuncLessEqual = 2u;
inline constexpr u32 kPm4WaitFuncEqual = 3u;
inline constexpr u32 kPm4WaitFuncNotEqual = 4u;
inline constexpr u32 kPm4WaitFuncGreaterEqual = 5u;
inline constexpr u32 kPm4WaitFuncGreater = 6u;

inline constexpr u32 kPm4WaitMemSpaceMem = 1u << 4u;
inline constexpr u32 kPm4WaitEnginePfp = 1u << 8u;

struct Pm4WaitRegMemPacket
{
    u32 dw[7];
};

/// Encode a 7-dword PM4 `PACKET3_WAIT_REG_MEM`.
constexpr Pm4WaitRegMemPacket EncodePm4WaitRegMem(u32 compare_func, bool mem_space, bool pfp_engine, u64 poll_addr,
                                                  u32 reference, u32 mask, u32 poll_interval = 0x0000000Au)
{
    const u32 op =
        (compare_func & 0x7u) | (mem_space ? kPm4WaitMemSpaceMem : 0u) | (pfp_engine ? kPm4WaitEnginePfp : 0u);
    const u32 addr_lo = mem_space ? static_cast<u32>(poll_addr & 0xFFFFFFFCULL) : static_cast<u32>(poll_addr);
    const u32 addr_hi = mem_space ? static_cast<u32>((poll_addr >> 32u) & 0xFFFFFFFFULL) : 0u;

    return {{EncodePacket3(kPacket3WaitRegMem, 5u), op, addr_lo, addr_hi, reference, mask, poll_interval & 0xFFFFu}};
}

// =========================================================================
// PM4 COPY_DATA
// =========================================================================

inline constexpr u32 kPm4CopyDataSrcReg = 0u;
inline constexpr u32 kPm4CopyDataSrcMemTcL2 = 1u;
inline constexpr u32 kPm4CopyDataSrcMem = 2u;
inline constexpr u32 kPm4CopyDataSrcImm = 4u;

inline constexpr u32 kPm4CopyDataDstReg = 0u;
inline constexpr u32 kPm4CopyDataDstMemSync = 1u;
inline constexpr u32 kPm4CopyDataDstTcL2 = 2u;
inline constexpr u32 kPm4CopyDataDstMem = 5u;

inline constexpr u32 kPm4CopyDataCount64Bit = 1u << 16u;
inline constexpr u32 kPm4CopyDataWrConfirm = 1u << 20u;
inline constexpr u32 kPm4CopyDataEnginePfp = 1u << 30u;

struct Pm4CopyDataPacket
{
    u32 dw[6];
};

/// Encode a 6-dword PM4 `PACKET3_COPY_DATA`.
constexpr Pm4CopyDataPacket EncodePm4CopyData(u32 src_sel, u32 dst_sel, bool is_64bit, bool wr_confirm, bool pfp_engine,
                                              u64 src_addr, u64 dst_addr)
{
    const u32 ctrl = (src_sel & 0xFu) | ((dst_sel & 0xFu) << 8u) | (is_64bit ? kPm4CopyDataCount64Bit : 0u) |
                     (wr_confirm ? kPm4CopyDataWrConfirm : 0u) | (pfp_engine ? kPm4CopyDataEnginePfp : 0u);
    return {{EncodePacket3(kPacket3CopyData, 4u), ctrl, static_cast<u32>(src_addr & 0xFFFFFFFFULL),
             static_cast<u32>((src_addr >> 32u) & 0xFFFFFFFFULL), static_cast<u32>(dst_addr & 0xFFFFFFFFULL),
             static_cast<u32>((dst_addr >> 32u) & 0xFFFFFFFFULL)}};
}

// =========================================================================
// PM4 SET_UCONFIG_REG & SET_SH_REG
// =========================================================================

inline constexpr u32 kPm4UconfigRegBase = 0x0000C000u;
inline constexpr u32 kPm4UconfigRegEnd = 0x0000FFFFu;
inline constexpr u32 kPm4ShRegBase = 0x00002C00u;
inline constexpr u32 kPm4ShRegEnd = 0x00002FFFu;

struct Pm4SetRegPacket
{
    u32 dw[3];
};

/// Single-register constexpr `PACKET3_SET_UCONFIG_REG` (3 dwords, count = 1).
constexpr Pm4SetRegPacket EncodePm4SetUconfigReg(u32 reg_dword_offset, u32 value)
{
    const u32 rel = (reg_dword_offset >= kPm4UconfigRegBase && reg_dword_offset <= kPm4UconfigRegEnd)
                        ? (reg_dword_offset - kPm4UconfigRegBase)
                        : 0u;
    return {{EncodePacket3(kPacket3SetUconfigReg, 1u), rel & 0xFFFFu, value}};
}

/// Multi-register bounds-checked `PACKET3_SET_UCONFIG_REG` (`value_count + 2` dwords).
inline ::duetos::core::Result<u32> EncodePm4SetUconfigReg(u32 reg_dword_offset, const u32* values, u32 value_count,
                                                          u32* out_buf, u32 cap_dwords)
{
    if (values == nullptr || out_buf == nullptr || value_count == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (reg_dword_offset < kPm4UconfigRegBase || reg_dword_offset > kPm4UconfigRegEnd)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 max_regs = (kPm4UconfigRegEnd - reg_dword_offset) + 1u;
    if (value_count > max_regs || value_count > 0x3FFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    const u32 total_dwords = value_count + 2u;
    if (total_dwords > cap_dwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    out_buf[0] = EncodePacket3(kPacket3SetUconfigReg, value_count);
    out_buf[1] = (reg_dword_offset - kPm4UconfigRegBase) & 0xFFFFu;
    for (u32 i = 0u; i < value_count; ++i)
        out_buf[2u + i] = values[i];
    return total_dwords;
}

/// Single-register constexpr `PACKET3_SET_SH_REG` (3 dwords, count = 1).
constexpr Pm4SetRegPacket EncodePm4SetShReg(u32 reg_dword_offset, u32 value)
{
    const u32 rel = (reg_dword_offset >= kPm4ShRegBase && reg_dword_offset <= kPm4ShRegEnd)
                        ? (reg_dword_offset - kPm4ShRegBase)
                        : 0u;
    return {{EncodePacket3(kPacket3SetShReg, 1u), rel & 0xFFFFu, value}};
}

/// Multi-register bounds-checked `PACKET3_SET_SH_REG` (`value_count + 2` dwords).
inline ::duetos::core::Result<u32> EncodePm4SetShReg(u32 reg_dword_offset, const u32* values, u32 value_count,
                                                     u32* out_buf, u32 cap_dwords)
{
    if (values == nullptr || out_buf == nullptr || value_count == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (reg_dword_offset < kPm4ShRegBase || reg_dword_offset > kPm4ShRegEnd)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 max_regs = (kPm4ShRegEnd - reg_dword_offset) + 1u;
    if (value_count > max_regs || value_count > 0x3FFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};
    const u32 total_dwords = value_count + 2u;
    if (total_dwords > cap_dwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    out_buf[0] = EncodePacket3(kPacket3SetShReg, value_count);
    out_buf[1] = (reg_dword_offset - kPm4ShRegBase) & 0xFFFFu;
    for (u32 i = 0u; i < value_count; ++i)
        out_buf[2u + i] = values[i];
    return total_dwords;
}

// =========================================================================
// Wrap-Safe PM4 Ring Buffer Emitter
// =========================================================================

/// Wrap-safe power-of-2 PM4 dword ring buffer emitter.
/// Maintains 1 guard dword (`max_used = size_dwords - 1`) so `wptr == rptr`
/// unambiguously means empty. Automatically inserts single-dword PM4 NOP
/// tail padding (`0xFFFF1000`) when a multi-dword packet would straddle the
/// end of the ring, and rejects atomically (`ErrorCode::Busy`, zero mutation)
/// when free space cannot fit both tail padding and the packet.
class AmdPm4RingBuffer
{
  public:
    ::duetos::core::Result<void> Init(u32* ring_storage, u32 ring_dwords)
    {
        if (ring_storage == nullptr || ring_dwords < kPm4RingMinDwords || ring_dwords > kPm4RingMaxDwords ||
            (ring_dwords & (ring_dwords - 1u)) != 0u)
        {
            Reset();
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }
        m_buf = ring_storage;
        m_size_dwords = ring_dwords;
        m_ring_mask = ring_dwords - 1u;
        m_wptr = 0u;
        m_rptr = 0u;
        m_wrap_pad_dwords = 0u;
        return {};
    }

    void Reset()
    {
        m_buf = nullptr;
        m_size_dwords = 0u;
        m_ring_mask = 0u;
        m_wptr = 0u;
        m_rptr = 0u;
        m_wrap_pad_dwords = 0u;
    }

    bool IsInitialized() const { return m_buf != nullptr && m_size_dwords != 0u; }
    u32* Data() const { return m_buf; }
    u32 SizeDwords() const { return m_size_dwords; }
    u32 RingMask() const { return m_ring_mask; }
    u32 Wptr() const { return m_wptr; }
    u32 Rptr() const { return m_rptr; }
    u32 WrapPadDwords() const { return m_wrap_pad_dwords; }

    void SetWptr(u32 new_wptr)
    {
        if (!IsInitialized())
            return;
        m_wptr = new_wptr & m_ring_mask;
    }

    void SetRptr(u32 new_rptr)
    {
        if (!IsInitialized())
            return;
        m_rptr = new_rptr & m_ring_mask;
    }

    u32 UsedDwords() const
    {
        if (!IsInitialized())
            return 0u;
        return (m_wptr - m_rptr) & m_ring_mask;
    }

    u32 FreeDwords() const
    {
        if (!IsInitialized())
            return 0u;
        return (m_size_dwords - 1u) - UsedDwords();
    }

    /// Atomically emit a contiguous packet of `pkt_dwords` into the ring.
    /// Inserts PM4 NOP tail padding on wrap. Returns `ErrorCode::Busy` with
    /// zero mutations if the ring does not have enough space.
    ::duetos::core::Result<u32> EmitRaw(const u32* pkt, u32 pkt_dwords)
    {
        if (!IsInitialized())
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        if (pkt == nullptr || pkt_dwords == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (pkt_dwords >= m_size_dwords)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

        const u32 free_dw = FreeDwords();
        const u32 tail_space = m_size_dwords - m_wptr;

        if (pkt_dwords <= tail_space)
        {
            if (pkt_dwords > free_dw)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

            for (u32 i = 0u; i < pkt_dwords; ++i)
                m_buf[m_wptr + i] = pkt[i];
            m_wptr = (m_wptr + pkt_dwords) & m_ring_mask;
            return pkt_dwords;
        }

        // Packet would split across ring end: require space for tail NOPs + packet.
        if (tail_space > free_dw || pkt_dwords > (free_dw - tail_space))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

        for (u32 i = m_wptr; i < m_size_dwords; ++i)
            m_buf[i] = kPm4NopSingleDword;
        for (u32 i = 0u; i < pkt_dwords; ++i)
            m_buf[i] = pkt[i];

        m_wptr = pkt_dwords & m_ring_mask;
        m_wrap_pad_dwords += tail_space;
        return tail_space + pkt_dwords;
    }

    ::duetos::core::Result<u32> EmitNop()
    {
        const u32 nop = EncodePm4Nop();
        return EmitRaw(&nop, 1u);
    }

    ::duetos::core::Result<u32> EmitWriteData(u64 dst, u32 value)
    {
        const WriteDataPacket pkt = EncodeWriteData(dst, value);
        return EmitRaw(pkt.dw, 5u);
    }

    ::duetos::core::Result<u32> EmitIndirectBuffer(u64 gpu_addr, u32 size_dwords, u8 vmid, bool chain,
                                                   bool valid = false)
    {
        const Pm4IndirectBufferPacket pkt = EncodePm4IndirectBuffer(gpu_addr, size_dwords, vmid, chain, valid);
        return EmitRaw(pkt.dw, 4u);
    }

    ::duetos::core::Result<u32> EmitReleaseMem(AmdIpGfxGen gen, u64 fence_gpu_addr, u64 fence_value, bool is_64bit,
                                               bool send_eop_irq, u32 event_type = kPm4EventCacheFlushAndInvTs)
    {
        const Pm4ReleaseMemPacket pkt =
            EncodePm4ReleaseMem(gen, fence_gpu_addr, fence_value, is_64bit, send_eop_irq, event_type);
        return EmitRaw(pkt.dw, 7u);
    }

    ::duetos::core::Result<u32> EmitAcquireMem(AmdIpGfxGen gen, u64 base_addr, u64 size_bytes, bool invalidate_l1,
                                               bool invalidate_gl2, bool writeback_gl2,
                                               bool invalidate_icache_kcache = true, u32 poll_interval = 0x0000000Au)
    {
        const Pm4AcquireMemPacket pkt = EncodePm4AcquireMem(gen, base_addr, size_bytes, invalidate_l1, invalidate_gl2,
                                                            writeback_gl2, invalidate_icache_kcache, poll_interval);
        return EmitRaw(pkt.dw, pkt.dword_count);
    }

    ::duetos::core::Result<u32> EmitWaitRegMem(u32 compare_func, bool mem_space, bool pfp_engine, u64 poll_addr,
                                               u32 reference, u32 mask, u32 poll_interval = 0x0000000Au)
    {
        const Pm4WaitRegMemPacket pkt =
            EncodePm4WaitRegMem(compare_func, mem_space, pfp_engine, poll_addr, reference, mask, poll_interval);
        return EmitRaw(pkt.dw, 7u);
    }

    ::duetos::core::Result<u32> EmitCopyData(u32 src_sel, u32 dst_sel, bool is_64bit, bool wr_confirm, bool pfp_engine,
                                             u64 src_addr, u64 dst_addr)
    {
        const Pm4CopyDataPacket pkt =
            EncodePm4CopyData(src_sel, dst_sel, is_64bit, wr_confirm, pfp_engine, src_addr, dst_addr);
        return EmitRaw(pkt.dw, 6u);
    }

    ::duetos::core::Result<u32> EmitSetUconfigReg(u32 reg_dword_offset, u32 value)
    {
        if (reg_dword_offset < kPm4UconfigRegBase || reg_dword_offset > kPm4UconfigRegEnd)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        const Pm4SetRegPacket pkt = EncodePm4SetUconfigReg(reg_dword_offset, value);
        return EmitRaw(pkt.dw, 3u);
    }

    ::duetos::core::Result<u32> EmitSetShReg(u32 reg_dword_offset, u32 value)
    {
        if (reg_dword_offset < kPm4ShRegBase || reg_dword_offset > kPm4ShRegEnd)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        const Pm4SetRegPacket pkt = EncodePm4SetShReg(reg_dword_offset, value);
        return EmitRaw(pkt.dw, 3u);
    }

  private:
    u32* m_buf = nullptr;
    u32 m_size_dwords = 0u;
    u32 m_ring_mask = 0u;
    u32 m_wptr = 0u;
    u32 m_rptr = 0u;
    u32 m_wrap_pad_dwords = 0u;
};

/// Concise alias for the wrap-safe PM4 Type-3 ring buffer emitter.
using Pm4RingBuffer = AmdPm4RingBuffer;

// =========================================================================
// SDMA v5 / v6 Packet Encoders (GFX10 / GFX10.3 SDMA v5; GFX11 / GFX12 SDMA v6+)
// =========================================================================

enum class AmdSdmaVersion : u8
{
    V5 = 5, // SDMA 5.0 / 5.2 (GFX10 / GFX10.3): 22-bit byte count (max 4 MiB)
    V6 = 6, // SDMA 6.0+ (GFX11 / GFX12): 30-bit byte count (max 1 GiB)
};

/// Select SDMA packet format version from ASIC generation.
/// GFX11/GFX12 use SDMA v6+ (30-bit count); GFX9/GFX10/GFX10.3 use SDMA v5 (22-bit count).
constexpr AmdSdmaVersion AmdSdmaVersionForAsic(AmdAsicGen asic)
{
    return (asic == AmdAsicGen::Gfx11 || asic == AmdAsicGen::Gfx12) ? AmdSdmaVersion::V6 : AmdSdmaVersion::V5;
}

// SDMA packet opcodes (shared across SDMA v5 and v6+).
inline constexpr u8 kSdmaOpNop = 0x00u;
inline constexpr u8 kSdmaOpCopy = 0x01u;
inline constexpr u8 kSdmaSubOpCopyLinear = 0x00u;
inline constexpr u8 kSdmaOpWrite = 0x02u;
inline constexpr u8 kSdmaOpIndirectBuffer = 0x04u;
inline constexpr u8 kSdmaOpFence = 0x05u;
inline constexpr u8 kSdmaOpTrap = 0x06u;
inline constexpr u8 kSdmaOpPollRegMem = 0x08u;
inline constexpr u8 kSdmaOpConstFill = 0x0Bu;

// SDMA v5 vs v6 byte-count limits (hardware encodes `byte_count - 1`).
inline constexpr u32 kSdmaV5CopyCountMask = 0x003FFFFFu; // 22-bit count field [21:0]
inline constexpr u32 kSdmaV5CopyMaxBytes = 1u << 22u;    // 4 MiB
inline constexpr u32 kSdmaV6CopyCountMask = 0x3FFFFFFFu; // 30-bit count field [29:0]
inline constexpr u32 kSdmaV6CopyMaxBytes = 1u << 30u;    // 1 GiB

inline constexpr u32 kSdmaNopMaxTotalDwords = 0x4000u; // extra_dwords in [29:16] = 0..0x3FFF
inline constexpr u32 kSdmaRingMinDwords = 16u;
inline constexpr u32 kSdmaRingMaxDwords = 1u << 24u;

constexpr u32 EncodeSdmaHeader(u8 op, u8 sub_op = 0u, u16 extra = 0u)
{
    return static_cast<u32>(op) | (static_cast<u32>(sub_op) << 8u) | (static_cast<u32>(extra) << 16u);
}

constexpr u32 SdmaMaxCopyBytes(AmdSdmaVersion ver)
{
    return (ver == AmdSdmaVersion::V6) ? kSdmaV6CopyMaxBytes : kSdmaV5CopyMaxBytes;
}

constexpr u32 SdmaCopyCountMask(AmdSdmaVersion ver)
{
    return (ver == AmdSdmaVersion::V6) ? kSdmaV6CopyCountMask : kSdmaV5CopyCountMask;
}

// Single-dword SDMA NOP (`op=0, sub_op=0, count=0` = 0x00000000).
inline constexpr u32 kSdmaNopSingleDword = EncodeSdmaHeader(kSdmaOpNop, 0u, 0u);

/// Encode a 1-dword SDMA NOP header (`extra_dwords` additional zero dwords follow).
constexpr u32 EncodeSdmaNop(u16 extra_dwords = 0u)
{
    return EncodeSdmaHeader(kSdmaOpNop, 0u, static_cast<u16>(extra_dwords & 0x3FFFu));
}

/// Encode a `total_dwords`-length SDMA NOP packet into `out_buf[0..total_dwords-1]`.
inline ::duetos::core::Result<u32> EncodeSdmaNop(u32* out_buf, u32 cap_dwords, u32 total_dwords)
{
    if (out_buf == nullptr || total_dwords == 0u || total_dwords > kSdmaNopMaxTotalDwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (total_dwords > cap_dwords)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

    out_buf[0] = EncodeSdmaNop(static_cast<u16>(total_dwords - 1u));
    for (u32 i = 1u; i < total_dwords; ++i)
        out_buf[i] = 0u;
    return total_dwords;
}

// =========================================================================
// SDMA COPY_LINEAR (7 dwords; 22-bit V5 / 30-bit V6 count limit)
// =========================================================================

struct SdmaCopyLinearPacket
{
    u32 dw[7];
};

/// Encode a 7-dword SDMA `COPY_LINEAR` packet enforcing SDMA v5 (22-bit, <= 4 MiB)
/// and SDMA v6 (30-bit, <= 1 GiB) byte-count limits.
/// Returns `InvalidArgument` if `byte_count == 0` and `Overflow` if `byte_count`
/// exceeds the hardware count limit for `ver`.
inline ::duetos::core::Result<SdmaCopyLinearPacket> EncodeSdmaCopyLinear(AmdSdmaVersion ver, u64 src_addr, u64 dst_addr,
                                                                         u32 byte_count)
{
    if (byte_count == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (ver != AmdSdmaVersion::V5 && ver != AmdSdmaVersion::V6)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (byte_count > SdmaMaxCopyBytes(ver))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u32 encoded_count = (byte_count - 1u) & SdmaCopyCountMask(ver);
    return SdmaCopyLinearPacket{
        {EncodeSdmaHeader(kSdmaOpCopy, kSdmaSubOpCopyLinear, 0u), encoded_count, 0u,
         static_cast<u32>(src_addr & 0xFFFFFFFFULL), static_cast<u32>((src_addr >> 32u) & 0xFFFFFFFFULL),
         static_cast<u32>(dst_addr & 0xFFFFFFFFULL), static_cast<u32>((dst_addr >> 32u) & 0xFFFFFFFFULL)}};
}

// =========================================================================
// SDMA CONSTANT_FILL (5 dwords; 22-bit V5 / 30-bit V6 count limit)
// =========================================================================

inline constexpr u8 kSdmaFillSize1Byte = 0u;
inline constexpr u8 kSdmaFillSize2Bytes = 1u;
inline constexpr u8 kSdmaFillSize4Bytes = 2u;

struct SdmaConstFillPacket
{
    u32 dw[5];
};

/// Encode a 5-dword SDMA `CONSTANT_FILL` packet enforcing SDMA v5/v6 count limits.
/// `fill_size_code`: 0 = 1B, 1 = 2B, 2 = 4B (default, bits [31:30] of dw[0]).
inline ::duetos::core::Result<SdmaConstFillPacket> EncodeSdmaConstFill(AmdSdmaVersion ver, u64 dst_addr, u32 fill_value,
                                                                       u32 byte_count,
                                                                       u8 fill_size_code = kSdmaFillSize4Bytes)
{
    if (byte_count == 0u || fill_size_code > kSdmaFillSize4Bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (ver != AmdSdmaVersion::V5 && ver != AmdSdmaVersion::V6)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (byte_count > SdmaMaxCopyBytes(ver))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Overflow};

    const u16 extra = static_cast<u16>(static_cast<u32>(fill_size_code & 0x3u) << 14u);
    const u32 encoded_count = (byte_count - 1u) & SdmaCopyCountMask(ver);
    return SdmaConstFillPacket{{EncodeSdmaHeader(kSdmaOpConstFill, 0u, extra),
                                static_cast<u32>(dst_addr & 0xFFFFFFFFULL),
                                static_cast<u32>((dst_addr >> 32u) & 0xFFFFFFFFULL), fill_value, encoded_count}};
}

// =========================================================================
// SDMA FENCE (4 dwords)
// =========================================================================

struct SdmaFencePacket
{
    u32 dw[4];
};

/// Encode a 4-dword SDMA `FENCE` packet. Optional `mtype` occupies bits [18:16].
constexpr SdmaFencePacket EncodeSdmaFence(u64 fence_gpu_addr, u32 fence_seq, u8 mtype = 0u)
{
    const u16 extra = static_cast<u16>(mtype & 0x7u);
    return {{EncodeSdmaHeader(kSdmaOpFence, 0u, extra), static_cast<u32>(fence_gpu_addr & 0xFFFFFFFFULL),
             static_cast<u32>((fence_gpu_addr >> 32u) & 0xFFFFFFFFULL), fence_seq}};
}

// =========================================================================
// SDMA TRAP (2 dwords)
// =========================================================================

inline constexpr u32 kSdmaTrapIntCtxMask = 0x0FFFFFFFu;

struct SdmaTrapPacket
{
    u32 dw[2];
};

/// Encode a 2-dword SDMA `TRAP` packet with 28-bit interrupt context ID.
constexpr SdmaTrapPacket EncodeSdmaTrap(u32 int_ctx = 0u)
{
    return {{EncodeSdmaHeader(kSdmaOpTrap, 0u, 0u), int_ctx & kSdmaTrapIntCtxMask}};
}

// =========================================================================
// SDMA POLL_REGMEM (6 dwords)
// =========================================================================

inline constexpr u32 kSdmaPollHdpFlushBit = 1u << 26u;
inline constexpr u32 kSdmaPollFuncShift = 28u;
inline constexpr u32 kSdmaPollMemBit = 1u << 31u;

struct SdmaPollRegMemPacket
{
    u32 dw[6];
};

/// Encode a 6-dword SDMA `POLL_REGMEM` packet.
constexpr SdmaPollRegMemPacket EncodeSdmaPollRegMem(bool mem_poll, u32 compare_func, bool hdp_flush, u64 addr,
                                                    u32 reference, u32 mask, u16 poll_interval = 0x000Au,
                                                    u16 retry_count = 0x0FFFu)
{
    const u32 hdr = EncodeSdmaHeader(kSdmaOpPollRegMem, 0u, 0u) | (hdp_flush ? kSdmaPollHdpFlushBit : 0u) |
                    ((compare_func & 0x7u) << kSdmaPollFuncShift) | (mem_poll ? kSdmaPollMemBit : 0u);
    const u32 dw5 = static_cast<u32>(poll_interval) | ((static_cast<u32>(retry_count) & 0xFFFu) << 16u);
    return {{hdr, static_cast<u32>(addr & 0xFFFFFFFFULL), static_cast<u32>((addr >> 32u) & 0xFFFFFFFFULL), reference,
             mask, dw5}};
}

// =========================================================================
// Wrap-Safe SDMA v5/v6 Ring Buffer Emitter
// =========================================================================

/// Wrap-safe power-of-2 SDMA dword ring buffer emitter.
/// Maintains 1 guard dword (`max_used = size_dwords - 1`), pads the tail on wrap
/// with single-dword SDMA NOPs (`0x00000000`), and rejects atomically with
/// `ErrorCode::Busy` (zero mutation) when full.
class AmdSdmaRingBuffer
{
  public:
    ::duetos::core::Result<void> Init(u32* ring_storage, u32 ring_dwords, AmdSdmaVersion ver)
    {
        if (ring_storage == nullptr || ring_dwords < kSdmaRingMinDwords || ring_dwords > kSdmaRingMaxDwords ||
            (ring_dwords & (ring_dwords - 1u)) != 0u || (ver != AmdSdmaVersion::V5 && ver != AmdSdmaVersion::V6))
        {
            Reset();
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        }
        m_buf = ring_storage;
        m_size_dwords = ring_dwords;
        m_ring_mask = ring_dwords - 1u;
        m_wptr = 0u;
        m_rptr = 0u;
        m_wrap_pad_dwords = 0u;
        m_version = ver;
        return {};
    }

    void Reset()
    {
        m_buf = nullptr;
        m_size_dwords = 0u;
        m_ring_mask = 0u;
        m_wptr = 0u;
        m_rptr = 0u;
        m_wrap_pad_dwords = 0u;
        m_version = AmdSdmaVersion::V5;
    }

    bool IsInitialized() const { return m_buf != nullptr && m_size_dwords != 0u; }
    AmdSdmaVersion Version() const { return m_version; }
    u32 SizeDwords() const { return m_size_dwords; }
    u32 RingMask() const { return m_ring_mask; }
    u32 WptrDwords() const { return m_wptr; }
    u64 WptrBytes() const { return static_cast<u64>(m_wptr) * 4ULL; }
    u32 RptrDwords() const { return m_rptr; }
    u64 RptrBytes() const { return static_cast<u64>(m_rptr) * 4ULL; }
    u32 WrapPadDwords() const { return m_wrap_pad_dwords; }

    void SetRptrDwords(u32 new_rptr)
    {
        if (!IsInitialized())
            return;
        m_rptr = new_rptr & m_ring_mask;
    }

    u32 UsedDwords() const
    {
        if (!IsInitialized())
            return 0u;
        return (m_wptr - m_rptr) & m_ring_mask;
    }

    u32 FreeDwords() const
    {
        if (!IsInitialized())
            return 0u;
        return (m_size_dwords - 1u) - UsedDwords();
    }

    /// Atomically emit a contiguous SDMA packet of `pkt_dwords` into the ring.
    /// Inserts SDMA NOP tail padding on wrap. Returns `ErrorCode::Busy` with
    /// zero mutations if free space is insufficient.
    ::duetos::core::Result<u32> EmitRaw(const u32* pkt, u32 pkt_dwords)
    {
        if (!IsInitialized())
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        if (pkt == nullptr || pkt_dwords == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (pkt_dwords >= m_size_dwords)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BufferTooSmall};

        const u32 free_dw = FreeDwords();
        const u32 tail_space = m_size_dwords - m_wptr;

        if (pkt_dwords <= tail_space)
        {
            if (pkt_dwords > free_dw)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

            for (u32 i = 0u; i < pkt_dwords; ++i)
                m_buf[m_wptr + i] = pkt[i];
            m_wptr = (m_wptr + pkt_dwords) & m_ring_mask;
            return pkt_dwords;
        }

        if (tail_space > free_dw || pkt_dwords > (free_dw - tail_space))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

        for (u32 i = m_wptr; i < m_size_dwords; ++i)
            m_buf[i] = kSdmaNopSingleDword;
        for (u32 i = 0u; i < pkt_dwords; ++i)
            m_buf[i] = pkt[i];

        m_wptr = pkt_dwords & m_ring_mask;
        m_wrap_pad_dwords += tail_space;
        return tail_space + pkt_dwords;
    }

    ::duetos::core::Result<u32> EmitNop()
    {
        const u32 nop = EncodeSdmaNop(0u);
        return EmitRaw(&nop, 1u);
    }

    ::duetos::core::Result<u32> EmitCopyLinear(u64 src_addr, u64 dst_addr, u32 byte_count)
    {
        if (!IsInitialized())
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        const auto pkt = EncodeSdmaCopyLinear(m_version, src_addr, dst_addr, byte_count);
        if (!pkt.has_value())
            return ::duetos::core::Err{pkt.error(), pkt.location()};
        return EmitRaw(pkt.value().dw, 7u);
    }

    ::duetos::core::Result<u32> EmitConstFill(u64 dst_addr, u32 fill_value, u32 byte_count,
                                              u8 fill_size_code = kSdmaFillSize4Bytes)
    {
        if (!IsInitialized())
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        const auto pkt = EncodeSdmaConstFill(m_version, dst_addr, fill_value, byte_count, fill_size_code);
        if (!pkt.has_value())
            return ::duetos::core::Err{pkt.error(), pkt.location()};
        return EmitRaw(pkt.value().dw, 5u);
    }

    ::duetos::core::Result<u32> EmitFence(u64 fence_gpu_addr, u32 fence_seq, u8 mtype = 0u)
    {
        const SdmaFencePacket pkt = EncodeSdmaFence(fence_gpu_addr, fence_seq, mtype);
        return EmitRaw(pkt.dw, 4u);
    }

    ::duetos::core::Result<u32> EmitTrap(u32 int_ctx = 0u)
    {
        const SdmaTrapPacket pkt = EncodeSdmaTrap(int_ctx);
        return EmitRaw(pkt.dw, 2u);
    }

    ::duetos::core::Result<u32> EmitPollRegMem(bool mem_poll, u32 compare_func, bool hdp_flush, u64 addr, u32 reference,
                                               u32 mask, u16 poll_interval = 0x000Au, u16 retry_count = 0x0FFFu)
    {
        const SdmaPollRegMemPacket pkt =
            EncodeSdmaPollRegMem(mem_poll, compare_func, hdp_flush, addr, reference, mask, poll_interval, retry_count);
        return EmitRaw(pkt.dw, 6u);
    }

  private:
    u32* m_buf = nullptr;
    u32 m_size_dwords = 0u;
    u32 m_ring_mask = 0u;
    u32 m_wptr = 0u;
    u32 m_rptr = 0u;
    u32 m_wrap_pad_dwords = 0u;
    AmdSdmaVersion m_version = AmdSdmaVersion::V5;
};

// Pure boot self-test of the PM4 and SDMA v5/v6 encoders + ring buffers.
// Device-independent; PASSes under QEMU. Emits `[gpu/amd/cmds] selftest PASS`.
void AmdGpuCmdsSelfTest();

} // namespace duetos::drivers::gpu::amd
