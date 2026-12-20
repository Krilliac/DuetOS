#pragma once

#include "drivers/storage/sdhci.h"
#include "drivers/storage/sdhci_blk.h"
#include "util/types.h"

/*
 * DuetOS -- PCI binding for standard SD host controllers (class 08h/05h).
 *
 * WHAT
 *   Glue between the PCI table and the freestanding SDHCI core
 *   (sdhci.cpp, sdhci_blk.cpp). `SdhciPciInit` walks the PCI snapshot for
 *   class 08h / subclass 05h / prog-if 00h|01h, decodes the Slot Information
 *   register (config 0x40), maps each slot's 256-byte register window,
 *   claims the function's DMA identity (mm::DmaDeviceAttach) before bus
 *   mastering, mounts the card with sdhci_blk::MountBlockDevice and
 *   registers it with the block layer as `sdN`.
 *
 * DMA MODEL
 *   sdhci_blk moves data only by ADMA2: it builds a descriptor table inside
 *   `SdhciBlockDevice` and asks `SdhciDmaOps::virt_to_phys` for the address
 *   of both the data buffer and that table. The device must never see a
 *   caller buffer or the SdhciBlockDevice struct itself (the struct holds
 *   kernel pointers, so a device that could write it could redirect them).
 *   Each slot therefore owns one DMA-coherent window in its function's
 *   domain, below 4 GiB:
 *     [0, kSdhciPciBounceBytes)          bounce buffer for sector data
 *     [kSdhciPciBounceBytes, +page)      shadow ADMA2 descriptor table
 *   `SdhciPciVirtToPhys` translates only addresses inside the bounce buffer.
 *   For the address of one of the device's embedded ADMA2 tables it copies
 *   the freshly built table into the shadow page and returns the shadow's
 *   address (sdhci_blk builds the table before it asks for its address, and
 *   programs the address only after). Every other address is refused, so a
 *   transfer that would hand the device a caller buffer fails closed with
 *   DmaError. The block ops copy caller data through the bounce buffer in
 *   kSdhciPciBounceSectors chunks.
 *
 *   Slots whose Capabilities register lacks ADMA2 are refused: sdhci_blk
 *   has no SDMA or PIO data path.
 *
 * Context: `SdhciPciInit` / `SdhciPciTeardown` run in kernel task context
 *   (boot, or the "sdhci" driver fault domain); they may sleep. The block
 *   ops run in task context and take a per-slot sleeping mutex, so one
 *   command (and one use of the bounce window) is in flight per slot.
 *   The pure helpers below are context-free and host-tested.
 */

namespace duetos::drivers::storage::sdhci
{

/// Sectors per bounce chunk and the bounce buffer size.
inline constexpr u32 kSdhciPciBounceSectors = 64u;
inline constexpr u32 kSdhciPciBounceBytes = kSdhciPciBounceSectors * kSdhciSectorSize; // 32 KiB
/// Shadow ADMA2 table area (one page; the largest table is 16 x 16 bytes).
inline constexpr u32 kSdhciPciTableBytes = 4096u;
/// Whole per-slot DMA window.
inline constexpr u32 kSdhciPciWindowBytes = kSdhciPciBounceBytes + kSdhciPciTableBytes;
/// Slots bound across all controllers.
inline constexpr u32 kSdhciPciMaxSlots = 4u;
/// Register window per slot (SD Host Controller spec: 256 bytes).
inline constexpr u32 kSdhciPciSlotRegBytes = 0x100u;
/// PCI config offset of the Slot Information register.
inline constexpr u8 kSdhciPciSlotInfoOffset = 0x40u;

static_assert(sizeof(Adma2Desc64) * kSdhciMaxAdma2Descs <= kSdhciPciTableBytes, "shadow table too small");
static_assert(sizeof(Adma2Desc64V3) * kSdhciMaxAdma2Descs <= kSdhciPciTableBytes, "shadow table too small");
static_assert(sizeof(Adma2Desc32) * kSdhciMaxAdma2Descs <= kSdhciPciTableBytes, "shadow table too small");

/// Decoded Slot Information register (PCI config 0x40).
struct SdhciPciSlotInfo
{
    u8 first_bar;  ///< BAR index of slot 0 (bits 2:0).
    u8 slot_count; ///< Number of slots (bits 6:4, plus one).
    bool valid;    ///< first_bar + slot_count fits the six type-0 BARs.
};

/// Decode config 0x40. A register that reads 0 (QEMU's sdhci-pci, most
/// single-slot hosts) means one slot at BAR0.
[[nodiscard]] constexpr SdhciPciSlotInfo SdhciPciDecodeSlotInfo(u8 raw) noexcept
{
    SdhciPciSlotInfo info{};
    info.first_bar = static_cast<u8>(raw & 0x07u);
    info.slot_count = static_cast<u8>(((raw >> 4u) & 0x07u) + 1u);
    info.valid = static_cast<u32>(info.first_bar) + static_cast<u32>(info.slot_count) <= 6u;
    return info;
}

/// True for a standard SD host: class 08h, subclass 05h, prog-if 00h (no
/// DMA advertised in the class code) or 01h (SD Host Controller with DMA).
/// Prog-if 02h is a vendor-unique register interface and is not bound.
/// Whether a slot can really do ADMA2 is decided by its Capabilities
/// register (SdhciPciSlotUsable), not by the class code.
[[nodiscard]] constexpr bool SdhciPciClassMatches(u8 class_code, u8 subclass, u8 prog_if) noexcept
{
    return class_code == kPciClassBaseSystem && subclass == kPciSubClassSdhci && (prog_if == 0x00u || prog_if == 0x01u);
}

/// True when a slot's Capabilities[31:0] advertises ADMA2 (the only data
/// path sdhci_blk has) and the window does not read as absent.
[[nodiscard]] constexpr bool SdhciPciSlotUsable(u32 caps0) noexcept
{
    return caps0 != 0xFFFFFFFFu && caps0 != 0u && (caps0 & cap0::kAdma2Support) != 0u;
}

/// Per-slot DMA window. Not owning: the kernel glue allocates the memory
/// (mm::AllocDmaCoherent) and frees it; host tests point it at arrays.
/// `dev` is the SdhciBlockDevice whose embedded ADMA2 tables may be
/// shadowed; it lives in ordinary kernel memory, never in the window.
struct SdhciPciDmaWindow
{
    u8* bounce_virt;
    u64 bounce_phys;
    u8* table_virt;
    u64 table_phys;
    const SdhciBlockDevice* dev;
    u32 table_copies; ///< Shadow-table refreshes (telemetry).
    u32 refusals;     ///< virt_to_phys calls refused (telemetry).
};

/// `SdhciDmaOps::virt_to_phys` for a slot; `ctx` is its SdhciPciDmaWindow.
/// Bounce-buffer addresses translate by offset. The start of one of
/// `dev`'s embedded ADMA2 tables (with `bytes` within that table) is copied
/// into the shadow page and the shadow address is returned. Anything else
/// returns false.
bool SdhciPciVirtToPhys(void* ctx, const void* virt, u64 bytes, u64* out_phys);

/// Block-op bodies, without the per-slot lock (the kernel callbacks take
/// it). Copy through the bounce buffer in kSdhciPciBounceSectors chunks and
/// return 0 on success, -1 on any failure (invalid arguments, a driver
/// error, or BootNoDiskWrite on write).
i32 SdhciPciBounceRead(SdhciBlockDevice* dev, SdhciPciDmaWindow* win, u64 lba, u32 count, void* buf);
i32 SdhciPciBounceWrite(SdhciBlockDevice* dev, SdhciPciDmaWindow* win, u64 lba, u32 count, const void* buf);

#if !defined(DUETOS_HOST_TEST)

/// Bind every SD host slot with an inserted card. Idempotent until
/// SdhciPciTeardown. Prints one `[sdhci-pci] PASS|FAIL name=sdN lba0-read
/// head=<16 hex>` line per bound slot (LBA 0 read through the registered
/// block device into a poisoned buffer). Task context.
void SdhciPciInit();

/// Unregister every bound slot, reset it, clear bus mastering (verified by
/// readback) and release the DMA windows. A window is freed only when the
/// slot reset completed or bus mastering is confirmed off; otherwise it is
/// leaked on purpose and the domain is destroyed fail-closed. Task context.
void SdhciPciTeardown();

/// Number of slots currently bound (registered as sdN).
u32 SdhciPciBoundCount();

#endif

} // namespace duetos::drivers::storage::sdhci
