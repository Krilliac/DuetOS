#pragma once

#include "util/types.h"

/*
 * DuetOS — the legacy VGA palette of an adapter whose own controller is off.
 *
 * While a Bochs VBE or VMware SVGA controller is disabled (a mode switch,
 * DPMS off) the adapter shows the same video memory through its legacy VGA
 * decode, one byte a pixel: the desktop as a screen of coloured stripes. That
 * decode goes through the 256-entry palette, which a 32-bpp mode never reads,
 * so all entries at 0 make it black whatever the memory holds. The attribute
 * controller's blank bit is no use: QEMU does not always repaint for it.
 *
 * Context: whoever is about to switch the controller off; the caller holds
 * its driver's lock. Port I/O only.
 */

namespace duetos::drivers::gpu
{

/// Set all 256 palette entries to black through `out8(port, value)`.
template <typename Out8> void VgaPaletteAllBlack(Out8 out8)
{
    constexpr u16 kVgaDacWriteIndex = 0x3C8;
    constexpr u16 kVgaDacData = 0x3C9;
    out8(kVgaDacWriteIndex, 0);
    for (u32 i = 0; i < 256u * 3u; ++i)
        out8(kVgaDacData, 0);
}

} // namespace duetos::drivers::gpu
