#pragma once

#include "util/types.h"

/*
 * DuetOS — web PNG decoder (RFC 2083 / W3C PNG 2nd Ed., clean room).
 *
 * This is the decoder the web stack's <img> path consumes. It is a
 * strict superset of the colour-type coverage in util/png (which
 * only handles 8-bit RGB / RGBA via the Rust img_meta header
 * walker). This decoder handles every colour type the modern web
 * actually ships, at every PNG-legal bit depth, interlaced or not:
 *
 *   - colour-type 0 (grayscale)            bit_depth 1/2/4/8/16
 *   - colour-type 2 (truecolour, RGB)      bit_depth 8/16
 *   - colour-type 3 (palette / PLTE)       bit_depth 1/2/4/8, optional tRNS
 *   - colour-type 4 (grayscale + alpha)    bit_depth 8/16
 *   - colour-type 6 (truecolour + alpha)   bit_depth 8/16
 *
 * 16-bit samples are downsampled to 8-bit (high byte taken) since
 * the output surface is RGBA8888. Sub-byte depths (1/2/4) are
 * unpacked MSB-first and scaled to the full 8-bit range. Adam7
 * interlacing is de-interlaced across its seven passes.
 *
 * Output is always RGBA8888: a contiguous `width * height * 4`
 * byte buffer, four bytes per pixel in R, G, B, A order (byte 0 =
 * red). This byte-order spelling is endian-unambiguous, unlike a
 * packed u32, which matters because the web compositor and the
 * GPU upload path both consume the raw bytes.
 *
 * Built on the existing kernel utilities:
 *   - util/crc32   — every chunk's CRC32 trailer is validated.
 *   - util/deflate — IDAT is a zlib stream; the 2-byte zlib
 *                    header is skipped and the DEFLATE body fed to
 *                    DeflateInflate. The trailing Adler-32 is not
 *                    re-verified (DEFLATE structural checks + the
 *                    expected-output-length check already gate a
 *                    corrupt stream).
 *
 * Hostile-input safe: dimensions are capped at 4096 x 4096, the
 * total input length is bounded, every chunk offset/length is
 * bounds-checked against src_len before use, and the inflated
 * scanline length must match exactly what IHDR implies.
 *
 * Memory: all working buffers (concatenated IDAT, inflated
 * scanlines, and the output RGBA pixels) come from a caller-
 * supplied bump PngArena — no kheap, no global state. The PngArena is a
 * thin freestanding bump allocator over a caller-owned byte span
 * (see PngArena below); when it runs dry the decode fails cleanly
 * rather than overrunning.
 *
 * APNG (animated PNG): PngIsApng / PngDecodeApng walk acTL / fcTL / fdAT and
 * render every frame onto a canvas honouring each frame's offset, dispose op
 * (none / background / previous) and blend op (source / over). PngDecode of an
 * APNG still returns the default image (the IDAT data), so single-frame
 * consumers keep working.
 *
 * GAP — deliberately unimplemented (web targets don't need them
 * in v0; revisit when a real page demands one):
 *   - gAMA / sRGB / iCCP gamma & colour-profile correction.
 *   - Ancillary chunks beyond tRNS (all walked past tolerantly).
 */

namespace duetos::web
{

inline constexpr u32 kPngSignatureBytes = 8;

/// Hard caps — a malformed IHDR cannot make us size a buffer to
/// gigabytes. 4096 x 4096 RGBA is 64 MiB, already far past what a
/// boot-time web image will ever be.
inline constexpr u32 kPngMaxDimension = 4096;
inline constexpr u32 kPngMaxInputBytes = 16u * 1024u * 1024u;

/// Freestanding bump allocator over a caller-owned byte span. No
/// free — the whole arena is reclaimed by the caller when the
/// decode is done. Allocation past capacity returns nullptr, which
/// the decoder treats as a clean failure.
struct PngArena
{
    u8* base = nullptr;
    u32 cap = 0;
    u32 used = 0;

    PngArena() = default;
    PngArena(u8* b, u32 c) : base(b), cap(c), used(0) {}

    /// Allocate `n` bytes, 8-byte aligned. Returns nullptr if the
    /// request (after alignment) would exceed capacity.
    u8* Alloc(u32 n)
    {
        const u32 aligned = (used + 7u) & ~7u;
        if (aligned > cap || n > cap - aligned)
            return nullptr;
        u8* p = base + aligned;
        used = aligned + n;
        return p;
    }

    void Reset() { used = 0; }
};

struct PngImage
{
    u32 width = 0;
    u32 height = 0;
    u8* pixels = nullptr; // width * height * 4 bytes, R,G,B,A order
};

/// Hard cap on APNG frames decoded (a hostile acTL cannot ask for more).
inline constexpr u32 kApngMaxFrames = 64;

/// One rendered animation frame: the whole canvas (width * height * 4 bytes,
/// R,G,B,A) as displayed while this frame is current, plus its delay.
struct ApngFrame
{
    const u8* pixels = nullptr; // arena-owned
    u32 delayMs = 0;            // delay_num / delay_den in ms (den 0 -> 100)
};

struct ApngAnimation
{
    u32 width = 0;
    u32 height = 0;
    u32 frameCount = 0;
    u32 loopCount = 0;           // acTL num_plays; 0 = loop forever
    bool defaultIsFrame = false; // the IDAT default image is frame 0
    ApngFrame frames[kApngMaxFrames];
};

/// True iff `data` is a PNG whose chunk list has an acTL before the first IDAT.
bool PngIsApng(const u8* data, u32 len);

/// Decode every frame of an APNG into `out` (canvases allocated from `arena`).
/// Rejects out-of-order sequence numbers, frame regions outside the canvas,
/// a frame count that disagrees with acTL, and any corrupt chunk/stream.
bool PngDecodeApng(const u8* data, u32 len, PngArena& arena, ApngAnimation* out);

/// Upper bound on the PngArena bytes PngDecodeApng needs for an animation of
/// the given canvas size, frame count and input length (0 on invalid input).
u64 PngEstimateApngArenaBytes(u32 width, u32 height, u32 frames, u32 inputLen);

/// Decode a PNG file in `data` (`len` bytes) to RGBA8888. On
/// success fills `out` (width, height, and `pixels` allocated from
/// `arena`) and returns true. On any malformed / unsupported /
/// oversized input returns false without writing past any buffer.
/// `out->pixels` is owned by `arena`; it stays valid as long as the
/// arena's backing span does.
bool PngDecode(const u8* data, u32 len, PngArena& arena, PngImage* out);

/// Boot-time self-test. Decodes embedded known-answer fixtures
/// covering every supported colour type + a Paeth-filtered row,
/// asserts exact dimensions and pixel values, and proves that a
/// corrupted-CRC input and a truncated input are both rejected.
/// Emits `[png-selftest] PASS (...)` on success; on failure emits a
/// FAIL line and fires KBP_PROBE_V(kBootSelftestFail, ...).
void PngSelfTest();

} // namespace duetos::web
