#pragma once

#include "util/types.h"
#include "web/png.h" // reuse PngArena (do not introduce a second arena type)

/*
 * DuetOS — web baseline-JPEG decoder (ITU-T T.81 / JFIF, clean room).
 *
 * This is the second decoder behind the web stack's <img> path, a
 * sibling of kernel/web/png. It decodes a BASELINE (sequential DCT,
 * Huffman-coded) JPEG file to RGBA8888 — the same output shape as
 * PngImage so the compositor / GPU upload path consumes both the
 * same way.
 *
 * Supported (the baseline web actually ships):
 *   - SOI / EOI framing, APPn + COM skipped.
 *   - DQT  — quantisation tables, 8-bit and 16-bit precision.
 *   - SOF0 — baseline sequential DCT, 8-bit sample precision,
 *            1 component (grayscale) or 3 components (YCbCr).
 *   - DHT  — Huffman tables, DC and AC classes.
 *   - SOS  — single interleaved scan (baseline), or any number of scans
 *            (progressive).
 *   - SOF2 — progressive DCT (Huffman, 8-bit, 1 or 3 components): spectral
 *            selection and successive approximation, DC/AC first and
 *            refinement scans, EOB runs, restart intervals (T.81 Annex G).
 *   - DRI / RSTn — restart interval + restart-marker resync.
 *   - Chroma subsampling 4:4:4, 4:2:2, 4:2:0 (any H/V sampling
 *     factor in {1,2}); grayscale (1 component).
 *
 * Decode pipeline (all INTEGER — the kernel builds -mno-sse
 * -mno-80387, so there is no hardware float/double; the inverse
 * DCT and the YCbCr->RGB convert are fixed-point, no FP at all):
 *   marker parse -> per-MCU Huffman entropy decode (DC differential
 *   + AC run/length, ZRL, EOB) -> dequantise in zig-zag order ->
 *   integer AAN inverse DCT (row pass + column pass, fixed-point
 *   13-bit constants) -> level shift (+128) + clamp [0,255] ->
 *   upsample chroma -> integer YCbCr->RGB -> RGBA8888 (A = 255).
 *
 * Hostile-input safe: every marker segment length, every table
 * count, and every component/sampling field is bounds-checked
 * before use; dimensions are capped at 4096x4096 and total input
 * at 16 MiB; a truncated entropy stream or an exhausted arena
 * fails cleanly (returns false) rather than overrunning. The bit
 * reader saturates to a synthetic EOI past the end of input so a
 * malformed scan cannot read out of bounds.
 *
 * GAP — deliberately unimplemented (revisit when a real page needs
 * one):
 *   - Arithmetic coding (SOF9..SOFB) — rejected.
 *   - Extended sequential / lossless / 12-bit (SOF1, SOF3, 12-bit
 *     precision) — rejected.
 *   - CMYK / YCCK / Adobe APP14 colour transforms (only JFIF
 *     grayscale + YCbCr).
 *   - EXIF orientation, ICC profiles (APP1/APP2 skipped).
 *   - Corrupt-stream resync beyond the RSTn restart markers.
 */

namespace duetos::web
{

/// Hard caps — a malformed SOF0 cannot size a buffer to gigabytes.
inline constexpr u32 kJpegMaxDimension = 4096;
inline constexpr u32 kJpegMaxInputBytes = 16u * 1024u * 1024u;

struct JpegImage
{
    u32 width = 0;
    u32 height = 0;
    u8* pixels = nullptr; // width * height * 4 bytes, R,G,B,A order
};

/// Parsed SOF frame metadata returned by `JpegProbeHeader`.
struct JpegHeaderInfo
{
    u32 width = 0;
    u32 height = 0;
    u8 precision = 0;
    u8 components = 0;
    u8 sofMarker = 0;
    bool baseline = false; // true iff SOF0, 8-bit, 1 or 3 components
    bool ok = false;
    bool progressive = false; // true iff SOF2, 8-bit, 1 or 3 components
    bool supported = false;   // baseline || progressive: JpegDecode accepts it
};

/// Fast SOI magic check (`FF D8`). Safe on null/short buffers.
inline bool JpegHasMagic(const u8* data, u32 len)
{
    return data != nullptr && len >= 2u && data[0] == 0xFFu && data[1] == 0xD8u;
}

/// Probe a JPEG buffer's SOI and first SOF segment without decoding entropy
/// data. Validates dimensions against `kJpegMaxDimension` and bounds-checks
/// every marker segment. Returns true iff a structurally valid SOF frame was
/// found (`out->baseline` indicates whether `JpegDecode` supports it).
bool JpegProbeHeader(const u8* data, u32 len, JpegHeaderInfo* out);

/// Compute a safe upper bound (in bytes) on the `PngArena` backing buffer
/// needed by `JpegDecode` for the given dimensions and component count.
/// Returns 0 on invalid/oversize dimensions or arithmetic overflow.
/// Pass `progressive` (JpegHeaderInfo::progressive) for SOF2 files: they also
/// keep a 16-bit coefficient plane per component.
u64 JpegEstimateArenaBytes(u32 width, u32 height, u8 components, bool progressive = false);

/// Decode a baseline or progressive JPEG in `data` (`len` bytes) to RGBA8888. On
/// success fills `out` (width, height, and `pixels` allocated from
/// `arena`) and returns true. On any malformed / unsupported /
/// oversized input returns false without writing past any buffer.
/// `out->pixels` is owned by `arena`; it stays valid as long as the
/// arena's backing span does.
bool JpegDecode(const u8* data, u32 len, PngArena& arena, JpegImage* out);

/// Boot-time self-test. Decodes embedded baseline fixtures (a 4:2:0
/// colour gradient, a 4:2:2 colour gradient, a grayscale image)
/// generated on the dev host with Pillow/libjpeg, asserts exact
/// dimensions and per-channel pixel values within a lossy tolerance
/// against the host libjpeg reference, and proves that a truncated
/// input is rejected without a crash, and a progressive (SOF2) fixture decodes. Emits `[jpeg-selftest] PASS (...)` on success; on failure
/// emits a FAIL line and fires KBP_PROBE_V(kBootSelftestFail, ...).
void JpegSelfTest();

} // namespace duetos::web
