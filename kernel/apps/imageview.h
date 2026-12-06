#pragma once

#include "drivers/video/widget.h"
#include "util/saturating.h"
#include "util/types.h"
#include "web/png.h"

/*
 * DuetOS Image Viewer — v0.
 *
 * Reads 32-bpp uncompressed BMP files (mirroring the Screenshot
 * writer's `SHOTNNNN.BMP` format) and Truevision TGA 2.0
 * uncompressed 24/32-bpp files from the FAT32 root volume, then
 * paints them in a window.
 *
 * Format support:
 *   - BMP: BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + raw BGRA
 *     rows, top-down or bottom-up. Streamed cluster-by-cluster
 *     so a 1024×768 (~3 MiB) screenshot doesn't need to fit in
 *     the kheap budget.
 *   - TGA: image type 2 (uncompressed True-color) at 24 or 32
 *     bpp, top-down or bottom-up, right-to-left bit honoured.
 *     Decoded in-memory after a full-file load (capped at 4 MiB
 *     so a malformed header can't exhaust the heap). RLE
 *     (image type 10) is deferred to a future slice — the
 *     parser currently rejects it cleanly.
 *
 * Scope:
 *   - One window, one image at a time.
 *   - Input: every `.BMP` and `.TGA` file in the FAT32 root
 *     (no subdirectory walk yet). Filenames cached at scan
 *     time; navigation steps the index, then reloads.
 *   - Display: nearest-neighbour downscale into a content-area-
 *     sized scratch buffer. No upscaling — small images render
 *     1:1 centred.
 *
 * Out of scope (explicitly):
 *   - 24/16-bpp / palette / RLE BMPs. The parser flags these
 *     and the status line shows the reason.
 *   - TGA RLE (type 10), colormapped (type 1), or grayscale
 *     (type 3). All rejected.
 *   - PNG: full RFC 2083 coverage via `web/png.h` — colour-type 0
 *     grayscale (1/2/4/8/16-bit), colour-type 2 RGB (8/16-bit),
 *     colour-type 3 indexed palette + `tRNS`, colour-type 4
 *     grayscale+alpha, colour-type 6 RGBA, and 7-pass Adam7
 *     interlaced PNGs, alpha-composited over `kImageViewBg` into
 *     `0x00RRGGBB` using a bounded caller-owned `PngArena`.
 *   - JPEG: Baseline DCT (SOF0) 8-bit grayscale / YCbCr via
 *     `web/jpeg.h` (verified by `FF D8` SOI magic + `.jpg`/`.jpeg`
 *     extension, decoded into BGRA/0x00RRGGBB with strict dimension
 *     and byte-size overflow guards).
 *   - Subdirectory walk; thumbnail strip; rotate / zoom controls.
 *
 * Input keys (when ImageView is the focused window):
 *   - 'n' / 'N' / Right     — next image
 *   - 'p' / 'P' / Left      — previous image
 *   - 'r' / 'R'             — re-scan root for new images
 *   - '+' / '=' / '-' / '_' — zoom in / out by 25 percentage points
 *   - '0'                   — reset zoom to fit-to-window + pan to 0,0
 *   - Ctrl + mouse wheel    — zoom in / out by 25 percentage points
 *   - Left / Right          — at fit-to-window: prev / next image.
 *                             Zoomed in (> 100%): pan left / right
 *   - Up / Down             — pan up / down when zoomed in (no-op
 *                             at fit-to-window)
 *
 * Zoom + pan are state on the app, NOT the window. Resizing the
 * window changes how much of the image fits on screen at 100%
 * but does NOT change the zoom factor — that's owned by the
 * '+/-/0' keys and Ctrl+wheel. Zoom is clamped to [25, 400]%.
 *
 * Context: kernel. Caller MUST hold the compositor lock — same
 * discipline as the other content-draw apps (Notes, Calculator,
 * Settings). The decode path runs on the keyboard-reader thread
 * during FeedChar; rendering runs on the compositor tick.
 */

namespace duetos::apps::imageview
{

/// Install ImageView state on `handle`. Performs the initial root-
/// directory scan, queues the first BMP (if any) for decode on the
/// next paint, and registers the content-draw callback.
void ImageViewInit(duetos::drivers::video::WindowHandle handle);

/// Release the decoded pixel buffer (if any) and clear display state.
/// Safe to call on window close or teardown; idempotent.
void ImageViewClose();

/// Default ImageView canvas background (`0x00RRGGBB`) used as the
/// alpha-compositing backdrop for transparent PNG pixels.
inline constexpr duetos::u32 kImageViewBg = 0x00080A0Eu;

/// Hard caps on PNG file size (4 MiB) and decoder scratch arena (matching
/// `duetos::web::kPngMaxInputBytes` = 16 MiB) so crafted IHDRs cannot
/// overflow size math or exhaust kernel heap.
inline constexpr duetos::u32 kImageViewPngMaxFileBytes = 4u * 1024u * 1024u;
inline constexpr duetos::u32 kImageViewPngMaxArenaBytes = duetos::web::kPngMaxInputBytes;

struct ImageViewPngProbe
{
    duetos::u32 width = 0u;
    duetos::u32 height = 0u;
    duetos::u8 bit_depth = 0u;
    duetos::u8 color_type = 0u;
    bool interlaced = false;
    duetos::u64 arena_bytes = 0u;
    bool ok = false;
};

/// Aspect-preserving thumbnail fit that never upscales (a 4x4 image
/// stays 4x4 inside a 320x240 rect). Pure freestanding helper shared
/// between `imageview.cpp` and host unit tests.
inline void ImageViewFitThumbnail(duetos::u32 src_w, duetos::u32 src_h, duetos::u32 cw, duetos::u32 ch,
                                  duetos::u32* out_w, duetos::u32* out_h) noexcept
{
    if (out_w == nullptr || out_h == nullptr)
    {
        return;
    }
    if (src_w == 0u || src_h == 0u || cw == 0u || ch == 0u)
    {
        *out_w = 0u;
        *out_h = 0u;
        return;
    }
    const duetos::u32 max_w = (cw < src_w) ? cw : src_w;
    const duetos::u32 max_h = (ch < src_h) ? ch : src_h;
    duetos::u32 w = max_w;
    duetos::u32 h = static_cast<duetos::u32>((static_cast<duetos::u64>(w) * src_h) / src_w);
    if (h == 0u)
    {
        h = 1u;
    }
    if (h > max_h)
    {
        h = max_h;
        w = static_cast<duetos::u32>((static_cast<duetos::u64>(h) * src_w) / src_h);
        if (w == 0u)
        {
            w = 1u;
        }
    }
    *out_w = w;
    *out_h = h;
}

/// Straight-alpha src-over composite of one RGBA8888 pixel over an opaque
/// `0x00RRGGBB` backdrop, yielding compositor `0x00RRGGBB`.
[[nodiscard]] inline constexpr duetos::u32 ImageViewCompositeRgbaOverRgb(duetos::u8 r, duetos::u8 g, duetos::u8 b,
                                                                         duetos::u8 a,
                                                                         duetos::u32 bg_rgb = kImageViewBg) noexcept
{
    if (a == 0xFFu)
    {
        return (static_cast<duetos::u32>(r) << 16u) | (static_cast<duetos::u32>(g) << 8u) | static_cast<duetos::u32>(b);
    }
    if (a == 0u)
    {
        return bg_rgb & 0x00FFFFFFu;
    }
    const duetos::u32 alpha = static_cast<duetos::u32>(a);
    const duetos::u32 inv = 255u - alpha;
    const duetos::u32 bg_r = (bg_rgb >> 16u) & 0xFFu;
    const duetos::u32 bg_g = (bg_rgb >> 8u) & 0xFFu;
    const duetos::u32 bg_b = bg_rgb & 0xFFu;
    const duetos::u32 out_r = (static_cast<duetos::u32>(r) * alpha + bg_r * inv + 127u) / 255u;
    const duetos::u32 out_g = (static_cast<duetos::u32>(g) * alpha + bg_g * inv + 127u) / 255u;
    const duetos::u32 out_b = (static_cast<duetos::u32>(b) * alpha + bg_b * inv + 127u) / 255u;
    return (out_r << 16u) | (out_g << 8u) | out_b;
}

/// True iff `data[0..len)` starts with the canonical 8-byte PNG signature.
[[nodiscard]] inline bool ImageViewPngHasMagic(const duetos::u8* data, duetos::u32 len) noexcept
{
    if (data == nullptr || len < duetos::web::kPngSignatureBytes)
    {
        return false;
    }
    constexpr duetos::u8 kSig[8] = {0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    for (duetos::u32 i = 0u; i < 8u; ++i)
    {
        if (data[i] != kSig[i])
        {
            return false;
        }
    }
    return true;
}

/// Probe a PNG header (signature + IHDR) and compute the exact bounded
/// `duetos::web::PngArena` capacity needed to decode it without overflowing
/// or exceeding `kImageViewPngMaxArenaBytes`.
inline ImageViewPngProbe ImageViewProbePngHeader(const duetos::u8* data, duetos::u32 len) noexcept
{
    ImageViewPngProbe out{};
    if (data == nullptr || len < duetos::web::kPngSignatureBytes + 8u + 13u + 4u || len > kImageViewPngMaxFileBytes)
    {
        return out;
    }
    if (!ImageViewPngHasMagic(data, len))
    {
        return out;
    }

    auto load_be32 = [](const duetos::u8* p) -> duetos::u32
    {
        return (static_cast<duetos::u32>(p[0]) << 24u) | (static_cast<duetos::u32>(p[1]) << 16u) |
               (static_cast<duetos::u32>(p[2]) << 8u) | static_cast<duetos::u32>(p[3]);
    };

    const duetos::u8* ch = data + duetos::web::kPngSignatureBytes;
    if (load_be32(ch) != 13u || ch[4] != 'I' || ch[5] != 'H' || ch[6] != 'D' || ch[7] != 'R')
    {
        return out;
    }
    const duetos::u8* ihdr = ch + 8u;
    const duetos::u32 width = load_be32(ihdr + 0u);
    const duetos::u32 height = load_be32(ihdr + 4u);
    const duetos::u8 bit_depth = ihdr[8];
    const duetos::u8 color_type = ihdr[9];
    const duetos::u8 compression = ihdr[10];
    const duetos::u8 filter_method = ihdr[11];
    const duetos::u8 interlace = ihdr[12];

    if (width == 0u || height == 0u || width > duetos::web::kPngMaxDimension || height > duetos::web::kPngMaxDimension)
    {
        return out;
    }
    if (compression != 0u || filter_method != 0u || (interlace != 0u && interlace != 1u))
    {
        return out;
    }

    duetos::u32 samples = 0u;
    bool depth_ok = false;
    switch (color_type)
    {
    case 0u: // Grayscale
        samples = 1u;
        depth_ok = (bit_depth == 1u || bit_depth == 2u || bit_depth == 4u || bit_depth == 8u || bit_depth == 16u);
        break;
    case 2u: // Truecolour RGB
        samples = 3u;
        depth_ok = (bit_depth == 8u || bit_depth == 16u);
        break;
    case 3u: // Indexed palette
        samples = 1u;
        depth_ok = (bit_depth == 1u || bit_depth == 2u || bit_depth == 4u || bit_depth == 8u);
        break;
    case 4u: // Grayscale + alpha
        samples = 2u;
        depth_ok = (bit_depth == 8u || bit_depth == 16u);
        break;
    case 6u: // Truecolour + alpha
        samples = 4u;
        depth_ok = (bit_depth == 8u || bit_depth == 16u);
        break;
    default:
        return out;
    }
    if (!depth_ok)
    {
        return out;
    }

    auto row_bytes_for = [samples, bit_depth](duetos::u64 pixels) -> duetos::u64
    {
        const duetos::u64 bits = duetos::util::SatMul(pixels, static_cast<duetos::u64>(samples) * bit_depth);
        return duetos::util::SatAdd(bits, 7ull) / 8ull;
    };

    duetos::u64 scanline_bytes = 0u;
    if (interlace == 0u)
    {
        const duetos::u64 stride = duetos::util::SatAdd(row_bytes_for(width), 1ull);
        scanline_bytes = duetos::util::SatMul(stride, static_cast<duetos::u64>(height));
    }
    else
    {
        constexpr duetos::u32 kXStart[7] = {0u, 4u, 0u, 2u, 0u, 1u, 0u};
        constexpr duetos::u32 kYStart[7] = {0u, 0u, 4u, 0u, 2u, 0u, 1u};
        constexpr duetos::u32 kXStep[7] = {8u, 8u, 4u, 4u, 2u, 2u, 1u};
        constexpr duetos::u32 kYStep[7] = {8u, 8u, 8u, 4u, 4u, 2u, 2u};
        for (duetos::u32 p = 0u; p < 7u; ++p)
        {
            if (kXStart[p] >= width || kYStart[p] >= height)
            {
                continue;
            }
            const duetos::u32 pw = (width - kXStart[p] + kXStep[p] - 1u) / kXStep[p];
            const duetos::u32 ph = (height - kYStart[p] + kYStep[p] - 1u) / kYStep[p];
            const duetos::u64 stride = duetos::util::SatAdd(row_bytes_for(pw), 1ull);
            const duetos::u64 pass_bytes = duetos::util::SatMul(stride, static_cast<duetos::u64>(ph));
            scanline_bytes = duetos::util::SatAdd(scanline_bytes, pass_bytes);
        }
    }

    const duetos::u64 pixels = duetos::util::SatMul(static_cast<duetos::u64>(width), static_cast<duetos::u64>(height));
    const duetos::u64 rgba_bytes = duetos::util::SatMul(pixels, 4ull);
    if (scanline_bytes == 0u || scanline_bytes > duetos::web::kPngMaxInputBytes || rgba_bytes == 0u ||
        rgba_bytes > duetos::web::kPngMaxInputBytes)
    {
        return out;
    }

    auto align8 = [](duetos::u64 v) -> duetos::u64 { return duetos::util::SatAdd(v, 7ull) & ~7ull; };
    duetos::u64 arena_bytes = align8(static_cast<duetos::u64>(len));
    arena_bytes = duetos::util::SatAdd(arena_bytes, align8(scanline_bytes));
    arena_bytes = duetos::util::SatAdd(arena_bytes, align8(rgba_bytes));
    arena_bytes = duetos::util::SatAdd(arena_bytes, 64ull);
    if (arena_bytes == 0xFFFFFFFFFFFFFFFFull || arena_bytes > kImageViewPngMaxArenaBytes)
    {
        return out;
    }

    out.width = width;
    out.height = height;
    out.bit_depth = bit_depth;
    out.color_type = color_type;
    out.interlaced = (interlace == 1u);
    out.arena_bytes = arena_bytes;
    out.ok = true;
    return out;
}

/// Pure, allocation-free ImageView PNG decode helper wired to
/// `duetos::web::PngDecode` (`kernel/web/png.h`). Decodes colour-types
/// 0/2/3(+tRNS)/4/6 and 7-pass Adam7 interlaced PNGs into `out_pixels`
/// (`0x00RRGGBB`), alpha-compositing transparent pixels cleanly over `bg_rgb`.
inline bool ImageViewDecodePngToBgra(const duetos::u8* data, duetos::u32 len, duetos::u32 max_w, duetos::u32 max_h,
                                     duetos::u8* scratch, duetos::u32 scratch_cap, duetos::u32* out_pixels,
                                     duetos::u32 out_pixel_cap, duetos::u32* out_w, duetos::u32* out_h,
                                     duetos::u32* src_w_out = nullptr, duetos::u32* src_h_out = nullptr,
                                     duetos::u32 bg_rgb = kImageViewBg) noexcept
{
    if (out_w != nullptr)
    {
        *out_w = 0u;
    }
    if (out_h != nullptr)
    {
        *out_h = 0u;
    }
    if (src_w_out != nullptr)
    {
        *src_w_out = 0u;
    }
    if (src_h_out != nullptr)
    {
        *src_h_out = 0u;
    }
    if (data == nullptr || scratch == nullptr || out_pixels == nullptr || out_w == nullptr || out_h == nullptr)
    {
        return false;
    }
    if (max_w == 0u || max_h == 0u || scratch_cap == 0u)
    {
        return false;
    }

    const ImageViewPngProbe probe = ImageViewProbePngHeader(data, len);
    if (!probe.ok || probe.arena_bytes == 0u || probe.arena_bytes > static_cast<duetos::u64>(scratch_cap))
    {
        return false;
    }

    duetos::u32 dst_w = 0u;
    duetos::u32 dst_h = 0u;
    ImageViewFitThumbnail(probe.width, probe.height, max_w, max_h, &dst_w, &dst_h);
    const duetos::u64 dst_pixels =
        duetos::util::SatMul(static_cast<duetos::u64>(dst_w), static_cast<duetos::u64>(dst_h));
    if (dst_w == 0u || dst_h == 0u || dst_pixels == 0xFFFFFFFFFFFFFFFFull ||
        dst_pixels > static_cast<duetos::u64>(out_pixel_cap))
    {
        return false;
    }

    duetos::web::PngArena arena(scratch, scratch_cap);
    duetos::web::PngImage img{};
    if (!duetos::web::PngDecode(data, len, arena, &img))
    {
        return false;
    }
    if (img.pixels == nullptr || img.width != probe.width || img.height != probe.height)
    {
        return false;
    }

    // Nearest-neighbour downsample RGBA8888 (byte 0=R,1=G,2=B,3=A) ->
    // compositor 0x00RRGGBB with straight-alpha compositing over `bg_rgb`.
    for (duetos::u32 dy = 0u; dy < dst_h; ++dy)
    {
        const duetos::u32 sy = static_cast<duetos::u32>((static_cast<duetos::u64>(dy) * img.height) / dst_h);
        duetos::u32* drow = out_pixels + static_cast<duetos::u64>(dy) * dst_w;
        const duetos::u64 srow_off = static_cast<duetos::u64>(sy) * img.width;
        for (duetos::u32 dx = 0u; dx < dst_w; ++dx)
        {
            const duetos::u32 sx = static_cast<duetos::u32>((static_cast<duetos::u64>(dx) * img.width) / dst_w);
            const duetos::u8* px = img.pixels + (srow_off + sx) * 4u;
            drow[dx] = ImageViewCompositeRgbaOverRgb(px[0], px[1], px[2], px[3], bg_rgb);
        }
    }

    *out_w = dst_w;
    *out_h = dst_h;
    if (src_w_out != nullptr)
    {
        *src_w_out = img.width;
    }
    if (src_h_out != nullptr)
    {
        *src_h_out = img.height;
    }
    return true;
}

/// Pure, allocation-free ImageView JPEG decode helper wired to
/// `duetos::web::JpegDecode`. Verifies `FF D8` SOI magic, baseline SOF0
/// header, and dimension/byte-size overflow guards, then decodes and
/// aspect-fits into `out_pixels` (0x00RRGGBB / little-endian BGRX) using
/// `scratch` as the `web::PngArena` backing buffer.
bool ImageViewDecodeJpegToBgra(const duetos::u8* data, duetos::u32 len, duetos::u32 max_w, duetos::u32 max_h,
                               duetos::u8* scratch, duetos::u32 scratch_cap, duetos::u32* out_pixels,
                               duetos::u32 out_pixel_cap, duetos::u32* out_w, duetos::u32* out_h,
                               duetos::u32* src_w_out = nullptr, duetos::u32* src_h_out = nullptr);

/// Handle of the ImageView window, or `kWindowInvalid` until Init.
/// The keyboard router compares against this to know when keys
/// belong to ImageView.
duetos::drivers::video::WindowHandle ImageViewWindow();

/// Keyboard handler. Accepts the characters documented above plus
/// the four arrow-key codes (mapped to next/prev). Returns true
/// iff the key was consumed.
bool ImageViewFeedChar(char c);

/// Arrow-key handler. The keyboard reader dispatches arrows
/// separately because they're not ASCII. `keycode` is one of
/// `kKeyArrow{Left,Right,Up,Down}` (any other keycode is a no-op
/// returning false). Semantics depend on the current zoom:
///   - At fit-to-window (zoom == 100%): Left / Right step prev /
///     next image; Up / Down are no-ops.
///   - Zoomed in (zoom > 100%): all four arrows pan the visible
///     slice of the image by 32 px.
/// Returns true iff the key was consumed.
bool ImageViewFeedArrow(duetos::u16 keycode);

/// Mouse-wheel handler. Each wheel tick steps to the next /
/// previous image — wheel-down advances forward (matches the
/// "scroll through a list" mental model), wheel-up steps back.
/// v0 has no zoom state, so wheel does not zoom; a future
/// slice can add a Ctrl+wheel branch. Registered as the
/// ImageView window's WindowWheelFn at ImageViewInit time.
void ImageViewOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Re-scan the FAT32 root, find an image whose 8.3 name matches
/// `name` (case-insensitive, supports `.BMP` and `.TGA`), and
/// select it as the current image. Used by the Files app's
/// "open with ImageView" hand-off when a user hits Enter on a
/// `.BMP` or `.TGA` entry — the caller still has to raise the
/// ImageView window separately (e.g. via
/// `WindowRaise(ImageViewWindow())`). Returns true iff the file
/// was found and queued for decode on the next paint.
bool ImageViewSelectByName(const char* name);

/// Boot self-test. Synthesises a 4×4 32-bpp BMP in memory through
/// the same byte layout the Screenshot app writes, parses it via
/// the in-process header decoder, and asserts width/height/bpp
/// round-trip, plus (Pass D) the toolbar widget dispatch path.
/// Prints PASS/FAIL to COM1. SKIPped silently if FAT32 isn't
/// mounted, since the on-disk path is what production uses.
void ImageViewSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// ImageViewSelfTest() invocation ran every check (including
/// the synthetic toolbar button click) without error.
bool ImageViewSelfTestPassed();

/// Mouse-event entry point for the Pass D toolbar + labels.
/// Called from the boot-time mouse-reader thread on every
/// motion packet. Edge-detects left-button press / release
/// internally and dispatches MouseMove / MouseDown / MouseUp
/// into the WidgetGroup so AppButton hover state tracks the
/// cursor on tactility themes. The image canvas band stays
/// raw paint (carve-out) — toolbar clicks are the only
/// widget-dispatched events; the canvas's wheel / keyboard
/// paths remain untouched. No-op before ImageViewInit has
/// wired a window.
void ImageViewMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Currently-selected image filename, or `""` when no image is
/// loaded. The pointer references in-app storage and stays valid
/// until the next RescanRoot — callers that need to retain the
/// name must copy it. Used by the session-restore subsystem to
/// snapshot which image the user was viewing across reboot;
/// ImageViewSelectByName is the matching restore entry.
const char* ImageViewCurrentName();

} // namespace duetos::apps::imageview
