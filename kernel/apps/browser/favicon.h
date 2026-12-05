#pragma once

#include "apps/browser/tab_strip.h"
#include "util/types.h"

/*
 * DuetOS browser — live favicon discovery & 16x16 BGRA decoder.
 *
 * Extracts `<link rel="icon">` (and `shortcut icon` / `apple-touch-icon`)
 * hrefs from page HTML, computes the fallback `/favicon.ico` origin URL, and
 * decodes ICO (PNG-in-ICO + 24/32-bpp DIB), PNG, BMP (24/32-bpp), and
 * baseline JPEG payloads into a bounded 16x16 `TabFavicon` bitmap with strict
 * bounds/overflow guards and graceful fallback (`valid == false`) on error.
 */

namespace duetos::apps::browser
{

inline constexpr duetos::u32 kFaviconMaxInputBytes = 128u * 1024u;
inline constexpr duetos::u32 kFaviconMaxSourceDim = 256u;

/// Scan `html` (length `htmlLen`) for `<link ...>` elements whose `rel`
/// attribute includes the `icon` token (preferring `icon` / `shortcut icon`
/// over `apple-touch-icon`) and copy its `href` attribute into `outHref`.
/// Returns true iff a usable non-empty href was extracted.
bool FaviconExtractLinkHref(const char* html, duetos::u32 htmlLen, char* outHref, duetos::u32 outCap);

/// Derive the fallback `<scheme>://<host>[:port]/favicon.ico` URL from
/// `pageUrl`. Returns false for non-HTTP(S) schemes or malformed URLs.
bool FaviconDefaultUrl(const char* pageUrl, char* outUrl, duetos::u32 outCap);

/// Decode raw ICO / PNG / BMP / baseline-JPEG favicon bytes into a 16x16
/// `TabFavicon` bitmap (`0xAARRGGBB`, alpha in high byte). On any malformed,
/// unsupported, or oversized payload clears `*out` (`valid = false`) and
/// returns false without writing past any buffer.
bool FaviconDecodeTo16x16(const duetos::u8* data, duetos::u32 len, TabFavicon* out);

} // namespace duetos::apps::browser
