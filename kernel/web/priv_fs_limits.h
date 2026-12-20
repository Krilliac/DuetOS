#pragma once

#include "util/types.h"
#include "web/js/interp.h"

/*
 * DuetOS - privileged `duetos.fs.read` / `duetos.fs.write` size policy.
 *
 * The JS binding (web/priv_binding.cpp) moves file content through a bounded
 * heap buffer. Content that does not fit is REFUSED, never clamped: a clamped
 * write stores a prefix and reports ok, a clamped read hands the page a prefix
 * it takes for the whole file (LG-fat32-trust-boundary US4). Split out of the
 * binding so the policy is host-testable against the real JS string
 * conversion.
 */

namespace duetos::web::priv
{

// Largest single privileged read/write marshalled through the binding. The
// broker independently rejects > kMaxPrivWriteBytes (16 MiB); this is the
// binding-local bounce ceiling so a page cannot ask for 16 MiB of heap per
// call. 64 KiB covers config/state files a privileged page edits.
inline constexpr u32 kMaxFsBounceBytes = 64u * 1024u;

// Slack above the ceiling in the capture buffer. ValueToChars cuts at its
// capacity, and the number formatter may then trim a few trailing '.'/'0'
// characters off the cut (at most ~20: 11 integer digits + '.' + 6 fraction
// digits). With this much slack a conversion cut at the capacity can never
// shrink back to or below the ceiling, so an oversize payload is always seen
// as oversize.
inline constexpr u32 kFsWriteCaptureSlack = 64u;

// Capacity the write-payload capture buffer must have: the ceiling plus the
// slack, so a payload of even one byte over the ceiling is distinguishable
// from one that fits.
inline constexpr u32 kFsWriteCaptureCap = kMaxFsBounceBytes + kFsWriteCaptureSlack;

// fs.read: does a file of `size_bytes` fit the bounce buffer whole?
constexpr bool FsReadFits(u32 size_bytes)
{
    return size_bytes <= kMaxFsBounceBytes;
}

// fs.write: copy the payload's string form into `buf` (capacity
// kFsWriteCaptureCap, caller-owned; not NUL-terminated). Returns false when
// the REAL payload is longer than kMaxFsBounceBytes (nothing is usable then);
// otherwise true with the exact length in *len. ValueToChars stops at its
// capacity (and may trim trailing zeros off the cut), so asking for the
// ceiling plus slack reveals an oversize payload instead of silently cutting it.
inline bool CaptureFsWritePayload(const js::JsValue& v, char* buf, u32* len)
{
    const u32 n = js::ValueToChars(v, buf, kFsWriteCaptureCap);
    if (n > kMaxFsBounceBytes)
        return false;
    *len = n;
    return true;
}

} // namespace duetos::web::priv
