/*
 * DuetOS - HTTP Content-Encoding decoding for response bodies.
 *
 * Pure byte transforms over caller-owned buffers: no allocation, no locks,
 * no global state, so host tests and the fuzz harness link it as is.
 */

#pragma once

#include "util/types.h"

namespace duetos::net::http
{

// Decompress a gzip (RFC 1952) or deflate (RFC 1950/1951) HTTP response body
// into dst[0..dst_cap). Returns true on success with the byte count in
// *out_len. `src` and `dst` must not overlap.
bool DecompressHttpBody(const char* content_encoding, const u8* src, u32 src_len, u8* dst, u32 dst_cap, u32* out_len);

} // namespace duetos::net::http
