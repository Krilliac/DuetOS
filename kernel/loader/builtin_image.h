#pragma once

#include "util/types.h"

/*
 * DuetOS -- executable images linked into the kernel.
 *
 * Their bytes sit in kernel .rodata, which the kernel maps read-only, so a fact
 * proven about one (its digest, its export table) stays true until reboot.
 */

namespace duetos::core
{

/// True when `bytes[0, len)` lies entirely inside kernel .rodata.
bool IsBuiltinImage(const u8* bytes, u64 len);

/// SHA-256 of `bytes[0, len)` into `out`. The digest of a built-in image is
/// computed once and kept; every other buffer is hashed on every call, because
/// its address can hold different bytes next time. Returns the bytes hashed by
/// this call: `len`, or 0 when the digest was known. Any task context; takes a
/// leaf spinlock, never while hashing.
u64 ImageSha256(const u8* bytes, u32 len, u8 out[32]);

} // namespace duetos::core
