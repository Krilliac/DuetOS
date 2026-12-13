#pragma once

#include "util/types.h"

/*
 * DuetOS — wrap-safe block-loop predicate shared by the block-oriented
 * crypto primitives (SHA-1/256/384/512 Update, GHASH).
 *
 * Context: freestanding header, no state, safe from any context.
 */

namespace duetos::crypto
{

/// True when at least one full `block`-byte block remains in a buffer of
/// `length` bytes after `consumed` bytes have been processed.
///
/// Written as a subtraction on purpose. The additive form
/// `consumed + block <= length` overflows u32 once `consumed` passes
/// 2^32 - block: the sum wraps to a small value, the loop condition turns
/// true again, the next block is read past the end of the buffer and the
/// loop never terminates. `consumed > length` cannot happen in a correct
/// caller (each step advances by at most what remains); it answers false
/// rather than letting the subtraction wrap.
constexpr bool HasFullBlock(u32 consumed, u32 length, u32 block)
{
    return consumed <= length && length - consumed >= block;
}

} // namespace duetos::crypto
