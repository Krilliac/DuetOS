# Kernel Utilities

> **Audience:** Kernel hackers — anyone reaching for a helper before
> writing a new one
>
> **Execution context:** Kernel — every helper is freestanding; no heap
> allocations on the hot path
>
> **Maturity:** v0 — all helpers KAT-tested at boot where verifiable

## Overview

[`kernel/util/`](../../kernel/util/) holds the freestanding pieces that
don't belong to any particular subsystem but that every subsystem reaches
for. The contract for everything in this tree:

- **No allocator calls on the hot path.** Callers pass the output buffer.
- **No `KLOG` on the hot path.** Errors return through `Result<T, E>`.
- **No global mutable state** except where explicitly documented (the
  random pool is the only one).
- **Hosted-buildable** where it can be — the codec parsers and the
  `Result` type compile cleanly in the hosted test harness so they get
  unit-test coverage without a QEMU boot.

The point of keeping a tight, freestanding `util` tree is that anything
in it can be called from anywhere in the kernel without context restrictions
(allocator, IRQ, panic path). If a helper would need to touch the heap or
the log, it does not belong here.

## Inventory

### Numerics, Types, Asserts

| File | Purpose |
|------|---------|
| [`types.h`](../../kernel/util/types.h) | Fixed-width integer aliases (`u8..u64`, `i8..i64`, `uptr`, `usize`, `isize`). The kernel-wide naming convention. |
| [`saturating.h`](../../kernel/util/saturating.h) | Saturating arithmetic: `SatAdd`, `SatSub`, `SatMul`, and counters that clamp instead of wrapping. `SatU8`..`SatU64` are for a counter that one lock or one CPU owns; `SatAtomicU64` (or `SatAtomicAdd` on a plain word) is for one that several CPUs change without a common lock. |
| [`debug_assert.h`](../../kernel/util/debug_assert.h) | `DEBUG_ASSERT(cond)` (compile-out in release), `DEBUG_UNREACHABLE()`. |
| [`build_config.h`](../../kernel/util/build_config.h) | Compile-time feature gates (`DUETOS_KLOG_COMPILE_FLOOR`, etc.). |
| [`cache.h`](../../kernel/util/cache.h) | Cache-line size, alignment helpers, prefetch wrappers. |
| [`nospec.h`](../../kernel/util/nospec.h) | Speculation-barrier helpers (`ArrayIndexNospec` patterns). |

### Result and Error Handling

| File | Purpose |
|------|---------|
| [`result.h`](../../kernel/util/result.h) + [`result.cpp`](../../kernel/util/result.cpp) | The kernel's `Result<T, E>` type. The standard "success-or-error" carrier. |

The `Result<T, E>` type is the kernel's answer to "no exceptions, no
sentinels." Every fallible API returns `Result<T, ErrorCode>` and call
sites use `RESULT_TRY` / `RESULT_TRY_ASSIGN` to short-circuit:

```cpp
util::Result<u64> ParseHex(const char*);

auto MaybeProcess(const char* arg)
{
    u64 value;
    RESULT_TRY_ASSIGN(value, ParseHex(arg));  // returns Err on failure
    return process_value(value);
}
```

See [Coding Standards](../tooling/Coding-Standards.md) for the prefer-Result
rule (no `-1` / `nullptr` / `false` sentinels in new code).

### String, Unicode, Symbols

| File | Purpose |
|------|---------|
| [`string.h`](../../kernel/util/string.h) + `.cpp` | `StrLen`, `StrEqual`, `StrEqualCaseInsensitive`, `AppendStr`, `MemcpyChecked` / `MemsetChecked` / `MemmoveChecked`. Kernel-safe — no syscalls. |
| [`unicode.h`](../../kernel/util/unicode.h) + `.cpp` | UTF-8 ↔ UTF-32 encode/decode, validation. Used by every path that touches PE paths, file paths, registry strings. |
| [`symbols.h`](../../kernel/util/symbols.h) / `symbols.cpp` / `symbols_stub.cpp` | Kernel symbol table lookup, address to symbol only (`ResolveAddress`, `WriteResolvedAddress`, `WriteAddressWithSymbol`). Used by stack walkers, the inspect tool, GDB server. |
| [`datetime.h`](../../kernel/util/datetime.h) + `.cpp` | Gregorian ↔ Julian; ISO-8601 format/parse; broken-down time. Used by the clock app and log timestampers. |

### Compression and Image Codecs

| File | Purpose |
|------|---------|
| [`deflate.h`](../../kernel/util/deflate.h) + `.cpp` | Raw DEFLATE inflate (RFC 1951). The base of PNG IDAT and gzip. |
| [`gzip.h`](../../kernel/util/gzip.h) + `.cpp` | gzip + zlib container parsers wrapping DEFLATE. |
| [`zip.h`](../../kernel/util/zip.h) + `.cpp` | In-memory ZIP reader (stored + deflate entries). `ZipExtractEntry` checks each entry's CRC-32 against the central directory and returns `CrcMismatch` on corruption; the self-test archive writer stores real CRCs (triage S18, 2026-12-19). |
| [`png.h`](../../kernel/util/png.h) + `.cpp` | PNG decoder — palette + truecolour, 8/16-bit, alpha, interlace. Used only by its self-test; `imageview` and the browser use `kernel/web/png`. |
| [`jpeg.h`](../../kernel/util/jpeg.h) + `.cpp` | JPEG baseline decoder. Used only by its self-test; `imageview` and the browser use `kernel/web/jpeg`. |
| [`bmp.h`](../../kernel/util/bmp.h) + `.cpp` | BMP decoder + encoder (encoder used by `screenshot`). |
| [`tga.h`](../../kernel/util/tga.h) + `.cpp` | TGA decoder + 32-bit encoder (`TgaEncode32`). |

Each codec has its own signature and error type (see its header); there
is no shared image struct. Output goes into a caller-provided buffer, and
a too-small buffer gives `BufferTooSmall` (`GzipInflate` returns a `u32`
length and ZIP returns a `ZipStatus`). Selection guide:

| Want | Use |
|------|-----|
| Decode user images (PNG / JPEG) | `kernel/web/png` and `kernel/web/jpeg`; `imageview` does the format detection |
| Encode a framebuffer snapshot | `Bmp` or `Tga` (the formats with an encoder) |
| Decompress a gzip blob (e.g. fonts) | `Gzip` |
| Decompress an in-memory PNG | `kernel/web/png` |

### Hashes / Checksums

| File | Purpose |
|------|---------|
| [`crc32.h`](../../kernel/util/crc32.h) + `.cpp` | IEEE 802.3 CRC-32. Used by tripwire (region snapshot), PE checksums, the fix journal record hash. |
| [`adler32.h`](../../kernel/util/adler32.h) + `.cpp` | Adler-32 (RFC 1950). Used by zlib container verification. |
| [`base64.h`](../../kernel/util/base64.h) + `.cpp` | RFC 4648 base64 encode/decode. |

`util/crc32` is the only non-cryptographic checksum in the tree. For
cryptographic hashing, reach for [`kernel/crypto/`](Crypto.md) —
SHA-256, HMAC, BLAKE2b. The split is intentional: anyone reading the
import list of a crypto-sensitive call should not see `util/crc32`
unless the call is genuinely about integrity-without-authentication.

### Randomness

| File | Purpose |
|------|---------|
| [`random.h`](../../kernel/util/random.h) + `.cpp` | Kernel RNG: a forward-secure SHA-256 CTR-DRBG that hashes up to four RDSEED / RDRAND words into every request. A raw CPU word never reaches a caller. Spinlock-guarded; `RandomU64` / `RandomFillBytes`. `RandomMix` takes hardware-RNG bytes (TPM2 GetRandom, virtio-rng) and credits them; `RandomIsSeeded()` is the readiness gate for key and nonce consumers. |

**Bounded lock time.** One request takes the RNG spinlock (interrupts off)
for one DRBG block, whatever its length: at most four CPU words and two
hashes. Up to 32 bytes are copied from that block; longer requests use it as a
one-time ChaCha20 key after the lock is released. `bench rand` prints the cost
of a 4096-byte request and of a 32-byte one, which is about the longest hold.

**Requests of a program.** `RandomFillUser` (`kernel/syscall/random_user.cpp`)
is the body of `getrandom(2)` and `SYS_RANDOM_BYTES`. It makes each 256-byte
piece with interrupts on (`sched::TaskIrqWindow`), because both system
call gates arrive with them off and the program chooses the length.

**A CPU generator that sticks.** Two equal words in a row drop the CPU source
for good, with one WARN (`CPU RNG repeated a word`). The DRBG keeps its
credited state and goes on without it.

**Keys and nonces** come from `RandomFillKeyBytes`, which returns false and
writes nothing while the pool is unseeded. TLS (browser, DoH, `wget`), the
WPA3-SAE scalars, the WPA2 SNonce and WireGuard's ephemeral keys use it and
stop with an error; Bluetooth refuses to start pairing (a bonded peer still
reconnects). `RandomFillBytes` never fails and is for everything else.

**Seeding and readiness.** `RandomInit` runs before HPET and the timer
are up, so on a CPU without RDRAND/RDSEED its seed is effectively one
RDTSC reading (HPET and tick read 0 then; `_kernel_start_phys` is a
link-time constant because the kernel is linked at a fixed 1 MiB base).
Every DRBG block hashes a fresh RDTSC into both the output and the
key ratchet, so the state keeps absorbing draw-time jitter, but that
input is never credited. `RandomIsSeeded()` turns true once
`kRandomSeedCreditBytes` (32 bytes = 256 bits) of hardware-RNG output
have been hashed into the DRBG itself: `RandomInit` draws 32 bytes from RDSEED/RDRAND when the CPU has them,
hashes them into the DRBG, and applies the same `CreditHealthCheck` used
by `RandomMix`: a stuck-at CPU RNG (e.g. constant `0xFF` with `CF=1`)
earns zero credit, logs `CPU RNG seed failed the credit health check;
demoted to unseeded DRBG`, and demotes the tier to the unseeded DRBG
until TPM2 / virtio-rng bytes are credited through `RandomMix`. The flag
is keyed on the DRBG, not on the CPU tier, so the DRBG fallback taken
when RDSEED/RDRAND exhaust their retries later still runs on a
hardware-seeded state (a CPU RNG that fails while seeding logs
`CPU RNG failed while seeding the DRBG` and leaves the pool unseeded). `RandomMix` applies a minimal health check, not an SP 800-90B
estimator: a single byte, or a buffer whose most common byte value
covers more than a quarter of it (a stuck-at source, or a virtio-rng
that writes a few bytes but reports the full length), is mixed but earns
no credit, with one WARN per boot. The boot log shows the transition as
`core/random : pool seeded from hardware RNG` (TPM / virtio-rng path).
TPM init pulls 64 bytes with up to three attempts; neither driver logs
the credited bytes. `RandomCurrentTier()` is
diagnostic only. On a CPU without RDRAND/RDSEED, TPM or virtio-rng,
`RandomCollectJitter()` (`kernel/util/random_jitter.cpp`) runs a
data-dependent 256-access walk over a 64 KiB buffer (larger than typical
L1D), applies SP 800-90B RCT + APT (`H = 1/3`, `alpha = 2^-30`, `W = 512`,
`RCT = 91`, `APT = 458`, >= 1024 start-up samples, stuck filter on 1st/2nd/3rd
derivatives), SHA-256-conditions 960+ non-stuck deltas, and credits 32 bytes
through `RandomMix`. Residual limit (`// GAP:` in `random.h`): a coarse or
virtualized TSC that fails the health test stays unseeded until an
`EFI_RNG_PROTOCOL` handoff lands (see [Persistence](../security/Persistence.md)).
The early stack canary (`security/stack_canary.cpp`) has the same
limit: on such a CPU it carries only RDTSC entropy and cannot be
re-rotated once live frames hold it.

`util/random` is the **only** PRNG in the tree. Subsystems that want
randomness pull from it; the security tree's nonce + salt generators
do as well. Replacing it requires a Roadmap entry — see
[Roadmap](../reference/Roadmap.md).

## What Doesn't Belong Here

If the helper:

- Allocates from the kernel heap → it goes in the subsystem that owns the
  allocation (e.g. handle tables go in `kernel/ipc/`).
- Touches a device → it goes in `kernel/drivers/`.
- Calls `KLOG` from its hot path → rewrite to return an error first, log
  at the call site that has context.
- Holds global state across boots → it goes in a subsystem with a
  persistence story, not in `util/`.

## Capability Gates

None. Every helper here is pure arithmetic / parsing / formatting. The
capability gates live at the subsystems that *use* the helpers (e.g.
`SYS_FILE_CREATE` is gated on `kCapFsWrite`, not the `Bmp` encoder that
produces the bytes).

## Threading and Locking

| Helper | Thread-safety |
|--------|---------------|
| Numerics, asserts | Inline; thread-safe. |
| `Result<T, E>` | Value-type; thread-safety follows the contained types. |
| String, Unicode, format | Stateless; thread-safe. |
| Codecs (PNG / JPEG / BMP / TGA) | Stateless; reentrant. |
| `Crc32`, `Adler32`, `Base64` | Stateless. |
| `Datetime` | Stateless. |
| `Symbols` | Read-only generated table; no lock is needed. |
| `Random` | Spinlock-guarded pool. |

## Known Limits / GAPs

- **No PNG encoder.** Decoder only; the `screenshot` app uses BMP for
  this reason.
- **No JPEG encoder.** Decoder only.
- **Datetime is integer-second only.** Sub-second precision lives in
  [`timekeeper`](Time.md), not here.
- **No format-string helper.** `string.h` has no `printf`-style
  formatting; it is intentionally absent to keep the binary small.

## Related Pages

- [Coding Standards](../tooling/Coding-Standards.md) — `Result<T, E>`
  usage, naming
- [Crypto Primitives](Crypto.md) — when to pick crypto over `util` hashes
- [Diagnostics](Diagnostics.md) — every diagnostic surface consumes
  `Symbols`, `Datetime`, `Random`
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — `img_meta_rust`
  crate (image metadata extraction)
