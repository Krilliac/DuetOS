#pragma once

#include "util/types.h"

/*
 * DuetOS — kernel-side hex / memory / instruction dump helpers.
 *
 * A small, self-contained toolkit for getting bytes out on the serial
 * line. Three use cases:
 *
 *   1. Trap dispatcher (crash time). Dump instruction bytes at the
 *      faulting RIP so the operator sees the literal opcode that
 *      #UD'd / #PF'd / #GP'd without asking objdump. Dump memory
 *      around CR2 on #PF to show the context the fault was reading
 *      / writing. Dump the TOS quads to show the live call frame.
 *
 *   2. Runtime invariant checker. Byte-level diff dumps on IDT / GDT
 *      / MSR drift already exist in runtime_checker.cpp; these
 *      helpers generalise the pattern so any subsystem can emit a
 *      labelled region dump on a found corruption.
 *
 *   3. Ad-hoc shell inspection during normal running. The `memdump`
 *      command hands (addr, len) to DumpHexRegionSafe so a
 *      developer at the shell can inspect arbitrary bytes without
 *      risking a #PF on an unmapped address.
 *
 * All output goes to COM1 via arch::SerialWrite. No allocation, no
 * lock. Safe from IRQ / trap / panic context.
 */

namespace duetos::core
{

/// Upper bound for a single-line instruction dump. x86_64 instructions
/// are at most 15 bytes; 32 covers two worst-case instructions on a
/// single line, which is what you want when a #UD lands between two
/// malformed opcodes. Requests for more are silently clamped.
inline constexpr u32 kMaxInstructionDumpBytes = 32;

/// Upper bound for a multi-line region dump. Protects the serial line
/// from a stuck / wild `len` (operator typo, corrupted argument). 4 KiB
/// = 256 lines; scrolling past that in a crash dump is useless. Larger
/// requests are clamped.
inline constexpr u32 kMaxRegionDumpBytes = 4096;

/// Clamped start/length pair for dumping a flanking window around an arbitrary
/// virtual address (e.g. #PF CR2) without unsigned underflow below 0 or
/// wraparound past UINT64_MAX.
struct HexDumpWindow
{
    u64 start;
    u32 len;
};

/// Compute a 16-byte-aligned dump window starting up to `before_bytes` before
/// `center_va`. Saturates at 0 when `center_va < before_bytes` (so `cr2 == 0`
/// never wraps into `0xFFFFFFFFFFFFFFE0`) and clamps `len` to both
/// `kMaxRegionDumpBytes` and the remaining bytes up to `UINT64_MAX`.
constexpr HexDumpWindow ComputeFlankingDumpWindow(u64 center_va, u64 before_bytes, u32 requested_len)
{
    const u64 raw_start = (center_va >= before_bytes) ? (center_va - before_bytes) : 0ULL;
    const u64 start = raw_start & ~static_cast<u64>(0xF);
    u32 len = (requested_len > kMaxRegionDumpBytes) ? kMaxRegionDumpBytes : requested_len;
    if (len == 0)
    {
        return HexDumpWindow{start, 0};
    }
    const u64 max_span_minus_1 = ~u64{0} - start;
    if (static_cast<u64>(len - 1u) > max_span_minus_1)
    {
        len = static_cast<u32>(max_span_minus_1) + 1u;
    }
    return HexDumpWindow{start, len};
}

/// Clamp one line of `DumpHexRegionSafe` so it never exceeds `bytes_per_line`,
/// never crosses a 4 KiB page boundary (keeping skip-page and page-present
/// checks exact for every byte in the line), and never wraps past `UINT64_MAX`.
constexpr u32 ClampHexDumpLineLength(u64 line_va, u32 remaining, u32 bytes_per_line = 16)
{
    if (remaining == 0 || bytes_per_line == 0)
    {
        return 0;
    }
    u32 n = (remaining < bytes_per_line) ? remaining : bytes_per_line;
    const u64 page_rem = 4096ULL - (line_va & 4095ULL);
    if (static_cast<u64>(n) > page_rem)
    {
        n = static_cast<u32>(page_rem);
    }
    const u64 max_rem_minus_1 = ~u64{0} - line_va;
    if (static_cast<u64>(n - 1u) > max_rem_minus_1)
    {
        n = static_cast<u32>(max_rem_minus_1) + 1u;
    }
    return n;
}

/// True iff advancing `line_va` by `step` bytes would wrap around `UINT64_MAX`.
constexpr bool HexDumpStepWraps(u64 line_va, u32 step)
{
    return step > 0 && static_cast<u64>(step) > (~u64{0} - line_va);
}

/// Cheap range check: is `va` in a region the kernel can safely read
/// right now? Returns true ONLY for the higher-half direct map + MMIO
/// arena. The low 1 GiB identity map is excluded — under SMAP, kernel
/// reads of pages mapped into the current ring-3 process trip a #PF,
/// so a user-mode RIP in the low half is NOT a safe address to deref
/// from the trap dispatcher. Used by the safe-dump variants to skip
/// known-bad addresses instead of risking a nested fault.
///
/// NOT a full page-walk — a VA that passes this check can still be
/// unmapped (the direct map covers only the first 1 GiB of RAM; a
/// plausible-looking VA past that is unmapped). The safe-dump variants
/// additionally skip any requested page when it equals `skip_page_va`
/// at the call site, so #PF consumers can dump around CR2 without
/// touching the page CR2 itself named.
bool PlausibleKernelAddress(u64 va);

/// Single-line instruction-byte dump. Emits:
///
///     [tag] instr@<addr> : XX XX XX XX XX XX XX XX XX XX XX XX XX XX XX XX
///
/// Up to `kMaxInstructionDumpBytes`. If `addr` is not a plausible
/// kernel address, emits a "<skipped>" line and returns. Use at crash
/// time with `frame->rip` to see the literal opcode.
///
/// Only for an address the KERNEL chose or executed. A ring-3 frame's RIP
/// is user-chosen (a jump to a kernel address faults with RIP = that
/// address): use DumpUserInstructionBytes for it.
void DumpInstructionBytes(const char* tag, u64 addr, u32 len);

/// Same line for the RIP of a ring-3 frame. Reads through CopyFromUser, so
/// only pages ring 3 itself may read are printed; a kernel address, a
/// supervisor page or an unmapped one emits "<unreadable: not user memory>".
void DumpUserInstructionBytes(const char* tag, u64 addr, u32 len);

/// Multi-line hex + ASCII dump, 16 bytes per line:
///
///     [tag] 0xFFFFFFFF80010000  8B 05 00 00 00 00 ...  |................|
///
/// `len` is clamped to `kMaxRegionDumpBytes`. Does NOT perform a page
/// walk — caller is responsible for confirming the range is mapped.
/// Use in code that already knows the VA is live (e.g. a struct
/// pointer it just dereferenced successfully).
void DumpHexRegion(const char* tag, u64 addr, u32 len);

/// Safe variant of DumpHexRegion. For each 16-byte line:
///   - If the line's address isn't plausible, emits "<unreadable>".
///   - If the line falls inside the 4 KiB page starting at
///     `skip_page_va` (pass 0 to disable), emits "<skipped: faulting page>".
///   - Otherwise dereferences and emits the line.
///
/// Intended for the trap dispatcher's CR2-window dump: the faulting
/// page is unmapped BY DEFINITION on #PF, so we want to show the
/// flanking pages without touching the one that would re-#PF.
void DumpHexRegionSafe(const char* tag, u64 addr, u32 len, u64 skip_page_va);

/// One-shot "stack window" dump. Emits up to `quad_count` 8-byte quads
/// starting at `rsp`, with a symbol-annotated value on each line so
/// saved return addresses auto-label. Guards each read against the
/// plausibility check so a crashed task with a wild RSP doesn't take
/// the kernel down while we're trying to diagnose it.
///
/// Complements `panic.cpp::DumpStack`, which uses the same
/// PlausibleStackPointer + symbol lookup. This variant is exposed for
/// trap / shell callers that don't want to drag the whole panic
/// diagnostics block.
void DumpStackWindow(const char* tag, u64 rsp, u32 quad_count);

/// Self-test for `PlausibleKernelAddress`. Pins the higher-half
/// boundary, the MMIO arena cap, the sentinel NULL rejection, and a
/// sweep of low-half addresses (which must always reject regardless
/// of how the userland map ends up wired). Plus a short call into
/// `DumpInstructionBytes` / `DumpHexRegion` against a known-mapped
/// region (a kernel symbol) so the formatter path runs.
///
/// Panics on any failure. Boot-time only.
void HexdumpSelfTest();

} // namespace duetos::core
