#pragma once

// Freestanding x87 (#MF, vector 16) and SSE (#XM, vector 19) exception status
// decoders mapping hardware FSW/FCW and MXCSR registers to Windows NTSTATUS
// codes. Shared between the bare-metal x86_64 trap dispatcher and hosted tests.

#include "util/types.h"

namespace duetos::arch
{

inline constexpr u32 kNtStatusFloatDenormalOperand = 0xC000008Du;
inline constexpr u32 kNtStatusFloatDivideByZero = 0xC000008Eu;
inline constexpr u32 kNtStatusFloatInexactResult = 0xC000008Fu;
inline constexpr u32 kNtStatusFloatInvalidOperation = 0xC0000090u;
inline constexpr u32 kNtStatusFloatOverflow = 0xC0000091u;
inline constexpr u32 kNtStatusFloatStackCheck = 0xC0000092u;
inline constexpr u32 kNtStatusFloatUnderflow = 0xC0000093u;
inline constexpr u32 kNtStatusFloatMultipleTraps = 0xC00002B4u;

// x87 FPU Status Word (FSW) and Control Word (FCW) exception flag/mask bits.
inline constexpr u16 kX87ExceptionInvalid = 0x0001u;    // IE / IM (bit 0)
inline constexpr u16 kX87ExceptionDenormal = 0x0002u;   // DE / DM (bit 1)
inline constexpr u16 kX87ExceptionZeroDivide = 0x0004u; // ZE / ZM (bit 2)
inline constexpr u16 kX87ExceptionOverflow = 0x0008u;   // OE / OM (bit 3)
inline constexpr u16 kX87ExceptionUnderflow = 0x0010u;  // UE / UM (bit 4)
inline constexpr u16 kX87ExceptionPrecision = 0x0020u;  // PE / PM (bit 5)
inline constexpr u16 kX87ExceptionMask = 0x003Fu;       // bits 0..5
inline constexpr u16 kX87StatusStackFault = 0x0040u;    // SF (bit 6, qualifies IE)

// SSE MXCSR exception flags (bits 0..5) and exception masks (bits 7..12).
inline constexpr u32 kMxcsrExceptionInvalid = 0x0001u;    // IE (bit 0)
inline constexpr u32 kMxcsrExceptionDenormal = 0x0002u;   // DE (bit 1)
inline constexpr u32 kMxcsrExceptionZeroDivide = 0x0004u; // ZE (bit 2)
inline constexpr u32 kMxcsrExceptionOverflow = 0x0008u;   // OE (bit 3)
inline constexpr u32 kMxcsrExceptionUnderflow = 0x0010u;  // UE (bit 4)
inline constexpr u32 kMxcsrExceptionPrecision = 0x0020u;  // PE (bit 5)
inline constexpr u32 kMxcsrExceptionMask = 0x003Fu;       // bits 0..5
inline constexpr u32 kMxcsrMaskShift = 7u;                // IM..PM at bits 7..12

/// Decode x87 FPU Status Word (`fsw`) and Control Word (`fcw`) into the exact
/// Windows NTSTATUS code for a `#MF` (vector 16) exception.
///
/// Unmasked pending exceptions are `(fsw & 0x3F) & (~fcw & 0x3F)` and follow
/// Windows priority order:
///   1. IE + SF -> STATUS_FLOAT_STACK_CHECK       (0xC0000092)
///   2. IE      -> STATUS_FLOAT_INVALID_OPERATION (0xC0000090)
///   3. DE      -> STATUS_FLOAT_DENORMAL_OPERAND  (0xC000008D)
///   4. ZE      -> STATUS_FLOAT_DIVIDE_BY_ZERO    (0xC000008E)
///   5. OE      -> STATUS_FLOAT_OVERFLOW          (0xC0000091)
///   6. UE      -> STATUS_FLOAT_UNDERFLOW         (0xC0000093)
///   7. PE      -> STATUS_FLOAT_INEXACT_RESULT    (0xC000008F)
///   Fallback (no unmasked pending bit) -> STATUS_FLOAT_INVALID_OPERATION.
constexpr u32 DecodeX87FswToNtStatus(u16 fsw, u16 fcw)
{
    const u16 unmasked = static_cast<u16>((~fcw) & kX87ExceptionMask);
    const u16 pending = static_cast<u16>((fsw & kX87ExceptionMask) & unmasked);

    if ((pending & kX87ExceptionInvalid) != 0u)
    {
        if ((fsw & kX87StatusStackFault) != 0u)
            return kNtStatusFloatStackCheck;
        return kNtStatusFloatInvalidOperation;
    }
    if ((pending & kX87ExceptionDenormal) != 0u)
        return kNtStatusFloatDenormalOperand;
    if ((pending & kX87ExceptionZeroDivide) != 0u)
        return kNtStatusFloatDivideByZero;
    if ((pending & kX87ExceptionOverflow) != 0u)
        return kNtStatusFloatOverflow;
    if ((pending & kX87ExceptionUnderflow) != 0u)
        return kNtStatusFloatUnderflow;
    if ((pending & kX87ExceptionPrecision) != 0u)
        return kNtStatusFloatInexactResult;
    return kNtStatusFloatInvalidOperation;
}

/// Decode SSE MXCSR into the Windows x64 NTSTATUS code for a `#XM` (vector 19)
/// exception.
///
/// Unmasked pending flags are `(mxcsr & 0x3F) & (~((mxcsr >> 7) & 0x3F) & 0x3F)`.
/// A single unmasked flag maps to its exact `STATUS_FLOAT_*` code; multiple
/// simultaneous unmasked flags (or zero pending unmasked flags) map to
/// `STATUS_FLOAT_MULTIPLE_TRAPS` (0xC00002B4).
constexpr u32 DecodeMxcsrToNtStatus(u32 mxcsr)
{
    const u32 masks = (mxcsr >> kMxcsrMaskShift) & kMxcsrExceptionMask;
    const u32 pending = (mxcsr & kMxcsrExceptionMask) & ((~masks) & kMxcsrExceptionMask);

    if (pending == 0u || (pending & (pending - 1u)) != 0u)
        return kNtStatusFloatMultipleTraps;

    switch (pending)
    {
    case kMxcsrExceptionInvalid:
        return kNtStatusFloatInvalidOperation;
    case kMxcsrExceptionDenormal:
        return kNtStatusFloatDenormalOperand;
    case kMxcsrExceptionZeroDivide:
        return kNtStatusFloatDivideByZero;
    case kMxcsrExceptionOverflow:
        return kNtStatusFloatOverflow;
    case kMxcsrExceptionUnderflow:
        return kNtStatusFloatUnderflow;
    case kMxcsrExceptionPrecision:
        return kNtStatusFloatInexactResult;
    default:
        return kNtStatusFloatMultipleTraps;
    }
}

} // namespace duetos::arch
