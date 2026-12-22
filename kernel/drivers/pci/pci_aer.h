#pragma once

#include "drivers/pci/pci.h"
#include "util/types.h"

/*
 * DuetOS — PCIe Advanced Error Reporting (AER), reporting only.
 *
 * `PciAerPoll` reads every function's AER status registers once per
 * heartbeat, clears what it saw, counts it per function and class, and
 * announces each burst with a log line naming the function and one FMA
 * ereport. An uncorrectable type not yet seen in a burst is announced too.
 * No link reset, no recovery, no interrupts: the Root Error Command, the
 * mask and the severity registers are never written.
 *
 * Ownership: firmware that handles AER itself says so with FIRMWARE_FIRST
 * in an HEST AER entry; then nothing here is read or written. A HEST that
 * cannot be walked counts the same way, and so does one that is listed but
 * unusable or may sit behind an unreadable ACPI root entry.
 * GAP: _OSC is never evaluated (the AML interpreter has no CreateDWordField),
 * so control of AER is not formally requested -- revisit with hot-plug or
 * AER interrupts.
 *
 * Context: `PciAerPoll` runs on the heartbeat thread only (the sole writer).
 * `PciAerCountsFor` is lock-free, any context. The `aer` helpers below are
 * pure and hold no state, so the host test drives them directly.
 */

namespace duetos::drivers::pci
{

/// Errors seen on one function since boot, by class.
struct AerCounts
{
    u32 corrected;
    u32 nonfatal;
    u32 fatal;
};

/// Sample every AER-capable function, clear what was set, count and report.
/// The first call, and the first after any PCI cycle (see
/// PciTableGeneration), only discards the status it finds.
void PciAerPoll();

/// Counts for `addr`. False if the poller has never seen it; `*out` is then
/// untouched.
bool PciAerCountsFor(DeviceAddress addr, AerCounts* out);

namespace aer
{

enum class Severity : u8
{
    Corrected = 0,
    NonFatal = 1,
    Fatal = 2,
};

inline constexpr u32 kSeverityCount = 3;

// Registers, relative to the AER extended capability header (PCIe §7.8.4).
inline constexpr u16 kRegUncorStatus = 0x04; // write 1 to clear
inline constexpr u16 kRegUncorMask = 0x08;
inline constexpr u16 kRegUncorSeverity = 0x0C;
inline constexpr u16 kRegCorStatus = 0x10; // write 1 to clear
inline constexpr u16 kRegCorMask = 0x14;

/// A burst of one class ends after this many polls without it (30 s at the
/// heartbeat's 5 s), so a board that floods correctable errors logs once.
inline constexpr u8 kQuietPolls = 6;

/// "bb:dd.f vvvv:dddd" plus NUL.
inline constexpr u32 kLabelBytes = 18;

/// "<class> error: <type> bb:dd.f vvvv:dddd" plus NUL; the longest type name
/// needs 64.
inline constexpr u32 kLineBytes = 80;

/// Device Manager's status cell, "N ERR" plus NUL.
inline constexpr u32 kStatusBytes = 9;

/// Write "<all classes> ERR" (capped at 9999). False, `out` untouched, when
/// the function has no errors.
constexpr bool FormatStatus(char (&out)[kStatusBytes], const AerCounts& counts)
{
    const u64 sum = static_cast<u64>(counts.corrected) + counts.nonfatal + counts.fatal;
    if (sum == 0)
    {
        return false;
    }
    u32 value = sum > 9999u ? 9999u : static_cast<u32>(sum);
    char digits[4] = {};
    u32 n = 0;
    for (; value != 0; value /= 10u)
    {
        digits[n++] = static_cast<char>('0' + value % 10u);
    }
    u32 o = 0;
    while (n != 0)
    {
        out[o++] = digits[--n];
    }
    constexpr char kSuffix[] = " ERR";
    for (const char c : kSuffix)
    {
        out[o++] = c;
    }
    return true;
}

/// What one poll of one function saw.
struct Sample
{
    u32 bits[kSeverityCount]; // unmasked status bits, indexed by Severity
    bool vanished;            // config space reads all-ones
};

/// Split raw status into the three classes. Masked bits are not reported.
constexpr Sample DecodeStatus(u32 uncor_status, u32 uncor_mask, u32 uncor_severity, u32 cor_status, u32 cor_mask)
{
    const u32 uncor = uncor_status & ~uncor_mask;
    Sample s{};
    s.bits[static_cast<u32>(Severity::Corrected)] = cor_status & ~cor_mask;
    s.bits[static_cast<u32>(Severity::NonFatal)] = uncor & ~uncor_severity;
    s.bits[static_cast<u32>(Severity::Fatal)] = uncor & uncor_severity;
    return s;
}

/// Read one function's status and write back exactly the bits reported.
/// `Io` provides `u32 Read32(u16 reg)` and `void Write32(u16 reg, u32 value)`
/// relative to the AER capability. A clean function costs two reads.
template <typename Io> Sample SampleAndClear(Io& io)
{
    const u32 uncor = io.Read32(kRegUncorStatus);
    const u32 cor = io.Read32(kRegCorStatus);
    if (uncor == 0xFFFFFFFFu || cor == 0xFFFFFFFFu)
    {
        Sample gone{};
        gone.vanished = true;
        return gone;
    }
    if (uncor == 0 && cor == 0)
    {
        return Sample{};
    }
    const Sample s =
        DecodeStatus(uncor, io.Read32(kRegUncorMask), io.Read32(kRegUncorSeverity), cor, io.Read32(kRegCorMask));
    const u32 seen_uncor = s.bits[static_cast<u32>(Severity::NonFatal)] | s.bits[static_cast<u32>(Severity::Fatal)];
    const u32 seen_cor = s.bits[static_cast<u32>(Severity::Corrected)];
    if (seen_uncor != 0)
    {
        io.Write32(kRegUncorStatus, seen_uncor);
    }
    if (seen_cor != 0)
    {
        io.Write32(kRegCorStatus, seen_cor);
    }
    return s;
}

/// Per-function running state. A count is one status bit seen set by one
/// poll, so repeats of one error type within a poll interval count once.
struct Tracker
{
    u32 totals[kSeverityCount];
    u32 burst_types[kSeverityCount];     // status bits seen in the current burst
    u8 burst_polls_left[kSeverityCount]; // 0 = no burst of this class
};

/// Bits of this sample to announce now, by class: all of them when a burst
/// starts, and later in an uncorrectable burst only types not seen in it.
struct Notice
{
    u32 announce[kSeverityCount];
};

constexpr Notice Note(Tracker& t, const Sample& s)
{
    Notice n{};
    for (u32 sev = 0; sev < kSeverityCount; ++sev)
    {
        u32 bits = s.bits[sev];
        if (bits == 0)
        {
            if (t.burst_polls_left[sev] != 0)
            {
                --t.burst_polls_left[sev];
            }
            continue;
        }
        if (t.burst_polls_left[sev] == 0)
        {
            t.burst_types[sev] = 0;
            n.announce[sev] = bits;
        }
        else if (sev != static_cast<u32>(Severity::Corrected))
        {
            n.announce[sev] = bits & ~t.burst_types[sev];
        }
        t.burst_types[sev] |= bits;
        t.burst_polls_left[sev] = kQuietPolls;
        for (; bits != 0; bits &= bits - 1)
        {
            ++t.totals[sev];
        }
    }
    return n;
}

/// Static-storage message ("<class> error: <type>") for the lowest set bit.
constexpr const char* ErrorMessage(Severity severity, u32 bits)
{
    u32 bit = 0;
    while (bit < 31 && (bits & (1u << bit)) == 0)
    {
        ++bit;
    }
    if (severity == Severity::Corrected)
    {
#define DUETOS_AER_COR(n, name)                                                                                        \
    case n:                                                                                                            \
        return "corrected error: " name;
        switch (bit)
        {
            DUETOS_AER_COR(0, "Receiver Error")
            DUETOS_AER_COR(6, "Bad TLP")
            DUETOS_AER_COR(7, "Bad DLLP")
            DUETOS_AER_COR(8, "Replay Number Rollover")
            DUETOS_AER_COR(12, "Replay Timer Timeout")
            DUETOS_AER_COR(13, "Advisory Non-Fatal")
            DUETOS_AER_COR(14, "Corrected Internal Error")
            DUETOS_AER_COR(15, "Header Log Overflow")
        default:
            return "corrected error: unknown type";
        }
#undef DUETOS_AER_COR
    }
    const bool fatal = severity == Severity::Fatal;
#define DUETOS_AER_UNC(n, name)                                                                                        \
    case n:                                                                                                            \
        return fatal ? "fatal error: " name : "non-fatal error: " name;
    switch (bit)
    {
        DUETOS_AER_UNC(4, "Data Link Protocol")
        DUETOS_AER_UNC(5, "Surprise Down")
        DUETOS_AER_UNC(12, "Poisoned TLP")
        DUETOS_AER_UNC(13, "Flow Control Protocol")
        DUETOS_AER_UNC(14, "Completion Timeout")
        DUETOS_AER_UNC(15, "Completer Abort")
        DUETOS_AER_UNC(16, "Unexpected Completion")
        DUETOS_AER_UNC(17, "Receiver Overflow")
        DUETOS_AER_UNC(18, "Malformed TLP")
        DUETOS_AER_UNC(19, "ECRC Error")
        DUETOS_AER_UNC(20, "Unsupported Request")
        DUETOS_AER_UNC(21, "ACS Violation")
        DUETOS_AER_UNC(22, "Uncorrectable Internal Error")
        DUETOS_AER_UNC(23, "MC Blocked TLP")
        DUETOS_AER_UNC(24, "AtomicOp Egress Blocked")
        DUETOS_AER_UNC(25, "TLP Prefix Blocked")
        DUETOS_AER_UNC(26, "Poisoned TLP Egress Blocked")
    default:
        return fatal ? "fatal error: unknown type" : "non-fatal error: unknown type";
    }
#undef DUETOS_AER_UNC
}

constexpr void FormatLabel(char (&out)[kLabelBytes], u8 bus, u8 device, u8 function, u16 vendor, u16 device_id)
{
    u32 o = 0;
    const auto hex = [&](u32 value, u32 nibbles)
    {
        for (u32 i = nibbles; i > 0; --i)
        {
            out[o++] = "0123456789abcdef"[(value >> ((i - 1) * 4)) & 0xFu];
        }
    };
    hex(bus, 2);
    out[o++] = ':';
    hex(device, 2);
    out[o++] = '.';
    hex(function, 1);
    out[o++] = ' ';
    hex(vendor, 4);
    out[o++] = ':';
    hex(device_id, 4);
    out[o] = '\0';
}

/// "<what> <label>", cut at the buffer's end.
constexpr void FormatLine(char (&out)[kLineBytes], const char* what, const char (&label)[kLabelBytes])
{
    u32 o = 0;
    for (const char* p = what; *p != '\0' && o + 1 < kLineBytes; ++p)
    {
        out[o++] = *p;
    }
    if (o + 1 < kLineBytes)
    {
        out[o++] = ' ';
    }
    for (u32 i = 0; i < kLabelBytes && label[i] != '\0' && o + 1 < kLineBytes; ++i)
    {
        out[o++] = label[i];
    }
    out[o] = '\0';
}

/// Who handles AER, as far as the HEST says.
enum class Owner : u8
{
    Os,
    Firmware,   // an AER entry asks for firmware-first handling
    Unreadable, // damaged or of an unknown layout: leave AER alone
};

/// Walk a whole HEST (ACPI §18.3.2) of `len` mapped bytes. Entry sizes depend
/// on the type, so an unknown type ends the walk as Unreadable.
constexpr Owner ParseHestOwner(const u8* table, u32 len)
{
    constexpr u32 kHeaderBytes = 40; // SDT header + error source count
    constexpr u32 kBankBytes = 28;
    if (table == nullptr || len < kHeaderBytes)
    {
        return Owner::Unreadable;
    }
    const auto le32 = [table](u32 at)
    {
        return static_cast<u32>(table[at]) | (static_cast<u32>(table[at + 1]) << 8) |
               (static_cast<u32>(table[at + 2]) << 16) | (static_cast<u32>(table[at + 3]) << 24);
    };
    const u32 table_len = le32(4);
    if (table[0] != 'H' || table[1] != 'E' || table[2] != 'S' || table[3] != 'T' || table_len < kHeaderBytes ||
        table_len > len)
    {
        return Owner::Unreadable;
    }
    u8 sum = 0;
    for (u32 i = 0; i < table_len; ++i)
    {
        sum = static_cast<u8>(sum + table[i]);
    }
    if (sum != 0)
    {
        return Owner::Unreadable;
    }

    const u32 count = le32(36);
    u32 at = kHeaderBytes;
    for (u32 i = 0; i < count; ++i)
    {
        if (table_len - at < 8)
        {
            return Owner::Unreadable;
        }
        const u32 type = static_cast<u32>(table[at]) | (static_cast<u32>(table[at + 1]) << 8);
        u32 size = 0;
        u32 bank_count_at = 0;
        switch (type)
        {
        case 0: // IA-32 machine check
            size = 40;
            bank_count_at = 32;
            break;
        case 1:  // IA-32 corrected machine check
        case 11: // IA-32 deferred machine check
            size = 48;
            bank_count_at = 44;
            break;
        case 2: // IA-32 NMI
            size = 20;
            break;
        case 6: // PCIe root port AER
            size = 48;
            break;
        case 7: // PCIe device AER
            size = 44;
            break;
        case 8: // PCIe bridge AER
            size = 56;
            break;
        case 9: // generic hardware error source
            size = 64;
            break;
        case 10: // generic hardware error source v2
            size = 92;
            break;
        default:
            return Owner::Unreadable;
        }
        if (table_len - at < size)
        {
            return Owner::Unreadable;
        }
        if (bank_count_at != 0)
        {
            size += kBankBytes * table[at + bank_count_at];
            if (table_len - at < size)
            {
                return Owner::Unreadable;
            }
        }
        constexpr u8 kFirmwareFirst = 1u << 0;
        if (type >= 6 && type <= 8 && (table[at + 6] & kFirmwareFirst) != 0)
        {
            return Owner::Firmware;
        }
        at += size;
    }
    return Owner::Os;
}

} // namespace aer

} // namespace duetos::drivers::pci
