#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — ACPI AML namespace walker, v0.
 *
 * Walks the AML byte stream of every cached DSDT + SSDT and builds
 * a flat table of named ACPI objects: `\_SB`, `\_SB.PCI0`,
 * `\_SB.PCI0.LPCB`, `\_PR.CPU0._STA`, etc. NOT a full AML
 * interpreter — we don't evaluate methods or follow forward
 * references. Just enough scaffolding that a future slice can
 * find `_PRT` (PCI interrupt routing), `_STA` (device status),
 * `_CRS` (current resources) by name and locate their byte
 * offsets without re-walking the stream.
 *
 * Coverage in v0:
 *   - DefScope        (0x10)        — recurse into its TermList.
 *   - DefName         (0x08)        — record + skip the value blob.
 *   - DefMethod       (0x14)        — record + DON'T recurse.
 *   - DefDevice       (0x5B 0x82)   — recurse.
 *   - DefOpRegion     (0x5B 0x80)   — record + skip operands.
 *   - DefMutex        (0x5B 0x01)   — record + skip flags.
 *   - DefEvent        (0x5B 0x02)   — record.
 *   - DefAlias        (0x06)        — record + skip target NameString.
 *   - DefExternal     (0x15)        — record + skip object-type/argc.
 *   - DefProcessor    (0x5B 0x83)   — recurse (deprecated but common).
 *   - DefThermalZone  (0x5B 0x85)   — recurse.
 *   - DefPowerRes     (0x5B 0x84)   — recurse.
 *
 * On any opcode we don't recognise, the walker stops the current
 * TermList. Because every recursable container is wrapped in
 * PkgLength (we know its end byte exactly), an unknown body opcode
 * does NOT corrupt the parent walk — the parent simply continues
 * past the package end.
 *
 * Path encoding: canonical "\_SB.PCI0.LPCB.SIO_" form. Root prefix
 * is always present. Path cap is 64 chars (15 segments) — long
 * enough for every shipping firmware.
 *
 * Context: kernel. AmlNamespaceBuild runs ONCE after AcpiInit.
 */

namespace duetos::acpi
{

// Laptop firmware declares several thousand objects, and its touchpad sits far
// into the table. A full table drops the rest, which reads as "not present".
inline constexpr u32 kMaxAmlNsEntries = 8192;

enum class AmlObjectKind : u8
{
    Scope,
    Device,
    Method,
    Name,
    OpRegion,
    Mutex,
    Event,
    Alias,
    External,
    Processor,
    ThermalZone,
    PowerResource,
    Field,
    Unknown,
};

// ACPI region-space identifiers (ACPI 6.x §5.5.2.2 / Table 19-187).
enum class AmlRegionSpace : u8
{
    SystemMemory = 0x00,
    SystemIO = 0x01,
    PciConfig = 0x02,
    EmbeddedControl = 0x03,
    SmBus = 0x04,
    Cmos = 0x05,
    Other = 0xFF,
};

// One OperationRegion. Constant offset/length regions carry `computed == 0`
// with `base`/`length` populated at walk time; computed (non-constant)
// regions carry `computed == 1` with `[expr_offset, expr_limit)` bracketing
// the RegionOffset + RegionLen TermArgs inside the source table's AML body
// for lazy evaluation in `aml_eval.cpp`.
struct AmlRegionInfo
{
    char path[64];
    AmlRegionSpace space;
    u8 source_table_idx;
    u8 computed;
    u8 _pad;
    u32 expr_offset;
    u32 expr_limit;
    u32 _pad2;
    u64 base;   // RegionOffset (constant, or 0 when computed != 0)
    u64 length; // RegionLen (constant, or 0 when computed != 0)
};

// One named FieldUnit inside a region: bit offset + bit width + the
// access width declared by the enclosing Field's FieldFlags. The
// interpreter resolves a NameString to this and reads/writes the
// backing region through a registered region handler.
struct AmlFieldInfo
{
    char path[64];   // canonical "\_SB.PCI0.EC0.BAT0..." of the unit
    char region[64]; // canonical path of the parent OperationRegion
    u32 bit_offset;
    u32 bit_width;
    u8 access_bytes; // 1/2/4/8 — AccessType from FieldFlags
    u8 source_table_idx;
    u8 _pad[2];
};

const char* AmlObjectKindName(AmlObjectKind k);

struct AmlNamespaceEntry
{
    char path[64]; // canonical "\_SB.PCI0..."  NUL-terminated
    AmlObjectKind kind;
    u8 method_args;      // 0 unless kind == Method
    u8 source_table_idx; // 0 = DSDT, 1+ = SSDT (source_table_idx-1)
    u8 _pad;
    u32 aml_offset; // byte offset into the source table's AML body
};

/// Walk every cached DSDT + SSDT, populate the namespace table,
/// log a one-line summary. Idempotent — second call returns early
/// until `AmlNamespaceShutdown` has cleared the live flag.
void AmlNamespaceBuild();

/// Drop every entry, clear the "built" flag so the next
/// `AmlNamespaceBuild` re-walks DSDT/SSDT. Always succeeds — this
/// subsystem has no external resources to surrender.
::duetos::core::Result<void> AmlNamespaceShutdown();

/// True from the end of `AmlNamespaceBuild` to `AmlNamespaceShutdown`, also
/// when the firmware has no DSDT and the table is empty. False while a build is
/// still walking the tables. Lock-free, any context.
bool AmlNamespaceReady();

/// Number of named objects discovered. 0 until AmlNamespaceBuild()
/// has run.
u32 AmlNamespaceCount();

/// Random access; nullptr for out-of-range.
const AmlNamespaceEntry* AmlNamespaceEntryAt(u32 i);

/// Lookup by canonical path. Linear scan; returns nullptr if not
/// found. Path matching is exact, including the leading "\".
const AmlNamespaceEntry* AmlNamespaceFind(const char* path);

/// How many entries match a kind. Useful for boot-log scoreboard
/// and quick "do I have any thermal zones declared?" predicates.
u32 AmlNamespaceCountByKind(AmlObjectKind k);

/// Decode a sleep-state package's SLP_TYP values from AML.
/// `name3` is the 3-char state name ("_S0".."_S5"); both the
/// padded ("\_S3_") and plain ("\_S3") namespace spellings are
/// tried. Populates `*slp_typa` / `*slp_typb` with the first two
/// elements of the `Package { SLP_TYPa, SLP_TYPb, ... }`
/// declaration. Returns false on missing name, unexpected
/// opcode, or element encodings outside v0's supported subset
/// (ZeroOp / OneOp / BytePrefix).
///
/// A false return is the ONLY signal that the firmware does not
/// support that sleep state, and it is deliberately not folded
/// into the value: SLP_TYP 0 is a legal encoding, so "absent"
/// and "zero" must never share a representation. Callers on
/// false stay in "that sleep state is unsupported" — we don't
/// guess bits.
bool AmlReadSleepPackage(const char* name3, u8* slp_typa, u8* slp_typb);

/// `AmlReadSleepPackage("_S5", ...)` — the soft-off shorthand the
/// shutdown path uses.
bool AmlReadS5(u8* slp_typa, u8* slp_typb);

// --- Region / Field index (populated by AmlNamespaceBuild) ----------

u32 AmlRegionCount();
const AmlRegionInfo* AmlRegionAt(u32 i);
const AmlRegionInfo* AmlRegionFind(const char* path);

u32 AmlFieldCount();
const AmlFieldInfo* AmlFieldAt(u32 i);
const AmlFieldInfo* AmlFieldFind(const char* path);

// Locate a Method's body TermList inside its source table. `entry`
// must be `kind == Method`. On success `*body`/`*body_len` bracket
// the method's TermList (after PkgLength + NameString + MethodFlags)
// and `*argc` is the declared argument count. Returns false on a
// malformed / unmappable table.
bool AmlMethodBody(const AmlNamespaceEntry* entry, const u8** body, u32* body_len, u8* argc);

// For a `kind == Name` entry, point `*data`/`*data_len` at the
// DataRefObject bytes following the recorded NameString. Returns
// false on a malformed / unmappable table.
bool AmlNameValue(const AmlNamespaceEntry* entry, const u8** data, u32* data_len);

// For a computed OperationRegion (`ri->computed != 0`), point
// `*expr_bytes`/`*expr_len` at the recorded `[expr_offset, expr_limit)`
// TermArg bytes inside its source table's AML body. Returns false if
// `ri` is null, not computed, out of range, or the source table cannot
// be mapped.
bool AmlRegionExprBytes(const AmlRegionInfo* ri, const u8** expr_bytes, u32* expr_len);

// Pure ACPI 6.5 §6.4.2 resource template parser for `_CRS` buffers
// (notably PNP0C09 Embedded Controller IO-port discovery). Extracts
// Small I/O Port (0x47, item 0x08 len 7) and Fixed Location I/O Port
// (0x4B, item 0x09 len 3) base addresses in declaration order until
// the End Tag (small item 0x0F). Rejects truncated or unterminated
// buffers fail-closed.
constexpr bool AmlParseCrsIoPorts(const u8* buf, u32 len, u16* out_ports, u32 cap, u32* out_count)
{
    if (buf == nullptr || out_ports == nullptr || out_count == nullptr)
        return false;
    *out_count = 0;
    u32 pos = 0;
    while (pos < len)
    {
        const u8 tag = buf[pos];
        if ((tag & 0x80u) == 0u)
        {
            const u8 item_name = static_cast<u8>((tag >> 3) & 0x0Fu);
            const u32 item_len = static_cast<u32>(tag & 0x07u);
            if (item_len > (len - pos - 1u))
                return false;
            if (item_name == 0x0Fu)
                return true; // End Tag
            if (item_name == 0x08u && item_len == 7u)
            {
                // I/O Port Descriptor: [1]=flags, [2..3]=min_base, [4..5]=max_base, [6]=align, [7]=length
                const u16 min_base =
                    static_cast<u16>(static_cast<u32>(buf[pos + 2u]) | (static_cast<u32>(buf[pos + 3u]) << 8u));
                const u8 range_len = buf[pos + 7u];
                if (min_base != 0u && range_len > 0u && *out_count < cap)
                    out_ports[(*out_count)++] = min_base;
            }
            else if (item_name == 0x09u && item_len == 3u)
            {
                // Fixed Location I/O Port Descriptor: [1..2]=10-bit base, [3]=length
                const u16 base = static_cast<u16>(
                    (static_cast<u32>(buf[pos + 1u]) | (static_cast<u32>(buf[pos + 2u]) << 8u)) & 0x03FFu);
                const u8 range_len = buf[pos + 3u];
                if (base != 0u && range_len > 0u && *out_count < cap)
                    out_ports[(*out_count)++] = base;
            }
            pos += 1u + item_len;
        }
        else
        {
            if (len - pos < 3u)
                return false;
            const u32 item_len = static_cast<u32>(buf[pos + 1u]) | (static_cast<u32>(buf[pos + 2u]) << 8u);
            if (item_len > (len - pos - 3u))
                return false;
            pos += 3u + item_len;
        }
    }
    return false; // missing End Tag
}

} // namespace duetos::acpi
