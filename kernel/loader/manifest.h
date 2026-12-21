#pragma once

#include "util/types.h"

/*
 * DuetOS — Win32 SxS assembly-manifest parser.
 *
 * Win32 PE executables embed an XML "assembly manifest" as an
 * RT_MANIFEST resource (resource type 24, resource ID 1 for
 * executables, 2 for DLLs). The manifest declares:
 *
 *   - Requested execution level (asInvoker / highestAvailable /
 *     requireAdministrator) and uiAccess flag.
 *   - DPI awareness (unaware / system-aware / per-monitor /
 *     per-monitor-v2).
 *   - Long-path awareness.
 *   - Side-by-side (SxS) assembly dependencies — the DLLs and
 *     versions the application wants loaded from the WinSxS store.
 *   - Registration-free COM class declarations.
 *
 * This parser extracts the above from the XML blob. It is NOT a
 * general XML parser — it handles the well-defined assembly manifest
 * schema by scanning for known element/attribute patterns, which is
 * sufficient because manifests are machine-generated, tightly
 * schematised, and never carry CDATA / processing-instructions /
 * entity references that would trip a scan-based approach.
 *
 * On malformed input the parser returns a default ManifestInfo with
 * has_manifest = false, matching Windows behaviour (a PE with a
 * garbled manifest still loads).
 *
 * Context: kernel (freestanding — no libc, no heap). Called from the
 * PE spawn path after PeLoad, using the raw PE file bytes that are
 * still in kernel memory. The result is copied onto Process.
 * dpi_awareness seeds Process::win32_dpi_state, which user32 and shcore
 * read through SYS_WIN32_DPI_AWARENESS (subsystems/win32/dpi_syscall.cpp).
 *
 * Thread safety: stateless pure function — safe from any context.
 */

namespace duetos::core
{

struct ManifestInfo
{
    enum class ExecutionLevel : u8
    {
        AsInvoker,
        HighestAvailable,
        RequireAdministrator
    };

    enum class DpiAwareness : u8
    {
        Unaware,
        SystemAware,
        PerMonitorAware,
        PerMonitorV2
    };

    ExecutionLevel execution_level = ExecutionLevel::AsInvoker;
    DpiAwareness dpi_awareness = DpiAwareness::Unaware;
    bool ui_access = false;
    bool has_manifest = false;
    bool long_path_aware = false;
    u8 _pad[3] = {};

    // SxS dependency version quadruple (major.minor.build.revision).
    struct SxsVersion
    {
        u16 major = 0;
        u16 minor = 0;
        u16 build = 0;
        u16 revision = 0;
        bool valid = false;
    };

    // Parsed SxS assembly identity metadata paired 1:1 with `sxs_deps[i]`.
    struct SxsDepMeta
    {
        SxsVersion version = {};
        char public_key_token[20] = {}; // 16 hex chars + NUL
        char processor_arch[16] = {};   // "amd64", "x86", "wow64", "msil", "*", etc.
    };

    // SxS dependency identities — fixed-size name strings plus paired
    // version quadruple, publicKeyToken, and processorArchitecture fields.
    static constexpr u32 kMaxSxsDeps = 8;
    static constexpr u32 kSxsNameMax = 64;
    u32 sxs_dep_count = 0;
    char sxs_deps[kMaxSxsDeps][kSxsNameMax] = {};
    SxsDepMeta sxs_dep_meta[kMaxSxsDeps] = {};
};

/// Parse a dotted SxS version quadruple `"A.B.C.D"` (each component in
/// `[0, 65535]`). Returns true and populates `*out` (with `valid = true`)
/// on a valid 4-part version; returns false and zeroes `*out` otherwise.
bool ParseSxsVersion(const u8* buf, u64 len, ManifestInfo::SxsVersion* out);

/// Compare two valid SxS versions: returns -1 if `a < b`, 0 if equal, +1 if `a > b`.
int CompareSxsVersion(const ManifestInfo::SxsVersion& a, const ManifestInfo::SxsVersion& b);

/// True iff `dep_arch` (case-insensitive) is compatible with the target PE
/// bitness (`target_is_pe32 == true` for x86/PE32, `false` for amd64/PE32+).
/// Wildcard `"*"`, empty `""`, and `"msil"` match both.
bool SxsArchMatches(const char* dep_arch, bool target_is_pe32);

/// True iff dependency slot `dep_idx` in `info` matches `name` (case-insensitive),
/// optional `min_version` (when non-null and valid), optional `public_key_token`
/// (case-insensitive hex when non-null and non-empty), and `target_is_pe32`.
bool SxsDepMatches(const ManifestInfo& info, u32 dep_idx, const char* name, const ManifestInfo::SxsVersion* min_version,
                   const char* public_key_token, bool target_is_pe32);

/// Parse a Win32 assembly manifest XML blob. On success returns a
/// ManifestInfo with has_manifest = true and the extracted fields
/// populated. On malformed / empty input returns a default-
/// constructed ManifestInfo (has_manifest = false).
ManifestInfo ParseManifestXml(const u8* xml, u64 len);

/// Extract the RT_MANIFEST resource from a raw (unmapped) PE file
/// and parse it. Walks the PE resource directory to find resource
/// type 24, ID 1 (exe) or 2 (dll), extracts the XML blob, and
/// calls ParseManifestXml. Returns a default ManifestInfo if the
/// PE has no resource directory or no RT_MANIFEST entry.
///
/// `file` is the raw PE file bytes (NOT a mapped image).
ManifestInfo ParseManifestFromPe(const u8* file, u64 file_len);

} // namespace duetos::core
