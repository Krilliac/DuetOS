#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — firmware-source policy matrix for wireless bring-up.
 *
 * Modern Wi-Fi NICs and Intel GPUs often require device-side
 * microcode before the host driver can do useful work. Some blobs are
 * redistributable but closed, some old Wi-Fi targets have genuinely
 * open firmware, and some research projects patch proprietary images
 * rather than replacing them. This file gives driver code one small,
 * deterministic place to classify those sources before a future
 * firmware package manager or loader tries to stage bytes into DMA.
 *
 * Policy intent:
 *   - Prefer source-available firmware where it exists (ath9k_htc,
 *     OpenFWWF-class Broadcom b43).
 *   - Allow out-of-tree redistributable vendor blobs as a pragmatic
 *     runtime dependency for current Intel / Realtek / GPU hardware.
 *   - Never commit closed or no-modification blobs to the DuetOS tree.
 *   - Treat patching frameworks as research references, not as
 *     production firmware inputs, unless the user explicitly supplies
 *     the vendor base image and accepts that trust boundary.
 *
 * Threading: all lookup functions return pointers to immutable .rodata;
 * no allocation, no global mutation, safe in probe/init paths.
 */

namespace duetos::drivers::net
{

enum class FirmwareFamily : u8
{
    IntelIwlwifi = 0,
    IntelGpuUc = 1,
    AtherosAth9kHtc = 2,
    BroadcomB43OpenFwwf = 3,
    BroadcomBrcmFullMac = 4,
    RealtekRtl88xx = 5,
    MediatekMt76 = 6,
    RealtekRtw89 = 7,
    QualcommAth11k = 8,
    QualcommAth12k = 9,
};

enum class FirmwareSourceKind : u8
{
    OpenSource = 0,
    RedistributableBinary = 1,
    ExtractedVendorBinary = 2,
    PatchFramework = 3,
};

enum class FirmwareDisposition : u8
{
    Preferred = 0,      // source-available or otherwise best target for DuetOS bring-up
    RuntimePackage = 1, // acceptable only as a separately supplied runtime package
    ResearchOnly = 2,   // reverse-engineering reference; not a production input
    Reject = 3,         // do not load by policy
};

struct FirmwareSourceFacts
{
    FirmwareFamily family;
    FirmwareSourceKind kind;
    FirmwareDisposition disposition;

    const char* short_name;
    const char* hardware;
    const char* upstream;
    const char* license_note;

    bool source_available;
    bool modification_allowed;
    bool may_ship_in_tree;

    // True for closed firmware that may be redistributed as an
    // unmodified release/installer artifact outside the source tree.
    bool may_ship_as_release_artifact;

    // Closed redistributable firmware must carry the upstream license
    // text/notice in the offline firmware kit so installers can show it
    // before staging bytes into /lib/firmware.
    bool requires_license_notice;

    // Runtime packages must be hash-pinned by DUETFWPK/manifest metadata
    // so first-boot Wi-Fi provisioning can verify exact payload bytes.
    bool requires_exact_hash;
};

struct OfflineFirmwarePathPolicy
{
    u16 vendor_id;
    u16 device_id;
    FirmwareFamily family;
    const char* primary_path;
    const char* secondary_path;  // optional M3/helper image (nullptr if single-blob)
    const char* board_data_path; // optional calibration/board-2.bin (nullptr if N/A)
};

const char* FirmwareFamilyName(FirmwareFamily family);
const char* FirmwareSourceKindName(FirmwareSourceKind kind);
const char* FirmwareDispositionName(FirmwareDisposition disposition);

const FirmwareSourceFacts* FirmwarePolicyFind(FirmwareFamily family);
const FirmwareSourceFacts* FirmwarePolicyFindByName(const char* short_name);

/// Look up offline /lib/firmware relative paths for a known PCI wireless ID.
/// Returns nullptr for unrecognized vendor/device pairs.
const OfflineFirmwarePathPolicy* FirmwarePolicyFindOfflinePath(u16 vendor_id, u16 device_id);

/// Validate that a relative offline firmware path is non-empty, contains only
/// safe printable ASCII, has no leading slash, no backslashes, and no `..`
/// path traversal segments.
bool FirmwarePolicyIsOfflineRelativePathSafe(const char* path);

bool FirmwarePolicyCanBundle(const FirmwareSourceFacts& facts);
bool FirmwarePolicyCanLoadRuntime(const FirmwareSourceFacts& facts);

void FirmwarePolicySelfTest();

} // namespace duetos::drivers::net
