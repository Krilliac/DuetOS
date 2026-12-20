#include "loader/firmware_loader.h"
#include "loader/firmware_package.h"
#include "loader/firmware_package_trust.h"

#include "arch/x86_64/serial.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "diag/cleanroom_trace.h"
#include "log/klog.h"

namespace duetos::core
{

namespace
{

constinit FwBackendStats g_stats = {FwBackendKind::None, FwSourcePolicy::OpenThenVendor, 0, 0, 0, 0};
constinit bool g_init_done = false;
constexpr u32 kFwPathMax = 160;
constinit FwTraceEntry g_trace[kFwTraceCapacity] = {};
constinit u32 g_trace_head = 0;  // next write slot
constinit u32 g_trace_count = 0; // number of valid entries

bool BuildFirmwarePathWithPrefix(char* out, u32 cap, const char* prefix, const char* vendor, const char* basename,
                                 bool with_vendor_prefix, const char* suffix)
{
    if (out == nullptr || cap < 4 || prefix == nullptr || prefix[0] == '\0' || basename == nullptr ||
        basename[0] == '\0')
        return false;
    u32 idx = 0;
    for (u32 i = 0; prefix[i] != '\0'; ++i)
    {
        if (idx + 1 >= cap)
            return false;
        out[idx++] = prefix[i];
    }
    if (with_vendor_prefix)
    {
        if (vendor == nullptr || vendor[0] == '\0')
            return false;
        for (u32 i = 0; vendor[i] != '\0'; ++i)
        {
            if (idx + 1 >= cap)
                return false;
            out[idx++] = vendor[i];
        }
        if (idx + 2 >= cap)
            return false;
        out[idx++] = '/';
    }
    for (u32 i = 0; basename[i] != '\0'; ++i)
    {
        if (idx + 1 >= cap)
            return false;
        out[idx++] = basename[i];
    }
    if (suffix != nullptr)
    {
        for (u32 i = 0; suffix[i] != '\0'; ++i)
        {
            if (idx + 1 >= cap)
                return false;
            out[idx++] = suffix[i];
        }
    }
    out[idx] = '\0';
    return true;
}

void CopyBounded(char* dst, u32 dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0)
        return;
    u32 i = 0;
    if (src != nullptr)
    {
        for (; i + 1 < dst_cap && src[i] != '\0'; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

void TraceRecord(const char* vendor, const char* basename, const char* path, ErrorCode result, FwSourcePolicy policy)
{
    FwTraceEntry& e = g_trace[g_trace_head];
    CopyBounded(e.vendor, sizeof(e.vendor), vendor);
    CopyBounded(e.basename, sizeof(e.basename), basename);
    CopyBounded(e.attempted_path, sizeof(e.attempted_path), path);
    e.result = result;
    e.policy = policy;

    g_trace_head = (g_trace_head + 1) % kFwTraceCapacity;
    if (g_trace_count < kFwTraceCapacity)
        ++g_trace_count;
    CleanroomTraceRecord("fw-loader", "path-attempt", static_cast<u64>(result), static_cast<u64>(policy), 0);
}

bool BlobSizeAccepted(const FwLoadRequest& req, u64 bytes)
{
    if (bytes > 0xFFFFFFFFu)
        return false;
    if (req.min_bytes != 0 && bytes < req.min_bytes)
        return false;
    if (req.max_bytes != 0 && bytes > req.max_bytes)
        return false;
    return true;
}

// One WARN per refused package, naming the firmware and why. The parser is
// silent by design (self-tests and the privileged-origin policy also call
// it), so every real refusal is reported here and none can be masked.
void WarnPackageRefused(const FwLoadRequest& req, const FwPackageParsed& pkg)
{
    const char* why = "unsigned package and this build requires signed firmware (DUETOS_FW_REQUIRE_SIGNATURE)";
    if (kFwTrustRootCount == 0u)
        why = "this build trusts no signing root (non-Debug build without DUETOS_FW_TRUST_ROOT_HEADER)";
    else if (pkg.has_signature && !pkg.signature_verified)
        why = "signature is not from a trusted root or failed to verify";
    else if (pkg.signature_verified || !FwPackageSignatureRequired())
        why = "lab-only package without explicit opt-in";
    KLOG_WARN_S("core/fw-loader", "firmware package REFUSED", "basename", req.basename);
    KLOG_WARN_S("core/fw-loader", "  reason", "why", why);
    KLOG_DEBUG_V("core/fw-loader", "  trailer pubkey_id", pkg.signature_pubkey_id);
}

// Provenance suffix of the "[fw-loader] hit <path>" serial line. Pure, so a host
// test can pin the exact text (it is the only boot-log evidence of whether a
// loaded blob was signature-verified). Takes the blob itself so the call site
// cannot swap the two bool arguments.
const char* HitProvenanceText(const FwBlob& blob)
{
    const bool packaged = blob.packaged;
    const bool verified = blob.verified;
    if (packaged && verified)
        return " (duetfw package, signature verified)";
    if (packaged)
        return " (duetfw package, UNSIGNED: DUETOS_FW_REQUIRE_SIGNATURE=0)";
    return " (raw, trusted by image)";
}

// Trust basis (wiki/kernel/Loader.md "Firmware Loader"):
//   - DUETFWPK package: SHA-256 digest always; FWSG signature against
//     kFwTrustRoots, REQUIRED unless DUETOS_FW_REQUIRE_SIGNATURE=0 (Debug).
//   - Raw (non-package) blob: trusted BY THE IMAGE. FwLoad resolves only
//     through RamfsTrustedRoot(), and this function refuses any mutable
//     (runtime-created) ramfs node, so a raw blob can only be a constinit
//     node baked into the kernel image at build time
//     (DUETOS_FIRMWARE_STAGING_DIR -> gen-firmware-ramfs.py). It is returned
//     with verified=false; its authenticity is the image's.
::duetos::core::Result<FwBlob> PrepareFirmwareBlob(const FwLoadRequest& req, const fs::RamfsNode* n)
{
    if (n == nullptr || n->type != fs::RamfsNodeType::kFile || n->file_bytes == nullptr)
        return ::duetos::core::Err{ErrorCode::Corrupt};
    if (n->file_size > 0xFFFFFFFFu)
        return ::duetos::core::Err{ErrorCode::Corrupt};
    if (fs::RamfsIsNodeMutable(n))
    {
        // Not image-baked: nothing vouches for it. Never firmware.
        KLOG_WARN_S("core/fw-loader", "firmware REFUSED: runtime-created ramfs node, not part of the image", "basename",
                    req.basename);
        return ::duetos::core::Err{ErrorCode::PermissionDenied};
    }

    const u32 file_size = static_cast<u32>(n->file_size);
    if (FwPackageLooksLike(n->file_bytes, file_size))
    {
        FwPackageParsed pkg{};
        const auto parsed = FwPackageParse(n->file_bytes, file_size, &pkg);
        if (!parsed.has_value())
        {
            if (parsed.error() == ErrorCode::PermissionDenied)
                WarnPackageRefused(req, pkg);
            return ::duetos::core::Err{parsed.error()};
        }
        if (!FwPackageLoadAllowed(pkg, req.allow_custom_lab_image))
        {
            WarnPackageRefused(req, pkg);
            return ::duetos::core::Err{ErrorCode::PermissionDenied};
        }
        if (!BlobSizeAccepted(req, pkg.payload_size))
            return ::duetos::core::Err{ErrorCode::Corrupt};

        FwBlob blob{};
        blob.data = pkg.payload;
        blob.size = pkg.payload_size;
        // Provenance, not just integrity: the SHA-256 digest only proves
        // the envelope is self-consistent (anyone can compute it). An
        // unsigned package reaches here only when this build lets it
        // (DUETOS_FW_REQUIRE_SIGNATURE=0, the Debug default) and is
        // reported as unverified.
        blob.verified = pkg.signature_verified;
        blob.handle = reinterpret_cast<u64>(n);
        blob.packaged = true;
        blob.source_rebuildable = FwPackageHasFlag(pkg, kFwPackageFlagSourceRebuildable);
        blob.custom_lab_image = FwPackageHasFlag(pkg, kFwPackageFlagCustomLabImage);
        return blob;
    }

    if (!BlobSizeAccepted(req, n->file_size))
        return ::duetos::core::Err{ErrorCode::Corrupt};

    FwBlob blob{};
    blob.data = n->file_bytes;
    blob.size = static_cast<u32>(n->file_size);
    blob.verified = false;
    blob.handle = reinterpret_cast<u64>(n);
    blob.packaged = false;
    blob.source_rebuildable = false;
    blob.custom_lab_image = false;
    return blob;
}

} // namespace

void FwLoaderInit()
{
    if (g_init_done)
        return;
    g_init_done = true;
    g_stats.kind = FwBackendKind::Vfs;
    g_stats.policy = FwSourcePolicy::OpenThenVendor;
    KLOG_INFO("core/fw-loader", "online — backend=VFS (/lib/firmware), policy=OpenThenVendor");
    arch::SerialWrite("[fw-loader] online — backend=VFS (/lib/firmware), policy=OpenThenVendor\n");
}

::duetos::core::Result<FwBlob> FwLoad(const FwLoadRequest& req)
{
    KLOG_TRACE_SCOPE("core/fw-loader", "FwLoad");
    if (req.basename == nullptr || req.basename[0] == '\0')
    {
        KLOG_WARN("core/fw-loader", "FwLoad: empty basename -> InvalidArgument");
        return ::duetos::core::Err{ErrorCode::InvalidArgument};
    }
    KLOG_DEBUG_S("core/fw-loader", "FwLoad request", "basename", req.basename);
    if (req.vendor != nullptr)
        KLOG_DEBUG_S("core/fw-loader", "  vendor", "vendor", req.vendor);
    ++g_stats.lookups;
    char path[kFwPathMax] = {};

    auto try_one = [&](const char* prefix, bool with_vendor_prefix,
                       const char* suffix) -> ::duetos::core::Result<FwBlob>
    {
        if (!BuildFirmwarePathWithPrefix(path, sizeof(path), prefix, req.vendor, req.basename, with_vendor_prefix,
                                         suffix))
        {
            TraceRecord(req.vendor, req.basename, "<invalid-path>", ErrorCode::InvalidArgument, g_stats.policy);
            return ::duetos::core::Err{ErrorCode::InvalidArgument};
        }
        const fs::RamfsNode* n = fs::VfsLookup(fs::RamfsTrustedRoot(), path, sizeof(path));
        if (n == nullptr)
        {
            TraceRecord(req.vendor, req.basename, path, ErrorCode::NotFound, g_stats.policy);
            return ::duetos::core::Err{ErrorCode::NotFound};
        }
        auto prepared = PrepareFirmwareBlob(req, n);
        if (!prepared.has_value())
        {
            const ErrorCode err = prepared.error();
            TraceRecord(req.vendor, req.basename, path, err, g_stats.policy);
            if (err == ErrorCode::PermissionDenied)
                ++g_stats.verification_failures;
            return ::duetos::core::Err{err};
        }
        TraceRecord(req.vendor, req.basename, path, ErrorCode::Ok, g_stats.policy);
        return prepared;
    };

    auto try_and_log = [&](const char* prefix, bool with_vendor_prefix) -> ::duetos::core::Result<FwBlob>
    {
        auto r = try_one(prefix, with_vendor_prefix, nullptr);
        if (!r.has_value() && r.error() == ErrorCode::NotFound)
        {
            // Release/installer firmware kits store verified package envelopes
            // beside the normal vendor basename as <basename>.duetfw. Drivers
            // still request the hardware-native basename, and the loader
            // unwraps the package before returning bytes.
            r = try_one(prefix, with_vendor_prefix, ".duetfw");
        }
        if (r.has_value())
        {
            ++g_stats.hits;
            KLOG_INFO_S("core/fw-loader", "firmware HIT", "path", path);
            arch::SerialWrite("[fw-loader] hit ");
            arch::SerialWrite(path);
            arch::SerialWrite(HitProvenanceText(r.value()));
            arch::SerialWrite("\n");
            return r;
        }
        if (r.error() != ErrorCode::NotFound)
        {
            KLOG_WARN_S("core/fw-loader", "firmware path matched but blob REJECTED (corrupt or size cap)", "path",
                        path);
            return ::duetos::core::Err{r.error()};
        }
        return ::duetos::core::Err{ErrorCode::NotFound};
    };

    if (g_stats.policy != FwSourcePolicy::VendorOnly)
    {
        // DuetOS-owned/open firmware namespaces. These are preferred so
        // deployments can sidestep vendor lock-in when open firmware is
        // available for the target chipset family.
        auto open_scoped = try_and_log("/lib/firmware/duetos/open/", /*with_vendor_prefix=*/true);
        if (open_scoped.has_value())
            return open_scoped;
        if (open_scoped.error() != ErrorCode::NotFound)
            return ::duetos::core::Err{open_scoped.error()};

        auto open_flat = try_and_log("/lib/firmware/duetos/open/", /*with_vendor_prefix=*/false);
        if (open_flat.has_value())
            return open_flat;
        if (open_flat.error() != ErrorCode::NotFound)
            return ::duetos::core::Err{open_flat.error()};
    }

    if (g_stats.policy != FwSourcePolicy::OpenOnly)
    {
        auto scoped = try_and_log("/lib/firmware/", /*with_vendor_prefix=*/true);
        if (scoped.has_value())
            return scoped;
        if (scoped.error() != ErrorCode::NotFound)
            return ::duetos::core::Err{scoped.error()};

        auto flat = try_and_log("/lib/firmware/", /*with_vendor_prefix=*/false);
        if (flat.has_value())
            return flat;
        if (flat.error() != ErrorCode::NotFound)
            return ::duetos::core::Err{flat.error()};
    }

    ++g_stats.misses;
    KLOG_WARN_S("core/fw-loader", "firmware MISS (no path matched)", "basename", req.basename);
    if (req.vendor != nullptr)
        KLOG_WARN_S("core/fw-loader", "  miss vendor", "vendor", req.vendor);
    arch::SerialWrite("[fw-loader] miss vendor=\"");
    arch::SerialWrite(req.vendor != nullptr ? req.vendor : "?");
    arch::SerialWrite("\" basename=\"");
    arch::SerialWrite(req.basename);
    arch::SerialWrite("\"\n");
    return ::duetos::core::Err{ErrorCode::NotFound};
}

void FwRelease(const FwBlob& blob)
{
    // No-op until the backend allocates anything.
    (void)blob;
}

FwBackendStats FwBackendStatsRead()
{
    return g_stats;
}

void FwSetSourcePolicy(FwSourcePolicy policy)
{
    g_stats.policy = policy;
}

FwSourcePolicy FwSourcePolicyRead()
{
    return g_stats.policy;
}

u32 FwTraceCount()
{
    return g_trace_count;
}

bool FwTraceRead(u32 index, FwTraceEntry* out)
{
    if (out == nullptr || index >= g_trace_count)
        return false;
    const u32 oldest = (g_trace_head + kFwTraceCapacity - g_trace_count) % kFwTraceCapacity;
    const u32 slot = (oldest + index) % kFwTraceCapacity;
    *out = g_trace[slot];
    return true;
}

void FwTraceClear()
{
    g_trace_head = 0;
    g_trace_count = 0;
    for (u32 i = 0; i < kFwTraceCapacity; ++i)
        g_trace[i] = {};
}

} // namespace duetos::core
