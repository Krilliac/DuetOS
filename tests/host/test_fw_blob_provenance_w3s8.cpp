// w3s-a8 (S4): FwBlob::verified reports PROVENANCE, not just integrity.
//
// Drives the REAL kernel/loader/firmware_loader.cpp PrepareFirmwareBlob
// (extracted by host_kernel_function with BlobSizeAccepted; the refusal
// WARN is a counting stand-in) over
// the REAL firmware_package.cpp envelope parser, FWSG RSA verifier, trust
// root and crypto. Built twice (tests/host/CMakeLists.txt "# w3s-a8:"):
//   - fw_blob_provenance_w3s8:          Debug flavour, signatures optional
//     (DUETOS_FW_REQUIRE_SIGNATURE=0, the root CMake Debug default)
//   - fw_blob_provenance_required_w3s8: Debug flavour, signatures required
//
// Checks:
//   - an unsigned DUETFWPK package whose digest matches is returned with
//     verified=false when the build lets it load, and refused
//     (PermissionDenied) when signatures are required
//     (before the fix it came back verified=true: SHA-256 alone was
//     reported as verification)
//   - the dev-signed fixture is returned with verified=true
//   - a package with a tampered signature is refused in both flavours
//   - a raw (non-package) image node is returned with verified=false
//   - a runtime-created (mutable) ramfs node is never firmware

#include "host_test_helper.h"

#include "crypto/rsa.h"
#include "crypto/sha256.h"
#include "fs/ramfs.h"
#include "loader/firmware_loader.h"
#include "loader/firmware_package.h"
#include "loader/firmware_package_test_vectors.h"
#include "loader/firmware_package_trust.h"
#include "log/klog.h"

#include <cstring>
#include <vector>

namespace duetos::fs
{
// The one node the test marks as runtime-created (a /scratch-style file).
const RamfsNode* g_w3s8_mutable_node = nullptr;

bool RamfsIsNodeMutable(const RamfsNode* n)
{
    return n != nullptr && n == g_w3s8_mutable_node;
}
} // namespace duetos::fs

namespace duetos::core
{
namespace
{
// Counts the per-refusal WARN the real WarnPackageRefused emits (klog is a
// no-op shim on the host); every refused package must report once.
u32 g_w3s8_refusal_warns = 0;
void WarnPackageRefused(const FwLoadRequest&, const FwPackageParsed&)
{
    ++g_w3s8_refusal_warns;
}
#include "w3s8_blob_size_accepted.inc"
#include "w3s8_prepare_firmware_blob.inc"
#include "w3s8_hit_provenance_text.inc"
} // namespace

// Entry point the test body calls; the extracted functions stay internal.
Result<FwBlob> W3s8Prepare(const FwLoadRequest& req, const fs::RamfsNode* n)
{
    return PrepareFirmwareBlob(req, n);
}

const char* W3s8HitText(const FwBlob& blob)
{
    return HitProvenanceText(blob);
}

u32 W3s8RefusalWarns()
{
    return g_w3s8_refusal_warns;
}
} // namespace duetos::core

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;
namespace core = duetos::core;
namespace fs = duetos::fs;

void PutLe16(std::vector<u8>& b, u32 off, u16 v)
{
    b[off] = static_cast<u8>(v & 0xFFu);
    b[off + 1] = static_cast<u8>(v >> 8);
}

void PutLe32(std::vector<u8>& b, u32 off, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        b[off + i] = static_cast<u8>((v >> (8 * i)) & 0xFFu);
}

// An unsigned, digest-correct, non-lab DUETFWPK envelope (header layout:
// firmware_package.cpp FwPackageParse / MakeSelfTestPackage).
std::vector<u8> UnsignedPackage()
{
    const u8 payload[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                          0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F};
    std::vector<u8> b(core::kDuetFwPackageHeaderBytes + sizeof(payload), 0);
    std::memcpy(b.data(), "DUETFWPK", 8);
    PutLe16(b, 8, static_cast<u16>(core::kDuetFwPackageVersion));
    PutLe16(b, 10, static_cast<u16>(core::kDuetFwPackageHeaderBytes));
    PutLe16(b, 12, static_cast<u16>(core::FwPackageFamily::Ath9kHtc));
    b[14] = static_cast<u8>(core::FwPackageSourceKind::OpenSource);
    PutLe32(b, 16, core::kFwPackageFlagSourceRebuildable | core::kFwPackageFlagOpenFirmware);
    PutLe32(b, 20, core::kDuetFwPackageHeaderBytes);
    PutLe32(b, 24, sizeof(payload));
    PutLe32(b, 28, 0x20261213u);
    std::memcpy(b.data() + core::kDuetFwPackageHeaderBytes, payload, sizeof(payload));
    duetos::crypto::Sha256Hash(b.data() + core::kDuetFwPackageHeaderBytes, sizeof(payload), b.data() + 32);
    return b;
}

fs::RamfsNode FileNode(const u8* bytes, u32 size)
{
    return fs::RamfsNode{"w3s8.bin", fs::RamfsNodeType::kFile, nullptr, bytes, size};
}

core::FwLoadRequest Request()
{
    return core::FwLoadRequest{"w3s8", "w3s8.bin", 0u, 0u, false};
}

void TestUnsignedPackage()
{
    const std::vector<u8> pkg = UnsignedPackage();
    const fs::RamfsNode node = FileNode(pkg.data(), static_cast<u32>(pkg.size()));
    const u32 warnsBefore = core::W3s8RefusalWarns();
    const auto r = core::W3s8Prepare(Request(), &node);
    if (core::FwPackageSignatureRequired())
    {
        EXPECT_EQ(core::W3s8RefusalWarns(), warnsBefore + 1u);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(core::ErrorCode::PermissionDenied));
        return;
    }
    EXPECT_TRUE(r.has_value());
    if (!r.has_value())
        return;
    EXPECT_TRUE(r.value().packaged);
    EXPECT_EQ(r.value().size, 16u);
    EXPECT_TRUE(r.value().data == pkg.data() + core::kDuetFwPackageHeaderBytes);
    // The defect: an unsigned package used to come back verified=true.
    EXPECT_FALSE(r.value().verified);
}

void TestSignedPackage()
{
    static_assert(core::kFwDevRootTrusted, "both builds are the Debug flavour: the dev root signs the fixture");
    const fs::RamfsNode node = FileNode(core::testvec::kFwTestPackage, core::testvec::kFwTestPackageBytes);
    const auto r = core::W3s8Prepare(Request(), &node);
    EXPECT_TRUE(r.has_value());
    if (!r.has_value())
        return;
    EXPECT_TRUE(r.value().packaged);
    EXPECT_TRUE(r.value().verified);
}

void TestTamperedSignatureRefused()
{
    std::vector<u8> pkg(core::testvec::kFwTestPackage,
                        core::testvec::kFwTestPackage + core::testvec::kFwTestPackageBytes);
    pkg[pkg.size() - 32] ^= 0x01; // inside the RSA signature, after the trailer header
    const fs::RamfsNode node = FileNode(pkg.data(), static_cast<u32>(pkg.size()));
    const u32 warnsBefore = core::W3s8RefusalWarns();
    const auto r = core::W3s8Prepare(Request(), &node);
    EXPECT_EQ(core::W3s8RefusalWarns(), warnsBefore + 1u);
    EXPECT_FALSE(r.has_value());
    if (!r.has_value())
        EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(core::ErrorCode::PermissionDenied));
}

void TestRawBlobUnverified()
{
    const u8 raw[] = {0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00};
    const fs::RamfsNode node = FileNode(raw, sizeof(raw));
    const auto r = core::W3s8Prepare(Request(), &node);
    EXPECT_TRUE(r.has_value());
    if (!r.has_value())
        return;
    EXPECT_FALSE(r.value().packaged);
    EXPECT_FALSE(r.value().verified);
    EXPECT_EQ(r.value().size, static_cast<u32>(sizeof(raw)));
}

void TestMutableNodeRefused()
{
    const fs::RamfsNode node = FileNode(core::testvec::kFwTestPackage, core::testvec::kFwTestPackageBytes);
    fs::g_w3s8_mutable_node = &node;
    const auto r = core::W3s8Prepare(Request(), &node);
    fs::g_w3s8_mutable_node = nullptr;
    EXPECT_FALSE(r.has_value());
    if (!r.has_value())
        EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(core::ErrorCode::PermissionDenied));
}

// The serial "[fw-loader] hit" suffix is the only boot-log evidence of whether a
// blob was signature-verified. Pin the exact text for each provenance state,
// and tie it to what the real PrepareFirmwareBlob returns for real fixtures.
void TestHitProvenanceText()
{
    // Asymmetric states (packaged-unsigned vs raw) would swap under a
    // positional (packaged, verified) mix-up, so each is pinned via the blob.
    core::FwBlob b{};
    b.packaged = true;
    b.verified = true;
    EXPECT_TRUE(std::strcmp(core::W3s8HitText(b), " (duetfw package, signature verified)") == 0);
    b.verified = false;
    EXPECT_TRUE(std::strcmp(core::W3s8HitText(b), " (duetfw package, UNSIGNED: DUETOS_FW_REQUIRE_SIGNATURE=0)") == 0);
    b.packaged = false;
    EXPECT_TRUE(std::strcmp(core::W3s8HitText(b), " (raw, trusted by image)") == 0);

    const fs::RamfsNode signed_node = FileNode(core::testvec::kFwTestPackage, core::testvec::kFwTestPackageBytes);
    const auto signed_blob = core::W3s8Prepare(Request(), &signed_node);
    EXPECT_TRUE(signed_blob.has_value());
    if (signed_blob.has_value())
        EXPECT_TRUE(std::strstr(core::W3s8HitText(signed_blob.value()),
                                "signature verified") != nullptr);

    if (!core::FwPackageSignatureRequired())
    {
        const std::vector<u8> pkg = UnsignedPackage();
        const fs::RamfsNode node = FileNode(pkg.data(), static_cast<u32>(pkg.size()));
        const auto blob = core::W3s8Prepare(Request(), &node);
        EXPECT_TRUE(blob.has_value());
        if (blob.has_value())
            EXPECT_TRUE(std::strstr(core::W3s8HitText(blob.value()), "UNSIGNED") !=
                        nullptr);
    }
}

} // namespace

#if DUETOS_FW_REQUIRE_SIGNATURE
#define TEST_NAME_W3S8 "fw_blob_provenance_required_w3s8"
#else
#define TEST_NAME_W3S8 "fw_blob_provenance_w3s8"
#endif

// Fail closed: a failed RSA boot KAT latches and every later signed load is
// refused, even a known-good dev-signed package. Reset seam keeps it local.
static void TestRsaSelfTestFailureRefusesSignedLoad()
{
    const fs::RamfsNode node = FileNode(core::testvec::kFwTestPackage, core::testvec::kFwTestPackageBytes);
    EXPECT_TRUE(core::W3s8Prepare(Request(), &node).has_value()); // control: good before
    duetos::crypto::RsaSelfTestWith(66);                                 // real toy RSAVP1 result is 65
    EXPECT_TRUE(duetos::crypto::RsaSelfTestFailed());
    const u32 warnsBefore = core::W3s8RefusalWarns();
    const auto r = core::W3s8Prepare(Request(), &node);
    EXPECT_FALSE(r.has_value());
    EXPECT_EQ(core::W3s8RefusalWarns(), warnsBefore + 1u);
    if (!r.has_value())
        EXPECT_EQ(static_cast<u32>(r.error()), static_cast<u32>(core::ErrorCode::PermissionDenied));
    duetos::crypto::RsaSelfTestResetForTest();
    EXPECT_FALSE(duetos::crypto::RsaSelfTestFailed());
    EXPECT_TRUE(core::W3s8Prepare(Request(), &node).has_value()); // recovered after reset
}

int main()
{
    TestUnsignedPackage();
    TestSignedPackage();
    TestTamperedSignatureRefused();
    TestRawBlobUnverified();
    TestMutableNodeRefused();
    TestHitProvenanceText();
    TestRsaSelfTestFailureRefusesSignedLoad();
    return ::duetos_host_test::finish_main(TEST_NAME_W3S8);
}
