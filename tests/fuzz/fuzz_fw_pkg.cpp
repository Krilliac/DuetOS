// DuetOS — firmware-package envelope parser fuzz harness.
//
// FwPackageParse validates the fixed 160-byte DuetOS firmware
// envelope (magic / version / family / flags / payload length /
// SHA-256 payload digest) wrapping a vendor firmware blob loaded
// off disk — attacker-controlled bytes. The harness also drives
// FwPackageLooksLike (the cheap pre-screen) so both the
// header-shape check and the full validate-with-digest path see
// hostile input. The real crypto/sha256 is linked so the digest
// gate is exercised, not stubbed.

#include "crypto/sha256.h"
#include "fuzz_fixup.h"
#include "fuzz_input.h"
#include "loader/firmware_package.h"

#include <cstddef>
#include <cstdint>

// The payload digest at offset 32 is checked before the signature trailer is
// looked at: recompute it after a mutation (payload offset at 20, size at 24),
// or only unchanged payloads get that far. The signature is left alone.
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
    const size_t n = LLVMFuzzerMutate(data, size, max_size);
    if ((seed & 15u) == 0 || n < 160)
        return n;
    const size_t off = fuzzfix::Le32(data + 20);
    const size_t len = fuzzfix::Le32(data + 24);
    if (off >= 160 && off <= n && len <= n - off)
        duetos::crypto::Sha256Hash(data + off, static_cast<duetos::u32>(len), data + 32);
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1u << 20))
        return 0;

    const duetos::u8* blob = reinterpret_cast<const duetos::u8*>(data);
    const duetos::u32 n = static_cast<duetos::u32>(size);

    (void)duetos::core::FwPackageLooksLike(blob, n);

    duetos::core::FwPackageParsed parsed{};
    auto r = duetos::core::FwPackageParse(blob, n, &parsed);
    if (r.has_value())
    {
        FUZZ_ASSERT(parsed.payload_size != 0 && parsed.payload >= blob && parsed.payload_size <= n);
        fuzzin::Touch(parsed.payload, parsed.payload_size);
        (void)duetos::core::FwPackageHasFlag(parsed, duetos::core::kFwPackageFlagOpenFirmware);
        (void)duetos::core::FwPackageLoadAllowed(parsed, true);
    }
    return 0;
}
