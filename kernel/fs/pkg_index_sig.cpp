#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "fs/pkg_index.h"
#include "security/release_keys.h"

namespace duetos::fs::pkg
{

namespace
{

constexpr u8 kPkgIndexSigDomain[kPkgIndexSigDomainBytes] = {'D', 'U', 'E', 'T', 'O', 'S', '-', 'P', 'K', 'G', 'I',
                                                            'D', 'X', '-', 'S', 'I', 'G', '-', 'V', '1', '\0'};

} // namespace

PkgParseStatus ParseEd25519SignedPkgIndex(const u8* index_data, u32 index_len, const u8 key_id[kPkgIndexKeyIdBytes],
                                          const u8 sig[kPkgIndexSigBytes], PkgIndex* out_index)
{
    if (out_index == nullptr)
    {
        return PkgParseStatus::InvalidArgs;
    }
    out_index->count = 0u;
    out_index->verified = false;
    if (key_id == nullptr || sig == nullptr || (index_data == nullptr && index_len > 0u))
    {
        return PkgParseStatus::InvalidArgs;
    }

    security::ReleaseKey keys[security::kMaxReleaseKeysPerDomain] = {};
    const u32 n = security::CopyReleaseKeys(security::TrustDomain::Package, keys, security::kMaxReleaseKeysPerDomain);
    const security::ReleaseKey* match = nullptr;
    for (u32 i = 0; i < n; ++i)
    {
        bool same = true;
        for (u32 j = 0; j < kPkgIndexKeyIdBytes; ++j)
        {
            if (keys[i].key_id[j] != key_id[j])
            {
                same = false;
            }
        }
        if (same)
        {
            match = &keys[i];
            break;
        }
    }
    if (match == nullptr)
    {
        return PkgParseStatus::InvalidSignature;
    }

    u8 msg[kPkgIndexSigMessageBytes] = {};
    for (u32 i = 0; i < kPkgIndexSigDomainBytes; ++i)
    {
        msg[i] = kPkgIndexSigDomain[i];
    }
    crypto::Sha256Hash(index_data, index_len, msg + kPkgIndexSigDomainBytes);
    // Fail closed: verify BEFORE inspecting any index byte.
    if (!crypto::Ed25519Verify(match->pubkey, msg, kPkgIndexSigMessageBytes, sig))
    {
        return PkgParseStatus::InvalidSignature;
    }

    const PkgParseStatus st = ParseAuthenticatedPkgIndexBody(index_data, index_len, out_index);
    if (st != PkgParseStatus::Ok)
    {
        return st;
    }
    out_index->verified = true;
    return PkgParseStatus::Ok;
}

} // namespace duetos::fs::pkg
