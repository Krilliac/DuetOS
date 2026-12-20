#include "fs/pkg_index.h"

#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"

namespace duetos::fs::pkg
{

namespace
{

usize LocalStrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool StrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

i32 StrCmp(const char* a, const char* b)
{
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        const u8 ca = static_cast<u8>(a[i]);
        const u8 cb = static_cast<u8>(b[i]);
        if (ca < cb)
        {
            return -1;
        }
        if (ca > cb)
        {
            return 1;
        }
        ++i;
    }
    const u8 ca = static_cast<u8>(a[i]);
    const u8 cb = static_cast<u8>(b[i]);
    if (ca < cb)
    {
        return -1;
    }
    if (ca > cb)
    {
        return 1;
    }
    return 0;
}

void CopyNameZeroPad(char* dst, usize cap, const char* src, usize src_len)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    const usize n = (src_len < cap - 1u) ? src_len : (cap - 1u);
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
    for (usize i = n; i < cap; ++i)
    {
        dst[i] = '\0';
    }
}

void ZeroPkgIndex(PkgIndex* idx)
{
    if (idx == nullptr)
    {
        return;
    }
    auto* bytes = reinterpret_cast<u8*>(idx);
    for (usize i = 0u; i < sizeof(PkgIndex); ++i)
    {
        bytes[i] = 0u;
    }
}

void ZeroInstallPlan(PkgInstallPlan* plan)
{
    if (plan == nullptr)
    {
        return;
    }
    auto* bytes = reinterpret_cast<u8*>(plan);
    for (usize i = 0u; i < sizeof(PkgInstallPlan); ++i)
    {
        bytes[i] = 0u;
    }
}

bool IsValidPkgName(const char* s, usize len)
{
    if (s == nullptr || len == 0u || len >= kMaxPkgNameLen)
    {
        return false;
    }
    const char c0 = s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')))
    {
        return false;
    }
    for (usize i = 1u; i < len; ++i)
    {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok)
        {
            return false;
        }
    }
    return true;
}

bool ParseU32Strict(const char* s, usize len, bool reject_leading_zero, u32* out)
{
    if (s == nullptr || len == 0u || out == nullptr)
    {
        return false;
    }
    if (reject_leading_zero && len > 1u && s[0] == '0')
    {
        return false;
    }
    u32 val = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        const char c = s[i];
        if (c < '0' || c > '9')
        {
            return false;
        }
        const u32 digit = static_cast<u32>(c - '0');
        if (val > (0xFFFFFFFFu - digit) / 10u)
        {
            return false;
        }
        val = val * 10u + digit;
    }
    *out = val;
    return true;
}

bool DecodeHexNibble(char c, u8* out)
{
    if (c >= '0' && c <= '9')
    {
        *out = static_cast<u8>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f')
    {
        *out = static_cast<u8>(10 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F')
    {
        *out = static_cast<u8>(10 + (c - 'A'));
        return true;
    }
    return false;
}

bool DecodeHex32(const char* hex, usize len, u8 out[crypto::kSha256DigestBytes])
{
    if (hex == nullptr || len != 64u || out == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < crypto::kSha256DigestBytes; ++i)
    {
        u8 hi = 0u;
        u8 lo = 0u;
        if (!DecodeHexNibble(hex[static_cast<usize>(i) * 2u], &hi) ||
            !DecodeHexNibble(hex[static_cast<usize>(i) * 2u + 1u], &lo))
        {
            return false;
        }
        out[i] = static_cast<u8>((hi << 4u) | lo);
    }
    return true;
}

bool StartsWith(const char* tok, usize tok_len, const char* prefix, usize prefix_len)
{
    if (tok_len < prefix_len)
    {
        return false;
    }
    for (usize i = 0u; i < prefix_len; ++i)
    {
        if (tok[i] != prefix[i])
        {
            return false;
        }
    }
    return true;
}

struct TokenView
{
    const char* ptr;
    usize len;
};

bool NextToken(const char* line, usize line_len, usize* pos, TokenView* out)
{
    while (*pos < line_len && (line[*pos] == ' ' || line[*pos] == '\t'))
    {
        ++(*pos);
    }
    if (*pos >= line_len)
    {
        return false;
    }
    const usize start = *pos;
    while (*pos < line_len && line[*pos] != ' ' && line[*pos] != '\t')
    {
        ++(*pos);
    }
    out->ptr = line + start;
    out->len = *pos - start;
    return true;
}

bool ParseDepSpec(const char* spec, usize spec_len, PkgDep* out, PkgParseStatus* out_err)
{
    usize colon = spec_len;
    for (usize i = 0u; i < spec_len; ++i)
    {
        if (spec[i] == ':')
        {
            colon = i;
            break;
        }
    }
    if (colon == 0u || colon + 1u >= spec_len)
    {
        *out_err = PkgParseStatus::MalformedLine;
        return false;
    }
    if (!IsValidPkgName(spec, colon))
    {
        *out_err = PkgParseStatus::InvalidName;
        return false;
    }
    VersionConstraint vc{};
    if (!ParseVersionConstraint(spec + colon + 1u, spec_len - colon - 1u, &vc))
    {
        *out_err = PkgParseStatus::InvalidConstraint;
        return false;
    }
    CopyNameZeroPad(out->name, kMaxPkgNameLen, spec, colon);
    out->constraint = vc;
    return true;
}

PkgParseStatus ParsePkgLine(const char* line, usize line_len, PkgIndex* idx)
{
    usize pos = 0u;
    TokenView tok{};
    if (!NextToken(line, line_len, &pos, &tok))
    {
        return PkgParseStatus::Ok;
    }
    if (tok.ptr[0] == '#')
    {
        return PkgParseStatus::Ok;
    }
    if (!(tok.len == 3u && tok.ptr[0] == 'p' && tok.ptr[1] == 'k' && tok.ptr[2] == 'g'))
    {
        return PkgParseStatus::MalformedLine;
    }
    if (idx->count >= kMaxPkgEntries)
    {
        return PkgParseStatus::TooManyPackages;
    }

    TokenView name_tok{};
    TokenView ver_tok{};
    TokenView hash_tok{};
    if (!NextToken(line, line_len, &pos, &name_tok) || !NextToken(line, line_len, &pos, &ver_tok) ||
        !NextToken(line, line_len, &pos, &hash_tok))
    {
        return PkgParseStatus::MalformedLine;
    }

    if (!IsValidPkgName(name_tok.ptr, name_tok.len))
    {
        return PkgParseStatus::InvalidName;
    }

    PkgEntry& entry = idx->entries[idx->count];
    entry = {};
    CopyNameZeroPad(entry.name, kMaxPkgNameLen, name_tok.ptr, name_tok.len);

    if (!ParseSemVer(ver_tok.ptr, ver_tok.len, &entry.version))
    {
        return PkgParseStatus::InvalidVersion;
    }
    if (!DecodeHex32(hash_tok.ptr, hash_tok.len, entry.sha256))
    {
        return PkgParseStatus::InvalidDigest;
    }

    // Reject duplicate (name, version) pairs.
    for (u32 i = 0u; i < idx->count; ++i)
    {
        if (StrEq(idx->entries[i].name, entry.name) && CompareSemVer(idx->entries[i].version, entry.version) == 0)
        {
            return PkgParseStatus::DuplicatePackage;
        }
    }

    while (NextToken(line, line_len, &pos, &tok))
    {
        if (StartsWith(tok.ptr, tok.len, "size=", 5u))
        {
            u32 sz = 0u;
            if (!ParseU32Strict(tok.ptr + 5u, tok.len - 5u, false, &sz))
            {
                return PkgParseStatus::MalformedLine;
            }
            entry.payload_size = sz;
        }
        else if (StartsWith(tok.ptr, tok.len, "dep=", 4u))
        {
            if (entry.dep_count >= kMaxDepsPerPkg)
            {
                return PkgParseStatus::TooManyDeps;
            }
            PkgParseStatus dep_err = PkgParseStatus::Ok;
            if (!ParseDepSpec(tok.ptr + 4u, tok.len - 4u, &entry.deps[entry.dep_count], &dep_err))
            {
                return dep_err;
            }
            ++entry.dep_count;
        }
        else if (StartsWith(tok.ptr, tok.len, "conflict=", 9u))
        {
            if (entry.conflict_count >= kMaxConflictsPerPkg)
            {
                return PkgParseStatus::TooManyConflicts;
            }
            PkgParseStatus conf_err = PkgParseStatus::Ok;
            if (!ParseDepSpec(tok.ptr + 9u, tok.len - 9u, &entry.conflicts[entry.conflict_count], &conf_err))
            {
                return conf_err;
            }
            ++entry.conflict_count;
        }
        else
        {
            return PkgParseStatus::MalformedLine;
        }
    }

    entry.valid = true;
    ++idx->count;
    return PkgParseStatus::Ok;
}

u32 MaskEntriesByName(const PkgIndex& index, const char* name)
{
    u32 mask = 0u;
    for (u32 i = 0u; i < index.count; ++i)
    {
        if (index.entries[i].valid && StrEq(index.entries[i].name, name))
        {
            mask |= (1u << i);
        }
    }
    return mask;
}

u32 FilterMaskByConstraint(const PkgIndex& index, u32 mask, const VersionConstraint& vc)
{
    u32 out = 0u;
    for (u32 i = 0u; i < index.count; ++i)
    {
        if ((mask & (1u << i)) != 0u && SatisfiesConstraint(index.entries[i].version, vc))
        {
            out |= (1u << i);
        }
    }
    return out;
}

u32 PickHighestVersionInMask(const PkgIndex& index, u32 mask)
{
    u32 best = kMaxPkgEntries;
    for (u32 i = 0u; i < index.count; ++i)
    {
        if ((mask & (1u << i)) == 0u)
        {
            continue;
        }
        if (best == kMaxPkgEntries || CompareSemVer(index.entries[i].version, index.entries[best].version) > 0)
        {
            best = i;
        }
    }
    return best;
}

bool EntryLessDeterministic(const PkgEntry& a, const PkgEntry& b)
{
    const i32 cmp = StrCmp(a.name, b.name);
    if (cmp != 0)
    {
        return cmp < 0;
    }
    return CompareSemVer(a.version, b.version) < 0;
}

} // namespace

bool ParseSemVer(const char* str, usize len, SemVer* out)
{
    if (str == nullptr || len == 0u || out == nullptr)
    {
        return false;
    }

    usize dot1 = len;
    usize dot2 = len;
    for (usize i = 0u; i < len; ++i)
    {
        if (str[i] == '.')
        {
            if (dot1 == len)
            {
                dot1 = i;
            }
            else if (dot2 == len)
            {
                dot2 = i;
            }
            else
            {
                return false; // more than two dots
            }
        }
    }
    if (dot1 == len || dot2 == len || dot1 == 0u || dot2 <= dot1 + 1u || dot2 + 1u >= len)
    {
        return false;
    }

    u32 maj = 0u;
    u32 min = 0u;
    u32 pat = 0u;
    if (!ParseU32Strict(str, dot1, true, &maj) || !ParseU32Strict(str + dot1 + 1u, dot2 - dot1 - 1u, true, &min) ||
        !ParseU32Strict(str + dot2 + 1u, len - dot2 - 1u, true, &pat))
    {
        return false;
    }

    out->major = maj;
    out->minor = min;
    out->patch = pat;
    return true;
}

bool ParseSemVerCstr(const char* str, SemVer* out)
{
    return ParseSemVer(str, LocalStrLen(str), out);
}

i32 CompareSemVer(const SemVer& a, const SemVer& b)
{
    if (a.major != b.major)
    {
        return (a.major < b.major) ? -1 : 1;
    }
    if (a.minor != b.minor)
    {
        return (a.minor < b.minor) ? -1 : 1;
    }
    if (a.patch != b.patch)
    {
        return (a.patch < b.patch) ? -1 : 1;
    }
    return 0;
}

bool ParseVersionConstraint(const char* str, usize len, VersionConstraint* out)
{
    if (str == nullptr || len == 0u || out == nullptr)
    {
        return false;
    }
    if (len == 1u && str[0] == '*')
    {
        out->op = ConstraintOp::Any;
        out->version = {0u, 0u, 0u};
        return true;
    }

    ConstraintOp op = ConstraintOp::Exact;
    usize prefix = 0u;
    if (len >= 2u && str[0] == '>' && str[1] == '=')
    {
        op = ConstraintOp::GreaterEq;
        prefix = 2u;
    }
    else if (str[0] == '=')
    {
        op = ConstraintOp::Exact;
        prefix = 1u;
    }
    else if (str[0] == '^')
    {
        op = ConstraintOp::Caret;
        prefix = 1u;
    }
    else if (str[0] == '~')
    {
        op = ConstraintOp::Tilde;
        prefix = 1u;
    }
    else if (str[0] >= '0' && str[0] <= '9')
    {
        op = ConstraintOp::Exact;
        prefix = 0u;
    }
    else
    {
        return false;
    }

    SemVer v{};
    if (!ParseSemVer(str + prefix, len - prefix, &v))
    {
        return false;
    }
    out->op = op;
    out->version = v;
    return true;
}

bool ParseVersionConstraintCstr(const char* str, VersionConstraint* out)
{
    return ParseVersionConstraint(str, LocalStrLen(str), out);
}

bool SatisfiesConstraint(const SemVer& v, const VersionConstraint& c)
{
    switch (c.op)
    {
    case ConstraintOp::Any:
        return true;
    case ConstraintOp::Exact:
        return CompareSemVer(v, c.version) == 0;
    case ConstraintOp::GreaterEq:
        return CompareSemVer(v, c.version) >= 0;
    case ConstraintOp::Tilde:
        return CompareSemVer(v, c.version) >= 0 && v.major == c.version.major && v.minor == c.version.minor;
    case ConstraintOp::Caret:
        if (CompareSemVer(v, c.version) < 0)
        {
            return false;
        }
        if (c.version.major > 0u)
        {
            return v.major == c.version.major;
        }
        if (c.version.minor > 0u)
        {
            return v.major == 0u && v.minor == c.version.minor;
        }
        return v.major == 0u && v.minor == 0u && v.patch == c.version.patch;
    default:
        return false;
    }
}

bool ComputePkgIndexHmac(const u8* index_data, u32 index_len, const u8* hmac_key, u32 hmac_key_len,
                         u8 out_hmac[crypto::kSha256DigestBytes])
{
    if (hmac_key == nullptr || hmac_key_len == 0u || out_hmac == nullptr)
    {
        return false;
    }
    if (index_data == nullptr && index_len > 0u)
    {
        return false;
    }
    crypto::HmacSha256(hmac_key, hmac_key_len, index_data, index_len, out_hmac);
    return true;
}

PkgParseStatus ParseSignedPkgIndex(const u8* index_data, u32 index_len, const u8* hmac_key, u32 hmac_key_len,
                                   const u8 expected_hmac[crypto::kSha256DigestBytes], PkgIndex* out_index)
{
    if (out_index == nullptr)
    {
        return PkgParseStatus::InvalidArgs;
    }
    ZeroPkgIndex(out_index);

    if (hmac_key == nullptr || hmac_key_len == 0u || expected_hmac == nullptr)
    {
        return PkgParseStatus::InvalidArgs;
    }
    if (index_data == nullptr && index_len > 0u)
    {
        return PkgParseStatus::InvalidArgs;
    }

    // Fail-closed: verify HMAC-SHA256 tag BEFORE inspecting any index bytes.
    if (!crypto::HmacSha256Verify(hmac_key, hmac_key_len, index_data, index_len, expected_hmac,
                                  crypto::kSha256DigestBytes))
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

PkgParseStatus ParseAuthenticatedPkgIndexBody(const u8* index_data, u32 index_len, PkgIndex* out_index)
{
    if (out_index == nullptr || (index_data == nullptr && index_len > 0u))
    {
        return PkgParseStatus::InvalidArgs;
    }
    ZeroPkgIndex(out_index);
    const char* text = reinterpret_cast<const char*>(index_data);
    usize off = 0u;
    const usize total = static_cast<usize>(index_len);
    while (off < total)
    {
        usize end = off;
        while (end < total && text[end] != '\n')
        {
            if (text[end] == '\0')
            {
                ZeroPkgIndex(out_index);
                return PkgParseStatus::MalformedLine;
            }
            ++end;
        }
        usize line_len = end - off;
        if (line_len > 0u && text[off + line_len - 1u] == '\r')
        {
            --line_len;
        }
        const PkgParseStatus st = ParsePkgLine(text + off, line_len, out_index);
        if (st != PkgParseStatus::Ok)
        {
            ZeroPkgIndex(out_index);
            return st;
        }
        off = (end < total) ? (end + 1u) : total;
    }
    return PkgParseStatus::Ok;
}

PkgParseStatus ParseSignedPkgIndexEnvelope(const u8* envelope_data, u32 envelope_len, const u8* hmac_key,
                                           u32 hmac_key_len, PkgIndex* out_index)
{
    if (out_index == nullptr)
    {
        return PkgParseStatus::InvalidArgs;
    }
    ZeroPkgIndex(out_index);

    if (envelope_data == nullptr || envelope_len == 0u || hmac_key == nullptr || hmac_key_len == 0u)
    {
        return PkgParseStatus::InvalidArgs;
    }

    // Trim trailing CR/LF to find the final footer line `HMAC:<64hex>`.
    const char* text = reinterpret_cast<const char*>(envelope_data);
    usize tail = static_cast<usize>(envelope_len);
    while (tail > 0u && (text[tail - 1u] == '\n' || text[tail - 1u] == '\r'))
    {
        --tail;
    }
    usize line_start = tail;
    while (line_start > 0u && text[line_start - 1u] != '\n')
    {
        --line_start;
    }
    const usize footer_len = tail - line_start;
    if (footer_len != 69u || !StartsWith(text + line_start, footer_len, "HMAC:", 5u))
    {
        return PkgParseStatus::InvalidSignature;
    }

    u8 tag[crypto::kSha256DigestBytes] = {};
    crypto::ScopeWipe wipe_tag{tag, sizeof(tag)};
    if (!DecodeHex32(text + line_start + 5u, 64u, tag))
    {
        return PkgParseStatus::InvalidSignature;
    }

    return ParseSignedPkgIndex(envelope_data, static_cast<u32>(line_start), hmac_key, hmac_key_len, tag, out_index);
}

bool VerifyPkgPayloadDigest(const PkgEntry& entry, const u8* payload, u32 payload_len)
{
    if (!entry.valid)
    {
        return false;
    }
    if (payload == nullptr && payload_len > 0u)
    {
        return false;
    }
    if (entry.payload_size != 0u && payload_len != entry.payload_size)
    {
        return false;
    }
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(payload, payload_len, digest);
    return crypto::ConstTimeEqual(digest, entry.sha256, crypto::kSha256DigestBytes);
}

PkgPlanStatus PkgPlanInstall(const PkgIndex& index, const char* const* target_names,
                             const VersionConstraint* target_constraints, u32 target_count, PkgInstallPlan* out_plan)
{
    if (out_plan == nullptr)
    {
        return PkgPlanStatus::InvalidArgs;
    }
    ZeroInstallPlan(out_plan);

    if (!index.verified)
    {
        return PkgPlanStatus::IndexNotVerified;
    }
    if (target_names == nullptr || target_count == 0u || target_count > kMaxPkgEntries || index.count > kMaxPkgEntries)
    {
        return PkgPlanStatus::InvalidArgs;
    }

    // Iterative constraint-narrowing solver: each restart strictly clears >= 1 bit
    // from `allowed_mask`, guaranteeing termination in <= kMaxPkgEntries + 1 passes.
    u32 allowed_mask = (index.count == 32u) ? 0xFFFFFFFFu : ((1u << index.count) - 1u);

    u32 slot_name_entry[kMaxPkgEntries] = {};
    u32 slot_eligible[kMaxPkgEntries] = {};
    u32 slot_selected[kMaxPkgEntries] = {};
    u32 slot_count = 0u;

    bool converged = false;
    for (u32 pass = 0u; pass <= kMaxPkgEntries; ++pass)
    {
        slot_count = 0u;
        u32 worklist[kMaxPkgEntries] = {};
        u32 wl_head = 0u;
        u32 wl_tail = 0u;
        bool need_restart = false;

        auto apply_requirement = [&](const char* req_name, const VersionConstraint& req_vc,
                                     bool is_root) -> PkgPlanStatus
        {
            if (req_name == nullptr || req_name[0] == '\0')
            {
                return PkgPlanStatus::InvalidArgs;
            }
            const u32 all_named = MaskEntriesByName(index, req_name);
            if (all_named == 0u)
            {
                CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, req_name, LocalStrLen(req_name));
                return is_root ? PkgPlanStatus::PackageNotFound : PkgPlanStatus::MissingDependency;
            }
            const u32 matching_this = FilterMaskByConstraint(index, all_named, req_vc);
            if (matching_this == 0u)
            {
                CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, req_name, LocalStrLen(req_name));
                return is_root ? PkgPlanStatus::PackageNotFound : PkgPlanStatus::MissingDependency;
            }

            // Locate existing slot for `req_name`, if any.
            u32 slot = slot_count;
            for (u32 s = 0u; s < slot_count; ++s)
            {
                if (StrEq(index.entries[slot_name_entry[s]].name, req_name))
                {
                    slot = s;
                    break;
                }
            }

            if (slot == slot_count)
            {
                if (slot_count >= kMaxPkgEntries)
                {
                    return PkgPlanStatus::PlanOverflow;
                }
                const u32 elig = matching_this & allowed_mask;
                if (elig == 0u)
                {
                    CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, req_name, LocalStrLen(req_name));
                    return PkgPlanStatus::VersionConflict;
                }
                const u32 best = PickHighestVersionInMask(index, elig);
                slot_name_entry[slot] = best;
                slot_eligible[slot] = elig;
                slot_selected[slot] = best;
                ++slot_count;
                worklist[wl_tail++] = slot;
                return PkgPlanStatus::Ok;
            }

            const u32 narrowed = slot_eligible[slot] & matching_this;
            if (narrowed == 0u)
            {
                CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, req_name, LocalStrLen(req_name));
                return PkgPlanStatus::VersionConflict;
            }
            slot_eligible[slot] = narrowed;
            const u32 new_best = PickHighestVersionInMask(index, narrowed);
            if (new_best != slot_selected[slot])
            {
                // Ban versions of this package outside `narrowed` and restart pass cleanly.
                allowed_mask &= ~(all_named & ~narrowed);
                need_restart = true;
            }
            return PkgPlanStatus::Ok;
        };

        for (u32 t = 0u; t < target_count; ++t)
        {
            const VersionConstraint any_vc{ConstraintOp::Any, {0u, 0u, 0u}};
            const VersionConstraint vc = (target_constraints != nullptr) ? target_constraints[t] : any_vc;
            const PkgPlanStatus st = apply_requirement(target_names[t], vc, true);
            if (st != PkgPlanStatus::Ok)
            {
                return st;
            }
            if (need_restart)
            {
                break;
            }
        }

        while (!need_restart && wl_head < wl_tail)
        {
            const u32 slot = worklist[wl_head++];
            const PkgEntry& entry = index.entries[slot_selected[slot]];
            for (u32 d = 0u; d < entry.dep_count; ++d)
            {
                const PkgPlanStatus st = apply_requirement(entry.deps[d].name, entry.deps[d].constraint, false);
                if (st != PkgPlanStatus::Ok)
                {
                    return st;
                }
                if (need_restart)
                {
                    break;
                }
            }
        }

        if (!need_restart)
        {
            converged = true;
            break;
        }
    }

    if (!converged)
    {
        return PkgPlanStatus::VersionConflict;
    }

    // Check explicit `conflict=` declarations across all selected packages.
    for (u32 a = 0u; a < slot_count; ++a)
    {
        const PkgEntry& ea = index.entries[slot_selected[a]];
        for (u32 c = 0u; c < ea.conflict_count; ++c)
        {
            for (u32 b = 0u; b < slot_count; ++b)
            {
                if (b == a)
                {
                    continue;
                }
                const PkgEntry& eb = index.entries[slot_selected[b]];
                if (StrEq(eb.name, ea.conflicts[c].name) && SatisfiesConstraint(eb.version, ea.conflicts[c].constraint))
                {
                    CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, eb.name, LocalStrLen(eb.name));
                    return PkgPlanStatus::PackageConflict;
                }
            }
        }
    }

    // Build dependency adjacency bitmasks (edge dep -> dependent) and compute in-degrees.
    // `dep_mask[u]` has bit `v` set iff slot `u` directly depends on slot `v`.
    u32 dep_mask[kMaxPkgEntries] = {};
    u32 in_degree[kMaxPkgEntries] = {};
    for (u32 u = 0u; u < slot_count; ++u)
    {
        const PkgEntry& eu = index.entries[slot_selected[u]];
        for (u32 d = 0u; d < eu.dep_count; ++d)
        {
            for (u32 v = 0u; v < slot_count; ++v)
            {
                if (StrEq(index.entries[slot_selected[v]].name, eu.deps[d].name))
                {
                    if ((dep_mask[u] & (1u << v)) == 0u)
                    {
                        dep_mask[u] |= (1u << v);
                        ++in_degree[u];
                    }
                    break;
                }
            }
        }
    }

    // Deterministic Kahn topological sort (dependencies before dependents; ties broken by (name, version)).
    u8 emitted[kMaxPkgEntries] = {};
    for (u32 step = 0u; step < slot_count; ++step)
    {
        u32 best_slot = kMaxPkgEntries;
        for (u32 u = 0u; u < slot_count; ++u)
        {
            if (emitted[u] != 0u || in_degree[u] != 0u)
            {
                continue;
            }
            if (best_slot == kMaxPkgEntries ||
                EntryLessDeterministic(index.entries[slot_selected[u]], index.entries[slot_selected[best_slot]]))
            {
                best_slot = u;
            }
        }

        if (best_slot == kMaxPkgEntries)
        {
            // Remaining unemitted nodes participate in or are blocked by a dependency cycle.
            for (u32 u = 0u; u < slot_count; ++u)
            {
                if (emitted[u] == 0u)
                {
                    const char* nm = index.entries[slot_selected[u]].name;
                    CopyNameZeroPad(out_plan->error_pkg, kMaxPkgNameLen, nm, LocalStrLen(nm));
                    break;
                }
            }
            out_plan->count = 0u;
            return PkgPlanStatus::DependencyCycle;
        }

        emitted[best_slot] = 1u;
        out_plan->indices[out_plan->count++] = slot_selected[best_slot];

        for (u32 w = 0u; w < slot_count; ++w)
        {
            if (emitted[w] == 0u && (dep_mask[w] & (1u << best_slot)) != 0u)
            {
                --in_degree[w];
            }
        }
    }

    return PkgPlanStatus::Ok;
}

PkgPlanStatus PkgPlanInstallSingle(const PkgIndex& index, const char* target_name, PkgInstallPlan* out_plan)
{
    if (target_name == nullptr)
    {
        if (out_plan != nullptr)
        {
            ZeroInstallPlan(out_plan);
        }
        return PkgPlanStatus::InvalidArgs;
    }
    const char* names[1] = {target_name};
    return PkgPlanInstall(index, names, nullptr, 1u, out_plan);
}

} // namespace duetos::fs::pkg
