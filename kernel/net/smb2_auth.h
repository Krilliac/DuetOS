#pragma once

#include "util/types.h"

/*
 * DuetOS — SMB2/SMB3 Authentication Primitives (RFC 1320 MD4, RFC 1321 MD5,
 * RFC 2104 HMAC-MD5, MS-NLMP NTLMv2, and RFC 4178 SPNEGO GSS/NTLMSSP).
 *
 * Pure freestanding C++23 with zero heap allocation and deterministic stack
 * bounds (< 4 KiB per frame). All intermediate secret material (MD4/MD5 blocks,
 * HMAC pads, NT hashes, session keys, RC4 state) is scrubbed via
 * `duetos::crypto::ScopeWipe`.
 */

namespace duetos::net::smb2
{

inline constexpr u32 kMd4DigestBytes = 16u;
inline constexpr u32 kMd4BlockBytes = 64u;
inline constexpr u32 kMd5DigestBytes = 16u;
inline constexpr u32 kMd5BlockBytes = 64u;
inline constexpr u32 kNtlmChallengeBytes = 8u;
inline constexpr u32 kNtlmSessionKeyBytes = 16u;
inline constexpr u32 kNtlmMicBytes = 16u;
inline constexpr u32 kNtlmMaxTargetInfoBytes = 512u;
inline constexpr u32 kNtlmMaxNameChars = 64u;

// ---------------------------------------------------------------------------
// RFC 1320 MD4
// ---------------------------------------------------------------------------

struct Md4Ctx
{
    u32 state[4];
    u64 bit_len;
    u32 buffered;
    u8 block[kMd4BlockBytes];
};

void Md4Init(Md4Ctx& ctx);
void Md4Update(Md4Ctx& ctx, const u8* data, usize len);
void Md4Final(Md4Ctx& ctx, u8 out[kMd4DigestBytes]);
void Md4Hash(const u8* data, usize len, u8 out[kMd4DigestBytes]);

// ---------------------------------------------------------------------------
// RFC 1321 MD5 & RFC 2104 HMAC-MD5
// ---------------------------------------------------------------------------

struct Md5Ctx
{
    u32 state[4];
    u64 bit_len;
    u32 buffered;
    u8 block[kMd5BlockBytes];
};

void Md5Init(Md5Ctx& ctx);
void Md5Update(Md5Ctx& ctx, const u8* data, usize len);
void Md5Final(Md5Ctx& ctx, u8 out[kMd5DigestBytes]);
void Md5Hash(const u8* data, usize len, u8 out[kMd5DigestBytes]);

struct HmacMd5Ctx
{
    Md5Ctx inner;
    u8 opad[kMd5BlockBytes];
};

void HmacMd5Init(HmacMd5Ctx& ctx, const u8* key, usize key_len);
void HmacMd5Update(HmacMd5Ctx& ctx, const u8* data, usize len);
void HmacMd5Final(HmacMd5Ctx& ctx, u8 out[kMd5DigestBytes]);
void HmacMd5(const u8* key, usize key_len, const u8* data, usize data_len, u8 out[kMd5DigestBytes]);

// ---------------------------------------------------------------------------
// MS-NLMP Constants & Flags
// ---------------------------------------------------------------------------

inline constexpr u32 kNtlmMsgNegotiate = 1u;
inline constexpr u32 kNtlmMsgChallenge = 2u;
inline constexpr u32 kNtlmMsgAuthenticate = 3u;

inline constexpr u32 kNtlmFlagUnicode = 0x00000001u;
inline constexpr u32 kNtlmFlagOem = 0x00000002u;
inline constexpr u32 kNtlmFlagRequestTarget = 0x00000004u;
inline constexpr u32 kNtlmFlagSign = 0x00000010u;
inline constexpr u32 kNtlmFlagSeal = 0x00000020u;
inline constexpr u32 kNtlmFlagNtlm = 0x00000200u;
inline constexpr u32 kNtlmFlagAlwaysSign = 0x00008000u;
inline constexpr u32 kNtlmFlagTargetTypeDomain = 0x00010000u;
inline constexpr u32 kNtlmFlagTargetTypeServer = 0x00020000u;
inline constexpr u32 kNtlmFlagExtendedSessionSecurity = 0x00080000u;
inline constexpr u32 kNtlmFlagTargetInfo = 0x00800000u;
inline constexpr u32 kNtlmFlagVersion = 0x02000000u;
inline constexpr u32 kNtlmFlag128 = 0x20000000u;
inline constexpr u32 kNtlmFlagKeyExch = 0x40000000u;
inline constexpr u32 kNtlmFlag56 = 0x80000000u;

inline constexpr u32 kNtlmDefaultClientFlags =
    kNtlmFlagUnicode | kNtlmFlagRequestTarget | kNtlmFlagNtlm | kNtlmFlagAlwaysSign | kNtlmFlagExtendedSessionSecurity |
    kNtlmFlagTargetInfo | kNtlmFlagVersion | kNtlmFlag128 | kNtlmFlagKeyExch | kNtlmFlag56;

// MS-NLMP §2.2.2.1 AV_PAIR identifiers.
inline constexpr u16 kMsvAvEOL = 0x0000u;
inline constexpr u16 kMsvAvNbComputerName = 0x0001u;
inline constexpr u16 kMsvAvNbDomainName = 0x0002u;
inline constexpr u16 kMsvAvDnsComputerName = 0x0003u;
inline constexpr u16 kMsvAvDnsDomainName = 0x0004u;
inline constexpr u16 kMsvAvDnsTreeName = 0x0005u;
inline constexpr u16 kMsvAvFlags = 0x0006u;
inline constexpr u16 kMsvAvTimestamp = 0x0007u;
inline constexpr u16 kMsvAvSingleHost = 0x0008u;
inline constexpr u16 kMsvAvTargetName = 0x0009u;
inline constexpr u16 kMsvAvChannelBindings = 0x000Au;

inline constexpr u32 kMsvAvFlagMicProvided = 0x00000002u;

// ---------------------------------------------------------------------------
// UTF-16LE ASCII Helpers
// ---------------------------------------------------------------------------

bool AsciiToUtf16Le(const char* src, usize src_len, bool uppercase, u8* out, usize out_cap, usize* out_len);
bool Utf16LeToAscii(const u8* src, usize src_len, char* out, usize out_cap, usize* out_len);

// ---------------------------------------------------------------------------
// MS-NLMP NTLMv2 Core Functions
// ---------------------------------------------------------------------------

/// Compute NTOWFv2 = HMAC_MD5(MD4(password_utf16le), UNICODE(UPPER(username)) || UNICODE(domain)).
bool Ntlmv2Hash(const u8* password_utf16le, usize password_utf16le_len, const char* username, const char* domain,
                u8 out_key[kMd5DigestBytes]);

/// Convenience wrapper accepting an ASCII password (converted to UTF-16LE and wiped via ScopeWipe).
bool Ntlmv2HashAscii(const char* password, const char* username, const char* domain, u8 out_key[kMd5DigestBytes]);

/// Compute NTLMv2 NTProofStr, full NTChallengeResponse (NTProofStr || temp blob),
/// and SessionBaseKey = HMAC_MD5(response_key_nt, NTProofStr) per MS-NLMP §3.3.2.
bool NtlmComputeProofv2(const u8 response_key_nt[kMd5DigestBytes], const u8 server_challenge[kNtlmChallengeBytes],
                        const u8 client_challenge[kNtlmChallengeBytes], u64 timestamp, const u8* target_info,
                        usize target_info_len, u8 out_nt_proof[kMd5DigestBytes],
                        u8 out_session_base_key[kMd5DigestBytes], u8* out_nt_response, usize out_nt_response_cap,
                        usize* out_nt_response_len);

/// Compute LMv2 challenge response (24 bytes: HMAC_MD5(response_key, server_chal || client_chal) || client_chal).
void NtlmComputeLmv2Response(const u8 response_key[kMd5DigestBytes], const u8 server_challenge[kNtlmChallengeBytes],
                             const u8 client_challenge[kNtlmChallengeBytes], u8 out_lm_response[24]);

// ---------------------------------------------------------------------------
// NTLMSSP Message Codecs (Type 1 Negotiate / Type 2 Challenge / Type 3 Auth)
// ---------------------------------------------------------------------------

struct NtlmChallengeInfo
{
    u32 negotiate_flags = 0;
    u8 server_challenge[kNtlmChallengeBytes] = {};
    char target_name[kNtlmMaxNameChars] = {};
    char nb_domain_name[kNtlmMaxNameChars] = {};
    char nb_computer_name[kNtlmMaxNameChars] = {};
    char dns_domain_name[kNtlmMaxNameChars] = {};
    char dns_computer_name[kNtlmMaxNameChars] = {};
    u64 timestamp = 0;
    bool has_timestamp = false;
    u32 av_flags = 0;
    bool has_av_flags = false;
    u8 raw_target_info[kNtlmMaxTargetInfoBytes] = {};
    u16 raw_target_info_len = 0;
};

struct NtlmAuthParams
{
    const char* username = nullptr;
    const char* domain = nullptr;
    const char* workstation = "DUETOS";
    const char* password = nullptr;
    const u8* password_utf16le = nullptr;
    usize password_utf16le_len = 0;
    u8 client_challenge[kNtlmChallengeBytes] = {};
    u64 fallback_timestamp = 0;
    const u8* negotiate_msg = nullptr;
    usize negotiate_msg_len = 0;
    const u8* challenge_msg = nullptr;
    usize challenge_msg_len = 0;
    bool enable_key_exch = false;
    u8 random_session_key[kNtlmSessionKeyBytes] = {};
};

struct NtlmAuthResult
{
    u8 session_base_key[kNtlmSessionKeyBytes] = {};
    u8 exported_session_key[kNtlmSessionKeyBytes] = {};
    u8 nt_proof_str[kMd5DigestBytes] = {};
    u8 mic[kNtlmMicBytes] = {};
    bool has_mic = false;
};

/// Build NTLMSSP NEGOTIATE_MESSAGE (Type 1).
bool NtlmBuildNegotiate(u32 flags, u8* out, usize out_cap, usize* out_len);

/// Parse NTLMSSP CHALLENGE_MESSAGE (Type 2) with strict bounds / overflow validation.
bool NtlmParseChallenge(const u8* msg, usize msg_len, NtlmChallengeInfo* out);

/// Build NTLMSSP AUTHENTICATE_MESSAGE (Type 3), deriving SessionBaseKey, ExportedSessionKey,
/// and MIC (when server supplied MsvAvTimestamp and negotiate/challenge buffers are provided).
bool NtlmBuildAuthenticate(const NtlmChallengeInfo& challenge, const NtlmAuthParams& params, u8* out, usize out_cap,
                           usize* out_len, NtlmAuthResult* out_result);

/// Build a synthetic NTLMSSP CHALLENGE_MESSAGE (Type 2) — used by loopback server / tests.
bool NtlmBuildChallenge(u32 flags, const u8 server_challenge[kNtlmChallengeBytes], const char* nb_domain,
                        const char* nb_computer, u64 timestamp, bool include_timestamp, u8* out, usize out_cap,
                        usize* out_len);

// ---------------------------------------------------------------------------
// SPNEGO GSS-API / NTLMSSP Token Wrapping (RFC 2743 / RFC 4178)
// ---------------------------------------------------------------------------

inline constexpr u8 kSpnegoAcceptCompleted = 0u;
inline constexpr u8 kSpnegoAcceptIncomplete = 1u;
inline constexpr u8 kSpnegoReject = 2u;

/// Wrap a raw NTLMSSP Type 1 token inside GSS-API InitialContextToken + SPNEGO negTokenInit.
bool SpnegoWrapNegTokenInit(const u8* ntlm_token, usize ntlm_len, u8* out, usize out_cap, usize* out_len);

/// Wrap a raw NTLMSSP Type 3 (or Type 2) token inside SPNEGO negTokenResp.
bool SpnegoWrapNegTokenResp(const u8* ntlm_token, usize ntlm_len, bool include_state, u8 neg_state,
                            bool include_supported_mech, u8* out, usize out_cap, usize* out_len);

/// Unwrap raw NTLMSSP, GSS-API negTokenInit, or SPNEGO negTokenResp.
/// Sets `*out_ntlm` to a slice inside `spnego` (or nullptr if absent, e.g. final accept-completed).
bool SpnegoUnwrapToken(const u8* spnego, usize spnego_len, const u8** out_ntlm, usize* out_ntlm_len,
                       u8* out_neg_state = nullptr, bool* out_has_state = nullptr);

} // namespace duetos::net::smb2
