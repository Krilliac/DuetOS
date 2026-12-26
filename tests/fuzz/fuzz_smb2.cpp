// DuetOS - SMB2/SMB3 client response decoder + NTLMSSP CHALLENGE fuzz harness.
//
// kernel/net/smb2.cpp and smb2_auth.cpp parse every byte a file server
// sends; mounting a share from the shell (smb2_tcp.cpp) puts them in front
// of whatever answers at that address, before and after the login.
//
// Input byte 0 selects the entry point (mode = b % 10); p = data + 1:
//   0 Smb2DecodeHeader + Smb2DecodeNetbiosHeader
//   1 Smb2DecodeNegotiateResponse
//   2 Smb2DecodeSessionSetupResponse (security blob dereferenced)
//   3 Smb2DecodeCreateResponse + Smb2DecodeTreeConnectResponse
//   4 Smb2DecodeReadResponse (data slice dereferenced)
//   5 Smb2DecodeQueryDirResponse; the returned slice is walked
//   6 Smb2DecodeQueryInfoResponse + Smb2DecodeWriteResponse
//   7 Smb2ParseFileIdBothDirInfo on the raw bytes
//   8 SpnegoUnwrapToken -> NtlmParseChallenge, and NtlmParseChallenge raw
//   9 transport drive: an Smb2Client over a SliceStream issues one public
//     request whose responses are the fuzz stream, reaching
//     RecvSmb2Packet's NetBIOS framing, interim / oplock-break skipping,
//     AsyncId matching and (optionally) the signature gate. With signing
//     on (flags bit 0), flags bit 3 signs every packet of the stream with
//     the session's fixed key first, as the real server would: the code
//     behind a verified signature is otherwise out of a fuzzer's reach.
//
// Every (pointer, length) a decoder returns must lie inside the packet
// and is read byte by byte; inputs are exact-size heap copies so a 1-byte
// over-read hits the ASan redzone.
// Seeds: seeds/gen_smb2_seeds.py. Mutation proof: loosening the
// `name_len > (buf_len - pos - kFixedEntryBytes)` bound in
// Smb2ParseFileIdBothDirInfo gives an ASan out-of-bounds read.

#include "fuzz_input.h"

#include "debug/probes.h"
#include "net/smb2.h"
#include "net/smb2_auth.h"
#include "net/smb2_sign.h"

#include <cstddef>
#include <cstdint>
#include <vector>

using namespace duetos;
using namespace duetos::net::smb2;

namespace duetos::debug
{
// Smb2SelfTest (linked, never called here) fires a probe on failure.
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

void TouchSlice(const u8* s, usize len, const u8* base, usize base_len)
{
    if (len == 0)
        return;
    FUZZ_ASSERT(s != nullptr && s >= base && len <= base_len && static_cast<usize>(s - base) <= base_len - len);
    fuzzin::Touch(s, len);
}

struct DirCtx
{
    u32 entries;
};

bool OnDirEntry(const Smb2DirEntry& e, void* cookie)
{
    auto* c = static_cast<DirCtx*>(cookie);
    FUZZ_ASSERT(strnlen(e.name, sizeof e.name) < sizeof e.name);
    fuzzin::Touch(e.name, std::strlen(e.name));
    ++c->entries;
    return c->entries < 4096u;
}

void WalkDir(const u8* buf, usize len)
{
    DirCtx ctx{0};
    u32 parsed = 0;
    (void)Smb2ParseFileIdBothDirInfo(buf, len, &OnDirEntry, &ctx, &parsed);
    FUZZ_ASSERT(ctx.entries <= 4096u);
}

void FuzzChallenge(const u8* p, usize n)
{
    static NtlmChallengeInfo ch;
    ch = NtlmChallengeInfo{};
    if (NtlmParseChallenge(p, n, &ch))
    {
        FUZZ_ASSERT(ch.raw_target_info_len <= kNtlmMaxTargetInfoBytes);
        FUZZ_ASSERT(strnlen(ch.target_name, sizeof ch.target_name) < sizeof ch.target_name);
        fuzzin::Touch(ch.raw_target_info, ch.raw_target_info_len);
    }
    const u8* tok = nullptr;
    usize tok_len = 0;
    if (SpnegoUnwrapToken(p, n, &tok, &tok_len))
    {
        if (tok != nullptr)
        {
            TouchSlice(tok, tok_len, p, n);
            ch = NtlmChallengeInfo{};
            (void)NtlmParseChallenge(tok, tok_len, &ch);
        }
    }
}

// Sign every whole SMB2 packet of a NetBIOS-framed stream in place.
void SignStream(std::vector<u8>* v, const Smb2Client& client)
{
    usize off = 0;
    u32 len = 0;
    while (v->size() - off > kSmb2NetbiosHeaderBytes && Smb2DecodeNetbiosHeader(v->data() + off, &len))
    {
        off += kSmb2NetbiosHeaderBytes;
        if (len > v->size() - off)
            return;
        (void)Smb2SignPacket(client.signing_alg, client.signing_key, v->data() + off, len, &client.signing_cmac);
        off += len;
    }
}

void FuzzTransport(const u8* p, usize n)
{
    fuzzin::Cursor cur{p, n};
    const u8 flags = cur.U8();
    const u8 alg = cur.U8();
    fuzzin::SliceStream s{};
    for (u32 i = 0; i < 4; ++i)
        s.sched[i] = cur.U8();
    std::vector<u8> stream(cur.p, cur.p + cur.n);
    s.p = stream.data();
    s.n = stream.size();
    s.fail_at = -1;

    static const u16 kDialects[4] = {kDialectSmb210, kDialectSmb300, kDialectSmb302, kDialectSmb311};
    static const u8 kKey[kSmb2SigningKeyBytes] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                                  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
    static Smb2Client client;
    Smb2Transport t{};
    t.read = &fuzzin::SliceRead;
    t.write = &fuzzin::SinkWrite;
    t.ctx = &s;
    Smb2ClientInit(&client, t);
    client.negotiated = true;
    client.authenticated = true;
    client.tree_connected = true;
    client.dialect = kDialects[(flags >> 4) & 3u];
    client.session_id = 0x1122334455667788ULL;
    client.tree_id = 1u;
    client.next_message_id = 4u;
    if ((flags & 1u) != 0)
    {
        for (u32 i = 0; i < kSmb2SigningKeyBytes; ++i)
            client.signing_key[i] = kKey[i];
        client.signing_alg = (alg % 3u) == 0   ? Smb2SigningAlg::kNone
                             : (alg % 3u) == 1 ? Smb2SigningAlg::kHmacSha256
                                               : Smb2SigningAlg::kAesCmac;
        if (client.signing_alg == Smb2SigningAlg::kAesCmac)
            duetos::crypto::AesCmac128Init(client.signing_cmac, client.signing_key);
        client.signing_active = true;
        if ((flags & 8u) != 0)
            SignStream(&stream, client);
    }

    Smb2FileId fid{0x11u, 0x22u};
    switch ((flags >> 1) & 3u)
    {
    case 0:
    {
        client.negotiated = false;
        client.authenticated = false;
        client.tree_connected = false;
        client.signing_active = false;
        (void)Smb2Negotiate(&client);
        break;
    }
    case 1:
    {
        static const Smb2Credentials kCreds = {"user", "DOM", "password"};
        client.authenticated = false;
        client.tree_connected = false;
        (void)Smb2SessionSetupNtlmv2(&client, kCreds);
        break;
    }
    case 2:
    {
        DirCtx ctx{0};
        u32 count = 0;
        (void)Smb2QueryDirectory(&client, fid, "*", true, &OnDirEntry, &ctx, &count);
        break;
    }
    default:
    {
        static u8 out[512];
        u32 got = 0;
        if (Smb2Read(&client, fid, 0, out, sizeof out, &got))
            FUZZ_ASSERT(got <= sizeof out);
        break;
    }
    }
    FUZZ_ASSERT(s.pos <= s.n);
    Smb2ClientWipeKeys(&client);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1 || size > 65544u)
        return 0;
    const u8 mode = static_cast<u8>(data[0] % 10u);
    // Exact-size heap copy so a 1-byte over-read hits the ASan redzone.
    std::vector<u8> body(data + 1, data + size);
    const u8* p = body.empty() ? nullptr : body.data();
    const usize n = body.size();

    switch (mode)
    {
    case 0:
    {
        if (n >= kSmb2NetbiosHeaderBytes)
        {
            u32 payload_len = 0;
            (void)Smb2DecodeNetbiosHeader(p, &payload_len);
        }
        Smb2Header h{};
        (void)Smb2DecodeHeader(p, n, &h);
        break;
    }
    case 1:
    {
        Smb2NegotiateResult r{};
        (void)Smb2DecodeNegotiateResponse(p, n, &r);
        break;
    }
    case 2:
    {
        u16 flags = 0;
        const u8* sec = nullptr;
        usize sec_len = 0;
        if (Smb2DecodeSessionSetupResponse(p, n, &flags, &sec, &sec_len))
            TouchSlice(sec, sec_len, p, n);
        break;
    }
    case 3:
    {
        Smb2CreateResult cr{};
        (void)Smb2DecodeCreateResponse(p, n, &cr);
        u8 share_type = 0;
        u32 share_flags = 0;
        u32 caps = 0;
        u32 access = 0;
        (void)Smb2DecodeTreeConnectResponse(p, n, &share_type, &share_flags, &caps, &access);
        break;
    }
    case 4:
    {
        const u8* d = nullptr;
        usize len = 0;
        if (Smb2DecodeReadResponse(p, n, &d, &len))
            TouchSlice(d, len, p, n);
        break;
    }
    case 5:
    {
        const u8* d = nullptr;
        usize len = 0;
        if (Smb2DecodeQueryDirResponse(p, n, &d, &len))
        {
            TouchSlice(d, len, p, n);
            WalkDir(d, len);
        }
        break;
    }
    case 6:
    {
        const u8* d = nullptr;
        usize len = 0;
        if (Smb2DecodeQueryInfoResponse(p, n, &d, &len))
            TouchSlice(d, len, p, n);
        u32 written = 0;
        (void)Smb2DecodeWriteResponse(p, n, &written);
        break;
    }
    case 7:
        WalkDir(p, n);
        break;
    case 8:
        FuzzChallenge(p, n);
        break;
    default:
        FuzzTransport(p, n);
        break;
    }
    return 0;
}
