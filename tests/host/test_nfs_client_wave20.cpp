// tests/host/test_nfs_client_wave20.cpp
//
// Wave 20 host regression test suite covering ONC-RPC v2 (RFC 5531) / XDR
// (RFC 4506) + NFSv3 (RFC 1813) + MOUNT v3 client protocol, strict bounds &
// padding rejection, Record Marking (single + multi-fragment + unframed),
// AUTH_NONE & AUTH_SYS, full loopback CRUD & READDIRPLUS pagination,
// bounded NFS mount registry & read-only gating, hostile/truncated PDUs,
// and `NfsSelfTest()`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/nfs.h"

#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::net::nfs;

void StoreBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

// Canned transport for deterministic hostile/edge-case PDU injection.
struct CannedTransport
{
    std::vector<u8> tx_bytes;
    std::vector<u8> rx_bytes;
    usize rx_pos = 0u;

    void Clear()
    {
        tx_bytes.clear();
        rx_bytes.clear();
        rx_pos = 0u;
    }

    void QueueRaw(const u8* data, usize len) { rx_bytes.insert(rx_bytes.end(), data, data + len); }

    void QueueRecordFragment(const u8* data, usize len, bool last_frag)
    {
        u8 rm[kRpcRecordMarkBytes] = {};
        const u32 word = (last_frag ? kRpcRecordLastFragBit : 0u) | (static_cast<u32>(len) & kRpcRecordLenMask);
        StoreBe32(rm, word);
        QueueRaw(rm, sizeof(rm));
        if (len > 0u && data != nullptr)
        {
            QueueRaw(data, len);
        }
    }

    void QueueSingleRecord(const std::vector<u8>& msg) { QueueRecordFragment(msg.data(), msg.size(), true); }

    static i64 ReadFn(void* ctx, u8* buf, u32 len)
    {
        auto* self = static_cast<CannedTransport*>(ctx);
        if (self->rx_pos >= self->rx_bytes.size())
        {
            return 0;
        }
        const usize avail = self->rx_bytes.size() - self->rx_pos;
        const usize take = (static_cast<usize>(len) < avail) ? static_cast<usize>(len) : avail;
        std::memcpy(buf, self->rx_bytes.data() + self->rx_pos, take);
        self->rx_pos += take;
        return static_cast<i64>(take);
    }

    static i64 WriteFn(void* ctx, const u8* buf, u32 len)
    {
        auto* self = static_cast<CannedTransport*>(ctx);
        self->tx_bytes.insert(self->tx_bytes.end(), buf, buf + len);
        return static_cast<i64>(len);
    }

    NfsTransport Make() { return NfsTransport{&ReadFn, &WriteFn, this}; }
};

std::vector<u8> BuildAcceptedReplyHeader(u32 xid, u32 accept_stat)
{
    std::vector<u8> out(64u, 0u);
    XdrWriter w{};
    XdrWriterInit(&w, out.data(), out.size());
    EXPECT_TRUE(XdrEncodeU32(&w, xid));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcMsgReply));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcReplyAccepted));
    EXPECT_TRUE(RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u));
    EXPECT_TRUE(XdrEncodeU32(&w, accept_stat));
    out.resize(w.pos);
    return out;
}

std::vector<u8> BuildDeniedReply(u32 xid, u32 reject_stat, u32 detail_a, u32 detail_b, bool two_details)
{
    std::vector<u8> out(64u, 0u);
    XdrWriter w{};
    XdrWriterInit(&w, out.data(), out.size());
    EXPECT_TRUE(XdrEncodeU32(&w, xid));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcMsgReply));
    EXPECT_TRUE(XdrEncodeU32(&w, kRpcReplyDenied));
    EXPECT_TRUE(XdrEncodeU32(&w, reject_stat));
    EXPECT_TRUE(XdrEncodeU32(&w, detail_a));
    if (two_details)
    {
        EXPECT_TRUE(XdrEncodeU32(&w, detail_b));
    }
    out.resize(w.pos);
    return out;
}

NfsFileHandle MakeTestFh()
{
    NfsFileHandle fh{};
    fh.len = 8u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        fh.data[i] = static_cast<u8>(0xA0u + i);
    }
    return fh;
}

// ===========================================================================
// 1. XDR (RFC 4506) Codec, Padding, Bounds, and Overflow Hardening
// ===========================================================================
void TestXdrCodecAndBounds()
{
    u8 buf[256] = {};
    XdrWriter w{};
    XdrWriterInit(&w, buf, sizeof(buf));

    const i32 min_i32 = -2147483647 - 1;
    const i64 neg_i64 = -0x0102030405060708LL;
    const u8 fix5[5] = {0x11u, 0x22u, 0x33u, 0x44u, 0x55u};
    const u8 var3[3] = {0xAAu, 0xBBu, 0xCCu};

    EXPECT_TRUE(XdrEncodeU32(&w, 0xDEADBEEFu));
    EXPECT_TRUE(XdrEncodeI32(&w, min_i32));
    EXPECT_TRUE(XdrEncodeU64(&w, 0x0123456789ABCDEFULL));
    EXPECT_TRUE(XdrEncodeI64(&w, neg_i64));
    EXPECT_TRUE(XdrEncodeBool(&w, false));
    EXPECT_TRUE(XdrEncodeBool(&w, true));
    const usize fix5_off = w.pos;
    EXPECT_TRUE(XdrEncodeFixedOpaque(&w, fix5, sizeof(fix5)));
    EXPECT_EQ(w.pos - fix5_off, 8u);
    EXPECT_EQ(buf[fix5_off + 5u], 0u);
    EXPECT_EQ(buf[fix5_off + 6u], 0u);
    EXPECT_EQ(buf[fix5_off + 7u], 0u);

    const usize var3_off = w.pos;
    EXPECT_TRUE(XdrEncodeOpaque(&w, var3, sizeof(var3), 16u));
    EXPECT_EQ(w.pos - var3_off, 8u);
    EXPECT_EQ(buf[var3_off + 7u], 0u);

    const usize str_off = w.pos;
    EXPECT_TRUE(XdrEncodeString(&w, "nfs3!", 32u));
    EXPECT_EQ(w.pos - str_off, 12u); // 4 len + 5 chars + 3 pad
    EXPECT_EQ(buf[str_off + 9u], 0u);
    EXPECT_EQ(buf[str_off + 10u], 0u);
    EXPECT_EQ(buf[str_off + 11u], 0u);

    EXPECT_TRUE(XdrEncodeString(&w, "", 32u));

    XdrReader r{};
    XdrReaderInit(&r, buf, w.pos);
    u32 u = 0u;
    i32 iv = 0;
    u64 u6 = 0u;
    i64 i6 = 0;
    bool b0 = true;
    bool b1 = false;
    u8 fix5_out[5] = {};
    u8 var3_out[8] = {};
    u32 var3_len = 0u;
    char s1[16] = {};
    u32 s1_len = 0u;
    char s2[16] = {};
    u32 s2_len = 99u;

    EXPECT_TRUE(XdrDecodeU32(&r, &u));
    EXPECT_EQ(u, 0xDEADBEEFu);
    EXPECT_TRUE(XdrDecodeI32(&r, &iv));
    EXPECT_EQ(iv, min_i32);
    EXPECT_TRUE(XdrDecodeU64(&r, &u6));
    EXPECT_EQ(u6, 0x0123456789ABCDEFULL);
    EXPECT_TRUE(XdrDecodeI64(&r, &i6));
    EXPECT_EQ(i6, neg_i64);
    EXPECT_TRUE(XdrDecodeBool(&r, &b0));
    EXPECT_FALSE(b0);
    EXPECT_TRUE(XdrDecodeBool(&r, &b1));
    EXPECT_TRUE(b1);
    EXPECT_TRUE(XdrDecodeFixedOpaque(&r, fix5_out, sizeof(fix5_out)));
    EXPECT_TRUE(BytesEq(fix5_out, fix5, sizeof(fix5)));
    EXPECT_TRUE(XdrDecodeOpaqueCopy(&r, var3_out, sizeof(var3_out), 16u, &var3_len));
    EXPECT_EQ(var3_len, 3u);
    EXPECT_TRUE(BytesEq(var3_out, var3, 3u));
    EXPECT_TRUE(XdrDecodeString(&r, s1, sizeof(s1), 32u, &s1_len));
    EXPECT_EQ(s1_len, 5u);
    EXPECT_STREQ(s1, "nfs3!");
    EXPECT_TRUE(XdrDecodeString(&r, s2, sizeof(s2), 32u, &s2_len));
    EXPECT_EQ(s2_len, 0u);
    EXPECT_STREQ(s2, "");
    EXPECT_EQ(XdrReaderRemaining(&r), 0u);

    // Reject non-boolean values (2 and 0xFFFFFFFF) without advancing pos.
    {
        u8 bad_bool[4] = {};
        StoreBe32(bad_bool, 2u);
        XdrReaderInit(&r, bad_bool, sizeof(bad_bool));
        bool bv = false;
        EXPECT_FALSE(XdrDecodeBool(&r, &bv));
        EXPECT_EQ(r.pos, 0u);

        StoreBe32(bad_bool, 0xFFFFFFFFu);
        XdrReaderInit(&r, bad_bool, sizeof(bad_bool));
        EXPECT_FALSE(XdrDecodeBool(&r, &bv));
        EXPECT_EQ(r.pos, 0u);
    }

    // Reject non-zero padding in fixed opaque, variable opaque, and strings.
    {
        u8 bad_pad[8] = {0u, 0u, 0u, 3u, 'a', 'b', 'c', 0x01u};
        XdrReaderInit(&r, bad_pad, sizeof(bad_pad));
        const u8* view = nullptr;
        u32 vlen = 0u;
        EXPECT_FALSE(XdrDecodeOpaqueView(&r, 16u, &view, &vlen));
        EXPECT_EQ(r.pos, 0u);

        char str_out[16] = {};
        EXPECT_FALSE(XdrDecodeString(&r, str_out, sizeof(str_out), 16u));
        EXPECT_EQ(r.pos, 0u);

        u8 bad_fix[4] = {0xAAu, 0xBBu, 0x00u, 0xFFu};
        XdrReaderInit(&r, bad_fix, sizeof(bad_fix));
        u8 dst[2] = {};
        EXPECT_FALSE(XdrDecodeFixedOpaque(&r, dst, 2u));
        EXPECT_EQ(r.pos, 0u);
    }

    // Reject embedded NUL inside XDR string.
    {
        u8 nul_str[8] = {0u, 0u, 0u, 3u, 'a', 0u, 'b', 0u};
        XdrReaderInit(&r, nul_str, sizeof(nul_str));
        char str_out[16] = {};
        EXPECT_FALSE(XdrDecodeString(&r, str_out, sizeof(str_out), 16u));
        EXPECT_EQ(r.pos, 0u);
    }

    // Reject integer overflow / wrap-around opaque lengths (0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFC, 0x80000000).
    {
        const u32 hostile_lens[4] = {0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFCu, 0x80000000u};
        for (u32 hlen : hostile_lens)
        {
            u8 hostile[12] = {};
            StoreBe32(hostile, hlen);
            XdrReaderInit(&r, hostile, sizeof(hostile));
            const u8* view = nullptr;
            u32 vlen = 0u;
            EXPECT_FALSE(XdrDecodeOpaqueView(&r, 0xFFFFFFFFu, &view, &vlen));
            EXPECT_EQ(r.pos, 0u);
        }
    }

    // Reject max_len and output buffer capacity overflows.
    {
        u8 ok_str[12] = {0u, 0u, 0u, 5u, 'h', 'e', 'l', 'l', 'o', 0u, 0u, 0u};
        XdrReaderInit(&r, ok_str, sizeof(ok_str));
        char tiny[5] = {};
        EXPECT_FALSE(XdrDecodeString(&r, tiny, sizeof(tiny), 16u)); // needs 6 for NUL
        EXPECT_EQ(r.pos, 0u);
        char bigger[16] = {};
        EXPECT_FALSE(XdrDecodeString(&r, bigger, sizeof(bigger), 4u)); // exceeds max_len=4
        EXPECT_EQ(r.pos, 0u);
        EXPECT_TRUE(XdrDecodeString(&r, bigger, sizeof(bigger), 5u));
        EXPECT_STREQ(bigger, "hello");
    }

    // Reject truncated buffers and writer overflow.
    {
        u8 short_buf[3] = {1u, 2u, 3u};
        XdrReaderInit(&r, short_buf, sizeof(short_buf));
        EXPECT_FALSE(XdrDecodeU32(&r, &u));

        u8 tiny_w[6] = {};
        XdrWriterInit(&w, tiny_w, sizeof(tiny_w));
        EXPECT_FALSE(XdrEncodeU64(&w, 1u));
        EXPECT_FALSE(XdrEncodeString(&w, "abcd", 16u)); // needs 8 bytes
        EXPECT_TRUE(XdrEncodeU32(&w, 1u));
        EXPECT_FALSE(XdrEncodeU32(&w, 2u));
    }
}

// ===========================================================================
// 2. ONC-RPC v2 Framing, Record Marking, Auth Codecs, and Reply Status Checks
// ===========================================================================
void TestRpcFramingAuthAndStatus()
{
    // Record marking encode/decode & bounds
    {
        u8 rm[kRpcRecordMarkBytes] = {};
        u32 flen = 0u;
        bool last = false;

        EXPECT_TRUE(RpcEncodeRecordMark(0u, false, rm));
        EXPECT_TRUE(RpcDecodeRecordMark(rm, &flen, &last));
        EXPECT_EQ(flen, 0u);
        EXPECT_FALSE(last);

        EXPECT_TRUE(RpcEncodeRecordMark(kRpcMaxRecordBytes, true, rm));
        EXPECT_TRUE(RpcDecodeRecordMark(rm, &flen, &last));
        EXPECT_EQ(flen, kRpcMaxRecordBytes);
        EXPECT_TRUE(last);

        EXPECT_FALSE(RpcEncodeRecordMark(kRpcMaxRecordBytes + 1u, true, rm));
        StoreBe32(rm, kRpcRecordLastFragBit | (kRpcMaxRecordBytes + 1u));
        EXPECT_FALSE(RpcDecodeRecordMark(rm, &flen, &last));
    }

    // AUTH_NONE & AUTH_SYS codecs
    {
        u8 buf[512] = {};
        XdrWriter w{};
        XdrWriterInit(&w, buf, sizeof(buf));
        const u8 dummy[4] = {1u, 2u, 3u, 4u};
        EXPECT_FALSE(RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, dummy, 4u)); // AUTH_NONE must have empty body
        EXPECT_TRUE(RpcEncodeOpaqueAuth(&w, kAuthFlavorNone, nullptr, 0u));

        // Craft hostile AUTH_NONE with non-zero body on wire -> rejected by decode
        u8 bad_none[12] = {};
        StoreBe32(bad_none, kAuthFlavorNone);
        StoreBe32(bad_none + 4u, 4u);
        XdrReader r{};
        XdrReaderInit(&r, bad_none, sizeof(bad_none));
        RpcOpaqueAuthView av{};
        EXPECT_FALSE(RpcDecodeOpaqueAuth(&r, &av));

        // Valid AUTH_SYS with 16 aux GIDs
        RpcAuthSys auth{};
        auth.stamp = 0x55AAu;
        std::memcpy(auth.machine_name, "duet-node", 10u);
        auth.uid = 1000u;
        auth.gid = 100u;
        auth.gid_count = kRpcMaxAuxGids;
        for (u32 i = 0u; i < kRpcMaxAuxGids; ++i)
        {
            auth.gids[i] = 200u + i;
        }
        u32 auth_len = 0u;
        EXPECT_TRUE(RpcEncodeAuthSysBody(auth, buf, sizeof(buf), &auth_len));
        RpcAuthSys dec{};
        EXPECT_TRUE(RpcDecodeAuthSysBody(buf, auth_len, &dec));
        EXPECT_EQ(dec.stamp, auth.stamp);
        EXPECT_STREQ(dec.machine_name, "duet-node");
        EXPECT_EQ(dec.uid, 1000u);
        EXPECT_EQ(dec.gid, 100u);
        EXPECT_EQ(dec.gid_count, kRpcMaxAuxGids);
        EXPECT_EQ(dec.gids[15], 215u);

        // Trailing bytes in AUTH_SYS body rejected
        buf[auth_len] = 0u;
        EXPECT_FALSE(RpcDecodeAuthSysBody(buf, auth_len + 4u, &dec));

        // gid_count > 16 rejected
        auth.gid_count = kRpcMaxAuxGids + 1u;
        EXPECT_FALSE(RpcEncodeAuthSysBody(auth, buf, sizeof(buf), &auth_len));
    }

    // Multi-fragment Record Marking assembly (3 fragments) -> NfsNull succeeds!
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        const u32 expected_xid = cli.next_xid + 1u;
        const std::vector<u8> rep = BuildAcceptedReplyHeader(expected_xid, kRpcAcceptSuccess);
        EXPECT_EQ(rep.size(), 24u);
        if (rep.size() == 24u)
        {
            ct.QueueRecordFragment(rep.data(), 8u, false);
            ct.QueueRecordFragment(rep.data() + 8u, 8u, false);
            ct.QueueRecordFragment(rep.data() + 16u, 8u, true);
            EXPECT_TRUE(NfsNull(&cli));
        }
    }

    // Empty non-last fragment rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        const u32 expected_xid = cli.next_xid + 1u;
        const std::vector<u8> rep = BuildAcceptedReplyHeader(expected_xid, kRpcAcceptSuccess);
        ct.QueueRecordFragment(nullptr, 0u, false);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsNull(&cli));
    }

    // Total assembled fragments exceeding kRpcMaxRecordBytes rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        std::vector<u8> big(40000u, 0u);
        ct.QueueRecordFragment(big.data(), big.size(), false);
        ct.QueueRecordFragment(big.data(), big.size(), true);
        EXPECT_FALSE(NfsNull(&cli));
    }

    // XID mismatch rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        const u32 wrong_xid = cli.next_xid + 99u;
        ct.QueueSingleRecord(BuildAcceptedReplyHeader(wrong_xid, kRpcAcceptSuccess));
        EXPECT_FALSE(NfsNull(&cli));
    }

    // Reply with msg_type == CALL (0) rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        std::vector<u8> bad = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        StoreBe32(bad.data() + 4u, kRpcMsgCall);
        ct.QueueSingleRecord(bad);
        EXPECT_FALSE(NfsNull(&cli));
    }

    // MSG_ACCEPTED error statuses (PROG_UNAVAIL, PROG_MISMATCH, PROC_UNAVAIL, GARBAGE_ARGS, SYSTEM_ERR, invalid)
    {
        const u32 stats[5] = {kRpcAcceptProgUnavail, kRpcAcceptProgMismatch, kRpcAcceptProcUnavail,
                              kRpcAcceptGarbageArgs, kRpcAcceptSystemErr};
        for (u32 st : stats)
        {
            CannedTransport ct{};
            NfsClient cli{};
            NfsClientInit(&cli, ct.Make(), true);
            std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, st);
            if (st == kRpcAcceptProgMismatch)
            {
                u8 lh[8] = {};
                StoreBe32(lh, 3u);
                StoreBe32(lh + 4u, 4u);
                rep.insert(rep.end(), lh, lh + 8u);
            }
            ct.QueueSingleRecord(rep);
            EXPECT_FALSE(NfsNull(&cli));
            EXPECT_EQ(cli.last_reply_stat, kRpcReplyAccepted);
            EXPECT_EQ(cli.last_accept_stat, st);
        }

        // Unknown accept_stat (42) fails header decode
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        ct.QueueSingleRecord(BuildAcceptedReplyHeader(cli.next_xid + 1u, 42u));
        EXPECT_FALSE(NfsNull(&cli));
    }

    // MSG_DENIED (RPC_MISMATCH & AUTH_ERROR & invalid reject_stat)
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        ct.QueueSingleRecord(BuildDeniedReply(cli.next_xid + 1u, kRpcRejectRpcMismatch, 2u, 2u, true));
        EXPECT_FALSE(NfsNull(&cli));
        EXPECT_EQ(cli.last_reply_stat, kRpcReplyDenied);
        EXPECT_EQ(cli.last_reject_stat, kRpcRejectRpcMismatch);

        ct.Clear();
        ct.QueueSingleRecord(BuildDeniedReply(cli.next_xid + 1u, kRpcRejectAuthError, kRpcAuthRejectedCred, 0u, false));
        EXPECT_FALSE(NfsNull(&cli));
        EXPECT_EQ(cli.last_reply_stat, kRpcReplyDenied);
        EXPECT_EQ(cli.last_reject_stat, kRpcRejectAuthError);
        EXPECT_EQ(cli.last_auth_stat, kRpcAuthRejectedCred);

        ct.Clear();
        ct.QueueSingleRecord(BuildDeniedReply(cli.next_xid + 1u, 7u, 0u, 0u, false));
        EXPECT_FALSE(NfsNull(&cli));
    }
}

// ===========================================================================
// 3. Full Loopback MOUNT v3 + NFSv3 Round-Trips (RM, Multi-Frag, Unframed)
// ===========================================================================
void TestLoopbackMountAndNfsProcedures()
{
    auto srv = std::make_unique<NfsLoopbackServer>();
    NfsLoopbackInit(srv.get(), "/export/data", true);
    srv->require_auth_sys = true;

    static constexpr u8 kReadme[] = "DuetOS NFSv3 Wave 20 test payload!";
    static constexpr u8 kSubText[] = "Nested subdir file content.";
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "readme.txt", kReadme, static_cast<u32>(sizeof(kReadme) - 1u)));
    EXPECT_TRUE(NfsLoopbackAddDir(srv.get(), "docs"));
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "docs/sub.txt", kSubText, static_cast<u32>(sizeof(kSubText) - 1u)));
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "alpha.txt", reinterpret_cast<const u8*>("A"), 1u));
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "beta.txt", reinterpret_cast<const u8*>("BB"), 2u));

    NfsClient cli{};
    NfsClientInit(&cli, NfsLoopbackTransport(srv.get()), true);

    // Server requires AUTH_SYS -> AUTH_NONE must be denied with AUTH_TOOWEAK
    NfsMountResult mres{};
    EXPECT_FALSE(NfsMountExport(&cli, "/export/data", &mres));
    EXPECT_EQ(cli.last_reply_stat, kRpcReplyDenied);
    EXPECT_EQ(cli.last_reject_stat, kRpcRejectAuthError);
    EXPECT_EQ(cli.last_auth_stat, kRpcAuthTooWeak);
    EXPECT_FALSE(cli.mounted);

    // Configure AUTH_SYS
    RpcAuthSys auth{};
    auth.stamp = 42u;
    std::memcpy(auth.machine_name, "duetos-test", 12u);
    auth.uid = 1000u;
    auth.gid = 1000u;
    auth.gids[0] = 4u;
    auth.gids[1] = 27u;
    auth.gid_count = 2u;
    EXPECT_TRUE(NfsClientSetAuthSys(&cli, auth));

    // MOUNT NULL + invalid export + valid export
    EXPECT_TRUE(NfsMountNull(&cli));
    EXPECT_FALSE(NfsMountExport(&cli, "/export/nonexistent", &mres));
    EXPECT_EQ(cli.last_mount_stat, kMnt3ErrNoEnt);

    EXPECT_TRUE(NfsMountExport(&cli, "/export/data", &mres));
    EXPECT_EQ(mres.status, kMnt3Ok);
    EXPECT_TRUE(cli.mounted);
    EXPECT_TRUE(cli.root_fh.len > 0u);
    EXPECT_EQ(mres.auth_flavor_count, 1u);
    EXPECT_EQ(mres.auth_flavors[0], kAuthFlavorSys);
    EXPECT_EQ(srv->active_mounts, 1u);

    // NFS NULL & GETATTR on root
    EXPECT_TRUE(NfsNull(&cli));
    NfsFattr3 root_attr{};
    EXPECT_TRUE(NfsGetAttr(&cli, cli.root_fh, &root_attr));
    EXPECT_EQ(root_attr.type, NfsFileType::Directory);
    EXPECT_EQ(root_attr.fileid, 1u);

    // LOOKUP readme.txt, docs, docs/sub.txt, and missing file
    NfsLookupResult lr{};
    EXPECT_TRUE(NfsLookup(&cli, cli.root_fh, "readme.txt", &lr));
    EXPECT_EQ(lr.status, kNfs3Ok);
    EXPECT_TRUE(lr.has_obj_attrs);
    EXPECT_EQ(lr.obj_attrs.type, NfsFileType::Regular);
    EXPECT_EQ(lr.obj_attrs.size, sizeof(kReadme) - 1u);
    const NfsFileHandle readme_fh = lr.object_fh;

    EXPECT_FALSE(NfsLookup(&cli, cli.root_fh, "does-not-exist", &lr));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrNoEnt);

    EXPECT_TRUE(NfsLookup(&cli, cli.root_fh, "docs", &lr));
    EXPECT_EQ(lr.obj_attrs.type, NfsFileType::Directory);
    const NfsFileHandle docs_fh = lr.object_fh;

    EXPECT_TRUE(NfsLookup(&cli, docs_fh, "sub.txt", &lr));
    EXPECT_EQ(lr.obj_attrs.size, sizeof(kSubText) - 1u);

    // READ: partial, tail, and past-EOF
    u8 rbuf[64] = {};
    NfsReadResult rres{};
    EXPECT_TRUE(NfsRead(&cli, readme_fh, 0u, rbuf, 12u, &rres));
    EXPECT_EQ(rres.count, 12u);
    EXPECT_FALSE(rres.eof);
    EXPECT_TRUE(BytesEq(rbuf, kReadme, 12u));

    EXPECT_TRUE(NfsRead(&cli, readme_fh, 12u, rbuf, sizeof(rbuf), &rres));
    EXPECT_EQ(rres.count, static_cast<u32>((sizeof(kReadme) - 1u) - 12u));
    EXPECT_TRUE(rres.eof);
    EXPECT_TRUE(BytesEq(rbuf, kReadme + 12u, rres.count));

    EXPECT_TRUE(NfsRead(&cli, readme_fh, 999u, rbuf, sizeof(rbuf), &rres));
    EXPECT_EQ(rres.count, 0u);
    EXPECT_TRUE(rres.eof);

    // CREATE (Guarded, duplicate Guarded -> EXIST, Unchecked, Exclusive)
    NfsSattr3 sattr{};
    sattr.set_mode = true;
    sattr.mode = 0640u;
    NfsCreateResult cres{};
    EXPECT_TRUE(NfsCreate(&cli, docs_fh, "created.bin", NfsCreateMode::Guarded, sattr, nullptr, &cres));
    EXPECT_TRUE(cres.has_fh);
    EXPECT_TRUE(cres.has_attrs);
    EXPECT_EQ(cres.attrs.mode, 0640u);
    const NfsFileHandle created_fh = cres.fh;

    EXPECT_FALSE(NfsCreate(&cli, docs_fh, "created.bin", NfsCreateMode::Guarded, sattr, nullptr, &cres));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrExist);

    EXPECT_TRUE(NfsCreate(&cli, docs_fh, "created.bin", NfsCreateMode::Unchecked, sattr, nullptr, &cres));

    const u8 excl_verf[kNfsCreateVerfBytes] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    EXPECT_TRUE(NfsCreate(&cli, docs_fh, "excl.bin", NfsCreateMode::Exclusive, NfsSattr3{}, excl_verf, &cres));
    EXPECT_FALSE(NfsCreate(&cli, docs_fh, "excl.bin", NfsCreateMode::Exclusive, NfsSattr3{}, excl_verf, &cres));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrExist);

    // WRITE + offset overwrite + re-READ verification
    static constexpr u8 kPart1[] = "Hello World";
    static constexpr u8 kPart2[] = "NFSv3!";
    NfsWriteResult wres{};
    EXPECT_TRUE(
        NfsWrite(&cli, created_fh, 0u, kPart1, static_cast<u32>(sizeof(kPart1) - 1u), NfsStableHow::FileSync, &wres));
    EXPECT_EQ(wres.count, static_cast<u32>(sizeof(kPart1) - 1u));
    EXPECT_EQ(wres.committed, NfsStableHow::FileSync);
    EXPECT_TRUE(
        NfsWrite(&cli, created_fh, 6u, kPart2, static_cast<u32>(sizeof(kPart2) - 1u), NfsStableHow::DataSync, &wres));
    EXPECT_EQ(wres.count, static_cast<u32>(sizeof(kPart2) - 1u));

    EXPECT_TRUE(NfsRead(&cli, created_fh, 0u, rbuf, sizeof(rbuf), &rres));
    EXPECT_EQ(rres.count, 12u);
    EXPECT_TRUE(BytesEq(rbuf, reinterpret_cast<const u8*>("Hello NFSv3!"), 12u));

    // READDIRPLUS with forced multi-page cookie pagination (maxcount = 260 fits ~1 entry per reply)
    {
        std::vector<std::string> names;
        auto cb = [](const NfsDirEntry& ent, void* c) -> bool
        {
            auto* vec = static_cast<std::vector<std::string>*>(c);
            EXPECT_TRUE(ent.has_attrs);
            EXPECT_TRUE(ent.has_fh);
            vec->push_back(ent.name);
            return true;
        };
        u64 cookie = 0u;
        u8 cookieverf[kNfsCookieVerfBytes] = {};
        bool eof = false;
        u32 pages = 0u;
        while (!eof && pages < 32u)
        {
            u64 next_cookie = cookie;
            u32 cnt = 0u;
            EXPECT_TRUE(NfsReadDirPlus(&cli, cli.root_fh, cookie, cookieverf, 128u, 280u, cb, &names, &next_cookie,
                                       &eof, &cnt));
            EXPECT_TRUE(cnt > 0u);
            cookie = next_cookie;
            ++pages;
        }
        EXPECT_TRUE(eof);
        EXPECT_TRUE(pages >= 3u); // proved multi-page cookie pagination!
        // Root has ".", "..", "readme.txt", "docs", "alpha.txt", "beta.txt" = 6 entries.
        EXPECT_EQ(names.size(), 6u);

        // Corrupt cookieverf on non-zero cookie -> server must reject with NFS3ERR_BAD_COOKIE
        cookieverf[0] ^= 0xFFu;
        bool bad_eof = false;
        EXPECT_FALSE(NfsReadDirPlus(&cli, cli.root_fh, 1u, cookieverf, 512u, 1024u, nullptr, nullptr, nullptr, &bad_eof,
                                    nullptr));
        EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrBadCookie);
    }

    // REMOVE file -> verify stale fh & ENOENT, and verify removing dir fails with ISDIR
    EXPECT_FALSE(NfsRemove(&cli, cli.root_fh, "docs"));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrIsDir);

    EXPECT_TRUE(NfsRemove(&cli, docs_fh, "created.bin"));
    EXPECT_TRUE(NfsRemove(&cli, docs_fh, "excl.bin"));
    EXPECT_FALSE(NfsLookup(&cli, docs_fh, "created.bin", &lr));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrNoEnt);

    NfsFattr3 stale_attr{};
    EXPECT_FALSE(NfsGetAttr(&cli, created_fh, &stale_attr));
    EXPECT_EQ(cli.last_nfs_stat, kNfs3ErrStale);

    // Multi-fragment Record Marking loopback replies
    srv->force_multi_fragment_reply = true;
    EXPECT_TRUE(NfsGetAttr(&cli, readme_fh, &stale_attr));
    EXPECT_EQ(stale_attr.size, sizeof(kReadme) - 1u);
    EXPECT_TRUE(NfsRead(&cli, readme_fh, 0u, rbuf, sizeof(rbuf), &rres));
    EXPECT_EQ(rres.count, static_cast<u32>(sizeof(kReadme) - 1u));
    srv->force_multi_fragment_reply = false;

    // UMNT
    EXPECT_TRUE(NfsUnmountExport(&cli, "/export/data"));
    EXPECT_FALSE(cli.mounted);
    EXPECT_EQ(srv->active_mounts, 0u);

    // Unframed (datagram, use_record_marking = false) round-trip
    {
        auto udp_srv = std::make_unique<NfsLoopbackServer>();
        NfsLoopbackInit(udp_srv.get(), "/export/udp", false);
        EXPECT_TRUE(NfsLoopbackAddFile(udp_srv.get(), "ping.txt", reinterpret_cast<const u8*>("pong"), 4u));
        NfsClient ucli{};
        NfsClientInit(&ucli, NfsLoopbackTransport(udp_srv.get()), false);
        EXPECT_TRUE(NfsMountExport(&ucli, "/export/udp", &mres));
        EXPECT_TRUE(NfsLookup(&ucli, ucli.root_fh, "ping.txt", &lr));
        EXPECT_TRUE(NfsRead(&ucli, lr.object_fh, 0u, rbuf, sizeof(rbuf), &rres));
        EXPECT_EQ(rres.count, 4u);
        EXPECT_TRUE(BytesEq(rbuf, reinterpret_cast<const u8*>("pong"), 4u));
        EXPECT_TRUE(NfsUnmountExport(&ucli, "/export/udp"));
    }
}

// ===========================================================================
// 4. Bounded NFS Mount Registry (`kNfsMaxMounts = 4`) & VFS-Ready Helpers
// ===========================================================================
void TestMountRegistryAndVfsHelpers()
{
    NfsResetMounts();
    EXPECT_EQ(NfsMountCount(), 0u);

    auto srv = std::make_unique<NfsLoopbackServer>();
    NfsLoopbackInit(srv.get(), "/export/vfs", true);
    static constexpr u8 kSeed[] = "vfs-seed-data";
    EXPECT_TRUE(NfsLoopbackAddFile(srv.get(), "hello.txt", kSeed, static_cast<u32>(sizeof(kSeed) - 1u)));
    EXPECT_TRUE(NfsLoopbackAddDir(srv.get(), "dir"));

    NfsClient unmounted{};
    NfsClientInit(&unmounted, NfsLoopbackTransport(srv.get()), true);
    // Reject unmounted client, invalid mount_point, invalid export_path, empty name
    EXPECT_EQ(NfsRegisterMount("bad", "/nfs/bad", "srv", "/export/vfs", unmounted, false), kNfsInvalidHandle);

    NfsClient mounted = unmounted;
    EXPECT_TRUE(NfsMountExport(&mounted, "/export/vfs"));
    EXPECT_EQ(NfsRegisterMount("", "/nfs/bad", "srv", "/export/vfs", mounted, false), kNfsInvalidHandle);
    EXPECT_EQ(NfsRegisterMount("bad", "nfs/rel", "srv", "/export/vfs", mounted, false), kNfsInvalidHandle);
    EXPECT_EQ(NfsRegisterMount("bad", "/nfs/bad", "srv", "rel", mounted, false), kNfsInvalidHandle);

    // Fill all kNfsMaxMounts (4) slots
    const u32 h1 = NfsRegisterMount("m1", "/nfs/m1", "10.0.0.1", "/export/vfs", mounted, false);
    const u32 h2 = NfsRegisterMount("m2", "/nfs/m2", "10.0.0.2", "/export/vfs", mounted, true);
    const u32 h3 = NfsRegisterMount("m3", "/nfs/m3", "10.0.0.3", "/export/vfs", mounted, false);
    const u32 h4 = NfsRegisterMount("m4", "/nfs/m4", "10.0.0.4", "/export/vfs", mounted, false);
    EXPECT_NE(h1, kNfsInvalidHandle);
    EXPECT_NE(h2, kNfsInvalidHandle);
    EXPECT_NE(h3, kNfsInvalidHandle);
    EXPECT_NE(h4, kNfsInvalidHandle);
    EXPECT_EQ(NfsMountCount(), kNfsMaxMounts);

    // 5th mount fails (capacity enforced)
    EXPECT_EQ(NfsRegisterMount("m5", "/nfs/m5", "10.0.0.5", "/export/vfs", mounted, false), kNfsInvalidHandle);

    // Duplicate name / mount_point rejected even after freeing a slot
    EXPECT_TRUE(NfsUnregisterMount(h4));
    EXPECT_FALSE(NfsUnregisterMount(h4)); // double-unregister fails
    EXPECT_FALSE(NfsUnregisterMount(kNfsInvalidHandle));
    EXPECT_FALSE(NfsUnregisterMount(kNfsMaxMounts + 1u));
    EXPECT_EQ(NfsMountCount(), 3u);
    EXPECT_EQ(NfsRegisterMount("m1", "/nfs/new", "10.0.0.5", "/export/vfs", mounted, false), kNfsInvalidHandle);
    EXPECT_EQ(NfsRegisterMount("new", "/nfs/m2", "10.0.0.5", "/export/vfs", mounted, false), kNfsInvalidHandle);
    EXPECT_TRUE(NfsGetMount(h4) == nullptr);
    EXPECT_TRUE(NfsGetMount(h1) != nullptr);
    EXPECT_STREQ(NfsGetMount(h1)->export_path, "/export/vfs");

    // Read-only mount (h2) allows stat/read/list and blocks create/write/remove
    {
        NfsDirEntry st{};
        EXPECT_TRUE(NfsStatPath(h2, "/", &st));
        EXPECT_TRUE(st.is_dir);
        EXPECT_TRUE(NfsStatPath(h2, "/hello.txt", &st));
        EXPECT_FALSE(st.is_dir);
        EXPECT_EQ(st.size_bytes, sizeof(kSeed) - 1u);

        u8 buf[32] = {};
        const i64 nr = NfsReadFile(h2, "/hello.txt", 0u, buf, sizeof(buf));
        EXPECT_EQ(nr, static_cast<i64>(sizeof(kSeed) - 1u));
        EXPECT_TRUE(BytesEq(buf, kSeed, sizeof(kSeed) - 1u));

        u32 listed_cnt = 0u;
        auto cnt_cb = [](const NfsDirEntry&, void* c) -> bool
        {
            ++(*static_cast<u32*>(c));
            return true;
        };
        EXPECT_EQ(NfsListDirStream(h2, "/", cnt_cb, &listed_cnt), 2); // hello.txt + dir ("." & ".." filtered)
        EXPECT_EQ(listed_cnt, 2u);

        // Mutations MUST fail closed on read-only mount
        EXPECT_FALSE(NfsCreateFile(h2, "/ro_new.txt"));
        EXPECT_EQ(NfsWriteFile(h2, "/hello.txt", 0u, reinterpret_cast<const u8*>("X"), 1u, false), -1);
        EXPECT_EQ(NfsWriteFile(h2, "/ro_new.txt", 0u, reinterpret_cast<const u8*>("X"), 1u, true), -1);
        EXPECT_FALSE(NfsRemoveFile(h2, "/hello.txt"));

        // Verify server data unchanged
        EXPECT_EQ(NfsReadFile(h2, "/hello.txt", 0u, buf, sizeof(buf)), static_cast<i64>(sizeof(kSeed) - 1u));
        EXPECT_TRUE(BytesEq(buf, kSeed, sizeof(kSeed) - 1u));
    }

    // Read-write mount (h1) full CRUD + early-stop stream + path-traversal rejection
    {
        EXPECT_TRUE(NfsCreateFile(h1, "/dir/new.txt", 0644u, NfsCreateMode::Guarded));
        static constexpr u8 kMsg[] = "hello-vfs-nfs";
        EXPECT_EQ(NfsWriteFile(h1, "/dir/new.txt", 0u, kMsg, sizeof(kMsg) - 1u, false),
                  static_cast<i64>(sizeof(kMsg) - 1u));
        // create_if_missing=true creates + writes in one call
        EXPECT_EQ(NfsWriteFile(h1, "/dir/auto.txt", 0u, kMsg, sizeof(kMsg) - 1u, true),
                  static_cast<i64>(sizeof(kMsg) - 1u));
        // create_if_missing=false fails when missing
        EXPECT_EQ(NfsWriteFile(h1, "/dir/absent.txt", 0u, kMsg, sizeof(kMsg) - 1u, false), -1);

        u8 rbuf[32] = {};
        EXPECT_EQ(NfsReadFile(h1, "/./dir//new.txt", 6u, rbuf, sizeof(rbuf)), 7);
        EXPECT_TRUE(BytesEq(rbuf, reinterpret_cast<const u8*>("vfs-nfs"), 7u));

        // Early stop in NfsListDirStream when callback returns false
        u32 stop_cnt = 0u;
        auto stop_cb = [](const NfsDirEntry&, void* c) -> bool
        {
            ++(*static_cast<u32*>(c));
            return false;
        };
        EXPECT_EQ(NfsListDirStream(h1, "/dir", stop_cb, &stop_cnt), 1);
        EXPECT_EQ(stop_cnt, 1u);

        // Path traversal, backslash, overlong, and root/dir file-op rejections
        NfsDirEntry st{};
        EXPECT_FALSE(NfsStatPath(h1, "/../secret", &st));
        EXPECT_FALSE(NfsStatPath(h1, "/dir/../hello.txt", &st));
        EXPECT_FALSE(NfsStatPath(h1, "\\hello.txt", &st));
        std::string too_long(300u, 'x');
        too_long[0] = '/';
        EXPECT_FALSE(NfsStatPath(h1, too_long.c_str(), &st));
        EXPECT_EQ(NfsReadFile(h1, "/", 0u, rbuf, sizeof(rbuf)), -1);
        EXPECT_EQ(NfsReadFile(h1, "/dir", 0u, rbuf, 0u), -1); // dir rejected even for 0-byte read
        EXPECT_EQ(NfsWriteFile(h1, "/", 0u, kMsg, 1u, true), -1);
        EXPECT_EQ(NfsWriteFile(h1, "/dir", 0u, kMsg, 1u, true), -1);
        EXPECT_FALSE(NfsCreateFile(h1, "/"));
        EXPECT_FALSE(NfsRemoveFile(h1, "/"));
        EXPECT_FALSE(NfsRemoveFile(h1, "/dir/../hello.txt"));

        // Remove created files cleanly
        EXPECT_TRUE(NfsRemoveFile(h1, "/dir/new.txt"));
        EXPECT_TRUE(NfsRemoveFile(h1, "/dir/auto.txt"));
        EXPECT_FALSE(NfsStatPath(h1, "/dir/new.txt", &st));
    }

    NfsResetMounts();
    EXPECT_EQ(NfsMountCount(), 0u);
}

// ===========================================================================
// 5. Hostile / Truncated / Malformed NFSv3 & MOUNT v3 PDU Hardening
// ===========================================================================
void TestHostileNfsPdus()
{
    const NfsFileHandle fh = MakeTestFh();

    // 5a. MNT reply with oversized fhandle (65 bytes > 64) rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[128] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kMnt3Ok));
        std::vector<u8> bad_fh(65u, 0x41u);
        EXPECT_TRUE(XdrEncodeOpaque(&w, bad_fh.data(), bad_fh.size(), 128u));
        EXPECT_TRUE(XdrEncodeU32(&w, 0u));
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsMountExport(&cli, "/export"));
        EXPECT_FALSE(cli.mounted);
    }

    // 5b. MNT reply with empty fhandle (0 bytes) or excessive auth_flavors count (1000) rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[64] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kMnt3Ok));
        EXPECT_TRUE(XdrEncodeU32(&w, 0u)); // empty fh
        EXPECT_TRUE(XdrEncodeU32(&w, 0u));
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsMountExport(&cli, "/export"));

        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kMnt3Ok));
        EXPECT_TRUE(NfsEncodeFileHandle(&w, fh));
        EXPECT_TRUE(XdrEncodeU32(&w, 1000u)); // exceeds kMaxWireAuthFlavors
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsMountExport(&cli, "/export"));
    }

    // 5c. GETATTR with invalid ftype3 (0 or 99), invalid nseconds (1e9), or truncated fattr3
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        NfsFattr3 out{};

        // Invalid ftype3 = 0
        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[128] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        NfsFattr3 good{};
        good.type = NfsFileType::Regular;
        EXPECT_TRUE(NfsEncodeFattr3(&w, good));
        StoreBe32(body + 4u, 0u); // corrupt ftype3 -> 0
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsGetAttr(&cli, fh, &out));

        // Invalid nseconds = 1000000000u
        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        StoreBe32(body + 4u, static_cast<u32>(NfsFileType::Regular));
        StoreBe32(body + 4u + 64u, 1000000000u); // atime.nseconds = 1e9
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsGetAttr(&cli, fh, &out));

        // Truncated fattr3
        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        rep.insert(rep.end(), body, body + 40u);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsGetAttr(&cli, fh, &out));
    }

    // 5d. READ reply where count != data.len OR count > requested max_len rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        u8 dst[16] = {};
        NfsReadResult rres{};

        // count=4 but opaque has 8 bytes
        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[64] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false)); // no post_op_attr
        EXPECT_TRUE(XdrEncodeU32(&w, 4u));     // count=4
        EXPECT_TRUE(XdrEncodeBool(&w, true));
        const u8 data8[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
        EXPECT_TRUE(XdrEncodeOpaque(&w, data8, 8u, 64u)); // mismatch!
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsRead(&cli, fh, 0u, dst, 16u, &rres));

        // Server returns 16 bytes when client only requested 8 bytes -> rejected!
        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false));
        EXPECT_TRUE(XdrEncodeU32(&w, 16u));
        EXPECT_TRUE(XdrEncodeBool(&w, true));
        const u8 data16[16] = {};
        EXPECT_TRUE(XdrEncodeOpaque(&w, data16, 16u, 64u));
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsRead(&cli, fh, 0u, dst, 8u, &rres));
    }

    // 5e. WRITE reply where written > requested OR invalid committed (3) rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        const u8 payload[4] = {'a', 'b', 'c', 'd'};
        NfsWriteResult wres{};

        // written=8 > requested=4
        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[64] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false)); // pre_op
        EXPECT_TRUE(XdrEncodeBool(&w, false)); // post_op
        EXPECT_TRUE(XdrEncodeU32(&w, 8u));     // > 4!
        EXPECT_TRUE(XdrEncodeU32(&w, 2u));     // FILE_SYNC
        const u8 verf[8] = {};
        EXPECT_TRUE(XdrEncodeFixedOpaque(&w, verf, 8u));
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsWrite(&cli, fh, 0u, payload, 4u, NfsStableHow::FileSync, &wres));

        // invalid committed = 3
        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false));
        EXPECT_TRUE(XdrEncodeBool(&w, false));
        EXPECT_TRUE(XdrEncodeU32(&w, 4u));
        EXPECT_TRUE(XdrEncodeU32(&w, 3u)); // invalid stable_how
        EXPECT_TRUE(XdrEncodeFixedOpaque(&w, verf, 8u));
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsWrite(&cli, fh, 0u, payload, 4u, NfsStableHow::FileSync, &wres));
    }

    // 5f. READDIRPLUS reply with slash in filename ("bad/name") or invalid value_follows (2) rejected
    {
        CannedTransport ct{};
        NfsClient cli{};
        NfsClientInit(&cli, ct.Make(), true);
        u8 cverf[kNfsCookieVerfBytes] = {};
        bool eof = false;

        std::vector<u8> rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        u8 body[128] = {};
        XdrWriter w{};
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false)); // dir_attr
        EXPECT_TRUE(XdrEncodeFixedOpaque(&w, cverf, 8u));
        EXPECT_TRUE(XdrEncodeBool(&w, true));              // value_follows
        EXPECT_TRUE(XdrEncodeU64(&w, 10u));                // fileid
        EXPECT_TRUE(XdrEncodeString(&w, "bad/name", 64u)); // slash in filename!
        EXPECT_TRUE(XdrEncodeU64(&w, 1u));                 // cookie
        EXPECT_TRUE(XdrEncodeBool(&w, false));             // attr
        EXPECT_TRUE(XdrEncodeBool(&w, false));             // fh
        EXPECT_TRUE(XdrEncodeBool(&w, false));             // end
        EXPECT_TRUE(XdrEncodeBool(&w, true));              // eof
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsReadDirPlus(&cli, fh, 0u, cverf, 512u, 1024u, nullptr, nullptr, nullptr, &eof, nullptr));

        // value_follows = 2 (invalid bool)
        ct.Clear();
        rep = BuildAcceptedReplyHeader(cli.next_xid + 1u, kRpcAcceptSuccess);
        XdrWriterInit(&w, body, sizeof(body));
        EXPECT_TRUE(XdrEncodeU32(&w, kNfs3Ok));
        EXPECT_TRUE(XdrEncodeBool(&w, false));
        EXPECT_TRUE(XdrEncodeFixedOpaque(&w, cverf, 8u));
        EXPECT_TRUE(XdrEncodeU32(&w, 2u)); // invalid bool
        rep.insert(rep.end(), body, body + w.pos);
        ct.QueueSingleRecord(rep);
        EXPECT_FALSE(NfsReadDirPlus(&cli, fh, 0u, cverf, 512u, 1024u, nullptr, nullptr, nullptr, &eof, nullptr));
    }
}

// ===========================================================================
// 6. Boot Self-Test `NfsSelfTest()` Verification
// ===========================================================================
void TestNfsSelfTest()
{
    g_crypto_serial.clear();
    const u32 before = NfsMountCount();
    NfsSelfTest();
    EXPECT_EQ(NfsMountCount(), before);
    EXPECT_TRUE(g_crypto_serial.find("[nfs-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestXdrCodecAndBounds();
    TestRpcFramingAuthAndStatus();
    TestLoopbackMountAndNfsProcedures();
    TestMountRegistryAndVfsHelpers();
    TestHostileNfsPdus();
    TestNfsSelfTest();
    return duetos_host_test::finish_main("nfs_client_wave20");
}
