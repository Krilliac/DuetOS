// libFuzzer harness for DuetOS ONC-RPC v2 / XDR + NFSv3 + MOUNT v3 +
// Portmapper v2 + RFC 5531 TCP Record Marking transport parsers:
//   - kernel/net/nfs.cpp (XDR, ONC-RPC v2, AUTH_SYS, MOUNT v3, NFSv3)
//   - kernel/net/nfs_transport.cpp (Portmapper v2, NfsTcpFramer, NfsSocketSession)
//
// Byte 0 selects the parser / state-machine mode (`data[0] & 0x0Fu`) so
// `seeds/gen_nfs_seeds.py` can seed every mode directly from cycle 1 while
// libFuzzer mutates cross-mode payloads freely. Inputs > 64 KiB are rejected
// at entry to match the kernel's `kRpcMaxRecordBytes` safety ceiling.

#include "debug/probes.h"
#include "net/nfs.h"
#include "net/nfs_transport.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace duetos::debug
{
void ProbeFire(ProbeId, duetos::u64, duetos::u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::nfs;

constexpr usize kFuzzMaxInputBytes = 65536u;

// Static buffers kept off the stack to avoid large frames under ASan.
u8 g_framer_buf[kRpcMaxRecordBytes] = {};
u8 g_client_io_buf[kNfsTransportBufBytes] = {};
u8 g_read_out_buf[4096] = {};
NfsLoopbackServer g_fuzz_loopback_srv = {};
NfsSocketSessionScratch g_fuzz_sess_scratch = {};

u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

// Direct byte-stream transport serving fuzzed bytes as server replies.
struct FuzzByteTransport
{
    const u8* data = nullptr;
    usize len = 0u;
    usize pos = 0u;
    u32 max_chunk = 0u; // 0 => unrestricted

    static i64 ReadFn(void* ctx, u8* buf, u32 req_len)
    {
        auto* self = static_cast<FuzzByteTransport*>(ctx);
        if (self == nullptr || buf == nullptr || self->pos >= self->len)
        {
            return 0;
        }
        const usize avail = self->len - self->pos;
        usize take = (static_cast<usize>(req_len) < avail) ? static_cast<usize>(req_len) : avail;
        if (self->max_chunk > 0u && take > static_cast<usize>(self->max_chunk))
        {
            take = static_cast<usize>(self->max_chunk);
        }
        std::memcpy(buf, self->data + self->pos, take);
        self->pos += take;
        return static_cast<i64>(take);
    }

    static i64 WriteFn(void*, const u8*, u32 req_len) { return static_cast<i64>(req_len); }

    NfsTransport Make() { return NfsTransport{&ReadFn, &WriteFn, this}; }
};

// Synthetic NfsNetOps backed by fuzzed bytes for fuzzing NfsSocketSession.
struct FuzzNetState
{
    const u8* data = nullptr;
    usize len = 0u;
    usize pos = 0u;
    u64 ticks = 0u;
    u32 recv_step = 0u;
    bool use_tcp = true;
    bool open = false;
};

i32 FuzzNetOpen(void* ctx, bool use_tcp)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    st->use_tcp = use_tcp;
    st->open = true;
    return 0;
}

bool FuzzNetConnect(void* ctx, i32 handle, Ipv4Address, u16, u64)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    return handle == 0 && st->open;
}

i64 FuzzNetSend(void* ctx, i32 handle, const u8* buf, u32 len)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    if (handle != 0 || !st->open || buf == nullptr)
    {
        return -1;
    }
    return static_cast<i64>(len);
}

i64 FuzzNetRecv(void* ctx, i32 handle, u8* buf, u32 cap)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    if (handle != 0 || !st->open || buf == nullptr || cap == 0u)
    {
        return -1;
    }
    if (st->pos >= st->len)
    {
        return kNfsNetWouldBlock;
    }
    ++st->recv_step;
    if ((st->recv_step & 3u) == 2u)
    {
        return kNfsNetWouldBlock;
    }

    if (!st->use_tcp)
    {
        // UDP: length-prefixed datagrams ([2B len][payload]) or remainder.
        if (st->len - st->pos < 2u)
        {
            st->pos = st->len;
            return kNfsNetWouldBlock;
        }
        const u32 dlen =
            static_cast<u32>((static_cast<u32>(st->data[st->pos]) << 8u) | static_cast<u32>(st->data[st->pos + 1u]));
        st->pos += 2u;
        const usize avail = st->len - st->pos;
        usize take = (static_cast<usize>(dlen) < avail) ? static_cast<usize>(dlen) : avail;
        if (take > static_cast<usize>(cap))
        {
            take = static_cast<usize>(cap);
        }
        if (take > 0u)
        {
            std::memcpy(buf, st->data + st->pos, take);
            st->pos += take;
        }
        return static_cast<i64>(take);
    }

    // TCP: serve small chunks to exercise split headers and multi-fragment reassembly.
    const usize avail = st->len - st->pos;
    usize take = (static_cast<usize>(cap) < avail) ? static_cast<usize>(cap) : avail;
    if (take > 19u)
    {
        take = 19u;
    }
    std::memcpy(buf, st->data + st->pos, take);
    st->pos += take;
    return static_cast<i64>(take);
}

bool FuzzNetPoll(void* ctx, i32 handle, u64 wait_ticks)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    st->ticks += (wait_ticks > 0u) ? wait_ticks : 1u;
    return handle == 0 && st->open && st->pos < st->len;
}

void FuzzNetClose(void* ctx, i32 handle)
{
    auto* st = static_cast<FuzzNetState*>(ctx);
    if (handle == 0)
    {
        st->open = false;
    }
}

u64 FuzzNetTicks(void* ctx)
{
    return static_cast<const FuzzNetState*>(ctx)->ticks;
}

struct FuzzMountGuard
{
    u32 handle = kNfsInvalidHandle;
    ~FuzzMountGuard()
    {
        if (handle != kNfsInvalidHandle)
        {
            (void)NfsUnregisterMount(handle);
        }
    }
};

void SetupMountedFuzzClient(NfsClient* cli, FuzzByteTransport* tr, bool use_rm)
{
    NfsClientInit(cli, tr->Make(), use_rm);
    cli->io_buf = g_client_io_buf;
    cli->io_buf_cap = sizeof(g_client_io_buf);
    cli->mounted = true;
    cli->root_fh.len = 16u;
    for (u32 i = 0u; i < 16u; ++i)
    {
        cli->root_fh.data[i] = static_cast<u8>(0xA0u + i);
    }
}

void FuzzModeXdrReader(const u8* buf, usize len)
{
    XdrReader r{};
    XdrReaderInit(&r, buf, len);
    u32 v_u32 = 0u;
    i32 v_i32 = 0;
    u64 v_u64 = 0u;
    i64 v_i64 = 0;
    bool v_bool = false;
    u8 fixed[12] = {};
    const u8* view_ptr = nullptr;
    u32 view_len = 0u;
    u8 copy_buf[128] = {};
    u32 copy_len = 0u;
    char str_buf[128] = {};
    u32 str_len = 0u;

    (void)XdrDecodeU32(&r, &v_u32);
    (void)XdrDecodeI32(&r, &v_i32);
    (void)XdrDecodeU64(&r, &v_u64);
    (void)XdrDecodeI64(&r, &v_i64);
    (void)XdrDecodeBool(&r, &v_bool);
    (void)XdrDecodeFixedOpaque(&r, fixed, sizeof(fixed));
    (void)XdrDecodeOpaqueView(&r, 1024u, &view_ptr, &view_len);
    (void)XdrDecodeOpaqueCopy(&r, copy_buf, sizeof(copy_buf), 128u, &copy_len);
    (void)XdrDecodeString(&r, str_buf, sizeof(str_buf), 127u, &str_len);
    (void)XdrReaderRemaining(&r);

    // Also run individual decoders directly from offset 0.
    XdrReader r2{};
    XdrReaderInit(&r2, buf, len);
    (void)XdrDecodeOpaqueView(&r2, kRpcMaxRecordBytes, &view_ptr, &view_len);
    XdrReaderInit(&r2, buf, len);
    (void)XdrDecodeString(&r2, str_buf, sizeof(str_buf), 255u, &str_len);
}

void FuzzModeRpcHeaders(const u8* buf, usize len)
{
    if (len >= kRpcRecordMarkBytes)
    {
        u32 frag_len = 0u;
        bool last_frag = false;
        if (RpcDecodeRecordMark(buf, &frag_len, &last_frag))
        {
            XdrReader r_after{};
            XdrReaderInit(&r_after, buf + kRpcRecordMarkBytes, len - kRpcRecordMarkBytes);
            RpcReplyHeader rep_after{};
            (void)RpcDecodeReplyHeader(&r_after, &rep_after);
        }
    }

    XdrReader r{};
    XdrReaderInit(&r, buf, len);
    RpcReplyHeader rep{};
    (void)RpcDecodeReplyHeader(&r, &rep);

    XdrReader r_auth{};
    XdrReaderInit(&r_auth, buf, len);
    RpcOpaqueAuthView auth_view{};
    (void)RpcDecodeOpaqueAuth(&r_auth, &auth_view);
}

void FuzzModeTcpFramer(const u8* buf, usize len)
{
    // Pass 1: single-shot feed (may contain pipelined records).
    NfsTcpFramer f{};
    NfsTcpFramerInit(&f, g_framer_buf, sizeof(g_framer_buf));
    usize off = 0u;
    for (u32 guard = 0u; guard < 16u && off < len; ++guard)
    {
        usize consumed = 0u;
        const NfsTcpFramerStatus st = NfsTcpFramerFeed(&f, buf + off, len - off, &consumed);
        if (consumed == 0u && st != NfsTcpFramerStatus::RecordReady)
        {
            break;
        }
        off += consumed;
        if (st == NfsTcpFramerStatus::RecordReady)
        {
            NfsTcpFramerConsumeRecord(&f);
        }
        else if (st == NfsTcpFramerStatus::Malformed)
        {
            break;
        }
    }

    // Pass 2: byte/chunk-split feed to hammer split 4-byte RM headers and boundaries.
    NfsTcpFramerReset(&f);
    off = 0u;
    const usize step = (len > 0u) ? static_cast<usize>((buf[0] & 0x07u) + 1u) : 1u;
    u32 records = 0u;
    while (off < len && records < 16u)
    {
        const usize rem = len - off;
        const usize chunk = (rem < step) ? rem : step;
        usize consumed = 0u;
        const NfsTcpFramerStatus st = NfsTcpFramerFeed(&f, buf + off, chunk, &consumed);
        if (st == NfsTcpFramerStatus::RecordReady)
        {
            ++records;
            NfsTcpFramerConsumeRecord(&f);
        }
        else if (st == NfsTcpFramerStatus::Malformed)
        {
            break;
        }
        if (consumed == 0u)
        {
            break;
        }
        off += consumed;
    }
}

bool FuzzDirCb(const NfsDirEntry&, void* cookie)
{
    auto* count = static_cast<u32*>(cookie);
    ++(*count);
    return *count < 64u;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kFuzzMaxInputBytes)
    {
        return 0;
    }

    const u8 sel = static_cast<u8>(data[0] & 0x0Fu);
    const u8* const buf = data + 1u;
    const usize len = size - 1u;

    switch (sel)
    {
    case 0u:
        FuzzModeXdrReader(buf, len);
        break;

    case 1u:
        FuzzModeRpcHeaders(buf, len);
        break;

    case 2u:
    {
        RpcAuthSys auth{};
        const u32 len32 = static_cast<u32>(len);
        if (RpcDecodeAuthSysBody(buf, len32, &auth))
        {
            u8 reenc[kRpcMaxAuthBodyBytes] = {};
            u32 reenc_len = 0u;
            (void)RpcEncodeAuthSysBody(auth, reenc, sizeof(reenc), &reenc_len);
        }
        break;
    }

    case 3u:
    {
        XdrReader r{};
        XdrReaderInit(&r, buf, len);
        NfsFileHandle fh{};
        if (NfsDecodeFileHandle(&r, &fh))
        {
            u8 reenc[128] = {};
            XdrWriter w{};
            XdrWriterInit(&w, reenc, sizeof(reenc));
            (void)NfsEncodeFileHandle(&w, fh);
        }
        break;
    }

    case 4u:
    {
        XdrReader r{};
        XdrReaderInit(&r, buf, len);
        NfsFattr3 attr{};
        if (NfsDecodeFattr3(&r, &attr))
        {
            u8 reenc[128] = {};
            XdrWriter w{};
            XdrWriterInit(&w, reenc, sizeof(reenc));
            (void)NfsEncodeFattr3(&w, attr);
        }
        break;
    }

    case 5u:
    {
        XdrReader r{};
        XdrReaderInit(&r, buf, len);
        NfsSattr3 sattr{};
        if (NfsDecodeSattr3(&r, &sattr))
        {
            u8 reenc[128] = {};
            XdrWriter w{};
            XdrWriterInit(&w, reenc, sizeof(reenc));
            (void)NfsEncodeSattr3(&w, sattr);
        }
        break;
    }

    case 6u:
    {
        u16 port = 0u;
        RpcReplyHeader hdr{};
        const u32 match_xid = (len >= 4u) ? LoadBe32(buf) : 0x12345678u;
        (void)NfsPortmapDecodeGetPortReply(buf, len, match_xid, &port, &hdr);
        (void)NfsPortmapDecodeGetPortReply(buf, len, 0x12345678u, &port, &hdr);
        break;
    }

    case 7u:
        FuzzModeTcpFramer(buf, len);
        break;

    case 8u:
    {
        // Fuzz-transport NfsMountExport (both RM-framed and unframed).
        const bool use_rm = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        FuzzByteTransport tr{wire, wire_len, 0u, 0u};
        NfsClient cli{};
        NfsClientInit(&cli, tr.Make(), use_rm);
        cli.io_buf = g_client_io_buf;
        cli.io_buf_cap = sizeof(g_client_io_buf);
        NfsMountResult mres{};
        (void)NfsMountExport(&cli, "/export", &mres);
        break;
    }

    case 9u:
    {
        // Fuzz-transport NfsStatPath via bounded mount registry.
        const bool use_rm = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        FuzzByteTransport tr{wire, wire_len, 0u, 0u};
        NfsClient cli{};
        SetupMountedFuzzClient(&cli, &tr, use_rm);
        FuzzMountGuard guard{NfsRegisterMount("fuzz-stat", "/mnt/fstat", "fuzz", "/export", cli, true)};
        if (guard.handle != kNfsInvalidHandle)
        {
            NfsDirEntry entry{};
            (void)NfsStatPath(guard.handle, "/dir/file.txt", &entry);
        }
        break;
    }

    case 10u:
    {
        // Fuzz-transport NfsReadFile via bounded mount registry.
        const bool use_rm = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        FuzzByteTransport tr{wire, wire_len, 0u, 0u};
        NfsClient cli{};
        SetupMountedFuzzClient(&cli, &tr, use_rm);
        FuzzMountGuard guard{NfsRegisterMount("fuzz-read", "/mnt/fread", "fuzz", "/export", cli, true)};
        if (guard.handle != kNfsInvalidHandle)
        {
            (void)NfsReadFile(guard.handle, "/file.bin", 0u, g_read_out_buf, sizeof(g_read_out_buf));
        }
        break;
    }

    case 11u:
    {
        // Fuzz-transport NfsListDirStream via bounded mount registry.
        const bool use_rm = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        FuzzByteTransport tr{wire, wire_len, 0u, 0u};
        NfsClient cli{};
        SetupMountedFuzzClient(&cli, &tr, use_rm);
        FuzzMountGuard guard{NfsRegisterMount("fuzz-dir", "/mnt/fdir", "fuzz", "/export", cli, true)};
        if (guard.handle != kNfsInvalidHandle)
        {
            u32 count = 0u;
            (void)NfsListDirStream(guard.handle, "/", &FuzzDirCb, &count);
        }
        break;
    }

    case 12u:
    {
        // Fuzz NfsSocketSession + MakeNfsSocketTransport (TCP and UDP, XID filter, retransmit).
        const bool use_tcp = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;

        FuzzNetState net_st{wire, wire_len, 0u, 0u, 0u, use_tcp, false};
        NfsNetOps ops{};
        ops.socket_open = &FuzzNetOpen;
        ops.connect = &FuzzNetConnect;
        ops.send = &FuzzNetSend;
        ops.recv = &FuzzNetRecv;
        ops.poll_readable = &FuzzNetPoll;
        ops.close = &FuzzNetClose;
        ops.monotonic_ticks = &FuzzNetTicks;
        ops.ctx = &net_st;

        NfsTransportConfig cfg{};
        cfg.timeout_ticks = 2u;
        cfg.max_retransmits = 1u;
        cfg.use_tcp = use_tcp;
        cfg.server_port = kNfsDefaultPort;

        NfsSocketSession sess{};
        NfsSocketSessionInit(&sess, ops, cfg, &g_fuzz_sess_scratch);
        if (NfsSocketSessionOpen(&sess, Ipv4Address{{127u, 0u, 0u, 1u}}, kNfsDefaultPort))
        {
            NfsClient cli{};
            NfsClientInit(&cli, MakeNfsSocketTransport(&sess), false);
            cli.io_buf = g_client_io_buf;
            cli.io_buf_cap = sizeof(g_client_io_buf);
            NfsMountResult mres{};
            (void)NfsMountExport(&cli, "/export", &mres);
            NfsSocketSessionClose(&sess);
        }
        break;
    }

    case 13u:
    {
        // Fuzz-transport direct NFSv3 GETATTR / LOOKUP / WRITE / CREATE / REMOVE reply parsers.
        const u8 sub = (len > 0u) ? static_cast<u8>(buf[0] & 0x03u) : 0u;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        FuzzByteTransport tr{wire, wire_len, 0u, 0u};
        NfsClient cli{};
        SetupMountedFuzzClient(&cli, &tr, true);

        if (sub == 0u)
        {
            NfsFattr3 attr{};
            (void)NfsGetAttr(&cli, cli.root_fh, &attr);
        }
        else if (sub == 1u)
        {
            const u8 payload[4] = {'t', 'e', 's', 't'};
            NfsWriteResult wres{};
            (void)NfsWrite(&cli, cli.root_fh, 0u, payload, sizeof(payload), NfsStableHow::FileSync, &wres);
        }
        else if (sub == 2u)
        {
            NfsSattr3 sattr{};
            sattr.set_mode = true;
            sattr.mode = 0644u;
            const u8 verf[kNfsCreateVerfBytes] = {};
            NfsCreateResult cres{};
            (void)NfsCreate(&cli, cli.root_fh, "f.txt", NfsCreateMode::Unchecked, sattr, verf, &cres);
        }
        else
        {
            (void)NfsRemove(&cli, cli.root_fh, "f.txt");
        }
        break;
    }

    case 14u:
    {
        // Fuzz NfsLoopbackServer wire RPC request parser.
        const bool use_rm = (len > 0u) ? ((buf[0] & 1u) != 0u) : true;
        const u8* wire = (len > 0u) ? (buf + 1u) : buf;
        const usize wire_len = (len > 0u) ? (len - 1u) : 0u;
        NfsLoopbackInit(&g_fuzz_loopback_srv, "/export", use_rm);
        const NfsTransport lb = NfsLoopbackTransport(&g_fuzz_loopback_srv);
        if (wire_len > 0u)
        {
            (void)lb.write(lb.ctx, wire, static_cast<u32>(wire_len));
            (void)lb.read(lb.ctx, g_read_out_buf, sizeof(g_read_out_buf));
        }
        break;
    }

    default:
    {
        // Mode 15: combined sweep across core byte parsers.
        FuzzModeXdrReader(buf, len);
        FuzzModeRpcHeaders(buf, len);
        u16 port = 0u;
        const u32 match_xid = (len >= 4u) ? LoadBe32(buf) : 0x2001u;
        (void)NfsPortmapDecodeGetPortReply(buf, len, match_xid, &port);
        FuzzModeTcpFramer(buf, len);
        break;
    }
    }

    return 0;
}
