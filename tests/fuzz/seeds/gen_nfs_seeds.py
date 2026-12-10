#!/usr/bin/env python3
# DuetOS ONC-RPC v2 / XDR + NFSv3 + MOUNT v3 + Portmapper v2 + TCP RM
# fuzz seed generator.
#
# WHAT  Emits protocol-valid XDR primitives, ONC-RPC v2 CALL/REPLY headers,
#       AUTH_SYS bodies, NFSv3 file handles / fattr3 / sattr3 structs,
#       Portmapper v2 GETPORT replies, single- and multi-fragment RFC 5531
#       TCP Record Marking frames, and complete fuzz-transport RPC reply
#       streams matching `fuzz_nfs.cpp`'s byte-0 selector layout (modes 0..15).
#
# WHY   ONC-RPC v2 and NFSv3 validate XIDs, record-mark lengths, XDR 4-byte
#       zero padding, strict {0,1} booleans, and status discriminators before
#       descending into attributes, file data, and READDIRPLUS entry chains.
#       Seeding all 16 selector modes gets libFuzzer past header gates on
#       cycle 1.
#
# USAGE  python3 gen_nfs_seeds.py <out_dir>

import os
import struct
import sys


def xdr_u32(val: int) -> bytes:
    return struct.pack(">I", val & 0xFFFFFFFF)


def xdr_i32(val: int) -> bytes:
    return struct.pack(">i", val)


def xdr_u64(val: int) -> bytes:
    return struct.pack(">Q", val & 0xFFFFFFFFFFFFFFFF)


def xdr_i64(val: int) -> bytes:
    return struct.pack(">q", val)


def xdr_bool(flag: bool) -> bytes:
    return xdr_u32(1 if flag else 0)


def xdr_pad(n: int) -> bytes:
    rem = n & 3
    return b"\x00" * ((4 - rem) & 3)


def xdr_opaque(data: bytes) -> bytes:
    return xdr_u32(len(data)) + data + xdr_pad(len(data))


def xdr_string(text: str) -> bytes:
    return xdr_opaque(text.encode("ascii"))


def rm_frag(payload: bytes, last: bool = True) -> bytes:
    word = (0x80000000 if last else 0) | (len(payload) & 0x7FFFFFFF)
    return xdr_u32(word) + payload


def rpc_auth_none() -> bytes:
    return xdr_u32(0) + xdr_u32(0)


def rpc_accepted_reply(xid: int, accept_stat: int = 0) -> bytes:
    return (
        xdr_u32(xid)
        + xdr_u32(1)  # REPLY
        + xdr_u32(0)  # MSG_ACCEPTED
        + rpc_auth_none()
        + xdr_u32(accept_stat)
    )


def rpc_call_header(xid: int, prog: int, vers: int, proc: int, cred: bytes | None = None) -> bytes:
    cred_wire = rpc_auth_none() if cred is None else cred
    return (
        xdr_u32(xid)
        + xdr_u32(0)  # CALL
        + xdr_u32(2)  # RPC version 2
        + xdr_u32(prog)
        + xdr_u32(vers)
        + xdr_u32(proc)
        + cred_wire
        + rpc_auth_none()
    )


def encode_auth_sys_body(stamp: int, machine: str, uid: int, gid: int, aux_gids: list[int]) -> bytes:
    out = xdr_u32(stamp) + xdr_string(machine) + xdr_u32(uid) + xdr_u32(gid) + xdr_u32(len(aux_gids))
    for g in aux_gids:
        out += xdr_u32(g)
    return out


def encode_fattr3(ftype: int = 1, mode: int = 0o644, size: int = 16, fileid: int = 2) -> bytes:
    return (
        xdr_u32(ftype)
        + xdr_u32(mode)
        + xdr_u32(1)       # nlink
        + xdr_u32(1000)    # uid
        + xdr_u32(1000)    # gid
        + xdr_u64(size)    # size
        + xdr_u64(size)    # used
        + xdr_u32(0)       # rdev_major
        + xdr_u32(0)       # rdev_minor
        + xdr_u64(1)       # fsid
        + xdr_u64(fileid)  # fileid
        + xdr_u32(1700000000) + xdr_u32(123456)  # atime
        + xdr_u32(1700000001) + xdr_u32(234567)  # mtime
        + xdr_u32(1700000002) + xdr_u32(345678)  # ctime
    )


def encode_sattr3() -> bytes:
    return (
        xdr_bool(True) + xdr_u32(0o644)
        + xdr_bool(True) + xdr_u32(1000)
        + xdr_bool(True) + xdr_u32(1000)
        + xdr_bool(True) + xdr_u64(4096)
        + xdr_u32(2) + xdr_u32(1700000000) + xdr_u32(500)
        + xdr_u32(1)
    )


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    # Mode 0: XDR primitives sequence matching FuzzModeXdrReader
    xdr_seq = (
        xdr_u32(0x12345678)
        + xdr_i32(-42)
        + xdr_u64(0x0102030405060708)
        + xdr_i64(-1024)
        + xdr_bool(True)
        + b"FIXEDOPAQUE!"  # 12 bytes
        + xdr_opaque(b"duetos-view")
        + xdr_opaque(b"copy-data")
        + xdr_string("hello-xdr")
    )

    # Mode 1: Record mark + RPC accepted reply header
    reply_hdr_ok = rpc_accepted_reply(0x2001, 0)
    reply_hdr_rm = rm_frag(reply_hdr_ok, True)

    # Mode 2: AUTH_SYS body
    auth_sys_body = encode_auth_sys_body(42, "duetos-host", 1000, 1000, [4, 24, 27])

    # Mode 3: NFSv3 file handle
    fh_bytes = b"DNF3\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x02"
    fh_xdr = xdr_opaque(fh_bytes)

    # Mode 4 & 5: fattr3 and sattr3
    fattr_reg = encode_fattr3(1, 0o644, 128, 7)
    fattr_dir = encode_fattr3(2, 0o755, 0, 1)
    sattr_full = encode_sattr3()

    # Mode 6: Portmapper v2 GETPORT reply (port 2049)
    pmap_reply = rpc_accepted_reply(0x12345678, 0) + xdr_u32(2049)

    # Mode 7: Multi-fragment + pipelined TCP Record Marking frames
    multi_frag_wire = (
        rm_frag(reply_hdr_ok[:12], False)
        + rm_frag(reply_hdr_ok[12:], True)
        + rm_frag(pmap_reply, True)
    )

    # Mode 8: MOUNT v3 MNT reply (XID 0x2001)
    mnt_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)  # MNT3_OK
        + fh_xdr
        + xdr_u32(2) + xdr_u32(1) + xdr_u32(0)  # AUTH_SYS, AUTH_NONE
    )

    # Mode 9: NfsStatPath("/dir/file.txt") -> LOOKUP("dir") (0x2001) + LOOKUP("file.txt") (0x2002)
    lookup_dir_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)  # NFS3_OK
        + fh_xdr
        + xdr_bool(True) + fattr_dir
        + xdr_bool(False)
    )
    lookup_file_reply = (
        rpc_accepted_reply(0x2002, 0)
        + xdr_u32(0)  # NFS3_OK
        + fh_xdr
        + xdr_bool(True) + fattr_reg
        + xdr_bool(False)
    )
    stat_stream = rm_frag(lookup_dir_reply, True) + rm_frag(lookup_file_reply, True)

    # Mode 10: NfsReadFile("/file.bin") -> LOOKUP("file.bin") (0x2001) + READ (0x2002)
    lookup_bin_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)
        + fh_xdr
        + xdr_bool(True) + fattr_reg
        + xdr_bool(False)
    )
    file_payload = b"Hello DuetOS NFSv3!"
    read_reply = (
        rpc_accepted_reply(0x2002, 0)
        + xdr_u32(0)  # NFS3_OK
        + xdr_bool(True) + encode_fattr3(1, 0o644, len(file_payload), 7)
        + xdr_u32(len(file_payload))
        + xdr_bool(True)  # eof
        + xdr_opaque(file_payload)
    )
    read_stream = rm_frag(lookup_bin_reply, True) + rm_frag(read_reply, True)

    # Mode 11: NfsListDirStream("/") -> READDIRPLUS (0x2001)
    readdir_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)  # NFS3_OK
        + xdr_bool(True) + fattr_dir
        + b"\x01\x02\x03\x04\x05\x06\x07\x08"  # cookieverf
        + xdr_bool(True)       # entry follows
        + xdr_u64(7)           # fileid
        + xdr_string("readme.txt")
        + xdr_u64(1)           # cookie
        + xdr_bool(True) + fattr_reg
        + xdr_bool(True) + fh_xdr
        + xdr_bool(False)      # no more entries
        + xdr_bool(True)       # eof
    )

    # Mode 12: NfsSocketSession TCP (stale XID + real MNT reply) and UDP
    stale_reply = rpc_accepted_reply(0xDEADBEEF, 0)
    sess_tcp_wire = rm_frag(stale_reply, True) + rm_frag(mnt_reply[:16], False) + rm_frag(mnt_reply[16:], True)
    sess_udp_wire = struct.pack(">H", len(stale_reply)) + stale_reply + struct.pack(">H", len(mnt_reply)) + mnt_reply

    # Mode 13: Direct GETATTR / WRITE / CREATE / REMOVE replies
    getattr_reply = rpc_accepted_reply(0x2001, 0) + xdr_u32(0) + fattr_reg
    write_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)
        + xdr_bool(False)  # pre_op
        + xdr_bool(False)  # post_op
        + xdr_u32(4)       # count
        + xdr_u32(2)       # FILE_SYNC
        + b"\x57\x52\x4D\x33\x00\x00\x00\x01"
    )
    create_reply = (
        rpc_accepted_reply(0x2001, 0)
        + xdr_u32(0)
        + xdr_bool(True) + fh_xdr
        + xdr_bool(True) + fattr_reg
        + xdr_bool(False) + xdr_bool(False)
    )
    remove_reply = rpc_accepted_reply(0x2001, 0) + xdr_u32(0) + xdr_bool(False) + xdr_bool(False)

    # Mode 14: Loopback server inbound MOUNT v3 MNT call
    mnt_call = rpc_call_header(0x3001, 100005, 3, 1) + xdr_string("/export")

    seeds = {
        "00_xdr_primitives.bin": bytes([0]) + xdr_seq,
        "01_rpc_rm_reply_hdr.bin": bytes([1]) + reply_hdr_rm,
        "02_auth_sys_body.bin": bytes([2]) + auth_sys_body,
        "03_nfs_file_handle.bin": bytes([3]) + fh_xdr,
        "04_nfs_fattr3.bin": bytes([4]) + fattr_reg,
        "05_nfs_sattr3.bin": bytes([5]) + sattr_full,
        "06_portmap_getport_reply.bin": bytes([6]) + pmap_reply,
        "07_tcp_framer_multifrag.bin": bytes([7]) + multi_frag_wire,
        "08_mount_export_rm.bin": bytes([8, 1]) + rm_frag(mnt_reply, True),
        "08_mount_export_raw.bin": bytes([8, 0]) + mnt_reply,
        "09_stat_path_rm.bin": bytes([9, 1]) + stat_stream,
        "10_read_file_rm.bin": bytes([10, 1]) + read_stream,
        "11_list_dir_stream_rm.bin": bytes([11, 1]) + rm_frag(readdir_reply, True),
        "12_socket_session_tcp.bin": bytes([12, 1]) + sess_tcp_wire,
        "12_socket_session_udp.bin": bytes([12, 0]) + sess_udp_wire,
        "13_direct_getattr.bin": bytes([13, 0]) + rm_frag(getattr_reply, True),
        "13_direct_write.bin": bytes([13, 1]) + rm_frag(write_reply, True),
        "13_direct_create.bin": bytes([13, 2]) + rm_frag(create_reply, True),
        "13_direct_remove.bin": bytes([13, 3]) + rm_frag(remove_reply, True),
        "14_loopback_mnt_call.bin": bytes([14, 1]) + rm_frag(mnt_call, True),
        "15_combined_sweep.bin": bytes([15]) + rm_frag(pmap_reply, True),
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_nfs_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
