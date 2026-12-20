#!/usr/bin/env python3
# Seeds for fuzz_http: 6-byte control prefix (flags, 4-byte slice schedule,
# split byte) followed by the response stream(s).
# USAGE  python3 gen_http_seeds.py <out_dir>

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S


def mk(flags, resp, sched=(255, 255, 255, 255), split=255):
    return bytes([flags]) + bytes(sched) + bytes([split]) + resp


def main():
    d = S.out_dir("http")
    cl = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nSet-Cookie: a=b; Path=/\r\n\r\nhello"
    chunked = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: ETag\r\n\r\n"
               b"5\r\nHello\r\n6\r\n World\r\n0\r\nETag: \"abc\"\r\n\r\n")
    redir_abs = (b"HTTP/1.1 302 Found\r\nLocation: http://example.org/next\r\nContent-Length: 0\r\n\r\n")
    redir_rel = (b"HTTP/1.1 301 Moved\r\nLocation: /other?q=1\r\nContent-Length: 0\r\n\r\n")
    second = cl
    interim = b"HTTP/1.1 100 Continue\r\n\r\n" + cl
    eof_body = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nbody until close"
    smuggle = b"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nContent-Length: 3\r\n\r\nabc"
    S.write(d, "cl", mk(0, cl))
    S.write(d, "chunked", mk(0, chunked))
    S.write(d, "chunked_1byte", mk(0, chunked, sched=(0, 0, 0, 0)))
    S.write(d, "chunked_sink", mk(2, chunked))
    S.write(d, "post_cl", mk(1, cl))
    S.write(d, "interim", mk(0, interim))
    S.write(d, "eof_body", mk(0, eof_body))
    S.write(d, "smuggle", mk(0, smuggle))
    S.write(d, "fail_midbody", mk(4, cl))
    S.write(d, "redir_abs", mk(0, redir_abs + second, split=len(redir_abs) * 255 // (len(redir_abs) + len(second)) + 1))
    S.write(d, "redir_rel", mk(0, redir_rel + second, split=len(redir_rel) * 255 // (len(redir_rel) + len(second)) + 1))
    for suffix, m in S.mutants(mk(0, cl), [6, 14, 20, 40, 70]):
        S.write(d, "cl_" + suffix, m)


main()
