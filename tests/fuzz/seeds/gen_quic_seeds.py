#!/usr/bin/env python3
'''Seed corpus for tests/fuzz/fuzz_quic.cpp.

Byte 0 of every seed selects the harness entry point (mode = b % 8,
knobs = b // 8), matching fuzz_quic.cpp. The Initial seeds use the
RFC 9001 Appendix A.2 client header and DCID 8394c8f03e515708 and are
protected with the stdlib-only AES-128-GCM below, so the fuzzer starts
past the AEAD tag check; the mode-6 seeds do the same for Handshake and
1-RTT packets under the harness's fixed keys. The crypto is self-checked against FIPS-197,
the GCM spec test cases 1-2 and the RFC 9001 A.1 client keys; no seed
is written if any check fails.

Usage: gen_quic_seeds.py [OUT_DIR]   (default: tests/fuzz/corpus/quic)
'''

import hashlib
import hmac
import os
import sys

A2_DCID = bytes.fromhex('8394c8f03e515708')
A2_HEADER_HEX = 'c300000001088394c8f03e5157080000449e00000002'
QUIC_V1_SALT = bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a')


def check(ok, what):
    if not ok:
        sys.exit('gen_quic_seeds: self-check FAILED: ' + what)


def xtime(a):
    a <<= 1
    return a ^ 0x11B if a & 0x100 else a


def build_sbox():
    exp, log = [0] * 255, [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x ^= xtime(x)  # multiply by the generator 0x03
    sbox = []
    for a in range(256):
        inv = 0 if a == 0 else exp[(255 - log[a]) % 255]
        s = inv
        for r in range(1, 5):
            s ^= ((inv << r) | (inv >> (8 - r))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = build_sbox()


def expand_key(key):
    words = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(words[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        words.append([words[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def aes_encrypt_block(round_keys, block):
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows
        if rnd != 10:
            mixed = []
            for c in range(4):
                col = s[4 * c:4 * c + 4]
                t = col[0] ^ col[1] ^ col[2] ^ col[3]
                mixed += [col[j] ^ t ^ xtime(col[j] ^ col[(j + 1) % 4]) for j in range(4)]
            s = mixed
        s = [s[i] ^ round_keys[rnd][i] for i in range(16)]
    return bytes(s)


def gf_mul(x, y):
    r = 0xE1 << 120
    z = 0
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= x
        x = (x >> 1) ^ r if x & 1 else x >> 1
    return z


def ghash(h, aad, ct):
    def blocks(data):
        data = data + bytes((-len(data)) % 16)
        return [int.from_bytes(data[i:i + 16], 'big') for i in range(0, len(data), 16)]
    y = 0
    for block in blocks(aad) + blocks(ct) + [((len(aad) * 8) << 64) | (len(ct) * 8)]:
        y = gf_mul(y ^ block, h)
    return y


def aes_gcm_seal(key, iv, aad, plaintext):
    rk = expand_key(key)
    h = int.from_bytes(aes_encrypt_block(rk, bytes(16)), 'big')
    ct = bytearray()
    for i in range(0, len(plaintext), 16):
        stream = aes_encrypt_block(rk, iv + (2 + i // 16).to_bytes(4, 'big'))
        ct += bytes(a ^ b for a, b in zip(plaintext[i:i + 16], stream))
    j0 = int.from_bytes(aes_encrypt_block(rk, iv + (1).to_bytes(4, 'big')), 'big')
    tag = (j0 ^ ghash(h, aad, bytes(ct))).to_bytes(16, 'big')
    return bytes(ct) + tag


def hkdf_expand_label(secret, label, length):
    full = b'tls13 ' + label
    info = length.to_bytes(2, 'big') + bytes([len(full)]) + full + bytes(1)
    out, block, counter = b'', b'', 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def initial_keys(dcid, label):
    initial = hmac.new(QUIC_V1_SALT, dcid, hashlib.sha256).digest()
    secret = hkdf_expand_label(initial, label, 32)
    return (hkdf_expand_label(secret, b'quic key', 16), hkdf_expand_label(secret, b'quic iv', 12),
            hkdf_expand_label(secret, b'quic hp', 16))


def protect(header, pn, plaintext, keys):
    '''Seal `header` + 4-byte packet number; the low bits of byte 0 say so.'''
    key, iv, hp = keys
    header += pn.to_bytes(4, 'big')
    pn_offset = len(header) - 4
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, 'big')))
    packet = bytearray(header + aes_gcm_seal(key, nonce, header, plaintext))
    mask = aes_encrypt_block(expand_key(hp), bytes(packet[pn_offset + 4:pn_offset + 20]))
    packet[0] ^= mask[0] & (0x0F if packet[0] & 0x80 else 0x1F)
    for i in range(4):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet), header


def protect_initial(dcid, pn, plaintext, keys):
    header = (bytes([0xC3]) + (1).to_bytes(4, 'big') + bytes([len(dcid)]) + dcid + bytes([0, 0])
              + (0x4000 | (len(plaintext) + 20)).to_bytes(2, 'big'))
    return protect(header, pn, plaintext, keys)


# The fixed keys and connection ids of fuzz_quic.cpp modes 6 and 7.
FIXED_KEYS = (bytes(range(0x10, 0x20)), bytes(range(0x30, 0x3C)), bytes(range(0x50, 0x60)))
FIXED_DCID = bytes(range(0xD0, 0xD8))
HANDSHAKE, SHORT, INITIAL = 0, 1, 2


def varint(v):
    if v < 0x40:
        return bytes([v])
    if v < 0x4000:
        return (0x4000 | v).to_bytes(2, 'big')
    if v < 0x40000000:
        return (0x80000000 | v).to_bytes(4, 'big')
    return (0xC000000000000000 | v).to_bytes(8, 'big')


def self_check():
    rk = expand_key(bytes(range(16)))
    check(aes_encrypt_block(rk, bytes.fromhex('00112233445566778899aabbccddeeff')).hex()
          == '69c4e0d86a7b0430d8cdb78070b4c55a', 'FIPS-197 C.1')
    check(aes_gcm_seal(bytes(16), bytes(12), b'', b'').hex() == '58e2fccefa7e3061367f1d57a4e7455a', 'GCM case 1')
    check(aes_gcm_seal(bytes(16), bytes(12), b'', bytes(16)).hex()
          == '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf', 'GCM case 2')
    key, iv, hp = initial_keys(A2_DCID, b'client in')
    check(key.hex() == '1f369613dd76d5467730efcbe3b1a22d', 'RFC 9001 A.1 client key')
    check(iv.hex() == 'fa044b2f42a3fd3b46fb255c', 'RFC 9001 A.1 client iv')
    check(hp.hex() == '9f50449e04a0e810283a1e9933adedd2', 'RFC 9001 A.1 client hp')


def build_seeds():
    seeds = []
    # Mode 0: RFC 9001 A.2 header + client keys; 1162-byte plaintext
    # (CRYPTO frame of 241 bytes + PADDING), as in A.2.
    crypto = bytes([0x01, 0x00, 0x00, 0xED, 0x03, 0x03]) + bytes(range(235))
    plaintext = bytes([0x06]) + varint(0) + (0x4000 | len(crypto)).to_bytes(2, 'big') + crypto
    plaintext += bytes(1162 - len(plaintext))
    packet, header = protect_initial(A2_DCID, 2, plaintext, initial_keys(A2_DCID, b'client in'))
    check(header.hex() == A2_HEADER_HEX, 'RFC 9001 A.2 unprotected header')
    pn_offset = len(header) - 4
    seeds += [
        ('initial-a2-protected', 0, packet),
        ('initial-a2-server-keys', 8 * 1, packet),
        ('initial-a2-unprotected', 0, header + plaintext + bytes(16)),
        ('initial-a2-sample-short', 0, packet[:pn_offset + 19]),
        ('initial-a2-sample-exact', 0, packet[:pn_offset + 20]),
    ]
    # Mode 0 with bit 7 clear: QuicParseShortHeader (1-RTT). Byte 0 of the
    # mode-0 payload is the header byte (fixed bit set, spin/key-phase 0,
    # 2-byte packet number); the DCID length knob is data[0] / 8.
    seeds += [
        ('short-header-dcid8', 0 + 8 * 8, bytes([0x41]) + bytes(range(1, 9)) + bytes(range(0x20, 0x30))),
        ('short-header-dcid0', 0, bytes([0x40]) + bytes(range(0x20, 0x30))),
    ]
    # Mode 1: one seed per RFC 9000 s.19 frame type, plus all of them chained.
    frames = [
        ('ping', bytes([0x01])),
        ('padding', bytes(8)),
        ('ack', bytes([0x02]) + varint(10) + varint(0) + varint(1) + varint(2) + varint(1) + varint(1)),
        ('ack-ecn', bytes([0x03]) + varint(5) + varint(0) + varint(0) + varint(1) + varint(1) + varint(2) + varint(3)),
        ('crypto', bytes([0x06]) + varint(0) + varint(5) + b'hello'),
        ('stream-off-len-fin', bytes([0x0F]) + varint(4) + varint(0) + varint(3) + b'abc'),
        ('max-data', bytes([0x10]) + varint(1024)),
        ('close-transport', bytes([0x1C]) + varint(0) + varint(6) + varint(3) + b'bad'),
        ('close-app', bytes([0x1D]) + varint(0) + varint(2) + b'ok'),
        ('handshake-done', bytes([0x1E])),
        ('stream-implicit-len', bytes([0x08]) + varint(0) + b'rest-of-packet'),
    ]
    seeds += [('frame-' + name, 1, body) for name, body in frames]
    seeds.append(('frames-chained', 1, b''.join(body for _, body in frames)))
    seeds.append(('frames-a2-plaintext', 1, plaintext))
    # Mode 2: transport parameters (RFC 9000 s.18), incl. a GREASE id.
    def tp(pid, value):
        return varint(pid) + varint(len(value)) + value
    seeds.append(('tparams', 2, tp(0x01, varint(30000)) + tp(0x04, varint(1048576)) + tp(0x02, bytes(range(16)))
                  + tp(0x0F, A2_DCID) + tp(0x0C, b'') + tp(0x0E, varint(2)) + tp(0x1A2A, b'')))
    # Mode 3: HTTP/3 control + request stream frames.
    def h3(ftype, payload):
        return varint(ftype) + varint(len(payload)) + payload
    settings = varint(0x01) + varint(0) + varint(0x06) + varint(16384) + varint(0x07) + varint(0)
    seeds.append(('h3-stream', 3, h3(0x04, settings) + h3(0x00, b'hello') + h3(0x01, bytes([0x00, 0x00, 0xD1]))
                  + h3(0x07, varint(4))))
    seeds.append(('h3-settings-body', 3, settings))
    # Mode 4: QPACK static indexed field lines (RFC 9204 s.4.5.2).
    seeds += [
        ('qpack-17', 4, bytes([0xD1])),
        ('qpack-98', 4, bytes([0xFF, 0x23])),
        ('qpack-99-oob', 4, bytes([0xFF, 0x24])),
        ('qpack-prefixed', 4, bytes([0x00, 0x00, 0xD1, 0xD9])),
    ]
    # Mode 5: RFC 9000 A.1 varints and the A.3 packet-number example.
    for hexval in ('c2197c5eff14e88c', '9d7f3e7d', '7bbd', '25', '4025'):
        seeds.append(('varint-' + hexval, 5, bytes.fromhex(hexval)))
    seeds.append(('pn-a3', 5, (0xA82F30EA).to_bytes(8, 'big') + (0x9B32).to_bytes(4, 'big') + bytes([1])))
    # Mode 6: packets as a peer sends them, [dcid len][u16 largest pn][packet].
    # sample-short ends one byte before the header protection sample does.
    crypto_frame = dict(frames)['crypto']
    long_head = bytes([0xE3]) + (1).to_bytes(4, 'big') + bytes([8]) + FIXED_DCID + bytes([4]) + b'peer'
    handshake, head = protect(long_head + (0x4000 | (len(crypto_frame) + 20)).to_bytes(2, 'big'), 7, crypto_frame,
                              FIXED_KEYS)
    hs_pn = len(head) - 4
    # Opens under the same keys, but is not the kind of packet that was asked for.
    initial, _ = protect(bytes([0xC3]) + long_head[1:] + bytes([0, 0x40, len(crypto_frame) + 20]), 7, crypto_frame,
                         FIXED_KEYS)
    one_rtt, head = protect(bytes([0x43]) + FIXED_DCID, 9, dict(frames)['stream-off-len-fin'], FIXED_KEYS)
    prefix = bytes([8, 6, 0])
    raw_hs, raw_short = 6 + 8 * HANDSHAKE, 6 + 8 * SHORT
    seeds += [
        ('handshake-protected', raw_hs, prefix + handshake),
        ('handshake-coalesced', raw_hs, prefix + handshake + one_rtt),
        ('handshake-is-initial', raw_hs, prefix + initial),
        ('initial-is-handshake', 6 + 8 * INITIAL, prefix + handshake),
        ('handshake-truncated', raw_hs, prefix + handshake[:-1]),
        ('handshake-length-19', raw_hs, prefix + handshake[:hs_pn - 2] + bytes([0x40, 19]) + handshake[hs_pn:hs_pn + 19]),
        ('short-protected', raw_short, prefix + one_rtt),
        ('short-sample-short', raw_short, prefix + one_rtt[:len(head) - 4 + 19]),
        ('short-dcid-21', raw_short, bytes([21, 6, 0]) + one_rtt),
    ]
    # Mode 7: [shape][dcid len][scid len][delta][u64 pn][u16 position][mask][frames].
    chained = b''.join(body for _, body in frames)
    for name, kind in (('handshake', HANDSHAKE), ('short', SHORT), ('initial', INITIAL)):
        def sealed(shape, delta, pn, position, mask, body, kind=kind):
            return (7 + 8 * kind, bytes([shape, 8, 4, delta]) + pn.to_bytes(8, 'little')
                    + position.to_bytes(2, 'little') + bytes([mask]) + body)
        seeds += [
            ('sealed-' + name, *sealed(0x03, 1, 7, 0, 0, chained)),
            ('sealed-' + name + '-reserved', *sealed(0x05, 1, 7, 0, 0, crypto_frame)),
            ('sealed-' + name + '-tampered', *sealed(0x01, 1, 7, 30, 0x01, crypto_frame)),
        ]
    # A 1-byte packet number across its 256 boundary, and the last one there is.
    seeds += [
        ('sealed-pn-wrap', 7 + 8 * SHORT, bytes([0x10, 20, 0, 126]) + (0x141).to_bytes(8, 'little') + bytes(3) + chained),
        ('sealed-pn-last', 7 + 8 * HANDSHAKE, bytes([0x00, 0, 20, 1]) + ((1 << 62) - 1).to_bytes(8, 'little') + bytes(3)
         + chained),
    ]
    return seeds


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, '..', 'corpus', 'quic')
    self_check()
    os.makedirs(out, exist_ok=True)
    seeds = build_seeds()
    for name, selector, body in seeds:
        with open(os.path.join(out, 'seed-' + name), 'wb') as f:
            f.write(bytes([selector]) + body)
    print('gen_quic_seeds: wrote %d seeds to %s' % (len(seeds), out))


if __name__ == '__main__':
    main()
