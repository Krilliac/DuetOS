//! DuetOS TLS 1.2 record + handshake parsers.
//!
//! Pure no_std byte walkers over untrusted server-supplied TLS
//! bytes. Five entry points are exposed to the C++ caller in
//! `kernel/net/tls.cpp`:
//!
//! * `duetos_tls_peek_record` — 5-byte record header
//! * `duetos_tls_peek_handshake` — 4-byte handshake header
//! * `duetos_tls_parse_server_hello` — ServerHello body
//! * `duetos_tls_parse_certificate_leaf` — Certificate-message body
//! * `duetos_tls_parse_server_key_exchange` — ServerKeyExchange (ECDHE X25519)
//! * `duetos_tls_parse_server_hello_done` — ServerHelloDone body
//!
//! TLS 1.3 (RFC 8446) ingress parsers sit alongside them:
//!
//! * `duetos_tls13_parse_server_hello` — ServerHello / HelloRetryRequest
//! * `duetos_tls13_parse_certificate` — Certificate (leaf + intermediates)
//! * `duetos_tls13_parse_encrypted_extensions` — EncryptedExtensions
//! * `duetos_tls13_parse_cert_verify` — CertificateVerify
//! * `duetos_tls13_strip_inner_plaintext` — inner-plaintext padding strip
//! * `duetos_tls13_parse_new_session_ticket` — NewSessionTicket
//!
//! The parser core uses bounds-checked slice traversal with no
//! unchecked indexing; the `unsafe` blocks are confined to the FFI
//! wall where a `*const u8 + len` is converted to a `&[u8]`. Every
//! length comparison uses `usize` arithmetic so a hostile peer
//! cannot drive a `u32` length close to `u32::MAX` into a sign-
//! flip overflow.
//!
//! Behaviour MUST match the prior C++ implementation in tls.cpp
//! 1:1 — the existing `fuzz_tls` harness pins the contract and
//! the `TlsSelfTest` boot sentinel verifies known-good fixtures.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::{ptr, slice};

// TLS 1.2 protocol constants. Mirrors kVersionTls12 +
// kCipherTls{EcdheEcdsa,EcdheRsa,Rsa}Aes128GcmSha256 + kServerRandomBytes in tls.h.
const VERSION_TLS12: u16 = 0x0303;
const CIPHER_TLS_RSA_AES128_GCM_SHA256: u16 = 0x009C;
const CIPHER_TLS_ECDHE_ECDSA_AES128_GCM_SHA256: u16 = 0xC02B;
const CIPHER_TLS_ECDHE_RSA_AES128_GCM_SHA256: u16 = 0xC02F;
const CURVE_TYPE_NAMED_CURVE: u8 = 3;
const SERVER_RANDOM_BYTES: usize = 32;

/// Record-layer header. C++ caller copies this into its own
/// `RecordView` struct (declared in `tls.h`).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosTlsRecordView {
    pub content_type: u8,
    pub version: u16,
    pub length: u16,
    /// Points at the first byte AFTER the 5-byte record header,
    /// inside the caller-supplied buffer. Valid only while the
    /// caller's buffer is live.
    pub payload: *const u8,
}

/// Handshake-layer header.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosTlsHandshakeView {
    pub kind: u8,
    pub length: u32,
    /// Points at the first byte AFTER the 4-byte handshake header.
    pub body: *const u8,
}

/// Parsed TLS 1.2 ServerKeyExchange body (RFC 4492 / RFC 8422, X25519).
/// `signature` points into the caller's `body` buffer and is valid only while
/// that buffer is live. `params_len` is the byte length of `ServerECDHParams`
/// at `body[0..params_len]` (36 for X25519: 1 curve_type + 2 named_curve +
/// 1 point_len + 32 pubkey; 69 for secp256r1 with a 65-byte point) over which
/// the signature is computed.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DuetosTlsServerKeyExchangeView {
    pub named_curve: u16,
    pub sig_scheme: u16,
    pub params_len: u32,
    pub sig_len: u16,
    /// Valid bytes of `server_pubkey`: 32 (x25519) or 65 (secp256r1, uncompressed).
    pub point_len: u8,
    pub server_pubkey: [u8; 65],
    pub signature: *const u8,
}

impl Default for DuetosTlsServerKeyExchangeView {
    fn default() -> Self {
        Self {
            named_curve: 0,
            sig_scheme: 0,
            params_len: 0,
            sig_len: 0,
            point_len: 0,
            server_pubkey: [0u8; 65],
            signature: ptr::null(),
        }
    }
}

// SAFETY: Convert a (ptr, len) pair from the C ABI into a Rust
// slice. Null ptr or zero len returns None. The caller's
// contract is that `ptr` is readable for `len` bytes; the parsers
// only index through bounds-checked slice operations after this
// point.
unsafe fn buf_as_slice(buf: *const u8, len: u32, _scope: &()) -> Option<&[u8]> {
    if buf.is_null() {
        return None;
    }
    if len == 0 {
        return Some(&[]);
    }
    // SAFETY: caller guarantees `buf .. buf + len` is readable.
    Some(unsafe { slice::from_raw_parts(buf, len as usize) })
}

fn load_u16_be(buf: &[u8], offset: usize) -> u16 {
    (u16::from(buf[offset]) << 8) | u16::from(buf[offset + 1])
}

fn load_u24_be(buf: &[u8], offset: usize) -> u32 {
    (u32::from(buf[offset]) << 16) | (u32::from(buf[offset + 1]) << 8) | u32::from(buf[offset + 2])
}

/// Parse one TLS record header out of `buf[0..len)`. Returns
/// `true` and populates `*out` on success. Does NOT validate
/// that the payload bytes are present in `buf` — that's the
/// caller's job. Matches `TlsPeekRecord` semantics.
///
/// # Safety
/// `buf` must point to at least `len` readable bytes; `out` must
/// point to a writable `DuetosTlsRecordView`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_peek_record(buf: *const u8, len: u32, out: *mut DuetosTlsRecordView) -> bool {
    if out.is_null() {
        return false;
    }
    let buf_scope = ();
    let Some(s) = (unsafe { buf_as_slice(buf, len, &buf_scope) }) else {
        return false;
    };
    if s.len() < 5 {
        return false;
    }
    let view = DuetosTlsRecordView {
        content_type: s[0],
        version: load_u16_be(s, 1),
        length: load_u16_be(s, 3),
        // SAFETY: `s[5..]` is in bounds (checked above); the
        // raw pointer is valid for the same lifetime as the
        // caller's input.
        payload: unsafe { buf.add(5) },
    };
    // SAFETY: `out` is a valid pointer per the FFI contract.
    unsafe { ptr::write(out, view) };
    true
}

/// Parse one TLS handshake header out of `buf[0..len)`. Matches
/// `TlsPeekHandshake`: returns `false` if the declared body
/// length doesn't fit in the remaining buffer (this differs from
/// `TlsPeekRecord`, which leaves length validation to the caller).
///
/// # Safety
/// `buf` must point to at least `len` readable bytes; `out` must
/// point to a writable `DuetosTlsHandshakeView`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_peek_handshake(buf: *const u8, len: u32, out: *mut DuetosTlsHandshakeView) -> bool {
    if out.is_null() {
        return false;
    }
    let buf_scope = ();
    let Some(s) = (unsafe { buf_as_slice(buf, len, &buf_scope) }) else {
        return false;
    };
    if s.len() < 4 {
        return false;
    }
    let body_len = load_u24_be(s, 1);
    // The body must fit in `len - 4`. Use checked_sub so a
    // bogus s.len() < 4 path (already excluded above) couldn't
    // wrap-around regardless.
    let remaining = match (s.len() as u32).checked_sub(4) {
        Some(v) => v,
        None => return false,
    };
    if body_len > remaining {
        return false;
    }
    let view = DuetosTlsHandshakeView {
        kind: s[0],
        length: body_len,
        // SAFETY: `s[4..]` is in bounds (checked above).
        body: unsafe { buf.add(4) },
    };
    // SAFETY: caller-provided `out`.
    unsafe { ptr::write(out, view) };
    true
}

/// Parse a ServerHello body (RFC 5246 §7.4.1.3). Matches
/// `TlsParseServerHello`:
///
///   ProtocolVersion server_version;       // 2 bytes
///   Random          random;               // 32 bytes
///   SessionID       session_id<0..32>;    // 1-byte length + body
///   CipherSuite     cipher_suite;         // 2 bytes
///   CompressionMethod compression_method; // 1 byte
///   Extension       extensions<0..2^16-1>; // optional, 2-byte len + body
///
/// Rejects any cipher other than the three supported AES-128-GCM suites
/// (0xC02B ECDHE-ECDSA, 0xC02F ECDHE-RSA, 0x009C RSA).
/// Rejects any compression other than null.
///
/// # Safety
/// `body` readable for `len` bytes; `server_random` writable for
/// 32 bytes; `out_cipher` writable for a `u16`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_parse_server_hello(
    body: *const u8,
    len: u32,
    server_random: *mut u8,
    out_cipher: *mut u16,
) -> bool {
    if server_random.is_null() || out_cipher.is_null() {
        return false;
    }
    let body_scope = ();
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    // 2 (version) + 32 (random) + 1 (sid len) + 2 (cipher) + 1 (comp) = 38
    const MIN_LEN: usize = 2 + SERVER_RANDOM_BYTES + 1 + 2 + 1;
    if s.len() < MIN_LEN {
        return false;
    }
    if load_u16_be(s, 0) != VERSION_TLS12 {
        return false;
    }
    // SAFETY: `server_random` is writable for 32 bytes per
    // FFI contract; `s[2..34]` is in bounds (checked above).
    unsafe { ptr::copy_nonoverlapping(s[2..].as_ptr(), server_random, SERVER_RANDOM_BYTES) };
    let mut off: usize = 2 + SERVER_RANDOM_BYTES;
    let sid_len = s[off] as usize;
    off += 1;
    if sid_len > 32 || off + sid_len + 2 + 1 > s.len() {
        return false;
    }
    off += sid_len;
    let cipher = load_u16_be(s, off);
    off += 2;
    if !matches!(
        cipher,
        CIPHER_TLS_ECDHE_ECDSA_AES128_GCM_SHA256
            | CIPHER_TLS_ECDHE_RSA_AES128_GCM_SHA256
            | CIPHER_TLS_RSA_AES128_GCM_SHA256
    ) {
        return false;
    }
    let compression = s[off];
    off += 1;
    if compression != 0 {
        return false;
    }
    // Extensions are optional. If `off` reached `s.len()`, the
    // server omitted them. Otherwise the 2-byte length prefix
    // must be present AND fit.
    if off < s.len() {
        if off + 2 > s.len() {
            return false;
        }
        let ext_len = load_u16_be(s, off) as usize;
        off += 2;
        if off + ext_len > s.len() {
            return false;
        }
    }
    // SAFETY: `out_cipher` is a valid pointer per FFI contract.
    unsafe { ptr::write(out_cipher, cipher) };
    true
}

/// Parse a Certificate message body (RFC 5246 §7.4.2):
///
///   opaque ASN.1Cert<1..2^24-1>;
///   struct { ASN.1Cert certificate_list<0..2^24-1>; } Certificate;
///
/// 3-byte total list length, then a stream of `[3-byte cert
/// length | cert bytes]` entries. Returns a slice over the LEAF
/// certificate (first entry).
///
/// # Safety
/// `body` readable for `len` bytes; `out_leaf_der` writable for a
/// `*const u8`; `out_leaf_len` writable for a `u32`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_parse_certificate_leaf(
    body: *const u8,
    len: u32,
    out_leaf_der: *mut *const u8,
    out_leaf_len: *mut u32,
) -> bool {
    if out_leaf_der.is_null() || out_leaf_len.is_null() {
        return false;
    }
    let body_scope = ();
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    if s.len() < 6 {
        return false;
    }
    let list_len = load_u24_be(s, 0);
    // list_len + 3 (the 3-byte length prefix) must fit in the
    // body. Use checked_add so an attacker-controlled list_len
    // close to u32::MAX can't wrap into a smaller value that
    // accidentally fits.
    let total_expected = match list_len.checked_add(3) {
        Some(v) => v as usize,
        None => return false,
    };
    if total_expected > s.len() {
        return false;
    }
    if list_len < 3 {
        return false;
    }
    let leaf_len = load_u24_be(s, 3);
    if leaf_len == 0 {
        return false;
    }
    let leaf_plus_prefix = match leaf_len.checked_add(3) {
        Some(v) => v,
        None => return false,
    };
    if leaf_plus_prefix > list_len {
        return false;
    }
    // SAFETY: `body[6..]` is in bounds (checked above) and the
    // pointer is valid for the same lifetime as the caller's
    // input. The out-pointers are caller-provided.
    unsafe {
        ptr::write(out_leaf_der, body.add(6));
        ptr::write(out_leaf_len, leaf_len);
    }
    true
}

/// Confirm a ServerHelloDone message body is well-formed.
/// Body must be exactly 0 bytes.
///
/// # Safety
/// `_body` is unused; `len` is the count. No memory is read.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_parse_server_hello_done(_body: *const u8, len: u32) -> bool {
    len == 0
}

fn parse_server_key_exchange_core(s: &[u8]) -> Option<DuetosTlsServerKeyExchangeView> {
    let mut c = Cursor::new(s);
    // ServerECDHParams (RFC 4492 §5.4 / RFC 8422 §5.4):
    //   ECCurveType curve_type (3 = named_curve)
    //   NamedCurve  namedcurve (0x001D = x25519, 0x0017 = secp256r1)
    //   opaque      public<1..2^8-1> (32 bytes for x25519; 65-byte uncompressed point for secp256r1)
    if c.u8()? != CURVE_TYPE_NAMED_CURVE {
        return None;
    }
    let named_curve = c.u16()?;
    let expected_point_len = match named_curve {
        GROUP_X25519 => X25519_KEY_BYTES,
        GROUP_SECP256R1 => P256_POINT_BYTES,
        _ => return None,
    };
    let point_len = usize::from(c.u8()?);
    if point_len != expected_point_len {
        return None;
    }
    let pubkey = c.take(point_len)?;
    // RFC 8422 §5.4.1: only the uncompressed form (0x04) is offered in ec_point_formats.
    if named_curve == GROUP_SECP256R1 && pubkey[0] != 0x04 {
        return None;
    }
    let params_len = u32::try_from(c.off).ok()?;

    // digitally-signed (RFC 5246 §4.7):
    //   SignatureAndHashAlgorithm algorithm (u16 BE)
    //   opaque signature<0..2^16-1> (u16 len > 0, exact fit to end of body)
    let sig_scheme = c.u16()?;
    let sig_len = c.u16()?;
    if sig_len == 0 {
        return None;
    }
    let sig = c.take(usize::from(sig_len))?;
    if c.remaining() != 0 {
        return None;
    }

    let mut out = DuetosTlsServerKeyExchangeView {
        named_curve,
        sig_scheme,
        params_len,
        sig_len,
        point_len: point_len as u8,
        server_pubkey: [0u8; 65],
        signature: sig.as_ptr(),
    };
    out.server_pubkey[..point_len].copy_from_slice(pubkey);
    Some(out)
}

/// Parse a TLS 1.2 ServerKeyExchange body for ECDHE over X25519 or secp256r1
/// (RFC 4492 §5.4 / RFC 8422 §5.4). Enforces `curve_type == 3`,
/// `named_curve == 0x001D` with `point_len == 32`, or `named_curve == 0x0017`
/// with a 65-byte uncompressed point (leading 0x04), `sig_len > 0`, and
/// exact fit to end of `body` (no trailing bytes). `*out` is written
/// only on success.
///
/// # Safety
/// `body` readable for `len` bytes; `out` writable for a
/// `DuetosTlsServerKeyExchangeView`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls_parse_server_key_exchange(
    body: *const u8,
    len: u32,
    out: *mut DuetosTlsServerKeyExchangeView,
) -> bool {
    if out.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some(parsed) = parse_server_key_exchange_core(s) else {
        return false;
    };
    // SAFETY: `out` is non-null and writable per the FFI contract.
    unsafe { ptr::write(out, parsed) };
    true
}

// ---------------------------------------------------------------------------
// TLS 1.3 (RFC 8446) ingress parsers.
//
// Every parser below is strict and fails closed: exact-fit framing (no
// trailing bytes), duplicate extensions rejected, every length checked
// before it is used. The walkers go through `Cursor`, whose accessors
// return `Option` instead of indexing, so no hostile input can panic.
// ---------------------------------------------------------------------------

const VERSION_TLS13: u16 = 0x0304;
const CIPHER_TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const GROUP_X25519: u16 = 0x001D;
const GROUP_SECP256R1: u16 = 0x0017;
const EXT_SERVER_NAME: u16 = 0;
const EXT_STATUS_REQUEST: u16 = 5;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_RECORD_SIZE_LIMIT: u16 = 28;
const EXT_PRE_SHARED_KEY: u16 = 41;
const EXT_EARLY_DATA: u16 = 42;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_COOKIE: u16 = 44;
const EXT_KEY_SHARE: u16 = 51;
const MAX_NST_EXTENSIONS_LEN: u16 = 0xFFFE;
const EE_SERVER_NAME: u32 = 1 << 0;
const EE_SUPPORTED_GROUPS: u32 = 1 << 1;
const EE_RECORD_SIZE_LIMIT: u32 = 1 << 2;
const EE_EARLY_DATA: u32 = 1 << 3;
const EE_ALL_KNOWN: u32 = EE_SERVER_NAME | EE_SUPPORTED_GROUPS | EE_RECORD_SIZE_LIMIT | EE_EARLY_DATA;
const MAX_EXTENSIONS: usize = 64;
const X25519_KEY_BYTES: usize = 32;
const P256_POINT_BYTES: usize = 65;
const SESSION_ID_MAX: usize = 32;
const MAX_INTERMEDIATES: usize = 8;
const MAX_CERT_REQ_SIG_ALGS: usize = 16;

/// RFC 8446 §4.1.3: ServerHello.random value that marks a
/// HelloRetryRequest (SHA-256 of "HelloRetryRequest").
const HRR_RANDOM: [u8; SERVER_RANDOM_BYTES] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Parsed TLS 1.3 ServerHello / HelloRetryRequest. Field order and
/// layout mirror `DuetosTls13ServerHello` in `duetos_tls.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DuetosTls13ServerHello {
    pub random: [u8; 32],
    pub legacy_version: u16,
    pub selected_version: u16,
    pub cipher: u16,
    pub key_share_group: u16,
    pub key_share: [u8; 65],
    pub has_key_share: u8,
    pub is_hrr: u8,
    pub session_id_len: u8,
    pub session_id: [u8; 32],
    pub has_cookie: u8,
    pub cookie_len: u16,
    pub psk_identity: u16,
    pub cookie: *const u8,
    pub has_psk: u8,
    pub _pad: [u8; 7],
}

impl Default for DuetosTls13ServerHello {
    fn default() -> Self {
        Self {
            random: [0u8; 32],
            legacy_version: 0,
            selected_version: 0,
            cipher: 0,
            key_share_group: 0,
            key_share: [0u8; 65],
            has_key_share: 0,
            is_hrr: 0,
            session_id_len: 0,
            session_id: [0u8; 32],
            has_cookie: 0,
            cookie_len: 0,
            psk_identity: 0,
            cookie: ptr::null(),
            has_psk: 0,
            _pad: [0u8; 7],
        }
    }
}

/// Parsed TLS 1.3 NewSessionTicket body (RFC 8446 §4.6.1). `nonce` and
/// `ticket` alias the caller's `body` buffer (`nonce` is null iff
/// `nonce_len == 0`). Layout mirrors `DuetosTls13NewSessionTicket`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosTls13NewSessionTicket {
    pub ticket_lifetime: u32,
    pub ticket_age_add: u32,
    pub nonce: *const u8,
    pub ticket: *const u8,
    pub max_early_data: u32,
    pub ticket_len: u16,
    pub nonce_len: u8,
    pub has_early_data: u8,
}

/// Parsed TLS 1.3 Certificate message. Every pointer aliases the
/// caller's `body` buffer. Layout mirrors `DuetosTls13Certificate`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosTls13Certificate {
    pub leaf: *const u8,
    pub leaf_len: u32,
    pub inter: [*const u8; 8],
    pub inter_len: [u32; 8],
    pub inter_count: u32,
}

/// Parsed TLS 1.3 CertificateRequest (RFC 8446 §4.3.2). `context` aliases
/// the caller's `body` buffer (null iff `context_len == 0`). Layout mirrors
/// `DuetosTls13CertRequest`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DuetosTls13CertRequest {
    pub context: *const u8,
    pub context_len: u8,
    pub sig_alg_count: u8,
    pub sig_algs: [u16; MAX_CERT_REQ_SIG_ALGS],
}

/// Bounds-checked forward reader over a byte slice. Every accessor
/// returns `None` on underrun; none can panic or overflow.
struct Cursor<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.off.checked_add(n)?;
        let s = self.buf.get(self.off..end)?;
        self.off = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let s = self.take(2)?;
        Some((u16::from(s[0]) << 8) | u16::from(s[1]))
    }

    fn u24(&mut self) -> Option<usize> {
        let s = self.take(3)?;
        Some((usize::from(s[0]) << 16) | (usize::from(s[1]) << 8) | usize::from(s[2]))
    }

    fn u32(&mut self) -> Option<u32> {
        let s = self.take(4)?;
        Some((u32::from(s[0]) << 24) | (u32::from(s[1]) << 16) | (u32::from(s[2]) << 8) | u32::from(s[3]))
    }
}

/// Walk an extension list that must fit `list` exactly. Each extension
/// is `type u16 | len u16 | data`. A duplicate type, more than
/// `MAX_EXTENSIONS` entries, a length that runs past the list, or a
/// `false` from `visit` fails the walk.
fn walk_extensions<F: FnMut(u16, &[u8]) -> bool>(list: &[u8], mut visit: F) -> bool {
    let mut seen = [0u16; MAX_EXTENSIONS];
    let mut seen_count: usize = 0;
    let mut c = Cursor::new(list);
    while c.remaining() > 0 {
        let Some(ty) = c.u16() else {
            return false;
        };
        let Some(len) = c.u16() else {
            return false;
        };
        let Some(data) = c.take(usize::from(len)) else {
            return false;
        };
        if seen[..seen_count].contains(&ty) {
            return false;
        }
        if seen_count >= MAX_EXTENSIONS {
            return false;
        }
        seen[seen_count] = ty;
        seen_count += 1;
        if !visit(ty, data) {
            return false;
        }
    }
    true
}

fn parse_server_hello13_core(s: &[u8]) -> Option<DuetosTls13ServerHello> {
    let mut c = Cursor::new(s);
    let mut out = DuetosTls13ServerHello::default();
    let legacy_version = c.u16()?;
    if legacy_version != VERSION_TLS12 {
        return None;
    }
    out.legacy_version = legacy_version;
    out.random.copy_from_slice(c.take(SERVER_RANDOM_BYTES)?);
    out.is_hrr = u8::from(out.random == HRR_RANDOM);
    let sid_len = usize::from(c.u8()?);
    if sid_len > SESSION_ID_MAX {
        return None;
    }
    out.session_id_len = sid_len as u8;
    out.session_id[..sid_len].copy_from_slice(c.take(sid_len)?);
    out.cipher = c.u16()?;
    if c.u8()? != 0 {
        return None;
    }
    let is_hrr = out.is_hrr != 0;

    // No extension block at all: TLS 1.2-style hello. An HRR magic
    // random cannot be legitimate without supported_versions.
    if c.remaining() == 0 {
        if is_hrr {
            return None;
        }
        out.selected_version = legacy_version;
        return Some(out);
    }

    let ext_len = usize::from(c.u16()?);
    let exts = c.take(ext_len)?;
    if c.remaining() != 0 {
        return None;
    }

    let mut saw_supported_versions = false;
    let mut saw_key_share = false;
    let mut saw_cookie = false;
    let mut saw_pre_shared_key = false;
    let mut saw_other_ext = false;
    let ok = walk_extensions(exts, |ty, data| match ty {
        EXT_SUPPORTED_VERSIONS => {
            let mut d = Cursor::new(data);
            match (d.u16(), d.remaining()) {
                (Some(VERSION_TLS13), 0) => {
                    saw_supported_versions = true;
                    true
                }
                _ => false,
            }
        }
        EXT_KEY_SHARE => {
            saw_key_share = true;
            let mut d = Cursor::new(data);
            let Some(group) = d.u16() else {
                return false;
            };
            if is_hrr {
                // HelloRetryRequest: selected_group only.
                if d.remaining() != 0 {
                    return false;
                }
                out.key_share_group = group;
                return true;
            }
            let Some(kx_len) = d.u16() else {
                return false;
            };
            let Some(kx) = d.take(usize::from(kx_len)) else {
                return false;
            };
            if d.remaining() != 0 {
                return false;
            }
            // x25519: 32-byte u-coordinate; secp256r1: 65-byte uncompressed point (RFC 8446 §4.2.8.2).
            let shape_ok = (group == GROUP_X25519 && kx.len() == X25519_KEY_BYTES)
                || (group == GROUP_SECP256R1 && kx.len() == P256_POINT_BYTES && kx[0] == 0x04);
            if !shape_ok {
                return false;
            }
            out.key_share_group = group;
            out.key_share[..kx.len()].copy_from_slice(kx);
            out.has_key_share = 1;
            true
        }
        EXT_COOKIE => {
            if is_hrr {
                // RFC 8446 §4.2.2: opaque cookie<1..2^16-1>.
                let mut d = Cursor::new(data);
                let Some(cookie_len) = d.u16() else {
                    return false;
                };
                if cookie_len == 0 || d.remaining() != usize::from(cookie_len) {
                    return false;
                }
                let Some(cookie_bytes) = d.take(usize::from(cookie_len)) else {
                    return false;
                };
                out.cookie = cookie_bytes.as_ptr();
                out.cookie_len = cookie_len;
                out.has_cookie = 1;
                saw_cookie = true;
                true
            } else {
                // Cookie is never permitted in a normal TLS 1.3 ServerHello.
                saw_other_ext = true;
                true
            }
        }
        EXT_PRE_SHARED_KEY => {
            // RFC 8446 §4.2.11: ServerHello.pre_shared_key is a 2-byte
            // selected_identity and is forbidden in HelloRetryRequest.
            if is_hrr {
                return false;
            }
            let mut d = Cursor::new(data);
            let Some(identity) = d.u16() else {
                return false;
            };
            if d.remaining() != 0 {
                return false;
            }
            out.psk_identity = identity;
            out.has_psk = 1;
            saw_pre_shared_key = true;
            true
        }
        _ => {
            saw_other_ext = true;
            true
        }
    });
    if !ok {
        return None;
    }

    if saw_supported_versions {
        // RFC 8446 §4.2: only supported_versions + key_share (+ pre_shared_key)
        // are allowed in a TLS 1.3 ServerHello (plus cookie in an HRR).
        if saw_other_ext {
            return None;
        }
        out.selected_version = VERSION_TLS13;
        if out.cipher != CIPHER_TLS_AES_128_GCM_SHA256 {
            return None;
        }
        if !is_hrr && out.has_key_share == 0 {
            return None;
        }
    } else {
        // TLS 1.2-style hello: must not carry HRR random or TLS 1.3-only extensions.
        if is_hrr || saw_key_share || saw_cookie || saw_pre_shared_key {
            return None;
        }
        out.selected_version = legacy_version;
    }
    Some(out)
}

/// Parse a TLS 1.3 ServerHello / HelloRetryRequest body (RFC 8446
/// §4.1.3). A hello with no `supported_versions` extension is accepted
/// as a TLS 1.2-style hello (`selected_version == legacy_version`);
/// the caller re-validates it with `duetos_tls_parse_server_hello`.
///
/// # Safety
/// `body` readable for `len` bytes; `out` writable for a
/// `DuetosTls13ServerHello`. `*out` is written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_server_hello(
    body: *const u8,
    len: u32,
    out: *mut DuetosTls13ServerHello,
) -> bool {
    if out.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some(parsed) = parse_server_hello13_core(s) else {
        return false;
    };
    // SAFETY: `out` is non-null and writable per the FFI contract.
    unsafe { ptr::write(out, parsed) };
    true
}

fn parse_certificate13_core(s: &[u8], allow_status_request: bool) -> Option<(DuetosTls13Certificate, *const u8, u32)> {
    let mut c = Cursor::new(s);
    // certificate_request_context must be empty in a server Certificate.
    if c.u8()? != 0 {
        return None;
    }
    let list_len = c.u24()?;
    if c.remaining() != list_len {
        return None;
    }
    let list = c.take(list_len)?;
    let mut out = DuetosTls13Certificate::default();
    let mut ocsp_ptr: *const u8 = ptr::null();
    let mut ocsp_len: u32 = 0;
    let mut count: usize = 0;
    let mut l = Cursor::new(list);
    while l.remaining() > 0 {
        let cert_len = l.u24()?;
        if cert_len == 0 {
            return None;
        }
        let cert = l.take(cert_len)?;
        let ext_len = usize::from(l.u16()?);
        let exts = l.take(ext_len)?;
        if !allow_status_request {
            // RFC 8446 §4.2 / §4.4.2: when status_request was not offered, any
            // unsolicited extension in a server CertificateEntry MUST abort.
            if ext_len != 0 {
                return None;
            }
        } else if ext_len != 0 {
            let is_leaf = count == 0;
            let ok = walk_extensions(exts, |ty, data| match ty {
                EXT_STATUS_REQUEST => {
                    // CertificateStatus ::= struct { u8 status_type(1=ocsp); opaque response<1..2^24-1>; }
                    let mut d = Cursor::new(data);
                    let Some(status_type) = d.u8() else {
                        return false;
                    };
                    if status_type != 1 {
                        return false;
                    }
                    let Some(resp_len) = d.u24() else {
                        return false;
                    };
                    if resp_len == 0 || d.remaining() != resp_len {
                        return false;
                    }
                    let Some(resp) = d.take(resp_len) else {
                        return false;
                    };
                    if is_leaf {
                        let Ok(rlen) = u32::try_from(resp.len()) else {
                            return false;
                        };
                        ocsp_ptr = resp.as_ptr();
                        ocsp_len = rlen;
                    }
                    true
                }
                _ => false,
            });
            if !ok {
                return None;
            }
        }
        if count == 0 {
            out.leaf = cert.as_ptr();
            out.leaf_len = u32::try_from(cert.len()).ok()?;
        } else if let Some(idx) = count.checked_sub(1).filter(|i| *i < MAX_INTERMEDIATES) {
            out.inter[idx] = cert.as_ptr();
            out.inter_len[idx] = u32::try_from(cert.len()).ok()?;
            out.inter_count = (idx as u32).checked_add(1)?;
        }
        count = count.checked_add(1)?;
    }
    if count == 0 {
        return None;
    }
    Some((out, ocsp_ptr, ocsp_len))
}

/// Parse a TLS 1.3 Certificate message body (RFC 8446 §4.4.2). The
/// first entry is the leaf; up to 8 further entries are reported as
/// intermediates and any beyond that are silently dropped. Output
/// pointers alias `body`.
///
/// # Safety
/// `body` readable for `len` bytes; `out` writable for a
/// `DuetosTls13Certificate`. `*out` is written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_certificate(
    body: *const u8,
    len: u32,
    out: *mut DuetosTls13Certificate,
) -> bool {
    if out.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some((parsed, _, _)) = parse_certificate13_core(s, false) else {
        return false;
    };
    // SAFETY: `out` is non-null and writable per the FFI contract.
    unsafe { ptr::write(out, parsed) };
    true
}

/// Parse a TLS 1.3 Certificate message body, optionally allowing and
/// extracting a leaf `status_request` (0x0005) stapled OCSP response.
///
/// # Safety
/// `body` readable for `len` bytes; `out`, `out_ocsp_der`, `out_ocsp_len`
/// writable. Output pointers alias `body`.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_certificate_with_ocsp(
    body: *const u8,
    len: u32,
    allow_status_request: bool,
    out: *mut DuetosTls13Certificate,
    out_ocsp_der: *mut *const u8,
    out_ocsp_len: *mut u32,
) -> bool {
    if out.is_null() || out_ocsp_der.is_null() || out_ocsp_len.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some((parsed, ocsp_ptr, ocsp_len)) = parse_certificate13_core(s, allow_status_request) else {
        return false;
    };
    // SAFETY: all out pointers are non-null and writable per the FFI contract.
    unsafe {
        ptr::write(out, parsed);
        ptr::write(out_ocsp_der, ocsp_ptr);
        ptr::write(out_ocsp_len, ocsp_len);
    }
    true
}

fn parse_certificate_request13_core(s: &[u8]) -> Option<DuetosTls13CertRequest> {
    let mut c = Cursor::new(s);
    let ctx_len = c.u8()?;
    let ctx_slice = c.take(usize::from(ctx_len))?;
    let ext_len = usize::from(c.u16()?);
    let exts = c.take(ext_len)?;
    if c.remaining() != 0 {
        return None;
    }

    let mut out = DuetosTls13CertRequest {
        context: if ctx_len == 0 { ptr::null() } else { ctx_slice.as_ptr() },
        context_len: ctx_len,
        sig_alg_count: 0,
        sig_algs: [0u16; MAX_CERT_REQ_SIG_ALGS],
    };
    let mut saw_sig_algs = false;
    let ok = walk_extensions(exts, |ty, data| match ty {
        EXT_SIGNATURE_ALGORITHMS => {
            let mut d = Cursor::new(data);
            let Some(list_len) = d.u16() else {
                return false;
            };
            let list_len = usize::from(list_len);
            if list_len < 2 || (list_len % 2) != 0 || d.remaining() != list_len {
                return false;
            }
            let count = list_len / 2;
            for _ in 0..count {
                let Some(alg) = d.u16() else {
                    return false;
                };
                if usize::from(out.sig_alg_count) < MAX_CERT_REQ_SIG_ALGS {
                    out.sig_algs[usize::from(out.sig_alg_count)] = alg;
                    out.sig_alg_count += 1;
                }
            }
            saw_sig_algs = true;
            true
        }
        _ => true,
    });
    if !ok || !saw_sig_algs || out.sig_alg_count == 0 {
        return None;
    }
    Some(out)
}

/// Parse a TLS 1.3 CertificateRequest message body (RFC 8446 §4.3.2).
/// Requires a valid `signature_algorithms` (0x000D) extension with at least
/// one scheme, exact framing, and no duplicate extensions.
///
/// # Safety
/// `body` readable for `len` bytes; `out` writable for a
/// `DuetosTls13CertRequest`. `*out` is written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_certificate_request(
    body: *const u8,
    len: u32,
    out: *mut DuetosTls13CertRequest,
) -> bool {
    if out.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some(parsed) = parse_certificate_request13_core(s) else {
        return false;
    };
    // SAFETY: `out` is non-null and writable per the FFI contract.
    unsafe { ptr::write(out, parsed) };
    true
}

/// Validate an EncryptedExtensions body (RFC 8446 §4.3.1): a u16
/// extension list that fits the body exactly, with bounded extensions,
/// no duplicate types, and ONLY extensions permitted by `allowed_mask`
/// (the subset of EE-legal extensions our ClientHello actually offered).
///
/// # Safety
/// `body` readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_encrypted_extensions(body: *const u8, len: u32, allowed_mask: u32) -> bool {
    if (allowed_mask & !EE_ALL_KNOWN) != 0 {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let mut c = Cursor::new(s);
    let Some(ext_len) = c.u16() else {
        return false;
    };
    let Some(list) = c.take(usize::from(ext_len)) else {
        return false;
    };
    if c.remaining() != 0 {
        return false;
    }
    walk_extensions(list, |ty, data| match ty {
        EXT_SERVER_NAME => (allowed_mask & EE_SERVER_NAME) != 0 && data.is_empty(),
        EXT_SUPPORTED_GROUPS => {
            if (allowed_mask & EE_SUPPORTED_GROUPS) == 0 {
                return false;
            }
            let mut d = Cursor::new(data);
            let Some(list_len) = d.u16() else {
                return false;
            };
            let list_len = usize::from(list_len);
            list_len >= 2 && (list_len % 2) == 0 && d.remaining() == list_len
        }
        EXT_RECORD_SIZE_LIMIT => {
            if (allowed_mask & EE_RECORD_SIZE_LIMIT) == 0 {
                return false;
            }
            let mut d = Cursor::new(data);
            match (d.u16(), d.remaining()) {
                (Some(limit), 0) => limit >= 64,
                _ => false,
            }
        }
        EXT_EARLY_DATA => (allowed_mask & EE_EARLY_DATA) != 0 && data.is_empty(),
        _ => false,
    })
}

/// Parse a CertificateVerify body (RFC 8446 §4.4.3): u16 algorithm,
/// u16 signature length (non-zero), signature bytes, exact fit. The
/// signature pointer aliases `body`.
///
/// # Safety
/// `body` readable for `len` bytes; `out_algorithm`, `out_sig`,
/// `out_sig_len` writable. They are written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_cert_verify(
    body: *const u8,
    len: u32,
    out_algorithm: *mut u16,
    out_sig: *mut *const u8,
    out_sig_len: *mut u32,
) -> bool {
    if out_algorithm.is_null() || out_sig.is_null() || out_sig_len.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let mut c = Cursor::new(s);
    let Some(algorithm) = c.u16() else {
        return false;
    };
    let Some(sig_len) = c.u16() else {
        return false;
    };
    if sig_len == 0 {
        return false;
    }
    let Some(sig) = c.take(usize::from(sig_len)) else {
        return false;
    };
    if c.remaining() != 0 {
        return false;
    }
    // SAFETY: all three out-pointers are non-null and writable per the
    // FFI contract; `sig` aliases the caller's `body`.
    unsafe {
        ptr::write(out_algorithm, algorithm);
        ptr::write(out_sig, sig.as_ptr());
        ptr::write(out_sig_len, u32::from(sig_len));
    }
    true
}

/// Strip TLS 1.3 inner-plaintext padding (RFC 8446 §5.4): scan back
/// from the end over zero bytes; the last non-zero byte is the real
/// content type and its index is the payload length. Empty or
/// all-zero input is rejected.
///
/// # Safety
/// `pt` readable for `len` bytes; `out_content_type` and
/// `out_payload_len` writable. They are written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_strip_inner_plaintext(
    pt: *const u8,
    len: u32,
    out_content_type: *mut u8,
    out_payload_len: *mut u32,
) -> bool {
    if out_content_type.is_null() || out_payload_len.is_null() {
        return false;
    }
    let pt_scope = ();
    // SAFETY: caller guarantees `pt .. pt + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(pt, len, &pt_scope) }) else {
        return false;
    };
    let Some(idx) = s.iter().rposition(|b| *b != 0) else {
        return false;
    };
    let Ok(payload_len) = u32::try_from(idx) else {
        return false;
    };
    // SAFETY: both out-pointers are non-null and writable per the FFI
    // contract; `idx < s.len()` by construction of `rposition`.
    unsafe {
        ptr::write(out_content_type, s[idx]);
        ptr::write(out_payload_len, payload_len);
    }
    true
}

fn parse_new_session_ticket_core(s: &[u8]) -> Option<DuetosTls13NewSessionTicket> {
    let mut c = Cursor::new(s);
    let ticket_lifetime = c.u32()?;
    let ticket_age_add = c.u32()?;
    let nonce_len = c.u8()?;
    let nonce_slice = c.take(usize::from(nonce_len))?;
    let ticket_len = c.u16()?;
    if ticket_len == 0 {
        return None;
    }
    let ticket_slice = c.take(usize::from(ticket_len))?;
    let ext_len = c.u16()?;
    if ext_len > MAX_NST_EXTENSIONS_LEN {
        return None;
    }
    let exts = c.take(usize::from(ext_len))?;
    if c.remaining() != 0 {
        return None;
    }

    let mut max_early_data = 0u32;
    let mut has_early_data = 0u8;
    let ok = walk_extensions(exts, |ty, data| match ty {
        EXT_EARLY_DATA => {
            let mut d = Cursor::new(data);
            let Some(sz) = d.u32() else {
                return false;
            };
            if d.remaining() != 0 {
                return false;
            }
            max_early_data = sz;
            has_early_data = 1;
            true
        }
        _ => true,
    });
    if !ok {
        return None;
    }

    Some(DuetosTls13NewSessionTicket {
        ticket_lifetime,
        ticket_age_add,
        nonce: if nonce_len == 0 {
            ptr::null()
        } else {
            nonce_slice.as_ptr()
        },
        ticket: ticket_slice.as_ptr(),
        max_early_data,
        ticket_len,
        nonce_len,
        has_early_data,
    })
}

/// Parse a TLS 1.3 NewSessionTicket message body (RFC 8446 §4.6.1).
/// `nonce` and `ticket` alias the caller's `body` buffer (`nonce` is
/// null iff `nonce_len == 0`). Rejects empty tickets, duplicate
/// extensions, malformed `early_data`, or truncated/trailing bytes.
///
/// # Safety
/// `body` readable for `len` bytes; `out` writable for a
/// `DuetosTls13NewSessionTicket`. `*out` is written only on success.
#[no_mangle]
pub unsafe extern "C" fn duetos_tls13_parse_new_session_ticket(
    body: *const u8,
    len: u32,
    out: *mut DuetosTls13NewSessionTicket,
) -> bool {
    if out.is_null() {
        return false;
    }
    let body_scope = ();
    // SAFETY: caller guarantees `body .. body + len` is readable.
    let Some(s) = (unsafe { buf_as_slice(body, len, &body_scope) }) else {
        return false;
    };
    let Some(parsed) = parse_new_session_ticket_core(s) else {
        return false;
    };
    // SAFETY: `out` is non-null and writable per the FFI contract.
    unsafe { ptr::write(out, parsed) };
    true
}

// ---------------------------------------------------------------------------
// Host-only unit tests. Run via tools/dev/cargo-host-test.sh, which
// compiles this lib.rs with `rustc --test` against the host's libcore
// + libstd (the kernel build uses x86_64-unknown-none which can't host
// test binaries). Each test exercises one parser entry point on a
// hand-built byte stream that matches the wire format, then checks
// both the happy path and a handful of malformed inputs.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::ptr;

    use super::*;

    fn make_record_view() -> DuetosTlsRecordView {
        DuetosTlsRecordView::default()
    }

    fn make_handshake_view() -> DuetosTlsHandshakeView {
        DuetosTlsHandshakeView::default()
    }

    #[test]
    fn peek_record_ok() {
        // type=0x17 (Application Data), version=0x0303 (TLS 1.2),
        // length=0x0003, then 3 bytes payload.
        let buf = [0x17u8, 0x03, 0x03, 0x00, 0x03, b'h', b'i', b'!'];
        let mut v = make_record_view();
        let ok = unsafe { duetos_tls_peek_record(buf.as_ptr(), buf.len() as u32, &mut v) };
        assert!(ok);
        assert_eq!(v.content_type, 0x17);
        assert_eq!(v.version, 0x0303);
        assert_eq!(v.length, 3);
        // payload should point at byte 5 of the input.
        assert_eq!(v.payload, unsafe { buf.as_ptr().add(5) });
    }

    #[test]
    fn peek_record_short_buffer_rejects() {
        let buf = [0x17u8, 0x03, 0x03, 0x00]; // 4 bytes — header is 5.
        let mut v = make_record_view();
        assert!(!unsafe { duetos_tls_peek_record(buf.as_ptr(), buf.len() as u32, &mut v) });
    }

    #[test]
    fn peek_record_null_out_rejects() {
        let buf = [0x17u8, 0x03, 0x03, 0x00, 0x00];
        assert!(!unsafe { duetos_tls_peek_record(buf.as_ptr(), buf.len() as u32, ptr::null_mut()) });
    }

    #[test]
    fn peek_record_null_buf_rejects() {
        let mut v = make_record_view();
        assert!(!unsafe { duetos_tls_peek_record(ptr::null(), 5, &mut v) });
    }

    #[test]
    fn peek_handshake_ok() {
        // type=0x02 (ServerHello), length=0x000004, then 4 bytes body.
        let buf = [0x02u8, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd];
        let mut v = make_handshake_view();
        let ok = unsafe { duetos_tls_peek_handshake(buf.as_ptr(), buf.len() as u32, &mut v) };
        assert!(ok);
        assert_eq!(v.kind, 0x02);
        assert_eq!(v.length, 4);
        assert_eq!(v.body, unsafe { buf.as_ptr().add(4) });
    }

    #[test]
    fn peek_handshake_body_overflow_rejects() {
        // Declares 8-byte body but only 4 bytes follow header.
        let buf = [0x02u8, 0x00, 0x00, 0x08, 0xaa, 0xbb, 0xcc, 0xdd];
        let mut v = make_handshake_view();
        assert!(!unsafe { duetos_tls_peek_handshake(buf.as_ptr(), buf.len() as u32, &mut v) });
    }

    fn build_server_hello() -> Vec<u8> {
        let mut b = vec![0u8; 0];
        b.extend_from_slice(&[0x03, 0x03]); // version TLS 1.2
        b.extend((0..32u8).collect::<Vec<_>>()); // server_random
        b.push(0x00); // session_id length = 0
        b.extend_from_slice(&[0x00, 0x9C]); // cipher = TLS_RSA_WITH_AES_128_GCM_SHA256
        b.push(0x00); // compression = null
        b
    }

    #[test]
    fn parse_server_hello_ok_no_extensions() {
        let body = build_server_hello();
        let mut server_random = [0u8; 32];
        let mut cipher = 0u16;
        let ok = unsafe {
            duetos_tls_parse_server_hello(
                body.as_ptr(),
                body.len() as u32,
                server_random.as_mut_ptr(),
                &mut cipher,
            )
        };
        assert!(ok);
        assert_eq!(cipher, 0x009C);
        // server_random should be 0..31 (what we put in the body).
        for (i, v) in server_random.iter().enumerate() {
            assert_eq!(*v as usize, i);
        }
    }

    #[test]
    fn parse_server_hello_with_extensions_ok() {
        let mut body = build_server_hello();
        // Add a 0-length extensions block.
        body.extend_from_slice(&[0x00, 0x00]);
        let mut server_random = [0u8; 32];
        let mut cipher = 0u16;
        let ok = unsafe {
            duetos_tls_parse_server_hello(
                body.as_ptr(),
                body.len() as u32,
                server_random.as_mut_ptr(),
                &mut cipher,
            )
        };
        assert!(ok);
    }

    #[test]
    fn parse_server_hello_bad_cipher_rejects() {
        let mut body = build_server_hello();
        // Cipher lives at offset 35, 36 — flip to TLS_NULL_WITH_NULL_NULL.
        body[35] = 0x00;
        body[36] = 0x00;
        let mut server_random = [0u8; 32];
        let mut cipher = 0u16;
        let ok = unsafe {
            duetos_tls_parse_server_hello(
                body.as_ptr(),
                body.len() as u32,
                server_random.as_mut_ptr(),
                &mut cipher,
            )
        };
        assert!(!ok);
    }

    #[test]
    fn parse_server_hello_bad_compression_rejects() {
        let mut body = build_server_hello();
        body[37] = 0x01; // non-null compression
        let mut server_random = [0u8; 32];
        let mut cipher = 0u16;
        let ok = unsafe {
            duetos_tls_parse_server_hello(
                body.as_ptr(),
                body.len() as u32,
                server_random.as_mut_ptr(),
                &mut cipher,
            )
        };
        assert!(!ok);
    }

    #[test]
    fn parse_server_hello_bad_version_rejects() {
        let mut body = build_server_hello();
        body[0] = 0x03;
        body[1] = 0x02; // TLS 1.1
        let mut server_random = [0u8; 32];
        let mut cipher = 0u16;
        let ok = unsafe {
            duetos_tls_parse_server_hello(
                body.as_ptr(),
                body.len() as u32,
                server_random.as_mut_ptr(),
                &mut cipher,
            )
        };
        assert!(!ok);
    }

    #[test]
    fn parse_certificate_leaf_ok() {
        // Build: 3-byte total list length + 3-byte cert length + cert.
        let cert = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        let mut body = vec![0u8; 0];
        // list_len = 3 + cert.len()
        let list_len = 3 + cert.len() as u32;
        body.push((list_len >> 16) as u8);
        body.push((list_len >> 8) as u8);
        body.push(list_len as u8);
        // per-cert length
        let cl = cert.len() as u32;
        body.push((cl >> 16) as u8);
        body.push((cl >> 8) as u8);
        body.push(cl as u8);
        body.extend_from_slice(&cert);

        let mut leaf_ptr: *const u8 = ptr::null();
        let mut leaf_len: u32 = 0;
        let ok = unsafe {
            duetos_tls_parse_certificate_leaf(body.as_ptr(), body.len() as u32, &mut leaf_ptr, &mut leaf_len)
        };
        assert!(ok);
        assert_eq!(leaf_len, cert.len() as u32);
        assert_eq!(leaf_ptr, unsafe { body.as_ptr().add(6) });
    }

    #[test]
    fn parse_certificate_leaf_overflow_rejects() {
        // list_len claims a value larger than the actual body.
        let body = [0xFFu8, 0xFF, 0xFF, 0x00, 0x00, 0x05];
        let mut leaf_ptr: *const u8 = ptr::null();
        let mut leaf_len: u32 = 0;
        let ok = unsafe {
            duetos_tls_parse_certificate_leaf(body.as_ptr(), body.len() as u32, &mut leaf_ptr, &mut leaf_len)
        };
        assert!(!ok);
    }

    #[test]
    fn parse_certificate_leaf_zero_leaf_len_rejects() {
        // list_len = 3 (just the per-cert length, no cert bytes);
        // per-cert length = 0.
        let body = [0x00u8, 0x00, 0x03, 0x00, 0x00, 0x00];
        let mut leaf_ptr: *const u8 = ptr::null();
        let mut leaf_len: u32 = 0;
        let ok = unsafe {
            duetos_tls_parse_certificate_leaf(body.as_ptr(), body.len() as u32, &mut leaf_ptr, &mut leaf_len)
        };
        assert!(!ok);
    }

    #[test]
    fn parse_server_hello_done_zero_ok() {
        let ok = unsafe { duetos_tls_parse_server_hello_done(ptr::null(), 0) };
        assert!(ok);
    }

    #[test]
    fn parse_server_hello_done_nonzero_rejects() {
        let buf = [0x00u8];
        let ok = unsafe { duetos_tls_parse_server_hello_done(buf.as_ptr(), 1) };
        assert!(!ok);
    }

    // ---- TLS 1.3 parser tests ------------------------------------------

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = vec![(ty >> 8) as u8, ty as u8, (data.len() >> 8) as u8, data.len() as u8];
        v.extend_from_slice(data);
        v
    }

    fn sv_ext() -> Vec<u8> {
        ext(43, &[0x03, 0x04])
    }

    fn ks_data(group: u16, kx: &[u8]) -> Vec<u8> {
        let mut v = vec![(group >> 8) as u8, group as u8, (kx.len() >> 8) as u8, kx.len() as u8];
        v.extend_from_slice(kx);
        v
    }

    fn ks_ext() -> Vec<u8> {
        ext(51, &ks_data(0x001D, &[0xA5u8; 32]))
    }

    /// ServerHello body with an explicit extension block.
    fn sh13(random: [u8; 32], sid: &[u8], cipher: u16, exts: &[u8]) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&random);
        b.push(sid.len() as u8);
        b.extend_from_slice(sid);
        b.extend_from_slice(&[(cipher >> 8) as u8, cipher as u8, 0x00]);
        b.extend_from_slice(&[(exts.len() >> 8) as u8, exts.len() as u8]);
        b.extend_from_slice(exts);
        b
    }

    fn rnd() -> [u8; 32] {
        let mut r = [0u8; 32];
        for (i, b) in r.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        r
    }

    fn valid_sh13() -> Vec<u8> {
        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        sh13(rnd(), &[], 0x1301, &e)
    }

    fn hrr_sh13(group: u16) -> Vec<u8> {
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &[(group >> 8) as u8, group as u8]));
        sh13(HRR_RANDOM, &[], 0x1301, &e)
    }

    fn parse_sh13(b: &[u8]) -> Option<DuetosTls13ServerHello> {
        let mut out = DuetosTls13ServerHello::default();
        let ok = unsafe { duetos_tls13_parse_server_hello(b.as_ptr(), b.len() as u32, &mut out) };
        ok.then_some(out)
    }

    #[test]
    fn sh13_valid_ok() {
        let o = parse_sh13(&valid_sh13()).expect("valid hello");
        assert_eq!(o.random, rnd());
        assert_eq!(o.legacy_version, 0x0303);
        assert_eq!(o.selected_version, 0x0304);
        assert_eq!(o.cipher, 0x1301);
        assert_eq!(o.key_share_group, 0x001D);
        assert_eq!(o.key_share[..32], [0xA5u8; 32]);
        assert_eq!(o.has_key_share, 1);
        assert_eq!(o.is_hrr, 0);
        assert_eq!(o.session_id_len, 0);
    }

    #[test]
    fn sh13_key_share_before_supported_versions_ok() {
        let mut e = ks_ext();
        e.extend_from_slice(&sv_ext());
        let o = parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).expect("order independent");
        assert_eq!(o.selected_version, 0x0304);
        assert_eq!(o.has_key_share, 1);
    }

    #[test]
    fn sh13_truncated_every_prefix_rejects() {
        let full = valid_sh13();
        for p in 0..full.len() {
            // The one prefix that ends right after `compression` is a
            // legitimate TLS 1.2-style hello; everything else must fail.
            let expect_ok = p == 38;
            assert_eq!(parse_sh13(&full[..p]).is_some(), expect_ok, "prefix {p}");
        }
        assert!(parse_sh13(&full).is_some());
    }

    #[test]
    fn sh13_hrr_truncated_every_prefix_rejects() {
        let full = hrr_sh13(0x001D);
        assert!(parse_sh13(&full).is_some());
        for p in 0..full.len() {
            assert!(parse_sh13(&full[..p]).is_none(), "prefix {p}");
        }
    }

    #[test]
    fn sh13_tls12_style_no_extensions_ok() {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&rnd());
        b.push(0);
        b.extend_from_slice(&[0x00, 0x9C, 0x00]);
        let o = parse_sh13(&b).expect("tls1.2 style");
        assert_eq!(o.selected_version, 0x0303);
        assert_eq!(o.cipher, 0x009C);
        assert_eq!(o.has_key_share, 0);
        assert_eq!(o.key_share_group, 0);
        assert_eq!(o.is_hrr, 0);
    }

    #[test]
    fn sh13_tls12_style_empty_extension_list_ok() {
        let o = parse_sh13(&sh13(rnd(), &[], 0x009C, &[])).expect("empty ext list");
        assert_eq!(o.selected_version, 0x0303);
    }

    #[test]
    fn sh13_tls12_style_other_extensions_ok() {
        let o = parse_sh13(&sh13(rnd(), &[], 0x009C, &ext(0xFF01, &[0x00]))).expect("renegotiation_info");
        assert_eq!(o.selected_version, 0x0303);
        assert_eq!(o.has_key_share, 0);
    }

    #[test]
    fn sh13_hrr_ok() {
        let o = parse_sh13(&hrr_sh13(0x0017)).expect("hrr");
        assert_eq!(o.is_hrr, 1);
        assert_eq!(o.selected_version, 0x0304);
        assert_eq!(o.key_share_group, 0x0017);
        assert_eq!(o.has_key_share, 0);
        assert_eq!(o.key_share, [0u8; 65]);
    }

    #[test]
    fn sh13_hrr_without_supported_versions_rejects() {
        assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &ext(51, &[0x00, 0x1D]))).is_none());
        assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &[])).is_none());
        // No extension block at all, TLS 1.2 style.
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&HRR_RANDOM);
        b.push(0);
        b.extend_from_slice(&[0x13, 0x01, 0x00]);
        assert!(parse_sh13(&b).is_none());
    }

    #[test]
    fn sh13_hrr_key_share_wrong_length_rejects() {
        for data in [
            &[][..],
            &[0x00][..],
            &[0x00, 0x1D, 0x00][..],
            &ks_data(0x001D, &[0u8; 32])[..],
        ] {
            let mut e = sv_ext();
            e.extend_from_slice(&ext(51, data));
            assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &e)).is_none());
        }
    }

    #[test]
    fn sh13_hrr_bad_cipher_rejects() {
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &[0x00, 0x1D]));
        assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1302, &e)).is_none());
    }

    #[test]
    fn sh13_hrr_magic_off_by_one_is_not_hrr() {
        let mut r = HRR_RANDOM;
        r[31] ^= 1;
        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        let o = parse_sh13(&sh13(r, &[], 0x1301, &e)).expect("normal hello");
        assert_eq!(o.is_hrr, 0);
    }

    #[test]
    fn sh13_bad_cipher_rejects() {
        for cipher in [0x1302u16, 0x1303, 0x009C, 0x0000, 0xFFFF] {
            let mut e = sv_ext();
            e.extend_from_slice(&ks_ext());
            assert!(
                parse_sh13(&sh13(rnd(), &[], cipher, &e)).is_none(),
                "cipher {cipher:#x}"
            );
        }
    }

    #[test]
    fn sh13_secp256r1_key_share_ok() {
        let mut point = [0x5Au8; 65];
        point[0] = 0x04;
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &ks_data(0x0017, &point)));
        let o = parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).expect("secp256r1 ServerHello");
        assert_eq!(o.key_share_group, 0x0017);
        assert_eq!(o.has_key_share, 1);
        assert_eq!(o.key_share, point);
    }

    #[test]
    fn sh13_secp256r1_bad_point_rejects() {
        let mut compressed = [0x5Au8; 65];
        compressed[0] = 0x02;
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &ks_data(0x0017, &compressed)));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
        for len in [32usize, 33, 64, 66] {
            let mut e = sv_ext();
            e.extend_from_slice(&ext(51, &ks_data(0x0017, &vec![0x04u8; len])));
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none(), "len {len}");
        }
        // a 65-byte share under x25519 is rejected
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &ks_data(0x001D, &[0x04u8; 65])));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
    }

    #[test]
    fn sh13_bad_group_rejects() {
        for group in [0x0017u16, 0x0018, 0x001E, 0x0000] {
            let mut e = sv_ext();
            e.extend_from_slice(&ext(51, &ks_data(group, &[1u8; 32])));
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none(), "group {group:#x}");
        }
    }

    #[test]
    fn sh13_bad_key_exchange_length_rejects() {
        for n in [0usize, 1, 31, 33, 65] {
            let mut e = sv_ext();
            e.extend_from_slice(&ext(51, &ks_data(0x001D, &vec![7u8; n])));
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none(), "kx len {n}");
        }
    }

    #[test]
    fn sh13_key_share_trailing_bytes_rejects() {
        let mut d = ks_data(0x001D, &[3u8; 32]);
        d.push(0x00);
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &d));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
    }

    #[test]
    fn sh13_key_exchange_length_lies_rejects() {
        // Inner key_exchange length claims more than the ext carries.
        let mut d = ks_data(0x001D, &[3u8; 32]);
        d[3] = 0xFF;
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &d));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
    }

    #[test]
    fn sh13_missing_key_share_rejects() {
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &sv_ext())).is_none());
    }

    #[test]
    fn sh13_wrong_supported_versions_rejects() {
        for v in [[0x03u8, 0x03], [0x03, 0x05], [0x00, 0x00], [0x7F, 0x1C]] {
            let mut e = ext(43, &v);
            e.extend_from_slice(&ks_ext());
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
        }
    }

    #[test]
    fn sh13_supported_versions_bad_length_rejects() {
        for data in [
            &[][..],
            &[0x03][..],
            &[0x03, 0x04, 0x03][..],
            &[0x00, 0x02, 0x03, 0x04][..],
        ] {
            let mut e = ext(43, data);
            e.extend_from_slice(&ks_ext());
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
        }
    }

    #[test]
    fn sh13_duplicate_extensions_reject() {
        let mut e = sv_ext();
        e.extend_from_slice(&sv_ext());
        e.extend_from_slice(&ks_ext());
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());

        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        e.extend_from_slice(&ks_ext());
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());

        // Duplicate of an extension we otherwise ignore.
        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        e.extend_from_slice(&ext(0x1234, &[1]));
        e.extend_from_slice(&ext(0x1234, &[2]));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());

        // Duplicates in a TLS 1.2-style hello too.
        let mut e = ext(0xFF01, &[0]);
        e.extend_from_slice(&ext(0xFF01, &[0]));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x009C, &e)).is_none());
    }

    #[test]
    fn sh13_unsolicited_extensions_reject() {
        // RFC 8446 §4.2: TLS 1.3 ServerHello allows ONLY supported_versions (43) + key_share (51).
        for bad_ext in [
            ext(0x0A0A, &[1, 2, 3]),
            ext(0x0000, &[]),        // server_name belongs in EncryptedExtensions, not SH
            ext(0x002C, &[0, 1, 9]), // cookie belongs in HRR only
            ext(0x0010, &[0]),       // ALPN belongs in EE
        ] {
            let mut e = sv_ext();
            e.extend_from_slice(&ks_ext());
            e.extend_from_slice(&bad_ext);
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
        }
        // Unsolicited extension before supported_versions must also reject.
        let mut e = ext(0x0A0A, &[1, 2, 3]);
        e.extend_from_slice(&sv_ext());
        e.extend_from_slice(&ks_ext());
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
    }

    #[test]
    fn sh13_hrr_cookie_allowed_other_extensions_reject() {
        // HRR allows supported_versions (43), key_share (51), and cookie (44).
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &[0x00, 0x1D]));
        e.extend_from_slice(&ext(44, &[0x00, 0x04, 1, 2, 3, 4]));
        let o = parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &e)).expect("hrr with cookie");
        assert_eq!(o.is_hrr, 1);

        // Empty or length-mismatched cookie in HRR must reject.
        for bad_cookie in [&[][..], &[0x00, 0x00][..], &[0x00, 0x05, 1, 2][..]] {
            let mut bad = sv_ext();
            bad.extend_from_slice(&ext(44, bad_cookie));
            assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &bad)).is_none());
        }

        // Unsolicited extension in HRR must reject.
        let mut bad = sv_ext();
        bad.extend_from_slice(&ext(51, &[0x00, 0x1D]));
        bad.extend_from_slice(&ext(0x0000, &[]));
        assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &bad)).is_none());
    }

    #[test]
    fn sh13_tls12_rejects_key_share_and_excess_extensions() {
        // TLS 1.2 hello (no supported_versions) must not carry key_share.
        assert!(parse_sh13(&sh13(rnd(), &[], 0x009C, &ks_ext())).is_none());
        // 64 unique TLS 1.2 extensions are accepted; 65 hit MAX_EXTENSIONS cap.
        let mut ok_exts = Vec::new();
        for ty in 0x1000u16..(0x1000u16 + MAX_EXTENSIONS as u16) {
            ok_exts.extend_from_slice(&ext(ty, &[]));
        }
        assert!(parse_sh13(&sh13(rnd(), &[], 0x009C, &ok_exts)).is_some());
        ok_exts.extend_from_slice(&ext(0x2000, &[]));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x009C, &ok_exts)).is_none());
    }

    #[test]
    fn sh13_trailing_bytes_reject() {
        let mut b = valid_sh13();
        b.push(0x00);
        assert!(parse_sh13(&b).is_none());
        let mut b = valid_sh13();
        b.extend_from_slice(&[0u8; 8]);
        assert!(parse_sh13(&b).is_none());
    }

    #[test]
    fn sh13_extension_list_length_overflow_rejects() {
        let mut b = valid_sh13();
        let off = 2 + 32 + 1 + 2 + 1;
        b[off] = 0xFF;
        b[off + 1] = 0xFF;
        assert!(parse_sh13(&b).is_none());
        // One byte too long / too short.
        let mut b = valid_sh13();
        b[off + 1] = b[off + 1].wrapping_add(1);
        assert!(parse_sh13(&b).is_none());
        let mut b = valid_sh13();
        b[off + 1] = b[off + 1].wrapping_sub(1);
        assert!(parse_sh13(&b).is_none());
    }

    #[test]
    fn sh13_extension_data_length_overflow_rejects() {
        let mut e = vec![0x00, 0x2B, 0xFF, 0xFF, 0x03, 0x04];
        e.extend_from_slice(&ks_ext());
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none());
    }

    #[test]
    fn sh13_dangling_extension_header_rejects() {
        // 1-3 stray bytes after the last whole extension.
        for n in 1..4usize {
            let mut e = sv_ext();
            e.extend_from_slice(&ks_ext());
            e.extend_from_slice(&vec![0u8; n]);
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).is_none(), "stray {n}");
        }
    }

    #[test]
    fn sh13_bad_legacy_version_rejects() {
        for v in [[0x03u8, 0x04], [0x03, 0x02], [0x03, 0x01], [0x00, 0x00]] {
            let mut b = valid_sh13();
            b[0] = v[0];
            b[1] = v[1];
            assert!(parse_sh13(&b).is_none());
        }
    }

    #[test]
    fn sh13_bad_compression_rejects() {
        let mut b = valid_sh13();
        b[37] = 0x01;
        assert!(parse_sh13(&b).is_none());
    }

    #[test]
    fn sh13_session_id_handling() {
        let sid = [0x11u8; 32];
        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        let o = parse_sh13(&sh13(rnd(), &sid, 0x1301, &e)).expect("sid 32");
        assert_eq!(o.session_id_len, 32);
        assert_eq!(o.session_id, sid);

        let o = parse_sh13(&sh13(rnd(), &sid[..5], 0x1301, &e)).expect("sid 5");
        assert_eq!(o.session_id_len, 5);
        assert_eq!(&o.session_id[..5], &sid[..5]);
        assert_eq!(&o.session_id[5..], &[0u8; 27][..]);

        // 33-byte session id is out of range.
        assert!(parse_sh13(&sh13(rnd(), &[0x22u8; 33], 0x1301, &e)).is_none());
        // Declared session id longer than the body.
        let mut b = valid_sh13();
        b[34] = 0xFF;
        assert!(parse_sh13(&b).is_none());
    }

    #[test]
    fn sh13_null_args_reject_and_failure_leaves_out_untouched() {
        let b = valid_sh13();
        let mut out = DuetosTls13ServerHello::default();
        assert!(!unsafe { duetos_tls13_parse_server_hello(b.as_ptr(), b.len() as u32, ptr::null_mut()) });
        assert!(!unsafe { duetos_tls13_parse_server_hello(ptr::null(), b.len() as u32, &mut out) });
        assert!(!unsafe { duetos_tls13_parse_server_hello(ptr::null(), 0, &mut out) });
        let mut bad = b.clone();
        bad[0] = 0x04;
        out.cipher = 0xBEEF;
        assert!(!unsafe { duetos_tls13_parse_server_hello(bad.as_ptr(), bad.len() as u32, &mut out) });
        assert_eq!(out.cipher, 0xBEEF);
    }

    #[test]
    fn sh13_struct_layout_matches_c_header() {
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, legacy_version), 32);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, key_share), 40);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, has_key_share), 105);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, session_id), 108);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, has_cookie), 140);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, cookie_len), 142);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, psk_identity), 144);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, cookie), 152);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, has_psk), 160);
        assert_eq!(core::mem::offset_of!(DuetosTls13ServerHello, _pad), 161);
        assert_eq!(core::mem::size_of::<DuetosTls13ServerHello>(), 168);

        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, ticket_lifetime), 0);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, ticket_age_add), 4);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, nonce), 8);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, ticket), 16);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, max_early_data), 24);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, ticket_len), 28);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, nonce_len), 30);
        assert_eq!(core::mem::offset_of!(DuetosTls13NewSessionTicket, has_early_data), 31);
        assert_eq!(core::mem::size_of::<DuetosTls13NewSessionTicket>(), 32);
    }

    #[test]
    fn sh13_hrr_cookie_and_group_exposed() {
        let mut e = sv_ext();
        e.extend_from_slice(&ext(51, &[0x00, 0x1D]));
        e.extend_from_slice(&ext(44, &[0x00, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]));
        let body = sh13(HRR_RANDOM, &[0x42; 32], 0x1301, &e);
        let o = parse_sh13(&body).expect("hrr with cookie");
        assert_eq!(o.is_hrr, 1);
        assert_eq!(o.key_share_group, 0x001D);
        assert_eq!(o.has_cookie, 1);
        assert_eq!(o.cookie_len, 5);
        assert!(!o.cookie.is_null());
        assert_eq!(
            unsafe { slice::from_raw_parts(o.cookie, 5) },
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]
        );
        assert_eq!(o.has_psk, 0);
        assert_eq!(o.psk_identity, 0);

        // Cookie-only HRR without key_share is also valid per RFC 8446 §4.1.4.
        let mut e_cookie_only = sv_ext();
        e_cookie_only.extend_from_slice(&ext(44, &[0x00, 0x02, 0x11, 0x22]));
        let o2 = parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &e_cookie_only)).expect("cookie-only hrr");
        assert_eq!(o2.is_hrr, 1);
        assert_eq!(o2.key_share_group, 0);
        assert_eq!(o2.has_cookie, 1);
        assert_eq!(o2.cookie_len, 2);
        assert_eq!(unsafe { slice::from_raw_parts(o2.cookie, 2) }, &[0x11, 0x22]);

        // Normal ServerHello leaves cookie unset.
        let norm = parse_sh13(&valid_sh13()).expect("normal sh");
        assert_eq!(norm.has_cookie, 0);
        assert_eq!(norm.cookie_len, 0);
        assert!(norm.cookie.is_null());
    }

    #[test]
    fn sh13_psk_selected_identity_and_rejects() {
        let mut e = sv_ext();
        e.extend_from_slice(&ks_ext());
        e.extend_from_slice(&ext(41, &[0x00, 0x00]));
        let o = parse_sh13(&sh13(rnd(), &[], 0x1301, &e)).expect("sh with psk identity 0");
        assert_eq!(o.has_psk, 1);
        assert_eq!(o.psk_identity, 0);
        assert_eq!(o.has_key_share, 1);

        let mut e2 = sv_ext();
        e2.extend_from_slice(&ks_ext());
        e2.extend_from_slice(&ext(41, &[0x01, 0x23]));
        let o2 = parse_sh13(&sh13(rnd(), &[], 0x1301, &e2)).expect("sh with psk identity 0x0123");
        assert_eq!(o2.has_psk, 1);
        assert_eq!(o2.psk_identity, 0x0123);

        // Wrong PSK extension lengths (0, 1, 3, 4) must reject.
        for bad in [
            &[][..],
            &[0x00][..],
            &[0x00, 0x00, 0x00][..],
            &[0x00, 0x00, 0x00, 0x00][..],
        ] {
            let mut eb = sv_ext();
            eb.extend_from_slice(&ks_ext());
            eb.extend_from_slice(&ext(41, bad));
            assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &eb)).is_none());
        }

        // Duplicate pre_shared_key must reject.
        let mut edup = sv_ext();
        edup.extend_from_slice(&ks_ext());
        edup.extend_from_slice(&ext(41, &[0x00, 0x00]));
        edup.extend_from_slice(&ext(41, &[0x00, 0x01]));
        assert!(parse_sh13(&sh13(rnd(), &[], 0x1301, &edup)).is_none());

        // pre_shared_key in HRR must reject.
        let mut ehrr = sv_ext();
        ehrr.extend_from_slice(&ext(51, &[0x00, 0x1D]));
        ehrr.extend_from_slice(&ext(41, &[0x00, 0x00]));
        assert!(parse_sh13(&sh13(HRR_RANDOM, &[], 0x1301, &ehrr)).is_none());

        // pre_shared_key in TLS 1.2 ServerHello must reject.
        assert!(parse_sh13(&sh13(rnd(), &[], 0x009C, &ext(41, &[0x00, 0x00]))).is_none());
    }

    // -- NewSessionTicket --

    fn nst_body(lifetime: u32, age_add: u32, nonce: &[u8], ticket: &[u8], exts: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&lifetime.to_be_bytes());
        b.extend_from_slice(&age_add.to_be_bytes());
        b.push(nonce.len() as u8);
        b.extend_from_slice(nonce);
        b.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        b.extend_from_slice(ticket);
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(exts);
        b
    }

    fn parse_nst(b: &[u8]) -> Option<DuetosTls13NewSessionTicket> {
        let mut out = DuetosTls13NewSessionTicket::default();
        let ok = unsafe { duetos_tls13_parse_new_session_ticket(b.as_ptr(), b.len() as u32, &mut out) };
        ok.then_some(out)
    }

    #[test]
    fn nst_valid_no_ext_and_empty_nonce_ok() {
        let body = nst_body(7200, 0x1234_5678, &[], &[0xAA, 0xBB, 0xCC, 0xDD], &[]);
        let o = parse_nst(&body).expect("valid nst");
        assert_eq!(o.ticket_lifetime, 7200);
        assert_eq!(o.ticket_age_add, 0x1234_5678);
        assert_eq!(o.nonce_len, 0);
        assert!(o.nonce.is_null());
        assert_eq!(o.ticket_len, 4);
        assert_eq!(unsafe { slice::from_raw_parts(o.ticket, 4) }, &[0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(o.has_early_data, 0);
        assert_eq!(o.max_early_data, 0);
    }

    #[test]
    fn nst_valid_nonce_early_data_and_unknown_ext_ok() {
        let nonce = [1u8, 2, 3, 4, 5];
        let ticket = vec![0x77u8; 64];
        let mut exts = ext(42, &0x0000_4000u32.to_be_bytes());
        exts.extend_from_slice(&ext(0xF001, &[0xDE, 0xAD])); // unknown extension ignored per RFC 8446 §4.6.1
        let body = nst_body(604_800, 0xDEAD_BEEF, &nonce, &ticket, &exts);
        let o = parse_nst(&body).expect("valid nst with early_data");
        assert_eq!(o.ticket_lifetime, 604_800);
        assert_eq!(o.ticket_age_add, 0xDEAD_BEEF);
        assert_eq!(o.nonce_len, 5);
        assert_eq!(unsafe { slice::from_raw_parts(o.nonce, 5) }, &nonce);
        assert_eq!(o.ticket_len, 64);
        assert_eq!(unsafe { slice::from_raw_parts(o.ticket, 64) }, &ticket[..]);
        assert_eq!(o.has_early_data, 1);
        assert_eq!(o.max_early_data, 0x4000);
    }

    #[test]
    fn nst_max_nonce_ok_and_truncated_every_prefix_rejects() {
        let nonce = vec![0x99u8; 255];
        let exts = ext(42, &1024u32.to_be_bytes());
        let full = nst_body(3600, 42, &nonce, &[0x11; 16], &exts);
        let o = parse_nst(&full).expect("255-byte nonce valid");
        assert_eq!(o.nonce_len, 255);
        for p in 0..full.len() {
            assert!(parse_nst(&full[..p]).is_none(), "prefix {p} must reject");
        }
    }

    #[test]
    fn nst_hostile_inputs_reject_and_leave_out_untouched() {
        // Empty ticket rejects (<1..2^16-1>).
        assert!(parse_nst(&nst_body(100, 1, &[1], &[], &[])).is_none());

        // Trailing bytes reject.
        let mut trailing = nst_body(100, 1, &[1], &[2, 3], &[]);
        trailing.push(0);
        assert!(parse_nst(&trailing).is_none());

        // Malformed early_data (wrong lengths 0, 3, 5) rejects.
        for bad_ed in [&[][..], &[0, 0, 0][..], &[0, 0, 0, 0, 0][..]] {
            assert!(parse_nst(&nst_body(100, 1, &[], &[1], &ext(42, bad_ed))).is_none());
        }

        // Duplicate early_data or duplicate unknown extension rejects.
        let mut dup_ed = ext(42, &16u32.to_be_bytes());
        dup_ed.extend_from_slice(&ext(42, &32u32.to_be_bytes()));
        assert!(parse_nst(&nst_body(100, 1, &[], &[1], &dup_ed)).is_none());

        let mut dup_unk = ext(0x1234, &[1]);
        dup_unk.extend_from_slice(&ext(0x1234, &[2]));
        assert!(parse_nst(&nst_body(100, 1, &[], &[1], &dup_unk)).is_none());

        // Extension list length overflow / dangling extension header rejects.
        let mut overflow_ext = nst_body(100, 1, &[], &[1], &[]);
        let n = overflow_ext.len();
        overflow_ext[n - 2] = 0xFF;
        overflow_ext[n - 1] = 0xFF;
        assert!(parse_nst(&overflow_ext).is_none());

        assert!(parse_nst(&nst_body(100, 1, &[], &[1], &[0x00, 0x2A, 0x00])).is_none());

        // Null args and out untouched on failure.
        let valid = nst_body(100, 1, &[], &[1], &[]);
        assert!(!unsafe { duetos_tls13_parse_new_session_ticket(valid.as_ptr(), valid.len() as u32, ptr::null_mut()) });
        let mut out = DuetosTls13NewSessionTicket {
            ticket_lifetime: 0x1122_3344,
            ticket_age_add: 0x5566_7788,
            nonce: ptr::null(),
            ticket: ptr::null(),
            max_early_data: 77,
            ticket_len: 9,
            nonce_len: 3,
            has_early_data: 1,
        };
        assert!(!unsafe { duetos_tls13_parse_new_session_ticket(ptr::null(), 32, &mut out) });
        assert!(!unsafe { duetos_tls13_parse_new_session_ticket(valid.as_ptr(), 4, &mut out) });
        assert_eq!(out.ticket_lifetime, 0x1122_3344);
        assert_eq!(out.ticket_age_add, 0x5566_7788);
        assert_eq!(out.ticket_len, 9);
        assert_eq!(out.has_early_data, 1);
    }

    // -- EncryptedExtensions --

    fn ee_body(list: &[u8]) -> Vec<u8> {
        let mut b = vec![(list.len() >> 8) as u8, list.len() as u8];
        b.extend_from_slice(list);
        b
    }

    fn parse_ee(b: &[u8]) -> bool {
        unsafe {
            duetos_tls13_parse_encrypted_extensions(b.as_ptr(), b.len() as u32, EE_SERVER_NAME | EE_SUPPORTED_GROUPS)
        }
    }

    fn parse_ee_mask(b: &[u8], mask: u32) -> bool {
        unsafe { duetos_tls13_parse_encrypted_extensions(b.as_ptr(), b.len() as u32, mask) }
    }

    #[test]
    fn ee_empty_list_ok() {
        assert!(parse_ee(&[0x00, 0x00]));
        assert!(parse_ee_mask(&[0x00, 0x00], 0));
    }

    #[test]
    fn ee_with_allowed_extensions_ok() {
        let mut l = ext(0x000A, &[0x00, 0x02, 0x00, 0x1D]);
        l.extend_from_slice(&ext(0x0000, &[]));
        assert!(parse_ee(&ee_body(&l)));

        // record_size_limit accepted only when EE_RECORD_SIZE_LIMIT is set.
        l.extend_from_slice(&ext(0x001C, &[0x40, 0x01]));
        assert!(!parse_ee(&ee_body(&l)));
        assert!(parse_ee_mask(&ee_body(&l), EE_ALL_KNOWN));
    }

    #[test]
    fn ee_unsolicited_or_malformed_extensions_reject() {
        // ALPN (0x0010), supported_versions (0x002B), key_share (0x0033), unknown (0x1234)
        for bad in [
            ext(0x0010, &[0x00, 0x03, 0x02, b'h', b'2']),
            ext(0x002B, &[0x03, 0x04]),
            ext(0x0033, &[0x00, 0x1D]),
            ext(0x1234, &[0x01]),
        ] {
            assert!(!parse_ee_mask(&ee_body(&bad), EE_ALL_KNOWN));
        }
        // server_name rejected if not offered (mask == 0) or if data is non-empty.
        assert!(!parse_ee_mask(&ee_body(&ext(0x0000, &[])), 0));
        assert!(!parse_ee(&ee_body(&ext(0x0000, &[0x00]))));
        // supported_groups rejected if not offered or if malformed.
        assert!(!parse_ee_mask(
            &ee_body(&ext(0x000A, &[0x00, 0x02, 0x00, 0x1D])),
            EE_SERVER_NAME
        ));
        assert!(!parse_ee(&ee_body(&ext(0x000A, &[0x00, 0x00])))); // empty list
        assert!(!parse_ee(&ee_body(&ext(0x000A, &[0x00, 0x03, 0x00, 0x1D, 0x00])))); // odd length
                                                                                     // record_size_limit < 64 or wrong length rejected.
        assert!(!parse_ee_mask(&ee_body(&ext(0x001C, &[0x00, 0x3F])), EE_ALL_KNOWN));
        assert!(!parse_ee_mask(&ee_body(&ext(0x001C, &[0x40])), EE_ALL_KNOWN));
        // Unknown bit in allowed_mask fails closed.
        assert!(!parse_ee_mask(&[0x00, 0x00], 0x80));
    }

    #[test]
    fn ee_truncated_every_prefix_rejects() {
        let mut l = ext(0x000A, &[0x00, 0x02, 0x00, 0x1D]);
        l.extend_from_slice(&ext(0x0000, &[]));
        let full = ee_body(&l);
        assert!(parse_ee(&full));
        for p in 0..full.len() {
            assert!(!parse_ee(&full[..p]), "prefix {p}");
        }
    }

    #[test]
    fn ee_trailing_bytes_reject() {
        let mut b = ee_body(&ext(0x0000, &[]));
        b.push(0);
        assert!(!parse_ee(&b));
        assert!(!parse_ee(&[0x00, 0x00, 0x00]));
    }

    #[test]
    fn ee_duplicate_extensions_reject() {
        let mut l = ext(0x0000, &[]);
        l.extend_from_slice(&ext(0x0000, &[]));
        assert!(!parse_ee(&ee_body(&l)));
    }

    #[test]
    fn ee_length_overflow_rejects() {
        assert!(!parse_ee(&[0xFF, 0xFF, 0x00, 0x00]));
        // Extension data length overruns the list.
        assert!(!parse_ee(&ee_body(&[0x00, 0x00, 0xFF, 0xFF, 0x00])));
        // Dangling partial extension header.
        assert!(!parse_ee(&ee_body(&[0x00, 0x00, 0x00])));
        assert!(!parse_ee(&ee_body(&[0x00, 0x00, 0x00, 0x01])));
    }

    #[test]
    fn ee_null_and_empty_reject() {
        assert!(!unsafe { duetos_tls13_parse_encrypted_extensions(ptr::null(), 2, EE_ALL_KNOWN) });
        assert!(!unsafe { duetos_tls13_parse_encrypted_extensions(ptr::null(), 0, EE_ALL_KNOWN) });
        assert!(!parse_ee(&[]));
    }

    // -- Certificate --

    fn u24(n: usize) -> [u8; 3] {
        [(n >> 16) as u8, (n >> 8) as u8, n as u8]
    }

    fn cert_entry(cert: &[u8], exts: &[u8]) -> Vec<u8> {
        let mut v = u24(cert.len()).to_vec();
        v.extend_from_slice(cert);
        v.extend_from_slice(&[(exts.len() >> 8) as u8, exts.len() as u8]);
        v.extend_from_slice(exts);
        v
    }

    fn cert_body(ctx: &[u8], entries: &[Vec<u8>]) -> Vec<u8> {
        let list: Vec<u8> = entries.iter().flatten().copied().collect();
        let mut b = vec![ctx.len() as u8];
        b.extend_from_slice(ctx);
        b.extend_from_slice(&u24(list.len()));
        b.extend_from_slice(&list);
        b
    }

    fn parse_cert(b: &[u8]) -> Option<DuetosTls13Certificate> {
        let mut out = DuetosTls13Certificate::default();
        let ok = unsafe { duetos_tls13_parse_certificate(b.as_ptr(), b.len() as u32, &mut out) };
        ok.then_some(out)
    }

    #[test]
    fn cert13_single_leaf_ok() {
        let leaf = [0x30u8, 0x03, 1, 2, 3];
        let body = cert_body(&[], &[cert_entry(&leaf, &[])]);
        let o = parse_cert(&body).expect("leaf");
        assert_eq!(o.leaf_len, 5);
        assert_eq!(o.leaf, unsafe { body.as_ptr().add(1 + 3 + 3) });
        assert_eq!(unsafe { slice::from_raw_parts(o.leaf, 5) }, &leaf);
        assert_eq!(o.inter_count, 0);
    }

    #[test]
    fn cert13_leaf_and_intermediates_ok() {
        let certs: Vec<Vec<u8>> = (0..3u8).map(|i| vec![0x30, i, i, i, i + 1]).collect();
        let entries: Vec<Vec<u8>> = certs.iter().map(|c| cert_entry(c, &[])).collect();
        let body = cert_body(&[], &entries);
        let o = parse_cert(&body).expect("chain of 3");
        assert_eq!(o.leaf_len as usize, certs[0].len());
        assert_eq!(o.inter_count, 2);
        for i in 0..2 {
            assert_eq!(o.inter_len[i] as usize, certs[i + 1].len());
            assert_eq!(
                unsafe { slice::from_raw_parts(o.inter[i], o.inter_len[i] as usize) },
                &certs[i + 1][..]
            );
        }
        assert!(o.inter[2].is_null());
    }

    #[test]
    fn cert13_ten_certs_drops_beyond_eight_intermediates() {
        let certs: Vec<Vec<u8>> = (0..10u8).map(|i| vec![0x30, 0x01, i]).collect();
        let entries: Vec<Vec<u8>> = certs.iter().map(|c| cert_entry(c, &[])).collect();
        let body = cert_body(&[], &entries);
        let o = parse_cert(&body).expect("chain of 10");
        assert_eq!(o.inter_count, 8);
        assert_eq!(unsafe { *o.leaf.add(2) }, 0);
        for i in 0..8 {
            assert_eq!(unsafe { *o.inter[i].add(2) } as usize, i + 1);
        }
    }

    #[test]
    fn cert13_extra_certs_still_framing_checked() {
        // The 10th entry is dropped but a malformed one must still fail.
        let certs: Vec<Vec<u8>> = (0..9u8).map(|i| vec![0x30, 0x01, i]).collect();
        let mut entries: Vec<Vec<u8>> = certs.iter().map(|c| cert_entry(c, &[])).collect();
        entries.push(cert_entry(&[0x30, 0x01, 9], &[0x00, 0x01]));
        assert!(parse_cert(&cert_body(&[], &entries)).is_none());
    }

    #[test]
    fn cert13_nonzero_context_rejects() {
        let body = cert_body(&[0xAA], &[cert_entry(&[1, 2, 3], &[])]);
        assert!(parse_cert(&body).is_none());
    }

    #[test]
    fn cert13_truncated_every_prefix_rejects() {
        let body = cert_body(&[], &[cert_entry(&[9, 8, 7, 6], &[]), cert_entry(&[5, 5], &[])]);
        assert!(parse_cert(&body).is_some());
        for p in 0..body.len() {
            assert!(parse_cert(&body[..p]).is_none(), "prefix {p}");
        }
    }

    #[test]
    fn cert13_list_length_mismatch_rejects() {
        let good = cert_body(&[], &[cert_entry(&[1, 2, 3], &[])]);
        // Too long.
        let mut b = good.clone();
        b[3] = b[3].wrapping_add(1);
        assert!(parse_cert(&b).is_none());
        // Too short (leaves trailing bytes outside the list).
        let mut b = good.clone();
        b[3] = b[3].wrapping_sub(1);
        assert!(parse_cert(&b).is_none());
        // Trailing byte after an exact list.
        let mut b = good.clone();
        b.push(0);
        assert!(parse_cert(&b).is_none());
    }

    #[test]
    fn cert13_u24_overflow_lengths_reject() {
        // list_len = 0xFFFFFF.
        assert!(parse_cert(&[0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x05]).is_none());
        // cert_len = 0xFFFFFF inside a tiny list.
        let mut b = vec![0x00, 0x00, 0x00, 0x08, 0xFF, 0xFF, 0xFF];
        b.extend_from_slice(&[0x00; 5]);
        assert!(parse_cert(&b).is_none());
        // cert_len one past the list.
        let mut body = cert_body(&[], &[cert_entry(&[1, 2, 3], &[])]);
        body[6] = 4;
        assert!(parse_cert(&body).is_none());
    }

    #[test]
    fn cert13_zero_length_cert_rejects() {
        assert!(parse_cert(&cert_body(&[], &[cert_entry(&[], &[])])).is_none());
        let entries = [cert_entry(&[1, 2], &[]), cert_entry(&[], &[])];
        assert!(parse_cert(&cert_body(&[], &entries)).is_none());
    }

    #[test]
    fn cert13_empty_list_rejects() {
        assert!(parse_cert(&[0x00, 0x00, 0x00, 0x00]).is_none());
        assert!(parse_cert(&[]).is_none());
        assert!(parse_cert(&[0x00]).is_none());
    }

    #[test]
    fn cert13_entry_extensions_rejected() {
        // RFC 8446 §4.2: we never offer CertificateEntry extensions, so ANY
        // non-empty extension list in a CertificateEntry must be rejected.
        let exts = ext(0x0005, &[1, 2, 3]);
        assert!(parse_cert(&cert_body(&[], &[cert_entry(&[1, 2, 3], &exts)])).is_none());
        assert!(parse_cert(&cert_body(&[], &[cert_entry(&[1, 2, 3], &ext(0x0012, &[]))])).is_none());
        // Malformed / overflowing extension lengths also reject.
        let bad = [0x00, 0x05, 0x00, 0x09, 0x01];
        assert!(parse_cert(&cert_body(&[], &[cert_entry(&[1, 2, 3], &bad)])).is_none());
        assert!(parse_cert(&cert_body(&[], &[cert_entry(&[1, 2, 3], &[0x00, 0x05])])).is_none());
        let mut body = cert_body(&[], &[cert_entry(&[1, 2, 3], &[])]);
        let n = body.len();
        body[n - 1] = 0x10;
        assert!(parse_cert(&body).is_none());
        // Even on an intermediate entry beyond index 0.
        let entries = [cert_entry(&[1, 2, 3], &[]), cert_entry(&[4, 5], &exts)];
        assert!(parse_cert(&cert_body(&[], &entries)).is_none());
    }

    #[test]
    fn cert13_null_args_reject() {
        let body = cert_body(&[], &[cert_entry(&[1, 2, 3], &[])]);
        let mut out = DuetosTls13Certificate::default();
        assert!(!unsafe { duetos_tls13_parse_certificate(body.as_ptr(), body.len() as u32, ptr::null_mut()) });
        assert!(!unsafe { duetos_tls13_parse_certificate(ptr::null(), body.len() as u32, &mut out) });
        assert!(out.leaf.is_null());
    }

    // -- CertificateVerify --

    fn cv_body(alg: u16, sig: &[u8]) -> Vec<u8> {
        let mut b = vec![(alg >> 8) as u8, alg as u8, (sig.len() >> 8) as u8, sig.len() as u8];
        b.extend_from_slice(sig);
        b
    }

    fn parse_cv(b: &[u8]) -> Option<(u16, usize, u32)> {
        let mut alg = 0u16;
        let mut sig: *const u8 = ptr::null();
        let mut sig_len = 0u32;
        let ok =
            unsafe { duetos_tls13_parse_cert_verify(b.as_ptr(), b.len() as u32, &mut alg, &mut sig, &mut sig_len) };
        ok.then(|| (alg, sig as usize - b.as_ptr() as usize, sig_len))
    }

    #[test]
    fn cv_exact_ok() {
        let b = cv_body(0x0804, &[0xAB; 64]);
        assert_eq!(parse_cv(&b), Some((0x0804, 4, 64)));
    }

    #[test]
    fn cv_max_signature_ok() {
        let b = cv_body(0x0403, &vec![1u8; 0xFFFF]);
        assert_eq!(parse_cv(&b), Some((0x0403, 4, 0xFFFF)));
    }

    #[test]
    fn cv_short_and_long_reject() {
        let b = cv_body(0x0804, &[0xAB; 64]);
        for p in 0..b.len() {
            assert!(parse_cv(&b[..p]).is_none(), "prefix {p}");
        }
        let mut long = b.clone();
        long.push(0);
        assert!(parse_cv(&long).is_none());
    }

    #[test]
    fn cv_zero_sig_len_rejects() {
        assert!(parse_cv(&cv_body(0x0804, &[])).is_none());
    }

    #[test]
    fn cv_length_overflow_rejects() {
        assert!(parse_cv(&[0x08, 0x04, 0xFF, 0xFF, 0x00]).is_none());
    }

    #[test]
    fn cv_null_args_reject_and_out_untouched_on_failure() {
        let b = cv_body(0x0804, &[1, 2, 3]);
        let mut alg = 0x1111u16;
        let mut sig: *const u8 = ptr::null();
        let mut sig_len = 0u32;
        assert!(!unsafe {
            duetos_tls13_parse_cert_verify(b.as_ptr(), b.len() as u32, ptr::null_mut(), &mut sig, &mut sig_len)
        });
        assert!(!unsafe {
            duetos_tls13_parse_cert_verify(b.as_ptr(), b.len() as u32, &mut alg, ptr::null_mut(), &mut sig_len)
        });
        assert!(!unsafe {
            duetos_tls13_parse_cert_verify(b.as_ptr(), b.len() as u32, &mut alg, &mut sig, ptr::null_mut())
        });
        assert!(!unsafe { duetos_tls13_parse_cert_verify(ptr::null(), 4, &mut alg, &mut sig, &mut sig_len) });
        assert!(!unsafe { duetos_tls13_parse_cert_verify(b.as_ptr(), 3, &mut alg, &mut sig, &mut sig_len) });
        assert_eq!(alg, 0x1111);
        assert!(sig.is_null());
        assert_eq!(sig_len, 0);
    }

    // -- inner plaintext --

    fn strip(b: &[u8]) -> Option<(u8, u32)> {
        let mut ct = 0u8;
        let mut n = 0u32;
        let ok = unsafe { duetos_tls13_strip_inner_plaintext(b.as_ptr(), b.len() as u32, &mut ct, &mut n) };
        ok.then_some((ct, n))
    }

    #[test]
    fn strip_no_padding() {
        assert_eq!(strip(&[b'a', b'b', b'c', 0x17]), Some((0x17, 3)));
    }

    #[test]
    fn strip_with_padding() {
        assert_eq!(strip(&[b'a', b'b', 0x16, 0, 0, 0, 0]), Some((0x16, 2)));
    }

    #[test]
    fn strip_zero_bytes_inside_payload_preserved() {
        assert_eq!(strip(&[0, 1, 0, 0, 2, 0x17, 0, 0]), Some((0x17, 5)));
    }

    #[test]
    fn strip_content_type_only() {
        assert_eq!(strip(&[0x15]), Some((0x15, 0)));
        assert_eq!(strip(&[0x15, 0, 0]), Some((0x15, 0)));
    }

    #[test]
    fn strip_all_zero_rejects() {
        assert_eq!(strip(&[0]), None);
        assert_eq!(strip(&[0u8; 64]), None);
    }

    #[test]
    fn strip_empty_and_null_reject() {
        assert_eq!(strip(&[]), None);
        let mut ct = 0u8;
        let mut n = 0u32;
        assert!(!unsafe { duetos_tls13_strip_inner_plaintext(ptr::null(), 4, &mut ct, &mut n) });
        let b = [1u8];
        assert!(!unsafe { duetos_tls13_strip_inner_plaintext(b.as_ptr(), 1, ptr::null_mut(), &mut n) });
        assert!(!unsafe { duetos_tls13_strip_inner_plaintext(b.as_ptr(), 1, &mut ct, ptr::null_mut()) });
    }

    #[test]
    fn strip_failure_leaves_out_untouched() {
        let mut ct = 0x55u8;
        let mut n = 0x99u32;
        let z = [0u8; 4];
        assert!(!unsafe { duetos_tls13_strip_inner_plaintext(z.as_ptr(), 4, &mut ct, &mut n) });
        assert_eq!((ct, n), (0x55, 0x99));
    }

    // ---- TLS 1.2 ECDHE cipher suites & ServerKeyExchange parser tests ----

    #[test]
    fn parse_server_hello_ecdhe_suites_ok() {
        for &suite in &[0xC02Bu16, 0xC02Fu16, 0x009Cu16] {
            let mut body = build_server_hello();
            body[35] = (suite >> 8) as u8;
            body[36] = (suite & 0xFF) as u8;
            let mut sr = [0u8; 32];
            let mut cipher = 0u16;
            let ok = unsafe {
                duetos_tls_parse_server_hello(body.as_ptr(), body.len() as u32, sr.as_mut_ptr(), &mut cipher)
            };
            assert!(ok, "suite 0x{suite:04X} should be accepted");
            assert_eq!(cipher, suite);
        }
        // Other ECDHE suites we don't implement must still fail closed.
        for &bad_suite in &[0xC02Cu16, 0xC030u16, 0xCCA8u16, 0x1301u16, 0x009Du16] {
            let mut body = build_server_hello();
            body[35] = (bad_suite >> 8) as u8;
            body[36] = (bad_suite & 0xFF) as u8;
            let mut sr = [0u8; 32];
            let mut cipher = 0u16;
            let ok = unsafe {
                duetos_tls_parse_server_hello(body.as_ptr(), body.len() as u32, sr.as_mut_ptr(), &mut cipher)
            };
            assert!(!ok, "unsupported suite 0x{bad_suite:04X} must reject");
        }
    }

    fn build_ske(curve_type: u8, named_curve: u16, pubkey: &[u8], sig_scheme: u16, sig: &[u8]) -> Vec<u8> {
        let mut b = vec![
            curve_type,
            (named_curve >> 8) as u8,
            (named_curve & 0xFF) as u8,
            pubkey.len() as u8,
        ];
        b.extend_from_slice(pubkey);
        b.push((sig_scheme >> 8) as u8);
        b.push((sig_scheme & 0xFF) as u8);
        b.push((sig.len() >> 8) as u8);
        b.push((sig.len() & 0xFF) as u8);
        b.extend_from_slice(sig);
        b
    }

    fn parse_ske(b: &[u8]) -> Option<DuetosTlsServerKeyExchangeView> {
        let mut out = DuetosTlsServerKeyExchangeView::default();
        let ok = unsafe { duetos_tls_parse_server_key_exchange(b.as_ptr(), b.len() as u32, &mut out) };
        ok.then_some(out)
    }

    #[test]
    fn ske_valid_x25519_ok() {
        let mut pubkey = [0u8; 32];
        for (i, p) in pubkey.iter_mut().enumerate() {
            *p = (0x30 + i) as u8;
        }
        let sig = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE];
        let body = build_ske(3, 0x001D, &pubkey, 0x0403, &sig);
        let view = parse_ske(&body).expect("valid SKE");
        assert_eq!(view.named_curve, 0x001D);
        assert_eq!(view.sig_scheme, 0x0403);
        assert_eq!(view.params_len, 36);
        assert_eq!(view.sig_len, sig.len() as u16);
        assert_eq!(view.server_pubkey[..32], pubkey);
        assert_eq!(view.signature, unsafe { body.as_ptr().add(40) });
    }

    fn p256_point(first: u8) -> [u8; 65] {
        let mut p = [0u8; 65];
        p[0] = first;
        for (i, b) in p.iter_mut().enumerate().skip(1) {
            *b = (0x40 + i) as u8;
        }
        p
    }

    #[test]
    fn ske_valid_secp256r1_ok() {
        let point = p256_point(0x04);
        let sig = [0xAAu8, 0xBB, 0xCC];
        let body = build_ske(3, 0x0017, &point, 0x0403, &sig);
        let view = parse_ske(&body).expect("valid secp256r1 SKE");
        assert_eq!(view.named_curve, 0x0017);
        assert_eq!(view.params_len, 69);
        assert_eq!(view.point_len, 65);
        assert_eq!(view.server_pubkey, point);
        assert_eq!(view.signature, unsafe { body.as_ptr().add(73) });
    }

    #[test]
    fn ske_secp256r1_bad_point_shapes_reject() {
        let sig = [0x77u8; 4];
        // compressed prefix and hybrid prefix
        for first in [0x02u8, 0x03, 0x06, 0x00] {
            assert!(parse_ske(&build_ske(3, 0x0017, &p256_point(first), 0x0403, &sig)).is_none());
        }
        // wrong lengths for the group (32 is the x25519 length, 33 a compressed point)
        for len in [0usize, 32, 33, 64, 66] {
            let pk = vec![0x04u8; len];
            assert!(parse_ske(&build_ske(3, 0x0017, &pk, 0x0403, &sig)).is_none());
        }
        // a 65-byte point under x25519 is rejected
        assert!(parse_ske(&build_ske(3, 0x001D, &p256_point(0x04), 0x0403, &sig)).is_none());
    }

    #[test]
    fn ske_view_layout_matches_c_header() {
        assert_eq!(core::mem::offset_of!(DuetosTlsServerKeyExchangeView, sig_len), 8);
        assert_eq!(core::mem::offset_of!(DuetosTlsServerKeyExchangeView, point_len), 10);
        assert_eq!(core::mem::offset_of!(DuetosTlsServerKeyExchangeView, server_pubkey), 11);
        assert_eq!(core::mem::offset_of!(DuetosTlsServerKeyExchangeView, signature), 80);
        assert_eq!(core::mem::size_of::<DuetosTlsServerKeyExchangeView>(), 88);
    }

    #[test]
    fn ske_truncated_every_prefix_rejects() {
        let body = build_ske(3, 0x001D, &[0x11u8; 32], 0x0804, &[0x22u8; 16]);
        assert!(parse_ske(&body).is_some());
        for p in 0..body.len() {
            assert!(parse_ske(&body[..p]).is_none(), "prefix {p} must reject");
        }
    }

    #[test]
    fn ske_bad_fields_and_trailing_reject() {
        let pk = [0x55u8; 32];
        let sig = [0x77u8; 8];
        // Bad curve_type (explicit_prime = 1, explicit_char2 = 2, unknown = 0/4)
        for &ct in &[0u8, 1, 2, 4, 255] {
            assert!(parse_ske(&build_ske(ct, 0x001D, &pk, 0x0403, &sig)).is_none());
        }
        // Unsupported named_curve (secp384r1 = 0x0018, x448 = 0x001E); secp256r1 needs a 65-byte point
        for &nc in &[0x0000u16, 0x0017, 0x0018, 0x001E] {
            assert!(parse_ske(&build_ske(3, nc, &pk, 0x0403, &sig)).is_none());
        }
        // Wrong pubkey length (0, 31, 33, 65)
        for &len in &[0usize, 31, 33, 65] {
            let bad_pk = vec![0x55u8; len];
            assert!(parse_ske(&build_ske(3, 0x001D, &bad_pk, 0x0403, &sig)).is_none());
        }
        // Zero signature length
        assert!(parse_ske(&build_ske(3, 0x001D, &pk, 0x0403, &[])).is_none());
        // Trailing garbage byte
        let mut trailing = build_ske(3, 0x001D, &pk, 0x0403, &sig);
        trailing.push(0x00);
        assert!(parse_ske(&trailing).is_none());
        // Declared sig_len exceeds remaining bytes
        let mut short_sig = build_ske(3, 0x001D, &pk, 0x0403, &sig);
        short_sig[38] = 0x00;
        short_sig[39] = 0xFF;
        assert!(parse_ske(&short_sig).is_none());
    }

    #[test]
    fn ske_null_and_failure_leave_out_untouched() {
        let body = build_ske(3, 0x001D, &[0x11u8; 32], 0x0403, &[0x22u8; 4]);
        assert!(!unsafe { duetos_tls_parse_server_key_exchange(body.as_ptr(), body.len() as u32, ptr::null_mut()) });
        let mut out = DuetosTlsServerKeyExchangeView {
            named_curve: 0x1234,
            sig_scheme: 0x5678,
            params_len: 99,
            sig_len: 7,
            point_len: 0,
            server_pubkey: [0x99u8; 65],
            signature: ptr::null(),
        };
        assert!(!unsafe { duetos_tls_parse_server_key_exchange(ptr::null(), 44, &mut out) });
        assert!(!unsafe { duetos_tls_parse_server_key_exchange(body.as_ptr(), 10, &mut out) });
        assert_eq!(out.named_curve, 0x1234);
        assert_eq!(out.sig_scheme, 0x5678);
        assert_eq!(out.params_len, 99);
        assert_eq!(out.sig_len, 7);
    }

    // ---- Wave 12 TLS 1.3 OCSP stapling, CertificateRequest & early_data EE tests ----

    #[test]
    fn ee_early_data_allowed_only_when_offered() {
        let ed = ee_body(&ext(0x002A, &[]));
        assert!(!parse_ee(&ed));
        assert!(parse_ee_mask(&ed, EE_EARLY_DATA));
        assert!(parse_ee_mask(&ed, EE_ALL_KNOWN));
        // Non-empty early_data extension in EE must be rejected per RFC 8446 §4.2.10.
        assert!(!parse_ee_mask(&ee_body(&ext(0x002A, &[0x00])), EE_ALL_KNOWN));
    }

    #[test]
    fn cert13_with_ocsp_staple_ok_and_rejects() {
        let leaf = [0x30u8, 0x03, 1, 2, 3];
        let ocsp_der = [0x30u8, 0x05, 0x0A, 0x01, 0x00, 0xA0, 0x00];
        let mut status_payload = vec![0x01u8]; // status_type = ocsp(1)
        status_payload.extend_from_slice(&u24(ocsp_der.len()));
        status_payload.extend_from_slice(&ocsp_der);
        let status_ext = ext(0x0005, &status_payload);

        let body = cert_body(&[], &[cert_entry(&leaf, &status_ext)]);
        // Strict parser (allow_status_request = false) must still reject.
        assert!(parse_cert(&body).is_none());
        let mut out = DuetosTls13Certificate::default();
        let mut ocsp_ptr: *const u8 = ptr::null();
        let mut ocsp_len: u32 = 99;
        assert!(!unsafe {
            duetos_tls13_parse_certificate_with_ocsp(
                body.as_ptr(),
                body.len() as u32,
                false,
                &mut out,
                &mut ocsp_ptr,
                &mut ocsp_len,
            )
        });
        assert_eq!(ocsp_len, 99);

        // With allow_status_request = true, leaf OCSP DER is extracted.
        assert!(unsafe {
            duetos_tls13_parse_certificate_with_ocsp(
                body.as_ptr(),
                body.len() as u32,
                true,
                &mut out,
                &mut ocsp_ptr,
                &mut ocsp_len,
            )
        });
        assert_eq!(out.leaf_len, leaf.len() as u32);
        assert_eq!(ocsp_len, ocsp_der.len() as u32);
        assert!(!ocsp_ptr.is_null());
        assert_eq!(unsafe { slice::from_raw_parts(ocsp_ptr, ocsp_len as usize) }, &ocsp_der);

        // No staple when status_request allowed -> succeeds with ocsp_ptr == null, ocsp_len == 0.
        let body_no_ocsp = cert_body(&[], &[cert_entry(&leaf, &[])]);
        assert!(unsafe {
            duetos_tls13_parse_certificate_with_ocsp(
                body_no_ocsp.as_ptr(),
                body_no_ocsp.len() as u32,
                true,
                &mut out,
                &mut ocsp_ptr,
                &mut ocsp_len,
            )
        });
        assert!(ocsp_ptr.is_null());
        assert_eq!(ocsp_len, 0);

        // Bad status_type (2), zero-length response, trailing bytes, or unsolicited ext must reject.
        let bad_type = cert_body(&[], &[cert_entry(&leaf, &ext(0x0005, &[0x02, 0x00, 0x00, 0x01, 0xAA]))]);
        let zero_resp = cert_body(&[], &[cert_entry(&leaf, &ext(0x0005, &[0x01, 0x00, 0x00, 0x00]))]);
        let extra_ext = cert_body(&[], &[cert_entry(&leaf, &ext(0x0012, &[]))]);
        for bad in [&bad_type, &zero_resp, &extra_ext] {
            assert!(!unsafe {
                duetos_tls13_parse_certificate_with_ocsp(
                    bad.as_ptr(),
                    bad.len() as u32,
                    true,
                    &mut out,
                    &mut ocsp_ptr,
                    &mut ocsp_len,
                )
            });
        }
    }

    fn cert_req_body(ctx: &[u8], exts: &[u8]) -> Vec<u8> {
        let mut b = vec![ctx.len() as u8];
        b.extend_from_slice(ctx);
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(exts);
        b
    }

    fn sig_algs_ext(algs: &[u16]) -> Vec<u8> {
        let mut d = vec![((algs.len() * 2) >> 8) as u8, (algs.len() * 2) as u8];
        for &a in algs {
            d.push((a >> 8) as u8);
            d.push(a as u8);
        }
        ext(0x000D, &d)
    }

    fn parse_cr(b: &[u8]) -> Option<DuetosTls13CertRequest> {
        let mut out = DuetosTls13CertRequest {
            context: ptr::null(),
            context_len: 0,
            sig_alg_count: 0,
            sig_algs: [0u16; MAX_CERT_REQ_SIG_ALGS],
        };
        let ok = unsafe { duetos_tls13_parse_certificate_request(b.as_ptr(), b.len() as u32, &mut out) };
        ok.then_some(out)
    }

    #[test]
    fn cert_req13_valid_and_hostile_inputs() {
        // Empty context + signature_algorithms + unknown extension (allowed per §4.3.2).
        let mut exts = sig_algs_ext(&[0x0804, 0x0403, 0x0503, 0x0603]);
        exts.extend_from_slice(&ext(0x002F, &[0x00, 0x04, 0x00, 0x02, 0x30, 0x00])); // certificate_authorities
        let body_empty_ctx = cert_req_body(&[], &exts);
        let cr = parse_cr(&body_empty_ctx).expect("valid cert req");
        assert_eq!(cr.context_len, 0);
        assert!(cr.context.is_null());
        assert_eq!(cr.sig_alg_count, 4);
        assert_eq!(&cr.sig_algs[..4], &[0x0804, 0x0403, 0x0503, 0x0603]);

        // Non-empty context.
        let ctx = [0xDEu8, 0xAD, 0xBE, 0xEF];
        let body_ctx = cert_req_body(&ctx, &sig_algs_ext(&[0x0403]));
        let cr2 = parse_cr(&body_ctx).expect("valid cert req with ctx");
        assert_eq!(cr2.context_len, 4);
        assert!(!cr2.context.is_null());
        assert_eq!(unsafe { slice::from_raw_parts(cr2.context, 4) }, &ctx);
        assert_eq!(cr2.sig_alg_count, 1);
        assert_eq!(cr2.sig_algs[0], 0x0403);

        // Truncated every prefix rejects.
        for p in 0..body_ctx.len() {
            assert!(parse_cr(&body_ctx[..p]).is_none(), "prefix {p}");
        }

        // Trailing bytes reject.
        let mut trailing = body_ctx.clone();
        trailing.push(0);
        assert!(parse_cr(&trailing).is_none());

        // Missing signature_algorithms extension rejects.
        assert!(parse_cr(&cert_req_body(&[], &[])).is_none());
        assert!(parse_cr(&cert_req_body(&[], &ext(0x002F, &[0x00, 0x00]))).is_none());

        // Empty or odd-length signature_algorithms rejects.
        assert!(parse_cr(&cert_req_body(&[], &ext(0x000D, &[0x00, 0x00]))).is_none());
        assert!(parse_cr(&cert_req_body(&[], &ext(0x000D, &[0x00, 0x03, 0x04, 0x03, 0x00]))).is_none());

        // Duplicate signature_algorithms rejects.
        let mut dup = sig_algs_ext(&[0x0403]);
        dup.extend_from_slice(&sig_algs_ext(&[0x0804]));
        assert!(parse_cr(&cert_req_body(&[], &dup)).is_none());

        // Null args reject.
        assert!(!unsafe {
            duetos_tls13_parse_certificate_request(body_ctx.as_ptr(), body_ctx.len() as u32, ptr::null_mut())
        });
        let mut out = DuetosTls13CertRequest {
            context: ptr::null(),
            context_len: 7,
            sig_alg_count: 9,
            sig_algs: [0u16; MAX_CERT_REQ_SIG_ALGS],
        };
        assert!(!unsafe { duetos_tls13_parse_certificate_request(ptr::null(), 8, &mut out) });
        assert_eq!(out.context_len, 7);
        assert_eq!(out.sig_alg_count, 9);
    }
}
