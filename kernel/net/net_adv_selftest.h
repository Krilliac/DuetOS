#pragma once

/*
 * DuetOS — Advanced Network Protocols Phase 2 boot self-test.
 *
 * Exercises:
 *   1. QUIC v1 (RFC 9000/9001): Appendix A.1/A.2 Client Initial key derivation,
 *      header protection, AES-128-GCM protect/unprotect, CRYPTO+PADDING decode,
 *      and tampered-tag rejection.
 *   2. QUIC/HTTP3 framing (RFC 9000/9114/9204): varint, Short Header, packet
 *      number decode, QUIC frames, Transport Parameters, HTTP/3 frames, QPACK.
 *   3. mDNS (RFC 6762): `.local` A/AAAA/PTR/SRV/TXT codec, cache-flush bit,
 *      `duetos.local` responder registry, and compression-pointer loop rejection.
 *   4. DoH (RFC 8484): base64url, GET `/dns-query?dns=...` and POST `/dns-query`
 *      round-trips over a loopback `duetos::net::http::HttpTransport`.
 *
 * Emits `[net-adv-selftest] PASS (...)` on success, or `[net-adv-selftest] FAIL (...)`
 * plus `ProbeId::kBootSelftestFail` on failure.
 */

namespace duetos::net
{

void NetAdvSelfTest();

} // namespace duetos::net
