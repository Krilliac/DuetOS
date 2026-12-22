#!/usr/bin/env bash
# check-resolver-wiring.sh - source contract for the system name resolver.
#
# What: pins the wiring that makes net/name_resolver the single front end for name lookups:
#   1. every lookup consults the route hook before a packet is built: NetDnsQueryA does it itself, and only
#      kernel/net/dns_resolve.cpp, which asks once per lookup, may hand NetDnsQueryRouted a route it already has;
#   2. boot installs the hook (ResolverInit in kernel/core/boot_bringup.cpp);
#   3. no kernel source outside stack.cpp sends its own plaintext DNS query (a UDP send to
#      port 53), so no caller can bypass the policy;
#   4. the mDNS listener (UDP 5353) is bound only by kernel/net/mdns_service.cpp, and the only
#      caller that starts it is the admin-gated `resolver` shell command (off by default);
#   5. the DoH TLS connection is opened only by kernel/net/name_resolver_kernel.cpp;
#   6. the DoQ (RFC 9250) QUIC/TLS-1.3 client is wired into kernel/net/name_resolver{,_kernel}.cpp,
#      uses real QUIC Initial/Handshake/1-RTT packet protection + TLS 1.3 CRYPTO-frame handshake +
#      X.509 verification, stays off and strict by default, and opens zero listening sockets;
#   7. the shell dispatches `resolver` and its mdns/doh/doq policy verbs sit behind RequireAdmin.
# Why: owner decision 12 asked for mDNS and DoH callers wired into resolution; a codec with no
#   caller, or a second DNS sender that skips the policy, would silently undo that.
# Note: kernel sources are globbed by the build, so there is no CMake list to check.
# Usage: tools/test/check-resolver-wiring.sh [repo-root]
# Exit:  0 = clean; 1 = at least one problem (each printed as "resolver-wiring: <reason>").
set -euo pipefail
root="${1:-$(git rev-parse --show-toplevel)}"
cd "$root"

problems=0
fail() {
    echo "resolver-wiring: $1"
    problems=$((problems + 1))
}
need() { # need FILE REGEX REASON
    if ! grep -Eq -- "$2" "$1"; then
        fail "$3 ($1)"
    fi
}

for f in kernel/net/stack.cpp kernel/net/stack.h kernel/net/name_resolver.cpp kernel/net/name_resolver.h \
    kernel/net/name_resolver_kernel.cpp kernel/net/doq.h kernel/net/doq.cpp kernel/net/quic.h kernel/net/quic.cpp \
    kernel/net/mdns_service.cpp kernel/shell/shell_resolver.cpp kernel/shell/shell_dispatch.cpp \
    kernel/core/boot_bringup.cpp; do
    if [ ! -f "$f" ]; then
        fail "missing source $f"
    fi
done
if [ "$problems" -ne 0 ]; then
    exit 1
fi

# 1. The hook is consulted for every lookup, and its verdict is honoured where the query is sent.
body_of() { # body_of FILE FIRST-LINE-REGEX
    awk -v re="$2" '$0 ~ re {on=1} on {print} on && /^}/ {exit}' "$1"
}
route_for="$(body_of kernel/net/stack.cpp '^DnsRoute NetDnsRouteFor[(]')"
grep -q 'route_hook(name, owner)' <<<"$route_for" || fail "NetDnsRouteFor does not call the route hook"
front="$(body_of kernel/net/stack.cpp '^bool NetDnsQueryA[(].*u64 owner,')"
grep -q 'return NetDnsQueryRouted(.*, NetDnsRouteFor(name, owner), out_receipt);' <<<"$front" ||
    fail "NetDnsQueryA does not take its route from NetDnsRouteFor"
body="$(body_of kernel/net/stack.cpp '^bool NetDnsQueryRouted[(]')"
refused_line="$(printf '%s\n' "$body" | grep -n 'route.kind == DnsRouteKind::Refused' | head -1 | cut -d: -f1 || true)"
send_line="$(printf '%s\n' "$body" | grep -n 'NetUdpSend(' | head -1 | cut -d: -f1 || true)"
if [ -z "$send_line" ]; then
    fail "NetDnsQueryRouted no longer sends through NetUdpSend (update this check)"
elif [ -z "$refused_line" ] || [ "$refused_line" -ge "$send_line" ]; then
    fail "NetDnsQueryRouted sends before it looks at a Refused route"
fi
routed="$(grep -rl 'NetDnsQueryRouted(' kernel --include='*.cpp' --include='*.h' | grep -v -e '^kernel/net/stack\.\(cpp\|h\)$' -e '^kernel/net/dns_resolve.cpp$' || true)"
if [ -n "$routed" ]; then
    fail "NetDnsQueryRouted called outside dns_resolve.cpp, which could bypass the policy: $(echo "$routed" | tr '\n' ' ')"
fi
need kernel/net/dns_resolve.cpp 'const DnsRoute route = NetDnsRouteFor\(name, owner\);' "NetDnsResolveA does not ask the policy"
if [ "$(grep -c 'DnsRoute\b' kernel/net/dns_resolve.cpp)" -ne 1 ]; then
    fail "NetDnsResolveA makes up a route of its own"
fi
# Search a string, not a pipe: with pipefail, `printf ... | grep -q` fails when grep finds its match early and
# printf is still writing (seen under load, 2026-12-21).
grep -q 'DnsRouteKind::Refused' <<<"$body" || fail "NetDnsQueryRouted does not honour a Refused route"
grep -q 'DnsRouteKind::Mdns' <<<"$body" || fail "NetDnsQueryRouted does not honour an Mdns route"
grep -q 'DnsRouteKind::Answered' <<<"$body" || fail "NetDnsQueryRouted does not honour an Answered route"

# 2. Boot installs it.
need kernel/core/boot_bringup.cpp 'net::resolver::ResolverInit\(\)' "boot does not call ResolverInit"
need kernel/net/name_resolver_kernel.cpp 'NetDnsSetRouteHook\(&RouteHook\)' "ResolverInit does not install the hook"

# 3. No second plaintext DNS sender.
others="$(grep -rlE 'NetUdpSend(Outer)?\([^;]*(/\*dst_port=\*/ *)?\b53\b' kernel --include='*.cpp' | grep -v '^kernel/net/stack.cpp$' || true)"
if [ -n "$others" ]; then
    fail "plaintext DNS (UDP 53) sent outside the stack front end: $(echo "$others" | tr '\n' ' ')"
fi
setters="$(grep -rl 'NetDnsSetRouteHook(' kernel --include='*.cpp' | grep -v -e '^kernel/net/stack.cpp$' -e '^kernel/net/name_resolver_kernel.cpp$' || true)"
if [ -n "$setters" ]; then
    fail "route hook replaced outside the resolver: $(echo "$setters" | tr '\n' ' ')"
fi

# 4. mDNS listener: one binder, one admin-gated starter.
binders="$(grep -rlE 'NetUdpBindRx\((mdns::)?kMdnsPort' kernel --include='*.cpp' | grep -v '^kernel/net/mdns_service.cpp$' || true)"
if [ -n "$binders" ]; then
    fail "UDP 5353 bound outside mdns_service.cpp: $(echo "$binders" | tr '\n' ' ')"
fi
need kernel/net/mdns_service.cpp 'NetUdpBindRx\(kMdnsPort, RxHandler\)' "mdns_service.cpp does not bind UDP 5353"
starters="$(grep -rl 'MdnsServiceStart(' kernel --include='*.cpp' | grep -v -e '^kernel/net/mdns_service.cpp$' -e '^kernel/shell/shell_resolver.cpp$' || true)"
if [ -n "$starters" ]; then
    fail "mDNS responder started outside the resolver command (it must stay off by default): $(echo "$starters" | tr '\n' ' ')"
fi

# 5. DoH connection.
need kernel/net/name_resolver_kernel.cpp 'tls::TlsSocketConnect\(' "the DoH backend does not open a TLS connection"
need kernel/net/name_resolver.cpp 'doh::DohResolve\(' "the resolver does not call DohResolve"
need kernel/net/name_resolver.h 'bool doh_enabled = false;' "DoH is not off by default"
need kernel/net/name_resolver.h 'bool doh_fallback_udp = false;' "DoH is not strict by default"

# 6. DoQ (RFC 9250) real QUIC caller: off & strict by default, real TLS 1.3 + X.509, zero listeners.
need kernel/net/name_resolver.h 'bool doq_enabled = false;' "DoQ is not off by default"
need kernel/net/name_resolver.h 'bool doq_fallback_udp = false;' "DoQ is not strict by default"
need kernel/net/name_resolver_kernel.cpp 'doq::DoqResolve\(' "name_resolver_kernel does not call doq::DoqResolve"
need kernel/net/name_resolver_kernel.cpp 'x509::Verify\(' "DoQ kernel binding does not call x509::Verify"
need kernel/net/doq.cpp 'quic::QuicProtectInitialPacket\(' "doq.cpp does not protect QUIC Initial packets"
need kernel/net/doq.cpp 'quic::QuicProtectHandshakePacket\(' "doq.cpp does not protect QUIC Handshake packets"
need kernel/net/doq.cpp 'quic::QuicProtectShortPacket\(' "doq.cpp does not protect QUIC 1-RTT Short packets"
need kernel/net/doq.cpp 'tls::Tls13ClientStartQuic\(' "doq.cpp does not drive TLS 1.3 QUIC handshake"
need kernel/net/doq.cpp 'tls::Tls13ClientFeedQuicCrypto\(' "doq.cpp does not feed QUIC CRYPTO frames into TLS 1.3"
if grep -Eq 'SocketListen\(|NetUdpBindRx\(' kernel/net/doq.cpp kernel/net/name_resolver_kernel.cpp; then
    fail "DoQ / name_resolver_kernel must open zero listening sockets"
fi

# 7. Shell.
need kernel/shell/shell_dispatch.cpp 'StrEq\(cmd, "resolver"\)' "the shell does not dispatch resolver"
need kernel/shell/shell_resolver.cpp 'PolicySetDoq\(' "shell resolver does not wire PolicySetDoq"
need kernel/shell/shell_resolver.cpp 'PolicyClearDoq\(' "shell resolver does not wire PolicyClearDoq"
for verb in mdns doh doq; do
    if ! awk -v v="\"$verb\"" '
        $0 ~ ("if \\(TokEq\\(sub, " v "\\)\\)") { in_blk = 1; lines = 0; next }
        in_blk {
            lines++
            if ($0 ~ /if \(!RequireAdmin\(\)\)/) { found = 1; exit 0 }
            if (lines > 6) { exit 1 }
        }
        END { exit(found ? 0 : 1) }
    ' kernel/shell/shell_resolver.cpp; then
        fail "resolver $verb verb is not immediately gated by RequireAdmin()"
    fi
done

if [ "$problems" -ne 0 ]; then
    exit 1
fi
echo "resolver-wiring: OK (7 checks)"
