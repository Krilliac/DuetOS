#!/usr/bin/env bash
# check-resolver-wiring.sh - source contract for the system name resolver.
#
# What: pins the wiring that makes net/name_resolver the single front end for name lookups:
#   1. NetDnsQueryA (kernel/net/stack.cpp) consults the route hook before it builds a packet;
#   2. boot installs the hook (ResolverInit in kernel/core/boot_bringup.cpp);
#   3. no kernel source outside stack.cpp sends its own plaintext DNS query (a UDP send to
#      port 53), so no caller can bypass the policy;
#   4. the mDNS listener (UDP 5353) is bound only by kernel/net/mdns_service.cpp, and the only
#      caller that starts it is the admin-gated `resolver` shell command (off by default);
#   5. the DoH TLS connection is opened only by kernel/net/name_resolver_kernel.cpp;
#   6. the shell dispatches `resolver` and its policy verbs sit behind the admin check.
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
    kernel/net/name_resolver_kernel.cpp kernel/net/mdns_service.cpp kernel/shell/shell_resolver.cpp \
    kernel/shell/shell_dispatch.cpp kernel/core/boot_bringup.cpp; do
    if [ ! -f "$f" ]; then
        fail "missing source $f"
    fi
done
if [ "$problems" -ne 0 ]; then
    exit 1
fi

# 1. The hook is consulted inside NetDnsQueryA, before the query is sent.
body="$(awk '/^bool NetDnsQueryA\(u32 iface_index, Ipv4Address resolver_ip, const char\* name, u64 owner,/ {on=1} on {print} on && /^}/ {exit}' kernel/net/stack.cpp)"
hook_line="$(printf '%s\n' "$body" | grep -n 'route_hook(name, owner)' | head -1 | cut -d: -f1 || true)"
send_line="$(printf '%s\n' "$body" | grep -n 'NetUdpSend(' | head -1 | cut -d: -f1 || true)"
if [ -z "$hook_line" ]; then
    fail "NetDnsQueryA does not call the route hook"
elif [ -z "$send_line" ]; then
    fail "NetDnsQueryA no longer sends through NetUdpSend (update this check)"
elif [ "$hook_line" -ge "$send_line" ]; then
    fail "NetDnsQueryA sends before it consults the route hook"
fi
printf '%s\n' "$body" | grep -q 'DnsRouteKind::Refused' || fail "NetDnsQueryA does not honour a Refused route"
printf '%s\n' "$body" | grep -q 'DnsRouteKind::Mdns' || fail "NetDnsQueryA does not honour an Mdns route"
printf '%s\n' "$body" | grep -q 'DnsRouteKind::Answered' || fail "NetDnsQueryA does not honour an Answered route"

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

# 6. Shell.
need kernel/shell/shell_dispatch.cpp 'StrEq\(cmd, "resolver"\)' "the shell does not dispatch resolver"
gate_count="$(grep -c 'if (!RequireAdmin())' kernel/shell/shell_resolver.cpp || true)"
if [ "$gate_count" -lt 2 ]; then
    fail "resolver mdns/doh verbs are not both behind RequireAdmin (found $gate_count)"
fi

if [ "$problems" -ne 0 ]; then
    exit 1
fi
echo "resolver-wiring: OK (6 checks)"
