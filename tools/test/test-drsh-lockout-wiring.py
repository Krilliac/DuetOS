#!/usr/bin/env python3
"""Pin per-peer DRSH lockout wiring in kernel/net/drsh/drsh_server.cpp."""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
src = (root / "kernel/net/drsh/drsh_server.cpp").read_text()
errors = []
for call in ("TryEnterPreAuth(client.peer_ip", "RegisterAuthFailure(client.peer_ip",
             "RegisterAuthSuccess(client.peer_ip", "LeavePreAuth(client.peer_ip"):
    if call not in src:
        errors.append("missing peer-keyed call: " + call)
if not re.search(r"LockoutRefusesPeer\(\s*peer_ip", src):
    errors.append("accept loop does not check the per-peer lockout with the accepted peer address")
for stale in (r"\bLockoutActive\(", r"RegisterAuthFailure\(\s*now_ns", r"RegisterAuthSuccess\(\s*\)",
              r"g_global\.failed_streak", r"g_global\.locked_until_ns"):
    if re.search(stale, src):
        errors.append("global-only lockout path survives: " + stale)
for e in errors:
    print("drsh-lockout-wiring: " + e, file=sys.stderr)
sys.exit(1 if errors else 0)
