# Live Internet Verification

> **Audience:** Net stack hackers, evaluators
>
> **Execution context:** Kernel — NIC RX polling task + socket API
>
> **Maturity:** v0 — DuetOS reaches Google over real DNS + TCP

## Overview

DuetOS's net stack can be checked end-to-end by a live boot that reaches
the real Internet. The path:

1. e1000 link comes up (or USB CDC-ECM / RNDIS, if those are
   selected).
2. DHCP OFFER + ACK acquire an IP from the local network.
3. DNS resolver issues a query for `www.google.com`.
4. TCP connect to the resolved IP, port 80.
5. HTTP `GET /` and read the response.
6. Print the HTTP status line on the serial console as proof.

## Why "Live Internet" Is the Bar

Every layer in the stack participates: NIC driver, ARP, IP, UDP (DNS),
TCP, app. A single regression anywhere in the path breaks the
verification. Cheap to run, expensive to fake.

## Where the Code Lives

- `kernel/drivers/net/net.cpp` — wired NIC driver (e1000/e1000e)
- `kernel/drivers/usb/cdc_ecm.cpp`, `kernel/drivers/usb/rndis.cpp` — USB Ethernet
- `kernel/net/` — protocol stacks
- `kernel/shell/` — shell commands that drive verification

## Reproducing

This is a manual check. Boot the "DuetOS — Live Internet" GRUB entry, or
add `netsmoke=force`, and read the `[net-smoke]` serial lines. On bare
metal it runs on every boot. Under QEMU, `tools/qemu/run.sh` attaches an
e1000e on a user-mode netdev.

Step 4 passes on any HTTP reply and prints the status code; nothing fails
the boot and CI does not run it. The fetch is plain HTTP on port 80; use
the shell's `wget https://...` (TLS 1.2 only) or the browser for HTTPS.

## Known Limits / GAPs

- **DNS** uses UDP/53 by default; DoH and DoQ are opt-in
  (`resolver doh on <ip> <host>`, `resolver doq on <ip> <host>`). There is
  no DoT.
- **HTTPS** clients are in-kernel ([TLS](TLS-Roadmap.md)). Certificate
  limits are on the TLS page.
- **IPv6** UDP and TCP work; this probe itself uses IPv4. See
  [Network Stack](Network-Stack.md#known-limits--gaps).

## Related Pages

- [Network Stack](Network-Stack.md)
- [Networking Drivers](../drivers/Networking-Drivers.md)
- [USB](../drivers/USB.md)
