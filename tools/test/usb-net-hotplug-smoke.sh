#!/usr/bin/env bash
# tools/test/usb-net-hotplug-smoke.sh
#
# Prove a USB network adapter comes up by itself (kernel/drivers/usb/
# usb_class_bind.cpp) and does not disturb the PCI NIC:
#
#   1. boot tools/qemu/run.sh with its e1000e NIC (10.0.2.0/24) and a second
#      user-mode network (10.0.3.0/24) for the USB adapter;
#   2. wait for the e1000e's DHCP lease, then QMP device_add a usb-net device
#      (USBNET_COLD=1: the adapter is present from power-on instead, the order
#      in which a probe inside USB init once stopped e1000 reception);
#   3. expect "[usb-bind] rndis online" and a DHCP lease in 10.0.3.0/24, with
#      no shell command typed;
#   4. open connections to a forwarded port of the e1000e network and expect
#      the guest to answer on that wire (frames captured on the netdev), so
#      both directions of the e1000e still work after the USB bind;
#   5. hot mode: device_del the adapter and expect its driver to go offline.
#
# Without the binder no "[usb-bind]" line and no 10.0.3.x lease ever appear.
#
# Adapters wait while the sign-in screen is up, so the boots above skip it
# (autologin, needs a lab kernel). USBNET_SIGN_IN=1 checks the other side: the
# boot stops at the sign-in screen and the adapter must not start there.
#
# Usage:   tools/test/usb-net-hotplug-smoke.sh
# Env:     DUETOS_PRESET        build preset to boot (default x86_64-debug)
#          USBNET_BOOTS         boots to run, all must pass (default 1)
#          USBNET_COLD          1 = adapter attached from power-on
#          USBNET_SIGN_IN       1 = stay at the sign-in screen, expect no bind
#          USBNET_BOOT_TIMEOUT  secs to the e1000e lease (default 240)
#          USBNET_BIND_TIMEOUT  secs from device_add to the lease (default 45)
#          USBNET_LOG_DIR       where logs and captures go (default: mktemp)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -nE '\[usb-bind\]|\[rndis\]|\[cdc-ecm\]|\[dhcp\]' boot-1.log

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
ISO="${REPO_ROOT}/build/${PRESET}/duetos.iso"
command -v python3 >/dev/null 2>&1 || {
    echo "[usb-net-smoke] error: python3 not found" >&2
    exit 2
}
if [[ ! -f "${ISO}" ]]; then
    echo "[usb-net-smoke] error: no ISO at ${ISO}; build preset ${PRESET} first" >&2
    exit 2
fi
source "${REPO_ROOT}/tools/qemu/qmp-env.sh"
duetos_resolve_qmp_sock "${REPO_ROOT}"
export DUETOS_PRESET="${PRESET}" DUETOS_QMP=1
LOG_DIR="${USBNET_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/usb-net-XXXX")}"
mkdir -p "${LOG_DIR}"

exec python3 - "${REPO_ROOT}/tools/qemu/run.sh" "${DUETOS_QMP_RESOLVED_SOCK}" "${LOG_DIR}" <<'PY'
import json, os, re, signal, socket, struct, subprocess, sys, time

run_sh, qmp_path, log_dir = sys.argv[1:4]
boots = int(os.environ.get("USBNET_BOOTS", "1"))
cold = os.environ.get("USBNET_COLD", "0") == "1"
sign_in = os.environ.get("USBNET_SIGN_IN", "0") == "1"
boot_timeout = int(os.environ.get("USBNET_BOOT_TIMEOUT", "240"))
bind_timeout = int(os.environ.get("USBNET_BIND_TIMEOUT", "45"))
USB_MAC = "52:54:00:12:34:77"
E1000_MAC = bytes.fromhex("525400123456")
BAD = re.compile(r"\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops|KASSERT")


class Fail(Exception):
    pass


def say(text):
    print(f"[usb-net-smoke] {text}", flush=True)


def qmp(command, **arguments):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(10)
        s.connect(qmp_path)
        f = s.makefile("rwb", buffering=0)
        f.readline()
        for request in ({"execute": "qmp_capabilities"}, {"execute": command, "arguments": arguments}):
            f.write((json.dumps(request) + "\r\n").encode())
            while True:
                reply = json.loads(f.readline())
                if "error" in reply:
                    raise Fail(f"QMP {command}: {reply['error']}")
                if "return" in reply:
                    break
        return reply["return"]


def frames(path):
    """Ethernet frames of a QEMU filter-dump capture (classic pcap)."""
    try:
        data = open(path, "rb").read()
    except OSError:
        return []
    out, at = [], 24
    while at + 16 <= len(data):
        size = struct.unpack_from("<I", data, at + 8)[0]
        out.append(data[at + 16 : at + 16 + size])
        at += 16 + size
    return out


def lease_ips(text):
    """Addresses of every complete "[dhcp] ACK bound ip=" line (octets are printed in hex)."""
    ips = []
    for raw in re.findall(r"\[dhcp\] ACK bound ip=(\S+).*\n", text):
        ips.append(".".join(str(int(part, 16)) for part in raw.split(".")))
    return ips


def one_boot(index):
    log_path = os.path.join(log_dir, f"boot-{index}.log")
    pcap = os.path.join(log_dir, f"boot-{index}-e1000.pcap")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    args = [run_sh, "-netdev", "user,id=usbnet,net=10.0.3.0/24", "-object", f"filter-dump,id=e1000dump,netdev=net0,file={pcap}"]
    if cold:
        args += ["-device", f"usb-net,bus=xhci.0,id=usbnic,netdev=usbnet,mac={USB_MAC}"]
    env = dict(os.environ, DUETOS_TIMEOUT=str(boot_timeout + 2 * bind_timeout + 60))
    if not sign_in:
        env["DUETOS_AUTOLOGIN"] = "1"
    with open(log_path, "wb") as log:
        guest = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)

    def text():
        return open(log_path, "rb").read().decode("utf-8", "replace")

    def wait(what, secs, ready):
        end = time.monotonic() + secs
        while True:
            now = text()
            hit = BAD.search(now)
            if hit:
                raise Fail(f"{hit.group(0)} while waiting for {what}")
            if ready(now):
                return
            if guest.poll() is not None:
                raise Fail(f"guest exited while waiting for {what}")
            if time.monotonic() > end:
                raise Fail(f"no {what} within {secs}s")
            time.sleep(0.5)

    try:
        wait("e1000e lease in 10.0.2.0/24", boot_timeout, lambda t: any(ip.startswith("10.0.2.") for ip in lease_ips(t)))
        # The boot self-tests borrow network slots, so adapters bind after them.
        wait("end of boot", boot_timeout, lambda t: "All subsystems online" in t)
        if not cold:
            qmp("device_add", driver="usb-net", id="usbnic", bus="xhci.0", netdev="usbnet", mac=USB_MAC)
        if sign_in:
            if "gate up" not in text():
                raise Fail("the sign-in screen is not up")
            wait("the adapter in the device table", bind_timeout, lambda t: cold or "port re-attached online" in t)
            time.sleep(15)
            wait("a guest without a panic", 1, lambda t: True)
            if "[usb-bind]" in text() or any(ip.startswith("10.0.3.") for ip in lease_ips(text())):
                raise Fail("the adapter started at the sign-in screen")
            say(f"boot {index}: enumerated, not started while the sign-in screen is up")
            return
        started = time.monotonic()
        wait("'[usb-bind] rndis online' line", bind_timeout, lambda t: "[usb-bind] rndis online" in t)
        wait("DHCP lease in 10.0.3.0/24", bind_timeout, lambda t: any(ip.startswith("10.0.3.") for ip in lease_ips(t)))
        say(f"boot {index}: bound and leased {time.monotonic() - started:.1f}s after attach, leases {lease_ips(text())}")

        # The e1000e after the bind: ask for its address on the wire and open
        # a TCP connection; both need its receive and its transmit path.
        qmp("human-monitor-command", **{"command-line": f"hostfwd_add net0 tcp:127.0.0.1:{port}-:7"})
        before = sum(1 for f in frames(pcap) if f[6:12] == E1000_MAC)
        answered = 0
        for _ in range(20):
            with socket.socket() as client:
                client.settimeout(1)
                try:
                    client.connect(("127.0.0.1", port))
                    client.recv(1)
                except OSError:
                    pass
            answered = sum(1 for f in frames(pcap) if f[6:12] == E1000_MAC) - before
            if answered > 0:
                break
        if answered <= 0:
            raise Fail("the e1000e sent nothing after the USB adapter came up")
        say(f"boot {index}: e1000e answered with {answered} frame(s) after the bind")

        if not cold:
            qmp("device_del", id="usbnic")
            wait("RNDIS detach", bind_timeout, lambda t: "device detached - offline" in t)
        time.sleep(2)
        wait("a guest without a panic", 1, lambda t: True)
    finally:
        if guest.poll() is None:
            os.killpg(guest.pid, signal.SIGTERM)
            try:
                guest.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(guest.pid, signal.SIGKILL)
                guest.wait()


passed = 0
for index in range(1, boots + 1):
    try:
        one_boot(index)
        passed += 1
    except (Fail, OSError) as error:
        say(f"boot {index}: FAIL: {error}")
        log = open(os.path.join(log_dir, f"boot-{index}.log"), "rb").read().decode("utf-8", "replace").splitlines()
        for line in [l for l in log if re.search(r"usb-bind|rndis|cdc-ecm|\[dhcp\]", l)][-25:]:
            print("    " + line)
say(f"{'PASS' if passed == boots else 'FAIL'}: {passed} of {boots} boots ({'cold' if cold else 'hot'} plug{', sign-in screen' if sign_in else ''}), logs in {log_dir}")
sys.exit(0 if passed == boots else 1)
PY
