#!/usr/bin/env python3
"""A tiny TPM 2.0 stand-in for QEMU's tpm-emulator backend.

WHAT / WHY
    It is NOT swtpm and proves nothing about a real TPM. It exists for two
    things tools/test/tpm-shutdown-smoke.sh needs:
      - run the kernel's TPM path on a host without swtpm (`standin` mode);
      - a chip that never answers TPM2_Shutdown, which swtpm cannot play.
    Only the commands the kernel sends at boot are answered. Everything else
    gets TPM_RC_COMMAND_CODE. PCR values and random bytes are not real.

    The orderly bit follows TPM 2.0 Part 2, TPMA_STARTUP_CLEAR: set when a
    TPM2_Shutdown came before this TPM2_Startup. It is strict: any command
    after TPM2_Shutdown clears it again.

USAGE
    Takes the swtpm arguments tools/qemu/run.sh passes; tpm-shutdown-smoke.sh
    puts a wrapper named `swtpm` on PATH:
      tpm-standin.py socket --tpmstate dir=D --ctrl type=unixio,path=S ...
    TPM_STANDIN_SILENT_SHUTDOWN=1   never answer TPM2_Shutdown

PROTOCOL
    QEMU backends/tpm/tpm_emulator.c and tpm_ioctl.h: big-endian control
    messages on the unix socket, TPM commands on a socket QEMU passes with
    CMD_SET_DATAFD.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import threading
from pathlib import Path

CMD_GET_CAPABILITY, CMD_INIT, CMD_SHUTDOWN, CMD_GET_TPMESTABLISHED, CMD_SET_LOCALITY = range(1, 6)
CMD_RESET_TPMESTABLISHED, CMD_STOP, CMD_SET_DATAFD, CMD_SET_BUFFERSIZE = 0x0B, 0x0E, 0x10, 0x11
BODY = {CMD_INIT: 4, CMD_SET_LOCALITY: 4, CMD_RESET_TPMESTABLISHED: 4, CMD_SET_BUFFERSIZE: 4}
# INIT, SHUTDOWN, GET_TPMESTABLISHED, SET_LOCALITY, RESET_TPMESTABLISHED,
# STOP, SET_DATAFD, SET_BUFFERSIZE: the least QEMU accepts for a TPM 2.0.
CAPS = 1 | 1 << 1 | 1 << 2 | 1 << 3 | 1 << 7 | 1 << 10 | 1 << 12 | 1 << 13

RC_INITIALIZE, RC_FAILURE, RC_COMMAND_CODE = 0x100, 0x101, 0x143
PT_STARTUP_CLEAR = 0x201
ORDERLY = 1 << 31


def read_exact(conn: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            raise EOFError
        data += part
    return data


class Tpm:
    def __init__(self, state_dir: Path) -> None:
        self.flag = state_dir / "standin-shutdown"  # exists while TPM2_Shutdown was the last command
        self.running = self.started = self.orderly = False

    def execute(self, cmd: bytes) -> bytes | None:
        code = struct.unpack(">I", cmd[6:10])[0]
        if not self.running:
            return self.reply(RC_FAILURE)
        if code == 0x144:  # Startup
            if self.started:
                return self.reply(RC_INITIALIZE)
            self.started, self.orderly = True, self.flag.exists()
            self.flag.unlink(missing_ok=True)
            return self.reply(0)
        if not self.started:
            return self.reply(RC_INITIALIZE)
        self.flag.unlink(missing_ok=True)
        if code == 0x145:  # Shutdown
            if os.environ.get("TPM_STANDIN_SILENT_SHUTDOWN") == "1":
                return None
            self.flag.touch()
            return self.reply(0)
        if code == 0x143:  # SelfTest
            return self.reply(0)
        if code == 0x17B:  # GetRandom
            count = min(struct.unpack(">H", cmd[10:12])[0], 32)
            return self.reply(0, struct.pack(">H", count) + os.urandom(count))
        if code == 0x17E:  # PCR_Read: echo the selection, one all-zero SHA-256 digest
            return self.reply(0, struct.pack(">I", 1) + cmd[10:] + struct.pack(">IH", 1, 32) + bytes(32))
        if code == 0x182:  # PCR_Extend, password session
            return self.reply(0, struct.pack(">IHBH", 0, 0, 1, 0), tag=0x8002)
        if code == 0x17A:
            return self.capability(*struct.unpack(">III", cmd[10:22]))
        return self.reply(RC_COMMAND_CODE)

    def capability(self, cap: int, prop: int, count: int) -> bytes:
        if cap == 5:  # TPM_CAP_PCRS: one SHA-256 bank, PCR 0-23
            return self.reply(0, struct.pack(">BIIHB", 0, cap, 1, 0x000B, 3) + b"\xff\xff\xff")
        if cap != 6:  # TPM_CAP_TPM_PROPERTIES
            return self.reply(RC_COMMAND_CODE)
        table = {0x105: int.from_bytes(b"STND", "big"), 0x10B: 1, 0x10C: 0,
                 PT_STARTUP_CLEAR: 0xF | (ORDERLY if self.orderly else 0)}
        rows = [(p, table[p]) for p in sorted(table) if p >= prop][:count]
        return self.reply(0, struct.pack(">BII", 0, cap, len(rows)) + b"".join(struct.pack(">II", *r) for r in rows))

    @staticmethod
    def reply(rc: int, body: bytes = b"", tag: int = 0x8001) -> bytes:
        return struct.pack(">HII", tag, 10 + len(body), rc) + body

    def serve(self, conn: socket.socket) -> None:
        try:
            while True:
                head = read_exact(conn, 10)
                cmd = head + read_exact(conn, struct.unpack(">I", head[2:6])[0] - 10)
                answer = self.execute(cmd)
                print(f"cc=0x{cmd[6:10].hex()} -> {'silence' if answer is None else 'rc=0x' + answer[6:10].hex()}",
                      flush=True)
                if answer is not None:
                    conn.sendall(answer)
        except (EOFError, OSError):
            return


def control(conn: socket.socket, tpm: Tpm) -> None:
    fds: list[int] = []
    while True:
        first, passed, _, _ = socket.recv_fds(conn, 4, 1)
        fds += passed
        if not first:
            return
        cmd = struct.unpack(">I", first + read_exact(conn, 4 - len(first)))[0]
        read_exact(conn, BODY.get(cmd, 0))
        answer = struct.pack(">I", 0)
        if cmd == CMD_GET_CAPABILITY:
            answer += struct.pack(">I", CAPS)
        elif cmd == CMD_GET_TPMESTABLISHED:
            answer += bytes(4)
        elif cmd == CMD_SET_BUFFERSIZE:
            answer += struct.pack(">III", 4096, 4096, 4096)
        elif cmd == CMD_INIT:  # power-on or reset
            tpm.running, tpm.started = True, False
        elif cmd == CMD_STOP:
            tpm.running = False
        elif cmd == CMD_SET_DATAFD and fds:
            threading.Thread(target=tpm.serve, args=(socket.socket(fileno=fds.pop()),), daemon=True).start()
        elif cmd not in BODY and cmd != CMD_SHUTDOWN:
            answer = struct.pack(">I", 0x0A)  # TPM_BAD_ORDINAL
        conn.sendall(answer)
        if cmd == CMD_SHUTDOWN:
            return


def option(name: str, key: str) -> str:
    for part in sys.argv[sys.argv.index(name) + 1].split(","):
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    raise SystemExit(f"tpm-standin: {name} needs {key}=")


def main() -> int:
    if "--print-capabilities" in sys.argv:
        print('{ "type": "tpm-standin", "features": [ "tpm-2.0" ] }')
        return 0
    state_dir, path = Path(option("--tpmstate", "dir")), option("--ctrl", "path")
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen(1)
    if os.fork():
        return 0
    os.setsid()
    log = os.open(option("--log", "file"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    null = os.open(os.devnull, os.O_RDONLY)
    for source, target in ((null, 0), (log, 1), (log, 2)):
        os.dup2(source, target)
    try:
        control(server.accept()[0], Tpm(state_dir))
    except (EOFError, OSError):
        pass
    os._exit(0)  # the data thread may be blocked in recv


if __name__ == "__main__":
    raise SystemExit(main())
