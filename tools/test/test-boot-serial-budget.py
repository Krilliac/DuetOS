#!/usr/bin/env python3
"""Self-test for boot-serial-budget.py: over budget and truncated logs fail."""
import importlib.util
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("boot_serial_budget", HERE / "boot-serial-budget.py")
budget = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(budget)

FIRMWARE = b"firmware noise before the kernel\r\n" * 100
FIRST = budget.FIRST_KERNEL_LINE + b"\r\n"
ONLINE = b"[boot] All subsystems online. Entering idle loop.\r\n"
AFTER = b"[tick-irq] g_ticks=0x1f4\r\n" * 100


def run(data: bytes, limit: int) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        log = pathlib.Path(tmp) / "serial.log"
        log.write_bytes(data)
        return budget.main([str(log), "--max", str(limit)])


class BootSerialBudget(unittest.TestCase):
    def test_counts_only_the_boot(self):
        self.assertEqual(budget.bytes_to_online(FIRMWARE + FIRST + ONLINE + AFTER), len(FIRST + ONLINE))

    def test_within_and_over_budget(self):
        data = FIRST + b"x" * 1000 + b"\r\n" + ONLINE
        self.assertEqual(run(data, len(data)), 0)
        self.assertEqual(run(data, len(data) - 1), 1)

    def test_a_boot_that_never_came_up_does_not_pass(self):
        self.assertEqual(run(FIRST + b"PANIC\r\n", 1 << 20), 2)
        self.assertEqual(run(ONLINE, 1 << 20), 2)
        self.assertEqual(run(b"", 1 << 20), 2)


if __name__ == "__main__":
    unittest.main()
