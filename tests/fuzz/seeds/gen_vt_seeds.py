#!/usr/bin/env python3
# Seeds for fuzz_vt: raw terminal byte streams (CSI SGR / cursor / mode
# sequences, OSC terminated by ST and by BEL, overlong parameter lists,
# C0 controls, UTF-8 multi-byte runs, truncated escapes).
# USAGE  python3 gen_vt_seeds.py <out_dir>

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _seeds as S

ESC = b"\x1b"
CSI = ESC + b"["
OSC = ESC + b"]"
ST = ESC + b"\\"
BEL = b"\x07"


def main():
    d = S.out_dir("vt")
    seeds = {
        "plain_text": b"hello, world\r\nsecond line\ttabbed\x08\x08!\r\n",
        "sgr_basic": CSI + b"0m" + CSI + b"1;31;40m" + b"red" + CSI + b"m",
        "sgr_256_truecolor": CSI + b"38;5;196m" + CSI + b"48;2;10;20;30m" + b"x" + CSI + b"0m",
        "sgr_colon_params": CSI + b"38:2::255:128:0m",
        "cursor_moves": CSI + b"2J" + CSI + b"H" + CSI + b"10;20H" + CSI + b"5A" + CSI + b"3B" + CSI + b"7C" + CSI + b"2D",
        "erase_scroll": CSI + b"K" + CSI + b"2K" + CSI + b"1J" + CSI + b"3S" + CSI + b"2T" + CSI + b"4L" + CSI + b"4M",
        "private_modes": CSI + b"?1049h" + CSI + b"?25l" + CSI + b"?2004h" + CSI + b"?1049l",
        "intermediate_bytes": CSI + b" q" + CSI + b"!p" + CSI + b"$p",
        "osc_title_st": OSC + b"0;DuetOS terminal" + ST,
        "osc_title_bel": OSC + b"2;window title" + BEL,
        "osc_hyperlink": OSC + b"8;;http://example.test/" + ST + b"link" + OSC + b"8;;" + ST,
        # Kept under fuzz_vt's 4096-byte max_len (fuzz-all.sh maxlen_for
        # default) so libFuzzer does not truncate the BEL terminator.
        "osc_overlong": OSC + b"0;" + b"A" * 4000 + BEL,
        # Command number past u32: halted the kernel (overflow check).
        "osc_huge_command": OSC + b"9999999999;x" + BEL,
        "osc_unterminated": OSC + b"52;c;" + b"QUJD" * 64,
        "csi_overlong_params": CSI + b";".join(b"%d" % i for i in range(200)) + b"m",
        "csi_huge_param": CSI + b"99999999999999999999;4294967296H",
        "csi_empty_params": CSI + b";;;;;;;;H",
        "lone_esc": ESC,
        "esc_then_c0": ESC + b"\x0a" + ESC + b"\x18" + ESC + b"\x1a" + b"ok",
        "csi_truncated": CSI + b"12;",
        "utf8_valid": "caf\u00e9 \u20ac \U0001F600 \u65e5\u672c".encode("utf-8"),
        "utf8_truncated_overlong": b"\xe2\x82" + b"\xf0\x9f\x98" + b"\xc0\x80\xed\xa0\x80\xf8\x88\x80\x80\x80",
        "c0_controls": bytes(range(0x00, 0x20)),
        "c1_and_high": bytes(range(0x80, 0xA0)) + bytes(range(0xF8, 0x100)),
        "dcs_pm_apc": ESC + b"Pq#0;2;0;0;0" + ST + ESC + b"^pm" + ST + ESC + b"_apc" + ST,
        "reset_and_charsets": ESC + b"c" + ESC + b"(0" + b"lqk" + ESC + b"(B" + ESC + b"7" + ESC + b"8",
    }
    for name, data in seeds.items():
        S.write(d, name, data)


if __name__ == "__main__":
    main()
