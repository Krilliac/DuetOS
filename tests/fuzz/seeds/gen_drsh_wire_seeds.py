#!/usr/bin/env python3
"""Seed corpus for tests/fuzz/fuzz_drsh_wire.cpp (kernel/net/drsh/drsh_desktop_wire.h).

Key / open seeds mirror tests/host/test_drsh_desktop_wire.cpp. Resize seeds
are a 28-byte parameter block (src_w, src_h, max_w, max_h u32 LE; max_pixels
u64 LE; cur_w, cur_h u16 LE) followed by the ResizeAck payload. The bounds
are illustrative: the harness fuzzes them.

Usage: gen_drsh_wire_seeds.py [OUT_DIR]   (default: tests/fuzz/corpus/drsh_wire)
"""
import os
import struct
import sys

K_FRAME_INPUT_KEY, K_DESKTOP_KIND, K_RESIZE_ACK = 3, 1, 5


def resize(src_w, src_h, req_w, req_h, max_w=3840, max_h=2160, max_px=3840 * 2160, cur=(1024, 768)):
    params = struct.pack("<IIIIQHH", src_w, src_h, max_w, max_h, max_px, cur[0], cur[1])
    return params + bytes([K_RESIZE_ACK]) + struct.pack(">HH", req_w, req_h)


SEEDS = {
    "key_press": bytes([K_FRAME_INPUT_KEY, 0x41, 0x00, 0x05, 0x01]),
    "key_release": bytes([K_FRAME_INPUT_KEY, 0x00, 0x01, 0x02, 0x00]),
    "key_bad_pressed": bytes([K_FRAME_INPUT_KEY, 0x41, 0x00, 0x00, 0x02]),
    "open_native": bytes([K_DESKTOP_KIND]),
    "open_scaled": bytes([K_DESKTOP_KIND, 0x01, 0x00, 0x00, 0xC0]),
    "open_flags": bytes([K_DESKTOP_KIND, 0, 0, 0, 0, 0x01]),
    "open_scaled_flags": bytes([K_DESKTOP_KIND, 0x04, 0x00, 0x03, 0x00, 0xFF]),
    "mouse_extremes": bytes([0x7F, 0xFF, 0x80, 0x00]),
    "scale_edge": struct.pack("<III", 255, 256, 1024),
    "resize_half": resize(1024, 768, 512, 384),
    "resize_reset": resize(1024, 768, 0, 0),
    "resize_clamp": resize(1024, 768, 2048, 1536),
    "resize_over_limit": resize(1024, 768, 4096, 4096),
    "resize_half_zero": resize(1024, 768, 0, 384),
    "resize_huge_source": resize(70000, 768, 512, 384),
    "resize_pixel_cap": resize(1024, 768, 100, 100, max_px=1000),
    # One seed per bound, each rejected by exactly that check (mutation proofs).
    "resize_over_max_width": resize(1024, 768, 512, 384, max_w=256, max_h=4096, max_px=1 << 40),
    "resize_over_max_height": resize(1024, 768, 512, 384, max_w=4096, max_h=256, max_px=1 << 40),
    "resize_over_pixel_cap_only": resize(1024, 768, 100, 100, max_w=4096, max_h=4096, max_px=1000),
}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "corpus", "drsh_wire")
    os.makedirs(out, exist_ok=True)
    for name, blob in SEEDS.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(blob)


if __name__ == "__main__":
    main()
