#!/usr/bin/env python3
# DuetOS ext4 fuzz seed generator.
#
# WHAT  Emits a real, fully-valid ext4 image (via mkfs.ext4) as
#       the rich seed so fuzz_ext4 gets past the superblock magic
#       and exercises the group-descriptor / inode / extent-tree /
#       directory walkers on mutated input — the ext4 equivalent
#       of seeding fuzz_pe with the shipped windows-kill.exe.
#       Falls back to a hand-built superblock-only image when
#       mkfs.ext4 is unavailable, so the generator stays
#       self-contained on a bare dev host (that seed still covers
#       the superblock parse + group-desc read).
#
# USAGE  python3 gen_ext4_seeds.py <out_dir>

import os
import shutil
import struct
import subprocess
import sys
import tempfile

EXT4_MAGIC = 0xEF53
SB_OFFSET = 1024


def mkfs_image():
    mkfs = shutil.which("mkfs.ext4") or "/usr/sbin/mkfs.ext4"
    if not os.path.exists(mkfs):
        return None
    with tempfile.NamedTemporaryFile(suffix=".img", delete=False) as tf:
        path = tf.name
        tf.truncate(512 * 1024)  # 512 KiB — smallest mke2fs is happy with
    try:
        subprocess.run(
            [mkfs, "-q", "-F", "-b", "1024", "-O", "^has_journal", path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(path, "rb") as fh:
            data = fh.read()
        return data
    except (subprocess.CalledProcessError, OSError):
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def owned_image():
    # A small populated volume with the DuetOS UUID prefix and only the
    # features the kernel writes (no journal, 32-byte descriptors), so the
    # operation script of fuzz_ext4 reaches the write paths. Hash seed, UUID
    # and file times are fixed.
    mkfs = shutil.which("mke2fs") or "/usr/sbin/mke2fs"
    if not os.path.exists(mkfs):
        return None
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "src")
        os.makedirs(os.path.join(src, "SUB"))
        for name, data in (("hello.txt", b"hello\n"), ("blocks.bin", b"duet" * 700), ("SUB/inner", b"x" * 1025)):
            with open(os.path.join(src, name), "wb") as fh:
                fh.write(data)
        with open(os.path.join(src, "sparse.bin"), "wb") as fh:
            for i in range(6):                         # six extents: a depth-1 tree
                fh.seek(i * 4096)
                fh.write(b"%d" % i * 1024)
        os.symlink("hello.txt", os.path.join(src, "link"))
        os.symlink("t" * 90, os.path.join(src, "longlink"))
        for base, dirs, files in os.walk(src, topdown=False):
            for n in dirs + files:
                os.utime(os.path.join(base, n), (1000000000, 1000000000), follow_symlinks=False)
        img = os.path.join(tmp, "img")
        env = dict(os.environ, E2FSPROGS_FAKE_TIME="1000000000", SOURCE_DATE_EPOCH="1000000000")
        try:
            subprocess.run([mkfs, "-q", "-F", "-t", "ext4", "-b", "1024", "-N", "32", "-O",
                            "none,extent,filetype,sparse_super,dir_index", "-E",
                            "hash_seed=44554554-0000-4000-8000-000000000001,root_owner=0:0", "-d", src, "-U",
                            "44554554-4f53-4534-8000-000000000001", img, "96k"],
                           check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(img, "rb") as fh:
                return fh.read()
        except (subprocess.CalledProcessError, OSError):
            return None


# Operation scripts (fuzz_ext4.cpp RunScript).
SCRIPTS = {
    "plain": b"",
    "write": bytes([0, 1]) + b"\x00\x00\x00\x09" + bytes([0, 3]) + b"\x00\x20\x00\x04" + bytes([4, 0, 6]),
    "create": bytes([1, 0, 0]) + bytes([2, 0, 2]) + bytes([1, 0, 1]) + bytes([4, 0]) + bytes([3, 2]) + b"\x10\0",
    "poke": bytes([5]) + b"\x10\x02\x01\x05" + bytes([6, 3, 1]) + b"\0\x40",
}


def minimal_superblock():
    # Just enough for the Rust parse_superblock to return ok: magic
    # + non-zero blocks/inodes-per-group + sane log_block_size +
    # inode_size <= block_size. Reaches the superblock parse only;
    # the mkfs image is what reaches the deep walkers.
    img = bytearray(SB_OFFSET + 1024 + 512)
    sb = SB_OFFSET
    struct.pack_into("<I", img, sb + 0x00, 64)        # inodes_count
    struct.pack_into("<I", img, sb + 0x04, 512)       # blocks_count_lo
    struct.pack_into("<I", img, sb + 0x14, 1)         # first_data_block
    struct.pack_into("<I", img, sb + 0x18, 0)         # log_block_size -> 1024
    struct.pack_into("<I", img, sb + 0x20, 256)       # blocks_per_group
    struct.pack_into("<I", img, sb + 0x28, 32)        # inodes_per_group
    struct.pack_into("<H", img, sb + 0x38, EXT4_MAGIC)  # s_magic
    struct.pack_into("<I", img, sb + 0x4C, 1)         # rev_level
    struct.pack_into("<H", img, sb + 0x58, 128)       # inode_size
    return bytes(img)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "corpus/ext4"
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "min_sb.ext4"), "wb") as fh:
        fh.write(minimal_superblock())
    real = mkfs_image()
    if real is not None:
        with open(os.path.join(out, "mkfs.ext4"), "wb") as fh:
            fh.write(real)
    owned = owned_image()
    if owned is not None:
        for label, script in SCRIPTS.items():
            with open(os.path.join(out, "owned-%s.ext4" % label), "wb") as fh:
                fh.write(owned + script)
    print(f"seeded {out}: {len(os.listdir(out))} files "
          f"({'mkfs+min' if real is not None else 'min only — mkfs.ext4 absent'})")


if __name__ == "__main__":
    main()
