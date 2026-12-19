# musl libc (staged runtime, not vendored source)

DuetOS stages musl's dynamic loader / libc onto the guest image as a **binary**
taken from the dev host's package manager. No musl source is checked in and no
source is downloaded from any other location.

| Item | Value |
|------|-------|
| Package | Ubuntu 24.04 (noble) `musl` / `musl-tools` / `musl-dev`, version `1.2.4-2` (musl 1.2.4) |
| Licence | MIT; the package copyright file also lists public-domain files (include/*, crt/*, ldso/dlstart.c) (`/usr/share/doc/musl/copyright`: "Copyright 2005-2020 Rich Felker and many other contributors"; Debian packaging also MIT) |
| File staged | `/lib/x86_64-linux-musl/libc.so`, copied to the guest as `/lib/ld-musl-x86_64.so.1` (it is both the loader and libc; FAT32 has no symlinks, so it is a real copy) |
| `libc.so` SHA-256 (1.2.4-2) | `6e8ff8ad02f4a3a0b70029577e2eb9df8f6526aea302a60a8d649874d6fa45ea` |
| Build tool | `tools/build/build-linux-dyn-test.sh` (compiles `tests/fixtures/linux-dyn/` with `musl-gcc`, assembles the guest tree) |
| Boot check | `tools/test/linux-dyn-smoke.sh` (greps `[linux-dyn] RESULT PASS`); run in CI by build.yml `tool-smokes` |

MIT requires the copyright and permission notice to accompany copies of the
software. The notice is shipped by the package itself at
`/usr/share/doc/musl/copyright`; when an image that contains the staged
`ld-musl-x86_64.so.1` is distributed, copy that file next to it (for example to
`/usr/share/doc/musl/copyright` on the image).

Install on the dev host: `sudo apt-get install -y musl musl-tools musl-dev`
(see `wiki/tooling/Dev-Host-Setup.md`). Without root, the three `.deb` files can
be unpacked with `apt-get download` + `dpkg -x` into a prefix and passed to the
build script as `MUSL_ROOT`.

Guest layout produced by the build script (mirrors the FAT32 image root):

```
/lib/ld-musl-x86_64.so.1      loader + libc (PT_INTERP target)
/etc/ld-musl-x86_64.path      loader search path: /lib, /usr/lib
/usr/bin/dyn_main             dynamically linked test ELF
/usr/lib/libdynplugin.so      the object dyn_main dlopen()s
```
