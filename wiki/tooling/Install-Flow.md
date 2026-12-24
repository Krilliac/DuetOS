# Installing Third-Party Apps on DuetOS

> **Audience:** anyone who wants to drop a vendored Windows PE
> (game, tool, library) onto DuetOS without rebuilding the kernel.
>
> **Status:** single files up to 256 KiB can be fetched and run today;
> the zip step takes archives up to 256 KiB. `wget` over
> HTTPS speaks TLS 1.2 only (ECDHE-ECDSA / ECDHE-RSA / RSA with
> AES-128-GCM) with a chain check against the embedded root store; a
> TLS 1.3-only server is refused. See
> [TLS Roadmap](../networking/TLS-Roadmap.md).

To install DuetOS itself on a disk, type `install` in the Terminal: see
[Boot Slots](../filesystem/Boot-Slots.md#installer-integration).

## The shape of the flow

```
fetch -> verify -> extract -> install -> launch
```

Every step is a plain shell command. No kernel rebuild, no
vendored binary blob.

## Commands

`fatmkdir`, `wget`, `unzip` and `peexec` need an administrator session.

| Step | Command | Notes |
|------|---------|-------|
| Fetch | `wget http://host/myapp.exe /apps/myapp.exe` <br> `wget http://host/some.dll /lib/some.dll` (or put the DLL beside the .exe) | HTTP works. HTTPS works over TLS 1.2 (ECDHE/RSA) only; a TLS 1.3-only server fails. `wget` takes at most 256 KiB of response, headers included. A larger file, a transfer that goes silent for about 33 s, breaks, or closes before `Content-Length` (or the last chunk), and any answer other than 2xx save nothing and set `$?` to 1; an existing destination file is left as it was. Decodes `Transfer-Encoding: chunked`, shows `Location:` on 3xx without following it. |
| Verify | `sha256sum /apps/myapp.exe` <br> `crc32 /apps/myapp.exe` | SHA-256 is the canonical published hash; CRC-32 is fast sanity. |
| Extract | `unzip /fat/downloads/foo.zip` | Entries land at `/unzip/<entry-path>` on FAT32 vol 0; intermediate directories are created. Archive max 256 KiB (a larger one is refused as `FILE TOO LARGE`), entry max 1 MiB. |
| Install | (no copy step) | `cp` writes only to `/tmp/<name>`, so fetch DLLs straight into `/lib/`. Any `.dll` under FAT32 `/lib/` is auto-preloaded into every PE process, unless a built-in DLL has its name. |
| Launch | `peexec /apps/myapp.exe` <br> or Files-app double-click | `peexec` is the PE command; `exec` is the ELF loader. The Files app picks up `.exe` / `.elf` extensions on Enter and routes to `SpawnPeFile` / `SpawnElfFile`. |

## How the DLL pickup works

When `SpawnPeFile` runs, the kernel takes DLLs from **two**
places:

1. **The built-in table** — DLLs baked into the kernel image. A
   process gets the essential ones (`kernel32.dll`, `ntdll.dll`,
   ...) and those that something it maps imports; `LoadLibrary`
   maps the others on request. `customdll.dll` and
   `customdll2.dll`, for example, are mapped only for a program
   that uses them. See
   [Load Time](../subsystems/Win32-DLLs.md#load-time).
2. **FAT32 vol 0 `/lib/`** — DLLs the user installed at
   runtime. All of them are preloaded into every PE process with
   imports, except a file with the name of a built-in DLL, which
   is ignored; the bytes are read off disk into a kernel-side cache
   so subsequent spawns reuse the same buffer.

Both passes run BEFORE `PeLoad` resolves imports, so even
*statically*-imported DLLs in the user-installed .exe pick
up the dropped DLLs via the via-DLL resolver. This is
symmetric with the runtime `LoadLibraryW` path
(`SYS_DLL_LOAD_FROM_PATH`) — install once at any tier,
loader sees it everywhere.

## Limits the user should know about

- **HTTPS reach** — `wget` speaks TLS 1.2 only (ECDHE-ECDSA /
  ECDHE-RSA / RSA with AES-128-GCM). A TLS 1.3-only server, a server
  that offers no such suite, or a chain that does not validate against
  the embedded root store is refused. See the
  [TLS Roadmap](../networking/TLS-Roadmap.md) for known limits.
- **Host name check** — the URL's host name is checked against the
  certificate's Subject Alternative Name (a leftmost `*.` wildcard is
  allowed); the CN is used only when the certificate has no SAN. An IP
  address matches only an IP entry in the SAN.
- **Download size** — `wget` takes at most 256 KiB of response,
  headers included, and refuses to save a larger one.
- **Side-by-side DLLs** — DLLs are also loaded from the .exe's own
  directory, with their own imports, up to 6 levels deep.
- **DLL chains** — the imports of a DLL in `/lib/` are bound
  against the built-in DLLs and the other DLLs in `/lib/`. Put a DLL
  that it needs into `/lib/` as well.
- **FAT32 `/lib/` is volume 0** — the first mounted FAT32
  volume. Adding multi-volume support is a follow-on.
- **DLL cache** — disk DLLs are cached in 128 refcounted slots, 80 to
  320 MiB in total depending on the machine's memory, 64 MiB per DLL;
  unused entries are evicted least-recently-used.

## Worked example

```bash
# Run in an administrator session: fatmkdir, wget and peexec refuse otherwise.

# Verify network reach first.
ping 10.0.2.3              # gateway
nslookup files.example.com # DNS
ifconfig                   # link / IP / gateway / DNS

# Fetch + verify.
fatmkdir /apps
fatmkdir /lib
wget http://files.example.com/myapp.exe /apps/myapp.exe
wget http://files.example.com/some.dll /lib/some.dll
sha256sum /apps/myapp.exe      # compare against published hash
crc32 /apps/myapp.exe

# Launch.
peexec /apps/myapp.exe
# OR open the Files app, navigate to /apps/myapp.exe,
# press Enter.
```

## Related pages

- [Live Internet Verification](../networking/Live-Internet.md) —
  proof the network path works against real Internet hosts.
- [TLS Roadmap](../networking/TLS-Roadmap.md) — what HTTPS
  needs to reach Cloudflare et al.
- [PE Loader](../subsystems/PE-Loader.md) — how the v0
  loader maps DLLs into a process AS.
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md) —
  what kind of PE actually works.
