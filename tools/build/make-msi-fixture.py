#!/usr/bin/env python3
"""make-msi-fixture.py - generate small .msi packages for the msi.dll tests.

Writes a C header holding one byte array per package variant: the good
package (two files, a registry table, a shortcut, an MSZIP cabinet) and the
hostile ones the installer must refuse. Used by tests/host (test_msi_installer)
and userland/apps/msi_smoke, so both grade the same bytes.

The containers follow [MS-CFB] (compound file) and [MS-CAB] (cabinet); the
table layout and stream-name packing follow the Windows Installer database
format as implemented by Wine's dlls/msi/table.c.

Usage: make-msi-fixture.py --header OUT.h [--msi-dir DIR]
"""

import argparse
import os
import struct
import zlib

SECTOR = 512
MINI = 64
CUTOFF = 4096
END, FREE, FATSECT, NOSTREAM = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD, 0xFFFFFFFF
MIME = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"

# Column types: valid | string | key | nullable bits plus the width.
S = 0x0D48  # s72
SK = 0x2D48  # s72, primary key
SN = 0x1D48  # S72, nullable
L = 0x0FFF  # l255
LN = 0x1FFF  # L255
I2 = 0x0502
I2N = 0x1502
I4 = 0x0104


def stream_name(name, is_table):
    out = [chr(0x4840)] if is_table else []
    i = 0
    while i < len(name):
        c = name[i]
        if c in MIME:
            if i + 1 < len(name) and name[i + 1] in MIME:
                out.append(chr(0x3800 + MIME.index(c) + MIME.index(name[i + 1]) * 64))
                i += 2
                continue
            out.append(chr(0x4800 + MIME.index(c)))
        else:
            out.append(c)
        i += 1
    return "".join(out)


def compound_file(streams):
    """streams: {already-encoded name: bytes}. Version 3, 512-byte sectors."""
    names = sorted(streams, key=lambda n: (len(n), n.upper()))
    sectors, fat = [], []

    def add_chain(data):
        if not data:
            return END
        start = len(sectors)
        count = (len(data) + SECTOR - 1) // SECTOR
        for k in range(count):
            sectors.append(data[k * SECTOR : (k + 1) * SECTOR].ljust(SECTOR, b"\0"))
            fat.append(start + k + 1 if k + 1 < count else END)
        return start

    mini_data, mini_fat, starts = bytearray(), [], {}
    for name in names:
        data = streams[name]
        if len(data) >= CUTOFF:
            starts[name] = add_chain(data)
        elif data:
            first = len(mini_data) // MINI
            count = (len(data) + MINI - 1) // MINI
            starts[name] = first
            mini_data += data.ljust(count * MINI, b"\0")
            mini_fat += [first + k + 1 if k + 1 < count else END for k in range(count)]
        else:
            starts[name] = END
    mini_start = add_chain(bytes(mini_data))
    mini_fat_bytes = b"".join(struct.pack("<I", v) for v in mini_fat)
    if len(mini_fat_bytes) % SECTOR:
        mini_fat_bytes += b"\xff" * (SECTOR - len(mini_fat_bytes) % SECTOR)
    mini_fat_start = add_chain(mini_fat_bytes)

    # Directory: entry 0 is the root; the streams form a balanced sibling tree.
    links = {}

    def tree(lo, hi):
        if lo >= hi:
            return NOSTREAM
        mid = (lo + hi) // 2
        links[mid] = (tree(lo, mid), tree(mid + 1, hi))
        return mid + 1

    child = tree(0, len(names))

    def entry(name, kind, left, right, kid, start, size):
        raw = name.encode("utf-16-le")
        return (
            raw.ljust(64, b"\0")
            + struct.pack("<HBBIII", len(raw) + 2, kind, 1, left, right, kid)
            + b"\0" * 36
            + struct.pack("<IQ", start, size)
        )

    directory = entry("Root Entry", 5, NOSTREAM, NOSTREAM, child, mini_start, len(mini_data))
    for i, name in enumerate(names):
        directory += entry(name, 2, links[i][0], links[i][1], NOSTREAM, starts[name], len(streams[name]))
    while len(directory) % SECTOR:
        directory += b"\0" * 68 + struct.pack("<III", NOSTREAM, NOSTREAM, NOSTREAM) + b"\0" * 48
    dir_start = add_chain(directory)

    nfat = 1
    while nfat * (SECTOR // 4) < len(sectors) + nfat:
        nfat += 1
    assert nfat <= 109
    fat_start = len(sectors)
    fat += [FATSECT] * nfat
    fat += [FREE] * (nfat * (SECTOR // 4) - len(fat))
    fat_bytes = b"".join(struct.pack("<I", v) for v in fat)
    for k in range(nfat):
        sectors.append(fat_bytes[k * SECTOR : (k + 1) * SECTOR])
    difat = [fat_start + k for k in range(nfat)] + [FREE] * (109 - nfat)
    header = bytes.fromhex("D0CF11E0A1B11AE1") + b"\0" * 16
    header += struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
    header += struct.pack("<IIIIIIIII", 0, nfat, dir_start, 0, CUTOFF, mini_fat_start,
                          len(mini_fat_bytes) // SECTOR, END, 0)
    header += b"".join(struct.pack("<I", v) for v in difat)
    assert len(header) == SECTOR
    return header + b"".join(sectors)


def checksum(data, seed=0):
    """CSUMCompute of the cabinet format: XOR of little-endian words, then the
    0-3 bytes left over with the first of them highest."""
    whole = len(data) // 4 * 4
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        seed ^= word
    return seed ^ int.from_bytes(data[whole:], "big")


def cabinet(files, method=1, checksums=True, aliases=()):
    """files: [(name, bytes)]. One folder; method 0 = stored, 1 = MSZIP.
    aliases: [(name, size)] further entries that start at the folder's front."""
    plain = b"".join(data for _, data in files)
    blocks = []
    for pos in range(0, len(plain), 32768):
        chunk = plain[pos : pos + 32768]
        if method == 1:
            history = plain[max(0, pos - 32768) : pos]
            args = {"zdict": history} if history else {}
            comp = zlib.compressobj(9, zlib.DEFLATED, -15, **args)
            blocks.append((b"CK" + comp.compress(chunk) + comp.flush(), len(chunk)))
        else:
            blocks.append((chunk, len(chunk)))
    cffiles, offset = b"", 0
    entries = [(name, len(data)) for name, data in files]
    for name, size in entries + list(aliases):
        at = 0 if (name, size) in aliases else offset
        cffiles += struct.pack("<IIHHHH", size, at, 0, 0x5A21, 0, 0x20) + name.encode() + b"\0"
        offset += size
    coff_files = 36 + 8
    coff_data = coff_files + len(cffiles)
    body = b""
    for packed, size in blocks:
        head = struct.pack("<HH", len(packed), size)
        body += struct.pack("<I", checksum(head, checksum(packed)) if checksums else 0) + head + packed
    total = coff_data + len(body)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, coff_files, 0, 3, 1, 1, len(files) + len(aliases), 0, 1, 0)
    return head + struct.pack("<IHH", coff_data, len(blocks), method) + cffiles + body


def database(tables, extra_streams, odd_table=None, long_string=0):
    """tables: {name: ([(column, type)], [row tuples])}. odd_table: that table's
    stream gets one byte too many. long_string: length (64 KiB or more) of a
    last string that takes two pool entries."""
    strings, index = [""], {"": 0}

    def intern(s):
        if s not in index:
            index[s] = len(strings)
            strings.append(s)
        return index[s]

    def cell(value, ctype):
        if isinstance(value, bytes):  # a raw cell, for damaged packages
            return value
        if ctype & 0x0800:
            return struct.pack("<H", 0 if value is None else intern(value))
        if (ctype & 0xFF) <= 2:
            return struct.pack("<H", 0 if value is None else value + 0x8000)
        return struct.pack("<I", 0 if value is None else value + 0x80000000)

    def table_bytes(cols, rows):
        return b"".join(cell(r[c], cols[c][1]) for c in range(len(cols)) for r in rows)

    names = list(tables)
    streams = {}
    meta_cols = [("Table", SK), ("Number", I2), ("Name", S), ("Type", I2)]
    meta_rows = [(t, n + 1, col, ctype) for t in names for n, (col, ctype) in enumerate(tables[t][0])]
    streams[stream_name("_Tables", True)] = table_bytes([("Name", SK)], [(t,) for t in names])
    streams[stream_name("_Columns", True)] = table_bytes(meta_cols, meta_rows)
    for t in names:
        cols, rows = tables[t]
        if rows:
            streams[stream_name(t, True)] = table_bytes(cols, rows) + (b"\0" if t == odd_table else b"")
    pool, data = struct.pack("<HH", 1252, 0), b""
    for s in strings[1:]:
        raw = s.encode("latin-1")
        pool += struct.pack("<HH", len(raw), 1)
        data += raw
    if long_string:  # length 0 with a count, then the high and low half of the length
        pool += struct.pack("<HHHH", 0, 1, long_string & 0xFFFF, long_string >> 16)
        data += b"z" * long_string
    streams[stream_name("_StringPool", True)] = pool
    streams[stream_name("_StringData", True)] = data
    for name, blob in extra_streams.items():
        streams[stream_name(name, False)] = blob
    return compound_file(streams)


PRODUCT = "{1F0C2A6E-7B5D-4C1E-9A3B-5D2E8F4A6B10}"
HELLO = b"hello from msi\r\n"
# Larger than one MSZIP block and than the mini-stream cutoff, and repetitive
# across the block boundary so the decoder's carried history is exercised.
BIG = b"".join(b"line %05d of the big payload\n" % (i % 700) for i in range(1600))


# Tables with install-time effects msi.dll does not implement: one row in any of
# them must refuse the package. "VendorExtension" stands for a table nobody has
# heard of.
REFUSED_TABLES = ["RemoveFile", "RemoveRegistry", "CreateFolder", "LockPermissions", "MsiLockPermissionsEx",
                  "Font", "MIME", "Verb", "AppId", "MsiServiceConfig", "RemoveIniFile", "ODBCDataSource",
                  "ODBCTranslator", "Complus", "PublishComponent", "MsiEmbeddedUI", "Upgrade", "Condition",
                  "AppSearch", "VendorExtension"]
# Tables that only describe the package; rows in them change nothing on disk.
HARMLESS_TABLES = ["_Validation", "Feature", "FeatureComponents", "InstallExecuteSequence", "Icon", "MsiFileHash"]
# The host test's and the booted smoke's profile, for the path-length variants.
PROFILE = "X:\\Users\\duetos"

# Registry rows in the Uninstall key, msi.dll's own record of what is installed:
# (root, key, name, value, permanent). None of them may be written by a package.
UNINSTALL = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
OTHER = UNINSTALL + "\\{1F0C2A6E-7B5D-4C1E-9A3B-5D2E8F4A6B11}"
FORGED = [(1, OTHER, "LocalPackage", "X:\\a.msi"), (1, OTHER, "WindowsInstaller", "#1"),
          (1, OTHER, "DisplayName", "Forged")]
ENTRY_ROWS = {
    "entry_other": [row + (False,) for row in FORGED],
    "entry_other_permanent": [row + (True,) for row in FORGED],
    "entry_own_permanent": [(1, UNINSTALL + "\\" + PRODUCT, "Note", "v", True)],
    "entry_case": [(-1, OTHER.upper(), "Note", "v", False)],
    "entry_root": [(1, UNINSTALL, "+", None, False)],
    "entry_property": [(1, UNINSTALL.replace("Uninstall", "[Part]") + "\\x", "Note", "v", False)],
}


def package(variant="good"):
    props = [("ProductCode", PRODUCT), ("ProductName", "DuetOS MSI Smoke"), ("ProductVersion", "1.2.3"),
             ("Manufacturer", "DuetOS")]
    directories = [("TARGETDIR", None, "SourceDir"), ("ProgramFilesFolder", "TARGETDIR", "."),
                   ("INSTALLDIR", "ProgramFilesFolder", "MSISMO~1|MsiSmoke"),
                   ("DATADIR", "INSTALLDIR", "data"), ("ProgramMenuFolder", "TARGETDIR", "."),
                   ("SystemFolder", "TARGETDIR", ".")]
    components = [("Main", None, "INSTALLDIR", 0, None, "HelloFile"),
                  ("Data", None, "DATADIR", 0, None, "BigFile")]
    files = [("HelloFile", "Main", "HELLO.TXT|hello.txt", len(HELLO), None, None, 0, 1),
             ("BigFile", "Data", "big.bin", len(BIG), None, None, 0, 2)]
    registry = [("R1", 1, "Software\\DuetOSMsiSmoke", "InstallDir", "[INSTALLDIR]", "Main"),
                ("R2", -1, "Software\\DuetOSMsiSmoke", "Answer", "#42", "Main")]
    shortcuts = [("S1", "ProgramMenuFolder", "MSI Smoke", "Main", "[#HelloFile]", "--from-menu", None, None, None,
                  None, None, None)]
    custom = []
    aliases = []
    big = BIG
    if variant.startswith("table_"):
        big = b"x\n"
        files[1] = ("BigFile", "Data", "big.bin", len(big), None, None, 0, 2)
    if variant == "dotdot":
        directories[3] = ("DATADIR", "INSTALLDIR", "..")
    elif variant == "dotdot_file":
        files[1] = ("BigFile", "Data", "..\\..\\evil.bin", len(BIG), None, None, 0, 2)
    elif variant == "custom":
        custom = [("DoEvil", 3090, "Main", "cmd /c evil")]
    elif variant == "hklm":
        registry.append(("R3", 2, "Software\\DuetOSMsiSmoke", "Machine", "1", "Main"))
    elif variant == "system":
        components[1] = ("Data", None, "SystemFolder", 0, None, "BigFile")
    elif variant == "allusers":
        props.append(("ALLUSERS", "1"))
    elif variant == "bigvalue":
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Long", "x" * 1500, "Main"))
    elif variant == "longmulti":
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Long", "[~]" + "y" * 2048, "Main"))
    elif variant in ("append", "prepend", "replacemulti"):
        value = {"append": "[~]mine", "prepend": "mine[~]", "replacemulti": "[~]a[~]b[~]"}[variant]
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "List", value, "Main"))
    elif variant in ("permanent", "permanent_fails"):
        components[1] = ("Data", None, "DATADIR", 0x10, None, "BigFile")
        registry.append(("R3", 1, "Software\\DuetOSMsiSmoke\\Kept", "Setting", "v", "Data"))
        if variant == "permanent_fails":
            registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Long", "x" * 1500, "Main"))
    elif variant in ("keycreate", "keydelete", "keyreplace"):
        # A null value gives these names a meaning: "-" and "*" delete the whole key tree on uninstall.
        name = {"keycreate": "+", "keydelete": "-", "keyreplace": "*"}[variant]
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke\\Bare", name, None, "Main"))
    elif variant == "cacheplant":
        # The installer's own cache: a package there describes what an uninstall deletes.
        directories += [("LocalAppDataFolder", "TARGETDIR", "."), ("MS", "LocalAppDataFolder", "MICROS~1|microsoft"),
                        ("CACHEDIR", "MS", "Installer")]
        components[1] = ("Data", None, "CACHEDIR", 0, None, "BigFile")
        files[1] = ("BigFile", "Data", "{00000000-0000-0000-0000-000000000001}.msi", len(BIG), None, None, 0, 2)
    elif variant == "sourceonly":
        components[1] = ("Data", None, "DATADIR", 0x01, None, "BigFile")
    elif variant == "longdefault":
        # The long half is cut by the 208-byte copy unless the row is refused.
        directories[3] = ("DATADIR", "INSTALLDIR", "S" * 150 + "|" + "L" * 80)
    elif variant == "longlink":
        # 246 characters before ".lnk": the directory and the name fit, the suffix does not.
        base = len(PROFILE + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs")
        outer, leaf = "a" * 80, "c" * 20
        inner = "b" * (246 - base - (1 + len(outer)) - (1 + len(leaf)) - 1)
        directories += [("L1", "ProgramMenuFolder", outer), ("L2", "L1", inner)]
        shortcuts[0] = ("S1", "L2", leaf) + shortcuts[0][3:]
    elif variant == "longdir":
        # A directory of 247 characters: "[LONG3]" cannot take its trailing backslash.
        last = "r" * (247 - len(PROFILE + "\\AppData\\Local\\Programs") - 2 * 101 - 1)
        directories += [("LONG1", "ProgramFilesFolder", "p" * 100), ("LONG2", "LONG1", "q" * 100),
                        ("LONG3", "LONG2", last)]
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Deep", "[LONG3]", "Main"))
    elif variant in ("prop_dir", "prop_target", "prop_folder"):
        # A property named after a Directory row moves that directory.
        name = {"prop_dir": "INSTALLDIR", "prop_target": "TARGETDIR", "prop_folder": "ProgramFilesFolder"}[variant]
        props.append((name, "C:\\Program Files\\Chosen\\"))
    elif variant == "runtimeprop":
        # A property Windows Installer sets itself; the package cannot hold its value.
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "User", "[LogonUser]", "Main"))
    elif variant == "filesize":
        files[1] = ("BigFile", "Data", "big.bin", len(BIG) + 1, None, None, 0, 2)
    elif variant == "reg_nocomponent":
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Lost", "v", "Nowhere"))
    elif variant == "link_nocomponent":
        shortcuts[0] = shortcuts[0][:3] + ("Nowhere",) + shortcuts[0][4:]
    elif variant == "link_full":
        shortcuts[0] = ("S1", "ProgramMenuFolder", "MSI Smoke", "Main", "[#HelloFile]", "--from-menu", "Says hello",
                        0x0241, None, None, 3, "DATADIR")
    elif variant == "link_badworkdir":
        shortcuts[0] = shortcuts[0][:11] + ("%USERPROFILE%",)
    elif variant in ("topkey", "topkey_fails"):
        registry += [("R7", 1, "MsiSmokeTop", "Value", "v", "Main"),
                     ("R8", 1, "MsiSmokeDeep\\One\\Two", "Value", "v", "Main")]
        if variant == "topkey_fails":
            registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Long", "x" * 1500, "Main"))
    elif variant in ENTRY_ROWS:
        props.append(("Part", "Uninstall"))
        components[1] = ("Data", None, "DATADIR", 0x10, None, "BigFile")
        registry += [("E%d" % i, root, key, name, value, "Data" if permanent else "Main")
                     for i, (root, key, name, value, permanent) in enumerate(ENTRY_ROWS[variant])]
    elif variant == "entry_beside":
        registry.append(("R9", 1, UNINSTALL + "Notes", "Note", "v", "Main"))
    elif variant == "dupvalue":
        registry.append(("R9", 1, "software\\DuetOSMsiSmoke", "answer", "#43", "Main"))
    elif variant == "dircycle":
        directories += [("LOOPA", "LOOPB", "a"), ("LOOPB", "LOOPA", "b")]
        components[1] = ("Data", None, "LOOPA", 0, None, "BigFile")
    elif variant == "device":
        files[1] = ("BigFile", "Data", "NUL.txt", len(BIG), None, None, 0, 2)
    elif variant == "trailingdot":
        files[1] = ("BigFile", "Data", "big.bin.", len(BIG), None, None, 0, 2)
    elif variant == "badkey":
        registry.append(("R9", 1, "Software\\\\DuetOSMsiSmoke", "Name", "v", "Main"))
    elif variant == "condition":
        components[1] = ("Data", None, "DATADIR", 0, "VersionNT >= 600", "BigFile")
    elif variant == "optional":
        # Optional text around a property the package does define.
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Name", "{[ProductName]}", "Main"))
    elif variant == "nestedsystem":
        # A machine folder keeps its meaning wherever its Directory row hangs.
        directories[5] = ("SystemFolder", "ProgramFilesFolder", "sys")
        components[1] = ("Data", None, "SystemFolder", 0, None, "BigFile")
    elif variant == "manyfiles":
        files += [files[1]] * 1023
    elif variant == "manylinks":
        shortcuts *= 65
    elif variant == "samedest":
        components[1] = ("Data", None, "INSTALLDIR", 0, None, "BigFile")
        files[1] = ("BigFile", "Data", "HELLO.txt", len(BIG), None, None, 0, 2)
    elif variant == "badguid":
        props[0] = ("ProductCode", "..\\..\\..\\Documents\\x")
    elif variant == "otherproduct":
        props[0] = ("ProductCode", "{1F0C2A6E-7B5D-4C1E-9A3B-5D2E8F4A6B11}")
    elif variant == "badpool":
        registry.append(("R9", 1, "Software\\DuetOSMsiSmoke", "Name", b"\xf0\x7f", "Main"))
    elif variant == "manyrows":
        registry += [("M%d" % i, 1, "Software\\DuetOSMsiSmoke", "M%d" % i, "v", "Main") for i in range(511)]
    elif variant == "hugetotal":
        # Three entries over the same 32 MiB folder: small package, 64 MiB and one byte installed.
        big = bytes(32 * 1024 * 1024 - len(HELLO))
        files[1] = ("BigFile", "Data", "big.bin", len(big), None, None, 0, 2)
        aliases = [("Again", 32 * 1024 * 1024), ("Last", 1)]
        files += [("Again", "Data", "again.bin", 32 * 1024 * 1024, None, None, 0, 3),
                  ("Last", "Data", "last.bin", 1, None, None, 0, 4)]
    tables = {
        "Property": ([("Property", SK), ("Value", L)], props),
        "Directory": ([("Directory", SK), ("Directory_Parent", SN), ("DefaultDir", L)], directories),
        "Component": ([("Component", SK), ("ComponentId", SN), ("Directory_", S), ("Attributes", I2),
                       ("Condition", SN), ("KeyPath", SN)], components),
        "File": ([("File", SK), ("Component_", S), ("FileName", L), ("FileSize", I4), ("Version", SN),
                  ("Language", SN), ("Attributes", I2N), ("Sequence", I4)], files),
        "Media": ([("DiskId", I2), ("LastSequence", I4), ("DiskPrompt", LN), ("Cabinet", SN),
                   ("VolumeLabel", SN), ("Source", SN)], [(1, len(files), None, "#data1.cab", None, None)]),
        "Registry": ([("Registry", SK), ("Root", I2), ("Key", L), ("Name", LN), ("Value", LN),
                      ("Component_", S)], registry),
        "Shortcut": ([("Shortcut", SK), ("Directory_", S), ("Name", L), ("Component_", S), ("Target", S),
                      ("Arguments", LN), ("Description", LN), ("Hotkey", I2N), ("Icon_", SN),
                      ("IconIndex", I2N), ("ShowCmd", I2N), ("WkDir", SN)], shortcuts),
    }
    extra = HARMLESS_TABLES if variant == "harmless" else []
    if variant.startswith("table_"):
        extra = [variant[len("table_"):]]
    for name in extra:
        tables[name] = ([("Key", SK)], [("row",)])
    if custom:
        tables["CustomAction"] = ([("Action", SK), ("Type", I2), ("Source", SN), ("Target", LN)], custom)
    cab = cabinet([("HelloFile", HELLO), ("BigFile", big)], 0 if variant == "stored" else 1,
                  variant != "nochecksum", aliases)
    return database(tables, {"data1.cab": cab}, "Registry" if variant == "oddtable" else None,
                    65536 if variant == "longstring" else 0)


VARIANTS = ["good", "stored", "dotdot", "dotdot_file", "custom", "hklm", "system", "allusers", "bigvalue",
            "longmulti", "append", "prepend", "replacemulti", "permanent", "permanent_fails", "sourceonly",
            "keycreate", "keydelete", "keyreplace", "cacheplant", "longdefault", "longlink", "longdir", "harmless",
            "nochecksum", "prop_dir", "prop_target", "prop_folder", "runtimeprop", "filesize", "reg_nocomponent",
            "link_nocomponent", "link_full", "link_badworkdir", "topkey", "topkey_fails", "dupvalue", "dircycle",
            "device", "trailingdot", "badkey", "condition", "samedest", "badguid", "otherproduct", "badpool",
            "manyrows", "hugetotal", "optional", "nestedsystem", "manyfiles", "manylinks",
            "oddtable", "longstring", "entry_beside"] + list(ENTRY_ROWS) + ["table_" + t for t in REFUSED_TABLES]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", required=True)
    parser.add_argument("--msi-dir", help="also write each package as <dir>/<variant>.msi")
    args = parser.parse_args()
    out = ["/* Generated by tools/build/make-msi-fixture.py. Do not edit. */", "#pragma once", ""]
    out.append('#define MSI_FIXTURE_PRODUCT "%s"' % PRODUCT)
    out.append("#define MSI_FIXTURE_BIG_SIZE %uu" % len(BIG))
    for variant in VARIANTS:
        blob = package(variant)
        out.append("static const unsigned char kMsiFixture_%s[%d] = {" % (variant, len(blob)))
        for i in range(0, len(blob), 16):
            out.append("    " + ",".join("0x%02x" % b for b in blob[i : i + 16]) + ",")
        out.append("};")
        if args.msi_dir:
            os.makedirs(args.msi_dir, exist_ok=True)
            with open(os.path.join(args.msi_dir, variant + ".msi"), "wb") as handle:
                handle.write(blob)
    os.makedirs(os.path.dirname(os.path.abspath(args.header)), exist_ok=True)
    with open(args.header, "w", newline="\n") as handle:
        handle.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
