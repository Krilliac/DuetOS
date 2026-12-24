# Windows Installer (msi.dll, msiexec)

> **Audience:** Win32 ABI authors, PE compatibility maintainers
>
> **Execution context:** User mode - `msi.dll` in the calling process
>
> **Maturity:** v0 - per-user install and uninstall of simple packages

## What it does

`msi.dll` (`userland/libs/msi/`) installs, lists and removes a `.msi` package
for the current user. `msiexec.exe` (ramfs `/bin/msiexec.exe`) is its command
line: `msiexec /i pkg.msi`, `msiexec /x pkg.msi` or `msiexec /x {ProductCode}`
(`/q`, `/qn`, `/quiet`, `/passive`, `/norestart` are accepted). The exit code
is the Windows Installer error code.

Every effect goes through `kernel32` / `advapi32`, so the kernel's capability
gates apply: **the installer has exactly the caller's rights**.

## Layers

| File | Job |
|------|-----|
| `msi_cfb.h` | OLE compound file ([MS-CFB]) |
| `msi_db.h` | stream names, string pool, column-major tables (layout as in Wine's `msi/table.c`) |
| `msi_cab.h` | embedded cabinet ([MS-CAB]), stored and MSZIP |
| `msi_plan.h` | validate the whole package and list every file and value; changes nothing |
| `msi_install.h` | apply or remove a plan through host callbacks, with rollback |
| `msi.c` | the exported `Msi*` functions over kernel32 / advapi32 |

The headers have no OS dependency, so `tests/host/test_msi_installer.cpp` and
`tests/fuzz/fuzz_msi.cpp` compile the same code; `tests/host/test_msi_binding.cpp`
compiles `msi.c` over an in-memory Win32. Test packages come from
`tools/build/make-msi-fixture.py`; the ring3 smoke `msi_smoke` installs and
removes one of them in a booted kernel, then tries again without
`kCapFsWrite`. `tools/test/msi-lookup-mutants.py` undoes the "could not look"
rule (below) one place at a time and reports the places no host test notices;
run it by hand after changing a lookup.

## What a package may do

- Tables applied: `Directory`, `Component`, `File` (embedded cabinets),
  `Media`, `Registry`, `Shortcut`, `Property`.
- Files go under the user's profile only. `ProgramFilesFolder` maps to
  `AppData\Local\Programs`, as Windows does for a per-user install. System,
  Windows, ProgramData and drive-root destinations refuse the package.
- Registry writes go to `HKCU` (`HKCR` becomes `HKCU\Software\Classes`);
  `HKLM` and `HKU` rows refuse the package.
- A file, registry value or `Uninstall` entry that already exists is never
  overwritten (the package is refused), so rollback and uninstall delete only
  files and values the product created. One that another program creates while
  the install is running fails the install and stays (but see "Known limits").
- No registry row may touch
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall` or anything below
  it: `msi.dll` reads there which products are installed and which entries are
  its own, so a package could block another product code, or its own.
- A multi-string value may replace (`a[~]b`, `[~]a[~]`) but not append or
  prepend (`[~]a`, `a[~]`).
- No package may write into `AppData\Local\Microsoft\Installer`: a cached
  package decides what an uninstall deletes.
- Components marked permanent stay behind on uninstall, and a later install
  keeps what it finds of them. A failed install still removes the files, values
  and keys it created.
- An uninstall removes the keys the package names once they are empty, and their
  empty parents below the first two levels (`Software\Vendor` stays). It does
  not know whether such an empty key was there before the install. A rollback
  does, and removes only the keys it created.
- The package is copied to `AppData\Local\Microsoft\Installer\{code}.msi` for
  uninstall and validated again when read back. The `Uninstall` key is
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{code}`.

## Interrupted and failed runs

The cached package and the `Uninstall` entry are written first. The entry's
`LocalPackage` value comes before the others and marks it as msi.dll's own; its
`WindowsInstaller` value comes last. An entry with the first but not the second,
next to a cache, is an install or uninstall that stopped part way: the product
is not listed, and the next install or uninstall of it removes what the cache
describes before going on. An entry without `LocalPackage` belongs to somebody
else: installing is refused and uninstall does not know the product.

An uninstall removes the whole entry, with any value or subkey the program added
to it (`EstimatedSize`, for example). `LocalPackage` goes together with the key,
so an uninstall that stops earlier is resumed. If the entry is there again
afterwards, the uninstall reports 1603. A run that stopped right before or after
the entry existed leaves at most an empty key and the cached package; the next
install or uninstall of that product code clears both (uninstall still answers
1605).

An uninstall (or rollback) that cannot delete a file or value returns error 5
or 1603, keeps the entry and the cache, and finishes when it is run again. A
delete that was refused (access denied, sharing violation) counts as a failure
even when the file cannot be seen afterwards.

### A lookup that fails is not an answer

Whether a file, a registry key or a value exists has three answers: there, not
there, could not look. Only `ERROR_FILE_NOT_FOUND` (for a file also
`ERROR_PATH_NOT_FOUND`) means "not there". Anything else - the process already
holds its 8 registry handles ([Win32 Registry](Win32-Registry.md)), it may not
read files, a key was deleted under the handle - is "could not look": the
install or uninstall returns 1603 ("could not find out what is installed; try
again") and deletes and writes nothing on a guess. In particular an uninstall
answers 1605 and clears a left-over cache only after it has seen that the
product's entry is not there or not msi.dll's own. `MsiGetProductInfo` and
`MsiEnumProducts` return `ERROR_BAD_CONFIGURATION` (1610) and
`MsiQueryProductState` returns `INSTALLSTATE_BADCONFIG` in that case, never
"unknown product" or a list that ends early. An uninstall whose profile folder
is unknown stops as well: it could not find the cached package.

## Refused

Rows in any table other than the applied ones and these, which only describe
the package: `_Validation`, `Feature`, `FeatureComponents`, the sequence
tables, the UI tables, `Binary`, `Icon`, `MsiFileHash`,
`MsiDigitalSignature`, `MsiDigitalCertificate`, `ReserveCost` (the list is in
`MsiPlanTables`). So custom actions, `RemoveFile`, `RemoveRegistry`,
`CreateFolder`, `LockPermissions`, services, fonts, class and MIME
registration, INI, ODBC, COM+, `Upgrade`, `Condition`, `AppSearch` and
`LaunchCondition` all refuse the package.

Also refused: component conditions; components that must run from source;
one-sided `[~]`; registry rows below the `Uninstall` key; registry rows named `-` or `*` without a value (they delete a
whole key tree on uninstall); two rows that write the same file or registry
value; rows that name a component the package does not have; `[%environment]`,
`{optional [text]}` and nested references in formatted text; a `[Property]` the
`Property` table does not define (Windows Installer sets some itself, such as
`LogonUser`, `ComputerName`, `SourceDir` and `VersionNT`, and msi.dll sets none);
a `Property` row named after a directory, `TARGETDIR` or a standard folder, which
would move that directory; `ALLUSERS=1`; external or uncompressed source files;
a cabinet block whose checksum is wrong (0 means none was supplied) or a file
whose size differs from `File.FileSize`; command line properties other than
`REMOVE=ALL`; a destination, name or `msiexec` argument that does not fit; a user
without a known profile folder. A table that cannot be read, or looked up for
lack of memory, refuses too: it is never taken for an absent one. Refusal happens
before anything changes and prints the reason.

## Known limits

- **Rights:** `peexec` and Files launch programs without `kCapFsWrite`
  (SEC-008), so a `msiexec` started that way ends in error 5, both for install
  and uninstall (`kernel32` reports the kernel's refusal as
  `ERROR_ACCESS_DENIED`; `msi_smoke` checks it in a booted kernel). A process
  that holds the capability works normally. Giving installers write access from
  the shell needs a launch-policy decision.
- Most packages in circulation are refused. Of 298 real ones tried (2026-12-22)
  the reader opened 283 and read every table; none was simple enough to
  install. `Upgrade`, `LaunchCondition` and `CustomAction` rows are the usual
  reasons.
- Packages over 64 MiB and strings of 64 KiB or more are refused.
- Directories stay behind after uninstall: `RemoveDirectoryW` is a stub.
- `.lnk` shortcuts are written ([MS-SHLLINK]) with target, arguments,
  description, working directory, hotkey and show command. `Icon_` and
  `IconIndex` are not applied, and the Start menu does not read the files.
- No SQL views, transforms, patches, repair, feature selection or UI.
  Every component installs.
- ASCII names only; a registry value is at most 256 bytes
  ([Win32 Registry](Win32-Registry.md)).
- Concurrent installs and uninstalls of the same product are not serialised.
- Removing an empty registry key is two calls, "is it empty" and "delete", and
  the kernel's delete drops a key's values with it. A value another program
  writes into such a key between the two is lost. This needs a second program
  writing at that moment during an uninstall or rollback; a "delete only if
  empty" registry operation would close it.
- Without its cached package an installed product can be neither uninstalled
  nor installed again (1638). A deleted cache gives 1603, "the cached package
  cannot be read". A damaged one is read and then refused like any package:
  the uninstall returns that refusal's code (1620 for a file that is not a
  package, or one for another product) with "the cached package is not usable".
  `msiexec /x` with the original package does not help: it uses the cache too.
  The way out is to delete the product's `Uninstall` entry, files and registry
  values by hand.
- For files, "could not look" is today only "this process may not read files":
  the kernel's path lookup answers yes or no, so a disk read error during it
  still reads as "not found" (`StatPathForProcess`).
- A hostile package may take long to read: sizes and counts are bounded, but
  tables are searched row by row. `msiexec` is then busy, nothing else is.
- `NeverOverwrite` components are not skipped: an existing destination refuses
  the package (unless the component is also permanent).
- After an interrupted install, the next one keeps a permanent file that was cut
  short, and removes a file another program meanwhile put at a destination the
  first had not reached. The same happens when another program creates a
  destination during an install and the rollback cannot delete one of the
  package's own files: the uninstall the message asks for works from the cached
  package and removes the other program's file or value too.
- An uninstall asks to remove every directory the package names, also one that
  was there before. This has no effect yet, and `RemoveDirectory` only takes
  empty ones; what the install created must be recorded before it lands.
- PE32 (i386) programs have no `msi.dll`.
