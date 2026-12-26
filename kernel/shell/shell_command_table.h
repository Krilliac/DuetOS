#pragma once

// Canonical built-in command table of the kernel shell: one row per command
// Dispatch handles, carrying its help group, a synopsis (which starts with
// the command name), a one-line summary and optional extra usage lines.
// Single source of truth for `help`, `help <group>`, `help <cmd>`,
// `help -k WORD`, the `man` fallback, `which` / `type`, tab completion and
// the crash-trace "known command" check.
//
// A row missing a field fails the static_assert at the bottom;
// tools/test/test-shell-dispatch-commandset-contract.py fails when Dispatch
// handles a name without a row, or a row names a command Dispatch never
// handles. Row order is the tab-completion candidate order.
//
// Freestanding (util/types.h only), all data constexpr with static storage:
// no ownership, no thread affinity, safe to read from any context. Hosted
// tests include it directly (tests/host/test_shell_command_table.cpp).

#include "util/types.h"

namespace duetos::core::shell::internal
{

enum class ShellHelpGroup : u8
{
    Basics,
    Files,
    Text,
    Scripting,
    Procs,
    Introspect,
    Devices,
    Display,
    Network,
    Storage,
    Programs,
    KDebug,
    Security,
    Accounts,
    Runtime,
    Count,
};

struct ShellHelpGroupInfo
{
    ShellHelpGroup id;
    const char* name;  // what `help <group>` matches; never a command name
    const char* title; // section header
};

struct ShellCommandInfo
{
    const char* name;     // argv[0] Dispatch matches
    ShellHelpGroup group; // section `help` lists it under
    const char* synopsis; // starts with `name`, then the argument shape
    const char* summary;  // one line, all caps like the rest of the console
    const char* detail;   // nullptr, or extra usage lines separated by '\n'
};

// clang-format off
inline constexpr ShellHelpGroupInfo kShellHelpGroups[] = {
    {ShellHelpGroup::Basics,     "basics",     "BASICS"},
    {ShellHelpGroup::Files,      "files",      "FILES"},
    {ShellHelpGroup::Text,       "text",       "TEXT PROCESSING"},
    {ShellHelpGroup::Scripting,  "scripting",  "ENVIRONMENT / ALIASES / SCRIPTING"},
    {ShellHelpGroup::Procs,      "procs",      "PROCESSES / SCHEDULER"},
    {ShellHelpGroup::Introspect, "introspect", "CPU / MEMORY INTROSPECTION"},
    {ShellHelpGroup::Devices,    "devices",    "DEVICES / SENSORS / POWER STATE"},
    {ShellHelpGroup::Display,    "display",    "DISPLAY / GRAPHICS"},
    {ShellHelpGroup::Network,    "network",    "NETWORKING"},
    {ShellHelpGroup::Storage,    "storage",    "STORAGE / FAT32 / INSTALL / UPDATE"},
    {ShellHelpGroup::Programs,   "programs",   "EXECUTABLES / DOWNLOADS / ARCHIVES"},
    {ShellHelpGroup::KDebug,     "kdebug",     "KERNEL DEBUG / TRACING"},
    {ShellHelpGroup::Security,   "security",   "SECURITY / POLICY / RED TEAM"},
    {ShellHelpGroup::Accounts,   "accounts",   "ACCOUNTS / LOGIN / ELEVATION"},
    {ShellHelpGroup::Runtime,    "runtime",    "RUNTIME CONTROL / REBOOT / SHUTDOWN"},
};

inline constexpr ShellCommandInfo kCommandSet[] = {
    {"help", ShellHelpGroup::Basics, "help [GROUP|CMD|all|keys]", "GROUP INDEX; A GROUP'S COMMANDS; ONE COMMAND'S USAGE",
     "help -k WORD   LIST COMMANDS WHOSE NAME OR USAGE CONTAINS WORD"},
    {"about", ShellHelpGroup::Basics, "about", "ABOUT DUETOS", nullptr},
    {"version", ShellHelpGroup::Basics, "version", "DUETOS VERSION", nullptr},
    {"clear", ShellHelpGroup::Basics, "clear", "CLEAR THE CONSOLE", nullptr},
    {"console", ShellHelpGroup::Display, "console [show|hide]", "TOGGLE, SHOW OR HIDE THE SHELL CONSOLE", nullptr},
    {"panic-test", ShellHelpGroup::KDebug, "panic-test [MESSAGE]", "DELIBERATE KERNEL PANIC (CRASH-PATH TEST)", nullptr},
    {"uptime", ShellHelpGroup::Procs, "uptime", "WALL TIME, UPTIME, USERS, LOAD AVERAGES", nullptr},
    {"date", ShellHelpGroup::Basics, "date", "WALL TIME + DATE", nullptr},
    {"windows", ShellHelpGroup::Display, "windows", "LIST REGISTERED WINDOWS", nullptr},
    {"mode", ShellHelpGroup::Display, "mode", "SHOW CURRENT DISPLAY MODE", nullptr},
    {"ls", ShellHelpGroup::Files, "ls [PATH]", "LIST DIRECTORY CONTENTS", nullptr},
    {"cat", ShellHelpGroup::Files, "cat PATH", "PRINT FILE CONTENTS", nullptr},
    {"touch", ShellHelpGroup::Files, "touch PATH", "CREATE EMPTY /tmp FILE", nullptr},
    {"rm", ShellHelpGroup::Files, "rm PATH", "REMOVE /tmp FILE", nullptr},
    {"echo", ShellHelpGroup::Text, "echo WORD.. [> PATH | >> PATH]", "PRINT, OR WRITE / APPEND TO /tmp/<NAME>",
     "TAKES THE REST OF THE LINE (UP TO 32 WORDS); A QUOTED '>' IS TEXT"},
    {"cp", ShellHelpGroup::Files, "cp SRC DST", "COPY FILE INTO /tmp", nullptr},
    {"mv", ShellHelpGroup::Files, "mv SRC DST", "MOVE /tmp FILE", nullptr},
    {"wc", ShellHelpGroup::Text, "wc [-l|-w|-c] PATH..", "LINES / WORDS / BYTES", nullptr},
    {"head", ShellHelpGroup::Text, "head [-N] PATH", "FIRST N LINES (DEFAULT 5)", nullptr},
    {"tail", ShellHelpGroup::Text, "tail [-N] PATH", "LAST N LINES (DEFAULT 5)", nullptr},
    {"dmesg", ShellHelpGroup::KDebug, "dmesg [T|D|I|W|E|C]", "DUMP KERNEL LOG RING BY SEVERITY (C = CLEAR)", nullptr},
    {"stats", ShellHelpGroup::Procs, "stats", "SCHEDULER STATISTICS", nullptr},
    {"mem", ShellHelpGroup::Introspect, "mem", "PHYSICAL MEMORY USAGE", nullptr},
    {"history", ShellHelpGroup::Basics, "history", "LIST RECENT COMMANDS (!N RECALL, !! REPEAT)", nullptr},
    {"set", ShellHelpGroup::Scripting, "set NAME VALUE..", "SET ENV VARIABLE TO THE REST OF THE LINE",
     "set PS1 'duetos> '   QUOTES KEEP THE TRAILING BLANK; PS1 IS THE PROMPT"},
    {"unset", ShellHelpGroup::Scripting, "unset NAME", "REMOVE ENV VARIABLE", nullptr},
    {"env", ShellHelpGroup::Scripting, "env", "LIST ENV VARIABLES (USE $NAME IN ARGS)", nullptr},
    {"alias", ShellHelpGroup::Scripting, "alias [NAME [CMD..]]", "LIST ALL / SHOW ONE / CREATE AN ALIAS",
     "alias ll 'ls -l'        ONE QUOTED VALUE IS STORED AS IS\n"
     "alias g grep \"a b\"      SEVERAL WORDS KEEP THEIR QUOTING"},
    {"unalias", ShellHelpGroup::Scripting, "unalias NAME", "REMOVE ALIAS", nullptr},
    {"sysinfo", ShellHelpGroup::Basics, "sysinfo", "ONE-SHOT SYSTEM STATUS SUMMARY", nullptr},
    {"source", ShellHelpGroup::Scripting, "source PATH", "RUN EACH LINE OF PATH AS A COMMAND (IF / WHILE / FOR)", nullptr},
    {"man", ShellHelpGroup::Basics, "man NAME", "DETAILED PAGE FOR ONE COMMAND, OR ITS USAGE LINE", nullptr},
    {"grep", ShellHelpGroup::Text, "grep PATTERN PATH", "PRINT LINES OF PATH CONTAINING PATTERN", nullptr},
    {"find", ShellHelpGroup::Files, "find NAME", "LIST PATHS WHOSE LEAF CONTAINS NAME", nullptr},
    {"time", ShellHelpGroup::Scripting, "time CMD..", "MEASURE WALL TIME (10 MS RESOLUTION)", nullptr},
    {"which", ShellHelpGroup::Basics, "which CMD", "SHOW WHETHER CMD IS A BUILTIN OR ALIAS", nullptr},
    {"seq", ShellHelpGroup::Text, "seq N", "PRINT 1..N (CAPPED AT 200)", nullptr},
    {"sort", ShellHelpGroup::Text, "sort PATH", "SORT LINES ALPHABETICALLY", nullptr},
    {"uniq", ShellHelpGroup::Text, "uniq PATH", "SUPPRESS CONSECUTIVE DUPLICATE LINES", nullptr},
    {"cpuid", ShellHelpGroup::Introspect, "cpuid [LEAF]", "CPU VENDOR / FAMILY / FEATURES / BRAND", nullptr},
    {"cr", ShellHelpGroup::Introspect, "cr", "CONTROL REGISTERS CR0/CR2/CR3/CR4 (ADMIN)", nullptr},
    {"rflags", ShellHelpGroup::Introspect, "rflags", "CURRENT RFLAGS + DECODED BITS (ADMIN)", nullptr},
    {"tsc", ShellHelpGroup::Introspect, "tsc", "TIME-STAMP COUNTER (RDTSC)", nullptr},
    {"hpet", ShellHelpGroup::Introspect, "hpet", "HPET COUNTER + PERIOD", nullptr},
    {"ticks", ShellHelpGroup::Introspect, "ticks", "TIMER + SCHEDULER TICK COUNTERS", nullptr},
    {"msr", ShellHelpGroup::Introspect, "msr HEX-INDEX", "READ ONE MODEL-SPECIFIC REGISTER (ADMIN)", nullptr},
    {"lapic", ShellHelpGroup::Introspect, "lapic", "LOCAL APIC ID / VERSION / TIMER (ADMIN)", nullptr},
    {"smp", ShellHelpGroup::Introspect, "smp", "CPUS ONLINE", nullptr},
    {"lspci", ShellHelpGroup::Devices, "lspci", "LIST PCI DEVICES", nullptr},
    {"heap", ShellHelpGroup::Introspect, "heap [leaks [watch SECS]]", "KERNEL HEAP USAGE / LEAK SCAN (ADMIN)", nullptr},
    {"paging", ShellHelpGroup::Introspect, "paging", "PAGE TABLE + MAPPING STATS (ADMIN)", nullptr},
    {"fb", ShellHelpGroup::Display, "fb", "FRAMEBUFFER GEOMETRY (ADMIN)", nullptr},
    {"kbdstats", ShellHelpGroup::Devices, "kbdstats", "PS/2 KEYBOARD IRQ COUNTERS", nullptr},
    {"mousestats", ShellHelpGroup::Devices, "mousestats", "PS/2 MOUSE IRQ COUNTERS", nullptr},
    {"loglevel", ShellHelpGroup::KDebug, "loglevel [T|D|I|W|E|C]", "GET / SET KLOG THRESHOLD (ADMIN)", nullptr},
    {"logcolor", ShellHelpGroup::KDebug, "logcolor ON|OFF", "SERIAL LOG COLOUR", nullptr},
    {"logarea", ShellHelpGroup::KDebug, "logarea [NAME|ALL ON|OFF]", "LIST / TOGGLE PER-AREA LOGGING (ADMIN)", nullptr},
    {"kdbg", ShellHelpGroup::KDebug, "kdbg LIST | ON|OFF CHANNEL|ALL", "KERNEL DEBUG CHANNELS (ADMIN)",
     "kdbg MASK 0xHEX   SET THE WHOLE CHANNEL MASK"},
    {"getenv", ShellHelpGroup::Scripting, "getenv NAME", "READ ONE ENV VARIABLE", nullptr},
    {"yield", ShellHelpGroup::Procs, "yield", "FORCE A SCHEDULER YIELD", nullptr},
    {"reboot", ShellHelpGroup::Runtime, "reboot", "RESET THE MACHINE, NO CONFIRM", nullptr},
    {"halt", ShellHelpGroup::Runtime, "halt", "STOP THE CPU, NO CONFIRM (ADMIN)", nullptr},
    {"uname", ShellHelpGroup::Basics, "uname [-a]", "KERNEL IDENTITY (-a VERBOSE)", nullptr},
    {"whoami", ShellHelpGroup::Accounts, "whoami", "EFFECTIVE USER", nullptr},
    {"hostname", ShellHelpGroup::Basics, "hostname", "HOST NAME (OR $HOSTNAME)", nullptr},
    {"pwd", ShellHelpGroup::Files, "pwd", "CURRENT DIRECTORY (ALWAYS /)", nullptr},
    {"true", ShellHelpGroup::Scripting, "true", "NO-OP, $? = 0", nullptr},
    {"false", ShellHelpGroup::Scripting, "false", "NO-OP, $? = 1", nullptr},
    {"mount", ShellHelpGroup::Storage, "mount [-t TYPE [-o OPTS] SRC MOUNTPOINT ..]", "LIST FS MOUNTS, OR ATTACH ONE (ADMIN)",
     "mount -t fat32|vfat|exfat [-o ro] BLOCK-HANDLE MOUNTPOINT\n"
     "mount -t nfs [-o ro|rw] A.B.C.D:EXPORT MOUNTPOINT\n"
     "mount -t smb2 [-o ro|rw] //[DOMAIN;]USER@A.B.C.D/SHARE MOUNTPOINT\n"
     "      PASSWORD          (MASKED, NOT IN HISTORY)\n"
     "mount -u MOUNTPOINT   DETACH"},
    {"quota", ShellHelpGroup::Storage, "quota [on|off MOUNT | set MOUNT UID ..]", "DISK QUOTAS PER UID (ADMIN TO CHANGE)",
     "quota                 REPORT LIMITS AND USAGE (BLOCKS ARE 4 KIB)\n"
     "quota on MOUNT        ENABLE ON A FAT32 OR RAMVOL MOUNT\n"
     "quota off MOUNT       DISABLE\n"
     "quota set MOUNT UID SOFT-KIB HARD-KIB [SOFT-FILES HARD-FILES]\n"
     "      0 = NO LIMIT\n"
     "UID 0 = SYSTEM SERVICES, 65534 = USER PROGRAMS (THEY SEE NO MOUNT TODAY)\n"
     "NOT PER ACCOUNT; DESKTOP APPS AND THE SHELL ARE NOT LIMITED"},
    {"lsmod", ShellHelpGroup::Introspect, "lsmod", "LIST ACTIVE KERNEL SUBSYSTEMS", nullptr},
    {"lsblk", ShellHelpGroup::Storage, "lsblk", "LIST REGISTERED BLOCK DEVICES", nullptr},
    {"lsgpt", ShellHelpGroup::Storage, "lsgpt", "LIST PARTITIONS FROM GPT-PROBED DISKS", nullptr},
    {"free", ShellHelpGroup::Introspect, "free", "MEMORY USAGE (PHYS + HEAP)", nullptr},
    {"ps", ShellHelpGroup::Procs, "ps", "LIST EVERY SCHEDULER TASK", nullptr},
    {"spawn", ShellHelpGroup::Procs, "spawn KIND", "LAUNCH A RING-3 TASK (hello/sandbox/jail/...) (ADMIN)", nullptr},
    {"readelf", ShellHelpGroup::Programs, "readelf PATH", "PARSE AN ELF64 HEADER + PROGRAM HEADERS", nullptr},
    {"hexdump", ShellHelpGroup::Text, "hexdump PATH", "16-BYTE ROWS OF HEX + ASCII", nullptr},
    {"stat", ShellHelpGroup::Files, "stat PATH", "FILE / DIR METADATA", nullptr},
    {"basename", ShellHelpGroup::Files, "basename PATH", "STRIP LEADING DIRS", nullptr},
    {"dirname", ShellHelpGroup::Files, "dirname PATH", "STRIP TRAILING COMPONENT", nullptr},
    {"cal", ShellHelpGroup::Basics, "cal", "CURRENT MONTH CALENDAR", nullptr},
    {"sleep", ShellHelpGroup::Scripting, "sleep SECONDS", "PAUSE FOR N SECONDS (^C ABORTS)", nullptr},
    {"reset", ShellHelpGroup::Basics, "reset", "CLEAR + REPRINT MOTD", nullptr},
    {"tac", ShellHelpGroup::Text, "tac PATH", "PRINT LINES IN REVERSE ORDER", nullptr},
    {"nl", ShellHelpGroup::Text, "nl PATH", "NUMBER LINES", nullptr},
    {"rev", ShellHelpGroup::Text, "rev PATH", "REVERSE EACH LINE'S CHARACTERS", nullptr},
    {"expr", ShellHelpGroup::Scripting, "expr A OP B", "INTEGER ARITHMETIC (+ - * / %)", nullptr},
    {"color", ShellHelpGroup::Display, "color FG_HEX [BG_HEX]", "SET SHELL CONSOLE PALETTE", nullptr},
    {"rand", ShellHelpGroup::Runtime, "rand [N]", "N RANDOM 64-BIT HEX VALUES FROM THE ENTROPY POOL",
     "rand -s        ENTROPY-POOL STATS + CURRENT TIER\n"
     "rand -hex N    N HEX BYTES ON ONE LINE"},
    {"flushtlb", ShellHelpGroup::Introspect, "flushtlb", "RELOAD CR3, FLUSH NON-GLOBAL TLB (ADMIN)", nullptr},
    {"checksum", ShellHelpGroup::Text, "checksum PATH", "FNV1A-32 HASH OF FILE CONTENT", nullptr},
    {"repeat", ShellHelpGroup::Scripting, "repeat N CMD..", "RUN CMD N TIMES (CAP 100, ^C ABORTS)", nullptr},
    {"kill", ShellHelpGroup::Procs, "kill TID", "TERMINATE A TASK BY ID; `ps` LISTS TIDS (ADMIN)", nullptr},
    {"exec", ShellHelpGroup::Programs, "exec PATH", "DRY-RUN ELF64 LOAD PLAN (ADMIN)", nullptr},
    {"unzip", ShellHelpGroup::Programs, "unzip ARCHIVE [-l]", "EXTRACT A ZIP ARCHIVE (-l LISTS ONLY) (ADMIN)", nullptr},
    {"wget", ShellHelpGroup::Programs, "wget [-O DEST] URL", "HTTP DOWNLOAD OF URL TO A FILE (ADMIN)", nullptr},
    {"curl", ShellHelpGroup::Programs, "curl [-O DEST] URL", "ALIAS OF WGET", nullptr},
    {"sha256sum", ShellHelpGroup::Programs, "sha256sum PATH", "SHA-256 DIGEST OF A FILE", nullptr},
    {"shasum", ShellHelpGroup::Programs, "shasum PATH", "ALIAS OF SHA256SUM", nullptr},
    {"base64", ShellHelpGroup::Text, "base64 [-d] SRC [DST]", "BASE64 ENCODE (-d DECODE) A FILE", nullptr},
    {"xxd", ShellHelpGroup::Text, "xxd PATH", "HEX + ASCII DUMP OF A FILE", nullptr},
    {"tr", ShellHelpGroup::Text, "tr FROM TO SRC", "TRANSLATE BYTES OF A FILE (SETS MUST MATCH LENGTH)",
     "tr -d SET SRC    DELETE BYTES IN SET\n"
     "tr -s CHAR SRC   SQUEEZE RUNS OF CHAR TO ONE"},
    {"dd", ShellHelpGroup::Storage, "dd if=SRC [of=DST] [bs=N] [skip=N] [count=N]", "COPY BLOCKS OF A FILE", nullptr},
    {"crc32", ShellHelpGroup::Text, "crc32 PATH..", "CRC-32 OF EACH FILE", nullptr},
    {"cmp", ShellHelpGroup::Files, "cmp [-s] FILE1 FILE2", "COMPARE TWO FILES BYTE BY BYTE (-s SILENT)", nullptr},
    {"tee", ShellHelpGroup::Text, "tee [-a] SRC DST", "PRINT SRC AND WRITE IT TO DST", nullptr},
    {"metrics", ShellHelpGroup::Introspect, "metrics", "LOG RESOURCE SNAPSHOT (HEAP / FRAMES / TASKS)", nullptr},
    {"trace", ShellHelpGroup::KDebug, "trace [ON|OFF]", "TOGGLE TRACE THRESHOLD + SHOW IN-FLIGHT SCOPES (ADMIN)", nullptr},
    {"read", ShellHelpGroup::Storage, "read HANDLE LBA [COUNT]", "HEXDUMP SECTORS OF A BLOCK DEVICE (ADMIN)", nullptr},
    {"guard", ShellHelpGroup::Security, "guard [ON|ADVISORY|ENFORCE|OFF|TEST|EXCEPT]", "SECURITY GUARD STATUS / MODE",
     "guard except [LIST | ADD SHA256 | DEL INDEX]   IMAGE-HASH EXCEPTIONS"},
    {"top", ShellHelpGroup::Procs, "top", "PER-TASK CPU% + SYSTEM IDLE FRACTION", nullptr},
    {"resmon", ShellHelpGroup::Procs, "resmon", "CPU + MEM + BOX UTILISATION (ONE SNAPSHOT)", nullptr},
    {"fatcat", ShellHelpGroup::Storage, "fatcat [VOL] NAME", "READ FILE FROM FAT32 VOLUME TO CONSOLE", nullptr},
    {"fatls", ShellHelpGroup::Storage, "fatls [VOL]", "LIST ROOT DIR OF FAT32 VOLUME (DEFAULT VOL 0)", nullptr},
    {"fatwrite", ShellHelpGroup::Storage, "fatwrite PATH OFFSET BYTES..", "OVERWRITE FILE BYTES IN PLACE (ADMIN)", nullptr},
    {"fatappend", ShellHelpGroup::Storage, "fatappend NAME BYTES..", "APPEND BYTES TO A ROOT-DIR FILE (ADMIN)", nullptr},
    {"fatnew", ShellHelpGroup::Storage, "fatnew NAME [BYTES..]", "CREATE A FAT32 FILE IN ROOT, 8.3 NAME (ADMIN)", nullptr},
    {"fatrm", ShellHelpGroup::Storage, "fatrm NAME", "DELETE A FAT32 FILE FROM ROOT (ADMIN)", nullptr},
    {"fattrunc", ShellHelpGroup::Storage, "fattrunc NAME NEW_SIZE", "SHRINK OR ZERO-GROW A FILE (ADMIN)", nullptr},
    {"fatmkdir", ShellHelpGroup::Storage, "fatmkdir PATH", "CREATE A NEW DIRECTORY (ADMIN)", nullptr},
    {"fatrmdir", ShellHelpGroup::Storage, "fatrmdir PATH", "REMOVE AN EMPTY DIRECTORY (ADMIN)", nullptr},
    {"fstrim", ShellHelpGroup::Storage, "fstrim VOLUME-INDEX", "DISCARD (TRIM) FREE CLUSTERS OF A VOLUME", nullptr},
    {"slotinfo", ShellHelpGroup::Storage, "slotinfo", "CURRENT A/B BOOT SLOT STATE", nullptr},
    {"bootslot", ShellHelpGroup::Storage, "bootslot install A|B KERNEL-PATH | rollback | force-fail", "ADMINISTER THE A/B BOOT SLOTS (ADMIN)", nullptr},
    {"linuxexec", ShellHelpGroup::Programs, "linuxexec PATH [ARGS..]", "RUN AN ELF FROM FAT32 AS A LINUX-ABI PROCESS (ADMIN)", nullptr},
    {"peexec", ShellHelpGroup::Programs, "peexec PATH [ARGS..]", "RUN A PE/.EXE FROM FAT32 AS A WIN32 PROCESS (ADMIN)", nullptr},
    {"translate", ShellHelpGroup::Programs, "translate", "ABI TRANSLATION-UNIT HIT TABLE", nullptr},
    {"smbios", ShellHelpGroup::Devices, "smbios", "BIOS / SYSTEM / CHASSIS INFO", nullptr},
    {"power", ShellHelpGroup::Devices, "power", "AC / BATTERY / THERMAL SNAPSHOT", nullptr},
    {"battery", ShellHelpGroup::Devices, "battery", "ALIAS OF POWER", nullptr},
    {"brightness", ShellHelpGroup::Display, "brightness [GET|SET N|UP|DOWN|LEVELS|STATUS]", "DISPLAY BACKLIGHT",
     "brightness devices                       BACKLIGHT PROVIDERS\n"
     "brightness policy [AUTO|NONE|VIDEO|NATIVE|APPLE_GMUX]\n"
     "brightness acpi [SET RAW]   RAW ACPI _BCL/_BQC VIEW, DIRECT _BCM WRITE"},
    {"thermal", ShellHelpGroup::Devices, "thermal", "RE-READ MSR THERMAL SENSORS", nullptr},
    {"temp", ShellHelpGroup::Devices, "temp", "ALIAS OF THERMAL", nullptr},
    {"hw", ShellHelpGroup::Devices, "hw [status|activate|capture]", "HARDWARE SUMMARY / NIC ACTIVATION / SERIAL CAPTURE (ADMIN)", nullptr},
    {"hardware", ShellHelpGroup::Devices, "hardware [status|activate|capture]", "ALIAS OF HW", nullptr},
    {"gpu", ShellHelpGroup::Display, "gpu", "LIST DISCOVERED GPUS (ADMIN)", nullptr},
    {"lsgpu", ShellHelpGroup::Display, "lsgpu", "ALIAS OF GPU", nullptr},
    {"gfx", ShellHelpGroup::Display, "gfx [stats|recompose [N]|reset]", "RENDER STATISTICS (gfx AND gfx reset NEED ADMIN)",
     "gfx stats           FRAME COUNTERS AND ui-ticker PASSES\n"
     "gfx recompose [N]   COMPOSE THE UNCHANGED SCREEN N TIMES (1..16)\n"
     "gfx reset           CLEAR THE COUNTERS"},
    {"nic", ShellHelpGroup::Network, "nic", "LIST NICS + MAC + LINK", nullptr},
    {"lsnic", ShellHelpGroup::Network, "lsnic", "ALIAS OF NIC", nullptr},
    {"ip", ShellHelpGroup::Network, "ip", "ALIAS OF NIC", nullptr},
    {"arp", ShellHelpGroup::Network, "arp", "ARP CACHE + STATS", nullptr},
    {"ipv4", ShellHelpGroup::Network, "ipv4", "IPV4 RX COUNTERS", nullptr},
    {"ipv6", ShellHelpGroup::Network, "ipv6 [status|ndp]", "IPV6 LINK-LOCAL / NDP CACHE & WIRE DEMUX STATS", nullptr},
    {"ndp", ShellHelpGroup::Network, "ndp [status|ndp]", "ALIAS OF IPV6", nullptr},
    {"nfs", ShellHelpGroup::Network, "nfs status | probe IPV4", "NFSv3 / MOUNT v3 CLIENT STATUS & RPC PROBE", nullptr},
    {"print", ShellHelpGroup::Network, "print status|jobs", "IPP / USB PRINT SPOOLER QUEUE", nullptr},
    {"spooler", ShellHelpGroup::Network, "spooler status|jobs", "ALIAS OF PRINT", nullptr},
    {"pkg", ShellHelpGroup::Programs, "pkg list | info|verify|pin|unpin NAME", "PACKAGE STORE (CHANGES NEED ADMIN + CAP PkgInstall)",
     "pkg remove NAME [--cascade]    pkg demo-seed\npkg install SRC SHA256 DEST | verify-file PATH SHA256"},
    {"wg", ShellHelpGroup::Network, "wg status | new PORT | up IF | down | del IF", "WIREGUARD TUNNEL (CHANGES NEED ADMIN; OFF UNTIL `wg up`)",
     "wg peer IF PUBKEY64HEX IPV4 PORT CIDR | wg unblock"},
    {"resolver", ShellHelpGroup::Network, "resolver status | lookup NAME | cache | flush | mdns on|off",
     "NAME RESOLUTION POLICY (CHANGES NEED ADMIN)",
     "resolver mdns respond on [LABEL]|off\nresolver doh|doq on IPV4 HOST [PORT] [fallback] | off"},
    {"rdp", ShellHelpGroup::Network, "rdp status | init W H | bind SID", "RDP SESSION CONTROL (CHANGES NEED ADMIN)",
     "rdp lock | unlock [SID] | close\nrdp listen start [PORT] [--external] | listen stop"},
    {"checkpoint", ShellHelpGroup::Procs, "checkpoint list | save PID PATH", "PROCESS CHECKPOINTS (help LISTS ALL FORMS)",
     "checkpoint verify|remove SLOT_ID"},
    {"livepatch", ShellHelpGroup::KDebug, "livepatch status|selftest", "SIGNED KERNEL LIVEPATCHES", nullptr},
    {"uuid", ShellHelpGroup::Runtime, "uuid [N]", "GENERATE N V4 UUIDS FROM THE ENTROPY POOL (CAP 20)", nullptr},
    {"uuidgen", ShellHelpGroup::Runtime, "uuidgen [N]", "ALIAS OF UUID", nullptr},
    {"health", ShellHelpGroup::KDebug, "health", "RUN RUNTIME INVARIANT SCAN (HEAP/FRAMES/SCHED/CRX)", nullptr},
    {"checkup", ShellHelpGroup::KDebug, "checkup", "ALIAS OF HEALTH", nullptr},
    {"attacksim", ShellHelpGroup::Security, "attacksim", "RED-TEAM ATTACK SUITE (IDT/GDT/LSTAR/CANARY/LBA0) (ADMIN)", nullptr},
    {"redteam", ShellHelpGroup::Security, "redteam", "ALIAS OF ATTACKSIM", nullptr},
    {"memdump", ShellHelpGroup::KDebug, "memdump HEX-ADDR [LEN-BYTES]", "HEX+ASCII DUMP OF KERNEL MEMORY -> SERIAL (ADMIN)", nullptr},
    {"leakcheck", ShellHelpGroup::KDebug, "leakcheck [class NAME | pid N | CLASS]", "UNIFIED RESOURCE LEAK SCAN (ADMIN)", nullptr},
    {"ifconfig", ShellHelpGroup::Network, "ifconfig", "PER-IFACE: LINK / MAC / IP / GATEWAY / DNS / LEASE", nullptr},
    {"netinfo", ShellHelpGroup::Network, "netinfo", "ALIAS OF IFCONFIG", nullptr},
    {"dhcp", ShellHelpGroup::Network, "dhcp [renew]", "SHOW LEASE; renew SENDS A FRESH DISCOVER (ADMIN)", nullptr},
    {"route", ShellHelpGroup::Network, "route [-v]", "DEFAULT GATEWAY + DNS (-v ALSO DUMPS GATEWAY ARP)", nullptr},
    {"netscan", ShellHelpGroup::Network, "netscan", "LIST WIRELESS + WIRED NETWORKS WE COULD CONNECT TO", nullptr},
    {"wifi", ShellHelpGroup::Network, "wifi [status|scan|disconnect|activate|capture]", "WI-FI STATUS / SCAN / CONNECT (ADMIN)",
     "wifi connect SSID [PSK]   THE PSK IS MASKED AND KEPT OUT OF HISTORY\n"
     "wifi diag [N|clear]       DIAGNOSTIC RING"},
    {"firewall", ShellHelpGroup::Network, "firewall [list|stats|log|conntrack]", "PACKET FILTER RULES (CAP NetAdmin)",
     "firewall add IN|OUT ANY|TCP|UDP|ICMP SRC/MASK DST/MASK SPORT DPORT\n"
     "             ALLOW|DENY   (SPORT / DPORT: PORT, RANGE OR ANY)\n"
     "firewall del|toggle IDX     firewall default IN|OUT ALLOW|DENY\n"
     "firewall except [SEQ | add DIR:PROTO:ADDR/MASK:PORT]"},
    {"fwpolicy", ShellHelpGroup::Network, "fwpolicy [status|open-only|open-then-vendor|vendor-only]",
     "FIRMWARE SOURCE POLICY (CAP NetAdmin)", nullptr},
    {"fwtrace", ShellHelpGroup::KDebug, "fwtrace [show N | clear]", "FIRMWARE-LOADER TRACE RING", nullptr},
    {"crtrace", ShellHelpGroup::KDebug, "crtrace [show N | stats | clear]", "CLEANROOM TRACE RING (ADMIN)",
     "crtrace mark SUBSYS EVENT [A [B [C]]]   RECORD ONE ENTRY"},
    {"crprobe", ShellHelpGroup::KDebug, "crprobe", "FIRE THE WIFI + FW-LOADER TRACE DISPATCH POINTS (ADMIN)", nullptr},
    {"net", ShellHelpGroup::Network, "net up|status|test|ipv6|nfs|print", "BRING UP / STATUS / END-TO-END SMOKE (ADMIN)", nullptr},
    {"usbnet", ShellHelpGroup::Network, "usbnet [probe|status]", "USB-ETHERNET (CDC-ECM / RNDIS) PROBE & STATUS", nullptr},
    {"instr", ShellHelpGroup::KDebug, "instr HEX-ADDR [LEN-BYTES]", "INSTRUCTION-BYTE DUMP AT ADDRESS -> SERIAL (ADMIN)", nullptr},
    {"dumpstate", ShellHelpGroup::KDebug, "dumpstate", "SNAPSHOT EVERY KERNEL SUBSYSTEM -> SERIAL (ADMIN)", nullptr},
    {"bp", ShellHelpGroup::KDebug, "bp LIST | SET|HW [--SUSPEND] HEX-ADDR ..", "KERNEL BREAKPOINTS, SOFTWARE + HARDWARE (ADMIN)",
     "bp CLEAR ID | TEST | WATCH | TRIPWIRE | STOPPED | REGS ID\n"
     "bp ALONE LISTS EVERY FORM"},
    {"breakpoint", ShellHelpGroup::KDebug, "breakpoint LIST | SET|HW [--SUSPEND] HEX-ADDR ..", "ALIAS OF BP", nullptr},
    {"login", ShellHelpGroup::Accounts, "login USER PASSWORD", "LOG IN NON-INTERACTIVELY", nullptr},
    {"logout", ShellHelpGroup::Accounts, "logout", "CLOSE YOUR PROGRAMS, END SESSION", nullptr},
    {"passwd", ShellHelpGroup::Accounts, "passwd OLD_PW NEW_PW", "CHANGE OWN PASSWORD",
     "passwd USER NEW_PW --force   ADMIN FORCE-RESET"},
    {"useradd", ShellHelpGroup::Accounts, "useradd NAME PASSWORD [ROLE]", "CREATE ACCOUNT (ADMIN ONLY)", nullptr},
    {"userdel", ShellHelpGroup::Accounts, "userdel NAME", "DELETE ACCOUNT (ADMIN ONLY)", nullptr},
    {"users", ShellHelpGroup::Accounts, "users", "LIST ACCOUNTS (* = CURRENT SESSION)", nullptr},
    {"who", ShellHelpGroup::Accounts, "who", "ALIAS OF USERS", nullptr},
    {"su", ShellHelpGroup::Accounts, "su USER PASSWORD", "SWITCH SESSION TO ANOTHER USER", nullptr},
    {"idlelock", ShellHelpGroup::Accounts, "idlelock [show | set SECONDS | off]", "IDLE AUTO-LOCK TIMEOUT", nullptr},
    {"hwmon", ShellHelpGroup::Devices, "hwmon", "UNIFIED SENSORS VIEW (SMBIOS + THERMAL + POWER + FANS)", nullptr},
    {"vbe", ShellHelpGroup::Display, "vbe [WIDTH HEIGHT [32]]", "QUERY / SET DISPLAY MODE + RELAYOUT (ADMIN)", nullptr},
    {"ping", ShellHelpGroup::Network, "ping IPV4", "ICMP ECHO REQUEST + WAIT 1S FOR REPLY", nullptr},
    {"nslookup", ShellHelpGroup::Network, "nslookup NAME [RESOLVER_IP]", "DNS A-RECORD LOOKUP", nullptr},
    {"ntp", ShellHelpGroup::Network, "ntp [IPV4]", "NTP QUERY (DEFAULT 216.239.35.0)", nullptr},
    {"http", ShellHelpGroup::Network, "http IPV4 [PORT [PATH]]", "TCP CONNECT + GET AND PRINT 16 LINES", nullptr},
    {"shutdown", ShellHelpGroup::Runtime, "shutdown", "ACPI SOFT-OFF VIA _S5; HALT ON FALLBACK", nullptr},
    {"poweroff", ShellHelpGroup::Runtime, "poweroff", "ALIAS OF SHUTDOWN", nullptr},
    {"beep", ShellHelpGroup::Devices, "beep [HZ [MS]]", "PC SPEAKER TONE (DEFAULT 1000 HZ, 200 MS)", nullptr},
    {"narrator", ShellHelpGroup::Devices, "narrator [on|off|test|rate N|volume N]", "SCREEN READER SPEECH AND CAPTIONS",
     "rate 50..300 (PERCENT)    volume 0..100 (0 = CAPTIONS ONLY)"},
    {"inspect", ShellHelpGroup::KDebug, "inspect syscalls|opcodes|arm ..", "RE / TRIAGE UMBRELLA -> SERIAL (ADMIN)",
     "inspect syscalls KERNEL|CAPS|PATH    inspect opcodes PATH\n"
     "inspect arm ON|OFF|STATUS\n"
     "inspect lockdep|cap-audit|domains|zones|threads|tracer-stats|gdb|rcu\n"
     "inspect uptime|counters"},
    {"theme", ShellHelpGroup::Display, "theme [NAME|list|next]", "SHOW / SWITCH / CYCLE DESKTOP THEME", nullptr},
    {"tactility", ShellHelpGroup::Display, "tactility [on|off|default]", "SHOW / FORCE UI TACTILITY (default = THEME'S)", nullptr},
    {"addr2sym", ShellHelpGroup::KDebug, "addr2sym HEX-ADDR", "RESOLVE A KERNEL VA TO FN+OFFSET (FILE:LINE) (ADMIN)", nullptr},
    {"cap-audit", ShellHelpGroup::Security, "cap-audit mode OFF|SAMPLE|FULL", "CAPABILITY-CHECK AUDIT MODE (ADMIN)", nullptr},
    {"monitor", ShellHelpGroup::Display, "monitor [demo | parse HEX | cea HEX | cvt W H R]", "EDID / CEA-861 DECODE + CVT TIMINGS (ADMIN)", nullptr},
    {"secevents", ShellHelpGroup::Security, "secevents [COUNT] [kind=NAME]", "RECENT SECURITY EVENTS (DEFAULT 32) (ADMIN)", nullptr},
    {"events", ShellHelpGroup::Security, "events [COUNT] [kind=NAME]", "ALIAS OF SECEVENTS", nullptr},
    {"policy", ShellHelpGroup::Security, "policy [show | set PROFILE | diff PROFILE]", "SECURITY POLICY PROFILE",
     "PROFILES: default lab production forensic"},
    {"purple", ShellHelpGroup::Security, "purple", "RUN THE PURPLE-TEAM ATTACK + DETECTION SUITE (ADMIN)", nullptr},
    {"purpleteam", ShellHelpGroup::Security, "purpleteam", "ALIAS OF PURPLE", nullptr},
    {"mkdir", ShellHelpGroup::Files, "mkdir PATH", "CREATE DIRECTORY (/fat ONLY)", nullptr},
    {"rmdir", ShellHelpGroup::Files, "rmdir PATH", "REMOVE DIRECTORY (/fat ONLY)", nullptr},
    {"truncate", ShellHelpGroup::Files, "truncate /tmp/NAME SIZE", "RESIZE A /tmp FILE (ZERO-FILLS ON GROW)", nullptr},
    {"realpath", ShellHelpGroup::Files, "realpath PATH", "CANONICALISE PATH (RESOLVE . AND ..)", nullptr},
    {"id", ShellHelpGroup::Accounts, "id", "CURRENT USER + ROLE", nullptr},
    {"groups", ShellHelpGroup::Accounts, "groups", "ACTIVE ROLE", nullptr},
    {"nproc", ShellHelpGroup::Introspect, "nproc", "ONLINE CPU COUNT", nullptr},
    {"arch", ShellHelpGroup::Basics, "arch", "ARCHITECTURE TAG (x86_64)", nullptr},
    {"tty", ShellHelpGroup::Basics, "tty", "CONSOLE DEVICE NAME", nullptr},
    {"type", ShellHelpGroup::Basics, "type NAME", "IS NAME A BUILTIN OR ALIAS? ($? = 1 WHEN NEITHER)", nullptr},
    {"printenv", ShellHelpGroup::Scripting, "printenv [NAME]", "DUMP ENV (OR ONE VAR'S VALUE)", nullptr},
    {"df", ShellHelpGroup::Storage, "df", "FILESYSTEM USAGE (TMPFS / RAMFS / BLOCKDEVS)", nullptr},
    {"du", ShellHelpGroup::Files, "du PATH", "FILE SIZE IN BYTES", nullptr},
    {"loadavg", ShellHelpGroup::Procs, "loadavg", "LOAD AVERAGES + TASK COUNTS (TOTAL / READY / CPUS)", nullptr},
    {"clearhist", ShellHelpGroup::Basics, "clearhist", "WIPE COMMAND HISTORY RING", nullptr},
    {"pause", ShellHelpGroup::Scripting, "pause", "BLOCK UNTIL CTRL+C", nullptr},
    {"yes", ShellHelpGroup::Text, "yes [STR]", "PRINT STR REPEATEDLY (CAP 100, ^C ABORTS)", nullptr},
    {"sync", ShellHelpGroup::Storage, "sync", "FLUSH FS BUFFERS (NO-OP IN V0)", nullptr},
    {"port", ShellHelpGroup::KDebug, "port R PORT | W PORT VALUE", "READ / WRITE ONE BYTE OF AN I/O PORT (ADMIN)", nullptr},
    {"assert", ShellHelpGroup::Scripting, "assert CMD [ARGS..]", "RUN CMD; PASS IF $? = 0, ELSE PRINT FAIL", nullptr},
    {"watch", ShellHelpGroup::Scripting, "watch SECONDS CMD [ARGS..]", "RE-RUN CMD EVERY SECONDS (^C ABORTS)", nullptr},
    {"script", ShellHelpGroup::Scripting, "script /tmp/NAME CMD [ARGS..]", "RUN CMD WITH OUTPUT CAPTURED TO /tmp/NAME", nullptr},
    {"exit", ShellHelpGroup::Scripting, "exit [N]", "SHORT-CIRCUIT THE ENCLOSING SCRIPT (CODE N, DEFAULT 0)",
     "$?   EXIT CODE OF THE LAST DISPATCHED COMMAND"},
    {"mkfs", ShellHelpGroup::Storage, "mkfs HANDLE-HEX ERASE", "LAY DOWN A FRESH FAT32 VOLUME; DESTRUCTIVE (ADMIN)", nullptr},
    {"mkfs.duetfs", ShellHelpGroup::Storage, "mkfs.duetfs HANDLE-HEX ERASE", "LAY DOWN A FRESH DUETFS IMAGE; DESTRUCTIVE (ADMIN)", nullptr},
    {"install", ShellHelpGroup::Storage, "install [DISK] [INSTALL] [flags]", "INSTALL DUETOS ON A DISK; ASKS WHICH ONE (ADMIN)",
     "install                LIST DISKS, CHOOSE ONE, CONFIRM WITH ERASE NAME\n"
     "install DISK INSTALL   NO QUESTIONS, FOR SCRIPTS (NAME OR HEX HANDLE)\n"
     "--replace              ERASE A DISK WHOSE VOLUMES ARE IN USE\n"
     "--replace-media        ERASE THE DUETOS INSTALL STICK ITSELF\n"
     "--duetfs               DUETFS SYSTEM PARTITION INSTEAD OF FAT32\n"
     "--layout-only          PARTITIONS ONLY IF THIS BUILD HAS NO KERNEL"},
    {"lastdump", ShellHelpGroup::KDebug, "lastdump", "STATUS OF THE LAST-BUILT MINIDUMP", nullptr},
    {"loadtest", ShellHelpGroup::KDebug, "loadtest [status | spin|cpu|mem ..]", "STRESS CPU/HEAP TO TEST STABILITY (help LISTS FORMS)", nullptr},
    {"stress", ShellHelpGroup::KDebug, "stress [status | spin|cpu|mem ..]", "ALIAS OF LOADTEST", nullptr},
    {"bench", ShellHelpGroup::KDebug, "bench kmalloc|kmalloc-scan|mutex|syscall|wakeup|rand|blend|all [ITERS]", "KERNEL MICRO-BENCHMARKS",
     "bench sched [SECS] | tcp IP PORT [PATH] | aesgcm [KIB]\nbench disk [HANDLE [MIB]]"},
    {"dbg", ShellHelpGroup::KDebug, "dbg ps|mem|dis|bp|regs|watch|scan|sysinfo|syms|threads ..", "IN-KERNEL DEBUGGER (ADMIN)", nullptr},
    {"dfix", ShellHelpGroup::KDebug, "dfix list [N] [--all] [--detector=NAME]", "FIX JOURNAL: TAIL THE LAST N RECORDS",
     "dfix show SEQ | stats | mark-done SEQ | flush"},
    {"dintro", ShellHelpGroup::KDebug, "dintro stats|list", "CROSS-BOOT FIX-JOURNAL DIFF", nullptr},
    {"selfthink", ShellHelpGroup::KDebug, "selfthink [causality [N]|baselines|feedback|why|prev ..]", "CROSS-SUBSYSTEM SELF-PORTRAIT & CAUSAL CHAIN", nullptr},
    {"drshd", ShellHelpGroup::Network, "drshd [status | start [PORT] [--external] | stop | unlock]", "REMOTE SHELL DAEMON CONTROL",
     "drshd passwd PASSWORD   SET THE REMOTE-SHELL KEY (MASKED, UNLOGGED)"},
    {"pe-triage", ShellHelpGroup::Programs, "pe-triage [PID]", "WIN32 PE PROCESS TRIAGE REPORT", nullptr},
    {"caplog", ShellHelpGroup::Security, "caplog [COUNT]", "RECENT CAPABILITY-CHECK LOG ENTRIES", nullptr},
    {"live-update", ShellHelpGroup::KDebug, "live-update status|version|reload PATH|reload-all ..", "LIVE UPDATE / KERNEL PATCHING (ADMIN)",
     "live-update help   LISTS EVERY FORM (kernel-patch, kernel-revert, ..)"},
    {"fault-inject", ShellHelpGroup::KDebug, "fault-inject NULL-DEREF|PANIC|OOM-SLAB|MCE", "DELIBERATE KERNEL FAULTS (CAP Diag)", nullptr},
    {"suspend", ShellHelpGroup::Procs, "suspend TID", "SUSPEND A TASK (ADMIN)", nullptr},
    {"resume", ShellHelpGroup::Procs, "resume TID", "RESUME A SUSPENDED TASK (ADMIN)", nullptr},
    {"affinity", ShellHelpGroup::Procs, "affinity TID CPU", "PIN A TASK TO ONE CPU (ADMIN)", nullptr},
    {"vtop", ShellHelpGroup::Introspect, "vtop VADDR", "TRANSLATE A VIRTUAL ADDRESS (DECIMAL OR 0x-HEX) (ADMIN)", nullptr},
    {"logclock", ShellHelpGroup::KDebug, "logclock ON|OFF", "LOG WALL-CLOCK PREFIX", nullptr},
    {"dpms", ShellHelpGroup::Display, "dpms ON|STANDBY|SUSPEND|OFF", "DISPLAY POWER STATE (ADMIN)", nullptr},
    {"wrmsr", ShellHelpGroup::Introspect, "wrmsr HEX-INDEX HEX-VALUE FORCE", "WRITE ONE MODEL-SPECIFIC REGISTER (ADMIN)", nullptr},
    {"io", ShellHelpGroup::KDebug, "io INB|INW PORT", "READ AN I/O PORT, HEX (ADMIN)",
     "io OUTB|OUTW PORT VALUE FORCE   WRITE A PORT (CAN RESET THE MACHINE)"},
    {"peek", ShellHelpGroup::KDebug, "peek HEX-PADDR [b|w|d|q]", "READ PHYSICAL MEMORY (ADMIN)", nullptr},
    {"poke", ShellHelpGroup::KDebug, "poke HEX-PADDR HEX-VALUE [b|w|d|q] FORCE", "WRITE PHYSICAL MEMORY (ADMIN)", nullptr},
    {"fbdump", ShellHelpGroup::Display, "fbdump [SCALED]", "FRAMEBUFFER -> BASE64 PPM ON SERIAL, ^C ABORTS (ADMIN)", nullptr},
    {"kpath", ShellHelpGroup::KDebug, "kpath list | show CATEGORY | hits SUBSTRING | dump | flush", "KERNEL PATH VISIT COUNTERS", nullptr},
    {"svc", ShellHelpGroup::Runtime, "svc [list | start|stop|restart NAME]", "SYSTEM SERVICE TABLE", nullptr},
    {"amt", ShellHelpGroup::Devices, "amt", "ALIAS OF MEPSP", nullptr},
    {"auto", ShellHelpGroup::Runtime, "auto [mode ..|shields ..|weights reset]", "ALIAS OF AUTONOMIC", nullptr},
    {"autonomic", ShellHelpGroup::Runtime, "autonomic [mode off|shadow|live]", "AUTONOMIC SELF-TUNING CONTROLLER STATUS / MODE",
     "autonomic shields on|off    autonomic weights reset"},
    {"bluetooth", ShellHelpGroup::Devices, "bluetooth [scan|devices|probe|events|host]", "ALIAS OF BT", nullptr},
    {"bt", ShellHelpGroup::Devices, "bt [scan|devices|probe|events|host]", "BLUETOOTH CONTROLLER, SCAN AND PAIRING",
     "bt connect NUMBER | AA:BB:CC:DD:EE:FF [public|random]\n"
     "bt confirm HANDLE yes|no    bt disconnect HANDLE\n"
     "bt passkey HANDLE 000000-999999   THE PASSKEY IS MASKED, NOT IN HISTORY\n"
     "bt forget AA:BB:CC:DD:EE:FF [public|random]   DELETE A PAIRING"},
    {"cpufeatures", ShellHelpGroup::Introspect, "cpufeatures", "ENABLED CPU FEATURE BITS (SMEP/SMAP/UMIP/NX/FSGSBASE/PKU/...)", nullptr},
    {"cpufreq", ShellHelpGroup::Devices, "cpufreq [set VALUE [EPP]]", "P-STATE WINDOW; set NEEDS CAP PowerTune + cpufreq=tune",
     "cpufreq epb 0..15|NAME   SETS IA32_ENERGY_PERF_BIAS (SAME GATES)\n"
     "    NAME: performance balance-performance normal balance-power power"},
    {"domain", ShellHelpGroup::KDebug, "domain LIST | RESTART NAME", "DRIVER FAULT DOMAINS; DEPRECATED, USE MODULE (ADMIN)", nullptr},
    {"elevate", ShellHelpGroup::Accounts, "elevate CAP | ROLE NAME | OFF", "REQUEST TEMPORARY CAPABILITY ELEVATION",
     "CAP EXAMPLES: FsWrite, NetAdmin, Debug (SEE roles)"},
    {"elevations", ShellHelpGroup::Accounts, "elevations", "LIST ACTIVE ELEVATION GRANTS", nullptr},
    {"flush-tlb", ShellHelpGroup::Introspect, "flush-tlb", "ALIAS OF FLUSHTLB", nullptr},
    {"hdajacks", ShellHelpGroup::Devices, "hdajacks", "INTEL HDA CODEC PIN WIDGETS + JACK PRESENCE", nullptr},
    {"heci", ShellHelpGroup::Devices, "heci", "ALIAS OF MEI", nullptr},
    {"lockdep", ShellHelpGroup::KDebug, "lockdep PANIC ON|OFF", "LOCK-ORDER VALIDATOR PANIC MODE (ADMIN)", nullptr},
    {"mei", ShellHelpGroup::Devices, "mei", "INTEL MEI/HECI STATUS", nullptr},
    {"mepsp", ShellHelpGroup::Devices, "mepsp", "AMD PSP / INTEL CSME STATUS", nullptr},
    {"ml", ShellHelpGroup::Devices, "ml", "ALIAS OF NPU", nullptr},
    {"module", ShellHelpGroup::KDebug, "module LIST | STATUS|START|STOP|RESTART|DUMP|DUMPS NAME", "LOADABLE KERNEL MODULE TABLE (ADMIN)", nullptr},
    {"npu", ShellHelpGroup::Devices, "npu", "NPU / GNA ACCELERATOR STATUS", nullptr},
    {"perf", ShellHelpGroup::KDebug, "perf DUMP", "HARDWARE PMU COUNTER SAMPLING", nullptr},
    {"probe", ShellHelpGroup::KDebug, "probe LIST | ARM|DISARM NAME | ARM-ALL | DISARM-ALL", "DYNAMIC KERNEL PROBES (ADMIN)", nullptr},
    {"roleadd", ShellHelpGroup::Accounts, "roleadd USER ROLE", "GRANT AN RBAC ROLE TO A USER", nullptr},
    {"roledel", ShellHelpGroup::Accounts, "roledel USER ROLE", "REMOVE AN RBAC ROLE FROM A USER", nullptr},
    {"roles", ShellHelpGroup::Accounts, "roles [me]", "RBAC ROLE TABLE (me = THIS SESSION'S ROLES)", nullptr},
    {"terminate", ShellHelpGroup::Procs, "terminate TID", "ALIAS OF KILL", nullptr},
    {"tracer", ShellHelpGroup::KDebug, "tracer DUMP | KIND NAME | RESET", "RING-BUFFER TRACER CONTROL & DUMP", nullptr},
    {"unlock", ShellHelpGroup::Accounts, "unlock NAME | --auth-store ADMIN-PASSWORD", "CLEAR FAILED-LOGIN LOCKOUT (ADMIN ONLY)", nullptr},
    {"vpro", ShellHelpGroup::Devices, "vpro", "ALIAS OF MEPSP", nullptr},
    {"exploit-selftest", ShellHelpGroup::Security, "exploit-selftest", "EXPLOIT-REGRESSION + BOUNDARY SUITE (ADMIN)", nullptr},
    {"tpm", ShellHelpGroup::Security, "tpm baseline reseal confirm", "RE-SEAL THE MEASURED-BOOT BASELINE (ADMIN, LOCAL CONSOLE)", nullptr},
    {"update", ShellHelpGroup::Storage, "update status|apply PATH|commit|rollback|selftest", "SIGNED A/B SYSTEM UPDATER", nullptr},
    {".", ShellHelpGroup::Scripting, ". PATH", "ALIAS OF SOURCE", nullptr},
};
// clang-format on

inline constexpr u32 kCommandCount = static_cast<u32>(sizeof(kCommandSet) / sizeof(kCommandSet[0]));
inline constexpr u32 kShellHelpGroupCount = static_cast<u32>(sizeof(kShellHelpGroups) / sizeof(kShellHelpGroups[0]));
static_assert(kShellHelpGroupCount == static_cast<u32>(ShellHelpGroup::Count), "one kShellHelpGroups row per group");

constexpr bool ShellHelpNameEq(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && a[i] == b[i])
    {
        ++i;
    }
    return a[i] == b[i];
}

/// The table row of command `name`, or nullptr. Linear scan (not a hot path:
/// once per dispatched command at most).
constexpr const ShellCommandInfo* ShellCommandFind(const char* name)
{
    if (name == nullptr)
    {
        return nullptr;
    }
    for (u32 i = 0; i < kCommandCount; ++i)
    {
        if (ShellHelpNameEq(kCommandSet[i].name, name))
        {
            return &kCommandSet[i];
        }
    }
    return nullptr;
}

constexpr const ShellHelpGroupInfo* ShellHelpGroupFind(const char* name)
{
    if (name == nullptr)
    {
        return nullptr;
    }
    for (u32 g = 0; g < kShellHelpGroupCount; ++g)
    {
        if (ShellHelpNameEq(kShellHelpGroups[g].name, name))
        {
            return &kShellHelpGroups[g];
        }
    }
    return nullptr;
}

// Topics `help` answers that are neither a group nor a command.
constexpr bool ShellHelpReservedTopic(const char* name)
{
    return ShellHelpNameEq(name, "all") || ShellHelpNameEq(name, "keys") || ShellHelpNameEq(name, "-k");
}

// Every row: non-empty name, a synopsis that starts with the name (then NUL
// or a space), a non-empty summary, a real group, a detail that is nullptr
// or non-empty, and a name that is neither a group name nor a reserved help
// topic (so `help <x>` is never ambiguous). Group rows are id-indexed.
// Name uniqueness is O(n^2) and lives in the hosted test instead.
constexpr bool ShellCommandTableValid()
{
    for (u32 g = 0; g < kShellHelpGroupCount; ++g)
    {
        if (static_cast<u32>(kShellHelpGroups[g].id) != g || ShellHelpReservedTopic(kShellHelpGroups[g].name))
        {
            return false;
        }
    }
    for (u32 i = 0; i < kCommandCount; ++i)
    {
        const ShellCommandInfo& c = kCommandSet[i];
        if (c.name == nullptr || c.name[0] == '\0' || c.synopsis == nullptr || c.summary == nullptr ||
            c.summary[0] == '\0')
        {
            return false;
        }
        if (static_cast<u32>(c.group) >= static_cast<u32>(ShellHelpGroup::Count))
        {
            return false;
        }
        u32 k = 0;
        for (; c.name[k] != '\0'; ++k)
        {
            if (c.synopsis[k] != c.name[k])
            {
                return false;
            }
        }
        if (c.synopsis[k] != '\0' && c.synopsis[k] != ' ')
        {
            return false;
        }
        if (c.detail != nullptr && c.detail[0] == '\0')
        {
            return false;
        }
        if (ShellHelpGroupFind(c.name) != nullptr || ShellHelpReservedTopic(c.name))
        {
            return false;
        }
    }
    return true;
}
static_assert(ShellCommandTableValid(),
              "every kCommandSet row needs a group, a synopsis starting with its name, and a summary");

} // namespace duetos::core::shell::internal
