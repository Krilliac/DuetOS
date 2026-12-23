# DuetOS Shell — Scripting v0

The kernel shell ships with a small POSIX-shell-flavoured scripting
language. It's deliberately a subset — no full bash compatibility —
so the parser fits in the kernel and the grammar is something you
can hold in your head. BAT-style `cmd.exe` scripts will live in the
Win32 subsystem when that lands; this page covers the **native**
DuetOS scripting language only.

The interpreter is a small line-indexed walker (`shell_script.cpp`).
Source files passed to `source <path>` (or `.`) run through it; the
same parser also drives one-shot scripted commands.

## Quick reference

```sh
# This is a comment.

# Conditionals.
if cat /etc/version ; then
    echo "version file present"
elif cat /etc/motd ; then
    echo "motd present, version absent"
else
    echo "neither file is present"
fi

# While loop. v0 has no command substitution, so loop state has
# to live in the filesystem (or some other observable side effect)
# until $(...) lands. The simplest pattern is a tmpfs flag:
touch /tmp/loop
while cat /tmp/loop ; do
    echo "ticking"
    rm /tmp/loop      # exits the loop next iteration
done

# For loop over a word list. A quoted word keeps its blanks.
for name in alice bob 'carol ann' ; do
    echo hello, $name
done

# Exit codes.
true
echo $?       # prints 0
false
echo $?       # prints 1
not-a-command
echo $?       # prints 127
```

## Lexical rules

- One statement per line. `;` is recognised only inside the `if
  CMD ; then` / `while CMD ; do` / `for ... ; do` headers.
- Leading whitespace is ignored.
- Lines starting with `#` are comments. There are no end-of-line
  comments — `echo hi # nope` will pass `# nope` as args to `echo`.
- Empty lines are skipped.
- A line longer than 63 bytes that is not a comment stops `source` before
  anything runs (`SOURCE: LINE n TOO LONG`).

## Variables and substitution

- `set NAME VALUE` writes; `unset NAME` removes; `getenv NAME`
  reads. `env` lists every defined slot.
- Whole-token `$NAME` substitution happens before dispatch. Empty /
  undefined vars expand to the empty string. `"$NAME"` substitutes
  too; `'$NAME'` does not. A `$NAME` inside a larger token
  (`"hello, $NAME"`, `a$NAME`) is not substituted.
- `set NAME VALUE..` stores the rest of the line joined by single
  spaces; quote the value to keep other blanks (`set PS1 'duetos> '`).
- `$?` is the exit code of the most recent dispatched command,
  decimal-formatted.
- The env table has 8 slots, 32-byte names, 128-byte values. Beyond
  that, `set` reports "ENV TABLE FULL".

## Control flow

### `if`

```sh
if CMD ; then
    BODY
elif CMD ; then
    BODY
else
    BODY
fi
```

- The condition is any command. The `; then` clause must sit on the
  same line as the `if` / `elif` (split-across-lines is a v1
  feature).
- `$? == 0` → branch is taken.
- `else` and `elif` are optional; you can have an `if .. fi` with
  no else, or chain any number of `elif`s.
- Blocks nest: inner `if ... fi` inside an outer `if ... fi` is
  matched by depth-tracking, so nested blocks don't false-match.

### `while`

```sh
while CMD ; do
    BODY
done
```

- Loops while the condition's `$?` is `0`.
- `^C` aborts cleanly between iterations.
- Capped at 10 000 iterations to prevent runaway loops from wedging
  the shell.

### `for`

```sh
for VAR in WORD1 WORD2 WORD3 ; do
    BODY
done
```

- Iterates over the word list after `in` (at most 32 words).
- Each iteration sets `$VAR` via the env table; the previous value
  is overwritten.
- Words follow the shell's quote rules: `for x in 'a b' c` runs twice,
  first with `a b`. Pass such a value on as `"$x"` or `$x`; both stay
  one argument. An unterminated quote or more than 32 words stops the
  script with `SCRIPT: BAD 'for' WORD LIST`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Generic failure (file not found, write failed, no match) |
| `2` | Misuse (bad arguments, parse error, divide by zero) |
| `127` | Command not found |

Handlers that haven't been updated yet still default to `0` on every
path. The four classes that scripts will check most often (auth
denial, parse error, file not found, no-match) are wired today —
`true` / `false` / `RequireAdmin` / `expr` / file commands like
`cat` / `head` / `tail` / `grep` / `sort` / `uniq` /
`touch` / `rm` / `cp` / `mv`, plus everything in the extended
`shell_extra.cpp` set. A file command that cannot read its whole file sets
1 (`cmp`: 2); see [Shell-Commands](Shell-Commands.md#whole-files-or-an-error).

## Built-ins useful in scripts

- `assert <cmd...>` — run CMD; print `ASSERT PASS:` if `$? == 0`,
  else `ASSERT FAIL (exit=N):`. Used as the per-line marker in
  self-test scripts.
- `watch <secs> <cmd...>` — re-run CMD every SECS seconds. Bounded
  at 1000 iterations.
- `script <path> <cmd...>` — run CMD with output captured into a
  tmpfs file. Inner exit code propagates.
- `exit [N]` — short-circuit the enclosing script with code N
  (default 0). Outside a script (typed at the prompt) it just sets
  `$?` — the kernel shell IS the user surface, there is no parent
  to terminate. Unwinds cleanly through nested `if` / `while` /
  `for` blocks; the next command run by `source` / inline block
  resets the request.
- `repeat <N> <cmd...>` — run CMD N times in succession.
- `source <path>` (or `.`) — execute a file as a script. Calls
  through the same interpreter as inline blocks.
- `pause` — block until `^C`. Useful for "give me time to read".
- `sleep <secs>` — wait N seconds.

## Limits (intentional v0)

- **256 KiB and 4096 lines per script file**, **63 bytes per command
  line**. `source` runs nothing of a script over a limit.
- **16 open `if` / `while` / `for` blocks**, all kinds together, counting the
  blocks open around a `source` against the script it runs. A script that
  would need more runs none of its lines (`SCRIPT: BLOCKS NEST DEEPER THAN
  16, NOTHING RUN`, `$?` = 2).
- **No functions.** Aliases (`alias name cmd`) cover the common
  one-line cases; functions land when scripts genuinely need them.
- **Quoting without escapes.** `"..."` and `'...'` keep blanks, `|`
  and `;` in one argument (rules: [Shell-Commands](Shell-Commands.md#quoting)),
  and a `;` inside quotes does not end an `if` / `while` / `for`
  header. There is no backslash escape, so one argument cannot hold
  both quote kinds, and a line cut at the 63-byte cap inside a quote
  is refused as unterminated.
- **No here-docs**, no command substitution `$(...)`, no
  arithmetic expansion `$((expr))`. Use `expr` directly and assign
  the result to a variable: `set x $(expr 1 + 2)` will *not* do
  what you want today; use `expr` as the actual command instead.
- **`; then` / `; do` must be on the same line** as the introducer.
  Multi-line `then` / `do` blocks are v1.
- **No backgrounding** (`&`), no job control.

## Worked example: a self-test script

`/tmp/selftest.sh`:

```sh
# DuetOS shell self-test.
echo "== sanity =="
assert true
assert expr 1 + 1
assert expr 0 - 0

echo "== file ops =="
touch /tmp/t.txt
assert ls /tmp/t.txt
echo "hello" > /tmp/t.txt
assert cat /tmp/t.txt
rm /tmp/t.txt

echo "== loops =="
for n in one two three ; do
    echo $n
done

# v0 has no $() substitution; use a tmpfs flag for while bodies
# that need to terminate.
touch /tmp/loop
while cat /tmp/loop ; do
    echo "  iter"
    rm /tmp/loop
done

echo "== done =="
```

Run it:

```sh
source /tmp/selftest.sh
```

## Roadmap

Items deferred from v0, in rough priority order:

1. **Backslash escapes** inside quoted strings.
2. **Functions** with `name() { body; }` syntax.
3. **Multi-line `then` / `do`** blocks.
4. **Command substitution** `$(...)` and arithmetic `$((...))`.
5. **Larger script buffer** (configurable cap).
6. **`return N`** for the eventual function support.
7. **BAT (`cmd.exe`) interpreter** in the Win32 subsystem.

Landed since v0:

- **Quoted strings** — `for x in "with space" ; do ...` works, and a
  quoted `;` no longer splits a block header. One tokenizer
  (`kernel/shell/shell_tokenize.h`) serves the prompt and scripts.

- **`exit N`** — short-circuit a script with a specific code.
  Implemented in `shell_script.cpp` via a sticky executor flag the
  block walkers poll between statements. See `CmdExit` in
  `shell_extra.cpp`.

## Built-in self-test

`/etc/selftest.sh` ships in ramfs and exercises every control-flow
keyword + `exit N` short-circuit. The script body lives in
`kEtcSelftestBytes` (`kernel/fs/ramfs.cpp`) and doubles as
reference / demo material — read it for a known-good shape.

Two ways to run it:

- **Manual**: at the prompt, `source /etc/selftest.sh`. Look for
  `SELFTEST BEGIN` / `SELFTEST IF-TRUE OK` / `SELFTEST EXIT-OK`.
- **Auto**: configure with `-DDUETOS_SHELL_SELFTEST=ON` and the
  default `/etc/profile` will chain-source the self-test on every
  shell init. The mirror-to-COM1 flag is briefly armed around the
  dispatch so a headless `tools/qemu/run.sh` captures the markers
  in the serial log:

  ```bash
  cmake --preset x86_64-release -DDUETOS_SHELL_SELFTEST=ON
  cmake --build build/x86_64-release --target duetos-iso
  DUETOS_PRESET=x86_64-release DUETOS_TIMEOUT=20 tools/qemu/run.sh | grep SELFTEST
  ```

  Expected output (one line per assertion, plus the final
  `SELFTEST EXIT-OK`):

  ```
  SELFTEST BEGIN
  SELFTEST IF-TRUE OK
  SELFTEST ELIF OK
  SELFTEST ELSE OK
  SELFTEST FOR alpha
  SELFTEST FOR beta
  SELFTEST FOR gamma
  SELFTEST WHILE TICK
  SELFTEST EXIT-OK
  ```

  The profile sources `/etc/selftest-quote.sh` first (the quote rules
  as scripts see them), which prints these lines before `SELFTEST
  BEGIN`:

  ```
  SELFTEST TAIL 1 2 3 4 5 6 7 8 9
  x ; y
  SELFTEST QUOTED-SEMI OK
  SELFTEST QFOR a b END
  SELFTEST QFOR c END
  SELFTEST QUOTE-OK
  ```

  `TAIL` is an `echo` with more than 8 words, `QUOTED-SEMI` an `if`
  whose condition holds a quoted `;`, and `QFOR` a `for` over a quoted
  word passed on as `"$q"`. It is a second file because `source` reads
  at most 512 bytes of a script (`kTmpFsContentMax`); anything past
  that is cut without a message, so both files carry a compile-time
  size check in `kernel/fs/ramfs.cpp`.

  A line containing `SELFTEST FAIL:` or absence of `SELFTEST
  EXIT-OK` is the regression signal.

## Source-of-truth pointers

- Interpreter: `kernel/shell/shell_script.cpp`
- Surface declarations + scope-limit constants: `kernel/shell/shell_internal.h`
- Source command + line buffer: `CmdSource` in `kernel/shell/shell_dispatch.cpp`
- Default profile auto-sourced at boot: `kEtcProfileBytes` in `kernel/fs/ramfs.cpp`
- Built-in self-test body: `kEtcSelftestBytes` in `kernel/fs/ramfs.cpp`
- `exit N` handler: `CmdExit` in `kernel/shell/shell_extra.cpp`
- `exit N` flag plumbing: `g_script_exit_requested` /
  `ScriptRequestExit` in `kernel/shell/shell_script.cpp`
