#!/usr/bin/env python3
"""Contract test: tools/test/duetos-ciwatch.sh token discovery and TLS policy.

Runs the real script with shadowing fakes for curl / git / gh / ls first on
PATH; nothing touches the network or the caller's credentials.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "tools" / "test" / "duetos-ciwatch.sh"
RUN_ID = "123456789"  # >= 9 digits: the script skips SHA resolution

FAKE_CURL = r"""#!/usr/bin/env bash
log="${CIWATCH_FAKE_LOG:?}"
{
  printf 'CALL\n'
  prev=""
  for a in "$@"; do
    printf 'ARG %s\n' "$a"
    if [ "$prev" = "-H" ] && [ "${a#@}" != "$a" ]; then
      printf 'HDRFILE %s\n' "$(cat "${a#@}")"
    fi
    prev="$a"
  done
} >> "$log"
if [ -n "${CIWATCH_FAKE_EMPTY:-}" ]; then
  echo "curl: (60) SSL certificate problem: unable to get local issuer certificate" >&2
  exit 60
fi
out_file=""
write_fmt=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out_file="$a"; fi
  if [ "$prev" = "-w" ]; then write_fmt="$a"; fi
  prev="$a"
done
url="${*: -1}"
http_code="200"
body=""
if [ -n "${CIWATCH_FAKE_HTTP:-}" ]; then
  http_code="$CIWATCH_FAKE_HTTP"
  body="${CIWATCH_FAKE_BODY:-}"
else
  case "$url" in
    *"/jobs?per_page=100") body='{"jobs":[]}' ;;
    */actions/runs/*) body='{"status":"completed","conclusion":"success","head_sha":"abcdef0123"}' ;;
    *) body='{"workflow_runs":[]}' ;;
  esac
fi
if [ -n "$out_file" ]; then
  printf '%s' "$body" > "$out_file"
else
  printf '%s' "$body"
fi
if [ -n "$write_fmt" ]; then
  printf '%s' "${write_fmt//\%\{http_code\}/$http_code}"
fi
"""

FAKE_GIT = "#!/bin/sh\ncat >/dev/null\nexit 1\n"
FAKE_GH = "#!/bin/sh\nexit 1\n"
FAKE_LS = r"""#!/bin/sh
if [ -n "${CIWATCH_PLANTED:-}" ]; then printf '%s\n' "$CIWATCH_PLANTED"; fi
exit 0
"""


def write_exe(path, body):
    path.write_text(body)
    path.chmod(0o755)


def run(tmp, extra_env, planted=None):
    log = tmp / "curl.log"
    if log.exists():
        log.unlink()
    env = {
        "PATH": f"{tmp / 'bin'}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp / "home"),
        "TMPDIR": str(tmp),
        "LANG": "C",
        "CIWATCH_FAKE_LOG": str(log),
        "DUETOS_CIWATCH_OUT": str(tmp / "out"),
    }
    if planted is not None:
        env["CIWATCH_PLANTED"] = str(planted)
    env.update(extra_env)
    proc = subprocess.run(["bash", str(SCRIPT), RUN_ID], env=env, capture_output=True, text=True, timeout=60)
    return proc, (log.open("r", encoding="utf-8", newline="").read() if log.exists() else "")


def curl_args(log):
    return [line[4:] for line in log.splitlines() if line.startswith("ARG ")]


def insecure(args):
    return any(a == "--insecure" or (a.startswith("-") and not a.startswith("--") and "k" in a) for a in args)


def main():
    if not SCRIPT.is_file():
        print(f"FAIL: {SCRIPT} missing")
        return 1
    failures = []

    def check(cond, what):
        if not cond:
            failures.append(what)

    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d)
        (tmp / "bin").mkdir()
        (tmp / "home").mkdir()
        write_exe(tmp / "bin" / "curl", FAKE_CURL)
        write_exe(tmp / "bin" / "git", FAKE_GIT)
        write_exe(tmp / "bin" / "gh", FAKE_GH)
        write_exe(tmp / "bin" / "ls", FAKE_LS)
        planted = tmp / "github_pat_planted.txt"
        planted.write_text("planted-token\n")

        proc, log = run(tmp, {})
        check(proc.returncode == 2, f"no-token: exit {proc.returncode}, want 2")
        check("CALL" not in log, "no-token: curl was invoked without a token")

        proc, log = run(tmp, {}, planted=planted)
        check(proc.returncode == 2, f"planted: exit {proc.returncode}, want 2")
        check("planted-token" not in log, "planted: a github_pat_*.txt from a listing was read and sent")

        proc, log = run(tmp, {"DUETOS_GH_PAT_FILE": str(tmp / "missing.txt")})
        check(proc.returncode == 2, f"missing-pat-file: exit {proc.returncode}, want 2")
        check("CALL" not in log, "missing-pat-file: curl was invoked")

        own = tmp / "own_pat.txt"
        own.write_text("own-token\n")
        own.chmod(0o600)
        proc, log = run(tmp, {"DUETOS_GH_PAT_FILE": str(own)})
        check(proc.returncode == 0, f"own-pat-file: exit {proc.returncode}, want 0 ({proc.stderr.strip()})")
        check("HDRFILE Authorization: Bearer own-token" in log, "own-pat-file: token not passed via header fd")
        check(not any("own-token" in a for a in curl_args(log)), "own-pat-file: token on curl argv")

        proc, log = run(tmp, {"GH_TOKEN": "sekrit-token"})
        args = curl_args(log)
        check(proc.returncode == 0, f"gh-token: exit {proc.returncode}, want 0 ({proc.stderr.strip()})")
        check(bool(args), "gh-token: curl never invoked")
        check(not any("sekrit-token" in a for a in args), "gh-token: token visible on curl argv")
        check("HDRFILE Authorization: Bearer sekrit-token" in log, "gh-token: token not passed via header fd")
        check(not insecure(args), "gh-token: TLS verification disabled by default (-k)")

        proc, log = run(tmp, {"GH_TOKEN": "sekrit-token", "DUETOS_CIWATCH_INSECURE": "1"})
        check(proc.returncode == 0, f"insecure: exit {proc.returncode}, want 0")
        check(insecure(curl_args(log)), "insecure: DUETOS_CIWATCH_INSECURE=1 did not add -k")
        check("WARNING" in proc.stderr, "insecure: no TLS warning printed")

        proc, log = run(tmp, {"GH_TOKEN": "sekrit-token", "CIWATCH_FAKE_EMPTY": "1"})
        check(proc.returncode == 2, f"tls-failure: exit {proc.returncode}, want 2")
        check("CURL_CA_BUNDLE" in proc.stderr, "tls-failure: no CURL_CA_BUNDLE hint on stderr")
        check("Traceback" not in proc.stderr, "tls-failure: python traceback instead of a clean error")

        proc, log = run(
            tmp,
            {
                "GH_TOKEN": "sekrit-token",
                "CIWATCH_FAKE_HTTP": "401",
                "CIWATCH_FAKE_BODY": '{"message":"Bad credentials"}',
            },
        )
        check(proc.returncode == 2, f"http-401: exit {proc.returncode}, want 2")
        check("Traceback" not in proc.stderr, "http-401: python traceback")
        check("401" in proc.stderr, "http-401: status code missing on stderr")

        proc, log = run(
            tmp,
            {
                "GH_TOKEN": "sekrit-token",
                "CIWATCH_FAKE_HTTP": "403",
                "CIWATCH_FAKE_BODY": '{"message":"API rate limit exceeded"}',
            },
        )
        check(proc.returncode == 2, f"http-403: exit {proc.returncode}, want 2")
        check("Traceback" not in proc.stderr, "http-403: python traceback")
        check("403" in proc.stderr, "http-403: status code missing on stderr")

        proc, log = run(
            tmp,
            {
                "GH_TOKEN": "sekrit-token",
                "CIWATCH_FAKE_HTTP": "502",
                "CIWATCH_FAKE_BODY": "<html><body>502 Bad Gateway</body></html>",
            },
        )
        check(proc.returncode == 2, f"html-error: exit {proc.returncode}, want 2")
        check("Traceback" not in proc.stderr, "html-error: python traceback")

        proc, log = run(
            tmp,
            {
                "GH_TOKEN": "sekrit-token",
                "CIWATCH_FAKE_HTTP": "200",
                "CIWATCH_FAKE_BODY": "not-json-at-all",
            },
        )
        check(proc.returncode == 2, f"bad-json: exit {proc.returncode}, want 2")
        check("Traceback" not in proc.stderr, "bad-json: python traceback")

        sym = tmp / "pat_link.txt"
        sym.symlink_to(own)
        proc, log = run(tmp, {"DUETOS_GH_PAT_FILE": str(sym)})
        check(proc.returncode == 2, f"symlink-pat: exit {proc.returncode}, want 2")
        check("CALL" not in log, "symlink-pat: curl was invoked")

        world = tmp / "world_pat.txt"
        world.write_text("world-token\n")
        world.chmod(0o644)
        proc, log = run(tmp, {"DUETOS_GH_PAT_FILE": str(world)})
        check(proc.returncode == 2, f"world-pat: exit {proc.returncode}, want 2")
        check("CALL" not in log, "world-pat: curl was invoked")

        proc, log = run(tmp, {"GH_TOKEN": "crlf-token\r\n"})
        check(proc.returncode == 0, f"crlf-token: exit {proc.returncode}, want 0 ({proc.stderr.strip()})")
        check("HDRFILE Authorization: Bearer crlf-token" in log, "crlf-token: header not normalized")
        check("\r" not in log, "crlf-token: CR survived in Authorization header")

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        return 1
    print("[ciwatch-token] PASS (14 cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
