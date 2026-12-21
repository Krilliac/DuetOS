#!/usr/bin/env bash
# ============================================================================
# duetos-ciwatch.sh — poll a GitHub Actions run for a commit and report
#                      per-job status; pull the log of any failed job.
#
# Why: CLAUDE.md mandates polling CI after every push and fixing failures
# before moving on. The GitHub Actions job-log REST endpoint needs an
# authenticated token even for public repos, so this wraps token discovery
# + the runs/jobs/logs API into one reusable command.
#
# Usage:
#   tools/test/duetos-ciwatch.sh <commit-sha|run-id> [job-name-substr ...]
#     arg1          : commit SHA (latest run resolved) OR run id (>= 9 digits)
#     extra args    : substrings of job names to assert green; exit 3 if any
#                     named job is not 'success'
#
# Exit codes: 0 ok; 2 no token / bad DUETOS_GH_PAT_FILE / run not resolved /
#             HTTP error, invalid JSON, or empty API response; 3 a gated job failed.
#
# Token discovery (first hit wins; none found => exit 2 before any API call):
#   $GH_TOKEN / $GITHUB_TOKEN
#   $DUETOS_GH_PAT_FILE   explicit file; must be a readable non-symlink regular
#                         file owned by the invoking user with no group/other
#                         permissions (e.g. chmod 600), else exit 2
#   gh auth token         GitHub CLI, if installed and logged in
#   git credential fill   host=github.com, the user's own helper [5s, no prompt]
# Shared locations (other users' Desktops or Windows-drive mounts) are never searched.
# The token never appears on curl's argv (readable via `ps`); it is handed to
# curl as a header file through a process-substitution fd.
#
# TLS: certificates are verified. Behind an SSL-intercepting proxy point curl
# at the proxy CA (CURL_CA_BUNDLE=/path/to/proxy-ca.pem). Last resort:
# DUETOS_CIWATCH_INSECURE=1 adds -k and prints a warning.
#
# Env:
#   DUETOS_GH_REPO           default Krilliac/DuetOS
#   DUETOS_GH_PAT_FILE       explicit PAT file path
#   DUETOS_CIWATCH_POLL      seconds between polls while in-progress (0 = once)
#   DUETOS_CIWATCH_INSECURE  1 = disable TLS verification (opt-in only)
#   DUETOS_CIWATCH_OUT       directory for failed-job logs (default: a fresh
#                            mktemp -d, path printed)
#
# Quick analysis:
#   tools/test/duetos-ciwatch.sh <sha> pe-hello pe-winapi
#   DUETOS_CIWATCH_POLL=30 tools/test/duetos-ciwatch.sh <run-id>
# ============================================================================
set -u
REPO="${DUETOS_GH_REPO:-Krilliac/DuetOS}"
POLL="${DUETOS_CIWATCH_POLL:-0}"
ARG="${1:?usage: duetos-ciwatch.sh <commit-sha|run-id> [job-substr ...]}"
shift || true
GATE_JOBS=("$@")

# Prints the token on stdout and returns 0, or returns 1 (reason on stderr).
find_token() {
  if [ -n "${GH_TOKEN:-}" ]; then printf %s "$GH_TOKEN" | tr -d '\r\n'; return 0; fi
  if [ -n "${GITHUB_TOKEN:-}" ]; then printf %s "$GITHUB_TOKEN" | tr -d '\r\n'; return 0; fi
  if [ -n "${DUETOS_GH_PAT_FILE:-}" ]; then
    if [ -L "$DUETOS_GH_PAT_FILE" ]; then
      echo "ciwatch: DUETOS_GH_PAT_FILE=$DUETOS_GH_PAT_FILE must not be a symlink" >&2
      return 1
    fi
    if [ ! -f "$DUETOS_GH_PAT_FILE" ] || [ ! -r "$DUETOS_GH_PAT_FILE" ] || [ ! -O "$DUETOS_GH_PAT_FILE" ]; then
      echo "ciwatch: DUETOS_GH_PAT_FILE=$DUETOS_GH_PAT_FILE is not a readable regular file owned by $(id -un)" >&2
      return 1
    fi
    local mode=""
    mode=$(stat -c '%a' "$DUETOS_GH_PAT_FILE" 2>/dev/null || stat -f '%Lp' "$DUETOS_GH_PAT_FILE" 2>/dev/null) || mode=""
    if [ -z "$mode" ] || ! [[ "$mode" =~ ^[0-7]+$ ]] || [ $((8#$mode & 077)) -ne 0 ]; then
      echo "ciwatch: DUETOS_GH_PAT_FILE=$DUETOS_GH_PAT_FILE must not be group/other accessible (mode=${mode:-unknown}; use chmod 600)" >&2
      return 1
    fi
    tr -d ' \r\n' < "$DUETOS_GH_PAT_FILE"
    return 0
  fi
  local t=""
  if command -v gh >/dev/null 2>&1; then
    t=$(timeout 5 gh auth token 2>/dev/null) || t=""
    if [ -n "$t" ]; then printf %s "$t"; return 0; fi
  fi
  t=$(printf 'protocol=https\nhost=github.com\n\n' \
        | GIT_TERMINAL_PROMPT=0 timeout 5 git credential fill 2>/dev/null \
        | sed -n 's/^password=//p')
  if [ -n "$t" ]; then printf %s "$t"; return 0; fi
  return 1
}

if ! TOK="$(find_token)" || [ -z "$TOK" ]; then
  echo "ciwatch: no GitHub token found (set GH_TOKEN, DUETOS_GH_PAT_FILE, or run 'gh auth login')" >&2
  exit 2
fi

CURL_TLS=()
if [ "${DUETOS_CIWATCH_INSECURE:-0}" = "1" ]; then
  CURL_TLS=(-k)
  echo "ciwatch: WARNING: TLS verification disabled (DUETOS_CIWATCH_INSECURE=1); the token is sent over an unverified connection" >&2
fi

# -sS: quiet, but transport/TLS errors still reach stderr. The Authorization
# header comes from a process-substitution fd (printf is a builtin), so the
# token never lands in any process's argv.
_curl() {
  curl -sS ${CURL_TLS[@]+"${CURL_TLS[@]}"} -H "Accept: application/vnd.github+json" \
    -H @<(printf 'Authorization: Bearer %s\n' "$TOK") "$@"
}

# Fetches JSON from $1 into body file $2 labeled $3. Fails closed (returns 1)
# on curl error, empty body, or non-2xx HTTP status without Python tracebacks.
_curl_json() {
  local url="$1"
  local out="$2"
  local label="$3"
  : > "$out"
  local code=""
  local curl_rc=0
  code=$(_curl -o "$out" -w '%{http_code}' "$url") || curl_rc=$?
  if [ "$curl_rc" -ne 0 ]; then
    echo "ciwatch: $label request failed (curl exit $curl_rc; behind a proxy set CURL_CA_BUNDLE)" >&2
    return 1
  fi
  if [ ! -s "$out" ]; then
    echo "ciwatch: empty response for $label (http=${code:-none}; network/TLS error; behind a proxy set CURL_CA_BUNDLE)" >&2
    return 1
  fi
  case "$code" in
    2[0-9][0-9]) return 0 ;;
    *)
      local msg=""
      msg=$(python3 - "$out" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
        d = json.load(fh)
except Exception:
    sys.exit(0)
if isinstance(d, dict) and isinstance(d.get("message"), str):
    print(d["message"])
PY
      ) || msg=""
      if [ -n "$msg" ]; then
        echo "ciwatch: $label returned HTTP $code: $msg" >&2
      else
        echo "ciwatch: $label returned HTTP $code" >&2
      fi
      return 1
      ;;
  esac
}

FAIL_IDS_FILE=$(mktemp -t duetos-ciwatch-ids-XXXXXX) || { echo "ciwatch: mktemp failed" >&2; exit 2; }
BODY_FILE=$(mktemp -t duetos-ciwatch-body-XXXXXX) || { rm -f "$FAIL_IDS_FILE"; echo "ciwatch: mktemp failed" >&2; exit 2; }
trap 'rm -f "$FAIL_IDS_FILE" "$BODY_FILE"' EXIT

if [[ "$ARG" =~ ^[0-9]+$ ]] && [ "${#ARG}" -ge 9 ]; then
  RUN_ID="$ARG"
else
  _curl_json "https://api.github.com/repos/$REPO/actions/runs?head_sha=$ARG&per_page=1" "$BODY_FILE" "run lookup for $ARG" || exit 2
  RUN_ID=$(python3 - "$BODY_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
except (OSError, ValueError) as exc:
    sys.stderr.write("ciwatch: invalid JSON for run lookup: %s\n" % exc)
    sys.exit(2)
runs = d.get("workflow_runs") if isinstance(d, dict) else None
if not isinstance(runs, list):
    msg = d.get("message") if isinstance(d, dict) else None
    if isinstance(msg, str) and msg:
        sys.stderr.write("ciwatch: unexpected run lookup response: %s\n" % msg)
    else:
        sys.stderr.write("ciwatch: unexpected run lookup response (missing workflow_runs)\n")
    sys.exit(2)
print(runs[0]["id"] if runs else "")
PY
  ) || exit 2
fi
[ -z "$RUN_ID" ] && { echo "ciwatch: could not resolve a run for $ARG (network/TLS error above? behind a proxy set CURL_CA_BUNDLE)" >&2; exit 2; }

while :; do
  _curl_json "https://api.github.com/repos/$REPO/actions/runs/$RUN_ID" "$BODY_FILE" "run $RUN_ID" || exit 2
  RUN_LINE=$(python3 - "$BODY_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        d = json.load(fh)
except (OSError, ValueError) as exc:
    sys.stderr.write("ciwatch: invalid JSON for run response: %s\n" % exc)
    sys.exit(2)
if not isinstance(d, dict) or "status" not in d or "head_sha" not in d:
    msg = d.get("message") if isinstance(d, dict) else None
    if isinstance(msg, str) and msg:
        sys.stderr.write("ciwatch: unexpected run API response: %s\n" % msg)
    else:
        sys.stderr.write("ciwatch: unexpected run API response (missing status/head_sha)\n")
    sys.exit(2)
print("%s %s %s" % (d.get("status"), d.get("conclusion"), str(d.get("head_sha"))[:9]))
PY
  ) || exit 2
  read -r STATUS CONCL HEAD <<< "$RUN_LINE"
  echo "run=$RUN_ID head=$HEAD status=$STATUS conclusion=$CONCL"
  [ "$STATUS" = "completed" ] && break
  { [ "$POLL" -le 0 ]; } 2>/dev/null && break
  sleep "$POLL"
done

_curl_json "https://api.github.com/repos/$REPO/actions/runs/$RUN_ID/jobs?per_page=100" "$BODY_FILE" "jobs for run $RUN_ID" || exit 2

python3 - "$BODY_FILE" "$FAIL_IDS_FILE" "${GATE_JOBS[@]:-}" <<'PY'
import json, sys
body_file = sys.argv[1]
fail_ids_file = sys.argv[2]
gates = [g for g in sys.argv[3:] if g]
try:
    with open(body_file, "r", encoding="utf-8") as fh:
        d = json.load(fh)
except (OSError, ValueError) as exc:
    sys.stderr.write("ciwatch: invalid JSON for jobs response: %s\n" % exc)
    sys.exit(2)
jobs = d.get("jobs") if isinstance(d, dict) else None
if not isinstance(jobs, list):
    msg = d.get("message") if isinstance(d, dict) else None
    if isinstance(msg, str) and msg:
        sys.stderr.write("ciwatch: unexpected jobs API response: %s\n" % msg)
    else:
        sys.stderr.write("ciwatch: unexpected jobs API response (missing jobs)\n")
    sys.exit(2)
fail_ids = {}
for j in jobs:
    c = j["conclusion"]
    st = c if c else j["status"]
    print("  %-10s | %s (id=%s)" % (st, j["name"], j["id"]))
    if c not in ("success", "skipped", None):
        fail_ids[j["name"]] = j["id"]
        for stp in j.get("steps", []):
            if stp.get("conclusion") not in ("success", "skipped", None):
                print("       FAILED STEP %s: %s" % (stp.get("number"), stp.get("name")))
rc = 0
for g in gates:
    matched = [x for x in jobs if g in x["name"]]
    if not matched:
        sys.stderr.write("GATE %s: NO MATCHING JOB\n" % g)
        rc = 3
        continue
    for m in matched:
        sys.stderr.write("GATE %s: %s -> %s\n" % (g, m["name"], m["conclusion"]))
        if m["conclusion"] != "success":
            rc = 3
with open(fail_ids_file, "w", encoding="utf-8") as fh:
    fh.write(json.dumps(fail_ids))
sys.exit(rc)
PY
GATE_RC=$?
if [ "$GATE_RC" -ne 0 ] && [ "$GATE_RC" -ne 3 ]; then
  exit 2
fi

LOG_DIR=""
if [ -s "$FAIL_IDS_FILE" ]; then
  for jid in $(python3 -c 'import json,sys;[print(i) for i in json.load(open(sys.argv[1])).values()]' "$FAIL_IDS_FILE"); do
    [ -z "$jid" ] && continue
    if [ -z "$LOG_DIR" ]; then
      LOG_DIR="${DUETOS_CIWATCH_OUT:-}"
      if [ -z "$LOG_DIR" ]; then
        LOG_DIR=$(mktemp -d -t duetos-ciwatch-XXXXXX) || { echo "ciwatch: mktemp -d failed" >&2; exit 2; }
      else
        mkdir -p "$LOG_DIR" || exit 2
      fi
    fi
    out="$LOG_DIR/job_${jid}.log"
    curl_rc=0
    code=$(_curl -o "$out" -w "%{http_code}" -L \
      "https://api.github.com/repos/$REPO/actions/jobs/$jid/logs") || curl_rc=$?
    if [ "$curl_rc" -ne 0 ]; then
      echo "ciwatch: failed to pull job $jid log (curl exit $curl_rc)" >&2
      continue
    fi
    case "$code" in
      2[0-9][0-9])
        echo "  pulled failed job $jid -> $out (http=$code, $(wc -c <"$out" 2>/dev/null) bytes)"
        ;;
      *)
        echo "ciwatch: failed to pull job $jid log (http=$code)" >&2
        ;;
    esac
  done
fi
exit "$GATE_RC"
