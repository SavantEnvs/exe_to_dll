#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# The suite: upstream's CLI (built by build.sh with normal flags as /mayhem/exe_to_dll_cli) converts
# known EXEs (mayhem/testdata, built from prog*.c with clang + lld-link for i686 and x86_64), and
# mayhem/check_dll.py parses each result and asserts the conversion: IMAGE_FILE_DLL set, entry point
# moved to the return-TRUE stub, export table = existing exports + "Start" at the original entry
# point, relocations untouched. Two negative cases check the CLI's refusals (and that it writes nothing).
CLI="$SRC/exe_to_dll_cli"
DATA="$SRC/mayhem/testdata"
[ -x "$CLI" ] || { echo "missing $CLI — mayhem/build.sh did not build it" >&2; emit_ctrf exe_to_dll 0 1; exit 1; }
WORK="$(mktemp -d "${TMPDIR:-/tmp}/exe_to_dll-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
passed=0 failed=0
ok()  { echo "PASS $1"; passed=$((passed + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }

# convert <fixture> <expected exports...>
convert() {
  local in="$DATA/$1" out="$WORK/${1%.exe}.dll"; shift
  rm -f "$out"
  if ! "$CLI" "$in" "$out" > "$WORK/log" 2>&1; then bad "$(basename "$in"): CLI exit $?"; cat "$WORK/log"; return; fi
  if ! grep -q 'Converted successfuly' "$WORK/log"; then bad "$(basename "$in"): no success message"; cat "$WORK/log"; return; fi
  if [ ! -s "$out" ]; then bad "$(basename "$in"): no output DLL"; return; fi
  if python3 -I "$SRC/mayhem/check_dll.py" "$in" "$out" "$@"; then ok "$(basename "$in")"; else bad "$(basename "$in")"; fi
}
convert prog-i686.exe        Start
convert prog-x86_64.exe      Start
convert prog_exp-i686.exe    helper Start
convert prog_exp-x86_64.exe  helper Start

# refuse <fixture> <exit code> <message>
refuse() {
  local in="$DATA/$1" out="$WORK/refused.dll" rc=0
  rm -f "$out"
  "$CLI" "$in" "$out" > "$WORK/log" 2>&1 || rc=$?
  if [ "$rc" -eq "$2" ] && grep -q "$3" "$WORK/log" && [ ! -e "$out" ]; then ok "$1 refused"
  else bad "$1: rc=$rc (want $2), output exists=$([ -e "$out" ] && echo y || echo n)"; cat "$WORK/log"; fi
}
refuse lib-x86_64.dll      0   'already a DLL'
refuse noreloc-x86_64.exe  255 'relocation table missing or invalid'

emit_ctrf exe_to_dll "$passed" "$failed"
