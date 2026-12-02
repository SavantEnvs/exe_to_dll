#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# exe_to_dll is Windows-only source (MSVC, <windows.h>). It is built on Linux against a small Win32
# environment in mayhem/shim/: the PE structures and constants from winnt.h, and POSIX versions of
# the handful of APIs the pipeline calls (VirtualAlloc -> calloc, so ASan sees exact image bounds;
# CreateFile/MapViewOfFile/WriteFile -> open/pread/write). mayhem/shim/peconv.h shadows libpeconv's
# master header with the subset exe_to_dll uses. Upstream's CMake build is MSVC-only, so the sources
# it compiles for the exe_to_dll path are listed here. libpeconv is upstream's git submodule
# (CI checks it out with `submodules: recursive`).
[ -f libpeconv/libpeconv/src/pe_loader.cpp ] || {
  echo "libpeconv submodule missing: run 'git submodule update --init'" >&2; exit 1; }

SRCS=()
for f in pe_loader pe_raw_to_virtual pe_virtual_to_raw pe_hdrs_helper buffer_util file_util relocate \
         caves util exports_lookup imports_loader function_resolver exports_mapper exported_func; do
  SRCS+=("libpeconv/libpeconv/src/$f.cpp")
done
SRCS+=(exe_to_dll/pe_handler.cpp mayhem/shim/winshim.cpp)
INCS=(-I"$SRC/mayhem/shim" -I"$SRC/libpeconv/libpeconv/include" -I"$SRC/exe_to_dll")
BUILD="$SRC/mayhem/build"     # gitignored (mayhem/.gitignore)

# compile_all <outdir> <flags...>: objects for libpeconv + exe_to_dll's PeHandler + the shim, in parallel.
compile_all() {
  local out="$1"; shift
  mkdir -p "$out"
  local f pids=() rc=0
  for f in "${SRCS[@]}"; do
    "$CXX" -std=c++17 -w "$@" "${INCS[@]}" -c "$f" -o "$out/$(echo "$f" | tr / _).o" &
    pids+=($!)
    if [ "${#pids[@]}" -ge "$MAYHEM_JOBS" ]; then wait "${pids[0]}" || rc=1; pids=("${pids[@]:1}"); fi
  done
  for f in "${pids[@]}"; do wait "$f" || rc=1; done
  return "$rc"
}

# PE structures are routinely unaligned (RVAs are arbitrary), and the code targets x86/x64 MSVC where
# unaligned loads are defined; only UBSan's `alignment` check is relaxed, ASan and the rest stay halting.
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS"
case " $SANITIZER_FLAGS " in *undefined*) FUZZ_FLAGS="$FUZZ_FLAGS -fno-sanitize=alignment" ;; esac

# 1) The project (libpeconv + PeHandler) with the sanitizers, plus the harness.
# shellcheck disable=SC2086
compile_all "$BUILD/fuzz" $FUZZ_FLAGS -fsanitize=fuzzer-no-link
# shellcheck disable=SC2086
"$CXX" -std=c++17 $FUZZ_FLAGS -fsanitize=fuzzer-no-link "${INCS[@]}" \
  -c mayhem/fuzz_exe_to_dll.cpp -o "$BUILD/fuzz/harness.o"
# shellcheck disable=SC2086
"$CXX" $FUZZ_FLAGS -c mayhem/lsan_off.cc -o "$BUILD/fuzz/lsan_off.o"
# shellcheck disable=SC2086
"$CC" $FUZZ_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$BUILD/fuzz/standalone_main.o"
LIBOBJS=()
for f in "${SRCS[@]}"; do LIBOBJS+=("$BUILD/fuzz/$(echo "$f" | tr / _).o"); done

# 2) The libFuzzer target and its run-once reproducer.
# shellcheck disable=SC2086
"$CXX" $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$BUILD/fuzz/harness.o" "${LIBOBJS[@]}" "$BUILD/fuzz/lsan_off.o" \
  -o "$SRC/fuzz_exe_to_dll"
# shellcheck disable=SC2086
"$CXX" $FUZZ_FLAGS "$BUILD/fuzz/standalone_main.o" "$BUILD/fuzz/harness.o" "${LIBOBJS[@]}" \
  "$BUILD/fuzz/lsan_off.o" -o "$SRC/fuzz_exe_to_dll-standalone"

# 3) The test oracle: upstream's own CLI (exe_to_dll/main.cpp) with normal flags, no sanitizers.
# shellcheck disable=SC2086
compile_all "$BUILD/cli" -O1 $COVERAGE_FLAGS
CLIOBJS=()
for f in "${SRCS[@]}"; do CLIOBJS+=("$BUILD/cli/$(echo "$f" | tr / _).o"); done
# shellcheck disable=SC2086
"$CXX" -std=c++17 -w -O1 $COVERAGE_FLAGS "${INCS[@]}" exe_to_dll/main.cpp "${CLIOBJS[@]}" \
  -o "$SRC/exe_to_dll_cli"

echo "built: $SRC/fuzz_exe_to_dll $SRC/fuzz_exe_to_dll-standalone $SRC/exe_to_dll_cli"
