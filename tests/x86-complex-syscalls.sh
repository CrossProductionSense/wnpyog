#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TRACE_AGENT_DIR="${ROOT_DIR}/trace-agent"
BUILD_DIR="${ROOT_DIR}/tests/build"
OUT_DIR="${ROOT_DIR}/tests/out/complex"
BIN="${BUILD_DIR}/x86-complex-syscalls"
CLI="${TRACE_AGENT_DIR}/target/debug/trace-agent"
TRACE="${OUT_DIR}/complex.tracebin"
NATIVE_DATA="${OUT_DIR}/native.dat"
TRACED_DATA="${OUT_DIR}/traced.dat"

mkdir -p "${BUILD_DIR}" "${OUT_DIR}"
rm -f "${OUT_DIR}"/*

cc -std=c11 -O2 -g3 -msse2 -Wall -Wextra -Werror -fno-omit-frame-pointer \
  -fno-pie -no-pie -o "${BIN}" \
  "${ROOT_DIR}/tests/fixtures/x86_complex_syscalls.c"

(cd "${TRACE_AGENT_DIR}" && cargo build)
"${BIN}" "${NATIVE_DATA}" >"${OUT_DIR}/native.stdout" 2>"${OUT_DIR}/native.stderr"
"${CLI}" trace run --out "${TRACE}" --snapshot-interval 128 \
  "${BIN}" -- "${TRACED_DATA}" \
  >"${OUT_DIR}/traced.stdout" 2>"${OUT_DIR}/traced.stderr"

test -s "${TRACE}"
test "$(stat -c %s "${NATIVE_DATA}")" -eq 96
test "$(stat -c %s "${TRACED_DATA}")" -eq 96
cmp "${NATIVE_DATA}" "${TRACED_DATA}"

NATIVE_CORE="$(sed -n '1p' "${OUT_DIR}/native.stdout")"
TRACED_CORE="$(sed -n '1p' "${OUT_DIR}/traced.stdout")"
test "${NATIVE_CORE}" = "${TRACED_CORE}"
rg -q '^syscalls pid=[0-9]+ tid=[0-9]+ write=96 fsync=0 seek=0 read=96 close=0 mprotect=0 munmap=0 random=16 clock=0$' "${OUT_DIR}/native.stdout"
rg -q '^syscalls pid=[0-9]+ tid=[0-9]+ write=96 fsync=0 seek=0 read=96 close=0 mprotect=0 munmap=0 random=16 clock=0$' "${OUT_DIR}/traced.stdout"
rg -q 'qbdi run done instructions=' "${OUT_DIR}/traced.stderr"

"${CLI}" format convert "${TRACE}" --out "${OUT_DIR}/format.txt"
"${CLI}" analyze summary "${TRACE}" >"${OUT_DIR}/summary.txt"
"${CLI}" analyze thread-summary "${TRACE}" --module x86-complex-syscalls \
  >"${OUT_DIR}/thread-summary.txt"
"${CLI}" analyze function-summary "${TRACE}" >"${OUT_DIR}/function-summary.txt"
"${CLI}" analyze call-tree "${TRACE}" --fold >"${OUT_DIR}/call-tree.txt"

SYSCALL_PC="0x$(objdump -d "${BIN}" | awk '/<raw_syscall6>:/ { inside=1; next } inside && /syscall/ && !found { sub(":", "", $1); found=$1 } END { print found }')"
SIMD_ADDR="0x$(nm -n "${BIN}" | awk '$3 == "simd_output" && !found { found=$1 } END { print found }')"
CHACHA_FN="0x$(nm -n "${BIN}" | awk '$3 == "chacha20_block" && !found { found=$1 } END { print found }')"

"${CLI}" analyze list-code "${TRACE}" --addr "${SYSCALL_PC}" --json \
  >"${OUT_DIR}/syscalls.json"
"${CLI}" analyze list-code "${TRACE}" --addr "${CHACHA_FN}" --limit 2 \
  >"${OUT_DIR}/chacha-calls.txt"
LAST_T="$(awk 'BEGIN { max=0 } /^[0-9]+[[:space:]]/ { if ($5 > max) max=$5 } END { print max }' "${OUT_DIR}/thread-summary.txt")"
test "${LAST_T}" -gt 1000
"${CLI}" analyze read-memory "${TRACE}" --t "${LAST_T}" --addr "${SIMD_ADDR}:64" \
  --fallback last-read --json >"${OUT_DIR}/simd-memory.json"
"${CLI}" analyze list-memory "${TRACE}" --addr "${SIMD_ADDR}" --limit 20 --json \
  >"${OUT_DIR}/simd-access.json"
"${CLI}" analyze find-buffer "${TRACE}" --hex "$(xxd -p -c 256 "${TRACED_DATA}" | cut -c1-32)" \
  --t "1:${LAST_T}" --limit 5 >"${OUT_DIR}/find-payload.txt"

SYSCALL_COUNT="$(rg -c '"anchor":' "${OUT_DIR}/syscalls.json")"
test "${SYSCALL_COUNT}" -eq 13
rg -q $'\tsyscall\t' "${OUT_DIR}/format.txt"
rg -q 'format: TRAGENT v2\.0 arch=2' "${OUT_DIR}/summary.txt"
rg -q 'instructions: [1-9][0-9][0-9][0-9]' "${OUT_DIR}/summary.txt"
rg -q '0x[0-9a-f]+' "${OUT_DIR}/chacha-calls.txt"
rg -q '"value_hex"' "${OUT_DIR}/simd-access.json"
rg -q 'Find Buffer' "${OUT_DIR}/find-payload.txt"

WIDE_COUNT="$(rg -c '/16=' "${OUT_DIR}/format.txt" || true)"
if [[ "${WIDE_COUNT}" -gt 0 ]]; then
  rg -q '/16=.*value_len=0:flags=0x10004' "${OUT_DIR}/format.txt"
fi

echo "x86 complex transforms + syscall regression passed"
echo "${TRACED_CORE}"
echo "instructions=${LAST_T} syscalls=${SYSCALL_COUNT} wide_accesses=${WIDE_COUNT}"
echo "trace=${TRACE}"
