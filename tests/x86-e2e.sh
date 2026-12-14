#!/usr/bin/env bash
# free signals: https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
TRACE_AGENT_DIR="${ROOT_DIR}/trace-agent"
BUILD_DIR="${ROOT_DIR}/tests/build"
OUT_DIR="${ROOT_DIR}/tests/out"
FIXTURE="${ROOT_DIR}/tests/fixtures/x86_trace_algorithms.c"
BIN="${BUILD_DIR}/x86-trace-algorithms"
CLI="${TRACE_AGENT_DIR}/target/debug/trace-agent"
TRACE_A="${OUT_DIR}/x86-algorithms-a.tracebin"
TRACE_B="${OUT_DIR}/x86-algorithms-b.tracebin"

mkdir -p "${BUILD_DIR}" "${OUT_DIR}"
find "${OUT_DIR}" -maxdepth 1 -type f -delete

cc -std=c11 -O1 -g3 -Wall -Wextra -fno-omit-frame-pointer -fno-pie -no-pie \
  -o "${BIN}" "${FIXTURE}"

(cd "${TRACE_AGENT_DIR}" && cargo build)
"${CLI}" trace run --out "${TRACE_A}" --snapshot-interval 64 "${BIN}" -- 1 \
  >"${OUT_DIR}/target-a.stdout" 2>"${OUT_DIR}/target-a.stderr" || true
"${CLI}" trace run --out "${TRACE_B}" --snapshot-interval 64 "${BIN}" -- 2 \
  >"${OUT_DIR}/target-b.stdout" 2>"${OUT_DIR}/target-b.stderr" || true

test -s "${TRACE_A}"
test -s "${TRACE_B}"

BUFFER_ADDR="0x$(nm -n "${BIN}" | awk '$3 == "trace_buffer" { print $1; exit }')"
TABLE_FN="0x$(nm -n "${BIN}" | awk '$3 == "table_mix" { print $1; exit }')"
MAX_NOP_FN="0x$(nm -n "${BIN}" | awk '$3 == "max_length_instruction" { print $1; exit }')"

run() {
  local name="$1"
  shift
  "$@" >"${OUT_DIR}/${name}.txt"
  test -s "${OUT_DIR}/${name}.txt"
}

"${CLI}" format convert "${TRACE_A}" --out "${OUT_DIR}/format.txt"
test -s "${OUT_DIR}/format.txt"

run summary "${CLI}" analyze summary "${TRACE_A}"
run thread-summary "${CLI}" analyze thread-summary "${TRACE_A}" --module x86-trace-algorithms
run function-summary "${CLI}" analyze function-summary "${TRACE_A}"
run list-code "${CLI}" analyze list-code "${TRACE_A}" --addr "${TABLE_FN}" --limit 4
run max-instruction "${CLI}" analyze list-code "${TRACE_A}" --addr "${MAX_NOP_FN}" --json

LAST_T="$(awk 'BEGIN { max=0 } /^[0-9]+[[:space:]]/ { if ($5 > max) max=$5 } END { print max }' "${OUT_DIR}/thread-summary.txt")"
FUNC_T="$(sed -n 's/^t=\([0-9][0-9]*\).*/\1/p' "${OUT_DIR}/list-code.txt" | head -1)"
test "${LAST_T}" -gt 0
test -n "${FUNC_T}"

run find-buffer "${CLI}" analyze find-buffer "${TRACE_A}" --string TRACE-X86-BUFFER --t "1:${LAST_T}"
run track-buffer "${CLI}" analyze track-buffer "${TRACE_A}" --addr "${BUFFER_ADDR}:16" --t "1:${LAST_T}" --group-by writer-pc
run call-tree "${CLI}" analyze call-tree "${TRACE_A}" --fold
run find-reg-value "${CLI}" analyze find-reg-value "${TRACE_A}" --value 0x14599ee2
run read-memory "${CLI}" analyze read-memory "${TRACE_A}" --t "${LAST_T}" --addr "${BUFFER_ADDR}:16" --fallback last-read --explain
run slice-memory "${CLI}" analyze slice-memory "${TRACE_A}" --t "${LAST_T}" --addr "${BUFFER_ADDR}:16" --limit 16 --depth 1
run window "${CLI}" analyze window "${TRACE_A}" --t "${FUNC_T}" --before 4 --after 8 --json
run list-memory "${CLI}" analyze list-memory "${TRACE_A}" --addr "${BUFFER_ADDR}" --limit 8 --before 1 --after 1
run list-calls "${CLI}" analyze list-calls "${TRACE_A}" --func "${TABLE_FN}" --json
run diff "${CLI}" analyze diff "${TRACE_A}" "${TRACE_B}" --compare mem --strategy pc
run table-access "${CLI}" analyze table-access "${TRACE_A}" --limit 10
run list-register "${CLI}" analyze list-register "${TRACE_A}" --reg rax

REG_T="$(sed -n 's/^t=\([0-9][0-9]*\).*/\1/p' "${OUT_DIR}/list-register.txt" | head -1)"
test -n "${REG_T}"
run slice-value "${CLI}" analyze slice-value "${TRACE_A}" --t "${REG_T}" --reg rax --depth 2
run read-register "${CLI}" analyze read-register "${TRACE_A}" --t "${REG_T}" --reg rax

rg -q 'format: TRAGENT v2\.0 arch=2' "${OUT_DIR}/summary.txt"
rg -q 'TRACE-X86-BUFFER' "${OUT_DIR}/find-buffer.txt"
rg -q 'Track Buffer' "${OUT_DIR}/track-buffer.txt"
rg -q '^base=.*count=.*scale=' "${OUT_DIR}/table-access.txt"
rg -q 'reason=mem' "${OUT_DIR}/diff.txt"
rg -q 'rax=' "${OUT_DIR}/read-register.txt"
rg -q 'nop' "${OUT_DIR}/format.txt"
rg -q '"size": 15' "${OUT_DIR}/max-instruction.txt"
rg -q '"rdi"' "${OUT_DIR}/list-calls.txt"
rg -q '"ret": [0-9]' "${OUT_DIR}/list-calls.txt"
rg -q 'qbdi run done instructions=' "${OUT_DIR}/target-a.stderr"
rg -q 'qbdi run done instructions=' "${OUT_DIR}/target-b.stderr"
rg -q '^variant=1 .*marker=14599ee2 first=d0 last=51$' "${OUT_DIR}/target-a.stdout"
rg -q '^variant=2 .*marker=14599ee1 ' "${OUT_DIR}/target-b.stdout"

echo "x86 end-to-end analysis regression passed"
echo "trace=${TRACE_A}"
echo "last_t=${LAST_T} table_mix_t=${FUNC_T} buffer=${BUFFER_ADDR}"
