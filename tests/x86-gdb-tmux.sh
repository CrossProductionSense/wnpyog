#!/usr/bin/env bash
# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
BUILD_DIR="${ROOT_DIR}/tests/build"
OUT_DIR="${ROOT_DIR}/tests/out"
BIN="${BUILD_DIR}/x86-trace-algorithms"
COMMANDS="${OUT_DIR}/gdb-commands.txt"
LOG="${OUT_DIR}/gdb-tmux.txt"
DONE="${OUT_DIR}/gdb-tmux.done"
SESSION="trace-agent-gdb-check-$$"

if [[ ! -x "${BIN}" ]]; then
  echo "missing test binary; run tests/x86-e2e.sh first" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
rm -f "${LOG}" "${DONE}"
cat >"${COMMANDS}" <<'GDB'
set pagination off
set confirm off
break max_length_instruction
break table_mix
break xor_transform
run 1
printf "GDB_MAX_INSN\n"
set $trace_start = $rip
x/15bx $rip
si
printf "GDB_MAX_INSN_STEP="
p/x $rip - $trace_start
continue
printf "GDB_TABLE_ARGS\n"
info registers rdi rsi rdx rip
x/4wx $rdi
continue
printf "GDB_XOR_ARGS\n"
info registers rdi rsi rdx rip
x/16bx $rdi
continue
printf "GDB_TABLE_AFTER_XOR\n"
info registers rdi rsi rdx rip
x/16bx $rsi
continue
GDB

cleanup() {
  tmux kill-session -t "${SESSION}" 2>/dev/null || true
}
trap cleanup EXIT

tmux new-session -d -s "${SESSION}" -c "${ROOT_DIR}" \
  "gdb -q -batch -x '${COMMANDS}' '${BIN}' >'${LOG}' 2>&1; touch '${DONE}'"

for _ in $(seq 1 100); do
  [[ -f "${DONE}" ]] && break
  sleep 0.1
done
test -f "${DONE}"

rg -q 'GDB_MAX_INSN' "${LOG}"
rg -q 'GDB_MAX_INSN_STEP=.*0xf|\$[0-9]+ = 0xf' "${LOG}"
rg -q 'GDB_TABLE_ARGS' "${LOG}"
rg -q 'rdi[[:space:]]+0x404040' "${LOG}"
rg -q 'rsi[[:space:]]+0x4040c0' "${LOG}"
rg -q 'rdx[[:space:]]+0x10' "${LOG}"
rg -q 'GDB_XOR_ARGS' "${LOG}"
rg -q '0x41[[:space:]]+0x4c[[:space:]]+0x47[[:space:]]+0x4f' "${LOG}"
rg -q 'GDB_TABLE_AFTER_XOR' "${LOG}"
rg -q '0xd0[[:space:]]+0x21[[:space:]]+0x91[[:space:]]+0x6e' "${LOG}"

echo "x86 tmux+gdb regression passed"
echo "log=${LOG}"
