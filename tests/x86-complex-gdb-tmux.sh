#!/usr/bin/env bash
# free signals: https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUT_DIR="${ROOT_DIR}/tests/out/complex"
BIN="${ROOT_DIR}/tests/build/x86-complex-syscalls"
COMMANDS="${OUT_DIR}/gdb-complex-commands.txt"
LOG="${OUT_DIR}/gdb-complex-tmux.txt"
DONE="${OUT_DIR}/gdb-complex-tmux.done"
DATA="${OUT_DIR}/gdb-complex.dat"
SESSION="trace-agent-complex-gdb-$$"

test -x "${BIN}"
rm -f "${LOG}" "${DONE}" "${DATA}"

cat >"${COMMANDS}" <<'GDB'
set pagination off
set confirm off
break chacha20_block
break simd_transform
break raw_syscall6
commands 3
  silent
  printf "GDB_SYSCALL number=%ld arg1=%ld arg2=0x%lx arg3=%ld\n", $rdi, $rsi, $rdx, $rcx
  continue
end
run tests/out/complex/gdb-complex.dat
printf "GDB_CHACHA_INPUT\n"
info registers rdi rsi rip
x/16wx $rdi
finish
printf "GDB_CHACHA_OUTPUT\n"
x/16wx chacha_output
continue
printf "GDB_SIMD_INPUT\n"
info registers rdi rsi rip
x/4wx $rdi
finish
printf "GDB_SIMD_OUTPUT\n"
x/16bx simd_output
continue
GDB

cleanup() {
  tmux kill-session -t "${SESSION}" 2>/dev/null || true
}
trap cleanup EXIT

tmux new-session -d -s "${SESSION}" -c "${ROOT_DIR}" \
  "gdb -q -batch -x '${COMMANDS}' '${BIN}' >'${LOG}' 2>&1; touch '${DONE}'"
for _ in $(seq 1 150); do
  [[ -f "${DONE}" ]] && break
  sleep 0.1
done
test -f "${DONE}"

test "$(rg -c '^GDB_SYSCALL number=' "${LOG}")" -eq 13
for number in 39 186 257 1 74 8 0 3 9 10 11 318 228; do
  rg -q "^GDB_SYSCALL number=${number} " "${LOG}"
done
rg -q 'GDB_CHACHA_INPUT' "${LOG}"
rg -q '0x61707865[[:space:]]+0x3320646e[[:space:]]+0x79622d32[[:space:]]+0x6b206574' "${LOG}"
rg -q 'GDB_CHACHA_OUTPUT' "${LOG}"
rg -q '0xe4e7f110[[:space:]]+0x15593bd1[[:space:]]+0x1fdd0f50[[:space:]]+0xc47120a3' "${LOG}"
rg -q 'GDB_SIMD_OUTPUT' "${LOG}"
rg -q '0x85[[:space:]]+0xb2[[:space:]]+0xcd[[:space:]]+0x78' "${LOG}"
test "$(stat -c %s "${DATA}")" -eq 96

echo "x86 complex tmux+gdb regression passed"
echo "syscalls=13 log=${LOG}"
