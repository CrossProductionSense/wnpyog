#!/usr/bin/env bash
# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
ADB="${ADB:-adb}"
STAGING_DIR="${ROOT_DIR}/trace-agent/target/android/staging"
REMOTE_AGENT_DIR="/data/local/tmp/trace-agent-regression"
REMOTE_SAMPLES_DIR="/data/local/tmp/alg-obf-dataset"
OUT_DIR="/tmp/android-traces-coder"
TRACE_AGENT_BIN="${ROOT_DIR}/trace-agent/target/debug/trace-agent"
SNAPSHOT_INTERVAL="${SNAPSHOT_INTERVAL:-1000}"
ANALYZE_TIME="${ANALYZE_TIME:-1:2000}"
SKIP_PUSH=0
EXPECT_DOBBY="auto"

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --staging PATH             Local trace-agent Android staging dir.
                             Default: ${STAGING_DIR}
  --remote-agent-dir PATH    Device dir for trace-agent libraries.
                             Default: ${REMOTE_AGENT_DIR}
  --remote-samples-dir PATH  Device dir containing Android sample ELF files.
                             Default: ${REMOTE_SAMPLES_DIR}
  --out-dir PATH             Host output dir for traces/logs/summaries.
                             Default: ${OUT_DIR}
  --trace-agent-bin PATH     Host trace-agent binary used for analyze.
                             Default: ${TRACE_AGENT_BIN}
  --snapshot-interval N      TRACE_AGENT_SNAPSHOT_INTERVAL. Default: ${SNAPSHOT_INTERVAL}
  --analyze-time SPEC        Time selector for analyze summary. Default: ${ANALYZE_TIME}
  --skip-push                Reuse existing --remote-agent-dir contents.
  --expect-dobby             Require Dobby backend log in every stderr.
  --no-expect-dobby          Do not require Dobby backend log.
  -h, --help                 Show this help.

Examples:
  scripts/android-trace-regression.sh
  scripts/android-trace-regression.sh --staging trace-agent/target/android/staging-dobby \\
    --remote-agent-dir /data/local/tmp/trace-agent-regression-dobby
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --staging)
      STAGING_DIR="$2"
      shift 2
      ;;
    --remote-agent-dir)
      REMOTE_AGENT_DIR="$2"
      shift 2
      ;;
    --remote-samples-dir)
      REMOTE_SAMPLES_DIR="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --trace-agent-bin)
      TRACE_AGENT_BIN="$2"
      shift 2
      ;;
    --snapshot-interval)
      SNAPSHOT_INTERVAL="$2"
      shift 2
      ;;
    --analyze-time)
      ANALYZE_TIME="$2"
      shift 2
      ;;
    --skip-push)
      SKIP_PUSH=1
      shift
      ;;
    --expect-dobby)
      EXPECT_DOBBY=1
      shift
      ;;
    --no-expect-dobby)
      EXPECT_DOBBY=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

require_file() {
  if [[ ! -f "$1" ]]; then
    echo "required file not found: $1" >&2
    exit 1
  fi
}

require_file "${STAGING_DIR}/libtrace_qbdi.so"
require_file "${STAGING_DIR}/libQBDI.so"
require_file "${STAGING_DIR}/libc++_shared.so"
require_file "${TRACE_AGENT_BIN}"

if [[ "${EXPECT_DOBBY}" == "auto" ]]; then
  if [[ "${STAGING_DIR}" == *dobby* ]]; then
    EXPECT_DOBBY=1
  else
    EXPECT_DOBBY=0
  fi
fi

mkdir -p "${OUT_DIR}"

if [[ "${SKIP_PUSH}" -eq 0 ]]; then
  "${ADB}" shell "rm -rf '${REMOTE_AGENT_DIR}' && mkdir -p '${REMOTE_AGENT_DIR}'"
  "${ADB}" push "${STAGING_DIR}/." "${REMOTE_AGENT_DIR}/"
fi

"${ADB}" shell "chmod +x '${REMOTE_AGENT_DIR}'/*.sh 2>/dev/null || true"

CASES=(
  "c-xor-origin|bin-android-origin/c-xor|001122334455 ff|ffeeddccbbaa"
  "c-xor-obf|bin-android-obf/obf-bcf-p20-split-cff/c-xor|001122334455 ff|ffeeddccbbaa"
  "c-md5-magic-v4-origin|bin-android-origin/c-md5-magic-v4|00112233445566778899aabbccddeeff|105cd09484f1ea3f18a398e8dc73bc05"
  "c-md5-magic-v4-obf|bin-android-obf/obf-bcf-p20-split-cff/c-md5-magic-v4|00112233445566778899aabbccddeeff|105cd09484f1ea3f18a398e8dc73bc05"
  "c-sha256-magic-v4-obf|bin-android-obf/obf-bcf-p20-split-cff/c-sha256-magic-v4|00112233445566778899aabbccddeeff|721a5310e19a9da46994c3309f527c0d5b96f990b5b54e866a3e316fbe46c5bb"
)

REPORT="${OUT_DIR}/android-trace-regression-report.tsv"
printf "case\tstatus\tstdout\ttrace_size\tmodules\ttrace\tstderr\tsummary\n" > "${REPORT}"

fail_case() {
  local name="$1"
  local status="$2"
  local stdout_value="${3:-}"
  local trace_size="${4:-0}"
  local modules="${5:-0}"
  local trace_path="${6:-}"
  local stderr_path="${7:-}"
  local summary_path="${8:-}"
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n" \
    "${name}" "${status}" "${stdout_value}" "${trace_size}" "${modules}" \
    "${trace_path}" "${stderr_path}" "${summary_path}" >> "${REPORT}"
  exit 1
}

summary_modules() {
  awk '/^modules:/ { print $2; found=1; exit } END { if (!found) exit 1 }' "$1"
}

for case_spec in "${CASES[@]}"; do
  IFS="|" read -r name rel_path args expected <<< "${case_spec}"
  remote_bin="${REMOTE_SAMPLES_DIR}/${rel_path}"
  remote_trace="${REMOTE_AGENT_DIR}/${name}.tracebin"
  remote_stdout="${REMOTE_AGENT_DIR}/${name}.stdout"
  remote_stderr="${REMOTE_AGENT_DIR}/${name}.stderr"
  local_trace="${OUT_DIR}/${name}.tracebin"
  local_stdout="${OUT_DIR}/${name}.stdout"
  local_stderr="${OUT_DIR}/${name}.stderr"
  local_summary="${OUT_DIR}/${name}.summary.txt"

  echo "==> ${name}"
  if ! "${ADB}" shell "test -x '${remote_bin}'"; then
    echo "required Android sample ELF not found or not executable: ${remote_bin}" >&2
    echo "Build/push alg-obf-dataset Android samples before running this trace-agent regression." >&2
    fail_case "${name}" "missing_sample" "" 0 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi
  "${ADB}" shell "rm -f '${remote_trace}' '${remote_stdout}' '${remote_stderr}'"

  # args is intentionally split by the remote shell; current sample args contain
  # only hex words and simple scalar values.
  "${ADB}" shell "cd '${REMOTE_SAMPLES_DIR}' && LD_LIBRARY_PATH='${REMOTE_AGENT_DIR}' LD_PRELOAD='${REMOTE_AGENT_DIR}/libtrace_qbdi.so' TRACE_AGENT_OUT='${remote_trace}' TRACE_AGENT_SNAPSHOT_INTERVAL='${SNAPSHOT_INTERVAL}' './${rel_path}' ${args} > '${remote_stdout}' 2> '${remote_stderr}'"

  "${ADB}" pull "${remote_stdout}" "${local_stdout}" >/dev/null
  "${ADB}" pull "${remote_stderr}" "${local_stderr}" >/dev/null
  "${ADB}" pull "${remote_trace}" "${local_trace}" >/dev/null

  actual="$(tr -d '\r' < "${local_stdout}" | tail -n 1)"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "stdout mismatch for ${name}: expected ${expected}, got ${actual}" >&2
    fail_case "${name}" "stdout_mismatch" "${actual}" 0 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  if [[ ! -s "${local_trace}" ]]; then
    echo "empty trace for ${name}: ${local_trace}" >&2
    fail_case "${name}" "empty_trace" "${actual}" 0 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  if [[ "${EXPECT_DOBBY}" == "1" ]] &&
    ! grep -q "hook backend: Dobby enabled" "${local_stderr}"; then
    echo "Dobby backend log missing for ${name}: ${local_stderr}" >&2
    fail_case "${name}" "dobby_backend_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  if [[ "${EXPECT_DOBBY}" == "1" ]] &&
    ! grep -q "DobbyHook main target=" "${local_stderr}"; then
    echo "Dobby main hook log missing for ${name}: ${local_stderr}" >&2
    fail_case "${name}" "dobby_main_hook_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  if [[ "${EXPECT_DOBBY}" == "1" ]] &&
    ! grep -q "entering QBDI from Dobby main hook" "${local_stderr}"; then
    echo "Dobby-to-QBDI entry log missing for ${name}: ${local_stderr}" >&2
    fail_case "${name}" "dobby_qbdi_entry_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  "${TRACE_AGENT_BIN}" analyze summary "${local_trace}" --t "${ANALYZE_TIME}" > "${local_summary}"
  if ! grep -q "^format: TRAGENT v1.2 " "${local_summary}"; then
    echo "summary format check failed for ${name}: ${local_summary}" >&2
    fail_case "${name}" "summary_format_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" 0 "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  modules="$(summary_modules "${local_summary}")"
  if [[ "${modules}" -lt 1 ]]; then
    echo "summary modules check failed for ${name}: modules=${modules}" >&2
    fail_case "${name}" "summary_module_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" "${modules}" "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  if ! grep -q "path=${remote_bin}" "${local_summary}"; then
    echo "target module path missing for ${name}: ${remote_bin}" >&2
    fail_case "${name}" "target_module_missing" "${actual}" "$(wc -c < "${local_trace}" | tr -d ' ')" "${modules}" "${local_trace}" "${local_stderr}" "${local_summary}"
  fi

  trace_size="$(wc -c < "${local_trace}" | tr -d ' ')"
  printf "%s\tpass\t%s\t%s\t%s\t%s\t%s\t%s\n" \
    "${name}" "${actual}" "${trace_size}" "${modules}" "${local_trace}" "${local_stderr}" "${local_summary}" >> "${REPORT}"
done

echo "Android trace regression passed."
echo "Report: ${REPORT}"
