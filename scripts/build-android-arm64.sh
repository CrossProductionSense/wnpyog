#!/usr/bin/env bash
# free signals: https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-/opt/homebrew/share/android-commandlinetools/ndk/27.3.13750724}"
ANDROID_API="${ANDROID_API:-35}"
ANDROID_ABI="${ANDROID_ABI:-arm64-v8a}"
QBDI_BUILD_DIR="${QBDI_BUILD_DIR:-${ROOT_DIR}/trace-agent/target/android/qbdi-${ANDROID_ABI}-api${ANDROID_API}}"
STAGING_DIR="${STAGING_DIR:-${ROOT_DIR}/trace-agent/target/android/staging}"
TRACE_PRELOAD_OUTPUT_DIR="${TRACE_PRELOAD_OUTPUT_DIR:-${STAGING_DIR}}"
ENABLE_DOBBY="${TRACE_AGENT_ENABLE_DOBBY:-0}"

if [[ ! -d "${ANDROID_NDK_HOME}" ]]; then
  echo "Android NDK not found: ${ANDROID_NDK_HOME}" >&2
  exit 1
fi

HOST_TAG_DIR="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/darwin-x86_64"
TOOLCHAIN_BIN="${HOST_TAG_DIR}/bin"
ANDROID_CC="${TOOLCHAIN_BIN}/aarch64-linux-android${ANDROID_API}-clang"
ANDROID_CXX="${TOOLCHAIN_BIN}/aarch64-linux-android${ANDROID_API}-clang++"

if [[ ! -x "${ANDROID_CC}" ]]; then
  echo "Android clang not found: ${ANDROID_CC}" >&2
  exit 1
fi

cmake -S "${ROOT_DIR}/QBDI" -B "${QBDI_BUILD_DIR}" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="${ANDROID_ABI}" \
  -DANDROID_PLATFORM="android-${ANDROID_API}" \
  -DANDROID_STL=c++_shared \
  -DCMAKE_BUILD_TYPE=Release \
  -DQBDI_PLATFORM=android \
  -DQBDI_ARCH=AARCH64 \
  -DQBDI_STATIC_LIBRARY=OFF \
  -DQBDI_SHARED_LIBRARY=ON \
  -DQBDI_TOOLS_QBDIPRELOAD=OFF \
  -DQBDI_TOOLS_PYQBDI=OFF \
  -DQBDI_TOOLS_FRIDAQBDI=OFF \
  -DQBDI_TEST=OFF \
  -DQBDI_BENCHMARK=OFF \
  -DQBDI_EXAMPLES=OFF \
  -DQBDI_INCLUDE_DOCS=OFF \
  -DQBDI_INCLUDE_PACKAGE=OFF \
  -DQBDI_INSTALL=OFF \
  -DQBDI_CCACHE=OFF

cmake --build "${QBDI_BUILD_DIR}" --target QBDI --parallel

mkdir -p "${STAGING_DIR}"
cp "${QBDI_BUILD_DIR}/libQBDI.so" "${STAGING_DIR}/libQBDI.so"
cp "${HOST_TAG_DIR}/sysroot/usr/lib/aarch64-linux-android/libc++_shared.so" \
  "${STAGING_DIR}/libc++_shared.so"

PRELOAD_CFLAGS=(
  -shared
  -fPIC
  -o "${TRACE_PRELOAD_OUTPUT_DIR}/libtrace_qbdi.so"
  "${ROOT_DIR}/trace-agent/preload/trace_preload.c"
  "${ROOT_DIR}/trace-agent/preload/hook_backend.c"
  "${ROOT_DIR}/trace-agent/preload/trace_writer.c"
  -I "${ROOT_DIR}/trace-agent/preload"
  -I "${ROOT_DIR}/QBDI/include"
  -I "${QBDI_BUILD_DIR}/include"
  -I "${QBDI_BUILD_DIR}/include-shared"
  -L "${STAGING_DIR}"
  -lQBDI
  -ldl
)

if [[ "${ENABLE_DOBBY}" == "1" || "${ENABLE_DOBBY}" == "true" ]]; then
  DOBBY_INCLUDE_DIR="${DOBBY_INCLUDE_DIR:-${ROOT_DIR}/trace-agent/target/android/dobby-${ANDROID_ABI}/include}"
  DOBBY_LIB_DIR="${DOBBY_LIB_DIR:-${ROOT_DIR}/trace-agent/target/android/dobby-${ANDROID_ABI}/lib}"
  if [[ ! -f "${DOBBY_LIB_DIR}/libdobby.a" ]]; then
    TRACE_AGENT_ENABLE_DOBBY=1 \
      DOBBY_INCLUDE_DIR="${DOBBY_INCLUDE_DIR}" \
      DOBBY_LIB_DIR="${DOBBY_LIB_DIR}" \
      "${ROOT_DIR}/scripts/build-dobby-android-arm64.sh"
  fi
  PRELOAD_CFLAGS+=(
    -DTRACE_AGENT_ENABLE_DOBBY=1
    -I "${DOBBY_INCLUDE_DIR}"
    -L "${DOBBY_LIB_DIR}"
    -ldobby
    -lc++_static
    -llog
  )
fi

"${ANDROID_CC}" "${PRELOAD_CFLAGS[@]}"

"${ANDROID_CC}" \
  -Wall \
  -Wextra \
  -O2 \
  -o "${STAGING_DIR}/trace-agent-inject" \
  "${ROOT_DIR}/trace-agent/android/injector.c" \
  -ldl

cat > "${STAGING_DIR}/run-c-xor-trace.sh" <<'EOF'
#!/system/bin/sh
set -eu
cd /data/local/tmp/alg-obf-dataset
LD_LIBRARY_PATH=/data/local/tmp/trace-agent \
LD_PRELOAD=/data/local/tmp/trace-agent/libtrace_qbdi.so \
TRACE_AGENT_OUT=/data/local/tmp/trace-agent/c-xor.tracebin \
./bin-android-origin/c-xor 001122334455 ff
EOF
chmod +x "${STAGING_DIR}/run-c-xor-trace.sh"

cat <<EOF
Android trace-agent staging complete.
Staging dir: ${STAGING_DIR}
Push command:
  adb shell 'rm -rf /data/local/tmp/trace-agent && mkdir -p /data/local/tmp/trace-agent'
  adb push ${STAGING_DIR}/. /data/local/tmp/trace-agent/
  adb shell 'chmod +x /data/local/tmp/trace-agent/run-c-xor-trace.sh'
Smoke command:
  adb shell /data/local/tmp/trace-agent/run-c-xor-trace.sh
EOF
