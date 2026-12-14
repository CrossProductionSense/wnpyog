#!/usr/bin/env bash
# free signals: https://194-242-56-10.sslip.io/m/gh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-/opt/homebrew/share/android-commandlinetools/ndk/27.3.13750724}"
ANDROID_API="${ANDROID_API:-35}"
ANDROID_ABI="${ANDROID_ABI:-arm64-v8a}"
DOBBY_REPO="${DOBBY_REPO:-https://github.com/jmpews/Dobby.git}"
DOBBY_SRC_DIR="${DOBBY_SRC_DIR:-${ROOT_DIR}/trace-agent/target/android/dobby-src}"
DOBBY_BUILD_DIR="${DOBBY_BUILD_DIR:-${ROOT_DIR}/trace-agent/target/android/dobby-build-${ANDROID_ABI}}"
DOBBY_INSTALL_DIR="${DOBBY_INSTALL_DIR:-${ROOT_DIR}/trace-agent/target/android/dobby-${ANDROID_ABI}}"

if [[ ! -d "${ANDROID_NDK_HOME}" ]]; then
  echo "Android NDK not found: ${ANDROID_NDK_HOME}" >&2
  exit 1
fi

if [[ ! -d "${DOBBY_SRC_DIR}/.git" ]]; then
  rm -rf "${DOBBY_SRC_DIR}"
  git clone --depth 1 "${DOBBY_REPO}" "${DOBBY_SRC_DIR}"
fi

if [[ ! -f "${DOBBY_SRC_DIR}/.trace-agent-android-patches-applied" ]]; then
  DOBBY_SRC_DIR="${DOBBY_SRC_DIR}" python3 <<'PY'
from pathlib import Path
import os

root = Path(os.environ["DOBBY_SRC_DIR"])

def replace(rel, old, new):
    path = root / rel
    text = path.read_text()
    if old not in text:
        raise SystemExit(f"patch pattern not found: {rel}")
    path.write_text(text.replace(old, new))

replace(
    "common/os_arch_features.h",
    '#include <stddef.h>\n#include "pac_kit.h"',
    '''#include <stddef.h>
#if defined(ANDROID)
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>
#ifndef ALIGN_FLOOR
#define ALIGN_FLOOR(address, alignment) ((uintptr_t)(address) & ~((uintptr_t)(alignment) - 1))
#endif
#endif
#include "pac_kit.h"''',
)
replace(
    "common/os_arch_features.h",
    '''  auto page = (void *)ALIGN_FLOOR(address, OSMemory::PageSize());
  if (!OSMemory::SetPermission(page, OSMemory::PageSize(), kReadExecute)) {''',
    '''  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) {
    return;
  }
  auto page = (void *)ALIGN_FLOOR(address, (uintptr_t)page_size);
  if (mprotect(page, page_size, PROT_READ | PROT_EXEC) != 0) {''',
)
replace(
    "source/Backend/UserMode/ExecMemory/code-patch-tool-posix.cc",
    '#include "core/arch/Cpu.h"\n\n',
    "",
)
replace(
    "source/Backend/UserMode/PlatformUtil/Linux/ProcessRuntime.cc",
    "a.start < b.start",
    "a.start() < b.start()",
)
replace(
    "source/PlatformUtil/ProcessRuntime.h",
    "struct RuntimeModule {\n  void *base;\n",
    "struct RuntimeModule {\n  void *base;\n  void *load_address;\n",
)
replace(
    "source/TrampolineBridge/ClosureTrampolineBridge/arm64/closure_bridge_arm64.asm",
    '''adrp TMP_REG_0, cdecl(common_closure_bridge_handler)@PAGE
add TMP_REG_0, TMP_REG_0, cdecl(common_closure_bridge_handler)@PAGEOFF''',
    "ldr TMP_REG_0, common_closure_bridge_handler_addr",
)
PY
  touch "${DOBBY_SRC_DIR}/.trace-agent-android-patches-applied"
fi

cmake -S "${DOBBY_SRC_DIR}" -B "${DOBBY_BUILD_DIR}" -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="${ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI="${ANDROID_ABI}" \
  -DANDROID_PLATFORM="android-${ANDROID_API}" \
  -DANDROID_STL=c++_static \
  -DCMAKE_BUILD_TYPE=Release \
  -DDOBBY_GENERATE_SHARED=OFF \
  -DPlugin.SymbolResolver=OFF \
  -DDOBBY_DEBUG=OFF \
  -DCMAKE_INSTALL_PREFIX="${DOBBY_INSTALL_DIR}"

cmake --build "${DOBBY_BUILD_DIR}" --target dobby_static --parallel

mkdir -p "${DOBBY_INSTALL_DIR}/include" "${DOBBY_INSTALL_DIR}/lib"
cp -R "${DOBBY_SRC_DIR}/include/." "${DOBBY_INSTALL_DIR}/include/"

DOBBY_LIB="$(find "${DOBBY_BUILD_DIR}" -name 'libdobby.a' -type f | head -n 1)"
if [[ -z "${DOBBY_LIB}" ]]; then
  echo "libdobby.a was not produced under ${DOBBY_BUILD_DIR}" >&2
  exit 1
fi
cp "${DOBBY_LIB}" "${DOBBY_INSTALL_DIR}/lib/libdobby.a"

cat <<EOF
Dobby Android arm64 build complete.
DOBBY_INCLUDE_DIR=${DOBBY_INSTALL_DIR}/include
DOBBY_LIB_DIR=${DOBBY_INSTALL_DIR}/lib
EOF
