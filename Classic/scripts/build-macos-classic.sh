#!/usr/bin/env bash
# Zero-CMake, zero-Homebrew build for CoreVeto Classic for macOS (OS X 10.9 – macOS 13+).
# Produces universal (x86_64=10.9, arm64=11.0) CoreVetoClassic.app, .zip, and .dmg.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CLASSIC_DIR="${ROOT_DIR}/Classic"
BUILD_DIR="${CLASSIC_DIR}/build"
DIST_DIR="${ROOT_DIR}/dist"
GEN_DIR="${BUILD_DIR}/generated"

MBEDTLS_VER="3.6.8"
MBEDTLS_URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/mbedtls-${MBEDTLS_VER}.tar.bz2"
MBEDTLS_SHA256="bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"
MBEDTLS_TAR="${MBEDTLS_CACHE_TAR:-${BUILD_DIR}/mbedtls-${MBEDTLS_VER}.tar.bz2}"
MBEDTLS_SRC="${BUILD_DIR}/mbedtls-${MBEDTLS_VER}"

mkdir -p "${BUILD_DIR}" "${GEN_DIR}" "${DIST_DIR}"

if [[ ! -f "${MBEDTLS_TAR}" ]]; then
  echo "==> Downloading mbedTLS ${MBEDTLS_VER}..."
  curl -fsSL -o "${MBEDTLS_TAR}" "${MBEDTLS_URL}"
fi
echo "==> Verifying mbedTLS ${MBEDTLS_VER} SHA-256..."
echo "${MBEDTLS_SHA256}  ${MBEDTLS_TAR}" | shasum -a 256 -c -

if [[ ! -d "${MBEDTLS_SRC}" ]]; then
  echo "==> Extracting mbedTLS ${MBEDTLS_VER}..."
  tar -xjf "${MBEDTLS_TAR}" -C "${BUILD_DIR}"
fi

echo "==> Generating ca_bundle.h from /etc/ssl/cert.pem..."
python3 "${CLASSIC_DIR}/scripts/generate-ca-bundle.py" /etc/ssl/cert.pem "${GEN_DIR}/ca_bundle.h"

USER_CFG="${CLASSIC_DIR}/config/mbedtls_classic_config.h"
MBED_INCS=(
  "-I${MBEDTLS_SRC}/include"
  "-I${MBEDTLS_SRC}/library"
  "-I${MBEDTLS_SRC}/3rdparty/everest/include"
  "-I${MBEDTLS_SRC}/3rdparty/p256-m"
  "-I${MBEDTLS_SRC}/3rdparty/p256-m/p256-m"
)
CORE_SRCS=(
  "${CLASSIC_DIR}/src/ed25519_verify.c"
  "${CLASSIC_DIR}/src/dns_wire.c"
  "${CLASSIC_DIR}/src/blocklist.c"
  "${CLASSIC_DIR}/src/keyword_match.c"
  "${CLASSIC_DIR}/src/policy.c"
  "${CLASSIC_DIR}/src/context_brain.c"
)
ENGINE_SRCS=(
  "${CLASSIC_DIR}/src/macos_compat.c"
  "${CLASSIC_DIR}/src/tls_client_posix.c"
  "${CLASSIC_DIR}/src/dns_server_posix.c"
  "${CLASSIC_DIR}/src/pf_firewall.c"
  "${CLASSIC_DIR}/src/hosts_macos.c"
  "${CLASSIC_DIR}/src/browser_policy_macos.c"
  "${CLASSIC_DIR}/src/process_guard_macos.c"
  "${CLASSIC_DIR}/src/extension_watchdog_macos.c"
  "${CLASSIC_DIR}/src/legacy_prereqs_macos.c"
  "${CLASSIC_DIR}/src/daemon_macos.c"
)

build_mbedtls_arch() {
  local ARCH="$1"
  local MINVER="$2"
  local OUT_DIR="${BUILD_DIR}/mbedtls-${ARCH}"
  local LIB="${OUT_DIR}/libmbedall.a"
  if [[ -f "${LIB}" ]]; then
    return 0
  fi
  mkdir -p "${OUT_DIR}"
  echo "==> Compiling mbedTLS ${MBEDTLS_VER} for ${ARCH} (min=${MINVER})..."
  local OBJS=()
  local CFGS=(-arch "${ARCH}" "-mmacosx-version-min=${MINVER}" -O2 -DMBEDTLS_USER_CONFIG_FILE="\"${USER_CFG}\"" "${MBED_INCS[@]}")
  local JOBS=()
  local COUNT=0
  for f in "${MBEDTLS_SRC}"/library/*.c \
           "${MBEDTLS_SRC}/3rdparty/everest/library/everest.c" \
           "${MBEDTLS_SRC}/3rdparty/everest/library/x25519.c" \
           "${MBEDTLS_SRC}/3rdparty/everest/library/Hacl_Curve25519_joined.c" \
           "${MBEDTLS_SRC}"/3rdparty/p256-m/*.c \
           "${MBEDTLS_SRC}"/3rdparty/p256-m/p256-m/*.c; do
    local BASE="$(echo "$f" | sed 's|[^a-zA-Z0-9]|_|g').o"
    local OBJ="${OUT_DIR}/${BASE}"
    OBJS+=("${OBJ}")
    clang "${CFGS[@]}" -c "$f" -o "$OBJ" &
    COUNT=$((COUNT + 1))
    if (( COUNT >= 8 )); then
      wait
      COUNT=0
    fi
  done
  wait
  ar rcs "${LIB}" "${OBJS[@]}"
}

# 1. Host unit tests
HOST_ARCH="$(uname -m)"
HOST_MIN="11.0"
[[ "${HOST_ARCH}" == "x86_64" ]] && HOST_MIN="10.9"
build_mbedtls_arch "${HOST_ARCH}" "${HOST_MIN}"
echo "==> Building & running Classic host unit tests (${HOST_ARCH})..."
clang -std=c11 -O2 -Wall -Wextra \
  -DMBEDTLS_USER_CONFIG_FILE="\"${USER_CFG}\"" \
  -I"${CLASSIC_DIR}/src" -I"${GEN_DIR}" "${MBED_INCS[@]}" \
  "${CORE_SRCS[@]}" "${CLASSIC_DIR}/tests/test_classic.c" \
  "${BUILD_DIR}/mbedtls-${HOST_ARCH}/libmbedall.a" -lm \
  -o "${BUILD_DIR}/test_classic"
"${BUILD_DIR}/test_classic"

# 2. Universal build (x86_64=10.9 + arm64=11.0)
build_mbedtls_arch x86_64 10.9
build_mbedtls_arch arm64 11.0

for ARCH in x86_64 arm64; do
  MIN="11.0"; [[ "${ARCH}" == "x86_64" ]] && MIN="10.9"
  echo "==> Building coreveto-classicd & CoreVetoClassic (${ARCH}, min=${MIN})..."
  COMMON_FLAGS=(-arch "${ARCH}" "-mmacosx-version-min=${MIN}" -O2 -Wall -Wextra -Wno-unused-parameter
    -DMBEDTLS_USER_CONFIG_FILE="\"${USER_CFG}\""
    -I"${CLASSIC_DIR}/src" -I"${GEN_DIR}" "${MBED_INCS[@]}")

  clang -std=c11 "${COMMON_FLAGS[@]}" \
    "${CORE_SRCS[@]}" "${ENGINE_SRCS[@]}" "${CLASSIC_DIR}/src/main_daemon.c" \
    "${BUILD_DIR}/mbedtls-${ARCH}/libmbedall.a" -lpthread -lm \
    -o "${BUILD_DIR}/coreveto-classicd-${ARCH}"

  clang "${COMMON_FLAGS[@]}" -fno-objc-arc \
    "${CORE_SRCS[@]}" "${ENGINE_SRCS[@]}" \
    "${CLASSIC_DIR}/src/window_guard_macos.c" \
    "${CLASSIC_DIR}/src/ui_appkit.m" "${CLASSIC_DIR}/src/main_app.m" \
    "${BUILD_DIR}/mbedtls-${ARCH}/libmbedall.a" \
    -framework Cocoa -framework ApplicationServices -lpthread -lm \
    -o "${BUILD_DIR}/CoreVetoClassic-${ARCH}"
done

echo "==> Creating universal binaries with lipo..."
lipo -create "${BUILD_DIR}/coreveto-classicd-x86_64" "${BUILD_DIR}/coreveto-classicd-arm64" -output "${BUILD_DIR}/coreveto-classicd"
lipo -create "${BUILD_DIR}/CoreVetoClassic-x86_64" "${BUILD_DIR}/CoreVetoClassic-arm64" -output "${BUILD_DIR}/CoreVetoClassic"
strip "${BUILD_DIR}/coreveto-classicd" "${BUILD_DIR}/CoreVetoClassic"

echo "==> Verifying OS X 10.9 Mavericks Mach-O compatibility..."
python3 "${CLASSIC_DIR}/scripts/check-macos109-imports.py" "${BUILD_DIR}/coreveto-classicd"
python3 "${CLASSIC_DIR}/scripts/check-macos109-imports.py" "${BUILD_DIR}/CoreVetoClassic"

echo "==> Assembling CoreVetoClassic.app..."
APP="${DIST_DIR}/CoreVetoClassic.app"
rm -rf "${APP}" "${DIST_DIR}/CoreVeto-Classic-macOS.zip" "${DIST_DIR}/CoreVeto-Classic-macOS.dmg"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Helpers" "${APP}/Contents/Resources"
cp "${BUILD_DIR}/CoreVetoClassic" "${APP}/Contents/MacOS/CoreVetoClassic"
cp "${BUILD_DIR}/coreveto-classicd" "${APP}/Contents/Helpers/coreveto-classicd"
cp "${CLASSIC_DIR}/Packaging/Info.plist" "${APP}/Contents/Info.plist"
cp "${CLASSIC_DIR}/Packaging/com.blockerlab.coreveto.classic.plist" "${APP}/Contents/Resources/com.blockerlab.coreveto.classic.plist"
if [[ -f "${ROOT_DIR}/Packaging/AppIcon.icns" ]]; then
  cp "${ROOT_DIR}/Packaging/AppIcon.icns" "${APP}/Contents/Resources/AppIcon.icns"
fi
chmod 755 "${APP}/Contents/MacOS/CoreVetoClassic" "${APP}/Contents/Helpers/coreveto-classicd"

echo "==> Ad-hoc signing & verifying CoreVetoClassic.app..."
codesign --force --deep --sign - "${APP}"
codesign --verify --deep --strict "${APP}"

echo "==> Packaging ZIP & DMG..."
(cd "${DIST_DIR}" && ditto -c -k --keepParent CoreVetoClassic.app CoreVeto-Classic-macOS.zip)
STAGE="${BUILD_DIR}/dmg-stage"
rm -rf "${STAGE}"
mkdir -p "${STAGE}"
cp -R "${APP}" "${STAGE}/CoreVetoClassic.app"
ln -s /Applications "${STAGE}/Applications"
hdiutil create -volname "CoreVeto Classic" -srcfolder "${STAGE}" -ov -format UDZO "${DIST_DIR}/CoreVeto-Classic-macOS.dmg" >/dev/null
rm -rf "${STAGE}"

ls -lh "${DIST_DIR}/CoreVeto-Classic-macOS."*
echo "==> CoreVeto Classic for macOS build & 10.9 verification COMPLETE."
