#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLT_FRAMEWORKS="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
CLT_LIB="/Library/Developer/CommandLineTools/Library/Developer/usr/lib"
CLT_HELPER="/Library/Developer/CommandLineTools/usr/libexec/swift/pm/swiftpm-testing-helper"
JSC_BIN="/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
EXT_TESTS="${REPO_ROOT}/Extensions/coreguard-companion/tests/run-tests.mjs"

run_extension_tests() {
    if [[ ! -f "${EXT_TESTS}" ]]; then
        return 0
    fi
    echo ""
    if command -v node >/dev/null 2>&1; then
        node "${EXT_TESTS}"
    elif [[ -x "${JSC_BIN}" ]]; then
        "${JSC_BIN}" -m "${EXT_TESTS}"
    elif [[ -n "${CI:-}" ]]; then
        echo "ERROR: Neither node nor jsc found in CI; cannot run CoreVeto JS unit tests." >&2
        return 1
    else
        echo "WARNING: Neither node nor jsc found; skipping CoreVeto JS unit tests." >&2
    fi
}

if [[ ! -d "/Applications/Xcode.app" && -d "${CLT_FRAMEWORKS}/Testing.framework" ]]; then
    BUILD_FLAGS=(
        --disable-sandbox
        -Xswiftc -F -Xswiftc "${CLT_FRAMEWORKS}"
        -Xlinker -F -Xlinker "${CLT_FRAMEWORKS}"
        -Xlinker -rpath -Xlinker "${CLT_FRAMEWORKS}"
        -Xlinker -rpath -Xlinker "${CLT_LIB}"
    )
    if [[ -x "${CLT_HELPER}" ]]; then
        CLT_ARGS=()
        for arg in "$@"; do
            case "${arg}" in
                --no-parallel|--parallel|-j*) ;;
                *) CLT_ARGS+=("${arg}") ;;
            esac
        done
        swift build "${BUILD_FLAGS[@]}" --build-tests
        BIN_PATH="$(swift build "${BUILD_FLAGS[@]}" --show-bin-path)"
        TEST_BIN="${BIN_PATH}/CoreGuardPackageTests.xctest/Contents/MacOS/CoreGuardPackageTests"
        if [[ -f "${TEST_BIN}" ]]; then
            env -u DYLD_LIBRARY_PATH -u DYLD_FRAMEWORK_PATH -u DYLD_INSERT_LIBRARIES \
                "${CLT_HELPER}" --test-bundle-path "${TEST_BIN}" --testing-library swift-testing ${CLT_ARGS[@]+"${CLT_ARGS[@]}"}
            run_extension_tests
            exit 0
        fi
    fi
    swift test "${BUILD_FLAGS[@]}" "$@"
    run_extension_tests
else
    swift test --disable-sandbox "$@"
    run_extension_tests
fi
