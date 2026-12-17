#!/usr/bin/env bash
set -euo pipefail

CLT_FRAMEWORKS="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
CLT_LIB="/Library/Developer/CommandLineTools/Library/Developer/usr/lib"
CLT_HELPER="/Library/Developer/CommandLineTools/usr/libexec/swift/pm/swiftpm-testing-helper"

if [[ ! -d "/Applications/Xcode.app" && -d "${CLT_FRAMEWORKS}/Testing.framework" ]]; then
    BUILD_FLAGS=(
        --disable-sandbox
        -Xswiftc -F -Xswiftc "${CLT_FRAMEWORKS}"
        -Xlinker -F -Xlinker "${CLT_FRAMEWORKS}"
        -Xlinker -rpath -Xlinker "${CLT_FRAMEWORKS}"
        -Xlinker -rpath -Xlinker "${CLT_LIB}"
    )
    if [[ -x "${CLT_HELPER}" ]]; then
        swift build "${BUILD_FLAGS[@]}" --build-tests
        BIN_PATH="$(swift build "${BUILD_FLAGS[@]}" --show-bin-path)"
        TEST_BIN="${BIN_PATH}/CoreGuardPackageTests.xctest/Contents/MacOS/CoreGuardPackageTests"
        if [[ -f "${TEST_BIN}" ]]; then
            exec env -u DYLD_LIBRARY_PATH -u DYLD_FRAMEWORK_PATH -u DYLD_INSERT_LIBRARIES \
                "${CLT_HELPER}" --test-bundle-path "${TEST_BIN}" --testing-library swift-testing "$@"
        fi
    fi
    exec swift test "${BUILD_FLAGS[@]}" "$@"
else
    exec swift test --disable-sandbox "$@"
fi
