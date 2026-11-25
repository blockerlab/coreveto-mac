#!/usr/bin/env bash
set -euo pipefail

CLT_FRAMEWORKS="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
CLT_LIB="/Library/Developer/CommandLineTools/Library/Developer/usr/lib"

if [[ ! -d "/Applications/Xcode.app" && -d "${CLT_FRAMEWORKS}/Testing.framework" ]]; then
    exec swift test --disable-sandbox \
        -Xswiftc -F -Xswiftc "${CLT_FRAMEWORKS}" \
        -Xlinker -F -Xlinker "${CLT_FRAMEWORKS}" \
        -Xlinker -rpath -Xlinker "${CLT_FRAMEWORKS}" \
        -Xlinker -rpath -Xlinker "${CLT_LIB}" \
        "$@"
else
    exec swift test --disable-sandbox "$@"
fi
