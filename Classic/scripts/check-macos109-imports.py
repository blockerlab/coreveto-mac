#!/usr/bin/env python3
"""Verify a universal Mach-O binary is compatible with OS X 10.9 Mavericks (x86_64)
and macOS 11.0 Big Sur (arm64), with zero Swift/Homebrew/post-10.9 static imports.
"""
import re
import subprocess
import sys

FORBIDDEN_DYLIB_SUBSTRINGS = [
    "/opt/homebrew",
    "/usr/local",
    "libswift",
    "SwiftUI",
    "libarclite",
]

FORBIDDEN_X64_SYMBOLS = {
    "_clock_gettime",
    "_getentropy",
    "_mach_continuous_time",
    "_os_unfair_lock_lock",
    "_os_unfair_lock_unlock",
    "_os_log_create",
    "_SecTrustEvaluateWithError",
    "_objc_alloc_init",
}

def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <mach-o-path>", file=sys.stderr)
        return 2

    bin_path = sys.argv[1]
    load_out = subprocess.check_output(["otool", "-l", bin_path], text=True, errors="replace")
    libs_out = subprocess.check_output(["otool", "-L", bin_path], text=True, errors="replace")
    nm_out = subprocess.check_output(["nm", "-u", "-arch", "x86_64", bin_path], text=True, errors="replace")

    # Verify minimum deployment targets per architecture
    x64_ok = False
    arm64_ok = False
    cur_arch = None
    in_ver = False
    for line in load_out.splitlines():
        am = re.search(r"\(architecture (\S+)\)", line)
        if am:
            cur_arch = am.group(1)
            in_ver = False
            continue
        if "LC_VERSION_MIN_MACOSX" in line or "LC_BUILD_VERSION" in line:
            in_ver = True
            continue
        if in_ver:
            vm = re.search(r"^\s*(version|minos)\s+(\d+\.\d+)", line)
            if vm:
                ver = vm.group(2)
                if cur_arch == "x86_64" and ver == "10.9":
                    x64_ok = True
                if cur_arch == "arm64" and ver == "11.0":
                    arm64_ok = True
                in_ver = False

    errors: list[str] = []
    if not x64_ok:
        errors.append("x86_64 slice is not targeting OS X 10.9")
    if not arm64_ok:
        errors.append("arm64 slice is not targeting macOS 11.0")

    for line in libs_out.splitlines():
        s = line.strip()
        if not s or s.endswith(":"):
            continue
        for bad in FORBIDDEN_DYLIB_SUBSTRINGS:
            if bad in s:
                errors.append(f"Forbidden dylib dependency: {s}")

    undef = {line.strip().split()[-1] for line in nm_out.splitlines() if line.strip()}
    bad_syms = sorted(undef & FORBIDDEN_X64_SYMBOLS)
    for sym in bad_syms:
        errors.append(f"Forbidden post-10.9 static symbol in x86_64 slice: {sym}")

    if errors:
        print(f"MACOS 10.9 COMPATIBILITY CHECK FAILED: {bin_path}", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"MACOS 10.9 COMPATIBILITY CHECK PASSED: {bin_path} (x86_64=10.9, arm64=11.0, 0 forbidden dylibs/symbols)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
