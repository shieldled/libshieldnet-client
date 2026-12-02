#!/usr/bin/env bash
# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# One CI job, run from the repository root after libshieldnet's ci/install-deps.sh.
# SHIELDNET_DIR names the libshieldnet checkout (default: ../libshieldnet).
#   run.sh plain   build + ctest, install, and consume via find_package and pkg-config
#   run.sh asan    ASan + UBSan build + ctest
#   run.sh tsan    TSan build + ctest
#   run.sh release release build (no test hooks): symbol check, install, consume, and a
#                  build without compiler extensions
#   run.sh static  the same for a static library (BUILD_SHARED_LIBS=OFF)
#   run.sh windows MinGW-w64 cross build (after ci/install-deps-windows.sh): ctest under
#                  Wine, the DLL's exports, the examples' exit codes, install and consume
#                  (DLL and static)
#   run.sh windows-native  the same on Windows in an MSYS2 UCRT64 shell, without Wine
# plain, asan, tsan and the windows modes fail on a skipped test (exit 77) that is not on
# the mode's allow-list.
# SNC_ALLOW_SKIPS="name ..." allows more, for a local run on a host that lacks what a test
# needs (e.g. a VPN default route); CI never sets it, and run.sh refuses it under GitHub
# Actions.
# Build trees go under build/snc-<mode>/.
set -euo pipefail

mode="${1:?usage: run.sh plain|asan|tsan|release|static|windows|windows-native}"
src=.
out="build/snc-${mode}"
export LD_LIBRARY_PATH="${HOME}/.local/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
# This build's own install first (the consumer checks must find it), then the caller's
# PKG_CONFIG_PATH, then ~/.local: the order CMakeLists.txt and the installed package use,
# so a caller's path wins over ~/.local (README "Build").
export PKG_CONFIG_PATH="$(pwd)/${out}/inst/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}:${HOME}/.local/lib/pkgconfig"
export LD_LIBRARY_PATH="$(pwd)/${out}/inst/lib:${LD_LIBRARY_PATH}"

# CI pins libshieldnet (LIBSHIELDNET_REF in .github/workflows/ci.yml); README.md must
# name the same commit, so the two are bumped together.
if [ -n "${LIBSHIELDNET_REF:-}" ]; then
    if ! [[ "${LIBSHIELDNET_REF}" =~ ^[0-9a-f]{40}$ ]]; then
        echo "LIBSHIELDNET_REF must be a full 40-character commit SHA: ${LIBSHIELDNET_REF}" >&2
        exit 1
    fi
    if ! grep -qF "${LIBSHIELDNET_REF}" README.md; then
        echo "README.md does not name LIBSHIELDNET_REF ${LIBSHIELDNET_REF}" >&2
        exit 1
    fi
fi
if [ -n "${SNC_ALLOW_SKIPS:-}" ] && [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "SNC_ALLOW_SKIPS is for local runs only" >&2
    exit 1
fi

build() {
    cmake -S "${src}" -B "${out}" -DSNC_TESTING=ON -DSNC_WERROR=ON ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}" -j"$(nproc)"
}

# A release build: optimised (Release), no test hooks. Extra cmake arguments are passed through.
release_build() {
    cmake -S "${src}" -B "${out}" -DCMAKE_BUILD_TYPE=Release -DSNC_WERROR=ON "$@" ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}" -j"$(nproc)"
}

# The library's defined global symbols must be exactly the header's SNC_API functions.
# $1: the nm flag (-D for the shared library, -g for the archive), $2: the library.
check_symbols() {
    diff <(nm "$1" --defined-only "$2" | awk 'NF == 3 {print $3}' | sort -u) \
         <(grep -E '^SNC_API ' "${src}/include/shieldnet_client.h" \
               | grep -oE 'snc_[a-z0-9_]+ *\(' | sed 's/ *(//' | sort -u)
}

# The installed shared library's run path must be exactly RUNPATH [$ORIGIN]: its own
# directory, which belongs to whoever owns the library. Any other entry, an RPATH, or an
# absolute or user directory would make every program that links it load libsodium from
# there (README "Installing and linking"). $1: the installed library.
check_install_runpath() {
    local dyn paths
    if [ ! -f "$1" ] || ! dyn=$(readelf -d "$1"); then
        echo "cannot read the dynamic section of $1" >&2
        return 1
    fi
    paths=$(sed -n 's/.*(\(RPATH\|RUNPATH\)).*\[\(.*\)\]$/\1 \2/p' <<<"${dyn}")
    if [ "${paths}" != 'RUNPATH $ORIGIN' ]; then
        echo "installed library's run path is not RUNPATH [\$ORIGIN] (${paths:-none}): $1" >&2
        return 1
    fi
}

# The DLL's exported names must be exactly the header's SNC_API functions. $1: the DLL.
check_dll_exports() {
    diff <("${OBJDUMP}" -p "$1" | sed -n '/^\[Ordinal\/Name Pointer\] Table/,/^$/p' \
               | awk 'NR > 1 && $1 ~ /^\[/ {print $NF}' | sort -u) \
         <(grep -E '^SNC_API ' "${src}/include/shieldnet_client.h" \
               | grep -oE 'snc_[a-z0-9_]+ *\(' | sed 's/ *(//' | sort -u)
}

# Run a Windows program: under Wine when cross-compiling, directly on Windows.
win_run() {
    ${WIN_EMULATOR} "$@"
}

# The examples' usage and exit codes (examples/README.md), and the library's refusals.
# $1: the directory holding the examples (and the DLL).
check_examples() {
    local dir="$1" rc psk
    expect() {
        local want="$1"; shift
        set +e
        win_run "$@" >/dev/null 2>&1
        rc=$?
        set -e
        if [ "${rc}" -ne "${want}" ]; then
            echo "expected exit ${want}, got ${rc}: $*" >&2
            return 1
        fi
    }
    expect 2 "${dir}/snc-info.exe"
    expect 2 "${dir}/snc-fill.exe"
    expect 2 "${dir}/snc-discover.exe" x
    expect 2 "${dir}/snc-discover.exe" 200 _bad
    expect 0 "${dir}/snc-discover.exe" 200
    expect 2 "${dir}/snc-info.exe" 172.17.0.256 32000 0102030405060708
    SHIELDNET_PSK_FILE='' expect 2 "${dir}/snc-info.exe" 172.17.0.8 32000 0102030405060708
    # A random key in a file of its own (never printed): loopback is refused, nothing sent.
    psk="${out}/psk.hex"
    (umask 077 && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "${psk}")
    SHIELDNET_PSK_FILE="${psk}" expect 1 "${dir}/snc-info.exe" 127.0.0.1 32000 0102030405060708
    rm -f "${psk}"
}

# The Windows build, tests and packaging, shared by windows (cross, Wine) and
# windows-native. WIN_CMAKE: extra cmake arguments; WIN_CC: the C compiler for the
# pkg-config consumers; WIN_LDFLAGS and WIN_LDFLAGS_STATIC: their link flags for the DLL
# and for the static archive; WIN_ALLOWED_SKIPS: the tests that may
# skip (none: every test runs on Windows, under Wine too).
windows_suite() {
    # shellcheck disable=SC2086
    cmake -S "${src}" -B "${out}/test" -DSNC_TESTING=ON -DSNC_WERROR=ON ${WIN_CMAKE} \
        ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}/test" -j"$(nproc)"
    ctest --test-dir "${out}/test" --output-on-failure --no-tests=error -E '^frame_4dev_60fps$' \
        | tee "${out}/ctest.log"
    ctest --test-dir "${out}/test" --output-on-failure --no-tests=error -R '^frame_4dev_60fps$' \
        --repeat until-pass:3 | tee -a "${out}/ctest.log"
    # shellcheck disable=SC2086
    check_skips "${out}/ctest.log" ${WIN_ALLOWED_SKIPS}

    # The shipped DLL: release, no test hooks. Its exports, the examples, install, consume.
    # shellcheck disable=SC2086
    cmake -S "${src}" -B "${out}/dll" -DCMAKE_BUILD_TYPE=Release -DSNC_WERROR=ON ${WIN_CMAKE} \
        ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}/dll" -j"$(nproc)"
    check_dll_exports "${out}/dll/libshieldnet-client.dll"
    check_examples "${out}/dll"
    cmake --install "${out}/dll" --prefix "${out}/inst"
    test -f "${out}/inst/bin/libshieldnet-client.dll"
    test -f "${out}/inst/lib/libshieldnet-client.dll.a"
    # shellcheck disable=SC2086
    cmake -S "${src}/test/consumer" -B "${out}/consumer" ${WIN_CMAKE} \
        -DCMAKE_PREFIX_PATH="$(pwd)/${out}/inst" >/dev/null
    cmake --build "${out}/consumer"
    # shellcheck disable=SC2046,SC2086
    ${WIN_CC} "${src}/test/consumer/main.c" -o "${out}/consumer-pc.exe" ${WIN_LDFLAGS} \
        $(PKG_CONFIG_PATH="$(pwd)/${out}/inst/lib/pkgconfig" pkg-config --cflags --libs shieldnet-client)
    (PATH="$(pwd)/${out}/inst/bin:${PATH}" WINEPATH="$(pwd)/${out}/inst/bin" \
        win_run "${out}/consumer/consumer.exe" && \
     PATH="$(pwd)/${out}/inst/bin:${PATH}" WINEPATH="$(pwd)/${out}/inst/bin" \
        win_run "${out}/consumer-pc.exe")

    # The static archive (no hiding on Windows: README), installed and consumed.
    # shellcheck disable=SC2086
    cmake -S "${src}" -B "${out}/static" -DCMAKE_BUILD_TYPE=Release -DSNC_WERROR=ON \
        -DBUILD_SHARED_LIBS=OFF ${WIN_CMAKE} ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}/static" -j"$(nproc)"
    check_examples "${out}/static"
    cmake --install "${out}/static" --prefix "${out}/inst-static"
    # shellcheck disable=SC2086
    cmake -S "${src}/test/consumer" -B "${out}/consumer-static" ${WIN_CMAKE} \
        -DCMAKE_PREFIX_PATH="$(pwd)/${out}/inst-static" >/dev/null
    cmake --build "${out}/consumer-static"
    win_run "${out}/consumer-static/consumer.exe"
    # shellcheck disable=SC2046,SC2086
    ${WIN_CC} "${src}/test/consumer/main.c" -o "${out}/consumer-static-pc.exe" ${WIN_LDFLAGS_STATIC} \
        $(PKG_CONFIG_PATH="$(pwd)/${out}/inst-static/lib/pkgconfig" \
              pkg-config --static --cflags --libs shieldnet-client-static)
    win_run "${out}/consumer-static-pc.exe"
}

# Fail on any skipped test (exit code 77) not named in the arguments or in SNC_ALLOW_SKIPS.
# A skip counts as a pass to ctest, so a runner without a usable network would otherwise
# turn the source-check tests green without running them.
check_skips() {
    local log="$1"; shift
    local allowed=" $* ${SNC_ALLOW_SKIPS:-} " name bad=0
    [ -z "${SNC_ALLOW_SKIPS:-}" ] || echo "SNC_ALLOW_SKIPS also allows: ${SNC_ALLOW_SKIPS}" >&2
    while read -r name; do
        case "${allowed}" in
        *" ${name} "*) ;;
        *) echo "unexpected skip: ${name}" >&2; bad=1 ;;
        esac
    done < <(sed -n 's/^[[:space:]]*[0-9]\{1,\} - \(.*\) (Skipped)$/\1/p' "${log}")
    return "${bad}"
}

case "${mode}" in
plain)
    build
    ctest --test-dir "${out}" --output-on-failure --no-tests=error -E '^frame_4dev_60fps$' \
        | tee "${out}/ctest.log"
    # frame_4dev_60fps asserts a throughput target that a starved shared runner can miss:
    # run it on its own and accept one pass in three. Every other test passes first time.
    ctest --test-dir "${out}" --output-on-failure --no-tests=error -R '^frame_4dev_60fps$' \
        --repeat until-pass:3 | tee -a "${out}/ctest.log"
    check_skips "${out}/ctest.log"
    cmake --install "${out}" --prefix "${out}/inst"
    check_install_runpath "${out}/inst/lib/libshieldnet-client.so.1"
    cmake -S "${src}/test/consumer" -B "${out}/consumer" -DCMAKE_PREFIX_PATH="$(pwd)/${out}/inst"
    cmake --build "${out}/consumer"
    "${out}/consumer/consumer"
    # shellcheck disable=SC2046
    ${CC:-cc} "${src}/test/consumer/main.c" -o "${out}/consumer-pc" \
        $(pkg-config --cflags --libs shieldnet-client)
    "${out}/consumer-pc"
    # README.md's complete program compiles as printed, with its own build line's flags.
    sed -n '/^```c$/,/^```$/p' "${src}/README.md" | sed '1d;$d' > "${out}/readme-red.c"
    grep -q 'snc_push_frame' "${out}/readme-red.c"
    # shellcheck disable=SC2046
    ${CC:-cc} -std=c11 -Wall -Wextra -Werror "${out}/readme-red.c" -o "${out}/readme-red" \
        $(pkg-config --cflags --libs shieldnet-client)
    ;;
asan)
    CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g" build
    ctest --test-dir "${out}" --output-on-failure --no-tests=error | tee "${out}/ctest.log"
    # frame_4dev_60fps measures timing and skips itself under sanitizers
    check_skips "${out}/ctest.log" frame_4dev_60fps
    ;;
tsan)
    CFLAGS="-fsanitize=thread -g" build
    setarch "$(uname -m)" -R ctest --test-dir "${out}" --output-on-failure --no-tests=error | tee "${out}/ctest.log"
    # frame_4dev_60fps measures timing and skips itself under sanitizers
    check_skips "${out}/ctest.log" frame_4dev_60fps
    ;;
release)
    release_build
    check_symbols -D "${out}/libshieldnet-client.so"
    cmake --install "${out}" --prefix "${out}/inst"
    check_install_runpath "${out}/inst/lib/libshieldnet-client.so.1"
    cmake -S "${src}/test/consumer" -B "${out}/consumer" -DCMAKE_PREFIX_PATH="$(pwd)/${out}/inst"
    cmake --build "${out}/consumer"
    "${out}/consumer/consumer"
    # shellcheck disable=SC2046
    ${CC:-cc} "${src}/test/consumer/main.c" -o "${out}/consumer-pc" \
        $(pkg-config --cflags --libs shieldnet-client)
    "${out}/consumer-pc"
    # The library builds without compiler extensions, which a parent project may turn off.
    cmake -S "${src}" -B "${out}/c11" -DCMAKE_BUILD_TYPE=Release -DSNC_WERROR=ON \
        -DCMAKE_C_EXTENSIONS=OFF ${SHIELDNET_DIR:+-DSHIELDNET_DIR="${SHIELDNET_DIR}"} >/dev/null
    cmake --build "${out}/c11" -j"$(nproc)"
    ;;
static)
    release_build -DBUILD_SHARED_LIBS=OFF
    check_symbols -g "${out}/libshieldnet-client.a"
    cmake --install "${out}" --prefix "${out}/inst"
    # The installed config must find libsodium by itself (it also searches
    # ~/.local/lib/pkgconfig, as the build does), so configure with PKG_CONFIG_PATH empty.
    PKG_CONFIG_PATH= cmake -S "${src}/test/consumer" -B "${out}/consumer" -DCMAKE_PREFIX_PATH="$(pwd)/${out}/inst"
    cmake --build "${out}/consumer"
    "${out}/consumer/consumer"
    # shellcheck disable=SC2046
    ${CC:-cc} "${src}/test/consumer/main.c" -o "${out}/consumer-pc" \
        $(pkg-config --static --cflags --libs shieldnet-client-static)
    "${out}/consumer-pc"
    ;;
windows)
    # Cross-compiled with MinGW-w64 (cmake/mingw-w64-x86_64.cmake) against the static
    # libsodium ci/install-deps-windows.sh built, and linked -static, so Wine needs no
    # MinGW DLLs. A Wine prefix of its own, created before ctest starts tests in parallel.
    sodium="${SNC_MINGW_SODIUM:-${HOME}/.local/x86_64-w64-mingw32}"
    export PKG_CONFIG_LIBDIR="${sodium}/lib/pkgconfig" PKG_CONFIG_PATH=
    WINEPREFIX="$(pwd)/${out}/wine"
    export WINEDEBUG=-all WINEPREFIX
    mkdir -p "${out}"
    wine wineboot --init >/dev/null 2>&1
    OBJDUMP=x86_64-w64-mingw32-objdump
    WIN_EMULATOR=wine
    WIN_CC=x86_64-w64-mingw32-gcc-posix
    WIN_LDFLAGS="-static-libgcc" # -static would make ld skip the DLL's import library
    WIN_LDFLAGS_STATIC="-static"
    WIN_ALLOWED_SKIPS=
    WIN_CMAKE="-DCMAKE_TOOLCHAIN_FILE=$(pwd)/cmake/mingw-w64-x86_64.cmake -DCMAKE_C_FLAGS=-DSODIUM_STATIC
               -DCMAKE_EXE_LINKER_FLAGS=-static -DCMAKE_SHARED_LINKER_FLAGS=-static
               -DCMAKE_CROSSCOMPILING_EMULATOR=wine"
    windows_suite
    ;;
windows-native)
    # On Windows, in an MSYS2 UCRT64 shell with its gcc, cmake, pkgconf and libsodium.
    OBJDUMP=objdump
    WIN_EMULATOR=
    WIN_CC=gcc
    WIN_LDFLAGS=
    WIN_LDFLAGS_STATIC=
    WIN_ALLOWED_SKIPS=
    WIN_CMAKE=
    windows_suite
    ;;
*)
    echo "usage: run.sh plain|asan|tsan|release|static|windows|windows-native (got: ${mode})" >&2
    exit 2
    ;;
esac
