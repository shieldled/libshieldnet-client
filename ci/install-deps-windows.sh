#!/bin/sh
# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# Installs what `ci/run.sh windows` needs into a stock ubuntu:24.04 container: the
# MinGW-w64 cross compiler, Wine, and libsodium built for Windows (static) from the
# pinned, checksummed release libshieldnet's ci/install-deps.sh uses, into
# ${SNC_MINGW_SODIUM:-$HOME/.local/x86_64-w64-mingw32}.
#
#   docker run --rm -v "$PWD/..":/src -w /src/libshieldnet-client ubuntu:24.04 sh -c \
#       'ci/install-deps-windows.sh && SHIELDNET_DIR=../libshieldnet ci/run.sh windows'
set -eu

SODIUM_VERSION=1.0.20
SODIUM_SHA256=ebb65ef6ca439333c2bb41a0c1990587288da07f6c7fd07cb3a18cc18d30ce19
HOST=x86_64-w64-mingw32
PREFIX="${SNC_MINGW_SODIUM:-${HOME}/.local/${HOST}}"

if [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # Ubuntu's wine64 package has no `wine` command: wine provides it.
    apt-get install -y -qq --no-install-recommends \
        gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 cmake make pkg-config \
        ca-certificates curl wine wine64 >/dev/null
fi

if PKG_CONFIG_LIBDIR="${PREFIX}/lib/pkgconfig" \
        pkg-config --exact-version="${SODIUM_VERSION}" libsodium 2>/dev/null; then
    echo "MinGW-w64 libsodium ${SODIUM_VERSION} already in ${PREFIX} (cache hit)"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
tarball="libsodium-${SODIUM_VERSION}.tar.gz"
curl -sSLf --retry 3 -o "${work}/${tarball}" \
    "https://download.libsodium.org/libsodium/releases/${tarball}"
echo "${SODIUM_SHA256}  ${work}/${tarball}" | sha256sum -c -
tar -xzf "${work}/${tarball}" -C "${work}"
cd "${work}/libsodium-${SODIUM_VERSION}"
./configure --host="${HOST}" --prefix="${PREFIX}" --disable-shared --enable-static \
    --disable-dependency-tracking >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
echo "MinGW-w64 libsodium ${SODIUM_VERSION} installed in ${PREFIX}"
