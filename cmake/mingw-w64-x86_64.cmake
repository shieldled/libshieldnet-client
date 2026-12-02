# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
# Cross-compiling for 64-bit Windows with MinGW-w64 (Debian/Ubuntu gcc-mingw-w64-x86-64):
#   cmake -S . -B build/win -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake
# with PKG_CONFIG_LIBDIR naming a MinGW-w64 libsodium's lib/pkgconfig (ci/run.sh windows).
# The POSIX thread model compiler (-posix) is preferred: the tests use <pthread.h>; the
# library itself uses only Win32 threads.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(_snc_host x86_64-w64-mingw32)
find_program(CMAKE_C_COMPILER NAMES ${_snc_host}-gcc-posix ${_snc_host}-gcc)
find_program(CMAKE_RC_COMPILER NAMES ${_snc_host}-windres)
set(CMAKE_FIND_ROOT_PATH /usr/${_snc_host})
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)
unset(_snc_host)
