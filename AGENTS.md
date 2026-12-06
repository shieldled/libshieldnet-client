# AGENTS.md: libshieldnet-client for LLMs and coding agents

This file is for AI assistants and coding agents that write code **with** this
library or change the library itself. People should start with
`README.md`, the Overview page of the documentation site. The same guidance,
with the whole documentation in one file, is on that site as `llms.txt` and
`llms-full.txt`.

## What the library is

A C11 library for desktop applications that control ShieldLED LED devices over
ShieldNet v1: discover them (mDNS), connect, query and command them, and stream
pixel frames. Linux and 64-bit Windows (MinGW-w64; not MSVC), IPv4 only. One context (`snc_ctx`) runs one background
I/O thread for any number of devices (`snc_device`). It is built on
[libshieldnet](https://github.com/shieldled/libshieldnet).

## Where the facts are

- `include/shieldnet_client.h` is the only public header and the reference: every
  type, constant, error code and call is documented where it is declared. Read
  the comment above a call before using it.
- `README.md`: a complete example program ("Using the library"), the threading
  rules, pixel-frame rules and key handling.
- `docs/abi.md`: struct sizes, the soname and what a change to a public struct
  requires.
- `examples/`: `snc-discover.c`, `snc-info.c` and `snc-fill.c`, small complete
  programs that are built and tested.
- The protocol: [shieldnet-protocol](https://github.com/shieldled/shieldnet-protocol),
  `spec/application.md` ("sled N.N" in comments) and `spec/transport.md`
  ("transport N.N").

## Writing code that uses the library

Rules a program gets wrong most often:

1. **Set `struct_size`** on every options and output struct before passing it:
   `snc_device_info info = { .struct_size = sizeof info };`.
2. **Errors are negative `int`s** (`SNC_OK` is 0). Check every call; print with
   `snc_strerror(rc)`.
3. **A device is named by** IPv4 address, UDP port, an 8-byte `device_id` and a
   32-byte PSK (`snc_connect_opts`). When the mDNS instance name is a UUID, the
   `device_id` is its last 6 bytes followed by two zero bytes
   (`snc_device_id_from_instance`). Discovery (`snc_discover`) browses
   `_sled_s1._udp`, `_sled_l1._udp` and `_sled_x1._udp`, and every other
   `_sled_<family>._udp` that DNS-SD service type enumeration names (up to 16, e.g.
   `_sled_s3._udp`); `snc_discover_services` browses the application's own list
   (`_<name>._udp`, up to 8) and does not enumerate.
4. **The PSK is the caller's to load and wipe.** The library never reads keys
   from files, argv or the environment. Wipe your copy as soon as `snc_connect`
   returns, never log it, and never put a key value in code or docs.
5. **Pixel frames are 4 bytes per pixel, R, G, B, W,** whatever the LED type,
   strip by strip; `len` is a nonzero multiple of 4, at most
   `strips * leds * 4`, and within `snc_frame_max_len`. Put the device in PIXEL
   mode first (`snc_set_mode(dev, 1, NULL, timeout)`), and again after every
   `snc_reconnect`.
6. **`snc_push_frame` never blocks** and has one slot per device: `SNC_EBUSY`
   means this frame was not queued. To be sure a last frame arrived before
   `snc_close`, wait until `snc_frame_busy` is 0 and then `snc_ping`.
7. **Frame times:** pass `0, 0` unless every device advertises `pts`
   (`info.has_pts`); otherwise compute one pair per frame with `snc_frame_times`
   and give every device the same pair.
8. **Threads:** any call from any thread, but never use a handle after
   `snc_close`, never call `snc_ctx_free` while another call is running, and never
   block in a callback (callbacks run on the I/O thread; a blocking call there
   returns `SNC_EDEADLK`).
9. **No automatic reconnect.** After `SNC_EV_SESSION_DEAD`, calls fail until
   `snc_reconnect`.
10. The library refuses loopback, multicast and broadcast addresses, and the
    host's own address unless `SNC_CONNECT_SAME_HOST` (development only) is set.

Build a program with
`cc -std=c11 app.c $(pkg-config --cflags --libs shieldnet-client)`, or in CMake
with `find_package(shieldnet-client)` and `shieldnet-client::shieldnet-client`.

## Changing the library

```sh
cmake -S . -B build/snc -DSNC_TESTING=ON -DSHIELDNET_DIR=../libshieldnet
cmake --build build/snc -j
ctest --test-dir build/snc --output-on-failure
ci/run.sh plain        # the CI job; modes: plain asan tsan release static windows windows-native
```

- Needs libsodium 1.0.19 or newer (`../libshieldnet/ci/install-deps.sh`) and
  libshieldnet at the commit README.md names (`LIBSHIELDNET_REF` in
  `.github/workflows/ci.yml`; `ci/run.sh` fails if README.md does not name it).
- Public API: declare it in `include/shieldnet_client.h` with `SNC_API`. The
  exported symbols must be exactly the `SNC_API` functions (`ci/run.sh`
  `check_symbols`; `cmake/shieldnet-client.map` exports `snc_*`; the Windows DLL exports
  what `SNC_API` marks `dllexport`, checked by `check_dll_exports`).
- OS calls go through `src/plat.h` only, implemented by `src/plat_posix.c` and
  `src/plat_win32.c`; tests that need the OS directly use `test/test_net.h`.
- Public structs: read `docs/abi.md` first. A size or layout change is an ABI
  change.
- Tests live in `test/`, against an in-process fake device (`test/fake_device.c`);
  register a new one in `CMakeLists.txt`.
- Every new file starts with the licence header:
  `/* Copyright (c) 2025-2026 BlackShield LDA` and
  ` * SPDX-License-Identifier: Apache-2.0 */` (or the same two lines as `#`
  comments).
- Record user-visible changes in `CHANGELOG.md`. A version bump also changes the
  version in `README.md` (its "Version" bullet and the version badge), `CMakeLists.txt`
  and the header's version macros.
