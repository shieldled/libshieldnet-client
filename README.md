# libshieldnet-client

[![Documentation](https://img.shields.io/badge/docs-shieldled.github.io%2Flibshieldnet--client-blue.svg)](https://shieldled.github.io/libshieldnet-client/)
[![CI](https://github.com/shieldled/libshieldnet-client/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shieldled/libshieldnet-client/actions/workflows/ci.yml)
[![Docs](https://github.com/shieldled/libshieldnet-client/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/shieldled/libshieldnet-client/actions/workflows/docs.yml)
[![Security](https://github.com/shieldled/libshieldnet-client/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/shieldled/libshieldnet-client/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/shieldled/libshieldnet-client/blob/main/LICENSE)
[![C11](https://img.shields.io/badge/C-11-blue.svg)](https://en.cppreference.com/w/c/11)
[![Version 1.0.2](https://img.shields.io/badge/version-1.0.2-informational.svg)](https://github.com/shieldled/libshieldnet-client/blob/main/CHANGELOG.md)
[![Platform: Linux | Windows](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey.svg)](#quick-start)

**Documentation: [shieldled.github.io/libshieldnet-client](https://shieldled.github.io/libshieldnet-client/)**, with the guides, the API
reference and the examples.

libshieldnet-client is a C library for desktop applications that control ShieldLED
LED devices: it finds them on the network, connects to them, queries and commands
them, and streams pixel frames to them. It speaks ShieldNet v1, the devices'
encrypted protocol, through [libshieldnet](https://github.com/shieldled/libshieldnet).

- **Version 1.0.2.** Linux, and 64-bit Windows built with MinGW-w64 (see
  [Windows](#windows)); macOS is not built or tested yet. IPv4 only.
- **One context, many devices.** A context runs one background I/O thread that serves
  every device connected through it, and every call is thread-safe.
- **The header is the reference.** `include/shieldnet_client.h` documents every type
  and call, and the [API reference](https://shieldled.github.io/libshieldnet-client/api/)
  is generated from it; [`examples/README.md`](examples/README.md) shows the three
  example programs running. This page is the orientation.

References such as "sled 6.4.5" are sections of the application specification and
"transport 4.3" of the transport specification, both in
[shieldnet-protocol](https://github.com/shieldled/shieldnet-protocol)
(`spec/application.md` and `spec/transport.md`).

## Quick start

### 1. Get the dependencies

- CMake and a C11 compiler.
- A checkout of [libshieldnet](https://github.com/shieldled/libshieldnet) at the commit
  named under [Installing and linking](#installing-and-linking), next to this
  repository (`../libshieldnet`), or anywhere with `-DSHIELDNET_DIR=<path>`. Another
  commit may not compile.
- libsodium 1.0.19 or newer. Ubuntu 24.04 and Debian 12 ship 1.0.18, which is too
  old: `../libshieldnet/ci/install-deps.sh` builds 1.0.20 from a checksummed release
  into `~/.local`, which the build searches (run as root on an apt system, it also
  installs the build tools).

### 2. Build and test

```sh
cmake -S . -B build/snc -DSNC_TESTING=ON
cmake --build build/snc -j
ctest --test-dir build/snc --output-on-failure
```

`-DSNC_TESTING=ON` adds the tests and their test hooks, and without a
`CMAKE_BUILD_TYPE` nothing is optimised. To install the library, build it as under
[Installing and linking](#installing-and-linking). A plain build also builds the
examples.

### 3. Try it on a device

You need the device's address, its port, its 8-byte `device_id` and its key (PSK).

```sh
umask 077
printf '%s\n' '<the device key, 64 hex digits>' > device.key
export SHIELDNET_PSK_FILE=$PWD/device.key

build/snc/snc-discover                                     # list devices
build/snc/snc-info 192.168.1.50 32000 0a1b2c3d4e5f0000     # what the device is
build/snc/snc-fill ff0000 5 192.168.1.50:32000:0a1b2c3d4e5f0000   # red for 5 s
```

When a device's mDNS instance name is a UUID, as ShieldLED devices' are, its
`device_id` is the UUID's last 12 hex digits followed by `0000`:
`534c4544-5831-8000-8000-0a1b2c3d4e5f` gives `0a1b2c3d4e5f0000`
(`snc_device_id_from_instance`). Discovery finds the devices of every ShieldLED
family: it asks the link which service types are announced (DNS-SD service type
enumeration) and browses each `_sled_<family>._udp` named, such as the ESP32-S3
board's `_sled_s3._udp`, up to 16 per call. It also browses `_sled_s1._udp` and
`_sled_l1._udp`, the types the specification names, and `_sled_x1._udp`, which
ShieldLED's x1 boards announce, for devices that do not answer the enumeration. A
device of your own that announces another type is found with
`snc_discover_services`, which browses the types you name, and only those
(`snc-discover 3000 _acme-led._udp`).

## Using the library

A complete program that turns every LED of one device red:

```c
/* red.c: turn every LED of one device red.
 * Build: cc -std=c11 red.c $(pkg-config --cflags --libs shieldnet-client) -o red
 * (the setup is under "Installing and linking") */
#define _POSIX_C_SOURCE 200809L
#include <shieldnet_client.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* A wipe the compiler cannot remove: the PSK must not stay in memory. */
static void wipe(void *p, size_t n) { volatile unsigned char *v = p; while (n--) *v++ = 0; }

int main(void)
{
    snc_ctx *ctx = snc_ctx_new(NULL);
    if (ctx == NULL) return 1;

    /* Where the device is: from snc_discover (see snc-discover) or your configuration. */
    snc_connect_opts o = { .struct_size = sizeof o, .addr = "192.168.1.50", .port = 32000 };
    /* ...and fill o.device_id (8 bytes) and o.psk (32 bytes) from your configuration. */

    snc_device *dev = NULL;
    int rc = snc_connect(ctx, &o, &dev);
    wipe(o.psk, sizeof o.psk);
    if (rc != SNC_OK) {
        fprintf(stderr, "connect: %s\n", snc_strerror(rc));
        snc_ctx_free(ctx);
        return 1;
    }

    snc_device_info info = { .struct_size = sizeof info };
    snc_get_device_info(dev, &info, 1000);          /* cached: no network round trip */
    if (!info.has_pixel) {
        fprintf(stderr, "this device takes no pixel frames\n");
        snc_close(dev);
        snc_ctx_free(ctx);
        return 1;
    }
    snc_set_mode(dev, 1, NULL, 1000);               /* mode 1 is PIXEL */

    /* 4 bytes per pixel, R, G, B, W, whatever the LED type; strip by strip. */
    size_t len = (size_t)info.strips * info.leds * 4;
    uint8_t *px = calloc(len, 1);
    if (px == NULL) { snc_close(dev); snc_ctx_free(ctx); return 1; }
    for (size_t i = 0; i < len; i += 4) px[i] = 255;

    rc = snc_push_frame(dev, 1, px, len, 0, 0);     /* 0, 0: show it on arrival */
    if (rc != SNC_OK) fprintf(stderr, "push: %s\n", snc_strerror(rc));

    /* The push only queues the frame. Wait until it is on its way, then ping: the
     * reply comes back behind the frame on the same stream, so the device has it. */
    struct timespec ms = { 0, 1000000 };
    for (int i = 0; i < 1000 && snc_frame_busy(dev) == 1; i++) nanosleep(&ms, NULL);
    snc_ping(dev, 1000);

    free(px);
    snc_close(dev);
    snc_ctx_free(ctx);
    return rc == SNC_OK ? 0 : 1;
}
```

To stream, push one frame per tick with an increasing frame number. With several
devices, check `snc_frame_busy` on all of them first and drop the frame for all if any
is busy, and compute the frame times once per frame with `snc_frame_times` and pass
the same pair to every device (use 0, 0 unless every device advertises `pts`, sled
6.4.9). `examples/snc-fill.c` does all of this.

## Examples

The three examples are built next to the library (`build/snc/snc-discover`, `snc-info`,
`snc-fill`). [`examples/README.md`](examples/README.md) walks through each one with
the output it prints against libshieldnet's example LED device:

- `snc-discover [timeout_ms [service...]]` lists devices found by mDNS, by default
  for `snc_discover`'s service types (the ShieldLED families), or for the ones named.
- `snc-info <ipv4> <port> <device-id-hex-16>` connects and prints DEVICE_INFO and STATUS.
- `snc-fill <rrggbb> <seconds> <ipv4:port:device-id-hex-16>...` fills up to 16 devices
  with one colour at 30 fps, with the same frame times for each device in a frame.
  It first connects to every device and checks that a full frame fits the device's
  limit and that output is enabled (not taken over by Art-Net). If a check fails it
  exits 1 and has changed nothing on any device. Only then does it switch devices that
  advertise `pixel` and are not already in PIXEL mode to PIXEL, and on exit it puts those
  devices back in the mode they were in. It stamps frames one frame period ahead only
  when every device advertises `pts` (0/0 otherwise), drops a frame for every device
  when any device is busy, and repeats the last frame with 0/0 when it stops.

`snc-info` and `snc-fill` read the PSK from `SHIELDNET_PSK_FILE`, and use that one
key for every device. Both exit 2 on a bad argument (including a malformed IPv4
address) or PSK file, and 1 on a connection or I/O failure, including an address the
library refuses (loopback, multicast, a local broadcast address).
They build with `-std=c11`; the examples define `_POSIX_C_SOURCE`, and build on Windows
too ([Windows](#windows)).

## API overview

Everything is prefixed `snc_`. Errors are negative ints, fixed and never renumbered;
`snc_strerror` names them.

- Context: `snc_ctx_new`, `snc_ctx_free`, `snc_version`, `snc_strerror`.
- Discovery: `snc_discover` browses `_sled_s1._udp`, `_sled_l1._udp` and
  `_sled_x1._udp`, and every other `_sled_<family>._udp` the link's service type
  enumeration names (up to 16), and `snc_discover_services` up to
  `SNC_DISCOVER_SERVICES_MAX` (8) service types the application names, without
  enumerating, for `timeout_ms`; both call back once per
  device and interface. Interfaces that come up or change address meanwhile are
  browsed too.
  Each question is sent from the browse's own port and, on Linux, the PTR
  questions also from UDP port 5353 (in the round after the browse starts or
  the type is learnt from the enumeration, then at intervals that double),
  shared with Avahi and the like, so answers also arrive by multicast,
  through a host firewall that drops unicast answers to the browse's port but
  admits mDNS multicast (ufw's default rules do). Windows asks from its own port
  only.
  Expiry of the timeout is the normal end and returns `SNC_OK`. At most one browse
  runs per context (`SNC_EBUSY`), and up to 512 device-and-interface pairs are
  tracked per call. The instance name is reported verbatim (it, `host`, `label` and
  `caps` are unchecked network data: escape them before printing); when it is a
  canonical UUID, `snc_device_id_from_instance` gives the `device_id` (sled 8). Any
  other naming is the application's to map.
- Connection: `snc_connect`, `snc_reconnect`, `snc_close`, `snc_device_id`,
  `snc_device_id_from_instance`,
  `snc_set_event_cb`. A device is named by address, port, 8-byte `device_id` and PSK.
  The device address is checked against the transport spec's source rule
  before anything is sent: loopback, multicast and the broadcast address of a
  local subnet return `SNC_EARG`. `SNC_CONNECT_SAME_HOST` drops only the own-address
  part of that check, for development against a device on the same machine; loopback,
  multicast and every local subnet's broadcast stay refused, and so does each local
  subnet's network address, which only the flag refuses.
- Queries: `snc_ping`, `snc_get_device_info`, `snc_get_device_info_raw` (the DEVICE_INFO
  body as received), `snc_has_capability` (whether a name is a DEVICE_INFO field, whatever
  its value), `snc_get_status` (`snc_status.ext` holds the STATUS extension block
  verbatim), `snc_get_mode`.
- Commands: `snc_set_brightness`, `snc_set_fps`, `snc_set_mode`, `snc_power_on`,
  `snc_power_off`, `snc_set_ntp_server`. Each waits for the device's ACK (NTP_SERVER has
  none). A non-OK ACK status returns `SNC_EDEVICE` with the optional `snc_ack` filled.
  `snc_set_mode` sends any mode byte; the device refuses one it does not have.
- Extension commands: send them with `snc_request`; this library implements none.
- Frames: `snc_push_frame`, `snc_frame_max_len`, `snc_frame_busy`, `snc_frame_times`. Frames return
  `SNC_ENOTSUP` unless `snc_device_info.has_pixel`.
- Raw: `snc_request` sends any message kind.

The ACK `status` codes are listed beside `snc_ack` in the header.

### Pixel frames

- The stride is 4 bytes per pixel whatever `bpp` says. `len` must be a nonzero
  multiple of 4 and at most `strips * leds * 4`.
- A device that advertises `pixel` drops frames unless it is in PIXEL mode (mode 1). A
  device whose only mode is PIXEL is always in it; for any other, call
  `snc_set_mode(dev, 1, ...)` first, and again after every `snc_reconnect`. A device
  without `pixel` has no PIXEL mode and refuses frames. Any device also drops frames while Art-Net has taken over:
  check `output_enabled` from `snc_get_status`.
- `snc_push_frame` never blocks. There is one mailbox slot per device. `SNC_EBUSY`
  means the previous frame has not gone out and this one was NOT queued: drop it or
  retry on the next tick. A display drops the frame for every device (sled 6.4.5): check
  `snc_frame_busy` on every device before pushing.
- Partial frames are legal, but on current firmware the untouched tail shows a frame
  from 2-3 publishes earlier, so mixing partial and full frames flickers.
- A frame must fit the device envelope (`SNC_ETOO_LARGE`); `snc_frame_max_len` reports
  the largest pixel length for a connected device. The default ceiling is 32 480 bytes
  of pixels, 8 120 LEDs at defaults, and large frames are window-bound: 60 fps is only
  realistic for frames of a few KiB.
- Frame times are nanoseconds since the Unix epoch on the host's real-time clock.
  Compute them once per frame with `snc_frame_times` and pass the same pair to every
  device.

## Threading and re-entrancy

One context has one I/O thread and any number of devices.

- Every `snc_*` function may be called from any thread. Exceptions: a device handle
  must not be used after `snc_close` returns for it, and `snc_ctx_free` must not run
  while another thread is inside a call on that context or one of its devices.
- On Linux the I/O thread has the signal mask of the thread that calls `snc_ctx_new`. Block
  a signal that the application reads with `signalfd` or `sigwait` before that call.
- Blocking calls take `timeout_ms` and return `SNC_ETIMEOUT` when it expires. Calls on
  one device are served in order, one in flight at a time, and the timeout includes
  time spent queued. Exceptions: `snc_discover` runs for the whole timeout and returns
  `SNC_OK`; `snc_get_device_info` ignores `timeout_ms` (it is cached);
  `snc_set_ntp_server` has no timeout argument and waits up to an internal 2000 ms;
  `snc_close` waits for in-flight calls on other threads with no bound. For the other
  calls, a `timeout_ms` of 0 expires before anything is sent (`snc_reconnect` included;
  `snc_connect` treats 0 as its default).
- Callbacks (`snc_found_fn`, `snc_event_fn`, `snc_reply_fn`) run on the I/O thread.
  Keep them short and never block in them. A blocking `snc_*` call from a callback
  returns `SNC_EDEADLK`, whichever context its handle belongs to.
- `snc_close` from a callback only marks the device closing; the handle is freed after
  the callback returns. `snc_ctx_free` from a callback likewise defers, except from a
  `snc_found_fn` or a `snc_reply_fn`, which must not call it.
- Do not start a call on a handle while another thread is in `snc_close` on it.
  After `snc_set_event_cb(dev, NULL, ...)` one already-dispatched callback may still
  run, so keep its `ud` alive until `SNC_EV_CLOSED`.
- There is no automatic re-admission. When a session ends, `SNC_EV_SESSION_DEAD` fires
  with an `SNC_END_*` reason and calls fail until you call `snc_reconnect`, which uses a
  new socket (so it works after the host's address has changed) and does
  not restore PIXEL mode. `snc_close` fires `SNC_EV_CLOSED`.

## Secrets

The PSK is a 32-byte shared secret between controller and device.

- The library never reads the environment, argv or files for keys. Your application
  loads the key and passes it in `snc_connect_opts.psk`. The library copies it into
  the session and wipes every other copy it made. Wipe your own copy as soon as
  `snc_connect` returns, and never log it.
- The examples take it from the file named by `SHIELDNET_PSK_FILE`: 64 hex characters,
  up to 64 trailing whitespace bytes allowed (space, tab, CR, LF). A file with any
  group or other permission bit set (mode & 077) prints a warning and is still used,
  so keep it mode 600. Windows has no mode bits to check, so there is no warning
  there: keep the file where only you can read it (in your user profile). There is
  no argv or environment-variable
  form, because both are visible to other local users. The file rules are those of
  libshieldnet's `host/sn_client_host.c`, which also accepts a `SHIELDNET_PSK`
  environment variable; the examples deliberately do not.
- Generate a key with `openssl rand -hex 32` and provision the same key on the
  device. Do not reuse a key that appears in documentation, test fixtures or a
  repository, and rotate any key that has been on a command line. The C library and
  these examples do not refuse published sample keys; avoiding them is up to you.
- This README deliberately holds no key value.

## Timing budgets

Transport 4.3 requires an implementation to state the processing times needed to check
the pending-record and FINISH-phase budgets. This library's share is the client's
processing of ADMIT: one X25519 and the key derivation, done by libshieldnet's
`sn_client`. On the build host (Intel(R) Core(TM) i7-14700KF), a whole admission
against the test device, both ends on one host and process start-up included, took at
most 110 ms over 20 runs, so the client's part is below that (an upper bound, not the
client's own cost). The default connect deadline is 7600 ms, longer than any attempt.
A deployment must still check both budgets for its slowest device.

## Installing and linking

After `cmake --install`, use `find_package(shieldnet-client)` and the target
`shieldnet-client::shieldnet-client`, or pkg-config: `shieldnet-client`, or
`shieldnet-client-static` for a static build (which defines `SNC_STATIC`).
libsodium is found through pkg-config; `~/.local/lib/pkgconfig` is searched after any
`PKG_CONFIG_PATH` you set, and before pkg-config's system directories. The installed
shared library's only run path is `$ORIGIN` (a RUNPATH): it looks for libsodium in its
own directory, never in the directory libsodium was linked from, which may be a user's.
Installed into `~/.local` next to libsodium from `install-deps.sh` (configured with
`-DCMAKE_INSTALL_LIBDIR=lib`, which some distributions would make `lib64`, then `cmake
--install build/release --prefix ~/.local`), it finds libsodium by itself; a program
still has to find the library (CMake records `~/.local/lib` in the program; with
pkg-config add `-Wl,-rpath,$HOME/.local/lib`). Installed in the system directories, as
below, with libsodium still in `~/.local`, `LD_LIBRARY_PATH` must name libsodium's
directory both when you link a program and when you run it. Without it the link fails
with `undefined reference to 'sodium_…'` and the program fails to start with
`libsodium.so.26: cannot open shared object file`. A program's own `-Wl,-rpath` does not
reach libsodium there on linkers that emit RUNPATH (the Debian/Ubuntu default): the
loader applies a program's RUNPATH to its own libraries, not to theirs. For programs run
by other users, by services or setuid (which ignore `LD_LIBRARY_PATH`), put libsodium
1.0.19 or newer in the system directories instead, for example from its release with
`./configure --prefix=/usr/local` (the 1.0.18 of Ubuntu 24.04 and Debian 12 is too old);
then neither is needed. A packager who wants another run path sets
`-DCMAKE_INSTALL_RPATH=<dir>`, which replaces `$ORIGIN`, naming a directory only root
can write.

Your own build does not search `~/.local` by itself. To build `red.c` above with
libsodium from `install-deps.sh` and the library installed into `/usr/local`
(an optimised build without the test hooks, in a directory of its own; with
`-DSHIELDNET_DIR=<path>` if libshieldnet is not in `../libshieldnet`):

```sh
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release
cmake --build build/release -j && sudo cmake --install build/release
sudo ldconfig                       # Linux: the loader caches /usr/local/lib
export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig
export LD_LIBRARY_PATH=$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}  # libsodium from install-deps.sh
cc -std=c11 red.c $(pkg-config --cflags --libs shieldnet-client) -o red
```

Without `ldconfig`, `red` fails to start with `libshieldnet-client.so.1: cannot open
shared object file`.

On Windows the DLL installs to `bin/` and its import library to `lib/`.

Built against libshieldnet `1d040d80dd6685cfbd44e316ff8e1e2649dec8c6`
(`shieldled/libshieldnet` v1.1.0, 2026-12-02). CI checks out exactly that commit
(`LIBSHIELDNET_REF` in `.github/workflows/ci.yml`); a checkout with other changes may
not build or may behave differently. Bump the two together.

## Windows

64-bit Windows 8 or later, built with MinGW-w64 GCC (natively with MSYS2, or
cross-compiled from Linux). MSVC is not supported: the library needs C11
`<stdatomic.h>`.

- **What is built**: `libshieldnet-client.dll` with its import library
  `libshieldnet-client.dll.a`, or with `-DBUILD_SHARED_LIBS=OFF` the static
  `libshieldnet-client.a`, and the examples (`snc-info.exe` and so on). The DLL
  exports only the `SNC_API` functions. The static archive is not localized as on
  Linux: it holds every object as compiled, so libshieldnet's, LZ4's and KCP's global
  names are visible to the program that links it. A static build's users define
  `SNC_STATIC` and link `ws2_32`, `iphlpapi` and `winmm`; the CMake package and
  `shieldnet-client-static.pc` do both.
- **Differences**: `snc_found.ifname` is the adapter's name as Windows shows it
  ("Ethernet"). While a context exists, the process runs with 1 ms timer
  resolution (`timeBeginPeriod(1)`, released by `snc_ctx_free`), so the I/O
  loop's timeouts are as fine as on Linux. The examples do not warn about the PSK
  file's permissions ([Secrets](#secrets)). A browse skips interfaces that are not up,
  and point-to-point ones. Windows: an adapter is up when it is operational
  (`IfOperStatusUp`), and point-to-point when its type is PPP or tunnel, so one of
  another type is browsed even if it has a single peer. Linux: an interface is up when
  it is administratively up (`IFF_UP`), with or without a carrier, and point-to-point
  when it has the `IFF_POINTOPOINT` flag. Time the system is suspended counts for
  timeouts and session liveness on Windows (`QueryPerformanceCounter`) and not on Linux
  (`CLOCK_MONOTONIC`), by the systems' documentation; not measured.
- **Natively, with [MSYS2](https://www.msys2.org/)** in a UCRT64 shell:

  ```sh
  pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,libsodium} diffutils
  cmake -S . -B build/snc -G Ninja -DSNC_TESTING=ON -DSHIELDNET_DIR=../libshieldnet
  cmake --build build/snc
  ctest --test-dir build/snc --output-on-failure
  ci/run.sh windows-native     # the CI job of record
  ```

- **Cross-compiled on Linux**, tested under Wine: `ci/install-deps-windows.sh`
  installs MinGW-w64 and Wine (Ubuntu 24.04, as root) and builds a static libsodium
  for Windows into `~/.local/x86_64-w64-mingw32`. Then, with
  `cmake/mingw-w64-x86_64.cmake`:

  ```sh
  export PKG_CONFIG_LIBDIR=$HOME/.local/x86_64-w64-mingw32/lib/pkgconfig
  cmake -S . -B build/win -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64-x86_64.cmake \
      -DSNC_TESTING=ON -DSHIELDNET_DIR=../libshieldnet -DCMAKE_C_FLAGS=-DSODIUM_STATIC \
      -DCMAKE_EXE_LINKER_FLAGS=-static -DCMAKE_SHARED_LINKER_FLAGS=-static \
      -DCMAKE_CROSSCOMPILING_EMULATOR=wine
  cmake --build build/win -j
  wine wineboot --init         # once, before ctest starts tests in parallel
  ctest --test-dir build/win --output-on-failure
  ci/run.sh windows            # the CI job: also the DLL's exports, the examples, install
  ```

## For AI assistants and LLMs

- [`AGENTS.md`](https://github.com/shieldled/libshieldnet-client/blob/main/AGENTS.md) gives coding
  agents (Claude Code, Codex, Cursor, Copilot and others) the rules and entry points
  for writing code with the library or changing it. `CLAUDE.md` points Claude Code at
  it.
- The documentation site serves [`llms.txt`](https://shieldled.github.io/libshieldnet-client/llms.txt), an index of the
  documentation for LLMs, and [`llms-full.txt`](https://shieldled.github.io/libshieldnet-client/llms-full.txt), the whole
  documentation (README, agent guide, the complete API header, ABI rules and changelog) in one Markdown file to attach to a chat. Each page is also
  served as Markdown: add `index.md` to its URL.

## Repository layout

- `include/shieldnet_client.h` the public header.
- `src/` the library (`plat_posix.c` and `plat_win32.c` are the platform layer);
  `examples/` the examples; `test/` the tests and a fake device.
- `docs/abi.md` the ABI rules.
- `CHANGELOG.md` the release notes.
- `AGENTS.md` (and `CLAUDE.md`, which imports it): guidance for coding agents.
- `mkdocs.yml` and `docs/`: this documentation as a site, published to GitHub Pages
  from `main` (preview: `pip install -r docs/requirements.txt && mkdocs serve`).
- `NOTICE` and `LICENSE`: Apache-2.0, and the licences of bundled components.

## Third-party components

This repository distributes [mdns](https://github.com/mjansson/mdns) (The
Unlicense, public domain) as `vendor/mdns/mdns.h`, unmodified, pinned to the
commit recorded in `vendor/mdns/VERSION`.

The built library also contains code compiled from
[libshieldnet](https://github.com/shieldled/libshieldnet) (Apache-2.0), which in
turn includes [LZ4](https://github.com/lz4/lz4) (BSD-2-Clause) and a modified
[KCP](https://github.com/skywind3000/kcp) (MIT). It links
[libsodium](https://libsodium.org) (ISC) dynamically from the system and does not
distribute it.

The full licence texts are in [`LICENSE`](https://github.com/shieldled/libshieldnet-client/blob/main/LICENSE), and the attributions in
[`NOTICE`](https://github.com/shieldled/libshieldnet-client/blob/main/NOTICE).

## Security

Report a vulnerability privately, as
[`SECURITY.md`](https://github.com/shieldled/libshieldnet-client/blob/main/SECURITY.md)
describes; do not open a public issue for it.

## License

Copyright (c) 2025-2026 BlackShield LDA. Licensed under the Apache License,
Version 2.0. See [`LICENSE`](https://github.com/shieldled/libshieldnet-client/blob/main/LICENSE).
