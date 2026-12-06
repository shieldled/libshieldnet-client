# Examples

Three small programs, each a complete use of the library, written to be read
from top to bottom:

- [`snc-discover.c`](snc-discover.c) lists the devices that announce themselves
  on the local network: `snc_discover`, `snc_discover_services` for service types
  you name, and the `snc_found` they report.
- [`snc-info.c`](snc-info.c) connects to one device and prints what it says
  about itself: `snc_connect`, `snc_get_device_info`, `snc_get_status`.
- [`snc-fill.c`](snc-fill.c) fills up to 16 devices with one colour at 30 fps,
  in step: it checks every device first, switches them to PIXEL mode, streams
  frames with shared presentation times, and puts each device back the way it
  was. It shows the pixel-frame calls: `snc_frame_max_len`, `snc_frame_busy`,
  `snc_frame_times`, `snc_push_frame`.

Plumbing that has nothing to do with ShieldNet (argument parsing, reading the
key file, escaping what a device sends before printing it) is in
[`common.h`](common.h). The programs are C11 with `_POSIX_C_SOURCE`, for Linux and
Windows (MinGW-w64), like the library; on Windows they are `snc-info.exe` and so on.

## Build

A plain build of the library builds the examples next to it:

```sh
cmake -S . -B build/snc
cmake --build build/snc -j
ls build/snc/snc-*        # snc-discover  snc-fill  snc-info
```

With `-DSNC_TESTING=ON`, `ctest` also runs `snc-fill`'s checks against an
in-process fake device (`test/test_examples.c`): switching modes and restoring
them, a device whose output is disabled, a frame too large for a device, and
the frame-time rules.

## The key

`snc-info` and `snc-fill` read the 32-byte pre-shared key (PSK) as 64 hex
characters from the file named by `SHIELDNET_PSK_FILE`, and use that one key for
every device. Neither takes a key on the command line, where every local user
could read it with `ps`. To make one:

```sh
umask 077
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > psk.hex
```

The device must hold the same key. A wrong key looks like an absent device: the
device drops a handshake it cannot authenticate, and the connect fails with
`admission failed`.

## A device to try them on

Any ShieldNet v1 device works. Without hardware, use the example LED device of
[libshieldnet](https://github.com/shieldled/libshieldnet)
(`examples/led_device.c` there): 4 strips of 16 RGB LEDs held in memory, which
prints a line for every pixel frame it receives.

Run it on **another machine** (or in a container, which has an address of its
own). The library applies ShieldNet's source rule (transport 7.2) before it
sends anything: it refuses loopback, multicast and broadcast addresses and this
machine's own addresses, and the examples do not set the development-only
`SNC_CONNECT_SAME_HOST` flag that lifts the last of these.

```sh
# on the device machine, 192.168.1.50, with the same psk.hex
SHIELDNET_PSK_FILE=psk.hex build/examples/led_device 192.168.1.50 32000 0102030405060708
```

The outputs below come from that device, at 172.17.0.8 in a container on the
same Docker network as the examples.

## snc-discover

```
snc-discover [timeout_ms [service...]]
```

Browses for `timeout_ms` (default 3000, at most 600000) and prints one line per
device and interface it was seen on: the mDNS instance name, the address and
port, the service type, the interface and the announced label and capabilities.

```
$ snc-discover
led-device	172.17.0.8:32000	_sled_l1._udp	if=eth0	label=led_device example	caps=pixel
```

By default it browses `snc_discover`'s service types: every `_sled_<family>._udp`
the link's service type enumeration names (sled 8), such as the ESP32-S3 board's
`_sled_s3._udp`, up to 16, and whether or not they are named, `_sled_s1._udp` and
`_sled_l1._udp`, the two the specification names, and `_sled_x1._udp`, which
ShieldLED's x1 boards announce. Name others after the timeout to browse those
instead, with `snc_discover_services`, which does not enumerate: a device of your
own can announce a type of its own.

```
$ snc-discover 3000 _acme-led._udp      # the same announcement, made as _acme-led._udp
led-device	172.17.0.8:7000	_acme-led._udp	if=eth0	label=led_device example	caps=pixel
$ snc-discover                          # the default types do not include it
$ snc-discover 3000 _acme-led
bad service type: want _<name>._udp, the name 1-15 letters, digits, - or _
$ echo $?
2
```

libshieldnet's `led_device` does not announce itself; the line above comes from
an mDNS announcement made for it.
The `caps` of an announcement is only a hint: `snc-info` shows what the device
reports once connected. Everything a device sends is escaped before it is
printed, since a name or label can hold any bytes.

## snc-info

```
SHIELDNET_PSK_FILE=<file> snc-info <ipv4> <port> <device-id-hex-16>
```

Connects, then prints the device's DEVICE_INFO (cached from the handshake) and a
fresh STATUS:

```
$ snc-info 172.17.0.8 32000 0102030405060708
envelope 4096  strips 4  leds 16  bpp 3
caps pixel
pixel 1  pts 0
mode 1  output_enabled 1  brightness 255  target_fps 25
frames 0  commands 2  pixel_frames_dropped 0
```

- `envelope` is the largest message the device accepts; `strips`, `leds` and
  `bpp` are its geometry (`bpp` is the strips' colour depth; a frame always
  carries 4 bytes per pixel).
- `pixel` and `pts`: whether it takes pixel frames, and whether it honours
  their presentation times. This device presents every frame on arrival.
- `frames` and `commands` count the pixel frames the device has shown and the
  other messages it has handled since it started: here, this session's
  GET_DEVICE_INFO and GET_STATUS.

## snc-fill

```
SHIELDNET_PSK_FILE=<file> snc-fill <rrggbb> <seconds> <ipv4:port:device-id-hex-16>...
```

Fills every device named (up to 16) with one colour for `seconds`, at 30 frames
per second. On success it prints nothing:

```
$ snc-fill ff8000 2 172.17.0.8:32000:0102030405060708
$ echo $?
0
```

The device saw 60 frames:

```
session started
frame 0: 64 pixels, first #ff8000
frame 1: 64 pixels, first #ff8000
...
frame 59: 64 pixels, first #ff8000
session ended
```

and `snc-info` afterwards reports them:

```
$ snc-info 172.17.0.8 32000 0102030405060708
envelope 4096  strips 4  leds 16  bpp 3
caps pixel
pixel 1  pts 0
mode 1  output_enabled 1  brightness 255  target_fps 25
frames 60  commands 6  pixel_frames_dropped 0
```

What it does, in order:

1. Connects to every device, and checks that a full frame fits each device's
   limit (`snc_frame_max_len`) and that its output is enabled (not taken over by
   Art-Net). If any check fails it exits 1 having changed nothing on any device.
2. Switches each device that advertises `pixel` and is not already in PIXEL mode
   to PIXEL, remembering the mode it was in.
3. Streams the frames. It stamps each with presentation times one frame period
   ahead only when every device advertises `pts` (0/0, present on arrival,
   otherwise), so the devices change together; and when any device is still busy
   with the previous frame it drops the frame for every device, so none gets
   ahead.
4. Repeats the last frame with 0/0 when it stops, and puts every device it
   switched back in its old mode.

## Exit codes and errors

Both `snc-info` and `snc-fill` exit 0 on success, 2 for a bad argument or PSK
file, and 1 for a connection or I/O failure, an address the library refuses
included:

```
$ snc-info 172.17.0.256 32000 0102030405060708
bad address: want a dotted-decimal IPv4 address
$ echo $?
2

$ snc-info 172.17.0.8 32000 0102030405060708          # SHIELDNET_PSK_FILE unset
no PSK: set SHIELDNET_PSK_FILE to a file holding 64 hex characters
$ echo $?
2

$ SHIELDNET_PSK_FILE=wrong.hex snc-info 172.17.0.8 32000 0102030405060708
connect: admission failed
$ echo $?
1

$ snc-info 127.0.0.1 32000 0102030405060708           # loopback: refused, nothing sent
connect: bad argument
$ echo $?
1
```

## Where to go next

- The [README](https://github.com/shieldled/libshieldnet-client#readme)
  explains the library: connecting, threading and callbacks, pixel frames and
  their timing budgets, key handling.
- The [API reference](https://shieldled.github.io/libshieldnet-client/api/)
  documents every call, generated from `include/shieldnet_client.h`.
