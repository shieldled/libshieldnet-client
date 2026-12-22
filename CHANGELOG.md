# Changelog

All notable changes to **libshieldnet-client** are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html); the ABI
rules are in `docs/abi.md`.

## [Unreleased]

- **`snc_discover` and `snc_discover_services` find devices behind a host firewall that
  drops unsolicited inbound UDP** (such as `ufw` with its default deny incoming), on
  Linux. The browse asked only from a port of its own, and a device answers such a
  question by unicast to that port, which the firewall dropped, so the browse found
  nothing. Each of the browse's PTR questions now also goes out from UDP port 5353, in its
  rounds 1, 3, 7, 15 and so on (intervals that double, RFC 6762 section 5.2), counted on each
  interface from when its 5353 socket opened (the start of the browse, as a rule) or, for a
  type learnt from the enumeration (such as the reference board's `_sled_s3`), from when it
  was learnt if that is later, and devices answer them by multicast. Behind such a firewall a
  device of a type asked for from the start appears after about a second, and one of a learnt
  type after two to three: browse for at least 3 s (`snc-discover`'s default). Each browse
  starts this schedule over, and its repeats carry no known answers, so an application that
  browses again and again makes devices multicast their answers about once a browse.
  Follow-up questions (SRV, TXT, address) still go out from the browse's own port only: a
  device that does not put those records in its PTR answer (ShieldLED boards do) is not
  completed through such a firewall. The socket for this, one per
  interface, shares the port with other mDNS software that sets `SO_REUSEADDR` (Avahi,
  mDNSResponder and browsers do; a program that binds port 5353 without it cannot start
  while a browse runs), is bound to 224.0.0.251 so it takes none of their unicast, and joins
  224.0.0.251. The firewall must
  admit UDP to 224.0.0.251:5353, as ufw's default rules do; a rule you added allowing
  inbound UDP from source port 5353 is then no longer needed for devices that put their SRV,
  TXT and A records in their PTR answer, where port 5353 can be shared. Where port 5353 cannot be
  shared, the browse asks from its own port alone and tries 5353 again every round.
  Windows is unchanged: it asks from its own port only, so a firewall there must still
  admit UDP from source port 5353. Same ABI.

- **`snc_discover` and `snc_discover_services` ignore mDNS records with TTL 0.** A device
  that withdraws its records (for example a `zeroconf` responder unregistering on shutdown)
  sends them again with TTL 0, a goodbye (RFC 6762 section 10.1). The browse read such a
  record as a live answer, so a goodbye that reached it before the device's live answer
  could report the device as found, or complete it with a withdrawn SRV, TXT or address.
  Goodbyes are multicast to 224.0.0.251:5353, so this matters where the browse hears that
  port. Every record type is covered, the service-type enumeration's included: a type
  named only with TTL 0 is not browsed. A device already reported in a browse is still
  reported once and not withdrawn. Same ABI.

## [1.0.2] - 2026-12-06

- **`snc_discover` finds devices of every ShieldLED family** (sled 8): each round also
  asks for the link's service types (DNS-SD service type enumeration, RFC 6763 section 9,
  a PTR query for `_services._dns-sd._udp.local`) and browses each `_sled_<family>._udp`
  named in the answers (the family 1 to 10 letters and digits, in any case), from the
  answer on, such as the ESP32-S3 board's `_sled_s3._udp`, which it did not find before.
  Up to 16 enumerated types are browsed per call, the first distinct ones seen; any other
  type an answer names is ignored. `_sled_s1._udp`, `_sled_l1._udp` and `_sled_x1._udp`
  are still browsed whether or not they are enumerated. `snc_discover_services` does not
  enumerate. Same ABI.

## [1.0.1] - 2026-12-02

- **Upgrading from 1.0.0.** Programs built on 1.0.0 run on 1.0.1 without a rebuild
  (same ABI and soname), except with a system-wide install whose libsodium is outside the
  system directories: they found libsodium through 1.0.0's run path and now fail to start
  (`libsodium.so.26: cannot open shared object file`) until `LD_LIBRARY_PATH` names its
  directory or libsodium is in the system directories (see the run-path entry).
  snc_connect now admits a device whose DEVICE_INFO has no pixel field and one or two of
  strips, leds and bpp (it returned SNC_EPROTO); the missing ones are 0 in
  snc_device_info, bpp included. Retry `snc_reconnect` on `SNC_EIO` as on
  `SNC_EADMISSION`, and expect fewer devices from discovery on the networks listed below.
- **Built on libshieldnet 1.1.0** (was 1.0.0), whose client-side fixes this library contains:
    - `sn_client_set_send` and `sn_client_set_on_msg` take effect in a session too; before,
      only from the next take-control on.
    - `sn_client_take_control_app_padded` pads a first message to class 64 only; one longer
      than 64 bytes, which sled 3.6 does not allow, goes out unpadded instead of padded to a
      class the device may not be able to read.
    - `sn_client_send_app_padded` and `sn_app_seal_padded` send a message unpadded when its
      size class does not fit the client's `raw` or `enc` buffer, instead of refusing it
      (message layer 6.2 item 2). `sn_client.h` now says what `raw` must hold for sending.
    - A client with the documented minimum `carry` buffer no longer loses a healthy session
      (`SN_CLIENT_END_DESYNC`) when the device sends several replies together.
    - A session whose KCP MTU cannot be set for lack of memory is no longer started: the
      promotion or `sn_client_session_init` fails as it does when KCP cannot be created. Both
      roles also refuse to seal a datagram longer than `SN_WIRE_MTU` allows.
    - A session's list of pending KCP acknowledgements no longer grows with the copies of a
      segment that arrive between two flushes: it holds one entry per segment and at most
      `rcv_wnd`.
    - A client no longer keeps the PSK: `sn_client_init` wipes its copy once `k_dev` is
      derived, which is all a later take-control uses. It also wipes the buffer a session
      datagram is opened in.
    - KCP's backoff of an unacknowledged segment stops at 1.5 s, or at the link's own
      retransmission timeout when that is more. After a link outage a device's replies could
      stay stalled for up to about half of the outage's length; now for about 1.5 s and a
      round trip, or, where the link's timeout has grown past 1.5 s, for about that timeout.
    - A KCP PUSH without data no longer hides the data queued behind it. `sn_agent_step`,
      `sn_primary_recv` and the client took it for the end of what was ready: a message could
      wait until the next datagram, and a frame whose body came behind one could end the
      session. It is now skipped. No known peer sends such a segment.
    - `sn_app_seal_compressed` refuses a block that is not shorter than the body (message
      layer 6.1).
    - Including `sn_client.h`, `sn_device.h`, `sn_client_session.h`, `sn_agent.h` or
      `sn_agent_dispatch.h` no longer redefines `inline` as `always_inline` for the rest of
      the file, which made gcc refuse a recursive or variadic inline function after it.
- **The installed shared library's only run path is `$ORIGIN`.** When libsodium was
  outside the system directories (in `~/.local`, from `install-deps.sh`), the installed
  `libshieldnet-client.so.1` carried a RUNPATH naming that directory, which belongs to the
  user who built it: installed system-wide, every program linking it, root's included,
  loaded libsodium from there. It now carries exactly `RUNPATH [$ORIGIN]`, its own
  directory (`ci/run.sh` checks). Installed into `~/.local` next to libsodium it finds
  libsodium as before; installed in the system directories with libsodium in `~/.local`,
  programs now need `LD_LIBRARY_PATH` to link and run, or libsodium in the system
  directories (README, "Installing and linking"). Installing 1.0.1 over 1.0.0 leaves
  `libshieldnet-client.so.1.0.0`, which keeps the old run path, in the library directory:
  delete it. Linux only: a Windows DLL has no run path.
- **`snc_reconnect` works after the host's address has changed.** Each reconnect now opens a
  new socket, as `snc_connect` does. Before, the socket of `snc_connect` was kept, and every
  `snc_reconnect` returned `SNC_EADMISSION` until the old address was back. It also applies
  the source rule again: `SNC_EARG` if the device's address has become one of the host's own
  or a local broadcast address. When the host's addresses cannot be listed, or no socket can
  be opened and connected (no route to the device, no descriptor left), it returns `SNC_EIO`
  at once; before, a missing route gave `SNC_EADMISSION` after about 3 seconds, and a
  process with no descriptor left could reconnect. The device stays ended and can be
  reconnected, so an application that retries on `SNC_EADMISSION` should also retry on that
  `SNC_EIO`, after a pause. It is not the `SNC_EIO` of an ended context: other calls keep
  returning the error they did, and not `SNC_EIO`. The old socket's number is closed at the
  reconnect instead of with the device, whatever it is by then, unless it was found unusable.
- **A failed `poll` no longer ends the context.** Any error but `EFAULT` (`WSAEFAULT` on
  Windows) counts as nothing readable for 10 ms and is retried for as long as it lasts,
  so sessions outlive a transient one (`ENOMEM`, or `EINVAL` while `RLIMIT_NOFILE` is
  lowered). Before, every later call on the context returned `SNC_EIO` and every session
  ended. On Windows a failure still ends the context when the wake socket is invalid or
  there is no Winsock. Nothing to change in an application; one that frees and recreates
  the context when it sees `SNC_EIO` can keep doing so (but see `snc_reconnect` above).
- **Closed sockets no longer spin the I/O thread.** When the application closes the
  library's descriptors (a daemon that closes everything from 3 up), the context ends with
  `SNC_EIO` if its wake socket was among them (on POSIX only once `poll` works, if it is
  failing), and a browse goes on without a discovery socket that was. On Linux the thread
  used a full core instead. A context that has ended must be freed.
  Close descriptors before `snc_ctx_new`, not after. As before, when the application has
  reused a number the library still holds, the I/O thread can block for ever, and
  `snc_ctx_free` and other calls then never return: the library reads, consumes from and
  sends on a socket of the application's own there, and that socket may be a blocking one.
  A TCP socket there that is unconnected or at end of file spins the thread instead.
  Something at the wake number that is not a socket is noticed only when `poll` reports on
  it. The sending wake socket is never checked: its number gets one byte at every wake,
  `snc_ctx_free` included. The numbers are closed with the context, device or browse,
  or a device's at a `snc_reconnect`, whatever they are by then, except those of a receiving
  wake socket, a device socket or a browse socket found unusable.
- **A datagram is no longer lost to a pending `ENONET` on Linux.** A send that fails with
  it (an ICMP error: destination unreachable, code 8) is now retried once, like one that
  fails with the other ICMP errors. Nothing to change in an application.
- **A periodic signal no longer stops the I/O thread's timers.** On Linux, while a signal
  with a handler reached the I/O thread every 10 ms or more often and no datagram arrived,
  nothing was retransmitted, a dead session was not noticed, `snc_discover` did not return
  and `snc_ctx_free` on an ended context waited for the signals to stop. Nothing to change
  in an application. The header now says that the I/O thread has the signal mask of the
  thread that calls `snc_ctx_new`.
- **The library builds without compiler extensions** (`-DCMAKE_C_EXTENSIONS=OFF`).
- **Documentation corrected**: the README's install commands make an optimised build;
  when `SNC_ENOT_CONNECTED` is returned; what `snc_device_info.envelope` limits; which
  interfaces a browse uses; and differences between Linux and Windows.
- **Discovery sockets no longer allow others on their ports.** A browse opened its sockets
  with `SO_REUSEADDR` and `SO_REUSEPORT` (`SO_REUSEADDR` alone on Windows), so the port the
  system chose could be one another socket held, or be taken by one later. They now set
  neither; on Windows they ask for exclusive use (`SO_EXCLUSIVEADDRUSE`), which the tests
  under Wine do not exercise. Port 5353 is not used.
- **Discovery checks the source address of an answer** (RFC 6762 section 11): it must be
  within a prefix of the interface browsed on (and, on Linux, of the one the answer arrived
  on), or be this host's. The address is not authenticated, so an answer with a forged
  address of the link still passes. Networks known to find fewer devices than before:
  - devices reached through an mDNS relay that passes on each device's own address (a relay
    that answers with its own address on the host's subnet still works);
  - devices on the same wire in a subnet the host has no address in: a wrong netmask, a device
    with only a 169.254 address, or several subnets on one wire;
  - a host whose interface has a /32 address and no peer, as on some virtual machines: it
    finds only devices on the host itself;
  - devices in a subnet that is routed to the host, not attached to it;
  - a Linux host with two interfaces on one wire, in different subnets or one with no IPv4
    address: both may answer ARP for either address, and an answer that arrives on the other
    interface is dropped. With `net.ipv4.conf.all.arp_ignore` set to 1, each interface answers
    ARP for its own addresses only.

  Connecting to a known address with `snc_connect` is not affected.
- **Discovery ignores names DNS does not allow**: a label of more than 63 octets, or more
  than 255 octets in all. Such an SRV target was asked for again in a query that was not
  valid DNS, and reported if it was answered. A name with a label that holds dots is no longer
  asked for when that would make a malformed query; a device whose answers are complete is
  still reported.
- **A browse follows the host's interfaces.** `snc_discover` and `snc_discover_services` look
  at the interfaces again every second, on the I/O thread: one that comes up, gets its first
  IPv4 address or has its address replaced during the call is browsed from then on, in the
  same call. Before, the interfaces and addresses of the start were used to the end, and
  devices on others were missed with `SNC_OK`. A device is still reported once per interface;
  an interface that goes away and comes back under its name is the same one.
  When the last interface goes away the call goes on; `SNC_EIO` still means that none could
  be opened at the start. Each interface that was browsed keeps one of the browse's 16 places
  until the call returns, even when it is gone. The look costs the I/O thread about 30
  microseconds on a Linux host with two addresses, 0.3 milliseconds with 50, a few with 400,
  and tens while other programs change interfaces (not measured on Windows). Nothing to change
  in an application.

[1.0.2]: https://github.com/shieldled/libshieldnet-client/releases/tag/v1.0.2
[1.0.1]: https://github.com/shieldled/libshieldnet-client/releases/tag/v1.0.1
