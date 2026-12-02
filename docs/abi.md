# ABI rules (1.x)

## The promise

Within a major version the ABI holds: a program built against any 1.x header
runs against any later 1.x library. A 1.x minor release may only add:

- functions;
- error codes, flags, events and end reasons;
- behaviour a caller has to ask for (a new flag, a new call).

It does not change the size or layout of any struct, the signature of any
function, or the meaning of an existing value, and removes nothing. Anything
else is a new major version, with a new soname. A behaviour change that fixes
a defect is listed in `CHANGELOG.md`.

Patch releases (1.0.x) keep the ABI and add nothing.

## struct_size

Most structs that cross the API in caller memory start with `size_t struct_size`.
The caller sets it to `sizeof` the struct as it saw it when compiling. This covers:

- input structs: `snc_connect_opts`;
- output structs the library fills: `snc_device_info`, `snc_status`, `snc_ack`.

`snc_ctx_opts` also starts with `struct_size`, but it is reserved: `snc_ctx_new`
currently ignores `opts` entirely (it cannot report `SNC_EARG`), and NULL is fine.

What the library does:

- Every check compares the caller's `struct_size` with the library's `sizeof` of that
  struct. A smaller value returns `SNC_EARG`, and for an output struct nothing is
  written.
- For an output struct the library writes only `min(struct_size, sizeof)` bytes and
  never writes `struct_size` itself, so a caller with a larger struct is not overrun
  and keeps its tail untouched.
- There is no per-version minimum size, so appending a field would make every
  caller built against an older header fail with `SNC_EARG`. That is why struct
  sizes are fixed for all of 1.x.
- `snc_ack` pointers may be NULL.
- `snc_found` has no `struct_size`: the library owns it and passes it `const` to the
  callback.
- Zero the struct (or use a designated initialiser) before setting `struct_size`.

`snc_device_info.reserved0`, `snc_status.reserved0` and `snc_status.ext` hold
their places: `ext` is STATUS bytes 32-75, the extension block, verbatim, and
`brightness` and `target_fps` follow it (offsets 84 and 85 on LP64, Win64 and ARM32, 80
and 81 on i386; the build checks them). `snc_status` is 88 bytes on LP64 and
`snc_device_info` 280.

## Windows (Win64)

The public structs hold only fixed-width integers, `size_t`, pointers and arrays of
them, never `long` or `time_t`, so their layout on Win64 (LLP64) is the layout on
Linux x86-64 (LP64). A program printing every struct's `sizeof`, `_Alignof` and every
field's `offsetof`, built with MinGW-w64 and run under Wine, printed exactly what it
prints on Linux x86-64:

| struct | size | align |
|---|---|---|
| `snc_ctx_opts` | 8 | 8 |
| `snc_connect_opts` | 72 | 8 |
| `snc_found` | 754 | 2 |
| `snc_device_info` | 280 | 8 |
| `snc_status` | 88 | 8 |
| `snc_ack` | 288 | 8 |

The DLL is `libshieldnet-client.dll`, with the import library
`libshieldnet-client.dll.a`. Windows has no soname: the name carries no version, and
the DLL's image version is the library's major.minor (1.0). It exports exactly the
`SNC_API` functions (`__declspec(dllexport)`; `ci/run.sh windows` compares
`objdump -p` with the header).

## Fixed values

These are never renumbered or reused:

- error codes (`SNC_OK` 0, `SNC_EARG` -1 ... `SNC_ENOTIMPL` -15);
- flags (`SNC_PAD`, `SNC_COMPRESS`, `SNC_NO_REPLY`, `SNC_CONNECT_SAME_HOST`);
- events (`SNC_EV_SESSION_DEAD`, `SNC_EV_CLOSED`);
- end reasons (`SNC_END_NONE` 0 ... `SNC_END_INTERNAL` 5).

## Packaging

The shared library's soname is `libshieldnet-client.so.1` for all of 1.x, and the
CMake package version file uses `SameMajorVersion`, so `find_package` for 1.0 is
satisfied by any later 1.x. `snc_version()` and `SNC_VERSION_MAJOR`,
`SNC_VERSION_MINOR` and `SNC_VERSION_PATCH` give the library's and the header's
version.

## Limits and exported symbols

`SNC_ACK_DETAIL_MAX` sizes an array inside `snc_ack`, so changing it changes that
struct. The char arrays in `snc_found` and `snc_device_info` are part of those structs
likewise. `SNC_MAX_TYPED_REPLY` (10714 bytes) sizes no struct: it is the largest typed
reply the library accepts, and raising it is a behaviour change.

Shared library: only the `snc_*` symbols are exported (linker version script), and the
vendored LZ4 and KCP are not part of the ABI.

Static library (`libshieldnet-client.a`): on Linux the archive holds one partially
linked object in which only the `snc_*` symbols stay global (`cc -r`, then
`objcopy --keep-global-symbol`), so it defines the same symbols as the shared library
and libshieldnet's, LZ4's and KCP's globals cannot collide with a program's own (nor
can a program override them). It still references libsodium and the C library; the
CMake package and `shieldnet-client-static.pc` add them. A static Linux build needs a
compiler that accepts `-r` and an objcopy, and compiles the library without LTO.
Linking the archive pulls in the whole library. Builds with a multi-config generator
or with `-fsanitize` in `CMAKE_C_FLAGS` are not localized and keep the old behaviour.
Neither is the Windows archive: it holds every object as compiled, and its users link
`ws2_32`, `iphlpapi` and `winmm` as well.
