# Windows build notes

Upstream BIND 9 (9.21.x, meson build) officially lists Windows as an
unsupported platform. This repository carries minimal patches plus a
GitHub Actions workflow that produces Windows binaries.

## Approach

Rather than rewriting BIND's POSIX layer (sys/socket.h, netdb.h, syslog.h,
glob.h, pwd.h, ...) for Win32, the Windows build uses **Cygwin**, which
provides a full POSIX compatibility layer. The resulting `named.exe`,
`dig.exe`, etc. are real Windows PE executables that depend on
`cygwin1.dll` (bundled in the release archive).

This is the same trade-off made by many long-lived POSIX projects; a
native Winsock port would be a multi-week upstream effort.

## Patches carried in this tree

1. `lib/dns/gen.c` — provide `gmtime_r()` on Windows via `gmtime_s()`
   (mingw lacks the POSIX function; Cygwin has it, but the guard is
   harmless there).

## Build dependencies on Windows (Cygwin)

- gcc-core, gcc-g++, make, pkg-config, python3, meson, ninja
- libssl-devel, libuv-devel, liblmdb-devel
- userspace-rcu — **not packaged by Cygwin**, built from source (v0.14.1)
  by the CI workflow. It compiles on Cygwin out of the box.
- lmdb ships without a `.pc` file in Cygwin; the workflow writes one.

## Local build (from a Cygwin shell)

```sh
unset MSYSTEM   # avoid the msys-vs-mingw python confusion
meson setup build . \
  --buildtype=release -Ddefault_library=static \
  -Ddoc=disabled -Dstats-json=disabled -Dstats-xml=disabled \
  -Dgeoip=disabled -Ddnstap=disabled -Ddoh=disabled \
  -Dgssapi=disabled -Dline=disabled -Dzlib=disabled -Didn=disabled
ninja -C build
./build/dig -v
```

## Notes

- `unset MSYSTEM` is required: meson's python refuses to run when the
  MSYS2 `MSYSTEM` variable leaks into the Cygwin environment.
- The `trailing-dot` test fixture `bin/tests/system/dnssectools/dsset-algroll.`
  was renamed to `dsset-algroll.TRAILING_DOT` because Windows filesystems
  cannot store file names ending in a dot. It is a test-only asset.
