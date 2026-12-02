#!/usr/bin/env python3
# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
"""Writes libshieldnet-client's software bill of materials as CycloneDX 1.6 JSON.

The library compiles libshieldnet's sources (and so its vendored LZ4 and KCP)
into itself, vendors mdns.h, and links libsodium. None of that is in a package
manifest, so SBOM scanners cannot find it. This script reads each version from
the file that pins it, so the SBOM cannot drift from what is built:

  this library  CMakeLists.txt                     project(... VERSION X.Y.Z)
  mdns          vendor/mdns/VERSION                "commit <sha>"
  libshieldnet  .github/workflows/ci.yml           LIBSHIELDNET_REF
  LZ4           $SHIELDNET_DIR/vendor/lz4.h        LZ4_VERSION_*
  KCP           $SHIELDNET_DIR/vendor/ikcp.h       "Upstream baseline: skywind3000/kcp X.Y.Z"
  libsodium     $SHIELDNET_DIR/ci/install-deps.sh  SODIUM_VERSION / SODIUM_SHA256

SHIELDNET_DIR is the libshieldnet checkout the library is built against
(default ../libshieldnet), at LIBSHIELDNET_REF.

Usage, from the repository root:
  SHIELDNET_DIR=<libshieldnet checkout> python3 ci/sbom.py > sbom.cdx.json
The output depends only on the two commits (no wall-clock time). CI scans it
for known vulnerabilities with Grype.
"""
import json
import os
import re
import subprocess
import sys
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SN = os.path.abspath(os.environ.get("SHIELDNET_DIR") or os.path.join(ROOT, "..", "libshieldnet"))


def read(base, rel):
    try:
        with open(os.path.join(base, rel), encoding="utf-8") as f:
            return f.read()
    except OSError as e:
        sys.exit(f"sbom.py: {e} (set SHIELDNET_DIR to the libshieldnet checkout)")


def need(pattern, text, what):
    m = re.search(pattern, text, re.M)
    if not m:
        sys.exit(f"sbom.py: cannot find {what}")
    return m


def git(base, *args):
    try:
        return subprocess.run(["git", "-C", base, *args], check=True,
                              capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def components(sn_ref):
    h = read(SN, "vendor/lz4.h")
    lz4v = ".".join(need(rf"^#define LZ4_VERSION_{k}\s+(\d+)", h, f"LZ4_VERSION_{k}").group(1)
                    for k in ("MAJOR", "MINOR", "RELEASE"))
    k = need(r"Upstream baseline: skywind3000/kcp (\d+\.\d+\.\d+) \(tag commit ([0-9a-f]+)",
             read(SN, "vendor/ikcp.h"), "the KCP baseline in vendor/ikcp.h")
    kcpv, kcpc = k.group(1), k.group(2)
    s = read(SN, "ci/install-deps.sh")
    sodv = need(r"^SODIUM_VERSION=(\S+)", s, "SODIUM_VERSION").group(1)
    sods = need(r"^SODIUM_SHA256=([0-9a-f]{64})", s, "SODIUM_SHA256").group(1)
    mdnsc = need(r"^commit ([0-9a-f]{40})", read(ROOT, "vendor/mdns/VERSION"),
                 "the commit in vendor/mdns/VERSION").group(1)
    return [
        {
            "type": "library", "bom-ref": "libshieldnet", "name": "libshieldnet",
            "version": sn_ref,
            "supplier": {"name": "BlackShield LDA"},
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "purl": f"pkg:github/shieldled/libshieldnet@{sn_ref}",
            "description": "ShieldNet in C; its sources are compiled into this library",
            "externalReferences": [{"type": "vcs", "url": "https://github.com/shieldled/libshieldnet"}],
        },
        {
            "type": "library", "bom-ref": "lz4", "name": "lz4", "version": lz4v,
            "supplier": {"name": "Yann Collet", "url": ["https://github.com/lz4/lz4"]},
            "licenses": [{"license": {"id": "BSD-2-Clause"}}],
            "purl": f"pkg:github/lz4/lz4@v{lz4v}",
            "cpe": f"cpe:2.3:a:lz4_project:lz4:{lz4v}:*:*:*:*:*:*:*",
            "description": "vendored by libshieldnet (vendor/lz4.c, vendor/lz4.h), unmodified",
        },
        {
            "type": "library", "bom-ref": "kcp", "name": "kcp", "version": kcpv,
            "supplier": {"name": "Lin Wei (skywind3000)", "url": ["https://github.com/skywind3000/kcp"]},
            "licenses": [{"license": {"id": "MIT"}}],
            "purl": f"pkg:github/skywind3000/kcp@{kcpv}",
            "description": "vendored by libshieldnet (vendor/ikcp.c, vendor/ikcp.h)",
            "pedigree": {
                "ancestors": [{"type": "library", "name": "kcp", "version": kcpv,
                               "purl": f"pkg:github/skywind3000/kcp@{kcpv}",
                               "description": f"upstream tag commit {kcpc}"}],
                "notes": "Modified by BlackShield LDA; the changes are listed in libshieldnet's vendor/ikcp.h.",
            },
        },
        {
            "type": "library", "bom-ref": "mdns", "name": "mdns", "version": mdnsc,
            "supplier": {"name": "Mattias Jansson", "url": ["https://github.com/mjansson/mdns"]},
            "licenses": [{"license": {"id": "Unlicense"}}],
            "purl": f"pkg:github/mjansson/mdns@{mdnsc}",
            "description": "vendor/mdns/mdns.h, unmodified; upstream publishes no releases",
        },
        {
            "type": "library", "bom-ref": "libsodium", "name": "libsodium", "version": sodv,
            "scope": "required",
            "supplier": {"name": "Frank Denis", "url": ["https://libsodium.org"]},
            "licenses": [{"license": {"id": "ISC"}}],
            "purl": f"pkg:generic/libsodium@{sodv}?download_url=https://download.libsodium.org/libsodium/releases/libsodium-{sodv}.tar.gz",
            "cpe": f"cpe:2.3:a:libsodium_project:libsodium:{sodv}:*:*:*:*:*:*:*",
            "hashes": [{"alg": "SHA-256", "content": sods}],
            "description": "External dependency, linked; not redistributed here. The version is the one "
                           "CI builds; the library needs 1.0.19 or newer.",
        },
    ]


def main():
    version = need(r"project\(shieldnet-client VERSION (\d+\.\d+\.\d+)",
                   read(ROOT, "CMakeLists.txt"), "the project VERSION").group(1)
    sn_ref = need(r'LIBSHIELDNET_REF:\s*"([0-9a-f]{40})"',
                  read(ROOT, ".github/workflows/ci.yml"), "LIBSHIELDNET_REF").group(1)
    have = git(SN, "rev-parse", "HEAD")
    if have and have != sn_ref:
        print(f"sbom.py: warning: SHIELDNET_DIR is at {have[:12]}, the pin is {sn_ref[:12]}",
              file=sys.stderr)
    commit = git(ROOT, "rev-parse", "HEAD") or "unknown"
    when = git(ROOT, "show", "-s", "--format=%cI", "HEAD") or "1970-01-01T00:00:00Z"
    comps = components(sn_ref)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(
            uuid.NAMESPACE_URL, f"https://github.com/shieldled/libshieldnet-client@{commit}")),
        "version": 1,
        "metadata": {
            "timestamp": when,
            "tools": {"components": [{"type": "application", "name": "ci/sbom.py"}]},
            "component": {
                "type": "library", "bom-ref": "libshieldnet-client", "name": "libshieldnet-client",
                "version": version,
                "supplier": {"name": "BlackShield LDA"},
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "purl": f"pkg:github/shieldled/libshieldnet-client@{commit}",
                "externalReferences": [{"type": "vcs", "url": "https://github.com/shieldled/libshieldnet-client"}],
            },
        },
        "components": comps,
        "dependencies": [
            {"ref": "libshieldnet-client", "dependsOn": ["libshieldnet", "mdns", "libsodium"]},
            {"ref": "libshieldnet", "dependsOn": ["lz4", "kcp", "libsodium"]},
            {"ref": "lz4", "dependsOn": []}, {"ref": "kcp", "dependsOn": []},
            {"ref": "mdns", "dependsOn": []}, {"ref": "libsodium", "dependsOn": []},
        ],
    }
    json.dump(bom, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
