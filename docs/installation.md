---
layout: page
permalink: /installation/
nav_order: 3
---

# Installation

You may download the [SLSA3](https://slsa.dev) compliant binaries for Linux, macOS, and Windows from our [releases page](https://github.com/google/osv-scanner/releases).

## Package Managers

[![Packaging status](https://repology.org/badge/vertical-allrepos/osv-scanner.svg)](https://repology.org/project/osv-scanner/versions)

### Windows Scoop

[Windows Scoop](https://scoop.sh) users can install osv-scanner from the [official bucket](https://github.com/ScoopInstaller/Main/blob/master/bucket/osv-scanner.json):

```bash
scoop install osv-scanner
```

### Windows WinGet

Windows users can also install osv-scanner from the official [WinGet repo](https://github.com/microsoft/winget-pkgs):

```bash
winget install Google.OSVScanner
```

### Homebrew

[Homebrew](https://brew.sh/) users can install [osv-scanner](https://formulae.brew.sh/formula/osv-scanner) via:

```bash
brew install osv-scanner
```

### Arch Linux

Arch Linux users can install osv-scanner from the official repo:

```bash
pacman -S osv-scanner
```

### Alpine Linux

Alpine Linux users can install osv-scanner from the official repo:

```bash
apk add osv-scanner
```

### FreeBSD

FreeBSD users can install osv-scanner from the official repo:

```bash
pkg install osv-scanner
```

### NetBSD

NetBSD users can install osv-scanner from the official repo:

```bash
pkg_add osv-scanner
```

### OpenBSD

OpenBSD users can install osv-scanner from the official repo:

```bash
pkg_add osv-scanner
```

## Install from source

To install OSV-Scanner from source, you need Go 1.26.2 or later.
We recommend disabling cgo to match our release builds and avoid requiring a C compiler:

```bash
CGO_ENABLED=0 go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
```

This setting applies only to the installation command. If you need cgo, for example for custom hostname lookups on Linux, use `CGO_ENABLED=1` instead.

## Build from source

See our [contribution guidelines](https://github.com/google/osv-scanner/blob/main/CONTRIBUTING.md) for instructions on how to build from source.

## Verifying Builds

Each of our releases come with SLSA provenance data (`multiple.intoto.jsonl`),
which can be used to verify the source and provenance of the binaries with the [`slsa-verifier`](https://github.com/slsa-framework/slsa-verifier) tool.

E.g.

```bash
slsa-verifier verify-artifact ./osv-scanner_linux_amd64 --provenance-path multiple.intoto.jsonl --source-uri github.com/google/osv-scanner --source-tag v{{ site.scanner_version }}
```

## SemVer Adherence

All releases on the same Major version will be guaranteed to have backward compatible JSON output and CLI arguments.
However, features prefixed with `x` (e.g. `--x-call-analysis`) are experimental and might be changed or removed with
only a Minor version change.
