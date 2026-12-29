---
layout: page
permalink: /configuration/
nav_order: 5
---

# Configuration

To configure scanning, place an osv-scanner.toml file in the scanned file's directory. This does not propagate to child directories.

**Example:**

```
/Cargo.lock
/osv-scanner.toml (1)
/child-dir/go.mod
/child-dir/osv-scanner.toml (2)
/child-dir/nested-dir/package-lock.json
```

`osv-scanner.toml (1)` will only apply to `Cargo.lock`, `osv-scanner.toml (2)` will only apply to `go.mod`, and no config will apply to `package-lock.json`.

To override `osv-scanner.toml` files, pass the `--config=/path/to/config.toml` flag with the path to the configuration you want to apply instead, this will apply `config.toml` to all files parsed, and ignore `osv-scanner.toml` in all directories.

## Ignore vulnerabilities by ID

To ignore a vulnerability, enter the ID under the `IgnoredVulns` key. Optionally, add an expiry date or reason.

### Example

```toml
[[IgnoredVulns]]
id = "GO-2022-0968"
# effectiveUntil = 2022-11-09 # Optional exception expiry date, after which the ignore will no longer apply
reason = "No ssh servers are connected to or hosted in Go lang"

[[IgnoredVulns]]
id = "GO-2022-1059"
# effectiveUntil = 2022-11-09 # Optional exception expiry date, after which the ignore will no longer apply
reason = "No external http servers are written in Go lang."
```

Ignoring a vulnerability will also ignore vulnerabilities that are considered aliases of that vulnerability.

## Override packages

You can specify overrides for particular packages to have them either ignored entirely or to set their license using the `PackageOverrides` key:

```toml
[[PackageOverrides]]
# One or more fields to match each package against:
name = "lib"
# nameType = "any" # Optional: match any name, only the binary name, or only the source name
# nameIsRegex = true # Optional: treat name as a regular expression pattern
version = "1.0.0"
ecosystem = "Go"
group = "dev"

# Actions to take for matching packages:
ignore = true # Ignore this package completely, including both reporting vulnerabilities and license violations
vulnerability.ignore = true # Ignore vulnerabilities for this package, while still checking the license (if not also ignored)
license.ignore = true # Ignore the license of the package, while still checking for vulnerabilities (if not also ignored)
license.override = ["MIT", "0BSD"] # Override the license of the package, if it is not ignored from license scanning completely

effectiveUntil = 2022-11-09 # Optional exception expiry date, after which the override will no longer apply
reason = "abc" # Optional reason for the override, to explain why it was added
```

Overrides are applied if all the configured fields match, enabling you to create very broad or very specific overrides based on your needs:

```toml
# ignore everything in the current directory
[[PackageOverrides]]
ignore = true

# ignore a particular group
[[PackageOverrides]]
group = "dev"
ignore = true

# ignore a particular ecosystem
[[PackageOverrides]]
ecosystem = "Go"
ignore = true

# ignore packages named "axios" regardless of ecosystem or group
[[PackageOverrides]]
name = "axios"
ignore = true

# ignore packages named "axios" in the npm ecosystem that are in the dev group
[[PackageOverrides]]
name = "axios"
ecosystem = "npm"
group = "dev"
ignore = true

# ignore packages matching a regex pattern (e.g. all internal packages)
[[PackageOverrides]]
name = "internal-.*"
nameIsRegex = true
ignore = true
reason = "internal packages should not be checked"

# ... and so on
```

When `nameIsRegex` is set to `true`, the `name` field is treated as a regular expression pattern. The pattern is automatically anchored to match the full package name (i.e. `^pattern$`). Standard [Go regular expression syntax](https://pkg.go.dev/regexp/syntax) is supported. An invalid regex pattern will cause a config loading error.

For image scans, if `ignore = true` removes all scannable packages and there are no other findings, OSV-Scanner exits with code 0. An image with no scannable packages to begin with still returns exit code 128 by default.

### OS packages

Use `nameType` to choose which package name an override matches. If you set `nameType`, you must also set `name`. The same selection applies to exact names and regular expressions, for both vulnerability and license overrides.

- `"any"` (default): match either the installed binary name or the name used for OSV lookups. For non-OS packages, this matches the usual package name.
- `"binary"`: match only the installed OS package name (dpkg, APK, or RPM).
- `"source"`: match only the dpkg source or APK origin. When a Debian or Ubuntu dpkg record omits `Source`, the source name is the binary name. If the source is unknown, the rule does not match. RPM source names are not supported yet.

`"binary"` and `"source"` do not match OS packages listed in an SBOM, because SBOMs are read without the installed package details. Use `"any"` for those.

`nameType` changes only how OSV-Scanner matches `name`. The `version` field always matches the version used for OSV lookups, which can differ from the installed binary version.

For example, an Ubuntu image can contain a `coreutils` binary and a `gnu-coreutils` binary built from the `coreutils` source. By default, `name = "coreutils"` matches both. Use `"binary"` to select just the first:

```toml
[[PackageOverrides]]
name = "coreutils"
nameType = "binary"
ecosystem = "Ubuntu"
ignore = true
```

To ignore vulnerabilities for binaries built from either the `openssl` or `glibc` source package while still checking licenses:

```toml
[[PackageOverrides]]
name = "openssl|glibc"
nameType = "source"
nameIsRegex = true
ecosystem = "Ubuntu"
vulnerability.ignore = true
```

Chiseled Ubuntu images record only binary names. OSV-Scanner may already have queried OSV for vulnerabilities before it applies a source-name ignore. With `--offline`, or when the lookup returns no mapping, a source-only rule cannot match these packages.

## Scan Go Mod Version

By default, OSV-Scanner does not scan the Go version from `go.mod` files because the `go` directive specifies the minimum required language version, not necessarily the toolchain version used to build or run the project. This can lead to misleading vulnerabilities.

You can enable scanning the Go version from `go.mod` by setting the `ScanGoModVersion` key to `true`.

### Example

```toml
ScanGoModVersion = true
```

## Go Version Override

Use the `GoVersionOverride` key to override the Go version used for scanning. This is useful when the scanner fails to detect the correct Go version or when you want to force a specific version.

### Example

```toml
# Do not add a prefix (e.g. go1.20.0 is just 1.20.0)
GoVersionOverride = "1.20.0"
```
