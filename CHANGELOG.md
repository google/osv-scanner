# v2.8.1

### Fixes:

- [Bug #3398](https://github.com/google/osv-scanner/pull/3398) Fix startup `SIGSEGV` crash on Apple M5 series Macs (resolves [#3397](https://github.com/google/osv-scanner/issues/3397), [google/osv-scalibr#2787](https://github.com/google/osv-scalibr/pull/2787)).
- [Bug #3408](https://github.com/google/osv-scanner/pull/3408) Match packages from custom `osv-scanner.json` inputs in ecosystems without a PURL type (resolves [#3222](https://github.com/google/osv-scanner/issues/3222)).
- [Bug #3379](https://github.com/google/osv-scanner/pull/3379) Report results for readable lockfiles when another `-L` path fails extraction (fixes [#3367](https://github.com/google/osv-scanner/issues/3367)).
- [Bug #3403](https://github.com/google/osv-scanner/pull/3403) Isolate and validate multiple `--x-exclude` glob and regex patterns (fixes [#3396](https://github.com/google/osv-scanner/issues/3396)).
- Prevent panics and unhandled errors on malformed or unreadable inputs across Rust DWARF analysis ([#3243](https://github.com/google/osv-scanner/pull/3243)), vendored code scanning ([#3372](https://github.com/google/osv-scanner/pull/3372)), and `yarn.lock`/`Gemfile.lock` parsing ([google/osv-scalibr#2802](https://github.com/google/osv-scalibr/pull/2802), [google/osv-scalibr#2803](https://github.com/google/osv-scalibr/pull/2803)).
- **Fixes via `osv-scalibr`**:
  - Recover `dev` dependency groups for pnpm v9 lockfiles ([google/osv-scalibr#2421](https://github.com/google/osv-scalibr/pull/2421), related to [#1298](https://github.com/google/osv-scanner/issues/1298)).
  - Normalize MSBuild `<PackageReference>` versions and skip versionless packages in offline matching to avoid NuGet false positives ([google/osv-scalibr#2797](https://github.com/google/osv-scalibr/pull/2797), [google/osv-scalibr#2799](https://github.com/google/osv-scalibr/pull/2799), related to [#3356](https://github.com/google/osv-scanner/issues/3356)).

# v2.8.0

### Features:

- [Feature #3386](https://github.com/google/osv-scanner/pull/3386) Add the `cyclonedx-1` output format (backed by `osv-scalibr`, currently CycloneDX 1.7) and deprecate `cyclonedx-1-4`, `cyclonedx-1-5`, `cyclonedx-1-6`, and `cyclonedx-1-7`, as well as `models.CycloneDXVersion` (resolves [#3366](https://github.com/google/osv-scanner/issues/3366), [#3240](https://github.com/google/osv-scanner/issues/3240), [#3238](https://github.com/google/osv-scanner/issues/3238), [#3237](https://github.com/google/osv-scanner/issues/3237), [#3236](https://github.com/google/osv-scanner/issues/3236), [#3218](https://github.com/google/osv-scanner/issues/3218)).
- [Feature #3311](https://github.com/google/osv-scanner/pull/3311) Include the scanner version in HTML reports (resolves [#3228](https://github.com/google/osv-scanner/issues/3228)).
- [Feature #3313](https://github.com/google/osv-scanner/pull/3313) Inline Material icons and remove unused external fonts and stylesheets in HTML reports ([#3312](https://github.com/google/osv-scanner/pull/3312)).
- [Feature #3298](https://github.com/google/osv-scanner/pull/3298) Include the plugin type when reporting errors during scanning (resolves [#3270](https://github.com/google/osv-scanner/issues/3270)).
- **Dependency scanning & lockfile improvements via `osv-scalibr`**:
  - Stream OSV local database zip archives and avoid loading full advisories unless used to reduce offline scanning memory usage ([google/osv-scalibr#2459](https://github.com/google/osv-scalibr/pull/2459), [google/osv-scalibr#2669](https://github.com/google/osv-scalibr/pull/2669)).
  - Normalize PyPI package names in `osvecosystem` and `vulnmatch/osvlocal` ([google/osv-scalibr#2651](https://github.com/google/osv-scalibr/pull/2651)).
  - Extract Git commit and repository info from `Cargo.lock` when available ([google/osv-scalibr#2606](https://github.com/google/osv-scalibr/pull/2606)).
  - Add dependency relations to `go/binary` extraction via call analysis ([google/osv-scalibr#2655](https://github.com/google/osv-scalibr/pull/2655)) and handle local `replace` paths in `go/gomod` and `go/binary` ([google/osv-scalibr#2692](https://github.com/google/osv-scalibr/pull/2692), [google/osv-scalibr#2693](https://github.com/google/osv-scalibr/pull/2693)).
  - Support comparing `Echo` versions in semantic version matching ([google/osv-scalibr#2662](https://github.com/google/osv-scalibr/pull/2662)) and map `MinimOS`, `CleanStart`, `Alpaquita`, and `BellSoft` APK PURLs ([google/osv-scalibr#2664](https://github.com/google/osv-scalibr/pull/2664)).
  - Make SPDX and CycloneDX outputs reproducible ([google/osv-scalibr#2703](https://github.com/google/osv-scalibr/pull/2703)) and include licenses, vulnerabilities, ratings, advisories, credits, and deprecation properties in CycloneDX output ([google/osv-scalibr#2619](https://github.com/google/osv-scalibr/pull/2619)).
  - Migrate `runtime/asdf` and `runtime/mise` extractors to emit `pkg:generic` PURLs, normalize runtime aliases and backend prefixes, support TOML version arrays, and skip non-version specifiers ([google/osv-scalibr#2620](https://github.com/google/osv-scalibr/pull/2620), [google/osv-scalibr#2621](https://github.com/google/osv-scalibr/pull/2621)).
- **New extractors, detectors, and plugin support via `osv-scalibr`**:
  - Added extractors for Clojure Leiningen (`clojure/projectclj`, [google/osv-scalibr#2549](https://github.com/google/osv-scalibr/pull/2549)), Erlang `rebar.lock` (`erlang/rebarlock`, [google/osv-scalibr#2404](https://github.com/google/osv-scalibr/pull/2404)), installed Haskell Stack packages (`haskell/stack`, [google/osv-scalibr#2492](https://github.com/google/osv-scalibr/pull/2492)), Yarn Plug'n'Play (`javascript/yarnpnp`, [google/osv-scalibr#2550](https://github.com/google/osv-scalibr/pull/2550)), Composer installed packages (`php/composerinstalled`, [google/osv-scalibr#2551](https://github.com/google/osv-scalibr/pull/2551)), Conda `environment.yml` (`python/condaenv`, [google/osv-scalibr#2552](https://github.com/google/osv-scalibr/pull/2552)), Jenkins plugins (`jenkins/plugins`, [google/osv-scalibr#2050](https://github.com/google/osv-scalibr/pull/2050)), and Scala SBT build files ([google/osv-scalibr#1801](https://github.com/google/osv-scalibr/pull/1801)), available via `--x-plugins` (`--experimental-plugins`).
  - Added detectors for OpenSSH + musl authentication bypass `CVE-2026-123158` (`misc/sshhole`, [google/osv-scalibr#2602](https://github.com/google/osv-scalibr/pull/2602)), `ld.so.preload` privilege escalation ([google/osv-scalibr#1836](https://github.com/google/osv-scalibr/pull/1836)), additional secret types (NuGet, Clojars, Qwen, DeepSeek, IBM Cloud, PayPal, JDBC, SAP OAuth2), and an AMQP URL credential validator ([google/osv-scalibr#2725](https://github.com/google/osv-scalibr/pull/2725)). See ["Supported Inventory Types"](https://github.com/google/osv-scalibr/blob/5246807f6ff8d585f888bbc8de8984d09668240d/docs/supported_inventory_types.md) for plugin names.

### Fixes:

- [Bug #3369](https://github.com/google/osv-scanner/pull/3369) Reject SPDX license expressions with trailing unconsumed tokens or misplaced reserved operators/brackets (fixes [#3368](https://github.com/google/osv-scanner/issues/3368)).
- [Bug #3364](https://github.com/google/osv-scanner/pull/3364) Truncate strings in vertical output to stay within the specified limit rather than slightly exceeding it.
- [Bug #3339](https://github.com/google/osv-scanner/pull/3339) Disable Go and Rust call analysis when running in `--offline` mode so offline scans do not attempt network requests (fixes [#3319](https://github.com/google/osv-scanner/issues/3319)).
- [Bug #3342](https://github.com/google/osv-scanner/pull/3342) Keep distinct Git commits separate during report aggregation so vulnerabilities for different commits of the same package are not dropped (fixes [#3341](https://github.com/google/osv-scanner/issues/3341)).
- [Bug #3337](https://github.com/google/osv-scanner/pull/3337) Add a 75-second response header timeout to the default HTTP client so stalled server requests do not hang scans indefinitely (fixes [#3328](https://github.com/google/osv-scanner/issues/3328)).
- [Bug #3338](https://github.com/google/osv-scanner/pull/3338) Key packages by core identity fields when diffing vulnerability results so unchanged container image vulnerabilities are not re-reported as new (fixes [#3336](https://github.com/google/osv-scanner/issues/3336)).
- [Bug #3335](https://github.com/google/osv-scanner/pull/3335) Key `gh-annotations` fixed versions by package so shared advisories display each package's own fixed version (fixes [#3327](https://github.com/google/osv-scanner/issues/3327)).
- [Bug #3257](https://github.com/google/osv-scanner/pull/3257) Emit one SARIF result per vulnerability alias group to avoid duplicate code scanning alerts (fixes [#3093](https://github.com/google/osv-scanner/issues/3093)).
- [Bug #3254](https://github.com/google/osv-scanner/pull/3254) Ensure CycloneDX output conforms to the requested specification version (e.g. omitting `rejected` in CycloneDX 1.4).
- [Bug #3253](https://github.com/google/osv-scanner/pull/3253) Apply `GoVersionOverride` before matching vulnerabilities so reported vulnerabilities match the overridden Go version (resolves [#3239](https://github.com/google/osv-scanner/issues/3239)).
- [Bug #3309](https://github.com/google/osv-scanner/pull/3309) Check for the `go/gowork` plugin when applying `ScanGoModVersion` filtering.
- [Bug #3316](https://github.com/google/osv-scanner/pull/3316) Reject `scan image` invocations with more than one image argument instead of silently ignoring extra arguments (resolves [#3265](https://github.com/google/osv-scanner/issues/3265)).
- [Bug #3250](https://github.com/google/osv-scanner/pull/3250) Pass `ignore_glob_patterns` to the scanner in the MCP server (resolves [#3206](https://github.com/google/osv-scanner/issues/3206)).
- [Bug #3308](https://github.com/google/osv-scanner/pull/3308) Avoid panicking when `ScalibrConfig.ClientFactories` is unset and avoid mutating the caller's `ScalibrConfig`.
- [Bug #3315](https://github.com/google/osv-scanner/pull/3315) Explicitly set the `lang` attribute on HTML reports.
- **Fixes via `osv-scalibr`**:
  - Use the `dpkg` source version when matching vulnerabilities by source package name ([google/osv-scalibr#2711](https://github.com/google/osv-scalibr/pull/2711)).
  - Include Rocky Linux major version in OSV ecosystem mapping ([google/osv-scalibr#2686](https://github.com/google/osv-scalibr/pull/2686)).
  - Do not skip advisory `affected` entries in `vulnmatch/osvlocal` solely because they contain a `GIT` range ([google/osv-scalibr#2728](https://github.com/google/osv-scalibr/pull/2728)).
  - Do not mark direct dependencies as transitive in guided remediation ([google/osv-scalibr#2685](https://github.com/google/osv-scalibr/pull/2685)).
  - Skip local crates without a source in `Cargo.lock` ([google/osv-scalibr#2748](https://github.com/google/osv-scalibr/pull/2748)), skip `file:` dependencies in pnpm v9 lockfiles ([google/osv-scalibr#2605](https://github.com/google/osv-scalibr/pull/2605)), handle version-less aliases in `yarn.lock` ([google/osv-scalibr#2604](https://github.com/google/osv-scalibr/pull/2604)), handle quoted `-r` and `--requirement` references in Python `requirements.txt` ([google/osv-scalibr#2607](https://github.com/google/osv-scalibr/pull/2607), [google/osv-scalibr#2740](https://github.com/google/osv-scalibr/pull/2740)), and skip Unity built-in modules in `package.json` ([google/osv-scalibr#2665](https://github.com/google/osv-scalibr/pull/2665)).
  - Map missing Maven group IDs for JARs without `pom.properties`, fall back to filenames on unresolved `${...}` placeholders, restrict JAR POM extraction to `META-INF`, and skip transitive dependencies of invalid Maven POMs ([google/osv-scalibr#2696](https://github.com/google/osv-scalibr/pull/2696), [google/osv-scalibr#2695](https://github.com/google/osv-scalibr/pull/2695), [google/osv-scalibr#2699](https://github.com/google/osv-scalibr/pull/2699), [google/osv-scalibr#2687](https://github.com/google/osv-scalibr/pull/2687)).
  - Preserve case-sensitivity in Maven PURLs, fix Maven manifest PURL normalization, and ignore `MANIFEST.MF` properties containing `/` when setting Maven `GroupID`/`ArtifactID` ([google/osv-scalibr#2754](https://github.com/google/osv-scalibr/pull/2754), [google/osv-scalibr#2755](https://github.com/google/osv-scalibr/pull/2755), [google/osv-scalibr#2756](https://github.com/google/osv-scalibr/pull/2756)).
  - Compare Pub build identifiers numerically ([google/osv-scalibr#2757](https://github.com/google/osv-scalibr/pull/2757)) and restrict unsigned `big.Int` parsing to ASCII digits ([google/osv-scalibr#2758](https://github.com/google/osv-scalibr/pull/2758)).
  - Detect `go.mod` modules without `stdlib` in Go source reachability ([google/osv-scalibr#2656](https://github.com/google/osv-scalibr/pull/2656)).
  - Use an `os-release`-independent package key when populating container layer details and warn only once per extraction on missing `os-release` keys in APK/RPM extractors ([google/osv-scalibr#2571](https://github.com/google/osv-scalibr/pull/2571), [google/osv-scalibr#2572](https://github.com/google/osv-scalibr/pull/2572)).
  - Bound VDI and QCOW2 sparse image raw expansion and validate image headers/metadata before conversion ([google/osv-scalibr#2506](https://github.com/google/osv-scalibr/pull/2506), [google/osv-scalibr#2505](https://github.com/google/osv-scalibr/pull/2505)).
  - Close `ScanRoots` and `DirFS` instances on early validation failures, cache `os.Root` across operations on Windows, and improve filesystem traversal performance ([google/osv-scalibr#2640](https://github.com/google/osv-scalibr/pull/2640), [google/osv-scalibr#2643](https://github.com/google/osv-scalibr/pull/2643), [google/osv-scalibr#2677](https://github.com/google/osv-scalibr/pull/2677), [google/osv-scalibr#2678](https://github.com/google/osv-scalibr/pull/2678)).
  - Improve error messages when no Maven registry has releases or snapshots enabled ([google/osv-scalibr#2470](https://github.com/google/osv-scalibr/pull/2470)).
  - Use HTTPS in the DigitalOcean secret validator and reject FTP credentials containing linebreaks ([google/osv-scalibr#2393](https://github.com/google/osv-scalibr/pull/2393), [google/osv-scalibr#2543](https://github.com/google/osv-scalibr/pull/2543)).

# v2.7.1

### Features:

- [Feature #3158](https://github.com/google/osv-scanner/pull/3158) Prefer ecosystem priority (such as Ubuntu severity) in table output when available (resolves [#1275](https://github.com/google/osv-scanner/issues/1275)).
- [Feature #3178](https://github.com/google/osv-scanner/pull/3178) Add a "Fix available" filter checkbox to HTML reports (fixes [#3016](https://github.com/google/osv-scanner/issues/3016)).
- [Feature #3173](https://github.com/google/osv-scanner/pull/3173) Warn about unused or expired `[[PackageOverrides]]` configuration entries (resolves [#3160](https://github.com/google/osv-scanner/issues/3160)).
- [Feature #3184](https://github.com/google/osv-scanner/pull/3184) Support `EffectiveUntil` in `[[IgnoredVulns]]` configuration entries and deprecate `IgnoreUntil`.
- [Feature #3179](https://github.com/google/osv-scanner/pull/3179) Improve GitHub Actions annotation escaping and include line numbers so annotations appear directly on files.
- [Feature #3159](https://github.com/google/osv-scanner/pull/3159) Support mapping additional ecosystems (`Bitnami`, `GitHub Actions`, `Linux`, `OSS-Fuzz`) to PURL types in `osvscanner.json` (`osv/osvscannerjson`) extractor.
- **Dependency scanning & lockfile improvements via `osv-scalibr`**:
  - Add Echo OS ecosystem mapping (`Echo`) to the DPKG extractor (`os/dpkg`) and Debian version parsing for `Echo` advisories ([google/osv-scalibr#2453](https://github.com/google/osv-scalibr/pull/2453)).
  - Add line number support to the `dotnet/paketlock` extractor ([google/osv-scalibr#2561](https://github.com/google/osv-scalibr/pull/2561)).
  - Append base images in the `deps.dev` `baseimage` enricher instead of overwriting pre-existing base image chains ([google/osv-scalibr#2481](https://github.com/google/osv-scalibr/pull/2481)).
  - Support `.tgz` archive files in `embeddedfs/archive` ([google/osv-scalibr#2540](https://github.com/google/osv-scalibr/pull/2540)).
- **New extractors and plugin support via `osv-scalibr`**:
  - Enable `os/ubuntu/binarytosource` enricher in the `vulns` preset to map Ubuntu binary package names from Chisel manifests to source package names ([google/osv-scalibr#2482](https://github.com/google/osv-scalibr/pull/2482)).
  - Added extractors for FreeBSD packages (`os/freebsd`, [google/osv-scalibr#2048](https://github.com/google/osv-scalibr/pull/2048)), Go workspaces (`go/gowork`, [google/osv-scalibr#2139](https://github.com/google/osv-scalibr/pull/2139)), Cabal installed packages (`haskell/cabalconf`, [google/osv-scalibr#2447](https://github.com/google/osv-scalibr/pull/2447)), Python `setup.cfg` (`python/setupcfg`, [google/osv-scalibr#2369](https://github.com/google/osv-scalibr/pull/2369)), and installed R packages (`r/rpkg`, [google/osv-scalibr#2040](https://github.com/google/osv-scalibr/pull/2040)), available via `--x-plugins` (`--experimental-plugins`).
  - Rename `haskell/cabal` extractor to `haskell/cabalprojectfreeze` ([google/osv-scalibr#2447](https://github.com/google/osv-scalibr/pull/2447)) and `chrome/extensions` to `browser/extensions` (with added Edge and Firefox extension support, [google/osv-scalibr#2184](https://github.com/google/osv-scalibr/pull/2184)). See ["Supported Inventory Types"](https://github.com/google/osv-scalibr/blob/c80efcc25cd9e87731e9e82bf29509bc6ce0a855/docs/supported_inventory_types.md) for extractor names.

### Fixes:

- [Bug #3216](https://github.com/google/osv-scanner/pull/3216) Scan npm registry packages with omitted `resolved` URLs while skipping local workspace and `file:`/`link:` packages (fixes [#2881](https://github.com/google/osv-scanner/issues/2881), [#3177](https://github.com/google/osv-scanner/issues/3177), [google/osv-scalibr#2560](https://github.com/google/osv-scalibr/pull/2560)).
- [Bug #3214](https://github.com/google/osv-scanner/pull/3214) Reject malformed `ar` archive member sizes instead of panicking during `--call-analysis=rust` scans (fixes [#3202](https://github.com/google/osv-scanner/issues/3202)).
- [Bug #3251](https://github.com/google/osv-scanner/pull/3251) Pass extraction stats to `ScannerActions.StatsCollector` when provided.
- [Bug #3114](https://github.com/google/osv-scanner/pull/3114) Group connected vulnerabilities transitively regardless of the order they are encountered (resolves [#3107](https://github.com/google/osv-scanner/issues/3107)).
- [Bug #3147](https://github.com/google/osv-scanner/pull/3147) Stop treating `upstream` identifiers as aliases when grouping vulnerabilities.
- [Bug #3199](https://github.com/google/osv-scanner/pull/3199) Sort package vulnerabilities deterministically by ID in output results.
- [Bug #3155](https://github.com/google/osv-scanner/pull/3155) Print license violations for OS sources without vulnerabilities or deprecations.
- [Bug #3156](https://github.com/google/osv-scanner/pull/3156) Don't display "No fix available" in table output for packages with license violations and no vulnerabilities.
- [Bug #3169](https://github.com/google/osv-scanner/pull/3169) Restrict the HTML report server (`--serve`) to bind to the loopback interface (`127.0.0.1`) by default (fixes [#3165](https://github.com/google/osv-scanner/issues/3165)).
- [Bug #3213](https://github.com/google/osv-scanner/pull/3213) Use the correct `IgnoredVulns` key in MCP configuration instructions (resolves [#3209](https://github.com/google/osv-scanner/issues/3209)).
- [Bug #3241](https://github.com/google/osv-scanner/pull/3241) Clarify that `--all-packages` applies to JSON and SBOM output formats (fixes [#3220](https://github.com/google/osv-scanner/issues/3220)).
- [Bug #3252](https://github.com/google/osv-scanner/pull/3252) Reject `--apply-top=0` in `osv-scanner fix` instead of applying all patches (resolves [#3234](https://github.com/google/osv-scanner/issues/3234)).
- [Bug #3246](https://github.com/google/osv-scanner/pull/3246) Update the `osv-scanner-docker` pre-commit hook image to `v2.7.1` (resolves [#3225](https://github.com/google/osv-scanner/issues/3225)).
- **Fixes via `osv-scalibr`**:
  - Normalize `NuGet` and `crates.io` package names before comparing in `vulnmatch/osvlocal` ([google/osv-scalibr#2556](https://github.com/google/osv-scalibr/pull/2556)).
  - Validate OSV database zip archives before caching and avoid reading the zip archive twice in `vulnmatch/osvlocal` ([google/osv-scalibr#2486](https://github.com/google/osv-scalibr/pull/2486)).
  - Continue matching packages across remaining ecosystems in `vulnmatch/osvlocal` when an offline OSV database fails to load for one ecosystem, and return all database load errors joined together ([google/osv-scalibr#2544](https://github.com/google/osv-scalibr/pull/2544)).
  - Skip `@patch:` entries in `javascript/yarnlock` so patched packages are not reported twice ([google/osv-scalibr#2498](https://github.com/google/osv-scalibr/pull/2498)).
  - Accept string values for `maintainers` and `contributors` fields in `javascript/packagejson` without skipping packages and guard against nil person entries ([google/osv-scalibr#2500](https://github.com/google/osv-scalibr/pull/2500)).
  - Read backslash-continued lines iteratively in `python/requirements` ([google/osv-scalibr#2457](https://github.com/google/osv-scalibr/pull/2457)).
  - Confine project `.npmrc` reads with `os.OpenRoot`, prevent project `.npmrc` files from overriding `userconfig`, `globalconfig`, or `prefix`, and avoid expanding environment variables from untrusted `.npmrc` files ([google/osv-scalibr#2536](https://github.com/google/osv-scalibr/pull/2536)).
  - Migrate `DirFS` and `GetRealPath` to `os.Root`, read `containerd`, `podman`, `gitrepo`, `vmdk`, and `qcow2` inputs via `ScanInput.FS`, and fix `dotnet/pe` temporary file cleanup ([google/osv-scalibr#2538](https://github.com/google/osv-scalibr/pull/2538), [google/osv-scalibr#2537](https://github.com/google/osv-scalibr/pull/2537), [google/osv-scalibr#2532](https://github.com/google/osv-scalibr/pull/2532), [google/osv-scalibr#2533](https://github.com/google/osv-scalibr/pull/2533)).
  - Confine archive and filesystem image (`ext4`, `FAT32`, `NTFS`, `exFAT`, `tar`) extraction writes with `os.Root` and bound extracted file sizes in `embeddedfs` ([google/osv-scalibr#2535](https://github.com/google/osv-scalibr/pull/2535)).

### Misc:

- Update `osv-scalibr` to `v0.5.4-0.20261105012210-c80efcc25cd9` ([#3232](https://github.com/google/osv-scanner/pull/3232), [#3216](https://github.com/google/osv-scanner/pull/3216), [#3185](https://github.com/google/osv-scanner/pull/3185), [#3192](https://github.com/google/osv-scanner/pull/3192), [#3153](https://github.com/google/osv-scanner/pull/3153)).
- Update Go version to 1.27.3 ([#3152](https://github.com/google/osv-scanner/pull/3152)).
- Switch GoReleaser Docker builds to Buildx (`dockers_v2`) for native multi-arch images and merge GoReleaser Dockerfiles ([#3132](https://github.com/google/osv-scanner/pull/3132), [#3131](https://github.com/google/osv-scanner/pull/3131)).

# v2.7.0

### Features:

- [Feature #2885](https://github.com/google/osv-scanner/pull/2885) Include package URLs (`purl`) in JSON output when available.
- [Feature #2589](https://github.com/google/osv-scanner/pull/2589) Add shorter `--x-` flag aliases and deprecate `--experimental-` flags.
- [Feature #3113](https://github.com/google/osv-scanner/pull/3113) Include vulnerability severity and rating in CycloneDX output when available.
- [Feature #3102](https://github.com/google/osv-scanner/pull/3102) Enable Dart `package_config.json` (`dart/packageconfig`) extractor by default for lockfile scans ([google/osv-scalibr#2295](https://github.com/google/osv-scalibr/pull/2295)).
- **Dependency scanning & lockfile improvements via `osv-scalibr`**:
  - Add best-effort Maven property pre-interpolation for dependency versions and in-memory caching for Maven resolution.
  - Support scanning Bitnami container SPDX SBOMs (`sbom/spdx`) ([google/osv-scalibr#2156](https://github.com/google/osv-scalibr/pull/2156)).
  - Add MinimOS ecosystem mapping to the APK extractor (`os/apk`) ([google/osv-scalibr#2406](https://github.com/google/osv-scalibr/pull/2406)).
  - Apply `--max-file-size` limit to container image contents and tag container image layers with Buildpacks lifecycle metadata.
- **New extractors and plugin support via `osv-scalibr`**:
  - Added `zig/buildzigzon` (`build.zig.zon`, [google/osv-scalibr#1841](https://github.com/google/osv-scalibr/pull/1841)), available via `--x-plugins` (`--experimental-plugins`). See ["Supported Inventory Types"](https://github.com/google/osv-scalibr/blob/5be78a00e3c294c19a0b03949e4eb643653c0218/docs/supported_inventory_types.md) for the extractor name.

### Fixes:

- [Bug #3137](https://github.com/google/osv-scanner/pull/3137) Delegate package normalization to `osv-scalibr`'s `osvutil` to preserve Maven group IDs in CycloneDX SBOMs so fixed versions are properly reported (fixes [#3099](https://github.com/google/osv-scanner/issues/3099)).
- [Bug #3135](https://github.com/google/osv-scanner/pull/3135) Prevent network-requiring plugins (such as base image enrichment) from running when `--offline` is combined with `--download-offline-databases`.
- [Bug #3134](https://github.com/google/osv-scanner/pull/3134) Preserve call analysis information when diffing vulnerability results.
- [Bug #3121](https://github.com/google/osv-scanner/pull/3121) Wrap `[[PackageOverrides]]` ecosystem suffix alternatives in a non-capturing group so `Ecosystem` regex matching applies correctly to all variants (fixes [#3120](https://github.com/google/osv-scanner/issues/3120)).
- [Bug #3103](https://github.com/google/osv-scanner/pull/3103) Sort packages by location before applying config annotations for deterministic log output order during recursive scans.
- [Bug #3087](https://github.com/google/osv-scanner/pull/3087) Group output packages by exact ecosystem name to prevent duplicate entries when ecosystems share a prefix (e.g. `Alpine` and `Alpine:v3.18`) (fixes [#3086](https://github.com/google/osv-scanner/issues/3086)).
- **Fixes via `osv-scalibr`**:
  - Skip OSV queries for local npm packages (`file:`, workspace, and local tarballs) and avoid extracting bogus versions or commits for `file:` and URL-based dependencies in `bun.lock` ([google/osv-scalibr#2443](https://github.com/google/osv-scalibr/pull/2443), [google/osv-scalibr#2444](https://github.com/google/osv-scalibr/pull/2444)).
  - Restrict `#commit` fragment extraction in JS lockfiles to Git-based dependency resolutions ([google/osv-scalibr#2448](https://github.com/google/osv-scalibr/pull/2448)).
  - Prevent slice-bounds panic in `javascript/pnpmlock` on malformed scoped dependency paths ([google/osv-scalibr#2263](https://github.com/google/osv-scalibr/pull/2263)).
  - Emit valid Hackage PURLs (`pkg:hackage/...`) and add `Hackage` OSV ecosystem mapping for Haskell (`cabal` and `stack.yaml.lock`) extractors ([google/osv-scalibr#2419](https://github.com/google/osv-scalibr/pull/2419)).
  - Match Python `setup.py` package names containing `-`, `.`, and `_` ([google/osv-scalibr#2162](https://github.com/google/osv-scalibr/pull/2162)).
  - Reject invalid ZIP64 sizes and bound metadata reads in `python/wheelegg` ([google/osv-scalibr#2012](https://github.com/google/osv-scalibr/pull/2012)).
  - Confine Maven registry disk cache writes with `os.Root` to prevent path traversal ([google/osv-scalibr#2398](https://github.com/google/osv-scalibr/pull/2398)).
  - Compare PURL namespaces case-insensitively during OSV vulnerability matching (e.g. for Go modules with uppercase characters) ([google/osv-scalibr#2456](https://github.com/google/osv-scalibr/pull/2456)).
  - Skip advisory `affected` entries with unrecognized ecosystems in local OSV matcher instead of aborting matching for the advisory ([google/osv-scalibr#2429](https://github.com/google/osv-scalibr/pull/2429)).
  - Fix WordPress plugin name extraction from directory name and restrict scanning to immediate subdirectories of `wp-content/plugins` ([google/osv-scalibr#2424](https://github.com/google/osv-scalibr/pull/2424), [google/osv-scalibr#2445](https://github.com/google/osv-scalibr/pull/2445)).
  - Fix 32-bit `statfs` block size overflow when checking filesystem types on 32-bit architectures ([google/osv-scalibr#2439](https://github.com/google/osv-scalibr/pull/2439)).

### Misc:

- Update `osv-scalibr` to `v0.5.4-0.20261009010329-5be78a00e3c2` ([#3123](https://github.com/google/osv-scanner/pull/3123), [#3089](https://github.com/google/osv-scanner/pull/3089), [#3137](https://github.com/google/osv-scanner/pull/3137)).
- Remove unused root `Dockerfile` ([#3130](https://github.com/google/osv-scanner/pull/3130)).

# v2.6.0

### Features:

- [Feature #2888](https://github.com/google/osv-scanner/commit/7efabb98fc364452a8853d7a0ff85d37ccb414db) Publish multi-arch (`linux/arm64`) image for `osv-scanner-action`.
- [Feature #3066](https://github.com/google/osv-scanner/pull/3066) Configure retry policy with exponential backoff for transient gRPC errors in scalibr plugins.
- **Dependency scanning & lockfile improvements via `osv-scalibr`**:
  - Extract Git repository URLs and support local OSV tag matching for Git-based dependencies in JavaScript lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`).
  - Assign `pkg:git` PURL type to Git commit-pinned dependencies across JS and Cargo lockfiles to avoid false positives against registry packages ([#2863](https://github.com/google/osv-scanner/pull/2863)).
  - Retain packages without a version or PURL in SPDX output ([google/osv-scalibr#2375](https://github.com/google/osv-scalibr/pull/2375)) and merge related packages based on lineage relationships.
- **New extractors and plugin support via `osv-scalibr`**:
  - Many additional filetypes are supported. These are not enabled by default yet, so if you need a particular new filetype, use `--experimental-plugins` flag. See ["Supported Inventory Types"](https://github.com/google/osv-scalibr/blob/3f6473abebb329f3e0dc7e9e0d9c91e0c6e51277/docs/supported_inventory_types.md) for the extractor name.

### Fixes:

- [Bug #3075](https://github.com/google/osv-scanner/pull/3075) Ensure `results` property in JSON output is an empty array `[]` instead of `null` when scanning with `--allow-no-lockfiles` and no lockfiles are found.
- [Bug #3071](https://github.com/google/osv-scanner/pull/3071) Preserve valid UTF-8 sequences when truncating multibyte text in vertical output.
- [Bug #2919](https://github.com/google/osv-scanner/pull/2919) Add filter to show packages with license violations but no vulnerabilities in the HTML report.
- [Bug #3049](https://github.com/google/osv-scanner/pull/3049) Keep filter dropdown checklist open when clicking options in the HTML report.
- [Bug #3023](https://github.com/google/osv-scanner/pull/3023) Guard against panic on empty or whitespace-only license expressions in SPDX license evaluation.
- [Bug #3032](https://github.com/google/osv-scanner/pull/3032) Bound recursion depth when parsing SPDX license expressions to prevent stack overflow on deeply nested expressions.
- [Bug #3061](https://github.com/google/osv-scanner/pull/3061) Remove purl caching in scan filtering to avoid dropping SBOM packages without purls.
- [Bug #3063](https://github.com/google/osv-scanner/pull/3063) Log plugin and enricher errors during container scans instead of failing silently.
- [Bug #2977](https://github.com/google/osv-scanner/pull/2977) Return an error instead of aborting the process (`log.Fatalf`) when an `rlib` archive has no object file during Rust source analysis.
- [Bug #3083](https://github.com/google/osv-scanner/pull/3083) Return a descriptive error from `DoContainerScan` when `ScannerActions.Image` is empty instead of panicking.
- **Fixes via `osv-scalibr`**:
  - Fix false-positive Go standard library matches for packages with module paths ending in `/go` (e.g. `pkg:golang/github.com/json-iterator/go`) ([#3017](https://github.com/google/osv-scanner/issues/3017)).
  - Secure guided remediation file operations with `os.Root` to prevent path traversal attacks ([google/osv-scalibr#2363](https://github.com/google/osv-scalibr/pull/2363)).
  - Prevent OOM and disk exhaustion issues with tar bombs during archive extraction.
  - Strip platform suffix from RubyGems versions in CycloneDX ([google/osv-scalibr#2313](https://github.com/google/osv-scalibr/pull/2313)).
  - Ignore `.deps.json` files that don't have an object as their root in `dotnet/depsjson` extractor ([google/osv-scalibr#2423](https://github.com/google/osv-scalibr/pull/2423)).

### Misc:

- Update `osv-scalibr` to `v0.5.3-0.20260911142458-3090dbb7aaa2` ([#3079](https://github.com/google/osv-scanner/pull/3079)).
- Update Go to v1.27 and `golangci-lint` to v2.13 ([#3046](https://github.com/google/osv-scanner/pull/3046)).
  - This now supports call analysis on go v1.27 projects.
- Update `google.golang.org/grpc` to v1.83.2 ([#3062](https://github.com/google/osv-scanner/pull/3062)).

# v2.5.1

### Fixes:

- Preserve package namespaces when querying osv.dev API (fixes [#2978](https://github.com/google/osv-scanner/issues/2978)).
- Re-add support for the `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` environment variable (fixes [#2983](https://github.com/google/osv-scanner/issues/2983)).
- Fix local vulnerability matching (`--offline-vulnerabilities`) not working when network capability is `NetworkOnline`.

# v2.5.0

### Features & Refactors:

- **Full OSV-Scalibr pipeline**: Migrated scanning, filtering, and matching in `osv-scanner` to use `osv-scalibr` end-to-end, so most plugins that's supported in osv-scalibr should be supported via the `--experimental-plugins` flag ([#2935](https://github.com/google/osv-scanner/pull/2935)).
- **New extractors and ecosystem support via `osv-scalibr`**:
  - Add `javascript/vsix` extractor to support scanning VS Code extension (`.vsix`) packages.
  - Extend ecosystem mapping for:
    - SUSE
    - Azure Linux / Mariner
    - Alpaquita
    - Mageia
    - openSUSE Leap
    - Debian and Ubuntu PURL

- **PURL Type Resolution**: Updated `osvscannerjson` extractor to map ecosystem names to valid PURL types (golang, gem, cargo, npm, etc.).

### Fixes:

- [Bug #2915](https://github.com/google/osv-scanner/pull/2915) Fix issue where osv-scanner reported already-fixed advisories as unfixed for RHEL-family RPM packages (Red Hat, AlmaLinux, Rocky Linux) with epochs by sending epoch-qualified versions.
- Fix Python requirements.txt extractor in `osv-scalibr`, specifically regular expressions used to extract package names and per-requirement options (Fixes #2940, #2931)
- Fix NPM and Composer PURL generation in `osv-scalibr`, separating package namespace (scope) from package name

# v2.4.0

### Features:

- [Feature #2815](https://github.com/google/osv-scanner/pull/2815) Add support for the CycloneDX 1.7 specification (bumps `cyclonedx-go` to v0.11.0).
- [Feature #2799](https://github.com/google/osv-scanner/pull/2799) Enable `.csproj` and Central Package Management (`nugetcpm`) source scanning plugins by default.
- [Feature #2871](https://github.com/google/osv-scanner/pull/2871) Extract and parse Alpine OS distro version (e.g. `Alpine:v3.17`, `Alpine:edge`) from PURL `distro` qualifiers to scan packages under their respective Alpine ecosystems.
- [Feature #2801](https://github.com/google/osv-scanner/pull/2801) Enable the `swift/packageresolved` plugin by default to support SwiftURL vulnerability scans.
- [Feature #2666](https://github.com/google/osv-scanner/pull/2666) Add a Docker-based variant of the pre-commit hook in `.pre-commit-hooks.yaml` to avoid local compilation.
- [Feature #2637](https://github.com/google/osv-scanner/pull/2637) Add a new configuration setting `ScanGoModVersion` (disabled by default) to avoid parsing toolchain version directives directly from `go.mod`, preventing misleading warnings.
- [Feature #2772](https://github.com/google/osv-scanner/pull/2772) Scan container images built with Canonical Chisel by enabling the `os/chisel` extractor plugin.

### Fixes:

- [Bug #2807](https://github.com/google/osv-scanner/pull/2807) Sanitize package name, source, and version fields in the vertical output format to prevent GitHub Actions workflow command injection vulnerabilities from crafted lock files.
- [Bug #2876](https://github.com/google/osv-scanner/pull/2876) Improve HTML scan report usability by supporting standard click modifiers (Ctrl/Cmd/middle click) to open vulnerabilities in new tabs, and preserving scroll position when switching tabs.
- [Bug #2783](https://github.com/google/osv-scanner/pull/2783) Keep transitive dependency scanning enabled when specifying the `--offline-vulnerabilities` flag.
- [Bug #2808](https://github.com/google/osv-scanner/pull/2808) Deduplicate equivalent OSV matcher requests before executing bulk queries to reduce API overhead.
- [Bug #2837](https://github.com/google/osv-scanner/pull/2837) Prevent panics during offline matcher scans (e.g. on unsupported `GitHub Actions` ecosystem) by avoiding parsing errors when checking version ranges.
- [Bug #2836](https://github.com/google/osv-scanner/pull/2836) Ensure the scanner returns an exit code of `0` when `--help` or `-h` is explicitly requested.

### Misc:

- Update Go version to 1.26.4.
- Update `osv-scalibr` to `v0.4.6-0.20260612031204-164402d9140e`.
- Tag built Docker and GitHub Action images with the major version (e.g. `:v2`) to allow users to pin to a major version (#2857).

# v2.3.7/v2.3.8

### Fixes:

- Fix installation issues with `go install` due to dependency conflicts (downgrade `containerd/cgroups/v3`, `moby/buildkit` and `opencontainers/runtime-spec`).
- [Bug #2762](https://github.com/google/osv-scanner/pull/2762) Skip packages with short commit hashes instead of aborting scan.
- [Bug #2781](https://github.com/google/osv-scanner/pull/2781) Secure file path handling with `os.OpenRoot`.
- [Bug #2766](https://github.com/google/osv-scanner/pull/2766) Correct typos across docs, configs, and Go source.

### Misc:

- Update osv-scalibr to `v0.4.6-0.20260504042738-9293bfa4f86f`.
- Remove replace directive (#2782).
- Update contributing.md (#2779).

# v2.3.6

### Features:

- [Feature #2658](https://github.com/google/osv-scanner/pull/2658) Support regex matching for package name overrides.
- [Feature #2510](https://github.com/google/osv-scanner/pull/2510) Scan Homebrew inventory using git repository metadata.

### Fixes:

- [Bug #2750](https://github.com/google/osv-scanner/pull/2750) Sanitize \r/\n in default/table/vertical output to prevent GitHub Actions workflow command injection.
- [Bug #2641](https://github.com/google/osv-scanner/pull/2641) Correctly output packages from osv-scanner.json source in spdx format.
- [Bug #2729](https://github.com/google/osv-scanner/pull/2729) Increase color contrast of vulnerability stats.
- [Bug #2664](https://github.com/google/osv-scanner/pull/2664) Remove second newline at end of vertical output.
- [Bug #2669](https://github.com/google/osv-scanner/pull/2669) Sanitize \r in gh-annotations to prevent GitHub Actions workflow command injection.

### Misc:

- Update osv-scalibr to `v0.4.6-0.20260428235529-7791e288d6c1`.
- Update Go version to 1.26.2 (#2706).

# v2.3.5

### Misc:

- Fix broken release workflow.

# v2.3.4

[!NOTE] This release was abandoned, due to issues with the release workflow.

### Features:

- [Feature #2571](https://github.com/google/osv-scanner/pull/2571) Enable transitive scanning for Python requirements.txt files using the deps.dev API.
- [Feature #2649](https://github.com/google/osv-scanner/pull/2649) Add ability to allow unsafe plugins, logging a warning when any unsafe plugin is enabled.

### Fixes:

- [Bug #2630](https://github.com/google/osv-scanner/pull/2630) Improve startup performance on Windows Terminal by updating lipgloss.
- [Bug #2599](https://github.com/google/osv-scanner/pull/2599) Ensure the package deprecation enricher respects the same configuration as other plugins.
- [Bug #2600](https://github.com/google/osv-scanner/pull/2600) Ensure the Java extractor plugin for call analysis respects the same configuration as other plugins.

### Misc:

- Update osv-scalibr from v0.4.2 to v0.4.5. Release notes: [v0.4.3](https://github.com/google/osv-scalibr/releases/tag/v0.4.3), [v0.4.4](https://github.com/google/osv-scalibr/releases/tag/v0.4.4), [v0.4.5](https://github.com/google/osv-scalibr/releases/tag/v0.4.5).

# v2.3.3

### Features:

- [Feature #2458](https://github.com/google/osv-scanner/pull/2458) Add `--exclude` flag to skip paths during scanning.
- [Feature #2477](https://github.com/google/osv-scanner/pull/2477) Add `pylock` extractor.
- [Feature #2475](https://github.com/google/osv-scanner/pull/2475) Add base image info to container scanning output header (in table, markdown and vertical formats).

### Misc:

- Update Go version to 1.25.7.
- Update osv-scalibr from v0.4.1 to v0.4.2. [Release note](https://github.com/google/osv-scalibr/releases/tag/v0.4.2).
- Refactor to better align with osv-scalibr plugins and inventory data structure.

# v2.3.2

This release includes performance improvements for local scanning, reducing memory usage and avoiding unnecessary advisory loading. It also fixes issues with MCP's get_vulnerability_details tool, git queries in `osv-scanner.json`, and ignore entry tracking, along with documentation updates.

### Fixes:

- [Bug #2415](https://github.com/google/osv-scanner/pull/2415) Add more PURL-to-ecosystem mappings
- [Bug #2422](https://github.com/google/osv-scanner/pull/2422) MCP error for get_vulnerability_id because type definition is incorrect.
- [Bug #2460](https://github.com/google/osv-scanner/pull/2460) Enable osv-scanner.json git queries
- [Bug #2456](https://github.com/google/osv-scanner/pull/2456) Properly track if an ignore entry has been used
- [Bug #2450](https://github.com/google/osv-scanner/pull/2450) **Performance:** Avoid loading the entire advisory unless it will actually be used
- [Bug #2445](https://github.com/google/osv-scanner/pull/2445) **Performance:** Don't read the entire zip into memory
- [Bug #2433](https://github.com/google/osv-scanner/pull/2433) Allow specifying user agent in v2 osvscanner package

### Misc:

- [Misc #2453](https://github.com/google/osv-scanner/pull/2453) Switch from gopkg.in/yaml.v3 to go.yaml.in/yaml/v3
- [Misc #2447](https://github.com/google/osv-scanner/pull/2447) Include `bun.lock` as a supported lockfile
- [Misc #2444](https://github.com/google/osv-scanner/pull/2444) Document GoVersionOverride in configuration.md

# v2.3.1

### Features:

- [Feature #2370](https://github.com/google/osv-scanner/pull/2370) Add support for the `packagedeprecation` plugin via the new `--experimental-flag-deprecated-packages` flag. The result is available in all output formats except SPDX.

### Fixes:

- [Bug #2395](https://github.com/google/osv-scanner/pull/2395) Fix license scanning to correctly match new `deps.dev` package names.
- [Bug #2333](https://github.com/google/osv-scanner/pull/2333) Deduplicate SARIF outputs for GitHub.
- [Bug #2259](https://github.com/google/osv-scanner/pull/2259) Fix lookup of Go packages with major versions by including the subpath of Go PURLs, preventing false positives.

### Misc:

- Updated Go version to v1.25.5 to support Go reachability analysis for the latest version.

# v2.3.0

This release migrates to the new `osv.dev` and `osv-schema` proto bindings for its internal data models ([#2328](https://github.com/google/osv-scanner/pull/2328)). This is primarily an internal change and should not impact users.

### Features:

- [Feature #2321](https://github.com/google/osv-scanner/pull/2321) Add support for license checks for RubyGems.
- [Feature #2294](https://github.com/google/osv-scanner/pull/2294) Replace `requirementsenhanceable` extractor with transitive enricher.
- [Feature #2344](https://github.com/google/osv-scanner/pull/2344) Use `osduplicate` annotators.

### Fixes:

- [Bug #2329](https://github.com/google/osv-scanner/pull/2329) Add `--ignore-scripts` flag to npm lockfile generation.
- [Bug #2311](https://github.com/google/osv-scanner/pull/2311) Improve logic for `--all-packages` flag.
- [Bug #2309](https://github.com/google/osv-scanner/pull/2309) Exit with a non-zero code when showing help.
- [Bug #2316](https://github.com/google/osv-scanner/pull/2316) Pre-commit hook now defaults to scanning current directory instead of failing.
- [Bug #1507 (osv-scalibr)](https://github.com/google/osv-scalibr/pull/1507) Interpolate Maven projects before extracting repositories.

# v2.2.4

### Features:

- [Feature #2256](https://github.com/google/osv-scanner/pull/2256) Add experimental OSV-Scanner MCP server. (`osv-scanner experimental-mcp`)
- [Feature #2284](https://github.com/google/osv-scanner/pull/2284) Update `osv-scalibr` integration, replacing `baseimagematch` with the base image enricher.
- [Feature #2216](https://github.com/google/osv-scanner/pull/2216) Warn when vulnerabilities specified in the ignore config are not found during a scan (fixes \#2206).

### Fixes:

- [Bug #2305](https://github.com/google/osv-scanner/pull/2305) Ignore common protocols and `.git` suffix when checking if an advisory affects a git repository (fixes \#2291).
- [Bug #2300](https://github.com/google/osv-scanner/pull/2300) Ensure the global logger is used in `cmdlogger` and `osv-scalibr` when set (fixes \#2081).
- [Bug #2295](https://github.com/google/osv-scanner/pull/2295) Fix Go stdlib license result matching (fixes \#2191).

# v2.2.3

### Features:

- [Feature #2209](https://github.com/google/osv-scanner/pull/2209) Add support for resolving git packages that have a version specified.
- [Feature #2210](https://github.com/google/osv-scanner/pull/2210) Make the `--experimental-plugins` flag additive by default, and introduce a new `--experimental-no-default-plugins` flag.
- [Feature #2203](https://github.com/google/osv-scanner/pull/2203) Update `osv-scalibr` to 0.3.4 for improved dependency extraction. See osv-scalibr changelog for additional information.

### Fixes:

- [Bug #2214](https://github.com/google/osv-scanner/pull/2214) Fix issue where `input.Path` was incorrectly constructed on Windows when using the `-L` flag.
- [Fix #2241](https://github.com/google/osv-scanner/pull/2241) **Performance:** Greatly reduce memory usage in the local matcher by only loading advisories relevant to the packages being scanned.

# v2.2.2

### Features:

- [Feature #2113](https://github.com/google/osv-scanner/pull/2113) Add support for Java reachability analysis to identify uncalled vulnerabilities in JAR files.
- [Feature #2177](https://github.com/google/osv-scanner/pull/2177) Automatically parse `osv-scanner-custom.json` files as `osv-scanner.json` custom lockfiles.

### Fixes:

- [Bug #2204](https://github.com/google/osv-scanner/pull/2204) Add a warning to guide users to the correct GitHub Action.
- [Bug #2202](https://github.com/google/osv-scanner/pull/2202) Fix incorrect exit code when unimportant vulnerabilities are found in non-container scans.
- [Bug #2188](https://github.com/google/osv-scanner/pull/2188) Fix handling of absolute paths on Windows.

# v2.2.1

### Fixes

- [Bug #2151](https://github.com/google/osv-scanner/issues/2151) Filter by ecosystem before querying.

# v2.2.0

OSV-Scanner now supports all OSV-Scalibr features behind experimental flags (`--experimental-plugins`, see details [here](https://google.github.io/osv-scanner/experimental/manual-plugin-selection/))!

### Features:

- [Feature #2146](https://github.com/google/osv-scanner/pull/2146) Allow manual OSV-Scalibr plugin selection.
- [Feature #2144](https://github.com/google/osv-scanner/pull/2144) Add OSV-Scalibr version to osv-scanner --version output.
- [Feature #2021](https://github.com/google/osv-scanner/pull/2021) Add experimental support for running OSV-Scalibr detectors.
- [Feature #2079](https://github.com/google/osv-scanner/pull/2079) Fall back to offline extractor if the transitive one fails, so at least direct dependencies are returned.
- [Feature #2032](https://github.com/google/osv-scanner/pull/2032) Add summary section at the top of outputs and a 'Fixed Version' column.
- [Feature #2076](https://github.com/google/osv-scanner/pull/2076) Support Ubuntu severity type.

### Fixes:

- [Bug #2141](https://github.com/google/osv-scanner/pull/2141) Fix OSV-Scanner json scans not matching with correct ecosystem.
- [Bug #2084](https://github.com/google/osv-scanner/pull/2084) Show absolute paths when scanning containers.
- [Bug #2126](https://github.com/google/osv-scanner/pull/2126) Log and preserve package count before continuing on db error.
- [Bug #2095](https://github.com/google/osv-scanner/pull/2095) Pass through plugin capabilities correctly.
- [Bug #2051](https://github.com/google/osv-scanner/pull/2051) Properly flag if running on Linux or Mac OSs for plugin compatibility.
- [Bug #2072](https://github.com/google/osv-scanner/pull/2072) Add missing "text" property in description fields.
- [Bug #2068](https://github.com/google/osv-scanner/pull/2068) Change links in output to go to the specific vulnerability page instead of the list page.
- [Bug #2064](https://github.com/google/osv-scanner/pull/2064) Fix SARIF v3 output to include results.

### API Changes:

- [API Change #2096](https://github.com/google/osv-scanner/pull/2096) Allow log handler to be overridden.

# v2.1.0

### Features:

- [Feature #2038](https://github.com/google/osv-scanner/pull/2038) Add CycloneDX location field to the output source string.
- [Feature #2036](https://github.com/google/osv-scanner/pull/2036) Include upstream source information in vulnerability grouping to improve accuracy.
- [Feature #1970](https://github.com/google/osv-scanner/pull/1970) Hide unimportant vulnerabilities by default to reduce noise, and adds a `--show-all-vulns` flag to show all.
- [Feature #2003](https://github.com/google/osv-scanner/pull/2003) Add experimental summary output format for the reporter.
- [Feature #1988](https://github.com/google/osv-scanner/pull/1988) Add support for CycloneDX 1.6 report format.
- [Feature #1987](https://github.com/google/osv-scanner/pull/1987) Add support for `gems.locked` files used by Bundler.
- [Feature #1980](https://github.com/google/osv-scanner/pull/1980) Enable transitive dependency extraction for Python `requirements.txt` files.
- [Feature #1961](https://github.com/google/osv-scanner/pull/1961) Deprecate the `--sbom` flag in favor of the existing `-L/--lockfile` flag for scanning SBOMs.
- [Feature #1963](https://github.com/google/osv-scanner/pull/1963) Stabilize various experimental fields in the output by moving them out of the experimental struct.
- [Feature #1957](https://github.com/google/osv-scanner/pull/1957) Use a dedicated exit code for invalid configuration files.

### Fixes:

- [Bug #2046](https://github.com/google/osv-scanner/pull/2046) Correctly set the user agent string for all outgoing requests.
- [Bug #2019](https://github.com/google/osv-scanner/pull/2019) Use more natural language in the descriptions for extractor-related flags.
- [Bug #1982](https://github.com/google/osv-scanner/pull/1982) Correctly parse Ubuntu package information with suffixes (e.g. `:Pro`, `:LTS`).
- [Bug #2000](https://github.com/google/osv-scanner/pull/2000) Ensure CDATA content in XML is correctly outputted in guided remediation.
- [Bug #1949](https://github.com/google/osv-scanner/pull/1949) Fix filtering of package types in vulnerability counts.

# v2.0.3

### Features:

- [Feature #1943](https://github.com/google/osv-scanner/pull/1943) Added a flag to suppress "no package sources found" error.
- [Feature #1844](https://github.com/google/osv-scanner/pull/1844) Allow flags to be passed after scan targets, e.g. `osv-scanner ./scan-this-dir --format=vertical`, by updating to cli/v3
- [Feature #1882](https://github.com/google/osv-scanner/pull/1882) Added a `stable` tag to container images for releases that follow semantic versioning.
- [Feature #1846](https://github.com/google/osv-scanner/pull/1846) Experimental: Add `--experimental-extractors` and `--experimental-disable-extractors` flags to allow for more granular control over which OSV-Scalibr dependency extractors are used.

### Fixes:

- [Bug #1856](https://github.com/google/osv-scanner/pull/1856) Improve XML output by guessing and matching the indentation of existing `<dependency>` elements.
- [Bug #1850](https://github.com/google/osv-scanner/pull/1850) Prevent escaping of single quotes in XML attributes for better readability and correctness.
- [Bug #1922](https://github.com/google/osv-scanner/pull/1922) Prevent a potential panic in `MatchVulnerabilities` when the API response is nil, particularly on timeout.
- [Bug #1916](https://github.com/google/osv-scanner/pull/1916) Add the "ubuntu" namespace to the debian purl type to correctly parse dpkg BOMs generated on Ubuntu.
- [Bug #1871](https://github.com/google/osv-scanner/pull/1871) Ensure inventories are sorted by PURL in addition to name and version to prevent incorrect deduplication of packages.
- [Bug #1919](https://github.com/google/osv-scanner/pull/1919) Improve error reporting by including the underlying error when the response body from a Maven registry cannot be read.
- [Bug #1857](https://github.com/google/osv-scanner/pull/1857) Fix an issue where SPDX output is not correctly outputted because it was getting overwritten.
- [Bug #1873](https://github.com/google/osv-scanner/pull/1873) Fix the GitHub Action to not ignore general errors during execution.
- [Bug #1955](https://github.com/google/osv-scanner/pull/1955) Fix issue causing error messages to be spammed when not running in a git repository.
- [Bug #1930](https://github.com/google/osv-scanner/pull/1930) Fix issue where Maven client loses auth data during extraction.

### Misc:

- Update dependencies and updated golang to 1.24.4

# v2.0.2

### Fixes:

- [Bug #1842](https://github.com/google/osv-scanner/pull/1842) Fix an issue in the GitHub Action where call analysis for Go projects using the `tool` directive (Go 1.24+) in `go.mod` files would fail. The scanner image has been updated to use a newer Go version.
- [Bug #1806](https://github.com/google/osv-scanner/pull/1806) Fix an issue where license overrides were not correctly reflected in the final scan results and license summary.
- [Fix #1825](https://github.com/google/osv-scanner/pull/1825), [#1809](https://github.com/google/osv-scanner/pull/1809), [#1805](https://github.com/google/osv-scanner/pull/1805), [#1803](https://github.com/google/osv-scanner/pull/1803), [#1787](https://github.com/google/osv-scanner/pull/1787) Enhance XML output stability and consistency by preserving original spacing and minimizing unnecessary escaping. This helps reduce differences when XML files are processed.

# v2.0.1

### Features:

- [Feature #1730](https://github.com/google/osv-scanner/pull/1730) Add support for extracting dependencies from .NET `packages.config` and `packages.lock.json` files.
- [Feature #1770](https://github.com/google/osv-scanner/pull/1770) Add support for extracting dependencies from rust binaries compiled with cargo-auditable.
- [Feature #1761](https://github.com/google/osv-scanner/pull/1761) Improve output when scanning for OS packages, we now show binary packages associated with a source package in the table output.

### Fixes:

- [Bug #1752](https://github.com/google/osv-scanner/pull/1752) Fix paging depth issue when querying the osv.dev API.
- [Bug #1747](https://github.com/google/osv-scanner/pull/1747) Ensure osv-reporter prints warnings instead of errors for certain messages to return correct exit code (related to [osv-scanner-action#65](https://github.com/google/osv-scanner-action/issues/65)).
- [Bug #1717](https://github.com/google/osv-scanner/pull/1717) Fix issue where nested CycloneDX components were not being parsed.
- [Bug #1744](https://github.com/google/osv-scanner/pull/1744) Fix issue where empty CycloneDX SBOMs was causing a panic.
- [Bug #1726](https://github.com/google/osv-scanner/pull/1726) De-duplicate references in CycloneDX report output for improved validity.
- [Bug #1727](https://github.com/google/osv-scanner/pull/1727) Remove automatic opening of HTML reports in the browser (fixes [#1721](https://github.com/google/osv-scanner/issues/1721)).
- [Bug #1735](https://github.com/google/osv-scanner/pull/1735) Require a tag when scanning container images to prevent potential errors.

### Docs:

- [Docs #1753](https://github.com/google/osv-scanner/pull/1753) Correct documentation for the OSV-Scanner GitHub Action (fixes [osv-scanner-action#68](https://github.com/google/osv-scanner-action/issues/68)).
- [Docs #1743](https://github.com/google/osv-scanner/pull/1743) Minor grammar fixes in documentation.

### API Changes:

- [API Change #1763](https://github.com/google/osv-scanner/pull/1763) Made the SourceType enum public.

# OSV-Scanner v2.0.0

This release merges the improvements, features, and fixes from v2.0.0-rc1, v2.0.0-beta2, and v2.0.0-beta1.

**Important:** This release includes several breaking changes aimed at future-proofing OSV-Scanner. Please consult our comprehensive **[Migration Guide](https://google.github.io/osv-scanner/migration-guide.html)** to ensure a smooth upgrade.

### Features:

- **Layer and base image-aware container scanning:**
  - Rewritten support for Debian, Ubuntu, and Alpine container images.
  - Layer level analysis and vulnerability breakdown.
  - Supports Go, Java, Node, and Python artifacts within supported distros.
  - Base image identification via `deps.dev`.
  - Usage: `osv-scanner scan image <image-name>:<tag>`
- **Interactive HTML output:**
  - Severity breakdown, package/ID/importance filtering, vulnerability details.
  - Container image layer filtering, layer info, base image identification.
  - Usage: `osv-scanner scan --serve ...`
- **Guided Remediation for Maven pom.xml:**
  - Remediate direct and transitive dependencies (non-interactive mode).
  - New `override` remediation strategy.
  - Support for reading/writing `pom.xml` and parent POM files.
  - Private registry support for Maven metadata.
  - Machine-readable output for guided remediation.
- **Enhanced Dependency Extraction with `osv-scalibr`:**
  - Haskell: `cabal.project.freeze`, `stack.yaml.lock`
  - .NET: `deps.json`
  - Python: `uv.lock`
  - Artifacts: `node_module`s, Python wheels, Java uber jars, Go binaries
- [Feature #1636](https://github.com/google/osv-scanner/pull/1636) `osv-scanner update` command for updating the local vulnerability database (formerly experimental).
- [Feature #1582](https://github.com/google/osv-scanner/pull/1582) Add container scanning information to vertical output format.
- [Feature #1587](https://github.com/google/osv-scanner/pull/1587) Add support for severity in SARIF report format.
- [Feature #1569](https://github.com/google/osv-scanner/pull/1569) Add support for `bun.lock` lockfiles.
- [Feature #1547](https://github.com/google/osv-scanner/pull/1547) Add experimental config support to the `scan image` command.
- [Feature #1557](https://github.com/google/osv-scanner/pull/1557) Allow setting port number with `--serve` using the new `--port` flag.

### Breaking Changes:

- [Feature #1670](https://github.com/google/osv-scanner/pull/1670) Guided remediation now defaults to non-interactive mode; use the `--interactive` flag for interactive mode.
- [Feature #1670](https://github.com/google/osv-scanner/pull/1686) Removed the `--verbosity=verbose` verbosity level.
- [Feature #1673](https://github.com/google/osv-scanner/pull/1673) & [Feature #1664](https://github.com/google/osv-scanner/pull/1664) All previous experimental flags are now out of experimental, and the experimental flag mechanism has been removed.
- [Feature #1651](https://github.com/google/osv-scanner/pull/1651) Multiple license flags have been merged into a single `--license` flag.
- [Feature #1666](https://github.com/google/osv-scanner/pull/1666) API: `reporter` removed; logging now uses `slog`, which can be overridden.
- [Feature #1638](https://github.com/google/osv-scanner/pull/1638) API: Deprecated packages removed, including `lockfile` (migrated to `OSV-Scalibr`).

### Improvements:

- [Feature #1561](https://github.com/google/osv-scanner/pull/1561) Updated HTML report for better contrast and usability (from beta2).
- [Feature #1584](https://github.com/google/osv-scanner/pull/1584) Make skipping the root git repository the default behavior (from beta2).
- [Feature #1648](https://github.com/google/osv-scanner/pull/1648) Updated HTML report styling to improve contrast (from rc1).

### Fixes:

- [Fix #1598](https://github.com/google/osv-scanner/pull/1598) Fix table output vulnerability ordering.
- [Fix #1616](https://github.com/google/osv-scanner/pull/1616) Filter out Ubuntu unimportant vulnerabilities.
- [Fix #1585](https://github.com/google/osv-scanner/pull/1585) Fixed issue where base images are occasionally duplicated.
- [Fix #1597](https://github.com/google/osv-scanner/pull/1597) Fixed issue where SBOM parsers are not correctly parsing CycloneDX files when using the `bom.xml` filename.
- [Fix #1566](https://github.com/google/osv-scanner/pull/1566) Fixed issue where offline scanning returns different results from online scanning.
- [Fix #1538](https://github.com/google/osv-scanner/pull/1538) Reduce memory usage when using guided remediation.

We encourage everyone to upgrade to OSV-Scanner v2.0.0 and experience these powerful new capabilities! As always, your feedback is invaluable, so please don't hesitate to share your thoughts and suggestions.

- [General V2 feedback](https://github.com/google/osv-scanner/discussions/1529)
- [Container scanning feedback](https://github.com/google/osv-scanner/discussions/1521)

# v2.0.0-rc1

Our first release candidate for OSV-Scanner V2, which includes various breaking changes osv-scanner to help future proof osv-scanner in V2! See the changelog for beta1 and beta2 for the full list of changes.

We've also added a migration guide here: https://google.github.io/osv-scanner/migration-guide.html

### Changes:

- [Feature #1670](https://github.com/google/osv-scanner/pull/1670) Guided remediation now makes non-interactive the default mode, and adds the `--interactive` flag.
- [Feature #1670](https://github.com/google/osv-scanner/pull/1686) Removes the `--verbosity=verbose` verbosity level.
- [Feature #1673](https://github.com/google/osv-scanner/pull/1673) & [Feature #1664](https://github.com/google/osv-scanner/pull/1664) Moves all our experimental flags out of experimental, and removes the experimental flags.
- [Feature #1651](https://github.com/google/osv-scanner/pull/1651) License flags have been merged into a single license flag. See `--help` or migration guide for more details.

### Features:

- [Feature #1636](https://github.com/google/osv-scanner/pull/1636) `osv-scanner update` command has been released as an experimental feature.
- [Feature #1582](https://github.com/google/osv-scanner/pull/1582) Add container scanning related information to vertical output format.
- [Feature #1587](https://github.com/google/osv-scanner/pull/1587) Add support for severity in SARIF report format.

### Fixes

- [Fix #1677](https://github.com/google/osv-scanner/pull/1677) Fix OS filter for HTML report.
- [Fix #1598](https://github.com/google/osv-scanner/pull/1598) Fix table output vulnerability ordering.
- [Fix #1661](https://github.com/google/osv-scanner/pull/1661) Add spinner to iframs in the HTML report.
- [Fix #1648](https://github.com/google/osv-scanner/pull/1648) Updated HTML report styling to improve contrast.
- [Fix #1616](https://github.com/google/osv-scanner/pull/1616) Display git scanning results in HTML report.
- [Fix #1616](https://github.com/google/osv-scanner/pull/1616) Filter out Ubuntu unimportant vulnerabilities.

### API changes

- [Feature #1666](https://github.com/google/osv-scanner/pull/1666) Removes `reporter`, all logging now goes through slog, which you can override to change the output.
- [Feature #1638](https://github.com/google/osv-scanner/pull/1638) All deprecated packages have been removed from the osv-scanner module, this includes the `lockfile` package, which has been migrated to the `OSV-Scalibr` library.

# v2.0.0-beta2

This second beta release brings a series of fixes and improvements to the previous release.

### Improvements:

- [Feature #1561](https://github.com/google/osv-scanner/pull/1561) Updated HTML report for better contrast and usability
- [Feature #1569](https://github.com/google/osv-scanner/pull/1569) Add support for bun.lock lockfiles.
- [Feature #1584](https://github.com/google/osv-scanner/pull/1584) Make skip root git repository the default behavior.
- [Feature #1547](https://github.com/google/osv-scanner/pull/1547) Add experimental config support to the image command.
- [Feature #1557](https://github.com/google/osv-scanner/pull/1557) Allow setting port number when using the `--serve` flag with the new `--port` flag.

### Fixes

- [Fix #1585](https://github.com/google/osv-scanner/pull/1585) Fixed issue where base images are occasionally duplicated.
- [Fix #1597](https://github.com/google/osv-scanner/pull/1597) Fixed issue where SBOM parsers are not correctly parsing CycloneDX files when using the `bom.xml` filename.
- [Fix #1566](https://github.com/google/osv-scanner/pull/1566) Fixed issue where offline scanning returns different results from online scanning.
- [Fix #1538](https://github.com/google/osv-scanner/pull/1538) Reduce memory usage when using guided remediation.

# v2.0.0-beta1

The first beta of OSV-Scanner V2 is here! This beta release introduces significant enhancements, including refactored dependency extraction capabilities, container image scanning, and guided remediation for Maven.

This beta release does _not_ introduce any breaking CLI changes and the beta period is expected to last approximately one month. However, as this is a beta release, there may be breaking changes breaking changes in the final release compared to the first beta.

We encourage you to try out these new features and would appreciate any feedback you might have on our discussion topics:

- [General V2 feedback](https://github.com/google/osv-scanner/discussions/1529)
- [Container scanning feedback](https://github.com/google/osv-scanner/discussions/1521)

### Layer and base image-aware container scanning

A significant new feature is a rewritten, layer-aware container scanning support for Debian, Ubuntu, and Alpine container images. OSV-Scanner can now analyze container images to provide:

- Layers where a package was first introduced
- Layer history and commands
- Base images the image is based on
- OS/Distro the container is running on

This layer analysis leverages [OSV-Scalibr](https://github.com/google/osv-scalibr), and supports the following OSes and languages:

| Distro Support | Language Artifacts Support |
| -------------- | -------------------------- |
| Alpine OS      | Go                         |
| Debian         | Java                       |
| Ubuntu         | Node                       |
|                | Python                     |

Base image identification also leverages a new experimental API provided by https://deps.dev.

For usage, run the new `scan image` command:

```
osv-scanner scan image <image-name>:<tag>
```

Check out our [documentation](https://google.github.io/osv-scanner/usage/scan-image) for more details.

### Interactive HTML output

A new, interactive HTML output is now available. This provides a lot more interactivity and information compared to terminal only outputs, including:

- Severity breakdown
- Package and ID filtering
- Vulnerability importance filtering
- Full vulnerability advisory entries

And additionally for container image scanning:

- Layer filtering
- Image layer information
- Base image identification

![Screenshot of HTML output for container image scanning](./docs/images/html-container-output.png)

### Guided Remediation for Maven pom.xml

Last year we released a feature called [guided remediation](https://osv.dev/blog/posts/announcing-guided-remediation-in-osv-scanner/) for npm. We have now expanded support to Maven pom.xml.

With guided remediation support for Maven, you can remediate vulnerabilities in both direct and transitive dependencies through direct version updates or overriding versions through dependency management.

We’ve introduced a few new features for our Maven support:

- A new remediation strategy `override` is introduced.
- Support for reading and writing pom.xml files, including writing changes to local parent pom files.
- Private registry can be specified to fetch Maven metadata.

The guided remediation support for Maven is only available in the non-interactive mode. For basic usage, run the following command:

```
osv-scanner fix --non-interactive --strategy=override -M path/to/pom.xml
```

We also introduced machine readable output for guided remediation that makes it easier to integrate guided remediation into your workflow.

For more usage details on guided remediation, please see our [documentation](https://google.github.io/osv-scanner/experimental/guided-remediation/).

### Enhanced Dependency Extraction with `osv-scalibr`

With the help from [OSV-Scalibr](https://github.com/google/osv-scalibr), we now also have expanded support for the kinds of dependencies we can extract from projects and containers:

#### Source manifests and lockfiles

- Haskell: `cabal.project.freeze`, `stack.yaml.lock`
- .NET: `deps.json`
- Python: `uv.lock`

#### Artifacts

- node_modules
- Python wheels
- Java uber jars
- Go binaries

The full list of supported formats can be found [here](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/).

The first beta doesn’t enable every single extractor currently available in OSV-Scalibr today. We’ll continue to add more leading up to the final 2.0.0 release.

OSV-Scalibr also makes it incredibly easy to add new extractors. Please file a [feature request](https://github.com/google/osv-scalibr/issues) if a format you’re interested in is missing!

# v1.9.1

### Features:

- [Feature #1295](https://github.com/google/osv-scanner/pull/1295) Support offline database in fix subcommand.
- [Feature #1342](https://github.com/google/osv-scanner/pull/1342) Add `--experimental-offline-vulnerabilities` and `--experimental-no-resolve` flags.
- [Feature #1045](https://github.com/google/osv-scanner/pull/1045) Support private registries for Maven.
- [Feature #1226](https://github.com/google/osv-scanner/pull/1226) Support support `vulnerabilities.ignore` in package overrides.

### Fixes:

- [Bug #604](https://github.com/google/osv-scanner/pull/604) Use correct path separator in SARIF output when on Windows.
- [Bug #330](https://github.com/google/osv-scanner/pull/330) Warn about and ignore duplicate entries in SBOMs.
- [Bug #1325](https://github.com/google/osv-scanner/pull/1325) Set CharsetReader and Entity when reading pom.xml.
- [Bug #1310](https://github.com/google/osv-scanner/pull/1310) Update spdx license ids.
- [Bug #1288](https://github.com/google/osv-scanner/pull/1288) Sort sbom packages by PURL.
- [Bug #1285](https://github.com/google/osv-scanner/pull/1285) Improve handling if `docker` exits with a non-zero code when trying to scan images

### API Changes:

- Deprecate auxillary public packages: As part of the V2 update described above, we have started deprecating some of the auxillary packages
  which are not commonly used to give us more room to make better API designs. These include:
  - `config`
  - `depsdev`
  - `grouper`
  - `spdx`

# v1.9.0

### Features:

- [Feature #1243](https://github.com/google/osv-scanner/pull/1243) Allow explicitly ignoring the license of a package in config with `license.ignore = true`.
- [Feature #1249](https://github.com/google/osv-scanner/pull/1249) Error if configuration file has unknown properties.
- [Feature #1271](https://github.com/google/osv-scanner/pull/1271) Assume `.txt` files with "requirements" in their name are `requirements.txt` files

### Fixes:

- [Bug #1242](https://github.com/google/osv-scanner/pull/1242) Announce when a config file is invalid and exit with a non-zero code.
- [Bug #1241](https://github.com/google/osv-scanner/pull/1241) Display `(no reason given)` when there is no reason in the override config.
- [Bug #1252](https://github.com/google/osv-scanner/pull/1252) Don't allow `LoadPath` to be set via config file.
- [Bug #1279](https://github.com/google/osv-scanner/pull/1279) Report all ecosystems without local databases in one single line.
- [Bug #1283](https://github.com/google/osv-scanner/pull/1283) Output invalid PURLs when scanning SBOMs.
- [Bug #1278](https://github.com/google/osv-scanner/pull/1278) Apply go version override to _all_ instances of the `stdlib`.

### Misc:

- [#1253](https://github.com/google/osv-scanner/pull/1253) Deprecate `ParseX()` functions in `pkg/lockfile` in favor of their `Extract` equivalents.
- [#1290](https://github.com/google/osv-scanner/pull/1290) Bump maximum number of concurrent requests to the OSV.dev API.

# v1.8.5:

### Features:

- [Feature #1160](https://github.com/google/osv-scanner/pull/1160) Support fetching snapshot versions from a Maven registry.
- [Feature #1177](https://github.com/google/osv-scanner/pull/1177) Support composite-based package overrides. This allows for ignoring entire manifests when scanning.
- [Feature #1210](https://github.com/google/osv-scanner/pull/1210) Add FIXED-VULN-IDS to guided remediation non-interactive output.

### Fixes:

- [Bug #1220](https://github.com/google/osv-scanner/issues/1220) Fix govulncheck calls on C code.
- [Bug #1236](https://github.com/google/osv-scanner/pull/1236) Alpine package scanning now falls back to latest release version if no release version can be found.

# v1.8.4:

### Features:

- [Feature #1177](https://github.com/google/osv-scanner/pull/1177) Adds `--upgrade-config` flag for configuring allowed upgrades on a per-package basis. Also hide & deprecate previous `--disallow-major-upgrades` and `--disallow-package-upgrades` flags.

### Fixes:

- [Bug #1123](https://github.com/google/osv-scanner/issues/1123) Issue when running osv-scanner on project running with golang 1.22 #1123

### Misc:

- [Feature #638](https://github.com/google/osv-scanner/issues/638) Update go policy to use stable go version for builds (updated to go 1.23)

# v1.8.3:

### Features:

- [Feature #889](https://github.com/google/osv-scanner/pull/889) OSV-Scanner now provides "vertical" output format!

### Fixes:

- [Bug #1115](https://github.com/google/osv-scanner/issues/1115) Ensure that `semantic` is passed a valid `models.Ecosystem`.
- [Bug #1140](https://github.com/google/osv-scanner/pull/1140) Add Maven dependency management to override client.
- [Bug #1149](https://github.com/google/osv-scanner/pull/1149) Handle Maven parent relative path.

### Misc:

- [Feature #1091](https://github.com/google/osv-scanner/pull/1091) Improved the runtime of DiffVulnerabilityResults. Thanks @neilnaveen!
- [Feature #1125](https://github.com/google/osv-scanner/pull/1125) Workflow for stale issue and PR management.

# v1.8.2:

### Features:

- [Feature #1014](https://github.com/google/osv-scanner/pull/1014) Adding CycloneDX 1.4 and 1.5 output format. Thanks @marcwieserdev!

### Fixes:

- [Bug #769](https://github.com/google/osv-scanner/issues/769) Fixed missing vulnerabilities for debian purls for `--experimental-local-db`.
- [Bug #1055](https://github.com/google/osv-scanner/issues/1055) Ensure that `package` exists in `affected` property.
- [Bug #1072](https://github.com/google/osv-scanner/issues/1072) Filter out unimportant vulnerabilities from vuln group.
- [Bug #1077](https://github.com/google/osv-scanner/issues/1077) Fix rate osv-scanner deadlock.
- [Bug #924](https://github.com/google/osv-scanner/issues/924) Ensure that npm dependencies retain their "production" grouping.

# v1.8.0/v1.8.1:

### Features:

- [Feature #35](https://github.com/google/osv-scanner/issues/35)
  OSV-Scanner now scans transitive dependencies in Maven `pom.xml` files!
  See [our documentation](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/#transitive-dependency-scanning) for more information.
- [Feature #944](https://github.com/google/osv-scanner/pull/944)
  The `osv-scanner.toml` configuration file can now filter specific packages with new `[[PackageOverrides]]` sections:
  ```toml
  [[PackageOverrides]]
  # The package name, version, and ecosystem to match against
  name = "lib"
  # If version is not set or empty, it will match every version
  version = "1.0.0"
  ecosystem = "Go"
  # Ignore this package entirely, including license scanning
  ignore = true
  # Override the license of the package
  # This is not used if ignore = true
  license.override = ["MIT", "0BSD"]
  # effectiveUntil = 2022-11-09 # Optional exception expiry date
  reason = "abc"
  ```

### Minor Updates

- [Feature #1039](https://github.com/google/osv-scanner/pull/1039) The `--experimental-local-db` flag has been removed and replaced with a new flag `--experimental-download-offline-databases` which better reflects what the flag does.
  To replicate the behavior of the original `--experimental-local-db` flag, replace it with both `--experimental-offline --experimental-download-offline-databases` flags. This will run osv-scanner in offline mode, but download the latest version of the vulnerability databases before scanning.

### Fixes:

- [Bug #1000](https://github.com/google/osv-scanner/pull/1000) Standard dependencies now correctly override `dependencyManagement` dependencies when scanning `pom.xml` files in offline mode.

# v1.7.4:

### Features:

- [Feature #943](https://github.com/google/osv-scanner/pull/943) Support scanning gradle/verification-metadata.xml files.

### Misc:

- [Bug #968](https://github.com/google/osv-scanner/issues/968) Hide unimportant Debian vulnerabilities to reduce noise.

# v1.7.3:

### Features:

- [Feature #934](https://github.com/google/osv-scanner/pull/934) add support for PNPM v9 lockfiles.

### Fixes:

- [Bug #938](https://github.com/google/osv-scanner/issues/938) Ensure the sarif output has a stable order.
- [Bug #922](https://github.com/google/osv-scanner/issues/922) Support filtering on alias IDs in Guided Remediation.

# v1.7.2:

### Fixes:

- [Bug #899](https://github.com/google/osv-scanner/issues/899) Guided Remediation: Parse paths in npmrc auth fields correctly.
- [Bug #908](https://github.com/google/osv-scanner/issues/908) Fix rust call analysis by explicitly disabling stripping of debug info.
- [Bug #914](https://github.com/google/osv-scanner/issues/914) Fix regression for go call analysis introduced in 1.7.0.

# v1.7.1:

(There is no Github release for this version)

### Fixes

- [Bug #856](https://github.com/google/osv-scanner/issues/856)
  Add retry logic to make calls to OSV.dev API more resilient. This combined with changes in OSV.dev's API should result in much less timeout errors.

### API Features

- [Feature #781](https://github.com/google/osv-scanner/pull/781)
  add `MakeVersionRequestsWithContext()`
- [Feature #857](https://github.com/google/osv-scanner/pull/857)
  API and networking related errors now has their own error and exit code (Exit Code 129)

# v1.7.0:

### Features

- [Feature #352](https://github.com/google/osv-scanner/issues/352) Guided Remediation
  Introducing our new experimental guided remediation feature on `osv-scanner fix` subcommand.
  See our [docs](https://google.github.io/osv-scanner/experimental/guided-remediation/) for detailed usage instructions.

- [Feature #805](https://github.com/google/osv-scanner/pull/805)
  Include CVSS MaxSeverity in JSON output.

### Fixes

- [Bug #818](https://github.com/google/osv-scanner/pull/818)
  Align GoVulncheck Go version with go.mod.

- [Bug #797](https://github.com/google/osv-scanner/pull/797)
  Don't traverse gitignored dirs for gitignore files.

### Miscellaneous

- [#831](https://github.com/google/osv-scanner/pull/831)
  Remove version number from the release binary name.

# v1.6.2:

### Features

- [Feature #694](https://github.com/google/osv-scanner/pull/694)
  Add subcommands! OSV-Scanner now has subcommands! The base command has been moved to `scan` (currently the only commands is `scan`).
  By default if you do not pass in a command, `scan` will be used, so CLI remains backwards compatible.

  This is a building block to adding the guided remediation feature. See [issue #352](https://github.com/google/osv-scanner/issues/352)
  for more details!

- [Feature #776](https://github.com/google/osv-scanner/pull/776)
  Add pdm lockfile support.

### API Features

- [Feature #754](https://github.com/google/osv-scanner/pull/754)
  Add dependency groups to flattened vulnerabilities output.

# v1.6.0:

### Features

- [Feature #694](https://github.com/google/osv-scanner/pull/694)
  Add support for NuGet lock files version 2.

- [Feature #655](https://github.com/google/osv-scanner/pull/655)
  Scan and report dependency groups (e.g. "dev dependencies") for vulnerabilities.

- [Feature #702](https://github.com/google/osv-scanner/pull/702)
  Created an option to skip/disable upload to code scanning.

- [Feature #732](https://github.com/google/osv-scanner/pull/732)
  Add option to not fail on vulnerability being found for GitHub Actions.

- [Feature #729](https://github.com/google/osv-scanner/pull/729)
  Verify the spdx licenses passed in to the license allowlist.

### Fixes

- [Bug #736](https://github.com/google/osv-scanner/pull/736)
  Show ecosystem and version even if git is shown if the info exists.

- [Bug #703](https://github.com/google/osv-scanner/pull/703)
  Return an error if both license scanning and local/offline scanning is enabled simultaneously.

- [Bug #718](https://github.com/google/osv-scanner/pull/718)
  Fixed parsing of SBOMs generated by the latest CycloneDX.

- [Bug #704](https://github.com/google/osv-scanner/pull/704)
  Get go stdlib version from go.mod.

### API Features

- [Feature #727](https://github.com/google/osv-scanner/pull/727)
  Changes to `Reporter` methods to add verbosity levels and to deprecate functions.

# v1.5.0:

### Features

- [Feature #501](https://github.com/google/osv-scanner/pull/501)
  Add experimental license scanning support! See https://osv.dev/blog/posts/introducing-license-scanning-with-osv-scanner/ for more information!
- [Feature #642](https://github.com/google/osv-scanner/pull/642)
  Support scanning `renv` files for the R language ecosystem.
- [Feature #513](https://github.com/google/osv-scanner/pull/513)
  Stabilize call analysis for Go! The experimental `--experimental-call-analysis` flag has now been updated to:
  ```
  --call-analysis=<language/all>
  --no-call-analysis=<language/all>
  ```
  with call analysis for Go enabled by default. See https://google.github.io/osv-scanner/usage/#scanning-with-call-analysis for the documentation!
- [Feature #676](https://github.com/google/osv-scanner/pull/676)
  Simplify return codes:
  - Return 0 if there are no findings or errors.
  - Return 1 if there are any findings (license violations or vulnerabilities).
  - Return 128 if no packages are found.
- [Feature #651](https://github.com/google/osv-scanner/pull/651)
  CVSS v4.0 support.
- [Feature #60](https://github.com/google/osv-scanner/pull/60)
  [Pre-commit hook](https://pre-commit.com/) support.

### Fixes

- [Bug #639](https://github.com/google/osv-scanner/issues/639)
  We now filter local packages from scans, and report the filtering of those packages.
- [Bug #645](https://github.com/google/osv-scanner/issues/645)
  Properly handle file/url paths on Windows.
- [Bug #660](https://github.com/google/osv-scanner/issues/660)
  Remove noise from failed lockfile parsing.
- [Bug #649](https://github.com/google/osv-scanner/issues/649)
  No longer include vendored libraries in C/C++ package analysis.
- [Bug #634](https://github.com/google/osv-scanner/issues/634)
  Fix filtering of aliases to also include non OSV aliases

### Miscellaneous

- The minimum go version has been updated to go1.21 from go1.18.

# v1.4.3:

### Features

- [Feature #621](https://github.com/google/osv-scanner/pull/621)
  Add support for scanning vendored C/C++ files.
- [Feature #581](https://github.com/google/osv-scanner/pull/581)
  Scan submodules commit hashes.

### Fixes

- [Bug #626](https://github.com/google/osv-scanner/issues/626)
  Fix gitignore matching for root directory
- [Bug #622](https://github.com/google/osv-scanner/issues/622)
  Go binary not found should not be an error
- [Bug #588](https://github.com/google/osv-scanner/issues/588)
  handle npm/yarn aliased packages
- [Bug #607](https://github.com/google/osv-scanner/pull/607)
  fix: remove some extra newlines in sarif report

# v1.4.2:

### Fixes

- [Bug #574](https://github.com/google/osv-scanner/issues/574)
  Support versions with build metadata in `yarn.lock` files
- [Bug #599](https://github.com/google/osv-scanner/issues/599)
  Add name field to sarif rule output

# v1.4.1:

### Features

- [Feature #534](https://github.com/google/osv-scanner/pull/534)
  New SARIF format that separates out individual vulnerabilities, see https://github.com/google/osv-scanner/issues/216
- [Experimental Feature #57](https://github.com/google/osv-scanner/issues/57) Experimental Github Action!
  Have a look at https://google.github.io/osv-scanner/experimental/ for how to use the new Github Action in your repo.
  Experimental, so might change with only a minor update.

### API Features

- [Feature #557](https://github.com/google/osv-scanner/pull/557) Add new ecosystems, and a slice containing all of them.

# v1.4.0:

### Features

- [Feature #183](https://github.com/google/osv-scanner/pull/183)
  Add (experimental) offline mode! See [our documentation](https://google.github.io/osv-scanner/experimental/#offline-mode) for how to use it.
- [Feature #452](https://github.com/google/osv-scanner/pull/452)
  Add (experimental) rust call analysis, detect whether vulnerable functions are actually called in your Rust project! See [our documentation](https://google.github.io/osv-scanner/experimental/#call-analysis-in-rust) for limitations and how to use this.
- [Feature #484](https://github.com/google/osv-scanner/pull/484) Detect the installed `go` version and checks for vulnerabilities in the standard library.
- [Feature #505](https://github.com/google/osv-scanner/pull/505) OSV-Scanner doesn't support your lockfile format? You can now use your own parser for your format, and create an intermediate `osv-scanner.json` for osv-scanner to scan. See [our documentation](https://google.github.io/osv-scanner/usage/#custom-lockfiles) for instructions.

### API Features

- [Feature #451](https://github.com/google/osv-scanner/pull/451) The lockfile package now support extracting dependencies directly from any io.Reader, removing the requirement of a file path.

### Fixes

- [Bug #457](https://github.com/google/osv-scanner/pull/457)
  Fix PURL mapping for Alpine packages
- [Bug #462](https://github.com/google/osv-scanner/pull/462)
  Use correct plural and singular forms based on count

# v1.3.6:

### Minor Updates

- [Feature #431](https://github.com/google/osv-scanner/pull/431)
  Update GoVulnCheck integration.
- [Feature #439](https://github.com/google/osv-scanner/pull/439)
  Create `models.PURLToPackage()`, and deprecate `osvscanner.PURLToPackage()`.

### Fixes

- [Feature #439](https://github.com/google/osv-scanner/pull/439)
  Fix `PURLToPackage` not returning the full namespace of packages in ecosystems
  that use them (e.g. golang).

# v1.3.5:

### Features

- [Feature #409](https://github.com/google/osv-scanner/pull/409)
  Adds an additional column to the table output which shows the severity if available.

### API Features

- [Feature #424](https://github.com/google/osv-scanner/pull/424)
- [Feature #417](https://github.com/google/osv-scanner/pull/417)
- [Feature #417](https://github.com/google/osv-scanner/pull/417)
  - Update the models package to better reflect the osv schema, including:
    - Add the withdrawn field
    - Improve timestamp serialization
    - Add related field
    - Add additional ecosystem constants
    - Add new reference types
    - Add YAML tags

# v1.3.4:

### Minor Updates

- [Feature #390](https://github.com/google/osv-scanner/pull/390) Add an
  user agent to OSV API requests.

# v1.3.3:

### Fixes

- [Bug #369](https://github.com/google/osv-scanner/issues/369) Fix
  requirements.txt misparsing lines that contain `--hash`.
- [Bug #237](https://github.com/google/osv-scanner/issues/237) Clarify when no
  vulnerabilities are found.
- [Bug #354](https://github.com/google/osv-scanner/issues/354) Fix cycle in
  requirements.txt causing infinite recursion.
- [Bug #367](https://github.com/google/osv-scanner/issues/367) Fix panic when
  parsing empty lockfile.

### API Features

- [Feature #357](https://github.com/google/osv-scanner/pull/357) Update
  `pkg/osv` to allow overriding the http client / transport

# v1.3.2:

### Fixes

- [Bug #341](https://github.com/google/osv-scanner/pull/341) Make the reporter
  public to allow calling DoScan with non nil reporters.
- [Bug #335](https://github.com/google/osv-scanner/issues/335) Improve SBOM
  parsing and relaxing name requirements when explicitly scanning with
  `--sbom`.
- [Bug #333](https://github.com/google/osv-scanner/issues/333) Improve
  scanning speed for regex heavy lockfiles by caching regex compilation.
- [Bug #349](https://github.com/google/osv-scanner/pull/349) Improve SBOM
  documentation and error messages.

# v1.3.1:

### Fixes

- [Bug #319](https://github.com/google/osv-scanner/issues/319) Fix
  segmentation fault when parsing CycloneDX without dependencies.

# v1.3.0:

### Major Features:

- [Feature #198](https://github.com/google/osv-scanner/pull/198) GoVulnCheck
  integration! Try it out when scanning go code by adding the
  `--experimental-call-analysis` flag.
- [Feature #260](https://github.com/google/osv-scanner/pull/198) Support `-r`
  flag in `requirements.txt` files.
- [Feature #300](https://github.com/google/osv-scanner/pull/300) Make
  `IgnoredVulns` also ignore aliases.
- [Feature #304](https://github.com/google/osv-scanner/pull/304) OSV-Scanner
  now runs faster when there's multiple vulnerabilities.

### Fixes

- [Bug #249](https://github.com/google/osv-scanner/issues/249) Support yarn
  locks with quoted properties.
- [Bug #232](https://github.com/google/osv-scanner/issues/232) Parse nested
  CycloneDX components correctly.
- [Bug #257](https://github.com/google/osv-scanner/issues/257) More specific
  cyclone dx parsing.
- [Bug #256](https://github.com/google/osv-scanner/issues/256) Avoid panic
  when parsing `file:` dependencies in `pnpm` lockfiles.
- [Bug #261](https://github.com/google/osv-scanner/issues/261) Deduplicate
  packages that appear multiple times in `Pipenv.lock` files.
- [Bug #267](https://github.com/google/osv-scanner/issues/267) Properly handle
  comparing zero versions in Maven.
- [Bug #279](https://github.com/google/osv-scanner/issues/279) Trim leading
  zeros off when comparing numerical components in Maven versions.
- [Bug #291](https://github.com/google/osv-scanner/issues/291) Check if PURL
  is valid before adding it to queries.
- [Bug #293](https://github.com/google/osv-scanner/issues/293) Avoid infinite
  loops parsing Maven poms with syntax errors
- [Bug #295](https://github.com/google/osv-scanner/issues/295) Set version in
  the source code, this allows version to be displayed in most package
  managers.
- [Bug #297](https://github.com/google/osv-scanner/issues/297) Support Pipenv
  develop packages without versions.

### API Features

- [Feature #310](https://github.com/google/osv-scanner/pull/310) Improve the
  OSV models to allow for 3rd party use of the library.

# v1.2.0:

### Major Features:

- [Feature #168](https://github.com/google/osv-scanner/pull/168) Support for
  scanning debian package status file, usually located in
  `/var/lib/dpkg/status`. Thanks @cmaritan
- [Feature #94](https://github.com/google/osv-scanner/pull/94) Specify what
  parser should be used in `--lockfile`.
- [Feature #158](https://github.com/google/osv-scanner/pull/158) Specify
  output format to use with the `--format` flag.
- [Feature #165](https://github.com/google/osv-scanner/pull/165) Respect
  `.gitignore` files by default when scanning.
- [Feature #156](https://github.com/google/osv-scanner/pull/156) Support
  markdown table output format. Thanks @deftdawg
- [Feature #59](https://github.com/google/osv-scanner/pull/59) Support
  `conan.lock` lockfiles and ecosystem Thanks @SSE4
- Updated documentation! Check it out here:
  https://google.github.io/osv-scanner/

### Minor Updates:

- [Feature #178](https://github.com/google/osv-scanner/pull/178) Support SPDX
  2.3.
- [Feature #221](https://github.com/google/osv-scanner/pull/221) Support
  dependencyManagement section in Maven poms.
- [Feature #167](https://github.com/google/osv-scanner/pull/167) Make
  osvscanner API library public.
- [Feature #141](https://github.com/google/osv-scanner/pull/141) Retry OSV API
  calls to mitigate transient network issues. Thanks @davift
- [Feature #220](https://github.com/google/osv-scanner/pull/220) Vulnerability
  output is ordered deterministically.
- [Feature #179](https://github.com/google/osv-scanner/pull/179) Log number of
  packages scanned from SBOM.
- General dependency updates

### Fixes

- [Bug #161](https://github.com/google/osv-scanner/pull/161) Exit with non
  zero exit code when there is a general error.
- [Bug #185](https://github.com/google/osv-scanner/pull/185) Properly omit
  Source from JSON output.

# v1.1.0:

This update adds support for NuGet ecosystem and various bug fixes by the
community.

- [Feature #98](https://github.com/google/osv-scanner/pull/98): Support for
  NuGet ecosystem.
- [Feature #71](https://github.com/google/osv-scanner/issues/71): Now supports
  Pipfile.lock scanning.
- [Bug #85](https://github.com/google/osv-scanner/issues/85): Even better
  support for narrow terminals by shortening osv.dev URLs.
- [Bug #105](https://github.com/google/osv-scanner/issues/105): Fix rare cases
  of too many open file handles.
- [Bug #131](https://github.com/google/osv-scanner/pull/131): Fix table
  highlighting overflow.
- [Bug #101](https://github.com/google/osv-scanner/issues/101): Now supports
  32 bit systems.

# v1.0.2

This is a minor patch release to mitigate human readable output issues on narrow
terminals (#85).

- [Bug #85](https://github.com/google/osv-scanner/issues/85): Better support
  for narrow terminals.

# v1.0.1

Various bug fixes and improvements. Many thanks to the amazing contributions and
suggestions from the community!

- Feature: ARM64 builds are now also available!
- [Feature #46](https://github.com/google/osv-scanner/pull/46): Gradle
  lockfile support.
- [Feature #50](https://github.com/google/osv-scanner/pull/46): Add version
  command.
- [Bug #52](https://github.com/google/osv-scanner/issues/52): Fixes 0 exit
  code being wrongly emitted when vulnerabilities are present.
