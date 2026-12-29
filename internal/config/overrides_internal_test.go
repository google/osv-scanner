package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	apkmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/chisel"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	"github.com/google/osv-scalibr/purl"
)

// newDpkgPackage returns an Ubuntu package with the given binary and source
// package names; an empty source name mimics packages extracted from chisel
// manifests before their source name has been enriched.
func newDpkgPackage(binaryName, sourceName string) *extractor.Package {
	return &extractor.Package{
		Name:     binaryName,
		Plugins:  []string{chisel.Name},
		Version:  "2.43-2ubuntu2",
		PURLType: purl.TypeDebian,
		Metadata: &dpkgmetadata.Metadata{
			PackageName:    binaryName,
			PackageVersion: "2.43-2ubuntu2",
			SourceName:     sourceName,
			OSID:           "ubuntu",
			OSVersionID:    "26.04",
		},
	}
}

func TestPackageOverrideEntry_matches_OSPackageNames(t *testing.T) {
	t.Parallel()

	implicitSource := newDpkgPackage("openssl", "")
	implicitSource.Plugins = []string{dpkg.Name}

	opkgPackage := newDpkgPackage("openssl", "")
	opkgPackage.Plugins = []string{dpkg.Name}
	opkgPackage.PURLType = purl.TypeOpkg

	rpmPackage := &extractor.Package{
		Name:     "openssl-libs",
		Version:  "3.0.7-27.el9",
		PURLType: purl.TypeRPM,
		Metadata: &rpmmetadata.Metadata{
			PackageName: "openssl-libs",
			SourceRPM:   "openssl-3.0.7-27.el9.src.rpm",
			OSID:        "rhel",
			OSVersionID: "9.3",
		},
	}

	tests := []struct {
		name  string
		entry PackageOverrideEntry
		pkg   *extractor.Package
		want  bool
	}{
		{
			name:  "dpkg_implicit_source",
			entry: PackageOverrideEntry{Name: "openssl", NameType: "source"},
			pkg:   implicitSource,
			want:  true,
		},
		{
			name:  "opkg_missing_source_is_unknown",
			entry: PackageOverrideEntry{Name: "openssl", NameType: "source"},
			pkg:   opkgPackage,
		},
		{
			name:  "rpm_binary_name_matches",
			entry: PackageOverrideEntry{Name: "openssl-libs", NameType: "binary"},
			pkg:   rpmPackage,
			want:  true,
		},
		{
			name:  "rpm_source_name_is_not_supported",
			entry: PackageOverrideEntry{Name: "openssl.*", NameType: "source", NameIsRegex: true},
			pkg:   rpmPackage,
		},
		{
			name:  "binary_selects_installed_package",
			entry: PackageOverrideEntry{Name: "coreutils", NameType: "binary"},
			pkg:   newDpkgPackage("coreutils", ""),
			want:  true,
		},
		{
			name:  "binary_excludes_matching_source",
			entry: PackageOverrideEntry{Name: "coreutils", NameType: "binary"},
			pkg:   newDpkgPackage("gnu-coreutils", "coreutils"),
		},
		{
			name:  "any_includes_matching_source",
			entry: PackageOverrideEntry{Name: "coreutils", NameType: "any"},
			pkg:   newDpkgPackage("gnu-coreutils", "coreutils"),
			want:  true,
		},
		{
			name:  "source_excludes_binary_fallback",
			entry: PackageOverrideEntry{Name: "coreutils", NameType: "source"},
			pkg:   newDpkgPackage("coreutils", ""),
		},
		{
			name:  "source_accepts_explicit_identical_name",
			entry: PackageOverrideEntry{Name: "coreutils", NameType: "source"},
			pkg:   newDpkgPackage("coreutils", "coreutils"),
			want:  true,
		},
		{
			name:  "source_regex_excludes_unknown_source",
			entry: PackageOverrideEntry{Name: ".*", NameType: "source", NameIsRegex: true},
			pkg:   newDpkgPackage("coreutils", ""),
		},
		{
			name:  "source_regex_excludes_matching_binary",
			entry: PackageOverrideEntry{Name: "libc[0-9]+", NameType: "source", NameIsRegex: true},
			pkg:   newDpkgPackage("libc6", "glibc"),
		},
		{
			name:  "binary_regex_does_not_match_project_package",
			entry: PackageOverrideEntry{Name: ".*", NameType: "binary", NameIsRegex: true},
			pkg:   &extractor.Package{Name: "lodash", PURLType: purl.TypeNPM},
		},
		{
			name:  "any_matches_project_package",
			entry: PackageOverrideEntry{Name: "lodash", NameType: "any"},
			pkg:   &extractor.Package{Name: "lodash", PURLType: purl.TypeNPM},
			want:  true,
		},
		{
			name:  "dpkg_binary_name_matches",
			entry: PackageOverrideEntry{Name: "libc6"},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  true,
		},
		{
			name:  "dpkg_source_name_matches",
			entry: PackageOverrideEntry{Name: "glibc"},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  true,
		},
		{
			name:  "dpkg_other_name_does_not_match",
			entry: PackageOverrideEntry{Name: "libc6-dev"},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  false,
		},
		{
			name:  "dpkg_binary_name_regex_matches",
			entry: PackageOverrideEntry{Name: "libc[0-9]+", NameIsRegex: true},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  true,
		},
		{
			name:  "dpkg_source_name_regex_matches",
			entry: PackageOverrideEntry{Name: "g.*c", NameIsRegex: true},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  true,
		},
		{
			name:  "dpkg_regex_must_match_a_whole_name",
			entry: PackageOverrideEntry{Name: "lib", NameIsRegex: true},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  false,
		},
		{
			name:  "dpkg_without_source_name_matches_binary_name",
			entry: PackageOverrideEntry{Name: "libc6"},
			pkg:   newDpkgPackage("libc6", ""),
			want:  true,
		},
		{
			name:  "dpkg_without_source_name_does_not_match_source_name",
			entry: PackageOverrideEntry{Name: "glibc"},
			pkg:   newDpkgPackage("libc6", ""),
			want:  false,
		},
		{
			name:  "dpkg_name_and_ecosystem_must_both_match",
			entry: PackageOverrideEntry{Name: "libc6", Ecosystem: "Debian"},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  false,
		},
		{
			name:  "dpkg_name_and_version_match",
			entry: PackageOverrideEntry{Name: "libc6", Ecosystem: "Ubuntu:26.04", Version: "2.43-2ubuntu2"},
			pkg:   newDpkgPackage("libc6", "glibc"),
			want:  true,
		},
		{
			name:  "apk_binary_name_matches",
			entry: PackageOverrideEntry{Name: "libcrypto3"},
			pkg: &extractor.Package{
				Name:     "libcrypto3",
				Version:  "3.1.4-r5",
				PURLType: purl.TypeApk,
				Metadata: &apkmetadata.Metadata{
					PackageName: "libcrypto3",
					OriginName:  "openssl",
					OSID:        "alpine",
					OSVersionID: "3.19",
				},
			},
			want: true,
		},
		{
			name:  "apk_origin_name_matches",
			entry: PackageOverrideEntry{Name: "openssl", NameType: "source"},
			pkg: &extractor.Package{
				Name:     "libcrypto3",
				Version:  "3.1.4-r5",
				PURLType: purl.TypeApk,
				Metadata: &apkmetadata.Metadata{
					PackageName: "libcrypto3",
					OriginName:  "openssl",
					OSID:        "alpine",
					OSVersionID: "3.19",
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.entry.matches(tt.pkg); got != tt.want {
				t.Errorf("matches() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPackageOverrideEntry_Describe_NameType(t *testing.T) {
	t.Parallel()

	entry := PackageOverrideEntry{Name: "glibc", NameType: "source", Ecosystem: "Ubuntu"}
	want := "Ecosystem: Ubuntu, Name: glibc, Name type: source"
	if got := entry.Describe(); got != want {
		t.Errorf("Describe() = %q, want %q", got, want)
	}
}

func TestPackageOverrideNameType(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		fields  string
		wantErr string
	}{
		{"unknown", `nameType = "installed"`, "invalid nameType"},
		{"empty", `nameType = ""`, "invalid nameType"},
		{"missing_name", `nameType = "binary"`, "requires a non-empty name"},
		{"any_without_name", `nameType = "any"`, "requires a non-empty name"},
		{"source_regex", `nameType = "source"
name = "glibc|openssl"
nameIsRegex = true`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), OSVScannerConfigName)
			if err := os.WriteFile(path, []byte("[[PackageOverrides]]\nlicense.ignore = true\n"+tt.fields), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := tryLoadConfig(path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("tryLoadConfig() error = %v, want %q", err, tt.wantErr)
				}

				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.FindPackageLicenseOverride(newDpkgPackage("libc6", "glibc")) == nil {
				t.Error("expected source regex to match glibc")
			}
			if cfg.FindPackageLicenseOverride(newDpkgPackage("openssl", "")) != nil {
				t.Error("source regex matched the binary fallback")
			}
		})
	}
}

func TestConfig_FindPackageVulnerabilitiesOverride_OSPackageNames(t *testing.T) {
	t.Parallel()

	config := Config{
		PackageOverrides: []*PackageOverrideEntry{
			{Name: "libssl3t64", Vulnerability: Vulnerability{Ignore: true}, Reason: "binary"},
			{Name: "zlib", Vulnerability: Vulnerability{Ignore: true}, Reason: "source"},
		},
	}

	tests := []struct {
		name       string
		pkg        *extractor.Package
		wantReason string
	}{
		{name: "matched_by_binary_name", pkg: newDpkgPackage("libssl3t64", "openssl"), wantReason: "binary"},
		{name: "matched_by_source_name", pkg: newDpkgPackage("zlib1g", "zlib"), wantReason: "source"},
		{name: "not_matched", pkg: newDpkgPackage("libc6", "glibc"), wantReason: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := config.FindPackageVulnerabilitiesOverride(tt.pkg)

			gotReason := ""
			if got != nil {
				gotReason = got.Reason
			}

			if gotReason != tt.wantReason {
				t.Errorf("FindPackageVulnerabilitiesOverride() matched %q, want %q", gotReason, tt.wantReason)
			}
		})
	}
}
