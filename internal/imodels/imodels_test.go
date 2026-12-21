package imodels

import (
	"testing"

	"github.com/google/osv-scalibr/extractor"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	cdxmetadata "github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx/metadata"
	spdxmetadata "github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx/metadata"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/scalibrextract/language/osv/osvscannerjson"
)

func Test_Name(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "Regular_package",
			pkg: &extractor.Package{
				Name: "regular-pkg",
			},
			want: "regular-pkg",
		},
		{
			name: "GIT_ecosystem_with_repo",
			pkg: &extractor.Package{
				Name: "openssl@3.5",
				SourceCode: &extractor.SourceCodeIdentifier{
					Repo: "github.com/openssl/openssl",
				},
				Metadata: &osvscannerjson.Metadata{
					EcosystemRaw: "GIT",
				},
			},
			want: "github.com/openssl/openssl",
		},
		{
			name: "GIT_ecosystem_without_repo",
			pkg: &extractor.Package{
				Name: "openssl@3.5",
				SourceCode: &extractor.SourceCodeIdentifier{
					Repo: "",
				},
				Metadata: &osvscannerjson.Metadata{
					EcosystemRaw: "GIT",
				},
			},
			want: "openssl@3.5",
		},
		{
			name: "CycloneDX_Maven_package_with_group",
			pkg: &extractor.Package{
				Name:     "tomcat-embed-core",
				Version:  "9.0.80",
				PURLType: purl.TypeMaven,
				Metadata: &cdxmetadata.Metadata{
					PURL: &purl.PackageURL{
						Type:      purl.TypeMaven,
						Namespace: "org.apache.tomcat.embed",
						Name:      "tomcat-embed-core",
						Version:   "9.0.80",
					},
				},
			},
			want: "org.apache.tomcat.embed:tomcat-embed-core",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ParsePackage(tt.pkg).Name; got != tt.want {
				t.Errorf("ParsePackage(*extractor.Package).Name = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_Ecosystem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "osvscannerjson_language_ecosystem",
			pkg: &extractor.Package{
				Name:     "lodash",
				Version:  "4.17.16",
				PURLType: purl.TypeNPM,
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "npm"},
			},
			want: "npm",
		},
		{
			name: "osvscannerjson_debian_ecosystem",
			pkg: &extractor.Package{
				Name:     "openssl",
				Version:  "3.0.11-1~deb12u1",
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "Debian:12"},
			},
			want: "Debian:12",
		},
		{
			name: "osvscannerjson_alpine_ecosystem",
			pkg: &extractor.Package{
				Name:     "openssl",
				Version:  "3.1.4-r0",
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "Alpine:v3.18"},
			},
			want: "Alpine:v3.18",
		},
		{
			name: "osvscannerjson_empty_ecosystem_falls_back_to_purl_type",
			pkg: &extractor.Package{
				Name:     "lodash",
				Version:  "4.17.16",
				PURLType: purl.TypeNPM,
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: ""},
			},
			want: "npm",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ParsePackage(tt.pkg).Ecosystem.String(); got != tt.want {
				t.Errorf("ParsePackage(*extractor.Package).Ecosystem = %q, want %q", got, tt.want)
			}
		})
	}
}

// osv.dev orders RPM versions with an epoch, so packages in ecosystems whose
// records encode the epoch (Red Hat / AlmaLinux / Rocky Linux) must carry it.
// Ecosystems that store epoch-less records (e.g. openEuler) must NOT get an
// epoch, or every epoch-bearing package would be reported as already-fixed.
func Test_Version(t *testing.T) {
	t.Parallel()

	// rpm builds an RPM package that reports the given ecosystem via its OS metadata.
	rpm := func(version string, epoch int, meta *rpmmetadata.Metadata) *extractor.Package {
		meta.Epoch = epoch
		return &extractor.Package{Version: version, PURLType: purl.TypeRPM, Metadata: meta}
	}

	tests := []struct {
		name string
		pkg  *extractor.Package
		want string
	}{
		{
			name: "almalinux_epoch_prepended",
			pkg:  rpm("3.2.2-7.el9_6", 1, &rpmmetadata.Metadata{OSID: "almalinux", OSVersionID: "9.6"}),
			want: "1:3.2.2-7.el9_6",
		},
		{
			name: "redhat_epoch_prepended",
			pkg:  rpm("3.2.2-7.el9_6", 1, &rpmmetadata.Metadata{OSID: "rhel"}),
			want: "1:3.2.2-7.el9_6",
		},
		{
			name: "rocky_epoch_prepended",
			pkg:  rpm("1.1.1k-4.el8", 1, &rpmmetadata.Metadata{OSID: "rocky"}),
			want: "1:1.1.1k-4.el8",
		},
		{
			// openEuler packages carry epochs but its OSV feed drops them; prepending
			// the epoch would cause false negatives, so it must be left epoch-less.
			name: "openeuler_epoch_not_prepended",
			pkg:  rpm("7.1.0.28-3.oe2203", 1, &rpmmetadata.Metadata{OSID: "openEuler", OSVersionID: "22.03-LTS"}),
			want: "7.1.0.28-3.oe2203",
		},
		{
			name: "epoch_zero_unchanged",
			pkg:  rpm("2.35.2-63.el9", 0, &rpmmetadata.Metadata{OSID: "almalinux", OSVersionID: "9.6"}),
			want: "2.35.2-63.el9",
		},
		{
			name: "dpkg_version_unchanged",
			pkg:  &extractor.Package{Version: "2:1.0-1", PURLType: purl.TypeDebian, Metadata: &dpkgmetadata.Metadata{OSID: "ubuntu", OSVersionID: "22.04"}},
			want: "2:1.0-1",
		},
		{
			name: "sbom_cyclonedx_versionless_purl",
			pkg: &extractor.Package{
				Name:     "lodash",
				Version:  "4.17.16",
				PURLType: purl.TypeNPM,
				Plugins:  []string{"sbom/cdx"},
				Metadata: &cdxmetadata.Metadata{
					PURL: &purl.PackageURL{
						Type: purl.TypeNPM,
						Name: "lodash",
					},
				},
			},
			want: "4.17.16",
		},
		{
			name: "sbom_spdx_versionless_purl",
			pkg: &extractor.Package{
				Name:     "lodash",
				Version:  "4.17.16",
				PURLType: purl.TypeNPM,
				Plugins:  []string{"sbom/spdx"},
				Metadata: &spdxmetadata.Metadata{
					PURL: &purl.PackageURL{
						Type: purl.TypeNPM,
						Name: "lodash",
					},
				},
			},
			want: "4.17.16",
		},
		{
			name: "sbom_without_version",
			pkg: &extractor.Package{
				Name:     "lodash",
				Version:  "",
				PURLType: purl.TypeNPM,
				Plugins:  []string{"sbom/cdx"},
			},
			want: "",
		},
		{
			name: "go_stdlib_patch_version",
			pkg: &extractor.Package{
				Name:     "go",
				Version:  "1.20",
				PURLType: purl.TypeGolang,
			},
			want: "1.20.99",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ParsePackage(tt.pkg).Version; got != tt.want {
				t.Errorf("ParsePackage(%q).Version = %q, want %q", tt.pkg.Ecosystem().String(), got, tt.want)
			}
		})
	}
}
