package imodels

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	apkmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	"github.com/google/osv-scalibr/purl"
)

func Test_NamesAndDisplayName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		pkg             *extractor.Package
		wantNames       []string
		wantDisplayName string
	}{
		{
			name:            "non_os_package",
			pkg:             &extractor.Package{Name: "lodash", PURLType: purl.TypeNPM},
			wantNames:       []string{"lodash"},
			wantDisplayName: "lodash",
		},
		{
			name: "dpkg_package_with_different_source_name",
			pkg: &extractor.Package{
				Name:     "libc6",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmetadata.Metadata{PackageName: "libc6", SourceName: "glibc", OSID: "ubuntu", OSVersionID: "26.04"},
			},
			wantNames:       []string{"libc6", "glibc"},
			wantDisplayName: "libc6 (source: glibc)",
		},
		{
			name: "dpkg_package_with_same_source_name",
			pkg: &extractor.Package{
				Name:     "bash",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmetadata.Metadata{PackageName: "bash", SourceName: "bash", OSID: "ubuntu", OSVersionID: "26.04"},
			},
			wantNames:       []string{"bash"},
			wantDisplayName: "bash",
		},
		{
			name: "dpkg_package_without_source_name",
			pkg: &extractor.Package{
				Name:     "libc6",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmetadata.Metadata{PackageName: "libc6", OSID: "ubuntu", OSVersionID: "26.04"},
			},
			wantNames:       []string{"libc6"},
			wantDisplayName: "libc6",
		},
		{
			name: "dpkg_package_without_binary_name_in_metadata",
			pkg: &extractor.Package{
				Name:     "libc6",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmetadata.Metadata{SourceName: "glibc", OSID: "ubuntu", OSVersionID: "26.04"},
			},
			wantNames:       []string{"glibc"},
			wantDisplayName: "glibc",
		},
		{
			name: "apk_package_with_different_origin_name",
			pkg: &extractor.Package{
				Name:     "libcrypto3",
				PURLType: purl.TypeApk,
				Metadata: &apkmetadata.Metadata{PackageName: "libcrypto3", OriginName: "openssl", OSID: "alpine", OSVersionID: "3.19"},
			},
			wantNames:       []string{"libcrypto3", "openssl"},
			wantDisplayName: "libcrypto3 (source: openssl)",
		},
		{
			name: "apk_package_without_origin_name",
			pkg: &extractor.Package{
				Name:     "musl",
				PURLType: purl.TypeApk,
				Metadata: &apkmetadata.Metadata{PackageName: "musl", OSID: "alpine", OSVersionID: "3.19"},
			},
			wantNames:       []string{"musl"},
			wantDisplayName: "musl",
		},
		{
			name: "rpm_package",
			pkg: &extractor.Package{
				Name:     "openssl-libs",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmetadata.Metadata{PackageName: "openssl-libs", SourceRPM: "openssl-3.0.7-27.el9.src.rpm", OSID: "rhel"},
			},
			wantNames:       []string{"openssl-libs"},
			wantDisplayName: "openssl-libs",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tt.wantNames, Names(tt.pkg)); diff != "" {
				t.Errorf("Names() mismatch (-want +got):\n%s", diff)
			}
			if got := DisplayName(tt.pkg); got != tt.wantDisplayName {
				t.Errorf("DisplayName() = %q, want %q", got, tt.wantDisplayName)
			}
		})
	}
}
