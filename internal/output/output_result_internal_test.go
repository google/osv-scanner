package output

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func TestGroupBinaryPackages_OnlyGroupsMatchingResults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		change      func(pkg *PackageResult)
		wantGrouped bool
	}{
		{"no_difference", func(*PackageResult) {}, true},
		{"version", func(pkg *PackageResult) { pkg.InstalledVersion = "3.0.2" }, false},
		{"layer", func(pkg *PackageResult) { pkg.LayerDetail.LayerIndex = 1 }, false},
		{"vulns", func(pkg *PackageResult) { pkg.RegularVulns = nil }, false},
		{"hidden_vulns", func(pkg *PackageResult) { pkg.HiddenVulns = []VulnResult{{ID: "USN-2"}} }, false},
		{"license_violations", func(pkg *PackageResult) { pkg.LicenseViolations = []models.License{"GPL-2.0-only"} }, false},
		{"deprecated", func(pkg *PackageResult) { pkg.Deprecated = true }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			first := PackageResult{Name: "openssl", OSPackageName: "libssl-dev", InstalledVersion: "3.5.5", RegularVulns: []VulnResult{{ID: "USN-1"}}}
			second := first
			second.OSPackageName = "libssl3t64"
			tt.change(&second)

			groups := groupBinaryPackages([]PackageResult{first, second})
			if gotGrouped := len(groups) == 1; gotGrouped != tt.wantGrouped {
				t.Errorf("grouped = %t, want %t", gotGrouped, tt.wantGrouped)
			}
		})
	}
}

func TestGroupBinaryPackages_BinaryNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  PackageResult
		want []string
	}{
		{"binary_name_differs", PackageResult{Name: "coreutils", OSPackageName: "gnu-coreutils"}, []string{"gnu-coreutils"}},
		{"binary_name_is_the_same", PackageResult{Name: "bash", OSPackageName: "bash"}, nil},
		{"not_an_os_package", PackageResult{Name: "lodash"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := groupBinaryPackages([]PackageResult{tt.pkg})[0].BinaryNames
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("BinaryNames mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
