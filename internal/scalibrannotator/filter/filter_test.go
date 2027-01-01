package filter

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gobinary"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	golangmeta "github.com/google/osv-scalibr/extractor/filesystem/language/golang/metadata"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/config"
)

func TestAnnotator_Annotate(t *testing.T) {
	t.Parallel()

	pkgScannable := &extractor.Package{
		Name:     "foo",
		Version:  "1.0.0",
		PURLType: purl.TypeNPM,
	}
	pkgUnscannableNoVersion := &extractor.Package{
		Name:     "bar",
		PURLType: purl.TypeNPM,
	}
	pkgLocalReplacement := &extractor.Package{
		Name:     "example.com/lib",
		Version:  "1.0.0",
		PURLType: purl.TypeGolang,
		Metadata: &golangmeta.Metadata{LocalReplacePath: "../lib"},
	}
	pkgUnpinned := &extractor.Package{
		Name:     "requests",
		PURLType: purl.TypePyPi,
	}
	pkgUnscannableShortHash := &extractor.Package{
		Name: "short-hash",
		SourceCode: &extractor.SourceCodeIdentifier{
			Commit: "1234abc",
		},
		PURLType: purl.TypeNPM,
	}
	pkgScannableFullHash := &extractor.Package{
		Name: "full-hash",
		SourceCode: &extractor.SourceCodeIdentifier{
			Commit: "1234567890abcdef1234567890abcdef12345678",
		},
		PURLType: purl.TypeNPM,
	}
	pkgLinuxKernel := &extractor.Package{
		Name:     "linux",
		Version:  "6.1.0",
		PURLType: purl.TypeDebian,
		Metadata: &dpkgmeta.Metadata{
			OSID:        "debian",
			OSVersionID: "12",
		},
	}
	pkgIgnored := &extractor.Package{
		Name:     "ignored-pkg",
		Version:  "1.2.3",
		PURLType: purl.TypeNPM,
	}
	pkgSBOMVersionlessPURL := &extractor.Package{
		Name:     "lodash",
		Version:  "4.17.16",
		PURLType: purl.TypeNPM,
		Plugins:  []string{"sbom/cdx"},
	}

	tests := []struct {
		name                 string
		isContainerScan      bool
		showAllPackages      bool
		configManager        *config.Manager
		inputPackages        []*extractor.Package
		wantPackages         []*extractor.Package
		wantFilteredPackages []*extractor.Package
	}{
		{
			name:            "basic_scannable_packages",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgScannableFullHash},
			wantPackages:    []*extractor.Package{pkgScannable, pkgScannableFullHash},
		},
		{
			name:                 "filter_unscannable_without_all_packages",
			isContainerScan:      false,
			showAllPackages:      false,
			inputPackages:        []*extractor.Package{pkgScannable, pkgUnscannableNoVersion, pkgUnscannableShortHash},
			wantPackages:         []*extractor.Package{pkgScannable},
			wantFilteredPackages: nil,
		},
		{
			name:                 "filter_unscannable_with_all_packages",
			isContainerScan:      false,
			showAllPackages:      true,
			inputPackages:        []*extractor.Package{pkgScannable, pkgUnscannableNoVersion, pkgUnscannableShortHash, pkgLocalReplacement, pkgUnpinned},
			wantPackages:         []*extractor.Package{pkgScannable},
			wantFilteredPackages: []*extractor.Package{pkgUnscannableNoVersion, pkgUnscannableShortHash, pkgLocalReplacement, pkgUnpinned},
		},
		{
			name:            "ignore_unscannable_packages_with_all_packages",
			showAllPackages: true,
			configManager: &config.Manager{
				OverrideConfig: &config.Config{
					PackageOverrides: []*config.PackageOverrideEntry{
						{Name: "example.com/lib", Ignore: true},
						{Ecosystem: "PyPI", Ignore: true},
					},
				},
			},
			inputPackages:        []*extractor.Package{pkgScannable, pkgLocalReplacement, pkgUnpinned, pkgUnscannableNoVersion},
			wantPackages:         []*extractor.Package{pkgScannable},
			wantFilteredPackages: []*extractor.Package{pkgUnscannableNoVersion},
		},
		{
			name:            "container_scan_filters_linux_kernel",
			isContainerScan: true,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgLinuxKernel},
			wantPackages:    []*extractor.Package{pkgScannable},
		},
		{
			name:            "non_container_scan_keeps_linux_kernel",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgLinuxKernel},
			wantPackages:    []*extractor.Package{pkgScannable, pkgLinuxKernel},
		},
		{
			name:            "filter_ignored_packages",
			isContainerScan: false,
			showAllPackages: false,
			configManager: &config.Manager{
				OverrideConfig: &config.Config{
					PackageOverrides: []*config.PackageOverrideEntry{
						{
							Name:      "ignored-pkg",
							Ecosystem: "npm",
							Ignore:    true,
						},
					},
				},
			},
			inputPackages: []*extractor.Package{pkgScannable, pkgIgnored},
			wantPackages:  []*extractor.Package{pkgScannable},
		},
		{
			name:            "sbom_with_version_and_versionless_purl_is_scannable",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgSBOMVersionlessPURL},
			wantPackages:    []*extractor.Package{pkgSBOMVersionlessPURL},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := NewAnnotator(tt.configManager, tt.isContainerScan, tt.showAllPackages)
			results := &inventory.Inventory{Packages: tt.inputPackages}

			err := a.Annotate(context.Background(), nil, results)
			if err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}

			opt := cmpopts.SortSlices(func(a, b *extractor.Package) bool { return a.Name < b.Name })
			if diff := cmp.Diff(tt.wantPackages, results.Packages, opt); diff != "" {
				t.Errorf("Annotate() packages mismatch (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.wantFilteredPackages, a.FilteredPackages(), opt); diff != "" {
				t.Errorf("Annotate() filtered packages mismatch (-want +got):\n%s", diff)
			}

			if tt.configManager != nil {
				for _, override := range tt.configManager.OverrideConfig.UnusedPackageOverrides() {
					t.Errorf("unexpected unused package override: %s", override.Describe())
				}
			}
		})
	}
}

func TestAnnotator_Annotate_GoStdlib(t *testing.T) {
	t.Parallel()

	// these are created per test as the annotator can modify the package version
	goModStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "stdlib",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gomod.Name},
		}
	}
	goWorkStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "stdlib",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gowork.Name},
		}
	}
	goBinaryStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "go",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gobinary.Name},
		}
	}
	withConfig := func(cfg config.Config) *config.Manager {
		return &config.Manager{OverrideConfig: &cfg}
	}

	tests := []struct {
		name            string
		isContainerScan bool
		configManager   *config.Manager
		inputPackages   []*extractor.Package
		wantPackages    []*extractor.Package
	}{
		{
			name:          "go_mod_stdlib_is_filtered_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_mod_stdlib_is_filtered_by_default_even_with_override",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_mod_stdlib_is_kept_when_scanning_go_mod_version",
			configManager: withConfig(config.Config{ScanGoModVersion: true}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goModStdlib("1.21.0")},
		},
		{
			name:          "go_mod_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{ScanGoModVersion: true, GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goModStdlib("1.25.0")},
		},
		{
			name:          "go_work_stdlib_is_filtered_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_work_stdlib_is_filtered_by_default_even_with_override",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_work_stdlib_is_kept_when_scanning_go_mod_version",
			configManager: withConfig(config.Config{ScanGoModVersion: true}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goWorkStdlib("1.21.0")},
		},
		{
			name:          "go_work_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{ScanGoModVersion: true, GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goWorkStdlib("1.25.0")},
		},
		{
			name:          "go_binary_stdlib_is_kept_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goBinaryStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goBinaryStdlib("1.21.0")},
		},
		{
			name:          "go_binary_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goBinaryStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goBinaryStdlib("1.25.0")},
		},
		{
			name:            "container_scans_are_not_affected",
			isContainerScan: true,
			configManager:   withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages:   []*extractor.Package{goModStdlib("1.21.0"), goWorkStdlib("1.21.0"), goBinaryStdlib("1.21.0")},
			wantPackages:    []*extractor.Package{goModStdlib("1.21.0"), goWorkStdlib("1.21.0"), goBinaryStdlib("1.21.0")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := NewAnnotator(tt.configManager, tt.isContainerScan, false)
			results := &inventory.Inventory{Packages: tt.inputPackages}

			err := a.Annotate(context.Background(), nil, results)
			if err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}

			opts := []cmp.Option{
				cmpopts.EquateEmpty(),
				cmpopts.SortSlices(func(a, b *extractor.Package) bool { return a.Plugins[0] < b.Plugins[0] }),
			}
			if diff := cmp.Diff(tt.wantPackages, results.Packages, opts...); diff != "" {
				t.Errorf("Annotate() packages mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
