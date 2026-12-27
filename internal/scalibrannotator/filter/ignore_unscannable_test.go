package filter

import (
	"context"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	golangmeta "github.com/google/osv-scalibr/extractor/filesystem/language/golang/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/config"
)

func TestAnnotator_Annotate_IgnoreOverridesUnscannablePackages(t *testing.T) {
	t.Parallel()

	localReplace := &extractor.Package{
		Name:     "example.com/lib",
		Version:  "1.0.0",
		PURLType: purl.TypeGolang,
		Metadata: &golangmeta.Metadata{LocalReplacePath: "../lib"},
	}
	unpinnedPython := &extractor.Package{
		Name:     "requests",
		PURLType: purl.TypePyPi,
	}
	pinnedPython := &extractor.Package{
		Name:     "idna",
		Version:  "3.7",
		PURLType: purl.TypePyPi,
	}
	otherUnpinned := &extractor.Package{
		Name:     "unpinned-other",
		PURLType: purl.TypeNPM,
	}

	goIgnore := &config.PackageOverrideEntry{Name: "example.com/lib", Ignore: true}
	pyIgnore := &config.PackageOverrideEntry{Ecosystem: "PyPI", Ignore: true}

	tests := []struct {
		name                 string
		showAllPackages      bool
		overrides            []*config.PackageOverrideEntry
		inputPackages        []*extractor.Package
		wantPackages         []*extractor.Package
		wantFilteredPackages []*extractor.Package
		wantUsed             []*config.PackageOverrideEntry
	}{
		{
			name:                 "ignored local Go replacement is dropped and marked used",
			showAllPackages:      true,
			overrides:            []*config.PackageOverrideEntry{goIgnore},
			inputPackages:        []*extractor.Package{localReplace},
			wantPackages:         []*extractor.Package{},
			wantFilteredPackages: []*extractor.Package{},
			wantUsed:             []*config.PackageOverrideEntry{goIgnore},
		},
		{
			name:                 "local Go replacement without ignore is kept for all-packages",
			showAllPackages:      true,
			inputPackages:        []*extractor.Package{localReplace},
			wantPackages:         []*extractor.Package{},
			wantFilteredPackages: []*extractor.Package{localReplace},
		},
		{
			name:                 "ignored unpinned Python package is dropped and marked used",
			showAllPackages:      true,
			overrides:            []*config.PackageOverrideEntry{pyIgnore},
			inputPackages:        []*extractor.Package{unpinnedPython, pinnedPython},
			wantPackages:         []*extractor.Package{},
			wantFilteredPackages: []*extractor.Package{},
			wantUsed:             []*config.PackageOverrideEntry{pyIgnore},
		},
		{
			name:                 "unpinned package without ignore is kept for all-packages",
			showAllPackages:      true,
			inputPackages:        []*extractor.Package{otherUnpinned},
			wantPackages:         []*extractor.Package{},
			wantFilteredPackages: []*extractor.Package{otherUnpinned},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var manager *config.Manager
			if tt.overrides != nil {
				manager = &config.Manager{OverrideConfig: &config.Config{PackageOverrides: tt.overrides}}
			}
			a := NewAnnotator(manager, false, tt.showAllPackages)
			results := &inventory.Inventory{Packages: append([]*extractor.Package(nil), tt.inputPackages...)}
			if err := a.Annotate(context.Background(), nil, results); err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}
			if len(results.Packages) != len(tt.wantPackages) {
				t.Errorf("packages = %v, want %v", names(results.Packages), names(tt.wantPackages))
			}
			if len(a.FilteredPackages()) != len(tt.wantFilteredPackages) {
				t.Errorf("filtered packages = %v, want %v", names(a.FilteredPackages()), names(tt.wantFilteredPackages))
			}
			for _, override := range tt.wantUsed {
				if !override.Used {
					t.Errorf("override for %q was not marked used", override.Name+override.Ecosystem)
				}
			}
		})
	}
}

func names(pkgs []*extractor.Package) []string {
	out := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		out = append(out, pkg.Name)
	}
	return out
}
