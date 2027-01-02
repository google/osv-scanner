package osvscanner

import (
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/config"
	"github.com/google/osv-scanner/v2/internal/imodels/results"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func Test_filterResults(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
		want int
	}{
		{
			name: "filter_everything",
			path: "testdata/filter/all",
			want: 15,
		},
		{
			name: "filter_nothing",
			path: "testdata/filter/none",
			want: 0,
		},
		{
			name: "filter_partially",
			path: "testdata/filter/some",
			want: 10,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// configManager looks for osv-scanner.toml in the source path.
			// Sources in the test input should point to files/folders in the testdata folder for this to work correctly.
			configManager := config.Manager{
				DefaultConfig: config.Config{},
				ConfigMap:     make(map[string]config.Config),
			}

			got := testutility.LoadJSONFixture[models.VulnerabilityResults](t, filepath.Join(tt.path, "input.json"))
			filtered := filterResults(&got, &configManager, false)

			testutility.NewSnapshot().MatchJSON(t, got)

			if filtered != tt.want {
				t.Errorf("filterResults() = %v, want %v", filtered, tt.want)
			}
		})
	}
}

func Test_filterIgnoredPackages(t *testing.T) {
	t.Parallel()

	kept := &extractor.Package{Name: "kept", Version: "1.0.0", PURLType: purl.TypeNPM}
	ignored := &extractor.Package{Name: "ignored", Version: "1.0.0", PURLType: purl.TypeNPM}
	keptVuln := &inventory.PackageVuln{Package: kept}
	ignoredVuln := &inventory.PackageVuln{Package: ignored}

	// The scan result the inventory was copied from shares its slices, and
	// container scans still read it afterwards, so it must be left intact.
	original := inventory.Inventory{
		Packages:     []*extractor.Package{ignored, kept},
		PackageVulns: []*inventory.PackageVuln{ignoredVuln, keptVuln},
	}
	scanResults := results.ScanResults{
		Inventory: original,
		ConfigManager: config.Manager{
			OverrideConfig: &config.Config{
				PackageOverrides: []*config.PackageOverrideEntry{
					{Name: "ignored", Ecosystem: "npm", Ignore: true},
				},
			},
		},
	}

	filterIgnoredPackages(&scanResults, nil)

	if diff := cmp.Diff([]*extractor.Package{kept}, scanResults.Inventory.Packages); diff != "" {
		t.Errorf("packages (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*inventory.PackageVuln{keptVuln}, scanResults.Inventory.PackageVulns); diff != "" {
		t.Errorf("package vulns (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*extractor.Package{ignored, kept}, original.Packages); diff != "" {
		t.Errorf("original packages were modified (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*inventory.PackageVuln{ignoredVuln, keptVuln}, original.PackageVulns); diff != "" {
		t.Errorf("original package vulns were modified (-want +got):\n%s", diff)
	}
}
