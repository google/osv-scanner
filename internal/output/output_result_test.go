package output_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestPrintOutputResults_WithVulnerabilities(t *testing.T) {
	t.Parallel()

	testOutputWithVulnerabilities(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()

		outputWriter := &bytes.Buffer{}
		err := output.PrintResults(args.vulnResult, outputWriter)

		if err != nil {
			t.Errorf("Error writing output: %s", err)
		}

		testutility.NewSnapshot().MatchText(t, outputWriter.String())
	})
}

func TestBuildResults_ExactEcosystemGrouping(t *testing.T) {
	t.Parallel()

	packageWithVuln := func(name, ecosystem, vulnID string) models.PackageVulns {
		return models.PackageVulns{
			Package: models.PackageInfo{
				Name:      name,
				Version:   "1.0.0",
				Ecosystem: ecosystem,
			},
			Vulnerabilities: []*osvschema.Vulnerability{{Id: vulnID}},
			Groups:          []models.GroupInfo{{IDs: []string{vulnID}}},
		}
	}

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{{
			Source: models.SourceInfo{Path: "mixed.sbom", Type: models.SourceTypeSBOM},
			Packages: []models.PackageVulns{
				packageWithVuln("base-package", "Alpine", "OSV-BASE"),
				packageWithVuln("versioned-package", "Alpine:v3.18", "OSV-VERSIONED"),
			},
		}},
	}

	got := make(map[string][]string)
	for _, ecosystem := range output.BuildResults(vulnResult).Ecosystems {
		for _, source := range ecosystem.Sources {
			for _, pkg := range source.Packages {
				got[ecosystem.Name] = append(got[ecosystem.Name], pkg.Name)
			}
		}
	}
	want := map[string][]string{
		"Alpine":       {"base-package"},
		"Alpine:v3.18": {"versioned-package"},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("BuildResults() ecosystem packages mismatch (-want +got):\n%s", diff)
	}
}

// osBinaryPackagesResult returns results for an OS source with two binary
// packages built from the same source package, plus a binary package whose
// name matches its source package.
func osPackageVulns(binaryName, sourceName, version string, layer int, vulnIDs ...string) models.PackageVulns {
	vulns := make([]*osvschema.Vulnerability, 0, len(vulnIDs))
	groups := make([]models.GroupInfo, 0, len(vulnIDs))
	for _, id := range vulnIDs {
		vulns = append(vulns, &osvschema.Vulnerability{Id: id})
		groups = append(groups, models.GroupInfo{IDs: []string{id}})
	}

	return models.PackageVulns{
		Package: models.PackageInfo{
			Name:          sourceName,
			OSPackageName: binaryName,
			Version:       version,
			Ecosystem:     "Ubuntu:26.04",
			ImageOrigin:   &models.ImageOriginDetails{Index: layer},
		},
		Vulnerabilities: vulns,
		Groups:          groups,
	}
}

func osPackagesResult(packages ...models.PackageVulns) *models.VulnerabilityResults {
	return &models.VulnerabilityResults{
		Results: []models.PackageSource{{
			Source:   models.SourceInfo{Path: "/var/lib/dpkg/status", Type: models.SourceTypeOSPackage},
			Packages: packages,
		}},
		ImageMetadata: &models.ImageMetadata{
			OS: "Ubuntu 26.04",
			LayerMetadata: []models.LayerMetadata{
				{DiffID: "sha256:base", BaseImageIndex: 1},
				{DiffID: "sha256:app", BaseImageIndex: 0},
			},
			BaseImages: [][]models.BaseImageDetails{{}, {{Name: "ubuntu"}}},
		},
	}
}

func TestBuildResults_SharedSourcePackageVulnCounts(t *testing.T) {
	t.Parallel()

	ignored := osPackageVulns("libssl3t64", "openssl", "3.5.5", 0)
	affected := osPackageVulns("openssl-provider-legacy", "openssl", "3.5.5", 0, "USN-1", "USN-2")

	tests := []struct {
		name         string
		packages     []models.PackageVulns
		wantPackages int
		wantVulns    int
		// indexed by layer
		wantLayerVulns []int
	}{
		{
			name: "shared_vulns_are_counted_once",
			packages: []models.PackageVulns{
				osPackageVulns("libssl3t64", "openssl", "3.5.5", 0, "USN-1", "USN-2"),
				affected,
				osPackageVulns("bash", "bash", "5.2", 0, "USN-3"),
			},
			wantPackages:   3,
			wantVulns:      3,
			wantLayerVulns: []int{3, 0},
		},
		{
			name:           "first_package_has_vulns_ignored",
			packages:       []models.PackageVulns{ignored, affected},
			wantPackages:   1,
			wantVulns:      2,
			wantLayerVulns: []int{2, 0},
		},
		{
			name:           "last_package_has_vulns_ignored",
			packages:       []models.PackageVulns{affected, ignored},
			wantPackages:   1,
			wantVulns:      2,
			wantLayerVulns: []int{2, 0},
		},
		{
			name: "different_layers_are_each_credited",
			packages: []models.PackageVulns{
				affected,
				osPackageVulns("libssl3t64", "openssl", "3.5.5", 1, "USN-1", "USN-2"),
			},
			wantPackages:   2,
			wantVulns:      2,
			wantLayerVulns: []int{2, 2},
		},
		{
			name: "different_versions_are_counted_separately",
			packages: []models.PackageVulns{
				affected,
				osPackageVulns("libssl3t64", "openssl", "3.5.4", 0, "USN-1"),
			},
			wantPackages:   2,
			wantVulns:      3,
			wantLayerVulns: []int{3, 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := output.BuildResults(osPackagesResult(tt.packages...))

			if got := result.PackageTypeCount.Regular; got != tt.wantPackages {
				t.Errorf("package count = %d, want %d", got, tt.wantPackages)
			}
			if got := result.VulnTypeSummary.All; got != tt.wantVulns {
				t.Errorf("total vuln count = %d, want %d", got, tt.wantVulns)
			}
			for i, want := range tt.wantLayerVulns {
				if got := result.ImageInfo.AllLayers[i].Count.AnalysisCount.Regular; got != want {
					t.Errorf("layer %d vuln count = %d, want %d", i, got, want)
				}
			}
		})
	}
}

func groupedOSPackagesResult() *models.VulnerabilityResults {
	return osPackagesResult(
		// built from the same source package
		osPackageVulns("openssl-provider-legacy", "openssl", "3.5.5", 0, "USN-1", "USN-2"),
		osPackageVulns("libssl3t64", "openssl", "3.5.5", 0, "USN-1", "USN-2"),
		// the same source package, but in a different layer
		osPackageVulns("libssl-dev", "openssl", "3.5.5", 1, "USN-1", "USN-2"),
		// the same source package, but with its vulnerabilities ignored
		osPackageVulns("openssl", "openssl", "3.5.5", 0),
		// the first has no known source package
		osPackageVulns("coreutils", "coreutils", "9.5", 0, "USN-3"),
		osPackageVulns("gnu-coreutils", "coreutils", "9.7", 0, "USN-3"),
		osPackageVulns("bash", "bash", "5.2", 0, "USN-4"),
	)
}

func TestPrintTableResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	output.PrintTableResults(groupedOSPackagesResult(), outputWriter, 0, false)

	testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, text.StripEscape(outputWriter.String()))
}

func TestPrintVerticalResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	output.PrintVerticalResults(groupedOSPackagesResult(), outputWriter, false)

	testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, text.StripEscape(outputWriter.String()))
}

func TestPrintHTMLResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	if err := output.PrintHTMLResults(groupedOSPackagesResult(), outputWriter); err != nil {
		t.Fatalf("PrintHTMLResults() error = %v", err)
	}
	html := outputWriter.String()

	for want, count := range map[string]int{
		`class="source-package-tag"`:          3,
		"<li>libssl3t64</li>":                 1,
		"<li>openssl-provider-legacy</li>":    1,
		"<li>libssl-dev</li>":                 1,
		"<li>gnu-coreutils</li>":              1,
		"<li>bash</li>":                       0,
		`data-finding="openssl|3.5.5||USN-1"`: 2,
	} {
		if got := strings.Count(html, want); got != count {
			t.Errorf("PrintHTMLResults() output contains %q %d times, want %d", want, got, count)
		}
	}
}
