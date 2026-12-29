package output_test

import (
	"bytes"
	"io"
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

// opensslBinary returns an installed package built from the openssl source package.
func opensslBinary(name string, layer int, vulnIDs ...string) models.PackageVulns {
	pkg := models.PackageVulns{
		Package: models.PackageInfo{
			Name:          "openssl",
			OSPackageName: name,
			Version:       "3.5.5",
			Ecosystem:     "Ubuntu:26.04",
			ImageOrigin:   &models.ImageOriginDetails{Index: layer},
		},
	}
	for _, id := range vulnIDs {
		pkg.Vulnerabilities = append(pkg.Vulnerabilities, &osvschema.Vulnerability{Id: id})
		pkg.Groups = append(pkg.Groups, models.GroupInfo{IDs: []string{id}})
	}

	return pkg
}

func osPackagesResult(packages ...models.PackageVulns) *models.VulnerabilityResults {
	return &models.VulnerabilityResults{
		Results: []models.PackageSource{{
			Source:   models.SourceInfo{Path: "var/lib/dpkg/status", Type: models.SourceTypeOSPackage},
			Packages: packages,
		}},
	}
}

func TestBuildResults_CountsSharedVulnsOnce(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		packages      []models.PackageVulns
		wantTotal     int
		wantLayers    [2]int
		wantBaseImage int
	}{
		{
			name:          "same_layer",
			packages:      []models.PackageVulns{opensslBinary("libssl3t64", 0, "USN-1"), opensslBinary("libssl-dev", 0, "USN-1")},
			wantTotal:     1,
			wantLayers:    [2]int{1, 0},
			wantBaseImage: 1,
		},
		{
			name:          "different_layers",
			packages:      []models.PackageVulns{opensslBinary("libssl3t64", 0, "USN-1"), opensslBinary("libssl-dev", 1, "USN-1")},
			wantTotal:     1,
			wantLayers:    [2]int{1, 1},
			wantBaseImage: 1,
		},
		{
			name:          "ignored_for_first_package",
			packages:      []models.PackageVulns{opensslBinary("libssl3t64", 0), opensslBinary("libssl-dev", 0, "USN-1")},
			wantTotal:     1,
			wantLayers:    [2]int{1, 0},
			wantBaseImage: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vulnResult := osPackagesResult(tt.packages...)
			vulnResult.ImageMetadata = &models.ImageMetadata{
				LayerMetadata: []models.LayerMetadata{{BaseImageIndex: 0}, {BaseImageIndex: 0}},
				BaseImages:    [][]models.BaseImageDetails{{{Name: "ubuntu"}}},
			}
			result := output.BuildResults(vulnResult)

			if got := result.VulnTypeSummary.All; got != tt.wantTotal {
				t.Errorf("total = %d, want %d", got, tt.wantTotal)
			}
			for i, want := range tt.wantLayers {
				if got := result.ImageInfo.AllLayers[i].Count.AnalysisCount.Regular; got != want {
					t.Errorf("layer %d = %d, want %d", i, got, want)
				}
			}
			if got := result.ImageInfo.AllBaseImages[0].Count.AnalysisCount.Regular; got != tt.wantBaseImage {
				t.Errorf("base image = %d, want %d", got, tt.wantBaseImage)
			}
		})
	}
}

func TestPrintResults_OSPackageNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		format string
		print  func(*models.VulnerabilityResults, io.Writer) error
		want   []string
	}{
		{
			format: "table",
			print: func(result *models.VulnerabilityResults, w io.Writer) error {
				output.PrintTableResults(result, w, 0, false)
				return nil
			},
			want: []string{
				"| openssl (source) |",
				"|   - libssl-dev   |",
				"|   - libssl3t64   |",
			},
		},
		{
			format: "vertical",
			print: func(result *models.VulnerabilityResults, w io.Writer) error {
				output.PrintVerticalResults(result, w, false)
				return nil
			},
			want: []string{
				"openssl@3.5.5 (binary packages: libssl-dev, libssl3t64) has the following known vulnerabilities:",
				"libssl-dev@3.5.5 (GPL-2.0-only)",
				"libssl3t64@3.5.5 (GPL-2.0-only)",
			},
		},
		{
			format: "markdown",
			print: func(result *models.VulnerabilityResults, w io.Writer) error {
				output.PrintMarkdownTableResults(result, w, false)
				return nil
			},
			want: []string{
				"| openssl (binary packages: libssl-dev, libssl3t64) | 3.5.5 |",
				"| GPL-2.0-only | Ubuntu:26.04 | libssl-dev | 3.5.5 |",
				"| GPL-2.0-only | Ubuntu:26.04 | libssl3t64 | 3.5.5 |",
			},
		},
		{
			format: "html",
			print:  output.PrintHTMLResults,
			want:   []string{"<li>libssl-dev</li>", "<li>libssl3t64</li>"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			t.Parallel()

			vulnResult := osPackagesResult(opensslBinary("libssl-dev", 0, "USN-1"), opensslBinary("libssl3t64", 0, "USN-1"))
			vulnResult.ExperimentalAnalysisConfig.Licenses.Allowlist = []models.License{"MIT"}
			for i := range vulnResult.Results[0].Packages {
				vulnResult.Results[0].Packages[i].LicenseViolations = []models.License{"GPL-2.0-only"}
			}

			var buf bytes.Buffer
			if err := tt.print(vulnResult, &buf); err != nil {
				t.Fatal(err)
			}
			got := text.StripEscape(buf.String())
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("output does not contain %q:\n%s", want, got)
				}
			}
		})
	}
}
