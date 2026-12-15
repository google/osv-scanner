package output_test

import (
	"bytes"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/cachedregexp"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/internal/output/sbom"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/text"
)

func normalizeCycloneDXOutput(t *testing.T, str string) string {
	t.Helper()

	str = text.StripEscape(str)
	str = cachedregexp.MustCompile(`"timestamp": ".+T.+Z"`).ReplaceAllString(str, `"timestamp": "<timestamp>"`)

	str = cachedregexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`).ReplaceAllString(str, `<uuid>`)

	return str
}

func testCycloneDXResults(t *testing.T, version sbom.CycloneDXVersion, testFunc func(*testing.T, func(*testing.T, outputTestCaseArgs))) {
	t.Helper()
	testFunc(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()
		outputWriter := &bytes.Buffer{}
		err := output.PrintCycloneDXResults(args.vulnResult, version, outputWriter)
		testutility.NewSnapshot().MatchText(t, normalizeCycloneDXOutput(t, outputWriter.String()))

		// some packages cannot currently be represented (such as those from OS
		// ecosystems which we cannot determine a PURL for), which is reported as an
		// error after the rest of the output has been written
		if err != nil {
			testutility.NewSnapshot().MatchText(t, err.Error())
		}
	})
}

func TestPrintCycloneDXResults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		version sbom.CycloneDXVersion
		testFn  func(*testing.T, func(*testing.T, outputTestCaseArgs))
	}{
		{"CycloneDX1_WithVulnerabilities", sbom.CycloneDXVersion1, testOutputWithVulnerabilities},
		{"CycloneDX1_WithLicenseViolations", sbom.CycloneDXVersion1, testOutputWithLicenseViolations},
		{"CycloneDX1_WithMixedIssues", sbom.CycloneDXVersion1, testOutputWithMixedIssues},
		{"CycloneDX14_WithVulnerabilities", sbom.CycloneDXVersion14, testOutputWithVulnerabilities},
		{"CycloneDX14_WithLicenseViolations", sbom.CycloneDXVersion14, testOutputWithLicenseViolations},
		{"CycloneDX14_WithMixedIssues", sbom.CycloneDXVersion14, testOutputWithMixedIssues},
		{"CycloneDX15_WithVulnerabilities", sbom.CycloneDXVersion15, testOutputWithVulnerabilities},
		{"CycloneDX15_WithLicenseViolations", sbom.CycloneDXVersion15, testOutputWithLicenseViolations},
		{"CycloneDX15_WithMixedIssues", sbom.CycloneDXVersion15, testOutputWithMixedIssues},
		{"CycloneDX16_WithVulnerabilities", sbom.CycloneDXVersion16, testOutputWithVulnerabilities},
		{"CycloneDX16_WithLicenseViolations", sbom.CycloneDXVersion16, testOutputWithLicenseViolations},
		{"CycloneDX16_WithMixedIssues", sbom.CycloneDXVersion16, testOutputWithMixedIssues},
		{"CycloneDX17_WithVulnerabilities", sbom.CycloneDXVersion17, testOutputWithVulnerabilities},
		{"CycloneDX17_WithLicenseViolations", sbom.CycloneDXVersion17, testOutputWithLicenseViolations},
		{"CycloneDX17_WithMixedIssues", sbom.CycloneDXVersion17, testOutputWithMixedIssues},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testCycloneDXResults(t, tt.version, tt.testFn)
		})
	}
}

func TestPrintCycloneDXResults_Licenses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		pkg  models.PackageVulns
	}{
		{
			name: "licenses_from_extractor_without_license_scanning",
			pkg: models.PackageVulns{
				Package: models.PackageInfo{
					Name:      "left-pad",
					Version:   "1.3.0",
					Ecosystem: "npm",
					Inventory: &extractor.Package{
						Name:     "left-pad",
						Version:  "1.3.0",
						PURLType: purl.TypeNPM,
						Licenses: []string{"MIT"},
					},
				},
			},
		},
		{
			name: "licenses_from_license_scanning_without_inventory",
			pkg: models.PackageVulns{
				Package: models.PackageInfo{
					Name:      "left-pad",
					Version:   "1.3.0",
					Ecosystem: "npm",
				},
				Licenses: []models.License{"MIT"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			vulnResult := &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source:   models.SourceInfo{Path: "/path/to/package-lock.json", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{tt.pkg},
					},
				},
			}

			outputWriter := &bytes.Buffer{}
			err := output.PrintCycloneDXResults(vulnResult, sbom.CycloneDXVersion1, outputWriter)

			if err != nil {
				t.Errorf("%v", err)
			}

			testutility.NewSnapshot().MatchText(t, normalizeCycloneDXOutput(t, outputWriter.String()))
		})
	}
}
