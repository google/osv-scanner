package output_test

import (
	"bytes"
	"testing"

	"github.com/google/osv-scanner/v2/internal/cachedregexp"
	"github.com/google/osv-scanner/v2/internal/output"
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

func testCycloneDXResults(t *testing.T, version models.CycloneDXVersion, testFunc func(*testing.T, func(*testing.T, outputTestCaseArgs))) {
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
		version models.CycloneDXVersion
		testFn  func(*testing.T, func(*testing.T, outputTestCaseArgs))
	}{
		{"CycloneDX1_WithVulnerabilities", models.CycloneDXVersion1, testOutputWithVulnerabilities},
		{"CycloneDX1_WithLicenseViolations", models.CycloneDXVersion1, testOutputWithLicenseViolations},
		{"CycloneDX1_WithMixedIssues", models.CycloneDXVersion1, testOutputWithMixedIssues},
		{"CycloneDX14_WithVulnerabilities", models.CycloneDXVersion14, testOutputWithVulnerabilities},
		{"CycloneDX14_WithLicenseViolations", models.CycloneDXVersion14, testOutputWithLicenseViolations},
		{"CycloneDX14_WithMixedIssues", models.CycloneDXVersion14, testOutputWithMixedIssues},
		{"CycloneDX15_WithVulnerabilities", models.CycloneDXVersion15, testOutputWithVulnerabilities},
		{"CycloneDX15_WithLicenseViolations", models.CycloneDXVersion15, testOutputWithLicenseViolations},
		{"CycloneDX15_WithMixedIssues", models.CycloneDXVersion15, testOutputWithMixedIssues},
		{"CycloneDX16_WithVulnerabilities", models.CycloneDXVersion16, testOutputWithVulnerabilities},
		{"CycloneDX16_WithLicenseViolations", models.CycloneDXVersion16, testOutputWithLicenseViolations},
		{"CycloneDX16_WithMixedIssues", models.CycloneDXVersion16, testOutputWithMixedIssues},
		{"CycloneDX17_WithVulnerabilities", models.CycloneDXVersion17, testOutputWithVulnerabilities},
		{"CycloneDX17_WithLicenseViolations", models.CycloneDXVersion17, testOutputWithLicenseViolations},
		{"CycloneDX17_WithMixedIssues", models.CycloneDXVersion17, testOutputWithMixedIssues},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testCycloneDXResults(t, tt.version, tt.testFn)
		})
	}
}
