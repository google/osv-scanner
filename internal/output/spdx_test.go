package output_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/internal/cachedregexp"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/text"
)

func normalizeSPDXOutput(t *testing.T, str string) string {
	t.Helper()

	str = text.StripEscape(str)
	str = cachedregexp.MustCompile(`"created": ".+T.+Z"`).ReplaceAllString(str, `"created": "<timestamp>"`)

	// Replace hyphenated working directory path in SPDXRef-File IDs
	cwd := filepath.ToSlash(testutility.GetCurrentWorkingDirectory(t))
	invalidCharsRegex := cachedregexp.MustCompile(`[^a-zA-Z0-9.-]`)
	cwdHyphenated := invalidCharsRegex.ReplaceAllString(cwd, "-")

	str = strings.ReplaceAll(str, cwdHyphenated, "-<rootdir>")
	str = strings.ReplaceAll(str, strings.TrimPrefix(cwdHyphenated, "-"), "<rootdir>")
	str = strings.ReplaceAll(str, cwd, "<rootdir>")

	// Replace UUIDs only after the working directory, which may itself contain a UUID
	str = cachedregexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`).ReplaceAllString(str, `<uuid>`)

	spdxPrefixRegex := cachedregexp.MustCompile(`SPDXRef-File-*<rootdir>`)
	str = spdxPrefixRegex.ReplaceAllString(str, "SPDXRef-File-<rootdir>")

	// Normalize 8-character path hashes in SPDXRef-File IDs
	spdxHashRegex := cachedregexp.MustCompile(`(SPDXRef-File.*?)-[a-f0-9]{8}\b`)
	str = spdxHashRegex.ReplaceAllString(str, "${1}-<hash>")

	// Normalize file content SHA256 checksums (which differ on Windows due to CRLF line endings)
	spdxChecksumRegex := cachedregexp.MustCompile(`("checksumValue":\s*")[a-f0-9]{64}(")`)
	str = spdxChecksumRegex.ReplaceAllString(str, "${1}<checksum>${2}")

	return str
}

func TestPrintSPDXResults_WithVulnerabilities(t *testing.T) {
	t.Parallel()

	testOutputWithVulnerabilities(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()

		outputWriter := &bytes.Buffer{}
		err := output.PrintSPDXResults(args.vulnResult, outputWriter)

		if err != nil {
			t.Errorf("%v", err)
		}

		testutility.NewSnapshot().MatchText(t, normalizeSPDXOutput(t, outputWriter.String()))
	})
}

func TestPrintSPDXResults_WithLicenseViolations(t *testing.T) {
	t.Parallel()

	testOutputWithLicenseViolations(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()

		outputWriter := &bytes.Buffer{}
		err := output.PrintSPDXResults(args.vulnResult, outputWriter)

		if err != nil {
			t.Errorf("%v", err)
		}

		testutility.NewSnapshot().MatchText(t, normalizeSPDXOutput(t, outputWriter.String()))
	})
}

func TestPrintSPDXResults_WithMixedIssues(t *testing.T) {
	t.Parallel()

	testOutputWithMixedIssues(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()

		outputWriter := &bytes.Buffer{}
		err := output.PrintSPDXResults(args.vulnResult, outputWriter)

		if err != nil {
			t.Errorf("%v", err)
		}

		testutility.NewSnapshot().MatchText(t, normalizeSPDXOutput(t, outputWriter.String()))
	})
}

// TestPrintSPDXResults_WithOSVScannerJSONSource tests that packages loaded from an
// osv-scanner.json results file (which have Inventory == nil) are correctly included
// in the SPDX output with the right PURL types. This is a regression test for issue #2192.
func TestPrintSPDXResults_WithOSVScannerJSONSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		vulnResult *models.VulnerabilityResults
	}{
		{
			name: "npm_package_from_osv_scanner_json",
			vulnResult: &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source: models.SourceInfo{Path: "/path/to/osv-scanner.json", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{
							{
								// Inventory is nil, as it would be when loaded from osv-scanner.json
								Package: models.PackageInfo{
									Name:      "lodash",
									Version:   "4.17.11",
									Ecosystem: "npm",
								},
							},
						},
					},
				},
			},
		},
		{
			name: "multiple_ecosystems_from_osv_scanner_json",
			vulnResult: &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source: models.SourceInfo{Path: "/path/to/osv-scanner.json", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{
							{
								Package: models.PackageInfo{
									Name:      "requests",
									Version:   "2.25.1",
									Ecosystem: "PyPI",
								},
							},
							{
								Package: models.PackageInfo{
									Name:      "com.example:mylib",
									Version:   "1.0.0",
									Ecosystem: "Maven",
								},
							},
							{
								Package: models.PackageInfo{
									Name:      "github.com/foo/bar",
									Version:   "v1.2.3",
									Ecosystem: "Go",
								},
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			outputWriter := &bytes.Buffer{}
			err := output.PrintSPDXResults(tt.vulnResult, outputWriter)

			if err != nil {
				t.Errorf("%v", err)
			}

			testutility.NewSnapshot().MatchText(t, normalizeSPDXOutput(t, outputWriter.String()))
		})
	}
}

// Not parallel: t.Chdir changes the working directory of the whole process
func TestNormalizeSPDXOutput_WorkingDirectoryWithUUID(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "123e4567-e89b-42d3-a456-426614174000")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatalf("could not create directory: %v", err)
	}
	t.Chdir(dir)

	cwd := filepath.ToSlash(testutility.GetCurrentWorkingDirectory(t))
	cwdHyphenated := cachedregexp.MustCompile(`[^a-zA-Z0-9.-]`).ReplaceAllString(cwd, "-")

	input := `"documentNamespace": "https://spdx.google/9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
"fileName": "` + cwd + `/path/to/my/sbom.cdx.json",
"SPDXID": "SPDXRef-File-` + cwdHyphenated + `-path-to-my-sbom.cdx.json-1a2b3c4d"`

	got := normalizeSPDXOutput(t, input)

	want := `"documentNamespace": "https://spdx.google/<uuid>",
"fileName": "<rootdir>/path/to/my/sbom.cdx.json",
"SPDXID": "SPDXRef-File-<rootdir>-path-to-my-sbom.cdx.json-<hash>"`

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("normalizeSPDXOutput() mismatch (-want +got):\n%s", diff)
	}
}
