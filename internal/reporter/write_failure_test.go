package reporter_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/reporter"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

var errDestinationFull = errors.New("output storage is full")

type failingReportWriter struct {
	calls int
}

func (w *failingReportWriter) Write([]byte) (int, error) {
	w.calls++

	return 0, errDestinationFull
}

type failingAfterNWrites struct {
	writesBeforeFailure int
	calls               int
}

func (w *failingAfterNWrites) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > w.writesBeforeFailure {
		return 0, errDestinationFull
	}

	return len(p), nil
}

var allReportFormats = []string{
	"json",
	"table",
	"vertical",
	"markdown",
	"html",
	"sarif",
	"gh-annotations",
	"cyclonedx-1",
	"cyclonedx-1-4",
	"cyclonedx-1-5",
	"cyclonedx-1-6",
	"cyclonedx-1-7",
	"spdx-2-3",
}

func resultWithVulnerability() *models.VulnerabilityResults {
	return &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{
					Path: "package-lock.json",
					Type: models.SourceTypeProjectPackage,
				},
				Packages: []models.PackageVulns{
					{
						Package: models.PackageInfo{
							Name:      "left-pad",
							Version:   "1.3.0",
							Ecosystem: "npm",
						},
						Vulnerabilities: []*osvschema.Vulnerability{
							{
								Id:      "OSV-1",
								Summary: "Something scary!",
							},
						},
						Groups: []models.GroupInfo{
							{
								IDs:         []string{"OSV-1"},
								Aliases:     []string{"OSV-1"},
								MaxSeverity: "7.5",
							},
						},
					},
				},
			},
		},
	}
}

func TestPrintResult_WriteFailure_EmptyResults(t *testing.T) {
	t.Parallel()

	formats := []string{
		"json",
		"table",
		"vertical",
		"markdown",
		"html",
		"sarif",
		"cyclonedx-1",
		"cyclonedx-1-4",
		"cyclonedx-1-5",
		"cyclonedx-1-6",
		"cyclonedx-1-7",
		"spdx-2-3",
	}

	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			writer := &failingReportWriter{}
			err := reporter.PrintResult(&models.VulnerabilityResults{}, format, writer, 0, false)

			if !errors.Is(err, errDestinationFull) {
				t.Errorf("expected error %v, got %v", errDestinationFull, err)
			}
			if writer.calls == 0 {
				t.Error("expected the report writer to be called")
			}
		})
	}
}

func TestPrintResult_WriteFailure(t *testing.T) {
	t.Parallel()

	for _, format := range allReportFormats {
		t.Run(format, func(t *testing.T) {
			t.Parallel()

			writer := &failingReportWriter{}
			err := reporter.PrintResult(resultWithVulnerability(), format, writer, 0, false)

			if !errors.Is(err, errDestinationFull) {
				t.Errorf("expected error %v, got %v", errDestinationFull, err)
			}
			if writer.calls == 0 {
				t.Error("expected the report writer to be called")
			}
		})
	}
}

func TestPrintResult_SARIFTrailingNewlineWriteFailure(t *testing.T) {
	t.Parallel()

	// PrettyWrite writes the JSON report in one call followed by a separate
	// newline write, so make only the trailing newline write fail.
	writer := &failingAfterNWrites{writesBeforeFailure: 1}
	err := reporter.PrintResult(&models.VulnerabilityResults{}, "sarif", writer, 0, false)

	if !errors.Is(err, errDestinationFull) {
		t.Errorf("expected error %v, got %v", errDestinationFull, err)
	}
	if writer.calls != 2 {
		t.Errorf("expected 2 writes, got %d", writer.calls)
	}
}

func TestPrintResult_CycloneDXPURLWarningsAreNotReportErrors(t *testing.T) {
	logOutput := &bytes.Buffer{}
	logger := cmdlogger.New(logOutput, logOutput)
	logger.SetLevel(slog.LevelWarn)

	previousLogger := slog.Default()
	slog.SetDefault(slog.New(logger))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{
			{
				Source: models.SourceInfo{
					Path: "var/lib/dpkg/status",
					Type: models.SourceTypeOSPackage,
				},
				Packages: []models.PackageVulns{
					{
						Package: models.PackageInfo{
							Name:      "libxml2",
							Version:   "2.9.14+dfsg-1.3",
							Ecosystem: "Debian:12",
						},
					},
				},
			},
		},
	}

	for _, format := range []string{"cyclonedx-1-4", "cyclonedx-1-6"} {
		t.Run(format, func(t *testing.T) {
			logOutput.Reset()

			writer := &bytes.Buffer{}
			err := reporter.PrintResult(vulnResult, format, writer, 0, false)
			if err != nil {
				t.Errorf("expected package URL warning to not be returned as an error, got %v", err)
			}
			if writer.Len() == 0 {
				t.Error("expected the report writer to be called")
			}
			if !strings.Contains(logOutput.String(), "Failed to parse package URL") {
				t.Errorf("expected a package URL warning to be logged, got %q", logOutput.String())
			}
		})
	}
}
