package reporter_test

import (
	"errors"
	"testing"

	"github.com/google/osv-scanner/v2/internal/reporter"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/types/known/structpb"
)

var errDestinationFull = errors.New("output storage is full")

type failingReportWriter struct {
	calls int
}

func (w *failingReportWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, errDestinationFull
}

func TestPrintResult_ReportsWriteFailure(t *testing.T) {
	t.Parallel()

	for _, format := range []string{"json", "table", "vertical", "markdown", "cyclonedx-1-6", "html", "sarif", "spdx-2-3"} {
		for _, empty := range []bool{true, false} {
			name := format + "/populated"
			vulnResult := &models.VulnerabilityResults{
				Results: []models.PackageSource{
					{
						Source: models.SourceInfo{Path: "go.mod", Type: models.SourceTypeProjectPackage},
						Packages: []models.PackageVulns{
							{
								Package: models.PackageInfo{Name: "example.com/pkg", Version: "1.0.0", Ecosystem: "Go"},
								Vulnerabilities: []*osvschema.Vulnerability{
									{Id: "GO-2024-0001", Summary: "example vulnerability", DatabaseSpecific: &structpb.Struct{}},
								},
							},
						},
					},
				},
			}
			if empty {
				name = format + "/empty"
				vulnResult = &models.VulnerabilityResults{}
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				w := &failingReportWriter{}
				err := reporter.PrintResult(vulnResult, format, w, 0, false)
				if !errors.Is(err, errDestinationFull) {
					t.Errorf("destination rejected the report, got error %v (writes=%d)", err, w.calls)
				}
			})
		}
	}
}
