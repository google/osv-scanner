package reporter

import (
	"io"
	"strings"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/internal/output/sbom"
	"github.com/google/osv-scanner/v2/pkg/models"
)

type cycloneDXReporter struct {
	writer  io.Writer
	version sbom.CycloneDXVersion
}

func (r *cycloneDXReporter) PrintResult(vulnerabilityResults *models.VulnerabilityResults) error {
	errs := output.PrintCycloneDXResults(vulnerabilityResults, r.version, r.writer)
	if errs != nil {
		for err := range strings.SplitSeq(errs.Error(), "\n") {
			cmdlogger.Warnf("Failed to parse package URL: %v", err)
		}
	}

	return nil
}
