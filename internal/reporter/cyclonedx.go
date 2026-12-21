package reporter

import (
	"io"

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
	warnings, err := output.PrintCycloneDXResults(vulnerabilityResults, r.version, r.writer)
	for _, warning := range warnings {
		cmdlogger.Warnf("Failed to parse package URL: %v", warning)
	}

	return err
}
