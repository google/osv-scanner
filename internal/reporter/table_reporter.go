package reporter

import (
	"fmt"
	"io"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/pkg/models"
)

type tableReporter struct {
	writer   io.Writer
	markdown bool
	// 0 indicates not a terminal output
	terminalWidth int
	showAllVulns  bool
}

func (r *tableReporter) PrintResult(vulnResult *models.VulnerabilityResults) error {
	if len(vulnResult.Results) == 0 && vulnResult.LicenseSummary == nil && !cmdlogger.HasErrored() {
		// Include a starting newline to separate results from logs.
		_, err := fmt.Fprintf(r.writer, "\nNo issues found\n")

		return err
	}

	if r.markdown {
		return output.PrintMarkdownTableResults(vulnResult, r.writer, r.showAllVulns)
	}

	return output.PrintTableResults(vulnResult, r.writer, r.terminalWidth, r.showAllVulns)
}
