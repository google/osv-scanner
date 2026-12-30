package output

import (
	"fmt"
	"io"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// PrintMarkdownTableResults prints the osv scan results into a human friendly Markdown table.
// The Markdown table uses the same format and columns as the standard table output.
func PrintMarkdownTableResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer, showAllVulns bool) {
	text.DisableColors()

	outputResult := BuildResults(vulnResult)

	// Add a newline to separate results from logs.
	fmt.Fprintln(outputWriter)
	if outputResult.IsContainerScanning {
		fmt.Fprintf(outputWriter, "%s:\n", GetContainerScanningHeader(outputResult))
	}
	printSummary(outputResult, outputWriter)

	wroteTable := false
	renderTable := func(t table.Writer) {
		if t.Length() == 0 {
			return
		}
		// GitHub treats adjacent tables as one unless separated by a blank line.
		if wroteTable {
			fmt.Fprintln(outputWriter)
		}
		fmt.Fprintln(outputWriter, t.RenderMarkdown())
		wroteTable = true
	}

	renderTable(tableBuilder(table.NewWriter(), outputResult, showAllVulns))

	licenseConfig := vulnResult.ExperimentalAnalysisConfig.Licenses
	if licenseConfig.Summary {
		renderTable(licenseSummaryTableBuilder(table.NewWriter(), vulnResult))
	}

	if len(licenseConfig.Allowlist) > 0 {
		renderTable(licenseViolationsTableBuilder(table.NewWriter(), vulnResult))
	}

	if outputResult.PkgDeprecatedCount > 0 {
		outputDeprecatedPackagesTable := table.NewWriter()
		outputDeprecatedPackagesTable.SetOutputMirror(outputWriter)
		outputDeprecatedPackagesTable = deprecatedPackagesTableBuilder(outputDeprecatedPackagesTable, vulnResult)

		printPkgDeprecatedSummary(outputResult, outputWriter)
		outputDeprecatedPackagesTable.RenderMarkdown()
	}
}
