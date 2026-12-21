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
func PrintMarkdownTableResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer, showAllVulns bool) error {
	text.DisableColors()

	writer := &errorWriter{writer: outputWriter}

	outputResult := BuildResults(vulnResult)

	// Add a newline to separate results from logs.
	fmt.Fprintln(writer)
	if outputResult.IsContainerScanning {
		fmt.Fprintf(writer, "%s:\n", GetContainerScanningHeader(outputResult))
	}
	printSummary(outputResult, writer)

	outputTable := table.NewWriter()
	outputTable = tableBuilder(outputTable, outputResult, showAllVulns)

	if outputTable.Length() != 0 {
		renderMarkdownTable(writer, outputTable)
	}

	licenseConfig := vulnResult.ExperimentalAnalysisConfig.Licenses
	if licenseConfig.Summary {
		outputLicenseSummaryTable := table.NewWriter()
		outputLicenseSummaryTable = licenseSummaryTableBuilder(outputLicenseSummaryTable, vulnResult)

		if outputLicenseSummaryTable.Length() != 0 {
			renderMarkdownTable(writer, outputLicenseSummaryTable)
		}
	}

	if len(licenseConfig.Allowlist) > 0 {
		outputLicenseViolationsTable := table.NewWriter()
		outputLicenseViolationsTable = licenseViolationsTableBuilder(outputLicenseViolationsTable, vulnResult)

		if outputLicenseViolationsTable.Length() > 0 {
			renderMarkdownTable(writer, outputLicenseViolationsTable)
		}
	}

	if outputResult.PkgDeprecatedCount > 0 {
		outputDeprecatedPackagesTable := table.NewWriter()
		outputDeprecatedPackagesTable = deprecatedPackagesTableBuilder(outputDeprecatedPackagesTable, vulnResult)

		printPkgDeprecatedSummary(outputResult, writer)
		renderMarkdownTable(writer, outputDeprecatedPackagesTable)
	}

	return writer.err
}

func renderMarkdownTable(outputWriter io.Writer, outputTable table.Writer) {
	rendered := outputTable.RenderMarkdown()
	if rendered != "" {
		_, _ = io.WriteString(outputWriter, rendered+"\n")
	}
}
