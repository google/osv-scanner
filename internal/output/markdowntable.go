package output

import (
	"io"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
)

// PrintMarkdownTableResults prints the osv scan results into a human friendly Markdown table.
// The Markdown table uses the same format and columns as the standard table output.
func PrintMarkdownTableResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer, showAllVulns bool) error {
	text.DisableColors()

	outputResult := BuildResults(vulnResult)

	// Add a newline to separate results from logs.
	if err := fprintln(outputWriter); err != nil {
		return err
	}
	if outputResult.IsContainerScanning {
		if err := fprintf(outputWriter, "%s:\n", GetContainerScanningHeader(outputResult)); err != nil {
			return err
		}
	}
	if err := printSummary(outputResult, outputWriter); err != nil {
		return err
	}

	outputTable := table.NewWriter()
	outputTable = tableBuilder(outputTable, outputResult, showAllVulns)

	if outputTable.Length() != 0 {
		if err := renderMarkdownTable(outputTable, outputWriter); err != nil {
			return err
		}
	}

	licenseConfig := vulnResult.ExperimentalAnalysisConfig.Licenses
	if licenseConfig.Summary {
		outputLicenseSummaryTable := table.NewWriter()
		outputLicenseSummaryTable = licenseSummaryTableBuilder(outputLicenseSummaryTable, vulnResult)

		if outputLicenseSummaryTable.Length() != 0 {
			if err := renderMarkdownTable(outputLicenseSummaryTable, outputWriter); err != nil {
				return err
			}
		}
	}

	if len(licenseConfig.Allowlist) > 0 {
		outputLicenseViolationsTable := table.NewWriter()
		outputLicenseViolationsTable = licenseViolationsTableBuilder(outputLicenseViolationsTable, vulnResult)

		if outputLicenseViolationsTable.Length() > 0 {
			if err := renderMarkdownTable(outputLicenseViolationsTable, outputWriter); err != nil {
				return err
			}
		}
	}

	if outputResult.PkgDeprecatedCount > 0 {
		outputDeprecatedPackagesTable := table.NewWriter()
		outputDeprecatedPackagesTable = deprecatedPackagesTableBuilder(outputDeprecatedPackagesTable, vulnResult)

		if err := printPkgDeprecatedSummary(outputResult, outputWriter); err != nil {
			return err
		}
		if err := renderMarkdownTable(outputDeprecatedPackagesTable, outputWriter); err != nil {
			return err
		}
	}

	return nil
}
