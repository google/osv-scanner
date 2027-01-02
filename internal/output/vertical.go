package output

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/text"
)

func PrintVerticalResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer, showAllVulns bool) error {
	// Add a newline to separate results from logs.
	if err := fprintln(outputWriter); err != nil {
		return err
	}
	outputResult := BuildResults(vulnResult)
	if outputResult.IsContainerScanning {
		if err := fprintf(outputWriter, "%s:\n", GetContainerScanningHeader(outputResult)); err != nil {
			return err
		}
	}
	if err := printSummary(outputResult, outputWriter); err != nil {
		return err
	}
	if outputResult.PkgDeprecatedCount > 0 {
		if err := printPkgDeprecatedSummary(outputResult, outputWriter); err != nil {
			return err
		}
	}
	if outputResult.IsContainerScanning {
		if err := printBaseImages(outputResult.ImageInfo, outputWriter); err != nil {
			return err
		}
	}

	if outputResult.LicenseSummary.Summary {
		if err := printVerticalLicenseSummary(outputResult.LicenseSummary, outputWriter); err != nil {
			return err
		}
	}

	for i, ecosystem := range outputResult.Ecosystems {
		if err := fprintf(outputWriter, "%s", text.FgGreen.Sprintf("%s\n\n", ecosystem.Name)); err != nil {
			return err
		}
		for j, source := range ecosystem.Sources {
			if err := printVerticalHeader(source, outputWriter); err != nil {
				return err
			}
			if err := printVerticalVulnerabilities(source, outputResult.IsContainerScanning, outputWriter, showAllVulns); err != nil {
				return err
			}
			if outputResult.LicenseSummary.ShowViolations {
				if err := printVerticalLicenseViolations(source, outputWriter); err != nil {
					return err
				}
			}
			if source.PkgDeprecatedCount > 0 {
				if err := printVerticalPkgDeprecatedSummary(source, outputWriter); err != nil {
					return err
				}
			}
			if j < len(ecosystem.Sources)-1 {
				if err := fprintln(outputWriter); err != nil {
					return err
				}
			}
		}

		if i < len(outputResult.Ecosystems)-1 {
			if err := fprintln(outputWriter); err != nil {
				return err
			}
		}
	}

	return fprint(outputWriter)
}

func printVerticalLicenseSummary(licenseSummary LicenseSummary, out io.Writer) error {
	if err := fprintf(out, "License summary:\n"); err != nil {
		return err
	}
	for _, license := range licenseSummary.LicenseCount {
		if err := fprintf(out, "  %s: %d\n", text.FgCyan.Sprintf("%s", license.Name), license.Count); err != nil {
			return err
		}
	}

	return fprintln(out)
}

func printVerticalLicenseViolations(source SourceResult, out io.Writer) error {
	count := source.LicenseViolationsCount

	if count == 0 {
		return fprintf(
			out,
			"  %s\n",
			text.FgGreen.Sprintf("no license violations found"),
		)
	}

	if err := fprintf(out, "\n  %s\n", text.FgRed.Sprintf("license violations found:")); err != nil {
		return err
	}

	for _, pkg := range source.Packages {
		if len(pkg.LicenseViolations) == 0 {
			continue
		}

		violations := make([]string, len(pkg.LicenseViolations))
		for i, l := range pkg.LicenseViolations {
			violations[i] = string(l)
		}

		if err := fprintf(out,
			"    %s (%s)\n",
			text.FgYellow.Sprintf("%s@%s", pkg.Name, pkg.InstalledVersion),
			text.FgCyan.Sprintf("%s", strings.Join(violations, ", ")),
		); err != nil {
			return err
		}
	}

	return fprintf(out, "\n  %s\n",
		text.FgRed.Sprintf(
			"%d license %s found in %s",
			count,
			Form(count, "violation", "violations"),
			source.Name,
		),
	)
}

func printVerticalPkgDeprecatedSummary(source SourceResult, out io.Writer) error {
	if err := fprintf(out, "\n %d %s\n", source.PkgDeprecatedCount, text.FgRed.Sprintf("deprecated packages found:")); err != nil {
		return err
	}

	for _, pkg := range source.Packages {
		if !pkg.Deprecated {
			continue
		}

		if err := fprintf(out,
			"    %s\n",
			text.FgYellow.Sprintf("%s@%s", pkg.Name, pkg.InstalledVersion),
		); err != nil {
			return err
		}
	}
	return nil
}

func printBaseImages(imageResult ImageInfo, out io.Writer) error {
	if err := fprintf(out, "Container image information:\n"); err != nil {
		return err
	}
	if err := fprintf(out, "  OS version: %s\n", text.FgGreen.Sprintf("%s", imageResult.OS)); err != nil {
		return err
	}
	// Calculate the number of digits in the largest layer index
	maxDigits := len(strconv.Itoa(len(imageResult.AllLayers) - 1))
	for _, baseImage := range imageResult.AllBaseImages {
		baseImageString := text.FgYellow.Sprintf("Base Image %d (%s)", baseImage.Index, getBaseImageName(baseImage))
		if baseImage.Index == 0 {
			baseImageString = text.FgYellow.Sprintf("Your Image")
		}
		if err := fprintf(out, "  %s:\n", baseImageString); err != nil {
			return err
		}
		for _, layer := range baseImage.AllLayers {
			layerCommand := formatLayerCommand(layer.LayerMetadata.Command)[0]
			layerCommand = truncate(layerCommand, 100)
			if err := fprintf(out, "    %s", text.FgCyan.Sprintf("Layer %d", layer.Index)); err != nil {
				return err
			}

			// Add spaces for alignment
			padding := strings.Repeat(" ", maxDigits-len(strconv.Itoa(layer.Index)))
			if err := fprint(out, padding); err != nil {
				return err
			}

			if err := fprintf(out, "%s", text.Italic.Sprintf(" %s", layerCommand)); err != nil {
				return err
			}
			if layer.Count.AnalysisCount.Regular > 0 {
				if err := fprintf(out, " %s\n", text.FgRed.Sprintf("(%d vulns)", layer.Count.AnalysisCount.Regular)); err != nil {
					return err
				}
			} else {
				if err := fprintln(out); err != nil {
					return err
				}
			}
		}
	}
	return fprintln(out)
}

func printVerticalHeader(result SourceResult, out io.Writer) error {
	return fprintf(
		out,
		"%s: found %s %s with issues\n",
		text.FgMagenta.Sprintf("%s", result.Name),
		text.FgYellow.Sprintf("%d", result.PackageTypeCount.Regular),
		Form(result.PackageTypeCount.Regular, "package", "packages"),
	)
}

func printVerticalPackageContainerInfo(pkg PackageResult, out io.Writer) error {
	baseImageName := getBaseImageName(pkg.LayerDetail.BaseImageInfo)
	if err := fprintf(out, "    introduced in %s", text.FgCyan.Sprintf("# %d Layer", pkg.LayerDetail.LayerIndex)); err != nil {
		return err
	}
	if baseImageName != "" {
		if err := fprintf(out, "%s", text.FgCyan.Sprintf(" (%s)", baseImageName)); err != nil {
			return err
		}
	}
	return fprintln(out)
}

func printVerticalVulnerabilitiesCountSummary(count int, printingCalled bool, sourcePath string, out io.Writer) error {
	state := "known"
	if !printingCalled {
		state = "uncalled/unimportant"
	}

	if err := fprintf(out, "\n  %s",
		text.FgRed.Sprintf(
			"%d %s %s found in %s",
			count,
			state,
			Form(count, "vulnerability", "vulnerabilities"),
			sourcePath,
		),
	); err != nil {
		return err
	}

	if !printingCalled {
		if err := fprint(out, text.FgRed.Sprint(" (filtered out)")); err != nil {
			return err
		}
	}

	return fprintln(out)
}

func printVerticalVulnerabilitiesForPackages(packages []PackageResult, out io.Writer, printingCalled bool, isContainerScanning bool, isOSResult bool) error {
	for _, pkg := range packages {
		vulns := pkg.RegularVulns
		if !printingCalled {
			vulns = pkg.HiddenVulns
		}

		if len(vulns) == 0 {
			continue
		}

		state := "known"

		if !printingCalled {
			state = strings.ToLower(getFilteredVulnReasons(vulns))
		}

		pkgSourceName := pkg.Name

		pkgName := strings.Join(pkg.OSPackageNames, ", ")

		pkgNameInfo := ""
		if isOSResult && pkgName != "" && pkgName != pkgSourceName {
			pkgNameInfo = fmt.Sprintf(" (binary %s: %s)", Form(len(pkg.OSPackageNames), "package", "packages"), pkgName)
		}

		if err := fprintf(out,
			"  %s%s %s\n",
			text.FgYellow.Sprintf("%s@%s", pkgSourceName, pkg.InstalledVersion),
			text.FgYellow.Sprintf("%s", pkgNameInfo),
			text.FgRed.Sprintf("has the following %s vulnerabilities:", state),
		); err != nil {
			return err
		}

		if isContainerScanning {
			if err := printVerticalPackageContainerInfo(pkg, out); err != nil {
				return err
			}
		}

		for _, vulnerability := range vulns {
			if err := fprintf(out,
				"    %s %s\n",
				text.FgCyan.Sprintf("%s:", vulnerability.ID),
				describe(vulnerability),
			); err != nil {
				return err
			}

			if err := fprintf(out,
				"      Severity: '%s'; Minimal Fix Version: '%s';\n",
				vulnerability.SeverityScore,
				vulnerability.FixedVersion,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func printVerticalVulnerabilities(sourceResult SourceResult, isContainerScanning bool, out io.Writer, showAllVulns bool) error {
	countCalled := sourceResult.VulnCount.AnalysisCount.Regular
	countUncalled := sourceResult.VulnCount.AnalysisCount.Hidden

	if countCalled == 0 && countUncalled == 0 {
		return fprintf(
			out,
			"  %s\n",
			text.FgGreen.Sprintf("no known vulnerabilities found"),
		)
	}

	if countCalled > 0 {
		if err := fprintln(out); err != nil {
			return err
		}

		if err := printVerticalVulnerabilitiesForPackages(sourceResult.Packages, out, true, isContainerScanning, isOSResult(sourceResult.Type)); err != nil {
			return err
		}
		if err := printVerticalVulnerabilitiesCountSummary(countCalled, true, sourceResult.Name, out); err != nil {
			return err
		}
	}

	if showAllVulns && countUncalled > 0 {
		if err := fprintln(out); err != nil {
			return err
		}

		if err := printVerticalVulnerabilitiesForPackages(sourceResult.Packages, out, false, isContainerScanning, isOSResult(sourceResult.Type)); err != nil {
			return err
		}
		if err := printVerticalVulnerabilitiesCountSummary(countUncalled, false, sourceResult.Name, out); err != nil {
			return err
		}
	}

	if !showAllVulns && countUncalled > 0 {
		return fprintln(out, formatHiddenVulnsPrompt(countUncalled))
	}
	return nil
}

// truncate ensures that the given string is at most limit runes long, including the ellipsis.
//
// If the string is longer than the limit, it's trimmed and suffixed with an ellipsis.
//
// Ideally the string will be trimmed at the space that's closest to the limit to preserve
// whole words; if a string has no spaces before the limit, it'll be forcefully truncated.
func truncate(str string, limit int) string {
	const ellipsis = "..."

	runes := []rune(str)

	if len(runes) <= limit {
		return str
	}

	keep := limit - len(ellipsis)

	// include the rune right after the cut, since a space there means the last word is whole
	head := string(runes[:keep+1])

	if i := strings.LastIndexFunc(head, unicode.IsSpace); i != -1 {
		return head[:i] + ellipsis
	}

	return string(runes[:keep]) + ellipsis
}

func describe(vulnerability VulnResult) string {
	builder := strings.Builder{}
	if vulnerability.Description == "" {
		builder.WriteString("(no details available)")
	} else {
		builder.WriteString(truncate(vulnerability.Description, 80))
	}

	return builder.String()
}
