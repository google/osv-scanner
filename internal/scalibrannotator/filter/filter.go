// Package filter provides an annotator that filters out unscannable, non-container-relevant,
// or ignored packages from the scan results before matching begins.
package filter

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	golangmeta "github.com/google/osv-scalibr/extractor/filesystem/language/golang/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/config"
	"github.com/google/osv-scanner/v2/internal/imodels"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

const (
	// Name is the unique name of this annotator.
	Name = "osv-scanner/filter"
	// Version is the version of this annotator.
	Version = 0
)

// Annotator implements annotator.Annotator to filter packages.
type Annotator struct {
	mu                      sync.Mutex
	configManager           *config.Manager
	isContainerScan         bool
	showAllPackages         bool
	filteredPackages        []*extractor.Package
	preFilteredPackageCount int
	hasIgnoredPackages      bool
}

var _ annotator.Annotator = (*Annotator)(nil)

// NewAnnotator returns a new Annotator.
func NewAnnotator(configManager *config.Manager, isContainerScan bool, showAllPackages bool) *Annotator {
	return &Annotator{
		configManager:   configManager,
		isContainerScan: isContainerScan,
		showAllPackages: showAllPackages,
	}
}

// Name returns the unique name of the annotator.
func (a *Annotator) Name() string {
	return Name
}

// Version returns the version of the annotator.
func (a *Annotator) Version() int {
	return Version
}

// Requirements returns the requirements of this annotator.
func (a *Annotator) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// Annotate filters the package list inside the inventory.
func (a *Annotator) Annotate(_ context.Context, _ *annotator.ScanInput, results *inventory.Inventory) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.preFilteredPackageCount += len(results.Packages)

	packageResults := make([]*extractor.Package, 0, len(results.Packages))
	var filteredPsr []*extractor.Package

	unscannableCount := 0
	nonContainerRelevantCount := 0
	ignoredCount := 0

	var warnings []string
	var infos []string

	sorted := results.Packages

	// ensure packages are ordered by their location, for a stable output
	slices.SortFunc(results.Packages, func(a, b *extractor.Package) int {
		return cmp.Compare(a.Location.PathOrEmpty(), b.Location.PathOrEmpty())
	})

	for _, psr := range sorted {
		parsedPkg := imodels.ParsePackage(psr)

		// 1. Filter Unscannable Packages
		isScannable := false
		switch {
		case isLocalGoReplacement(psr):
			// code came from a local path, so upstream module version isn't accurate
		case !parsedPkg.Ecosystem.IsEmpty() && parsedPkg.Name != "" && parsedPkg.Version != "":
			isScannable = true
		case parsedPkg.Commit != "":
			isScannable = true
		}

		if !isScannable {
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// Maven with name unknown or invalid ecosystem
		if (parsedPkg.Ecosystem.Ecosystem == osvconstants.EcosystemMaven && parsedPkg.Name == "unknown") ||
			(parsedPkg.Ecosystem.GetValidity() != nil && !parsedPkg.Ecosystem.IsEmpty()) {
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// Short commit hashes warning
		if parsedPkg.Commit != "" && len(parsedPkg.Commit) < 40 {
			warnings = append(warnings, fmt.Sprintf("Skipping %s: short commit hash %q cannot be queried; OSV API requires a full 40-character SHA.", parsedPkg.Name, parsedPkg.Commit))
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// 2. Filter Non-Container Relevant Packages
		if a.isContainerScan && parsedPkg.Name == "linux" {
			nonContainerRelevantCount++

			continue
		}

		// 3. Filter Ignored Packages according to config
		if a.configManager != nil {
			configToUse := a.configManager.Get(imodels.Location(psr))
			if ignoreLine := configToUse.FindIgnorePackageOverride(psr); ignoreLine != nil {
				ignoredCount++
				infos = append(infos, IgnoredPackageMessage(psr, ignoreLine))

				ignoreLine.MarkAsUsed()

				continue
			}
		}

		// 4. Filter or override the Go stdlib version according to config
		if !a.isContainerScan && a.configManager != nil && isGoStdlib(parsedPkg) {
			configToUse := a.configManager.Get(imodels.Location(psr))

			// The 'go' directive in go.mod specifies the minimum required language version,
			// not the actual toolchain version used to build/run, which can lead to false positives.
			// We still want to scan binary stdlib versions as they represent the actual toolchain used.
			if !configToUse.ScanGoModVersion &&
				(slices.Contains(psr.Plugins, gomod.Name) || slices.Contains(psr.Plugins, gowork.Name)) {
				continue
			}

			// this must happen before matching so that the advisories are for the overridden version
			if configToUse.GoVersionOverride != "" {
				psr.Version = configToUse.GoVersionOverride
			}
		}

		packageResults = append(packageResults, psr)
	}

	// Sort the logs before printing to ensure deterministic output in test snapshots
	// (as package extraction order can be non-deterministic).
	slices.Sort(warnings)
	for _, warn := range warnings {
		cmdlogger.Warnf("%s", warn)
	}

	slices.Sort(infos)
	for _, info := range infos {
		cmdlogger.Infof("%s", info)
	}

	if unscannableCount > 0 {
		cmdlogger.Infof("Filtered %d local/unscannable package/s from the scan.", unscannableCount)
	}
	if nonContainerRelevantCount > 0 {
		cmdlogger.Infof("Filtered %d non container relevant package/s from the scan.", nonContainerRelevantCount)
	}
	if ignoredCount > 0 {
		a.hasIgnoredPackages = true
		cmdlogger.Infof("Filtered %d ignored package/s from the scan.", ignoredCount)
	}

	slices.SortFunc(packageResults, scalibr.CmpPackages)
	a.filteredPackages = append(a.filteredPackages, filteredPsr...)
	results.Packages = packageResults

	return nil
}

func isGoStdlib(pkg osvutil.NormalizedPackage) bool {
	return pkg.Name == "stdlib" && pkg.Ecosystem.Ecosystem == osvconstants.EcosystemGo
}

// isLocalGoReplacement reports if the package is a Go module that has been
// replaced with a local path via a "replace" directive
func isLocalGoReplacement(pkg *extractor.Package) bool {
	meta, ok := pkg.Metadata.(*golangmeta.Metadata)

	return ok && meta != nil && meta.LocalReplacePath != ""
}

// FilteredPackages returns the list of packages filtered out that should be preserved.
func (a *Annotator) FilteredPackages() []*extractor.Package {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.filteredPackages
}

// HasIgnoredPackages reports whether a package override removed any scannable packages.
func (a *Annotator) HasIgnoredPackages() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.hasIgnoredPackages
}

// PreFilteredPackageCount returns the number of packages found before filtering.
func (a *Annotator) PreFilteredPackageCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.preFilteredPackageCount
}

// IgnoredPackageMessage returns the message logged when a package is filtered
// out because of an `ignore = true` package override.
func IgnoredPackageMessage(pkg *extractor.Package, ignoreLine *config.PackageOverrideEntry) string {
	parsedPkg := imodels.ParsePackage(pkg)
	pkgString := fmt.Sprintf("%s/%s/%s", parsedPkg.Ecosystem.String(), imodels.DisplayName(pkg), parsedPkg.Version)

	reason := ignoreLine.Reason
	if reason == "" {
		reason = "(no reason given)"
	}

	return fmt.Sprintf("Package %s has been filtered out because: %s", pkgString, reason)
}

// RemoveIgnoredPackagesAfterEnrichment removes packages that are ignored by a
// package override, along with their vulnerabilities.
//
// Ignored packages are normally removed by the Annotator before enrichment, but
// some packages only match an override once they've been enriched, such as:
//   - Ubuntu chisel packages, whose source package names are filled in by an enricher
//   - packages added by enrichers, such as transitive dependencies
//
// As enrichment includes vulnerability matching, these packages will have
// already been queried for vulnerabilities by the time they are removed.
func RemoveIgnoredPackagesAfterEnrichment(inv *inventory.Inventory, configManager *config.Manager) {
	if configManager == nil {
		return
	}

	removed := make(map[*extractor.Package]struct{})
	var infos []string

	inv.Packages = slices.DeleteFunc(inv.Packages, func(pkg *extractor.Package) bool {
		configToUse := configManager.Get(imodels.Location(pkg))
		ignoreLine := configToUse.FindIgnorePackageOverride(pkg)
		if ignoreLine == nil {
			return false
		}

		infos = append(infos, IgnoredPackageMessage(pkg, ignoreLine))
		ignoreLine.MarkAsUsed()
		removed[pkg] = struct{}{}

		return true
	})

	if len(removed) == 0 {
		return
	}

	inv.PackageVulns = slices.DeleteFunc(inv.PackageVulns, func(pv *inventory.PackageVuln) bool {
		_, ok := removed[pv.Package]
		return ok
	})

	slices.Sort(infos)
	for _, info := range infos {
		cmdlogger.Infof("%s", info)
	}
	cmdlogger.Infof("Filtered %d ignored package/s from the scan after enrichment.", len(removed))
}
