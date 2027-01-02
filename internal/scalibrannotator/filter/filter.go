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
	ignoredPackages         map[packageKey]struct{}
	preFilteredPackageCount int
}

type packageKey struct {
	ecosystem, name, version, location string
}

func newPackageKey(psr *extractor.Package) packageKey {
	parsedPkg := imodels.ParsePackage(psr)

	return packageKey{parsedPkg.Ecosystem.String(), parsedPkg.Name, parsedPkg.Version, imodels.Location(psr)}
}

var _ annotator.Annotator = (*Annotator)(nil)

// NewAnnotator returns a new Annotator.
func NewAnnotator(configManager *config.Manager, isContainerScan bool, showAllPackages bool) *Annotator {
	return &Annotator{
		configManager:   configManager,
		isContainerScan: isContainerScan,
		showAllPackages: showAllPackages,
		ignoredPackages: make(map[packageKey]struct{}),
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
		parsedPkg := osvutil.ParsePackage(psr)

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
			if info, ok := IgnoredPackageMessage(a.configManager, psr); ok {
				ignoredCount++
				infos = append(infos, info)
				a.ignoredPackages[newPackageKey(psr)] = struct{}{}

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

// IgnoredPackageMessage reports whether config ignores psr, returning the message to log
// and marking the matching override as used.
func IgnoredPackageMessage(configManager *config.Manager, psr *extractor.Package) (string, bool) {
	configToUse := configManager.Get(imodels.Location(psr))
	ignoreLine := configToUse.FindIgnorePackageOverride(psr)
	if ignoreLine == nil {
		return "", false
	}

	ignoreLine.MarkAsUsed()

	reason := ignoreLine.Reason
	if reason == "" {
		reason = "(no reason given)"
	}
	parsedPkg := imodels.ParsePackage(psr)

	return fmt.Sprintf("Package %s/%s/%s has been filtered out because: %s", parsedPkg.Ecosystem.String(), parsedPkg.Name, parsedPkg.Version, reason), true
}

// WasIgnored reports whether a package matching psr was already filtered out
// because config ignores it.
func (a *Annotator) WasIgnored(psr *extractor.Package) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	_, ok := a.ignoredPackages[newPackageKey(psr)]

	return ok
}

// FilteredPackages returns the list of packages filtered out that should be preserved.
func (a *Annotator) FilteredPackages() []*extractor.Package {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.filteredPackages
}

// PreFilteredPackageCount returns the number of packages found before filtering.
func (a *Annotator) PreFilteredPackageCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.preFilteredPackageCount
}
