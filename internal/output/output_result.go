package output

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/semantic"
	"github.com/google/osv-scanner/v2/internal/cachedregexp"
	"github.com/google/osv-scanner/v2/internal/identifiers"
	"github.com/google/osv-scanner/v2/internal/utility/results"
	"github.com/google/osv-scanner/v2/internal/utility/severity"
	"github.com/google/osv-scanner/v2/pkg/models"

	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

// Result represents the vulnerability scanning results for output report.
type Result struct {
	Ecosystems []EcosystemResult
	// Container scanning related
	IsContainerScanning bool
	ImageInfo           ImageInfo
	LicenseSummary      LicenseSummary
	VulnTypeSummary     VulnTypeSummary
	PackageTypeCount    AnalysisCount
	VulnCount           VulnCount
	PkgDeprecatedCount  int `json:",omitempty"`
}

// EcosystemResult represents the vulnerability scanning results for an ecosystem.
type EcosystemResult struct {
	Name    string
	Sources []SourceResult
	IsOS    bool
}

// SourceResult represents the vulnerability scanning results for a source file.
type SourceResult struct {
	Name                   string
	Type                   models.SourceType
	PackageTypeCount       AnalysisCount
	Packages               []PackageResult
	VulnCount              VulnCount
	LicenseViolationsCount int
	PkgDeprecatedCount     int `json:",omitempty"`
}

// PackageResult represents the vulnerability scanning results for a package.
//
// Each installed OS binary package has its own result. Name is the name used for
// OSV lookups, which is the source package name when it's known.
type PackageResult struct {
	Name             string
	OSPackageName    string
	InstalledVersion string
	Commit           string
	FixedVersion     string
	// RegularVulns holds all the vulnerabilities that should be displayed to users
	RegularVulns []VulnResult
	// HiddenVulns holds all the vulnerabilities that should not be displayed to users, such as those deemed unimportant or uncalled.
	HiddenVulns       []VulnResult
	LayerDetail       PackageContainerInfo
	VulnCount         VulnCount
	Licenses          []models.License
	LicenseViolations []models.License
	DepGroups         []string `json:"-"`
	Deprecated        bool     `json:",omitempty"`
}

// VulnResult represents a single vulnerability.
type VulnResult struct {
	ID       string
	GroupIDs []string
	Aliases  []string
	// Description is either the Vulnerability.Summary (default) or the Vulnerability.Details.
	Description       string
	IsFixable         bool
	FixedVersion      string
	VulnAnalysisType  VulnAnalysisType
	SeverityRating    severity.Rating
	SeverityScore     string
	EcosystemPriority string
}

type ImageInfo struct {
	OS            string
	AllLayers     []LayerInfo
	AllBaseImages []BaseImageGroupInfo
}

type LicenseSummary struct {
	Summary        bool
	ShowViolations bool
	LicenseCount   []models.LicenseCount
}

// PackageContainerInfo represents detailed layer tracing information about a package.
type PackageContainerInfo struct {
	LayerIndex    int
	LayerInfo     LayerInfo
	BaseImageInfo BaseImageGroupInfo
}

type BaseImageGroupInfo struct {
	Index         int
	BaseImageInfo []models.BaseImageDetails
	AllLayers     []LayerInfo
	Count         VulnCount
}

type LayerInfo struct {
	Index         int
	LayerMetadata models.LayerMetadata
	Count         VulnCount
}

// VulnTypeSummary represents the count of each vulnerability type at the top level
// of the scanning results.
type VulnTypeSummary struct {
	All     int
	OS      int
	Project int
	Hidden  int
}

// VulnCount represents the counts of vulnerabilities by call analysis, severity and fixed/unfixed status
type VulnCount struct {
	AnalysisCount AnalysisCount
	// Only regular vulnerabilities are included in the severity and fixable counts.
	SeverityCount SeverityCount
	FixableCount  FixableCount
}

// SeverityCount represents the counts of vulnerabilities by severity level.
type SeverityCount struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Unknown  int
}

// AnalysisCount represents the counts of vulnerabilities by analysis type (e.g. call analysis)
type AnalysisCount struct {
	Regular int
	Hidden  int
}

// FixableCount represents the counts of vulnerabilities by fixable status.
type FixableCount struct {
	Fixed   int
	UnFixed int
}

type VulnAnalysisType int

const (
	VulnTypeRegular     VulnAnalysisType = iota // 0
	VulnTypeUncalled                            // 1
	VulnTypeUnimportant                         // 2
)

const UnfixedDescription = "No fix available"
const VersionUnsupported = "N/A"

// osEcosystems is a list of OS images.
var osEcosystems = []string{"Debian", "Alpine", "Ubuntu"}

// PrintResults prints the output to the outputWriter.
// This function is for testing purposes only, to visualize the result format.
func PrintResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer) error {
	encoder := json.NewEncoder(outputWriter)
	encoder.SetIndent("", "  ")
	result := BuildResults(vulnResult)
	//nolint:musttag
	return encoder.Encode(result)
}

// BuildResults constructs the output result structure from the vulnerability results.
//
// This function creates a hierarchical representation of the results, starting from the overall
// summary and drilling down to ecosystems, sources, packages, and vulnerability details.
// This structured format facilitates generating various output formats (e.g., table, HTML, etc.).
func BuildResults(vulnResult *models.VulnerabilityResults) Result {
	var ecosystemMap = make(map[string][]SourceResult)
	var resultCount VulnCount
	pkgDeprecatedCount := 0

RowLoop:
	for _, packageSource := range vulnResult.Results {
		for _, pes := range packageSource.ExperimentalPES {
			if pes.MatchesAllVulns && pes.Justification == vex.ComponentNotPresent {
				continue RowLoop
			}
		}

		// Process vulnerabilities for each source
		sourceResults := processSource(packageSource)
		for ecosystem, source := range sourceResults {
			ecosystemMap[ecosystem] = append(ecosystemMap[ecosystem], source)
			resultCount.Add(source.VulnCount)
			pkgDeprecatedCount += source.PkgDeprecatedCount
		}
	}

	return buildResult(ecosystemMap, resultCount, vulnResult.ImageMetadata, vulnResult.ExperimentalAnalysisConfig.Licenses, vulnResult.LicenseSummary, pkgDeprecatedCount)
}

// buildResult builds the final Result object from the ecosystem map and total vulnerability count.
func buildResult(ecosystemMap map[string][]SourceResult, resultCount VulnCount, imageMetadata *models.ImageMetadata, licenseConfig models.ExperimentalLicenseConfig, licenseCount []models.LicenseCount, pkgDeprecatedCount int) Result {
	result := Result{}
	var ecosystemResults []EcosystemResult
	var osResults []EcosystemResult

	for ecosystem, sources := range ecosystemMap {
		ecosystemResult := EcosystemResult{
			Name:    ecosystem,
			Sources: sources,
		}

		if isOSEcosystem(ecosystem) {
			ecosystemResult.IsOS = true
			osResults = append(osResults, ecosystemResult)
		} else {
			ecosystemResults = append(ecosystemResults, ecosystemResult)
		}
	}

	// Sort ecosystemResults to ensure consistent output
	slices.SortFunc(ecosystemResults, func(a, b EcosystemResult) int {
		return cmp.Compare(a.Name, b.Name)
	})

	// Sort osResults to ensure consistent output
	slices.SortFunc(osResults, func(a, b EcosystemResult) int {
		return cmp.Compare(a.Name, b.Name)
	})

	// Add project results before OS results
	ecosystemResults = append(ecosystemResults, osResults...)

	vulnTypeSummary := getVulnTypeSummary(ecosystemResults)
	packageTypeCount := getPackageTypeCount(ecosystemResults)

	result.Ecosystems = ecosystemResults
	result.VulnTypeSummary = vulnTypeSummary
	result.PackageTypeCount = packageTypeCount
	result.VulnCount = resultCount
	result.PkgDeprecatedCount = pkgDeprecatedCount

	if imageMetadata != nil {
		populateResultWithImageMetadata(&result, *imageMetadata)
	}

	if licenseConfig.Summary {
		result.LicenseSummary = LicenseSummary{
			Summary:      true,
			LicenseCount: licenseCount,
		}
	}

	if len(licenseConfig.Allowlist) != 0 {
		result.LicenseSummary.ShowViolations = true
	}

	return result
}

// populateResultWithImageMetadata modifies the result by adding image metadata to it.
// It uses a pointer receiver (*Result) to modify the original result in place.
func populateResultWithImageMetadata(result *Result, imageMetadata models.ImageMetadata) {
	allLayers := buildLayers(imageMetadata.LayerMetadata)
	allBaseImages := buildBaseImages(imageMetadata.BaseImages)

	layerCount := make([]VulnCount, len(allLayers))
	baseImageCount := make([]VulnCount, len(allBaseImages))

	// Calculate total vulns for each layer and base image.
	for _, ecosystem := range result.Ecosystems {
		for _, source := range ecosystem.Sources {
			layerPackages := make(map[int][]PackageResult)
			baseImagePackages := make(map[int][]PackageResult)
			for _, pkg := range source.Packages {
				layerIndex := pkg.LayerDetail.LayerIndex
				layerPackages[layerIndex] = append(layerPackages[layerIndex], pkg)

				baseImageIndex := allLayers[layerIndex].LayerMetadata.BaseImageIndex
				baseImagePackages[baseImageIndex] = append(baseImagePackages[baseImageIndex], pkg)
			}

			for i, packages := range layerPackages {
				layerCount[i].Add(countDistinctVulns(packages))
			}
			for i, packages := range baseImagePackages {
				baseImageCount[i].Add(countDistinctVulns(packages))
			}
		}
	}

	baseImageMap := make(map[int][]LayerInfo)

	// Update vuln count for layers and base images
	for i := range allLayers {
		allLayers[i].Count = layerCount[i]
		baseImageIndex := allLayers[i].LayerMetadata.BaseImageIndex
		baseImageMap[baseImageIndex] = append(baseImageMap[baseImageIndex], allLayers[i])
	}

	for i := range allBaseImages {
		allBaseImages[i].Count = baseImageCount[i]
		slices.SortFunc(baseImageMap[i], func(a, b LayerInfo) int {
			return cmp.Compare(a.Index, b.Index)
		})
		allBaseImages[i].AllLayers = baseImageMap[i]
	}

	// Fill up Layer info for each package
	for i := range result.Ecosystems {
		for j := range result.Ecosystems[i].Sources {
			for k := range result.Ecosystems[i].Sources[j].Packages {
				// Pointer to packageInfo to modify directly.
				packageInfo := &result.Ecosystems[i].Sources[j].Packages[k]

				layerIndex := packageInfo.LayerDetail.LayerIndex
				packageInfo.LayerDetail.LayerInfo = allLayers[layerIndex]

				baseImageIndex := allLayers[layerIndex].LayerMetadata.BaseImageIndex
				packageInfo.LayerDetail.BaseImageInfo = allBaseImages[baseImageIndex]
			}
		}
	}

	// Display base images in a reverse order
	slices.SortFunc(allBaseImages, func(a, b BaseImageGroupInfo) int {
		return cmp.Compare(b.Index, a.Index)
	})

	result.ImageInfo = ImageInfo{
		OS:            imageMetadata.OS,
		AllLayers:     allLayers,
		AllBaseImages: allBaseImages,
	}

	if len(allLayers) != 0 {
		result.IsContainerScanning = true
	}
}

func buildBaseImages(baseImages [][]models.BaseImageDetails) []BaseImageGroupInfo {
	allBaseImages := make([]BaseImageGroupInfo, len(baseImages))
	for i, baseImage := range baseImages {
		allBaseImages[i] = BaseImageGroupInfo{
			Index:         i,
			BaseImageInfo: baseImage,
		}
	}

	return allBaseImages
}

func buildLayers(layerMetadata []models.LayerMetadata) []LayerInfo {
	allLayers := make([]LayerInfo, len(layerMetadata))
	for i, layer := range layerMetadata {
		allLayers[i] = LayerInfo{
			Index:         i,
			LayerMetadata: layer,
		}
	}

	return allLayers
}

// processSource processes a single source (lockfile or artifact) and returns a map of ecosystems to their corresponding SourceResults.
func processSource(packageSource models.PackageSource) map[string]SourceResult {
	// This map ensures each installed package is processed only once.
	type packageKey struct {
		ecosystem     string
		name          string
		osPackageName string
		version       string
		commit        string
	}
	packageMap := make(map[packageKey]PackageResult)
	// Use a map to handle one source contains packages form multiple ecosystems
	sourceResults := make(map[string]SourceResult)

	// If no packages with issues are found, mark the ecosystem as empty.
	if len(packageSource.Packages) == 0 {
		sourceResults[""] = SourceResult{
			Name:     packageSource.Source.String(),
			Type:     packageSource.Source.Type,
			Packages: []PackageResult{},
		}

		return sourceResults
	}

	for _, vulnPkg := range packageSource.Packages {
		if _, exists := sourceResults[vulnPkg.Package.Ecosystem]; !exists {
			sourceResults[vulnPkg.Package.Ecosystem] = SourceResult{
				Name: packageSource.Source.String(),
				Type: packageSource.Source.Type,
			}
		}

		// Keep distinct commits separate even when the package names and versions match.
		key := packageKey{
			ecosystem:     vulnPkg.Package.Ecosystem,
			name:          vulnPkg.Package.Name,
			osPackageName: vulnPkg.Package.OSPackageName,
			version:       vulnPkg.Package.Version,
			commit:        vulnPkg.Package.Commit,
		}
		if _, exist := packageMap[key]; exist {
			continue // Skip processing this vulnPkg as it was already added
		}

		packageResult := processPackage(vulnPkg)
		if vulnPkg.Package.ImageOrigin != nil {
			packageResult.LayerDetail = PackageContainerInfo{
				LayerIndex: vulnPkg.Package.ImageOrigin.Index,
			}
		}
		packageMap[key] = packageResult
	}

	for ecosystem, sourceResult := range sourceResults {
		var packages []PackageResult
		for key, pkg := range packageMap {
			if key.ecosystem != ecosystem {
				continue
			}

			packages = append(packages, pkg)

			sourceResult.LicenseViolationsCount += len(pkg.LicenseViolations)
			if len(pkg.RegularVulns) != 0 {
				sourceResult.PackageTypeCount.Regular += 1
			}
			// A package can be counted as both regular and hidden if it has both called and uncalled vulnerabilities.
			if len(pkg.HiddenVulns) != 0 {
				sourceResult.PackageTypeCount.Hidden += 1
			}
			if pkg.Deprecated {
				sourceResult.PkgDeprecatedCount += 1
			}
		}

		sourceResult.VulnCount = countDistinctVulns(packages)

		// Sort packageResults to ensure consistent output
		slices.SortFunc(packages, func(a, b PackageResult) int {
			return cmp.Or(
				cmp.Compare(a.Name, b.Name),
				cmp.Compare(a.InstalledVersion, b.InstalledVersion),
				cmp.Compare(a.Commit, b.Commit),
				cmp.Compare(a.LayerDetail.LayerIndex, b.LayerDetail.LayerIndex),
				cmp.Compare(a.OSPackageName, b.OSPackageName),
			)
		})
		sourceResult.Packages = packages
		sourceResults[ecosystem] = sourceResult
	}

	return sourceResults
}

// installedName returns the binary package name for OS packages, and the package
// name otherwise.
func (p PackageResult) installedName() string {
	return cmp.Or(p.OSPackageName, p.Name)
}

// FindingKey identifies a vulnerability within a source. Binary packages that
// share an OSV lookup have the same key for the same vulnerability.
func (p PackageResult) FindingKey(vuln VulnResult) string {
	return strings.Join([]string{p.Name, p.InstalledVersion, p.Commit, vuln.ID}, "|")
}

// PackageGroup is a package to display, combining the binary packages that only
// differ by name because they were built from the same source package.
type PackageGroup struct {
	PackageResult

	// BinaryNames is only set if Name is a source package name that the installed
	// binary packages don't all share.
	BinaryNames []string
}

func (g PackageGroup) isSourcePackage() bool {
	return len(g.BinaryNames) > 0
}

// binariesSuffix returns text to add after the package name, such as
// " (binary package: libc6)", or an empty string if it isn't a source package.
func (g PackageGroup) binariesSuffix() string {
	if !g.isSourcePackage() {
		return ""
	}

	return fmt.Sprintf(" (binary %s: %s)", Form(len(g.BinaryNames), "package", "packages"), strings.Join(g.BinaryNames, ", "))
}

func (g PackageGroup) nameWithBinaries() string {
	return g.Name + g.binariesSuffix()
}

// groupBinaryPackages groups packages that have been sorted by name.
func groupBinaryPackages(packages []PackageResult) []PackageGroup {
	var groups []PackageGroup

nextPackage:
	for _, pkg := range packages {
		for i := len(groups) - 1; i >= 0 && groups[i].Name == pkg.Name; i-- {
			if groups[i].differsOnlyByBinaryName(pkg) {
				groups[i].BinaryNames = append(groups[i].BinaryNames, pkg.installedName())

				continue nextPackage
			}
		}
		groups = append(groups, PackageGroup{PackageResult: pkg, BinaryNames: []string{pkg.installedName()}})
	}

	for i, group := range groups {
		if len(group.BinaryNames) == 1 && group.BinaryNames[0] == group.Name {
			groups[i].BinaryNames = nil
		}
	}

	return groups
}

func (p PackageResult) differsOnlyByBinaryName(other PackageResult) bool {
	sameVuln := func(a, b VulnResult) bool { return a.ID == b.ID }

	return p.Name == other.Name &&
		p.InstalledVersion == other.InstalledVersion &&
		p.Commit == other.Commit &&
		p.LayerDetail.LayerIndex == other.LayerDetail.LayerIndex &&
		p.Deprecated == other.Deprecated &&
		slices.Equal(p.LicenseViolations, other.LicenseViolations) &&
		slices.EqualFunc(p.RegularVulns, other.RegularVulns, sameVuln) &&
		slices.EqualFunc(p.HiddenVulns, other.HiddenVulns, sameVuln)
}

// processPackage processes vulnerability information for a given package
// and generates a structured output result.
//
// This function processes the vulnerability groups, updates vulnerability details,
// and constructs the final output result for the package, including details about
// called and uncalled vulnerabilities, fixable counts, and layer information (if available).
func processPackage(vulnPkg models.PackageVulns) PackageResult {
	regularVulnMap, hiddenVulnMap := processVulnGroups(vulnPkg)
	updateVuln(regularVulnMap, vulnPkg)
	updateVuln(hiddenVulnMap, vulnPkg)

	regularVulnList := getVulnList(regularVulnMap)
	hiddenVulnList := getVulnList(hiddenVulnMap)

	count := calculateCount(regularVulnList, hiddenVulnList)

	packageFixedVersion := calculatePackageFixedVersion(vulnPkg.Package.Ecosystem, regularVulnList)

	packageResult := PackageResult{
		Name:              vulnPkg.Package.Name,
		OSPackageName:     vulnPkg.Package.OSPackageName,
		InstalledVersion:  vulnPkg.Package.Version,
		Commit:            vulnPkg.Package.Commit,
		FixedVersion:      packageFixedVersion,
		RegularVulns:      regularVulnList,
		HiddenVulns:       hiddenVulnList,
		VulnCount:         count,
		Licenses:          vulnPkg.Licenses,
		LicenseViolations: vulnPkg.LicenseViolations,
		DepGroups:         vulnPkg.DepGroups,
		Deprecated:        vulnPkg.Package.Deprecated,
	}

	return packageResult
}

// processVulnGroups processes vulnerability groups within a package.
//
// Returns:
//
//	regularVulnMap: A map of regular vulnerabilities, keyed by their representative ID.
//	hiddenVulnMap: A map of unimportant vulnerabilities, keyed by their representative ID.
func processVulnGroups(vulnPkg models.PackageVulns) (map[string]VulnResult, map[string]VulnResult) {
	regularVulnMap := make(map[string]VulnResult)
	hiddenVulnMap := make(map[string]VulnResult)

	for _, group := range vulnPkg.Groups {
		representID := group.IDs[0]
		var aliases []string
		if len(group.Aliases) > 0 && slices.Contains(group.Aliases, representID) {
			for _, val := range group.Aliases {
				if val != representID {
					aliases = append(aliases, val)
				}
			}
		}

		vuln := VulnResult{
			ID:                representID,
			GroupIDs:          group.IDs,
			Aliases:           aliases,
			SeverityScore:     group.MaxSeverity,
			EcosystemPriority: group.EcosystemPriority,
		}

		vuln.SeverityRating, _ = severity.CalculateRating(vuln.SeverityScore)
		if vuln.SeverityRating == severity.UnknownRating {
			vuln.SeverityScore = "N/A"
		}

		if group.IsCalled() && !group.IsGroupUnimportant() {
			vuln.VulnAnalysisType = VulnTypeRegular
			regularVulnMap[representID] = vuln
		} else if group.IsGroupUnimportant() {
			vuln.VulnAnalysisType = VulnTypeUnimportant
			hiddenVulnMap[representID] = vuln
		} else if !group.IsCalled() {
			vuln.VulnAnalysisType = VulnTypeUncalled
			hiddenVulnMap[representID] = vuln
		}
	}

	return regularVulnMap, hiddenVulnMap
}

// updateVuln updates each vulnerability info in vulnMap from the details of vulnPkg.Vulnerabilities.
func updateVuln(vulnMap map[string]VulnResult, vulnPkg models.PackageVulns) {
	for _, vuln := range vulnPkg.Vulnerabilities {
		fixable, fixedVersion := getNextFixVersion(vuln.GetAffected(), vulnPkg.Package.Version, vulnPkg.Package.Name, vulnPkg.Package.Ecosystem)
		if outputVuln, exist := vulnMap[vuln.GetId()]; exist {
			outputVuln.FixedVersion = fixedVersion
			outputVuln.IsFixable = fixable
			outputVuln.Description = vuln.GetSummary()
			if outputVuln.Description == "" {
				outputVuln.Description = vuln.GetDetails()
			}
			vulnMap[vuln.GetId()] = outputVuln
		}
	}
}

func getVulnList(vulnMap map[string]VulnResult) []VulnResult {
	vulnList := make([]VulnResult, 0, len(vulnMap))
	for _, vuln := range vulnMap {
		vulnList = append(vulnList, vuln)
	}

	// Sort projectResults to ensure consistent output
	slices.SortFunc(vulnList, func(a, b VulnResult) int {
		return identifiers.IDSortFunc(a.ID, b.ID)
	})

	return vulnList
}

// getNextFixVersion finds the next fixed version for a given vulnerability.
// returns a boolean value indicating whether a fixed version is available.
func getNextFixVersion(allAffected []*osvschema.Affected, installedVersion string, installedPackage string, ecosystem string) (bool, string) {
	ecosystemPrefix, _, _ := strings.Cut(ecosystem, ":")
	vp, err := semantic.Parse(installedVersion, ecosystemPrefix)
	if err != nil {
		return false, VersionUnsupported
	}

	minFixVersion := UnfixedDescription
	for _, affected := range allAffected {
		if affected.GetPackage().GetName() != installedPackage || removeVariants(affected.GetPackage().GetEcosystem()) != ecosystem {
			continue
		}
		for _, affectedRange := range affected.GetRanges() {
			for _, affectedEvent := range affectedRange.GetEvents() {
				order, _ := vp.CompareStr(affectedEvent.GetFixed())
				// Skip if it's not a fix version event or the installed version is greater than the fix version.
				if affectedEvent.GetFixed() == "" || order > 0 {
					continue
				}

				order, _ = semantic.MustParse(affectedEvent.GetFixed(), ecosystemPrefix).CompareStr(minFixVersion)
				// Find the minimum fix version
				if minFixVersion == UnfixedDescription || order < 0 {
					minFixVersion = affectedEvent.GetFixed()
				}
			}
		}
	}

	hasFixedVersion := minFixVersion != UnfixedDescription // Check if a fix is found

	return hasFixedVersion, minFixVersion
}

// calculatePackageFixedVersion determines the highest version that resolves the most known vulnerabilities for a package.
func calculatePackageFixedVersion(ecosystem string, allVulns []VulnResult) string {
	ecosystemPrefix, _, _ := strings.Cut(ecosystem, ":")
	maxFixVersion := ""
	var vp semantic.Version
	for _, vuln := range allVulns {
		// Skip vulnerabilities without a fixed version.
		if !vuln.IsFixable {
			continue
		}

		if maxFixVersion == "" {
			maxFixVersion = vuln.FixedVersion
			// maxFixVersion will always be valid as it comes from a parsable vulnerability fixed version.
			// If the fixed version was invalid, 'IsFixable' will be marked as false and will be skipped.
			vp = semantic.MustParse(maxFixVersion, ecosystemPrefix)

			continue
		}

		order, _ := vp.CompareStr(vuln.FixedVersion)
		// Update if the current vulnerability's fixed version is higher
		if order < 0 {
			maxFixVersion = vuln.FixedVersion
			vp = semantic.MustParse(maxFixVersion, ecosystemPrefix)
		}
	}

	// Default to UnfixedDescription if no fix version is found.
	if maxFixVersion == "" {
		maxFixVersion = UnfixedDescription
	}

	return maxFixVersion
}

// Add adds the counts from another VulnCount to the receiver.
func (v *VulnCount) Add(other VulnCount) {
	v.SeverityCount.Add(other.SeverityCount)
	v.AnalysisCount.Add(other.AnalysisCount)
	v.FixableCount.Add(other.FixableCount)
}

// Add adds the counts from another SeverityCount to the receiver.
func (c *SeverityCount) Add(other SeverityCount) {
	c.Critical += other.Critical
	c.High += other.High
	c.Medium += other.Medium
	c.Low += other.Low
	c.Unknown += other.Unknown
}

// Add adds the counts from another CallAnalysisCount to the receiver.
func (c *AnalysisCount) Add(other AnalysisCount) {
	c.Regular += other.Regular
	c.Hidden += other.Hidden
}

// Add adds the counts from another FixableCount to the receiver.
func (c *FixableCount) Add(other FixableCount) {
	c.Fixed += other.Fixed
	c.UnFixed += other.UnFixed
}

func (vt VulnAnalysisType) String() string {
	switch vt {
	case VulnTypeRegular:
		return "Regular"
	case VulnTypeUncalled:
		return "Uncalled"
	case VulnTypeUnimportant:
		return "Unimportant"
	default:
		return "Unknown"
	}
}

func getFilteredVulnReasons(vulns []VulnResult) string {
	reasonMap := make(map[string]bool)
	for _, vuln := range vulns {
		if vuln.VulnAnalysisType != VulnTypeRegular {
			reasonMap[vuln.VulnAnalysisType.String()] = true
		}
	}

	reasons := make([]string, 0, len(reasonMap))
	for reason := range reasonMap {
		reasons = append(reasons, reason)
	}

	slices.Sort(reasons)

	return strings.Join(reasons, ", ")
}

func getBaseImageName(baseImageInfo BaseImageGroupInfo) string {
	if len(baseImageInfo.BaseImageInfo) > 0 {
		return baseImageInfo.BaseImageInfo[0].Name
	}

	return ""
}

func increaseSeverityCount(severityCount SeverityCount, severityType severity.Rating) SeverityCount {
	switch severityType {
	case severity.CriticalRating:
		severityCount.Critical += 1
	case severity.HighRating:
		severityCount.High += 1
	case severity.MediumRating:
		severityCount.Medium += 1
	case severity.LowRating:
		severityCount.Low += 1
	case severity.UnknownRating:
		severityCount.Unknown += 1
	}

	return severityCount
}

func isOSEcosystem(ecosystem string) bool {
	for _, image := range osEcosystems {
		if strings.HasPrefix(ecosystem, image) {
			return true
		}
	}

	return false
}

func getVulnTypeSummary(result []EcosystemResult) VulnTypeSummary {
	var vulnTypeSummary VulnTypeSummary

	for _, ecosystem := range result {
		for _, source := range ecosystem.Sources {
			if ecosystem.IsOS {
				vulnTypeSummary.OS += source.VulnCount.AnalysisCount.Regular
			} else {
				vulnTypeSummary.Project += source.VulnCount.AnalysisCount.Regular
			}
			vulnTypeSummary.Hidden += source.VulnCount.AnalysisCount.Hidden
		}
	}

	vulnTypeSummary.All = vulnTypeSummary.OS + vulnTypeSummary.Project

	return vulnTypeSummary
}

func getPackageTypeCount(result []EcosystemResult) AnalysisCount {
	var packageCount AnalysisCount

	for _, ecosystem := range result {
		for _, source := range ecosystem.Sources {
			packageCount.Regular += source.PackageTypeCount.Regular
			packageCount.Hidden += source.PackageTypeCount.Hidden
		}
	}

	return packageCount
}

// countDistinctVulns counts the vulnerabilities in packages from the same source,
// counting those shared by several binary packages once. A vulnerability that is
// hidden for only some of those packages is counted as regular.
func countDistinctVulns(packages []PackageResult) VulnCount {
	regular := make(map[string]VulnResult)
	hidden := make(map[string]VulnResult)
	for _, pkg := range packages {
		for _, vuln := range pkg.RegularVulns {
			regular[pkg.FindingKey(vuln)] = vuln
		}
		for _, vuln := range pkg.HiddenVulns {
			hidden[pkg.FindingKey(vuln)] = vuln
		}
	}
	for key := range regular {
		delete(hidden, key)
	}

	return calculateCount(slices.Collect(maps.Values(regular)), slices.Collect(maps.Values(hidden)))
}

// calculateCount calculates the vulnerability counts based on the provided
// lists of regular and hidden vulnerabilities.
func calculateCount(regularVulnList, hiddenVulnList []VulnResult) VulnCount {
	var count VulnCount

	for _, vuln := range regularVulnList {
		if vuln.IsFixable {
			count.FixableCount.Fixed += 1
		} else {
			count.FixableCount.UnFixed += 1
		}

		count.SeverityCount = increaseSeverityCount(count.SeverityCount, vuln.SeverityRating)
	}
	count.AnalysisCount.Regular = len(regularVulnList)
	count.AnalysisCount.Hidden = len(hiddenVulnList)

	return count
}

// formatLayerCommand formats the layer command output for better readability.
// It replaces the unreadable file ID with "UNKNOWN" and extracting the ID separately.
func formatLayerCommand(command string) []string {
	command = cleanupSpaces(command)
	re := cachedregexp.MustCompile(`(dir|file):([a-f0-9]+)`)
	match := re.FindStringSubmatch(command)

	if len(match) > 2 {
		prefix := match[1] // Capture "dir" or "file"
		hash := match[2]   // Capture the hash ID
		newCommand := re.ReplaceAllString(command, prefix+":UNKNOWN")

		return []string{newCommand, "File ID: " + hash}
	}

	return []string{command, ""}
}

// cleanupSpaces uses a regular expression to replace multiple spaces with a single space.
func cleanupSpaces(s string) string {
	re := cachedregexp.MustCompile(`\s+`)
	s = re.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)

	return s
}

func printSummary(result Result, out io.Writer) {
	packageForm := Form(result.PackageTypeCount.Regular, "package", "packages")
	vulnerabilityForm := Form(result.VulnTypeSummary.All, "vulnerability", "vulnerabilities")
	fixedVulnForm := Form(result.VulnCount.FixableCount.Fixed, "vulnerability", "vulnerabilities")
	ecosystemForm := Form(len(result.Ecosystems), "ecosystem", "ecosystems")

	summary := fmt.Sprintf(
		"Total %[1]d %[10]s affected by %[2]d known %[11]s (%[3]s, %[4]s, %[5]s, %[6]s, %[7]s) from %[8]s.\n"+
			"%[9]d %[12]s can be fixed.\n",
		result.PackageTypeCount.Regular,
		result.VulnTypeSummary.All,
		text.FgRed.Sprintf("%d Critical", result.VulnCount.SeverityCount.Critical),
		text.FgHiYellow.Sprintf("%d High", result.VulnCount.SeverityCount.High),
		text.FgYellow.Sprintf("%d Medium", result.VulnCount.SeverityCount.Medium),
		text.FgHiCyan.Sprintf("%d Low", result.VulnCount.SeverityCount.Low),
		text.FgCyan.Sprintf("%d Unknown", result.VulnCount.SeverityCount.Unknown),
		text.FgGreen.Sprintf("%d %s", len(result.Ecosystems), ecosystemForm),
		result.VulnCount.FixableCount.Fixed,

		packageForm,
		vulnerabilityForm,
		fixedVulnForm,
	)
	fmt.Fprintln(out, summary)
}

func printPkgDeprecatedSummary(result Result, out io.Writer) {
	packageForm := Form(result.PkgDeprecatedCount, "package", "packages")
	summary := fmt.Sprintf("Total %d %s deprecated.\n", result.PkgDeprecatedCount, packageForm)
	fmt.Fprintln(out, summary)
}

func getInstalledVersionOrCommit(pkg PackageResult) string {
	result := pkg.InstalledVersion
	if result == "" && pkg.Commit != "" {
		result = results.GetShortCommit(pkg.Commit)
	}

	return result
}

func isOSResult(sourceType models.SourceType) bool {
	return sourceType == models.SourceTypeOSPackage
}

func containsOSResult(result Result) bool {
	for _, ecosystem := range result.Ecosystems {
		for _, source := range ecosystem.Sources {
			if isOSResult(source.Type) {
				return true
			}
		}
	}

	return false
}

func ecosystemHasRegVuln(ecosystem EcosystemResult) bool {
	for _, source := range ecosystem.Sources {
		if source.PackageTypeCount.Regular > 0 || source.LicenseViolationsCount > 0 {
			return true
		}
	}

	return false
}

func removeVariants(ecosystem string) string {
	if strings.Contains(ecosystem, "Ubuntu") {
		ecosystem := strings.ReplaceAll(strings.ReplaceAll(ecosystem, ":Pro", ""), ":LTS", "")
		return ecosystem
	}

	return ecosystem
}

func formatHiddenVulnsPrompt(hiddenVulns int) string {
	return fmt.Sprintf("Hiding %d number of vulnerabilities deemed unimportant, use --all-vulns to show them.", hiddenVulns)
}

func GetContainerScanningHeader(result Result) string {
	if !result.IsContainerScanning {
		return ""
	}

	header := fmt.Sprintf("Container Scanning Result (%s)", result.ImageInfo.OS)

	var baseImageName string
	for _, baseImage := range result.ImageInfo.AllBaseImages {
		if baseImage.Index == 1 {
			baseImageName = getBaseImageName(baseImage)
			break
		}
	}

	if baseImageName != "" {
		header += fmt.Sprintf(" (Based on %q image)", baseImageName)
	}

	return header
}
