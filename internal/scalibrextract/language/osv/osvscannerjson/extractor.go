// Package osvscannerjson extracts osv-scanner's json output.
package osvscannerjson

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/pkg/models"
)

const (
	// Name is the unique name of this extractor.
	Name = "osv/osvscannerjson"
)

// Extractor extracts osv packages from osv-scanner json output.
type Extractor struct{}

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) {
	return Extractor{}, nil
}

// FileRequired returns true only for osv-scanner-custom.json files,
// since this is specific to the osv-scanner JSON output
func (e Extractor) FileRequired(fapi filesystem.FileAPI) bool {
	return filepath.Base(fapi.Path()) == "osv-scanner-custom.json"
}

// Extract extracts packages from osv-scanner-custom.json files passed through the scan input.
func (e Extractor) Extract(_ context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	parsedResults := models.VulnerabilityResults{}
	err := json.NewDecoder(input.Reader).Decode(&parsedResults)

	if err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract from %s: %w", input.Path, err)
	}

	packages := []*extractor.Package{}
	for _, res := range parsedResults.Results {
		for _, pkg := range res.Packages {
			inv := PackageFromResult(input.Path, res.Source, pkg.Package)

			packages = append(packages, inv)
		}
	}

	return inventory.Inventory{
		Packages: packages,
	}, nil
}

// PackageFromResult builds the inventory for a package from osv-scanner JSON output found at path.
func PackageFromResult(path string, source models.SourceInfo, pkg models.PackageInfo) *extractor.Package {
	purlType := ecosystemToPURLType(pkg.Ecosystem)

	if _, err := osvecosystem.Parse(pkg.Ecosystem); err != nil && purlType == "" {
		cmdlogger.Warnf(
			"%s: package %q has unknown ecosystem %q and will not be checked",
			path, pkg.Name, pkg.Ecosystem,
		)
	}

	inv := &extractor.Package{
		Name:    pkg.Name,
		Version: pkg.Version,
		Metadata: &Metadata{
			EcosystemRaw: pkg.Ecosystem,
			SourceInfo:   source,
		},
		PURLType: purlType,
		Location: extractor.LocationFromPath(path),
		Plugins:  []string{Name},
	}
	if pkg.Commit != "" {
		inv.SourceCode = &extractor.SourceCodeIdentifier{Commit: pkg.Commit}
	}

	return inv
}

func ecosystemToPURLType(eco string) string {
	name, suffix, _ := strings.Cut(eco, ":")

	// todo: implement support for ecosystem-specific suffixes
	if suffix != "" {
		return ""
	}

	switch strings.ToLower(name) {
	case "bitnami":
		return "bitnami"
	case "conancenter":
		return "conan"
	case "cran":
		return "cran"
	case "crates.io":
		return "cargo"
	case "docker hardened images":
		return "dhi"
	case "git":
		return "git"
	case "github actions":
		return "github"
	case "go":
		return "golang"
	case "hackage":
		return "hackage"
	case "hex":
		return "hex"
	case "julia":
		return "julia"
	case "maven":
		return "maven"
	case "npm":
		return "npm"
	case "nuget":
		return "nuget"
	case "opam":
		return "opam"
	case "packagist":
		return "composer"
	case "pub":
		return "pub"
	case "pypi":
		return "pypi"
	case "rubygems":
		return "gem"
	case "swifturl":
		return "swift"
	default:
		return ""
	}
}

var _ filesystem.Extractor = Extractor{}
