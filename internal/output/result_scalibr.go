package output

import (
	"fmt"
	"strings"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/javalockfile"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	scalibrpurl "github.com/google/osv-scalibr/purl"
	purlutil "github.com/google/osv-scanner/v2/internal/utility/purl"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func convertToScanResult(vulnResult *models.VulnerabilityResults) (*scalibr.ScanResult, error) {
	scanResult := &scalibr.ScanResult{}

	for _, source := range vulnResult.Results {
		for _, pkg := range source.Packages {
			inv := pkg.Package.Inventory
			if inv == nil {
				var err error
				inv, err = inventoryFromPackageInfo(pkg.Package)
				if err != nil {
					return nil, err
				}

				inv.Licenses = make([]string, len(pkg.Licenses))
				for i, license := range pkg.Licenses {
					inv.Licenses[i] = string(license)
				}
			}

			scanResult.Inventory.Packages = append(scanResult.Inventory.Packages, inv)

			for _, vuln := range pkg.Vulnerabilities {
				scanResult.Inventory.PackageVulns = append(scanResult.Inventory.PackageVulns, &inventory.PackageVuln{
					Vulnerability: vuln,
					Package:       inv,
				})
			}
		}
	}

	return scanResult, nil
}

// inventoryFromPackageInfo constructs a synthetic extractor.Package from a PackageInfo
// for packages that don't have a populated Inventory field (e.g., loaded from osv-scanner.json).
func inventoryFromPackageInfo(pkg models.PackageInfo) (*extractor.Package, error) {
	eco, err := osvecosystem.Parse(pkg.Ecosystem)
	if err != nil {
		return nil, err
	}

	purlType, ok := purlutil.EcosystemToPURLMapper[eco.Ecosystem]
	if !ok {
		return nil, fmt.Errorf("unsupported ecosystem: %s", pkg.Ecosystem)
	}

	inv := &extractor.Package{
		Name:     pkg.Name,
		Version:  pkg.Version,
		PURLType: purlType,
	}

	// Maven names in osv-scanner are "groupId:artifactId".
	// The scalibr Maven PURL converter requires Metadata with GroupID/ArtifactID
	// to produce the correct PURL (pkg:maven/groupId/artifactId@version).
	if purlType == scalibrpurl.TypeMaven {
		parts := strings.SplitN(pkg.Name, ":", 2)
		if len(parts) == 2 {
			inv.Metadata = &javalockfile.Metadata{
				GroupID:    parts[0],
				ArtifactID: parts[1],
			}
		}
	}

	return inv, nil
}
