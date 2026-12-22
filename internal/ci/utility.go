// Package ci provides utility functions for CI integration.
package ci

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/google/osv-scanner/v2/internal/scalibrextract/language/osv/osvscannerjson"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func LoadVulnResults(path string) (models.VulnerabilityResults, error) {
	file, err := os.Open(path)
	if err != nil {
		return models.VulnerabilityResults{}, fmt.Errorf("failed to load '%s'", path)
	}
	defer file.Close()
	var value models.VulnerabilityResults
	err = json.NewDecoder(file).Decode(&value)
	if err != nil {
		return models.VulnerabilityResults{}, fmt.Errorf("failed to parse '%s'", path)
	}

	for i := range value.Results {
		for j := range value.Results[i].Packages {
			pv := &value.Results[i].Packages[j]
			pv.Package.Inventory = osvscannerjson.PackageFromResult(path, value.Results[i].Source, pv.Package)

			for _, license := range pv.Licenses {
				pv.Package.Inventory.Licenses = append(pv.Package.Inventory.Licenses, string(license))
			}
		}
	}

	return value, nil
}
