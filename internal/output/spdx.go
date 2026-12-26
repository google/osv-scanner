package output

import (
	"encoding/json"
	"io"

	"github.com/google/osv-scalibr/converter/spdx"
	"github.com/google/osv-scanner/v2/pkg/models"
)

// PrintSPDXResults writes results to the provided writer in SPDX format
func PrintSPDXResults(vulnResult *models.VulnerabilityResults, outputWriter io.Writer) error {
	scanResult, err := convertToScanResult(vulnResult)

	if err != nil {
		return err
	}

	// TODO(#1783): Allow user configuration
	doc := spdx.ToSPDX23(scanResult.Inventory, spdx.Config{})

	encoder := json.NewEncoder(outputWriter)
	encoder.SetIndent("", "  ")

	return encoder.Encode(doc)
}
