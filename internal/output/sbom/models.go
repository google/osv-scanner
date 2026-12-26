package sbom

import (
	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/CycloneDX/cyclonedx-go"
)

type CycloneDXVersion int

const (
	CycloneDXVersion14 CycloneDXVersion = iota
	CycloneDXVersion15
	CycloneDXVersion16
	CycloneDXVersion17

	// CycloneDXVersion1 means "latest 1.x version supported"
	CycloneDXVersion1
)

var SpecVersionToSpecVersion = map[CycloneDXVersion]cyclonedx.SpecVersion{
	CycloneDXVersion14: cyclonedx.SpecVersion1_4,
	CycloneDXVersion15: cyclonedx.SpecVersion1_5,
	CycloneDXVersion16: cyclonedx.SpecVersion1_6,
	CycloneDXVersion17: cyclonedx.SpecVersion1_7,
}

const libraryComponentType = "library"

var SeverityMapper = map[osvschema.Severity_Type]cyclonedx.ScoringMethod{
	osvschema.Severity_CVSS_V2: cyclonedx.ScoringMethodCVSSv2,
	osvschema.Severity_CVSS_V3: cyclonedx.ScoringMethodCVSSv3,
	osvschema.Severity_CVSS_V4: cyclonedx.ScoringMethodCVSSv4,
}
