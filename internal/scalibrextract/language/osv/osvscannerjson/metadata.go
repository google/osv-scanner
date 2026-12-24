package osvscannerjson

import (
	"github.com/google/osv-scalibr/binary/proto/metadata"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	pb "github.com/google/osv-scanner/v2/internal/scalibrextract/language/osv/osvscannerjson/proto"
	"github.com/google/osv-scanner/v2/pkg/models"
)

//nolint:gochecknoinits // Using init to register the metadata is by design
func init() {
	metadata.Register(ToStruct, ToProto)
}

// Metadata holds the metadata for osvscanner.json
type Metadata struct {
	EcosystemRaw string
	SourceInfo   models.SourceInfo
}

var _ extractor.EcosystemProvider = &Metadata{}

// ToProto converts the metadata struct to the OSVScannerJsonMetadata proto.
func ToProto(m *Metadata) *pb.OSVScannerJsonMetadata {
	return &pb.OSVScannerJsonMetadata{
		Ecosystem: m.EcosystemRaw,
		SourceInfo: &pb.SourceInfo{
			Path: m.SourceInfo.Path,
			Type: string(m.SourceInfo.Type),
		},
	}
}

// IsProtoable marks the struct as a metadata type.
func (m *Metadata) IsProtoable() {}

// Ecosystem returns the parsed ecosystem, or an empty value if it is not a known OSV ecosystem.
func (m *Metadata) Ecosystem() osvecosystem.Parsed {
	eco, err := osvecosystem.Parse(m.EcosystemRaw)
	if err != nil {
		return osvecosystem.Parsed{}
	}

	return eco
}

// ToStruct converts the OSVScannerJsonMetadata proto to the Metadata struct.
func ToStruct(m *pb.OSVScannerJsonMetadata) *Metadata {
	return &Metadata{
		EcosystemRaw: m.GetEcosystem(),
		SourceInfo: models.SourceInfo{
			Path: m.GetSourceInfo().GetPath(),
			Type: models.SourceType(m.GetSourceInfo().GetType()),
		},
	}
}
