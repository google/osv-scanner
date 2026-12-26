package osvscannerjson_test

import (
	"testing"

	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/scalibrextract/language/osv/osvscannerjson"
)

func TestMetadata_Ecosystem(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		pkg           *extractor.Package
		wantEcosystem string
		wantName      string
	}{
		{
			name: "language_ecosystem",
			pkg: &extractor.Package{
				Name:     "lodash",
				PURLType: purl.TypeNPM,
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "npm"},
			},
			wantEcosystem: "npm",
			wantName:      "lodash",
		},
		{
			name: "debian_ecosystem_without_purl_type",
			pkg: &extractor.Package{
				Name:     "openssl",
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "Debian:12"},
			},
			wantEcosystem: "Debian:12",
			wantName:      "openssl",
		},
		{
			name: "alpine_ecosystem_without_purl_type",
			pkg: &extractor.Package{
				Name:     "openssl",
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "Alpine:v3.18"},
			},
			wantEcosystem: "Alpine:v3.18",
			wantName:      "openssl",
		},
		{
			name: "empty_ecosystem_falls_back_to_purl_type",
			pkg: &extractor.Package{
				Name:     "lodash",
				PURLType: purl.TypeNPM,
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: ""},
			},
			wantEcosystem: "npm",
			wantName:      "lodash",
		},
		{
			name: "invalid_ecosystem_falls_back_to_purl_type",
			pkg: &extractor.Package{
				Name:     "requests",
				PURLType: purl.TypePyPi,
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "pypi"},
			},
			wantEcosystem: "PyPI",
			wantName:      "requests",
		},
		{
			name: "invalid_ecosystem_without_purl_type",
			pkg: &extractor.Package{
				Name:     "openssl",
				Metadata: &osvscannerjson.Metadata{EcosystemRaw: "Debain:12"},
			},
			wantEcosystem: "",
			wantName:      "openssl",
		},
		{
			name: "git_ecosystem_with_repo",
			pkg: &extractor.Package{
				Name:       "openssl@3.5",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "github.com/openssl/openssl"},
				Metadata:   &osvscannerjson.Metadata{EcosystemRaw: "GIT"},
			},
			wantEcosystem: "GIT",
			wantName:      "github.com/openssl/openssl",
		},
		{
			name: "git_ecosystem_without_repo",
			pkg: &extractor.Package{
				Name:       "openssl@3.5",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: ""},
				Metadata:   &osvscannerjson.Metadata{EcosystemRaw: "GIT"},
			},
			wantEcosystem: "GIT",
			wantName:      "openssl@3.5",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := osvutil.ParsePackage(tt.pkg)

			if got.Ecosystem.String() != tt.wantEcosystem {
				t.Errorf("Ecosystem = %q, want %q", got.Ecosystem.String(), tt.wantEcosystem)
			}
			if got.Name != tt.wantName {
				t.Errorf("Name = %q, want %q", got.Name, tt.wantName)
			}
		})
	}
}
