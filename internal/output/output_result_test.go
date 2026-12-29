package output_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/internal/output"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestPrintOutputResults_WithVulnerabilities(t *testing.T) {
	t.Parallel()

	testOutputWithVulnerabilities(t, func(t *testing.T, args outputTestCaseArgs) {
		t.Helper()

		outputWriter := &bytes.Buffer{}
		err := output.PrintResults(args.vulnResult, outputWriter)

		if err != nil {
			t.Errorf("Error writing output: %s", err)
		}

		testutility.NewSnapshot().MatchText(t, outputWriter.String())
	})
}

func TestBuildResults_ExactEcosystemGrouping(t *testing.T) {
	t.Parallel()

	packageWithVuln := func(name, ecosystem, vulnID string) models.PackageVulns {
		return models.PackageVulns{
			Package: models.PackageInfo{
				Name:      name,
				Version:   "1.0.0",
				Ecosystem: ecosystem,
			},
			Vulnerabilities: []*osvschema.Vulnerability{{Id: vulnID}},
			Groups:          []models.GroupInfo{{IDs: []string{vulnID}}},
		}
	}

	vulnResult := &models.VulnerabilityResults{
		Results: []models.PackageSource{{
			Source: models.SourceInfo{Path: "mixed.sbom", Type: models.SourceTypeSBOM},
			Packages: []models.PackageVulns{
				packageWithVuln("base-package", "Alpine", "OSV-BASE"),
				packageWithVuln("versioned-package", "Alpine:v3.18", "OSV-VERSIONED"),
			},
		}},
	}

	got := make(map[string][]string)
	for _, ecosystem := range output.BuildResults(vulnResult).Ecosystems {
		for _, source := range ecosystem.Sources {
			for _, pkg := range source.Packages {
				got[ecosystem.Name] = append(got[ecosystem.Name], pkg.Name)
			}
		}
	}
	want := map[string][]string{
		"Alpine":       {"base-package"},
		"Alpine:v3.18": {"versioned-package"},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("BuildResults() ecosystem packages mismatch (-want +got):\n%s", diff)
	}
}

func osPackageVulns(binaryName, sourceName, version string, layer int, vulnIDs ...string) models.PackageVulns {
	vulns := make([]*osvschema.Vulnerability, 0, len(vulnIDs))
	groups := make([]models.GroupInfo, 0, len(vulnIDs))
	for _, id := range vulnIDs {
		vulns = append(vulns, &osvschema.Vulnerability{Id: id})
		groups = append(groups, models.GroupInfo{IDs: []string{id}})
	}

	return models.PackageVulns{
		Package: models.PackageInfo{
			Name:          sourceName,
			OSPackageName: binaryName,
			Version:       version,
			Ecosystem:     "Ubuntu:26.04",
			ImageOrigin:   &models.ImageOriginDetails{Index: layer},
		},
		Vulnerabilities: vulns,
		Groups:          groups,
	}
}

// withHiddenVulns marks the vulnerabilities with the given IDs as unimportant.
func withHiddenVulns(pkg models.PackageVulns, vulnIDs ...string) models.PackageVulns {
	for i, group := range pkg.Groups {
		if slices.Contains(vulnIDs, group.IDs[0]) {
			pkg.Groups[i].ExperimentalAnalysis = map[string]models.AnalysisInfo{group.IDs[0]: {Unimportant: true}}
		}
	}

	return pkg
}

func osPackagesResult(packages ...models.PackageVulns) *models.VulnerabilityResults {
	return &models.VulnerabilityResults{
		Results: []models.PackageSource{{
			Source:   models.SourceInfo{Path: "var/lib/dpkg/status", Type: models.SourceTypeOSPackage},
			Packages: packages,
		}},
		ImageMetadata: &models.ImageMetadata{
			OS: "Ubuntu 26.04",
			LayerMetadata: []models.LayerMetadata{
				{DiffID: "sha256:base", BaseImageIndex: 1},
				{DiffID: "sha256:base-update", BaseImageIndex: 1},
				{DiffID: "sha256:app", BaseImageIndex: 0},
			},
			BaseImages: [][]models.BaseImageDetails{{}, {{Name: "ubuntu"}}},
		},
	}
}

func TestBuildResults_SharedSourcePackageVulnCounts(t *testing.T) {
	t.Parallel()

	const baseLayer, baseUpdateLayer, appLayer = 0, 1, 2

	openssl := func(binaryName string, layer int, vulnIDs ...string) models.PackageVulns {
		return osPackageVulns(binaryName, "openssl", "3.5.5", layer, vulnIDs...)
	}

	type counts struct {
		Packages, Vulns, Hidden int
		LayerVulns              []int
		// the first is for layers that aren't part of a base image
		BaseImageVulns []int
	}

	tests := []struct {
		name     string
		packages []models.PackageVulns
		want     counts
	}{
		{
			name: "shared_vulns_are_counted_once",
			packages: []models.PackageVulns{
				openssl("libssl3t64", baseLayer, "USN-1", "USN-2"),
				openssl("openssl-provider-legacy", baseLayer, "USN-1", "USN-2"),
				osPackageVulns("bash", "bash", "5.2", baseLayer, "USN-3"),
			},
			want: counts{Packages: 3, Vulns: 3, LayerVulns: []int{3, 0, 0}, BaseImageVulns: []int{0, 3}},
		},
		{
			name: "first_package_has_vulns_ignored",
			packages: []models.PackageVulns{
				openssl("libssl3t64", baseLayer),
				openssl("openssl-provider-legacy", baseLayer, "USN-1", "USN-2"),
			},
			want: counts{Packages: 1, Vulns: 2, LayerVulns: []int{2, 0, 0}, BaseImageVulns: []int{0, 2}},
		},
		{
			name: "last_package_has_vulns_ignored",
			packages: []models.PackageVulns{
				openssl("openssl-provider-legacy", baseLayer, "USN-1", "USN-2"),
				openssl("libssl3t64", baseLayer),
			},
			want: counts{Packages: 1, Vulns: 2, LayerVulns: []int{2, 0, 0}, BaseImageVulns: []int{0, 2}},
		},
		{
			name: "vuln_hidden_for_one_package_is_counted_as_regular",
			packages: []models.PackageVulns{
				withHiddenVulns(openssl("libssl3t64", baseLayer, "USN-1", "USN-2"), "USN-1", "USN-2"),
				openssl("openssl-provider-legacy", baseLayer, "USN-1"),
			},
			want: counts{Packages: 1, Vulns: 1, Hidden: 1, LayerVulns: []int{1, 0, 0}, BaseImageVulns: []int{0, 1}},
		},
		{
			name: "layers_of_different_base_images_are_each_credited",
			packages: []models.PackageVulns{
				openssl("libssl3t64", baseLayer, "USN-1", "USN-2"),
				openssl("openssl-provider-legacy", appLayer, "USN-1", "USN-2"),
			},
			want: counts{Packages: 2, Vulns: 2, LayerVulns: []int{2, 0, 2}, BaseImageVulns: []int{2, 2}},
		},
		{
			name: "layers_of_the_same_base_image_are_each_credited",
			packages: []models.PackageVulns{
				openssl("libssl3t64", baseLayer, "USN-1", "USN-2"),
				openssl("openssl-provider-legacy", baseUpdateLayer, "USN-1", "USN-2"),
			},
			want: counts{Packages: 2, Vulns: 2, LayerVulns: []int{2, 2, 0}, BaseImageVulns: []int{0, 2}},
		},
		{
			name: "different_versions_are_counted_separately",
			packages: []models.PackageVulns{
				openssl("libssl3t64", baseLayer, "USN-1", "USN-2"),
				osPackageVulns("libssl3", "openssl", "3.0.2", baseLayer, "USN-1"),
			},
			want: counts{Packages: 2, Vulns: 3, LayerVulns: []int{3, 0, 0}, BaseImageVulns: []int{0, 3}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			result := output.BuildResults(osPackagesResult(tt.packages...))
			got := counts{
				Packages:       result.PackageTypeCount.Regular,
				Vulns:          result.VulnTypeSummary.All,
				Hidden:         result.VulnTypeSummary.Hidden,
				BaseImageVulns: make([]int, len(result.ImageInfo.AllBaseImages)),
			}
			for _, layer := range result.ImageInfo.AllLayers {
				got.LayerVulns = append(got.LayerVulns, layer.Count.AnalysisCount.Regular)
			}
			for _, baseImage := range result.ImageInfo.AllBaseImages {
				got.BaseImageVulns[baseImage.Index] = baseImage.Count.AnalysisCount.Regular
			}

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("BuildResults() counts mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func groupedOSPackagesResult() *models.VulnerabilityResults {
	copyleft := osPackageVulns("musl-utils", "musl", "1.2.5", 0, "USN-5")
	copyleft.LicenseViolations = []models.License{"GPL-2.0-or-later"}
	deprecated := osPackageVulns("libpcre3", "pcre", "8.39", 0, "USN-6")
	deprecated.Package.Deprecated = true

	result := osPackagesResult(
		// built from the same source package
		osPackageVulns("openssl-provider-legacy", "openssl", "3.5.5", 0, "USN-1", "USN-2"),
		osPackageVulns("libssl3t64", "openssl", "3.5.5", 0, "USN-1", "USN-2"),
		// the same source package, but in a different layer
		osPackageVulns("libssl-dev", "openssl", "3.5.5", 2, "USN-1", "USN-2"),
		// the same source package, but with its vulnerabilities ignored
		osPackageVulns("openssl", "openssl", "3.5.5", 0),
		// the first has no known source package
		osPackageVulns("coreutils", "coreutils", "9.5", 0, "USN-3"),
		osPackageVulns("gnu-coreutils", "coreutils", "9.7", 0, "USN-3"),
		osPackageVulns("bash", "bash", "5.2", 0, "USN-4"),
		// the rest are pairs from the same source package with different results
		osPackageVulns("musl", "musl", "1.2.5", 0, "USN-5"),
		copyleft,
		osPackageVulns("libpcrecpp0", "pcre", "8.39", 0, "USN-6"),
		deprecated,
		osPackageVulns("zlib1g", "zlib", "1.3.1", 0, "USN-7"),
		withHiddenVulns(osPackageVulns("zlib1g-dev", "zlib", "1.3.1", 0, "USN-7", "USN-8"), "USN-8"),
	)
	result.ExperimentalAnalysisConfig.Licenses.Allowlist = []models.License{"MIT"}

	return result
}

func TestPrintTableResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	output.PrintTableResults(groupedOSPackagesResult(), outputWriter, 0, true)

	testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, text.StripEscape(outputWriter.String()))
}

func TestPrintMarkdownTableResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	output.PrintMarkdownTableResults(groupedOSPackagesResult(), outputWriter, true)

	testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, text.StripEscape(outputWriter.String()))
}

func TestPrintVerticalResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	output.PrintVerticalResults(groupedOSPackagesResult(), outputWriter, true)

	testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, text.StripEscape(outputWriter.String()))
}

func TestPrintHTMLResults_SourcePackages(t *testing.T) {
	t.Parallel()

	outputWriter := &bytes.Buffer{}
	if err := output.PrintHTMLResults(groupedOSPackagesResult(), outputWriter); err != nil {
		t.Fatalf("PrintHTMLResults() error = %v", err)
	}
	html := outputWriter.String()

	for want, count := range map[string]int{
		`class="source-package-tag"`:          8,
		"<li>libssl3t64</li>":                 1,
		"<li>openssl-provider-legacy</li>":    1,
		"<li>libssl-dev</li>":                 1,
		"<li>gnu-coreutils</li>":              1,
		"<li>bash</li>":                       0,
		"<td>libpcre3</td>":                   1,
		`data-finding="openssl|3.5.5||USN-1"`: 2,
	} {
		if got := strings.Count(html, want); got != count {
			t.Errorf("PrintHTMLResults() output contains %q %d times, want %d", want, got, count)
		}
	}
}
