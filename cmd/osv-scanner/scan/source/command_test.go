package source_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/testcmd"
	"github.com/google/osv-scanner/v2/internal/testutility"
)

func TestCommand(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		// one specific supported lockfile
		{
			Name: "one_specific_supported_lockfile",
			Args: []string{"", "source", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		// one specific supported lockfile, explicitly not offline
		{
			Name: "one_specific_supported_lockfile_with_offline_explicitly_false",
			Args: []string{"", "source", "--offline=false", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		// one specific supported sbom with vulns
		{
			Name: "folder_of_supported_sbom_with_vulns",
			Args: []string{"", "source", "./testdata/sbom-insecure/"},
			Exit: 1,
		},
		// one specific supported sbom with only unimportant
		{
			Name: "folder_of_supported_sbom_with_only_unimportant",
			Args: []string{"", "source", "./testdata/sbom-insecure/only-unimportant.spdx.json"},
			Exit: 0,
		},
		// one specific supported sbom with only unimportant but with --all-vulns
		{
			Name: "folder_of_supported_sbom_with_only_unimportant",
			Args: []string{"", "source", "--all-vulns", "./testdata/sbom-insecure/only-unimportant.spdx.json"},
			Exit: 1,
		},
		// one specific supported sbom with vulns
		{
			Name: "one_specific_supported_sbom_with_vulns",
			Args: []string{"", "source", "--sbom", "./testdata/sbom-insecure/alpine.cdx.xml"},
			Exit: 1,
		},
		{
			Name: "one_specific_supported_sbom_with_vulns_using_-L_flag",
			Args: []string{"", "source", "-L", "./testdata/sbom-insecure/alpine.cdx.xml"},
			Exit: 1,

			CassetteName: "TestCommand_one_specific_supported_sbom_with_vulns",
		},
		// one specific supported sbom with vulns and invalid PURLs
		{
			Name: "one_specific_supported_sbom_with_invalid_PURLs",
			Args: []string{"", "source", "--sbom", "./testdata/sbom-insecure/bad-purls.cdx.xml"},
			Exit: 0,
		},
		{
			Name: "one_specific_supported_sbom_with_invalid_PURLs_using_-L_flag",
			Args: []string{"", "source", "-L", "./testdata/sbom-insecure/bad-purls.cdx.xml"},
			Exit: 0,

			CassetteName: "TestCommand_one_specific_supported_sbom_with_invalid_PURLs",
		},
		// one specific supported sbom with duplicate PURLs
		{
			Name: "one_specific_supported_sbom_with_duplicate_PURLs",
			Args: []string{"", "source", "--sbom", "./testdata/sbom-insecure/with-duplicates.cdx.xml"},
			Exit: 1,
		},
		{
			Name: "one_specific_supported_sbom_with_duplicate_PURLs_using_-L_flag",
			Args: []string{"", "source", "-L", "./testdata/sbom-insecure/with-duplicates.cdx.xml"},
			Exit: 1,

			CassetteName: "TestCommand_one_specific_supported_sbom_with_duplicate_PURLs",
		},
		// CycloneDX SBOM with Maven group namespace in PURL
		{
			Name: "CycloneDX_Maven_SBOM_with_group_namespace",
			Args: []string{"", "source", "-L", "./testdata/sbom-grouping/maven-tomcat.cdx.json"},
			Exit: 1,
		},
		// CycloneDX SBOM with npm scope namespace in PURL
		{
			Name: "CycloneDX_npm_SBOM_with_scope_namespace",
			Args: []string{"", "source", "-L", "./testdata/sbom-grouping/npm-scope.cdx.json"},
			Exit: 1,
		},
		// SPDX SBOM with npm scope namespace and Go module ending in /go in PURL
		{
			Name: "SPDX_npm_SBOM_with_scope_namespace",
			Args: []string{"", "source", "-L", "./testdata/sbom-grouping/npm-scope.spdx.json"},
			Exit: 1,
		},
		// one file that does not match the supported sbom file names
		{
			Name: "one_file_that_does_not_match_the_supported_sbom_file_names",
			Args: []string{"", "source", "--sbom", "./testdata/locks-many/composer.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "one_file_that_does_not_match_the_supported_sbom_file_names_using_-L_flag",
			Args: []string{"", "source", "-L", "spdx:./testdata/locks-many/composer.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// one specific unsupported lockfile
		{
			Name: "one_specific_unsupported_lockfile",
			Args: []string{"", "source", "./testdata/locks-many/not-a-lockfile.toml"},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		// all supported lockfiles in the directory should be checked
		{
			Name: "Scan_locks-many",
			Args: []string{"", "source", "./testdata/locks-many"},
			Exit: 0,
		},
		// all supported lockfiles in the directory should be checked
		{
			Name: "all_supported_lockfiles_in_the_directory_should_be_checked",
			Args: []string{"", "source", "./testdata/locks-many-with-invalid"},
			Exit: 127,
		},
		// no lockfiles present in a directory
		{
			Name: "no_lockfiles_without_recursion_or_allow_flag_give_an_error",
			Args: []string{"", "source", "./testdata/locks-none"},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "no_lockfiles_without_recursion_but_with_allow_flag_are_fine",
			Args: []string{"", "source", "--allow-no-lockfiles", "./testdata/locks-none"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "no_lockfiles_with_allow_flag_but_another_error_happens_is_not_fine",
			Args: []string{"", "source", "--allow-no-lockfiles", "./testdata/locks-none-does-not-exist"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "no_lockfiles_with_recursion_but_without_allow_flag_are_fine",
			Args: []string{"", "source", "--recursive", "./testdata/locks-none"},
			Exit: 0,
		},
		{
			Name: "no_lockfiles_with_recursion_and_with_allow_flag_are_fine",
			Args: []string{"", "source", "--recursive", "--allow-no-lockfiles", "./testdata/locks-none"},
			Exit: 0,
		},
		{
			Name: "no_lockfiles_with_json_and_allow_flag_still_have_results_property",
			Args: []string{"", "source", "--format", "json", "--allow-no-lockfiles", "./testdata/locks-none"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		// only the files in the given directories are checked by default (no recursion)
		{
			Name: "only_the_files_in_the_given_directories_are_checked_by_default_no_recursion",
			Args: []string{"", "source", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		// nested directories are checked when `--recursive` is passed
		{
			Name: "nested_directories_are_checked_when_--recursive_is_passed",
			Args: []string{"", "source", "--recursive", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		// .gitignored files
		{
			Name: ".gitignored_files",
			Args: []string{"", "source", "--recursive", "./testdata/locks-gitignore"},
			Exit: 0,
		},
		// ignoring .gitignore
		{
			Name: "ignoring_.gitignore",
			Args: []string{"", "source", "--recursive", "--no-ignore", "./testdata/locks-gitignore"},
			Exit: 0,
		},
		// experimental exclude flag tests
		{
			Name: "exclude_with_exact_directory_name",
			Args: []string{"", "source", "--recursive", "--x-exclude=nested", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "exclude_with_exact_directory_name_using_deprecated_flag",
			Args: []string{"", "source", "--recursive", "--experimental-exclude=nested", "./testdata/locks-one-with-nested"},
			Exit: 0,

			CassetteName: "TestCommand_exclude_with_exact_directory_name",
		},
		{
			Name: "exclude_with_glob_pattern",
			Args: []string{"", "source", "--recursive", "--x-exclude=g:**/nested/**", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "exclude_with_regex_pattern",
			Args: []string{"", "source", "--recursive", "--x-exclude=r:/nested$", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "exclude_with_invalid_regex_returns_error",
			Args: []string{"", "source", "--x-exclude=r:[invalid", "./testdata/locks-many"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "exclude_with_multiple_exact_directories",
			Args: []string{"", "source", "--recursive", "--x-exclude=nested", "--x-exclude=other", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "exclude_with_multiple_pattern_types",
			Args: []string{"", "source", "--recursive", "--x-exclude=nested", "--x-exclude=g:**/vendor/**", "--x-exclude=r:\\.cache$", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "json_output",
			Args: []string{"", "source", "--format", "json", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		// output format: sarif
		{
			Name: "Empty_sarif_output",
			Args: []string{"", "source", "--format", "sarif", "./testdata/locks-many/composer.lock"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.ReplacePartialFingerprintHash,
			},
			Exit: 0,
		},
		{
			Name: "Sarif_with_vulns",
			Args: []string{"", "source", "--format", "sarif", "./testdata/locks-many-with-insecure/package-lock.json"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.ReplacePartialFingerprintHash,
			},
			Exit: 1,
		},
		// output format: gh-annotations
		{
			Name: "Empty_gh-annotations_output",
			Args: []string{"", "source", "--format", "gh-annotations", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "gh-annotations_with_vulns",
			Args: []string{"", "source", "--format", "gh-annotations", "./testdata/locks-many-with-insecure/package-lock.json"},
			Exit: 1,
		},
		// output format: markdown table
		{
			Name: "output_format_markdown_table",
			Args: []string{"", "source", "--format", "markdown", "./testdata/locks-many-with-insecure/package-lock.json"},
			Exit: 1,
		},
		// output format: cyclonedx 1.x
		{
			Name: "Empty_cyclonedx_1_output",
			Args: []string{"", "source", "--format", "cyclonedx-1", "./testdata/locks-many/composer.lock"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.NormalizeCreateDateCycloneDX,
			},
			Exit: 0,
		},
		{
			Name: "cyclonedx_1_output",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "cyclonedx-1", "--all-packages", "./testdata/locks-insecure"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.NormalizeCreateDateCycloneDX,
			},
			Exit: 1,
		},
		// output format: cyclonedx 1.4
		{
			Name: "Empty_cyclonedx_1.4_output",
			Args: []string{"", "source", "--format", "cyclonedx-1-4", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "cyclonedx_1.4_output",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "cyclonedx-1-4", "--all-packages", "./testdata/locks-insecure"},
			Exit: 1,
		},
		// output format: cyclonedx 1.5
		{
			Name: "Empty_cyclonedx_1.5_output",
			Args: []string{"", "source", "--format", "cyclonedx-1-5", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "cyclonedx_1.5_output",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "cyclonedx-1-5", "--all-packages", "./testdata/locks-insecure"},
			Exit: 1,
		},
		// output format: cyclonedx 1.6
		{
			Name: "Empty_cyclonedx_1.6_output",
			Args: []string{"", "source", "--format", "cyclonedx-1-6", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "cyclonedx_1.6_output",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "cyclonedx-1-6", "--all-packages", "./testdata/locks-insecure"},
			Exit: 1,
		},
		// output format: cyclonedx 1.7
		{
			Name: "Empty_cyclonedx_1.7_output",
			Args: []string{"", "source", "--format", "cyclonedx-1-7", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "cyclonedx_1.7_output",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "cyclonedx-1-7", "--all-packages", "./testdata/locks-insecure"},
			Exit: 1,
		},
		// output format: spdx 2.3
		{
			Name: "Empty_spdx_2.3_output",
			Args: []string{"", "source", "--format", "spdx-2-3", "./testdata/locks-many/composer.lock"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.NormalizeCreateDateSPDX,
			},
			Exit: 0,
		},
		{
			Name: "spdx_2.3_output", // SPDX does not support outputting vulnerabilties
			Args: []string{"", "source", "--config=./testdata/osv-scanner-empty-config.toml", "--format", "spdx-2-3", "--all-packages", "./testdata/locks-insecure"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.NormalizeCreateDateSPDX,
				testutility.NormalizeFileIDsSPDX,
				testutility.NormalizeRelationshipFileIDsSPDX,
				testutility.NormalizeChecksumsSPDX,
			},
			Exit: 1,
		},
		// output format: unsupported
		{
			Name: "output_format_unsupported",
			Args: []string{"", "source", "--format", "unknown", "./testdata/locks-many/composer.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// one specific supported lockfile with ignore
		{
			Name: "one_specific_supported_lockfile_with_ignore",
			Args: []string{"", "source", "./testdata/locks-test-ignore/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "invalid_--verbosity_value",
			Args: []string{"", "source", "--verbosity", "unknown", "./testdata/locks-many/composer.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "verbosity_level_error",
			Args: []string{"", "source", "--verbosity", "error", "--format", "table", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "verbosity_level_info",
			Args: []string{"", "source", "--verbosity", "info", "--format", "table", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "PURL_SBOM_case_sensitivity_api",
			Args: []string{"", "source", "--format", "table", "./testdata/sbom-insecure/alpine.cdx.xml"},
			Exit: 1,
		},
		{
			Name: "PURL_SBOM_case_sensitivity_local",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--format", "table", "./testdata/sbom-insecure/alpine.cdx.xml"},
			Exit: 1,

			CassetteName: testcmd.NoInteractions,
		},
		// Go project with an overridden go version and licenses
		{
			Name: "Go_project_with_an_overridden_go_version_and_licenses",
			Args: []string{"", "source", "--config=./testdata/go-project/go-version-config.toml", "--licenses", "./testdata/go-project"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		// Go project with an overridden go version
		{
			Name: "Go_project_with_an_overridden_go_version",
			Args: []string{"", "source", "--config=./testdata/go-project/go-version-config.toml", "./testdata/go-project"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		// Go project with an overridden go version, recursive
		{
			Name: "Go_project_with_an_overridden_go_version_recursive",
			Args: []string{"", "source", "--config=./testdata/go-project/go-version-config.toml", "-r", "./testdata/go-project"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		// Go project with an overridden go version, when scanning the go.mod version
		{
			Name: "Go_project_with_an_overridden_go_version_and_go_mod_version_scanning",
			Args: []string{"", "source", "--config=./testdata/go-project-scan-go-mod-version/go-version-config.toml", "--no-call-analysis=go", "./testdata/go-project-scan-go-mod-version"},
			Exit: 1,
		},
		// broad config file that overrides a whole ecosystem
		{
			Name: "config_file_can_be_broad",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-composite-config.toml", "--licenses=MIT", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-flutter-deps.json", "./testdata/locks-many-with-insecure", "./testdata/locks-insecure", "./testdata/maven-transitive"},
			Exit: 1,
		},
		// ignored vulnerabilities and packages without a reason should be called out
		{
			Name: "ignores_without_reason_should_be_explicitly_called_out",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-reasonless-ignores-config.toml", "./testdata/locks-many-with-insecure/package-lock.json", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		// invalid config file
		{
			Name: "config_file_is_invalid",
			Args: []string{"", "source", "./testdata/config-invalid"},
			Exit: 130,
		},
		// config file with unknown keys
		{
			Name: "config_files_cannot_have_unknown_keys",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-unknown-config.toml", "./testdata/locks-many"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// config file with invalid regex in package override
		{
			Name: "config_file_with_invalid_regex",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-invalid-regex-config.toml", "./testdata/locks-many"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// config file with multiple ignores with the same id
		{
			Name: "config_files_should_not_have_multiple_ignores_with_the_same_id",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-duplicate-config.toml", "./testdata/locks-many"},
			Exit: 0,
		},
		// a bunch of requirements.txt files with different names
		// --no-resolve is used as transitive resolution tests are in a separate section
		{
			Name: "requirements.txt_can_have_all_kinds_of_names",
			Args: []string{"", "source", "./testdata/locks-requirements", "--no-resolve"},
			Exit: 1,
		},
		{
			Name: "go_packages_in_osv-scanner.json_format",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner.json"},
			Exit: 1,
		},
		{
			Name: "os_packages_in_osv-scanner.json_format",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-os-packages.json"},
			Exit: 1,
		},
		{
			Name: "unknown_ecosystems_in_osv-scanner.json_format",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-unknown-ecosystems.json"},
			Exit: 1,
		},
		{
			Name: "Scan_locks-dotnet",
			Args: []string{"", "source", "./testdata/locks-dotnet"},
			Exit: 1,
		},
		{
			Name: "help",
			Args: []string{"", "source", "--help"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_Config_UnusedIgnores(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "unused_ignores_are_reported_with_specific_config_and_file",
			Args: []string{"", "source", "--config", "testdata/osv-scanner-partial-ignores-config.toml", "testdata/sbom-insecure/alpine.cdx.xml"},
			Exit: 1,
		},
		{
			Name: "unused_ignores_are_reported_with_specific_config_and_multiple_files",
			Args: []string{"", "source", "--config", "testdata/osv-scanner-partial-ignores-config.toml", "testdata/sbom-insecure/alpine.cdx.xml", "testdata/sbom-insecure/postgres-stretch.cdx.xml"},
			Exit: 1,
		},
		{
			Name: "unused_ignores_are_reported_with_specific_config_and_file",
			Args: []string{"", "source", "--config", "testdata/osv-scanner-partial-ignores-config.toml", "testdata/sbom-insecure"},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_Config_UnusedOverrides(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "unexpired_license_overrides_usage_not_reported_by_default",
			Args: []string{
				"", "source",
				"--config=./testdata/osv-scanner-expired-overrides-config.toml",
				"./testdata/locks-many-with-insecure",
				"./testdata/locks-insecure",
			},
			Exit: 1,
		},
		{
			Name: "unused_license_overrides_reported_when_checking_licenses",
			Args: []string{
				"", "source",
				"--config=./testdata/osv-scanner-expired-overrides-config.toml",
				"--licenses=MIT",
				"./testdata/locks-many-with-insecure",
				"./testdata/locks-insecure",
			},
			Exit: 1,
		},
		{
			Name: "unused_license_overrides_reported_when_summarizing_licenses",
			Args: []string{
				"", "source",
				"--config=./testdata/osv-scanner-expired-overrides-config.toml",
				"--licenses=MIT",
				"./testdata/locks-many-with-insecure",
				"./testdata/locks-insecure",
			},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_JavareachArchive(t *testing.T) {
	t.Parallel()

	// testutility.SkipIfShort(t)
	testutility.Skip(t, "Skipping for now as Maven is enforcing stricter 429s")

	tests := []testcmd.Case{
		{
			Name: "jars_can_be_scanned_without_call_analysis",
			Args: []string{"", "source", "--all-vulns", "--x-plugins=artifact", "./testdata/artifact/javareach_test.jar"},
			Exit: 1,
		},
		{
			Name: "jars_can_be_scanned_with_call_analysis",
			Args: []string{"", "source", "--call-analysis=jar", "--all-vulns", "--x-plugins=artifact", "./testdata/artifact/javareach_test.jar"},
			Exit: 1,
		},
		{
			Name: "jars_can_be_scanned_with_call_analysis_and_disabled_enricher",
			Args: []string{"", "source", "--call-analysis=jar", "--x-disable-plugins=reachability/java", "--all-vulns", "--x-plugins=artifact", "./testdata/artifact/javareach_test.jar"},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_HomebrewWithAnnotators(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		testutility.Skip(t, "The detector in this test does not work on windows")
	}

	tests := []testcmd.Case{
		{
			Name: "homebrew_extractor_via_artifact_plugin",
			Args: []string{"", "source", "-r", "--no-ignore", "--x-plugins=artifact", "./testdata/homebrew/Cellar/"},
			Exit: 1,
		},
		{
			Name: "homebrew_extractor_explicitly_enabled_with_annotator",
			Args: []string{"", "source", "-r", "--no-ignore", "--x-plugins=os/homebrew", "--x-plugins=misc/brew-source", "./testdata/homebrew/Cellar/"},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_ExplicitExtractors_WithDefaults(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "empty_plugins_flag_does_default",
			Args: []string{"", "source", "--x-plugins="},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_specified_individually",
			Args: []string{
				"", "source",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--x-disable-plugins=sbom",
			},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_specified_together",
			Args: []string{
				"", "source",
				"--x-plugins=sbom/spdx,sbom/cdx",
				"--x-disable-plugins=sbom",
			},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_with_presets",
			Args: []string{
				"", "source",
				"--x-plugins=sbom",
				"--x-disable-plugins=sbom",
			},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			// this will scan all the lockfiles as we have not explicitly disabled the
			// default extractors for any of the other lockfiles
			Name: "scanning_directory_with_one_specific_extractor_enabled_and_the_defaults",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			Name: "scanning_directory_with_an_extractor_that_does_not_exist",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-plugins=custom/extractor",
				"--x-disable-plugins=custom/anotherextractor",
				"./testdata/locks-many",
			},
			Exit: 127,
		},
		{
			// this will scan just the package-lock.json and composer.lock files as
			// we've not enabled extractors for any of the other lockfiles
			Name: "scanning_directory_with_a_couple_of_specific_extractors_enabled_individually",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-plugins=php/composerlock",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this will scan just the package-lock.json and composer.lock files as
			// we've not enabled extractors for any of the other lockfiles
			Name: "scanning_directory_with_a_couple_of_specific_extractors_enabled_specified_together",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson,php/composerlock",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this should result in all files within the directory being scanned
			// except for the package-lock.json
			Name: "scanning_directory_with_one_specific_extractor_disabled",
			Args: []string{
				"", "source",
				"--x-disable-plugins=javascript/packagelockjson",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this will scan just the package lock, since we're requested that file specifically
			Name: "scanning_file_with_one_specific_extractor_enabled",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"./testdata/locks-many/package-lock.json",
			},
			Exit: 0,
		},
		{
			// this will result in no issues since we have left the default plugins enabled
			Name: "scanning_file_with_one_different_extractor_enabled",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"./testdata/locks-many/composer.lock",
			},
			Exit: 0,
		},
		{
			// this will result in an error about not being able to determine the extractor
			// since we've requested the file to be parsed with a specific extractor
			// that we've also disabled
			Name: "scanning_file_with_parse_as_but_specific_extractor_disabled",
			Args: []string{
				"", "source",
				"--x-disable-plugins=javascript/packagelockjson",
				"-L", "package-lock.json:./testdata/locks-many/composer.lock",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// when using deprecated versions of the flags
		{
			Name: "deprecated_empty_plugins_flag_does_nothing",
			Args: []string{"", "source", "--experimental-plugins="},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "deprecated_extractors_cancelled_out_specified_individually",
			Args: []string{
				"", "source",
				"--experimental-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--experimental-disable-plugins=sbom",
			},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_ExplicitExtractors_WithoutDefaults(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "empty_plugins_flag_does_nothing",
			Args: []string{"", "source", "--x-no-default-plugins", "--x-plugins="},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_specified_individually",
			Args: []string{
				"", "source",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_specified_together",
			Args: []string{
				"", "source",
				"--x-plugins=sbom/spdx,sbom/cdx",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_with_presets",
			Args: []string{
				"", "source",
				"--x-plugins=sbom",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			// this will scan just the package-lock.json file as we've explicitly
			// disabled the default extractors for any of the other lockfiles
			Name: "scanning_directory_with_one_specific_extractor_enabled_and_no_defaults",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-no-default-plugins",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			Name: "scanning_directory_with_an_extractor_that_does_not_exist",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-plugins=custom/extractor",
				"--x-disable-plugins=custom/anotherextractor",
				"--x-no-default-plugins",
				"./testdata/locks-many",
			},
			Exit: 127,
		},
		{
			// this will scan just the package-lock.json and composer.lock files as
			// we've not enabled extractors for any of the other lockfiles
			Name: "scanning_directory_with_a_couple_of_specific_extractors_enabled_individually",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-plugins=php/composerlock",
				"--x-no-default-plugins",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this will scan just the package-lock.json and composer.lock files as
			// we've not enabled extractors for any of the other lockfiles
			Name: "scanning_directory_with_a_couple_of_specific_extractors_enabled_specified_together",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson,php/composerlock",
				"--x-no-default-plugins",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this should result in all files within the directory being scanned
			// except for the package-lock.json
			Name: "scanning_directory_with_one_specific_extractor_disabled",
			Args: []string{
				"", "source",
				"--x-disable-plugins=javascript/packagelockjson",
				"--x-no-default-plugins",
				"./testdata/locks-many",
			},
			Exit: 0,
		},
		{
			// this will scan just the package lock, since we're requested that file
			// specifically and have enabled just that extractor
			Name: "scanning_file_with_one_specific_extractor_enabled",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-no-default-plugins",
				"./testdata/locks-many/package-lock.json",
			},
			Exit: 0,
		},
		{
			// this will result in an error about not being able to find any package sources
			// since we've requested a composer.lock be scanned without the extractor enabled
			Name: "scanning_file_with_one_different_extractor_enabled",
			Args: []string{
				"", "source",
				"--x-plugins=javascript/packagelockjson",
				"--x-no-default-plugins",
				"./testdata/locks-many/composer.lock",
			},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			// this will result in an error about not being able to determine the extractor
			// since we've requested the file to be parsed with a specific extractor
			// that we've also disabled
			Name: "scanning_file_with_parse_as_but_specific_extractor_disabled",
			Args: []string{
				"", "source",
				"--x-disable-plugins=javascript/packagelockjson",
				"--x-no-default-plugins",
				"-L", "package-lock.json:./testdata/locks-many/composer.lock",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		// when using deprecated versions of the flags
		{
			Name: "deprecated_empty_plugins_flag_does_nothing",
			Args: []string{"", "source", "--experimental-no-default-plugins", "--experimental-plugins="},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "deprecated_extractors_cancelled_out_specified_individually",
			Args: []string{
				"", "source",
				"--experimental-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--experimental-disable-plugins=sbom",
				"--experimental-no-default-plugins",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_CallAnalysis(t *testing.T) {
	t.Parallel()

	// This does require Go toolchain, but the whole project requires go toolchain,
	// so not an external dependency

	tests := []testcmd.Case{
		{
			Name: "Run_with_govulncheck",
			Args: []string{"", "source",
				"--call-analysis=go",
				"--config=./testdata/osv-scanner-call-analysis-config.toml",
				"./testdata/call-analysis-go-project"},
			Exit: 1,
		},
		{
			Name: "Run_with_govulncheck_all_uncalled",
			Args: []string{"", "source",
				"--call-analysis=go",
				"--config=./testdata/osv-scanner-call-analysis-config.toml",
				"./testdata/call-analysis-go-project-all-uncalled"},
			Exit: 0,
		},
		{
			Name: "Run_with_govulncheck_all_uncalled_but_enabled_all-vulns_flag",
			Args: []string{"", "source",
				"--call-analysis=go",
				"--all-vulns",
				"--config=./testdata/osv-scanner-call-analysis-config.toml",
				"./testdata/call-analysis-go-project-all-uncalled"},
			Exit: 1,

			CassetteName: "TestCommand_CallAnalysis_Run_with_govulncheck_all_uncalled",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_LockfileWithExplicitParseAs(t *testing.T) {
	t.Parallel()

	cwd := testutility.GetCurrentWorkingDirectory(t)

	tests := []testcmd.Case{
		{
			Name: "unsupported_parse-as",
			Args: []string{"", "source", "-L", "my-file:./testdata/locks-many/composer.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "empty_is_default",
			Args: []string{
				"",
				"source",
				"-L",
				":" + filepath.FromSlash("./testdata/locks-many/composer.lock"),
			},
			Exit: 0,
		},
		{
			Name: "empty_works_as_an_escape_no_fixture_because_its_not_valid_on_Windows",
			Args: []string{
				"",
				"source",
				"-L",
				":" + filepath.FromSlash("./path/to/my:file"),
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "empty_works_as_an_escape_no_fixture_because_its_not_valid_on_Windows",
			Args: []string{
				"",
				"source",
				"-L",
				":" + filepath.FromSlash("./path/to/my:project/package-lock.json"),
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "one_lockfile_with_local_path",
			Args: []string{"", "source", "--lockfile=go.mod:./testdata/locks-many/replace-local.mod"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "when_an_explicit_parse-as_is_given_its_applied_to_that_file",
			Args: []string{
				"",
				"source",
				"-L",
				"package-lock.json:" + filepath.FromSlash("./testdata/locks-insecure/my-package-lock.json"),
				filepath.FromSlash("./testdata/locks-insecure"),
			},
			Exit: 1,
		},
		{
			Name: "multiple_output_order_is_deterministic",
			Args: []string{
				"",
				"source",
				"-L", "package-lock.json:" + filepath.FromSlash("./testdata/locks-insecure/my-package-lock.json"),
				"-L", "yarn.lock:" + filepath.FromSlash("./testdata/locks-insecure/my-yarn.lock"),
				filepath.FromSlash("./testdata/locks-insecure"),
			},
			Exit: 1,
		},
		{
			Name: "multiple_output_order_is_deterministic_2",
			Args: []string{
				"",
				"source",
				"-L", "yarn.lock:" + filepath.FromSlash("./testdata/locks-insecure/my-yarn.lock"),
				"-L", "package-lock.json:" + filepath.FromSlash("./testdata/locks-insecure/my-package-lock.json"),
				filepath.FromSlash("./testdata/locks-insecure"),
			},
			Exit: 1,

			CassetteName: "TestCommand_LockfileWithExplicitParseAs_multiple_output_order_is_deterministic",
		},
		{
			Name: "files_that_error_on_parsing_do_not_stop_parsable_files_from_being_reported",
			Args: []string{
				"",
				"source",
				"-L",
				"Cargo.lock:" + filepath.FromSlash("./testdata/locks-insecure/my-package-lock.json"),
				filepath.FromSlash("./testdata/locks-insecure"),
				filepath.FromSlash("./testdata/locks-many"),
			},
			Exit: 127,
		},
		{
			Name: "every_file_that_errors_on_parsing_is_logged",
			Args: []string{
				"",
				"source",
				"-L", "Cargo.lock:" + filepath.FromSlash("./testdata/locks-insecure/my-package-lock.json"),
				"-L", "package-lock.json:" + filepath.FromSlash("./testdata/locks-insecure/my-yarn.lock"),
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "parse-as_takes_priority_even_if_its_wrong",
			Args: []string{
				"",
				"source",
				"-L",
				"package-lock.json:" + filepath.FromSlash("./testdata/locks-many/yarn.lock"),
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "apk-installed is supported",
			Args: []string{
				"",
				"source",
				"-L",
				"apk-installed:" + filepath.FromSlash("./testdata/locks-many/installed"),
			},
			Exit: 0,

			// TODO: be able to pass a custom os-release file
			// don't intercept requests for this case as the apk extractor reads the OS version
			// of the environment its being run in, and currently does not support being overridden
			HTTPClient: http.DefaultClient,
		},
		{
			Name: "dpkg-status is supported",
			Args: []string{
				"",
				"source",
				"-L",
				"dpkg-status:" + filepath.FromSlash("./testdata/locks-many/status"),
			},
			Exit: 0,

			// TODO: be able to pass a custom os-release file
			// don't intercept requests for this case as the dpkg extractor reads the OS version
			// of the environment its being run in, and currently does not support being overridden
			HTTPClient: http.DefaultClient,
		},
		{
			// if this isn't true, the test would fail along the lines of
			// "could not determine extractor, requested D"
			Name: "absolute_paths_are_automatically_escaped_on_windows",
			Args: []string{
				"",
				"source",
				"-L",
				filepath.FromSlash(filepath.Join(cwd, "./testdata/locks-many/yarn.lock")),
			},
			Exit: 0,
		},
		{
			Name: "absolute_paths_work_with_explicit_escaping",
			Args: []string{
				"",
				"source",
				"-L",
				":" + filepath.FromSlash(filepath.Join(cwd, "./testdata/locks-many/yarn.lock")),
			},
			Exit: 0,
		},
		{
			Name: "absolute_paths_can_have_explicit_parse_as",
			Args: []string{
				"",
				"source",
				"-L",
				"package-lock.json:" + filepath.FromSlash(filepath.Join(cwd, "./testdata/locks-many/yarn.lock")),
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

// TestCommand_GithubActions tests common actions the github actions reusable workflow will run
func TestCommand_GithubActions(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "scanning_osv-scanner_custom_format",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-flutter-deps.json"},
			Exit: 1,
		},
		{
			Name: "scanning_osv-scanner_custom_format_with_git_tag",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-custom-git-tag.json"},
			Exit: 1,
		},
		{
			Name: "scanning_osv-scanner_custom_format_output_json",
			Args: []string{"", "source", "-L", "osv-scanner:./testdata/locks-insecure/osv-scanner-flutter-deps.json", "--format=sarif"},
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.ReplacePartialFingerprintHash,
			},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_LocalDatabases(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "darwin" && os.Getenv("CI") != "" {
		testutility.Skip(t, "Skipping this test on CI because of APFS issues causing the test to time out.")
	}

	tests := []testcmd.Case{
		{
			Name: "one_specific_supported_lockfile",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "one_specific_supported_sbom_with_vulns",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/sbom-insecure/postgres-stretch.cdx.xml"},
			Exit: 1,
		},
		{
			// these advisories are only connected through a chain of shared upstream vulnerabilities
			Name: "advisories_connected_through_a_chain_of_upstreams",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/sbom-grouping/debian-vlc.cdx.json"},
			Exit: 1,
		},
		{
			Name: "one_specific_unsupported_lockfile",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-many/not-a-lockfile.toml"},
			Exit: 128,
		},
		{
			Name: "all_supported_lockfiles_in_the_directory_should_be_checked",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-many-with-insecure"},
			Exit: 1,
		},
		{
			Name: "all_supported_lockfiles_in_the_directory_should_be_checked",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-many-with-invalid"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "only_the_files_in_the_given_directories_are_checked_by_default_no_recursion",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: "nested_directories_are_checked_when_--recursive_is_passed",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--recursive", "./testdata/locks-one-with-nested"},
			Exit: 0,
		},
		{
			Name: ".gitignored_files",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--recursive", "./testdata/locks-gitignore"},
			Exit: 0,
		},
		{
			Name: "ignoring_.gitignore",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--recursive", "--no-ignore", "./testdata/locks-gitignore"},
			Exit: 0,
		},
		{
			Name: "output_with_json",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--format", "json", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "output_format_markdown_table",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--format", "markdown", "./testdata/locks-many/composer.lock"},
			Exit: 0,
		},
		{
			Name: "database_should_be_downloaded_only_when_offline_is_set",
			Args: []string{"", "source", "--download-offline-databases", "./testdata/locks-many"},
			Exit: 127,
		},
		{
			Name: "npm_local_workspace_and_file_packages_skipped",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "-L", "./testdata/locks-scalibr/npm-local/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "npm_omit_resolved_registry_packages_scanned",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "-L", "./testdata/locks-scalibr/npm-omit-resolved/package-lock.json"},
			Exit: 1,
		},
		// call analysis relies on external toolchains that can make network requests
		{
			Name: "go_project_skips_call_analysis",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/call-analysis-go-project-offline"},
			Exit: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// the only requests the tests should make is to download databases
			tt.CassetteName = testcmd.NoInteractions

			testDir := testutility.CreateTestDir(t)
			old := tt.Args
			tt.Args = []string{"", "source", "--local-db-path", testDir}
			tt.Args = append(tt.Args, old[2:]...)

			// run each test twice since they should provide the same output,
			// and the second run should be fast as the db is already available
			testcmd.RunAndMatchSnapshots(t, tt)
			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_LocalDatabases_AlwaysOffline(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "a_bunch_of_different_lockfiles_and_ecosystem",
			Args: []string{"", "source", "--offline", "./testdata/locks-requirements", "./testdata/locks-many-with-insecure"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// Setup a custom test dir instead of relying on the testDir created in testcmd/run.go
			// as this way we can keep the same db path for both runs.
			testDir := testutility.CreateTestDir(t)
			old := tt.Args
			tt.Args = []string{"", "source", "--local-db-path", testDir}
			tt.Args = append(tt.Args, old[2:]...)

			// run each test twice since they should provide the same output,
			// and the second run should be fast as the db is already available
			testcmd.RunAndMatchSnapshots(t, tt)
			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_CommitSupport(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "online_uses_git_commits",
			Args: []string{"", "source", "--lockfile", "osv-scanner:./testdata/locks-git/osv-scanner.json"},
			Exit: 1,
		},
		{
			Name: "offline_uses_git_tags",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "--lockfile", "osv-scanner:./testdata/locks-git/osv-scanner.json"},
			Exit: 1,

			CassetteName: testcmd.NoInteractions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testDir := testutility.CreateTestDir(t)
			old := tt.Args
			tt.Args = []string{"", "source", "--local-db-path", testDir}
			tt.Args = append(tt.Args, old[2:]...)

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_Licenses(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "No_vulnerabilities_with_license_summary",
			Args: []string{"", "source", "--licenses", "./testdata/locks-many"},
			Exit: 0,
		},
		{
			Name: "No_vulnerabilities_with_license_summary_in_markdown",
			Args: []string{"", "source", "--licenses", "--format=markdown", "./testdata/locks-many"},
			Exit: 0,

			CassetteName: "TestCommand_Licenses_No_vulnerabilities_with_license_summary",
		},
		{
			Name: "Vulnerabilities_and_license_summary",
			Args: []string{"", "source", "--licenses", "./testdata/locks-many-with-insecure/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "Vulnerabilities_and_license_violations_with_allowlist",
			Args: []string{"", "source", "--licenses=MIT", "./testdata/locks-many-with-insecure/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "No_vulnerabilities_but_license_violations_with_allowlist",
			Args: []string{"", "source", "--licenses=Apache-2.0", "--config=./testdata/osv-scanner-empty-config.toml", "./testdata/locks-many/yarn.lock"},
			Exit: 1,
		},
		{
			Name: "Vulnerabilities_and_all_license_violations_allowlisted",
			Args: []string{"", "source", "--licenses=Apache-2.0", "./testdata/locks-many-with-insecure/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "Some_packages_with_license_violations_and_show-all-packages_in_json",
			Args: []string{"", "source", "--format=json", "--licenses=MIT", "--all-packages", "./testdata/locks-licenses/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "Some_packages_with_ignored_licenses",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-complex-licenses-config.toml", "--licenses=MIT", "./testdata/locks-many", "./testdata/locks-insecure"},
			Exit: 1,
		},
		{
			Name: "Some_packages_with_license_violations_in_json",
			Args: []string{"", "source", "--format=json", "--licenses=MIT", "./testdata/locks-licenses/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "No_license_violations_and_show-all-packages_in_json",
			Args: []string{"", "source", "--format=json", "--licenses=MIT,Apache-2.0", "--all-packages", "./testdata/locks-licenses/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "Show_all_Packages_with_license_summary_in_json",
			Args: []string{"", "source", "--format=json", "--licenses", "--all-packages", "./testdata/locks-licenses/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "Licenses_in_summary_mode_json",
			Args: []string{"", "source", "--format=json", "--licenses", "./testdata/locks-licenses/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "Licenses_with_expressions",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-expressive-licenses-config.toml", "--licenses=MIT,BSD-3-Clause", "./testdata/locks-licenses/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "Licenses_with_invalid_licenses_in_flag",
			Args: []string{"", "source", "--licenses=MIT,something-something", "./testdata/locks-licenses/package-lock.json"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Licenses_with_invalid_expression_in_config",
			Args: []string{"", "source", "--config=./testdata/osv-scanner-invalid-licenses-config.toml", "--licenses=MIT,BSD-3-Clause", "./testdata/locks-licenses/package-lock.json"},
			Exit: 1,
		},
		{
			Name: "When_offline_licenses_summary_cannot_be_printed",
			Args: []string{"", "source", "--offline", "--licenses", "./testdata/locks-many/package-lock.json"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "When_offline_licenses_cannot_be_checked",
			Args: []string{"", "source", "--offline", "--licenses=MIT", "./testdata/locks-many/package-lock.json"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "When_offline_licenses_are_still_validated",
			Args: []string{"", "source", "--offline", "--licenses=MIT,something-something", "./testdata/locks-many/package-lock.json"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_Transitive(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "pom.xml_transitive_default",
			Args: []string{"", "source", "./testdata/maven-transitive/pom.xml"},
			Exit: 1,
		},
		{
			Name: "pom.xml_transitive_explicit_lockfile",
			Args: []string{"", "source", "-L", "pom.xml:./testdata/maven-transitive/abc.xml"},
			Exit: 1,
		},
		{
			Name: "pom.xml_multiple_registries",
			Args: []string{"", "source", "-L", "pom.xml:./testdata/maven-transitive/registry.xml"},
			Exit: 1,
		},
		{
			Name: "pom.xml_transitive_native_source",
			Args: []string{"", "source", "--data-source=native", "-L", "pom.xml:./testdata/maven-transitive/registry.xml"},
			Exit: 1,
			Skip: "Skipping for now as Maven is enforcing stricter 429s",
		},
		{
			Name: "pom.xml_non_utf8_encoding",
			Args: []string{"", "source", "-L", "pom.xml:./testdata/maven-transitive/encoding.xml"},
			Exit: 1,
		},
		{
			Name: "pom.xml_no_resolve_no_transitive",
			Args: []string{"", "source", "--no-resolve", "./testdata/maven-transitive/pom.xml"},
			// Direct dependencies do not have any vulnerability.
			Exit: 0,
		},
		{
			Name: "pom.xml_offline_no_transitive",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/maven-transitive/pom.xml"},
			// Direct dependencies do not have any vulnerability.
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "pom.xml_offline_vulnerabilities_keeps_transitive",
			Args: []string{"", "source", "--offline-vulnerabilities", "--download-offline-databases", "./testdata/maven-transitive/pom.xml"},
			Exit: 1,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "pom.xml_ignore_direct_prevents_transitive",
			Args: []string{"", "source", "--config", "./testdata/osv-scanner-ignore-log4j-web.toml", "./testdata/maven-transitive/pom.xml"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "pom.xml_enricher_requires_extractor",
			Args: []string{"", "source", "--x-disable-plugins=java/pomxml", "./testdata/maven-transitive/abc.xml"},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "invalid_data_source_error",
			Args: []string{"", "source", "--data-source=github", "-L", "pom.xml:./testdata/maven-transitive/registry.xml"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "requirements.txt_transitive_default",
			Args: []string{"", "source", "-L", "./testdata/locks-requirements/requirements.txt"},
			Exit: 1,
		},
		{
			Name: "requirements.txt_transitive_native_source",
			Args: []string{"", "source", "--data-source=native", "-L", "requirements.txt:./testdata/locks-requirements/requirements.txt"},
			Exit: 1,
		},
		{
			Name: "requirements.txt_no_resolve_no_transitive",
			Args: []string{"", "source", "--no-resolve", "./testdata/locks-requirements/requirements.txt"},
			Exit: 1,
		},
		{
			Name: "requirements.txt_offline_no_transitive",
			Args: []string{"", "source", "--offline", "--download-offline-databases", "./testdata/locks-requirements/requirements.txt"},
			Exit: 1,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "requirements.txt_enricher_requires_extractor",
			Args: []string{"", "source", "--x-disable-plugins=python/requirements", "./testdata/locks-requirements/requirements-transitive.txt"},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "requirements.txt_resolution_fallback",
			Args: []string{"", "source", "./testdata/locks-requirements/unresolvable-requirements.txt"},
			Exit: 1,
		},
		{
			Name: "requirements.txt_special_names_transitive_default",
			Args: []string{"", "source", "./testdata/locks-requirements/requirements-special-names.txt"},
			Exit: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testDir := testutility.CreateTestDir(t)
			old := tt.Args
			tt.Args = []string{"", "source", "--local-db-path", testDir}
			tt.Args = append(tt.Args, old[2:]...)

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_MoreLockfiles(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "uv.lock",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/uv.lock"},
			Exit: 1,
		},
		{
			Name: "depsjson",
			Args: []string{"", "source", "-L", "deps.json:./testdata/locks-scalibr/depsjson"},
			Exit: 1,
		},
		{
			Name: "cabal.project.freeze",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/cabal.project.freeze"},
			Exit: 1,
		},
		{
			Name: "stack.yaml.lock",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/stack.yaml.lock"},
			Exit: 0,
		},
		{
			Name: "packages.config",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/packages.config"},
			Exit: 0,
		},
		{
			Name: "packages.lock.json",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/packages.lock.json"},
			Exit: 0,
		},
		{
			Name: "gems.locked",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/gems.locked"},
			Exit: 1,
		},
		{
			Name: "Podfile.lock_-_Unsupported_ecosystem_should_not_be_scanned",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/Podfile.lock"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Podfile.lock_-_Unsupported_ecosystem_does_not_hide_results_of_other_lockfiles",
			Args: []string{
				"",
				"source",
				"-L", "./testdata/locks-scalibr/Package.resolved",
				"-L", "./testdata/locks-scalibr/Podfile.lock",
			},
			Exit: 127,

			CassetteName: "TestCommand_MoreLockfiles_Package.resolved_-_SwiftURL_ecosystem_vulnerabilities_detected",
		},
		{
			Name: "Podfile.lock_-_Unsupported_ecosystem_does_not_hide_other_lockfiles_without_vulnerabilities",
			Args: []string{
				"",
				"source",
				"-L", "./testdata/locks-scalibr/packages.lock.json",
				"-L", "./testdata/locks-scalibr/Podfile.lock",
			},
			Exit: 127,

			CassetteName: "TestCommand_MoreLockfiles_packages.lock.json",
		},
		{
			Name: "every_file_without_a_suitable_extractor_is_reported",
			Args: []string{
				"",
				"source",
				"-L", "./testdata/locks-scalibr/Podfile.lock",
				"-L", "./testdata/locks-scalibr/osv-scanner.toml",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Package.resolved_-_SwiftURL_ecosystem_vulnerabilities_detected",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/Package.resolved"},
			Exit: 1,
		},
		{
			Name: "Dart_package_config_json",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/dart/package_config.json"},
			Exit: 0,
		},
		{
			Name: "npm_local_workspace_and_file_packages_skipped",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/npm-local/package-lock.json"},
			Exit: 0,
		},
		{
			Name: "npm_omit_resolved_registry_packages_scanned",
			Args: []string{"", "source", "-L", "./testdata/locks-scalibr/npm-omit-resolved/package-lock.json"},
			Exit: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommandNonGit(t *testing.T) {
	t.Parallel()

	testDir := testutility.CreateTestDir(t)
	err := os.CopyFS(testDir, os.DirFS("./testdata/locks-many"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []testcmd.Case{
		// one specific supported lockfile
		{
			Name: "one_specific_supported_lockfile",
			Args: []string{"", "source", filepath.Join(testDir, "composer.lock")},
			Exit: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_HtmlFile(t *testing.T) {
	t.Parallel()

	testDir := testutility.CreateTestDir(t)

	testcmd.RunAndMatchSnapshots(t, testcmd.Case{
		Name: "one_specific_supported_lockfile",
		Args: []string{"", "source", "--format=html", "--output-file", testDir + "/report.html", "./testdata/locks-many/composer.lock"},
		Exit: 0,
	})

	_, err := os.Stat(testDir + "/report.html")

	if err != nil {
		t.Errorf("Unexpected %v", err)
	}
}

func TestCommand_HtmlFile_Deprecated(t *testing.T) {
	t.Parallel()

	testDir := testutility.CreateTestDir(t)

	testcmd.RunAndMatchSnapshots(t, testcmd.Case{
		Name: "one_specific_supported_lockfile",
		Args: []string{"", "source", "--format=html", "--output", testDir + "/report.html", "./testdata/locks-many/composer.lock"},
		Exit: 0,

		CassetteName: "TestCommand_HtmlFile",
	})

	_, err := os.Stat(testDir + "/report.html")

	if err != nil {
		t.Errorf("Unexpected %v", err)
	}
}

func TestCommand_WithDetector_OnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		testutility.Skip(t, "The detector in this test only works on Linux")
	}

	testDir := testutility.CreateTestDir(t)
	err := os.CopyFS(testDir, os.DirFS("./testdata/locks-many"))
	if err != nil {
		t.Fatal(err)
	}

	err = os.CopyFS(testDir+"/bin", os.DirFS("./testdata/bin"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		Name string
		Args []string
		Exit int
		SSHV string
	}{
		{
			Name: "ssh_version_is_before_first_vuln_version",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "OpenSSH_5.4 Ubuntu-3ubuntu0.13, OpenSSL 3.0.2 15 Mar 2022",
		},
		{
			Name: "ssh_version_is_after_last_vuln_version",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "OpenSSH_9.3p2 Ubuntu-3ubuntu0.13, OpenSSL 3.0.2 15 Mar 2022",
		},
		{
			Name: "ssh_version_errors",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			// append our bin directory to the start of the PATH variable
			// so that our fake ssh script will be invoked by the detector
			t.Setenv("PATH", (testDir+"/bin/:")+os.Getenv("PATH"))
			t.Setenv("OSV_SCANNER_TEST_SSH_VERSION_OUTPUT", tt.SSHV)

			testcmd.RunAndMatchSnapshots(t, testcmd.Case{
				Name:         tt.Name,
				Args:         tt.Args,
				Exit:         tt.Exit,
				CassetteName: "TestCommand_WithDetector_AllPlatforms/" + tt.Name,
			})
		})
	}
}

func TestCommand_WithDetector_OffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		testutility.Skip(t, "The detector in this test only works on non-linux")
	}

	testDir := testutility.CreateTestDir(t)
	err := os.CopyFS(testDir, os.DirFS("./testdata/locks-many"))
	if err != nil {
		t.Fatal(err)
	}

	err = os.CopyFS(testDir+"/bin", os.DirFS("./testdata/bin"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		Name string
		Args []string
		Exit int
		SSHV string
	}{
		{
			Name: "ssh_version_is_before_first_vuln_version",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "OpenSSH_5.4 Ubuntu-3ubuntu0.13, OpenSSL 3.0.2 15 Mar 2022",
		},
		{
			Name: "ssh_version_is_after_last_vuln_version",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "OpenSSH_9.3p2 Ubuntu-3ubuntu0.13, OpenSSL 3.0.2 15 Mar 2022",
		},
		{
			Name: "ssh_version_errors",
			Args: []string{
				"", "source",
				"--x-plugins", "php/composerlock",
				"--x-plugins", "cve/cve-2023-38408",
				filepath.Join(testDir, "composer.lock"),
			},
			Exit: 0,
			SSHV: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			// append our bin directory to the start of the PATH variable
			// so that our fake ssh script will be invoked by the detector
			t.Setenv("PATH", (testDir+"/bin/:")+os.Getenv("PATH"))
			t.Setenv("OSV_SCANNER_TEST_SSH_VERSION_OUTPUT", tt.SSHV)

			testcmd.RunAndMatchSnapshots(t, testcmd.Case{
				Name:         tt.Name,
				Args:         tt.Args,
				Exit:         tt.Exit,
				CassetteName: "TestCommand_WithDetector_AllPlatforms/" + tt.Name,
			})
		})
	}
}

func TestCommand_Filter(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "Show_all_Packages_with_empty_config",
			Args: []string{"", "source", "--format=json", "--all-packages", "--config=./testdata/osv-scanner-empty-config.toml", "--lockfile=osv-scanner:./testdata/locks-insecure/osv-scanner-with-unscannables.json"},
			Exit: 0,
		},
		{
			Name: "bun_lock_with_short_commit_hash_skipped",
			Args: []string{"", "source", "--format=json", "./testdata/locks-bun-shorthash"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "bun_lock_with_short_commit_hash_skipped_show_all",
			Args: []string{"", "source", "--format=json", "--all-packages", "./testdata/locks-bun-shorthash"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()
			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_FlagDeprecatedPackages(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "package_deprecated_false_no_vuln_json",
			Args: []string{
				"", "source", "--format=json",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/clean/Cargo.lock",
			},
			Exit: 0,
		},
		{
			Name: "package_deprecated_true_no_vuln_table",
			Args: []string{
				"", "source", "--format=table",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-novuln/Cargo.lock",
			},
			Exit: 1,
		},
		{
			Name: "package_deprecated_true_no_vuln_json",
			Args: []string{
				"", "source", "--format=json",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-novuln/Cargo.lock",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
			},

			CassetteName: "TestCommand_FlagDeprecatedPackages_package_deprecated_true_no_vuln_table",
		},
		{
			Name: "package_deprecated_true_with_vuln_table",
			Args: []string{
				"", "source", "--format=table",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-vuln/Cargo.lock",
			},
			Exit: 1,
		},
		{
			Name: "package_deprecated_true_with_vuln_json",
			Args: []string{
				"", "source", "--format=json",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-vuln/Cargo.lock",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
			},

			CassetteName: "TestCommand_FlagDeprecatedPackages_package_deprecated_true_with_vuln_table",
		},
		{
			Name: "package_deprecated_npm_json",
			Args: []string{
				"", "source", "--format=json",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-npm/package-lock.json",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
			},

			CassetteName: testcmd.NoInteractions,
		},
		// covers both the deprecated flag, and the general logic for deprecated (bool) flags
		{
			Name: "package_deprecated_true_with_vuln_table_using_old_flag",
			Args: []string{
				"", "source", "--format=table",
				"--experimental-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-vuln/Cargo.lock",
			},
			Exit: 1,

			CassetteName: "TestCommand_FlagDeprecatedPackages_package_deprecated_true_with_vuln_table",
		},
		{
			Name: "package_deprecated_true_with_vuln_table_and_new_flag_false",
			Args: []string{
				"", "source", "--format=table",
				"--x-flag-deprecated-packages=false",
				"--experimental-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-vuln/Cargo.lock",
			},
			Exit: 1,

			CassetteName: "TestCommand_FlagDeprecatedPackages_package_deprecated_true_with_vuln_table",
		},
		{
			Name: "package_deprecated_true_with_vuln_table_and_old_flag_false",
			Args: []string{
				"", "source", "--format=table",
				"--experimental-flag-deprecated-packages=false",
				"--x-flag-deprecated-packages",
				"./testdata/exp-plugins-pkgdeprecate/deprecated-vuln/Cargo.lock",
			},
			Exit: 1,

			CassetteName: "TestCommand_FlagDeprecatedPackages_package_deprecated_true_with_vuln_table",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()
			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

type mockRoundTripper struct {
	roundTrip func(req *http.Request) (*http.Response, error)
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTrip(req)
}

func TestCommand_Transitive_IgnoredTransitiveBypass(t *testing.T) {
	t.Parallel()

	// 1. Create mock POMs
	mockPOMDirect := `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-web</artifactId>
  <version>2.14.1</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>`

	mockPOMTransitive := `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.apache.logging.log4j</groupId>
  <artifactId>log4j-core</artifactId>
  <version>2.14.1</version>
</project>`

	var transitiveCalled atomic.Bool

	mockClient := &http.Client{
		Transport: &mockRoundTripper{
			roundTrip: func(req *http.Request) (*http.Response, error) {
				url := req.URL.String()
				switch url {
				case "https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-web/2.14.1/log4j-web-2.14.1.pom":
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(mockPOMDirect)),
						Header:     make(http.Header),
					}, nil
				case "https://repo.maven.apache.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom":
					transitiveCalled.Store(true)
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(mockPOMTransitive)),
						Header:     make(http.Header),
					}, nil
				default:
					if strings.Contains(url, "osv.dev") {
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(strings.NewReader(`{"results":[]}`)),
							Header:     make(http.Header),
						}, nil
					}

					return nil, fmt.Errorf("unexpected request: %s", url)
				}
			},
		},
	}

	// 2. Define the test case
	tc := testcmd.Case{
		Name: "pom.xml_ignore_direct_prevents_transitive_mocked",
		Args: []string{
			"", "source",
			"--x-no-default-plugins",
			"--x-plugins=java/pomxml,transitive",
			"--config", "./testdata/osv-scanner-ignore-log4j-web.toml",
			"./testdata/maven-transitive/pom.xml",
		},
		Exit:       0,
		HTTPClient: mockClient,
	}

	// 3. Run the test
	stdout, _ := testcmd.RunAndNormalize(t, tc)

	// Verify the output matches what we expect
	if !strings.Contains(stdout, "No issues found") {
		t.Errorf("expected output to contain 'No issues found', got:\n%s", stdout)
	}

	// 4. Assert that the mock client was NOT called for the transitive dependency!
	if transitiveCalled.Load() {
		t.Error("expected transitive dependency log4j-core POM to NOT be requested, but it was requested!")
	}
}

func TestCommand_UpdateConfigIgnores_All(t *testing.T) {
	t.Parallel()

	type withFilesToRemove struct {
		Name string
		Args []string

		Remove []string
	}

	tests := []withFilesToRemove{
		{
			Name: "shallow",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
			},
		},
		{
			Name: "shallow_with_removed_config",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
			},
			Remove: []string{"osv-scanner-test.toml"},
		},
		{
			Name: "deep",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
				"-r",
			},
		},
		{
			Name: "deep_with_removed_config",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
				"-r",
			},
			Remove: []string{"nested-1/osv-scanner-test.toml"},
		},
		{
			Name: "deep_with_no_configs",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
				"-r",
			},
			Remove: []string{
				"osv-scanner-test.toml",
				"nested-1/osv-scanner-test.toml",
				"nested-2/osv-scanner-test.toml",
			},
		},
		{
			Name: "global_config_shallow",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
				"--config", "./testdata/locks-with-many-configs/custom-config.toml",
			},
		},
		{
			Name: "global_config_deep",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=all",
				"-r", "--config", "./testdata/locks-with-many-configs/custom-config.toml",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// action overwrites files, copy them to a temporary directory.
			testDir := testutility.CreateTestDir(t)

			err := os.CopyFS(testDir, os.DirFS("./testdata/locks-with-many-configs"))
			if err != nil {
				t.Fatal(err)
			}

			// remove specified files
			for _, file := range tt.Remove {
				err = os.Remove(testDir + "/" + file)
				if err != nil {
					t.Fatal(err)
				}
			}

			tc := testcmd.Case{
				Name: tt.Name,
				Args: tt.Args,
				Exit: 1,
			}

			tc.Args = append(tc.Args, testDir)

			testcmd.CopyFileFlagTo(t, tc, "--config", testDir)

			testcmd.RunAndMatchSnapshots(t, tc)

			for _, file := range []string{
				"osv-scanner-test.toml",
				"custom-config.toml",
				"nested-1/osv-scanner-test.toml",
				"nested-2/osv-scanner-test.toml",
				"nested-3/osv-scanner-test.toml",
			} {
				b, err := os.ReadFile(testDir + "/" + file)

				if err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}

					b = []byte("(does not exist)")
				}

				testutility.NewSnapshot().MatchText(t, string(b))
			}

			for i, arg := range tc.Args {
				if arg == "--x-update-config-ignores=all" {
					tc.Args[i] = "--x-update-config-ignores=none"
				}
			}

			// if there were no (config) files removed, then re-running the cli
			// should have no vulnerabilities as everything should be ignored
			if len(tt.Remove) == 0 {
				tc.Exit = 0
			}

			testcmd.RunAndMatchSnapshots(t, tc)
		})
	}
}

func TestCommand_UpdateConfigIgnores_Unused(t *testing.T) {
	t.Parallel()

	type withFilesToRemove struct {
		Name string
		Args []string

		Remove []string
	}

	tests := []withFilesToRemove{
		{
			Name: "shallow",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
			},
		},
		{
			Name: "shallow_with_removed_config",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
			},
			Remove: []string{"osv-scanner-test.toml"},
		},
		{
			Name: "deep",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
				"-r",
			},
		},
		{
			Name: "deep_with_removed_config",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
				"-r",
			},
			Remove: []string{"nested-1/osv-scanner-test.toml"},
		},
		{
			Name: "deep_with_no_configs",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
				"-r",
			},
			Remove: []string{
				"osv-scanner-test.toml",
				"nested-1/osv-scanner-test.toml",
				"nested-2/osv-scanner-test.toml",
			},
		},
		{
			Name: "global_config_shallow",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
				"--config", "./testdata/locks-with-many-configs/custom-config.toml",
			},
		},
		{
			Name: "global_config_deep",
			Args: []string{
				"", "source", "--format=vertical", "--x-update-config-ignores=unused",
				"-r", "--config", "./testdata/locks-with-many-configs/custom-config.toml",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// action overwrites files, copy them to a temporary directory.
			testDir := testutility.CreateTestDir(t)

			err := os.CopyFS(testDir, os.DirFS("./testdata/locks-with-many-configs"))
			if err != nil {
				t.Fatal(err)
			}

			// remove specified files
			for _, file := range tt.Remove {
				err = os.Remove(testDir + "/" + file)
				if err != nil {
					t.Fatal(err)
				}
			}

			tc := testcmd.Case{
				Name: tt.Name,
				Args: tt.Args,
				Exit: 1,
			}

			tc.Args = append(tc.Args, testDir)

			testcmd.CopyFileFlagTo(t, tc, "--config", testDir)

			testcmd.RunAndMatchSnapshots(t, tc)

			for _, file := range []string{
				"osv-scanner-test.toml",
				"custom-config.toml",
				"nested-1/osv-scanner-test.toml",
				"nested-2/osv-scanner-test.toml",
				"nested-3/osv-scanner-test.toml",
			} {
				b, err := os.ReadFile(testDir + "/" + file)

				if err != nil {
					if !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}

					b = []byte("(does not exist)")
				}

				testutility.NewSnapshot().MatchText(t, string(b))
			}

			for i, arg := range tc.Args {
				if arg == "--x-update-config-ignores=unused" {
					tc.Args[i] = "--x-update-config-ignores=none"
				}
			}

			// re-running the cli should have vulnerabilities as not everything was ignored
			testcmd.RunAndMatchSnapshots(t, tc)
		})
	}
}
