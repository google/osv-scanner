package image_test

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/testcmd"
	"github.com/google/osv-scanner/v2/internal/grpcvcr"
	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/models"
)

func TestCommand_ExplicitExtractors_WithDefaults(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	tests := []testcmd.Case{
		{
			Name: "add_extractors",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 1,
		},
		{
			Name: "extractors_cancelled_out",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--x-disable-plugins=sbom",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 1,
		},
		{
			Name: "extractors_cancelled_out_with_presets",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom",
				"--x-disable-plugins=sbom",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 1,
		},
		{
			Name: "extractors_cancelled_out",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx,sbom/cdx",
				"--x-disable-plugins=sbom",
				"testdata/test-alpine-sbom.tar",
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

func TestCommand_ExplicitExtractors_WithoutDefaults(t *testing.T) {
	t.Parallel()

	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	tests := []testcmd.Case{
		{
			Name: "add_extractors",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--x-no-default-plugins",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 1,
		},
		{
			Name: "extractors_cancelled_out",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx",
				"--x-plugins=sbom/cdx",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out_with_presets",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
				"testdata/test-alpine-sbom.tar",
			},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "extractors_cancelled_out",
			Args: []string{
				"", "image",
				"--archive",
				"--x-plugins=sbom/spdx,sbom/cdx",
				"--x-disable-plugins=sbom",
				"--x-no-default-plugins",
				"testdata/test-alpine-sbom.tar",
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

func TestCommand_Docker(t *testing.T) {
	t.Parallel()

	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker (also takes a long time to pull images)")

	tests := []testcmd.Case{
		{
			Name: "no_image_argument",
			Args: []string{"", "image"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "multiple_image_arguments",
			Args: []string{"", "image", "alpine:non-existent-tag", "hello-world:linux"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Fake_alpine_image",
			Args: []string{"", "image", "alpine:non-existent-tag"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Fake_image_entirely",
			Args: []string{"", "image", "this-image-definitely-does-not-exist-abcde:with-tag"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Real_empty_image_with_no_tag_invalid_scan_target",
			Args: []string{"", "image", "hello-world"},
			Exit: 127, // Invalid scan target

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Real_empty_image_with_tag",
			Args: []string{"", "image", "hello-world:linux"},
			Exit: 128, // No package found

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "real_empty_image_with_tag_and_allow_no_lockfiles_flag",
			Args: []string{"", "image", "--allow-no-lockfiles", "hello-world:linux"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "real_empty_image_with_tag_and_allow_no_lockfiles_flag_json",
			Args: []string{"", "image", "--format", "json", "--allow-no-lockfiles", "hello-world:linux"},
			Exit: 0,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Real_Alpine_image",
			Args: []string{"", "image", "alpine:3.18.9"},
			Exit: 1,
		},
		{
			// this will result in an error about not being able to find any package sources
			// since we've requested the os/apk extractor disabled, and there's nothing else
			// in the image that we support extracting
			Name: "real_alpine_image_without_apk_extractor_enabled",
			Args: []string{"", "image", "--x-disable-plugins=os/apk", "alpine:3.18.9"},
			Exit: 128,

			CassetteName: testcmd.NoInteractions,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// Only test on linux, and mac/windows CI/CD does not come with docker preinstalled
			if runtime.GOOS != "linux" {
				testutility.Skip(t, "Skipping Docker-based test as only Linux has Docker installed in CI")
			}

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_OCIImage(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")
	passthroughRecorder, _ := grpcvcr.NewRecorder("", grpcvcr.ModePassthrough, t.Name())

	tests := []testcmd.Case{
		{
			Name: "Invalid_path",
			Args: []string{"", "image", "--archive", "../../testdata/locks-manyoci-image/no-file-here.tar"},
			Exit: 127,

			CassetteName: testcmd.NoInteractions,
		},
		{
			Name: "Alpine_3.10_image_tar_with_3.18_version_file",
			Args: []string{"", "image", "--archive", "./testdata/test-alpine.tar"},
			Exit: 1,
		},
		{
			Name: "Empty_Ubuntu_22.04_image_tar",
			Args: []string{"", "image", "--archive", "./testdata/test-ubuntu.tar"},
			Exit: 1,
		},
		{
			Name: "Scanning_AlmaLinux_9_image",
			Args: []string{"", "image", "--archive", "./testdata/test-almalinux-9.tar"},
			Exit: 1,
		},
		{
			Name: "Empty_Ubuntu_22.04_image_tar_with_unimportant_vulns",
			Args: []string{"", "image", "--all-vulns", "--archive", "./testdata/test-ubuntu.tar"},
			Exit: 1,

			CassetteName: "TestCommand_OCIImage_Empty_Ubuntu_22.04_image_tar",
		},
		{
			Name: "Empty_Ubuntu_20.04_image_tar_with_only_unimportant_vulns_shown",
			Args: []string{"", "image", "--archive", "--all-vulns",
				"--config=./testdata/ubuntu20-04-unimportant-config.toml",
				"--all-vulns", "./testdata/test-ubuntu-20-04.tar"},
			Exit: 1,
		},
		{
			// This tests that unimportant vulns are hidden properly
			// If the test is failing (reporting new important vulns), add the package that introduced the vuln as ignore=true to the config.toml
			// The package with unimportant vulns is pcre3, so if a new vulnerability appears for that package, don't ignore the entire package, just ignore the important vulnerability specifically.
			Name: "Empty_Ubuntu_20.04_image_tar_with_no_vulns_shown",
			Args: []string{"", "image", "--archive",
				"--config=./testdata/ubuntu20-04-unimportant-config.toml",
				"./testdata/test-ubuntu-20-04.tar"},
			Exit: 0,

			CassetteName: "TestCommand_OCIImage_Empty_Ubuntu_20.04_image_tar_with_only_unimportant_vulns_shown",
		},
		{
			// This tests that the fzf go binary is not being reported because it's a OS package
			Name: "Scanning_Ubuntu_image_with_go_OS_packages_json",
			Args: []string{"", "image", "--archive", "./testdata/test-ubuntu-with-packages.tar"},
			Exit: 1,
		},
		{
			Name: "rockylinux_empty_image",
			Args: []string{"", "image", "--archive", "./testdata/test-rockylinux.tar"},
			Exit: 1,
		},
		{
			Name: "rockylinux_empty_image_all_vulns",
			Args: []string{"", "image", "--all-vulns", "--archive", "./testdata/test-rockylinux.tar"},
			Exit: 1,

			CassetteName: "TestCommand_OCIImage_rockylinux_empty_image",
		},
		{
			Name: "Scanning_python_image_with_some_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-python-full.tar"},
			Exit: 1,
		},
		{
			Name: "Scanning_python_image_with_no_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-python-empty.tar"},
			Exit: 1,
		},
		{
			Name: "Scanning_java_image_with_some_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-java-full.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_npm_with_no_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-npm-empty.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_npm_with_some_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-npm-full.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_yarn_with_no_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-yarn-empty.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_yarn_with_some_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-yarn-full.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_pnpm_with_no_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-pnpm-empty.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_node_modules_using_pnpm_with_some_packages",
			Args: []string{"", "image", "--archive", "./testdata/test-node_modules-pnpm-full.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_image_with_go_binary",
			Args: []string{"", "image", "--archive", "./testdata/test-package-tracing.tar"},
			Exit: 1,
		},
		{
			Name: "scanning_insecure_alpine_image_without_detectors",
			Args: []string{
				"", "image",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
		},
		{
			Name: "scanning_insecure_alpine_image_with_specific_detector_enabled",
			Args: []string{
				"", "image",
				"--x-plugins", "os/apk",
				"--x-plugins", "weakcredentials/etcshadow",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
		},
		{
			Name: "scanning_insecure_alpine_image_with_specific_detector_disabled",
			Args: []string{
				"", "image",
				"--x-plugins", "os/apk",
				"--x-plugins", "weakcreds",
				"--x-disable-plugins", "weakcredentials/etcshadow",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
		},
		{
			Name: "scanning_insecure_alpine_image_with_detector_preset",
			Args: []string{
				"", "image",
				"--x-plugins", "os/apk",
				"--x-plugins", "weakcreds",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
		},
		{
			Name: "scanning_ubuntu_image_with_homebrew_extractor",
			Args: []string{
				"", "image",
				"--x-plugins", "os/homebrew",
				"--x-plugins", "misc/brew-source",
				"--x-no-default-plugins",
				"--archive", "./testdata/test-ubuntu-homebrew.tar",
			},
			Exit: 1,
		},
		{
			Name: "scanning_insecure_chiseled_ubuntu_image",
			Args: []string{
				"", "image",
				"--archive", "./testdata/test-chisel.tar",
			},
			GRPCRecorder: passthroughRecorder,
			Exit:         1,
		},
		{
			Name: "Scanning_openSUSE_Leap_15.5_image",
			Args: []string{"", "image", "--archive", "./testdata/test-opensuse-leap-15.5.tar"},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// the os/rpm extractor has a Windows-only stub implementation upstream
			// (osv-scalibr's rpm_dummy.go) that never finds any packages, so
			// RPM-based image tests can't pass there yet
			if runtime.GOOS == "windows" && (strings.Contains(strings.ToLower(tt.Name), "opensuse") || strings.Contains(strings.ToLower(tt.Name), "almalinux")) {
				testutility.Skip(t, "Skipping RPM-based test as os/rpm extraction is not supported on Windows")
			}

			// point out that we need the images to be built and saved separately
			for _, arg := range tt.Args {
				if strings.HasPrefix(arg, "./testdata/") && strings.HasSuffix(arg, ".tar") {
					if _, err := os.Stat(arg); errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s does not exist - have you run scripts/build_test_images.sh?", arg)
					}
				}
			}

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_OCIImage_JSONFormat(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	tests := []testcmd.Case{
		{
			Name: "Scanning_python_image_with_some_packages",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-python-full.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
				testutility.NormalizeHistoryCommand,
				testutility.ShortenHistoryCommandLength,
			},

			CassetteName: "TestCommand_OCIImage_Scanning_python_image_with_some_packages",
		},
		{
			Name: "scanning_node_modules_using_npm_with_some_packages",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-node_modules-npm-full.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
				testutility.NormalizeHistoryCommand,
				testutility.ShortenHistoryCommandLength,
			},

			CassetteName: "TestCommand_OCIImage_scanning_node_modules_using_npm_with_some_packages",
		},
		{
			Name: "scanning_image_with_go_binary",
			Args: []string{"", "image", "--archive", "--all-packages", "--format=json", "./testdata/test-go-binary.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
				testutility.NormalizeHistoryCommand,
			},
		},
		{
			Name: "scanning_ubuntu_image",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-ubuntu.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},
		},
		{
			Name: "scanning_almalinux_9_image",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-almalinux-9.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_Scanning_AlmaLinux_9_image",
		},
		{
			// This tests that the fzf go binary is not being reported because it's a OS package
			Name: "ubuntu_image_with_go_OS_packages_json",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-ubuntu-with-packages.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_Scanning_Ubuntu_image_with_go_OS_packages_json",
		},
		{
			Name: "scanning_insecure_alpine_image_with_specific_detector_enabled",
			Args: []string{
				"", "image", "--format=json",
				"--x-plugins", "os/apk",
				"--x-plugins", "weakcredentials/etcshadow",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_scanning_insecure_alpine_image_with_specific_detector_enabled",
		},
		{
			Name: "scanning_insecure_alpine_image_with_detector_preset",
			Args: []string{
				"", "image", "--format=json",
				"--x-plugins", "os/apk",
				"--x-plugins", "weakcreds",
				"--archive", "./testdata/test-alpine-etcshadow.tar",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_scanning_insecure_alpine_image_with_detector_preset",
		},
		{
			Name: "scanning_image_with_deprecated_packages",
			Args: []string{
				"", "image", "--format=json",
				"--x-flag-deprecated-packages",
				"--archive", "./testdata/test-image-with-deprecated.tar",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},
		},
		{
			Name: "scanning_insecure_chiseled_ubuntu_image",
			Args: []string{
				"", "image", "--format=json",
				"--archive", "./testdata/test-chisel.tar",
			},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_scanning_insecure_chiseled_ubuntu_image",
		},
		{
			Name: "scanning_opensuse_leap_15.5_image",
			Args: []string{"", "image", "--archive", "--format=json", "./testdata/test-opensuse-leap-15.5.tar"},
			Exit: 1,
			ReplaceRules: []testutility.JSONReplaceRule{
				testutility.GroupsAsArrayLen,
				testutility.OnlyIDVulnsRule,
				testutility.OnlyFirstBaseImage,
				testutility.AnyDiffID,
			},

			CassetteName: "TestCommand_OCIImage_Scanning_openSUSE_Leap_15.5_image",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// the os/rpm extractor has a Windows-only stub implementation upstream
			// (osv-scalibr's rpm_dummy.go) that never finds any packages, so
			// RPM-based image tests can't pass there yet
			if runtime.GOOS == "windows" && (strings.Contains(strings.ToLower(tt.Name), "opensuse") || strings.Contains(strings.ToLower(tt.Name), "almalinux")) {
				testutility.Skip(t, "Skipping RPM-based test as os/rpm extraction is not supported on Windows")
			}

			// point out that we need the images to be built and saved separately
			for _, arg := range tt.Args {
				if strings.HasPrefix(arg, "./testdata/") && strings.HasSuffix(arg, ".tar") {
					if _, err := os.Stat(arg); errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s does not exist - have you run scripts/build_test_images.sh?", arg)
					}
				}
			}

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

// TestCommand_OCIImage_ChiselBinaryToSource tests how the Ubuntu binary-to-source
// enricher (os/ubuntu/binarytosource) interacts with chisel-extracted packages,
// which only record binary package names.
func TestCommand_OCIImage_ChiselBinaryToSource(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	tests := []testcmd.Case{
		{
			// Without the enricher, chisel packages are matched using their binary
			// names, so only packages whose binary name matches an Ubuntu source
			// package name (e.g. coreutils) have vulnerabilities reported.
			Name: "binarytosource_enricher_disabled",
			Args: []string{
				"", "image",
				"--x-disable-plugins=os/ubuntu/binarytosource",
				"--archive", "./testdata/test-chisel.tar",
			},
			Exit: 1,
		},
		{
			// Network access is still allowed, so the enricher fills in source names
			// and the local database matcher should match against them (e.g. libc6
			// is matched against glibc advisories).
			Name: "offline_vulnerabilities",
			Args: []string{
				"", "image",
				"--offline-vulnerabilities", "--download-offline-databases",
				"--archive", "./testdata/test-chisel.tar",
			},
			Exit: 1,
		},
		{
			// The enricher must not run in offline mode, as it sends package names to
			// osv.dev; the only network requests made should be database downloads.
			// Packages are matched by binary name, so only coreutils is matched.
			Name: "offline",
			Args: []string{
				"", "image",
				"--offline", "--download-offline-databases",
				"--archive", "./testdata/test-chisel.tar",
			},
			Exit: 1,

			CassetteName: testcmd.NoInteractions,
		},
		{
			// Package overrides can match either the binary or source package name,
			// including source names which are only known after enrichment.
			Name: "package_overrides_match_binary_and_source_names",
			Args: []string{
				"", "image",
				"--config", "./testdata/chisel-package-overrides.toml",
				"--archive", "./testdata/test-chisel.tar",
			},
			Exit: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			// point out that we need the images to be built and saved separately
			for _, arg := range tt.Args {
				if strings.HasPrefix(arg, "./testdata/") && strings.HasSuffix(arg, ".tar") {
					if _, err := os.Stat(arg); errors.Is(err, os.ErrNotExist) {
						t.Fatalf("%s does not exist - have you run scripts/build_test_images.sh?", arg)
					}
				}
			}

			testcmd.RunAndMatchSnapshots(t, tt)
		})
	}
}

func TestCommand_OCIImage_AllPackagesIgnored(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	for _, tt := range []struct {
		name  string
		image string
		exit  int
	}{
		{"all_chisel_packages_ignored", "./testdata/test-chisel.tar", 0},
		{"no_chisel_packages_found", "./testdata/test-ubuntu.tar", 128},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testcmd.RunAndNormalize(t, testcmd.Case{
				Args: []string{"", "image", "--x-no-default-plugins", "--x-plugins=os/chisel",
					"--config", "./testdata/ignore-all-packages.toml", "--archive", tt.image},
				Exit:         tt.exit,
				CassetteName: testcmd.NoInteractions,
			})
		})
	}
}

func TestCommand_OCIImage_ChiselOverridesAllPackages(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Requires docker to build the images")

	stdout, _ := testcmd.RunAndNormalize(t, testcmd.Case{
		Args: []string{"", "image", "--format=json", "--all-packages",
			"--config", "./testdata/chisel-package-overrides.toml", "--archive", "./testdata/test-chisel.tar"},
		Exit:         1,
		CassetteName: "TestCommand_OCIImage_ChiselBinaryToSource_package_overrides_match_binary_and_source_names",
	})

	var results models.VulnerabilityResults
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatal(err)
	}

	const (
		removed       = "removed"
		vulnsIgnored  = "kept, vulns ignored"
		vulnsReported = "kept, vulns reported"
	)
	want := map[string]string{
		"libc6":                   removed,       // ignored by its source name, glibc
		"libssl3t64":              removed,       // ignored by a regex matching its binary name
		"openssl-provider-legacy": vulnsReported, // same source as libssl3t64, but no override matches it
		"zlib1g":                  vulnsIgnored,  // vulnerabilities ignored by its binary name
		"coreutils":               vulnsIgnored,  // vulnerabilities ignored by its binary name
		"gnu-coreutils":           vulnsReported, // its source is coreutils, but that override only matches binaries
	}

	got := make(map[string]string, len(want))
	for name := range want {
		got[name] = removed
	}
	for _, source := range results.Results {
		for _, pkg := range source.Packages {
			name := pkg.Package.OSPackageName
			if _, ok := want[name]; !ok {
				continue
			}
			got[name] = vulnsIgnored
			if len(pkg.Vulnerabilities) > 0 {
				got[name] = vulnsReported
			}
		}
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("package results mismatch (-want +got):\n%s", diff)
	}
}

func TestCommand_HtmlFile(t *testing.T) {
	t.Parallel()
	testutility.SkipIfNotAcceptanceTesting(t, "Needs built container images")

	testDir := testutility.CreateTestDir(t)

	_, stderr := testcmd.RunAndNormalize(t, testcmd.Case{
		Name: "one_specific_supported_lockfile",
		Args: []string{"",
			"image", "--format=html", "--output-file", testDir + "/report.html",
			"--archive", "./testdata/test-alpine.tar",
		},
		Exit: 1,
	})

	testutility.NewSnapshot().WithWindowsReplacements(map[string]string{
		"CreateFile": "stat",
	}).MatchText(t, stderr)

	_, err := os.Stat(testDir + "/report.html")

	if err != nil {
		t.Errorf("Unexpected %v", err)
	}
}
