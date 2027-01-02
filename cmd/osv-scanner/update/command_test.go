package update_test

import (
	"os"
	"testing"

	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/testcmd"
	"github.com/google/osv-scanner/v2/internal/testutility"
)

func TestCommand(t *testing.T) {
	t.Parallel()

	tests := []testcmd.Case{
		{
			Name: "with_no_arguments",
			Args: []string{"", "update"},
			Exit: 127,
		},
		{
			Name: "update_pom.xml_with_in-place_changes",
			Args: []string{"", "update", "-M=./testdata/pom.xml"},
			Exit: 0,
		},
		{
			Name: "update_pom_with_in_place_changes_using_deps_dev_data_source",
			Args: []string{"", "update", "--data-source", "deps.dev", "-M", "./testdata/pom.xml"},
			Exit: 0,
		},
		{
			Name: "update_pom_with_in_place_changes_using_native_data_source",
			Args: []string{"", "update", "--data-source", "native", "-M", "./testdata/pom.xml"},
			// TODO: This should probably not return 0 when it fails to get any versions.
			Exit: 0,
			Skip: "Skipping for now as Maven is enforcing stricter 429s. (This is returning 0 even though it failed to get any versions as well)",
		},
		{
			Name: "errors_with_invalid_data_source",
			Args: []string{"", "update", "--data-source", "github", "-M", "./testdata/pom.xml"},
			Exit: 127,
		},
		{
			Name: "file_does_not_exist",
			Args: []string{"", "update", "-M", "./testdata/does_not_exist.xml"},
			Exit: 127,
		},
		{
			Name: "errors_with_invalid_upgrade_config_level",
			Args: []string{"", "update", "--upgrade-config=Minor", "-M", "./testdata/pom.xml"},
			Exit: 127,
		},
		{
			Name: "errors_with_invalid_package_upgrade_config_level",
			Args: []string{"", "update", "--upgrade-config=junit:junit:minr", "-M", "./testdata/pom.xml"},
			Exit: 127,
		},
		// TODO: add other test cases.
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			t.Parallel()

			tt.CassetteName = testcmd.NoInteractions

			// Update action overwrites files, copy them to a temporary directory.
			testDir := testutility.CreateTestDir(t)

			manifest := testcmd.CopyFileFlagTo(t, tt, "-M", testDir)

			testcmd.RunAndMatchSnapshots(t, tt)

			if manifest != "" {
				b, err := os.ReadFile(manifest)
				if err != nil {
					t.Fatalf("could not read test file: %v", err)
				}
				testutility.NewSnapshot().WithCRLFReplacement().MatchText(t, string(b))
			}
		})
	}
}
