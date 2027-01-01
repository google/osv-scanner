package source_test

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"

	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/helper"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/scan/source"
	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/testlogger"
	"github.com/urfave/cli/v3"
)

func TestExcludeFlagPreservesCommas(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		args        []string
		wantExclude []string
		wantPlugins []string
	}{
		{
			name:        "glob_brace_group",
			args:        []string{"source", "--x-exclude=g:**/{a,b}"},
			wantExclude: []string{"g:**/{a,b}"},
		},
		{
			name:        "regex_quantifier",
			args:        []string{"source", "--x-exclude=r:dir_[0-9]{1,3}"},
			wantExclude: []string{"r:dir_[0-9]{1,3}"},
		},
		{
			name:        "literal_comma_in_glob",
			args:        []string{"source", "--x-exclude=g:**/a,b/**"},
			wantExclude: []string{"g:**/a,b/**"},
		},
		{
			name:        "exact_directory_name_with_comma",
			args:        []string{"source", "--x-exclude=a,b"},
			wantExclude: []string{"a,b"},
		},
		{
			name:        "repeated_flags_with_commas",
			args:        []string{"source", "--x-exclude=g:**/{a,b}", "--x-exclude=r:dir_[0-9]{1,3}"},
			wantExclude: []string{"g:**/{a,b}", "r:dir_[0-9]{1,3}"},
		},
		{
			name:        "deprecated_flag_preserves_commas",
			args:        []string{"source", "--experimental-exclude=g:**/{a,b}"},
			wantExclude: []string{"g:**/{a,b}"},
		},
		{
			name:        "other_slice_flags_still_split_on_commas",
			args:        []string{"source", "--x-exclude=g:**/{a,b}", "--x-plugins=sbom/spdx,sbom/cdx"},
			wantExclude: []string{"g:**/{a,b}"},
			wantPlugins: []string{"sbom/spdx", "sbom/cdx"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if handler, ok := slog.Default().Handler().(*testlogger.Handler); ok {
				handler.AddInstance(cmdlogger.New(io.Discard, io.Discard))
				defer handler.Delete()
			}

			cmd := source.Command(io.Discard, io.Discard, nil)
			var gotExclude, gotPlugins []string
			cmd.Action = func(_ context.Context, c *cli.Command) error {
				gotExclude = c.StringSlice(helper.FallbackToDeprecatedName(c, "x-exclude", "experimental-exclude"))
				gotPlugins = c.StringSlice("x-plugins")

				return nil
			}

			if err := cmd.Run(t.Context(), tt.args); err != nil {
				t.Fatalf("cmd.Run(%q) unexpected error: %v", tt.args, err)
			}

			if !slices.Equal(gotExclude, tt.wantExclude) {
				t.Errorf("exclude patterns = %q, want %q", gotExclude, tt.wantExclude)
			}
			if tt.wantPlugins != nil && !slices.Equal(gotPlugins, tt.wantPlugins) {
				t.Errorf("x-plugins = %q, want %q", gotPlugins, tt.wantPlugins)
			}
		})
	}
}
