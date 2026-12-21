package osvscanner

import (
	"testing"

	"github.com/gobwas/glob"
	"github.com/google/osv-scanner/v2/internal/cachedregexp"
)

func Test_parseExcludeArg(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		arg             string
		wantPatternType string
		wantPattern     string
	}{
		{"exact_directory_name", "test", "", "test"},
		{"exact_with_colon_escape", ":test", "", "test"},
		{"glob_pattern", "g:**/test/**", "g", "**/test/**"},
		{"regex_pattern", "r:\\.git", "r", "\\.git"},
		{"regex_with_pipe", "r:node_modules|vendor", "r", "node_modules|vendor"},
		{"empty_string", "", "", ""},
		{"directory_with_colon_escape", ":my:project", "", "my:project"},
		{"single_letter_dir", "g", "", "g"},
		{"path_like_glob", "test/path", "", "test/path"},
		{"unknown_prefix_returns_prefix", "x:pattern", "x", "pattern"},
		// Windows specific tests - these will run on Linux too but result might depend on OS
		// We expect r: to be regex on ALL platforms now with the fix (since it falls through on Linux, and matches explicit check on Windows)
		{"windows_regex_lower_r", `r:pattern`, "r", "pattern"},
		{"windows_glob_lower_g", `g:pattern`, "g", "pattern"},
		{"windows_regex_simple", `r:foo`, "r", "foo"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			patternType, pattern := parseExcludeArg(tt.arg)
			if patternType != tt.wantPatternType {
				t.Errorf("parseExcludeArg(%q) patternType = %q, want %q", tt.arg, patternType, tt.wantPatternType)
			}
			if pattern != tt.wantPattern {
				t.Errorf("parseExcludeArg(%q) pattern = %q, want %q", tt.arg, pattern, tt.wantPattern)
			}
		})
	}
}

func Test_parseExcludePatterns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		patterns      []string
		wantErr       bool
		dirsCount     int
		globTestPath  string
		regexTestPath string
	}{
		{
			name:      "single_exact_directory",
			patterns:  []string{"test"},
			dirsCount: 1,
		},
		{
			name:      "multiple_exact_directories",
			patterns:  []string{"test", "docs", "vendor"},
			dirsCount: 3,
		},
		{
			name:         "single_glob_pattern",
			patterns:     []string{"g:**/test/**"},
			globTestPath: "foo/test/bar",
		},
		{
			name:          "single_regex_pattern",
			patterns:      []string{"r:\\.git"},
			regexTestPath: ".git",
		},
		{
			name:          "mixed_patterns",
			patterns:      []string{"vendor", "g:**/test/**", "r:node_modules"},
			dirsCount:     1,
			globTestPath:  "foo/test/bar",
			regexTestPath: "node_modules",
		},
		{
			name:         "multiple_glob_patterns",
			patterns:     []string{"g:**/test/**", "g:**/docs/**"},
			globTestPath: "foo/docs/readme",
		},
		{
			name:          "multiple_regex_patterns",
			patterns:      []string{"r:\\.git", "r:\\.cache"},
			regexTestPath: ".cache",
		},
		{
			name:     "empty_patterns",
			patterns: []string{},
		},
		{
			name:     "invalid_glob",
			patterns: []string{"g:["},
			wantErr:  true,
		},
		{
			name:     "invalid_regex",
			patterns: []string{"r:[invalid"},
			wantErr:  true,
		},
		{
			name:      "colon_escape_for_exact_match",
			patterns:  []string{":my:project"},
			dirsCount: 1,
		},
		{
			name:     "unknown_prefix_returns_error",
			patterns: []string{"x:pattern"},
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := parseExcludePatterns(tt.patterns)

			if (err != nil) != tt.wantErr {
				t.Errorf("parseExcludePatterns() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr {
				return
			}

			// Check dirs count
			if len(result.dirsToSkip) != tt.dirsCount {
				t.Errorf("parseExcludePatterns() dirsToSkip count = %d, want %d", len(result.dirsToSkip), tt.dirsCount)
			}

			// Check glob pattern presence and matching
			wantGlob := tt.globTestPath != ""
			if (result.globPattern != nil) != wantGlob {
				t.Errorf("parseExcludePatterns() globPattern present = %v, want %v", result.globPattern != nil, wantGlob)
			}
			if wantGlob && result.globPattern != nil {
				if !result.globPattern.Match(tt.globTestPath) {
					t.Errorf("globPattern.Match(%q) = false, want true", tt.globTestPath)
				}
			}

			// Check regex pattern presence and matching
			wantRegex := tt.regexTestPath != ""
			if (result.regexPattern != nil) != wantRegex {
				t.Errorf("parseExcludePatterns() regexPattern present = %v, want %v", result.regexPattern != nil, wantRegex)
			}
			if wantRegex && result.regexPattern != nil {
				if !result.regexPattern.MatchString(tt.regexTestPath) {
					t.Errorf("regexPattern.MatchString(%q) = false, want true", tt.regexTestPath)
				}
			}
		})
	}
}

func Test_parseExcludePatterns_Isolation(t *testing.T) {
	t.Parallel()

	t.Run("invalid_combined_patterns_return_error", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name     string
			patterns []string
		}{
			{"unbalanced_regex_parens", []string{"r:foo)", "r:(bar"}},
			{"unclosed_glob_brace_after_literal_close", []string{"g:a}", "g:{b"}},
			{"glob_trailing_backslash", []string{`g:foo\`, "g:bar"}},
			{"regex_trailing_backslash", []string{`r:foo\`, "r:bar"}},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				if _, err := parseExcludePatterns(tt.patterns); err == nil {
					t.Errorf("parseExcludePatterns(%q) = nil error, want error", tt.patterns)
				}
			})
		}
	})

	t.Run("glob_patterns_are_isolated", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name       string
			rawGlobs   []string
			matchPaths []string
			missPaths  []string
		}{
			{
				name:       "literal_comma",
				rawGlobs:   []string{"**/a,b/**", "**/vendor/**"},
				matchPaths: []string{"proj/a,b/pkg", "proj/vendor/pkg"},
				missPaths:  []string{"proj/a", "b/pkg", "proj/a/pkg"},
			},
			{
				name:       "literal_closing_brace",
				rawGlobs:   []string{"**/a}b/**", "**/vendor/**"},
				matchPaths: []string{"proj/a}b/pkg", "proj/vendor/pkg"},
				missPaths:  []string{"proj/a", "proj/a/pkg", "proj/b/pkg"},
			},
			{
				name:       "escaped_backslash_before_comma",
				rawGlobs:   []string{`**/a\\,b/**`, "**/vendor/**"},
				matchPaths: []string{`proj/a\,b/pkg`, "proj/vendor/pkg"},
				missPaths:  []string{"proj/a,b/pkg", `proj/a\`, "b/pkg"},
			},
			{
				name:       "escaped_open_brace_with_literal_comma_and_close",
				rawGlobs:   []string{`**/a\{b,c}d/**`, "**/vendor/**"},
				matchPaths: []string{"proj/a{b,c}d/pkg", "proj/vendor/pkg"},
				missPaths:  []string{"proj/abd/pkg", "proj/acd/pkg", "proj/a{b"},
			},
			{
				name:       "nested_braces_with_top_level_comma_and_brace",
				rawGlobs:   []string{"**/{foo,bar},baz}/**", "**/vendor/**"},
				matchPaths: []string{"proj/foo,baz}/pkg", "proj/bar,baz}/pkg", "proj/vendor/pkg"},
				missPaths:  []string{"proj/foo/pkg", "proj/baz}/pkg"},
			},
			{
				name:       "escaped_comma_and_brace_inside_nested_group",
				rawGlobs:   []string{`**/{a,b\,c}/**`, `**/{x,y\}z}/**`},
				matchPaths: []string{"proj/a/pkg", "proj/b,c/pkg", "proj/x/pkg", "proj/y}z/pkg"},
				missPaths:  []string{"proj/b/pkg", "proj/c/pkg", "proj/y/pkg"},
			},
			{
				name:       "character_classes_with_braces_commas_and_brackets",
				rawGlobs:   []string{"**/a[,]b/**", "**/a[}]b/**", "**/a[{]b/**", `**/a[\]]b/**`, "**/a[a-}]b/**", "**/a[A-]]b/**", `**/a[\-z]b/**`},
				matchPaths: []string{"proj/a,b/pkg", "proj/a}b/pkg", "proj/a{b/pkg", "proj/a]b/pkg", "proj/azb/pkg", "proj/aAb/pkg", `proj/a\b/pkg`},
				missPaths:  []string{"proj/a/pkg", "proj/b/pkg", "proj/a/b/pkg"},
			},
			{
				name:       "empty_glob_with_non_empty",
				rawGlobs:   []string{"", "**/vendor/**"},
				matchPaths: []string{"", "proj/vendor/pkg"},
				missPaths:  []string{"proj/src/pkg"},
			},
			{
				name:       "unicode_with_literal_comma",
				rawGlobs:   []string{"**/café,naïve/**", "**/vendor/**"},
				matchPaths: []string{"proj/café,naïve/pkg", "proj/vendor/pkg"},
				missPaths:  []string{"proj/café", "naïve/pkg"},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				args := make([]string, len(tt.rawGlobs))
				individual := make([]*glob.Pattern, len(tt.rawGlobs))
				for i, raw := range tt.rawGlobs {
					args[i] = "g:" + raw
					compiled, err := glob.Compile(raw, '/')
					if err != nil {
						t.Fatalf("glob.Compile(%q) unexpected error: %v", raw, err)
					}
					individual[i] = compiled
				}

				res, err := parseExcludePatterns(args)
				if err != nil {
					t.Fatalf("parseExcludePatterns(%q) unexpected error: %v", args, err)
				}

				matchesAny := func(path string) bool {
					for _, g := range individual {
						if g.Match(path) {
							return true
						}
					}

					return false
				}

				for _, path := range tt.matchPaths {
					if !res.globPattern.Match(path) {
						t.Errorf("globPattern.Match(%q) = false, want true", path)
					}
					if got, want := res.globPattern.Match(path), matchesAny(path); got != want {
						t.Errorf("globPattern.Match(%q) = %v, want equivalence with individual patterns (%v)", path, got, want)
					}
				}
				for _, path := range tt.missPaths {
					if res.globPattern.Match(path) {
						t.Errorf("globPattern.Match(%q) = true, want false", path)
					}
					if got, want := res.globPattern.Match(path), matchesAny(path); got != want {
						t.Errorf("globPattern.Match(%q) = %v, want equivalence with individual patterns (%v)", path, got, want)
					}
				}
			})
		}
	})

	t.Run("regex_patterns_are_isolated", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name       string
			rawRegexes []string
			matchPaths []string
			missPaths  []string
		}{
			{
				name:       "inline_case_insensitive_flag_does_not_leak",
				rawRegexes: []string{"(?i)vendor", "SecretDir"},
				matchPaths: []string{"vendor", "VENDOR", "Vendor", "SecretDir"},
				missPaths:  []string{"secretdir", "SECRETDIR"},
			},
			{
				name:       "inline_multiline_and_dotall_flags_do_not_leak",
				rawRegexes: []string{"(?ms)^foo.*bar$", "^baz.qux$"},
				matchPaths: []string{"x\nfoo\nbar\ny", "bazXqux"},
				missPaths:  []string{"x\nbazXqux\ny", "baz\nqux"},
			},
			{
				name:       "anchors_and_internal_alternations_preserved",
				rawRegexes: []string{"^alpha|beta$", "gamma"},
				matchPaths: []string{"alpha/1", "1/beta", "x/gamma/y"},
				missPaths:  []string{"x/alpha", "beta/x", "delta"},
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				args := make([]string, len(tt.rawRegexes))
				individual := make([]string, len(tt.rawRegexes))
				for i, raw := range tt.rawRegexes {
					args[i] = "r:" + raw
					individual[i] = raw
				}

				res, err := parseExcludePatterns(args)
				if err != nil {
					t.Fatalf("parseExcludePatterns(%q) unexpected error: %v", args, err)
				}

				matchesAny := func(path string) bool {
					for _, raw := range individual {
						if cachedregexp.MustCompile(raw).MatchString(path) {
							return true
						}
					}

					return false
				}

				for _, path := range tt.matchPaths {
					if !res.regexPattern.MatchString(path) {
						t.Errorf("regexPattern.MatchString(%q) = false, want true", path)
					}
					if got, want := res.regexPattern.MatchString(path), matchesAny(path); got != want {
						t.Errorf("regexPattern.MatchString(%q) = %v, want equivalence with individual patterns (%v)", path, got, want)
					}
				}
				for _, path := range tt.missPaths {
					if res.regexPattern.MatchString(path) {
						t.Errorf("regexPattern.MatchString(%q) = true, want false", path)
					}
					if got, want := res.regexPattern.MatchString(path), matchesAny(path); got != want {
						t.Errorf("regexPattern.MatchString(%q) = %v, want equivalence with individual patterns (%v)", path, got, want)
					}
				}
			})
		}
	})
}
