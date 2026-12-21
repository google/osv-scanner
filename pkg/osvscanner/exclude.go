package osvscanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/gobwas/glob"
	"github.com/gobwas/glob/syntax"
	"github.com/google/osv-scanner/v2/internal/cachedregexp"
	"github.com/google/osv-scanner/v2/internal/cmdlogger"
)

// excludePatterns holds parsed patterns for excluding paths during scanning.
// Supports three types of patterns:
//   - dirsToSkip: exact directory names to skip
//   - globPattern: glob patterns (g:pattern syntax)
//   - regexPattern: regex patterns (r:pattern syntax)
type excludePatterns struct {
	dirsToSkip   []string       // Exact directory names to skip
	globPattern  *glob.Pattern  // Combined glob pattern using {p1,p2,...} syntax
	regexPattern *regexp.Regexp // Combined regex pattern using (?:p1)|(?:p2)|... syntax
}

// parseExcludePatterns parses the exclude patterns from command line.
// Pattern syntax (matching --lockfile flag style):
//   - "dirname" or ":dirname" -> exact directory name (dirsToSkip)
//   - "g:pattern" -> glob pattern (globPattern)
//   - "r:pattern" -> regex pattern (regexPattern)
//
// The ":" prefix is an escape hatch for directory names containing colons.
func parseExcludePatterns(patterns []string) (*excludePatterns, error) {
	var dirsToSkip []string
	var globPatterns []string
	var regexPatterns []string

	for _, p := range patterns {
		patternType, pattern := parseExcludeArg(p)

		switch patternType {
		case "":
			// Exact directory name
			dirsToSkip = append(dirsToSkip, pattern)
		case "g":
			globPatterns = append(globPatterns, pattern)
		case "r":
			regexPatterns = append(regexPatterns, pattern)
		default:
			return nil, fmt.Errorf("unknown pattern type %q in %q; use g: for glob or r: for regex", patternType, p)
		}
	}

	result := &excludePatterns{
		dirsToSkip: dirsToSkip,
	}

	// Compile glob patterns using {p1,p2,...} syntax
	if len(globPatterns) > 0 {
		g, err := compileGlobPatterns(globPatterns)
		if err != nil {
			return nil, err
		}
		result.globPattern = g
	}

	// Compile regex patterns using (?:p1)|(?:p2)|... syntax
	if len(regexPatterns) > 0 {
		r, err := compileRegexPatterns(regexPatterns)
		if err != nil {
			return nil, err
		}
		result.regexPattern = r
	}

	return result, nil
}

func compileGlobPatterns(patterns []string) (*glob.Pattern, error) {
	escaped := make([]string, len(patterns))
	for i, p := range patterns {
		g, err := glob.Compile(p, '/')
		if err != nil {
			return nil, fmt.Errorf("invalid glob pattern %q: %w", p, err)
		}
		if len(patterns) == 1 {
			return g, nil
		}
		escaped[i] = escapeGlobForGroup(p)
	}

	combined := "{" + strings.Join(escaped, ",") + "}"
	g, err := glob.Compile(combined, '/')
	if err != nil {
		return nil, fmt.Errorf("invalid glob pattern %q: %w", combined, err)
	}

	return g, nil
}

// escapeGlobForGroup escapes top-level literal ',' and '}' in a validated
// gobwas/glob pattern so it can be safely embedded in an outer {...} group.
func escapeGlobForGroup(pattern string) string {
	if !strings.ContainsAny(pattern, ",}") {
		return pattern
	}

	var b strings.Builder
	b.Grow(len(pattern))

	lex := syntax.NewLexer(pattern)
	for braceDepth, inRange, prev := 0, false, 0; ; {
		tok := lex.Next()
		if tok.Type == syntax.EOF || tok.Type == syntax.Error {
			return b.String()
		}
		if inRange {
			inRange = tok.Type != syntax.RangeClose
			continue
		}

		end := lex.Offset()
		if tok.Type == syntax.Text && braceDepth == 0 {
			b.WriteString(strings.ReplaceAll(glob.QuoteMeta(tok.Data), ",", `\,`))
		} else {
			b.WriteString(pattern[prev:end])
			switch tok.Type {
			case syntax.RangeOpen:
				inRange = true
			case syntax.TermsOpen:
				braceDepth++
			case syntax.TermsClose:
				braceDepth--
			default:
			}
		}
		prev = end
	}
}

func compileRegexPatterns(patterns []string) (*regexp.Regexp, error) {
	wrapped := make([]string, len(patterns))
	for i, p := range patterns {
		r, err := cachedregexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("invalid regex pattern %q: %w", p, err)
		}
		if len(patterns) == 1 {
			return r, nil
		}
		wrapped[i] = "(?:" + p + ")"
	}

	combined := strings.Join(wrapped, "|")
	r, err := cachedregexp.Compile(combined)
	if err != nil {
		return nil, fmt.Errorf("invalid regex pattern %q: %w", combined, err)
	}

	return r, nil
}

// parseExcludeArg parses a single exclude argument.
// Returns (patternType, pattern) where:
//   - patternType is "" for exact match, "g" for glob, "r" for regex, or the unknown prefix
//   - pattern is the actual pattern to use
//
// Unknown prefixes are returned as-is so the caller can provide appropriate error messages.
func parseExcludeArg(arg string) (string, string) {
	// Handle Windows absolute paths (e.g., C:\path)
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(arg, "r:") || strings.HasPrefix(arg, "g:") {
			cmdlogger.Warnf("interpreting as regex/glob and not absolute path: %s", arg)
		} else if filepath.IsAbs(arg) {
			return "", arg
		}
	}

	patternType, pattern, found := strings.Cut(arg, ":")
	if !found {
		// No colon found, treat as exact directory name
		return "", arg
	}

	// Empty prefix means exact match (escape hatch for paths with colons)
	// "g" prefix means glob pattern
	// "r" prefix means regex pattern
	// Return all prefixes (including unknown ones) to let the caller handle validation
	return patternType, pattern
}
