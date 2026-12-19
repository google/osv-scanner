package testcmd

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/osv-scanner/v2/internal/grpcvcr"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/recorder"
)

// cassetteUsage tracks how a cassette was used across all the tests in the
// current package that inserted it
type cassetteUsage struct {
	mu sync.Mutex
	// the requests (by interaction key) that were replayed or recorded
	used map[string]bool
	// whether any test using the cassette failed, in which case it might
	// not have reached all the interactions it needs
	failed bool
	// removes the interactions that were not used, returning how many were
	// removed; with dryRun the cassette is not written
	prune pruneFunc
}

type pruneFunc func(path string, used map[string]bool, dryRun bool) (int, error)

var (
	cassetteUsagesMu sync.Mutex
	cassetteUsages   = map[string]*cassetteUsage{}
)

// trackCassetteUsage returns the usage of the cassette at the given path,
// which is shared by all the tests that use the cassette
func trackCassetteUsage(t *testing.T, path string, prune pruneFunc) *cassetteUsage {
	t.Helper()

	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	usage, ok := cassetteUsages[path]
	if !ok {
		usage = &cassetteUsage{used: map[string]bool{}, prune: prune}
		cassetteUsages[path] = usage
	}

	t.Cleanup(func() {
		usage.mu.Lock()
		defer usage.mu.Unlock()

		usage.failed = usage.failed || t.Failed()
	})

	return usage
}

func (u *cassetteUsage) use(key string) {
	u.mu.Lock()
	defer u.mu.Unlock()

	u.used[key] = true
}

// interactionKey identifies the request of an interaction for pruning purposes
func interactionKey(r cassette.Request) string {
	return fmt.Sprintf("%s %s %v\n%s", r.Method, r.URL, r.Headers, r.Body)
}

// grpcInteractionKey identifies the request of a gRPC interaction for pruning purposes
func grpcInteractionKey(i grpcvcr.Interaction) string {
	return i.Method + "\n" + i.Request
}

// keepFirstUsed returns a function reporting if an interaction should be kept,
// which is only the case for the first interaction of each used request, as
// that is the one that will always be matched by the recorder
func keepFirstUsed(used map[string]bool) func(key string) bool {
	seen := map[string]bool{}

	return func(key string) bool {
		if !used[key] || seen[key] {
			return false
		}

		seen[key] = true

		return true
	}
}

// isFilteringTests reports if the test run has been narrowed with -run or -skip,
// meaning tests sharing a cassette might not have run
func isFilteringTests() bool {
	for _, name := range []string{"test.run", "test.skip"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			return true
		}
	}

	return false
}

// PruneCassettes removes interactions which were not used by any test from the
// cassettes used in this test run; in CI it instead exits with an error if there
// are any, so that they get removed locally and committed.
//
// It must be called from TestMain after m.Run, and will not prune:
//   - if cassettes are not being replayed, as usage can only be tracked then
//   - if tests were filtered with -run or -skip
//   - cassettes that were not used by any test in this run
//   - cassettes used by a test that failed
//   - cassettes shared between OS-specific tests (named "AllPlatforms"),
//     as tests for other platforms will have been skipped
func PruneCassettes() {
	mode := determineRecorderMode()

	if (mode != recorder.ModeReplayOnly && mode != recorder.ModeReplayWithNewEpisodes) || isFilteringTests() {
		return
	}

	_, inCI := os.LookupEnv("CI")

	if !pruneUsedCassettes(inCI) {
		os.Exit(1)
	}
}

// pruneUsedCassettes prunes each cassette that was used, returning false if any
// failed to be pruned, or with dryRun if any have unused interactions
func pruneUsedCassettes(dryRun bool) bool {
	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	ok := true

	for path, usage := range cassetteUsages {
		if usage.failed || len(usage.used) == 0 || strings.Contains(path, "AllPlatforms") {
			continue
		}

		removed, err := usage.prune(path, usage.used, dryRun)
		if err != nil {
			fmt.Printf("Error pruning %s: %v\n", path, err)
			ok = false

			continue
		}

		if removed == 0 {
			continue
		}

		if dryRun {
			fmt.Printf("%s has %d unused interaction(s); run the tests locally to remove them\n", path, removed)
			ok = false
		} else {
			fmt.Printf("Pruned %d unused interaction(s) from %s\n", removed, path)
		}
	}

	return ok
}

// pruneHTTPCassette prunes a go-vcr cassette
func pruneHTTPCassette(path string, used map[string]bool, dryRun bool) (int, error) {
	// go-vcr adds the extension itself
	cass, err := cassette.Load(strings.TrimSuffix(path, ".yaml"))
	if err != nil {
		return 0, err
	}

	keep := keepFirstUsed(used)
	before := len(cass.Interactions)

	cass.Interactions = slices.DeleteFunc(cass.Interactions, func(i *cassette.Interaction) bool {
		return !keep(interactionKey(i.Request))
	})

	removed := before - len(cass.Interactions)

	if removed == 0 || dryRun {
		return removed, nil
	}

	cass.MarshalFunc = marshalCassettes

	return removed, cass.Save()
}

// pruneGRPCCassette prunes a grpcvcr cassette
func pruneGRPCCassette(path string, used map[string]bool, dryRun bool) (int, error) {
	keep := keepFirstUsed(used)

	return grpcvcr.PruneCassette(path, func(i grpcvcr.Interaction) bool {
		return keep(grpcInteractionKey(i))
	}, dryRun)
}
