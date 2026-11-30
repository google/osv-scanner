package testcmd

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/osv-scanner/v2/internal/grpcvcr"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/recorder"
)

// pruneAction is what to do with cassette interactions that were not used
type pruneAction int

const (
	// pruneActionNone leaves unused interactions in place
	pruneActionNone pruneAction = iota
	// pruneActionRemove removes unused interactions from cassettes
	pruneActionRemove
	// pruneActionCheck fails the test run if there are unused interactions
	pruneActionCheck
)

// determinePruneAction decides what to do with unused interactions based on
// the recorder mode, as usage can only be tracked when replaying cassettes.
//
// In CI unused interactions fail the run rather than being removed, so that
// they get removed locally and committed.
func determinePruneAction() pruneAction {
	if os.Getenv("TEST_VCR_PRUNE") == "false" {
		return pruneActionNone
	}

	switch determineRecorderMode() {
	case recorder.ModeReplayOnly, recorder.ModeReplayWithNewEpisodes:
	case recorder.ModeRecordOnly, recorder.ModeRecordOnce, recorder.ModePassthrough:
		return pruneActionNone
	}

	if _, inCI := os.LookupEnv("CI"); inCI {
		return pruneActionCheck
	}

	return pruneActionRemove
}

// cassetteUsage tracks how each cassette was used across all the tests
// in the current package that inserted it
type cassetteUsage struct {
	// the most times each request was used (replayed or recorded) by a single
	// recorder; since go-vcr interactions are not replayable, this is how many
	// copies need keeping
	replays map[string]int
	// whether any test using the cassette failed, in which case it might
	// not have reached all the interactions it needs
	failed bool
	// removes the interactions that were not used, returning how many were
	// removed; with dryRun the cassette is not written
	prune pruneFunc
}

type pruneFunc func(path string, replays map[string]int, dryRun bool) (int, error)

var (
	cassetteUsagesMu sync.Mutex
	cassetteUsages   = map[string]*cassetteUsage{}
)

// interactionKey identifies the request of an interaction for pruning purposes
func interactionKey(r cassette.Request) string {
	return fmt.Sprintf("%s %s %v\n%s", r.Method, r.URL, r.Headers, r.Body)
}

// grpcInteractionKey identifies the request of a gRPC interaction for pruning purposes
func grpcInteractionKey(i grpcvcr.Interaction) string {
	return i.Method + "\n" + i.Request
}

// replayCounter counts the interactions used by a single recorder
type replayCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func newReplayCounter() *replayCounter {
	return &replayCounter{counts: map[string]int{}}
}

func (c *replayCounter) add(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.counts[key]++
}

// recordCassetteUsage merges the replays of a single recorder into the usage of its cassette
func recordCassetteUsage(
	t *testing.T,
	path string,
	counter *replayCounter,
	prune pruneFunc,
) {
	t.Helper()

	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	usage, ok := cassetteUsages[path]
	if !ok {
		usage = &cassetteUsage{replays: map[string]int{}, prune: prune}
		cassetteUsages[path] = usage
	}

	usage.failed = usage.failed || t.Failed()

	counter.mu.Lock()
	defer counter.mu.Unlock()

	for key, count := range counter.counts {
		usage.replays[key] = max(usage.replays[key], count)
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
// cassettes used in this test run, or in CI exits with an error if there are any.
//
// It must be called from TestMain after m.Run, and will not prune:
//   - if tests were filtered with -run or -skip
//   - cassettes that were not used by any test in this run
//   - cassettes used by a test that failed
//   - cassettes shared between OS-specific tests (named "AllPlatforms"),
//     as tests for other platforms will have been skipped
func PruneCassettes() {
	action := determinePruneAction()

	if action == pruneActionNone || isFilteringTests() {
		return
	}

	if !pruneUsedCassettes(action == pruneActionCheck) {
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
		if usage.failed || len(usage.replays) == 0 || strings.Contains(path, "AllPlatforms") {
			continue
		}

		removed, err := usage.prune(path, usage.replays, dryRun)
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

// pruneHTTPCassette prunes a go-vcr cassette, whose path is without the ".yaml" extension
func pruneHTTPCassette(path string, replays map[string]int, dryRun bool) (int, error) {
	cass, err := cassette.Load(path)
	if err != nil {
		return 0, err
	}

	kept := keepReplayedInteractions(cass.Interactions, replays)
	removed := len(cass.Interactions) - len(kept)

	if removed == 0 || dryRun {
		return removed, nil
	}

	cass.Interactions = kept
	cass.MarshalFunc = marshalCassettes

	return removed, cass.Save()
}

// pruneGRPCCassette prunes a grpcvcr cassette; unlike go-vcr, its interactions
// can be replayed any number of times, so any replay means a request is used
func pruneGRPCCassette(path string, replays map[string]int, dryRun bool) (int, error) {
	return grpcvcr.PruneCassette(path, func(i grpcvcr.Interaction) bool {
		return replays[grpcInteractionKey(i)] > 0
	}, dryRun)
}

// keepReplayedInteractions returns the interactions that were replayed, given
// how many times each request (by [interactionKey]) was replayed.
//
// Interactions are matched in the order they appear in the cassette, and each
// can only be replayed once, so if a request was replayed n times then it was
// the first n interactions with that request that got used.
func keepReplayedInteractions(interactions []*cassette.Interaction, replays map[string]int) []*cassette.Interaction {
	var keep []*cassette.Interaction

	remaining := maps.Clone(replays)

	for _, interaction := range interactions {
		key := interactionKey(interaction.Request)

		if remaining[key] > 0 {
			keep = append(keep, interaction)
			remaining[key]--
		}
	}

	return keep
}
