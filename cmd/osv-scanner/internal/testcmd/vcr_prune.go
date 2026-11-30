package testcmd

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"

	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
)

// isPruningCassettes reports if unused cassette interactions should be pruned,
// which forces the recorder into replay-only mode so that nothing new is recorded
func isPruningCassettes() bool {
	return os.Getenv("TEST_VCR_PRUNE") == "true"
}

// cassetteUsage tracks how each cassette was used across all the tests
// in the current package that inserted it
type cassetteUsage struct {
	// the most times each request was replayed by a single recorder; since
	// interactions are not replayable, this is how many copies need keeping
	replays map[string]int
	// whether any test using the cassette failed, in which case it might
	// not have reached all the interactions it needs
	failed bool
}

var (
	cassetteUsagesMu sync.Mutex
	cassetteUsages   = map[string]*cassetteUsage{}
)

// interactionKey identifies the request of an interaction for pruning purposes
func interactionKey(r cassette.Request) string {
	return fmt.Sprintf("%s %s %v\n%s", r.Method, r.URL, r.Headers, r.Body)
}

// replayCounter counts the replays of a single recorder
type replayCounter struct {
	mu     sync.Mutex
	counts map[string]int
}

func (c *replayCounter) hook(i *cassette.Interaction) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.counts[interactionKey(i.Request)]++

	return nil
}

// recordCassetteUsage merges the replays of a single recorder into the usage of its cassette
func recordCassetteUsage(t *testing.T, path string, counter *replayCounter) {
	t.Helper()

	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	usage, ok := cassetteUsages[path]
	if !ok {
		usage = &cassetteUsage{replays: map[string]int{}}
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

// PruneCassettes removes interactions which were not replayed by any test from
// the cassettes used in this test run, if pruning has been enabled.
//
// It must be called from TestMain after m.Run, and will not prune:
//   - if tests were filtered with -run or -skip
//   - cassettes that were not used by any test in this run
//   - cassettes used by a test that failed
//   - cassettes shared between OS-specific tests (named "AllPlatforms"),
//     as tests for other platforms will have been skipped
func PruneCassettes() {
	if !isPruningCassettes() {
		return
	}

	if isFilteringTests() {
		fmt.Println("Not pruning cassettes as tests were filtered with -run or -skip")

		return
	}

	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	for path, usage := range cassetteUsages {
		if usage.failed || len(usage.replays) == 0 || strings.Contains(path, "AllPlatforms") {
			continue
		}

		if err := pruneCassette(path, usage.replays); err != nil {
			fmt.Printf("Error pruning %s: %v\n", path, err)
			os.Exit(1)
		}
	}
}

func pruneCassette(path string, replays map[string]int) error {
	cass, err := cassette.Load(path)
	if err != nil {
		return err
	}

	kept := keepReplayedInteractions(cass.Interactions, replays)

	if len(kept) == len(cass.Interactions) {
		return nil
	}

	fmt.Printf("Pruned %d unused interaction(s) from %s.yaml\n", len(cass.Interactions)-len(kept), path)

	cass.Interactions = kept
	cass.MarshalFunc = marshalCassettes

	return cass.Save()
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
