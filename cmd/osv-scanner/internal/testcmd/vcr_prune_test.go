package testcmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/internal/grpcvcr"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
)

func newTestInteraction(body string, response string) *cassette.Interaction {
	return &cassette.Interaction{
		Request: cassette.Request{
			Method: "POST",
			URL:    "https://api.osv.dev/v1/querybatch",
			Body:   body,
		},
		Response: cassette.Response{Body: response},
	}
}

func responseBodies(interactions []*cassette.Interaction) []string {
	bodies := make([]string, 0, len(interactions))

	for _, i := range interactions {
		bodies = append(bodies, i.Response.Body)
	}

	return bodies
}

func TestKeepFirstUsed(t *testing.T) {
	t.Parallel()

	keep := keepFirstUsed(map[string]bool{"a": true, "b": true})

	got := []bool{keep("a"), keep("c"), keep("a"), keep("b"), keep("a")}
	want := []bool{true, false, false, true, false}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("unexpected results (-want +got):\n%s", diff)
	}
}

func TestPruneHTTPCassette(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "cassette")

	cass := cassette.New(path)
	cass.MarshalFunc = marshalCassettes

	for _, i := range []*cassette.Interaction{
		newTestInteraction("a", "a1"),
		newTestInteraction("a", "a2"),
		newTestInteraction("b", "b1"),
	} {
		cass.AddInteraction(i)
	}

	if err := cass.Save(); err != nil {
		t.Fatalf("failed to save cassette: %v", err)
	}

	used := map[string]bool{
		interactionKey(newTestInteraction("a", "").Request): true,
	}

	// a dry run should report what would be removed, without changing the cassette
	removed, err := pruneHTTPCassette(path+".yaml", used, true)
	if err != nil {
		t.Fatalf("pruneHTTPCassette failed: %v", err)
	}

	if removed != 2 {
		t.Errorf("expected 2 interactions to be reported as unused, got %d", removed)
	}

	unchanged, err := cassette.Load(path)
	if err != nil {
		t.Fatalf("failed to load cassette: %v", err)
	}

	if diff := cmp.Diff([]string{"a1", "a2", "b1"}, responseBodies(unchanged.Interactions)); diff != "" {
		t.Errorf("dry run changed the cassette (-want +got):\n%s", diff)
	}

	removed, err = pruneHTTPCassette(path+".yaml", used, false)
	if err != nil {
		t.Fatalf("pruneHTTPCassette failed: %v", err)
	}

	if removed != 2 {
		t.Errorf("expected 2 interactions to be removed, got %d", removed)
	}

	pruned, err := cassette.Load(path)
	if err != nil {
		t.Fatalf("failed to load pruned cassette: %v", err)
	}

	if diff := cmp.Diff([]string{"a1"}, responseBodies(pruned.Interactions)); diff != "" {
		t.Errorf("unexpected interactions kept (-want +got):\n%s", diff)
	}
}

func TestPruneGRPCCassette(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "cassette_grpc.yaml")

	used := grpcvcr.Interaction{Method: "/test.Service/Method", Request: `{"a": "used"}`}
	unused := grpcvcr.Interaction{Method: "/test.Service/Method", Request: `{"a": "unused"}`}

	// record both interactions via the recorder, so the requests are stored
	// in the same format as real cassettes
	rec, err := grpcvcr.NewRecorder(path, grpcvcr.ModeRecordOnly, t.Name())
	if err != nil {
		t.Fatalf("failed to create recorder: %v", err)
	}

	var recorded []grpcvcr.Interaction
	rec.OnUse = func(i grpcvcr.Interaction) {
		recorded = append(recorded, i)
	}

	for _, i := range []grpcvcr.Interaction{used, unused, used} {
		err := rec.Intercept(t.Context(), i.Method, mustStruct(t, i.Request), mustStruct(t, "{}"), func() error { return nil })
		if err != nil {
			t.Fatalf("Intercept failed: %v", err)
		}
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("failed to close recorder: %v", err)
	}

	// both the unused interaction and the second copy of the used one should be removed
	removed, err := pruneGRPCCassette(path, map[string]bool{grpcInteractionKey(recorded[0]): true}, false)
	if err != nil {
		t.Fatalf("pruneGRPCCassette failed: %v", err)
	}

	if removed != 2 {
		t.Errorf("expected 2 interactions to be removed, got %d", removed)
	}
}

func TestTrackCassetteUsage(t *testing.T) {
	t.Parallel()

	path := t.Name()

	t.Cleanup(func() {
		cassetteUsagesMu.Lock()
		defer cassetteUsagesMu.Unlock()

		delete(cassetteUsages, path)
	})

	// checked in a cleanup so that it runs once the parallel subtests have finished
	t.Cleanup(func() {
		cassetteUsagesMu.Lock()
		defer cassetteUsagesMu.Unlock()

		usage := cassetteUsages[path]

		if diff := cmp.Diff(map[string]bool{"a": true, "b": true, "c": true}, usage.used); diff != "" {
			t.Errorf("unexpected used interactions (-want +got):\n%s", diff)
		}

		if usage.failed {
			t.Errorf("expected usage to not be marked as failed")
		}
	})

	// each test that uses the cassette should share the same usage
	for _, keys := range [][]string{{"a", "b"}, {"a", "c"}} {
		t.Run(strings.Join(keys, ""), func(t *testing.T) {
			t.Parallel()

			usage := trackCassetteUsage(t, path, pruneHTTPCassette)

			for _, key := range keys {
				usage.use(key)
			}
		})
	}
}

func mustStruct(t *testing.T, s string) *structpb.Struct {
	t.Helper()

	msg := &structpb.Struct{}
	if err := protojson.Unmarshal([]byte(s), msg); err != nil {
		t.Fatalf("failed to unmarshal %s: %v", s, err)
	}

	return msg
}
