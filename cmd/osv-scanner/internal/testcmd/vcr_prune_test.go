package testcmd

import (
	"maps"
	"path/filepath"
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

func TestKeepReplayedInteractions(t *testing.T) {
	t.Parallel()

	interactions := []*cassette.Interaction{
		newTestInteraction("a", "a1"),
		newTestInteraction("b", "b1"),
		newTestInteraction("a", "a2"),
		newTestInteraction("c", "c1"),
		newTestInteraction("a", "a3"),
	}

	keyA := interactionKey(interactions[0].Request)
	keyB := interactionKey(interactions[1].Request)

	tests := []struct {
		name    string
		replays map[string]int
		want    []string
	}{
		{
			name:    "nothing replayed",
			replays: map[string]int{},
			want:    []string{},
		},
		{
			name:    "keeps the first copy of a request replayed once",
			replays: map[string]int{keyA: 1},
			want:    []string{"a1"},
		},
		{
			name:    "keeps the first n copies of a request replayed n times",
			replays: map[string]int{keyA: 2, keyB: 1},
			want:    []string{"a1", "b1", "a2"},
		},
		{
			name:    "keeps every copy if replayed more times than there are copies",
			replays: map[string]int{keyA: 5},
			want:    []string{"a1", "a2", "a3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			replays := maps.Clone(tt.replays)

			got := keepReplayedInteractions(interactions, replays)

			if diff := cmp.Diff(tt.want, responseBodies(got)); diff != "" {
				t.Errorf("unexpected interactions kept (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.replays, replays); diff != "" {
				t.Errorf("replays was mutated (-want +got):\n%s", diff)
			}
		})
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

	replays := map[string]int{
		interactionKey(newTestInteraction("a", "").Request): 1,
	}

	// a dry run should report what would be removed, without changing the cassette
	removed, err := pruneHTTPCassette(path+".yaml", replays, true)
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

	removed, err = pruneHTTPCassette(path+".yaml", replays, false)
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

	// gRPC interactions can be replayed multiple times, so a single
	// replay should be enough to keep every copy of a request
	removed, err := pruneGRPCCassette(path, map[string]int{grpcInteractionKey(recorded[0]): 1}, false)
	if err != nil {
		t.Fatalf("pruneGRPCCassette failed: %v", err)
	}

	if removed != 1 {
		t.Errorf("expected 1 interaction to be removed, got %d", removed)
	}
}

func TestRecordCassetteUsage(t *testing.T) {
	t.Parallel()

	path := t.Name()

	t.Cleanup(func() {
		cassetteUsagesMu.Lock()
		defer cassetteUsagesMu.Unlock()

		delete(cassetteUsages, path)
	})

	first := newReplayCounter()
	first.add("a")
	first.add("a")
	first.add("b")

	second := newReplayCounter()
	second.add("a")
	second.add("c")

	recordCassetteUsage(t, path, first, pruneHTTPCassette)
	recordCassetteUsage(t, path, second, pruneHTTPCassette)

	cassetteUsagesMu.Lock()
	defer cassetteUsagesMu.Unlock()

	usage := cassetteUsages[path]

	// replays are merged using the max rather than the sum, as each recorder
	// loads its own copy of the cassette
	want := map[string]int{"a": 2, "b": 1, "c": 1}

	if diff := cmp.Diff(want, usage.replays); diff != "" {
		t.Errorf("unexpected replays (-want +got):\n%s", diff)
	}

	if usage.failed {
		t.Errorf("expected usage to not be marked as failed")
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
