// Package grpcvcr provides a VCR-like recording and replaying library for gRPC unary calls.
package grpcvcr

import (
	"context"
	"errors"
	"fmt"

	"os"
	"path/filepath"
	"sync"

	"go.yaml.in/yaml/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"encoding/json"
	"slices"
	"strings"
)

// Mode defines the VCR operational mode.
type Mode int

const (
	// ModeRecordOnly records interactions and does not replay.
	ModeRecordOnly Mode = iota
	// ModeReplayOnly replays interactions and errors if missing.
	ModeReplayOnly
	// ModeReplayWithNewEpisodes replays interactions, and records new ones if missing.
	ModeReplayWithNewEpisodes
	// ModePassthrough disables VCR and calls the real service.
	ModePassthrough
)

// StatusError represents a recorded gRPC status error.
type StatusError struct {
	Code    uint32 `yaml:"code"`
	Message string `yaml:"message"`
}

// Interaction represents a single gRPC call record.
type Interaction struct {
	Method   string       `yaml:"method"`
	Request  string       `yaml:"request"`            // JSON serialized proto
	Response string       `yaml:"response,omitempty"` // JSON serialized proto (empty if error)
	Error    *StatusError `yaml:"error,omitempty"`
}

// Cassette holds the recorded interactions.
type Cassette struct {
	Interactions []Interaction `yaml:"interactions"`
}

// Matcher defines the function signature for matching a request to a recorded interaction.
type Matcher func(method string, req proto.Message, recordedReqJSON string) bool

// DefaultMatcher matches requests by deserializing them to clones and comparing with proto.Equal.
func DefaultMatcher(_ string, req proto.Message, recordedReqJSON string) bool {
	clone := req.ProtoReflect().Type().New().Interface()
	if err := unmarshalOptions.Unmarshal([]byte(recordedReqJSON), clone); err != nil {
		return false
	}

	return proto.Equal(req, clone)
}

var marshalOptions = protojson.MarshalOptions{
	Multiline: true,
	Indent:    "  ",
}

var unmarshalOptions = protojson.UnmarshalOptions{
	DiscardUnknown: true,
}

// Recorder manages the VCR recording and replaying.
type Recorder struct {
	mode         Mode
	testName     string
	cassettePath string
	cassette     *Cassette
	matcher      Matcher
	mu           sync.Mutex
	dirty        bool
	// Passthrough determines if a given gRPC call should bypass VCR cassetting
	// and invoke the real service directly.
	Passthrough func(method string, req proto.Message) bool
	// OnMiss is called when an interaction is not found during replay.
	// This can be used to log detailed mismatches in tests.
	OnMiss func(method string, req proto.Message, cassette *Cassette)

	// OnUse is called with each interaction that is replayed or recorded,
	// which can be used to find interactions in the cassette that are unused.
	OnUse func(interaction Interaction)
}

// NewRecorder creates and initializes a new Recorder.
func NewRecorder(cassettePath string, mode Mode, testName string) (*Recorder, error) {
	r := &Recorder{
		mode:         mode,
		testName:     testName,
		cassettePath: cassettePath,
		matcher:      DefaultMatcher,
		cassette:     &Cassette{},
	}

	if mode == ModePassthrough {
		return r, nil
	}

	if mode == ModeRecordOnly {
		// Erase existing cassette file to start fresh
		_ = os.Remove(r.cassettePath)
		return r, nil
	}

	if err := r.loadCassette(); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("failed to load cassette: %w", err)
		}
	}

	return r, nil
}

func (r *Recorder) loadCassette() error {
	data, err := os.ReadFile(r.cassettePath)
	if err != nil {
		return err
	}

	return yaml.Unmarshal(data, r.cassette)
}

func (r *Recorder) saveCassette() error {
	if err := os.MkdirAll(filepath.Dir(r.cassettePath), 0755); err != nil {
		return err
	}

	// Sort interactions to ensure deterministic output order in the cassette file,
	// preventing noisy git diffs when cassettes are re-recorded.
	slices.SortFunc(r.cassette.Interactions, func(a, b Interaction) int {
		if c := strings.Compare(a.Method, b.Method); c != 0 {
			return c
		}
		if c := strings.Compare(a.Request, b.Request); c != 0 {
			return c
		}

		return strings.Compare(a.Response, b.Response)
	})

	data, err := yaml.Marshal(r.cassette)
	if err != nil {
		return err
	}

	return os.WriteFile(r.cassettePath, data, 0600)
}

func (r *Recorder) findInteraction(method string, req proto.Message) (*Interaction, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i := range r.cassette.Interactions {
		if r.cassette.Interactions[i].Method == method {
			if r.matcher(method, req, r.cassette.Interactions[i].Request) {
				return &r.cassette.Interactions[i], true
			}
		}
	}

	return nil, false
}

// Intercept intercepts a gRPC unary call, replaying or recording it based on the mode.
func (r *Recorder) Intercept(_ context.Context, method string, args, reply any, invokeReal func() error) error {
	if r.mode == ModePassthrough {
		return invokeReal()
	}

	reqProto, ok := args.(proto.Message)
	if !ok {
		return errors.New("args does not implement proto.Message")
	}

	if r.Passthrough != nil && r.Passthrough(method, reqProto) {
		return invokeReal()
	}

	respProto, ok := reply.(proto.Message)
	if !ok {
		return errors.New("reply does not implement proto.Message")
	}

	reqJSON, err := marshalOptions.Marshal(reqProto)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	// Replay attempt
	if r.mode == ModeReplayOnly || r.mode == ModeReplayWithNewEpisodes {
		matched, found := r.findInteraction(method, reqProto)
		if found {
			if r.OnUse != nil {
				r.OnUse(*matched)
			}

			if matched.Error != nil {
				return status.Error(codes.Code(matched.Error.Code), matched.Error.Message)
			}

			return unmarshalOptions.Unmarshal([]byte(matched.Response), respProto)
		}
		if r.mode == ModeReplayOnly {
			if r.OnMiss != nil {
				r.OnMiss(method, reqProto, r.cassette)
			}

			return status.Errorf(codes.NotFound, "gRPC VCR: interaction not found for method %s (Test: %s)", method, r.testName)
		}
	}

	// Record Mode / Miss in ReplayWithNewEpisodes
	err = invokeReal()

	cleanedReq, cleanErr := CleanJSON(string(reqJSON))
	if cleanErr != nil {
		return fmt.Errorf("failed to clean request JSON: %w", cleanErr)
	}

	var interaction Interaction
	interaction.Method = method
	interaction.Request = cleanedReq

	if err != nil {
		if st, ok := status.FromError(err); ok {
			interaction.Error = &StatusError{
				Code:    uint32(st.Code()),
				Message: st.Message(),
			}
		} else {
			return err // Only record gRPC status errors
		}
	} else {
		respJSON, err := marshalOptions.Marshal(respProto)
		if err != nil {
			return fmt.Errorf("failed to marshal response: %w", err)
		}
		cleanedResp, cleanErr := CleanJSON(string(respJSON))
		if cleanErr != nil {
			return fmt.Errorf("failed to clean response JSON: %w", cleanErr)
		}
		interaction.Response = cleanedResp
	}

	if r.OnUse != nil {
		r.OnUse(interaction)
	}

	r.mu.Lock()
	r.cassette.Interactions = append(r.cassette.Interactions, interaction)
	r.dirty = true
	r.mu.Unlock()

	return err
}

// PruneCassette removes the interactions that keep returns false for from the
// cassette at the given path, returning how many were removed; with dryRun the
// cassette is not written
func PruneCassette(path string, keep func(Interaction) bool, dryRun bool) (int, error) {
	r := &Recorder{cassettePath: path, cassette: &Cassette{}}

	if err := r.loadCassette(); err != nil {
		return 0, err
	}

	before := len(r.cassette.Interactions)

	r.cassette.Interactions = slices.DeleteFunc(r.cassette.Interactions, func(i Interaction) bool {
		return !keep(i)
	})

	removed := before - len(r.cassette.Interactions)

	if removed == 0 || dryRun {
		return removed, nil
	}

	return removed, r.saveCassette()
}

// Close saves the cassette if it is dirty.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.dirty {
		return nil
	}

	if err := r.saveCassette(); err != nil {
		return err
	}
	r.dirty = false

	return nil
}

// ClientConn wraps a grpc.ClientConnInterface to intercept calls.
type ClientConn struct {
	underlying grpc.ClientConnInterface
	recorder   *Recorder
}

var _ grpc.ClientConnInterface = (*ClientConn)(nil)

// NewClientConn creates a new ClientConn wrapping the underlying connection.
func NewClientConn(underlying grpc.ClientConnInterface, recorder *Recorder) *ClientConn {
	return &ClientConn{
		underlying: underlying,
		recorder:   recorder,
	}
}

// Invoke intercepts unary RPC calls.
func (c *ClientConn) Invoke(ctx context.Context, method string, args, reply any, opts ...grpc.CallOption) error {
	return c.recorder.Intercept(ctx, method, args, reply, func() error {
		if c.underlying == nil {
			return status.Error(codes.Internal, "gRPC VCR: no underlying connection in ReplayOnly mode")
		}

		return c.underlying.Invoke(ctx, method, args, reply, opts...)
	})
}

// NewStream intercepts streaming RPC calls and always returns unimplemented error since streaming is not supported.
func (c *ClientConn) NewStream(_ context.Context, _ *grpc.StreamDesc, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, status.Error(codes.Unimplemented, "gRPC VCR: streaming RPCs are not supported")
}

// Close closes the recorder.
func (c *ClientConn) Close() error {
	if c.recorder != nil {
		return c.recorder.Close()
	}

	return nil
}

// CleanJSON formats the JSON the same way it's formatted in the cassettes
func CleanJSON(jsonStr string) (string, error) {
	dec := json.NewDecoder(strings.NewReader(jsonStr))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		return "", err
	}

	return string(b), nil
}
