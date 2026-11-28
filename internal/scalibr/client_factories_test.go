package scalibr

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientFactories_GRPCClientConn(t *testing.T) {
	t.Parallel()

	cf := NewClientFactories(nil, "test-agent/1.0")
	defer func() {
		if err := cf.Close(); err != nil {
			t.Errorf("failed to close client factories: %v", err)
		}
	}()

	conn, err := cf.GRPCClientConn("api.deps.dev:443")
	if err != nil {
		t.Fatalf("GRPCClientConn failed: %v", err)
	}
	if conn == nil {
		t.Fatal("expected non-nil connection")
	}

	// Calling again should return the cached connection.
	conn2, err := cf.GRPCClientConn("api.deps.dev:443")
	if err != nil {
		t.Fatalf("GRPCClientConn second call failed: %v", err)
	}
	if conn != conn2 {
		t.Errorf("expected cached connection to be returned")
	}
}

func TestClientFactories_HTTPClient_UserAgent(t *testing.T) {
	t.Parallel()

	var receivedUserAgent string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedUserAgent = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cf := NewClientFactories(ts.Client(), "test-agent/1.0")
	client := cf.HTTPClient()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP GET failed: %v", err)
	}
	defer resp.Body.Close()

	if receivedUserAgent != "test-agent/1.0" {
		t.Errorf("expected User-Agent %q, got %q", "test-agent/1.0", receivedUserAgent)
	}
}

func TestClientFactories_GoogleHTTPClient(t *testing.T) {
	t.Parallel()

	cf := NewClientFactories(nil, "")
	_, err := cf.GoogleHTTPClient(context.Background())
	if err == nil {
		t.Fatal("expected error from GoogleHTTPClient, got nil")
	}
}

// defaultClientTransport returns the transport under a client from HTTPClient.
func defaultClientTransport(t *testing.T, client *http.Client) *http.Transport {
	t.Helper()

	rt, ok := client.Transport.(*userAgentRoundTripper)
	if !ok {
		t.Fatalf("expected *userAgentRoundTripper, got %T", client.Transport)
	}
	transport, ok := rt.underlying.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", rt.underlying)
	}
	if transport == http.DefaultTransport {
		t.Fatal("expected a copy of http.DefaultTransport")
	}

	return transport
}

func TestClientFactories_HTTPClient_DefaultTransport(t *testing.T) {
	t.Parallel()

	client := NewClientFactories(nil, "").HTTPClient()
	transport := defaultClientTransport(t, client)

	if other := defaultClientTransport(t, NewClientFactories(nil, "").HTTPClient()); other != transport {
		t.Error("expected all factories without a base client to share one transport")
	}
	if want := 75 * time.Second; transport.ResponseHeaderTimeout != want {
		t.Errorf("ResponseHeaderTimeout = %v, want %v", transport.ResponseHeaderTimeout, want)
	}
	if transport.Proxy == nil {
		t.Error("expected the proxy settings from the environment to be kept")
	}
	if client.Timeout != 0 {
		t.Errorf("Timeout = %v, want 0 so long downloads are not cut off", client.Timeout)
	}
}

// TestClientFactories_HTTPClient_ResponseHeaderTimeout checks that the limit
// applies over HTTP/2, which api.osv.dev uses. It runs on a copy of the shared
// transport with a 1s limit, so the shared one is left as it is.
func TestClientFactories_HTTPClient_ResponseHeaderTimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/answered" {
			w.WriteHeader(http.StatusOK)
			return
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	transport := defaultClientTransport(t, NewClientFactories(nil, "").HTTPClient()).Clone()
	transport.ResponseHeaderTimeout = time.Second
	transport.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}

	// so that a regression fails instead of hanging
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	get := func(path string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatalf("failed to create request: %v", err)
		}

		return client.Do(req)
	}

	resp, err := get("/answered")
	if err != nil {
		t.Fatalf("expected an answer, got %v", err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", resp.Proto)
	}

	resp, err = get("/never-answered")
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected an error for a request that is never answered")
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() || ctx.Err() != nil {
		t.Errorf("expected the response header timeout, got %v", err)
	}
}
