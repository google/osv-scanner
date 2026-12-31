package osvscanner_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/osv-scanner/v2/internal/testutility"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"
)

func TestDoContainerScan_NoImage(t *testing.T) {
	t.Parallel()

	_, err := osvscanner.DoContainerScan(osvscanner.ScannerActions{})
	if err == nil {
		t.Fatal("DoContainerScan() error = nil, want an error")
	}

	if got, want := err.Error(), "container image must be provided"; got != want {
		t.Errorf("DoContainerScan() error = %q, want %q", got, want)
	}
}

func TestDoContainerScan_MissingLocalDatabase(t *testing.T) {
	t.Parallel()

	testDir := testutility.CreateTestDir(t)
	imagePath := filepath.Join(testDir, "image.tar")
	writeImageTarball(t, imagePath, map[string]string{
		"app/node_modules/.package-lock.json":                        `{"lockfileVersion": 3, "packages": {"node_modules/ansi-html": {"version": "0.0.1"}}}`,
		"usr/lib/python3/dist-packages/flask-1.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: flask\nVersion: 1.0\n",
	})

	writeLocalDatabase(t, testDir, "npm", `{
		"id": "TEST-1",
		"modified": "2024-01-01T00:00:00Z",
		"affected": [{
			"package": {"ecosystem": "npm", "name": "ansi-html"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
		}]
	}`)

	results, err := osvscanner.DoContainerScan(osvscanner.ScannerActions{
		Image:          imagePath,
		IsImageArchive: true,
		CompareOffline: true,
		LocalDBPath:    testDir,
	})

	if err == nil || errors.Is(err, osvscanner.ErrVulnerabilitiesFound) {
		t.Errorf("DoContainerScan() error = %v, want an error about the local databases", err)
	}

	vulns := results.Flatten()
	if len(vulns) != 1 || vulns[0].Vulnerability.GetId() != "TEST-1" {
		t.Errorf("DoContainerScan() vulnerabilities = %v, want only TEST-1", vulns)
	}
}

func makeTar(t *testing.T, files map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for file, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: file, Mode: 0600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

// writeImageTarball writes a single layer image in the format used by "docker save"
func writeImageTarball(t *testing.T, path string, files map[string]string) {
	t.Helper()

	layer := makeTar(t, files)
	image := makeTar(t, map[string]string{
		"manifest.json": `[{"Config": "config.json", "RepoTags": ["test:latest"], "Layers": ["layer.tar"]}]`,
		"config.json": fmt.Sprintf(
			`{"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": ["sha256:%x"]}}`,
			sha256.Sum256(layer),
		),
		"layer.tar": string(layer),
	})

	if err := os.WriteFile(path, image, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeLocalDatabase(t *testing.T, root string, ecosystem string, advisory string) {
	t.Helper()

	dir := filepath.Join(root, "osv-scalibr", ecosystem)
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("advisory.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(advisory)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "all.zip"), buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

// TestDoScan_LogHandlerOverride tests that the SetLogger override works correctly
//
//nolint:paralleltest // No parallel test since slog.SetDefault sets global behavior
func TestDoScan_LogHandlerOverride(t *testing.T) {
	// Restore default slog behavior at the ned of the test
	defaultHandler := slog.Default()
	defer func() {
		slog.SetDefault(defaultHandler)
	}()

	actions := osvscanner.ScannerActions{
		DirectoryPaths: []string{"../../cmd/osv-scanner/testdata/locks-many/Gemfile.lock"},
	}

	output := bytes.NewBuffer(nil)
	slog.SetDefault(slog.New(slog.NewTextHandler(output, nil)))

	_, _ = osvscanner.DoScan(actions)

	// Test that normally logging is output correctly to the default slog handler.
	if output.Len() == 0 {
		t.Errorf("output.Len() = %d, want %d", output.Len(), 0)
	}

	// Clear output buffer for next run
	output.Truncate(0)

	// Test if output is overridden
	altOutput := bytes.NewBuffer(nil)
	osvscanner.SetLogger(slog.NewTextHandler(altOutput, nil))

	_, _ = osvscanner.DoScan(actions)

	// Normal slog output should be empty.
	if output.Len() != 0 {
		t.Errorf("output.Len() = %d, want %d", output.Len(), 0)
		t.Errorf("Got: %s", output.String())
	}

	// altOutput should contain data now instead.
	if altOutput.Len() == 0 {
		t.Errorf("altOutput.Len() = %d, want %d", altOutput.Len(), 0)
	}
}
