package testcmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scanner/v2/internal/testutility"
)

// Not parallel: t.Chdir changes the working directory of the whole process
func TestNormalizeUUID_PreservesUUIDsInWorkingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "123e4567-e89b-42d3-a456-426614174000")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatalf("could not create directory: %v", err)
	}
	t.Chdir(dir)

	cwd := testutility.GetCurrentWorkingDirectory(t)

	input := "Scanned " + cwd + "/composer.lock\n" +
		"first: 9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d\n" +
		"second: 1b4e28ba-2fa1-41d2-883f-0016d3cca427\n" +
		"first again: 9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d\n"

	got := normalizeUUID(t, input)

	want := "Scanned " + cwd + "/composer.lock\n" +
		"first: uuid-placeholder-0\n" +
		"second: uuid-placeholder-1\n" +
		"first again: uuid-placeholder-0\n"

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("normalizeUUID() mismatch (-want +got):\n%s", diff)
	}
}
