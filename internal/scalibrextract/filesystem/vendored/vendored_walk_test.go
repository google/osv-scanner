package vendored_test

import (
	"errors"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scanner/v2/internal/scalibrextract/filesystem/vendored"
	"osv.dev/bindings/go/osvdev"
)

type unreadableSubdir struct{ fstest.MapFS }

func (s unreadableSubdir) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == "lib/sub" {
		return nil, fs.ErrPermission
	}

	return s.MapFS.ReadDir(name)
}

type forbidQuery struct{ t *testing.T }

func (q forbidQuery) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	q.t.Errorf("unexpected request after walk error: %s", r.URL.Path)

	return nil, errors.New("unexpected request")
}

func TestExtractWalkError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		fsys scalibrfs.FS
		want error
	}{
		{"root_stat", fstest.MapFS{}, fs.ErrNotExist},
		{"subdir_read", unreadableSubdir{fstest.MapFS{"lib/ok.c": {}, "lib/sub": {Mode: fs.ModeDir}}}, fs.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := osvdev.DefaultClient()
			c.Config.MaxRetryAttempts = 1
			c.HTTPClient = &http.Client{Transport: forbidQuery{t}}
			e := vendored.Extractor{OSVClient: c, ScanGitDir: true}
			_, err := e.Extract(t.Context(), &filesystem.ScanInput{FS: tc.fsys, Path: "lib"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Extract: got %v, want %v", err, tc.want)
			}
			if !strings.HasPrefix(err.Error(), "failed during hashing: ") {
				t.Errorf("unexpected hashing diagnostic: %v", err)
			}
		})
	}
}
