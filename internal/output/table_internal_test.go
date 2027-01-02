package output

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/osv-scanner/v2/pkg/models"
)

func Test_simplifySourcePath(t *testing.T) {
	t.Parallel()

	workingDir := mustGetWorkingDirectory()

	tests := []struct {
		name       string
		sourceName string
		sourceType models.SourceType
		want       string
	}{
		{
			name:       "absolute path inside working directory with os type prefix",
			sourceName: "os:" + filepath.Join(workingDir, "testdata", "homebrew", "INSTALL_RECEIPT.json"),
			sourceType: models.SourceTypeOSPackage,
			want:       "os:testdata/homebrew/INSTALL_RECEIPT.json",
		},
		{
			name:       "absolute path outside working directory with os type prefix",
			sourceName: "os:/var/lib/dpkg/status",
			sourceType: models.SourceTypeOSPackage,
			want:       "os:/var/lib/dpkg/status",
		},
		{
			name:       "relative path with lockfile type prefix",
			sourceName: "lockfile:testdata/locks/composer.lock",
			sourceType: models.SourceTypeProjectPackage,
			want:       "lockfile:testdata/locks/composer.lock",
		},
		{
			name:       "already relative path with no type prefix",
			sourceName: "testdata/locks/composer.lock",
			sourceType: "",
			want:       "testdata/locks/composer.lock",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := simplifySourcePath(tt.sourceName, tt.sourceType)
			if got != tt.want {
				t.Errorf("simplifySourcePath(%q, %q) = %q, want %q", tt.sourceName, tt.sourceType, got, tt.want)
			}
		})
	}
}

func Test_tableBuilderInner_sourcePath(t *testing.T) {
	t.Parallel()

	workingDir := filepath.ToSlash(mustGetWorkingDirectory())

	tests := []struct {
		name       string
		sourcePath string
		want       string
	}{
		{
			name:       "inside working directory",
			sourcePath: workingDir + "/requirements.txt",
			want:       "requirements.txt",
		},
		{
			name:       "sibling directory sharing the working directory name as a prefix",
			sourcePath: workingDir + "-old/requirements.txt",
			want:       strings.TrimPrefix(workingDir, "/") + "-old/requirements.txt",
		},
		{
			name:       "outside working directory",
			sourcePath: "/var/lib/dpkg/status",
			want:       "var/lib/dpkg/status",
		},
		{
			name:       "working directory itself",
			sourcePath: workingDir,
			want:       strings.TrimPrefix(workingDir, "/"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := models.SourceInfo{Path: tt.sourcePath, Type: models.SourceTypeProjectPackage}
			rows, _ := tableBuilderInner(Result{
				Ecosystems: []EcosystemResult{{
					Sources: []SourceResult{{
						Name: source.String(),
						Type: source.Type,
						Packages: []PackageResult{{
							Name:         "pkg",
							RegularVulns: []VulnResult{{ID: "GHSA-123", GroupIDs: []string{"GHSA-123"}}},
						}},
					}},
				}},
			}, VulnTypeRegular)

			if len(rows) != 1 {
				t.Fatalf("expected 1 row, got %d", len(rows))
			}
			if got := rows[0].row[len(rows[0].row)-1]; got != tt.want {
				t.Errorf("source = %q, want %q", got, tt.want)
			}
		})
	}
}
