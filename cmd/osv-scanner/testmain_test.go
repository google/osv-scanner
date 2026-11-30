package main

import (
	"log/slog"
	"testing"

	"github.com/google/osv-scanner/v2/cmd/osv-scanner/fix"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/cmd"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/internal/testcmd"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/scan"
	"github.com/google/osv-scanner/v2/cmd/osv-scanner/update"
	"github.com/google/osv-scanner/v2/internal/config"
	"github.com/google/osv-scanner/v2/internal/testlogger"
	"github.com/google/osv-scanner/v2/internal/testutility"
)

func TestMain(m *testing.M) {
	config.OSVScannerConfigName = "osv-scanner-test.toml"

	cf := testcmd.NewClientFactories(nil)
	testcmd.SharedClientFactories = cf

	cleanupGitFixtures, err := testcmd.SetupGitFixtures()

	if err != nil {
		cleanupGitFixtures()
		_ = cf.Close()
		panic(err)
	}

	slog.SetDefault(slog.New(testlogger.New()))
	testcmd.CommandsUnderTest = []cmd.CommandBuilder{
		scan.Command,
		fix.Command,
		update.Command,
	}
	m.Run()
	testcmd.PruneCassettes()

	cleanupGitFixtures()
	_ = cf.Close()

	testutility.CleanSnapshots(m)
}
