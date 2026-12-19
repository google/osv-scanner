package helper

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/reporter"
	"github.com/urfave/cli/v3"
)

// offlineFlags is a map of flags which require network access to operate,
// with the values to set them to in order to disable them
var offlineFlags = map[string]string{
	"offline-vulnerabilities": "true",
	"no-resolve":              "true",
}

// a "boolean or list" flag whose presence indicates a summary of licenses should
// be printed, and whose (optional) value will be a comma-delimited list of licenses
// that should be considered allowed
type allowedLicensesFlag struct {
	allowlist []string
}

func (g *allowedLicensesFlag) Get() any {
	return g
}

func (g *allowedLicensesFlag) Set(value string) error {
	if value == "" || value == "false" || value == "true" {
		g.allowlist = nil
	} else {
		g.allowlist = strings.Split(value, ",")
	}

	return nil
}

// IsBoolFlag indicates that it is valid to use this flag in a boolean context
// and is what lets us accept both enable/disable and list-of-licenses values
func (g *allowedLicensesFlag) IsBoolFlag() bool {
	return true
}

func (g *allowedLicensesFlag) String() string {
	return strings.Join(g.allowlist, ",")
}

// BuildCommonScanFlags returns a slice of flags which are common to all scan (sub)commands
func BuildCommonScanFlags(defaultExtractors []string) []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name:      "config",
			Usage:     "set/override config file",
			TakesFile: true,
		},
		&cli.StringFlag{
			Name:    "format",
			Aliases: []string{"f"},
			Usage:   "sets the output format; value can be: " + strings.Join(reporter.Format(), ", "),
			Value:   "table",
			Action: func(_ context.Context, _ *cli.Command, s string) error {
				if s == "cyclonedx-1-4" ||
					s == "cyclonedx-1-5" ||
					s == "cyclonedx-1-6" ||
					s == "cyclonedx-1-7" {
					cmdlogger.Warnf("Warning: the %s format has been deprecated in favor of cyclonedx-1", s)

					return nil
				}

				if slices.Contains(reporter.Format(), s) {
					return nil
				}

				return fmt.Errorf("unsupported output format \"%s\" - must be one of: %s", s, strings.Join(reporter.Format(), ", "))
			},
			// todo: ideally this should be an action, but we need to ensure it is done first
			//  currently for some reason flag actions are not always invoked in the same order
			Validator: func(s string) error {
				// this duplicates the below condition since it'll get removed
				// entirely when these deprecated formats are dropped
				if s == "cyclonedx-1-4" ||
					s == "cyclonedx-1-5" ||
					s == "cyclonedx-1-6" ||
					s == "cyclonedx-1-7" {
					cmdlogger.SendEverythingToStderr()

					return nil
				}

				if slices.Contains(reporter.Format(), s) && (s != "vertical" && s != "table" && s != "markdown") {
					cmdlogger.SendEverythingToStderr()
				}

				return nil
			},
		},
		&cli.BoolFlag{
			Name:  "serve",
			Usage: "output as HTML result and serve it locally",
		},
		&cli.StringFlag{
			Name:  "port",
			Usage: "port number to use when serving HTML report (default: 8000)",
			Action: func(_ context.Context, _ *cli.Command, p string) error {
				servePort = p
				return nil
			},
		},
		&cli.StringFlag{
			Name:      "output",
			Usage:     "[DEPRECATED] (Use \"--output-file\" instead) saves the result to the given file path",
			TakesFile: true,
			Action: func(_ context.Context, _ *cli.Command, _ string) error {
				cmdlogger.Warnf("Warning: --output has been deprecated in favor of --output-file")

				return nil
			},
		},
		&cli.StringFlag{
			Name:      "output-file",
			Usage:     "saves the result to the given file path",
			TakesFile: true,
		},
		&cli.StringFlag{
			Name:  "verbosity",
			Usage: "specify the level of information that should be provided during runtime; value can be: " + strings.Join(cmdlogger.Levels(), ", "),
			Value: "info",
			Action: func(_ context.Context, _ *cli.Command, s string) error {
				lvl, err := cmdlogger.ParseLevel(s)

				if err != nil {
					return err
				}

				cmdlogger.SetLevel(lvl)

				return nil
			},
		},
		&cli.BoolFlag{
			Name:  "offline",
			Usage: "run in offline mode, disabling any features requiring network access",
			Action: func(_ context.Context, cmd *cli.Command, b bool) error {
				if !b {
					return nil
				}
				// Disable the features requiring network access.
				for flag, value := range offlineFlags {
					// TODO(michaelkedar): do something if the flag was already explicitly set.

					// Skip setting the flag if the current command doesn't have it.
					if !slices.ContainsFunc(cmd.Flags, func(f cli.Flag) bool {
						return slices.Contains(f.Names(), flag)
					}) {
						continue
					}

					if err := cmd.Set(flag, value); err != nil {
						panic(fmt.Sprintf("failed setting offline flag %s to %s: %v", flag, value, err))
					}
				}

				return nil
			},
		},
		&cli.BoolFlag{
			Name:  "offline-vulnerabilities",
			Usage: "checks for vulnerabilities using local databases that are already cached",
		},
		&cli.BoolFlag{
			Name:  "download-offline-databases",
			Usage: "downloads vulnerability databases for offline comparison",
		},
		&cli.StringFlag{
			Name:    "local-db-path",
			Usage:   "sets the path that local databases should be stored",
			Sources: cli.EnvVars("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"),
			Hidden:  true,
		},
		&cli.StringSliceFlag{
			Name:  "call-analysis",
			Usage: "Enable call analysis for specific languages (e.g. --call-analysis=go). Supported: go, rust (*). (*) Will run build scripts.",
		},
		&cli.StringSliceFlag{
			Name:  "no-call-analysis",
			Usage: "disables call graph analysis",
		},
		&cli.BoolFlag{
			Name:  "no-resolve",
			Usage: "disable transitive dependency resolution of manifest files",
		},
		&cli.BoolFlag{
			Name:  "allow-no-lockfiles",
			Usage: "has the scanner consider no lockfiles being found as ok",
		},
		&cli.BoolFlag{
			Name:  "all-packages",
			Usage: "prints all packages in JSON and SBOM output",
		},
		&cli.BoolFlag{
			Name:  "all-vulns",
			Usage: "show all vulnerabilities including unimportant and uncalled ones",
		},
		&cli.GenericFlag{
			Name:  "licenses",
			Usage: "report on licenses based on an allowlist",
			Value: &allowedLicensesFlag{},
		},
		&cli.BoolFlag{
			Name:  "x-flag-deprecated-packages",
			Usage: "report if package versions are deprecated",
		},
		&cli.BoolFlag{
			Name:  "experimental-flag-deprecated-packages",
			Usage: "[DEPRECATED] (use \"--x-flag-deprecated-packages\" instead) report if package versions are deprecated",
			Action: func(_ context.Context, _ *cli.Command, _ bool) error {
				cmdlogger.Warnf("Warning: --experimental-flag-deprecated-packages has been deprecated in favor of --x-flag-deprecated-packages")

				return nil
			},
		},
		&cli.StringSliceFlag{
			Name:  "experimental-plugins",
			Usage: "[DEPRECATED] (use \"--x-plugins\" instead) list of specific plugins and presets of plugins to use",
			Action: func(_ context.Context, _ *cli.Command, _ []string) error {
				cmdlogger.Warnf("Warning: --experimental-plugins has been deprecated in favor of --x-plugins")

				return nil
			},
			Value: defaultExtractors,
		},
		&cli.StringSliceFlag{
			Name:  "x-plugins",
			Usage: "list of specific plugins and presets of plugins to use",
			Value: defaultExtractors,
		},
		&cli.StringSliceFlag{
			Name:  "experimental-disable-plugins",
			Usage: "[DEPRECATED] (use \"--x-disable-plugins\" instead) list of specific plugins and presets of plugins to not use",
			Action: func(_ context.Context, _ *cli.Command, _ []string) error {
				cmdlogger.Warnf("Warning: --experimental-disable-plugins has been deprecated in favor of --x-disable-plugins")

				return nil
			},
		},
		&cli.StringSliceFlag{
			Name:  "x-disable-plugins",
			Usage: "list of specific plugins and presets of plugins to not use",
		},
		&cli.BoolFlag{
			Name:  "experimental-no-default-plugins",
			Usage: "[DEPRECATED] (use \"--x-no-default-plugins\" instead) disable default plugins, instead using only those enabled by --x-plugins",
			Action: func(_ context.Context, _ *cli.Command, _ bool) error {
				cmdlogger.Warnf("Warning: --experimental-no-default-plugins has been deprecated in favor of --x-no-default-plugins")

				return nil
			},
		},
		&cli.BoolFlag{
			Name:  "x-no-default-plugins",
			Usage: "disable default plugins, instead using only those enabled by --x-plugins",
		},
		&cli.StringFlag{
			Name:  "x-update-config-ignores",
			Usage: "update config file(s) to ignore vulnerabilities - must be one of: none, unused, or all",
			Action: func(_ context.Context, _ *cli.Command, s string) error {
				// todo: can we do something other than "none"?
				//  - feels like that might mean "remove all ignores"
				//  - ideally empty string would be nice, but might not work properly as a flag default?
				if s == "none" || s == "unused" || s == "all" {
					return nil
				}

				return fmt.Errorf("unsupported option \"%s\" - must be none, unused, or all", s)
			},
		},
	}
}
