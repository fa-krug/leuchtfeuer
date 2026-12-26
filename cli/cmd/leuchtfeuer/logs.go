package main

import (
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/logrelay"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

// Environment of `leuchtfeuer logs arcane`.
const (
	EnvArcaneURL         = "ARCANE_URL"
	EnvArcaneAPIKey      = "ARCANE_API_KEY"
	EnvArcaneEnvironment = "ARCANE_ENVIRONMENT"
	EnvIngestToken       = "LEUCHTFEUER_INGEST_TOKEN"
)

func newLogsCmd(g *globalOpts) *cobra.Command {
	cmd := groupCommand(&cobra.Command{
		Use:     "logs",
		Short:   "Relay error logs of running applications to Leuchtfeuer",
		Example: `  leuchtfeuer logs arcane`,
	})
	cmd.AddCommand(newLogsArcaneCmd(g))
	return cmd
}

func newLogsArcaneCmd(g *globalOpts) *cobra.Command {
	return &cobra.Command{
		Use:   "arcane",
		Short: "Follow the containers of an Arcane environment and send their errors as OTLP logs",
		Long: `arcane follows the logs of every running container of an Arcane environment and sends their
error lines to Leuchtfeuer's OTLP endpoint, where they become bug events with a fix prompt.

It lists the containers every minute (recreated containers are picked up), streams each one's
log over a WebSocket and resumes after a disconnect from the last timestamp it saw. It keeps
stderr lines and lines with ERROR, FATAL, CRITICAL, panic, Traceback or Exception, joins the
continuation lines of a stack trace into one record, and sends the records in batches with
service.name = <compose project>/<compose service> (else the container's name). Map them to a
project with leuchtfeuer project services <project> --add '<compose project>/*'.

Environment (all required but ARCANE_ENVIRONMENT):
  ARCANE_URL                 Arcane's URL, e.g. https://arcane.example.com
  ARCANE_API_KEY             an Arcane API key with only the container list and container logs permissions
  ARCANE_ENVIRONMENT         the environment id (default 0, the local one)
  LEUCHTFEUER_URL            Leuchtfeuer's URL
  LEUCHTFEUER_INGEST_TOKEN   an ingest token (leuchtfeuer token create --kind ingest --name <n>)

It runs until stopped (SIGINT/SIGTERM), flushing what it holds.`,
		Example: `  ARCANE_URL=https://arcane.example.com ARCANE_API_KEY=… LEUCHTFEUER_INGEST_TOKEN=lfi_… leuchtfeuer logs arcane`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := logrelay.Config{
				ArcaneURL:   strings.TrimSpace(os.Getenv(EnvArcaneURL)),
				APIKey:      strings.TrimSpace(os.Getenv(EnvArcaneAPIKey)),
				Environment: strings.TrimSpace(os.Getenv(EnvArcaneEnvironment)),
				IngestURL:   strings.TrimSpace(os.Getenv(upload.EnvURL)),
				IngestToken: strings.TrimSpace(os.Getenv(EnvIngestToken)),
				UserAgent:   "leuchtfeuer-cli/" + version.Version,
				Logf:        g.logf,
			}
			if err := cfg.Validate(); err != nil {
				return exitWith(ExitError, err)
			}
			// Nothing started from here needs them, and a crash dump must not show them.
			_ = os.Unsetenv(EnvArcaneAPIKey)
			_ = os.Unsetenv(EnvIngestToken)
			if err := logrelay.Run(cmd.Context(), cfg); err != nil {
				return exitWith(ExitError, err)
			}
			return nil
		},
	}
}
