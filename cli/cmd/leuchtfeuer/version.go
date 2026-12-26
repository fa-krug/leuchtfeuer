package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/catalog"
	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/version"
)

type versionOutput struct {
	version.Info
	CatalogVersion string                `json:"catalog_version"`
	ScannerImage   string                `json:"scanner_image,omitempty"`
	Scanners       []scanners.ToolStatus `json:"scanners"`
}

func newVersionCmd(g *globalOpts) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "version",
		Short:   "Print the CLI, catalog and installed scanner versions",
		Example: `  leuchtfeuer version`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := versionOutput{
				Info:           version.Get(),
				CatalogVersion: catalog.Version(),
				ScannerImage:   os.Getenv(EnvScannerImage),
				Scanners:       scanners.Status(cmd.Context(), catalog.Default()),
			}
			if asJSON {
				enc := json.NewEncoder(g.stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(out)
			}
			w := g.stdout
			fmt.Fprintf(w, "leuchtfeuer %s", out.Version)
			if out.Commit != "" {
				fmt.Fprintf(w, " (%s", short(out.Commit))
				if out.Date != "" {
					fmt.Fprintf(w, ", %s", out.Date)
				}
				fmt.Fprint(w, ")")
			}
			fmt.Fprintf(w, " %s %s\n", out.GoVersion, out.Platform)
			fmt.Fprintf(w, "catalog %s\n", out.CatalogVersion)
			if out.ScannerImage != "" {
				fmt.Fprintf(w, "scanner image %s\n", out.ScannerImage)
			}
			fmt.Fprintf(w, "\n%-14s %-10s %-10s %s\n", "TOOL", "PINNED", "INSTALLED", "STATUS")
			for _, s := range out.Scanners {
				fmt.Fprintf(w, "%-14s %-10s %-10s %s\n", s.ID, s.Pinned, orDash(s.Installed), s.Status)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return cmd
}
