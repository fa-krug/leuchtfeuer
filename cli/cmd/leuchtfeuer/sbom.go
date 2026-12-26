package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/fa-krug/leuchtfeuer/cli/internal/scanners"
	"github.com/fa-krug/leuchtfeuer/cli/internal/upload"
)

type sbomOpts struct {
	outputDir string
	upload    bool
	digest    string
	timeout   time.Duration
}

func newSBOMCmd(g *globalOpts) *cobra.Command {
	o := &sbomOpts{}
	cmd := &cobra.Command{
		Use:   "sbom <image>",
		Short: "Generate CycloneDX and SPDX SBOMs of a container image with syft (and upload them)",
		Long: `sbom runs syft against a container image and writes <output-dir>/<image>.cdx.json (CycloneDX
JSON) and <image>.spdx.json (SPDX JSON). With --upload both are sent to the server with
the resolved image digest; the server attaches them to the matching release image. <image> may carry
syft's source scheme (registry:<image> reads it from its registry without a docker daemon); the
server gets the image without it. Without syft on PATH the anchore/syft image's /syft is used.`,
		Example: `  leuchtfeuer sbom registry:ghcr.io/acme/shop:1.4.2 --upload`,
		Args:    cobra.ExactArgs(1),
		RunE:    func(cmd *cobra.Command, args []string) error { return sbom(cmd.Context(), g, o, args[0]) },
	}
	cmd.Flags().StringVarP(&o.outputDir, "output-dir", "o", ".leuchtfeuer", "directory for the SBOM files")
	cmd.Flags().BoolVar(&o.upload, "upload", false, "upload both SBOMs to the server")
	cmd.Flags().StringVar(&o.digest, "digest", "", "image digest (sha256:…) when syft cannot resolve it")
	toolTimeoutFlag(cmd, &o.timeout, 20*time.Minute, "time limit of syft")
	return cmd
}

// syftSource is the part of syft's own JSON format that identifies the image.
type syftSource struct {
	Source struct {
		Type     string `json:"type"`
		Metadata struct {
			UserInput      string   `json:"userInput"`
			ImageID        string   `json:"imageID"`
			ManifestDigest string   `json:"manifestDigest"`
			RepoDigests    []string `json:"repoDigests"`
		} `json:"metadata"`
	} `json:"source"`
}

// resolveDigest prefers the registry digest (what deployments pin), then the manifest digest,
// then the local image id.
func resolveDigest(s syftSource) string {
	for _, rd := range s.Source.Metadata.RepoDigests {
		if i := strings.LastIndex(rd, "@"); i >= 0 {
			return rd[i+1:]
		}
	}
	if s.Source.Metadata.ManifestDigest != "" {
		return s.Source.Metadata.ManifestDigest
	}
	return s.Source.Metadata.ImageID
}

// manifestDigest is the platform manifest's digest when it differs from digest (an index's, what
// the server sees for a multi-platform tag), so the server can match either; else "".
func manifestDigest(s syftSource, digest string) string {
	m := s.Source.Metadata.ManifestDigest
	if m == "" || m == digest || !strings.HasPrefix(m, "sha256:") {
		return ""
	}
	return m
}

// sourceSchemes are syft's source prefixes ("registry:alpine:3.20"); they choose where syft reads
// the image, they are not part of its name.
var sourceSchemes = []string{"registry:", "docker:", "podman:", "containerd:", "docker-archive:", "oci-archive:", "oci-dir:"}

// imageRef is the reference the server gets: the image without syft's source scheme.
func imageRef(image string) string {
	for _, scheme := range sourceSchemes {
		if strings.HasPrefix(image, scheme) {
			return strings.TrimPrefix(image, scheme)
		}
	}
	return image
}

func sbom(ctx context.Context, g *globalOpts, o *sbomOpts, image string) error {
	bin, err := lookupAnchore("syft")
	if err != nil {
		return exitWith(ExitError, fmt.Errorf("syft not found in PATH (install syft or use the anchore/syft image)"))
	}
	var client *upload.Client
	if o.upload {
		cfg, cfgPath, err := loadConfig(".", "")
		if err != nil {
			cfg, cfgPath = nil, ""
		}
		s, err := g.ciServer(cfg, cfgPath)
		if err != nil {
			return err
		}
		if s.URL == "" || s.Token == "" {
			return exitWith(ExitError, fmt.Errorf("%s and %s must be set for --upload", upload.EnvURL, upload.EnvToken))
		}
		if client, err = g.ciClient(s.URL, s.Token); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(o.outputDir, 0o755); err != nil {
		return exitWith(ExitError, err)
	}
	tmp, err := os.MkdirTemp("", "leuchtfeuer-sbom-")
	if err != nil {
		return exitWith(ExitError, err)
	}
	defer os.RemoveAll(tmp)
	ref := imageRef(image)
	base := filepath.Join(o.outputDir, safeImageName(ref))
	cdx, spdx, native := base+".cdx.json", base+".spdx.json", filepath.Join(tmp, "syft.json")
	args := []string{"scan", image, "-q", "-o", "cyclonedx-json=" + cdx, "-o", "spdx-json=" + spdx, "-o", "syft-json=" + native}
	g.logf("Generating SBOMs for %s …", image)
	g.debugf("  $ syft %s", strings.Join(args, " "))
	if _, err := scanners.Exec(ctx, o.timeout, scanners.Command{Bin: bin, Args: args, Env: scrubbedEnv()}); err != nil {
		return exitWith(ExitError, err)
	}
	digest, manifest := o.digest, ""
	if b, err := os.ReadFile(native); err == nil {
		var src syftSource
		if json.Unmarshal(b, &src) == nil {
			if digest == "" {
				digest = resolveDigest(src)
			}
			manifest = manifestDigest(src, digest)
		}
	}
	g.logf("Wrote %s and %s (digest %s)", cdx, spdx, orDash(digest))
	if client == nil {
		return nil
	}
	if digest == "" {
		return exitWith(ExitError, fmt.Errorf("cannot resolve the image digest; pass --digest"))
	}
	for _, f := range []struct{ format, path string }{{"cyclonedx", cdx}, {"spdx", spdx}} {
		b, err := os.ReadFile(f.path)
		if err != nil {
			return exitWith(ExitError, err)
		}
		res, err := client.UploadSBOM(ctx, &upload.SBOMRequest{ImageRef: ref, Digest: digest, ManifestDigest: manifest, Format: f.format, Content: b})
		if err != nil {
			return exitWith(ExitError, fmt.Errorf("upload %s SBOM: %w", f.format, err))
		}
		rel := "no matching release image yet"
		if res.ReleaseImageID != nil {
			rel = "release image " + *res.ReleaseImageID
		}
		g.logf("Uploaded %s SBOM (stored=%v, %s)", f.format, res.Stored, rel)
	}
	return nil
}

func safeImageName(image string) string {
	r := strings.NewReplacer("/", "_", ":", "_", "@", "_")
	return r.Replace(image)
}
