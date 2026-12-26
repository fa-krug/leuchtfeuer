package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImageRefDropsTheSourceScheme(t *testing.T) {
	for in, want := range map[string]string{
		"registry:registry.gitlab.com/g/app:abc":  "registry.gitlab.com/g/app:abc",
		"registry:ghcr.io/acme/app@sha256:" + "a": "ghcr.io/acme/app@sha256:a",
		"docker:alpine:3.20":                      "alpine:3.20",
		"oci-archive:img.tar":                     "img.tar",
		"ghcr.io/acme/app:1.0":                    "ghcr.io/acme/app:1.0",
		"localhost:5000/app:1":                    "localhost:5000/app:1",
	} {
		if got := imageRef(in); got != want {
			t.Errorf("imageRef(%q) = %q, want %q", in, got, want)
		}
	}
	if got := safeImageName(imageRef("registry:ghcr.io/acme/app:1")); got != "ghcr.io_acme_app_1" {
		t.Errorf("file name %q", got)
	}
}

func TestLookupAnchoreFallsBackToTheImagesBinary(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	old := anchoreDir
	t.Cleanup(func() { anchoreDir = old })
	anchoreDir = t.TempDir()
	if _, err := lookupAnchore("syft"); err == nil {
		t.Fatal("found a syft that isn't there")
	}
	image := filepath.Join(anchoreDir, "syft")
	if err := os.WriteFile(image, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := lookupAnchore("syft"); err != nil || got != image {
		t.Fatalf("lookupAnchore() = %q, %v", got, err)
	}
	onPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(onPath, "syft"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", onPath)
	if got, err := lookupAnchore("syft"); err != nil || got != filepath.Join(onPath, "syft") {
		t.Fatalf("PATH first: %q, %v", got, err)
	}
}

func TestTheIndexDigestGoesFirstTheManifestDigestAlong(t *testing.T) {
	idx, man := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	var src syftSource
	src.Source.Metadata.RepoDigests = []string{"ghcr.io/acme/app@" + idx}
	src.Source.Metadata.ManifestDigest = man
	digest := resolveDigest(src)
	if digest != idx || manifestDigest(src, digest) != man {
		t.Fatalf("digest %q, manifest %q", digest, manifestDigest(src, digest))
	}
	// a single-platform image: one digest, nothing extra
	src.Source.Metadata.RepoDigests = nil
	if d := resolveDigest(src); d != man || manifestDigest(src, d) != "" {
		t.Fatalf("single platform: %q, %q", d, manifestDigest(src, d))
	}
}
