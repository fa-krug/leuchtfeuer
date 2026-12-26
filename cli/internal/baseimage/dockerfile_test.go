package baseimage

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIsDockerfile(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"Dockerfile": true, "app.Dockerfile": true, "Dockerfile.dev": true,
		"dockerfile": false, "Dockerfile-old": false, "docker-compose.yml": false,
	} {
		if got := IsDockerfile(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	src := "# syntax=docker/dockerfile:1\n" +
		"# escape=\\\n" +
		"ARG BASE=python:3.12.7\n" +
		"FROM $BASE AS from-arg\n" +
		"FROM --platform=$BUILDPLATFORM python:3.12.7-slim AS build\n" +
		"RUN pip install x\n" +
		"FROM build AS test\n" +
		"FROM \\\n" +
		"    node:22.11.0-alpine3.20 \\\n" +
		"    AS web\n" +
		"FROM scratch\n" +
		"FROM alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"FROM ghcr.io/acme/tool:v1.4.2@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"FROM registry.example.com:5000/group/app:2.0.1\n" +
		"FROM ubuntu\n" +
		"FROM debian:bookworm-slim\n" +
		"from nginx:1.27-alpine\n"
	want := []Ref{
		{Image: "python", Tag: "3.12.7-slim", Line: 5},
		{Image: "node", Tag: "22.11.0-alpine3.20", Line: 8},
		{Image: "ghcr.io/acme/tool", Tag: "v1.4.2", Line: 13},
		{Image: "registry.example.com:5000/group/app", Tag: "2.0.1", Line: 14},
		{Image: "nginx", Tag: "1.27-alpine", Line: 17},
	}
	if got := Parse([]byte(src)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseBacktickEscapeAndStageNames(t *testing.T) {
	t.Parallel()
	src := "# escape=`\nFROM golang:1.23.4 AS Base\nFROM `\n  base\nFROM golang:1.23.4\n"
	want := []Ref{{Image: "golang", Tag: "1.23.4", Line: 2}, {Image: "golang", Tag: "1.23.4", Line: 5}}
	if got := Parse([]byte(src)); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestFind(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"Dockerfile":                      "FROM python:3.12.7-slim\nFROM python:3.12.7-slim AS again\n",
		"docker/worker.Dockerfile":        "FROM golang:1.23.4\n",
		"Dockerfile.dev":                  "FROM node:22.11.0\n",
		"node_modules/x/Dockerfile":       "FROM node:1.0.0\n",
		".github/Dockerfile":              "FROM node:1.0.0\n",
		"docs/notes.md":                   "FROM python:1.0.0\n",
		"services/api/Dockerfile.release": "FROM scratch\n",
	}
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	refs, warns, err := Find(dir)
	if err != nil || len(warns) != 0 {
		t.Fatalf("%v %v", err, warns)
	}
	want := []Ref{
		{Image: "python", Tag: "3.12.7-slim", Dockerfile: "Dockerfile", Line: 1},
		{Image: "node", Tag: "22.11.0", Dockerfile: "Dockerfile.dev", Line: 1},
		{Image: "golang", Tag: "1.23.4", Dockerfile: "docker/worker.Dockerfile", Line: 1},
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatalf("got %+v", refs)
	}
}
