package baseimage

import "testing"

func TestChecked(t *testing.T) {
	t.Parallel()
	for tag, want := range map[string]bool{
		"3.12.7": true, "3.12.7-slim": true, "v1.4.2": true, "22.11.0-alpine3.20": true, "1.2.3.4": true,
		"3.12": false, "22.04": false, "24-alpine": false, "latest": false, "bookworm": false,
		"3.13.0rc1": false, "3.14.0-rc1": false, "2.0.0-beta.1-alpine": false, "1.0.0-preview": false,
	} {
		if got := Checked(tag); got != want {
			t.Errorf("%s: %v", tag, got)
		}
	}
}

func TestNewer(t *testing.T) {
	t.Parallel()
	tags := []string{
		"3.12.7-slim", "3.12.8-slim", "3.12.9-slim", "3.12.10-slim-bookworm", "3.12.11", "3.13.1-slim",
		"3.12.12-rc1-slim", "3.12.20-slim-rc", "4.0.0-slim", "3.12-slim", "latest", "v3.12.30-slim",
		"22.11.0-alpine3.20", "22.11.1-alpine3.20", "22.11.2-alpine3.21", "22.12.0-alpine3.20", "23.0.0-alpine3.20",
		"1.2.3.4", "1.2.3.10", "1.2.4.0", "1.3.0.0",
	}
	cases := []struct {
		name, current, below, want string
	}{
		{"patch of the same variant", "3.12.7-slim", "", "3.12.9-slim"},
		{"no variant", "3.12.7", "", "3.12.11"},
		{"exact variant, never a new minor", "22.11.0-alpine3.20", "", "22.11.1-alpine3.20"},
		{"four numbers", "1.2.3.4", "", "1.2.4.0"},
		{"already newest", "3.12.9-slim", "", ""},
		{"floating minor tag", "3.12-slim", "", ""},
		{"floating major tag", "24-alpine", "", ""},
		{"pre-release current", "3.12.12-rc1-slim", "", ""},
		{"prefix must match", "v3.12.7-slim", "", "v3.12.30-slim"},
		{"under a hold's ceiling", "1.2.3.4", "1.2.4", "1.2.3.10"},
		{"nothing under the ceiling", "3.12.7-slim", "3.12.8", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := Newer(tc.current, tags, tc.below); got != tc.want {
				t.Fatalf("Newer(%s, below %q) = %q, want %q", tc.current, tc.below, got, tc.want)
			}
		})
	}
}
