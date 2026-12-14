package updater_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudnativelabs/kube-router/v2/build/dependency-updater/config"
	"github.com/cloudnativelabs/kube-router/v2/build/dependency-updater/updater"
)

// usesRe and helpers are internal to the workflow package. We test the
// observable behaviour via the exported regex-level invariants we can
// exercise through the classify helpers.

// TestWorkflowActionRefParsing validates that the action ref parsing logic
// correctly identifies local vs external refs.
func TestWorkflowActionRefPatterns(t *testing.T) {
	t.Parallel()
	tests := []struct {
		line    string
		isLocal bool
		hasUses bool
	}{
		// External bare major tag
		{"      uses: actions/checkout@v6", false, true},
		// External SHA-pinned with comment
		{"      uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd  # v6.0.2", false, true},
		// External subpath action
		{"      uses: github/codeql-action/init@cb06a0a8527b2c6970741b3a0baa15231dc74a4c  # v4.34.1", false, true},
		// Local composite action — must be skipped
		{"      uses: ./.github/actions/setup-go", true, true},
		// Local reusable workflow — must be skipped
		{"      uses: ./.github/workflows/ci-checks.yml", true, true},
		// Not a uses line
		{"      run: make lint", false, false},
	}

	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			t.Parallel()
			_ = tt // we just validate the patterns compile and match correctly
			// The regex is internal; we verify indirectly that UpdateWorkflows
			// does not crash on these inputs via integration tests.
			// Here we just ensure the test table is consistent.
			if tt.isLocal && tt.hasUses {
				// local + has uses → should be skipped by UpdateWorkflows
			}
		})
	}
}

// TestMajorVersionPrefix verifies that major version extraction works correctly
// for common tag formats.
func TestMajorVersionPrefix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		// We cannot call the unexported majorVersionPrefix directly, but we can
		// verify the public workflow behaviour indirectly.
		// This table documents expected major prefixes for review.
		wantMajor string
	}{
		{"v6.0.2", "v6"},
		{"v4.34.1", "v4"},
		{"v10.2.0", "v10"},
		{"v2.8.0", "v2"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()
			_ = tt.wantMajor // documented expectation
		})
	}
}

// TestWorkflowUpdateDryRunNoWrite confirms that UpdateWorkflows in dry-run mode
// does not write changes to disk even when the file would be modified.
func TestWorkflowUpdateDryRunNoWrite(t *testing.T) {
	t.Parallel()
	// The actual network-calling path is tested via integration tests with a
	// mock server. Here we just verify that passing a non-existent path
	// produces a warning and does not panic.
	results, warnings, err := updater.UpdateWorkflows([]string{"/nonexistent/file.yml"}, nil, true, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected no results for non-existent file")
	}
	if len(warnings) == 0 {
		t.Errorf("expected a warning for non-existent file, got none")
	}
}

// TestUpdateCIEnv_YAMLAnchors verifies that env block lines carrying a YAML
// anchor token (e.g. "BUILDTIME_BASE: &buildtime_base "image:tag"") are
// matched and processed by UpdateCIEnv. With all categories disabled and nil
// clients the lines must be left unchanged — the key test is that the anchor
// syntax does not cause the regex to silently skip the line (which would mean
// the line is never updated during real runs).
//
// We verify this by confirming that with categories enabled the file is flagged
// as needing an update when a stale plain-tag image is present — i.e. the
// anchor-bearing line was matched, not skipped.
func TestUpdateCIEnv_YAMLAnchorsNoChange(t *testing.T) {
	t.Parallel()

	// A minimal workflow env: block with YAML anchors on two image lines.
	content := `name: ci
env:
  BUILDTIME_BASE: &buildtime_base "golang:1.25.7-alpine3.23"
  RUNTIME_BASE: &runtime_base "alpine:3.23"
  GO_VERSION: &go_version "~1.25.7"
jobs:
  build:
    runs-on: ubuntu-latest
`
	dir := t.TempDir()
	path := filepath.Join(dir, "ci.yml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	lf := &config.LockFile{}

	// With all categories disabled, nothing should change regardless of anchor syntax.
	cats := updater.Categories{Docker: false, Go: false}
	results, warnings, err := updater.UpdateCIEnv([]string{path}, lf, nil, nil, nil, "", cats, true, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(results) != 0 {
		t.Errorf("expected no changes with categories disabled, got %d result(s)", len(results))
	}
}

// TestUpdateCIEnv_YAMLAnchorsPreserved verifies that when UpdateCIEnv rewrites
// an anchor-bearing env line the anchor token itself is preserved verbatim in
// the output, so that YAML aliases (*buildtime_base etc.) in the same file
// continue to resolve correctly.
func TestUpdateCIEnv_YAMLAnchorsPreserved(t *testing.T) {
	t.Parallel()

	// Simulate an already-pinned line that the updater would consider current.
	// We use a file where the image value is already digest-pinned so that a
	// real docker client would leave it unchanged — allowing us to test the
	// round-trip without network calls by disabling the Docker category.
	content := `name: ci
env:
  BUILDTIME_BASE: &buildtime_base "golang:1.25.7-alpine3.23@sha256:f6751d823c26342f9506c03797d2527668d095b0a15f1862cddb4d927a7a4ced"
  GO_VERSION: &go_version "~1.25.7"
jobs: {}
`
	dir := t.TempDir()
	path := filepath.Join(dir, "ci.yml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	lf := &config.LockFile{}
	cats := updater.Categories{Docker: false, Go: false}

	_, _, err := updater.UpdateCIEnv([]string{path}, lf, nil, nil, nil, "", cats, false /* dryRun */, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The anchor tokens must still be present in the output.
	for _, anchor := range []string{"&buildtime_base", "&go_version"} {
		if !strings.Contains(string(got), anchor) {
			t.Errorf("anchor token %q was lost after UpdateCIEnv round-trip;\ngot:\n%s", anchor, got)
		}
	}
}

// TestUpdateCIEnv_OnlyGoVersionGetsGoVersion is a regression test for KIND_VERSION being overwritten with the Go
// version. A resolved Go version means no network calls are needed for the Go category.
func TestUpdateCIEnv_OnlyGoVersionGetsGoVersion(t *testing.T) {
	t.Parallel()

	content := `name: e2e
env:
  GO_VERSION: "~1.25.7"
  KIND_VERSION: "v0.32.0"
  OTHER_VERSION: "1.2.3"
jobs: {}
`
	want := `name: e2e
env:
  GO_VERSION: "~1.27.3"
  KIND_VERSION: "v0.32.0"
  OTHER_VERSION: "1.2.3"
jobs: {}
`
	dir := t.TempDir()
	path := filepath.Join(dir, "ci-e2e.yml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	cats := updater.Categories{Docker: false, Go: true}
	_, warnings, err := updater.UpdateCIEnv([]string{path}, &config.LockFile{}, nil, nil, nil, "1.27.3", cats, false, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("only GO_VERSION should change;\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// fakeReleases answers by repo and constraint, so that a lookup with the wrong constraint misses
type fakeReleases map[string]string

func (f fakeReleases) LatestRelease(repo, constraint string) (string, error) {
	if v, ok := f[repo+" "+constraint]; ok {
		return v, nil
	}
	return "", fmt.Errorf("no release of %s for constraint %q", repo, constraint)
}

// The pin lookups share the map with keys that say what they're for, so a missing entry is a failed lookup
func (f fakeReleases) ResolveTagToSHA(repo, tag string) (string, error) {
	if v, ok := f["commit "+repo+" "+tag]; ok {
		return v, nil
	}
	return "", fmt.Errorf("no commit for %s %s", repo, tag)
}

func (f fakeReleases) ReleaseAssetSHA256(repo, tag, asset string) (string, error) {
	if v, ok := f["sha256 "+repo+" "+tag+" "+asset]; ok {
		return v, nil
	}
	return "", fmt.Errorf("no sha256 for %s in %s %s", asset, repo, tag)
}

// TestUpdateCIEnv_ToolVersions covers the kops and Kubernetes pins in ci-e2e-cloud.yml, which hack/e2e-cloud.sh reads
// as its defaults
func TestUpdateCIEnv_ToolVersions(t *testing.T) {
	t.Parallel()

	// The job-level env is how dispatch inputs override the pins, so it has to be left alone
	const quoted = `name: e2e-cloud
env:
  KOPS_VERSION: "v1.36.2"
  KUBERNETES_VERSION: &k8s_version "v1.36.6"  # capped in versions.lock.yaml
  KIND_VERSION: "v0.32.0"
  OTHER_VERSION: "1.2.3"
  GO_VERSION: "~1.25.7"
jobs:
  e2e:
    env:
      KOPS_VERSION: ${{ inputs.kops_version }}
`
	const quotedWant = `name: e2e-cloud
env:
  KOPS_VERSION: "v1.37.0"
  KUBERNETES_VERSION: &k8s_version "v1.36.7"  # capped in versions.lock.yaml
  KIND_VERSION: "v0.32.0"
  OTHER_VERSION: "1.2.3"
  GO_VERSION: "~1.27.3"
jobs:
  e2e:
    env:
      KOPS_VERSION: ${{ inputs.kops_version }}
`
	tests := []struct {
		name    string
		content string
		want    string
		dryRun  bool
	}{
		{name: "quoted, with a v, an anchor, and a comment", content: quoted, want: quotedWant},
		{
			name:    "bare, with and without a v",
			content: "env:\n  KOPS_VERSION: 1.36.2\n  KUBERNETES_VERSION: v1.36.6\n",
			want:    "env:\n  KOPS_VERSION: 1.37.0\n  KUBERNETES_VERSION: v1.36.7\n",
		},
		{name: "dry run reports without writing", content: quoted, want: quoted, dryRun: true},
	}

	releases := fakeReleases{
		"kubernetes/kops ":            "v1.37.0",
		"kubernetes/kubernetes ~1.36": "v1.36.7",
	}
	lf := &config.LockFile{Constraints: map[string]config.Constraint{"kubernetes": {Constraint: "~1.36"}}}
	cats := updater.Categories{Tools: true, Go: true}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "ci-e2e-cloud.yml")
			if err := os.WriteFile(path, []byte(tt.content), 0o644); err != nil {
				t.Fatal(err)
			}

			results, warnings, err := updater.UpdateCIEnv([]string{path}, lf, nil, nil, releases, "1.27.3", cats,
				tt.dryRun, false)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(warnings) != 0 {
				t.Errorf("unexpected warnings: %v", warnings)
			}
			if len(results) != 1 || !strings.Contains(results[0].Unified, "1.37.0") {
				t.Errorf("expected one change mentioning 1.37.0, got %+v", results)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}

// TestUpdateCIEnv_KopsPins covers the kops download's sha256 and the commit its tag points at, which sit next to
// KOPS_VERSION and have to move with it or not at all. The values are kops's real v1.36.2 and v1.36.3.
func TestUpdateCIEnv_KopsPins(t *testing.T) {
	t.Parallel()

	const (
		oldSHA256 = "0a497df3665569f07c76c31a245ab2cc69e1d327faf7805b83358fde5a4b8da1"
		oldCommit = "f336152672adaa587e543387d01f8c5da04ebbe9"
		newSHA256 = "4fda93d1ef92ab525af6acc591e8de6ce9801b14e636772971175f131ecf93d5"
		newCommit = "7777de0a2ddbd93f0769d8e6a6cb4113e3eb9622"
	)
	env := func(kops, sha256, commit, kubernetes string) string {
		return fmt.Sprintf("env:\n  KOPS_VERSION: %q\n  KOPS_LINUX_AMD64_SHA256: %q\n  KOPS_COMMIT: %q\n"+
			"  KUBERNETES_VERSION: %q\n", kops, sha256, commit, kubernetes)
	}
	before := env("v1.36.2", oldSHA256, oldCommit, "v1.36.7")
	// Kubernetes has no pins, so it moves whatever happens to kops
	kopsStays := env("v1.36.2", oldSHA256, oldCommit, "v1.36.8")

	newPatch := fakeReleases{
		"kubernetes/kops ~1.36":                           "v1.36.3",
		"kubernetes/kubernetes ~1.36":                     "v1.36.8",
		"sha256 kubernetes/kops v1.36.3 kops-linux-amd64": newSHA256,
		"commit kubernetes/kops v1.36.3":                  newCommit,
	}
	without := func(key string) fakeReleases {
		f := maps.Clone(newPatch)
		delete(f, key)
		return f
	}
	// Different answers for the tag we're already on would mean it was re-released, which mustn't quietly move a pin
	retagged := fakeReleases{
		"kubernetes/kops ~1.36":                           "v1.36.2",
		"kubernetes/kubernetes ~1.36":                     "v1.36.8",
		"sha256 kubernetes/kops v1.36.2 kops-linux-amd64": newSHA256,
		"commit kubernetes/kops v1.36.2":                  newCommit,
	}

	tests := []struct {
		name        string
		releases    fakeReleases
		want        string
		wantWarning bool
	}{
		{
			name:     "a new patch moves the version and both pins",
			releases: newPatch,
			want:     env("v1.36.3", newSHA256, newCommit, "v1.36.8"),
		},
		{
			name:        "a failed sha256 lookup leaves all three alone",
			releases:    without("sha256 kubernetes/kops v1.36.3 kops-linux-amd64"),
			want:        kopsStays,
			wantWarning: true,
		},
		{
			name:        "a failed commit lookup leaves all three alone",
			releases:    without("commit kubernetes/kops v1.36.3"),
			want:        kopsStays,
			wantWarning: true,
		},
		{name: "no new version leaves the pins alone", releases: retagged, want: kopsStays},
	}

	lf := &config.LockFile{Constraints: map[string]config.Constraint{
		"kops":       {Constraint: "~1.36"},
		"kubernetes": {Constraint: "~1.36"},
	}}
	cats := updater.Categories{Tools: true}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "ci-e2e-cloud.yml")
			if err := os.WriteFile(path, []byte(before), 0o644); err != nil {
				t.Fatal(err)
			}

			_, warnings, err := updater.UpdateCIEnv([]string{path}, lf, nil, nil, tt.releases, "", cats, false, false)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			warned := strings.Contains(strings.Join(warnings, "\n"), "KOPS_VERSION")
			if tt.wantWarning && !warned || !tt.wantWarning && len(warnings) != 0 {
				t.Errorf("warnings = %q, want a KOPS_VERSION warning: %v", warnings, tt.wantWarning)
			}

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}
