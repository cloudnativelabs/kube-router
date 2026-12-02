package updater

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/cloudnativelabs/kube-router/v2/build/dependency-updater/config"
	"github.com/cloudnativelabs/kube-router/v2/build/dependency-updater/diff"
	"github.com/cloudnativelabs/kube-router/v2/build/dependency-updater/registry"
)

// envLineRe matches a top-level env block value line in a GitHub workflow YAML.
// It handles both plain values and lines that carry a YAML anchor (e.g. &my_anchor)
// between the key and the quoted value — the anchor token is captured as part of
// the preamble and round-tripped verbatim so that anchor aliases elsewhere in the
// file continue to resolve correctly after the value is updated.
//
// Examples matched:
//
//	BUILDTIME_BASE: "golang:1.25.7-alpine3.23"
//	BUILDTIME_BASE: &buildtime_base "golang:1.25.7-alpine3.23"
//	GO_VERSION: "~1.25.7"
//	GO_VERSION: &go_version "~1.25.7"
//
// Capture groups: (1) leading whitespace + key + colon + optional anchor token + whitespace,
// (2) optional opening quote, (3) value, (4) optional closing quote, (5) optional trailing comment.
var envLineRe = regexp.MustCompile(
	`^(\s+[A-Z_][A-Z0-9_]*:\s+(?:&\S+\s+)?)("?)([^"#\n]+)("?)(\s*#.*)?$`,
)

// semverRangeRe matches a version or semver range value like "~1.25.7" or "1.25.7".
var semverRangeRe = regexp.MustCompile(`^~?v?\d+\.\d+`)

// goVersionEnvKey is the only env key that holds a Go version. We match on it because other keys (KIND_VERSION, for
// example) carry versions too, and they used to get overwritten with the Go version.
const goVersionEnvKey = "GO_VERSION"

// ciEnvToolRepo maps the env keys we update from GitHub releases to their repos. Other _VERSION keys are left alone,
// since KIND_VERSION, for example, has to move together with a kind node image that's pinned separately.
var ciEnvToolRepo = map[string]string{
	"KOPS_VERSION":       "kubernetes/kops",
	"KUBERNETES_VERSION": "kubernetes/kubernetes",
}

// The kops download's sha256 and the commit its tag points at sit next to KOPS_VERSION, and move with it or not at all,
// so that the three never describe different releases
const (
	kopsVersionKey = "KOPS_VERSION"
	kopsSHA256Key  = "KOPS_LINUX_AMD64_SHA256"
	kopsCommitKey  = "KOPS_COMMIT"
	kopsAsset      = "kops-linux-amd64"
)

// ReleaseFinder looks up a GitHub repo's (owner/repo) latest release within a constraint, the commit a tag points at,
// and the sha256 a release publishes for one of its assets.
type ReleaseFinder interface {
	LatestRelease(repo, constraint string) (string, error)
	ResolveTagToSHA(repo, tag string) (string, error)
	ReleaseAssetSHA256(repo, tag, asset string) (string, error)
}

// envLine is where a KEY: value line is and its envLineRe submatches, so that its value can change and nothing else
type envLine struct {
	index int
	parts []string
}

func (l envLine) set(lines []string, value string) {
	lines[l.index] = l.parts[1] + l.parts[2] + value + l.parts[4] + l.parts[5]
}

// kopsBump is a new KOPS_VERSION held until the end of the env block, when we know whether its pins are there
type kopsBump struct {
	line            envLine
	tag, old, value string
}

// apply writes the new KOPS_VERSION, and its release's pins when the block has them. A pin that doesn't resolve leaves
// all three as they were.
func (b kopsBump) apply(lines []string, pins map[string]envLine, gh ReleaseFinder) error {
	if len(pins) > 0 {
		repo := ciEnvToolRepo[kopsVersionKey]
		sum, err := gh.ReleaseAssetSHA256(repo, b.tag, kopsAsset)
		if err != nil {
			return fmt.Errorf("resolving its %s sha256: %w", kopsAsset, err)
		}
		commit, err := gh.ResolveTagToSHA(repo, b.tag)
		if err != nil {
			return fmt.Errorf("resolving its commit: %w", err)
		}
		for key, value := range map[string]string{kopsSHA256Key: sum, kopsCommitKey: commit} {
			if pin, ok := pins[key]; ok {
				pin.set(lines, value)
			}
		}
	}
	b.line.set(lines, b.value)
	return nil
}

// UpdateCIEnv processes all YAML files in paths and updates Docker image values,
// Go version values, and mapped tool versions found in top-level env: blocks.
// Only files that contain a top-level "env:" section are modified.
//
// resolvedGoVersion, if non-empty, is used as the authoritative Go version
// instead of querying go.dev. This ensures the CI Go version stays in sync
// with the golang Docker image tag resolved earlier in the same run.
func UpdateCIEnv(
	paths []string,
	lf *config.LockFile,
	docker *registry.DockerClient,
	goClient *registry.GoVersionClient,
	gh ReleaseFinder,
	resolvedGoVersion string,
	categories Categories,
	dryRun bool,
	verbose bool,
) ([]diff.Result, []string, error) {
	var results []diff.Result
	var warnings []string

	for _, path := range paths {
		result, w, err := updateCIEnvFile(path, lf, docker, goClient, gh, resolvedGoVersion, categories, dryRun, verbose)
		warnings = append(warnings, w...)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("skipping %s: %v", path, err))
			continue
		}
		if result.Changed() {
			results = append(results, result)
		}
	}
	return results, warnings, nil
}

func updateCIEnvFile(
	path string,
	lf *config.LockFile,
	docker *registry.DockerClient,
	goClient *registry.GoVersionClient,
	gh ReleaseFinder,
	resolvedGoVersion string,
	categories Categories,
	dryRun bool,
	verbose bool,
) (diff.Result, []string, error) {
	original, err := os.ReadFile(path)
	if err != nil {
		return diff.Result{Path: path}, nil, fmt.Errorf("reading %s: %w", path, err)
	}

	content := string(original)
	lines := strings.Split(content, "\n")
	var warnings []string
	var bump *kopsBump
	kopsPins := map[string]envLine{}

	// Only process files that have a top-level "env:" block.
	inEnvBlock := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Detect top-level "env:" line (no leading whitespace).
		if line == "env:" {
			inEnvBlock = true
			continue
		}
		// A non-indented non-empty line ends the env block.
		if inEnvBlock && trimmed != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inEnvBlock = false
		}
		if !inEnvBlock {
			continue
		}

		m := envLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		preamble := m[1]
		key := strings.TrimSuffix(strings.Fields(preamble)[0], ":")
		openQuote := m[2]
		value := strings.TrimSpace(m[3])
		closeQuote := m[4]
		trailingComment := m[5]
		if key == kopsSHA256Key || key == kopsCommitKey {
			kopsPins[key] = envLine{index: i, parts: m}
			continue
		}

		// Determine what this value is.
		if categories.Docker && looksLikeImage(value) {
			imageName, tag, _ := ParseImageRef(value)
			tag = registry.TrimArchSuffix(tag)
			constraint := lf.GetConstraint(imageBaseName(imageName))

			if tag == "" {
				latest, err := docker.LatestTag(imageName, constraint)
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("skipping %s in %s: %v", value, path, err))
					continue
				}
				tag = latest
			} else if isSemverTag(tag) {
				latest, err := docker.LatestTag(imageName, constraint)
				if err == nil && registry.TagGreater(latest, tag, imageName) {
					tag = latest
				}
			}
			// else: non-semver tag (e.g. "alpine", "latest") — only pin digest.

			digest, err := docker.ResolveDigest(imageName, tag)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("skipping digest for %s: %v", value, err))
				continue
			}
			pinned := imageName + ":" + tag + "@" + digest
			if verbose && pinned != value {
				fmt.Printf("  %s (env): %s -> %s\n", path, value, pinned)
			}
			lines[i] = preamble + openQuote + pinned + closeQuote + trailingComment

		} else if categories.Go && key == goVersionEnvKey && semverRangeRe.MatchString(value) {
			// This looks like a Go version range (e.g. "~1.25.7").
			prefix := ""
			bare := value
			if strings.HasPrefix(value, "~") {
				prefix = "~"
				bare = value[1:]
			}

			var latest string
			if resolvedGoVersion != "" {
				// Use the Go version extracted from the golang Docker image tag
				// resolved earlier in this run — guarantees atomicity with the
				// Docker image update.
				latest = resolvedGoVersion
			} else {
				constraint := lf.GetConstraint("golang")
				if constraint == "" {
					constraint = "~" + strings.Join(strings.Split(bare, ".")[:2], ".")
				}
				var err error
				latest, err = goClient.LatestVersion(strings.TrimPrefix(constraint, "~"))
				if err != nil {
					warnings = append(warnings, fmt.Sprintf("skipping Go version in %s: %v", path, err))
					continue
				}
			}

			updated := prefix + latest
			if verbose && updated != value {
				fmt.Printf("  %s (env): %s -> %s\n", path, value, updated)
			}
			lines[i] = preamble + openQuote + updated + closeQuote + trailingComment

		} else if repo, ok := ciEnvToolRepo[key]; ok && categories.Tools {
			latest, err := gh.LatestRelease(repo, lf.GetConstraint(repoBaseName(repo)))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("skipping %s in %s: %v", key, path, err))
				continue
			}
			updated := matchVPrefix(value, latest)
			if key == kopsVersionKey && updated != value {
				bump = &kopsBump{line: envLine{index: i, parts: m}, tag: latest, old: value, value: updated}
				continue
			}
			if verbose && updated != value {
				fmt.Printf("  %s (env): %s -> %s\n", path, value, updated)
			}
			lines[i] = preamble + openQuote + updated + closeQuote + trailingComment
		}
	}
	if bump != nil {
		if err := bump.apply(lines, kopsPins, gh); err != nil {
			warnings = append(warnings, fmt.Sprintf("skipping %s %s in %s: %v", kopsVersionKey, bump.tag, path, err))
		} else if verbose {
			fmt.Printf("  %s (env): %s -> %s\n", path, bump.old, bump.value)
		}
	}

	updatedContent := strings.Join(lines, "\n")
	result := diff.Compute(path, content, updatedContent)

	if !dryRun && result.Changed() {
		if err := os.WriteFile(path, []byte(updatedContent), 0o644); err != nil {
			return result, warnings, fmt.Errorf("writing %s: %w", path, err)
		}
	}
	return result, warnings, nil
}
