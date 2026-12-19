package trivy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0DayMonxrch/warden/pkg/report"
)

// The bundle published as ghcr.io/aquasecurity/trivy-checks:2.3.1, unmodified (MIT, see
// default/LICENSE). It lets Warden scan offline before any update.
//
//go:embed default/trivy-checks.tar.gz
var embeddedBundle []byte

var embeddedSource = Source{
	Version:  "2.3.1",
	Digest:   "sha256:dcd18f01c06facd064fcb5fc124da29e6724fc0d98aea5d781502e46ebbe076a",
	Manifest: "sha256:a169bfc442584461a9d44f8729da028ae4d2b0ef77c5565ffe8ff99cbc2f347d",
}

// currentFile names the installed bundle. It is written last, so an interrupted update
// leaves the previous rules active.
const currentFile = "current.json"

// DefaultDir is where updates are installed.
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate rules directory: %w", err)
	}
	return filepath.Join(base, "warden", "trivy-checks"), nil
}

// LoadEmbedded compiles the rules built into the binary.
func LoadEmbedded() (*Engine, error) {
	return loadVerified(embeddedBundle, embeddedSource)
}

// Load compiles the rules installed in dir, or the embedded ones if none are installed.
// A damaged install is an error: falling back would change scan results unnoticed.
func Load(dir string) (*Engine, error) {
	data, err := os.ReadFile(filepath.Join(dir, currentFile))
	if errors.Is(err, fs.ErrNotExist) {
		return LoadEmbedded()
	}
	if err != nil {
		return nil, fmt.Errorf("read installed rules: %w", err)
	}

	e, err := loadInstalled(dir, data)
	if err != nil {
		return nil, fmt.Errorf("installed rules in %s are damaged (run 'warden rules update'): %w", dir, err)
	}
	return e, nil
}

func loadInstalled(dir string, current []byte) (*Engine, error) {
	var src Source
	if err := json.Unmarshal(current, &src); err != nil {
		return nil, err
	}
	if !digestPattern.MatchString(src.Digest) { // it becomes a file name
		return nil, fmt.Errorf("invalid digest %q", src.Digest)
	}
	bundle, err := os.ReadFile(filepath.Join(dir, bundleFile(src)))
	if err != nil {
		return nil, err
	}
	return loadVerified(bundle, src)
}

func loadVerified(bundle []byte, src Source) (*Engine, error) {
	if got := sha256Digest(bundle); got != src.Digest {
		return nil, fmt.Errorf("bundle digest is %s, want %s", got, src.Digest)
	}
	return newEngine(bundle, src)
}

// Update downloads the rules for ref and installs them in dir. They are compiled first, so
// rules this version of Warden cannot run never replace working ones.
func Update(ctx context.Context, c *Client, ref, dir string) (Source, error) {
	bundle, src, err := c.fetch(ctx, ref)
	if err != nil {
		return Source{}, fmt.Errorf("fetch rules: %w", err)
	}
	if _, err := newEngine(bundle, src); err != nil {
		return Source{}, fmt.Errorf("rules %s are not usable: %w", src.Version, err)
	}

	current, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return Source{}, err
	}
	if err := report.WriteFile(dir, bundleFile(src), string(bundle)); err != nil {
		return Source{}, err
	}
	if err := report.WriteFile(dir, currentFile, string(current)); err != nil {
		return Source{}, err
	}

	// Old bundles are unused now. Failing to delete one is harmless.
	old, _ := filepath.Glob(filepath.Join(dir, "*.tar.gz"))
	for _, path := range old {
		if filepath.Base(path) != bundleFile(src) {
			_ = os.Remove(path)
		}
	}
	return src, nil
}

func bundleFile(src Source) string {
	return strings.TrimPrefix(src.Digest, "sha256:") + ".tar.gz"
}
