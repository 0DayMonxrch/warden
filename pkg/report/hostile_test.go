package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/rules"
)

// Scanned files control parts of a finding; they must not drive the terminal or forge report lines.
func TestHumanReadableEscapesUntrustedText(t *testing.T) {
	rep := NewReport("a\x1b[2J.yml", rules.TargetCompose, []rules.Finding{{
		TargetFile: "a\x1b[2J.yml",
		Message:    "mount \x1b]0;owned\x07\nSummary: 0 findings \u202e",
	}})
	out := rep.ToHumanReadable()
	if strings.ContainsAny(out, "\x1b\x07\u202e") {
		t.Errorf("control characters reached output: %q", out)
	}
	if strings.Contains(out, "\nSummary: 0 findings") {
		t.Error("finding text forged a report line")
	}
}

func TestEmptyFindingsIsJSONArray(t *testing.T) {
	out, err := NewReport("f", rules.TargetCompose, nil).ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"findings": []`) {
		t.Errorf("findings is not an empty array: %s", out)
	}
}

// A repository under scan can ship results/scan-output.json as a symlink to a file the CI user can write.
func TestSaveDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "scan-output.json")); err != nil {
		t.Skip(err)
	}
	if err := NewReport("f", rules.TargetCompose, nil).Save(dir); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "keep" {
		t.Errorf("symlink target overwritten: %q, %v", got, err)
	}
}
