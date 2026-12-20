package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var wantComment = regexp.MustCompile(`^(.*)# want(-file)?: (.*)$`)

// TestSamples checks rule IDs and line numbers against "# want: <rule ID>" comments in
// testdata/samples. A comment on a line of its own applies to the next line, because
// Dockerfiles have no trailing comments.
func TestSamples(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "samples", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no samples found: %v", err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for i, line := range strings.Split(string(src), "\n") {
				m := wantComment.FindStringSubmatch(line)
				if m == nil {
					continue
				}
				n := i + 1
				if m[2] != "" {
					n = 0 // the finding concerns the whole file
				} else if strings.TrimSpace(m[1]) == "" {
					n++
				}
				for _, id := range strings.Fields(m[3]) {
					want = append(want, fmt.Sprintf("%s@%d", id, n))
				}
			}

			target, err := loadTarget(t.Context(), []string{file}, "auto")
			if err != nil {
				t.Fatal(err)
			}
			rep, err := scanTarget(t.Context(), target, t.TempDir()) // empty dir: embedded rules
			if err != nil {
				t.Fatal(err)
			}
			got := make([]string, 0, len(rep.Findings))
			for _, f := range rep.Findings {
				got = append(got, fmt.Sprintf("%s@%d", f.RuleID, f.Line))
			}

			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("\n got %v\nwant %v", got, want)
			}
		})
	}
}
