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
// Dockerfiles have no trailing comments. A folder is one sample.
func TestSamples(t *testing.T) {
	samples, err := filepath.Glob(filepath.Join("..", "..", "testdata", "samples", "*"))
	if err != nil || len(samples) == 0 {
		t.Fatalf("no samples found: %v", err)
	}
	for _, sample := range samples {
		t.Run(filepath.Base(sample), func(t *testing.T) {
			files, err := filepath.Glob(filepath.Join(sample, "*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(files) == 0 {
				files = []string{sample}
			}
			var want []string
			for _, file := range files {
				want = append(want, wantedFindings(t, file)...)
			}

			target, err := loadTarget(t.Context(), []string{sample}, "auto")
			if err != nil {
				t.Fatal(err)
			}
			rep, err := scanTarget(t.Context(), target, t.TempDir()) // empty dir: embedded rules
			if err != nil {
				t.Fatal(err)
			}
			got := make([]string, 0, len(rep.Findings))
			for _, f := range rep.Findings {
				got = append(got, fmt.Sprintf("%s@%s:%d", f.RuleID, filepath.Base(f.TargetFile), f.Line))
			}

			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("\n got %v\nwant %v", got, want)
			}
		})
	}
}

func wantedFindings(t *testing.T, file string) []string {
	t.Helper()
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
			want = append(want, fmt.Sprintf("%s@%s:%d", id, filepath.Base(file), n))
		}
	}
	return want
}
