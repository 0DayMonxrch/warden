package report

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// WriteFile replaces dir/name with content, creating dir if needed.
//
// It writes a temporary file and renames it. Opening dir/name directly would follow a
// symlink planted there by the repository under scan and overwrite its target. The
// rename also means readers never see a partial report. Files are 0600 because parsed
// output can contain secrets from the scanned file.
func WriteFile(dir, name, content string) (err error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return fmt.Errorf("failed to create temporary output file: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()

	_, writeErr := tmp.WriteString(content)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return fmt.Errorf("failed to write %s: %w", name, err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("failed to save %s: %w", name, err)
	}
	return nil
}

// EscapeTerminal makes non-printable characters visible, so text from a scanned file
// cannot send escape sequences to the terminal. Newlines and tabs are kept.
func EscapeTerminal(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			sb.WriteRune(r)
			continue
		}
		sb.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
	}
	return sb.String()
}

// escapeField also escapes newlines, so a single field cannot forge report lines.
func escapeField(s string) string {
	return strings.ReplaceAll(EscapeTerminal(s), "\n", `\n`)
}
