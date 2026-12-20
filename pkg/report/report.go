package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/0DayMonxrch/warden/pkg/rules"
)

// Summary provides aggregate counts of findings by severity.
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// SkippedFile is a file in a scanned folder that was not checked.
type SkippedFile struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

// Report represents the complete security analysis report.
type Report struct {
	TargetFile string          `json:"targetFile"`
	TargetType string          `json:"targetType"`
	ScannedAt  string          `json:"scannedAt"`
	Ruleset    string          `json:"ruleset,omitempty"` // imported rules used, if any
	Summary    Summary         `json:"summary"`
	Findings   []rules.Finding `json:"findings"`

	FilesSkipped []SkippedFile    `json:"filesSkipped,omitempty"`
	Unresolved   []rules.Location `json:"unresolved,omitempty"` // references that could hide an attack path
}

// NewReport constructs a Report from findings and computes summary totals.
func NewReport(targetFile string, targetType rules.TargetType, findings []rules.Finding) *Report {
	if findings == nil {
		findings = []rules.Finding{} // encode as [] rather than null
	}

	rep := &Report{
		TargetFile: targetFile,
		TargetType: string(targetType),
		ScannedAt:  time.Now().UTC().Format(time.RFC3339),
		Findings:   findings,
	}

	rep.Summary.Total = len(findings)
	for _, f := range findings {
		switch f.Severity {
		case rules.SeverityCritical:
			rep.Summary.Critical++
		case rules.SeverityHigh:
			rep.Summary.High++
		case rules.SeverityMedium:
			rep.Summary.Medium++
		case rules.SeverityLow:
			rep.Summary.Low++
		}
	}

	return rep
}

// ToJSON formats the report as indented JSON.
func (r *Report) ToJSON() (string, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal report to JSON: %w", err)
	}
	return string(data), nil
}

// ToHumanReadable formats the report into a structured, readable text output.
func (r *Report) ToHumanReadable() string {
	var sb strings.Builder

	sb.WriteString("================================================================================\n")
	sb.WriteString("                          WARDEN SECURITY SCAN REPORT                           \n")
	sb.WriteString("================================================================================\n")
	sb.WriteString(fmt.Sprintf("Target File : %s\n", escapeField(r.TargetFile)))
	sb.WriteString(fmt.Sprintf("Target Type : %s\n", r.TargetType))
	sb.WriteString(fmt.Sprintf("Scanned At  : %s\n", r.ScannedAt))
	if r.Ruleset != "" {
		sb.WriteString(fmt.Sprintf("Ruleset     : %s\n", escapeField(r.Ruleset)))
	}
	sb.WriteString("--------------------------------------------------------------------------------\n")
	sb.WriteString(fmt.Sprintf("Summary: %d findings [CRITICAL: %d, HIGH: %d, MEDIUM: %d, LOW: %d]\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low))
	sb.WriteString("================================================================================\n\n")

	if len(r.FilesSkipped) > 0 {
		fmt.Fprintf(&sb, "Files not checked: %d\n", len(r.FilesSkipped))
		for _, s := range r.FilesSkipped {
			fmt.Fprintf(&sb, "  - %s: %s\n", escapeField(s.File), s.Reason)
		}
		sb.WriteString("\n")
	}

	if len(r.Unresolved) > 0 {
		fmt.Fprintf(&sb, "Roles that could not be checked: %d\n", len(r.Unresolved))
		for _, u := range r.Unresolved {
			fmt.Fprintf(&sb, "  - %s\n", formatLocation(u))
		}
		sb.WriteString("\n")
	}

	if len(r.Findings) == 0 {
		sb.WriteString("✔ No misconfigurations detected. Target configuration meets all security rules.\n")
		return sb.String()
	}

	for i, f := range r.Findings {
		lineInfo := "N/A"
		if f.Line > 0 {
			lineInfo = fmt.Sprintf("Line %d", f.Line)
			if f.EndLine > f.Line {
				lineInfo = fmt.Sprintf("Lines %d-%d", f.Line, f.EndLine)
			}
		}

		sb.WriteString(fmt.Sprintf("[%d] [%-8s] %s: %s\n", i+1, f.Severity, f.RuleID, f.RuleName))
		sb.WriteString(fmt.Sprintf("    Location     : %s (%s)\n", escapeField(f.TargetFile), lineInfo))
		sb.WriteString(fmt.Sprintf("    Finding      : %s\n", escapeField(f.Message)))
		for i, loc := range f.Related {
			label := "Path         :"
			if i > 0 {
				label = "              "
			}
			fmt.Fprintf(&sb, "    %s -> %s\n", label, formatLocation(loc))
		}
		if f.AttackVector != "" {
			sb.WriteString(fmt.Sprintf("    Attack Vector: %s\n", escapeField(f.AttackVector)))
		}
		sb.WriteString(fmt.Sprintf("    Mitigation   : %s\n", escapeField(f.Mitigation)))
		sb.WriteString("--------------------------------------------------------------------------------\n")
	}

	return sb.String()
}

func formatLocation(l rules.Location) string {
	return fmt.Sprintf("%s (%s:%d)", escapeField(l.Message), escapeField(l.File), l.Line)
}

// Save stores the JSON and human-readable text reports in outputDir.
func (r *Report) Save(outputDir string) error {
	jsonContent, err := r.ToJSON()
	if err != nil {
		return err
	}
	if err := WriteFile(outputDir, "scan-output.json", jsonContent); err != nil {
		return err
	}
	return WriteFile(outputDir, "scan-output.txt", r.ToHumanReadable())
}
