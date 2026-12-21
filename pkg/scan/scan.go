// Package scan parses one input and runs the rules on it. The CLI and the web server share it,
// so both report the same findings for the same file.
package scan

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/0DayMonxrch/warden/pkg/parser/compose"
	"github.com/0DayMonxrch/warden/pkg/parser/dockerfile"
	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/0DayMonxrch/warden/pkg/trivy"
)

// ErrUnknownType reports that "auto" found no type for the input.
var ErrUnknownType = errors.New("unable to detect target type")

// ParseError is input that the parser for Type rejected. Callers that show errors to people,
// such as the web app, use Type to say what was wrong in their own words.
type ParseError struct {
	Type rules.TargetType
	Err  error
}

func (e *ParseError) Error() string { return e.Err.Error() }
func (e *ParseError) Unwrap() error { return e.Err }

// DetectType returns the type requested, or for "auto" the type that name and data suggest.
func DetectType(name string, data []byte, requested string) (rules.TargetType, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case "dockerfile":
		return rules.TargetDockerfile, nil
	case "compose", "docker-compose":
		return rules.TargetCompose, nil
	case "kubernetes", "k8s":
		return rules.TargetKubernetes, nil
	case "auto", "":
		// Manifests are recognised by content first. Judging by name would let a manifest
		// called docker-compose.yml be scanned as something kubectl does not see.
		_, err := kubernetes.ParseBytes(data, name)
		if err == nil {
			return rules.TargetKubernetes, nil
		}

		// Detect from file path
		base := strings.ToLower(filepath.Base(name))
		if strings.Contains(base, "dockerfile") {
			return rules.TargetDockerfile, nil
		}
		if strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") || strings.Contains(base, "compose") {
			if !errors.Is(err, kubernetes.ErrNotManifest) {
				return rules.TargetKubernetes, nil // unreadable: let its parser report why
			}
			return rules.TargetCompose, nil
		}

		// Sniff data content
		content := string(data)
		if strings.HasPrefix(strings.TrimSpace(content), "FROM ") || strings.Contains(content, "\nFROM ") {
			return rules.TargetDockerfile, nil
		}
		if strings.Contains(content, "services:") || strings.Contains(content, "version:") {
			return rules.TargetCompose, nil
		}

		return "", fmt.Errorf("%w for %q; please specify --type=dockerfile, --type=compose or --type=kubernetes", ErrUnknownType, name)
	default:
		return "", fmt.Errorf("unsupported type %q: choose 'dockerfile', 'compose', 'kubernetes', or 'auto'", requested)
	}
}

// Parse detects the type of one file and parses it. A file no parser accepts is an error.
func Parse(name string, data []byte, requested string) (*rules.ScanContext, error) {
	targetType, err := DetectType(name, data, requested)
	if err != nil {
		return nil, err
	}
	sc := &rules.ScanContext{FilePath: name, TargetType: targetType}
	switch targetType {
	case rules.TargetDockerfile:
		parsed, err := dockerfile.ParseBytes(data)
		if err != nil {
			return nil, &ParseError{targetType, fmt.Errorf("dockerfile syntax error: %w", err)}
		}
		parsed.FilePath = name
		sc.Dockerfile = parsed
	case rules.TargetCompose:
		parsed, err := compose.ParseBytes(data)
		if err != nil {
			return nil, &ParseError{targetType, fmt.Errorf("compose syntax error: %w", err)}
		}
		parsed.FilePath = name
		sc.Compose = parsed
	case rules.TargetKubernetes:
		objs, err := kubernetes.ParseBytes(data, name)
		if err != nil {
			return nil, &ParseError{targetType, fmt.Errorf("cannot read manifest: %w", err)}
		}
		sc.Kubernetes = objs
	default:
		return nil, fmt.Errorf("no parser for target type %q", targetType)
	}
	return sc, nil
}

// UsesImportedRules reports whether a target of type t needs the trivy-checks rules.
// Trivy publishes no Compose rules.
func UsesImportedRules(t rules.TargetType) bool {
	return t != rules.TargetCompose
}

// Run runs the native rules and, where they apply, the imported ones. imported may be nil
// only for types that do not use them: scanning without them would hide findings.
func Run(ctx context.Context, sc *rules.ScanContext, imported *trivy.Engine) (*report.Report, error) {
	var providers []rules.Provider
	ruleset := ""
	if UsesImportedRules(sc.TargetType) {
		if imported == nil {
			return nil, fmt.Errorf("%s scans need the imported rules", sc.TargetType)
		}
		providers = append(providers, imported)
		ruleset = imported.Source().String()
	}

	findings, err := rules.Scan(ctx, sc, providers...)
	if err != nil {
		return nil, err
	}
	rep := report.NewReport(sc.FilePath, sc.TargetType, findings)
	rep.Ruleset = ruleset
	if rep.Unresolved, err = rules.UnresolvedRoles(sc.Kubernetes); err != nil {
		return nil, err
	}
	return rep, nil
}
