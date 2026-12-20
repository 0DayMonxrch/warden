package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/0DayMonxrch/warden/pkg/parser/compose"
	"github.com/0DayMonxrch/warden/pkg/parser/dockerfile"
	"github.com/0DayMonxrch/warden/pkg/parser/kubernetes"
	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/spf13/cobra"
)

// maxInputSize bounds memory use on hostile or accidental input such as /dev/zero.
const maxInputSize = 10 << 20

type parseOptions struct {
	targetType string
	format     string
	outputDir  string
}

type scanOptions struct {
	parseOptions
	threshold string
	ci        bool
	rulesDir  string
}

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "warden",
		Short: "Warden is a static security scanner for Dockerfiles, Docker Compose files and Kubernetes manifests",
		Long:  `Warden performs static security analysis on container definitions to detect container-escape and privilege-escalation risks before deployment.`,
	}

	rootCmd.AddCommand(newParseCmd())
	rootCmd.AddCommand(newScanCmd())
	rootCmd.AddCommand(newRulesCmd())
	return rootCmd
}

func newParseCmd() *cobra.Command {
	var opts parseOptions
	cmd := &cobra.Command{
		Use:   "parse [file or folder]",
		Short: "Parse a Dockerfile, Docker Compose file or Kubernetes manifest",
		Long: `Parse transforms input Dockerfiles or Compose files into a structured
Abstract Syntax Tree (AST), outputting either human-readable formatted text or JSON.
For Kubernetes manifests it lists the objects without their content. The result is stored under results/parsed-output.json.`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runParse(cmd, args, opts)
		},
	}

	cmd.Flags().StringVarP(&opts.targetType, "type", "t", "auto", "Target artifact type ('auto', 'dockerfile', 'compose', 'kubernetes')")
	cmd.Flags().StringVarP(&opts.format, "format", "f", "text", "Output format ('text' or 'json')")
	cmd.Flags().StringVarP(&opts.outputDir, "output-dir", "o", "results", "Directory to persist parsed AST output")

	return cmd
}

func newScanCmd() *cobra.Command {
	var opts scanOptions
	cmd := &cobra.Command{
		Use:   "scan [file or folder]",
		Short: "Scan a Dockerfile, a Docker Compose file or Kubernetes manifests for security misconfigurations",
		Long: `Scan performs full static analysis against the target configuration using
Warden's own rules and, for Dockerfiles and Kubernetes manifests, imported trivy-checks rules, persists results in results/, and gates CI pipelines.
A folder is scanned for Kubernetes manifests, including its subfolders.

Exit codes: 0 if the scan finished and the gate passed, 1 if --ci found findings at or
above the threshold, 2 if the scan could not run or finish.`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, args, opts)
		},
	}

	cmd.Flags().StringVarP(&opts.targetType, "type", "t", "auto", "Target artifact type ('auto', 'dockerfile', 'compose', 'kubernetes')")
	cmd.Flags().StringVarP(&opts.format, "format", "f", "text", "Console output format ('text' or 'json')")
	cmd.Flags().StringVarP(&opts.threshold, "severity-threshold", "s", "HIGH", "CI failure threshold ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')")
	cmd.Flags().StringVarP(&opts.outputDir, "output-dir", "o", "results", "Directory to persist scan results")
	cmd.Flags().StringVar(&opts.rulesDir, "rules-dir", "", "Directory with imported rules (default: user config directory)")
	cmd.Flags().BoolVar(&opts.ci, "ci", false, "Enable CI mode: exit with code 1 if findings meet or exceed severity threshold")

	return cmd
}

func detectTargetType(filePath string, data []byte, requestedType string) (rules.TargetType, error) {
	req := strings.ToLower(strings.TrimSpace(requestedType))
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
		_, err := kubernetes.ParseBytes(data, filePath)
		if err == nil {
			return rules.TargetKubernetes, nil
		}

		// Detect from file path
		base := strings.ToLower(filepath.Base(filePath))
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

		return "", fmt.Errorf("unable to detect target type for %q; please specify --type=dockerfile, --type=compose or --type=kubernetes", filePath)
	default:
		return "", fmt.Errorf("unsupported type %q: choose 'dockerfile', 'compose', 'kubernetes', or 'auto'", requestedType)
	}
}

func readInput(args []string) (string, []byte, error) {
	if len(args) == 0 || args[0] == "-" {
		stat, err := os.Stdin.Stat()
		if err != nil {
			return "", nil, fmt.Errorf("failed to inspect stdin: %w", err)
		}
		if stat.Mode()&os.ModeCharDevice != 0 {
			return "", nil, errors.New("no file specified and no data piped via stdin. Usage: warden scan <path>")
		}
		data, err := readLimited(os.Stdin)
		if err != nil {
			return "", nil, fmt.Errorf("failed to read stdin: %w", err)
		}
		return "<stdin>", data, nil
	}

	f, err := os.Open(args[0])
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	data, err := readLimited(f)
	if err != nil {
		return "", nil, fmt.Errorf("failed to read %s: %w", args[0], err)
	}
	return args[0], data, nil
}

func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInputSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputSize {
		return nil, fmt.Errorf("input exceeds %d bytes", maxInputSize)
	}
	return data, nil
}

func parseFormat(s string) (string, error) {
	format := strings.ToLower(strings.TrimSpace(s))
	if format != "text" && format != "json" {
		return "", fmt.Errorf("unsupported format %q: choose 'text' or 'json'", s)
	}
	return format, nil
}

// target is a parsed input file, ready to print or scan.
type target struct {
	ctx     *rules.ScanContext
	json    string
	text    string
	skipped []report.SkippedFile // folder scans only
}

func loadTarget(ctx context.Context, args []string, requestedType string) (*target, error) {
	if len(args) > 0 && args[0] != "-" {
		if info, err := os.Stat(args[0]); err == nil && info.IsDir() {
			return loadFolderTarget(ctx, args[0], requestedType)
		}
	}
	filePath, data, err := readInput(args)
	if err != nil {
		return nil, err
	}
	targetType, err := detectTargetType(filePath, data, requestedType)
	if err != nil {
		return nil, err
	}

	t := &target{ctx: &rules.ScanContext{FilePath: filePath, TargetType: targetType}}
	switch targetType {
	case rules.TargetDockerfile:
		parsed, err := dockerfile.ParseBytes(data)
		if err != nil {
			return nil, fmt.Errorf("dockerfile syntax error: %w", err)
		}
		parsed.FilePath = filePath
		t.ctx.Dockerfile = parsed
		t.text = parsed.ToHumanReadable()
		t.json, err = parsed.ToJSON()
		if err != nil {
			return nil, err
		}
	case rules.TargetCompose:
		parsed, err := compose.ParseBytes(data)
		if err != nil {
			return nil, fmt.Errorf("compose syntax error: %w", err)
		}
		parsed.FilePath = filePath
		t.ctx.Compose = parsed
		t.text = parsed.ToHumanReadable()
		t.json, err = parsed.ToJSON()
		if err != nil {
			return nil, err
		}
	case rules.TargetKubernetes:
		objs, err := kubernetes.ParseBytes(data, filePath)
		if err != nil {
			return nil, fmt.Errorf("cannot read manifest: %w", err)
		}
		return kubernetesTarget(filePath, objs)
	default:
		return nil, fmt.Errorf("no parser for target type %q", targetType)
	}
	return t, nil
}

func loadFolderTarget(ctx context.Context, dir, requestedType string) (*target, error) {
	switch strings.ToLower(strings.TrimSpace(requestedType)) {
	case "auto", "", "kubernetes", "k8s":
	default:
		return nil, fmt.Errorf("%s is a folder: only Kubernetes manifests can be scanned as a folder", dir)
	}
	objs, skipped, err := loadFolder(ctx, dir)
	if err != nil {
		return nil, err
	}
	t, err := kubernetesTarget(dir, objs)
	if err != nil {
		return nil, err
	}
	t.skipped = skipped
	return t, nil
}

func kubernetesTarget(path string, objs []kubernetes.Object) (*target, error) {
	json, err := kubernetes.ToJSON(objs)
	if err != nil {
		return nil, err
	}
	return &target{
		ctx:  &rules.ScanContext{FilePath: path, TargetType: rules.TargetKubernetes, Kubernetes: objs},
		json: json,
		text: kubernetes.ToHumanReadable(objs),
	}, nil
}

func runParse(cmd *cobra.Command, args []string, opts parseOptions) error {
	format, err := parseFormat(opts.format)
	if err != nil {
		return err
	}
	t, err := loadTarget(cmd.Context(), args, opts.targetType)
	if err != nil {
		return err
	}

	if opts.outputDir != "" {
		if err := report.WriteFile(opts.outputDir, "parsed-output.json", t.json); err != nil {
			return err
		}
	}

	if format == "json" {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), t.json)
	} else {
		_, err = fmt.Fprint(cmd.OutOrStdout(), report.EscapeTerminal(t.text))
	}
	return err
}

func runScan(cmd *cobra.Command, args []string, opts scanOptions) error {
	format, err := parseFormat(opts.format)
	if err != nil {
		return err
	}
	threshold := rules.Severity(strings.ToUpper(strings.TrimSpace(opts.threshold)))
	if threshold.Level() == 0 {
		return fmt.Errorf("invalid severity threshold %q: choose 'CRITICAL', 'HIGH', 'MEDIUM', or 'LOW'", opts.threshold)
	}
	t, err := loadTarget(cmd.Context(), args, opts.targetType)
	if err != nil {
		return err
	}

	rep, err := scanTarget(cmd.Context(), t, opts.rulesDir)
	if err != nil {
		return fmt.Errorf("scan error: %w", err)
	}

	if opts.outputDir != "" {
		if err := report.WriteFile(opts.outputDir, "parsed-output.json", t.json); err != nil {
			return err
		}
		if err := rep.Save(opts.outputDir); err != nil {
			return err
		}
	}

	out := rep.ToHumanReadable()
	if format == "json" {
		if out, err = rep.ToJSON(); err != nil {
			return err
		}
		out += "\n"
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), out); err != nil {
		return err
	}

	if opts.ci && slices.ContainsFunc(rep.Findings, func(f rules.Finding) bool {
		return f.Severity.MeetsThreshold(threshold)
	}) {
		return fmt.Errorf("%w: findings at or above %s severity detected", errGateFailed, threshold)
	}
	return nil
}

// Exit codes are part of the CLI contract: pipelines use them to tell a finding from a broken scan.
const (
	exitFindings = 1
	exitError    = 2
)

var errGateFailed = errors.New("CI gate failed")

// exitCode treats every error it does not know as a failed scan, so a new error path cannot pass as a finding.
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errGateFailed):
		return exitFindings
	default:
		return exitError
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		stop()
		os.Exit(exitCode(err))
	}
}
