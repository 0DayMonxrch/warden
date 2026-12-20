package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/rules"
	"github.com/0DayMonxrch/warden/pkg/trivy"
)

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Manage imported rules",
	}
	cmd.AddCommand(newRulesUpdateCmd())
	return cmd
}

func newRulesUpdateCmd() *cobra.Command {
	var ref, dir string
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Download the latest trivy-checks rules",
		Long: `Update downloads the rules published by aquasecurity/trivy-checks, verifies and
compiles them, and installs them for later scans. This is the only command that uses the
network. If anything fails, the rules already installed stay in use.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := rulesDir(dir)
			if err != nil {
				return err
			}
			src, err := trivy.Update(cmd.Context(), trivy.NewClient(), ref, dir)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed trivy-checks %s in %s\nTo install exactly this version elsewhere: warden rules update --ref %s\n",
				src.Version, dir, src.Manifest)
			return err
		},
	}
	cmd.Flags().StringVar(&ref, "ref", trivy.DefaultRef, "Release tag or manifest digest (sha256:...) to install")
	cmd.Flags().StringVar(&dir, "rules-dir", "", "Directory to install into (default: user config directory)")
	return cmd
}

func rulesDir(flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	return trivy.DefaultDir()
}

func loadImportedRules(flag string) (*trivy.Engine, error) {
	dir, err := rulesDir(flag)
	if err != nil {
		// Without a config directory (no HOME, as in minimal containers) no update can be
		// installed. Never fall back to a relative path: the repository under scan could
		// plant rules there.
		return trivy.LoadEmbedded()
	}
	return trivy.Load(dir)
}

// scanTarget runs the native rules and, where they apply, the imported ones.
func scanTarget(ctx context.Context, t *target, dir string) (*report.Report, error) {
	var providers []rules.Provider
	ruleset := ""
	if t.ctx.TargetType != rules.TargetCompose { // Trivy publishes no Compose rules
		engine, err := loadImportedRules(dir)
		if err != nil {
			return nil, err
		}
		providers = append(providers, engine)
		ruleset = engine.Source().String()
	}

	findings, err := rules.Scan(ctx, t.ctx, providers...)
	if err != nil {
		return nil, err
	}
	rep := report.NewReport(t.ctx.FilePath, t.ctx.TargetType, findings)
	rep.Ruleset = ruleset
	rep.FilesSkipped = t.skipped
	if rep.Unresolved, err = rules.UnresolvedRoles(t.ctx.Kubernetes); err != nil {
		return nil, err
	}
	return rep, nil
}
