package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/0DayMonxrch/warden/pkg/report"
	"github.com/0DayMonxrch/warden/pkg/scan"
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

// scanTarget compiles the imported rules only for targets that use them.
func scanTarget(ctx context.Context, t *target, dir string) (*report.Report, error) {
	var engine *trivy.Engine
	if scan.UsesImportedRules(t.ctx.TargetType) {
		var err error
		if engine, err = loadImportedRules(dir); err != nil {
			return nil, err
		}
	}
	rep, err := scan.Run(ctx, t.ctx, engine)
	if err != nil {
		return nil, err
	}
	rep.FilesSkipped = t.skipped
	return rep, nil
}
