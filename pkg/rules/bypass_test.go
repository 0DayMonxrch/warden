package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0DayMonxrch/warden/pkg/parser/compose"
	"github.com/0DayMonxrch/warden/pkg/parser/dockerfile"
)

// hardened passes every Compose rule, so a test can add exactly one weakness.
const hardened = `services:
  app:
    image: alpine:3.19
    user: "1000:1000"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    cpus: "0.5"
    mem_limit: 256m
`

func scanCompose(t *testing.T, src string) []Finding {
	t.Helper()
	parsed, err := compose.ParseBytes([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	findings, err := Scan(t.Context(), &ScanContext{FilePath: "compose.yml", TargetType: TargetCompose, Compose: parsed})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return findings
}

func ruleIDs(findings []Finding) string {
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, ",")
}

func TestComposeSingleWeakness(t *testing.T) {
	tests := []struct {
		name, from, to, want string
	}{
		{"hardened", "", "", ""},
		{"privileged", "image: alpine:3.19", "privileged: true", "RULE-007"},
		{"privileged title case", "image: alpine:3.19", "privileged: True", "RULE-007"},
		{"privileged quoted", "image: alpine:3.19", `privileged: "true"`, "RULE-007"},
		{"privileged unresolved variable fails closed", "image: alpine:3.19", "privileged: ${PRIV}", "RULE-007"},
		{"privileged false", "image: alpine:3.19", "privileged: False", ""},
		{"read_only title case", "read_only: true", "read_only: True", ""},
		{"socket", "image: alpine:3.19", "volumes: [/var/run/docker.sock:/s]", "RULE-001"},
		{"socket parent", "image: alpine:3.19", "volumes: [/var/run:/s]", "RULE-001"},
		{"socket parent trailing slash, read-only", "image: alpine:3.19", `volumes: ["/run/:/s:ro"]`, "RULE-001"},
		{"host root", "image: alpine:3.19", `volumes: ["/:/host"]`, "RULE-001"},
		{"socket parent long syntax", "image: alpine:3.19", "volumes: [{type: bind, source: /var/run, target: /s}]", "RULE-001"},
		{"unrelated bind", "image: alpine:3.19", `volumes: ["/var/lib/app:/data", "/var/runner:/r", "data:/var/run"]`, ""},
		{"dangerous cap re-added", "image: alpine:3.19", "cap_add: [SYS_ADMIN]", "RULE-003"},
		{"all caps re-added", "image: alpine:3.19", "cap_add: [all]", "RULE-003"},
		{"CAP_ prefix", "image: alpine:3.19", "cap_add: [CAP_SYS_PTRACE]", "RULE-003"},
		{"benign cap", "image: alpine:3.19", "cap_add: [NET_BIND_SERVICE]", ""},
		{"no-new-privileges equals form", "no-new-privileges:true", "no-new-privileges=true", ""},
		{"zero cpu is unlimited", `cpus: "0.5"`, `cpus: "0"`, "RULE-005"},
		{"zero memory is unlimited", "mem_limit: 256m", "mem_limit: 0m", "RULE-005"},
		{"zero-padded root uid", `"1000:1000"`, `"00:1000"`, "RULE-002"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := strings.Replace(hardened, tt.from, tt.to, 1)
			if got := ruleIDs(scanCompose(t, src)); got != tt.want {
				t.Errorf("rules = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestComposeBypassFixture(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "testdata", "docker-compose.bypass.yml"))
	if err != nil {
		t.Fatal(err)
	}
	findings := scanCompose(t, string(src))
	want := map[string][]string{
		"RULE-001": {"via-alias", "via-merge", "via-parent-mount"},
		"RULE-007": {"via-alias", "via-merge", "via-bool-case", "via-second-document"},
	}
	for id, services := range want {
		for _, svc := range services {
			found := false
			for _, f := range findings {
				if f.RuleID == id && strings.Contains(f.Message, `"`+svc+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s not reported for service %q", id, svc)
			}
		}
	}
}

// Privileged mode is a full host escape, so it must fail the default HIGH gate on its own.
func TestPrivilegedMeetsDefaultThreshold(t *testing.T) {
	findings := scanCompose(t, strings.Replace(hardened, "image: alpine:3.19", "privileged: true", 1))
	if len(findings) != 1 || !findings[0].Severity.MeetsThreshold(SeverityHigh) {
		t.Fatalf("want one finding at HIGH or above, got %+v", findings)
	}
}

func TestDockerfileUser(t *testing.T) {
	tests := []struct {
		name, src string
		want      int
	}{
		{"quoted root", "FROM alpine\nUSER \"root\"\n", 1},
		{"user inherited from stage", "FROM alpine AS base\nUSER 1000\nFROM base\n", 0},
		{"user inherited, stage name case-insensitive", "FROM alpine AS Base\nUSER 1000\nFROM base\n", 0},
		{"root inherited from stage", "FROM alpine AS base\nUSER root\nFROM base\n", 1},
		{"inherited then reset to root", "FROM alpine AS base\nUSER 1000\nFROM base\nUSER 0\n", 1},
		{"unrelated stage does not count", "FROM alpine AS base\nUSER 1000\nFROM alpine\n", 1},
		{"stage named after its own image", "FROM alpine AS alpine\n", 1},
		{"inherited user dropped by reset", "FROM alpine AS base\nUSER 1000\nFROM --reset=user base\n", 1},
		{"reset all", "FROM alpine AS base\nUSER 1000\nFROM --reset=all base\n", 1},
		{"reset in a list", "FROM alpine AS base\nUSER 1000\nFROM --reset=env,user base\n", 1},
		{"reset in a repeated flag", "FROM alpine AS base\nUSER 1000\nFROM --reset=env --reset=user base\n", 1},
		{"reset with quotes", "FROM alpine AS base\nUSER 1000\nFROM --reset=\"user\" base\n", 1},
		{"reset in a middle stage", "FROM alpine AS base\nUSER 1000\nFROM --reset=user base AS mid\nFROM mid\n", 1},
		{"reset keeps the user", "FROM alpine AS base\nUSER 1000\nFROM --reset=env,label base\n", 0},
		{"user set after reset", "FROM alpine AS base\nUSER 1000\nFROM --reset=all base\nUSER 1000\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parsed, err := dockerfile.ParseBytes([]byte(tt.src))
			if err != nil {
				t.Fatal(err)
			}
			findings, err := Scan(t.Context(), &ScanContext{TargetType: TargetDockerfile, Dockerfile: parsed})
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != tt.want {
				t.Errorf("got %d findings, want %d: %+v", len(findings), tt.want, findings)
			}
		})
	}
}

// A context the engine cannot evaluate must be an error, never a clean result.
func TestScanFailsClosed(t *testing.T) {
	for name, ctx := range map[string]*ScanContext{
		"nil context":        nil,
		"missing compose":    {TargetType: TargetCompose},
		"missing dockerfile": {TargetType: TargetDockerfile},
		"unknown target":     {TargetType: "terraform"},
	} {
		if _, err := Scan(t.Context(), ctx); err == nil {
			t.Errorf("%s: want error, got nil", name)
		}
	}
}
