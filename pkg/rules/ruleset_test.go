package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// rulesets/rules.json duplicates the Go metadata; this keeps the two from drifting.
func TestRulesetMatchesRegistry(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "rulesets", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules []struct {
			ID, Name, Description, Mitigation string
			Severity                          Severity
			Target                            []TargetType
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if got, want := len(doc.Rules), len(AllRules()); got != want {
		t.Errorf("rules.json has %d rules, registry has %d", got, want)
	}
	for _, j := range doc.Rules {
		r, ok := GetRuleByID(j.ID)
		if !ok {
			t.Errorf("%s is not registered", j.ID)
			continue
		}
		if r.Name() != j.Name || r.Severity() != j.Severity || r.Description() != j.Description ||
			r.Mitigation() != j.Mitigation || !slices.Equal(r.Targets(), j.Target) {
			t.Errorf("%s: rules.json and Go metadata differ", j.ID)
		}
		if r.AttackVector() == "" {
			t.Errorf("%s: no attack vector documented", j.ID)
		}
	}
}
