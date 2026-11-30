package model

import (
	"strings"
	"testing"
)

func TestImportedSkynetProfileKeepsOverridesWhenAUserChangesAMode(t *testing.T) {
	input := `{"modes":{"m_rule":"default"},"config":{"modules":{"m_rule":{"state":"enabled","detect_config":{"rules_config":{"disable_ruleid":["test-rule"]}}}},"timeout":{"test":1}}}`
	config, err := renderOfficialSkynetProfile(input, PolicyGroup{"m_rule": DisableMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"disable_ruleid":["test-rule"]`, `"timeout":{"test":1}`, `"state":"disabled"`, `"high_risk_action":"continue"`} {
		if !strings.Contains(config, field) {
			t.Errorf("detector profile omitted %s", field)
		}
	}
}
