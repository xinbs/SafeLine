package model

import (
	"encoding/json"
	"fmt"
)

const officialSkynetProfileKey = "official_skynet_profile"

// An imported profile keeps detector-specific JSON, including the rule
// overrides, as the baseline for public management API edits.
type officialSkynetProfile struct {
	Config map[string]json.RawMessage `json:"config"`
	Modes  PolicyGroup                `json:"modes"`
}

func renderOfficialSkynetProfile(record string, modes PolicyGroup) (string, error) {
	var profile officialSkynetProfile
	if err := json.Unmarshal([]byte(record), &profile); err != nil {
		return "", fmt.Errorf("decode imported detector profile: %w", err)
	}
	var modules map[string]map[string]json.RawMessage
	if err := json.Unmarshal(profile.Config["modules"], &modules); err != nil {
		return "", fmt.Errorf("decode imported detector modules: %w", err)
	}
	if len(profile.Modes) == 0 || len(profile.Modes) != len(modules) {
		return "", fmt.Errorf("imported detector profile has incomplete module modes")
	}
	if err := ValidatePolicyGroup(modes); err != nil {
		return "", err
	}
	if err := ValidatePolicyGroup(profile.Modes); err != nil {
		return "", err
	}
	for name := range profile.Modes {
		if modules[name] == nil {
			return "", fmt.Errorf("imported detector module %q is missing", name)
		}
	}
	for name, mode := range modes {
		baseline, ok := profile.Modes[name]
		if !ok {
			return "", fmt.Errorf("imported detector module %q has no baseline mode", name)
		}
		if mode == baseline {
			continue
		}
		module := modules[name]
		module["state"] = json.RawMessage(`"enabled"`)
		module["high_risk_action"] = json.RawMessage(`"deny"`)
		otherAction := json.RawMessage(`"continue"`)
		if mode == StrictMode {
			otherAction = json.RawMessage(`"deny"`)
		}
		if mode == DisableMode {
			module["state"] = json.RawMessage(`"disabled"`)
			module["high_risk_action"] = otherAction
		}
		module["medium_risk_action"] = otherAction
		module["low_risk_action"] = otherAction
	}
	rawModules, err := json.Marshal(modules)
	if err != nil {
		return "", err
	}
	profile.Config["modules"] = rawModules
	result, err := json.Marshal(profile.Config)
	return string(result), err
}
