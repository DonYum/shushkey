package rules

import _ "embed"

// RulesJSON holds the canonical detection rules embedded directly from rules.json.
//
//go:embed rules.json
var RulesJSON []byte
