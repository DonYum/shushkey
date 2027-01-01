package detect

import (
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	"github.com/DonYum/shushkey/rules"
)

// RuleSet mirrors the canonical rules/rules.json schema.
type RuleSet struct {
	Version               string                `json:"version"`
	Limits                LimitsConfig          `json:"limits"`
	Preprocessing         PreprocessingConfig   `json:"preprocessing"`
	L1Rules               []L1Rule              `json:"l1_rules"`
	L2Config              L2Config              `json:"l2_config"`
	L3Config              L3Config              `json:"l3_config"`
	Allowlist             AllowlistConfig       `json:"allowlist"`
	SensitiveFilePatterns SensitiveFilePatterns `json:"sensitive_file_patterns"`
}

type LimitsConfig struct {
	MaxInputBytes int `json:"max_input_bytes"`
	MaxLineLength int `json:"max_line_length"`
	MaxPEMLength  int `json:"max_pem_length"`
	MaxMatches    int `json:"max_matches"`
}

type PreprocessingConfig struct {
	ZeroWidthChars []string `json:"zero_width_chars"`
}

type L1Rule struct {
	ID              string   `json:"id"`
	Kind            Kind     `json:"kind"`
	DefaultLabel    string   `json:"default_label"`
	MatchMode       string   `json:"match_mode"`
	Pattern         string   `json:"pattern"`
	LiteralHint     string   `json:"literal_hint"`
	LiteralHints    []string `json:"literal_hints"`
	CaptureGroup    int      `json:"capture_group"`
	BoundaryMode    string   `json:"boundary_mode"`
	MinLen          int      `json:"min_len"`
	MaxLen          int      `json:"max_len"`
	RequireDigit    bool     `json:"require_digit"`
	RequireAlpha    bool     `json:"require_alpha"`
	ExcludeSuffixes []string `json:"exclude_suffixes"`
	ExcludeExact    []string `json:"exclude_exact"`
}

type L2Config struct {
	PasswordKeywordsZH   []string `json:"password_keywords_zh"`
	SecretKeywordsZH     []string `json:"secret_keywords_zh"`
	PairedKeywordsZH     []string `json:"paired_keywords_zh"`
	PasswordKeywordsEN   []string `json:"password_keywords_en"`
	SecretKeywordsEN     []string `json:"secret_keywords_en"`
	PairedKeywordsEN     []string `json:"paired_keywords_en"`
	EnvKeyKeywords       []string `json:"env_key_keywords"`
	EnvKeyIgnoreSuffixes []string `json:"env_key_ignore_suffixes"`
	MinValueLength       int      `json:"min_value_length"`
	MaxValueLength       int      `json:"max_value_length"`
}

type L3Config struct {
	MinScore                 float64 `json:"min_score"`
	L2DirectScore            float64 `json:"l2_direct_score"`
	ChinesePasswordMinDigits int     `json:"chinese_password_min_digits"`
	ChinesePasswordMaxDigits int     `json:"chinese_password_max_digits"`
	MinUniqueChars           int     `json:"min_unique_chars"`
	CommonEnglishBigrams     string  `json:"common_english_bigrams"`
}

type AllowlistConfig struct {
	ExactValues           []string `json:"exact_values"`
	TypeAnnotations       []string `json:"type_annotations"`
	AlgorithmValues       []string `json:"algorithm_values"`
	ValuePatterns         []string `json:"value_patterns"`
	ExclusionSpanPatterns []string `json:"exclusion_span_patterns"`
}

type SensitiveFilePatterns struct {
	ExactNames []string `json:"exact_names"`
	Prefixes   []string `json:"prefixes"`
	Extensions []string `json:"extensions"`
}

var (
	defaultRuleSetOnce sync.Once
	defaultRuleSet     *RuleSet
	defaultRuleSetErr  error
)

// LoadRules parses a rules.json payload into a validated RuleSet.
func LoadRules(data []byte) (*RuleSet, error) {
	var rs RuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		return nil, fmt.Errorf("detect: parse rules.json: %w", err)
	}
	if rs.Limits.MaxInputBytes <= 0 {
		rs.Limits.MaxInputBytes = 262144
	}
	if rs.Limits.MaxLineLength <= 0 {
		rs.Limits.MaxLineLength = 16384
	}
	if rs.Limits.MaxPEMLength <= 0 {
		rs.Limits.MaxPEMLength = 16384
	}
	if rs.Limits.MaxMatches <= 0 {
		rs.Limits.MaxMatches = 200
	}
	if rs.L2Config.MinValueLength <= 0 {
		rs.L2Config.MinValueLength = 4
	}
	if rs.L2Config.MaxValueLength <= 0 {
		rs.L2Config.MaxValueLength = 512
	}
	return &rs, nil
}

// DefaultRuleSet returns the embedded canonical ruleset parsed once.
func DefaultRuleSet() *RuleSet {
	defaultRuleSetOnce.Do(func() {
		defaultRuleSet, defaultRuleSetErr = LoadRules(rules.RulesJSON)
	})
	if defaultRuleSetErr != nil {
		panic(defaultRuleSetErr)
	}
	return defaultRuleSet
}

func parseZeroWidthSet(hexCodes []string) (map[rune]bool, error) {
	out := make(map[rune]bool, len(hexCodes))
	for _, code := range hexCodes {
		v, err := strconv.ParseUint(code, 16, 32)
		if err != nil {
			return nil, fmt.Errorf("detect: invalid zero-width codepoint %q: %w", code, err)
		}
		out[rune(v)] = true
	}
	return out, nil
}
