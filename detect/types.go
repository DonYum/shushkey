package detect

// Layer identifies which detection tier produced a match.
type Layer string

const (
	LayerL1 Layer = "L1" // Deterministic vendor prefix or structured secret format
	LayerL2 Layer = "L2" // Context-aware keyword / .env / paired credential match
	LayerL3 Layer = "L3" // Code-aware randomness scoring / Chinese numeric password match
)

// Kind mirrors vault.Kind without importing vault so detect remains standalone.
type Kind string

const (
	KindPassword Kind = "password"
	KindAPIKey   Kind = "api_key"
	KindEnv      Kind = "env"
	KindSSHKey   Kind = "ssh_key"
	KindGeneric  Kind = "generic"
)

// Match describes a detected secret span in the original input string.
//
// Start and End are UTF-8 byte offsets (idiomatic for Go slicing input[Start:End]).
// UTF16Start and UTF16End are UTF-16 code unit offsets (matching JS/TS String.slice
// and DOM selectionStart/selectionEnd for byte-exact cross-language parity).
type Match struct {
	RuleID     string  `json:"rule_id"`
	Layer      Layer   `json:"layer"`
	Kind       Kind    `json:"kind"`
	Label      string  `json:"label"`
	Value      string  `json:"value"`
	Start      int     `json:"byte_start"`
	End        int     `json:"byte_end"`
	UTF16Start int     `json:"utf16_start"`
	UTF16End   int     `json:"utf16_end"`
	Score      float64 `json:"score"`
}

// PlaceholderFunc formats the replacement placeholder for a matched secret.
type PlaceholderFunc func(handle string, match Match) string

// RewriteOptions configures how detected secrets are replaced with placeholders.
type RewriteOptions struct {
	// StartIndex is the starting handle number when Handles is not provided (default: 1 -> T1, T2, ...).
	StartIndex int
	// Handles overrides auto-generated handles in match order (e.g. server-assigned monotonic handles).
	Handles []string
	// Placeholder formats the replacement text. Defaults to "[secret $" + handle + "]".
	Placeholder PlaceholderFunc
}

// Replacement pairs an assigned handle and placeholder with its source match.
type Replacement struct {
	Handle      string `json:"handle"`
	Placeholder string `json:"placeholder"`
	Match       Match  `json:"match"`
}

// RewriteResult contains the rewritten text alongside all matches and replacements.
type RewriteResult struct {
	Original     string        `json:"original"`
	Rewritten    string        `json:"rewritten"`
	Matches      []Match       `json:"matches"`
	Replacements []Replacement `json:"replacements"`
}

// ManualRangeOptions configures manual span-to-placeholder rewriting.
type ManualRangeOptions struct {
	Handle      string
	Label       string
	Kind        Kind
	Placeholder PlaceholderFunc
}

// DefaultPlaceholder renders the canonical shushkey placeholder format.
func DefaultPlaceholder(handle string, _ Match) string {
	return "[secret $" + handle + "]"
}
