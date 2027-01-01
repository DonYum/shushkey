package detect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type goldenFile struct {
	Version string       `json:"version"`
	Cases   []goldenCase `json:"cases"`
}

type goldenCase struct {
	Name       string        `json:"name"`
	Input      string        `json:"input"`
	InputParts []string      `json:"input_parts"`
	Rewritten  string        `json:"rewritten"`
	Matches    []goldenMatch `json:"matches"`
}

type goldenMatch struct {
	RuleID     string   `json:"rule_id"`
	Layer      Layer    `json:"layer"`
	Kind       Kind     `json:"kind"`
	Label      string   `json:"label"`
	Value      string   `json:"value"`
	ValueParts []string `json:"value_parts"`
	ByteStart  int      `json:"byte_start"`
	ByteEnd    int      `json:"byte_end"`
	UTF16Start int      `json:"utf16_start"`
	UTF16End   int      `json:"utf16_end"`
}

func TestGoldenSuite(t *testing.T) {
	path := filepath.Join("..", "rules", "golden_test.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden_test.json: %v", err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("parse golden_test.json: %v", err)
	}
	if len(gf.Cases) < 40 {
		t.Fatalf("expected at least 40 golden cases, got %d", len(gf.Cases))
	}

	for _, tc := range gf.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			input := tc.Input
			if len(tc.InputParts) > 0 {
				input = strings.Join(tc.InputParts, "")
			}
			res := Rewrite(input)
			if res.Rewritten != tc.Rewritten {
				t.Errorf("rewritten mismatch:\n  got:  %q\n  want: %q", res.Rewritten, tc.Rewritten)
			}
			if len(res.Matches) != len(tc.Matches) {
				t.Fatalf("match count mismatch: got %d, want %d\n  got:  %+v\n  want: %+v",
					len(res.Matches), len(tc.Matches), res.Matches, tc.Matches)
			}
			for i, want := range tc.Matches {
				got := res.Matches[i]
				wantVal := want.Value
				if len(want.ValueParts) > 0 {
					wantVal = strings.Join(want.ValueParts, "")
				}
				if got.RuleID != want.RuleID {
					t.Errorf("match[%d].rule_id: got %q, want %q", i, got.RuleID, want.RuleID)
				}
				if got.Layer != want.Layer {
					t.Errorf("match[%d].layer: got %q, want %q", i, got.Layer, want.Layer)
				}
				if got.Kind != want.Kind {
					t.Errorf("match[%d].kind: got %q, want %q", i, got.Kind, want.Kind)
				}
				if got.Label != want.Label {
					t.Errorf("match[%d].label: got %q, want %q", i, got.Label, want.Label)
				}
				if got.Value != wantVal {
					t.Errorf("match[%d].value: got %q, want %q", i, got.Value, wantVal)
				}
				if got.Start != want.ByteStart || got.End != want.ByteEnd {
					t.Errorf("match[%d] byte span: got [%d,%d), want [%d,%d)",
						i, got.Start, got.End, want.ByteStart, want.ByteEnd)
				}
				if got.UTF16Start != want.UTF16Start || got.UTF16End != want.UTF16End {
					t.Errorf("match[%d] utf16 span: got [%d,%d), want [%d,%d)",
						i, got.UTF16Start, got.UTF16End, want.UTF16Start, want.UTF16End)
				}
				if input[got.Start:got.End] != got.Value {
					t.Errorf("match[%d] input[Start:End]=%q != Value=%q", i, input[got.Start:got.End], got.Value)
				}
			}
		})
	}
}
