package runner

import (
	"bytes"
	"os"
	"testing"
)

func TestDotenvQuoting(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"empty", "", "''"},
		{"hash and spaces", " a#b; c ", "' a#b; c '"},
		{"tab", "a\tb", "'a\tb'"},
		{"double quote", "a\"b", "'a\"b'"},
		{"apostrophe", "a'b", "\"a'b\""},
		{"unicode", "例'子 #", "\"例'子 #\""},
		{"literal dollar and backtick", "$1\x60", "'$1\x60'"},
		{"literal slash", "a\\tb", "'a\\tb'"},
		{"both quotes", "a'\"b", ""},
		{"raw newline", "a\nB=x", ""},
		{"raw carriage", "a\rB=x", ""},
		{"NUL", "a\x00b", ""},
		{"backslash end", "a\\", ""},
		{"double backslash", "a\\\\b", ""},
		{"interpolation", "a\x24{B}", ""},
		{"fallback end", "a'b\\", ""},
		{"fallback backslash", "a'\\\\b", ""},
		{"fallback tab", "a'\\tb", ""},
		{"fallback newline", "a'\\nb", ""},
		{"fallback carriage", "a'\\rb", ""},
		{"fallback quote", "a'\\\"b", ""},
		{"fallback dollar", "a'$B", ""},
		{"fallback braces", "a'\x24{B}", ""},
		{"fallback substitution", "a'$(example)", ""},
		{"fallback backtick", "a'\x60example\x60", ""},
		{"bad UTF8", string([]byte{0xff}), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := []byte(tc.value)
			values := map[string][]byte{"A": v, "B": []byte("ok")}
			data, err := encode(values, "dotenv")
			if tc.want == "" {
				if err == nil || data != nil {
					t.Errorf("ambiguous input was serialized")
				}
				f, err := NewFile(values, "dotenv")
				if f != nil {
					f.Close()
					t.Error("created file")
				}
				if err == nil {
					t.Error("missing error")
				}
			} else {
				want := "A=" + tc.want + "\nB='ok'\n"
				if err != nil || string(data) != want {
					t.Errorf("unexpected encoded records: %v", err)
				}
			}
			raw, err := encode(map[string][]byte{"A": v}, "raw")
			if err != nil || !bytes.Equal(raw, v) {
				t.Fatal("raw changed")
			}
		})
	}
}
func TestDotenvNoPartialFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	f, err := NewFile(map[string][]byte{"A": []byte("ok"), "B": []byte("a'b\\")}, "dotenv")
	if f != nil {
		f.Close()
	}
	entries, readErr := os.ReadDir(dir)
	if err == nil || f != nil || readErr != nil || len(entries) != 0 {
		t.Fatal("expected atomic refusal")
	}
}
