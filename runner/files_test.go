package runner

import (
	"bytes"
	"testing"
)

func TestDotenvRejectsLineBreaks(t *testing.T) {
	for _, sep := range []string{"\r", "\n", "\r\n"} {
		v := []byte("first" + sep + "EXTRA=second")
		values := map[string][]byte{"KEY": v}
		if data, err := encode(values, "dotenv"); err == nil || data != nil {
			t.Fatalf("accepted separator %q", sep)
		}
		if data, err := encode(values, "raw"); err != nil || !bytes.Equal(data, v) {
			t.Fatal("raw bytes must be preserved")
		}
	}
}
