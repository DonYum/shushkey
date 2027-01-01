package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/DonYum/shushkey/detect"
)

const sampleValue = "p@ss#123,456;789"
const sampleInput = "🧪\nDB_PASSWORD=" + sampleValue + "\n"

func runScan(t *testing.T, input string, args ...string) (string, error) {
	t.Helper()
	c := NewRootCmd()
	c.SetArgs(append([]string{"scan"}, args...))
	c.SetIn(strings.NewReader(input))
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetErr(&buf)
	err := c.ExecuteContext(t.Context())
	if strings.Contains(buf.String(), sampleValue) || err != nil && strings.Contains(err.Error(), sampleValue) {
		t.Fatal("credential in scan output")
	}
	return buf.String(), err
}

func TestScanStdin(t *testing.T) {
	out, err := runScan(t, sampleInput)
	if err != nil || !strings.Contains(out, `"<stdin>":2`) || !strings.Contains(out, "bytes=[17,33) utf16=[15,31)") {
		t.Fatal(out, err)
	}
	if out, err = runScan(t, "hello", "--json", "-"); err != nil || out != "[]\n" {
		t.Fatal(out, err)
	}
	if _, err = runScan(t, strings.Repeat("x", scanLimit+1)); err == nil {
		t.Fatal("silent truncation")
	}
	if _, err = runScan(t, "", filepath.Join(t.TempDir(), sampleValue)); err == nil {
		t.Fatal("missing file")
	}
}

func TestScanFiles(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(sub, ".env")
	for _, p := range []string{path, filepath.Join(dir, sampleValue)} {
		if err := os.WriteFile(p, []byte(sampleInput), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
	}
	read := func(arg string, n int) []finding {
		t.Helper()
		out, err := runScan(t, "", "--json", arg)
		var got []finding
		if err != nil || json.Unmarshal([]byte(out), &got) != nil || len(got) != n {
			t.Fatal(out, err)
		}
		f := got[0]
		if f.File != path || f.Line != 2 || f.RuleID == "" || len(f.Fingerprint) != 24 || f.Start != 17 || f.End != 33 || f.UTF16Start != 15 || f.UTF16End != 31 {
			t.Fatal(f)
		}
		return got
	}
	all := read(dir, 2)
	if all[0].Fingerprint != all[1].Fingerprint || all[1].File != "[REDACTED]" || all[0].Fingerprint == read(path, 1)[0].Fingerprint {
		t.Fatal("fingerprint or filename policy")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != sampleInput {
		t.Fatal("file changed")
	}
}

func TestScanBeyondDefaultLimit(t *testing.T) {
	limit := detect.DefaultRuleSet().Limits.MaxInputBytes
	out, err := runScan(t, strings.Repeat(" ", limit)+"\n"+sampleInput)
	if err != nil || !strings.Contains(out, ":3 ") || detect.DefaultRuleSet().Limits.MaxInputBytes != limit {
		t.Fatal("scan truncated input or changed shared rules", err)
	}
}
