//go:build unix

package cli_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/DonYum/shushkey/cmd/shushkey/cli"
	"github.com/DonYum/shushkey/hostapi"
)

func fixture(t *testing.T, value string) *atomic.Int32 {
	t.Helper()
	calls := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(hostapi.Resolved{Value: []byte(value)})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SHUSHKEY_HOST_URL", srv.URL)
	t.Setenv("SHUSHKEY_SCOPE_ID", "test")
	t.Setenv("SHUSHKEY_CAPABILITY_TOKEN", "fixture")
	return calls
}
func invoke(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	c := cli.NewRootCmd()
	c.SetArgs(args)
	c.SetOut(&out)
	c.SetErr(&out)
	err := c.ExecuteContext(t.Context())
	return out.String(), err
}
func TestCLIPathPreflight(t *testing.T) {
	calls := fixture(t, "sample-value")
	cwd, bin := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	if err := os.WriteFile("tool", []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(cwd, "tool"), filepath.Join(bin, "tool")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	_, err := invoke(t, "exec", "--map", "KEY=T1", "--", "tool")
	if err == nil || calls.Load() != 0 {
		t.Fatal("unsafe command reached resolve")
	}
	if err = os.WriteFile(filepath.Join(bin, "real"), []byte("#!/bin/sh\nprintf '%s' \"$0\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(bin, "alias")
	if err = os.Symlink("real", alias); err != nil {
		t.Fatal(err)
	}
	for _, arg := range []string{"alias", alias} {
		out, err := invoke(t, "exec", "--map", "KEY=T1", "--", arg)
		if err != nil || out != alias {
			t.Errorf("alias %q, output %q, error %v", arg, out, err)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected number of resolves")
	}
}
func TestCLIDotenvEntrypoints(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		args   []string
		script string
	}{
		{"flag", []string{"exec", "--map", "A=T1", "--dotenv-flag=--secrets"}, `test "$1" = --secrets; . "$2"; test "$A" = "a'b"; echo ok`},
		{"file-map", []string{"exec", "--file-map", "A=T1", "--format", "dotenv"}, `file=$A; . "$file"; test "$A" = "a'b"; echo ok`},
		{"file", []string{"file", "--format", "dotenv", "--map", "A=T1", "--ttl", "10ms"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i, value := range []string{"a'b", "a'b\\", "a'\\t", "a'$V", "a'\x60x\x60", "a'\"", "a\nB=x", "a\rB=x", "a\x00b", "a\\\\b", "\x24{V}"} {
				t.Run(fmt.Sprint(i), func(t *testing.T) {
					calls := fixture(t, value)
					dir := t.TempDir()
					t.Setenv("TMPDIR", dir)
					args := append([]string(nil), tc.args...)
					if tc.name != "file" {
						script := tc.script
						if i != 0 {
							script = "echo launched"
						}
						args = append(args, "--", shell, "-ec", script, "test")
					}
					out, err := invoke(t, args...)
					if calls.Load() != 1 {
						t.Fatal("fixture was not resolved")
					}
					if i == 0 {
						if err != nil {
							t.Fatal(err)
						}
						if tc.name == "file" {
							if out == "" {
								t.Fatal("missing path")
							}
							if _, err = os.Stat(strings.TrimSpace(out)); !os.IsNotExist(err) {
								t.Fatal("file not removed")
							}
						} else if out != "ok\n" {
							t.Fatal("invalid value")
						}
					} else if err == nil || out != "" || strings.Contains(err.Error(), value) {
						t.Fatal("ambiguous value was passed through or echoed")
					}
					entries, e := os.ReadDir(dir)
					if e != nil || len(entries) != 0 {
						t.Fatal("left temporary files")
					}
				})
			}
		})
	}
}
