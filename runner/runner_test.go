//go:build unix

package runner

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSkipWorkingDirectory(t *testing.T) {
	cwd, bin := t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	for dir, script := range map[string]string{cwd: "exit 99", bin: "printf safe"} {
		if err := os.WriteFile(filepath.Join(dir, "example"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(cwd, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", strings.Join([]string{"", ".", cwd, alias, bin}, ":"))
	var out bytes.Buffer
	if err := Run(t.Context(), Options{Args: []string{"example"}, Stdout: &out}); err != nil || out.String() != "safe" {
		t.Fatal(out.String(), err)
	}
}
func TestExecNoCapabilityAndMaskedOutput(t *testing.T) {
	t.Setenv("SHUSHKEY_CAPABILITY_TOKEN", "test-only")
	t.Setenv("SHUSHKEY_MASTER_KEY", "test-only")
	var out, stderr bytes.Buffer
	err := Run(t.Context(), Options{Args: []string{"/bin/sh", "-ec", `test -z "$SHUSHKEY_CAPABILITY_TOKEN$SHUSHKEY_MASTER_KEY"
 test "$TEST_PASS" = "example-data"
 printf '%s' "$TEST_PASS"
 printf '%s' "$TEST_PASS" >&2
 test -f "$CRED"
 cat "$CRED"
 printf '%s' "$CRED" >&2`}, Env: map[string][]byte{"TEST_PASS": []byte("example-data")}, Files: map[string][]byte{"CRED": []byte("xyz-secret")}, Stdout: &out, Stderr: &stderr})
	if err != nil || out.String() != "[REDACTED][REDACTED]" || !strings.HasPrefix(stderr.String(), "[REDACTED]") {
		t.Fatal(err, out.String(), stderr.String())
	}
	if _, err = os.Stat(strings.TrimPrefix(stderr.String(), "[REDACTED]")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestDotenvFlag(t *testing.T) {
	t.Setenv("LOGIN_PASSWORD", "")
	var out bytes.Buffer
	err := Run(t.Context(), Options{Args: []string{"/bin/sh", "-ec", `test -z "$LOGIN_PASSWORD"
 test "$1" = "--secrets"
 cat "$2"`, "test"}, Env: map[string][]byte{"LOGIN_PASSWORD": []byte("a#b,c;d")}, DotenvFlag: "--secrets", Stdout: &out})
	if err != nil || out.String() != "LOGIN_PASSWORD='[REDACTED]'\n" {
		t.Fatal(err, out.String())
	}
}
func TestFileWipe(t *testing.T) {
	f, err := NewFile(map[string][]byte{"KEY": []byte("value")}, "raw")
	if err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	st, _ := r.Stat()
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(data, make([]byte, 5)) {
		t.Fatal(err, "not wiped")
	}
	if _, err = os.Stat(f.Path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestCancelledChildCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	marker := filepath.Join(t.TempDir(), "path")
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{Args: []string{"/bin/sh", "-ec", `printf '%s' "$CRED" > "$1"; exec sleep 30`, "test", marker}, Files: map[string][]byte{"CRED": []byte("sample")}})
	}()
	var path []byte
	for len(path) == 0 && ctx.Err() == nil {
		time.Sleep(10 * time.Millisecond)
		path, _ = os.ReadFile(marker)
	}
	cancel()
	if err := <-done; err == nil || len(path) == 0 {
		t.Fatal(err)
	}
	if _, err := os.Stat(string(path)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
func TestStripEnv(t *testing.T) {
	t.Setenv("HOST_TASK_ENV_FILE", "/tmp/secret-task-env.json")
	t.Setenv("CUSTOM_KEEP", "keep-me")
	var out bytes.Buffer
	err := Run(t.Context(), Options{
		Args:     []string{"/bin/sh", "-ec", `test -z "$HOST_TASK_ENV_FILE"; printf '%s:%s' "$CUSTOM_KEEP" "$INJECTED"`},
		Env:      map[string][]byte{"INJECTED": []byte("ok-val")},
		StripEnv: []string{"host_task_env_file", " "},
		Stdout:   &out,
	})
	if err != nil || out.String() != "keep-me:[REDACTED]" {
		t.Fatal(err, out.String())
	}
}
