//go:build unix

package runner

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func link(t *testing.T, target, name string) string {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
	return name
}

func runAlias(t *testing.T, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	err := Run(t.Context(), Options{Args: args, Stdout: &out, Stderr: &stderr})
	if err != nil {
		t.Fatalf("%q: %v (%s)", args, err, stderr.String())
	}
	return strings.TrimSpace(out.String())
}

// The test executable doubles as a multicall binary, so CI needs no toolchain proxies.
func TestExecutableAlias(t *testing.T) {
	if os.Getenv("RUNNER_ARGV_PROBE") == "1" {
		os.Stdout.WriteString(os.Args[0])
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Chdir(root)
	if err = os.Mkdir("bin", 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	link(t, exe, filepath.Join(bin, "dispatcher"))
	alias := link(t, "dispatcher", filepath.Join(bin, "tool"))
	t.Setenv("PATH", bin)
	t.Setenv("RUNNER_ARGV_PROBE", "1")
	for _, name := range []string{"tool", alias, "./bin/tool"} {
		t.Run(name, func(t *testing.T) {
			want := name
			if name == "tool" {
				want = alias
			}
			if got := runAlias(t, name, "-test.run=^TestExecutableAlias$"); got != want {
				t.Errorf("argv[0] = %q, want %q", got, want)
			}
			if got, err := LookPath(name); err != nil || got != want {
				t.Errorf("LookPath = %q, %v", got, err)
			}
		})
	}
}
func TestRejectCwdTargetAndContinue(t *testing.T) {
	cwd, bad, good := t.TempDir(), t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	if err := os.WriteFile("tool", []byte("#!/bin/sh\nexit 22\n"), 0700); err != nil {
		t.Fatal(err)
	}
	link(t, filepath.Join(cwd, "tool"), filepath.Join(bad, "through"))
	link(t, "through", filepath.Join(bad, "tool"))
	link(t, cwd, filepath.Join(bad, "dir"))
	link(t, "missing", filepath.Join(bad, "dangling"))
	link(t, "loop", filepath.Join(bad, "loop"))
	search := strings.Join([]string{"", ".", cwd, filepath.Join(bad, "dir"), bad}, ":")
	t.Setenv("PATH", search)
	for _, name := range []string{"tool", "dangling", "loop"} {
		if _, err := LookPath(name); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if p, err := LookPath("./tool"); err != nil || p != "./tool" {
		t.Fatalf("explicit choice %q %v", p, err)
	}
	if err := os.WriteFile(filepath.Join(good, "tool"), []byte("#!/bin/sh\necho safe\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", search+":"+good)
	if got := runAlias(t, "tool"); got != "safe" {
		t.Fatal(got)
	}
}
func TestBusyBoxApplets(t *testing.T) {
	busy, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox not installed")
	}
	bin := t.TempDir()
	for _, name := range []string{"sh", "env", "grep"} {
		link(t, busy, filepath.Join(bin, name))
	}
	t.Setenv("PATH", bin)
	path := filepath.Join(bin, "sample")
	if err = os.WriteFile(path, []byte("OK\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"sh", "-c", "echo OK"}, {"env", "sh", "-c", "echo OK"}, {"grep", "OK", path}} {
		if got := runAlias(t, cmd...); got != "OK" {
			t.Fatal(got)
		}
	}
}
func TestPythonVenv(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if err = exec.Command(py, "-c", "import venv").Run(); err != nil {
		t.Skip("venv unavailable")
	}
	dir := t.TempDir()
	if b, err := exec.Command(py, "-m", "venv", "--symlinks", "--without-pip", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	bin := filepath.Join(dir, "bin")
	t.Setenv("PATH", bin)
	for _, name := range []string{"python", filepath.Join(bin, "python")} {
		if got := runAlias(t, name, "-c", "import sys; print(sys.prefix)"); got != dir {
			t.Errorf("%s: expected venv, got %s", name, got)
		}
	}
}
