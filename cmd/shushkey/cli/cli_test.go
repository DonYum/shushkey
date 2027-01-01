package cli_test

import (
	"bytes"
	"context"
	"fmt"
	"github.com/DonYum/shushkey/cmd/shushkey/cli"
	"github.com/spf13/cobra"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEmbed(t *testing.T) {
	root := &cobra.Command{Use: "parent"}
	root.AddCommand(cli.NewRootCmd())
	for _, name := range []string{"exec", "add", "audit", "revoke", "file", "serve", "scan"} {
		sub, _, err := root.Find([]string{"shushkey", name})
		if err != nil || sub.Name() != name {
			t.Fatal(name, err)
		}
	}
}
func TestDemoCLI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX child command")
	}
	dir := t.TempDir()
	capFile := filepath.Join(dir, "run")
	t.Setenv("SHUSHKEY_MASTER_KEY", strings.Repeat("01", 32))
	t.Setenv("SHUSHKEY_SIGNING_KEY", strings.Repeat("02", 32))
	t.Setenv("SHUSHKEY_HUMAN_TOKEN", strings.Repeat("u", 32))
	t.Setenv("SHUSHKEY_SCOPE_ID", "scope")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	srv := cli.NewRootCmd()
	srv.SetArgs([]string{"serve", "--listen", "127.0.0.1:0", "--dir", filepath.Join(dir, "store"), "--cap-file", capFile, "--grant-scope", "scope", "--agent", "a", "--run", "r"})
	addr := make(chan string, 1)
	srv.SetErr(notify(addr))
	done := make(chan error, 1)
	go func() { done <- srv.ExecuteContext(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	select {
	case line := <-addr:
		t.Setenv("SHUSHKEY_HOST_URL", "http://"+strings.TrimSpace(strings.TrimPrefix(line, "Serving on ")))
	case <-ctx.Done():
		t.Fatal("server did not start")
	}
	raw, err := os.ReadFile(capFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHUSHKEY_CAPABILITY_TOKEN", string(raw))
	run := func(args ...string) string {
		t.Helper()
		root := cli.NewRootCmd()
		var b bytes.Buffer
		root.SetIn(strings.NewReader("example-credential"))
		root.SetOut(&b)
		root.SetErr(&b)
		root.SetArgs(args)
		if err := root.ExecuteContext(ctx); err != nil {
			t.Fatal(args, err)
		}
		return strings.TrimSpace(b.String())
	}
	if run("add", "--agent", "a", "--run", "r") != "T1" {
		t.Fatal("add")
	}
	if got := run("exec", "--map", "PASS=T1", "--", "/bin/sh", "-c", `printf %s "$PASS"`); got != "[REDACTED]" {
		t.Fatal(got)
	}
	path := run("file", "--map", "KEY=T1", "--format", "dotenv", "--ttl", "10ms")
	if _, err = os.Stat(path); !os.IsNotExist(err) || path == "" {
		t.Fatal(err)
	}
	run("revoke", "T1")
	if !strings.Contains(run("audit", "T1"), `"action":"revoke"`) {
		t.Fatal("missing revoke")
	}
}

type notify chan string

func (n notify) Write(b []byte) (int, error) { n <- fmt.Sprint(string(b)); return len(b), nil }
