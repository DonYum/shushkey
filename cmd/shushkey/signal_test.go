//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/DonYum/shushkey/runner"
	"os/signal"
)

func TestSignalCleanup(t *testing.T) {
	if os.Getenv("SHUSHKEY_TEST_CHILD") == "yes" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		err := runner.Run(ctx, runner.Options{
			Args:  []string{"/bin/sh", "-c", `echo "$CRED"; printf '%0200d' 0; exec sleep 30`},
			Files: map[string][]byte{"CRED": []byte("demo-value")}, Stdout: os.Stdout,
		})
		if ctx.Err() == nil || err == nil {
			t.Fatal("missing cancellation")
		}
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSignalCleanup$")
	child.Env = append(os.Environ(), "SHUSHKEY_TEST_CHILD=yes")
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	path, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	path = path[:len(path)-1]
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = child.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file left behind")
	}
	data, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(data, make([]byte, len("demo-value"))) {
		t.Fatal("file not cleared")
	}
}
