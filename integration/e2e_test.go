//go:build unix

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/DonYum/shushkey/hostapi"
	"github.com/DonYum/shushkey/store/local"
	"github.com/DonYum/shushkey/token"
	"github.com/DonYum/shushkey/vault"
)

const (
	first  = "fixture-one"
	second = "???<&\"Ab/x"
)

type fixture struct {
	t     *testing.T
	human hostapi.Client
	key   []byte
	store vault.Store
}

func newHost(t *testing.T) *fixture {
	master, sign := make([]byte, 32), make([]byte, 32)
	rand.Read(master)
	rand.Read(sign)
	db, err := local.Open(filepath.Join(t.TempDir(), "db"), master)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := vault.NewAESGCMSealer(master)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(r *http.Request, scope string) (vault.Actor, error) {
		if r.Header.Get("Authorization") != "Bearer fixture-operator" {
			return vault.Actor{}, vault.ErrForbidden
		}
		return vault.Actor{Type: "human", ID: "operator", WorkspaceID: "w", ScopeID: scope}, nil
	}
	server := httptest.NewServer(hostapi.NewHandler(&vault.Vault{Store: db, Sealer: seal}, sign, auth))
	t.Cleanup(server.Close)
	f := &fixture{t, hostapi.Client{BaseURL: server.URL, HumanToken: "fixture-operator", ScopeID: "task"}, sign, db}
	f.grant(first, "T1")
	return f
}

func (f *fixture) grant(value, want string) {
	f.t.Helper()
	x, err := f.human.Create(f.t.Context(), hostapi.CreateRequest{Grant: vault.Grant{TargetAgentID: "worker", RunID: "run", Kind: vault.KindPassword}, Value: []byte(value)})
	if err != nil || x.Handle != want {
		f.t.Fatalf("create %s: %v", want, err)
	}
}

func (f *fixture) agent(id, scope string) hostapi.Client {
	now := time.Now().Unix()
	cap, err := token.Sign(f.key, token.Claims{WorkspaceID: "w", ScopeID: scope, AgentID: id, RunID: "run", IssuedAt: now, ExpiresAt: now + 600})
	if err != nil {
		f.t.Fatal(err)
	}
	return hostapi.Client{BaseURL: f.human.BaseURL, ScopeID: scope, Capability: cap}
}

func (f *fixture) env() []string {
	c := f.agent("worker", "task")
	return []string{"SHUSHKEY_HOST_URL=" + c.BaseURL, "SHUSHKEY_SCOPE_ID=" + c.ScopeID, "SHUSHKEY_CAPABILITY_TOKEN=" + c.Capability, "SHUSHKEY_EXTRA=fixture", "PATH=/usr/bin:/bin"}
}

func build(t *testing.T) string {
	bin := filepath.Join(t.TempDir(), "shushkey")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../cmd/shushkey").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	return bin
}

// The shell is the long-lived agent. Its stdin receives only a new handle.
func TestMidRunGrant(t *testing.T) {
	f := newHost(t)
	bin := build(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-ec", `
		"$1" exec --map KEY=T1 -- /bin/sh -ec 'test "$KEY" = fixture-one'
		echo ready
		read -r handle
		"$1" exec --map "KEY=$handle" -- "$2"
	`, "agent", bin, os.Args[0])
	cmd.Env = append(f.env(), "INTEGRATION_ENCODING_CHILD=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			in.Close()
			cancel()
			cmd.Wait()
		}
	}()
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatal("agent failed to use T1", err)
	}
	f.grant(second, "T2")
	if _, err = io.WriteString(in, "T2\n"); err != nil {
		t.Fatal(err)
	}
	in.Close()
	stdout, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("[REDACTED]\n", 11)
	if string(stdout) != want || stderr.String() != want {
		t.Fatal("expected exactly eleven masks on each stream")
	}
}

// Run the encoder without the test harness adding its own output to the streams.
func TestMain(m *testing.M) {
	if os.Getenv("INTEGRATION_ENCODING_CHILD") != "1" {
		os.Exit(m.Run())
	}
	raw := os.Getenv("KEY")
	if raw != second {
		os.Exit(2)
	}
	b := []byte(raw)
	js, _ := json.Marshal(raw)
	var u strings.Builder
	for _, r := range utf16.Encode([]rune(raw)) {
		fmt.Fprintf(&u, "\\u%04x", r)
	}
	q := url.QueryEscape(raw)
	for _, s := range []string{raw, base64.StdEncoding.EncodeToString(b), base64.URLEncoding.EncodeToString(b),
		base32.StdEncoding.EncodeToString(b), hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
		q, url.QueryEscape(q), string(js[1 : len(js)-1]), html.EscapeString(raw), u.String()} {
		for _, stream := range []*os.File{os.Stdout, os.Stderr} {
			io.WriteString(stream, s[:len(s)/2])
			fmt.Fprintln(stream, s[len(s)/2:])
		}
	}
	os.Exit(0)
}

func TestIsolationAndRevocation(t *testing.T) {
	f := newHost(t)
	ctx := t.Context()
	var ciphertext []byte
	err := f.store.Update(ctx, "w", "task", func(tx vault.Tx) error {
		s, _, err := tx.Get("T1")
		ciphertext = bytes.Clone(s.Ciphertext)
		return err
	})
	if err != nil || len(ciphertext) == 0 {
		t.Fatal("missing ciphertext", err)
	}
	worker, other, scope := f.agent("worker", "task"), f.agent("other", "task"), f.agent("worker", "elsewhere")
	deny := func(c hostapi.Client, status int, reason error) {
		t.Helper()
		x, err := c.Resolve(ctx, "T1", "")
		var e *hostapi.Error
		if len(x.Value) != 0 || !errors.As(err, &e) || e.Status != status || e.Code != reason.Error() {
			t.Fatalf("want %d %s, got %v", status, reason, err)
		}
	}
	deny(other, 403, vault.ErrAgent)
	deny(scope, 403, vault.ErrScope)
	if err = f.human.Revoke(ctx, "T1"); err != nil {
		t.Fatal(err)
	}
	deny(worker, 410, vault.ErrRevoked)

	// Check the wire body too. Decoding into Event alone would drop unexpected fields.
	audit := func(scopeID string, actions string) []vault.Event {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", f.human.BaseURL+"/v1/secrets/T1/audit?scope_id="+scopeID, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+f.human.HumanToken)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 {
			t.Fatal("audit failed", err)
		}
		for _, s := range []string{first, base64.StdEncoding.EncodeToString([]byte(first)), string(ciphertext), base64.StdEncoding.EncodeToString(ciphertext), hex.EncodeToString(ciphertext), f.human.HumanToken, worker.Capability, other.Capability, scope.Capability} {
			if bytes.Contains(body, []byte(s)) {
				t.Fatal("sensitive data in audit response")
			}
		}
		var events []vault.Event
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		if err = d.Decode(&events); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range events {
			if e.WorkspaceID != "w" || e.ScopeID != scopeID || e.Handle != "T1" || e.ID == "" || e.CreatedAt.IsZero() {
				t.Fatal("incomplete audit event")
			}
			if e.Action == "resolve_denied" && (e.ActorType != "agent" || e.RunID != "run") {
				t.Fatal("missing actor or run")
			}
			got = append(got, e.Action)
		}
		if strings.Join(got, " ") != actions {
			t.Fatal("unexpected audit sequence")
		}
		return events
	}
	main := audit("task", "create grant resolve_denied revoke resolve_denied")
	cross := audit("elsewhere", "resolve_denied")
	if main[2].ActorID != "other" || main[2].DenyReason != vault.ErrAgent.Error() || main[4].ActorID != "worker" || main[4].DenyReason != vault.ErrRevoked.Error() || cross[0].ActorID != "worker" || cross[0].DenyReason != vault.ErrScope.Error() {
		t.Fatal("denial attribution mismatch")
	}
}

func TestSecretsBridge(t *testing.T) {
	f := newHost(t)
	f.grant(second, "T2")
	bin := build(t)
	for _, mode := range []string{"exit", "SIGTERM"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			// Pad after the path to flush the streaming masker's lookahead before waiting.
			cmd := exec.CommandContext(ctx, bin, "exec", "--map", "A=T1", "--map", "B=T2", "--dotenv-flag=--secrets", "--", "/bin/sh", "-ec", `
				test "$#" = 2 && test "$1" = --secrets || exit 2
				if env | grep -qi '^SHUSHKEY_'; then exit 3; fi
				test -z "${A+x}${B+x}"
				printf '%s\n%256s' "$2" ' '
				read -r finish
			`, "helper")
			cmd.Env = f.env()
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					in.Close()
					cmd.Process.Signal(syscall.SIGTERM)
					cmd.Wait()
				}
			}()
			r := bufio.NewReader(out)
			line, err := r.ReadString('\n')
			if err != nil {
				t.Fatal("helper failed to validate flag or environment", err)
			}
			path := strings.TrimSuffix(line, "\n")
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			stat, err := file.Stat()
			if err != nil || stat.Mode().Perm() != 0600 {
				t.Fatal("expected mode 0600", err)
			}
			data, err := io.ReadAll(file)
			if err != nil || string(data) != "A='"+first+"'\nB='"+second+"'\n" {
				t.Fatal("unexpected dotenv contents")
			}
			if mode == "SIGTERM" {
				err = cmd.Process.Signal(syscall.SIGTERM)
			} else {
				_, err = io.WriteString(in, "finish\n")
			}
			if err != nil {
				t.Fatal(err)
			}
			// Keep stdin open so EOF cannot simulate signal handling.
			if _, err = io.Copy(io.Discard, r); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			if ctx.Err() != nil || mode == "exit" && err != nil || mode == "SIGTERM" && cmd.ProcessState.ExitCode() != 1 {
				t.Fatal("unexpected exit", err)
			}
			if _, err = os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("dotenv still present")
			}
			after := make([]byte, len(data))
			if _, err = file.ReadAt(after, 0); err != nil || !bytes.Equal(after, make([]byte, len(data))) {
				t.Fatal("original file was not zeroed before unlink")
			}
		})
	}
}
