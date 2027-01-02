package hostapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DonYum/shushkey/store/local"
	"github.com/DonYum/shushkey/token"
	"github.com/DonYum/shushkey/vault"
)

func TestHostFlow(t *testing.T) {
	ctx := t.Context()
	key := bytes.Repeat([]byte{1}, 32)
	store, err := local.Open(t.TempDir()+"/db", key)
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := vault.NewAESGCMSealer(key)
	v := &vault.Vault{Store: store, Sealer: seal}
	auth := func(r *http.Request, s string) (vault.Actor, error) {
		if r.Header.Get("Authorization") != "Bearer demo-user" {
			return vault.Actor{}, vault.ErrForbidden
		}
		return vault.Actor{Type: "human", ID: "u", WorkspaceID: "w", ScopeID: s}, nil
	}
	signing := bytes.Repeat([]byte{2}, 32)
	server := httptest.NewServer(NewHandler(v, signing, auth))
	defer server.Close()
	client := func(scope, agent, run string) Client {
		now := time.Now().Unix()
		cap, err := token.Sign(signing, token.Claims{WorkspaceID: "w", ScopeID: scope, AgentID: agent, RunID: run, IssuedAt: now, ExpiresAt: now + 600})
		if err != nil {
			t.Fatal(err)
		}
		return Client{BaseURL: server.URL, ScopeID: scope, Capability: cap, HumanToken: "demo-user"}
	}
	c := client("s", "a", "r")
	req := CreateRequest{Grant: vault.Grant{Kind: vault.KindPassword, TargetAgentID: "a", RunID: "r", AllowedOrigins: []string{"https://example.com"}}, Value: []byte("synthetic-data")}
	expect := func(t *testing.T, err error, want int) {
		t.Helper()
		var e *Error
		if !errors.As(err, &e) || e.Status != want {
			t.Fatalf("got %v, want %d", err, want)
		}
	}
	bad := c
	bad.HumanToken = c.Capability
	_, err = bad.Create(ctx, req)
	expect(t, err, 403)
	for _, h := range []string{"T1", "T2"} {
		x, err := c.Create(ctx, req)
		if err != nil || x.Handle != h || x.Summary == "" {
			t.Fatal(x, err)
		}
		for range 2 {
			result, err := c.Resolve(ctx, h, "https://example.com")
			if err != nil || !bytes.Equal(result.Value, req.Value) {
				t.Fatal(err)
			}
		}
	}
	bad = c
	bad.ScopeID = "other"
	label := c
	label.Capability = "T1"
	for name, b := range map[string]Client{"agent": client("s", "other", "r"), "scope": client("other", "a", "r"), "run": client("s", "a", "other"), "request_scope": bad, "handle_as_token": label} {
		t.Run(name, func(t *testing.T) { _, err := b.Resolve(ctx, "T1", ""); expect(t, err, 403) })
	}
	_, err = c.Resolve(ctx, "T1", "https://example.com.invalid")
	expect(t, err, 403)
	r, _ := http.NewRequest("POST", server.URL+"/v1/secrets/T1/resolve", nil)
	r.Header.Set("Authorization", "Bearer "+c.Capability)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal(res.StatusCode)
	}
	_, err = c.Resolve(ctx, "T1", "")
	expect(t, err, 403)
	if err = c.Revoke(ctx, "T1"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Resolve(ctx, "T1", "")
	expect(t, err, 410)
	log, err := c.Audit(ctx, "T1")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(log)
	if bytes.Contains(data, req.Value) || strings.Contains(string(data), "ciphertext") || strings.Contains(string(data), c.Capability) {
		t.Fatal("audit leaked data")
	}
	if len(log) != 12 || log[9].DenyReason != vault.ErrOrigin.Error() || log[len(log)-1].DenyReason != "secret_revoked" {
		t.Fatal(string(data))
	}
}

func TestSigningKeyRotation(t *testing.T) {
	ctx := t.Context()
	key := bytes.Repeat([]byte{1}, 32)
	store, err := local.Open(t.TempDir()+"/db", key)
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := vault.NewAESGCMSealer(key)
	v := &vault.Vault{Store: store, Sealer: seal}
	auth := func(r *http.Request, s string) (vault.Actor, error) {
		return vault.Actor{Type: "human", ID: "u", WorkspaceID: "w", ScopeID: s}, nil
	}
	oldSigning := bytes.Repeat([]byte{2}, 32)
	newSigning := bytes.Repeat([]byte{3}, 32)
	unknownSigning := bytes.Repeat([]byte{4}, 32)
	srv := httptest.NewServer(NewHandlerWithOptions(v, newSigning, auth, HandlerOptions{
		PreviousSigningKeys: [][]byte{oldSigning},
	}))
	defer srv.Close()
	now := time.Now().Unix()
	sign := func(k []byte) string {
		tok, err := token.Sign(k, token.Claims{WorkspaceID: "w", ScopeID: "s", AgentID: "a", RunID: "r", IssuedAt: now, ExpiresAt: now + 600})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	c := Client{BaseURL: srv.URL, ScopeID: "s", HumanToken: "u", Capability: sign(newSigning)}
	if _, err := c.Create(ctx, CreateRequest{Grant: vault.Grant{Kind: vault.KindAPIKey, TargetAgentID: "a"}, Value: []byte("rot-val")}); err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"new": sign(newSigning), "previous": sign(oldSigning)} {
		t.Run(name, func(t *testing.T) {
			rc := c
			rc.Capability = tok
			got, err := rc.Resolve(ctx, "T1", "")
			if err != nil || string(got.Value) != "rot-val" {
				t.Fatalf("%s: got=%q err=%v", name, string(got.Value), err)
			}
		})
	}
	bad := c
	bad.Capability = sign(unknownSigning)
	var e *Error
	if _, err := bad.Resolve(ctx, "T1", ""); !errors.As(err, &e) || e.Status != 403 {
		t.Fatalf("unknown key: got %v, want 403", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientAllowInsecureHTTP(t *testing.T) {
	ctx := t.Context()
	stub := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"value":"c2VjcmV0","kind":"api_key"}`
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})}
	base := Client{BaseURL: "http://192.0.2.10:3180", ScopeID: "s", Capability: "skt1.a.b", HTTP: stub}
	if _, err := base.Resolve(ctx, "T1", ""); err == nil {
		t.Fatal("non-loopback HTTP should be rejected by default")
	}
	allowed := base
	allowed.AllowInsecureHTTP = true
	got, err := allowed.Resolve(ctx, "T1", "")
	if err != nil || string(got.Value) != "secret" {
		t.Fatalf("AllowInsecureHTTP=true: got=%q err=%v", string(got.Value), err)
	}
	for _, badURL := range []string{"ftp://192.0.2.10:3180", "http://user@192.0.2.10:3180", "http://192.0.2.10:3180?x=1", "http://192.0.2.10:3180#frag"} {
		bad := allowed
		bad.BaseURL = badURL
		if _, err := bad.Resolve(ctx, "T1", ""); err == nil {
			t.Fatalf("expected error for %q", badURL)
		}
	}
}
