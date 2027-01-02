package vault_test

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DonYum/shushkey/store/local"
	"github.com/DonYum/shushkey/vault"
)

func TestAAD(t *testing.T) {
	s, err := vault.NewAESGCMSealer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	secret := vault.Secret{WorkspaceID: "w", Grant: vault.Grant{ScopeID: "s"}, ID: "i", Handle: "T1"}
	aad := secret.AAD()
	if string(aad) != "shushkey:v1|w|s|i|T1" {
		t.Fatal(string(aad))
	}
	ciphertext, _ := s.Seal([]byte("sample"), aad)
	for i := range aad {
		other := bytes.Clone(aad)
		other[i] ^= 1
		if _, err := s.Open(ciphertext, other); err == nil {
			t.Fatal(i)
		}
	}
	ciphertext[0] ^= 1
	if _, err := s.Open(ciphertext, aad); err == nil {
		t.Fatal("nonce tamper")
	}
}
func TestLifecycle(t *testing.T) {
	ctx := t.Context()
	key := make([]byte, 32)
	dir := t.TempDir() + "/store"
	store, err := local.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	seal, _ := vault.NewAESGCMSealer(key)
	now := time.Unix(1000, 0)
	v := vault.Vault{Store: store, Sealer: seal, Now: func() time.Time { return now }}
	human := vault.Actor{Type: "human", ID: "user", WorkspaceID: "w", ScopeID: "s"}
	agent := vault.Actor{Type: "agent", ID: "agent", WorkspaceID: "w", ScopeID: "s", RunID: "r"}
	g := vault.Grant{ScopeID: "s", Kind: vault.KindAPIKey, TargetAgentID: "agent", ExpiresAt: now.Add(24*time.Hour + 1)}
	value := []byte("test-value")
	if _, err = v.Create(ctx, human, g, value); err != vault.ErrInvalid {
		t.Fatal(err)
	}
	g.ExpiresAt = now.Add(24 * time.Hour)
	if _, err = v.Create(ctx, agent, g, value); err != vault.ErrForbidden {
		t.Fatal(err)
	}
	check := func(h string, status vault.Status) {
		t.Helper()
		if err := store.Update(ctx, "w", "s", func(tx vault.Tx) error {
			s, ok, err := tx.Get(h)
			if !ok || s.Status != status || len(s.Ciphertext) != 0 {
				t.Fatal("incorrect state", h, s.Status)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i, h := range []string{"T1", "T2", "T3", "T4"} {
		g.SingleUse = i == 0
		g.MaxReads = 2
		s, err := v.Create(ctx, human, g, value)
		if err != nil || s.Handle != h || s.Ciphertext != nil {
			t.Fatal(h, err)
		}
	}
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func(ctx context.Context) {
			defer wg.Done()
			db, e := local.Open(dir, key)
			if e != nil {
				t.Error(e)
				return
			}
			copy := v
			copy.Store = db
			x, e := copy.Resolve(ctx, agent, "T1", "")
			if e == nil && bytes.Equal(x.Plaintext, value) {
				successes.Add(1)
			} else if e != vault.ErrConsumed {
				t.Error(e)
			}
		}(ctx)
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal(successes.Load())
	}
	check("T1", vault.StatusConsumed)
	for range 2 {
		if _, err = v.Resolve(ctx, agent, "T2", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = v.Resolve(ctx, agent, "T2", ""); err != vault.ErrConsumed {
		t.Fatal(err)
	}
	check("T2", vault.StatusConsumed)
	other := human
	other.ID = "other"
	if err = v.Revoke(ctx, other, "T3"); err != vault.ErrForbidden {
		t.Fatal(err)
	}
	other.Admin = true
	if err = v.Revoke(ctx, other, "T3"); err != nil {
		t.Fatal(err)
	}
	check("T3", vault.StatusRevoked)
	if err = v.Purge(ctx, "w", "s", "T3"); err != nil {
		t.Fatal(err)
	}
	// Purge preserves terminal status (revoked) and records PurgedAt.
	check("T3", vault.StatusRevoked)
	if err := store.Update(ctx, "w", "s", func(tx vault.Tx) error {
		s, ok, err := tx.Get("T3")
		if err != nil || !ok || s.PurgedAt == nil {
			t.Fatalf("expected PurgedAt on T3, got ok=%v purgedAt=%v err=%v", ok, s.PurgedAt, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = v.Purge(ctx, "w", "s", "T3"); err != nil {
		t.Fatal(err)
	}
	if err = v.Expire(ctx, "w", "s", "T4"); err != vault.ErrInvalid {
		t.Fatal(err)
	}
	now = g.ExpiresAt
	if _, err = v.Resolve(ctx, agent, "T4", ""); err != vault.ErrExpired {
		t.Fatal(err)
	}
	check("T4", vault.StatusExpired)
}

func TestOriginRequiredOnlyForRestrictedGrant(t *testing.T) {
	key := make([]byte, 32)
	store, err := local.Open(t.TempDir()+"/store", key)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := vault.NewAESGCMSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	v := vault.Vault{Store: store, Sealer: seal}
	human := vault.Actor{Type: "human", ID: "user", WorkspaceID: "w", ScopeID: "s"}
	agent := vault.Actor{Type: "agent", ID: "agent", WorkspaceID: "w", ScopeID: "s", RunID: "r"}
	const origin = "https://example.com"
	for _, allowed := range [][]string{nil, {origin}, {"", origin}} {
		g := vault.Grant{ScopeID: "s", Kind: vault.KindGeneric, TargetAgentID: "agent", AllowedOrigins: allowed, SingleUse: true}
		s, err := v.Create(t.Context(), human, g, []byte("fixture"))
		if err != nil {
			t.Fatal(err)
		}
		request := ""
		if len(allowed) > 0 {
			if x, err := v.Resolve(t.Context(), agent, s.Handle, ""); err != vault.ErrOrigin || len(x.Plaintext) != 0 {
				t.Fatalf("missing origin for %q: %v", allowed, err)
			}
			request = origin
		}
		if _, err = v.Resolve(t.Context(), agent, s.Handle, request); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPurgePreservesTerminalStatusAndExpiresDueActive(t *testing.T) {
	ctx := t.Context()
	key := make([]byte, 32)
	store, err := local.Open(t.TempDir()+"/store", key)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := vault.NewAESGCMSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(2000, 0).UTC()
	v := vault.Vault{Store: store, Sealer: seal, Now: func() time.Time { return now }}
	human := vault.Actor{Type: "human", ID: "user", WorkspaceID: "w", ScopeID: "s"}
	agent := vault.Actor{Type: "agent", ID: "agent", WorkspaceID: "w", ScopeID: "s", RunID: "r"}
	g := vault.Grant{ScopeID: "s", Kind: vault.KindAPIKey, TargetAgentID: "agent", ExpiresAt: now.Add(time.Hour), SingleUse: true}

	// T1: consumed -> Purge preserves consumed and sets PurgedAt.
	if _, err = v.Create(ctx, human, g, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Resolve(ctx, agent, "T1", ""); err != nil {
		t.Fatal(err)
	}
	if err = v.Purge(ctx, "w", "s", "T1"); err != nil {
		t.Fatal(err)
	}
	// T2: active, not yet expired -> Purge rejected; once past ExpiresAt -> transitions to expired + PurgedAt.
	if _, err = v.Create(ctx, human, g, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if err = v.Purge(ctx, "w", "s", "T2"); err != vault.ErrInvalid {
		t.Fatalf("active unexpired purge: got %v, want ErrInvalid", err)
	}
	now = g.ExpiresAt
	if err = v.Purge(ctx, "w", "s", "T2"); err != nil {
		t.Fatal(err)
	}
	// Idempotent second purge on T2 should not emit a duplicate purge event.
	if err = v.Purge(ctx, "w", "s", "T2"); err != nil {
		t.Fatal(err)
	}
	if err = store.Update(ctx, "w", "s", func(tx vault.Tx) error {
		for handle, want := range map[string]vault.Status{"T1": vault.StatusConsumed, "T2": vault.StatusExpired} {
			s, ok, err := tx.Get(handle)
			if err != nil || !ok || s.Status != want || len(s.Ciphertext) != 0 || s.PurgedAt == nil {
				t.Fatalf("%s: status=%v ct=%d purgedAt=%v err=%v", handle, s.Status, len(s.Ciphertext), s.PurgedAt, err)
			}
		}
		events, err := tx.Events()
		if err != nil {
			return err
		}
		var t2Actions []string
		for _, e := range events {
			if e.Handle == "T2" {
				t2Actions = append(t2Actions, e.Action)
			}
		}
		if len(t2Actions) != 4 || t2Actions[2] != "expire" || t2Actions[3] != "purge" {
			t.Fatalf("unexpected T2 actions: %v", t2Actions)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
