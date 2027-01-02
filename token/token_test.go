package token

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignedClaims(t *testing.T) {
	key := make([]byte, 32)
	c := Claims{WorkspaceID: "w", ScopeID: "s", AgentID: "a", RunID: "r", IssuedAt: 100, ExpiresAt: 200}
	raw, err := Sign(key, c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(key, raw, time.Unix(100, 0))
	if err != nil || got.ID == "" {
		t.Fatal(got, err)
	}
	for _, now := range []int64{99, 200, 201} {
		if _, err = Verify(key, raw, time.Unix(now, 0)); err == nil {
			t.Fatal(now)
		}
	}
	parts := strings.Split(raw, ".")
	for _, field := range []string{"wid", "sid", "aid", "rid", "jti", "v", "iat", "exp"} {
		t.Run(field, func(t *testing.T) {
			p, _ := enc.DecodeString(parts[1])
			var m map[string]any
			json.Unmarshal(p, &m)
			if n, ok := m[field].(float64); ok {
				m[field] = n + 1
			} else {
				m[field] = "other"
			}
			p, _ = json.Marshal(m)
			if _, err := Verify(key, "skt1."+enc.EncodeToString(p)+"."+parts[2], time.Unix(150, 0)); err == nil {
				t.Fatal("tampered token accepted")
			}
		})
	}
	for _, bad := range []string{"T1", raw + "x", raw + "\n", "skt2" + raw[4:]} {
		if _, err = Verify(key, bad, time.Unix(150, 0)); err == nil {
			t.Fatal("bad signature")
		}
	}
}

func TestVerifyAnyKeyRotation(t *testing.T) {
	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	otherKey := make([]byte, 32)
	oldKey[0] = 1
	newKey[0] = 2
	otherKey[0] = 3
	c := Claims{WorkspaceID: "w", ScopeID: "s", AgentID: "a", RunID: "r", IssuedAt: 100, ExpiresAt: 200}
	oldTok, err := Sign(oldKey, c)
	if err != nil {
		t.Fatal(err)
	}
	newTok, err := Sign(newKey, c)
	if err != nil {
		t.Fatal(err)
	}
	otherTok, err := Sign(otherKey, c)
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{newKey, oldKey}
	if _, err := VerifyAny(keys, newTok, time.Unix(150, 0)); err != nil {
		t.Fatalf("new key failed: %v", err)
	}
	if _, err := VerifyAny(keys, oldTok, time.Unix(150, 0)); err != nil {
		t.Fatalf("previous key failed: %v", err)
	}
	if _, err := VerifyAny(keys, oldTok, time.Unix(200, 0)); err == nil {
		t.Fatal("expired previous-key token accepted")
	}
	if _, err := VerifyAny(keys, otherTok, time.Unix(150, 0)); err == nil {
		t.Fatal("unknown key token accepted")
	}
	if _, err := VerifyAny([][]byte{make([]byte, 16)}, oldTok, time.Unix(150, 0)); err == nil {
		t.Fatal("short key accepted")
	}
}
