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
