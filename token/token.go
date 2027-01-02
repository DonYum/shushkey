// Package token authenticates a host-issued run capability.
package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrInvalid = errors.New("invalid capability")

type Claims struct {
	Version     int    `json:"v"`
	WorkspaceID string `json:"wid"`
	ScopeID     string `json:"sid"`
	AgentID     string `json:"aid"`
	RunID       string `json:"rid"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
	ID          string `json:"jti"`
}

func (c Claims) valid() bool {
	for _, s := range []string{c.WorkspaceID, c.ScopeID, c.AgentID, c.RunID, c.ID} {
		if strings.TrimSpace(s) == "" || strings.ContainsAny(s, "|\x00") {
			return false
		}
	}
	return c.Version == 1 && c.IssuedAt > 0 && c.IssuedAt < c.ExpiresAt
}

var enc = base64.RawURLEncoding.Strict()

func mac(key []byte, body string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(body))
	return h.Sum(nil)
}

// Sign covers the version prefix and the unpadded payload, separated by a dot.
func Sign(key []byte, c Claims) (string, error) {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.ID == "" {
		c.ID = rand.Text()
	}
	if len(key) < 32 || !c.valid() {
		return "", ErrInvalid
	}
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	body := "skt1." + enc.EncodeToString(data)
	if len(body) > 8192 {
		return "", ErrInvalid
	}
	return body + "." + enc.EncodeToString(mac(key, body)), nil
}
func Verify(key []byte, raw string, now time.Time) (Claims, error) {
	return VerifyAny([][]byte{key}, raw, now)
}

// VerifyAny verifies raw against keys in order so hosts can rotate signing keys
// without invalidating in-flight tokens before their exp.
func VerifyAny(keys [][]byte, raw string, now time.Time) (Claims, error) {
	if len(keys) == 0 || len(raw) > 8240 || strings.ContainsAny(raw, "\r\n") {
		return Claims{}, ErrInvalid
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] != "skt1" {
		return Claims{}, ErrInvalid
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrInvalid
	}
	body := "skt1." + parts[1]
	matched := false
	for _, key := range keys {
		if len(key) < 32 {
			continue
		}
		if hmac.Equal(sig, mac(key, body)) {
			matched = true
			break
		}
	}
	if !matched {
		return Claims{}, ErrInvalid
	}
	data, err := enc.DecodeString(parts[1])
	var c Claims
	if err != nil || json.Unmarshal(data, &c) != nil || !c.valid() || now.Unix() < c.IssuedAt || now.Unix() >= c.ExpiresAt {
		return Claims{}, ErrInvalid
	}
	return c, nil
}
