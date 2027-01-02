// Package hostapi implements the four JSON endpoints. Plaintext is encoded
// as standard base64 in "value" so binary credentials round-trip unchanged.
// Terminate TLS at the host and authenticate human sessions independently.
package hostapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/DonYum/shushkey/token"
	"github.com/DonYum/shushkey/vault"
)

type CreateRequest struct {
	vault.Grant
	Value []byte `json:"value"`
}
type Created struct {
	Handle    string    `json:"handle"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expires_at"`
}
type Resolved struct {
	Value          []byte     `json:"value"`
	Kind           vault.Kind `json:"kind"`
	AllowedOrigins []string   `json:"allowed_origins,omitempty"`
}
type resolveRequest struct {
	ScopeID string `json:"scope_id,omitempty"`
	Origin  string `json:"origin,omitempty"`
}
type Error struct {
	Status int    `json:"-"`
	Code   string `json:"error"`
}

func (e *Error) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Code) }

var handleRE = regexp.MustCompile(`^T[1-9][0-9]{0,19}$`)

const MaxValue = 1 << 20

// HumanAuth must verify the session and membership in the requested scope.
// Requests for revoke and audit pass scope_id in the query string.
type HumanAuth func(r *http.Request, scope string) (vault.Actor, error)

// HandlerOptions configures optional host handler behavior.
type HandlerOptions struct {
	// PreviousSigningKeys are accepted when verifying capability tokens during
	// signing key rotation. Tokens signed by a previous key remain valid until
	// their own ExpiresAt.
	PreviousSigningKeys [][]byte
}

type server struct {
	v    *vault.Vault
	keys [][]byte
	auth HumanAuth
}

func NewHandler(v *vault.Vault, key []byte, auth HumanAuth) http.Handler {
	return NewHandlerWithOptions(v, key, auth, HandlerOptions{})
}

func NewHandlerWithOptions(v *vault.Vault, key []byte, auth HumanAuth, opts HandlerOptions) http.Handler {
	keys := make([][]byte, 0, 1+len(opts.PreviousSigningKeys))
	keys = append(keys, append([]byte(nil), key...))
	for _, prev := range opts.PreviousSigningKeys {
		if len(prev) > 0 {
			keys = append(keys, append([]byte(nil), prev...))
		}
	}
	s := server{v, keys, auth}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/secrets", s.create)
	mux.HandleFunc("POST /v1/secrets/{handle}/resolve", s.resolve)
	mux.HandleFunc("POST /v1/secrets/{handle}/revoke", s.manage)
	mux.HandleFunc("GET /v1/secrets/{handle}/audit", s.manage)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		mux.ServeHTTP(w, r)
	})
}
func respond(w http.ResponseWriter, status int, v any) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, err error) {
	status := http.StatusForbidden
	switch err {
	case vault.ErrInvalid:
		status = 400
	case vault.ErrForbidden, vault.ErrScope, vault.ErrAgent, vault.ErrRun, vault.ErrOrigin:
	case vault.ErrExpired, vault.ErrConsumed, vault.ErrRevoked, vault.ErrPurged:
		status = 410
	default:
		status = 500
		err = errors.New("internal_error")
	}
	respond(w, status, Error{status, err.Error()})
}
func decode(r *http.Request, x any, optional bool) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err := d.Decode(x)
	if err == io.EOF && optional {
		return true
	}
	return err == nil && d.Decode(new(any)) == io.EOF
}
func (s server) human(r *http.Request, scope string) (vault.Actor, bool) {
	if s.auth == nil || strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Authorization"))), "bearer skt1.") {
		return vault.Actor{}, false
	}
	a, err := s.auth(r, scope)
	return a, err == nil && a.Type == "human" && a.ScopeID == scope
}
func (s server) create(w http.ResponseWriter, r *http.Request) {
	var req CreateRequest
	if !decode(r, &req, false) || len(req.Value) > MaxValue {
		fail(w, vault.ErrInvalid)
		return
	}
	defer clear(req.Value)
	a, ok := s.human(r, req.ScopeID)
	if !ok {
		fail(w, vault.ErrForbidden)
		return
	}
	secret, err := s.v.Create(r.Context(), a, req.Grant, req.Value)
	if err != nil {
		fail(w, err)
		return
	}
	summary := fmt.Sprintf("Only %s in %s until %s", secret.TargetAgentID, secret.ScopeID, secret.ExpiresAt.Format(time.RFC3339))
	if secret.RunID != "" {
		summary += " (run " + secret.RunID + ")"
	}
	respond(w, 201, Created{secret.Handle, summary, secret.ExpiresAt})
}
func (s server) resolve(w http.ResponseWriter, r *http.Request) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(r.Header.Values("Authorization")) != 1 {
		fail(w, vault.ErrForbidden)
		return
	}
	var req resolveRequest
	h := r.PathValue("handle")
	if !handleRE.MatchString(h) || !decode(r, &req, true) {
		fail(w, vault.ErrInvalid)
		return
	}
	c, err := token.VerifyAny(s.keys, raw, time.Now())
	if err != nil {
		fail(w, vault.ErrForbidden)
		return
	}
	a := vault.Actor{Type: "agent", ID: c.AgentID, WorkspaceID: c.WorkspaceID, ScopeID: c.ScopeID, RunID: c.RunID}
	if req.ScopeID != "" && req.ScopeID != c.ScopeID {
		if err = s.v.DenyScope(r.Context(), a, h); err != nil {
			fail(w, err)
			return
		}
		fail(w, vault.ErrScope)
		return
	}
	v, err := s.v.Resolve(r.Context(), a, h, req.Origin)
	if err != nil {
		fail(w, err)
		return
	}
	defer clear(v.Plaintext)
	respond(w, 200, Resolved{v.Plaintext, v.Kind, v.AllowedOrigins})
}
func (s server) manage(w http.ResponseWriter, r *http.Request) {
	h := r.PathValue("handle")
	if !handleRE.MatchString(h) {
		fail(w, vault.ErrInvalid)
		return
	}
	a, ok := s.human(r, r.URL.Query().Get("scope_id"))
	if !ok {
		fail(w, vault.ErrForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if err := s.v.Revoke(r.Context(), a, h); err != nil {
			fail(w, err)
			return
		}
		w.WriteHeader(204)
		return
	}
	events, err := s.v.Audit(r.Context(), a, h)
	if err != nil {
		fail(w, err)
		return
	}
	respond(w, 200, events)
}
