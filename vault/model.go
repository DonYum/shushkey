// Package vault manages temporary grants. Callers must obtain actors from
// trusted authentication middleware, never from a request body.
package vault

import (
	"context"
	"errors"
	"time"
)

type Kind string

const (
	KindPassword     Kind = "password"
	KindAPIKey       Kind = "api_key"
	KindEnv          Kind = "env"
	KindCookie       Kind = "cookie"
	KindStorageState Kind = "storage_state"
	KindTOTP         Kind = "totp"
	KindSSHKey       Kind = "ssh_key"
	KindGeneric      Kind = "generic"
)

type Status string

const (
	StatusActive   Status = "active"
	StatusConsumed Status = "consumed"
	StatusRevoked  Status = "revoked"
	StatusExpired  Status = "expired"
	// StatusPurged is retained for compatibility with historical records;
	// Vault.Purge preserves terminal status (revoked/expired/consumed) and
	// marks ciphertext erasure via Secret.PurgedAt.
	StatusPurged Status = "purged"
)
const MaxTTL = 24 * time.Hour

var (
	ErrInvalid   = errors.New("invalid_request")
	ErrForbidden = errors.New("forbidden")
	ErrScope     = errors.New("scope_mismatch")
	ErrAgent     = errors.New("scope_agent_mismatch")
	ErrRun       = errors.New("scope_run_mismatch")
	ErrOrigin    = errors.New("origin_not_allowed")
	ErrExpired   = errors.New("secret_expired")
	ErrConsumed  = errors.New("secret_consumed")
	ErrRevoked   = errors.New("secret_revoked")
	ErrPurged    = errors.New("secret_purged")
	ErrIntegrity = errors.New("integrity_failure")
)

type Actor struct {
	Type        string
	ID          string
	WorkspaceID string
	ScopeID     string
	RunID       string
	Admin       bool
}
type Grant struct {
	ScopeID        string    `json:"scope_id"`
	Kind           Kind      `json:"kind"`
	Label          string    `json:"label,omitempty"`
	TargetAgentID  string    `json:"target_agent_id"`
	RunID          string    `json:"run_id,omitempty"`
	AllowedOrigins []string  `json:"allowed_origins,omitempty"`
	SingleUse      bool      `json:"single_use"`
	MaxReads       int       `json:"max_reads"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type Secret struct {
	Grant
	ID              string     `json:"id"`
	WorkspaceID     string     `json:"workspace_id"`
	Handle          string     `json:"handle"`
	Ciphertext      []byte     `json:"-"`
	Status          Status     `json:"status"`
	CreatedByUserID string     `json:"created_by_user_id"`
	ReadCount       int        `json:"read_count"`
	CreatedAt       time.Time  `json:"created_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
	PurgedAt        *time.Time `json:"purged_at,omitempty"`
}

func (s Secret) AAD() []byte {
	return []byte("shushkey:v1|" + s.WorkspaceID + "|" + s.ScopeID + "|" + s.ID + "|" + s.Handle)
}

type Event struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	ScopeID     string    `json:"scope_id"`
	SecretID    string    `json:"secret_id"`
	Handle      string    `json:"handle"`
	Action      string    `json:"action"`
	ActorType   string    `json:"actor_type"`
	ActorID     string    `json:"actor_id"`
	RunID       string    `json:"run_id,omitempty"`
	DenyReason  string    `json:"deny_reason,omitempty"`
	ClientMeta  string    `json:"client_meta,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Auditor appends value-only events and returns independent snapshots.
type Auditor interface {
	Append(Event) error
	Events() ([]Event, error)
}

// Tx addresses one (workspace, scope). Get returns a private copy.
type Tx interface {
	Auditor
	NextHandle() (string, error)
	Get(handle string) (Secret, bool, error)
	Put(Secret) error
}

// Store serializes transactions and rolls back on callback errors.
type Store interface {
	Update(ctx context.Context, workspace, scope string, fn func(Tx) error) error
}
type Vault struct {
	Store  Store
	Sealer Sealer
	Now    func() time.Time
}
