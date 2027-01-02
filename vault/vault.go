package vault

import (
	"context"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"time"
)

func (v *Vault) now() time.Time {
	if v.Now != nil {
		return v.Now().UTC()
	}
	return time.Now().UTC()
}
func uuid() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
func valid(ids ...string) bool {
	for _, id := range ids {
		if strings.TrimSpace(id) == "" || strings.ContainsAny(id, "|\x00") {
			return false
		}
	}
	return true
}
func (a Actor) human(scope string) bool {
	return a.Type == "human" && valid(a.ID, a.WorkspaceID, scope) && a.ScopeID == scope
}
func (s Secret) log(tx Tx, a Actor, action string, now time.Time, reason error) error {
	e := Event{ID: uuid(), WorkspaceID: s.WorkspaceID, ScopeID: s.ScopeID, SecretID: s.ID, Handle: s.Handle, Action: action, ActorType: a.Type, ActorID: a.ID, RunID: a.RunID, CreatedAt: now}
	if reason != nil {
		e.DenyReason = reason.Error()
	}
	return tx.Append(e)
}
func (v *Vault) Create(ctx context.Context, a Actor, g Grant, value []byte) (Secret, error) {
	if !a.human(g.ScopeID) {
		return Secret{}, ErrForbidden
	}
	switch g.Kind {
	case KindPassword, KindAPIKey, KindEnv, KindCookie, KindStorageState, KindTOTP, KindSSHKey, KindGeneric:
	default:
		return Secret{}, ErrInvalid
	}
	if len(value) == 0 || g.MaxReads < 0 || !valid(g.TargetAgentID) || g.RunID != "" && !valid(g.RunID) {
		return Secret{}, ErrInvalid
	}
	if g.SingleUse {
		g.MaxReads = 1
	}
	g.AllowedOrigins = slices.Clone(g.AllowedOrigins)
	var result Secret
	err := v.Store.Update(ctx, a.WorkspaceID, g.ScopeID, func(tx Tx) error {
		now := v.now()
		if g.ExpiresAt.IsZero() {
			g.ExpiresAt = now.Add(2 * time.Hour)
		}
		if !g.ExpiresAt.After(now) || g.ExpiresAt.After(now.Add(MaxTTL)) {
			return ErrInvalid
		}
		handle, err := tx.NextHandle()
		if err != nil {
			return err
		}
		s := Secret{Grant: g, ID: uuid(), Handle: handle, WorkspaceID: a.WorkspaceID, Status: StatusActive, CreatedAt: now, CreatedByUserID: a.ID}
		s.Ciphertext, err = v.Sealer.Seal(value, s.AAD())
		if err != nil {
			return err
		}
		if err = tx.Put(s); err != nil {
			return err
		}
		if err = s.log(tx, a, "create", now, nil); err != nil {
			return err
		}
		result = s
		result.Ciphertext = nil
		result.AllowedOrigins = slices.Clone(g.AllowedOrigins)
		return s.log(tx, a, "grant", now, nil)
	})
	if err != nil {
		return Secret{}, err
	}
	return result, nil
}
func (s *Secret) erase(state Status) {
	clear(s.Ciphertext)
	s.Ciphertext = nil
	s.Status = state
}
func (s Secret) check(a Actor, origin string) error {
	if s.TargetAgentID != a.ID {
		return ErrAgent
	}
	if s.RunID != "" && s.RunID != a.RunID {
		return ErrRun
	}
	switch s.Status {
	case StatusRevoked:
		return ErrRevoked
	case StatusExpired:
		return ErrExpired
	case StatusConsumed:
		return ErrConsumed
	case StatusPurged:
		return ErrPurged
	case StatusActive:
	default:
		return ErrIntegrity
	}
	if s.MaxReads > 0 && s.ReadCount >= s.MaxReads {
		return ErrConsumed
	}
	if len(s.AllowedOrigins) > 0 && (origin == "" || !slices.Contains(s.AllowedOrigins, origin)) {
		return ErrOrigin
	}
	return nil
}

type Value struct {
	Plaintext      []byte
	Kind           Kind
	AllowedOrigins []string
}

func (v *Vault) Resolve(ctx context.Context, a Actor, handle, origin string) (Value, error) {
	if a.Type != "agent" || !valid(a.WorkspaceID, a.ScopeID, a.ID, a.RunID, handle) {
		return Value{}, ErrForbidden
	}
	var result Value
	var denied error
	err := v.Store.Update(ctx, a.WorkspaceID, a.ScopeID, func(tx Tx) error {
		s, ok, err := tx.Get(handle)
		if err != nil {
			return err
		}
		now := v.now()
		// Commit denial events even when no value is released.
		deny := func(reason error) error { denied = reason; return s.log(tx, a, "resolve_denied", now, reason) }
		if !ok || s.ScopeID != a.ScopeID || s.WorkspaceID != a.WorkspaceID || s.Handle != handle {
			s = Secret{WorkspaceID: a.WorkspaceID, Grant: Grant{ScopeID: a.ScopeID}, Handle: handle}
			return deny(ErrScope)
		}
		if s.Status == StatusActive && !now.Before(s.ExpiresAt) {
			s.erase(StatusExpired)
			if err = tx.Put(s); err != nil {
				return err
			}
			if err = s.log(tx, Actor{Type: "system"}, "expire", now, nil); err != nil {
				return err
			}
		}
		if err = s.check(a, origin); err != nil {
			return deny(err)
		}
		p, err := v.Sealer.Open(s.Ciphertext, s.AAD())
		if err != nil {
			return deny(ErrIntegrity)
		}
		result = Value{p, s.Kind, slices.Clone(s.AllowedOrigins)}
		s.ReadCount++
		if s.SingleUse || s.MaxReads > 0 && s.ReadCount >= s.MaxReads {
			s.erase(StatusConsumed)
		}
		if err = tx.Put(s); err != nil {
			return err
		}
		return s.log(tx, a, "resolve_ok", now, nil)
	})
	if err != nil {
		clear(result.Plaintext)
		return Value{}, err
	}
	return result, denied
}
func (v *Vault) transition(ctx context.Context, a Actor, handle string, to Status) error {
	if !valid(a.WorkspaceID, a.ScopeID, handle) {
		return ErrInvalid
	}
	return v.Store.Update(ctx, a.WorkspaceID, a.ScopeID, func(tx Tx) error {
		s, ok, err := tx.Get(handle)
		if err != nil {
			return err
		}
		if !ok || s.ScopeID != a.ScopeID || s.WorkspaceID != a.WorkspaceID || s.Handle != handle {
			return ErrScope
		}
		now := v.now()
		var action string
		switch to {
		case StatusRevoked:
			if !a.human(s.ScopeID) || !a.Admin && a.ID != s.CreatedByUserID {
				return ErrForbidden
			}
			if s.Status == StatusRevoked {
				return nil
			}
			if s.Status != StatusActive {
				return ErrInvalid
			}
			s.RevokedAt = &now
			action = "revoke"
		case StatusExpired:
			if s.Status != StatusActive || now.Before(s.ExpiresAt) {
				return ErrInvalid
			}
			action = "expire"
		case StatusPurged:
			if s.Status == StatusActive {
				if now.Before(s.ExpiresAt) {
					return ErrInvalid
				}
				s.erase(StatusExpired)
				s.PurgedAt = &now
				if err = tx.Put(s); err != nil {
					return err
				}
				if err = s.log(tx, a, "expire", now, nil); err != nil {
					return err
				}
				return s.log(tx, a, "purge", now, nil)
			}
			if s.PurgedAt != nil && len(s.Ciphertext) == 0 {
				return nil
			}
			clear(s.Ciphertext)
			s.Ciphertext = nil
			s.PurgedAt = &now
			if err = tx.Put(s); err != nil {
				return err
			}
			return s.log(tx, a, "purge", now, nil)
		}
		s.erase(to)
		if err = tx.Put(s); err != nil {
			return err
		}
		return s.log(tx, a, action, now, nil)
	})
}
func (v *Vault) Revoke(ctx context.Context, a Actor, handle string) error {
	if !a.human(a.ScopeID) {
		return ErrForbidden
	}
	return v.transition(ctx, a, handle, StatusRevoked)
}
func (v *Vault) Expire(ctx context.Context, wid, sid, h string) error {
	return v.transition(ctx, Actor{Type: "system", WorkspaceID: wid, ScopeID: sid}, h, StatusExpired)
}
func (v *Vault) Purge(ctx context.Context, wid, sid, h string) error {
	return v.transition(ctx, Actor{Type: "system", WorkspaceID: wid, ScopeID: sid}, h, StatusPurged)
}
func (v *Vault) Audit(ctx context.Context, a Actor, handle string) ([]Event, error) {
	if !a.human(a.ScopeID) {
		return nil, ErrForbidden
	}
	events := []Event{}
	err := v.Store.Update(ctx, a.WorkspaceID, a.ScopeID, func(tx Tx) error {
		all, err := tx.Events()
		if err != nil {
			return err
		}
		for _, e := range all {
			if e.Handle == handle && e.WorkspaceID == a.WorkspaceID && e.ScopeID == a.ScopeID {
				events = append(events, e)
			}
		}
		return nil
	})
	return events, err
}
