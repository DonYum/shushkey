package vault

import "context"

// DenyScope records a mismatched request under the signed scope only.
func (v *Vault) DenyScope(ctx context.Context, a Actor, h string) error {
	return v.Store.Update(ctx, a.WorkspaceID, a.ScopeID, func(tx Tx) error {
		s, ok, err := tx.Get(h)
		if err != nil {
			return err
		}
		if !ok {
			s = Secret{WorkspaceID: a.WorkspaceID, Grant: Grant{ScopeID: a.ScopeID}, Handle: h}
		}
		return s.log(tx, a, "resolve_denied", v.now(), ErrScope)
	})
}
