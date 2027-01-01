// Package local stores an authenticated snapshot per scope in a private directory.
// Use a separate master key from the capability signing key.
package local

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DonYum/shushkey/vault"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

type Store struct {
	dir    string
	sealer vault.Sealer
}

func Open(dir string, key []byte) (*Store, error) {
	s, err := vault.NewAESGCMSealer(key)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("store requires a private directory (0700)")
	}
	return &Store{dir, s}, nil
}

type record struct {
	vault.Secret
	Data []byte
}
type snapshot struct {
	Counter uint64
	Records map[string]record
	Log     []vault.Event
	dirty   bool
}

func (t *snapshot) NextHandle() (string, error) {
	if t.Counter == ^uint64(0) {
		return "", errors.New("handle space exhausted")
	}
	t.Counter++
	t.dirty = true
	return "T" + strconv.FormatUint(t.Counter, 10), nil
}
func (t *snapshot) Get(h string) (vault.Secret, bool, error) {
	r, ok := t.Records[h]
	r.Ciphertext = slices.Clone(r.Data)
	r.AllowedOrigins = slices.Clone(r.AllowedOrigins)
	return r.Secret, ok, nil
}
func (t *snapshot) Put(s vault.Secret) error {
	clear(t.Records[s.Handle].Data)
	data := slices.Clone(s.Ciphertext)
	s.Ciphertext = nil
	s.AllowedOrigins = slices.Clone(s.AllowedOrigins)
	t.Records[s.Handle] = record{s, data}
	t.dirty = true
	return nil
}
func (t *snapshot) Append(e vault.Event) error     { t.Log = append(t.Log, e); t.dirty = true; return nil }
func (t *snapshot) Events() ([]vault.Event, error) { return slices.Clone(t.Log), nil }
func (s *Store) Update(ctx context.Context, wid, sid string, fn func(vault.Tx) error) error {
	aad, _ := json.Marshal([]string{"shushkey:local:v1", wid, sid})
	path := filepath.Join(s.dir, fmt.Sprintf("%x.enc", sha256.Sum256(aad)))
	release, err := lock(ctx, path+".lock")
	if err != nil {
		return err
	}
	defer release()
	state := snapshot{Records: make(map[string]record)}
	data, err := os.ReadFile(path)
	if err == nil {
		plain, err := s.sealer.Open(data, aad)
		if err != nil {
			return err
		}
		defer clear(plain)
		if err = json.Unmarshal(plain, &state); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = fn(&state); err != nil || !state.dirty {
		return err
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer clear(plain)
	data, err = s.sealer.Seal(plain, aad)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".snapshot-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
