package local

import (
	"bytes"
	"errors"
	"github.com/DonYum/shushkey/vault"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptedPersistenceAndRollback(t *testing.T) {
	dir := t.TempDir() + "/db"
	key := make([]byte, 32)
	db, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	sentinel := errors.New("abort")
	if err = db.Update(ctx, "w", "s", func(tx vault.Tx) error { tx.NextHandle(); return sentinel }); err != sentinel {
		t.Fatal(err)
	}
	for _, want := range []string{"T1", "T2"} {
		db, err = Open(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		err = db.Update(ctx, "w", "s", func(tx vault.Tx) error {
			h, err := tx.NextHandle()
			if h != want || err != nil {
				t.Fatal(h, err)
			}
			if err = tx.Append(vault.Event{Action: "example-action"}); err != nil {
				return err
			}
			log, _ := tx.Events()
			log[0].Action = "changed"
			log, _ = tx.Events()
			if log[0].Action != "example-action" {
				t.Fatal("mutable audit")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(dir + "/*.enc")
	if len(files) != 1 {
		t.Fatal(files)
	}
	stat, _ := os.Stat(files[0])
	if stat.Mode().Perm() != 0600 {
		t.Fatal(stat.Mode())
	}
	data, _ := os.ReadFile(files[0])
	if bytes.Contains(data, []byte("example-action")) {
		t.Fatal("unauthenticated snapshot")
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(files[0], data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = db.Update(ctx, "w", "s", func(vault.Tx) error { return nil }); err == nil {
		t.Fatal("accepted damaged snapshot")
	}
}
