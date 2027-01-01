//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package local

import (
	"context"
	"os"
	"time"
)

// Portable fallback. A stale lock after a crash requires manual removal.
func lock(ctx context.Context, path string) (func(), error) {
	for {
		err := os.Mkdir(path+".d", 0700)
		if err == nil {
			return func() { os.Remove(path + ".d") }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
