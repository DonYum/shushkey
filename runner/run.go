package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/DonYum/shushkey/redact"
)

// LookPath skips all relative entries, the cwd and its filesystem aliases.
// An explicit executable path is a direct caller choice.
func LookPath(name string) (string, error) {
	if filepath.Base(name) != name {
		return exec.LookPath(name)
	}
	cwd, err := os.Stat(".")
	if err != nil {
		return "", err
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			continue
		}
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() || os.SameFile(info, cwd) {
			continue
		}
		p, err := exec.LookPath(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		parent, err := os.Stat(filepath.Dir(real))
		if err == nil && !os.SameFile(cwd, parent) {
			// Validate the target, but execute the selected pathname. Multicall
			// programs and virtual environments use this alias as argv[0].
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

type Options struct {
	Args               []string
	Env, Files         map[string][]byte
	StripEnv           []string
	Format, DotenvFlag string
	Stdin              io.Reader
	Stdout, Stderr     io.Writer
}
type locked struct {
	mu  *sync.Mutex
	dst io.Writer
}

func (l locked) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.dst.Write(p) }
func environment(extra map[string]string, strip []string) []string {
	blocked := make(map[string]struct{}, len(strip))
	for _, name := range strip {
		if key := strings.ToUpper(strings.TrimSpace(name)); key != "" {
			blocked[key] = struct{}{}
		}
	}
	env := []string{}
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(pair, "=")
		upper := strings.ToUpper(key)
		if strings.HasPrefix(upper, "SHUSHKEY_") {
			continue
		}
		if _, drop := blocked[upper]; drop {
			continue
		}
		if _, exists := extra[key]; !exists {
			env = append(env, pair)
		}
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

// Run accepts a cancellable context. The CLI connects SIGINT and SIGTERM to it.
func Run(ctx context.Context, o Options) (err error) {
	if len(o.Args) == 0 {
		return errors.New("missing command")
	}
	path, err := LookPath(o.Args[0])
	if err != nil {
		return err
	}
	if o.Format == "" {
		o.Format = "raw"
	}
	if o.Format != "raw" && o.Format != "dotenv" {
		return errors.New("unsupported format")
	}
	extra := map[string]string{}
	var values [][]byte
	var files []*File
	defer func() {
		for _, f := range files {
			err = errors.Join(err, f.Close())
		}
	}()
	args := append([]string(nil), o.Args[1:]...)
	for k, v := range o.Env {
		if !ValidName(k) || bytes.IndexByte(v, 0) >= 0 {
			return errors.New("invalid environment mapping")
		}
		values = append(values, v)
		if o.DotenvFlag == "" {
			extra[k] = string(v)
		}
	}
	if o.DotenvFlag != "" {
		if !strings.HasPrefix(o.DotenvFlag, "-") {
			return errors.New("invalid dotenv flag")
		}
		f, e := NewFile(o.Env, "dotenv")
		if e != nil {
			return e
		}
		files = append(files, f)
		args = append(args, o.DotenvFlag, f.Path)
	}
	for k, v := range o.Files {
		if _, ok := o.Env[k]; ok || !ValidName(k) {
			return errors.New("invalid file mapping")
		}
		values = append(values, v)
		f, e := NewFile(map[string][]byte{k: v}, o.Format)
		if e != nil {
			return e
		}
		files = append(files, f)
		extra[k] = f.Path
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = environment(extra, o.StripEnv)
	cmd.Stdin = o.Stdin
	cmd.WaitDelay = 2 * time.Second
	configure(cmd)
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	m := redact.New(values...)
	var mu sync.Mutex
	out := m.Writer(locked{&mu, o.Stdout})
	stderr := m.Writer(locked{&mu, o.Stderr})
	cmd.Stdout = out
	cmd.Stderr = stderr
	return errors.Join(cmd.Run(), out.Close(), stderr.Close())
}
