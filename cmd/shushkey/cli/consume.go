package cli

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/DonYum/shushkey/hostapi"
	"github.com/DonYum/shushkey/runner"
)

type mapping struct {
	key, handle string
	file        bool
}

var handle = regexp.MustCompile(`^T[1-9][0-9]{0,19}$`)

func parseMaps(env, files []string) ([]mapping, error) {
	var out []mapping
	names := map[string]bool{}
	for group, items := range [][]string{env, files} {
		for _, item := range items {
			key, h, _ := strings.Cut(item, "=")
			if !runner.ValidName(key) || !handle.MatchString(h) || names[key] {
				return nil, errors.New("expected unique KEY=T1 mappings")
			}
			names[key] = true
			out = append(out, mapping{key, h, group == 1})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one mapping required")
	}
	return out, nil
}
func (cfg *config) consume(name string) *cobra.Command {
	var env, files []string
	var format, origin, flag string
	var ttl time.Duration
	c := &cobra.Command{Use: name + " --map KEY=T1", Short: "Resolve with SHUSHKEY_CAPABILITY_TOKEN", Args: cobra.NoArgs}
	f := c.Flags()
	f.StringArrayVar(&env, "map", nil, "KEY=T1 (repeatable)")
	f.StringVar(&format, "format", "raw", "file format (raw or dotenv)")
	f.StringVar(&origin, "origin", "", "site origin for the host allowlist check")
	if name == "exec" {
		c.Use += " -- COMMAND [ARG...]"
		c.Args = cobra.MinimumNArgs(1)
		f.StringArrayVar(&files, "file-map", nil, "KEY=T1, inject a private file path")
		f.StringVar(&flag, "dotenv-flag", "", "append FLAG PATH to command instead of injecting mapped values")
	} else {
		c.Long = "Print a private file path, then stay in the foreground until expiry or interrupt and erase the file."
		f.DurationVar(&ttl, "ttl", 5*time.Minute, "file lifetime")
	}
	c.RunE = func(c *cobra.Command, args []string) error {
		if cfg.scope == "" || format != "raw" && format != "dotenv" {
			return errors.New("scope and valid format required")
		}
		mappings, err := parseMaps(env, files)
		if err != nil {
			return err
		}
		if name == "exec" {
			if c.ArgsLenAtDash() != 0 {
				return errors.New("use -- before the command")
			}
			if flag != "" && (len(env) == 0 || !strings.HasPrefix(flag, "-")) {
				return errors.New("dotenv flag requires --map and a flag name")
			}
			if _, err = runner.LookPath(args[0]); err != nil {
				return err
			}
		} else if ttl <= 0 || ttl > 24*time.Hour || format == "raw" && len(env) != 1 {
			return errors.New("invalid file lifetime or raw mapping count")
		}
		ctx, stop := interrupt(c)
		defer stop()
		o := runner.Options{Args: args, Format: format, DotenvFlag: flag, Stdin: c.InOrStdin(), Stdout: c.OutOrStdout(), Stderr: c.ErrOrStderr(), Env: map[string][]byte{}, Files: map[string][]byte{}}
		client := cfg.client()
		if client.Capability == "" {
			return errors.New("missing SHUSHKEY_CAPABILITY_TOKEN")
		}
		cache := map[string][]byte{}
		defer func() {
			for _, v := range cache {
				clear(v)
			}
		}()
		for _, m := range mappings {
			if _, ok := cache[m.handle]; !ok {
				var x hostapi.Resolved
				x, err = client.Resolve(ctx, m.handle, origin)
				if err != nil {
					return err
				}
				if len(x.Value) == 0 || len(x.Value) > hostapi.MaxValue {
					return errors.New("invalid credential size")
				}
				cache[m.handle] = x.Value
			}
			if m.file {
				o.Files[m.key] = cache[m.handle]
			} else {
				o.Env[m.key] = cache[m.handle]
			}
		}
		if name == "exec" {
			return runner.Run(ctx, o)
		}
		return holdFile(ctx, c, o, ttl)
	}
	return c
}
func holdFile(ctx context.Context, c *cobra.Command, o runner.Options, ttl time.Duration) (err error) {
	file, err := runner.NewFile(o.Env, o.Format)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if _, err = fmt.Fprintln(c.OutOrStdout(), file.Path); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(ttl):
		return nil
	}
}
