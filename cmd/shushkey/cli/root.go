// Package cli provides the same command tree used by the standalone binary.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/DonYum/shushkey/hostapi"
	"github.com/DonYum/shushkey/vault"
)

func interrupt(c *cobra.Command) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(c.Context(), os.Interrupt, syscall.SIGTERM)
}

type config struct{ host, scope string }

func (cfg *config) client() hostapi.Client {
	return hostapi.Client{BaseURL: cfg.host, ScopeID: cfg.scope, Capability: os.Getenv("SHUSHKEY_CAPABILITY_TOKEN"), HumanToken: os.Getenv("SHUSHKEY_HUMAN_TOKEN")}
}
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{Use: "shushkey", Short: "Scoped credential handoff", SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	cfg := new(config)
	root.PersistentFlags().StringVar(&cfg.host, "host", os.Getenv("SHUSHKEY_HOST_URL"), "host URL (SHUSHKEY_HOST_URL)")
	root.PersistentFlags().StringVar(&cfg.scope, "scope", os.Getenv("SHUSHKEY_SCOPE_ID"), "scope identifier (SHUSHKEY_SCOPE_ID)")
	root.AddCommand(cfg.add(), cfg.manage("audit"), cfg.manage("revoke"), cfg.consume("exec"), cfg.consume("file"), serve(), scan())
	return root
}
func (cfg *config) add() *cobra.Command {
	var req hostapi.CreateRequest
	var kind string
	var ttl time.Duration
	c := &cobra.Command{Use: "add --agent ID", Short: "Create a grant using SHUSHKEY_HUMAN_TOKEN, reading exact bytes from stdin", Args: cobra.NoArgs, RunE: func(c *cobra.Command, args []string) error {
		if ttl <= 0 || ttl > vault.MaxTTL || req.MaxReads < 0 || cfg.scope == "" || req.TargetAgentID == "" {
			return vault.ErrInvalid
		}
		data, err := io.ReadAll(io.LimitReader(c.InOrStdin(), hostapi.MaxValue+1))
		defer clear(data)
		if err != nil || len(data) == 0 || len(data) > hostapi.MaxValue {
			return vault.ErrInvalid
		}
		req.Kind = vault.Kind(kind)
		req.Value = data
		req.ExpiresAt = time.Now().Add(ttl)
		grant, err := cfg.client().Create(c.Context(), req)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(c.OutOrStdout(), grant.Handle)
		return err
	}}
	flags := c.Flags()
	flags.StringVar(&req.TargetAgentID, "agent", "", "target agent ID")
	flags.StringVar(&req.RunID, "run", "", "optional run ID")
	flags.StringVar(&req.Label, "label", "", "non-sensitive description")
	flags.StringVar(&kind, "kind", "generic", "credential kind")
	flags.StringArrayVar(&req.AllowedOrigins, "allow-origin", nil, "allowed site origin (repeatable)")
	flags.BoolVar(&req.SingleUse, "single-use", false, "destroy ciphertext after first successful resolve")
	flags.IntVar(&req.MaxReads, "max-reads", 20, "read limit (0 for unlimited)")
	flags.DurationVar(&ttl, "ttl", 2*time.Hour, "grant lifetime (at most 24h)")
	return c
}
func (cfg *config) manage(name string) *cobra.Command {
	return &cobra.Command{Use: name + " HANDLE", Short: name + " a grant using SHUSHKEY_HUMAN_TOKEN", Args: cobra.ExactArgs(1), RunE: func(c *cobra.Command, args []string) error {
		if cfg.scope == "" {
			return errors.New("scope required")
		}
		client := cfg.client()
		if name == "revoke" {
			return client.Revoke(c.Context(), args[0])
		}
		events, err := client.Audit(c.Context(), args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(c.OutOrStdout()).Encode(events)
	}}
}
