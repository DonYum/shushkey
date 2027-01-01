package cli

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/DonYum/shushkey/hostapi"
	"github.com/DonYum/shushkey/store/local"
	"github.com/DonYum/shushkey/token"
	"github.com/DonYum/shushkey/vault"
)

// The demo maps a preconfigured human bearer to a single operator. Real hosts
// supply their own session and membership verifier to hostapi.NewHandler.
func serve() *cobra.Command {
	var addr, dir, wid, user, agent, run, sid, capFile string
	c := &cobra.Command{Use: "serve", Short: "Run a loopback demo host with an encrypted local store", Args: cobra.NoArgs,
		Long: `Set SHUSHKEY_MASTER_KEY and SHUSHKEY_SIGNING_KEY to distinct 32-byte hex keys.
Set SHUSHKEY_HUMAN_TOKEN to an independent random bearer (32+ characters).
Keep all three with the operator. Only pass the run capability to the agent.
Use --cap-file with --grant-scope, --agent and --run to issue one 2h capability.
The file must not already exist and is removed on shutdown.`}
	f := c.Flags()
	f.StringVar(&addr, "listen", "127.0.0.1:8787", "loopback address")
	f.StringVar(&dir, "dir", "", "private storage directory (required)")
	f.StringVar(&wid, "workspace", "local", "workspace ID")
	f.StringVar(&user, "user", "operator", "demo human user ID")
	f.StringVar(&capFile, "cap-file", "", "optional private capability output path")
	f.StringVar(&sid, "grant-scope", "", "scope for the optional capability")
	f.StringVar(&agent, "agent", "", "agent for the optional capability")
	f.StringVar(&run, "run", "", "run for the optional capability")
	c.RunE = func(c *cobra.Command, args []string) error {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("demo host requires a loopback IP")
		}
		master, e1 := hex.DecodeString(os.Getenv("SHUSHKEY_MASTER_KEY"))
		signing, e2 := hex.DecodeString(os.Getenv("SHUSHKEY_SIGNING_KEY"))
		defer clear(master)
		defer clear(signing)
		human := os.Getenv("SHUSHKEY_HUMAN_TOKEN")
		if e1 != nil || e2 != nil || len(master) != 32 || len(signing) != 32 || subtle.ConstantTimeCompare(master, signing) == 1 || len(human) < 32 || strings.HasPrefix(human, "skt1.") || human == os.Getenv("SHUSHKEY_MASTER_KEY") || human == os.Getenv("SHUSHKEY_SIGNING_KEY") {
			return errors.New("configure distinct master, signing and human credentials (see serve --help)")
		}
		if dir == "" || user == "" || wid == "" {
			return errors.New("storage directory, workspace and user required")
		}
		db, err := local.Open(dir, master)
		if err != nil {
			return err
		}
		seal, err := vault.NewAESGCMSealer(master)
		if err != nil {
			return err
		}
		v := &vault.Vault{Store: db, Sealer: seal}
		auth := func(r *http.Request, scope string) (vault.Actor, error) {
			if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+human)) != 1 {
				return vault.Actor{}, vault.ErrForbidden
			}
			return vault.Actor{Type: "human", ID: user, WorkspaceID: wid, ScopeID: scope}, nil
		}
		ctx, stop := interrupt(c)
		defer stop()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		defer ln.Close()
		if capFile != "" {
			now := time.Now()
			raw, err := token.Sign(signing, token.Claims{WorkspaceID: wid, ScopeID: sid, AgentID: agent, RunID: run, IssuedAt: now.Unix(), ExpiresAt: now.Add(2 * time.Hour).Unix()})
			if err != nil {
				return err
			}
			out, err := os.OpenFile(capFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			defer os.Remove(capFile)
			_, err = out.WriteString(raw)
			if err = errors.Join(err, out.Close()); err != nil {
				return err
			}
		}
		srv := http.Server{Handler: hostapi.NewHandler(v, signing, auth), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
		fmt.Fprintln(c.ErrOrStderr(), "Serving on", ln.Addr())
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ln) }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			deadline, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err = srv.Shutdown(deadline); err != nil {
				srv.Close()
				return err
			}
			if err = <-done; !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
	}
	return c
}
