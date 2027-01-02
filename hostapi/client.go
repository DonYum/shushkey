package hostapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DonYum/shushkey/vault"
)

type Client struct {
	BaseURL    string
	ScopeID    string
	Capability string
	HumanToken string
	HTTP       *http.Client
	// AllowInsecureHTTP permits non-loopback http:// BaseURLs when the host
	// already guarantees transport confidentiality (for example, an encrypted
	// private VPN tunnel). Defaults to false.
	AllowInsecureHTTP bool
}

func (c Client) call(ctx context.Context, method, path, bearer string, in, out any) error {
	u, err := url.Parse(c.BaseURL)
	httpAllowed := u != nil && u.Scheme == "http" && (c.AllowInsecureHTTP || net.ParseIP(u.Hostname()).IsLoopback() || u.Hostname() == "localhost")
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !httpAllowed) {
		return errors.New("host requires HTTPS or loopback HTTP")
	}
	var buf bytes.Buffer
	if in != nil {
		if err = json.NewEncoder(&buf).Encode(in); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+path, &buf)
	if err != nil {
		return errors.New("invalid host request")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{Timeout: 30 * time.Second}
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("host request failed")
	}
	defer resp.Body.Close()
	d := json.NewDecoder(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e := Error{Status: resp.StatusCode}
		if d.Decode(&e) != nil || !known(e.Code) {
			e.Code = "request_failed"
		}
		return &e
	}
	if out != nil && d.Decode(out) != nil {
		return errors.New("invalid host response")
	}
	return nil
}

// Do not reflect arbitrary host response text into CLI logs.
func known(code string) bool {
	switch code {
	case "invalid_request", "forbidden", "scope_mismatch", "scope_agent_mismatch", "scope_run_mismatch", "origin_not_allowed", "secret_expired", "secret_consumed", "secret_revoked", "secret_purged", "internal_error":
		return true
	}
	return false
}
func (c Client) Create(ctx context.Context, in CreateRequest) (out Created, err error) {
	if in.ScopeID == "" {
		in.ScopeID = c.ScopeID
	}
	err = c.call(ctx, "POST", "/v1/secrets", c.HumanToken, in, &out)
	return
}
func (c Client) Resolve(ctx context.Context, h, origin string) (out Resolved, err error) {
	if !handleRE.MatchString(h) {
		return out, vault.ErrInvalid
	}
	err = c.call(ctx, "POST", "/v1/secrets/"+h+"/resolve", c.Capability, resolveRequest{c.ScopeID, origin}, &out)
	return
}
func (c Client) Revoke(ctx context.Context, h string) error {
	if !handleRE.MatchString(h) {
		return vault.ErrInvalid
	}
	return c.call(ctx, "POST", "/v1/secrets/"+h+"/revoke?scope_id="+url.QueryEscape(c.ScopeID), c.HumanToken, nil, nil)
}
func (c Client) Audit(ctx context.Context, h string) (out []vault.Event, err error) {
	if !handleRE.MatchString(h) {
		return nil, vault.ErrInvalid
	}
	err = c.call(ctx, "GET", "/v1/secrets/"+h+"/audit?scope_id="+url.QueryEscape(c.ScopeID), c.HumanToken, nil, &out)
	return
}
