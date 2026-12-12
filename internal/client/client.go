// Package client is the program in the sandbox. Tools and agents ask it for credentials, and it asks the broker
// through the forwarded socket. While the broker is away, it uses a lease that the broker gave, until the lease ends.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/munitoai/broker/internal/channel"
	"github.com/munitoai/broker/internal/wire"
)

// Version is set at build time.
var Version = "dev"

// ErrAway says that the broker is not reachable now.
var ErrAway = errors.New("the broker is not reachable: the grant may have ended, or the person's machine sleeps")

// Client talks to the broker of the current grant.
type Client struct {
	Dir   string
	Grant wire.GrantFile
	HTTP  *http.Client
	Now   func() time.Time
}

// Open reads the grant file and prepares the channel.
func Open(dir string) (*Client, error) {
	data, err := os.ReadFile(filepath.Join(dir, wire.GrantName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("no grant is attached to this sandbox")
		}
		return nil, err
	}
	var file wire.GrantFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("read the grant file: %w", err)
	}
	if file.Version != wire.Version {
		return nil, fmt.Errorf("the grant file has version %d, and this client reads version %d", file.Version, wire.Version)
	}
	tlsConfig, err := channel.ClientConfig(file.Keys.ServerCert, file.Keys.ClientCert, file.Keys.ClientKey)
	if err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, wire.SocketName)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		TLSClientConfig:     tlsConfig,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{Dir: dir, Grant: file, HTTP: &http.Client{Transport: transport}, Now: time.Now}, nil
}

// URL is the address of a broker path through the channel.
func URL(path string) string { return "https://" + channel.ServerName + path }

// Token returns a token of a service. It uses a lease while the broker is away.
func (c *Client) Token(ctx context.Context, service, repository string) (wire.TokenResponse, error) {
	var token wire.TokenResponse
	err := c.post(ctx, "/v1/token", wire.TokenRequest{Service: service, Repository: repository}, &token)
	if err == nil {
		if token.Lease {
			c.saveLease(service, token)
		}
		return token, nil
	}
	if errors.Is(err, ErrAway) {
		if lease, ok := c.Lease(service); ok {
			return lease, nil
		}
	}
	return wire.TokenResponse{}, err
}

// Secret returns one static secret. A secret is never a lease, so it needs the broker.
func (c *Client) Secret(ctx context.Context, name string) (string, error) {
	var answer wire.SecretResponse
	if err := c.post(ctx, "/v1/secret", wire.SecretRequest{Name: name}, &answer); err != nil {
		return "", err
	}
	return answer.Value, nil
}

// Reachable says whether the broker answers now.
func (c *Client) Reachable(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, URL("/v1/grant"), nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	payload, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, URL(path), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(wire.ClientHeader, Version)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var netErr *net.OpError
		if errors.As(err, &netErr) && netErr.Op == "dial" {
			return ErrAway
		}
		return fmt.Errorf("the broker: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var problem wire.Problem
		_ = json.Unmarshal(data, &problem)
		if problem.Error == "" {
			problem.Error = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("the broker refused: %s", problem.Error)
	}
	return json.Unmarshal(data, out)
}

type leases map[string]wire.TokenResponse

func (c *Client) loadLeases() leases {
	data, err := os.ReadFile(filepath.Join(c.Dir, wire.LeaseName))
	if err != nil {
		return leases{}
	}
	var l leases
	if json.Unmarshal(data, &l) != nil {
		return leases{}
	}
	return l
}

func (c *Client) saveLease(service string, token wire.TokenResponse) {
	l := c.loadLeases()
	l[service] = token
	data, _ := json.Marshal(l)
	tmp := filepath.Join(c.Dir, wire.LeaseName+".tmp")
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(c.Dir, wire.LeaseName))
	}
}

// KeepLease gets a new lease of a service whose profile chose a lease, when the one it has ends within 30 minutes.
func (c *Client) KeepLease(ctx context.Context, service string) {
	away := ""
	switch s := c.Grant.Services; service {
	case "github":
		if s.GitHub != nil {
			away = s.GitHub.Away
		}
	case "linear":
		if s.Linear != nil {
			away = s.Linear.Away
		}
	}
	if away != "lease" {
		return
	}
	if lease, ok := c.Lease(service); ok && (lease.ExpiresAt.IsZero() || c.Now().Add(30*time.Minute).Before(lease.ExpiresAt)) {
		return
	}
	_, _ = c.Token(ctx, service, "")
}

// Lease returns a lease of the service that lives at least one more minute, and never past the grant.
func (c *Client) Lease(service string) (wire.TokenResponse, bool) {
	lease, ok := c.loadLeases()[service]
	now := c.Now().Add(time.Minute)
	if !ok || lease.Token == "" || now.After(c.Grant.Expires) || (!lease.ExpiresAt.IsZero() && now.After(lease.ExpiresAt)) {
		return wire.TokenResponse{}, false
	}
	return lease, true
}
