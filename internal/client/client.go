// Package client is the program in the sandbox. Its daemon asks the broker for credentials through the forwarded
// socket, and keeps them in memory. Tools get them from the daemon, or the proxy of the daemon adds them to requests.
// While the broker is away, the daemon uses a lease that the broker gave, until the lease ends.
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

	"github.com/munitoai/munikey/internal/channel"
	"github.com/munitoai/munikey/internal/wire"
)

// Version is set at build time.
var Version = "dev"

// ErrAway says that the broker is not reachable now.
var ErrAway = errors.New("Munikey is not reachable: the grant may have ended, or the person's machine sleeps")

// Credentials gives the credentials of the grant: the daemon of the sandbox, or the broker itself.
type Credentials interface {
	Token(ctx context.Context, service, repository string) (wire.TokenResponse, error)
	Secret(ctx context.Context, name string) (string, error)
}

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

// Token asks the broker for a token of a service.
func (c *Client) Token(ctx context.Context, service, repository string) (wire.TokenResponse, error) {
	var token wire.TokenResponse
	if err := c.post(ctx, "/v1/token", wire.TokenRequest{Service: service, Repository: repository}, &token); err != nil {
		return wire.TokenResponse{}, err
	}
	return token, nil
}

// Secret returns one static secret.
func (c *Client) Secret(ctx context.Context, name string) (string, error) {
	answer, err := c.SecretLease(ctx, name)
	return answer.Value, err
}

// SecretLease returns one static secret, and whether the profile lets the sandbox keep it while the broker is away.
func (c *Client) SecretLease(ctx context.Context, name string) (wire.SecretResponse, error) {
	var answer wire.SecretResponse
	if err := c.post(ctx, "/v1/secret", wire.SecretRequest{Name: name}, &answer); err != nil {
		return wire.SecretResponse{}, err
	}
	return answer, nil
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
		return fmt.Errorf("munikey: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var problem wire.Problem
		_ = json.Unmarshal(data, &problem)
		if problem.Error == "" {
			problem.Error = http.StatusText(resp.StatusCode)
		}
		return Refused(problem.Error)
	}
	return json.Unmarshal(data, out)
}

// Refused is a refusal of the broker. It names a rule of the grant, and no credential.
type Refused string

func (r Refused) Error() string { return "munikey refused: " + string(r) }
