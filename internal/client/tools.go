package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/munitoai/broker/internal/mcp"
	"github.com/munitoai/broker/internal/wire"
)

// GitHelper answers git's credential protocol for github.com. Only "get" gives anything. On a failure it says why
// on stderr and gives nothing, so git can try its next helper.
func GitHelper(ctx context.Context, dir, action string, in io.Reader, out, errOut io.Writer) error {
	fields := map[string]string{}
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	if action != "get" || fields["protocol"] != "https" || fields["host"] != "github.com" {
		return nil
	}
	c, err := Open(dir)
	if err != nil {
		fmt.Fprintln(errOut, "munito-broker-client:", err)
		return nil
	}
	repository := strings.TrimSuffix(fields["path"], ".git")
	token, err := c.Token(ctx, "github", repository)
	if err != nil {
		fmt.Fprintln(errOut, "munito-broker-client:", err)
		return nil
	}
	username := token.Username
	if username == "" {
		username = "x-access-token"
	}
	fmt.Fprintf(out, "username=%s\npassword=%s\n", username, token.Token)
	if !token.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "password_expiry_utc=%d\n", token.ExpiresAt.Unix())
	}
	return nil
}

// ExecOptions names what a command gets in its environment.
type ExecOptions struct {
	GitHubEnv string
	LinearEnv string
	// Secrets maps an environment variable to the name of a secret of the profile.
	Secrets map[string]string
}

// Exec runs one command with the credentials that it asks for, and replaces this process with it.
func Exec(ctx context.Context, dir string, opts ExecOptions, argv []string) error {
	if len(argv) == 0 {
		return errors.New("name a command after --")
	}
	c, err := Open(dir)
	if err != nil {
		return err
	}
	env := os.Environ()
	if opts.GitHubEnv != "" {
		token, err := c.Token(ctx, "github", "")
		if err != nil {
			return err
		}
		env = append(env, opts.GitHubEnv+"="+token.Token)
	}
	if opts.LinearEnv != "" {
		token, err := c.Token(ctx, "linear", "")
		if err != nil {
			return err
		}
		env = append(env, opts.LinearEnv+"="+token.Token)
	}
	for variable, name := range opts.Secrets {
		value, err := c.Secret(ctx, name)
		if err != nil {
			return err
		}
		env = append(env, variable+"="+value)
	}
	program, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(program, argv, env)
}

// ServeMCP serves the MCP servers of the grant to the agents of this sandbox. Through the broker, the broker adds the
// token and applies the filter. While the broker is away, a lease, if the profile chose one, reaches the server
// directly, and this client applies the filter itself.
func ServeMCP(ctx context.Context, dir, address string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/linear", func(w http.ResponseWriter, r *http.Request) {
		c, err := Open(dir)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		linear := c.Grant.Services.Linear
		if linear == nil {
			http.Error(w, "The grant gives no Linear access.", http.StatusForbidden)
			return
		}
		if c.Reachable(r.Context()) {
			c.KeepLease(r.Context(), "linear")
			throughBroker(c).ServeHTTP(w, r)
			return
		}
		lease, ok := c.Lease("linear")
		if !ok {
			http.Error(w, ErrAway.Error(), http.StatusServiceUnavailable)
			return
		}
		proxy, err := mcp.New(linear.MCP, func(context.Context) (string, error) { return lease.Token, nil }, linear.Filter)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	server := &http.Server{Addr: address, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	// The server ends when its grant leaves the sandbox. While the broker answers, it keeps each lease fresh, so a
	// lease is ready when the person's machine sleeps.
	go func() {
		for ctx.Err() == nil {
			time.Sleep(10 * time.Second)
			if _, err := os.Stat(filepath.Join(dir, wire.GrantName)); errors.Is(err, os.ErrNotExist) {
				_ = server.Close()
				return
			}
			if c, err := Open(dir); err == nil && c.Reachable(ctx) {
				c.KeepLease(ctx, "github")
				c.KeepLease(ctx, "linear")
			}
		}
	}()
	err := server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func throughBroker(c *Client) http.Handler {
	target, _ := url.Parse(URL("/v1/mcp/linear"))
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = target
			r.Out.Host = target.Host
			r.Out.Header.Del("Authorization")
			r.Out.Header.Set(wire.ClientHeader, Version)
		},
		Transport:     c.HTTP.Transport,
		FlushInterval: -1,
	}
}
