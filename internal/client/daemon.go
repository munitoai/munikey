package client

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/munitoai/munikey/internal/mcp"
	"github.com/munitoai/munikey/internal/wire"
)

// ErrNoGrant says that no grant is attached to the sandbox.
var ErrNoGrant = errors.New("no grant is attached to this sandbox")

const (
	// fresh is how long an answer of the broker shows that the broker is reachable.
	fresh = 30 * time.Second
	// reuse is how long the daemon keeps a credential that has no end of its own, such as a secret.
	reuse = 5 * time.Minute
	// margin is how long before its end the daemon stops giving a token while the broker answers.
	margin = 5 * time.Minute
	// renewal is how long before its end the daemon gets a new lease while the broker answers.
	renewal = wire.LeaseRenewal
)

// Daemon keeps the credentials of the current grant in memory, and nowhere else. It reuses a credential only while
// the broker answers, except a lease, which it uses until its end: a token until the token ends, and a secret until the
// grant ends. It reads the grant file again on each request, so a new grant replaces the old one, and the end of a
// grant drops each credential.
type Daemon struct {
	Dir string
	Now func() time.Time

	mu     sync.Mutex
	client *Client
	seen   time.Time
	cache  map[string]entry
}

type entry struct {
	token wire.TokenResponse
	value string
	// lease marks a secret that the daemon may use while the broker is away.
	lease bool
	got   time.Time
}

func NewDaemon(dir string) *Daemon {
	return &Daemon{Dir: dir, Now: time.Now, cache: map[string]entry{}}
}

// current is the client of the grant in the sandbox now.
func (d *Daemon) current() (*Client, error) {
	data, err := os.ReadFile(filepath.Join(d.Dir, wire.GrantName))
	if err != nil {
		d.reset(nil)
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoGrant
		}
		return nil, err
	}
	var head struct {
		Attach string `json:"attach"`
	}
	_ = json.Unmarshal(data, &head)
	d.mu.Lock()
	c := d.client
	d.mu.Unlock()
	if c == nil || c.Grant.Attach != head.Attach {
		if c, err = Open(d.Dir); err != nil {
			return nil, err
		}
		d.reset(c)
	}
	if !d.Now().Before(c.Grant.Expires) {
		return nil, errors.New("the grant has ended")
	}
	return c, nil
}

func (d *Daemon) reset(c *Client) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client == c && c != nil {
		return
	}
	d.client, d.cache, d.seen = c, map[string]entry{}, time.Time{}
}

// Token gives a token of a service.
func (d *Daemon) Token(ctx context.Context, service, repository string) (wire.TokenResponse, error) {
	c, err := d.current()
	if err != nil {
		return wire.TokenResponse{}, err
	}
	key := service + " " + repository
	if e, ok := d.cached(c, key); ok && d.reusable(e, c) {
		if e.token.Lease || d.answers(ctx, c) {
			return e.token, nil
		}
		// The broker did not answer just now, so it would not answer a request for a new token either.
		if lease, ok := d.lease(c, service, repository); ok {
			return lease, nil
		}
		return wire.TokenResponse{}, ErrAway
	}
	token, err := d.fetch(ctx, c, service, repository)
	if errors.Is(err, ErrAway) {
		if lease, ok := d.lease(c, service, repository); ok {
			return lease, nil
		}
	}
	return token, err
}

func (d *Daemon) fetch(ctx context.Context, c *Client, service, repository string) (wire.TokenResponse, error) {
	token, err := c.Token(ctx, service, repository)
	if err != nil {
		d.missed(c, err)
		return wire.TokenResponse{}, err
	}
	d.store(c, service+" "+repository, entry{token: token})
	return token, nil
}

// missed forgets the last answer of the broker when the broker did not answer now.
func (d *Daemon) missed(c *Client, err error) {
	if !errors.Is(err, ErrAway) {
		return
	}
	d.mu.Lock()
	if d.client == c {
		d.seen = time.Time{}
	}
	d.mu.Unlock()
}

// Secret gives one static secret. While the broker answers, the daemon asks it again every five minutes, so a changed
// or removed secret reaches the sandbox. While the broker is away, only a lease works.
func (d *Daemon) Secret(ctx context.Context, name string) (string, error) {
	c, err := d.current()
	if err != nil {
		return "", err
	}
	key := "secret " + name
	e, cached := d.cached(c, key)
	if cached {
		// The probe comes first, so a request never waits on a broker that went away.
		switch {
		case d.answers(ctx, c):
			if d.Now().Sub(e.got) < reuse {
				return e.value, nil
			}
		case e.lease:
			return e.value, nil
		default:
			return "", ErrAway
		}
	}
	answer, err := c.SecretLease(ctx, name)
	if err != nil {
		d.missed(c, err)
		if errors.Is(err, ErrAway) && cached && e.lease {
			return e.value, nil
		}
		return "", err
	}
	d.store(c, key, entry{value: answer.Value, lease: answer.Lease})
	return answer.Value, nil
}

func (d *Daemon) cached(c *Client, key string) (entry, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != c {
		return entry{}, false
	}
	e, ok := d.cache[key]
	return e, ok
}

func (d *Daemon) store(c *Client, key string, e entry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != c {
		return
	}
	e.got = d.Now()
	d.cache[key], d.seen = e, e.got
}

// reusable says whether the daemon may give a token again: it lives five more minutes, or, with no end of its own,
// the daemon got it less than five minutes ago.
func (d *Daemon) reusable(e entry, c *Client) bool {
	now := d.Now()
	if e.token.Token == "" || !now.Before(c.Grant.Expires) {
		return false
	}
	if end := e.token.ExpiresAt; !end.IsZero() {
		return now.Add(margin).Before(end)
	}
	return now.Sub(e.got) < reuse
}

// answers says whether the broker answered in the last 30 seconds, and asks it when it did not.
func (d *Daemon) answers(ctx context.Context, c *Client) bool {
	d.mu.Lock()
	recent := d.client == c && d.Now().Sub(d.seen) < fresh
	d.mu.Unlock()
	return recent || d.probe(ctx, c)
}

// probe asks the broker whether it answers now.
func (d *Daemon) probe(ctx context.Context, c *Client) bool {
	ok := c.Reachable(ctx)
	d.mu.Lock()
	if d.client == c {
		if ok {
			d.seen = d.Now()
		} else {
			d.seen = time.Time{}
		}
	}
	d.mu.Unlock()
	return ok
}

// lease gives a lease of the service that lives at least one more minute: the one for the repository, or the one
// for the whole grant.
func (d *Daemon) lease(c *Client, service, repository string) (wire.TokenResponse, bool) {
	now := d.Now().Add(time.Minute)
	for _, key := range []string{service + " " + repository, service + " "} {
		e, ok := d.cached(c, key)
		if !ok || !e.token.Lease || e.token.Token == "" || now.After(c.Grant.Expires) {
			continue
		}
		if end := e.token.ExpiresAt; end.IsZero() || now.Before(end) {
			return e.token, true
		}
	}
	return wire.TokenResponse{}, false
}

// keep gets a new lease of each service whose profile chose a lease, when the one that the daemon has ends within 30
// minutes, and each leased secret that the daemon does not have yet. A lease is then ready when the person's machine
// sleeps.
func (d *Daemon) keep(ctx context.Context) {
	c, err := d.current()
	if err != nil {
		return
	}
	for _, service := range leaseServices(c.Grant.Services) {
		if lease, ok := d.lease(c, service, ""); ok && (lease.ExpiresAt.IsZero() || d.Now().Add(renewal).Before(lease.ExpiresAt)) {
			continue
		}
		if _, err := d.fetch(ctx, c, service, ""); err != nil && !errors.Is(err, ErrAway) {
			log.Printf("lease of %s: %v", service, err)
		}
	}
	for _, name := range leaseSecrets(c.Grant.Services) {
		if _, ok := d.cached(c, "secret "+name); ok {
			continue
		}
		if _, err := d.Secret(ctx, name); err != nil && !errors.Is(err, ErrAway) {
			log.Printf("lease of the secret %s: %v", name, err)
		}
	}
}

// leaseSecrets are the secrets that the client keeps while the broker is away, when the profile chose a lease.
func leaseSecrets(s wire.Services) []string {
	if s.SecretsAway != "lease" {
		return nil
	}
	return s.Secrets
}

// leaseServices are the services whose profile chose a lease: github, and mcp:NAME for each such MCP server.
func leaseServices(s wire.Services) []string {
	var services []string
	if s.GitHub != nil && s.GitHub.Away == "lease" {
		services = append(services, "github")
	}
	names := make([]string, 0, len(s.MCP))
	for name, m := range s.MCP {
		if m.Away == "lease" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		services = append(services, wire.MCPService(name))
	}
	return services
}

// rules are the egress rules of the current grant. With no grant, the proxy only passes connections through.
func (d *Daemon) rules() []wire.Rule {
	c, err := d.current()
	if err != nil || c.Grant.Services.Egress == nil {
		return nil
	}
	return c.Grant.Services.Egress.Rules
}

// Status is what the daemon tells munikey-client status.
type Status struct {
	Version   string        `json:"version"`
	Grant     string        `json:"grant,omitempty"`
	Reachable bool          `json:"reachable"`
	Leases    []LeaseStatus `json:"leases,omitempty"`
	Egress    []string      `json:"egress,omitempty"`
	Problem   string        `json:"problem,omitempty"`
}

type LeaseStatus struct {
	Service string    `json:"service"`
	Expires time.Time `json:"expires,omitzero"`
}

func (d *Daemon) status(ctx context.Context) Status {
	st := Status{Version: Version}
	c, err := d.current()
	if err != nil {
		st.Problem = err.Error()
		return st
	}
	st.Grant, st.Reachable = c.Grant.Grant, d.probe(ctx, c)
	for _, service := range leaseServices(c.Grant.Services) {
		if lease, ok := d.lease(c, service, ""); ok {
			st.Leases = append(st.Leases, LeaseStatus{Service: service, Expires: lease.ExpiresAt})
		}
	}
	for _, name := range leaseSecrets(c.Grant.Services) {
		if e, ok := d.cached(c, "secret "+name); ok && e.lease {
			st.Leases = append(st.Leases, LeaseStatus{Service: "secret:" + name, Expires: c.Grant.Expires})
		}
	}
	for _, rule := range d.rules() {
		if !slices.Contains(st.Egress, rule.Host) {
			st.Egress = append(st.Egress, rule.Host)
		}
	}
	return st
}

// ServeOptions says where the daemon listens. Tests also replace how the proxy reaches the hosts.
type ServeOptions struct {
	MCP   string
	Proxy string
	Every time.Duration
	// Dial and RootCAs replace the network and the system roots of the proxy, for tests.
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	RootCAs *x509.CertPool
}

// ErrRunning says that a daemon of this version serves the sandbox already.
var ErrRunning = errors.New("the daemon runs already")

// Serve runs the daemon of the sandbox: the local API on its socket, the MCP endpoint and the egress proxy. One
// daemon serves the sandbox user. It stays after a grant ends, so the shells that use its proxy keep their network.
// A daemon of another version gives its place to this one.
func Serve(ctx context.Context, dir string, opts ServeOptions) error {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		_ = os.Unsetenv(name)
	}
	if opts.MCP == "" {
		opts.MCP = wire.MCPAddress
	}
	if opts.Proxy == "" {
		opts.Proxy = wire.ProxyAddress
	}
	if opts.Every == 0 {
		opts.Every = 10 * time.Second
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lock, err := takeLock(ctx, dir)
	if err != nil {
		return err
	}
	defer lock.Close()

	ca, err := LoadCA(dir)
	if err != nil {
		return err
	}
	if ok, err := WriteBundle(dir); err != nil {
		return err
	} else if !ok {
		log.Printf("the sandbox has no bundle of system roots, so munikey-client env leaves the proxy off")
	}
	password, err := localPassword(dir)
	if err != nil {
		return err
	}
	d := NewDaemon(dir)
	proxy := NewProxy(ca, d.rules, d, password)
	if opts.Dial != nil {
		proxy.Dial = opts.Dial
	}
	if opts.RootCAs != nil {
		proxy.Upstream.TLSClientConfig.RootCAs = opts.RootCAs
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	sock := filepath.Join(dir, wire.LocalName)
	_ = os.Remove(sock)
	localListener, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = localListener.Close()
		return err
	}
	mcpListener, err := net.Listen("tcp", opts.MCP)
	if err != nil {
		_ = localListener.Close()
		return fmt.Errorf("serve MCP: %w", err)
	}
	proxyListener, err := net.Listen("tcp", opts.Proxy)
	if err != nil {
		_ = localListener.Close()
		_ = mcpListener.Close()
		return fmt.Errorf("serve the proxy: %w", err)
	}
	servers := []*http.Server{
		{Handler: d.localHandler(stop), ReadHeaderTimeout: 10 * time.Second},
		{Handler: bearer(password, d.mcpHandler("/")), ReadHeaderTimeout: 10 * time.Second},
		{Handler: proxy, ReadHeaderTimeout: 30 * time.Second, ErrorLog: quiet},
	}
	for i, listener := range []net.Listener{localListener, mcpListener, proxyListener} {
		go func() { _ = servers[i].Serve(listener) }()
	}
	log.Printf("munikey-client %s serves MCP at http://%s/NAME and the proxy at %s", Version, opts.MCP, opts.Proxy)
	ticker := time.NewTicker(opts.Every)
	defer ticker.Stop()
	d.keep(ctx)
	for {
		select {
		case <-ctx.Done():
			for _, server := range servers {
				_ = server.Close()
			}
			_ = os.Remove(sock)
			return nil
		case <-ticker.C:
			d.keep(ctx)
		}
	}
}

// takeLock makes this process the one daemon of the sandbox user. A daemon of the same version keeps its place.
func takeLock(ctx context.Context, dir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		return lock, nil
	}
	if local, err := Connect(dir); err == nil {
		if st, err := local.Status(ctx); err == nil && st.Version == Version {
			_ = lock.Close()
			return nil, ErrRunning
		}
		_ = local.Quit(ctx)
	}
	for range 100 {
		if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
			return lock, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = lock.Close()
	return nil, errors.New("another daemon holds the sandbox and does not stop")
}

// localPassword reads the password of the local endpoints, and makes one when there is none.
func localPassword(dir string) (string, error) {
	path := filepath.Join(dir, wire.PasswordName)
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return strings.TrimSpace(string(data)), nil
	}
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	password := hex.EncodeToString(buf)
	return password, writeFile(path, []byte(password+"\n"), 0o600)
}

// bearer lets in only a request with the password, because each user of the sandbox can reach a TCP port.
func bearer(password string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, given, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(given), []byte(password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="munikey"`)
			http.Error(w, "munikey: the MCP endpoint needs the password in ~/.munikey/password, "+
				"or use munikey-client mcp NAME, which needs none", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// mcpHandler serves each MCP server of the grant to the agents of this sandbox, at prefix + its name. While the
// broker answers, the broker adds the token and applies the filter. While the broker is away, a lease, if the profile
// chose one, reaches the server directly, and the daemon applies the filter itself.
func (d *Daemon) mcpHandler(prefix string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(prefix+"{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		c, err := d.current()
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		server := c.Grant.Services.MCP[name]
		if server == nil {
			http.Error(w, fmt.Sprintf("The grant gives no MCP server %s.", name), http.StatusNotFound)
			return
		}
		// Each request asks the broker, so a request never waits on a broker that went away.
		if d.probe(r.Context(), c) {
			throughBroker(c, name).ServeHTTP(w, r)
			return
		}
		lease, ok := d.lease(c, wire.MCPService(name), "")
		if !ok {
			http.Error(w, ErrAway.Error(), http.StatusServiceUnavailable)
			return
		}
		proxy, err := mcp.New(server.URL, func(context.Context) (string, error) { return lease.Token, nil }, server.Filter)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	return mux
}

func throughBroker(c *Client, name string) http.Handler {
	target, _ := url.Parse(URL("/v1/mcp/" + name))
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
