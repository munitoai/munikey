package client

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/wire"
)

// Proxy is the egress proxy of the sandbox. It opens each HTTPS connection to a host of a rule, and on each request
// it sets the header of the rule with the real credential. It passes each other connection through unchanged.
type Proxy struct {
	CA    *CA
	Rules func() []wire.Rule
	Creds Credentials
	// Password protects the proxy from the other users of the sandbox. An empty password lets each local process in.
	Password string
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	Upstream *http.Transport
}

// NewProxy makes a proxy that dials each host directly, and checks each host with the system roots.
func NewProxy(ca *CA, rules func() []wire.Rule, creds Credentials, password string) *Proxy {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	p := &Proxy{CA: ca, Rules: rules, Creds: creds, Password: password, Dial: dialer.DialContext}
	p.Upstream = &http.Transport{
		// The proxy never sends its own requests through a proxy.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return p.Dial(ctx, network, address)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	return p
}

var quiet = log.New(io.Discard, "", 0)

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="munikey"`)
		http.Error(w, "munikey: the proxy needs its password, which munikey-client env gives", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "munikey: the proxy carries HTTPS only", http.StatusMethodNotAllowed)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "munikey: "+err.Error(), http.StatusBadRequest)
		return
	}
	host = strings.ToLower(host)
	if port != "443" || len(rulesFor(p.Rules(), host)) == 0 {
		p.tunnel(w, r)
		return
	}
	p.open(w, host)
}

func (p *Proxy) authorized(r *http.Request) bool {
	if p.Password == "" {
		return true
	}
	scheme, encoded, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !strings.EqualFold(scheme, "Basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return false
	}
	_, password, _ := strings.Cut(string(decoded), ":")
	return subtle.ConstantTimeCompare([]byte(password), []byte(p.Password)) == 1
}

// tunnel connects the client to the host, and copies the bytes both ways. The proxy cannot read them.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	upstream, err := p.Dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "munikey: "+err.Error(), http.StatusBadGateway)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		_ = upstream.Close()
		return
	}
	pipe(withBuffer(conn, buffered.Reader), upstream)
}

// open ends the TLS of the client with a certificate of the CA, and serves each request of the connection.
func (p *Proxy) open(w http.ResponseWriter, host string) {
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	tlsConn := tls.Server(withBuffer(conn, buffered.Reader), &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return p.CA.Leaf(host)
		},
	})
	server := &http.Server{Handler: p.inject(host), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, ErrorLog: quiet}
	_ = server.Serve(newSingle(tlsConn))
}

// inject sets the headers of the rules of the host on one request, and sends it to the host.
func (p *Proxy) inject(host string) http.Handler {
	forward := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// The host of the CONNECT decides where the request goes, whatever its Host header says.
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = "https", host, host
		},
		Transport:     p.Upstream,
		FlushInterval: -1,
		ErrorLog:      quiet,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "munikey: "+err.Error(), http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The grant can end while the connection lives, so each request reads the rules again.
		for _, rule := range rulesFor(p.Rules(), host) {
			repository, git := gitRepository(r.URL.Path)
			if rule.Git && !git {
				continue
			}
			value, err := p.expand(r.Context(), rule.Value, repository)
			if err != nil {
				fail(w, err)
				return
			}
			r.Header.Set(rule.Header, value)
		}
		forward.ServeHTTP(w, r)
	})
}

// expand puts the credentials into the value of a rule.
func (p *Proxy) expand(ctx context.Context, template, repository string) (string, error) {
	var out strings.Builder
	rest := template
	for {
		start := strings.IndexByte(rest, '{')
		end := strings.IndexByte(rest[max(start, 0):], '}')
		if start < 0 || end < 0 {
			out.WriteString(rest)
			return out.String(), nil
		}
		out.WriteString(rest[:start])
		name := rest[start+1 : start+end]
		switch {
		case name == "github" || name == "github-basic":
			token, err := p.Creds.Token(ctx, "github", repository)
			if err != nil {
				return "", err
			}
			if name == "github" {
				out.WriteString(token.Token)
				break
			}
			username := token.Username
			if username == "" {
				username = "x-access-token"
			}
			out.WriteString(base64.StdEncoding.EncodeToString([]byte(username + ":" + token.Token)))
		case strings.HasPrefix(name, "secret:"):
			value, err := p.Creds.Secret(ctx, strings.TrimPrefix(name, "secret:"))
			if err != nil {
				return "", err
			}
			out.WriteString(value)
		default:
			out.WriteString(rest[start : start+end+1])
		}
		rest = rest[start+end+1:]
	}
}

// fail answers a request whose credential the proxy cannot get. The request does not reach its host.
func fail(w http.ResponseWriter, err error) {
	status, text := http.StatusBadGateway, "munikey: "+err.Error()
	var refused Refused
	switch {
	case errors.As(err, &refused):
		status, text = http.StatusForbidden, err.Error()
	case errors.Is(err, ErrAway):
		status, text = http.StatusServiceUnavailable, err.Error()
	case errors.Is(err, ErrNoGrant):
		status = http.StatusServiceUnavailable
	}
	http.Error(w, text, status)
}

func rulesFor(rules []wire.Rule, host string) []wire.Rule {
	var matched []wire.Rule
	for _, rule := range rules {
		if rule.Host == host {
			matched = append(matched, rule)
		}
	}
	return matched
}

// gitRepository says whether a path is one of git over HTTPS, and names its repository, such as acme/app.
func gitRepository(path string) (string, bool) {
	var rest string
	for _, marker := range []string{"/info/refs", "/git-upload-pack", "/git-receive-pack", "/info/lfs/"} {
		if i := strings.Index(path, marker); i > 0 {
			rest = path[:i]
			break
		}
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git"), true
}

// pipe copies the bytes both ways, and closes both connections when one side ends.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// withBuffer keeps the bytes that the client sent right after its CONNECT, before the proxy took the connection.
func withBuffer(conn net.Conn, r *bufio.Reader) net.Conn {
	if r.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, r: r}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// single is a listener of one connection. Its Accept waits until that connection closes, so the server serves
// each request of the connection and then stops.
type single struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
}

func newSingle(conn net.Conn) *single { return &single{conn: conn, done: make(chan struct{})} }

func (l *single) Accept() (net.Conn, error) {
	var conn net.Conn
	l.once.Do(func() { conn = &notifyConn{Conn: l.conn, done: l.done} })
	if conn != nil {
		return conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *single) Close() error   { return nil }
func (l *single) Addr() net.Addr { return l.conn.LocalAddr() }

type notifyConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}
