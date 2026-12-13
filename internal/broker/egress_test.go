package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/munitoai/munikey/internal/client"
	"github.com/munitoai/munikey/internal/wire"
)

// hosts is the internet of the test: one TLS server that answers for each host name, with a certificate of its own CA.
type hosts struct {
	server *httptest.Server
	roots  *x509.CertPool
	mu     sync.Mutex
	seen   map[string]http.Header
}

func newHosts(t *testing.T) *hosts {
	t.Helper()
	dir := t.TempDir()
	ca, err := client.LoadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile(filepath.Join(dir, wire.CAName))
	h := &hosts{roots: x509.NewCertPool(), seen: map[string]http.Header{}}
	h.roots.AppendCertsFromPEM(pem)
	h.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.seen[r.Host+r.URL.Path] = r.Header.Clone()
		h.mu.Unlock()
		_, _ = io.WriteString(w, "hello from "+r.Host)
	}))
	h.server.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return ca.Leaf(hello.ServerName)
	}}
	h.server.StartTLS()
	t.Cleanup(h.server.Close)
	return h
}

func (h *hosts) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, h.server.Listener.Addr().String())
}

func (h *hosts) header(hostPath string) http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seen[hostPath]
}

func TestTheProxyAddsTheCredentialsOfTheGrantToItsHostsOnly(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	view, err := r.d.Start(ctx, StartRequest{Profile: "web", Target: "sbx-w"})
	if err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-w")
	internet := newHosts(t)
	opts := serveDaemon(t, c.Dir, client.ServeOptions{Dial: internet.dial, RootCAs: internet.roots})

	// The shell hook comes first in ~/.bashrc, and env gives the proxy and the placeholders.
	home := r.remote.home("sbx-w")
	rc, _ := os.ReadFile(filepath.Join(home, ".bashrc"))
	if !strings.HasPrefix(string(rc), `[ -r "$HOME/.munikey/env.sh" ]`) {
		t.Fatalf(".bashrc %q", rc)
	}
	if script, _ := os.ReadFile(filepath.Join(c.Dir, wire.EnvName)); !strings.Contains(string(script), "env 2>/dev/null") ||
		!strings.Contains(string(script), "BASH_ENV") {
		t.Fatalf("env.sh %q", script)
	}
	if attach, _ := os.ReadFile(filepath.Join(c.Dir, wire.AttachName)); strings.TrimSpace(string(attach)) != c.Grant.Attach {
		t.Fatalf("the attach file holds %q, and the grant names %q", attach, c.Grant.Attach)
	}
	var env strings.Builder
	if err := client.Env(c.Dir, &env, nil); err != nil {
		t.Fatal(err)
	}
	password, _ := os.ReadFile(filepath.Join(c.Dir, wire.PasswordName))
	for _, want := range []string{"export HTTPS_PROXY='http://munikey:" + strings.TrimSpace(string(password)) + "@127.0.0.1:8720'",
		"export GH_TOKEN='munikey-placeholder'", "export SSL_CERT_FILE=", "export NODE_EXTRA_CA_CERTS=",
		"export MUNIKEY_ATTACH='" + c.Grant.Attach + "'", "export MUNIKEY_VARS='HTTPS_PROXY https_proxy SSL_CERT_FILE"} {
		if !strings.Contains(env.String(), want) {
			t.Fatalf("env lacks %q:\n%s", want, env.String())
		}
	}

	// A tool trusts the CA of the sandbox and its system roots, and sends its requests through the proxy.
	sandboxCA, _ := os.ReadFile(filepath.Join(c.Dir, wire.CAName))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(sandboxCA)
	both := internet.roots.Clone()
	both.AppendCertsFromPEM(sandboxCA)
	proxyURL := &url.URL{Scheme: "http", User: url.UserPassword("munikey", strings.TrimSpace(string(password))), Host: opts.Proxy}
	tool := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: both}}}
	get := func(target, authorization string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := tool.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	signedBy := func(resp *http.Response, pool *x509.CertPool) bool {
		_, err := resp.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: resp.Request.URL.Hostname()})
		return err == nil
	}

	resp := get("https://api.github.com/user", "token munikey-placeholder")
	bearer := internet.header("api.github.com/user").Get("Authorization")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(bearer, "Bearer ghs_") || !signedBy(resp, roots) {
		t.Fatalf("api.github.com: %d %q", resp.StatusCode, bearer)
	}
	get("https://api.example.test/v1/models", "")
	if key := internet.header("api.example.test/v1/models").Get("X-Api-Key"); key != "the-foo-value" {
		t.Fatalf("api.example.test: %q", key)
	}
	get("https://github.com/acme/app.git/info/refs", "")
	basic := internet.header("github.com/acme/app.git/info/refs").Get("Authorization")
	decoded, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(basic, "Basic "))
	if !strings.HasPrefix(string(decoded), "x-access-token:ghs_") {
		t.Fatalf("git: %q", basic)
	}
	// A page of github.com gets no credential, and neither does a repository outside the grant.
	get("https://github.com/acme/app", "")
	if got := internet.header("github.com/acme/app").Get("Authorization"); got != "" {
		t.Fatalf("a page of github.com got %q", got)
	}
	if resp := get("https://github.com/acme/secret-plans.git/info/refs", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another repository: %d", resp.StatusCode)
	}
	// Another host goes through a tunnel: the tool sees the certificate of the host itself.
	resp = get("https://example.org/", "Bearer mine")
	if !signedBy(resp, internet.roots) || internet.header("example.org/").Get("Authorization") != "Bearer mine" {
		t.Fatalf("a tunnel to example.org: %q", internet.header("example.org/").Get("Authorization"))
	}

	// With no password, the proxy refuses: the other users of the sandbox cannot use the credentials.
	stranger := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: opts.Proxy}),
		TLSClientConfig: &tls.Config{RootCAs: both}}}
	if _, err := stranger.Get("https://api.github.com/user"); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Fatalf("no password: %v", err)
	}

	// The grant ends: an open connection gets no more credentials, and a new one passes through a tunnel.
	if err := r.d.Revoke(view.ID); err != nil {
		t.Fatal(err)
	}
	get("https://api.example.test/open", "")
	if key := internet.header("api.example.test/open").Get("X-Api-Key"); key != "" {
		t.Fatalf("an open connection after the grant got %q", key)
	}
	tool.CloseIdleConnections()
	resp = get("https://api.example.test/after", "")
	if !signedBy(resp, internet.roots) || internet.header("api.example.test/after").Get("X-Api-Key") != "" {
		t.Fatal("the proxy opened a connection after the grant ended")
	}
	env.Reset()
	if err := client.Env(c.Dir, &env, nil); err != nil || env.Len() != 0 {
		t.Fatalf("env after the grant, in a new shell: %q %v", env.String(), err)
	}
	if _, err := os.Stat(filepath.Join(c.Dir, wire.AttachName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the attach file stayed: %v", err)
	}
	if _, err := client.Connect(c.Dir); err != nil {
		t.Fatalf("the daemon stopped with the grant: %v", err)
	}
}
