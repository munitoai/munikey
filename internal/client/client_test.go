package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/munitoai/munikey/internal/wire"
)

type fakeCreds struct {
	secrets map[string]string
	err     error
}

func (f fakeCreds) Token(_ context.Context, _, repository string) (wire.TokenResponse, error) {
	if f.err != nil {
		return wire.TokenResponse{}, f.err
	}
	return wire.TokenResponse{Token: "ghs_for_" + repository, Username: "x-access-token"}, nil
}

func (f fakeCreds) Secret(_ context.Context, name string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.secrets[name], nil
}

func TestARuleValueGetsEachCredentialOnceAndNothingElse(t *testing.T) {
	p := &Proxy{Creds: fakeCreds{secrets: map[string]string{"A": "a-value", "B": "{github}"}}}
	cases := map[string]string{
		"Bearer {github}":       "Bearer ghs_for_acme/app",
		"Basic {github-basic}":  "Basic eC1hY2Nlc3MtdG9rZW46Z2hzX2Zvcl9hY21lL2FwcA==",
		"{secret:A}:{secret:B}": "a-value:{github}",
		"Token {other} {":       "Token {other} {",
	}
	for template, want := range cases {
		got, err := p.expand(context.Background(), template, "acme/app")
		if err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", template, got, err, want)
		}
	}
}

func TestOnlyThePathsOfGitNameARepository(t *testing.T) {
	cases := map[string]string{
		"/acme/app.git/info/refs":        "acme/app",
		"/acme/app/git-upload-pack":      "acme/app",
		"/acme/app.git/git-receive-pack": "acme/app",
		"/acme/app.git/info/lfs/objects": "acme/app",
		"/acme/app":                      "",
		"/acme/app/blob/main/info/refs":  "",
		"/info/refs":                     "",
	}
	for path, want := range cases {
		got, ok := gitRepository(path)
		if got != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", path, got, ok, want)
		}
	}
}

func TestAFailedCredentialStopsTheRequestWithAReason(t *testing.T) {
	cases := map[error]int{
		Refused("the grant gives no access to acme/x"): http.StatusForbidden,
		ErrAway:                           http.StatusServiceUnavailable,
		ErrNoGrant:                        http.StatusServiceUnavailable,
		errors.New("the vault is locked"): http.StatusBadGateway,
	}
	for err, status := range cases {
		w := httptest.NewRecorder()
		fail(w, err)
		if w.Code != status || !strings.Contains(strings.ToLower(w.Body.String()), "munikey") {
			t.Errorf("%v: %d %q", err, w.Code, w.Body.String())
		}
	}
}

func TestTheCAMakesALeafForEachHostAndKeepsItsKeyPrivate(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(filepath.Join(dir, wire.CAKeyName))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the key has mode %v", info.Mode())
	}
	leaf, err := ca.Leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := os.ReadFile(filepath.Join(dir, wire.CAName))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "api.github.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "evil.example"}); err == nil {
		t.Fatal("the leaf of one host serves another")
	}
	again, err := LoadCA(dir)
	if err != nil || !again.cert.Equal(ca.cert) {
		t.Fatalf("a second load made a new CA: %v", err)
	}
}

func TestEnvPrintsNothingWithoutAnEgressGrant(t *testing.T) {
	dir := t.TempDir()
	var out strings.Builder
	if err := Env(dir, &out, nil); err != nil || out.Len() != 0 {
		t.Fatalf("no grant: %q %v", out.String(), err)
	}
	file := wire.GrantFile{Version: wire.Version, Expires: time.Now().Add(time.Hour)}
	data, _ := json.Marshal(file)
	_ = os.WriteFile(filepath.Join(dir, wire.GrantName), data, 0o600)
	if err := Env(dir, &out, nil); err != nil || out.Len() != 0 {
		t.Fatalf("no egress: %q %v", out.String(), err)
	}
	file.Services.Egress = &wire.Egress{Env: map[string]string{"GH_TOKEN": "munikey-placeholder"}}
	data, _ = json.Marshal(file)
	_ = os.WriteFile(filepath.Join(dir, wire.GrantName), data, 0o600)
	started := false
	if err := Env(dir, &out, func() error { started = true; return errors.New("no daemon") }); err != nil || out.Len() != 0 || !started {
		t.Fatalf("no daemon: %q %v %v", out.String(), err, started)
	}
}

func TestAShellQuoteKeepsEachCharacter(t *testing.T) {
	if got := shellQuote(`it's $HOME`); got != `'it'"'"'s $HOME'` {
		t.Fatal(got)
	}
	if got := mergeList(" example.com,localhost,", "localhost", "127.0.0.1"); got != "localhost,127.0.0.1,example.com" {
		t.Fatal(got)
	}
}
