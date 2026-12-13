package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestEnvRemovesTheVariablesOfAnEndedGrantAndKeepsThePersonsOwn(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUNIKEY_VARS", "HTTPS_PROXY GH_TOKEN OPENAI_API_KEY SSL_CERT_FILE NODE_USE_ENV_PROXY")
	t.Setenv("MUNIKEY_ATTACH", "a_old")
	t.Setenv("HTTPS_PROXY", "http://munikey:pw@"+wire.ProxyAddress)
	t.Setenv("GH_TOKEN", wire.Placeholder)
	t.Setenv("OPENAI_API_KEY", "set-by-the-person")
	t.Setenv("SSL_CERT_FILE", filepath.Join(dir, wire.BundleName))
	t.Setenv("NODE_USE_ENV_PROXY", "1")
	var out strings.Builder
	if err := Env(dir, &out, nil); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"unset HTTPS_PROXY\n", "unset GH_TOKEN\n", "unset SSL_CERT_FILE\n", "unset NODE_USE_ENV_PROXY\n",
		"unset MUNIKEY_VARS\n", "unset MUNIKEY_ATTACH\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("env lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "OPENAI_API_KEY") || strings.Contains(got, "export") {
		t.Fatalf("env changed a variable of the person:\n%s", got)
	}

	// A grant with no egress names its attachment, so the next shell does not ask again.
	file := wire.GrantFile{Version: wire.Version, Attach: "a_new", Expires: time.Now().Add(time.Hour)}
	data, _ := json.Marshal(file)
	_ = os.WriteFile(filepath.Join(dir, wire.GrantName), data, 0o600)
	out.Reset()
	if err := Env(dir, &out, nil); err != nil || !strings.HasSuffix(out.String(), "export MUNIKEY_ATTACH='a_new'\n") {
		t.Fatalf("no egress: %q %v", out.String(), err)
	}
}

func TestTheStdioBridgeCarriesEachMessageAndKeepsTheSession(t *testing.T) {
	var mu sync.Mutex
	sessions := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var head struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &head)
		mu.Lock()
		sessions[head.Method] = r.Header.Get("Mcp-Session-Id")
		mu.Unlock()
		switch {
		case strings.Contains(string(body), `"initialize"`):
			w.Header().Set("Mcp-Session-Id", "s-1")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case strings.Contains(string(body), `"notifications/initialized"`):
			w.WriteHeader(http.StatusAccepted)
		case strings.Contains(string(body), `"tools/list"`):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\ndata: \"result\":{}}\n\n")
		default:
			http.Error(w, "the grant has ended", http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	local := &Local{HTTP: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}}}}
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":"x","method":"tools/call"}` + "\n")
	var out strings.Builder
	if err := MCPStdio(context.Background(), local, "linear", in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || lines[0] != `{"jsonrpc":"2.0","id":1,"result":{}}` {
		t.Fatalf("lines %q", lines)
	}
	joined := strings.Join(lines[1:], "\n")
	if !strings.Contains(joined, `{"jsonrpc":"2.0","id":2,"result":{}}`) {
		t.Fatalf("the stream: %q", lines)
	}
	if !strings.Contains(joined, `"id":"x"`) || !strings.Contains(joined, "the grant has ended") {
		t.Fatalf("the failed call: %q", lines)
	}
	mu.Lock()
	defer mu.Unlock()
	if sessions["initialize"] != "" || sessions["tools/list"] != "s-1" || sessions["notifications/initialized"] != "s-1" {
		t.Fatalf("sessions %q", sessions)
	}
}

func TestWireGivesEachAgentTheServerOnceAndUnwireTakesOnlyItsOwn(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	bin := filepath.Join(home, ".local", "bin")
	_ = os.MkdirAll(bin, 0o755)
	calls := filepath.Join(home, "claude-calls")
	// A fake Claude Code: it has no server at first, and records each call.
	_ = os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\necho \"$*\" >> "+calls+"\n[ \"$2\" = get ] && exit 1\nexit 0\n"), 0o755)
	t.Setenv("PATH", "/usr/bin:/bin")
	_ = os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".codex", "config.toml"), []byte("# my settings\nmodel = \"gpt-5\"\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"other":{"command":"x"}}}`), 0o600)
	_ = os.MkdirAll(filepath.Join(home, ".gemini"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(`{"theme":"dark","mcpServers":{"linear":{"url":"https://mine"}}}`), 0o600)

	const self = "/root/.munikey/bin/munikey-client"
	var out strings.Builder
	if err := Wire(context.Background(), dir, self, []string{"linear"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := Wire(context.Background(), dir, self, []string{"linear"}, &out); err != nil {
		t.Fatal(err)
	}
	codex, _ := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if !strings.HasPrefix(string(codex), "# my settings\nmodel = \"gpt-5\"\n") || strings.Count(string(codex), "[mcp_servers.linear]") != 1 ||
		!strings.Contains(string(codex), `command = "`+self+`"`) {
		t.Fatalf("codex:\n%s", codex)
	}
	cursor, _ := os.ReadFile(filepath.Join(home, ".cursor", "mcp.json"))
	if !strings.Contains(string(cursor), `"other"`) || !strings.Contains(string(cursor), self) {
		t.Fatalf("cursor: %s", cursor)
	}
	gemini, _ := os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if !strings.Contains(string(gemini), "https://mine") || strings.Contains(string(gemini), self) {
		t.Fatalf("gemini kept its own server? %s", gemini)
	}
	recorded, _ := os.ReadFile(calls)
	if strings.Count(string(recorded), "mcp add --scope user linear -- "+self+" mcp linear") != 1 {
		t.Fatalf("claude calls:\n%s", recorded)
	}

	if err := Unwire(context.Background(), dir, self, &out); err != nil {
		t.Fatal(err)
	}
	codex, _ = os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if string(codex) != "# my settings\nmodel = \"gpt-5\"\n" {
		t.Fatalf("codex after unwire:\n%q", codex)
	}
	cursor, _ = os.ReadFile(filepath.Join(home, ".cursor", "mcp.json"))
	if !strings.Contains(string(cursor), `"other"`) || strings.Contains(string(cursor), self) {
		t.Fatalf("cursor after unwire: %s", cursor)
	}
	gemini, _ = os.ReadFile(filepath.Join(home, ".gemini", "settings.json"))
	if !strings.Contains(string(gemini), "https://mine") {
		t.Fatalf("unwire took the person's own server: %s", gemini)
	}
	recorded, _ = os.ReadFile(calls)
	if !strings.Contains(string(recorded), "mcp remove --scope user linear") {
		t.Fatalf("claude calls:\n%s", recorded)
	}
	if _, err := os.Stat(filepath.Join(dir, wiredName)); !os.IsNotExist(err) {
		t.Fatalf("the record stayed: %v", err)
	}
}
