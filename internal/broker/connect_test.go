package broker

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/munitoai/munikey/internal/client"
	"github.com/munitoai/munikey/internal/config"
)

// fakeGitHubWeb is the web site and the API of GitHub for the manifest flow, on one server.
type fakeGitHubWeb struct {
	t        *testing.T
	pem      string
	mu       sync.Mutex
	manifest map[string]any
	minted   int
	scopes   []string
	// conversions counts the new apps, and account is the account of installation 7 ("acme" when empty).
	conversions int
	account     string
	// repos are the repositories of installation 7 (acme/app and acme/web when empty).
	repos []string
}

func (f *fakeGitHubWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/settings/apps/new"):
		_ = r.ParseForm()
		_ = json.Unmarshal([]byte(r.PostForm.Get("manifest")), &f.manifest)
		redirect, _ := f.manifest["redirect_url"].(string)
		http.Redirect(w, r, redirect+"?code=the-code&state="+r.URL.Query().Get("state"), http.StatusFound)
	case r.Method == http.MethodPost && r.URL.Path == "/app-manifests/the-code/conversions":
		f.conversions++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "slug": "munikey-acme", "client_id": "Iv1acme", "pem": f.pem,
			"owner": map[string]any{"login": "acme"}, "permissions": map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}})
	case r.Method == http.MethodGet && r.URL.Path == "/apps/munikey-acme/installations/new":
		setup, _ := f.manifest["setup_url"].(string)
		http.Redirect(w, r, setup+"?installation_id=7&setup_action=install&state="+r.URL.Query().Get("state"), http.StatusFound)
	case r.Method == http.MethodGet && r.URL.Path == "/app/installations/7":
		account := f.account
		if account == "" {
			account = "acme"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "account": map[string]any{"login": account}, "repository_selection": "selected",
			"permissions": map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}})
	case r.Method == http.MethodPost && r.URL.Path == "/app/installations/7/access_tokens":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.minted++
		f.scopes = append(f.scopes, fmt.Sprint(body["repositories"]))
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": fmt.Sprintf("ghs_c%d", f.minted), "expires_at": time.Now().Add(time.Hour)})
	case r.Method == http.MethodGet && r.URL.Path == "/installation/repositories":
		repos := f.repos
		if len(repos) == 0 {
			repos = []string{"acme/app", "acme/web"}
		}
		list := []map[string]string{}
		for _, name := range repos {
			list = append(list, map[string]string{"full_name": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(list), "repositories": list})
	case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
		w.WriteHeader(http.StatusNoContent)
	default:
		f.t.Errorf("fake GitHub: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

// fakeLinearMCP is Linear's MCP server with its OAuth server, which registers clients itself.
type fakeLinearMCP struct {
	t         *testing.T
	url       string
	mu        sync.Mutex
	challenge string
	bearers   []string
}

func (f *fakeLinearMCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		_ = json.NewEncoder(w).Encode(map[string]any{"resource": f.url + "/mcp", "authorization_servers": []string{f.url}, "scopes_supported": []string{"read", "write"}})
	case "/.well-known/oauth-authorization-server":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.url, "authorization_endpoint": f.url + "/authorize",
			"token_endpoint": f.url + "/token", "registration_endpoint": f.url + "/register", "revocation_endpoint": f.url + "/revoke"})
	case "/register":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["token_endpoint_auth_method"] != "none" {
			f.t.Errorf("registration %v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": "dcr-1"})
	case "/authorize":
		q := r.URL.Query()
		if q.Get("client_id") != "dcr-1" || q.Get("resource") != f.url+"/mcp" || q.Get("scope") != "read write" || q.Get("actor") != "" {
			f.t.Errorf("authorize %v", q)
		}
		f.challenge = q.Get("code_challenge")
		http.Redirect(w, r, q.Get("redirect_uri")+"?code=lin-code&state="+q.Get("state"), http.StatusFound)
	case "/token":
		_ = r.ParseForm()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge || r.PostForm.Get("resource") != f.url+"/mcp" {
			f.t.Errorf("token %v", r.PostForm)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "lin-access-1", "refresh_token": "lin-refresh-1", "expires_in": 3600, "scope": "read write"})
	case "/mcp":
		f.bearers = append(f.bearers, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"list_issues"}]}}`)
	default:
		f.t.Errorf("fake Linear: unexpected %s %s", r.Method, r.URL)
	}
}

// browser plays the person: it opens the page, posts the form of the start page, and follows each redirect.
func browser(t *testing.T, start string) string {
	t.Helper()
	resp, err := http.Get(start)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if form := regexp.MustCompile(`action="([^"]+)"[^>]*><input type="hidden" name="manifest" value="([^"]*)"`).FindStringSubmatch(string(body)); form != nil {
		resp, err = http.PostForm(html.UnescapeString(form[1]), url.Values{"manifest": {html.UnescapeString(form[2])}})
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	return string(body)
}

func TestConnectMakesTheAppsAndAGrantNeedsNoFile(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	dir := shortDir(t)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	gh := &fakeGitHubWeb{t: t, pem: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
	ghServer := httptest.NewServer(gh)
	defer ghServer.Close()
	lin := &fakeLinearMCP{t: t}
	linServer := httptest.NewServer(lin)
	defer linServer.Close()
	lin.url = linServer.URL

	// The person has no file of profiles, only the connections that this test makes.
	fakeClient := filepath.Join(filepath.Dir(r.d.ConfigPath), "client")
	r.d.ConfigPath = filepath.Join(dir, "munikey.toml")
	r.d.ClientBinary = func(*config.Config, string) (string, error) { return fakeClient, nil }
	conn := NewConnector(r.d.Home, r.d.ConfigPath)
	conn.Address, conn.GitHubWeb, conn.GitHubAPI = freeAddress(t), ghServer.URL, ghServer.URL
	conn.SecretRef = func(name string) string { return "file:" + filepath.Join(dir, "secrets", name) }
	conn.MunitoAuth = filepath.Join(dir, "no-munito-login")
	r.d.Connector = conn
	r.d.init()
	if profiles, err := r.d.Profiles(); err != nil || len(profiles) != 0 {
		t.Fatalf("with nothing connected: %+v %v", profiles, err)
	}
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-c"}); err == nil || !strings.Contains(err.Error(), "munikey connect github") {
		t.Fatalf("a grant with nothing connected: %v", err)
	}

	flow, err := conn.Start(ctx, ConnectRequest{Service: "github", Owner: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	if page := browser(t, flow.URL); !strings.Contains(page, "connected to GitHub") {
		t.Fatalf("the last page: %s", page)
	}
	if view, _ := conn.Flow(flow.State); view.Status != "done" || !strings.Contains(view.Detail, "munikey-acme on acme, with 2 repositories") {
		t.Fatalf("the flow %+v", view)
	}
	if gh.manifest["setup_url"] != "http://"+conn.Address+"/github/installed" || gh.manifest["public"] != false {
		t.Fatalf("manifest %v", gh.manifest)
	}
	if stored, _ := os.ReadFile(filepath.Join(dir, "secrets", "github-app-munikey-acme")); string(stored) != gh.pem {
		t.Fatal("the key of the app is not in its secret")
	}
	saved, _ := os.ReadFile(config.ConnectionsPath(r.d.ConfigPath))
	if strings.Contains(string(saved), "PRIVATE KEY") {
		t.Fatal("connections.json holds the key")
	}

	// A server on a loopback address has no name in its host, so the request names it.
	if _, err := conn.Start(ctx, ConnectRequest{Service: "mcp", URL: linServer.URL + "/mcp"}); err == nil || !strings.Contains(err.Error(), "--name") {
		t.Fatalf("a server with no name: %v", err)
	}
	flow, err = conn.Start(ctx, ConnectRequest{Service: "mcp", URL: linServer.URL + "/mcp", Name: "linear"})
	if err != nil {
		t.Fatal(err)
	}
	if page := browser(t, flow.URL); !strings.Contains(page, "Munikey is connected") {
		t.Fatalf("the last page: %s", page)
	}
	if stored, _ := os.ReadFile(filepath.Join(dir, "secrets", "mcp-linear")); !strings.Contains(string(stored), "lin-refresh-1") {
		t.Fatal("the sign-in is not in its secret")
	}
	views, _ := conn.Connections()
	if len(views) != 2 || !views[0].Connected || !views[1].Connected {
		t.Fatalf("connections %+v", views)
	}

	// With no file, the profile "dev" gives both accounts, and a grant uses them.
	profiles, err := r.d.Profiles()
	if err != nil || len(profiles) != 1 || profiles[0].Name != "dev" || !strings.Contains(profiles[0].Summary, "acme/app, acme/web") ||
		!strings.Contains(profiles[0].Summary, "egress to api.github.com") {
		t.Fatalf("profiles %+v %v", profiles, err)
	}
	if _, err := r.d.Start(ctx, StartRequest{Profile: "dev", Target: "sbx-c"}); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, "sbx-c")
	token, err := c.Token(ctx, "github", "acme/web")
	if err != nil || !strings.HasPrefix(token.Token, "ghs_c") || !token.Lease {
		t.Fatalf("a token of the connected app: %+v %v", token, err)
	}
	// The profile names no repositories, so GitHub mints for the installation as the person keeps it.
	if last := gh.scopes[len(gh.scopes)-1]; last != "<nil>" {
		t.Fatalf("the mint named repositories: %s", last)
	}
	req, _ := http.NewRequest(http.MethodPost, client.URL("/v1/mcp/linear"), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	lin.mu.Lock()
	bearers := strings.Join(lin.bearers, ",")
	lin.mu.Unlock()
	if bearers != "Bearer lin-access-1" {
		t.Fatalf("Linear's MCP server got %q", bearers)
	}

	// A second connect keeps the app and its key, and installs the app again, such as after its move to an
	// organization.
	gh.mu.Lock()
	gh.account = "acme-labs"
	gh.mu.Unlock()
	flow, err = conn.Start(ctx, ConnectRequest{Service: "github"})
	if err != nil {
		t.Fatal(err)
	}
	if flow.App != "munikey-acme" || flow.URL != ghServer.URL+"/apps/munikey-acme/installations/new?state="+flow.State {
		t.Fatalf("the second flow %+v", flow)
	}
	if page := browser(t, flow.URL); !strings.Contains(page, "connected to GitHub") {
		t.Fatalf("the last page: %s", page)
	}
	gh.mu.Lock()
	conversions := gh.conversions
	gh.mu.Unlock()
	conns, _ := config.LoadConnections(config.ConnectionsPath(r.d.ConfigPath))
	if conversions != 1 || conns.GitHub.Slug != "munikey-acme" || conns.GitHub.Owner != "acme-labs" || conns.GitHub.InstallationID != 7 ||
		!strings.HasSuffix(conns.GitHub.PrivateKey, "github-app-munikey-acme") {
		t.Fatalf("after the second connect: %d apps, %+v", conversions, conns.GitHub)
	}

	// The person chooses other repositories at GitHub, and a refresh reads them. The time of the connection stays.
	gh.mu.Lock()
	gh.repos = []string{"acme-labs/api"}
	gh.mu.Unlock()
	if err := conn.RefreshGitHub(ctx); err != nil {
		t.Fatal(err)
	}
	refreshed, _ := config.LoadConnections(config.ConnectionsPath(r.d.ConfigPath))
	if strings.Join(refreshed.GitHub.Repositories, ",") != "acme-labs/api" || !refreshed.GitHub.Connected.Equal(conns.GitHub.Connected) ||
		refreshed.GitHub.PrivateKey != conns.GitHub.PrivateKey {
		t.Fatalf("after the refresh: %+v", refreshed.GitHub)
	}

	// Disconnect deletes the secret, and the profile loses the account.
	if err := conn.Disconnect(ctx, "github"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets", "github-app-munikey-acme")); !os.IsNotExist(err) {
		t.Fatalf("the key stayed: %v", err)
	}
	if profiles, err := r.d.Profiles(); err != nil || strings.Contains(profiles[0].Summary, "GitHub") {
		t.Fatalf("after disconnect: %+v %v", profiles, err)
	}
	// With no GitHub connection, a refresh does nothing.
	if err := conn.RefreshGitHub(ctx); err != nil {
		t.Fatalf("a refresh with no GitHub: %v", err)
	}
}

func TestAnMCPServerIsNamedAfterItsHost(t *testing.T) {
	cases := map[string]string{
		"mcp.linear.app": "linear", "mcp.notion.com": "notion", "mcp.sentry.dev": "sentry",
		"api.githubcopilot.com": "githubcopilot", "127.0.0.1": "", "localhost": "",
	}
	for host, want := range cases {
		if got := NameFromHost(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

func TestAnAPIKeyGoesToTheKeychainAndItsRuleToTheProfile(t *testing.T) {
	dir := t.TempDir()
	conn := NewConnector(dir, filepath.Join(dir, "munikey.toml"))
	conn.SecretRef = func(name string) string { return "file:" + filepath.Join(dir, "secrets", name) }
	conn.MunitoAuth = filepath.Join(dir, "no-munito-login")
	ctx := context.Background()
	if _, err := conn.AddKey(ctx, KeyRequest{Preset: "openai", Key: " sk-the-key\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.AddKey(ctx, KeyRequest{Name: "ACME_TOKEN", Host: "api.acme.dev", Key: "acme-key"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []KeyRequest{
		{Name: "ACME_TOKEN", Host: "api.acme.dev:443", Key: "k"},
		{Name: "acme token", Host: "api.acme.dev", Key: "k"},
		{Name: "ACME_TOKEN", Host: "api.acme.dev", Value: "Bearer {secret:OTHER}", Key: "k"},
		{Preset: "openai"},
		{Preset: "nobody", Key: "k"},
	} {
		if _, err := conn.AddKey(ctx, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if stored, _ := os.ReadFile(filepath.Join(dir, "secrets", "key-OPENAI_API_KEY")); string(stored) != "sk-the-key" {
		t.Fatalf("the stored key %q", stored)
	}
	if saved, _ := os.ReadFile(config.ConnectionsPath(filepath.Join(dir, "munikey.toml"))); strings.Contains(string(saved), "sk-the-key") {
		t.Fatal("connections.json holds the key")
	}
	views, _ := conn.Connections()
	if len(views) != 3 || views[1].Title != "ACME_TOKEN" || views[2].Title != "OpenAI" || views[2].Kind != "key" {
		t.Fatalf("connections %+v", views)
	}

	// With no file, the profile dev adds each key to the requests to its host, and gives the sandbox a placeholder.
	cfg, err := config.Load(filepath.Join(dir, "munikey.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Profile("dev")
	if !p.Egress || p.Placeholders()["OPENAI_API_KEY"] != config.Placeholder || p.Placeholders()["ACME_TOKEN"] != config.Placeholder ||
		strings.Join(p.EgressHosts(), ",") != "api.acme.dev,api.openai.com" {
		t.Fatalf("the profile dev: %+v %v", p.HTTP, p.Placeholders())
	}

	if err := conn.Disconnect(ctx, "OPENAI_API_KEY"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets", "key-OPENAI_API_KEY")); !os.IsNotExist(err) {
		t.Fatalf("the key stayed: %v", err)
	}
}

func TestTheKeyOfMunitoLoginIsOneClickAway(t *testing.T) {
	dir := t.TempDir()
	conn := NewConnector(dir, filepath.Join(dir, "munikey.toml"))
	conn.SecretRef = func(name string) string { return "file:" + filepath.Join(dir, "secrets", name) }
	conn.MunitoAuth = filepath.Join(dir, "auth.json")
	if views, _ := conn.Connections(); len(views) != 1 {
		t.Fatalf("with no munito login: %+v", views)
	}
	_ = os.WriteFile(conn.MunitoAuth, []byte(`{"apiKey":"mk-saved","host":"https://api.munito.ai"}`), 0o600)
	views, _ := conn.Connections()
	if len(views) != 2 || views[1].Suggestion != "munito-login" || views[1].Connected || views[1].Host != "api.munito.ai" {
		t.Fatalf("the suggestion: %+v", views)
	}
	if _, err := conn.AddKey(context.Background(), KeyRequest{Preset: "munito", From: "munito-login"}); err != nil {
		t.Fatal(err)
	}
	if stored, _ := os.ReadFile(filepath.Join(dir, "secrets", "key-MUNITO_API_KEY")); string(stored) != "mk-saved" {
		t.Fatalf("the stored key %q", stored)
	}
	views, _ = conn.Connections()
	if len(views) != 2 || !views[1].Connected || views[1].Title != "Munito" || views[1].Suggestion != "" {
		t.Fatalf("after the click: %+v", views)
	}
}
