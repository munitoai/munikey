package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const full = `
[profiles.dev]
max_grant = "24h"

[profiles.dev.github]
app_client_id = "Iv23liExample"
private_key = "keychain:munikey/github-app-key"
installation_id = 42
repositories = ["acme/api", "web"]
permissions = { contents = "write", pull_requests = "write" }

# An OAuth app of Linear's API of the person's own, which acts as an app user.
[profiles.dev.mcp.linear]
url = "https://mcp.linear.app/mcp"
client_id = "linear-client"
token = "keychain:munikey/linear-dev"
authorize = "https://linear.app/oauth/authorize"
token_url = "https://api.linear.app/oauth/token"
revoke_url = "https://api.linear.app/oauth/revoke"
scopes = ["read", "issues:create", "comments:create"]
authorize_params = { actor = "app" }
deny_tools = ["delete_*"]
away = "lease"

[profiles.dev.secrets]
OPENAI_API_KEY = "env:OPENAI_API_KEY"
`

func TestAFullProfileGetsItsDefaults(t *testing.T) {
	cfg, err := Parse(full)
	if err != nil {
		t.Fatal(err)
	}
	p, err := cfg.Profile("dev")
	if err != nil {
		t.Fatal(err)
	}
	if p.MaxGrant.Duration != 24*time.Hour || p.GitHub.Away != AwayTunnel || p.GitHub.API != "https://api.github.com" {
		t.Fatalf("defaults: %+v %+v", p.MaxGrant, p.GitHub)
	}
	l := p.MCP["linear"]
	if l == nil || l.Params["actor"] != "app" || l.URL != LinearMCP || l.Away != AwayLease || l.Callback != "http://127.0.0.1:8721/callback" ||
		l.TokenURL != "https://api.linear.app/oauth/token" || l.Resource != "" || l.Detail() != "as the app user" {
		t.Fatalf("linear defaults: %+v", l)
	}
	if got := p.GitHub.RepositoryNames(); strings.Join(got, ",") != "api,web" {
		t.Fatalf("names: %v", got)
	}
	summary := p.Summary()
	for _, want := range []string{"acme/api", "contents write", "Linear as the app user", "secrets OPENAI_API_KEY"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary %q lacks %q", summary, want)
		}
	}
}

func TestTheFileRefusesAProfileThatWouldGiveTooMuchOrNothing(t *testing.T) {
	cases := map[string]string{
		"a static token as a lease": `[profiles.x.github]
token = "env:GH"
away = "lease"`,
		"an app with no repositories": `[profiles.x.github]
app_client_id = "a"
private_key = "env:K"
installation_id = 1
permissions = { contents = "read" }`,
		"an unknown away mode": `[profiles.x.linear]
client_id = "c"
token = "keychain:t"
away = "always"`,
		"a secret that is no variable name": `[profiles.x.secrets]
"MY-KEY" = "env:K"`,
		"a profile that gives nothing": `[profiles.x]
max_grant = "1h"`,
		"http rules with no egress": `[profiles.x.secrets]
K = "env:K"
[[profiles.x.http]]
host = "api.openai.com"
header = "Authorization"
value = "Bearer {secret:K}"`,
		"egress with no rules": `[profiles.x]
egress = true
[profiles.x.secrets]
K = "env:K"`,
		"a rule for a host with a port": egressRule(`host = "api.openai.com:443"
header = "Authorization"
value = "Bearer {secret:K}"`),
		"a rule that names no credential": egressRule(`host = "api.openai.com"
header = "Authorization"
value = "Bearer sk-in-the-file"`),
		"a rule with a secret outside the profile": egressRule(`host = "api.openai.com"
header = "Authorization"
value = "Bearer {secret:OTHER}"`),
		"a rule with GitHub and no github section": egressRule(`host = "ghe.example.com"
header = "Authorization"
value = "Bearer {github}"`),
		"a rule with a bad header": egressRule(`host = "api.openai.com"
header = "Authorization: x"
value = "Bearer {secret:K}"`),
		"infisical that reads itself": `[infisical]
project = "p"
client_id = "infisical:/id"
client_secret = "env:S"
[profiles.x.secrets]
A = "env:A"`,
	}
	for name, text := range cases {
		if _, err := Parse(text); err == nil {
			t.Errorf("%s: the file accepted it", name)
		}
	}
}

func TestAMissingProfileNamesTheOthers(t *testing.T) {
	cfg, err := Parse(full)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Profile("prod"); err == nil || !strings.Contains(err.Error(), "dev") {
		t.Fatalf("got %v", err)
	}
}

func egressRule(rule string) string {
	return "[profiles.x]\negress = true\n[profiles.x.secrets]\nK = \"env:K\"\n[[profiles.x.http]]\n" + rule
}

func TestEgressAddsTheGitHubRulesAndAPlaceholderForEachVariable(t *testing.T) {
	cfg, err := Parse(full + `
[[profiles.dev.http]]
host = "api.openai.com"
header = "Authorization"
value = "Bearer {secret:OPENAI_API_KEY}"
`)
	if err == nil {
		t.Fatal("the file accepted http rules with no egress")
	}
	cfg, err = Parse(strings.Replace(full, `max_grant = "24h"`, "max_grant = \"24h\"\negress = true", 1) + `
[[profiles.dev.http]]
host = "api.openai.com"
header = "Authorization"
value = "Bearer {secret:OPENAI_API_KEY}"
`)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Profile("dev")
	if got := strings.Join(p.EgressHosts(), ","); got != "api.github.com,uploads.github.com,github.com,api.openai.com" {
		t.Fatalf("hosts %s", got)
	}
	vars := p.Placeholders()
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY"} {
		if vars[name] != Placeholder {
			t.Fatalf("placeholders %v", vars)
		}
	}
	if !strings.Contains(p.Summary(), "egress to api.github.com") {
		t.Fatalf("summary %q", p.Summary())
	}
	for _, rule := range p.Rules() {
		if rule.Host == "github.com" && !rule.Git {
			t.Fatal("the rule of github.com reaches each page")
		}
	}
}

func TestTheExampleFileIsValid(t *testing.T) {
	data, err := os.ReadFile("../../examples/munikey.toml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(string(data)); err == nil || !strings.Contains(err.Error(), "munikey connect github") {
		t.Fatalf("with no connection: %v", err)
	}
	conns := &Connections{
		GitHub: &GitHubConnection{Owner: "acme", ClientID: "Iv1", PrivateKey: "keychain:munikey/github-app-x", InstallationID: 7,
			Permissions: map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}},
		MCP: map[string]*MCPConnection{"linear": {ClientID: "dcr-1", Token: "keychain:munikey/mcp-linear", URL: LinearMCP,
			Authorize: "https://mcp.linear.app/authorize", TokenURL: "https://mcp.linear.app/token", Resource: LinearMCP,
			Scopes: []string{"read", "write"}}},
	}
	cfg, err := ParseWith(string(data), conns)
	if err != nil {
		t.Fatal(err)
	}
	p, err := cfg.Profile("dev")
	if err != nil || len(p.EgressHosts()) != 4 || p.GitHub.InstallationID != 7 || p.MCP["linear"].ClientID != "dcr-1" || p.MCP["linear"].Detail() != "as you" {
		t.Fatalf("the example profile: %+v %v", p, err)
	}
	if strings.Join(p.GitHub.Repositories, ",") != "acme/app,acme/infra" || p.GitHub.Permissions["contents"] != "write" {
		t.Fatalf("the profile lost its own narrowing: %+v", p.GitHub)
	}
}

func TestWithNoFileTheConnectionsMakeTheProfileDev(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "munikey.toml")
	if _, err := Load(file); !errors.Is(err, ErrNoProfiles) {
		t.Fatalf("nothing connected: %v", err)
	}
	conns := &Connections{GitHub: &GitHubConnection{Owner: "acme", ClientID: "Iv1", PrivateKey: "keychain:munikey/k", InstallationID: 7,
		Repositories: []string{"acme/app"}, Permissions: map[string]string{"contents": "read", "issues": "write", "metadata": "read"}}}
	if err := conns.Save(ConnectionsPath(file)); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Profile("dev")
	// The default permissions stop at what the app has: it can only read the code.
	if p.GitHub.Away != AwayLease || !p.Egress || len(p.GitHub.Repositories) != 0 || p.GitHub.Permissions["contents"] != "read" ||
		p.GitHub.Permissions["issues"] != "write" || p.GitHub.Permissions["pull_requests"] != "" || len(p.MCP) != 0 {
		t.Fatalf("the profile dev: %+v", p.GitHub)
	}
	if !strings.Contains(p.Summary(), "GitHub acme/app") {
		t.Fatalf("summary %q", p.Summary())
	}
}

func TestAProfileNamesOnlyRepositoriesOfTheAccountOfTheInstallation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "munikey.toml")
	conns := &Connections{GitHub: &GitHubConnection{Owner: "acme", ClientID: "Iv1", PrivateKey: "keychain:munikey/k", InstallationID: 7,
		All: true, Permissions: map[string]string{"contents": "write", "metadata": "read"}}}
	if err := conns.Save(ConnectionsPath(file)); err != nil {
		t.Fatal(err)
	}
	profile := "[profiles.dev.github]\nrepositories = [\"acme/app\", \"other/app\"]\npermissions = { contents = \"read\" }\n"
	if err := os.WriteFile(file, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Profile("dev")
	// GitHub mints by name only, so "other/app" would give "acme/app" under another name.
	if p.GitHub.InstallationAccount != "acme" || p.GitHub.ForeignRepository() != "other/app" {
		t.Fatalf("the installation account %q, the foreign repository %q", p.GitHub.InstallationAccount, p.GitHub.ForeignRepository())
	}
	// GitHub ignores the case of a name, and a name with no account is a repository of the installation.
	g := &GitHub{InstallationAccount: "Acme", Repositories: []string{"acme/App", "infra"}}
	if repo := g.ForeignRepository(); repo != "" {
		t.Fatalf("foreign %q", repo)
	}
	for _, c := range []struct {
		names []string
		want  string
	}{
		{[]string{"acme/app", "acme/infra"}, ""},
		{[]string{"ACME/APP"}, ""},
		{[]string{"acme/app", "other/app"}, "other/app"},
		{[]string{"acme/secret-plans"}, "acme/secret-plans"},
		{nil, ""},
	} {
		if got := g.Unnamed(c.names); got != c.want {
			t.Errorf("unnamed of %v: %q, want %q", c.names, got, c.want)
		}
	}
	// A profile with no repositories gives each repository of the installation.
	if got := (&GitHub{}).Unnamed([]string{"acme/anything"}); got != "" {
		t.Fatalf("a profile with no repositories: %q", got)
	}
}

func TestAnyMCPServerComesFromItsConnection(t *testing.T) {
	conns := &Connections{MCP: map[string]*MCPConnection{}}
	conns.MCP["linear"] = &MCPConnection{ClientID: "dcr-1", Token: "keychain:munikey/mcp-linear", URL: LinearMCP,
		Authorize: "https://mcp.linear.app/authorize", TokenURL: "https://mcp.linear.app/token", Resource: LinearMCP,
		Scopes: []string{"read", "write"}}
	conns.MCP["notion"] = &MCPConnection{ClientID: "n-1", Token: "keychain:munikey/mcp-notion", URL: "https://mcp.notion.com/mcp",
		Authorize: "https://mcp.notion.com/authorize", TokenURL: "https://mcp.notion.com/token", Resource: "https://mcp.notion.com/mcp"}
	cfg, err := ParseWith(`
[profiles.work]
[profiles.work.mcp.notion]
deny_tools = ["delete-*"]
[profiles.work.mcp.linear]
away = "lease"
`, conns)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := cfg.Profile("work")
	if p.MCP["notion"].ClientID != "n-1" || p.MCP["notion"].URL != "https://mcp.notion.com/mcp" || p.MCP["linear"].Away != AwayLease {
		t.Fatalf("the servers: %+v %+v", p.MCP["notion"], p.MCP["linear"])
	}
	if !strings.Contains(p.Summary(), "Linear as you") || !strings.Contains(p.Summary(), "Notion as you") || strings.Contains(p.Summary(), "()") {
		t.Fatalf("summary %q", p.Summary())
	}
	if _, err := ParseWith("[profiles.x.mcp.sentry]\n", conns); err == nil || !strings.Contains(err.Error(), "munikey connect mcp URL --name sentry") {
		t.Fatalf("a server with no connection: %v", err)
	}
	if _, err := ParseWith("[profiles.x.mcp.Bad_Name]\n", conns); err == nil {
		t.Fatal("a bad name")
	}
}

func TestTheAppEditsAProfileAndKeepsWhatItDoesNotEdit(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "munikey.toml")
	conns := &Connections{
		GitHub: &GitHubConnection{Owner: "acme", ClientID: "Iv1", PrivateKey: "keychain:munikey/k", InstallationID: 7, All: true,
			Permissions: map[string]string{"contents": "write", "pull_requests": "write", "issues": "write", "metadata": "read"}},
		MCP: map[string]*MCPConnection{"linear": {ClientID: "dcr-1", Token: "keychain:munikey/mcp-linear", URL: LinearMCP,
			Authorize: "https://mcp.linear.app/authorize", TokenURL: "https://mcp.linear.app/token", Resource: LinearMCP}},
		Keys: map[string]*KeyConnection{"MUNITO_API_KEY": {Secret: "keychain:munikey/key-MUNITO_API_KEY", Host: "api.munito.ai",
			Header: "Authorization", Value: "Bearer {secret:MUNITO_API_KEY}"}},
	}
	if err := conns.Save(ConnectionsPath(file)); err != nil {
		t.Fatal(err)
	}

	// With no file, the app edits the profile dev of the connections, and the save writes the file.
	cfg, exists, err := LoadRaw(file)
	if err != nil || exists || len(cfg.Edits()) != 1 || cfg.Edits()[0].Name != "dev" {
		t.Fatalf("no file: %+v %v %v", cfg, exists, err)
	}
	edit := cfg.Edits()[0]
	if edit.Away != AwayLease {
		t.Fatalf("the profile dev keeps working while the Mac sleeps: %q", edit.Away)
	}
	edit.Name, edit.MaxGrant, edit.Away = "work", "4h", AwayTunnel
	edit.GitHub = &GitHubEdit{Repositories: []string{"acme/app"}, Permissions: map[string]string{"contents": "read"}}
	edit.MCP["linear"].DenyTools = []string{"delete_*"}
	if err := cfg.Apply("dev", edit); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(file); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	p, err := loaded.Profile("work")
	if err != nil || p.MaxGrant.Duration != 4*time.Hour || p.GitHub.Repositories[0] != "acme/app" || p.GitHub.Permissions["contents"] != "read" ||
		p.MCP["linear"].DenyTools[0] != "delete_*" || p.Secrets["MUNITO_API_KEY"] == "" || !slices.Contains(p.EgressHosts(), "api.munito.ai") ||
		p.Away != AwayTunnel || p.GitHub.Away != AwayTunnel || p.MCP["linear"].Away != AwayTunnel {
		t.Fatalf("after the edit: %+v %v", p, err)
	}
	if views := p.Services(); views[len(views)-2].Title != "Munito" || views[len(views)-2].Host != "api.munito.ai" {
		t.Fatalf("the key row: %+v", views)
	}
	written, _ := os.ReadFile(file)
	if strings.Contains(string(written), "client_id") || strings.Contains(string(written), "Iv1") {
		t.Fatalf("the file holds what the connections fill in:\n%s", written)
	}

	// A part that the app does not edit stays: a secret of the file and its rule.
	text := string(written) + "\n[profiles.work.secrets]\nFOO = \"env:FOO\"\n\n[[profiles.work.http]]\nhost = \"api.example.com\"\nheader = \"X-Key\"\nvalue = \"{secret:FOO}\"\n"
	_ = os.WriteFile(file, []byte(text), 0o600)
	cfg, _, _ = LoadRaw(file)
	edit = cfg.Edits()[0]
	if len(edit.Custom) != 2 {
		t.Fatalf("custom %v", edit.Custom)
	}
	edit.MaxGrant = "2h"
	if err := cfg.Apply("work", edit); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(file); err != nil {
		t.Fatal(err)
	}
	written, _ = os.ReadFile(file)
	if !strings.Contains(string(written), `FOO = "env:FOO"`) || !strings.Contains(string(written), "api.example.com") {
		t.Fatalf("the edit lost a part of the file:\n%s", written)
	}

	// A key that is not connected fails the check, and the file stays.
	edit.Keys = append(edit.Keys, "OPENAI_API_KEY")
	_ = cfg.Apply("work", edit)
	if err := cfg.Save(file); err == nil || !strings.Contains(err.Error(), "OPENAI_API_KEY") {
		t.Fatalf("a key that is not connected: %v", err)
	}
	if after, _ := os.ReadFile(file); string(after) != string(written) {
		t.Fatal("a failed save changed the file")
	}
	if err := cfg.Apply("", ProfileEdit{Name: "Bad Name"}); err == nil {
		t.Fatal("a bad name")
	}

	// Without its last profile, the file goes, and the profile dev of the connections applies again.
	delete(cfg.Profiles, "work")
	if err := cfg.Save(file); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("the file stayed: %v", err)
	}
}

func TestTheProfileChoosesWhatTheSandboxKeepsWhileTheMacSleeps(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "munikey.toml")
	conns := &Connections{
		GitHub: &GitHubConnection{Owner: "acme", ClientID: "Iv1", PrivateKey: "keychain:munikey/k", InstallationID: 7, All: true,
			Permissions: map[string]string{"contents": "write"}},
		MCP: map[string]*MCPConnection{"linear": {ClientID: "dcr-1", Token: "keychain:munikey/mcp-linear", URL: LinearMCP,
			Authorize: "https://mcp.linear.app/authorize", TokenURL: "https://mcp.linear.app/token", Resource: LinearMCP}},
		Keys: map[string]*KeyConnection{"OPENAI_API_KEY": {Secret: "keychain:munikey/key-OPENAI_API_KEY", Host: "api.openai.com",
			Header: "Authorization", Value: "Bearer {secret:OPENAI_API_KEY}"}},
	}
	if err := conns.Save(ConnectionsPath(file)); err != nil {
		t.Fatal(err)
	}

	// With no file, each credential of the profile dev is a lease.
	cfg, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	dev, _ := cfg.Profile("dev")
	if dev.Away != AwayLease || dev.GitHub.Away != AwayLease || dev.MCP["linear"].Away != AwayLease {
		t.Fatalf("the profile dev: %q %q %q", dev.Away, dev.GitHub.Away, dev.MCP["linear"].Away)
	}
	for _, view := range dev.Services() {
		if view.Kind != "egress" && view.Away != AwayLease {
			t.Errorf("%s is not a lease", view.Title)
		}
	}

	// A service can choose its own mode, and a static GitHub token stays with Munikey.
	_ = os.WriteFile(file, []byte(`
[profiles.mixed]
away = "lease"
[profiles.mixed.github]
token = "env:GITHUB_TOKEN"
[profiles.mixed.mcp.linear]
away = "tunnel"
`), 0o600)
	cfg, err = Load(file)
	if err != nil {
		t.Fatal(err)
	}
	mixed, _ := cfg.Profile("mixed")
	if mixed.Away != AwayLease || mixed.GitHub.Away != AwayTunnel || mixed.MCP["linear"].Away != AwayTunnel {
		t.Fatalf("the profile mixed: %q %q %q", mixed.Away, mixed.GitHub.Away, mixed.MCP["linear"].Away)
	}

	// The app edits the mode of the whole profile. A mode of one service shows as a custom part, and stays.
	raw, _, _ := LoadRaw(file)
	edit := raw.Edits()[0]
	if edit.Away != AwayLease || !slices.Contains(edit.Custom, "Linear in tunnel mode") {
		t.Fatalf("edit %+v", edit)
	}
	edit.MaxGrant = "2h"
	if err := raw.Apply("mixed", edit); err != nil {
		t.Fatal(err)
	}
	if raw.Profiles["mixed"].MCP["linear"].Away != AwayTunnel {
		t.Fatal("the edit dropped the mode of Linear")
	}
	edit.Away = "sometimes"
	if err := raw.Apply("mixed", edit); err == nil {
		t.Fatal("a mode that does not exist")
	}
}
