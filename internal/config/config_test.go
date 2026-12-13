package config

import (
	"errors"
	"os"
	"path/filepath"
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
repositories = ["munitoai/munikey", "monorepo"]
permissions = { contents = "write", pull_requests = "write" }

[profiles.dev.linear]
client_id = "linear-client"
token = "keychain:munikey/linear-dev"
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
	// The older section [profiles.dev.linear] reads as mcp.linear, with an OAuth app of Linear's API.
	l := p.MCP["linear"]
	if l == nil || p.Linear != nil || l.Params["actor"] != "app" || l.URL != LinearMCP || l.Away != AwayLease ||
		l.TokenURL != "https://api.linear.app/oauth/token" || l.Resource != "" || l.Detail() != "as the app user" {
		t.Fatalf("linear defaults: %+v", l)
	}
	if got := p.GitHub.RepositoryNames(); strings.Join(got, ",") != "munikey,monorepo" {
		t.Fatalf("names: %v", got)
	}
	summary := p.Summary()
	for _, want := range []string{"munitoai/munikey", "contents write", "Linear as the app user", "secrets OPENAI_API_KEY"} {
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
		p.GitHub.Permissions["issues"] != "write" || p.GitHub.Permissions["pull_requests"] != "" || p.Linear != nil {
		t.Fatalf("the profile dev: %+v", p.GitHub)
	}
	if !strings.Contains(p.Summary(), "GitHub acme/app") {
		t.Fatalf("summary %q", p.Summary())
	}
}

func TestAnyMCPServerComesFromItsConnectionAndAnOlderFileStillReads(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "munikey.toml")
	// A file of the first release kept the sign-in of Linear under "linear", with the address under "mcp".
	_ = os.WriteFile(ConnectionsPath(file), []byte(`{"linear":{"client_id":"dcr-1","token":"keychain:munikey/linear-mcp",
		"mcp":"https://mcp.linear.app/mcp","authorize":"https://mcp.linear.app/authorize","token_url":"https://mcp.linear.app/token",
		"resource":"https://mcp.linear.app/mcp","scopes":["read","write"]}}`), 0o600)
	conns, err := LoadConnections(ConnectionsPath(file))
	if err != nil || conns.MCP["linear"] == nil || conns.MCP["linear"].URL != LinearMCP || conns.Linear != nil {
		t.Fatalf("an older file: %+v %v", conns, err)
	}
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
	if !strings.Contains(p.Summary(), "Linear as you") || !strings.Contains(p.Summary(), "notion as you") {
		t.Fatalf("summary %q", p.Summary())
	}
	if _, err := ParseWith("[profiles.x.mcp.sentry]\n", conns); err == nil || !strings.Contains(err.Error(), "munikey connect mcp URL --name sentry") {
		t.Fatalf("a server with no connection: %v", err)
	}
	if _, err := ParseWith("[profiles.x.mcp.Bad_Name]\n", conns); err == nil {
		t.Fatal("a bad name")
	}
}
