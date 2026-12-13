package config

import (
	"os"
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
	if p.Linear.Actor != "app" || p.Linear.MCP != "https://mcp.linear.app/mcp" || p.Linear.Away != AwayLease {
		t.Fatalf("linear defaults: %+v", p.Linear)
	}
	if got := p.GitHub.RepositoryNames(); strings.Join(got, ",") != "munikey,monorepo" {
		t.Fatalf("names: %v", got)
	}
	summary := p.Summary()
	for _, want := range []string{"munitoai/munikey", "contents write", "Linear as app", "secrets OPENAI_API_KEY"} {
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
	cfg, err := Parse(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := cfg.Profile("dev"); err != nil || len(p.EgressHosts()) != 4 {
		t.Fatalf("the example profile: %v", err)
	}
}
