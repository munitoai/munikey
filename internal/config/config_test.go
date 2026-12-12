package config

import (
	"strings"
	"testing"
	"time"
)

const full = `
[profiles.dev]
max_grant = "24h"

[profiles.dev.github]
app_client_id = "Iv23liExample"
private_key = "keychain:munito-broker/github-app-key"
installation_id = 42
repositories = ["munitoai/broker", "monorepo"]
permissions = { contents = "write", pull_requests = "write" }

[profiles.dev.linear]
client_id = "linear-client"
token = "keychain:munito-broker/linear-dev"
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
	if got := p.GitHub.RepositoryNames(); strings.Join(got, ",") != "broker,monorepo" {
		t.Fatalf("names: %v", got)
	}
	summary := p.Summary()
	for _, want := range []string{"munitoai/broker", "contents write", "Linear as app", "secrets OPENAI_API_KEY"} {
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
