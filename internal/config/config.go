// Package config reads the broker's file: its sources, its profiles, and where it finds the sandbox client.
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/munitoai/munikey/internal/wire"
)

const (
	AwayTunnel = "tunnel"
	AwayLease  = "lease"

	DefaultMaxGrant = 24 * time.Hour
	DefaultGrant    = 8 * time.Hour
)

// Config is the whole file, by default at ~/.config/munikey/munikey.toml.
type Config struct {
	Infisical *Infisical          `toml:"infisical"`
	Client    Client              `toml:"client"`
	Profiles  map[string]*Profile `toml:"profiles"`
	// Connections fill each empty github and linear section. With connections and no file, a profile "dev" uses them.
	Connections *Connections `toml:"-"`
}

// Infisical is the project that `infisical:` references read from.
type Infisical struct {
	Site         string `toml:"site"`
	Project      string `toml:"project"`
	Environment  string `toml:"environment"`
	ClientID     string `toml:"client_id"`
	ClientSecret string `toml:"client_secret"`
}

// Client names the sandbox client binaries that the broker copies into a sandbox that has none.
type Client struct {
	LinuxAmd64 string `toml:"linux_amd64"`
	LinuxArm64 string `toml:"linux_arm64"`
}

// Profile is a named set of rights. A grant gives one profile to one sandbox, or to all of them.
type Profile struct {
	Name     string            `toml:"-"`
	MaxGrant Duration          `toml:"max_grant"`
	GitHub   *GitHub           `toml:"github"`
	Linear   *Linear           `toml:"linear"`
	Secrets  map[string]string `toml:"secrets"`
	// Egress turns on the proxy in the sandbox, which adds credentials to requests to the hosts of the profile.
	Egress bool       `toml:"egress"`
	HTTP   []HTTPRule `toml:"http"`
}

// HTTPRule adds one header to each request to one host. The value names its credential: {github}, {github-basic}
// (the Basic form that git uses) or {secret:NAME}.
type HTTPRule struct {
	Host   string `toml:"host"`
	Header string `toml:"header"`
	Value  string `toml:"value"`
	// Git limits the built-in rule of github.com to the paths of git. A file cannot set it.
	Git bool `toml:"-"`
}

// Placeholder is the value of a variable whose real value the proxy adds to each request instead.
const Placeholder = wire.Placeholder

// GitHubRules are the rules that egress adds for GitHub: its API and git over HTTPS.
func GitHubRules() []HTTPRule {
	return []HTTPRule{
		{Host: "api.github.com", Header: "Authorization", Value: "Bearer {github}"},
		{Host: "uploads.github.com", Header: "Authorization", Value: "Bearer {github}"},
		{Host: "github.com", Header: "Authorization", Value: "Basic {github-basic}", Git: true},
	}
}

// Rules are the rules of the proxy for this profile: the built-in ones, then the profile's own.
func (p *Profile) Rules() []HTTPRule {
	if !p.Egress {
		return nil
	}
	var rules []HTTPRule
	if p.GitHub != nil {
		rules = append(rules, GitHubRules()...)
	}
	return append(rules, p.HTTP...)
}

// Placeholders are the variables that the sandbox gets so that tools send a request at all: the proxy puts the real
// value into the request.
func (p *Profile) Placeholders() map[string]string {
	if !p.Egress {
		return nil
	}
	vars := map[string]string{}
	if p.GitHub != nil {
		vars["GH_TOKEN"], vars["GITHUB_TOKEN"] = Placeholder, Placeholder
	}
	for _, rule := range p.HTTP {
		for _, name := range secretNames(rule.Value) {
			vars[name] = Placeholder
		}
	}
	return vars
}

func secretNames(value string) []string {
	var names []string
	for rest := value; ; {
		start := strings.Index(rest, "{secret:")
		if start < 0 {
			return names
		}
		end := strings.Index(rest[start:], "}")
		if end < 0 {
			return names
		}
		names = append(names, rest[start+len("{secret:"):start+end])
		rest = rest[start+end+1:]
	}
}

// GitHub gives tokens of a GitHub App installation, cut to the repositories and permissions of the profile.
// Token, a static token, is the weaker choice: a copy keeps all its rights until its owner changes it.
type GitHub struct {
	AppClientID    string            `toml:"app_client_id"`
	PrivateKey     string            `toml:"private_key"`
	InstallationID int64             `toml:"installation_id"`
	Repositories   []string          `toml:"repositories"`
	Permissions    map[string]string `toml:"permissions"`
	Token          string            `toml:"token"`
	Away           string            `toml:"away"`
	API            string            `toml:"api"`
	// Owner and Installed describe an installation whose each repository the profile gives: its account, and the
	// repositories that it had at the connection.
	Owner          string   `toml:"-"`
	Installed      []string `toml:"-"`
	fromConnection bool
}

// Linear reaches Linear's MCP server with an OAuth token that the broker keeps, refreshes and never sends in
// tunnel mode.
type Linear struct {
	ClientID  string   `toml:"client_id"`
	Token     string   `toml:"token"`
	Actor     string   `toml:"actor"`
	Scopes    []string `toml:"scopes"`
	Callback  string   `toml:"callback"`
	MCP       string   `toml:"mcp"`
	API       string   `toml:"api"`
	Authorize string   `toml:"authorize"`
	// TokenURL, RevokeURL and Resource name a standard OAuth server, such as the one of Linear's MCP server. Without
	// them, Munikey uses the OAuth app endpoints of Linear's API.
	TokenURL   string   `toml:"token_url"`
	RevokeURL  string   `toml:"revoke_url"`
	Resource   string   `toml:"resource"`
	AllowTools []string `toml:"allow_tools"`
	DenyTools  []string `toml:"deny_tools"`
	AskTools   []string `toml:"ask_tools"`
	Away       string   `toml:"away"`
}

// Duration reads "24h" or "90m" from the file.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	d.Duration = parsed
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// DefaultPath is ~/.config/munikey/munikey.toml, or $MUNIKEY_CONFIG.
func DefaultPath() string {
	if p := os.Getenv("MUNIKEY_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "munikey", "munikey.toml")
}

// ErrNoProfiles says that the person connected no account and wrote no file yet.
var ErrNoProfiles = errors.New("no profiles yet: run munikey connect github, or munikey connect linear")

// Load reads and checks the file, with the connections beside it. A person who connected accounts needs no file.
func Load(file string) (*Config, error) {
	conns, err := LoadConnections(ConnectionsPath(file))
	if err != nil {
		return nil, fmt.Errorf("read the connections: %w", err)
	}
	var cfg Config
	if _, err := toml.DecodeFile(file, &cfg); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", file, err)
		}
		if conns.Empty() {
			return nil, ErrNoProfiles
		}
		cfg = defaultConfig(conns)
	}
	cfg.Connections = conns
	if err := cfg.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return &cfg, nil
}

// Parse reads the file from text, for tests.
func Parse(text string) (*Config, error) {
	return ParseWith(text, nil)
}

// ParseWith reads the file from text with connections, for tests.
func ParseWith(text string, conns *Connections) (*Config, error) {
	var cfg Config
	if _, err := toml.Decode(text, &cfg); err != nil {
		return nil, err
	}
	cfg.Connections = conns
	if err := cfg.check(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Profile returns the profile with this name.
func (c *Config) Profile(name string) (*Profile, error) {
	p, ok := c.Profiles[name]
	if !ok {
		return nil, fmt.Errorf("no profile %q: the file has %s", name, strings.Join(c.ProfileNames(), ", "))
	}
	return p, nil
}

// ProfileNames lists the profiles in order.
func (c *Config) ProfileNames() []string {
	names := make([]string, 0, len(c.Profiles))
	for name := range c.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Config) check() error {
	if c.Infisical != nil {
		if c.Infisical.Site == "" {
			c.Infisical.Site = "https://app.infisical.com"
		}
		if c.Infisical.Project == "" || c.Infisical.ClientID == "" || c.Infisical.ClientSecret == "" {
			return fmt.Errorf("infisical needs project, client_id and client_secret")
		}
		for _, ref := range []string{c.Infisical.ClientID, c.Infisical.ClientSecret} {
			if strings.HasPrefix(ref, "infisical:") {
				return fmt.Errorf("infisical cannot read its own credentials from infisical")
			}
		}
	}
	if len(c.Profiles) == 0 {
		return fmt.Errorf("no profiles")
	}
	for name, p := range c.Profiles {
		p.Name = name
		p.connect(c.Connections)
		if err := p.check(); err != nil {
			return fmt.Errorf("profile %s: %w", name, err)
		}
	}
	return nil
}

func (p *Profile) check() error {
	if p.MaxGrant.Duration == 0 {
		p.MaxGrant.Duration = DefaultMaxGrant
	}
	if p.GitHub == nil && p.Linear == nil && len(p.Secrets) == 0 {
		return fmt.Errorf("it gives nothing: add github, linear or secrets")
	}
	if g := p.GitHub; g != nil {
		if g.API == "" {
			g.API = "https://api.github.com"
		}
		if g.Away == "" {
			g.Away = AwayTunnel
		}
		if err := checkAway(g.Away); err != nil {
			return fmt.Errorf("github: %w", err)
		}
		switch {
		case g.Token != "" && g.AppClientID != "":
			return fmt.Errorf("github: give app_client_id or token, not both")
		case g.Token != "":
			if g.Away == AwayLease {
				return fmt.Errorf("github: a static token is never a lease, because a copy outlives the grant")
			}
		case g.AppClientID == "" || g.PrivateKey == "" || g.InstallationID == 0:
			return fmt.Errorf("github: run munikey connect github, or give app_client_id, private_key and installation_id")
		case len(g.Permissions) == 0:
			return fmt.Errorf("github: name the permissions that the profile gives")
		case len(g.Repositories) == 0 && !g.fromConnection:
			return fmt.Errorf("github: name the repositories that the profile gives")
		}
	}
	if l := p.Linear; l != nil {
		if l.ClientID == "" || l.Token == "" {
			return fmt.Errorf("linear: run munikey connect linear, or give client_id and token")
		}
		if l.Actor == "" {
			l.Actor = "app"
		}
		if l.Actor != "app" && l.Actor != "user" {
			return fmt.Errorf("linear: actor is app or user")
		}
		if len(l.Scopes) == 0 {
			l.Scopes = []string{"read", "issues:create", "comments:create"}
		}
		if l.Callback == "" {
			l.Callback = "http://127.0.0.1:8721/callback"
		}
		if l.MCP == "" {
			l.MCP = "https://mcp.linear.app/mcp"
		}
		if l.API == "" {
			l.API = "https://api.linear.app"
		}
		if l.Authorize == "" {
			l.Authorize = "https://linear.app/oauth/authorize"
		}
		if l.Away == "" {
			l.Away = AwayTunnel
		}
		if err := checkAway(l.Away); err != nil {
			return fmt.Errorf("linear: %w", err)
		}
		for _, pattern := range slices.Concat(l.AllowTools, l.DenyTools, l.AskTools) {
			if _, err := path.Match(pattern, ""); err != nil {
				return fmt.Errorf("linear: bad tool pattern %q", pattern)
			}
		}
	}
	for name := range p.Secrets {
		if !envName(name) {
			return fmt.Errorf("secret %q is not an environment variable name", name)
		}
	}
	if len(p.HTTP) > 0 && !p.Egress {
		return fmt.Errorf("http rules need egress = true")
	}
	if p.Egress && len(p.Rules()) == 0 {
		return fmt.Errorf("egress needs a github section or an http rule")
	}
	for _, rule := range p.HTTP {
		if err := p.checkRule(rule); err != nil {
			return fmt.Errorf("http rule for %q: %w", rule.Host, err)
		}
	}
	return nil
}

func (p *Profile) checkRule(rule HTTPRule) error {
	if !hostName(rule.Host) {
		return fmt.Errorf("the host must be a plain host name, such as api.openai.com")
	}
	if rule.Header == "" || strings.ContainsAny(rule.Header, " :\r\n") {
		return fmt.Errorf("bad header name %q", rule.Header)
	}
	if strings.ContainsAny(rule.Value, "\r\n") {
		return fmt.Errorf("the value has a line break")
	}
	names := secretNames(rule.Value)
	github := strings.Contains(rule.Value, "{github}") || strings.Contains(rule.Value, "{github-basic}")
	if len(names) == 0 && !github {
		return fmt.Errorf("the value names no credential: use {github}, {github-basic} or {secret:NAME}")
	}
	if github && p.GitHub == nil {
		return fmt.Errorf("the value uses GitHub, and the profile has no github section")
	}
	for _, name := range names {
		if _, ok := p.Secrets[name]; !ok {
			return fmt.Errorf("the profile has no secret %s", name)
		}
	}
	return nil
}

func hostName(host string) bool {
	if host == "" || host != strings.ToLower(host) || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, r := range host {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return strings.Contains(host, ".")
}

func checkAway(away string) error {
	if away != AwayTunnel && away != AwayLease {
		return fmt.Errorf("away is %s or %s, not %q", AwayTunnel, AwayLease, away)
	}
	return nil
}

func envName(name string) bool {
	if name == "" || (name[0] >= '0' && name[0] <= '9') {
		return false
	}
	for _, r := range name {
		if !(r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// RepositoryNames are the names that GitHub's token request takes: without the owner.
func (g *GitHub) RepositoryNames() []string {
	names := make([]string, 0, len(g.Repositories))
	for _, repo := range g.Repositories {
		names = append(names, repo[strings.LastIndex(repo, "/")+1:])
	}
	return names
}

// RepositoryText names the repositories of the profile, or says that it gives each repository of the installation.
func (g *GitHub) RepositoryText() string {
	if len(g.Repositories) > 0 {
		return strings.Join(g.Repositories, ", ")
	}
	if len(g.Installed) > 0 {
		return strings.Join(g.Installed, ", ")
	}
	if g.Owner != "" {
		return "each repository of " + g.Owner
	}
	return "each repository of the installation"
}

// ServiceView describes what a profile gives for one service, for the approval panel and the app.
type ServiceView struct {
	Kind   string   `json:"kind"`
	Title  string   `json:"title"`
	Detail string   `json:"detail,omitempty"`
	Rights []string `json:"rights,omitempty"`
	Away   string   `json:"away,omitempty"`
	// Weak marks a static credential: a copy keeps all its rights until its owner changes it.
	Weak bool `json:"weak,omitempty"`
}

// Services lists what the profile gives, one entry for each service.
func (p *Profile) Services() []ServiceView {
	var views []ServiceView
	if g := p.GitHub; g != nil {
		view := ServiceView{Kind: "github", Title: "GitHub", Away: g.Away}
		if g.Token != "" {
			view.Detail, view.Rights, view.Weak = "A static token", []string{"all the rights of the token"}, true
		} else {
			view.Detail = g.RepositoryText()
			for name, level := range g.Permissions {
				view.Rights = append(view.Rights, strings.ReplaceAll(name, "_", " ")+": "+level)
			}
			sort.Strings(view.Rights)
		}
		views = append(views, view)
	}
	if l := p.Linear; l != nil {
		view := ServiceView{Kind: "linear", Title: "Linear", Detail: "as the " + l.Actor, Rights: append([]string{}, l.Scopes...), Away: l.Away}
		if len(l.DenyTools) > 0 {
			view.Rights = append(view.Rights, "no tools "+strings.Join(l.DenyTools, ", "))
		}
		if len(l.AskTools) > 0 {
			view.Rights = append(view.Rights, "asks before "+strings.Join(l.AskTools, ", "))
		}
		views = append(views, view)
	}
	if len(p.Secrets) > 0 {
		names := make([]string, 0, len(p.Secrets))
		for name := range p.Secrets {
			names = append(names, name)
		}
		sort.Strings(names)
		views = append(views, ServiceView{Kind: "secrets", Title: "Secrets", Detail: strings.Join(names, ", "),
			Rights: []string{"one command at a time"}, Weak: true})
	}
	if hosts := p.EgressHosts(); len(hosts) > 0 {
		views = append(views, ServiceView{Kind: "egress", Title: "Egress", Detail: strings.Join(hosts, ", "),
			Rights: []string{"adds the credential to each request to these hosts"}})
	}
	return views
}

// EgressHosts are the hosts whose requests get a credential from the proxy, each one time.
func (p *Profile) EgressHosts() []string {
	var hosts []string
	for _, rule := range p.Rules() {
		if !slices.Contains(hosts, rule.Host) {
			hosts = append(hosts, rule.Host)
		}
	}
	return hosts
}

// Summary says in one line what the profile gives, for the approval prompt.
func (p *Profile) Summary() string {
	var parts []string
	if g := p.GitHub; g != nil {
		if g.Token != "" {
			parts = append(parts, "GitHub (a static token, all its rights)")
		} else {
			var perms []string
			for k, v := range g.Permissions {
				perms = append(perms, k+" "+v)
			}
			sort.Strings(perms)
			parts = append(parts, fmt.Sprintf("GitHub %s (%s)", g.RepositoryText(), strings.Join(perms, ", ")))
		}
	}
	if l := p.Linear; l != nil {
		parts = append(parts, fmt.Sprintf("Linear as %s (%s)", l.Actor, strings.Join(l.Scopes, ", ")))
	}
	if len(p.Secrets) > 0 {
		names := make([]string, 0, len(p.Secrets))
		for name := range p.Secrets {
			names = append(names, name)
		}
		sort.Strings(names)
		parts = append(parts, "secrets "+strings.Join(names, ", "))
	}
	if hosts := p.EgressHosts(); len(hosts) > 0 {
		parts = append(parts, "egress to "+strings.Join(hosts, ", "))
	}
	return strings.Join(parts, "; ")
}
