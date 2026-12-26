// Package config reads the broker's file: its sources, its profiles, and where it finds the sandbox client.
package config

import (
	"errors"
	"fmt"
	"net/url"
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
	Infisical *Infisical          `toml:"infisical,omitempty"`
	Client    Client              `toml:"client,omitempty"`
	Profiles  map[string]*Profile `toml:"profiles,omitempty"`
	// Connections fill each empty github and linear section. With connections and no file, a profile "dev" uses them.
	Connections *Connections `toml:"-"`
}

// Infisical is the project that `infisical:` references read from.
type Infisical struct {
	Site         string `toml:"site,omitempty"`
	Project      string `toml:"project,omitempty"`
	Environment  string `toml:"environment,omitempty"`
	ClientID     string `toml:"client_id,omitempty"`
	ClientSecret string `toml:"client_secret,omitempty"`
}

// Client names the sandbox client binaries that the broker copies into a sandbox that has none.
type Client struct {
	LinuxAmd64 string `toml:"linux_amd64,omitempty"`
	LinuxArm64 string `toml:"linux_arm64,omitempty"`
}

// Profile is a named set of rights. A grant gives one profile to one sandbox, or to all of them.
type Profile struct {
	Name     string   `toml:"-"`
	MaxGrant Duration `toml:"max_grant,omitempty"`
	// Away says what the sandbox keeps while this Mac sleeps: tunnel, nothing, or lease, each credential in the memory
	// of its client until the credential or the grant ends. GitHub and each MCP server can choose their own.
	Away   string  `toml:"away,omitempty"`
	GitHub *GitHub `toml:"github,omitempty"`
	// MCP holds the remote MCP servers of the profile, by name.
	MCP     map[string]*MCP   `toml:"mcp,omitempty"`
	Secrets map[string]string `toml:"secrets,omitempty"`
	// Keys names connected API keys, such as OPENAI_API_KEY. Each one adds its secret and the rule of its host.
	Keys []string `toml:"keys,omitempty"`
	// Egress turns on the proxy in the sandbox, which adds credentials to requests to the hosts of the profile.
	Egress bool       `toml:"egress,omitempty"`
	HTTP   []HTTPRule `toml:"http,omitempty"`
}

// HTTPRule adds one header to each request to one host. The value names its credential: {github}, {github-basic}
// (the Basic form that git uses) or {secret:NAME}.
type HTTPRule struct {
	Host   string `toml:"host,omitempty"`
	Header string `toml:"header,omitempty"`
	Value  string `toml:"value,omitempty"`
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
	AppClientID    string            `toml:"app_client_id,omitempty"`
	PrivateKey     string            `toml:"private_key,omitempty"`
	InstallationID int64             `toml:"installation_id,omitempty"`
	Repositories   []string          `toml:"repositories,omitempty"`
	Permissions    map[string]string `toml:"permissions,omitempty"`
	Token          string            `toml:"token,omitempty"`
	Away           string            `toml:"away,omitempty"`
	API            string            `toml:"api,omitempty"`
	// Owner and Installed describe an installation whose each repository the profile gives: its account, and the
	// repositories that it had at the connection.
	Owner        string   `toml:"-"`
	Installed    []string `toml:"-"`
	AllInstalled bool     `toml:"-"`
	// InstallationAccount is the account of the installation of the connection, such as "acme".
	InstallationAccount string `toml:"-"`
	fromConnection      bool
}

// MCP reaches one remote MCP server for the agent, such as Linear's. The broker keeps its OAuth sign-in, refreshes
// it, applies the filter of tools, and never sends the token in tunnel mode. The sign-in comes from the connection
// of the same name (munikey connect mcp URL), or from an OAuth client of the person's own.
type MCP struct {
	Name       string            `toml:"-"`
	URL        string            `toml:"url,omitempty"`
	ClientID   string            `toml:"client_id,omitempty"`
	Token      string            `toml:"token,omitempty"`
	Scopes     []string          `toml:"scopes,omitempty"`
	Callback   string            `toml:"callback,omitempty"`
	Authorize  string            `toml:"authorize,omitempty"`
	TokenURL   string            `toml:"token_url,omitempty"`
	RevokeURL  string            `toml:"revoke_url,omitempty"`
	Resource   string            `toml:"resource,omitempty"`
	Params     map[string]string `toml:"authorize_params,omitempty"`
	AllowTools []string          `toml:"allow_tools,omitempty"`
	DenyTools  []string          `toml:"deny_tools,omitempty"`
	AskTools   []string          `toml:"ask_tools,omitempty"`
	Away       string            `toml:"away,omitempty"`
}

// Title is the name that a person reads: the name of the server with a capital letter, such as Notion.
func (m *MCP) Title() string { return MCPTitle(m.Name) }

// MCPTitle is the name of a server with a capital letter, such as Notion for notion.
func MCPTitle(name string) string {
	if name == "" {
		return ""
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

// LinearMCP is the address of Linear's MCP server.
const LinearMCP = "https://mcp.linear.app/mcp"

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
var ErrNoProfiles = errors.New("no profiles yet: run munikey connect github, or munikey connect mcp URL")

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
		for mcpName, m := range p.MCP {
			if m == nil {
				p.MCP[mcpName] = &MCP{}
			}
			p.MCP[mcpName].Name = mcpName
		}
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
	if p.GitHub == nil && len(p.MCP) == 0 && len(p.Secrets) == 0 {
		return fmt.Errorf("it gives nothing: add github, mcp, keys or secrets")
	}
	if p.Away == "" {
		p.Away = AwayTunnel
	}
	if err := checkAway(p.Away); err != nil {
		return err
	}
	for _, name := range p.Keys {
		if _, ok := p.Secrets[name]; !ok {
			return fmt.Errorf("no connected key %s: run munikey connect key", name)
		}
	}
	if g := p.GitHub; g != nil {
		if g.API == "" {
			g.API = "https://api.github.com"
		}
		if g.Away == "" {
			g.Away = p.Away
			// A static token stays with Munikey unless its own section asks for a lease, which the check refuses.
			if g.Token != "" {
				g.Away = AwayTunnel
			}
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
	for _, name := range p.MCPNames() {
		if err := p.MCP[name].check(p.Away); err != nil {
			return fmt.Errorf("mcp %s: %w", name, err)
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

// MCPNames lists the MCP servers of the profile in order.
func (p *Profile) MCPNames() []string {
	names := make([]string, 0, len(p.MCP))
	for name := range p.MCP {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (m *MCP) check(away string) error {
	if !MCPName(m.Name) {
		return fmt.Errorf("the name must be lowercase letters, digits and dashes")
	}
	if m.ClientID == "" || m.Token == "" {
		return fmt.Errorf("run munikey connect mcp URL --name %s, or give client_id and token", m.Name)
	}
	if m.URL == "" || m.Authorize == "" || m.TokenURL == "" {
		return fmt.Errorf("give url, authorize and token_url, or run munikey connect")
	}
	if m.Callback == "" {
		m.Callback = "http://127.0.0.1:8721/callback"
	}
	if m.Away == "" {
		m.Away = away
	}
	if err := checkAway(m.Away); err != nil {
		return err
	}
	for _, pattern := range slices.Concat(m.AllowTools, m.DenyTools, m.AskTools) {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("bad tool pattern %q", pattern)
		}
	}
	return nil
}

// MCPName says whether a name can name an MCP server: it becomes a path and a key of the configuration of an agent.
func MCPName(name string) bool {
	if name == "" || len(name) > 32 || strings.HasPrefix(name, "-") {
		return false
	}
	for _, r := range name {
		if !(r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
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

// ForeignRepository names the first repository of the profile whose account is not the account of the installation.
// GitHub mints for repositories by name only, so "acme/app" would get "app" of the installation of another account.
func (g *GitHub) ForeignRepository() string {
	if g.InstallationAccount == "" {
		return ""
	}
	for _, repo := range g.Repositories {
		if i := strings.Index(repo, "/"); i > 0 && !strings.EqualFold(repo[:i], g.InstallationAccount) {
			return repo
		}
	}
	return ""
}

// Unnamed names the first repository of a token that the profile does not name. A profile with no repositories names
// each repository of the installation.
func (g *GitHub) Unnamed(fullNames []string) string {
	if len(g.Repositories) == 0 {
		return ""
	}
	for _, name := range fullNames {
		named := false
		for _, repo := range g.Repositories {
			if strings.Contains(repo, "/") {
				named = strings.EqualFold(repo, name)
			} else {
				named = strings.EqualFold(repo, name[strings.LastIndex(name, "/")+1:])
			}
			if named {
				break
			}
		}
		if !named {
			return name
		}
	}
	return ""
}

// RepositoryNames are the names that GitHub's token request takes: without the owner.
func (g *GitHub) RepositoryNames() []string {
	names := make([]string, 0, len(g.Repositories))
	for _, repo := range g.Repositories {
		names = append(names, repo[strings.LastIndex(repo, "/")+1:])
	}
	return names
}

// Host is the host of the address of the server.
func (m *MCP) Host() string {
	if u, err := url.Parse(m.URL); err == nil {
		return u.Host
	}
	return ""
}

// Detail says who the agent acts as on the server.
func (m *MCP) Detail() string {
	if m.Params["actor"] == "app" {
		return "as the app user"
	}
	return "as you"
}

// RepositoryText names the repositories of the profile in a few words: two names and the count of the rest, or all
// the repositories of the account of the installation.
func (g *GitHub) RepositoryText() string {
	list := func(names []string) string {
		if len(names) <= 3 {
			return strings.Join(names, ", ")
		}
		return fmt.Sprintf("%s, %s and %d more", names[0], names[1], len(names)-2)
	}
	switch {
	case len(g.Repositories) > 0:
		return list(g.Repositories)
	case g.AllInstalled && g.Owner != "":
		return "all repositories of " + g.Owner
	case len(g.Installed) > 0:
		return list(g.Installed)
	case g.Owner != "":
		return "each repository of " + g.Owner
	}
	return "each repository of the installation"
}

// ServiceView describes what a profile gives for one service, for the approval panel and the app.
type ServiceView struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	// Host is the site of the service, whose icon the app shows.
	Host   string   `json:"host,omitempty"`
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
		view := ServiceView{Kind: "github", Title: "GitHub", Host: "github.com", Away: g.Away}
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
	for _, name := range p.MCPNames() {
		m := p.MCP[name]
		view := ServiceView{Kind: "mcp", Name: name, Title: m.Title(), Host: m.Host(), Detail: m.Detail(), Rights: append([]string{}, m.Scopes...), Away: m.Away}
		if len(m.AllowTools) > 0 {
			view.Rights = append(view.Rights, "only the tools "+strings.Join(m.AllowTools, ", "))
		}
		if len(m.DenyTools) > 0 {
			view.Rights = append(view.Rights, "no tools "+strings.Join(m.DenyTools, ", "))
		}
		if len(m.AskTools) > 0 {
			view.Rights = append(view.Rights, "asks before "+strings.Join(m.AskTools, ", "))
		}
		views = append(views, view)
	}
	// Each API key is a row of its own, with the host whose requests get it. The other secrets share one row.
	var others []string
	for name := range p.Secrets {
		if !slices.Contains(p.Keys, name) {
			others = append(others, name)
		}
	}
	for _, name := range p.Keys {
		host := p.keyHost(name)
		views = append(views, ServiceView{Kind: "key", Name: name, Title: KeyTitle(name, host), Host: host, Detail: name,
			Rights: []string{"added to each request to " + host}, Away: p.Away, Weak: true})
	}
	if len(others) > 0 {
		sort.Strings(others)
		views = append(views, ServiceView{Kind: "secrets", Title: "Secrets", Detail: strings.Join(others, ", "),
			Rights: []string{"one command at a time"}, Away: p.Away, Weak: true})
	}
	if hosts := p.EgressHosts(); len(hosts) > 0 {
		views = append(views, ServiceView{Kind: "egress", Title: "Egress", Detail: strings.Join(hosts, ", "),
			Rights: []string{"adds the credential to each request to these hosts"}})
	}
	return views
}

// keyHost is the host of the rule that carries a key.
func (p *Profile) keyHost(name string) string {
	for _, rule := range p.HTTP {
		if slices.Contains(secretNames(rule.Value), name) {
			return rule.Host
		}
	}
	return ""
}

// KeyTitle is the name of the service of a key, such as OpenAI, or the name of the key itself.
func KeyTitle(name, host string) string {
	for _, preset := range KeyPresets {
		if preset.Name == name && preset.Host == host {
			return preset.Title
		}
	}
	return name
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
	for _, name := range p.MCPNames() {
		m := p.MCP[name]
		part := m.Title() + " " + m.Detail()
		if len(m.Scopes) > 0 {
			part += " (" + strings.Join(m.Scopes, ", ") + ")"
		}
		parts = append(parts, part)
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
