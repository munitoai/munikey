package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

// Connections are the accounts that `munikey connect` set up: a GitHub App of the person, and a sign-in to each
// remote MCP server. Munikey writes the file itself. It holds IDs and references, and no credential.
type Connections struct {
	GitHub *GitHubConnection         `json:"github,omitempty"`
	MCP    map[string]*MCPConnection `json:"mcp,omitempty"`
	// Keys are API keys by the name of their variable, such as OPENAI_API_KEY. Each one has the rule of its host.
	Keys map[string]*KeyConnection `json:"keys,omitempty"`
	// Linear is where an older file kept the sign-in of Linear's MCP server. Munikey reads it as MCP["linear"].
	Linear *MCPConnection `json:"linear,omitempty"`
}

// GitHubConnection is a GitHub App that the person made with one click, and its installation.
type GitHubConnection struct {
	Owner          string `json:"owner"`
	AppID          int64  `json:"app_id"`
	Slug           string `json:"slug"`
	ClientID       string `json:"client_id"`
	PrivateKey     string `json:"private_key"`
	InstallationID int64  `json:"installation_id"`
	// Repositories are the ones that the person chose at the installation. All says that the person chose each
	// repository of the owner, also the ones made later.
	Repositories []string          `json:"repositories,omitempty"`
	All          bool              `json:"all,omitempty"`
	Permissions  map[string]string `json:"permissions"`
	API          string            `json:"api,omitempty"`
	Connected    time.Time         `json:"connected"`
}

// MCPConnection is a sign-in to a remote MCP server, with a client that Munikey registered for itself.
type MCPConnection struct {
	ClientID  string    `json:"client_id"`
	Token     string    `json:"token"`
	URL       string    `json:"url"`
	OldURL    string    `json:"mcp,omitempty"`
	Authorize string    `json:"authorize"`
	TokenURL  string    `json:"token_url"`
	RevokeURL string    `json:"revoke_url,omitempty"`
	Resource  string    `json:"resource"`
	Scopes    []string  `json:"scopes"`
	Connected time.Time `json:"connected"`
}

// KeyConnection is an API key in the Keychain, and the header that the egress proxy sets with it on each request to
// its host. The sandbox gets only a placeholder in the variable.
type KeyConnection struct {
	Secret    string    `json:"secret"`
	Host      string    `json:"host"`
	Header    string    `json:"header"`
	Value     string    `json:"value"`
	Connected time.Time `json:"connected"`
}

// KeyPreset is a known API: where its key goes, so the person gives only the key.
type KeyPreset struct {
	Name, Title, Host, Header, Value string
}

// KeyPresets are the APIs whose rules Munikey knows. Each value names the key as {secret:NAME}.
var KeyPresets = map[string]KeyPreset{
	"openai":    {"OPENAI_API_KEY", "OpenAI", "api.openai.com", "Authorization", "Bearer {secret:OPENAI_API_KEY}"},
	"anthropic": {"ANTHROPIC_API_KEY", "Anthropic", "api.anthropic.com", "x-api-key", "{secret:ANTHROPIC_API_KEY}"},
	"gemini":    {"GEMINI_API_KEY", "Gemini", "generativelanguage.googleapis.com", "x-goog-api-key", "{secret:GEMINI_API_KEY}"},
	"munito":    {"MUNITO_API_KEY", "Munito", "api.munito.ai", "Authorization", "Bearer {secret:MUNITO_API_KEY}"},
}

// ConnectionsPath is connections.json beside the file of the profiles.
func ConnectionsPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "connections.json")
}

// LoadConnections reads the connections. A missing file holds none.
func LoadConnections(path string) (*Connections, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Connections{}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Connections
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if c.Linear != nil {
		if c.MCP == nil {
			c.MCP = map[string]*MCPConnection{}
		}
		if c.MCP["linear"] == nil {
			c.MCP["linear"] = c.Linear
		}
		c.Linear = nil
	}
	for _, m := range c.MCP {
		if m.URL == "" {
			m.URL, m.OldURL = m.OldURL, ""
		}
	}
	return &c, nil
}

// Save writes the connections in one step, readable by the person only.
func (c *Connections) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Empty says that no account is connected.
func (c *Connections) Empty() bool {
	return c == nil || (c.GitHub == nil && len(c.MCP) == 0 && len(c.Keys) == 0)
}

// DefaultPermissions are what a profile with no permissions of its own gets from a GitHub App: the rights to write
// code, pull requests and issues, when the app has them.
var DefaultPermissions = map[string]string{"contents": "write", "pull_requests": "write", "issues": "write"}

// defaultConfig is the configuration of a person who connected accounts and wrote no file: one profile "dev" with
// each connected account. GitHub tokens are leases, so agents keep working for up to an hour while the Mac sleeps.
func defaultConfig(c *Connections) Config {
	p := &Profile{}
	if c.GitHub != nil {
		p.GitHub = &GitHub{Away: AwayLease}
		p.Egress = true
	}
	for name := range c.MCP {
		if p.MCP == nil {
			p.MCP = map[string]*MCP{}
		}
		p.MCP[name] = &MCP{}
	}
	for name := range c.Keys {
		p.Keys = append(p.Keys, name)
	}
	sort.Strings(p.Keys)
	return Config{Profiles: map[string]*Profile{"dev": p}}
}

// connect fills the empty fields of a profile from the connections.
func (p *Profile) connect(c *Connections) {
	if c == nil {
		return
	}
	if g, conn := p.GitHub, c.GitHub; g != nil && conn != nil && g.Token == "" && g.AppClientID == "" {
		g.AppClientID, g.PrivateKey, g.InstallationID, g.fromConnection = conn.ClientID, conn.PrivateKey, conn.InstallationID, true
		if g.API == "" {
			g.API = conn.API
		}
		// With no repositories of its own, a profile gets each repository of the installation. GitHub then mints
		// for the installation as the person keeps it, also after the person adds a repository there.
		if len(g.Repositories) == 0 {
			g.Owner, g.Installed = conn.Owner, append([]string{}, conn.Repositories...)
		}
		if len(g.Permissions) == 0 {
			g.Permissions = map[string]string{}
			// Each default stops at the level that the app has.
			for name, level := range DefaultPermissions {
				switch has := conn.Permissions[name]; {
				case has == "":
				case has == "read" || level == "read":
					g.Permissions[name] = "read"
				default:
					g.Permissions[name] = level
				}
			}
		}
	}
	// Each key that the profile names brings its secret, its placeholder and the rule of its host.
	for _, name := range p.Keys {
		key := c.Keys[name]
		if key == nil {
			continue
		}
		if p.Secrets == nil {
			p.Secrets = map[string]string{}
		}
		if p.Secrets[name] == "" {
			p.Secrets[name] = key.Secret
		}
		p.Egress = true
		p.HTTP = append(p.HTTP, HTTPRule{Host: key.Host, Header: key.Header, Value: key.Value})
	}
	for name, m := range p.MCP {
		conn := c.MCP[name]
		if conn == nil || m.ClientID != "" || m.Token != "" {
			continue
		}
		m.ClientID, m.Token, m.TokenURL, m.RevokeURL, m.Resource = conn.ClientID, conn.Token, conn.TokenURL, conn.RevokeURL, conn.Resource
		m.Authorize = conn.Authorize
		if m.URL == "" {
			m.URL = conn.URL
		}
		if len(m.Scopes) == 0 {
			m.Scopes = append([]string{}, conn.Scopes...)
		}
	}

}

// CheckKey checks a key before Munikey keeps it: a variable name, a plain host, a header name, and a value that names
// the key as {secret:NAME}.
func CheckKey(name string, key KeyConnection) error {
	if !envName(name) {
		return fmt.Errorf("%q is not an environment variable name", name)
	}
	p := &Profile{Secrets: map[string]string{name: key.Secret}, Egress: true}
	rule := HTTPRule{Host: key.Host, Header: key.Header, Value: key.Value}
	if err := p.checkRule(rule); err != nil {
		return err
	}
	if !slices.Contains(secretNames(key.Value), name) {
		return fmt.Errorf("the value must name the key as {secret:%s}", name)
	}
	return nil
}
