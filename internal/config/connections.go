package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Connections are the accounts that `munikey connect` set up: a GitHub App of the person, and a sign-in to each
// remote MCP server. Munikey writes the file itself. It holds IDs and references, and no credential.
type Connections struct {
	GitHub *GitHubConnection         `json:"github,omitempty"`
	MCP    map[string]*MCPConnection `json:"mcp,omitempty"`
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
func (c *Connections) Empty() bool { return c == nil || (c.GitHub == nil && len(c.MCP) == 0) }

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
