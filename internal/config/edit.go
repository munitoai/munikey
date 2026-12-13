package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// ProfileEdit is what the app edits of a profile. The rest of the profile, such as a static token or a secret of
// Infisical, stays as the file has it, and Custom names it.
type ProfileEdit struct {
	Name     string `json:"name"`
	MaxGrant string `json:"max_grant"`
	// Away is tunnel or lease: what the sandbox keeps while this Mac sleeps.
	Away   string              `json:"away"`
	Egress bool                `json:"egress"`
	GitHub *GitHubEdit         `json:"github,omitempty"`
	MCP    map[string]*MCPEdit `json:"mcp,omitempty"`
	Keys   []string            `json:"keys,omitempty"`
	Custom []string            `json:"custom,omitempty"`
}

// GitHubEdit narrows the GitHub App of the connection. With no repositories, the profile gives each one.
type GitHubEdit struct {
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`
}

type MCPEdit struct {
	AllowTools []string `json:"allow_tools,omitempty"`
	DenyTools  []string `json:"deny_tools,omitempty"`
	AskTools   []string `json:"ask_tools,omitempty"`
}

// LoadRaw reads the file as written, with no connection filled in and no check, for an edit. With no file, it gives
// the profile dev that the connections make, and false.
func LoadRaw(file string) (*Config, bool, error) {
	conns, err := LoadConnections(ConnectionsPath(file))
	if err != nil {
		return nil, false, err
	}
	var cfg Config
	if _, err := toml.DecodeFile(file, &cfg); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("read %s: %w", file, err)
		}
		cfg = defaultConfig(conns)
		return &cfg, false, nil
	}
	if cfg.Profiles == nil {
		cfg.Profiles = map[string]*Profile{}
	}
	return &cfg, true, nil
}

const fileHeader = `# Munikey: the profiles. The app writes this file when you edit a profile in Settings.
# A reference such as "keychain:munikey/github-app-key" names where Munikey reads a credential. No credential is here.

`

// Save checks the configuration with the connections, then writes it in one step. With no profile left, it removes
// the file, so the profile dev of the connections applies again.
func (c *Config) Save(file string) error {
	if len(c.Profiles) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	var buf bytes.Buffer
	buf.WriteString(fileHeader)
	if err := toml.NewEncoder(&buf).Encode(c); err != nil {
		return err
	}
	conns, err := LoadConnections(ConnectionsPath(file))
	if err != nil {
		return err
	}
	if _, err := ParseWith(buf.String(), conns); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

// Edits are the profiles in the form that the app edits.
func (c *Config) Edits() []ProfileEdit {
	edits := []ProfileEdit{}
	for _, name := range c.ProfileNames() {
		edits = append(edits, c.Profiles[name].edit(name))
	}
	return edits
}

func (p *Profile) edit(name string) ProfileEdit {
	e := ProfileEdit{Name: name, Away: p.Away, Egress: p.Egress, Keys: append([]string{}, p.Keys...)}
	if e.Away == "" {
		e.Away = AwayTunnel
	}
	// A service with a mode of its own keeps it. The app edits only the mode of the whole profile.
	own := func(service, away string) {
		if away != "" && away != e.Away {
			e.Custom = append(e.Custom, fmt.Sprintf("%s in %s mode", service, away))
		}
	}
	if p.MaxGrant.Duration > 0 {
		e.MaxGrant = p.MaxGrant.String()
	}
	if g := p.GitHub; g != nil {
		e.GitHub = &GitHubEdit{Repositories: g.Repositories, Permissions: g.Permissions}
		own("GitHub", g.Away)
		switch {
		case g.Token != "":
			e.Custom = append(e.Custom, "a static GitHub token")
		case g.AppClientID != "":
			e.Custom = append(e.Custom, "a GitHub App of its own")
		}
	}
	for server, m := range p.MCP {
		if e.MCP == nil {
			e.MCP = map[string]*MCPEdit{}
		}
		if m == nil {
			m = &MCP{}
		}
		e.MCP[server] = &MCPEdit{AllowTools: m.AllowTools, DenyTools: m.DenyTools, AskTools: m.AskTools}
		own(MCPTitle(server), m.Away)
		if m.ClientID != "" {
			e.Custom = append(e.Custom, "an OAuth client of its own for "+server)
		}
	}
	var secrets []string
	for secret := range p.Secrets {
		if !slices.Contains(p.Keys, secret) {
			secrets = append(secrets, secret)
		}
	}
	if len(secrets) > 0 {
		sort.Strings(secrets)
		e.Custom = append(e.Custom, "the secrets "+strings.Join(secrets, ", "))
	}
	if len(p.HTTP) > 0 {
		e.Custom = append(e.Custom, fmt.Sprintf("%d rules of the proxy", len(p.HTTP)))
	}
	return e
}

// Apply writes an edit into the configuration: a new profile when old is empty, or a change of the profile old, also
// of its name. The parts that the app does not edit stay.
func (c *Config) Apply(old string, e ProfileEdit) error {
	if !ProfileName(e.Name) {
		return fmt.Errorf("a profile name is lowercase letters, digits, dashes and underscores")
	}
	if c.Profiles == nil {
		c.Profiles = map[string]*Profile{}
	}
	p := &Profile{}
	if old != "" {
		existing, ok := c.Profiles[old]
		if !ok {
			return fmt.Errorf("no profile %q", old)
		}
		p = existing
	}
	if e.Name != old {
		if _, taken := c.Profiles[e.Name]; taken {
			return fmt.Errorf("a profile %q exists already", e.Name)
		}
		delete(c.Profiles, old)
	}
	p.MaxGrant = Duration{}
	if e.MaxGrant != "" {
		if err := p.MaxGrant.UnmarshalText([]byte(e.MaxGrant)); err != nil {
			return err
		}
	}
	if e.Away != "" {
		if err := checkAway(e.Away); err != nil {
			return err
		}
	}
	p.Away = e.Away
	p.Egress = e.Egress
	if e.GitHub == nil {
		p.GitHub = nil
	} else {
		if p.GitHub == nil {
			p.GitHub = &GitHub{}
		}
		p.GitHub.Repositories, p.GitHub.Permissions = e.GitHub.Repositories, e.GitHub.Permissions
	}
	for server := range p.MCP {
		if _, kept := e.MCP[server]; !kept {
			delete(p.MCP, server)
		}
	}
	for server, edit := range e.MCP {
		if p.MCP == nil {
			p.MCP = map[string]*MCP{}
		}
		m := p.MCP[server]
		if m == nil {
			m = &MCP{}
			p.MCP[server] = m
		}
		m.AllowTools, m.DenyTools, m.AskTools = edit.AllowTools, edit.DenyTools, edit.AskTools
	}
	p.Keys = e.Keys
	c.Profiles[e.Name] = p
	return nil
}

// ProfileName says whether a name can name a profile: it is a key of the file and a word on the command line.
func ProfileName(name string) bool {
	if name == "" || len(name) > 40 {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}
