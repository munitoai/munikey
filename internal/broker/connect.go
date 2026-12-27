package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/config"
	"github.com/munitoai/munikey/internal/github"
	"github.com/munitoai/munikey/internal/mcpauth"
	"github.com/munitoai/munikey/internal/oauth"
	"github.com/munitoai/munikey/internal/source"
)

// Connector runs the flows of `munikey connect`. Each flow ends in the person's browser, at a callback on this Mac,
// and leaves a connection in connections.json and its secret in the Keychain. The person creates no app by hand: a
// GitHub App comes from the manifest flow, and Munikey registers itself at each MCP server.
type Connector struct {
	// Address is where the callbacks arrive. GitHub and Linear send the browser back to it.
	Address   string
	GitHubWeb string
	GitHubAPI string
	HTTP      *http.Client
	Resolver  *source.Resolver
	// SecretRef names where a secret of a connection goes: the Keychain on a Mac.
	SecretRef func(name string) string
	Path      string
	// MunitoAuth is where `munito login` saves its key.
	MunitoAuth string
	OnChange   func()
	Now        func() time.Time

	mu     sync.Mutex
	flows  map[string]*flow
	server *http.Server
}

// FlowView is what the command line and the app see of a flow.
type FlowView struct {
	State   string `json:"state"`
	Service string `json:"service"`
	Name    string `json:"name,omitempty"`
	URL     string `json:"url,omitempty"`
	// Status is waiting, done or failed.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`
	// App is the slug of the GitHub App that the flow installs again, such as munikey-acme, or empty for a new app.
	App string `json:"app,omitempty"`
}

type flow struct {
	FlowView
	owner    string
	started  time.Time
	verifier string
	oauth    *oauth.Client
	mcp      *config.MCPConnection
	github   *config.GitHubConnection
}

// ConnectRequest starts a flow: github, mcp with the URL of a remote MCP server, or linear, which is mcp with the URL
// of Linear's. Owner names a GitHub organization, or nothing for the person's own account. Name names the MCP server,
// or comes from its host, such as linear from mcp.linear.app.
type ConnectRequest struct {
	Service string `json:"service"`
	Owner   string `json:"owner,omitempty"`
	URL     string `json:"url,omitempty"`
	Name    string `json:"name,omitempty"`
}

// KeyRequest keeps an API key. Preset names a known API, such as openai, and fills each other field but the key.
type KeyRequest struct {
	Preset string `json:"preset,omitempty"`
	Name   string `json:"name,omitempty"`
	Host   string `json:"host,omitempty"`
	Header string `json:"header,omitempty"`
	Value  string `json:"value,omitempty"`
	Key    string `json:"key"`
	// From names where the service reads the key itself: munito-login, the key that `munito login` saved.
	From string `json:"from,omitempty"`
}

// AddKey keeps an API key in the Keychain, with the rule that the egress proxy uses for it. The key never reaches a
// file, and the sandbox gets only a placeholder.
func (c *Connector) AddKey(ctx context.Context, req KeyRequest) (ConnectionView, error) {
	if req.Preset != "" {
		preset, ok := config.KeyPresets[req.Preset]
		if !ok {
			return ConnectionView{}, refusal(fmt.Sprintf("no preset %q: Munikey knows %s", req.Preset, strings.Join(presetNames(), ", ")))
		}
		req.Name, req.Host, req.Header, req.Value = preset.Name, preset.Host, preset.Header, preset.Value
	}
	if req.Header == "" {
		req.Header = "Authorization"
	}
	if req.Value == "" {
		req.Value = "Bearer {secret:" + req.Name + "}"
	}
	if req.From == "munito-login" {
		saved, err := c.munitoLogin()
		if err != nil {
			return ConnectionView{}, err
		}
		req.Key = saved.APIKey
		if saved.Host != "" {
			req.Host = saved.Host
		}
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		return ConnectionView{}, refusal("give the key")
	}
	conn := config.KeyConnection{Secret: c.SecretRef("key-" + req.Name), Host: strings.ToLower(req.Host), Header: req.Header,
		Value: req.Value, Connected: c.Now()}
	if err := config.CheckKey(req.Name, conn); err != nil {
		return ConnectionView{}, refusal(err.Error())
	}
	if err := c.Resolver.Set(ctx, conn.Secret, key); err != nil {
		return ConnectionView{}, fmt.Errorf("store the key: %w", err)
	}
	if err := c.save(func(conns *config.Connections) {
		if conns.Keys == nil {
			conns.Keys = map[string]*config.KeyConnection{}
		}
		conns.Keys[req.Name] = &conn
	}); err != nil {
		return ConnectionView{}, err
	}
	c.changed()
	return keyView(req.Name, &conn), nil
}

// munitoSaved is the key that `munito login` saved, and the host of its API.
type munitoSaved struct {
	APIKey string
	Host   string
}

// munitoLogin reads ~/.config/munito/auth.json, where `munito login` saves its key.
func (c *Connector) munitoLogin() (munitoSaved, error) {
	base, key, err := readMunitoAuth(c.MunitoAuth)
	if err != nil {
		return munitoSaved{}, refusal("no key of munito login: run munito login first")
	}
	host := base
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	return munitoSaved{APIKey: key, Host: host}, nil
}

func presetNames() []string {
	names := make([]string, 0, len(config.KeyPresets))
	for name := range config.KeyPresets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func keyView(name string, k *config.KeyConnection) ConnectionView {
	title := name
	for _, preset := range config.KeyPresets {
		if preset.Name == name && preset.Host == k.Host {
			title = preset.Title
		}
	}
	return ConnectionView{Service: name, Kind: "key", Host: k.Host, Title: title, Connected: true, Since: k.Connected,
		Detail: k.Host + " · " + name}
}

// ConnectionView is what the app shows of one connection.
type ConnectionView struct {
	// Service is github, or the name of an MCP server.
	Service string `json:"service"`
	Kind    string `json:"kind"`
	URL     string `json:"url,omitempty"`
	// Host is the site of the service, whose icon the app shows.
	Host string `json:"host,omitempty"`
	// Suggestion names a key that is one click away, such as munito-login, while it is not connected.
	Suggestion string `json:"suggestion,omitempty"`
	// Repositories and Permissions are those of a GitHub App, for the editor of profiles.
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`
	All          bool              `json:"all,omitempty"`
	Title        string            `json:"title"`
	Connected    bool              `json:"connected"`
	Detail       string            `json:"detail,omitempty"`
	Manage       string            `json:"manage,omitempty"`
	Since        time.Time         `json:"since,omitzero"`
}

const flowLife = 15 * time.Minute

// NewConnector makes the connector of a daemon, with the real GitHub and Linear.
func NewConnector(home, configPath string) *Connector {
	return &Connector{
		Address:   "127.0.0.1:8721",
		GitHubWeb: "https://github.com",
		GitHubAPI: "https://api.github.com",
		HTTP:      &http.Client{Timeout: 30 * time.Second},
		Resolver:  source.New(nil),
		SecretRef: func(name string) string {
			if runtime.GOOS == "darwin" {
				return "keychain:munikey/" + name
			}
			return "file:" + filepath.Join(home, "secrets", name)
		},
		Path:       config.ConnectionsPath(configPath),
		MunitoAuth: munitoAuthPath(),
		Now:        time.Now,
	}
}

func munitoAuthPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "munito", "auth.json")
}

// Start starts a flow, and gives the page that the person opens.
func (c *Connector) Start(ctx context.Context, req ConnectRequest) (FlowView, error) {
	f := &flow{owner: strings.TrimSpace(req.Owner), started: c.Now()}
	f.State, f.Service, f.Status = randomText(16), req.Service, "waiting"
	switch req.Service {
	case "github":
		if f.owner != "" && !githubName(f.owner) {
			return FlowView{}, refusal(fmt.Sprintf("%q is not a GitHub organization name", f.owner))
		}
		f.URL = "http://" + c.Address + "/github/start?state=" + f.State
		if f.owner == "" {
			conns, err := config.LoadConnections(c.Path)
			if err != nil {
				return FlowView{}, err
			}
			// The person has an app, so the flow keeps it and installs it again: after a move of the app to an
			// organization, or after an uninstall. The installation callback then reads the installation with the key
			// of the app, as after a new app.
			if g := conns.GitHub; g != nil && g.Slug != "" && g.ClientID != "" && g.PrivateKey != "" {
				app := *g
				f.github, f.App = &app, g.Slug
				f.URL = c.GitHubWeb + "/apps/" + g.Slug + "/installations/new?state=" + f.State
			}
		}
	case "mcp", "linear":
		if req.Service == "linear" {
			req.URL, req.Name = config.LinearMCP, "linear"
			f.Service = "mcp"
		}
		if err := c.startMCP(ctx, f, req); err != nil {
			return FlowView{}, err
		}
	default:
		return FlowView{}, refusal(fmt.Sprintf("Munikey cannot connect %q: it connects github, and mcp with a URL", req.Service))
	}
	if err := c.listen(); err != nil {
		return FlowView{}, err
	}
	c.mu.Lock()
	c.flows[f.State] = f
	c.mu.Unlock()
	time.AfterFunc(flowLife, func() { c.finish(f, "", errors.New("the flow ran out of time")) })
	return f.FlowView, nil
}

// startMCP registers Munikey at the OAuth server of an MCP server, and makes the page of the sign-in.
func (c *Connector) startMCP(ctx context.Context, f *flow, req ConnectRequest) error {
	address, err := url.Parse(req.URL)
	if err != nil || address.Host == "" || (address.Scheme != "https" && !(address.Scheme == "http" && loopback(address.Hostname()))) {
		return refusal(fmt.Sprintf("%q is not the https address of an MCP server", req.URL))
	}
	name := req.Name
	if name == "" {
		name = NameFromHost(address.Hostname())
	}
	if !config.MCPName(name) {
		return refusal(fmt.Sprintf("name the MCP server of %s with --name, in lowercase letters, digits and dashes", req.URL))
	}
	server, err := mcpauth.Discover(ctx, c.HTTP, req.URL)
	if err != nil {
		return fmt.Errorf("%s has no OAuth sign-in that Munikey can find: %w", req.URL, err)
	}
	scopes := server.Scopes
	clientID, err := mcpauth.Register(ctx, c.HTTP, server, "Munikey", c.callback("/mcp/callback"), scopes)
	if err != nil {
		return err
	}
	f.oauth = oauth.New(clientID, server.Authorize, server.Token, server.Revocation, server.Resource)
	var challenge string
	f.verifier, challenge = pkce()
	f.mcp = &config.MCPConnection{ClientID: clientID, URL: req.URL, Authorize: server.Authorize, TokenURL: server.Token,
		RevokeURL: server.Revocation, Resource: server.Resource, Scopes: scopes}
	f.Name = name
	f.URL = f.oauth.AuthorizeURL(c.callback("/mcp/callback"), scopes, f.State, challenge)
	return nil
}

// NameFromHost names an MCP server after its host: linear for mcp.linear.app, notion for mcp.notion.com.
func NameFromHost(host string) string {
	labels := strings.Split(strings.ToLower(host), ".")
	if len(labels) < 2 || net.ParseIP(host) != nil {
		return ""
	}
	for _, label := range labels[:len(labels)-1] {
		switch label {
		case "mcp", "api", "www", "server", "remote":
			continue
		}
		return label
	}
	return ""
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// Flow reports one flow.
func (c *Connector) Flow(state string) (FlowView, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.flows[state]
	if !ok {
		return FlowView{}, false
	}
	return f.FlowView, true
}

// Connections lists GitHub and Linear, connected or not.
func (c *Connector) Connections() ([]ConnectionView, error) {
	conns, err := config.LoadConnections(c.Path)
	if err != nil {
		return nil, err
	}
	github := ConnectionView{Service: "github", Kind: "github", Title: "GitHub", Host: "github.com"}
	if g := conns.GitHub; g != nil {
		github.Connected, github.Since = true, g.Connected
		repositories := fmt.Sprintf("%d repositories", len(g.Repositories))
		if len(g.Repositories) == 1 {
			repositories = "1 repository"
		}
		if g.All {
			repositories = "all repositories"
		}
		github.Detail = g.Owner + " · " + repositories
		github.Repositories, github.Permissions, github.All = g.Repositories, g.Permissions, g.All
		github.Manage = c.GitHubWeb + "/apps/" + g.Slug + "/installations/new"
	}
	views := []ConnectionView{github}
	names := make([]string, 0, len(conns.MCP))
	for name := range conns.MCP {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		m := conns.MCP[name]
		title := config.MCPTitle(name)
		host := m.URL
		if u, err := url.Parse(m.URL); err == nil && u.Host != "" {
			host = u.Host
		}
		views = append(views, ConnectionView{Service: name, Kind: "mcp", URL: m.URL, Host: host, Title: title, Connected: true,
			Since: m.Connected, Detail: host})
	}
	keys := make([]string, 0, len(conns.Keys))
	for name := range conns.Keys {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		views = append(views, keyView(name, conns.Keys[name]))
	}
	// The key that munito login saved is one click away.
	munito := config.KeyPresets["munito"]
	if _, connected := conns.Keys[munito.Name]; !connected {
		if saved, err := c.munitoLogin(); err == nil {
			views = append(views, ConnectionView{Service: munito.Name, Kind: "key", Host: saved.Host, Title: munito.Title,
				Detail: "the key of munito login", Suggestion: "munito-login"})
		}
	}
	return views, nil
}

// Disconnect forgets a connection and deletes its secret. A GitHub App stays at GitHub until the person deletes it.
func (c *Connector) Disconnect(ctx context.Context, service string) error {
	conns, err := config.LoadConnections(c.Path)
	if err != nil {
		return err
	}
	var ref string
	switch service {
	case "github":
		if conns.GitHub == nil {
			return nil
		}
		ref, conns.GitHub = conns.GitHub.PrivateKey, nil
	default:
		if k := conns.Keys[service]; k != nil {
			ref = k.Secret
			delete(conns.Keys, service)
			break
		}
		m := conns.MCP[service]
		if m == nil {
			return refusal(fmt.Sprintf("no connection %q", service))
		}
		ref = m.Token
		delete(conns.MCP, service)
	}
	if err := conns.Save(c.Path); err != nil {
		return err
	}
	c.changed()
	return c.Resolver.Delete(ctx, ref)
}

func (c *Connector) callback(path string) string { return "http://" + c.Address + path }

// listen starts the callback server, if it does not run.
func (c *Connector) listen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flows == nil {
		c.flows = map[string]*flow{}
	}
	if c.server != nil {
		return nil
	}
	listener, err := net.Listen("tcp", c.Address)
	if err != nil {
		return fmt.Errorf("Munikey waits for the browser at %s, and another program uses it: %w", c.Address, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /github/start", c.githubStart)
	mux.HandleFunc("GET /github/created", c.githubCreated)
	mux.HandleFunc("GET /github/installed", c.githubInstalled)
	mux.HandleFunc("GET /mcp/callback", c.mcpCallback)
	c.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	server := c.server
	go func() { _ = server.Serve(listener) }()
	return nil
}

// finish ends a flow, and stops the callback server when no flow waits.
func (c *Connector) finish(f *flow, detail string, err error) {
	c.mu.Lock()
	if f.Status != "waiting" {
		c.mu.Unlock()
		return
	}
	if err != nil {
		f.Status, f.Error = "failed", err.Error()
		log.Printf("connect %s: %v", f.Service, err)
	} else {
		f.Status, f.Detail = "done", detail
	}
	for state, other := range c.flows {
		if other.Status != "waiting" && c.Now().Sub(other.started) > 2*flowLife {
			delete(c.flows, state)
		}
	}
	c.mu.Unlock()
	// The browser still loads the last page, so the server stops a moment later, when no flow waits then.
	time.AfterFunc(5*time.Second, c.stopIdle)
	c.changed()
}

func (c *Connector) stopIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range c.flows {
		if f.Status == "waiting" {
			return
		}
	}
	if c.server != nil {
		_ = c.server.Close()
		c.server = nil
	}
}

func (c *Connector) changed() {
	if c.OnChange != nil {
		c.OnChange()
	}
}

func (c *Connector) waiting(r *http.Request, service string) (*flow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.flows[r.URL.Query().Get("state")]
	if !ok || f.Service != service || f.Status != "waiting" {
		return nil, false
	}
	return f, true
}

// githubStart sends the manifest of a new app to GitHub. GitHub takes a manifest only in a form that the browser
// posts, so this page posts it.
func (c *Connector) githubStart(w http.ResponseWriter, r *http.Request) {
	f, ok := c.waiting(r, "github")
	if !ok {
		page(w, http.StatusNotFound, "This link is old", "Run munikey connect github again.")
		return
	}
	name := "Munikey " + f.owner
	if f.owner == "" {
		name = "Munikey " + strings.ToLower(randomText(4))
	}
	manifest, _ := json.Marshal(map[string]any{
		"name":            truncate(name, 34),
		"url":             "https://github.com/munitoai/munikey",
		"description":     "Just-in-time access for agents. Munikey mints short tokens of this app for the agents in your sandboxes, after your approval.",
		"public":          false,
		"redirect_url":    c.callback("/github/created"),
		"setup_url":       c.callback("/github/installed"),
		"hook_attributes": map[string]any{"url": "https://github.com/munitoai/munikey", "active": false},
		"default_permissions": map[string]string{
			"contents": "write", "pull_requests": "write", "issues": "write", "workflows": "write",
			"actions": "read", "checks": "read", "statuses": "read", "metadata": "read",
		},
		"default_events": []string{},
	})
	action := c.GitHubWeb + "/settings/apps/new"
	if f.owner != "" {
		action = c.GitHubWeb + "/organizations/" + f.owner + "/settings/apps/new"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = startPage.Execute(w, map[string]string{"Action": action + "?state=" + f.State, "Manifest": string(manifest)})
}

// githubCreated takes the new app and its key, then sends the person to install it.
func (c *Connector) githubCreated(w http.ResponseWriter, r *http.Request) {
	f, ok := c.waiting(r, "github")
	if !ok {
		page(w, http.StatusNotFound, "This link is old", "Run munikey connect github again.")
		return
	}
	minter := github.NewMinter(c.GitHubAPI)
	minter.HTTP = c.HTTP
	app, err := minter.Convert(r.Context(), r.URL.Query().Get("code"))
	if err != nil {
		c.fail(w, f, err)
		return
	}
	ref := c.SecretRef("github-app-" + app.Slug)
	if err := c.Resolver.Set(r.Context(), ref, app.PEM); err != nil {
		c.fail(w, f, fmt.Errorf("store the key of the app: %w", err))
		return
	}
	c.mu.Lock()
	f.github = &config.GitHubConnection{Owner: app.Owner.Login, AppID: app.ID, Slug: app.Slug, ClientID: app.ClientID,
		PrivateKey: ref, Permissions: app.Permissions, API: c.GitHubAPI}
	c.mu.Unlock()
	http.Redirect(w, r, c.GitHubWeb+"/apps/"+app.Slug+"/installations/new?state="+f.State, http.StatusFound)
}

// githubInstalled reads the installation, lists its repositories with one token, and keeps the connection.
func (c *Connector) githubInstalled(w http.ResponseWriter, r *http.Request) {
	f, ok := c.waiting(r, "github")
	if !ok {
		f, ok = c.onlyGitHubFlow()
	}
	if !ok || f.github == nil {
		page(w, http.StatusNotFound, "This link is old", "Run munikey connect github again.")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("installation_id"), 10, 64)
	if err != nil {
		c.fail(w, f, errors.New("GitHub gave no installation"))
		return
	}
	conn, err := c.readInstallation(r.Context(), *f.github, id)
	if err != nil {
		c.fail(w, f, err)
		return
	}
	conn.Connected = c.Now()
	if err := c.save(func(conns *config.Connections) { conns.GitHub = &conn }); err != nil {
		c.fail(w, f, err)
		return
	}
	detail := fmt.Sprintf("the app %s on %s, with %d repositories", conn.Slug, conn.Owner, len(conn.Repositories))
	c.finish(f, detail, nil)
	page(w, http.StatusOK, "Munikey is connected to GitHub", "Munikey uses "+detail+". You can close this tab.")
}

// readInstallation reads an installation of the app of conn with the key of the app: its account, its permissions,
// and its repositories, which one token that only reads metadata lists. Munikey revokes that token at once.
func (c *Connector) readInstallation(ctx context.Context, conn config.GitHubConnection, id int64) (config.GitHubConnection, error) {
	key, err := c.Resolver.Get(ctx, conn.PrivateKey)
	if err != nil {
		return conn, err
	}
	minter := github.NewMinter(c.GitHubAPI)
	minter.HTTP = c.HTTP
	installation, err := minter.Installation(ctx, conn.ClientID, []byte(key), id)
	if err != nil {
		return conn, err
	}
	token, err := minter.Mint(ctx, conn.ClientID, []byte(key), id, nil, map[string]string{"metadata": "read"})
	if err != nil {
		return conn, err
	}
	repositories, err := minter.Repositories(ctx, token.Value)
	_ = minter.Revoke(context.WithoutCancel(ctx), token.Value)
	if err != nil {
		return conn, err
	}
	conn.InstallationID, conn.Owner, conn.Repositories = id, installation.Account.Login, repositories
	conn.All = installation.Selection == "all"
	if installation.Permissions != nil {
		conn.Permissions = installation.Permissions
	}
	return conn, nil
}

// RefreshGitHub reads the installation of the connected app again. The person chooses the repositories of the app at
// GitHub, and GitHub tells Munikey nothing, so the connection keeps the list of its last read. With no GitHub
// connection, it does nothing.
func (c *Connector) RefreshGitHub(ctx context.Context) error {
	conns, err := config.LoadConnections(c.Path)
	if err != nil || conns.GitHub == nil {
		return err
	}
	conn, err := c.readInstallation(ctx, *conns.GitHub, conns.GitHub.InstallationID)
	if err != nil {
		return fmt.Errorf("read the installation of the app %s, or run munikey connect github to install it again: %w", conns.GitHub.Slug, err)
	}
	if err := c.save(func(all *config.Connections) { all.GitHub = &conn }); err != nil {
		return err
	}
	c.changed()
	return nil
}

func (c *Connector) onlyGitHubFlow() (*flow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var found *flow
	for _, f := range c.flows {
		if f.Service == "github" && f.Status == "waiting" && f.github != nil {
			if found != nil {
				return nil, false
			}
			found = f
		}
	}
	return found, found != nil
}

// mcpCallback trades the code for the sign-in, and keeps it in the Keychain.
func (c *Connector) mcpCallback(w http.ResponseWriter, r *http.Request) {
	f, ok := c.waiting(r, "mcp")
	if !ok {
		page(w, http.StatusNotFound, "This link is old", "Run munikey connect again.")
		return
	}
	if problem := r.URL.Query().Get("error"); problem != "" {
		c.fail(w, f, fmt.Errorf("the server refused the sign-in: %s", problem))
		return
	}
	set, err := f.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), c.callback("/mcp/callback"), f.verifier)
	if err != nil {
		c.fail(w, f, err)
		return
	}
	conn := *f.mcp
	conn.Token, conn.Connected = c.SecretRef("mcp-"+f.Name), c.Now()
	if set.Scope != "" {
		conn.Scopes = strings.Fields(strings.ReplaceAll(set.Scope, ",", " "))
	}
	data, _ := json.Marshal(set)
	if err := c.Resolver.Set(r.Context(), conn.Token, string(data)); err != nil {
		c.fail(w, f, fmt.Errorf("store the sign-in: %w", err))
		return
	}
	if err := c.save(func(conns *config.Connections) {
		if conns.MCP == nil {
			conns.MCP = map[string]*config.MCPConnection{}
		}
		conns.MCP[f.Name] = &conn
	}); err != nil {
		c.fail(w, f, err)
		return
	}
	detail := fmt.Sprintf("the MCP server %s at %s", f.Name, conn.URL)
	c.finish(f, detail, nil)
	page(w, http.StatusOK, "Munikey is connected", "Agents reach "+detail+" through Munikey. You can close this tab.")
}

func (c *Connector) save(change func(*config.Connections)) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	conns, err := config.LoadConnections(c.Path)
	if err != nil {
		return err
	}
	change(conns)
	return conns.Save(c.Path)
}

func (c *Connector) fail(w http.ResponseWriter, f *flow, err error) {
	c.finish(f, "", err)
	page(w, http.StatusBadGateway, "Munikey could not connect", err.Error())
}

var startPage = template.Must(template.New("start").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Munikey</title><style>` + pageStyle + `</style></head>
<body><main><h1>Create your Munikey app</h1>
<p>GitHub asks you to create the app, then to choose its repositories. The key of the app stays on this machine.</p>
<form id="f" method="post" action="{{.Action}}"><input type="hidden" name="manifest" value="{{.Manifest}}">
<button type="submit">Continue to GitHub</button></form></main>
<script>document.getElementById("f").submit()</script></body></html>`))

var donePage = template.Must(template.New("done").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Munikey</title><style>` + pageStyle + `</style></head>
<body><main><h1>{{.Title}}</h1><p>{{.Text}}</p></main></body></html>`))

const pageStyle = `body{font:16px -apple-system,system-ui,sans-serif;background:#f5f5f7;color:#1d1d1f;margin:0}
main{max-width:520px;margin:15vh auto;background:#fff;border-radius:14px;padding:32px;box-shadow:0 1px 3px #0002}
h1{font-size:22px;margin:0 0 12px}button{font:inherit;padding:8px 16px;border-radius:8px;border:0;background:#0071e3;color:#fff}
@media (prefers-color-scheme:dark){body{background:#1d1d1f;color:#f5f5f7}main{background:#2c2c2e}}`

func page(w http.ResponseWriter, status int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = donePage.Execute(w, map[string]string{"Title": title, "Text": text})
}

func githubName(name string) bool {
	if name == "" || len(name) > 39 || strings.HasPrefix(name, "-") || strings.HasSuffix(name, "-") {
		return false
	}
	for _, r := range name {
		if !(r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.TrimSpace(s[:n])
}

func randomText(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf))[:n]
}

func pkce() (verifier, challenge string) {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}
