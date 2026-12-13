// Package wire holds what the broker and the sandbox client send each other, and where the client keeps it.
package wire

import (
	"os"
	"path/filepath"
	"time"

	"github.com/munitoai/munikey/internal/channel"
	"github.com/munitoai/munikey/internal/mcp"
)

const (
	Version = 1

	// Dir is the folder of the client in the home of the sandbox user.
	Dir        = ".munikey"
	SocketName = "munikey.sock"
	GrantName  = "grant.json"
	ClientName = "munikey-client"
	// LocalName is the socket of the client daemon, for the tools of the sandbox user.
	LocalName = "local.sock"
	// The files of the egress proxy: its CA, and the CA bundle that the tools trust.
	CAName     = "ca.pem"
	CAKeyName  = "ca-key.pem"
	BundleName = "ca-bundle.pem"
	// PasswordName holds the password of the local endpoints, the proxy and MCP. Only the sandbox user reads it.
	PasswordName = "password"
	// EnvName is the script that each shell of the sandbox user reads. It runs munikey-client env.
	EnvName = "env.sh"
	// AttachName holds the ID of the current attachment, so a shell sees a new grant with no other program.
	AttachName = "attach"
	// Placeholder is the value of a variable whose real value the proxy puts into each request.
	Placeholder = "munikey-placeholder"

	// ClientHeader carries the version of the sandbox client on each request.
	ClientHeader = "Munikey-Client"
	// MCPAddress is where the client serves MCP to the agents of the sandbox.
	MCPAddress = "127.0.0.1:8719"
	// ProxyAddress is where the client serves the egress proxy.
	ProxyAddress = "127.0.0.1:8720"

	// LeaseRenewal is how long before its end the client asks for a new lease while the broker answers. The broker
	// gives a lease that lives longer than this, so each renewal gets a newer one.
	LeaseRenewal = 30 * time.Minute
)

// GrantFile is what the broker writes into the sandbox when it attaches a grant.
type GrantFile struct {
	Version  int          `json:"version"`
	Grant    string       `json:"grant"`
	Attach   string       `json:"attach"`
	Profile  string       `json:"profile"`
	Expires  time.Time    `json:"expires"`
	Keys     channel.Keys `json:"keys"`
	Services Services     `json:"services"`
}

// Services says what the grant gives, so the client knows what to ask for.
type Services struct {
	GitHub  *GitHub         `json:"github,omitempty"`
	MCP     map[string]*MCP `json:"mcp,omitempty"`
	Secrets []string        `json:"secrets,omitempty"`
	// SecretsAway is the mode of the secrets and the API keys: with lease, the client keeps each one in memory and
	// uses it while the broker is away, until the grant ends.
	SecretsAway string  `json:"secrets_away,omitempty"`
	Egress      *Egress `json:"egress,omitempty"`
}

// Egress is what the proxy in the sandbox adds to requests, and the variables that the shells get.
type Egress struct {
	Rules []Rule            `json:"rules"`
	Env   map[string]string `json:"env,omitempty"`
}

// Rule sets one header on each request to one host. The value names its credential: {github}, {github-basic} or
// {secret:NAME}.
type Rule struct {
	Host   string `json:"host"`
	Header string `json:"header"`
	Value  string `json:"value"`
	// Git limits the rule to the paths of git over HTTPS, so a page of the host gets no credential.
	Git bool `json:"git,omitempty"`
}

type GitHub struct {
	Away         string   `json:"away"`
	Repositories []string `json:"repositories,omitempty"`
}

// MCP is one remote MCP server of the grant. It holds the address and the filter, so the client can apply the filter
// itself while it uses a lease.
type MCP struct {
	Away   string     `json:"away"`
	URL    string     `json:"url"`
	Filter mcp.Filter `json:"filter"`
}

// MCPService is the service of the tokens of one MCP server, such as "mcp:linear".
func MCPService(name string) string { return "mcp:" + name }

type TokenRequest struct {
	Service    string `json:"service"`
	Repository string `json:"repository,omitempty"`
}

type TokenResponse struct {
	Token     string    `json:"token"`
	Username  string    `json:"username,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Lease     bool      `json:"lease,omitempty"`
}

type SecretRequest struct {
	Name string `json:"name"`
}

type SecretResponse struct {
	Value string `json:"value"`
	// Lease says that the client may keep the secret and use it while the broker is away, until the grant ends.
	Lease bool `json:"lease,omitempty"`
}

// Problem is the body of each refusal.
type Problem struct {
	Error string `json:"error"`
}

// ClientDir is the folder of the client: $MUNIKEY_DIR, or ~/.munikey.
func ClientDir() string {
	if dir := os.Getenv("MUNIKEY_DIR"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, Dir)
}
