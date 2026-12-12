// Package wire holds what the broker and the sandbox client send each other, and where the client keeps it.
package wire

import (
	"os"
	"path/filepath"
	"time"

	"github.com/munitoai/broker/internal/channel"
	"github.com/munitoai/broker/internal/mcp"
)

const (
	Version = 1

	// Dir is the folder of the client in the home of the sandbox user.
	Dir        = ".munito-broker"
	SocketName = "broker.sock"
	GrantName  = "grant.json"
	LeaseName  = "lease.json"
	ClientName = "munito-broker-client"

	// ClientHeader carries the version of the sandbox client on each request.
	ClientHeader = "Munito-Broker-Client"
	// MCPAddress is where the client serves MCP to the agents of the sandbox.
	MCPAddress = "127.0.0.1:8719"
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
	GitHub  *GitHub  `json:"github,omitempty"`
	Linear  *Linear  `json:"linear,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
}

type GitHub struct {
	Away         string   `json:"away"`
	Repositories []string `json:"repositories,omitempty"`
}

// Linear holds the server and the filter, so the client can apply the filter itself while it uses a lease.
type Linear struct {
	Away   string     `json:"away"`
	MCP    string     `json:"mcp"`
	Filter mcp.Filter `json:"filter"`
}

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
}

// Problem is the body of each refusal.
type Problem struct {
	Error string `json:"error"`
}

// ClientDir is the folder of the client: $MUNITO_BROKER_DIR, or ~/.munito-broker.
func ClientDir() string {
	if dir := os.Getenv("MUNITO_BROKER_DIR"); dir != "" {
		return dir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, Dir)
}
