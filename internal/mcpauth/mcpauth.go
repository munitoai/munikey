// Package mcpauth finds the OAuth server of a remote MCP server, and registers Munikey there as a client, as the MCP
// authorization spec describes. A person then signs in with no OAuth app of their own.
package mcpauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Server is the OAuth server of an MCP server.
type Server struct {
	Resource     string   `json:"resource"`
	Issuer       string   `json:"issuer"`
	Authorize    string   `json:"authorization_endpoint"`
	Token        string   `json:"token_endpoint"`
	Registration string   `json:"registration_endpoint"`
	Revocation   string   `json:"revocation_endpoint"`
	Scopes       []string `json:"scopes_supported"`
}

// Discover reads the metadata of the protected resource at the MCP address, then the metadata of its first
// authorization server.
func Discover(ctx context.Context, client *http.Client, mcp string) (Server, error) {
	u, err := url.Parse(mcp)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return Server{}, fmt.Errorf("mcpauth: bad MCP address %q", mcp)
	}
	// The MCP server names each other address, so a hostile server could send the code and the refresh token to a
	// plain http address, or to an address in the local network. Each address must use https. A test server on a
	// loopback host may name other loopback addresses over http.
	local := u.Scheme == "http" && loopback(u.Hostname())
	if u.Scheme != "https" && !local {
		return Server{}, fmt.Errorf("mcpauth: the MCP address %q does not use https", mcp)
	}
	origin := u.Scheme + "://" + u.Host
	var resource struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
	}
	if err := get(ctx, client, origin+"/.well-known/oauth-protected-resource"+strings.TrimRight(u.Path, "/"), &resource); err != nil {
		if err := get(ctx, client, origin+"/.well-known/oauth-protected-resource", &resource); err != nil {
			return Server{}, err
		}
	}
	if len(resource.Servers) == 0 {
		return Server{}, fmt.Errorf("mcpauth: %s names no authorization server", mcp)
	}
	issuer := strings.TrimRight(resource.Servers[0], "/")
	if err := secure(issuer, local); err != nil {
		return Server{}, err
	}
	var server Server
	if err := get(ctx, client, issuer+"/.well-known/oauth-authorization-server", &server); err != nil {
		return Server{}, err
	}
	if server.Authorize == "" || server.Token == "" {
		return Server{}, fmt.Errorf("mcpauth: the server %s has no authorization or token endpoint", issuer)
	}
	for _, address := range []string{server.Authorize, server.Token, server.Registration, server.Revocation} {
		if address == "" {
			continue
		}
		if err := secure(address, local); err != nil {
			return Server{}, err
		}
	}
	server.Resource = resource.Resource
	if server.Resource == "" {
		server.Resource = mcp
	}
	if len(resource.Scopes) > 0 {
		server.Scopes = resource.Scopes
	}
	return server, nil
}

// Register registers a public client, which proves itself with PKCE and has no secret, and gives its ID.
func Register(ctx context.Context, client *http.Client, server Server, name, redirect string, scopes []string) (string, error) {
	if server.Registration == "" {
		return "", fmt.Errorf("mcpauth: the server %s takes no registration", server.Issuer)
	}
	payload, _ := json.Marshal(map[string]any{
		"client_name":                name,
		"redirect_uris":              []string{redirect},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"scope":                      strings.Join(scopes, " "),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.Registration, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("mcpauth: the registration answered %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var answer struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(data, &answer); err != nil || answer.ClientID == "" {
		return "", fmt.Errorf("mcpauth: the registration gave no client ID")
	}
	return answer.ClientID, nil
}

// secure accepts an https address, and an http address on a loopback host when local is true.
func secure(address string, local bool) error {
	u, err := url.Parse(address)
	if err == nil && u.Host != "" && (u.Scheme == "https" || (local && u.Scheme == "http" && loopback(u.Hostname()))) {
		return nil
	}
	return fmt.Errorf("mcpauth: the MCP server named %q, which is not an https address", address)
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func get(ctx context.Context, client *http.Client, address string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mcpauth: %s answered %d", address, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
