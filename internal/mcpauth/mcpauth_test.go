package mcpauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeServer is an MCP server with its OAuth server on one loopback address. names changes the addresses of its
// metadata.
func fakeServer(t *testing.T, names func(base string) (issuer string, endpoints map[string]string)) string {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer, endpoints := names(server.URL)
		switch {
		case strings.HasPrefix(r.URL.Path, "/.well-known/oauth-protected-resource"):
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": server.URL + "/mcp", "authorization_servers": []string{issuer}})
		case r.URL.Path == "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(endpoints)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func endpoints(base string) map[string]string {
	return map[string]string{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
		"registration_endpoint": base + "/register", "revocation_endpoint": base + "/revoke"}
}

func TestEachAddressOfTheServerMustUseHTTPS(t *testing.T) {
	ctx := context.Background()
	// A test server on a loopback host may name loopback addresses over http, and any https address.
	base := fakeServer(t, func(base string) (string, map[string]string) {
		e := endpoints(base)
		e["registration_endpoint"] = "https://auth.example.test/register"
		return base, e
	})
	server, err := Discover(ctx, http.DefaultClient, base+"/mcp")
	if err != nil || server.Token != base+"/token" || server.Registration != "https://auth.example.test/register" {
		t.Fatalf("a loopback server: %+v %v", server, err)
	}

	for name, change := range map[string]func(base string) (string, map[string]string){
		"an http authorization server": func(base string) (string, map[string]string) {
			return "http://auth.example.test", endpoints(base)
		},
		"an http token endpoint in the local network": func(base string) (string, map[string]string) {
			e := endpoints(base)
			e["token_endpoint"] = "http://10.0.0.5/token"
			return base, e
		},
		"an http registration endpoint": func(base string) (string, map[string]string) {
			e := endpoints(base)
			e["registration_endpoint"] = "http://auth.example.test/register"
			return base, e
		},
		"an address with no host": func(base string) (string, map[string]string) {
			e := endpoints(base)
			e["authorization_endpoint"] = "/authorize"
			return base, e
		},
	} {
		base := fakeServer(t, change)
		if _, err := Discover(ctx, http.DefaultClient, base+"/mcp"); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: %v", name, err)
		}
	}

	// An MCP address over http on another host fails before any request.
	if _, err := Discover(ctx, http.DefaultClient, "http://mcp.example.test/mcp"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("an http MCP address: %v", err)
	}
}
