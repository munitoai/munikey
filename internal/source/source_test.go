package source

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/munitoai/broker/internal/config"
)

func TestReferencesParse(t *testing.T) {
	cases := map[string]Ref{
		"keychain:gh-key":          {Kind: "keychain", Name: "gh-key", Path: "munito-broker"},
		"keychain:gh-key/me":       {Kind: "keychain", Name: "gh-key", Path: "me"},
		"infisical:TOKEN":          {Kind: "infisical", Name: "TOKEN", Path: "/"},
		"infisical:/agents/OPENAI": {Kind: "infisical", Name: "OPENAI", Path: "/agents"},
		"infisical:/OPENAI":        {Kind: "infisical", Name: "OPENAI", Path: "/"},
		"env:GH_TOKEN":             {Kind: "env", Name: "GH_TOKEN"},
		"file:~/.config/x/key.pem": {Kind: "file", Name: "~/.config/x/key.pem"},
	}
	for ref, want := range cases {
		got, err := Parse(ref)
		if err != nil || got != want {
			t.Errorf("%s: got %+v, %v", ref, got, err)
		}
	}
	for _, bad := range []string{"plain", "vault:x", "infisical:/dir/", "env:"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s: parsed", bad)
		}
	}
}

func TestTheKeychainGetsAWrittenValueBackAndTheValueNeverIsAnArgument(t *testing.T) {
	store := map[string]string{}
	var calls [][]string
	r := New(nil)
	r.Keychain = func(_ context.Context, stdin string, args ...string) (string, error) {
		calls = append(calls, args)
		if args[0] == "-i" {
			// The value comes on standard input, as the last quoted field of the command.
			fields := strings.Fields(stdin)
			store["svc"] = strings.Trim(fields[len(fields)-1], `"`)
			return "", nil
		}
		return store["svc"] + "\n", nil
	}
	value := `{"access_token":"a b","refresh_token":"r"}`
	if err := r.Set(context.Background(), "keychain:svc", value); err != nil {
		t.Fatal(err)
	}
	for _, args := range calls {
		if strings.Contains(strings.Join(args, " "), "access_token") {
			t.Fatalf("the value was an argument: %v", args)
		}
	}
	got, err := r.Get(context.Background(), "keychain:svc")
	if err != nil || got != value {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestEnvironmentAndFileReferences(t *testing.T) {
	t.Setenv("BROKER_TEST_VALUE", "from env")
	r := New(nil)
	if got, err := r.Get(context.Background(), "env:BROKER_TEST_VALUE"); err != nil || got != "from env" {
		t.Fatalf("env: %q %v", got, err)
	}
	file := filepath.Join(t.TempDir(), "sub", "value")
	if err := r.Set(context.Background(), "file:"+file, "from file\n"); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(file)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	if got, err := r.Get(context.Background(), "file:"+file); err != nil || got != "from file" {
		t.Fatalf("file: %q %v", got, err)
	}
	if err := r.Set(context.Background(), "env:X", "v"); err == nil {
		t.Fatal("an env reference took a value")
	}
}

func TestInfisicalSignsInOnceAndReadsEachSecret(t *testing.T) {
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/auth/universal-auth/login":
			logins.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["clientId"] != "id-1" || body["clientSecret"] != "secret-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"accessToken": "tok", "expiresIn": 3600})
		case strings.HasPrefix(r.URL.Path, "/api/v4/secrets/"):
			q := r.URL.Query()
			if r.Header.Get("Authorization") != "Bearer tok" || q.Get("projectId") != "proj" ||
				q.Get("environment") != "prod" || q.Get("secretPath") != "/agents" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "wrong request " + r.URL.RawQuery})
				return
			}
			name := strings.TrimPrefix(r.URL.Path, "/api/v4/secrets/")
			_ = json.NewEncoder(w).Encode(map[string]any{"secret": map[string]string{"secretValue": "value of " + name}})
		}
	}))
	defer server.Close()
	t.Setenv("INF_ID", "id-1")
	t.Setenv("INF_SECRET", "secret-1")
	r := New(&config.Infisical{Site: server.URL, Project: "proj", Environment: "prod", ClientID: "env:INF_ID", ClientSecret: "env:INF_SECRET"})
	for _, name := range []string{"A", "B"} {
		got, err := r.Get(context.Background(), "infisical:/agents/"+name)
		if err != nil || got != "value of "+name {
			t.Fatalf("%s: %q %v", name, got, err)
		}
	}
	if logins.Load() != 1 {
		t.Fatalf("signed in %d times", logins.Load())
	}
	if _, err := r.Get(context.Background(), "infisical:/other/A"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("got %v", err)
	}
}
