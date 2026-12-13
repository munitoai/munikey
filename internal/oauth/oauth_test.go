package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLinear checks PKCE, and rotates the refresh token on each refresh, as Linear does.
type fakeLinear struct {
	mu        sync.Mutex
	challenge string
	refresh   string
	refreshes atomic.Int32
	revoked   []string
}

func (f *fakeLinear) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/oauth/token":
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if r.Form.Get("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
					return
				}
				f.refresh = "r1"
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "a1", "refresh_token": "r1", "expires_in": 86399, "scope": "read issues:create"})
			case "refresh_token":
				if r.Form.Get("refresh_token") != f.refresh {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": "used refresh token"})
					return
				}
				n := f.refreshes.Add(1)
				f.refresh = fmt.Sprintf("r%d", n+1)
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("a%d", n+1), "refresh_token": f.refresh, "expires_in": 86399, "scope": []string{"read"}})
			}
		case "/oauth/revoke":
			f.revoked = append(f.revoked, r.Form.Get("token"))
		}
	})
}

type memStore struct {
	mu    sync.Mutex
	set   *TokenSet
	saves int
}

func (m *memStore) Load(context.Context) (TokenSet, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.set == nil {
		return TokenSet{}, fmt.Errorf("empty")
	}
	return *m.set, nil
}

func (m *memStore) Save(_ context.Context, set TokenSet) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.set, m.saves = &set, m.saves+1
	return nil
}

func TestLoginRunsPKCEAndTheCallbackTradesTheCode(t *testing.T) {
	fake := &fakeLinear{}
	server := httptest.NewServer(fake.handler(t))
	defer server.Close()
	o := withActor(New("client-1", "https://linear.example/oauth/authorize", server.URL+"/oauth/token", server.URL+"/oauth/revoke", ""))
	port := freePort(t)
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", port)
	open := func(page string) error {
		u, _ := url.Parse(page)
		q := u.Query()
		if q.Get("actor") != "app" || q.Get("scope") != "read,issues:create" || q.Get("code_challenge_method") != "S256" {
			return fmt.Errorf("authorize page %s", page)
		}
		fake.mu.Lock()
		fake.challenge = q.Get("code_challenge")
		fake.mu.Unlock()
		// The browser follows Linear's redirect to the callback.
		go func() {
			resp, err := http.Get(redirect + "?code=the-code&state=" + url.QueryEscape(q.Get("state")))
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	set, err := o.Login(ctx, redirect, []string{"read", "issues:create"}, open)
	if err != nil || set.AccessToken != "a1" || set.RefreshToken != "r1" || set.Scope != "read issues:create" {
		t.Fatalf("got %+v, %v", set, err)
	}
}

func TestTokensRefreshOnceAtATimeAndSaveEachRotation(t *testing.T) {
	fake := &fakeLinear{refresh: "r1"}
	server := httptest.NewServer(fake.handler(t))
	defer server.Close()
	now := time.Now()
	store := &memStore{set: &TokenSet{AccessToken: "a1", RefreshToken: "r1", ExpiresAt: now.Add(time.Minute)}}
	o := New("client-1", "", server.URL+"/oauth/token", server.URL+"/oauth/revoke", "")
	tokens := &Tokens{OAuth: o, Store: store}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			set, err := tokens.Access(context.Background())
			if err != nil || set.AccessToken != "a2" {
				t.Errorf("got %+v, %v", set, err)
			}
		}()
	}
	wg.Wait()
	if fake.refreshes.Load() != 1 || store.saves != 1 || store.set.RefreshToken != "r2" || store.set.Scope != "read" {
		t.Fatalf("refreshes %d, saves %d, set %+v", fake.refreshes.Load(), store.saves, store.set)
	}
	set, err := tokens.Renew(context.Background())
	if err != nil || set.AccessToken != "a3" || store.set.RefreshToken != "r3" {
		t.Fatalf("renew: %+v %v", set, err)
	}
	if err := o.Revoke(context.Background(), "a3"); err != nil || len(fake.revoked) != 1 {
		t.Fatalf("revoke: %v %v", err, fake.revoked)
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func withActor(o *Client) *Client {
	o.Params = map[string]string{"actor": "app"}
	return o
}
