// Package linear keeps a Linear OAuth token set: it signs in once with PKCE, refreshes the access token, and saves
// each new refresh token, because Linear rotates it on each refresh.
package linear

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TokenSet is what the broker stores. It never leaves the person's machine, except a lease of the access token.
type TokenSet struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scope        string    `json:"scope,omitempty"`
}

// OAuth is the client of Linear's OAuth endpoints: the ones of an OAuth app of Linear's API, or the standard ones of
// Linear's MCP server, which a client registers itself for. TokenURL and Resource select the standard ones.
type OAuth struct {
	ClientID  string
	API       string // https://api.linear.app
	Authorize string // https://linear.app/oauth/authorize
	TokenURL  string // https://mcp.linear.app/token
	RevokeURL string
	Resource  string // https://mcp.linear.app/mcp
	HTTP      *http.Client
	Now       func() time.Time
}

// Standard says that the server is a standard OAuth 2.1 server, such as the one of Linear's MCP server.
func (o *OAuth) Standard() bool { return o.Resource != "" }

func NewOAuth(clientID, api, authorize string) *OAuth {
	return &OAuth{ClientID: clientID, API: strings.TrimRight(api, "/"), Authorize: authorize,
		HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

// AuthorizeURL is the page where the person approves the app.
func (o *OAuth) AuthorizeURL(redirect string, scopes []string, actor, state, challenge string) string {
	if o.Standard() {
		return o.Authorize + "?" + url.Values{
			"client_id":             {o.ClientID},
			"redirect_uri":          {redirect},
			"response_type":         {"code"},
			"scope":                 {strings.Join(scopes, " ")},
			"state":                 {state},
			"resource":              {o.Resource},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}.Encode()
	}
	query := url.Values{
		"client_id":             {o.ClientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {strings.Join(scopes, ",")},
		"state":                 {state},
		"actor":                 {actor},
		"prompt":                {"consent"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	return o.Authorize + "?" + query.Encode()
}

// Exchange trades the code of the callback for a token set.
func (o *OAuth) Exchange(ctx context.Context, code, redirect, verifier string) (TokenSet, error) {
	return o.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"client_id":     {o.ClientID},
		"code_verifier": {verifier},
	})
}

// Refresh gets a new token set. The old refresh token stops working, so the caller must save the new one.
func (o *OAuth) Refresh(ctx context.Context, refresh string) (TokenSet, error) {
	return o.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {o.ClientID}})
}

// Revoke ends a token at Linear.
func (o *OAuth) Revoke(ctx context.Context, token string) error {
	endpoint, form := o.API+"/oauth/revoke", url.Values{"token": {token}}
	if o.RevokeURL != "" {
		endpoint = o.RevokeURL
	}
	if o.Standard() {
		form.Set("client_id", o.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("linear: revoke answered %d", resp.StatusCode)
	}
	return nil
}

func (o *OAuth) token(ctx context.Context, form url.Values) (TokenSet, error) {
	endpoint := o.API + "/oauth/token"
	if o.TokenURL != "" {
		endpoint = o.TokenURL
	}
	if o.Resource != "" {
		form.Set("resource", o.Resource)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenSet{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return TokenSet{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var problem struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(data, &problem)
		return TokenSet{}, fmt.Errorf("linear: the token request answered %d: %s %s", resp.StatusCode, problem.Error, problem.Description)
	}
	var body struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		ExpiresIn    int64           `json:"expires_in"`
		Scope        json.RawMessage `json:"scope"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return TokenSet{}, fmt.Errorf("linear: read the token answer: %w", err)
	}
	if body.AccessToken == "" {
		return TokenSet{}, errors.New("linear: the token answer has no access token")
	}
	return TokenSet{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		ExpiresAt:    o.Now().Add(time.Duration(body.ExpiresIn) * time.Second),
		Scope:        scopeText(body.Scope),
	}, nil
}

// Linear answers the scope as text, or as a list for apps made before December 2023.
func scopeText(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return strings.Join(list, " ")
	}
	return ""
}

// Login runs the PKCE flow: it serves the callback on the address of redirect, opens the approval page, and waits.
func (o *OAuth) Login(ctx context.Context, redirect string, scopes []string, actor string, open func(string) error) (TokenSet, error) {
	target, err := url.Parse(redirect)
	if err != nil || target.Scheme != "http" || target.Host == "" {
		return TokenSet{}, fmt.Errorf("linear: the callback %q must be an http address on this machine", redirect)
	}
	verifier, challenge := pkce()
	state := random(16)
	listener, err := net.Listen("tcp", target.Host)
	if err != nil {
		return TokenSet{}, fmt.Errorf("linear: listen for the callback: %w", err)
	}
	result := make(chan TokenSet, 1)
	failure := make(chan error, 1)
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != target.Path {
			http.NotFound(w, r)
			return
		}
		query := r.URL.Query()
		if query.Get("state") != state {
			http.Error(w, "The state does not match. Start the sign-in again.", http.StatusBadRequest)
			return
		}
		if msg := query.Get("error"); msg != "" {
			http.Error(w, "Linear refused: "+msg, http.StatusBadRequest)
			failure <- fmt.Errorf("linear refused the sign-in: %s", msg)
			return
		}
		set, err := o.Exchange(r.Context(), query.Get("code"), redirect, verifier)
		if err != nil {
			http.Error(w, "The sign-in failed. See the terminal.", http.StatusBadGateway)
			failure <- err
			return
		}
		_, _ = io.WriteString(w, "Munikey is signed in to Linear. You can close this tab.\n")
		result <- set
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	if err := open(o.AuthorizeURL(redirect, scopes, actor, state, challenge)); err != nil {
		return TokenSet{}, err
	}
	select {
	case set := <-result:
		return set, nil
	case err := <-failure:
		return TokenSet{}, err
	case <-ctx.Done():
		return TokenSet{}, ctx.Err()
	}
}

func pkce() (verifier, challenge string) {
	verifier = random(32)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func random(n int) string {
	data := make([]byte, n)
	_, _ = rand.Read(data)
	return base64.RawURLEncoding.EncodeToString(data)
}

// Store loads and saves the token set, for example in the Keychain.
type Store interface {
	Load(ctx context.Context) (TokenSet, error)
	Save(ctx context.Context, set TokenSet) error
}

// Tokens gives a fresh access token, and refreshes it once at a time, because a refresh rotates the refresh token.
type Tokens struct {
	OAuth *OAuth
	Store Store

	mu  sync.Mutex
	set *TokenSet
}

// Access returns an access token that lives at least five more minutes.
func (t *Tokens) Access(ctx context.Context) (TokenSet, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.set == nil {
		set, err := t.Store.Load(ctx)
		if err != nil {
			return TokenSet{}, fmt.Errorf("linear: no saved sign-in (run `munikey login linear`): %w", err)
		}
		t.set = &set
	}
	if t.OAuth.Now().Add(5 * time.Minute).Before(t.set.ExpiresAt) {
		return *t.set, nil
	}
	return t.refresh(ctx)
}

// Renew drops the current access token and refreshes, for example after the broker revoked a lease of it.
func (t *Tokens) Renew(ctx context.Context) (TokenSet, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.set == nil {
		set, err := t.Store.Load(ctx)
		if err != nil {
			return TokenSet{}, err
		}
		t.set = &set
	}
	return t.refresh(ctx)
}

func (t *Tokens) refresh(ctx context.Context) (TokenSet, error) {
	if t.set.RefreshToken == "" {
		return TokenSet{}, errors.New("linear: the saved sign-in has no refresh token: run `munikey login linear` again")
	}
	fresh, err := t.OAuth.Refresh(ctx, t.set.RefreshToken)
	if err != nil {
		return TokenSet{}, err
	}
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = t.set.RefreshToken
	}
	if err := t.Store.Save(ctx, fresh); err != nil {
		return TokenSet{}, fmt.Errorf("linear: save the new refresh token: %w", err)
	}
	t.set = &fresh
	return fresh, nil
}
