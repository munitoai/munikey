// Package oauth keeps the OAuth token set of a remote MCP server, such as Linear's: it signs in once with PKCE,
// refreshes the access token, and saves each new refresh token, because a server such as Linear rotates it.
package oauth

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

// Client is the OAuth client of one server. A server with a Resource is a standard OAuth 2.1 server, such as the one of
// an MCP server, which takes the resource and scopes separated by spaces. Without it, Client speaks to an OAuth app
// of Linear's API, which takes scopes separated by commas.
type Client struct {
	ClientID  string
	Authorize string
	TokenURL  string
	RevokeURL string
	Resource  string
	// Params go to the page of the sign-in, such as actor=app, with which a Linear OAuth app acts as an app user.
	Params map[string]string
	HTTP   *http.Client
	Now    func() time.Time
}

func New(clientID, authorize, tokenURL, revokeURL, resource string) *Client {
	return &Client{ClientID: clientID, Authorize: authorize, TokenURL: tokenURL, RevokeURL: revokeURL, Resource: resource,
		HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

// Standard says that the server is a standard OAuth 2.1 server.
func (o *Client) Standard() bool { return o.Resource != "" }

// AuthorizeURL is the page where the person approves the client.
func (o *Client) AuthorizeURL(redirect string, scopes []string, state, challenge string) string {
	query := url.Values{
		"client_id":             {o.ClientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if o.Standard() {
		query.Set("scope", strings.Join(scopes, " "))
		query.Set("resource", o.Resource)
	} else {
		query.Set("scope", strings.Join(scopes, ","))
	}
	for key, value := range o.Params {
		query.Set(key, value)
	}
	return o.Authorize + "?" + query.Encode()
}

// Exchange trades the code of the callback for a token set.
func (o *Client) Exchange(ctx context.Context, code, redirect, verifier string) (TokenSet, error) {
	return o.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirect},
		"client_id":     {o.ClientID},
		"code_verifier": {verifier},
	})
}

// Refresh gets a new token set. The old refresh token stops working, so the caller must save the new one.
func (o *Client) Refresh(ctx context.Context, refresh string) (TokenSet, error) {
	return o.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {o.ClientID}})
}

// Revoke ends a token at Linear.
func (o *Client) Revoke(ctx context.Context, token string) error {
	if o.RevokeURL == "" {
		return errors.New("oauth: the server has no revocation endpoint")
	}
	form := url.Values{"token": {token}}
	if o.Standard() {
		form.Set("client_id", o.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.RevokeURL, strings.NewReader(form.Encode()))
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
		return fmt.Errorf("oauth: revoke answered %d", resp.StatusCode)
	}
	return nil
}

func (o *Client) token(ctx context.Context, form url.Values) (TokenSet, error) {
	if o.Resource != "" {
		form.Set("resource", o.Resource)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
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
		return TokenSet{}, fmt.Errorf("oauth: the token request answered %d: %s %s", resp.StatusCode, problem.Error, problem.Description)
	}
	var body struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		ExpiresIn    int64           `json:"expires_in"`
		Scope        json.RawMessage `json:"scope"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return TokenSet{}, fmt.Errorf("oauth: read the token answer: %w", err)
	}
	if body.AccessToken == "" {
		return TokenSet{}, errors.New("oauth: the token answer has no access token")
	}
	return TokenSet{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		ExpiresAt:    o.Now().Add(time.Duration(body.ExpiresIn) * time.Second),
		Scope:        scopeText(body.Scope),
	}, nil
}

// A server answers the scope as text. Linear answers a list for its apps made before December 2023.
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
func (o *Client) Login(ctx context.Context, redirect string, scopes []string, open func(string) error) (TokenSet, error) {
	target, err := url.Parse(redirect)
	if err != nil || target.Scheme != "http" || target.Host == "" {
		return TokenSet{}, fmt.Errorf("oauth: the callback %q must be an http address on this machine", redirect)
	}
	verifier, challenge := pkce()
	state := random(16)
	listener, err := net.Listen("tcp", target.Host)
	if err != nil {
		return TokenSet{}, fmt.Errorf("oauth: listen for the callback: %w", err)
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
			http.Error(w, "The server refused: "+msg, http.StatusBadRequest)
			failure <- fmt.Errorf("oauth: the server refused the sign-in: %s", msg)
			return
		}
		set, err := o.Exchange(r.Context(), query.Get("code"), redirect, verifier)
		if err != nil {
			http.Error(w, "The sign-in failed. See the terminal.", http.StatusBadGateway)
			failure <- err
			return
		}
		_, _ = io.WriteString(w, "Munikey is signed in. You can close this tab.\n")
		result <- set
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	if err := open(o.AuthorizeURL(redirect, scopes, state, challenge)); err != nil {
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
	OAuth *Client
	Store Store

	mu  sync.Mutex
	set *TokenSet
}

// Access returns an access token that lives at least five more minutes.
func (t *Tokens) Access(ctx context.Context) (TokenSet, error) {
	return t.AccessFor(ctx, 5*time.Minute)
}

// AccessFor returns an access token that lives at least the given time, and refreshes when the current one does not.
// A lease asks for more than five minutes, so each renewal of the client gets a newer token.
func (t *Tokens) AccessFor(ctx context.Context, life time.Duration) (TokenSet, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.set == nil {
		set, err := t.Store.Load(ctx)
		if err != nil {
			return TokenSet{}, fmt.Errorf("oauth: no saved sign-in (run munikey connect again): %w", err)
		}
		t.set = &set
	}
	if t.OAuth.Now().Add(life).Before(t.set.ExpiresAt) {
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
		return TokenSet{}, errors.New("oauth: the saved sign-in has no refresh token: run munikey connect again")
	}
	fresh, err := t.OAuth.Refresh(ctx, t.set.RefreshToken)
	if err != nil {
		return TokenSet{}, err
	}
	if fresh.RefreshToken == "" {
		fresh.RefreshToken = t.set.RefreshToken
	}
	if err := t.Store.Save(ctx, fresh); err != nil {
		return TokenSet{}, fmt.Errorf("oauth: save the new refresh token: %w", err)
	}
	t.set = &fresh
	return fresh, nil
}
