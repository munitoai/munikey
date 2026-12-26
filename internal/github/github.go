// Package github mints GitHub App installation tokens that carry only the repositories and permissions of a profile.
// GitHub ends each such token after one hour.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Token is one installation token.
type Token struct {
	Value     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	// Repositories are the repositories of a token that GitHub cut to a list.
	Repositories []struct {
		FullName string `json:"full_name"`
	} `json:"repositories"`
}

// FullNames gives the full names of the repositories of the token, such as "acme/app".
func (t Token) FullNames() []string {
	names := make([]string, 0, len(t.Repositories))
	for _, repo := range t.Repositories {
		names = append(names, repo.FullName)
	}
	return names
}

// Minter calls the GitHub API.
type Minter struct {
	API  string
	HTTP *http.Client
	Now  func() time.Time
}

func NewMinter(api string) *Minter {
	return &Minter{API: strings.TrimRight(api, "/"), HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now}
}

// Mint asks GitHub for an installation token limited to the repositories and permissions given.
func (m *Minter) Mint(ctx context.Context, clientID string, privateKey []byte, installation int64,
	repositories []string, permissions map[string]string) (Token, error) {
	jwt, err := m.appJWT(clientID, privateKey)
	if err != nil {
		return Token{}, err
	}
	// With no repositories or permissions, GitHub gives each one of the installation.
	body := map[string]any{}
	if len(repositories) > 0 {
		body["repositories"] = repositories
	}
	if len(permissions) > 0 {
		body["permissions"] = permissions
	}
	payload, _ := json.Marshal(body)
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", m.API, installation)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	var token Token
	if err := m.call(req, http.StatusCreated, &token); err != nil {
		return Token{}, fmt.Errorf("github: mint a token: %w", err)
	}
	return token, nil
}

// Revoke ends an installation token before its hour is over.
func (m *Minter) Revoke(ctx context.Context, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, m.API+"/installation/token", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if err := m.call(req, http.StatusNoContent, nil); err != nil {
		return fmt.Errorf("github: revoke a token: %w", err)
	}
	return nil
}

func (m *Minter) call(req *http.Request, want int, out any) error {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &problem)
		if problem.Message == "" {
			problem.Message = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("GitHub answered %d: %s", resp.StatusCode, problem.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// appJWT signs the app's JSON Web Token: RS256, issued 60 seconds in the past for clock drift, valid for 9 minutes.
func (m *Minter) appJWT(clientID string, privateKey []byte) (string, error) {
	key, err := ParseKey(privateKey)
	if err != nil {
		return "", err
	}
	now := m.Now()
	header := encode(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims := encode(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": clientID})
	digest := sha256.Sum256([]byte(header + "." + claims))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return header + "." + claims + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// ParseKey reads the PEM private key that GitHub gives an app, in PKCS #1 or PKCS #8.
func ParseKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("github: the private key is not PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("github: read the private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github: the private key is not RSA")
	}
	return key, nil
}

func encode(v any) string {
	data, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(data)
}

// App is a GitHub App that the manifest flow made, with its private key.
type App struct {
	ID          int64             `json:"id"`
	Slug        string            `json:"slug"`
	ClientID    string            `json:"client_id"`
	PEM         string            `json:"pem"`
	Permissions map[string]string `json:"permissions"`
	Owner       struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// Convert trades the code of the manifest flow for the new app and its private key. GitHub takes the code for one
// hour, and needs no other credential.
func (m *Minter) Convert(ctx context.Context, code string) (App, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.API+"/app-manifests/"+code+"/conversions", nil)
	if err != nil {
		return App{}, err
	}
	var app App
	if err := m.call(req, http.StatusCreated, &app); err != nil {
		return App{}, fmt.Errorf("github: finish the new app: %w", err)
	}
	return app, nil
}

// Installation is where the person installed the app.
type Installation struct {
	ID      int64 `json:"id"`
	Account struct {
		Login string `json:"login"`
	} `json:"account"`
	// Selection is "all" or "selected".
	Selection   string            `json:"repository_selection"`
	Permissions map[string]string `json:"permissions"`
}

// Installation reads one installation of the app.
func (m *Minter) Installation(ctx context.Context, clientID string, privateKey []byte, id int64) (Installation, error) {
	jwt, err := m.appJWT(clientID, privateKey)
	if err != nil {
		return Installation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/app/installations/%d", m.API, id), nil)
	if err != nil {
		return Installation{}, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	var installation Installation
	if err := m.call(req, http.StatusOK, &installation); err != nil {
		return Installation{}, fmt.Errorf("github: read the installation: %w", err)
	}
	return installation, nil
}

// Repositories lists the full names of the repositories that an installation token reaches.
func (m *Minter) Repositories(ctx context.Context, token string) ([]string, error) {
	var names []string
	for page := 1; page <= 10; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/installation/repositories?per_page=100&page=%d", m.API, page), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		var answer struct {
			Total        int `json:"total_count"`
			Repositories []struct {
				FullName string `json:"full_name"`
			} `json:"repositories"`
		}
		if err := m.call(req, http.StatusOK, &answer); err != nil {
			return nil, fmt.Errorf("github: list the repositories: %w", err)
		}
		for _, r := range answer.Repositories {
			names = append(names, r.FullName)
		}
		if len(names) >= answer.Total || len(answer.Repositories) == 0 {
			break
		}
	}
	return names, nil
}
