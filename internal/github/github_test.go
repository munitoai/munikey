package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAMintedTokenCarriesOnlyTheProfileAndASignedAppToken(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	now := time.Unix(1_800_000_000, 0)
	var revoked string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/42/access_tokens":
			claims := verify(t, &key.PublicKey, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			if claims["iss"] != "Iv23li" || claims["iat"].(float64) != float64(now.Unix()-60) ||
				claims["exp"].(float64) > float64(now.Add(10*time.Minute).Unix()) {
				t.Errorf("claims %v", claims)
			}
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if strings.Join(body.Repositories, ",") != "broker" || body.Permissions["contents"] != "read" {
				t.Errorf("body %+v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "ghs_1", "expires_at": "2027-01-15T08:00:00Z",
				"repositories": []map[string]string{{"name": "broker", "full_name": "acme/broker"}}})
		case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
			revoked = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	m := NewMinter(server.URL)
	m.Now = func() time.Time { return now }
	token, err := m.Mint(context.Background(), "Iv23li", keyPEM, 42, []string{"broker"}, map[string]string{"contents": "read"})
	if err != nil || token.Value != "ghs_1" || token.ExpiresAt.Year() != 2027 || strings.Join(token.FullNames(), ",") != "acme/broker" {
		t.Fatalf("got %+v, %v", token, err)
	}
	if err := m.Revoke(context.Background(), token.Value); err != nil || revoked != "Bearer ghs_1" {
		t.Fatalf("revoke: %v %q", err, revoked)
	}
}

func TestAnErrorOfGitHubKeepsItsMessage(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "The permissions requested are not granted to this installation."})
	}))
	defer server.Close()
	_, err := NewMinter(server.URL).Mint(context.Background(), "c", keyPEM, 1, []string{"x"}, map[string]string{"admin": "write"})
	if err == nil || !strings.Contains(err.Error(), "not granted") {
		t.Fatalf("got %v", err)
	}
	if _, err := ParseKey([]byte("not a key")); err == nil {
		t.Fatal("parsed a bad key")
	}
}

func verify(t *testing.T, public *rsa.PublicKey, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", token)
	}
	var header map[string]string
	data, _ := base64.RawURLEncoding.DecodeString(parts[0])
	_ = json.Unmarshal(data, &header)
	if header["alg"] != "RS256" {
		t.Fatalf("header %v", header)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("signature: %v", err)
	}
	var claims map[string]any
	data, _ = base64.RawURLEncoding.DecodeString(parts[1])
	_ = json.Unmarshal(data, &claims)
	return claims
}
