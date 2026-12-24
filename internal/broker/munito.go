package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// A Munito sandbox opens SSH to the user sbh_<id>.<expiry>.<mac>, which is the whole credential of the session and ends
// at its expiry: one hour by default, one day at most. A grant can last longer, so before each SSH connection the broker
// asks the Munito API for a new user when the current one ends soon, with the key that `munito login` saved on this
// machine. A target can also be the bare ID of a sandbox, sbx_<id>: the broker then asks for its first user too.

var (
	munitoUser = regexp.MustCompile(`^sbh_([0-9a-z]+)\.([0-9]+)\.[A-Za-z0-9_-]+@[A-Za-z0-9.-]+$`)
	munitoID   = regexp.MustCompile(`^sbx_([0-9a-z]+)$`)
)

const (
	// renewBefore is how long before its end the broker replaces the SSH user of a Munito sandbox.
	renewBefore = 10 * time.Minute
	// accessMax is the longest SSH access that the Munito API gives.
	accessMax = 24 * time.Hour
)

// munitoTarget reads a target of a Munito sandbox: the ID of the sandbox, with no sbx_ prefix, and the end of its SSH
// user. The end is zero for a bare ID, which has no user yet.
func munitoTarget(target string) (id string, expires time.Time, ok bool) {
	if m := munitoUser.FindStringSubmatch(target); m != nil {
		var unix int64
		if _, err := fmt.Sscan(m[2], &unix); err != nil {
			return "", time.Time{}, false
		}
		return m[1], time.Unix(unix, 0), true
	}
	if m := munitoID.FindStringSubmatch(target); m != nil {
		return m[1], time.Time{}, true
	}
	return "", time.Time{}, false
}

// SSHAccess gives a new SSH target of a Munito sandbox, user@host, valid for about the given time.
type SSHAccess func(ctx context.Context, sandboxID string, life time.Duration) (target string, expires time.Time, err error)

// ErrNoMunitoLogin says that this machine has no key of `munito login`, so the broker cannot renew an SSH user.
var ErrNoMunitoLogin = errors.New("no key of munito login on this machine: run munito login, so Munikey can open SSH to a Munito sandbox")

// MunitoSSHAccess asks the Munito API for SSH access, with the key of `munito login`. It reads the file at each call, so
// a new login applies at once. An empty file means ~/.config/munito/auth.json, and a nil client a client of its own.
func MunitoSSHAccess(authFile string, client *http.Client) SSHAccess {
	if authFile == "" {
		authFile = munitoAuthPath()
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return func(ctx context.Context, id string, life time.Duration) (string, time.Time, error) {
		base, key, err := readMunitoAuth(authFile)
		if err != nil {
			return "", time.Time{}, err
		}
		seconds := int64(min(max(life, time.Minute), accessMax) / time.Second)
		body, _ := json.Marshal(map[string]int64{"expires_in": seconds})
		endpoint := base + "/sandboxes/v1/sandboxes/" + url.PathEscape("sbx_"+id) + "/ssh/access"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return "", time.Time{}, err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("the Munito API: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return "", time.Time{}, fmt.Errorf("the Munito API answered %d to the SSH access of sbx_%s", resp.StatusCode, id)
		}
		var access struct {
			User      string `json:"user"`
			Host      string `json:"host"`
			ExpiresAt int64  `json:"expires_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&access); err != nil || access.User == "" || access.Host == "" {
			return "", time.Time{}, fmt.Errorf("the Munito API gave no SSH user for sbx_%s", id)
		}
		return access.User + "@" + access.Host, time.Unix(access.ExpiresAt, 0), nil
	}
}

// readMunitoAuth reads the file of `munito login`: the base URL of the API, and the key.
func readMunitoAuth(file string) (base, key string, err error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", "", ErrNoMunitoLogin
	}
	var saved struct {
		APIKey string `json:"apiKey"`
		Host   string `json:"host"`
	}
	if json.Unmarshal(data, &saved) != nil || saved.APIKey == "" {
		return "", "", ErrNoMunitoLogin
	}
	base = strings.TrimRight(saved.Host, "/")
	if base == "" {
		base = "https://api.munito.ai"
	} else if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	return base, saved.APIKey, nil
}
