package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/config"
	"github.com/munitoai/munikey/internal/github"
	"github.com/munitoai/munikey/internal/linear"
	"github.com/munitoai/munikey/internal/source"
	"github.com/munitoai/munikey/internal/wire"
)

// Services turns a profile into credentials. It reads root credentials from their sources each time, and keeps only
// the Linear token sets in memory, because a refresh rotates them.
type Services struct {
	mu     sync.Mutex
	linear map[string]*linear.Tokens
	// Tests replace these.
	NewResolver func(*config.Infisical) *source.Resolver
	NewMinter   func(api string) *github.Minter
	NewOAuth    func(l *config.Linear) *linear.OAuth
}

func NewServices() *Services {
	return &Services{
		linear:      map[string]*linear.Tokens{},
		NewResolver: source.New,
		NewMinter:   github.NewMinter,
		NewOAuth:    newOAuth,
	}
}

func newOAuth(l *config.Linear) *linear.OAuth {
	o := linear.NewOAuth(l.ClientID, l.API, l.Authorize)
	o.TokenURL, o.RevokeURL, o.Resource = l.TokenURL, l.RevokeURL, l.Resource
	return o
}

// GitHub gives a token of the profile: a fresh installation token, or the static token.
func (s *Services) GitHub(ctx context.Context, g *grant, repository string) (wire.TokenResponse, error) {
	gh := g.profile.GitHub
	if gh == nil {
		return wire.TokenResponse{}, refusal("the grant gives no GitHub access")
	}
	if repository != "" && len(gh.Repositories) > 0 && !slices.ContainsFunc(gh.Repositories, sameRepository(repository)) {
		return wire.TokenResponse{}, refusal(fmt.Sprintf("the grant gives no access to %s", repository))
	}
	resolver := s.NewResolver(g.infisical)
	if gh.Token != "" {
		token, err := resolver.Get(ctx, gh.Token)
		if err != nil {
			return wire.TokenResponse{}, err
		}
		return wire.TokenResponse{Token: token, Username: "x-access-token"}, nil
	}
	key, err := resolver.Get(ctx, gh.PrivateKey)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	token, err := s.NewMinter(gh.API).Mint(ctx, gh.AppClientID, []byte(key), gh.InstallationID, gh.RepositoryNames(), gh.Permissions)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	lease := gh.Away == config.AwayLease
	if lease {
		g.addLease(issued{service: "github", token: token.Value})
	}
	return wire.TokenResponse{Token: token.Value, Username: "x-access-token", ExpiresAt: token.ExpiresAt, Lease: lease}, nil
}

func sameRepository(asked string) func(string) bool {
	return func(allowed string) bool {
		if strings.Contains(allowed, "/") && strings.Contains(asked, "/") {
			return strings.EqualFold(allowed, asked)
		}
		return strings.EqualFold(allowed[strings.LastIndex(allowed, "/")+1:], asked[strings.LastIndex(asked, "/")+1:])
	}
}

// LinearTokens is the token set of the profile, shared by each grant that uses the same sign-in.
func (s *Services) LinearTokens(g *grant) *linear.Tokens {
	l := g.profile.Linear
	key := l.ClientID + " " + l.Token
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.linear[key]; ok {
		return t
	}
	t := &linear.Tokens{OAuth: s.NewOAuth(l), Store: refStore{resolver: s.NewResolver(g.infisical), ref: l.Token}}
	s.linear[key] = t
	return t
}

// LinearLease gives the access token itself, only to a grant whose profile chose a lease for Linear.
func (s *Services) LinearLease(ctx context.Context, g *grant) (wire.TokenResponse, error) {
	l := g.profile.Linear
	if l == nil {
		return wire.TokenResponse{}, refusal("the grant gives no Linear access")
	}
	if l.Away != config.AwayLease {
		return wire.TokenResponse{}, refusal("in tunnel mode the Linear token stays with Munikey: use the MCP endpoint")
	}
	set, err := s.LinearTokens(g).Access(ctx)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	expires := set.ExpiresAt
	if g.Expires.Before(expires) {
		expires = g.Expires
	}
	g.addLease(issued{service: "linear", token: set.AccessToken})
	return wire.TokenResponse{Token: set.AccessToken, ExpiresAt: expires, Lease: true}, nil
}

// Secret gives one static secret of the profile.
func (s *Services) Secret(ctx context.Context, g *grant, name string) (string, error) {
	ref, ok := g.profile.Secrets[name]
	if !ok {
		return "", refusal(fmt.Sprintf("the grant gives no secret %s", name))
	}
	return s.NewResolver(g.infisical).Get(ctx, ref)
}

// Revoke ends each lease that the grant gave, where the service can end it.
func (s *Services) Revoke(ctx context.Context, g *grant) []error {
	var errs []error
	renew := false
	seen := map[string]bool{}
	for _, lease := range g.takeLeases() {
		if seen[lease.token] {
			continue
		}
		seen[lease.token] = true
		switch lease.service {
		case "github":
			// GitHub ends each installation token after one hour by itself.
			if time.Since(lease.at) > 61*time.Minute {
				continue
			}
			if err := s.NewMinter(g.profile.GitHub.API).Revoke(ctx, lease.token); err != nil {
				errs = append(errs, err)
			}
		case "linear":
			tokens := s.LinearTokens(g)
			if err := tokens.OAuth.Revoke(ctx, lease.token); err != nil {
				errs = append(errs, err)
			}
			renew = true
		}
	}
	if renew {
		// The broker used the same access token, so it takes a new one.
		if _, err := s.LinearTokens(g).Renew(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// refStore keeps a Linear token set at a source reference, such as the Keychain.
type refStore struct {
	resolver *source.Resolver
	ref      string
}

func (r refStore) Load(ctx context.Context) (linear.TokenSet, error) {
	text, err := r.resolver.Get(ctx, r.ref)
	if err != nil {
		return linear.TokenSet{}, err
	}
	var set linear.TokenSet
	if err := json.Unmarshal([]byte(text), &set); err != nil {
		return linear.TokenSet{}, fmt.Errorf("%s does not hold a sign-in of Munikey: %w", r.ref, err)
	}
	return set, nil
}

func (r refStore) Save(ctx context.Context, set linear.TokenSet) error {
	data, err := json.Marshal(set)
	if err != nil {
		return err
	}
	return r.resolver.Set(ctx, r.ref, string(data))
}

// issued is a credential that the broker gave as a lease, kept in memory only, so it can revoke it.
type issued struct {
	service string
	token   string
	at      time.Time
}

// refused is an error that the sandbox may read: it names a rule of the grant, and no credential.
type refused struct{ msg string }

func (r refused) Error() string { return r.msg }

func refusal(msg string) error { return refused{msg: msg} }
