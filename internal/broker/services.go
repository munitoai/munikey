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
	"github.com/munitoai/munikey/internal/oauth"
	"github.com/munitoai/munikey/internal/source"
	"github.com/munitoai/munikey/internal/wire"
)

// Services turns a profile into credentials. It reads root credentials from their sources each time, and keeps only
// the OAuth token sets of the MCP servers in memory, because a refresh can rotate them.
type Services struct {
	mu     sync.Mutex
	tokens map[string]*oauth.Tokens
	// Tests replace these.
	NewResolver func(*config.Infisical) *source.Resolver
	NewMinter   func(api string) *github.Minter
	NewOAuth    func(m *config.MCP) *oauth.Client
}

func NewServices() *Services {
	return &Services{
		tokens:      map[string]*oauth.Tokens{},
		NewResolver: source.New,
		NewMinter:   github.NewMinter,
		NewOAuth:    newOAuth,
	}
}

func newOAuth(m *config.MCP) *oauth.Client {
	o := oauth.New(m.ClientID, m.Authorize, m.TokenURL, m.RevokeURL, m.Resource)
	o.Params = m.Params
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
	if repo := gh.ForeignRepository(); repo != "" {
		return wire.TokenResponse{}, refusal(fmt.Sprintf("%s is not a repository of %s, the account of the GitHub App installation", repo, gh.InstallationAccount))
	}
	key, err := resolver.Get(ctx, gh.PrivateKey)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	minter := s.NewMinter(gh.API)
	token, err := minter.Mint(ctx, gh.AppClientID, []byte(key), gh.InstallationID, gh.RepositoryNames(), gh.Permissions)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	// GitHub matched the repositories by name, so a token can hold a repository of the same name of another account.
	if repo := gh.Unnamed(token.FullNames()); repo != "" {
		_ = minter.Revoke(context.WithoutCancel(ctx), token.Value)
		return wire.TokenResponse{}, refusal(fmt.Sprintf("GitHub gave %s, which the profile does not name; Munikey revoked the token", repo))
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

// MCPTokens is the token set of one MCP server of the profile, shared by each grant that uses the same sign-in.
func (s *Services) MCPTokens(g *grant, name string) *oauth.Tokens {
	m := g.profile.MCP[name]
	key := m.ClientID + " " + m.Token
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tokens[key]; ok {
		return t
	}
	t := &oauth.Tokens{OAuth: s.NewOAuth(m), Store: refStore{resolver: s.NewResolver(g.infisical), ref: m.Token}}
	s.tokens[key] = t
	return t
}

// MCPLease gives the access token itself, only to a grant whose profile chose a lease for the server.
func (s *Services) MCPLease(ctx context.Context, g *grant, name string) (wire.TokenResponse, error) {
	m := g.profile.MCP[name]
	if m == nil {
		return wire.TokenResponse{}, refusal(fmt.Sprintf("the grant gives no MCP server %s", name))
	}
	if m.Away != config.AwayLease {
		return wire.TokenResponse{}, refusal(fmt.Sprintf("in tunnel mode the token of %s stays with Munikey: use the MCP endpoint", name))
	}
	// The client asks again 30 minutes before the end of a lease. A token that ends sooner is refreshed first, so the
	// renewal gets a newer token, and the sandbox keeps one while the Mac sleeps.
	set, err := s.MCPTokens(g, name).AccessFor(ctx, wire.LeaseRenewal+5*time.Minute)
	if err != nil {
		return wire.TokenResponse{}, err
	}
	expires := set.ExpiresAt
	if g.Expires.Before(expires) {
		expires = g.Expires
	}
	g.addLease(issued{service: wire.MCPService(name), token: set.AccessToken})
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
	renew := map[string]bool{}
	seen := map[string]bool{}
	for _, lease := range g.takeLeases() {
		if seen[lease.token] {
			continue
		}
		seen[lease.token] = true
		if lease.service == "github" {
			// GitHub ends each installation token after one hour by itself.
			if time.Since(lease.at) > 61*time.Minute {
				continue
			}
			if err := s.NewMinter(g.profile.GitHub.API).Revoke(ctx, lease.token); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		name, ok := strings.CutPrefix(lease.service, "mcp:")
		if !ok || g.profile.MCP[name] == nil {
			continue
		}
		if err := s.MCPTokens(g, name).OAuth.Revoke(ctx, lease.token); err != nil {
			errs = append(errs, err)
		}
		renew[name] = true
	}
	// The broker used the same access token, so it takes a new one.
	for name := range renew {
		if _, err := s.MCPTokens(g, name).Renew(ctx); err != nil {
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

func (r refStore) Load(ctx context.Context) (oauth.TokenSet, error) {
	text, err := r.resolver.Get(ctx, r.ref)
	if err != nil {
		return oauth.TokenSet{}, err
	}
	var set oauth.TokenSet
	if err := json.Unmarshal([]byte(text), &set); err != nil {
		return oauth.TokenSet{}, fmt.Errorf("%s does not hold a sign-in of Munikey: %w", r.ref, err)
	}
	return set, nil
}

func (r refStore) Save(ctx context.Context, set oauth.TokenSet) error {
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
