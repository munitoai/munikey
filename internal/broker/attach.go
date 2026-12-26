package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/munitoai/munikey/internal/channel"
	"github.com/munitoai/munikey/internal/config"
	"github.com/munitoai/munikey/internal/mcp"
	"github.com/munitoai/munikey/internal/wire"
)

// attachment is a grant in one sandbox: its keys, its socket here, and the SSH tunnel to its socket there.
type attachment struct {
	ID     string
	Target string
	grant  *grant
	keys   channel.Keys
	sock   string
	home   string
	client string
	server *http.Server
	cancel context.CancelFunc
	done   chan struct{}
	d      *Daemon

	mu    sync.Mutex
	state string
	// ssh is the target of the next SSH connection, when it differs from Target: a newer SSH user of a Munito sandbox.
	ssh string
}

// sshTarget gives the target of the next SSH connection. For a Munito sandbox, it asks for a new SSH user when the
// current one ends within renewBefore, or when the target is the bare ID of the sandbox. The new user lasts until the
// grant ends, and renewBefore more, one day at most. When a renewal fails, a user that has not ended yet stays.
func (a *attachment) sshTarget(ctx context.Context) (string, error) {
	a.mu.Lock()
	current := a.ssh
	a.mu.Unlock()
	if current == "" {
		current = a.Target
	}
	id, expires, ok := munitoTarget(current)
	if !ok {
		return current, nil
	}
	now := a.d.Now()
	if !expires.IsZero() && now.Add(renewBefore).Before(expires) {
		return current, nil
	}
	if a.d.SSHAccess == nil {
		if expires.IsZero() {
			return "", ErrNoMunitoLogin
		}
		return current, nil
	}
	life := min(a.grant.Expires.Sub(now)+renewBefore, accessMax)
	fresh, _, err := a.d.SSHAccess(ctx, id, life)
	if err != nil {
		if expires.IsZero() || !now.Before(expires) {
			return "", fmt.Errorf("sbx_%s needs a new SSH user: %w", id, err)
		}
		log.Printf("attachment %s: keeps the SSH user of sbx_%s until it ends: %v", a.ID, id, err)
		return current, nil
	}
	a.mu.Lock()
	a.ssh = fresh
	a.mu.Unlock()
	return fresh, nil
}

// run runs a command in the sandbox, with the current SSH target.
func (a *attachment) run(ctx context.Context, command string, stdin io.Reader) (string, error) {
	target, err := a.sshTarget(ctx)
	if err != nil {
		return "", err
	}
	return a.d.Remote.Run(ctx, target, command, stdin)
}

// tunnel forwards the socket of the sandbox to the attachment's socket here, with the current SSH target.
func (a *attachment) tunnel(ctx context.Context, remote string) error {
	target, err := a.sshTarget(ctx)
	if err != nil {
		return err
	}
	return a.d.Remote.Tunnel(ctx, target, remote, a.sock)
}

func (a *attachment) status() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state
}

func (a *attachment) setStatus(s string) {
	a.mu.Lock()
	changed := a.state != s
	a.state = s
	a.mu.Unlock()
	if changed {
		a.d.Hub.Publish(HubEvent{Type: EventGrants})
	}
}

// attach prepares the sandbox, serves the attachment's socket, and keeps the tunnel up until the grant ends.
func (d *Daemon) attach(ctx context.Context, g *grant, target string) error {
	if !g.live(d.Now()) {
		return errors.New("the grant has ended")
	}
	if existing := g.attachment(target); existing != nil {
		return nil
	}
	a := &attachment{ID: newID("a_"), Target: target, grant: g, d: d, done: make(chan struct{}), state: "preparing"}
	a.sock = filepath.Join(d.Home, "s", a.ID+".sock")
	keys, err := channel.NewKeys(a.ID, g.Expires.Add(time.Hour))
	if err != nil {
		return err
	}
	a.keys = keys
	if err := a.serve(); err != nil {
		return err
	}
	if err := a.prepare(ctx); err != nil {
		a.stop(false)
		return err
	}
	g.mu.Lock()
	if g.ended {
		g.mu.Unlock()
		a.stop(true)
		return errors.New("the grant ended during the attachment")
	}
	g.attachments[target] = a
	g.mu.Unlock()
	loop, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	go a.keepTunnel(loop)
	d.Audit.Record(Event{Event: "attach", Grant: g.ID, Profile: g.Profile, Target: target, Outcome: "attached"})
	d.Hub.Publish(HubEvent{Type: EventGrants})
	return nil
}

func (a *attachment) serve() error {
	tlsConfig, err := channel.ServerConfig(a.keys)
	if err != nil {
		return err
	}
	_ = os.Remove(a.sock)
	listener, err := net.Listen("unix", a.sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(a.sock, 0o600); err != nil {
		_ = listener.Close()
		return err
	}
	a.server = &http.Server{Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = a.server.Serve(tls.NewListener(listener, tlsConfig)) }()
	return nil
}

// The first step in the sandbox: write the grant file and the ID of the attachment, remove a stale socket, and say
// what the sandbox has.
const prepareScript = `set -e
umask 077
D="$HOME/.munikey"
mkdir -p "$D/bin"
rm -f "$D/munikey.sock"
printf '%%s' '%[1]s' | base64 -d > "$D/grant.json.tmp"
mv "$D/grant.json.tmp" "$D/grant.json"
printf '%%s\n' '%[2]s' > "$D/attach"
C=""
if [ -x "$D/bin/munikey-client" ]; then C="$D/bin/munikey-client"
elif command -v munikey-client >/dev/null 2>&1; then C="$(command -v munikey-client)"; fi
echo "home=$HOME"
echo "arch=$(uname -m)"
echo "client=$C"
if [ -n "$C" ]; then echo "client_version=$("$C" version 2>/dev/null | awk '{print $2}')"; fi
echo "git=$(command -v git || true)"
`

func (a *attachment) prepare(ctx context.Context) error {
	g := a.grant
	file, err := json.Marshal(grantFile(g, a))
	if err != nil {
		return err
	}
	script := fmt.Sprintf(prepareScript, base64.StdEncoding.EncodeToString(file), a.ID)
	out, err := a.run(ctx, "sh -s", strings.NewReader(script))
	if err != nil {
		return fmt.Errorf("prepare the sandbox: %w", err)
	}
	facts := parseFacts(out)
	a.home = facts["home"]
	if a.home == "" {
		return fmt.Errorf("prepare the sandbox: it did not say its home folder")
	}
	client := facts["client"]
	// A client of another release reads another grant file, so the sandbox gets the client of this release.
	stale := client != "" && a.d.Version != "" && a.d.Version != "dev" && facts["client_version"] != a.d.Version
	if client == "" || stale {
		if client, err = a.upload(ctx, facts["arch"]); err != nil {
			return err
		}
	}
	var setup []string
	if g.profile.GitHub != nil && facts["git"] != "" {
		setup = append(setup, fmt.Sprintf("git config --global credential.https://github.com.helper %s", shellQuote("!"+client+" git")))
	}
	// The daemon keeps the leases, and serves MCP and the proxy. A new session keeps it alive after the SSH session
	// that started it ends. A daemon of the same version keeps its place, and it reads the new grant file.
	setup = append(setup, fmt.Sprintf(`L="$HOME/.munikey/serve.log"; if command -v setsid >/dev/null 2>&1; `+
		`then setsid %[1]s serve </dev/null >>"$L" 2>&1 & else nohup %[1]s serve </dev/null >>"$L" 2>&1 & fi`,
		shellQuote(client)))
	// The commands of the README call munikey-client by its name, also without egress, so a link puts it on the PATH
	// with no change to a shell file: in /usr/local/bin for root, or else in ~/.local/bin, which the ~/.profile of
	// Debian and Ubuntu puts on the PATH. A file of another program keeps its place.
	setup = append(setup, fmt.Sprintf(`if [ "$(id -u)" = 0 ] && [ -w /usr/local/bin ]; then T=/usr/local/bin; `+
		`else T="$HOME/.local/bin"; mkdir -p "$T"; fi; `+
		`if [ ! -e "$T/munikey-client" ] || [ -L "$T/munikey-client" ]; then ln -sfn %s "$T/munikey-client"; fi`,
		shellQuote(client)))
	if g.profile.Egress {
		setup = append(setup, hookScript(client))
	}
	// Each agent of the sandbox user gets the MCP servers of the grant, so no agent needs setup.
	if names := g.profile.MCPNames(); len(names) > 0 {
		setup = append(setup, fmt.Sprintf(`%s wire %s >>"$HOME/.munikey/serve.log" 2>&1 || true`, shellQuote(client), strings.Join(names, " ")))
	}
	a.client = client
	if _, err := a.run(ctx, "sh -s", strings.NewReader(strings.Join(setup, "\n")+"\n")); err != nil {
		return fmt.Errorf("set up the sandbox client: %w", err)
	}
	return nil
}

// envScript is ~/.munikey/env.sh. Each shell of the sandbox user reads it. It puts the folder of munikey-client on
// the PATH, so the commands of the README work, and it runs munikey-client env only when the attachment changes or
// the daemon left, so a shell pays one read of a small file. It makes each later bash read it too, through BASH_ENV,
// and each prompt, so a shell or an agent that started before a grant gets the grant at its next command.
const envScript = `# Munikey: munikey-client env sets the variables of the egress proxy of the grant, and removes them after it.
case ":${PATH:-}:" in *":$HOME/.munikey/bin:"*) ;; *) export PATH="${PATH:+$PATH:}$HOME/.munikey/bin" ;; esac
__munikey=""
[ -r "$HOME/.munikey/attach" ] && read -r __munikey < "$HOME/.munikey/attach"
if [ "$__munikey" != "${MUNIKEY_ATTACH:-}" ] || { [ -n "${MUNIKEY_VARS:-}" ] && [ ! -S "$HOME/.munikey/local.sock" ]; }; then
  if [ -x CLIENT ]; then eval "$(CLIENT env 2>/dev/null)"; fi
fi
unset __munikey
if [ -z "${BASH_ENV:-}" ]; then export BASH_ENV="$HOME/.munikey/env.sh"; fi
case "$-" in *i*)
  if [ -n "${BASH_VERSION:-}" ]; then
    case "${PROMPT_COMMAND:-}" in *.munikey/env.sh*) ;; *) PROMPT_COMMAND=". \"\$HOME/.munikey/env.sh\"${PROMPT_COMMAND:+; $PROMPT_COMMAND}" ;; esac
  elif [ -n "${ZSH_VERSION:-}" ]; then
    eval '__munikey_precmd() { . "$HOME/.munikey/env.sh"; }; (( ${precmd_functions[(I)__munikey_precmd]} )) || precmd_functions+=(__munikey_precmd)'
  fi ;;
esac
`

// hookScript makes each shell of the sandbox user read env.sh. The line goes first in ~/.bashrc, because a .bashrc
// often stops early in a shell that is not interactive, and an agent runs its commands in such a shell. It also goes
// into ~/.profile, ~/.zshenv, which each zsh reads, and /etc/profile.d when the user can write there. The hook stays
// after the grant ends: env.sh then removes the variables of the grant.
func hookScript(client string) string {
	env := strings.ReplaceAll(envScript, "CLIENT", shellQuote(client))
	return fmt.Sprintf(`D="$HOME/.munikey"
printf '%%s' '%[1]s' | base64 -d > "$D/%[2]s"
LINE='[ -r "$HOME/.munikey/%[2]s" ] && . "$HOME/.munikey/%[2]s" # munikey'
if [ -d /etc/profile.d ] && [ -w /etc/profile.d ]; then printf '%%s\n' "$LINE" > /etc/profile.d/munikey.sh; fi
add() {
  if grep -q '# munikey$' "$1" 2>/dev/null; then return 0; fi
  { printf '%%s\n' "$LINE"; cat "$1" 2>/dev/null || true; } > "$D/rc.tmp" && cat "$D/rc.tmp" > "$1" && rm -f "$D/rc.tmp"
}
add "$HOME/.bashrc"
if [ -e "$HOME/.profile" ]; then add "$HOME/.profile"; fi
if command -v zsh >/dev/null 2>&1 || [ -e "$HOME/.zshenv" ]; then add "$HOME/.zshenv"; fi`, base64.StdEncoding.EncodeToString([]byte(env)), wire.EnvName)
}

// upload copies the sandbox client into a sandbox that has none.
func (a *attachment) upload(ctx context.Context, machine string) (string, error) {
	arch := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[machine]
	if arch == "" {
		return "", fmt.Errorf("the sandbox runs on %q, and Munikey has no client for it", machine)
	}
	binary, err := a.d.ClientBinary(a.grant.cfg, arch)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		return "", err
	}
	command := `D="$HOME/.munikey/bin" && mkdir -p "$D" && cat > "$D/.client.tmp" && chmod 755 "$D/.client.tmp" && mv "$D/.client.tmp" "$D/munikey-client"`
	if _, err := a.run(ctx, command, bytes.NewReader(data)); err != nil {
		return "", fmt.Errorf("copy the client into the sandbox: %w", err)
	}
	return a.home + "/.munikey/bin/munikey-client", nil
}

// keepTunnel runs the SSH tunnel, and starts it again after a pause when it ends, until the attachment stops.
func (a *attachment) keepTunnel(ctx context.Context) {
	defer close(a.done)
	remote := a.home + "/" + wire.Dir + "/" + wire.SocketName
	pause := time.Second
	for first := true; ctx.Err() == nil; first = false {
		if !first {
			// A killed tunnel can leave its socket behind, and a server may refuse to bind over it.
			_, _ = a.run(ctx, `rm -f "$HOME/.munikey/munikey.sock"`, nil)
		}
		a.setStatus("connecting")
		started := time.Now()
		timer := time.AfterFunc(3*time.Second, func() { a.setStatus("connected") })
		err := a.tunnel(ctx, remote)
		timer.Stop()
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			pause = time.Second
		}
		reason := "the tunnel ended"
		if err != nil {
			reason = err.Error()
		}
		a.setStatus("waiting: " + reason)
		log.Print(Redact(fmt.Sprintf("attachment %s on %s: %s; again in %s", a.ID, a.Target, reason, pause)))
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, 30*time.Second)
	}
}

// stop ends the tunnel and the socket. With clean, it also removes the grant file from the sandbox.
func (a *attachment) stop(clean bool) {
	if a.cancel != nil {
		a.cancel()
		<-a.done
	}
	if a.server != nil {
		_ = a.server.Close()
	}
	_ = os.Remove(a.sock)
	if clean {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		unwire := ""
		if a.client != "" {
			unwire = fmt.Sprintf(`; if [ -x %[1]s ]; then %[1]s unwire >>"$D/serve.log" 2>&1 || true; fi`, shellQuote(a.client))
		}
		_, _ = a.run(ctx, `D="$HOME/.munikey"; rm -f "$D/grant.json" "$D/attach" "$D/munikey.sock"`+unwire, nil)
	}
}

func grantFile(g *grant, a *attachment) wire.GrantFile {
	file := wire.GrantFile{Version: wire.Version, Grant: g.ID, Attach: a.ID, Profile: g.Profile, Expires: g.Expires,
		Keys: channel.Keys{ServerCert: a.keys.ServerCert, ClientCert: a.keys.ClientCert, ClientKey: a.keys.ClientKey}}
	if gh := g.profile.GitHub; gh != nil {
		file.Services.GitHub = &wire.GitHub{Away: gh.Away, Repositories: gh.Repositories}
	}
	for name, m := range g.profile.MCP {
		if file.Services.MCP == nil {
			file.Services.MCP = map[string]*wire.MCP{}
		}
		file.Services.MCP[name] = &wire.MCP{Away: m.Away, URL: m.URL, Filter: mcpFilter(m)}
	}
	for name := range g.profile.Secrets {
		file.Services.Secrets = append(file.Services.Secrets, name)
	}
	if len(file.Services.Secrets) > 0 {
		sort.Strings(file.Services.Secrets)
		file.Services.SecretsAway = g.profile.Away
	}
	if g.profile.Egress {
		egress := &wire.Egress{Env: g.profile.Placeholders()}
		for _, rule := range g.profile.Rules() {
			egress.Rules = append(egress.Rules, wire.Rule{Host: rule.Host, Header: rule.Header, Value: rule.Value, Git: rule.Git})
		}
		file.Services.Egress = egress
	}
	return file
}

func mcpFilter(m *config.MCP) mcp.Filter {
	return mcp.Filter{Allow: m.AllowTools, Deny: m.DenyTools, Ask: m.AskTools}
}

func parseFacts(out string) map[string]string {
	facts := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			facts[key] = value
		}
	}
	return facts
}

// handler is the API that the sandbox client reaches through the tunnel.
func (a *attachment) handler() http.Handler {
	g, d := a.grant, a.d
	mux := http.NewServeMux()
	live := func(w http.ResponseWriter) bool {
		if !g.live(d.Now()) {
			writeError(w, http.StatusForbidden, errors.New("the grant has ended"))
			return false
		}
		return true
	}
	record := func(e Event) {
		e.Grant, e.Profile, e.Target = g.ID, g.Profile, a.Target
		d.Audit.Record(e)
	}
	answer := func(w http.ResponseWriter, e Event, v any, err error) {
		if err == nil {
			e.Outcome = "given"
			record(e)
			writeJSON(w, http.StatusOK, v)
			return
		}
		var r refused
		if errors.As(err, &r) {
			e.Outcome = "refused"
			record(e)
			writeError(w, http.StatusForbidden, err)
			return
		}
		e.Outcome = "failed"
		record(e)
		log.Printf("grant %s: %s: %v", g.ID, e.Service, err)
		writeError(w, http.StatusBadGateway, fmt.Errorf("Munikey could not get the %s credential; see its log", e.Service))
	}
	mux.HandleFunc("GET /v1/grant", func(w http.ResponseWriter, r *http.Request) {
		if live(w) {
			file := grantFile(g, a)
			file.Keys = channel.Keys{}
			writeJSON(w, http.StatusOK, file)
		}
	})
	mux.HandleFunc("POST /v1/token", func(w http.ResponseWriter, r *http.Request) {
		var req wire.TokenRequest
		if !live(w) || !readJSON(w, r, &req) {
			return
		}
		event := Event{Event: "token", Service: req.Service, Detail: req.Repository}
		name, isMCP := strings.CutPrefix(req.Service, "mcp:")
		switch {
		case req.Service == "github":
			token, err := d.Services.GitHub(r.Context(), g, req.Repository)
			answer(w, event, token, err)
		case isMCP:
			token, err := d.Services.MCPLease(r.Context(), g, name)
			answer(w, event, token, err)
		default:
			answer(w, event, nil, refusal(fmt.Sprintf("no service %q", req.Service)))
		}
	})
	mux.HandleFunc("POST /v1/secret", func(w http.ResponseWriter, r *http.Request) {
		var req wire.SecretRequest
		if !live(w) || !readJSON(w, r, &req) {
			return
		}
		value, err := d.Services.Secret(r.Context(), g, req.Name)
		lease := g.profile.Away == config.AwayLease
		answer(w, Event{Event: "secret", Service: "secrets", Detail: req.Name}, wire.SecretResponse{Value: value, Lease: lease}, err)
	})
	for name, m := range g.profile.MCP {
		tokens := d.Services.MCPTokens(g, name)
		proxy, err := mcp.New(m.URL, func(ctx context.Context) (string, error) {
			set, err := tokens.Access(ctx)
			return set.AccessToken, err
		}, mcpFilter(m))
		if err != nil {
			log.Printf("grant %s: the MCP server %s: %v", g.ID, name, err)
			continue
		}
		proxy.Ask = func(ctx context.Context, tool string) bool {
			ok, err := d.Approver.Approve(ctx, Approval{Kind: KindTool, Profile: g.Profile, Target: Redact(a.Target),
				Service: name, Tool: tool, Message: fmt.Sprintf("Allow the agent in %s to call the %s tool %s?", Redact(a.Target), m.Title(), tool)})
			return err == nil && ok
		}
		proxy.Record = func(tool string, decision mcp.Decision) {
			record(Event{Event: "mcp", Service: name, Detail: tool, Outcome: decision.String()})
		}
		mux.Handle("/v1/mcp/"+name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if live(w) {
				proxy.ServeHTTP(w, r)
			}
		}))
	}
	return mux
}

// executable is the program of this process, with its links resolved: the munikey command is often a link into the
// app, and the clients live beside the program in the app. A program that moved away keeps the path it started from.
func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		return resolved, nil
	}
	return exe, nil
}

// FindClientBinary finds the sandbox client: in the file, or beside the broker as munikey-client-linux-<arch>.
func FindClientBinary(cfg *config.Config, arch string) (string, error) {
	if cfg != nil {
		if path := map[string]string{"amd64": cfg.Client.LinuxAmd64, "arm64": cfg.Client.LinuxArm64}[arch]; path != "" {
			return path, nil
		}
	}
	exe, err := executable()
	if err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "munikey-client-linux-"+arch)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("the sandbox has no client, and Munikey has none for linux/%s: "+
		"put munikey-client-linux-%s beside munikey, or set [client] linux_%s in the file", arch, arch, arch)
}
