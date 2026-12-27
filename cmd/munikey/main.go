// Command munikey runs on the person's machine. It keeps the credentials, starts grants after one approval,
// and gives agents in remote sandboxes only the rights of a profile, until the grant ends.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/munitoai/munikey/internal/broker"
	"github.com/munitoai/munikey/internal/config"
	"github.com/munitoai/munikey/internal/github"
	"github.com/munitoai/munikey/internal/oauth"
	"github.com/munitoai/munikey/internal/source"
)

var version = "dev"

const usage = `munikey gives agents in remote sandboxes short, scoped credentials from this machine.

Usage:
  munikey connect github [--org NAME]                         make your own GitHub App in two clicks, or install yours again
  munikey connect mcp URL [--name NAME]                       sign in to a remote MCP server, such as Notion's
  munikey connect linear                                      the same, for Linear's MCP server
  munikey connect key openai|anthropic|gemini|munito          keep an API key; the proxy adds it to each request
  munikey connect key munito --from munito-login              keep the key that munito login saved
  munikey connect key NAME --host HOST [--header H] [--value "Bearer {secret:NAME}"]
  munikey connections                                         show the connected accounts
  munikey disconnect github|NAME
  munikey grant start [--profile NAME] (--target SSH_DESTINATION | --all) [--for 8h]
  munikey grant list
  munikey grant revoke GRANT_ID
  munikey attach --target SSH_DESTINATION [--profile NAME]   attach an open grant for all sandboxes
  munikey detach --target SSH_DESTINATION
  munikey login NAME --profile PROFILE                        sign in to an MCP server with an OAuth client of your own
  munikey check [--profile NAME] [--mint]                     read each source of the profiles
  munikey store REFERENCE < FILE                              store a value from stdin, such as a private key
  munikey audit [-n 20]
  munikey serve                                               run the broker in the foreground
  munikey version

A target is an SSH destination, or the ID of a Munito sandbox, such as sbx_01abc. For a Munito sandbox, Munikey asks
the Munito API for each SSH user that it needs, with the key of munito login.

The profiles are in ` + "~/.config/munikey/munikey.toml" + ` ($MUNIKEY_CONFIG). With no file, the profile "dev"
gives each connected account.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx)
	case "grant":
		err = grantCommand(ctx, os.Args[2:])
	case "attach":
		err = attach(ctx, os.Args[2:])
	case "detach":
		err = detach(ctx, os.Args[2:])
	case "connect":
		err = connect(ctx, os.Args[2:])
	case "connections":
		err = connections(ctx)
	case "disconnect":
		err = disconnect(ctx, os.Args[2:])
	case "login":
		err = login(ctx, os.Args[2:])
	case "check":
		err = check(ctx, os.Args[2:])
	case "store":
		err = store(ctx, os.Args[2:])
	case "audit":
		err = audit(os.Args[2:])
	case "version", "--version":
		fmt.Println("munikey", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "munikey:", err)
		os.Exit(1)
	}
}

func home() string {
	if dir := os.Getenv("MUNIKEY_HOME"); dir != "" {
		return dir
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".munikey")
}

func serve(ctx context.Context) error {
	h := home()
	if err := os.MkdirAll(h, 0o700); err != nil {
		return err
	}
	// With the app open, the hub sends each question to it, for Touch ID. Without it, a dialog asks.
	hub := &broker.Hub{Fallback: broker.Dialog{}}
	d := &broker.Daemon{
		Home:       h,
		ConfigPath: config.DefaultPath(),
		Remote:     broker.SSH{},
		Approver:   hub,
		Hub:        hub,
		Version:    version,
		Audit:      broker.NewAudit(filepath.Join(h, "audit.jsonl")),
		SSHAccess:  broker.MunitoSSHAccess("", nil),
	}
	fmt.Fprintf(os.Stderr, "munikey %s serves %s\n", version, broker.ControlSocket(h))
	return d.Serve(ctx)
}

// control reaches the daemon, and starts it in the background when it does not run.
func control(ctx context.Context) (*http.Client, error) {
	sock := broker.ControlSocket(home())
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	if healthy(ctx, c) {
		return c, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(home(), 0o700); err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(filepath.Join(home(), "munikey.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()
	cmd := exec.Command(exe, "serve")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the Munikey service: %w", err)
	}
	_ = cmd.Process.Release()
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		if healthy(ctx, c) {
			return c, nil
		}
	}
	return nil, fmt.Errorf("the Munikey service did not start: see %s", filepath.Join(home(), "munikey.log"))
}

func healthy(ctx context.Context, c *http.Client) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://munikey/v1/health", nil)
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func call(ctx context.Context, method, path string, body, out any) error {
	c, err := control(ctx)
	if err != nil {
		return err
	}
	var payload io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://munikey"+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		var problem struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &problem)
		if problem.Error == "" {
			problem.Error = resp.Status
		}
		return errors.New(problem.Error)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func grantCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("grant needs start, list or revoke")
	}
	switch args[0] {
	case "start":
		fs := flag.NewFlagSet("grant start", flag.ContinueOnError)
		profile := fs.String("profile", "", "the profile to give")
		target := fs.String("target", "", "the SSH destination of the sandbox, or the ID of a Munito sandbox (sbx_...)")
		all := fs.Bool("all", false, "give the profile to each sandbox that you attach, with no prompt")
		length := fs.String("for", "", "how long the grant lasts, such as 8h (at most the max_grant of the profile)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *profile == "" {
			var profiles []broker.ProfileView
			if err := call(ctx, http.MethodGet, "/v1/profiles", nil, &profiles); err != nil {
				return err
			}
			if len(profiles) != 1 {
				return errors.New("name a profile with --profile")
			}
			*profile = profiles[0].Name
		}
		req := broker.StartRequest{Profile: *profile, Target: *target, All: *all, For: *length}
		var status broker.StatusView
		if err := call(ctx, http.MethodGet, "/v1/status", nil, &status); err != nil {
			return err
		}
		if status.App {
			fmt.Println("Approve the grant in the Munikey app.")
		} else if terminal() {
			ok, err := askInTerminal(req)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("the grant was not approved")
			}
			req.Approved = true
		}
		var view broker.GrantView
		if err := call(ctx, http.MethodPost, "/v1/grants", req, &view); err != nil {
			return err
		}
		fmt.Printf("%s: %s gives %s until %s\n", view.ID, view.Profile, describeTarget(view.Target), view.Expires.Local().Format(time.Kitchen))
		return nil
	case "list":
		var views []broker.GrantView
		if err := call(ctx, http.MethodGet, "/v1/grants", nil, &views); err != nil {
			return err
		}
		if len(views) == 0 {
			fmt.Println("No open grants.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "GRANT\tPROFILE\tTARGET\tLEFT\tSANDBOXES")
		for _, v := range views {
			var sandboxes []string
			for _, a := range v.Attachments {
				sandboxes = append(sandboxes, a.Target+" ("+a.Status+")")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", v.ID, v.Profile, describeTarget(v.Target),
				time.Until(v.Expires).Round(time.Minute), strings.Join(sandboxes, ", "))
		}
		return w.Flush()
	case "revoke":
		if len(args) != 2 {
			return errors.New("grant revoke needs a grant id")
		}
		if err := call(ctx, http.MethodDelete, "/v1/grants/"+args[1], nil, nil); err != nil {
			return err
		}
		fmt.Println("Revoked", args[1])
		return nil
	}
	return fmt.Errorf("unknown grant command %q", args[0])
}

func describeTarget(target string) string {
	if target == broker.AllTargets {
		return "all sandboxes"
	}
	return target
}

func terminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func askInTerminal(req broker.StartRequest) (bool, error) {
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return false, err
	}
	profile, err := cfg.Profile(req.Profile)
	if err != nil {
		return false, err
	}
	length := min(config.DefaultGrant, profile.MaxGrant.Duration)
	if req.For != "" {
		if length, err = time.ParseDuration(req.For); err != nil {
			return false, fmt.Errorf("bad length %q", req.For)
		}
	}
	target := req.Target
	if req.All {
		target = broker.AllTargets
	}
	fmt.Println(broker.StartQuestion(profile, target, length))
	fmt.Print("Approve? [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

func attach(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	target := fs.String("target", "", "the SSH destination of the sandbox")
	profile := fs.String("profile", "", "the profile of the open grant for all sandboxes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var view broker.GrantView
	if err := call(ctx, http.MethodPost, "/v1/attach", broker.AttachRequest{Target: *target, Profile: *profile}, &view); err != nil {
		return err
	}
	fmt.Printf("%s: %s is attached to %s\n", view.ID, view.Profile, *target)
	return nil
}

func detach(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("detach", flag.ContinueOnError)
	target := fs.String("target", "", "the SSH destination of the sandbox")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return call(ctx, http.MethodPost, "/v1/detach", broker.AttachRequest{Target: *target}, nil)
}

// login signs in with an OAuth client of the person's own, such as a Linear OAuth app, which can act as an app user.
func login(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("login needs the name of an MCP server, such as linear")
	}
	fs := flag.NewFlagSet("login "+args[0], flag.ContinueOnError)
	profileName := fs.String("profile", "", "the profile whose sign-in to make")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	profile, err := cfg.Profile(*profileName)
	if err != nil {
		return err
	}
	m := profile.MCP[args[0]]
	if m == nil {
		return fmt.Errorf("the profile %s has no MCP server %s", profile.Name, args[0])
	}
	client := oauth.New(m.ClientID, m.Authorize, m.TokenURL, m.RevokeURL, m.Resource)
	client.Params = m.Params
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	set, err := client.Login(ctx, m.Callback, m.Scopes, openBrowser)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(set)
	if err := source.New(cfg.Infisical).Set(ctx, m.Token, string(data)); err != nil {
		return err
	}
	fmt.Printf("Signed in to %s %s, with %s. Munikey keeps the sign-in at %s.\n", m.Title(), m.Detail(), set.Scope, m.Token)
	fmt.Println("Restart the Munikey service if it runs, so it reads the new sign-in.")
	return nil
}

// connectKey keeps an API key. It reads the key from stdin, or asks for it in the terminal with no echo.
func connectKey(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("connect key needs a preset (openai, anthropic, gemini, munito) or the name of a variable")
	}
	req := broker.KeyRequest{}
	if _, ok := config.KeyPresets[args[0]]; ok {
		req.Preset = args[0]
	} else {
		req.Name = args[0]
	}
	fs := flag.NewFlagSet("connect key", flag.ContinueOnError)
	fs.StringVar(&req.Host, "host", "", "the host whose requests get the key, such as api.example.com")
	fs.StringVar(&req.Header, "header", "", "the header that holds the key (Authorization)")
	fs.StringVar(&req.Value, "value", "", "the value of the header, with the key as {secret:NAME} (Bearer {secret:NAME})")
	fs.StringVar(&req.From, "from", "", "munito-login: the key that munito login saved, with no paste")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if req.Preset == "" && req.Host == "" {
		return errors.New("give --host, the host whose requests get the key")
	}
	if req.From == "" {
		key, err := readKey("Paste the key, then press Return: ")
		if err != nil {
			return err
		}
		req.Key = key
	}
	var view broker.ConnectionView
	if err := call(ctx, http.MethodPost, "/v1/keys", req, &view); err != nil {
		return err
	}
	place := "in your Keychain"
	if runtime.GOOS != "darwin" {
		place = "in a file that only you can read, in ~/.munikey/secrets"
	}
	fmt.Printf("Connected: %s. Munikey keeps the key %s, and the sandbox gets a placeholder.\n", view.Detail, place)
	return nil
}

func readKey(prompt string) (string, error) {
	if !terminal() {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
		return strings.TrimSpace(string(data)), err
	}
	fmt.Fprint(os.Stderr, prompt)
	echo := func(on string) {
		cmd := exec.Command("stty", on)
		cmd.Stdin = os.Stdin
		_ = cmd.Run()
	}
	echo("-echo")
	defer func() {
		echo("echo")
		fmt.Fprintln(os.Stderr)
	}()
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// connect runs a flow of the service, and waits until the person finishes it in the browser.
func connect(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "key" {
		return connectKey(ctx, args[1:])
	}
	if len(args) == 0 || (args[0] != "github" && args[0] != "mcp" && args[0] != "linear") {
		return errors.New("connect needs github, mcp URL, linear, or key")
	}
	req := broker.ConnectRequest{Service: args[0]}
	rest := args[1:]
	if args[0] == "mcp" {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return errors.New("connect mcp needs the URL of the MCP server, such as https://mcp.notion.com/mcp")
		}
		req.URL, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet("connect "+args[0], flag.ContinueOnError)
	fs.StringVar(&req.Owner, "org", "", "make the GitHub App in this organization, of which you are an owner or an app manager")
	fs.StringVar(&req.Name, "name", "", "the name of the MCP server, which agents see, such as notion")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	var flow broker.FlowView
	if err := call(ctx, http.MethodPost, "/v1/connect", req, &flow); err != nil {
		return err
	}
	switch {
	case args[0] == "github" && flow.App != "":
		fmt.Printf("Munikey keeps the app %s. In the browser, choose the repositories of the app and click Install.\n", flow.App)
	case args[0] == "github":
		fmt.Println("In the browser, click Create GitHub App, then choose the repositories and click Install.")
	default:
		fmt.Printf("In the browser, approve Munikey for the MCP server %s.\n", flow.Name)
	}
	_ = openBrowser(flow.URL)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	for flow.Status == "waiting" {
		select {
		case <-ctx.Done():
			return errors.New("the browser did not finish in 15 minutes: run the command again")
		case <-time.After(time.Second):
		}
		if err := call(ctx, http.MethodGet, "/v1/connect/"+flow.State, nil, &flow); err != nil {
			return err
		}
	}
	if flow.Status == "failed" {
		return errors.New(flow.Error)
	}
	fmt.Printf("Connected: %s.\n", flow.Detail)
	return nil
}

func connections(ctx context.Context) error {
	var views []broker.ConnectionView
	// The person chooses the repositories of the GitHub App at GitHub, so the list comes from GitHub each time.
	if err := call(ctx, http.MethodPost, "/v1/connections/github/refresh", nil, &views); err != nil {
		fmt.Fprintf(os.Stderr, "munikey: GitHub: %v\n", err)
		if err := call(ctx, http.MethodGet, "/v1/connections", nil, &views); err != nil {
			return err
		}
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, v := range views {
		state := "not connected: " + connectCommand(v)
		if v.Connected {
			state = v.Detail + ", since " + v.Since.Local().Format("Jan 2")
		}
		fmt.Fprintf(w, "%s\t%s\n", v.Title, state)
	}
	return w.Flush()
}

// connectCommand is the command that connects a service that is not connected yet.
func connectCommand(v broker.ConnectionView) string {
	if v.Kind != "key" {
		return "munikey connect " + v.Service
	}
	name := v.Service
	for preset, p := range config.KeyPresets {
		if p.Name == v.Service {
			name = preset
		}
	}
	if v.Suggestion != "" {
		return "munikey connect key " + name + " --from " + v.Suggestion
	}
	return "munikey connect key " + name
}

func disconnect(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("disconnect needs github, or the name of an MCP server or a key")
	}
	if err := call(ctx, http.MethodDelete, "/v1/connections/"+args[0], nil, nil); err != nil {
		return err
	}
	fmt.Printf("Disconnected %s, and deleted its secret on this machine.\n", args[0])
	if args[0] == "github" {
		fmt.Println("The GitHub App stays at GitHub. Delete it in the settings of the app, if you want.")
	}
	return nil
}

func openBrowser(url string) error {
	fmt.Println("Open this page to approve the app, if your browser does not open it:")
	fmt.Println(" ", url)
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "linux":
		if _, err := exec.LookPath("xdg-open"); err == nil {
			return exec.Command("xdg-open", url).Start()
		}
	}
	return nil
}

func check(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	only := fs.String("profile", "", "check one profile")
	mint := fs.Bool("mint", false, "also mint one GitHub token, and revoke it at once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	resolver := source.New(cfg.Infisical)
	failed := false
	report := func(profile, what string, err error) {
		status := "ok"
		if err != nil {
			status, failed = "FAILED: "+err.Error(), true
		}
		fmt.Printf("%-12s %-36s %s\n", profile, what, status)
	}
	for _, name := range cfg.ProfileNames() {
		if *only != "" && name != *only {
			continue
		}
		p := cfg.Profiles[name]
		if g := p.GitHub; g != nil {
			if g.Token != "" {
				_, err := resolver.Get(ctx, g.Token)
				report(name, "github token", err)
			} else {
				key, err := resolver.Get(ctx, g.PrivateKey)
				if err == nil {
					_, err = github.ParseKey([]byte(key))
				}
				report(name, "github app key", err)
				if repo := g.ForeignRepository(); repo != "" {
					report(name, "github repositories", fmt.Errorf("%s is not a repository of %s, the account of the GitHub App installation", repo, g.InstallationAccount))
				} else if err == nil && *mint {
					minter := github.NewMinter(g.API)
					token, err := minter.Mint(ctx, g.AppClientID, []byte(key), g.InstallationID, g.RepositoryNames(), g.Permissions)
					if err == nil {
						if repo := g.Unnamed(token.FullNames()); repo != "" {
							err = fmt.Errorf("GitHub gave %s, which the profile does not name", repo)
						}
						if revoke := minter.Revoke(ctx, token.Value); err == nil {
							err = revoke
						}
					}
					report(name, "github mint and revoke", err)
				}
			}
		}
		for _, server := range p.MCPNames() {
			text, err := resolver.Get(ctx, p.MCP[server].Token)
			if err == nil {
				var set oauth.TokenSet
				if err = json.Unmarshal([]byte(text), &set); err == nil && set.RefreshToken == "" {
					err = errors.New("no refresh token: run munikey connect again")
				}
			}
			report(name, "mcp "+server+" sign-in", err)
		}
		for secret, ref := range p.Secrets {
			_, err := resolver.Get(ctx, ref)
			report(name, "secret "+secret, err)
		}
	}
	if failed {
		return errors.New("some sources failed")
	}
	return nil
}

// store writes a value from standard input, so the value never shows in the shell history or the list of processes.
func store(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("store needs one reference, such as keychain:munikey/github-app-key")
	}
	if terminal() {
		return errors.New("give the value on standard input: munikey store REFERENCE < FILE")
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	value := strings.TrimRight(string(data), "\n")
	if value == "" {
		return errors.New("standard input is empty")
	}
	var infisical *config.Infisical
	if cfg, err := config.Load(config.DefaultPath()); err == nil {
		infisical = cfg.Infisical
	}
	if err := source.New(infisical).Set(ctx, args[0], value); err != nil {
		return err
	}
	fmt.Printf("Stored %d bytes at %s.\n", len(value), args[0])
	return nil
}

func audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	n := fs.Int("n", 20, "how many of the last events to show")
	if err := fs.Parse(args); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(home(), "audit.jsonl"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println("No events yet.")
			return nil
		}
		return err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TIME\tEVENT\tGRANT\tTARGET\tSERVICE\tDETAIL\tOUTCOME")
	for _, line := range lines {
		var e broker.Event
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("Jan 2 15:04:05"), e.Event, e.Grant,
			e.Target, e.Service, e.Detail, e.Outcome)
	}
	return w.Flush()
}
