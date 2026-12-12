// Command munito-broker runs on the person's machine. It keeps the credentials, starts grants after one approval,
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

	"github.com/munitoai/broker/internal/broker"
	"github.com/munitoai/broker/internal/config"
	"github.com/munitoai/broker/internal/github"
	"github.com/munitoai/broker/internal/linear"
	"github.com/munitoai/broker/internal/source"
)

var version = "dev"

const usage = `munito-broker gives agents in remote sandboxes short, scoped credentials from this machine.

Usage:
  munito-broker grant start --profile NAME (--target SSH_DESTINATION | --all) [--for 8h]
  munito-broker grant list
  munito-broker grant revoke GRANT_ID
  munito-broker attach --target SSH_DESTINATION [--profile NAME]   attach an open grant for all sandboxes
  munito-broker detach --target SSH_DESTINATION
  munito-broker login linear --profile NAME                         sign in to Linear once, with PKCE
  munito-broker check [--profile NAME] [--mint]                     read each source of the profiles
  munito-broker store REFERENCE < FILE                              store a value from stdin, such as a private key
  munito-broker audit [-n 20]
  munito-broker serve                                               run the broker in the foreground
  munito-broker version

The profiles are in ` + "~/.config/munito-broker/broker.toml" + ` ($MUNITO_BROKER_CONFIG).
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
	case "login":
		err = login(ctx, os.Args[2:])
	case "check":
		err = check(ctx, os.Args[2:])
	case "store":
		err = store(ctx, os.Args[2:])
	case "audit":
		err = audit(os.Args[2:])
	case "version", "--version":
		fmt.Println("munito-broker", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "munito-broker:", err)
		os.Exit(1)
	}
}

func home() string {
	if dir := os.Getenv("MUNITO_BROKER_HOME"); dir != "" {
		return dir
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".munito-broker")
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
	}
	fmt.Fprintf(os.Stderr, "munito-broker %s serves %s\n", version, broker.ControlSocket(h))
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
	logFile, err := os.OpenFile(filepath.Join(home(), "broker.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer logFile.Close()
	cmd := exec.Command(exe, "serve")
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the broker: %w", err)
	}
	_ = cmd.Process.Release()
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		if healthy(ctx, c) {
			return c, nil
		}
	}
	return nil, fmt.Errorf("the broker did not start: see %s", filepath.Join(home(), "broker.log"))
}

func healthy(ctx context.Context, c *http.Client) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://broker/v1/health", nil)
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
	req, err := http.NewRequestWithContext(ctx, method, "http://broker"+path, payload)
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
		target := fs.String("target", "", "the SSH destination of the sandbox")
		all := fs.Bool("all", false, "give the profile to each sandbox that you attach, with no prompt")
		length := fs.String("for", "", "how long the grant lasts, such as 8h (at most the max_grant of the profile)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *profile == "" {
			return errors.New("name a profile with --profile")
		}
		req := broker.StartRequest{Profile: *profile, Target: *target, All: *all, For: *length}
		var status broker.StatusView
		if err := call(ctx, http.MethodGet, "/v1/status", nil, &status); err != nil {
			return err
		}
		if status.App {
			fmt.Println("Approve the grant in the Munito Broker app.")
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

func login(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "linear" {
		return errors.New("login needs a service: linear")
	}
	fs := flag.NewFlagSet("login linear", flag.ContinueOnError)
	profileName := fs.String("profile", "", "the profile whose Linear sign-in to make")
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
	l := profile.Linear
	if l == nil {
		return fmt.Errorf("the profile %s has no linear section", profile.Name)
	}
	oauth := linear.NewOAuth(l.ClientID, l.API, l.Authorize)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	set, err := oauth.Login(ctx, l.Callback, l.Scopes, l.Actor, openBrowser)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(set)
	if err := source.New(cfg.Infisical).Set(ctx, l.Token, string(data)); err != nil {
		return err
	}
	fmt.Printf("Signed in to Linear as %s, with %s. The broker keeps the sign-in at %s.\n", l.Actor, set.Scope, l.Token)
	fmt.Println("Restart the broker if it runs, so it reads the new sign-in: munito-broker grant list shows it.")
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
				if err == nil && *mint {
					minter := github.NewMinter(g.API)
					token, err := minter.Mint(ctx, g.AppClientID, []byte(key), g.InstallationID, g.RepositoryNames(), g.Permissions)
					if err == nil {
						err = minter.Revoke(ctx, token.Value)
					}
					report(name, "github mint and revoke", err)
				}
			}
		}
		if l := p.Linear; l != nil {
			text, err := resolver.Get(ctx, l.Token)
			if err == nil {
				var set linear.TokenSet
				if err = json.Unmarshal([]byte(text), &set); err == nil && set.RefreshToken == "" {
					err = errors.New("no refresh token: run munito-broker login linear")
				}
			}
			report(name, "linear sign-in", err)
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
		return errors.New("store needs one reference, such as keychain:munito-broker/github-app-key")
	}
	if terminal() {
		return errors.New("give the value on standard input: munito-broker store REFERENCE < FILE")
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
