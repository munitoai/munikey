// Command munikey-client runs in the sandbox. Its daemon asks the broker on the person's machine for the credentials
// of the grant. Git, MCP clients and scripts ask the daemon, and its proxy adds the credentials to HTTPS requests.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/munitoai/munikey/internal/client"
	"github.com/munitoai/munikey/internal/wire"
)

const usage = `munikey-client gives the credentials of the current grant to the tools of this sandbox.

Usage:
  munikey-client serve [--mcp 127.0.0.1:8719] [--proxy 127.0.0.1:8720]
                                            the daemon: leases, MCP and the egress proxy
  munikey-client env                        the shell variables of the egress proxy, for eval
  munikey-client mcp linear                 the Linear MCP server of the grant, over stdio
  munikey-client wire linear                add the MCP server to each agent of this user
  munikey-client unwire                     remove what wire added
  munikey-client git get|store|erase        a credential helper of git, for github.com
  munikey-client token github|linear [--repo OWNER/NAME]
  munikey-client exec [--github-env GH_TOKEN] [--linear-env NAME] [--secret NAME|ENV=NAME]... -- COMMAND...
  munikey-client status
  munikey-client version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir := wire.ClientDir()
	var err error
	switch os.Args[1] {
	case "git":
		action := ""
		if len(os.Args) > 2 {
			action = os.Args[2]
		}
		err = client.GitHelper(ctx, func() (client.Credentials, error) { return credentials(dir) }, action, os.Stdin, os.Stdout, os.Stderr)
	case "token":
		err = token(ctx, dir, os.Args[2:])
	case "exec":
		err = execCommand(ctx, dir, os.Args[2:])
	case "serve":
		err = serve(ctx, dir, os.Args[2:])
	case "mcp":
		err = mcpStdio(ctx, dir, os.Args[2:])
	case "wire", "unwire":
		err = wireAgents(ctx, dir, os.Args[1], os.Args[2:])
	case "env":
		err = client.Env(dir, os.Stdout, func() error { _, err := client.Start(dir); return err })
	case "status":
		err = status(ctx, dir)
	case "version", "--version":
		fmt.Println("munikey-client", client.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "munikey-client:", err)
		os.Exit(1)
	}
}

func token(ctx context.Context, dir string, args []string) error {
	if len(args) == 0 {
		return errors.New("token needs a service: github or linear")
	}
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	repo := fs.String("repo", "", "the repository that the token is for")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := credentials(dir)
	if err != nil {
		return err
	}
	t, err := c.Token(ctx, args[0], *repo)
	if err != nil {
		return err
	}
	fmt.Println(t.Token)
	return nil
}

type secretFlags map[string]string

func (s secretFlags) String() string { return "" }

func (s secretFlags) Set(value string) error {
	variable, name, ok := strings.Cut(value, "=")
	if !ok {
		name = variable
	}
	if variable == "" || name == "" {
		return fmt.Errorf("bad --secret %q", value)
	}
	s[variable] = name
	return nil
}

func execCommand(ctx context.Context, dir string, args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	opts := client.ExecOptions{Secrets: secretFlags{}}
	fs.StringVar(&opts.GitHubEnv, "github-env", "", "put a GitHub token in this variable, such as GH_TOKEN")
	fs.StringVar(&opts.LinearEnv, "linear-env", "", "put a Linear lease in this variable")
	fs.Var(secretFlags(opts.Secrets), "secret", "put a secret of the profile in a variable: NAME, or ENV=NAME")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := credentials(dir)
	if err != nil {
		return err
	}
	return client.Exec(ctx, c, opts, fs.Args())
}

// credentials is the daemon of the sandbox. It starts the daemon when a grant needs it, and asks the broker itself
// when the daemon cannot start.
func credentials(dir string) (client.Credentials, error) {
	if local, err := client.Connect(dir); err == nil {
		return local, nil
	}
	c, err := client.Open(dir)
	if err != nil {
		return nil, err
	}
	if local, err := client.Start(dir); err == nil {
		return local, nil
	}
	return c, nil
}

func wireAgents(ctx context.Context, dir, action string, servers []string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, client.WireTimeout)
	defer cancel()
	if action == "unwire" {
		return client.Unwire(ctx, dir, self, os.Stdout)
	}
	for _, server := range servers {
		if server != "linear" {
			return fmt.Errorf("no MCP server %q: wire knows linear", server)
		}
	}
	return client.Wire(ctx, dir, self, servers, os.Stdout)
}

func mcpStdio(ctx context.Context, dir string, args []string) error {
	if len(args) != 1 || args[0] != "linear" {
		return errors.New("mcp needs the name of a server: linear")
	}
	local, err := client.Connect(dir)
	if err != nil {
		if local, err = client.Start(dir); err != nil {
			return err
		}
	}
	return client.MCPStdio(ctx, local, args[0], os.Stdin, os.Stdout)
}

func serve(ctx context.Context, dir string, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	opts := client.ServeOptions{}
	fs.StringVar(&opts.MCP, "mcp", wire.MCPAddress, "the address of the MCP endpoint")
	fs.StringVar(&opts.Proxy, "proxy", wire.ProxyAddress, "the address of the egress proxy")
	if err := fs.Parse(args); err != nil {
		return err
	}
	err := client.Serve(ctx, dir, opts)
	if errors.Is(err, client.ErrRunning) {
		return nil
	}
	return err
}

func status(ctx context.Context, dir string) error {
	c, err := client.Open(dir)
	if err != nil {
		return err
	}
	g := c.Grant
	fmt.Printf("grant %s (%s), until %s\n", g.Grant, g.Profile, g.Expires.Local().Format(time.RFC1123))
	var daemon client.Status
	if local, err := client.Connect(dir); err == nil {
		daemon, _ = local.Status(ctx)
	}
	switch {
	case daemon.Version == "":
		fmt.Println("daemon: not running; munikey-client serve starts it")
		daemon.Reachable = c.Reachable(ctx)
	case daemon.Version != client.Version:
		fmt.Printf("daemon: version %s, and this client is %s\n", daemon.Version, client.Version)
	}
	if daemon.Reachable {
		fmt.Println("munikey: reachable")
	} else {
		fmt.Println("munikey: away")
	}
	if gh := g.Services.GitHub; gh != nil {
		repositories := "all the repositories of its token"
		if len(gh.Repositories) > 0 {
			repositories = strings.Join(gh.Repositories, ", ")
		}
		fmt.Printf("github: %s, %s\n", gh.Away, repositories)
	}
	if l := g.Services.Linear; l != nil {
		fmt.Printf("linear: %s, MCP at http://%s/linear\n", l.Away, wire.MCPAddress)
	}
	if len(g.Services.Secrets) > 0 {
		through := "through exec only"
		if g.Services.Egress != nil {
			through = "through exec, and the proxy for the hosts of its rules"
		}
		fmt.Printf("secrets: %s (%s)\n", strings.Join(g.Services.Secrets, ", "), through)
	}
	if e := g.Services.Egress; e != nil {
		var hosts []string
		for _, rule := range e.Rules {
			if !slices.Contains(hosts, rule.Host) {
				hosts = append(hosts, rule.Host)
			}
		}
		fmt.Printf("egress: %s, through the proxy at %s\n", strings.Join(hosts, ", "), wire.ProxyAddress)
	}
	for _, lease := range daemon.Leases {
		fmt.Printf("lease: %s until %s\n", lease.Service, lease.Expires.Local().Format(time.Kitchen))
	}
	return nil
}
