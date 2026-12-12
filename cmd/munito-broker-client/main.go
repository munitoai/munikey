// Command munito-broker-client runs in the sandbox. Git, the GitHub CLI, MCP clients and scripts ask it for the
// credentials of the grant, and it asks the broker on the person's machine.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/munitoai/broker/internal/client"
	"github.com/munitoai/broker/internal/wire"
)

const usage = `munito-broker-client gives the credentials of the current grant to the tools of this sandbox.

Usage:
  munito-broker-client git get|store|erase        a credential helper of git, for github.com
  munito-broker-client token github|linear [--repo OWNER/NAME]
  munito-broker-client exec [--github-env GH_TOKEN] [--linear-env NAME] [--secret NAME|ENV=NAME]... -- COMMAND...
  munito-broker-client mcp serve [--listen 127.0.0.1:8719]
  munito-broker-client status
  munito-broker-client version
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
		err = client.GitHelper(ctx, dir, action, os.Stdin, os.Stdout, os.Stderr)
	case "token":
		err = token(ctx, dir, os.Args[2:])
	case "exec":
		err = execCommand(ctx, dir, os.Args[2:])
	case "mcp":
		err = mcp(ctx, dir, os.Args[2:])
	case "status":
		err = status(ctx, dir)
	case "version", "--version":
		fmt.Println("munito-broker-client", client.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "munito-broker-client:", err)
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
	c, err := client.Open(dir)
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
	return client.Exec(ctx, dir, opts, fs.Args())
}

func mcp(ctx context.Context, dir string, args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("mcp needs serve")
	}
	fs := flag.NewFlagSet("mcp serve", flag.ContinueOnError)
	listen := fs.String("listen", wire.MCPAddress, "the address of the MCP endpoint")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "munito-broker-client serves MCP at http://%s/linear\n", *listen)
	return client.ServeMCP(ctx, dir, *listen)
}

func status(ctx context.Context, dir string) error {
	c, err := client.Open(dir)
	if err != nil {
		return err
	}
	g := c.Grant
	fmt.Printf("grant %s (%s), until %s\n", g.Grant, g.Profile, g.Expires.Local().Format(time.RFC1123))
	if c.Reachable(ctx) {
		fmt.Println("broker: reachable")
	} else {
		fmt.Println("broker: away")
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
		fmt.Printf("secrets: %s (through exec only)\n", strings.Join(g.Services.Secrets, ", "))
	}
	for _, service := range []string{"github", "linear"} {
		if lease, ok := c.Lease(service); ok {
			fmt.Printf("lease: %s until %s\n", service, lease.ExpiresAt.Local().Format(time.Kitchen))
		}
	}
	return nil
}
