package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/munitoai/munikey/internal/wire"
)

// GitHelper answers git's credential protocol for github.com. Only "get" gives anything. On a failure it says why
// on stderr and gives nothing, so git can try its next helper.
func GitHelper(ctx context.Context, open func() (Credentials, error), action string, in io.Reader, out, errOut io.Writer) error {
	fields := map[string]string{}
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	if action != "get" || fields["protocol"] != "https" || fields["host"] != "github.com" {
		return nil
	}
	c, err := open()
	if err != nil {
		fmt.Fprintln(errOut, "munikey-client:", err)
		return nil
	}
	repository := strings.TrimSuffix(fields["path"], ".git")
	token, err := c.Token(ctx, "github", repository)
	if err != nil {
		fmt.Fprintln(errOut, "munikey-client:", err)
		return nil
	}
	username := token.Username
	if username == "" {
		username = "x-access-token"
	}
	fmt.Fprintf(out, "username=%s\npassword=%s\n", username, token.Token)
	if !token.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "password_expiry_utc=%d\n", token.ExpiresAt.Unix())
	}
	return nil
}

// ExecOptions names what a command gets in its environment.
type ExecOptions struct {
	GitHubEnv string
	// MCPEnv maps an environment variable to the name of an MCP server whose profile chose a lease.
	MCPEnv map[string]string
	// Secrets maps an environment variable to the name of a secret of the profile.
	Secrets map[string]string
}

// Exec runs one command with the credentials that it asks for, and replaces this process with it.
func Exec(ctx context.Context, c Credentials, opts ExecOptions, argv []string) error {
	if len(argv) == 0 {
		return errors.New("name a command after --")
	}
	env := os.Environ()
	if opts.GitHubEnv != "" {
		token, err := c.Token(ctx, "github", "")
		if err != nil {
			return err
		}
		env = append(env, opts.GitHubEnv+"="+token.Token)
	}
	for variable, name := range opts.MCPEnv {
		token, err := c.Token(ctx, wire.MCPService(name), "")
		if err != nil {
			return err
		}
		env = append(env, variable+"="+token.Token)
	}
	for variable, name := range opts.Secrets {
		value, err := c.Secret(ctx, name)
		if err != nil {
			return err
		}
		env = append(env, variable+"="+value)
	}
	program, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(program, argv, env)
}
