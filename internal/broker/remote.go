package broker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Remote reaches a sandbox. The real one runs the person's own ssh, with the person's own configuration, so it works
// with each provider whose SSH server forwards a remote Unix socket.
type Remote interface {
	// Run runs a command in the sandbox, with stdin as its input, and returns its output.
	Run(ctx context.Context, target, command string, stdin io.Reader) (string, error)
	// Tunnel connects remoteSock in the sandbox to localSock here, and returns when the connection ends.
	Tunnel(ctx context.Context, target, remoteSock, localSock string) error
}

// SSH is the Remote of the ssh command.
type SSH struct {
	Binary  string
	Options []string
}

var batch = []string{"-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"}

func (s SSH) binary() string {
	if s.Binary == "" {
		return "ssh"
	}
	return s.Binary
}

func (s SSH) Run(ctx context.Context, target, command string, stdin io.Reader) (string, error) {
	args := append(append(append([]string{}, batch...), s.Options...), "--", target, command)
	cmd := exec.CommandContext(ctx, s.binary(), args...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("ssh %s: %w: %s", target, err, lastLine(stderr.String()))
	}
	return stdout.String(), nil
}

func (s SSH) Tunnel(ctx context.Context, target, remoteSock, localSock string) error {
	args := append(append([]string{}, batch...), "-N",
		"-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3")
	args = append(append(args, s.Options...), "-R", remoteSock+":"+localSock, "--", target)
	cmd := exec.CommandContext(ctx, s.binary(), args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("ssh tunnel to %s: %w: %s", target, err, lastLine(stderr.String()))
	}
	return nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// shellQuote quotes a value for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
