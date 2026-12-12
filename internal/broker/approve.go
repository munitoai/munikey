package broker

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Approver asks the person a question, and returns true only for a clear yes.
type Approver interface {
	Approve(ctx context.Context, message string) (bool, error)
}

// Dialog asks with a window of the desktop: a dialog on macOS, zenity on Linux.
type Dialog struct {
	Timeout time.Duration
}

var errNoDialog = errors.New("this machine cannot show an approval window: start the grant from a terminal")

func (d Dialog) Approve(ctx context.Context, message string) (bool, error) {
	timeout := d.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		script := fmt.Sprintf(`display dialog %s with title "Munito Broker" buttons {"Deny", "Approve"} `+
			`default button "Deny" cancel button "Deny" with icon caution giving up after %d`,
			appleString(message), int(timeout.Seconds()))
		out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Output()
		if err != nil {
			// The Deny button is the cancel button, so osascript fails when the person denies.
			return false, nil
		}
		answer := string(out)
		return strings.Contains(answer, "button returned:Approve") && !strings.Contains(answer, "gave up:true"), nil
	case "linux":
		zenity, err := exec.LookPath("zenity")
		if err != nil {
			return false, errNoDialog
		}
		cmd := exec.CommandContext(ctx, zenity, "--question", "--title=Munito Broker", "--text="+message,
			"--ok-label=Approve", "--cancel-label=Deny", fmt.Sprintf("--timeout=%d", int(timeout.Seconds())))
		return cmd.Run() == nil, nil
	}
	return false, errNoDialog
}

func appleString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
