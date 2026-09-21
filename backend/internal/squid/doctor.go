package squid

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Version is the installed squid's version string ("" when squid can't be run).
func (m *Manager) Version() string { return m.version() }

// ValidateCurrent runs squid's own parser over the config on disk. It is what
// every change goes through before being written, so a failure here means the
// file was edited outside the panel (or squid itself was upgraded).
func (m *Manager) ValidateCurrent() error {
	content, err := m.ReadConfig()
	if err != nil {
		return err
	}
	return m.validateContent(content)
}

// PrivilegedCommand is one command the manager runs through `sudo -n`.
type PrivilegedCommand struct {
	Name string   // binary as configured (resolved to a full path before use)
	Args []string // exactly the arguments the manager passes
}

func (c PrivilegedCommand) String() string {
	return strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
}

// PrivilegedCommands lists every command the manager runs with `sudo -n`,
// with the exact arguments the code uses: the sudoers rule matches full
// command lines, so a rule that differs by one flag does not cover them.
// Keep this in step with service.go, config.go, status.go and rotate.go.
func (m *Manager) PrivilegedCommands() []PrivilegedCommand {
	sys := func(args ...string) PrivilegedCommand {
		return PrivilegedCommand{Name: m.SystemctlBin, Args: args}
	}
	squid := func(args ...string) PrivilegedCommand {
		return PrivilegedCommand{Name: m.Bin, Args: args}
	}
	if m.Systemd {
		return []PrivilegedCommand{
			sys("start", m.ServiceName),
			sys("reload", m.ServiceName),
			sys("stop", "--no-block", m.ServiceName),
			sys("restart", "--no-block", m.ServiceName),
			sys("enable", m.ServiceName),
			sys("disable", m.ServiceName),
			squid("-k", "rotate"),
		}
	}
	return []PrivilegedCommand{
		squid(),
		squid("-k", "check"),
		squid("-k", "shutdown"),
		squid("-k", "reconfigure"),
		squid("-k", "rotate"),
	}
}

// SudoAllows asks sudo, without running anything, whether the panel's user may
// run cmd without a password (`sudo -n -l cmd`). It returns nil when allowed.
func (m *Manager) SudoAllows(ctx context.Context, cmd PrivilegedCommand) error {
	name := cmd.Name
	if path, err := exec.LookPath(name); err == nil {
		name = path
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	args := append([]string{"-n", "-l", name}, cmd.Args...)
	out, err := exec.CommandContext(ctx, "sudo", args...).CombinedOutput()
	if err != nil {
		msg, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}
