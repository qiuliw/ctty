package cmd

import (
	"cmp"
	"fmt"
	"net"
	"os"
	"os/user"
	"strings"

	"github.com/zsuroy/ctty/internal/config"
	"github.com/zsuroy/ctty/internal/credential"
)

func handleAskPass(prompt string) error {
	identity, ok := strings.CutSuffix(strings.TrimSpace(prompt), "'s password:")
	at := strings.LastIndexByte(identity, '@')
	if !ok || at <= 0 || at == len(identity)-1 || strings.ContainsAny(identity, " \t\r\n") {
		return fmt.Errorf("askpass: unsupported prompt")
	}
	login, host := identity[:at], identity[at+1:]
	var hosts []config.SSHHost
	var err error
	if path := os.Getenv("CTTY_ASKPASS_CONFIG"); path != "" {
		hosts, err = config.ParseSSHConfigFile(path)
	} else {
		hosts, err = config.ParseSSHConfig()
	}
	if err != nil {
		return err
	}

	name, err := matchAskPassHost(hosts, os.Getenv("CTTY_ASKPASS_TARGET"), login, host)
	if err != nil {
		return err
	}
	pass, ok := credential.GetPassword(name)
	if !ok || pass == "" {
		return fmt.Errorf("askpass: no saved password for %s", name)
	}
	_, err = fmt.Print(pass)
	return err
}

// Only consider aliases on this connection. OpenSSH's password prompt
// omits the port, so two hops with the same user and address are ambiguous.
func matchAskPassHost(hosts []config.SSHHost, target, login, host string) (string, error) {
	aliases := make(map[string]config.SSHHost, len(hosts))
	for _, h := range hosts {
		key := strings.ToLower(h.Name)
		if _, exists := aliases[key]; exists {
			h = config.SSHHost{} // Duplicate declarations cannot identify one credential.
		}
		aliases[key] = h
	}
	pending := []string{target}
	var match string
	for len(pending) > 0 {
		spec := strings.TrimSpace(pending[0])
		pending = pending[1:]
		override, alias, found := strings.Cut(spec, "@")
		if !found {
			alias, override = spec, ""
		}
		if name, _, err := net.SplitHostPort(alias); err == nil {
			alias = name
		}
		key := strings.ToLower(alias)
		h := aliases[key]
		if h.Name == "" {
			return "", fmt.Errorf("askpass: unknown, duplicate or repeated host %q", alias)
		}
		delete(aliases, key) // Reject cycles.
		if h.ProxyJump != "" && !strings.EqualFold(h.ProxyJump, "none") {
			pending = append(pending, strings.Split(h.ProxyJump, ",")...)
		}
		if !strings.EqualFold(cmp.Or(h.Hostname, h.Name), host) {
			continue
		}
		h.User = cmp.Or(h.User, override)
		if h.User == "" {
			local, err := user.Current()
			if err != nil {
				return "", err
			}
			h.User = local.Username
		}
		if cmp.Or(override, h.User) != login {
			continue
		}
		if match != "" || h.User != login {
			return "", fmt.Errorf("askpass: ambiguous or overridden login")
		}
		match = h.Name
	}
	if match == "" {
		return "", fmt.Errorf("askpass: no matching host")
	}
	return match, nil
}
