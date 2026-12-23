package credential

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/zsuroy/ctty/internal/config"
	"golang.org/x/term"
)

const (
	askPassEnvFlag        = "CTTY_ASKPASS"
	askPassEnvHost        = "CTTY_ASKPASS_HOST"
	askPassEnvConfig      = "CTTY_ASKPASS_CONFIG"
	askPassEnvInteractive = "CTTY_ASKPASS_INTERACTIVE"
	maxAskPassJumpDepth   = 10
)

type askPassHop struct {
	name     string
	hostname string
	user     string
	resolved bool
}

// BuildSSHEnv registers ctty as OpenSSH's SSH_ASKPASS callback when the target
// host or any ProxyJump hop in its chain has a saved password. Passwords are
// never placed into environment variables; HandleAskPass resolves the prompted
// host on demand and queries the encrypted credential vault directly.
func BuildSSHEnv(hostName, configFile string, interactive bool) []string {
	env := os.Environ()
	hops, _ := resolveHostChain(hostName, configFile)
	if !chainHasSavedPassword(hops) {
		return env
	}

	selfPath, err := os.Executable()
	if err != nil {
		return env
	}

	overrides := map[string]string{
		"SSH_ASKPASS":         selfPath,
		"SSH_ASKPASS_REQUIRE": "force",
		askPassEnvFlag:        "1",
		askPassEnvHost:        hostName,
		"DISPLAY":             "ctty:0",
	}
	if configFile != "" {
		overrides[askPassEnvConfig] = configFile
	}
	if interactive {
		overrides[askPassEnvInteractive] = "1"
	}

	return setEnvVars(env, overrides)
}

// HandleAskPass handles an OpenSSH SSH_ASKPASS callback when CTTY_ASKPASS=1.
// Returns (true, exitCode) if the current invocation is an AskPass callback,
// or (false, 0) for normal CLI execution.
func HandleAskPass(args []string, stdout io.Writer) (bool, int) {
	if os.Getenv(askPassEnvFlag) != "1" {
		return false, 0
	}
	if len(args) != 1 {
		return true, 1
	}

	prompt := args[0]
	hostName := os.Getenv(askPassEnvHost)
	configFile := os.Getenv(askPassEnvConfig)

	if pass, ok := ResolveAskPass(hostName, configFile, prompt); ok {
		_, _ = fmt.Fprint(stdout, pass)
		return true, 0
	}

	if os.Getenv(askPassEnvInteractive) == "1" {
		if answer, err := promptOnTTY(prompt, isSecretPrompt(prompt)); err == nil {
			_, _ = fmt.Fprint(stdout, answer)
			return true, 0
		}
	}

	return true, 1
}

// ResolveAskPass matches an OpenSSH prompt against the target host and its
// ProxyJump chain, then fetches the matched host's password from the vault.
// Returns ("", false) when the prompt does not unambiguously match a host in
// the chain with a saved password, so a target password is never sent to a
// jump host or non-password prompt.
func ResolveAskPass(hostName, configFile, prompt string) (string, bool) {
	if hostName == "" || isNonPasswordPrompt(prompt) {
		return "", false
	}

	hops, multiHop := resolveHostChain(hostName, configFile)
	promptUser, promptHost := parsePromptTarget(prompt)

	if promptHost != "" {
		// 1. Exact host + user match within the connection chain.
		for _, h := range hops {
			if hopHostMatches(h, promptHost) && h.user != "" && h.user == promptUser {
				if pass, ok := GetPassword(h.name); ok && pass != "" {
					return pass, true
				}
				return "", false
			}
		}
		// 2. Host match when SSH config did not specify a User.
		for _, h := range hops {
			if hopHostMatches(h, promptHost) && h.user == "" {
				if pass, ok := GetPassword(h.name); ok && pass != "" {
					return pass, true
				}
				return "", false
			}
		}
		// 3. Single-hop fallback when the host was not resolved from SSH config
		// (e.g. matched via wildcard or system ssh_config).
		if !multiHop && len(hops) == 1 && !hops[0].resolved {
			if hops[0].user == "" || promptUser == "" || hops[0].user == promptUser {
				if pass, ok := GetPassword(hops[0].name); ok && pass != "" {
					return pass, true
				}
			}
		}
		return "", false
	}

	// Bare password prompt without user@host (e.g. PAM "Password:"):
	// safe only for single-hop connections.
	if !multiHop && len(hops) == 1 && isPasswordPrompt(prompt) {
		if pass, ok := GetPassword(hops[0].name); ok && pass != "" {
			return pass, true
		}
	}

	return "", false
}

func chainHasSavedPassword(hops []askPassHop) bool {
	for _, h := range hops {
		if pass, ok := GetPassword(h.name); ok && pass != "" {
			return true
		}
	}
	return false
}

func resolveHostChain(hostName, configFile string) ([]askPassHop, bool) {
	var hosts []config.SSHHost
	if configFile != "" {
		hosts, _ = config.ParseSSHConfigFile(configFile)
	} else {
		hosts, _ = config.ParseSSHConfig()
	}

	byName := make(map[string]*config.SSHHost, len(hosts))
	byLower := make(map[string]*config.SSHHost, len(hosts))
	for i := range hosts {
		h := &hosts[i]
		if _, exists := byName[h.Name]; !exists {
			byName[h.Name] = h
		}
		lower := strings.ToLower(h.Name)
		if _, exists := byLower[lower]; !exists {
			byLower[lower] = h
		}
	}

	lookup := func(name string) *config.SSHHost {
		if h, ok := byName[name]; ok {
			return h
		}
		return byLower[strings.ToLower(name)]
	}

	var hops []askPassHop
	multiHop := false
	visited := make(map[string]bool)

	var walk func(name, userOverride string, depth int)
	walk = func(name, userOverride string, depth int) {
		name = strings.TrimSpace(name)
		if name == "" || depth > maxAskPassJumpDepth {
			return
		}
		visitKey := strings.ToLower(name) + "\x00" + userOverride
		if visited[visitKey] {
			return
		}
		visited[visitKey] = true

		h := lookup(name)
		hop := askPassHop{
			name:     name,
			hostname: name,
		}
		if h != nil {
			hop.name = h.Name
			hop.resolved = true
			if h.Hostname != "" {
				hop.hostname = h.Hostname
			}
			hop.user = h.User
			if normalizeProxyDirective(h.ProxyCommand) != "" {
				multiHop = true
			}
			if pj := normalizeProxyDirective(h.ProxyJump); pj != "" {
				multiHop = true
				for _, raw := range strings.Split(pj, ",") {
					ju, jh := parseJumpSpecHost(raw)
					if jh != "" {
						walk(jh, ju, depth+1)
					}
				}
			}
		}
		if userOverride != "" {
			hop.user = userOverride
		}
		hops = append(hops, hop)
	}

	walk(hostName, "", 0)
	return hops, multiHop
}

func normalizeProxyDirective(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "none") {
		return ""
	}
	return v
}

// parseJumpSpecHost parses "[user@]host[:port]" (including bracketed IPv6).
func parseJumpSpecHost(spec string) (user, host string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", ""
	}
	if at := strings.LastIndex(spec, "@"); at >= 0 {
		user, spec = spec[:at], spec[at+1:]
	}
	return strings.TrimSpace(user), stripHostPort(spec)
}

func stripHostPort(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 1 {
			return s[1:end]
		}
	}
	if strings.Count(s, ":") == 1 {
		host, _, _ := strings.Cut(s, ":")
		return host
	}
	return s
}

func hopHostMatches(h askPassHop, promptHost string) bool {
	return (h.hostname != "" && strings.EqualFold(h.hostname, promptHost)) ||
		(h.name != "" && strings.EqualFold(h.name, promptHost))
}

// parsePromptTarget extracts (user, host) from standard OpenSSH password and
// keyboard-interactive prompts:
//   - "user@host's password: "
//   - "(user@host) Password: "
//   - "Password for user@host:"
func parsePromptTarget(prompt string) (user, host string) {
	p := strings.TrimSpace(prompt)
	if p == "" {
		return "", ""
	}
	lower := strings.ToLower(p)

	if idx := strings.Index(lower, "'s password"); idx > 0 {
		prefix := strings.TrimSpace(p[:idx])
		if fields := strings.Fields(prefix); len(fields) > 0 {
			if u, h := splitUserHost(fields[len(fields)-1]); h != "" {
				return u, h
			}
		}
	}

	if strings.HasPrefix(p, "(") {
		if closeIdx := strings.Index(p, ")"); closeIdx > 1 {
			if strings.Contains(strings.ToLower(p[closeIdx+1:]), "password") {
				if u, h := splitUserHost(p[1:closeIdx]); h != "" {
					return u, h
				}
			}
		}
	}

	if idx := strings.Index(lower, "password for "); idx >= 0 {
		rest := strings.TrimSpace(p[idx+len("password for "):])
		if fields := strings.Fields(rest); len(fields) > 0 {
			if u, h := splitUserHost(strings.TrimRight(fields[0], ":")); h != "" {
				return u, h
			}
		}
	}

	return "", ""
}

func splitUserHost(s string) (user, host string) {
	at := strings.LastIndex(s, "@")
	if at <= 0 || at >= len(s)-1 {
		return "", ""
	}
	return strings.TrimSpace(s[:at]), stripHostPort(s[at+1:])
}

func isNonPasswordPrompt(prompt string) bool {
	lower := strings.ToLower(strings.TrimSpace(prompt))
	if lower == "" {
		return false
	}
	for _, needle := range []string{
		"continue connecting",
		"(yes/no",
		"passphrase",
		"verification code",
		"one-time",
		"otp",
		"authenticator",
		"enter pin",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isPasswordPrompt(prompt string) bool {
	lower := strings.ToLower(strings.TrimSpace(prompt))
	return strings.Contains(lower, "password")
}

func isSecretPrompt(prompt string) bool {
	lower := strings.ToLower(strings.TrimSpace(prompt))
	return !strings.Contains(lower, "continue connecting") && !strings.Contains(lower, "(yes/no")
}

func setEnvVars(base []string, overrides map[string]string) []string {
	result := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, replace := overrides[k]; replace {
				continue
			}
		}
		result = append(result, kv)
	}
	for k, v := range overrides {
		result = append(result, k+"="+v)
	}
	return result
}

func promptOnTTY(prompt string, secret bool) (string, error) {
	var in, out *os.File
	var err error

	if runtime.GOOS == "windows" {
		in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
		if err != nil {
			return "", err
		}
		defer in.Close()
		out, err = os.OpenFile("CONOUT$", os.O_WRONLY, 0)
		if err != nil {
			return "", err
		}
		defer out.Close()
	} else {
		in, err = os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return "", err
		}
		defer in.Close()
		out = in
	}

	fd := int(in.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("controlling tty is not a terminal")
	}

	if prompt != "" {
		_, _ = fmt.Fprint(out, prompt)
	}

	if secret {
		b, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(out)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
