package credential

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func extractEnvVar(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return strings.TrimPrefix(kv, prefix), true
		}
	}
	return "", false
}

func setupIsolatedVaultAndConfig(t *testing.T, sshConfig string) string {
	t.Helper()
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	t.Setenv("HOME", tmpDir)
	t.Setenv("APPDATA", tmpDir)
	ResetStoreForTest()
	t.Cleanup(ResetStoreForTest)

	cfgPath := filepath.Join(tmpDir, "ssh_config")
	if err := os.WriteFile(cfgPath, []byte(sshConfig), 0600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}
	return cfgPath
}

func TestBuildSSHEnvNoPasswordLeavesEnvUntouched(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)

	env := BuildSSHEnv("JiguangX", cfgPath, true)
	if _, ok := extractEnvVar(env, askPassEnvFlag); ok {
		t.Fatalf("did not expect %s when no host in chain has a saved password", askPassEnvFlag)
	}
	if _, ok := extractEnvVar(env, "SSH_ASKPASS_REQUIRE"); ok {
		t.Fatal("did not expect SSH_ASKPASS_REQUIRE when no host in chain has a saved password")
	}
}

func TestBuildSSHEnvNeverExposesSecretsInEnv(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("fnOS", "jump-secret-value")
	_ = SetPassword("JiguangX", "target-secret-value")

	env := BuildSSHEnv("JiguangX", cfgPath, true)
	if v, ok := extractEnvVar(env, askPassEnvFlag); !ok || v != "1" {
		t.Fatalf("expected %s=1, got (%q, %v)", askPassEnvFlag, v, ok)
	}
	if v, ok := extractEnvVar(env, askPassEnvHost); !ok || v != "JiguangX" {
		t.Fatalf("expected %s=JiguangX, got (%q, %v)", askPassEnvHost, v, ok)
	}
	for _, kv := range env {
		if strings.Contains(kv, "jump-secret-value") || strings.Contains(kv, "target-secret-value") || strings.HasPrefix(kv, "CTTY_ASKPASS_TOKEN=") {
			t.Fatalf("secret leaked into child env: %s", kv)
		}
	}
}

func TestResolveAskPassProxyJumpBothPasswords(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("fnOS", "jump-secret")
	_ = SetPassword("JiguangX", "target-secret")

	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.206's password: "); !ok || pass != "jump-secret" {
		t.Fatalf("jump prompt got (%q, %v), want (%q, true)", pass, ok, "jump-secret")
	}
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.60's password: "); !ok || pass != "target-secret" {
		t.Fatalf("target prompt got (%q, %v), want (%q, true)", pass, ok, "target-secret")
	}
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "(qiuliw@10.36.252.206) Password: "); !ok || pass != "jump-secret" {
		t.Fatalf("keyboard-interactive jump prompt got (%q, %v), want (%q, true)", pass, ok, "jump-secret")
	}
}

func TestResolveAskPassProxyJumpOnlyTargetHasPassword(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("JiguangX", "target-secret")

	// Jump host has no saved password: MUST NOT receive target's password.
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.206's password: "); ok || pass != "" {
		t.Fatalf("unmatched jump prompt got (%q, %v), want (\"\", false)", pass, ok)
	}
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.60's password: "); !ok || pass != "target-secret" {
		t.Fatalf("target prompt got (%q, %v), want (%q, true)", pass, ok, "target-secret")
	}
}

func TestResolveAskPassProxyJumpOnlyJumpHasPassword(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("fnOS", "jump-secret")

	env := BuildSSHEnv("JiguangX", cfgPath, true)
	if v, ok := extractEnvVar(env, askPassEnvFlag); !ok || v != "1" {
		t.Fatalf("expected %s=1 when only jump host has a saved password", askPassEnvFlag)
	}

	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.206's password: "); !ok || pass != "jump-secret" {
		t.Fatalf("jump prompt got (%q, %v), want (%q, true)", pass, ok, "jump-secret")
	}
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "qiuliw@10.36.252.60's password: "); ok || pass != "" {
		t.Fatalf("unmatched target prompt got (%q, %v), want (\"\", false)", pass, ok)
	}
}

func TestResolveAskPassScopedToConnectionChain(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host unrelated
    HostName 10.99.99.99
    User root

Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("unrelated", "unrelated-secret")
	_ = SetPassword("JiguangX", "target-secret")

	// A host outside JiguangX's ProxyJump chain must never match.
	if pass, ok := ResolveAskPass("JiguangX", cfgPath, "root@10.99.99.99's password: "); ok || pass != "" {
		t.Fatalf("unrelated host should not match, got (%q, %v)", pass, ok)
	}
}

func TestResolveAskPassNestedMultiHopAndInclude(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	t.Setenv("HOME", tmpDir)
	t.Setenv("APPDATA", tmpDir)
	ResetStoreForTest()
	t.Cleanup(ResetStoreForTest)

	incDir := filepath.Join(tmpDir, "config.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatalf("mkdir config.d: %v", err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "hosts.conf"), []byte(`
Host hop1
    HostName 10.0.0.1
    User ops

Host hop2
    HostName 2001:db8::2
    User admin
    ProxyJump hop1

Host final
    HostName 10.0.0.3
    User deploy
    ProxyJump admin@hop2:2222
`), 0600); err != nil {
		t.Fatalf("write included config: %v", err)
	}
	cfgPath := filepath.Join(tmpDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Include config.d/hosts.conf\n"), 0600); err != nil {
		t.Fatalf("write main config: %v", err)
	}

	_ = SetPassword("hop1", "p1")
	_ = SetPassword("hop2", "p2")
	_ = SetPassword("final", "p3")

	cases := []struct {
		prompt string
		want   string
	}{
		{"ops@10.0.0.1's password: ", "p1"},
		{"admin@2001:db8::2's password: ", "p2"},
		{"admin@[2001:db8::2]:2222's password: ", "p2"},
		{"deploy@10.0.0.3's password: ", "p3"},
	}
	for _, tc := range cases {
		if got, ok := ResolveAskPass("final", cfgPath, tc.prompt); !ok || got != tc.want {
			t.Errorf("ResolveAskPass(%q) = (%q, %v), want (%q, true)", tc.prompt, got, ok, tc.want)
		}
	}
}

func TestResolveAskPassLoopAndNonPasswordAndProxyCommand(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host a
    HostName 10.0.0.1
    ProxyJump b

Host b
    HostName 10.0.0.2
    ProxyJump a

Host web
    HostName 10.0.0.10
    User root

Host internal
    HostName 10.0.0.99
    User root
    ProxyCommand ssh -W %h:%p bastion
`)
	_ = SetPassword("a", "pa")
	_ = SetPassword("b", "pb")
	_ = SetPassword("web", "web-secret")
	_ = SetPassword("internal", "internal-secret")

	if pass, ok := ResolveAskPass("a", cfgPath, "root@10.0.0.1's password: "); !ok || pass != "pa" {
		t.Fatalf("loop host a got (%q, %v), want (pa, true)", pass, ok)
	}
	if pass, ok := ResolveAskPass("a", cfgPath, "root@10.0.0.2's password: "); !ok || pass != "pb" {
		t.Fatalf("loop host b got (%q, %v), want (pb, true)", pass, ok)
	}

	for _, p := range []string{
		"Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
		"Enter passphrase for key '/Users/alice/.ssh/id_ed25519': ",
		"Verification code: ",
		"(root@10.0.0.10) Verification code: ",
	} {
		if pass, ok := ResolveAskPass("web", cfgPath, p); ok || pass != "" {
			t.Errorf("non-password prompt %q should not match, got (%q, %v)", p, pass, ok)
		}
	}
	if pass, ok := ResolveAskPass("web", cfgPath, "Password: "); !ok || pass != "web-secret" {
		t.Errorf("single-hop bare Password prompt got (%q, %v), want (web-secret, true)", pass, ok)
	}
	if pass, ok := ResolveAskPass("internal", cfgPath, "root@bastion's password: "); ok || pass != "" {
		t.Fatalf("ProxyCommand bastion must not receive target password, got (%q, %v)", pass, ok)
	}
	if pass, ok := ResolveAskPass("internal", cfgPath, "root@10.0.0.99's password: "); !ok || pass != "internal-secret" {
		t.Fatalf("ProxyCommand target got (%q, %v), want (internal-secret, true)", pass, ok)
	}
}

func TestHandleAskPassCallback(t *testing.T) {
	cfgPath := setupIsolatedVaultAndConfig(t, `
Host fnOS
    HostName 10.36.252.206
    User qiuliw

Host JiguangX
    HostName 10.36.252.60
    User qiuliw
    ProxyJump fnOS
`)
	_ = SetPassword("JiguangX", "target-secret")

	t.Setenv(askPassEnvFlag, "1")
	t.Setenv(askPassEnvHost, "JiguangX")
	t.Setenv(askPassEnvConfig, cfgPath)
	t.Setenv(askPassEnvInteractive, "")

	var buf bytes.Buffer
	// Missing prompt argument fails cleanly.
	if handled, code := HandleAskPass(nil, &buf); !handled || code != 1 {
		t.Fatalf("empty args = (%v, %d), want (true, 1)", handled, code)
	}
	// Unmatched jump host fails cleanly in non-interactive mode.
	if handled, code := HandleAskPass([]string{"qiuliw@10.36.252.206's password: "}, &buf); !handled || code != 1 || buf.String() != "" {
		t.Fatalf("unmatched jump = (%v, %d, %q), want (true, 1, \"\")", handled, code, buf.String())
	}
	// Matched target host writes password to stdout.
	buf.Reset()
	if handled, code := HandleAskPass([]string{"qiuliw@10.36.252.60's password: "}, &buf); !handled || code != 0 || buf.String() != "target-secret" {
		t.Fatalf("matched target = (%v, %d, %q), want (true, 0, \"target-secret\")", handled, code, buf.String())
	}
}
