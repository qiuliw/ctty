package credential

import "os"

// BuildSSHEnv passes connection context, never a password, to the callback.
func BuildSSHEnv(target, configFile string) []string {
	env := os.Environ()
	self, err := os.Executable()
	if err != nil {
		return env
	}
	return append(env, "SSH_ASKPASS="+self, "SSH_ASKPASS_REQUIRE=force",
		"CTTY_ASKPASS=1", "DISPLAY=ctty:0",
		"CTTY_ASKPASS_TARGET="+target, "CTTY_ASKPASS_CONFIG="+configFile)
}
