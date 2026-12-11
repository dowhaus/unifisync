package cmd

import "github.com/dowhaus/apprun"

const (
	defaultConfigPath = "/etc/unifisync/config.yaml"
	defaultEnvFile    = "/etc/gofig/secrets/unifi.env"
)

// RootCmd registers flags, summary reporting, and subcommands.
func RootCmd(c *apprun.Cmd) func() error {
	c.RegisterPersistentString("env-file", "", defaultEnvFile, "path to env file with UNIFI_API_KEY and secrets")
	c.RegisterPersistentBool("diff", "d", false, "show per-field diffs and unmanaged live YAML")
	c.RegisterPersistentBool("delete-unmanaged", "", false, "delete unmanaged resources on UniFi when -u is set")
	c.RegisterPersistentBool("prune", "", false, "alias for --delete-unmanaged")
	c.RegisterPersistentBool("all-clients", "", false, "include dynamic historical clients in unmanaged drift")
	c.RegisterPersistentBool("strict", "", false, "fail if UNIFI_API_KEY is missing or any drift remains")

	c.AddSubCommand("sync", "reconcile UniFi controller against config (use -u to write)", syncCmd)
	c.AddSummary("unifisync")

	return syncCmd(c)
}
