package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dowhaus/apprun"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/dowhaus/unifisync/internal/protect"
	"github.com/dowhaus/unifisync/internal/syncer"
	"github.com/filipowm/go-unifi/v2/unifi"
)

func syncCmd(c *apprun.Cmd) func() error {
	return func() error {
		envFile := c.GetString("env-file")
		envMap, _, err := config.LoadEnvFile(envFile)
		if err != nil {
			return fmt.Errorf("load env file %s: %w", envFile, err)
		}

		apiKey := config.LookupEnv("UNIFI_API_KEY", envMap, os.Getenv)
		protectKey := config.LookupEnv("PROTECT_API_KEY", envMap, os.Getenv)
		if apiKey == "" && protectKey == "" {
			if c.GetBool("strict") {
				return fmt.Errorf("missing UNIFI_API_KEY / PROTECT_API_KEY (checked %s and environment)", envFile)
			}
			c.Logger().Warn("no UniFi/Protect API keys set; skipping sync", "env_file", envFile)
			if sum := c.Summary(); sum != nil {
				sum.AddLinef("skipped: missing API keys (%s)", envFile)
				sum.SetShouldEmail(func(apprun.SummarySnapshot) bool { return false })
			}
			return nil
		}

		cfg, err := config.LoadFromAppConfOrFile(c.Config(), defaultConfigPath, envMap, os.Getenv)
		if err != nil {
			return err
		}

		var netClient syncer.Client
		if apiKey != "" && cfg.URL != "" {
			netClient, err = unifi.NewClient(&unifi.ClientConfig{
				URL:           cfg.URL,
				APIKey:        apiKey,
				Timeout:       time.Duration(cfg.TimeoutSeconds) * time.Second,
				SkipVerifySSL: cfg.SkipVerifySSL != nil && *cfg.SkipVerifySSL,
				Logger:        unifi.NewSlogLogger(c.Logger()),
			})
			if err != nil {
				return fmt.Errorf("connect to unifi controller %s: %w", cfg.URL, err)
			}
		}

		var protectClient protect.Client
		if protectKey != "" && cfg.Protect != nil && cfg.Protect.URL != "" {
			protectClient, err = protect.New(protect.Config{
				URL:           cfg.Protect.URL,
				APIKey:        protectKey,
				Timeout:       time.Duration(cfg.Protect.TimeoutSeconds) * time.Second,
				SkipVerifySSL: cfg.Protect.SkipVerifySSL != nil && *cfg.Protect.SkipVerifySSL,
			})
			if err != nil {
				return fmt.Errorf("connect to protect controller %s: %w", cfg.Protect.URL, err)
			}
		}

		if netClient == nil && protectClient == nil {
			if c.GetBool("strict") {
				return fmt.Errorf("missing matching controller URL/key pair in %s and %s", defaultConfigPath, envFile)
			}
			c.Logger().Warn("no matching controller URL and API key; skipping sync")
			return nil
		}

		sum := c.Summary()
		if sum != nil {
			sum.SetShouldEmail(changesOrErrorsOnly)
		}

		s, err := syncer.New(
			netClient,
			cfg,
			syncer.WithProtectClient(protectClient),
			syncer.WithUpdate(c.GetBool("update")),
			syncer.WithDiff(c.GetBool("diff") || c.GetBool("verbose")),
			syncer.WithPrune(c.GetBool("delete-unmanaged") || c.GetBool("prune") || cfg.Prune),
			syncer.WithAllClients(c.GetBool("all-clients")),
			syncer.WithStrict(c.GetBool("strict")),
			syncer.WithOutput(c.Stdout()),
			syncer.WithSummary(sum),
			syncer.WithSecretResolver(func(v string) (string, error) {
				return config.ResolveValue(v, envMap, os.Getenv)
			}),
		)
		if err != nil {
			return err
		}

		return s.Run(c.Context())
	}
}

func changesOrErrorsOnly(snap apprun.SummarySnapshot) bool {
	if strings.Contains(snap.Status, "failed") || snap.Error != "" || len(snap.Errors) > 0 {
		return true
	}
	return snap.Counters["created"] > 0 || snap.Counters["updated"] > 0 || snap.Counters["deleted"] > 0 || snap.Counters["unmanaged"] > 0
}
