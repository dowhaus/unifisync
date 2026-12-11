# unifisync

Declarative, stateless configuration reconciler for UniFi Network (9.0.114+, via [`filipowm/go-unifi/v2`](https://github.com/filipowm/go-unifi/v2)) and UniFi Protect (via the official Integration API v1).

## Drift-First Workflow

1. Create local API keys (`UNIFI_API_KEY`, and optionally `PROTECT_API_KEY` + `PROTECT_URL` for your UNVR) in `/etc/gofig/secrets/unifi.env`.
2. Start with a minimal `/etc/unifisync/config.yaml` (e.g., `url: https://ucg.dowhaus.com`, `protect.url: https://unvr.dowhaus.com`) and run dry-run drift detection:
   ```sh
   unifisync --diff
   ```
   All unmanaged live resources across Network (`firewall_groups`, `firewall_zones`, `networks`, `port_profiles`, `devices` with switch `port_overrides`, `ap_groups`, `routes`, `clients`, `dns_records`, `wlans`, `port_forwards`, `firewall_policies`, `site_settings`) and Protect (`cameras`, `lights`, `chimes`, `sensors`) are printed as YAML.
3. Paste/curate the blocks you want managed into `config.yaml` until `unifisync` reports zero drift.
4. Run `unifisync -u` to create or update declared resources (unmanaged resources are never deleted without `--delete-unmanaged`), and pass `--delete-unmanaged` (or `--prune` / `prune: true`) once you are ready to remove unmanaged non-hardware items too.

## Flags

- `-u, --update`: apply creates/updates (and deletes only when `--delete-unmanaged` / `--prune` is set); defaults to dry-run
- `-d, --diff`: print field-level diffs and unmanaged live YAML
- `--delete-unmanaged` (alias `--prune`): delete unmanaged non-system, non-hardware objects during `-u` (refused if 0 managed resources are configured)
- `--all-clients`: include historical dynamic DHCP clients without names/fixed IPs in unmanaged drift
- `--strict`: fail if required keys are missing or any drift remains
- `--env-file`: path to secrets env file (default `/etc/gofig/secrets/unifi.env`)
- `-c, --config`: path to config file (default `/etc/unifisync/config.yaml`)
