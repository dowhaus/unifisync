# unifisync

Declarative, stateless configuration reconciler for UniFi Network OS (9.0.114+) via the local controller API and [`filipowm/go-unifi/v2`](https://github.com/filipowm/go-unifi/v2).

## Drift-First Workflow

1. Create a local API key in UniFi OS (**Control Plane → Integrations**) and put `UNIFI_API_KEY=...` (plus `UNIFI_URL=https://192.168.1.1`) in `/etc/gofig/secrets/unifi.env`.
2. Start with an empty `/etc/unifisync/config.yaml` and run dry-run drift detection:
   ```sh
   unifisync --diff
   ```
   All unmanaged live resources (`networks`, `clients`, `dns_records`, `wlans`, `port_forwards`, `firewall_groups`, `firewall_zones`, `firewall_policies`) are printed as copy-pasteable YAML.
3. Paste/curate the blocks you want managed into `config.yaml` until `unifisync` reports zero drift.
4. Run `unifisync -u` to converge declared resources, and pass `--prune` (or set `prune: true`) once you are ready for `unifisync` to delete unmanaged items too.

## Flags

- `-u, --update`: apply creates/updates (and deletes when `--prune` is set); defaults to dry-run
- `-d, --diff`: print field-level diffs and unmanaged live YAML
- `--prune`: delete unmanaged non-system objects during `-u`
- `--all-clients`: include historical dynamic DHCP clients without names/fixed IPs in unmanaged drift
- `--strict`: fail if `UNIFI_API_KEY` is missing or any drift remains
- `--env-file`: path to secrets env file (default `/etc/gofig/secrets/unifi.env`)
- `-c, --config`: path to config file (default `/etc/unifisync/config.yaml`)
