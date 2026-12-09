// Package config loads and validates unifisync configuration and env secrets.
package config

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/dowhaus/appconf"
	"github.com/dowhaus/sets"
)

const defaultTimeout = 30

// Config holds UniFi controller connection options and desired network resources.
type Config struct {
	URL              string           `json:"url,omitempty" yaml:"url,omitempty"`
	Site             string           `json:"site,omitempty" yaml:"site,omitempty"`
	TimeoutSeconds   int              `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	SkipVerifySSL    *bool            `json:"skip_verify_ssl,omitempty" yaml:"skip_verify_ssl,omitempty"`
	Prune            bool             `json:"prune,omitempty" yaml:"prune,omitempty"`
	FirewallGroups   []FirewallGroup  `json:"firewall_groups,omitempty" yaml:"firewall_groups,omitempty"`
	FirewallZones    []FirewallZone   `json:"firewall_zones,omitempty" yaml:"firewall_zones,omitempty"`
	Networks         []Network        `json:"networks,omitempty" yaml:"networks,omitempty"`
	Clients          []Client         `json:"clients,omitempty" yaml:"clients,omitempty"`
	DNSRecords       []DNSRecord      `json:"dns_records,omitempty" yaml:"dns_records,omitempty"`
	WLANs            []WLAN           `json:"wlans,omitempty" yaml:"wlans,omitempty"`
	PortForwards     []PortForward    `json:"port_forwards,omitempty" yaml:"port_forwards,omitempty"`
	FirewallPolicies []FirewallPolicy `json:"firewall_policies,omitempty" yaml:"firewall_policies,omitempty"`
}

// Network declares a UniFi network or VLAN.
type Network struct {
	Name                  string   `json:"name" yaml:"name"`
	Purpose               string   `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	Enabled               *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Subnet                string   `json:"subnet,omitempty" yaml:"subnet,omitempty"`
	VLANEnabled           *bool    `json:"vlan_enabled,omitempty" yaml:"vlan_enabled,omitempty"`
	VLAN                  *int     `json:"vlan,omitempty" yaml:"vlan,omitempty"`
	DomainName            *string  `json:"domain_name,omitempty" yaml:"domain_name,omitempty"`
	NetworkGroup          string   `json:"network_group,omitempty" yaml:"network_group,omitempty"`
	DHCPEnabled           *bool    `json:"dhcp_enabled,omitempty" yaml:"dhcp_enabled,omitempty"`
	DHCPStart             *string  `json:"dhcp_start,omitempty" yaml:"dhcp_start,omitempty"`
	DHCPStop              *string  `json:"dhcp_stop,omitempty" yaml:"dhcp_stop,omitempty"`
	DHCPLeaseTime         *int     `json:"dhcp_lease_time,omitempty" yaml:"dhcp_lease_time,omitempty"`
	DHCPDNSEnabled        *bool    `json:"dhcp_dns_enabled,omitempty" yaml:"dhcp_dns_enabled,omitempty"`
	DHCPDNS               []string `json:"dhcp_dns,omitempty" yaml:"dhcp_dns,omitempty"`
	InternetAccessEnabled *bool    `json:"internet_access_enabled,omitempty" yaml:"internet_access_enabled,omitempty"`
	MDNSEnabled           *bool    `json:"mdns_enabled,omitempty" yaml:"mdns_enabled,omitempty"`
	IGMPSnooping          *bool    `json:"igmp_snooping,omitempty" yaml:"igmp_snooping,omitempty"`
	FirewallZone          *string  `json:"firewall_zone,omitempty" yaml:"firewall_zone,omitempty"`
}

// Client declares a UniFi known client, static DHCP reservation, or local DNS override.
type Client struct {
	MAC                          string  `json:"mac" yaml:"mac"`
	Name                         *string `json:"name,omitempty" yaml:"name,omitempty"`
	Note                         *string `json:"note,omitempty" yaml:"note,omitempty"`
	Blocked                      *bool   `json:"blocked,omitempty" yaml:"blocked,omitempty"`
	UseFixedIP                   *bool   `json:"use_fixed_ip,omitempty" yaml:"use_fixed_ip,omitempty"`
	FixedIP                      *string `json:"fixed_ip,omitempty" yaml:"fixed_ip,omitempty"`
	Network                      *string `json:"network,omitempty" yaml:"network,omitempty"`
	LocalDNSRecordEnabled        *bool   `json:"local_dns_record_enabled,omitempty" yaml:"local_dns_record_enabled,omitempty"`
	LocalDNSRecord               *string `json:"local_dns_record,omitempty" yaml:"local_dns_record,omitempty"`
	VirtualNetworkOverrideEnable *bool   `json:"virtual_network_override_enabled,omitempty" yaml:"virtual_network_override_enabled,omitempty"`
	VirtualNetworkOverride       *string `json:"virtual_network_override,omitempty" yaml:"virtual_network_override,omitempty"`
	FixedAPEnabled               *bool   `json:"fixed_ap_enabled,omitempty" yaml:"fixed_ap_enabled,omitempty"`
	FixedAPMAC                   *string `json:"fixed_ap_mac,omitempty" yaml:"fixed_ap_mac,omitempty"`
}

// DNSRecord declares a UniFi static local DNS record.
type DNSRecord struct {
	Key        string `json:"key" yaml:"key"`
	RecordType string `json:"record_type" yaml:"record_type"`
	Value      string `json:"value" yaml:"value"`
	Enabled    *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	TTL        *int   `json:"ttl,omitempty" yaml:"ttl,omitempty"`
	Port       *int   `json:"port,omitempty" yaml:"port,omitempty"`
	Priority   *int   `json:"priority,omitempty" yaml:"priority,omitempty"`
	Weight     *int   `json:"weight,omitempty" yaml:"weight,omitempty"`
}

// WLAN declares a UniFi wireless SSID.
type WLAN struct {
	Name                    string   `json:"name" yaml:"name"`
	Enabled                 *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Network                 *string  `json:"network,omitempty" yaml:"network,omitempty"`
	Security                string   `json:"security,omitempty" yaml:"security,omitempty"`
	WPAMode                 string   `json:"wpa_mode,omitempty" yaml:"wpa_mode,omitempty"`
	WPAEnc                  string   `json:"wpa_enc,omitempty" yaml:"wpa_enc,omitempty"`
	WPA3Support             *bool    `json:"wpa3_support,omitempty" yaml:"wpa3_support,omitempty"`
	WPA3Transition          *bool    `json:"wpa3_transition,omitempty" yaml:"wpa3_transition,omitempty"`
	PMFMode                 string   `json:"pmf_mode,omitempty" yaml:"pmf_mode,omitempty"`
	Passphrase              *string  `json:"passphrase,omitempty" yaml:"passphrase,omitempty"`
	HideSSID                *bool    `json:"hide_ssid,omitempty" yaml:"hide_ssid,omitempty"`
	IsGuest                 *bool    `json:"is_guest,omitempty" yaml:"is_guest,omitempty"`
	L2Isolation             *bool    `json:"l2_isolation,omitempty" yaml:"l2_isolation,omitempty"`
	BSSTransition           *bool    `json:"bss_transition,omitempty" yaml:"bss_transition,omitempty"`
	FastRoamingEnabled      *bool    `json:"fast_roaming_enabled,omitempty" yaml:"fast_roaming_enabled,omitempty"`
	UAPSDEnabled            *bool    `json:"uapsd_enabled,omitempty" yaml:"uapsd_enabled,omitempty"`
	MulticastEnhanceEnabled *bool    `json:"multicast_enhance_enabled,omitempty" yaml:"multicast_enhance_enabled,omitempty"`
	ProxyARP                *bool    `json:"proxy_arp,omitempty" yaml:"proxy_arp,omitempty"`
	WLANBands               []string `json:"wlan_bands,omitempty" yaml:"wlan_bands,omitempty"`
	MACFilterEnabled        *bool    `json:"mac_filter_enabled,omitempty" yaml:"mac_filter_enabled,omitempty"`
	MACFilterPolicy         string   `json:"mac_filter_policy,omitempty" yaml:"mac_filter_policy,omitempty"`
	MACFilterList           []string `json:"mac_filter_list,omitempty" yaml:"mac_filter_list,omitempty"`
	MDNSProxyMode           string   `json:"mdns_proxy_mode,omitempty" yaml:"mdns_proxy_mode,omitempty"`
}

// PortForward declares a UniFi WAN port forwarding rule.
type PortForward struct {
	Name               string  `json:"name" yaml:"name"`
	Enabled            *bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Interface          string  `json:"pfwd_interface,omitempty" yaml:"pfwd_interface,omitempty"`
	Proto              string  `json:"proto,omitempty" yaml:"proto,omitempty"`
	DstPort            string  `json:"dst_port,omitempty" yaml:"dst_port,omitempty"`
	Fwd                string  `json:"fwd,omitempty" yaml:"fwd,omitempty"`
	FwdPort            string  `json:"fwd_port,omitempty" yaml:"fwd_port,omitempty"`
	Src                *string `json:"src,omitempty" yaml:"src,omitempty"`
	SrcLimitingEnabled *bool   `json:"src_limiting_enabled,omitempty" yaml:"src_limiting_enabled,omitempty"`
	SrcLimitingType    string  `json:"src_limiting_type,omitempty" yaml:"src_limiting_type,omitempty"`
	SrcFirewallGroup   *string `json:"src_firewall_group,omitempty" yaml:"src_firewall_group,omitempty"`
	Log                *bool   `json:"log,omitempty" yaml:"log,omitempty"`
}

// FirewallGroup declares a UniFi address or port group.
type FirewallGroup struct {
	Name      string   `json:"name" yaml:"name"`
	GroupType string   `json:"group_type" yaml:"group_type"`
	Members   []string `json:"members" yaml:"members"`
}

// FirewallZone declares a UniFi zone-based firewall zone and its member networks.
type FirewallZone struct {
	Name     string   `json:"name" yaml:"name"`
	Networks []string `json:"networks" yaml:"networks"`
}

// FirewallPolicy declares a UniFi zone-based firewall policy.
type FirewallPolicy struct {
	Name                string           `json:"name" yaml:"name"`
	Enabled             *bool            `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Action              string           `json:"action,omitempty" yaml:"action,omitempty"`
	IPVersion           string           `json:"ip_version,omitempty" yaml:"ip_version,omitempty"`
	Protocol            string           `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	ConnectionStateType string           `json:"connection_state_type,omitempty" yaml:"connection_state_type,omitempty"`
	ConnectionStates    []string         `json:"connection_states,omitempty" yaml:"connection_states,omitempty"`
	CreateAllowRespond  *bool            `json:"create_allow_respond,omitempty" yaml:"create_allow_respond,omitempty"`
	Logging             *bool            `json:"logging,omitempty" yaml:"logging,omitempty"`
	Index               *int             `json:"index,omitempty" yaml:"index,omitempty"`
	Description         *string          `json:"description,omitempty" yaml:"description,omitempty"`
	Source              FirewallEndpoint `json:"source" yaml:"source"`
	Destination         FirewallEndpoint `json:"destination" yaml:"destination"`
}

// FirewallEndpoint declares source or destination match criteria by friendly names.
type FirewallEndpoint struct {
	Zone                  string   `json:"zone,omitempty" yaml:"zone,omitempty"`
	MatchingTarget        string   `json:"matching_target,omitempty" yaml:"matching_target,omitempty"`
	MatchingTargetType    string   `json:"matching_target_type,omitempty" yaml:"matching_target_type,omitempty"`
	Networks              []string `json:"networks,omitempty" yaml:"networks,omitempty"`
	IPs                   []string `json:"ips,omitempty" yaml:"ips,omitempty"`
	IPGroup               *string  `json:"ip_group,omitempty" yaml:"ip_group,omitempty"`
	Port                  *string  `json:"port,omitempty" yaml:"port,omitempty"`
	PortGroup             *string  `json:"port_group,omitempty" yaml:"port_group,omitempty"`
	PortMatchingType      string   `json:"port_matching_type,omitempty" yaml:"port_matching_type,omitempty"`
	MACs                  []string `json:"macs,omitempty" yaml:"macs,omitempty"`
	MatchOppositeNetworks *bool    `json:"match_opposite_networks,omitempty" yaml:"match_opposite_networks,omitempty"`
	MatchOppositeIPs      *bool    `json:"match_opposite_ips,omitempty" yaml:"match_opposite_ips,omitempty"`
	MatchOppositePorts    *bool    `json:"match_opposite_ports,omitempty" yaml:"match_opposite_ports,omitempty"`
}

// LoadFromAppConfOrFile builds Config from appCfg, loading fallbackPath if no config
// file has set URL or resources yet, and applies UNIFI_URL / UNIFI_SITE fallbacks.
func LoadFromAppConfOrFile(appCfg *appconf.Config, fallbackPath string, envMap map[string]string, getenv func(string) string) (*Config, error) {
	if appCfg == nil {
		return nil, errors.New("appconf config is required")
	}
	if fallbackPath != "" {
		if _, ok := appCfg.Get("url"); !ok {
			if _, err := os.Stat(fallbackPath); err == nil {
				if err := appCfg.LoadFile(fallbackPath); err != nil {
					return nil, fmt.Errorf("reading config file: %w", err)
				}
			}
		}
	}
	cfg, err := FromAppConf(appCfg)
	if err != nil {
		return nil, err
	}
	if cfg.URL == "" {
		cfg.URL = LookupEnv("UNIFI_URL", envMap, getenv)
	}
	if cfg.Site == "" {
		if site := LookupEnv("UNIFI_SITE", envMap, getenv); site != "" {
			cfg.Site = site
		} else {
			cfg.Site = "default"
		}
	}
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

// FromAppConf extracts Config from appCfg and normalizes defaults.
func FromAppConf(appCfg *appconf.Config) (*Config, error) {
	if appCfg == nil {
		return nil, errors.New("appconf config is required")
	}
	raw := map[string]any{}
	for _, key := range []string{
		"url", "site", "timeout_seconds", "skip_verify_ssl", "prune",
		"firewall_groups", "firewall_zones", "networks", "clients",
		"dns_records", "wlans", "port_forwards", "firewall_policies",
	} {
		if val, ok := appCfg.Get(key); ok && val != nil {
			raw[key] = val
		}
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encoding appconf values: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if cfg.TimeoutSeconds == 0 {
		cfg.TimeoutSeconds = defaultTimeout
	}
	if cfg.SkipVerifySSL == nil {
		v := true
		cfg.SkipVerifySSL = &v
	}
	for i := range cfg.Clients {
		if norm, err := NormalizeMAC(cfg.Clients[i].MAC); err == nil {
			cfg.Clients[i].MAC = norm
		}
	}
	for i := range cfg.DNSRecords {
		cfg.DNSRecords[i].RecordType = strings.ToUpper(strings.TrimSpace(cfg.DNSRecords[i].RecordType))
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.URL == "" {
		return errors.New("url (or UNIFI_URL) is required")
	}
	if c.TimeoutSeconds < 1 {
		return fmt.Errorf("timeout_seconds must be positive, got %d", c.TimeoutSeconds)
	}
	if err := checkUnique("firewall_groups", c.FirewallGroups, func(g FirewallGroup) (string, error) {
		if strings.TrimSpace(g.Name) == "" {
			return "", errors.New("name is required")
		}
		if strings.TrimSpace(g.GroupType) == "" {
			return "", fmt.Errorf("%s: group_type is required", g.Name)
		}
		return g.Name, nil
	}); err != nil {
		return err
	}
	if err := checkUnique("firewall_zones", c.FirewallZones, func(z FirewallZone) (string, error) {
		return requireName(z.Name)
	}); err != nil {
		return err
	}
	if err := checkUnique("networks", c.Networks, func(n Network) (string, error) {
		return requireName(n.Name)
	}); err != nil {
		return err
	}
	if err := checkUnique("clients", c.Clients, func(cl Client) (string, error) {
		norm, err := NormalizeMAC(cl.MAC)
		if err != nil {
			return "", err
		}
		if cl.FixedAPMAC != nil && strings.TrimSpace(*cl.FixedAPMAC) != "" {
			if _, err := NormalizeMAC(*cl.FixedAPMAC); err != nil {
				return "", fmt.Errorf("fixed_ap_mac: %w", err)
			}
		}
		return norm, nil
	}); err != nil {
		return err
	}
	if err := checkUnique("dns_records", c.DNSRecords, func(d DNSRecord) (string, error) {
		if strings.TrimSpace(d.Key) == "" || strings.TrimSpace(d.RecordType) == "" || strings.TrimSpace(d.Value) == "" {
			return "", errors.New("key, record_type, and value are required")
		}
		return d.RecordType + ":" + strings.ToLower(d.Key), nil
	}); err != nil {
		return err
	}
	if err := checkUnique("wlans", c.WLANs, func(w WLAN) (string, error) {
		return requireName(w.Name)
	}); err != nil {
		return err
	}
	if err := checkUnique("port_forwards", c.PortForwards, func(p PortForward) (string, error) {
		return requireName(p.Name)
	}); err != nil {
		return err
	}
	return checkUnique("firewall_policies", c.FirewallPolicies, func(p FirewallPolicy) (string, error) {
		return requireName(p.Name)
	})
}

func requireName(val string) (string, error) {
	if strings.TrimSpace(val) == "" {
		return "", errors.New("name is required")
	}
	return val, nil
}

func checkUnique[T any](section string, items []T, keyFn func(T) (string, error)) error {
	seen := sets.New[string]()
	for i, item := range items {
		k, err := keyFn(item)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", section, i, err)
		}
		if seen.Contains(k) {
			return fmt.Errorf("%s[%d]: duplicate key %q", section, i, k)
		}
		seen.Add(k)
	}
	return nil
}

// NormalizeMAC parses a MAC address and returns canonical lowercase colon-separated form.
func NormalizeMAC(raw string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid mac %q: %w", raw, err)
	}
	return strings.ToLower(hw.String()), nil
}

// LoadEnvFile parses KEY=VALUE lines from path. Missing files return (empty, false, nil).
func LoadEnvFile(path string) (map[string]string, bool, error) {
	values := make(map[string]string)
	if path == "" {
		return values, false, nil
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return values, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, true, fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		values[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, true, err
	}
	return values, true, nil
}

// LookupEnv reads name from envMap first and falls back to getenv.
func LookupEnv(name string, envMap map[string]string, getenv func(string) string) string {
	if v := envMap[name]; v != "" {
		return v
	}
	if getenv != nil {
		return getenv(name)
	}
	return ""
}

// ResolveValue expands a "$VAR_NAME" reference from envMap or getenv.
func ResolveValue(raw string, envMap map[string]string, getenv func(string) string) (string, error) {
	if !strings.HasPrefix(raw, "$") {
		return raw, nil
	}
	name := strings.TrimPrefix(raw, "$")
	if val := LookupEnv(name, envMap, getenv); val != "" {
		return val, nil
	}
	return "", fmt.Errorf("missing secret env var %s", name)
}

// EnvVarName converts an arbitrary identifier (such as an SSID) to uppercase SNAKE_CASE.
func EnvVarName(prefix, name string) string {
	var b strings.Builder
	b.WriteString(prefix)
	prevUnderscore := strings.HasSuffix(prefix, "_")
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
			prevUnderscore = false
		} else if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return strings.TrimRight(b.String(), "_")
}

// SortedUnique returns a sorted, deduplicated copy of items.
func SortedUnique(items []string) []string {
	out := sets.Of(items...).Slice()
	slices.Sort(out)
	return out
}
