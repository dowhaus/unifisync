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
	"github.com/dowhaus/unifisync/internal/protect"
)

const (
	defaultTimeout = 30
	// DefaultFirewallPolicyIndexBase is the starting priority index for user-defined firewall policies per zone pair.
	DefaultFirewallPolicyIndexBase = 10000
)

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
	UserGroups       []UserGroup      `json:"user_groups,omitempty" yaml:"user_groups,omitempty"`
	WLANs            []WLAN           `json:"wlans,omitempty" yaml:"wlans,omitempty"`
	PortForwards     []PortForward    `json:"port_forwards,omitempty" yaml:"port_forwards,omitempty"`
	TrafficRules     []TrafficRule    `json:"traffic_rules,omitempty" yaml:"traffic_rules,omitempty"`
	QoSRules         []QoSRule        `json:"qos_rules,omitempty" yaml:"qos_rules,omitempty"`
	FirewallPolicies []FirewallPolicy `json:"firewall_policies,omitempty" yaml:"firewall_policies,omitempty"`
	PortProfiles     []PortProfile    `json:"port_profiles,omitempty" yaml:"port_profiles,omitempty"`
	Devices          []Device         `json:"devices,omitempty" yaml:"devices,omitempty"`
	APGroups         []APGroup        `json:"ap_groups,omitempty" yaml:"ap_groups,omitempty"`
	Routes           []Route          `json:"routes,omitempty" yaml:"routes,omitempty"`
	SiteSettings     *SiteSettings    `json:"site_settings,omitempty" yaml:"site_settings,omitempty"`
	Protect          *ProtectConfig   `json:"protect,omitempty" yaml:"protect,omitempty"`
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
	UserGroup             *string  `json:"user_group,omitempty" yaml:"user_group,omitempty"`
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
	UserGroup                    *string `json:"user_group,omitempty" yaml:"user_group,omitempty"`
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
	UserGroup               *string  `json:"user_group,omitempty" yaml:"user_group,omitempty"`
}

// UserGroup configures a UniFi bandwidth profile (user group).
type UserGroup struct {
	Name           string `json:"name,omitempty" yaml:"name,omitempty"`
	QOSRateMaxDown *int   `json:"qos_rate_max_down,omitempty" yaml:"qos_rate_max_down,omitempty"`
	QOSRateMaxUp   *int   `json:"qos_rate_max_up,omitempty" yaml:"qos_rate_max_up,omitempty"`
}

// TrafficRule declares a UniFi v2 traffic management / bandwidth limit rule.
type TrafficRule struct {
	Description    string              `json:"description" yaml:"description"`
	Enabled        *bool               `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Action         string              `json:"action,omitempty" yaml:"action,omitempty"`
	MatchingTarget string              `json:"matching_target,omitempty" yaml:"matching_target,omitempty"`
	TargetDevices  []TrafficRuleTarget `json:"target_devices,omitempty" yaml:"target_devices,omitempty"`
	BandwidthLimit *BandwidthLimit     `json:"bandwidth_limit,omitempty" yaml:"bandwidth_limit,omitempty"`
}

// TrafficRuleTarget identifies a network, client MAC, or all clients matched by a traffic rule.
type TrafficRuleTarget struct {
	Type      string `json:"type" yaml:"type"`
	Network   string `json:"network,omitempty" yaml:"network,omitempty"`
	ClientMAC string `json:"client_mac,omitempty" yaml:"client_mac,omitempty"`
}

// BandwidthLimit configures download and upload speed limits in kbps on a traffic rule.
type BandwidthLimit struct {
	Enabled           *bool `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	DownloadLimitKbps *int  `json:"download_limit_kbps,omitempty" yaml:"download_limit_kbps,omitempty"`
	UploadLimitKbps   *int  `json:"upload_limit_kbps,omitempty" yaml:"upload_limit_kbps,omitempty"`
}

// QoSRule declares a UniFi v2 Policy Engine QoS rule (/v2/api/site/{site}/qos-rules).
type QoSRule struct {
	Name              string      `json:"name" yaml:"name"`
	Enabled           *bool       `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Objective         string      `json:"objective,omitempty" yaml:"objective,omitempty"`
	DownloadLimitKbps *int        `json:"download_limit_kbps,omitempty" yaml:"download_limit_kbps,omitempty"`
	UploadLimitKbps   *int        `json:"upload_limit_kbps,omitempty" yaml:"upload_limit_kbps,omitempty"`
	DownloadBurst     string      `json:"download_burst,omitempty" yaml:"download_burst,omitempty"`
	UploadBurst       string      `json:"upload_burst,omitempty" yaml:"upload_burst,omitempty"`
	Source            QoSEndpoint `json:"source" yaml:"source"`
	Destination       QoSEndpoint `json:"destination" yaml:"destination"`
}

// QoSEndpoint declares source or destination match criteria for a QoS rule.
type QoSEndpoint struct {
	MatchingTarget string   `json:"matching_target,omitempty" yaml:"matching_target,omitempty"`
	Networks       []string `json:"networks,omitempty" yaml:"networks,omitempty"`
	ClientMACs     []string `json:"client_macs,omitempty" yaml:"client_macs,omitempty"`
	IPs            []string `json:"ips,omitempty" yaml:"ips,omitempty"`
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

// PortProfile declares a UniFi switch port profile.
type PortProfile struct {
	Name                   string   `json:"name" yaml:"name"`
	NativeNetwork          *string  `json:"native_network,omitempty" yaml:"native_network,omitempty"`
	ExcludedNetworks       []string `json:"excluded_networks,omitempty" yaml:"excluded_networks,omitempty"`
	AllowedNetworks        []string `json:"allowed_networks,omitempty" yaml:"allowed_networks,omitempty"`
	VoiceNetwork           *string  `json:"voice_network,omitempty" yaml:"voice_network,omitempty"`
	Forward                string   `json:"forward,omitempty" yaml:"forward,omitempty"`
	TaggedVLANMgmt         string   `json:"tagged_vlan_mgmt,omitempty" yaml:"tagged_vlan_mgmt,omitempty"`
	POEMode                string   `json:"poe_mode,omitempty" yaml:"poe_mode,omitempty"`
	Speed                  *int     `json:"speed,omitempty" yaml:"speed,omitempty"`
	FullDuplex             *bool    `json:"full_duplex,omitempty" yaml:"full_duplex,omitempty"`
	Autoneg                *bool    `json:"autoneg,omitempty" yaml:"autoneg,omitempty"`
	Isolation              *bool    `json:"isolation,omitempty" yaml:"isolation,omitempty"`
	STPPortMode            *bool    `json:"stp_port_mode,omitempty" yaml:"stp_port_mode,omitempty"`
	PortKeepaliveEnabled   *bool    `json:"port_keepalive_enabled,omitempty" yaml:"port_keepalive_enabled,omitempty"`
	LLDPMedEnabled         *bool    `json:"lldpmed_enabled,omitempty" yaml:"lldpmed_enabled,omitempty"`
	PortSecurityEnabled    *bool    `json:"port_security_enabled,omitempty" yaml:"port_security_enabled,omitempty"`
	PortSecurityMACAddress []string `json:"port_security_mac_address,omitempty" yaml:"port_security_mac_address,omitempty"`
}

// Device declares an adopted UniFi switch, AP, or gateway device and its port overrides.
type Device struct {
	MAC                        string               `json:"mac" yaml:"mac"`
	Name                       *string              `json:"name,omitempty" yaml:"name,omitempty"`
	Disabled                   *bool                `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	LEDOverride                string               `json:"led_override,omitempty" yaml:"led_override,omitempty"`
	LEDOverrideColor           *string              `json:"led_override_color,omitempty" yaml:"led_override_color,omitempty"`
	LEDOverrideColorBrightness *int                 `json:"led_override_color_brightness,omitempty" yaml:"led_override_color_brightness,omitempty"`
	FanModeOverride            string               `json:"fan_mode_override,omitempty" yaml:"fan_mode_override,omitempty"`
	JumboframeEnabled          *bool                `json:"jumboframe_enabled,omitempty" yaml:"jumboframe_enabled,omitempty"`
	FlowctrlEnabled            *bool                `json:"flowctrl_enabled,omitempty" yaml:"flowctrl_enabled,omitempty"`
	BandsteeringMode           string               `json:"bandsteering_mode,omitempty" yaml:"bandsteering_mode,omitempty"`
	PortOverrides              []DevicePortOverride `json:"port_overrides,omitempty" yaml:"port_overrides,omitempty"`
}

// DevicePortOverride declares per-port configuration on a UniFi switch.
type DevicePortOverride struct {
	PortIDX                int      `json:"port_idx" yaml:"port_idx"`
	Name                   *string  `json:"name,omitempty" yaml:"name,omitempty"`
	PortProfile            *string  `json:"port_profile,omitempty" yaml:"port_profile,omitempty"`
	NativeNetwork          *string  `json:"native_network,omitempty" yaml:"native_network,omitempty"`
	ExcludedNetworks       []string `json:"excluded_networks,omitempty" yaml:"excluded_networks,omitempty"`
	AllowedNetworks        []string `json:"allowed_networks,omitempty" yaml:"allowed_networks,omitempty"`
	Forward                string   `json:"forward,omitempty" yaml:"forward,omitempty"`
	TaggedVLANMgmt         string   `json:"tagged_vlan_mgmt,omitempty" yaml:"tagged_vlan_mgmt,omitempty"`
	OpMode                 string   `json:"op_mode,omitempty" yaml:"op_mode,omitempty"`
	POEMode                string   `json:"poe_mode,omitempty" yaml:"poe_mode,omitempty"`
	Speed                  *int     `json:"speed,omitempty" yaml:"speed,omitempty"`
	FullDuplex             *bool    `json:"full_duplex,omitempty" yaml:"full_duplex,omitempty"`
	Autoneg                *bool    `json:"autoneg,omitempty" yaml:"autoneg,omitempty"`
	Isolation              *bool    `json:"isolation,omitempty" yaml:"isolation,omitempty"`
	STPPortMode            *bool    `json:"stp_port_mode,omitempty" yaml:"stp_port_mode,omitempty"`
	PortKeepaliveEnabled   *bool    `json:"port_keepalive_enabled,omitempty" yaml:"port_keepalive_enabled,omitempty"`
	LLDPMedEnabled         *bool    `json:"lldpmed_enabled,omitempty" yaml:"lldpmed_enabled,omitempty"`
	PortSecurityEnabled    *bool    `json:"port_security_enabled,omitempty" yaml:"port_security_enabled,omitempty"`
	PortSecurityMACAddress []string `json:"port_security_mac_address,omitempty" yaml:"port_security_mac_address,omitempty"`
}

// APGroup declares a UniFi AP broadcast group matched by device MAC.
type APGroup struct {
	Name       string   `json:"name" yaml:"name"`
	DeviceMACs []string `json:"device_macs" yaml:"device_macs"`
}

// Route declares a UniFi static route.
type Route struct {
	Name     string  `json:"name" yaml:"name"`
	Enabled  *bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Type     string  `json:"type,omitempty" yaml:"type,omitempty"`
	Route    string  `json:"static_route_network,omitempty" yaml:"static_route_network,omitempty"`
	Nexthop  *string `json:"static_route_nexthop,omitempty" yaml:"static_route_nexthop,omitempty"`
	Distance *int    `json:"static_route_distance,omitempty" yaml:"static_route_distance,omitempty"`
	RouteIf  *string `json:"static_route_interface,omitempty" yaml:"static_route_interface,omitempty"`
	Kind     string  `json:"static_route_type,omitempty" yaml:"static_route_type,omitempty"`
}

// SiteSettings declares global site-level UniFi Network settings.
type SiteSettings struct {
	MDNS         *MDNSSettings         `json:"mdns,omitempty" yaml:"mdns,omitempty"`
	NTP          *NTPSettings          `json:"ntp,omitempty" yaml:"ntp,omitempty"`
	GlobalSwitch *GlobalSwitchSettings `json:"global_switch,omitempty" yaml:"global_switch,omitempty"`
	Mgmt         *MgmtSettings         `json:"mgmt,omitempty" yaml:"mgmt,omitempty"`
	Rsyslogd     *RsyslogdSettings     `json:"rsyslogd,omitempty" yaml:"rsyslogd,omitempty"`
	IPS          *IPSSettings          `json:"ips,omitempty" yaml:"ips,omitempty"`
	Country      *CountrySettings      `json:"country,omitempty" yaml:"country,omitempty"`
}

// MDNSSettings mirrors site mDNS reflection settings.
type MDNSSettings struct {
	Mode string `json:"mode,omitempty" yaml:"mode,omitempty"`
}

// NTPSettings mirrors site NTP server configuration.
type NTPSettings struct {
	Preference string  `json:"setting_preference,omitempty" yaml:"setting_preference,omitempty"`
	Server1    *string `json:"ntp_server_1,omitempty" yaml:"ntp_server_1,omitempty"`
	Server2    *string `json:"ntp_server_2,omitempty" yaml:"ntp_server_2,omitempty"`
	Server3    *string `json:"ntp_server_3,omitempty" yaml:"ntp_server_3,omitempty"`
	Server4    *string `json:"ntp_server_4,omitempty" yaml:"ntp_server_4,omitempty"`
}

// GlobalSwitchSettings mirrors site-wide switch defaults.
type GlobalSwitchSettings struct {
	DHCPSnoop         *bool    `json:"dhcp_snoop,omitempty" yaml:"dhcp_snoop,omitempty"`
	FlowctrlEnabled   *bool    `json:"flowctrl_enabled,omitempty" yaml:"flowctrl_enabled,omitempty"`
	JumboframeEnabled *bool    `json:"jumboframe_enabled,omitempty" yaml:"jumboframe_enabled,omitempty"`
	STPVersion        string   `json:"stp_version,omitempty" yaml:"stp_version,omitempty"`
	SwitchExclusions  []string `json:"switch_exclusions,omitempty" yaml:"switch_exclusions,omitempty"`
}

// SSHKey declares a UniFi device SSH authorized key.
type SSHKey struct {
	Name string `json:"name" yaml:"name"`
	Type string `json:"type" yaml:"type"`
	Key  string `json:"key" yaml:"key"`
}

// MgmtSettings mirrors site device management, LED, auto-upgrade, and SSH configuration.
type MgmtSettings struct {
	AlertEnabled    *bool    `json:"alert_enabled,omitempty" yaml:"alert_enabled,omitempty"`
	AutoUpgrade     *bool    `json:"auto_upgrade,omitempty" yaml:"auto_upgrade,omitempty"`
	AutoUpgradeHour *int     `json:"auto_upgrade_hour,omitempty" yaml:"auto_upgrade_hour,omitempty"`
	LEDEnabled      *bool    `json:"led_enabled,omitempty" yaml:"led_enabled,omitempty"`
	SSHEnabled      *bool    `json:"x_ssh_enabled,omitempty" yaml:"x_ssh_enabled,omitempty"`
	SSHAuthPassword *bool    `json:"x_ssh_auth_password_enabled,omitempty" yaml:"x_ssh_auth_password_enabled,omitempty"`
	SSHUsername     *string  `json:"x_ssh_username,omitempty" yaml:"x_ssh_username,omitempty"`
	SSHKeys         []SSHKey `json:"x_ssh_keys,omitempty" yaml:"x_ssh_keys,omitempty"`
}

// RsyslogdSettings mirrors remote syslog forwarding settings.
type RsyslogdSettings struct {
	Enabled                     *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	IP                          *string  `json:"ip,omitempty" yaml:"ip,omitempty"`
	Port                        *int     `json:"port,omitempty" yaml:"port,omitempty"`
	LogAllContents              *bool    `json:"log_all_contents,omitempty" yaml:"log_all_contents,omitempty"`
	Contents                    []string `json:"contents,omitempty" yaml:"contents,omitempty"`
	ThisController              *bool    `json:"this_controller,omitempty" yaml:"this_controller,omitempty"`
	ThisControllerEncryptedOnly *bool    `json:"this_controller_encrypted_only,omitempty" yaml:"this_controller_encrypted_only,omitempty"`
}

// IPSSettings mirrors site threat management settings.
type IPSSettings struct {
	Mode              string   `json:"ips_mode,omitempty" yaml:"ips_mode,omitempty"`
	HoneypotEnabled   *bool    `json:"honeypot_enabled,omitempty" yaml:"honeypot_enabled,omitempty"`
	MemoryOptimized   *bool    `json:"memory_optimized,omitempty" yaml:"memory_optimized,omitempty"`
	RestrictTorrents  *bool    `json:"restrict_torrents,omitempty" yaml:"restrict_torrents,omitempty"`
	EnabledCategories []string `json:"enabled_categories,omitempty" yaml:"enabled_categories,omitempty"`
}

// CountrySettings mirrors site regulatory country code.
type CountrySettings struct {
	Code *int `json:"code,omitempty" yaml:"code,omitempty"`
}

// ProtectConfig holds UniFi Protect (UNVR) connection options and hardware configuration.
type ProtectConfig struct {
	URL            string          `json:"url,omitempty" yaml:"url,omitempty"`
	TimeoutSeconds int             `json:"timeout_seconds,omitempty" yaml:"timeout_seconds,omitempty"`
	SkipVerifySSL  *bool           `json:"skip_verify_ssl,omitempty" yaml:"skip_verify_ssl,omitempty"`
	Cameras        []ProtectCamera `json:"cameras,omitempty" yaml:"cameras,omitempty"`
	Lights         []ProtectLight  `json:"lights,omitempty" yaml:"lights,omitempty"`
	Chimes         []ProtectChime  `json:"chimes,omitempty" yaml:"chimes,omitempty"`
	Sensors        []ProtectSensor `json:"sensors,omitempty" yaml:"sensors,omitempty"`
}

// ProtectCamera declares desired configuration for a UniFi Protect camera.
type ProtectCamera struct {
	MAC                 string                           `json:"mac" yaml:"mac"`
	Optional            bool                             `json:"optional,omitempty" yaml:"optional,omitempty"`
	Name                *string                          `json:"name,omitempty" yaml:"name,omitempty"`
	IsMicEnabled        *bool                            `json:"is_mic_enabled,omitempty" yaml:"is_mic_enabled,omitempty"`
	MicVolume           *int                             `json:"mic_volume,omitempty" yaml:"mic_volume,omitempty"`
	VideoMode           string                           `json:"video_mode,omitempty" yaml:"video_mode,omitempty"`
	HDRType             string                           `json:"hdr_type,omitempty" yaml:"hdr_type,omitempty"`
	OSDSettings         *protect.CameraOSDSettings       `json:"osd_settings,omitempty" yaml:"osd_settings,omitempty"`
	LEDSettings         *protect.CameraLEDSettings       `json:"led_settings,omitempty" yaml:"led_settings,omitempty"`
	LCDMessage          *protect.CameraLCDMessage        `json:"lcd_message,omitempty" yaml:"lcd_message,omitempty"`
	SmartDetectSettings *protect.CameraSmartDetectConfig `json:"smart_detect_settings,omitempty" yaml:"smart_detect_settings,omitempty"`
}

// ProtectLight declares desired configuration for a UniFi Protect floodlight.
type ProtectLight struct {
	MAC                 string                       `json:"mac" yaml:"mac"`
	Name                *string                      `json:"name,omitempty" yaml:"name,omitempty"`
	IsLightForceEnabled *bool                        `json:"is_light_force_enabled,omitempty" yaml:"is_light_force_enabled,omitempty"`
	LightModeSettings   *protect.LightModeSettings   `json:"light_mode_settings,omitempty" yaml:"light_mode_settings,omitempty"`
	LightDeviceSettings *protect.LightDeviceSettings `json:"light_device_settings,omitempty" yaml:"light_device_settings,omitempty"`
}

// ProtectChime declares desired configuration for a UniFi Protect chime.
type ProtectChime struct {
	MAC     string  `json:"mac" yaml:"mac"`
	Name    *string `json:"name,omitempty" yaml:"name,omitempty"`
	Volume  *int    `json:"volume,omitempty" yaml:"volume,omitempty"`
	Enabled *bool   `json:"enabled,omitempty" yaml:"enabled,omitempty"`
}

// ProtectSensor declares desired configuration for a UniFi Protect sensor.
type ProtectSensor struct {
	MAC  string  `json:"mac" yaml:"mac"`
	Name *string `json:"name,omitempty" yaml:"name,omitempty"`
}

var configSections = []string{
	"url", "site", "protect", "protect.url",
	"firewall_groups", "firewall_zones", "networks", "port_profiles", "devices",
	"ap_groups", "routes", "clients", "dns_records", "wlans", "port_forwards",
	"firewall_policies", "site_settings",
}

func hasLoadedConfig(appCfg *appconf.Config) bool {
	if strings.TrimSpace(appCfg.GetString("config")) != "" {
		return true
	}
	for _, k := range configSections {
		if v, ok := appCfg.Get(k); ok && v != nil {
			return true
		}
	}
	return false
}

// LoadFromAppConfOrFile builds Config from appCfg, loading fallbackPath if no config
// file has set URL or resources yet, and applies UNIFI_URL / UNIFI_SITE fallbacks.
func LoadFromAppConfOrFile(appCfg *appconf.Config, fallbackPath string, envMap map[string]string, getenv func(string) string) (*Config, error) {
	if appCfg == nil {
		return nil, errors.New("appconf config is required")
	}
	if fallbackPath != "" && !hasLoadedConfig(appCfg) {
		if _, err := os.Stat(fallbackPath); err == nil {
			if err := appCfg.LoadFile(fallbackPath); err != nil {
				return nil, fmt.Errorf("reading config file: %w", err)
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
	if protectURL := LookupEnv("PROTECT_URL", envMap, getenv); protectURL != "" {
		if cfg.Protect == nil {
			cfg.Protect = &ProtectConfig{}
		}
		if cfg.Protect.URL == "" {
			cfg.Protect.URL = protectURL
		}
	}
	if cfg.Protect != nil {
		cfg.Protect.URL = strings.TrimRight(strings.TrimSpace(cfg.Protect.URL), "/")
		if cfg.Protect.TimeoutSeconds == 0 {
			cfg.Protect.TimeoutSeconds = cfg.TimeoutSeconds
		}
		if cfg.Protect.SkipVerifySSL == nil {
			cfg.Protect.SkipVerifySSL = cfg.SkipVerifySSL
		}
	}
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
	raw := unflattenAppConf(appCfg.All())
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
		v := false
		cfg.SkipVerifySSL = &v
	}
	for i := range cfg.Clients {
		if norm, err := NormalizeMAC(cfg.Clients[i].MAC); err == nil {
			cfg.Clients[i].MAC = norm
		}
	}
	for i := range cfg.Devices {
		if norm, err := NormalizeMAC(cfg.Devices[i].MAC); err == nil {
			cfg.Devices[i].MAC = norm
		}
	}
	for i := range cfg.DNSRecords {
		cfg.DNSRecords[i].RecordType = strings.ToUpper(strings.TrimSpace(cfg.DNSRecords[i].RecordType))
	}
	if cfg.Protect != nil {
		if cfg.Protect.TimeoutSeconds == 0 {
			cfg.Protect.TimeoutSeconds = cfg.TimeoutSeconds
		}
		if cfg.Protect.SkipVerifySSL == nil {
			cfg.Protect.SkipVerifySSL = cfg.SkipVerifySSL
		}
		normalizeProtectMACs(cfg.Protect)
	}
	return &cfg, nil
}

func unflattenAppConf(all map[string]any) map[string]any {
	root := make(map[string]any)
	for rawKey, val := range all {
		parts := strings.Split(rawKey, ".")
		cur := root
		for _, p := range parts[:len(parts)-1] {
			sub, ok := cur[p].(map[string]any)
			if !ok {
				sub = make(map[string]any)
				cur[p] = sub
			}
			cur = sub
		}
		cur[parts[len(parts)-1]] = val
	}
	return root
}

func normalizeProtectMACs(p *ProtectConfig) {
	for i := range p.Cameras {
		if norm, err := NormalizeMAC(p.Cameras[i].MAC); err == nil {
			p.Cameras[i].MAC = norm
		}
	}
	for i := range p.Lights {
		if norm, err := NormalizeMAC(p.Lights[i].MAC); err == nil {
			p.Lights[i].MAC = norm
		}
	}
	for i := range p.Chimes {
		if norm, err := NormalizeMAC(p.Chimes[i].MAC); err == nil {
			p.Chimes[i].MAC = norm
		}
	}
	for i := range p.Sensors {
		if norm, err := NormalizeMAC(p.Sensors[i].MAC); err == nil {
			p.Sensors[i].MAC = norm
		}
	}
}

func (c *Config) validate() error {
	if c.URL == "" && (c.Protect == nil || c.Protect.URL == "") {
		return errors.New("url (or UNIFI_URL / PROTECT_URL) is required")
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
	if err := checkUnique("port_profiles", c.PortProfiles, func(p PortProfile) (string, error) {
		name, err := requireName(p.Name)
		if err != nil {
			return "", err
		}
		if err := validatePortVLANSettings(name, p.ExcludedNetworks, p.AllowedNetworks, p.TaggedVLANMgmt); err != nil {
			return "", err
		}
		return name, nil
	}); err != nil {
		return err
	}
	if err := checkUnique("devices", c.Devices, validateDevice); err != nil {
		return err
	}
	if err := checkUnique("ap_groups", c.APGroups, func(g APGroup) (string, error) {
		name, err := requireName(g.Name)
		if err != nil {
			return "", err
		}
		for _, m := range g.DeviceMACs {
			if _, err := NormalizeMAC(m); err != nil {
				return "", fmt.Errorf("device_macs: %w", err)
			}
		}
		return name, nil
	}); err != nil {
		return err
	}
	if err := checkUnique("routes", c.Routes, func(r Route) (string, error) {
		return requireName(r.Name)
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
	if err := checkUnique("user_groups", c.UserGroups, func(u UserGroup) (string, error) {
		return requireName(u.Name)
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
	if err := checkUnique("traffic_rules", c.TrafficRules, func(r TrafficRule) (string, error) {
		return requireName(r.Description)
	}); err != nil {
		return err
	}
	if err := checkUnique("qos_rules", c.QoSRules, func(r QoSRule) (string, error) {
		return requireName(r.Name)
	}); err != nil {
		return err
	}
	if err := checkUnique("firewall_policies", c.FirewallPolicies, func(p FirewallPolicy) (string, error) {
		return requireName(p.Name)
	}); err != nil {
		return err
	}
	if _, err := ResolveFirewallPolicyIndices(c.FirewallPolicies); err != nil {
		return err
	}
	return validateProtect(c.Protect)
}

func validateDevice(d Device) (string, error) {
	norm, err := NormalizeMAC(d.MAC)
	if err != nil {
		return "", err
	}
	seenPorts := sets.New[int]()
	for _, po := range d.PortOverrides {
		if po.PortIDX < 1 {
			return "", fmt.Errorf("%s: port_idx must be >= 1, got %d", norm, po.PortIDX)
		}
		if seenPorts.Contains(po.PortIDX) {
			return "", fmt.Errorf("%s: duplicate port_idx %d", norm, po.PortIDX)
		}
		if err := validatePortVLANSettings(fmt.Sprintf("%s port %d", norm, po.PortIDX), po.ExcludedNetworks, po.AllowedNetworks, po.TaggedVLANMgmt); err != nil {
			return "", err
		}
		seenPorts.Add(po.PortIDX)
	}
	return norm, nil
}

func validatePortVLANSettings(scope string, excluded, allowed []string, taggedVLANMgmt string) error {
	if excluded != nil && allowed != nil {
		return fmt.Errorf("%s: excluded_networks and allowed_networks are mutually exclusive", scope)
	}
	switch taggedVLANMgmt {
	case "", "auto", "block_all", "custom":
	default:
		return fmt.Errorf("%s: invalid tagged_vlan_mgmt %q (must be auto, block_all, or custom)", scope, taggedVLANMgmt)
	}
	return nil
}

func validateProtect(p *ProtectConfig) error {
	if p == nil {
		return nil
	}
	if p.TimeoutSeconds < 1 {
		return fmt.Errorf("protect.timeout_seconds must be positive, got %d", p.TimeoutSeconds)
	}
	if err := checkUnique("protect.cameras", p.Cameras, func(c ProtectCamera) (string, error) { return NormalizeMAC(c.MAC) }); err != nil {
		return err
	}
	if err := checkUnique("protect.lights", p.Lights, func(l ProtectLight) (string, error) { return NormalizeMAC(l.MAC) }); err != nil {
		return err
	}
	if err := checkUnique("protect.chimes", p.Chimes, func(c ProtectChime) (string, error) { return NormalizeMAC(c.MAC) }); err != nil {
		return err
	}
	return checkUnique("protect.sensors", p.Sensors, func(s ProtectSensor) (string, error) { return NormalizeMAC(s.MAC) })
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

// FirewallPolicyZonePair returns the normalized "src->dst" zone key for a firewall policy.
func FirewallPolicyZonePair(srcZone, dstZone string) string {
	return strings.ToLower(strings.TrimSpace(srcZone)) + "->" + strings.ToLower(strings.TrimSpace(dstZone))
}

// ResolveFirewallPolicyIndices validates ascending ordering per zone pair and assigns
// sequential priority indices starting at DefaultFirewallPolicyIndexBase when Index is omitted.
func ResolveFirewallPolicyIndices(policies []FirewallPolicy) ([]int, error) {
	prevIdx := make(map[string]int)
	resolved := make([]int, len(policies))
	for i, p := range policies {
		pair := FirewallPolicyZonePair(p.Source.Zone, p.Destination.Zone)
		prev, seen := prevIdx[pair]
		var cur int
		switch {
		case p.Index != nil:
			cur = *p.Index
			if seen && cur <= prev {
				return nil, fmt.Errorf("firewall_policies[%d] (%s): index %d must follow preceding index %d in %s",
					i, p.Name, cur, prev, pair)
			}
		case seen:
			cur = prev + 1
		default:
			cur = DefaultFirewallPolicyIndexBase
		}
		resolved[i] = cur
		prevIdx[pair] = cur
	}
	return resolved, nil
}

// NormalizeMAC parses a MAC address and returns canonical lowercase colon-separated form.
func NormalizeMAC(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 12 && isHex(s) {
		s = s[0:2] + ":" + s[2:4] + ":" + s[4:6] + ":" + s[6:8] + ":" + s[8:10] + ":" + s[10:12]
	}
	hw, err := net.ParseMAC(s)
	if err != nil {
		return "", fmt.Errorf("invalid mac %q: %w", raw, err)
	}
	return strings.ToLower(hw.String()), nil
}

func isHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLower := c >= 'a' && c <= 'f'
		isUpper := c >= 'A' && c <= 'F'
		if !isDigit && !isLower && !isUpper {
			return false
		}
	}
	return true
}

// LoadEnvFile parses KEY=VALUE lines from path. Missing files return (empty, false, nil).
func LoadEnvFile(path string) (values map[string]string, present bool, retErr error) {
	values = make(map[string]string)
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
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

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
