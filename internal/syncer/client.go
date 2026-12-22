// Package syncer reconciles desired UniFi Network and Protect configuration.
package syncer

import (
	"context"

	"github.com/filipowm/go-unifi/v2/unifi"
)

// Client defines the UniFi Network controller operations required by Syncer.
// github.com/filipowm/go-unifi/v2/unifi.Client implements this interface directly.
type Client interface {
	ListFirewallGroup(ctx context.Context, site string) ([]unifi.FirewallGroup, error)
	CreateFirewallGroup(ctx context.Context, site string, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error)
	UpdateFirewallGroup(ctx context.Context, site string, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error)
	DeleteFirewallGroup(ctx context.Context, site string, id string) error

	ListFirewallZone(ctx context.Context, site string) ([]unifi.FirewallZone, error)
	CreateFirewallZone(ctx context.Context, site string, d *unifi.FirewallZone) (*unifi.FirewallZone, error)
	UpdateFirewallZone(ctx context.Context, site string, d *unifi.FirewallZone) (*unifi.FirewallZone, error)
	DeleteFirewallZone(ctx context.Context, site string, id string) error

	ListNetwork(ctx context.Context, site string) ([]unifi.Network, error)
	CreateNetwork(ctx context.Context, site string, d *unifi.Network) (*unifi.Network, error)
	UpdateNetwork(ctx context.Context, site string, d *unifi.Network) (*unifi.Network, error)
	DeleteNetwork(ctx context.Context, site string, id string) error

	ListPortProfile(ctx context.Context, site string) ([]unifi.PortProfile, error)
	CreatePortProfile(ctx context.Context, site string, d *unifi.PortProfile) (*unifi.PortProfile, error)
	UpdatePortProfile(ctx context.Context, site string, d *unifi.PortProfile) (*unifi.PortProfile, error)
	DeletePortProfile(ctx context.Context, site string, id string) error

	ListDevice(ctx context.Context, site string) ([]unifi.Device, error)

	Get(ctx context.Context, apiPath string, reqBody any, respBody any) error
	Post(ctx context.Context, apiPath string, reqBody any, respBody any) error
	Put(ctx context.Context, apiPath string, reqBody any, respBody any) error
	Delete(ctx context.Context, apiPath string, reqBody any, respBody any) error

	ListUserGroup(ctx context.Context, site string) ([]unifi.UserGroup, error)
	CreateUserGroup(ctx context.Context, site string, d *unifi.UserGroup) (*unifi.UserGroup, error)
	UpdateUserGroup(ctx context.Context, site string, d *unifi.UserGroup) (*unifi.UserGroup, error)
	DeleteUserGroup(ctx context.Context, site string, id string) error

	ListAPGroup(ctx context.Context, site string) ([]unifi.APGroup, error)
	CreateAPGroup(ctx context.Context, site string, d *unifi.APGroup) (*unifi.APGroup, error)
	UpdateAPGroup(ctx context.Context, site string, d *unifi.APGroup) (*unifi.APGroup, error)
	DeleteAPGroup(ctx context.Context, site string, id string) error

	ListRouting(ctx context.Context, site string) ([]unifi.Routing, error)
	CreateRouting(ctx context.Context, site string, d *unifi.Routing) (*unifi.Routing, error)
	UpdateRouting(ctx context.Context, site string, d *unifi.Routing) (*unifi.Routing, error)
	DeleteRouting(ctx context.Context, site string, id string) error

	ListUser(ctx context.Context, site string) ([]unifi.User, error)
	CreateUser(ctx context.Context, site string, d *unifi.User) (*unifi.User, error)
	UpdateUser(ctx context.Context, site string, d *unifi.User) (*unifi.User, error)
	DeleteUser(ctx context.Context, site string, id string) error

	ListDNSRecord(ctx context.Context, site string) ([]unifi.DNSRecord, error)
	CreateDNSRecord(ctx context.Context, site string, d *unifi.DNSRecord) (*unifi.DNSRecord, error)
	UpdateDNSRecord(ctx context.Context, site string, d *unifi.DNSRecord) (*unifi.DNSRecord, error)
	DeleteDNSRecord(ctx context.Context, site string, id string) error

	ListWLAN(ctx context.Context, site string) ([]unifi.WLAN, error)
	CreateWLAN(ctx context.Context, site string, d *unifi.WLAN) (*unifi.WLAN, error)
	UpdateWLAN(ctx context.Context, site string, d *unifi.WLAN) (*unifi.WLAN, error)
	DeleteWLAN(ctx context.Context, site string, id string) error

	ListPortForward(ctx context.Context, site string) ([]unifi.PortForward, error)
	CreatePortForward(ctx context.Context, site string, d *unifi.PortForward) (*unifi.PortForward, error)
	UpdatePortForward(ctx context.Context, site string, d *unifi.PortForward) (*unifi.PortForward, error)
	DeletePortForward(ctx context.Context, site string, id string) error

	ListFirewallZonePolicy(ctx context.Context, site string) ([]unifi.FirewallZonePolicy, error)
	CreateFirewallZonePolicy(ctx context.Context, site string, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error)
	UpdateFirewallZonePolicy(ctx context.Context, site string, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error)
	DeleteFirewallZonePolicy(ctx context.Context, site string, id string) error
	ReorderFirewallPolicies(ctx context.Context, site string, d *unifi.FirewallPolicyOrderUpdate) ([]unifi.FirewallZonePolicy, error)

	GetSettingMdns(ctx context.Context, site string) (*unifi.SettingMdns, error)
	UpdateSettingMdns(ctx context.Context, site string, d *unifi.SettingMdns) (*unifi.SettingMdns, error)

	GetSettingNtp(ctx context.Context, site string) (*unifi.SettingNtp, error)
	UpdateSettingNtp(ctx context.Context, site string, d *unifi.SettingNtp) (*unifi.SettingNtp, error)

	GetSettingGlobalSwitch(ctx context.Context, site string) (*unifi.SettingGlobalSwitch, error)
	UpdateSettingGlobalSwitch(ctx context.Context, site string, d *unifi.SettingGlobalSwitch) (*unifi.SettingGlobalSwitch, error)

	GetSettingMgmt(ctx context.Context, site string) (*unifi.SettingMgmt, error)
	UpdateSettingMgmt(ctx context.Context, site string, d *unifi.SettingMgmt) (*unifi.SettingMgmt, error)

	GetSettingRsyslogd(ctx context.Context, site string) (*unifi.SettingRsyslogd, error)
	UpdateSettingRsyslogd(ctx context.Context, site string, d *unifi.SettingRsyslogd) (*unifi.SettingRsyslogd, error)

	GetSettingIps(ctx context.Context, site string) (*unifi.SettingIps, error)
	UpdateSettingIps(ctx context.Context, site string, d *unifi.SettingIps) (*unifi.SettingIps, error)

	GetSettingCountry(ctx context.Context, site string) (*unifi.SettingCountry, error)
	UpdateSettingCountry(ctx context.Context, site string, d *unifi.SettingCountry) (*unifi.SettingCountry, error)
}
