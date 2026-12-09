// Package syncer reconciles desired UniFi configuration against a live controller.
package syncer

import (
	"context"

	"github.com/filipowm/go-unifi/v2/unifi"
)

// Client defines the UniFi controller operations required by Syncer.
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
}
