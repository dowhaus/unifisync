package syncer_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dowhaus/apprun"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/dowhaus/unifisync/internal/syncer"
	"github.com/filipowm/go-unifi/v2/unifi"
	"go.yaml.in/yaml/v4"
)

type mockClient struct {
	groups   []unifi.FirewallGroup
	zones    []unifi.FirewallZone
	networks []unifi.Network
	users    []unifi.User
	dns      []unifi.DNSRecord
	wlans    []unifi.WLAN
	forwards []unifi.PortForward
	policies []unifi.FirewallZonePolicy

	listGroupErr  error
	listZoneErr   error
	listNetErr    error
	listUserErr   error
	listDNSErr    error
	listWLANErr   error
	listFwdErr    error
	listPolicyErr error

	createErr error
	updateErr error
	deleteErr error

	failGroupListOnCall int
	groupListCalls      int
	failNetListOnCall   int
	netListCalls        int
}

func (m *mockClient) ListFirewallGroup(_ context.Context, _ string) ([]unifi.FirewallGroup, error) {
	m.groupListCalls++
	if m.failGroupListOnCall > 0 && m.groupListCalls == m.failGroupListOnCall {
		return nil, errors.New("group list failure")
	}
	return slices.Clone(m.groups), m.listGroupErr
}

func (m *mockClient) CreateFirewallGroup(_ context.Context, _ string, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "grp-" + cp.Name
	m.groups = append(m.groups, cp)
	return &cp, nil
}

func (m *mockClient) UpdateFirewallGroup(_ context.Context, _ string, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.groups {
		if m.groups[i].ID == d.ID {
			m.groups[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteFirewallGroup(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.groups = slices.DeleteFunc(m.groups, func(g unifi.FirewallGroup) bool { return g.ID == id })
	return nil
}

func (m *mockClient) ListFirewallZone(_ context.Context, _ string) ([]unifi.FirewallZone, error) {
	return slices.Clone(m.zones), m.listZoneErr
}

func (m *mockClient) CreateFirewallZone(_ context.Context, _ string, d *unifi.FirewallZone) (*unifi.FirewallZone, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "zone-" + cp.Name
	m.zones = append(m.zones, cp)
	return &cp, nil
}

func (m *mockClient) UpdateFirewallZone(_ context.Context, _ string, d *unifi.FirewallZone) (*unifi.FirewallZone, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.zones {
		if m.zones[i].ID == d.ID {
			m.zones[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteFirewallZone(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.zones = slices.DeleteFunc(m.zones, func(z unifi.FirewallZone) bool { return z.ID == id })
	return nil
}

func (m *mockClient) ListNetwork(_ context.Context, _ string) ([]unifi.Network, error) {
	m.netListCalls++
	if m.failNetListOnCall > 0 && m.netListCalls == m.failNetListOnCall {
		return nil, errors.New("network list failure")
	}
	return slices.Clone(m.networks), m.listNetErr
}

func (m *mockClient) CreateNetwork(_ context.Context, _ string, d *unifi.Network) (*unifi.Network, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "net-" + cp.Name
	m.networks = append(m.networks, cp)
	return &cp, nil
}

func (m *mockClient) UpdateNetwork(_ context.Context, _ string, d *unifi.Network) (*unifi.Network, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.networks {
		if m.networks[i].ID == d.ID {
			m.networks[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteNetwork(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.networks = slices.DeleteFunc(m.networks, func(n unifi.Network) bool { return n.ID == id })
	return nil
}

func (m *mockClient) ListUser(_ context.Context, _ string) ([]unifi.User, error) {
	return slices.Clone(m.users), m.listUserErr
}

func (m *mockClient) CreateUser(_ context.Context, _ string, d *unifi.User) (*unifi.User, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "user-" + cp.MAC
	m.users = append(m.users, cp)
	return &cp, nil
}

func (m *mockClient) UpdateUser(_ context.Context, _ string, d *unifi.User) (*unifi.User, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.users {
		if m.users[i].ID == d.ID {
			m.users[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteUser(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.users = slices.DeleteFunc(m.users, func(u unifi.User) bool { return u.ID == id })
	return nil
}

func (m *mockClient) ListDNSRecord(_ context.Context, _ string) ([]unifi.DNSRecord, error) {
	return slices.Clone(m.dns), m.listDNSErr
}

func (m *mockClient) CreateDNSRecord(_ context.Context, _ string, d *unifi.DNSRecord) (*unifi.DNSRecord, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "dns-" + cp.Key
	m.dns = append(m.dns, cp)
	return &cp, nil
}

func (m *mockClient) UpdateDNSRecord(_ context.Context, _ string, d *unifi.DNSRecord) (*unifi.DNSRecord, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.dns {
		if m.dns[i].ID == d.ID {
			m.dns[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteDNSRecord(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.dns = slices.DeleteFunc(m.dns, func(r unifi.DNSRecord) bool { return r.ID == id })
	return nil
}

func (m *mockClient) ListWLAN(_ context.Context, _ string) ([]unifi.WLAN, error) {
	return slices.Clone(m.wlans), m.listWLANErr
}

func (m *mockClient) CreateWLAN(_ context.Context, _ string, d *unifi.WLAN) (*unifi.WLAN, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "wlan-" + cp.Name
	m.wlans = append(m.wlans, cp)
	return &cp, nil
}

func (m *mockClient) UpdateWLAN(_ context.Context, _ string, d *unifi.WLAN) (*unifi.WLAN, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.wlans {
		if m.wlans[i].ID == d.ID {
			m.wlans[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteWLAN(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.wlans = slices.DeleteFunc(m.wlans, func(w unifi.WLAN) bool { return w.ID == id })
	return nil
}

func (m *mockClient) ListPortForward(_ context.Context, _ string) ([]unifi.PortForward, error) {
	return slices.Clone(m.forwards), m.listFwdErr
}

func (m *mockClient) CreatePortForward(_ context.Context, _ string, d *unifi.PortForward) (*unifi.PortForward, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "pf-" + cp.Name
	m.forwards = append(m.forwards, cp)
	return &cp, nil
}

func (m *mockClient) UpdatePortForward(_ context.Context, _ string, d *unifi.PortForward) (*unifi.PortForward, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.forwards {
		if m.forwards[i].ID == d.ID {
			m.forwards[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeletePortForward(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.forwards = slices.DeleteFunc(m.forwards, func(p unifi.PortForward) bool { return p.ID == id })
	return nil
}

func (m *mockClient) ListFirewallZonePolicy(_ context.Context, _ string) ([]unifi.FirewallZonePolicy, error) {
	return slices.Clone(m.policies), m.listPolicyErr
}

func (m *mockClient) CreateFirewallZonePolicy(_ context.Context, _ string, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "pol-" + cp.Name
	m.policies = append(m.policies, cp)
	return &cp, nil
}

func (m *mockClient) UpdateFirewallZonePolicy(_ context.Context, _ string, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.policies {
		if m.policies[i].ID == d.ID {
			m.policies[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteFirewallZonePolicy(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.policies = slices.DeleteFunc(m.policies, func(p unifi.FirewallZonePolicy) bool { return p.ID == id })
	return nil
}

func richMockController() *mockClient {
	return &mockClient{
		groups: []unifi.FirewallGroup{
			{ID: "grp-1", Name: "Servers", GroupType: "address-group", GroupMembers: []string{"192.168.70.5"}},
			{ID: "grp-2", Name: "WebPorts", GroupType: "port-group", GroupMembers: []string{"443"}},
			{ID: "grp-sys", Name: "Builtin", NoDelete: true},
		},
		zones: []unifi.FirewallZone{
			{ID: "zone-int", Name: "Internal", NoDelete: true, NetworkIDs: []string{"net-1"}},
			{ID: "zone-ext", Name: "External", NoDelete: true},
			{ID: "zone-custom", Name: "Lab", NetworkIDs: []string{"net-missing-name"}},
		},
		networks: []unifi.Network{
			{ID: "net-def", Name: "Default", NoDelete: true},
			{
				ID:                    "net-1",
				Name:                  "Servers",
				Purpose:               "corporate",
				Enabled:               true,
				IPSubnet:              "192.168.70.1/24",
				VLANEnabled:           true,
				VLAN:                  70,
				DomainName:            "dowhaus.com",
				NetworkGroup:          "LAN",
				DHCPDEnabled:          true,
				DHCPDStart:            "192.168.70.100",
				DHCPDStop:             "192.168.70.200",
				DHCPDLeaseTime:        86400,
				DHCPDDNSEnabled:       true,
				DHCPDDNS1:             "192.168.70.5",
				InternetAccessEnabled: true,
				MdnsEnabled:           true,
				IGMPSnooping:          true,
				FirewallZoneID:        "zone-int",
			},
		},
		users: []unifi.User{
			{ID: "u-hid", MAC: "00:11:22:33:44:00", Hidden: true},
			{ID: "u-guest", MAC: "00:11:22:33:44:55"}, // Ephemeral, skipped unless --all-clients
			{
				ID:                            "u-mini",
				MAC:                           "AA:BB:CC:DD:EE:01",
				Name:                          "mini-server",
				Note:                          "homelab",
				UseFixedIP:                    true,
				FixedIP:                       "192.168.70.5",
				NetworkID:                     "net-1",
				LocalDNSRecordEnabled:         true,
				LocalDNSRecord:                "mini-server.dowhaus.com",
				VirtualNetworkOverrideEnabled: true,
				VirtualNetworkOverrideID:      "net-dangling",
				FixedApEnabled:                true,
				FixedApMAC:                    "11:22:33:44:55:66",
				Blocked:                       false,
			},
		},
		dns: []unifi.DNSRecord{
			{ID: "dns-1", Key: "nas.dowhaus.com", RecordType: "A", Value: "192.168.70.20", Enabled: true, Ttl: 300, Port: 80, Priority: 1, Weight: 1},
			{ID: "dns-2", Key: "zero.dowhaus.com", RecordType: "A", Value: "192.168.70.21", Enabled: false},
		},
		wlans: []unifi.WLAN{
			{
				ID:                      "w-1",
				Name:                    "Main",
				Enabled:                 true,
				NetworkID:               "net-1",
				Security:                "wpapsk",
				WPAMode:                 "wpa2",
				WPAEnc:                  "ccmp",
				WPA3Support:             true,
				WPA3Transition:          true,
				PMFMode:                 "optional",
				XPassphrase:             "super-secret-wifi",
				HideSSID:                true,
				IsGuest:                 true,
				L2Isolation:             true,
				BssTransition:           true,
				FastRoamingEnabled:      true,
				UapsdEnabled:            true,
				MulticastEnhanceEnabled: true,
				ProxyArp:                true,
				WLANBands:               []string{"5g", "2g"},
				MACFilterEnabled:        true,
				MACFilterPolicy:         "allow",
				MACFilterList:           []string{"aa:bb:cc:dd:ee:01"},
				MdnsProxyMode:           "auto",
			},
		},
		forwards: []unifi.PortForward{
			{
				ID:                 "pf-1",
				Name:               "HTTPS",
				Enabled:            true,
				PfwdInterface:      "wan",
				Proto:              "tcp",
				DstPort:            "443",
				Fwd:                "192.168.70.5",
				FwdPort:            "443",
				Src:                "any",
				SrcLimitingEnabled: true,
				SrcLimitingType:    "firewall_group",
				SrcFirewallGroupID: "grp-1",
				Log:                true,
			},
		},
		policies: []unifi.FirewallZonePolicy{
			{ID: "pol-pre", Name: "Default Allow", Predefined: true},
			{
				ID:                  "pol-1",
				Name:                "Allow Servers",
				Enabled:             true,
				Action:              "ALLOW",
				IPVersion:           "IPV4",
				Protocol:            "tcp",
				ConnectionStateType: "CUSTOM",
				ConnectionStates:    []string{"NEW", "ESTABLISHED"},
				CreateAllowRespond:  true,
				Logging:             true,
				Index:               100,
				Description:         "allow web",
				Source: unifi.FirewallZonePolicySource{
					ZoneID:                "zone-int",
					MatchingTarget:        "NETWORK",
					MatchingTargetType:    "SPECIFIC",
					NetworkIDs:            []string{"net-1"},
					IPs:                   []string{"192.168.70.5"},
					IPGroupID:             "grp-1",
					Port:                  "443",
					PortGroupID:           "grp-2",
					PortMatchingType:      "SPECIFIC",
					MACs:                  []string{"aa:bb:cc:dd:ee:01"},
					MatchOppositeNetworks: true,
					MatchOppositeIPs:      true,
					MatchOppositePorts:    true,
				},
				Destination: unifi.FirewallZonePolicyDestination{
					ZoneID:                "zone-ext",
					MatchingTarget:        "ANY",
					MatchingTargetType:    "ANY",
					PortMatchingType:      "ANY",
					MatchOppositeNetworks: true,
					MatchOppositeIPs:      true,
					MatchOppositePorts:    true,
				},
			},
		},
	}
}

func TestNewErrors(t *testing.T) {
	t.Parallel()
	if _, err := syncer.New(nil, &config.Config{}); err == nil {
		t.Fatal("expected nil client error")
	}
	if _, err := syncer.New(&mockClient{}, nil); err == nil {
		t.Fatal("expected nil config error")
	}
}

func runSummary(t *testing.T) *apprun.Summary {
	t.Helper()
	var sum *apprun.Summary
	app := apprun.NewCLI(func(c *apprun.Cmd) func() error {
		sum = c.AddSummary("unifisync")
		return func() error { return nil }
	}, "unifisync", "")
	_ = app.RunArgs(t.Context(), nil)
	return sum
}

func TestEmptyConfigDriftRoundTrip(t *testing.T) {
	t.Parallel()

	mc := richMockController()
	var out bytes.Buffer
	sum := runSummary(t)

	s, err := syncer.New(
		mc,
		&config.Config{URL: "https://unifi.local", Site: "default"},
		syncer.WithDiff(true),
		syncer.WithStrict(true),
		syncer.WithOutput(&out),
		syncer.WithSummary(sum),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Run(t.Context())
	if err == nil || !strings.Contains(err.Error(), "drift detected") {
		t.Fatalf("expected strict drift error, got %v", err)
	}
	snap := sum.Snapshot()
	if snap.Counters["unmanaged"] != 11 {
		t.Fatalf("expected 11 unmanaged items, got %+v", snap.Counters)
	}
	yamlText := out.String()
	if strings.Contains(yamlText, "super-secret-wifi") {
		t.Fatal("drift YAML leaked plaintext wifi passphrase")
	}
	if !strings.Contains(yamlText, "$WIFI_PASSWORD_MAIN") {
		t.Fatalf("expected passphrase placeholder in YAML, got:\n%s", yamlText)
	}

	// Also verify WithAllClients includes ephemeral dynamic clients.
	allSum := runSummary(t)
	sAll, _ := syncer.New(mc, &config.Config{URL: "https://unifi.local", Site: "default"}, syncer.WithAllClients(true), syncer.WithSummary(allSum))
	if err := sAll.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if allSum.Snapshot().Counters["unmanaged"] <= snap.Counters["unmanaged"] {
		t.Fatalf("expected WithAllClients to include extra client, got %+v", allSum.Snapshot().Counters)
	}

	// Parse emitted YAML block directly into config and run again with zero drift.
	_, rawYAML, ok := strings.Cut(yamlText, "# Unmanaged live resources (copy into config.yaml to adopt):\n")
	if !ok {
		t.Fatalf("missing YAML header in:\n%s", yamlText)
	}
	var adopted config.Config
	if err := yaml.Unmarshal([]byte(rawYAML), &adopted); err != nil {
		t.Fatalf("unmarshal emitted YAML: %v\n%s", err, rawYAML)
	}
	// Resolve missing network ID on custom zone and dangling override ID before re-check.
	for i := range adopted.FirewallZones {
		if adopted.FirewallZones[i].Name == "Lab" {
			adopted.FirewallZones[i].Networks = []string{}
			mc.zones[2].NetworkIDs = []string{}
		}
	}
	for i := range adopted.Clients {
		if adopted.Clients[i].MAC == "aa:bb:cc:dd:ee:01" {
			adopted.Clients[i].VirtualNetworkOverride = nil
			mc.users[2].VirtualNetworkOverrideID = ""
		}
	}

	var out2 bytes.Buffer
	s2, err := syncer.New(
		mc,
		&adopted,
		syncer.WithOutput(&out2),
		syncer.WithSecretResolver(func(v string) (string, error) {
			if v == "$WIFI_PASSWORD_MAIN" {
				return "super-secret-wifi", nil
			}
			return v, nil
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Run(t.Context()); err != nil {
		t.Fatalf("expected zero drift after adopting YAML, got %v", err)
	}
	if out2.Len() != 0 {
		t.Fatalf("expected zero diff output after adoption, got:\n%s", out2.String())
	}
}

func TestCreateUpdatePruneLifecycle(t *testing.T) {
	t.Parallel()

	mc := &mockClient{
		zones: []unifi.FirewallZone{
			{ID: "zone-int", Name: "Internal", NoDelete: true, NetworkIDs: []string{}},
		},
		groups: []unifi.FirewallGroup{
			{ID: "grp-stale", Name: "StaleGroup", GroupType: "address-group", GroupMembers: []string{"1.1.1.1"}},
		},
	}

	bTrue := true
	bFalse := false
	vlan := 80
	lease := 3600
	ttl := 600
	idx := 200
	sPtr := func(v string) *string { return &v }

	cfg := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		FirewallGroups: []config.FirewallGroup{
			{Name: "AppHosts", GroupType: "address-group", Members: []string{"192.168.80.10"}},
		},
		FirewallZones: []config.FirewallZone{
			{Name: "IoTZone", Networks: []string{}},
		},
		Networks: []config.Network{
			{
				Name:                  "IoT",
				Purpose:               "corporate",
				Enabled:               &bTrue,
				Subnet:                "192.168.80.1/24",
				VLANEnabled:           &bTrue,
				VLAN:                  &vlan,
				DomainName:            sPtr("iot.dowhaus.com"),
				NetworkGroup:          "LAN",
				DHCPEnabled:           &bTrue,
				DHCPStart:             sPtr("192.168.80.50"),
				DHCPStop:              sPtr("192.168.80.150"),
				DHCPLeaseTime:         &lease,
				DHCPDNSEnabled:        &bTrue,
				DHCPDNS:               []string{"192.168.70.5"},
				InternetAccessEnabled: &bTrue,
				MDNSEnabled:           &bFalse,
				IGMPSnooping:          &bTrue,
				FirewallZone:          sPtr("IoTZone"),
			},
		},
		Clients: []config.Client{
			{
				MAC:                          "aa:bb:cc:dd:ee:99",
				Name:                         sPtr("KitchenTablet"),
				Note:                         sPtr("wall"),
				UseFixedIP:                   &bTrue,
				FixedIP:                      sPtr("192.168.80.146"),
				Network:                      sPtr("IoT"),
				LocalDNSRecordEnabled:        &bTrue,
				LocalDNSRecord:               sPtr("kitchen.dowhaus.com"),
				VirtualNetworkOverrideEnable: &bTrue,
				VirtualNetworkOverride:       sPtr("IoT"),
				FixedAPEnabled:               &bTrue,
				FixedAPMAC:                   sPtr("AA:BB:CC:11:22:33"),
			},
		},
		DNSRecords: []config.DNSRecord{
			{Key: "mqtt.dowhaus.com", RecordType: "A", Value: "192.168.70.28", TTL: &ttl},
		},
		WLANs: []config.WLAN{
			{
				Name:       "IoT-WiFi",
				Network:    sPtr("IoT"),
				Security:   "wpapsk",
				Passphrase: sPtr("$WIFI_PASS"),
			},
		},
		PortForwards: []config.PortForward{
			{
				Name:               "VPN",
				Interface:          "wan",
				Proto:              "udp",
				DstPort:            "51820",
				Fwd:                "192.168.70.5",
				FwdPort:            "51820",
				SrcLimitingEnabled: &bTrue,
				SrcLimitingType:    "firewall_group",
				SrcFirewallGroup:   sPtr("AppHosts"),
			},
		},
		FirewallPolicies: []config.FirewallPolicy{
			{
				Name:      "IoT Allow",
				Action:    "ALLOW",
				IPVersion: "IPV4",
				Protocol:  "all",
				Index:     &idx,
				Source: config.FirewallEndpoint{
					Zone:     "IoTZone",
					Networks: []string{"IoT"},
					IPGroup:  sPtr("AppHosts"),
				},
				Destination: config.FirewallEndpoint{
					Zone: "Internal",
				},
			},
		},
	}

	var out bytes.Buffer
	s, err := syncer.New(
		mc,
		cfg,
		syncer.WithUpdate(true),
		syncer.WithPrune(true),
		syncer.WithAllClients(true),
		syncer.WithOutput(&out),
		syncer.WithSecretResolver(func(string) (string, error) { return "iot-pass", nil }),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("create/prune run failed: %v", err)
	}
	if len(mc.groups) != 1 || mc.groups[0].Name != "AppHosts" {
		t.Fatalf("expected stale group pruned and AppHosts created, got %+v", mc.groups)
	}
	if len(mc.networks) != 1 || len(mc.users) != 1 || len(mc.dns) != 1 || len(mc.wlans) != 1 || len(mc.forwards) != 1 || len(mc.policies) != 1 {
		t.Fatal("expected all 8 resource types created in one run")
	}

	// Mutate config fields and verify in-place updates & secret diff redaction.
	cfg.FirewallGroups[0].Members = []string{"192.168.80.11"}
	cfg.FirewallZones[0].Networks = []string{"IoT"}
	cfg.Networks[0].DHCPDNS = []string{"1.1.1.1"}
	cfg.Clients[0].FixedIP = sPtr("192.168.80.147")
	cfg.Clients[0].Network = sPtr("")
	cfg.DNSRecords[0].Value = "192.168.70.29"
	cfg.PortForwards[0].DstPort = "51821"
	cfg.FirewallPolicies[0].Description = sPtr("updated desc")
	cfg.WLANs[0].HideSSID = &bTrue
	cfg.WLANs[0].Passphrase = sPtr("plain-literal")
	out.Reset()

	sUpdate, err := syncer.New(
		mc,
		cfg,
		syncer.WithUpdate(true),
		syncer.WithDiff(true),
		syncer.WithOutput(&out),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sUpdate.Run(t.Context()); err != nil {
		t.Fatalf("update run failed: %v", err)
	}
	diffStr := out.String()
	if strings.Contains(diffStr, "iot-pass") || strings.Contains(diffStr, "rotated-pass") {
		t.Fatalf("diff leaked passphrase:\n%s", diffStr)
	}
	if !strings.Contains(diffStr, "[redacted] -> [redacted]") || !strings.Contains(diffStr, "192.168.80.147") {
		t.Fatalf("expected redacted secret diff and fixed_ip diff, got:\n%s", diffStr)
	}

	// Delete paths for remaining resource types via empty config + prune.
	sDel, err := syncer.New(mc, &config.Config{URL: "https://u", Site: "default"}, syncer.WithUpdate(true), syncer.WithPrune(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := sDel.Run(t.Context()); err != nil {
		t.Fatalf("prune delete run failed: %v", err)
	}
	if len(mc.networks) != 0 || len(mc.users) != 0 || len(mc.dns) != 0 || len(mc.wlans) != 0 || len(mc.forwards) != 0 || len(mc.policies) != 0 {
		t.Fatal("expected all user-created resources deleted on prune")
	}
}

func TestSyncerErrorPaths(t *testing.T) {
	t.Parallel()

	sPtr := func(v string) *string { return &v }
	runWith := func(mc *mockClient, cfg *config.Config, opts ...syncer.Option) error {
		s, err := syncer.New(mc, cfg, opts...)
		if err != nil {
			return err
		}
		return s.Run(t.Context())
	}

	// List errors (loadState + phase 2 list errors).
	listErrCases := []struct {
		name  string
		setup func(*mockClient)
	}{
		{"load group", func(m *mockClient) { m.listGroupErr = errors.New("boom") }},
		{"load zone", func(m *mockClient) { m.listZoneErr = errors.New("boom") }},
		{"load net", func(m *mockClient) { m.listNetErr = errors.New("boom") }},
		{"phase1 reload group", func(m *mockClient) { m.failGroupListOnCall = 3 }},
		{"phase2 reload net", func(m *mockClient) { m.failNetListOnCall = 4 }},
		{"list client", func(m *mockClient) { m.listUserErr = errors.New("boom") }},
		{"list dns", func(m *mockClient) { m.listDNSErr = errors.New("boom") }},
		{"list wlan", func(m *mockClient) { m.listWLANErr = errors.New("boom") }},
		{"list forward", func(m *mockClient) { m.listFwdErr = errors.New("boom") }},
		{"list policy", func(m *mockClient) { m.listPolicyErr = errors.New("boom") }},
	}
	for _, tc := range listErrCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mc := &mockClient{}
			tc.setup(mc)
			if err := runWith(mc, &config.Config{URL: "https://u", Site: "default"}, syncer.WithUpdate(true)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Resolution errors across resources (buildNew & apply).
	resCases := []struct {
		name string
		mc   *mockClient
		cfg  config.Config
	}{
		{"new zone unknown net", &mockClient{}, config.Config{FirewallZones: []config.FirewallZone{{Name: "z", Networks: []string{"missing"}}}}},
		{"upd zone unknown net", &mockClient{zones: []unifi.FirewallZone{{ID: "z1", Name: "z"}}}, config.Config{FirewallZones: []config.FirewallZone{{Name: "z", Networks: []string{"missing"}}}}},
		{"new net unknown zone", &mockClient{}, config.Config{Networks: []config.Network{{Name: "n", FirewallZone: sPtr("missing")}}}},
		{"new client unknown net", &mockClient{}, config.Config{Clients: []config.Client{{MAC: "aa:bb:cc:dd:ee:01", Network: sPtr("missing")}}}},
		{"upd client unknown override", &mockClient{users: []unifi.User{{ID: "u1", MAC: "aa:bb:cc:dd:ee:01"}}}, config.Config{Clients: []config.Client{{MAC: "aa:bb:cc:dd:ee:01", VirtualNetworkOverride: sPtr("missing")}}}},
		{"new wlan unknown net", &mockClient{}, config.Config{WLANs: []config.WLAN{{Name: "w", Network: sPtr("missing")}}}},
		{"new wlan missing secret", &mockClient{}, config.Config{WLANs: []config.WLAN{{Name: "w", Passphrase: sPtr("$MISSING")}}}},
		{"new fwd unknown group", &mockClient{}, config.Config{PortForwards: []config.PortForward{{Name: "p", SrcFirewallGroup: sPtr("missing")}}}},
		{"new policy unknown zone", &mockClient{}, config.Config{FirewallPolicies: []config.FirewallPolicy{{Name: "pol", Source: config.FirewallEndpoint{Zone: "missing"}}}}},
		{"new policy unknown ip group", &mockClient{}, config.Config{FirewallPolicies: []config.FirewallPolicy{{Name: "pol", Source: config.FirewallEndpoint{IPGroup: sPtr("missing")}}}}},
		{"new policy unknown port group", &mockClient{}, config.Config{FirewallPolicies: []config.FirewallPolicy{{Name: "pol", Destination: config.FirewallEndpoint{PortGroup: sPtr("missing")}}}}},
		{"upd policy unknown net", &mockClient{policies: []unifi.FirewallZonePolicy{{ID: "p1", Name: "pol"}}}, config.Config{FirewallPolicies: []config.FirewallPolicy{{Name: "pol", Destination: config.FirewallEndpoint{Networks: []string{"missing"}}}}}},
	}
	for _, tc := range resCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := tc.cfg
			cfg.URL = "https://u"
			cfg.Site = "default"
			err := runWith(tc.mc, &cfg, syncer.WithSecretResolver(func(string) (string, error) { return "", errors.New("missing secret") }))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Create/Update/Delete errors propagate.
	if err := runWith(&mockClient{createErr: errors.New("c")}, &config.Config{
		URL: "https://u", Site: "default", FirewallGroups: []config.FirewallGroup{{Name: "g", GroupType: "address-group"}},
	}, syncer.WithUpdate(true)); err == nil {
		t.Fatal("expected create error")
	}
	if err := runWith(&mockClient{updateErr: errors.New("u"), groups: []unifi.FirewallGroup{{ID: "1", Name: "g", GroupType: "port-group"}}}, &config.Config{
		URL: "https://u", Site: "default", FirewallGroups: []config.FirewallGroup{{Name: "g", GroupType: "address-group"}},
	}, syncer.WithUpdate(true)); err == nil {
		t.Fatal("expected update error")
	}
	if err := runWith(&mockClient{deleteErr: errors.New("d"), groups: []unifi.FirewallGroup{{ID: "1", Name: "g"}}}, &config.Config{
		URL: "https://u", Site: "default",
	}, syncer.WithUpdate(true), syncer.WithPrune(true)); err == nil {
		t.Fatal("expected delete error")
	}

	// Strict error on failed phase updates & yaml error guard check (already 0 err normally).
	if err := runWith(&mockClient{createErr: errors.New("c")}, &config.Config{
		URL: "https://u", Site: "default", Clients: []config.Client{{MAC: "aa:bb:cc:dd:ee:01"}},
	}, syncer.WithUpdate(true)); err == nil {
		t.Fatal("expected phase2 create error")
	}
}
