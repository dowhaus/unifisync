package syncer

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/dowhaus/unifisync/internal/config"
	"github.com/filipowm/go-unifi/v2/unifi"
)

func (s *Syncer) firewallGroupSpec(_ *controllerState) resourceSpec[config.FirewallGroup, unifi.FirewallGroup] {
	return resourceSpec[config.FirewallGroup, unifi.FirewallGroup]{
		kind: "firewall_group",
		list: func(ctx context.Context) ([]unifi.FirewallGroup, error) {
			return s.client.ListFirewallGroup(ctx, s.cfg.Site)
		},
		keyCfg:    func(c config.FirewallGroup) string { return c.Name },
		keyLive:   func(l unifi.FirewallGroup) string { return l.Name },
		isSystem:  func(l unifi.FirewallGroup) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.FirewallGroup) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.FirewallGroup) string { return l.ID },
		create: func(ctx context.Context, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error) {
			return s.client.CreateFirewallGroup(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.FirewallGroup) (*unifi.FirewallGroup, error) {
			return s.client.UpdateFirewallGroup(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteFirewallGroup(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.FirewallGroup) {
			dst.FirewallGroups = append(dst.FirewallGroups, config.FirewallGroup{
				Name:      l.Name,
				GroupType: l.GroupType,
				Members:   config.SortedUnique(l.GroupMembers),
			})
		},
		buildNew: func(c config.FirewallGroup) (*unifi.FirewallGroup, error) {
			return &unifi.FirewallGroup{
				Name:         c.Name,
				GroupType:    c.GroupType,
				GroupMembers: config.SortedUnique(c.Members),
			}, nil
		},
		apply: func(c config.FirewallGroup, l *unifi.FirewallGroup) ([]string, error) {
			var diffs []string
			diffRequiredString(&diffs, "group_type", c.GroupType, &l.GroupType)
			diffStringSlice(&diffs, "members", c.Members, &l.GroupMembers)
			return diffs, nil
		},
	}
}

func (s *Syncer) firewallZoneSpec(st *controllerState) resourceSpec[config.FirewallZone, unifi.FirewallZone] {
	return resourceSpec[config.FirewallZone, unifi.FirewallZone]{
		kind: "firewall_zone",
		list: func(ctx context.Context) ([]unifi.FirewallZone, error) {
			return s.client.ListFirewallZone(ctx, s.cfg.Site)
		},
		keyCfg:    func(c config.FirewallZone) string { return c.Name },
		keyLive:   func(l unifi.FirewallZone) string { return l.Name },
		isSystem:  func(l unifi.FirewallZone) bool { return l.Hidden || (l.NoDelete && len(l.NetworkIDs) == 0) },
		canDelete: func(l unifi.FirewallZone) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.FirewallZone) string { return l.ID },
		create: func(ctx context.Context, d *unifi.FirewallZone) (*unifi.FirewallZone, error) {
			return s.client.CreateFirewallZone(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.FirewallZone) (*unifi.FirewallZone, error) {
			return s.client.UpdateFirewallZone(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteFirewallZone(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.FirewallZone) {
			dst.FirewallZones = append(dst.FirewallZones, config.FirewallZone{
				Name:     l.Name,
				Networks: namesForIDs(l.NetworkIDs, st.netNameByID),
			})
		},
		buildNew: func(c config.FirewallZone) (*unifi.FirewallZone, error) {
			ids, err := resolveNetworkIDs(c.Networks, st.netIDByName)
			if err != nil {
				return nil, err
			}
			return &unifi.FirewallZone{Name: c.Name, NetworkIDs: ids}, nil
		},
		apply: func(c config.FirewallZone, l *unifi.FirewallZone) ([]string, error) {
			var diffs []string
			if c.Networks != nil {
				ids, err := resolveNetworkIDs(c.Networks, st.netIDByName)
				if err != nil {
					return nil, err
				}
				diffStringSlice(&diffs, "networks", ids, &l.NetworkIDs)
			}
			return diffs, nil
		},
	}
}

func (s *Syncer) networkSpec(st *controllerState) resourceSpec[config.Network, unifi.Network] {
	return resourceSpec[config.Network, unifi.Network]{
		kind:      "network",
		list:      func(ctx context.Context) ([]unifi.Network, error) { return s.client.ListNetwork(ctx, s.cfg.Site) },
		keyCfg:    func(c config.Network) string { return c.Name },
		keyLive:   func(l unifi.Network) string { return l.Name },
		isSystem:  func(l unifi.Network) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.Network) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.Network) string { return l.ID },
		create: func(ctx context.Context, d *unifi.Network) (*unifi.Network, error) {
			return s.client.CreateNetwork(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.Network) (*unifi.Network, error) {
			return s.client.UpdateNetwork(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteNetwork(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.Network) {
			dst.Networks = append(dst.Networks, config.Network{
				Name:                  l.Name,
				Purpose:               l.Purpose,
				Enabled:               new(l.Enabled),
				Subnet:                l.IPSubnet,
				VLANEnabled:           new(l.VLANEnabled),
				VLAN:                  intPtrIfNonZero(l.VLAN),
				DomainName:            strPtrIfNonEmpty(l.DomainName),
				NetworkGroup:          l.NetworkGroup,
				DHCPEnabled:           new(l.DHCPDEnabled),
				DHCPStart:             strPtrIfNonEmpty(l.DHCPDStart),
				DHCPStop:              strPtrIfNonEmpty(l.DHCPDStop),
				DHCPLeaseTime:         intPtrIfNonZero(l.DHCPDLeaseTime),
				DHCPDNSEnabled:        new(l.DHCPDDNSEnabled),
				DHCPDNS:               compactNonEmpty(l.DHCPDDNS1, l.DHCPDDNS2, l.DHCPDDNS3, l.DHCPDDNS4),
				InternetAccessEnabled: new(l.InternetAccessEnabled),
				MDNSEnabled:           new(l.MdnsEnabled),
				IGMPSnooping:          new(l.IGMPSnooping),
				FirewallZone:          strPtrName(l.FirewallZoneID, st.zoneNameByID),
				UserGroup:             strPtrName(l.UserGroupID, st.userGroupNameByID),
			})
		},
		buildNew: func(c config.Network) (*unifi.Network, error) {
			n := unifi.Network{Name: c.Name, Enabled: true}
			if _, err := applyNetworkConfig(c, &n, st); err != nil {
				return nil, err
			}
			return &n, nil
		},
		apply: func(c config.Network, l *unifi.Network) ([]string, error) {
			return applyNetworkConfig(c, l, st)
		},
	}
}

func applyNetworkConfig(c config.Network, l *unifi.Network, st *controllerState) ([]string, error) {
	var diffs []string
	diffRequiredString(&diffs, "purpose", c.Purpose, &l.Purpose)
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "subnet", c.Subnet, &l.IPSubnet)
	diffPtr(&diffs, "vlan_enabled", c.VLANEnabled, &l.VLANEnabled, false)
	diffPtr(&diffs, "vlan", c.VLAN, &l.VLAN, false)
	diffPtr(&diffs, "domain_name", c.DomainName, &l.DomainName, false)
	diffRequiredString(&diffs, "network_group", c.NetworkGroup, &l.NetworkGroup)
	diffPtr(&diffs, "dhcp_enabled", c.DHCPEnabled, &l.DHCPDEnabled, false)
	diffPtr(&diffs, "dhcp_start", c.DHCPStart, &l.DHCPDStart, false)
	diffPtr(&diffs, "dhcp_stop", c.DHCPStop, &l.DHCPDStop, false)
	diffPtr(&diffs, "dhcp_lease_time", c.DHCPLeaseTime, &l.DHCPDLeaseTime, false)
	diffPtr(&diffs, "dhcp_dns_enabled", c.DHCPDNSEnabled, &l.DHCPDDNSEnabled, false)
	if c.DHCPDNS != nil {
		have := compactNonEmpty(l.DHCPDDNS1, l.DHCPDDNS2, l.DHCPDDNS3, l.DHCPDDNS4)
		want := make([]string, len(c.DHCPDNS))
		copy(want, c.DHCPDNS)
		diffStringSliceExact(&diffs, "dhcp_dns", want, &have)
		padded := make([]string, 4)
		copy(padded, have)
		l.DHCPDDNS1, l.DHCPDDNS2, l.DHCPDDNS3, l.DHCPDDNS4 = padded[0], padded[1], padded[2], padded[3]
	}
	diffPtr(&diffs, "internet_access_enabled", c.InternetAccessEnabled, &l.InternetAccessEnabled, false)
	diffPtr(&diffs, "mdns_enabled", c.MDNSEnabled, &l.MdnsEnabled, false)
	diffPtr(&diffs, "igmp_snooping", c.IGMPSnooping, &l.IGMPSnooping, false)
	if c.FirewallZone != nil {
		zoneID, err := resolveID("firewall_zone", *c.FirewallZone, st.zoneIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "firewall_zone", &zoneID, &l.FirewallZoneID, false)
	}
	if c.UserGroup != nil {
		ugID, err := resolveID("user_group", *c.UserGroup, st.userGroupIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "user_group", &ugID, &l.UserGroupID, false)
	}
	return diffs, nil
}

func (s *Syncer) clientSpec(st *controllerState) resourceSpec[config.Client, unifi.User] {
	return resourceSpec[config.Client, unifi.User]{
		kind:    "client",
		list:    func(ctx context.Context) ([]unifi.User, error) { return s.client.ListUser(ctx, s.cfg.Site) },
		keyCfg:  func(c config.Client) string { return c.MAC },
		keyLive: func(l unifi.User) string { return strings.ToLower(l.MAC) },
		isSystem: func(l unifi.User) bool {
			if l.Hidden || l.NoDelete {
				return true
			}
			if s.allClients {
				return false
			}
			return !l.UseFixedIP && l.Name == "" && l.Note == "" &&
				!l.LocalDNSRecordEnabled && !l.VirtualNetworkOverrideEnabled &&
				!l.FixedApEnabled && !l.Blocked
		},
		canDelete: func(l unifi.User) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.User) string { return l.ID },
		create: func(ctx context.Context, d *unifi.User) (*unifi.User, error) {
			return s.client.CreateUser(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.User) (*unifi.User, error) {
			return s.client.UpdateUser(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteUser(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.User) {
			dst.Clients = append(dst.Clients, config.Client{
				MAC:                          strings.ToLower(l.MAC),
				Name:                         strPtrIfNonEmpty(l.Name),
				Note:                         strPtrIfNonEmpty(l.Note),
				Blocked:                      boolPtrIfTrue(l.Blocked),
				UseFixedIP:                   boolPtrIfTrue(l.UseFixedIP),
				FixedIP:                      strPtrIfNonEmpty(l.FixedIP),
				Network:                      strPtrName(l.NetworkID, st.netNameByID),
				LocalDNSRecordEnabled:        boolPtrIfTrue(l.LocalDNSRecordEnabled),
				LocalDNSRecord:               strPtrIfNonEmpty(l.LocalDNSRecord),
				VirtualNetworkOverrideEnable: boolPtrIfTrue(l.VirtualNetworkOverrideEnabled),
				VirtualNetworkOverride:       strPtrName(l.VirtualNetworkOverrideID, st.netNameByID),
				FixedAPEnabled:               boolPtrIfTrue(l.FixedApEnabled),
				FixedAPMAC:                   strPtrIfNonEmpty(strings.ToLower(l.FixedApMAC)),
				UserGroup:                    strPtrName(l.UserGroupID, st.userGroupNameByID),
			})
		},
		buildNew: func(c config.Client) (*unifi.User, error) {
			u := unifi.User{MAC: c.MAC}
			if _, err := applyClientConfig(c, &u, st); err != nil {
				return nil, err
			}
			return &u, nil
		},
		apply: func(c config.Client, l *unifi.User) ([]string, error) {
			return applyClientConfig(c, l, st)
		},
	}
}

func applyClientConfig(c config.Client, l *unifi.User, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "name", c.Name, &l.Name, false)
	diffPtr(&diffs, "note", c.Note, &l.Note, false)
	diffPtr(&diffs, "blocked", c.Blocked, &l.Blocked, false)
	diffPtr(&diffs, "use_fixed_ip", c.UseFixedIP, &l.UseFixedIP, false)
	diffPtr(&diffs, "fixed_ip", c.FixedIP, &l.FixedIP, false)
	if c.Network != nil {
		id, err := resolveID("network", *c.Network, st.netIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "network", &id, &l.NetworkID, false)
	}
	diffPtr(&diffs, "local_dns_record_enabled", c.LocalDNSRecordEnabled, &l.LocalDNSRecordEnabled, false)
	diffPtr(&diffs, "local_dns_record", c.LocalDNSRecord, &l.LocalDNSRecord, false)
	diffPtr(&diffs, "virtual_network_override_enabled", c.VirtualNetworkOverrideEnable, &l.VirtualNetworkOverrideEnabled, false)
	if c.VirtualNetworkOverride != nil {
		id, err := resolveID("network", *c.VirtualNetworkOverride, st.netIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "virtual_network_override", &id, &l.VirtualNetworkOverrideID, false)
	}
	diffPtr(&diffs, "fixed_ap_enabled", c.FixedAPEnabled, &l.FixedApEnabled, false)
	if c.FixedAPMAC != nil {
		norm := strings.ToLower(strings.TrimSpace(*c.FixedAPMAC))
		diffPtr(&diffs, "fixed_ap_mac", &norm, &l.FixedApMAC, false)
	}
	if c.UserGroup != nil {
		ugID, err := resolveID("user_group", *c.UserGroup, st.userGroupIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "user_group", &ugID, &l.UserGroupID, false)
	}
	return diffs, nil
}

func (s *Syncer) dnsSpec() resourceSpec[config.DNSRecord, unifi.DNSRecord] {
	return resourceSpec[config.DNSRecord, unifi.DNSRecord]{
		kind:      "dns_record",
		list:      func(ctx context.Context) ([]unifi.DNSRecord, error) { return s.client.ListDNSRecord(ctx, s.cfg.Site) },
		keyCfg:    func(c config.DNSRecord) string { return c.RecordType + ":" + strings.ToLower(c.Key) },
		keyLive:   func(l unifi.DNSRecord) string { return strings.ToUpper(l.RecordType) + ":" + strings.ToLower(l.Key) },
		isSystem:  func(l unifi.DNSRecord) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.DNSRecord) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.DNSRecord) string { return l.ID },
		create: func(ctx context.Context, d *unifi.DNSRecord) (*unifi.DNSRecord, error) {
			return s.client.CreateDNSRecord(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.DNSRecord) (*unifi.DNSRecord, error) {
			return s.client.UpdateDNSRecord(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteDNSRecord(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.DNSRecord) {
			dst.DNSRecords = append(dst.DNSRecords, config.DNSRecord{
				Key:        l.Key,
				RecordType: strings.ToUpper(l.RecordType),
				Value:      l.Value,
				Enabled:    new(l.Enabled),
				TTL:        intPtrIfNonZero(l.Ttl),
				Port:       intPtrIfNonZero(l.Port),
				Priority:   intPtrIfNonZero(l.Priority),
				Weight:     intPtrIfNonZero(l.Weight),
			})
		},
		buildNew: func(c config.DNSRecord) (*unifi.DNSRecord, error) {
			r := unifi.DNSRecord{Key: c.Key, RecordType: c.RecordType, Value: c.Value, Enabled: true}
			applyDNSFields(c, &r)
			return &r, nil
		},
		apply: func(c config.DNSRecord, l *unifi.DNSRecord) ([]string, error) {
			return applyDNSFields(c, l), nil
		},
	}
}

func applyDNSFields(c config.DNSRecord, l *unifi.DNSRecord) []string {
	var diffs []string
	diffRequiredString(&diffs, "value", c.Value, &l.Value)
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffPtr(&diffs, "ttl", c.TTL, &l.Ttl, false)
	diffPtr(&diffs, "port", c.Port, &l.Port, false)
	diffPtr(&diffs, "priority", c.Priority, &l.Priority, false)
	diffPtr(&diffs, "weight", c.Weight, &l.Weight, false)
	return diffs
}

func (s *Syncer) userGroupSpec(st *controllerState) resourceSpec[config.UserGroup, unifi.UserGroup] {
	return resourceSpec[config.UserGroup, unifi.UserGroup]{
		kind:      "user_group",
		list:      func(ctx context.Context) ([]unifi.UserGroup, error) { return s.client.ListUserGroup(ctx, s.cfg.Site) },
		keyCfg:    func(c config.UserGroup) string { return c.Name },
		keyLive:   func(l unifi.UserGroup) string { return l.Name },
		idLive:    func(l unifi.UserGroup) string { return l.ID },
		isSystem:  func(l unifi.UserGroup) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.UserGroup) bool { return !l.Hidden && !l.NoDelete },
		buildNew: func(c config.UserGroup) (*unifi.UserGroup, error) {
			u := &unifi.UserGroup{Name: c.Name}
			applyUserGroupFields(c, u)
			return u, nil
		},
		apply: func(c config.UserGroup, l *unifi.UserGroup) ([]string, error) {
			return applyUserGroupFields(c, l), nil
		},
		create: func(ctx context.Context, d *unifi.UserGroup) (*unifi.UserGroup, error) {
			created, err := s.client.CreateUserGroup(ctx, s.cfg.Site, d)
			if err == nil && created != nil {
				st.userGroupIDByName[created.Name] = created.ID
				st.userGroupNameByID[created.ID] = created.Name
			}
			return created, err
		},
		update: func(ctx context.Context, d *unifi.UserGroup) (*unifi.UserGroup, error) {
			return s.client.UpdateUserGroup(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteUserGroup(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.UserGroup) {
			dst.UserGroups = append(dst.UserGroups, config.UserGroup{
				Name:           l.Name,
				QOSRateMaxDown: intPtrIfNonZero(l.QOSRateMaxDown),
				QOSRateMaxUp:   intPtrIfNonZero(l.QOSRateMaxUp),
			})
		},
	}
}

func applyUserGroupFields(c config.UserGroup, l *unifi.UserGroup) []string {
	var diffs []string
	diffPtr(&diffs, "qos_rate_max_down", c.QOSRateMaxDown, &l.QOSRateMaxDown, false)
	diffPtr(&diffs, "qos_rate_max_up", c.QOSRateMaxUp, &l.QOSRateMaxUp, false)
	return diffs
}

func (s *Syncer) wlanSpec(st *controllerState) resourceSpec[config.WLAN, unifi.WLAN] {
	return resourceSpec[config.WLAN, unifi.WLAN]{
		kind:      "wlan",
		list:      func(ctx context.Context) ([]unifi.WLAN, error) { return s.client.ListWLAN(ctx, s.cfg.Site) },
		keyCfg:    func(c config.WLAN) string { return c.Name },
		keyLive:   func(l unifi.WLAN) string { return l.Name },
		isSystem:  func(l unifi.WLAN) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.WLAN) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.WLAN) string { return l.ID },
		create: func(ctx context.Context, d *unifi.WLAN) (*unifi.WLAN, error) {
			return s.client.CreateWLAN(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.WLAN) (*unifi.WLAN, error) {
			return s.client.UpdateWLAN(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteWLAN(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.WLAN) {
			var pass *string
			if l.Security != "open" && l.XPassphrase != "" {
				placeholder := "$" + config.EnvVarName("WIFI_PASSWORD_", l.Name)
				pass = &placeholder
			}
			dst.WLANs = append(dst.WLANs, config.WLAN{
				Name:                    l.Name,
				Enabled:                 new(l.Enabled),
				Network:                 strPtrName(l.NetworkID, st.netNameByID),
				Security:                l.Security,
				WPAMode:                 l.WPAMode,
				WPAEnc:                  l.WPAEnc,
				WPA3Support:             boolPtrIfTrue(l.WPA3Support),
				WPA3Transition:          boolPtrIfTrue(l.WPA3Transition),
				PMFMode:                 l.PMFMode,
				Passphrase:              pass,
				HideSSID:                boolPtrIfTrue(l.HideSSID),
				IsGuest:                 boolPtrIfTrue(l.IsGuest),
				L2Isolation:             boolPtrIfTrue(l.L2Isolation),
				BSSTransition:           boolPtrIfTrue(l.BssTransition),
				FastRoamingEnabled:      boolPtrIfTrue(l.FastRoamingEnabled),
				UAPSDEnabled:            boolPtrIfTrue(l.UapsdEnabled),
				MulticastEnhanceEnabled: boolPtrIfTrue(l.MulticastEnhanceEnabled),
				ProxyARP:                boolPtrIfTrue(l.ProxyArp),
				WLANBands:               config.SortedUnique(l.WLANBands),
				MACFilterEnabled:        boolPtrIfTrue(l.MACFilterEnabled),
				MACFilterPolicy:         l.MACFilterPolicy,
				MACFilterList:           config.SortedUnique(l.MACFilterList),
				MDNSProxyMode:           l.MdnsProxyMode,
				UserGroup:               strPtrName(l.UserGroupID, st.userGroupNameByID),
			})
		},
		buildNew: func(c config.WLAN) (*unifi.WLAN, error) {
			w := unifi.WLAN{Name: c.Name, Enabled: true}
			if _, err := applyWLANConfig(c, &w, st, s.secretFn); err != nil {
				return nil, err
			}
			return &w, nil
		},
		apply: func(c config.WLAN, l *unifi.WLAN) ([]string, error) {
			return applyWLANConfig(c, l, st, s.secretFn)
		},
	}
}

func applyWLANConfig(c config.WLAN, l *unifi.WLAN, st *controllerState, secretFn func(string) (string, error)) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	if c.Network != nil {
		id, err := resolveID("network", *c.Network, st.netIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "network", &id, &l.NetworkID, false)
	}
	diffRequiredString(&diffs, "security", c.Security, &l.Security)
	diffRequiredString(&diffs, "wpa_mode", c.WPAMode, &l.WPAMode)
	diffRequiredString(&diffs, "wpa_enc", c.WPAEnc, &l.WPAEnc)
	diffPtr(&diffs, "wpa3_support", c.WPA3Support, &l.WPA3Support, false)
	diffPtr(&diffs, "wpa3_transition", c.WPA3Transition, &l.WPA3Transition, false)
	diffRequiredString(&diffs, "pmf_mode", c.PMFMode, &l.PMFMode)
	if c.Passphrase != nil {
		resolved, err := secretFn(*c.Passphrase)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "passphrase", &resolved, &l.XPassphrase, true)
	}
	diffPtr(&diffs, "hide_ssid", c.HideSSID, &l.HideSSID, false)
	diffPtr(&diffs, "is_guest", c.IsGuest, &l.IsGuest, false)
	diffPtr(&diffs, "l2_isolation", c.L2Isolation, &l.L2Isolation, false)
	diffPtr(&diffs, "bss_transition", c.BSSTransition, &l.BssTransition, false)
	diffPtr(&diffs, "fast_roaming_enabled", c.FastRoamingEnabled, &l.FastRoamingEnabled, false)
	diffPtr(&diffs, "uapsd_enabled", c.UAPSDEnabled, &l.UapsdEnabled, false)
	diffPtr(&diffs, "multicast_enhance_enabled", c.MulticastEnhanceEnabled, &l.MulticastEnhanceEnabled, false)
	diffPtr(&diffs, "proxy_arp", c.ProxyARP, &l.ProxyArp, false)
	diffStringSlice(&diffs, "wlan_bands", c.WLANBands, &l.WLANBands)
	diffPtr(&diffs, "mac_filter_enabled", c.MACFilterEnabled, &l.MACFilterEnabled, false)
	diffRequiredString(&diffs, "mac_filter_policy", c.MACFilterPolicy, &l.MACFilterPolicy)
	diffStringSlice(&diffs, "mac_filter_list", c.MACFilterList, &l.MACFilterList)
	diffRequiredString(&diffs, "mdns_proxy_mode", c.MDNSProxyMode, &l.MdnsProxyMode)
	if c.UserGroup != nil {
		id, err := resolveID("user_group", *c.UserGroup, st.userGroupIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "user_group", &id, &l.UserGroupID, false)
	}
	return diffs, nil
}

func (s *Syncer) portForwardSpec(st *controllerState) resourceSpec[config.PortForward, unifi.PortForward] {
	return resourceSpec[config.PortForward, unifi.PortForward]{
		kind: "port_forward",
		list: func(ctx context.Context) ([]unifi.PortForward, error) {
			return s.client.ListPortForward(ctx, s.cfg.Site)
		},
		keyCfg:    func(c config.PortForward) string { return c.Name },
		keyLive:   func(l unifi.PortForward) string { return l.Name },
		isSystem:  func(l unifi.PortForward) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.PortForward) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.PortForward) string { return l.ID },
		create: func(ctx context.Context, d *unifi.PortForward) (*unifi.PortForward, error) {
			return s.client.CreatePortForward(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.PortForward) (*unifi.PortForward, error) {
			return s.client.UpdatePortForward(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeletePortForward(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.PortForward) {
			dst.PortForwards = append(dst.PortForwards, config.PortForward{
				Name:               l.Name,
				Enabled:            new(l.Enabled),
				Interface:          l.PfwdInterface,
				Proto:              l.Proto,
				DstPort:            l.DstPort,
				Fwd:                l.Fwd,
				FwdPort:            l.FwdPort,
				Src:                strPtrIfNonEmpty(l.Src),
				SrcLimitingEnabled: boolPtrIfTrue(l.SrcLimitingEnabled),
				SrcLimitingType:    l.SrcLimitingType,
				SrcFirewallGroup:   strPtrName(l.SrcFirewallGroupID, st.groupNameByID),
				Log:                boolPtrIfTrue(l.Log),
			})
		},
		buildNew: func(c config.PortForward) (*unifi.PortForward, error) {
			p := unifi.PortForward{Name: c.Name, Enabled: true}
			if _, err := applyPortForwardConfig(c, &p, st); err != nil {
				return nil, err
			}
			return &p, nil
		},
		apply: func(c config.PortForward, l *unifi.PortForward) ([]string, error) {
			return applyPortForwardConfig(c, l, st)
		},
	}
}

func applyPortForwardConfig(c config.PortForward, l *unifi.PortForward, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "pfwd_interface", c.Interface, &l.PfwdInterface)
	diffRequiredString(&diffs, "proto", c.Proto, &l.Proto)
	diffRequiredString(&diffs, "dst_port", c.DstPort, &l.DstPort)
	diffRequiredString(&diffs, "fwd", c.Fwd, &l.Fwd)
	diffRequiredString(&diffs, "fwd_port", c.FwdPort, &l.FwdPort)
	diffPtr(&diffs, "src", c.Src, &l.Src, false)
	diffPtr(&diffs, "src_limiting_enabled", c.SrcLimitingEnabled, &l.SrcLimitingEnabled, false)
	diffRequiredString(&diffs, "src_limiting_type", c.SrcLimitingType, &l.SrcLimitingType)
	if c.SrcFirewallGroup != nil {
		id, err := resolveID("firewall_group", *c.SrcFirewallGroup, st.groupIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "src_firewall_group", &id, &l.SrcFirewallGroupID, false)
	}
	diffPtr(&diffs, "log", c.Log, &l.Log, false)
	return diffs, nil
}

func (s *Syncer) firewallPolicySpec(st *controllerState, indexByName map[string]int) resourceSpec[config.FirewallPolicy, unifi.FirewallZonePolicy] {
	return resourceSpec[config.FirewallPolicy, unifi.FirewallZonePolicy]{
		kind: "firewall_policy",
		list: func(ctx context.Context) ([]unifi.FirewallZonePolicy, error) {
			return s.client.ListFirewallZonePolicy(ctx, s.cfg.Site)
		},
		keyCfg:    func(c config.FirewallPolicy) string { return c.Name },
		keyLive:   func(l unifi.FirewallZonePolicy) string { return l.Name },
		isSystem:  func(l unifi.FirewallZonePolicy) bool { return l.Hidden || l.NoDelete || l.Predefined },
		canDelete: func(l unifi.FirewallZonePolicy) bool { return !l.Hidden && !l.NoDelete && !l.Predefined },
		idLive:    func(l unifi.FirewallZonePolicy) string { return l.ID },
		create: func(ctx context.Context, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error) {
			return s.client.CreateFirewallZonePolicy(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.FirewallZonePolicy) (*unifi.FirewallZonePolicy, error) {
			return s.client.UpdateFirewallZonePolicy(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error {
			return s.client.DeleteFirewallZonePolicy(ctx, s.cfg.Site, id)
		},
		addUnmanaged: func(dst *config.Config, l unifi.FirewallZonePolicy) {
			dst.FirewallPolicies = append(dst.FirewallPolicies, config.FirewallPolicy{
				Name:                l.Name,
				Enabled:             new(l.Enabled),
				Action:              l.Action,
				IPVersion:           l.IPVersion,
				Protocol:            l.Protocol,
				ConnectionStateType: l.ConnectionStateType,
				ConnectionStates:    config.SortedUnique(l.ConnectionStates),
				CreateAllowRespond:  boolPtrIfTrue(l.CreateAllowRespond),
				Logging:             boolPtrIfTrue(l.Logging),
				Index:               intPtrIfNonZero(l.Index),
				Description:         strPtrIfNonEmpty(l.Description),
				Source:              endpointFromView(sourceView(&l.Source), st),
				Destination:         endpointFromView(destView(&l.Destination), st),
			})
		},
		buildNew: func(c config.FirewallPolicy) (*unifi.FirewallZonePolicy, error) {
			p := unifi.FirewallZonePolicy{
				Name:     c.Name,
				Enabled:  true,
				Schedule: unifi.FirewallZonePolicySchedule{Mode: "ALWAYS"},
			}
			if _, err := applyFirewallPolicyConfig(c, indexByName[c.Name], &p, st); err != nil {
				return nil, err
			}
			return &p, nil
		},
		apply: func(c config.FirewallPolicy, l *unifi.FirewallZonePolicy) ([]string, error) {
			return applyFirewallPolicyConfig(c, indexByName[c.Name], l, st)
		},
	}
}

func formatDriftFirewallPolicies(drift, managed []config.FirewallPolicy) {
	if len(drift) == 0 {
		return
	}
	slices.SortFunc(drift, func(a, b config.FirewallPolicy) int {
		return cmp.Or(
			strings.Compare(strings.ToLower(a.Source.Zone), strings.ToLower(b.Source.Zone)),
			strings.Compare(strings.ToLower(a.Destination.Zone), strings.ToLower(b.Destination.Zone)),
			cmp.Compare(policyIndexValue(a.Index), policyIndexValue(b.Index)),
			strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			strings.Compare(a.Name, b.Name),
		)
	})

	expectedNext := make(map[string]int)
	if resolved, err := config.ResolveFirewallPolicyIndices(managed); err == nil {
		for i, p := range managed {
			pair := config.FirewallPolicyZonePair(p.Source.Zone, p.Destination.Zone)
			expectedNext[pair] = resolved[i] + 1
		}
	}
	for i := range drift {
		if drift[i].Index == nil {
			continue
		}
		pair := config.FirewallPolicyZonePair(drift[i].Source.Zone, drift[i].Destination.Zone)
		expected := config.DefaultFirewallPolicyIndexBase
		if n, ok := expectedNext[pair]; ok {
			expected = n
		}
		cur := *drift[i].Index
		if cur == expected {
			drift[i].Index = nil
		}
		expectedNext[pair] = cur + 1
	}
}

func policyIndexValue(idx *int) int {
	if idx == nil {
		return 0
	}
	return *idx
}

func applyFirewallPolicyConfig(c config.FirewallPolicy, targetIdx int, l *unifi.FirewallZonePolicy, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "action", c.Action, &l.Action)
	diffRequiredString(&diffs, "ip_version", c.IPVersion, &l.IPVersion)
	diffRequiredString(&diffs, "protocol", c.Protocol, &l.Protocol)
	diffRequiredString(&diffs, "connection_state_type", c.ConnectionStateType, &l.ConnectionStateType)
	diffStringSlice(&diffs, "connection_states", c.ConnectionStates, &l.ConnectionStates)
	diffPtr(&diffs, "create_allow_respond", c.CreateAllowRespond, &l.CreateAllowRespond, false)
	diffPtr(&diffs, "logging", c.Logging, &l.Logging, false)
	diffPtr(&diffs, "index", &targetIdx, &l.Index, false)
	diffPtr(&diffs, "description", c.Description, &l.Description, false)
	if err := applyEndpoint(&diffs, "source", c.Source, sourceView(&l.Source), st); err != nil {
		return nil, err
	}
	if err := applyEndpoint(&diffs, "destination", c.Destination, destView(&l.Destination), st); err != nil {
		return nil, err
	}
	if l.Schedule.Mode == "" {
		l.Schedule.Mode = "ALWAYS"
	}
	return diffs, nil
}

type endpointView struct {
	zoneID                *string
	matchingTarget        *string
	matchingTargetType    *string
	networkIDs            *[]string
	ips                   *[]string
	ipGroupID             *string
	port                  *string
	portGroupID           *string
	portMatchingType      *string
	macs                  *[]string
	matchOppositeNetworks *bool
	matchOppositeIPs      *bool
	matchOppositePorts    *bool
}

func sourceView(s *unifi.FirewallZonePolicySource) endpointView {
	return endpointView{
		zoneID:                &s.ZoneID,
		matchingTarget:        &s.MatchingTarget,
		matchingTargetType:    &s.MatchingTargetType,
		networkIDs:            &s.NetworkIDs,
		ips:                   &s.IPs,
		ipGroupID:             &s.IPGroupID,
		port:                  &s.Port,
		portGroupID:           &s.PortGroupID,
		portMatchingType:      &s.PortMatchingType,
		macs:                  &s.MACs,
		matchOppositeNetworks: &s.MatchOppositeNetworks,
		matchOppositeIPs:      &s.MatchOppositeIPs,
		matchOppositePorts:    &s.MatchOppositePorts,
	}
}

func destView(d *unifi.FirewallZonePolicyDestination) endpointView {
	return endpointView{
		zoneID:                &d.ZoneID,
		matchingTarget:        &d.MatchingTarget,
		matchingTargetType:    &d.MatchingTargetType,
		networkIDs:            &d.NetworkIDs,
		ips:                   &d.IPs,
		ipGroupID:             &d.IPGroupID,
		port:                  &d.Port,
		portGroupID:           &d.PortGroupID,
		portMatchingType:      &d.PortMatchingType,
		matchOppositeNetworks: &d.MatchOppositeNetworks,
		matchOppositeIPs:      &d.MatchOppositeIPs,
		matchOppositePorts:    &d.MatchOppositePorts,
	}
}

func applyEndpoint(diffs *[]string, prefix string, c config.FirewallEndpoint, v endpointView, st *controllerState) error {
	if c.Zone != "" {
		zoneID, err := resolveID("firewall_zone", c.Zone, st.zoneIDByName)
		if err != nil {
			return err
		}
		diffRequiredString(diffs, prefix+".zone", zoneID, v.zoneID)
	}
	diffRequiredString(diffs, prefix+".matching_target", c.MatchingTarget, v.matchingTarget)
	diffRequiredString(diffs, prefix+".matching_target_type", c.MatchingTargetType, v.matchingTargetType)
	if c.Networks != nil {
		netIDs, err := resolveNetworkIDs(c.Networks, st.netIDByName)
		if err != nil {
			return err
		}
		diffStringSlice(diffs, prefix+".networks", netIDs, v.networkIDs)
	}
	diffStringSlice(diffs, prefix+".ips", c.IPs, v.ips)
	if c.IPGroup != nil {
		grpID, err := resolveID("firewall_group", *c.IPGroup, st.groupIDByName)
		if err != nil {
			return err
		}
		diffPtr(diffs, prefix+".ip_group", &grpID, v.ipGroupID, false)
	}
	diffPtr(diffs, prefix+".port", c.Port, v.port, false)
	if c.PortGroup != nil {
		grpID, err := resolveID("firewall_group", *c.PortGroup, st.groupIDByName)
		if err != nil {
			return err
		}
		diffPtr(diffs, prefix+".port_group", &grpID, v.portGroupID, false)
	}
	diffRequiredString(diffs, prefix+".port_matching_type", c.PortMatchingType, v.portMatchingType)
	if v.macs != nil {
		diffStringSlice(diffs, prefix+".macs", c.MACs, v.macs)
	}
	diffPtr(diffs, prefix+".match_opposite_networks", c.MatchOppositeNetworks, v.matchOppositeNetworks, false)
	diffPtr(diffs, prefix+".match_opposite_ips", c.MatchOppositeIPs, v.matchOppositeIPs, false)
	diffPtr(diffs, prefix+".match_opposite_ports", c.MatchOppositePorts, v.matchOppositePorts, false)
	return nil
}

func endpointFromView(v endpointView, st *controllerState) config.FirewallEndpoint {
	var macs []string
	if v.macs != nil {
		macs = config.SortedUnique(*v.macs)
	}
	return config.FirewallEndpoint{
		Zone:                  st.zoneNameByID[*v.zoneID],
		MatchingTarget:        *v.matchingTarget,
		MatchingTargetType:    *v.matchingTargetType,
		Networks:              namesForIDs(*v.networkIDs, st.netNameByID),
		IPs:                   config.SortedUnique(*v.ips),
		IPGroup:               strPtrName(*v.ipGroupID, st.groupNameByID),
		Port:                  strPtrIfNonEmpty(*v.port),
		PortGroup:             strPtrName(*v.portGroupID, st.groupNameByID),
		PortMatchingType:      *v.portMatchingType,
		MACs:                  macs,
		MatchOppositeNetworks: boolPtrIfTrue(*v.matchOppositeNetworks),
		MatchOppositeIPs:      boolPtrIfTrue(*v.matchOppositeIPs),
		MatchOppositePorts:    boolPtrIfTrue(*v.matchOppositePorts),
	}
}

const predefinedFirewallPolicyIndex = 30000

type zonePairKey struct {
	srcID string
	dstID string
}

// reorderFirewallPolicies calls UniFi's batch-reorder endpoint for any zone pair
// whose live custom policy order differs from the configured index order, because
// UpdateFirewallZonePolicy ignores in-place index changes on existing policies.
func (s *Syncer) reorderFirewallPolicies(ctx context.Context, targetByName map[string]int) error {
	if len(targetByName) == 0 {
		return nil
	}
	live, err := s.client.ListFirewallZonePolicy(ctx, s.cfg.Site)
	if err != nil {
		return fmt.Errorf("list firewall_policy for reorder: %w", err)
	}
	byPair := make(map[zonePairKey][]unifi.FirewallZonePolicy)
	for _, p := range live {
		if p.Hidden || p.NoDelete || p.Predefined {
			continue
		}
		key := zonePairKey{srcID: p.Source.ZoneID, dstID: p.Destination.ZoneID}
		byPair[key] = append(byPair[key], p)
	}

	keys := make([]zonePairKey, 0, len(byPair))
	for k := range byPair {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b zonePairKey) int {
		return cmp.Or(strings.Compare(a.srcID, b.srcID), strings.Compare(a.dstID, b.dstID))
	})

	for _, key := range keys {
		order := buildPolicyOrderUpdate(key, byPair[key], targetByName)
		if order == nil {
			continue
		}
		slog.Info("reordering firewall policies", "source_zone_id", key.srcID, "destination_zone_id", key.dstID)
		if _, err := s.client.ReorderFirewallPolicies(ctx, s.cfg.Site, order); err != nil {
			return fmt.Errorf("reorder firewall_policy %s->%s: %w", key.srcID, key.dstID, err)
		}
	}
	return nil
}

func buildPolicyOrderUpdate(key zonePairKey, policies []unifi.FirewallZonePolicy, targetByName map[string]int) *unifi.FirewallPolicyOrderUpdate {
	slices.SortFunc(policies, func(a, b unifi.FirewallZonePolicy) int {
		return cmp.Compare(a.Index, b.Index)
	})
	var curBefore, curAfter []string
	var managedBefore, managedAfter []unifi.FirewallZonePolicy
	var extraBefore, extraAfter []string
	hasManaged := false
	for _, p := range policies {
		after := p.Index >= predefinedFirewallPolicyIndex
		if after {
			curAfter = append(curAfter, p.ID)
		} else {
			curBefore = append(curBefore, p.ID)
		}
		targetIdx, managed := targetByName[p.Name]
		if !managed {
			if after {
				extraAfter = append(extraAfter, p.ID)
			} else {
				extraBefore = append(extraBefore, p.ID)
			}
			continue
		}
		hasManaged = true
		if targetIdx >= predefinedFirewallPolicyIndex {
			managedAfter = append(managedAfter, p)
		} else {
			managedBefore = append(managedBefore, p)
		}
	}
	if !hasManaged {
		return nil
	}
	sortByTarget := func(a, b unifi.FirewallZonePolicy) int {
		return cmp.Compare(targetByName[a.Name], targetByName[b.Name])
	}
	slices.SortFunc(managedBefore, sortByTarget)
	slices.SortFunc(managedAfter, sortByTarget)

	desiredBefore := make([]string, 0, len(managedBefore)+len(extraBefore))
	for _, p := range managedBefore {
		desiredBefore = append(desiredBefore, p.ID)
	}
	desiredBefore = append(desiredBefore, extraBefore...)

	desiredAfter := make([]string, 0, len(managedAfter)+len(extraAfter))
	for _, p := range managedAfter {
		desiredAfter = append(desiredAfter, p.ID)
	}
	desiredAfter = append(desiredAfter, extraAfter...)

	if slices.Equal(curBefore, desiredBefore) && slices.Equal(curAfter, desiredAfter) {
		return nil
	}
	return &unifi.FirewallPolicyOrderUpdate{
		SourceZoneId:        key.srcID,
		DestinationZoneId:   key.dstID,
		BeforePredefinedIds: desiredBefore,
		AfterPredefinedIds:  desiredAfter,
	}
}
