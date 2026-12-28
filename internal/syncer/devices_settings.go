package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/dowhaus/sets"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/filipowm/go-unifi/v2/unifi"
)

type portCommonView struct {
	nativeNetID      *string
	excludedNetIDs   *[]string
	forward          *string
	taggedVLANMgmt   *string
	poeMode          *string
	speed            *int
	fullDuplex       *bool
	autoneg          *bool
	isolation        *bool
	stpPortMode      *bool
	portKeepalive    *bool
	lldpmedEnabled   *bool
	portSecurity     *bool
	portSecurityMACs *[]string
}

func profilePortView(p *unifi.PortProfile) portCommonView {
	return portCommonView{
		nativeNetID:      &p.NATiveNetworkID,
		excludedNetIDs:   &p.ExcludedNetworkIDs,
		forward:          &p.Forward,
		taggedVLANMgmt:   &p.TaggedVLANMgmt,
		poeMode:          &p.PoeMode,
		speed:            &p.Speed,
		fullDuplex:       &p.FullDuplex,
		autoneg:          &p.Autoneg,
		isolation:        &p.Isolation,
		stpPortMode:      &p.StpPortMode,
		portKeepalive:    &p.PortKeepaliveEnabled,
		lldpmedEnabled:   &p.LldpmedEnabled,
		portSecurity:     &p.PortSecurityEnabled,
		portSecurityMACs: &p.PortSecurityMACAddress,
	}
}

func overridePortView(o *unifi.DevicePortOverrides) portCommonView {
	return portCommonView{
		nativeNetID:      &o.NATiveNetworkID,
		excludedNetIDs:   &o.ExcludedNetworkIDs,
		forward:          &o.Forward,
		taggedVLANMgmt:   &o.TaggedVLANMgmt,
		poeMode:          &o.PoeMode,
		speed:            &o.Speed,
		fullDuplex:       &o.FullDuplex,
		autoneg:          &o.Autoneg,
		isolation:        &o.Isolation,
		stpPortMode:      &o.StpPortMode,
		portKeepalive:    &o.PortKeepaliveEnabled,
		lldpmedEnabled:   &o.LldpmedEnabled,
		portSecurity:     &o.PortSecurityEnabled,
		portSecurityMACs: &o.PortSecurityMACAddress,
	}
}

type portCommonCfg struct {
	prefix           string
	nativeNetwork    *string
	excludedNetworks []string
	allowedNetworks  []string
	forward          string
	taggedVLANMgmt   string
	poeMode          string
	speed            *int
	fullDuplex       *bool
	autoneg          *bool
	isolation        *bool
	stpPortMode      *bool
	portKeepalive    *bool
	lldpmedEnabled   *bool
	portSecurity     *bool
	portSecurityMACs []string
}

func applyPortCommon(diffs *[]string, c portCommonCfg, v portCommonView, st *controllerState) error {
	var nativeID string
	if c.nativeNetwork != nil {
		id, err := resolveID("network", *c.nativeNetwork, st.netIDByName)
		if err != nil {
			return err
		}
		nativeID = id
		diffPtr(diffs, c.prefix+"native_network", &id, v.nativeNetID, false)
	}
	if c.allowedNetworks != nil {
		allowedIDs, err := resolveNetworkIDs(c.allowedNetworks, st.netIDByName)
		if err != nil {
			return err
		}
		allowedSet := sets.New[string]()
		for _, id := range allowedIDs {
			allowedSet.Add(id)
		}
		if nativeID != "" {
			allowedSet.Add(nativeID)
		} else if v.nativeNetID != nil && *v.nativeNetID != "" {
			allowedSet.Add(*v.nativeNetID)
		}
		excludedIDs := make([]string, 0, len(st.netIDByName))
		for _, id := range st.netIDByName {
			if !allowedSet.Contains(id) {
				excludedIDs = append(excludedIDs, id)
			}
		}
		slices.Sort(excludedIDs)
		diffStringSlice(diffs, c.prefix+"excluded_networks", excludedIDs, v.excludedNetIDs)
	} else if c.excludedNetworks != nil {
		ids, err := resolveNetworkIDs(c.excludedNetworks, st.netIDByName)
		if err != nil {
			return err
		}
		diffStringSlice(diffs, c.prefix+"excluded_networks", ids, v.excludedNetIDs)
	}
	diffRequiredString(diffs, c.prefix+"forward", c.forward, v.forward)
	diffRequiredString(diffs, c.prefix+"tagged_vlan_mgmt", c.taggedVLANMgmt, v.taggedVLANMgmt)
	diffRequiredString(diffs, c.prefix+"poe_mode", c.poeMode, v.poeMode)
	diffPtr(diffs, c.prefix+"speed", c.speed, v.speed, false)
	diffPtr(diffs, c.prefix+"full_duplex", c.fullDuplex, v.fullDuplex, false)
	diffPtr(diffs, c.prefix+"autoneg", c.autoneg, v.autoneg, false)
	diffPtr(diffs, c.prefix+"isolation", c.isolation, v.isolation, false)
	diffPtr(diffs, c.prefix+"stp_port_mode", c.stpPortMode, v.stpPortMode, false)
	diffPtr(diffs, c.prefix+"port_keepalive_enabled", c.portKeepalive, v.portKeepalive, false)
	diffPtr(diffs, c.prefix+"lldpmed_enabled", c.lldpmedEnabled, v.lldpmedEnabled, false)
	diffPtr(diffs, c.prefix+"port_security_enabled", c.portSecurity, v.portSecurity, false)
	if c.portSecurityMACs != nil {
		norm := make([]string, len(c.portSecurityMACs))
		for i, m := range c.portSecurityMACs {
			norm[i] = strings.ToLower(strings.TrimSpace(m))
		}
		diffStringSlice(diffs, c.prefix+"port_security_mac_address", norm, v.portSecurityMACs)
	}
	return nil
}

func (s *Syncer) portProfileSpec(st *controllerState) resourceSpec[config.PortProfile, unifi.PortProfile] {
	return resourceSpec[config.PortProfile, unifi.PortProfile]{
		kind: "port_profile",
		list: func(ctx context.Context) ([]unifi.PortProfile, error) {
			return s.client.ListPortProfile(ctx, s.cfg.Site)
		},
		keyCfg:    func(c config.PortProfile) string { return c.Name },
		keyLive:   func(l unifi.PortProfile) string { return l.Name },
		isSystem:  func(l unifi.PortProfile) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.PortProfile) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.PortProfile) string { return l.ID },
		create: func(ctx context.Context, d *unifi.PortProfile) (*unifi.PortProfile, error) {
			return s.client.CreatePortProfile(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.PortProfile) (*unifi.PortProfile, error) {
			return s.client.UpdatePortProfile(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeletePortProfile(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.PortProfile) {
			dst.PortProfiles = append(dst.PortProfiles, config.PortProfile{
				Name:                   l.Name,
				NativeNetwork:          strPtrName(l.NATiveNetworkID, st.netNameByID),
				ExcludedNetworks:       namesForIDs(l.ExcludedNetworkIDs, st.netNameByID),
				VoiceNetwork:           strPtrName(l.VoiceNetworkID, st.netNameByID),
				Forward:                l.Forward,
				TaggedVLANMgmt:         l.TaggedVLANMgmt,
				POEMode:                l.PoeMode,
				Speed:                  intPtrIfNonZero(l.Speed),
				FullDuplex:             boolPtrIfTrue(l.FullDuplex),
				Autoneg:                boolPtrIfTrue(l.Autoneg),
				Isolation:              boolPtrIfTrue(l.Isolation),
				STPPortMode:            boolPtrIfTrue(l.StpPortMode),
				PortKeepaliveEnabled:   boolPtrIfTrue(l.PortKeepaliveEnabled),
				LLDPMedEnabled:         boolPtrIfTrue(l.LldpmedEnabled),
				PortSecurityEnabled:    boolPtrIfTrue(l.PortSecurityEnabled),
				PortSecurityMACAddress: normalizeSlice(l.PortSecurityMACAddress),
			})
		},
		buildNew: func(c config.PortProfile) (*unifi.PortProfile, error) {
			p := unifi.PortProfile{Name: c.Name}
			if _, err := applyPortProfileConfig(c, &p, st); err != nil {
				return nil, err
			}
			return &p, nil
		},
		apply: func(c config.PortProfile, l *unifi.PortProfile) ([]string, error) {
			return applyPortProfileConfig(c, l, st)
		},
	}
}

func applyPortProfileConfig(c config.PortProfile, l *unifi.PortProfile, st *controllerState) ([]string, error) {
	var diffs []string
	err := applyPortCommon(&diffs, portCommonCfg{
		nativeNetwork:    c.NativeNetwork,
		excludedNetworks: c.ExcludedNetworks,
		allowedNetworks:  c.AllowedNetworks,
		forward:          c.Forward,
		taggedVLANMgmt:   c.TaggedVLANMgmt,
		poeMode:          c.POEMode,
		speed:            c.Speed,
		fullDuplex:       c.FullDuplex,
		autoneg:          c.Autoneg,
		isolation:        c.Isolation,
		stpPortMode:      c.STPPortMode,
		portKeepalive:    c.PortKeepaliveEnabled,
		lldpmedEnabled:   c.LLDPMedEnabled,
		portSecurity:     c.PortSecurityEnabled,
		portSecurityMACs: c.PortSecurityMACAddress,
	}, profilePortView(l), st)
	if err != nil {
		return nil, err
	}
	if c.VoiceNetwork != nil {
		id, err := resolveID("network", *c.VoiceNetwork, st.netIDByName)
		if err != nil {
			return nil, err
		}
		diffPtr(&diffs, "voice_network", &id, &l.VoiceNetworkID, false)
	}
	return diffs, nil
}

type devicePatch struct {
	ID                         string                      `json:"_id,omitempty"`
	MAC                        string                      `json:"mac,omitempty"`
	SiteID                     string                      `json:"site_id,omitempty"`
	Name                       string                      `json:"name,omitempty"`
	Disabled                   bool                        `json:"disabled,omitempty"`
	LedOverride                string                      `json:"led_override,omitempty"`
	LedOverrideColor           string                      `json:"led_override_color,omitempty"`
	LedOverrideColorBrightness int                         `json:"led_override_color_brightness,omitempty"`
	FanModeOverride            string                      `json:"fan_mode_override,omitempty"`
	JumboframeEnabled          bool                        `json:"jumboframe_enabled,omitempty"`
	FlowctrlEnabled            bool                        `json:"flowctrl_enabled,omitempty"`
	BandsteeringMode           string                      `json:"bandsteering_mode,omitempty"`
	PortOverrides              []unifi.DevicePortOverrides `json:"port_overrides,omitempty"`
}

func (s *Syncer) reconcileDevices(ctx context.Context, report *DriftReport, st *controllerState) error {
	spec := resourceSpec[config.Device, unifi.Device]{
		kind:     "device",
		list:     func(ctx context.Context) ([]unifi.Device, error) { return s.client.ListDevice(ctx, s.cfg.Site) },
		keyCfg:   func(c config.Device) string { return c.MAC },
		keyLive:  func(l unifi.Device) string { return strings.ToLower(l.MAC) },
		isSystem: func(l unifi.Device) bool { return l.Hidden || !l.Adopted },
		buildNew: func(c config.Device) (*unifi.Device, error) {
			return nil, fmt.Errorf("hardware device %s is not adopted in UniFi", c.MAC)
		},
		update: func(ctx context.Context, d *unifi.Device) (*unifi.Device, error) {
			patch := devicePatch{
				ID:                         d.ID,
				MAC:                        d.MAC,
				SiteID:                     d.SiteID,
				Name:                       d.Name,
				Disabled:                   d.Disabled,
				LedOverride:                d.LedOverride,
				LedOverrideColor:           d.LedOverrideColor,
				LedOverrideColorBrightness: d.LedOverrideColorBrightness,
				FanModeOverride:            d.FanModeOverride,
				JumboframeEnabled:          d.JumboframeEnabled,
				FlowctrlEnabled:            d.FlowctrlEnabled,
				PortOverrides:              d.PortOverrides,
			}
			if d.Type == "uap" {
				patch.BandsteeringMode = d.BandsteeringMode
			}
			if slog.Default().Enabled(ctx, slog.LevelDebug) {
				if payload, err := json.Marshal(patch); err == nil {
					slog.Debug("updating device", "id", patch.ID, "mac", patch.MAC, "type", d.Type, "payload", string(payload))
				}
			}
			if err := s.client.Put(ctx, fmt.Sprintf("s/%s/rest/device/%s", s.cfg.Site, d.ID), patch, nil); err != nil {
				return nil, err
			}
			return d, nil
		},
		addUnmanaged: func(dst *config.Config, l unifi.Device) {
			overrides := make([]config.DevicePortOverride, 0, len(l.PortOverrides))
			for _, po := range l.PortOverrides {
				overrides = append(overrides, config.DevicePortOverride{
					PortIDX:                po.PortIDX,
					Name:                   strPtrIfNonEmpty(po.Name),
					PortProfile:            strPtrName(po.PortProfileID, st.portProfileNameByID),
					NativeNetwork:          strPtrName(po.NATiveNetworkID, st.netNameByID),
					ExcludedNetworks:       namesForIDs(po.ExcludedNetworkIDs, st.netNameByID),
					Forward:                po.Forward,
					TaggedVLANMgmt:         po.TaggedVLANMgmt,
					OpMode:                 po.OpMode,
					POEMode:                po.PoeMode,
					Speed:                  intPtrIfNonZero(po.Speed),
					FullDuplex:             boolPtrIfTrue(po.FullDuplex),
					Autoneg:                boolPtrIfTrue(po.Autoneg),
					Isolation:              boolPtrIfTrue(po.Isolation),
					STPPortMode:            boolPtrIfTrue(po.StpPortMode),
					PortKeepaliveEnabled:   boolPtrIfTrue(po.PortKeepaliveEnabled),
					LLDPMedEnabled:         boolPtrIfTrue(po.LldpmedEnabled),
					PortSecurityEnabled:    boolPtrIfTrue(po.PortSecurityEnabled),
					PortSecurityMACAddress: normalizeSlice(po.PortSecurityMACAddress),
				})
			}
			slices.SortFunc(overrides, func(a, b config.DevicePortOverride) int { return a.PortIDX - b.PortIDX })
			dst.Devices = append(dst.Devices, config.Device{
				MAC:                        strings.ToLower(l.MAC),
				Name:                       strPtrIfNonEmpty(l.Name),
				Disabled:                   boolPtrIfTrue(l.Disabled),
				LEDOverride:                l.LedOverride,
				LEDOverrideColor:           strPtrIfNonEmpty(l.LedOverrideColor),
				LEDOverrideColorBrightness: intPtrIfNonZero(l.LedOverrideColorBrightness),
				FanModeOverride:            l.FanModeOverride,
				JumboframeEnabled:          boolPtrIfTrue(l.JumboframeEnabled),
				FlowctrlEnabled:            boolPtrIfTrue(l.FlowctrlEnabled),
				BandsteeringMode:           l.BandsteeringMode,
				PortOverrides:              overrides,
			})
		},
		apply: func(c config.Device, l *unifi.Device) ([]string, error) {
			return applyDeviceConfig(c, l, st)
		},
	}
	var unusedDeletes []func(context.Context) error
	return s.runPhase(ctx, report, &unusedDeletes, spec, s.cfg.Devices)
}

func applyDeviceConfig(c config.Device, l *unifi.Device, st *controllerState) ([]string, error) {
	var diffs []string
	diffPtr(&diffs, "name", c.Name, &l.Name, false)
	diffPtr(&diffs, "disabled", c.Disabled, &l.Disabled, false)
	diffRequiredString(&diffs, "led_override", c.LEDOverride, &l.LedOverride)
	diffPtr(&diffs, "led_override_color", c.LEDOverrideColor, &l.LedOverrideColor, false)
	diffPtr(&diffs, "led_override_color_brightness", c.LEDOverrideColorBrightness, &l.LedOverrideColorBrightness, false)
	diffRequiredString(&diffs, "fan_mode_override", c.FanModeOverride, &l.FanModeOverride)
	diffPtr(&diffs, "jumboframe_enabled", c.JumboframeEnabled, &l.JumboframeEnabled, false)
	diffPtr(&diffs, "flowctrl_enabled", c.FlowctrlEnabled, &l.FlowctrlEnabled, false)
	diffRequiredString(&diffs, "bandsteering_mode", c.BandsteeringMode, &l.BandsteeringMode)

	for _, poCfg := range c.PortOverrides {
		idx := -1
		for i := range l.PortOverrides {
			if l.PortOverrides[i].PortIDX == poCfg.PortIDX {
				idx = i
				break
			}
		}
		prefix := fmt.Sprintf("port[%d].", poCfg.PortIDX)
		var target unifi.DevicePortOverrides
		if idx >= 0 {
			target = l.PortOverrides[idx]
		} else {
			target = unifi.DevicePortOverrides{PortIDX: poCfg.PortIDX}
			diffs = append(diffs, prefix+"added")
		}
		diffPtr(&diffs, prefix+"name", poCfg.Name, &target.Name, false)
		if poCfg.PortProfile != nil {
			id, err := resolveID("port_profile", *poCfg.PortProfile, st.portProfileIDByName)
			if err != nil {
				return nil, err
			}
			diffPtr(&diffs, prefix+"port_profile", &id, &target.PortProfileID, false)
		}
		diffRequiredString(&diffs, prefix+"op_mode", poCfg.OpMode, &target.OpMode)
		err := applyPortCommon(&diffs, portCommonCfg{
			prefix:           prefix,
			nativeNetwork:    poCfg.NativeNetwork,
			excludedNetworks: poCfg.ExcludedNetworks,
			allowedNetworks:  poCfg.AllowedNetworks,
			forward:          poCfg.Forward,
			taggedVLANMgmt:   poCfg.TaggedVLANMgmt,
			poeMode:          poCfg.POEMode,
			speed:            poCfg.Speed,
			fullDuplex:       poCfg.FullDuplex,
			autoneg:          poCfg.Autoneg,
			isolation:        poCfg.Isolation,
			stpPortMode:      poCfg.STPPortMode,
			portKeepalive:    poCfg.PortKeepaliveEnabled,
			lldpmedEnabled:   poCfg.LLDPMedEnabled,
			portSecurity:     poCfg.PortSecurityEnabled,
			portSecurityMACs: poCfg.PortSecurityMACAddress,
		}, overridePortView(&target), st)
		if err != nil {
			return nil, err
		}
		if idx >= 0 {
			l.PortOverrides[idx] = target
		} else {
			l.PortOverrides = append(l.PortOverrides, target)
		}
	}
	return diffs, nil
}

func (s *Syncer) apGroupSpec() resourceSpec[config.APGroup, unifi.APGroup] {
	return resourceSpec[config.APGroup, unifi.APGroup]{
		kind:      "ap_group",
		list:      func(ctx context.Context) ([]unifi.APGroup, error) { return s.client.ListAPGroup(ctx, s.cfg.Site) },
		keyCfg:    func(c config.APGroup) string { return c.Name },
		keyLive:   func(l unifi.APGroup) string { return l.Name },
		isSystem:  func(l unifi.APGroup) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.APGroup) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.APGroup) string { return l.ID },
		create: func(ctx context.Context, d *unifi.APGroup) (*unifi.APGroup, error) {
			return s.client.CreateAPGroup(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.APGroup) (*unifi.APGroup, error) {
			return s.client.UpdateAPGroup(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteAPGroup(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.APGroup) {
			macs := make([]string, len(l.DeviceMACs))
			for i, m := range l.DeviceMACs {
				macs[i] = strings.ToLower(m)
			}
			dst.APGroups = append(dst.APGroups, config.APGroup{
				Name:       l.Name,
				DeviceMACs: config.SortedUnique(macs),
			})
		},
		buildNew: func(c config.APGroup) (*unifi.APGroup, error) {
			return &unifi.APGroup{Name: c.Name, DeviceMACs: normalizeMACSlice(c.DeviceMACs)}, nil
		},
		apply: func(c config.APGroup, l *unifi.APGroup) ([]string, error) {
			var diffs []string
			diffStringSlice(&diffs, "device_macs", normalizeMACSlice(c.DeviceMACs), &l.DeviceMACs)
			return diffs, nil
		},
	}
}

func normalizeMACSlice(in []string) []string {
	out := make([]string, len(in))
	for i, m := range in {
		out[i] = strings.ToLower(strings.TrimSpace(m))
	}
	return config.SortedUnique(out)
}

func (s *Syncer) routeSpec() resourceSpec[config.Route, unifi.Routing] {
	return resourceSpec[config.Route, unifi.Routing]{
		kind:      "route",
		list:      func(ctx context.Context) ([]unifi.Routing, error) { return s.client.ListRouting(ctx, s.cfg.Site) },
		keyCfg:    func(c config.Route) string { return c.Name },
		keyLive:   func(l unifi.Routing) string { return l.Name },
		isSystem:  func(l unifi.Routing) bool { return l.Hidden || l.NoDelete },
		canDelete: func(l unifi.Routing) bool { return !l.Hidden && !l.NoDelete },
		idLive:    func(l unifi.Routing) string { return l.ID },
		create: func(ctx context.Context, d *unifi.Routing) (*unifi.Routing, error) {
			return s.client.CreateRouting(ctx, s.cfg.Site, d)
		},
		update: func(ctx context.Context, d *unifi.Routing) (*unifi.Routing, error) {
			return s.client.UpdateRouting(ctx, s.cfg.Site, d)
		},
		delete: func(ctx context.Context, id string) error { return s.client.DeleteRouting(ctx, s.cfg.Site, id) },
		addUnmanaged: func(dst *config.Config, l unifi.Routing) {
			dst.Routes = append(dst.Routes, config.Route{
				Name:     l.Name,
				Enabled:  new(l.Enabled),
				Type:     l.Type,
				Route:    l.StaticRouteNetwork,
				Nexthop:  strPtrIfNonEmpty(l.StaticRouteNexthop),
				Distance: intPtrIfNonZero(l.StaticRouteDistance),
				RouteIf:  strPtrIfNonEmpty(l.StaticRouteInterface),
				Kind:     l.StaticRouteType,
			})
		},
		buildNew: func(c config.Route) (*unifi.Routing, error) {
			r := unifi.Routing{Name: c.Name, Enabled: true, Type: "static-route"}
			applyRouteFields(c, &r)
			return &r, nil
		},
		apply: func(c config.Route, l *unifi.Routing) ([]string, error) {
			return applyRouteFields(c, l), nil
		},
	}
}

func applyRouteFields(c config.Route, l *unifi.Routing) []string {
	var diffs []string
	diffPtr(&diffs, "enabled", c.Enabled, &l.Enabled, false)
	diffRequiredString(&diffs, "type", c.Type, &l.Type)
	diffRequiredString(&diffs, "static_route_network", c.Route, &l.StaticRouteNetwork)
	diffPtr(&diffs, "static_route_nexthop", c.Nexthop, &l.StaticRouteNexthop, false)
	diffPtr(&diffs, "static_route_distance", c.Distance, &l.StaticRouteDistance, false)
	diffPtr(&diffs, "static_route_interface", c.RouteIf, &l.StaticRouteInterface, false)
	diffRequiredString(&diffs, "static_route_type", c.Kind, &l.StaticRouteType)
	return diffs
}

func (s *Syncer) reconcileSiteSettings(ctx context.Context, report *DriftReport) error {
	ss := s.cfg.SiteSettings
	if err := syncSettingSingleton(ctx, s, report, "site_settings.mdns",
		nilSafe(ss, func(x *config.SiteSettings) *config.MDNSSettings { return x.MDNS }),
		func(ctx context.Context) (*unifi.SettingMdns, error) { return s.client.GetSettingMdns(ctx, s.cfg.Site) },
		func(ctx context.Context, v *unifi.SettingMdns) (*unifi.SettingMdns, error) {
			return s.client.UpdateSettingMdns(ctx, s.cfg.Site, v)
		},
		func(c *config.MDNSSettings, l *unifi.SettingMdns) []string {
			var d []string
			diffRequiredString(&d, "mode", c.Mode, &l.Mode)
			return d
		},
		func(dst *config.Config, l *unifi.SettingMdns) {
			ensureSiteSettings(dst).MDNS = &config.MDNSSettings{Mode: l.Mode}
		},
	); err != nil {
		return err
	}
	if err := syncSettingSingleton(ctx, s, report, "site_settings.ntp",
		nilSafe(ss, func(x *config.SiteSettings) *config.NTPSettings { return x.NTP }),
		func(ctx context.Context) (*unifi.SettingNtp, error) { return s.client.GetSettingNtp(ctx, s.cfg.Site) },
		func(ctx context.Context, v *unifi.SettingNtp) (*unifi.SettingNtp, error) {
			return s.client.UpdateSettingNtp(ctx, s.cfg.Site, v)
		},
		func(c *config.NTPSettings, l *unifi.SettingNtp) []string {
			var d []string
			diffRequiredString(&d, "setting_preference", c.Preference, &l.SettingPreference)
			diffPtr(&d, "ntp_server_1", c.Server1, &l.NtpServer1, false)
			diffPtr(&d, "ntp_server_2", c.Server2, &l.NtpServer2, false)
			diffPtr(&d, "ntp_server_3", c.Server3, &l.NtpServer3, false)
			diffPtr(&d, "ntp_server_4", c.Server4, &l.NtpServer4, false)
			return d
		},
		func(dst *config.Config, l *unifi.SettingNtp) {
			ensureSiteSettings(dst).NTP = &config.NTPSettings{
				Preference: l.SettingPreference,
				Server1:    strPtrIfNonEmpty(l.NtpServer1),
				Server2:    strPtrIfNonEmpty(l.NtpServer2),
				Server3:    strPtrIfNonEmpty(l.NtpServer3),
				Server4:    strPtrIfNonEmpty(l.NtpServer4),
			}
		},
	); err != nil {
		return err
	}
	if err := syncSettingSingleton(ctx, s, report, "site_settings.global_switch",
		nilSafe(ss, func(x *config.SiteSettings) *config.GlobalSwitchSettings { return x.GlobalSwitch }),
		func(ctx context.Context) (*unifi.SettingGlobalSwitch, error) {
			return s.client.GetSettingGlobalSwitch(ctx, s.cfg.Site)
		},
		func(ctx context.Context, v *unifi.SettingGlobalSwitch) (*unifi.SettingGlobalSwitch, error) {
			return s.client.UpdateSettingGlobalSwitch(ctx, s.cfg.Site, v)
		},
		func(c *config.GlobalSwitchSettings, l *unifi.SettingGlobalSwitch) []string {
			var d []string
			diffPtr(&d, "dhcp_snoop", c.DHCPSnoop, &l.DHCPSnoop, false)
			diffPtr(&d, "flowctrl_enabled", c.FlowctrlEnabled, &l.FlowctrlEnabled, false)
			diffPtr(&d, "jumboframe_enabled", c.JumboframeEnabled, &l.JumboframeEnabled, false)
			diffRequiredString(&d, "stp_version", c.STPVersion, &l.StpVersion)
			if c.SwitchExclusions != nil {
				diffStringSlice(&d, "switch_exclusions", normalizeMACSlice(c.SwitchExclusions), &l.SwitchExclusions)
			}
			return d
		},
		func(dst *config.Config, l *unifi.SettingGlobalSwitch) {
			ensureSiteSettings(dst).GlobalSwitch = &config.GlobalSwitchSettings{
				DHCPSnoop:         boolPtrIfTrue(l.DHCPSnoop),
				FlowctrlEnabled:   boolPtrIfTrue(l.FlowctrlEnabled),
				JumboframeEnabled: boolPtrIfTrue(l.JumboframeEnabled),
				STPVersion:        l.StpVersion,
				SwitchExclusions:  normalizeSlice(l.SwitchExclusions),
			}
		},
	); err != nil {
		return err
	}
	if err := syncSettingSingleton(ctx, s, report, "site_settings.mgmt",
		nilSafe(ss, func(x *config.SiteSettings) *config.MgmtSettings { return x.Mgmt }),
		func(ctx context.Context) (*unifi.SettingMgmt, error) { return s.client.GetSettingMgmt(ctx, s.cfg.Site) },
		func(ctx context.Context, v *unifi.SettingMgmt) (*unifi.SettingMgmt, error) {
			return s.client.UpdateSettingMgmt(ctx, s.cfg.Site, v)
		},
		func(c *config.MgmtSettings, l *unifi.SettingMgmt) []string {
			var d []string
			diffPtr(&d, "alert_enabled", c.AlertEnabled, &l.AlertEnabled, false)
			diffPtr(&d, "auto_upgrade", c.AutoUpgrade, &l.AutoUpgrade, false)
			diffPtr(&d, "auto_upgrade_hour", c.AutoUpgradeHour, &l.AutoUpgradeHour, false)
			diffPtr(&d, "led_enabled", c.LEDEnabled, &l.LedEnabled, false)
			diffPtr(&d, "x_ssh_enabled", c.SSHEnabled, &l.XSshEnabled, false)
			diffPtr(&d, "x_ssh_auth_password_enabled", c.SSHAuthPassword, &l.XSshAuthPasswordEnabled, false)
			diffPtr(&d, "x_ssh_username", c.SSHUsername, &l.XSshUsername, false)
			if c.SSHKeys != nil {
				wantKeys := make([]unifi.SettingMgmtXSshKeys, 0, len(c.SSHKeys))
				for _, k := range c.SSHKeys {
					wantKeys = append(wantKeys, unifi.SettingMgmtXSshKeys{Name: k.Name, KeyType: k.Type, Key: k.Key})
				}
				if !sshKeysEqual(wantKeys, l.XSshKeys) {
					d = append(d, fmt.Sprintf("x_ssh_keys: %d -> %d", len(l.XSshKeys), len(wantKeys)))
					l.XSshKeys = wantKeys
				}
			}
			return d
		},
		func(dst *config.Config, l *unifi.SettingMgmt) {
			keys := make([]config.SSHKey, 0, len(l.XSshKeys))
			for _, k := range l.XSshKeys {
				keys = append(keys, config.SSHKey{Name: k.Name, Type: k.KeyType, Key: k.Key})
			}
			ensureSiteSettings(dst).Mgmt = &config.MgmtSettings{
				AlertEnabled:    boolPtrIfTrue(l.AlertEnabled),
				AutoUpgrade:     boolPtrIfTrue(l.AutoUpgrade),
				AutoUpgradeHour: intPtrIfNonZero(l.AutoUpgradeHour),
				LEDEnabled:      boolPtrIfTrue(l.LedEnabled),
				SSHEnabled:      boolPtrIfTrue(l.XSshEnabled),
				SSHAuthPassword: boolPtrIfTrue(l.XSshAuthPasswordEnabled),
				SSHUsername:     strPtrIfNonEmpty(l.XSshUsername),
				SSHKeys:         keys,
			}
		},
	); err != nil {
		return err
	}
	if err := syncSettingSingleton(ctx, s, report, "site_settings.rsyslogd",
		nilSafe(ss, func(x *config.SiteSettings) *config.RsyslogdSettings { return x.Rsyslogd }),
		func(ctx context.Context) (*unifi.SettingRsyslogd, error) {
			return s.client.GetSettingRsyslogd(ctx, s.cfg.Site)
		},
		func(ctx context.Context, v *unifi.SettingRsyslogd) (*unifi.SettingRsyslogd, error) {
			// Marshal with omitempty so null contents and empty netconsole_host/ip
			// are omitted; UniFi Network 11+ rejects them with api.err.InvalidPayload.
			payload := rsyslogdUpdatePayload{
				ID:                          v.ID,
				SiteID:                      v.SiteID,
				Key:                         unifi.SettingRsyslogdKey,
				Contents:                    v.Contents,
				Debug:                       v.Debug,
				Enabled:                     v.Enabled,
				IP:                          v.IP,
				LogAllContents:              v.LogAllContents,
				NetconsoleEnabled:           v.NetconsoleEnabled,
				NetconsoleHost:              v.NetconsoleHost,
				NetconsolePort:              v.NetconsolePort,
				Port:                        v.Port,
				ThisController:              v.ThisController,
				ThisControllerEncryptedOnly: v.ThisControllerEncryptedOnly,
			}
			if err := s.client.Put(ctx, fmt.Sprintf("s/%s/set/setting/rsyslogd", s.cfg.Site), payload, nil); err != nil {
				return nil, err
			}
			return v, nil
		},
		func(c *config.RsyslogdSettings, l *unifi.SettingRsyslogd) []string {
			var d []string
			diffPtr(&d, "enabled", c.Enabled, &l.Enabled, false)
			diffPtr(&d, "ip", c.IP, &l.IP, false)
			diffPtr(&d, "port", c.Port, &l.Port, false)
			diffPtr(&d, "log_all_contents", c.LogAllContents, &l.LogAllContents, false)
			diffStringSlice(&d, "contents", c.Contents, &l.Contents)
			diffPtr(&d, "this_controller", c.ThisController, &l.ThisController, false)
			diffPtr(&d, "this_controller_encrypted_only", c.ThisControllerEncryptedOnly, &l.ThisControllerEncryptedOnly, false)
			return d
		},
		func(dst *config.Config, l *unifi.SettingRsyslogd) {
			ensureSiteSettings(dst).Rsyslogd = &config.RsyslogdSettings{
				Enabled:                     boolPtrIfTrue(l.Enabled),
				IP:                          strPtrIfNonEmpty(l.IP),
				Port:                        intPtrIfNonZero(l.Port),
				LogAllContents:              boolPtrIfTrue(l.LogAllContents),
				Contents:                    normalizeSlice(l.Contents),
				ThisController:              boolPtrIfTrue(l.ThisController),
				ThisControllerEncryptedOnly: boolPtrIfTrue(l.ThisControllerEncryptedOnly),
			}
		},
	); err != nil {
		return err
	}
	if err := syncSettingSingleton(ctx, s, report, "site_settings.ips",
		nilSafe(ss, func(x *config.SiteSettings) *config.IPSSettings { return x.IPS }),
		func(ctx context.Context) (*unifi.SettingIps, error) { return s.client.GetSettingIps(ctx, s.cfg.Site) },
		func(ctx context.Context, v *unifi.SettingIps) (*unifi.SettingIps, error) {
			return s.client.UpdateSettingIps(ctx, s.cfg.Site, v)
		},
		func(c *config.IPSSettings, l *unifi.SettingIps) []string {
			var d []string
			diffRequiredString(&d, "ips_mode", c.Mode, &l.IPsMode)
			diffPtr(&d, "honeypot_enabled", c.HoneypotEnabled, &l.HoneypotEnabled, false)
			diffPtr(&d, "memory_optimized", c.MemoryOptimized, &l.MemoryOptimized, false)
			diffPtr(&d, "restrict_torrents", c.RestrictTorrents, &l.RestrictTorrents, false)
			diffStringSlice(&d, "enabled_categories", c.EnabledCategories, &l.EnabledCategories)
			return d
		},
		func(dst *config.Config, l *unifi.SettingIps) {
			ensureSiteSettings(dst).IPS = &config.IPSSettings{
				Mode:              l.IPsMode,
				HoneypotEnabled:   boolPtrIfTrue(l.HoneypotEnabled),
				MemoryOptimized:   boolPtrIfTrue(l.MemoryOptimized),
				RestrictTorrents:  boolPtrIfTrue(l.RestrictTorrents),
				EnabledCategories: normalizeSlice(l.EnabledCategories),
			}
		},
	); err != nil {
		return err
	}
	return syncSettingSingleton(ctx, s, report, "site_settings.country",
		nilSafe(ss, func(x *config.SiteSettings) *config.CountrySettings { return x.Country }),
		func(ctx context.Context) (*unifi.SettingCountry, error) {
			return s.client.GetSettingCountry(ctx, s.cfg.Site)
		},
		func(ctx context.Context, v *unifi.SettingCountry) (*unifi.SettingCountry, error) {
			return s.client.UpdateSettingCountry(ctx, s.cfg.Site, v)
		},
		func(c *config.CountrySettings, l *unifi.SettingCountry) []string {
			var d []string
			diffPtr(&d, "code", c.Code, &l.Code, false)
			return d
		},
		func(dst *config.Config, l *unifi.SettingCountry) {
			ensureSiteSettings(dst).Country = &config.CountrySettings{Code: intPtrIfNonZero(l.Code)}
		},
	)
}

func sshKeysEqual(a, b []unifi.SettingMgmtXSshKeys) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].KeyType != b[i].KeyType || a[i].Key != b[i].Key {
			return false
		}
	}
	return true
}

func ensureSiteSettings(dst *config.Config) *config.SiteSettings {
	if dst.SiteSettings == nil {
		dst.SiteSettings = &config.SiteSettings{}
	}
	return dst.SiteSettings
}

func nilSafe[T any](ss *config.SiteSettings, pick func(*config.SiteSettings) *T) *T {
	if ss == nil {
		return nil
	}
	return pick(ss)
}

type rsyslogdUpdatePayload struct {
	ID                          string   `json:"_id,omitempty"`
	SiteID                      string   `json:"site_id,omitempty"`
	Key                         string   `json:"key"`
	Contents                    []string `json:"contents,omitempty"`
	Debug                       bool     `json:"debug"`
	Enabled                     bool     `json:"enabled"`
	IP                          string   `json:"ip,omitempty"`
	LogAllContents              bool     `json:"log_all_contents"`
	NetconsoleEnabled           bool     `json:"netconsole_enabled"`
	NetconsoleHost              string   `json:"netconsole_host,omitempty"`
	NetconsolePort              int      `json:"netconsole_port,omitempty"`
	Port                        int      `json:"port,omitempty"`
	ThisController              bool     `json:"this_controller"`
	ThisControllerEncryptedOnly bool     `json:"this_controller_encrypted_only"`
}

func syncSettingSingleton[Cfg any, Live any](
	ctx context.Context,
	s *Syncer,
	report *DriftReport,
	name string,
	desired *Cfg,
	get func(context.Context) (*Live, error),
	update func(context.Context, *Live) (*Live, error),
	apply func(*Cfg, *Live) []string,
	setDrift func(*config.Config, *Live),
) error {
	live, err := get(ctx)
	if err != nil {
		return fmt.Errorf("get %s: %w", name, err)
	}
	if desired == nil {
		report.Unmanaged++
		setDrift(&report.Drift, live)
		slog.Info("unmanaged resource", "kind", name, "key", "site")
		return nil
	}
	updated := *live
	diffs := apply(desired, &updated)
	if len(diffs) == 0 {
		return nil
	}
	report.Updated++
	if s.diff || !s.update {
		s.writeLine("~ %s: %s", name, formatSummaryDiffs(diffs))
	}
	slog.Info("update planned", "kind", name, "changes", formatSummaryDiffs(diffs), "update", s.update)
	if s.update {
		if _, err := update(ctx, &updated); err != nil {
			return fmt.Errorf("update %s: %w", name, err)
		}
	}
	return nil
}
