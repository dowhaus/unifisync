package syncer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/dowhaus/apprun"
	"github.com/dowhaus/unifisync/internal/config"
	"github.com/dowhaus/unifisync/internal/protect"
	"github.com/dowhaus/unifisync/internal/syncer"
	"github.com/filipowm/go-unifi/v2/unifi"
	"go.yaml.in/yaml/v4"
)

type mockClient struct {
	groups       []unifi.FirewallGroup
	zones        []unifi.FirewallZone
	networks     []unifi.Network
	portProfiles []unifi.PortProfile
	userGroups   []unifi.UserGroup
	devices      []unifi.Device
	apGroups     []unifi.APGroup
	routes       []unifi.Routing
	users        []unifi.User
	dns          []unifi.DNSRecord
	wlans        []unifi.WLAN
	forwards     []unifi.PortForward
	trafficRules []map[string]any
	qosRules     []map[string]any
	policies     []unifi.FirewallZonePolicy

	mdnsSetting         unifi.SettingMdns
	ntpSetting          unifi.SettingNtp
	globalSwitchSetting unifi.SettingGlobalSwitch
	mgmtSetting         unifi.SettingMgmt
	rsyslogdSetting     unifi.SettingRsyslogd
	ipsSetting          unifi.SettingIps
	countrySetting      unifi.SettingCountry

	listGroupErr       error
	listZoneErr        error
	listNetErr         error
	listPortProfileErr error
	listUserGroupErr   error
	listDeviceErr      error
	listAPGroupErr     error
	listRouteErr       error
	listUserErr        error
	listDNSErr         error
	listWLANErr        error
	listFwdErr         error
	listTrafficRuleErr error
	listQoSRuleErr     error
	listPolicyErr      error

	getSettingErr    string
	updateSettingErr string

	createErr error
	updateErr error
	deleteErr error

	reorderCalls            []unifi.FirewallPolicyOrderUpdate
	reorderErr              error
	ignorePolicyIndexUpdate bool
	failPolicyListOnCall    int
	policyListCalls         int

	lastPutPath  string
	lastPutJSON  string
	lastPostPath string
	lastPostJSON string
	deletedPaths []string

	failGroupListOnCall       int
	groupListCalls            int
	failNetListOnCall         int
	netListCalls              int
	failPortProfileListOnCall int
	portProfileListCalls      int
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
	m.policyListCalls++
	if m.failPolicyListOnCall > 0 && m.policyListCalls == m.failPolicyListOnCall {
		return nil, errors.New("policy list reorder failure")
	}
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
			updated := *d
			if m.ignorePolicyIndexUpdate {
				updated.Index = m.policies[i].Index
			}
			m.policies[i] = updated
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

func (m *mockClient) ReorderFirewallPolicies(_ context.Context, _ string, d *unifi.FirewallPolicyOrderUpdate) ([]unifi.FirewallZonePolicy, error) {
	if m.reorderErr != nil {
		return nil, m.reorderErr
	}
	m.reorderCalls = append(m.reorderCalls, *d)
	idx := 10000
	for _, id := range d.BeforePredefinedIds {
		for i := range m.policies {
			if m.policies[i].ID == id {
				m.policies[i].Index = idx
				idx++
			}
		}
	}
	idx = 30000
	for _, id := range d.AfterPredefinedIds {
		for i := range m.policies {
			if m.policies[i].ID == id {
				m.policies[i].Index = idx
				idx++
			}
		}
	}
	return nil, nil
}

func (m *mockClient) ListPortProfile(_ context.Context, _ string) ([]unifi.PortProfile, error) {
	m.portProfileListCalls++
	if m.failPortProfileListOnCall > 0 && m.portProfileListCalls == m.failPortProfileListOnCall {
		return nil, errors.New("port profile list failure")
	}
	return slices.Clone(m.portProfiles), m.listPortProfileErr
}

func (m *mockClient) CreatePortProfile(_ context.Context, _ string, d *unifi.PortProfile) (*unifi.PortProfile, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "pp-" + cp.Name
	m.portProfiles = append(m.portProfiles, cp)
	return &cp, nil
}

func (m *mockClient) UpdatePortProfile(_ context.Context, _ string, d *unifi.PortProfile) (*unifi.PortProfile, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.portProfiles {
		if m.portProfiles[i].ID == d.ID {
			m.portProfiles[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeletePortProfile(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.portProfiles = slices.DeleteFunc(m.portProfiles, func(p unifi.PortProfile) bool { return p.ID == id })
	return nil
}

func (m *mockClient) ListDevice(_ context.Context, _ string) ([]unifi.Device, error) {
	return slices.Clone(m.devices), m.listDeviceErr
}

func (m *mockClient) ListUserGroup(_ context.Context, _ string) ([]unifi.UserGroup, error) {
	return slices.Clone(m.userGroups), m.listUserGroupErr
}

func (m *mockClient) CreateUserGroup(_ context.Context, _ string, d *unifi.UserGroup) (*unifi.UserGroup, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "ug-" + d.Name
	m.userGroups = append(m.userGroups, cp)
	return &cp, nil
}

func (m *mockClient) UpdateUserGroup(_ context.Context, _ string, d *unifi.UserGroup) (*unifi.UserGroup, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	return d, nil
}

func (m *mockClient) DeleteUserGroup(_ context.Context, _ string, _ string) error {
	return m.deleteErr
}

func (m *mockClient) Get(_ context.Context, apiPath string, _ any, respBody any) error {
	var data []map[string]any
	if strings.Contains(apiPath, "/qos-rules") {
		if m.listQoSRuleErr != nil {
			return m.listQoSRuleErr
		}
		data = m.qosRules
	} else {
		if m.listTrafficRuleErr != nil {
			return m.listTrafficRuleErr
		}
		data = m.trafficRules
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, respBody)
}

func (m *mockClient) Post(_ context.Context, apiPath string, reqBody any, respBody any) error {
	if m.createErr != nil {
		return m.createErr
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	m.lastPostPath = apiPath
	m.lastPostJSON = string(b)
	var item map[string]any
	if err := json.Unmarshal(b, &item); err == nil {
		if strings.Contains(apiPath, "/qos-rules") {
			if _, ok := item["_id"]; !ok {
				item["_id"] = "qos-new"
			}
			m.qosRules = append(m.qosRules, item)
		} else {
			if _, ok := item["_id"]; !ok {
				item["_id"] = "tr-new"
			}
			m.trafficRules = append(m.trafficRules, item)
		}
		if respBody != nil {
			out, err := json.Marshal(item)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(out, respBody); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *mockClient) Put(_ context.Context, apiPath string, reqBody any, respBody any) error {
	if m.updateErr != nil {
		return m.updateErr
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	if strings.HasSuffix(apiPath, "/set/setting/rsyslogd") {
		if m.updateSettingErr == "rsyslogd" {
			return errors.New("upd rsyslogd")
		}
		m.lastPutPath = apiPath
		m.lastPutJSON = string(b)
		var rs unifi.SettingRsyslogd
		if err := json.Unmarshal(b, &rs); err == nil {
			m.rsyslogdSetting = rs
		}
		return nil
	}
	m.lastPutPath = apiPath
	m.lastPutJSON = string(b)
	if respBody != nil {
		_ = json.Unmarshal(b, respBody)
	}
	var d unifi.Device
	if err := json.Unmarshal(b, &d); err == nil && d.ID != "" {
		for i := range m.devices {
			if m.devices[i].ID == d.ID {
				m.devices[i] = d
			}
		}
	}
	return nil
}

func (m *mockClient) Delete(_ context.Context, apiPath string, _ any, _ any) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.deletedPaths = append(m.deletedPaths, apiPath)
	return nil
}

func (m *mockClient) ListAPGroup(_ context.Context, _ string) ([]unifi.APGroup, error) {
	return slices.Clone(m.apGroups), m.listAPGroupErr
}

func (m *mockClient) CreateAPGroup(_ context.Context, _ string, d *unifi.APGroup) (*unifi.APGroup, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "apg-" + cp.Name
	m.apGroups = append(m.apGroups, cp)
	return &cp, nil
}

func (m *mockClient) UpdateAPGroup(_ context.Context, _ string, d *unifi.APGroup) (*unifi.APGroup, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.apGroups {
		if m.apGroups[i].ID == d.ID {
			m.apGroups[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteAPGroup(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.apGroups = slices.DeleteFunc(m.apGroups, func(g unifi.APGroup) bool { return g.ID == id })
	return nil
}

func (m *mockClient) ListRouting(_ context.Context, _ string) ([]unifi.Routing, error) {
	return slices.Clone(m.routes), m.listRouteErr
}

func (m *mockClient) CreateRouting(_ context.Context, _ string, d *unifi.Routing) (*unifi.Routing, error) {
	if m.createErr != nil {
		return nil, m.createErr
	}
	cp := *d
	cp.ID = "rt-" + cp.Name
	m.routes = append(m.routes, cp)
	return &cp, nil
}

func (m *mockClient) UpdateRouting(_ context.Context, _ string, d *unifi.Routing) (*unifi.Routing, error) {
	if m.updateErr != nil {
		return nil, m.updateErr
	}
	for i := range m.routes {
		if m.routes[i].ID == d.ID {
			m.routes[i] = *d
		}
	}
	return d, nil
}

func (m *mockClient) DeleteRouting(_ context.Context, _ string, id string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	m.routes = slices.DeleteFunc(m.routes, func(r unifi.Routing) bool { return r.ID == id })
	return nil
}

func (m *mockClient) GetSettingMdns(_ context.Context, _ string) (*unifi.SettingMdns, error) {
	if m.getSettingErr == "mdns" {
		return nil, errors.New("get mdns")
	}
	cp := m.mdnsSetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingMdns(_ context.Context, _ string, d *unifi.SettingMdns) (*unifi.SettingMdns, error) {
	if m.updateSettingErr == "mdns" {
		return nil, errors.New("upd mdns")
	}
	m.mdnsSetting = *d
	return d, nil
}

func (m *mockClient) GetSettingNtp(_ context.Context, _ string) (*unifi.SettingNtp, error) {
	if m.getSettingErr == "ntp" {
		return nil, errors.New("get ntp")
	}
	cp := m.ntpSetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingNtp(_ context.Context, _ string, d *unifi.SettingNtp) (*unifi.SettingNtp, error) {
	if m.updateSettingErr == "ntp" {
		return nil, errors.New("upd ntp")
	}
	m.ntpSetting = *d
	return d, nil
}

func (m *mockClient) GetSettingGlobalSwitch(_ context.Context, _ string) (*unifi.SettingGlobalSwitch, error) {
	if m.getSettingErr == "global_switch" {
		return nil, errors.New("get global_switch")
	}
	cp := m.globalSwitchSetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingGlobalSwitch(_ context.Context, _ string, d *unifi.SettingGlobalSwitch) (*unifi.SettingGlobalSwitch, error) {
	if m.updateSettingErr == "global_switch" {
		return nil, errors.New("upd global_switch")
	}
	m.globalSwitchSetting = *d
	return d, nil
}

func (m *mockClient) GetSettingMgmt(_ context.Context, _ string) (*unifi.SettingMgmt, error) {
	if m.getSettingErr == "mgmt" {
		return nil, errors.New("get mgmt")
	}
	cp := m.mgmtSetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingMgmt(_ context.Context, _ string, d *unifi.SettingMgmt) (*unifi.SettingMgmt, error) {
	if m.updateSettingErr == "mgmt" {
		return nil, errors.New("upd mgmt")
	}
	m.mgmtSetting = *d
	return d, nil
}

func (m *mockClient) GetSettingRsyslogd(_ context.Context, _ string) (*unifi.SettingRsyslogd, error) {
	if m.getSettingErr == "rsyslogd" {
		return nil, errors.New("get rsyslogd")
	}
	cp := m.rsyslogdSetting
	return &cp, nil
}

func (m *mockClient) GetSettingIps(_ context.Context, _ string) (*unifi.SettingIps, error) {
	if m.getSettingErr == "ips" {
		return nil, errors.New("get ips")
	}
	cp := m.ipsSetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingIps(_ context.Context, _ string, d *unifi.SettingIps) (*unifi.SettingIps, error) {
	if m.updateSettingErr == "ips" {
		return nil, errors.New("upd ips")
	}
	m.ipsSetting = *d
	return d, nil
}

func (m *mockClient) GetSettingCountry(_ context.Context, _ string) (*unifi.SettingCountry, error) {
	if m.getSettingErr == "country" {
		return nil, errors.New("get country")
	}
	cp := m.countrySetting
	return &cp, nil
}

func (m *mockClient) UpdateSettingCountry(_ context.Context, _ string, d *unifi.SettingCountry) (*unifi.SettingCountry, error) {
	if m.updateSettingErr == "country" {
		return nil, errors.New("upd country")
	}
	m.countrySetting = *d
	return d, nil
}

type mockProtectClient struct {
	cameras []protect.Camera
	lights  []protect.Light
	chimes  []protect.Chime
	sensors []protect.Sensor

	listCamErr   error
	listLightErr error
	listChimeErr error
	listSensErr  error
	patchErr     error
}

func (m *mockProtectClient) ListCameras(_ context.Context) ([]protect.Camera, error) {
	return slices.Clone(m.cameras), m.listCamErr
}

func (m *mockProtectClient) UpdateCamera(_ context.Context, id string, p protect.CameraPatch) (*protect.Camera, error) {
	if m.patchErr != nil {
		return nil, m.patchErr
	}
	for i := range m.cameras {
		if m.cameras[i].ID == id {
			if p.Name != nil {
				m.cameras[i].Name = *p.Name
			}
			return &m.cameras[i], nil
		}
	}
	return nil, nil
}

func (m *mockProtectClient) ListLights(_ context.Context) ([]protect.Light, error) {
	return slices.Clone(m.lights), m.listLightErr
}

func (m *mockProtectClient) UpdateLight(_ context.Context, id string, p protect.LightPatch) (*protect.Light, error) {
	if m.patchErr != nil {
		return nil, m.patchErr
	}
	for i := range m.lights {
		if m.lights[i].ID == id {
			if p.Name != nil {
				m.lights[i].Name = *p.Name
			}
			return &m.lights[i], nil
		}
	}
	return nil, nil
}

func (m *mockProtectClient) ListChimes(_ context.Context) ([]protect.Chime, error) {
	return slices.Clone(m.chimes), m.listChimeErr
}

func (m *mockProtectClient) UpdateChime(_ context.Context, id string, p protect.ChimePatch) (*protect.Chime, error) {
	if m.patchErr != nil {
		return nil, m.patchErr
	}
	for i := range m.chimes {
		if m.chimes[i].ID == id {
			if p.Volume != nil {
				m.chimes[i].Volume = *p.Volume
			}
			return &m.chimes[i], nil
		}
	}
	return nil, nil
}

func (m *mockProtectClient) ListSensors(_ context.Context) ([]protect.Sensor, error) {
	return slices.Clone(m.sensors), m.listSensErr
}

func (m *mockProtectClient) UpdateSensor(_ context.Context, id string, p protect.SensorPatch) (*protect.Sensor, error) {
	if m.patchErr != nil {
		return nil, m.patchErr
	}
	for i := range m.sensors {
		if m.sensors[i].ID == id {
			if p.Name != nil {
				m.sensors[i].Name = *p.Name
			}
			return &m.sensors[i], nil
		}
	}
	return nil, nil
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
		portProfiles: []unifi.PortProfile{
			{
				ID:                     "pp-1",
				Name:                   "IoTPort",
				NATiveNetworkID:        "net-1",
				ExcludedNetworkIDs:     []string{"net-def"},
				VoiceNetworkID:         "net-1",
				Forward:                "customize",
				TaggedVLANMgmt:         "custom",
				PoeMode:                "auto",
				Speed:                  1000,
				FullDuplex:             true,
				Autoneg:                true,
				Isolation:              true,
				StpPortMode:            true,
				PortKeepaliveEnabled:   true,
				LldpmedEnabled:         true,
				PortSecurityEnabled:    true,
				PortSecurityMACAddress: []string{"aa:bb:cc:dd:ee:01"},
			},
		},
		devices: []unifi.Device{
			{ID: "dev-unadopted", MAC: "00:00:00:00:00:99", Adopted: false},
			{
				ID:                         "dev-sw",
				MAC:                        "11:22:33:44:55:01",
				Adopted:                    true,
				Name:                       "CoreSwitch",
				Disabled:                   false,
				LedOverride:                "on",
				LedOverrideColor:           "#00ff00",
				LedOverrideColorBrightness: 80,
				FanModeOverride:            "quiet",
				JumboframeEnabled:          true,
				FlowctrlEnabled:            true,
				Type:                       "uap",
				BandsteeringMode:           "prefer_5g",
				PortOverrides: []unifi.DevicePortOverrides{
					{PortIDX: 2, Name: "Port2", PoeMode: "auto"},
					{
						PortIDX:         1,
						Name:            "HA-Green",
						PortProfileID:   "pp-1",
						NATiveNetworkID: "net-1",
						Forward:         "native",
						OpMode:          "switch",
						PoeMode:         "off",
						Autoneg:         true,
						StpPortMode:     true,
					},
				},
			},
		},
		apGroups: []unifi.APGroup{
			{ID: "apg-all", Name: "All APs", NoDelete: true},
			{ID: "apg-1", Name: "MainFloor", DeviceMACs: []string{"11:22:33:44:55:02"}},
		},
		routes: []unifi.Routing{
			{
				ID:                   "rt-1",
				Name:                 "HomelabStatic",
				Enabled:              true,
				Type:                 "static-route",
				StaticRouteNetwork:   "10.10.0.0/16",
				StaticRouteNexthop:   "192.168.70.2",
				StaticRouteDistance:  1,
				StaticRouteInterface: "LAN",
				StaticRouteType:      "nexthop-route",
			},
		},
		mdnsSetting: unifi.SettingMdns{Key: "mdns", Mode: "auto"},
		ntpSetting: unifi.SettingNtp{
			Key: "ntp", SettingPreference: "manual", NtpServer1: "time.cloudflare.com",
		},
		globalSwitchSetting: unifi.SettingGlobalSwitch{
			Key: "global_switch", DHCPSnoop: true, StpVersion: "rstp", SwitchExclusions: []string{"11:22:33:44:55:01"},
		},
		mgmtSetting: unifi.SettingMgmt{
			Key: "mgmt", AutoUpgrade: true, AutoUpgradeHour: 3, XSshEnabled: true, XSshUsername: "admin",
			XSshKeys: []unifi.SettingMgmtXSshKeys{{Name: "mac", KeyType: "ssh-ed25519", Key: "AAAA"}},
		},
		rsyslogdSetting: unifi.SettingRsyslogd{
			Key: "rsyslogd", Enabled: true, IP: "192.168.70.5", Port: 514, Contents: []string{"device", "client"},
		},
		ipsSetting: unifi.SettingIps{
			Key: "ips", IPsMode: "ids", HoneypotEnabled: true, EnabledCategories: []string{"malware"},
		},
		countrySetting: unifi.SettingCountry{Key: "country", Code: 840},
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
	mpc := &mockProtectClient{
		cameras: []protect.Camera{
			{
				ID: "cam-1", MAC: "AA:BB:CC:10:00:01", Name: "Driveway", IsMicEnabled: true, MicVolume: 80,
				VideoMode: "default", HDRType: "auto",
				OSDSettings:         &protect.CameraOSDSettings{IsNameEnabled: new(true)},
				LEDSettings:         &protect.CameraLEDSettings{IsEnabled: new(true), BlinkRate: new(0)},
				LCDMessage:          &protect.CameraLCDMessage{Type: "CUSTOM_MESSAGE", Text: "Hi", ResetAt: new(int64(0))},
				SmartDetectSettings: &protect.CameraSmartDetectConfig{ObjectTypes: []string{"person"}, AudioTypes: []string{"alrm"}},
			},
		},
		lights: []protect.Light{
			{
				ID: "l-1", MAC: "AA:BB:CC:10:00:02", Name: "Flood", IsLightForceEnabled: true,
				LightModeSettings:   &protect.LightModeSettings{Mode: "motion", EnableAt: "dark"},
				LightDeviceSettings: &protect.LightDeviceSettings{IsIndicatorEnabled: new(true), PIRDuration: new(30), PIRSensitivity: new(50), LEDLevel: new(100)},
			},
		},
		chimes:  []protect.Chime{{ID: "ch-1", MAC: "AA:BB:CC:10:00:03", Name: "Hall", Volume: 80, Enabled: true}},
		sensors: []protect.Sensor{{ID: "se-1", MAC: "AA:BB:CC:10:00:04", Name: "Door"}},
	}
	var out bytes.Buffer
	sum := runSummary(t)

	s, err := syncer.New(
		mc,
		&config.Config{
			URL:     "https://unifi.local",
			Site:    "default",
			Protect: &config.ProtectConfig{URL: "https://unvr.local"},
		},
		syncer.WithProtectClient(mpc),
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
	if snap.Counters["unmanaged"] != 26 {
		t.Fatalf("expected 26 unmanaged items, got %+v", snap.Counters)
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
	sAll, _ := syncer.New(mc, &config.Config{URL: "https://unifi.local", Site: "default"}, syncer.WithProtectClient(mpc), syncer.WithAllClients(true), syncer.WithSummary(allSum))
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
		syncer.WithProtectClient(mpc),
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
		devices: []unifi.Device{
			{
				ID: "dev-1", MAC: "11:22:33:44:55:01", Adopted: true, Name: "Switch",
				PortOverrides: []unifi.DevicePortOverrides{{PortIDX: 1, Name: "Uplink"}},
			},
		},
	}
	mpc := &mockProtectClient{
		cameras: []protect.Camera{{ID: "c1", MAC: "aa:bb:cc:10:00:01", Name: "Cam1", IsMicEnabled: true, MicVolume: 50}},
		lights:  []protect.Light{{ID: "l1", MAC: "aa:bb:cc:10:00:02", Name: "Light1"}},
		chimes:  []protect.Chime{{ID: "ch1", MAC: "aa:bb:cc:10:00:03", Name: "Chime1", Volume: 50, Enabled: true}},
		sensors: []protect.Sensor{{ID: "s1", MAC: "aa:bb:cc:10:00:04", Name: "Sensor1"}},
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
		PortProfiles: []config.PortProfile{
			{
				Name:                   "IoTPort",
				NativeNetwork:          sPtr("IoT"),
				ExcludedNetworks:       []string{"IoT"},
				VoiceNetwork:           sPtr("IoT"),
				Forward:                "customize",
				TaggedVLANMgmt:         "custom",
				POEMode:                "off",
				PortSecurityMACAddress: []string{"AA:BB:CC:DD:EE:01"},
			},
		},
		Devices: []config.Device{
			{
				MAC:  "11:22:33:44:55:01",
				Name: sPtr("CoreSwitch"),
				PortOverrides: []config.DevicePortOverride{
					{PortIDX: 1, Name: sPtr("Uplink2"), PortProfile: sPtr("IoTPort"), NativeNetwork: sPtr("IoT")},
					{PortIDX: 2, Name: sPtr("NewPort"), PortProfile: sPtr("IoTPort")},
				},
			},
		},
		APGroups: []config.APGroup{
			{Name: "Upstairs", DeviceMACs: []string{"11:22:33:44:55:02"}},
		},
		Routes: []config.Route{
			{Name: "Route1", Route: "10.20.0.0/16", Nexthop: sPtr("192.168.70.2"), Kind: "nexthop-route"},
		},
		SiteSettings: &config.SiteSettings{
			MDNS:         &config.MDNSSettings{Mode: "custom"},
			NTP:          &config.NTPSettings{Preference: "manual", Server1: sPtr("pool.ntp.org")},
			GlobalSwitch: &config.GlobalSwitchSettings{DHCPSnoop: &bTrue, SwitchExclusions: []string{"11:22:33:44:55:01"}},
			Mgmt: &config.MgmtSettings{
				AutoUpgrade: &bTrue,
				SSHKeys:     []config.SSHKey{{Name: "mac", Type: "ssh-ed25519", Key: "KEY"}},
			},
			Rsyslogd: &config.RsyslogdSettings{Enabled: &bTrue, IP: sPtr("192.168.70.5"), Port: new(514)},
			IPS:      &config.IPSSettings{Mode: "ips"},
			Country:  &config.CountrySettings{Code: new(840)},
		},
		Protect: &config.ProtectConfig{
			URL: "https://unvr.local",
			Cameras: []config.ProtectCamera{
				{
					MAC: "aa:bb:cc:10:00:01", Name: sPtr("Front"), IsMicEnabled: new(false), MicVolume: new(90),
					VideoMode: "highFps", HDRType: "on",
					OSDSettings:         &protect.CameraOSDSettings{IsNameEnabled: new(true)},
					LEDSettings:         &protect.CameraLEDSettings{IsEnabled: new(true)},
					LCDMessage:          &protect.CameraLCDMessage{Type: "CUSTOM_MESSAGE", Text: "Hey"},
					SmartDetectSettings: &protect.CameraSmartDetectConfig{ObjectTypes: []string{"person"}},
				},
			},
			Lights: []config.ProtectLight{
				{
					MAC: "aa:bb:cc:10:00:02", Name: sPtr("Drive"), IsLightForceEnabled: new(true),
					LightModeSettings:   &protect.LightModeSettings{Mode: "motion"},
					LightDeviceSettings: &protect.LightDeviceSettings{LEDLevel: new(90)},
				},
			},
			Chimes:  []config.ProtectChime{{MAC: "aa:bb:cc:10:00:03", Name: sPtr("Hall2"), Volume: new(90), Enabled: new(false)}},
			Sensors: []config.ProtectSensor{{MAC: "aa:bb:cc:10:00:04", Name: sPtr("Garage")}},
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
		syncer.WithProtectClient(mpc),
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
	if len(mc.networks) != 1 || len(mc.portProfiles) != 1 || len(mc.apGroups) != 1 || len(mc.routes) != 1 || len(mc.users) != 1 || len(mc.dns) != 1 || len(mc.wlans) != 1 || len(mc.forwards) != 1 || len(mc.policies) != 1 {
		t.Fatal("expected all resource types created in one run")
	}
	if mc.policies[0].Schedule.Mode != "ALWAYS" {
		t.Fatalf("expected created firewall policy schedule.mode=ALWAYS, got %q", mc.policies[0].Schedule.Mode)
	}
	if mc.devices[0].Name != "CoreSwitch" || mpc.cameras[0].Name != "Front" || mpc.lights[0].Name != "Drive" {
		t.Fatalf("expected device/protect updates applied")
	}

	// Verify Protect camera/light equality short-circuits (no diff when re-run with matching structs).
	mpc.cameras[0].OSDSettings = &protect.CameraOSDSettings{IsNameEnabled: new(true)}
	mpc.cameras[0].LEDSettings = &protect.CameraLEDSettings{IsEnabled: new(true)}
	mpc.cameras[0].LCDMessage = &protect.CameraLCDMessage{Type: "CUSTOM_MESSAGE", Text: "Hey"}
	mpc.cameras[0].SmartDetectSettings = &protect.CameraSmartDetectConfig{ObjectTypes: []string{"person"}}
	mpc.cameras[0].IsMicEnabled = false
	mpc.cameras[0].MicVolume = 90
	mpc.cameras[0].VideoMode = "highFps"
	mpc.cameras[0].HDRType = "on"
	mpc.lights[0].IsLightForceEnabled = true
	mpc.lights[0].LightModeSettings = &protect.LightModeSettings{Mode: "motion"}
	mpc.lights[0].LightDeviceSettings = &protect.LightDeviceSettings{LEDLevel: new(90)}
	mpc.chimes[0].Name = "Hall2"
	mpc.chimes[0].Volume = 90
	mpc.chimes[0].Enabled = false
	mpc.sensors[0].Name = "Garage"

	// Mutate config fields and verify in-place updates & secret diff redaction.
	cfg.FirewallGroups[0].Members = []string{"192.168.80.11"}
	cfg.FirewallZones[0].Networks = []string{"IoT"}
	cfg.Networks[0].DHCPDNS = []string{"1.1.1.1"}
	cfg.PortProfiles[0].Forward = "all"
	cfg.Devices[0].PortOverrides[0].Name = sPtr("Uplink3")
	cfg.APGroups[0].DeviceMACs = []string{"11:22:33:44:55:03"}
	cfg.Routes[0].Route = "10.30.0.0/16"
	cfg.SiteSettings.MDNS.Mode = "all"
	cfg.SiteSettings.NTP.Server1 = sPtr("time.apple.com")
	cfg.SiteSettings.GlobalSwitch.STPVersion = "stp"
	cfg.SiteSettings.Mgmt.SSHKeys = []config.SSHKey{{Name: "mac2", Type: "ssh-ed25519", Key: "KEY2"}}
	cfg.SiteSettings.Rsyslogd.Port = new(1514)
	cfg.SiteSettings.IPS.Mode = "ids"
	cfg.SiteSettings.Country.Code = new(124)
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
		syncer.WithProtectClient(mpc),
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

	// Delete paths for remaining resource types via minimal managed config + prune (devices stay intact).
	sDel, err := syncer.New(mc, &config.Config{URL: "https://u", Site: "default", FirewallGroups: cfg.FirewallGroups}, syncer.WithUpdate(true), syncer.WithPrune(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := sDel.Run(t.Context()); err != nil {
		t.Fatalf("prune delete run failed: %v", err)
	}
	if len(mc.networks) != 0 || len(mc.portProfiles) != 0 || len(mc.apGroups) != 0 || len(mc.routes) != 0 || len(mc.users) != 0 || len(mc.dns) != 0 || len(mc.wlans) != 0 || len(mc.forwards) != 0 || len(mc.policies) != 0 {
		t.Fatal("expected all user-created non-hardware resources deleted on prune")
	}
	if len(mc.devices) != 1 {
		t.Fatalf("expected hardware devices preserved on prune, got %d", len(mc.devices))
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
		{"load port profile", func(m *mockClient) { m.listPortProfileErr = errors.New("boom") }},
		{"phase1 reload group", func(m *mockClient) { m.failGroupListOnCall = 3 }},
		{"phase2 reload net", func(m *mockClient) { m.failNetListOnCall = 4 }},
		{"phase3 reload port profile", func(m *mockClient) { m.failPortProfileListOnCall = 5 }},
		{"list device", func(m *mockClient) { m.listDeviceErr = errors.New("boom") }},
		{"list ap group", func(m *mockClient) { m.listAPGroupErr = errors.New("boom") }},
		{"list route", func(m *mockClient) { m.listRouteErr = errors.New("boom") }},
		{"list client", func(m *mockClient) { m.listUserErr = errors.New("boom") }},
		{"list dns", func(m *mockClient) { m.listDNSErr = errors.New("boom") }},
		{"list wlan", func(m *mockClient) { m.listWLANErr = errors.New("boom") }},
		{"list forward", func(m *mockClient) { m.listFwdErr = errors.New("boom") }},
		{"list policy", func(m *mockClient) { m.listPolicyErr = errors.New("boom") }},
		{"get mdns", func(m *mockClient) { m.getSettingErr = "mdns" }},
		{"get ntp", func(m *mockClient) { m.getSettingErr = "ntp" }},
		{"get global_switch", func(m *mockClient) { m.getSettingErr = "global_switch" }},
		{"get mgmt", func(m *mockClient) { m.getSettingErr = "mgmt" }},
		{"get rsyslogd", func(m *mockClient) { m.getSettingErr = "rsyslogd" }},
		{"get ips", func(m *mockClient) { m.getSettingErr = "ips" }},
		{"get country", func(m *mockClient) { m.getSettingErr = "country" }},
		{"upd mdns", func(m *mockClient) { m.updateSettingErr = "mdns" }},
		{"upd ntp", func(m *mockClient) { m.updateSettingErr = "ntp" }},
		{"upd global_switch", func(m *mockClient) { m.updateSettingErr = "global_switch" }},
		{"upd mgmt", func(m *mockClient) { m.updateSettingErr = "mgmt" }},
		{"upd rsyslogd", func(m *mockClient) { m.updateSettingErr = "rsyslogd" }},
		{"upd ips", func(m *mockClient) { m.updateSettingErr = "ips" }},
		{"upd country", func(m *mockClient) { m.updateSettingErr = "country" }},
	}
	for _, tc := range listErrCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mc := &mockClient{}
			tc.setup(mc)
			cfg := &config.Config{
				URL: "https://u", Site: "default",
				SiteSettings: &config.SiteSettings{
					MDNS:         &config.MDNSSettings{Mode: "custom"},
					NTP:          &config.NTPSettings{Preference: "manual"},
					GlobalSwitch: &config.GlobalSwitchSettings{STPVersion: "stp"},
					Mgmt:         &config.MgmtSettings{AutoUpgrade: new(true)},
					Rsyslogd:     &config.RsyslogdSettings{Enabled: new(true)},
					IPS:          &config.IPSSettings{Mode: "ips"},
					Country:      &config.CountrySettings{Code: new(840)},
				},
			}
			if err := runWith(mc, cfg, syncer.WithUpdate(true)); err == nil {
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
		{"new port profile unknown net", &mockClient{}, config.Config{PortProfiles: []config.PortProfile{{Name: "pp", NativeNetwork: sPtr("missing")}}}},
		{"new port profile unknown excluded", &mockClient{}, config.Config{PortProfiles: []config.PortProfile{{Name: "pp", ExcludedNetworks: []string{"missing"}}}}},
		{"new port profile unknown voice", &mockClient{}, config.Config{PortProfiles: []config.PortProfile{{Name: "pp", VoiceNetwork: sPtr("missing")}}}},
		{"missing device hardware", &mockClient{}, config.Config{Devices: []config.Device{{MAC: "aa:bb:cc:dd:ee:01"}}}},
		{"upd device unknown profile", &mockClient{devices: []unifi.Device{{ID: "d1", MAC: "aa:bb:cc:dd:ee:01", Adopted: true}}}, config.Config{Devices: []config.Device{{MAC: "aa:bb:cc:dd:ee:01", PortOverrides: []config.DevicePortOverride{{PortIDX: 1, PortProfile: sPtr("missing")}}}}}},
		{"upd device unknown net", &mockClient{devices: []unifi.Device{{ID: "d1", MAC: "aa:bb:cc:dd:ee:01", Adopted: true}}}, config.Config{Devices: []config.Device{{MAC: "aa:bb:cc:dd:ee:01", PortOverrides: []config.DevicePortOverride{{PortIDX: 1, NativeNetwork: sPtr("missing")}}}}}},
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
	if err := runWith(&mockClient{deleteErr: errors.New("d"), groups: []unifi.FirewallGroup{{ID: "1", Name: "g"}, {ID: "2", Name: "keep", GroupType: "address-group"}}}, &config.Config{
		URL: "https://u", Site: "default", FirewallGroups: []config.FirewallGroup{{Name: "keep", GroupType: "address-group"}},
	}, syncer.WithUpdate(true), syncer.WithPrune(true)); err == nil || !strings.Contains(err.Error(), "delete firewall_group") {
		t.Fatalf("expected delete error, got %v", err)
	}

	// Strict error on failed phase updates.
	if err := runWith(&mockClient{createErr: errors.New("c")}, &config.Config{
		URL: "https://u", Site: "default", Clients: []config.Client{{MAC: "aa:bb:cc:dd:ee:01"}},
	}, syncer.WithUpdate(true)); err == nil {
		t.Fatal("expected phase2 create error")
	}

	// Protect error paths & equality edge cases.
	for _, tc := range []struct {
		name string
		mpc  *mockProtectClient
		cfg  config.ProtectConfig
	}{
		{"list cam", &mockProtectClient{listCamErr: errors.New("c")}, config.ProtectConfig{}},
		{"list light", &mockProtectClient{listLightErr: errors.New("l")}, config.ProtectConfig{}},
		{"list chime", &mockProtectClient{listChimeErr: errors.New("ch")}, config.ProtectConfig{}},
		{"list sensor", &mockProtectClient{listSensErr: errors.New("s")}, config.ProtectConfig{}},
		{"missing cam", &mockProtectClient{}, config.ProtectConfig{Cameras: []config.ProtectCamera{{MAC: "aa:bb:cc:00:00:01"}}}},
		{"patch err", &mockProtectClient{patchErr: errors.New("p"), cameras: []protect.Camera{{ID: "1", MAC: "aa:bb:cc:00:00:01"}}}, config.ProtectConfig{Cameras: []config.ProtectCamera{{MAC: "aa:bb:cc:00:00:01", Name: sPtr("N")}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &config.Config{Protect: &tc.cfg}
			s, err := syncer.New(nil, cfg, syncer.WithProtectClient(tc.mpc), syncer.WithUpdate(true))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Run(t.Context()); err == nil {
				t.Fatalf("expected protect error for %s", tc.name)
			}
		})
	}

	// Protect dry-run diff + nil nested field comparison (ptrOptEqual a!=nil && b==nil).
	var dryOut bytes.Buffer
	sDryProt, _ := syncer.New(
		nil,
		&config.Config{
			Protect: &config.ProtectConfig{
				URL: "https://unvr.local",
				Cameras: []config.ProtectCamera{
					{
						MAC:         "aa:bb:cc:00:00:01",
						OSDSettings: &protect.CameraOSDSettings{IsNameEnabled: new(true)},
					},
				},
			},
		},
		syncer.WithProtectClient(&mockProtectClient{
			cameras: []protect.Camera{{
				ID:          "1",
				MAC:         "aa:bb:cc:00:00:01",
				OSDSettings: &protect.CameraOSDSettings{},
			}},
		}),
		syncer.WithDiff(true),
		syncer.WithOutput(&dryOut),
	)
	if err := sDryProt.Run(t.Context()); err != nil || !strings.Contains(dryOut.String(), "osd_settings changed") {
		t.Fatalf("expected dry-run protect diff, got %q err=%v", dryOut.String(), err)
	}
}

func TestFirewallPolicyOrderingAndDriftFormat(t *testing.T) {
	t.Parallel()

	mc := &mockClient{
		zones: []unifi.FirewallZone{
			{ID: "z-cam", Name: "Cameras"},
			{ID: "z-gw", Name: "Gateway"},
			{ID: "z-iot", Name: "IOT"},
		},
		policies: []unifi.FirewallZonePolicy{
			{
				ID: "p-block", Name: "Cameras to Gateway Block", Enabled: true, Action: "BLOCK", IPVersion: "BOTH",
				Protocol: "all", ConnectionStateType: "ALL", Index: 10001,
				Source:      unifi.FirewallZonePolicySource{ZoneID: "z-cam", MatchingTarget: "ANY"},
				Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY"},
			},
			{
				ID: "p-allow", Name: "Cameras to Gateway Allow", Enabled: true, Action: "ALLOW", IPVersion: "BOTH",
				Protocol: "tcp", ConnectionStateType: "ALL", Index: 10000,
				Source:      unifi.FirewallZonePolicySource{ZoneID: "z-cam", MatchingTarget: "ANY"},
				Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY"},
			},
			{
				ID: "p-extra", Name: "Cameras to Gateway Gap", Enabled: true, Action: "ALLOW", IPVersion: "BOTH",
				Protocol: "udp", ConnectionStateType: "ALL", Index: 10005,
				Source:      unifi.FirewallZonePolicySource{ZoneID: "z-cam", MatchingTarget: "ANY"},
				Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY"},
			},
			{
				ID: "p-iot-zero", Name: "IOT Zero Index", Enabled: true, Action: "ALLOW", IPVersion: "BOTH",
				Protocol: "tcp", ConnectionStateType: "ALL", Index: 0,
				Source:      unifi.FirewallZonePolicySource{ZoneID: "z-iot", MatchingTarget: "ANY"},
				Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY"},
			},
			{
				ID: "p-iot-first", Name: "IOT First", Enabled: true, Action: "ALLOW", IPVersion: "BOTH",
				Protocol: "udp", ConnectionStateType: "ALL", Index: 10000,
				Source:      unifi.FirewallZonePolicySource{ZoneID: "z-iot", MatchingTarget: "ANY"},
				Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY"},
			},
		},
	}

	// Empty config drift dump sorts policies by (source.zone, destination.zone, index, name)
	// and omits sequential 10000+ indices while preserving non-sequential indices like 10005.
	var diffOut bytes.Buffer
	sDiff, err := syncer.New(mc, &config.Config{URL: "https://unifi.local", Site: "default"}, syncer.WithDiff(true), syncer.WithOutput(&diffOut))
	if err != nil {
		t.Fatal(err)
	}
	if err := sDiff.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	idxYAML := strings.Index(diffOut.String(), "firewall_policies:")
	if idxYAML < 0 {
		t.Fatalf("missing firewall_policies in drift output:\n%s", diffOut.String())
	}
	var parsed config.Config
	if err := yaml.Unmarshal([]byte(diffOut.String()[idxYAML:]), &parsed); err != nil {
		t.Fatalf("unmarshal drift YAML: %v", err)
	}
	gotNames := make([]string, 0, len(parsed.FirewallPolicies))
	for _, p := range parsed.FirewallPolicies {
		gotNames = append(gotNames, p.Name)
	}
	wantNames := []string{
		"Cameras to Gateway Allow",
		"Cameras to Gateway Block",
		"Cameras to Gateway Gap",
		"IOT Zero Index",
		"IOT First",
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("got sorted drift order %v, want %v", gotNames, wantNames)
	}
	if parsed.FirewallPolicies[0].Index != nil || parsed.FirewallPolicies[1].Index != nil || parsed.FirewallPolicies[4].Index != nil {
		t.Fatalf("expected sequential 10000+ indices to be omitted, got %+v", parsed.FirewallPolicies)
	}
	if parsed.FirewallPolicies[2].Index == nil || *parsed.FirewallPolicies[2].Index != 10005 {
		t.Fatalf("expected non-sequential index 10005 to be preserved, got %+v", parsed.FirewallPolicies[2].Index)
	}

	// Managing rules with omitted Index derives indices from YAML list position; reordering updates live indices.
	cfgManaged := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		FirewallPolicies: []config.FirewallPolicy{
			{
				Name: "Cameras to Gateway Block", Enabled: new(true), Action: "BLOCK", IPVersion: "BOTH",
				Protocol: "all", ConnectionStateType: "ALL",
				Source:      config.FirewallEndpoint{Zone: "Cameras", MatchingTarget: "ANY"},
				Destination: config.FirewallEndpoint{Zone: "Gateway", MatchingTarget: "ANY"},
			},
			{
				Name: "Cameras to Gateway Allow", Enabled: new(true), Action: "ALLOW", IPVersion: "BOTH",
				Protocol: "tcp", ConnectionStateType: "ALL",
				Source:      config.FirewallEndpoint{Zone: "Cameras", MatchingTarget: "ANY"},
				Destination: config.FirewallEndpoint{Zone: "Gateway", MatchingTarget: "ANY"},
			},
		},
	}
	sUpd, err := syncer.New(mc, cfgManaged, syncer.WithUpdate(true), syncer.WithDiff(true), syncer.WithOutput(new(bytes.Buffer)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sUpd.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, p := range mc.policies {
		if p.Name == "Cameras to Gateway Block" && p.Index != 10000 {
			t.Fatalf("expected Block moved to 10000, got %d", p.Index)
		}
		if p.Name == "Cameras to Gateway Allow" && p.Index != 10001 {
			t.Fatalf("expected Allow moved to 10001, got %d", p.Index)
		}
	}

	// Non-increasing explicit index fails Run cleanly.
	badCfg := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		FirewallPolicies: []config.FirewallPolicy{
			{Name: "P1", Index: new(10005), Source: config.FirewallEndpoint{Zone: "Cameras"}, Destination: config.FirewallEndpoint{Zone: "Gateway"}},
			{Name: "P2", Index: new(10004), Source: config.FirewallEndpoint{Zone: "Cameras"}, Destination: config.FirewallEndpoint{Zone: "Gateway"}},
		},
	}
	sBad, err := syncer.New(mc, badCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := sBad.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "must follow preceding index") {
		t.Fatalf("expected ordering error, got %v", err)
	}

	// Drift snapshot with unmanaged DNS and zero unmanaged firewall policies returns cleanly.
	sNoPolDrift, err := syncer.New(
		&mockClient{dns: []unifi.DNSRecord{{ID: "d1", Key: "a.dowhaus.com", RecordType: "A", Value: "1.2.3.4", Enabled: true}}},
		&config.Config{URL: "https://unifi.local", Site: "default"},
		syncer.WithDiff(true),
		syncer.WithOutput(errWriter{}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sNoPolDrift.Run(t.Context()); err != nil {
		t.Fatal(err)
	}

	// Safety net refuses pruning when zero managed resources are configured.
	sEmptyPrune, err := syncer.New(mc, &config.Config{URL: "https://unifi.local", Site: "default"}, syncer.WithUpdate(true), syncer.WithPrune(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := sEmptyPrune.Run(t.Context()); err == nil || !strings.Contains(err.Error(), "zero managed resources") {
		t.Fatalf("expected empty-config prune guard error, got %v", err)
	}

	// Summary records apply mode cleanly without pruning.
	sumApply := runSummary(t)
	sApplyNoPrune, err := syncer.New(
		&mockClient{dns: []unifi.DNSRecord{{ID: "d1", Key: "a.dowhaus.com", RecordType: "A", Value: "1.2.3.4", Enabled: true}}},
		&config.Config{
			URL:        "https://unifi.local",
			Site:       "default",
			DNSRecords: []config.DNSRecord{{Key: "a.dowhaus.com", RecordType: "A", Value: "1.2.3.4"}},
		},
		syncer.WithUpdate(true),
		syncer.WithSummary(sumApply),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sApplyNoPrune.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if sumApply.Snapshot().Counters["managed"] != 1 {
		t.Fatalf("expected managed=1 counter, got %+v", sumApply.Snapshot().Counters)
	}

	// Summary records apply+delete-unmanaged mode cleanly when prune is active.
	sumPrune := runSummary(t)
	sApplyPrune, err := syncer.New(
		&mockClient{dns: []unifi.DNSRecord{{ID: "d1", Key: "a.dowhaus.com", RecordType: "A", Value: "1.2.3.4", Enabled: true}}},
		&config.Config{
			URL:        "https://unifi.local",
			Site:       "default",
			DNSRecords: []config.DNSRecord{{Key: "a.dowhaus.com", RecordType: "A", Value: "1.2.3.4"}},
		},
		syncer.WithUpdate(true),
		syncer.WithPrune(true),
		syncer.WithSummary(sumPrune),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sApplyPrune.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write err") }

func TestProtectNormalizeLiveMACFallback(t *testing.T) {
	var out bytes.Buffer
	s, err := syncer.New(
		&mockClient{},
		&config.Config{
			URL:     "https://unifi.local",
			Site:    "default",
			Protect: &config.ProtectConfig{URL: "https://protect.local"},
		},
		syncer.WithProtectClient(&mockProtectClient{
			cameras: []protect.Camera{{ID: "c1", MAC: "INVALID-MAC", Name: "Cam"}},
		}),
		syncer.WithDiff(true),
		syncer.WithOutput(&out),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "invalid-mac") {
		t.Fatalf("expected fallback lowercased mac in output, got:\n%s", out.String())
	}
}

func TestProtectOptionalUnadoptedCamera(t *testing.T) {
	s, err := syncer.New(
		&mockClient{},
		&config.Config{
			URL:  "https://unifi.local",
			Site: "default",
			Protect: &config.ProtectConfig{
				URL: "https://protect.local",
				Cameras: []config.ProtectCamera{
					{MAC: "ea:3e:09:d3:00:99", Optional: true},
				},
			},
		},
		syncer.WithProtectClient(&mockProtectClient{}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("expected optional unadopted camera to be skipped, got: %v", err)
	}
}

func TestUpdateDevicePayloadAndDebugLog(t *testing.T) {
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	portName := "Port 4"
	nativeNet := "LAN"
	trueVal := true
	mc := &mockClient{
		networks: []unifi.Network{{ID: "net-lan", Name: "LAN"}},
		devices: []unifi.Device{
			{ID: "sw1", MAC: "74:fa:29:25:38:55", Adopted: true, Type: "usw"},
		},
	}
	s, err := syncer.New(
		mc,
		&config.Config{
			URL:  "https://unifi.local",
			Site: "default",
			Devices: []config.Device{{
				MAC:              "74:fa:29:25:38:55",
				BandsteeringMode: "prefer_5g",
				PortOverrides: []config.DevicePortOverride{{
					PortIDX:        4,
					Name:           &portName,
					NativeNetwork:  &nativeNet,
					Forward:        "customize",
					POEMode:        "auto",
					Autoneg:        &trueVal,
					STPPortMode:    &trueVal,
					LLDPMedEnabled: &trueVal,
				}},
			}},
		},
		syncer.WithUpdate(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mc.lastPutPath != "s/default/rest/device/sw1" {
		t.Fatalf("unexpected PUT path: %q", mc.lastPutPath)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(mc.lastPutJSON), &payload); err != nil {
		t.Fatalf("invalid PUT JSON: %v", err)
	}
	for _, forbidden := range []string{
		"mbb_overrides", "config_network", "ether_lighting",
		"nut_server", "rps_override", "adopted", "state", "bandsteering_mode",
	} {
		if _, exists := payload[forbidden]; exists {
			t.Errorf("PUT payload must not include %q, got: %s", forbidden, mc.lastPutJSON)
		}
	}
	if _, ok := payload["port_overrides"]; !ok {
		t.Errorf("expected port_overrides in PUT payload, got: %s", mc.lastPutJSON)
	}
	if !strings.Contains(logBuf.String(), "updating device") || !strings.Contains(logBuf.String(), "port_overrides") {
		t.Errorf("expected debug log with serialized payload, got: %s", logBuf.String())
	}
}

func TestUpdateUAPBandsteering(t *testing.T) {
	mc := &mockClient{
		devices: []unifi.Device{{ID: "ap1", MAC: "aa:bb:cc:dd:ee:01", Adopted: true, Type: "uap"}},
	}
	s, err := syncer.New(
		mc,
		&config.Config{
			URL:     "https://unifi.local",
			Site:    "default",
			Devices: []config.Device{{MAC: "aa:bb:cc:dd:ee:01", BandsteeringMode: "prefer_5g"}},
		},
		syncer.WithUpdate(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mc.lastPutJSON, `"bandsteering_mode":"prefer_5g"`) {
		t.Errorf("expected bandsteering_mode in UAP PUT payload, got: %s", mc.lastPutJSON)
	}
	if strings.Contains(mc.lastPutJSON, "mbb_overrides") {
		t.Errorf("unexpected mbb_overrides in UAP PUT payload: %s", mc.lastPutJSON)
	}

	mcErr := &mockClient{
		devices:   []unifi.Device{{ID: "ap1", MAC: "aa:bb:cc:dd:ee:01", Adopted: true, Type: "uap"}},
		updateErr: errors.New("put failed"),
	}
	sErr, err := syncer.New(
		mcErr,
		&config.Config{
			URL:     "https://unifi.local",
			Site:    "default",
			Devices: []config.Device{{MAC: "aa:bb:cc:dd:ee:01", BandsteeringMode: "equal"}},
		},
		syncer.WithUpdate(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sErr.Run(t.Context()); err == nil {
		t.Fatal("expected error when device PUT fails")
	}
}

func TestUserGroupAndWLANUserGroup(t *testing.T) {
	up := 500
	down := -1
	ugName := "Guest-Slow"
	netName := "Isolated"
	mc := &mockClient{
		networks: []unifi.Network{{ID: "net1", Name: "Isolated"}},
		userGroups: []unifi.UserGroup{
			{ID: "ug-upd", Name: "Existing", QOSRateMaxUp: 1000, QOSRateMaxDown: 1000},
			{ID: "ug-extra", Name: "Extra", QOSRateMaxUp: 250},
		},
	}
	var diffOut bytes.Buffer
	sDiff, err := syncer.New(
		mc,
		&config.Config{URL: "https://unifi.local", Site: "default"},
		syncer.WithDiff(true),
		syncer.WithOutput(&diffOut),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sDiff.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diffOut.String(), "Extra") {
		t.Fatalf("expected unmanaged user_group in diff output, got:\n%s", diffOut.String())
	}
	s, err := syncer.New(
		mc,
		&config.Config{
			URL:  "https://unifi.local",
			Site: "default",
			UserGroups: []config.UserGroup{
				{Name: "Guest-Slow", QOSRateMaxUp: &up, QOSRateMaxDown: &down},
				{Name: "Existing", QOSRateMaxUp: &up, QOSRateMaxDown: &down},
			},
			Networks: []config.Network{
				{Name: "Isolated", UserGroup: &ugName},
			},
			Clients: []config.Client{
				{MAC: "aa:bb:cc:dd:ee:10", UserGroup: &ugName},
			},
			WLANs: []config.WLAN{
				{Name: "Dowhaus-Guest", Network: &netName, UserGroup: &ugName},
			},
		},
		syncer.WithUpdate(true),
		syncer.WithPrune(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}

	missingUG := "Missing-UG"
	errCases := []struct {
		name string
		mc   *mockClient
		cfg  *config.Config
	}{
		{
			name: "list user groups error",
			mc:   &mockClient{listUserGroupErr: errors.New("list ug failed")},
			cfg:  &config.Config{URL: "https://unifi.local", Site: "default"},
		},
		{
			name: "create user group error",
			mc:   &mockClient{createErr: errors.New("create ug failed")},
			cfg: &config.Config{
				URL:        "https://unifi.local",
				Site:       "default",
				UserGroups: []config.UserGroup{{Name: "Guest-Slow", QOSRateMaxUp: &up}},
			},
		},
		{
			name: "network unknown user_group",
			mc:   &mockClient{},
			cfg: &config.Config{
				URL:      "https://unifi.local",
				Site:     "default",
				Networks: []config.Network{{Name: "Isolated", UserGroup: &missingUG}},
			},
		},
		{
			name: "client unknown user_group",
			mc:   &mockClient{},
			cfg: &config.Config{
				URL:     "https://unifi.local",
				Site:    "default",
				Clients: []config.Client{{MAC: "aa:bb:cc:dd:ee:10", UserGroup: &missingUG}},
			},
		},
		{
			name: "wlan unknown user_group",
			mc:   &mockClient{networks: []unifi.Network{{ID: "net1", Name: "Isolated"}}},
			cfg: &config.Config{
				URL:   "https://unifi.local",
				Site:  "default",
				WLANs: []config.WLAN{{Name: "Dowhaus-Guest", Network: &netName, UserGroup: &missingUG}},
			},
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			sErr, err := syncer.New(tc.mc, tc.cfg, syncer.WithUpdate(true), syncer.WithOutput(new(bytes.Buffer)))
			if err != nil {
				t.Fatal(err)
			}
			if err := sErr.Run(t.Context()); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
		})
	}
}

func TestQoSRules(t *testing.T) {
	enabled := true
	down := 100000
	up := 500
	mc := &mockClient{
		networks: []unifi.Network{{ID: "net-iso", Name: "Isolated"}},
		qosRules: []map[string]any{
			{
				"_id":       "qos-existing",
				"name":      "Update QoS",
				"enabled":   true,
				"objective": "LIMIT",
				"source": map[string]any{
					"matching_target": "NETWORK",
					"network_ids":     []string{"net-iso"},
				},
				"destination": map[string]any{
					"matching_target": "ANY",
				},
			},
			{
				"_id":                 "qos-extra",
				"name":                "Unmanaged QoS",
				"enabled":             true,
				"objective":           "LIMIT",
				"download_limit_kbps": 50000,
				"upload_limit_kbps":   1000,
				"download_burst":      "OFF",
				"upload_burst":        "OFF",
				"source": map[string]any{
					"matching_target": "CLIENT",
					"client_macs":     []string{"AA:BB:CC:DD:EE:FF"},
				},
				"destination": map[string]any{
					"matching_target": "NETWORK",
					"network_ids":     []string{"net-iso", "net-unknown-id"},
					"ips":             []string{"1.1.1.1"},
				},
			},
		},
	}

	var diffOut bytes.Buffer
	sDiff, err := syncer.New(
		mc,
		&config.Config{URL: "https://unifi.local", Site: "default"},
		syncer.WithDiff(true),
		syncer.WithOutput(&diffOut),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sDiff.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diffOut.String(), "Unmanaged QoS") || !strings.Contains(diffOut.String(), "net-unknown-id") || !strings.Contains(diffOut.String(), "aa:bb:cc:dd:ee:ff") {
		t.Fatalf("expected unmanaged qos rule in diff output, got:\n%s", diffOut.String())
	}

	s, err := syncer.New(
		mc,
		&config.Config{
			URL:  "https://unifi.local",
			Site: "default",
			QoSRules: []config.QoSRule{
				{
					Name:              "Isolated VLAN Upload Limit (500 Kbps)",
					Enabled:           &enabled,
					Objective:         "LIMIT",
					DownloadLimitKbps: &down,
					UploadLimitKbps:   &up,
					DownloadBurst:     "OFF",
					UploadBurst:       "OFF",
					Source: config.QoSEndpoint{
						MatchingTarget: "NETWORK",
						Networks:       []string{"Isolated"},
					},
					Destination: config.QoSEndpoint{
						MatchingTarget: "ANY",
					},
				},
				{
					Name:            "Update QoS",
					UploadLimitKbps: &up,
					Source: config.QoSEndpoint{
						MatchingTarget: "CLIENT",
						ClientMACs:     []string{"AA:BB:CC:DD:EE:01"},
					},
					Destination: config.QoSEndpoint{
						MatchingTarget: "IP",
						IPs:            []string{"1.1.1.1"},
					},
				},
			},
		},
		syncer.WithUpdate(true),
		syncer.WithPrune(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mc.lastPostPath != "/proxy/network/v2/api/site/default/qos-rules" {
		t.Fatalf("unexpected POST path: %q", mc.lastPostPath)
	}
	if !strings.Contains(mc.lastPostJSON, `"network_ids":["net-iso"]`) || !strings.Contains(mc.lastPostJSON, `"upload_limit_kbps":500`) {
		t.Fatalf("unexpected POST payload: %s", mc.lastPostJSON)
	}
	if mc.lastPutPath != "/proxy/network/v2/api/site/default/qos-rules/qos-existing" {
		t.Fatalf("unexpected PUT path: %q", mc.lastPutPath)
	}
	if !slices.Contains(mc.deletedPaths, "/proxy/network/v2/api/site/default/qos-rules/qos-extra") {
		t.Fatalf("expected qos-extra to be pruned, got deletedPaths=%v", mc.deletedPaths)
	}

	errCases := []struct {
		name string
		mc   *mockClient
		cfg  *config.Config
	}{
		{
			name: "list qos rules error",
			mc:   &mockClient{listQoSRuleErr: errors.New("list qos failed")},
			cfg:  &config.Config{URL: "https://unifi.local", Site: "default"},
		},
		{
			name: "create qos rule error",
			mc:   &mockClient{createErr: errors.New("create qos failed")},
			cfg: &config.Config{
				URL:      "https://unifi.local",
				Site:     "default",
				QoSRules: []config.QoSRule{{Name: "New QoS"}},
			},
		},
		{
			name: "update qos rule error",
			mc: &mockClient{
				qosRules:  []map[string]any{{"_id": "q1", "name": "Existing", "enabled": true}},
				updateErr: errors.New("update qos failed"),
			},
			cfg: &config.Config{
				URL:      "https://unifi.local",
				Site:     "default",
				QoSRules: []config.QoSRule{{Name: "Existing", Objective: "PRIORITIZE"}},
			},
		},
		{
			name: "unknown source network on create",
			mc:   &mockClient{},
			cfg: &config.Config{
				URL:  "https://unifi.local",
				Site: "default",
				QoSRules: []config.QoSRule{{
					Name:   "Bad Source Net",
					Source: config.QoSEndpoint{MatchingTarget: "NETWORK", Networks: []string{"MissingNet"}},
				}},
			},
		},
		{
			name: "unknown destination network on create",
			mc:   &mockClient{},
			cfg: &config.Config{
				URL:  "https://unifi.local",
				Site: "default",
				QoSRules: []config.QoSRule{{
					Name:        "Bad Dest Net",
					Destination: config.QoSEndpoint{MatchingTarget: "NETWORK", Networks: []string{"MissingNet"}},
				}},
			},
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			sErr, err := syncer.New(tc.mc, tc.cfg, syncer.WithUpdate(true), syncer.WithOutput(new(bytes.Buffer)))
			if err != nil {
				t.Fatal(err)
			}
			if err := sErr.Run(t.Context()); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
		})
	}
}

func TestTrafficRules(t *testing.T) {
	enabled := true
	down := 100000
	up := 2000
	mc := &mockClient{
		networks: []unifi.Network{{ID: "net-stream", Name: "Streaming"}},
		trafficRules: []map[string]any{
			{
				"_id":             "tr-existing",
				"description":     "Update Me",
				"enabled":         true,
				"action":          "ALLOW",
				"matching_target": "INTERNET",
				"target_devices":  []map[string]any{{"type": "NETWORK", "network_id": "net-stream"}},
			},
			{
				"_id":             "tr-extra",
				"description":     "Unmanaged Rule",
				"enabled":         true,
				"action":          "ALLOW",
				"matching_target": "INTERNET",
				"target_devices": []map[string]any{
					{"type": "NETWORK", "network_id": "net-stream"},
					{"type": "NETWORK", "network_id": "net-unknown-id"},
					{"type": "CLIENT", "client_mac": "AA:BB:CC:DD:EE:FF"},
				},
				"bandwidth_limit": map[string]any{
					"enabled":             true,
					"download_limit_kbps": 50000,
					"upload_limit_kbps":   1000,
				},
			},
		},
	}

	var diffOut bytes.Buffer
	sDiff, err := syncer.New(
		mc,
		&config.Config{URL: "https://unifi.local", Site: "default"},
		syncer.WithDiff(true),
		syncer.WithOutput(&diffOut),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sDiff.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diffOut.String(), "Unmanaged Rule") || !strings.Contains(diffOut.String(), "net-unknown-id") {
		t.Fatalf("expected unmanaged traffic rule in diff output, got:\n%s", diffOut.String())
	}

	s, err := syncer.New(
		mc,
		&config.Config{
			URL:  "https://unifi.local",
			Site: "default",
			TrafficRules: []config.TrafficRule{
				{
					Description:    "Limit Streaming VLAN Upload",
					Enabled:        &enabled,
					Action:         "ALLOW",
					MatchingTarget: "INTERNET",
					TargetDevices: []config.TrafficRuleTarget{
						{Type: "NETWORK", Network: "Streaming"},
					},
					BandwidthLimit: &config.BandwidthLimit{
						Enabled:           &enabled,
						DownloadLimitKbps: &down,
						UploadLimitKbps:   &up,
					},
				},
				{
					Description: "Update Me",
					TargetDevices: []config.TrafficRuleTarget{
						{Type: "CLIENT", ClientMAC: "AA:BB:CC:DD:EE:01"},
					},
					BandwidthLimit: &config.BandwidthLimit{
						Enabled:         &enabled,
						UploadLimitKbps: &up,
					},
				},
			},
		},
		syncer.WithUpdate(true),
		syncer.WithPrune(true),
		syncer.WithOutput(new(bytes.Buffer)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if mc.lastPostPath != "/proxy/network/v2/api/site/default/trafficrules" {
		t.Fatalf("unexpected POST path: %q", mc.lastPostPath)
	}
	if !strings.Contains(mc.lastPostJSON, `"network_id":"net-stream"`) || !strings.Contains(mc.lastPostJSON, `"upload_limit_kbps":2000`) {
		t.Fatalf("unexpected POST payload: %s", mc.lastPostJSON)
	}
	if mc.lastPutPath != "/proxy/network/v2/api/site/default/trafficrules/tr-existing" {
		t.Fatalf("unexpected PUT path: %q", mc.lastPutPath)
	}
	if !slices.Contains(mc.deletedPaths, "/proxy/network/v2/api/site/default/trafficrules/tr-extra") {
		t.Fatalf("expected tr-extra to be pruned, got deletedPaths=%v", mc.deletedPaths)
	}

	errCases := []struct {
		name string
		mc   *mockClient
		cfg  *config.Config
	}{
		{
			name: "list traffic rules error",
			mc:   &mockClient{listTrafficRuleErr: errors.New("list tr failed")},
			cfg:  &config.Config{URL: "https://unifi.local", Site: "default"},
		},
		{
			name: "create traffic rule error",
			mc:   &mockClient{createErr: errors.New("create tr failed")},
			cfg: &config.Config{
				URL:          "https://unifi.local",
				Site:         "default",
				TrafficRules: []config.TrafficRule{{Description: "New Rule"}},
			},
		},
		{
			name: "update traffic rule error",
			mc: &mockClient{
				trafficRules: []map[string]any{{"_id": "tr1", "description": "Existing", "enabled": true}},
				updateErr:    errors.New("update tr failed"),
			},
			cfg: &config.Config{
				URL:          "https://unifi.local",
				Site:         "default",
				TrafficRules: []config.TrafficRule{{Description: "Existing", Action: "BLOCK"}},
			},
		},
		{
			name: "unknown network on create",
			mc:   &mockClient{},
			cfg: &config.Config{
				URL:  "https://unifi.local",
				Site: "default",
				TrafficRules: []config.TrafficRule{{
					Description:   "Bad Net",
					TargetDevices: []config.TrafficRuleTarget{{Type: "NETWORK", Network: "MissingNet"}},
				}},
			},
		},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			sErr, err := syncer.New(tc.mc, tc.cfg, syncer.WithUpdate(true), syncer.WithOutput(new(bytes.Buffer)))
			if err != nil {
				t.Fatal(err)
			}
			if err := sErr.Run(t.Context()); err == nil {
				t.Fatalf("%s: expected error", tc.name)
			}
		})
	}
}

func TestDevicePortAllowedNetworksAndTaggedVLANMgmt(t *testing.T) {
	mc := &mockClient{
		networks: []unifi.Network{
			{ID: "net-svc", Name: "Services"},
			{ID: "net-iot", Name: "IOT"},
			{ID: "net-cam", Name: "Cameras"},
			{ID: "net-nas", Name: "NAS"},
		},
		devices: []unifi.Device{{
			ID:      "dev-1",
			MAC:     "74:fa:29:25:38:55",
			Adopted: true,
			Type:    "usw",
			PortOverrides: []unifi.DevicePortOverrides{
				{PortIDX: 4, NATiveNetworkID: "net-svc", Forward: "customize"},
				{PortIDX: 8, NATiveNetworkID: "net-svc", Forward: "customize"},
			},
		}},
	}
	svc := "Services"
	cfg := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		Devices: []config.Device{{
			MAC: "74:fa:29:25:38:55",
			PortOverrides: []config.DevicePortOverride{
				{
					PortIDX:         4,
					NativeNetwork:   &svc,
					AllowedNetworks: []string{},
					Forward:         "customize",
					TaggedVLANMgmt:  "block_all",
				},
				{
					PortIDX:         8,
					AllowedNetworks: []string{"IOT"},
					Forward:         "customize",
					TaggedVLANMgmt:  "custom",
				},
			},
		}},
	}
	var out bytes.Buffer
	s, err := syncer.New(mc, cfg, syncer.WithUpdate(true), syncer.WithOutput(&out))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	got := mc.devices[0].PortOverrides
	if got[0].TaggedVLANMgmt != "block_all" {
		t.Fatalf("port 4 tagged_vlan_mgmt = %q, want block_all", got[0].TaggedVLANMgmt)
	}
	if got[1].TaggedVLANMgmt != "custom" || !slices.Equal(got[1].ExcludedNetworkIDs, []string{"net-cam", "net-nas"}) {
		t.Fatalf("port 8 got tagged_vlan_mgmt=%q excluded=%v", got[1].TaggedVLANMgmt, got[1].ExcludedNetworkIDs)
	}
	// Unknown allowed network must return an error.
	badCfg := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		Devices: []config.Device{{
			MAC: "74:fa:29:25:38:55",
			PortOverrides: []config.DevicePortOverride{{
				PortIDX:         8,
				AllowedNetworks: []string{"Missing"},
			}},
		}},
	}
	sBad, err := syncer.New(mc, badCfg, syncer.WithOutput(&out))
	if err != nil {
		t.Fatal(err)
	}
	if err := sBad.Run(t.Context()); err == nil {
		t.Fatal("expected error for unknown network in allowed_networks")
	}
}

func TestFirewallPolicyReorder(t *testing.T) {
	ptrInt := func(v int) *int { return &v }
	enabled := true
	cfg := &config.Config{
		URL:  "https://unifi.local",
		Site: "default",
		FirewallPolicies: []config.FirewallPolicy{
			{
				Name:                "allow-icmp",
				Enabled:             &enabled,
				Action:              "ALLOW",
				IPVersion:           "IPV4",
				Protocol:            "icmp",
				ConnectionStateType: "ALL",
				Index:               ptrInt(10000),
				Source:              config.FirewallEndpoint{Zone: "Services", MatchingTarget: "ANY", PortMatchingType: "ANY"},
				Destination:         config.FirewallEndpoint{Zone: "Gateway", MatchingTarget: "ANY", PortMatchingType: "ANY"},
			},
			{
				Name:                "block-all",
				Enabled:             &enabled,
				Action:              "BLOCK",
				IPVersion:           "BOTH",
				Protocol:            "all",
				ConnectionStateType: "ALL",
				Index:               ptrInt(10001),
				Source:              config.FirewallEndpoint{Zone: "Services", MatchingTarget: "ANY", PortMatchingType: "ANY"},
				Destination:         config.FirewallEndpoint{Zone: "Gateway", MatchingTarget: "ANY", PortMatchingType: "ANY"},
			},
			{
				Name:                "after-rule",
				Enabled:             &enabled,
				Action:              "ALLOW",
				IPVersion:           "BOTH",
				Protocol:            "all",
				ConnectionStateType: "ALL",
				Index:               ptrInt(30000),
				Source:              config.FirewallEndpoint{Zone: "Services", MatchingTarget: "ANY", PortMatchingType: "ANY"},
				Destination:         config.FirewallEndpoint{Zone: "Gateway", MatchingTarget: "ANY", PortMatchingType: "ANY"},
			},
		},
	}

	mc := &mockClient{
		ignorePolicyIndexUpdate: true,
		zones: []unifi.FirewallZone{
			{ID: "z-svc", Name: "Services"},
			{ID: "z-gw", Name: "Gateway"},
			{ID: "z-iot", Name: "IOT"},
		},
		policies: []unifi.FirewallZonePolicy{
			{ID: "p-pre", Name: "Predefined", Predefined: true, Index: 20000, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw"}},
			{ID: "p-blk", Name: "block-all", Enabled: true, Action: "BLOCK", IPVersion: "BOTH", Protocol: "all", ConnectionStateType: "ALL", Index: 10000, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc", MatchingTarget: "ANY", PortMatchingType: "ANY"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY", PortMatchingType: "ANY"}},
			{ID: "p-extra-b", Name: "extra-before", Enabled: true, Index: 10001, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw"}},
			{ID: "p-icmp", Name: "allow-icmp", Enabled: true, Action: "ALLOW", IPVersion: "IPV4", Protocol: "icmp", ConnectionStateType: "ALL", Index: 10002, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc", MatchingTarget: "ANY", PortMatchingType: "ANY"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY", PortMatchingType: "ANY"}},
			{ID: "p-extra-a", Name: "extra-after", Enabled: true, Index: 30000, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw"}},
			{ID: "p-after", Name: "after-rule", Enabled: true, Action: "ALLOW", IPVersion: "BOTH", Protocol: "all", ConnectionStateType: "ALL", Index: 30001, Source: unifi.FirewallZonePolicySource{ZoneID: "z-svc", MatchingTarget: "ANY", PortMatchingType: "ANY"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw", MatchingTarget: "ANY", PortMatchingType: "ANY"}},
			{ID: "p-other", Name: "unmanaged-pair", Enabled: true, Index: 10000, Source: unifi.FirewallZonePolicySource{ZoneID: "z-iot"}, Destination: unifi.FirewallZonePolicyDestination{ZoneID: "z-gw"}},
		},
	}

	var out bytes.Buffer
	s, err := syncer.New(mc, cfg, syncer.WithUpdate(true), syncer.WithOutput(&out))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	if len(mc.reorderCalls) != 1 {
		t.Fatalf("got %d reorder calls, want 1", len(mc.reorderCalls))
	}
	call := mc.reorderCalls[0]
	if !slices.Equal(call.BeforePredefinedIds, []string{"p-icmp", "p-blk", "p-extra-b"}) {
		t.Fatalf("BeforePredefinedIds = %v", call.BeforePredefinedIds)
	}
	if !slices.Equal(call.AfterPredefinedIds, []string{"p-after", "p-extra-a"}) {
		t.Fatalf("AfterPredefinedIds = %v", call.AfterPredefinedIds)
	}

	// Second run with the same live state must be a no-op (no reorder call).
	mc.reorderCalls = nil
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if len(mc.reorderCalls) != 0 {
		t.Fatalf("expected 0 reorder calls on idempotent run, got %d", len(mc.reorderCalls))
	}

	// Error when listing policies for reorder.
	mc.policyListCalls = 0
	mc.failPolicyListOnCall = 2
	if err := s.Run(t.Context()); err == nil {
		t.Fatal("expected error when reorder list fails")
	}
	mc.failPolicyListOnCall = 0

	// Error when ReorderFirewallPolicies fails.
	mc.reorderErr = errors.New("reorder boom")
	mc.policies[1].Index = 10000
	mc.policies[3].Index = 10002
	if err := s.Run(t.Context()); err == nil {
		t.Fatal("expected error when reorder call fails")
	}
}

func TestRsyslogdOmitsEmptyFieldsAndSyncsThisController(t *testing.T) {
	t.Parallel()
	mc := &mockClient{
		rsyslogdSetting: unifi.SettingRsyslogd{
			ID:                          "rs-1",
			SiteID:                      "site-1",
			Key:                         unifi.SettingRsyslogdKey,
			Enabled:                     true,
			LogAllContents:              true,
			ThisController:              true,
			ThisControllerEncryptedOnly: true,
		},
	}
	cfg := &config.Config{
		URL: "https://u", Site: "default",
		SiteSettings: &config.SiteSettings{
			Rsyslogd: &config.RsyslogdSettings{
				Enabled:                     new(true),
				IP:                          new("192.168.70.5"),
				Port:                        new(514),
				LogAllContents:              new(true),
				ThisController:              new(false),
				ThisControllerEncryptedOnly: new(false),
			},
		},
	}
	var out bytes.Buffer
	s, err := syncer.New(mc, cfg, syncer.WithUpdate(true), syncer.WithOutput(&out))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	if mc.lastPutPath != "s/default/set/setting/rsyslogd" {
		t.Fatalf("lastPutPath = %q", mc.lastPutPath)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(mc.lastPutJSON), &got); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if _, exists := got["contents"]; exists {
		t.Fatalf("expected contents omitted when nil, got payload: %s", mc.lastPutJSON)
	}
	if _, exists := got["netconsole_host"]; exists {
		t.Fatalf("expected netconsole_host omitted when empty, got payload: %s", mc.lastPutJSON)
	}
	if got["this_controller"] != false || got["this_controller_encrypted_only"] != false {
		t.Fatalf("expected this_controller flags false, got payload: %s", mc.lastPutJSON)
	}
	if got["ip"] != "192.168.70.5" || got["port"] != float64(514) || got["key"] != "rsyslogd" {
		t.Fatalf("unexpected payload: %s", mc.lastPutJSON)
	}

	// Second run with the same live state must be a no-op.
	mc.lastPutPath = ""
	if err := s.Run(t.Context()); err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if mc.lastPutPath != "" {
		t.Fatalf("expected no PUT on idempotent run, got %q", mc.lastPutPath)
	}
}
