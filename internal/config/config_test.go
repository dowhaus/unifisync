package config_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/dowhaus/appconf"
	"github.com/dowhaus/unifisync/internal/config"
)

func TestLoadFromAppConfOrFileFallbackAndEnv(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	content := `
skip_verify_ssl: true
firewall_zones:
  - name: Internal
    networks: [Servers]
networks:
  - name: Servers
port_profiles:
  - name: IoTPort
ap_groups:
  - name: MainAPs
    device_macs: [AA-BB-CC-DD-EE-02]
routes:
  - name: LabRoute
devices:
  - mac: AA-BB-CC-DD-EE-02
    port_overrides:
      - port_idx: 1
        port_profile: IoTPort
clients:
  - mac: AA-BB-CC-DD-EE-FF
    name: NAS
dns_records:
  - key: nas.dowhaus.com
    record_type: a
    value: 192.168.70.10
wlans:
  - name: Main
port_forwards:
  - name: Web
firewall_policies:
  - name: Allow
    source: {}
    destination: {}
protect:
  cameras:
    - mac: AA-BB-CC-DD-EE-10
  lights:
    - mac: AA-BB-CC-DD-EE-11
  chimes:
    - mac: AA-BB-CC-DD-EE-12
  sensors:
    - mac: AA-BB-CC-DD-EE-13
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	appCfg := appconf.New()
	appCfg.Set("log-level", "info", appconf.SourceFlag)
	appCfg.Set("prune", false, appconf.SourceFlag)
	env := map[string]string{
		"UNIFI_URL":   "https://192.168.1.1/",
		"UNIFI_SITE":  "home",
		"PROTECT_URL": "https://unvr.dowhaus.com/",
	}
	cfg, err := config.LoadFromAppConfOrFile(appCfg, cfgPath, env, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Explicit --config flag skips fallbackPath.
	explicitCfg := appconf.New()
	explicitCfg.Set("config", "/custom/config.yaml", appconf.SourceFlag)
	explicitCfg.Set("url", "https://explicit.local", appconf.SourceFile)
	loadedExplicit, err := config.LoadFromAppConfOrFile(explicitCfg, cfgPath, nil, nil)
	if err != nil || len(loadedExplicit.Networks) != 0 {
		t.Fatalf("expected fallback skipped when --config set, got nets=%d err=%v", len(loadedExplicit.Networks), err)
	}
	inMemCfg := appconf.New()
	inMemCfg.Set("url", "https://inmem.local", appconf.SourceFile)
	loadedInMem, err := config.LoadFromAppConfOrFile(inMemCfg, cfgPath, nil, nil)
	if err != nil || len(loadedInMem.Networks) != 0 {
		t.Fatalf("expected fallback skipped when section key set, got nets=%d err=%v", len(loadedInMem.Networks), err)
	}
	if cfg.URL != "https://192.168.1.1" || cfg.Site != "home" || cfg.TimeoutSeconds != 30 {
		t.Fatalf("unexpected top-level config: %+v", cfg)
	}
	if cfg.SkipVerifySSL == nil || !*cfg.SkipVerifySSL {
		t.Fatalf("expected skip_verify_ssl=true, got %v", cfg.SkipVerifySSL)
	}
	if cfg.Protect == nil || cfg.Protect.URL != "https://unvr.dowhaus.com" || cfg.Devices[0].MAC != "aa:bb:cc:dd:ee:02" ||
		cfg.Protect.Cameras[0].MAC != "aa:bb:cc:dd:ee:10" {
		t.Fatalf("unexpected protect/device config: %+v", cfg.Protect)
	}
	if cfg.Clients[0].MAC != "aa:bb:cc:dd:ee:ff" || cfg.DNSRecords[0].RecordType != "A" {
		t.Fatalf("expected normalized mac/record_type, got %+v %+v", cfg.Clients, cfg.DNSRecords)
	}

	// Default site and skip_verify_ssl=false when omitted; valid network-only config without protect.
	appCfg2 := appconf.New()
	appCfg2.Set("url", "https://ucg.dowhaus.com", appconf.SourceFile)
	cfg2, err := config.LoadFromAppConfOrFile(appCfg2, "", map[string]string{}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg2.Site != "default" || cfg2.SkipVerifySSL == nil || *cfg2.SkipVerifySSL || cfg2.Protect != nil {
		t.Fatalf("unexpected defaults: %+v", cfg2)
	}

	// PROTECT_URL alone (without UNIFI_URL) is also valid.
	cfg3, err := config.LoadFromAppConfOrFile(appconf.New(), "", map[string]string{"PROTECT_URL": "https://unvr.dowhaus.com"}, nil)
	if err != nil || cfg3.Protect == nil || cfg3.Protect.TimeoutSeconds != 30 {
		t.Fatalf("unexpected protect-only defaults: %+v err=%v", cfg3, err)
	}
}

func TestLoadFromAppConfErrors(t *testing.T) {
	t.Parallel()

	if _, err := config.LoadFromAppConfOrFile(nil, "", nil, nil); err == nil {
		t.Fatal("expected error for nil appCfg")
	}
	if _, err := config.FromAppConf(nil); err == nil {
		t.Fatal("expected error for nil appCfg in FromAppConf")
	}

	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte(":\n  - [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadFromAppConfOrFile(appconf.New(), badPath, nil, nil); err == nil {
		t.Fatal("expected error reading bad YAML")
	}

	unmarshalErrCfg := appconf.New()
	unmarshalErrCfg.Set("url", "https://u", appconf.SourceFile)
	unmarshalErrCfg.Set("timeout_seconds", "bad", appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(unmarshalErrCfg, "", nil, nil); err == nil {
		t.Fatal("expected unmarshal error")
	}

	encodeErrCfg := appconf.New()
	encodeErrCfg.Set("url", make(chan int), appconf.SourceFile)
	if _, err := config.FromAppConf(encodeErrCfg); err == nil {
		t.Fatal("expected marshal error")
	}
}

func TestConfigValidation(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		set  map[string]any
	}{
		{name: "missing url", set: map[string]any{}},
		{name: "negative timeout", set: map[string]any{"url": "https://u", "timeout_seconds": -1}},
		{name: "group missing name", set: map[string]any{"url": "https://u", "firewall_groups": []map[string]any{{"group_type": "address-group"}}}},
		{name: "group missing type", set: map[string]any{"url": "https://u", "firewall_groups": []map[string]any{{"name": "g"}}}},
		{name: "group dup", set: map[string]any{"url": "https://u", "firewall_groups": []map[string]any{{"name": "g", "group_type": "address-group"}, {"name": "g", "group_type": "address-group"}}}},
		{name: "zone missing name", set: map[string]any{"url": "https://u", "firewall_zones": []map[string]any{{"networks": []string{}}}}},
		{name: "network missing name", set: map[string]any{"url": "https://u", "networks": []map[string]any{{"purpose": "corporate"}}}},
		{name: "client bad mac", set: map[string]any{"url": "https://u", "clients": []map[string]any{{"mac": "nope"}}}},
		{name: "client bad fixed ap mac", set: map[string]any{"url": "https://u", "clients": []map[string]any{{"mac": "aa:bb:cc:dd:ee:01", "fixed_ap_mac": "bad"}}}},
		{name: "dns missing fields", set: map[string]any{"url": "https://u", "dns_records": []map[string]any{{"key": "a"}}}},
		{name: "dns dup", set: map[string]any{"url": "https://u", "dns_records": []map[string]any{{"key": "h", "record_type": "A", "value": "1.1.1.1"}, {"key": "H", "record_type": "a", "value": "2.2.2.2"}}}},
		{name: "wlan missing name", set: map[string]any{"url": "https://u", "wlans": []map[string]any{{"security": "open"}}}},
		{name: "port forward missing name", set: map[string]any{"url": "https://u", "port_forwards": []map[string]any{{"dst_port": "443"}}}},
		{name: "port profile missing name", set: map[string]any{"url": "https://u", "port_profiles": []map[string]any{{}}}},
		{name: "device bad mac", set: map[string]any{"url": "https://u", "devices": []map[string]any{{"mac": "bad"}}}},
		{name: "device bad port idx", set: map[string]any{"url": "https://u", "devices": []map[string]any{{"mac": "aa:bb:cc:dd:ee:01", "port_overrides": []map[string]any{{"port_idx": 0}}}}}},
		{name: "device dup port idx", set: map[string]any{"url": "https://u", "devices": []map[string]any{{"mac": "aa:bb:cc:dd:ee:01", "port_overrides": []map[string]any{{"port_idx": 1}, {"port_idx": 1}}}}}},
		{name: "ap group missing name", set: map[string]any{"url": "https://u", "ap_groups": []map[string]any{{}}}},
		{name: "ap group bad mac", set: map[string]any{"url": "https://u", "ap_groups": []map[string]any{{"name": "g", "device_macs": []string{"bad"}}}}},
		{name: "route missing name", set: map[string]any{"url": "https://u", "routes": []map[string]any{{}}}},
		{name: "protect bad timeout", set: map[string]any{"url": "https://u", "protect": map[string]any{"timeout_seconds": -1}}},
		{name: "protect bad cam mac", set: map[string]any{"url": "https://u", "protect": map[string]any{"cameras": []map[string]any{{"mac": "bad"}}}}},
		{name: "protect bad light mac", set: map[string]any{"url": "https://u", "protect": map[string]any{"lights": []map[string]any{{"mac": "bad"}}}}},
		{name: "protect bad chime mac", set: map[string]any{"url": "https://u", "protect": map[string]any{"chimes": []map[string]any{{"mac": "bad"}}}}},
		{name: "protect bad sensor mac", set: map[string]any{"url": "https://u", "protect": map[string]any{"sensors": []map[string]any{{"mac": "bad"}}}}},
		{name: "policy missing name", set: map[string]any{"url": "https://u", "firewall_policies": []map[string]any{{"action": "ALLOW"}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ac := appconf.New()
			for k, v := range tc.set {
				ac.Set(k, v, appconf.SourceFile)
			}
			if _, err := config.LoadFromAppConfOrFile(ac, "", nil, nil); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestEnvAndHelpers(t *testing.T) {
	t.Parallel()

	emptyMap, present, err := config.LoadEnvFile("")
	if err != nil || present || len(emptyMap) != 0 {
		t.Fatalf("unexpected empty path result: %v %v %v", emptyMap, present, err)
	}
	dir := t.TempDir()
	_, present, err = config.LoadEnvFile(filepath.Join(dir, "missing.env"))
	if err != nil || present {
		t.Fatalf("expected missing=false nil err, got present=%v err=%v", present, err)
	}

	envPath := filepath.Join(dir, "unifi.env")
	if err := os.WriteFile(envPath, []byte("# comment\n\nexport UNIFI_API_KEY=\"secret-key\"\nWIFI_PASS='quoted'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, present, err := config.LoadEnvFile(envPath)
	if err != nil || !present || got["UNIFI_API_KEY"] != "secret-key" || got["WIFI_PASS"] != "quoted" {
		t.Fatalf("unexpected env map: %v present=%v err=%v", got, present, err)
	}

	badEnv := filepath.Join(dir, "bad.env")
	if err := os.WriteFile(badEnv, []byte("NO_EQUALS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := config.LoadEnvFile(badEnv); err == nil {
		t.Fatal("expected parse error for missing =")
	}

	// Reading a directory triggers scanner error.
	if _, _, err := config.LoadEnvFile(dir); err == nil {
		t.Fatal("expected scanner error reading directory")
	}

	// Unreadable file permissions triggers open error (non-root only).
	unreadable := filepath.Join(dir, "unreadable.env")
	if err := os.WriteFile(unreadable, []byte("A=1\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if _, _, err := config.LoadEnvFile(unreadable); err == nil {
			t.Fatal("expected open permission error")
		}
	}

	getenv := func(k string) string {
		if k == "FROM_ENV" {
			return "env-val"
		}
		return ""
	}
	if v := config.LookupEnv("FROM_ENV", map[string]string{}, getenv); v != "env-val" {
		t.Fatalf("expected env fallback, got %q", v)
	}
	if v, err := config.ResolveValue("literal", got, getenv); err != nil || v != "literal" {
		t.Fatalf("unexpected literal resolve: %q %v", v, err)
	}
	if v, err := config.ResolveValue("$FROM_ENV", got, getenv); err != nil || v != "env-val" {
		t.Fatalf("unexpected env resolve: %q %v", v, err)
	}
	if _, err := config.ResolveValue("$MISSING_VAR", got, getenv); err == nil {
		t.Fatal("expected error for missing secret env var")
	}
	if v := config.EnvVarName("WIFI_PASSWORD_", "Dowhaus IoT-5G!"); v != "WIFI_PASSWORD_DOWHAUS_IOT_5G" {
		t.Fatalf("unexpected EnvVarName: %q", v)
	}
	if sorted := config.SortedUnique([]string{"b", "a", "b"}); !reflect.DeepEqual(sorted, []string{"a", "b"}) {
		t.Fatalf("unexpected SortedUnique: %v", sorted)
	}

	// Cover LoadFromAppConfOrFile validation on duplicate MAC via LoadFromAppConfOrFile.
	dupClientCfg := appconf.New()
	dupClientCfg.Set("url", "https://u", appconf.SourceFile)
	dupClientCfg.Set("clients", []map[string]any{
		{"mac": "aa:bb:cc:dd:ee:01"},
		{"mac": "AA-BB-CC-DD-EE-01"},
	}, appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(dupClientCfg, "", nil, nil); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate mac error, got %v", err)
	}
}

func TestResolveFirewallPolicyIndices(t *testing.T) {
	t.Parallel()

	explicit := 10005
	policies := []config.FirewallPolicy{
		{Name: "A1", Source: config.FirewallEndpoint{Zone: "Cameras"}, Destination: config.FirewallEndpoint{Zone: "Gateway"}},
		{Name: "A2", Source: config.FirewallEndpoint{Zone: "cameras"}, Destination: config.FirewallEndpoint{Zone: "gateway"}},
		{Name: "A3", Index: &explicit, Source: config.FirewallEndpoint{Zone: "Cameras"}, Destination: config.FirewallEndpoint{Zone: "Gateway"}},
		{Name: "B1", Source: config.FirewallEndpoint{Zone: "IOT"}, Destination: config.FirewallEndpoint{Zone: "Gateway"}},
	}
	got, err := config.ResolveFirewallPolicyIndices(policies)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{10000, 10001, 10005, 10000}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got indices %v, want %v", got, want)
	}

	outOfOrder := appconf.New()
	outOfOrder.Set("url", "https://u", appconf.SourceFile)
	outOfOrder.Set("firewall_policies", []map[string]any{
		{"name": "First", "index": 10002, "source": map[string]any{"zone": "Cameras"}, "destination": map[string]any{"zone": "Gateway"}},
		{"name": "Second", "index": 10001, "source": map[string]any{"zone": "Cameras"}, "destination": map[string]any{"zone": "Gateway"}},
	}, appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(outOfOrder, "", nil, nil); err == nil || !strings.Contains(err.Error(), "must follow preceding index") {
		t.Fatalf("expected ordering validation error, got %v", err)
	}
}

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{raw: "68:D7:9A:E1:7B:E0", want: "68:d7:9a:e1:7b:e0"},
		{raw: "68D79AE17BE0", want: "68:d7:9a:e1:7b:e0"},
		{raw: "68d79ae17be0", want: "68:d7:9a:e1:7b:e0"},
		{raw: "68D79AE17BZZ", wantErr: true},
		{raw: "invalid", wantErr: true},
	}
	for _, tc := range tests {
		got, err := config.NormalizeMAC(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeMAC(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestUserGroupsValidation(t *testing.T) {
	ac := appconf.New()
	ac.Set("url", "https://u", appconf.SourceFile)
	ac.Set("user_groups", []map[string]any{{"name": "Slow"}, {"name": "Slow"}}, appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(ac, "", nil, nil); err == nil {
		t.Fatal("expected duplicate user_groups validation error")
	}

	acTR := appconf.New()
	acTR.Set("url", "https://u", appconf.SourceFile)
	acTR.Set("traffic_rules", []map[string]any{{"description": "Cap"}, {"description": "Cap"}}, appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(acTR, "", nil, nil); err == nil {
		t.Fatal("expected duplicate traffic_rules validation error")
	}

	acQoS := appconf.New()
	acQoS.Set("url", "https://u", appconf.SourceFile)
	acQoS.Set("qos_rules", []map[string]any{{"name": "Cap"}, {"name": "Cap"}}, appconf.SourceFile)
	if _, err := config.LoadFromAppConfOrFile(acQoS, "", nil, nil); err == nil {
		t.Fatal("expected duplicate qos_rules validation error")
	}
}

func TestPortVLANValidation(t *testing.T) {
	cases := []struct {
		name string
		set  map[string]any
	}{
		{
			name: "port_profile mutually exclusive",
			set: map[string]any{
				"url": "https://u",
				"port_profiles": []map[string]any{{
					"name":              "p1",
					"excluded_networks": []string{"IoT"},
					"allowed_networks":  []string{"Services"},
				}},
			},
		},
		{
			name: "port_profile invalid tagged_vlan_mgmt",
			set: map[string]any{
				"url": "https://u",
				"port_profiles": []map[string]any{{
					"name":             "p1",
					"tagged_vlan_mgmt": "bogus",
				}},
			},
		},
		{
			name: "device port_override mutually exclusive",
			set: map[string]any{
				"url": "https://u",
				"devices": []map[string]any{{
					"mac": "11:22:33:44:55:01",
					"port_overrides": []map[string]any{{
						"port_idx":          1,
						"excluded_networks": []string{"IoT"},
						"allowed_networks":  []string{"Services"},
					}},
				}},
			},
		},
		{
			name: "device port_override invalid tagged_vlan_mgmt",
			set: map[string]any{
				"url": "https://u",
				"devices": []map[string]any{{
					"mac": "11:22:33:44:55:01",
					"port_overrides": []map[string]any{{
						"port_idx":         1,
						"tagged_vlan_mgmt": "invalid",
					}},
				}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ac := appconf.New()
			for k, v := range tc.set {
				ac.Set(k, v, appconf.SourceFile)
			}
			if _, err := config.LoadFromAppConfOrFile(ac, "", nil, nil); err == nil {
				t.Fatalf("%s: expected validation error", tc.name)
			}
		})
	}
}
